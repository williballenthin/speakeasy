//! The command line.
use std::{
    fs::File,
    io::{self, BufRead, BufReader, BufWriter, Write},
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use clap::{ArgAction, ArgMatches, CommandFactory, FromArgMatches, Parser, error::ErrorKind};
use log::{LevelFilter, Log, Metadata, Record};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    cli_config::{apply_config_args, get_config_args},
    config::SpeakeasyConfig,
    errors::Result,
    report::Report,
    report_types::{WideInt, model_dump_json},
    speakeasy::{DEFAULT_STACK_COMMIT, Speakeasy, SpeakeasyOptions},
    util::command_line,
    version::VERSION,
    volumes::apply_volumes,
    windows::winemu::ExitEvent,
};

/// Set for the process that runs the emulation, see `emulate_in_child`.
const CHILD_VARIABLE: &str = "SPEAKEASY_EMULATION_PROCESS";
/// The settings of the allocator of glibc.
const ALLOCATOR_VARIABLE: &str = "GLIBC_TUNABLES";
const CHILD_EXIT_GRACE: Duration = Duration::from_secs(5);
const CHILD_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// The size of a buffer for the text of the report, which can have gigabytes.
const REPORT_BUFFER_SIZE: usize = 0x1_0000;
/// The exit code of a shell for a program that Ctrl-C stopped.
const EXIT_INTERRUPTED: i32 = 130;
/// The exit code for a command line that is not valid.
const EXIT_USAGE: i32 = 2;

/// Emulate a Windows binary with speakeasy
#[derive(Clone, Debug, Parser, Serialize, Deserialize)]
#[command(name = "speakeasy", version = VERSION, disable_version_flag = true, args_override_self = true)]
struct Args {
    /// Path of the input file
    #[arg(short, long, value_name = "PATH", required_unless_present = "dump_default_config")]
    target: Option<String>,
    /// Path of the report file (default: write the report to stdout)
    #[arg(short, long, value_name = "PATH", default_value = "", hide_default_value = true)]
    output: String,
    /// Command line arguments of the emulated process, as one quoted string
    /// (e.g. --argv="-log -path 'C:\\path with spaces\\'")
    #[arg(
        long,
        value_name = "ARGS",
        default_value = "",
        hide_default_value = true,
        allow_hyphen_values = true
    )]
    argv: String,
    /// Path of a JSON config file
    #[arg(short, long, value_name = "PATH", default_value = "", hide_default_value = true)]
    config: String,
    /// Print the default config as JSON and exit
    #[arg(long)]
    dump_default_config: bool,
    /// Emulate the input as shellcode, without PE parsing
    #[arg(long, requires = "arch")]
    raw: bool,
    /// Offset in the shellcode at which emulation starts: decimal, or hex with 0x
    #[arg(long, value_name = "OFFSET", default_value = "0", value_parser = parse_offset)]
    raw_offset: u64,
    /// RVA at which emulation starts, in place of the entry point of the PE: decimal, or hex with 0x. Applies only to PE
    /// input.
    #[arg(long, value_name = "RVA", value_parser = parse_offset)]
    entry_point: Option<u64>,
    /// Architecture of the shellcode. Required with --raw.
    #[arg(long, value_parser = ["x86", "x64", "amd64"], ignore_case = true)]
    arch: Option<String>,
    /// Path of a zip archive for the files that the sample writes, with a speakeasy_manifest.json
    #[arg(long, value_name = "PATH", default_value = "", hide_default_value = true)]
    dropped_files_path: String,
    /// Run the emulation in the current process, in place of a child process
    #[arg(long)]
    no_mp: bool,
    /// Enable verbose (DEBUG) logging
    #[arg(short, long)]
    verbose: bool,
    /// Start a GDB server and wait for a client before the first instruction. Implies --no-mp.
    #[arg(long)]
    gdb: bool,
    /// Address on which the GDB server listens
    #[arg(long, value_name = "HOST", default_value = "127.0.0.1")]
    gdb_host: String,
    /// Port on which the GDB server listens, or 0 for a free port, which the log gives
    #[arg(long, value_name = "PORT", default_value = "1234")]
    gdb_port: u16,
    /// Map a host path into the emulated file system (host_path:guest_path). Can be given more than once.
    #[arg(short = 'V', long = "volume", value_name = "HOST:GUEST")]
    volumes: Vec<String>,
    /// Do not mount the files of the directory of the input into the emulated current directory
    #[arg(long)]
    no_auto_mount: bool,
    /// Show the version and exit
    #[arg(long, action = ArgAction::Version)]
    #[serde(skip)]
    version: (),
}

/// One emulation. The parent process sends it to the child process as JSON.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Job {
    args: Args,
    /// The arguments of the emulated process.
    argv: Vec<String>,
    config: SpeakeasyConfig,
}

/// The result of an emulation. The report can exist also if the emulation failed.
#[derive(Debug, Default)]
struct Outcome {
    report: Option<Report>,
    errors: Vec<String>,
}

/// The first line of the output of the child process, as JSON. The report is the second line.
#[derive(Serialize, Deserialize)]
struct OutcomeHeader {
    has_report: bool,
    errors: Vec<String>,
}

impl Outcome {
    fn from_error(error: String) -> Self {
        Self { report: None, errors: vec![error] }
    }

    /// Write the result to the parent process.
    fn send(self, output: &mut impl Write) -> io::Result<()> {
        let mut output = BufWriter::with_capacity(REPORT_BUFFER_SIZE, output);
        let header = OutcomeHeader { has_report: self.report.is_some(), errors: self.errors };
        writeln!(output, "{}", serde_json::to_string(&header)?)?;
        if let Some(report) = &self.report {
            serde_json::to_writer(&mut output, report)?;
            output.write_all(b"\n")?;
        }
        output.flush()
    }

    /// Read the output of `send`, and write the report to `output` while it arrives. Return the errors, or `None` if the
    /// input is not complete.
    ///
    /// Call `on_finished` when the emulation is over, before the report arrives.
    fn forward(
        mut input: impl BufRead,
        output: &ReportOutput,
        on_finished: impl FnOnce(),
    ) -> Option<Vec<String>> {
        let mut line = String::new();
        let header = input.read_line(&mut line).ok().and_then(|_| serde_json::from_str(&line).ok());
        on_finished();
        let OutcomeHeader { has_report, mut errors } = header?;
        log::info!("* Finished emulating");
        let mut is_complete = !has_report;
        if has_report {
            let result = output.write(|output| {
                is_complete = copy_line(&mut input, output)?;
                Ok(is_complete)
            });
            if let Err(error) = result {
                errors.push(error);
                return Some(errors);
            }
        }
        is_complete.then_some(errors)
    }
}

/// Copy the rest of `input`, which is one line, without its end. Return false if the end of the line is missing.
///
/// # Errors
/// A write to `output` failed.
fn copy_line(input: &mut impl BufRead, output: &mut dyn Write) -> io::Result<bool> {
    loop {
        let Ok(chunk) = input.fill_buf() else { return Ok(false) };
        let text = chunk.strip_suffix(b"\n");
        output.write_all(text.unwrap_or(chunk))?;
        if text.is_some() || chunk.is_empty() {
            return Ok(text.is_some());
        }
        let size = chunk.len();
        input.consume(size);
    }
}

/// The place for the report: the file at `path`, or standard output if `path` is empty.
#[derive(Clone)]
struct ReportOutput {
    path: String,
}

impl ReportOutput {
    /// Write the report with `write`, which returns whether the report is complete. The file is empty if it is not.
    fn write(&self, write: impl FnOnce(&mut dyn Write) -> io::Result<bool>) -> Result<(), String> {
        let write = || -> io::Result<()> {
            if self.path.is_empty() {
                let mut output = BufWriter::with_capacity(REPORT_BUFFER_SIZE, io::stdout().lock());
                write(&mut output)?;
                writeln!(output)?;
                return output.flush();
            }
            log::info!("* Saving emulation report to {}", self.path);
            let mut output = BufWriter::with_capacity(REPORT_BUFFER_SIZE, File::create(&self.path)?);
            let is_complete = write(&mut output)?;
            output.flush()?;
            if !is_complete {
                // Only a regular file has a size to change.
                let _ = output.get_ref().set_len(0);
            }
            Ok(())
        };
        write().map_err(|error| format!("failed to write the report: {error}"))
    }
}

fn parse_offset(text: &str) -> Result<u64, &'static str> {
    WideInt::parse(text).and_then(|number| number.to_u64()).ok_or("not an unsigned 64-bit integer")
}

/// Writes each log record of this crate to standard error, as its message only.
struct Logger;

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.target().split("::").next() == Some("speakeasy")
    }

    fn log(&self, record: &Record) {
        if self.enabled(record.metadata()) {
            // The program continues if the reader of the log closed it.
            let _ = io::stderr().write_all(format!("{}\n", record.args()).as_bytes());
        }
    }

    fn flush(&self) {}
}

fn setup_logging(is_verbose: bool) {
    // Another logger of the program stays in place.
    let _ = log::set_logger(&Logger);
    log::set_max_level(if is_verbose { LevelFilter::Debug } else { LevelFilter::Info });
}

fn emulate_binary(job: Job, exit_event: Option<ExitEvent>) -> Outcome {
    let Job { args, argv, config } = job;
    let options = SpeakeasyOptions {
        config,
        argv,
        exit_event,
        gdb_port: args.gdb.then_some(args.gdb_port),
        gdb_host: args.gdb_host,
        auto_mount: !args.no_auto_mount,
        ..Default::default()
    };
    let mut speakeasy = match Speakeasy::new(options) {
        Ok(speakeasy) => speakeasy,
        Err(error) => return Outcome::from_error(error.to_string()),
    };
    let result = if args.raw {
        speakeasy
            .load_shellcode(args.target.as_deref(), args.arch.as_deref().unwrap_or_default(), None, None)
            .and_then(|address| speakeasy.run_shellcode(address, DEFAULT_STACK_COMMIT, args.raw_offset))
    } else {
        speakeasy
            .load_module(args.target.as_deref(), None, None)
            .and_then(|module| speakeasy.run_module(&module, args.entry_point))
    };
    let mut outcome = Outcome::default();
    if let Err(error) = result {
        log::debug!("emulation failed\n{error:?}");
        outcome.errors.push(error.to_string());
    }
    if !speakeasy.has_emulator() {
        return outcome;
    }
    match speakeasy.get_report() {
        Ok(report) => outcome.report = Some(report),
        Err(error) => outcome.errors.push(format!("failed to build the report: {error}")),
    }
    if !args.dropped_files_path.is_empty()
        && let Err(error) = save_dropped_files(&mut speakeasy, &args.dropped_files_path)
    {
        outcome.errors.push(format!("failed to write the dropped files archive: {error}"));
    }
    // The program ends after the emulation. The end of the process frees gigabytes of guest memory much faster than `drop`.
    std::mem::forget(speakeasy);
    outcome
}

/// Get an event that Ctrl-C sets, so that the emulation stops and the program writes the report. A second Ctrl-C ends
/// the program.
fn get_interrupt_event() -> ExitEvent {
    let exit_event = ExitEvent::default();
    let event = exit_event.clone();
    let _ = ctrlc::set_handler(move || {
        if event.is_set() {
            std::process::exit(EXIT_INTERRUPTED);
        }
        event.set();
    });
    exit_event
}

fn save_dropped_files(speakeasy: &mut Speakeasy, path: &str) -> anyhow::Result<()> {
    let data = speakeasy.create_file_archive()?;
    if data.is_empty() {
        log::info!("* No dropped files found");
        return Ok(());
    }
    log::info!("* Saving dropped files archive to {path}");
    Ok(std::fs::write(path, data)?)
}

/// Check that the program can create or replace the file at `path`, so that a bad path fails before the emulation.
fn validate_output_path(path: &str) -> Result<(), String> {
    let path = Path::new(path);
    if path.is_dir() {
        return Err("path is a directory".to_owned());
    }
    let directory = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
    if !directory.is_dir() {
        return Err(format!("directory does not exist: {}", directory.display()));
    }
    if !is_writable(directory) || (path.exists() && !is_writable(path)) {
        return Err("permission denied".to_owned());
    }
    Ok(())
}

#[cfg(unix)]
fn is_writable(path: &Path) -> bool {
    rustix::fs::access(path, rustix::fs::Access::WRITE_OK).is_ok()
}

#[cfg(not(unix))]
fn is_writable(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| metadata.is_dir() || !metadata.permissions().readonly())
}

// The emulation process

/// Run the emulation that the parent process sends, and write its result to standard output.
///
/// The parent closes standard input to stop the emulation.
fn emulate_in_child() -> i32 {
    // The parent handles Ctrl-C and waits for the report.
    let _ = ctrlc::set_handler(|| {});
    let mut input = BufReader::new(io::stdin());
    let mut line = String::new();
    let Some(job) = input.read_line(&mut line).ok().and_then(|_| serde_json::from_str::<Job>(&line).ok())
    else {
        return 1;
    };
    setup_logging(job.args.verbose);
    let exit_event = ExitEvent::default();
    let event = exit_event.clone();
    std::thread::spawn(move || {
        let _ = io::copy(&mut input, &mut io::sink());
        event.set();
    });
    let outcome = emulate_binary(job, Some(exit_event));
    i32::from(outcome.send(&mut io::stdout().lock()).is_err())
}

enum ChildEvent {
    /// The result of the emulation starts to arrive, or the child ended without one.
    Finished,
    Interrupt,
}

/// The process that runs the emulation.
struct EmulationProcess {
    child: Child,
    events: Receiver<ChildEvent>,
    /// Copies the output of the child until the output ends. Gives the result of `Outcome::forward`.
    reader: JoinHandle<Option<Vec<String>>>,
}

impl EmulationProcess {
    /// Start the emulation. The report goes to `report_output`.
    fn start(job: &Job, report_output: ReportOutput) -> io::Result<Self> {
        let (sender, events) = channel();
        Self::forward_interrupts(sender.clone());
        let mut command = Command::new(std::env::current_exe()?);
        command.env(CHILD_VARIABLE, "1").stdin(Stdio::piped()).stdout(Stdio::piped());
        // With huge pages, the memory of large guests costs fewer page faults and TLB misses. glibc reads its settings only
        // at the start of a process.
        if cfg!(target_env = "gnu") && std::env::var_os(ALLOCATOR_VARIABLE).is_none() {
            command.env(ALLOCATOR_VARIABLE, "glibc.malloc.hugetlb=1");
        }
        let mut child = command.spawn()?;
        let output = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
        let reader = std::thread::spawn(move || {
            let output = BufReader::with_capacity(REPORT_BUFFER_SIZE, output);
            Outcome::forward(output, &report_output, || {
                let _ = sender.send(ChildEvent::Finished);
            })
        });
        let mut text = serde_json::to_string(job)?;
        text.push('\n');
        if let Some(input) = &mut child.stdin {
            // A child that ended early gives no result, so the wait reports it.
            let _ = input.write_all(text.as_bytes()).and_then(|()| input.flush());
        }
        Ok(Self { child, events, reader })
    }

    fn forward_interrupts(sender: Sender<ChildEvent>) {
        let _ = ctrlc::set_handler(move || {
            let _ = sender.send(ChildEvent::Interrupt);
        });
    }

    /// Ask the emulation to stop, and wait for it. Return false if it does not stop. A second Ctrl-C ends the program.
    fn stop(&mut self) -> bool {
        drop(self.child.stdin.take());
        match self.events.recv_timeout(CHILD_EXIT_GRACE) {
            Ok(ChildEvent::Finished) => true,
            Ok(ChildEvent::Interrupt) => {
                self.terminate();
                std::process::exit(EXIT_INTERRUPTED);
            }
            Err(_) => false,
        }
    }

    #[cfg(unix)]
    fn terminate(&mut self) {
        let process = rustix::process::Pid::from_child(&self.child);
        let _ = rustix::process::kill_process(process, rustix::process::Signal::TERM);
    }

    #[cfg(not(unix))]
    fn terminate(&mut self) {
        let _ = self.child.kill();
    }

    /// Wait for the end of a process that sent no result in time, and terminate it if it does not end.
    fn end(&mut self) -> io::Result<ExitStatus> {
        let deadline = Instant::now() + CHILD_EXIT_GRACE;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        self.terminate();
        self.child.wait()
    }

    /// Wait for the end of the emulation, and stop it after `wall_limit` seconds. A limit of 0 is no limit. Return the
    /// errors.
    ///
    /// The limit and Ctrl-C have no effect on a report that starts to arrive, so its reader can take any time.
    ///
    /// A process that ends without a result gives an error.
    fn wait(mut self, wall_limit: f64) -> io::Result<Vec<String>> {
        let start = Instant::now();
        let is_finished = loop {
            if wall_limit != 0.0 && wall_limit < start.elapsed().as_secs_f64() {
                log::error!("* Child process timeout reached after {} seconds", wall_limit as i64);
                break self.stop();
            }
            match self.events.recv_timeout(CHILD_POLL_INTERVAL) {
                Ok(ChildEvent::Finished) => break true,
                Ok(ChildEvent::Interrupt) => {
                    log::error!("\n* User exited");
                    break self.stop();
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break false,
            }
        };
        if !is_finished {
            self.end()?;
        }
        let result = self.reader.join().unwrap_or(None);
        let code = get_exit_code(self.child.wait()?);
        if let Some(errors) = result {
            return Ok(errors);
        }
        Ok(vec![format!("emulation process exited with code {code} and sent no report")])
    }
}

/// Get the exit code of a process, or the negative number of the signal that ended it.
fn get_exit_code(status: ExitStatus) -> i32 {
    #[cfg(unix)]
    if let Some(signal) = std::os::unix::process::ExitStatusExt::signal(&status) {
        return -signal;
    }
    status.code().unwrap_or(-1)
}

fn read_config(path: &str) -> Result<SpeakeasyConfig, String> {
    let data = if path.is_empty() {
        json!({})
    } else {
        let data =
            std::fs::read(path).map_err(|error| format!("Cannot read config file: {path}: {error}"))?;
        serde_json::from_slice(&data)
            .map_err(|error| format!("Config file is not valid JSON: {path}: {error}"))?
    };
    SpeakeasyConfig::from_json(data).map_err(|error| error.to_string())
}

/// Check the options, and build the config from the config file, the volumes and the config flags, in this order.
fn make_job(args: Args, matches: &ArgMatches) -> Result<Job, String> {
    let argv = command_line::split_posix(&args.argv).map_err(|error| format!("Invalid --argv: {error}"))?;
    let mut config = read_config(&args.config)?;
    apply_volumes(&mut config, &args.volumes).map_err(|error| error.to_string())?;
    let config = apply_config_args(&config, matches).map_err(|error| error.to_string())?;
    if !argv.is_empty() && config.process.command_line.is_some() {
        let message = "--argv conflicts with process.command_line (--process-command-line): set only one";
        return Err(message.to_owned());
    }
    let target = args.target.as_deref().unwrap_or_default();
    if !Path::new(target).is_file() {
        return Err(format!("Target file not found: {target}"));
    }
    for (flag, path) in [("--output", &args.output), ("--dropped-files-path", &args.dropped_files_path)] {
        if !path.is_empty() {
            validate_output_path(path).map_err(|error| format!("cannot write {flag} {path}: {error}"))?;
        }
    }
    Ok(Job { args, argv, config })
}

/// Run the emulation, and write the report. Return the errors.
fn run_job(job: Job) -> Vec<String> {
    let output = ReportOutput { path: job.args.output.clone() };
    if job.args.gdb && !job.args.no_mp {
        log::info!("--gdb requires --no-mp mode; enabling automatically");
    }
    if !job.args.no_mp && !job.args.gdb {
        // `limits.per_run_time` applies to each run and the queue can hold any number of runs, so only
        // `limits.total_time` bounds all runs.
        let wall_limit = job.config.limits.total_time;
        return EmulationProcess::start(&job, output)
            .and_then(|process| process.wait(wall_limit))
            .unwrap_or_else(|error| vec![format!("cannot run the emulation process: {error}")]);
    }
    // While the program waits for a GDB client, Ctrl-C ends it.
    let exit_event = (!job.args.gdb).then(get_interrupt_event);
    let Outcome { report, mut errors } = emulate_binary(job, exit_event);
    log::info!("* Finished emulating");
    if let Some(report) = report {
        let result = output.write(|output| Ok(serde_json::to_writer(output, &report).map(|()| true)?));
        errors.extend(result.err());
    }
    errors
}

fn write_output(text: &str) -> io::Result<()> {
    let mut output = io::stdout().lock();
    writeln!(output, "{text}")?;
    output.flush()
}

/// Run the program with the command line `args`, which starts with the path of the program. Return its exit code.
pub fn main(args: Vec<String>) -> i32 {
    if std::env::var_os(CHILD_VARIABLE).is_some() {
        return emulate_in_child();
    }
    let mut command = Args::command().args(get_config_args());
    let parsed = command.try_get_matches_from_mut(args).and_then(|matches| {
        let args = Args::from_arg_matches(&matches)?;
        Ok((args, matches))
    });
    let (args, matches) = match parsed {
        Ok(parsed) => parsed,
        Err(error) => {
            // The exit code is the same if nobody reads the message.
            let _ = error.print();
            return error.exit_code();
        }
    };
    setup_logging(args.verbose);
    let errors = if args.dump_default_config {
        let result = write_output(&model_dump_json(&SpeakeasyConfig::default(), Some(4)));
        result.err().map(|error| format!("cannot write the config: {error}")).into_iter().collect()
    } else {
        match make_job(args, &matches) {
            Ok(job) => run_job(job),
            Err(message) => {
                let _ = command.error(ErrorKind::ValueValidation, message).print();
                return EXIT_USAGE;
            }
        }
    };
    if errors.is_empty() {
        return 0;
    }
    log::error!("error: {}", errors.join("; "));
    1
}
