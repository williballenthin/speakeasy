//! The command line.
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    path::{Component, Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel},
    time::{Duration, Instant},
};

use num_bigint::BigInt;
use num_traits::ToPrimitive;
use serde::{Deserialize, Serialize};

use crate::{
    cli_config::{
        CliKind, ConfigCliArgs, ConfigCliFieldSpec, add_cli_value, get_active_config,
        get_config_cli_arguments, get_config_cli_field_specs,
    },
    config::render_default_config,
    errors::Result,
    log_render::setup_logging,
    pyutil::{
        Value,
        argparse::{Action, Argument, ArgumentParser, Exit, Match},
        json, parse_int, parse_int_with_prefix, posixpath, repr_str, shlex,
    },
    speakeasy::{
        ConfigSource, DEFAULT_STACK_COMMIT, Speakeasy, SpeakeasyOptions, describe_errno, describe_io_error,
    },
    version::VERSION,
    windows::winemu::ExitEvent,
};

/// Set for the process that runs the emulation, see `emulate_in_child`.
const CHILD_VARIABLE: &str = "SPEAKEASY_EMULATION_PROCESS";
const CHILD_EXIT_GRACE: Duration = Duration::from_secs(5);
const CHILD_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// The exit code of a shell for a program that Ctrl-C stopped.
const EXIT_INTERRUPTED: i32 = 130;

const ARCHITECTURES: [&str; 3] = ["x86", "x64", "amd64"];

/// The report and the error of an emulation.
type EmulationResult = (Option<String>, Option<String>);

/// The options of the command line without the config flags.
#[derive(Clone, Debug)]
struct Args {
    target: String,
    output: String,
    argv: String,
    config: String,
    dump_default_config: bool,
    do_raw: bool,
    raw_offset: u64,
    entry_point: Option<u64>,
    arch: String,
    dropped_files_path: String,
    no_mp: bool,
    verbose: bool,
    gdb: bool,
    gdb_host: String,
    gdb_port: BigInt,
    volumes: Vec<String>,
    no_auto_mount: bool,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            target: String::new(),
            output: String::new(),
            argv: String::new(),
            config: String::new(),
            dump_default_config: false,
            do_raw: false,
            raw_offset: 0,
            entry_point: None,
            arch: String::new(),
            dropped_files_path: String::new(),
            no_mp: false,
            verbose: false,
            gdb: false,
            gdb_host: "127.0.0.1".to_owned(),
            gdb_port: 1234.into(),
            volumes: Vec::new(),
            no_auto_mount: false,
        }
    }
}

/// One emulation. The parent process sends it to the child process as JSON.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Job {
    target: String,
    /// The config as JSON.
    config: String,
    argv: Vec<String>,
    do_raw: bool,
    arch: String,
    dropped_files_path: String,
    raw_offset: u64,
    entry_point: Option<u64>,
    auto_mount: bool,
    verbose: bool,
    gdb_host: String,
    gdb_port: Option<u16>,
}

fn get_arguments() -> Vec<Argument> {
    use Action::{Flag, Help, Store, Version};
    let argument = Argument::new;
    vec![
        argument(&["-h", "--help"], Help, "", "Show this help message and exit"),
        argument(&["-t", "--target"], Store, "PATH", "Path of the input file"),
        argument(
            &["-o", "--output"],
            Store,
            "PATH",
            "Path of the report file (default: write the report to stdout)",
        ),
        argument(
            &["--argv"],
            Store,
            "ARGS",
            "Command line arguments of the emulated process, as one quoted string \
             (e.g. --argv=\"-log -path 'C:\\\\path with spaces\\\\'\")",
        ),
        argument(&["-c", "--config"], Store, "PATH", "Path of a JSON config file"),
        argument(&["--dump-default-config"], Flag, "", "Print the default config as JSON and exit"),
        argument(&["--raw"], Flag, "", "Emulate the input as shellcode, without PE parsing"),
        argument(
            &["--raw-offset"],
            Store,
            "OFFSET",
            "Offset in the shellcode at which emulation starts: decimal, or hex with 0x",
        ),
        argument(
            &["--entry-point"],
            Store,
            "RVA",
            "RVA at which emulation starts, in place of the entry point of the PE: decimal, or hex with 0x. \
             Applies only to PE input.",
        ),
        argument(
            &["--arch"],
            Store,
            &format!("{{{}}}", ARCHITECTURES.join(",")),
            "Architecture of the shellcode. Required with --raw.",
        ),
        argument(
            &["--dropped-files-path"],
            Store,
            "PATH",
            "Path of a zip archive for the files that the sample writes, with a speakeasy_manifest.json",
        ),
        argument(
            &["--no-mp"],
            Flag,
            "",
            "Run the emulation in the current process, in place of a child process",
        ),
        argument(&["-v", "--verbose"], Flag, "", "Enable verbose (DEBUG) logging"),
        argument(
            &["--gdb"],
            Flag,
            "",
            "Start a GDB server and wait for a client before the first instruction. Implies --no-mp.",
        ),
        argument(
            &["--gdb-host"],
            Store,
            "HOST",
            "Address on which the GDB server listens (default: 127.0.0.1)",
        ),
        argument(&["--gdb-port"], Store, "PORT", "Port on which the GDB server listens (default: 1234)"),
        argument(
            &["-V", "--volume"],
            Store,
            "HOST:GUEST",
            "Map a host path into the emulated file system (host_path:guest_path). Can be given more than once.",
        ),
        argument(
            &["--no-auto-mount"],
            Flag,
            "",
            "Do not mount the files of the directory of the input into the emulated current directory",
        ),
        argument(&["--version"], Version, "", "Show the version and exit"),
    ]
}

/// Parse a number with the base of its prefix. A negative number wraps, as an address does.
fn parse_offset(text: &str) -> Result<u64, String> {
    let value =
        parse_int_with_prefix(text).map_err(|_| format!("invalid <lambda> value: {}", repr_str(text)))?;
    let modulus = BigInt::from(1u128 << 64);
    let wrapped = ((value % &modulus) + &modulus) % &modulus;
    Ok(wrapped.to_u64().unwrap_or_default())
}

impl Args {
    /// Store the value of an option. The error is the message about the value.
    fn store(&mut self, option: &str, value: &str) -> Result<(), String> {
        match option {
            "--target" => self.target = value.to_owned(),
            "--output" => self.output = value.to_owned(),
            "--argv" => self.argv = value.to_owned(),
            "--config" => self.config = value.to_owned(),
            "--dump-default-config" => self.dump_default_config = true,
            "--raw" => self.do_raw = true,
            "--raw-offset" => self.raw_offset = parse_offset(value)?,
            "--entry-point" => self.entry_point = Some(parse_offset(value)?),
            "--arch" => {
                let arch = value.to_lowercase();
                if !ARCHITECTURES.contains(&arch.as_str()) {
                    let choices = ARCHITECTURES.map(repr_str).join(", ");
                    return Err(format!("invalid choice: {} (choose from {choices})", repr_str(&arch)));
                }
                self.arch = arch;
            }
            "--dropped-files-path" => self.dropped_files_path = value.to_owned(),
            "--no-mp" => self.no_mp = true,
            "--verbose" => self.verbose = true,
            "--gdb" => self.gdb = true,
            "--gdb-host" => self.gdb_host = value.to_owned(),
            "--gdb-port" => {
                self.gdb_port =
                    parse_int(value, 10).map_err(|_| format!("invalid int value: {}", repr_str(value)))?;
            }
            "--volume" => self.volumes.push(value.to_owned()),
            "--no-auto-mount" => self.no_auto_mount = true,
            _ => unreachable!("the definitions have no other option"),
        }
        Ok(())
    }
}

fn describe_error(error: &dyn std::error::Error) -> String {
    let text = error.to_string();
    if text.is_empty() { format!("{error:?}") } else { text }
}

fn add_error(error: Option<String>, message: String) -> String {
    match error {
        Some(error) if !error.is_empty() => format!("{error}; {message}"),
        _ => message,
    }
}

fn emulate_binary(job: Job, config: ConfigSource, exit_event: Option<ExitEvent>) -> EmulationResult {
    let options = SpeakeasyOptions {
        config,
        argv: job.argv,
        exit_event,
        gdb_port: job.gdb_port,
        gdb_host: job.gdb_host,
        auto_mount: job.auto_mount,
        ..Default::default()
    };
    let mut speakeasy = match Speakeasy::new(options) {
        Ok(speakeasy) => speakeasy,
        Err(error) => {
            log::debug!("emulation failed\n{error:?}");
            return (None, Some(describe_error(&error)));
        }
    };
    let result = if job.do_raw {
        speakeasy
            .load_shellcode(Some(&job.target), job.arch.as_str(), None, None)
            .and_then(|address| speakeasy.run_shellcode(address, DEFAULT_STACK_COMMIT, job.raw_offset))
    } else {
        speakeasy
            .load_module(Some(&job.target), None, None)
            .and_then(|module| speakeasy.run_module(&module, job.entry_point))
    };
    let mut error = result.err().map(|error| {
        log::debug!("emulation failed\n{error:?}");
        describe_error(&error)
    });
    if !speakeasy.has_emulator() {
        return (None, error);
    }
    let report = match speakeasy.get_json_report() {
        Ok(report) => Some(report),
        Err(report_error) => {
            log::debug!("report generation failed\n{report_error:?}");
            let message = || format!("failed to build the report: {}", describe_error(&report_error));
            error = error.or_else(|| Some(message()));
            None
        }
    };
    if !job.dropped_files_path.is_empty()
        && let Err(message) = save_dropped_files(&mut speakeasy, &job.dropped_files_path)
    {
        log::debug!("dropped files archive failed\n{message}");
        error = Some(add_error(error, format!("failed to write the dropped files archive: {message}")));
    }
    (report, error)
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

fn save_dropped_files(speakeasy: &mut Speakeasy, path: &str) -> Result<(), String> {
    let data = speakeasy.create_file_archive().map_err(|error| describe_error(&error))?;
    if data.is_empty() {
        log::info!("* No dropped files found");
        return Ok(());
    }
    log::info!("* Saving dropped files archive to {path}");
    write_file(path, &data)
}

/// Create or replace a file. The error is its message for the user.
fn write_file(path: &str, data: &[u8]) -> Result<(), String> {
    let mut file = std::fs::File::create(path).map_err(|error| describe_io_error(&error, path))?;
    file.write_all(data).map_err(|error| describe_errno(&error))
}

/// Check that the program can create or replace the file at `path`, so that a bad path fails before the emulation.
fn validate_output_path(path: &str) -> Result<(), String> {
    if Path::new(path).is_dir() {
        return Err("path is a directory".to_owned());
    }
    let directory = get_directory(path);
    if !directory.is_dir() {
        return Err(format!("directory does not exist: {}", directory.display()));
    }
    if !is_writable(&directory) || (Path::new(path).exists() && !is_writable(Path::new(path))) {
        return Err("permission denied".to_owned());
    }
    Ok(())
}

/// Get the absolute directory of a file. A `..` component removes the component before it, also if that is a link.
fn get_directory(path: &str) -> PathBuf {
    let mut absolute = PathBuf::new();
    for component in std::env::current_dir().unwrap_or_default().join(path).components() {
        match component {
            Component::ParentDir => {
                absolute.pop();
            }
            component => absolute.push(component),
        }
    }
    absolute.pop();
    absolute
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
    setup_logging(job.verbose);
    let Ok(config) = json::loads(&job.config) else { return 1 };
    let exit_event = ExitEvent::default();
    let event = exit_event.clone();
    std::thread::spawn(move || {
        let _ = io::copy(&mut input, &mut io::sink());
        event.set();
    });
    let result = emulate_binary(job, ConfigSource::Dict(config), Some(exit_event));
    let written = serde_json::to_writer(io::stdout().lock(), &result);
    i32::from(written.is_err())
}

enum ChildEvent {
    /// The result, or `None` if the child ended without a result.
    Result(Option<EmulationResult>),
    Interrupt,
}

/// The process that runs the emulation.
struct EmulationProcess {
    child: Child,
    events: Receiver<ChildEvent>,
}

impl EmulationProcess {
    fn start(job: &Job) -> io::Result<Self> {
        let (sender, events) = channel();
        Self::forward_interrupts(sender.clone());
        let mut child = Command::new(std::env::current_exe()?)
            .env(CHILD_VARIABLE, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut output = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
        std::thread::spawn(move || {
            let mut data = Vec::new();
            let result = output.read_to_end(&mut data).ok().and_then(|_| serde_json::from_slice(&data).ok());
            let _ = sender.send(ChildEvent::Result(result));
        });
        let mut text = serde_json::to_string(job)?;
        text.push('\n');
        if let Some(input) = &mut child.stdin {
            // A child that ended early gives no result, so the wait reports it.
            let _ = input.write_all(text.as_bytes()).and_then(|()| input.flush());
        }
        Ok(Self { child, events })
    }

    fn forward_interrupts(sender: Sender<ChildEvent>) {
        let _ = ctrlc::set_handler(move || {
            let _ = sender.send(ChildEvent::Interrupt);
        });
    }

    /// Ask the emulation to stop, and wait for its result. A second Ctrl-C ends the program.
    fn stop(&mut self) -> Option<EmulationResult> {
        drop(self.child.stdin.take());
        match self.events.recv_timeout(CHILD_EXIT_GRACE) {
            Ok(ChildEvent::Result(result)) => result,
            Ok(ChildEvent::Interrupt) => {
                self.terminate();
                std::process::exit(EXIT_INTERRUPTED);
            }
            Err(_) => None,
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

    /// Wait for the end of a process that sent no result, and terminate it if it does not end.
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

    /// Wait for the result of the emulation, and stop it after `wall_limit` seconds. A limit of 0 is no limit.
    ///
    /// A process that ends without a result gives an error.
    fn wait(mut self, wall_limit: f64) -> io::Result<EmulationResult> {
        let start = Instant::now();
        let result = loop {
            if wall_limit != 0.0 && wall_limit < start.elapsed().as_secs_f64() {
                log::error!("* Child process timeout reached after {} seconds", wall_limit as i64);
                break self.stop();
            }
            match self.events.recv_timeout(CHILD_POLL_INTERVAL) {
                Ok(ChildEvent::Result(result)) => break result,
                Ok(ChildEvent::Interrupt) => {
                    log::error!("\n* User exited");
                    break self.stop();
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break None,
            }
        };
        if let Some(result) = result {
            self.child.wait()?;
            return Ok(result);
        }
        let code = get_exit_code(self.end()?);
        Ok((None, Some(format!("emulation process exited with code {code} and sent no report"))))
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

/// Read the config file. The error is the message for the user.
fn read_config(path: &str) -> Result<Value, String> {
    if Path::new(path).is_dir() {
        return Err(format!("Config file is a directory: {path}"));
    }
    if !Path::new(path).is_file() {
        return Err(format!("Config file not found: {path}"));
    }
    let to_error = |error: String| format!("Cannot read config file: {path}: {error}");
    let data = std::fs::read(path).map_err(|error| to_error(describe_io_error(&error, path)))?;
    let text = String::from_utf8(data).map_err(|error| to_error(describe_utf8_error(&error)))?;
    json::loads(&text.replace("\r\n", "\n").replace('\r', "\n")).map_err(|error| {
        format!(
            "Config file is not valid JSON: {path}: line {} column {}: {}",
            error.lineno, error.colno, error.msg
        )
    })
}

fn describe_utf8_error(error: &std::string::FromUtf8Error) -> String {
    let start = error.utf8_error().valid_up_to();
    let data = &error.as_bytes()[start..];
    let is_start_byte = matches!(data[0], 0xC2..=0xF4);
    let (size, reason) = match error.utf8_error().error_len() {
        None => (data.len(), "unexpected end of data"),
        Some(size) if is_start_byte => (size, "invalid continuation byte"),
        Some(size) => (size, "invalid start byte"),
    };
    if size == 1 {
        format!("'utf-8' codec can't decode byte 0x{:02x} in position {start}: {reason}", data[0])
    } else {
        format!("'utf-8' codec can't decode bytes in position {start}-{}: {reason}", start + size - 1)
    }
}

/// The reason why the program ends before the emulation.
enum RunError {
    /// The command line is not valid.
    Usage(String),
    /// The write of the report to standard output failed.
    Output(io::Error),
}

impl From<String> for RunError {
    fn from(message: String) -> Self {
        Self::Usage(message)
    }
}

fn write_output(text: &str) -> io::Result<()> {
    let mut output = io::stdout().lock();
    output.write_all(text.as_bytes())?;
    output.flush()
}

/// Run the emulation, and write the report. Return the error of the emulation.
fn run_main(
    args: Args,
    config_args: &ConfigCliArgs,
    specs: &[ConfigCliFieldSpec],
) -> Result<Option<String>, RunError> {
    let argv = shlex::split(&args.argv).map_err(|error| format!("Invalid --argv: {error}"))?;
    setup_logging(args.verbose);

    let is_in_process = args.no_mp || args.gdb;
    if args.gdb && !args.no_mp {
        log::info!("--gdb requires --no-mp mode; enabling automatically");
    }
    let user_config =
        if args.config.is_empty() { Value::Dict(Default::default()) } else { read_config(&args.config)? };
    if args.do_raw && args.arch.is_empty() {
        return Err("--raw needs --arch".to_owned().into());
    }
    let config = get_active_config(&user_config, &args.volumes, config_args, specs)
        .map_err(|error| format!("Invalid active configuration: {error}"))?;
    if !argv.is_empty() && config.process.command_line.is_some() {
        let message = "--argv conflicts with process.command_line (--process-command-line): set only one";
        return Err(message.to_owned().into());
    }
    // `limits.per_run_time` applies to each run and the queue can hold any number of runs, so only `limits.total_time`
    // bounds all runs.
    let wall_limit = config.limits.total_time;

    if !args.target.is_empty() && !Path::new(&args.target).is_file() {
        return Err(format!("Target file not found: {}", args.target).into());
    }
    if args.target.is_empty() {
        return Err("No target file supplied".to_owned().into());
    }
    for (flag, path) in [("--output", &args.output), ("--dropped-files-path", &args.dropped_files_path)] {
        if !path.is_empty() {
            validate_output_path(path).map_err(|error| format!("cannot write {flag} {path}: {error}"))?;
        }
    }

    let gdb_port = match (args.gdb, args.gdb_port.to_u16()) {
        (false, _) => None,
        (true, Some(port)) => Some(port),
        (true, None) => return Ok(Some("bind(): port must be 0-65535.".to_owned())),
    };
    let job = Job {
        target: args.target,
        config: json::dumps(&config.model_dump_json(), None, false),
        argv,
        do_raw: args.do_raw,
        arch: args.arch,
        dropped_files_path: args.dropped_files_path,
        raw_offset: args.raw_offset,
        entry_point: args.entry_point,
        auto_mount: !args.no_auto_mount,
        verbose: args.verbose,
        gdb_host: args.gdb_host,
        gdb_port,
    };
    let (report, mut error) = if is_in_process {
        // While the program waits for a GDB client, Ctrl-C ends it.
        let exit_event = job.gdb_port.is_none().then(get_interrupt_event);
        emulate_binary(job, config.into(), exit_event)
    } else {
        let result = EmulationProcess::start(&job).and_then(|process| process.wait(wall_limit));
        result.unwrap_or_else(|error| (None, Some(format!("cannot run the emulation process: {error}"))))
    };

    log::info!("* Finished emulating");
    if let Some(report) = report {
        if args.output.is_empty() {
            write_output(&format!("{report}\n")).map_err(RunError::Output)?;
        } else {
            log::info!("* Saving emulation report to {}", args.output);
            if let Err(message) = write_file(&args.output, report.as_bytes()) {
                log::debug!("report write failed\n{message}");
                error = Some(add_error(error, format!("failed to write the report: {message}")));
            }
        }
    }
    Ok(error)
}

/// Get the width of the terminal for the help: the variable `COLUMNS`, or else the terminal of standard output.
fn get_help_columns() -> usize {
    let columns = std::env::var("COLUMNS").ok().and_then(|text| parse_int(&text, 10).ok()?.to_usize());
    columns
        .filter(|columns| *columns > 0)
        .or_else(|| Some(terminal_size::terminal_size_of(io::stdout())?.0.0.into()))
        .filter(|columns| *columns > 0)
        .unwrap_or(80)
}

/// Run the program with the command line `args`, which starts with the path of the program. Return its exit code.
pub fn main(args: Vec<String>) -> i32 {
    if std::env::var_os(CHILD_VARIABLE).is_some() {
        return emulate_in_child();
    }
    let specs = get_config_cli_field_specs(None);
    let mut arguments = get_arguments();
    let first_config_argument = arguments.len();
    for (argument, spec) in get_config_cli_arguments(&specs).into_iter().zip(&specs) {
        let action = if spec.kind == CliKind::Bool { Action::BooleanOptional } else { Action::Store };
        arguments.push(Argument {
            option_strings: argument.option_strings,
            action,
            metavar: argument.metavar.unwrap_or_default(),
            help: argument.help,
        });
    }
    let program = args.first().map_or("speakeasy", |path| posixpath::basename(path));
    let parser = ArgumentParser {
        prog: program.to_owned(),
        description: "Emulate a Windows binary with speakeasy".to_owned(),
        version: format!("speakeasy {VERSION}"),
        arguments,
        columns: get_help_columns(),
    };

    let mut options = Args::default();
    let mut config_args = ConfigCliArgs::default();
    let store = |found: Match| match found.index.checked_sub(first_config_argument) {
        Some(index) => {
            let is_enabled = !found.option.starts_with("--no-");
            add_cli_value(&mut config_args, &specs[index], found.value, is_enabled)
        }
        None => {
            let name = parser.arguments[found.index].option_strings.last().map_or("", String::as_str);
            options.store(name, found.value.unwrap_or_default())
        }
    };
    let print_error = |message: &str| {
        // The exit code is the same if nobody reads the message.
        let _ = io::stderr().write_all(parser.render_error(message).as_bytes());
        2
    };
    match parser.parse_args(args.get(1..).unwrap_or_default(), store) {
        Ok(()) => {}
        Err(Exit::Output(text)) => {
            let _ = write_output(&text);
            return 0;
        }
        Err(Exit::Error(message)) => return print_error(&message),
    }

    let result = if options.dump_default_config {
        write_output(&format!("{}\n", render_default_config())).map(|()| None).map_err(RunError::Output)
    } else {
        run_main(options, &config_args, &specs)
    };
    match result {
        Ok(None) => 0,
        Ok(Some(error)) => {
            log::error!("error: {error}");
            1
        }
        Err(RunError::Usage(message)) => print_error(&message),
        Err(RunError::Output(error)) => {
            if error.kind() != io::ErrorKind::BrokenPipe {
                let _ = writeln!(io::stderr(), "error: cannot write the output: {error}");
            }
            1
        }
    }
}
