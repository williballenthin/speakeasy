//! The command line program, started as a process.
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use serde_json::Value;

/// A directory that the test removes at its end.
struct Directory(PathBuf);

impl Directory {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("speakeasy-cli-{name}-{}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, data: &[u8]) -> String {
        let path = self.0.join(name);
        fs::write(&path, data).unwrap();
        path.to_str().unwrap().to_owned()
    }

    fn get_path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_speakeasy")).args(args).stdin(Stdio::null()).output().unwrap()
}

fn get_stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

#[track_caller]
fn check_exit(output: &Output, code: i32, message: &str) {
    let stderr = get_stderr(output);
    assert_eq!(output.status.code(), Some(code), "{stderr}");
    assert!(stderr.contains(message), "{stderr}");
}

#[test]
fn a_wrong_argument_is_a_usage_error() {
    let directory = Directory::new("arguments");
    let target = directory.write("sc.bin", b"\xc3");
    let bad_json = directory.write("bad.json", b"{\"limits\": {\n");
    let bad_text = directory.write("bad.txt", b"\x81");
    let directory_path = directory.get_path("");
    let cases: [(&[&str], String); 14] = [
        (&["--raw"], "--arch".into()),
        (&["-V", "/nonexistent:c:\\x"], "Volume host path does not exist: /nonexistent".into()),
        (
            &["-o", "/nonexistent/r.json"],
            "cannot write --output /nonexistent/r.json: directory does not exist".into(),
        ),
        (
            &["--dropped-files-path", "/nonexistent/d.zip"],
            "cannot write --dropped-files-path /nonexistent/d.zip".into(),
        ),
        (
            &["--argv", "x", "--process-command-line", "a.exe"],
            "--argv conflicts with process.command_line".into(),
        ),
        (&["--argv", "unterminated 'quote"], "Invalid --argv: no closing quotation mark".into()),
        (&["-c", &bad_json], format!("Config file is not valid JSON: {bad_json}:")),
        (&["-c", &bad_text], format!("Config file is not valid JSON: {bad_text}:")),
        (&["-c", &directory_path], format!("Cannot read config file: {directory_path}:")),
        (&["--emulate-children"], "--emulate-children".into()),
        (&["--raw-offset", "z"], "--raw-offset".into()),
        (&["--arch"], "--arch".into()),
        (&["--arch", "arm"], "--arch".into()),
        (&["--limits-api-calls", "-1"], "limits.api_calls".into()),
    ];
    for (args, message) in cases {
        for mode in [&[][..], &["--no-mp"]] {
            check_exit(&run(&[&["-t", &target], args, mode].concat()), 2, &message);
        }
    }
}

#[test]
fn the_default_config_is_a_valid_config_file() {
    let output = run(&["--dump-default-config"]);
    assert_eq!(output.status.code(), Some(0));
    let directory = Directory::new("config");
    let config = directory.write("config.json", &output.stdout);
    let target = directory.write("sc.bin", b"\xc3");
    let output = run(&["-t", &target, "--raw", "--arch", "x86", "-c", &config]);
    check_exit(&output, 0, "");
}

#[test]
fn a_flag_changes_a_value_of_the_config_file() {
    let directory = Directory::new("flag");
    let target = directory.write("loop.bin", b"\xeb\xfe");
    let config = directory.write("config.json", br#"{"limits": {"instructions": 100}}"#);
    let args = ["-t", &target, "--raw", "--arch", "X86", "-c", &config];
    for (flags, count) in [(&[][..], 100), (&["--limits-instructions", "50"], 50)] {
        let output = run(&[&args, flags].concat());
        check_exit(&output, 0, "");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["runs"][0]["instruction_count"], count);
    }
}

#[test]
fn the_help_and_the_version_go_to_the_standard_output() {
    for args in [["--help"], ["-h"], ["--version"]] {
        let output = run(&args);
        check_exit(&output, 0, "");
        assert!(output.stderr.is_empty() && !output.stdout.is_empty(), "{args:?}");
    }
}

/// The report goes to the standard output, also when a run failed.
#[test]
fn a_start_offset_is_decimal_or_hexadecimal() {
    let directory = Directory::new("offset");
    // ud2 at offset 10
    let target = directory.write("sc.bin", b"\xc3\xc3\xc3\xc3\xc3\xc3\xc3\xc3\xc3\xc3\x0f\x0b\xc3");
    for mode in [&[][..], &["--no-mp"]] {
        for offset in ["10", "0xa"] {
            let args = ["-t", &target, "--raw", "--arch", "x86", "--raw-offset", offset];
            let output = run(&[&args, mode].concat());
            check_exit(&output, 0, "");
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            let run = &report["runs"][0];
            assert_eq!(run["error"]["type"], "invalid_instruction");
            assert_eq!(run["error"]["pc"], run["start_address"]);
        }
    }
}

#[test]
fn a_run_logs_its_progress_and_writes_the_report_file() {
    let directory = Directory::new("progress");
    let target = directory.write("sc.bin", b"\xc3");
    let [report, dropped] = ["report.json", "dropped.zip"].map(|name| directory.get_path(name));
    let output =
        run(&["-t", &target, "--raw", "--arch", "x86", "-o", &report, "--dropped-files-path", &dropped]);
    check_exit(&output, 0, "No dropped files found");
    check_exit(&output, 0, "Finished emulating");
    assert!(output.stdout.is_empty());
    let report: Value = serde_json::from_slice(&fs::read(report).unwrap()).unwrap();
    assert_eq!(report["runs"].as_array().unwrap().len(), 1);
    assert!(!Path::new(&dropped).exists());
}

#[test]
fn a_load_error_or_a_write_error_gives_exit_code_1() {
    let directory = Directory::new("errors");
    let target = directory.write("text.bin", b"not a PE");
    let shellcode = directory.write("sc.bin", b"\xc3");
    let report = directory.get_path("report.json");
    // The directory exists, but the name is too long.
    let long_path = directory.get_path(&"x".repeat(300));
    for mode in [&[][..], &["--no-mp"]] {
        let output = run(&[&["-t", &target, "-o", &report], mode].concat());
        check_exit(&output, 1, "error: Target file is not a PE");
        assert!(!Path::new(&report).exists());
        let output = run(&[&["-t", &shellcode, "--raw", "--arch", "x86", "-o", &long_path], mode].concat());
        check_exit(&output, 1, "error: failed to write the report:");
    }
}

#[test]
fn the_time_limit_of_a_run_ends_an_endless_loop() {
    let directory = Directory::new("limit");
    let target = directory.write("loop.bin", b"\xeb\xfe");
    for mode in [&[][..], &["--no-mp"]] {
        let args = ["-t", &target, "--raw", "--arch", "x86", "--limits-per-run-time", "0.5"];
        let output = run(&[&args, mode].concat());
        check_exit(&output, 0, "");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["runs"][0]["error"]["type"], "per_run_time_limit");
    }
}

#[cfg(unix)]
#[test]
fn an_interrupt_stops_the_emulation_and_the_program_writes_the_report() {
    use std::io::{BufRead, BufReader, Read};

    let directory = Directory::new("interrupt");
    let target = directory.write("loop.bin", b"\xeb\xfe");
    for mode in [&[][..], &["--no-mp"]] {
        let args = ["-t", &target, "--raw", "--arch", "x86", "--limits-per-run-time", "0"];
        let mut process = Command::new(env!("CARGO_BIN_EXE_speakeasy"))
            .args([&args, mode].concat())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut log = BufReader::new(process.stderr.take().unwrap());
        let mut line = String::new();
        while line != "* exec: shellcode\n" {
            line.clear();
            assert_ne!(log.read_line(&mut line).unwrap(), 0);
        }
        let pid = rustix::process::Pid::from_child(&process);
        rustix::process::kill_process(pid, rustix::process::Signal::INT).unwrap();
        std::io::copy(&mut log, &mut std::io::sink()).unwrap();
        let mut report = Vec::new();
        process.stdout.take().unwrap().read_to_end(&mut report).unwrap();
        assert_eq!(process.wait().unwrap().code(), Some(0));
        let report: Value = serde_json::from_slice(&report).unwrap();
        assert_eq!(report["runs"][0]["type"], "shellcode");
    }
}

#[cfg(unix)]
#[test]
fn an_interrupt_does_not_cut_a_report_that_is_on_its_way() {
    use std::io::{BufRead, BufReader, Read};

    let directory = Directory::new("slow-reader");
    let mut state = 1u32;
    let noise = std::iter::repeat_with(|| {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        state.to_le_bytes()
    });
    // The report has this data, so it does not fit into the buffers between the processes.
    let code: Vec<u8> = [0xC3].into_iter().chain(noise.take(1 << 20).flatten()).collect();
    let target = directory.write("big.bin", &code);
    let mut process = Command::new(env!("CARGO_BIN_EXE_speakeasy"))
        .args(["-t", &target, "--raw", "--arch", "x86", "--no-memory-strings"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut log = BufReader::new(process.stderr.take().unwrap()).lines();
    assert!(log.any(|line| line.unwrap() == "* Finished emulating"));
    for _ in 0..2 {
        let pid = rustix::process::Pid::from_child(&process);
        rustix::process::kill_process(pid, rustix::process::Signal::INT).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let mut report = Vec::new();
    process.stdout.take().unwrap().read_to_end(&mut report).unwrap();
    assert_eq!(process.wait().unwrap().code(), Some(0));
    let report: Value = serde_json::from_slice(&report).unwrap();
    assert_eq!(report["runs"][0]["type"], "shellcode");
}

#[cfg(target_os = "linux")]
#[test]
fn a_full_device_is_a_write_error() {
    let directory = Directory::new("full");
    let target = directory.write("sc.bin", b"\xc3");
    let output = run(&["-t", &target, "--raw", "--arch", "x86", "-o", "/dev/full"]);
    check_exit(&output, 1, "error: failed to write the report: No space left on device");
}

#[test]
fn the_log_gives_the_free_port_of_the_gdb_server() {
    use std::io::{BufRead, BufReader, Read, Write};

    let directory = Directory::new("gdb-port");
    let target = directory.write("ret.bin", b"\xc3");
    let mut process = Command::new(env!("CARGO_BIN_EXE_speakeasy"))
        .args(["-t", &target, "--raw", "--arch", "x86", "--gdb", "--gdb-port", "0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let log = BufReader::new(process.stderr.take().unwrap());
    let address = log
        .lines()
        .find_map(|line| line.unwrap().split_once("listening on ").map(|(_, rest)| rest.to_owned()))
        .expect("the log has no address");
    let mut client = std::net::TcpStream::connect(address.split(',').next().unwrap()).unwrap();
    client.write_all(b"$?#3f").unwrap();
    let mut reply = [0; 5];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"+$T05");
    process.kill().unwrap();
    process.wait().unwrap();
}
