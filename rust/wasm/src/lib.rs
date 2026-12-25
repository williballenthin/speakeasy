//! The interface of the WebAssembly module. `run.mjs` is an example of a caller.
//!
//! The caller writes the program and the options into buffers of `allocate`, and calls `emulate`. One instance of the
//! module emulates one program.
#![cfg(target_family = "wasm")]
use log::{LevelFilter, Log, Metadata, Record};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use speakeasy::{
    config::SpeakeasyConfig,
    errors::Result,
    report::Report,
    speakeasy::{DEFAULT_STACK_COMMIT, Speakeasy, SpeakeasyOptions},
    util::command_line,
};

#[link(wasm_import_module = "speakeasy")]
unsafe extern "C" {
    /// Give the caller a log message, as UTF-8.
    #[link_name = "log"]
    fn send_log(message: *const u8, length: usize);
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Options {
    /// The file name of the program that the guest sees.
    filename: String,
    /// The command line arguments of the guest, as one string.
    #[serde(default)]
    argv: String,
    /// The architecture of shellcode. The program is a PE file if there is none.
    arch: Option<String>,
    #[serde(default = "get_empty_object")]
    config: Value,
}

/// The report can exist also if the emulation failed.
#[derive(Default, Serialize)]
struct Outcome {
    report: Option<Report>,
    errors: Vec<String>,
}

struct Logger;

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.target().split("::").next() == Some("speakeasy")
    }

    fn log(&self, record: &Record) {
        if self.enabled(record.metadata()) {
            let message = record.args().to_string();
            // Safety: the caller only reads the message, during the call.
            unsafe { send_log(message.as_ptr(), message.len()) };
        }
    }

    fn flush(&self) {}
}

fn get_empty_object() -> Value {
    json!({})
}

fn run(speakeasy: &mut Speakeasy, options: &Options, program: Vec<u8>) -> Result<()> {
    let filename = Some(options.filename.as_str());
    if let Some(arch) = &options.arch {
        let address = speakeasy.load_shellcode(None, arch.as_str(), Some(program), filename)?;
        return speakeasy.run_shellcode(address, DEFAULT_STACK_COMMIT, 0);
    }
    let module = speakeasy.load_module(None, Some(program), filename)?;
    speakeasy.run_module(&module, None)
}

fn emulate_program(program: Vec<u8>, options: &[u8]) -> Result<Outcome, String> {
    let options: Options = serde_json::from_slice(options).map_err(|error| error.to_string())?;
    let argv =
        command_line::split_posix(&options.argv).map_err(|error| format!("Invalid arguments: {error}"))?;
    let config = SpeakeasyConfig::from_json(options.config.clone()).map_err(|error| error.to_string())?;
    let mut speakeasy = Speakeasy::new(SpeakeasyOptions { config, argv, ..Default::default() })
        .map_err(|error| error.to_string())?;
    let mut outcome = Outcome::default();
    if let Err(error) = run(&mut speakeasy, &options, program) {
        outcome.errors.push(error.to_string());
    }
    if speakeasy.has_emulator() {
        match speakeasy.get_report() {
            Ok(report) => outcome.report = Some(report),
            Err(error) => outcome.errors.push(format!("failed to build the report: {error}")),
        }
    }
    // The caller drops the instance with its memory.
    std::mem::forget(speakeasy);
    Ok(outcome)
}

/// Get a buffer for an argument of `emulate`.
#[unsafe(no_mangle)]
pub extern "C" fn allocate(size: usize) -> *mut u8 {
    Box::into_raw(vec![0; size].into_boxed_slice()).cast()
}

/// Take a buffer of `allocate`.
///
/// # Safety
/// `data` is the result of `allocate(size)`, and nothing uses it later.
unsafe fn take_buffer(data: *mut u8, size: usize) -> Vec<u8> {
    unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(data, size)) }.into_vec()
}

/// Emulate a program. Return the address of the `Outcome` as JSON in the upper 32 bits, and its size in the lower 32 bits.
///
/// # Safety
/// Both buffers come from `allocate` with these sizes. The function frees them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn emulate(
    program: *mut u8,
    program_size: usize,
    options: *mut u8,
    options_size: usize,
) -> u64 {
    let _ = log::set_logger(&Logger);
    log::set_max_level(LevelFilter::Info);
    // Safety: the caller gives buffers of `allocate`.
    let (program, options) =
        unsafe { (take_buffer(program, program_size), take_buffer(options, options_size)) };
    let outcome = emulate_program(program, &options)
        .unwrap_or_else(|error| Outcome { report: None, errors: vec![error] });
    let text = serde_json::to_vec(&outcome).expect("a report has a JSON form").leak();
    (text.as_ptr() as u64) << 32 | text.len() as u64
}
