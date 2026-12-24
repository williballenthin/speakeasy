//! Run the operations of `fixtures.json`, which `generate.py` writes with the Python version, and compare the results
//! and the recorded events.
use std::rc::Rc;

use serde_json::{Value, json};
use speakeasy::config::SpeakeasyConfig;
use speakeasy::errors::Result;
use speakeasy::profiler::Run;
use speakeasy::shared::Shared;
use speakeasy::windows::objman::{Process, ProcessOptions};
use speakeasy::windows::winemu::{EmulatorOptions, WindowsEmulator};

mod crypto;
mod files;
mod gui;
mod network;
mod registry;

/// The arguments of an operation.
pub struct Args<'a>(&'a [Value]);

impl Args<'_> {
    pub fn text(&self, index: usize) -> &str {
        self.0[index].as_str().unwrap()
    }

    pub fn optional_text(&self, index: usize) -> Option<String> {
        self.0[index].as_str().map(str::to_string)
    }

    pub fn number(&self, index: usize) -> u64 {
        self.0[index].as_u64().unwrap()
    }

    pub fn signed(&self, index: usize) -> i64 {
        self.0[index].as_i64().unwrap()
    }

    pub fn flag(&self, index: usize) -> bool {
        self.0[index].as_bool().unwrap()
    }

    pub fn bytes(&self, index: usize) -> Vec<u8> {
        parse_hex(self.text(index))
    }

    pub fn value(&self, index: usize) -> &Value {
        &self.0[index]
    }
}

pub fn parse_hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

pub fn to_hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn run_mixed(emu: &mut WindowsEmulator, op: &str, args: Args) -> Value {
    if op == "drive" {
        let drive = emu.driveman.get_drive(args.text(0), args.text(1)).map(|drive| drive.root_path.clone());
        let letters: String = emu.driveman.drive_letters.iter().collect();
        return json!([drive, emu.driveman.get_drive_type(args.text(0)), letters]);
    }
    let (status, data) = emu.ioman.dev_ioctl(args.number(0) as usize, args.text(1), 0x560000, b"");
    json!([status, to_hex(&data)])
}

/// Create the machine, with a process if `process_path` is given.
fn make_emulator(
    config: SpeakeasyConfig,
    arch: u32,
    process_path: Option<&str>,
) -> Result<Box<WindowsEmulator>> {
    let mut emu = WindowsEmulator::new(Rc::new(config), arch, false, EmulatorOptions::default())?;
    if let Some(path) = process_path {
        let process = Process::new(&mut emu, ProcessOptions { path, ..Default::default() })?;
        emu.set_current_process(&process);
        emu.fileman.add_existing_file("C:\\Sample.exe", b"MZ".to_vec());
    }
    Ok(emu)
}

/// Run one scenario and return the operations with another result.
fn run_scenario(run: &Value) -> Vec<String> {
    let config = SpeakeasyConfig::model_validate(&run["config"].clone().into()).unwrap();
    let mut emu = match make_emulator(config, run["arch"].as_u64().unwrap() as u32, run["process"].as_str()) {
        Ok(emu) => emu,
        Err(error) if error.to_string() == run["error"] => return Vec::new(),
        Err(error) => return vec![format!("{error} for {}", run["error"])],
    };
    if run["error"].is_string() {
        return vec![format!("no error for {}", run["error"])];
    }
    let name = run["name"].as_str().unwrap();
    let mut crypto = crypto::State::default();
    if name == "registry" {
        registry::set_up(&mut emu, run["setup"].as_bool().unwrap());
    }
    let mut differences = Vec::new();
    for step in run["steps"].as_array().unwrap() {
        let op = step[0][0].as_str().unwrap();
        let args = Args(&step[0].as_array().unwrap()[1..]);
        let current_run = Shared::new(Run::new());
        emu.curr_run = Some(current_run.clone());
        let result: Result<Value> = match name {
            "files" => files::run(&mut emu, op, args),
            "registry" => registry::run(&mut emu, op, args),
            "network" => network::run(&mut emu, op, args),
            "crypto" => Ok(crypto.run(&mut emu, op, args)),
            "gui" => Ok(gui::run(&mut emu, op, args)),
            _ => Ok(run_mixed(&mut emu, op, args)),
        };
        let result = match result {
            Ok(value) => json!({"ok": value}),
            Err(error) => json!({"error": error.to_string()}),
        };
        let events = json!(current_run.borrow().events);
        if result != step[1] || events != step[2] {
            let expected = format!("{} {}", step[1], step[2]);
            differences
                .push(format!("{name} {}\n  expected {expected}\n  actual   {result} {events}", step[0]));
        }
    }
    differences
}

#[test]
fn managers_give_the_same_results_and_events() {
    let runs: Vec<Value> = serde_json::from_str(include_str!("fixtures.json")).unwrap();
    let differences: Vec<String> = runs.iter().flat_map(run_scenario).collect();
    let first: Vec<_> = differences.iter().take(20).cloned().collect();
    assert!(differences.is_empty(), "{} differences:\n{}", differences.len(), first.join("\n\n"));
}
