//! Run the programs of `tests/bins`, and compare the reports with `reports.json.gz`, the reports of the Python version.
//! `generate.py` writes this file.
use std::io::Read;

use base64::Engine;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use speakeasy::{
    config::SpeakeasyConfig,
    speakeasy::{Speakeasy, SpeakeasyOptions},
};

#[path = "../common/fixtures.rs"]
mod fixtures;

/// Get the size of a payload. Its key is the SHA-256 of its content.
fn get_payload_size(key: &str, payload: &Value) -> usize {
    assert_eq!((&payload["compression"], &payload["encoding"]), (&json!("zlib"), &json!("base64")));
    let data = base64::prelude::BASE64_STANDARD.decode(payload["data"].as_str().unwrap()).unwrap();
    let mut content = Vec::new();
    flate2::read::ZlibDecoder::new(&data[..]).read_to_end(&mut content).unwrap();
    assert_eq!(payload["size"], content.len());
    assert_eq!(key, format!("{:x}", Sha256::digest(&content)));
    content.len()
}

/// The numbers of instructions and accesses, and the ticks that come from them, are not those of the Python version.
const COUNTS: [&str; 5] = ["instruction_count", "tick", "execs", "reads", "writes"];

/// Remove the counts, and hide the texts that come from the source code of the emulator and from the disassembler.
fn normalize(value: &mut Value) {
    match value {
        Value::Object(items) => {
            items.retain(|key, _| !COUNTS.contains(&key.as_str()));
            for (key, item) in items {
                let is_text = ["traceback", "instruction"].contains(&key.as_str());
                if is_text && item.as_str().is_some_and(|text| !text.is_empty()) {
                    *item = json!("present");
                }
                normalize(item);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(normalize),
        _ => {}
    }
}

fn get_report(program: &str, config: &Value) -> Value {
    let config = SpeakeasyConfig::from_json(config.clone()).unwrap();
    let mut se = Speakeasy::new(SpeakeasyOptions { config, ..Default::default() }).unwrap();
    let data = Some(fixtures::read_program(program));
    if program.ends_with(".bin") {
        let address = se.load_shellcode(None, "x64", data, Some(program)).unwrap();
        se.run_shellcode(address, speakeasy::speakeasy::DEFAULT_STACK_COMMIT, 0).unwrap();
    } else {
        let module = se.load_module(None, data, Some(program)).unwrap();
        se.run_module(&module, None).unwrap();
    }
    let mut report: Value = serde_json::from_str(&se.get_json_report().unwrap()).unwrap();
    se.shutdown();

    let items = report.as_object_mut().unwrap();
    for key in ["timestamp", "emulation_total_runtime"] {
        items.shift_remove(key).unwrap_or_else(|| panic!("the report has no {key}"));
    }
    let payloads = items.get("data").and_then(Value::as_object).cloned().unwrap_or_default();
    let sizes = payloads.iter().map(|(key, payload)| (key.clone(), json!(get_payload_size(key, payload))));
    items["data"] = sizes.collect();
    normalize(&mut report);
    report
}

#[test]
fn the_reports_are_the_reports_of_the_python_version() {
    let cases = fixtures::read_fixture("reports/reports.json.gz");
    let differences = fixtures::run_parallel(cases.len(), |index| {
        let case = &cases[index];
        let program = case["program"].as_str().unwrap();
        let started = std::time::Instant::now();
        let report = get_report(program, &case["config"]);
        println!("{} {program}: {:.1} s", case["variant"], started.elapsed().as_secs_f64());
        let text = fixtures::find_difference(&case["report"], &report)?;
        Some(format!("{program}, configuration {}: {text}", case["variant"]))
    });
    assert!(differences.is_empty(), "{} reports differ\n{}", differences.len(), differences.join("\n"));
}
