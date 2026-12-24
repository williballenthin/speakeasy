//! Call API handlers with the steps of `scenarios.json.gz`, and compare the results with `results.json.gz`, the results
//! of the Python version. `generate.py` writes both files.
//!
//! `windows_results.json` has the steps for which a handler follows Windows and the Python version does not, for example
//! the pictures of GetDateFormat. It gives the fields of the results that are different, or all events of a scenario.
use std::{fs, path::Path};

use serde_json::{Value, json};

#[path = "../common/fixtures.rs"]
mod fixtures;
mod session;

/// Remove the empty values and the texts that come from Rust errors, and hide the text of the disassembler.
fn normalize(value: &mut Value) {
    match value {
        Value::Object(items) => {
            items.retain(|key, item| key != "exception" && !item.is_null());
            if let Some(text) = items.get_mut("instruction") {
                *text = json!("present");
            }
            items.values_mut().for_each(normalize);
        }
        Value::Array(items) => items.iter_mut().for_each(normalize),
        _ => {}
    }
}

/// Change the fields of `target` to the ones of `changes`. A null removes a field.
fn apply_changes(target: &mut Value, changes: &Value) {
    let Value::Object(changes) = changes else {
        *target = changes.clone();
        return;
    };
    if !target.is_object() {
        *target = json!({});
    }
    let fields = target.as_object_mut().unwrap();
    for (key, change) in changes {
        if change.is_null() {
            fields.remove(key);
        } else {
            apply_changes(fields.entry(key).or_insert(Value::Null), change);
        }
    }
}

/// Get the first difference of each step and of the events. `changes` are the entries of `windows_results.json` for the
/// scenario.
fn check_scenario(scenario: &Value, expected: &Value, changes: &[&Value]) -> Vec<String> {
    let sample = scenario["sample"].as_str().unwrap();
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("handlers").join(sample);
    let (results, mut events) = session::run_scenario(scenario, path.to_str().unwrap());
    let expected_results = expected["results"].as_array().unwrap();
    assert_eq!(results.len(), expected_results.len());
    let mut differences = Vec::new();
    for ((index, mut actual), expected) in results.into_iter().zip(expected_results) {
        normalize(&mut actual);
        let mut expected = expected.clone();
        if let Some(change) = changes.iter().find(|change| change["step"] == index) {
            apply_changes(&mut expected, &change["changes"]);
        }
        if let Some(text) = fixtures::find_difference(&expected, &actual) {
            differences.push(format!("{sample}, step {index} {}: {text}", scenario["steps"][index]));
        }
    }
    normalize(&mut events);
    let expected_events =
        changes.iter().find_map(|change| change.get("events")).unwrap_or(&expected["events"]);
    if let Some(text) = fixtures::find_difference(expected_events, &events) {
        differences.push(format!("{sample}, events{text}"));
    }
    differences
}

#[test]
fn the_handlers_give_the_results_of_the_python_version() {
    let scenarios = fixtures::read_fixture("handlers/scenarios.json.gz");
    let expected = fixtures::read_fixture("handlers/results.json.gz");
    assert_eq!(scenarios.len(), expected.len());
    let changes: Vec<Value> = serde_json::from_str(include_str!("windows_results.json")).unwrap();

    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join("handlers");
    fs::create_dir_all(&directory).unwrap();
    for scenario in &scenarios {
        let sample = scenario["sample"].as_str().unwrap();
        if !directory.join(sample).exists() {
            fs::write(directory.join(sample), fixtures::read_program(sample)).unwrap();
        }
    }

    let differences = fixtures::run_parallel(scenarios.len(), |index| {
        let changes: Vec<&Value> = changes.iter().filter(|change| change["scenario"] == index).collect();
        let differences = check_scenario(&scenarios[index], &expected[index], &changes);
        (!differences.is_empty()).then(|| format!("scenario {index}: {}", differences.join("\n")))
    });
    assert!(differences.is_empty(), "{} scenarios differ\n{}", differences.len(), differences.join("\n"));
}

/// Format 2026-03-05 (a Thursday) 00:07:09 with GetDateFormat or GetTimeFormat, and get the text or the last error.
fn format_time(function: &str, format: &str) -> Result<String, u64> {
    let time: String =
        [2026_u16, 3, 4, 5, 0, 7, 9, 0].iter().map(|field| format!("{:04x}", field.swap_bytes())).collect();
    let format: String = format.bytes().chain([0]).map(|byte| format!("{byte:02x}")).collect();
    let scenario = json!({
        "sample": "argv_test_x86.exe",
        "steps": [
            ["alloc", "time", time],
            ["alloc", "format", format],
            ["alloc", "out", "ff".repeat(100)],
            ["call", "r", function, [0x409, 0, "time", "format", "out", 100]],
        ],
    });
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("argv_test_x86.exe");
    fs::write(&path, fixtures::read_program("argv_test_x86.exe")).unwrap();
    let (results, _) = session::run_scenario(&scenario, path.to_str().unwrap());
    let result = &results[0].1;
    if result["return"] == 0 {
        return Err(result["last_error"].as_u64().unwrap());
    }
    let bytes = result["memory"]["out"].as_str().unwrap().as_bytes().chunks(2);
    let bytes = bytes.map(|digits| u8::from_str_radix(str::from_utf8(digits).unwrap(), 16).unwrap());
    Ok(String::from_utf8(bytes.take_while(|byte| *byte != 0).collect()).unwrap())
}

#[test]
fn the_date_and_time_pictures_are_the_ones_of_windows() {
    let format_date = |format| format_time("kernel32!GetDateFormatA", format).unwrap();
    assert_eq!(format_date("d/dd/ddd/dddd"), "5/05/Thu/Thursday");
    assert_eq!(format_date("M/MM/MMM/MMMM"), "3/03/Mar/March");
    assert_eq!(format_date("y yy yyyy"), "26 26 2026");
    assert_eq!(format_date("'day' d 'o''clock' %Y HH"), "day 5 o'clock %Y HH");
    let format_clock = |format| format_time("kernel32!GetTimeFormatA", format).unwrap();
    assert_eq!(format_clock("h:m:s t"), "12:7:9 A");
    assert_eq!(format_clock("hh:mm:ss tt"), "12:07:09 AM");
    assert_eq!(format_clock("H HH 'h' yyyy"), "0 00 h yyyy");
}
