//! Call API handlers with the steps of `scenarios.json.gz`, and compare the results with `results.json.gz`, the results
//! of the Python version. `generate.py` writes both files.
//!
//! `overrides.json` has the results that follow Windows where the Python version does not: for a scenario, the results by
//! step and the events. `UPDATE_OVERRIDES=1 cargo test --test handlers` writes the current differences to the file.
//! Review each change of the file.
use std::{collections::BTreeMap, env, fs, path::Path, sync::Mutex};

use serde::{Deserialize, Serialize};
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

/// The results of a scenario that are different from those of the Python version.
#[derive(Default, Deserialize, Serialize)]
struct Override {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    results: BTreeMap<usize, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    events: Option<Value>,
}

/// Run a scenario, and get the results that are different from those of the Python version, and the descriptions of the
/// results that are different from both the override and the result of the Python version.
fn check_scenario(scenario: &Value, expected: &Value, known: &Override) -> (Override, Vec<String>) {
    let sample = scenario["sample"].as_str().unwrap();
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("handlers").join(sample);
    let (results, mut events) = session::run_scenario(scenario, path.to_str().unwrap());
    let expected_results = expected["results"].as_array().unwrap();
    assert_eq!(results.len(), expected_results.len());

    let mut found = Override::default();
    let mut differences = Vec::new();
    for ((index, mut actual), expected) in results.into_iter().zip(expected_results) {
        normalize(&mut actual);
        let known_result = known.results.get(&index);
        if let Some(text) = fixtures::find_difference(known_result.unwrap_or(expected), &actual) {
            differences.push(format!("{sample}, step {index} {}: {text}", scenario["steps"][index]));
        }
        if *expected != actual {
            found.results.insert(index, actual);
        } else if known_result.is_some() {
            differences
                .push(format!("{sample}, step {index}: the override is the result of the Python version"));
        }
    }
    normalize(&mut events);
    if let Some(text) =
        fixtures::find_difference(known.events.as_ref().unwrap_or(&expected["events"]), &events)
    {
        differences.push(format!("{sample}, events{text}"));
    }
    if expected["events"] != events {
        found.events = Some(events);
    } else if known.events.is_some() {
        differences.push(format!("{sample}, events: the override has the events of the Python version"));
    }
    (found, differences)
}

/// Write the overrides, with one result on each line.
fn write_overrides(path: &Path, overrides: &BTreeMap<usize, Override>) {
    let scenarios = overrides.iter().map(|(scenario, item)| {
        let mut lines = Vec::new();
        if !item.results.is_empty() {
            let results = item.results.iter().map(|(step, value)| format!("   \"{step}\": {value}"));
            lines.push(format!("  \"results\": {{\n{}\n  }}", results.collect::<Vec<_>>().join(",\n")));
        }
        if let Some(events) = &item.events {
            lines.push(format!("  \"events\": {events}"));
        }
        format!(" \"{scenario}\": {{\n{}\n }}", lines.join(",\n"))
    });
    fs::write(path, format!("{{\n{}\n}}\n", scenarios.collect::<Vec<_>>().join(",\n"))).unwrap();
}

#[test]
fn the_handlers_give_the_expected_results() {
    let scenarios = fixtures::read_fixture("handlers/scenarios.json.gz");
    let expected = fixtures::read_fixture("handlers/results.json.gz");
    assert_eq!(scenarios.len(), expected.len());
    let overrides_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/handlers/overrides.json");
    let overrides: BTreeMap<usize, Override> =
        serde_json::from_str(&fs::read_to_string(&overrides_path).unwrap()).unwrap();

    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join("handlers");
    fs::create_dir_all(&directory).unwrap();
    for scenario in &scenarios {
        let sample = scenario["sample"].as_str().unwrap();
        if !directory.join(sample).exists() {
            fs::write(directory.join(sample), fixtures::read_program(sample)).unwrap();
        }
    }

    let no_override = Override::default();
    let found = Mutex::new(BTreeMap::new());
    let differences = fixtures::run_parallel(scenarios.len(), |index| {
        let known = overrides.get(&index).unwrap_or(&no_override);
        let (item, differences) = check_scenario(&scenarios[index], &expected[index], known);
        if !item.results.is_empty() || item.events.is_some() {
            found.lock().unwrap().insert(index, item);
        }
        (!differences.is_empty()).then(|| format!("scenario {index}: {}", differences.join("\n")))
    });
    if env::var_os("UPDATE_OVERRIDES").is_some() {
        write_overrides(&overrides_path, &found.into_inner().unwrap());
        return;
    }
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
