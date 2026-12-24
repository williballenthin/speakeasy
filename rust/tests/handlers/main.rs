//! Call API handlers with the steps of `scenarios.json.gz`, and compare the results with `results.json.gz`, the results
//! of the Python version. `generate.py` writes both files.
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

fn check_scenario(scenario: &Value, expected: &Value) -> Option<String> {
    let sample = scenario["sample"].as_str().unwrap();
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("handlers").join(sample);
    let (results, mut events) = session::run_scenario(scenario, path.to_str().unwrap());
    let expected_results = expected["results"].as_array().unwrap();
    assert_eq!(results.len(), expected_results.len());
    for ((index, mut actual), expected) in results.into_iter().zip(expected_results) {
        normalize(&mut actual);
        if let Some(text) = fixtures::find_difference(expected, &actual) {
            return Some(format!("{sample}, step {index} {}: {text}", scenario["steps"][index]));
        }
    }
    normalize(&mut events);
    let text = fixtures::find_difference(&expected["events"], &events)?;
    Some(format!("{sample}, events{text}"))
}

#[test]
fn the_handlers_give_the_results_of_the_python_version() {
    let scenarios = fixtures::read_fixture("handlers/scenarios.json.gz");
    let expected = fixtures::read_fixture("handlers/results.json.gz");
    assert_eq!(scenarios.len(), expected.len());

    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join("handlers");
    fs::create_dir_all(&directory).unwrap();
    for scenario in &scenarios {
        let sample = scenario["sample"].as_str().unwrap();
        if !directory.join(sample).exists() {
            fs::write(directory.join(sample), fixtures::read_program(sample)).unwrap();
        }
    }

    let differences = fixtures::run_parallel(scenarios.len(), |index| {
        let text = check_scenario(&scenarios[index], &expected[index])?;
        Some(format!("scenario {index}: {text}"))
    });
    assert!(differences.is_empty(), "{} scenarios differ\n{}", differences.len(), differences.join("\n"));
}
