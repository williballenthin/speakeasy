//! Call API handlers with the steps of a JSON file, and print the results. `tests/compare/handler_diff.py` compares them
//! with the results of the Python version.
use serde_json::{Value, json};

#[path = "../tests/handlers/session.rs"]
mod session;

fn main() {
    let path = std::env::args().nth(1).expect("the path of the scenarios");
    let scenarios: Vec<Value> =
        serde_json::from_slice(&std::fs::read(path).expect("a readable file")).expect("JSON");
    for scenario in &scenarios {
        let path = scenario["sample"].as_str().expect("a sample path");
        let (results, events) = session::run_scenario(scenario, path);
        let results: Vec<Value> = results.into_iter().map(|(_, result)| result).collect();
        println!("{}", json!({"results": results, "events": events}));
    }
}
