//! Run the cases of `tests/engine/generate.py` in the engine, and show the differences from the results of Unicorn.
//!
//! The arguments are the file with the cases, and optionally the start of the text of the instructions to compare.
#[path = "../tests/engine/replay.rs"]
mod replay;

fn main() {
    let path = std::env::args().nth(1).expect("the path of the cases");
    let filter = std::env::args().nth(2);
    let text = std::fs::read_to_string(&path).unwrap();
    let report = replay::replay(&text, filter.as_deref().unwrap_or_default());
    for (group, lines) in &report.failures {
        let shown = if filter.is_some() { lines.len() } else { 1 };
        println!("{group} x{}: {}", lines.len(), lines[..shown].join("\n"));
    }
    for (reason, count) in &report.explained {
        println!("explained x{count}: {reason}");
    }
    let failures: usize = report.failures.values().map(Vec::len).sum();
    println!("{failures} of {} cases differ without an explanation", report.total);
}
