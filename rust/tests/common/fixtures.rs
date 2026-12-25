//! Read the fixtures of the tests that compare JSON results with the results of the Python version, and find the first
//! difference.
use std::{
    fs,
    io::{BufReader, Read},
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

use serde_json::{Value, json};

const MAX_SHOWN: usize = 600;

pub fn read_fixture(name: &str) -> Vec<Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join(name);
    let file = fs::File::open(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let mut text = String::new();
    flate2::read::GzDecoder::new(file).read_to_string(&mut text).unwrap();
    serde_json::from_str(&text).unwrap()
}

/// Get the content of a test program in `tests/bins`, which can have the suffix `.xz` there.
pub fn read_program(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../tests/bins").join(name);
    if path.exists() {
        return fs::read(path).unwrap();
    }
    let compressed = fs::File::open(path.with_file_name(format!("{name}.xz"))).unwrap();
    let mut data = Vec::new();
    lzma_rs::xz_decompress(&mut BufReader::new(compressed), &mut data).unwrap();
    data
}

/// Run a function on each index below `count`, on all processors, and get the texts that it returns in order.
pub fn run_parallel(count: usize, run: impl Fn(usize) -> Option<String> + Sync) -> Vec<String> {
    let next = AtomicUsize::new(0);
    let work = || {
        let mut found = Vec::new();
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            if index >= count {
                return found;
            }
            found.extend(run(index).map(|text| (index, text)));
        }
    };
    let mut found: Vec<(usize, String)> = thread::scope(|scope| {
        let workers = thread::available_parallelism().map_or(1, usize::from).min(count);
        if workers == 1 {
            // WebAssembly has no threads.
            return work();
        }
        let threads: Vec<_> = (0..workers).map(|_| scope.spawn(work)).collect();
        threads.into_iter().flat_map(|thread| thread.join().expect("the thread ends")).collect()
    });
    found.sort();
    found.into_iter().map(|(_, text)| text).collect()
}

fn shorten(value: Option<&Value>) -> String {
    let text = value.map_or("<absent>".to_owned(), Value::to_string);
    match text.char_indices().nth(MAX_SHOWN) {
        Some((end, _)) => format!("{}... ({} bytes)", &text[..end], text.len()),
        None => text,
    }
}

/// Describe the first difference: its path, the element of each list on the path, and the two values.
pub fn find_difference(expected: &Value, actual: &Value) -> Option<String> {
    fn find(expected: Option<&Value>, actual: Option<&Value>, path: &str) -> Option<String> {
        match (expected, actual) {
            (Some(left), Some(right)) if left == right => None,
            (Some(Value::Object(left)), Some(Value::Object(right))) => left
                .keys()
                .chain(right.keys())
                .find_map(|key| find(left.get(key), right.get(key), &format!("{path}.{key}"))),
            (Some(Value::Array(left)), Some(Value::Array(right))) => (0..left.len().max(right.len()))
                .find_map(|index| {
                    let (a, b) = (left.get(index), right.get(index));
                    let found = find(a, b, &format!("{path}[{index}]"))?;
                    let context = a.filter(|value| value.is_object() && b.is_some());
                    Some(match context {
                        Some(_) => format!("{found}\n  in {}", shorten(a)),
                        None => found,
                    })
                }),
            (Some(Value::String(left)), Some(Value::String(right))) => {
                let same = left.bytes().zip(right.bytes()).take_while(|(a, b)| a == b).count();
                let start = (0..=same.saturating_sub(40)).rev().find(|at| left.is_char_boundary(*at))?;
                let (a, b) = (json!(left[start..]), json!(right[start..]));
                let (a, b) = (shorten(Some(&a)), shorten(Some(&b)));
                Some(format!("{path}, from character {start}:\n  expected: {a}\n  actual:   {b}"))
            }
            _ => Some(format!("{path}:\n  expected: {}\n  actual:   {}", shorten(expected), shorten(actual))),
        }
    }
    find(Some(expected), Some(actual), "")
}
