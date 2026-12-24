//! Call API handlers with the steps of `scenarios.json.gz`, and compare the results with `results.json.gz`, the results
//! of the Python version. `generate.py` writes both files.
//!
//! `overrides.json` has the results that follow Windows where the Python version does not: for a scenario, the results by
//! step and the events. `UPDATE_OVERRIDES=1 cargo test --test handlers` writes the current differences to the file.
//! Review each change of the file.
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex},
};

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

static PROGRAM: LazyLock<PathBuf> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("argv_test_x86.exe");
    fs::write(&path, fixtures::read_program("argv_test_x86.exe")).unwrap();
    path
});

/// Run the steps of one scenario, and get the results of the steps.
fn run_steps(steps: Value) -> Vec<Value> {
    let scenario = json!({ "sample": "argv_test_x86.exe", "steps": steps });
    let (results, _) = session::run_scenario(&scenario, PROGRAM.to_str().unwrap());
    results.into_iter().map(|(_, result)| result).collect()
}

/// Get the hex digits of a string with its terminator.
fn encode_text(text: &str) -> String {
    text.bytes().chain([0]).map(|byte| format!("{byte:02x}")).collect()
}

/// Get the string at the start of a memory block that a call changed.
fn read_text(result: &Value, block: &str) -> String {
    let bytes = result["memory"][block].as_str().unwrap().as_bytes().chunks(2);
    let bytes = bytes.map(|digits| u8::from_str_radix(str::from_utf8(digits).unwrap(), 16).unwrap());
    String::from_utf8(bytes.take_while(|byte| *byte != 0).collect()).unwrap()
}

/// Format 2026-03-05 (a Thursday) 13:07:09 with GetDateFormat or GetTimeFormat.
fn format_time(function: &str, flags: u32, format: Option<&str>) -> String {
    let time: String =
        [2026_u16, 3, 4, 5, 13, 7, 9, 0].iter().map(|field| format!("{:04x}", field.swap_bytes())).collect();
    let format_address = if format.is_some() { json!("format") } else { json!(0) };
    let results = run_steps(json!([
        ["alloc", "time", time],
        ["alloc", "format", encode_text(format.unwrap_or_default())],
        ["alloc", "out", "ff".repeat(100)],
        ["call", "r", function, [0x409, flags, "time", format_address, "out", 100]],
    ]));
    read_text(&results[0], "out")
}

#[test]
fn the_date_and_time_pictures_are_the_ones_of_windows() {
    let format_date = |format| format_time("kernel32!GetDateFormatA", 0, Some(format));
    assert_eq!(format_date("d/dd/ddd/dddd"), "5/05/Thu/Thursday");
    assert_eq!(format_date("M/MM/MMM/MMMM"), "3/03/Mar/March");
    assert_eq!(format_date("y yy yyyy"), "26 26 2026");
    assert_eq!(format_date("'day' d 'o''clock' %Y HH"), "day 5 o'clock %Y HH");
    let format_clock = |format| format_time("kernel32!GetTimeFormatA", 0, Some(format));
    assert_eq!(format_clock("h:m:s t"), "1:7:9 P");
    assert_eq!(format_clock("hh:mm:ss tt"), "01:07:09 PM");
    assert_eq!(format_clock("H HH 'h' yyyy"), "13 13 h yyyy");
}

#[test]
fn the_flags_select_the_date_and_time_format() {
    let format_date = |flags| format_time("kernel32!GetDateFormatA", flags, None);
    assert_eq!(format_date(0), "3/5/2026");
    assert_eq!(format_date(2), "Thursday, March 5, 2026");
    let format_clock = |flags| format_time("kernel32!GetTimeFormatA", flags, None);
    assert_eq!(format_clock(0), "1:07:09 PM");
    assert_eq!(format_clock(1), "1 PM");
    assert_eq!(format_clock(2), "1:07 PM");
    assert_eq!(format_clock(4 | 8), "13:07:09");
}

#[test]
fn strftime_accepts_only_the_directives_of_the_crt() {
    let tm = "05000000040000000300000002000000000000007c000000020000000100000000000000";
    let format = |format: &str| {
        let results = run_steps(json!([
            ["alloc", "tm", tm],
            ["alloc", "format", encode_text(format)],
            ["alloc", "out", "ff".repeat(100)],
            ["call", "r", "msvcrt!strftime", ["out", 100, "format", "tm"]],
        ]));
        (results[0]["return"] != 0).then(|| read_text(&results[0], "out"))
    };
    assert_eq!(format("%F %T%n%e").unwrap(), "2024-01-02 03:04:05\n 2");
    assert_eq!(format("%#d.%#m").unwrap(), "2.1");
    assert_eq!(format("%#x").unwrap(), "Tuesday, January 02, 2024");
    for invalid in ["%s", "%k", "%-d", "%.3f", "%:z", "%"] {
        assert_eq!(format(invalid), None, "{invalid}");
    }
}

#[test]
fn a_view_has_a_valid_range_of_its_section() {
    let map = |function: &str, offset, size, base: &[u32]| {
        let args: Vec<Value> = [json!("m"), json!(4), json!(0), json!(offset), json!(size)]
            .into_iter()
            .chain(base.iter().map(|base| json!(base)))
            .collect();
        let results = run_steps(json!([
            ["call", "m", "kernel32!CreateFileMappingA", [0xffff_ffff_u32, 0, 4, 0, 0x12345, 0]],
            ["call", "v", function, args],
        ]));
        (results[1]["return"] != 0).then_some(()).ok_or(results[1]["last_error"].as_u64().unwrap())
    };
    const MAP: &str = "kernel32!MapViewOfFile";
    assert_eq!(map(MAP, 0x10000, 0, &[]), Ok(()));
    assert_eq!(map(MAP, 0, 0x13000, &[]), Ok(()));
    assert_eq!(map(MAP, 0x1000, 0, &[]), Err(1132));
    assert_eq!(map(MAP, 0x20000, 0, &[]), Err(5));
    assert_eq!(map(MAP, 0x10000, 0x4000, &[]), Err(5));
    assert_eq!(map("kernel32!MapViewOfFileEx", 0, 0, &[0x3000_1000]), Err(1132));
}

#[test]
fn a_section_keeps_its_contents_without_a_view() {
    let results = run_steps(json!([
        ["call", "m", "kernel32!CreateFileMappingA", [0xffff_ffff_u32, 0, 4, 0, 0x2000, 0]],
        ["call", "v", "kernel32!MapViewOfFile", ["m", 2, 0, 0, 0]],
        ["write_ptr", "v", 0x1122_3344],
        ["call", "r", "kernel32!VirtualFree", ["v", 0, 0x8000]],
        ["call", "r", "kernel32!UnmapViewOfFile", ["v"]],
        ["call", "v", "kernel32!MapViewOfFile", ["m", 4, 0, 0, 0]],
        ["read", "v", 4],
        ["alloc", "info", "00".repeat(28)],
        ["call", "r", "kernel32!VirtualQuery", ["v", "info", 28]],
    ]));
    assert_eq!((&results[2]["return"], &results[2]["last_error"]), (&json!(0), &json!(87)));
    assert_eq!(results[5], "44332211");
    const PAGE_READONLY: &str = "02000000";
    assert_eq!(results[6]["memory"]["info"].as_str().unwrap()[40..48], *PAGE_READONLY);
}

#[test]
fn a_named_section_exists_until_its_last_handle_closes() {
    let create = |handle| {
        json!(["call", handle, "kernel32!CreateFileMappingA", [0xffff_ffff_u32, 0, 4, 0, 0x1000, "name"]])
    };
    let results = run_steps(json!([
        ["alloc", "name", encode_text("Local\\section")],
        create("a"),
        create("b"),
        ["call", "r", "kernel32!CloseHandle", ["a"]],
        create("c"),
        ["call", "r", "kernel32!CloseHandle", ["b"]],
        ["call", "r", "kernel32!CloseHandle", ["c"]],
        create("d"),
    ]));
    let errors = [0, 1, 3, 6].map(|index: usize| results[index]["last_error"].as_u64().unwrap());
    assert_eq!(errors, [0, 183, 183, 0]);
}

#[test]
fn a_file_and_its_shared_view_have_the_same_contents() {
    let results = run_steps(json!([
        ["alloc", "name", encode_text("C:\\view.bin")],
        ["alloc", "text", encode_text("0123456789")],
        ["alloc", "count", "00000000"],
        ["alloc", "out", "00".repeat(12)],
        ["call", "f", "kernel32!CreateFileA", ["name", 0xc000_0000_u32, 0, 0, 2, 0, 0]],
        ["call", "m", "kernel32!CreateFileMappingA", ["f", 0, 4, 0, 12, 0]],
        ["call", "v", "kernel32!MapViewOfFile", ["m", 2, 0, 0, 0]],
        ["call", "r", "kernel32!WriteFile", ["f", "text", 10, "count", 0]],
        ["write_ptr", "v", 0x6463_6261],
        ["call", "r", "kernel32!SetFilePointer", ["f", 0, 0, 0]],
        ["call", "r", "kernel32!ReadFile", ["f", "out", 12, "count", 0]],
        ["read", "v", 12],
    ]));
    let contents = "616263643435363738390000";
    assert_eq!(results[5]["memory"]["out"], contents);
    assert_eq!(results[6], contents);
}

#[test]
fn the_views_of_all_sections_of_a_file_show_its_current_contents() {
    let results = run_steps(json!([
        ["alloc", "name", encode_text("C:\\view.bin")],
        ["alloc", "copy", encode_text("C:\\copy.bin")],
        ["alloc", "count", "00000000"],
        ["alloc", "out", "0000"],
        ["call", "f", "kernel32!CreateFileA", ["name", 0xc000_0000_u32, 0, 0, 2, 0, 0]],
        ["call", "m1", "kernel32!CreateFileMappingA", ["f", 0, 4, 0, 4, 0]],
        ["call", "m2", "kernel32!CreateFileMappingA", ["f", 0, 4, 0, 4, 0]],
        ["call", "v1", "kernel32!MapViewOfFile", ["m1", 2, 0, 0, 0]],
        ["write_ptr", "v1", 0x6463_6261],
        ["call", "v2", "kernel32!MapViewOfFile", ["m2", 2, 0, 0, 0]],
        ["write_ptr", "v1", 0x6867_6665],
        ["read", "v2", 4],
        ["call", "v3", "kernel32!MapViewOfFile", ["m1", 1, 0, 0, 0]],
        ["read", "v3", 4],
        ["call", "r", "kernel32!CopyFileA", ["name", "copy", 0]],
        ["call", "c", "kernel32!CreateFileA", ["copy", 0x8000_0000_u32, 0, 0, 3, 0, 0]],
        ["call", "r", "kernel32!ReadFile", ["c", "out", 2, "count", 0]],
    ]));
    assert_eq!(results[5], "65666768");
    assert_eq!(results[7], "65666768");
    assert_eq!(results[10]["memory"]["out"], "6566");
}

#[test]
fn an_image_view_can_be_larger_than_its_file() {
    const CREATE_ALWAYS: u32 = 2;
    const SEC_IMAGE: u32 = 0x100_0000;
    let map = |section: u32| {
        run_steps(json!([
            ["alloc", "name", encode_text("C:\\empty.dll")],
            ["alloc", "section", "00000000"],
            ["alloc", "base", "00000000"],
            ["alloc", "size", "00100000"],
            ["call", "f", "kernel32!CreateFileA", ["name", 0xc000_0000_u32, 0, 0, CREATE_ALWAYS, 0, 0]],
            ["call", "s", "ntdll!NtCreateSection", ["section", 4, 0, 0, 2, SEC_IMAGE, "f"]],
            [
                "call",
                "v",
                "ntdll!NtMapViewOfSection",
                [section, 0xffff_ffff_u32, "base", 0, 0, 0, "size", 1, 0, 4]
            ],
        ]))
    };
    let section = map(0)[1]["memory"]["section"].as_str().unwrap().to_owned();
    let section = u32::from_str_radix(&section, 16).unwrap().swap_bytes();
    assert_eq!(map(section)[2]["return"], 0);
}

#[test]
fn only_an_existing_service_prevents_its_creation() {
    let create = |name| {
        json!(["call", "r", "advapi32!CreateServiceA", [1, name, name, 0, 16, 2, 1, name, 0, 0, 0, 0, 0]])
    };
    let results = run_steps(json!([
        ["alloc", "usual", encode_text("WinDefend")],
        ["alloc", "new", encode_text("svc")],
        ["alloc", "path", encode_text("SYSTEM\\CurrentControlSet\\Services\\svc")],
        ["alloc", "key", "00000000"],
        ["call", "r", "advapi32!RegCreateKeyA", [0x8000_0002_u32, "path", "key"]],
        create("usual"),
        create("new"),
        create("new"),
    ]));
    let errors = [1, 2, 3].map(|index: usize| results[index]["last_error"].as_u64().unwrap());
    assert_eq!(errors, [1073, 0, 1073]);
}

#[test]
fn a_service_exists_from_its_creation_to_its_deletion() {
    let results = run_steps(json!([
        ["alloc", "name", encode_text("svc")],
        ["call", "h", "advapi32!OpenServiceA", [1, "name", 0]],
        ["call", "h", "advapi32!CreateServiceA", [1, "name", "name", 0, 16, 2, 1, "name", 0, 0, 0, 0, 0]],
        ["call", "o", "advapi32!OpenServiceA", [1, "name", 0]],
        ["call", "r", "advapi32!DeleteService", ["o"]],
        ["call", "r", "advapi32!DeleteService", ["h"]],
        ["call", "r", "advapi32!CloseServiceHandle", ["h"]],
        ["call", "r", "advapi32!DeleteService", ["h"]],
        ["call", "r", "advapi32!OpenServiceA", [1, "name", 0]],
    ]));
    let get_error = |index: usize| {
        let result: &Value = &results[index];
        (result["return"] == 0).then(|| result["last_error"].as_u64().unwrap())
    };
    let errors: Vec<_> = (0..results.len()).map(get_error).collect();
    assert_eq!(errors, [Some(1060), None, None, None, Some(1072), None, Some(6), Some(1060)]);
}

#[test]
fn a_cracked_url_has_its_scheme_and_its_credentials() {
    // URL_COMPONENTS that asks for the address and the length of each part.
    let fields = [60, 0, 1, 0, 0, 1, 0, 0, 1, 0, 1, 0, 1, 0, 1];
    let components: String = fields.iter().map(|field: &u32| format!("{:08x}", field.swap_bytes())).collect();
    let crack = |function: &str, url: &str| {
        let url = if function.starts_with("winhttp") {
            url.bytes().chain([0]).map(|byte| format!("{byte:02x}00")).collect()
        } else {
            encode_text(url)
        };
        let results = run_steps(json!([
            ["alloc", "url", url],
            ["alloc", "parts", components],
            ["call", "r", function, ["url", 0, 0, "parts"]],
        ]));
        if results[0]["return"] == 0 {
            return Err(results[0]["last_error"].as_u64().unwrap());
        }
        let parts = results[0]["memory"]["parts"].as_str().unwrap();
        let read =
            |index: usize| u32::from_str_radix(&parts[8 * index..][..8], 16).map(u32::swap_bytes).unwrap();
        // The scheme, and the lengths of the host, the user name, the password, the path and the extra info.
        Ok([3, 5, 8, 10, 12, 14].map(read))
    };
    const WININET: &str = "wininet!InternetCrackUrlA";
    const WINHTTP: &str = "winhttp!WinHttpCrackUrl";
    assert_eq!(crack(WININET, "ftp://user:pw@host:99/a?b#c"), Ok([1, 4, 4, 2, 2, 4]));
    assert_eq!(crack(WININET, "https://host"), Ok([4, 4, 0, 0, 0, 0]));
    assert_eq!(crack(WINHTTP, "https://host"), Ok([2, 4, 0, 0, 0, 0]));
    assert_eq!(crack(WINHTTP, "ftp://host"), Err(12006));
    assert_eq!(crack(WININET, r"C:\path"), Err(12006));
    assert_eq!(crack(WININET, "http://host:99999/"), Err(12005));
}
