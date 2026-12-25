//! Compare the report models, the profiler and the random numbers with values that the Python version of Speakeasy
//! gives. `generate.py` writes these values.
use std::{collections::BTreeSet, fs, io::Read, path::PathBuf, rc::Rc, sync::Arc};

use flate2::read::GzDecoder;
use indexmap::IndexMap;
use serde_json::Value;
use speakeasy::{
    artifacts,
    binemu::{get_ansi_strings, get_unicode_strings},
    config::{CodeConfig, DynamicCodeContentsConfig, MemoryConfig, SpeakeasyConfig},
    profiler::{
        AccessDetails, AccessKind, ApiLoopTracker, ExceptionDetails, InputMetadata, ProcessEventDetails,
        Profiler, Run, StoredFile,
    },
    profiler_events::{
        AnyEvent, ApiArg, ApiArgType, EventType, NetTrafficProtocol, NetTrafficType, StackEntry,
        TracePosition,
    },
    report::{
        Arch, DroppedFile, ErrorInfo, ErrorType, FileManifestEntry, FileType, LoadedModule, MemoryRegion,
        REPORT_SCHEMA, Report, RunType,
    },
    report_types::model_dump_json,
    rng::{Random, swap_uuid_byte_order},
    shared::Shared,
    windows::{
        objman::{Process, ProcessOptions, Thread},
        winemu::{EmulatorOptions, WindowsEmulator},
    },
    winenv::{arch::ARCH_X86, codepage::encode_utf16},
};

fn directory() -> PathBuf {
    [env!("CARGO_MANIFEST_DIR"), "tests", "report"].iter().collect()
}

fn read_values(name: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(directory().join(name)).unwrap()).unwrap()
}

fn get_compact_reports(models: &Value) -> impl Iterator<Item = (&str, &str)> {
    let texts =
        models.as_object().unwrap().iter().map(|(name, text)| (name.as_str(), text.as_str().unwrap()));
    texts.filter(|(name, _)| !["full_indent", "manifest_entry"].contains(name))
}

fn assert_round_trip(name: &str, text: &str, indent: Option<usize>) {
    let report: Report = serde_json::from_str(text).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_same_text(name, &report.model_dump_json(indent), text);
}

fn assert_same_text(name: &str, actual: &str, expected: &str) {
    let mismatch = actual.bytes().zip(expected.bytes()).position(|(a, b)| a != b);
    let start = mismatch.unwrap_or(actual.len().min(expected.len())).saturating_sub(80);
    let excerpt = |text: &str| {
        String::from_utf8_lossy(&text.as_bytes()[start.min(text.len())..(start + 160).min(text.len())])
            .into_owned()
    };
    assert!(
        actual == expected,
        "{name}:\n  actual:   {}\n  expected: {}",
        excerpt(actual),
        excerpt(expected)
    );
}

#[test]
fn models_read_and_write_each_field_and_enum_value() {
    let models = read_values("models.json");
    for (name, text) in get_compact_reports(&models) {
        assert_round_trip(name, text, None);
    }
    assert_round_trip("full_indent", models["full_indent"].as_str().unwrap(), Some(4));

    let entry = models["manifest_entry"].as_str().unwrap();
    let parsed: FileManifestEntry = serde_json::from_str(entry).unwrap();
    assert_same_text("manifest_entry", &model_dump_json(&parsed, Some(4)), entry);
}

#[test]
fn models_read_and_write_emulation_reports() {
    for entry in fs::read_dir(directory().join("reports")).unwrap() {
        let path = entry.unwrap().path();
        let mut text = String::new();
        GzDecoder::new(fs::File::open(&path).unwrap()).read_to_string(&mut text).unwrap();
        assert_round_trip(&path.display().to_string(), &text, None);
        let report: Report = serde_json::from_str(&text).unwrap();
        assert!(report.runs.iter().all(|run| run.events.iter().all(|event| event.event_type().is_some())));
    }
}

/// Collect the `Model.property` names of the schema that `value` uses, and the enum values of each enum.
fn collect_used(value: &Value, schema: &Value, model: &str, defs: &Value, used: &mut BTreeSet<String>) {
    if let Some(reference) = schema["$ref"].as_str() {
        let name = reference.rsplit('/').next().unwrap();
        return collect_used(value, &defs[name], name, defs, used);
    }
    if schema["enum"].is_array() {
        used.insert(format!("{model}={value}"));
    }
    for (name, property) in schema["properties"].as_object().into_iter().flatten() {
        if let Some(value) = value.get(name) {
            used.insert(format!("{model}.{name}"));
            collect_used(value, property, model, defs, used);
        }
    }
    if let (Some(items), schema) = (value.as_array(), &schema["items"]) {
        for item in items {
            match schema["oneOf"].as_array() {
                Some(_) => {
                    let known = &schema["oneOf"][0]["discriminator"]["mapping"];
                    let reference =
                        known.get(item["event"].as_str().unwrap()).unwrap_or(&schema["oneOf"][1]["$ref"]);
                    collect_used(item, &serde_json::json!({ "$ref": reference }), model, defs, used);
                }
                None => collect_used(item, schema, model, defs, used),
            }
        }
    }
    if let (Some(values), true) = (value.as_object(), schema["additionalProperties"].is_object()) {
        values
            .values()
            .for_each(|value| collect_used(value, &schema["additionalProperties"], model, defs, used));
    }
    for option in schema["anyOf"].as_array().into_iter().flatten() {
        collect_used(value, option, model, defs, used);
    }
}

/// The round trip test proves that the models know a property only if the test data has it.
#[test]
fn test_data_has_each_property_of_the_schema() {
    let schema: Value = serde_json::from_str(REPORT_SCHEMA).unwrap();
    let defs = &schema["$defs"];
    let models = read_values("models.json");
    let mut used = BTreeSet::new();
    for (_, text) in get_compact_reports(&models) {
        let report = serde_json::from_str(text).unwrap();
        collect_used(&report, &schema, "Report", defs, &mut used);
    }

    let mut expected = BTreeSet::new();
    let root = [("Report", &schema)];
    for (model, schema) in
        root.into_iter().chain(defs.as_object().unwrap().iter().map(|(k, v)| (k.as_str(), v)))
    {
        let properties = schema["properties"].as_object().into_iter().flatten();
        expected.extend(properties.map(|(name, _)| format!("{model}.{name}")));
        expected
            .extend(schema["enum"].as_array().into_iter().flatten().map(|value| format!("{model}={value}")));
    }
    let missing: Vec<_> = expected.difference(&used).collect();
    assert!(missing.is_empty(), "{missing:?}");
}

#[test]
fn models_reject_a_report_that_they_cannot_represent() {
    let report = |version: &str, runs: &str| {
        let text = format!(
            r#"{{"report_version":"{version}","emulation_total_runtime":1,"timestamp":2,"runs":[{runs}]}}"#
        );
        serde_json::from_str::<Report>(&text)
    };
    let run = |events: &str| format!(r#"{{"type":"call","start_address":"0x10","events":[{events}]}}"#);

    assert!(report("7.99.0", &run("")).is_ok());
    assert!(report("70.0.0", "").is_err());
    assert!(report("6.0.0", "").is_err());
    assert!(report("7.2.0", r#"{"type":"unknown_type","start_address":"0x10"}"#).is_err());
    assert!(report("7.2.0", r#"{"type":"call","start_address":"0x1g"}"#).is_err());
    let known_event_without_path = r#"{"event":"file_delete","pos":{"tid":1,"pid":2}}"#;
    assert!(report("7.2.0", &run(known_event_without_path)).is_err());
    let unknown_event = r#"{"event":"new","pos":{"tid":1,"pid":2},"path":"a"}"#;
    let events = report("7.2.0", &run(unknown_event)).unwrap().runs.remove(0).events;
    assert!(matches!(&events[0], AnyEvent::Unknown(event) if event.model_extra["path"] == "a"));
}

fn make_process(emu: &mut WindowsEmulator, id: u32, path: &str, cmdline: &str) -> Shared<Process> {
    let options = ProcessOptions { path, cmdline, ..Default::default() };
    let process = Process::new(emu, options).unwrap();
    process.borrow_mut().id = id;
    process
}

fn pos(tick: u64) -> TracePosition {
    TracePosition { seq: None, tick: Some(tick), tid: 4, pid: 3, pc: Some(0x401000 + tick) }
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

/// Record the same events as `record_all` in `generate.py`.
fn record_all(memory: MemoryConfig, code: CodeConfig) -> Profiler {
    let mut profiler = Profiler::new(memory, code);
    profiler.start_time = 1700000000.75;
    profiler.runtime = 1.0625;
    let config = Rc::new(SpeakeasyConfig::default());
    let mut emu = WindowsEmulator::new(config, ARCH_X86, false, EmulatorOptions::default()).unwrap();
    let explorer = make_process(&mut emu, 2, "C:\\Windows\\explorer.exe", "");
    let sample = make_process(&mut emu, 3, "C:\\sample.exe", "sample.exe -x");
    let child = make_process(&mut emu, 9, "C:\\child.exe", "child.exe");
    let meta = Shared::new(InputMetadata {
        path: Some("sample.exe".to_string()),
        sha256: Some("00".to_string()),
        size: Some(5),
        arch: Some(Arch::X86),
        file_type: Some(FileType::Exe),
        ..InputMetadata::default()
    });
    profiler.add_input_metadata(meta.clone());
    meta.borrow_mut().image_base = Some(0x400000);
    meta.borrow_mut().pid = Some(3);
    profiler.record_error_event(ErrorInfo {
        context_summary: Some("bad section".to_string()),
        ..ErrorInfo::new(ErrorType::InvalidImage)
    });
    profiler.strings.ansi = strings(&["one", "é"]);
    profiler.decoded_strings.unicode = strings(&["two"]);

    let shared_run = Shared::new(Run::new());
    profiler.add_run(shared_run.clone());
    let run = &mut *shared_run.borrow_mut();
    run.r#type = Some(RunType::ModuleEntry);
    run.name = Some(String::new());
    run.start_addr = Some(0x401000);
    run.args = vec![0x10000, 0];
    run.process_context = Some(sample.clone());
    let mut thread = Thread::new(&mut emu, 0, 0).unwrap();
    thread.tid = 4;
    run.thread = Some(Shared::new(thread));
    run.instr_cnt = 77;
    run.return_value = Some(0);

    let string_arg = |value: u64, display: &str| {
        vec![ApiArg {
            name: Some("lpString".to_string()),
            r#type: ApiArgType::Str,
            value: Some(value.into()),
            display: display.to_string(),
        }]
    };
    for (ret, args, return_address, deduplicate, index) in [
        (3, string_arg(0x2000, "abc"), 0x401010, true, 0),
        (3, string_arg(0x3000, "abc"), 0x401010, true, 0),
        (3, string_arg(0x3000, "abd"), 0x401010, true, 1),
        (3, string_arg(0x3000, "abc"), 0x401020, true, 2),
        (3, string_arg(0x3000, "abc"), 0x401010, true, 0),
        (4, string_arg(0x3000, "abc"), 0x401010, true, 3),
        (3, string_arg(0x3000, "abc"), 0x401010, true, 4),
        (3, string_arg(0x3000, "abc"), 0x401010, false, 5),
    ] {
        let (name, return_address) = ("kernel32.lstrlenA", Some(return_address));
        let event =
            profiler.record_api_event(run, &pos(1), name, Some(ret), args, deduplicate, return_address);
        assert_eq!(event, index);
    }
    let sleep = |profiler: &mut Profiler, run: &mut Run| {
        profiler.record_api_event(run, &pos(2), "kernel32.Sleep", None, Vec::new(), true, None);
    };
    sleep(&mut profiler, run);
    let tag = Some("api.VirtualAlloc".to_string());
    profiler.record_dynamic_code(run, &pos(3), tag.clone(), 0x500000, 0x1000, Some(&[0x90; 64])).unwrap();
    profiler.record_dynamic_code(run, &pos(4), tag, 0x500000, 0x1000, Some(&[0x91; 64])).unwrap();
    sleep(&mut profiler, run);
    sleep(&mut profiler, run);
    for (tick, byte, is_new) in [(5, 0x90, false), (6, 0x92, true), (7, 0x90, true)] {
        let recorded = profiler.record_dynamic_code_snapshot(run, &pos(tick), 0x500000, &[byte; 64]).unwrap();
        assert_eq!(recorded, is_new);
    }
    profiler.record_dynamic_code_limit(run, 0x500000).unwrap();
    profiler.record_dynamic_code(run, &pos(8), None, 0x4F0000, 0x10, None).unwrap();
    sleep(&mut profiler, run);

    for (i, &event_type) in EventType::ALL.iter().enumerate() {
        let pos = pos(10 + i as u64);
        let kind = event_type.as_str().split('_').next().unwrap();
        match kind {
            "file" | "directory" => {
                let mut record = |path: &str, details: AccessDetails| {
                    profiler.record_file_access_event(run, &pos, path, event_type, details).unwrap();
                };
                record("C:\\a", AccessDetails::default());
                record(
                    "C:\\a",
                    AccessDetails {
                        value_name: None,
                        data: b"12",
                        handle: 0x80,
                        disposition: strings(&["CREATE_ALWAYS"]),
                        access: strings(&["R", "W"]),
                        buffer: 0x7000,
                        size: Some(2),
                    },
                );
                let details = AccessDetails {
                    data: &[b'3'; 2000],
                    handle: 0x84,
                    size: Some(2000),
                    ..Default::default()
                };
                record("C:\\a", details);
                record("C:\\b", AccessDetails { size: Some(0), ..Default::default() });
            }
            "reg" => {
                let details = AccessDetails {
                    value_name: Some("v".to_string()),
                    data: &[b'4'; 2000],
                    handle: 0x90,
                    disposition: strings(&["O"]),
                    access: strings(&["KEY_READ"]),
                    buffer: 0x7100,
                    size: Some(2000),
                };
                for details in [AccessDetails::default(), details] {
                    profiler.record_registry_access_event(run, &pos, "HKLM\\a", event_type, details).unwrap();
                }
            }
            "process" | "mem" | "thread" => {
                for target in [&sample, &explorer, &child] {
                    let details = ProcessEventDetails {
                        base: Some(0x600000),
                        size: Some(6),
                        permissions: Some("rw-".to_string()),
                        data: Some(b"567890"),
                        start_address: Some(0x601000),
                        param: Some(1),
                        tid: (target == &child).then_some(12),
                    };
                    profiler.record_process_event(run, &pos, target, event_type, details).unwrap();
                }
            }
            _ => {}
        }
    }
    let empty = ProcessEventDetails { base: Some(1), size: Some(0), data: Some(b""), ..Default::default() };
    profiler.record_process_event(run, &pos(40), &sample, EventType::MemRead, empty).unwrap();

    for ip in ["", "", "10.0.0.1", "10.0.0.1"] {
        profiler.record_dns_event(run, &pos(41), "example.com", ip);
    }
    let body = b"body".repeat(5000);
    for (port, headers, secure) in
        [(80, "GET /", false), (80, "GET /", false), (443, "GET /", true), (80, "", false)]
    {
        profiler.record_http_event(run, &pos(42), "example.com", port, headers, &body, secure);
    }
    profiler.record_network_event(run, &pos(43), "10.0.0.1", 53, None, NetTrafficProtocol::Unknown, b"", "");
    let (typ, proto) = (Some(NetTrafficType::DataOut), NetTrafficProtocol::Udp);
    profiler.record_network_event(run, &pos(44), "10.0.0.1", 53, typ, proto, b"dns", "winsock.send");
    profiler.record_module_load_event(run, &pos(45), "urlmon.dll", "C:\\urlmon.dll", 0x70000000, 0x1000);
    let registers = |values: &[(&str, u64)]| -> IndexMap<String, u64> {
        values.iter().map(|(name, value)| (name.to_string(), *value)).collect()
    };
    let details = ExceptionDetails {
        exception_code: 0xC0000005,
        handler_address: 0x401500,
        registers: registers(&[("eip", 1), ("eax", 2)]),
        ..Default::default()
    };
    profiler.record_exception_event(run, &pos(46), details);
    let details = ExceptionDetails {
        instruction: Some("int3".to_string()),
        exception_code: 0x80000003,
        handler_address: 0x401500,
        registers: registers(&[("eip", 1)]),
        address: Some(0x10),
        pc_module: Some("sample.exe".to_string()),
        pc_offset: Some(0x2F),
        stack: Some(vec![
            StackEntry { offset: 0, value: Some(1), region: None },
            StackEntry { offset: 4, value: None, region: None },
        ]),
    };
    profiler.record_exception_event(run, &pos(47), details);

    run.count_region_access(AccessKind::Read, 0x402000, 16, true, 1);
    assert_eq!(run.count_cached_region_accesses(AccessKind::Read, &[0x40200F, 0x402010], 2), 1);
    assert_eq!(run.count_cached_region_accesses(AccessKind::Read, &[0x402010], 1), 0);
    run.count_region_access(AccessKind::Exec, 0x401000, 16, true, 76);
    run.count_region_access(AccessKind::Exec, 0x401000, 16, false, 1);
    run.count_symbol_access(AccessKind::Read, 0x77002000, 0, || Some("kernel32.b".to_string()));
    run.count_symbol_access(AccessKind::Write, 0x77001000, 1, || Some("kernel32.a".to_string()));
    run.count_symbol_access(AccessKind::Write, 0x77003000, 1, || None);
    run.coverage.extend([0x401010, 0x401000, 0x77001000]);
    let files = [
        ("C:\\d.bin", b"payload".to_vec()),
        ("C:\\empty.bin", Vec::new()),
        ("C:\\large.bin", vec![b'A'; artifacts::MAX_EMBEDDED_FILE_SIZE + 1]),
    ];
    let files = files.map(|(path, data)| {
        let StoredFile { sha256, data_ref } = profiler.store_dropped_file(&data);
        DroppedFile { path: path.to_string(), size: data.len() as u64, sha256, data_ref }
    });
    run.dropped_files = Some(files.into());
    let data_ref = profiler.artifact_store.put_bytes(b"image");
    profiler.artifact_store.put_bytes(b"not in the report");
    run.memory_regions = vec![Arc::new(MemoryRegion {
        base: 0x400000,
        size: 5,
        permissions: "r--".to_string(),
        tag: Some("emu.module".to_string()),
        module: Some("sample.exe".to_string()),
        section: Some("headers".to_string()),
        freed: Some(false),
        data_ref: Some(data_ref),
    })];
    run.loaded_modules = vec![LoadedModule {
        name: "sample.exe".to_string(),
        path: "C:\\sample.exe".to_string(),
        base: 0x400000,
        size: 5,
    }];

    profiler.add_run(Shared::new(Run {
        r#type: Some(RunType::Thread),
        name: Some("remote".to_string()),
        start_addr: Some(0x601000),
        process_context: Some(explorer),
        error: Some(ErrorInfo { pc: Some(0x601000), ..ErrorInfo::new(ErrorType::InvalidRead) }),
        ..Run::default()
    }));
    profiler
}

/// Remove the compressed bytes of each payload, which depend on the compression library.
fn clear_payloads(report: &str) -> String {
    const START: &str = "\"encoding\":\"base64\",";
    let mut parts = report.split(START);
    let mut cleared = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let (fields, rest) = part.split_once("\"data\":\"").expect("a payload has data");
        let (_, rest) = rest.split_once('"').expect("the data ends");
        cleared.extend([START, fields, "\"data\":\"\"", rest]);
    }
    cleared
}

#[test]
fn profiler_builds_the_same_report() {
    let expected = read_values("profiler.json");
    let profiler = record_all(MemoryConfig::default(), CodeConfig::default());
    let report = profiler.get_report(true).unwrap().model_dump_json(None);
    let expected_report = clear_payloads(expected["all"].as_str().unwrap());
    assert_same_text("all", &clear_payloads(&report), &expected_report);

    let memory = MemoryConfig {
        accesses: false,
        strings: false,
        dynamic_code_contents: DynamicCodeContentsConfig { enabled: false, ..Default::default() },
        ..Default::default()
    };
    let report =
        record_all(memory, CodeConfig { coverage: false }).get_report(false).unwrap().model_dump_json(None);
    let expected_report = clear_payloads(expected["nothing"].as_str().unwrap());
    assert_same_text("nothing", &clear_payloads(&report), &expected_report);
}

#[test]
fn profiler_rounds_the_runtime_to_milliseconds() {
    let expected = read_values("profiler.json");
    for (runtime, rounded) in expected["rounded"].as_object().unwrap() {
        let profiler = Profiler { runtime: runtime.parse().unwrap(), ..Default::default() };
        assert_eq!(profiler.get_report(true).unwrap().emulation_total_runtime, rounded.as_f64().unwrap());
    }
}

#[test]
fn api_loop_lists_the_sites_with_the_most_calls_first() {
    let mut tracker = ApiLoopTracker::default();
    for i in 0..3 {
        for site in 0..20u64 {
            for _ in 0..if i == 2 { site % 3 } else { 1 } {
                let pos = TracePosition { seq: Some(i * 100 + site), tid: 1, pid: 2, ..Default::default() };
                tracker.record((format!("a.f{site}"), (site != 0).then_some(site)), &pos);
            }
        }
    }
    let expected = read_values("profiler.json");
    let actual = model_dump_json(&tracker.get_loop().unwrap(), None);
    assert_same_text("api_loop", &actual, expected["api_loop"].as_str().unwrap());
}

#[test]
fn payloads_keep_their_content() {
    let noise = Random::new(1).randbytes(300_000).unwrap();
    for data in [Vec::new(), vec![0; 1 << 20], noise] {
        let mut store = artifacts::ArtifactStore::new();
        let key = store.put_bytes(&data);
        assert_eq!(key, artifacts::get_sha256(&data));
        assert_eq!(store.get_bytes(&key).unwrap(), data);
    }
}

#[test]
fn sparse_payloads_are_the_same_as_whole_payloads() {
    const MIB: usize = 1 << 20;
    let noise = Random::new(1).randbytes(100_000).unwrap();
    // The payload ends in data, starts with zeros, and has runs of zeros around the sizes that the encoder replaces.
    let offsets = [70_000, 200_000, 300_000 + MIB, 400_000 + MIB + 0x8000, 500_000 + 5 * MIB];
    let size = offsets[4] + noise.len();
    let mut data = vec![0; size + 3 * MIB];
    for offset in offsets {
        data[offset..offset + noise.len()].copy_from_slice(&noise);
    }
    for size in [size, size + 1, size + MIB + 0x7FFF, size + MIB + 0x8000, data.len()] {
        let mut store = artifacts::ArtifactStore::new();
        let key = store.put_sparse(size as u64, || offsets.iter().map(|&offset| (offset as u64, &noise[..])));
        assert_eq!(key, artifacts::get_sha256(&data[..size]));
        assert!(store.get_bytes(&key).unwrap() == data[..size]);
        assert_eq!(store.put_bytes(&data[..size]), key);
    }
}

/// The data contains the offset of each page of a sparse payload before the page, so both have the same bytes in the same
/// order.
#[test]
fn a_payload_with_the_offsets_of_another_payload_has_another_key() {
    const PAGE: usize = 0x1000;
    const COUNT: usize = 513;
    let page = [0x41; PAGE];
    let get_parts = || (0..COUNT).map(|i| ((i * PAGE) as u64, &page[..]));
    let data: Vec<u8> =
        get_parts().flat_map(|(offset, page)| [&offset.to_le_bytes(), page].concat()).collect();
    // The first part of the data starts at the first page, because its offset is the offset of the data.
    let data = &data[8..];
    let mut store = artifacts::ArtifactStore::new();
    let key = store.put_bytes(data);
    assert_eq!(data.len(), (COUNT + 1) * PAGE);
    assert_ne!(store.put_sparse(data.len() as u64, get_parts), key);
}

#[test]
fn strings_are_the_matches_of_the_patterns() {
    let find = |pattern: &str, data: &[u8]| -> Vec<(usize, Vec<u8>)> {
        let pattern = regex::bytes::Regex::new(pattern).unwrap();
        pattern.find_iter(data).map(|found| (found.start(), found.as_bytes().to_vec())).collect()
    };
    let mut random = Random::new(1);
    for size in (0..40).chain([20_000]) {
        for alphabet in [&b"A\0"[..], b"\x1F\x20\x7F\x80\0\0", b"AAAAAAAAA\0", b"A\0\0\x01"] {
            let bytes = random.randbytes(size).unwrap();
            let data: Vec<u8> = bytes.iter().map(|byte| alphabet[*byte as usize % alphabet.len()]).collect();
            let ansi = get_ansi_strings(&data).into_iter().map(|(offset, text)| (offset, text.into_bytes()));
            assert_eq!(ansi.collect::<Vec<_>>(), find(r"(?-u)[\x20-\x7f]{4,}", &data));
            let unicode = get_unicode_strings(&data).into_iter();
            let unicode = unicode.map(|(offset, text)| (offset, encode_utf16(&text)));
            assert_eq!(unicode.collect::<Vec<_>>(), find(r"(?-u)(?:[\x20-\x7f]\x00){4,}", &data));
        }
    }
}

fn to_hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn random_numbers_are_the_same_as_in_cpython() {
    for case in read_values("rng.json").as_array().unwrap() {
        let seed = case["seed"].as_str().unwrap();
        let mut rng = Random::new(seed.parse().unwrap());
        for request in case["randbytes"].as_array().unwrap() {
            let data = rng.randbytes(request[0].as_u64().unwrap()).unwrap();
            assert_eq!(to_hex(&data), request[1], "seed {seed}, {} bytes", request[0]);
        }
        let uuid = rng.uuid4().unwrap();
        assert_eq!(to_hex(&uuid), case["uuid4"]);
        assert_eq!(to_hex(&swap_uuid_byte_order(uuid)), case["uuid4_le"]);
    }
}
