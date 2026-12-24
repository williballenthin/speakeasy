//! Compare the loaders and the modules around them with the values in `cases.json`, which `generate.py` writes.
//!
//! Set `LOADER_CASES` to a file with more cases to run a longer test.
use std::{cell::RefCell, collections::BTreeSet, env, fs};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use speakeasy::{
    disasm::Disassembler,
    errors::{EmuError, Result},
    pe::PeError,
    profiler_events::ApiArgType,
    pyutil::datetime::DateTime,
    windows::{
        api_image::{ApiModuleLoader, HandlerNames, encode_api_stub, encode_jump},
        call_site::{CallSiteDecoder, GuestState, find_call_site},
        common::{
            PeParser, THISCALL_MEMBER, get_datetime_from_filetime, get_dll_hosts, get_filetime,
            normalize_dll_name,
        },
        export_manifest::{
            ExportManifest, get_export_manifest, get_export_names, get_ordinal_name, get_ordinal_names,
            get_resource_names,
        },
        loaders::{
            LoadedImage, PeLoader, ResourceId, RuntimeModule, ShellcodeLoader, get_prot_string,
            is_dep_enabled, perms_from_section_chars, relocate_image, validate_forwarder,
        },
        mapped_imports::get_import_slots,
        unwind::{
            FunctionTable, RuntimeFunction, lookup_function_entry, read_function_table,
            search_function_table, virtual_unwind,
        },
    },
    winenv::{
        api::{
            sigdb::{
                BufferLength, FuncSig, SignatureDatabase, Win32MetadataSource, get_default_database,
                out_buffer_size,
            },
            sigfmt::{ArgFormatter, RenderedArg, get_call_args},
        },
        defs::windows::windows::CONTEXT64,
    },
};

thread_local! {
    /// The warnings of the current test.
    static MESSAGES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

struct Collector;

impl log::Log for Collector {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Warn
    }

    fn log(&self, record: &log::Record) {
        // The database logs a warning if the build has no signature files.
        if self.enabled(record.metadata()) && !record.target().ends_with("sigdb") {
            MESSAGES.with_borrow_mut(|messages| messages.push(record.args().to_string()));
        }
    }

    fn flush(&self) {}
}

fn take_messages() -> Vec<String> {
    MESSAGES.take()
}

fn load_cases(name: &str) -> Value {
    let _ = log::set_logger(&Collector);
    log::set_max_level(log::LevelFilter::Warn);
    let path = env::var("LOADER_CASES");
    let path =
        path.unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/tests/loaders/cases.json").to_owned());
    let mut cases: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    cases[name].take()
}

fn get_list(value: &Value) -> &[Value] {
    value.as_array().unwrap()
}

fn get_str(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn get_u64(value: &Value) -> u64 {
    value.as_u64().unwrap()
}

fn decode_hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|index| u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap())
        .collect()
}

fn encode_hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn get_digest(data: &[u8]) -> String {
    encode_hex(&Sha256::digest(data))
}

/// Compare two values, and show only the parts that are different.
fn assert_same(actual: &Value, expected: &Value, context: &str) {
    match (actual, expected) {
        (Value::Object(left), Value::Object(right)) if left.keys().eq(right.keys()) => {
            left.iter().for_each(|(key, value)| assert_same(value, &right[key], &format!("{context}/{key}")));
        }
        (Value::Array(left), Value::Array(right)) if left.len() == right.len() => {
            for (index, (left, right)) in left.iter().zip(right).enumerate() {
                assert_same(left, right, &format!("{context}/{index}"));
            }
        }
        _ => assert_eq!(actual, expected, "{context}"),
    }
}

/// Guest memory: some ranges, and errors for the rest.
struct Memory(Vec<(u64, Vec<u8>)>);

impl Memory {
    fn from_case(case: &Value) -> Self {
        let make_range = |range: &Value| {
            let mut data = vec![0; get_u64(&range[1]) as usize];
            for chunk in get_list(&range[2]) {
                let bytes = decode_hex(get_str(&chunk[1]));
                data[get_u64(&chunk[0]) as usize..][..bytes.len()].copy_from_slice(&bytes);
            }
            (get_u64(&range[0]), data)
        };
        Self(get_list(case).iter().map(make_range).collect())
    }

    fn read(&self, address: u64, size: usize) -> Result<Vec<u8>> {
        for (start, data) in &self.0 {
            let offset = address.wrapping_sub(*start) as usize;
            if address >= *start && offset.checked_add(size).is_some_and(|end| end <= data.len()) {
                return Ok(data[offset..offset + size].to_vec());
            }
        }
        Err(EmuError::Value("unmapped memory".to_owned()))
    }
}

fn describe_error(error: PeError) -> Value {
    let kind = match error {
        PeError::Format(_) => "format",
        PeError::Value(_) => "value",
        PeError::Other(_) => "other",
    };
    json!([kind, error.to_string()])
}

fn collect<T: Into<Value>>(values: impl IntoIterator<Item = T>) -> Value {
    values.into_iter().map(Into::into).collect()
}

fn sort<T: Ord + serde::Serialize>(values: impl IntoIterator<Item = T>) -> Value {
    json!(BTreeSet::from_iter(values))
}

fn describe_image(image: &LoadedImage) -> Value {
    let exports = &*image.exports;
    let get_id = |id: &ResourceId| match id {
        ResourceId::Id(id) => json!(id),
        ResourceId::Name(name) => json!(name),
    };
    let metadata = image.pe_metadata.as_ref().map(|m| {
        let resources = m
            .resources
            .iter()
            .map(|r| json!([get_id(&r.id), r.data_rva, r.size, get_id(&r.type_id), r.entry_rva, r.lang_id]));
        json!([m.subsystem, m.timestamp, m.machine, m.magic, m.dll_characteristics, collect(resources)])
    });
    json!({
        "arch": image.arch,
        "module_type": image.module_type.as_str(),
        "name": image.name,
        "emu_path": image.emu_path,
        "image_base": image.image_base,
        "image_size": image.image_size,
        "regions": collect(
            image.regions.iter().map(|r| json!([r.base, r.data.len(), get_digest(&r.data), r.name, r.perms]))
        ),
        "imports": collect(
            image.imports.iter().map(|i| json!([i.iat_address, i.dll_name, i.func_name, i.source.as_str()]))
        ),
        "exports": collect(
            exports.entries.iter().map(|e| {
                json!([e.name.as_deref(), e.address, e.ordinal, e.kind.as_str(), e.forwarder.as_deref()])
            })
        ),
        "first": sort(exports.first.iter().map(|(rva, index)| (*rva, exports.entries[*index].ordinal))),
        "first_names": sort(exports.first_names.iter().map(|(rva, name)| (*rva, name.to_string()))),
        "names": sort(exports.names.iter().map(|(name, rva)| (encode_hex(name.as_bytes()), *rva))),
        "ordinals": sort(exports.ordinals.iter().map(|(ordinal, rva)| (*ordinal, *rva))),
        "rvas": exports.rvas,
        "stubs": exports.stubs,
        "stub_numbers": sort(exports.stub_numbers.iter().map(|(rva, number)| (*rva, *number))),
        "data": exports.data,
        "entry_points": image.entry_points,
        "visible_in_peb": image.visible_in_peb,
        "stack_size": image.stack_size,
        "tls_callbacks": image.tls_callbacks,
        "tls_directory": image.tls_directory,
        "resource_directory": image.resource_directory,
        "sections": collect(
            image.sections.iter().map(|s| json!([s.name, s.virtual_address, s.virtual_size, s.perms]))
        ),
        "metadata": metadata,
        "source": image.source.as_str(),
        "relocations": image.relocations.as_ref().map(|r| collect(r.iter().map(|r| json!([r.rva, r.r#type])))),
        "problems": image.problems,
        "is_dep_enabled": is_dep_enabled(image),
    })
}

fn describe_parser(data: &[u8], result: &mut serde_json::Map<String, Value>) -> Result<(), PeError> {
    let mut pe = PeParser::new(None, Some(data.to_vec()), "emu")?;
    let imports = collect(pe.imports.iter().map(|(address, (dll, name))| json!([address, dll, name])));
    let values = json!([
        imports,
        pe.file_size,
        pe.base,
        pe.hash,
        pe.image_size,
        get_digest(&pe.mapped_image),
        pe.ep,
        pe.stack_commit,
        pe.arch,
        pe.is_dotnet(),
        pe.is_dll(),
        pe.is_exe()?
    ]);
    result.insert("parser".to_owned(), values);
    pe.rebase(pe.base + 0x20000)?;
    result.insert("rebased".to_owned(), json!([pe.base, get_digest(&pe.mapped_image), pe.imports.len()]));
    Ok(())
}

fn describe_pe(data: &[u8]) -> Value {
    take_messages();
    let mut result = serde_json::Map::new();
    match PeLoader::new(None, Some(data.to_vec()), "C:\\Windows\\Rich.X.dll").make_image(None) {
        Err(error) => {
            result.insert("image".to_owned(), describe_error(error));
        }
        Ok(image) => {
            result.insert("image".to_owned(), describe_image(&image));
            for base in [image.image_base + 0x20000, 0x10000] {
                let value = match relocate_image(&image, base) {
                    Err(error) => json!(error.to_string()),
                    Ok(relocated) => {
                        let module = RuntimeModule::new(relocated);
                        let exports = module.get_exports();
                        let exports =
                            exports.iter().map(|export| json!([export.name.as_deref(), export.address]));
                        json!([
                            describe_image(&module.image),
                            module.to_string(),
                            module.get_ep(),
                            module.file_stem,
                            collect(exports)
                        ])
                    }
                };
                result.insert(format!("at_{base:x}"), value);
            }
        }
    }
    result.insert("log".to_owned(), json!(take_messages()));
    if let Err(error) = describe_parser(data, &mut result) {
        result.insert("parser_error".to_owned(), describe_error(error));
    }
    Value::Object(result)
}

#[test]
fn pe_files() {
    let cases = load_cases("pe");
    for case in get_list(&cases) {
        let data = decode_hex(get_str(&case["file"]));
        let arch = get_u64(&case["arch"]) as u32;
        assert_same(&describe_pe(&data), &case["expected"], &format!("{arch}"));
        let shellcode = ShellcodeLoader::new(data[0x400..0x440].to_vec(), arch).make_image();
        assert_same(&describe_image(&shellcode), &case["shellcode"], "shellcode");
        for mutation in get_list(&case["mutations"]) {
            let mut mutated = data.clone();
            for change in get_list(&mutation[0]) {
                let bytes = decode_hex(get_str(&change[1]));
                mutated[get_u64(&change[0]) as usize..][..bytes.len()].copy_from_slice(&bytes);
            }
            mutated.truncate(get_u64(&mutation[1]) as usize);
            let description = describe_pe(&mutated);
            let digest = get_digest(description.to_string().as_bytes());
            assert_eq!(digest, get_str(&mutation[2]), "{arch} {}: {description}", mutation[0]);
        }
    }
}

fn make_small_database(document: &Value) -> SignatureDatabase {
    SignatureDatabase::new(vec![Box::new(
        Win32MetadataSource::from_document("win32metadata", document).unwrap(),
    )])
}

fn leak(text: &Value) -> &'static str {
    Box::leak(get_str(text).to_owned().into_boxed_str())
}

fn make_handler(module: &str, value: Option<&Value>) -> Option<HandlerNames> {
    let value = value?;
    let functions = value[0].as_object().unwrap().iter();
    Some(HandlerNames {
        module: module.to_owned(),
        functions: functions
            .map(|(name, ordinal)| (leak(&json!(name)), ordinal.as_u64().map(|ordinal| ordinal as u32)))
            .collect(),
        data: get_list(&value[1]).iter().map(leak).collect(),
    })
}

#[test]
fn api_images() {
    let database = make_small_database(&load_cases("signatures")["document"]);
    for case in get_list(&load_cases("api_images")) {
        let name = get_str(&case["name"]);
        let handler = make_handler(name, case.get("handler"));
        let nt_handler = make_handler("ntoskrnl", case.get("nt_handler"));
        let loader = ApiModuleLoader {
            name,
            arch: get_u64(&case["arch"]) as u32,
            base: get_u64(&case["base"]),
            emu_path: get_str(&case["emu_path"]),
            signature_db: &database,
            handler: handler.as_ref(),
            nt_handler: nt_handler.as_ref(),
        };
        let expected = &case["expected"];
        match loader.make_image() {
            Ok(image) => {
                let description = describe_image(&image);
                if expected.is_string() {
                    assert_eq!(get_digest(description.to_string().as_bytes()), get_str(expected), "{name}");
                } else {
                    assert_same(&description, expected, name);
                }
            }
            Err(_) if expected == "not ASCII" => {}
            Err(error) => assert_eq!(error.to_string(), get_str(expected), "{name}"),
        }
    }
}

#[test]
fn api_stubs() {
    for case in get_list(&load_cases("stubs")) {
        let [arch, address, target] = [0, 1, 2].map(|index| get_u64(&case[index]));
        assert_eq!(encode_hex(&encode_jump(arch as u32, address, target)), case[3]);
        assert_eq!(encode_hex(&encode_api_stub(arch as u32, address, target)), case[4]);
    }
}

#[test]
fn export_files() {
    let cases = load_cases("manifests");
    for case in get_list(&cases) {
        let [root, arch, name] = [0, 1, 2].map(|index| get_str(&case[index]));
        assert!(get_resource_names(root, arch).contains(name));
        let description = if root == "exports" {
            let m = get_export_manifest(name, arch).unwrap();
            let entries = m.exports.iter().map(|e| json!([e.ordinal, e.name, e.forwarder, e.kind.as_str()]));
            json!([
                [m.file, m.export_name, m.file_version, m.timestamp, m.size_of_image, m.sha256],
                collect(entries)
            ])
        } else {
            let names = get_ordinal_names(name, arch).unwrap();
            json!([
                [],
                collect(names.names.iter().map(|e| json!([e.ordinal, e.name, e.get_kind().as_str()])))
            ])
        };
        assert_eq!(get_digest(description.to_string().as_bytes()), case[3], "{root}/{arch}/{name}");
        let count = if root == "exports" { get_export_names(name, arch).len() } else { 0 };
        assert_eq!(count as u64, case[4]);
        for ordinal in get_list(&case[5]) {
            assert_eq!(json!(get_ordinal_name(name, arch, get_u64(&ordinal[0]))), ordinal[1]);
        }
    }
    let count: usize = [("exports", "x64"), ("exports", "x86"), ("ordinals", "x64"), ("ordinals", "x86")]
        .iter()
        .map(|(root, arch)| get_resource_names(root, arch).len())
        .sum();
    assert_eq!(count, get_list(&cases).len());
    assert_eq!(get_export_manifest("missing", "x86"), None);
}

#[test]
fn malformed_manifests_are_rejected() {
    let valid = json!({
        "module": "a", "file": "a.dll", "export_name": "A.dll", "arch": "x86", "file_version": null, "timestamp": 0,
        "size_of_image": 4096, "sha256": "0".repeat(64),
        "exports": [{"ordinal": 1, "name": "A"}, {"ordinal": 2, "forwarder": "b.C"}]
    });
    let parse = |document: &Value| ExportManifest::from_json(document.to_string().as_bytes());
    parse(&valid).unwrap();
    for (pointer, value) in [
        ("/arch", json!("arm")),
        ("/sha256", json!("0")),
        ("/exports/1/ordinal", json!(0)),
        ("/exports/1/ordinal", json!(1)),
        ("/exports/1/forwarder", json!("b")),
        ("/exports/0/kind", json!("code")),
        ("/exports/0/other", json!(1)),
        ("/exports/1/name", json!("A")),
    ] {
        let mut document = valid.clone();
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        document.pointer_mut(parent).unwrap()[key] = value;
        assert!(parse(&document).is_err(), "{pointer}");
    }
}

fn describe_function(function: &RuntimeFunction) -> Value {
    json!([function.image_base, function.address, function.begin, function.end, function.unwind_info])
}

#[test]
fn unwinding() {
    for (index, case) in get_list(&load_cases("unwind")).iter().enumerate() {
        let memory = Memory::from_case(&case["memory"]);
        let mut read = |address, size| memory.read(address, size);
        let (base, pc) = (get_u64(&case["base"]), get_u64(&case["pc"]));
        let table = FunctionTable {
            identifier: base + 0x2800,
            base,
            begin: base + 0x1000,
            end: base + 0x2000,
            count: get_u64(&case["count"]),
            callback: 0,
        };
        let describe = |result: Result<Option<RuntimeFunction>>| match result {
            Ok(function) => function.as_ref().map(describe_function).into(),
            Err(_) => json!("error"),
        };
        assert_eq!(describe(search_function_table(&mut read, &table, pc)), case["search"], "{index}");
        let entries = read_function_table(&mut read, table.identifier, table.count);
        assert_eq!(entries.map_or(json!("error"), |entries| json!(entries)), case["table"], "{index}");
        let function = lookup_function_entry(&mut read, base, pc);
        assert_eq!(describe(function.clone()), case["function"], "{index}");
        let Ok(Some(function)) = function else { continue };

        let mut context = CONTEXT64::new(8);
        let registers = &case["registers"];
        macro_rules! registers {
            ($($name:ident)*) => {{
                $(context.$name = get_u64(&registers[stringify!($name)]);)*
                let result = virtual_unwind(&mut read, &function, pc, &mut context, get_u64(&case["type"]) as u32);
                (result, json!([$(context.$name,)* context.Rip]))
            }};
        }
        let (result, state) = registers!(Rax Rcx Rdx Rbx Rsp Rbp Rsi Rdi R8 R9 R10 R11 R12 R13 R14 R15);
        let c = &context;
        let xmm = [
            &c.Xmm0, &c.Xmm1, &c.Xmm2, &c.Xmm3, &c.Xmm4, &c.Xmm5, &c.Xmm6, &c.Xmm7, &c.Xmm8, &c.Xmm9,
            &c.Xmm10, &c.Xmm11, &c.Xmm12, &c.Xmm13, &c.Xmm14, &c.Xmm15,
        ];
        let actual = match result {
            Ok(frame) => json!([
                [frame.establisher_frame, frame.handler, frame.handler_data],
                state,
                collect(xmm.iter().map(|xmm| json!([xmm.Low, xmm.High])))
            ]),
            Err(_) => json!("error"),
        };
        assert_eq!(actual, case["unwound"], "{index}");
    }
}

struct CallGuest<'a> {
    memory: Memory,
    registers: &'a Value,
}

impl GuestState for CallGuest<'_> {
    fn read_register(&mut self, name: &str) -> Result<u64> {
        Ok(self.registers[name].as_u64().unwrap_or(0))
    }

    fn read_memory(&mut self, address: u64, size: usize) -> Result<Vec<u8>> {
        self.memory.read(address, size)
    }
}

#[test]
fn call_sites() {
    for (index, case) in get_list(&load_cases("call_sites")).iter().enumerate() {
        let mut guest =
            CallGuest { memory: Memory::from_case(&case["memory"]), registers: &case["registers"] };
        let mut decoder = CallSiteDecoder::new(get_u64(&case["arch"]) as u32).unwrap();
        let (return_address, entry) = (get_u64(&case["return_address"]), get_u64(&case["entry"]));
        let site = find_call_site(&mut decoder, &mut guest, return_address, entry).unwrap();
        assert_eq!(json!(site), case["expected"], "{index}");
    }
}

#[test]
fn disassembly() {
    let engines = [32, 64].map(|arch| Disassembler::new(arch).unwrap());
    for case in get_list(&load_cases("disasm")) {
        let engine = &engines[usize::from(case[0] == 64)];
        let instructions = engine.disasm_all(&decode_hex(get_str(&case[1])), get_u64(&case[2]));
        let actual = collect(instructions.iter().map(|i| json!([i.address, i.size, i.mnemonic, i.op_str])));
        assert_eq!(actual, case[3], "{} {}", case[0], case[1]);
    }
}

#[test]
fn mapped_imports() {
    let cases = load_cases("mapped_imports");
    for (index, case) in get_list(&cases).iter().enumerate() {
        take_messages();
        let memory = Memory::from_case(&case["memory"]);
        let mut read = |address, size| memory.read(address, size);
        let actual =
            match get_import_slots(&mut read, get_u64(&case["base"]), get_u64(&case["ptr_size"]) as usize) {
                Err(error) => json!(error.to_string()),
                Ok(None) => json!([]),
                Ok(Some(mut slots)) => {
                    let mut actual = Vec::new();
                    while actual.len() < 40
                        && let Some(slot) = slots.next(&mut read)
                    {
                        actual.push(json!([
                            slot.dll,
                            slot.iat,
                            slot.thunk,
                            slot.current,
                            slot.has_ilt,
                            slot.is_ordinal(),
                            slot.is_bound_externally(),
                            slot.get_reference(&mut read).ok()
                        ]));
                    }
                    json!(actual)
                }
            };
        assert_same(&actual, &case["expected"], &index.to_string());
        assert_eq!(json!(take_messages()), case["log"], "{index}");
    }
}

fn describe_signature(signature: Option<&FuncSig>, ptr_size: usize) -> Value {
    let Some(s) = signature else { return Value::Null };
    let params = s.params.iter().map(|p| {
        let length = p.buffer_len.map(|length| match length {
            BufferLength::ByteCountParam(index) => json!(["n", index]),
            BufferLength::ElementCountParam(index) => json!(["c", index]),
            BufferLength::Elements(count) => json!(["k", count]),
        });
        json!([p.name, p.code, p.flags, length, p.slots(ptr_size), p.is_in(), p.is_out()])
    });
    json!([
        s.name,
        s.dll,
        s.ret,
        collect(params),
        s.conv,
        s.variadic,
        s.arch,
        s.set_last_error,
        s.skip,
        s.supports_emulation(ptr_size)
    ])
}

#[test]
fn signatures() {
    let cases = load_cases("signatures");
    let database = make_small_database(&cases["document"]);
    for case in get_list(&cases["lookups"]) {
        let (dll, arch, ptr_size) = (get_str(&case[0]), get_str(&case[2]), get_u64(&case[3]) as usize);
        let actual = match case[1].as_str() {
            Some(name) => describe_signature(database.lookup(dll, name, arch), ptr_size),
            None => {
                let functions = database.get_functions(dll, arch);
                collect(functions.values().map(|signature| describe_signature(Some(signature), ptr_size)))
            }
        };
        assert_same(&actual, &case[4], &format!("{dll} {} {arch}", case[1]));
    }
    assert_eq!(database.lookup_enum("MISSING"), None);
}

#[test]
fn call_arguments() {
    let cases = load_cases("signatures");
    let database = make_small_database(&cases["document"]);
    for (index, case) in get_list(&cases["calls"]).iter().enumerate() {
        let memory = Memory::from_case(&case["memory"]);
        let ptr_size = get_u64(&case["ptr_size"]) as usize;
        let arch = if ptr_size == 8 { "x64" } else { "x86" };
        let signature = database.lookup("one", get_str(&case["function"]), arch).unwrap();
        let slots: Vec<u64> = get_list(&case["slots"]).iter().map(get_u64).collect();
        let values = signature.values_from_slots(&slots, ptr_size);
        let mut read_mem = |address, size| memory.read(address, size);
        let mut read_xmm = |index: usize| {
            case["xmm"][index].as_u64().ok_or_else(|| EmuError::Value("no register".to_owned()))
        };
        let mut formatter =
            ArgFormatter { db: &database, ptr_size, read_mem: &mut read_mem, read_xmm: Some(&mut read_xmm) };
        let rendered: Vec<RenderedArg> = signature
            .params
            .iter()
            .zip(&values)
            .enumerate()
            .map(|(index, (param, value))| {
                let error = RenderedArg { text: "error".to_owned(), kind: ApiArgType::Text };
                formatter.render_param(param, value, index).unwrap_or(error)
            })
            .collect();
        let args = get_call_args(signature, ptr_size, &rendered, &slots).unwrap();
        assert_same(&serde_json::to_value(args).unwrap(), &case["args"], &index.to_string());
        let mut read_uint = |address, size| {
            let data = memory.read(address, size).ok()?;
            Some(data.iter().rev().fold(0, |value, byte| (value << 8) | u64::from(*byte)))
        };
        let sizes = (0..values.len())
            .map(|param| out_buffer_size(signature, param, &values, ptr_size, &database, &mut read_uint))
            .map(|size| json!(size.map(|size| size as u64)));
        assert_same(&collect(sizes), &case["sizes"], &format!("{index} sizes"));
    }
}

#[test]
fn small_functions() {
    let cases = load_cases("common");
    for case in get_list(&cases["dlls"]) {
        let name = get_str(&case[0]);
        assert_eq!(json!(get_dll_hosts(name)), case[1]);
        assert_eq!(normalize_dll_name(name), case[2]);
    }
    for case in get_list(&cases["forwarders"]) {
        let error = validate_forwarder(get_str(&case[0])).err().map(|error| error.to_string());
        assert_eq!(json!(error), case[1], "{}", case[0]);
    }
    for case in get_list(&cases["thiscall"]) {
        assert_eq!(THISCALL_MEMBER.is_match(get_str(&case[0])), case[1], "{}", case[0]);
    }
    for case in get_list(&cases["filetimes"]) {
        let time = get_datetime_from_filetime(get_u64(&case[0])).ok();
        assert_eq!(json!(time.map(|time| get_filetime(&time))), case[1], "{}", case[0]);
    }
    let time = DateTime::fromisoformat(&format!("{}+00:00", get_str(&cases["local_time"][0]))).unwrap();
    assert_eq!(get_filetime(&time), cases["local_time"][1]);
    for case in get_list(&cases["perms"]) {
        let perms = perms_from_section_chars(get_u64(&case[0]) as u32);
        assert_eq!(json!([perms, get_prot_string(perms)]), json!([case[1], case[2]]));
    }
}

/// The signature files are not in the repository, so a build can have an empty database.
#[test]
fn default_database() {
    let database = get_default_database();
    let signature = database.lookup("kernel32.dll", "CreateFileW", "x64");
    assert_eq!(signature.is_some(), database.is_available());
}
