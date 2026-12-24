//! The Win32 API signature database.
//!
//! Speakeasy has handlers for a part of the Windows API (see `winenv::api`). For the other APIs, this module gives the
//! declaration of an import: the number of argument slots, the calling convention, the name and type of each parameter,
//! and the return type.
//!
//! A `SignatureSource` gives the signatures. Two sources come with Speakeasy:
//!
//! * `Win32MetadataSource::win32metadata`: the documented Win32 API, from Microsoft win32metadata.
//! * `Win32MetadataSource::phnt`: the ntdll exports that win32metadata does not document, such as the `Nt` and `Rtl`
//!   functions, from the phnt native API headers.
//!
//! The build generates the signature files, so a source checkout can be without them. A source without its file gives no
//! signatures and logs one warning.
use std::{
    collections::HashMap,
    io::Read,
    sync::{
        Arc, LazyLock, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use flate2::read::ZlibDecoder;
use indexmap::IndexMap;

use super::signature_tables::{
    FLAG_SET_LAST_ERROR, FLAG_VARIADIC, NO_STRING, SUPPORTED_FORMAT, TABLE_COUNT, Table, encode_tables,
};
use crate::{bail, errors::Result, report_types::WideInt, winenv::defs::lookup::get_value_names};

pub const CONV_STDCALL: &str = "stdcall";
pub const CONV_CDECL: &str = "cdecl";

pub const ARCH_X86: &str = "x86";
pub const ARCH_X64: &str = "x64";

/// Get the byte size of a type code kind. `None` means pointer-sized.
///
/// `ParamSig::size` gives the size of the `st` and `arr` kinds. `ip` and `up` are pointer-sized integers (LONG_PTR,
/// SIZE_T), `p` is a pointer. A pointer kind can have the type of its target: `p:u32` (DWORD*), `a:u16` (WCHAR buffer),
/// `ps:NAME` (struct pointer).
fn get_type_size(kind: &str) -> Option<usize> {
    Some(match kind {
        "v" => 0,
        "i8" | "u8" | "B" => 1,
        "i16" | "u16" => 2,
        "i32" | "u32" | "b" | "f32" => 4,
        "i64" | "u64" | "f64" => 8,
        "g" => 16,
        _ => return None,
    })
}

pub const STRING_KINDS: &[&str] = &["s", "S"];
pub const BOOL_KINDS: &[&str] = &["b", "B"];
pub const FLOAT_KINDS: &[&str] = &["f32", "f64"];
pub const AGGREGATE_KINDS: &[&str] = &["st", "g"];
pub const INT_KINDS: &[&str] = &["i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64", "ip", "up"];

/// Test whether the emulator can pass a value of this kind in a register or a stack slot.
fn is_emulation_scalar_kind(kind: &str) -> bool {
    INT_KINDS.contains(&kind) || BOOL_KINDS.contains(&kind) || ["p", "ps", "a", "s", "S", "h"].contains(&kind)
}

/// Lower-case a module name and strip its extension: `KERNEL32.dll` -> `kernel32`.
pub fn normalize_dll(name: &str) -> String {
    let mut name = name.to_lowercase();
    for extension in [".dll", ".drv", ".exe", ".cpl", ".sys"] {
        if name.ends_with(extension) {
            name.truncate(name.len() - extension.len());
            break;
        }
    }
    name
}

/// Split a type code into its kind and its qualifier.
pub fn split_code(code: &str) -> (&str, Option<&str>) {
    match code.split_once(':') {
        Some((kind, qualifier)) => (kind, Some(qualifier)),
        None => (code, None),
    }
}

/// Get the size in bytes of a value with a type code.
pub fn get_code_size(code: &str, ptr_size: usize) -> usize {
    let (kind, qualifier) = split_code(code);
    match kind {
        "st" => {
            // st:NAME:SIZE or st:NAME:SIZE32/SIZE64
            let sizes = qualifier.unwrap_or_default().rsplit(':').next().unwrap_or_default();
            let size = match sizes.split_once('/') {
                Some((_, size64)) if ptr_size == 8 => size64,
                Some((size32, _)) => size32,
                None => sizes,
            };
            size.parse().unwrap_or(0)
        }
        "arr" => {
            // arr:COUNT:ELEMCODE (inline array in a struct)
            let (count, element) = qualifier.unwrap_or("0:u8").split_once(':').unwrap_or_default();
            count.parse().unwrap_or(0) * get_code_size(element, ptr_size)
        }
        _ => get_type_size(kind).unwrap_or(ptr_size),
    }
}

/// A set of integer constants. With `is_flags`, a value can combine more than one constant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnumDef {
    pub name: &'static str,
    pub values: Vec<(&'static str, u64)>,
    pub flags: bool,
}

impl EnumDef {
    /// Render `value` with the rules of `winenv::defs::lookup::get_value_names`.
    pub fn decode(&self, value: u64) -> String {
        get_value_names(self.values.iter().copied(), value, self.flags).join("|")
    }
}

/// One field of a struct: name, type code and byte offset for each pointer size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldDef {
    pub name: &'static str,
    pub code: &'static str,
    pub offset32: usize,
    pub offset64: usize,
}

impl FieldDef {
    pub fn offset(&self, ptr_size: usize) -> usize {
        if ptr_size == 8 { self.offset64 } else { self.offset32 }
    }

    pub fn kind(&self) -> &'static str {
        split_code(self.code).0
    }

    pub fn size(&self, ptr_size: usize) -> usize {
        get_code_size(self.code, ptr_size)
    }
}

/// Layout of a struct or union.
///
/// `fields` is empty if the generator could not resolve all fields. The size is correct also then.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructDef {
    pub name: &'static str,
    pub size32: usize,
    pub size64: usize,
    pub fields: Vec<FieldDef>,
    pub is_union: bool,
}

impl StructDef {
    pub fn size(&self, ptr_size: usize) -> usize {
        if ptr_size == 8 { self.size64 } else { self.size32 }
    }
}

/// The length of the buffer of a pointer parameter, as the declaration gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BufferLength {
    /// The parameter with this index has the byte count.
    ByteCountParam(usize),
    /// The parameter with this index has the element count.
    ElementCountParam(usize),
    /// The buffer has this number of elements.
    Elements(u64),
}

/// One parameter of an API signature.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParamSig {
    pub name: &'static str,
    pub code: &'static str,
    pub flags: &'static str,
    pub buffer_len: Option<BufferLength>,
}

impl ParamSig {
    pub fn kind(&self) -> &'static str {
        split_code(self.code).0
    }

    pub fn qualifier(&self) -> Option<&'static str> {
        split_code(self.code).1
    }

    /// Name of the enum of an integer parameter, if any.
    pub fn enum_name(&self) -> Option<&'static str> {
        self.qualifier().filter(|_| INT_KINDS.contains(&self.kind()))
    }

    /// Type code of the target of a pointer or buffer parameter, if known.
    pub fn pointee(&self) -> Option<&'static str> {
        match self.kind() {
            "p" | "a" => self.qualifier(),
            "s" => Some("u8"),
            "S" => Some("u16"),
            _ => None,
        }
    }

    /// Size in bytes of one target element, or `None` for an opaque pointer (void*).
    pub fn elem_size(&self, ptr_size: usize) -> Option<usize> {
        self.pointee().map(|code| get_code_size(code, ptr_size))
    }

    /// A parameter without a direction is an input.
    pub fn is_in(&self) -> bool {
        self.flags.contains('i') || !self.flags.contains('o')
    }

    pub fn is_out(&self) -> bool {
        self.flags.contains('o')
    }

    pub fn is_optional(&self) -> bool {
        self.flags.contains('?')
    }

    /// Size in bytes of the value of the parameter for `ptr_size`.
    pub fn size(&self, ptr_size: usize) -> usize {
        get_code_size(self.code, ptr_size)
    }

    /// Number of pointer-sized argument slots this parameter occupies.
    pub fn slots(&self, ptr_size: usize) -> usize {
        if ptr_size == 8 && AGGREGATE_KINDS.contains(&self.kind()) {
            // Win64 passes an aggregate of 1, 2, 4 or 8 bytes in one slot, and other aggregates by reference in one
            // slot.
            return 1;
        }
        self.size(ptr_size).div_ceil(ptr_size).max(1)
    }

    /// Mask that gets a parameter narrower than a slot from the slot value, or `None`.
    pub fn value_mask(&self, ptr_size: usize) -> Option<u64> {
        let size = self.size(ptr_size);
        let is_narrow = size > 0 && size < ptr_size && !AGGREGATE_KINDS.contains(&self.kind());
        is_narrow.then(|| (1 << (size * 8)) - 1)
    }
}

/// Signature of an exported API function.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FuncSig {
    pub name: &'static str,
    pub dll: &'static str,
    pub ret: &'static str,
    pub params: Vec<ParamSig>,
    /// The calling convention, `CONV_STDCALL` or `CONV_CDECL`.
    pub conv: &'static str,
    pub variadic: bool,
    /// The architectures that have the function, or `None` for all of them.
    pub arch: Option<Vec<&'static str>>,
    pub set_last_error: bool,
    pub skip: Option<&'static str>,
    pub source: &'static str,
}

impl FuncSig {
    pub fn ret_kind(&self) -> &'static str {
        split_code(self.ret).0
    }

    pub fn supports_arch(&self, arch: &str) -> bool {
        self.arch.as_ref().is_none_or(|names| names.contains(&arch))
    }

    /// Return true if the emulator can call this function from the signature, without a handler.
    ///
    /// The emulator can call a cdecl or stdcall function whose arguments and return value are integers, pointers or
    /// structs passed by value. It cannot call a variadic function, a declaration with a skip marker, or a function with
    /// floating-point arguments, a struct return value or a return value wider than a pointer (EDX:EAX on x86). On x86, a
    /// 64-bit integer or a struct argument uses more than one stack slot. On x64, a struct argument uses one slot. The
    /// result does not change the exports of a module or the handlers and hooks that can run.
    pub fn supports_emulation(&self, ptr_size: usize) -> bool {
        let arch = if ptr_size == 4 { ARCH_X86 } else { ARCH_X64 };
        if !self.supports_arch(arch) || self.skip.is_some() || self.variadic {
            return false;
        }
        if ![CONV_CDECL, CONV_STDCALL].contains(&self.conv) {
            return false;
        }
        let is_scalar_result =
            is_emulation_scalar_kind(self.ret_kind()) && get_code_size(self.ret, ptr_size) <= ptr_size;
        if self.ret_kind() != "v" && !is_scalar_result {
            return false;
        }
        self.params
            .iter()
            .all(|param| is_emulation_scalar_kind(param.kind()) || AGGREGATE_KINDS.contains(&param.kind()))
    }

    pub fn slot_layout(&self, ptr_size: usize) -> Vec<usize> {
        self.params.iter().map(|param| param.slots(ptr_size)).collect()
    }

    /// Total number of argument slots of a call. This is the `argc` of a handler.
    pub fn slot_count(&self, ptr_size: usize) -> usize {
        self.params.iter().map(|param| param.slots(ptr_size)).sum()
    }

    /// Join the raw argument slots into one integer for each parameter.
    ///
    /// A parameter with more than one slot, such as a 64-bit integer or a struct passed by value on x86, gets its slots
    /// in little-endian order. A parameter narrower than a slot gets only the bits of its size.
    pub fn values_from_slots(&self, mut slots: &[u64], ptr_size: usize) -> Vec<WideInt> {
        let mut values = Vec::with_capacity(self.params.len());
        for param in &self.params {
            let (value, rest) = slots.split_at(param.slots(ptr_size).min(slots.len()));
            slots = rest;
            let value = WideInt::from_slots(value, ptr_size);
            values.push(match param.value_mask(ptr_size) {
                Some(mask) => (value.low_u64() & mask).into(),
                None => value,
            });
        }
        values
    }
}

/// Read a little-endian unsigned integer from emulated memory: `read_uint(address, size)`. The result is `None` if the
/// address is unmapped.
pub type ReadUInt<'a> = dyn FnMut(u64, usize) -> Option<u64> + 'a;

/// Get the value of the count or size parameter `index` of a call with the argument `values`.
///
/// Read a count passed by pointer (`PDWORD pcbSize`) with `read_uint`. Return `None` for a NULL or output pointer, an
/// unmapped pointer or other parameter types.
pub fn buffer_count(
    sig: &FuncSig,
    index: usize,
    values: &[WideInt],
    ptr_size: usize,
    read_uint: &mut ReadUInt,
) -> Option<u64> {
    let param = sig.params.get(index)?;
    let value = values.get(index)?.low_u64();
    match (param.kind(), param.qualifier()) {
        ("p", None) => Some(value),
        ("p", Some(_)) => {
            // Only an input pointer has a count before the call
            if value == 0 || !param.is_in() {
                return None;
            }
            let size = param.elem_size(ptr_size).filter(|size| *size != 0).unwrap_or(ptr_size);
            read_uint(value, size)
        }
        (kind, _) => INT_KINDS.contains(&kind).then_some(value),
    }
}

/// Get the size in bytes of the buffer of an out pointer parameter, as the declaration gives it.
///
/// Return `None` if the signature does not give the size, for example for a `void*` without a size. A buffer or string
/// without a declared size counts one element, so a string gets only its terminator. The size can be more than 64 bits
/// can hold, because the guest gives the count.
pub fn out_buffer_size(
    sig: &FuncSig,
    index: usize,
    values: &[WideInt],
    ptr_size: usize,
    db: &SignatureDatabase,
    read_uint: &mut ReadUInt,
) -> Option<u128> {
    let param = sig.params.get(index)?;
    let elem_size = param.elem_size(ptr_size).map(|size| size as u128);
    match param.buffer_len {
        Some(BufferLength::ByteCountParam(count)) => {
            return buffer_count(sig, count, values, ptr_size, read_uint).map(u128::from);
        }
        Some(BufferLength::ElementCountParam(count)) => {
            let count = buffer_count(sig, count, values, ptr_size, read_uint)?;
            return elem_size.map(|size| u128::from(count) * size);
        }
        Some(BufferLength::Elements(count)) => return elem_size.map(|size| u128::from(count) * size),
        None => {}
    }
    match param.kind() {
        "ps" => param
            .qualifier()
            .and_then(|name| db.lookup_struct(name))
            .map(|layout| layout.size(ptr_size) as u128),
        "p" | "a" | "s" | "S" => elem_size,
        _ => None,
    }
}

/// A provider of API signatures.
pub trait SignatureSource: Send + Sync {
    fn name(&self) -> &'static str;

    /// Test whether this source has signatures.
    fn is_available(&self) -> bool;

    /// Return the signature for `dll!func` on `arch` (`x86` or `x64`), if known.
    fn lookup(&self, dll: &str, func: &str, arch: &str) -> Option<&'static FuncSig>;

    /// Get the declarations of `dll` for `arch`, also those that the emulator cannot call.
    ///
    /// The default is empty, so a source that has only `lookup` adds no exports.
    fn iter_functions(&self, _dll: &str, _arch: &str) -> Vec<&'static FuncSig> {
        Vec::new()
    }

    /// Return the enum that a type code qualifier names, if this source has it.
    fn lookup_enum(&self, _name: &str) -> Option<&'static EnumDef> {
        None
    }

    /// Return the layout of struct `name` (the qualifier of a `ps:` code), if known.
    fn lookup_struct(&self, _name: &str) -> Option<&'static StructDef> {
        None
    }
}

/// The data of a signature file.
struct Tables {
    words: Vec<u32>,
    /// The start of each table in `words`.
    starts: [usize; TABLE_COUNT],
    sizes: [usize; TABLE_COUNT],
    text: &'static str,
}

impl Tables {
    /// Read the result of `encode_tables`.
    fn from_bytes(data: &[u8]) -> Self {
        let get_words = |data: &[u8]| -> Vec<u32> {
            data.as_chunks().0.iter().map(|word| u32::from_le_bytes(*word)).collect()
        };
        let (header, data) = data.split_at(TABLE_COUNT * 4);
        let sizes: Vec<usize> = get_words(header).into_iter().map(|size| size as usize).collect();
        let (words, text) = data.split_at(sizes.iter().sum::<usize>() * 4);
        let mut starts = [0; TABLE_COUNT];
        for index in 1..TABLE_COUNT {
            starts[index] = starts[index - 1] + sizes[index - 1];
        }
        let text = String::from_utf8(text.to_vec()).expect("the text of the tables is UTF-8");
        // The signatures refer to the text until the end of the process.
        let text = Box::leak(text.into_boxed_str());
        Self { words: get_words(words), starts, sizes: std::array::from_fn(|index| sizes[index]), text }
    }

    fn get_rows<const N: usize>(&self, table: Table) -> &[[u32; N]] {
        let start = self.starts[table as usize];
        self.words[start..start + self.sizes[table as usize]].as_chunks().0
    }

    /// Get `count` rows of a table.
    fn get_range<const N: usize>(&self, table: Table, first: u32, count: u32) -> &[[u32; N]] {
        &self.get_rows(table)[first as usize..(first + count) as usize]
    }

    fn get_string(&self, number: u32) -> &'static str {
        let start = self.starts[Table::StringOffsets as usize] + number as usize;
        &self.text[self.words[start] as usize..self.words[start + 1] as usize]
    }

    fn get_optional_string(&self, number: u32) -> Option<&'static str> {
        (number != NO_STRING).then(|| self.get_string(number))
    }

    /// Find the row of a name in a table that is sorted by its first column.
    fn find_row<const N: usize>(&self, table: Table, name: &str) -> Option<usize> {
        self.get_rows::<N>(table).binary_search_by(|row| self.get_string(row[0]).cmp(name)).ok()
    }

    /// Get the numbers of the declarations of a function.
    fn get_declarations(&self, function: usize) -> std::ops::Range<usize> {
        let functions = self.get_rows::<2>(Table::Functions);
        let end = functions
            .get(function + 1)
            .map_or(self.get_rows::<8>(Table::Declarations).len(), |row| row[1] as usize);
        functions[function][1] as usize..end
    }

    fn supports_arch(&self, declaration: usize, arch: &str) -> bool {
        let architectures = self.get_rows::<8>(Table::Declarations)[declaration][6];
        self.get_optional_string(architectures).is_none_or(|names| names.split(',').any(|name| name == arch))
    }
}

/// The definitions that a caller asked for, by their row.
struct DefinitionCache<T: 'static>(Mutex<HashMap<usize, &'static T>>);

impl<T> Default for DefinitionCache<T> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<T> DefinitionCache<T> {
    /// Get the definition of a row. A definition stays in memory until the end of the process.
    fn get(&self, row: usize, make: impl FnOnce() -> T) -> &'static T {
        lock(&self.0).entry(row).or_insert_with(|| Box::leak(Box::new(make())))
    }
}

/// Signatures from a signature file, which `scripts/gen_win32_signatures.py` or a similar script generates.
///
/// The index key is the function name. win32metadata records the DLL that implements a function
/// (`KERNEL32.dll!K32EnumProcesses`), not the DLL that a sample imports it from (`psapi.dll!EnumProcesses`). So `lookup`
/// uses the DLL only to select one of the declarations of a name and to add name prefixes.
pub struct Win32MetadataSource {
    name: &'static str,
    /// The compressed tables. They are empty if the build had no signature file.
    data: &'static [u8],
    tables: OnceLock<Option<Tables>>,
    /// The first declaration number and the function row of each declaration of a DLL, sorted by name.
    functions_by_dll: OnceLock<HashMap<String, Vec<(usize, usize)>>>,
    signatures: DefinitionCache<FuncSig>,
    enums: DefinitionCache<EnumDef>,
    structs: DefinitionCache<StructDef>,
}

/// The sources that logged a warning because they have no signature file.
static HAS_WARNED: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];

impl Win32MetadataSource {
    fn new(name: &'static str, data: &'static [u8]) -> Self {
        Self {
            name,
            data,
            tables: OnceLock::new(),
            functions_by_dll: OnceLock::new(),
            signatures: DefinitionCache::default(),
            enums: DefinitionCache::default(),
            structs: DefinitionCache::default(),
        }
    }

    /// Create the source of the documented Win32 API.
    pub fn win32metadata() -> Self {
        Self::new("win32metadata", include_bytes!(concat!(env!("OUT_DIR"), "/win32json_signatures.bin")))
    }

    /// Create the source of the native API.
    ///
    /// ntdll exports all of its functions, and ntoskrnl also exports the `Nt` and `Zw` services. It has no struct
    /// layouts, so the other sources of the database give the structs of `ps:` codes.
    pub fn phnt() -> Self {
        Self::new("phnt", include_bytes!(concat!(env!("OUT_DIR"), "/phnt_signatures.bin")))
    }

    /// Create a source from the JSON document of a signature file.
    ///
    /// # Errors
    /// `EmuError::Value` if the document has a different format.
    pub fn from_document(name: &'static str, document: &serde_json::Value) -> Result<Self> {
        if document["format"] != SUPPORTED_FORMAT {
            bail!(
                Value,
                "the signature database has format {}; expected {SUPPORTED_FORMAT}",
                document["format"]
            );
        }
        let source = Self::new(name, &[]);
        let _ = source.tables.set(Some(Tables::from_bytes(&encode_tables(document))));
        Ok(source)
    }

    fn get_tables(&self) -> Option<&Tables> {
        let load = || {
            if self.data.is_empty() {
                let is_phnt = self.name == "phnt";
                let (file, generator) = if is_phnt {
                    ("phnt_signatures.json.gz", "scripts/gen_phnt_signatures.py")
                } else {
                    ("win32json_signatures.json.gz", "scripts/gen_win32_signatures.py")
                };
                if !HAS_WARNED[usize::from(is_phnt)].swap(true, Ordering::Relaxed) {
                    log::warn!(
                        "{} signature database not found at resources/win32/{file}; unhooked imports it covers will not \
                         be decoded (run {generator} or `just gen-signatures`)",
                        self.name
                    );
                }
                return None;
            }
            let mut data = Vec::new();
            ZlibDecoder::new(self.data).read_to_end(&mut data).expect("the embedded tables are valid");
            let tables = Tables::from_bytes(&data);
            log::debug!(
                "Loaded {} API signatures ({} {})",
                tables.get_rows::<2>(Table::Functions).len(),
                self.name,
                tables.get_optional_string(tables.get_rows::<2>(Table::Source)[0][0]).unwrap_or("None"),
            );
            Some(tables)
        };
        self.tables.get_or_init(load).as_ref()
    }

    /// Get the number of functions.
    pub fn count_functions(&self) -> usize {
        self.get_tables().map_or(0, |tables| tables.get_rows::<2>(Table::Functions).len())
    }

    fn get_source_string(&self, column: usize) -> Option<&'static str> {
        let tables = self.get_tables()?;
        tables.get_optional_string(tables.get_rows::<2>(Table::Source)[0][column])
    }

    /// Get the version of the metadata.
    pub fn get_version(&self) -> Option<&'static str> {
        self.get_source_string(0)
    }

    pub fn get_commit(&self) -> Option<&'static str> {
        self.get_source_string(1)
    }

    pub fn canonical_dll(&self, dll: &str) -> String {
        let dll = normalize_dll(dll);
        let alias = self.get_tables().and_then(|tables| {
            let row = tables.find_row::<2>(Table::DllAliases, &dll)?;
            Some(tables.get_string(tables.get_rows::<2>(Table::DllAliases)[row][1]).to_owned())
        });
        alias.unwrap_or(dll)
    }

    fn get_functions_by_dll<'a>(&'a self, tables: &Tables) -> &'a HashMap<String, Vec<(usize, usize)>> {
        self.functions_by_dll.get_or_init(|| {
            let mut dlls: HashMap<u32, Vec<(usize, usize)>> = HashMap::new();
            let declarations = tables.get_rows::<8>(Table::Declarations);
            for function in 0..tables.get_rows::<2>(Table::Functions).len() {
                for declaration in tables.get_declarations(function) {
                    dlls.entry(declarations[declaration][0]).or_default().push((function, declaration));
                }
            }
            let mut functions: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
            for (dll, declarations) in dlls {
                functions.entry(normalize_dll(tables.get_string(dll))).or_default().extend(declarations);
            }
            functions.values_mut().for_each(|declarations| declarations.sort_unstable());
            functions
        })
    }

    fn get_signature(&self, tables: &Tables, function: usize, declaration: usize) -> &'static FuncSig {
        self.signatures.get(declaration, || {
            let [dll, ret, first_param, param_count, flags, conv, arch, skip] =
                tables.get_rows(Table::Declarations)[declaration];
            let make_param = |[name, code, flags, how, count]: &[u32; 5]| ParamSig {
                name: tables.get_string(*name),
                code: tables.get_string(*code),
                flags: tables.get_string(*flags),
                buffer_len: tables.get_optional_string(*how).map(|how| match how {
                    "n" => BufferLength::ByteCountParam(*count as usize),
                    "c" => BufferLength::ElementCountParam(*count as usize),
                    _ => BufferLength::Elements((*count).into()),
                }),
            };
            FuncSig {
                name: tables.get_string(tables.get_rows::<2>(Table::Functions)[function][0]),
                dll: tables.get_string(dll),
                ret: tables.get_string(ret),
                params: tables
                    .get_range(Table::Params, first_param, param_count)
                    .iter()
                    .map(make_param)
                    .collect(),
                conv: tables.get_string(conv),
                variadic: flags & FLAG_VARIADIC != 0,
                arch: tables.get_optional_string(arch).map(|names| names.split(',').collect()),
                set_last_error: flags & FLAG_SET_LAST_ERROR != 0,
                skip: tables.get_optional_string(skip),
                source: self.name,
            }
        })
    }
}

impl SignatureSource for Win32MetadataSource {
    fn name(&self) -> &'static str {
        self.name
    }

    fn is_available(&self) -> bool {
        self.count_functions() != 0
    }

    /// Get the declarations of `dll` for `arch`, in name order.
    ///
    /// Unlike `lookup`, use only the declarations of this DLL, without DLL aliases or name prefixes. For each name, get
    /// the first declaration for `arch`, also if it has a skip marker.
    fn iter_functions(&self, dll: &str, arch: &str) -> Vec<&'static FuncSig> {
        let Some(tables) = self.get_tables() else { return Vec::new() };
        let Some(declarations) = self.get_functions_by_dll(tables).get(&normalize_dll(dll)) else {
            return Vec::new();
        };
        let mut signatures = Vec::new();
        let mut last_function = None;
        for (function, declaration) in declarations {
            if last_function != Some(function) && tables.supports_arch(*declaration, arch) {
                last_function = Some(function);
                signatures.push(self.get_signature(tables, *function, *declaration));
            }
        }
        signatures
    }

    fn lookup(&self, dll: &str, func: &str, arch: &str) -> Option<&'static FuncSig> {
        let tables = self.get_tables()?;
        let dll = self.canonical_dll(dll);
        let prefixes =
            tables.get_rows::<2>(Table::NamePrefixes).iter().filter(|row| tables.get_string(row[0]) == dll);
        let names = prefixes.map(|row| format!("{}{func}", tables.get_string(row[1])));
        let functions = [func.to_owned()].into_iter().chain(names);
        let candidates: Vec<(usize, usize)> = functions
            .filter_map(|name| tables.find_row::<2>(Table::Functions, &name))
            .flat_map(|function| {
                tables.get_declarations(function).map(move |declaration| (function, declaration))
            })
            .filter(|(_, declaration)| tables.supports_arch(*declaration, arch))
            .collect();

        // Use the declaration of the DLL of the import. Else use the first declaration of the name, because most names
        // have only one.
        let get_dll =
            |declaration: usize| tables.get_string(tables.get_rows::<8>(Table::Declarations)[declaration][0]);
        let matching = candidates.iter().find(|(_, declaration)| get_dll(*declaration) == dll);
        let (function, declaration) = *matching.or(candidates.first())?;
        if matching.is_none() {
            log::debug!("signature for {dll}.{func} taken from {} (name-only match)", get_dll(declaration));
        }
        Some(self.get_signature(tables, function, declaration))
    }

    fn lookup_enum(&self, name: &str) -> Option<&'static EnumDef> {
        let tables = self.get_tables()?;
        let row = tables.find_row::<4>(Table::Enums, name)?;
        Some(self.enums.get(row, || {
            let [name, first, count, flags] = tables.get_rows(Table::Enums)[row];
            let make_value = |[name, low, high]: &[u32; 3]| {
                (tables.get_string(*name), u64::from(*low) | (u64::from(*high) << 32))
            };
            EnumDef {
                name: tables.get_string(name),
                values: tables.get_range(Table::EnumValues, first, count).iter().map(make_value).collect(),
                flags: flags != 0,
            }
        }))
    }

    fn lookup_struct(&self, name: &str) -> Option<&'static StructDef> {
        let tables = self.get_tables()?;
        let row = tables.find_row::<6>(Table::Structs, name)?;
        Some(self.structs.get(row, || {
            let [name, size32, size64, first, count, is_union] = tables.get_rows(Table::Structs)[row];
            let make_field = |[name, code, offset32, offset64]: &[u32; 4]| FieldDef {
                name: tables.get_string(*name),
                code: tables.get_string(*code),
                offset32: *offset32 as usize,
                offset64: *offset64 as usize,
            };
            StructDef {
                name: tables.get_string(name),
                size32: size32 as usize,
                size64: size64 as usize,
                fields: tables.get_range(Table::Fields, first, count).iter().map(make_field).collect(),
                is_union: is_union != 0,
            }
        }))
    }
}

type Functions = Arc<IndexMap<&'static str, &'static FuncSig>>;

/// An ordered list of signature sources. The first source with an answer wins.
pub struct SignatureDatabase {
    sources: Vec<Box<dyn SignatureSource>>,
    functions: Mutex<HashMap<(String, String), Functions>>,
    id: u64,
}

fn get_next_id() -> u64 {
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

impl SignatureDatabase {
    pub fn new(sources: Vec<Box<dyn SignatureSource>>) -> Self {
        Self { sources, functions: Mutex::default(), id: get_next_id() }
    }

    /// Get a number that identifies the database and its sources.
    pub fn get_id(&self) -> u64 {
        self.id
    }

    pub fn get_sources(&self) -> &[Box<dyn SignatureSource>] {
        &self.sources
    }

    pub fn add_source(&mut self, source: Box<dyn SignatureSource>, is_first: bool) {
        lock(&self.functions).clear();
        self.id = get_next_id();
        self.sources.insert(if is_first { 0 } else { self.sources.len() }, source);
    }

    pub fn is_available(&self) -> bool {
        self.sources.iter().any(|source| source.is_available())
    }

    pub fn lookup(&self, dll: &str, func: &str, arch: &str) -> Option<&'static FuncSig> {
        self.sources.iter().find_map(|source| source.lookup(dll, func, arch))
    }

    /// Get the declarations of one DLL, by name.
    ///
    /// The names come from `iter_functions` of each source, not from `lookup` or `FuncSig::supports_emulation`. The first
    /// source that declares a name wins.
    pub fn get_functions(&self, dll: &str, arch: &str) -> Functions {
        let make_functions = || {
            let mut functions = IndexMap::new();
            for signature in self.sources.iter().flat_map(|source| source.iter_functions(dll, arch)) {
                functions.entry(signature.name).or_insert(signature);
            }
            Arc::new(functions)
        };
        let key = (normalize_dll(dll), arch.to_owned());
        lock(&self.functions).entry(key).or_insert_with(make_functions).clone()
    }

    pub fn lookup_enum(&self, name: &str) -> Option<&'static EnumDef> {
        self.sources.iter().find_map(|source| source.lookup_enum(name))
    }

    pub fn lookup_struct(&self, name: &str) -> Option<&'static StructDef> {
        self.sources.iter().find_map(|source| source.lookup_struct(name))
    }
}

/// Get the shared database of the bundled win32metadata and phnt signatures.
pub fn get_default_database() -> &'static SignatureDatabase {
    static DATABASE: LazyLock<SignatureDatabase> = LazyLock::new(|| {
        SignatureDatabase::new(vec![
            Box::new(Win32MetadataSource::win32metadata()),
            Box::new(Win32MetadataSource::phnt()),
        ])
    });
    &DATABASE
}
