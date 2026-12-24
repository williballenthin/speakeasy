//! The loaders that make an image from a PE file or from shellcode, and the modules that a process has.
use std::{cell::OnceCell, collections::HashMap, fmt, rc::Rc};

use rustc_hash::FxHashMap;

use crate::{
    bail,
    common::{PERM_MEM_EXEC, PERM_MEM_NONE, PERM_MEM_READ, PERM_MEM_RWX, PERM_MEM_WRITE},
    errors::Result,
    pe::{
        ExportData, ImportData, ImportDescData, MAX_DLL_LENGTH, MAX_IMPORT_NAME_LENGTH, MAX_IMPORT_SYMBOLS,
        PeError, PeResult, RelocationData, ResourceDirEntryData, Section, is_valid_dos_filename,
        is_valid_function_name,
    },
    pyutil::{ntpath, posixpath, repr_str, rpartition},
    shared::Shared,
    string_enum,
    windows::common::{ImageSectionCharacteristics, PeParser, decode_utf8},
    winenv::arch::{ARCH_AMD64, ARCH_X86},
};

/// Check that `value` is a forwarder string in `DLL.name` or `DLL.#ordinal` form. Do not resolve the target.
///
/// # Errors
/// `EmuError::Value` if `value` is not a valid forwarder string.
pub fn validate_forwarder(value: &str) -> Result<()> {
    if value.is_empty() || value.contains('\0') {
        bail!(Value, "Invalid forwarder");
    }
    if !value.is_ascii() {
        bail!(Value, "Non-ASCII forwarder");
    }
    let (dll, _, symbol) = rpartition(value, ".");
    if dll.is_empty() || symbol.is_empty() || value.bytes().any(|c| c <= b' ' || c == 127) {
        bail!(Value, "Invalid forwarder target");
    }
    if dll.contains(['\\', '/', ':']) || dll.starts_with('.') || dll.ends_with('.') {
        bail!(Value, "Invalid forwarder module");
    }
    if let Some(digits) = symbol.strip_prefix('#') {
        let is_number = digits.bytes().all(|c| c.is_ascii_digit());
        // An ordinal of zeros has no digits after the trim, and `parse` rejects it.
        if !is_number || digits.trim_start_matches('0').parse::<u16>().is_err() {
            bail!(Value, "Invalid forwarder ordinal");
        }
    }
    Ok(())
}

/// The ID or the name of a resource.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ResourceId {
    Id(u32),
    Name(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceEntry {
    pub id: ResourceId,
    pub data_rva: u32,
    pub size: u32,
    pub type_id: ResourceId,
    /// The RVA of the IMAGE_RESOURCE_DATA_ENTRY structure. It is `None` if no section contains the structure.
    pub entry_rva: Option<u64>,
    pub lang_id: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeMetadata {
    pub subsystem: u16,
    pub timestamp: u32,
    pub machine: u16,
    pub magic: u16,
    pub resources: Vec<ResourceEntry>,
    pub dll_characteristics: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryRegion {
    pub base: u64,
    /// The copies of an image share the data.
    pub data: Rc<Vec<u8>>,
    pub name: String,
    pub perms: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionEntry {
    pub name: String,
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub perms: u32,
}

pub fn perms_from_section_chars(chars: u32) -> u32 {
    let mut perms = PERM_MEM_NONE;
    if chars & ImageSectionCharacteristics::IMAGE_SCN_MEM_READ != 0 {
        perms |= PERM_MEM_READ;
    }
    if chars & ImageSectionCharacteristics::IMAGE_SCN_MEM_WRITE != 0 {
        perms |= PERM_MEM_WRITE;
    }
    if chars & ImageSectionCharacteristics::IMAGE_SCN_MEM_EXECUTE != 0 {
        perms |= PERM_MEM_EXEC;
    }
    perms
}

pub fn get_prot_string(perms: u32) -> String {
    [(PERM_MEM_READ, 'r'), (PERM_MEM_WRITE, 'w'), (PERM_MEM_EXEC, 'x')]
        .iter()
        .map(|(perm, letter)| if perms & perm != 0 { *letter } else { '-' })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportEntry {
    pub iat_address: u64,
    pub dll_name: String,
    pub func_name: String,
    pub source: ImportSource,
}

string_enum! {
    /// The import table that has an import.
    pub enum ImportSource {
        Static = "static",
        Delay = "delay",
    }
}

string_enum! {
    pub enum ModuleType {
        Exe = "exe",
        Dll = "dll",
        Driver = "driver",
        Shellcode = "shellcode",
    }
}

string_enum! {
    /// The origin of an image. The emulator makes the synthetic image of a module with API handlers.
    pub enum ImageSource {
        GuestPe = "guest_pe",
        GuestShellcode = "guest_shellcode",
        Synthetic = "synthetic",
    }
}

string_enum! {
    pub enum ExportKind {
        Function = "function",
        Data = "data",
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportEntry {
    pub name: Option<Rc<str>>,
    pub address: u64,
    pub ordinal: u32,
    pub kind: ExportKind,
    pub forwarder: Option<Rc<str>>,
}

/// The exports of an image, by RVA, name and ordinal.
///
/// The first export at an RVA gives the kind of the entry at that RVA. A name or an ordinal that two exports use
/// selects the last export. `stubs` has the RVAs of the function exports that are not forwarders, in the order of
/// their stubs in a synthetic module. The copies of a cached synthetic image share one map.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExportMap {
    pub entries: Vec<ExportEntry>,
    /// The index in `entries` of the first export at each RVA.
    pub first: FxHashMap<u64, usize>,
    pub first_names: FxHashMap<u64, Rc<str>>,
    pub names: FxHashMap<Rc<str>, u64>,
    pub ordinals: FxHashMap<u32, u64>,
    pub rvas: Vec<u64>,
    pub stubs: Vec<u64>,
    pub stub_numbers: FxHashMap<u64, usize>,
    pub data: Vec<u64>,
}

impl ExportMap {
    pub fn from_exports(entries: Vec<ExportEntry>) -> Self {
        let mut map = Self::default();
        for (index, export) in entries.iter().enumerate() {
            let rva = export.address;
            map.first.entry(rva).or_insert_with(|| {
                if export.kind == ExportKind::Data {
                    map.data.push(rva);
                } else if export.forwarder.as_deref().is_none_or(str::is_empty) {
                    map.stub_numbers.insert(rva, map.stubs.len());
                    map.stubs.push(rva);
                }
                index
            });
            if let Some(name) = export.name.as_ref().filter(|name| !name.is_empty()) {
                map.first_names.entry(rva).or_insert_with(|| name.clone());
                map.names.insert(name.clone(), rva);
            }
            map.ordinals.insert(export.ordinal, rva);
        }
        map.rvas = map.first.keys().copied().collect();
        map.rvas.sort_unstable();
        map.entries = entries;
        map
    }
}

pub const IMAGE_REL_BASED_ABSOLUTE: u8 = 0;
pub const IMAGE_REL_BASED_HIGHLOW: u8 = 3;
pub const IMAGE_REL_BASED_DIR64: u8 = 10;

/// An entry of the base relocation table of a PE. The loader adds the base delta to the value at `rva`.
pub type BaseRelocation = RelocationData;

/// An image and its addresses.
///
/// A loader returns the image at its preferred base, `image_base`. The addresses are RVAs: the bases of the regions,
/// the IAT slots, the exports, the entry points, the TLS callbacks and the TLS and resource directories.
/// `relocate_image` returns a copy at a base, with absolute addresses, but the exports stay RVAs, so that the copies
/// share one export map. `relocations` is `None` if the image can load only at its preferred base.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedImage {
    pub arch: u32,
    pub module_type: ModuleType,
    pub name: String,
    pub emu_path: String,
    pub image_base: u64,
    pub image_size: u64,
    pub regions: Vec<MemoryRegion>,
    pub imports: Vec<ImportEntry>,
    pub exports: Rc<ExportMap>,
    pub entry_points: Vec<u64>,
    pub visible_in_peb: bool,
    pub stack_size: u64,
    /// An RVA of a callback below the image base is a negative number in two's complement.
    pub tls_callbacks: Vec<u64>,
    pub tls_directory: Option<u64>,
    pub resource_directory: Option<(u64, u64)>,
    pub sections: Vec<SectionEntry>,
    pub pe_metadata: Option<PeMetadata>,
    pub source: ImageSource,
    pub relocations: Option<Rc<Vec<BaseRelocation>>>,
    pub problems: Vec<String>,
}

impl Default for LoadedImage {
    fn default() -> Self {
        Self {
            arch: ARCH_X86,
            module_type: ModuleType::Exe,
            name: String::new(),
            emu_path: String::new(),
            image_base: 0,
            image_size: 0,
            regions: Vec::new(),
            imports: Vec::new(),
            exports: Rc::default(),
            entry_points: Vec::new(),
            visible_in_peb: true,
            stack_size: 0x12000,
            tls_callbacks: Vec::new(),
            tls_directory: None,
            resource_directory: None,
            sections: Vec::new(),
            pe_metadata: None,
            source: ImageSource::GuestPe,
            relocations: None,
            problems: Vec::new(),
        }
    }
}

pub const IMAGE_DLLCHARACTERISTICS_NX_COMPAT: u16 = 0x0100;

/// Get whether a process for `image` runs with Data Execution Prevention (DEP).
///
/// The emulator models the OptIn system policy, the default of client versions of Windows: a 32-bit process runs with
/// DEP only if its image has `IMAGE_DLLCHARACTERISTICS_NX_COMPAT` (the `/NXCOMPAT` linker option). A 64-bit process
/// always runs with DEP.
///
/// References:
/// <https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getsystemdeppolicy>
/// <https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#dll-characteristics>
pub fn is_dep_enabled(image: &LoadedImage) -> bool {
    match &image.pe_metadata {
        Some(metadata) if image.arch == ARCH_X86 => {
            metadata.dll_characteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT != 0
        }
        _ => true,
    }
}

fn get_uint(data: &[u8]) -> u64 {
    data.iter().rev().fold(0, |value, byte| (value << 8) | u64::from(*byte))
}

/// Write `base` in the ImageBase field of the PE header, in the data of the region at RVA 0.
fn write_image_base(image: &LoadedImage, data: &mut [u8], base: u64) {
    let (Some(metadata), Some(pe_offset)) = (&image.pe_metadata, data.get(0x3C..0x40)) else { return };
    let (size, field) = if metadata.magic == 0x20B { (8, 24) } else { (4, 28) };
    // The ImageBase field follows the signature, the file header and 24 or 28 bytes of the optional header.
    let offset = get_uint(pe_offset) as usize + 4 + 20 + field;
    if let Some(bytes) = data.get_mut(offset..offset + size) {
        bytes.copy_from_slice(&base.to_le_bytes()[..size]);
    }
}

/// Return a copy of the image at `base`, with absolute addresses. The exports stay RVAs.
///
/// If `base` is not the preferred base, add the difference to the value at each base relocation and write `base` in
/// the ImageBase field of the PE header, as the Windows loader does.
///
/// # Errors
/// `EmuError::Value` if the image does not fit at `base`, the image has no relocation data and `base` is not its
/// preferred base, or a base relocation is not valid.
pub fn relocate_image(image: &LoadedImage, base: u64) -> Result<LoadedImage> {
    if u128::from(base) + u128::from(image.image_size) > 1 << image.arch {
        bail!(Value, "Image does not fit in the address space at 0x{base:x}");
    }
    let delta = base.wrapping_sub(image.image_base);
    if delta != 0 && image.relocations.is_none() {
        bail!(Value, "Cannot rebase a guest PE without valid relocation data");
    }
    let mut result = image.clone();
    if delta != 0 {
        let mut order: Vec<usize> = (0..image.regions.len()).collect();
        order.sort_by_key(|index| image.regions[*index].base);
        let mut buffers: Vec<Vec<u8>> =
            order.iter().map(|index| image.regions[*index].data.to_vec()).collect();
        let starts: Vec<u64> = order.iter().map(|index| image.regions[*index].base).collect();
        for relocation in image.relocations.iter().flat_map(|relocations| relocations.iter()) {
            let size = match relocation.r#type {
                IMAGE_REL_BASED_ABSOLUTE => continue,
                IMAGE_REL_BASED_HIGHLOW => 4,
                IMAGE_REL_BASED_DIR64 => 8,
                other => bail!(Value, "Unsupported base relocation type {other}"),
            };
            let position = starts.partition_point(|start| *start <= relocation.rva);
            if position == 0 || relocation.rva + size as u64 > image.image_size {
                bail!(Value, "Base relocation lies outside the image");
            }
            let buffer = &mut buffers[position - 1];
            let offset = (relocation.rva - starts[position - 1]) as usize;
            // The part of the image after the data of the file is zeros.
            if buffer.len() < offset + size {
                buffer.resize(offset + size, 0);
            }
            let bytes = &mut buffer[offset..offset + size];
            let value = get_uint(bytes).wrapping_add(delta);
            bytes.copy_from_slice(&value.to_le_bytes()[..size]);
        }
        if starts.first() == Some(&0) {
            write_image_base(image, &mut buffers[0], base);
        }
        for (index, buffer) in order.into_iter().zip(buffers) {
            result.regions[index].data = Rc::new(buffer);
        }
    }
    let add_base = |rva: &mut u64| *rva = base.wrapping_add(*rva);
    result.image_base = base;
    result.regions.iter_mut().for_each(|region| add_base(&mut region.base));
    result.imports.iter_mut().for_each(|entry| add_base(&mut entry.iat_address));
    result.entry_points.iter_mut().for_each(add_base);
    result.tls_callbacks.iter_mut().for_each(add_base);
    result.tls_directory.iter_mut().for_each(add_base);
    result.resource_directory.iter_mut().for_each(|(rva, _)| add_base(rva));
    Ok(result)
}

/// The initialization state of a module in one process. The names follow LDR_DDAG_STATE in Windows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LoadState {
    Initializing,
    ReadyToRun,
    InitError,
}

#[derive(Debug)]
pub struct RuntimeModule {
    /// The state of the module in each process, by PID.
    pub load_states: HashMap<u32, LoadState>,
    pub image: LoadedImage,
    exports: OnceCell<Rc<Vec<ExportEntry>>>,
    pub base: u64,
    pub image_size: u64,
    pub ep: u64,
    pub arch: u32,
    pub emu_path: String,
    pub path: String,
    pub module_type: ModuleType,
    pub stack_commit: u64,
    pub visible_in_peb: bool,
    pub name: String,
    /// The file name of `emu_path` without its extension, in lowercase. `get_mod_by_name` compares it with each name.
    pub file_stem: String,
    pub sections: Vec<SectionEntry>,
    /// The bytes of a guest image after the load, only if `memory.strings` is on.
    /// `get_mem_strings` compares them with memory to find the strings that the guest writes in its image.
    pub loaded_data: Option<Vec<u8>>,
}

impl RuntimeModule {
    pub fn new(image: LoadedImage) -> Self {
        Self {
            load_states: HashMap::new(),
            exports: OnceCell::new(),
            base: image.image_base,
            image_size: image.image_size,
            ep: image.entry_points.first().map_or(0, |address| address.wrapping_sub(image.image_base)),
            arch: image.arch,
            emu_path: image.emu_path.clone(),
            path: image.emu_path.clone(),
            module_type: image.module_type,
            stack_commit: image.stack_size,
            visible_in_peb: image.visible_in_peb,
            name: image.name.clone(),
            file_stem: posixpath::splitext(ntpath::basename(&image.emu_path)).0.to_lowercase(),
            sections: image.sections.clone(),
            loaded_data: None,
            image,
        }
    }

    pub fn is_exe(&self) -> bool {
        self.image.module_type == ModuleType::Exe
    }

    pub fn is_dll(&self) -> bool {
        self.image.module_type == ModuleType::Dll
    }

    pub fn is_driver(&self) -> bool {
        self.image.module_type == ModuleType::Driver
    }

    pub fn get_base_name(&self) -> &str {
        ntpath::basename(&self.emu_path)
    }

    pub fn get_ep(&self) -> u64 {
        let ep = self.base.wrapping_add(self.ep);
        if self.arch == ARCH_X86 { ep & 0xFFFF_FFFF } else { ep }
    }

    /// Get the exports of the module, with absolute addresses.
    pub fn get_exports(&self) -> Rc<Vec<ExportEntry>> {
        let make_exports = || {
            let entries = self.image.exports.entries.iter();
            Rc::new(
                entries
                    .map(|e| ExportEntry { address: self.base.wrapping_add(e.address), ..e.clone() })
                    .collect(),
            )
        };
        self.exports.get_or_init(make_exports).clone()
    }

    pub fn get_export_by_name(&self, name: &str) -> Option<ExportEntry> {
        self.get_exports().iter().find(|export| export.name.as_deref() == Some(name)).cloned()
    }

    pub fn get_section_for_addr(&self, addr: u64) -> Option<&SectionEntry> {
        let offset = addr.checked_sub(self.base)?;
        self.sections.iter().find(|section| {
            offset.checked_sub(section.virtual_address).is_some_and(|offset| offset < section.virtual_size)
        })
    }

    pub fn get_tls_callbacks(&self) -> &[u64] {
        &self.image.tls_callbacks
    }

    pub fn get_pe_metadata(&self) -> Option<&PeMetadata> {
        self.image.pe_metadata.as_ref()
    }
}

impl fmt::Display for RuntimeModule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RuntimeModule({} at 0x{:x}, {})", repr_str(&self.image.name), self.base, self.image.source)
    }
}

pub const DLL_PROCESS_ATTACH: u64 = 1;

/// A TLS callback or the DllMain of a module, to run in one process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitRoutine {
    pub module: Shared<RuntimeModule>,
    pub address: u64,
    pub is_entry_point: bool,
    pub is_last: bool,
    pub pid: u32,
}

impl InitRoutine {
    pub fn args(&self) -> [u64; 3] {
        [self.module.borrow().base, DLL_PROCESS_ATTACH, 0]
    }
}

fn make_value_error(text: impl Into<String>) -> PeError {
    PeError::Value(text.into())
}

fn value_error<T>(text: impl Into<String>) -> PeResult<T> {
    Err(make_value_error(text))
}

/// Test whether `size` bytes at an RVA are in the image.
fn is_in_image(pe: &PeParser, rva: u64, size: u64) -> bool {
    pe.image_size.checked_sub(size).is_some_and(|last| rva <= last)
}

/// The RVA and the raw bytes of the delay import directory, and the thunk count of each descriptor.
type DelayDirectory = (u64, Vec<u8>, Vec<usize>);

/// Check the raw delay import descriptors, because the PE parser accepts malformed descriptors.
///
/// Old x86 descriptors hold VAs, and the PE parser changes their fields to RVAs. The caller writes the raw bytes
/// back, so that the mapped image has the original table.
///
/// # Errors
/// `PeError::Value` if a descriptor or its tables are outside the image or not terminated, or the attributes of a
/// descriptor are not valid for the architecture.
fn get_delay_import_directory(pe: &PeParser) -> PeResult<DelayDirectory> {
    let Some(directory) = pe.OPTIONAL_HEADER.DATA_DIRECTORY.get(13) else {
        return Ok(DelayDirectory::default());
    };
    let (rva, size) = (u64::from(directory.VirtualAddress), u64::from(directory.Size));
    if rva == 0 && size == 0 {
        return Ok(DelayDirectory::default());
    }
    if rva == 0 || size < 32 || rva + size > pe.image_size {
        return value_error("Delay import directory lies outside the image or is truncated");
    }
    let raw = pe.get_data(rva, size)?.to_vec();
    if raw.len() as u64 != size {
        return value_error("Truncated delay import directory");
    }
    let width = pe.ptr_size as u64;
    let is_slot = |rva: i128| rva > 0 && is_in_image(pe, rva as u64, width);
    let mut counts = Vec::new();
    for descriptor in raw.chunks_exact(32) {
        if descriptor.iter().all(|byte| *byte == 0) {
            return Ok((rva, raw, counts));
        }
        let get_field = |index: usize| get_uint(&descriptor[index * 4..index * 4 + 4]);
        let attributes = get_field(0);
        if attributes > 1 || pe.arch == ARCH_AMD64 && attributes != 1 {
            return value_error("Invalid delay import attributes for PE architecture");
        }
        let base = if attributes == 0 { i128::from(pe.base) } else { 0 };
        let [name, iat, names] = [1, 3, 4].map(|index| i128::from(get_field(index)) - base);
        if name <= 0 || name >= i128::from(pe.image_size) {
            return value_error("Delay import DLL name lies outside the image");
        }
        if !is_slot(iat) {
            return value_error("Delay import IAT slot lies outside the image");
        }
        if !is_slot(names) {
            return value_error("Delay import name table lies outside the image");
        }
        let mut count = 0;
        loop {
            let offset = count as u64 * width;
            let slot = names as u64 + offset;
            if !is_in_image(pe, slot, width) {
                return value_error("Unterminated delay import name table");
            }
            if !is_in_image(pe, iat as u64 + offset, width) {
                return value_error("Delay import IAT slot lies outside the image");
            }
            let thunk = pe.get_data(slot, width)?;
            if thunk.len() as u64 != width {
                return value_error("Truncated delay import name table");
            }
            if get_uint(thunk) == 0 {
                break;
            }
            count += 1;
        }
        counts.push(count);
    }
    value_error("Unterminated delay import descriptor table")
}

/// Log an error of a part that the loader can skip.
fn log_optional_error(context: &str, error: &PeError) {
    log::warn!("Skipping malformed PE {context}: {error}");
}

/// Log a format error or a value error. Return the other errors.
fn skip_malformed(context: &str, error: PeError) -> PeResult<()> {
    if matches!(error, PeError::Other(_)) {
        return Err(error);
    }
    log_optional_error(context, &error);
    Ok(())
}

fn get_import_descriptor_problem(pe: &PeParser, mapped_image: &[u8]) -> Option<String> {
    // The Windows loader reads the descriptors up to the first one without a Name or a FirstThunk, and fails the load
    // at the first one that points outside the image.
    let rva = pe.OPTIONAL_HEADER.DATA_DIRECTORY.get(1)?.VirtualAddress as usize;
    if rva == 0 {
        return None;
    }
    for (index, descriptor) in mapped_image.get(rva..)?.chunks_exact(20).enumerate() {
        let get_field = |index: usize| get_uint(&descriptor[index * 4..index * 4 + 4]);
        let (name_table, name, iat) = (get_field(0), get_field(3), get_field(4));
        if name == 0 || iat == 0 {
            return None;
        }
        for (field_name, value) in [("DLL name", name), ("import name table", name_table), ("IAT", iat)] {
            if value >= pe.image_size {
                return Some(format!(
                    "{field_name} RVA 0x{value:x} of import descriptor {index} is outside the image (size 0x{:x})",
                    pe.image_size
                ));
            }
        }
    }
    None
}

fn get_section_name(section: &Section) -> String {
    let name = section.Name.split(|byte| *byte == 0).next().unwrap_or_default();
    String::from_utf8_lossy(name).into_owned()
}

fn get_image_problems(pe: &PeParser, mapped_image: &[u8]) -> Vec<String> {
    let mut problems = Vec::new();
    let ep_rva = u64::from(pe.OPTIONAL_HEADER.AddressOfEntryPoint);
    let image_size = pe.image_size;
    if ep_rva >= image_size {
        problems.push(format!("entry point RVA 0x{ep_rva:x} is outside the image (size 0x{image_size:x})"));
    }
    // The loader maps raw data only up to VirtualSize, and files often end inside the FileAlignment padding of the last
    // section.
    let alignment = u64::from(pe.OPTIONAL_HEADER.FileAlignment.max(1));
    let file_end = (pe.file_size as u64).next_multiple_of(alignment);
    let is_truncated = |section: &&Section| {
        let size = match section.Misc_VirtualSize {
            0 => section.SizeOfRawData,
            virtual_size => section.SizeOfRawData.min(virtual_size),
        };
        size != 0 && u64::from(section.PointerToRawData) + u64::from(size) > file_end
    };
    let truncated: Vec<String> = pe.sections.iter().filter(is_truncated).map(get_section_name).collect();
    if !truncated.is_empty() {
        problems.push(format!(
            "section raw data is past the end of the file (size 0x{:x}): {}",
            pe.file_size,
            truncated.join(", ")
        ));
    }
    if let Some(directory) = pe.OPTIONAL_HEADER.DATA_DIRECTORY.get(1) {
        let import_rva = u64::from(directory.VirtualAddress);
        if import_rva >= image_size {
            problems.push(format!(
                "import directory RVA 0x{import_rva:x} is outside the image (size 0x{image_size:x})"
            ));
        } else {
            problems.extend(get_import_descriptor_problem(pe, mapped_image));
        }
    }
    for problem in &problems {
        log::warn!("Invalid PE image: {problem}");
    }
    problems
}

fn decode_ascii(data: &[u8]) -> PeResult<&str> {
    match data.iter().position(|byte| !byte.is_ascii()) {
        None => Ok(std::str::from_utf8(data).unwrap_or_default()),
        Some(position) => value_error(format!(
            "'ascii' codec can't decode byte 0x{:02x} in position {position}: ordinal not in range(128)",
            data[position]
        )),
    }
}

fn get_import_dll_name(pe: &PeParser, rva: u32) -> PeResult<String> {
    // The PE parser replaces a non-ASCII name with *invalid*. Read the raw string, so that the Latin-1 decode keeps all
    // bytes of the name.
    let rva = u64::from(rva);
    if rva == 0 || rva >= pe.image_size {
        return value_error("Import DLL name lies outside the image");
    }
    let raw = match pe.get_data(rva, MAX_DLL_LENGTH.min(pe.image_size - rva)) {
        Err(PeError::Format(_)) => return value_error("Unreadable imported DLL name"),
        result => result?,
    };
    let Some(terminator) = raw.iter().position(|byte| *byte == 0) else {
        return value_error("Unterminated imported DLL name");
    };
    let raw = &raw[..terminator];
    // Apply the rules for file names, but accept bytes above 0x7F. The Latin-1 decode keeps them.
    let ascii_name: Vec<u8> = raw.iter().map(|byte| if byte.is_ascii() { *byte } else { b'x' }).collect();
    if raw.is_empty() || !is_valid_dos_filename(&ascii_name) {
        return value_error("Invalid imported DLL name");
    }
    let dll: String = raw.iter().map(|byte| char::from(*byte)).collect();
    if !raw.is_ascii() {
        log::warn!("Non-ASCII imported DLL name decoded as Latin-1: {}", repr_str(&dll));
    }
    match ntpath::splitext(&dll).0 {
        "" => value_error("Invalid imported DLL name"),
        dll => Ok(dll.to_owned()),
    }
}

/// The function that an IAT slot imports: an ordinal, or a name that can be missing or malformed.
enum Symbol<'a> {
    Ordinal(u64),
    Name(Option<&'a [u8]>),
}

impl<'a> From<&'a ImportData> for Symbol<'a> {
    fn from(import: &'a ImportData) -> Self {
        if import.import_by_ordinal {
            Self::Ordinal(import.ordinal.unwrap_or_default().into())
        } else {
            Self::Name(import.name.as_deref())
        }
    }
}

/// Get the function name of an import. An import by ordinal has the name `ordinal_<number>`.
fn get_import_func_name(symbol: &Symbol) -> PeResult<String> {
    match symbol {
        Symbol::Ordinal(ordinal) => Ok(format!("ordinal_{ordinal}")),
        Symbol::Name(None | Some([])) => value_error("Missing imported function name"),
        Symbol::Name(Some(name)) => {
            let func_name = decode_ascii(name)?;
            if !is_valid_function_name(name) {
                return value_error("Invalid imported function name");
            }
            Ok(func_name.to_owned())
        }
    }
}

/// Call `add_slot` with the IAT slot RVA and the symbol of each import of a static descriptor.
///
/// Read the thunk table directly, so that each import keeps its slot when the PE parser drops a malformed name.
fn read_static_import_slots(
    pe: &PeParser,
    entry: &ImportDescData,
    parsed: &[ImportData],
    budget: &mut u64,
    mut add_slot: impl FnMut(u64, &Symbol),
) -> PeResult<()> {
    let width = pe.ptr_size as u64;
    let first_thunk = u64::from(entry.FirstThunk);
    let mut table_rva =
        if entry.OriginalFirstThunk != 0 { entry.OriginalFirstThunk.into() } else { first_thunk };
    // The PE parser reads the IAT if the ILT is empty or cannot be read. If the thunk_rva of a parsed symbol is its IAT
    // slot, read the IAT too. Check the slot offset first.
    let is_iat_slot = |symbol: &ImportData| {
        let slot = symbol.address.checked_sub(pe.base);
        slot.is_some_and(|slot| {
            first_thunk > 0
                && slot >= first_thunk
                && (slot - first_thunk) % width == 0
                && is_in_image(pe, slot, width)
                && symbol.thunk_rva == Some(slot)
        })
    };
    if table_rva != first_thunk && parsed.iter().any(is_iat_slot) {
        table_rva = first_thunk;
    }
    let symbols: FxHashMap<u64, &ImportData> =
        parsed.iter().filter_map(|symbol| Some((symbol.thunk_rva?, symbol))).collect();
    let ordinal_flag = 1u64 << (pe.arch - 1);
    for index in 0.. {
        let thunk_rva = table_rva + index * width;
        let read_thunk = || {
            if table_rva == 0 || !is_in_image(pe, thunk_rva, width) {
                return value_error("Import name table lies outside the image");
            }
            let raw = pe.get_data(thunk_rva, width)?;
            if raw.len() as u64 != width {
                return value_error("Truncated import name table");
            }
            Ok(get_uint(raw))
        };
        let value = match read_thunk() {
            Ok(value) => value,
            Err(error) => return skip_malformed("static import name table", error),
        };
        if value == 0 {
            break;
        }
        // When the limit is reached, a NUL thunk still ends the table, but the next nonzero thunk stops the read.
        if *budget == 0 {
            log_optional_error("static import name table", &make_value_error("Import symbol limit exceeded"));
            break;
        }
        *budget -= 1;
        let is_ordinal = value & ordinal_flag != 0;
        if is_ordinal && value & !(ordinal_flag | 0xFFFF) != 0 {
            log_optional_error(
                "static import entry",
                &make_value_error("Invalid ordinal import reserved bits"),
            );
            continue;
        }
        let read_name = || {
            if !is_in_image(pe, value, 3) {
                return value_error("Import function name lies outside the image");
            }
            let raw = pe.get_data(value + 2, MAX_IMPORT_NAME_LENGTH.min(pe.image_size - value - 2))?;
            match raw.iter().position(|byte| *byte == 0) {
                Some(terminator) => Ok(&raw[..terminator]),
                None => value_error("Unterminated imported function name"),
            }
        };
        let symbol = match symbols.get(&thunk_rva) {
            Some(symbol) => Symbol::from(*symbol),
            // The PE parser dropped this symbol. Read its ordinal or name from the thunk.
            None if is_ordinal => Symbol::Ordinal(value & 0xFFFF),
            None => match read_name() {
                // The Python version fails for each name that it reads from relocated file data.
                Ok(name) if pe.has_new_data && !name.is_empty() && name.is_ascii() => {
                    return Err(PeError::Other("unhashable type: 'bytearray'".to_owned()));
                }
                Ok(name) => Symbol::Name(Some(name)),
                Err(error) => {
                    skip_malformed("static import entry", error)?;
                    continue;
                }
            },
        };
        add_slot(first_thunk + index * width, &symbol);
    }
    Ok(())
}

/// Add the import of an IAT slot. Log a warning if the slot or the name is not valid.
fn add_import(
    pe: &PeParser,
    imports: &mut Vec<ImportEntry>,
    source: ImportSource,
    dll: &str,
    iat_rva: u32,
    slot_rva: u64,
    symbol: &Symbol,
) {
    let func_name = if iat_rva == 0 || !is_in_image(pe, slot_rva, pe.ptr_size as u64) {
        value_error("Import IAT slot lies outside the image")
    } else {
        get_import_func_name(symbol)
    };
    match func_name {
        Ok(func_name) => {
            imports.push(ImportEntry { iat_address: slot_rva, dll_name: dll.to_owned(), func_name, source });
        }
        Err(error) => log_optional_error(&format!("{source} import entry"), &error),
    }
}

fn read_static_imports(pe: &mut PeParser) -> PeResult<Vec<ImportEntry>> {
    let mut imports = Vec::new();
    let rva = pe.OPTIONAL_HEADER.DATA_DIRECTORY.get(1).map_or(0, |directory| directory.VirtualAddress);
    if rva == 0 {
        return Ok(imports);
    }
    // With dllnames_only, the PE parser keeps a descriptor also when it drops all of its symbols.
    let entries = match pe.parse_import_directory(rva.into(), true) {
        Ok(entries) => entries,
        Err(error @ PeError::Format(_)) => {
            log_optional_error("static import directory", &error);
            return Ok(imports);
        }
        Err(error) => return Err(error),
    };
    let pe = &*pe;
    let parsed: FxHashMap<u64, &[ImportData]> = pe
        .DIRECTORY_ENTRY_IMPORT
        .iter()
        .flatten()
        .map(|entry| (entry.file_offset, entry.imports.as_slice()))
        .collect();
    // The PE parser stops after more than MAX_IMPORT_SYMBOLS symbols, so it can keep MAX_IMPORT_SYMBOLS + 1. Use the
    // same limit for the nonzero thunks of all static descriptors, also the malformed ones. NUL thunks do not count.
    let mut budget = MAX_IMPORT_SYMBOLS + 1;
    for entry in &entries {
        let dll = match get_import_dll_name(pe, entry.Name) {
            Ok(dll) => dll,
            Err(error) => {
                skip_malformed("static import descriptor", error)?;
                continue;
            }
        };
        let symbols = parsed.get(&entry.file_offset).copied().unwrap_or_default();
        read_static_import_slots(pe, entry, symbols, &mut budget, |slot_rva, symbol| {
            add_import(pe, &mut imports, ImportSource::Static, &dll, entry.FirstThunk, slot_rva, symbol);
        })?;
    }
    Ok(imports)
}

/// Get the raw delay import descriptors also when they are not valid, because the PE parser can change old VA fields
/// to RVAs.
fn get_raw_delay_directory(pe: &PeParser) -> PeResult<(u64, Vec<u8>)> {
    let Some(directory) = pe.OPTIONAL_HEADER.DATA_DIRECTORY.get(13) else {
        return Err(PeError::Other("list index out of range".to_owned()));
    };
    let (rva, size) = (u64::from(directory.VirtualAddress), u64::from(directory.Size));
    if rva == 0 || rva + size > pe.image_size {
        return Ok((rva, Vec::new()));
    }
    match pe.get_data(rva, size) {
        Ok(raw) if raw.len() as u64 == size => Ok((rva, raw.to_vec())),
        Ok(_) | Err(PeError::Format(_)) => Ok((rva, Vec::new())),
        Err(error) => Err(error),
    }
}

fn read_exports(pe: &PeParser, mapped_image: &[u8]) -> PeResult<Vec<ExportEntry>> {
    let mut exports = Vec::new();
    let Some(directory) = pe.OPTIONAL_HEADER.DATA_DIRECTORY.first() else { return Ok(exports) };
    // Windows uses the full Size of the directory to find forwarders, also when Size goes past the image. So only the
    // directory header must fit.
    let start = u64::from(directory.VirtualAddress);
    let end = start + u64::from(directory.Size);
    if end != 0 && (start == 0 || directory.Size < 40 || start + 40 > pe.image_size) {
        log_optional_error(
            "export directory",
            &make_value_error("Export directory extends beyond the image"),
        );
        return Ok(exports);
    }
    let clamp = |rva: u64| rva.min(mapped_image.len() as u64) as usize;
    let directory_bytes = &mapped_image[clamp(start)..clamp(end)];
    let make_export = |export: &ExportData, rva: u32| {
        let address = u64::from(rva);
        if address >= pe.image_size {
            return value_error("Export target lies outside the image");
        }
        let mut forwarder = None;
        if (start..end).contains(&address) {
            let text = directory_bytes.get((address - start) as usize..).unwrap_or_default();
            let Some(terminator) = text.iter().position(|byte| *byte == 0) else {
                return value_error("Unterminated forwarder within export directory");
            };
            let text = decode_ascii(&text[..terminator])?;
            // The image can write the forwarder string at run time, so an empty string is valid.
            if !text.is_empty() {
                validate_forwarder(text).map_err(|error| make_value_error(error.to_string()))?;
            }
            forwarder = Some(Rc::from(text));
        }
        let is_data = pe.get_section_by_rva(address)?.is_some_and(|section| {
            section.Characteristics & ImageSectionCharacteristics::IMAGE_SCN_MEM_EXECUTE == 0
        });
        let kind = if is_data && forwarder.is_none() { ExportKind::Data } else { ExportKind::Function };
        let name = export
            .name
            .as_deref()
            .filter(|name| !name.is_empty())
            .map(decode_utf8)
            .transpose()?
            .map(Rc::from);
        Ok(ExportEntry {
            name,
            address,
            ordinal: export.ordinal.try_into().unwrap_or(u32::MAX),
            kind,
            forwarder,
        })
    };
    for export in pe.DIRECTORY_ENTRY_EXPORT.iter().flat_map(|directory| &directory.symbols) {
        let Some(rva) = export.address.filter(|rva| *rva != 0) else { continue };
        match make_export(export, rva) {
            Ok(entry) => exports.push(entry),
            Err(error @ PeError::Value(_)) => log_optional_error("export entry", &error),
            Err(error) => return Err(error),
        }
    }
    Ok(exports)
}

/// Get the RVA of the TLS directory and the RVAs of the TLS callbacks.
fn read_tls(pe: &PeParser, mapped_image: &[u8]) -> (Option<u64>, Vec<u64>) {
    let ptr_size = pe.ptr_size as u64;
    let tls_rva = pe.OPTIONAL_HEADER.DATA_DIRECTORY.get(9).map_or(0, |entry| entry.VirtualAddress.into());
    let mut tls_callbacks = Vec::new();
    // Windows reads the directory from the mapped image, so it can extend into the zero-filled tail of a section that
    // the PE parser does not read.
    if tls_rva == 0 || !is_in_image(pe, tls_rva, 4 * ptr_size + 8) {
        return (None, tls_callbacks);
    }
    let read_pointer = |rva: u64| {
        let data = mapped_image.get(rva as usize..).unwrap_or_default();
        get_uint(&data[..data.len().min(pe.ptr_size)])
    };
    // The TLS directory and the callback array have VAs at the preferred base.
    let callbacks = read_pointer(tls_rva + 3 * ptr_size);
    if callbacks == 0 {
        return (Some(tls_rva), tls_callbacks);
    }
    for index in 0..100 {
        let slot = callbacks.checked_sub(pe.base).and_then(|rva| rva.checked_add(ptr_size * index));
        let Some(slot) = slot.filter(|slot| is_in_image(pe, *slot, ptr_size)) else {
            log_optional_error(
                "TLS callbacks",
                &make_value_error("TLS callback array lies outside the image"),
            );
            break;
        };
        match read_pointer(slot) {
            0 => break,
            pointer => tls_callbacks.push(pointer.wrapping_sub(pe.base)),
        }
    }
    (Some(tls_rva), tls_callbacks)
}

fn get_resources(pe: &PeParser) -> Vec<ResourceEntry> {
    let get_id = |entry: &ResourceDirEntryData| match &entry.name {
        Some(name) => ResourceId::Name(name.clone()),
        None => ResourceId::Id(entry.Id.into()),
    };
    let mut resources = Vec::new();
    for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.iter().flat_map(|directory| &directory.entries) {
        for resource_id in resource_type.directory.iter().flat_map(|directory| &directory.entries) {
            for resource_lang in resource_id.directory.iter().flat_map(|directory| &directory.entries) {
                let Some(data) = &resource_lang.data else { continue };
                resources.push(ResourceEntry {
                    id: get_id(resource_id),
                    data_rva: data.OffsetToData,
                    size: data.Size,
                    type_id: get_id(resource_type),
                    // FindResource returns the address of the IMAGE_RESOURCE_DATA_ENTRY as the HRSRC.
                    entry_rva: pe.get_rva_from_offset(data.file_offset),
                    lang_id: resource_lang.id.unwrap_or_default(),
                });
            }
        }
    }
    resources
}

/// The loader of a guest PE.
///
/// The loader logs a warning and skips malformed import, export and TLS callback data. It rejects a PE with an
/// unsupported machine type, or with headers or sections that do not fit the image.
#[derive(Clone, Debug, Default)]
pub struct PeLoader {
    path: Option<String>,
    data: Option<Vec<u8>>,
    emu_path: String,
}

impl PeLoader {
    pub fn new(path: Option<String>, data: Option<Vec<u8>>, emu_path: &str) -> Self {
        Self { path, data, emu_path: emu_path.to_owned() }
    }

    /// Make the image of the PE.
    ///
    /// `pe` is the PE that the caller parsed from the same path or data. If it is not given, the loader parses the PE.
    ///
    /// # Errors
    /// `PeError::Value` if the PE has an unsupported machine type, or headers or sections that do not fit the image.
    /// `PeError::Format` if the file is not a PE.
    pub fn make_image(self, pe: Option<&mut PeParser>) -> PeResult<LoadedImage> {
        let mut parsed;
        let pe = match pe {
            Some(pe) => pe,
            None => {
                parsed = PeParser::new_without_imports(self.path.as_deref(), self.data)?;
                &mut parsed
            }
        };
        if ![(0x14C, 0x10B), (0x8664, 0x20B)].contains(&(pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic)) {
            return value_error("Unsupported or inconsistent PE machine and optional-header magic");
        }
        let image_size = pe.image_size;
        if u128::from(pe.base) + u128::from(image_size) > 1 << pe.arch {
            return value_error("PE exceeds architecture address space");
        }
        if u64::from(pe.OPTIONAL_HEADER.SizeOfHeaders) > image_size {
            return value_error("PE headers extend beyond the image");
        }
        // Check only the virtual size. In malware, the FileAlignment padding of the raw data can go past SizeOfImage.
        let is_outside = |section: &Section| {
            section.Misc_VirtualSize != 0
                && u64::from(section.VirtualAddress) + u64::from(section.Misc_VirtualSize) > image_size
        };
        if pe.sections.iter().any(is_outside) {
            return value_error("PE section extends beyond the image");
        }

        let relocations =
            pe.DIRECTORY_ENTRY_BASERELOC.as_ref().filter(|blocks| !blocks.is_empty()).map(|blocks| {
                let entries = blocks.iter().flatten().copied();
                Rc::new(entries.filter(|entry| entry.r#type != IMAGE_REL_BASED_ABSOLUTE).collect())
            });

        let module_type = if pe.is_driver()? {
            ModuleType::Driver
        } else if pe.is_dll() {
            ModuleType::Dll
        } else {
            ModuleType::Exe
        };

        let mut delay_entries = pe.DIRECTORY_ENTRY_DELAY_IMPORT.clone().unwrap_or_default();
        let delay = get_delay_import_directory(pe).and_then(|(rva, raw, counts)| {
            if !counts.into_iter().eq(delay_entries.iter().map(|entry| entry.imports.len())) {
                return value_error("Delay import descriptors could not be parsed completely");
            }
            Ok((rva, raw))
        });
        let (delay_rva, delay_raw) = match delay {
            Ok(delay) => delay,
            Err(error) => {
                skip_malformed("delay import directory", error)?;
                delay_entries.clear();
                get_raw_delay_directory(pe)?
            }
        };
        let mut mapped_image = pe.mapped_image.clone();
        if !delay_raw.is_empty() {
            // The mapped data can end before the raw data starts or ends.
            let start = (delay_rva as usize).min(mapped_image.len());
            let end = (delay_rva as usize + delay_raw.len()).min(mapped_image.len());
            mapped_image.splice(start..end, delay_raw);
        }

        let mut imports = read_static_imports(pe)?;
        for entry in &delay_entries {
            let dll = match get_import_dll_name(pe, entry.szName) {
                Ok(dll) => dll,
                Err(error) => {
                    skip_malformed("delay import descriptor", error)?;
                    continue;
                }
            };
            for (index, import) in entry.imports.iter().enumerate() {
                let slot_rva = u64::from(entry.pIAT) + (index * pe.ptr_size) as u64;
                add_import(pe, &mut imports, ImportSource::Delay, &dll, entry.pIAT, slot_rva, &import.into());
            }
        }
        let exports = read_exports(pe, &mapped_image)?;

        let Some(resources) = pe.OPTIONAL_HEADER.DATA_DIRECTORY.get(2) else {
            return Err(PeError::Other("list index out of range".to_owned()));
        };
        let resource_directory = (resources.VirtualAddress != 0 && resources.Size != 0)
            .then(|| (resources.VirtualAddress.into(), resources.Size.into()));
        let (tls_directory, tls_callbacks) = read_tls(pe, &mapped_image);

        let mut sections = Vec::new();
        for section in &pe.sections {
            let available = image_size.saturating_sub(section.VirtualAddress.into());
            let extent = u64::from(section.Misc_VirtualSize.max(section.SizeOfRawData)).min(available);
            if extent != 0 {
                sections.push(SectionEntry {
                    name: get_section_name(section),
                    virtual_address: section.VirtualAddress.into(),
                    virtual_size: extent,
                    perms: perms_from_section_chars(section.Characteristics),
                });
            }
        }

        let ep_rva = u64::from(pe.OPTIONAL_HEADER.AddressOfEntryPoint);
        let file_name = self.path.as_deref().and_then(|path| path.rsplit('/').next()).unwrap_or_default();
        let pe_metadata = PeMetadata {
            subsystem: pe.OPTIONAL_HEADER.Subsystem,
            timestamp: pe.FILE_HEADER.TimeDateStamp,
            machine: pe.FILE_HEADER.Machine,
            magic: pe.OPTIONAL_HEADER.Magic,
            resources: get_resources(pe),
            dll_characteristics: pe.OPTIONAL_HEADER.DllCharacteristics,
        };
        let problems = get_image_problems(pe, &mapped_image);
        Ok(LoadedImage {
            arch: pe.arch,
            module_type,
            name: posixpath::splitext(file_name).0.to_owned(),
            emu_path: self.emu_path,
            image_base: pe.base,
            image_size,
            regions: vec![MemoryRegion {
                base: 0,
                data: Rc::new(mapped_image),
                name: "pe_image".to_owned(),
                perms: PERM_MEM_RWX,
            }],
            imports,
            exports: Rc::new(ExportMap::from_exports(exports)),
            entry_points: if ep_rva != 0 { vec![ep_rva] } else { Vec::new() },
            visible_in_peb: true,
            stack_size: pe.OPTIONAL_HEADER.SizeOfStackReserve.max(0x12000),
            tls_callbacks,
            tls_directory,
            resource_directory,
            sections,
            pe_metadata: Some(pe_metadata),
            source: ImageSource::GuestPe,
            relocations,
            problems,
        })
    }
}

#[derive(Clone, Debug)]
pub struct ShellcodeLoader {
    data: Vec<u8>,
    arch: u32,
}

impl ShellcodeLoader {
    pub fn new(data: Vec<u8>, arch: u32) -> Self {
        Self { data, arch }
    }

    pub fn make_image(self) -> LoadedImage {
        let image_size = self.data.len() as u64;
        let name = "shellcode".to_owned();
        LoadedImage {
            arch: self.arch,
            module_type: ModuleType::Shellcode,
            source: ImageSource::GuestShellcode,
            name: name.clone(),
            image_size,
            regions: vec![MemoryRegion {
                base: 0,
                data: Rc::new(self.data),
                name: name.clone(),
                perms: PERM_MEM_RWX,
            }],
            visible_in_peb: false,
            relocations: Some(Rc::default()),
            sections: vec![SectionEntry {
                name,
                virtual_address: 0,
                virtual_size: image_size,
                perms: PERM_MEM_RWX,
            }],
            ..LoadedImage::default()
        }
    }
}
