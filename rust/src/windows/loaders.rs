//! The loaders that make an image from a PE file or from shellcode, and the modules that a process has.
use std::{cell::OnceCell, collections::HashMap, fmt, rc::Rc};

use object::{
    LittleEndian as LE,
    pe::{
        IMAGE_DIRECTORY_ENTRY_RESOURCE, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
        ImageSectionHeader,
    },
};
use rustc_hash::FxHashMap;

use crate::{
    bail,
    common::{PERM_MEM_EXEC, PERM_MEM_NONE, PERM_MEM_READ, PERM_MEM_RWX, PERM_MEM_WRITE},
    errors::Result,
    pe::{Pe, get_section_name},
    pyutil::{ntpath, posixpath, repr_str, rpartition},
    shared::Shared,
    string_enum,
    winenv::arch::ARCH_X86,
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
    /// The RVA of the IMAGE_RESOURCE_DATA_ENTRY structure. FindResource returns its address as the HRSRC.
    pub entry_rva: u64,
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
    if chars & IMAGE_SCN_MEM_READ.0 != 0 {
        perms |= PERM_MEM_READ;
    }
    if chars & IMAGE_SCN_MEM_WRITE.0 != 0 {
        perms |= PERM_MEM_WRITE;
    }
    if chars & IMAGE_SCN_MEM_EXECUTE.0 != 0 {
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaseRelocation {
    pub rva: u32,
    pub r#type: u8,
}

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
            let rva = u64::from(relocation.rva);
            let position = starts.partition_point(|start| *start <= rva);
            if position == 0 || rva + size as u64 > image.image_size {
                bail!(Value, "Base relocation lies outside the image");
            }
            let buffer = &mut buffers[position - 1];
            let offset = (rva - starts[position - 1]) as usize;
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

/// Make the image of a guest PE. The caller sets its name and its path.
pub fn make_pe_image(pe: Pe) -> LoadedImage {
    let headers = &pe.headers;
    let image_size = headers.image_size;
    let get_section = |section: &ImageSectionHeader| {
        let virtual_address = u64::from(section.virtual_address.get(LE));
        let size = section.virtual_size.get(LE).max(section.size_of_raw_data.get(LE));
        let virtual_size = u64::from(size).min(image_size.saturating_sub(virtual_address));
        (virtual_size != 0).then(|| SectionEntry {
            name: get_section_name(section),
            virtual_address,
            virtual_size,
            perms: perms_from_section_chars(section.characteristics.get(LE).0),
        })
    };
    let (tls_directory, tls_callbacks) = pe.read_tls();
    let resource_directory = headers.get_directory(IMAGE_DIRECTORY_ENTRY_RESOURCE);
    LoadedImage {
        arch: headers.get_arch(),
        module_type: pe.get_type(),
        image_base: headers.image_base,
        image_size,
        exports: Rc::new(ExportMap::from_exports(pe.read_exports())),
        entry_points: Some(headers.entry_point).filter(|rva| *rva != 0).map(u64::from).into_iter().collect(),
        stack_size: headers.stack_reserve.max(0x12000),
        tls_callbacks,
        tls_directory,
        resource_directory: resource_directory
            .filter(|(_, size)| *size != 0)
            .map(|(rva, size)| (rva.into(), size.into())),
        sections: headers.sections.iter().filter_map(get_section).collect(),
        pe_metadata: Some(PeMetadata {
            subsystem: headers.subsystem,
            timestamp: headers.timestamp,
            machine: headers.machine.0,
            magic: headers.magic,
            resources: pe.read_resources(),
            dll_characteristics: headers.dll_characteristics,
        }),
        relocations: pe.read_relocations().map(Rc::new),
        problems: pe.get_problems(),
        imports: pe.imports,
        regions: vec![MemoryRegion {
            base: 0,
            data: Rc::new(pe.mapped),
            name: "pe_image".to_owned(),
            perms: PERM_MEM_RWX,
        }],
        ..LoadedImage::default()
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
