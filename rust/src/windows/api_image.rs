//! The PE images of the synthetic API modules.
//!
//! The raw offset of each section is equal to its RVA, so the regions are also a valid PE file. The API registry writes
//! the entry code of each function export when it gives the export a trap.
use std::{
    borrow::Cow,
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap},
    rc::Rc,
};

use indexmap::IndexMap;
use rustc_hash::FxHashSet;

use crate::{
    bail,
    common::{PERM_MEM_EXEC, PERM_MEM_READ, PERM_MEM_WRITE},
    errors::Result,
    windows::{
        export_manifest::{get_export_manifest, get_ordinal_names},
        loaders::{
            ExportEntry, ExportKind, ExportMap, ImageSource, LoadedImage, MemoryRegion, ModuleType,
            PeMetadata, SectionEntry,
        },
    },
    winenv::{
        api::sigdb::SignatureDatabase,
        arch::{ARCH_AMD64, ARCH_X86},
    },
};

pub const API_SLOT_SIZE: u64 = 32;
pub const API_ENTRY_OFFSET: u64 = 16;
pub const API_DATA_SIZE: u64 = 0x100;
pub const API_DYNAMIC_SIZE: u64 = 0x10000;
pub const SYNTHETIC_ORDINAL_BASE: u32 = 0xC000;
/// Only these synthetic modules keep the forwarder strings of their manifest. In the other modules, a forwarded export
/// such as kernel32!HeapAlloc runs the handler of its own module.
pub const FORWARDING_MODULES: &[&str] = &["wsock32"];

/// The number of images that the cache keeps.
const CACHE_SIZE: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiExportSpec<'a> {
    pub name: Option<Cow<'a, str>>,
    pub ordinal: Option<u32>,
    pub kind: ExportKind,
    pub forwarder: Option<&'a str>,
}

impl<'a> ApiExportSpec<'a> {
    fn new(name: Option<&'a str>, ordinal: Option<u32>, kind: ExportKind) -> Self {
        Self { name: name.map(Cow::Borrowed), ordinal, kind, forwarder: None }
    }
}

/// Encode a jump at `address` to `target`. The jump does not change the registers, the stack or the flags.
pub fn encode_jump(arch: u32, address: u64, target: u64) -> Vec<u8> {
    if arch == ARCH_X86 {
        let offset = target.wrapping_sub(address).wrapping_sub(5) as u32;
        return [&[0xE9][..], &offset.to_le_bytes()].concat();
    }
    [&[0xFF, 0x25, 0, 0, 0, 0][..], &target.to_le_bytes()].concat()
}

/// Encode the entry code that jumps to the trap address. The code does not change the stack or the flags.
pub fn encode_api_stub(arch: u32, entry_address: u64, trap_address: u64) -> Vec<u8> {
    let prologue: &[u8] = if arch == ARCH_X86 {
        // Inline hooks look for the Windows hot-patch prologue. pop ebp undoes it before the jump.
        &[0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x5D]
    } else {
        &[0x66, 0x90]
    };
    let jump = encode_jump(arch, entry_address.wrapping_add(prologue.len() as u64), trap_address);
    [prologue, &jump].concat()
}

fn align(value: usize) -> usize {
    value.next_multiple_of(0x1000)
}

/// Write little-endian values at an offset.
fn write<const N: usize>(data: &mut [u8], offset: usize, values: [u32; N]) {
    for (index, value) in values.iter().enumerate() {
        data[offset + 4 * index..][..4].copy_from_slice(&value.to_le_bytes());
    }
}

fn write_words<const N: usize>(data: &mut [u8], offset: usize, values: [u16; N]) {
    for (index, value) in values.iter().enumerate() {
        data[offset + 2 * index..][..2].copy_from_slice(&value.to_le_bytes());
    }
}

/// The export directory and its tables and strings.
struct ExportSection {
    data: Vec<u8>,
    rva: u32,
}

impl ExportSection {
    fn add_string(&mut self, text: &str) -> u32 {
        let rva = self.rva + self.data.len() as u32;
        self.data.extend(text.as_bytes());
        self.data.push(0);
        rva
    }
}

/// Build a valid PE image with the given exports.
///
/// `base` is the preferred base. The image has no absolute addresses, so it can load at any base. Exports with the same
/// explicit ordinal share one EAT entry. An export without an ordinal gets the lowest free ordinal from
/// `SYNTHETIC_ORDINAL_BASE`, in the byte order of the names. Windows modules rarely use ordinals this high, so an import
/// by ordinal does not bind to an export that has no real ordinal. The EAT can have gaps between the ordinals.
///
/// # Errors
/// `EmuError::Value` if a name is not ASCII, the exports do not fit the WORD indices of the export directory, two exports
/// with one ordinal are different, or the image does not fit the address space.
pub fn build_api_image(
    name: &str,
    arch: u32,
    base: u64,
    emu_path: &str,
    mut specs: Vec<ApiExportSpec<'_>>,
) -> Result<LoadedImage> {
    if name.is_empty() || name.contains('\0') {
        bail!(Value, "Invalid module name");
    }
    if !name.is_ascii() {
        bail!(Value, "Non-ASCII module name");
    }
    if let Some(name) = specs.iter().filter_map(|spec| spec.name.as_ref()).find(|name| !name.is_ascii()) {
        bail!(Value, "Non-ASCII export name '{name}'");
    }
    specs.sort_by(|a, b| {
        let get_key = |spec: &ApiExportSpec| (spec.name.is_none(), spec.ordinal.unwrap_or(0));
        let ((a_unnamed, a_ordinal), (b_unnamed, b_ordinal)) = (get_key(a), get_key(b));
        a_unnamed.cmp(&b_unnamed).then_with(|| a.name.cmp(&b.name)).then(a_ordinal.cmp(&b_ordinal))
    });
    let name_count = specs.iter().filter(|spec| spec.name.is_some()).count();
    let mut used: FxHashSet<u32> = specs.iter().filter_map(|spec| spec.ordinal).collect();
    let mut candidate = SYNTHETIC_ORDINAL_BASE;
    let mut assigned: Vec<(&ApiExportSpec, u32)> = Vec::with_capacity(specs.len());
    for spec in &specs {
        let ordinal = spec.ordinal.unwrap_or_else(|| {
            while !used.insert(candidate) {
                candidate += 1;
            }
            candidate
        });
        assigned.push((spec, ordinal));
    }
    let mut targets: Vec<(u32, &ApiExportSpec)> =
        assigned.iter().map(|(spec, ordinal)| (*ordinal, *spec)).collect();
    targets.sort_by_key(|(ordinal, _)| *ordinal);
    let is_conflict = |(a_ordinal, a): &(u32, &ApiExportSpec), (b_ordinal, b): &(u32, &ApiExportSpec)| {
        a_ordinal == b_ordinal && (a.kind, a.forwarder) != (b.kind, b.forwarder)
    };
    if targets.windows(2).any(|pair| is_conflict(&pair[0], &pair[1])) {
        bail!(Value, "Conflicting exports for one ordinal");
    }
    targets.dedup_by_key(|(ordinal, _)| *ordinal);
    let ordinal_base = targets.first().map_or(1, |(ordinal, _)| *ordinal);
    let last_ordinal = targets.last().map_or(0, |(ordinal, _)| *ordinal);
    if last_ordinal > 0xFFFF || name_count > 0x10000 {
        bail!(Value, "Export table exceeds WORD ordinal index capacity");
    }
    let span = if targets.is_empty() { 0 } else { (last_ordinal - ordinal_base + 1) as usize };

    let count_targets =
        |kind| targets.iter().filter(|(_, spec)| spec.kind == kind && spec.forwarder.is_none()).count();
    let mut text = vec![0xCC; align((count_targets(ExportKind::Function) * API_SLOT_SIZE as usize).max(1))];
    let data_size = align((count_targets(ExportKind::Data) * API_DATA_SIZE as usize).max(1));
    let text_rva = 0x1000;
    let has_exports = !assigned.is_empty();
    let table_size = if has_exports { 40 + span * 4 + name_count * 6 } else { 0 };
    let mut edata = ExportSection { data: vec![0; table_size], rva: text_rva + text.len() as u32 };
    let mut dll_rva = 0;
    if has_exports {
        let extension = if name.to_lowercase().ends_with(".dll") { "" } else { ".dll" };
        dll_rva = edata.add_string(&format!("{name}{extension}"));
    }
    let names = assigned.iter().filter_map(|(spec, _)| spec.name.as_deref());
    let name_rvas: Vec<u32> = names.map(|name| edata.add_string(name)).collect();
    // The RVA of each ordinal from `ordinal_base` on, or 0 for a gap.
    let mut rvas = vec![0; span];
    for (ordinal, spec) in &targets {
        if let Some(forwarder) = spec.forwarder {
            rvas[(ordinal - ordinal_base) as usize] = edata.add_string(forwarder);
        }
    }
    let ExportSection { data: mut edata, rva: edata_rva } = edata;
    let export_size = edata.len();
    edata.resize(align(export_size.max(1)), 0);
    let data_rva = edata_rva + edata.len() as u32;
    let dyn_rva = data_rva + data_size as u32;
    let image_size = u64::from(dyn_rva) + API_DYNAMIC_SIZE;
    if u128::from(base) + u128::from(image_size) > 1 << arch {
        bail!(Value, "Image exceeds the architecture address space");
    }
    let (mut slot, mut next_data_rva) = (0, data_rva);
    for (ordinal, spec) in targets.iter().filter(|(_, spec)| spec.forwarder.is_none()) {
        if spec.kind == ExportKind::Data {
            rvas[(ordinal - ordinal_base) as usize] = next_data_rva;
            next_data_rva += API_DATA_SIZE as u32;
        } else {
            text[slot..slot + API_ENTRY_OFFSET as usize].fill(0x90);
            rvas[(ordinal - ordinal_base) as usize] = text_rva + slot as u32 + API_ENTRY_OFFSET as u32;
            slot += API_SLOT_SIZE as usize;
        }
    }
    if has_exports {
        let name_offset = 40 + span * 4;
        let ordinal_offset = name_offset + name_count * 4;
        let get_rva = |offset: usize| edata_rva + offset as u32;
        write(&mut edata, 12, [dll_rva, ordinal_base, span as u32, name_count as u32]);
        write(&mut edata, 28, [get_rva(40), get_rva(name_offset), get_rva(ordinal_offset)]);
        for (index, rva) in rvas.iter().enumerate() {
            write(&mut edata, 40 + index * 4, [*rva]);
        }
        let named = assigned.iter().filter(|(spec, _)| spec.name.is_some());
        for (index, ((_, ordinal), rva)) in named.zip(&name_rvas).enumerate() {
            write(&mut edata, name_offset + index * 4, [*rva]);
            write_words(&mut edata, ordinal_offset + index * 2, [(ordinal - ordinal_base) as u16]);
        }
    }

    let mut headers = vec![0; 0x1000];
    headers[..2].copy_from_slice(b"MZ");
    write(&mut headers, 0x3C, [0x80]);
    headers[0x80..0x84].copy_from_slice(b"PE\0\0");
    let is_64_bit = arch == ARCH_AMD64;
    let (machine, magic, opt_size) = if is_64_bit { (0x8664, 0x20B, 240) } else { (0x14C, 0x10B, 224) };
    write_words(&mut headers, 0x84, [machine, 4]);
    write_words(&mut headers, 0x94, [opt_size, if is_64_bit { 0x2022 } else { 0x2102 }]);
    let opt = 0x98;
    let code_size = text.len() as u32 + API_DYNAMIC_SIZE as u32;
    write_words(&mut headers, opt, [magic]);
    write(&mut headers, opt + 4, [code_size, (edata.len() + data_size) as u32, 0, 0, text_rva]);
    if is_64_bit {
        headers[opt + 24..opt + 32].copy_from_slice(&base.to_le_bytes());
    } else {
        write(&mut headers, opt + 24, [data_rva, base as u32]);
    }
    let header_size = headers.len() as u32;
    write(&mut headers, opt + 32, [0x1000, 0x200]);
    write_words(&mut headers, opt + 40, [6, 0, 0, 0, 6, 0]);
    write(&mut headers, opt + 52, [0, image_size as u32, header_size, 0]);
    write_words(&mut headers, opt + 68, [2, 0x100]);
    let directory_offset = if is_64_bit {
        write(&mut headers, opt + 72, [0x12000, 0, 0x1000, 0, 0x100000, 0, 0x1000, 0, 0, 16]);
        opt + 112
    } else {
        write(&mut headers, opt + 72, [0x12000, 0x1000, 0x100000, 0x1000, 0, 16]);
        opt + 96
    };
    if has_exports {
        write(&mut headers, directory_offset, [edata_rva, export_size as u32]);
    }
    let rx = PERM_MEM_READ | PERM_MEM_EXEC;
    let rw = PERM_MEM_READ | PERM_MEM_WRITE;
    let contents = [
        (".text", text_rva, text, rx, 0x6000_0020),
        (".edata", edata_rva, edata, PERM_MEM_READ, 0x4000_0040),
        (".data", data_rva, vec![0; data_size], rw, 0xC000_0040),
        (".dyn", dyn_rva, vec![0xCC; API_DYNAMIC_SIZE as usize], rx, 0x6000_0020),
    ];
    let mut sections = Vec::new();
    let mut regions = Vec::new();
    for (index, (section_name, rva, content, perms, characteristics)) in contents.into_iter().enumerate() {
        let size = content.len() as u32;
        let offset = opt + usize::from(opt_size) + index * 40;
        headers[offset..offset + section_name.len()].copy_from_slice(section_name.as_bytes());
        write(&mut headers, offset + 8, [size, rva, size, rva, 0, 0, 0, characteristics]);
        sections.push(SectionEntry {
            name: section_name.to_owned(),
            virtual_address: rva.into(),
            virtual_size: size.into(),
            perms,
        });
        let data = Rc::new(content);
        regions.push(MemoryRegion { base: rva.into(), data, name: section_name.to_owned(), perms });
    }
    let headers = Rc::new(headers);
    regions
        .insert(0, MemoryRegion { base: 0, data: headers, name: "headers".to_owned(), perms: PERM_MEM_READ });
    let exports = assigned.iter().map(|(spec, ordinal)| ExportEntry {
        name: spec.name.as_deref().map(Rc::from),
        address: rvas[(ordinal - ordinal_base) as usize].into(),
        ordinal: *ordinal,
        kind: spec.kind,
        forwarder: spec.forwarder.map(Rc::from),
    });
    Ok(LoadedImage {
        arch,
        module_type: ModuleType::Dll,
        name: name.to_owned(),
        emu_path: emu_path.to_owned(),
        image_base: base,
        image_size,
        regions,
        exports: Rc::new(ExportMap::from_exports(exports.collect())),
        sections,
        pe_metadata: Some(PeMetadata { subsystem: 2, machine, magic, ..PeMetadata::default() }),
        source: ImageSource::Synthetic,
        relocations: Some(Rc::default()),
        ..LoadedImage::default()
    })
}

/// The export names that the API handlers of a module give.
#[derive(Clone, Debug, Default)]
pub struct HandlerNames {
    /// The name of the handler module, for example `kernel32`. It identifies the handlers in the cache of the images.
    pub module: String,
    /// The names of the function handlers and their ordinals, if they have one.
    pub functions: IndexMap<&'static str, Option<u32>>,
    pub data: BTreeSet<&'static str>,
}

/// The loader of a synthetic module.
pub struct ApiModuleLoader<'a> {
    pub name: &'a str,
    pub arch: u32,
    pub base: u64,
    pub emu_path: &'a str,
    pub signature_db: &'a SignatureDatabase,
    /// The handlers of the module, if it has any.
    pub handler: Option<&'a HandlerNames>,
    /// The handlers of ntoskrnl, for ntdll. Only the names of the system services are exports of ntdll.
    pub nt_handler: Option<&'a HandlerNames>,
}

#[derive(PartialEq, Eq, Hash)]
struct CacheKey {
    name: String,
    arch: u32,
    base: u64,
    emu_path: String,
    handler: Option<String>,
    nt_handler: Option<String>,
    /// `SignatureDatabase::add_source` changes the export names and this number.
    signature_db: u64,
}

thread_local! {
    static CACHE: RefCell<HashMap<CacheKey, LoadedImage>> = RefCell::default();
}

fn is_system_service(name: &str) -> bool {
    name.starts_with("Nt") || name.starts_with("Zw")
}

impl ApiModuleLoader<'_> {
    /// Get the image of the module. The images of one module share their data and their exports.
    pub fn make_image(&self) -> Result<LoadedImage> {
        let get_module = |names: Option<&HandlerNames>| names.map(|names| names.module.clone());
        let key = CacheKey {
            name: self.name.to_owned(),
            arch: self.arch,
            base: self.base,
            emu_path: self.emu_path.to_owned(),
            handler: get_module(self.handler),
            nt_handler: get_module(self.nt_handler),
            signature_db: self.signature_db.get_id(),
        };
        if let Some(image) = CACHE.with_borrow(|cache| cache.get(&key).cloned()) {
            return Ok(image);
        }
        let image = self.build_image()?;
        CACHE.with_borrow_mut(|cache| {
            if cache.len() == CACHE_SIZE {
                cache.clear();
            }
            cache.insert(key, image.clone());
        });
        Ok(image)
    }

    fn build_image(&self) -> Result<LoadedImage> {
        let arch_name = if self.arch == ARCH_X86 { "x86" } else { "x64" };
        let module = self.name.to_lowercase();
        let mut handler_ordinals: IndexMap<&'static str, Option<u32>> = IndexMap::new();
        let mut data_names: BTreeSet<&'static str> = BTreeSet::new();
        if let Some(handler) = self.handler {
            handler_ordinals.extend(&handler.functions);
            data_names.extend(&handler.data);
        }
        if let Some(handler) = self.nt_handler {
            handler_ordinals.extend(handler.functions.iter().filter(|(name, _)| is_system_service(name)));
        }
        let get_kind = |name: Option<&str>, physical_kind: ExportKind| {
            if name.is_some_and(|name| data_names.contains(name)) { ExportKind::Data } else { physical_kind }
        };

        let manifest = get_export_manifest(&module, arch_name);
        let physical_exports: Option<Vec<ApiExportSpec>> = if let Some(manifest) = manifest {
            let is_forwarding = FORWARDING_MODULES.contains(&module.as_str());
            let make_spec = |export: &crate::windows::export_manifest::ManifestExport| {
                let name = export.name;
                let mut spec =
                    ApiExportSpec::new(name, Some(export.ordinal.into()), get_kind(name, export.kind));
                spec.forwarder = export.forwarder.filter(|_| is_forwarding);
                spec
            };
            Some(manifest.exports.iter().map(make_spec).collect())
        } else {
            get_ordinal_names(&module, arch_name).map(|names| {
                let make_spec = |entry: &crate::windows::export_manifest::OrdinalName| {
                    let kind = get_kind(Some(entry.name), entry.get_kind());
                    ApiExportSpec::new(Some(entry.name), Some(entry.ordinal.into()), kind)
                };
                names.names.iter().map(make_spec).collect()
            })
        };
        let exports = if let Some(mut exports) = physical_exports {
            // The manifest or the ordinal names define the names and ordinals. A handler name that is not in them gets
            // an ordinal after the highest ordinal, so that it does not take an ordinal that the real module does not
            // use. If they have the A or W variant of a handler name, the emulator uses the handler name only to find
            // the handler.
            let physical: FxHashSet<&str> =
                exports.iter().filter_map(|export| export.name.as_deref()).collect();
            let next_ordinal = exports.iter().filter_map(|export| export.ordinal).max().unwrap_or(0) + 1;
            let is_extra = |name: &&'static str| {
                !["", "A", "W"].iter().any(|suffix| physical.contains(format!("{name}{suffix}").as_str()))
            };
            let extras: BTreeSet<&'static str> =
                handler_ordinals.keys().chain(&data_names).copied().filter(is_extra).collect();
            for (ordinal, name) in (next_ordinal..).zip(extras) {
                exports.push(ApiExportSpec::new(
                    Some(name),
                    Some(ordinal),
                    get_kind(Some(name), ExportKind::Function),
                ));
            }
            exports
        } else {
            // The declarations of this DLL and the handlers give the export names. A declaration of the name in a
            // different DLL can give the arguments of a call, but not an export.
            let mut specs: BTreeMap<Cow<str>, ApiExportSpec> = BTreeMap::new();
            let make_spec = |name: &'static str, ordinal, kind| {
                (Cow::Borrowed(name), ApiExportSpec::new(Some(name), ordinal, kind))
            };
            let functions = self.signature_db.get_functions(self.name, arch_name);
            specs.extend(functions.keys().map(|name| make_spec(name, None, ExportKind::Function)));
            specs.extend(
                handler_ordinals
                    .iter()
                    .map(|(name, ordinal)| make_spec(name, *ordinal, ExportKind::Function)),
            );
            if self.name == "ntoskrnl" {
                // ntoskrnl exports the system services with the Nt and the Zw prefix, and one handler serves both
                // names.
                for name in handler_ordinals.keys().filter(|name| is_system_service(name)) {
                    let prefix = if name.starts_with("Nt") { "Zw" } else { "Nt" };
                    let alias = Cow::from(format!("{prefix}{}", &name[2..]));
                    let mut spec = ApiExportSpec::new(None, None, ExportKind::Function);
                    spec.name = Some(alias.clone());
                    specs.entry(alias).or_insert(spec);
                }
            }
            specs.extend(data_names.iter().map(|name| make_spec(name, None, ExportKind::Data)));
            specs.into_values().collect()
        };
        let mut image_name = manifest.map_or(self.name, |manifest| manifest.export_name);
        if !image_name.is_ascii() {
            // The name in the export directory can differ from the module name. Use an ASCII name there, and keep the
            // real name for the registry, the loader lists and the path.
            image_name = "speakeasy";
        }
        let mut image = build_api_image(image_name, self.arch, self.base, self.emu_path, exports)?;
        image.name = self.name.to_owned();
        Ok(image)
    }
}
