//! Physical export tables of Windows modules.
//!
//! Each `resources/win32/exports/<arch>/<module>.json` file records the export directory of one real Windows binary:
//! ordinals, names, forwarder strings and whether the export is code or data. `ExportManifest` defines the file format.
//!
//! Each `resources/win32/ordinals/<arch>/<module>.json` file gives the names of the export ordinals of a module that has
//! no manifest. `OrdinalNames` defines the file format.
//!
//! The binary has the files in the form of `export_format`.
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    num::ParseIntError,
    str::FromStr,
    sync::{LazyLock, OnceLock},
};

use regex::Regex;

use crate::windows::{export_format::decode_lines, loaders::ExportKind};

include!(concat!(env!("OUT_DIR"), "/export_files.rs"));

pub const MANIFEST_ROOT: &str = "exports";
pub const ORDINAL_NAMES_ROOT: &str = "ordinals";

/// The MSVC decoration of a variable is `?name@scope@...@@` and a storage class: 0, 1 or 2 for a private, protected or
/// public static data member, 3 for a global variable.
pub static MSVC_DATA_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\?[A-Za-z_][A-Za-z0-9_]*@(?:[A-Za-z_][A-Za-z0-9_]*@)*@[0-3]").expect("the pattern is valid")
});

/// One entry of the export address table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestExport {
    /// Biased export ordinal, as an importer uses it.
    pub ordinal: u16,
    /// Exported name. Absent when the export has only an ordinal.
    pub name: Option<&'static str>,
    /// Forwarder string in `DLL.name` or `DLL.#ordinal` form, if the export is a forwarder.
    pub forwarder: Option<&'static str>,
    /// `data` when the export RVA is in a section without IMAGE_SCN_MEM_EXECUTE, otherwise `function`.
    pub kind: ExportKind,
}

/// The export directory of one Windows binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportManifest {
    /// Lower-case file stem. It is also the manifest file name.
    pub module: &'static str,
    /// File name of the source binary, for example `kernel32.dll`.
    pub file: &'static str,
    /// Name field of the export directory, for example `KERNEL32.dll`.
    pub export_name: &'static str,
    /// Architecture of the source binary, `x86` or `x64`. It is also the directory name.
    pub arch: &'static str,
    /// FileVersion from the version resource, if the binary has one.
    pub file_version: Option<&'static str>,
    /// TimeDateStamp from the PE file header.
    pub timestamp: u32,
    /// SizeOfImage from the PE optional header.
    pub size_of_image: u32,
    /// SHA-256 of the source binary, in lower-case hex.
    pub sha256: &'static str,
    /// Exports sorted by ordinal, then by name. Names are unique. Exports with RVA 0 are not in the list.
    pub exports: Vec<ManifestExport>,
}

/// The exported name of one ordinal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrdinalName {
    /// Biased export ordinal, as an importer uses it.
    pub ordinal: u16,
    pub name: &'static str,
}

/// The names of the export ordinals of a module.
///
/// The file does not identify a binary. The decoration of each name tells if the export is code or data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrdinalNames {
    /// Lower-case file stem. It is also the file name.
    pub module: &'static str,
    /// Architecture of the module, `x86` or `x64`. It is also the directory name.
    pub arch: &'static str,
    /// Names sorted by ordinal. Ordinals and names are unique.
    pub names: Vec<OrdinalName>,
}

fn get_optional(field: &str) -> Option<&str> {
    Some(field).filter(|field| !field.is_empty())
}

fn parse_number<T: FromStr<Err = ParseIntError>>(field: &str) -> T {
    field.parse().expect("the build script wrote a number")
}

impl ExportManifest {
    fn decode(text: &'static str) -> Self {
        let (header, lines) = decode_lines(text);
        let [module, file, export_name, arch, file_version, timestamp, size_of_image, sha256] = header;
        let exports = lines.map(|[ordinal, name, forwarder, kind]| ManifestExport {
            ordinal: parse_number(ordinal),
            name: get_optional(name),
            forwarder: get_optional(forwarder),
            kind: if kind == "data" { ExportKind::Data } else { ExportKind::Function },
        });
        Self {
            module,
            file,
            export_name,
            arch,
            file_version: get_optional(file_version),
            timestamp: parse_number(timestamp),
            size_of_image: parse_number(size_of_image),
            sha256,
            exports: exports.collect(),
        }
    }
}

impl OrdinalName {
    /// `Data` when the name has the MSVC decoration of a static data member or a global variable.
    pub fn get_kind(&self) -> ExportKind {
        if MSVC_DATA_NAME.is_match(self.name) { ExportKind::Data } else { ExportKind::Function }
    }
}

impl OrdinalNames {
    fn decode(text: &'static str) -> Self {
        let (header, lines) = decode_lines(text);
        let [module, arch] = header;
        let names = lines.map(|[ordinal, name]| OrdinalName { ordinal: parse_number(ordinal), name });
        Self { module, arch, names: names.collect() }
    }
}

/// The files that a caller asked for, by the index in `FILES`.
struct Cache<T: 'static>(LazyLock<Vec<OnceLock<T>>>);

impl<T> Cache<T> {
    const fn new() -> Self {
        Self(LazyLock::new(|| FILES.iter().map(|_| OnceLock::new()).collect()))
    }

    fn get(&self, root: &str, module: &str, arch: &str, decode: fn(&'static str) -> T) -> Option<&T> {
        let index = find_file(root, module, arch)?;
        Some(self.0[index].get_or_init(|| decode(FILES[index].1)))
    }
}

fn find_file(root: &str, module: &str, arch: &str) -> Option<usize> {
    let name = format!("{root}/{arch}/{module}");
    FILES.binary_search_by_key(&name.as_str(), |(name, _)| name).ok()
}

/// Get the lower-case names of the modules that have a file.
pub fn get_resource_names(root: &str, arch: &str) -> BTreeSet<&'static str> {
    let prefix = format!("{root}/{arch}/");
    FILES.iter().filter_map(|(name, _)| name.strip_prefix(prefix.as_str())).collect()
}

/// Return the manifest for a lower-case module name on `x86` or `x64`, if one exists.
pub fn get_export_manifest(module: &str, arch: &str) -> Option<&'static ExportManifest> {
    static CACHE: Cache<ExportManifest> = Cache::new();
    CACHE.get(MANIFEST_ROOT, module, arch, ExportManifest::decode)
}

/// Return the exported names in the manifest for a lower-case module name, or no names if no manifest exists.
pub fn get_export_names(module: &str, arch: &str) -> &'static HashSet<&'static str> {
    static CACHE: LazyLock<HashMap<&str, OnceLock<HashSet<&'static str>>>> =
        LazyLock::new(|| FILES.iter().map(|(name, _)| (*name, OnceLock::new())).collect());
    static NO_NAMES: LazyLock<HashSet<&'static str>> = LazyLock::new(HashSet::new);
    let Some(manifest) = get_export_manifest(module, arch) else { return &NO_NAMES };
    let names = &CACHE[format!("{MANIFEST_ROOT}/{arch}/{module}").as_str()];
    names.get_or_init(|| manifest.exports.iter().filter_map(|export| export.name).collect())
}

/// Return the ordinal names for a lower-case module name on `x86` or `x64`, if they exist.
pub fn get_ordinal_names(module: &str, arch: &str) -> Option<&'static OrdinalNames> {
    static CACHE: Cache<OrdinalNames> = Cache::new();
    CACHE.get(ORDINAL_NAMES_ROOT, module, arch, OrdinalNames::decode)
}

/// Return the name of an ordinal in the manifest or the ordinal names of a lower-case module name, if one exists.
pub fn get_ordinal_name(module: &str, arch: &str, ordinal: u64) -> Option<&'static str> {
    if let Some(manifest) = get_export_manifest(module, arch) {
        let export = manifest.exports.iter().find(|export| u64::from(export.ordinal) == ordinal);
        return export?.name;
    }
    let names = &get_ordinal_names(module, arch)?.names;
    names.iter().find(|entry| u64::from(entry.ordinal) == ordinal).map(|entry| entry.name)
}
