//! Physical export tables of Windows modules.
//!
//! Each `resources/win32/exports/<arch>/<module>.json` file records the export directory of one real Windows binary:
//! ordinals, names, forwarder strings and whether the export is code or data. `ExportManifest` defines the file format.
//!
//! Each `resources/win32/ordinals/<arch>/<module>.json` file gives the names of the export ordinals of a module that has
//! no manifest. `OrdinalNames` defines the file format.
//!
//! The binary has the files in compressed form.
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    io::Read,
    sync::{LazyLock, OnceLock},
};

use flate2::read::ZlibDecoder;
use regex::Regex;
use serde::{Deserialize, Deserializer};

use crate::{
    bail,
    errors::{EmuError, Result},
    windows::loaders::{ExportKind, validate_forwarder},
};

include!(concat!(env!("OUT_DIR"), "/export_files.rs"));

pub const MANIFEST_ROOT: &str = "exports";
pub const ORDINAL_NAMES_ROOT: &str = "ordinals";

/// The MSVC decoration of a variable is `?name@scope@...@@` and a storage class: 0, 1 or 2 for a private, protected or
/// public static data member, 3 for a global variable.
pub static MSVC_DATA_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\?[A-Za-z_][A-Za-z0-9_]*@(?:[A-Za-z_][A-Za-z0-9_]*@)*@[0-3]").expect("the pattern is valid")
});

/// One entry of the export address table.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestExport {
    /// Biased export ordinal, as an importer uses it.
    pub ordinal: u16,
    /// Exported name. Absent when the export has only an ordinal.
    #[serde(default)]
    pub name: Option<String>,
    /// Forwarder string in `DLL.name` or `DLL.#ordinal` form, if the export is a forwarder.
    #[serde(default)]
    pub forwarder: Option<String>,
    /// `data` when the export RVA is in a section without IMAGE_SCN_MEM_EXECUTE, otherwise `function`.
    #[serde(default = "get_default_kind")]
    pub kind: ExportKind,
}

fn get_default_kind() -> ExportKind {
    ExportKind::Function
}

/// Read a field that must be present, also when its value is null.
fn deserialize_nullable<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    Option::deserialize(deserializer)
}

/// The export directory of one Windows binary.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportManifest {
    /// Lower-case file stem. It is also the manifest file name.
    pub module: String,
    /// File name of the source binary, for example `kernel32.dll`.
    pub file: String,
    /// Name field of the export directory, for example `KERNEL32.dll`.
    pub export_name: String,
    /// Architecture of the source binary, `x86` or `x64`. It is also the directory name.
    pub arch: String,
    /// FileVersion from the version resource, if the binary has one.
    #[serde(deserialize_with = "deserialize_nullable")]
    pub file_version: Option<String>,
    /// TimeDateStamp from the PE file header.
    pub timestamp: u32,
    /// SizeOfImage from the PE optional header.
    pub size_of_image: u32,
    /// SHA-256 of the source binary, in lower-case hex.
    pub sha256: String,
    /// Exports sorted by ordinal, then by name. Names are unique. Exports with RVA 0 are not in the list.
    pub exports: Vec<ManifestExport>,
}

/// The exported name of one ordinal.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrdinalName {
    /// Biased export ordinal, as an importer uses it.
    pub ordinal: u16,
    pub name: String,
}

/// The names of the export ordinals of a module.
///
/// The file does not identify a binary. The decoration of each name tells if the export is code or data.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrdinalNames {
    /// Lower-case file stem. It is also the file name.
    pub module: String,
    /// Architecture of the module, `x86` or `x64`. It is also the directory name.
    pub arch: String,
    /// Names sorted by ordinal. Ordinals and names are unique.
    pub names: Vec<OrdinalName>,
}

fn is_sorted_set<T: PartialOrd>(values: impl Iterator<Item = T>) -> bool {
    values.is_sorted_by(|previous, next| previous < next)
}

fn is_unique<'a>(names: impl Iterator<Item = &'a String>) -> bool {
    let mut seen = HashSet::new();
    names.into_iter().all(|name| seen.insert(name))
}

fn is_arch(arch: &str) -> bool {
    ["x86", "x64"].contains(&arch)
}

fn parse_json<'de, T: Deserialize<'de>>(data: &'de [u8]) -> Result<T> {
    serde_json::from_slice(data).map_err(|error| EmuError::Value(error.to_string()))
}

impl ExportManifest {
    /// Read and validate a manifest file.
    ///
    /// # Errors
    /// `EmuError::Value` if the file does not follow the manifest format.
    pub fn from_json(data: &[u8]) -> Result<Self> {
        let manifest: Self = parse_json(data)?;
        if [&manifest.module, &manifest.file, &manifest.export_name].iter().any(|name| name.is_empty()) {
            bail!(Value, "the names of the module must not be empty");
        }
        if !is_arch(&manifest.arch) || manifest.size_of_image == 0 {
            bail!(Value, "the architecture or the image size is not valid");
        }
        if manifest.sha256.len() != 64
            || !manifest.sha256.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        {
            bail!(Value, "sha256 must have 64 lower-case hexadecimal digits");
        }
        for export in &manifest.exports {
            if export.ordinal == 0 || export.name.as_deref() == Some("") {
                bail!(Value, "an export must have an ordinal above 0, and its name must not be empty");
            }
            export.forwarder.as_deref().map(validate_forwarder).transpose()?;
        }
        if !is_sorted_set(manifest.exports.iter().map(|export| (export.ordinal, export.name.as_deref()))) {
            bail!(Value, "exports must be unique and sorted by ordinal, then by name");
        }
        if !is_unique(manifest.exports.iter().filter_map(|export| export.name.as_ref())) {
            bail!(Value, "export names must be unique");
        }
        Ok(manifest)
    }
}

impl OrdinalName {
    /// `Data` when the name has the MSVC decoration of a static data member or a global variable.
    pub fn get_kind(&self) -> ExportKind {
        if MSVC_DATA_NAME.is_match(&self.name) { ExportKind::Data } else { ExportKind::Function }
    }
}

impl OrdinalNames {
    /// Read and validate an ordinal names file.
    ///
    /// # Errors
    /// `EmuError::Value` if the file does not follow the format.
    pub fn from_json(data: &[u8]) -> Result<Self> {
        let names: Self = parse_json(data)?;
        if names.module.is_empty() || !is_arch(&names.arch) {
            bail!(Value, "the module or the architecture is not valid");
        }
        if names.names.iter().any(|entry| entry.ordinal == 0 || entry.name.is_empty()) {
            bail!(Value, "an entry must have an ordinal above 0 and a name");
        }
        if !is_sorted_set(names.names.iter().map(|entry| entry.ordinal)) {
            bail!(Value, "ordinals must be unique and sorted");
        }
        if !is_unique(names.names.iter().map(|entry| &entry.name)) {
            bail!(Value, "names must be unique");
        }
        Ok(names)
    }
}

/// The files that a caller asked for, by the index in `FILES`.
struct Cache<T: 'static>(LazyLock<Vec<OnceLock<T>>>);

impl<T> Cache<T> {
    const fn new() -> Self {
        Self(LazyLock::new(|| FILES.iter().map(|_| OnceLock::new()).collect()))
    }

    fn get(&self, root: &str, module: &str, arch: &str, parse: fn(&[u8]) -> Result<T>) -> Option<&T> {
        let index = find_file(root, module, arch)?;
        Some(self.0[index].get_or_init(|| parse(&read_file(index)).expect("the embedded file is valid")))
    }
}

fn find_file(root: &str, module: &str, arch: &str) -> Option<usize> {
    let name = format!("{root}/{arch}/{module}");
    FILES.binary_search_by_key(&name.as_str(), |(name, _)| name).ok()
}

fn read_file(index: usize) -> Vec<u8> {
    let mut data = Vec::new();
    ZlibDecoder::new(FILES[index].1).read_to_end(&mut data).expect("the embedded file is valid");
    data
}

/// Get the lower-case names of the modules that have a file.
pub fn get_resource_names(root: &str, arch: &str) -> BTreeSet<&'static str> {
    let prefix = format!("{root}/{arch}/");
    FILES.iter().filter_map(|(name, _)| name.strip_prefix(prefix.as_str())).collect()
}

/// Return the manifest for a lower-case module name on `x86` or `x64`, if one exists.
pub fn get_export_manifest(module: &str, arch: &str) -> Option<&'static ExportManifest> {
    static CACHE: Cache<ExportManifest> = Cache::new();
    CACHE.get(MANIFEST_ROOT, module, arch, ExportManifest::from_json)
}

/// Return the exported names in the manifest for a lower-case module name, or no names if no manifest exists.
pub fn get_export_names(module: &str, arch: &str) -> &'static HashSet<&'static str> {
    static CACHE: LazyLock<HashMap<&str, OnceLock<HashSet<&'static str>>>> =
        LazyLock::new(|| FILES.iter().map(|(name, _)| (*name, OnceLock::new())).collect());
    static NO_NAMES: LazyLock<HashSet<&'static str>> = LazyLock::new(HashSet::new);
    let Some(manifest) = get_export_manifest(module, arch) else { return &NO_NAMES };
    let names = &CACHE[format!("{MANIFEST_ROOT}/{arch}/{module}").as_str()];
    names.get_or_init(|| manifest.exports.iter().filter_map(|export| export.name.as_deref()).collect())
}

/// Return the ordinal names for a lower-case module name on `x86` or `x64`, if they exist.
pub fn get_ordinal_names(module: &str, arch: &str) -> Option<&'static OrdinalNames> {
    static CACHE: Cache<OrdinalNames> = Cache::new();
    CACHE.get(ORDINAL_NAMES_ROOT, module, arch, OrdinalNames::from_json)
}

/// Return the name of an ordinal in the manifest or the ordinal names of a lower-case module name, if one exists.
pub fn get_ordinal_name(module: &str, arch: &str, ordinal: u64) -> Option<&'static str> {
    if let Some(manifest) = get_export_manifest(module, arch) {
        let export = manifest.exports.iter().find(|export| u64::from(export.ordinal) == ordinal);
        return export.and_then(|export| export.name.as_deref());
    }
    let names = &get_ordinal_names(module, arch)?.names;
    names.iter().find(|entry| u64::from(entry.ordinal) == ordinal).map(|entry| entry.name.as_str())
}
