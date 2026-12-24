//! The compact form of the export manifests and of the ordinal names.
//!
//! The build script checks the JSON files and converts them, because each start needs the exports of about 50 modules, and
//! JSON takes too long to parse. The compact form is text: a line for the module, and a line for each export. Tabs
//! separate the fields, and an empty field is absent.
use std::collections::HashSet;

use serde::{Deserialize, Deserializer};

type Result<T, E = String> = std::result::Result<T, E>;

/// Check that `value` is a forwarder string in `DLL.name` or `DLL.#ordinal` form. Do not resolve the target.
///
/// # Errors
/// If `value` is not a valid forwarder string.
pub fn validate_forwarder(value: &str) -> Result<()> {
    if value.is_empty() || value.contains('\0') {
        return Err("Invalid forwarder".to_owned());
    }
    if !value.is_ascii() {
        return Err("Non-ASCII forwarder".to_owned());
    }
    let Some((dll, symbol)) = value.rsplit_once('.') else {
        return Err("Invalid forwarder target".to_owned());
    };
    if dll.is_empty() || symbol.is_empty() || value.bytes().any(|c| c <= b' ' || c == 127) {
        return Err("Invalid forwarder target".to_owned());
    }
    if dll.contains(['\\', '/', ':']) || dll.starts_with('.') || dll.ends_with('.') {
        return Err("Invalid forwarder module".to_owned());
    }
    if let Some(digits) = symbol.strip_prefix('#') {
        let is_number = digits.bytes().all(|c| c.is_ascii_digit());
        // An ordinal of zeros has no digits after the trim, and `parse` rejects it.
        if !is_number || digits.trim_start_matches('0').parse::<u16>().is_err() {
            return Err("Invalid forwarder ordinal".to_owned());
        }
    }
    Ok(())
}

// The JSON files

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum JsonExportKind {
    Function,
    Data,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonExport {
    ordinal: u16,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    forwarder: Option<String>,
    #[serde(default = "get_default_kind")]
    kind: JsonExportKind,
}

fn get_default_kind() -> JsonExportKind {
    JsonExportKind::Function
}

/// Read a field that must be present, also when its value is null.
fn deserialize_nullable<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    Option::deserialize(deserializer)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonManifest {
    module: String,
    file: String,
    export_name: String,
    arch: String,
    #[serde(deserialize_with = "deserialize_nullable")]
    file_version: Option<String>,
    timestamp: u32,
    size_of_image: u32,
    sha256: String,
    exports: Vec<JsonExport>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonOrdinalName {
    ordinal: u16,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonOrdinalNames {
    module: String,
    arch: String,
    names: Vec<JsonOrdinalName>,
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
    serde_json::from_slice(data).map_err(|error| error.to_string())
}

/// Join the fields of a line.
fn join_fields<const N: usize>(fields: [&str; N]) -> Result<String> {
    if fields.iter().any(|field| field.contains(['\t', '\n'])) {
        return Err(format!("a field of {fields:?} has a tab or a line feed"));
    }
    Ok(fields.join("\t") + "\n")
}

/// Convert a manifest file to its compact form.
///
/// # Errors
/// If the file does not follow the manifest format.
pub fn encode_manifest(data: &[u8]) -> Result<String> {
    let manifest: JsonManifest = parse_json(data)?;
    if [&manifest.module, &manifest.file, &manifest.export_name].iter().any(|name| name.is_empty()) {
        return Err("the names of the module must not be empty".to_owned());
    }
    if !is_arch(&manifest.arch) || manifest.size_of_image == 0 {
        return Err("the architecture or the image size is not valid".to_owned());
    }
    if manifest.sha256.len() != 64 || !manifest.sha256.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("sha256 must have 64 lower-case hexadecimal digits".to_owned());
    }
    for export in &manifest.exports {
        if export.ordinal == 0 || export.name.as_deref() == Some("") {
            return Err("an export must have an ordinal above 0, and its name must not be empty".to_owned());
        }
        export.forwarder.as_deref().map(validate_forwarder).transpose()?;
    }
    if !is_sorted_set(manifest.exports.iter().map(|export| (export.ordinal, export.name.as_deref()))) {
        return Err("exports must be unique and sorted by ordinal, then by name".to_owned());
    }
    if !is_unique(manifest.exports.iter().filter_map(|export| export.name.as_ref())) {
        return Err("export names must be unique".to_owned());
    }
    let mut text = join_fields([
        &manifest.module,
        &manifest.file,
        &manifest.export_name,
        &manifest.arch,
        manifest.file_version.as_deref().unwrap_or_default(),
        &manifest.timestamp.to_string(),
        &manifest.size_of_image.to_string(),
        &manifest.sha256,
    ])?;
    for export in &manifest.exports {
        text += &join_fields([
            &export.ordinal.to_string(),
            export.name.as_deref().unwrap_or_default(),
            export.forwarder.as_deref().unwrap_or_default(),
            if export.kind == JsonExportKind::Data { "data" } else { "" },
        ])?;
    }
    Ok(text)
}

/// Convert an ordinal names file to its compact form.
///
/// # Errors
/// If the file does not follow the format.
pub fn encode_ordinal_names(data: &[u8]) -> Result<String> {
    let names: JsonOrdinalNames = parse_json(data)?;
    if names.module.is_empty() || !is_arch(&names.arch) {
        return Err("the module or the architecture is not valid".to_owned());
    }
    if names.names.iter().any(|entry| entry.ordinal == 0 || entry.name.is_empty()) {
        return Err("an entry must have an ordinal above 0 and a name".to_owned());
    }
    if !is_sorted_set(names.names.iter().map(|entry| entry.ordinal)) {
        return Err("ordinals must be unique and sorted".to_owned());
    }
    if !is_unique(names.names.iter().map(|entry| &entry.name)) {
        return Err("names must be unique".to_owned());
    }
    let mut text = join_fields([&names.module, &names.arch])?;
    for entry in &names.names {
        text += &join_fields([&entry.ordinal.to_string(), &entry.name])?;
    }
    Ok(text)
}

// The compact form

/// Split a text into its first line and the fields of the other lines.
pub fn decode_lines<const N: usize, const M: usize>(
    text: &str,
) -> ([&str; N], impl Iterator<Item = [&str; M]>) {
    let (header, lines) = text.split_once('\n').expect("the text has a line for the module");
    (split_fields(header), lines.lines().map(split_fields))
}

fn split_fields<const N: usize>(line: &str) -> [&str; N] {
    let mut rest = line;
    std::array::from_fn(|_| {
        // A field is short, so this loop is faster than a search of `str`.
        let end = rest.bytes().position(|byte| byte == b'\t').unwrap_or(rest.len());
        let field = &rest[..end];
        rest = rest.get(end + 1..).unwrap_or_default();
        field
    })
}
