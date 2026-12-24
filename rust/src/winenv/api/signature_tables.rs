//! The compact form of a signature file: integer tables and one string table.
//!
//! The build script converts the signature files with `encode_tables`, because a JSON file with 20,000 functions takes too
//! long to parse at run time. The names in the tables are sorted, so a lookup needs no index.
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

/// The tables of a signature file, in the order of the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Table {
    /// The offset of each string in the text, and the end of the last string.
    StringOffsets,
    /// (name, first declaration), sorted by name.
    Functions,
    /// (dll, return type, first parameter, parameter count, flags, calling convention, architectures, skip marker)
    Declarations,
    /// (name, type code, flags, kind of the buffer length, buffer length)
    Params,
    /// (name, first value, value count, is flags), sorted by name.
    Enums,
    /// (name, low 32 bits, high 32 bits)
    EnumValues,
    /// (name, 32-bit size, 64-bit size, first field, field count, is union), sorted by name.
    Structs,
    /// (name, type code, 32-bit offset, 64-bit offset)
    Fields,
    /// (DLL, canonical DLL)
    DllAliases,
    /// (DLL, prefix)
    NamePrefixes,
    /// The version and the commit of the source.
    Source,
}

/// The version of the JSON format of the signature files.
pub const SUPPORTED_FORMAT: u32 = 2;

pub const TABLE_COUNT: usize = 11;

pub const FLAG_VARIADIC: u32 = 1;
pub const FLAG_SET_LAST_ERROR: u32 = 2;

/// The string number of a value that is absent.
pub const NO_STRING: u32 = u32::MAX;

/// Assigns the string numbers. The numbers have the order of the strings.
struct Strings(BTreeMap<String, u32>);

impl Strings {
    fn from_document(document: &Value) -> Self {
        // The defaults of the fields that a declaration can leave out.
        let mut strings = BTreeSet::from(["", "p", "stdcall"].map(str::to_owned));
        collect_strings(document, &mut strings);
        Self(strings.into_iter().zip(0..).collect())
    }

    fn get(&self, text: &str) -> u32 {
        self.0[text]
    }

    fn get_value(&self, value: Option<&Value>, default: &str) -> u32 {
        self.get(value.and_then(Value::as_str).unwrap_or(default))
    }

    fn get_optional(&self, value: Option<&Value>) -> u32 {
        value.and_then(Value::as_str).map_or(NO_STRING, |text| self.get(text))
    }
}

/// Get the text of a list of architectures.
fn join_architectures(value: &Value) -> String {
    let names: Vec<&str> = value.as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    names.join(",")
}

fn collect_strings(value: &Value, strings: &mut BTreeSet<String>) {
    match value {
        Value::String(text) => drop(strings.insert(text.clone())),
        Value::Array(values) => values.iter().for_each(|value| collect_strings(value, strings)),
        Value::Object(map) => {
            for (key, value) in map {
                strings.insert(key.clone());
                if key == "arch" {
                    strings.insert(join_architectures(value));
                }
                collect_strings(value, strings);
            }
        }
        _ => {}
    }
}

/// Get the entries of an object, sorted by name.
fn get_sorted<'a>(document: &'a Value, key: &str) -> BTreeMap<&'a String, &'a Value> {
    document[key].as_object().into_iter().flat_map(Map::iter).collect()
}

fn get_u32(value: &Value) -> u32 {
    value.as_u64().unwrap_or(0) as u32
}

fn is_set(value: &Value) -> u32 {
    (value.as_bool() == Some(true) || value.as_u64().is_some_and(|value| value != 0)).into()
}

fn get_items(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}

/// Convert a signature document. The result is the size of each table, the tables and the text of the strings, as
/// little-endian 32-bit integers and UTF-8.
pub fn encode_tables(document: &Value) -> Vec<u8> {
    let strings = Strings::from_document(document);
    let mut tables: [Vec<u32>; TABLE_COUNT] = Default::default();
    let mut add = |table: Table, row: &[u32]| tables[table as usize].extend(row);

    let mut text = String::new();
    for string in strings.0.keys() {
        add(Table::StringOffsets, &[text.len() as u32]);
        text.push_str(string);
    }
    add(Table::StringOffsets, &[text.len() as u32]);

    let (mut declaration_count, mut param_count) = (0, 0);
    for (name, declarations) in get_sorted(document, "functions") {
        add(Table::Functions, &[strings.get(name), declaration_count]);
        for declaration in get_items(declarations) {
            let params = get_items(&declaration["params"]);
            let architectures = declaration.get("arch").filter(|arch| !arch.is_null());
            add(
                Table::Declarations,
                &[
                    strings.get_value(declaration.get("dll"), ""),
                    strings.get_value(declaration.get("ret"), "p"),
                    param_count,
                    params.len() as u32,
                    (is_set(&declaration["variadic"]) * FLAG_VARIADIC)
                        | (is_set(&declaration["sle"]) * FLAG_SET_LAST_ERROR),
                    strings.get_value(declaration.get("conv"), "stdcall"),
                    architectures.map_or(NO_STRING, |arch| strings.get(&join_architectures(arch))),
                    strings.get_optional(declaration.get("skip")),
                ],
            );
            for param in params {
                let length = param.get(3).and_then(Value::as_object).and_then(|length| length.iter().next());
                add(
                    Table::Params,
                    &[
                        strings.get_value(param.get(0), ""),
                        strings.get_value(param.get(1), ""),
                        strings.get_value(param.get(2), ""),
                        length.map_or(NO_STRING, |(kind, _)| strings.get(kind)),
                        length.map_or(0, |(_, value)| get_u32(value)),
                    ],
                );
            }
            declaration_count += 1;
            param_count += params.len() as u32;
        }
    }

    let mut value_count = 0;
    for (name, definition) in get_sorted(document, "enums") {
        let values = get_items(&definition["v"]);
        add(Table::Enums, &[strings.get(name), value_count, values.len() as u32, is_set(&definition["f"])]);
        for value in values {
            let number =
                value[1].as_u64().or_else(|| value[1].as_i64().map(|number| number as u64)).unwrap_or(0);
            add(
                Table::EnumValues,
                &[strings.get_value(value.get(0), ""), number as u32, (number >> 32) as u32],
            );
        }
        value_count += values.len() as u32;
    }

    let mut field_count = 0;
    for (name, definition) in get_sorted(document, "structs") {
        let (sizes, fields) = (get_items(&definition["s"]), get_items(&definition["f"]));
        let [size32, size64] = [sizes.first(), sizes.last()].map(|size| size.map_or(0, get_u32));
        let is_union = is_set(&definition["u"]);
        add(Table::Structs, &[strings.get(name), size32, size64, field_count, fields.len() as u32, is_union]);
        for field in fields {
            let [name, code] = [0, 1].map(|index| strings.get_value(field.get(index), ""));
            add(Table::Fields, &[name, code, get_u32(&field[2]), get_u32(&field[3])]);
        }
        field_count += fields.len() as u32;
    }

    for (dll, alias) in get_sorted(document, "dll_aliases") {
        add(Table::DllAliases, &[strings.get(dll), strings.get_value(Some(alias), "")]);
    }
    for (dll, prefixes) in get_sorted(document, "name_prefixes") {
        for prefix in get_items(prefixes) {
            add(Table::NamePrefixes, &[strings.get(dll), strings.get_value(Some(prefix), "")]);
        }
    }
    add(Table::Source, &["version", "commit"].map(|key| strings.get_optional(document.get(key))));

    let sizes = tables.iter().map(|table| table.len() as u32);
    let words = sizes.chain(tables.iter().flatten().copied());
    let mut data: Vec<u8> = words.flat_map(u32::to_le_bytes).collect();
    data.extend(text.as_bytes());
    data
}
