//! Text of the arguments of API calls with a known signature.
//!
//! `ArgFormatter` changes raw argument values into the text of the API trace. It uses the types of a
//! `SignatureDatabase`: it reads strings from memory, shows BOOLs as `TRUE` or `FALSE`, shows the names of enum and flag
//! values, and shows a pointer to a known struct as `{field: value, ...}`. It follows nested pointers to a fixed depth.
//! Each top-level argument also gets a kind that tells a consumer how to read its text. Strings inside a struct have
//! quotes, top-level strings do not.
//!
//! `ArgFormatter` reads memory through callbacks, so it does not need the emulator, and a test can give it a buffer.
use crate::{
    bail,
    errors::Result,
    profiler_events::{ApiArg, ApiArgType},
    report_types::WideInt,
    util::text,
    winenv::{
        api::sigdb::{
            FLOAT_KINDS, FieldDef, FuncSig, INT_KINDS, ParamSig, SignatureDatabase, StructDef, get_code_size,
            split_code,
        },
        codepage::decode_ansi,
    },
};

/// Read guest memory: `read_mem(address, size)`.
pub type ReadMem<'a> = dyn FnMut(u64, usize) -> Result<Vec<u8>> + 'a;
/// Read the low 64 bits of XMM register `index`.
pub type ReadXmm<'a> = dyn FnMut(usize) -> Result<u64> + 'a;

/// Text of one top-level argument and its kind, as listed for `ApiArg::type`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedArg {
    pub text: String,
    pub kind: ApiArgType,
}

impl RenderedArg {
    pub(crate) fn new(text: impl Into<String>, kind: ApiArgType) -> Self {
        Self { text: text.into(), kind }
    }

    fn from_pointer(address: u64) -> Self {
        Self::new(hex(address), ApiArgType::Ptr)
    }
}

fn hex(value: u64) -> String {
    format!("0x{value:x}")
}

fn dump(data: &[u8]) -> String {
    data.iter().fold("0x".to_owned(), |text, byte| text + &format!("{byte:02x}"))
}

/// Get the low 64 bits of a little-endian integer.
fn get_uint(data: &[u8]) -> u64 {
    data.iter().take(8).rev().fold(0, |value, byte| (value << 8) | u64::from(*byte))
}

/// Get the bytes of a value, the lowest first.
///
/// # Errors
/// `EmuError::Value` if the value does not fit in `size` bytes.
fn get_bytes(value: &WideInt, size: usize) -> Result<Vec<u8>> {
    let digits = format!("{value:x}");
    let digits = digits.trim_start_matches('0').as_bytes();
    let mut data: Vec<u8> = digits
        .rchunks(2)
        .map(|pair| {
            pair.iter().fold(0, |byte, digit| byte * 16 + (*digit as char).to_digit(16).unwrap_or(0) as u8)
        })
        .collect();
    if data.len() > size {
        bail!(Value, "int too big to convert");
    }
    data.resize(size, 0);
    Ok(data)
}

/// Quote a decoded string the way the API trace shows it.
pub fn quote_string(text: &str) -> String {
    format!("\"{}\"", text.replace('\n', "\\n"))
}

/// Get the width of the characters of a struct that shows as one string.
fn get_counted_string_width(name: &str) -> Option<usize> {
    match name {
        "UNICODE_STRING" | "CUNICODE_STRING" => Some(2),
        "STRING" | "ANSI_STRING" => Some(1),
        _ => None,
    }
}

const MAX_STRING_CHARS: usize = 0x1000;
/// The number of pointer dereferences to follow inside a struct. 0 is the top-level struct only.
const MAX_POINTER_DEPTH: usize = 1;
const MAX_ARRAY_ITEMS: usize = 8;
const MAX_BLOB_BYTES: usize = 16;
const MAX_RENDER_CHARS: usize = 1024;

/// Renders argument values for one emulator (fixed pointer size and memory).
pub struct ArgFormatter<'a> {
    pub db: &'a SignatureDatabase,
    pub ptr_size: usize,
    pub read_mem: &'a mut ReadMem<'a>,
    pub read_xmm: Option<&'a mut ReadXmm<'a>>,
}

impl ArgFormatter<'_> {
    /// Render parameter `index` of a call. `value` is the parameter value, made from its argument slots.
    ///
    /// # Errors
    /// `EmuError::Value` if the argument slots of a struct have a value that is larger than the struct.
    pub fn render_param(
        &mut self,
        param: &ParamSig,
        wide_value: &WideInt,
        index: usize,
    ) -> Result<RenderedArg> {
        let kind = param.kind();
        let mut value = wide_value.low_u64();
        if FLOAT_KINDS.contains(&kind) {
            if self.ptr_size == 8
                && index < 4
                && let Some(read_xmm) = &mut self.read_xmm
            {
                // Win64 passes the first four floating point arguments in XMM0-3
                match read_xmm(index) {
                    Ok(register) => value = register,
                    Err(_) => return Ok(RenderedArg::new(hex(value), ApiArgType::Int)),
                }
            }
            return Ok(RenderedArg::new(format_float(kind, value), ApiArgType::Float));
        }
        if kind == "g" && self.ptr_size == 4 {
            return Ok(RenderedArg::new(format_guid(&get_bytes(wide_value, 16)?), ApiArgType::Guid));
        }
        let size = param.size(self.ptr_size);
        if kind == "st" && (self.ptr_size != 8 || [1, 2, 4, 8].contains(&size)) {
            // A struct passed by value is in the argument slots
            return Ok(self.render_struct_bytes(get_struct_name(param), &get_bytes(wide_value, size)?));
        }
        if ["ps", "st", "g", "s", "S"].contains(&kind) && (!param.is_in() || value == 0) {
            // Show NULL and out-only pointers as addresses. An out-only buffer has no data before the call.
            return Ok(RenderedArg::from_pointer(value));
        }
        Ok(match kind {
            // Win64 passes a GUID by value as a pointer to a copy
            "g" => match (self.read_mem)(value, 16) {
                Ok(data) => RenderedArg::new(format_guid(&data), ApiArgType::Guid),
                Err(_) => RenderedArg::from_pointer(value),
            },
            "ps" | "st" => self.render_struct_ptr(get_struct_name(param), value),
            "s" | "S" => match self.read_string(value, get_char_width(kind), MAX_STRING_CHARS) {
                Ok(text) => RenderedArg::new(truncate(text), ApiArgType::Str),
                Err(_) => RenderedArg::from_pointer(value),
            },
            "b" | "B" if value <= 1 => RenderedArg::new(format_bool(value), ApiArgType::Bool),
            "h" => RenderedArg::new(hex(value), ApiArgType::Handle),
            "p" | "a" => RenderedArg::from_pointer(value),
            _ => {
                if let Some(definition) = param.enum_name().and_then(|name| self.db.lookup_enum(name)) {
                    let text = definition.decode(value);
                    if text != hex(value) {
                        let kind = if definition.flags { ApiArgType::Flags } else { ApiArgType::Enum };
                        return Ok(RenderedArg::new(truncate(text), kind));
                    }
                }
                RenderedArg::new(format!("{wide_value:#x}"), ApiArgType::Int)
            }
        })
    }

    fn format_scalar(&mut self, code: &str, value: u64, depth: usize) -> String {
        let (kind, qualifier) = split_code(code);
        match kind {
            "s" | "S" if value != 0 => self.format_string_ptr(value, get_char_width(kind)),
            "b" | "B" => format_bool(value),
            "f32" | "f64" => format_float(kind, value),
            "ps" if value != 0 && depth < MAX_POINTER_DEPTH => {
                self.format_struct_ptr(qualifier, value, depth + 1)
            }
            _ => {
                let name = qualifier.filter(|name| INT_KINDS.contains(&kind) && !name.is_empty());
                match name.and_then(|name| self.db.lookup_enum(name)) {
                    Some(definition) => definition.decode(value),
                    None => hex(value),
                }
            }
        }
    }

    fn format_string_ptr(&mut self, address: u64, width: usize) -> String {
        self.read_string(address, width, MAX_STRING_CHARS)
            .map_or_else(|_| hex(address), |text| quote_string(&text))
    }

    /// Read a NUL-terminated string, shrinking the read size near unmapped memory.
    fn read_string(&mut self, address: u64, width: usize, max_chars: usize) -> Result<String> {
        let mut chunk = 0x100 * width;
        let mut data = Vec::new();
        while data.len() < max_chars * width {
            match (self.read_mem)(address.wrapping_add(data.len() as u64), chunk) {
                Ok(part) => data.extend(part),
                Err(_) if chunk > width => {
                    chunk /= 2;
                    continue;
                }
                Err(error) if data.is_empty() => return Err(error),
                Err(_) => break,
            }
            if find_terminator(&data, width).is_some() {
                break;
            }
        }
        Ok(decode(&data, width))
    }

    /// Get the layout of a struct that has fields.
    fn lookup_struct(&self, name: Option<&str>) -> Option<&'static StructDef> {
        name.and_then(|name| self.db.lookup_struct(name)).filter(|layout| !layout.fields.is_empty())
    }

    /// Read a struct with a known layout.
    fn read_struct(&mut self, name: Option<&str>, address: u64) -> Option<(&'static StructDef, Vec<u8>)> {
        let layout = self.lookup_struct(name)?;
        let size = layout.size(self.ptr_size);
        if size == 0 {
            return None;
        }
        Some((layout, (self.read_mem)(address, size).ok()?))
    }

    fn render_struct_ptr(&mut self, name: Option<&str>, address: u64) -> RenderedArg {
        match self.read_struct(name, address) {
            Some((layout, data)) => self.render_struct(layout, &data),
            None => RenderedArg::from_pointer(address),
        }
    }

    fn render_struct_bytes(&mut self, name: Option<&str>, data: &[u8]) -> RenderedArg {
        match self.lookup_struct(name) {
            Some(layout) => self.render_struct(layout, data),
            None => RenderedArg::new(truncate(dump(data)), ApiArgType::Bytes),
        }
    }

    fn render_struct(&mut self, layout: &StructDef, data: &[u8]) -> RenderedArg {
        match self.render_special_struct(layout, data) {
            Some(special) => RenderedArg::new(truncate(special.text), special.kind),
            None => RenderedArg::new(truncate(self.format_fields(layout, data, 0)), ApiArgType::Struct),
        }
    }

    fn format_struct_ptr(&mut self, name: Option<&str>, address: u64, depth: usize) -> String {
        match self.read_struct(name, address) {
            Some((layout, data)) => self.format_struct(layout, &data, depth),
            None => hex(address),
        }
    }

    fn format_struct(&mut self, layout: &StructDef, data: &[u8], depth: usize) -> String {
        match self.render_special_struct(layout, data) {
            Some(special) if special.kind == ApiArgType::Str => quote_string(&special.text),
            Some(special) => special.text,
            None => self.format_fields(layout, data, depth),
        }
    }

    fn format_fields(&mut self, layout: &StructDef, data: &[u8], depth: usize) -> String {
        let format_field = |field: &FieldDef| match get_field_data(field, data, self.ptr_size) {
            Some(raw) => format!("{}: {}", field.name, self.format_field(field.code, raw, depth)),
            None => format!("{}: ?", field.name),
        };
        let parts: Vec<String> = layout.fields.iter().map(format_field).collect();
        format!("{{{}}}", parts.join(", "))
    }

    /// Render a counted string as its text without quotes, and a LARGE_INTEGER as one number.
    fn render_special_struct(&mut self, layout: &StructDef, data: &[u8]) -> Option<RenderedArg> {
        if ["LARGE_INTEGER", "ULARGE_INTEGER"].contains(&layout.name) && data.len() >= 8 {
            return Some(RenderedArg::new(hex(get_uint(data)), ApiArgType::Int));
        }
        let width = get_counted_string_width(layout.name)?;
        let get_value = |name| {
            let field = layout.fields.iter().rfind(|field| field.name == name)?;
            get_field_data(field, data, self.ptr_size).map(get_uint)
        };
        let (length, buffer) = (get_value("Length")?, get_value("Buffer")?);
        if buffer == 0 {
            return None;
        }
        let length = length.min((MAX_STRING_CHARS * width) as u64) as usize;
        let data = (self.read_mem)(buffer, length).ok()?;
        Some(RenderedArg::new(decode(&data, width), ApiArgType::Str))
    }

    fn format_field(&mut self, code: &str, raw: &[u8], depth: usize) -> String {
        match split_code(code) {
            ("g", _) => format_guid(raw),
            ("st", qualifier) => {
                let qualifier = qualifier.unwrap_or_default();
                let name = qualifier.rsplit_once(':').map_or(qualifier, |(name, _)| name);
                match self.lookup_struct(Some(name)) {
                    Some(layout) => self.format_struct(layout, raw, depth),
                    None => dump(raw),
                }
            }
            ("arr", qualifier) => {
                let (count, element) =
                    qualifier.and_then(|qualifier| qualifier.split_once(':')).unwrap_or_default();
                self.format_array(count.parse().unwrap_or(0), element, raw, depth)
            }
            _ => self.format_scalar(code, get_uint(raw), depth),
        }
    }

    fn format_array(&mut self, count: usize, element: &str, raw: &[u8], depth: usize) -> String {
        match split_code(element).0 {
            // WCHAR name[N]: NUL-terminated text within the array
            "u16" => return quote_string(&decode(raw, 2)),
            "u8" | "i8" => {
                let text = decode(raw, 1);
                if (text.chars().count() < count || count == 0) && is_printable(&text) {
                    return quote_string(&text);
                }
                let shown = &raw[..raw.len().min(MAX_BLOB_BYTES)];
                let end = if raw.len() > shown.len() { "..." } else { "" };
                return dump(shown) + end;
            }
            _ => {}
        }
        let size = get_code_size(element, self.ptr_size);
        if size == 0 {
            return "[]".to_owned();
        }
        let items = raw.chunks(size).chain(std::iter::repeat(&[][..])).take(count.min(MAX_ARRAY_ITEMS));
        let mut items: Vec<String> = items.map(|item| self.format_field(element, item, depth)).collect();
        if count > MAX_ARRAY_ITEMS {
            items.push("...".to_owned());
        }
        format!("[{}]", items.join(", "))
    }
}

/// Get the bytes of a field, or `None` if the data ends before the field does.
fn get_field_data<'a>(field: &FieldDef, data: &'a [u8], ptr_size: usize) -> Option<&'a [u8]> {
    let offset = field.offset(ptr_size);
    let size = field.size(ptr_size);
    if size == 0 { Some(&[]) } else { data.get(offset..offset + size) }
}

fn get_char_width(kind: &str) -> usize {
    if kind == "s" { 1 } else { 2 }
}

fn format_bool(value: u64) -> String {
    match value {
        0 => "FALSE".to_owned(),
        1 => "TRUE".to_owned(),
        _ => hex(value),
    }
}

fn format_float(kind: &str, value: u64) -> String {
    text::format_float(if kind == "f32" {
        f32::from_bits(value as u32).into()
    } else {
        f64::from_bits(value)
    })
}

/// Format a GUID, or dump data that is not 16 bytes long.
fn format_guid(raw: &[u8]) -> String {
    let Some(data) = raw.first_chunk::<16>() else { return dump(raw) };
    let value = u128::from_be_bytes(*data);
    let first = ((value >> 96) as u32).swap_bytes();
    let [second, third] = [80, 64].map(|shift| ((value >> shift) as u16).swap_bytes());
    let (fourth, last) = ((value >> 48) as u16, value & 0xFFFF_FFFF_FFFF);
    format!("{{{first:08x}-{second:04x}-{third:04x}-{fourth:04x}-{last:012x}}}")
}

fn truncate(mut text: String) -> String {
    if let Some((end, _)) = text.char_indices().nth(MAX_RENDER_CHARS) {
        text.truncate(end);
        text.push_str("...");
    }
    text
}

/// Make the named arguments of a call from its rendered parameters.
///
/// `slots` has the raw argument slots of the call, and gives the value of each parameter.
///
/// # Errors
/// `EmuError::Value` if the slots or the rendered parameters do not match the signature.
pub fn get_call_args(
    sig: &FuncSig,
    ptr_size: usize,
    rendered: &[RenderedArg],
    slots: &[u64],
) -> Result<Vec<ApiArg>> {
    if slots.len() != sig.slot_count(ptr_size) || rendered.len() != sig.params.len() {
        bail!(Value, "{}: argument slots do not match the signature", sig.name);
    }
    let values = sig.values_from_slots(slots, ptr_size);
    let args = sig.params.iter().zip(rendered).zip(values).map(|((param, arg), value)| ApiArg {
        name: Some(param.name.to_owned()),
        r#type: arg.kind,
        value: Some(value),
        display: arg.text.clone(),
    });
    Ok(args.collect())
}

/// Get the arguments of a call without a usable signature, one for each argument slot.
pub fn get_slot_args(slots: &[u64]) -> Vec<ApiArg> {
    let make_arg = |slot: &u64| ApiArg {
        name: None,
        r#type: ApiArgType::Int,
        value: Some((*slot).into()),
        display: hex(*slot),
    };
    slots.iter().map(make_arg).collect()
}

/// Get the struct name of a `ps:NAME` or `st:NAME:SIZE` parameter.
fn get_struct_name(param: &ParamSig) -> Option<&'static str> {
    let qualifier = param.qualifier().unwrap_or_default();
    let name = match param.kind() {
        "st" => qualifier.rsplit_once(':').map_or(qualifier, |(name, _)| name),
        _ => qualifier,
    };
    Some(name).filter(|name| !name.is_empty())
}

/// Offset of the (aligned) NUL terminator in `raw`.
fn find_terminator(raw: &[u8], width: usize) -> Option<usize> {
    raw.chunks_exact(width).position(|unit| unit.iter().all(|byte| *byte == 0)).map(|index| index * width)
}

/// Decode a NUL-terminated narrow/wide string prefix of `raw`.
fn decode(raw: &[u8], width: usize) -> String {
    let raw = &raw[..find_terminator(raw, width).unwrap_or(raw.len())];
    if width == 1 {
        return decode_ansi(raw);
    }
    let units = raw.as_chunks().0.iter().map(|unit| u16::from_le_bytes(*unit));
    char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)).collect()
}

fn is_printable(text: &str) -> bool {
    text.chars().all(|c| matches!(c, ' '..='~' | '\t' | '\r' | '\n'))
}
