//! Compare the functions of `winenv::defs`, `codepage` and `compare` with the results that `defs/generate.py` recorded.
use std::collections::HashMap;

use serde::Deserialize;
use speakeasy::{
    emu_struct::EmuStruct,
    winenv::{
        api::compare::{ANSI_UPPER_TABLE, Fold, get_string_order},
        codepage,
        defs::{
            enums, lookup,
            registry::reg,
            windows::{com, kernel32, windows},
            wininet,
        },
    },
};

type Parts = HashMap<String, (String, usize)>;

#[derive(Deserialize)]
struct Enum {
    module: String,
    name: String,
    flags: bool,
    members: Vec<(String, u32)>,
    decoded: Vec<(u64, Vec<String>)>,
}

#[derive(Deserialize)]
struct Behavior {
    enums: Vec<Enum>,
    decoded_ansi: String,
    decoded_oem: String,
    encoded_ansi: HashMap<char, u8>,
    encoded_oem: HashMap<char, u8>,
    decoded_utf8: Vec<(String, String)>,
    ansi_upper_table: Vec<u8>,
    string_orders: Vec<(String, String, [i32; 5])>,
    interfaces: HashMap<String, Vec<(String, bool)>>,
    guids: Vec<(String, String)>,
    defines: Vec<(String, Option<String>, Option<String>)>,
    hkeys: Vec<(u64, u64, Option<String>)>,
    sids: Vec<(String, Option<String>)>,
    urls: Vec<(String, Option<(u16, Parts)>)>,
    headers: Vec<(u64, Vec<String>, Option<String>)>,
}

fn load_behavior() -> Behavior {
    serde_json::from_str(include_str!("defs/behavior.json")).unwrap()
}

fn parse_hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

macro_rules! find_table {
    ($module:expr, $name:expr; $($known:ident)*) => {
        match ($module, $name) {
            ("windows.kernel32", "LCID") => &kernel32::LCID::TABLE,
            $(("enums", stringify!($known)) => &enums::$known::TABLE,)*
            (module, name) => panic!("{module}.{name} has no Rust table"),
        }
    };
}

#[test]
fn enums_decode_to_the_recorded_names() {
    for expected in load_behavior().enums {
        let table: &lookup::EnumTable = find_table!(expected.module.as_str(), expected.name.as_str();
            ADDRESS_FAMILY COMPUTER_NAME_FORMAT CREATE_TOOLHELP_SNAPSHOT_FLAGS DRIVE_TYPE ENUM_SERVICE_STATE
            ENUM_SERVICE_TYPE EXTENDED_NAME_FORMAT FILE_ACCESS_FLAGS FILE_CREATION_DISPOSITION
            GET_FILEEX_INFO_LEVELS HKEY HTTP_QUERY INTERNET_FLAGS INTERNET_OPTION LCTYPE NET_RESOURCE_SCOPE
            NET_RESOURCE_TYPE NT_CREATE_FILE_DISPOSITION PAGE_PROTECTION_FLAGS PROCESS_CREATION_FLAGS
            REG_CREATE_KEY_DISPOSITION REG_SAM_FLAGS REG_VALUE_TYPE RPC_C_AUTHN_LEVEL RPC_C_IMP_LEVEL
            SERVICE_STATUS_CURRENT_STATE SOCKET_OPTION SOCKET_OPTION_LEVEL SOCKET_TYPE THREAD_CREATION_FLAGS
            TOKEN_INFORMATION_CLASS WINDOWS_HOOK_ID WINHTTP_ADDREQ_FLAG WINHTTP_OPEN_REQUEST_FLAGS
            WINHTTP_QUERY WNET_OPEN_ENUM_USAGE
        );
        let members: Vec<_> = table.members.iter().map(|(name, value)| (name.to_string(), *value)).collect();
        assert_eq!((table.flags, members), (expected.flags, expected.members), "{}", expected.name);
        for (value, names) in expected.decoded {
            assert_eq!(lookup::decode_flags(table, value), names, "{} {value:#x}", expected.name);
        }
    }
}

#[test]
fn code_pages_convert_each_byte_and_each_character() {
    let behavior = load_behavior();
    let bytes: Vec<u8> = (0..=255).collect();
    let ansi = u64::from(codepage::CP_ACP);
    let oem = u64::from(codepage::CP_OEMCP);
    assert_eq!(codepage::decode_ansi(&bytes), behavior.decoded_ansi);
    assert_eq!(codepage::decode_code_page(&bytes, oem).unwrap(), behavior.decoded_oem);
    for (code_page, encoded) in [(ansi, behavior.encoded_ansi), (oem, behavior.encoded_oem)] {
        let text: String = ('\0'..=char::MAX).collect();
        let expected: Vec<u8> = text.chars().map(|c| encoded.get(&c).copied().unwrap_or(b'?')).collect();
        assert!(codepage::encode_code_page(&text, code_page).unwrap() == expected, "code page {code_page}");
    }
    for (data, text) in behavior.decoded_utf8 {
        let decoded = codepage::decode_code_page(&parse_hex(&data), u64::from(codepage::CP_UTF8)).unwrap();
        assert_eq!(decoded, text, "{data}");
    }
    assert!(codepage::get_codec(1251).is_err());
}

#[test]
fn strings_have_the_recorded_order() {
    let behavior = load_behavior();
    assert_eq!(ANSI_UPPER_TABLE.as_slice(), behavior.ansi_upper_table);
    let folds = [Fold::None, Fold::AsciiLower, Fold::Upper, Fold::Linguistic, Fold::LinguisticIgnoreCase];
    for (s1, s2, expected) in behavior.string_orders {
        assert_eq!(folds.map(|fold| get_string_order(&s1, &s2, fold)), expected, "{s1:?} {s2:?}");
    }
}

#[test]
fn com_definitions_have_the_recorded_values() {
    let behavior = load_behavior();
    assert_eq!(com::IFACE_TYPES.len(), behavior.interfaces.len());
    for (name, fields) in com::IFACE_TYPES {
        let fields: Vec<_> = fields
            .iter()
            .map(|field| match field {
                com::InterfaceField::Interface(name) => (name.to_string(), true),
                com::InterfaceField::Method(name) => (name.to_string(), false),
            })
            .collect();
        assert_eq!(fields, behavior.interfaces[*name], "{name}");
    }
    for (data, text) in behavior.guids {
        assert_eq!(com::convert_guid_bytes_to_str(&parse_hex(&data)).unwrap(), text);
    }
    for (text, clsid, iid) in behavior.defines {
        assert_eq!(
            (com::get_clsid(&text), com::get_iid(&text)),
            (clsid.as_deref(), iid.as_deref()),
            "{text}"
        );
    }
}

#[test]
fn predefined_keys_have_a_name() {
    for (key, normalized, name) in load_behavior().hkeys {
        assert_eq!(
            (reg::normalize_hkey(key), reg::get_hkey_type(key)),
            (normalized, name.as_deref()),
            "{key:#x}"
        );
    }
}

#[test]
fn sids_convert_from_text() {
    for (text, expected) in load_behavior().sids {
        let sid = windows::convert_sid_str_to_struct(8, &text).ok();
        assert_eq!(sid.map(|sid| sid.get_bytes()), expected.as_deref().map(parse_hex), "{text}");
    }
}

#[test]
fn urls_split_into_components() {
    for (url, expected) in load_behavior().urls {
        let parts = wininet::crack_url(&url).ok().map(|(port, parts)| {
            (port, parts.into_iter().map(|(name, part)| (name.to_string(), part)).collect::<Parts>())
        });
        assert_eq!(parts, expected, "{url:?}");
    }
}

#[test]
fn header_queries_get_the_recorded_text() {
    for (header_id, lines, expected) in load_behavior().headers {
        assert_eq!(wininet::get_header_text(header_id, &lines), expected, "{header_id} {lines:?}");
    }
}

#[test]
fn decode_utf16_replaces_invalid_units() {
    // The expected values come from the UTF-16 decoder of CPython with the "replace" error handler.
    assert_eq!(codepage::decode_utf16(b"a\0\x00\xd8b\0"), "a\u{fffd}b");
    assert_eq!(codepage::decode_utf16(b"a\0\x3d\xd8\x00\xde"), "a\u{1f600}");
    assert_eq!(codepage::decode_utf16(b"a\0b"), "a\u{fffd}");
    assert_eq!(codepage::decode_utf16(b"a\0\x00\xd8b"), "a\u{fffd}");
}
