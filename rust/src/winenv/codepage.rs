//! Encode and decode 1-byte guest strings with the code page that the guest sees.
//!
//! `GetACP` returns 1252, so ANSI strings use Windows-1252. The code page has no character for 0x81, 0x8D, 0x8F, 0x90
//! and 0x9D. Windows maps them to the C1 controls with the same value, so `DECODING_TABLE` does too. With this table,
//! each byte decodes to one character, and an encode of the decoded text gives the same bytes.
use crate::{bail, errors::Result};

pub const CP_ACP: u32 = 0;
pub const CP_OEMCP: u32 = 1;
pub const CP_THREAD_ACP: u32 = 3;
pub const CP_UTF8: u32 = 65001;

pub const ANSI_CODE_PAGE: u32 = 1252;
pub const OEM_CODE_PAGE: u32 = 437;

/// The ANSI characters 0x80 to 0x9F. The other bytes have the character with the same value.
const ANSI_CHARACTERS: [char; 32] = [
    '\u{20ac}', '\u{81}', '\u{201a}', '\u{192}', '\u{201e}', '\u{2026}', '\u{2020}', '\u{2021}', //
    '\u{2c6}', '\u{2030}', '\u{160}', '\u{2039}', '\u{152}', '\u{8d}', '\u{17d}', '\u{8f}', //
    '\u{90}', '\u{2018}', '\u{2019}', '\u{201c}', '\u{201d}', '\u{2022}', '\u{2013}', '\u{2014}', //
    '\u{2dc}', '\u{2122}', '\u{161}', '\u{203a}', '\u{153}', '\u{9d}', '\u{17e}', '\u{178}',
];

/// The OEM characters 0x80 to 0xFF. The other bytes have the character with the same value.
const OEM_CHARACTERS: &str = concat!(
    "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐",
    "└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}"
);

/// The ANSI character of each byte.
pub const DECODING_TABLE: [char; 256] = {
    let mut table = ['\0'; 256];
    let mut byte = 0;
    while byte < 256 {
        table[byte] =
            if byte >= 0x80 && byte < 0xa0 { ANSI_CHARACTERS[byte - 0x80] } else { byte as u8 as char };
        byte += 1;
    }
    table
};

/// The codec of a code page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    Ansi,
    Oem,
    Utf8,
}

/// Decode ANSI bytes. Each byte gives one character, so the result has `data.len()` characters.
pub fn decode_ansi(data: &[u8]) -> String {
    data.iter().map(|byte| DECODING_TABLE[usize::from(*byte)]).collect()
}

/// Encode `text` as ANSI bytes.
///
/// A character that is not in the code page becomes `?`, the `DefaultChar` that `GetCPInfo` gives.
pub fn encode_ansi(text: &str) -> Vec<u8> {
    text.chars().map(|c| get_ansi_byte(c).unwrap_or(b'?')).collect()
}

/// Get the ANSI byte of a character, or `None` when it is not in the code page.
pub fn get_ansi_byte(c: char) -> Option<u8> {
    match u8::try_from(c) {
        Ok(byte) if DECODING_TABLE[usize::from(byte)] == c => Some(byte),
        _ => ANSI_CHARACTERS.iter().position(|entry| *entry == c).map(|index| 0x80 + index as u8),
    }
}

/// Get the codec for a code page argument of `MultiByteToWideChar` or `WideCharToMultiByte`.
///
/// # Errors
/// `EmuError::Value`: if the emulator does not support the code page.
pub fn get_codec(code_page: u64) -> Result<Codec> {
    match u32::try_from(code_page) {
        Ok(CP_ACP | CP_THREAD_ACP | ANSI_CODE_PAGE) => Ok(Codec::Ansi),
        Ok(CP_OEMCP | OEM_CODE_PAGE) => Ok(Codec::Oem),
        Ok(CP_UTF8) => Ok(Codec::Utf8),
        _ => bail!(Value, "unsupported code page: {code_page}"),
    }
}

/// Decode bytes in `code_page`.
///
/// # Errors
/// `EmuError::Value`: if the emulator does not support the code page.
pub fn decode_code_page(data: &[u8], code_page: u64) -> Result<String> {
    Ok(match get_codec(code_page)? {
        Codec::Ansi => decode_ansi(data),
        Codec::Oem => {
            let characters: Vec<char> = OEM_CHARACTERS.chars().collect();
            data.iter()
                .map(|&byte| if byte < 0x80 { byte as char } else { characters[usize::from(byte) - 0x80] })
                .collect()
        }
        Codec::Utf8 => String::from_utf8_lossy(data).into_owned(),
    })
}

/// Encode `text` in `code_page`.
///
/// # Errors
/// `EmuError::Value`: if the emulator does not support the code page.
pub fn encode_code_page(text: &str, code_page: u64) -> Result<Vec<u8>> {
    Ok(match get_codec(code_page)? {
        Codec::Ansi => encode_ansi(text),
        Codec::Oem => text.chars().map(encode_oem_character).collect(),
        Codec::Utf8 => text.as_bytes().to_vec(),
    })
}

fn encode_oem_character(c: char) -> u8 {
    if c.is_ascii() {
        return c as u8;
    }
    OEM_CHARACTERS.chars().position(|entry| entry == c).map_or(b'?', |index| 0x80 + index as u8)
}

/// Decode little-endian UTF-16. Each code unit that is not valid, or half of one at the end, becomes U+FFFD.
pub fn decode_utf16(data: &[u8]) -> String {
    let units: Vec<u16> = data.chunks_exact(2).map(|unit| u16::from_le_bytes([unit[0], unit[1]])).collect();
    let mut text = String::from_utf16_lossy(&units);
    // A high surrogate at the end and the half unit after it are one invalid sequence.
    let ends_in_surrogate = units.last().is_some_and(|unit| (0xD800..0xDC00).contains(unit));
    if !data.len().is_multiple_of(2) && !ends_in_surrogate {
        text.push(char::REPLACEMENT_CHARACTER);
    }
    text
}

/// Encode `text` as little-endian UTF-16.
pub fn encode_utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}
