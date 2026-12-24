//! The API handlers of crypt32.dll.
use std::sync::LazyLock;

use base64::{
    Engine, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use speakeasy_macros::api_handler;

use crate::{
    errors::Result,
    windows::{
        cryptman::{AES_BLOCK_LEN, Aes, AesChaining, AesCipher, HashAlgorithm, Hasher, pad, unpad},
        guest_callbacks::Coroutine,
        winemu::WindowsEmulator,
    },
    winenv::{
        api::api::{self, ApiContext},
        codepage::{decode_ansi, decode_utf16, encode_utf16},
        defs::windows::windows as windefs,
    },
};

const CRYPT_STRING_BASE64HEADER: u64 = 0x0;
const CRYPT_STRING_BASE64: u64 = 0x1;
const CRYPT_STRING_BINARY: u64 = 0x2;
const CRYPT_STRING_BASE64REQUESTHEADER: u64 = 0x3;
const CRYPT_STRING_HEX: u64 = 0x4;
const CRYPT_STRING_HEXASCII: u64 = 0x5;
const CRYPT_STRING_BASE64_ANY: u64 = 0x6;
const CRYPT_STRING_ANY: u64 = 0x7;
const CRYPT_STRING_HEX_ANY: u64 = 0x8;
const CRYPT_STRING_BASE64X509CRLHEADER: u64 = 0x9;
const CRYPT_STRING_HEXADDR: u64 = 0xA;
const CRYPT_STRING_HEXASCIIADDR: u64 = 0xB;
const CRYPT_STRING_HEXRAW: u64 = 0xC;
const CRYPT_STRING_BASE64URI: u64 = 0xD;
const CRYPT_STRING_STRICT: u64 = 0x20000000;

/// Get the formats that a *_ANY format tries, in order.
fn get_any_formats(fmt: u64) -> Option<&'static [u64]> {
    match fmt {
        CRYPT_STRING_BASE64_ANY => Some(&[CRYPT_STRING_BASE64HEADER, CRYPT_STRING_BASE64]),
        CRYPT_STRING_ANY => Some(&[CRYPT_STRING_BASE64HEADER, CRYPT_STRING_BASE64, CRYPT_STRING_BINARY]),
        CRYPT_STRING_HEX_ANY => Some(&[
            CRYPT_STRING_HEXADDR,
            CRYPT_STRING_HEXASCIIADDR,
            CRYPT_STRING_HEX,
            CRYPT_STRING_HEXRAW,
            CRYPT_STRING_HEXASCII,
        ]),
        _ => None,
    }
}

const BASE64_CONFIG: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_decode_allow_trailing_bits(true)
    .with_decode_padding_mode(DecodePaddingMode::RequireNone);
const BASE64_ENGINE: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, BASE64_CONFIG);
const BASE64URI_ENGINE: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, BASE64_CONFIG);

const DPAPI_VERSION: u32 = 1;
const DPAPI_PROVIDER: [u8; 16] = 0xd08c9ddf0115d1118c7a00c04fc297eb_u128.to_be_bytes();
const DPAPI_MASTER_KEY: [u8; 16] = 0x5c7b0e3a9d6f4e21b3a8c4d2e1f09a77_u128.to_be_bytes();
static DPAPI_KEY: LazyLock<Vec<u8>> = LazyLock::new(|| get_sha256(b"speakeasy dpapi master key"));
/// The size of the version, the provider GUID, the master key version and GUID, the flags and the description size.
const DPAPI_HEADER_SIZE: usize = 48;

const CERT_SYSTEM_STORE_LOCATION_MASK: u64 = 0x00FF0000;
const CERT_SYSTEM_STORE_CURRENT_USER: u64 = 0x00010000;
const CERT_SYSTEM_STORE_LOCAL_MACHINE: u64 = 0x00020000;

fn is_whitespace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

fn is_hex(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Decode base64 like crypt32, and return the data and the format of its alphabet, or None for invalid base64.
///
/// Whitespace is skipped and padding is optional. "-" or "_" selects the URI alphabet, which has no padding, and "+", "/"
/// or "=" selects the standard one. For a string without these characters, the function returns `fmt`.
fn decode_base64(s: &str, fmt: u64) -> Option<(Vec<u8>, u64)> {
    let chars: String = s.chars().filter(|c| !is_whitespace(*c)).collect();
    let data = chars.trim_end_matches('=');
    let uri = data.contains(['-', '_']);
    let standard = data.contains(['+', '/']) || data.len() < chars.len();
    if (uri && standard) || chars.len() - data.len() > 2 {
        return None;
    }
    let (engine, fmt) = match (uri, standard) {
        (true, _) => (&BASE64URI_ENGINE, CRYPT_STRING_BASE64URI),
        (_, true) => (&BASE64_ENGINE, CRYPT_STRING_BASE64),
        _ => (&BASE64_ENGINE, fmt),
    };
    Some((engine.decode(data).ok()?, fmt))
}

/// Decode standard base64 between a "-----BEGIN" line and an "-----END" line with any labels, and return the data and the
/// number of characters before the BEGIN line, or None for another text.
fn decode_base64_header(s: &str) -> Option<(Vec<u8>, usize)> {
    let begin = s.find("-----BEGIN")?;
    let body = begin + s[begin..].find('\n')? + 1;
    let end = body + s[body..].find("-----END")?;
    let (data, fmt) = decode_base64(&s[body..end], CRYPT_STRING_BASE64)?;
    (fmt == CRYPT_STRING_BASE64).then(|| (data, s[..begin].chars().count()))
}

/// Decode pairs of hex digits, or return None if the string has other characters. Whitespace can separate the pairs, but
/// not the two digits of a pair.
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let mut decoded = Vec::new();
    let mut chars = s.chars().map(|c| (!is_whitespace(c)).then_some(c));
    while let Some(c) = chars.next() {
        let Some(high) = c else { continue };
        let low = chars.next()??;
        decoded.push((high.to_digit(16)? << 4 | low.to_digit(16)?) as u8);
    }
    Some(decoded)
}

/// Decode the lines of a hex dump as CryptBinaryToString writes them: an optional address of 4 to 8 hex digits, then bytes
/// as tokens of two hex digits.
///
/// With `ascii`, a line has at most 16 bytes and ends at the first token that is not a byte, which skips the ASCII column.
/// A token in the ASCII column that looks like a byte is a byte, as in crypt32.
///
/// Returns None if an address is invalid, a line has no bytes, or, without `ascii`, a token is not a byte.
fn decode_hex_dump(s: &str, address: bool, ascii: bool) -> Option<Vec<u8>> {
    let mut decoded = Vec::new();
    for line in s.split('\n') {
        let is_separator = |c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c);
        let mut tokens = line.split(is_separator).filter(|token| !token.is_empty()).peekable();
        if tokens.peek().is_none() {
            continue;
        }
        if address && !tokens.next().is_some_and(|text| (4..=8).contains(&text.len()) && is_hex(text)) {
            return None;
        }
        let start = decoded.len();
        for token in tokens.take(if ascii { 16 } else { usize::MAX }) {
            if token.len() == 2 && is_hex(token) {
                decoded.push(u8::from_str_radix(token, 16).ok()?);
            } else if ascii {
                break;
            } else {
                return None;
            }
        }
        if decoded.len() == start {
            return None;
        }
    }
    Some(decoded)
}

/// Decode a string like CryptStringToBinary, and return the data, the number of characters before it and the format that
/// decoded it. For CRYPT_STRING_BINARY, the function returns `binary` unchanged.
///
/// Returns None if the format is unknown or the string is not in the format.
fn decode_crypt_string(fmt: u64, s: &str, binary: &[u8]) -> Option<(Vec<u8>, usize, u64)> {
    if let Some(formats) = get_any_formats(fmt) {
        return formats.iter().find_map(|fmt| decode_crypt_string(*fmt, s, binary));
    }
    match fmt {
        CRYPT_STRING_BASE64HEADER | CRYPT_STRING_BASE64REQUESTHEADER | CRYPT_STRING_BASE64X509CRLHEADER => {
            decode_base64_header(s).map(|(data, skip)| (data, skip, fmt))
        }
        CRYPT_STRING_BASE64 | CRYPT_STRING_BASE64URI => {
            decode_base64(s, fmt).map(|(data, fmt)| (data, 0, fmt))
        }
        CRYPT_STRING_BINARY => Some((binary.to_vec(), 0, fmt)),
        CRYPT_STRING_HEX | CRYPT_STRING_HEXRAW => Some((decode_hex(s)?, 0, fmt)),
        CRYPT_STRING_HEXADDR | CRYPT_STRING_HEXASCII | CRYPT_STRING_HEXASCIIADDR => {
            let address = fmt != CRYPT_STRING_HEXASCII;
            let ascii = fmt != CRYPT_STRING_HEXADDR;
            Some((decode_hex_dump(s, address, ascii)?, 0, fmt))
        }
        _ => None,
    }
}

fn get_sha256(data: &[u8]) -> Vec<u8> {
    let mut hasher = Hasher::new(HashAlgorithm::Sha256);
    hasher.update(data);
    hasher.digest()
}

fn get_hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut hasher = Hasher::new_hmac(HashAlgorithm::Sha256, key);
    hasher.update(data);
    hasher.digest()
}

fn read_data_blob(emu: &mut WindowsEmulator, address: u64) -> Result<Vec<u8>> {
    let size = emu.read_u32(address)?;
    let data = emu.read_ptr(address.wrapping_add(emu.ptr_size as u64))?;
    if size == 0 { Ok(Vec::new()) } else { emu.mem_read(data, size as usize) }
}

fn write_data_blob(emu: &mut WindowsEmulator, address: u64, data: &[u8]) -> Result<()> {
    let buf = emu.heap_alloc(data.len().max(1) as u64, "LocalAlloc")?;
    api::mem_write(emu, buf, data)?;
    api::write_dword(emu, address, data.len() as u32)?;
    api::write_ptr(emu, address.wrapping_add(emu.ptr_size as u64), buf)
}

/// The keys that protect a DPAPI blob.
struct DpapiKeys {
    cipher: AesCipher,
    mac: Vec<u8>,
}

fn get_dpapi_keys(emu: &mut WindowsEmulator, pOptionalEntropy: u64) -> Result<DpapiKeys> {
    let entropy = if pOptionalEntropy != 0 { read_data_blob(emu, pOptionalEntropy)? } else { Vec::new() };
    let key = get_sha256(&[DPAPI_KEY.as_slice(), &entropy].concat());
    let (enc_key, mac_key) = key.split_at(16);
    let aes = Aes::new(enc_key).expect("the key has 16 bytes");
    let cipher = AesCipher::new(aes, AesChaining::Cbc([0; AES_BLOCK_LEN]));
    Ok(DpapiKeys { cipher, mac: mac_key.to_vec() })
}

/// Get the data and the description of a DPAPI blob, or None if the blob is not valid for the keys.
fn unprotect_blob(blob: &[u8], mut keys: DpapiKeys) -> Option<(Vec<u8>, &[u8])> {
    let get_u32 = |offset: usize| {
        let bytes = blob.get(offset..offset.checked_add(4)?)?;
        bytes.try_into().ok().map(u32::from_le_bytes)
    };
    let descr_len = get_u32(DPAPI_HEADER_SIZE - 4)? as usize;
    if get_u32(0)? != DPAPI_VERSION || blob[4..20] != DPAPI_PROVIDER {
        return None;
    }
    let descr_end = DPAPI_HEADER_SIZE.checked_add(descr_len)?;
    let cipher_len = get_u32(descr_end)? as usize;
    let end = descr_end.checked_add(4)?.checked_add(cipher_len)?;
    let sign_len = get_u32(end)? as usize;
    let sign = get_hmac_sha256(&keys.mac, &blob[..end]);
    if blob[end + 4..] != sign || sign_len != sign.len() || !cipher_len.is_multiple_of(AES_BLOCK_LEN) {
        return None;
    }
    let data = unpad(&keys.cipher.apply(&blob[end - cipher_len..end], false), AES_BLOCK_LEN)?;
    Some((data, &blob[DPAPI_HEADER_SIZE..descr_end]))
}

fn fail(emu: &mut WindowsEmulator, code: u32) -> Result<u32> {
    emu.set_last_error(code)?;
    Ok(0)
}

pub struct Crypt32;

#[api_handler("crypt32")]
impl Crypt32 {
    // BOOL CryptStringToBinary(LPCTSTR pszString, DWORD cchString, DWORD dwFlags, BYTE *pbBinary, DWORD *pcbBinary,
    //     DWORD *pdwSkip, DWORD *pdwFlags);
    /// The handler decodes each format as crypt32 does, with some differences. For CRYPT_STRING_BINARY, the handler copies
    /// the string, but at most *pcbBinary bytes. crypt32 copies and counts *pcbBinary bytes, also past the end of the
    /// string. When a decode fails, the handler writes no bytes, and for a buffer that is too small it always gives
    /// ERROR_MORE_DATA. crypt32 can write part of the data, can give ERROR_INVALID_DATA for a buffer that is too small,
    /// and for CRYPT_STRING_ANY then tries CRYPT_STRING_BINARY. The handler does not check the addresses of a hex dump or
    /// the number of bytes on its lines. An empty wide string decodes to no bytes, and crypt32 fails with
    /// ERROR_INVALID_PARAMETER.
    #[apihook("CryptStringToBinary", argc = 7)]
    fn CryptStringToBinary(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let cw = ctx.get_char_width();

        let &[pszString, cchString, dwFlags, pbBinary, pcbBinary, pdwSkip, pdwFlags] = argv else {
            unreachable!()
        };

        let mut get_length = |width: usize| match cchString {
            0 => emu.mem_string_len(pszString, width),
            count => Ok(count as usize),
        };
        let (cch, binary_size) = (get_length(cw)?, get_length(1)?);
        let raw = emu.mem_read(pszString, cch.saturating_mul(cw))?;
        let text = if cw == 2 { decode_utf16(&raw) } else { decode_ansi(&raw) };
        let s = text.split('\0').next().unwrap_or_default();
        ctx.arg("pszString").set_display(s);
        // For CRYPT_STRING_BINARY, cchString counts bytes
        let binary = emu.mem_read(pszString, binary_size)?;

        let fail = |emu: &mut WindowsEmulator, error: u32, skip: usize| {
            if pdwSkip != 0 {
                api::write_dword(emu, pdwSkip, skip as u32)?;
            }
            if pdwFlags != 0 {
                api::write_dword(emu, pdwFlags, 0)?;
            }
            fail(emu, error)
        };

        let Some((mut decoded, skip, fmt)) = decode_crypt_string(dwFlags & !CRYPT_STRING_STRICT, s, &binary)
        else {
            if pbBinary == 0 {
                api::write_dword(emu, pcbBinary, 0)?;
            }
            return fail(emu, windefs::ERROR_INVALID_DATA, 0);
        };

        if pbBinary != 0 {
            let cbBinary = emu.read_u32(pcbBinary)? as usize;
            if fmt == CRYPT_STRING_BINARY {
                decoded.truncate(cbBinary);
            } else if decoded.len() > cbBinary {
                return fail(emu, windefs::ERROR_MORE_DATA, skip);
            }
            api::mem_write(emu, pbBinary, &decoded)?;
        }

        api::write_dword(emu, pcbBinary, decoded.len() as u32)?;
        if pdwSkip != 0 {
            api::write_dword(emu, pdwSkip, skip as u32)?;
        }
        if pdwFlags != 0 {
            api::write_dword(emu, pdwFlags, fmt as u32)?;
        }
        Ok(1)
    }

    // BOOL CryptProtectData(DATA_BLOB *pDataIn, LPCWSTR szDataDescr, DATA_BLOB *pOptionalEntropy, PVOID pvReserved,
    //     CRYPTPROTECT_PROMPTSTRUCT *pPromptStruct, DWORD dwFlags, DATA_BLOB *pDataOut);
    #[apihook("CryptProtectData", argc = 7)]
    fn CryptProtectData(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[pDataIn, szDataDescr, pOptionalEntropy, _pvReserved, _pPromptStruct, dwFlags, pDataOut] = argv
        else {
            unreachable!()
        };

        if pDataIn == 0 || pDataOut == 0 {
            return fail(emu, windefs::ERROR_INVALID_PARAMETER);
        }

        let data = read_data_blob(emu, pDataIn)?;
        let descr = if szDataDescr != 0 { api::read_wide_string(emu, szDataDescr)? } else { String::new() };
        let descr = encode_utf16(&format!("{descr}\0"));
        let mut keys = get_dpapi_keys(emu, pOptionalEntropy)?;
        let cipher = keys.cipher.apply(&pad(&data, AES_BLOCK_LEN), true);
        let mut blob = DPAPI_VERSION.to_le_bytes().to_vec();
        blob.extend(DPAPI_PROVIDER);
        blob.extend(1_u32.to_le_bytes());
        blob.extend(DPAPI_MASTER_KEY);
        blob.extend((dwFlags as u32).to_le_bytes());
        blob.extend((descr.len() as u32).to_le_bytes());
        blob.extend(descr);
        blob.extend((cipher.len() as u32).to_le_bytes());
        blob.extend(cipher);
        let sign = get_hmac_sha256(&keys.mac, &blob);
        blob.extend((sign.len() as u32).to_le_bytes());
        blob.extend(sign);
        write_data_blob(emu, pDataOut, &blob)?;
        emu.set_last_error(windefs::ERROR_SUCCESS)?;
        Ok(1)
    }

    // BOOL CryptUnprotectData(DATA_BLOB *pDataIn, LPWSTR *ppszDataDescr, DATA_BLOB *pOptionalEntropy, PVOID pvReserved,
    //     CRYPTPROTECT_PROMPTSTRUCT *pPromptStruct, DWORD dwFlags, DATA_BLOB *pDataOut);
    #[apihook("CryptUnprotectData", argc = 7)]
    fn CryptUnprotectData(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[pDataIn, ppszDataDescr, pOptionalEntropy, _pvReserved, _pPromptStruct, _dwFlags, pDataOut] =
            argv
        else {
            unreachable!()
        };

        if pDataIn == 0 || pDataOut == 0 {
            return fail(emu, windefs::ERROR_INVALID_PARAMETER);
        }

        let blob = read_data_blob(emu, pDataIn)?;
        let keys = get_dpapi_keys(emu, pOptionalEntropy)?;
        let Some((data, descr)) = unprotect_blob(&blob, keys) else {
            return fail(emu, windefs::ERROR_INVALID_DATA);
        };

        write_data_blob(emu, pDataOut, &data)?;
        if ppszDataDescr != 0 {
            let buf = emu.heap_alloc(descr.len().max(2) as u64, "LocalAlloc")?;
            api::mem_write(emu, buf, descr)?;
            api::write_ptr(emu, ppszDataDescr, buf)?;
        }
        emu.set_last_error(windefs::ERROR_SUCCESS)?;
        Ok(1)
    }

    // BOOL CertEnumSystemStore(DWORD dwFlags, void *pvSystemStoreLocationPara, void *pvArg,
    //     PFN_CERT_ENUM_SYSTEM_STORE pfnEnum);
    /// Call pfnEnum only for the "My" store of the current user or the local machine. Malware uses CertEnumSystemStore to
    /// run its payload as the callback. For other locations, the handler fails with ERROR_FILE_NOT_FOUND, as Wine does for
    /// a location that has no registry key.
    #[apihook("CertEnumSystemStore", argc = 4)]
    async fn CertEnumSystemStore(co: &mut Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> Result<u32> {
        let &[dwFlags, _pvSystemStoreLocationPara, pvArg, pfnEnum] = argv.as_slice() else { unreachable!() };
        let location = dwFlags & CERT_SYSTEM_STORE_LOCATION_MASK;
        if ![CERT_SYSTEM_STORE_CURRENT_USER, CERT_SYSTEM_STORE_LOCAL_MACHINE].contains(&location) {
            return fail(co.emu(), windefs::ERROR_FILE_NOT_FOUND);
        }
        let emu = co.emu();
        let store = "My";
        let name = emu.mem_alloc((store.len() as u64 + 1) * 2, "api.cert_enum_system_store.name")?;
        let info = emu.mem_alloc(4, "api.cert_enum_system_store.info")?;
        api::write_wide_string(emu, store, name)?;
        // CERT_SYSTEM_STORE_INFO.cbSize
        api::write_dword(emu, info, 4)?;
        let _memory = co.free_on_exit(&[name, info]);
        let rv = co.guest_call(pfnEnum, &[name, dwFlags, info, 0, pvArg]).await;
        Ok(u32::from(rv as u32 != 0))
    }
}
