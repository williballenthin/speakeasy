use crate::{
    emu_struct,
    emu_struct::Ptr,
    winenv::defs::{enums::WINHTTP_QUERY, lookup::get_value},
};

pub const INTERNET_NO_CALLBACK: u32 = 0x00000000;
pub const INTERNET_CONNECTION_MODEM: u32 = 0x00000001;
pub const INTERNET_CONNECTION_LAN: u32 = 0x00000002;
pub const INTERNET_CONNECTION_PROXY: u32 = 0x00000004;
pub const INTERNET_CONNECTION_MODEM_BUSY: u32 = 0x00000008;
pub const INTERNET_RAS_INSTALLED: u32 = 0x00000010;
pub const INTERNET_CONNECTION_OFFLINE: u32 = 0x00000020;
pub const INTERNET_CONNECTION_CONFIGURED: u32 = 0x00000040;
pub const WININET_API_FLAG_ASYNC: u32 = 0x00000001;
pub const WININET_API_FLAG_SYNC: u32 = 0x00000004;
pub const WININET_API_FLAG_USE_CONTEXT: u32 = 0x00000008;

pub const INTERNET_SCHEME_PARTIAL: u32 = -2i32 as u32;
pub const INTERNET_SCHEME_UNKNOWN: u32 = -1i32 as u32;
pub const INTERNET_SCHEME_DEFAULT: u32 = 0;
pub const INTERNET_SCHEME_FTP: u32 = 1;
pub const INTERNET_SCHEME_GOPHER: u32 = 2;
pub const INTERNET_SCHEME_HTTP: u32 = 3;
pub const INTERNET_SCHEME_HTTPS: u32 = 4;
pub const INTERNET_SCHEME_FILE: u32 = 5;
pub const INTERNET_SCHEME_NEWS: u32 = 6;
pub const INTERNET_SCHEME_MAILTO: u32 = 7;
pub const INTERNET_SCHEME_JAVASCRIPT: u32 = 9;
pub const INTERNET_SCHEME_VBSCRIPT: u32 = 10;
pub const INTERNET_SCHEME_RES: u32 = 11;
/// winhttp.h gives its own values to the names INTERNET_SCHEME_HTTP and INTERNET_SCHEME_HTTPS.
pub const WINHTTP_SCHEME_HTTP: u32 = 1;
pub const WINHTTP_SCHEME_HTTPS: u32 = 2;

pub const HTTP_STATUS_OK: &str = "200";

pub const WINHTTP_ACCESS_TYPE_NO_PROXY: u32 = 1;

pub const WINHTTP_ADDREQ_INDEX_MASK: u32 = 0x0000ffff;
pub const WINHTTP_ADDREQ_FLAGS_MASK: u32 = 0xffff0000;

pub const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x20000000;
pub const HTTP_QUERY_FLAG_NUMBER: u32 = 0x20000000;
pub const HTTP_QUERY_HEADER_MASK: u32 = 0xffff;

pub const SECURITY_FLAG_SECURE: u32 = 1;

pub const ERROR_HTTP_HEADER_NOT_FOUND: u32 = 12150;
pub const ERROR_HTTP_INVALID_QUERY_REQUEST: u32 = 12154;

pub const HEADER_NAMES: &[(u32, &str)] = &[(WINHTTP_QUERY::WINHTTP_QUERY_CONTENT_LENGTH, "Content-Length")];

emu_struct! {
    pub struct URL_COMPONENTS {
        dwStructSize: u32,
        lpszScheme: Ptr,
        dwSchemeLength: u32,
        nScheme: u32,
        lpszHostName: Ptr,
        dwHostNameLength: u32,
        nPort: u16,
        lpszUserName: Ptr,
        dwUserNameLength: u32,
        lpszPassword: Ptr,
        dwPasswordLength: u32,
        lpszUrlPath: Ptr,
        dwUrlPathLength: u32,
        lpszExtraInfo: Ptr,
        dwExtraInfoLength: u32,
    }
}

/// Get the text that a header query gives for a response with a status line and header lines, or `None` when the
/// response does not have the header.
pub fn get_header_text(header_id: u64, lines: &[String]) -> Option<String> {
    if header_id == u64::from(WINHTTP_QUERY::WINHTTP_QUERY_RAW_HEADERS) {
        return Some(lines.iter().map(|line| format!("{line}\0")).collect::<String>() + "\0");
    }
    if header_id == u64::from(WINHTTP_QUERY::WINHTTP_QUERY_RAW_HEADERS_CRLF) {
        return Some(lines.iter().map(|line| format!("{line}\r\n")).collect::<String>() + "\r\n");
    }
    let name = u32::try_from(header_id).ok().and_then(|id| get_value(HEADER_NAMES, id))?.to_lowercase();
    lines.iter().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':').unwrap_or((line, ""));
        (key.to_lowercase() == name).then(|| value.trim_matches(is_space).to_string())
    })
}

/// Unicode white space, and the ASCII separators 0x1C to 0x1F.
pub fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}
