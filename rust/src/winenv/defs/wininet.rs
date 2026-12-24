use std::net::{Ipv4Addr, Ipv6Addr};

use indexmap::IndexMap;

use crate::{
    bail, emu_struct,
    emu_struct::Ptr,
    errors::Result,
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
    let name =
        u32::try_from(header_id).ok().and_then(|id| get_value(HEADER_NAMES, id)).unwrap_or("").to_lowercase();
    lines.iter().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':').unwrap_or((line, ""));
        (key.to_lowercase() == name).then(|| value.trim_matches(is_space).to_string())
    })
}

/// Unicode white space, and the ASCII separators 0x1C to 0x1F.
pub fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// The text of each URL component and its character offset in the URL.
pub type UrlParts = IndexMap<&'static str, (String, usize)>;

/// Split a URL into `URL_COMPONENTS` parts.
///
/// Get the port and a mapping of component name (`Scheme`, `HostName`, `UrlPath`, `ExtraInfo`) to the text and its
/// character offset in `url`.
pub fn crack_url(url: &str) -> Result<(u16, UrlParts)> {
    let crack = urlsplit(url)?;
    let characters: Vec<char> = url.chars().collect();
    let slice = |start: usize, end: usize| -> String {
        let end = end.min(characters.len());
        characters[start.min(end)..end].iter().collect()
    };
    let count = |text: &str| text.chars().count();

    let mut netloc_start = if crack.scheme.is_empty() { 0 } else { count(&crack.scheme) + 1 };
    if slice(netloc_start, netloc_start + 2) == "//" {
        netloc_start += 2;
    }
    let host_start = match crack.netloc.rsplit_once('@') {
        Some((userinfo, _)) => netloc_start + count(userinfo) + 1,
        None => netloc_start,
    };
    let path_start = netloc_start + count(&crack.netloc);
    let mut host = slice(host_start, path_start);
    let port = match crack.port().ok().flatten() {
        Some(port) => {
            if let Some((name, _)) = host.rsplit_once(':') {
                host = name.to_string();
            }
            port
        }
        None => match crack.scheme.as_str() {
            "http" => 80,
            "https" => 443,
            "ftp" => 21,
            _ => 0,
        },
    };
    let extra_start = path_start + count(&crack.path);
    let parts = IndexMap::from([
        ("Scheme", (slice(0, count(&crack.scheme)), 0)),
        ("HostName", (host, host_start)),
        ("UrlPath", (crack.path, path_start)),
        ("ExtraInfo", (slice(extra_start, characters.len()), extra_start)),
    ]);
    Ok((port, parts))
}

/// The parts of a URL: `<scheme>://<netloc>/<path>?<query>#<fragment>`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SplitUrl {
    /// The scheme in lower case.
    pub scheme: String,
    pub netloc: String,
    pub path: String,
    pub query: String,
    pub fragment: String,
}

impl SplitUrl {
    fn get_hostinfo(&self) -> (&str, &str) {
        let hostinfo = self.netloc.rsplit_once('@').map_or(&*self.netloc, |(_, hostinfo)| hostinfo);
        if let Some((_, bracketed)) = hostinfo.split_once('[') {
            let (hostname, rest) = bracketed.split_once(']').unwrap_or((bracketed, ""));
            (hostname, rest.split_once(':').map_or("", |(_, port)| port))
        } else {
            hostinfo.split_once(':').unwrap_or((hostinfo, ""))
        }
    }

    /// Get the host name in lower case, with the zone of an IPv6 address as it is.
    pub fn hostname(&self) -> Option<String> {
        let (hostname, _) = self.get_hostinfo();
        match hostname.split_once('%') {
            _ if hostname.is_empty() => None,
            Some((address, zone)) => Some(format!("{}%{zone}", address.to_lowercase())),
            None => Some(hostname.to_lowercase()),
        }
    }

    pub fn port(&self) -> Result<Option<u16>> {
        let (_, port) = self.get_hostinfo();
        if port.is_empty() {
            return Ok(None);
        }
        if !port.bytes().all(|b| b.is_ascii_digit()) {
            bail!(Value, "Port could not be cast to integer value as '{port}'");
        }
        match port.trim_start_matches('0') {
            "" => Ok(Some(0)),
            digits => match digits.parse() {
                Ok(number) => Ok(Some(number)),
                Err(_) => bail!(Value, "Port out of range 0-65535"),
            },
        }
    }
}

/// Characters whose NFKC normalization contains one of `/?#@:`.
const URL_DELIMITER_LOOKALIKES: &[char] = &[
    '\u{2047}', '\u{2048}', '\u{2049}', '\u{2100}', '\u{2101}', '\u{2105}', '\u{2106}', '\u{2a74}',
    '\u{fe13}', '\u{fe16}', '\u{fe55}', '\u{fe56}', '\u{fe5f}', '\u{fe6b}', '\u{ff03}', '\u{ff0f}',
    '\u{ff1a}', '\u{ff1f}', '\u{ff20}',
];

/// Split a URL. The percent escapes stay as they are.
///
/// Leading control characters and spaces, and each tab, CR and LF are not part of the URL.
pub fn urlsplit(url: &str) -> Result<SplitUrl> {
    let url = url.trim_start_matches(|c| c <= ' ').replace(['\t', '\r', '\n'], "");
    let mut parts = SplitUrl::default();
    let mut rest = url.as_str();
    if let Some((scheme, after)) = rest.split_once(':')
        && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    {
        parts.scheme = scheme.to_ascii_lowercase();
        rest = after;
    }
    if let Some(after) = rest.strip_prefix("//") {
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        let netloc = &after[..end];
        rest = &after[end..];
        if netloc.contains('[') != netloc.contains(']') {
            bail!(Value, "Invalid IPv6 URL");
        }
        if netloc.contains('[') {
            check_bracketed_netloc(netloc)?;
        }
        parts.netloc = netloc.to_string();
    }
    if let Some((before, fragment)) = rest.split_once('#') {
        parts.fragment = fragment.to_string();
        rest = before;
    }
    if let Some((before, query)) = rest.split_once('?') {
        parts.query = query.to_string();
        rest = before;
    }
    if parts.netloc.contains(URL_DELIMITER_LOOKALIKES) {
        bail!(Value, "netloc '{}' contains invalid characters under NFKC normalization", parts.netloc);
    }
    parts.path = rest.to_string();
    Ok(parts)
}

fn check_bracketed_netloc(netloc: &str) -> Result<()> {
    let hostname_and_port = netloc.rsplit_once('@').map_or(netloc, |(_, host)| host);
    let hostname = if let Some((before_bracket, bracketed)) = hostname_and_port.split_once('[') {
        let (hostname, port) = bracketed.split_once(']').unwrap_or((bracketed, ""));
        if !before_bracket.is_empty() || !(port.is_empty() || port.starts_with(':')) {
            bail!(Value, "Invalid IPv6 URL");
        }
        hostname
    } else {
        hostname_and_port.split_once(':').map_or(hostname_and_port, |(hostname, _)| hostname)
    };
    check_bracketed_host(hostname)
}

fn check_bracketed_host(hostname: &str) -> Result<()> {
    if let Some(future) = hostname.strip_prefix(['v', 'V']) {
        let is_valid = future.split_once('.').is_some_and(|(version, address)| {
            !version.is_empty() && version.bytes().all(|b| b.is_ascii_hexdigit()) && !address.is_empty()
        });
        if !is_valid {
            bail!(Value, "IPvFuture address is invalid");
        }
        return Ok(());
    }
    if hostname.parse::<Ipv4Addr>().is_ok() {
        bail!(Value, "An IPv4 address cannot be in brackets");
    }
    let (address, scope) = hostname.split_once('%').unwrap_or((hostname, "0"));
    if address.parse::<Ipv6Addr>().is_err() || scope.is_empty() || scope.contains('%') {
        bail!(Value, "'{hostname}' does not appear to be an IPv4 or IPv6 address");
    }
    Ok(())
}
