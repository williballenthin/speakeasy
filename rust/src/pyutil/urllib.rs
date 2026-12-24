//! `urllib.parse`: split and join URLs.
use std::net::{Ipv4Addr, Ipv6Addr};

use unicode_normalization::UnicodeNormalization;

use super::{partition, repr_str, rpartition};
use crate::{bail, errors::Result};

const USES_RELATIVE: &[&str] = &[
    "", "ftp", "http", "gopher", "nntp", "imap", "wais", "file", "https", "shttp", "mms", "prospero", "rtsp",
    "rtsps", "rtspu", "sftp", "svn", "svn+ssh", "ws", "wss",
];
const USES_NETLOC: &[&str] = &[
    "",
    "ftp",
    "http",
    "gopher",
    "nntp",
    "telnet",
    "imap",
    "wais",
    "file",
    "mms",
    "https",
    "shttp",
    "snews",
    "prospero",
    "rtsp",
    "rtsps",
    "rtspu",
    "rsync",
    "svn",
    "svn+ssh",
    "sftp",
    "nfs",
    "git",
    "git+ssh",
    "ws",
    "wss",
    "itms-services",
];
const USES_PARAMS: &[&str] = &[
    "", "ftp", "hdl", "prospero", "http", "imap", "https", "shttp", "rtsp", "rtsps", "rtspu", "sip", "sips",
    "mms", "sftp", "tel",
];

/// The parts of a URL. `urlsplit` leaves `params` empty and in `path`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParseResult {
    pub scheme: String,
    pub netloc: String,
    pub path: String,
    pub params: String,
    pub query: String,
    pub fragment: String,
}

impl ParseResult {
    fn get_user_info(&self) -> Option<&str> {
        let (user_info, at, _) = rpartition(&self.netloc, "@");
        (!at.is_empty()).then_some(user_info)
    }

    fn get_host_info(&self) -> (&str, &str) {
        let (_, _, host_info) = rpartition(&self.netloc, "@");
        let (_, bracket, bracketed) = partition(host_info, "[");
        if bracket.is_empty() {
            let (host, _, port) = partition(host_info, ":");
            return (host, port);
        }
        let (host, _, rest) = partition(bracketed, "]");
        (host, partition(rest, ":").2)
    }

    pub fn username(&self) -> Option<&str> {
        self.get_user_info().map(|info| partition(info, ":").0)
    }

    pub fn password(&self) -> Option<&str> {
        let (_, colon, password) = partition(self.get_user_info()?, ":");
        (!colon.is_empty()).then_some(password)
    }

    /// Get the host in lower case, without the brackets of an IPv6 address.
    pub fn hostname(&self) -> Option<String> {
        let (host, percent, zone) = partition(self.get_host_info().0, "%");
        (!host.is_empty() || !percent.is_empty()).then(|| host.to_lowercase() + percent + zone)
    }

    /// Get the port, or `None` if the URL has no port.
    ///
    /// # Errors
    /// `EmuError::Value` if the port is not a number from 0 to 65535.
    pub fn port(&self) -> Result<Option<u16>> {
        let port = self.get_host_info().1;
        if port.is_empty() {
            return Ok(None);
        }
        if !port.bytes().all(|c| c.is_ascii_digit()) {
            bail!(Value, "Port could not be cast to integer value as {}", repr_str(port));
        }
        match port.trim_start_matches('0') {
            "" => Ok(Some(0)),
            digits => match digits.parse() {
                Ok(port) => Ok(Some(port)),
                Err(_) => bail!(Value, "Port out of range 0-65535"),
            },
        }
    }

    pub fn geturl(&self) -> String {
        urlunparse(self)
    }
}

/// Parse a URL into its six parts. `scheme` is the scheme of a URL that has none.
///
/// # Errors
/// `EmuError::Value` if the host is not valid.
pub fn urlparse(url: &str, scheme: &str) -> Result<ParseResult> {
    let mut result = urlsplit(url, scheme)?;
    if USES_PARAMS.contains(&result.scheme.as_str()) {
        let name = result.path.rfind('/').unwrap_or(0);
        if let Some(at) = result.path[name..].find(';') {
            result.params = result.path.split_off(name + at)[1..].to_string();
            result.path.truncate(name + at);
        }
    }
    Ok(result)
}

/// Parse a URL into five parts, as [`urlparse`] does without `params`.
///
/// # Errors
/// `EmuError::Value` if the host is not valid.
pub fn urlsplit(url: &str, scheme: &str) -> Result<ParseResult> {
    let is_control_or_space = |c: char| c <= ' ';
    let is_unsafe = ['\t', '\r', '\n'];
    let url = url.trim_start_matches(is_control_or_space).replace(is_unsafe, "");
    let mut rest = url.as_str();
    let mut result = ParseResult {
        scheme: scheme.trim_matches(is_control_or_space).replace(is_unsafe, ""),
        ..ParseResult::default()
    };
    if let Some((scheme, after)) = rest.split_once(':')
        && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    {
        result.scheme = scheme.to_ascii_lowercase();
        rest = after;
    }
    if let Some(after) = rest.strip_prefix("//") {
        let (netloc, path) = after.split_at(after.find(['/', '?', '#']).unwrap_or(after.len()));
        rest = path;
        match (netloc.contains('['), netloc.contains(']')) {
            (true, true) => check_bracketed_netloc(netloc)?,
            (false, false) => {}
            _ => bail!(Value, "Invalid IPv6 URL"),
        }
        result.netloc = netloc.to_string();
    }
    if let Some((before, fragment)) = rest.split_once('#') {
        result.fragment = fragment.to_string();
        rest = before;
    }
    if let Some((before, query)) = rest.split_once('?') {
        result.query = query.to_string();
        rest = before;
    }
    check_netloc(&result.netloc)?;
    result.path = rest.to_string();
    Ok(result)
}

/// Check that the host has no character that becomes a URL delimiter in the NFKC form, such as U+2100 (`a/c`).
fn check_netloc(netloc: &str) -> Result<()> {
    if netloc.is_ascii() {
        return Ok(());
    }
    let text = netloc.replace(['@', ':', '#', '?'], "");
    let normal: String = text.nfkc().collect();
    if text != normal && normal.contains(['/', '?', '#', '@', ':']) {
        bail!(Value, "netloc '{netloc}' contains invalid characters under NFKC normalization");
    }
    Ok(())
}

fn check_bracketed_netloc(netloc: &str) -> Result<()> {
    let (_, _, host_and_port) = rpartition(netloc, "@");
    let (before, bracket, bracketed) = partition(host_and_port, "[");
    if bracket.is_empty() {
        return check_bracketed_host(partition(host_and_port, ":").0);
    }
    let (host, _, port) = partition(bracketed, "]");
    if !before.is_empty() || !(port.is_empty() || port.starts_with(':')) {
        bail!(Value, "Invalid IPv6 URL");
    }
    check_bracketed_host(host)
}

fn check_bracketed_host(host: &str) -> Result<()> {
    if let Some(version) = host.strip_prefix(['v', 'V']) {
        let is_valid = version.split_once('.').is_some_and(|(version, address)| {
            !version.is_empty()
                && version.bytes().all(|c| c.is_ascii_hexdigit())
                && !address.is_empty()
                && !address.contains('\n')
        });
        if !is_valid {
            bail!(Value, "IPvFuture address is invalid");
        }
        return Ok(());
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        bail!(Value, "An IPv4 address cannot be in brackets");
    }
    let (address, percent, zone) = partition(host, "%");
    let has_valid_zone = percent.is_empty() || !zone.is_empty() && !zone.contains('%');
    if host.contains('/') || !has_valid_zone || address.parse::<Ipv6Addr>().is_err() {
        bail!(Value, "{} does not appear to be an IPv4 or IPv6 address", repr_str(host));
    }
    Ok(())
}

pub fn urlunparse(parts: &ParseResult) -> String {
    let mut url = parts.path.clone();
    if !parts.params.is_empty() {
        url = format!("{url};{}", parts.params);
    }
    if !parts.netloc.is_empty() {
        let separator = if url.is_empty() || url.starts_with('/') { "" } else { "/" };
        url = format!("//{}{separator}{url}", parts.netloc);
    } else if url.starts_with("//")
        || (!parts.scheme.is_empty()
            && USES_NETLOC.contains(&parts.scheme.as_str())
            && (url.is_empty() || url.starts_with('/')))
    {
        url = format!("//{url}");
    }
    if !parts.scheme.is_empty() {
        url = format!("{}:{url}", parts.scheme);
    }
    if !parts.query.is_empty() {
        url = format!("{url}?{}", parts.query);
    }
    if !parts.fragment.is_empty() {
        url = format!("{url}#{}", parts.fragment);
    }
    url
}

/// Get the absolute URL of a URL that is relative to `base`.
///
/// # Errors
/// `EmuError::Value` if the host of a URL is not valid.
pub fn urljoin(base: &str, url: &str) -> Result<String> {
    if base.is_empty() {
        return Ok(url.to_string());
    }
    if url.is_empty() {
        return Ok(base.to_string());
    }
    let base = urlparse(base, "")?;
    let mut parts = urlparse(url, &base.scheme)?;
    if parts.scheme != base.scheme || !USES_RELATIVE.contains(&parts.scheme.as_str()) {
        return Ok(url.to_string());
    }
    if USES_NETLOC.contains(&parts.scheme.as_str()) {
        if !parts.netloc.is_empty() {
            return Ok(urlunparse(&parts));
        }
        parts.netloc = base.netloc;
    }
    if parts.path.is_empty() && parts.params.is_empty() {
        parts.path = base.path;
        parts.params = base.params;
        if parts.query.is_empty() {
            parts.query = base.query;
        }
        return Ok(urlunparse(&parts));
    }

    let mut segments: Vec<&str> = Vec::new();
    if !parts.path.starts_with('/') {
        segments = base.path.split('/').collect();
        // The last component is not a directory.
        if segments.last() != Some(&"") {
            segments.pop();
        }
    }
    let is_relative = !parts.path.starts_with('/');
    segments.extend(parts.path.split('/'));
    if is_relative {
        let last = segments.len() - 1;
        let mut index = 0;
        segments.retain(|segment| {
            index += 1;
            index == 1 || index - 1 == last || !segment.is_empty()
        });
    }
    let mut resolved: Vec<&str> = Vec::new();
    for &segment in &segments {
        match segment {
            ".." => {
                resolved.pop();
            }
            "." => {}
            _ => resolved.push(segment),
        }
    }
    if matches!(segments.last(), Some(&("." | ".."))) {
        resolved.push("");
    }
    let path = resolved.join("/");
    parts.path = if path.is_empty() { "/".to_string() } else { path };
    Ok(urlunparse(&parts))
}
