//! Split and combine URLs without a change of their text.
//!
//! A program can give a URL with spaces, uppercase letters or an unusual host, and the report shows the text as it is.

/// The parts of a URL. Each part is a slice of the URL, also when it is empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Url<'a> {
    pub scheme: &'a str,
    /// The host, with the brackets of an IPv6 address.
    pub host: &'a str,
    /// The text of the port. It can be empty or invalid.
    pub port: &'a str,
    pub user: Option<&'a str>,
    pub password: Option<&'a str>,
    pub path: &'a str,
    /// The query and the fragment, with the `?` or `#` at the start.
    pub extra_info: &'a str,
}

/// Split a URL into the scheme, the authority, the path, and the query with the fragment.
fn split(url: &str) -> [&str; 4] {
    let url = url.trim();
    let is_scheme = |text: &str| {
        // A single letter is the drive of a path.
        text.len() > 1
            && text.starts_with(|c: char| c.is_ascii_alphabetic())
            && text.bytes().all(|c| c.is_ascii_alphanumeric() || b"+-.".contains(&c))
    };
    let (scheme, rest) =
        url.split_once(':').filter(|(scheme, _)| is_scheme(scheme)).unwrap_or(url.split_at(0));
    let (authority, rest) = match rest.strip_prefix("//") {
        Some(rest) => rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len())),
        None => rest.split_at(0),
    };
    let (path, extra_info) = rest.split_at(rest.find(['?', '#']).unwrap_or(rest.len()));
    [scheme, authority, path, extra_info]
}

impl<'a> Url<'a> {
    pub fn parse(url: &'a str) -> Self {
        let [scheme, authority, path, extra_info] = split(url);
        let (credentials, address) =
            authority.rsplit_once('@').map_or((None, authority), |(user, address)| (Some(user), address));
        let user = credentials.map(|text| text.split_once(':').map_or(text, |(user, _)| user));
        let password = credentials.and_then(|text| text.split_once(':')).map(|(_, password)| password);
        let (host, port) = match address.rsplit_once(':') {
            // A colon in brackets is a part of an IPv6 address.
            Some((host, port)) if host.starts_with('[') == host.ends_with(']') => (host, port),
            _ => address.split_at(address.len()),
        };
        Self { scheme, host, port, user, password, path, extra_info }
    }

    /// Get the port, if the URL has a valid one.
    pub fn get_port(&self) -> Option<u16> {
        self.port.parse().ok()
    }

    pub fn get_default_port(&self) -> Option<u16> {
        match self.scheme.to_ascii_lowercase().as_str() {
            "http" => Some(80),
            "https" => Some(443),
            "ftp" => Some(21),
            _ => None,
        }
    }
}

/// Resolve a URL against a base URL. A base without a host and a root, such as a `mailto:` URL or a path, has no effect.
pub fn combine(base: &str, relative: &str) -> String {
    let (base, relative) = (base.trim(), relative.trim());
    let [scheme, _, path, extra_info] = split(relative);
    if relative.is_empty() {
        return base.to_owned();
    }
    let [base_scheme, base_authority, base_path, base_extra_info] = split(base);
    if !scheme.is_empty() || base_authority.is_empty() && !base_path.starts_with('/') {
        return relative.to_owned();
    }
    if relative.starts_with("//") {
        return format!("{base_scheme}:{relative}");
    }
    let origin = &base[..base.len() - base_path.len() - base_extra_info.len()];
    if path.is_empty() {
        let query = if extra_info.starts_with('#') { base_extra_info.split('#').next() } else { None };
        return format!("{origin}{base_path}{}{extra_info}", query.unwrap_or_default());
    }
    let directory = match base_path.rfind('/') {
        _ if path.starts_with('/') => "",
        Some(slash) => &base_path[..=slash],
        None => "/",
    };
    format!("{origin}{}{extra_info}", resolve_dot_segments(&format!("{directory}{path}")))
}

fn resolve_dot_segments(path: &str) -> String {
    let (root, path) = path.split_at(usize::from(path.starts_with('/')));
    let mut segments = Vec::new();
    for segment in path.split('/') {
        match segment {
            "." => {}
            ".." => {
                segments.pop();
            }
            _ => segments.push(segment),
        }
    }
    if matches!(path.rsplit('/').next(), Some("." | "..")) {
        segments.push("");
    }
    format!("{root}{}", segments.join("/"))
}
