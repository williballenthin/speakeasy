//! `posixpath`: the `os.path` functions for host paths and URL paths.

/// Split a path into the root and the extension. `separators` are the characters that end a directory name.
pub(super) fn split_extension<'a>(path: &'a str, separators: &[char]) -> (&'a str, &'a str) {
    let start = path.rfind(separators).map_or(0, |at| at + 1);
    match path.rfind('.') {
        Some(dot) if dot > start && path[start..dot].contains(|c| c != '.') => path.split_at(dot),
        _ => (path, ""),
    }
}

pub fn splitext(path: &str) -> (&str, &str) {
    split_extension(path, &['/'])
}

/// Get the part of a path after the last slash: `posixpath.basename`.
pub fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}
