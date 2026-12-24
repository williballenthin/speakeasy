//! `pathlib.PureWindowsPath`.
use std::fmt;

use super::ntpath;

/// A Windows path in the form that `pathlib` shows: with `\` separators and without empty and `.` components.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PureWindowsPath {
    raw: String,
}

impl PureWindowsPath {
    pub fn new(path: &str) -> Self {
        Self { raw: path.to_string() }
    }

    /// Add a relative path. A path with a root or with another drive replaces this path.
    pub fn join(&self, path: &str) -> Self {
        Self { raw: ntpath::join(&self.raw, path) }
    }
}

impl fmt::Display for PureWindowsPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = self.raw.replace('/', "\\");
        let (drive, mut root, tail) = ntpath::splitroot(&path);
        if root.is_empty() && drive.starts_with('\\') && !drive.ends_with('\\') {
            let parts: Vec<&str> = drive.split('\\').collect();
            // \\server\share or \\?\UNC\server\share. The test of the server name accepts no name, as pathlib does.
            if (parts.len() == 4 && !["", "?", ".", "?."].contains(&parts[2])) || parts.len() == 6 {
                root = "\\";
            }
        }
        let mut components: Vec<&str> =
            tail.split('\\').filter(|part| !part.is_empty() && *part != ".").collect();
        let no_anchor = drive.is_empty() && root.is_empty();
        if no_anchor && components.first().is_some_and(|first| !ntpath::splitdrive(first).0.is_empty()) {
            components.insert(0, ".");
        }
        let text = format!("{drive}{root}{}", components.join("\\"));
        f.write_str(if text.is_empty() { "." } else { &text })
    }
}
