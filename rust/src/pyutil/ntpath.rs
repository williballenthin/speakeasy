//! `ntpath`: the `os.path` functions for Windows paths.
use super::posixpath::split_extension;

const SEPARATORS: [char; 2] = ['\\', '/'];
const UNC_PREFIX: &str = "\\\\?\\UNC\\";

fn ends_with_separator(path: &str) -> bool {
    path.ends_with(SEPARATORS)
}

/// Get the byte offset of the character `index`, or the length of the text.
fn get_char_offset(text: &str, index: usize) -> usize {
    text.char_indices().nth(index).map_or(text.len(), |(offset, _)| offset)
}

/// Test if a path is a UNC path, a device path or a path with a drive and a root.
pub fn isabs(path: &str) -> bool {
    let head = path[..get_char_offset(path, 3)].replace('/', "\\");
    head.starts_with("\\\\") || head[get_char_offset(&head, 1)..].starts_with(":\\")
}

/// Join a path to a directory. A path with a root or with another drive replaces the directory.
pub fn join(directory: &str, path: &str) -> String {
    let (mut drive, mut root, mut tail) = splitroot(directory);
    let (path_drive, path_root, path_tail) = splitroot(path);
    let joined;
    if !path_root.is_empty() {
        if !path_drive.is_empty() || drive.is_empty() {
            drive = path_drive;
        }
        (root, tail) = (path_root, path_tail);
    } else if !path_drive.is_empty()
        && path_drive != drive
        && path_drive.to_lowercase() != drive.to_lowercase()
    {
        (drive, root, tail) = (path_drive, path_root, path_tail);
    } else {
        if !path_drive.is_empty() {
            drive = path_drive;
        }
        let separator = if tail.is_empty() || ends_with_separator(tail) { "" } else { "\\" };
        joined = format!("{tail}{separator}{path_tail}");
        tail = &joined;
    }
    let needs_root = !tail.is_empty() && root.is_empty() && !drive.is_empty();
    if needs_root && !drive.ends_with([':', '\\', '/']) {
        return format!("{drive}\\{tail}");
    }
    format!("{drive}{root}{tail}")
}

/// Split a path into the drive or UNC share and the rest.
pub fn splitdrive(path: &str) -> (&str, &str) {
    let (drive, _, _) = splitroot(path);
    path.split_at(drive.len())
}

/// Split a path into the drive or UNC share, the root separator and the rest.
pub fn splitroot(path: &str) -> (&str, &str, &str) {
    let normal = path.replace('/', "\\");
    if normal.starts_with("\\\\") {
        // \\server\share, \\?\UNC\server\share, \\.\device or \\?\device
        let head = &normal[..get_char_offset(&normal, 8)];
        let start = if head.to_uppercase() == UNC_PREFIX { head.len() } else { 2 };
        let Some(index) = normal[start..].find('\\').map(|at| at + start) else {
            return (path, "", "");
        };
        let Some(end) = normal[index + 1..].find('\\').map(|at| at + index + 1) else {
            return (path, "", "");
        };
        return (&path[..end], &path[end..end + 1], &path[end + 1..]);
    }
    if normal.starts_with('\\') {
        return ("", &path[..1], &path[1..]);
    }
    let letter = get_char_offset(&normal, 1);
    if normal[letter..].starts_with(':') {
        let root = usize::from(normal[letter + 1..].starts_with('\\'));
        let end = letter + 1;
        return (&path[..end], &path[end..end + root], &path[end + root..]);
    }
    ("", "", path)
}

/// Split a path into the directory and the name after the last separator.
pub fn split(path: &str) -> (&str, &str) {
    let (drive, root, tail) = splitroot(path);
    let start = path.len() - tail.len();
    let name = start + tail.rfind(SEPARATORS).map_or(0, |at| at + 1);
    let head = path[start..name].trim_end_matches(SEPARATORS);
    (&path[..drive.len() + root.len() + head.len()], &path[name..])
}

pub fn splitext(path: &str) -> (&str, &str) {
    split_extension(path, &SEPARATORS)
}

pub fn basename(path: &str) -> &str {
    split(path).1
}

pub fn dirname(path: &str) -> &str {
    split(path).0
}

/// Convert each `/` to `\`, and remove double separators and the `.` and `..` components.
pub fn normpath(path: &str) -> String {
    let path = path.replace('/', "\\");
    let (drive, root, tail) = splitroot(&path);
    let mut components: Vec<&str> = Vec::new();
    for component in tail.split('\\') {
        match component {
            "" | "." => {}
            ".." if components.last().is_some_and(|&last| last != "..") => {
                components.pop();
            }
            ".." if components.is_empty() && !root.is_empty() => {}
            _ => components.push(component),
        }
    }
    if drive.is_empty() && root.is_empty() && components.is_empty() {
        return ".".to_string();
    }
    format!("{drive}{root}{}", components.join("\\"))
}
