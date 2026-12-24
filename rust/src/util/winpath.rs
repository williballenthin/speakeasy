//! Windows paths as text. Both `\` and `/` are separators.

const SEPARATORS: [char; 2] = ['\\', '/'];

/// Split a path into the drive or UNC share, the root separator and the rest.
fn split_root(path: &str) -> (&str, &str, &str) {
    let is_separator = |index: usize| matches!(path.as_bytes().get(index), Some(b'\\' | b'/'));
    let drive_end = if is_separator(0) && is_separator(1) {
        // \\server\share, \\?\UNC\server\share, \\.\device or \\?\device
        let is_long_unc =
            path.get(..8).is_some_and(|prefix| prefix.replace('/', "\\").eq_ignore_ascii_case(r"\\?\UNC\"));
        let start = if is_long_unc { 8 } else { 2 };
        path[start..].match_indices(SEPARATORS).nth(1).map_or(path.len(), |(index, _)| start + index)
    } else if path.as_bytes().get(1) == Some(&b':') {
        2
    } else {
        0
    };
    let root_end = drive_end + usize::from(is_separator(drive_end));
    (&path[..drive_end], &path[drive_end..root_end], &path[root_end..])
}

/// Get the drive or the UNC share of a path.
pub fn get_drive(path: &str) -> &str {
    split_root(path).0
}

/// Test if a path does not depend on the current directory: a UNC path, a device path or a drive with a root.
pub fn is_absolute(path: &str) -> bool {
    let (drive, root, _) = split_root(path);
    drive.starts_with(SEPARATORS) || !drive.is_empty() && !root.is_empty()
}

/// Join a path to a directory. A path with a root or with another drive replaces the directory.
pub fn join(directory: &str, path: &str) -> String {
    let directory_drive = get_drive(directory);
    let (drive, root, tail) = split_root(path);
    if !drive.is_empty() && (!root.is_empty() || !drive.eq_ignore_ascii_case(directory_drive)) {
        return path.to_owned();
    }
    if !root.is_empty() {
        return format!("{directory_drive}{path}");
    }
    let needs_separator = !directory.is_empty() && !directory.ends_with(['\\', '/', ':']);
    format!("{directory}{}{tail}", if needs_separator { "\\" } else { "" })
}

/// Get the full path of a path that can be relative to a current directory, without `.` and `..` components.
pub fn resolve(current_directory: &str, path: &str) -> String {
    normalize(&join(current_directory, path))
}

/// Split a path into the directory and the name after the last separator.
fn split(path: &str) -> (&str, &str) {
    let (_, _, tail) = split_root(path);
    let anchor = path.len() - tail.len();
    let name = anchor + tail.rfind(SEPARATORS).map_or(0, |index| index + 1);
    let directory = anchor + path[anchor..name].trim_end_matches(SEPARATORS).len();
    (&path[..directory], &path[name..])
}

pub fn basename(path: &str) -> &str {
    split(path).1
}

pub fn dirname(path: &str) -> &str {
    split(path).0
}

/// Split a path before the dot of its extension. The dots at the start of a name do not start an extension.
pub fn split_extension(path: &str) -> (&str, &str) {
    let name = path.rsplit(SEPARATORS).next().unwrap_or(path);
    let stem = name.trim_start_matches('.');
    match stem.rfind('.') {
        Some(dot) => path.split_at(path.len() - stem.len() + dot),
        None => (path, ""),
    }
}

/// Get the name after the last separator, without its extension.
pub fn file_stem(path: &str) -> &str {
    split_extension(basename(path)).0
}

/// Convert each `/` to `\`, and remove double separators and the `.` and `..` components.
pub fn normalize(path: &str) -> String {
    let path = path.replace('/', "\\");
    let (drive, root, tail) = split_root(&path);
    let mut components: Vec<&str> = Vec::new();
    for component in tail.split('\\') {
        match component {
            "" | "." => {}
            ".." if components.last().is_some_and(|&last| last != "..") => {
                components.pop();
            }
            ".." if !root.is_empty() => {}
            _ => components.push(component),
        }
    }
    if drive.is_empty() && root.is_empty() && components.is_empty() {
        return ".".to_owned();
    }
    format!("{drive}{root}{}", components.join("\\"))
}
