//! The `--volume` option: add host files to the emulated file system, as container volumes do.
use std::path::{Path, PathBuf};

use crate::errors::Result;
use crate::pyutil::pathlib::PureWindowsPath;
use crate::pyutil::{Value, repr_str};

/// Parse a `host_path:guest_path` volume specification.
///
/// Each path can start with a Windows drive letter, for example `C:\samples:C:\guest`. The separator is the first
/// `:` after the drive letter of the host path.
pub fn parse_volume_spec(spec: &str) -> Result<(PathBuf, PureWindowsPath)> {
    if spec.is_empty() {
        crate::bail!(Value, "Empty volume specification");
    }
    let mut chars = spec.char_indices().skip(1);
    let start = match (chars.next(), chars.next()) {
        (Some((_, ':')), Some((end, _))) => end,
        (Some((_, ':')), None) => spec.len(),
        _ => 0,
    };
    let Some(index) = spec[start..].find(':').map(|index| start + index) else {
        crate::bail!(Value, "Invalid volume spec (missing ':' separator): {}", repr_str(spec));
    };
    let (host, guest) = (&spec[..index], &spec[index + 1..]);
    if host.is_empty() {
        crate::bail!(Value, "Empty host path in volume spec: {}", repr_str(spec));
    }
    if guest.is_empty() {
        crate::bail!(Value, "Empty guest path in volume spec: {}", repr_str(spec));
    }
    Ok((PathBuf::from(host), PureWindowsPath::new(guest)))
}

/// Convert a volume to file entries with the mode `full_path`.
///
/// If `host_path` is a file, this gives one entry. If it is a directory, each file below it gives an entry with the
/// relative path below `guest_path`.
pub fn expand_volume_to_entries(host_path: &Path, guest_path: &PureWindowsPath) -> Result<Vec<Value>> {
    let Ok(resolved) = host_path.canonicalize() else {
        let missing = resolve_missing_path(host_path);
        crate::bail!(Value, "Volume host path does not exist: {}", missing.display());
    };
    let make_entry = |guest_path: &PureWindowsPath, host_path: &Path| {
        Value::from([
            ("mode", "full_path".into()),
            ("emu_path", guest_path.to_string().into()),
            ("path", host_path.to_string_lossy().into_owned().into()),
        ])
    };
    if resolved.is_file() {
        return Ok(vec![make_entry(guest_path, &resolved)]);
    }
    let mut files = Vec::new();
    collect_files(&resolved, &mut files);
    // Path compares the path components one by one.
    files.sort();
    let mut entries = Vec::new();
    for file in files {
        let mut emu_path = guest_path.clone();
        for part in file.strip_prefix(&resolved).unwrap_or(&file) {
            emu_path = emu_path.join(&part.to_string_lossy());
        }
        entries.push(make_entry(&emu_path, &file));
    }
    Ok(entries)
}

/// Make a path absolute and resolve the links of the parent directories that exist.
fn resolve_missing_path(path: &Path) -> PathBuf {
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut resolved = PathBuf::new();
    for part in path.components() {
        match part {
            std::path::Component::ParentDir => {
                resolved.pop();
            }
            _ => resolved.push(part),
        }
        if let Ok(real) = resolved.canonicalize() {
            resolved = real;
        }
    }
    resolved
}

/// Add the files below a directory. Links to files count, but links to directories are not followed.
fn collect_files(directory: &Path, files: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            collect_files(&path, files);
        } else if path.is_file() {
            files.push(path);
        }
    }
}

/// Parse `volume_specs` and put the file entries before the file entries of `config`.
///
/// `FileManager::get_emu_file` uses the first `full_path` entry that matches, so the volume entries come first.
pub fn apply_volumes(config: &mut Value, volume_specs: &[String]) -> Result<()> {
    if volume_specs.is_empty() {
        return Ok(());
    }
    let mut entries = Vec::new();
    for spec in volume_specs {
        let (host_path, guest_path) = parse_volume_spec(spec)?;
        entries.extend(expand_volume_to_entries(&host_path, &guest_path)?);
    }
    let Some(items) = config.as_dict_mut() else { return Ok(()) };
    let filesystem = items.entry("filesystem".to_string()).or_insert_with(|| Value::Dict(Default::default()));
    let Some(filesystem) = filesystem.as_dict_mut() else { return Ok(()) };
    let files = filesystem.entry("files".to_string()).or_insert_with(|| Value::List(Vec::new()));
    if let Some(files) = files.as_list_mut() {
        entries.append(files);
        *files = entries;
    }
    Ok(())
}
