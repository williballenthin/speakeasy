//! The files that the emulator contains: the content of emulated files and network responses.
use std::borrow::Cow;

use crate::bail;
use crate::errors::Result;
use crate::pyutil::repr_str;

/// The prefix of a config path that is relative to the embedded files.
pub const ROOT: &str = "$ROOT$";

macro_rules! embed {
    ($($path:literal),+ $(,)?) => {
        &[$(($path, include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../speakeasy/", $path)))),+]
    };
}

const RESOURCES: &[(&str, &[u8])] = embed![
    "resources/files/default.bin",
    "resources/web/decoy.gif",
    "resources/web/decoy.jpg",
    "resources/web/default.bin",
    "resources/web/stager.bin",
];

/// Get an embedded file by its path, such as `resources/web/default.bin`, with or without the prefix `$ROOT$/`.
pub fn read_resource(path: &str) -> Option<Cow<'static, [u8]>> {
    let path = path.strip_prefix(ROOT).unwrap_or(path).trim_start_matches('/');
    RESOURCES.iter().find(|(name, _)| *name == path).map(|(_, data)| Cow::Borrowed(*data))
}

/// Read a file that the config gives: an embedded file below `$ROOT$`, or a file of the host.
///
/// # Errors
/// `EmuError::Value` if the file does not exist or is not readable.
pub fn read_config_file(path: &str) -> Result<Vec<u8>> {
    if path.starts_with(ROOT) {
        return match read_resource(path) {
            Some(data) => Ok(data.into_owned()),
            None => bail!(Value, "[Errno 2] No such file or directory: {}", repr_str(path)),
        };
    }
    std::fs::read(path).or_else(|error| {
        let text = error.to_string();
        let (message, _) = text.split_once(" (os error").unwrap_or((&text, ""));
        bail!(Value, "[Errno {}] {message}: {}", error.raw_os_error().unwrap_or_default(), repr_str(path))
    })
}

pub fn does_config_file_exist(path: &str) -> bool {
    if path.starts_with(ROOT) { read_resource(path).is_some() } else { std::path::Path::new(path).exists() }
}
