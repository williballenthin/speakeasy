//! Zip archives for the files that a sample drops.
use std::io::Write;

use chrono::{DateTime, Datelike, Local, Timelike};
use flate2::{Compression, Crc, write::DeflateEncoder};

use crate::{bail, errors::Result};

const DEFLATED: u16 = 8;
const EXTRACT_VERSION: u16 = 20;
/// A Unix system made the file, so the attributes have a Unix file mode.
const CREATE_VERSION: u16 = 3 << 8 | EXTRACT_VERSION;
const UTF8_NAME: u16 = 0x800;
const FILE_MODE: u32 = 0o600;
/// The largest size, offset and count that an archive without the ZIP64 extension can have.
const MAX_SIZE: usize = i32::MAX as usize;
const MAX_FILES: usize = u16::MAX as usize;

/// A zip archive in memory. Each file is compressed with deflate, and more than one file can have the same name.
#[derive(Default)]
pub struct ZipWriter {
    data: Vec<u8>,
    directory: Vec<u8>,
    names: Vec<String>,
}

impl ZipWriter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a file with the current local time.
    ///
    /// # Errors
    /// `EmuError::Value` if the file or the archive is too large for a zip archive without ZIP64.
    pub fn write_file(&mut self, name: &str, contents: &[u8]) -> Result<()> {
        let name = name.split('\0').next().unwrap_or_default();
        if self.names.iter().any(|other| other == name) {
            log::warn!("Duplicate name: {}", crate::pyutil::repr_str(name));
        }
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        let compressed = encoder.write_all(contents).and_then(|()| encoder.finish());
        let compressed = compressed.map_err(|error| crate::errors::EmuError::Value(error.to_string()))?;
        let is_too_large =
            [contents.len(), compressed.len(), self.data.len()].iter().any(|size| *size > MAX_SIZE);
        if is_too_large || self.names.len() >= MAX_FILES || name.len() > u16::MAX as usize {
            bail!(Value, "the file {name} makes the archive too large");
        }
        let mut crc = Crc::new();
        crc.update(contents);

        let mut fields = Vec::new();
        let flags = if name.is_ascii() { 0 } else { UTF8_NAME };
        let (time, date) = get_dos_time(&Local::now());
        for value in [EXTRACT_VERSION, flags, DEFLATED, time, date] {
            fields.extend(value.to_le_bytes());
        }
        for value in [crc.sum(), compressed.len() as u32, contents.len() as u32] {
            fields.extend(value.to_le_bytes());
        }
        fields.extend((name.len() as u16).to_le_bytes());
        fields.extend(0u16.to_le_bytes());

        let offset = self.data.len() as u32;
        self.data.extend(b"PK\x03\x04");
        self.data.extend(&fields);
        self.data.extend(name.as_bytes());
        self.data.extend(compressed);

        self.directory.extend(b"PK\x01\x02");
        self.directory.extend(CREATE_VERSION.to_le_bytes());
        self.directory.extend(&fields);
        self.directory.extend([0; 6]);
        self.directory.extend((FILE_MODE << 16).to_le_bytes());
        self.directory.extend(offset.to_le_bytes());
        self.directory.extend(name.as_bytes());
        self.names.push(name.to_owned());
        Ok(())
    }

    /// Get the bytes of the archive.
    ///
    /// # Errors
    /// `EmuError::Value` if the archive is too large for a zip archive without ZIP64.
    pub fn finish(mut self) -> Result<Vec<u8>> {
        if self.data.len().max(self.directory.len()) > MAX_SIZE {
            bail!(Value, "the archive is too large");
        }
        let count = (self.names.len() as u16).to_le_bytes();
        let offset = self.data.len() as u32;
        let size = self.directory.len() as u32;
        self.data.append(&mut self.directory);
        self.data.extend(b"PK\x05\x06\0\0\0\0");
        self.data.extend(count);
        self.data.extend(count);
        self.data.extend(size.to_le_bytes());
        self.data.extend(offset.to_le_bytes());
        self.data.extend([0; 2]);
        Ok(self.data)
    }
}

fn get_dos_time(time: &DateTime<Local>) -> (u16, u16) {
    let date = (time.year() - 1980).clamp(0, 127) as u32;
    (
        (time.hour() << 11 | time.minute() << 5 | (time.second() / 2)) as u16,
        (date << 9 | time.month() << 5 | time.day()) as u16,
    )
}
