use crate::{bail, errors::Result};

pub const SEEK_SET: u32 = 0;
pub const SEEK_CUR: u32 = 1;
pub const SEEK_END: u32 = 2;

/// A byte buffer with a position: `io.BytesIO`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BytesIO {
    data: Vec<u8>,
    pos: u64,
}

impl BytesIO {
    pub fn new(data: Vec<u8>) -> Self {
        Self { data, pos: 0 }
    }

    /// Read up to `size` bytes, or all bytes to the end for a negative size.
    pub fn read(&mut self, size: i64) -> Vec<u8> {
        let start = usize::try_from(self.pos).unwrap_or(usize::MAX).min(self.data.len());
        let rest = &self.data[start..];
        let size = usize::try_from(size).unwrap_or(usize::MAX).min(rest.len());
        let data = rest[..size].to_vec();
        self.pos += size as u64;
        data
    }

    /// Write at the position. Zero bytes fill the space between the end of the data and a position after it.
    ///
    /// # Errors
    /// `EmuError::Value` if the host has no memory for the data.
    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let end = self.pos.checked_add(data.len() as u64).and_then(|end| usize::try_from(end).ok());
        let Some(end) = end.filter(|&end| end <= isize::MAX as usize) else {
            bail!(Value, "new buffer size too large");
        };
        if end > self.data.len() {
            if self.data.try_reserve(end - self.data.len()).is_err() {
                bail!(Value, "MemoryError");
            }
            self.data.resize(end, 0);
        }
        self.data[end - data.len()..end].copy_from_slice(data);
        self.pos = end as u64;
        Ok(())
    }

    /// Move the position and return it. A position before the start of the data becomes 0 for `SEEK_CUR` and
    /// `SEEK_END`.
    ///
    /// # Errors
    /// `EmuError::Value` if the position is negative for `SEEK_SET` or too large, or if `whence` is not known.
    pub fn seek(&mut self, offset: i64, whence: u32) -> Result<u64> {
        let base = match whence {
            SEEK_SET if offset < 0 => bail!(Value, "negative seek value {offset}"),
            SEEK_SET => 0,
            SEEK_CUR => self.pos,
            SEEK_END => self.data.len() as u64,
            _ => bail!(Value, "invalid whence ({whence}, should be 0, 1 or 2)"),
        };
        let pos = i128::from(base) + i128::from(offset);
        if pos > i128::from(i64::MAX) {
            bail!(Value, "new position too large");
        }
        self.pos = pos.max(0) as u64;
        Ok(self.pos)
    }

    pub fn tell(&self) -> u64 {
        self.pos
    }

    /// Get all the data. The position does not change.
    pub fn getvalue(&self) -> &[u8] {
        &self.data
    }

    /// Remove the data after the position.
    pub fn truncate(&mut self) {
        self.data.truncate(usize::try_from(self.pos).unwrap_or(usize::MAX));
    }
}
