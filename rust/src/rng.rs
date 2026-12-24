//! The random number generator that gives random bytes and GUIDs to the guest.
use rand_mt::Mt;

use crate::errors::{EmuError, Result};

/// The Mersenne Twister MT19937, with the seeding and the byte order of `random.Random` of CPython.
#[derive(Clone, Debug)]
pub struct Random(Mt);

impl Random {
    pub fn new(seed: i128) -> Self {
        let seed = seed.unsigned_abs();
        let count = (128 - seed.leading_zeros()).div_ceil(32).max(1);
        Self(Mt::new_with_key((0..count).map(|index| (seed >> (32 * index)) as u32)))
    }

    /// Get `n` random bytes.
    pub fn randbytes(&mut self, n: u64) -> Result<Vec<u8>> {
        let out_of_memory = || EmuError::Value("MemoryError".to_string());
        let n = usize::try_from(n).map_err(|_| out_of_memory())?;
        let mut data = Vec::new();
        data.try_reserve_exact(n).map_err(|_| out_of_memory())?;
        while data.len() < n {
            let word = self.0.next_u32().to_le_bytes();
            // A part of a word takes the high bits.
            let count = (n - data.len()).min(4);
            data.extend_from_slice(&word[4 - count..]);
        }
        Ok(data)
    }

    /// Get a random version 4 UUID, in big-endian byte order.
    pub fn uuid4(&mut self) -> Result<[u8; 16]> {
        let bytes = self.randbytes(16)?;
        Ok(set_uuid4_version(bytes.try_into().expect("randbytes gives 16 bytes")))
    }
}

/// Set the version 4 and the variant of RFC 4122 in a UUID in big-endian byte order.
pub fn set_uuid4_version(mut uuid: [u8; 16]) -> [u8; 16] {
    uuid[6] = (uuid[6] & 0x0F) | 0x40;
    uuid[8] = (uuid[8] & 0x3F) | 0x80;
    uuid
}

/// Change a UUID between big-endian byte order and the byte order of a `GUID` structure in memory.
pub fn swap_uuid_byte_order(mut uuid: [u8; 16]) -> [u8; 16] {
    uuid[..4].reverse();
    uuid[4..6].reverse();
    uuid[6..8].reverse();
    uuid
}
