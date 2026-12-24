//! The random number generator that gives random bytes and GUIDs to the guest.
use std::{
    collections::hash_map::RandomState,
    hash::{BuildHasher, Hasher},
};

use crate::errors::{EmuError, Result};

const N: usize = 624;
const M: usize = 397;

/// The Mersenne Twister MT19937, with the seeding and the byte order of `random.Random` of CPython.
#[derive(Clone, Debug)]
pub struct Random {
    state: [u32; N],
    index: usize,
}

impl Random {
    /// Create a generator. Without a seed, each generator gives different numbers.
    pub fn new(seed: Option<i128>) -> Self {
        let key: Vec<u32> = match seed {
            Some(seed) => {
                let mut rest = seed.unsigned_abs();
                let mut key = vec![rest as u32];
                while rest >> 32 != 0 {
                    rest >>= 32;
                    key.push(rest as u32);
                }
                key
            }
            None => (0..N).map(|_| RandomState::new().build_hasher().finish() as u32).collect(),
        };
        Self::from_key(&key)
    }

    fn from_key(key: &[u32]) -> Self {
        let mut state = [0u32; N];
        state[0] = 19650218;
        for i in 1..N {
            state[i] = mix_previous(&state, i, 1812433253).wrapping_add(i as u32);
        }
        let mut i = 1;
        for k in 0..N.max(key.len()) {
            let j = k % key.len();
            state[i] =
                (state[i] ^ mix_previous(&state, i, 1664525)).wrapping_add(key[j]).wrapping_add(j as u32);
            i = advance(&mut state, i);
        }
        for _ in 1..N {
            state[i] = (state[i] ^ mix_previous(&state, i, 1566083941)).wrapping_sub(i as u32);
            i = advance(&mut state, i);
        }
        state[0] = 0x8000_0000;
        Self { state, index: N }
    }

    fn next_u32(&mut self) -> u32 {
        if self.index >= N {
            for i in 0..N {
                let y = (self.state[i] & 0x8000_0000) | (self.state[(i + 1) % N] & 0x7FFF_FFFF);
                let odd = if y & 1 == 1 { 0x9908_B0DF } else { 0 };
                self.state[i] = self.state[(i + M) % N] ^ (y >> 1) ^ odd;
            }
            self.index = 0;
        }
        let mut y = self.state[self.index];
        self.index += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9D2C_5680;
        y ^= (y << 15) & 0xEFC6_0000;
        y ^ (y >> 18)
    }

    /// Get `n` random bytes.
    pub fn randbytes(&mut self, n: u64) -> Result<Vec<u8>> {
        let out_of_memory = || EmuError::Value("MemoryError".to_string());
        let n = usize::try_from(n).map_err(|_| out_of_memory())?;
        let mut data = Vec::new();
        data.try_reserve_exact(n).map_err(|_| out_of_memory())?;
        while data.len() < n {
            let word = self.next_u32().to_le_bytes();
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

fn mix_previous(state: &[u32; N], i: usize, factor: u32) -> u32 {
    (state[i - 1] ^ (state[i - 1] >> 30)).wrapping_mul(factor)
}

fn advance(state: &mut [u32; N], i: usize) -> usize {
    if i + 1 < N {
        return i + 1;
    }
    state[0] = state[N - 1];
    1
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
