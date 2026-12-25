//! The payloads of the report, keyed by the SHA-256 of their data.
use std::{
    collections::{HashMap, HashSet},
    hash::{BuildHasher, Hasher, RandomState},
    io::{Read, Write},
    sync::{Arc, LazyLock},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::{Compression, read::ZlibDecoder, write::DeflateEncoder};
use indexmap::IndexMap;
use sha2::{Digest, Sha256};
use simd_adler32::Adler32;
use twox_hash::xxhash3_128;

use crate::{
    bail,
    errors::{EmuError, Result},
    report::{ArtifactCompression, ArtifactEncoding, DataArtifact},
};

pub const MAX_EMBEDDED_FILE_SIZE: usize = 10 * 1024 * 1024;

/// The size of the largest distance in a deflate stream.
const WINDOW_SIZE: usize = 0x8000;
const ACCEPTS: &str = "a vector accepts all data";
/// The header of a zlib stream with the default compression.
const ZLIB_HEADER: [u8; 2] = [0x78, 0x9C];
/// The number of zeros that one copy of compressed blocks stands for, see `compress`.
const ZERO_RUN_SIZE: usize = 0x10_0000;
static ZEROS: [u8; WINDOW_SIZE + ZERO_RUN_SIZE] = [0; WINDOW_SIZE + ZERO_RUN_SIZE];

#[derive(Debug)]
pub struct ArtifactStore {
    /// A report shares them with the store.
    artifacts: IndexMap<String, Arc<DataArtifact>>,
    /// The keys of `artifacts` by a hash that is much faster than SHA-256, so that the same data costs one SHA-256.
    ///
    /// 128 bits do not collide by chance. A guest does not know the random seed, so it cannot search for a collision.
    keys: HashMap<u128, String>,
    seed: u64,
    /// The payloads share one encoder, because a new encoder allocates and clears its tables.
    encoder: DeflateEncoder<Vec<u8>>,
}

impl Default for ArtifactStore {
    fn default() -> Self {
        let seed = RandomState::new().build_hasher().finish();
        let encoder = DeflateEncoder::new(ZLIB_HEADER.to_vec(), Compression::default());
        Self { artifacts: IndexMap::new(), keys: HashMap::new(), seed, encoder }
    }
}

impl ArtifactStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Store `data` and return its key.
    pub fn put_bytes(&mut self, data: &[u8]) -> String {
        self.put_sparse(data.len() as u64, || std::iter::once((0, data)))
    }

    /// Store `size` bytes and return their key.
    ///
    /// `get_parts` gives the offsets and the data of the parts that can have other bytes than zeros, in the order of
    /// their offsets. The function calls it more than once.
    pub fn put_sparse<'a, I: Iterator<Item = (u64, &'a [u8])>>(
        &mut self,
        size: u64,
        get_parts: impl Fn() -> I,
    ) -> String {
        let get_parts = || get_parts().filter(|(_, data)| !is_zero(data));
        let mut hasher = xxhash3_128::Hasher::with_seed(self.seed);
        hasher.write(&size.to_le_bytes());
        for (offset, data) in get_parts() {
            hasher.write(&offset.to_le_bytes());
            hasher.write(&(data.len() as u64).to_le_bytes());
            hasher.write(data);
        }
        let key = hasher.finish_128();
        if let Some(digest) = self.keys.get(&key) {
            return digest.clone();
        }
        let mut hasher = Sha256::new();
        for_each_chunk(size, get_parts(), |chunk| match chunk {
            Chunk::Data(data) => hasher.update(data),
            Chunk::Zeros(count) => {
                (0..count / ZEROS.len()).for_each(|_| hasher.update(ZEROS));
                hasher.update(&ZEROS[..count % ZEROS.len()]);
            }
        });
        let digest = to_hex(&hasher.finalize());
        if !self.artifacts.contains_key(&digest) {
            let artifact = DataArtifact {
                compression: ArtifactCompression::Zlib,
                encoding: ArtifactEncoding::Base64,
                size,
                data: STANDARD.encode(compress(&mut self.encoder, size, get_parts())),
            };
            self.artifacts.insert(digest.clone(), Arc::new(artifact));
        }
        self.keys.insert(key, digest.clone());
        digest
    }

    /// Get the size of a payload, or None if the store does not have it.
    pub fn get_size(&self, artifact_ref: &str) -> Option<u64> {
        self.artifacts.get(artifact_ref).map(|artifact| artifact.size)
    }

    pub fn get_bytes(&self, artifact_ref: &str) -> Result<Vec<u8>> {
        let Some(artifact) = self.artifacts.get(artifact_ref) else {
            bail!(Value, "no payload '{artifact_ref}'");
        };
        let invalid =
            |e: &dyn std::fmt::Display| EmuError::Value(format!("invalid payload '{artifact_ref}': {e}"));
        let compressed = STANDARD.decode(&artifact.data).map_err(|e| invalid(&e))?;
        let mut data = Vec::with_capacity(artifact.size as usize);
        ZlibDecoder::new(compressed.as_slice()).read_to_end(&mut data).map_err(|e| invalid(&e))?;
        Ok(data)
    }

    /// Get the payloads of `refs`, in the order of storage. The store leaves out the payloads of other keys.
    pub fn to_report_data(&self, refs: &HashSet<&str>) -> IndexMap<String, Arc<DataArtifact>> {
        let stored = self.artifacts.iter().filter(|(digest, _)| refs.contains(digest.as_str()));
        stored.map(|(digest, artifact)| (digest.clone(), artifact.clone())).collect()
    }
}

/// Get the SHA-256 of `data` as lowercase hex digits.
pub fn get_sha256(data: &[u8]) -> String {
    to_hex(&Sha256::digest(data))
}

fn to_hex(digest: &[u8]) -> String {
    let digits = b"0123456789abcdef";
    digest.iter().flat_map(|byte| [byte >> 4, byte & 0xF]).map(|n| digits[n as usize] as char).collect()
}

/// Get whether all bytes are zero, in pieces that the compiler turns into vector instructions.
pub fn is_zero(data: &[u8]) -> bool {
    data.chunks(64).all(|chunk| chunk.iter().fold(0, |bits, byte| bits | byte) == 0)
}

enum Chunk<'a> {
    Data(&'a [u8]),
    Zeros(usize),
}

/// Call `f` with the parts and with the zeros around them, which together have `size` bytes.
fn for_each_chunk<'a>(size: u64, parts: impl Iterator<Item = (u64, &'a [u8])>, mut f: impl FnMut(Chunk<'a>)) {
    let mut end = 0;
    for (offset, data) in parts {
        if offset > end {
            f(Chunk::Zeros((offset - end) as usize));
        }
        f(Chunk::Data(data));
        end = offset + data.len() as u64;
    }
    if size > end {
        f(Chunk::Zeros((size - end) as usize));
    }
}

/// Compress the data of `put_sparse` to a zlib stream. The encoder is ready for the next stream after it.
///
/// The encoder is slow for gigabytes of zeros. So it compresses only the start and the end of a long run of zeros, and
/// copies of the blocks of `ZERO_RUN_SIZE` zeros go between them. The window of the encoder and the window of a decoder
/// are the same after the copies, because both have only zeros.
fn compress<'a>(
    encoder: &mut DeflateEncoder<Vec<u8>>,
    size: u64,
    parts: impl Iterator<Item = (u64, &'a [u8])>,
) -> Vec<u8> {
    static ZERO_BLOCKS: LazyLock<Vec<u8>> = LazyLock::new(|| {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&ZEROS[..ZERO_RUN_SIZE]).and_then(|()| encoder.flush()).expect(ACCEPTS);
        encoder.get_ref().clone()
    });
    let mut checksum = Adler32::new();
    for_each_chunk(size, parts, |chunk| match chunk {
        Chunk::Data(data) => {
            checksum.write(data);
            encoder.write_all(data).expect(ACCEPTS);
        }
        Chunk::Zeros(count) => {
            checksum = add_zeros(&checksum, count);
            let copies = count.saturating_sub(WINDOW_SIZE) / ZERO_RUN_SIZE;
            let mut rest = count - copies * ZERO_RUN_SIZE;
            if copies > 0 {
                let start = encoder.write_all(&ZEROS[..WINDOW_SIZE]);
                start.and_then(|()| encoder.flush()).expect(ACCEPTS);
                (0..copies).for_each(|_| encoder.get_mut().extend_from_slice(&ZERO_BLOCKS));
                rest -= WINDOW_SIZE;
            }
            encoder.write_all(&ZEROS[..rest]).expect(ACCEPTS);
        }
    });
    let mut stream = encoder.reset(ZLIB_HEADER.to_vec()).expect(ACCEPTS);
    stream.extend_from_slice(&checksum.finish().to_be_bytes());
    stream
}

/// Get the checksum of the same data with `count` zeros after it.
fn add_zeros(checksum: &Adler32, count: usize) -> Adler32 {
    const MODULUS: u64 = 65521;
    let checksum = checksum.finish();
    let (a, b) = (checksum & 0xFFFF, checksum >> 16);
    let b = (u64::from(b) + u64::from(a) * (count as u64 % MODULUS)) % MODULUS;
    Adler32::from_checksum((b as u32) << 16 | a)
}
