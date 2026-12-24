//! The payloads of the report, keyed by the SHA-256 of their data.
use std::{
    collections::{HashMap, HashSet},
    io::{Read, Write},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::{Compression, read::ZlibDecoder, write::ZlibEncoder};
use indexmap::IndexMap;
use sha2::{Digest, Sha256};

use crate::{
    bail,
    errors::{EmuError, Result},
    report::{ArtifactCompression, ArtifactEncoding, DataArtifact},
};

pub const MAX_EMBEDDED_FILE_SIZE: usize = 10 * 1024 * 1024;

#[derive(Clone, Debug, Default)]
pub struct ArtifactStore {
    artifacts: IndexMap<String, DataArtifact>,
    /// The keys of memory contents by a hash that is cheaper than the SHA-256 of all the bytes.
    pub memory_refs: HashMap<[u8; 32], String>,
}

impl ArtifactStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Store `data` and return its key.
    pub fn put_bytes(&mut self, data: &[u8]) -> String {
        self.put_chunks(|| std::iter::once(data))
    }

    /// Store the data that the chunks make together, and return its key. `get_chunks` can be called twice.
    pub fn put_chunks<'a, I: Iterator<Item = &'a [u8]>>(&mut self, get_chunks: impl Fn() -> I) -> String {
        let mut hasher = Sha256::new();
        let mut size = 0;
        for chunk in get_chunks() {
            hasher.update(chunk);
            size += chunk.len() as u64;
        }
        let digest = to_hex(&hasher.finalize());
        if !self.artifacts.contains_key(&digest) {
            let artifact = DataArtifact {
                compression: ArtifactCompression::Zlib,
                encoding: ArtifactEncoding::Base64,
                size,
                data: STANDARD.encode(compress(get_chunks())),
            };
            self.artifacts.insert(digest.clone(), artifact);
        }
        digest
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
    pub fn to_report_data(&self, refs: &HashSet<&str>) -> IndexMap<String, DataArtifact> {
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

/// Compress the data that `chunks` make together to a zlib stream with the default level of zlib.
fn compress<'a>(chunks: impl Iterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    for chunk in chunks {
        encoder.write_all(chunk).expect("a vector accepts all data");
    }
    encoder.finish().expect("a vector accepts all data")
}
