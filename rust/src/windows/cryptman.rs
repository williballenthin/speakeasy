//! The state of the crypto APIs: provider contexts, keys and hashes.
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::aes::cipher::consts::U12;
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm};
use digest::DynDigest;
use hmac::Hmac;
use indexmap::IndexSet;
use num_bigint::BigUint;
use num_traits::One;

use crate::shared::Shared;
use crate::windows::handles::{HANDLE_MASK, HandleTable};
use crate::windows::objman::HandleAllocator;
use crate::winenv::defs::windows::advapi32 as adv32defs;

pub const AES_BLOCK_LEN: usize = 16;
const GCM_NONCE_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;

pub const CIPHER_MODES: &[u32] =
    &[adv32defs::CRYPT_MODE_CBC, adv32defs::CRYPT_MODE_ECB, adv32defs::CRYPT_MODE_CFB];

/// Get the key length of an AES algorithm in bytes.
fn get_aes_key_length(algid: u32) -> Option<usize> {
    match algid {
        adv32defs::CALG_AES_128 => Some(16),
        adv32defs::CALG_AES_192 => Some(24),
        adv32defs::CALG_AES_256 => Some(32),
        _ => None,
    }
}

/// A key of the CNG functions (BCRYPT_KEY_HANDLE).
#[derive(Debug)]
pub struct CryptKey {
    pub context: Shared<CryptContext>,
    pub blob_type: Option<String>,
    pub blob: Option<Vec<u8>>,
    pub blob_len: Option<u64>,
    pub import_key: Option<u64>,
    pub param_list: Option<u64>,
    pub flags: Option<u64>,
    pub chaining_mode: Option<String>,
}

/// The values that a caller gives for `CryptoManager::import_key`.
#[derive(Clone, Debug, Default)]
pub struct KeyImport {
    pub blob_type: Option<String>,
    pub blob: Option<Vec<u8>>,
    pub blob_len: Option<u64>,
    pub hnd_import_key: Option<u64>,
    pub param_list: Option<u64>,
    pub flags: Option<u64>,
}

/// A CryptoAPI call failed with the last error in `code`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code:#x}")]
pub struct CryptoApiError {
    pub code: u32,
}

fn fail<T>(code: u32) -> Result<T, CryptoApiError> {
    Err(CryptoApiError { code })
}

/// Gives a number of random bytes.
pub type RandBytes<'a> = &'a mut dyn FnMut(usize) -> Vec<u8>;

/// An RSA public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RsaPublicKey {
    n: BigUint,
    e: BigUint,
}

impl RsaPublicKey {
    /// Get the key, or None if the modulus and the exponent do not make an RSA key.
    pub fn new(n: BigUint, e: BigUint) -> Option<Self> {
        let is_valid = e > BigUint::one() && e < n && get_gcd(&n, &e).is_one() && n.bit(0);
        is_valid.then_some(Self { n, e })
    }

    pub fn size_in_bytes(&self) -> usize {
        self.n.bits().div_ceil(8) as usize
    }

    /// Encrypt data with PKCS#1 v1.5 padding. The data is at most `size_in_bytes` - 11 bytes long. The cipher text is
    /// in big-endian order.
    fn encrypt(&self, data: &[u8], randbytes: RandBytes) -> Vec<u8> {
        let size = self.size_in_bytes();
        let mut message = vec![0, 2];
        while message.len() < size - data.len() - 1 {
            message.extend(randbytes(1).into_iter().filter(|byte| *byte != 0));
        }
        message.push(0);
        message.extend_from_slice(data);
        let cipher_text = BigUint::from_bytes_be(&message).modpow(&self.e, &self.n).to_bytes_be();
        let mut out = vec![0; size - cipher_text.len()];
        out.extend(cipher_text);
        out
    }
}

fn get_gcd(a: &BigUint, b: &BigUint) -> BigUint {
    let (mut a, mut b) = (a.clone(), b.clone());
    while b != BigUint::ZERO {
        (a, b) = (b.clone(), a % b);
    }
    a
}

/// The RC4 stream cipher.
#[derive(Clone)]
pub struct Rc4 {
    state: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    /// `key` is not empty.
    pub fn new(key: &[u8]) -> Self {
        let mut state: [u8; 256] = std::array::from_fn(|i| i as u8);
        let mut j = 0_u8;
        for i in 0..256 {
            j = j.wrapping_add(state[i]).wrapping_add(key[i % key.len()]);
            state.swap(i, usize::from(j));
        }
        Self { state, i: 0, j: 0 }
    }

    /// Encrypt or decrypt data with the next bytes of the key stream.
    pub fn apply(&mut self, data: &[u8]) -> Vec<u8> {
        let mut next = || {
            self.i = self.i.wrapping_add(1);
            let a = self.state[usize::from(self.i)];
            self.j = self.j.wrapping_add(a);
            let b = self.state[usize::from(self.j)];
            self.state.swap(usize::from(self.i), usize::from(self.j));
            self.state[usize::from(a.wrapping_add(b))]
        };
        data.iter().map(|byte| byte ^ next()).collect()
    }
}

/// The AES block cipher with a key of 16, 24 or 32 bytes.
#[derive(Clone)]
pub enum Aes {
    Aes128(Box<Aes128>),
    Aes192(Box<Aes192>),
    Aes256(Box<Aes256>),
}

impl Aes {
    /// Get the cipher, or None for another key length.
    pub fn new(key: &[u8]) -> Option<Self> {
        match key.len() {
            16 => Some(Self::Aes128(Box::new(Aes128::new(GenericArray::from_slice(key))))),
            24 => Some(Self::Aes192(Box::new(Aes192::new(GenericArray::from_slice(key))))),
            32 => Some(Self::Aes256(Box::new(Aes256::new(GenericArray::from_slice(key))))),
            _ => None,
        }
    }

    pub fn encrypt_block(&self, block: &mut [u8; AES_BLOCK_LEN]) {
        let block = GenericArray::from_mut_slice(block);
        match self {
            Self::Aes128(aes) => aes.encrypt_block(block),
            Self::Aes192(aes) => aes.encrypt_block(block),
            Self::Aes256(aes) => aes.encrypt_block(block),
        }
    }

    pub fn decrypt_block(&self, block: &mut [u8; AES_BLOCK_LEN]) {
        let block = GenericArray::from_mut_slice(block);
        match self {
            Self::Aes128(aes) => aes.decrypt_block(block),
            Self::Aes192(aes) => aes.decrypt_block(block),
            Self::Aes256(aes) => aes.decrypt_block(block),
        }
    }
}

/// How an AES cipher links the blocks of a message. Cbc and Cfb8 have the last cipher text as their state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AesChaining {
    Ecb,
    Cbc([u8; AES_BLOCK_LEN]),
    /// Cipher feedback with segments of 8 bits.
    Cfb8([u8; AES_BLOCK_LEN]),
}

/// An AES cipher in the middle of a message.
#[derive(Clone)]
pub struct AesCipher {
    pub aes: Aes,
    pub chaining: AesChaining,
}

impl AesCipher {
    pub fn new(aes: Aes, chaining: AesChaining) -> Self {
        Self { aes, chaining }
    }

    /// Encrypt or decrypt whole blocks. The call ignores the bytes after the last whole block, except for Cfb8, which
    /// has no blocks.
    pub fn apply(&mut self, data: &[u8], encrypting: bool) -> Vec<u8> {
        if let AesChaining::Cfb8(state) = &mut self.chaining {
            let apply_byte = |byte: &u8| {
                let mut stream = *state;
                self.aes.encrypt_block(&mut stream);
                let out = byte ^ stream[0];
                state.rotate_left(1);
                state[AES_BLOCK_LEN - 1] = if encrypting { out } else { *byte };
                out
            };
            return data.iter().map(apply_byte).collect();
        }
        let (blocks, _) = data.as_chunks::<AES_BLOCK_LEN>();
        let mut out = Vec::with_capacity(data.len());
        for input in blocks {
            let mut block = *input;
            if encrypting {
                if let AesChaining::Cbc(previous) = &self.chaining {
                    xor_block(&mut block, previous);
                }
                self.aes.encrypt_block(&mut block);
            } else {
                self.aes.decrypt_block(&mut block);
                if let AesChaining::Cbc(previous) = &self.chaining {
                    xor_block(&mut block, previous);
                }
            }
            if let AesChaining::Cbc(previous) = &mut self.chaining {
                *previous = if encrypting { block } else { *input };
            }
            out.extend(block);
        }
        out
    }
}

/// Encrypt data with AES-GCM. Returns the cipher text and the tag, or None if the key does not have 16, 24 or 32 bytes.
pub fn encrypt_gcm(
    key: &[u8],
    nonce: &[u8; GCM_NONCE_LEN],
    aad: &[u8],
    data: &[u8],
) -> Option<(Vec<u8>, [u8; GCM_TAG_LEN])> {
    let mut out = data.to_vec();
    let nonce = GenericArray::from_slice(nonce);
    let tag = match key.len() {
        16 => Aes128Gcm::new(GenericArray::from_slice(key)).encrypt_in_place_detached(nonce, aad, &mut out),
        24 => AesGcm::<Aes192, U12>::new(GenericArray::from_slice(key))
            .encrypt_in_place_detached(nonce, aad, &mut out),
        32 => Aes256Gcm::new(GenericArray::from_slice(key)).encrypt_in_place_detached(nonce, aad, &mut out),
        _ => return None,
    };
    Some((out, tag.ok()?.into()))
}

/// Decrypt data with AES-GCM. The tag can be shorter than 16 bytes. Returns None if the tag is not correct or if the key
/// does not have 16, 24 or 32 bytes.
pub fn decrypt_gcm(
    key: &[u8],
    nonce: &[u8; GCM_NONCE_LEN],
    aad: &[u8],
    data: &[u8],
    tag: &[u8],
) -> Option<Vec<u8>> {
    // The cipher is a stream cipher, so encryption also decrypts. The tag is over the cipher text, and a short tag is the
    // start of the full tag.
    let (text, _) = encrypt_gcm(key, nonce, aad, data)?;
    let (_, expected) = encrypt_gcm(key, nonce, aad, &text)?;
    expected.starts_with(tag).then_some(text)
}

fn xor_block(block: &mut [u8; AES_BLOCK_LEN], other: &[u8; AES_BLOCK_LEN]) {
    block.iter_mut().zip(other).for_each(|(byte, other)| *byte ^= other);
}

/// Add PKCS#7 padding up to a multiple of `block_len`, which is less than 256.
pub fn pad(data: &[u8], block_len: usize) -> Vec<u8> {
    let count = block_len - data.len() % block_len;
    let mut out = data.to_vec();
    out.resize(data.len() + count, count as u8);
    out
}

/// Remove PKCS#7 padding. Returns None if the padding is not correct.
pub fn unpad(data: &[u8], block_len: usize) -> Option<Vec<u8>> {
    let last = *data.last()?;
    let count = usize::from(last);
    if !data.len().is_multiple_of(block_len) || count == 0 || count > block_len {
        return None;
    }
    let (text, padding) = data.split_at_checked(data.len().checked_sub(count)?)?;
    padding.iter().all(|byte| *byte == last).then(|| text.to_vec())
}

#[derive(Clone)]
enum CipherState {
    Rc4(Box<Rc4>),
    Aes(AesCipher),
}

/// A key of the CryptoAPI key functions (HCRYPTKEY), with the cipher state of the current message.
///
/// An RC4 or AES key has its key bytes in `secret`. An RSA key has only the public key, in `rsa`. A 40-bit RC4 key gets
/// 11 zero bytes of salt unless CRYPT_NO_SALT is set. A call with Final set ends the message, and the next call starts
/// again from the IV or from the start of the RC4 key stream.
pub struct CryptoApiKey {
    pub context: Shared<CryptContext>,
    pub algid: u32,
    pub flags: u64,
    pub secret: Vec<u8>,
    pub rsa: Option<RsaPublicKey>,
    pub salt: Vec<u8>,
    pub mode: u32,
    /// The IV of an AES key. Other keys do not use it.
    pub iv: [u8; AES_BLOCK_LEN],
    cipher: Option<CipherState>,
    encrypting: bool,
}

impl CryptoApiKey {
    pub fn new(
        context: &Shared<CryptContext>,
        algid: u32,
        flags: u64,
        secret: Vec<u8>,
        rsa: Option<RsaPublicKey>,
    ) -> Self {
        let has_salt = algid == adv32defs::CALG_RC4
            && secret.len() == 5
            && flags & u64::from(adv32defs::CRYPT_NO_SALT) == 0;
        Self {
            context: context.clone(),
            algid,
            flags,
            secret,
            rsa,
            salt: if has_salt { vec![0; 11] } else { Vec::new() },
            mode: adv32defs::CRYPT_MODE_CBC,
            iv: [0; AES_BLOCK_LEN],
            cipher: None,
            encrypting: false,
        }
    }

    /// Make a key from the PLAINTEXTKEYBLOB of an RC4 or AES key, or from the PUBLICKEYBLOB of an RSA key.
    ///
    /// # Errors
    /// NTE_BAD_PUBLIC_KEY for a SIMPLEBLOB, because no key has the private part that decrypts it. NTE_BAD_TYPE for
    /// another blob type, NTE_BAD_ALGID for another algorithm, and NTE_BAD_DATA for a blob that is too short or has a
    /// bad size.
    pub fn from_blob(
        context: &Shared<CryptContext>,
        blob: &[u8],
        flags: u64,
    ) -> Result<Self, CryptoApiError> {
        let get_u32 = |offset: usize| blob.get(offset..offset + 4)?.try_into().ok().map(u32::from_le_bytes);
        let Some(algid) = get_u32(4) else { return fail(adv32defs::NTE_BAD_DATA) };
        match u32::from(blob[0]) {
            adv32defs::SIMPLEBLOB => fail(adv32defs::NTE_BAD_PUBLIC_KEY),
            adv32defs::PLAINTEXTKEYBLOB => {
                let key_length = get_aes_key_length(algid);
                if algid != adv32defs::CALG_RC4 && key_length.is_none() {
                    return fail(adv32defs::NTE_BAD_ALGID);
                }
                let size = get_u32(8).unwrap_or(0) as usize;
                match blob.get(12..).and_then(|rest| rest.get(..size)) {
                    Some(secret) if (1..=256).contains(&size) && key_length.unwrap_or(size) == size => {
                        Ok(Self::new(context, algid, flags, secret.to_vec(), None))
                    }
                    _ => fail(adv32defs::NTE_BAD_DATA),
                }
            }
            adv32defs::PUBLICKEYBLOB => {
                if ![adv32defs::CALG_RSA_KEYX, adv32defs::CALG_RSA_SIGN].contains(&algid) {
                    return fail(adv32defs::NTE_BAD_ALGID);
                }
                let (Some(adv32defs::RSA1), Some(bits), Some(exponent)) =
                    (get_u32(8), get_u32(12), get_u32(16))
                else {
                    return fail(adv32defs::NTE_BAD_DATA);
                };
                let modulus = blob.get(20..).and_then(|rest| rest.get(..bits as usize / 8));
                let rsa = modulus.and_then(|modulus| {
                    RsaPublicKey::new(BigUint::from_bytes_le(modulus), BigUint::from(exponent))
                });
                match rsa {
                    Some(rsa) => Ok(Self::new(context, algid, flags, Vec::new(), Some(rsa))),
                    None => fail(adv32defs::NTE_BAD_DATA),
                }
            }
            _ => fail(adv32defs::NTE_BAD_TYPE),
        }
    }

    /// Make an RC4 or AES key with random key bytes.
    ///
    /// The upper 16 bits of `flags` give the key length in bits. An RC4 key without a length gets the default length of
    /// the provider.
    ///
    /// # Errors
    /// NTE_BAD_ALGID for another algorithm, NTE_BAD_FLAGS for a key length that the algorithm does not have.
    pub fn from_random(
        context: &Shared<CryptContext>,
        algid: u64,
        flags: u64,
        randbytes: RandBytes,
    ) -> Result<Self, CryptoApiError> {
        let Ok(algid) = u32::try_from(algid) else { return fail(adv32defs::NTE_BAD_ALGID) };
        let mut bits = flags >> 16;
        let size = if let Some(size) = get_aes_key_length(algid) {
            if bits != 0 && bits != size as u64 * 8 {
                return fail(adv32defs::NTE_BAD_FLAGS);
            }
            size
        } else if algid == adv32defs::CALG_RC4 {
            if bits == 0 {
                bits = context.borrow().get_default_rc4_bits();
            }
            if !bits.is_multiple_of(8) || !(40..=128).contains(&bits) {
                return fail(adv32defs::NTE_BAD_FLAGS);
            }
            bits as usize / 8
        } else {
            return fail(adv32defs::NTE_BAD_ALGID);
        };
        Ok(Self::new(context, algid, flags, randbytes(size), None))
    }

    /// Get the PLAINTEXTKEYBLOB of an RC4 or AES key.
    ///
    /// # Errors
    /// NTE_BAD_TYPE for another blob type or for an RSA key, and NTE_BAD_KEY_STATE for a key without CRYPT_EXPORTABLE.
    pub fn get_blob(&self, blob_type: u64) -> Result<Vec<u8>, CryptoApiError> {
        if blob_type != u64::from(adv32defs::PLAINTEXTKEYBLOB) || self.rsa.is_some() {
            return fail(adv32defs::NTE_BAD_TYPE);
        }
        if self.flags & u64::from(adv32defs::CRYPT_EXPORTABLE) == 0 {
            return fail(adv32defs::NTE_BAD_KEY_STATE);
        }
        let mut blob = vec![blob_type as u8, adv32defs::CUR_BLOB_VERSION as u8, 0, 0];
        blob.extend(self.algid.to_le_bytes());
        blob.extend((self.secret.len() as u32).to_le_bytes());
        blob.extend(&self.secret);
        Ok(blob)
    }

    /// Get the block length of the cipher in bytes, or 0 for a cipher without blocks.
    pub fn block_len(&self) -> usize {
        if get_aes_key_length(self.algid).is_some() { AES_BLOCK_LEN } else { 0 }
    }

    pub fn reset(&mut self) {
        self.cipher = None;
    }

    /// Run the cipher of the current message. A block cipher starts a new message if the direction changes.
    fn apply_cipher(&mut self, data: &[u8], encrypting: bool) -> Result<Vec<u8>, CryptoApiError> {
        let is_rc4 = self.algid == adv32defs::CALG_RC4;
        if self.encrypting != encrypting && !is_rc4 {
            self.cipher = None;
        }
        if self.cipher.is_none() {
            let key = [self.secret.as_slice(), &self.salt].concat();
            self.cipher = if is_rc4 {
                (!key.is_empty()).then(|| CipherState::Rc4(Box::new(Rc4::new(&key))))
            } else {
                let chaining = match self.mode {
                    adv32defs::CRYPT_MODE_ECB => AesChaining::Ecb,
                    adv32defs::CRYPT_MODE_CFB => AesChaining::Cfb8(self.iv),
                    _ => AesChaining::Cbc(self.iv),
                };
                Aes::new(&key).map(|aes| CipherState::Aes(AesCipher::new(aes, chaining)))
            };
            self.encrypting = encrypting;
        }
        match &mut self.cipher {
            Some(CipherState::Rc4(rc4)) => Ok(rc4.apply(data)),
            Some(CipherState::Aes(aes)) => Ok(aes.apply(data, encrypting)),
            None => fail(adv32defs::NTE_BAD_KEY),
        }
    }

    /// Get the size of the cipher text of `size` bytes of plain text.
    ///
    /// # Errors
    /// NTE_BAD_DATA if the data of a block cipher is not whole blocks and `final` is false.
    pub fn get_encrypted_size(&self, size: u64, r#final: bool) -> Result<u64, CryptoApiError> {
        if let Some(rsa) = &self.rsa {
            return Ok(rsa.size_in_bytes() as u64);
        }
        let block_len = self.block_len() as u64;
        if block_len == 0 {
            return Ok(size);
        }
        if r#final {
            return Ok((size / block_len).saturating_add(1).saturating_mul(block_len));
        }
        if !size.is_multiple_of(block_len) {
            return fail(adv32defs::NTE_BAD_DATA);
        }
        Ok(size)
    }

    /// Encrypt data.
    ///
    /// A block cipher adds PKCS#5 padding when `final` is true. RSA uses PKCS#1 v1.5 padding, with random bytes from
    /// `randbytes`, and gives the cipher text in little-endian order.
    ///
    /// # Errors
    /// NTE_BAD_KEY for a signature key, NTE_BAD_LEN for data too long for RSA, NTE_BAD_DATA for a block cipher as
    /// `get_encrypted_size` describes.
    pub fn encrypt(
        &mut self,
        data: &[u8],
        r#final: bool,
        randbytes: RandBytes,
    ) -> Result<Vec<u8>, CryptoApiError> {
        if let Some(rsa) = &self.rsa {
            if self.algid != adv32defs::CALG_RSA_KEYX {
                return fail(adv32defs::NTE_BAD_KEY);
            }
            if data.len() + 11 > rsa.size_in_bytes() {
                return fail(adv32defs::NTE_BAD_LEN);
            }
            let mut out = rsa.encrypt(data, randbytes);
            out.reverse();
            return Ok(out);
        }
        self.get_encrypted_size(data.len() as u64, r#final)?;
        let block_len = self.block_len();
        let out = if r#final && block_len != 0 {
            self.apply_cipher(&pad(data, block_len), true)?
        } else {
            self.apply_cipher(data, true)?
        };
        if r#final {
            self.reset();
        }
        Ok(out)
    }

    /// Decrypt data. A block cipher removes the PKCS#5 padding when `final` is true.
    ///
    /// # Errors
    /// NTE_BAD_KEY for an RSA key, because the key has no private part. NTE_BAD_DATA if the data of a block cipher is
    /// not whole blocks or has bad padding.
    pub fn decrypt(&mut self, data: &[u8], r#final: bool) -> Result<Vec<u8>, CryptoApiError> {
        if self.rsa.is_some() {
            return fail(adv32defs::NTE_BAD_KEY);
        }
        let block_len = self.block_len();
        if block_len != 0 && !data.len().is_multiple_of(block_len) {
            return fail(adv32defs::NTE_BAD_DATA);
        }
        let out = self.apply_cipher(data, false)?;
        if !r#final {
            return Ok(out);
        }
        self.reset();
        if block_len == 0 {
            return Ok(out);
        }
        unpad(&out, block_len).ok_or(CryptoApiError { code: adv32defs::NTE_BAD_DATA })
    }
}

/// The algorithm of a `Hasher`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlgorithm {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

/// The state of a hash or of an HMAC.
#[derive(Clone)]
pub struct Hasher(Box<dyn DynDigest>);

impl Hasher {
    pub fn new(algorithm: HashAlgorithm) -> Self {
        Self(match algorithm {
            HashAlgorithm::Md5 => Box::<md5::Md5>::default(),
            HashAlgorithm::Sha1 => Box::<sha1::Sha1>::default(),
            HashAlgorithm::Sha256 => Box::<sha2::Sha256>::default(),
            HashAlgorithm::Sha384 => Box::<sha2::Sha384>::default(),
            HashAlgorithm::Sha512 => Box::<sha2::Sha512>::default(),
        })
    }

    /// Get the hasher of an HMAC. The secret can have any length.
    pub fn new_hmac(algorithm: HashAlgorithm, secret: &[u8]) -> Self {
        macro_rules! new {
            ($digest:ty) => {
                Box::new(
                    <Hmac<$digest> as KeyInit>::new_from_slice(secret).expect("HMAC takes any key length"),
                )
            };
        }
        Self(match algorithm {
            HashAlgorithm::Md5 => new!(md5::Md5),
            HashAlgorithm::Sha1 => new!(sha1::Sha1),
            HashAlgorithm::Sha256 => new!(sha2::Sha256),
            HashAlgorithm::Sha384 => new!(sha2::Sha384),
            HashAlgorithm::Sha512 => new!(sha2::Sha512),
        })
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Get the digest of the data so far. The state does not change.
    pub fn digest(&self) -> Vec<u8> {
        self.0.clone().finalize().into_vec()
    }

    pub fn digest_size(&self) -> usize {
        self.0.output_size()
    }
}

/// A hash object of CryptCreateHash or BCryptCreateHash.
pub struct CryptHash {
    pub hasher: Hasher,
    start: Hasher,
}

impl CryptHash {
    pub fn new(hasher: Hasher) -> Self {
        Self { start: hasher.clone(), hasher }
    }

    /// Get the digest, and start the hash again from its secret, as a reusable CNG hash does.
    pub fn finish(&mut self) -> Vec<u8> {
        let digest = self.hasher.digest();
        self.hasher = self.start.clone();
        digest
    }
}

/// The type of a provider: the algorithm name of a CNG provider, or the number of a CryptoAPI provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProviderType {
    Name(String),
    Number(u64),
}

/// A cryptographic provider context and the handles of its keys.
#[derive(Debug)]
pub struct CryptContext {
    pub container_name: Option<String>,
    pub provider_name: Option<String>,
    pub ptype: Option<ProviderType>,
    pub flags: Option<u64>,
    pub keys: IndexSet<u64>,
    pub chaining_mode: String,
}

impl CryptContext {
    pub fn new(
        cname: Option<String>,
        pname: Option<String>,
        ptype: Option<ProviderType>,
        flags: Option<u64>,
    ) -> Self {
        Self {
            container_name: cname,
            provider_name: pname,
            ptype,
            flags,
            keys: IndexSet::new(),
            chaining_mode: "ChainingModeCBC".to_string(),
        }
    }

    /// Get the RC4 key length of a key without a length: 128 bits for PROV_RSA_AES, else 40 bits.
    pub fn get_default_rc4_bits(&self) -> u64 {
        if self.ptype == Some(ProviderType::Number(adv32defs::PROV_RSA_AES.into())) { 128 } else { 40 }
    }
}

/// An object of a crypto handle.
#[derive(Clone, PartialEq)]
pub enum CryptObject {
    Context(Shared<CryptContext>),
    Key(Shared<CryptKey>),
    CryptoApiKey(Shared<CryptoApiKey>),
    Hash(Shared<CryptHash>),
}

macro_rules! impl_crypt_object {
    ($($variant:ident => $type:ty),+) => {$(
        impl TryFrom<CryptObject> for Shared<$type> {
            type Error = ();

            fn try_from(object: CryptObject) -> Result<Self, ()> {
                if let CryptObject::$variant(object) = object { Ok(object) } else { Err(()) }
            }
        }
    )+};
}

impl_crypt_object!(Context => CryptContext, Key => CryptKey, CryptoApiKey => CryptoApiKey, Hash => CryptHash);

/// The provider contexts, keys and hashes of the CryptoAPI and CNG handlers.
///
/// Providers, keys and hashes are not kernel objects, so their handles are in a table of the manager and not in the
/// process handle table, and CloseHandle does not close them.
pub struct CryptoManager {
    pub handles: HandleTable<CryptObject>,
}

impl CryptoManager {
    pub fn new(allocator: &HandleAllocator) -> Self {
        Self { handles: HandleTable::new(allocator.clone()) }
    }

    pub fn crypt_open(
        &mut self,
        cname: Option<String>,
        pname: Option<String>,
        ptype: Option<ProviderType>,
        flags: Option<u64>,
    ) -> u64 {
        let context = CryptContext::new(cname, pname, ptype, flags);
        self.handles.new_handle(CryptObject::Context(Shared::new(context)))
    }

    /// Close a provider handle and the handles of its keys.
    ///
    /// Returns false if the handle does not refer to a provider.
    pub fn crypt_close(&mut self, handle: u64) -> bool {
        let Some(context) = self.get_context(handle) else { return false };
        let keys = std::mem::take(&mut context.borrow_mut().keys);
        for key in keys {
            self.handles.close(key);
        }
        self.handles.close(handle).is_some()
    }

    /// Get the context of a provider handle.
    pub fn get_context(&self, handle: u64) -> Option<Shared<CryptContext>> {
        self.handles.get_as(handle)
    }

    /// Add a CNG key to a context and return its handle.
    pub fn import_key(&mut self, context: &Shared<CryptContext>, params: KeyImport) -> u64 {
        let KeyImport { blob_type, blob, blob_len, hnd_import_key, param_list, flags } = params;
        let key = CryptKey {
            context: context.clone(),
            blob_type,
            blob,
            blob_len,
            import_key: hnd_import_key,
            param_list,
            flags,
            chaining_mode: None,
        };
        self.add_key_object(context, CryptObject::Key(Shared::new(key)))
    }

    /// Add a CryptoAPI key to its context and return its handle.
    pub fn add_key(&mut self, key: CryptoApiKey) -> u64 {
        let context = key.context.clone();
        self.add_key_object(&context, CryptObject::CryptoApiKey(Shared::new(key)))
    }

    fn add_key_object(&mut self, context: &Shared<CryptContext>, key: CryptObject) -> u64 {
        let handle = self.handles.new_handle(key);
        context.borrow_mut().keys.insert(handle);
        handle
    }

    fn close_key(&mut self, context: &Shared<CryptContext>, handle: u64) -> bool {
        context.borrow_mut().keys.shift_remove(&(handle & HANDLE_MASK));
        self.handles.close(handle).is_some()
    }

    /// Get the key of a CNG key handle.
    pub fn get_key(&self, handle: u64) -> Option<Shared<CryptKey>> {
        self.handles.get_as(handle)
    }

    /// Close a CNG key handle. Returns false if the handle does not refer to such a key.
    pub fn delete_key(&mut self, handle: u64) -> bool {
        let Some(key) = self.get_key(handle) else { return false };
        let context = key.borrow().context.clone();
        self.close_key(&context, handle)
    }

    /// Get the key of a CryptoAPI key handle.
    pub fn get_crypto_api_key(&self, handle: u64) -> Option<Shared<CryptoApiKey>> {
        self.handles.get_as(handle)
    }

    /// Close a CryptoAPI key handle. Returns false if the handle does not refer to such a key.
    pub fn destroy_crypto_api_key(&mut self, handle: u64) -> bool {
        let Some(key) = self.get_crypto_api_key(handle) else { return false };
        let context = key.borrow().context.clone();
        self.close_key(&context, handle)
    }

    pub fn create_hash(&mut self, hasher: Hasher) -> u64 {
        self.handles.new_handle(CryptObject::Hash(Shared::new(CryptHash::new(hasher))))
    }

    /// Get the hash object of a hash handle.
    pub fn get_hash_object(&self, handle: u64) -> Option<Shared<CryptHash>> {
        self.handles.get_as(handle)
    }

    /// Close a hash handle. Returns false if the handle does not refer to a hash.
    pub fn destroy_hash(&mut self, handle: u64) -> bool {
        self.get_hash_object(handle).is_some() && self.handles.close(handle).is_some()
    }
}
