//! The API handlers of bcrypt.dll.
use base64::{Engine, prelude::BASE64_STANDARD};
use speakeasy_macros::api_handler;

use crate::{
    bail,
    errors::Result,
    shared::Shared,
    windows::{
        cryptman::{
            AES_BLOCK_LEN, Aes, AesChaining, AesCipher, CryptContext, CryptKey, CryptObject, HashAlgorithm,
            Hasher, KeyImport, ProviderType, decrypt_gcm, encrypt_gcm, pad, unpad,
        },
        winemu::WindowsEmulator,
    },
    winenv::{
        api::api::{self, ApiContext},
        codepage::encode_utf16,
        defs::nt::ddk,
    },
};

const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u64 = 0x2;
const BCRYPT_BLOCK_PADDING: u64 = 0x1;
const BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG: u32 = 0x1;
const BCRYPT_ALG_HANDLE_HMAC_FLAG: u64 = 0x8;
const STATUS_DATA_ERROR: u32 = 0xC000003E;
const STATUS_INVALID_BUFFER_SIZE: u32 = 0xC0000206;
const STATUS_AUTH_TAG_MISMATCH: u32 = 0xC000A002;

const CHAINING_MODES: [&str; 6] = [
    "ChainingModeN/A",
    "ChainingModeCBC",
    "ChainingModeECB",
    "ChainingModeCFB",
    "ChainingModeCCM",
    "ChainingModeGCM",
];
const AES_OBJECT_LENGTH: u32 = 654;
const AES_KEY_LENGTHS: [u32; 3] = [16, 24, 32];
/// The smallest and the largest length of a GCM tag, and the increment.
const GCM_TAG_LENGTHS: [u32; 3] = [12, 16, 1];

fn write_result_size(emu: &mut WindowsEmulator, pcbResult: u64, size: usize) -> Result<()> {
    if pcbResult != 0 { api::write_dword(emu, pcbResult, size as u32) } else { Ok(()) }
}

/// Get the algorithm context and the key of an algorithm or key handle. The key of an algorithm handle is None.
///
/// Returns None if the handle does not refer to an algorithm or a CNG key.
pub fn get_object(
    emu: &WindowsEmulator,
    hObject: u64,
) -> Option<(Shared<CryptContext>, Option<Shared<CryptKey>>)> {
    match emu.cryptman.handles.get(hObject)? {
        CryptObject::Context(context) => Some((context, None)),
        CryptObject::Key(key) => {
            let context = key.borrow().context.clone();
            Some((context, Some(key)))
        }
        _ => None,
    }
}

/// The members of a BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO that AES-GCM uses.
struct AuthInfo {
    nonce: Vec<u8>,
    aad: Vec<u8>,
    tag: u64,
    tag_len: u32,
    flags: u32,
}

fn read_auth_info(emu: &mut WindowsEmulator, address: u64) -> Result<AuthInfo> {
    let ptr_size = emu.ptr_size;
    // cbSize and dwInfoVersion, 4 pairs of a pointer and a size, cbAAD, cbData and dwFlags
    let (flags_offset, size) = if ptr_size == 8 { (80, 84) } else { (56, 60) };
    let data = emu.mem_read(address, size)?;
    let get_u32 = |offset: usize| data[offset..offset + 4].iter().rfold(0, |n, b| n << 8 | u32::from(*b));
    let get_buffer = |index: usize| {
        let offset = 8 + index * 2 * ptr_size;
        let pointer =
            data[offset..offset + ptr_size].iter().rfold(0, |value, byte| value << 8 | u64::from(*byte));
        (pointer, get_u32(offset + ptr_size))
    };
    let (nonce, nonce_len) = get_buffer(0);
    let (aad, aad_len) = get_buffer(1);
    let (tag, tag_len) = get_buffer(2);
    Ok(AuthInfo {
        nonce: read_data(emu, nonce, nonce_len)?,
        aad: read_data(emu, aad, aad_len)?,
        tag,
        tag_len,
        flags: get_u32(flags_offset),
    })
}

/// Read `size` bytes. The address does not matter if the size is 0.
fn read_data(emu: &mut WindowsEmulator, address: u64, size: u32) -> Result<Vec<u8>> {
    if size == 0 { Ok(Vec::new()) } else { emu.mem_read(address, size as usize) }
}

/// Encrypt or decrypt with an AES key in ECB, CBC or GCM mode.
///
/// A NULL `pbOutput` asks for the output size. CBC writes the last cipher block back to `pbIV`.
fn aes_crypt(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext, encrypt: bool) -> Result<u32> {
    let &[hKey, pbInput, cbInput, pPaddingInfo, pbIV, cbIV, pbOutput, cbOutput, pcbResult, dwFlags] = argv
    else {
        unreachable!()
    };
    let (cbInput, cbIV, cbOutput) = (cbInput as u32, cbIV as u32, cbOutput as u32 as usize);

    let Some(key) = emu.cryptman.get_key(hKey) else { return Ok(ddk::STATUS_INVALID_HANDLE) };
    let alg_ctx = key.borrow().context.clone();
    if !is_aes(&alg_ctx)? {
        return Ok(ddk::STATUS_NOT_SUPPORTED);
    }
    let chaining_mode = key.borrow().chaining_mode.clone().unwrap_or_default();
    if !["ChainingModeCBC", "ChainingModeECB", "ChainingModeGCM"].contains(&chaining_mode.as_str()) {
        return Ok(ddk::STATUS_NOT_SUPPORTED);
    }
    let is_cbc = chaining_mode == "ChainingModeCBC";
    let secret = key.borrow().blob.clone().unwrap_or_default();
    let cipher = Aes::new(&secret);

    let mut data = read_data(emu, pbInput, cbInput)?;
    if encrypt {
        ctx.arg("pbInput").set_display(BASE64_STANDARD.encode(&data));
    }

    let out;
    if chaining_mode == "ChainingModeGCM" {
        if pPaddingInfo == 0 {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }
        let AuthInfo { nonce, aad, tag, tag_len, flags } = read_auth_info(emu, pPaddingInfo)?;
        if flags & BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG != 0 {
            return Ok(ddk::STATUS_NOT_SUPPORTED);
        }
        let [min_tag_len, max_tag_len, _] = GCM_TAG_LENGTHS;
        let Ok(nonce) = nonce.as_slice().try_into() else { return Ok(ddk::STATUS_INVALID_PARAMETER) };
        if !(min_tag_len..=max_tag_len).contains(&tag_len) {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }
        if pbOutput == 0 {
            write_result_size(emu, pcbResult, data.len())?;
            return Ok(ddk::STATUS_SUCCESS);
        }
        if cbOutput < data.len() {
            return Ok(ddk::STATUS_BUFFER_TOO_SMALL);
        }
        if cipher.is_none() {
            bail!(Value, "Incorrect AES key length ({} bytes)", secret.len());
        }
        if encrypt {
            let Some((text, digest)) = encrypt_gcm(&secret, nonce, &aad, &data) else {
                bail!(Value, "the data is too long for AES-GCM");
            };
            api::mem_write(emu, tag, &digest[..tag_len as usize])?;
            out = text;
        } else {
            let digest = emu.mem_read(tag, tag_len as usize)?;
            let Some(text) = decrypt_gcm(&secret, nonce, &aad, &data, &digest) else {
                return Ok(STATUS_AUTH_TAG_MISMATCH);
            };
            out = text;
        }
    } else {
        let has_padding = dwFlags & BCRYPT_BLOCK_PADDING != 0;
        if encrypt && has_padding {
            data = pad(&data, AES_BLOCK_LEN);
        } else if !data.len().is_multiple_of(AES_BLOCK_LEN) {
            return Ok(STATUS_INVALID_BUFFER_SIZE);
        }
        if pbOutput == 0 {
            write_result_size(emu, pcbResult, data.len())?;
            return Ok(ddk::STATUS_SUCCESS);
        }

        let mut iv = [0; AES_BLOCK_LEN];
        if is_cbc && pbIV != 0 {
            if cbIV as usize != AES_BLOCK_LEN {
                return Ok(ddk::STATUS_INVALID_PARAMETER);
            }
            iv = emu.mem_read_array(pbIV)?;
        }
        let Some(cipher) = cipher else {
            bail!(Value, "Incorrect AES key length ({} bytes)", secret.len());
        };
        let chaining = if is_cbc { AesChaining::Cbc(iv) } else { AesChaining::Ecb };
        let result = AesCipher::new(cipher, chaining).apply(&data, encrypt);
        let next_iv = if encrypt { &result } else { &data }.last_chunk::<AES_BLOCK_LEN>().copied();
        out = if !encrypt && has_padding {
            let Some(text) = unpad(&result, AES_BLOCK_LEN) else { return Ok(STATUS_DATA_ERROR) };
            text
        } else {
            result
        };
        if cbOutput < out.len() {
            write_result_size(emu, pcbResult, out.len())?;
            return Ok(ddk::STATUS_BUFFER_TOO_SMALL);
        }
        if let Some(next_iv) = next_iv
            && is_cbc
            && pbIV != 0
        {
            api::mem_write(emu, pbIV, &next_iv)?;
        }
    }

    if !out.is_empty() {
        api::mem_write(emu, pbOutput, &out)?;
    }
    if !encrypt {
        ctx.arg("pbOutput").set_display(BASE64_STANDARD.encode(&out));
    }
    write_result_size(emu, pcbResult, out.len())?;
    Ok(ddk::STATUS_SUCCESS)
}

/// Make the hash of a hash algorithm, or the HMAC of an algorithm that was opened with BCRYPT_ALG_HANDLE_HMAC_FLAG.
///
/// Returns None for an algorithm that is not a hash.
fn new_hasher(
    emu: &mut WindowsEmulator,
    alg_ctx: &Shared<CryptContext>,
    pbSecret: u64,
    cbSecret: u64,
) -> Result<Option<Hasher>> {
    let name = match &alg_ctx.borrow().ptype {
        Some(ProviderType::Name(name)) => name.to_uppercase(),
        _ => String::new(),
    };
    let algorithm = match name.as_str() {
        "MD5" => HashAlgorithm::Md5,
        "SHA1" => HashAlgorithm::Sha1,
        "SHA256" => HashAlgorithm::Sha256,
        "SHA384" => HashAlgorithm::Sha384,
        "SHA512" => HashAlgorithm::Sha512,
        _ => return Ok(None),
    };
    if alg_ctx.borrow().flags.unwrap_or(0) & BCRYPT_ALG_HANDLE_HMAC_FLAG == 0 {
        return Ok(Some(Hasher::new(algorithm)));
    }
    let secret = read_data(emu, pbSecret, cbSecret as u32)?;
    Ok(Some(Hasher::new_hmac(algorithm, &secret)))
}

fn to_hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub struct Bcrypt;

#[api_handler("bcrypt")]
impl Bcrypt {
    // NTSTATUS BCryptOpenAlgorithmProvider(BCRYPT_ALG_HANDLE *phAlgorithm, LPCWSTR pszAlgId, LPCWSTR pszImplementation,
    //     ULONG dwFlags);
    #[apihook("BCryptOpenAlgorithmProvider", argc = 4)]
    fn BCryptOpenAlgorithmProvider(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[phAlgorithm, pszAlgId, pszImplementation, dwFlags] = argv else { unreachable!() };

        let algid = api::read_wide_string(emu, pszAlgId)?;
        if !algid.is_empty() {
            ctx.arg("pszAlgId").set_display(&algid);
        }

        let mut implementation = String::new();
        if pszImplementation != 0 {
            implementation = api::read_wide_string(emu, pszImplementation)?;
            if !implementation.is_empty() {
                ctx.arg("pszImplementation").set_display(&implementation);
            }
        }

        let ptype = ProviderType::Name(algid);
        let hnd = emu.cryptman.crypt_open(None, Some(implementation), Some(ptype), Some(dwFlags));
        api::write_ptr(emu, phAlgorithm, hnd)?;
        ctx.arg("phAlgorithm").set_display(format!("{hnd:#x}"));

        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS BCryptImportKeyPair(BCRYPT_ALG_HANDLE hAlgorithm, BCRYPT_KEY_HANDLE hImportKey, LPCWSTR pszBlobType,
    //     BCRYPT_KEY_HANDLE *phKey, PUCHAR pbInput, ULONG cbInput, ULONG dwFlags);
    #[apihook("BCryptImportKeyPair", argc = 7)]
    fn BCryptImportKeyPair(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hAlgorithm, _hImportKey, pszBlobType, phKey, pbInput, cbInput, dwFlags] = argv else {
            unreachable!()
        };

        let blob_type = api::read_wide_string(emu, pszBlobType)?;
        ctx.arg("pszBlobType").set_display(&blob_type);

        let cbInput = cbInput as u32;
        let blob = emu.mem_read(pbInput, cbInput as usize)?;
        ctx.arg("pbInput").set_display(BASE64_STANDARD.encode(&blob));

        if hAlgorithm != 0 && phKey != 0 {
            let Some(alg_ctx) = emu.cryptman.get_context(hAlgorithm) else {
                return Ok(ddk::STATUS_INVALID_HANDLE);
            };
            let params = KeyImport {
                blob_type: Some(blob_type),
                blob: Some(blob),
                blob_len: Some(cbInput.into()),
                flags: Some(dwFlags),
                ..Default::default()
            };
            let hnd = emu.cryptman.import_key(&alg_ctx, params);
            api::write_ptr(emu, phKey, hnd)?;
            ctx.arg("phKey").set_display(format!("{hnd:#x}"));
        }

        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS BCryptCloseAlgorithmProvider(BCRYPT_ALG_HANDLE hAlgorithm, ULONG dwFlags);
    #[apihook("BCryptCloseAlgorithmProvider", argc = 2)]
    fn BCryptCloseAlgorithmProvider(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let is_closed = emu.cryptman.crypt_close(argv[0]);
        Ok(if is_closed { ddk::STATUS_SUCCESS } else { ddk::STATUS_INVALID_HANDLE })
    }

    // NTSTATUS BCryptGetProperty(BCRYPT_HANDLE hObject, LPCWSTR pszProperty, PUCHAR pbOutput, ULONG cbOutput,
    //     ULONG *pcbResult, ULONG dwFlags);
    #[apihook("BCryptGetProperty", argc = 6)]
    fn BCryptGetProperty(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hObject, pszProperty, pbOutput, cbOutput, pcbResult, _dwFlags] = argv else { unreachable!() };

        let property = api::read_wide_string(emu, pszProperty)?;
        if !property.is_empty() {
            ctx.arg("pszProperty").set_display(&property);
        }

        let Some((alg_ctx, key)) = get_object(emu, hObject) else { return Ok(ddk::STATUS_INVALID_HANDLE) };
        // Properties of other algorithms are not emulated
        if !is_aes(&alg_ctx)? {
            return Ok(ddk::STATUS_SUCCESS);
        }

        let Some(value) = get_aes_property(&property, &alg_ctx, key.as_ref())? else {
            return Ok(ddk::STATUS_NOT_SUPPORTED);
        };
        write_result_size(emu, pcbResult, value.len())?;
        if pbOutput == 0 {
            return Ok(ddk::STATUS_SUCCESS);
        }
        if (cbOutput as u32 as usize) < value.len() {
            return Ok(ddk::STATUS_BUFFER_TOO_SMALL);
        }
        api::mem_write(emu, pbOutput, &value)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS BCryptSetProperty(BCRYPT_HANDLE hObject, LPCWSTR pszProperty, PUCHAR pbInput, ULONG cbInput,
    //     ULONG dwFlags);
    #[apihook("BCryptSetProperty", argc = 5)]
    fn BCryptSetProperty(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hObject, pszProperty, pbInput, cbInput, _dwFlags] = argv else { unreachable!() };

        let property = api::read_wide_string(emu, pszProperty)?;
        ctx.arg("pszProperty").set_display(&property);

        let Some((alg_ctx, key)) = get_object(emu, hObject) else { return Ok(ddk::STATUS_INVALID_HANDLE) };

        if property == "ChainingMode" {
            let mode = emu.read_mem_string(pbInput, 2, cbInput as u32 as usize / 2)?;
            ctx.arg("pbInput").set_display(&mode);
            if !CHAINING_MODES.contains(&mode.as_str()) {
                return Ok(ddk::STATUS_NOT_SUPPORTED);
            }
            match key {
                Some(key) => key.borrow_mut().chaining_mode = Some(mode),
                None => alg_ctx.borrow_mut().chaining_mode = mode,
            }
        }

        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS BCryptGenerateSymmetricKey(BCRYPT_ALG_HANDLE hAlgorithm, BCRYPT_KEY_HANDLE *phKey, PUCHAR pbKeyObject,
    //     ULONG cbKeyObject, PUCHAR pbSecret, ULONG cbSecret, ULONG dwFlags);
    #[apihook("BCryptGenerateSymmetricKey", argc = 7)]
    fn BCryptGenerateSymmetricKey(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hAlgorithm, phKey, _pbKeyObject, _cbKeyObject, pbSecret, cbSecret, dwFlags] = argv else {
            unreachable!()
        };

        let Some(alg_ctx) = emu.cryptman.get_context(hAlgorithm) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        let cbSecret = cbSecret as u32;
        if phKey == 0 || (is_aes(&alg_ctx)? && !AES_KEY_LENGTHS.contains(&cbSecret)) {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }

        let secret = read_data(emu, pbSecret, cbSecret)?;
        ctx.arg("pbSecret").set_display(to_hex(&secret));
        let params = KeyImport {
            blob: Some(secret),
            blob_len: Some(cbSecret.into()),
            flags: Some(dwFlags),
            ..Default::default()
        };
        let hnd = emu.cryptman.import_key(&alg_ctx, params);
        if let Some(key) = emu.cryptman.get_key(hnd) {
            key.borrow_mut().chaining_mode = Some(alg_ctx.borrow().chaining_mode.clone());
        }
        api::write_ptr(emu, phKey, hnd)?;
        ctx.arg("phKey").set_display(format!("{hnd:#x}"));
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS BCryptEncrypt(BCRYPT_KEY_HANDLE hKey, PUCHAR pbInput, ULONG cbInput, VOID *pPaddingInfo, PUCHAR pbIV,
    //     ULONG cbIV, PUCHAR pbOutput, ULONG cbOutput, ULONG *pcbResult, ULONG dwFlags);
    #[apihook("BCryptEncrypt", argc = 10)]
    fn BCryptEncrypt(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        aes_crypt(emu, argv, ctx, true)
    }

    // NTSTATUS BCryptDecrypt(BCRYPT_KEY_HANDLE hKey, PUCHAR pbInput, ULONG cbInput, VOID *pPaddingInfo, PUCHAR pbIV,
    //     ULONG cbIV, PUCHAR pbOutput, ULONG cbOutput, ULONG *pcbResult, ULONG dwFlags);
    #[apihook("BCryptDecrypt", argc = 10)]
    fn BCryptDecrypt(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        aes_crypt(emu, argv, ctx, false)
    }

    // NTSTATUS BCryptDestroyKey(BCRYPT_KEY_HANDLE hKey);
    #[apihook("BCryptDestroyKey", argc = 1)]
    fn BCryptDestroyKey(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let is_deleted = emu.cryptman.delete_key(argv[0]);
        Ok(if is_deleted { ddk::STATUS_SUCCESS } else { ddk::STATUS_INVALID_HANDLE })
    }

    // NTSTATUS BCryptCreateHash(BCRYPT_ALG_HANDLE hAlgorithm, BCRYPT_HASH_HANDLE *phHash, PUCHAR pbHashObject,
    //     ULONG cbHashObject, PUCHAR pbSecret, ULONG cbSecret, ULONG dwFlags);
    /// The crypto manager keeps the hash state, so pbHashObject is not used. A hash can be used again after
    /// BCryptFinishHash, as with BCRYPT_HASH_REUSABLE_FLAG.
    #[apihook("BCryptCreateHash", argc = 7)]
    fn BCryptCreateHash(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hAlgorithm, phHash, _pbHashObject, _cbHashObject, pbSecret, cbSecret, _dwFlags] = argv else {
            unreachable!()
        };

        let Some(alg_ctx) = emu.cryptman.get_context(hAlgorithm) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        if phHash == 0 {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }
        let Some(hasher) = new_hasher(emu, &alg_ctx, pbSecret, cbSecret)? else {
            return Ok(ddk::STATUS_NOT_SUPPORTED);
        };

        let hnd = emu.cryptman.create_hash(hasher);
        api::write_ptr(emu, phHash, hnd)?;
        ctx.arg("phHash").set_display(format!("{hnd:#x}"));
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS BCryptHashData(BCRYPT_HASH_HANDLE hHash, PUCHAR pbInput, ULONG cbInput, ULONG dwFlags);
    #[apihook("BCryptHashData", argc = 4)]
    fn BCryptHashData(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hHash, pbInput, cbInput, _dwFlags] = argv else { unreachable!() };

        let Some(hash) = emu.cryptman.get_hash_object(hHash) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        let data = read_data(emu, pbInput, cbInput as u32)?;
        hash.borrow_mut().hasher.update(&data);
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS BCryptFinishHash(BCRYPT_HASH_HANDLE hHash, PUCHAR pbOutput, ULONG cbOutput, ULONG dwFlags);
    #[apihook("BCryptFinishHash", argc = 4)]
    fn BCryptFinishHash(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hHash, pbOutput, cbOutput, _dwFlags] = argv else { unreachable!() };

        let Some(hash) = emu.cryptman.get_hash_object(hHash) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        if pbOutput == 0 || cbOutput as u32 as usize != hash.borrow().hasher.digest_size() {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }
        let digest = hash.borrow_mut().finish();
        api::mem_write(emu, pbOutput, &digest)?;
        ctx.arg("pbOutput").set_display(to_hex(&digest));
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS BCryptDestroyHash(BCRYPT_HASH_HANDLE hHash);
    #[apihook("BCryptDestroyHash", argc = 1)]
    fn BCryptDestroyHash(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let is_destroyed = emu.cryptman.destroy_hash(argv[0]);
        Ok(if is_destroyed { ddk::STATUS_SUCCESS } else { ddk::STATUS_INVALID_HANDLE })
    }

    // NTSTATUS BCryptHash(BCRYPT_ALG_HANDLE hAlgorithm, PUCHAR pbSecret, ULONG cbSecret, PUCHAR pbInput, ULONG cbInput,
    //     PUCHAR pbOutput, ULONG cbOutput);
    #[apihook("BCryptHash", argc = 7)]
    fn BCryptHash(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hAlgorithm, pbSecret, cbSecret, pbInput, cbInput, pbOutput, cbOutput] = argv else {
            unreachable!()
        };

        let Some(alg_ctx) = emu.cryptman.get_context(hAlgorithm) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        let Some(mut hasher) = new_hasher(emu, &alg_ctx, pbSecret, cbSecret)? else {
            return Ok(ddk::STATUS_NOT_SUPPORTED);
        };
        if pbOutput == 0 || cbOutput as u32 as usize != hasher.digest_size() {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }
        hasher.update(&read_data(emu, pbInput, cbInput as u32)?);
        let digest = hasher.digest();
        api::mem_write(emu, pbOutput, &digest)?;
        ctx.arg("pbOutput").set_display(to_hex(&digest));
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS BCryptGenRandom(BCRYPT_ALG_HANDLE hAlgorithm, PUCHAR pbBuffer, ULONG cbBuffer, ULONG dwFlags);
    #[apihook("BCryptGenRandom", argc = 4)]
    fn BCryptGenRandom(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hAlgorithm, pbBuffer, cbBuffer, dwFlags] = argv else { unreachable!() };

        if dwFlags & BCRYPT_USE_SYSTEM_PREFERRED_RNG != 0 {
            if hAlgorithm != 0 {
                return Ok(ddk::STATUS_INVALID_PARAMETER);
            }
        } else if emu.cryptman.get_context(hAlgorithm).is_none() {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        }
        let cbBuffer = cbBuffer as u32;
        if cbBuffer == 0 {
            return Ok(ddk::STATUS_SUCCESS);
        }
        if pbBuffer == 0 {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }
        let data = emu.rng.randbytes(cbBuffer.into())?;
        api::mem_write(emu, pbBuffer, &data)?;
        Ok(ddk::STATUS_SUCCESS)
    }
}

/// Test whether a context is for the AES algorithm.
///
/// # Errors
/// `Value`: if the context is a CryptoAPI provider, which has a number and not an algorithm name.
fn is_aes(alg_ctx: &Shared<CryptContext>) -> Result<bool> {
    match &alg_ctx.borrow().ptype {
        Some(ProviderType::Name(name)) => Ok(name.to_uppercase() == "AES"),
        Some(ProviderType::Number(number)) if *number != 0 => {
            bail!(Value, "'int' object has no attribute 'upper'")
        }
        _ => Ok(false),
    }
}

/// Get the value of an AES algorithm or key property, or None for a property that is not supported.
///
/// # Errors
/// `Value`: if the key has no chaining mode, for example after BCryptImportKeyPair, and `name` is ChainingMode.
fn get_aes_property(
    name: &str,
    alg_ctx: &Shared<CryptContext>,
    key: Option<&Shared<CryptKey>>,
) -> Result<Option<Vec<u8>>> {
    let chaining_mode = match key {
        Some(key) => key.borrow().chaining_mode.clone(),
        None => Some(alg_ctx.borrow().chaining_mode.clone()),
    };
    let pack = |values: &[u32]| values.iter().flat_map(|value| value.to_le_bytes()).collect::<Vec<u8>>();
    Ok(Some(match (name, key) {
        ("ObjectLength", _) => pack(&[AES_OBJECT_LENGTH]),
        ("BlockLength", _) => pack(&[AES_BLOCK_LEN as u32]),
        ("ChainingMode", _) => {
            let Some(mode) = chaining_mode else { bail!(Value, "the key has no chaining mode") };
            encode_utf16(&format!("{mode}\0"))
        }
        ("KeyLengths", _) => pack(&[128, 256, 64]),
        ("KeyLength", Some(key)) => {
            pack(&[key.borrow().blob.as_ref().map_or(0, |blob| blob.len() as u32) * 8])
        }
        ("AuthTagLength", _) if chaining_mode.as_deref() == Some("ChainingModeGCM") => pack(&GCM_TAG_LENGTHS),
        _ => return Ok(None),
    }))
}
