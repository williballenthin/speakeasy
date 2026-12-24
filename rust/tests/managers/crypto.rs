use serde_json::{Value, json};
use speakeasy::windows::cryptman::{
    CryptoApiError, CryptoApiKey, HashAlgorithm, Hasher, KeyImport, ProviderType, decrypt_gcm, encrypt_gcm,
};
use speakeasy::windows::winemu::WindowsEmulator;

use crate::{Args, to_hex};

#[derive(Default)]
pub struct State {
    counter: usize,
}

impl State {
    fn randbytes(&mut self, size: usize) -> Vec<u8> {
        self.counter += size;
        (self.counter - size..self.counter).map(|i| i as u8).collect()
    }

    pub fn run(&mut self, emu: &mut WindowsEmulator, op: &str, args: Args) -> Value {
        self.run_op(emu, op, args).unwrap_or_else(|error| json!({"code": error.code}))
    }

    fn run_op(&mut self, emu: &mut WindowsEmulator, op: &str, args: Args) -> Result<Value, CryptoApiError> {
        let cryptman = &mut emu.cryptman;
        match op {
            "context" => {
                let ptype = match args.value(0) {
                    Value::Null => None,
                    Value::String(name) => Some(ProviderType::Name(name.clone())),
                    number => Some(ProviderType::Number(number.as_u64().unwrap())),
                };
                let (cname, pname) = (Some("c".to_string()), Some("p".to_string()));
                return Ok(json!(cryptman.crypt_open(cname, pname, ptype, Some(0))));
            }
            "close" => return Ok(json!(cryptman.crypt_close(args.number(0)))),
            "hash" => {
                let algorithm = match args.text(0) {
                    "md5" => HashAlgorithm::Md5,
                    "sha1" => HashAlgorithm::Sha1,
                    "sha256" => HashAlgorithm::Sha256,
                    "sha384" => HashAlgorithm::Sha384,
                    _ => HashAlgorithm::Sha512,
                };
                let hasher = match args.value(1) {
                    Value::Null => Hasher::new(algorithm),
                    _ => Hasher::new_hmac(algorithm, &args.bytes(1)),
                };
                let size = hasher.digest_size();
                return Ok(json!([cryptman.create_hash(hasher), size]));
            }
            "destroy_hash" => return Ok(json!(cryptman.destroy_hash(args.number(0)))),
            "update" | "digest" => {
                let Some(hash) = cryptman.get_hash_object(args.number(0)) else { return Ok(Value::Null) };
                let mut hash = hash.borrow_mut();
                if op == "update" {
                    hash.hasher.update(&args.bytes(1));
                    return Ok(Value::Null);
                }
                let digest = if args.flag(1) { hash.finish() } else { hash.hasher.digest() };
                return Ok(json!(to_hex(&digest)));
            }
            "destroy" if cryptman.get_key(args.number(0)).is_some() => {
                return Ok(json!(["cng", cryptman.delete_key(args.number(0))]));
            }
            "destroy" => return Ok(json!(cryptman.destroy_crypto_api_key(args.number(0)))),
            "blob" | "random" | "import" => {
                let Some(context) = cryptman.get_context(args.number(0)) else { return Ok(Value::Null) };
                let key = match op {
                    "blob" => CryptoApiKey::from_blob(&context, &args.bytes(1), args.number(2))?,
                    "random" => {
                        let mut randbytes = |size| self.randbytes(size);
                        CryptoApiKey::from_random(&context, args.number(1), args.number(2), &mut randbytes)?
                    }
                    _ => {
                        let params =
                            KeyImport { blob: Some(b"k".to_vec()), flags: Some(1), ..Default::default() };
                        return Ok(json!(cryptman.import_key(&context, params)));
                    }
                };
                return Ok(json!(cryptman.add_key(key)));
            }
            _ => {}
        }
        let Some(key) = cryptman.get_crypto_api_key(args.number(0)) else { return Ok(Value::Null) };
        let mut key = key.borrow_mut();
        Ok(match op {
            "encrypt" => {
                let out = key.encrypt(&args.bytes(1), args.flag(2), &mut |size| self.randbytes(size))?;
                json!(to_hex(&out))
            }
            "decrypt" => json!(to_hex(&key.decrypt(&args.bytes(1), args.flag(2))?)),
            "export" => json!(to_hex(&key.get_blob(args.number(1))?)),
            "size" => json!(key.get_encrypted_size(args.number(1), args.flag(2))?),
            _ => {
                if key.block_len() != 0 {
                    key.mode = args.number(1) as u32;
                    key.iv = args.bytes(2).try_into().unwrap();
                    key.reset();
                }
                json!([key.block_len(), key.salt.len()])
            }
        })
    }
}

#[test]
fn aes_gcm_authenticates_the_cipher_text() {
    let key: [u8; 16] = std::array::from_fn(|index| index as u8);
    let nonce: [u8; 12] = std::array::from_fn(|index| index as u8);
    let (text, tag) = encrypt_gcm(&key, &nonce, b"header", b"seventeen bytes!!").unwrap();
    // The expected values come from PyCryptodome.
    assert_eq!(to_hex(&text), "e009d1ab086f923125f203f342c6032992");
    assert_eq!(to_hex(&tag), "8284ca05f2970ba6103e664d1bbb63a2");
    assert_eq!(decrypt_gcm(&key, &nonce, b"header", &text, &tag[..12]).unwrap(), b"seventeen bytes!!");
    assert_eq!(decrypt_gcm(&key, &nonce, b"other", &text, &tag), None);
}
