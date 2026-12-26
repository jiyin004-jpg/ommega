//! Symmetric encryption for stored private keys, mirroring Django's Fernet
//! scheme (`DeviceServerIdentity.encrypt_private_pem`).
//!
//! Django derives the Fernet key as `base64.urlsafe_b64encode(sha256(SECRET_KEY))`.
//! We do the same: the relay's `RELAY_SECRET_KEY` is hashed with SHA-256 and
//! used as the 32-byte Fernet key.
//!
//! The implementation is OpenSSL-only: AES-128-CBC for encryption and
//! HMAC-SHA256 for authentication, with the standard Fernet wire format.
//!
//! If no secret key is configured, encryption is a no-op (plaintext fallback),
//! preserving backward compatibility with pre-existing plaintext rows.

use base64::Engine;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use openssl::symm::{Cipher, Crypter, Mode};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

const FERNET_VERSION: u8 = 0x80;
const FERNET_KEY_LEN: usize = 32;
const FERNET_IV_LEN: usize = 16;
const FERNET_HMAC_LEN: usize = 32;

static FERNET_KEY: OnceLock<[u8; FERNET_KEY_LEN]> = OnceLock::new();

/// Initialize the global Fernet key from a secret key string.
pub fn init_fernet(secret_key: &str) {
    if secret_key.is_empty() {
        return;
    }
    let key = openssl::sha::sha256(secret_key.as_bytes());
    let _ = FERNET_KEY.set(key);
}

/// Encrypt a private key PEM. Falls back to plaintext if no key is configured.
pub fn encrypt_private_pem(raw: &str) -> String {
    match FERNET_KEY.get() {
        Some(key) => encrypt_with_key(key, raw.as_bytes()).unwrap_or_else(|e| {
            // 明文兜底是刻意保底（加密失败不该把存私钥的整个流程打断），
            // 但这次降级必须喊出来，别让运营者误以为私钥一直在加密落盘。
            tracing::warn!("private key encryption failed ({e}); storing plaintext PEM");
            raw.to_string()
        }),
        None => raw.to_string(),
    }
}

/// Decrypt a private key PEM. Falls back to returning the input as-is when
/// decryption fails (e.g. legacy plaintext rows) or no key is configured.
pub fn decrypt_private_pem(cipher: &str) -> String {
    match FERNET_KEY.get() {
        Some(key) => decrypt_with_key(key, cipher)
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .unwrap_or_else(|| cipher.to_string()),
        None => cipher.to_string(),
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, ErrorStack> {
    let pkey = PKey::hmac(key)?;
    let mut signer = Signer::new(MessageDigest::sha256(), &pkey)?;
    signer.update(data)?;
    signer.sign_to_vec()
}

fn aes_cbc(key: &[u8], iv: &[u8], input: &[u8], mode: Mode) -> Result<Vec<u8>, ErrorStack> {
    let cipher = Cipher::aes_128_cbc();
    let mut crypter = Crypter::new(cipher, mode, key, Some(iv))?;
    crypter.pad(true);
    let mut out = vec![0u8; input.len() + cipher.block_size()];
    let mut len = crypter.update(input, &mut out)?;
    len += crypter.finalize(&mut out[len..])?;
    out.truncate(len);
    Ok(out)
}

fn encrypt_with_key(key: &[u8; FERNET_KEY_LEN], raw: &[u8]) -> Result<String, ErrorStack> {
    let mut iv = [0u8; FERNET_IV_LEN];
    openssl::rand::rand_bytes(&mut iv)?;
    let ciphertext = aes_cbc(&key[16..], &iv, raw, Mode::Encrypt)?;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ErrorStack::get())?
        .as_secs();

    let mut token = Vec::with_capacity(1 + 8 + FERNET_IV_LEN + ciphertext.len() + FERNET_HMAC_LEN);
    token.push(FERNET_VERSION);
    token.extend_from_slice(&timestamp.to_be_bytes());
    token.extend_from_slice(&iv);
    token.extend_from_slice(&ciphertext);
    let signature = hmac_sha256(&key[..16], &token)?;
    token.extend_from_slice(&signature);
    Ok(base64::engine::general_purpose::URL_SAFE.encode(token))
}

fn decrypt_with_key(key: &[u8; FERNET_KEY_LEN], token: &str) -> Option<Vec<u8>> {
    let raw = base64::engine::general_purpose::URL_SAFE
        .decode(token)
        .ok()?;
    let header_len = 1 + 8 + FERNET_IV_LEN;
    if raw.len() < header_len + FERNET_HMAC_LEN || raw[0] != FERNET_VERSION {
        return None;
    }
    let (message, signature) = raw.split_at(raw.len() - FERNET_HMAC_LEN);
    let expected = hmac_sha256(&key[..16], message).ok()?;
    if !openssl::memcmp::eq(&expected, signature) {
        return None;
    }
    let iv = &message[9..header_len];
    let ciphertext = &message[header_len..];
    aes_cbc(&key[16..], iv, ciphertext, Mode::Decrypt).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> [u8; FERNET_KEY_LEN] {
        openssl::sha::sha256(b"ommega-test-secret")
    }

    #[test]
    fn roundtrips_and_rejects_tampering() {
        let key = test_key();
        let token = encrypt_with_key(&key, b"private-key-pem").unwrap();
        assert_eq!(decrypt_with_key(&key, &token).unwrap(), b"private-key-pem");

        let mut tampered = token.into_bytes();
        let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).unwrap();
        assert!(decrypt_with_key(&key, &tampered).is_none());
    }
}
