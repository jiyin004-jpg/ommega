// Copyright 2020, The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! OpenSSL implementations of the legacy keystore2 crypto helpers, replacing
//! the BoringSSL-backed ones.  All helpers are byte-for-byte compatible with the
//! original (same AES-GCM format, same HKDF, same PBKDF2 parameters).

use crate::error::Error;
use crate::zvec::ZVec;
use core::convert::TryFrom;
use kmr_common::crypto::{ec, Rng};
use openssl::bn::BigNumContext;
use openssl::derive::Deriver;
use openssl::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use openssl::hash::MessageDigest;
use openssl::kdf::{hkdf, HkdfMode};
use openssl::md::Md;
use openssl::nid::Nid;
use openssl::pkcs5;
use openssl::pkey::{PKey, Private};
use std::vec;
use std::vec::Vec;

/// Length of the expected initialization vector.
pub const GCM_IV_LENGTH: usize = 12;
/// Length of the expected AEAD TAG.
pub const TAG_LENGTH: usize = 16;
/// Length of an AES 256 key in bytes.
pub const AES_256_KEY_LENGTH: usize = 32;
/// Length of an AES 128 key in bytes.
pub const AES_128_KEY_LENGTH: usize = 16;
/// Length of the expected salt for key from password generation.
pub const SALT_LENGTH: usize = 16;
/// Length of an HMAC-SHA256 tag in bytes.
pub const HMAC_SHA256_LEN: usize = 32;
/// Length of the GCM tag in bytes.
pub const GCM_TAG_LENGTH: usize = 128 / 8;
/// Length of ECDH P-521 output in bytes.
pub const ECDH_P521_OUTPUT_LEN: usize = 66;

/// Older versions of keystore incorrectly truncated ECDH P-521 outputs to the following length.
pub const LEGACY_TRUNCATED_ECDH_OUTPUT_LEN: usize = 32;

/// AES-GCM encryption result: `(ciphertext, iv, tag)`.
pub type AesGcmEncryption = (Vec<u8>, Vec<u8>, Vec<u8>);

/// Older versions of keystore produced IVs with four extra ignored zero bytes.
pub const LEGACY_IV_LENGTH: usize = 16;

/// Generate an AES256 key, essentially 32 random bytes.
pub fn generate_aes256_key() -> Result<ZVec, Error> {
    let mut key = ZVec::new(AES_256_KEY_LENGTH)?;
    crate::rng::OmmegaRng.fill_bytes(&mut key);
    Ok(key)
}

/// Generate a salt.
pub fn generate_salt() -> Result<Vec<u8>, Error> {
    generate_random_data(SALT_LENGTH)
}

/// Generate random data of the given size.
pub fn generate_random_data(size: usize) -> Result<Vec<u8>, Error> {
    let mut data = vec![0; size];
    crate::rng::OmmegaRng.fill_bytes(&mut data);
    Ok(data)
}

/// Perform HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
    kmr_common::crypto::hmac_sha256(&crate::hmac::OmmegaHmac, key, msg)
        .map_err(|_| Error::HmacSha256Failed)
}

/// AES-GCM decrypt (ciphertext is NOT authenticated until the tag is verified).
pub fn aes_gcm_decrypt(data: &[u8], iv: &[u8], tag: &[u8], key: &[u8]) -> Result<ZVec, Error> {
    let iv = match iv.len() {
        GCM_IV_LENGTH => iv,
        LEGACY_IV_LENGTH => &iv[..GCM_IV_LENGTH],
        _ => return Err(Error::InvalidIvLength),
    };
    if tag.len() != TAG_LENGTH {
        return Err(Error::InvalidAeadTagLength);
    }
    match key.len() {
        AES_128_KEY_LENGTH | AES_256_KEY_LENGTH => {}
        _ => return Err(Error::InvalidKeyLength),
    }

    let iv_arr: [u8; 12] = iv.try_into().map_err(|_| Error::InvalidIvLength)?;
    let plain = crate::aes::gcm_decrypt_raw(key, &iv_arr, &[], data, tag)
        .map_err(|_| Error::DecryptionFailed)?;
    let mut result = ZVec::new(plain.len())?;
    result.copy_from_slice(&plain);
    Ok(result)
}

/// AES-GCM encrypt.
pub fn aes_gcm_encrypt(plaintext: &[u8], key: &[u8]) -> Result<AesGcmEncryption, Error> {
    let mut iv = vec![0; GCM_IV_LENGTH];
    crate::rng::OmmegaRng.fill_bytes(&mut iv);
    match key.len() {
        AES_128_KEY_LENGTH | AES_256_KEY_LENGTH => {}
        _ => return Err(Error::InvalidKeyLength),
    }
    let iv_arr: [u8; 12] = iv
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidIvLength)?;
    let out = crate::aes::gcm_encrypt_raw(key, &iv_arr, &[], plaintext, 16)
        .map_err(|_| Error::EncryptionFailed)?;
    let split = plaintext.len();
    let (ciphertext, tag) = out.split_at(split);
    Ok((ciphertext.to_vec(), iv, tag.to_vec()))
}

fn pbkdf2(key: &mut [u8], password: &[u8], salt: &[u8]) -> Result<(), Error> {
    let iterations = 8192;
    let digest = if key.len() == AES_128_KEY_LENGTH {
        MessageDigest::sha1()
    } else {
        MessageDigest::sha256()
    };
    pkcs5::pbkdf2_hmac(password, salt, iterations, digest, key).map_err(|_| Error::EncryptionFailed)
}

/// A high-entropy synthetic password from which an AES key may be derived.
pub enum Password<'a> {
    /// Borrow an existing byte array.
    Ref(&'a [u8]),
    /// Use an owned ZVec to store the key.
    Owned(ZVec),
}

impl<'a> From<&'a [u8]> for Password<'a> {
    fn from(pw: &'a [u8]) -> Self {
        Self::Ref(pw)
    }
}

impl<'a> Password<'a> {
    fn get_key(&'a self) -> &'a [u8] {
        match self {
            Self::Ref(b) => b,
            Self::Owned(z) => z,
        }
    }

    /// Derive a key from the given password and salt, using PBKDF2 with 8192 iterations.
    pub fn derive_key_pbkdf2(&self, salt: &[u8], out_len: usize) -> Result<ZVec, Error> {
        if salt.len() != SALT_LENGTH {
            return Err(Error::InvalidSaltLength);
        }
        match out_len {
            AES_128_KEY_LENGTH | AES_256_KEY_LENGTH => {}
            _ => return Err(Error::InvalidKeyLength),
        }
        let pw = self.get_key();
        let mut result = ZVec::new(out_len)?;
        pbkdf2(&mut result, pw, salt).map_err(|_| Error::EncryptionFailed)?;
        Ok(result)
    }

    /// Derive a key from the given high-entropy synthetic password and salt, using HKDF.
    pub fn derive_key_hkdf(&self, salt: &[u8], out_len: usize) -> Result<ZVec, Error> {
        let prk = hkdf_extract(self.get_key(), salt)?;
        hkdf_expand(out_len, &prk, &[])
    }

    /// Reproduce the accidental KDF used by older ommega builds.
    #[doc(hidden)]
    pub fn derive_key_ommega_legacy(&self, salt: &[u8], out_len: usize) -> Result<ZVec, Error> {
        let prk = ommega_legacy_kdf_extract(self.get_key(), salt)?;
        ommega_legacy_kdf_expand(out_len, &prk, &[])
    }

    /// Try to make another Password object with the same data.
    pub fn try_clone(&self) -> Result<Password<'static>, Error> {
        Ok(Password::Owned(ZVec::try_from(self.get_key())?))
    }
}

/// HKDF-Extract (SHA-256).
pub fn hkdf_extract(secret: &[u8], salt: &[u8]) -> Result<ZVec, Error> {
    let mut prk = ZVec::new(HMAC_SHA256_LEN)?;
    hkdf(
        Md::sha256(),
        secret,
        Some(salt),
        None,
        HkdfMode::ExtractOnly,
        None,
        &mut prk,
    )
    .map_err(|_| Error::HKDFExtractFailed)?;
    Ok(prk)
}

/// HKDF-Expand (SHA-256).
pub fn hkdf_expand(out_len: usize, prk: &[u8], info: &[u8]) -> Result<ZVec, Error> {
    let mut buf = ZVec::new(out_len)?;
    hkdf(
        Md::sha256(),
        prk,
        None,
        Some(info),
        HkdfMode::ExpandOnly,
        None,
        &mut buf,
    )
    .map_err(|_| Error::HKDFExpandFailed)?;
    Ok(buf)
}

/// Reproduce the accidental PBKDF2-based extract used by older ommega builds.
#[doc(hidden)]
pub fn ommega_legacy_kdf_extract(secret: &[u8], salt: &[u8]) -> Result<ZVec, Error> {
    let mut buf = ZVec::new(HMAC_SHA256_LEN)?;
    pkcs5::pbkdf2_hmac(secret, salt, 1, MessageDigest::sha256(), &mut buf)
        .map_err(|_| Error::EncryptionFailed)?;
    Ok(buf)
}

/// Reproduce the accidental PBKDF2-based expand used by older ommega builds.
#[doc(hidden)]
pub fn ommega_legacy_kdf_expand(out_len: usize, prk: &[u8], info: &[u8]) -> Result<ZVec, Error> {
    let mut buf = ZVec::new(out_len)?;
    pkcs5::pbkdf2_hmac(prk, info, 1, MessageDigest::sha256(), &mut buf)
        .map_err(|_| Error::EncryptionFailed)?;
    Ok(buf)
}

/// P-521 ECDH private key used by legacy KeyMaster message encryption.
#[derive(Clone)]
pub struct ECKey(pub(crate) PKey<Private>);

/// An owned EC_POINT object.
pub struct OwnedECPoint(Vec<u8>);

impl OwnedECPoint {
    /// Get the wrapped EC_POINT object (the encoded point bytes).
    pub fn get_point(&self) -> &[u8] {
        &self.0
    }
}

/// Selects how the ECDH P-521 output is used.
#[derive(Clone, Copy)]
pub enum EcdhComputeKeyVersion {
    /// Use only the first 32 bytes of the ECDH P-521 output.
    LegacyTruncated,
    /// Use the full 66 bytes of the ECDH P-521 output.
    Current,
}

fn p521_group() -> Result<EcGroup, Error> {
    EcGroup::from_curve_name(Nid::SECP521R1).map_err(|_| Error::ECKEYGenerateKeyFailed)
}

/// Compute ECDH shared secret (P-521).
pub fn ecdh_compute_key(
    pub_key: &[u8],
    priv_key: &ECKey,
    version: EcdhComputeKeyVersion,
) -> Result<ZVec, Error> {
    let group = p521_group()?;
    let mut ctx = BigNumContext::new().map_err(|_| Error::ECDHComputeKeyFailed)?;
    let peer_point =
        EcPoint::from_bytes(&group, pub_key, &mut ctx).map_err(|_| Error::ECDHComputeKeyFailed)?;
    let peer_ec =
        EcKey::from_public_key(&group, &peer_point).map_err(|_| Error::ECDHComputeKeyFailed)?;
    let peer = PKey::from_ec_key(peer_ec).map_err(|_| Error::ECDHComputeKeyFailed)?;
    let mut deriver = Deriver::new(&priv_key.0).map_err(|_| Error::ECDHComputeKeyFailed)?;
    deriver
        .set_peer(&peer)
        .map_err(|_| Error::ECDHComputeKeyFailed)?;
    let shared = deriver
        .derive_to_vec()
        .map_err(|_| Error::ECDHComputeKeyFailed)?;
    let mut out = ZVec::new(ECDH_P521_OUTPUT_LEN)?;
    let pad = ECDH_P521_OUTPUT_LEN.saturating_sub(shared.len());
    out[pad..pad + shared.len()].copy_from_slice(&shared);
    match version {
        EcdhComputeKeyVersion::LegacyTruncated => out.reduce_len(LEGACY_TRUNCATED_ECDH_OUTPUT_LEN),
        EcdhComputeKeyVersion::Current => (),
    }
    Ok(out)
}

/// Generate a P-521 EC key.
pub fn ec_key_generate_key() -> Result<ECKey, Error> {
    let key = crate::ec::generate_ec_key(ec::NistCurve::P521)
        .map_err(|_| Error::ECKEYGenerateKeyFailed)?;
    Ok(ECKey(key))
}

/// Marshal a P-521 private key to a 66-byte big-endian scalar.
pub fn ec_key_marshal_private_key(key: &ECKey) -> Result<ZVec, Error> {
    let mut buf = ZVec::new(ECDH_P521_OUTPUT_LEN)?;
    let ec_key = key
        .0
        .ec_key()
        .map_err(|_| Error::ECKEYMarshalPrivateKeyFailed)?;
    let bytes = ec_key.private_key().to_vec();
    let pad = ECDH_P521_OUTPUT_LEN.saturating_sub(bytes.len());
    buf[pad..].copy_from_slice(&bytes);
    Ok(buf)
}

/// Parse a P-521 private key from a big-endian scalar.
pub fn ec_key_parse_private_key(buf: &[u8]) -> Result<ECKey, Error> {
    let key = crate::ec::pkey_from_priv(buf, ec::NistCurve::P521)
        .map_err(|_| Error::ECKEYParsePrivateKeyFailed)?;
    Ok(ECKey(key))
}

/// Return the public key (encoded point) for a P-521 key.
pub fn ec_key_get0_public_key(key: &ECKey) -> &[u8] {
    let group = p521_group().expect("P-521 curve unavailable");
    let mut ctx = BigNumContext::new().expect("bignum context");
    let ec_key = key.0.ec_key().expect("EC key");
    let encoded = ec_key
        .public_key()
        .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
        .expect("EC public key");
    Box::leak(encoded.into_boxed_slice())
}

/// Convert an encoded point to octets (no-op identity wrapper).
pub fn ec_point_point_to_oct(point: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(point.to_vec())
}

/// Parse an encoded point.
pub fn ec_point_oct_to_point(buf: &[u8]) -> Result<OwnedECPoint, Error> {
    Ok(OwnedECPoint(buf.to_vec()))
}
