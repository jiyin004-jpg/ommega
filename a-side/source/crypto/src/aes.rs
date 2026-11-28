// Copyright 2022, The Android Open Source Project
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

//! AES backed by OpenSSL.
//!
//! ECB/CBC/CTR 走 `Crypter`；GCM 走 `encrypt_aead` / `decrypt_aead`。
//! 输入都缓冲到 `finish` 再处理（KeyMint 的数据量很小），`update` 只负责收集。

use kmr_common::{crypto, crypto::OpaqueOr, explicit, km_err, vec_try, Error};
use openssl::symm::{Cipher, Crypter, Mode};
use std::boxed::Box;
use std::vec::Vec;

const BLOCK: usize = crypto::aes::BLOCK_SIZE;

/// [`crypto::Aes`] implementation backed by OpenSSL.
pub struct OmmegaAes;

#[derive(Clone, Copy, PartialEq, Eq)]
enum BlockMode {
    Ecb,
    Cbc,
    Ctr,
}

/// OpenSSL 把密钥长度编进 cipher 名字里，所以要先按长度选一个。
fn block_cipher(mode: BlockMode, key_len: usize) -> Result<Cipher, Error> {
    if !matches!(key_len, 16 | 24 | 32) {
        return Err(km_err!(UnsupportedKeySize, "AES key {key_len} bytes"));
    }
    Ok(match (mode, key_len) {
        (BlockMode::Ecb, 16) => Cipher::aes_128_ecb(),
        (BlockMode::Ecb, 24) => Cipher::aes_192_ecb(),
        (BlockMode::Ecb, _) => Cipher::aes_256_ecb(),
        (BlockMode::Cbc, 16) => Cipher::aes_128_cbc(),
        (BlockMode::Cbc, 24) => Cipher::aes_192_cbc(),
        (BlockMode::Cbc, _) => Cipher::aes_256_cbc(),
        (BlockMode::Ctr, 16) => Cipher::aes_128_ctr(),
        (BlockMode::Ctr, 24) => Cipher::aes_192_ctr(),
        (BlockMode::Ctr, _) => Cipher::aes_256_ctr(),
    })
}

fn gcm_cipher(key_len: usize) -> Result<Cipher, Error> {
    Ok(match key_len {
        16 => Cipher::aes_128_gcm(),
        24 => Cipher::aes_192_gcm(),
        32 => Cipher::aes_256_gcm(),
        len => return Err(km_err!(UnsupportedKeySize, "AES-GCM key {len} bytes")),
    })
}

fn key_bytes(key: &crypto::aes::Key) -> &[u8] {
    match key {
        crypto::aes::Key::Aes128(k) => &k[..],
        crypto::aes::Key::Aes192(k) => &k[..],
        crypto::aes::Key::Aes256(k) => &k[..],
    }
}

fn pkcs7_unpad(data: &[u8]) -> Result<Vec<u8>, Error> {
    let &pad = data
        .last()
        .ok_or_else(|| km_err!(InvalidInputLength, "empty data"))?;
    let pad = pad as usize;
    if pad == 0 || pad > data.len() || !data.len().is_multiple_of(BLOCK) {
        return Err(km_err!(InvalidInputLength, "bad PKCS#7 padding"));
    }
    let start = data.len() - pad;
    if data[start..].iter().any(|&b| b as usize != pad) {
        return Err(km_err!(InvalidInputLength, "bad PKCS#7 padding bytes"));
    }
    Ok(data[..start].to_vec())
}

/// 跑一次对称运算。`padding` 打开时由 OpenSSL 做 PKCS#7 填充/去填充。
fn run_cipher(
    cipher: Cipher,
    encrypt: bool,
    key: &[u8],
    iv: Option<&[u8]>,
    data: &[u8],
    padding: bool,
) -> Result<Vec<u8>, Error> {
    let mode = if encrypt {
        Mode::Encrypt
    } else {
        Mode::Decrypt
    };
    let mut crypter =
        Crypter::new(cipher, mode, key, iv).map_err(|e| km_err!(UnknownError, "AES: {e:?}"))?;
    crypter.pad(padding);
    // CTR 是流模式不按块补，其余模式输出最多多一个块。
    let mut out = vec_try![0; data.len() + BLOCK]?;
    let mut len = crypter
        .update(data, &mut out)
        .map_err(|e| km_err!(UnknownError, "AES: {e:?}"))?;
    len += crypter
        .finalize(&mut out[len..])
        .map_err(|e| km_err!(UnknownError, "AES: {e:?}"))?;
    out.truncate(len);
    Ok(out)
}

/// AES plain operation (ECB/CBC/CTR), buffering until finish.
pub struct OmmegaAesOperation {
    mode: crypto::aes::CipherMode,
    dir: crypto::SymmetricOperation,
    key: Vec<u8>,
    data: Vec<u8>,
}

impl crypto::Aes for OmmegaAes {
    fn begin(
        &self,
        key: OpaqueOr<crypto::aes::Key>,
        mode: crypto::aes::CipherMode,
        dir: crypto::SymmetricOperation,
    ) -> Result<Box<dyn crypto::EmittingOperation>, Error> {
        let key = explicit!(key)?;
        let key_bytes = key_bytes(&key).to_vec();
        Ok(Box::new(OmmegaAesOperation {
            mode,
            dir,
            key: key_bytes,
            data: Vec::new(),
        }))
    }

    fn begin_aead(
        &self,
        key: OpaqueOr<crypto::aes::Key>,
        mode: crypto::aes::GcmMode,
        dir: crypto::SymmetricOperation,
    ) -> Result<Box<dyn crypto::AadOperation>, Error> {
        let key = explicit!(key)?;
        let nonce: [u8; 12] = match mode {
            crypto::aes::GcmMode::GcmTag12 { nonce }
            | crypto::aes::GcmMode::GcmTag13 { nonce }
            | crypto::aes::GcmMode::GcmTag14 { nonce }
            | crypto::aes::GcmMode::GcmTag15 { nonce }
            | crypto::aes::GcmMode::GcmTag16 { nonce } => nonce,
        };
        let tag_len = mode.tag_len();
        let key_bytes = key_bytes(&key).to_vec();
        Ok(Box::new(OmmegaAesGcmOperation {
            tag_len,
            decrypt: dir == crypto::SymmetricOperation::Decrypt,
            aad: Vec::new(),
            data: Vec::new(),
            key: key_bytes,
            nonce,
        }))
    }
}

impl crypto::EmittingOperation for OmmegaAesOperation {
    fn update(&mut self, data: &[u8]) -> Result<Vec<u8>, Error> {
        self.data.extend_from_slice(data);
        Ok(Vec::new())
    }

    fn finish(self: Box<Self>) -> Result<Vec<u8>, Error> {
        let encrypt = self.dir == crypto::SymmetricOperation::Encrypt;
        let (block_mode, iv, padding) = match &self.mode {
            crypto::aes::CipherMode::EcbNoPadding => (BlockMode::Ecb, None, false),
            crypto::aes::CipherMode::EcbPkcs7Padding => (BlockMode::Ecb, None, true),
            crypto::aes::CipherMode::CbcNoPadding { nonce } => {
                (BlockMode::Cbc, Some(&nonce[..]), false)
            }
            crypto::aes::CipherMode::CbcPkcs7Padding { nonce } => {
                (BlockMode::Cbc, Some(&nonce[..]), true)
            }
            // AOSP 把 CTR nonce 的**整 16 字节**当计数器初值（末 4 字节是计数器本身，
            // 调用方给的值要原样参与运算）；只取前 12 字节会跟原生复算对不上。
            crypto::aes::CipherMode::Ctr { nonce } => (BlockMode::Ctr, Some(&nonce[..]), false),
        };

        // 无填充时要整块（CTR 是流，不限长度）。
        if !padding && block_mode != BlockMode::Ctr && !self.data.len().is_multiple_of(BLOCK) {
            return Err(km_err!(
                InvalidInputLength,
                "input length {} not a multiple of block size",
                self.data.len()
            ));
        }

        let cipher = block_cipher(block_mode, self.key.len())?;
        if padding && !encrypt {
            // 解密 + PKCS#7：OpenSSL 去填充失败时只回一个笼统的错误，这里自己先把
            // 填充校验一遍，好给出和原来一致的 InvalidInputLength。
            let raw = run_cipher(cipher, false, &self.key, iv, &self.data, false)?;
            return pkcs7_unpad(&raw);
        }
        run_cipher(cipher, encrypt, &self.key, iv, &self.data, padding)
    }
}

/// AES-GCM operation (buffers AAD + data, processes at finish).
pub struct OmmegaAesGcmOperation {
    tag_len: usize,
    decrypt: bool,
    aad: Vec<u8>,
    data: Vec<u8>,
    key: Vec<u8>,
    nonce: [u8; 12],
}

impl crypto::AadOperation for OmmegaAesGcmOperation {
    fn update_aad(&mut self, aad: &[u8]) -> Result<(), Error> {
        self.aad.extend_from_slice(aad);
        Ok(())
    }
}

impl crypto::EmittingOperation for OmmegaAesGcmOperation {
    fn update(&mut self, data: &[u8]) -> Result<Vec<u8>, Error> {
        self.data.extend_from_slice(data);
        Ok(Vec::new())
    }

    fn finish(self: Box<Self>) -> Result<Vec<u8>, Error> {
        if !self.decrypt {
            return gcm_encrypt_raw(&self.key, &self.nonce, &self.aad, &self.data, self.tag_len);
        }
        // 输入是 ciphertext || tag（tag 在最后 tag_len 字节）。
        if self.data.len() < self.tag_len {
            return Err(km_err!(InvalidTag, "ciphertext too short for tag"));
        }
        let split = self.data.len() - self.tag_len;
        let ciphertext = &self.data[..split];
        let tag = &self.data[split..];
        // 解不开时把参数形状记一笔：tag 长度对不上、AAD 没跟上、密文被截断这几类
        // 在日志里长得一模一样，不给长度就只能靠猜。
        match gcm_decrypt_raw(&self.key, &self.nonce, &self.aad, ciphertext, tag) {
            Ok(plain) => Ok(plain),
            Err(error) => {
                log::info!(
                    "AES-GCM decrypt rejected: key={}B tag={}B ciphertext={}B aad={}B ({error:?})",
                    self.key.len(),
                    self.tag_len,
                    ciphertext.len(),
                    self.aad.len()
                );
                Err(error)
            }
        }
    }
}

/// Public AES-GCM encrypt helper (used by `km`). Emits `ciphertext || tag`.
pub(crate) fn gcm_encrypt_raw(
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
    tag_len: usize,
) -> Result<Vec<u8>, Error> {
    let cipher = gcm_cipher(key.len())?;
    if !(12..=16).contains(&tag_len) {
        return Err(km_err!(UnsupportedKeySize, "GCM tag {tag_len} bytes"));
    }
    let mut tag = vec_try![0; tag_len]?;
    let mut out = openssl::symm::encrypt_aead(cipher, key, Some(nonce), aad, plaintext, &mut tag)
        .map_err(|e| km_err!(VerificationFailed, "GCM encrypt failed: {e:?}"))?;
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Public AES-GCM decrypt helper (used by `km`). `ciphertext` and `tag` are separate.
pub(crate) fn gcm_decrypt_raw(
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, Error> {
    let cipher = gcm_cipher(key.len())?;
    if !(12..=16).contains(&tag.len()) {
        return Err(km_err!(UnsupportedKeySize, "GCM tag {} bytes", tag.len()));
    }
    openssl::symm::decrypt_aead(cipher, key, Some(nonce), aad, ciphertext, tag)
        .map_err(|_| km_err!(VerificationFailed, "GCM operation failed"))
}

/// KmProbe 的 GCM / CTR 项：192 位密钥、12~16 字节 tag、CTR 用完整 16 字节 IV。
#[cfg(test)]
mod kmprobe_regression_tests {
    use super::*;
    use crypto::{AadOperation as _, EmittingOperation as _};

    fn nonce() -> [u8; 12] {
        let mut n = [0u8; 12];
        for (i, b) in n.iter_mut().enumerate() {
            *b = 0xa0u8.wrapping_add(i as u8);
        }
        n
    }

    /// AOSP 同时支持 128/192/256 位 AES-GCM。
    #[test]
    fn aes192_gcm_round_trips() {
        let key = [0x11u8; 24];
        let ct = gcm_encrypt_raw(&key, &nonce(), b"aad", b"kmprobe-gcm-0123456789", 16).unwrap();
        assert_eq!(ct.len(), 22 + 16);
        let pt = gcm_decrypt_raw(&key, &nonce(), b"aad", &ct[..22], &ct[22..]).unwrap();
        assert_eq!(pt, b"kmprobe-gcm-0123456789");
    }

    /// `GCMParameterSpec(96, iv)`：tag 长度 12~16 字节都要能加解密。
    #[test]
    fn gcm_accepts_twelve_to_sixteen_byte_tags() {
        for tag_len in 12..=16usize {
            let key = [0x22u8; 32];
            let msg = b"kmprobe-gcm96";
            let ct = gcm_encrypt_raw(&key, &nonce(), &[], msg, tag_len).unwrap();
            assert_eq!(ct.len(), msg.len() + tag_len, "tag {tag_len}");
            let split = ct.len() - tag_len;
            let pt = gcm_decrypt_raw(&key, &nonce(), &[], &ct[..split], &ct[split..]).unwrap();
            assert_eq!(pt, msg, "tag {tag_len}");
        }
    }

    /// GCM 的 AAD 要参与认证：AAD 不同必须解不开。
    #[test]
    fn gcm_binds_the_aad() {
        let key = [0x44u8; 32];
        let ct = gcm_encrypt_raw(&key, &nonce(), b"aad-one", b"msg", 16).unwrap();
        let split = ct.len() - 16;
        assert!(gcm_decrypt_raw(&key, &nonce(), b"aad-two", &ct[..split], &ct[split..]).is_err());
    }

    fn aes_round_trip(mode: crypto::aes::CipherMode) {
        let key = crypto::aes::Key::Aes256(*b"0123456789abcdef0123456789abcdef");
        let plain = b"kmprobe-aes";
        let mut enc = crypto::Aes::begin(
            &OmmegaAes,
            key.clone().into(),
            mode.clone(),
            crypto::SymmetricOperation::Encrypt,
        )
        .unwrap();
        enc.update(plain).unwrap();
        let ct = enc.finish().unwrap();
        let mut dec = crypto::Aes::begin(
            &OmmegaAes,
            key.into(),
            mode,
            crypto::SymmetricOperation::Decrypt,
        )
        .unwrap();
        dec.update(&ct).unwrap();
        let pt = dec.finish().unwrap();
        assert_eq!(pt, plain, "AES 往返必须还原原文");
    }

    #[test]
    fn ecb_pkcs7_round_trips() {
        aes_round_trip(crypto::aes::CipherMode::EcbPkcs7Padding);
    }

    #[test]
    fn cbc_pkcs7_round_trips() {
        aes_round_trip(crypto::aes::CipherMode::CbcPkcs7Padding { nonce: [7u8; 16] });
    }

    #[test]
    fn ecb_no_padding_rejects_partial_blocks() {
        let key = crypto::aes::Key::Aes128(*b"0123456789abcdef");
        let mut op = crypto::Aes::begin(
            &OmmegaAes,
            key.into(),
            crypto::aes::CipherMode::EcbNoPadding,
            crypto::SymmetricOperation::Encrypt,
        )
        .unwrap();
        op.update(b"not-a-multiple").unwrap();
        assert!(op.finish().is_err(), "非整块输入必须被拒");
    }

    /// AES-CTR 的 16 字节 IV 要**整段**当计数器初值（末 4 字节非零也要参与），
    /// 不能把后 4 字节清零。
    #[test]
    fn ctr_uses_the_whole_sixteen_byte_iv() {
        let mut iv = [0u8; 16];
        iv[12..].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let key = crypto::aes::Key::Aes256(*b"0123456789abcdef0123456789abcdef");
        let mut plain = [0u8; 32];
        for (i, b) in plain.iter_mut().enumerate() {
            *b = 0x40u8.wrapping_add(i as u8);
        }

        let mut enc = crypto::Aes::begin(
            &OmmegaAes,
            key.into(),
            crypto::aes::CipherMode::Ctr { nonce: iv },
            crypto::SymmetricOperation::Encrypt,
        )
        .unwrap();
        enc.update(&plain).unwrap();
        let got = enc.finish().unwrap();

        // 与 OpenSSL 直接算 CTR 的结果比对（同一把钥匙、同一个完整 IV）。
        let direct = openssl::symm::encrypt(
            Cipher::aes_256_ctr(),
            b"0123456789abcdef0123456789abcdef",
            Some(&iv),
            &plain,
        )
        .unwrap();
        assert_eq!(got, direct, "必须跟「整 16 字节 IV」的复算一致");

        // 反向对照：把后 4 字节清零的复算必须**不**相等。
        let mut zeroed = iv;
        zeroed[12..].fill(0);
        let wrong = openssl::symm::encrypt(
            Cipher::aes_256_ctr(),
            b"0123456789abcdef0123456789abcdef",
            Some(&zeroed),
            &plain,
        )
        .unwrap();
        assert_ne!(got, wrong, "不能再踩「IV 后 4 字节清零」那个坑");
    }

    /// GCM 的 AAD 接口（`update_aad`）也要用得上。
    #[test]
    fn gcm_operation_binds_aad_through_the_trait() {
        let key = crypto::aes::Key::Aes256(*b"0123456789abcdef0123456789abcdef");
        let mode = crypto::aes::GcmMode::GcmTag16 { nonce: nonce() };
        let mut enc = crypto::Aes::begin_aead(
            &OmmegaAes,
            key.clone().into(),
            mode.clone(),
            crypto::SymmetricOperation::Encrypt,
        )
        .unwrap();
        enc.update_aad(b"bound").unwrap();
        enc.update(b"payload").unwrap();
        let ct = enc.finish().unwrap();

        let mut dec = crypto::Aes::begin_aead(
            &OmmegaAes,
            key.into(),
            mode,
            crypto::SymmetricOperation::Decrypt,
        )
        .unwrap();
        dec.update_aad(b"bound").unwrap();
        dec.update(&ct).unwrap();
        assert_eq!(dec.finish().unwrap(), b"payload");
    }
}
