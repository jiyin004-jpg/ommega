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

//! 3-DES (EDE3) backed by OpenSSL.
use kmr_common::{crypto, crypto::OpaqueOr, explicit, km_err, vec_try, Error};
use openssl::symm::{Cipher, Crypter, Mode};
use std::boxed::Box;
use std::vec::Vec;

/// [`crypto::Des`] implementation backed by OpenSSL (3-DES/EDE).
pub struct OmmegaDes;

const BLOCK: usize = crypto::des::BLOCK_SIZE;

/// DES operation backed by OpenSSL.
pub struct OmmegaDesOperation {
    key: [u8; crypto::des::KEY_SIZE_BYTES],
    mode: crypto::des::Mode,
    dir: crypto::SymmetricOperation,
    /// Buffered input awaiting a full block.
    pending: Vec<u8>,
}

impl crypto::Des for OmmegaDes {
    fn begin(
        &self,
        key: OpaqueOr<crypto::des::Key>,
        mode: crypto::des::Mode,
        dir: crypto::SymmetricOperation,
    ) -> Result<Box<dyn crypto::EmittingOperation>, Error> {
        let key = explicit!(key)?;
        Ok(Box::new(OmmegaDesOperation {
            key: key.0,
            mode,
            dir,
            pending: Vec::new(),
        }))
    }
}

fn pkcs7_unpad(data: &[u8]) -> Result<Vec<u8>, Error> {
    let &pad = data
        .last()
        .ok_or_else(|| km_err!(InvalidInputLength, "empty block"))?;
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

/// 跑一次 3-DES。`padding` 打开时由 OpenSSL 做 PKCS#7 填充/去填充。
fn run_des(
    encrypt: bool,
    key: &[u8],
    iv: Option<&[u8]>,
    data: &[u8],
    padding: bool,
) -> Result<Vec<u8>, Error> {
    let cipher = if iv.is_some() {
        Cipher::des_ede3_cbc()
    } else {
        Cipher::des_ede3_ecb()
    };
    let mode = if encrypt {
        Mode::Encrypt
    } else {
        Mode::Decrypt
    };
    let mut crypter =
        Crypter::new(cipher, mode, key, iv).map_err(|e| km_err!(UnknownError, "3DES: {e:?}"))?;
    crypter.pad(padding);
    let mut out = vec_try![0; data.len() + BLOCK]?;
    let mut len = crypter
        .update(data, &mut out)
        .map_err(|e| km_err!(UnknownError, "3DES: {e:?}"))?;
    len += crypter
        .finalize(&mut out[len..])
        .map_err(|e| km_err!(UnknownError, "3DES: {e:?}"))?;
    out.truncate(len);
    Ok(out)
}

impl OmmegaDesOperation {
    fn padding(&self) -> bool {
        matches!(
            self.mode,
            crypto::des::Mode::EcbPkcs7Padding | crypto::des::Mode::CbcPkcs7Padding { .. }
        )
    }

    fn iv(&self) -> Option<&[u8]> {
        match &self.mode {
            crypto::des::Mode::CbcNoPadding { nonce }
            | crypto::des::Mode::CbcPkcs7Padding { nonce } => Some(&nonce[..]),
            _ => None,
        }
    }

    /// 处理已经凑满的整块（加密或解密，不带填充）。
    fn run_full_blocks(&self, input: &[u8]) -> Result<Vec<u8>, Error> {
        let encrypt = self.dir == crypto::SymmetricOperation::Encrypt;
        run_des(encrypt, &self.key, self.iv(), input, false)
    }
}

impl crypto::EmittingOperation for OmmegaDesOperation {
    fn update(&mut self, data: &[u8]) -> Result<Vec<u8>, Error> {
        // Buffer until a full block is available.
        self.pending.extend_from_slice(data);
        let mut usable = self.pending.len() / BLOCK * BLOCK;
        // PKCS#7 解密：最后一块留到 finish 再验，update 阶段不吐。
        if self.dir == crypto::SymmetricOperation::Decrypt && self.padding() && usable >= BLOCK {
            usable -= BLOCK;
        }
        if usable == 0 {
            return Ok(Vec::new());
        }
        let pending_slice = self.pending[..usable].to_vec();
        let out = self.run_full_blocks(&pending_slice)?;
        self.pending.drain(..usable);
        Ok(out)
    }

    fn finish(mut self: Box<Self>) -> Result<Vec<u8>, Error> {
        if !self.padding() {
            if !self.pending.is_empty() {
                return Err(km_err!(
                    InvalidInputLength,
                    "input length {} not a multiple of block size",
                    self.pending.len()
                ));
            }
            return Ok(Vec::new());
        }

        if self.dir == crypto::SymmetricOperation::Encrypt {
            // 剩下的数据 + PKCS#7 填充，由 OpenSSL 一次做完。
            return run_des(true, &self.key, self.iv(), &self.pending, true);
        }

        // 解密：最后一块（含填充）在这里处理，自己验填充以给出和原来一致的错误码。
        if self.pending.is_empty() {
            return Ok(Vec::new());
        }
        let raw = run_des(false, &self.key, self.iv(), &self.pending, false)?;
        pkcs7_unpad(&raw)
    }
}

/// KmProbe 的 3DES 往返：`doFinal(ct)` 走的是 update(ct) + finish()，
/// 解密时最后一块要留到 finish 才能验 PKCS#7 填充。
#[cfg(test)]
mod pkcs7_decrypt_tests {
    use super::*;
    use crypto::Des as _;

    fn key() -> crypto::des::Key {
        let mut raw = [0u8; 24];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = (0x11 + i) as u8;
        }
        crypto::des::Key(raw)
    }

    fn round_trip(mode: crypto::des::Mode) {
        let plain = b"kmprobe-3des";
        let ct = {
            let mut op = OmmegaDes
                .begin(key().into(), mode, crypto::SymmetricOperation::Encrypt)
                .unwrap();
            let mut ct = op.update(plain).unwrap();
            ct.extend(op.finish().unwrap());
            ct
        };
        assert!(!ct.is_empty() && ct.len() % crypto::des::BLOCK_SIZE == 0);

        let mut dec = OmmegaDes
            .begin(key().into(), mode, crypto::SymmetricOperation::Decrypt)
            .unwrap();
        let mut pt = dec.update(&ct).unwrap();
        pt.extend(dec.finish().unwrap());
        assert_eq!(pt, plain, "3DES 往返必须还原原文");
    }

    #[test]
    fn cbc_pkcs7_decrypts_in_one_update() {
        round_trip(crypto::des::Mode::CbcPkcs7Padding {
            nonce: [9, 8, 7, 6, 5, 4, 3, 2],
        });
    }

    #[test]
    fn ecb_pkcs7_decrypts_in_one_update() {
        round_trip(crypto::des::Mode::EcbPkcs7Padding);
    }

    #[test]
    fn cbc_no_padding_round_trips() {
        let plain = b"16-byte-block!!!";
        let mode = crypto::des::Mode::CbcNoPadding {
            nonce: [1, 2, 3, 4, 5, 6, 7, 8],
        };
        let ct = {
            let mut op = OmmegaDes
                .begin(key().into(), mode, crypto::SymmetricOperation::Encrypt)
                .unwrap();
            let mut ct = op.update(plain).unwrap();
            ct.extend(op.finish().unwrap());
            ct
        };
        let mut dec = OmmegaDes
            .begin(key().into(), mode, crypto::SymmetricOperation::Decrypt)
            .unwrap();
        let mut pt = dec.update(&ct).unwrap();
        pt.extend(dec.finish().unwrap());
        assert_eq!(&pt, plain);
    }

    /// 非整块的 CBC-NOPADDING 必须被拒（而不是悄悄截断）。
    #[test]
    fn no_padding_rejects_partial_blocks() {
        let mut op = OmmegaDes
            .begin(
                key().into(),
                crypto::des::Mode::CbcNoPadding {
                    nonce: [1, 2, 3, 4, 5, 6, 7, 8],
                },
                crypto::SymmetricOperation::Encrypt,
            )
            .unwrap();
        op.update(b"short").unwrap();
        assert!(op.finish().is_err());
    }
}
