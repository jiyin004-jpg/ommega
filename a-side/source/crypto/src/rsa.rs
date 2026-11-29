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

//! RSA backed by OpenSSL.
//!
//! AOSP 的 KeyMint TA 走的就是 BoringSSL 的 `RSA_generate_key_ex` / `EVP_*`，
//! 这里换成 OpenSSL 的同一套接口：建钥从纯 Rust 的素数搜索（2048 位约 260ms）
//! 降到 40ms 量级；签名/解密也不用再按「摘要 × 填充」把 20 多种组合逐个列出来。
use kmr_common::crypto::{
    rsa::{DecryptionMode, SignMode, PKCS1_UNDIGESTED_SIGNATURE_PADDING_OVERHEAD},
    OpaqueOr,
};
use kmr_common::{crypto, explicit, km_err, try_to_vec, vec_try, Error, FallibleAllocExt};
use kmr_wire::{keymint, keymint::Digest, KeySizeInBits, RsaExponent};
use openssl::pkey::{PKey, Private};
use openssl::rsa::Padding;
use std::boxed::Box;
use std::vec::Vec;

/// Smallest allowed public exponent.
const MIN_RSA_EXPONENT: RsaExponent = RsaExponent(3);

/// [`crypto::Rsa`] implementation based on OpenSSL.
#[derive(Default)]
pub struct OmmegaRsa {
    _priv: core::marker::PhantomData<()>,
}

impl crypto::Rsa for OmmegaRsa {
    fn generate_key(
        &self,
        _rng: &mut dyn crypto::Rng,
        key_size: KeySizeInBits,
        pub_exponent: RsaExponent,
        _params: &[keymint::KeyParam],
    ) -> Result<crypto::KeyMaterial, Error> {
        if pub_exponent < MIN_RSA_EXPONENT {
            return Err(km_err!(
                InvalidArgument,
                "Invalid public exponent, {:?} < {:?}",
                pub_exponent,
                MIN_RSA_EXPONENT
            ));
        }
        if pub_exponent.0 % 2 != 1 {
            return Err(km_err!(
                InvalidArgument,
                "Invalid public exponent {:?} (even number)",
                pub_exponent
            ));
        }
        let key = generate_rsa(key_size.0, pub_exponent.0)?;
        // KeyMint 的 RSA 私钥按 PKCS#1 DER 存（与 AOSP 一致）。
        let der = key
            .rsa()
            .and_then(|r| r.private_key_to_der())
            .map_err(|e| km_err!(UnknownError, "failed to serialize RSA key: {e:?}"))?;
        Ok(crypto::KeyMaterial::Rsa(
            crypto::rsa::Key(try_to_vec(der.as_slice())?).into(),
        ))
    }

    fn begin_decrypt(
        &self,
        key: OpaqueOr<crypto::rsa::Key>,
        mode: DecryptionMode,
    ) -> Result<Box<dyn crypto::AccumulatingOperation>, Error> {
        let key = explicit!(key)?;
        let max_size = key.size();
        Ok(Box::new(OmmegaRsaDecryptOperation {
            key,
            mode,
            pending_input: Vec::new(),
            max_size,
        }))
    }

    fn begin_sign(
        &self,
        key: OpaqueOr<crypto::rsa::Key>,
        mode: SignMode,
    ) -> Result<Box<dyn crypto::AccumulatingOperation>, Error> {
        let key = explicit!(key)?;
        let max_size = mode_max_input(&key, mode)?;
        Ok(Box::new(OmmegaRsaSignOperation {
            key,
            mode,
            pending_input: Vec::new(),
            max_size,
        }))
    }
}

/// 生成一把 RSA 私钥。
///
/// `Rsa::generate` 固定指数 65537；其它指数走 `PkeyCtx::keygen` 的
/// `set_rsa_keygen_pubexp`（openssl crate 没暴露 `RSA_generate_key_ex`）。
fn generate_rsa(size: u32, exponent: u64) -> Result<PKey<Private>, Error> {
    if exponent == 65537 {
        let key = openssl::rsa::Rsa::generate(size)
            .map_err(|e| km_err!(UnknownError, "RSA keygen failed: {e:?}"))?;
        return PKey::from_rsa(key).map_err(|e| km_err!(UnknownError, "RSA keygen failed: {e:?}"));
    }
    let mut ctx = openssl::pkey_ctx::PkeyCtx::new_id(openssl::pkey::Id::RSA)
        .map_err(|e| km_err!(UnknownError, "RSA keygen ctx: {e:?}"))?;
    ctx.keygen_init()
        .map_err(|e| km_err!(UnknownError, "RSA keygen init: {e:?}"))?;
    ctx.set_rsa_keygen_bits(size)
        .map_err(|e| km_err!(UnknownError, "RSA key size: {e:?}"))?;
    let bn = openssl::bn::BigNum::from_u32(exponent as u32)
        .map_err(|e| km_err!(UnknownError, "RSA exponent: {e:?}"))?;
    ctx.set_rsa_keygen_pubexp(&bn)
        .map_err(|e| km_err!(UnknownError, "RSA exponent: {e:?}"))?;
    ctx.keygen()
        .map_err(|e| km_err!(UnknownError, "RSA keygen failed: {e:?}"))
}

/// 解析 PKCS#1 DER 私钥。
fn parse_key(key: &crypto::rsa::Key) -> Result<PKey<Private>, Error> {
    let rsa = openssl::rsa::Rsa::private_key_from_der(&key.0)
        .map_err(|e| km_err!(UnknownError, "failed to parse RSA key: {e:?}"))?;
    PKey::from_rsa(rsa).map_err(|e| km_err!(UnknownError, "failed to parse RSA key: {e:?}"))
}

/// 签名操作最多能收多少字节。
///
/// 只有「不哈希的裸模式」有长度上限：NoPadding 一个模长，PKCS#1 v1.5 要留 11 字节
/// 填充。带摘要的模式收的是**消息本体**（AOSP 的 `EVP_DigestSign` 语义），长度由
/// 调用方决定，不能按模长限制 —— 证书 TBS 动辄几百字节，限成模长会把 generateKey
/// 的自签证书直接挡掉。
fn mode_max_input(key: &crypto::rsa::Key, mode: SignMode) -> Result<Option<usize>, Error> {
    let key_len = key.size();
    Ok(match mode {
        SignMode::NoPadding => Some(key_len),
        SignMode::Pkcs1_1_5Padding(Digest::None) => {
            Some(key_len - PKCS1_UNDIGESTED_SIGNATURE_PADDING_OVERHEAD)
        }
        _ => None,
    })
}

fn digest_nid(digest: Digest) -> Result<openssl::nid::Nid, Error> {
    Ok(match digest {
        Digest::Sha1 => openssl::nid::Nid::SHA1,
        Digest::Sha224 => openssl::nid::Nid::SHA224,
        Digest::Sha256 => openssl::nid::Nid::SHA256,
        Digest::Sha384 => openssl::nid::Nid::SHA384,
        Digest::Sha512 => openssl::nid::Nid::SHA512,
        d => return Err(km_err!(UnsupportedDigest, "unsupported digest {:?}", d)),
    })
}

/// 摘要 → 给 `PkeyCtx` 用的 `MdRef`。
fn md_ref(digest: Digest) -> Result<&'static openssl::md::MdRef, Error> {
    openssl::md::Md::from_nid(digest_nid(digest)?)
        .ok_or_else(|| km_err!(UnsupportedDigest, "no such digest {:?}", digest))
}

/// 对消息本体做一次摘要。带摘要的 RSA 签名输入是消息，不是摘要。
fn hash_with(digest: Digest, data: &[u8]) -> Result<Vec<u8>, Error> {
    let md = openssl::hash::MessageDigest::from_nid(digest_nid(digest)?)
        .ok_or_else(|| km_err!(UnsupportedDigest, "no such digest {:?}", digest))?;
    Ok(openssl::hash::hash(md, data)
        .map_err(|e| km_err!(UnknownError, "RSA digest: {e:?}"))?
        .to_vec())
}

/// RSA 解密操作。
pub struct OmmegaRsaDecryptOperation {
    key: crypto::rsa::Key,
    mode: DecryptionMode,
    pending_input: Vec<u8>,
    max_size: usize,
}

impl crypto::AccumulatingOperation for OmmegaRsaDecryptOperation {
    fn max_input_size(&self) -> Option<usize> {
        Some(self.max_size)
    }

    fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        self.pending_input.try_extend_from_slice(data)?;
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<Vec<u8>, Error> {
        let key = parse_key(&self.key)?;
        let ciphertext = &self.pending_input;
        if ciphertext.len() > self.max_size {
            return Err(km_err!(
                InvalidArgument,
                "ciphertext representative out of range"
            ));
        }
        let mut ctx = openssl::pkey_ctx::PkeyCtx::new(&key)
            .map_err(|e| km_err!(UnknownError, "RSA decrypt ctx: {e:?}"))?;
        ctx.decrypt_init()
            .map_err(|e| km_err!(UnknownError, "RSA decrypt init: {e:?}"))?;
        match self.mode {
            // 原始 RSA：m = c^d mod n，按模长左侧补零输出。c >= n 由 OpenSSL 拒。
            DecryptionMode::NoPadding => ctx
                .set_rsa_padding(Padding::NONE)
                .map_err(|e| km_err!(UnknownError, "RSA padding: {e:?}"))?,
            DecryptionMode::Pkcs1_1_5Padding => ctx
                .set_rsa_padding(Padding::PKCS1)
                .map_err(|e| km_err!(UnknownError, "RSA padding: {e:?}"))?,
            DecryptionMode::OaepPadding {
                msg_digest,
                mgf_digest,
            } => {
                ctx.set_rsa_padding(Padding::PKCS1_OAEP)
                    .map_err(|e| km_err!(UnknownError, "RSA padding: {e:?}"))?;
                ctx.set_rsa_oaep_md(md_ref(msg_digest)?)
                    .map_err(|e| km_err!(UnknownError, "RSA OAEP md: {e:?}"))?;
                ctx.set_rsa_mgf1_md(md_ref(mgf_digest)?)
                    .map_err(|e| km_err!(UnknownError, "RSA MGF1 md: {e:?}"))?;
            }
        }
        let mut out = Vec::new();
        ctx.decrypt_to_vec(ciphertext, &mut out)
            .map_err(|e| km_err!(VerificationFailed, "RSA decrypt failed: {e:?}"))?;
        Ok(out)
    }
}

/// RSA 签名操作：摘要签名（PKCS#1 / PSS）与裸签名（NoPadding / DIGEST=NONE）共用。
pub struct OmmegaRsaSignOperation {
    key: crypto::rsa::Key,
    mode: SignMode,
    pending_input: Vec<u8>,
    max_size: Option<usize>,
}

impl crypto::AccumulatingOperation for OmmegaRsaSignOperation {
    fn max_input_size(&self) -> Option<usize> {
        self.max_size
    }

    fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        self.pending_input.try_extend_from_slice(data)?;
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<Vec<u8>, Error> {
        let key = parse_key(&self.key)?;
        let mut ctx = openssl::pkey_ctx::PkeyCtx::new(&key)
            .map_err(|e| km_err!(UnknownError, "RSA sign ctx: {e:?}"))?;
        ctx.sign_init()
            .map_err(|e| km_err!(UnknownError, "RSA sign init: {e:?}"))?;

        // AOSP 的 `SignMode::Pkcs1_1_5Padding(digest)` / `PssPadding(digest)` 收的是
        // **消息本体**，由实现自己摘要（BoringSSL 的 `EVP_DigestSign` 就是这样，旧
        // RustCrypto 实现也如此）。`PkeyCtx::sign` 要的是已算好的摘要，所以这里先
        // 按请求的摘要哈希一遍，再带 `set_signature_md` 签摘要。
        let data: Vec<u8> = match self.mode {
            SignMode::NoPadding => {
                ctx.set_rsa_padding(Padding::NONE)
                    .map_err(|e| km_err!(UnknownError, "RSA padding: {e:?}"))?;
                zero_pad_left(&self.pending_input, self.key.size())?
            }
            SignMode::Pkcs1_1_5Padding(Digest::None) => {
                ctx.set_rsa_padding(Padding::PKCS1)
                    .map_err(|e| km_err!(UnknownError, "RSA padding: {e:?}"))?;
                try_to_vec(&self.pending_input)?
            }
            SignMode::Pkcs1_1_5Padding(digest) => {
                ctx.set_rsa_padding(Padding::PKCS1)
                    .map_err(|e| km_err!(UnknownError, "RSA padding: {e:?}"))?;
                ctx.set_signature_md(md_ref(digest)?)
                    .map_err(|e| km_err!(UnknownError, "RSA signature md: {e:?}"))?;
                hash_with(digest, &self.pending_input)?
            }
            SignMode::PssPadding(digest) => {
                ctx.set_rsa_padding(Padding::PKCS1_PSS)
                    .map_err(|e| km_err!(UnknownError, "RSA padding: {e:?}"))?;
                let md = md_ref(digest)?;
                ctx.set_signature_md(md)
                    .map_err(|e| km_err!(UnknownError, "RSA signature md: {e:?}"))?;
                ctx.set_rsa_mgf1_md(md)
                    .map_err(|e| km_err!(UnknownError, "RSA MGF1 md: {e:?}"))?;
                hash_with(digest, &self.pending_input)?
            }
        };

        let mut sig = Vec::new();
        ctx.sign_to_vec(&data, &mut sig)
            .map_err(|e| km_err!(UnknownError, "RSA sign failed: {e:?}"))?;
        Ok(sig)
    }
}

fn zero_pad_left(data: &[u8], len: usize) -> Result<Vec<u8>, Error> {
    if data.len() > len {
        return Err(km_err!(InvalidInputLength, "input longer than the key"));
    }
    let mut dest = vec_try![0; len]?;
    let padding_len = len - data.len();
    dest[padding_len..].copy_from_slice(data);
    Ok(dest)
}

#[cfg(test)]
mod digest_tests {
    use super::*;

    fn rsa_key() -> (PKey<Private>, crypto::rsa::Key) {
        let pkey = generate_rsa(2048, 65537).expect("keygen");
        let der = pkey
            .rsa()
            .and_then(|r| r.private_key_to_der())
            .expect("pkcs1 der");
        (pkey, crypto::rsa::Key(der))
    }

    /// PKCS#1 的 DigestInfo 前缀得跟请求的摘要一致；写死 SHA-256 的话
    /// SHA-384 的签名用同样算法验不过。输入是消息本体，由实现自己摘要。
    #[test]
    fn pkcs1_sign_follows_the_requested_digest() {
        let (pkey, key) = rsa_key();
        let message = b"ommega rsa digest check";

        let mut op = crypto::Rsa::begin_sign(
            &OmmegaRsa::default(),
            key.into(),
            SignMode::Pkcs1_1_5Padding(Digest::Sha384),
        )
        .expect("begin sign");
        op.update(message).expect("update");
        let sig = op.finish().expect("finish");

        let mut verifier =
            openssl::sign::Verifier::new(openssl::hash::MessageDigest::sha384(), &pkey)
                .expect("verifier");
        assert!(
            verifier.verify_oneshot(&sig, message).unwrap_or(false),
            "SHA384withRSA 验签失败"
        );
    }

    /// PSS 的盐长度跟着摘要走，换摘要也要能验过。输入同样是消息本体。
    #[test]
    fn pss_sign_follows_the_requested_digest() {
        let (pkey, key) = rsa_key();
        let message = b"ommega rsa pss check";

        let mut op = crypto::Rsa::begin_sign(
            &OmmegaRsa::default(),
            key.into(),
            SignMode::PssPadding(Digest::Sha1),
        )
        .expect("begin sign");
        op.update(message).expect("update");
        let sig = op.finish().expect("finish");

        let mut verifier =
            openssl::sign::Verifier::new(openssl::hash::MessageDigest::sha1(), &pkey)
                .expect("verifier");
        verifier
            .set_rsa_padding(Padding::PKCS1_PSS)
            .expect("padding");
        assert!(
            verifier.verify_oneshot(&sig, message).unwrap_or(false),
            "SHA1withRSA/PSS 验签失败"
        );
    }

    /// AOSP 的 `SignMode` 收的是**消息本体**，长度可以远大于摘要 —— 证书 TBS 就有
    /// 几百字节。实现必须自己哈希，也不能按模长限制输入长度；否则 generateKey 的
    /// 自签证书会直接报 `invalid digest length` / `too much input`。
    #[test]
    fn digest_sign_hashes_long_messages_like_aosp() {
        let (pkey, key) = rsa_key();
        let message = vec![0x5au8; 700];
        let md = openssl::hash::MessageDigest::sha256();
        for mode in [
            SignMode::Pkcs1_1_5Padding(Digest::Sha256),
            SignMode::PssPadding(Digest::Sha256),
        ] {
            let mut op =
                crypto::Rsa::begin_sign(&OmmegaRsa::default(), key.clone().into(), mode).unwrap();
            assert!(
                op.max_input_size().is_none(),
                "摘要模式的输入长度不能被模长限制: {mode:?}"
            );
            op.update(&message).unwrap();
            let sig = op.finish().unwrap();

            let mut verifier = openssl::sign::Verifier::new(md, &pkey).unwrap();
            if matches!(mode, SignMode::PssPadding(_)) {
                verifier
                    .set_rsa_padding(openssl::rsa::Padding::PKCS1_PSS)
                    .unwrap();
            }
            assert!(
                verifier.verify_oneshot(&sig, &message).unwrap_or(false),
                "长消息签名验不过: {mode:?}"
            );
        }
    }

    /// 不合法的指数要被拒（在生成之前就该挡掉，不用等到 OpenSSL）。
    #[test]
    fn bad_exponents_are_rejected() {
        let mut rng = kmr_common::crypto::NoOpRng;
        let even = crypto::Rsa::generate_key(
            &OmmegaRsa::default(),
            &mut rng,
            KeySizeInBits(2048),
            RsaExponent(4),
            &[],
        );
        assert!(even.is_err(), "偶数指数必须被拒");
        let too_small = crypto::Rsa::generate_key(
            &OmmegaRsa::default(),
            &mut rng,
            KeySizeInBits(2048),
            RsaExponent(1),
            &[],
        );
        assert!(too_small.is_err(), "指数小于 3 必须被拒");
    }
}

/// KmProbe 那几项的回归点（NONEwithRSA 填充、NoPadding 越界）。
#[cfg(test)]
mod undigest_padding_tests {
    use super::*;
    use crypto::AccumulatingOperation as _;

    fn rsa_key() -> crypto::rsa::Key {
        let pkey = generate_rsa(2048, 65537).unwrap();
        let der = pkey.rsa().and_then(|r| r.private_key_to_der()).unwrap();
        crypto::rsa::Key(der)
    }

    /// `NONEwithRSA`：签名必须是 PKCS#1 v1.5 type-1 填充后的模幂，
    /// 把签名解回 EM 就能看到 `00 01 FF…FF 00 || M`。
    #[test]
    fn nonewithrsa_applies_pkcs1_type1_padding() {
        let key = rsa_key();
        let msg = b"kmprobe-nonewithrsa-0123456789abcdef";
        let mut op = crypto::Rsa::begin_sign(
            &OmmegaRsa::default(),
            key.clone().into(),
            SignMode::Pkcs1_1_5Padding(Digest::None),
        )
        .unwrap();
        op.update(msg).unwrap();
        let sig = op.finish().unwrap();

        // 用公钥把签名解回 EM：s^e mod n。
        let pkey = parse_key(&key).unwrap();
        let rsa = pkey.rsa().unwrap();
        let mut ctx = openssl::bn::BigNumContext::new().unwrap();
        let mut em_bn = openssl::bn::BigNum::new().unwrap();
        em_bn
            .mod_exp(
                &openssl::bn::BigNum::from_slice(&sig).unwrap(),
                rsa.e(),
                rsa.n(),
                &mut ctx,
            )
            .unwrap();
        let mut em = em_bn.to_vec();
        let k = key.size();
        if em.len() < k {
            let mut v = vec![0u8; k - em.len()];
            v.extend_from_slice(&em);
            em = v;
        }

        assert_eq!(em[0], 0x00, "EM 首字节固定 0");
        assert_eq!(em[1], 0x01, "type 1 填充块");
        let ff_count = em[2..].iter().take_while(|b| **b == 0xff).count();
        assert!(ff_count >= 8, "FF 至少 8 字节，实际 {ff_count}");
        assert_eq!(em[2 + ff_count], 0x00, "填充结束的 0 分隔符");
        assert_eq!(&em[2 + ff_count + 1..], msg, "后面是消息本体");
    }

    /// `NoPadding` 解密：输入超过一个模长必须被拒。
    #[test]
    fn nopadding_decrypt_rejects_oversized_input() {
        let key = rsa_key();
        let k = key.size();
        let mut op = OmmegaRsaDecryptOperation {
            key,
            mode: DecryptionMode::NoPadding,
            pending_input: Vec::new(),
            max_size: k,
        };
        crypto::AccumulatingOperation::update(&mut op, &vec![0u8; k + 1]).unwrap();
        let err = Box::new(op).finish().expect_err("超长输入必须被拒");
        assert!(
            format!("{err:?}").contains("out of range"),
            "错误内容不对: {err:?}"
        );
    }
}
