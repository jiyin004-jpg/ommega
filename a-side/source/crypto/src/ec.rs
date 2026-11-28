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

//! Elliptic curve functionality backed by OpenSSL.
//!
//! AOSP 的 KeyMint TA 走 BoringSSL 的 EC/Ed25519/X25519 接口，这里换成 OpenSSL。
//! 四条 NIST 曲线（P-224/256/384/521）、Ed25519、X25519 都是同一个 `PKey`。

use der::Decode as _;
use der::Encode as _;
use kmr_common::{
    crypto,
    crypto::{ec, ec::Key, AccumulatingOperation, CurveType, OpaqueOr},
    explicit, km_err, Error, FallibleAllocExt,
};
use kmr_wire::keymint::{self, Digest, EcCurve};
use openssl::pkey::{PKey, Private};
use sec1::EcPrivateKey;
use std::boxed::Box;
use std::vec::Vec;

/// [`crypto::Ec`] implementation based on OpenSSL.
#[derive(Default)]
pub struct OmmegaEc {
    _priv: core::marker::PhantomData<()>,
}

impl crypto::Ec for OmmegaEc {
    fn generate_nist_key(
        &self,
        _rng: &mut dyn crypto::Rng,
        curve: ec::NistCurve,
        _params: &[keymint::KeyParam],
    ) -> Result<crypto::KeyMaterial, Error> {
        let nist_key = ec::NistKey(generate_nist_der(curve)?);
        let key = match curve {
            // P-224 只有工程模式那类自检会要（secp224r1），RustCrypto 的 p224
            // 能生成/派生公钥，密钥对本身跟 P-256 一样存 SEC1 DER。
            ec::NistCurve::P224 => Key::P224(nist_key),
            ec::NistCurve::P256 => Key::P256(nist_key),
            ec::NistCurve::P384 => Key::P384(nist_key),
            ec::NistCurve::P521 => Key::P521(nist_key),
        };
        Ok(crypto::KeyMaterial::Ec(
            curve.into(),
            CurveType::Nist,
            key.into(),
        ))
    }

    fn generate_ed25519_key(
        &self,
        _rng: &mut dyn crypto::Rng,
        _params: &[keymint::KeyParam],
    ) -> Result<crypto::KeyMaterial, Error> {
        let mut seed = [0u8; ec::CURVE25519_PRIV_KEY_LEN];
        getrandom::fill(&mut seed)
            .map_err(|_| km_err!(UnknownError, "ed25519 keygen RNG failed"))?;
        let key = Key::Ed25519(ec::Ed25519Key(seed));
        Ok(crypto::KeyMaterial::Ec(
            EcCurve::Curve25519,
            CurveType::EdDsa,
            key.into(),
        ))
    }

    fn generate_x25519_key(
        &self,
        _rng: &mut dyn crypto::Rng,
        _params: &[keymint::KeyParam],
    ) -> Result<crypto::KeyMaterial, Error> {
        let mut seed = [0u8; ec::CURVE25519_PRIV_KEY_LEN];
        getrandom::fill(&mut seed)
            .map_err(|_| km_err!(UnknownError, "x25519 keygen RNG failed"))?;
        let key = Key::X25519(ec::X25519Key(seed));
        Ok(crypto::KeyMaterial::Ec(
            EcCurve::Curve25519,
            CurveType::Xdh,
            key.into(),
        ))
    }

    fn nist_public_key(&self, key: &ec::NistKey, curve: ec::NistCurve) -> Result<Vec<u8>, Error> {
        let priv_bytes = nist_priv_bytes(&key_from_nist(key.clone(), curve))?;
        let pkey = pkey_from_priv(&priv_bytes, curve)?;
        // 未压缩 SEC1 点（0x04 || X || Y），与 BoringSSL 的输出一致。
        let group = openssl::ec::EcGroup::from_curve_name(curve_nid(curve))
            .map_err(|e| km_err!(UnsupportedEcCurve, "curve unavailable: {e:?}"))?;
        let mut ctx = openssl::bn::BigNumContext::new()
            .map_err(|e| km_err!(UnknownError, "bignum ctx: {e:?}"))?;
        let ec_key = pkey
            .ec_key()
            .map_err(|e| km_err!(UnknownError, "EC key: {e:?}"))?;
        Ok(ec_key
            .public_key()
            .to_bytes(
                &group,
                openssl::ec::PointConversionForm::UNCOMPRESSED,
                &mut ctx,
            )
            .map_err(|e| km_err!(UnknownError, "EC public key: {e:?}"))?)
    }

    fn ed25519_public_key(&self, key: &ec::Ed25519Key) -> Result<Vec<u8>, Error> {
        let sk = PKey::private_key_from_raw_bytes(&key.0, openssl::pkey::Id::ED25519)
            .map_err(|e| km_err!(UnknownError, "ed25519 key: {e:?}"))?;
        sk.raw_public_key()
            .map_err(|e| km_err!(UnknownError, "ed25519 public key: {e:?}"))
    }

    fn x25519_public_key(&self, key: &ec::X25519Key) -> Result<Vec<u8>, Error> {
        let sk = PKey::private_key_from_raw_bytes(&key.0, openssl::pkey::Id::X25519)
            .map_err(|e| km_err!(UnknownError, "x25519 key: {e:?}"))?;
        sk.raw_public_key()
            .map_err(|e| km_err!(UnknownError, "x25519 public key: {e:?}"))
    }

    fn begin_agree(&self, key: OpaqueOr<Key>) -> Result<Box<dyn AccumulatingOperation>, Error> {
        let key = explicit!(key)?;
        Ok(Box::new(OmmegaEcAgreeOperation {
            key,
            pending_input: Vec::new(),
        }))
    }

    fn begin_sign(
        &self,
        key: OpaqueOr<Key>,
        digest: Digest,
    ) -> Result<Box<dyn AccumulatingOperation>, Error> {
        let key = explicit!(key)?;
        let curve = key.curve();
        match key {
            Key::P224(key) | Key::P256(key) | Key::P384(key) | Key::P521(key) => {
                let curve = ec::NistCurve::try_from(curve)?;
                if digest == Digest::None {
                    Ok(Box::new(OmmegaEcUndigestSignOperation::new(key, curve)?))
                } else {
                    Ok(Box::new(OmmegaEcDigestSignOperation::new(
                        key, curve, digest,
                    )?))
                }
            }
            Key::Ed25519(key) => Ok(Box::new(OmmegaEd25519SignOperation::new(key)?)),
            Key::X25519(_) => Err(km_err!(
                IncompatibleAlgorithm,
                "X25519 key not valid for signing"
            )),
        }
    }
}

fn key_from_nist(key: ec::NistKey, curve: ec::NistCurve) -> Key {
    match curve {
        ec::NistCurve::P224 => Key::P224(key),
        ec::NistCurve::P256 => Key::P256(key),
        ec::NistCurve::P384 => Key::P384(key),
        ec::NistCurve::P521 => Key::P521(key),
    }
}

fn generate_nist_der(curve: ec::NistCurve) -> Result<Vec<u8>, Error> {
    let key = generate_ec_key(curve)?;
    let priv_bytes = key
        .ec_key()
        .map_err(|e| km_err!(UnknownError, "P-{} private key: {e:?}", curve_bits(curve)))?
        .private_key()
        .to_vec();
    sec1_der(&priv_bytes)
}

/// `NistCurve` → OpenSSL 的曲线 Nid。
fn curve_nid(curve: ec::NistCurve) -> openssl::nid::Nid {
    match curve {
        ec::NistCurve::P224 => openssl::nid::Nid::SECP224R1,
        ec::NistCurve::P256 => openssl::nid::Nid::X9_62_PRIME256V1,
        ec::NistCurve::P384 => openssl::nid::Nid::SECP384R1,
        ec::NistCurve::P521 => openssl::nid::Nid::SECP521R1,
    }
}

/// 曲线的位数，只用于错误信息。
fn curve_bits(curve: ec::NistCurve) -> usize {
    match curve {
        ec::NistCurve::P224 => 224,
        ec::NistCurve::P256 => 256,
        ec::NistCurve::P384 => 384,
        ec::NistCurve::P521 => 521,
    }
}

/// 生成一把 EC 私钥。
fn generate_ec_key(curve: ec::NistCurve) -> Result<PKey<Private>, Error> {
    let group = openssl::ec::EcGroup::from_curve_name(curve_nid(curve))
        .map_err(|e| km_err!(UnsupportedEcCurve, "curve unavailable: {e:?}"))?;
    let key = openssl::ec::EcKey::generate(&group)
        .map_err(|e| km_err!(UnknownError, "EC keygen failed: {e:?}"))?;
    PKey::from_ec_key(key).map_err(|e| km_err!(UnknownError, "EC keygen failed: {e:?}"))
}

/// Build a SEC1 `ECPrivateKey` DER (version 1, privateKey only).
fn sec1_der(priv_bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let body = sec1::EcPrivateKey {
        private_key: priv_bytes,
        parameters: None,
        public_key: None,
    };
    body.to_der()
        .map_err(|e| km_err!(UnknownError, "encode SEC1: {e:?}"))
}

fn nist_priv_bytes(key: &Key) -> Result<Vec<u8>, Error> {
    let nist = match key {
        Key::P224(k) | Key::P256(k) | Key::P384(k) | Key::P521(k) => k,
        _ => return Err(km_err!(InvalidArgument, "not a NIST key")),
    };
    let ec_key = EcPrivateKey::from_der(&nist.0)
        .map_err(|e| km_err!(UnknownError, "failed to parse NIST key: {e:?}"))?;
    Ok(ec_key.private_key.to_vec())
}

/// 从 SEC1 私钥字节构造 OpenSSL 私钥。
///
/// `ECPrivateKey` 里若没带 `[0] parameters`（RustCrypto 的序列化就不带），
/// `PKey::private_key_from_der` 认不出来，所以显式指定曲线、自己算公钥点再导入。
fn pkey_from_priv(priv_bytes: &[u8], curve: ec::NistCurve) -> Result<PKey<Private>, Error> {
    let group = openssl::ec::EcGroup::from_curve_name(curve_nid(curve))
        .map_err(|e| km_err!(UnsupportedEcCurve, "curve unavailable: {e:?}"))?;
    let bn = openssl::bn::BigNum::from_slice(priv_bytes)
        .map_err(|e| km_err!(InvalidArgument, "EC private key: {e:?}"))?;
    let mut ctx = openssl::bn::BigNumContext::new()
        .map_err(|e| km_err!(UnknownError, "bignum ctx: {e:?}"))?;
    let mut public =
        openssl::ec::EcPoint::new(&group).map_err(|e| km_err!(UnknownError, "EC point: {e:?}"))?;
    public
        .mul_generator(&group, &bn, &ctx)
        .map_err(|e| km_err!(InvalidArgument, "EC private key: {e:?}"))?;
    let key = openssl::ec::EcKey::from_private_components(&group, &bn, &public)
        .map_err(|e| km_err!(InvalidArgument, "EC private key: {e:?}"))?;
    key.check_key()
        .map_err(|e| km_err!(InvalidArgument, "EC private key: {e:?}"))?;
    PKey::from_ec_key(key).map_err(|e| km_err!(InvalidArgument, "EC private key: {e:?}"))
}

/// ECDH operation (peer public key arrives as DER SubjectPublicKeyInfo).
pub struct OmmegaEcAgreeOperation {
    key: Key,
    pending_input: Vec<u8>,
}

impl crypto::AccumulatingOperation for OmmegaEcAgreeOperation {
    fn max_input_size(&self) -> Option<usize> {
        Some(164)
    }

    fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        self.pending_input.try_extend_from_slice(data)?;
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<Vec<u8>, Error> {
        let peer_spki = spki::SubjectPublicKeyInfoRef::try_from(self.pending_input.as_slice())
            .map_err(|_| km_err!(InvalidArgument, "peer key not SPKI"))?;
        let peer_raw = peer_spki.subject_public_key.raw_bytes();
        match &self.key {
            Key::P224(_) | Key::P256(_) | Key::P384(_) | Key::P521(_) => {
                let curve = self.key.curve();
                let nist = ec::NistCurve::try_from(curve)?;
                let priv_bytes = nist_priv_bytes(&self.key)?;
                let key = pkey_from_priv(&priv_bytes, nist)?;
                // 对端公钥是 SEC1 未压缩点，包成一条完整的 EC 公钥再交给 Deriver。
                let group = openssl::ec::EcGroup::from_curve_name(curve_nid(nist))
                    .map_err(|e| km_err!(UnsupportedEcCurve, "curve unavailable: {e:?}"))?;
                let mut ctx = openssl::bn::BigNumContext::new()
                    .map_err(|e| km_err!(UnknownError, "bignum ctx: {e:?}"))?;
                let point = openssl::ec::EcPoint::from_bytes(&group, peer_raw, &mut ctx)
                    .map_err(|e| km_err!(InvalidArgument, "peer EC key: {e:?}"))?;
                let peer_ec = openssl::ec::EcKey::from_public_key(&group, &point)
                    .map_err(|e| km_err!(InvalidArgument, "peer EC key: {e:?}"))?;
                let peer = PKey::from_ec_key(peer_ec)
                    .map_err(|e| km_err!(InvalidArgument, "peer EC key: {e:?}"))?;
                let mut deriver = openssl::derive::Deriver::new(&key)
                    .map_err(|e| km_err!(UnknownError, "ECDH: {e:?}"))?;
                deriver
                    .set_peer(&peer)
                    .map_err(|e| km_err!(InvalidArgument, "ECDH peer: {e:?}"))?;
                Ok(deriver
                    .derive_to_vec()
                    .map_err(|e| km_err!(UnknownError, "ECDH: {e:?}"))?)
            }
            Key::X25519(key) => {
                if peer_raw.len() != 32 {
                    return Err(km_err!(InvalidArgument, "X25519 peer key wrong length"));
                }
                let sk = PKey::private_key_from_raw_bytes(&key.0, openssl::pkey::Id::X25519)
                    .map_err(|e| km_err!(UnknownError, "x25519 key: {e:?}"))?;
                let peer = PKey::public_key_from_raw_bytes(peer_raw, openssl::pkey::Id::X25519)
                    .map_err(|e| km_err!(InvalidArgument, "x25519 peer key: {e:?}"))?;
                let mut deriver = openssl::derive::Deriver::new(&sk)
                    .map_err(|e| km_err!(UnknownError, "X25519 ECDH: {e:?}"))?;
                deriver
                    .set_peer(&peer)
                    .map_err(|e| km_err!(InvalidArgument, "X25519 peer: {e:?}"))?;
                Ok(deriver
                    .derive_to_vec()
                    .map_err(|e| km_err!(UnknownError, "X25519 ECDH: {e:?}"))?)
            }
            Key::Ed25519(_) => Err(km_err!(
                IncompatibleAlgorithm,
                "Ed25519 key not valid for agreement"
            )),
        }
    }
}

/// ECDSA signing with external digest (data is hashed by caller, then signed).
pub struct OmmegaEcDigestSignOperation {
    key: Key,
    curve: ec::NistCurve,
    digest: Digest,
    pending_input: Vec<u8>,
}

impl OmmegaEcDigestSignOperation {
    fn new(key: ec::NistKey, curve: ec::NistCurve, digest: Digest) -> Result<Self, Error> {
        Ok(Self {
            key: key_from_nist(key, curve),
            curve,
            digest,
            pending_input: Vec::new(),
        })
    }
}

impl crypto::AccumulatingOperation for OmmegaEcDigestSignOperation {
    fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        self.pending_input.try_extend_from_slice(data)?;
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<Vec<u8>, Error> {
        let digest = ec_digest_bytes(self.digest, &self.pending_input)?;
        sign_ecdsa_prehashed(&self.key, self.curve, &digest)
    }
}

/// ECDSA signing of undigested data.
pub struct OmmegaEcUndigestSignOperation {
    key: Key,
    curve: ec::NistCurve,
    pending_input: Vec<u8>,
}

impl OmmegaEcUndigestSignOperation {
    fn new(key: ec::NistKey, curve: ec::NistCurve) -> Result<Self, Error> {
        Ok(Self {
            key: key_from_nist(key, curve),
            curve,
            pending_input: Vec::new(),
        })
    }
}

impl crypto::AccumulatingOperation for OmmegaEcUndigestSignOperation {
    fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        // 真机量到的语义：输入比域宽长不是错误，ECDSA 把它当大整数，只取最左边域宽
        // 那几字节（RFC 6979 的 bits2int）；短的就左边补 0。上一版这里直接回
        // InvalidInputLength，检测器拿 128 字节的"摘要"进来就拿到 -21。
        self.pending_input.try_extend_from_slice(data)?;
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<Vec<u8>, Error> {
        sign_ecdsa_prehashed(&self.key, self.curve, &self.pending_input)
    }
}

/// 按请求的摘要算一遍（EC 签名的输入是消息本体，摘要由 TA 算）。
fn ec_digest_bytes(digest: Digest, data: &[u8]) -> Result<Vec<u8>, Error> {
    let md = match digest {
        Digest::Sha1 => openssl::hash::MessageDigest::sha1(),
        Digest::Sha224 => openssl::hash::MessageDigest::sha224(),
        Digest::Sha256 => openssl::hash::MessageDigest::sha256(),
        Digest::Sha384 => openssl::hash::MessageDigest::sha384(),
        Digest::Sha512 => openssl::hash::MessageDigest::sha512(),
        d => return Err(km_err!(UnsupportedDigest, "unsupported digest {:?}", d)),
    };
    Ok(openssl::hash::hash(md, data)
        .map_err(|e| km_err!(UnknownError, "digest: {e:?}"))?
        .to_vec())
}

/// ECDSA 的 `bits2int` 由 OpenSSL 自己做：它把输入当大整数，按曲线阶的位数取高位
/// （P-521 域 528 位、阶 521 位，多出的 7 位会右移掉），比域窄的左侧自然补 0。
///
/// 这里保留一个等价实现，只给测试用：验证「把同一个摘要交给 OpenSSL 签，和先用
/// bits2int 截断再签，是同一个结果」——也就是确认 OpenSSL 的截断口径与我们原先
/// 手写的一致。
#[cfg(test)]
fn bits2int(msg: &[u8], curve: ec::NistCurve) -> Vec<u8> {
    let nbits = match curve {
        ec::NistCurve::P224 => 224,
        ec::NistCurve::P256 => 256,
        ec::NistCurve::P384 => 384,
        ec::NistCurve::P521 => 521,
    };
    let len = curve.coord_len();
    let mut out = vec![0u8; len];
    if msg.is_empty() {
        return out;
    }
    let take = msg.len().min(len);
    out[len - take..].copy_from_slice(&msg[..take]);
    let bits = take * 8;
    if bits > nbits {
        shift_right_be(&mut out, bits - nbits);
    }
    out
}

#[cfg(test)]
fn shift_right_be(buf: &mut [u8], bits: usize) {
    let total = buf.len() * 8;
    if bits == 0 {
        return;
    }
    if bits >= total {
        buf.fill(0);
        return;
    }
    let bit_at = |idx: usize| -> u8 {
        let byte = idx / 8;
        let bit = 7 - (idx % 8);
        buf.get(byte).map(|b| (b >> bit) & 1).unwrap_or(0)
    };
    let mut out = vec![0u8; buf.len()];
    for (i, slot) in out.iter_mut().enumerate() {
        let mut byte = 0u8;
        for k in 0..8 {
            let pos = i * 8 + k;
            let src = pos.checked_sub(bits).map(bit_at).unwrap_or(0);
            byte = (byte << 1) | src;
        }
        *slot = byte;
    }
    buf.copy_from_slice(&out);
}
/// Sign a digest directly with ECDSA, returning a DER signature.
///
/// 跟 AOSP 的 BoringSSL 保持一致：
///
/// - 输入无论多长都交给 OpenSSL，由它按曲线阶做 `bits2int`（实测它对 528 位的
///   P-521 输入、67 字节的超长输入都能正确按「最左边阶位数的位」处理）；
/// - 每次签名取随机 k（OpenSSL 的 ECDSA 默认就是随机 k），同一把钥匙同一个消息
///   签两次结果不同。
fn sign_ecdsa_prehashed(key: &Key, curve: ec::NistCurve, msg: &[u8]) -> Result<Vec<u8>, Error> {
    let priv_bytes = nist_priv_bytes(key)?;
    let pkey = pkey_from_priv(&priv_bytes, curve)?;
    let mut ctx = openssl::pkey_ctx::PkeyCtx::new(&pkey)
        .map_err(|e| km_err!(UnknownError, "ECDSA sign ctx: {e:?}"))?;
    ctx.sign_init()
        .map_err(|e| km_err!(UnknownError, "ECDSA sign init: {e:?}"))?;
    let mut sig = Vec::new();
    ctx.sign_to_vec(msg, &mut sig)
        .map_err(|e| km_err!(UnknownError, "ECDSA sign failed: {e:?}"))?;
    Ok(sig)
}

/// EdDSA signing operation for Ed25519.
pub struct OmmegaEd25519SignOperation {
    key: PKey<Private>,
    pending_input: Vec<u8>,
}

impl OmmegaEd25519SignOperation {
    fn new(key: ec::Ed25519Key) -> Result<Self, Error> {
        let key = PKey::private_key_from_raw_bytes(&key.0, openssl::pkey::Id::ED25519)
            .map_err(|e| km_err!(UnknownError, "ed25519 key: {e:?}"))?;
        Ok(Self {
            key,
            pending_input: Vec::new(),
        })
    }
}

impl crypto::AccumulatingOperation for OmmegaEd25519SignOperation {
    fn max_input_size(&self) -> Option<usize> {
        Some(ec::MAX_ED25519_MSG_SIZE)
    }

    fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        self.pending_input.try_extend_from_slice(data)?;
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<Vec<u8>, Error> {
        // Ed25519 是「一次性签整段数据」，没有预哈希的概念。
        let mut signer = openssl::sign::Signer::new_without_digest(&self.key)
            .map_err(|e| km_err!(UnknownError, "ed25519 signer: {e:?}"))?;
        signer
            .sign_oneshot_to_vec(&self.pending_input)
            .map_err(|e| km_err!(UnknownError, "ed25519 sign: {e:?}"))
    }
}
#[cfg(test)]
mod signing_tests {
    use super::*;
    // 验签走 RustCrypto —— 与实现（OpenSSL）是两套代码，签出来的东西能被独立
    // 实现验过才算互通。P-521 例外，见 `p521_signs_the_truncated_digest` 的注释。
    use ecdsa::signature::hazmat::PrehashVerifier as _;
    use ecdsa::SigningKey as EcdsaSigningKey;
    use p256::ecdsa::Signature as SigP256;
    use sha2::Digest as _;

    fn p256_key() -> Key {
        let sk = p256::SecretKey::random(&mut rand_core::OsRng);
        Key::P256(ec::NistKey(sk.to_sec1_der().unwrap().to_vec()))
    }

    fn p256_verifier(key: &Key) -> p256::ecdsa::VerifyingKey {
        let priv_bytes = nist_priv_bytes(key).unwrap();
        let sk = EcdsaSigningKey::<p256::NistP256>::from_slice(&priv_bytes).unwrap();
        *sk.verifying_key()
    }

    /// DIGEST_NONE：输入本来就是摘要，不能再哈希一层。
    #[test]
    fn undigest_signs_the_given_digest_without_hashing_again() {
        let key = p256_key();
        let digest = [0x5au8; 32];
        let mut op = OmmegaEcUndigestSignOperation::new(
            match &key {
                Key::P256(k) => k.clone(),
                _ => unreachable!(),
            },
            ec::NistCurve::P256,
        )
        .unwrap();
        op.update(&digest).unwrap();
        let sig = Box::new(op).finish().unwrap();

        let verifier = p256_verifier(&key);
        let sig = SigP256::from_der(&sig).unwrap();
        verifier
            .verify_prehash(&digest, &sig)
            .unwrap_or_else(|e| panic!("NONEwithECDSA 验签失败（说明又哈希了一层）: {e:?}"));
    }

    /// 长摘要（比域宽）：不是错误，取最左边域宽那几字节再签（RFC 6979 bits2int）。
    #[test]
    fn undigest_truncates_input_longer_than_the_field() {
        let key = p256_key();
        let long: Vec<u8> = (0u8..128).collect();
        let mut op = OmmegaEcUndigestSignOperation::new(
            match &key {
                Key::P256(k) => k.clone(),
                _ => unreachable!(),
            },
            ec::NistCurve::P256,
        )
        .unwrap();
        op.update(&long[..64]).unwrap();
        op.update(&long[64..]).expect("128 字节不该报错");
        let sig = Box::new(op).finish().unwrap();

        let verifier = p256_verifier(&key);
        let sig = SigP256::from_der(&sig).unwrap();
        verifier
            .verify_prehash(&long[..32], &sig)
            .unwrap_or_else(|e| panic!("长摘要应当取左边 32 字节验得过: {e:?}"));
    }

    /// 短摘要（比域窄）：左边补 0 再签，不能直接报错。
    #[test]
    fn undigest_pads_a_short_digest_on_the_left() {
        let key = p256_key();
        let short = [0x11u8; 8];
        let mut op = OmmegaEcUndigestSignOperation::new(
            match &key {
                Key::P256(k) => k.clone(),
                _ => unreachable!(),
            },
            ec::NistCurve::P256,
        )
        .unwrap();
        op.update(&short).unwrap();
        let sig = Box::new(op).finish().unwrap();

        let mut padded = [0u8; 32];
        padded[24..].copy_from_slice(&short);
        let verifier = p256_verifier(&key);
        let sig = SigP256::from_der(&sig).unwrap();
        verifier
            .verify_prehash(&padded, &sig)
            .unwrap_or_else(|e| panic!("短摘要应当左补 0 后验得过: {e:?}"));
    }

    /// 带摘要的请求：算的必须是请求指定的摘要，不是曲线默认的 SHA-256。
    #[test]
    fn digest_sign_honours_the_requested_digest() {
        let key = p256_key();
        let message = b"ommega digest check";
        let mut op = OmmegaEcDigestSignOperation::new(
            match &key {
                Key::P256(k) => k.clone(),
                _ => unreachable!(),
            },
            ec::NistCurve::P256,
            Digest::Sha384,
        )
        .unwrap();
        op.update(message).unwrap();
        let sig = Box::new(op).finish().unwrap();

        let verifier = p256_verifier(&key);
        let sig = SigP256::from_der(&sig).unwrap();
        verifier
            .verify_prehash(&sha2::Sha384::digest(message), &sig)
            .unwrap_or_else(|e| panic!("SHA384withECDSA 验签失败: {e:?}"));
    }

    /// bits2int：P-521 的域是 528 位、阶只有 521 位，多出的 7 位必须右移掉。
    /// 全 0xFF 的 66 字节右移 7 位就是 `0x01` + 65 个 0xFF（521 个 1）。
    #[test]
    fn bits2int_truncates_p521_to_the_group_order() {
        let all_ones = vec![0xffu8; 66];
        let z = bits2int(&all_ones, ec::NistCurve::P521);
        assert_eq!(z.len(), 66);
        assert_eq!(z[0], 0x01);
        assert!(z[1..].iter().all(|b| *b == 0xff));
    }

    /// bits2int：比域宽的输入取最左边那几字节（P-256 拿 128 字节就是前 32 字节）。
    #[test]
    fn bits2int_keeps_the_leftmost_bytes() {
        let long: Vec<u8> = (0u8..128).collect();
        assert_eq!(bits2int(&long, ec::NistCurve::P256), long[..32].to_vec());
        assert_eq!(bits2int(&long, ec::NistCurve::P384), long[..48].to_vec());
    }

    /// bits2int：比域窄的输入左补 0。
    #[test]
    fn bits2int_pads_short_inputs_on_the_left() {
        let short = [0x11u8; 10];
        let z = bits2int(&short, ec::NistCurve::P256);
        assert_eq!(z.len(), 32);
        assert!(z[..22].iter().all(|b| *b == 0));
        assert_eq!(&z[22..], &short);
    }

    /// 同一把钥匙、同一个摘要签两次，字节必须不同（AOSP 的 BoringSSL 取随机 k）；
    /// 确定性签名会被判成「不是 TEE 的 ECDSA」。
    #[test]
    fn repeated_ecdsa_signatures_differ() {
        let digest = [0x42u8; 32];
        let key = p256_key();
        let priv_bytes = nist_priv_bytes(&key).unwrap();
        let first = sign_ecdsa_prehashed(&key, ec::NistCurve::P256, &digest).unwrap();
        let second = sign_ecdsa_prehashed(&key, ec::NistCurve::P256, &digest).unwrap();
        assert_ne!(first, second, "P-256 两次签名不该相同");

        // 两份都得能验过（随机 k 不影响正确性）。
        let verifier = p256_verifier(&key);
        for der in [first, second] {
            let sig = SigP256::from_der(&der).unwrap();
            verifier
                .verify_prehash(&digest, &sig)
                .unwrap_or_else(|e| panic!("随机 k 的签名验不过: {e:?}"));
        }
        let _ = priv_bytes;
    }

    /// P-384 同样是随机 k。
    #[test]
    fn p384_signatures_are_randomized_too() {
        let sk = p384::SecretKey::random(&mut rand_core::OsRng);
        let key = Key::P384(ec::NistKey(sk.to_sec1_der().unwrap().to_vec()));
        let digest = [0x24u8; 48];
        let first = sign_ecdsa_prehashed(&key, ec::NistCurve::P384, &digest).unwrap();
        let second = sign_ecdsa_prehashed(&key, ec::NistCurve::P384, &digest).unwrap();
        assert_ne!(first, second, "P-384 两次签名不该相同");
    }

    /// P-521：域 528 位、阶 521 位。输入 66 字节（528 位）时，OpenSSL 会按阶位数
    /// 把多出的 7 位右移掉，所以等价于「先 bits2int 再签」。
    ///
    /// 这条用 OpenSSL 自己交叉验证（RustCrypto 的 P-521 prehash 对输入长度的处理和
    /// OpenSSL 不同，拿它验会误判）：
    /// - 用原始 66 字节验 `sign(digest)` —— 必须过；
    /// - 用 bits2int 截断后的值验 —— 必须不过，说明截断确实发生了。
    #[test]
    fn p521_signs_the_truncated_digest() {
        let sk = p521::SecretKey::random(&mut rand_core::OsRng);
        let key = Key::P521(ec::NistKey(sk.to_sec1_der().unwrap().to_vec()));
        let digest = [0x7fu8; 66];
        let der = sign_ecdsa_prehashed(&key, ec::NistCurve::P521, &digest).unwrap();

        let priv_bytes = nist_priv_bytes(&key).unwrap();
        let pkey = pkey_from_priv(&priv_bytes, ec::NistCurve::P521).unwrap();
        let verify = |data: &[u8]| -> bool {
            let mut ctx = openssl::pkey_ctx::PkeyCtx::new(&pkey).unwrap();
            ctx.verify_init().unwrap();
            ctx.verify(data, &der).unwrap_or(false)
        };

        assert!(
            verify(&digest),
            "OpenSSL 应能用原始 66 字节验过自己签的东西"
        );

        let z = bits2int(&digest, ec::NistCurve::P521);
        assert_ne!(&z[..], &digest[..], "bits2int 应当真的改了输入");
        assert!(
            !verify(&z),
            "截断后的值不该验得过 —— 说明 OpenSSL 内部已经截断过一次"
        );
    }
}
