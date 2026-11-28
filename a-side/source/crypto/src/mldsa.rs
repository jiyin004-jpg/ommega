// Copyright 2025, The Android Open Source Project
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

//! ML-DSA backed by OpenSSL.
//!
//! AOSP 的 KeyMint 走 BoringSSL，这里换成 OpenSSL 3.5+ 的 ML-DSA
//! （`EVP_PKEY_ML_DSA_65/87`）。KeyMint 里存的私钥是 32 字节种子，OpenSSL 的
//! `private_key_from_seed` 正好吃这个形状。
use kmr_common::crypto::{self, mldsa::Key, AccumulatingOperation, MlDsa, OpaqueOr};
use kmr_common::{explicit, km_err, try_to_vec, Error};
use kmr_wire::keymint::MlDsaVariant;
use openssl::pkey::{KeyType, PKey, Private};
use std::boxed::Box;
use std::vec::Vec;

/// [`kmr_common::crypto::MlDsa`] implementation based on OpenSSL.
pub struct OmmegaMlDsa;

/// KeyMint 的变体 → OpenSSL 的 key type。
fn key_type(variant: MlDsaVariant) -> KeyType {
    match variant {
        MlDsaVariant::MlDsa65 => KeyType::ML_DSA_65,
        MlDsaVariant::MlDsa87 => KeyType::ML_DSA_87,
    }
}

/// 32 字节种子 → OpenSSL 私钥。
fn pkey_from_seed(key: &Key) -> Result<PKey<Private>, Error> {
    let seed: [u8; 32] = key
        .private_key_bytes()
        .try_into()
        .map_err(|_| km_err!(InvalidArgument, "ML-DSA seed must be 32 bytes"))?;
    PKey::private_key_from_seed(None, key_type(key.variant()), None, &seed)
        .map_err(|e| km_err!(UnknownError, "ML-DSA key from seed: {e:?}"))
}

impl MlDsa for OmmegaMlDsa {
    fn subject_public_key(&self, key: &OpaqueOr<Key>) -> Result<Vec<u8>, Error> {
        let key = explicit!(key)?;
        let pkey = pkey_from_seed(key)?;
        try_to_vec(
            &pkey
                .raw_public_key()
                .map_err(|e| km_err!(UnknownError, "ML-DSA public key: {e:?}"))?,
        )
    }

    fn begin_sign(&self, key: OpaqueOr<Key>) -> Result<Box<dyn AccumulatingOperation>, Error> {
        let key = explicit!(key)?;
        let pkey = pkey_from_seed(&key)?;
        Ok(Box::new(OmmegaMlDsaSignOperation {
            key: pkey,
            pending: Vec::new(),
        }))
    }
}

/// ML-DSA signing operation based on OpenSSL.
pub struct OmmegaMlDsaSignOperation {
    key: PKey<Private>,
    pending: Vec<u8>,
}

impl AccumulatingOperation for OmmegaMlDsaSignOperation {
    fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        self.pending
            .try_reserve(data.len())
            .map_err(|_| km_err!(MemoryAllocationFailed, "ML-DSA input too large"))?;
        self.pending.extend_from_slice(data);
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<Vec<u8>, Error> {
        // ML-DSA 是「一次性签整段消息」，空 context（与 AOSP 的 keymint 一致）。
        let mut signer = openssl::sign::Signer::new_without_digest(&self.key)
            .map_err(|e| km_err!(UnknownError, "ML-DSA signer: {e:?}"))?;
        let sig = signer
            .sign_oneshot_to_vec(&self.pending)
            .map_err(|e| km_err!(UnknownError, "ML-DSA sign: {e:?}"))?;
        try_to_vec(&sig)
    }
}
