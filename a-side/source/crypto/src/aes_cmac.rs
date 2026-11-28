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

//! AES-CMAC backed by OpenSSL.
use kmr_common::{crypto, crypto::OpaqueOr, explicit, km_err, Error};
use openssl::pkey::{PKey, Private};
use openssl::sign::Signer;
use std::boxed::Box;
use std::vec::Vec;

/// [`crypto::AesCmac`] implementation backed by OpenSSL.
pub struct OmmegaAesCmac;

impl crypto::AesCmac for OmmegaAesCmac {
    fn begin(
        &self,
        key: OpaqueOr<crypto::aes::Key>,
    ) -> Result<Box<dyn crypto::AccumulatingOperation>, Error> {
        let key = explicit!(key)?;
        // AES-CMAC 在 OpenSSL 里是 `EVP_PKEY_CMAC`：密钥要连同所用的 AES cipher 一起
        // 造出来，签名时摘要用 `null`。
        let (cipher, raw): (openssl::symm::Cipher, &[u8]) = match &key {
            crypto::aes::Key::Aes128(k) => (openssl::symm::Cipher::aes_128_cbc(), &k[..]),
            crypto::aes::Key::Aes192(k) => (openssl::symm::Cipher::aes_192_cbc(), &k[..]),
            crypto::aes::Key::Aes256(k) => (openssl::symm::Cipher::aes_256_cbc(), &k[..]),
        };
        let pkey = PKey::<Private>::cmac(&cipher, raw)
            .map_err(|e| km_err!(UnknownError, "invalid AES-CMAC key: {e:?}"))?;
        Ok(Box::new(OmmegaAesCmacOperation {
            key: pkey,
            pending: Vec::new(),
        }))
    }
}

/// AES-CMAC operation backed by OpenSSL.
pub struct OmmegaAesCmacOperation {
    key: PKey<Private>,
    pending: Vec<u8>,
}

impl crypto::AccumulatingOperation for OmmegaAesCmacOperation {
    fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        self.pending
            .try_reserve(data.len())
            .map_err(|_| km_err!(MemoryAllocationFailed, "CMAC input too large"))?;
        self.pending.extend_from_slice(data);
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<Vec<u8>, Error> {
        let mut signer = Signer::new(openssl::hash::MessageDigest::null(), &self.key)
            .map_err(|e| km_err!(UnknownError, "AES-CMAC: {e:?}"))?;
        let out = signer
            .sign_oneshot_to_vec(&self.pending)
            .map_err(|e| km_err!(BoringSslError, "AES-CMAC failed: {e:?}"))?;
        if out.len() != crypto::aes::BLOCK_SIZE {
            return Err(km_err!(
                BoringSslError,
                "unexpected CMAC output size of {}",
                out.len()
            ));
        }
        Ok(out)
    }
}
