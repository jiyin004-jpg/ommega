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

//! HMAC backed by OpenSSL.
//!
//! 同时提供 HKDF —— `kmr_common` 里对 `impl<T: Hmac> Hkdf for T` 有默认实现，
//! 所以 HKDF 也跟着走同一条 HMAC 路径。

use kmr_common::{crypto, crypto::OpaqueOr, explicit, km_err, try_to_vec, Error};
use kmr_wire::keymint::Digest;
use openssl::pkey::{PKey, Private};
use std::boxed::Box;
use std::vec::Vec;

/// [`crypto::Hmac`] implementation backed by OpenSSL.
pub struct OmmegaHmac;

impl crypto::Hmac for OmmegaHmac {
    fn begin(
        &self,
        key: OpaqueOr<crypto::hmac::Key>,
        digest: Digest,
    ) -> Result<Box<dyn crypto::AccumulatingOperation>, Error> {
        let key = explicit!(key)?;
        let pkey = PKey::<Private>::hmac(&key.0)
            .map_err(|e| km_err!(UnknownError, "invalid HMAC key: {e:?}"))?;
        Ok(Box::new(OmmegaHmacOperation {
            key: pkey,
            digest: digest_md(digest)?,
            pending: Vec::new(),
        }))
    }
}

/// `Digest` → OpenSSL 的摘要类型。
fn digest_md(digest: Digest) -> Result<openssl::hash::MessageDigest, Error> {
    use openssl::hash::MessageDigest;
    Ok(match digest {
        Digest::Md5 => MessageDigest::md5(),
        Digest::Sha1 => MessageDigest::sha1(),
        Digest::Sha224 => MessageDigest::sha224(),
        Digest::Sha256 => MessageDigest::sha256(),
        Digest::Sha384 => MessageDigest::sha384(),
        Digest::Sha512 => MessageDigest::sha512(),
        d => return Err(km_err!(UnsupportedDigest, "unknown digest {:?}", d)),
    })
}

/// HMAC operation backed by OpenSSL.
pub struct OmmegaHmacOperation {
    key: PKey<Private>,
    digest: openssl::hash::MessageDigest,
    pending: Vec<u8>,
}

impl crypto::AccumulatingOperation for OmmegaHmacOperation {
    fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        self.pending
            .try_reserve(data.len())
            .map_err(|_| km_err!(MemoryAllocationFailed, "HMAC input too large"))?;
        self.pending.extend_from_slice(data);
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<Vec<u8>, Error> {
        let mut signer = openssl::sign::Signer::new(self.digest, &self.key)
            .map_err(|e| km_err!(UnknownError, "HMAC: {e:?}"))?;
        let mac = signer
            .sign_oneshot_to_vec(&self.pending)
            .map_err(|e| km_err!(UnknownError, "HMAC: {e:?}"))?;
        try_to_vec(&mac)
    }
}
