// Copyright 2023, The Android Open Source Project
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

//! SHA-256 backed by OpenSSL.
use kmr_common::{crypto, km_err, Error};

/// [`crypto::Sha256`] implementation (OpenSSL).
pub struct OmmegaSha256;

impl crypto::Sha256 for OmmegaSha256 {
    fn hash(&self, data: &[u8]) -> Result<[u8; 32], Error> {
        let digest = openssl::hash::hash(openssl::hash::MessageDigest::sha256(), data)
            .map_err(|e| km_err!(UnknownError, "sha256: {e:?}"))?;
        let mut out = [0u8; 32];
        if digest.len() != out.len() {
            return Err(km_err!(
                UnknownError,
                "sha256 produced {} bytes",
                digest.len()
            ));
        }
        out.copy_from_slice(&digest);
        Ok(out)
    }
}
