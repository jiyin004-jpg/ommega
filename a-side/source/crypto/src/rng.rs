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

//! Random number generation backed by OpenSSL.
use kmr_common::crypto;

/// [`crypto::Rng`] implementation backed by OpenSSL `RAND_bytes`.
///
/// A unit struct so callers can construct it as `OmmegaRng` directly (matching
/// the original BoringSSL-backed API).
pub struct OmmegaRng;

impl Default for OmmegaRng {
    fn default() -> Self {
        Self
    }
}

impl crypto::Rng for OmmegaRng {
    fn add_entropy(&mut self, _data: &[u8]) {
        // OpenSSL is already seeded from the platform CSPRNG; keep the same
        // no-op behaviour as the BoringSSL-backed implementation.
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        openssl::rand::rand_bytes(dest).expect("OpenSSL RAND_bytes failed");
    }
}
