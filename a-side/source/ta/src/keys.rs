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

//! TA functionality related to key generation/import/upgrade.

use crate::device::AuthBoundRoute;
use crate::{cert, device, AttestationChainInfo};
use core::{borrow::Borrow, cmp::Ordering, convert::TryFrom};
use der::{Decode, Encode, Sequence};
use kmr_common::{
    crypto::{self, aes, rsa, KeyMaterial, OpaqueOr},
    der_err, get_bool_tag_value, get_opt_tag_value, get_tag_value, keyblob, km_err, tag,
    try_to_vec, vec_try_with_capacity, Error, ErrorKind, FallibleAllocExt,
};
use kmr_wire::{
    keymint::{
        AttestationKey, Digest, EcCurve, ErrorCode, HardwareAuthenticatorType, KeyCharacteristics,
        KeyCreationResult, KeyFormat, KeyOrigin, KeyParam, KeyPurpose, SecurityLevel,
        UNDEFINED_NOT_AFTER, UNDEFINED_NOT_BEFORE,
    },
    *,
};
use log::{error, warn};
use std::{boxed::Box, collections::btree_map::Entry, string::String, vec::Vec};
use x509_cert::ext::pkix::KeyUsages;

/// Maximum size of an attestation challenge value.
const MAX_ATTESTATION_CHALLENGE_LEN: usize = 128;

/// 本地出证返回前等待的时长。
const LOCAL_ATTEST_DELAY: core::time::Duration = core::time::Duration::from_millis(5);

/// Key generation either completed locally or needs a relay call before the key blob can be built.
pub enum PreparedKeyGeneration {
    Complete(KeyCreationResult),
    Remote(Box<RemoteKeyGeneration>),
}

/// Wrapped-key import either completed locally or needs a relay decrypt before the
/// transport key can be unwrapped.
pub enum PreparedWrappedImport {
    Complete(KeyCreationResult),
    Remote(Box<RemoteWrappedImport>),
}

/// Owns the inputs to the relay decrypt call so KeyMint can release its TA lock while waiting.
pub struct RemoteWrappedImport {
    alias: String,
    algorithm: String,
    wrapped_key_data: Vec<u8>,
    encrypted_transport_key: Vec<u8>,
    masking_key: Vec<u8>,
    device_id: Option<String>,
    password_sid: i64,
    biometric_sid: i64,
}

impl RemoteWrappedImport {
    /// Execute the relay decrypt without accessing the TA.
    pub fn request(&self, remote: &dyn device::RemoteBackend) -> Result<Vec<u8>, Error> {
        if !remote.enabled() {
            return Err(km_err!(UnknownError, "remote backend disabled"));
        }
        let decrypted = remote.decrypt(
            &self.alias,
            &self.encrypted_transport_key,
            &self.algorithm,
            self.device_id.as_deref(),
        );
        if let Err(error) = &decrypted {
            error!(
                "remote import_wrapped_key decrypt failed alias={} algorithm={}: {error:?}",
                self.alias, self.algorithm
            );
        }
        decrypted?.ok_or_else(|| km_err!(UnknownError, "remote wrapped-key decrypt failed"))
    }
}

/// Owns the inputs to the relay call so KeyMint can release its TA lock while waiting.
pub struct RemoteKeyGeneration {
    key_params: Vec<KeyParam>,
    original_param_count: usize,
    attestation_key: Option<AttestationKey>,
    alias: String,
    cert_serial: Option<Vec<u8>>,
    request_params: device::RemoteAttestParams,
}

impl RemoteKeyGeneration {
    /// Execute the relay call without accessing the TA.
    pub fn request(
        &self,
        remote: &dyn device::RemoteBackend,
    ) -> Result<Option<device::RemoteAttestChain>, Error> {
        let challenge = get_opt_tag_value!(&self.key_params, AttestationChallenge)?
            .ok_or_else(|| km_err!(AttestationChallengeMissing, "remote attest needs challenge"))?;
        let app_id = get_opt_tag_value!(&self.key_params, AttestationApplicationId)?
            .ok_or_else(|| km_err!(AttestationApplicationIdMissing, "remote attest needs appid"))?;
        remote.attest(
            challenge,
            app_id,
            &self.alias,
            self.cert_serial.as_deref(),
            &self.request_params,
        )
    }
}

/// Contents of wrapping key data
/// ```asn1
/// SecureKeyWrapper ::= SEQUENCE {
///     version                   INTEGER, # Value 0
///     encryptedTransportKey     OCTET_STRING,
///     initializationVector      OCTET_STRING,
///     keyDescription            KeyDescription, # See below
///     encryptedKey              OCTET_STRING,
///     tag                       OCTET_STRING,
/// }
/// ```
#[derive(Debug, Clone, Sequence)]
pub struct SecureKeyWrapper<'a> {
    /// Version of this structure.
    pub version: i32,
    /// Encrypted transport key.
    #[asn1(type = "OCTET STRING")]
    pub encrypted_transport_key: &'a [u8],
    /// IV to use for decryption.
    #[asn1(type = "OCTET STRING")]
    pub initialization_vector: &'a [u8],
    /// Key parameters and description.
    pub key_description: KeyDescription<'a>,
    /// Ciphertext of the imported key.
    #[asn1(type = "OCTET STRING")]
    pub encrypted_key: &'a [u8],
    /// Tag value.
    #[asn1(type = "OCTET STRING")]
    pub tag: &'a [u8],
}

const SECURE_KEY_WRAPPER_VERSION: i32 = 0;

/// Contents of key description.
/// ```asn1
/// KeyDescription ::= SEQUENCE {
///     keyFormat    INTEGER, # Values from KeyFormat enum
///     keyParams    AuthorizationList, # See cert.rs
/// }
/// ```
#[derive(Debug, Clone, Sequence)]
pub struct KeyDescription<'a> {
    /// Format of imported key.
    pub key_format: i32,
    /// Key parameters.
    pub key_params: cert::AuthorizationList<'a>,
}

/// Indication of whether key import has a secure wrapper.
#[derive(Debug, Clone, Copy)]
pub(crate) enum KeyImport {
    Wrapped,
    NonWrapped,
}

/// Combined information needed for signing a fresh public key.
#[derive(Clone)]
pub(crate) struct SigningInfo<'a> {
    pub attestation_info: Option<(&'a [u8], &'a [u8])>, // (challenge, app_id)
    pub signing_key: KeyMaterial,
    /// ASN.1 DER encoding of subject field from first cert.
    pub issuer_subject: Vec<u8>,
    /// Cert chain starting with public key for `signing_key`.
    pub chain: Vec<keymint::Certificate>,
}

impl crate::KeyMintTa {
    pub fn clear_attestation_cache(&self) {
        self.attestation_chain_info.borrow_mut().clear();
    }

    fn build_attestation_chain_info(
        chain: &[keymint::Certificate],
        identity_digest: [u8; 32],
    ) -> Result<AttestationChainInfo, Error> {
        let issuer = cert::extract_subject(
            chain
                .first()
                .ok_or_else(|| km_err!(KeymintNotConfigured, "empty attestation chain"))?,
        )?;
        Ok(AttestationChainInfo {
            chain: chain.to_vec(),
            issuer,
            identity_digest,
        })
    }

    /// Retrieve the signing information.
    pub(crate) fn get_signing_info(
        &self,
        key_type: device::SigningKeyType,
    ) -> Result<SigningInfo<'_>, Error> {
        let sign_info = self.dev.sign_info.as_ref().ok_or_else(|| {
            km_err!(
                AttestationKeysNotProvisioned,
                "batch attestation keys not available"
            )
        })?;
        let snapshot = sign_info.signing_info(key_type)?;
        // The certificate chain is cached, but keybox rotation explicitly clears the cache and
        // the cache is also invalidated if the keybox identity digest changes.
        let mut attestation_chain_info = self.attestation_chain_info.borrow_mut();
        let chain_info = match attestation_chain_info.entry(key_type) {
            Entry::Occupied(mut entry) => {
                if entry.get().identity_digest != snapshot.identity_digest {
                    let refreshed = Self::build_attestation_chain_info(
                        &snapshot.cert_chain,
                        snapshot.identity_digest,
                    )?;
                    entry.insert(refreshed);
                }
                entry.into_mut()
            }
            Entry::Vacant(entry) => entry.insert(Self::build_attestation_chain_info(
                &snapshot.cert_chain,
                snapshot.identity_digest,
            )?),
        };

        log::info!(
            "using attestation key with subject {:?}",
            String::from_utf8_lossy(&chain_info.issuer)
        );

        Ok(SigningInfo {
            attestation_info: None,
            signing_key: snapshot.signing_key,
            issuer_subject: chain_info.issuer.clone(),
            chain: chain_info.chain.clone(),
        })
    }

    /// Generate an X.509 leaf certificate.
    pub(crate) fn generate_cert(
        &self,
        info: Option<SigningInfo>,
        spki_der: &[u8],
        params: &[KeyParam],
        chars: &[KeyCharacteristics],
    ) -> Result<keymint::Certificate, Error> {
        // Build and encode key usage extension value
        let key_usage_ext_bits = cert::key_usage_extension_bits(params);
        let key_usage_ext_val = cert::x509_der_encode(&key_usage_ext_bits).map_err(|e| {
            cert::x509_der_error(
                e,
                format_args!("failed to encode KeyUsage {:?}", key_usage_ext_bits),
            )
        })?;

        // Build and encode basic constraints extension value, based on the key usage extension
        // value
        let basic_constraints_ext_val = if (key_usage_ext_bits.0 & KeyUsages::KeyCertSign)
            .bits()
            .count_ones()
            != 0
        {
            let basic_constraints = cert::basic_constraints_ext_value(true);
            Some(cert::x509_der_encode(&basic_constraints).map_err(|e| {
                cert::x509_der_error(
                    e,
                    format_args!("failed to encode basic constraints {:?}", basic_constraints),
                )
            })?)
        } else {
            None
        };

        // Build and encode attestation extension if present
        let id_info = needs_attestation_ids(params)
            .then(|| self.get_attestation_ids())
            .flatten();
        let attest_ext_val = if let Some(SigningInfo {
            attestation_info: Some((challenge, app_id)),
            ..
        }) = &info
        {
            let unique_id = self.calculate_unique_id(app_id, params)?;
            let hashed_boot = self.boot_info_hashed_key()?;
            // When an attestation key signs this leaf and that attestation key
            // was minted remotely (B-side TEE), the leaf MUST carry the SAME
            // root-of-trust as the attestation key — not the A-side device's.
            // Otherwise sign_key and attest_key disagree on verified_boot_key /
            // hash within one chain and detectors flag the attestation key as
            // tampered.
            let remote_boot: Option<keymint::BootInfo>;
            let boot_info_ref: &keymint::BootInfo = match &info {
                Some(SigningInfo {
                    signing_key: KeyMaterial::Remote(remote),
                    ..
                }) if remote.root_of_trust.is_some() => {
                    let rot = remote.root_of_trust.as_ref().unwrap();
                    remote_boot = Some(keymint::BootInfo {
                        verified_boot_key: rot.verified_boot_key.clone(),
                        device_boot_locked: rot.device_locked,
                        verified_boot_state: keymint::VerifiedBootState::try_from(
                            rot.verified_boot_state,
                        )
                        .unwrap_or(keymint::VerifiedBootState::Unverified),
                        verified_boot_hash: rot.verified_boot_hash.clone(),
                        boot_patchlevel: hashed_boot.boot_patchlevel,
                    });
                    remote_boot.as_ref().unwrap()
                }
                _ => {
                    // 远程开启时叶子沿用远程链的 RootOfTrust，关闭时用本机值。
                    remote_boot = if self
                        .dev
                        .remote
                        .as_ref()
                        .is_some_and(|remote| remote.enabled())
                    {
                        load_remote_boot_override(&hashed_boot)
                    } else {
                        None
                    };
                    remote_boot.as_ref().unwrap_or(&hashed_boot)
                }
            };
            // The attestation version must follow the attestation key's when a
            // remote (B-side TEE) attestation key signs this leaf: relay-minted
            // attest keys report their own KeyMint version (e.g. 300), while
            // the A-side local HAL version (e.g. 400 on Android 16) differs.
            // A chain whose sign_key and attest_key disagree on
            // attestationVersion/keymasterVersion is flagged as a tampered
            // attestation key. Fall back to the local AIDL version only when
            // no remote version was captured.
            let ext_version = match &info {
                Some(SigningInfo {
                    signing_key: KeyMaterial::Remote(remote),
                    ..
                }) if remote
                    .root_of_trust
                    .as_ref()
                    .is_some_and(|r| r.attestation_version > 0) =>
                {
                    remote.root_of_trust.as_ref().unwrap().attestation_version
                }
                _ => self.aidl_version as i32,
            };
            let attest_ext = cert::attestation_extension_with_patchlevels(
                ext_version,
                challenge,
                app_id,
                self.hw_info.security_level,
                id_info.as_ref().map(|v| v.borrow()),
                params,
                chars,
                &unique_id,
                boot_info_ref,
                &self.additional_attestation_info,
                self.attestation_patchlevels,
            )?;
            Some(
                cert::asn1_der_encode(&attest_ext)
                    .map_err(|e| der_err!(e, "failed to encode attestation extension"))?,
            )
        } else {
            None
        };

        let tbs_cert = cert::tbs_certificate(
            &info,
            spki_der,
            &key_usage_ext_val,
            basic_constraints_ext_val.as_deref(),
            attest_ext_val.as_deref(),
            tag::characteristics_at(chars, self.hw_info.security_level)?,
            params,
        )?;
        let tbs_data = cert::x509_der_encode(&tbs_cert)
            .map_err(|e| cert::x509_der_error(e, format_args!("failed to encode tbsCert")))?;
        // If key does not have ATTEST_KEY or SIGN purpose, the certificate has empty signature
        let sig_data = match info.as_ref() {
            Some(info) => self.sign_cert_data(info.signing_key.clone(), tbs_data.as_slice())?,
            None => Vec::new(),
        };

        let cert = cert::certificate(tbs_cert, &sig_data)?;
        let cert_data = cert::x509_der_encode(&cert)
            .map_err(|e| cert::x509_der_error(e, format_args!("failed to encode certificate")))?;
        Ok(keymint::Certificate {
            encoded_certificate: cert_data,
        })
    }

    /// Perform a complete signing operation using default modes.
    fn sign_cert_data(&self, signing_key: KeyMaterial, tbs_data: &[u8]) -> Result<Vec<u8>, Error> {
        match signing_key {
            KeyMaterial::Rsa(key) => {
                let mut op = self
                    .imp
                    .rsa
                    .begin_sign(key, rsa::SignMode::Pkcs1_1_5Padding(Digest::Sha256))?;
                op.update(tbs_data)?;
                op.finish()
            }
            KeyMaterial::Ec(curve, _, key) => {
                let digest = if curve == EcCurve::Curve25519 {
                    // Ed25519 includes an internal digest and so does not use an external digest.
                    Digest::None
                } else {
                    Digest::Sha256
                };
                let mut op = self.imp.ec.begin_sign(key, digest)?;
                op.update(tbs_data)?;
                op.finish()
            }
            KeyMaterial::MlDsa(_variant, key) => {
                let mut op = self.imp.mldsa.begin_sign(key)?;
                op.update(tbs_data)?;
                op.finish()
            }
            // ATTEST_KEY 只用于原生证书生成，不走 begin(SIGN)：用证明密钥做 SIGN 恒被拒
            // （-2/-3/-12），因此 `KeyMaterial::Remote` 一律不能用来签 TBS。
            KeyMaterial::Remote(_) => Err(km_err!(
                IncompatiblePurpose,
                "remote certificate issuance is not supported by the SIGN transport"
            )),
            _ => Err(km_err!(
                IncompatibleAlgorithm,
                "unexpected cert signing key type"
            )),
        }
    }

    /// Calculate the `UNIQUE_ID` value for the parameters, if needed.
    fn calculate_unique_id(&self, app_id: &[u8], params: &[KeyParam]) -> Result<Vec<u8>, Error> {
        if !get_bool_tag_value!(params, IncludeUniqueId)? {
            return Ok(Vec::new());
        }
        let creation_datetime =
            get_tag_value!(params, CreationDatetime, ErrorCode::InvalidArgument)?;
        let rounded_datetime = creation_datetime.ms_since_epoch / 2_592_000_000i64;
        let datetime_data = rounded_datetime.to_ne_bytes();

        let mut combined_input = vec_try_with_capacity!(datetime_data.len() + app_id.len() + 1)?;
        combined_input.extend_from_slice(&datetime_data[..]);
        combined_input.extend_from_slice(app_id);
        combined_input.push(u8::from(get_bool_tag_value!(params, ResetSinceIdRotation)?));

        let hbk = self.dev.keys.unique_id_hbk(&*self.imp.ckdf)?;

        let mut hmac_op = self.imp.hmac.begin(hbk.into(), Digest::Sha256)?;
        hmac_op.update(&combined_input)?;
        let tag = hmac_op.finish()?;
        try_to_vec(&tag[..16])
    }

    pub(crate) fn generate_key(
        &mut self,
        params: Vec<KeyParam>,
        attestation_key: Option<AttestationKey>,
    ) -> Result<KeyCreationResult, Error> {
        match self.prepare_key_generation(params, attestation_key)? {
            PreparedKeyGeneration::Complete(result) => Ok(result),
            PreparedKeyGeneration::Remote(pending) => {
                let remote = self
                    .dev
                    .remote
                    .as_deref()
                    .ok_or_else(|| km_err!(UnknownError, "remote backend not configured"))?;
                let response = pending.request(remote)?;
                self.complete_remote_key_generation(*pending, response)
            }
        }
    }

    /// Prepare an eligible remote request, or complete key generation in the TA.
    pub fn prepare_key_generation(
        &mut self,
        mut params: Vec<KeyParam>,
        attestation_key: Option<AttestationKey>,
    ) -> Result<PreparedKeyGeneration, Error> {
        let wants_attest_challenge = get_opt_tag_value!(&params, AttestationChallenge)?.is_some();
        // AOSP 的 EcKeyFactory/RsaKeyFactory：给了证明密钥却没给 challenge，直接报
        // ATTESTATION_CHALLENGE_MISSING，不往下签发。
        if attestation_key.is_some() && !wants_attest_challenge {
            return Err(km_err!(
                AttestationChallengeMissing,
                "attestation key given without a challenge"
            ));
        }
        // 证明密钥（`PURPOSE_ATTEST_KEY`）生成时通常不带 challenge，而远程出证必须有：
        // 远程开启时补一个 32 字节随机 challenge 一并送出，本地模式仍用本地对应级别的
        // keybox 出证。
        let is_attest_key_keygen = params
            .iter()
            .any(|p| matches!(p, KeyParam::Purpose(KeyPurpose::AttestKey)));
        let remote_on = self.dev.remote.as_ref().is_some_and(|r| r.enabled());
        let has_app_id = get_opt_tag_value!(&params, AttestationApplicationId)?.is_some();
        let auto_challenge = is_attest_key_keygen && !wants_attest_challenge && remote_on;
        let remote_issuer = match attestation_key.as_ref() {
            Some(info) if wants_attest_challenge && remote_on => {
                let (blob, _) =
                    self.keyblob_parse_decrypt(&info.key_blob, &info.attest_key_params)?;
                blob.suitable_for(KeyPurpose::AttestKey, self.hw_info.security_level)?;
                if info.issuer_subject_name.is_empty() {
                    return Err(km_err!(InvalidArgument, "empty subject name"));
                }
                match blob.key_material {
                    KeyMaterial::Remote(remote) => Some(device::RemoteAttestationKey {
                        alias: remote.alias,
                        public_key: remote.public_key,
                        issuer_subject_name: info.issuer_subject_name.clone(),
                        device_id: remote.device_id.clone(),
                        key_blob: info.key_blob.clone(),
                    }),
                    _ => None,
                }
            }
            _ => None,
        };
        // 认证绑定的 key：落点由中继的策略决定（见 `AuthBoundRoute`）。
        //   * Local  —— 本机软件 keybox 铸（旧行为，也是读不到策略时的默认）；
        //   * Server —— 本机生成钥匙，只找服务端要一张叶子证书；
        //   * Device —— 照常送 B 端真 TEE 铸（叶子上的 504/505 由真 TEE 盖章）。
        let auth_bound = requests_user_auth(&params) && !agrees_only(&params) && remote_on;
        let auth_route = if auth_bound {
            self.dev
                .remote
                .as_ref()
                .map(|r| r.auth_bound_route())
                .unwrap_or_default()
        } else {
            AuthBoundRoute::Local
        };
        if auth_bound {
            match auth_route {
                AuthBoundRoute::Local => {
                    log::debug!("auth-bound key: minting locally (relay policy = local)");
                    return self
                        .generate_key_locally(&params, attestation_key)
                        .map(PreparedKeyGeneration::Complete);
                }
                AuthBoundRoute::Server => {
                    // 调用方自带证明密钥（App AttestKey 委派）时不走这条路：叶子必须由
                    // 那把 AK 签，服务端身份不能顶替。
                    if attestation_key.is_some() {
                        log::info!(
                            "auth-bound key: caller supplied an attestation key; minting locally"
                        );
                        return self
                            .generate_key_locally(&params, attestation_key)
                            .map(PreparedKeyGeneration::Complete);
                    }
                    return match self
                        .generate_key_with_server_chain(&params, attestation_key.clone())?
                    {
                        Some(result) => Ok(PreparedKeyGeneration::Complete(result)),
                        None => {
                            // 服务端没给链（策略变了 / 没钉身份 / 网络不通）：本地兜底。
                            log::info!(
                                "auth-bound key: relay did not mint a cert-only chain; minting locally"
                            );
                            self.generate_key_locally(&params, attestation_key)
                                .map(PreparedKeyGeneration::Complete)
                        }
                    };
                }
                AuthBoundRoute::Device => {
                    // 走下面那条常规远程路径；它原本把认证绑定的 key 排除了。
                }
            }
        }
        // 认证绑定的 key 本来恒本地生成（B 拿不到 A 的 auth token，远端签必然 -26），
        // 现在只有策略显式选 `device` 时才放行。
        let auth_remote_allowed = auth_bound && auth_route == AuthBoundRoute::Device;
        let remote_attest = (wants_attest_challenge || auto_challenge)
            && (auth_remote_allowed || !requests_user_auth(&params))
            && !agrees_only(&params)
            && remote_on
            && (attestation_key.is_none() || remote_issuer.is_some());
        if !remote_attest {
            return self
                .generate_key_locally(&params, attestation_key)
                .map(PreparedKeyGeneration::Complete);
        }

        let original_param_count = params.len();
        if auto_challenge {
            if !has_app_id {
                params.push(KeyParam::AttestationApplicationId(vec![0x30, 0x00]));
            }
            let mut challenge = vec![0u8; 32];
            self.imp.rng.fill_bytes(&mut challenge);
            params.push(KeyParam::AttestationChallenge(challenge));
        }
        let pending = self.prepare_remote_key_generation(
            params,
            original_param_count,
            attestation_key,
            remote_issuer,
            auto_challenge,
        )?;
        Ok(PreparedKeyGeneration::Remote(Box::new(pending)))
    }

    fn generate_key_locally(
        &mut self,
        params: &[KeyParam],
        attestation_key: Option<AttestationKey>,
    ) -> Result<KeyCreationResult, Error> {
        let wants_attest_challenge = get_opt_tag_value!(params, AttestationChallenge)?.is_some();
        // 本地出证：调用方自带的证明密钥若私钥不在本机（`KeyMaterial::Remote`），交给
        // finish_keyblob_creation 只会在签名时抛 IncompatiblePurpose，必须先丢掉。
        let attestation_key = match attestation_key {
            None => None,
            Some(info) => {
                let (blob, _) =
                    self.keyblob_parse_decrypt(&info.key_blob, &info.attest_key_params)?;
                match blob.key_material {
                    KeyMaterial::Remote(_) => {
                        log::warn!(
                            "dropping caller-supplied attestation key (its private key lives on \
                             the B side); signing with the local keybox instead"
                        );
                        None
                    }
                    _ => Some(info),
                }
            }
        };
        let (key_material, chars) = self.generate_key_material(params)?;
        let result = self.finish_keyblob_creation(
            params,
            attestation_key,
            chars,
            key_material,
            keyblob::SlotPurpose::KeyGeneration,
        )?;
        // 本地出证走这条路径；远程出证在上面已经返回。
        if wants_attest_challenge {
            std::thread::sleep(LOCAL_ATTEST_DELAY);
        }
        Ok(result)
    }

    /// 本机生成密钥，只向服务端要叶子证书（"只铸证"）：私钥留在本机，证书由服务端
    /// 对应安全级别的身份 keybox 签发；签名、auth 校验都在本机。
    ///
    /// 返回 `Ok(None)` 表示这次不适用 / 远端给不出链（策略变了、没钉身份、网络不通），
    /// 调用方按本地路径出证。
    fn generate_key_with_server_chain(
        &mut self,
        params: &[KeyParam],
        attestation_key: Option<AttestationKey>,
    ) -> Result<Option<KeyCreationResult>, Error> {
        if self.dev.remote.is_none() {
            return Ok(None);
        }
        // 只铸证必须有真的 challenge 与 appid：没有 challenge 就没有证明扩展，
        // 那张叶子本来就是自签占位，本地做和远端做没有区别。
        let Some(challenge) = get_opt_tag_value!(params, AttestationChallenge)? else {
            return Ok(None);
        };
        let Some(app_id) = get_opt_tag_value!(params, AttestationApplicationId)? else {
            return Ok(None);
        };
        let (key_material, chars) = self.generate_key_material(params)?;
        let mut spki_buf = Vec::<u8>::new();
        let spki_der = {
            let Some(spki) = key_material.subject_public_key_info(
                &mut spki_buf,
                &*self.imp.ec,
                &*self.imp.rsa,
                &*self.imp.mldsa,
            )?
            else {
                // 对称密钥没有证书，本来就出不了链。
                return Ok(None);
            };
            cert::asn1_der_encode(&spki)
                .map_err(|e| der_err!(e, "failed to encode SubjectPublicKeyInfo"))?
        };
        let mut request = self.build_remote_attest_params(params, false)?;
        request.subject_public_key = Some(spki_der.clone());
        // 调用方要了 ID 证明就把本端算的 UNIQUE_ID 一起带上，让叶子跟本地出证同形。
        let unique_id = self.calculate_unique_id(app_id, params)?;
        if !unique_id.is_empty() {
            request.unique_id = Some(unique_id);
        }
        // 委派签发的语义与这条路无关：认证绑定的 key 不是 App 自带的证明密钥。
        request.attestation_key = None;
        let alias = new_remote_alias(&mut *self.imp.rng);
        let serial = get_opt_tag_value!(params, CertificateSerial)?;
        let effective_serial = match serial {
            Some(s) if !s.is_empty() => Some(s.clone()),
            _ => derive_remote_serial(&alias, challenge),
        };
        // 远端借用在发送期间才成立：`finish_keyblob_creation_with_chain` 要独占 &mut self。
        let response = {
            let Some(remote) = self.dev.remote.as_deref() else {
                return Ok(None);
            };
            match remote.attest(
                challenge,
                app_id,
                &alias,
                effective_serial.as_deref(),
                &request,
            ) {
                Ok(v) => v,
                Err(e) => {
                    // 远端明确拒绝不是错误：本地就是合法落点，别把建钥打死。
                    log::warn!("cert-only attest failed ({e:?}); minting locally instead");
                    return Ok(None);
                }
            }
        };
        let Some((chain, _born_on)) = response else {
            return Ok(None);
        };
        if chain.is_empty() {
            return Ok(None);
        }
        if !leaf_matches_public_key(&chain[0], &spki_der) {
            // 回来的叶子不是这把钥匙：宁可本地重铸，也不能把对不上的证书发给应用。
            log::warn!(
                "cert-only attest returned a leaf for a different public key; minting locally"
            );
            return Ok(None);
        }
        let result = self.finish_keyblob_creation_with_chain(
            params,
            attestation_key,
            chars,
            key_material,
            keyblob::SlotPurpose::KeyGeneration,
            Some(&chain),
        )?;
        Ok(Some(result))
    }

    /// 组装要发给中继的出证上下文：请求参数 + 安全级别 + 设备 ID + module hash。
    /// 常规远程出证和「只铸证」两条路都用它，保证两边的叶子标签一致。
    fn build_remote_attest_params(
        &mut self,
        params: &[KeyParam],
        synthetic_challenge: bool,
    ) -> Result<device::RemoteAttestParams, Error> {
        let mut remote_params = extract_remote_attest_params(params);
        remote_params.synthetic_challenge = synthetic_challenge;
        // Tag the relay-minted chain with the requesting security level so a
        // STRONGBOX request is not misreported as TEE by the relay's default.
        remote_params.security_level = Some(self.hw_info.security_level as i32);
        // 设备 ID 证明：调用方要了就随请求带上本机那套值（`remote_attestation_ids`）。
        if needs_attestation_ids(params) {
            let ids = self
                .get_attestation_ids()
                .ok_or_else(|| km_err!(CannotAttestIds, "no attestation IDs provisioned"))?;
            remote_params.attestation_ids = remote_attestation_ids(params, &ids)?;
        }
        // MODULE_HASH（tag 724）：本机路径经 `SetAdditionalAttestationInfo` 进来，
        // 远程路径原样转发同一份摘要。
        remote_params.module_hash =
            self.additional_attestation_info
                .iter()
                .find_map(|param| match param {
                    KeyParam::ModuleHash(hash) if !hash.is_empty() => Some(hash.clone()),
                    _ => None,
                });
        log::info!(
            "remote attest: forwarding module_hash={:?} (additional_attestation_info={} entries)",
            remote_params.module_hash.as_deref().map(<[u8]>::len),
            self.additional_attestation_info.len()
        );
        Ok(remote_params)
    }

    fn prepare_remote_key_generation(
        &mut self,
        params: Vec<KeyParam>,
        original_param_count: usize,
        attestation_key: Option<AttestationKey>,
        remote_issuer: Option<device::RemoteAttestationKey>,
        synthetic_challenge: bool,
    ) -> Result<RemoteKeyGeneration, Error> {
        let challenge = get_opt_tag_value!(&params, AttestationChallenge)?
            .ok_or_else(|| km_err!(AttestationChallengeMissing, "remote attest needs challenge"))?;
        // Enforce the same challenge-length bound as the local path so the
        // A-side software keymint rejects oversized challenges up front rather
        // than forwarding them and relying on the relay/B-side to refuse.
        if challenge.len() > MAX_ATTESTATION_CHALLENGE_LEN {
            return Err(km_err!(
                InvalidInputLength,
                "attestation challenge too large: {} bytes",
                challenge.len()
            ));
        }
        get_opt_tag_value!(&params, AttestationApplicationId)?
            .ok_or_else(|| km_err!(AttestationApplicationIdMissing, "remote attest needs appid"))?;
        let serial = get_opt_tag_value!(&params, CertificateSerial)?;
        // Allocate once per logical key creation, even for identical params.
        // Remote transport retries reuse this alias in the same request body.
        let alias = new_remote_alias(&mut *self.imp.rng);
        // Mirror client-a's `effectiveCertificateSerial`: forward the caller's
        // CERTIFICATE_SERIAL if present, otherwise derive a deterministic
        // positive integer from (alias, challenge) so the B-side mints a leaf
        // with a readable serial instead of a random 16-byte value.
        let derived_serial = derive_remote_serial(&alias, challenge);
        let effective_serial = match serial {
            Some(s) if !s.is_empty() => Some(s.clone()),
            _ => derived_serial,
        };
        let mut remote_params = self.build_remote_attest_params(&params, synthetic_challenge)?;
        // 显式委派：告诉 B「用这把已有的证明密钥签发子证书」。
        remote_params.attestation_key = remote_issuer;

        Ok(RemoteKeyGeneration {
            key_params: params,
            original_param_count,
            attestation_key,
            alias,
            cert_serial: effective_serial,
            request_params: remote_params,
        })
    }

    /// Build the key blob after the relay has answered, or apply the local fallback policy.
    pub fn complete_remote_key_generation(
        &mut self,
        pending: RemoteKeyGeneration,
        response: Option<device::RemoteAttestChain>,
    ) -> Result<KeyCreationResult, Error> {
        let RemoteKeyGeneration {
            key_params,
            original_param_count,
            attestation_key,
            alias,
            request_params,
            ..
        } = pending;
        let Some((chain, born_on)) = response else {
            if !self.dev.remote.as_ref().is_some_and(|r| r.fallback_local()) {
                return Err(km_err!(
                    UnknownError,
                    "remote attest unavailable and fallback disabled"
                ));
            }
            log::warn!("remote attest unavailable; minting locally with the local keybox");
            return self.generate_key_locally(&key_params[..original_param_count], attestation_key);
        };
        if chain.is_empty() {
            return Err(km_err!(
                UnknownError,
                "remote attest returned an empty certificate chain"
            ));
        }
        let params = &key_params;
        let attestation_key = request_params.attestation_key.as_ref();
        let synthetic_challenge = request_params.synthetic_challenge;

        // 显式委派：B 必须用了调用方指定的那把证明密钥，否则整条链拒掉。
        if let Some(issuer) = attestation_key {
            crate::cert::validate_remote_delegation(&chain, issuer)?;
        }
        // 请求了 ATTEST_KEY 就核对叶子是不是真机的硬件证明密钥（不发 SIGN 冒充）。
        // 补出来的 challenge 不会在叶子里留下证明扩展，那时没有东西可核。
        if !synthetic_challenge
            && params
                .iter()
                .any(|p| matches!(p, KeyParam::Purpose(KeyPurpose::AttestKey)))
        {
            crate::cert::validate_native_attestation_issuer(&chain[0])?;
        }

        // Derive the remote key's public key (SPKI) from the leaf certificate.
        let leaf_der = &chain[0];
        let leaf = x509_cert::Certificate::from_der(leaf_der)
            .map_err(|e| km_err!(UnknownError, "parse remote leaf cert: {e:?}"))?;
        let public_key = leaf
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .map_err(|e| km_err!(UnknownError, "encode remote SPKI: {e:?}"))?;

        // Build characteristics (algorithm/key size from params), mirroring the
        // local path but with a Remote key material.
        let (mut chars, keygen_info) = tag::extract_key_gen_characteristics(
            self.secure_storage_available(),
            params,
            self.hw_info.security_level,
        )?;
        self.add_keymint_tags(&mut chars, KeyOrigin::Generated)?;
        let _ = keygen_info;
        let root_of_trust = crate::cert::parse_remote_root_of_trust(leaf_der)?;
        // 把 B 真机声明的设备身份落盘，root 侧 `daemon` 用它做 resetprop 对齐。
        persist_remote_identity(leaf_der);
        let remote_key = KeyMaterial::Remote(crypto::RemoteRef {
            alias,
            public_key,
            root_of_trust,
            device_id: born_on,
        });

        let mut certificate_chain = Vec::new();
        // 未指定签发密钥时返回 B 的完整链；显式委派时只返回子证书（调用方持有自己的
        // 签发链，AIDL 对 `generateKey(.., AttestationKey)` 也只要求这一张）。
        let returned_chain = if attestation_key.is_some() {
            &chain[..1]
        } else {
            &chain[..]
        };
        for der in returned_chain.iter() {
            certificate_chain.try_push(keymint::Certificate {
                encoded_certificate: der.clone(),
            })?;
        }

        // Build the keyblob (encrypted, containing the Remote reference).
        let keyblob = keyblob::PlaintextKeyBlob {
            characteristics: chars
                .iter()
                .filter(|c| c.security_level != SecurityLevel::Keystore)
                .cloned()
                .collect(),
            key_material: remote_key,
        };
        let kek_context = self.dev.keys.kek_context()?;
        let root_kek = self.root_kek(&kek_context)?;
        let hidden = tag::hidden(params, self.root_of_trust()?)?;
        let encrypted_keyblob = keyblob::encrypt(
            self.hw_info.security_level,
            match &mut self.dev.sdd_mgr {
                None => None,
                Some(mr) => Some(&mut **mr),
            },
            &*self.imp.aes,
            &*self.imp.hkdf,
            &mut *self.imp.rng,
            &root_kek,
            &kek_context,
            keyblob,
            hidden,
            keyblob::SlotPurpose::KeyGeneration,
        )?;
        let serialized_keyblob = encrypted_keyblob.into_vec()?;
        crate::served_chain::record(&certificate_chain);
        Ok(KeyCreationResult {
            key_blob: serialized_keyblob,
            key_characteristics: chars,
            certificate_chain,
        })
    }

    pub(crate) fn generate_key_material(
        &mut self,
        params: &[KeyParam],
    ) -> Result<(KeyMaterial, Vec<KeyCharacteristics>), Error> {
        let (mut chars, keygen_info) = tag::extract_key_gen_characteristics(
            self.secure_storage_available(),
            params,
            self.hw_info.security_level,
        )?;
        self.add_keymint_tags(&mut chars, KeyOrigin::Generated)?;
        let key_material = match keygen_info {
            crypto::KeyGenInfo::Aes(variant) => {
                self.imp
                    .aes
                    .generate_key(&mut *self.imp.rng, variant, params)?
            }
            crypto::KeyGenInfo::TripleDes => {
                self.imp.des.generate_key(&mut *self.imp.rng, params)?
            }
            crypto::KeyGenInfo::Hmac(key_size) => {
                self.imp
                    .hmac
                    .generate_key(&mut *self.imp.rng, key_size, params)?
            }
            crypto::KeyGenInfo::Rsa(key_size, pub_exponent) => {
                self.imp
                    .rsa
                    .generate_key(&mut *self.imp.rng, key_size, pub_exponent, params)?
            }
            crypto::KeyGenInfo::NistEc(curve) => {
                self.imp
                    .ec
                    .generate_nist_key(&mut *self.imp.rng, curve, params)?
            }
            crypto::KeyGenInfo::Ed25519 => self
                .imp
                .ec
                .generate_ed25519_key(&mut *self.imp.rng, params)?,
            crypto::KeyGenInfo::X25519 => self
                .imp
                .ec
                .generate_x25519_key(&mut *self.imp.rng, params)?,
            crypto::KeyGenInfo::MlDsa(variant) => {
                self.imp
                    .mldsa
                    .generate_key(&mut *self.imp.rng, variant, params)?
            }
        };
        Ok((key_material, chars))
    }

    pub(crate) fn import_key(
        &mut self,
        params: &[KeyParam],
        key_format: KeyFormat,
        key_data: &[u8],
        attestation_key: Option<AttestationKey>,
        import_type: KeyImport,
    ) -> Result<KeyCreationResult, Error> {
        if !self.in_early_boot && get_bool_tag_value!(params, EarlyBootOnly)? {
            return Err(km_err!(
                EarlyBootEnded,
                "attempt to use EARLY_BOOT key after early boot"
            ));
        }

        let (mut chars, key_material) = tag::extract_key_import_characteristics(
            &self.imp,
            self.secure_storage_available(),
            params,
            self.hw_info.security_level,
            key_format,
            key_data,
        )?;
        match import_type {
            KeyImport::NonWrapped => {
                self.add_keymint_tags(&mut chars, KeyOrigin::Imported)?;
            }
            KeyImport::Wrapped => {
                self.add_keymint_tags(&mut chars, KeyOrigin::SecurelyImported)?;
            }
        }

        self.finish_keyblob_creation(
            params,
            attestation_key,
            chars,
            key_material,
            keyblob::SlotPurpose::KeyImport,
        )
    }

    /// Perform common processing for keyblob creation (for both generation and import).
    pub fn finish_keyblob_creation(
        &mut self,
        params: &[KeyParam],
        attestation_key: Option<AttestationKey>,
        chars: Vec<KeyCharacteristics>,
        key_material: KeyMaterial,
        purpose: keyblob::SlotPurpose,
    ) -> Result<KeyCreationResult, Error> {
        self.finish_keyblob_creation_with_chain(
            params,
            attestation_key,
            chars,
            key_material,
            purpose,
            None,
        )
    }

    /// Same, but with a ready-made certificate chain.
    ///
    /// `served_chain`（叶子在前）是服务端「只铸证」拿回来的那条：链原样进 keyblob，
    /// 本机不再建叶子证书，也不碰本地 keybox —— 钥匙自己的私钥仍在本机，签名与
    /// auth 校验都在本机做。
    pub fn finish_keyblob_creation_with_chain(
        &mut self,
        params: &[KeyParam],
        attestation_key: Option<AttestationKey>,
        chars: Vec<KeyCharacteristics>,
        key_material: KeyMaterial,
        purpose: keyblob::SlotPurpose,
        served_chain: Option<&[Vec<u8>]>,
    ) -> Result<KeyCreationResult, Error> {
        let keyblob = keyblob::PlaintextKeyBlob {
            // Don't include any `SecurityLevel::Keystore` characteristics in the set that is bound
            // to the key.
            characteristics: chars
                .iter()
                .filter(|c| c.security_level != SecurityLevel::Keystore)
                .cloned()
                .collect(),
            key_material: key_material.clone(),
        };
        let attest_keyblob;
        let mut certificate_chain = Vec::new();
        if let Some(chain) = served_chain {
            // 现成的链（服务端只铸证）：逐张塞进去，本机不做任何签发。
            for der in chain {
                certificate_chain.try_push(keymint::Certificate {
                    encoded_certificate: der.clone(),
                })?;
            }
        } else if let Some(spki) = keyblob.key_material.subject_public_key_info(
            &mut Vec::<u8>::new(),
            &*self.imp.ec,
            &*self.imp.rsa,
            &*self.imp.mldsa,
        )? {
            // Asymmetric keys return the public key inside an X.509 certificate.
            // Need to determine:
            // - a key to sign the cert with (may be absent), together with any associated
            //   cert chain to append
            // - whether to include an attestation extension
            let attest_challenge = get_opt_tag_value!(params, AttestationChallenge)?;

            let signing_info = if let Some(attest_challenge) = attest_challenge {
                // Attestation requested.
                if attest_challenge.len() > MAX_ATTESTATION_CHALLENGE_LEN {
                    return Err(km_err!(
                        InvalidInputLength,
                        "attestation challenge too large: {} bytes",
                        attest_challenge.len()
                    ));
                }
                let attest_app_id = get_opt_tag_value!(params, AttestationApplicationId)?
                    .ok_or_else(|| {
                        km_err!(AttestationApplicationIdMissing, "attestation requested")
                    })?;
                let attestation_info: Option<(&[u8], &[u8])> =
                    Some((attest_challenge, attest_app_id));

                if let Some(attest_keyinfo) = attestation_key.as_ref() {
                    // User-specified attestation key provided.
                    (attest_keyblob, _) = self.keyblob_parse_decrypt(
                        &attest_keyinfo.key_blob,
                        &attest_keyinfo.attest_key_params,
                    )?;
                    attest_keyblob
                        .suitable_for(KeyPurpose::AttestKey, self.hw_info.security_level)?;
                    if attest_keyinfo.issuer_subject_name.is_empty() {
                        return Err(km_err!(InvalidArgument, "empty subject name"));
                    }
                    Some(SigningInfo {
                        attestation_info,
                        signing_key: attest_keyblob.key_material,
                        issuer_subject: attest_keyinfo.issuer_subject_name.clone(),
                        chain: Vec::new(),
                    })
                } else {
                    // Need to use a device key for attestation. Look up the relevant device key and
                    // chain.
                    let which_key = match (
                        get_bool_tag_value!(params, DeviceUniqueAttestation)?,
                        self.is_strongbox(),
                    ) {
                        (false, _) => device::SigningKey::Batch,
                        (true, true) => device::SigningKey::DeviceUnique,
                        (true, false) => {
                            return Err(km_err!(
                                InvalidArgument,
                                "device unique attestation supported only by Strongbox TA"
                            ))
                        }
                    };
                    // Depending on what's going to be signed, allow the implementation to switch
                    // between EC and RSA signing keys if it so chooses.
                    let algo_hint = match &keyblob.key_material {
                        crypto::KeyMaterial::Rsa(_) => device::SigningAlgorithm::Rsa,
                        crypto::KeyMaterial::Ec(_, _, _) => device::SigningAlgorithm::Ec,
                        crypto::KeyMaterial::MlDsa(_, _) => device::SigningAlgorithm::Ec,
                        _ => return Err(km_err!(InvalidArgument, "unexpected key type!")),
                    };

                    let mut info = self.get_signing_info(device::SigningKeyType {
                        which: which_key,
                        algo_hint,
                    })?;
                    info.attestation_info = attestation_info;
                    Some(info)
                }
            } else {
                // No attestation challenge, so no attestation.
                if attestation_key.is_some() {
                    return Err(km_err!(
                        AttestationChallengeMissing,
                        "got attestation key but no challenge"
                    ));
                }

                // See if the generated key can self-sign.
                let is_signing_key = params.iter().any(|param| {
                    matches!(
                        param,
                        KeyParam::Purpose(KeyPurpose::Sign)
                            | KeyParam::Purpose(KeyPurpose::AttestKey)
                    )
                });
                if is_signing_key {
                    Some(SigningInfo {
                        attestation_info: None,
                        signing_key: key_material,
                        issuer_subject: try_to_vec(tag::get_cert_subject(params)?)?,
                        chain: Vec::new(),
                    })
                } else {
                    None
                }
            };

            // Build the X.509 leaf certificate.
            let spki_der = cert::asn1_der_encode(&spki)
                .map_err(|e| der_err!(e, "failed to encode SubjectPublicKeyInfo"))?;
            let leaf_cert = self.generate_cert(signing_info.clone(), &spki_der, params, &chars)?;
            certificate_chain.try_push(leaf_cert)?;

            // Append the rest of the chain.
            if let Some(info) = signing_info {
                for cert in info.chain {
                    certificate_chain.try_push(cert)?;
                }
            }
        }

        // Now build the keyblob.
        let kek_context = self.dev.keys.kek_context()?;
        let root_kek = self.root_kek(&kek_context)?;
        let hidden = tag::hidden(params, self.root_of_trust()?)?;
        let encrypted_keyblob = keyblob::encrypt(
            self.hw_info.security_level,
            match &mut self.dev.sdd_mgr {
                None => None,
                Some(mr) => Some(&mut **mr),
            },
            &*self.imp.aes,
            &*self.imp.hkdf,
            &mut *self.imp.rng,
            &root_kek,
            &kek_context,
            keyblob,
            hidden,
            purpose,
        )?;
        let serialized_keyblob = encrypted_keyblob.into_vec()?;

        crate::served_chain::record(&certificate_chain);
        Ok(KeyCreationResult {
            key_blob: serialized_keyblob,
            key_characteristics: chars,
            certificate_chain,
        })
    }

    pub(crate) fn import_wrapped_key(
        &mut self,
        wrapped_key_data: &[u8],
        wrapping_key_blob: &[u8],
        masking_key: &[u8],
        unwrapping_params: &[KeyParam],
        password_sid: i64,
        biometric_sid: i64,
    ) -> Result<KeyCreationResult, Error> {
        match self.prepare_import_wrapped_key(
            wrapped_key_data,
            wrapping_key_blob,
            masking_key,
            unwrapping_params,
            password_sid,
            biometric_sid,
        )? {
            PreparedWrappedImport::Complete(result) => Ok(result),
            PreparedWrappedImport::Remote(pending) => {
                let remote = self.dev.remote.as_deref().ok_or_else(|| {
                    km_err!(
                        UnknownError,
                        "remote key used but no remote backend configured"
                    )
                })?;
                let decrypted = pending.request(remote)?;
                self.complete_remote_wrapped_import(*pending, decrypted)
            }
        }
    }

    pub fn prepare_import_wrapped_key(
        &mut self,
        wrapped_key_data: &[u8],
        wrapping_key_blob: &[u8],
        masking_key: &[u8],
        unwrapping_params: &[KeyParam],
        password_sid: i64,
        biometric_sid: i64,
    ) -> Result<PreparedWrappedImport, Error> {
        // Decrypt the wrapping key blob
        let (wrapping_key, _) = self.keyblob_parse_decrypt(wrapping_key_blob, unwrapping_params)?;
        let keyblob::PlaintextKeyBlob {
            characteristics,
            key_material,
        } = wrapping_key;

        // Decode the ASN.1 DER encoded `SecureKeyWrapper`.
        let secure_key_wrapper = SecureKeyWrapper::from_der(wrapped_key_data)
            .map_err(|e| der_err!(e, "failed to parse SecureKeyWrapper"))?;

        if secure_key_wrapper.version != SECURE_KEY_WRAPPER_VERSION {
            return Err(km_err!(
                InvalidArgument,
                "invalid version in Secure Key Wrapper."
            ));
        }

        let wrapping_key_chars =
            tag::characteristics_at(&characteristics, self.hw_info.security_level)?;

        // Only RSA wrapping keys are supported by the spec, as RSA is the only
        // algorithm supporting asymmetric decryption.
        match key_material {
            KeyMaterial::Rsa(key) => {
                // Check the requirements on the wrapping key characterisitcs
                let decrypt_mode =
                    tag::check_rsa_wrapping_key_params(wrapping_key_chars, unwrapping_params)?;

                // Decrypt the masked and encrypted transport key
                let mut crypto_op = self.imp.rsa.begin_decrypt(key, decrypt_mode)?;
                crypto_op
                    .as_mut()
                    .update(secure_key_wrapper.encrypted_transport_key)?;
                let masked_transport_key = crypto_op.finish()?;
                self.finish_import_wrapped_key(
                    wrapped_key_data,
                    &masked_transport_key,
                    masking_key,
                    password_sid,
                    biometric_sid,
                )
                .map(PreparedWrappedImport::Complete)
            }
            KeyMaterial::Remote(remote_key) => {
                // The wrapping key's private half lives on the B-side TEE. B authorizes
                // DECRYPT on RSA-OAEP keys, so the transport-key decryption is forwarded
                // there and the rest of the unwrap/import runs locally after it returns.
                let algorithm =
                    remote_wrapping_key_algorithm(wrapping_key_chars, unwrapping_params)?;
                let backend = self.dev.remote.as_ref().ok_or_else(|| {
                    km_err!(
                        UnknownError,
                        "remote key used but no remote backend configured"
                    )
                })?;
                if !backend.enabled() {
                    return Err(km_err!(UnknownError, "remote backend disabled"));
                }
                Ok(PreparedWrappedImport::Remote(Box::new(
                    RemoteWrappedImport {
                        alias: remote_key.alias,
                        algorithm,
                        wrapped_key_data: wrapped_key_data.to_vec(),
                        encrypted_transport_key: secure_key_wrapper
                            .encrypted_transport_key
                            .to_vec(),
                        masking_key: masking_key.to_vec(),
                        device_id: remote_key.device_id,
                        password_sid,
                        biometric_sid,
                    },
                )))
            }
            _ => Err(km_err!(
                InvalidArgument,
                "invalid key algorithm for transport key"
            )),
        }
    }

    pub fn complete_remote_wrapped_import(
        &mut self,
        pending: RemoteWrappedImport,
        masked_transport_key: Vec<u8>,
    ) -> Result<KeyCreationResult, Error> {
        let RemoteWrappedImport {
            wrapped_key_data,
            masking_key,
            password_sid,
            biometric_sid,
            ..
        } = pending;
        self.finish_import_wrapped_key(
            &wrapped_key_data,
            &masked_transport_key,
            &masking_key,
            password_sid,
            biometric_sid,
        )
    }

    fn finish_import_wrapped_key(
        &mut self,
        wrapped_key_data: &[u8],
        masked_transport_key: &[u8],
        masking_key: &[u8],
        password_sid: i64,
        biometric_sid: i64,
    ) -> Result<KeyCreationResult, Error> {
        // Decode the ASN.1 DER encoded `SecureKeyWrapper`.
        let mut secure_key_wrapper = SecureKeyWrapper::from_der(wrapped_key_data)
            .map_err(|e| der_err!(e, "failed to parse SecureKeyWrapper"))?;

        if secure_key_wrapper.version != SECURE_KEY_WRAPPER_VERSION {
            return Err(km_err!(
                InvalidArgument,
                "invalid version in Secure Key Wrapper."
            ));
        }

        if masked_transport_key.len() != masking_key.len() {
            return Err(km_err!(
                InvalidArgument,
                "masked transport key is {} bytes, but masking key is {} bytes",
                masked_transport_key.len(),
                masking_key.len()
            ));
        }

        let unmasked_transport_key: Vec<u8> = masked_transport_key
            .iter()
            .zip(masking_key)
            .map(|(x, y)| x ^ y)
            .collect();

        let aes_transport_key =
            aes::Key::Aes256(unmasked_transport_key.try_into().map_err(|_e| {
                km_err!(
                    InvalidArgument,
                    "transport key len {} not correct for AES-256 key",
                    masked_transport_key.len()
                )
            })?);

        // Validate the size of the IV and match the `aes::GcmMode` based on the tag size.
        let iv_len = secure_key_wrapper.initialization_vector.len();
        if iv_len != aes::GCM_NONCE_SIZE {
            return Err(km_err!(
                InvalidArgument,
                "IV length is of {} bytes, which should be of {} bytes",
                iv_len,
                aes::GCM_NONCE_SIZE
            ));
        }
        let tag_len = secure_key_wrapper.tag.len();
        let gcm_mode = match tag_len {
            12 => crypto::aes::GcmMode::GcmTag12 {
                nonce: secure_key_wrapper.initialization_vector.try_into()
                .unwrap(/* safe: len checked */),
            },
            13 => crypto::aes::GcmMode::GcmTag13 {
                nonce: secure_key_wrapper.initialization_vector.try_into()
                .unwrap(/* safe: len checked */),
            },
            14 => crypto::aes::GcmMode::GcmTag14 {
                nonce: secure_key_wrapper.initialization_vector.try_into()
                .unwrap(/* safe: len checked */),
            },
            15 => crypto::aes::GcmMode::GcmTag15 {
                nonce: secure_key_wrapper.initialization_vector.try_into()
                .unwrap(/* safe: len checked */),
            },
            16 => crypto::aes::GcmMode::GcmTag16 {
                nonce: secure_key_wrapper.initialization_vector.try_into()
                .unwrap(/* safe: len checked */),
            },
            v => {
                return Err(km_err!(
                    InvalidMacLength,
                    "want 12-16 byte tag for AES-GCM not {} bytes",
                    v
                ))
            }
        };

        // Decrypt the encrypted key to be imported, using the ASN.1 DER (re-)encoding of the key
        // description as the AAD.
        let mut op = self.imp.aes.begin_aead(
            OpaqueOr::Explicit(aes_transport_key),
            gcm_mode,
            crypto::SymmetricOperation::Decrypt,
        )?;
        op.update_aad(
            &cert::asn1_der_encode(&secure_key_wrapper.key_description)
                .map_err(|e| der_err!(e, "failed to re-encode SecureKeyWrapper"))?,
        )?;

        let mut imported_key_data = op.update(secure_key_wrapper.encrypted_key)?;
        imported_key_data.try_extend_from_slice(&op.update(secure_key_wrapper.tag)?)?;
        imported_key_data.try_extend_from_slice(&op.finish()?)?;

        // The `Cow::to_mut()` call will not clone, because `from_der()` invokes
        // `AuthorizationList::decode_value()` which creates the owned variant.
        let imported_key_params: &mut Vec<KeyParam> =
            secure_key_wrapper.key_description.key_params.auths.to_mut();
        if let Some(secure_id) = get_opt_tag_value!(&*imported_key_params, UserSecureId)? {
            let secure_id = *secure_id;
            // If both the Password and Fingerprint bits are set in UserSecureId, the password SID
            // should be used, because biometric auth tokens contain both password and fingerprint
            // SIDs, but password auth tokens only contain the password SID.
            if (secure_id & (HardwareAuthenticatorType::Password as u64)
                == (HardwareAuthenticatorType::Password as u64))
                && (secure_id & (HardwareAuthenticatorType::Fingerprint as u64)
                    == (HardwareAuthenticatorType::Fingerprint as u64))
            {
                imported_key_params
                    .retain(|key_param| !matches!(key_param, KeyParam::UserSecureId(_)));
                imported_key_params.try_push(KeyParam::UserSecureId(password_sid as u64))?;
            } else if secure_id & (HardwareAuthenticatorType::Password as u64)
                == (HardwareAuthenticatorType::Password as u64)
            {
                imported_key_params
                    .retain(|key_param| !matches!(key_param, KeyParam::UserSecureId(_)));
                imported_key_params.try_push(KeyParam::UserSecureId(password_sid as u64))?;
            } else if secure_id & (HardwareAuthenticatorType::Fingerprint as u64)
                == (HardwareAuthenticatorType::Fingerprint as u64)
            {
                imported_key_params
                    .retain(|key_param| !matches!(key_param, KeyParam::UserSecureId(_)));
                imported_key_params.try_push(KeyParam::UserSecureId(biometric_sid as u64))?;
            }
        };

        // There is no way for clients to pass CERTIFICATE_NOT_BEFORE and CERTIFICATE_NOT_AFTER.
        // importWrappedKey must use validity with no well-defined expiration date.
        imported_key_params.try_push(KeyParam::CertificateNotBefore(UNDEFINED_NOT_BEFORE))?;
        imported_key_params.try_push(KeyParam::CertificateNotAfter(UNDEFINED_NOT_AFTER))?;

        self.import_key(
            imported_key_params,
            KeyFormat::try_from(secure_key_wrapper.key_description.key_format).map_err(|_e| {
                km_err!(
                    UnsupportedKeyFormat,
                    "could not convert the provided keyformat {}",
                    secure_key_wrapper.key_description.key_format
                )
            })?,
            &imported_key_data,
            None,
            KeyImport::Wrapped,
        )
    }

    pub(crate) fn upgrade_key(
        &mut self,
        keyblob_to_upgrade: &[u8],
        upgrade_params: Vec<KeyParam>,
    ) -> Result<Vec<u8>, Error> {
        let (mut keyblob, mut modified) =
            match self.keyblob_parse_decrypt_backlevel(keyblob_to_upgrade, &upgrade_params) {
                Ok(result) => (result.keyblob, result.kek_context_is_outdated),
                Err(e) => match e.kind() {
                    ErrorKind::Hal(ErrorCode::KeyRequiresUpgrade, _) => {
                        // Because `keyblob_parse_decrypt_backlevel` explicitly allows back-level
                        // versioned keys, a `KeyRequiresUpgrade` error indicates that the keyblob
                        // looks to be in legacy format.  Try to convert it.
                        let legacy_handler = self.dev.legacy_key.as_mut().ok_or_else(|| {
                            km_err!(KeymintNotConfigured, "no legacy key handler")
                        })?;
                        (
                            legacy_handler.convert_legacy_key(
                                keyblob_to_upgrade,
                                &upgrade_params,
                                self.boot_info.as_ref().ok_or_else(|| {
                                    km_err!(HardwareNotYetAvailable, "no boot info")
                                })?,
                                self.hw_info.security_level,
                            )?,
                            // Force the emission of a new keyblob even if versions are the same.
                            true,
                        )
                    }
                    _ => return Err(e),
                },
            };

        fn upgrade(v: &mut u32, curr: u32, _name: &str) -> Result<bool, Error> {
            match (*v).cmp(&curr) {
                Ordering::Less => {
                    *v = curr;
                    Ok(true)
                }
                Ordering::Equal => Ok(false),
                Ordering::Greater => {
                    // We allow patchlevel downgrades.
                    // error!("refusing to downgrade {name} from {v} to {curr}");
                    // Err(km_err!(
                    //     InvalidArgument,
                    //     "keyblob with future {} {} (current {})",
                    //     name,
                    //     v,
                    //     curr
                    // ))
                    *v = curr;
                    Ok(true)
                }
            }
        }

        for chars in &mut keyblob.characteristics {
            if chars.security_level != self.hw_info.security_level {
                continue;
            }
            for param in &mut chars.authorizations {
                match param {
                    KeyParam::OsVersion(v) => {
                        if let Some(hal_info) = &self.hal_info {
                            if hal_info.os_version == 0 {
                                // Special case: upgrades to OS version zero are always allowed.
                                warn!("forcing upgrade to OS version 0");
                                modified |= *v != 0;
                                *v = 0;
                            } else {
                                modified |= upgrade(v, hal_info.os_version, "OS version")?;
                            }
                        } else {
                            error!("OS version not available, can't upgrade from {v}");
                        }
                    }
                    KeyParam::OsPatchlevel(v) => {
                        if let Some(hal_info) = &self.hal_info {
                            modified |= upgrade(v, hal_info.os_patchlevel, "OS patchlevel")?;
                        } else {
                            error!("OS patchlevel not available, can't upgrade from {v}");
                        }
                    }
                    KeyParam::VendorPatchlevel(v) => {
                        if let Some(hal_info) = &self.hal_info {
                            modified |=
                                upgrade(v, hal_info.vendor_patchlevel, "vendor patchlevel")?;
                        } else {
                            error!("vendor patchlevel not available, can't upgrade from {v}");
                        }
                    }
                    KeyParam::BootPatchlevel(v) => {
                        if let Some(boot_info) = &self.boot_info {
                            modified |= upgrade(v, boot_info.boot_patchlevel, "boot patchlevel")?;
                        } else {
                            error!("boot patchlevel not available, can't upgrade from {v}");
                        }
                    }
                    _ => {}
                }
            }
        }

        if !modified {
            // No upgrade needed, return empty data to indicate existing keyblob can still be used.
            return Ok(Vec::new());
        }

        // Now re-build the keyblob. Use a potentially fresh key encryption key and context, and
        // potentially a new secure deletion secret slot. (The old slot will be released when
        // Keystore performs the corresponding `deleteKey` operation on the old keyblob.)
        let kek_context = self.dev.keys.kek_context()?;
        let root_kek = self.root_kek(&kek_context)?;
        let hidden = tag::hidden(&upgrade_params, self.root_of_trust()?)?;
        let encrypted_keyblob = keyblob::encrypt(
            self.hw_info.security_level,
            match &mut self.dev.sdd_mgr {
                None => None,
                Some(mr) => Some(&mut **mr),
            },
            &*self.imp.aes,
            &*self.imp.hkdf,
            &mut *self.imp.rng,
            &root_kek,
            &kek_context,
            keyblob,
            hidden,
            keyblob::SlotPurpose::KeyUpgrade,
        )?;
        Ok(encrypted_keyblob.into_vec()?)
    }
}

fn needs_attestation_ids(params: &[KeyParam]) -> bool {
    params.iter().any(|param| {
        matches!(
            param,
            KeyParam::AttestationIdBrand(_)
                | KeyParam::AttestationIdDevice(_)
                | KeyParam::AttestationIdProduct(_)
                | KeyParam::AttestationIdSerial(_)
                | KeyParam::AttestationIdImei(_)
                | KeyParam::AttestationIdSecondImei(_)
                | KeyParam::AttestationIdMeid(_)
                | KeyParam::AttestationIdManufacturer(_)
                | KeyParam::AttestationIdModel(_)
        )
    })
}

/// Validate a remote wrapping key's characteristics/params and build the
/// algorithm string the B-side `decrypt` task understands (e.g.
/// `RSA/OAEP/SHA-256/MGF1-SHA1`).
fn remote_wrapping_key_algorithm(chars: &[KeyParam], params: &[KeyParam]) -> Result<String, Error> {
    tag::check_rsa_wrapping_key_params(chars, params)?;
    crate::operation::remote_decrypt_algorithm(chars, params)
}

/// Allocate an independent 128-bit random identity for a remote key.
fn new_remote_alias(rng: &mut dyn crypto::Rng) -> String {
    let mut bytes = [0u8; 16];
    rng.fill_bytes(&mut bytes);
    format!("ommega-remote-{:032x}", u128::from_be_bytes(bytes))
}

/// Derives a deterministic positive certificate serial from `(alias, challenge)`,
/// mirroring client-a's `effectiveCertificateSerial`.  The first 8 bytes of
/// SHA-256(alias || base64(challenge)) are treated as a positive big-endian
/// integer.  This gives the B-side a readable decimal serial instead of a random
/// 16-byte TEE value (which renders as garbage in attestation viewers).
fn derive_remote_serial(alias: &str, challenge: &[u8]) -> Option<Vec<u8>> {
    use base64::Engine as _;
    if alias.is_empty() {
        return None;
    }
    let mut seed = alias.as_bytes().to_vec();
    seed.extend_from_slice(
        base64::engine::general_purpose::STANDARD
            .encode(challenge)
            .as_bytes(),
    );
    let digest = self_hash_sha256(&seed);
    if digest.is_empty() {
        return None;
    }
    // Take the first 8 bytes as a positive integer.
    let mut n = 0u64;
    for &b in digest.iter().take(8) {
        n = (n << 8) | u64::from(b);
    }
    if n == 0 {
        Some(vec![1])
    } else {
        let bytes = n.to_be_bytes();
        // Trim leading zeros, keep at least one byte.
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        Some(bytes[start..].to_vec())
    }
}

/// SHA-256 digest via OpenSSL.
fn self_hash_sha256(data: &[u8]) -> Vec<u8> {
    openssl::sha::sha256(data).to_vec()
}

/// 从 `remote_identity` 读回 B 真机的 `device_locked` / `verified_boot_state`，供本地
/// 签的叶子证书对齐 RootOfTrust。无文件或无字段返回 None，本机值继续生效。
fn load_remote_boot_override(fallback: &keymint::BootInfo) -> Option<keymint::BootInfo> {
    let text = remote_identity_text()?;
    let mut locked: Option<i32> = None;
    let mut state: Option<i32> = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("device_locked=") {
            locked = v.trim().parse().ok();
        } else if let Some(v) = line.strip_prefix("verified_boot_state=") {
            state = v.trim().parse().ok();
        }
    }
    let locked = locked?;
    let state = state?;
    let from_remote = keymint::VerifiedBootState::try_from(state)
        .unwrap_or(keymint::VerifiedBootState::Unverified);
    // 只允许往「更严格」的方向抬：remote_identity 可能写着 unlocked / Unverified，
    // 拿它盖掉本机已锁定的说法会与 daemon 锁定的 ro.boot.vbmeta 属性矛盾。
    let boot_state = if boot_state_rank(from_remote) > boot_state_rank(fallback.verified_boot_state)
    {
        fallback.verified_boot_state
    } else {
        from_remote
    };
    Some(keymint::BootInfo {
        verified_boot_key: fallback.verified_boot_key.clone(),
        device_boot_locked: locked != 0 || fallback.device_boot_locked,
        verified_boot_state: boot_state,
        // 摘要一律用本机的：ro.boot.vbmeta.digest 是只读 boot 属性，resetprop 改不动，
        // 链里写别人的摘要就是自相矛盾（应用会判「Verified Boot 摘要不匹配」）。
        verified_boot_hash: fallback.verified_boot_hash.clone(),
        boot_patchlevel: fallback.boot_patchlevel,
    })
}

/// boot 状态越好越靠前（0 = verified 最好，3 = failed 最差）。
fn boot_state_rank(state: keymint::VerifiedBootState) -> i32 {
    match state {
        keymint::VerifiedBootState::Verified => 0,
        keymint::VerifiedBootState::SelfSigned => 1,
        keymint::VerifiedBootState::Unverified => 2,
        keymint::VerifiedBootState::Failed => 3,
    }
}

/// 读 `remote_identity` 的文本内容并缓存 5 秒：每笔本地铸证都要读它对齐 RootOfTrust，
/// 文件仅一百多字节；5 秒已能挡掉绝大多数重复读，又能跟上 B 侧的 boot 状态变化。
fn remote_identity_text() -> Option<String> {
    // 单一数据根：daemon 与 TA 都读写 /data/misc/keystore/ommega。
    const PATH: &str = "/data/misc/keystore/ommega/remote_identity";
    static CACHE: std::sync::OnceLock<std::sync::Mutex<Option<(String, std::time::Instant)>>> =
        std::sync::OnceLock::new();
    const TTL: std::time::Duration = std::time::Duration::from_secs(5);
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((text, at)) = guard.as_ref() {
            if at.elapsed() < TTL {
                return Some(text.clone());
            }
        }
    }
    let text = std::fs::read_to_string(PATH).ok()?;
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((text.clone(), std::time::Instant::now()));
    }
    Some(text)
}

/// 存档的来源标记：哪台服务器、哪个装置 ID、哪一次开机写的。
///
/// 根侧守护只认「当前配置 + 本次开机」写下的存档；配置换过，或者不是这次开机
/// 写的，一律当作过期清掉。少了这几个标记，换服务器之后旧 B 的值还会一直被刷
/// 到属性上。
fn identity_source_marks() -> String {
    const CONFIG: &str = "/data/misc/keystore/ommega/config";
    const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";
    let mut out = String::new();
    let config = std::fs::read_to_string(CONFIG).unwrap_or_default();
    for (key, mark) in [("url", "source_url"), ("device_id", "source_device_id")] {
        let value = config.lines().find_map(|line| {
            let (k, v) = line.split_once(':')?;
            (k.trim() == key).then(|| v.trim())
        });
        let Some(value) = value else { continue };
        if value.is_empty() || value.contains('\n') {
            continue;
        }
        out.push_str(mark);
        out.push('=');
        out.push_str(value);
        out.push('\n');
    }
    if let Ok(text) = std::fs::read_to_string(BOOT_ID) {
        let text = text.trim();
        if !text.is_empty() && !text.contains('\n') {
            out.push_str("boot_id=");
            out.push_str(text);
            out.push('\n');
        }
    }
    // 拿不到开机标识的时候也要有个时间可判：根侧拿它和开机时刻比。
    if let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        out.push_str(&format!("written_at={}\n", now.as_secs()));
    }
    out
}

/// 把远端叶子里的设备身份写到 state 文件，内容没变就不重写。
/// TA 只写文件，resetprop 和重启 zygote 由 root 侧 daemon 负责。
fn persist_remote_identity(leaf_der: &[u8]) {
    const PATH: &str = "/data/misc/keystore/ommega/remote_identity";
    let Some(identity) = crate::cert::parse_remote_device_identity(leaf_der) else {
        return;
    };
    let mut out = String::new();
    for (key, value) in [
        ("brand", identity.brand),
        ("device", identity.device),
        ("product", identity.product),
        ("manufacturer", identity.manufacturer),
        ("model", identity.model),
        ("serial", identity.serial),
    ] {
        let Some(value) = value else { continue };
        let Ok(text) = core::str::from_utf8(&value) else {
            continue;
        };
        if text.is_empty() || text.contains('\n') {
            continue;
        }
        out.push_str(key);
        out.push('=');
        out.push_str(text);
        out.push('\n');
    }
    if let Some(hash) = identity.verified_boot_hash {
        if !hash.is_empty() {
            out.push_str("vbmeta_digest=");
            for byte in hash {
                out.push_str(&format!("{byte:02x}"));
            }
            out.push('\n');
        }
    }
    // boot 锁定状态统一写 locked / Verified，不跟远端链的值走：本文件是本地签
    // （ATTEST_KEY 子钥）唯一的 ROT 来源，必须与 daemon 的 `lock_down_boot_state`
    // 锁定的 ro.boot.vbmeta.device_state / verifiedbootstate 一致。
    out.push_str("device_locked=1\n");
    out.push_str("verified_boot_state=0\n");
    if let Ok(Some(rot)) = crate::cert::parse_remote_root_of_trust(leaf_der) {
        // 只记录、不采用：排障时可看出远端声称了什么。
        log::debug!(
            "remote ROT claims locked={} state={} (ignored, local claim wins)",
            rot.device_locked,
            rot.verified_boot_state
        );
    }
    if let Some(patch) = identity.boot_patchlevel {
        out.push_str(&format!("boot_patchlevel={patch}\n"));
    }
    out.push_str(&identity_source_marks());
    if out.is_empty() {
        return;
    }
    if std::fs::read_to_string(PATH).ok().as_deref() == Some(out.as_str()) {
        return;
    }
    // 先写临时文件再 rename：根侧读到的要么是完整的旧档、要么是完整的新档。
    // 直接截断重写的话，守护可能刚好读到只写了一半、少了末尾标记的那份，
    // 把它当成过期存档删掉。
    let tmp = format!("{PATH}.tmp");
    let written = std::fs::write(&tmp, out.as_bytes()).and_then(|()| std::fs::rename(&tmp, PATH));
    match written {
        Ok(()) => log::info!("remote device identity updated ({} bytes)", out.len()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            log::warn!("write {PATH} failed: {e}");
        }
    }
}

/// Extracts the A-side key-generation parameters from `params` into a
/// [`device::RemoteAttestParams`] so the B-side TEE mints a key matching what
/// the app requested (not a fixed EC-P256 default).  Mirrors the fields
/// client-a forwards inside `device_attest_context`.
fn extract_remote_attest_params(params: &[KeyParam]) -> device::RemoteAttestParams {
    let mut out = device::RemoteAttestParams::default();
    for p in params {
        match p {
            KeyParam::Algorithm(kmr_wire::keymint::Algorithm::Rsa) => out.key_algorithm = Some(1),
            KeyParam::Algorithm(kmr_wire::keymint::Algorithm::Ec) => out.key_algorithm = Some(3),
            KeyParam::KeySize(KeySizeInBits(bits)) => out.key_size = Some(*bits as i32),
            KeyParam::EcCurve(curve) => out.ec_curve = Some(*curve as i32),
            KeyParam::Purpose(purpose) => out.purpose.push(*purpose as i32),
            KeyParam::Digest(digest) => out.digest.push(*digest as i32),
            KeyParam::RsaOaepMgfDigest(digest) => out.mgf_digest = Some(*digest as i32),
            KeyParam::Padding(padding) => out.padding.push(*padding as i32),
            KeyParam::RsaPublicExponent(exponent) => out.rsa_public_exponent = Some(exponent.0),
            KeyParam::CertificateSubject(subject) => {
                out.certificate_subject = Some(subject.clone())
            }
            KeyParam::CertificateNotBefore(date) => {
                out.certificate_not_before_ms = Some(date.ms_since_epoch)
            }
            KeyParam::CertificateNotAfter(date) => {
                out.certificate_not_after_ms = Some(date.ms_since_epoch)
            }
            // 时间授权：本地 TA 自己也执行它们，中继那边还得写进证书授权集（400/401/402）。
            KeyParam::ActiveDatetime(date) => out.active_datetime_ms = Some(date.ms_since_epoch),
            KeyParam::OriginationExpireDatetime(date) => {
                out.origination_expire_ms = Some(date.ms_since_epoch)
            }
            KeyParam::UsageExpireDatetime(date) => out.usage_expire_ms = Some(date.ms_since_epoch),
            KeyParam::UsageCountLimit(limit) => out.usage_count_limit = Some(*limit),
            // User-authentication / authorization-list tags. These are copy-only
            // in the leaf: the local software path enforces the policy from the
            // key blob and derives the AuthorizationList from the *key params*
            // (`cert::AuthorizationList::new`), so the remote path has to carry
            // them too — otherwise a remotely minted leaf claims
            // `NO_AUTH_REQUIRED` for an auth-bound key (TrustAttestor:
            // `hardware.attestation.user_auth_metadata` /
            // `hardware.attestation.user_auth_policy`).
            // `UserSecureId` (502) *is* forwarded: the B-side real TEE needs it
            // to bind the key to a user, and it is the only auth tag the server
            // keybox layer deliberately skips when writing the leaf (AOSP emits
            // the SID for `importWrappedKey()` only).
            KeyParam::UserSecureId(sid) => out.user_auth.push((502, *sid as i64)),
            KeyParam::NoAuthRequired => out.user_auth.push((503, 1)),
            KeyParam::UserAuthType(v) => out.user_auth.push((504, i64::from(*v))),
            KeyParam::AuthTimeout(v) => out.user_auth.push((505, i64::from(*v))),
            KeyParam::AllowWhileOnBody => out.user_auth.push((506, 1)),
            KeyParam::TrustedUserPresenceRequired => out.user_auth.push((507, 1)),
            KeyParam::TrustedConfirmationRequired => out.user_auth.push((508, 1)),
            KeyParam::UnlockedDeviceRequired => out.user_auth.push((509, 1)),
            _ => {}
        }
    }
    out
}

/// 算出设备 ID 证明要随请求带给中继的 `(tag, 值)` 列表。
/// 值一律取本机那套（`config [device]` / `AttestationIdInfo`），调用方上报值对不上
/// 本机真值即回 `CannotAttestIds`；绝不把调用方报的原值写进叶子。
fn remote_attestation_ids(
    params: &[KeyParam],
    ids: &crate::AttestationIdInfo,
) -> Result<Vec<(u32, Vec<u8>)>, Error> {
    let requested = cert::AttestationIds::new_from_key_params(params)?;
    if requested.is_empty() {
        return Ok(Vec::new());
    }
    requested.check_match(ids)?;
    let mut out = Vec::new();
    for p in params {
        // 中继/服务端认识的就是 710..717 与 723（第二个 IMEI）这套编号。
        let (tag, value) = match p {
            KeyParam::AttestationIdBrand(_) => (710, ids.brand.as_slice()),
            KeyParam::AttestationIdDevice(_) => (711, ids.device.as_slice()),
            KeyParam::AttestationIdProduct(_) => (712, ids.product.as_slice()),
            KeyParam::AttestationIdSerial(_) => (713, ids.serial.as_slice()),
            KeyParam::AttestationIdImei(_) => (714, ids.imei.as_slice()),
            KeyParam::AttestationIdMeid(_) => (715, ids.meid.as_slice()),
            KeyParam::AttestationIdManufacturer(_) => (716, ids.manufacturer.as_slice()),
            KeyParam::AttestationIdModel(_) => (717, ids.model.as_slice()),
            KeyParam::AttestationIdSecondImei(_) => (723, ids.imei2.as_slice()),
            _ => continue,
        };
        if value.is_empty() {
            // 本机缺这项真值（如没读到 IMEI）即签不了这一项，回错误而不是空字符串。
            return Err(km_err!(
                CannotAttestIds,
                "no local value for attestation ID tag {}",
                tag
            ));
        }
        out.try_push((tag, value.to_vec()))?;
    }
    Ok(out)
}

/// 回来的叶子证书是不是这把公钥。「只铸证」时用它兜住「服务端签的却是别人的钥匙」：
/// 对不上就本地重铸，绝不把一张配不上私钥的证书发给应用。
fn leaf_matches_public_key(leaf_der: &[u8], spki_der: &[u8]) -> bool {
    let Ok(cert) = x509_cert::Certificate::from_der(leaf_der) else {
        return false;
    };
    cert.tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map(|der| der == spki_der)
        .unwrap_or(false)
}

/// 此次 generateKey 是否要求「必须用户认证」的 key。
/// 这类 key 一律本地生成、走本地 keybox：B 端拿不到 auth token（TEE 用硬件密钥签的
/// HMAC，伪造不了），远程签名必然 -26；而丢掉 504/505 又会让叶子声称 NO_AUTH_REQUIRED。
/// 认证策略本就由本机 Keystore2 管，本地路径能给出完整授权列表。
fn requests_user_auth(params: &[KeyParam]) -> bool {
    params
        .iter()
        .any(|p| matches!(p, KeyParam::UserAuthType(_) | KeyParam::AuthTimeout(_)))
}

/// 只用于 ECDH 的 key（`PURPOSE_AGREE_KEY` 且无签名/解密用途）。
/// 这类 key 恒本地生成、本地算 ECDH：B 的 `AGREE_KEY` 返回 -49 后 TEE 会进入坏状态
/// （连签名都 -1000），而探针只看协商出的 secret，不验证书链。
fn agrees_only(params: &[KeyParam]) -> bool {
    let mut purposes = params.iter().filter_map(|p| match p {
        KeyParam::Purpose(purpose) => Some(*purpose),
        _ => None,
    });
    let mut only_agree = false;
    for purpose in purposes.by_ref() {
        match purpose {
            keymint::KeyPurpose::AgreeKey => only_agree = true,
            _ => return false,
        }
    }
    only_agree
}

#[cfg(test)]
mod remote_alias_tests {
    use super::*;

    struct CountingRng(u8);

    impl crypto::Rng for CountingRng {
        fn add_entropy(&mut self, _data: &[u8]) {}

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            self.0 += 1;
            dest.fill(self.0);
        }
    }

    #[test]
    fn each_key_creation_allocates_one_random_alias() {
        let mut rng = CountingRng(0);
        let first = new_remote_alias(&mut rng);
        let second = new_remote_alias(&mut rng);
        assert_ne!(first, second);
        assert_eq!(first, "ommega-remote-01010101010101010101010101010101");
        assert_eq!(second, "ommega-remote-02020202020202020202020202020202");
        assert_eq!(rng.0, 2);
        // Reusing the allocated identity also preserves the derived serial.
        let serial = derive_remote_serial(&first, b"same challenge");
        assert_eq!(serial, derive_remote_serial(&first, b"same challenge"));
        assert_ne!(serial, derive_remote_serial(&second, b"same challenge"));
    }

    #[test]
    fn remote_wrapping_key_algorithm_matches_b_side_oaep_default() {
        use kmr_wire::keymint::{Algorithm, PaddingMode};

        let chars = vec![
            KeyParam::Algorithm(Algorithm::Rsa),
            KeyParam::KeySize(KeySizeInBits(2048)),
            KeyParam::Purpose(KeyPurpose::WrapKey),
            KeyParam::Padding(PaddingMode::RsaOaep),
            KeyParam::Digest(Digest::Sha256),
            KeyParam::RsaOaepMgfDigest(Digest::Sha1),
        ];
        let params = vec![
            KeyParam::Padding(PaddingMode::RsaOaep),
            KeyParam::Digest(Digest::Sha256),
        ];
        assert_eq!(
            remote_wrapping_key_algorithm(&chars, &params).unwrap(),
            "RSA/OAEP/SHA-256/MGF1-SHA1"
        );

        let mut ec = chars.clone();
        ec[0] = KeyParam::Algorithm(Algorithm::Ec);
        assert!(remote_wrapping_key_algorithm(&ec, &params).is_err());

        let mut no_wrap = chars.clone();
        no_wrap.retain(|p| !matches!(p, KeyParam::Purpose(KeyPurpose::WrapKey)));
        no_wrap.push(KeyParam::Purpose(KeyPurpose::Sign));
        assert!(remote_wrapping_key_algorithm(&no_wrap, &params).is_err());
    }
}
