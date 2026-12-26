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

//! Traits representing access to device-specific information and functionality.

use crate::coset::{iana, AsCborValue, CoseSign1Builder, HeaderBuilder};
use kmr_common::{
    crypto, crypto::aes, crypto::hmac, crypto::KeyMaterial, crypto::OpaqueOr, keyblob, log_unimpl,
    unimpl, Error,
};
use kmr_wire::{keymint, rpc, secureclock::TimeStampToken, CborError};
use log::error;
use std::{boxed::Box, vec::Vec};

use crate::rkp::serialize_cbor;

/// Context used to derive the hardware backed key for computing HMAC in
/// IRemotelyProvisionedComponent.
pub const RPC_HMAC_KEY_CONTEXT: &[u8] = b"Key to MAC public keys";

/// Length (in bytes) of the HMAC key used in IRemotelyProvisionedComponent.
pub const RPC_HMAC_KEY_LEN: usize = 32;

/// Combined collection of trait implementations that must be provided.
pub struct Implementation {
    /// Retrieval of root key material.
    pub keys: Box<dyn RetrieveKeyMaterial>,

    /// Retrieval of attestation certificate signing information.
    pub sign_info: Option<Box<dyn RetrieveCertSigningInfo>>,

    /// Optional remote TEE backend (A-side remote relay).  When present and
    /// enabled, attestation chains are minted by a B-side real TEE through the
    /// relay_server, and sign/decrypt for remote keys are forwarded there.
    pub remote: Option<Box<dyn RemoteBackend>>,

    /// Retrieval of attestation ID information.
    pub attest_ids: Option<Box<dyn RetrieveAttestationIds>>,

    /// Secure deletion secret manager.  If not available, rollback-resistant
    /// keys will not be supported.
    pub sdd_mgr: Option<Box<dyn keyblob::SecureDeletionSecretManager>>,

    /// Retrieval of bootloader status.
    pub bootloader: Box<dyn BootloaderStatus>,

    /// Storage key wrapping. If not available `convertStorageKeyToEphemeral()` will not be
    /// supported
    pub sk_wrapper: Option<Box<dyn StorageKeyWrapper>>,

    /// Trusted user presence indicator.
    pub tup: Box<dyn TrustedUserPresence>,

    /// Legacy key conversion handling.
    pub legacy_key: Option<Box<dyn keyblob::LegacyKeyHandler>>,

    /// Retrieval of artifacts related to the device implementation of IRemotelyProvisionedComponent
    /// (IRPC) HAL.
    pub rpc: Box<dyn RetrieveRpcArtifacts>,
}

/// Functionality related to retrieval of device-specific key material, and its subsequent use.
/// The caller is generally expected to drop the key material as soon as it is done with it.
pub trait RetrieveKeyMaterial: Send {
    /// Retrieve the root key used for derivation of a per-keyblob key encryption key (KEK), passing
    /// in any opaque context.
    fn root_kek(&self, context: &[u8]) -> Result<OpaqueOr<hmac::Key>, Error>;

    /// Retrieve any opaque (but non-confidential) context needed for future calls to `root_kek`.
    /// Context should not include confidential data (it will be stored in the clear).
    fn kek_context(&self) -> Result<Vec<u8>, Error> {
        // Default implementation is to have an empty KEK retrieval context.
        Ok(Vec::new())
    }

    /// Retrieve the key agreement key used for shared secret negotiation.
    fn kak(&self) -> Result<OpaqueOr<aes::Key>, Error>;

    /// Install the device HMAC agreed by shared secret negotiation into hardware (optional).
    fn hmac_key_agreed(&self, _key: &crypto::hmac::Key) -> Option<Box<dyn DeviceHmac>> {
        // By default, use a software implementation that holds the key in memory.
        None
    }

    /// Retrieve the hardware backed secret used for UNIQUE_ID generation.
    fn unique_id_hbk(&self, ckdf: &dyn crypto::Ckdf) -> Result<crypto::hmac::Key, Error> {
        // By default, use CKDF on the key agreement secret to derive a key.
        let unique_id_label = b"UniqueID HBK 32B";
        ckdf.ckdf(&self.kak()?, unique_id_label, &[], 32)
            .map(crypto::hmac::Key::new)
    }

    /// Build the HMAC input for a [`TimeStampToken`].  The default implementation produces
    /// data that matches the `ISecureClock` AIDL specification; this method should only be
    /// overridden for back-compatibility reasons.
    fn timestamp_token_mac_input(&self, token: &TimeStampToken) -> Result<Vec<u8>, Error> {
        crate::clock::timestamp_token_mac_input(token)
    }

    /// Checks if a KEK context is outdated.
    ///
    /// This method inspects the provided `kek_context` to determine if the security
    /// material it represents (e.g., a DICE policy) is older than the device's current
    /// security state. If so, this method should return `true`, signaling that the key
    /// needs to be re-wrapped with a new Key Encryption Key (KEK).
    fn kek_context_is_outdated(&self, _kek_context: &[u8]) -> Result<bool, Error> {
        Ok(false)
    }
}

/// Device HMAC calculation.
pub trait DeviceHmac: Send {
    /// Calculate the HMAC over the data using the agreed device HMAC key.
    fn hmac(&self, imp: &dyn crypto::Hmac, data: &[u8]) -> Result<Vec<u8>, Error>;

    /// Returns the key used for HMAC'ing data if available
    fn get_hmac_key(&self) -> Option<crypto::hmac::Key> {
        // By default we assume that the implementation cannot return a key
        None
    }
}

/// Identification of which attestation signing key is required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SigningKey {
    /// Use a batch key that is shared across multiple devices (to prevent the keys being used as
    /// device identifiers).
    Batch,
    /// Use a device-unique key for signing. Only supported for StrongBox.
    DeviceUnique,
}

/// Indication of preferred attestation signing algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SigningAlgorithm {
    /// Prefer to sign with an elliptic curve key.
    Ec,
    /// Prefer to sign with an RSA key.
    Rsa,
}

/// Indication of required signing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SigningKeyType {
    /// Indicates the preferred type of signing key.
    pub which: SigningKey,
    /// Indicates what is going to be signed, to allow implementations to (optionally) use EC / RSA
    /// signing keys for EC / RSA keys respectively.
    pub algo_hint: SigningAlgorithm,
}

/// Atomic snapshot of the device attestation signing state for one request.
#[derive(Clone)]
pub struct SigningInfoSnapshot {
    /// Signing key material used for the current request.
    pub signing_key: KeyMaterial,
    /// Certificate chain associated with `signing_key`.
    pub cert_chain: Vec<keymint::Certificate>,
    /// Identity digest that the signing material was loaded from.
    pub identity_digest: [u8; 32],
}

/// 从 A 端 App 转发给 B 端真 TEE 的建钥参数，对应 client-a 的 `device_attest_context`。
/// 缺项由 B 端按默认值处理（EC P-256、SHA-256 等）。
#[derive(Debug, Clone, Default)]
pub struct RemoteAttestParams {
    /// Raw KeyMint algorithm enum value (1 = RSA, 3 = EC).
    pub key_algorithm: Option<i32>,
    /// Key size in bits.
    pub key_size: Option<i32>,
    /// Raw `EcCurve` enum value.
    pub ec_curve: Option<i32>,
    /// Raw `KeyPurpose` enum values.
    pub purpose: Vec<i32>,
    /// Raw `Digest` enum values.
    pub digest: Vec<i32>,
    /// Raw `RsaOaepMgfDigest` value (MGF1 digest for RSA-OAEP), if specified.
    pub mgf_digest: Option<i32>,
    /// Raw `PaddingMode` enum values.
    pub padding: Vec<i32>,
    /// RSA public exponent (decimal).
    pub rsa_public_exponent: Option<u64>,
    /// DER-encoded certificate subject (X500Name).
    pub certificate_subject: Option<Vec<u8>>,
    /// Certificate validity bounds (ms since epoch).
    pub certificate_not_before_ms: Option<i64>,
    pub certificate_not_after_ms: Option<i64>,
    /// 时间授权（ms since epoch）：ACTIVE_DATETIME(400) / ORIGINATION_EXPIRE(401) /
    /// USAGE_EXPIRE(402)。它们必须随请求转给中继并写进证书授权集，否则链上声明
    /// 不出「生效/过期时间」，检测器会判密钥生效时间授权缺失。
    pub active_datetime_ms: Option<i64>,
    pub origination_expire_ms: Option<i64>,
    pub usage_expire_ms: Option<i64>,
    /// 使用次数上限（证书授权列表 tag 405），`setMaxUsageCount(1)` 会带上。
    pub usage_count_limit: Option<u32>,
    /// challenge 是本端替调用方补的（调用方没给 ATTESTATION_CHALLENGE）。
    /// 中继据此决定不往叶子里写证明扩展：没有 challenge 就没有证明，
    /// 真 TA 在这种情况下也只发 KeyUsage。
    pub synthetic_challenge: bool,
    /// Requesting KeyMint security level (raw `SecurityLevel` enum value:
    /// 1 = TEE, 2 = StrongBox). Forwarded so the relay tags the attestation
    /// extension (`attestationSecurityLevel`/`keymasterSecurityLevel`) with the
    /// same level the A-side reported. Defaults to TEE when absent.
    pub security_level: Option<i32>,
    /// User-authentication / authorization-list entries the app asked for, as
    /// `(KeyMint tag, raw value)` pairs:
    ///
    /// * `502` `USER_SECURE_ID` (the value the real TEE needs to bind the key to
    ///   a user; never written into the *attestation*, see below),
    /// * `503` `NO_AUTH_REQUIRED`, `506` `ALLOW_WHILE_ON_BODY`,
    ///   `507` `TRUSTED_USER_PRESENCE_REQUIRED`, `508`
    ///   `TRUSTED_CONFIRMATION_REQUIRED`, `509` `UNLOCKED_DEVICE_REQUIRED`
    ///   (NULL-valued tags — the value is only a presence marker),
    /// * `504` `USER_AUTH_TYPE` and `505` `AUTH_TIMEOUT` (integers).
    ///
    /// `UserSecureId` is marked `ULONG_REP` in the AIDL but the ASN.1
    /// `AuthorizationList` has a single `userSecureId` field, and AOSP's KeyMint
    /// only emits it for `importWrappedKey()` (see `cert.rs::encode_sid`). A
    /// normal attested key therefore exposes `USER_AUTH_TYPE` + `AUTH_TIMEOUT`
    /// and *no* SID — a leaf that instead says `NO_AUTH_REQUIRED` for a key the
    /// app created with `setUserAuthenticationRequired(true)` is
    /// self-contradictory, and one without `USER_AUTH_TYPE`/`AUTH_TIMEOUT` loses
    /// the policy entirely (TrustAttestor reports
    /// `hardware.attestation.user_auth_metadata` / `user_auth_policy`).
    pub user_auth: Vec<(u32, i64)>,
    /// 调用方要求写进叶子里的设备 ID（`(KeyMint tag, 值)`）。值一律取**本机那套**
    /// （`config [device]` / `AttestationIdInfo`），不是调用方上报的原值 ——
    /// 与 AOSP 的 `check_match` 语义一致：HAL 只签自己手里的真值，调用方报的值
    /// 对不上就回 `CannotAttestIds`。空 = 调用方没要求这一项。
    pub attestation_ids: Vec<(u32, Vec<u8>)>,
    /// 调用方自带的证明密钥（App AttestKey 委派）。有值时这把 key 的证书必须由
    /// B 端真 TEE 用那把已有的 ATTEST_KEY 原生签发，**不是**由本端软件 keybox 伪造。
    pub attestation_key: Option<RemoteAttestationKey>,
    /// SHA-256 of the device's APEX module info bundle (`KM_TAG_MODULE_HASH`,
    /// KeyMint tag 724), exactly as the local software keybox path already
    /// receives it through `PerformOpReq::SetAdditionalAttestationInfo`.
    ///
    /// AOSP requires KeyMint 4.0+ to echo this tag into the attestation
    /// extension; the local path does, but the remote path used to drop it, so
    /// a relay-minted leaf came back without `[724]` while
    /// `getSupplementaryAttestationInfo(MODULE_HASH)` still returned the local
    /// bundle — the mismatch verifiers report as "module hash omitted".
    pub module_hash: Option<Vec<u8>>,
    /// 调用方自己的叶子公钥（SPKI DER）。有值是「只铸证」模式：服务端只签一张叶子
    /// 证书，**不**生成也不保管私钥 —— 认证绑定的 key 私钥必须留在本机（auth token
    /// 与签名都在本机），否则远端那把钥匙永远签不出来。
    pub subject_public_key: Option<Vec<u8>>,
    /// `UNIQUE_ID` 的值（调用方要了 ID 证明时由本端算出来）。AOSP 把它写进
    /// `KeyDescription.uniqueId`；不传的话远端铸出的叶子这一栏永远是空的，和本地
    /// 出证不是同一个形状。
    pub unique_id: Option<Vec<u8>>,
}

/// 调用方指定的证据签发密钥在本端的引用（只留公开信息，私钥永远在 B）。
#[derive(Debug, Clone)]
pub struct RemoteAttestationKey {
    /// 该 key 在 B 端 session 里的 alias。
    pub alias: String,
    /// 本端保存的公开钥（SPKI DER），用于校验回来的父证书就是这一把。
    pub public_key: Vec<u8>,
    /// 那把 key 自己的证书 Subject（DER X.501 Name），随请求下发。
    pub issuer_subject_name: Vec<u8>,
    /// 这把 AK 铸在哪台 B（服务端 keybox 铸的为空）。
    ///
    /// 子钥请求钉回这台：另一台没有它的私钥，只会报 `issuer key ... is not
    /// available on this device`。
    pub device_id: Option<String>,
    /// 证明密钥的 key blob 本体（AOSP `AttestationKey.keyBlob`）。
    ///
    /// 真机的 `generateKey(.., attestationKey)` 直接把这个 blob 交给 HAL，不靠会话表。
    /// 只看 alias 的实现在这把 AK 不是本机铸的时候会报
    /// `issuer key ... is not available on this device`。
    pub key_blob: Vec<u8>,
}

/// 远程铸回来的证链（DER，叶子在前），以及铸它的那台 B（服务端 keybox 层为空）。
pub type RemoteAttestChain = (Vec<Vec<u8>>, Option<String>);

/// 认证绑定（`USER_AUTH_TYPE` / `AUTH_TIMEOUT`）的 key 出证落在哪里。由中继的策略
/// 决定，本端只照着做：
///
/// * `Local` —— 本机软件 keybox 铸，签名与认证都在本机（旧行为，也是默认）。
/// * `Device` —— 走 B 真机：真 TEE 铸证，私钥在 B，签名要 B 的 auth token（拿不到
///   时恒 -26，AOSP 语义上「没认证不让签」是对的）。
/// * `Server` —— 服务端 keybox 只铸叶子证书，私钥留本机：证书来自服务端对应级别的
///   身份，签名与认证仍在本机。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthBoundRoute {
    #[default]
    Local,
    Device,
    Server,
}

/// 远程 TEE 后端（A 端 relay）。开启时 A 端钥匙的证明由 B 端真 TEE 铸造，
/// 远程钥匙的 sign/decrypt 也转发过去。各方法在远端不可用时返回 `Ok(None)`，
/// TA 据此回落本地软件 keybox。
pub trait RemoteBackend: Send {
    /// Forward an attestation request.  Returns the B-side certificate chain
    /// (DER, leaf first) plus the B device that minted it (empty for the
    /// server keybox layer), or `None` if the remote is unavailable.
    /// 认证绑定 key 该走哪条路。默认本地：读不到策略（老中继 / 网络不通）时保持
    /// 现有行为，不会因为拿不准就把认证绑定的钥匙送去远程。
    fn auth_bound_route(&self) -> AuthBoundRoute {
        AuthBoundRoute::Local
    }

    fn attest(
        &self,
        challenge: &[u8],
        app_id_der: &[u8],
        alias: &str,
        cert_serial: Option<&[u8]>,
        params: &RemoteAttestParams,
    ) -> Result<Option<RemoteAttestChain>, Error>;

    /// Forward a sign request for a remote key.  Returns the signature bytes,
    /// or `None` if the remote is unavailable.
    ///
    /// `key_device` 是这把钥匙铸在哪台 B（keyblob 里 `RemoteRef::device_id`）。
    /// 带上它，服务端才能把请求钉回那一台 —— 另一台没有这把私钥。
    fn sign(
        &self,
        alias: &str,
        data: &[u8],
        algorithm: &str,
        key_device: Option<&str>,
    ) -> Result<Option<Vec<u8>>, Error>;

    /// Forward a decrypt request for a remote key.  Returns the plaintext, or
    /// `None` if the remote is unavailable.
    fn decrypt(
        &self,
        alias: &str,
        data: &[u8],
        algorithm: &str,
        key_device: Option<&str>,
    ) -> Result<Option<Vec<u8>>, Error>;

    /// Forward an ECDH agreement for a remote key (`data` is the peer public key,
    /// X.509 SubjectPublicKeyInfo DER).  Returns the shared secret, or `None` if
    /// the remote cannot do it.
    fn agree(
        &self,
        alias: &str,
        data: &[u8],
        algorithm: &str,
        key_device: Option<&str>,
    ) -> Result<Option<Vec<u8>>, Error> {
        let _ = (alias, data, algorithm, key_device);
        Ok(None)
    }

    /// Indicate whether the remote backend is currently enabled.
    fn enabled(&self) -> bool;

    /// Whether the TA may fall back to the local software keybox when the
    /// remote is unavailable.  Defaults to `true`.
    fn fallback_local(&self) -> bool {
        true
    }
}

/// Retrieval of attestation certificate signing information.  The caller is expected to drop key
/// material after use, but may cache public key material.
pub trait RetrieveCertSigningInfo: Send {
    /// Return a consistent signing snapshot for the specified `key_type`.  The `algo_hint`
    /// parameter indicates what is going to be signed, to allow implementations to (optionally)
    /// use EC / RSA signing keys for EC /RSA keys respectively.
    ///
    /// The returned `cert_chain` must satisfy:
    /// - `cert_chain[0]` holds the public key that corresponds to `signing_key`, and which is
    ///   signed by...
    /// - the keypair described by the second entry `cert_chain[1]`, which in turn is signed by...
    /// - ...
    /// - the final certificate in the chain should be a self-signed cert holding a Google root.
    fn signing_info(&self, key_type: SigningKeyType) -> Result<SigningInfoSnapshot, Error>;
}

/// Retrieval of attestation ID information.  This information will not change (so the caller can
/// cache this information after first invocation).
pub trait RetrieveAttestationIds: Send {
    /// Return the attestation IDs associated with the device, if ID attestation is supported.
    /// This method must return IDs, so should only be implemented if pre-provisioned IDs are
    /// always available.
    fn get(&self) -> Result<crate::AttestationIdInfo, Error>;

    /// Return the attestation IDs associated with the device, if available.  If ID attestation is
    /// supported, but ID values are not available yet, return `Ok(None)`.
    fn get_ids(&self) -> Result<Option<crate::AttestationIdInfo>, Error> {
        self.get().map(Some)
    }

    /// Destroy all attestation IDs associated with the device.
    fn destroy_all(&mut self) -> Result<(), Error>;
}

/// Bootloader status.
pub trait BootloaderStatus: Send {
    /// Indication of whether bootloader processing is complete
    fn done(&self) -> bool {
        // By default assume that the bootloader is done before KeyMint starts.
        true
    }
}

/// The trait that represents the device specific integration points required for the
/// implementation of IRemotelyProvisionedComponent (IRPC) HAL.
/// Note: The devices only supporting IRPC V3+ may ignore the optional IRPC V2 specific types in
/// the method signatures.
pub trait RetrieveRpcArtifacts: Send {
    /// Retrieve secret bytes (of the given output length) derived from a hardware backed key.
    /// For a given context, the output is deterministic.
    ///
    /// This method is used by the default implementation of `compute_hmac_sha256`. It is not
    /// needed if `compute_hmac_sha256` is provided with a non-default implementation that
    /// uses its own key.
    fn derive_bytes_from_hbk(
        &self,
        hkdf: &dyn crypto::Hkdf,
        context: &[u8],
        output_len: usize,
    ) -> Result<Vec<u8>, Error>;

    /// Compute HMAC_SHA256 over the given `input`, using a key that persists at least until reboot.
    fn compute_hmac_sha256(
        &self,
        hmac: &dyn crypto::Hmac,
        hkdf: &dyn crypto::Hkdf,
        input: &[u8],
    ) -> Result<Vec<u8>, Error> {
        // Default implementation uses a key derived from hardware (which
        // therefore persists even beyond reboot).
        let secret = self.derive_bytes_from_hbk(hkdf, RPC_HMAC_KEY_CONTEXT, RPC_HMAC_KEY_LEN)?;
        crypto::hmac_sha256(hmac, &secret, input)
    }

    /// Retrieve the information about the DICE chain belonging to the IRPC HAL implementation.
    fn get_dice_info(&self, test_mode: rpc::TestMode) -> Result<DiceInfo, Error>;

    /// Sign the input data with the CDI leaf private key of the IRPC HAL implementation. In IRPC V2,
    /// the `data` to be signed is the `SignedMac_structure` in ProtectedData.aidl, when signing
    /// the ephemeral MAC key used to authenticate the public keys. In IRPC V3, the `data` to be
    /// signed is the `SignedDataSigStruct`.
    /// If a particular implementation would like to return the signature in a COSE_Sign1 message,
    /// they can mark this unimplemented and override the default implementation in the
    /// `sign_data_in_cose_sign1` method below.
    ///
    /// The signature produced by this method should be in a format suitable for COSE structures:
    /// - Ed25519 signatures are encoded as-is.
    /// - NIST signatures are encoded as (r||s), with each value left-padded with zeroes to
    ///   the coordinate length.  Note that this is a *different* format than is emitted by
    ///   the `kmr_common::crypto::Ec` trait.
    ///
    /// (The `kmr_common::crypto::ec::to_cose_signature()` function can help with this.)
    fn sign_data(
        &self,
        ec: &dyn crypto::Ec,
        data: &[u8],
        rpc_v2: Option<RpcV2Req>,
    ) -> Result<Vec<u8>, Error>;

    /// Sign the payload and return a COSE_Sign1 message. In IRPC V2, the `payload` is the MAC Key.
    /// In IRPC V3, the `payload` is the `Data` that the `SignedData` is parameterized with (i.e. a
    /// CBOR array containing `challenge` and `CsrPayload`).
    fn sign_data_in_cose_sign1(
        &self,
        ec: &dyn crypto::Ec,
        signing_algorithm: &CsrSigningAlgorithm,
        payload: &[u8],
        _aad: &[u8],
        _rpc_v2: Option<RpcV2Req>,
    ) -> Result<Vec<u8>, Error> {
        let cose_sign_algorithm = match signing_algorithm {
            CsrSigningAlgorithm::ES256 => iana::Algorithm::ES256,
            CsrSigningAlgorithm::ES384 => iana::Algorithm::ES384,
            CsrSigningAlgorithm::EdDSA => iana::Algorithm::EdDSA,
        };
        // Construct `SignedData`
        let protected = HeaderBuilder::new().algorithm(cose_sign_algorithm).build();
        let signed_data = CoseSign1Builder::new()
            .protected(protected)
            .payload(payload.to_vec())
            .try_create_signature(&[], |input| self.sign_data(ec, input, None))?
            .build();
        let signed_data_cbor = signed_data.to_cbor_value().map_err(CborError::from)?;
        serialize_cbor(&signed_data_cbor)
    }
}

/// Information about the DICE chain belonging to the implementation of the IRPC HAL.
#[derive(Clone)]
pub struct DiceInfo {
    /// Public dice artifacts.
    pub pub_dice_artifacts: PubDiceArtifacts,
    /// Algorithm used for signing CSRs.
    pub signing_algorithm: CsrSigningAlgorithm,
    /// Test-mode CDI private key.
    ///
    /// This is only relevant for IRPC HAL V2 when `test_mode` is true. This is ignored in all other
    /// cases. The optional test CDI private key may be set here, if the device implementers
    /// do not want to cache the test CDI private key across the calls to the `get_dice_info` and
    ///`sign_data` methods when creating the CSR.
    pub rpc_v2_test_cdi_priv: Option<RpcV2TestCDIPriv>,
}

/// Algorithm used to sign with the CDI leaf private key.
#[derive(Clone, Copy, Debug)]
pub enum CsrSigningAlgorithm {
    /// Sign with P-256 EC key.
    ES256,
    /// Sign with P-384 EC key.
    ES384,
    /// Sign with Ed25519 key.
    EdDSA,
}

/// Public DICE artifacts.
#[derive(Clone, Debug)]
pub struct PubDiceArtifacts {
    /// Certificates for the UDS Pub encoded in CBOR as per `AdditionalDKSignatures` structure in
    /// ProtectedData.aidl for IRPC HAL version 2 and as per `UdsCerts` structure in IRPC HAL
    /// version 3.
    pub uds_certs: Vec<u8>,
    /// UDS Pub and the DICE certificates encoded in CBOR/COSE as per the `Bcc` structure
    /// defined in ProtectedData.aidl for IRPC HAL version 2 and as per `DiceCertChain` structure
    /// in IRPC HAL version 3.
    pub dice_cert_chain: Vec<u8>,
}

/// Enum distinguishing the two modes of operation for IRPC HAL V2, allowing an optional context
/// information to be passed in for the test mode.
pub enum RpcV2Req<'a> {
    /// IRPC v2 request in production mode.
    Production,
    /// An opaque blob may be passed in for the test mode, if it was returned by the TA in
    /// `RkpV2TestCDIPriv.context` in order to link the two requests: `get_dice_info` and `sign_data`
    /// related to the same CSR.
    Test(&'a [u8]),
}

/// Struct encapsulating the optional CDI private key and the optional opaque context that may be
/// returned with `DiceInfo` in IRPC V2 test mode.
#[derive(Clone)]
pub struct RpcV2TestCDIPriv {
    /// Test-mode CDI private key, if available.
    pub test_cdi_priv: Option<OpaqueOr<crypto::ec::Key>>,
    /// An optional opaque blob set by the TA, if the TA wants a mechanism to relate the
    /// two requests: `get_dice_info` and `sign_data` related to the same CSR.
    pub context: Vec<u8>,
}

/// Marker implementation for implementations that do not support `BOOTLOADER_ONLY` keys, which
/// always indicates that bootloader processing is complete.
pub struct BootloaderDone;
impl BootloaderStatus for BootloaderDone {}

/// Trusted user presence indicator.
pub trait TrustedUserPresence: Send {
    /// Indication of whether user presence is detected, via a mechanism in the current secure
    /// environment.
    fn available(&self) -> bool {
        // By default assume that trusted user presence is not supported.
        false
    }
}

/// Marker implementation to indicate that trusted user presence is not supported.
pub struct TrustedPresenceUnsupported;
impl TrustedUserPresence for TrustedPresenceUnsupported {}

/// Storage key wrapping.
pub trait StorageKeyWrapper: Send {
    /// Wrap the provided key material using an ephemeral storage key.
    fn ephemeral_wrap(&self, key_material: &KeyMaterial) -> Result<Vec<u8>, Error>;
}

// No-op implementations for the non-optional device traits. These implementations are only
// intended for convenience during the process of porting the KeyMint code to a new environment.

/// Stub implementation of [`RetrieveKeyMaterial`].
pub struct NoOpRetrieveKeyMaterial;
impl RetrieveKeyMaterial for NoOpRetrieveKeyMaterial {
    fn root_kek(&self, _context: &[u8]) -> Result<OpaqueOr<hmac::Key>, Error> {
        unimpl!();
    }

    fn kak(&self) -> Result<OpaqueOr<aes::Key>, Error> {
        unimpl!();
    }
}

/// Stub implementation of [`RetrieveCertSigningInfo`].
pub struct NoOpRetrieveCertSigningInfo;
impl RetrieveCertSigningInfo for NoOpRetrieveCertSigningInfo {
    fn signing_info(&self, _key_type: SigningKeyType) -> Result<SigningInfoSnapshot, Error> {
        unimpl!();
    }
}

/// Stub implementation of [`RetrieveRpcArtifacts`].
pub struct NoOpRetrieveRpcArtifacts;
impl RetrieveRpcArtifacts for NoOpRetrieveRpcArtifacts {
    fn derive_bytes_from_hbk(
        &self,
        _hkdf: &dyn crypto::Hkdf,
        _context: &[u8],
        _output_len: usize,
    ) -> Result<Vec<u8>, Error> {
        unimpl!();
    }

    fn get_dice_info<'a>(&self, _test_mode: rpc::TestMode) -> Result<DiceInfo, Error> {
        unimpl!();
    }

    fn sign_data(
        &self,
        _ec: &dyn crypto::Ec,
        _data: &[u8],
        _rpc_v2: Option<RpcV2Req>,
    ) -> Result<Vec<u8>, Error> {
        unimpl!();
    }
}
