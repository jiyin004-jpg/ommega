//! Certificate building for `server_keybox` mode.
//!
//! Mirrors `relay_server/apps/portal/server_fulfill.py`:
//!   - `build_attestation_extension_der()` -> KeyDescription DER
//!   - `build_attested_chain()`            -> PEM chain where the leaf carries
//!     the attestation extension (OID 1.3.6.1.4.1.11129.2.1.17).
//!
//! 纯 Rust 的 DER 编码（yasna）；密码学操作（NIST 曲线与 RSA 的建钥、签名、
//! 公钥导出、PEM 编解码）统一走 OpenSSL。

pub use x509_parser::parse_x509_certificate;

use openssl::x509::{X509NameRef, X509};

use crate::db::DeviceIdentity;

fn name_der(name: &X509NameRef) -> Vec<u8> {
    name.to_der().unwrap_or_default()
}

fn cert_pem(der: &[u8]) -> anyhow::Result<String> {
    let cert = X509::from_der(der)?;
    Ok(String::from_utf8(cert.to_pem()?)?)
}

fn name_text(name: &X509NameRef) -> String {
    let mut parts = Vec::new();
    for entry in name.entries() {
        if let Ok(value) = entry.data().to_string() {
            parts.push(value);
        }
    }
    parts.join(", ")
}

pub const ATTESTATION_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17];
const OID_ECDSA_SHA256: &[u64] = &[1, 2, 840, 10045, 4, 3, 2];
const OID_ECDSA_SHA384: &[u64] = &[1, 2, 840, 10045, 4, 3, 3];
const OID_ECDSA_SHA512: &[u64] = &[1, 2, 840, 10045, 4, 3, 4];
const OID_RSA_SHA256: &[u64] = &[1, 2, 840, 113549, 1, 1, 11];
const OID_KEY_USAGE: &[u64] = &[2, 5, 29, 15];
const OID_BASIC_CONSTRAINTS: &[u64] = &[2, 5, 29, 19];
const OID_COUNTRY_NAME: &[u64] = &[2, 5, 4, 6];
const OID_ORG_NAME: &[u64] = &[2, 5, 4, 10];
const OID_COMMON_NAME: &[u64] = &[2, 5, 4, 3];
/// 2.5.4.12 (title)：中间证书标 KeyMint 级别用的属性。真机链的 RDN 顺序是
/// (title, serialNumber)，老公开 keybox 是反的 —— 见 `RdnShape`。
/// 解析时认级别（`chain_security_levels`），自签链铸链时也靠它把级别写进中间证书。
const OID_TITLE: &[u64] = &[2, 5, 4, 12];
#[cfg(test)]
const OID_SERIAL_NUMBER: &[u64] = &[2, 5, 4, 5];

pub const KM_ALG_EC: i64 = 3;
pub const KM_ALG_RSA: i64 = 1;
pub const KM_PURPOSE_SIGN: i64 = 2;
pub const KM_PURPOSE_ATTEST_KEY: i64 = 7;
pub const KM_DIGEST_SHA_256: i64 = 4; // AOSP KmDigest::SHA256 = 4
pub const KM_EC_CURVE_P_224: i64 = 0; // AOSP KmEcCurve::P_224 = 0
pub const KM_EC_CURVE_P_256: i64 = 1; // AOSP KmEcCurve::P_256 = 1
pub const KM_EC_CURVE_P_384: i64 = 2; // AOSP KmEcCurve::P_384 = 2
pub const KM_EC_CURVE_P_521: i64 = 3; // AOSP KmEcCurve::P_521 = 3

#[derive(Debug, Clone)]
pub struct RootOfTrust {
    pub verified_boot_key: Vec<u8>,
    pub device_locked: bool,
    pub verified_boot_state: i64,
    pub verified_boot_hash: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct AttestationParams {
    pub challenge: Vec<u8>,
    pub algorithm: i64,
    pub key_size: i64,
    pub purposes: Vec<i64>,
    pub digests: Vec<i64>,
    pub paddings: Vec<i64>,
    pub ec_curve: Option<i64>,
    pub rsa_public_exponent: Option<i64>,
    /// KM_TAG_RSA_OAEP_MGF_DIGEST (203) — KeyMint 1.0+; emitted for RSA keys.
    pub mgf_digest: Vec<i64>,
    pub root_of_trust: Option<RootOfTrust>,
    pub os_version: Option<i64>,
    pub os_patch_level: Option<i64>,
    /// KM_TAG_VENDOR_PATCH_LEVEL (718) / KM_TAG_BOOT_PATCH_LEVEL (719).
    ///
    /// 注意不是 707/708：那是 KM_TAG_UNIQUE_ID / KM_TAG_ATTESTATION_CHALLENGE。
    pub vendor_patch_level: Option<i64>,
    pub boot_patch_level: Option<i64>,
    pub app_id: Option<Vec<u8>>,
    pub creation_datetime_ms: u64,
    /// 时间授权（ms since epoch）：ACTIVE_DATETIME(400) / ORIGINATION_EXPIRE(401) /
    /// USAGE_EXPIRE(402)。AOSP 的 KeyDescription 允许这几项；不写的话链上就声明不出
    /// 「钥匙什么时候生效、什么时候过期」。
    pub active_datetime_ms: Option<i64>,
    pub origination_expire_ms: Option<i64>,
    pub usage_expire_ms: Option<i64>,
    /// KM_TAG_USAGE_COUNT_LIMIT (ASN.1 [405])，setMaxUsageCount 请求的上限。
    pub usage_count_limit: Option<i64>,
    /// challenge 是 A 端替调用方补的：不挂证明扩展（没 challenge 就没证明）。
    pub synthetic_challenge: bool,
    /// Leaf certificate subject (DER Name) requested by the caller; defaults to
    /// "CN=Android Keystore Key" when absent.
    pub subject_name: Option<Vec<u8>>,
    /// Device-property / ID-attestation values the app asked to be attested, as
    /// `(KeyMint tag, value)` pairs: 710..=717 plus 723 for the second IMEI.
    /// Android 15's `setDevicePropertiesAttestationIncluded(true)` adds
    /// brand/device/product/manufacturer/model to every key-generation request,
    /// so a leaf minted without them is reported as
    /// `hardware.attestation.device_properties`.
    pub attestation_ids: Vec<(u64, Vec<u8>)>,
    /// User-authentication / authorization-list entries the app asked to be
    /// attested, as `(KeyMint tag, value)` pairs:
    ///
    /// * `503` `NO_AUTH_REQUIRED`, `506` `ALLOW_WHILE_ON_BODY`,
    ///   `507` `TRUSTED_USER_PRESENCE_REQUIRED`, `508`
    ///   `TRUSTED_CONFIRMATION_REQUIRED`, `509` `UNLOCKED_DEVICE_REQUIRED` —
    ///   NULL-valued, presence only (the value is ignored),
    /// * `504` `USER_AUTH_TYPE` / `505` `AUTH_TIMEOUT` — INTEGER.
    ///
    /// `502 USER_SECURE_ID` is accepted on the wire (the B-side real TEE needs
    /// it) but deliberately **not** written into the leaf: AOSP's KeyMint emits
    /// the SID only for `importWrappedKey()`, so every normal attested key shows
    /// `USER_AUTH_TYPE` + `AUTH_TIMEOUT` instead. A leaf that says
    /// `NO_AUTH_REQUIRED` for an auth-bound key is self-contradictory and is
    /// reported as `hardware.attestation.user_auth_metadata`.
    pub user_auth: Vec<(u64, i64)>,
    /// Leaf validity window requested by the caller (epoch ms); 0/None falls
    /// back to creation time / the fixed 2048 notAfter.
    pub not_before_ms: Option<u64>,
    pub not_after_ms: Option<u64>,
    /// attestationVersion / keymasterVersion (mirrors Django's att_rv / km_rv).
    /// Android KeyMint v3 = 300, StrongBox v3 = 400.
    pub attestation_version: i64,
    pub keymaster_version: i64,
    /// attestationSecurityLevel / keymasterSecurityLevel (0=SW, 1=TEE, 2=StrongBox).
    pub security_level: i64,
    /// Serial number for the leaf certificate. AOSP convention is 1.
    pub serial: i64,
    /// `MODULE_HASH` (KeyMint tag 724) forwarded by the A-side: SHA-256 of the
    /// device's APEX module-info bundle.
    ///
    /// AOSP's KeyMint (4.0+) writes it as `[724] EXPLICIT OCTET STRING` inside
    /// the attestation extension.  A leaf that omits the tag while
    /// `getSupplementaryAttestationInfo(MODULE_HASH)` returns the local bundle
    /// is reported as "MODULE_HASH omitted from attestation".
    pub module_hash: Option<Vec<u8>>,
    /// `UNIQUE_ID`：调用方要求带 ID 证明时由 HAL 算出来的值（HMAC(app_id, 创建时间)）。
    /// AOSP 的 KeyMint 把它同时写进 `KeyDescription.uniqueId` 和授权列表的 `[707]`；
    /// 空 = 调用方没要求，证书里就写空字节。
    pub unique_id: Vec<u8>,
    /// 调用方自己的叶子公钥（SPKI DER）。设置了它就只铸叶子证书、**不**生成也不
    /// 返回叶子私钥：认证绑定的 key 私钥必须留在 A 端（auth token 在本机，签名
    /// 也在本机），否则远程那把钥匙永远签不出来。
    pub subject_public_key: Option<Vec<u8>>,
}

impl Default for AttestationParams {
    fn default() -> Self {
        Self {
            challenge: Vec::new(),
            algorithm: KM_ALG_EC,
            key_size: 256,
            purposes: vec![KM_PURPOSE_SIGN, KM_PURPOSE_ATTEST_KEY],
            digests: vec![KM_DIGEST_SHA_256],
            paddings: Vec::new(),
            ec_curve: Some(KM_EC_CURVE_P_256),
            rsa_public_exponent: None,
            mgf_digest: Vec::new(),
            root_of_trust: None,
            os_version: None,
            os_patch_level: None,
            vendor_patch_level: None,
            boot_patch_level: None,
            app_id: None,
            creation_datetime_ms: 0,
            active_datetime_ms: None,
            origination_expire_ms: None,
            usage_expire_ms: None,
            usage_count_limit: None,
            synthetic_challenge: false,
            subject_name: None,
            attestation_ids: Vec::new(),
            user_auth: Vec::new(),
            not_before_ms: None,
            not_after_ms: None,
            // Match Django's `_parse_device_attest_context` defaults:
            // KeyMint 3.0 = 300 (matches device VINTF @3).
            attestation_version: 300,
            keymaster_version: 300,
            security_level: 1,
            serial: 1,
            module_hash: None,
            unique_id: Vec::new(),
            subject_public_key: None,
        }
    }
}

/// KeyDescription DER (extension extnValue, the OCTET STRING wrapper is
/// applied by `ext_entry`). Mirrors Python's `UnrecognizedExtension(oid, der)`.
pub fn build_attestation_extension_der(p: &AttestationParams) -> Vec<u8> {
    key_description_der(p)
}

fn key_description_der(p: &AttestationParams) -> Vec<u8> {
    yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_i64(p.attestation_version); // attestationVersion (matches Django's att_rv)
            w.next().write_enum(p.security_level); // attestationSecurityLevel (ENUMERATED)
            w.next().write_i64(p.keymaster_version); // keymasterVersion (matches Django's km_rv)
            w.next().write_enum(p.security_level); // keymasterSecurityLevel (ENUMERATED)
            w.next().write_bytes(&p.challenge);
            // uniqueId：调用方要求 ID 证明时是 HAL 算出来的那串，没要求就是空字节。
            // 以前这里恒写空，等于「本地出证有 uniqueId、服务端铸证没有」——同一种钥匙
            // 两条形状，检测器一眼就能看出是哪边铸的。
            w.next().write_bytes(&p.unique_id);
            // softwareEnforced —— CREATION_DATETIME (701)、ATTESTATION_APPLICATION_ID (709)，
            // 以及时间授权 400/401/402。
            //
            // 时间授权在 AOSP 里是 KeystoreEnforced，证书里应该出现在这一侧；
            // 写进 teeEnforced 会让 hardwareEnforced 多出一组系统实现不会有的
            // 授权（Peridot 实测对比过两侧的证书形态）。
            w.next().write_sequence(|w| {
                let mut sw_tags: Vec<u64> = Vec::new();
                sw_tags.push(701); // CREATION_DATETIME — always present
                if p.app_id.is_some() {
                    sw_tags.push(709); // ATTESTATION_APPLICATION_ID
                }
                if p.active_datetime_ms.is_some() {
                    sw_tags.push(400);
                }
                if p.origination_expire_ms.is_some() {
                    sw_tags.push(401);
                }
                if p.usage_expire_ms.is_some() {
                    sw_tags.push(402);
                }
                // MODULE_HASH (724) 是 software-enforced 标签（AOSP KeyCreationResult.aidl），
                // 必须和真机一样出现在这一侧，不能写进 teeEnforced。
                if matches!(p.module_hash.as_deref(), Some(hash) if !hash.is_empty()) {
                    sw_tags.push(724);
                }
                // ALLOW_WHILE_ON_BODY (506) 与 UNLOCKED_DEVICE_REQUIRED (509) 在 AOSP
                // 的 tag 表里是 KeystoreEnforced：真机把它们写在 softwareEnforced，
                // KeyInfo（来自 keyblob 的 KeyMint 级特征）里没有它们。写进
                // teeEnforced 就成了「证书说硬件在执行 506、KeyInfo 说没开」——
                // OhMyProbe 的 KEY10 就判这条。
                for tag in keystore_enforced_user_auth(p) {
                    if !sw_tags.contains(&tag) {
                        sw_tags.push(tag);
                    }
                }
                sw_tags.sort();
                for &tag in &sw_tags {
                    match tag {
                        400 => {
                            if let Some(v) = p.active_datetime_ms {
                                w.next()
                                    .write_tagged(yasna::Tag::context(400), |w| w.write_i64(v));
                            }
                        }
                        401 => {
                            if let Some(v) = p.origination_expire_ms {
                                w.next()
                                    .write_tagged(yasna::Tag::context(401), |w| w.write_i64(v));
                            }
                        }
                        402 => {
                            if let Some(v) = p.usage_expire_ms {
                                w.next()
                                    .write_tagged(yasna::Tag::context(402), |w| w.write_i64(v));
                            }
                        }
                        701 => {
                            w.next().write_tagged(yasna::Tag::context(701), |w| {
                                w.write_u64(p.creation_datetime_ms);
                            });
                        }
                        709 => {
                            if let Some(app_id) = &p.app_id {
                                w.next().write_tagged(yasna::Tag::context(709), |w| {
                                    w.write_bytes(app_id);
                                });
                            }
                        }
                        506 | 509 => {
                            // NULL 占位（值与 hw 侧同形）。
                            w.next().write_tagged(yasna::Tag::context(tag), |w| {
                                w.write_null();
                            });
                        }
                        724 => {
                            // [724] EXPLICIT OCTET STRING, matching AOSP KeyMint's
                            // `KM_TAG_MODULE_HASH` encoding.
                            if let Some(hash) = p.module_hash.as_deref().filter(|h| !h.is_empty()) {
                                w.next().write_tagged(yasna::Tag::context(724), |w| {
                                    w.write_bytes(hash);
                                });
                            }
                        }
                        _ => {}
                    }
                }
            });
            write_auth_list(w.next(), p); // teeEnforced
        })
    })
}

/// 请求里带、但按 AOSP 表归 `softwareEnforced` 的用户认证标签
/// （`ALLOW_WHILE_ON_BODY` 506、`UNLOCKED_DEVICE_REQUIRED` 509）。
///
/// 分侧规则来自 `ommega-attest-shared`，跟 A 端出证器同一份表。
fn keystore_enforced_user_auth(p: &AttestationParams) -> Vec<u64> {
    let mut out: Vec<u64> = p
        .user_auth
        .iter()
        .map(|(tag, _)| *tag)
        .filter(|tag| ommega_attest_shared::is_keystore_enforced(*tag))
        // 502 从不出证；保证这里只处理真正要写进证书的标签
        .filter(|tag| *tag != 502)
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

fn write_auth_list(w: yasna::DERWriter<'_>, p: &AttestationParams) {
    // Collect the field tags that are present, then write in sorted order
    // to match Django's `tee_pairs.sort(key=lambda x: x[0])`.
    let mut tags: Vec<u64> = Vec::new();
    if !p.purposes.is_empty() {
        tags.push(1);
    }
    if p.algorithm != 0 {
        tags.push(2);
    }
    if p.key_size != 0 {
        tags.push(3);
    }
    if !p.digests.is_empty() {
        tags.push(5);
    }
    if !p.paddings.is_empty() {
        tags.push(6);
    }
    if p.ec_curve.is_some() {
        tags.push(10);
    }
    if p.rsa_public_exponent.is_some() {
        tags.push(200);
    }
    // ACTIVE / ORIGINATION_EXPIRE / USAGE_EXPIRE 不再登记：它们归
    // softwareEnforced（见 key_description_der），AOSP 的 KeystoreEnforced
    // 语义就是那一侧。
    if !p.mgf_digest.is_empty() {
        tags.push(203);
    } // RSA_OAEP_MGF_DIGEST (RSA only)
      // Auth-bound key: 504 USER_AUTH_TYPE + 505 AUTH_TIMEOUT, no 503. Plain
      // key: 503 NO_AUTH_REQUIRED only. 502 USER_SECURE_ID is dropped here —
      // AOSP emits the SID only for `importWrappedKey()`.
    let mut user_auth: Vec<u64> = p
        .user_auth
        .iter()
        .map(|(tag, _)| *tag)
        .filter(|tag| matches!(tag, 503..=509))
        .collect();
    user_auth.sort_unstable();
    user_auth.dedup();
    // 不能把 504/505 抹成 503：证书会变成“不要认证”，与 App 的
    // setUserAuthenticationRequired(true) 相反，TrustAttestor 的
    // user_auth_metadata（bit 35）会判异常。
    if user_auth.iter().any(|tag| *tag != 503) {
        user_auth.retain(|tag| *tag != 503);
    }
    if user_auth.is_empty() {
        user_auth.push(503);
    }
    for tag in user_auth {
        // Keystore 强制的标签归 softwareEnforced，别在 teeEnforced 里也出现。
        if ommega_attest_shared::is_keystore_enforced(tag) {
            continue;
        }
        if !tags.contains(&tag) {
            tags.push(tag);
        }
    }
    tags.push(702); // ORIGIN — always present
    tags.push(704); // ROOT_OF_TRUST — always present (Django defaults to 32 zero bytes)
    if p.os_version.is_some() {
        tags.push(705);
    }
    if p.os_patch_level.is_some() {
        tags.push(706);
    }
    if p.usage_count_limit.is_some() {
        tags.push(405);
    }
    // VENDOR_PATCHLEVEL = 718, BOOT_PATCHLEVEL = 719 (KeyAttestation 1.7's tag
    // table); 707/708 are UNIQUE_ID/ATTESTATION_CHALLENGE, not patch levels.
    if p.vendor_patch_level.is_some() {
        tags.push(718);
    }
    if p.boot_patch_level.is_some() {
        tags.push(719);
    }
    // Device properties / ID attestation (710..=717, plus 723 for the second
    // IMEI). 718 is deliberately not emitted from here: this path already uses
    // 718 for VENDOR_PATCHLEVEL (see the comment above), so a 718 in
    // `attestation_ids` is a patch level, not an ID.
    for (tag, _) in &p.attestation_ids {
        if ((710..=717).contains(tag) || *tag == 723) && !tags.contains(tag) {
            tags.push(*tag);
        }
    }
    tags.sort();

    w.write_sequence(|w| {
        for &tag in &tags {
            match tag {
                1 => {
                    w.next().write_tagged(yasna::Tag::context(1), |w| {
                        w.write_set(|w| {
                            for v in &p.purposes {
                                w.next().write_i64(*v);
                            }
                        })
                    });
                }
                2 => {
                    w.next()
                        .write_tagged(yasna::Tag::context(2), |w| w.write_i64(p.algorithm));
                }
                3 => {
                    w.next()
                        .write_tagged(yasna::Tag::context(3), |w| w.write_i64(p.key_size));
                }
                5 => {
                    w.next().write_tagged(yasna::Tag::context(5), |w| {
                        w.write_set(|w| {
                            for v in &p.digests {
                                w.next().write_i64(*v);
                            }
                        })
                    });
                }
                6 => {
                    w.next().write_tagged(yasna::Tag::context(6), |w| {
                        w.write_set(|w| {
                            for v in &p.paddings {
                                w.next().write_i64(*v);
                            }
                        })
                    });
                }
                10 => {
                    if let Some(c) = p.ec_curve {
                        w.next()
                            .write_tagged(yasna::Tag::context(10), |w| w.write_i64(c));
                    }
                }
                200 => {
                    if let Some(e) = p.rsa_public_exponent {
                        w.next()
                            .write_tagged(yasna::Tag::context(200), |w| w.write_i64(e));
                    }
                }
                203 => {
                    w.next().write_tagged(yasna::Tag::context(203), |w| {
                        w.write_set(|w| {
                            for v in &p.mgf_digest {
                                w.next().write_i64(*v);
                            }
                        })
                    });
                }
                405 => {
                    if let Some(limit) = p.usage_count_limit {
                        w.next()
                            .write_tagged(yasna::Tag::context(405), |w| w.write_i64(limit));
                    }
                }
                // 时间授权不在这里写：已搬到 softwareEnforced。
                503 | 506 | 507 | 508 | 509 => {
                    w.next().write_tagged(yasna::Tag::context(tag), |w| {
                        w.write_null();
                    });
                }
                504 | 505 => {
                    // USER_AUTH_TYPE / AUTH_TIMEOUT. A timeout of 0 means "authenticate
                    // for every use" and is the value real TEEs emit for
                    // `setUserAuthenticationParameters(0, ...)`, so it must be sent
                    // as an explicit INTEGER 0 rather than omitted.
                    let value = p
                        .user_auth
                        .iter()
                        .find(|(t, _)| *t == tag)
                        .map(|(_, v)| *v)
                        .unwrap_or(0);
                    w.next()
                        .write_tagged(yasna::Tag::context(tag), |w| w.write_i64(value));
                }
                702 => {
                    w.next().write_tagged(yasna::Tag::context(702), |w| {
                        w.write_i64(0);
                    });
                }
                704 => {
                    // 恒存在。没有 rootOfTrust 时不能发全零：全零是「未签名 / 异常」
                    // 的明确特征，改用稳定派生值（同一序列号每次一样）。
                    let rot = p
                        .root_of_trust
                        .as_ref()
                        .map(|r| {
                            (
                                r.verified_boot_key.clone(),
                                r.device_locked,
                                r.verified_boot_state,
                                r.verified_boot_hash.clone(),
                            )
                        })
                        .unwrap_or_else(|| {
                            // 这条路径拿不到 device_id，只按 serial + 小时锚定：
                            // 同一小时内稳定。
                            let stamp = current_hour_stamp();
                            let seed = format!("serial-{}", p.serial);
                            (
                                boot_value_seed(&seed, "bootkey", &stamp).to_vec(),
                                true,
                                0i64,
                                boot_value_seed(&seed, "boothash", &stamp).to_vec(),
                            )
                        });
                    w.next().write_tagged(yasna::Tag::context(704), |w| {
                        w.write_sequence(|w| {
                            w.next().write_bytes(&rot.0);
                            w.next().write_bool(rot.1);
                            w.next().write_enum(rot.2);
                            w.next().write_bytes(&rot.3);
                        })
                    });
                }
                705 => {
                    if let Some(v) = p.os_version {
                        w.next()
                            .write_tagged(yasna::Tag::context(705), |w| w.write_i64(v));
                    }
                }
                706 => {
                    if let Some(v) = p.os_patch_level {
                        w.next()
                            .write_tagged(yasna::Tag::context(706), |w| w.write_i64(v));
                    }
                }
                710..=717 | 723 => {
                    if let Some((_, value)) = p.attestation_ids.iter().find(|(t, _)| *t == tag) {
                        w.next().write_tagged(yasna::Tag::context(tag), |w| {
                            w.write_bytes(value);
                        });
                    }
                }
                718 => {
                    if let Some(v) = p.vendor_patch_level {
                        w.next()
                            .write_tagged(yasna::Tag::context(718), |w| w.write_i64(v));
                    }
                }
                719 => {
                    if let Some(v) = p.boot_patch_level {
                        w.next()
                            .write_tagged(yasna::Tag::context(719), |w| w.write_i64(v));
                    }
                }
                _ => {}
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Hand-rolled DER helpers for the X.509 certificate.
// ---------------------------------------------------------------------------

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else {
        let bytes = n.to_be_bytes();
        let mut out = Vec::new();
        for b in bytes {
            if !out.is_empty() || b != 0 {
                out.push(b);
            }
        }
        if out.is_empty() {
            out.push(0);
        }
        let mut v = vec![0x80 | out.len() as u8];
        v.extend(out);
        v
    }
}

struct Der(Vec<u8>);

impl Der {
    fn new() -> Self {
        Self(Vec::new())
    }
    fn raw(&mut self, tag: u8, content: &[u8]) {
        self.0.push(tag);
        self.0.extend(der_len(content.len()));
        self.0.extend(content);
    }
    fn seq(&mut self, content: &[u8]) {
        self.raw(0x30, content);
    }
    fn int(&mut self, content: &[u8]) {
        self.raw(0x02, content);
    }
    fn oid(&mut self, oid: &[u64]) {
        let mut buf = Vec::new();
        buf.push((oid[0] * 40 + oid[1]) as u8);
        for o in &oid[2..] {
            let mut v = *o;
            let mut bytes = Vec::new();
            bytes.push((v & 0x7f) as u8);
            v >>= 7;
            while v > 0 {
                bytes.push(((v & 0x7f) as u8) | 0x80);
                v >>= 7;
            }
            bytes.reverse();
            buf.extend(bytes);
        }
        self.raw(0x06, &buf);
    }
    fn bool(&mut self, b: bool) {
        self.raw(0x01, if b { &[0xff] } else { &[0x00] });
    }
    fn utctime(&mut self, s: &str) {
        self.raw(0x17, s.as_bytes());
    }
    /// GeneralizedTime (tag 0x18, 4-digit year). Required for dates at/after
    /// 2050: UTCTime's two-digit year maps `50`-`99` to 1950-1999.
    fn generalized_time(&mut self, s: &str) {
        self.raw(0x18, s.as_bytes());
    }
    fn bit_string(&mut self, content: &[u8]) {
        let mut c = vec![0u8];
        c.extend(content);
        self.raw(0x03, &c);
    }
    fn explicit(&mut self, tag: u8, content: &[u8]) {
        self.raw(0xa0 | tag, content);
    }
    fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

fn wrap_int(v: i64) -> Vec<u8> {
    let mut d = Der::new();
    d.int(&[v as u8]);
    d.into_vec()
}

fn alg_id(oid: &[u64], with_null: bool) -> Vec<u8> {
    let mut d = Der::new();
    d.oid(oid);
    if with_null {
        d.raw(0x05, &[]); // NULL
    }
    let mut out = Der::new();
    out.seq(&d.into_vec());
    out.into_vec()
}

/// 证书签名用的摘要。摘要跟着曲线走：P-384/P-521 分别用 SHA-384/SHA-512，
/// P-224/P-256 与 RSA 用 SHA-256。
fn cert_digest(key: &KeyMaterial) -> openssl::hash::MessageDigest {
    use openssl::hash::MessageDigest;
    if key.0.id() == openssl::pkey::Id::EC {
        match key.0.ec_key().ok().and_then(|k| k.group().curve_name()) {
            Some(openssl::nid::Nid::SECP384R1) => return MessageDigest::sha384(),
            Some(openssl::nid::Nid::SECP521R1) => return MessageDigest::sha512(),
            _ => {}
        }
    }
    MessageDigest::sha256()
}

/// 这把钥匙的签名 AlgorithmIdentifier。
///
/// ECDSA 的参数必须 ABSENT（与 Google 的证书一致），RSA 按 RFC 4055 是 NULL。
fn sig_alg_for_key(key: &KeyMaterial) -> Vec<u8> {
    if key.0.id() != openssl::pkey::Id::EC {
        return alg_id(OID_RSA_SHA256, true);
    }
    match cert_digest(key).type_() {
        openssl::nid::Nid::SHA384 => alg_id(OID_ECDSA_SHA384, false),
        openssl::nid::Nid::SHA512 => alg_id(OID_ECDSA_SHA512, false),
        _ => alg_id(OID_ECDSA_SHA256, false),
    }
}

fn ext_entry(oid: &[u64], critical: bool, octet: &[u8]) -> Vec<u8> {
    let mut d = Der::new();
    d.oid(oid);
    if critical {
        d.bool(true);
    }
    d.raw(0x04, octet);
    let mut out = Der::new();
    out.seq(&d.into_vec());
    out.into_vec()
}

/// 一把私钥，统一走 OpenSSL。NIST 曲线（P-224/256/384/521）和 RSA 都是同一个
/// `PKey`，不再按算法分 enum：签名、验签、加解密、公钥导出、PEM 编解码全在
/// OpenSSL 里，比原来 4 个 RustCrypto 曲线类型 + RSA 各走一套实现简单得多。
pub struct KeyMaterial(pub openssl::pkey::PKey<openssl::pkey::Private>);

impl std::fmt::Debug for KeyMaterial {
    /// 只标类型，绝不把私钥打进日志。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyMaterial({:?})", self.0.id())
    }
}

/// PEM 正文一行的最大宽度（RFC 7468 规定 64 列）。
const PEM_BODY_WIDTH: usize = 64;

/// 把 PEM 文本里每个 BEGIN/END 块重新按 64 列折行。
///
/// keybox.xml 里的私钥常写成**一整行超长 base64**，而 rustcrypto 的
/// `from_sec1_pem` / `from_pkcs8_pem` 走 pem-rfc7468 的严格解码：行宽超标直接拒。
/// 这里统一重新折行后再交给各解码器；`EC PARAMETERS` 这种非私钥段也原样保留
/// （它解不出来，但不妨碍后面的真私钥段）。
fn refolded_pem_blocks(pem: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current: Option<(String, String)> = None;
    for line in pem.lines() {
        let t = line.trim();
        if let Some(label) = t
            .strip_prefix("-----BEGIN ")
            .and_then(|r| r.strip_suffix("-----"))
        {
            current = Some((label.to_string(), String::new()));
        } else if let Some(label) = t
            .strip_prefix("-----END ")
            .and_then(|r| r.strip_suffix("-----"))
        {
            if let Some((begin_label, body)) = current.take() {
                if begin_label == label && !body.is_empty() {
                    let mut block = String::with_capacity(body.len() + 64);
                    block.push_str(&format!("-----BEGIN {label}-----\n"));
                    for chunk in body.as_bytes().chunks(PEM_BODY_WIDTH) {
                        block.push_str(std::str::from_utf8(chunk).unwrap_or_default());
                        block.push('\n');
                    }
                    block.push_str(&format!("-----END {label}-----\n"));
                    out.push(block);
                }
            }
        } else if let Some((_, body)) = current.as_mut() {
            body.push_str(t);
        }
    }
    out
}

/// 解一把 PEM 私钥。
///
/// `private_key_from_pem` 吃 PKCS#8 和 PKCS#1（RSA）。SEC1（`BEGIN EC PRIVATE
/// KEY`）能解**仅当**它的 ECPrivateKey 里带了 `[0] parameters` 曲线 OID ——
/// 而不少工具（含 RustCrypto 的序列化）会省掉那一段，OpenSSL 就认不出来。所以
/// 再补一条兜底：用 p256/p384/p521 解析出曲线和私钥，重编码成 PKCS#8 再交给
/// OpenSSL。
fn decode_private_key(s: &str) -> Option<KeyMaterial> {
    if let Ok(key) = openssl::pkey::PKey::private_key_from_pem(s.as_bytes()) {
        return Some(KeyMaterial(key));
    }
    decode_sec1_without_parameters(s)
}

/// 参数段缺失的 SEC1 EC 私钥：解析出标量后按曲线长度重建 OpenSSL EC key。
fn decode_sec1_without_parameters(s: &str) -> Option<KeyMaterial> {
    use sec1::der::Decode as _;

    let der: Vec<u8> = {
        // PEM 正文 → DER
        let body: String = s
            .lines()
            .filter(|l| !l.trim_start().starts_with("-----"))
            .collect();
        base64_decode(&body)?
    };
    let ec = sec1::EcPrivateKey::from_der(&der).ok()?;
    let scalar = ec.private_key;

    // 标量长度基本能唯一确定曲线；再按 P-224/256/384/521 兜底。
    let primary = match scalar.len() {
        28 => Some(openssl::nid::Nid::SECP224R1),
        32 => Some(openssl::nid::Nid::X9_62_PRIME256V1),
        48 => Some(openssl::nid::Nid::SECP384R1),
        66 => Some(openssl::nid::Nid::SECP521R1),
        _ => None,
    };
    let all = [
        openssl::nid::Nid::SECP224R1,
        openssl::nid::Nid::X9_62_PRIME256V1,
        openssl::nid::Nid::SECP384R1,
        openssl::nid::Nid::SECP521R1,
    ];
    primary
        .into_iter()
        .chain(all)
        .find_map(|nid| ec_key_from_scalar(nid, scalar))
        .map(KeyMaterial)
}

/// 用标量重建 PKey；曲线不匹配或标量越界时返回 None。
fn ec_key_from_scalar(
    nid: openssl::nid::Nid,
    scalar: &[u8],
) -> Option<openssl::pkey::PKey<openssl::pkey::Private>> {
    let group = openssl::ec::EcGroup::from_curve_name(nid).ok()?;
    let bn = openssl::bn::BigNum::from_slice(scalar).ok()?;
    let mut ctx = openssl::bn::BigNumContext::new().ok()?;
    let mut public = openssl::ec::EcPoint::new(&group).ok()?;
    public.mul_generator2(&group, &bn, &mut ctx).ok()?;
    let key = openssl::ec::EcKey::from_private_components(&group, &bn, &public).ok()?;
    key.check_key().ok()?;
    openssl::pkey::PKey::from_ec_key(key).ok()
}

/// 标准 base64（无换行）解码，返回 None 表示不是合法 base64。
fn base64_decode(s: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

pub fn parse_private_key(pem_data: &[u8]) -> anyhow::Result<KeyMaterial> {
    let s = std::str::from_utf8(pem_data)?;
    // 先原样试一次（绝大多数材料本来就是标准 64 列），再逐块折行重试。
    if let Some(k) = decode_private_key(s) {
        return Ok(k);
    }
    for block in refolded_pem_blocks(s) {
        if let Some(k) = decode_private_key(&block) {
            return Ok(k);
        }
    }
    anyhow::bail!("unable to parse identity private key")
}

fn public_key_der(key: &KeyMaterial) -> anyhow::Result<Vec<u8>> {
    Ok(key.0.public_key_to_der()?)
}

/// Validate that a PEM private key parses and matches the certificate chain's
/// leaf public key (the leaf's SubjectPublicKeyInfo). Returns `Some(error)` on
/// unparseable input or a mismatch, `None` when the key matches the chain.
///
/// Mirrors Django's `_validate_identity_pem`, used before storing an uploaded
/// identity so a mismatched PEM cannot produce a leaf whose signature fails to
/// verify.
pub fn validate_identity_pem(private_key_pem: &str, chain_pem: &str) -> Option<String> {
    let key = match parse_private_key(private_key_pem.as_bytes()) {
        Ok(k) => k,
        Err(e) => return Some(format!("cannot parse private key: {e}")),
    };
    let key_pub = match public_key_der(&key) {
        Ok(d) => d,
        Err(e) => return Some(format!("cannot derive public key from private key: {e}")),
    };
    let certs = match parse_chain_pem(chain_pem) {
        Ok(c) => c,
        Err(e) => return Some(format!("cannot parse certificate chain: {e}")),
    };
    let leaf_der = match certs.first() {
        Some(c) => c,
        None => return Some("certificate chain is empty".to_string()),
    };
    let leaf = match X509::from_der(leaf_der) {
        Ok(c) => c,
        Err(e) => return Some(format!("cannot parse leaf certificate: {e}")),
    };
    let leaf_pub = match leaf.public_key().and_then(|k| k.public_key_to_der()) {
        Ok(p) => p,
        Err(e) => return Some(format!("cannot read leaf public key: {e}")),
    };
    if key_pub == leaf_pub {
        None
    } else {
        Some("private key does not match the certificate chain leaf public key".to_string())
    }
}

/// 一条身份能不能进池子的综合判定：私钥跟链配不配对 + 链本身像不像造出来的。
/// `None` 表示没问题，`Some(原因)` 表示这条该扔。
///
/// 只查配对不够：自造的假 keybox 本身自洽，配对和链结构都能过，得把「像不像
/// 造出来的」一起看。管理员手动上传不走这里。
///
/// 三道关口，从便宜到贵：私钥配对 → 链形状 → 公开池锚定（Google 根 / 有效期 /
/// 密钥强度）。
pub fn identity_problem(private_key_pem: &str, chain_pem: &str) -> Option<String> {
    if let Some(why) = validate_identity_pem(private_key_pem, chain_pem) {
        return Some(why);
    }
    if let Some(why) = chain_problem(chain_pem) {
        return Some(why);
    }
    // 形状对了还要看来源：自动采集只收 Google 正式根下的材料。
    public_pool_problem(chain_pem)
}

/// 链的形态：一张张得接得上（前一张的 issuer 是后一张的 subject）、根要自签、
/// leaf 不能是自签的、根的名字里不能明写着 Mock/Test 这类词。
fn chain_problem(chain_pem: &str) -> Option<String> {
    let ders = match parse_chain_pem(chain_pem) {
        Ok(d) => d,
        Err(e) => return Some(format!("cannot parse certificate chain: {e}")),
    };
    if ders.is_empty() {
        return Some("certificate chain is empty".to_string());
    }
    let mut certs = Vec::with_capacity(ders.len());
    for der in &ders {
        match X509::from_der(der) {
            Ok(c) => certs.push(c),
            Err(e) => return Some(format!("cannot parse certificate: {e}")),
        }
    }

    let leaf = &certs[0];
    if name_der(leaf.issuer_name()) == name_der(leaf.subject_name()) {
        return Some("leaf certificate is self-signed".to_string());
    }
    for i in 1..certs.len() {
        if name_der(certs[i - 1].issuer_name()) != name_der(certs[i].subject_name()) {
            return Some(format!(
                "chain broken between cert {} and {i}: issuer/subject mismatch",
                i - 1
            ));
        }
    }
    let root = certs.last().expect("checked non-empty");
    if name_der(root.issuer_name()) != name_der(root.subject_name()) {
        return Some("chain root is not self-signed".to_string());
    }
    let name = name_text(root.subject_name());
    if looks_generated(&name) {
        return Some(format!("chain root looks generated: {name}"));
    }
    // 通过的根记一笔，便于核对池子里的材料都挂在谁下面。
    tracing::debug!("cert chain ok root={name} certs={}", certs.len());
    None
}

/// 公开池专属门槛：链必须挂在 Google 正式根下、没有过期证书、密钥够强。
///
/// 和 `chain_problem` 分开是有意的：`chain_problem` 只回答「这条链的形状对不对」，
/// 手动上传的身份走的是那条路（管理员自己保证材料来源）；这里回答的是「自动
/// 抓来的东西能不能进池子」——GitHub 上搜到的大多是 AOSP 测试样例、自造 mock
/// 和过期旧料，形状完全合法但用不了。
fn public_pool_problem(chain_pem: &str) -> Option<String> {
    let ders = match parse_chain_pem(chain_pem) {
        Ok(d) => d,
        Err(e) => return Some(format!("cannot parse certificate chain: {e}")),
    };
    if ders.is_empty() {
        return Some("certificate chain is empty".to_string());
    }
    let mut certs = Vec::with_capacity(ders.len());
    for der in &ders {
        match X509::from_der(der) {
            Ok(c) => certs.push(c),
            Err(e) => return Some(format!("cannot parse certificate: {e}")),
        }
    }
    anchor_problem(&certs)
}

/// Google 正式证明根的 SHA-256 指纹（DER 的散列，与 `openssl x509 -fingerprint
/// -sha256` 一致）。
///
/// 两条来源都要认：
///   - `f92009e853b6b045`：厂商出厂 keybox 的根，DN 里只有一个 serialNumber。
///     真机 TEE 链和老公开 keybox 都挂在它下面。
///   - `CN=Key Attestation CA1`：Google 新版 RKP 的根，StrongBox / RKP 链走这条。
///
/// 只认这两个：AOSP 仓库里那份 `Android Keystore Software Attestation Root`
/// 是公开测试材料（私钥在 git 里），根指纹不在这里面，会被挡掉。
const GOOGLE_ROOT_FINGERPRINTS: [&str; 2] = [
    // serialNumber=f92009e853b6b045
    "CEDB1CB6DC896AE5EC797348BCE9286753C2B38EE71CE0FBE34A9A1248800DFC",
    // CN=Key Attestation CA1, OU=Android, O=Google LLC, C=US
    "6D9DB4CE6C5C0B293166D08986E05774A8776CEB525D9E4329520DE12BA4BCC0",
];

/// 根是不是 Google 正式根；是就返回它的指纹（大写十六进制，无冒号）。
fn google_root_fingerprint(cert: &X509) -> Option<String> {
    let digest = cert.digest(openssl::hash::MessageDigest::sha256()).ok()?;
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest.iter() {
        hex.push_str(&format!("{b:02X}"));
    }
    GOOGLE_ROOT_FINGERPRINTS
        .iter()
        .any(|known| known.eq_ignore_ascii_case(&hex))
        .then_some(hex)
}

/// 公开池的收料门槛：根必须是 Google 正式根，链上没有过期证书，密钥够强。
///
/// 采集是从 GitHub 搜 `keybox` 抓的，命中的多半是 AOSP 测试样例、自造 mock
/// 和早就吊销/过期的旧材料。这些进池子后，A 端拿到手也换不来一次成功的证明，
/// 只会让用户以为「ommega 源坏了」——所以宁可少收，也不收不能用的。
fn anchor_problem(certs: &[X509]) -> Option<String> {
    let root = certs.last()?;
    let fingerprint = match google_root_fingerprint(root) {
        Some(fp) => fp,
        None => {
            let sha = root
                .digest(openssl::hash::MessageDigest::sha256())
                .map(|d| d.iter().map(|b| format!("{b:02X}")).collect::<String>())
                .unwrap_or_else(|_| "?".to_string());
            return Some(format!(
                "chain root is not a Google attestation root (subject: {}, sha256: {sha})",
                name_text(root.subject_name()),
            ));
        }
    };
    // 任何一级过期都不行：验证方会一路验到根。
    let now = match openssl::asn1::Asn1Time::days_from_now(0) {
        Ok(t) => t,
        Err(e) => return Some(format!("cannot build current time: {e}")),
    };
    let now: &openssl::asn1::Asn1TimeRef = now.as_ref();
    for (idx, cert) in certs.iter().enumerate() {
        if cert
            .not_before()
            .compare(now)
            .map(|o| o.is_gt())
            .unwrap_or(false)
        {
            return Some(format!(
                "cert {idx} is not valid yet ({})",
                cert.not_before()
            ));
        }
        if cert
            .not_after()
            .compare(now)
            .map(|o| o.is_lt())
            .unwrap_or(false)
        {
            return Some(format!("cert {idx} expired on {}", cert.not_after()));
        }
    }
    // 叶子钥匙的强度：RSA 至少 2048，EC 至少 P-256。
    let leaf = &certs[0];
    if let Ok(pubkey) = leaf.public_key() {
        if pubkey.id() == openssl::pkey::Id::RSA {
            match pubkey.rsa() {
                Ok(rsa) if rsa.size() * 8 < 2048 => {
                    return Some(format!(
                        "leaf RSA key is {} bits, need >= 2048",
                        rsa.size() * 8
                    ));
                }
                Ok(_) => {}
                Err(e) => return Some(format!("cannot read leaf RSA key: {e}")),
            }
        } else if pubkey.id() == openssl::pkey::Id::EC {
            if let Ok(ec) = pubkey.ec_key() {
                let bits = ec.group().degree();
                if bits < 256 {
                    return Some(format!("leaf EC key is {bits} bits, need >= 256"));
                }
            }
        }
    }
    tracing::debug!("cert chain anchored to Google root {fingerprint}");
    None
}

/// 明摆着是造出来的根 —— mock keybox 生成器爱在 DN 里写这些词。只挡最直白的
/// 一类，认不出来的新根不拦（免得误杀真根）。
///
/// 按词边界找：关键词前后不是字母数字才算命中，否则 "Attestation" 里的
/// "test" 也会算上。
fn looks_generated(name: &str) -> bool {
    const WORDS: [&str; 8] = [
        "mock",
        "fake",
        "dummy",
        "test",
        "sample",
        "example",
        "demo",
        "self-signed",
    ];
    let n = name.to_ascii_lowercase();
    let bytes = n.as_bytes();
    WORDS.iter().any(|w| {
        let mut from = 0;
        while let Some(pos) = n[from..].find(w) {
            let start = from + pos;
            let end = start + w.len();
            let before_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
            let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
            if before_ok && after_ok {
                return true;
            }
            from = end;
        }
        false
    })
}

/// 链里那几张「TEE」证书的 subject RDN 顺序 —— 真机出链和公开 keybox 之间
/// 唯一一处形状差异。
///
/// 真机链是 `title=TEE` 在前、`serialNumber` 在后，老公开 keybox 是反的；
/// TrustAttestor 的 `cloud.attestation.subject_rdn_order` 据此认定回退链。
///
/// 顺序写在已经签好名的证书 DER 里：改一个字节，子证书的 issuer 就对不上上级的
/// subject（逐字节比较），整条链失效；而这两张中间证书是 Google 签的，没有签发者
/// 私钥，重签不出来。所以这份材料只能**识别**、不能就地修 —— 服务端据此不再把它
/// 当成“和真机一样”的链发出去（见 `fulfill::attest_and_cache` 的告警）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RdnShape {
    /// `title=TEE` 在 `serialNumber` 之前：真机出链的形状。
    DeviceLike,
    /// `serialNumber` 在 `title` 之前：老公开 keybox 的形状。
    LegacyKeybox,
    /// 链里没有同时带这两个属性的证书（比如我们自签的链），判不出来。
    Unknown,
}

impl RdnShape {
    pub fn as_str(self) -> &'static str {
        match self {
            RdnShape::DeviceLike => "device-like",
            RdnShape::LegacyKeybox => "legacy-keybox",
            RdnShape::Unknown => "unknown",
        }
    }

    /// 是不是那份一眼能被认出来的老 keybox 形状。
    pub fn is_legacy(self) -> bool {
        matches!(self, RdnShape::LegacyKeybox)
    }
}

/// 2.5.4.12 (title) 与 2.5.4.5 (serialNumber) 的 AttributeType OID 编码（含 0x06
/// 标签）：直接按字节找，不走 ASN.1 解析，也不会被名字里别的属性干扰。
const DER_ATTR_TITLE: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x0c];
const DER_ATTR_SERIAL_NUMBER: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x05];

/// 一个 Name 的原始 DER 里两个属性谁在前面；缺一个就判不出来。
fn name_rdn_shape(raw_name: &[u8]) -> Option<RdnShape> {
    let title = raw_name
        .windows(DER_ATTR_TITLE.len())
        .position(|w| w == DER_ATTR_TITLE)?;
    let serial = raw_name
        .windows(DER_ATTR_SERIAL_NUMBER.len())
        .position(|w| w == DER_ATTR_SERIAL_NUMBER)?;
    Some(if title < serial {
        RdnShape::DeviceLike
    } else {
        RdnShape::LegacyKeybox
    })
}

/// 一份 keybox 材料的形状：看链上第一张同时带 `title`/`serialNumber` 的证书
/// （叶子只有 CN，根只有一个 serialNumber，都算不出来）。
pub fn chain_rdn_shape(chain_pem: &str) -> RdnShape {
    let Ok(ders) = parse_chain_pem(chain_pem) else {
        return RdnShape::Unknown;
    };
    for der in ders.iter().skip(1) {
        if let Ok(cert) = X509::from_der(der) {
            if let Ok(raw) = cert.subject_name().to_der() {
                if let Some(shape) = name_rdn_shape(&raw) {
                    return shape;
                }
            }
        }
    }
    RdnShape::Unknown
}

/// 链上各级证书标的级别，去重（保持出现顺序）。
///
/// 真机 keybox 整条链只会有一个值；出现两个就是拼出来的（比如 TEE 的中间 CA 配了
/// StrongBox 的根），这种链自己就矛盾，不该发出去。没标（AOSP 软件链、自签链）返回空。
///
/// 级别写在哪个字段要按签发方分开看：
///   - AOSP 自己签的 keybox 写在 `title`（2.5.4.12）里；
///   - **Google RKP 签的写在 `O`（2.5.4.10）里**，DN 长这样：
///     `CN=<16 hex>,O=TEE` / `CN=<16 hex>,O=StrongBox`。
///
/// `O` / `OU` 里只收本来就是级别名的值，避免把 `O=Google LLC` 当成级别。
pub fn chain_security_levels(chain_pem: &str) -> Vec<String> {
    let Ok(ders) = parse_chain_pem(chain_pem) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for der in ders.iter() {
        let Ok(cert) = X509::from_der(der) else {
            continue;
        };
        for entry in cert.subject_name().entries() {
            // 2.5.4.12 = title，2.5.4.10 = O，2.5.4.11 = OU
            let nid = entry.object().nid();
            let is_title = nid == openssl::nid::Nid::TITLE;
            if !is_title
                && nid != openssl::nid::Nid::ORGANIZATIONNAME
                && nid != openssl::nid::Nid::ORGANIZATIONALUNITNAME
            {
                continue;
            }
            let Ok(value) = entry.data().to_string() else {
                continue;
            };
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            // title 以外的字段只有长得像级别名的才收。
            if !is_title && level_from_title(value).is_none() {
                continue;
            }
            if !out.iter().any(|v| v.eq_ignore_ascii_case(value)) {
                out.push(value.to_string());
            }
        }
    }
    out
}

/// 整条链只标了一种级别时返回它（0/1/2）；没标或者标了两种都返回 `None`。
pub fn chain_security_level(chain_pem: &str) -> Option<i64> {
    let levels = chain_security_levels(chain_pem);
    if levels.len() != 1 {
        return None;
    }
    level_from_title(&levels[0])
}

/// `title` 的字面值 → KeyMint 级别。大小写、前后空格都不计较。
fn level_from_title(title: &str) -> Option<i64> {
    match title.trim().to_ascii_lowercase().as_str() {
        "strongbox" => Some(2),
        "tee" => Some(1),
        "software" => Some(0),
        _ => None,
    }
}

fn sign_tbs(key: &KeyMaterial, tbs: &[u8]) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let mut signer = openssl::sign::Signer::new(cert_digest(key), &key.0)?;
    let sig = signer.sign_oneshot_to_vec(tbs)?;
    Ok((sig_alg_for_key(key), sig))
}

fn random_serial() -> Vec<u8> {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes);
    // Ensure positive (clear high bit of first byte)
    bytes[0] &= 0x7f;
    // Remove leading zero bytes
    let mut result = bytes.to_vec();
    while result.len() > 1 && result[0] == 0 {
        result.remove(0);
    }
    result
}

/// Build a DER-encoded Name from a list of (oid, value) pairs.
/// Each attribute is encoded as UTF8String.
fn make_name(attrs: &[(&[u64], &[u8])]) -> Vec<u8> {
    let mut name_content = Der::new();
    for (oid, value) in attrs {
        let mut d = Der::new();
        d.oid(oid);
        d.raw(0x0c, value); // UTF8String
        let mut atv = Der::new();
        atv.seq(&d.into_vec()); // AttributeTypeAndValue
        let mut set = Der::new();
        set.raw(0x31, &atv.into_vec()); // SET OF
        name_content.0.extend(set.into_vec());
    }
    let mut name = Der::new();
    name.seq(&name_content.into_vec()); // Name
    name.into_vec()
}

/// 兜底值的锚点：只到小时（UTC 的 `YYYYMMDDHH`），同一小时内稳定。
///
/// 不要用 app_id：部分调用路径上没有它。
pub fn current_hour_stamp() -> String {
    chrono::Utc::now().format("%Y%m%d%H").to_string()
}

/// 稳定的兜底值：同一输入 + 同一小时得到同一个 32 字节。
///
/// **绝不允许全零**：全零是「没有 rootOfTrust」的明确特征，本地链和远程链都不能
/// 把它发出去，否则检测器和 Play Integrity 会直接当未签名设备处理。
pub fn boot_value_seed(device_id: &str, kind: &str, stamp: &str) -> [u8; 32] {
    let mut hasher = openssl::sha::Sha256::new();
    hasher.update(b"ommega-boot-value|");
    hasher.update(kind.as_bytes());
    hasher.update(b"|");
    hasher.update(device_id.as_bytes());
    hasher.update(b"|");
    hasher.update(stamp.as_bytes());
    hasher.finish()
}

fn default_name() -> Vec<u8> {
    // CN=Android Keystore Key (matches Django's _build_attested_chain)
    make_name(&[(OID_COMMON_NAME, b"Android Keystore Key")])
}

/// Build the attested certificate chain for `server_keybox` mode.
///
/// Mirrors Django's `_build_attested_chain`:
///   1. Generate a NEW leaf keypair (EC P-256 or RSA 2048).
///   2. Use the stored identity's private key as the ISSUER to sign the leaf.
///   3. Chain = [new_leaf, issuer_cert, ...CA_certs].
///
/// Returns (chain_pem, new_leaf_key_pem).
pub fn build_attested_chain(
    identity: &DeviceIdentity,
    p: &AttestationParams,
) -> anyhow::Result<(String, String)> {
    build_chain_signed_by(identity, p, None)
}

/// 服务端密钥层的**委派**：用调用方指定的那把证明密钥（服务端自己存的私钥）签发
/// 子证书，而不是拿身份自带的签发密钥另起一张。
///
/// 返回 `(chain_pem, 新叶子私钥 pem)`：`chain_pem` = [子证书, 父证书, ...CA]，
/// 与真机 B 端的形状一致，A 端据此校验签发关系。
pub fn build_attested_chain_with_issuer(
    identity: &DeviceIdentity,
    p: &AttestationParams,
    issuer_key_pem: &str,
    issuer_chain_pem: &str,
) -> anyhow::Result<(String, String)> {
    build_chain_signed_by(identity, p, Some((issuer_key_pem, issuer_chain_pem)))
}

fn build_chain_signed_by(
    identity: &DeviceIdentity,
    p: &AttestationParams,
    issuer_override: Option<(&str, &str)>,
) -> anyhow::Result<(String, String)> {
    // 1) Load the stored private key as the ISSUER key.
    let issuer_key_pem = match issuer_override {
        Some((key_pem, _)) => key_pem.to_string(),
        None => identity.private_key_pem_cipher.clone(),
    };
    let issuer_chain_pem = match issuer_override {
        Some((_, chain_pem)) => chain_pem.to_string(),
        None => identity.certificate_chain_pem.clone(),
    };
    let issuer_key = parse_private_key(issuer_key_pem.as_bytes())?;

    // 2) Parse the stored certificate chain.
    let ders = parse_chain_pem(&issuer_chain_pem)?;
    if ders.is_empty() {
        anyhow::bail!(
            "empty certificate_chain_pem for device {}",
            identity.device_id
        );
    }
    let issuer_cert = X509::from_der(&ders[0])
        .map_err(|e| anyhow::anyhow!("failed to parse issuer cert: {e}"))?;
    let issuer_name = issuer_cert
        .subject_name()
        .to_der()
        .map_err(|e| anyhow::anyhow!("failed to encode issuer subject: {e}"))?;

    // 3) Generate a NEW leaf key (EC P-256 or RSA 2048), unless the caller
    //    supplied its own SPKI (cert-only mode: the private key stays on the
    //    A side).
    let (spki, leaf_key_pem, leaf_key) = match p.subject_public_key.clone() {
        Some(spki) => {
            // 自签占位（无 challenge）不可能跟调用方公钥共存：那时 issuer = subject，
            // 要用叶子私钥签，而我们手上只有一把公钥。
            if p.synthetic_challenge || p.challenge.is_empty() {
                anyhow::bail!("cert-only attestation requires a real challenge");
            }
            (spki, String::new(), None)
        }
        None => {
            let (key, pem) = generate_leaf_key(p)?;
            let spki = public_key_der(&key)?;
            (spki, pem, Some(key))
        }
    };

    // Serial number bytes from params (AOSP convention: serial=1).
    let mut serial_bytes = p.serial.to_be_bytes().to_vec();
    while serial_bytes.len() > 1 && serial_bytes[0] == 0 {
        serial_bytes.remove(0);
    }
    if serial_bytes[0] & 0x80 != 0 {
        serial_bytes.insert(0, 0);
    }

    // Subject name: honour the caller-requested leaf subject, else Django's
    // "CN=Android Keystore Key".
    let subject_name = p.subject_name.clone().unwrap_or_else(default_name);

    // notBefore: honour the caller-requested time when provided, else the
    // precise creation timestamp (matches Django). 0 算给了：1970-01-01 是
    // AOSP KeyGenParameterSpec 的默认 startDate，客户端确实会送 0 上来。
    let not_before_ms = p.not_before_ms.unwrap_or(p.creation_datetime_ms);
    let not_before_ts = chrono::DateTime::from_timestamp_millis(not_before_ms as i64)
        .unwrap_or_else(chrono::Utc::now);
    // 2050 及以后的日期用 GeneralizedTime：两位年 UTCTime 会回旋到 1950-1999。
    const GT_THRESHOLD_MS: i64 = 2_524_608_000_000; // 2050-01-01T00:00:00Z

    let (not_before, not_before_is_generalized) =
        if not_before_ts.timestamp_millis() >= GT_THRESHOLD_MS {
            (not_before_ts.format("%Y%m%d%H%M%SZ").to_string(), true)
        } else {
            (not_before_ts.format("%y%m%d%H%M%SZ").to_string(), false)
        };
    // notAfter: caller-requested expiry, else the fixed 2048-01-01 (matches
    // Django's _build_attested_chain). 若 notBefore 已晚于该默认值（2050 以后），
    // notAfter 顺延一天，否则 notBefore > notAfter 会被链校验整条拒掉。
    const DEFAULT_NOT_AFTER_MS: u64 = 2_461_449_600_000; // 2048-01-01T00:00:00Z
    let not_after_ms = match p.not_after_ms.filter(|&v| v > 0) {
        Some(ms) => ms,
        None if not_before_ms >= DEFAULT_NOT_AFTER_MS => not_before_ms.saturating_add(86_400_000),
        None => DEFAULT_NOT_AFTER_MS,
    };
    let (not_after, not_after_is_generalized) =
        match chrono::DateTime::from_timestamp_millis(not_after_ms as i64) {
            Some(t) if t.timestamp_millis() >= GT_THRESHOLD_MS => {
                (t.format("%Y%m%d%H%M%SZ").to_string(), true)
            }
            Some(t) => (t.format("%y%m%d%H%M%SZ").to_string(), false),
            None => ("480101000000Z".to_string(), false),
        };

    // TBSCertificate (X.509 v3)
    let mut t = Der::new();
    t.explicit(0, &wrap_int(2)); // version [0] EXPLICIT INTEGER 2
    t.int(&serial_bytes);
    // The SignatureAlgorithm in TBSCertificate uses the ISSUER key's algorithm.
    let signing_key = if p.synthetic_challenge {
        leaf_key
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("self-signed leaf needs a generated key"))?
    } else {
        &issuer_key
    };
    let sig_alg_tbs = sig_alg_for_key(signing_key);
    t.0.extend(sig_alg_tbs);
    // 无 challenge 的叶子是自签的（AOSP 的 generate_self_signed_cert）：issuer = subject。
    if p.synthetic_challenge {
        t.0.extend(&subject_name);
    } else {
        t.0.extend(&issuer_name);
    }
    let mut validity = Der::new();
    if not_before_is_generalized {
        validity.generalized_time(&not_before);
    } else {
        validity.utctime(&not_before);
    }
    if not_after_is_generalized {
        validity.generalized_time(&not_after);
    } else {
        validity.utctime(&not_after);
    }
    t.raw(0x30, &validity.into_vec());
    t.0.extend(&subject_name);
    t.0.extend(&spki);

    // extensions [3] EXPLICIT
    // NOTE: no BasicConstraints on the leaf — AOSP adds it only when the key
    // has KeyCertSign purpose (a CA key). Normal attestation keys (SIGN +
    // ATTEST_KEY) get KeyUsage + the attestation extension only.
    let ext_value = build_attestation_extension_der(p);
    // KeyUsage：请求了 ATTEST_KEY（用途枚举值 7）的叶子必须带 keyCertSign ——
    // AIDL 里写得很死：「keyCertSignBit: iff the attested key has
    // KeyPurpose::ATTEST_KEY」。没带的话它就不像一张能签发子证书的证明密钥。
    let is_attest_key = p.purposes.contains(&7);
    let mut ku_der = Der::new();
    if is_attest_key && !p.synthetic_challenge {
        // bit0 digitalSignature + bit5 keyCertSign
        ku_der.bit_string(&[0x84, 0x00]);
    } else {
        // AOSP 的自签占位只给 digitalSignature，不给 keyCertSign。
        ku_der.bit_string(&[0x80, 0x00]);
    }
    let ku_der = ku_der.into_vec();
    let mut exts_content = Der::new();
    exts_content
        .0
        .extend(ext_entry(OID_KEY_USAGE, true, &ku_der));
    // 没有 attestation challenge 就没有证明：AOSP 的 TA 在这种情况下不往叶子
    // 里写证明扩展（`No attestation challenge, so no attestation`）。硬写一个带
    // TEE 安全级别的扩展，就是「无 challenge 却拿到了硬件证明」——检测器判
    // ATTEST_PURPOSE_CONSTRAINT。（KeyUsage 留着，它说的是钥匙自己的能力。）
    if !p.challenge.is_empty() && !p.synthetic_challenge {
        exts_content
            .0
            .extend(ext_entry(ATTESTATION_OID, false, &ext_value));
    }
    let mut exts = Der::new();
    exts.seq(&exts_content.into_vec());
    t.explicit(3, &exts.into_vec());

    let tbs_content = t.into_vec();

    // Sign the complete DER-encoded TBSCertificate (SEQUENCE tag + length prefix
    // included), not just the inner content, or verifiers hash differently.
    let mut tbs_tlv = Der::new();
    tbs_tlv.raw(0x30, &tbs_content);
    let tbs_full = tbs_tlv.into_vec();

    // 有 challenge 时用签发者的私钥签；无 challenge 的叶子是自签。
    let (sig_alg_final, signature) = sign_tbs(signing_key, &tbs_full)?;

    let mut cert = Der::new();
    let mut inner = Der::new();
    inner.0.extend(&tbs_full);
    inner.0.extend(sig_alg_final);
    inner.bit_string(&signature);
    cert.seq(&inner.into_vec());
    let cert_der = cert.into_vec();

    let pem_leaf = cert_pem(&cert_der)?;

    // 5) Assemble chain: [new_leaf, issuer_cert, ...CA_certs]
    //    Match Django's `full_chain = [leaf_cert] + issuer_certs`.
    //    无 challenge 时 AOSP 只回一张自签占位（generate_self_signed_cert）。
    let mut chain = String::new();
    chain.push_str(&pem_leaf);
    chain.push('\n');
    if !p.synthetic_challenge {
        for der in &ders {
            chain.push_str(&cert_pem(der)?);
            chain.push('\n');
        }
    }

    Ok((chain, leaf_key_pem))
}

// ---- RSA 叶子钥匙 ----
//
// 走 OpenSSL 的 `RSA_generate_key_ex`：2048 位一次约 40ms，纯 Rust 的素数搜索
// 要 260ms 左右。AOSP 的 KeyMint TA 也是这条 C 实现（`boringssl/src/rsa.rs`
// 直接调 `Rsa::generate_with_e`），所以同步生成即可，不需要预热池。
pub fn generate_rsa_key(size: usize) -> anyhow::Result<KeyMaterial> {
    let key = openssl::rsa::Rsa::generate(size as u32)?;
    Ok(KeyMaterial(openssl::pkey::PKey::from_rsa(key)?))
}

/// 生成一把 EC 私钥（指定 NIST 曲线）。
pub fn generate_ec_key(curve: openssl::nid::Nid) -> anyhow::Result<KeyMaterial> {
    let group = openssl::ec::EcGroup::from_curve_name(curve)?;
    let key = openssl::ec::EcKey::generate(&group)?;
    Ok(KeyMaterial(openssl::pkey::PKey::from_ec_key(key)?))
}

/// 私钥导出成 PEM。EC 用 SEC1（`-----BEGIN EC PRIVATE KEY-----`，与原来一致，
/// A 端 `keybox.rs` 按 DER 直接解），RSA 用 PKCS#8（`BEGIN PRIVATE KEY`）。
fn private_to_pem(key: &KeyMaterial) -> anyhow::Result<String> {
    let pem = if key.0.id() == openssl::pkey::Id::EC {
        key.0.ec_key()?.private_key_to_pem()?
    } else {
        key.0.private_key_to_pem_pkcs8()?
    };
    String::from_utf8(pem).map_err(Into::into)
}

/// Generate a new leaf key matching the attestation params: EC P-256/P-384/
/// P-521, or RSA with the requested key size (default 2048). Returns
/// (KeyMaterial, PEM_string).
pub fn generate_leaf_key(p: &AttestationParams) -> anyhow::Result<(KeyMaterial, String)> {
    if p.algorithm == KM_ALG_RSA {
        // 范围 512..=8192，超出的回落到 2048。512 必须接受：一加/OPPO 工程模式的
        // `KeyAttestationTest` 拿 512 位 RSA 自检，声明值必须和叶证书密钥长度一致。
        let size = if (512..=8192).contains(&p.key_size) {
            p.key_size as usize
        } else {
            2048
        };
        let t0 = std::time::Instant::now();
        let private = generate_rsa_key(size)?;
        tracing::debug!(
            "rsa leaf key: size={size} provider=openssl took={:?}",
            t0.elapsed()
        );
        let pem = private_to_pem(&private)?;
        Ok((private, pem))
    } else {
        let curve = match p.ec_curve {
            // secp224r1：一加/OPPO 工程模式的 Key 状态页拿 P-224 attestation
            // 钥匙验链，缺了就判失败。
            Some(KM_EC_CURVE_P_224) => openssl::nid::Nid::SECP224R1,
            Some(KM_EC_CURVE_P_384) => openssl::nid::Nid::SECP384R1,
            Some(KM_EC_CURVE_P_521) => openssl::nid::Nid::SECP521R1,
            // P-256 (curve 1) is the default: `Some(1)` and `None` both land
            // here; anything else falls through to the bail below.
            Some(KM_EC_CURVE_P_256) | None => openssl::nid::Nid::X9_62_PRIME256V1,
            Some(other) => anyhow::bail!("server_keybox: unsupported EC curve {other}"),
        };
        let key = generate_ec_key(curve)?;
        let pem = private_to_pem(&key)?;
        Ok((key, pem))
    }
}

/// A freshly generated self-signed identity (private key PEM + certificate
/// chain PEM) used as a last-resort fallback when a device has no uploaded
/// keybox certificate and no B-side device is online.
#[derive(Debug, Clone)]
pub struct SelfSignedIdentity {
    pub private_key_pem: String,
    pub certificate_chain_pem: String,
    pub algorithm: String,
}

/// Generate a self-signed identity for the requested algorithm.
///
/// - `ec`  -> P-256 SEC1 key, self-signed ECDSA-with-SHA256 cert.
/// - `rsa` -> 2048-bit RSA PKCS#8 key, self-signed sha256WithRSAEncryption cert.
///
/// `level` 是这次请求的 `attestationSecurityLevel`（0 软件 / 1 TEE / 2
/// StrongBox），会写进中间证书的 `title`：真机的链没有「叶子说 StrongBox、
/// 中间证书什么都不说」这种形状。
pub fn generate_self_signed(algorithm: &str, level: i64) -> anyhow::Result<SelfSignedIdentity> {
    match algorithm.to_ascii_lowercase().as_str() {
        "rsa" => generate_self_signed_rsa(level),
        _ => generate_self_signed_ec(level),
    }
}

/// 级别 → 中间证书 `title` 的字面值。0（软件）不标，跟 AOSP 的软件链一致。
fn level_title(level: i64) -> Option<&'static [u8]> {
    match level {
        2 => Some(b"StrongBox"),
        1 => Some(b"TEE"),
        _ => None,
    }
}

fn generate_self_signed_ec(level: i64) -> anyhow::Result<SelfSignedIdentity> {
    // Generate intermediate CA key (this will be the stored identity's key)
    let intermediate_key = generate_ec_key(openssl::nid::Nid::X9_62_PRIME256V1)?;
    let intermediate_pem = private_to_pem(&intermediate_key)?;

    // Generate root CA key
    let root_key = generate_ec_key(openssl::nid::Nid::X9_62_PRIME256V1)?;

    let chain_pem = build_self_signed_chain(&intermediate_key, &root_key, level)?;
    Ok(SelfSignedIdentity {
        private_key_pem: intermediate_pem,
        certificate_chain_pem: chain_pem,
        algorithm: "ec".to_string(),
    })
}

fn generate_self_signed_rsa(level: i64) -> anyhow::Result<SelfSignedIdentity> {
    // Generate intermediate CA key (this will be the stored identity's key)
    let intermediate_key = generate_rsa_key(2048)?;
    let intermediate_pem = private_to_pem(&intermediate_key)?;

    // Generate root CA key
    let root_key = generate_rsa_key(2048)?;

    let chain_pem = build_self_signed_chain(&intermediate_key, &root_key, level)?;
    Ok(SelfSignedIdentity {
        private_key_pem: intermediate_pem,
        certificate_chain_pem: chain_pem,
        algorithm: "rsa".to_string(),
    })
}

/// Build a self-signed X.509 CA chain (intermediate CA + root CA) for use as
/// the issuer identity in `build_attested_chain`.
///
/// The returned chain is [intermediate_cert_pem, root_cert_pem] so that
/// `build_attested_chain` can parse the first element as the issuer and sign a
/// new attestation leaf with the intermediate key, yielding a final chain of
/// [new_leaf, intermediate, root] — matching Django's 3-level structure.
///
/// Root CA:  self-signed, BasicConstraints ca=True pathLen=None
///           KeyUsage: digitalSignature + keyCertSign + cRLSign
/// Int CA:   signed by root, BasicConstraints ca=True pathLen=0
///           KeyUsage: digitalSignature + keyCertSign + cRLSign
fn build_self_signed_chain(
    intermediate_key: &KeyMaterial,
    root_key: &KeyMaterial,
    level: i64,
) -> anyhow::Result<String> {
    let now = chrono::Utc::now();
    let not_before = now.format("%y%m%d%H%M%SZ").to_string(); // precise now, matches Django's _generate_self_signed_cert_chain
    let not_after_2049 = "490101000000Z".to_string(); // 2049-01-01 (UTCTime, matches Django)
                                                      // 2050-01-01 as GeneralizedTime (4-digit year): as UTCTime, "50" decodes to 1950.
    let not_after_2050 = "20500101000000Z".to_string();

    // ---- Names matching Django ----
    // Root: C=US, O=Android, CN=Android Root CA
    let root_name = make_name(&[
        (OID_COUNTRY_NAME, b"US"),
        (OID_ORG_NAME, b"Android"),
        (OID_COMMON_NAME, b"Android Root CA"),
    ]);
    // Intermediate: C=US, O=Android, CN=Android Intermediate CA[, title=TEE|StrongBox]
    // 级别只标在中间证书上：根是共用的 `Android Root CA`，真机 keybox 的根
    // （`f92009e853b6b045`）也不带 title。
    let mut ca_attrs: Vec<(&[u64], &[u8])> = vec![
        (OID_COUNTRY_NAME, b"US"),
        (OID_ORG_NAME, b"Android"),
        (OID_COMMON_NAME, b"Android Intermediate CA"),
    ];
    if let Some(title) = level_title(level) {
        ca_attrs.push((OID_TITLE, title));
    }
    let ca_name = make_name(&ca_attrs);

    // ---- KeyUsage DER for CA certs (digitalSignature + keyCertSign + cRLSign) ----
    let ca_ku_der = {
        let mut d = Der::new();
        d.bit_string(&[0x86, 0x00]); // digitalSignature(0) | keyCertSign(5) | cRLSign(6)
        d.into_vec()
    };

    // ---- BasicConstraints DER helpers ----
    // For root (ca=True, no pathLenConstraint):
    //   SEQUENCE { BOOLEAN TRUE }
    let bc_root_der = {
        let mut d = Der::new();
        d.bool(true);
        let mut seq = Der::new();
        seq.seq(&d.into_vec());
        seq.into_vec()
    };
    // For intermediate (ca=True, pathLenConstraint=0):
    //   SEQUENCE { BOOLEAN TRUE, INTEGER 0 }
    let bc_ca_der = {
        let mut d = Der::new();
        d.bool(true);
        d.int(&[0x00]);
        let mut seq = Der::new();
        seq.seq(&d.into_vec());
        seq.into_vec()
    };

    // ========================================================================
    // 1) Build root self-signed certificate
    // ========================================================================
    let root_spki = public_key_der(root_key)?;
    let root_serial = random_serial();

    let mut root_tbs = Der::new();
    root_tbs.explicit(0, &wrap_int(2)); // version [0] EXPLICIT INTEGER 2
    root_tbs.int(&root_serial);
    let root_sig_alg = sig_alg_for_key(root_key);
    root_tbs.0.extend(root_sig_alg);
    root_tbs.0.extend(&root_name); // issuer = root (self-signed)
    let mut validity = Der::new();
    validity.utctime(&not_before);
    validity.generalized_time(&not_after_2050);
    root_tbs.raw(0x30, &validity.into_vec());
    root_tbs.0.extend(&root_name); // subject = root
    root_tbs.0.extend(&root_spki);

    // Extensions for root
    let mut root_exts_content = Der::new();
    root_exts_content
        .0
        .extend(ext_entry(OID_KEY_USAGE, true, &ca_ku_der));
    root_exts_content
        .0
        .extend(ext_entry(OID_BASIC_CONSTRAINTS, true, &bc_root_der));
    let mut root_exts = Der::new();
    root_exts.seq(&root_exts_content.into_vec());
    root_tbs.explicit(3, &root_exts.into_vec());

    let root_tbs_content = root_tbs.into_vec();
    // Build full TBSCertificate TLV for correct signature coverage
    let mut root_tbs_tlv = Der::new();
    root_tbs_tlv.raw(0x30, &root_tbs_content);
    let root_tbs_full = root_tbs_tlv.into_vec();
    let (root_sig_alg_final, root_signature) = sign_tbs(root_key, &root_tbs_full)?;

    let mut root_cert = Der::new();
    let mut root_inner = Der::new();
    root_inner.0.extend(&root_tbs_full);
    root_inner.0.extend(root_sig_alg_final);
    root_inner.bit_string(&root_signature);
    root_cert.seq(&root_inner.into_vec());
    let root_cert_der = root_cert.into_vec();

    // ========================================================================
    // 2) Build intermediate CA certificate (signed by root)
    // ========================================================================
    let ca_spki = public_key_der(intermediate_key)?;
    let ca_serial = random_serial();

    let mut ca_tbs = Der::new();
    ca_tbs.explicit(0, &wrap_int(2)); // version [0] EXPLICIT INTEGER 2
    ca_tbs.int(&ca_serial);
    let ca_sig_alg_tbs = sig_alg_for_key(root_key); // issuer is root
    ca_tbs.0.extend(ca_sig_alg_tbs);
    ca_tbs.0.extend(&root_name); // issuer = root
    let mut ca_validity = Der::new();
    ca_validity.utctime(&not_before);
    ca_validity.utctime(&not_after_2049);
    ca_tbs.raw(0x30, &ca_validity.into_vec());
    ca_tbs.0.extend(&ca_name); // subject = intermediate
    ca_tbs.0.extend(&ca_spki);

    // Extensions for intermediate CA
    let mut ca_exts_content = Der::new();
    ca_exts_content
        .0
        .extend(ext_entry(OID_KEY_USAGE, true, &ca_ku_der));
    ca_exts_content
        .0
        .extend(ext_entry(OID_BASIC_CONSTRAINTS, true, &bc_ca_der));
    let mut ca_exts = Der::new();
    ca_exts.seq(&ca_exts_content.into_vec());
    ca_tbs.explicit(3, &ca_exts.into_vec());

    let ca_tbs_content = ca_tbs.into_vec();
    // Build full TBSCertificate TLV for correct signature coverage
    let mut ca_tbs_tlv = Der::new();
    ca_tbs_tlv.raw(0x30, &ca_tbs_content);
    let ca_tbs_full = ca_tbs_tlv.into_vec();
    // Sign with root key
    let (ca_sig_alg_final, ca_signature) = sign_tbs(root_key, &ca_tbs_full)?;

    let mut ca_cert = Der::new();
    let mut ca_inner = Der::new();
    ca_inner.0.extend(&ca_tbs_full);
    ca_inner.0.extend(ca_sig_alg_final);
    ca_inner.bit_string(&ca_signature);
    ca_cert.seq(&ca_inner.into_vec());
    let ca_cert_der = ca_cert.into_vec();

    // ========================================================================
    // 3) Assemble chain: [intermediate_cert, root_cert]
    //    build_attested_chain will prepend the new leaf, yielding
    //    [new_leaf, intermediate, root]
    // ========================================================================
    let mut chain = String::new();
    chain.push_str(&cert_pem(&ca_cert_der)?);
    chain.push('\n');
    chain.push_str(&cert_pem(&root_cert_der)?);
    chain.push('\n');

    Ok(chain)
}

/// Parse a PEM chain into DER certificates.
pub fn parse_chain_pem(pem: &str) -> anyhow::Result<Vec<Vec<u8>>> {
    let certs = X509::stack_from_pem(pem.as_bytes())?;
    let mut out = Vec::with_capacity(certs.len());
    for cert in certs {
        out.push(cert.to_der()?);
    }
    Ok(out)
}

pub fn rsa_exponent() -> i64 {
    65537
}

// ---------------------------------------------------------------------------
// Reading a device-produced attestation record back out of its chain
// ---------------------------------------------------------------------------

/// Boot state a device reports in its own attestation record, parsed from the
/// certificate chain a B-side returns for an `attest` task.  Every field is
/// optional: chains differ per KeyMint version, and the vendor/boot patch
/// levels are vendor extensions many devices never emit.
#[derive(Debug, Clone, Default)]
pub struct DeviceBootInfo {
    pub boot_key: Option<String>,
    pub boot_hash: Option<String>,
    pub device_locked: Option<bool>,
    /// 0 = verified, 1 = self-signed, 2 = unverified, 3 = failed.
    pub verified_boot_state: Option<i64>,
    /// KeyMint attestation security level of the leaf: 0 = software, 1 = TEE,
    /// 2 = StrongBox.  Deliberately NOT part of [`DeviceBootInfo::is_empty`],
    /// so it cannot make an otherwise empty record non-empty; Smart mode reads
    /// it through [`attestation_security_level_from_chain`].
    pub security_level: Option<i64>,
    /// `ATTESTATION_APPLICATION_ID` (tag 709) as the chain itself reports it:
    /// the package name(s) the key was minted for, `com.example` or
    /// `com.example@12`.  Like `security_level` it is deliberately NOT part of
    /// [`DeviceBootInfo::is_empty`]; the status page reads it through
    /// [`attestation_application_id_from_chain`].
    pub aaid: Option<String>,
    /// KeyMint os_version in its packed form (e.g. 160000 = Android 16).
    pub os_version: Option<i64>,
    pub patch_system: Option<i64>,
    pub patch_vendor: Option<i64>,
    pub patch_boot: Option<i64>,
    /// Samsung's extra block, when the chain carries one.
    pub knox: Option<KnoxInfo>,
}

impl DeviceBootInfo {
    pub fn is_empty(&self) -> bool {
        self.boot_key.is_none()
            && self.boot_hash.is_none()
            && self.device_locked.is_none()
            && self.verified_boot_state.is_none()
            && self.os_version.is_none()
            && self.patch_system.is_none()
            && self.patch_vendor.is_none()
            && self.patch_boot.is_none()
            && self.knox.is_none()
    }
}

/// Samsung's Knox attestation block (OID 1.3.6.1.4.1.236.11.3.23.7).  It sits
/// next to the ASN.1 attestation extension rather than replacing it, so the
/// boot state above is parsed from that one; this is the part Knox adds.
/// `None` fields mean the vendor did not report them.
#[derive(Debug, Clone, Default)]
pub struct KnoxInfo {
    /// Echo of the challenge the caller sent, as a printable string.
    pub challenge: Option<String>,
    /// The device's own answer to "did you attest IDs" (`idAttest` entry).
    pub id_attest: Option<String>,
    /// Hash of the signed attestation record, hex.
    pub record_hash: Option<String>,
    /// Integrity statuses: 0 normal, 1 abnormal, 2 not supported.
    pub trust_boot: Option<i64>,
    pub warranty: Option<i64>,
    pub icd: Option<i64>,
    pub kernel: Option<i64>,
    pub system: Option<i64>,
    /// Caller authentication (PROCA) result, and Knox's verdict on the
    /// calling package: same 0/1/2 scale.
    pub caller_auth: Option<i64>,
    pub package_auth: Option<i64>,
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Patch levels are YYYYMM for `os_patch_level` (706) but YYYYMMDD for
/// `vendor_patch_level` / `boot_patch_level` (718/719) — both forms are
/// accepted, and anything that is not a plausible date is dropped (some
/// vendors reuse these tag numbers for unrelated integers).
fn as_patch_level(value: i64) -> Option<i64> {
    let (year, month, day) = match value {
        v if (200_000..3_000_000).contains(&v) => (v / 100, v % 100, None),
        v if (20_000_000..300_000_000).contains(&v) => (v / 10_000, (v / 100) % 100, Some(v % 100)),
        _ => return None,
    };
    let day_ok = day.is_none_or(|d| (1..=31).contains(&d));
    ((2000..=2099).contains(&year) && (1..=12).contains(&month) && day_ok).then_some(value)
}

/// One TLV of a DER stream.  Context tags above 30 use the long form, which a
/// single-byte tag read would silently misparse.
struct Tlv<'a> {
    tag: u64,
    value: &'a [u8],
}

fn take_tlv<'a>(buf: &'a [u8], pos: &mut usize) -> Option<Tlv<'a>> {
    if *pos >= buf.len() {
        return None;
    }
    let mut tag = buf[*pos] as u64;
    *pos += 1;
    if tag & 0x1f == 0x1f {
        tag = 0;
        loop {
            let b = *buf.get(*pos)?;
            *pos += 1;
            tag = (tag << 7) | u64::from(b & 0x7f);
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    let first = *buf.get(*pos)?;
    *pos += 1;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 8 {
            return None;
        }
        let mut len = 0usize;
        for _ in 0..n {
            len = (len << 8) | *buf.get(*pos)? as usize;
            *pos += 1;
        }
        len
    };
    // len 最多 8 字节可达 usize::MAX，加法必须防回绕，否则下面切片会 panic
    let end = pos.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    let value = &buf[*pos..end];
    *pos = end;
    Some(Tlv { tag, value })
}

/// AuthorizationList entries are `[tag] EXPLICIT <inner TLV>`, so unwrap one
/// level before reading the value.
fn explicit_inner(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let mut pos = 0;
    let inner = take_tlv(bytes, &mut pos)?;
    Some((inner.tag, inner.value))
}

fn explicit_int(bytes: &[u8]) -> Option<i64> {
    let (_, raw) = explicit_inner(bytes)?;
    der_int(raw)
}

/// The big-endian integer held by a bare INTEGER/ENUMERATED TLV value.  Unlike
/// [`explicit_int`] the bytes are the value itself, not an `[n] EXPLICIT`
/// wrapper — `attestationSecurityLevel` is written as a plain ENUMERATED.
fn der_int(raw: &[u8]) -> Option<i64> {
    if raw.is_empty() || raw.len() > 8 {
        return None;
    }
    let mut value: i64 = 0;
    for b in raw {
        value = (value << 8) | i64::from(*b);
    }
    Some(value)
}

/// `AttestationApplicationId` (KeyMint tag 709) — the package identity a key
/// was minted for.  KeyMint writes it as `[709] EXPLICIT OCTET STRING` holding
/// the DER below; the EAT/CBOR form carries the same DER inside a byte string,
/// and a few implementations skip the OCTET STRING wrapper.
///
/// ```text
/// AttestationApplicationId ::= SEQUENCE {
///     packageInfos     SET OF AttestationPackageInfo,
///     signatureDigests SET OF OCTET STRING }
/// AttestationPackageInfo ::= SEQUENCE {
///     packageName OCTET STRING,
///     version     INTEGER }
/// ```
///
/// Returns the package names, `name@version` when a non-zero version is given,
/// comma-separated.  `None` when there is nothing readable in there: this is a
/// diagnostic string, so a malformed AAID is dropped rather than reported.
fn parse_attestation_application_id(entry: &[u8]) -> Option<String> {
    /// Everything beyond this is cut — the device entry has to stay small.
    const MAX_CHARS: usize = 160;
    const SEQUENCE_TAG: u64 = 0x30;

    let mut pos = 0;
    let first = take_tlv(entry, &mut pos)?;
    // The `[709]` value is the OCTET STRING, the EAT claim is the DER itself;
    // normalise to the DER.
    let der = if first.tag == SEQUENCE_TAG {
        entry
    } else {
        first.value
    };
    let mut p = 0;
    let sequence = take_tlv(der, &mut p)?;
    let mut q = 0;
    let packages = take_tlv(sequence.value, &mut q)?;
    let mut names: Vec<String> = Vec::new();
    let mut r = 0;
    while let Some(info) = take_tlv(packages.value, &mut r) {
        let mut s = 0;
        let Some(name) = take_tlv(info.value, &mut s) else {
            continue;
        };
        let mut text = String::from_utf8_lossy(name.value).into_owned();
        // Version 0 means "not given" (AOSP writes 0 when the caller did not
        // supply one), so it is left off instead of shown as `@0`.
        if let Some(version) = take_tlv(info.value, &mut s).and_then(|v| der_int(v.value)) {
            if version != 0 {
                text.push_str(&format!("@{version}"));
            }
        }
        if !text.is_empty() {
            names.push(text);
        }
    }
    if names.is_empty() {
        return None;
    }
    let mut text = names.join(", ");
    if text.chars().count() > MAX_CHARS {
        text = text.chars().take(MAX_CHARS).collect();
        text.push('…');
    }
    Some(text)
}

fn read_auth_list(list: &[u8], out: &mut DeviceBootInfo) {
    let mut pos = 0;
    while let Some(entry) = take_tlv(list, &mut pos) {
        match entry.tag {
            704 => {
                // RootOfTrust ::= SEQUENCE { key OCTET STRING, locked BOOLEAN,
                //                          state ENUMERATED, hash OCTET STRING }
                let Some((_, seq)) = explicit_inner(entry.value) else {
                    continue;
                };
                let mut p = 0;
                if let Some(key) = take_tlv(seq, &mut p) {
                    out.boot_key = Some(to_hex(key.value));
                }
                if let Some(locked) = take_tlv(seq, &mut p) {
                    out.device_locked = Some(!locked.value.is_empty() && locked.value != [0]);
                }
                if let Some(state) = take_tlv(seq, &mut p) {
                    out.verified_boot_state = state.value.last().map(|b| i64::from(*b));
                }
                if let Some(hash) = take_tlv(seq, &mut p) {
                    out.boot_hash = Some(to_hex(hash.value));
                }
            }
            705 => out.os_version = explicit_int(entry.value),
            706 => out.patch_system = explicit_int(entry.value).and_then(as_patch_level),
            // 718/719 是本服务 record builder 用的 vendor/boot patch 编号。
            // AOSP 的 707/708 是 UNIQUE_ID/ATTESTATION_CHALLENGE（OCTET STRING），
            // 不能当 patch 别名收进来：随机字节会被 explicit_int 拼成假的日期。
            // 709 ATTESTATION_APPLICATION_ID 必须收，链的身份由它判断。
            709 => out.aaid = parse_attestation_application_id(entry.value),
            718 => out.patch_vendor = explicit_int(entry.value).and_then(as_patch_level),
            719 => out.patch_boot = explicit_int(entry.value).and_then(as_patch_level),
            _ => {}
        }
    }
}

/// KeyMint's CBOR attestation extension (OID 1.3.6.1.4.1.11129.2.1.25): the
/// same authorization lists as the ASN.1 form, encoded as a CBOR map with the
/// claim numbers AOSP's `EatClaim` defines — KeyMint tags are renumbered
/// `-80000 - tag`, and the non-KeyMint claims start below `-82000`.  Only the
/// claims the status page shows are decoded.
mod eat {
    use super::{as_patch_level, parse_attestation_application_id, to_hex, DeviceBootInfo};
    use anyhow::{anyhow, bail, Result};

    const CLAIM_SECURITY_LEVEL: i64 = -76_002;
    const CLAIM_SUBMODS: i64 = -76_000;
    const CLAIM_BOOT_STATE: i64 = -76_003;
    const CLAIM_VERIFIED_BOOT_KEY: i64 = -82_001;
    const CLAIM_DEVICE_LOCKED: i64 = -82_002;
    const CLAIM_VERIFIED_BOOT_HASH: i64 = -82_003;
    const CLAIM_OFFICIAL_BUILD: i64 = -82_006;
    const CLAIM_OS_VERSION: i64 = -80_000 - 705;
    const CLAIM_OS_PATCHLEVEL: i64 = -80_000 - 706;
    const CLAIM_VENDOR_PATCHLEVEL: i64 = -80_000 - 718;
    const CLAIM_BOOT_PATCHLEVEL: i64 = -80_000 - 719;
    /// KeyMint's ATTESTATION_APPLICATION_ID (709), renumbered the same way.
    const CLAIM_ATTESTATION_APPLICATION_ID: i64 = -80_000 - 709;
    const SUBMOD_SOFTWARE: &str = "software";
    const SUBMOD_TEE: &str = "tee";
    /// Keeps a hand-crafted chain from recursing the stack away.
    const MAX_DEPTH: usize = 16;

    /// A decoded CBOR value.  Shapes no claim here uses (tags, floats,
    /// indefinite lengths) come back as `Other`.
    enum Cbor<'a> {
        Uint(u64),
        Negint(u64),
        Bytes(&'a [u8]),
        Text(&'a str),
        Bool(bool),
        Array(Vec<Cbor<'a>>),
        Map(Vec<(Cbor<'a>, Cbor<'a>)>),
        Other,
    }

    /// Fill in everything the extension attests to.  A payload that is not a
    /// CBOR map is an error; individual claims that are missing or malformed
    /// are left out, the same way `read_auth_list` treats the DER form.
    pub fn read(bytes: &[u8], out: &mut DeviceBootInfo) -> Result<()> {
        let mut pos = 0;
        let Cbor::Map(claims) = value(bytes, &mut pos, 0)? else {
            bail!("EAT attestation extension is not a CBOR map");
        };
        // 顶层 map 之后不允许尾随数据，与 DER 路径的宽严一致，畸形载荷不做半接受。
        if pos != bytes.len() {
            bail!("EAT extension has trailing data after the top-level map");
        }

        if let Some(Cbor::Bytes(key)) = get(&claims, CLAIM_VERIFIED_BOOT_KEY) {
            out.boot_key = Some(to_hex(key));
        }
        if let Some(Cbor::Bytes(hash)) = get(&claims, CLAIM_VERIFIED_BOOT_HASH) {
            out.boot_hash = Some(to_hex(hash));
        }
        if let Some(Cbor::Bool(locked)) = get(&claims, CLAIM_DEVICE_LOCKED) {
            out.device_locked = Some(*locked);
        }
        out.security_level = get(&claims, CLAIM_SECURITY_LEVEL)
            .and_then(as_int)
            .and_then(eat_security_level);

        let official_build = matches!(get(&claims, CLAIM_OFFICIAL_BUILD), Some(Cbor::Bool(true)));
        if let Some(Cbor::Array(states)) = get(&claims, CLAIM_BOOT_STATE) {
            out.verified_boot_state = verified_boot_state(states, official_build);
        }
        // AAID：多数实现把它放在 submods 的 software/tee 子 map 里（和 OS 版本
        // 那几个一样），也有放顶层的，两处都收。
        if let Some(Cbor::Bytes(app_id)) = get(&claims, CLAIM_ATTESTATION_APPLICATION_ID) {
            out.aaid = parse_attestation_application_id(app_id);
        }

        if let Some(Cbor::Map(submods)) = get(&claims, CLAIM_SUBMODS) {
            for name in [SUBMOD_SOFTWARE, SUBMOD_TEE] {
                if let Some(Cbor::Map(submod)) = get_text(submods, name) {
                    read_submod(submod, out);
                }
            }
        }
        Ok(())
    }

    /// AOSP's mapping of the five `bootState` booleans — `[verified, green,
    /// yellow, orange, debug-permanent-disable]` — plus `officialBuild`, onto
    /// KeyMint's verified-boot state.  Anything that does not fit the shape
    /// (wrong length, debug permanently disabled, official build that is not
    /// verified) is reported as no state at all.
    fn verified_boot_state(states: &[Cbor<'_>], official_build: bool) -> Option<i64> {
        if states.len() != 5 {
            return None;
        }
        let mut flags = [false; 5];
        for (flag, state) in flags.iter_mut().zip(states) {
            match state {
                Cbor::Bool(value) => *flag = *value,
                _ => return None,
            }
        }
        let verified_or_self_signed = flags[0];
        if flags[4]
            || (verified_or_self_signed != flags[1]
                && verified_or_self_signed != flags[2]
                && verified_or_self_signed != flags[3])
        {
            return None;
        }
        match (verified_or_self_signed, official_build) {
            (false, false) => Some(2), // unverified
            (false, true) => None,     // AOSP calls this impossible
            (true, true) => Some(0),   // verified
            (true, false) => Some(1),  // self-signed
        }
    }

    fn read_submod(submod: &[(Cbor<'_>, Cbor<'_>)], out: &mut DeviceBootInfo) {
        for (claim, value) in submod {
            match as_int(claim) {
                Some(CLAIM_OS_VERSION) => out.os_version = as_int(value),
                Some(CLAIM_OS_PATCHLEVEL) => {
                    out.patch_system = as_int(value).and_then(as_patch_level);
                }
                Some(CLAIM_VENDOR_PATCHLEVEL) => {
                    out.patch_vendor = as_int(value).and_then(as_patch_level);
                }
                Some(CLAIM_BOOT_PATCHLEVEL) => {
                    out.patch_boot = as_int(value).and_then(as_patch_level);
                }
                // AAID 是 bstr，里面装的是与 ASN.1 那边相同的 DER。
                Some(CLAIM_ATTESTATION_APPLICATION_ID) => {
                    if let Cbor::Bytes(app_id) = value {
                        out.aaid = parse_attestation_application_id(app_id);
                    }
                }
                _ => {}
            }
        }
    }

    fn value<'a>(buf: &'a [u8], pos: &mut usize, depth: usize) -> Result<Cbor<'a>> {
        if depth > MAX_DEPTH {
            bail!("EAT claim is nested too deeply");
        }
        let (major, arg) = head(buf, pos)?;
        match major {
            0 => Ok(Cbor::Uint(arg)),
            1 => Ok(Cbor::Negint(arg)),
            2 => Ok(Cbor::Bytes(take(buf, pos, arg)?)),
            3 => Ok(Cbor::Text(std::str::from_utf8(take(buf, pos, arg)?)?)),
            4 => {
                let mut items = Vec::new();
                for _ in 0..as_count(arg)? {
                    items.push(value(buf, pos, depth + 1)?);
                }
                Ok(Cbor::Array(items))
            }
            5 => {
                let mut items = Vec::new();
                for _ in 0..as_count(arg)? {
                    let key = value(buf, pos, depth + 1)?;
                    let claim = value(buf, pos, depth + 1)?;
                    items.push((key, claim));
                }
                Ok(Cbor::Map(items))
            }
            6 => {
                value(buf, pos, depth + 1)?;
                Ok(Cbor::Other)
            }
            7 => match arg {
                20 => Ok(Cbor::Bool(false)),
                21 => Ok(Cbor::Bool(true)),
                _ => Ok(Cbor::Other),
            },
            _ => Ok(Cbor::Other),
        }
    }

    /// Major type and argument of one CBOR item.  The reserved "indefinite
    /// length" forms are refused: KeyMint writes definite lengths.
    fn head(buf: &[u8], pos: &mut usize) -> Result<(u8, u64)> {
        let first = next(buf, pos)?;
        let width = match first & 0x1f {
            info @ 0..=23 => return Ok((first >> 5, u64::from(info))),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => bail!("unsupported CBOR length encoding"),
        };
        let mut arg = 0u64;
        for _ in 0..width {
            arg = (arg << 8) | u64::from(next(buf, pos)?);
        }
        Ok((first >> 5, arg))
    }

    fn next(buf: &[u8], pos: &mut usize) -> Result<u8> {
        let byte = *buf.get(*pos).ok_or_else(|| anyhow!("truncated CBOR"))?;
        *pos += 1;
        Ok(byte)
    }

    fn take<'a>(buf: &'a [u8], pos: &mut usize, len: u64) -> Result<&'a [u8]> {
        let len = usize::try_from(len).map_err(|_| anyhow!("CBOR length out of range"))?;
        let end = pos
            .checked_add(len)
            .ok_or_else(|| anyhow!("CBOR length overflow"))?;
        let value = buf
            .get(*pos..end)
            .ok_or_else(|| anyhow!("truncated CBOR"))?;
        *pos = end;
        Ok(value)
    }

    fn as_count(arg: u64) -> Result<usize> {
        usize::try_from(arg).map_err(|_| anyhow!("CBOR array or map is too long"))
    }

    fn get<'a>(claims: &'a [(Cbor<'a>, Cbor<'a>)], claim: i64) -> Option<&'a Cbor<'a>> {
        claims
            .iter()
            .find(|(key, _)| as_int(key) == Some(claim))
            .map(|(_, value)| value)
    }

    fn get_text<'a>(map: &'a [(Cbor<'a>, Cbor<'a>)], name: &str) -> Option<&'a Cbor<'a>> {
        map.iter()
            .find(|(key, _)| matches!(key, Cbor::Text(text) if *text == name))
            .map(|(_, value)| value)
    }

    /// EAT numbers its security level in its own scale — 1 = unrestricted,
    /// 3 = secure restricted, 4 = hardware.  Map it back onto KeyMint's
    /// 0/1/2 so the CBOR and DER paths report the same thing (same mapping as
    /// vvb2060 KeyAttestation's `EatAttestation.eatSecurityLevelToKeymint-
    /// SecurityLevel`).  Anything else is left unset.
    fn eat_security_level(level: i64) -> Option<i64> {
        match level {
            1 => Some(0),
            3 => Some(1),
            4 => Some(2),
            _ => None,
        }
    }

    /// CBOR encodes negatives as `-1 - n`, which is how `EatClaim` numbers its
    /// claims.
    fn as_int(value: &Cbor<'_>) -> Option<i64> {
        match value {
            Cbor::Uint(value) => i64::try_from(*value).ok(),
            Cbor::Negint(value) => Some(-1 - i64::try_from(*value).ok()?),
            _ => None,
        }
    }
}

/// Samsung's Knox extension (OID 1.3.6.1.4.1.236.11.3.23.7), which a Knox
/// device puts next to the ASN.1 attestation extension.
mod knox {
    use super::{explicit_inner, explicit_int, take_tlv, to_hex, KnoxInfo};

    const CHALLENGE: u64 = 0;
    const ID_ATTEST: u64 = 4;
    const INTEGRITY: u64 = 5;
    const RECORD_HASH: u64 = 6;

    const TRUST_BOOT: u64 = 0;
    const WARRANTY: u64 = 1;
    const ICD: u64 = 2;
    const KERNEL_STATUS: u64 = 3;
    const SYSTEM_STATUS: u64 = 4;
    const AUTH_RESULT: u64 = 5;

    const CALLER_AUTH_RESULT: u64 = 0;
    const CALLING_PACKAGE_AUTH_RESULT: u64 = 3;

    /// The tag *number* of a field, the way the Java reader's `getTagNo()`
    /// reports it: the context class and the constructed bit are not part of
    /// it.  Every field here is a short-form context tag, and for those
    /// `take_tlv` hands back the whole first byte (`[0]` arrives as 0xa0).
    fn tag_number(tag: u64) -> u64 {
        tag & 0x1f
    }

    /// Read the extension once, from the ASN.1 built out of it by
    /// `take_tlv`/`explicit_inner` alone; nothing here is allowed to fail the
    /// whole record, an unreadable Knox block just comes back empty.
    pub fn read(extension: &[u8]) -> Option<KnoxInfo> {
        let mut pos = 0;
        let sequence = take_tlv(extension, &mut pos)?;
        let mut info = KnoxInfo::default();
        let mut cursor = 0;
        while let Some(entry) = take_tlv(sequence.value, &mut cursor) {
            match tag_number(entry.tag) {
                CHALLENGE => info.challenge = printable(entry.value),
                ID_ATTEST => info.id_attest = printable(entry.value),
                INTEGRITY => read_integrity(entry.value, &mut info),
                RECORD_HASH => {
                    if let Some((_, hash)) = explicit_inner(entry.value) {
                        info.record_hash = Some(to_hex(hash));
                    }
                }
                _ => {}
            }
        }
        Some(info)
    }

    fn read_integrity(entry: &[u8], info: &mut KnoxInfo) {
        let Some((_, sequence)) = explicit_inner(entry) else {
            return;
        };
        let mut cursor = 0;
        while let Some(field) = take_tlv(sequence, &mut cursor) {
            match tag_number(field.tag) {
                TRUST_BOOT => info.trust_boot = explicit_int(field.value),
                WARRANTY => info.warranty = explicit_int(field.value),
                ICD => info.icd = explicit_int(field.value),
                KERNEL_STATUS => info.kernel = explicit_int(field.value),
                SYSTEM_STATUS => info.system = explicit_int(field.value),
                AUTH_RESULT => read_auth_result(field.value, info),
                _ => {}
            }
        }
    }

    fn read_auth_result(entry: &[u8], info: &mut KnoxInfo) {
        let Some((_, sequence)) = explicit_inner(entry) else {
            return;
        };
        let mut cursor = 0;
        while let Some(field) = take_tlv(sequence, &mut cursor) {
            match tag_number(field.tag) {
                CALLER_AUTH_RESULT => info.caller_auth = explicit_int(field.value),
                CALLING_PACKAGE_AUTH_RESULT => info.package_auth = explicit_int(field.value),
                _ => {}
            }
        }
    }

    /// The tagged strings are `[n] EXPLICIT PrintableString`, so the bytes
    /// come back as the string's own TLV.
    fn printable(entry: &[u8]) -> Option<String> {
        let (_, value) = explicit_inner(entry)?;
        Some(String::from_utf8_lossy(value).into_owned())
    }
}

/// Parse the leaf of a base64 DER chain (as returned in an `attest` result) and
/// extract the boot state it attests to.  `None` when the chain is unreadable
/// or carries no attestation extension.
pub fn device_boot_info_from_chain(leaf_b64: &str) -> Option<DeviceBootInfo> {
    let info = boot_info_from_leaf(&decode_leaf(leaf_b64)?)?;
    (!info.is_empty()).then_some(info)
}

/// The KeyMint attestation security level of a base64 DER leaf: 0 = software,
/// 1 = TEE, 2 = StrongBox.  `None` when the leaf is unreadable or carries no
/// attestation extension.
///
/// Smart mode uses this to refuse a silently TEE-demoted chain as a StrongBox
/// fulfilment.  It reads a field [`DeviceBootInfo::is_empty`] deliberately
/// ignores, so it goes straight through [`boot_info_from_leaf`] rather than
/// through [`device_boot_info_from_chain`].
pub fn attestation_security_level_from_chain(leaf_b64: &str) -> Option<i64> {
    boot_info_from_leaf(&decode_leaf(leaf_b64)?)?.security_level
}

/// The `ATTESTATION_APPLICATION_ID` (tag 709) of a base64 DER leaf: the package
/// name(s) the key was minted for, as the chain itself states them.  This is
/// what tells a chain the B-side *app* produced (`org.ommega.deviceb`) apart
/// from one the module produced while relaying someone else's request — the
/// requesting package — which no other field in the chain reveals.
pub fn attestation_application_id_from_chain(leaf_b64: &str) -> Option<String> {
    boot_info_from_leaf(&decode_leaf(leaf_b64)?)?.aaid
}

fn decode_leaf(leaf_b64: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(leaf_b64.trim())
        .ok()
}

/// Read the attestation extension out of a DER leaf.  Every field is optional
/// and an unreadable payload yields an empty record rather than an error; the
/// certificate itself was already verified by its chain.
fn boot_info_from_leaf(der: &[u8]) -> Option<DeviceBootInfo> {
    const ATTESTATION_OID_STR: &str = "1.3.6.1.4.1.11129.2.1.17";
    /// KeyMint's CBOR form of the same extension; a chain has one or the
    /// other, never both.
    const EAT_ATTESTATION_OID_STR: &str = "1.3.6.1.4.1.11129.2.1.25";
    /// Samsung's extra block, which rides along with the ASN.1 one.
    const KNOX_ATTESTATION_OID_STR: &str = "1.3.6.1.4.1.236.11.3.23.7";

    let (_, cert) = parse_x509_certificate(der).ok()?;
    let extension = |oid: &str| {
        cert.extensions()
            .iter()
            .find(|e| e.oid.to_id_string() == oid)
            .map(|e| e.value)
    };

    let mut info = DeviceBootInfo::default();
    // 编码嗅探优先于 OID：CBOR map 首字节 0xa0..0xbf，而 DER KeyDescription 恒为
    // 0x30 SEQUENCE。个别设备会把 CBOR 载荷挂在旧 OID 2.1.17 下，按 OID 硬分
    // 会把 CBOR 当 DER 静默解失败（a-side 的 find_attestation_extension 同款处理）。
    let payload = extension(EAT_ATTESTATION_OID_STR).or_else(|| extension(ATTESTATION_OID_STR));
    if let Some(payload) = payload {
        // A malformed payload leaves the info empty rather than failing the
        // record; the certificate itself was already verified by its chain.
        if payload.first() == Some(&0x30) {
            read_asn1_attestation(payload, &mut info);
        } else if let Err(e) = eat::read(payload, &mut info) {
            // 解析失败只让这条记录的 EAT 字段空着，不影响证书本身（链已经验过），
            // 但不能再静默吞掉：畸形 CBOR 会让整条 claim 消失得无影无踪。
            tracing::warn!(
                "EAT payload unparsable ({} bytes, first byte {:#04x}): {e}",
                payload.len(),
                payload.first().copied().unwrap_or(0)
            );
        }
    }
    if let Some(knox) = extension(KNOX_ATTESTATION_OID_STR) {
        info.knox = knox::read(knox);
    }
    Some(info)
}

/// The ASN.1 KeyDescription: attestationVersion, attestationSecurityLevel,
/// keymasterVersion, keymasterSecurityLevel, attestationChallenge and
/// uniqueId, then the software- and tee-enforced authorization lists.
fn read_asn1_attestation(extension: &[u8], info: &mut DeviceBootInfo) {
    let mut pos = 0;
    let Some(sequence) = take_tlv(extension, &mut pos) else {
        return;
    };
    let mut cursor = 0;
    for field_index in 0..6 {
        let Some(field) = take_tlv(sequence.value, &mut cursor) else {
            return;
        };
        // KeyDescription 的第 2 个字段是 attestationSecurityLevel (ENUMERATED:
        // 0 = software, 1 = TEE, 2 = StrongBox)。Smart 模式靠它把「B 端静默降级
        // 成 TEE 的链」和「B 端真 StrongBox 链」区分开，所以这里必须留下它。
        if field_index == 1 {
            info.security_level = der_int(field.value);
        }
    }
    if let Some(software) = take_tlv(sequence.value, &mut cursor) {
        read_auth_list(software.value, info);
    }
    if let Some(tee) = take_tlv(sequence.value, &mut cursor) {
        read_auth_list(tee.value, info);
    }
}

#[cfg(test)]
mod bench {
    use super::*;
    use std::time::{Duration, Instant};

    const WARMUP: usize = 2;
    // 10 samples is enough for a rough latency figure; 100 samples would keep
    // the RSA-2048 keygen bench in a normal `cargo test` for minutes.
    const ITERATIONS: usize = 10;

    fn run_bench<F>(name: &str, mut f: F)
    where
        F: FnMut(),
    {
        // Warmup
        for _ in 0..WARMUP {
            f();
        }
        // Measurement
        let mut samples = Vec::with_capacity(ITERATIONS);
        for _ in 0..ITERATIONS {
            let start = Instant::now();
            f();
            samples.push(start.elapsed());
        }
        // Stats
        samples.sort();
        let total: Duration = samples.iter().sum();
        let avg = total / ITERATIONS as u32;
        let min = samples[0];
        let max = samples[samples.len() - 1];
        let median = samples[ITERATIONS / 2];
        let p99 = samples[(ITERATIONS as f64 * 0.99) as usize];
        println!(
            "  {name:35}  avg={avg:8.3?}  median={median:8.3?}  min={min:8.3?}  max={max:8.3?}  p99={p99:8.3?}",
            name = name,
            avg = avg,
            median = median,
            min = min,
            max = max,
            p99 = p99
        );
    }

    #[test]
    #[ignore = "crypto benchmark (slow: regenerates RSA-2048 keys per iteration; in debug this stalls a normal cargo test). Run explicitly: cargo test -- --ignored bench"]
    fn bench_sign_verify() {
        println!(
            "\n===== 签名/验签延迟基准测试 ({} 次迭代) =====\n",
            ITERATIONS
        );

        // --- EC key generation ---
        run_bench("EC P-256 keygen", || {
            let _ = generate_self_signed_ec(1).unwrap();
        });

        // --- RSA key generation ---
        run_bench("RSA 2048 keygen", || {
            let _ = generate_self_signed_rsa(1).unwrap();
        });

        // --- Pre-generated keys for signing benchmarks ---
        let ec_identity = generate_self_signed_ec(1).unwrap();
        let rsa_identity = generate_self_signed_rsa(1).unwrap();
        let ec_key = parse_private_key(ec_identity.private_key_pem.as_bytes()).unwrap();
        let rsa_key = parse_private_key(rsa_identity.private_key_pem.as_bytes()).unwrap();
        let test_data = b"benchmark test data for signing operation 1234567890";

        // --- EC sign (sign_tbs) ---
        run_bench("EC P-256 sign (32 bytes)", || {
            let _ = sign_tbs(&ec_key, test_data).unwrap();
        });

        // --- EC sign (1KB) ---
        let big_data = vec![0xABu8; 1024];
        run_bench("EC P-256 sign (1KB)", || {
            let _ = sign_tbs(&ec_key, &big_data).unwrap();
        });

        // --- RSA sign ---
        run_bench("RSA 2048 sign (32 bytes)", || {
            let _ = sign_tbs(&rsa_key, test_data).unwrap();
        });

        // --- RSA sign (1KB) ---
        run_bench("RSA 2048 sign (1KB)", || {
            let _ = sign_tbs(&rsa_key, &big_data).unwrap();
        });

        // --- Public key DER encoding ---
        run_bench("EC P-256 pubkey DER", || {
            let _ = public_key_der(&ec_key).unwrap();
        });
        run_bench("RSA 2048 pubkey DER", || {
            let _ = public_key_der(&rsa_key).unwrap();
        });

        // --- Certificate chain building ---
        let params = AttestationParams {
            challenge: vec![0x01, 0x02, 0x03, 0x04, 0x05],
            algorithm: 3,
            key_size: 256,
            purposes: vec![2],
            digests: vec![4],
            paddings: vec![],
            ec_curve: Some(1),
            rsa_public_exponent: None,
            root_of_trust: Some(RootOfTrust {
                verified_boot_key: vec![0xBB; 32],
                device_locked: true,
                verified_boot_state: 2,
                verified_boot_hash: vec![0xCC; 32],
            }),
            os_version: Some(140000),
            os_patch_level: Some(202605),
            ..Default::default()
        };
        let identity = DeviceIdentity {
            device_id: "bench-device".to_string(),
            algorithm: "ec".to_string(),
            certificate_chain_pem: ec_identity.certificate_chain_pem.clone(),
            private_key_pem_cipher: ec_identity.private_key_pem.clone(),
            active: true,
            machine_id: "bench".to_string(),
            created_at: String::new(),
        };

        run_bench("EC attest cert chain", || {
            let _ = build_attested_chain(&identity, &params).unwrap();
        });

        let rsa_identity_for_chain = DeviceIdentity {
            device_id: "bench-device-rsa".to_string(),
            algorithm: "rsa".to_string(),
            certificate_chain_pem: rsa_identity.certificate_chain_pem.clone(),
            private_key_pem_cipher: rsa_identity.private_key_pem.clone(),
            active: true,
            machine_id: "bench".to_string(),
            created_at: String::new(),
        };
        run_bench("RSA attest cert chain", || {
            let _ = build_attested_chain(&rsa_identity_for_chain, &params).unwrap();
        });

        // --- Attestation extension DER building ---
        run_bench("Attestation extension DER", || {
            let _ = build_attestation_extension_der(&params);
        });

        // --- PEM parse ---
        run_bench("Parse PEM chain (2 certs)", || {
            let _ = parse_chain_pem(&ec_identity.certificate_chain_pem).unwrap();
        });

        println!("\n===== 基准测试完成 =====");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn fixed_p256_key(scalar: u8) -> openssl::ec::EcKey<openssl::pkey::Private> {
        let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1)
            .expect("P-256 group");
        let bn = openssl::bn::BigNum::from_slice(&[scalar; 32]).expect("fixed scalar");
        let mut ctx = openssl::bn::BigNumContext::new().expect("bignum ctx");
        let mut public = openssl::ec::EcPoint::new(&group).expect("point");
        public
            .mul_generator2(&group, &bn, &mut ctx)
            .expect("public point");
        openssl::ec::EcKey::from_private_components(&group, &bn, &public).expect("EC key")
    }

    /// 自签链（根和中间证书都是我们自己造的）不是 Google 正式根，公开池必须
    /// 拒收。这条链结构完全合法，只有锚定检查能识破。
    #[test]
    fn self_signed_chain_is_not_accepted_by_public_pool() {
        let id = generate_self_signed("ec", 1).expect("generate");
        let why = identity_problem(&id.private_key_pem, &id.certificate_chain_pem)
            .expect("自签链不该进公开池");
        assert!(
            why.contains("not a Google attestation root"),
            "应因根不是 Google 根被拒，实际: {why}"
        );
    }

    /// 两个 Google 正式根（厂商 keybox 的 serialNumber 根、RKP 的 Key
    /// Attestation CA1）都要认。指纹写死成常量，这里断言常量本身没被改错。
    #[test]
    fn google_root_fingerprint_table_is_well_formed() {
        for fp in GOOGLE_ROOT_FINGERPRINTS {
            assert_eq!(fp.len(), 64, "SHA-256 指纹应该是 64 个十六进制字符: {fp}");
            assert!(
                fp.chars().all(|c| c.is_ascii_hexdigit()),
                "指纹只能有十六进制字符: {fp}"
            );
            assert_eq!(fp, fp.to_ascii_uppercase(), "指纹常量统一大写: {fp}");
        }
    }

    /// 固定标量的 P-256 钥匙（SEC1 PEM）。
    fn fixed_p256_sec1_pem(scalar: u8) -> String {
        String::from_utf8(
            fixed_p256_key(scalar)
                .private_key_to_pem()
                .expect("encode sec1 pem"),
        )
        .expect("utf8")
    }

    /// 解出来的 P-256 私钥必须和输入是同一把。
    fn assert_same_p256(got: &KeyMaterial, scalar: u8) {
        let got_bytes = got.0.ec_key().unwrap().private_key().to_vec();
        assert_eq!(got_bytes, [scalar; 32].to_vec(), "解出来的私钥不对");
    }

    /// keybox.xml 里那种「一整行超长 base64」的 SEC1 私钥必须能解出来：严格 PEM
    /// 解码（pem-rfc7468）对行宽有硬要求，行宽超标只会得到
    /// `unable to parse identity private key`。
    #[test]
    fn single_line_sec1_private_key_parses() {
        let pem = fixed_p256_sec1_pem(9);
        // 把正文压成一行，做成 keybox.xml 里常见的形状。
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        assert!(body.len() > 64, "正文应该比一行宽：{} 字符", body.len());
        let one_line =
            format!("-----BEGIN EC PRIVATE KEY-----\n{body}\n-----END EC PRIVATE KEY-----\n");
        let got = parse_private_key(one_line.as_bytes()).expect("单行 SEC1 私钥没解出来");
        assert_same_p256(&got, 9);
    }

    /// 标准 64 列的 PEM 走快路径，不能被折行逻辑改坏。
    #[test]
    fn wrapped_sec1_private_key_still_parses() {
        let pem = fixed_p256_sec1_pem(5);
        let got = parse_private_key(pem.as_bytes()).expect("标准 PEM 没解出来");
        assert_same_p256(&got, 5);
    }

    /// 真机链的中间证书是 `(title=TEE, serialNumber=…)`，老公开 keybox 是反的。
    /// 顺序写在已签名的 DER 里，改一个字节就断链：只能识别、不能就地修，服务端
    /// 据此判断这条链发出去会不会被一眼认成假链。
    #[test]
    fn rdn_shape_tells_device_chains_from_legacy_keyboxes() {
        let device_like = make_name(&[
            (OID_TITLE, b"TEE"),
            (OID_SERIAL_NUMBER, b"803328a6c69184bc"),
        ]);
        assert_eq!(name_rdn_shape(&device_like), Some(RdnShape::DeviceLike));

        let legacy = make_name(&[
            (OID_SERIAL_NUMBER, b"803328a6c69184bc"),
            (OID_TITLE, b"TEE"),
        ]);
        assert_eq!(name_rdn_shape(&legacy), Some(RdnShape::LegacyKeybox));
        assert!(RdnShape::LegacyKeybox.is_legacy());

        // 只有 CN 的叶子/根判不出来，不能当成异常；自签链同理。
        assert_eq!(name_rdn_shape(&default_name()), None);
        assert_eq!(chain_rdn_shape(MOCK_LEAF), RdnShape::Unknown);
        assert!(!RdnShape::Unknown.is_legacy());
    }

    /// 自签链的中间证书要带上请求的级别：叶子写 StrongBox、中间证书什么都不说
    /// 不是真机的形状，库里的身份也会因此被按错级别挑走。
    #[test]
    fn self_signed_chain_stamps_the_requested_level() {
        let tee = generate_self_signed("ec", 1).unwrap();
        assert_eq!(chain_security_level(&tee.certificate_chain_pem), Some(1));
        assert_eq!(
            chain_security_levels(&tee.certificate_chain_pem),
            vec!["TEE".to_string()]
        );

        let sb = generate_self_signed("rsa", 2).unwrap();
        assert_eq!(chain_security_level(&sb.certificate_chain_pem), Some(2));
        assert_eq!(
            chain_security_levels(&sb.certificate_chain_pem),
            vec!["StrongBox".to_string()]
        );

        // 软件级（0）不标，跟 AOSP 的软件链一致。
        let sw = generate_self_signed("ec", 0).unwrap();
        assert_eq!(chain_security_level(&sw.certificate_chain_pem), None);
        assert!(chain_security_levels(&sw.certificate_chain_pem).is_empty());

        // 直接看中间证书的 subject DER，不经我们自己的 OID 过滤：标题真的写进去了。
        let ders = parse_chain_pem(&sb.certificate_chain_pem).unwrap();
        let ca = X509::from_der(&ders[0]).unwrap();
        let ca_subject = ca.subject_name().to_der().unwrap();
        assert!(
            ca_subject.windows(9).any(|w| w == b"StrongBox"),
            "中间证书的 subject 里没有 StrongBox"
        );
        // 根不标级别（真机 keybox 的根也不带 title）。
        let root = X509::from_der(&ders[1]).unwrap();
        let root_subject = root.subject_name().to_der().unwrap();
        assert!(!root_subject.windows(9).any(|w| w == b"StrongBox"));
    }

    /// 链上标的级别（title 属性）→ KeyMint 数字，没标就是 None。
    ///
    /// 真机 keybox 的中间证书 subject 写 `title=TEE` / `title=StrongBox`，
    /// 铸造时要拿它跟叶子里的 `attestationSecurityLevel` 对一遍。
    #[test]
    fn title_maps_to_the_keymint_level() {
        assert_eq!(level_from_title("TEE"), Some(1));
        assert_eq!(level_from_title(" StrongBox "), Some(2));
        assert_eq!(level_from_title("software"), Some(0));
        assert_eq!(level_from_title(""), None);
        assert_eq!(level_from_title("Keymaster"), None);
        // AOSP 的 Software 链靠 CN 认，subject 里没有 title，判不出级别。
        assert_eq!(
            chain_security_level(&format!("{MOCK_LEAF}{MOCK_ROOT}")),
            None
        );
    }

    // -----------------------------------------------------------------
    // 质量门的测试素材：前两张是一对由 mock 根签出来的链（模拟生成器造的假
    // keybox）；后两张是一对正常名字的链，用来盯住别误杀。
    // -----------------------------------------------------------------
    const MOCK_LEAF: &str = "\
-----BEGIN CERTIFICATE-----
MIIBeTCCASCgAwIBAgIUSpDL26Ki52Vxq8qFqXKo3x8EhsYwCgYIKoZIzj0EAwIw
IjEgMB4GA1UEAwwXTW9jayBHb29nbGUgUktQIFJvb3QgQ0EwHhcNMjYwOTI3MDc1
NTU5WhcNMjYxMDI3MDc1NTU5WjAUMRIwEAYDVQQDDAlTb21lIExlYWYwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAAS3ZWEzPEABwrjmZ5FPPTuu+Kw0zaNJOlVyddc2
73YcMCkDkTcvWv/FDzV46e9eDvGz1l7BS/0a+tXofU+3evako0IwQDAdBgNVHQ4E
FgQUme61vWNGnde4DVVagDatpVlr14wwHwYDVR0jBBgwFoAUy+6SITyc9nvVVfhN
l9zZzoXm0iMwCgYIKoZIzj0EAwIDRwAwRAIgGmzwmEetbbSSendaqmDZtsQS2wDW
GWshmOcc9bsptRcCIBDlmhoyEHaXaOUNZuAtFB9wxCcUF8DHj9IxyNc1I4oh
-----END CERTIFICATE-----
";

    const MOCK_ROOT: &str = "\
-----BEGIN CERTIFICATE-----
MIIBmTCCAT+gAwIBAgIUZQa+hEaeyuuNj2FbYrpF91XNXxMwCgYIKoZIzj0EAwIw
IjEgMB4GA1UEAwwXTW9jayBHb29nbGUgUktQIFJvb3QgQ0EwHhcNMjYwOTI3MDc1
NTQzWhcNMjYxMDI3MDc1NTQzWjAiMSAwHgYDVQQDDBdNb2NrIEdvb2dsZSBSS1Ag
Um9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABL89e/200R2c6Qh7TTLa
PabY+d6oD5wVfqyIZFEj9Ea50IlIa3G0hnQ8OAjBARGJu2/ddMjfClNjRFikwB3g
7/qjUzBRMB0GA1UdDgQWBBTL7pIhPJz2e9VV+E2X3NnOhebSIzAfBgNVHSMEGDAW
gBTL7pIhPJz2e9VV+E2X3NnOhebSIzAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49
BAMCA0gAMEUCIB1wlGwRGQqlaKMcqUIfNqgqdIvwHJ5cA5w3hHpumTOTAiEAhET7
XTgfZLLE7wk49kiQmpy+dwnYWJu4aa6wwuw3zIY=
-----END CERTIFICATE-----
";

    const OTHER_ROOT: &str = "\
-----BEGIN CERTIFICATE-----
MIIBiDCCAS+gAwIBAgIUd/WGrNM9LaOBsCqm4vbK4hAiRTUwCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPU29tZSBPdGhlciBSb290MB4XDTI2MDkyNzA3NTU0M1oXDTI2
MTAyNzA3NTU0M1owGjEYMBYGA1UEAwwPU29tZSBPdGhlciBSb290MFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAEiWvqMucZ9L7pBR4UkczJqa6TJqiUi0TOiXb6bEEM
gqFJ9050t704JIvbM2A+KGzJQ+tt9N2hA5TMbGQjxKe0P6NTMFEwHQYDVR0OBBYE
FP0QMG8A8jbAFxFDdbBUt9J/BHAtMB8GA1UdIwQYMBaAFP0QMG8A8jbAFxFDdbBU
t9J/BHAtMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgXWq11ESr
QD4bA1A0YgIR5md/ZvO00/z76DjQpCuckt4CIDXkBTz6/wcVMNF9+g9B5qzMd2Ty
131k10aaeBuQs6fJ
-----END CERTIFICATE-----
";

    const OTHER_LEAF: &str = "\
-----BEGIN CERTIFICATE-----
MIIBczCCARigAwIBAgIUQFe9X6RudWeHoZr0WXcHVIzIOwYwCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPU29tZSBPdGhlciBSb290MB4XDTI2MDkyNzA3NTU1OVoXDTI2
MTAyNzA3NTU1OVowFDESMBAGA1UEAwwJU29tZSBMZWFmMFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEzFVQ/tzF8wYADOVD03U5V/zKgD0f9sCqKLqZX73j3lRR+Uyb
0iiVgEkBYS6TvyeZ25165GSSIIsu85bEf04s/6NCMEAwHQYDVR0OBBYEFGXs1h92
p4q69SgZlxx7dHhu4FSvMB8GA1UdIwQYMBaAFP0QMG8A8jbAFxFDdbBUt9J/BHAt
MAoGCCqGSM49BAMCA0kAMEYCIQDBuNvC8IEJHP5qDlc7M5ORquVhfTIX2l9xDoIU
Xt/5rgIhAKcd9MUqGQDOEBWOSMJT91iefsC+ku4SOVF9MDlUHn32
-----END CERTIFICATE-----
";

    #[test]
    fn generated_roots_are_caught() {
        assert!(looks_generated("CN=Mock Google RKP Root CA"));
        assert!(looks_generated("CN=RKP Test Root"));
        assert!(looks_generated("CN=example root"));
        // 真硬件的根名字里只有序列号，别把这种也当成造出来的
        assert!(!looks_generated("serialNumber=f92009e853b6b045"));
        // "attestation" 里字面上含 "test"，不能这么认亲
        assert!(!looks_generated(
            "CN=Android Keystore Software Attestation Root"
        ));
        assert!(!looks_generated("CN=Google RKP Root CA, O=Google"));
    }

    /// mock 生成器的链结构自洽，只能靠名字识别。
    #[test]
    fn generated_chain_is_rejected() {
        let why = chain_problem(&format!("{MOCK_LEAF}{MOCK_ROOT}")).unwrap();
        assert!(why.contains("looks generated"), "{why}");
    }

    /// leaf 是这条根签的，却配了另一条根 —— 拼出来的链要接得住。
    #[test]
    fn broken_chain_is_rejected() {
        let why = chain_problem(&format!("{MOCK_LEAF}{OTHER_ROOT}")).unwrap();
        assert!(why.contains("chain broken"), "{why}");
    }

    /// 单张自签证书（leaf 自己就是根）不是 keybox 里的东西。
    #[test]
    fn self_signed_leaf_is_rejected() {
        let why = chain_problem(OTHER_ROOT).unwrap();
        assert!(why.contains("self-signed"), "{why}");
    }

    #[test]
    fn ordinary_chain_passes() {
        assert!(chain_problem(&format!("{OTHER_LEAF}{OTHER_ROOT}")).is_none());
    }

    /// 形状合法但根不是 Google 的链，不能进公开池 —— 这正是 GitHub 上抓到的
    /// AOSP 测试样例和自造 keybox 的形状：配对、接得上、根自签，全都合规。
    #[test]
    fn shaped_but_foreign_root_is_kept_out_of_the_public_pool() {
        let chain = format!("{OTHER_LEAF}{OTHER_ROOT}");
        assert!(chain_problem(&chain).is_none(), "形状检查应该放行这条链");
        let why = public_pool_problem(&chain).expect("根不对，公开池必须拒");
        assert!(why.contains("not a Google attestation root"), "{why}");
    }

    // AOSP's claim numbers, spelled out again here because the reader keeps
    // its own copies private.
    const CLAIM_SUBMODS: i64 = -76_000;
    const CLAIM_BOOT_STATE: i64 = -76_003;
    const CLAIM_VERIFIED_BOOT_KEY: i64 = -82_001;
    const CLAIM_DEVICE_LOCKED: i64 = -82_002;
    const CLAIM_VERIFIED_BOOT_HASH: i64 = -82_003;
    const CLAIM_SECURITY_LEVEL: i64 = -76_002;
    const CLAIM_OFFICIAL_BUILD: i64 = -82_006;
    const CLAIM_OS_VERSION: i64 = -80_000 - 705;
    const CLAIM_OS_PATCHLEVEL: i64 = -80_000 - 706;
    const CLAIM_VENDOR_PATCHLEVEL: i64 = -80_000 - 718;
    const CLAIM_BOOT_PATCHLEVEL: i64 = -80_000 - 719;
    const CLAIM_ATTESTATION_APPLICATION_ID: i64 = -80_000 - 709;

    const EAT_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 25];
    const KNOX_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 236, 11, 3, 23, 7];

    /// 测试侧的 `AttestationApplicationId` DER 编码（单包，长度都 < 128）。
    fn aaid_der(name: &str, version: i64) -> Vec<u8> {
        let mut info_body = vec![0x04, name.len() as u8];
        info_body.extend_from_slice(name.as_bytes());
        info_body.extend_from_slice(&[0x02, 0x01, version as u8]);
        let mut info = vec![0x30, info_body.len() as u8];
        info.extend_from_slice(&info_body);
        let mut package_infos = vec![0x31, info.len() as u8];
        package_infos.extend_from_slice(&info);
        let mut body = package_infos;
        body.extend_from_slice(&[0x31, 0x00]); // 空的 signatureDigests
        let mut out = vec![0x30, body.len() as u8];
        out.extend_from_slice(&body);
        out
    }

    // ---- test-side CBOR writer: just the shapes the EAT claims use ----

    #[derive(Clone)]
    enum Val<'a> {
        Int(i64),
        Bytes(&'a [u8]),
        Text(&'a str),
        Bool(bool),
        Arr(Vec<Val<'a>>),
        Map(Vec<(Val<'a>, Val<'a>)>),
    }

    fn cbor(value: &Val<'_>, out: &mut Vec<u8>) {
        match value {
            Val::Int(n) => {
                let (major, arg) = if *n < 0 {
                    (1, n.unsigned_abs() - 1)
                } else {
                    (0, *n as u64)
                };
                cbor_head(out, major, arg);
            }
            Val::Bytes(bytes) => {
                cbor_head(out, 2, bytes.len() as u64);
                out.extend_from_slice(bytes);
            }
            Val::Text(text) => {
                cbor_head(out, 3, text.len() as u64);
                out.extend_from_slice(text.as_bytes());
            }
            Val::Bool(value) => out.push(if *value { 0xf5 } else { 0xf4 }),
            Val::Arr(items) => {
                cbor_head(out, 4, items.len() as u64);
                for item in items {
                    cbor(item, out);
                }
            }
            Val::Map(entries) => {
                cbor_head(out, 5, entries.len() as u64);
                for (key, value) in entries {
                    cbor(key, out);
                    cbor(value, out);
                }
            }
        }
    }

    fn cbor_head(out: &mut Vec<u8>, major: u8, arg: u64) {
        let mut head = vec![major << 5];
        match arg {
            value if value < 24 => head[0] |= value as u8,
            value if value <= u64::from(u8::MAX) => {
                head[0] |= 24;
                head.push(value as u8);
            }
            value if value <= u64::from(u16::MAX) => {
                head[0] |= 25;
                head.extend_from_slice(&(value as u16).to_be_bytes());
            }
            value => {
                head[0] |= 26;
                head.extend_from_slice(&(value as u32).to_be_bytes());
            }
        }
        out.extend(head);
    }

    fn encode(claims: &Val<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        cbor(claims, &mut out);
        out
    }

    /// The five booleans `bootState` carries.
    fn flags(bits: [bool; 5]) -> Val<'static> {
        Val::Arr(bits.into_iter().map(Val::Bool).collect())
    }

    #[test]
    fn eat_reads_the_claims_the_status_page_shows() {
        let key = [0x11u8; 32];
        let hash = [0x22u8; 32];
        let payload = encode(&Val::Map(vec![
            (Val::Int(CLAIM_VERIFIED_BOOT_KEY), Val::Bytes(&key)),
            (Val::Int(CLAIM_VERIFIED_BOOT_HASH), Val::Bytes(&hash)),
            (Val::Int(CLAIM_DEVICE_LOCKED), Val::Bool(true)),
            (Val::Int(CLAIM_OFFICIAL_BUILD), Val::Bool(true)),
            (
                Val::Int(CLAIM_BOOT_STATE),
                flags([true, true, true, true, false]),
            ),
            (
                Val::Int(CLAIM_SUBMODS),
                Val::Map(vec![
                    (
                        Val::Text("software"),
                        Val::Map(vec![
                            (Val::Int(CLAIM_OS_VERSION), Val::Int(160_000)),
                            (Val::Int(CLAIM_OS_PATCHLEVEL), Val::Int(202_606)),
                            (Val::Int(CLAIM_VENDOR_PATCHLEVEL), Val::Int(20_260_701)),
                        ]),
                    ),
                    (
                        Val::Text("tee"),
                        Val::Map(vec![(
                            Val::Int(CLAIM_BOOT_PATCHLEVEL),
                            Val::Int(20_260_702),
                        )]),
                    ),
                ]),
            ),
        ]));

        let mut info = DeviceBootInfo::default();
        eat::read(&payload, &mut info).unwrap();
        assert_eq!(info.boot_key.as_deref(), Some(to_hex(&key).as_str()));
        assert_eq!(info.boot_hash.as_deref(), Some(to_hex(&hash).as_str()));
        assert_eq!(info.device_locked, Some(true));
        assert_eq!(info.verified_boot_state, Some(0)); // verified + official
        assert_eq!(info.os_version, Some(160_000));
        assert_eq!(info.patch_system, Some(202_606));
        assert_eq!(info.patch_vendor, Some(20_260_701));
        assert_eq!(info.patch_boot, Some(20_260_702));
    }

    /// Same payload shape, only `bootState` and `officialBuild` vary.
    fn eat_boot_state(bits: [bool; 5], official: bool) -> Option<i64> {
        let payload = encode(&Val::Map(vec![
            (Val::Int(CLAIM_OFFICIAL_BUILD), Val::Bool(official)),
            (Val::Int(CLAIM_BOOT_STATE), flags(bits)),
        ]));
        let mut info = DeviceBootInfo::default();
        eat::read(&payload, &mut info).unwrap();
        info.verified_boot_state
    }

    #[test]
    fn eat_maps_boot_state_the_way_aosp_does() {
        assert_eq!(
            eat_boot_state([true, true, true, true, false], true),
            Some(0)
        );
        // Verified but not an official build: self-signed.
        assert_eq!(
            eat_boot_state([true, true, true, true, false], false),
            Some(1)
        );
        assert_eq!(
            eat_boot_state([false, false, true, true, false], false),
            Some(2)
        );
        // AOSP throws on a non-verified official build; nothing is reported.
        assert_eq!(
            eat_boot_state([false, false, true, true, false], true),
            None
        );
        // debug-permanent-disable must never be set.
        assert_eq!(eat_boot_state([true, true, true, true, true], false), None);
        // The first flag has to agree with at least one of the next three.
        assert_eq!(
            eat_boot_state([true, false, false, false, false], false),
            None
        );
    }

    #[test]
    fn eat_refuses_payloads_it_cannot_read() {
        let mut info = DeviceBootInfo::default();
        assert!(eat::read(&[], &mut info).is_err());
        assert!(eat::read(&[0x82, 0x01, 0x02], &mut info).is_err()); // an array
        assert!(eat::read(&[0xa1], &mut info).is_err()); // map header, no body

        // A boot state that is not five flags is dropped, not misread.
        let payload = encode(&Val::Map(vec![(
            Val::Int(CLAIM_BOOT_STATE),
            Val::Arr(vec![Val::Bool(true); 4]),
        )]));
        let mut short = DeviceBootInfo::default();
        eat::read(&payload, &mut short).unwrap();
        assert_eq!(short.verified_boot_state, None);

        // Every truncation of a good payload is refused or comes back partial,
        // never a panic.
        let payload = encode(&Val::Map(vec![(
            Val::Int(CLAIM_VERIFIED_BOOT_KEY),
            Val::Bytes(&[0x33u8; 32]),
        )]));
        for end in 0..payload.len() {
            let mut partial = DeviceBootInfo::default();
            let _ = eat::read(&payload[..end], &mut partial);
        }

        // A hand-crafted payload cannot recurse the stack away.
        let mut deep = vec![0xa1u8; 200];
        deep.push(0x01);
        assert!(eat::read(&deep, &mut info).is_err());
    }

    // ---- DER builders, for the ASN.1 extension and the Knox block ----

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend(der_len(content.len()));
        out.extend_from_slice(content);
        out
    }

    /// `[tag] EXPLICIT <content>`.  `Der::explicit` only writes 0..=15, and the
    /// authorization-list tags are all well past that.
    fn explicit_tag(tag: u64, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if tag < 31 {
            out.push(0xa0 | tag as u8);
        } else {
            out.push(0xbf);
            let mut bytes = vec![(tag & 0x7f) as u8];
            let mut rest = tag >> 7;
            while rest > 0 {
                bytes.push(((rest & 0x7f) as u8) | 0x80);
                rest >>= 7;
            }
            bytes.reverse();
            out.extend(bytes);
        }
        out.extend(der_len(content.len()));
        out.extend_from_slice(content);
        out
    }

    /// A KeyDescription in the ASN.1 form: the six fields the reader skips,
    /// then the software- and tee-enforced authorization lists.
    fn asn1_extension() -> Vec<u8> {
        let root_of_trust = der(
            0x30,
            &[
                der(0x04, &[0x77u8; 32]),
                der(0x01, &[0xff]), // locked
                der(0x0a, &[0x02]), // unverified
                der(0x04, &[0x88u8; 32]),
            ]
            .concat(),
        );
        let tee = der(
            0x30,
            &[
                explicit_tag(704, &root_of_trust),
                explicit_tag(705, &der(0x02, &[0x02, 0x71, 0x00])), // 160000
                explicit_tag(706, &der(0x02, &[0x03, 0x17, 0x6e])), // 202606
                explicit_tag(718, &der(0x02, &[0x01, 0x35, 0x27, 0x5d])),
                explicit_tag(719, &der(0x02, &[0x01, 0x35, 0x27, 0x5e])),
            ]
            .concat(),
        );
        der(
            0x30,
            &[
                der(0x02, &[0x01, 0x2c]), // attestationVersion 300
                der(0x0a, &[0x01]),       // attestationSecurityLevel
                der(0x02, &[0x01, 0x2c]), // keymasterVersion
                der(0x0a, &[0x01]),       // keymasterSecurityLevel
                der(0x04, &[0x09, 0x08, 0x07]),
                der(0x04, &[]), // uniqueId
                der(0x30, &[]), // softwareEnforced
                tee,
            ]
            .concat(),
        )
    }

    #[test]
    fn asn1_attestation_is_read_from_the_tee_list() {
        let mut info = DeviceBootInfo::default();
        read_asn1_attestation(&asn1_extension(), &mut info);
        assert_eq!(
            info.boot_key.as_deref(),
            Some(to_hex(&[0x77u8; 32]).as_str())
        );
        assert_eq!(
            info.boot_hash.as_deref(),
            Some(to_hex(&[0x88u8; 32]).as_str())
        );
        assert_eq!(info.device_locked, Some(true));
        assert_eq!(info.verified_boot_state, Some(2));
        assert_eq!(info.os_version, Some(160_000));
        assert_eq!(info.patch_system, Some(202_606));
        assert_eq!(info.patch_vendor, Some(20_260_701));
        assert_eq!(info.patch_boot, Some(20_260_702));
    }

    /// The Knox block Samsung puts next to the attestation extension.
    fn knox_extension() -> Vec<u8> {
        let auth_result = der(
            0x30,
            &[
                explicit_tag(0, &der(0x02, &[0x00])),
                explicit_tag(3, &der(0x02, &[0x01])),
            ]
            .concat(),
        );
        let integrity = der(
            0x30,
            &[
                explicit_tag(0, &der(0x02, &[0x00])), // trustBoot normal
                explicit_tag(1, &der(0x02, &[0x01])), // warranty abnormal
                explicit_tag(4, &der(0x02, &[0x02])), // system not supported
                explicit_tag(5, &auth_result),
            ]
            .concat(),
        );
        der(
            0x30,
            &[
                explicit_tag(0, &der(0x13, b"chal")),
                explicit_tag(4, &der(0x13, b"idAttest")),
                explicit_tag(5, &integrity),
                explicit_tag(6, &der(0x04, &[0xaa, 0xbb])),
            ]
            .concat(),
        )
    }

    #[test]
    fn knox_reads_integrity_and_caller_auth() {
        let info = knox::read(&knox_extension()).unwrap();
        assert_eq!(info.challenge.as_deref(), Some("chal"));
        assert_eq!(info.id_attest.as_deref(), Some("idAttest"));
        assert_eq!(info.record_hash.as_deref(), Some("aabb"));
        assert_eq!(info.trust_boot, Some(0));
        assert_eq!(info.warranty, Some(1));
        assert_eq!(info.system, Some(2));
        assert_eq!(info.icd, None);
        assert_eq!(info.kernel, None);
        assert_eq!(info.caller_auth, Some(0));
        assert_eq!(info.package_auth, Some(1));
    }

    #[test]
    fn knox_keeps_what_it_can_read() {
        // Nothing in the block is allowed to fail the whole record.
        let empty = knox::read(&der(0x30, &[])).unwrap();
        assert!(empty.challenge.is_none());
        assert!(empty.trust_boot.is_none());
        assert!(empty.record_hash.is_none());
        assert!(knox::read(&[]).is_none());
        assert!(knox::read(&[0x02, 0x01, 0x00]).is_some());

        let full = knox_extension();
        for end in 0..full.len() {
            let _ = knox::read(&full[..end]);
        }
    }

    // ---- the extension dispatch, through a real certificate ----

    /// A self-signed leaf carrying `extension` under `oid`, base64 DER — the
    /// shape a B-side hands back in an `attest` result.
    fn leaf_with_extension(oid: &[u64], extension: &[u8]) -> String {
        let key = generate_ec_key(openssl::nid::Nid::X9_62_PRIME256V1).unwrap();
        let spki = public_key_der(&key).unwrap();
        let name = default_name();

        let mut tbs = Der::new();
        tbs.explicit(0, &wrap_int(2));
        tbs.int(&[0x01]);
        tbs.0.extend(sig_alg_for_key(&key));
        tbs.0.extend(&name);
        let mut validity = Der::new();
        validity.utctime("250101000000Z");
        validity.utctime("490101000000Z");
        tbs.raw(0x30, &validity.into_vec());
        tbs.0.extend(&name);
        tbs.0.extend(&spki);
        let mut extensions = Der::new();
        extensions.0.extend(ext_entry(oid, false, extension));
        let mut exts = Der::new();
        exts.seq(&extensions.into_vec());
        tbs.explicit(3, &exts.into_vec());

        let mut tbs_tlv = Der::new();
        tbs_tlv.raw(0x30, &tbs.into_vec());
        let tbs_full = tbs_tlv.into_vec();
        let (signature_alg, signature) = sign_tbs(&key, &tbs_full).unwrap();

        let mut cert = Der::new();
        let mut inner = Der::new();
        inner.0.extend(&tbs_full);
        inner.0.extend(signature_alg);
        inner.bit_string(&signature);
        cert.seq(&inner.into_vec());
        base64::engine::general_purpose::STANDARD.encode(cert.into_vec())
    }

    // ---- the security level Smart mode reads to spot a TEE-demoted chain ----

    /// The ASN.1 KeyDescription carries `attestationSecurityLevel` as the second
    /// field; `key_description_der` writes it as an ENUMERATED.
    #[test]
    fn chain_reports_the_asn1_security_level() {
        const ASN1_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17];
        for level in [0i64, 1, 2] {
            let params = AttestationParams {
                security_level: level,
                ..Default::default()
            };
            let leaf = leaf_with_extension(ASN1_OID, &build_attestation_extension_der(&params));
            assert_eq!(
                attestation_security_level_from_chain(&leaf),
                Some(level),
                "ASN.1 attestationSecurityLevel {level}"
            );
        }
    }

    /// EAT numbers the same thing in its own scale, so the CBOR path has to be
    /// mapped onto KeyMint's 0/1/2 for the two to be comparable.
    #[test]
    fn chain_maps_the_eat_security_level() {
        for (eat_level, keymint_level) in [(1i64, 0i64), (3, 1), (4, 2)] {
            let payload = encode(&Val::Map(vec![(
                Val::Int(CLAIM_SECURITY_LEVEL),
                Val::Int(eat_level),
            )]));
            let leaf = leaf_with_extension(EAT_OID, &payload);
            assert_eq!(
                attestation_security_level_from_chain(&leaf),
                Some(keymint_level),
                "EAT security level {eat_level}"
            );
        }
        // A level outside the keymint mapping is left unset rather than guessed.
        let payload = encode(&Val::Map(vec![(
            Val::Int(CLAIM_SECURITY_LEVEL),
            Val::Int(2),
        )]));
        let leaf = leaf_with_extension(EAT_OID, &payload);
        assert_eq!(attestation_security_level_from_chain(&leaf), None);
    }

    /// A security level says nothing about the boot state, so it must not turn
    /// an otherwise empty record into one — that would put an empty boot block
    /// on the status page for a chain that attests to no boot information.
    #[test]
    fn security_level_alone_does_not_make_a_boot_record() {
        let payload = encode(&Val::Map(vec![(
            Val::Int(CLAIM_SECURITY_LEVEL),
            Val::Int(4),
        )]));
        let leaf = leaf_with_extension(EAT_OID, &payload);
        assert_eq!(attestation_security_level_from_chain(&leaf), Some(2));
        assert!(device_boot_info_from_chain(&leaf).is_none());
    }

    #[test]
    fn chain_dispatch_reads_the_eat_extension() {
        let key = [0x44u8; 32];
        let payload = encode(&Val::Map(vec![
            (Val::Int(CLAIM_VERIFIED_BOOT_KEY), Val::Bytes(&key)),
            (Val::Int(CLAIM_DEVICE_LOCKED), Val::Bool(false)),
            (Val::Int(CLAIM_OFFICIAL_BUILD), Val::Bool(true)),
            (
                Val::Int(CLAIM_BOOT_STATE),
                flags([true, true, true, true, false]),
            ),
        ]));
        let info = device_boot_info_from_chain(&leaf_with_extension(EAT_OID, &payload)).unwrap();
        assert_eq!(info.boot_key.as_deref(), Some(to_hex(&key).as_str()));
        assert_eq!(info.device_locked, Some(false));
        assert_eq!(info.verified_boot_state, Some(0));
        assert!(info.knox.is_none());
    }

    #[test]
    fn chain_dispatch_reads_the_knox_extension() {
        let leaf = leaf_with_extension(KNOX_OID, &knox_extension());
        let info = device_boot_info_from_chain(&leaf).unwrap();
        assert_eq!(info.knox.unwrap().challenge.as_deref(), Some("chal"));
    }

    #[test]
    fn chain_dispatch_reads_the_asn1_extension() {
        let identity = generate_self_signed("ec", 1).unwrap();
        let params = AttestationParams {
            challenge: vec![0x01, 0x02],
            root_of_trust: Some(RootOfTrust {
                verified_boot_key: vec![0xAA; 32],
                device_locked: true,
                verified_boot_state: 1,
                verified_boot_hash: vec![0xBB; 32],
            }),
            os_version: Some(160_000),
            os_patch_level: Some(202_606),
            ..Default::default()
        };
        let device = DeviceIdentity {
            device_id: "test-device".to_string(),
            algorithm: "ec".to_string(),
            certificate_chain_pem: identity.certificate_chain_pem,
            private_key_pem_cipher: identity.private_key_pem,
            active: true,
            machine_id: "test".to_string(),
            created_at: String::new(),
        };
        let (chain, _) = build_attested_chain(&device, &params).unwrap();
        let leaf = parse_chain_pem(&chain).unwrap().remove(0);
        let leaf_b64 = base64::engine::general_purpose::STANDARD.encode(leaf);

        let info = device_boot_info_from_chain(&leaf_b64).unwrap();
        assert_eq!(
            info.boot_key.as_deref(),
            Some(to_hex(&[0xAAu8; 32]).as_str())
        );
        assert_eq!(
            info.boot_hash.as_deref(),
            Some(to_hex(&[0xBBu8; 32]).as_str())
        );
        assert_eq!(info.device_locked, Some(true));
        assert_eq!(info.verified_boot_state, Some(1));
        assert_eq!(info.os_version, Some(160_000));
        assert_eq!(info.patch_system, Some(202_606));
        assert!(info.knox.is_none());
    }

    /// AOSP 的 KeyGenParameterSpec 默认 startDate 是 1970-01-01，客户端会送 0 上来；
    /// 显式给了 0 就得照用，不能退成出证时刻，否则叶子跟 keystore2 默认模板对不上。
    #[test]
    fn leaf_not_before_honours_epoch_zero() {
        let identity = generate_self_signed("ec", 1).unwrap();
        let device = DeviceIdentity {
            device_id: "test-device".to_string(),
            algorithm: "ec".to_string(),
            certificate_chain_pem: identity.certificate_chain_pem,
            private_key_pem_cipher: identity.private_key_pem,
            active: true,
            machine_id: "test".to_string(),
            created_at: String::new(),
        };
        let params = AttestationParams {
            creation_datetime_ms: 1_795_684_663_000,
            not_before_ms: Some(0),
            ..Default::default()
        };
        let (chain, _) = build_attested_chain(&device, &params).unwrap();
        let leaf = parse_chain_pem(&chain).unwrap().remove(0);
        assert!(
            leaf.windows(13).any(|w| w == b"700101000000Z"),
            "leaf notBefore should be 1970-01-01"
        );
    }

    /// Device properties / ID attestation: the minted leaf must carry the
    /// `KM_TAG_ATTESTATION_ID_*` entries the caller asked for, or a chain that
    /// claims to come from a real TEE is reported as one that never saw device
    /// properties (`hardware.attestation.device_properties`).
    #[test]
    fn key_description_carries_requested_device_properties() {
        let with_ids = AttestationParams {
            attestation_ids: vec![
                (710, b"nubia".to_vec()),
                (717, b"NX721J".to_vec()),
                // SECOND_IMEI is 723 in the AIDL, *not* 718 — 718 is
                // VENDOR_PATCHLEVEL, so a 718 here must not turn into an ID.
                (723, b"359876543210987".to_vec()),
                (718, b"bogus-patch".to_vec()),
            ],
            ..Default::default()
        };
        let der = build_attestation_extension_der(&with_ids);
        assert!(
            der.windows(5).any(|w| w == b"nubia"),
            "ATTESTATION_ID_BRAND (710) missing from the KeyDescription"
        );
        assert!(
            der.windows(6).any(|w| w == b"NX721J"),
            "ATTESTATION_ID_MODEL (717) missing from the KeyDescription"
        );
        assert!(
            der.windows(15).any(|w| w == b"359876543210987"),
            "ATTESTATION_ID_SECOND_IMEI (723) missing from the KeyDescription"
        );
        assert!(
            !der.windows(11).any(|w| w == b"bogus-patch"),
            "a 718 entry in attestation_ids must stay out: 718 is VENDOR_PATCHLEVEL"
        );

        // A request without ID attestation must not grow the tags either.
        let der = build_attestation_extension_der(&AttestationParams::default());
        assert!(!der.windows(5).any(|w| w == b"nubia"));
    }

    /// MODULE_HASH (724) 必须由 A 端转发、B 端原样写进叶子，否则校验方会报
    /// `MISSING_ATTESTATION_MODULE_HASH`（设备上的
    /// `getSupplementaryAttestationInfo(MODULE_HASH)` 会返回本机 APEX 摘要）。
    #[test]
    fn key_description_carries_forwarded_module_hash() {
        /// DER 里是否出现 context-specific tag `n`（high-tag-number 形式）。
        fn has_context_tag(der: &[u8], n: u64) -> bool {
            assert!(n >= 31, "low tag numbers are not covered by this helper");
            let hi = (((n >> 7) & 0x7f) | 0x80) as u8;
            let lo = (n & 0x7f) as u8;
            [0x9fu8, 0xbfu8].iter().any(|first| {
                der.windows(3)
                    .any(|w| w[0] == *first && w[1] == hi && w[2] == lo)
            })
        }

        let hash = vec![0xA5u8; 32];
        let with_hash = AttestationParams {
            module_hash: Some(hash.clone()),
            ..Default::default()
        };
        let der = build_attestation_extension_der(&with_hash);
        assert!(
            has_context_tag(&der, 724),
            "MODULE_HASH (724) missing from the KeyDescription"
        );
        assert!(
            der.windows(hash.len()).any(|w| w == hash.as_slice()),
            "the forwarded module hash value is not present in the KeyDescription"
        );

        // 没转发时（老 A 端）不能凭空长出一个空 tag。
        let der = build_attestation_extension_der(&AttestationParams::default());
        assert!(
            !has_context_tag(&der, 724),
            "default params must not emit 724"
        );
    }

    /// auth-bound key（`setUserAuthenticationRequired(true)`，framework 展开成 502 + 504 +
    /// 505）必须带 `USER_AUTH_TYPE` (504) + `AUTH_TIMEOUT` (505) 且**不带**
    /// `NO_AUTH_REQUIRED` (503)：证书说“不要认证”与 App 的请求矛盾，
    /// TrustAttestor 会报 `hardware.attestation.user_auth_metadata`。
    /// SID (502) 不进叶证书，只用于 A 端本地校验指纹。
    #[test]
    fn key_description_carries_requested_user_auth_policy() {
        /// Whether the DER contains a context-specific tag `n` (high-tag-number
        /// form, primitive or constructed).
        fn has_context_tag(der: &[u8], n: u64) -> bool {
            assert!(n >= 31, "low tag numbers are not covered by this helper");
            let hi = (((n >> 7) & 0x7f) | 0x80) as u8;
            let lo = (n & 0x7f) as u8;
            [0x9fu8, 0xbfu8].iter().any(|first| {
                der.windows(3)
                    .any(|w| w[0] == *first && w[1] == hi && w[2] == lo)
            })
        }

        // setUserAuthenticationRequired(true) + setUserAuthenticationParameters(
        // 0, AUTH_BIOMETRIC_STRONG) => per-use biometric auth.
        let auth_bound = AttestationParams {
            user_auth: vec![(502, 0x1234_5678_9abc_def0u64 as i64), (504, 2), (505, 0)],
            ..Default::default()
        };
        let der = build_attestation_extension_der(&auth_bound);
        assert!(has_context_tag(&der, 504), "USER_AUTH_TYPE (504) missing");
        assert!(has_context_tag(&der, 505), "AUTH_TIMEOUT (505) missing");
        assert!(
            !has_context_tag(&der, 503),
            "NO_AUTH_REQUIRED (503) contradicts the requested auth policy"
        );
        assert!(
            !has_context_tag(&der, 502),
            "USER_SECURE_ID (502) must not be attested"
        );
        // UNIQUE_ID：要求 ID 证明时 HAL 会算一串，证书的第 7 个字段必须原样带上；
        // 不要求时是空字节。以前这里恒空，等于服务端铸的叶子永远没有 uniqueId。
        let with_uid = AttestationParams {
            unique_id: vec![0xaa; 16],
            ..Default::default()
        };
        let der = build_attestation_extension_der(&with_uid);
        let mut pos = 0;
        let outer = take_tlv(&der, &mut pos).expect("KeyDescription SEQUENCE");
        let mut p = 0;
        let mut fields = Vec::new();
        while let Some(tlv) = take_tlv(outer.value, &mut p) {
            fields.push(tlv);
        }
        assert_eq!(
            fields[6 - 1].value,
            &[0xaa; 16][..],
            "uniqueId 没写进 KeyDescription"
        );

        // ALLOW_WHILE_ON_BODY(506) / UNLOCKED_DEVICE_REQUIRED(509) 是 KeystoreEnforced：
        // 真机写在 softwareEnforced，teeEnforced 里没有；而 KeyInfo 也从来看不到它们。
        // 落在 teeEnforced 会变成「证书说硬件执行 506、KeyInfo 说没开」的自相矛盾
        // （OhMyProbe KEY10）。
        let with_on_body = AttestationParams {
            user_auth: vec![(504, 2), (505, 0), (506, 1), (509, 1)],
            ..Default::default()
        };
        let der = build_attestation_extension_der(&with_on_body);
        let mut pos = 0;
        let outer = take_tlv(&der, &mut pos).expect("KeyDescription SEQUENCE");
        let mut p = 0;
        let mut fields = Vec::new();
        while let Some(tlv) = take_tlv(outer.value, &mut p) {
            fields.push(tlv);
        }
        assert_eq!(fields.len(), 8);
        let (software, tee) = (fields[6].value, fields[7].value);
        for tag in [506u64, 509] {
            assert!(
                has_context_tag(software, tag),
                "{tag} 属于 KeystoreEnforced，应出现在 softwareEnforced"
            );
            assert!(
                !has_context_tag(tee, tag),
                "{tag} 不该出现在 teeEnforced（KeyInfo 看不到它）"
            );
        }

        // No auth tags in the request: NO_AUTH_REQUIRED only, no spurious auth
        // tags.
        for plain in [
            AttestationParams::default(),
            AttestationParams {
                user_auth: vec![(503, 1)],
                ..Default::default()
            },
        ] {
            let der = build_attestation_extension_der(&plain);
            assert!(has_context_tag(&der, 503), "NO_AUTH_REQUIRED (503) missing");
            assert!(!has_context_tag(&der, 504));
            assert!(!has_context_tag(&der, 505));
        }
    }

    /// 时间授权 400/401/402 必须落在 softwareEnforced 一侧——AOSP 把它们算作
    /// KeystoreEnforced，写进 teeEnforced 会和真机形态不一致，检测器据此判
    /// 「授权组归属错误」。
    #[test]
    fn time_authorization_stays_in_software_enforced() {
        /// Whether the region holds a context-specific tag `n` (long form).
        fn has_context_tag(region: &[u8], n: u64) -> bool {
            assert!(n >= 31, "low tag numbers are not covered by this helper");
            let hi = (((n >> 7) & 0x7f) | 0x80) as u8;
            let lo = (n & 0x7f) as u8;
            [0x9fu8, 0xbfu8].iter().any(|first| {
                region
                    .windows(3)
                    .any(|w| w[0] == *first && w[1] == hi && w[2] == lo)
            })
        }

        let params = AttestationParams {
            active_datetime_ms: Some(1_800_000_000_000),
            origination_expire_ms: Some(1_800_000_001_000),
            usage_expire_ms: Some(1_800_000_002_000),
            ..Default::default()
        };
        let der = build_attestation_extension_der(&params);

        // KeyDescription ::= SEQUENCE { 6 fixed fields, softwareEnforced, teeEnforced }
        let mut pos = 0;
        let outer = take_tlv(&der, &mut pos).expect("KeyDescription SEQUENCE");
        let mut p = 0;
        let mut fields = Vec::new();
        while let Some(tlv) = take_tlv(outer.value, &mut p) {
            fields.push(tlv);
        }
        assert_eq!(fields.len(), 8, "KeyDescription must carry 8 fields");
        let (software, tee) = (fields[6].value, fields[7].value);

        for tag in [400u64, 401, 402] {
            assert!(
                has_context_tag(software, tag),
                "time authorization {tag} missing from softwareEnforced"
            );
            assert!(
                !has_context_tag(tee, tag),
                "time authorization {tag} leaked into teeEnforced"
            );
        }

        // 不请求时这三个标签都不该凭空出现。
        let der = build_attestation_extension_der(&AttestationParams::default());
        for tag in [400u64, 401, 402] {
            assert!(
                !has_context_tag(&der, tag),
                "default params must not emit {tag}"
            );
        }
    }

    #[test]
    fn asn1_chain_exposes_the_attestation_application_id() {
        let identity = generate_self_signed("ec", 1).unwrap();
        let with_aaid = AttestationParams {
            challenge: vec![0x01],
            app_id: Some(aaid_der("org.ommega.deviceb", 12)),
            ..Default::default()
        };
        let device = DeviceIdentity {
            device_id: "test-device".to_string(),
            algorithm: "ec".to_string(),
            certificate_chain_pem: identity.certificate_chain_pem,
            private_key_pem_cipher: identity.private_key_pem,
            active: true,
            machine_id: "test".to_string(),
            created_at: String::new(),
        };
        let (chain, _) = build_attested_chain(&device, &with_aaid).unwrap();
        let leaf = parse_chain_pem(&chain).unwrap().remove(0);
        let leaf_b64 = base64::engine::general_purpose::STANDARD.encode(&leaf);
        assert_eq!(
            attestation_application_id_from_chain(&leaf_b64).as_deref(),
            Some("org.ommega.deviceb@12")
        );

        let no_aaid = AttestationParams {
            challenge: vec![0x01],
            ..Default::default()
        };
        let (chain, _) = build_attested_chain(&device, &no_aaid).unwrap();
        let leaf = parse_chain_pem(&chain).unwrap().remove(0);
        let leaf_b64 = base64::engine::general_purpose::STANDARD.encode(&leaf);
        assert_eq!(attestation_application_id_from_chain(&leaf_b64), None);
    }

    #[test]
    fn eat_chain_exposes_the_attestation_application_id() {
        let app_id = aaid_der("com.example.app", 1);
        // submods 里的 software 子 map（真机常见位置）
        let in_submod = encode(&Val::Map(vec![
            (Val::Int(CLAIM_VERIFIED_BOOT_KEY), Val::Bytes(&[0x11u8; 32])),
            (
                Val::Int(CLAIM_SUBMODS),
                Val::Map(vec![(
                    Val::Text("software"),
                    Val::Map(vec![(
                        Val::Int(CLAIM_ATTESTATION_APPLICATION_ID),
                        Val::Bytes(&app_id),
                    )]),
                )]),
            ),
        ]));
        let info = device_boot_info_from_chain(&leaf_with_extension(EAT_OID, &in_submod)).unwrap();
        assert_eq!(info.aaid.as_deref(), Some("com.example.app@1"));

        // 顶层摆放（版本 0 不显示）
        let top_level = encode(&Val::Map(vec![
            (Val::Int(CLAIM_VERIFIED_BOOT_KEY), Val::Bytes(&[0x11u8; 32])),
            (
                Val::Int(CLAIM_ATTESTATION_APPLICATION_ID),
                Val::Bytes(&aaid_der("com.example.app", 0)),
            ),
        ]));
        let info = device_boot_info_from_chain(&leaf_with_extension(EAT_OID, &top_level)).unwrap();
        assert_eq!(info.aaid.as_deref(), Some("com.example.app"));
    }

    /// AAID 不能把一条没有启动信息的链变成“有启动信息”，否则状态页会给它显示
    /// 一个空的启动块。
    #[test]
    fn aaid_alone_does_not_make_a_boot_record() {
        let payload = encode(&Val::Map(vec![(
            Val::Int(CLAIM_ATTESTATION_APPLICATION_ID),
            Val::Bytes(&aaid_der("com.example.app", 0)),
        )]));
        let leaf = leaf_with_extension(EAT_OID, &payload);
        assert!(device_boot_info_from_chain(&leaf).is_none());
        assert_eq!(
            attestation_application_id_from_chain(&leaf).as_deref(),
            Some("com.example.app")
        );
    }

    /// 拿真机证书对拍：android/keyattestation 的 testdata 里每张 `.pem` 边上放着一份
    /// `.json`（AOSP 自己解析出来的结果）。证书不进仓库，用 `OMMEGA_REAL_CERTS`
    /// 指向那个目录跑；没设该环境变量就跳过。
    #[test]
    fn real_device_certs_match_the_reference_values() {
        let Ok(root) = std::env::var("OMMEGA_REAL_CERTS") else {
            return;
        };
        let root = std::path::Path::new(&root);
        let mut pairs = Vec::new();
        collect_pem_json_pairs(root, &mut pairs);
        assert!(!pairs.is_empty(), "{root:?} 底下没有 .pem/.json 配对");

        let mut mismatches = Vec::new();
        for (pem_path, json_path) in &pairs {
            let name = pem_path
                .strip_prefix(root)
                .unwrap_or(pem_path)
                .display()
                .to_string();
            let (Ok(pem), Ok(json)) = (
                std::fs::read_to_string(pem_path),
                std::fs::read_to_string(json_path),
            ) else {
                mismatches.push(format!("{name}: 文件读不了"));
                continue;
            };
            // 期望值是手写的，开头允许来一行 `//` 说明。
            let json: String = json
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n");
            let Ok(json) = serde_json::from_str::<serde_json::Value>(&json) else {
                mismatches.push(format!("{name}: 期望值不是合法 JSON"));
                continue;
            };
            let Some(leaf) = parse_chain_pem(&pem)
                .ok()
                .and_then(|mut chain| chain.drain(..).next())
            else {
                mismatches.push(format!("{name}: 证书链里没读到证书"));
                continue;
            };
            // 期望值挂在 hardwareEnforced 下面，StrongBox 那几张也一样。
            let rot = json
                .get("hardwareEnforced")
                .and_then(|h| h.get("rootOfTrust"));
            let Some(info) = device_boot_info_from_chain(
                &base64::engine::general_purpose::STANDARD.encode(leaf),
            ) else {
                // 期望值里也没有启动状态，那就没错：这张证书本来就没带 RootOfTrust。
                if rot.is_none() {
                    continue;
                }
                mismatches.push(format!("{name}: 期望值有启动状态，我们却没解析出来"));
                continue;
            };
            let field = |key: &str| -> Option<String> {
                rot.and_then(|r| r.get(key))
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            };
            let mut check = |what: &str, ours: Option<String>, theirs: Option<String>| {
                if let Some(theirs) = theirs {
                    if ours.as_deref() != Some(theirs.as_str()) {
                        mismatches.push(format!(
                            "{name}: {what} 我们={} 期望={theirs}",
                            ours.unwrap_or_else(|| "无".into())
                        ));
                    }
                }
            };

            check(
                "boot_key",
                info.boot_key,
                field("verifiedBootKey").map(|v| base64_to_hex(&v)),
            );
            check(
                "boot_hash",
                info.boot_hash,
                field("verifiedBootHash").map(|v| base64_to_hex(&v)),
            );
            check(
                "device_locked",
                info.device_locked.map(|v| v.to_string()),
                rot.and_then(|r| r.get("deviceLocked"))
                    .and_then(|v| v.as_bool())
                    .map(|v| v.to_string()),
            );
            check(
                "verified_boot_state",
                info.verified_boot_state.map(|v| v.to_string()),
                field("verifiedBootState").and_then(|v| vb_state_number(&v).map(|n| n.to_string())),
            );
            check(
                "os_version",
                info.os_version.map(|v| v.to_string()),
                json.pointer("/hardwareEnforced/osVersion")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
            );
            for (what, ours, key) in [
                ("patch_system", info.patch_system, "osPatchLevel"),
                ("patch_vendor", info.patch_vendor, "vendorPatchLevel"),
                ("patch_boot", info.patch_boot, "bootPatchLevel"),
            ] {
                check(
                    what,
                    ours.map(|v| v.to_string()),
                    json.pointer(&format!("/hardwareEnforced/{key}"))
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                );
            }
        }

        assert!(
            mismatches.is_empty(),
            "{} 张证书里 {} 处对不上：\n{}",
            pairs.len(),
            mismatches.len(),
            mismatches.join("\n")
        );
        println!("真机证书对拍通过：{} 张", pairs.len());
    }

    fn collect_pem_json_pairs(
        dir: &std::path::Path,
        out: &mut Vec<(std::path::PathBuf, std::path::PathBuf)>,
    ) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for path in entries.flatten().map(|e| e.path()) {
            if path.is_dir() {
                collect_pem_json_pairs(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "pem") {
                let json = path.with_extension("json");
                if json.is_file() {
                    out.push((path, json));
                }
            }
        }
    }

    /// `verifiedBootKey`/`verifiedBootHash` 在期望值里是 base64，`DeviceBootInfo`
    /// 存的是小写十六进制。
    fn base64_to_hex(value: &str) -> String {
        match base64::engine::general_purpose::STANDARD.decode(value) {
            Ok(bytes) => to_hex(&bytes),
            Err(_) => value.to_string(),
        }
    }

    /// AOSP 那份 JSON 用的是枚举名，我们存的是 KeyMint 的数值。
    fn vb_state_number(name: &str) -> Option<i64> {
        match name {
            "VERIFIED" => Some(0),
            "SELF_SIGNED" => Some(1),
            "UNVERIFIED" => Some(2),
            "FAILED" => Some(3),
            _ => None,
        }
    }
}
