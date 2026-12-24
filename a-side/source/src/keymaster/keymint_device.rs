// Copyright 2021, The Android Open Source Project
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

//! Provide the [`KeyMintDevice`] wrapper for operating directly on a KeyMint device.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex, OnceLock, RwLock,
};

use crate::android::hardware::security::keymint::IKeyMintOperation::BnKeyMintOperation;
use crate::android::hardware::security::keymint::{
    HardwareAuthToken::HardwareAuthToken, IKeyMintDevice::IKeyMintDevice,
    IKeyMintOperation::IKeyMintOperation, KeyCharacteristics::KeyCharacteristics,
    KeyCreationResult::KeyCreationResult, KeyParameter::KeyParameter, KeyPurpose::KeyPurpose,
    SecurityLevel::SecurityLevel,
};
use crate::android::system::keystore2::{
    Domain::Domain, KeyDescriptor::KeyDescriptor, ResponseCode::ResponseCode,
};
use crate::config::{config, Config, CryptoConfig};
use crate::global::DB;
use crate::keymaster::db::Uuid;
use crate::keymaster::error::{map_km_error, map_ks_error};
use crate::keymaster::utils::{
    key_characteristics_to_internal, key_creation_result_to_aidl,
    key_parameter_conversion_error_code, key_parameters_to_km, key_params_to_aidl,
    once_lock_get_or_try_init, AppUid,
};
use crate::keymint::{clock, sdd, soft};
use crate::{
    android::hardware::security::keymint::ErrorCode::ErrorCode,
    err,
    keymaster::{
        db::{
            BlobInfo, BlobMetaData, BlobMetaEntry, CertificateInfo, DateTime, KeyEntry,
            KeyEntryLoadBits, KeyIdGuard, KeyMetaData, KeyMetaEntry, KeyType,
            KeymasterDb as KeystoreDB, SubComponentType,
        },
        error::KsError as Error,
        super_key::KeyBlob,
    },
    watchdog as wd,
};
use anyhow::{anyhow, Context, Result};
use kmr_common::consts::AID_KEYSTORE;
use kmr_crypto_ommega::ec::OmmegaEc;
use kmr_crypto_ommega::hmac::OmmegaHmac;
use kmr_crypto_ommega::rng::OmmegaRng;
use kmr_crypto_ommega::rsa::OmmegaRsa;
use kmr_ta::device::CsrSigningAlgorithm;
use kmr_ta::{HardwareInfo, KeyMintHalVersion, KeyMintTa, RpcInfo, RpcInfoV3};
use kmr_wire::keymint::{AttestationKey, KeyParam};
use kmr_wire::rpc::MINIMUM_SUPPORTED_KEYS_IN_CSR;
use kmr_wire::*;
use log::{error, info, warn};
use regex::Regex;
use rsbinder::{ExceptionCode, Interface, Status, Strong};

// The OS version property is of form "12" or "12.1" or "12.1.3".
const OS_VERSION_REGEX: &str = r"^(?P<major>\d{1,2})(\.(?P<minor>\d{1,2}))?(\.(?P<sub>\d{1,2}))?$";

// The patchlevel properties are of form "YYYY-MM-DD".
const PATCHLEVEL_REGEX: &str = r"^(?P<year>\d{4})-(?P<month>\d{2})-(?P<day>\d{2})$";

// Just use [`String`] for errors here.
type HalInfoError = String;

/// Retrieve a numeric value from a possible match.
fn extract_u32(value: Option<regex::Match>) -> std::result::Result<u32, HalInfoError> {
    match value {
        Some(m) => {
            let s = m.as_str();
            match s.parse::<u32>() {
                Ok(v) => Ok(v),
                Err(e) => Err(format!("failed to parse integer: {e:?}")),
            }
        }
        None => Err("failed to find match".to_string()),
    }
}

/// Extract a patchlevel in form YYYYMM from a "YYYY-MM-DD" property value.
fn extract_truncated_patchlevel(prop_value: &str) -> std::result::Result<u32, HalInfoError> {
    let patchlevel_regex = Regex::new(PATCHLEVEL_REGEX)
        .map_err(|e| format!("failed to compile patchlevel regexp: {e:?}"))?;

    let captures = patchlevel_regex
        .captures(prop_value)
        .ok_or_else(|| "failed to match patchlevel regex".to_string())?;
    let year = extract_u32(captures.name("year"))?;
    let month = extract_u32(captures.name("month"))?;
    if !(1..=12).contains(&month) {
        return Err(format!("month out of range: {month}"));
    }
    // no day
    Ok(year * 100 + month)
}

/// Extract a patchlevel in form YYYYMMDD from a "YYYY-MM-DD" property value.
pub(crate) fn extract_patchlevel(prop_value: &str) -> std::result::Result<u32, HalInfoError> {
    let patchlevel_regex = Regex::new(PATCHLEVEL_REGEX)
        .map_err(|e| format!("failed to compile patchlevel regexp: {e:?}"))?;

    let captures = patchlevel_regex
        .captures(prop_value)
        .ok_or_else(|| "failed to match patchlevel regex".to_string())?;
    let year = extract_u32(captures.name("year"))?;
    let month = extract_u32(captures.name("month"))?;
    if !(1..=12).contains(&month) {
        return Err(format!("month out of range: {month}"));
    }
    let day = extract_u32(captures.name("day"))?;
    if !(1..=31).contains(&day) {
        return Err(format!("day out of range: {day}"));
    }
    Ok(year * 10000 + month * 100 + day)
}

/// Extract the boot patchlevel as either its raw wire value or YYYYMMDD.
pub(crate) fn extract_boot_patchlevel(prop_value: &str) -> std::result::Result<u32, HalInfoError> {
    prop_value
        .parse::<u32>()
        .or_else(|_| extract_patchlevel(prop_value))
}

/// Generate HAL information from property values.
fn populate_hal_info_from(
    os_version_prop: &str,
    os_patchlevel_prop: &str,
    vendor_patchlevel_prop: &str,
) -> std::result::Result<SetHalInfoRequest, HalInfoError> {
    let os_version_regex = Regex::new(OS_VERSION_REGEX)
        .map_err(|e| format!("failed to compile version regexp: {e:?}"))?;
    let captures = os_version_regex
        .captures(os_version_prop)
        .ok_or_else(|| "failed to match OS version regex".to_string())?;
    let major = extract_u32(captures.name("major"))?;
    let minor = extract_u32(captures.name("minor")).unwrap_or(0u32);
    let sub = extract_u32(captures.name("sub")).unwrap_or(0u32);
    let os_version = (major * 10000) + (minor * 100) + sub;

    Ok(SetHalInfoRequest {
        os_version,
        os_patchlevel: extract_truncated_patchlevel(os_patchlevel_prop)?,
        vendor_patchlevel: extract_patchlevel(vendor_patchlevel_prop)?,
    })
}

/// Wrapper for operating directly on a KeyMint device.
/// These methods often mirror methods in [`crate::security_level`]. However
/// the functions in [`crate::security_level`] make assumptions that hold, and has side effects
/// that make sense, only if called by an external client through binder.
/// In addition we are trying to maintain a separation between interface services
/// so that the architecture is compatible with a future move to multiple thread pools.
/// So the simplest approach today is to write new implementations of them for internal use.
/// Because these methods run very early, we don't even try to cooperate with
/// the operation slot database; we assume there will be plenty of slots.
pub struct KeyMintDevice {
    km_dev: KeyMintWrapper,
    version: i32,
    km_uuid: RwLock<Uuid>,
    security_level: SecurityLevel,
}

impl KeyMintDevice {
    /// Version number of KeyMasterDevice@V4_0
    pub const KEY_MASTER_V4_0: i32 = 40;
    /// Version number of KeyMasterDevice@V4_1
    pub const KEY_MASTER_V4_1: i32 = 41;
    /// Version number of KeyMintDevice@V1
    pub const KEY_MINT_V1: i32 = 100;
    /// Version number of KeyMintDevice@V2
    pub const KEY_MINT_V2: i32 = 200;
    /// Version number of KeyMintDevice@V3
    pub const KEY_MINT_V3: i32 = 300;
    /// Version number of KeyMintDevice@V4
    pub const KEY_MINT_V4: i32 = 400;
    /// Version number of KeyMintDevice@V5
    pub const KEY_MINT_V5: i32 = 500;

    /// 这个错误是不是「该 security level 的 HAL 拿不到」（硬件没有或被 hide_strongbox 藏了）。
    pub fn is_hardware_type_unavailable(e: &anyhow::Error) -> bool {
        matches!(
            e.root_cause().downcast_ref::<Error>(),
            Some(Error::Km(ErrorCode::HARDWARE_TYPE_UNAVAILABLE))
        )
    }

    /// Get a [`KeyMintDevice`] for the given [`SecurityLevel`]
    pub fn get(security_level: SecurityLevel) -> Result<KeyMintDevice> {
        Self::get_inner(security_level, true)
    }

    /// 和 [`Self::get`] 一样，只是忽略 hide_strongbox，按 HAL 的真实存在性判断。
    ///
    /// level 0 key 的选源必须走这条：hide_strongbox 只是让上层以为这台设备没有
    /// StrongBox，内部选源要是也跟着变，原本建在 StrongBox 上的 level 0 key 会
    /// 换成 TEE 那一份，super key 跟着变，既有 key blob 就全解不开了。
    pub fn get_probing_real_hardware(security_level: SecurityLevel) -> Result<KeyMintDevice> {
        Self::get_inner(security_level, false)
    }

    fn get_inner(security_level: SecurityLevel, respect_hide: bool) -> Result<KeyMintDevice> {
        let km_uuid = RwLock::new(Uuid::from(security_level));
        let wrapper: KeyMintWrapper = KeyMintWrapper::new_inner(security_level, respect_hide)?;
        let version = wrapper
            .get_hardware_info()
            .context(err!("Failed to get hardware info"))?
            .version_number;
        Ok(KeyMintDevice {
            km_dev: wrapper,
            version,
            km_uuid,
            security_level,
        })
    }

    /// Get a [`KeyMintDevice`] for the given [`SecurityLevel`], return
    /// [`None`] if the error `HARDWARE_TYPE_UNAVAILABLE` is returned
    pub fn get_or_none(security_level: SecurityLevel) -> Result<Option<KeyMintDevice>> {
        Self::to_option(KeyMintDevice::get(security_level))
    }

    /// [`Self::get_or_none`] 的"看真实硬件"版本，给 level 0 key 选源用。
    pub fn get_or_none_probing_real_hardware(
        security_level: SecurityLevel,
    ) -> Result<Option<KeyMintDevice>> {
        Self::to_option(KeyMintDevice::get_probing_real_hardware(security_level))
    }

    fn to_option(r: Result<KeyMintDevice>) -> Result<Option<KeyMintDevice>> {
        r.map(Some).or_else(|e| {
            if Self::is_hardware_type_unavailable(&e) {
                Ok(None)
            } else {
                Err(e)
            }
        })
    }

    pub fn uuid(&self) -> Uuid {
        *self.km_uuid.read().unwrap()
    }

    pub fn terminate_uuid(&mut self) -> Result<()> {
        DB.with(|db| {
            let mut db = db.borrow_mut();
            db.terminate_uuid(&self.km_uuid.read().unwrap())
                .context(err!("terminate_uuid failed"))
        })?;

        self.km_uuid = RwLock::new(Uuid::from(self.security_level));
        Ok(())
    }

    /// Returns the version of the underlying KeyMint/KeyMaster device.
    pub fn version(&self) -> i32 {
        self.version
    }

    /// Returns the self advertised security level of the KeyMint device.
    /// This may differ from the requested security level if the best security level
    /// on the device is Software.
    pub fn security_level(&self) -> SecurityLevel {
        self.security_level
    }

    /// Create a KM key and store in the database.
    pub fn create_and_store_key<F>(
        &self,
        db: &mut KeystoreDB,
        key_desc: &KeyDescriptor,
        key_type: KeyType,
        creator: F,
    ) -> Result<()>
    where
        F: FnOnce(&dyn IKeyMintDevice) -> Result<KeyCreationResult, rsbinder::Status>,
    {
        let creation_result =
            map_km_error(creator(&self.km_dev)).context(err!("creator failed"))?;
        let key_parameters = key_characteristics_to_internal(creation_result.keyCharacteristics);

        let creation_date = DateTime::now().context(err!("DateTime::now() failed"))?;

        let mut key_metadata = KeyMetaData::new();
        key_metadata.add(KeyMetaEntry::CreationDate(creation_date));
        let mut blob_metadata = BlobMetaData::new();
        let km_uuid = *self.km_uuid.read().unwrap();
        blob_metadata.add(BlobMetaEntry::KmUuid(km_uuid));

        db.store_new_key(
            key_desc,
            key_type,
            &key_parameters,
            &BlobInfo::new(&creation_result.keyBlob, &blob_metadata),
            &CertificateInfo::new(None, None),
            &key_metadata,
            &km_uuid,
        )
        .context(err!("store_new_key failed"))?;
        Ok(())
    }

    /// Generate a KeyDescriptor for internal-use keys.
    pub fn internal_descriptor(alias: String) -> KeyDescriptor {
        KeyDescriptor {
            domain: Domain::APP,
            nspace: AID_KEYSTORE as i64,
            alias: Some(alias),
            blob: None,
        }
    }

    /// Look up an internal-use key in the database given a key descriptor.
    fn lookup_from_desc(
        db: &mut KeystoreDB,
        key_desc: &KeyDescriptor,
        key_type: KeyType,
    ) -> Result<(KeyIdGuard, KeyEntry)> {
        db.load_key_entry(
            key_desc,
            key_type,
            KeyEntryLoadBits::KM,
            AppUid(AID_KEYSTORE as i64),
            |_, _| Ok(()),
        )
        .context(err!("load_key_entry failed."))
    }

    /// Look up the key in the database, and return None if it is absent.
    fn not_found_is_none(
        lookup: Result<(KeyIdGuard, KeyEntry)>,
    ) -> Result<Option<(KeyIdGuard, KeyEntry)>> {
        match lookup {
            Ok(result) => Ok(Some(result)),
            Err(e) => match e.root_cause().downcast_ref::<Error>() {
                Some(&Error::Rc(ResponseCode::KEY_NOT_FOUND)) => Ok(None),
                _ => Err(e),
            },
        }
    }

    /// This does the lookup and store in separate transactions; caller must
    /// hold a lock before calling.
    pub fn lookup_or_generate_key<F>(
        &self,
        db: &mut KeystoreDB,
        key_desc: &KeyDescriptor,
        key_type: KeyType,
        params: &[KeyParameter],
        validate_characteristics: F,
    ) -> Result<(KeyIdGuard, KeyBlob<'_>)>
    where
        F: FnOnce(&[KeyCharacteristics]) -> bool,
    {
        // We use a separate transaction for the lookup than for the store
        // - to keep the code simple
        // - because the caller needs to hold a lock in any case
        // - because it avoids holding database locks during slow
        //   KeyMint operations
        let lookup = Self::not_found_is_none(Self::lookup_from_desc(db, key_desc, key_type))
            .context(err!("first lookup failed"))?;

        if let Some((key_id_guard, mut key_entry)) = lookup {
            // If the key is associated with a different km instance
            // or if there is no blob metadata for some reason the key entry
            // is considered corrupted and needs to be replaced with a new one.
            let key_blob = key_entry
                .take_key_blob_info()
                .and_then(|(key_blob, blob_metadata)| {
                    if Some(*self.km_uuid.read().unwrap()) == blob_metadata.km_uuid().copied() {
                        Some(key_blob)
                    } else {
                        None
                    }
                });

            if let Some(key_blob_vec) = key_blob {
                let upgraded = self
                    .upgrade_keyblob_if_required_with(
                        db,
                        &key_id_guard,
                        KeyBlob::NonSensitive(key_blob_vec),
                        |key_blob| {
                            map_km_error({
                                let _wp = wd::watch(concat!(
                                    "KeyMintDevice::lookup_or_generate_key: ",
                                    "calling IKeyMintDevice::getKeyCharacteristics."
                                ));
                                self.km_dev.getKeyCharacteristics(key_blob, &[], &[])
                            })
                        },
                    )
                    .map_err(|error| {
                        // 解不开内部钥匙时把种子指纹一并打出来：种子换了（升级前后不是同一份）
                        // 就是 INVALID_KEY_BLOB，靠这行能直接认出来。
                        if key_desc.nspace == AID_KEYSTORE as i64 {
                            log::warn!(
                                "internal key blob unreadable ({}): {error:?}",
                                crate::keymint::soft::SEED_FP
                                    .get()
                                    .map(String::as_str)
                                    .unwrap_or("?")
                            );
                        }
                        error
                    });

                // 内部钥匙（boot level key 这种）解不开，基本都是 root_kek 换了：blob 是
                // 升级前用旧种子铸的。不重建的话进程内那条路会永久起不来
                // （INVALID_KEY_BLOB = -33）。丢掉重建，跟 km_uuid 对不上时一样处理。
                let unreadable_internal = key_desc.nspace == AID_KEYSTORE as i64
                    && upgraded.as_ref().err().is_some_and(|error| {
                        matches!(
                            error.downcast_ref::<Error>(),
                            Some(Error::Km(code)) if code.0 == ErrorCode::INVALID_KEY_BLOB.0
                        )
                    });

                if unreadable_internal {
                    log::warn!("dropping undecryptable internal key {key_desc:?} and regenerating");
                    drop(key_id_guard);
                    let _ =
                        db.unbind_key(key_desc, key_type, AppUid(AID_KEYSTORE as i64), |_, _| {
                            Ok(())
                        });
                } else {
                    let (key_characteristics, key_blob) =
                        upgraded.context(err!("calling getKeyCharacteristics"))?;

                    if validate_characteristics(&key_characteristics) {
                        return Ok((key_id_guard, key_blob));
                    }
                }

                // If this point is reached the existing key is considered outdated or corrupted
                // in some way. It will be replaced with a new key below.
            };
        }

        self.create_and_store_key(db, key_desc, key_type, |km_dev| {
            km_dev.generateKey(params, None)
        })
        .context(err!("generate_and_store_key failed"))?;
        Self::lookup_from_desc(db, key_desc, key_type)
            .and_then(|(key_id_guard, mut key_entry)| {
                Ok((
                    key_id_guard,
                    key_entry
                        .take_key_blob_info()
                        .ok_or(Error::Rc(ResponseCode::KEY_NOT_FOUND))
                        .map(|(key_blob, _)| KeyBlob::NonSensitive(key_blob))
                        .context(err!("Missing key blob info."))?,
                ))
            })
            .context(err!("second lookup failed"))
    }

    /// Call the passed closure; if it returns `KEY_REQUIRES_UPGRADE`, call upgradeKey, and
    /// write the upgraded key to the database.
    fn upgrade_keyblob_if_required_with<'a, T, F>(
        &self,
        db: &mut KeystoreDB,
        key_id_guard: &KeyIdGuard,
        key_blob: KeyBlob<'a>,
        f: F,
    ) -> Result<(T, KeyBlob<'a>)>
    where
        F: Fn(&[u8]) -> Result<T, Error>,
    {
        let (f_result, upgraded_blob) = crate::keymaster::utils::upgrade_keyblob_if_required_with(
            &self.km_dev,
            self.version(),
            &key_blob,
            &[],
            f,
            |upgraded_blob| {
                let mut new_blob_metadata = BlobMetaData::new();
                new_blob_metadata.add(BlobMetaEntry::KmUuid(*self.km_uuid.read().unwrap()));

                db.set_blob(
                    key_id_guard,
                    SubComponentType::KEY_BLOB,
                    Some(upgraded_blob),
                    Some(&new_blob_metadata),
                )
                .context(err!("Failed to insert upgraded blob into the database"))?;
                Ok(())
            },
        )?;
        let returned_blob = match upgraded_blob {
            None => key_blob,
            Some(upgraded_blob) => KeyBlob::NonSensitive(upgraded_blob),
        };
        Ok((f_result, returned_blob))
    }

    /// Use the created key in an operation that can be done with
    /// a call to begin followed by a call to finish.
    pub fn use_key_in_one_step(
        &self,
        db: &mut KeystoreDB,
        key_id_guard: &KeyIdGuard,
        one_step: OneStepKeyOperation<'_>,
    ) -> Result<Vec<u8>> {
        let key_blob = KeyBlob::Ref(one_step.key_blob);

        let (begin_result, _) = self
            .upgrade_keyblob_if_required_with(db, key_id_guard, key_blob, |blob| {
                let _wp =
                    wd::watch("KeyMintDevice::use_key_in_one_step: calling IKeyMintDevice::begin");
                let result: std::result::Result<
                    crate::android::hardware::security::keymint::BeginResult::BeginResult,
                    Status,
                > = self.km_dev.begin(
                    one_step.purpose,
                    blob,
                    one_step.parameters,
                    one_step.auth_token,
                );
                map_km_error(result)
            })
            .context(err!("Failed to begin operation."))?;
        let operation: Strong<dyn IKeyMintOperation> = begin_result
            .operation
            .ok_or_else(Error::sys)
            .context(err!("Operation missing"))?;
        let _wp = wd::watch("KeyMintDevice::use_key_in_one_step: calling IKeyMintDevice::finish");
        map_km_error(operation.finish(Some(one_step.input), None, None, None, None))
            .context(err!("Failed to finish operation."))
    }
}

pub struct OneStepKeyOperation<'a> {
    pub key_blob: &'a [u8],
    pub purpose: KeyPurpose,
    pub parameters: &'a [KeyParameter],
    pub auth_token: Option<&'a HardwareAuthToken>,
    pub input: &'a [u8],
}
static KM_WRAPPER_STRONGBOX: OnceLock<Arc<KeyMintWrapperInner>> = OnceLock::new();

static KM_WRAPPER_TEE: OnceLock<Arc<KeyMintWrapperInner>> = OnceLock::new();

static KM_WRAPPER_LIFECYCLE: Mutex<()> = Mutex::new(());
static EARLY_BOOT_ENDED: AtomicBool = AtomicBool::new(false);

#[derive(Clone)]
pub struct KeyMintWrapper {
    security_level: SecurityLevel,
    inner: Arc<KeyMintWrapperInner>,
}

struct KeyMintWrapperInner {
    keymint: Mutex<KeyMintTa>,
    /// MODULE_HASH 是否已经下发给 TA。开机早期 APEX 还没全部激活，等
    /// `boot_done` 之后第一次出证再取，保证拿到最终模块列表。
    module_hash_ready: AtomicBool,
}

impl Interface for KeyMintWrapper {}

fn key_parameter_conversion_status(error: ValueNotRecognized) -> Status {
    map_ks_error(Error::Km(key_parameter_conversion_error_code(error)))
}

impl KeyMintWrapper {
    pub(crate) fn begin_with_legacy_limit(
        &self,
        purpose: KeyPurpose,
        key_blob: &[u8],
        params: &[KeyParameter],
        auth_token: Option<&HardwareAuthToken>,
        legacy_min_seconds: Option<u32>,
    ) -> Result<crate::android::hardware::security::keymint::BeginResult::BeginResult, Status> {
        let version_number = resolve_hardware_profile(self.security_level).version_number;
        let km_params = key_parameters_to_km(params, version_number)
            .map_err(key_parameter_conversion_status)?;

        let purpose = kmr_wire::keymint::KeyPurpose::try_from(purpose.0)
            .map_err(key_parameter_conversion_status)?;
        let auth_token = auth_token
            .map(|at| at.to_km())
            .transpose()
            .map_err(|_| Status::new_service_specific_error(ErrorCode::INVALID_ARGUMENT.0, None))?;
        let result = self
            .inner
            .keymint
            .lock()
            .unwrap()
            .begin_operation(
                purpose,
                key_blob,
                km_params.clone(),
                auth_token,
                legacy_min_seconds,
            )
            .map_err(|error| map_ks_error(kmerr_to_keystore(error)))?;

        let operation = crate::keymaster::keymint_operation::KeyMintOperation::new(
            self.clone(),
            result.challenge,
            km_params,
            result.op_handle,
        );
        let operation = BnKeyMintOperation::new_binder(operation);

        let out_params = key_params_to_aidl(&result.params, version_number);
        let out_params = out_params.map_err(|error| {
            log::error!("failed to convert begin out params to AIDL: {error:#}");
            Status::new_service_specific_error(ErrorCode::UNKNOWN_ERROR.0, None)
        })?;

        Ok(
            crate::android::hardware::security::keymint::BeginResult::BeginResult {
                operation: Some(operation),
                challenge: result.challenge,
                params: out_params,
            },
        )
    }
}

#[allow(non_snake_case)]
impl IKeyMintDevice for KeyMintWrapper {
    fn begin(
        &self,
        purpose: KeyPurpose,
        key_blob: &[u8],
        params: &[KeyParameter],
        auth_token: Option<&HardwareAuthToken>,
    ) -> Result<crate::android::hardware::security::keymint::BeginResult::BeginResult, Status> {
        self.begin_with_legacy_limit(purpose, key_blob, params, auth_token, None)
    }

    fn getHardwareInfo(
        &self,
    ) -> Result<
        crate::android::hardware::security::keymint::KeyMintHardwareInfo::KeyMintHardwareInfo,
        Status,
    > {
        let hardware_info: keymint::KeyMintHardwareInfo = self
            .inner
            .keymint
            .lock()
            .unwrap()
            .get_hardware_info()
            .unwrap();

        Ok(
            crate::android::hardware::security::keymint::KeyMintHardwareInfo::KeyMintHardwareInfo {
                securityLevel: SecurityLevel(hardware_info.security_level as i32),
                versionNumber: hardware_info.version_number,
                keyMintName: hardware_info.key_mint_name,
                keyMintAuthorName: hardware_info.key_mint_author_name,
                timestampTokenRequired: hardware_info.timestamp_token_required,
            },
        )
    }

    fn addRngEntropy(&self, data: &[u8]) -> rsbinder::status::Result<()> {
        let req = PerformOpReq::DeviceAddRngEntropy(AddRngEntropyRequest {
            data: data.to_vec(),
        });
        self.process_status_only(req).map_err(map_ks_error)
    }

    fn generateKey(
        &self,
        keyParams: &[crate::android::hardware::security::keymint::KeyParameter::KeyParameter],
        attestation_key: Option<
            &crate::android::hardware::security::keymint::AttestationKey::AttestationKey,
        >,
    ) -> rsbinder::status::Result<
        crate::android::hardware::security::keymint::KeyCreationResult::KeyCreationResult,
    > {
        let version_number = resolve_hardware_profile(self.security_level).version_number;
        let key_parameters = key_parameters_to_km(keyParams, version_number)
            .map_err(key_parameter_conversion_status)?;
        let attestation_key = if let Some(ak) = attestation_key {
            let key_parameters = key_parameters_to_km(&ak.attestKeyParams, version_number)
                .map_err(key_parameter_conversion_status)?;
            Some(AttestationKey {
                key_blob: ak.keyBlob.clone(),
                attest_key_params: key_parameters,
                issuer_subject_name: ak.issuerSubjectName.clone(),
            })
        } else {
            None
        };

        use kmr_ta::keys::PreparedKeyGeneration;
        let prepared = {
            let mut ta = self.inner.keymint.lock().unwrap();
            self.ensure_module_hash(&mut ta, version_number);
            ta.prepare_key_generation(key_parameters, attestation_key)
                .map_err(|error| map_ks_error(kmerr_to_keystore(error)))?
        };
        let result = match prepared {
            PreparedKeyGeneration::Complete(result) => result,
            PreparedKeyGeneration::Remote(pending) => {
                let response = pending
                    .request(&crate::remote::RemoteRelayBackend)
                    .map_err(|error| map_ks_error(kmerr_to_keystore(error)))?;
                self.inner
                    .keymint
                    .lock()
                    .unwrap()
                    .complete_remote_key_generation(*pending, response)
                    .map_err(|error| map_ks_error(kmerr_to_keystore(error)))?
            }
        };

        key_creation_result_to_aidl(result, version_number)
    }

    fn importKey(
        &self,
        key_params: &[crate::android::hardware::security::keymint::KeyParameter::KeyParameter],
        key_format: crate::android::hardware::security::keymint::KeyFormat::KeyFormat,
        key_data: &[u8],
        attestation_key: Option<
            &crate::android::hardware::security::keymint::AttestationKey::AttestationKey,
        >,
    ) -> rsbinder::status::Result<
        crate::android::hardware::security::keymint::KeyCreationResult::KeyCreationResult,
    > {
        let version_number = resolve_hardware_profile(self.security_level).version_number;
        let key_parameters = key_parameters_to_km(key_params, version_number)
            .map_err(key_parameter_conversion_status)?;
        let attestation_key = if let Some(ak) = attestation_key {
            let key_parameters = key_parameters_to_km(&ak.attestKeyParams, version_number)
                .map_err(key_parameter_conversion_status)?;
            Some(AttestationKey {
                key_blob: ak.keyBlob.clone(),
                attest_key_params: key_parameters,
                issuer_subject_name: ak.issuerSubjectName.clone(),
            })
        } else {
            None
        };

        let key_format = kmr_wire::keymint::KeyFormat::try_from(key_format.0)
            .map_err(key_parameter_conversion_status)?;

        let req = PerformOpReq::DeviceImportKey(ImportKeyRequest {
            key_params: key_parameters,
            key_format,
            key_data: key_data.to_vec(),
            attestation_key,
        });
        let mut ta = self.inner.keymint.lock().unwrap();
        self.ensure_module_hash(&mut ta, version_number);
        let result = ta.process_req(req);
        let result = match result.rsp {
            Some(PerformOpRsp::DeviceImportKey(rsp)) => rsp.ret,
            Some(_) => unreachable!("Unexpected response type"),
            None => return Err(Status::new_service_specific_error(result.error_code, None)),
        };

        key_creation_result_to_aidl(result, version_number)
    }

    fn importWrappedKey(
        &self,
        wrapped_key_data: &[u8],
        wrapping_key_blob: &[u8],
        masking_key: &[u8],
        unwrapping_params: &[crate::android::hardware::security::keymint::KeyParameter::KeyParameter],
        password_sid: i64,
        biometric_sid: i64,
    ) -> rsbinder::status::Result<
        crate::android::hardware::security::keymint::KeyCreationResult::KeyCreationResult,
    > {
        let version_number = resolve_hardware_profile(self.security_level).version_number;
        let unwrapping_params = key_parameters_to_km(unwrapping_params, version_number)
            .map_err(key_parameter_conversion_status)?;

        use kmr_ta::keys::PreparedWrappedImport;
        let prepared = {
            let mut ta = self.inner.keymint.lock().unwrap();
            self.ensure_module_hash(&mut ta, version_number);
            ta.prepare_import_wrapped_key(
                wrapped_key_data,
                wrapping_key_blob,
                masking_key,
                &unwrapping_params,
                password_sid,
                biometric_sid,
            )
            .map_err(|error| map_ks_error(kmerr_to_keystore(error)))?
        };
        let result = match prepared {
            PreparedWrappedImport::Complete(result) => result,
            PreparedWrappedImport::Remote(pending) => {
                let decrypted = pending
                    .request(&crate::remote::RemoteRelayBackend)
                    .map_err(|error| map_ks_error(kmerr_to_keystore(error)))?;
                self.inner
                    .keymint
                    .lock()
                    .unwrap()
                    .complete_remote_wrapped_import(*pending, decrypted)
                    .map_err(|error| map_ks_error(kmerr_to_keystore(error)))?
            }
        };

        key_creation_result_to_aidl(result, version_number)
    }

    fn upgradeKey(
        &self,
        key_blob_to_upgrade: &[u8],
        upgrade_params: &[crate::android::hardware::security::keymint::KeyParameter::KeyParameter],
    ) -> rsbinder::status::Result<Vec<u8>> {
        let version_number = resolve_hardware_profile(self.security_level).version_number;
        let upgrade_params = key_parameters_to_km(upgrade_params, version_number)
            .map_err(key_parameter_conversion_status)?;

        let req = PerformOpReq::DeviceUpgradeKey(UpgradeKeyRequest {
            key_blob_to_upgrade: key_blob_to_upgrade.to_vec(),
            upgrade_params,
        });

        let result = self.inner.keymint.lock().unwrap().process_req(req);
        let result = match result.rsp {
            Some(PerformOpRsp::DeviceUpgradeKey(rsp)) => rsp.ret,
            Some(_) => {
                return Err(Status::new_service_specific_error(
                    ErrorCode::UNKNOWN_ERROR.0,
                    None,
                ))
            }
            None => return Err(Status::new_service_specific_error(result.error_code, None)),
        };

        Ok(result)
    }

    fn deleteKey(&self, key_blob: &[u8]) -> rsbinder::status::Result<()> {
        self.delete_Key(key_blob).map_err(map_ks_error)
    }

    fn deleteAllKeys(&self) -> rsbinder::status::Result<()> {
        let req = PerformOpReq::DeviceDeleteAllKeys(DeleteAllKeysRequest {});
        self.process_status_only(req).map_err(map_ks_error)
    }

    fn destroyAttestationIds(&self) -> rsbinder::status::Result<()> {
        let req = PerformOpReq::DeviceDestroyAttestationIds(DestroyAttestationIdsRequest {});
        self.process_status_only(req).map_err(map_ks_error)
    }

    fn deviceLocked(
        &self,
        _password_only: bool,
        _timestamp_token: Option<
            &crate::android::hardware::security::secureclock::TimeStampToken::TimeStampToken,
        >,
    ) -> rsbinder::status::Result<()> {
        Result::Err(Status::from(ExceptionCode::UnsupportedOperation))
    }

    fn earlyBootEnded(&self) -> rsbinder::status::Result<()> {
        EARLY_BOOT_ENDED.store(true, Ordering::Release);
        let req = PerformOpReq::DeviceEarlyBootEnded(EarlyBootEndedRequest {});
        self.process_status_only(req).map_err(map_ks_error)
    }

    fn convertStorageKeyToEphemeral(
        &self,
        storage_key_blob: &[u8],
    ) -> rsbinder::status::Result<Vec<u8>> {
        let req =
            PerformOpReq::DeviceConvertStorageKeyToEphemeral(ConvertStorageKeyToEphemeralRequest {
                storage_key_blob: storage_key_blob.to_vec(),
            });

        let result = self.inner.keymint.lock().unwrap().process_req(req);
        let result = match result.rsp {
            Some(PerformOpRsp::DeviceConvertStorageKeyToEphemeral(rsp)) => rsp.ret,
            Some(_) => unreachable!("Unexpected response type"),
            None => return Err(Status::new_service_specific_error(result.error_code, None)),
        };

        Ok(result)
    }

    fn getKeyCharacteristics(
        &self,
        key_blob: &[u8],
        app_id: &[u8],
        app_data: &[u8],
    ) -> rsbinder::status::Result<
        Vec<crate::android::hardware::security::keymint::KeyCharacteristics::KeyCharacteristics>,
    > {
        let req = PerformOpReq::DeviceGetKeyCharacteristics(GetKeyCharacteristicsRequest {
            key_blob: key_blob.to_vec(),
            app_id: app_id.to_vec(),
            app_data: app_data.to_vec(),
        });

        let result = self.inner.keymint.lock().unwrap().process_req(req);
        let result = match result.rsp {
            Some(PerformOpRsp::DeviceGetKeyCharacteristics(rsp)) => rsp.ret,
            Some(_) => unreachable!("Unexpected response type"),
            None => return Err(Status::new_service_specific_error(result.error_code, None)),
        };

        let version_number = resolve_hardware_profile(self.security_level).version_number;
        result
            .iter()
            .map(|kc| {
                let params = key_params_to_aidl(&kc.authorizations, version_number)
                    .map_err(|_| Error::Km(ErrorCode::INVALID_ARGUMENT))
                    .map_err(map_ks_error)?;

                Ok(
                    crate::android::hardware::security::keymint::KeyCharacteristics::KeyCharacteristics {
                        authorizations: params,
                        securityLevel: SecurityLevel(kc.security_level as i32),
                    },
                )
            })
            .collect()
    }

    fn getRootOfTrustChallenge(&self) -> rsbinder::status::Result<[u8; 16]> {
        let req = PerformOpReq::GetRootOfTrustChallenge(GetRootOfTrustChallengeRequest {});

        let result = self.inner.keymint.lock().unwrap().process_req(req);
        let result = match result.rsp {
            Some(PerformOpRsp::GetRootOfTrustChallenge(rsp)) => rsp.ret,
            Some(_) => {
                return Err(Status::new_service_specific_error(
                    ErrorCode::UNKNOWN_ERROR.0,
                    None,
                ))
            }
            None => return Err(Status::new_service_specific_error(result.error_code, None)),
        };

        Ok(result)
    }

    fn getRootOfTrust(&self, challenge: &[u8; 16]) -> rsbinder::status::Result<Vec<u8>> {
        let req = PerformOpReq::GetRootOfTrust(GetRootOfTrustRequest {
            challenge: *challenge,
        });

        let result = self.inner.keymint.lock().unwrap().process_req(req);
        let result = match result.rsp {
            Some(PerformOpRsp::GetRootOfTrust(rsp)) => rsp.ret,
            Some(_) => unreachable!("Unexpected response type"),
            None => return Err(Status::new_service_specific_error(result.error_code, None)),
        };

        Ok(result)
    }

    fn sendRootOfTrust(&self, root_of_trust: &[u8]) -> rsbinder::status::Result<()> {
        let req = PerformOpReq::SendRootOfTrust(SendRootOfTrustRequest {
            root_of_trust: root_of_trust.to_vec(),
        });
        self.process_status_only(req).map_err(map_ks_error)
    }

    fn setAdditionalAttestationInfo(
        &self,
        info: &[crate::android::hardware::security::keymint::KeyParameter::KeyParameter],
    ) -> rsbinder::status::Result<()> {
        let version_number = resolve_hardware_profile(self.security_level).version_number;
        let additional_info =
            key_parameters_to_km(info, version_number).map_err(key_parameter_conversion_status)?;

        let req = PerformOpReq::SetAdditionalAttestationInfo(SetAdditionalAttestationInfoRequest {
            info: additional_info,
        });
        self.process_status_only(req).map_err(map_ks_error)
    }
}

impl KeyMintWrapper {
    pub fn new(security_level: SecurityLevel) -> Result<Self> {
        Self::new_inner(security_level, true)
    }

    /// 出证/导入前确保 APEX 模块摘要已经下发给 TA；成功一次就置位，之后只剩一次
    /// 原子读。
    ///
    /// 不再等 boot_done：开机早期列表还没备齐时解析会失败并直接返回，下一次再试。
    /// 早期那份残缺列表（实测只 4 个模块）在 inproc 下不会被采用，见
    /// `apex::resolve_module_info_bundle`。证书里的 [724] 和
    /// `getSupplementaryAttestationInfo` 因此始终同源。
    fn ensure_module_hash(&self, ta: &mut KeyMintTa, version_number: i32) {
        if version_number < 400 || self.inner.module_hash_ready.load(Ordering::Relaxed) {
            return;
        }
        // 不再等 boot_done：开机早期 APEX 还没备齐时 resolve 会失败并直接返回，
        // 下一次出证再试。之前的 boot_done 闸一旦这个标记缺失/时基不对，就会出现
        // “重启后永远不装 724”的回归。
        if crate::global::module_info_bundle().is_none() {
            if let Err(error) = crate::resolve_and_install_module_info_bundle() {
                warn!("failed to initialize moduleHash input lazily: {error:#}");
                return;
            }
        }
        let Some(bundle) = crate::global::module_info_bundle() else {
            return;
        };
        let resp = ta.process_req(PerformOpReq::SetAdditionalAttestationInfo(
            kmr_wire::SetAdditionalAttestationInfoRequest {
                info: vec![KeyParam::ModuleHash(bundle.sha256.clone())],
            },
        ));
        if resp.error_code != 0 {
            warn!(
                "lazy SetAdditionalAttestationInfo failed: error_code={}",
                resp.error_code
            );
            return;
        }
        self.inner.module_hash_ready.store(true, Ordering::Relaxed);
        info!(
            "moduleHash lazily applied ({} active modules, sha256 {} bytes)",
            bundle.modules.len(),
            bundle.sha256.len()
        );
    }

    /// respect_hide 为 false 时跳过 hide_strongbox 判断，只看 HAL 是不是真的在。
    fn new_inner(security_level: SecurityLevel, respect_hide: bool) -> Result<Self> {
        if security_level == SecurityLevel::STRONGBOX
            && (!crate::plat::keymint_profile::strongbox_keymint_present()
                || (respect_hide && crate::config::strongbox_hidden()))
        {
            return Err(Error::Km(ErrorCode::HARDWARE_TYPE_UNAVAILABLE)).context(err!(
                "StrongBox KeyMint HAL is not present or disabled by config"
            ));
        }

        Ok(KeyMintWrapper {
            security_level,
            inner: shared_keymint_wrapper_inner(security_level)?,
        })
    }

    pub fn clear_attestation_cache(&self) {
        self.inner.keymint.lock().unwrap().clear_attestation_cache();
    }

    pub fn localize_auth_token(&self, auth_token: &HardwareAuthToken) -> Result<HardwareAuthToken> {
        let km_token = auth_token
            .to_km()
            .context(err!("invalid auth token fields"))?;
        let mac_input = kmr_ta::hardware_auth_token_mac_input(&km_token)
            .map_err(|error| anyhow::anyhow!("{error:?}"))
            .context(err!("failed to build auth token MAC input"))?;
        let hmac_key = self
            .inner
            .keymint
            .lock()
            .unwrap()
            .get_hmac_key()
            .ok_or(Error::Km(ErrorCode::HARDWARE_NOT_YET_AVAILABLE))
            .context(err!("auth-token HMAC key is not initialized"))?;
        let mac = kmr_common::crypto::hmac_sha256(&OmmegaHmac, &hmac_key.0, &mac_input)
            .map_err(|error| anyhow::anyhow!("{error:?}"))
            .context(err!("failed to localize auth token MAC"))?;

        let mut localized = auth_token.clone();
        localized.mac = mac;
        Ok(localized)
    }

    pub fn get_hardware_info(&self) -> Result<keymint::KeyMintHardwareInfo, Error> {
        self.inner
            .keymint
            .lock()
            .unwrap()
            .get_hardware_info()
            .map_err(|_| Error::Km(ErrorCode::UNKNOWN_ERROR))
    }

    fn process_status_only(&self, req: PerformOpReq) -> Result<(), Error> {
        let error_code = self
            .inner
            .keymint
            .lock()
            .unwrap()
            .process_req(req)
            .error_code;
        match error_code {
            0 => Ok(()),
            _ => Err(Error::Binder(ExceptionCode::ServiceSpecific, error_code)),
        }
    }

    pub fn op_update_aad(
        &self,
        op_handle: i64,
        input: &[u8],
        auth_token: Option<
            &crate::android::hardware::security::keymint::HardwareAuthToken::HardwareAuthToken,
        >,
        timestamp_token: Option<
            &crate::android::hardware::security::secureclock::TimeStampToken::TimeStampToken,
        >,
    ) -> Result<(), Error> {
        let hardware_auth_token = auth_token.map(|at| at.to_km()).transpose()?;
        let timestamp_token = timestamp_token.map(timestamp_token_to_wire);

        let req = PerformOpReq::OperationUpdateAad(UpdateAadRequest {
            op_handle,
            input: input.to_vec(),
            auth_token: hardware_auth_token,
            timestamp_token,
        });
        let result = self.inner.keymint.lock().unwrap().process_req(req);
        let error_code = result.error_code;
        let _result: UpdateAadResponse = match result.rsp {
            Some(PerformOpRsp::OperationUpdateAad(rsp)) => rsp,
            Some(_) => return Err(Error::Km(ErrorCode::UNKNOWN_ERROR)),
            None => return Err(Error::Binder(ExceptionCode::ServiceSpecific, error_code)),
        };

        Ok(())
    }

    pub fn op_update(
        &self,
        op_handle: i64,
        input: &[u8],
        auth_token: Option<
            &crate::android::hardware::security::keymint::HardwareAuthToken::HardwareAuthToken,
        >,
        timestamp_token: Option<
            &crate::android::hardware::security::secureclock::TimeStampToken::TimeStampToken,
        >,
    ) -> Result<Vec<u8>, Error> {
        let hardware_auth_token = auth_token.map(|at| at.to_km()).transpose()?;
        let timestamp_token = timestamp_token.map(timestamp_token_to_wire);

        let req = PerformOpReq::OperationUpdate(UpdateRequest {
            op_handle,
            input: input.to_vec(),
            auth_token: hardware_auth_token,
            timestamp_token,
        });
        let result = self.inner.keymint.lock().unwrap().process_req(req);
        let error_code = result.error_code;
        let result: UpdateResponse = match result.rsp {
            Some(PerformOpRsp::OperationUpdate(rsp)) => rsp,
            Some(_) => return Err(Error::Km(ErrorCode::UNKNOWN_ERROR)),
            None => return Err(Error::Binder(ExceptionCode::ServiceSpecific, error_code)),
        };

        Ok(result.ret)
    }

    pub fn op_finish(
        &self,
        op_handle: i64,
        input: Option<&[u8]>,
        signature: Option<&[u8]>,
        auth_token: Option<
            &crate::android::hardware::security::keymint::HardwareAuthToken::HardwareAuthToken,
        >,
        timestamp_token: Option<
            &crate::android::hardware::security::secureclock::TimeStampToken::TimeStampToken,
        >,
        confirmation_token: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        let hardware_auth_token = auth_token.map(|at| at.to_km()).transpose()?;
        let timestamp_token = timestamp_token.map(timestamp_token_to_wire);
        let input = input.map(|i| i.to_vec());
        let signature = signature.map(|s| s.to_vec());
        let confirmation_token = confirmation_token.map(|c| c.to_vec());

        // 远程 key：锁内把待签数据取出来（TA 里的 operation 已经摘掉），锁外发网络。
        // 远端签名是百毫秒级的请求，放在 KeyMintTa 的全局锁里会把别人的 begin 一起堵住，
        // 检测器（TrustAttestor keystore_timing）量的就是“忙时 begin 慢不慢”。
        let remote_job = {
            let mut km = self.inner.keymint.lock().unwrap();
            km.take_remote_finish(
                op_handle,
                input.as_deref(),
                hardware_auth_token.clone(),
                timestamp_token.clone(),
            )
            .map_err(kmerr_to_keystore)?
        };
        if let Some((is_sign, alias, algorithm, data, key_device)) = remote_job {
            use kmr_ta::device::RemoteBackend;
            let backend = crate::remote::RemoteRelayBackend;
            let out = if is_sign {
                backend
                    .sign(&alias, &data, &algorithm, key_device.as_deref())
                    .map_err(kmerr_to_keystore)?
            } else {
                backend
                    .decrypt(&alias, &data, &algorithm, key_device.as_deref())
                    .map_err(kmerr_to_keystore)?
            };
            return out.ok_or(Error::Km(ErrorCode::UNKNOWN_ERROR));
        }

        let req = PerformOpReq::OperationFinish(FinishRequest {
            op_handle,
            input,
            signature,
            auth_token: hardware_auth_token,
            timestamp_token,
            confirmation_token,
        });
        let result = self.inner.keymint.lock().unwrap().process_req(req);
        let error_code = result.error_code;
        let result: FinishResponse = match result.rsp {
            Some(PerformOpRsp::OperationFinish(rsp)) => rsp,
            Some(_) => return Err(Error::Km(ErrorCode::UNKNOWN_ERROR)),
            None => return Err(Error::Binder(ExceptionCode::ServiceSpecific, error_code)),
        };

        Ok(result.ret)
    }

    pub fn op_abort(&self, op_handle: i64) -> Result<(), Error> {
        let req = PerformOpReq::OperationAbort(AbortRequest { op_handle });
        let result = self.inner.keymint.lock().unwrap().process_req(req);
        let error_code = result.error_code;
        let _result: AbortResponse = match result.rsp {
            Some(PerformOpRsp::OperationAbort(rsp)) => rsp,
            Some(_) => return Err(Error::Km(ErrorCode::UNKNOWN_ERROR)),
            None => return Err(Error::Binder(ExceptionCode::ServiceSpecific, error_code)),
        };

        Ok(())
    }

    #[allow(non_snake_case)]
    pub fn delete_Key(&self, key_blob: &[u8]) -> Result<(), Error> {
        self.process_status_only(PerformOpReq::DeviceDeleteKey(DeleteKeyRequest {
            key_blob: key_blob.to_vec(),
        }))
    }
}

fn kmerr_to_keystore(e: kmr_common::Error) -> Error {
    // 把 TA 的错误折回 keystore 的编号：HAL 错误码按数值搬过去（两者枚举值一致），
    // 其他（CBOR/内存分配等）当 UNKNOWN。
    match e.kind() {
        kmr_common::ErrorKind::Hal(code, _) => Error::Km(ErrorCode(*code as i32)),
        _ => Error::Km(ErrorCode::UNKNOWN_ERROR),
    }
}

fn timestamp_token_to_wire(
    token: &crate::android::hardware::security::secureclock::TimeStampToken::TimeStampToken,
) -> kmr_wire::secureclock::TimeStampToken {
    kmr_wire::secureclock::TimeStampToken {
        challenge: token.challenge,
        timestamp: kmr_wire::secureclock::Timestamp {
            milliseconds: token.timestamp.milliSeconds,
        },
        mac: token.mac.clone(),
    }
}

pub fn get_keymint_security_level(
    security_level: SecurityLevel,
) -> Result<kmr_wire::keymint::SecurityLevel> {
    match security_level {
        SecurityLevel::TRUSTED_ENVIRONMENT => {
            Ok(kmr_wire::keymint::SecurityLevel::TrustedEnvironment)
        }
        SecurityLevel::STRONGBOX => Ok(kmr_wire::keymint::SecurityLevel::Strongbox),
        _ => Err(anyhow::anyhow!(err!("Unknown security level"))),
    }
}

pub fn get_keymaster_security_level(
    security_level: kmr_wire::keymint::SecurityLevel,
) -> Result<SecurityLevel> {
    match security_level {
        kmr_wire::keymint::SecurityLevel::TrustedEnvironment => {
            Ok(SecurityLevel::TRUSTED_ENVIRONMENT)
        }
        kmr_wire::keymint::SecurityLevel::Strongbox => Ok(SecurityLevel::STRONGBOX),
        _ => Err(anyhow::anyhow!(err!("Unknown security level"))),
    }
}

#[derive(Clone, Copy)]
struct ResolvedHardwareProfile {
    version_number: i32,
    impl_name: &'static str,
    author_name: &'static str,
    unique_id: &'static str,
}

fn resolve_hardware_profile(security_level: SecurityLevel) -> ResolvedHardwareProfile {
    static TEE_PROFILE: OnceLock<ResolvedHardwareProfile> = OnceLock::new();
    static STRONGBOX_PROFILE: OnceLock<ResolvedHardwareProfile> = OnceLock::new();
    let build = || {
        let profile = crate::plat::keymint_profile::resolve_hardware_profile(security_level);
        ResolvedHardwareProfile {
            version_number: profile.version_number,
            impl_name: Box::leak(profile.impl_name.into_boxed_str()),
            author_name: Box::leak(profile.author_name.into_boxed_str()),
            unique_id: Box::leak(profile.unique_id.into_boxed_str()),
        }
    };

    match security_level {
        SecurityLevel::TRUSTED_ENVIRONMENT => *TEE_PROFILE.get_or_init(build),
        SecurityLevel::STRONGBOX => *STRONGBOX_PROFILE.get_or_init(build),
        _ => build(),
    }
}

fn bootstrap_auth_token_hmac(ta: &mut KeyMintTa, crypto: &CryptoConfig) -> Result<()> {
    if let Some(key) = crypto.auth_token_hmac_key {
        ta.set_device_hmac_key(&key)
            .map_err(|error| anyhow::anyhow!("{error:?}"))
            .context(err!("Failed to configure auth-token HMAC key"))?;
        info!("initialized auth-token HMAC key from configured key material");
        return Ok(());
    }

    let params = kmr_wire::sharedsecret::SharedSecretParameters {
        seed: crypto.shared_secret_seed.to_vec(),
        nonce: crypto.shared_secret_nonce.to_vec(),
    };

    ta.set_shared_secret_params(params.clone())
        .map_err(|error| anyhow::anyhow!("{error:?}"))
        .context(err!("Failed to configure shared secret parameters"))?;

    let req = PerformOpReq::SharedSecretComputeSharedSecret(ComputeSharedSecretRequest {
        params: vec![params],
    });
    let resp = ta.process_req(req);
    if resp.error_code != 0 {
        return Err(Error::Km(ErrorCode::UNKNOWN_ERROR))
            .context(err!("Failed to bootstrap auth-token HMAC key"));
    }
    match resp.rsp {
        Some(PerformOpRsp::SharedSecretComputeSharedSecret(rsp)) if rsp.ret.len() == 32 => {
            info!("initialized auth-token HMAC key from configured shared-secret parameters");
            Ok(())
        }
        _ => Err(Error::Km(ErrorCode::UNKNOWN_ERROR))
            .context(err!("Unexpected shared-secret bootstrap response")),
    }
}

fn init_keymint_ta(security_level: SecurityLevel, config: &Config) -> Result<KeyMintTa> {
    let security_level = get_keymint_security_level(security_level)?;
    let profile = resolve_hardware_profile(get_keymaster_security_level(security_level)?);

    let hw_info = HardwareInfo {
        version_number: profile.version_number,
        security_level,
        impl_name: profile.impl_name,
        author_name: profile.author_name,
        unique_id: profile.unique_id,
    };

    let rpc_info_v3 = RpcInfoV3 {
        author_name: profile.author_name,
        unique_id: profile.unique_id,
        fused: false,
        supported_num_of_keys_in_csr: MINIMUM_SUPPORTED_KEYS_IN_CSR,
    };

    let mut rng = OmmegaRng;

    let sdd_mgr: Option<Box<dyn kmr_common::keyblob::SecureDeletionSecretManager>> =
        match sdd::HostSddManager::new(&mut rng) {
            Result::Ok(v) => Some(Box::new(v)),
            Err(e) => {
                error!("failed to initialize secure deletion data manager: {:?}", e);
                None
            }
        };

    let clock = clock::StdClock;
    let rsa = OmmegaRsa::default();
    let ec = OmmegaEc::default();
    let hkdf: Box<dyn kmr_common::crypto::Hkdf> = Box::new(OmmegaHmac);
    let imp = kmr_common::crypto::Implementation {
        rng: Box::new(rng),
        clock: Some(Box::new(clock)),
        compare: Box::new(kmr_crypto_ommega::eq::OmmegaEq),
        aes: Box::new(kmr_crypto_ommega::aes::OmmegaAes),
        des: Box::new(kmr_crypto_ommega::des::OmmegaDes),
        hmac: Box::new(OmmegaHmac),
        rsa: Box::new(rsa),
        ec: Box::new(ec),
        ckdf: Box::new(kmr_crypto_ommega::aes_cmac::OmmegaAesCmac),
        hkdf,
        sha256: Box::new(kmr_crypto_ommega::sha256::OmmegaSha256),
        mldsa: Box::new(kmr_crypto_ommega::mldsa::OmmegaMlDsa),
    };

    let keys: Box<dyn kmr_ta::device::RetrieveKeyMaterial> = Box::new(soft::Keys::new(
        config.crypto.root_kek_seed,
        config.crypto.kak_seed,
    ));
    let rpc: Box<dyn kmr_ta::device::RetrieveRpcArtifacts> = Box::new(soft::RpcArtifacts::new(
        soft::Derive::default(),
        CsrSigningAlgorithm::EdDSA,
    ));

    // Remote backend. Both the TEE and STRONGBOX security levels route
    // attestation the same way (three-end consistent): through the relay
    // (`RemoteRelayBackend`) when `[remote].enabled` is set, otherwise through
    // the local software keybox (`sign_info` above). The requesting security
    // level is forwarded to the relay (`attestation_security_level`) so the
    // minted chain is tagged TEE vs StrongBox correctly. Local minting picks the
    // StrongBox keybox file when one is configured for this level. STRONGBOX is
    // not routed through a dedicated backend — driving the real `/strongbox` HAL
    // from the keystore context failed on devices where that HAL is declared
    // but not servable, so it is not wired in.
    let remote: Option<Box<dyn kmr_ta::device::RemoteBackend>> = {
        if config.remote.enabled {
            log::info!("remote TEE relay backend enabled");
        }
        Some(Box::new(crate::remote::RemoteRelayBackend))
    };

    let dev = kmr_ta::device::Implementation {
        keys,
        sign_info: Some(Box::new(crate::keybox::KeyboxManager {
            strongbox: security_level == kmr_wire::keymint::SecurityLevel::Strongbox,
        })),
        remote,
        // HAL populates attestation IDs from properties.
        attest_ids: Some(Box::new(crate::att_mgr::AttestationIdMgr {})),
        sdd_mgr,
        // `BOOTLOADER_ONLY` keys not supported.
        bootloader: Box::new(kmr_ta::device::BootloaderDone),
        // `STORAGE_KEY` keys not supported.
        sk_wrapper: None,
        // `TRUSTED_USER_PRESENCE_REQUIRED` keys not supported
        tup: Box::new(kmr_ta::device::TrustedPresenceUnsupported),
        // No support for converting previous implementation's keyblobs.
        legacy_key: None,
        rpc,
    };

    let allowed_aidl_versions = match profile.version_number {
        100 => vec![KeyMintHalVersion::V1],
        200 => vec![KeyMintHalVersion::V2],
        300 => vec![KeyMintHalVersion::V3],
        400 => vec![KeyMintHalVersion::V4],
        500 => vec![KeyMintHalVersion::V5],
        _ => Vec::new(),
    };

    let mut ta = KeyMintTa::new_allowing_versions(
        hw_info,
        RpcInfo::V3(rpc_info_v3),
        imp,
        dev,
        allowed_aidl_versions,
    );
    // PIF only rewrites the certificate extension; the TA's real HAL/boot
    // patch levels stay untouched for key characteristics and upgrade checks.
    ta.set_attestation_patchlevels(pif_attestation_patchlevels());
    bootstrap_auth_token_hmac(&mut ta, &config.crypto)?;

    let hal_info = populate_hal_info_from(
        &config.trust.os_version.to_string(),
        &config.trust.os_patchlevel,
        &config.trust.vendor_patchlevel,
    )
    .map_err(anyhow::Error::msg)
    .context(err!("Failed to populate HAL patch levels"))?;
    let boot_patchlevel = extract_boot_patchlevel(&config.trust.boot_patchlevel)
        .map_err(anyhow::Error::msg)
        .context(err!("Failed to parse boot patch level"))?;

    let (vb_key, vb_hash, device_locked, verified_boot_state) =
        crate::plat::vbmeta::runtime_root_of_trust();
    let resp = ta.process_req(PerformOpReq::SetBootInfo(kmr_wire::SetBootInfoRequest {
        verified_boot_state: verified_boot_state as i32,
        verified_boot_hash: vb_hash.to_vec(),
        verified_boot_key: vb_key.to_vec(),
        device_boot_locked: device_locked,
        boot_patchlevel,
    }));
    if resp.error_code != 0 {
        return Err(Error::Km(ErrorCode::UNKNOWN_ERROR)).context(err!("Failed to set boot info"));
    }

    let resp = ta.process_req(PerformOpReq::SetHalInfo(hal_info));
    if resp.error_code != 0 {
        return Err(Error::Km(ErrorCode::UNKNOWN_ERROR)).context(err!("Failed to set HAL info"));
    }

    let resp = ta.process_req(PerformOpReq::SetHalVersion(
        kmr_wire::SetHalVersionRequest {
            aidl_version: profile.version_number as u32,
        },
    ));
    if resp.error_code != 0 {
        return Err(Error::Km(ErrorCode::UNKNOWN_ERROR)).context(err!("Failed to set HAL version"));
    }

    // MODULE_HASH（724）不在这里下发：开机早期 APEX 往往还没全部激活，读到的列表
    // 是残缺的（实测只 4 个）。改由 `KeyMintWrapper::ensure_module_hash` 在出证/导入
    // 前懒加载并下发给 TA（解析失败就下次再试）；V3 设备在那里按版本跳过。

    // 早期启动已经结束：这个进程里一确认过就补发一次，不管当时包装器建没建。
    if EARLY_BOOT_ENDED.load(Ordering::Acquire)
        || crate::keymaster::maintenance::early_boot_ended_known()
    {
        let resp = ta.process_req(PerformOpReq::DeviceEarlyBootEnded(EarlyBootEndedRequest {}));
        if resp.error_code != 0 {
            return Err(Error::Km(ErrorCode::UNKNOWN_ERROR))
                .context(err!("Failed to restore early-boot-ended state"));
        }
    }

    Ok(ta)
}

pub fn get_keymint_wrapper(security_level: SecurityLevel) -> Result<KeyMintWrapper> {
    KeyMintWrapper::new(security_level)
}

pub fn localize_auth_token_for_ommega(auth_token: &HardwareAuthToken) -> Result<HardwareAuthToken> {
    get_keymint_wrapper(SecurityLevel::TRUSTED_ENVIRONMENT)?.localize_auth_token(auth_token)
}

/// PIF patch levels used only inside generated attestation certificates.
///
/// Returns `None` when PIF is disabled so the TA keeps the device's real
/// `hal_info`/`boot_info` levels. The date is expanded by the same helper the
/// remote relay path uses (`remote::pif_patch_levels`), so local and remote
/// certificates agree on the PIF date.
fn pif_attestation_patchlevels_from(
    snapshot: &crate::pif_state::PifSnapshot,
) -> Option<(u32, u32, u32)> {
    if !snapshot.enabled {
        return None;
    }
    snapshot
        .security_patch
        .as_deref()
        .and_then(crate::remote::pif_patch_levels)
}

fn pif_attestation_patchlevels() -> Option<(u32, u32, u32)> {
    pif_attestation_patchlevels_from(&crate::pif_state::snapshot())
}

/// Apply/clear the certificate-only PIF patch override on live TA instances.
///
/// This deliberately leaves `hal_info`/`boot_info` alone: key characteristics,
/// upgrade checks and RKP keep the device's real patch levels.  `None` on
/// disable guarantees no PIF values survive in later certificates.
pub(crate) fn apply_attestation_patch_levels(levels: Option<(u32, u32, u32)>) -> Result<()> {
    let _lifecycle = KM_WRAPPER_LIFECYCLE
        .lock()
        .map_err(|_| anyhow!("keymint wrapper lifecycle lock poisoned"))?;
    if let Some(wrapper) = KM_WRAPPER_TEE.get() {
        wrapper
            .keymint
            .lock()
            .map_err(|_| anyhow!("TEE keymint lock poisoned"))?
            .set_attestation_patchlevels(levels);
    }
    if let Some(wrapper) = KM_WRAPPER_STRONGBOX.get() {
        wrapper
            .keymint
            .lock()
            .map_err(|_| anyhow!("StrongBox keymint lock poisoned"))?
            .set_attestation_patchlevels(levels);
    }
    Ok(())
}

/// 按当前 PIF 快照更新证书里的补丁级别（PIF 关闭时回到 HAL 启动时的值）。
///
/// 注意：现在证书的补丁级别统一跟 `patch.state`（见 `pif_state::refresh_and_apply`），
/// 这个函数只留给"PIF 开关变化、但 patch.state 还没来得及重算"的瞬间兜底。
/// 证书里的三处补丁级别：只认 `patch.state`（唯一真相），出证前现读。
///
/// 以前这条覆盖值是 PIF 快照算出来的，进程内缓存着；daemon 改了 patch.state 之后
/// 证书还写着上一份 PIF 的日期（zygisk 关掉也照样写），跟属性和链对不上。
fn attestation_patchlevels_from_state() -> Option<(u32, u32, u32)> {
    let levels = crate::patch_policy::read_state()?;
    fn yyyymm(date: &str) -> Option<u32> {
        let mut parts = date.trim().split('-');
        let year: u32 = parts.next()?.parse().ok()?;
        let month: u32 = parts.next()?.parse().ok()?;
        (1..=12).contains(&month).then_some(year * 100 + month)
    }
    fn yyyymmdd(date: &str) -> Option<u32> {
        let mut parts = date.trim().split('-');
        let year: u32 = parts.next()?.parse().ok()?;
        let month: u32 = parts.next()?.parse().ok()?;
        let day: u32 = parts.next()?.parse().ok()?;
        ((1..=12).contains(&month) && (1..=31).contains(&day))
            .then_some(year * 10000 + month * 100 + day)
    }
    // AOSP 的形状：os 是 YYYYMM，vendor / boot 是 YYYYMMDD（跟 remote::pif_patch_levels 一致）。
    Some((
        yyyymm(levels.os.as_deref()?)?,
        yyyymmdd(levels.vendor.as_deref()?)?,
        yyyymmdd(levels.boot.as_deref()?)?,
    ))
}

pub(crate) fn reapply_pif_attestation_patchlevels() -> Result<()> {
    apply_attestation_patch_levels(attestation_patchlevels_from_state())
}

/// 每次出证前把覆盖值刷成当前 `patch.state`：daemon 可能在任意时刻改过它。
pub(crate) fn refresh_attestation_patchlevels() {
    if let Err(error) = apply_attestation_patch_levels(attestation_patchlevels_from_state()) {
        log::warn!("refresh attestation patch levels failed: {error:#}");
    }
}

pub fn apply_runtime_config_update(
    candidate: Config,
    update_patchlevels: bool,
    security_patch_update: Option<(String, Option<String>)>,
) -> Result<bool> {
    let patchlevels = if update_patchlevels {
        let hal_info = populate_hal_info_from(
            &candidate.trust.os_version.to_string(),
            &candidate.trust.os_patchlevel,
            &candidate.trust.vendor_patchlevel,
        )
        .map_err(anyhow::Error::msg)
        .context(err!("Failed to populate HAL patch levels"))?;
        let boot_patchlevel = extract_boot_patchlevel(&candidate.trust.boot_patchlevel)
            .map_err(anyhow::Error::msg)
            .context(err!("Failed to parse boot patch level"))?;
        Some((
            hal_info.os_patchlevel,
            hal_info.vendor_patchlevel,
            boot_patchlevel,
        ))
    } else {
        None
    };
    let _lifecycle = KM_WRAPPER_LIFECYCLE
        .lock()
        .map_err(|_| anyhow!("keymint wrapper lifecycle lock poisoned"))?;
    let mut tee = if patchlevels.is_some() {
        KM_WRAPPER_TEE
            .get()
            .map(|wrapper| wrapper.keymint.lock().unwrap())
    } else {
        None
    };
    let mut strongbox = if patchlevels.is_some() {
        KM_WRAPPER_STRONGBOX
            .get()
            .map(|wrapper| wrapper.keymint.lock().unwrap())
    } else {
        None
    };
    if tee.as_ref().is_some_and(|live| !live.patchlevels_are_set()) {
        return Err(anyhow!("TEE patch levels are not initialized"));
    }
    if strongbox
        .as_ref()
        .is_some_and(|live| !live.patchlevels_are_set())
    {
        return Err(anyhow!("StrongBox patch levels are not initialized"));
    }
    let mut runtime = config()
        .write()
        .map_err(|_| anyhow!("config lock poisoned while applying config change"))?;
    if let Some((desired, previous)) = security_patch_update {
        crate::plat::vbmeta::write_runtime_security_patch(&desired, previous.as_deref())?;
    }
    if let Some((os_patchlevel, vendor_patchlevel, boot_patchlevel)) = patchlevels {
        if let Some(live) = tee.as_mut() {
            live.update_patchlevels(os_patchlevel, vendor_patchlevel, boot_patchlevel)
                .map_err(|error| anyhow!("{error:?}"))
                .context(err!("Failed to update TEE patch levels"))?;
        }
        if let Some(live) = strongbox.as_mut() {
            live.update_patchlevels(os_patchlevel, vendor_patchlevel, boot_patchlevel)
                .map_err(|error| anyhow!("{error:?}"))
                .context(err!("Failed to update StrongBox patch levels"))?;
        }
    }
    // Build the patch cache for the candidate while the config write lock is
    // held, then publish both together.  Readers take the config read lock and
    // then read the snapshot, so they can only ever observe the pair installed
    // under this write lock: the attestation path needs no generation check and
    // performs no file or property I/O.
    let next_generation = crate::config::generation() + 1;
    let pif_next = crate::pif_state::snapshot_for_config(&candidate, next_generation);
    *runtime = candidate;
    crate::config::note_config_published();
    Ok(crate::pif_state::install(pif_next))
}

pub fn clear_initialized_attestation_caches() {
    if let Some(wrapper) = KM_WRAPPER_TEE.get() {
        let keymint = KeyMintWrapper {
            security_level: SecurityLevel::TRUSTED_ENVIRONMENT,
            inner: wrapper.clone(),
        };
        keymint.clear_attestation_cache();
    }

    if let Some(wrapper) = KM_WRAPPER_STRONGBOX.get() {
        let keymint = KeyMintWrapper {
            security_level: SecurityLevel::STRONGBOX,
            inner: wrapper.clone(),
        };
        keymint.clear_attestation_cache();
    }
}

fn shared_keymint_wrapper_inner(security_level: SecurityLevel) -> Result<Arc<KeyMintWrapperInner>> {
    let wrapper = match security_level {
        SecurityLevel::STRONGBOX => &KM_WRAPPER_STRONGBOX,
        SecurityLevel::TRUSTED_ENVIRONMENT => &KM_WRAPPER_TEE,
        SecurityLevel::SOFTWARE => {
            return Err(Error::Km(ErrorCode::HARDWARE_TYPE_UNAVAILABLE))
                .context(err!("Software KeyMint not supported"))
        }
        _ => {
            return Err(Error::Km(ErrorCode::HARDWARE_TYPE_UNAVAILABLE))
                .context(err!("Unknown security level"))
        }
    };
    if let Some(wrapper) = wrapper.get() {
        return Ok(wrapper.clone());
    }
    let _lifecycle = KM_WRAPPER_LIFECYCLE
        .lock()
        .map_err(|_| anyhow!("keymint wrapper lifecycle lock poisoned"))?;
    let snapshot = config()
        .read()
        .map_err(|_| anyhow!("config lock poisoned while initializing keymint wrapper"))?
        .clone();
    once_lock_get_or_try_init(wrapper, || {
        Ok(Arc::new(KeyMintWrapperInner {
            keymint: Mutex::new(init_keymint_ta(security_level, &snapshot)?),
            module_hash_ready: AtomicBool::new(false),
        }))
    })
    .map(Arc::clone)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::android::hardware::security::keymint::{
        KeyParameterValue::KeyParameterValue, Tag::Tag,
    };

    fn param(tag: Tag, value: KeyParameterValue) -> KeyParameter {
        KeyParameter { tag, value }
    }

    #[test]
    fn hal_info_matches_aosp_encoding() {
        let tests = vec![
            (
                "12",
                "2021-02-02",
                "2022-03-04",
                SetHalInfoRequest {
                    os_version: 120000,
                    os_patchlevel: 202102,
                    vendor_patchlevel: 20220304,
                },
            ),
            (
                "12.5",
                "2021-02-02",
                "2022-03-04",
                SetHalInfoRequest {
                    os_version: 120500,
                    os_patchlevel: 202102,
                    vendor_patchlevel: 20220304,
                },
            ),
            (
                "12.5.7",
                "2021-02-02",
                "2022-03-04",
                SetHalInfoRequest {
                    os_version: 120507,
                    os_patchlevel: 202102,
                    vendor_patchlevel: 20220304,
                },
            ),
        ];
        for (os_version, os_patch, vendor_patch, want) in tests {
            let got = populate_hal_info_from(os_version, os_patch, vendor_patch).unwrap();
            assert_eq!(
                got, want,
                "Mismatch for input ({os_version}, {os_patch}, {vendor_patch})"
            );
        }
    }

    #[test]
    fn boot_patchlevel_accepts_wire_value_or_date() {
        assert_eq!(extract_boot_patchlevel("2025-06-05").unwrap(), 20250605);
        assert_eq!(extract_boot_patchlevel("20000000").unwrap(), 20000000);
        assert!(extract_boot_patchlevel("unavailable").is_err());
    }

    #[test]
    fn pif_attestation_patchlevels_only_apply_when_enabled() {
        let snapshot = |enabled: bool, patch: Option<&str>| crate::pif_state::PifSnapshot {
            enabled,
            security_patch: patch.map(str::to_string),
            patch_levels: crate::pif_state::PatchLevels::default(),
            generation: 0,
        };
        assert_eq!(
            pif_attestation_patchlevels_from(&snapshot(false, Some("2026-08-05"))),
            None
        );
        assert_eq!(
            pif_attestation_patchlevels_from(&snapshot(true, Some("2026-08-05"))),
            Some((202608, 20260805, 20260805))
        );
        assert_eq!(
            pif_attestation_patchlevels_from(&snapshot(true, None)),
            None
        );
    }

    /// The local TA and the remote relay must report the same three patch levels
    /// for the same PIF date, otherwise one certificate would contradict the
    /// other for the same device. Both now share `remote::pif_patch_levels`.
    #[test]
    fn pif_patch_levels_match_the_remote_relay_expansion() {
        let snapshot = crate::pif_state::PifSnapshot {
            enabled: true,
            security_patch: Some("2026-08-05".to_string()),
            patch_levels: crate::pif_state::PatchLevels::default(),
            generation: 0,
        };
        assert_eq!(
            pif_attestation_patchlevels_from(&snapshot),
            crate::remote::pif_patch_levels("2026-08-05")
        );
    }

    #[test]
    fn invalid_hal_info_matches_aosp_rejections() {
        let tests = vec![
            (
                "xx",
                "2021-02-02",
                "2022-03-04",
                "failed to match OS version",
            ),
            (
                "12.xx",
                "2021-02-02",
                "2022-03-04",
                "failed to match OS version",
            ),
            (
                "12.5.xx",
                "2021-02-02",
                "2022-03-04",
                "failed to match OS version",
            ),
            (
                "12",
                "20212-02-02",
                "2022-03-04",
                "failed to match patchlevel regex",
            ),
            (
                "12",
                "2021-xx-02",
                "2022-03-04",
                "failed to match patchlevel",
            ),
            ("12", "2021-13-02", "2022-03-04", "month out of range"),
            (
                "12",
                "2022-03-04",
                "2021-xx-02",
                "failed to match patchlevel",
            ),
            ("12", "2022-03-04", "2021-13-02", "month out of range"),
            ("12", "2022-03-04", "2021-03-32", "day out of range"),
        ];
        for (os_version, os_patch, vendor_patch, want_err) in tests {
            let result = populate_hal_info_from(os_version, os_patch, vendor_patch);
            assert!(result.is_err());
            let err = result.unwrap_err();
            assert!(
                err.contains(want_err),
                "Mismatch for input ({os_version}, {os_patch}, {vendor_patch}), got error '{err}', want '{want_err}'"
            );
        }
    }

    #[test]
    fn conversion_drops_tags_without_wire_variants() {
        let params = vec![
            param(
                Tag::PURPOSE,
                KeyParameterValue::KeyPurpose(KeyPurpose::SIGN),
            ),
            param(Tag::ASSOCIATED_DATA, KeyParameterValue::Blob(vec![1])),
            param(Tag::CONFIRMATION_TOKEN, KeyParameterValue::Blob(vec![2])),
            param(
                Tag::HARDWARE_TYPE,
                KeyParameterValue::SecurityLevel(SecurityLevel::TRUSTED_ENVIRONMENT),
            ),
            param(Tag::UNIQUE_ID, KeyParameterValue::Blob(vec![3])),
            param(
                Tag::IDENTITY_CREDENTIAL_KEY,
                KeyParameterValue::BoolValue(true),
            ),
        ];

        assert_eq!(
            key_parameters_to_km(&params, KeyMintDevice::KEY_MINT_V5).unwrap(),
            vec![KeyParam::Purpose(kmr_wire::keymint::KeyPurpose::Sign)]
        );
    }

    #[test]
    fn conversion_keeps_malformed_supported_params_rejected() {
        assert!(matches!(
            key_parameters_to_km(
                &[param(Tag::USER_AUTH_TYPE, KeyParameterValue::Integer(2))],
                KeyMintDevice::KEY_MINT_V5
            ),
            Err(ValueNotRecognized::HardwareAuthenticatorType)
        ));
        assert_eq!(
            key_parameters_to_km(
                &[param(
                    Tag::IDENTITY_CREDENTIAL_KEY,
                    KeyParameterValue::BoolValue(false),
                )],
                KeyMintDevice::KEY_MINT_V5
            )
            .unwrap(),
            vec![]
        );
    }

    fn test_crypto() -> kmr_common::crypto::Implementation {
        kmr_common::crypto::Implementation {
            rng: Box::new(OmmegaRng),
            clock: Some(Box::new(clock::StdClock)),
            compare: Box::new(kmr_crypto_ommega::eq::OmmegaEq),
            aes: Box::new(kmr_crypto_ommega::aes::OmmegaAes),
            des: Box::new(kmr_crypto_ommega::des::OmmegaDes),
            hmac: Box::new(OmmegaHmac),
            rsa: Box::new(OmmegaRsa::default()),
            ec: Box::new(OmmegaEc::default()),
            ckdf: Box::new(kmr_crypto_ommega::aes_cmac::OmmegaAesCmac),
            hkdf: Box::new(OmmegaHmac),
            sha256: Box::new(kmr_crypto_ommega::sha256::OmmegaSha256),
            mldsa: Box::new(kmr_crypto_ommega::mldsa::OmmegaMlDsa),
        }
    }

    fn test_ta() -> KeyMintTa {
        let hw_info = HardwareInfo {
            version_number: KeyMintDevice::KEY_MINT_V5,
            security_level: kmr_wire::keymint::SecurityLevel::TrustedEnvironment,
            impl_name: "test",
            author_name: "test",
            unique_id: "test",
        };
        let rpc_info = RpcInfoV3 {
            author_name: "test",
            unique_id: "test",
            fused: false,
            supported_num_of_keys_in_csr: MINIMUM_SUPPORTED_KEYS_IN_CSR,
        };
        let dev = kmr_ta::device::Implementation {
            keys: Box::new(soft::Keys::new([0; 32], [1; 32])),
            sign_info: None,
            remote: None,
            attest_ids: None,
            sdd_mgr: None,
            bootloader: Box::new(kmr_ta::device::BootloaderDone),
            sk_wrapper: None,
            tup: Box::new(kmr_ta::device::TrustedPresenceUnsupported),
            legacy_key: None,
            rpc: Box::new(kmr_ta::device::NoOpRetrieveRpcArtifacts),
        };

        KeyMintTa::new_allowing_versions(
            hw_info,
            RpcInfo::V3(rpc_info),
            test_crypto(),
            dev,
            vec![KeyMintHalVersion::V5],
        )
    }

    fn set_boot_info(ta: &mut KeyMintTa) -> i32 {
        ta.process_req(PerformOpReq::SetBootInfo(kmr_wire::SetBootInfoRequest {
            verified_boot_state: 0,
            verified_boot_hash: vec![0; 32],
            verified_boot_key: vec![0; 32],
            device_boot_locked: true,
            boot_patchlevel: 20250605,
        }))
        .error_code
    }

    #[test]
    fn keymint_ta_early_boot_ended_rejects_late_boot_info() {
        let mut ta = test_ta();
        assert_eq!(set_boot_info(&mut ta), 0);

        let resp = ta.process_req(PerformOpReq::DeviceEarlyBootEnded(EarlyBootEndedRequest {}));
        assert_eq!(resp.error_code, 0);

        assert_eq!(set_boot_info(&mut ta), ErrorCode::EARLY_BOOT_ENDED.0);
    }

    fn configured_test_ta() -> KeyMintTa {
        let mut ta = test_ta();
        assert_eq!(set_boot_info(&mut ta), 0);
        assert_eq!(
            ta.process_req(PerformOpReq::SetHalInfo(SetHalInfoRequest {
                os_version: 160000,
                os_patchlevel: 202506,
                vendor_patchlevel: 20250605,
            }))
            .error_code,
            0
        );
        ta
    }

    #[test]
    fn rate_limit_is_enforced_after_ta_restart() {
        use kmr_wire::keymint::{Algorithm, Digest, KeyPurpose};

        for legacy_limit in [None, Some(30)] {
            let mut ta = configured_test_ta();
            let mut key_params = vec![
                KeyParam::Purpose(KeyPurpose::Sign),
                KeyParam::Algorithm(Algorithm::Hmac),
                KeyParam::KeySize(KeySizeInBits(256)),
                KeyParam::Digest(Digest::Sha256),
                KeyParam::MinMacLength(128),
                KeyParam::NoAuthRequired,
            ];
            if legacy_limit.is_none() {
                key_params.push(KeyParam::MinSecondsBetweenOps(30));
            }
            let generated = ta.process_req(PerformOpReq::DeviceGenerateKey(GenerateKeyRequest {
                key_params,
                attestation_key: None,
            }));
            let Some(PerformOpRsp::DeviceGenerateKey(generated)) = generated.rsp else {
                panic!("key generation failed: {}", generated.error_code);
            };
            drop(ta);
            let mut restarted = configured_test_ta();
            let begin_params = vec![KeyParam::Digest(Digest::Sha256), KeyParam::MacLength(128)];
            assert!(restarted
                .begin_operation(
                    KeyPurpose::Sign,
                    &generated.ret.key_blob,
                    begin_params.clone(),
                    None,
                    legacy_limit
                )
                .is_ok());
            let second = restarted.begin_operation(
                KeyPurpose::Sign,
                &generated.ret.key_blob,
                begin_params,
                None,
                legacy_limit,
            );
            assert!(matches!(
                second.map_err(kmerr_to_keystore),
                Err(Error::Km(ErrorCode::KEY_RATE_LIMIT_EXCEEDED))
            ));
        }
    }

    #[test]
    fn patchlevel_update_preserves_operations_and_use_counts() {
        let mut ta = configured_test_ta();

        let generated = ta.process_req(PerformOpReq::DeviceGenerateKey(GenerateKeyRequest {
            key_params: vec![
                KeyParam::Purpose(kmr_wire::keymint::KeyPurpose::Sign),
                KeyParam::Algorithm(kmr_wire::keymint::Algorithm::Hmac),
                KeyParam::KeySize(KeySizeInBits(256)),
                KeyParam::Digest(kmr_wire::keymint::Digest::Sha256),
                KeyParam::MinMacLength(128),
                KeyParam::NoAuthRequired,
                KeyParam::MaxUsesPerBoot(1),
            ],
            attestation_key: None,
        }));
        assert_eq!(generated.error_code, 0);
        let key_blob = match generated.rsp {
            Some(PerformOpRsp::DeviceGenerateKey(response)) => response.ret.key_blob,
            response => panic!("unexpected generate response: {response:?}"),
        };

        let begin = ta.process_req(PerformOpReq::DeviceBegin(BeginRequest {
            purpose: kmr_wire::keymint::KeyPurpose::Sign,
            key_blob: key_blob.clone(),
            params: vec![
                KeyParam::Digest(kmr_wire::keymint::Digest::Sha256),
                KeyParam::MacLength(128),
            ],
            auth_token: None,
        }));
        assert_eq!(begin.error_code, 0);
        let op_handle = match begin.rsp {
            Some(PerformOpRsp::DeviceBegin(response)) => response.ret.op_handle,
            response => panic!("unexpected begin response: {response:?}"),
        };

        ta.update_patchlevels(202507, 20250705, 20250705).unwrap();
        assert_eq!(
            ta.process_req(PerformOpReq::OperationFinish(FinishRequest {
                op_handle,
                input: Some(b"message".to_vec()),
                signature: None,
                auth_token: None,
                timestamp_token: None,
                confirmation_token: None,
            }))
            .error_code,
            0
        );
        ta.update_patchlevels(202506, 20250605, 20250605).unwrap();

        let second_begin = ta.process_req(PerformOpReq::DeviceBegin(BeginRequest {
            purpose: kmr_wire::keymint::KeyPurpose::Sign,
            key_blob,
            params: vec![
                KeyParam::Digest(kmr_wire::keymint::Digest::Sha256),
                KeyParam::MacLength(128),
            ],
            auth_token: None,
        }));
        assert_eq!(second_begin.error_code, ErrorCode::KEY_MAX_OPS_EXCEEDED.0);
    }
}
