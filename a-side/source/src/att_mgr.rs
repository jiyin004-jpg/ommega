use std::fs;
use std::sync::{Mutex, Once};
use std::time::{Duration, Instant};

use kmr_common::km_err;
use kmr_ta::device::RetrieveAttestationIds;
use kmr_wire::AttestationIdInfo;

use crate::config::config;

pub struct AttestationIdMgr;

struct CachedIds {
    /// The raw config values the cache was built from (the cache key).  The
    /// override switch is part of the key so toggling auto-fill invalidates it
    /// even when the three ID strings themselves are unchanged.
    config_imei: String,
    config_imei2: String,
    config_meid: String,
    override_telephony: bool,
    /// True once the effective IDs are final: config pins them, the daemon
    /// sidecar was present, or a standalone-HAL resolution filled them.
    telephony_present: bool,
    /// The resolver ran but the telephony Binder services were not registered
    /// yet (`Ok(None)`).  Only this case is worth retrying; a resolver that
    /// actually ran and left the fields empty has nothing left to discover.
    resolver_deferred: bool,
    last_attempt: Instant,
    ids: AttestationIdInfo,
}

static ATTESTATION_IDS: Mutex<Option<CachedIds>> = Mutex::new(None);
static STARTED: Once = Once::new();

/// While a sidecar is still missing, retry at most once per interval so a
/// device without telephony IDs does not read a file on every attestation.
///
/// There is deliberately no attempt cap: the daemon starts before telephony
/// registers its Binder services and can only write the sidecar tens of
/// seconds into boot.  Stopping after a fixed budget would leave the cache
/// empty until KeyMint restarts.
const RETRY_INTERVAL: Duration = Duration::from_secs(10);

/// 身份项按属性取。厂商给 attestation 单独准备了 `*_for_attestation` 时优先用它，
/// 没有这个属性（AOSP、大部分机型）就退回普通的那项。
fn identity_property(prop: &str) -> Option<Vec<u8>> {
    let read = |name: &str| -> Option<Vec<u8>> {
        rsproperties::get::<String>(name)
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .map(String::into_bytes)
    };
    read(&format!("{prop}_for_attestation")).or_else(|| read(prop))
}

/// 身份六项按当前属性取：伪装参数和远端身份改的就是这些属性，改了就认改后的值。
/// 启用内置 PIF 时，ID 认证里的品牌/设备/产品/制造商/型号跟随 profile，
/// 与注入给 GMS 的 Build 身份保持一致。
fn with_current_identity(mut ids: AttestationIdInfo) -> AttestationIdInfo {
    if let Ok(Some(loaded)) = crate::pif_profile::load() {
        if loaded.enabled() {
            let profile = &loaded.profile;
            ids.brand = profile.brand.as_bytes().to_vec();
            ids.device = profile.device.as_bytes().to_vec();
            ids.product = profile.product.as_bytes().to_vec();
            ids.manufacturer = profile.manufacturer.as_bytes().to_vec();
            ids.model = profile.model.as_bytes().to_vec();
            if let Some(serial) = identity_property("ro.serialno") {
                ids.serial = serial;
            }
            return ids;
        }
    }
    let current =
        |prop: &str, fallback: Vec<u8>| -> Vec<u8> { identity_property(prop).unwrap_or(fallback) };
    ids.brand = current("ro.product.brand", ids.brand);
    ids.device = current("ro.product.device", ids.device);
    ids.product = current("ro.product.name", ids.product);
    ids.serial = current("ro.serialno", ids.serial);
    ids.manufacturer = current("ro.product.manufacturer", ids.manufacturer);
    ids.model = current("ro.product.model", ids.model);
    ids
}

fn needs_resolution(device: &crate::config::DeviceProperty) -> bool {
    !device.override_telephony_properties
        && (device.imei.trim().is_empty()
            || device.imei2.trim().is_empty()
            || device.meid.trim().is_empty())
}

pub(crate) struct TelephonyIds {
    pub(crate) imei: String,
    pub(crate) imei2: String,
    pub(crate) meid: String,
}

const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

fn read_boot_id() -> Option<String> {
    fs::read_to_string(BOOT_ID_PATH)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Read the daemon-owned telephony identity.  The file is 0600 keystore and is
/// written by the daemon's system-uid child.
///
/// IMEIs are stable for the life of the device, so the file is reused across
/// reboots; a `boot_id` left from an earlier boot does not invalidate it.  The
/// stored boot id is kept for diagnostics only.  Delete the file to force a
/// refresh.
pub(crate) fn load_telephony_ids() -> Option<TelephonyIds> {
    let text = fs::read_to_string(crate::consts::TELEPHONY_IDS).ok()?;
    let mut file_boot_id = String::new();
    let mut source = String::new();
    let mut imei = String::new();
    let mut imei2 = String::new();
    let mut meid = String::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "boot_id" => file_boot_id = value.to_string(),
            "source" => source = value.to_string(),
            "imei" => imei = value.to_string(),
            "imei2" => imei2 = value.to_string(),
            "meid" => meid = value.to_string(),
            _ => {}
        }
    }
    if source != "telephony" || (imei.is_empty() && imei2.is_empty() && meid.is_empty()) {
        return None;
    }
    if let Some(current_boot_id) = read_boot_id().filter(|current| current != &file_boot_id) {
        log::debug!(
            "telephony_ids written on boot {file_boot_id}, current boot {current_boot_id}; reusing"
        );
    }
    Some(TelephonyIds { imei, imei2, meid })
}

/// Build a cache entry from the live config and the daemon sidecar.  File reads
/// happen here only; the cache-hit path in `get_ids` stays in memory.
fn build_snapshot(
    allow_resolver: bool,
    telephony: Option<TelephonyIds>,
) -> Result<CachedIds, kmr_common::Error> {
    let mut device = {
        let guard = config()
            .read()
            .map_err(|_| km_err!(UnknownError, "config lock poisoned"))?;
        guard.device.clone()
    };
    let override_telephony = device.override_telephony_properties;
    let (config_imei, config_imei2, config_meid) = (
        device.imei.clone(),
        device.imei2.clone(),
        device.meid.clone(),
    );

    // Values already present in config.toml win over the daemon sidecar.
    let sidecar_present = telephony.is_some();
    let mut telephony_used = false;
    if needs_resolution(&device) {
        if let Some(ids) = telephony {
            if device.imei.trim().is_empty() {
                device.imei = ids.imei;
                telephony_used = true;
            }
            if device.imei2.trim().is_empty() {
                device.imei2 = ids.imei2;
                telephony_used = true;
            }
            if device.meid.trim().is_empty() {
                device.meid = ids.meid;
                telephony_used = true;
            }
        }
    }
    // Only the synchronous miss path may use the in-process resolver; there is
    // no periodic refresh.  A real standalone-HAL resolution is captured in the
    // cache so later calls stay in memory.
    let mut resolver_filled = false;
    let mut resolver_deferred = false;
    if allow_resolver && !telephony_used && needs_resolution(&device) {
        match crate::plat::device_ids::resolve_runtime_device_ids() {
            Ok(Some(resolved)) => {
                resolver_filled = !resolved.imei.trim().is_empty()
                    || !resolved.imei2.trim().is_empty()
                    || !resolved.meid.trim().is_empty();
                device = resolved;
            }
            Ok(None) => resolver_deferred = true,
            Err(error) => log::warn!("failed to resolve runtime attestation IDs: {error:#}"),
        }
    }

    // Final once the config itself pins every ID, the sidecar was present, or a
    // standalone-HAL resolution filled real values.  A missing sidecar in the
    // in-process layout stays non-final so a later attestation retries it.
    let telephony_present = sidecar_present || !needs_resolution(&device) || resolver_filled;

    let ids = AttestationIdInfo {
        brand: device.brand.into_bytes(),
        device: device.device.into_bytes(),
        product: device.product.into_bytes(),
        serial: device.serial.into_bytes(),
        imei: device.imei.into_bytes(),
        imei2: device.imei2.into_bytes(),
        meid: device.meid.into_bytes(),
        manufacturer: device.manufacturer.into_bytes(),
        model: device.model.into_bytes(),
    };
    Ok(CachedIds {
        config_imei,
        config_imei2,
        config_meid,
        override_telephony,
        telephony_present,
        resolver_deferred,
        last_attempt: Instant::now(),
        ids,
    })
}

/// One-shot prewarm (idempotent): read the sidecar/config once at startup so
/// the first ID attestation does not have to.  No periodic refresh — IMEIs are
/// stable and the sidecar is reused across boots until it is deleted.
pub fn start() {
    STARTED.call_once(|| match build_snapshot(true, load_telephony_ids()) {
        Ok(snapshot) => {
            if let Ok(mut cached) = ATTESTATION_IDS.lock() {
                *cached = Some(snapshot);
            }
        }
        Err(error) => log::warn!("telephony ID cache prewarm failed: {error:?}"),
    });
}

impl RetrieveAttestationIds for AttestationIdMgr {
    fn get(&self) -> Result<AttestationIdInfo, kmr_common::Error> {
        self.get_ids()?
            .ok_or_else(|| km_err!(CannotAttestIds, "attestation ID info not available"))
    }

    fn get_ids(&self) -> Result<Option<AttestationIdInfo>, kmr_common::Error> {
        let mut cached = ATTESTATION_IDS
            .lock()
            .map_err(|_| km_err!(UnknownError, "attestation ID cache lock poisoned"))?;

        let (config_imei, config_imei2, config_meid, override_telephony) = {
            let guard = config()
                .read()
                .map_err(|_| km_err!(UnknownError, "config lock poisoned"))?;
            let device = &guard.device;
            (
                device.imei.clone(),
                device.imei2.clone(),
                device.meid.clone(),
                device.override_telephony_properties,
            )
        };

        // A sidecar-missing retry re-reads the file; it re-runs the resolver
        // only when the previous attempt was deferred because the telephony
        // Binder services were not registered yet.  That keeps an absent
        // sidecar cheap forever while preserving the "services not ready"
        // retry contract.
        let mut allow_resolver = true;
        if let Some(cached) = cached.as_ref() {
            let same_key = cached.override_telephony == override_telephony
                && cached.config_imei == config_imei
                && cached.config_imei2 == config_imei2
                && cached.config_meid == config_meid;
            if same_key {
                if cached.telephony_present {
                    return Ok(Some(with_current_identity(cached.ids.clone())));
                }
                // The sidecar is still missing: retry at most once per
                // interval; between attempts return the cached values without
                // touching the filesystem.  Keep retrying past the daemon's
                // boot-time seed so a late sidecar is still picked up.
                if cached.last_attempt.elapsed() < RETRY_INTERVAL {
                    return Ok(Some(with_current_identity(cached.ids.clone())));
                }
                allow_resolver = cached.resolver_deferred;
            }
        }

        // Key changed (config or the auto-fill switch) or a retry is due:
        // rebuild synchronously.  Once the sidecar is present, later
        // attestations stay on the in-memory path.
        let telephony = load_telephony_ids();
        let snapshot = build_snapshot(allow_resolver, telephony)?;
        let ids = with_current_identity(snapshot.ids.clone());
        *cached = Some(snapshot);
        Ok(Some(ids))
    }

    fn destroy_all(&mut self) -> Result<(), kmr_common::Error> {
        // ignore this
        Ok(())
    }
}
