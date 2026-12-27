use std::{
    ffi::{CStr, CString},
    fs,
    io::{Read, Write},
    ptr,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicPtr, Ordering},
    },
    time::Duration,
};
// `align_of`/`size_of` are only read by the aarch64 instruction decoder.
#[cfg(target_arch = "aarch64")]
use std::mem::{align_of, size_of};

use jni::{
    JNIEnv,
    objects::{JObject, JString, JValue},
};
use pif_common::{BuildClass, MAX_PROFILE_BYTES, PifDateProfile, PifProfile};
use zygisk_api::{
    ZygiskModule,
    api::{
        V4, ZygiskApi,
        v4::{AppSpecializeArgs, ZygiskOption},
    },
};

use libc::{c_char, c_void};

mod attest_roots;
#[cfg(target_arch = "aarch64")]
mod property_area;

const PROFILE_PATH: &str = "/data/misc/keystore/ommega/data/pif_fingerprint.json";
const DATE_PROFILE_PATH: &str = "/data/misc/keystore/ommega/data/pif_date.json";
const NATIVE_PATCH_PATH: &str = "/data/misc/keystore/ommega/data/native_patch.props";
const GMS_PROCESS: &str = "com.google.android.gms.unstable";
const GMS_PACKAGE: &str = "com.google.android.gms";
const VENDING_PROCESS: &str = "com.android.vending";
const VENDING_PACKAGE: &str = "com.android.vending";
/// 受信根证书数组的作用范围：GMS 整包（含点子进程）、Play 商店、我们自己的测试包。
const RES_CERT_PACKAGES: [&str; 3] = [GMS_PACKAGE, VENDING_PACKAGE, "dev.ommega.resprobe"];
/// 设备上真正在用的 keybox（面板/服务端换过 keybox 就是这一份），companion 以
/// root 身份读它；模块目录里那两个只是随包的模板。
const KEYBOX_DIR: &str = "/data/misc/keystore/ommega";
const KEYBOX_FILES: [&str; 2] = ["keybox_tee.xml", "keybox_strongbox.xml"];
/// 守护进程每发一条链就会覆盖这份文件。
const SERVED_CHAIN_PATH: &str = "/data/misc/keystore/ommega/data/served_chain.pem";
const MAX_CERTS_BYTES: usize = 32 * 1024;
const CERT_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const CERT_END: &str = "-----END CERTIFICATE-----";
const IPC_TIMEOUT: Duration = Duration::from_secs(2);
const PROPERTY_READ_SYMBOL: &CStr = c"__system_property_read_callback";
const PROPERTY_FIND_SYMBOL: &CStr = c"__system_property_find";
const PROPERTY_GET_SYMBOL: &CStr = c"__system_property_get";
const PROPERTY_READ_LEGACY_SYMBOL: &CStr = c"__system_property_read";
const PROPERTY_VALUE_MAX: usize = 92;
// AOSP prop_info's legacy value for read-only properties that exceed PROP_VALUE_MAX.
const LONG_LEGACY_ERROR: &CStr = c"Must use __system_property_read_callback() to read";
const BOARD_FIRST_API_LEVEL: &CStr = c"32";
// The inline property-callback patch decodes and rewrites AArch64 instructions,
// so its constants and helper state only exist on aarch64.  Other ABIs fall
// back to PLT hooks (see `install_inline_property_hook`).
#[cfg(target_arch = "aarch64")]
const MAX_CALLBACK_WRAPPER_INSTRUCTIONS: usize = 16;
#[cfg(target_arch = "aarch64")]
const INLINE_PATCH_BYTES: usize = 24;
#[cfg(target_arch = "aarch64")]
const MAX_DISPATCH_SPAN: usize = 32 * 1024 * 1024;

// The bionic callback API is intentionally kept private here.  The type is
// ABI-compatible with prop_info*, while avoiding a dependency on bionic's
// private struct definition.
type PropertyCallback = unsafe extern "C" fn(
    cookie: *mut c_void,
    name: *const c_char,
    value: *const c_char,
    serial: u32,
);
type PropertyReadCallbackApi = unsafe extern "C" fn(
    property: *const c_void,
    callback: Option<PropertyCallback>,
    cookie: *mut c_void,
);
type PropertyFind = unsafe extern "C" fn(name: *const c_char) -> *const c_void;
type PropertyGet = unsafe extern "C" fn(*const c_char, *mut c_char) -> libc::c_int;
type PropertyReadLegacy = unsafe extern "C" fn(
    property: *const c_void,
    name: *mut c_char,
    value: *mut c_char,
) -> libc::c_int;
// Only `property_read_inline_hook` (aarch64) calls through this private ABI.
#[cfg(target_arch = "aarch64")]
type SystemPropertiesReadCallback = unsafe extern "C" fn(
    system_properties: *const c_void,
    property: *const c_void,
    callback: Option<PropertyCallback>,
    cookie: *mut c_void,
);

static ORIGINAL_PLT_PROPERTY_READ: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static ORIGINAL_PLT_PROPERTY_GET: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static ORIGINAL_PLT_PROPERTY_READ_LEGACY: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
// Populated and consumed only by the aarch64 inline hook.
#[cfg(target_arch = "aarch64")]
static SYSTEM_PROPERTIES_INSTANCE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
#[cfg(target_arch = "aarch64")]
static SYSTEM_PROPERTIES_READ_CALLBACK: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static PROPERTY_SPOOF: OnceLock<PropertyValues> = OnceLock::new();
#[cfg(target_arch = "aarch64")]
static INLINE_PROPERTY_READ_HOOKED: OnceLock<()> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PifTarget {
    Gms,
    PlayStore,
}

impl PifTarget {
    fn spoof_build(self, profile: &PifProfile) -> bool {
        match self {
            Self::Gms => profile.spoof_build,
            Self::PlayStore => profile.spoof_vending_build,
        }
    }

    fn spoof_props(self, profile: &PifProfile) -> bool {
        self == Self::Gms && profile.spoof_props
    }

    fn build_fields(
        self,
        profile: &PifProfile,
    ) -> impl Iterator<Item = (&'static str, &str, BuildClass)> {
        profile
            .build_fields()
            .into_iter()
            .filter(move |_| self.spoof_build(profile))
    }
}

enum PendingSpoof {
    Profile {
        profile: Box<PifProfile>,
        target: PifTarget,
    },
    Date {
        date: PifDateProfile,
    },
    Native {
        patch: NativePatch,
    },
}

struct NativePatch {
    os_patch: String,
    vendor_patch: String,
    boot_patch: String,
    bootimage_date: Option<String>,
    bootimage_date_utc: Option<String>,
}

impl NativePatch {
    fn parse(contents: &[u8]) -> Result<Self, String> {
        let text = std::str::from_utf8(contents)
            .map_err(|_| "native patch record is not UTF-8".to_string())?;
        let mut os_patch = None;
        let mut vendor_patch = None;
        let mut boot_patch = None;
        let mut bootimage_date = None;
        let mut bootimage_date_utc = None;
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            match key.trim() {
                "os" => os_patch = Some(value.to_string()),
                "vendor" => vendor_patch = Some(value.to_string()),
                "boot" => boot_patch = Some(value.to_string()),
                "date" => bootimage_date = Some(value.to_string()),
                "utc" => bootimage_date_utc = Some(value.to_string()),
                _ => {}
            }
        }
        Ok(Self {
            os_patch: os_patch.ok_or("native patch record has no os patch")?,
            vendor_patch: vendor_patch.ok_or("native patch record has no vendor patch")?,
            boot_patch: boot_patch.ok_or("native patch record has no boot patch")?,
            bootimage_date,
            bootimage_date_utc,
        })
    }
}

#[derive(Default)]
struct PifSpoofModule {
    pending: Mutex<Option<PendingSpoof>>,
}

impl ZygiskModule for PifSpoofModule {
    type Api = V4;

    fn pre_app_specialize<'a>(
        &self,
        mut api: ZygiskApi<'a, V4>,
        mut env: JNIEnv<'a>,
        args: &'a mut AppSpecializeArgs<'_>,
    ) {
        // 只处理普通 app 进程：zygote / webview_zygote / isolated 进程连 zygisk 的
        // 模块目录 fd 都不能碰（在 zygote 里取目录 fd 会让运行时直接 FatalError），
        // 更不该往里写 Build 字段。
        if !is_app_process(*args.uid) {
            api.set_option(ZygiskOption::DlCloseModuleLibrary);
            return;
        }
        let process = read_java_string(&mut env, args.nice_name);
        let data_dir = read_java_string(&mut env, args.app_data_dir);
        let pif_target = target_process(process.as_deref(), data_dir.as_deref());
        let cert_target = res_cert_target(process.as_deref(), data_dir.as_deref());
        // app 进程的 `Build.VERSION.SECURITY_PATCH` 是 zygote 开机时固化的，运行时
        // 改 ro 属性它不会跟着变。每个 app 进程都按当前属性改一次堆，这样面板切
        // PIF 之后新起的进程立刻读得到新值（GMS 那种目标进程随后还会按 profile 覆盖）。
        let flags = read_flags(&mut api);
        let native_pif_package = process.as_deref().is_some_and(|name| {
            process_in_package(name, GMS_PACKAGE) || process_in_package(name, VENDING_PACKAGE)
        });
        if flags.patch_sync && !native_pif_package {
            match sync_security_patch(&mut env) {
                Ok(true) => log_android("security patch synced to the live property"),
                Ok(false) => {}
                Err(error) => log_android(&format!("security patch sync skipped: {error}")),
            }
        }
        // 受信根证书数组：只给 RES_CERT_PACKAGES 那三个范围。装过 hook 的进程不能
        // 卸载荷，否则 ArtMethod 里的 data_ 会指向野地址（装完就不 DlClose）。
        let mut hook_installed = false;
        if cert_target.is_some() && flags.roots_array {
            hook_installed = install_attestation_roots(&mut api, &mut env);
        }

        if pif_target.is_none() && cert_target.is_none() {
            api.set_option(ZygiskOption::DlCloseModuleLibrary);
            return;
        }

        if pif_target.is_none() {
            let mut native_installed = false;
            if native_pif_package
                && let Some(patch) = load_native_patch(&mut api)
                && let Ok(mut current) = self.pending.lock()
            {
                let init = initialize_native_property_spoof(&patch);
                prepare_property_spoof(&mut api, init);
                *current = Some(PendingSpoof::Native { patch });
                native_installed = true;
            }
            if !hook_installed && !native_installed {
                api.set_option(ZygiskOption::DlCloseModuleLibrary);
            }
            return;
        }

        log_android(&format!(
            "PIF target selected: process={}, data_dir={}",
            process.as_deref().unwrap_or("<unknown>"),
            data_dir.as_deref().unwrap_or("<unknown>")
        ));

        let Some(target) = pif_target else {
            // 只要资源数组的进程，走到这里就够了。
            api.set_option(ZygiskOption::ForceDenylistUnmount);
            return;
        };

        let loaded = match api.with_companion(read_profile_from_companion) {
            Ok(Ok(profile)) => profile,
            Ok(Err(error)) => {
                log_android(&format!(
                    "PIF companion returned an invalid profile: {error}"
                ));
                None
            }
            Err(error) => {
                log_android(&format!("PIF companion connection failed: {error}"));
                None
            }
        };
        let pending = if let Some(profile) = loaded {
            if !target.spoof_build(&profile) && !target.spoof_props(&profile) {
                log_android("PIF spoofing is disabled for this process");
                if !hook_installed {
                    api.set_option(ZygiskOption::DlCloseModuleLibrary);
                }
                return;
            }
            if target.spoof_props(&profile) {
                let init = initialize_property_spoof(&profile);
                prepare_property_spoof(&mut api, init);
            }
            PendingSpoof::Profile {
                profile: Box::new(profile),
                target,
            }
        } else {
            let date = match api.with_companion(read_date_from_companion) {
                Ok(Ok(date)) => date,
                Ok(Err(error)) => {
                    log_android(&format!(
                        "PIF date companion returned an invalid profile: {error}"
                    ));
                    None
                }
                Err(error) => {
                    log_android(&format!("PIF date companion connection failed: {error}"));
                    None
                }
            };
            if let Some(date) = date {
                let init = initialize_date_property_spoof(&date);
                prepare_property_spoof(&mut api, init);
                PendingSpoof::Date { date }
            } else if let Some(patch) = load_native_patch(&mut api) {
                let init = initialize_native_property_spoof(&patch);
                prepare_property_spoof(&mut api, init);
                PendingSpoof::Native { patch }
            } else {
                log_android("PIF profile, date profile and native patch are unavailable");
                // 本进程的 ArtMethod 已经被我们改过，卸载荷会让 data_ 指向野地址。
                if !hook_installed {
                    api.set_option(ZygiskOption::DlCloseModuleLibrary);
                }
                return;
            }
        };
        api.set_option(ZygiskOption::ForceDenylistUnmount);
        if let Ok(mut current) = self.pending.lock() {
            *current = Some(pending);
        } else {
            log_android("PIF profile state lock is poisoned");
        }
    }

    fn post_app_specialize<'a>(
        &self,
        _api: ZygiskApi<'a, V4>,
        mut env: JNIEnv<'a>,
        _args: &'a AppSpecializeArgs<'a>,
    ) {
        let Some(pending) = self
            .pending
            .lock()
            .ok()
            .and_then(|mut current| current.take())
        else {
            return;
        };
        match pending {
            PendingSpoof::Profile { profile, target } => {
                if target.spoof_build(&profile) {
                    match apply_build_fields(&mut env, &profile, target) {
                        Ok(()) => log_android(match target {
                            PifTarget::Gms => {
                                "PIF GMS Build fields, TYPE flags and launch SDK readback verified"
                            }
                            PifTarget::PlayStore => {
                                "PIF Play Store Build fields and TYPE flags readback verified"
                            }
                        }),
                        Err(error) => {
                            log_android(&format!("failed to apply PIF Build fields: {error}"))
                        }
                    }
                } else if target.spoof_props(&profile) {
                    let value = profile_patch_value(&profile);
                    match set_security_patch(&mut env, &value) {
                        Ok(()) => log_android("PIF Build.VERSION.SECURITY_PATCH synced"),
                        Err(error) => log_android(&format!(
                            "failed to apply PIF Build.VERSION.SECURITY_PATCH: {error}"
                        )),
                    }
                }
            }
            PendingSpoof::Date { date } => {
                let value = PifDateProfile::day01(&date.os_patch);
                match set_security_patch(&mut env, &value) {
                    Ok(()) => log_android("PIF date Build.VERSION.SECURITY_PATCH synced"),
                    Err(error) => log_android(&format!(
                        "failed to apply PIF date Build.VERSION.SECURITY_PATCH: {error}"
                    )),
                }
            }
            PendingSpoof::Native { patch } => match set_security_patch(&mut env, &patch.os_patch) {
                Ok(()) => log_android("native Build.VERSION.SECURITY_PATCH preserved"),
                Err(error) => log_android(&format!(
                    "failed to preserve native Build.VERSION.SECURITY_PATCH: {error}"
                )),
            },
        }

        if PROPERTY_SPOOF.get().is_some() {
            log_property_probe();
        }
    }
}

/// 装资源数组 hook：证书由 companion 从设备在用的那两份 keybox 里取。
fn install_attestation_roots(api: &mut ZygiskApi<'_, V4>, env: &mut JNIEnv<'_>) -> bool {
    let certs = match api.with_companion(read_certs_from_companion) {
        Ok(Ok(Some(certs))) => certs,
        Ok(Ok(None)) => {
            log_android("attestation roots hook skipped: no certificates");
            return false;
        }
        Ok(Err(error)) => {
            log_android(&format!(
                "attestation roots hook skipped: certificate read failed: {error}"
            ));
            return false;
        }
        Err(error) => {
            log_android(&format!(
                "attestation roots hook skipped: companion failed: {error}"
            ));
            return false;
        }
    };
    match attest_roots::install(env, certs) {
        Ok(count) => {
            log_android(&format!(
                "attestation roots hook installed ({count} certificates appended to array/vendor_required_attestation_certificates)"
            ));
            true
        }
        Err(error) => {
            log_android(&format!("attestation roots hook unavailable: {error}"));
            false
        }
    }
}

struct ProfilePropertyValues {
    fingerprint: CString,
    manufacturer: CString,
    model: CString,
    brand: CString,
    product: CString,
    device: CString,
    release: CString,
    id: CString,
    incremental: CString,
    build_type: CString,
    tags: CString,
    security_patch: CString,
    api_level: CString,
}

struct DatePropertyValues {
    os_patch: CString,
    vendor_patch: CString,
    boot_patch: CString,
    bootimage_date: Option<CString>,
    bootimage_date_utc: Option<CString>,
}

enum PropertyValuesKind {
    Profile(Box<ProfilePropertyValues>),
    DateOnly(DatePropertyValues),
}

struct PropertyValues {
    kind: PropertyValuesKind,
}

impl PropertyValues {
    fn from_profile(profile: &PifProfile) -> Result<Self, String> {
        profile.validate()?;
        let patch_value = profile_patch_value(profile);
        Ok(Self {
            kind: PropertyValuesKind::Profile(Box::new(ProfilePropertyValues {
                fingerprint: property_string("fingerprint", &profile.fingerprint)?,
                manufacturer: property_string("manufacturer", &profile.manufacturer)?,
                model: property_string("model", &profile.model)?,
                brand: property_string("brand", &profile.brand)?,
                product: property_string("product", &profile.product)?,
                device: property_string("device", &profile.device)?,
                release: property_string("release", &profile.release)?,
                id: property_string("id", &profile.id)?,
                incremental: property_string("incremental", &profile.incremental)?,
                build_type: property_string("build_type", &profile.build_type)?,
                tags: property_string("tags", &profile.tags)?,
                // 默认按 profile 原值给（PIF 冒充的是那一台，2026-11-05 就返回 05）；
                // profile 里开了 patch_day01 才抹成当月 1 号。系统属性和证书不受影响。
                security_patch: property_string("security_patch", &patch_value)?,
                api_level: property_string("api_level", &profile.initial_sdk_int().to_string())?,
            })),
        })
    }

    fn from_date(date: &PifDateProfile) -> Result<Self, String> {
        date.validate()?;
        Ok(Self {
            kind: PropertyValuesKind::DateOnly(DatePropertyValues {
                os_patch: property_string("os_patch", &PifDateProfile::day01(&date.os_patch))?,
                vendor_patch: property_string(
                    "vendor_patch",
                    &PifDateProfile::day01(&date.vendor_patch),
                )?,
                boot_patch: property_string(
                    "boot_patch",
                    &PifDateProfile::day01(&date.boot_patch),
                )?,
                bootimage_date: None,
                bootimage_date_utc: None,
            }),
        })
    }

    fn from_native(patch: &NativePatch) -> Result<Self, String> {
        let optional = |name: &str, value: &Option<String>| {
            value
                .as_deref()
                .map(|value| property_string(name, value))
                .transpose()
        };
        Ok(Self {
            kind: PropertyValuesKind::DateOnly(DatePropertyValues {
                os_patch: property_string("os_patch", &patch.os_patch)?,
                vendor_patch: property_string("vendor_patch", &patch.vendor_patch)?,
                boot_patch: property_string("boot_patch", &patch.boot_patch)?,
                bootimage_date: optional("bootimage_date", &patch.bootimage_date)?,
                bootimage_date_utc: optional("bootimage_date_utc", &patch.bootimage_date_utc)?,
            }),
        })
    }

    fn full_profile(&self) -> bool {
        matches!(&self.kind, PropertyValuesKind::Profile(_))
    }

    fn value_for(&self, name: &[u8]) -> Option<&CStr> {
        match &self.kind {
            PropertyValuesKind::Profile(profile) => profile.value_for(name),
            PropertyValuesKind::DateOnly(date) => match name {
                b"ro.build.version.security_patch" => Some(date.os_patch.as_c_str()),
                b"ro.vendor.build.security_patch" => Some(date.vendor_patch.as_c_str()),
                b"ro.boot.build.security_patch"
                | b"ro.boot.image.build.security_patch"
                | b"ro.vendor.boot_security_patch" => Some(date.boot_patch.as_c_str()),
                b"ro.bootimage.build.date" => date.bootimage_date.as_deref(),
                b"ro.bootimage.build.date.utc" => date.bootimage_date_utc.as_deref(),
                _ => None,
            },
        }
    }
}

impl ProfilePropertyValues {
    fn value_for(&self, name: &[u8]) -> Option<&CStr> {
        if name.ends_with(b".build.fingerprint") {
            return Some(self.fingerprint.as_c_str());
        }
        if name == b"ro.board.first_api_level" {
            return Some(BOARD_FIRST_API_LEVEL);
        }
        if name == b"ro.product.first_api_level" {
            return Some(self.api_level.as_c_str());
        }
        if name.ends_with(b".build.id") {
            return Some(self.id.as_c_str());
        }
        if name.ends_with(b".security_patch") {
            return Some(self.security_patch.as_c_str());
        }
        if name.ends_with(b".build.version.release") {
            return Some(self.release.as_c_str());
        }
        if name.ends_with(b".build.version.incremental") {
            return Some(self.incremental.as_c_str());
        }
        if name.ends_with(b".build.type") {
            return Some(self.build_type.as_c_str());
        }
        if name.ends_with(b".build.tags") {
            return Some(self.tags.as_c_str());
        }
        if name.ends_with(b".build.product") {
            return Some(self.device.as_c_str());
        }
        if is_product_property(name, b"manufacturer") {
            return Some(self.manufacturer.as_c_str());
        }
        if is_product_property(name, b"model") {
            return Some(self.model.as_c_str());
        }
        if is_product_property(name, b"brand") {
            return Some(self.brand.as_c_str());
        }
        if is_product_property(name, b"name") {
            return Some(self.product.as_c_str());
        }
        if is_product_property(name, b"device") {
            return Some(self.device.as_c_str());
        }
        None
    }
}

fn profile_patch_value(profile: &PifProfile) -> String {
    if profile.patch_day01 {
        pif_common::first_of_month(&profile.security_patch)
    } else {
        profile.security_patch.clone()
    }
}

fn property_string(name: &str, value: &str) -> Result<CString, String> {
    CString::new(value).map_err(|_| format!("PIF {name} contains an embedded NUL"))
}

fn is_product_property(name: &[u8], field: &[u8]) -> bool {
    const PROPERTY_PREFIXES: &[&[u8]] = &[
        b"ro.product.",
        b"ro.product.system.",
        b"ro.product.system_ext.",
        b"ro.product.vendor.",
        b"ro.product.odm.",
        b"ro.product.product.",
        b"ro.system.product.",
        b"ro.system_ext.product.",
        b"ro.vendor.product.",
        b"ro.odm.product.",
    ];
    PROPERTY_PREFIXES.iter().any(|prefix| {
        // `*prefix` 而不是 `prefix`：后者会把泛型推成 `&[u8]`，那个 impl 是 nightly-only。
        let Some(rest) = name.strip_prefix(*prefix) else {
            return false;
        };
        // 分区级同一字段的 `for_attestation` 变体（Android 14+）也要跟着改：
        // 完整性校验会优先读它，漏了等于没改。
        rest == field
            || (rest.len() == field.len() + b"_for_attestation".len()
                && rest.starts_with(field)
                && &rest[field.len()..] == b"_for_attestation")
            // 营销名和 model 是一回事：只改 model 的话，真机型会从 marketname 漏出去。
            || (field == b"model" && rest == b"marketname")
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HookTarget {
    device: libc::dev_t,
    inode: libc::ino_t,
}

fn prepare_property_spoof(api: &mut ZygiskApi<'_, V4>, init: Result<(), String>) {
    if let Err(error) = init {
        log_android(&format!(
            "PIF property table initialization failed: {error}"
        ));
    }
    if PROPERTY_SPOOF.get().is_none() {
        return;
    }
    // Only the aarch64 private-property-area path assigns to this; on
    // other ABIs it stays `false` and the PLT/inline hooks below run.
    #[allow(unused_mut)]
    let mut private_properties = false;
    #[cfg(target_arch = "aarch64")]
    if let Some(values) = PROPERTY_SPOOF.get() {
        match property_area::install(values) {
            Ok(count) if count > 0 => {
                private_properties = true;
                log_android(&format!(
                    "PIF private property areas installed ({count} properties)"
                ));
            }
            Ok(_) => log_android("PIF private property areas matched no properties"),
            Err(error) => log_android(&format!(
                "PIF private property areas unavailable; using hooks: {error}"
            )),
        }
    }
    if !private_properties {
        // Zygisk only permits its API (including PLT registration) before
        // app specialization. Java fields are applied afterwards.
        match install_property_hook(api) {
            Ok(count) => log_android(&format!(
                "PIF native PLT hooks installed for {count} imported symbol(s)"
            )),
            Err(error) => log_android(&format!(
                "PIF native PLT hooks unavailable; continuing with inline/Java spoof: {error}"
            )),
        }
        // Cover native libraries loaded after specialization as well.
        match install_inline_property_hook() {
            Ok(bytes) if bytes > 0 => log_android(&format!(
                "PIF inline property callback hook installed ({bytes} bytes)"
            )),
            Ok(_) => log_android("PIF inline property callback hook already installed"),
            Err(error) => log_android(&format!(
                "PIF inline property callback hook unavailable: {error}"
            )),
        }
    }
}

fn install_property_hook(api: &mut ZygiskApi<'_, V4>) -> Result<usize, String> {
    let targets = read_hook_targets()?;
    if targets.is_empty() {
        return Err("no file-backed ELF mappings were found".to_string());
    }

    // LSPlt stores each `original` address and fills it during
    // `plt_hook_commit()`.  The backup slots therefore must remain allocated
    // until after the commit; stack locals inside the registration loop are
    // invalid at that point.  Pre-size the vectors and never mutate them
    // again, which keeps every element address stable for the whole call.
    let mut callback_backups = vec![ptr::null(); targets.len()];
    let mut get_backups = vec![ptr::null(); targets.len()];
    let mut legacy_backups = vec![ptr::null(); targets.len()];
    for (index, target) in targets.iter().enumerate() {
        unsafe {
            api.plt_hook_register(
                target.device,
                target.inode,
                PROPERTY_READ_SYMBOL,
                property_read_plt_hook as *const (),
                &mut callback_backups[index],
            );
        }

        unsafe {
            api.plt_hook_register(
                target.device,
                target.inode,
                PROPERTY_GET_SYMBOL,
                property_get_plt_hook as *const (),
                &mut get_backups[index],
            );
        }

        unsafe {
            api.plt_hook_register(
                target.device,
                target.inode,
                PROPERTY_READ_LEGACY_SYMBOL,
                property_read_legacy_plt_hook as *const (),
                &mut legacy_backups[index],
            );
        }
    }

    let commit_result = api.plt_hook_commit();
    let original_callback = first_non_null(&callback_backups);
    let original_get = first_non_null(&get_backups);
    let original_read = first_non_null(&legacy_backups);
    let installed = usize::from(!original_callback.is_null())
        + usize::from(!original_get.is_null())
        + usize::from(!original_read.is_null());
    if !original_callback.is_null() {
        ORIGINAL_PLT_PROPERTY_READ.store(original_callback as *mut c_void, Ordering::Release);
    }
    if !original_get.is_null() {
        ORIGINAL_PLT_PROPERTY_GET.store(original_get as *mut c_void, Ordering::Release);
    }
    if !original_read.is_null() {
        ORIGINAL_PLT_PROPERTY_READ_LEGACY.store(original_read as *mut c_void, Ordering::Release);
    }

    if let Err(error) = commit_result {
        if installed > 0 {
            log_android(&format!(
                "PIF native property hook partially committed: {error}"
            ));
        }
        return Err(format!("PLT hook commit failed: {error}"));
    }
    if installed == 0 {
        return Err("the property symbol was not imported by any mapped ELF".to_string());
    }
    Ok(installed)
}

/// PLT hooks only affect already-loaded callers that use imported
/// relocations. Bionic's callback export is a small wrapper around
/// `SystemProperties::ReadCallback`; resolve that dispatch before replacing
/// the wrapper so later-loaded native code is covered without a trampoline.
#[cfg(target_arch = "aarch64")]
fn install_inline_property_hook() -> Result<usize, String> {
    if INLINE_PROPERTY_READ_HOOKED.get().is_some() {
        return Ok(0);
    }
    if PROPERTY_SPOOF.get().is_none() {
        return Err("no validated profile is loaded".to_string());
    }

    let target = resolve_symbol_address(PROPERTY_READ_SYMBOL)
        .ok_or_else(|| "__system_property_read_callback was not exported by libc".to_string())?;
    let (dispatch, mapping) = resolve_property_read_dispatch(target)?;

    SYSTEM_PROPERTIES_INSTANCE.store(dispatch.instance as *mut c_void, Ordering::Release);
    SYSTEM_PROPERTIES_READ_CALLBACK.store(dispatch.method as *mut c_void, Ordering::Release);
    if let Err(error) = patch_property_read_callback(
        target.cast::<u8>(),
        property_read_inline_hook as *const () as *const c_void,
        &mapping,
    ) {
        SYSTEM_PROPERTIES_INSTANCE.store(ptr::null_mut(), Ordering::Release);
        SYSTEM_PROPERTIES_READ_CALLBACK.store(ptr::null_mut(), Ordering::Release);
        return Err(error);
    }
    let _ = INLINE_PROPERTY_READ_HOOKED.set(());
    Ok(INLINE_PATCH_BYTES)
}

#[cfg(not(target_arch = "aarch64"))]
fn install_inline_property_hook() -> Result<usize, String> {
    Err("the inline property callback hook requires AArch64".to_string())
}

fn initialize_property_spoof(profile: &PifProfile) -> Result<(), String> {
    if PROPERTY_SPOOF.get().is_some() {
        return Ok(());
    }
    let values = PropertyValues::from_profile(profile)?;
    // A module instance normally handles one specialization.  If a loader
    // invokes it concurrently, retaining the first validated snapshot is
    // preferable to exposing a partially initialized property table.
    let _ = PROPERTY_SPOOF.set(values);
    Ok(())
}

fn initialize_date_property_spoof(date: &PifDateProfile) -> Result<(), String> {
    if PROPERTY_SPOOF.get().is_some() {
        return Ok(());
    }
    let values = PropertyValues::from_date(date)?;
    let _ = PROPERTY_SPOOF.set(values);
    Ok(())
}

fn initialize_native_property_spoof(patch: &NativePatch) -> Result<(), String> {
    if PROPERTY_SPOOF.get().is_some() {
        return Ok(());
    }
    let values = PropertyValues::from_native(patch)?;
    let _ = PROPERTY_SPOOF.set(values);
    Ok(())
}

fn log_property_probe() {
    let Some(values) = PROPERTY_SPOOF.get() else {
        return;
    };
    let Some(find_address) = resolve_symbol_address(PROPERTY_FIND_SYMBOL) else {
        log_android("PIF property probe could not resolve __system_property_find");
        return;
    };
    let Some(read_address) = resolve_symbol_address(PROPERTY_READ_SYMBOL) else {
        log_android("PIF property probe could not resolve __system_property_read_callback");
        return;
    };
    let find: PropertyFind = unsafe { std::mem::transmute(find_address) };
    let read: PropertyReadCallbackApi = unsafe { std::mem::transmute(read_address) };
    let names = [
        c"ro.build.fingerprint",
        c"ro.product.manufacturer",
        c"ro.product.model",
        c"ro.product.brand",
        c"ro.product.name",
        c"ro.product.device",
        c"ro.build.version.release",
        c"ro.build.id",
        c"ro.build.version.incremental",
        c"ro.build.type",
        c"ro.build.tags",
        c"ro.build.version.security_patch",
        c"ro.product.first_api_level",
        c"ro.board.first_api_level",
    ];
    let mut matched = 0;
    let mut missing = 0;
    for name in names {
        let Some(expected) = values.value_for(name.to_bytes()) else {
            continue;
        };
        let property = unsafe { find(name.as_ptr()) };
        if property.is_null() {
            missing += 1;
            log_android(&format!(
                "PIF property probe {}: missing",
                name.to_string_lossy()
            ));
            continue;
        }
        let mut probe = PropertyProbe::default();
        unsafe {
            read(
                property,
                Some(property_probe_callback),
                (&mut probe as *mut PropertyProbe).cast(),
            );
        }
        if probe.value.as_deref().map(str::as_bytes) == Some(expected.to_bytes()) {
            matched += 1;
        } else {
            log_android(&format!(
                "PIF property probe {}: observed={}, expected={}, matched=false",
                name.to_string_lossy(),
                probe.value.as_deref().unwrap_or("<no callback value>"),
                expected.to_string_lossy(),
            ));
        }
    }
    log_android(&format!(
        "PIF property callback probe: matched={matched}/{}, missing={missing}",
        names.len(),
    ));
}

#[derive(Default)]
struct PropertyProbe {
    value: Option<String>,
}

unsafe extern "C" fn property_probe_callback(
    context: *mut c_void,
    _name: *const c_char,
    value: *const c_char,
    _serial: u32,
) {
    let Some(context) = (unsafe { context.cast::<PropertyProbe>().as_mut() }) else {
        return;
    };
    if value.is_null() {
        return;
    }
    context.value = Some(
        unsafe { CStr::from_ptr(value) }
            .to_string_lossy()
            .into_owned(),
    );
}

fn resolve_symbol_address(symbol: &CStr) -> Option<*mut c_void> {
    let address = unsafe { libc::dlsym(libc::RTLD_DEFAULT, symbol.as_ptr()) };
    (!address.is_null()).then_some(address)
}

// The inline property-callback decoder and patch machinery below is AArch64
// only: it interprets AArch64 instructions and rewrites libc text.  Other ABIs
// use PLT hooks instead, so these items are compiled out entirely there — which
// also keeps `-D warnings` (unused items) clean on non-aarch64 builds.
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegisterValue {
    Unknown,
    Argument(u8),
    Address(usize),
}

#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PropertyReadDispatch {
    instance: usize,
    method: usize,
    wrapper_bytes: usize,
}

#[cfg(target_arch = "aarch64")]
#[derive(Clone, Debug, PartialEq, Eq)]
struct MemoryMapping {
    start: usize,
    end: usize,
    protection: libc::c_int,
    private: bool,
    device: libc::dev_t,
    inode: libc::ino_t,
    path: Option<String>,
    bti: bool,
    mte: bool,
}

#[cfg(target_arch = "aarch64")]
impl MemoryMapping {
    fn contains(&self, address: usize, length: usize) -> bool {
        address >= self.start
            && address
                .checked_add(length)
                .is_some_and(|end| end <= self.end)
    }

    fn readable(&self) -> bool {
        self.protection & libc::PROT_READ != 0
    }

    fn writable(&self) -> bool {
        self.protection & libc::PROT_WRITE != 0
    }

    fn executable(&self) -> bool {
        self.protection & libc::PROT_EXEC != 0
    }
}

#[cfg(target_arch = "aarch64")]
fn decode_property_read_dispatch(
    instructions: &[u32],
    base_address: usize,
) -> Result<PropertyReadDispatch, String> {
    let mut registers = [RegisterValue::Unknown; 31];
    registers[0] = RegisterValue::Argument(0);
    registers[1] = RegisterValue::Argument(1);
    registers[2] = RegisterValue::Argument(2);

    for (index, instruction) in instructions.iter().copied().enumerate() {
        let offset = index
            .checked_mul(size_of::<u32>())
            .ok_or_else(|| "property callback wrapper offset overflowed".to_string())?;
        let pc = base_address
            .checked_add(offset)
            .ok_or_else(|| "property callback wrapper address overflowed".to_string())?;

        if let Some(method) = decode_unconditional_branch(instruction, pc) {
            let RegisterValue::Address(instance) = registers[0] else {
                return Err("property callback wrapper did not resolve its instance".to_string());
            };
            if registers[1] != RegisterValue::Argument(0)
                || registers[2] != RegisterValue::Argument(1)
                || registers[3] != RegisterValue::Argument(2)
            {
                return Err(
                    "property callback wrapper has an unexpected argument layout".to_string(),
                );
            }
            return Ok(PropertyReadDispatch {
                instance,
                method,
                wrapper_bytes: offset + size_of::<u32>(),
            });
        }

        if is_ignored_wrapper_instruction(instruction) {
            continue;
        }
        if let Some((register, address)) = decode_adr(instruction, pc) {
            registers[register] = RegisterValue::Address(address);
            continue;
        }
        if let Some((destination, source, immediate)) = decode_add_immediate(instruction) {
            registers[destination] = match registers[source] {
                RegisterValue::Address(address) => add_signed(address, immediate as i64)
                    .map(RegisterValue::Address)
                    .unwrap_or(RegisterValue::Unknown),
                value if immediate == 0 => value,
                _ => RegisterValue::Unknown,
            };
            continue;
        }
        if let Some((destination, source)) = decode_move_register(instruction) {
            registers[destination] = registers[source];
            continue;
        }
        return Err(format!(
            "unsupported property callback wrapper instruction 0x{instruction:08x} at +0x{offset:x}"
        ));
    }
    Err("property callback wrapper has no recognized tail branch".to_string())
}

#[cfg(target_arch = "aarch64")]
fn is_ignored_wrapper_instruction(instruction: u32) -> bool {
    matches!(
        instruction,
        0xd503_201f // NOP
            | 0xd503_241f // BTI
            | 0xd503_245f // BTI c
            | 0xd503_249f // BTI j
            | 0xd503_24df // BTI jc
    )
}

#[cfg(target_arch = "aarch64")]
fn decode_move_register(instruction: u32) -> Option<(usize, usize)> {
    if instruction & 0xffe0_ffe0 != 0xaa00_03e0 {
        return None;
    }
    let destination = (instruction & 0x1f) as usize;
    let source = ((instruction >> 16) & 0x1f) as usize;
    (destination < 31 && source < 31).then_some((destination, source))
}

#[cfg(target_arch = "aarch64")]
fn decode_add_immediate(instruction: u32) -> Option<(usize, usize, usize)> {
    if instruction & 0xff80_0000 != 0x9100_0000 {
        return None;
    }
    let destination = (instruction & 0x1f) as usize;
    let source = ((instruction >> 5) & 0x1f) as usize;
    if destination >= 31 || source >= 31 {
        return None;
    }
    let immediate = ((instruction >> 10) & 0x0fff) as usize;
    let shift = if instruction & (1 << 22) != 0 { 12 } else { 0 };
    immediate
        .checked_shl(shift)
        .map(|immediate| (destination, source, immediate))
}

#[cfg(target_arch = "aarch64")]
fn decode_adr(instruction: u32, pc: usize) -> Option<(usize, usize)> {
    let opcode = instruction & 0x9f00_0000;
    if opcode != 0x1000_0000 && opcode != 0x9000_0000 {
        return None;
    }
    let destination = (instruction & 0x1f) as usize;
    if destination >= 31 {
        return None;
    }
    let immediate = (((instruction >> 5) & 0x7ffff) << 2) | ((instruction >> 29) & 0x3);
    let immediate = sign_extend(immediate as u64, 21);
    let (base, offset) = if opcode == 0x9000_0000 {
        (pc & !0xfff, immediate.checked_mul(4096)?)
    } else {
        (pc, immediate)
    };
    add_signed(base, offset).map(|address| (destination, address))
}

#[cfg(target_arch = "aarch64")]
fn decode_unconditional_branch(instruction: u32, pc: usize) -> Option<usize> {
    if instruction & 0xfc00_0000 != 0x1400_0000 {
        return None;
    }
    let immediate = sign_extend(((instruction & 0x03ff_ffff) as u64) << 2, 28);
    add_signed(pc, immediate)
}

#[cfg(target_arch = "aarch64")]
fn sign_extend(value: u64, bits: u32) -> i64 {
    ((value << (64 - bits)) as i64) >> (64 - bits)
}

#[cfg(target_arch = "aarch64")]
fn add_signed(base: usize, offset: i64) -> Option<usize> {
    if offset >= 0 {
        base.checked_add(offset as usize)
    } else {
        base.checked_sub(offset.unsigned_abs() as usize)
    }
}

#[cfg(target_arch = "aarch64")]
fn parse_smaps_mappings(contents: &str) -> Vec<MemoryMapping> {
    let mut mappings = Vec::new();
    let mut current = None;
    for line in contents.lines() {
        if let Some(mapping) = parse_memory_mapping_header(line) {
            if let Some(previous) = current.replace(mapping) {
                mappings.push(previous);
            }
            continue;
        }
        if let Some(flags) = line.strip_prefix("VmFlags:")
            && let Some(mapping) = current.as_mut()
        {
            for flag in flags.split_whitespace() {
                mapping.bti |= flag == "bt";
                mapping.mte |= flag == "mt";
            }
        }
    }
    if let Some(mapping) = current {
        mappings.push(mapping);
    }
    mappings
}

#[cfg(target_arch = "aarch64")]
fn parse_memory_mapping_header(line: &str) -> Option<MemoryMapping> {
    let mut fields = line.split_whitespace();
    let (start, end) = fields.next()?.split_once('-')?;
    let start = usize::from_str_radix(start, 16).ok()?;
    let end = usize::from_str_radix(end, 16).ok()?;
    if start >= end {
        return None;
    }
    let permissions = fields.next()?.as_bytes();
    if permissions.len() != 4 {
        return None;
    }
    let mut protection = 0;
    if permissions[0] == b'r' {
        protection |= libc::PROT_READ;
    }
    if permissions[1] == b'w' {
        protection |= libc::PROT_WRITE;
    }
    if permissions[2] == b'x' {
        protection |= libc::PROT_EXEC;
    }
    let private = permissions[3] == b'p';
    let _offset = fields.next()?;
    let device = parse_map_device(fields.next()?)?;
    let inode = fields.next()?.parse::<libc::ino_t>().ok()?;
    let path = fields.next().map(str::to_string);
    Some(MemoryMapping {
        start,
        end,
        protection,
        private,
        device,
        inode,
        path,
        bti: false,
        mte: false,
    })
}

#[cfg(target_arch = "aarch64")]
fn mapping_containing(
    mappings: &[MemoryMapping],
    address: usize,
    length: usize,
) -> Option<&MemoryMapping> {
    mappings
        .iter()
        .find(|mapping| mapping.contains(address, length))
}

#[cfg(target_arch = "aarch64")]
fn resolve_property_read_dispatch(
    target: *mut c_void,
) -> Result<(PropertyReadDispatch, MemoryMapping), String> {
    let target_address = target as usize;
    if !target_address.is_multiple_of(align_of::<u32>()) {
        return Err("property callback address is not instruction-aligned".to_string());
    }
    let smaps = fs::read_to_string("/proc/self/smaps")
        .map_err(|error| format!("failed to read /proc/self/smaps: {error}"))?;
    let mappings = parse_smaps_mappings(&smaps);
    let target_mapping = mapping_containing(&mappings, target_address, INLINE_PATCH_BYTES)
        .ok_or_else(|| "property callback patch crosses its memory mapping".to_string())?;
    if !target_mapping.private
        || !target_mapping.readable()
        || !target_mapping.executable()
        || target_mapping.writable()
        || target_mapping.device == 0
        || target_mapping.inode == 0
        || !target_mapping
            .path
            .as_deref()
            .is_some_and(|path| path.ends_with("/libc.so"))
    {
        return Err(
            "property callback is not in a private read-only libc text mapping".to_string(),
        );
    }

    let instruction_count = ((target_mapping.end - target_address) / size_of::<u32>())
        .min(MAX_CALLBACK_WRAPPER_INSTRUCTIONS);
    let instructions =
        unsafe { std::slice::from_raw_parts(target_address as *const u32, instruction_count) };
    let dispatch = decode_property_read_dispatch(instructions, target_address)?;
    if dispatch.wrapper_bytes < INLINE_PATCH_BYTES {
        return Err(format!(
            "property callback wrapper is only {} bytes",
            dispatch.wrapper_bytes
        ));
    }
    if !dispatch.method.is_multiple_of(align_of::<u32>())
        || !dispatch.instance.is_multiple_of(align_of::<usize>())
        || dispatch.method.abs_diff(target_address) > MAX_DISPATCH_SPAN
        || dispatch.instance.abs_diff(target_address) > MAX_DISPATCH_SPAN
    {
        return Err("property callback dispatch addresses failed validation".to_string());
    }

    let method_mapping = mapping_containing(&mappings, dispatch.method, size_of::<u32>())
        .ok_or_else(|| "property callback method is not mapped".to_string())?;
    if !method_mapping.readable()
        || !method_mapping.executable()
        || method_mapping.writable()
        || method_mapping.device != target_mapping.device
        || method_mapping.inode != target_mapping.inode
    {
        return Err("property callback method is not in the same libc text".to_string());
    }
    if method_mapping.bti {
        let landing = unsafe { ptr::read(dispatch.method as *const u32) };
        if !is_call_compatible_landing_pad(landing) {
            return Err(
                "property callback method has no BTI-compatible call landing pad".to_string(),
            );
        }
    }

    let instance_mapping = mapping_containing(&mappings, dispatch.instance, size_of::<usize>())
        .ok_or_else(|| "property callback instance is not mapped".to_string())?;
    if !instance_mapping.readable() || !instance_mapping.writable() || instance_mapping.executable()
    {
        return Err("property callback instance is not in writable data".to_string());
    }

    let replacement = property_read_inline_hook as *const () as usize;
    let replacement_mapping = mapping_containing(&mappings, replacement, size_of::<u32>())
        .ok_or_else(|| "property callback replacement is not mapped".to_string())?;
    if !replacement_mapping.executable() || replacement_mapping.writable() {
        return Err(
            "property callback replacement is not in read-only executable memory".to_string(),
        );
    }
    if replacement_mapping.bti {
        let landing = unsafe { ptr::read(replacement as *const u32) };
        if !is_call_compatible_landing_pad(landing) {
            return Err(
                "property callback replacement has no BTI-compatible landing pad".to_string(),
            );
        }
    }

    Ok((dispatch, target_mapping.clone()))
}

#[cfg(target_arch = "aarch64")]
fn is_call_compatible_landing_pad(instruction: u32) -> bool {
    matches!(
        instruction,
        0xd503_245f // BTI c
            | 0xd503_24df // BTI jc
            | 0xd503_233f // PACIASP
            | 0xd503_237f // PACIBSP
    )
}

#[cfg(target_arch = "aarch64")]
fn patch_page_range(address: usize, length: usize, page_size: usize) -> Option<(usize, usize)> {
    if length == 0 || !page_size.is_power_of_two() {
        return None;
    }
    let page_start = address & !(page_size - 1);
    let end = address.checked_add(length)?;
    let page_end = end
        .checked_add(page_size - 1)?
        .checked_div(page_size)?
        .checked_mul(page_size)?;
    page_end
        .checked_sub(page_start)
        .filter(|length| *length > 0)
        .map(|length| (page_start, length))
}

#[cfg(target_arch = "aarch64")]
fn patch_property_read_callback(
    target: *mut u8,
    replacement: *const c_void,
    mapping: &MemoryMapping,
) -> Result<(), String> {
    ensure_single_threaded()?;
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size <= 0 {
        return Err("sysconf(_SC_PAGESIZE) returned an invalid value".to_string());
    }
    let page_size = usize::try_from(page_size)
        .map_err(|_| "system page size does not fit usize".to_string())?;
    if !page_size.is_power_of_two() {
        return Err(format!(
            "system page size {page_size} is not a power of two"
        ));
    }

    let target_address = target as usize;
    let (page_start, page_length) = patch_page_range(target_address, INLINE_PATCH_BYTES, page_size)
        .ok_or_else(|| "property callback patch page range is invalid".to_string())?;
    let page_end = page_start
        .checked_add(page_length)
        .ok_or_else(|| "property callback patch page range overflowed".to_string())?;
    if page_start < mapping.start || page_end > mapping.end {
        return Err("property callback patch crosses a memory mapping boundary".to_string());
    }

    const PROT_BTI: libc::c_int = 0x10;
    const PROT_MTE: libc::c_int = 0x20;
    let restore_protection = mapping.protection
        | if mapping.bti { PROT_BTI } else { 0 }
        | if mapping.mte { PROT_MTE } else { 0 };
    change_memory_protection(page_start, page_length, restore_protection)
        .map_err(|error| format!("property callback protection preflight failed: {error}"))?;

    let mut patch = [0u8; INLINE_PATCH_BYTES];
    patch[0..4].copy_from_slice(&0xd503_245fu32.to_le_bytes()); // BTI c
    patch[4..8].copy_from_slice(&0x5800_0070u32.to_le_bytes()); // LDR x16, #12
    patch[8..12].copy_from_slice(&0xd61f_0200u32.to_le_bytes()); // BR x16
    patch[12..16].copy_from_slice(&0xd503_201fu32.to_le_bytes()); // NOP
    patch[16..24].copy_from_slice(&(replacement as usize as u64).to_le_bytes());

    let mut original = [0u8; INLINE_PATCH_BYTES];
    unsafe {
        ptr::copy_nonoverlapping(target.cast_const(), original.as_mut_ptr(), original.len());
    }
    // Other libc entry points share this page. Keep it executable during the
    // short patch transaction so an asynchronous signal cannot fault merely
    // by entering an unrelated property helper on the same page.
    let writable_protection = restore_protection | libc::PROT_WRITE;
    change_memory_protection(page_start, page_length, writable_protection)
        .map_err(|error| format!("failed to make property callback writable: {error}"))?;
    unsafe {
        ptr::copy_nonoverlapping(patch.as_ptr(), target, patch.len());
    }
    flush_instruction_cache(target.cast_const(), patch.len());

    if let Err(restore_error) =
        change_memory_protection(page_start, page_length, restore_protection)
    {
        unsafe {
            ptr::copy_nonoverlapping(original.as_ptr(), target, original.len());
        }
        flush_instruction_cache(target.cast_const(), original.len());
        let rollback = change_memory_protection(page_start, page_length, restore_protection);
        return match rollback {
            Ok(()) => Err(format!(
                "failed to restore property callback protection; original bytes restored: {restore_error}"
            )),
            Err(rollback_error) => fatal_patch_failure(&format!(
                "property callback protection restore failed ({restore_error}); rollback protection also failed ({rollback_error})"
            )),
        };
    }
    Ok(())
}

#[cfg(all(target_arch = "aarch64", not(test)))]
fn ensure_single_threaded() -> Result<(), String> {
    let mut count = 0usize;
    for entry in fs::read_dir("/proc/self/task")
        .map_err(|error| format!("failed to inspect /proc/self/task: {error}"))?
    {
        entry.map_err(|error| format!("failed to inspect process thread: {error}"))?;
        count += 1;
        if count > 1 {
            return Err(
                "inline property callback patch requires a single-threaded child".to_string(),
            );
        }
    }
    if count == 1 {
        Ok(())
    } else {
        Err("process thread list was empty".to_string())
    }
}

#[cfg(all(target_arch = "aarch64", test))]
fn ensure_single_threaded() -> Result<(), String> {
    // libtest keeps a harness thread alive even with --test-threads=1. The
    // ignored Android runtime test invokes the patch before any other work in
    // its dedicated process.
    Ok(())
}

#[cfg(target_arch = "aarch64")]
fn change_memory_protection(
    start: usize,
    length: usize,
    protection: libc::c_int,
) -> std::io::Result<()> {
    let result = unsafe { libc::mprotect(start as *mut c_void, length, protection) };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_arch = "aarch64")]
fn fatal_patch_failure(message: &str) -> ! {
    log_android(message);
    unsafe { libc::_exit(127) }
}

#[cfg(target_arch = "aarch64")]
fn flush_instruction_cache(start: *const u8, length: usize) {
    let Some(end) = (start as usize).checked_add(length) else {
        return;
    };
    let mut ctr_el0: usize;
    unsafe {
        core::arch::asm!(
            "mrs {value}, ctr_el0",
            value = out(reg) ctr_el0,
            options(nostack, preserves_flags)
        );
    }
    let data_line_size = 4usize << ((ctr_el0 >> 16) & 0xf);
    let instruction_line_size = 4usize << (ctr_el0 & 0xf);

    let mut address = (start as usize) & !(data_line_size - 1);
    while address < end {
        unsafe {
            core::arch::asm!(
                "dc cvau, {address}",
                address = in(reg) address,
                options(nostack, preserves_flags)
            );
        }
        address += data_line_size;
    }
    unsafe {
        core::arch::asm!("dsb ish", options(nostack, preserves_flags));
    }

    address = (start as usize) & !(instruction_line_size - 1);
    while address < end {
        unsafe {
            core::arch::asm!(
                "ic ivau, {address}",
                address = in(reg) address,
                options(nostack, preserves_flags)
            );
        }
        address += instruction_line_size;
    }
    unsafe {
        core::arch::asm!("dsb ish", options(nostack, preserves_flags));
        core::arch::asm!("isb", options(nostack, preserves_flags));
    }
}

fn first_non_null(values: &[*const ()]) -> *const () {
    values
        .iter()
        .copied()
        .find(|value| !value.is_null())
        .unwrap_or(ptr::null())
}

fn read_hook_targets() -> Result<Vec<HookTarget>, String> {
    let maps = fs::read_to_string("/proc/self/maps")
        .map_err(|error| format!("failed to read /proc/self/maps: {error}"))?;
    Ok(parse_hook_targets(&maps))
}

fn parse_hook_targets(contents: &str) -> Vec<HookTarget> {
    let mut targets = Vec::new();
    for line in contents.lines() {
        let mut fields = line.split_whitespace();
        let _range = fields.next();
        let Some(perms) = fields.next() else {
            continue;
        };
        // V4 delegates the final ELF scan to LSPlt, which considers private,
        // readable file mappings and ignores bracketed pseudo mappings.
        let permission_bytes = perms.as_bytes();
        if permission_bytes.first() != Some(&b'r') || permission_bytes.get(3) != Some(&b'p') {
            continue;
        }
        let _offset = fields.next();
        let Some(device_text) = fields.next() else {
            continue;
        };
        let Some(inode_text) = fields.next() else {
            continue;
        };
        let Some(path) = fields.next() else {
            continue;
        };
        if path.starts_with('[') {
            continue;
        }
        let Some(device) = parse_map_device(device_text) else {
            continue;
        };
        let Ok(inode) = inode_text.parse::<libc::ino_t>() else {
            continue;
        };
        if device == 0 || inode == 0 {
            continue;
        }
        let target = HookTarget { device, inode };
        if !targets.contains(&target) {
            targets.push(target);
        }
    }
    targets
}

fn parse_map_device(value: &str) -> Option<libc::dev_t> {
    let (major, minor) = value.split_once(':')?;
    let major = u32::from_str_radix(major, 16).ok()?;
    let minor = u32::from_str_radix(minor, 16).ok()?;
    Some(libc::makedev(major, minor))
}

#[repr(C)]
struct CallbackContext {
    callback: PropertyCallback,
    cookie: *mut c_void,
}

unsafe extern "C" fn property_read_plt_hook(
    property: *const c_void,
    callback: Option<PropertyCallback>,
    cookie: *mut c_void,
) {
    forward_property_read(
        ORIGINAL_PLT_PROPERTY_READ.load(Ordering::Acquire),
        property,
        callback,
        cookie,
    );
}

#[cfg(target_arch = "aarch64")]
unsafe extern "C" fn property_read_inline_hook(
    property: *const c_void,
    callback: Option<PropertyCallback>,
    cookie: *mut c_void,
) {
    let instance = SYSTEM_PROPERTIES_INSTANCE.load(Ordering::Acquire);
    let method = SYSTEM_PROPERTIES_READ_CALLBACK.load(Ordering::Acquire);
    if instance.is_null() || method.is_null() {
        return;
    }
    let method: SystemPropertiesReadCallback = unsafe { std::mem::transmute(method) };
    let Some(callback) = callback else {
        unsafe { method(instance, property, None, cookie) };
        return;
    };
    let context = CallbackContext { callback, cookie };
    unsafe {
        method(
            instance,
            property,
            Some(property_value_callback),
            (&context as *const CallbackContext).cast_mut().cast(),
        );
    }
}

fn forward_property_read(
    original: *mut c_void,
    property: *const c_void,
    callback: Option<PropertyCallback>,
    cookie: *mut c_void,
) {
    // PLT 备份槽没填上时退到 dlsym 现查：宁可多一次查符号，也不能让属性读
    // 静默变成“什么也不做”（调用方拿不到回调、缓冲区还留着旧值）。
    let original = if original.is_null() {
        resolve_symbol_address(PROPERTY_READ_SYMBOL).unwrap_or(std::ptr::null_mut())
    } else {
        original
    };
    if original.is_null() {
        return;
    }
    // Both the bionic export and Zygisk's PLT backup use this exact ABI.
    let original: PropertyReadCallbackApi = unsafe { std::mem::transmute(original) };
    let Some(callback) = callback else {
        unsafe { original(property, None, cookie) };
        return;
    };
    let context = CallbackContext { callback, cookie };
    unsafe {
        original(
            property,
            Some(property_value_callback),
            (&context as *const CallbackContext).cast_mut().cast(),
        );
    }
}

unsafe extern "C" fn property_get_plt_hook(name: *const c_char, value: *mut c_char) -> libc::c_int {
    forward_property_get(
        ORIGINAL_PLT_PROPERTY_GET.load(Ordering::Acquire),
        name,
        value,
    )
}

fn forward_property_get(
    original: *mut c_void,
    name: *const c_char,
    value: *mut c_char,
) -> libc::c_int {
    let original = if original.is_null() {
        resolve_symbol_address(PROPERTY_GET_SYMBOL).unwrap_or(std::ptr::null_mut())
    } else {
        original
    };
    if original.is_null() {
        return 0;
    }
    let original: PropertyGet = unsafe { std::mem::transmute(original) };
    let result = unsafe { original(name, value) };
    if result <= 0 || name.is_null() || value.is_null() {
        return result;
    }
    let Some(replacement) = property_value_for_name(name) else {
        return result;
    };
    let replacement = legacy_replacement_value(replacement);
    let bytes = replacement.to_bytes();
    unsafe {
        ptr::copy_nonoverlapping(
            replacement.as_ptr().cast::<u8>(),
            value.cast::<u8>(),
            bytes.len() + 1,
        );
    }
    bytes.len().try_into().unwrap_or(result)
}

unsafe extern "C" fn property_read_legacy_plt_hook(
    property: *const c_void,
    name: *mut c_char,
    value: *mut c_char,
) -> libc::c_int {
    forward_property_read_legacy(
        ORIGINAL_PLT_PROPERTY_READ_LEGACY.load(Ordering::Acquire),
        property,
        name,
        value,
    )
}

fn forward_property_read_legacy(
    original: *mut c_void,
    property: *const c_void,
    name: *mut c_char,
    value: *mut c_char,
) -> libc::c_int {
    if original.is_null() {
        return 0;
    }
    let original: PropertyReadLegacy = unsafe { std::mem::transmute(original) };
    let result = unsafe { original(property, name, value) };
    if result < 0 || property.is_null() || value.is_null() {
        return result;
    }
    let Some(values) = PROPERTY_SPOOF.get() else {
        return result;
    };
    // The legacy output name is optional and limited to PROP_NAME_MAX (32).
    // Resolve the full name via bionic's callback, independently of that buffer.
    let mut callback = ORIGINAL_PLT_PROPERTY_READ.load(Ordering::Acquire);
    if callback.is_null() {
        callback = resolve_symbol_address(PROPERTY_READ_SYMBOL).unwrap_or(ptr::null_mut());
    }
    let replacement = if callback.is_null() {
        property_value_for_name(name)
    } else {
        let read: PropertyReadCallbackApi = unsafe { std::mem::transmute(callback) };
        property_value_for_info(values, read, property)
    };
    let Some(replacement) = replacement else {
        return result;
    };
    let replacement = legacy_replacement_value(replacement);
    let bytes = replacement.to_bytes();
    unsafe {
        ptr::copy_nonoverlapping(
            replacement.as_ptr().cast::<u8>(),
            value.cast::<u8>(),
            bytes.len() + 1,
        );
    }
    bytes.len().try_into().unwrap_or(result)
}

struct PropertyLookup<'a> {
    values: &'a PropertyValues,
    replacement: Option<&'a CStr>,
}

fn property_value_for_info(
    values: &PropertyValues,
    read: PropertyReadCallbackApi,
    property: *const c_void,
) -> Option<&CStr> {
    if property.is_null() {
        return None;
    }
    let mut lookup = PropertyLookup {
        values,
        replacement: None,
    };
    unsafe {
        read(
            property,
            Some(property_lookup_callback),
            (&mut lookup as *mut PropertyLookup<'_>).cast(),
        );
    }
    lookup.replacement
}

unsafe extern "C" fn property_lookup_callback(
    cookie: *mut c_void,
    name: *const c_char,
    _value: *const c_char,
    _serial: u32,
) {
    if cookie.is_null() || name.is_null() {
        return;
    }
    let lookup = unsafe { &mut *cookie.cast::<PropertyLookup<'_>>() };
    lookup.replacement = lookup
        .values
        .value_for(unsafe { CStr::from_ptr(name) }.to_bytes());
}

fn legacy_replacement_value(replacement: &CStr) -> &CStr {
    // These deprecated APIs only accept a PROP_VALUE_MAX-sized output buffer.
    // Match bionic's long-property representation instead of exposing the
    // original fingerprint or truncating a value that callbacks return in full.
    if replacement.to_bytes().len() < PROPERTY_VALUE_MAX {
        replacement
    } else {
        LONG_LEGACY_ERROR
    }
}

fn property_value_for_name(name: *const c_char) -> Option<&'static CStr> {
    if name.is_null() {
        return None;
    }
    let name = unsafe { CStr::from_ptr(name) };
    PROPERTY_SPOOF
        .get()
        .and_then(|values| values.value_for(name.to_bytes()))
}

unsafe extern "C" fn property_value_callback(
    context: *mut c_void,
    name: *const c_char,
    value: *const c_char,
    serial: u32,
) {
    let Some(context) = (unsafe { context.cast::<CallbackContext>().as_ref() }) else {
        return;
    };
    let replacement = property_value_for_name(name);
    let value = replacement.map_or(value, |replacement| replacement.as_ptr());
    // Preserve bionic's change token in the hook fallback. Rewriting only this
    // callback's serial would disagree with __system_property_serial/wait for
    // the same prop_info. The private-area path updates the actual metadata.
    unsafe { (context.callback)(context.cookie, name, value, serial) };
}

fn target_process(process: Option<&str>, data_dir: Option<&str>) -> Option<PifTarget> {
    let process = process?;
    let target = if process_name_matches(process, GMS_PROCESS) {
        PifTarget::Gms
    } else if process_name_matches(process, VENDING_PROCESS) {
        PifTarget::PlayStore
    } else {
        return None;
    };
    // Some loaders supply the zygote process name before the data directory.
    let valid_directory = match data_dir {
        None | Some("") => true,
        Some(path) => match target {
            PifTarget::Gms => is_gms_data_dir(path),
            PifTarget::PlayStore => is_package_data_dir(path, VENDING_PACKAGE),
        },
    };
    valid_directory.then_some(target)
}

/// 这个进程要不要接受信根证书数组：返回命中的包名。
///
/// 只认这三个包，普通 app 不加载我们的载荷 —— 少注入一个进程就少一份痕迹。
/// 进程名和 app 数据目录都要对得上，避免同名进程冒名。
fn res_cert_target(process: Option<&str>, data_dir: Option<&str>) -> Option<&'static str> {
    let process = process?;
    RES_CERT_PACKAGES.into_iter().find(|package| {
        process_in_package(process, package)
            && match data_dir {
                None | Some("") => true,
                Some(path) => is_package_data_dir(path, package),
            }
    })
}

/// 包名本身、`pkg:子进程`、`pkg.子进程`（GMS 的 `com.google.android.gms.unstable`
/// 就是点分子进程）都算同一个包。
fn process_in_package(process: &str, package: &str) -> bool {
    process.strip_prefix(package).is_some_and(|suffix| {
        suffix.is_empty()
            || (suffix.len() > 1 && (suffix.starts_with(':') || suffix.starts_with('.')))
    })
}

fn process_name_matches(process: &str, base: &str) -> bool {
    process == base
        || process
            .strip_prefix(base)
            .is_some_and(|suffix| suffix.starts_with(':') && suffix.len() > 1)
}

fn is_package_data_dir(path: &str, package: &str) -> bool {
    let allowed_root = path.starts_with("/data/data/")
        || path.starts_with("/data/user/")
        || path.starts_with("/data/user_de/")
        || path.starts_with("/mnt/expand/");
    allowed_root
        && path
            .strip_suffix(package)
            .is_some_and(|prefix| prefix.ends_with('/'))
}

fn is_gms_data_dir(path: &str) -> bool {
    is_package_data_dir(path, GMS_PACKAGE)
}

fn read_java_string(env: &mut JNIEnv<'_>, value: &JString<'_>) -> Option<String> {
    env.get_string(value).ok().map(Into::into)
}

fn read_profile_from_companion(
    stream: &mut std::os::unix::net::UnixStream,
) -> std::io::Result<Option<PifProfile>> {
    stream.write_all(&[1])?;
    stream.set_read_timeout(Some(IPC_TIMEOUT))?;
    let mut length = [0u8; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 {
        return Ok(None);
    }
    if length > MAX_PROFILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "companion PIF profile exceeds the 4 KiB limit",
        ));
    }
    let mut contents = vec![0u8; length];
    stream.read_exact(&mut contents)?;
    PifProfile::from_json(&contents)
        .map(Some)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

/// op 3：取仅 PIF 日期配置（没有配置时返回 None）。
fn read_date_from_companion(
    stream: &mut std::os::unix::net::UnixStream,
) -> std::io::Result<Option<PifDateProfile>> {
    stream.write_all(&[3])?;
    stream.set_read_timeout(Some(IPC_TIMEOUT))?;
    let mut length = [0u8; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 {
        return Ok(None);
    }
    if length > MAX_PROFILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "companion PIF date profile exceeds the 4 KiB limit",
        ));
    }
    let mut contents = vec![0u8; length];
    stream.read_exact(&mut contents)?;
    PifDateProfile::from_json(&contents)
        .map(Some)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

/// op 4：取设备原生补丁日期，用于 GMS / Play 商店的 Build.SECURITY_PATCH。
fn read_native_patch_from_companion(
    stream: &mut std::os::unix::net::UnixStream,
) -> std::io::Result<Option<NativePatch>> {
    stream.write_all(&[4])?;
    stream.set_read_timeout(Some(IPC_TIMEOUT))?;
    let mut length = [0u8; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 {
        return Ok(None);
    }
    if length > MAX_PROFILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "companion native patch record exceeds the 4 KiB limit",
        ));
    }
    let mut contents = vec![0u8; length];
    stream.read_exact(&mut contents)?;
    NativePatch::parse(&contents)
        .map(Some)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

fn load_native_patch(api: &mut ZygiskApi<'_, V4>) -> Option<NativePatch> {
    match api.with_companion(read_native_patch_from_companion) {
        Ok(Ok(patch)) => patch,
        Ok(Err(error)) => {
            log_android(&format!(
                "PIF native patch companion returned an invalid record: {error}"
            ));
            None
        }
        Err(error) => {
            log_android(&format!("PIF native patch companion failed: {error}"));
            None
        }
    }
}

/// op 2：取要追加到 framework 资源数组里的证书，一行一份 PEM。
fn read_certs_from_companion(
    stream: &mut std::os::unix::net::UnixStream,
) -> std::io::Result<Option<Vec<CString>>> {
    stream.write_all(&[2])?;
    stream.set_read_timeout(Some(IPC_TIMEOUT))?;
    let mut length = [0u8; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 {
        return Ok(None);
    }
    if length > MAX_CERTS_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "companion certificate list exceeds the limit",
        ));
    }
    let mut contents = vec![0u8; length];
    stream.read_exact(&mut contents)?;
    let text = String::from_utf8(contents).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "companion certificate list is not UTF-8",
        )
    })?;
    let certs: Vec<CString> = text
        .lines()
        .filter(|line| !line.is_empty())
        .filter_map(|line| CString::new(line).ok())
        .collect();
    Ok((!certs.is_empty()).then_some(certs))
}

fn companion(stream: &mut std::os::unix::net::UnixStream) {
    if stream.set_read_timeout(Some(IPC_TIMEOUT)).is_err() {
        return;
    }
    let mut operation = [0];
    if stream.read_exact(&mut operation).is_err() {
        return;
    }
    let payload = match operation {
        [1] => load_profile_for_companion().unwrap_or_else(|error| {
            log_android(&format!("PIF companion rejected profile: {error}"));
            Vec::new()
        }),
        [3] => load_date_for_companion().unwrap_or_else(|error| {
            log_android(&format!("PIF date companion rejected profile: {error}"));
            Vec::new()
        }),
        [4] => load_native_patch_for_companion().unwrap_or_else(|error| {
            log_android(&format!(
                "PIF native patch companion rejected record: {error}"
            ));
            Vec::new()
        }),
        [2] => load_certs_for_companion().unwrap_or_else(|error| {
            log_android(&format!(
                "attestation companion rejected certificates: {error}"
            ));
            Vec::new()
        }),
        _ => return,
    };
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    if let Err(error) = stream
        .set_write_timeout(Some(IPC_TIMEOUT))
        .and_then(|()| stream.write_all(&frame))
    {
        log_android(&format!("PIF companion write failed: {error}"));
    }
}

fn load_profile_for_companion() -> Result<Vec<u8>, String> {
    let metadata = match fs::symlink_metadata(PROFILE_PATH) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("failed to inspect profile: {error}")),
    };
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err("profile path is not a regular file".to_string());
    }
    if metadata.len() > MAX_PROFILE_BYTES as u64 {
        return Err("profile file exceeds the 4 KiB limit".to_string());
    }
    let contents =
        fs::read(PROFILE_PATH).map_err(|error| format!("failed to read profile: {error}"))?;
    let profile = PifProfile::from_json(&contents)?;
    let canonical = profile.to_canonical_json()?.into_bytes();
    if contents != canonical {
        return Err("profile file is not canonical JSON".to_string());
    }
    Ok(canonical)
}

fn load_date_for_companion() -> Result<Vec<u8>, String> {
    let metadata = match fs::symlink_metadata(DATE_PROFILE_PATH) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("failed to inspect date profile: {error}")),
    };
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err("date profile path is not a regular file".to_string());
    }
    if metadata.len() > MAX_PROFILE_BYTES as u64 {
        return Err("date profile file exceeds the 4 KiB limit".to_string());
    }
    let contents = fs::read(DATE_PROFILE_PATH)
        .map_err(|error| format!("failed to read date profile: {error}"))?;
    let profile = PifDateProfile::from_json(&contents)?;
    let canonical = profile.to_canonical_json()?.into_bytes();
    if contents != canonical {
        return Err("date profile file is not canonical JSON".to_string());
    }
    Ok(canonical)
}

fn load_native_patch_for_companion() -> Result<Vec<u8>, String> {
    let contents = fs::read(NATIVE_PATCH_PATH)
        .map_err(|error| format!("failed to read native patch record: {error}"))?;
    if contents.len() > MAX_PROFILE_BYTES {
        return Err("native patch record exceeds the 4 KiB limit".to_string());
    }
    NativePatch::parse(&contents)?;
    Ok(contents)
}

fn load_certs_for_companion() -> Result<Vec<u8>, String> {
    // 优先用守护进程刚发出去的那条链（本地出证、远端 B 铸回来的都会落盘）。
    if let Some(payload) = served_chain_payload() {
        return Ok(payload);
    }
    load_keybox_payload()
}

/// 守护进程写完的当前链：一行一份 PEM，叶子在前，原样拿来用。
fn served_chain_payload() -> Option<Vec<u8>> {
    let contents = fs::read_to_string(SERVED_CHAIN_PATH).ok()?;
    let mut payload = String::new();
    for line in contents.lines() {
        if !line.starts_with(CERT_BEGIN) || !line.ends_with(CERT_END) {
            continue;
        }
        if line.len() <= CERT_BEGIN.len() + CERT_END.len() {
            continue;
        }
        payload.push_str(line);
        payload.push('\n');
    }
    (!payload.is_empty() && payload.len() <= MAX_CERTS_BYTES).then(|| payload.into_bytes())
}

/// 还没发过链（刚装完/刚重启）时，退回设备在用的 keybox 里的料。
fn load_keybox_payload() -> Result<Vec<u8>, String> {
    let mut certs: Vec<String> = Vec::new();
    for name in KEYBOX_FILES {
        let path = format!("{KEYBOX_DIR}/{name}");
        let Ok(contents) = fs::read_to_string(&path) else {
            continue;
        };
        // keybox 里第一份是这把证明钥自己的证书，不是签发者，跟 served_chain 一样跳过。
        for cert in extract_certificates(&contents).into_iter().skip(1) {
            if !certs.contains(&cert) {
                certs.push(cert);
            }
        }
    }
    if certs.is_empty() {
        return Ok(Vec::new());
    }
    let payload = certs.join("\n");
    if payload.len() > MAX_CERTS_BYTES {
        return Err("certificate list is too long".to_string());
    }
    Ok(payload.into_bytes())
}

/// 从 keybox xml 里挑出所有证书，每份压成一行（framework 数组里就是这种形状）。
fn extract_certificates(xml: &str) -> Vec<String> {
    let mut certs = Vec::new();
    let mut rest = xml;
    while let Some(begin) = rest.find(CERT_BEGIN) {
        let after = &rest[begin + CERT_BEGIN.len()..];
        let Some(end) = after.find(CERT_END) else {
            break;
        };
        let body: String = after[..end].split_whitespace().collect();
        if !body.is_empty() {
            certs.push(format!("{CERT_BEGIN} {body} {CERT_END}"));
        }
        rest = &after[end + CERT_END.len()..];
    }
    certs
}

fn apply_build_fields(
    env: &mut JNIEnv<'_>,
    profile: &PifProfile,
    target: PifTarget,
) -> Result<(), String> {
    profile.validate()?;
    if !target.spoof_build(profile) {
        return Ok(());
    }
    if env
        .exception_check()
        .map_err(|error| format!("cannot check Java exception state: {error}"))?
    {
        return Err("cannot apply Build fields with a pre-existing Java exception".to_string());
    }

    let result = env
        .with_local_frame(8, |env| {
            let result: Result<(), String> = (|| {
                let build = env
                    .find_class("android/os/Build")
                    .map_err(|error| format!("cannot find android.os.Build: {error}"))?;
                let version = env
                    .find_class("android/os/Build$VERSION")
                    .map_err(|error| format!("cannot find android.os.Build.VERSION: {error}"))?;

                let patch_value = profile_patch_value(profile);
                for (name, value, owner) in target.build_fields(profile) {
                    let value = if name == "SECURITY_PATCH" {
                        patch_value.as_str()
                    } else {
                        value
                    };
                    let class = match owner {
                        BuildClass::Build => &build,
                        BuildClass::Version => &version,
                    };
                    let java_value = env
                        .new_string(value)
                        .map_err(|error| format!("cannot create {name} value: {error}"))?;
                    let object = JObject::from(java_value);
                    env.set_static_field(
                        class,
                        (class, name, "Ljava/lang/String;"),
                        JValue::Object(&object),
                    )
                    .map_err(|error| format!("cannot set {name}: {error}"))?;
                    env.delete_local_ref(object)
                        .map_err(|error| format!("cannot release {name} value: {error}"))?;

                    let actual = env
                        .get_static_field(class, name, "Ljava/lang/String;")
                        .and_then(|value| value.l())
                        .map(JString::from)
                        .map_err(|error| format!("cannot read back {name}: {error}"))?;
                    let actual_value: String = env
                        .get_string(&actual)
                        .map_err(|error| format!("cannot read back {name} string: {error}"))?
                        .into();
                    env.delete_local_ref(actual)
                        .map_err(|error| format!("cannot release {name} readback: {error}"))?;
                    if actual_value != value {
                        return Err(format!("{name} readback does not match the PIF profile"));
                    }
                }

                // AOSP initializes these once from TYPE. Updating TYPE alone leaves
                // a contradictory cached view on devices running eng/userdebug builds.
                for (name, value) in [
                    ("IS_ENG", profile.build_type == "eng"),
                    ("IS_USERDEBUG", profile.build_type == "userdebug"),
                    ("IS_USER", profile.build_type == "user"),
                ] {
                    env.set_static_field(&build, (&build, name, "Z"), JValue::Bool(value.into()))
                        .map_err(|error| format!("cannot set {name}: {error}"))?;
                    let actual = env
                        .get_static_field(&build, name, "Z")
                        .and_then(|value| value.z())
                        .map_err(|error| format!("cannot read back {name}: {error}"))?;
                    if actual != value {
                        return Err(format!("{name} readback does not match TYPE"));
                    }
                }

                if target == PifTarget::Gms {
                    // This is the device launch SDK, not the running platform's SDK_INT.
                    // Keep it consistent with ro.product.first_api_level when both paths
                    // are enabled. Play Store leaves both SDK integers unchanged.
                    let initial_sdk = profile.initial_sdk_int();
                    env.set_static_field(
                        &version,
                        (&version, "DEVICE_INITIAL_SDK_INT", "I"),
                        JValue::Int(initial_sdk),
                    )
                    .map_err(|error| format!("cannot set DEVICE_INITIAL_SDK_INT: {error}"))?;
                    let actual = env
                        .get_static_field(&version, "DEVICE_INITIAL_SDK_INT", "I")
                        .and_then(|value| value.i())
                        .map_err(|error| {
                            format!("cannot read back DEVICE_INITIAL_SDK_INT: {error}")
                        })?;
                    if actual != initial_sdk {
                        return Err(
                            "DEVICE_INITIAL_SDK_INT readback does not match the PIF profile".into(),
                        );
                    }
                }
                Ok(())
            })();
            Ok::<_, jni::errors::Error>(result)
        })
        .map_err(|error| format!("cannot manage Build local references: {error}"))
        .and_then(std::convert::identity);

    if let Err(error) = result {
        // Errors such as a missing field leave a pending JNI exception. It
        // belongs to this best-effort integration, not to the target app.
        return match env.exception_clear() {
            Ok(()) => Err(error),
            Err(clear_error) => Err(format!(
                "{error}; cannot clear Java exception: {clear_error}"
            )),
        };
    }
    Ok(())
}

/// 面板上的两个 zygisk 开关。
#[derive(Clone, Copy)]
struct ZygiskFlags {
    /// app 进程里把 Build.VERSION.SECURITY_PATCH 对齐当前属性。
    patch_sync: bool,
    /// 给 GMS / Play 商店 / 测试包接上我们当前发出的证书链。
    roots_array: bool,
}

impl Default for ZygiskFlags {
    fn default() -> Self {
        Self {
            patch_sync: true,
            roots_array: true,
        }
    }
}

fn parse_flags(text: &str) -> ZygiskFlags {
    let mut flags = ZygiskFlags::default();
    for line in text.split(['\n', ',']) {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let enabled = value.trim() != "0";
        match key.trim() {
            "patch_sync" => flags.patch_sync = enabled,
            "roots_array" => flags.roots_array = enabled,
            _ => {}
        }
    }
    flags
}

/// 开关由 daemon 同步到属性里，app 进程直接读属性，不走 companion IPC。
fn read_flags(_api: &mut ZygiskApi<'_, V4>) -> ZygiskFlags {
    live_property(c"persist.sys.compat_flags")
        .map(|text| parse_flags(&text))
        .unwrap_or_default()
}

/// 是不是普通 app 进程：appid 落在 10000..19999。isolated（90000+，WebView 渲染
/// 进程、:sandboxed_process 那些）和系统/zygote 进程都不算。
fn is_app_process(uid: i32) -> bool {
    let app_id = uid % 100_000;
    (10_000..20_000).contains(&app_id)
}

/// 把进程里的 `android.os.Build$VERSION.SECURITY_PATCH` 改成当前
/// `ro.build.version.security_patch` 的值。zygote 在开机时就把这个静态字段定了，
/// 子进程继承的是开机那份；运行时改属性只有 exec 出来的进程看得见，所以要在每个
/// app 进程里按现在的属性改一次堆。
fn sync_security_patch(env: &mut JNIEnv<'_>) -> Result<bool, String> {
    let Some(value) = live_property(c"ro.build.version.security_patch") else {
        return Ok(false);
    };
    set_security_patch_if_changed(env, &value)
}

fn set_security_patch(env: &mut JNIEnv<'_>, value: &str) -> Result<(), String> {
    set_security_patch_if_changed(env, value).map(|_| ())
}

fn set_security_patch_if_changed(env: &mut JNIEnv<'_>, value: &str) -> Result<bool, String> {
    // 进这个函数之前可能挂着别人的异常（framework 初始化阶段很常见），JNI 调用
    // 带着挂起异常跑会直接崩进程，先清掉。
    clear_exception(env);
    let version = env
        .find_class("android/os/Build$VERSION")
        .map_err(|error| format!("cannot find android.os.Build$VERSION: {error}"))?;
    let current: String = match env
        .get_static_field(&version, "SECURITY_PATCH", "Ljava/lang/String;")
        .ok()
        .and_then(|value| value.l().ok())
    {
        Some(value) => {
            let text = JString::from(value);
            env.get_string(&text).map(Into::into).unwrap_or_default()
        }
        None => String::new(),
    };
    if current == value {
        return Ok(false);
    }
    let patched = env
        .new_string(value)
        .map_err(|error| format!("cannot build the security patch string: {error}"))?;
    let object = JObject::from(patched);
    env.set_static_field(
        &version,
        (&version, "SECURITY_PATCH", "Ljava/lang/String;"),
        JValue::Object(&object),
    )
    .map_err(|error| format!("cannot set SECURITY_PATCH: {error}"))?;
    let _ = env.delete_local_ref(object);
    // 写 final 字段在个别 ROM 上会抛 IllegalAccessError；异常绝不能留在这儿。
    if let Some(exception) = take_exception(env) {
        return Err(format!("set SECURITY_PATCH raised {exception}"));
    }
    Ok(true)
}

fn clear_exception(env: &mut JNIEnv<'_>) {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
}

/// 有挂起异常就取出来清掉，返回异常内容，便于日志里看清是什么。
fn take_exception(env: &mut JNIEnv<'_>) -> Option<String> {
    if !env.exception_check().unwrap_or(false) {
        return None;
    }
    let described = match env
        .exception_occurred()
        .ok()
        .and_then(|throwable| {
            env.call_method(&throwable, "toString", "()Ljava/lang/String;", &[])
                .ok()
        })
        .and_then(|value| value.l().ok())
    {
        Some(value) => {
            let text = JString::from(value);
            env.get_string(&text)
                .map(|text| text.to_string_lossy().into_owned())
                .ok()
        }
        None => None,
    };
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
    Some(described.unwrap_or_else(|| "<unknown>".to_string()))
}

/// 读一次实时属性（走 bionic 的属性区，读到的就是当前值）。
fn live_property(name: &CStr) -> Option<String> {
    let mut buffer = [0 as libc::c_char; PROPERTY_VALUE_MAX];
    let length = unsafe { __system_property_get(name.as_ptr(), buffer.as_mut_ptr()) };
    if length <= 0 {
        return None;
    }
    let bytes =
        unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), length as usize) };
    String::from_utf8(bytes.to_vec())
        .ok()
        .filter(|value| !value.is_empty())
}

/// 载荷在 app 进程里不留任何日志：logcat 是能被别人读到的地方，写一行就等于
/// 交代我们注进来了。排查靠 daemon 自己的日志文件和面板状态。
fn log_android(_message: &str) {}

zygisk_api::register_module!(PifSpoofModule);
zygisk_api::register_companion!(companion);

unsafe extern "C" {
    /// bionic 的属性读取入口（`__system_property_get`）。
    fn __system_property_get(name: *const libc::c_char, value: *mut libc::c_char) -> libc::c_int;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_profile() -> PifProfile {
        PifProfile {
            version: 1,
            model: "Pixel 7".to_string(),
            product: "panther_beta".to_string(),
            manufacturer: "Google".to_string(),
            fingerprint: "google/panther_beta/panther:14/AP2A.240905.003/1234567:user/release-keys"
                .to_string(),
            brand: "google".to_string(),
            device: "panther".to_string(),
            release: "14".to_string(),
            id: "AP2A.240905.003".to_string(),
            incremental: "1234567".to_string(),
            build_type: "user".to_string(),
            tags: "release-keys".to_string(),
            security_patch: "2024-09-05".to_string(),
            device_initial_sdk_int: None,
            spoof_build: true,
            spoof_props: true,
            spoof_vending_build: false,
            patch_day01: false,
        }
    }

    #[test]
    fn extracts_one_line_certificates_from_keybox_xml() {
        let xml = "<Certificate format=\"pem\">\n                -----BEGIN CERTIFICATE-----\n                MIIB\n                AAAA\n                -----END CERTIFICATE-----\n            </Certificate>";
        assert_eq!(
            extract_certificates(xml),
            vec!["-----BEGIN CERTIFICATE----- MIIBAAAA -----END CERTIFICATE-----".to_string()]
        );
        assert!(extract_certificates("nothing here").is_empty());
        assert!(extract_certificates("-----BEGIN CERTIFICATE----- MIIB").is_empty());
    }

    #[test]
    fn res_cert_target_covers_gms_store_and_probe_only() {
        for (process, directory) in [
            (
                "com.google.android.gms",
                "/data/user/0/com.google.android.gms",
            ),
            (
                "com.google.android.gms.unstable",
                "/data/user/0/com.google.android.gms",
            ),
            ("com.android.vending", "/data/user/0/com.android.vending"),
            (
                "com.android.vending:instant",
                "/data/user/0/com.android.vending",
            ),
            ("dev.ommega.resprobe", "/data/user/0/dev.ommega.resprobe"),
        ] {
            assert!(
                res_cert_target(Some(process), Some(directory)).is_some(),
                "{process}"
            );
        }
        for (process, directory) in [
            (
                "io.github.vvb2060.keyattestation",
                "/data/user/0/io.github.vvb2060.keyattestation",
            ),
            ("com.example.app", "/data/user/0/com.example.app"),
            (
                "com.google.android.gms.evil",
                "/data/user/0/com.google.android.gms.evil",
            ),
            ("dev.ommega.resprobe", "/data/user/0/com.android.vending"),
        ] {
            assert!(
                res_cert_target(Some(process), Some(directory)).is_none(),
                "{process}"
            );
        }
        assert!(res_cert_target(None, None).is_none());
    }

    #[test]
    fn accepts_only_supported_gms_data_directories() {
        for path in [
            "/data/user/0/com.google.android.gms",
            "/data/user_de/10/com.google.android.gms",
            "/mnt/expand/volume/user/0/com.google.android.gms",
        ] {
            assert!(is_gms_data_dir(path), "{path}");
        }
        for path in [
            "/data/user/0/com.google.android.gms.evil",
            "/data/local/tmp/com.google.android.gms",
            "/data/user/0/other/com.google.android.gms/",
            "com.google.android.gms",
        ] {
            assert!(!is_gms_data_dir(path), "{path}");
        }
    }

    #[test]
    fn targets_gms_unstable_and_play_store_only() {
        for (process, directory, expected) in [
            (
                GMS_PROCESS,
                "/data/user/0/com.google.android.gms",
                PifTarget::Gms,
            ),
            (
                "com.google.android.gms.unstable:background",
                "/data/user/0/com.google.android.gms",
                PifTarget::Gms,
            ),
            (
                VENDING_PROCESS,
                "/data/user/0/com.android.vending",
                PifTarget::PlayStore,
            ),
            (
                VENDING_PROCESS,
                "/data/data/com.android.vending",
                PifTarget::PlayStore,
            ),
            (
                "com.android.vending:instant",
                "/data/user/0/com.android.vending",
                PifTarget::PlayStore,
            ),
        ] {
            for path in [Some(directory), None, Some("")] {
                assert_eq!(target_process(Some(process), path), Some(expected));
            }
        }
        for (process, directory) in [
            (
                "com.google.android.gms",
                "/data/user/0/com.google.android.gms",
            ),
            (
                "com.google.android.gms.unstable:",
                "/data/user/0/com.google.android.gms",
            ),
            (
                "com.android.vending.evil",
                "/data/user/0/com.android.vending",
            ),
            ("com.android.vending:", "/data/user/0/com.android.vending"),
            (VENDING_PROCESS, "/data/user/0/com.google.android.gms"),
            (GMS_PROCESS, "/data/user/0/com.android.vending"),
        ] {
            assert_eq!(target_process(Some(process), Some(directory)), None);
        }
        assert_eq!(target_process(Some("com.google.android.gms"), None), None);
        assert_eq!(target_process(None, None), None);
    }

    #[test]
    fn store_build_scope_is_independent_and_covers_the_complete_profile() {
        for build in [false, true] {
            for props in [false, true] {
                for vending in [false, true] {
                    let mut profile = test_profile();
                    profile.version = pif_common::PROFILE_VERSION;
                    profile.spoof_build = build;
                    profile.spoof_props = props;
                    profile.spoof_vending_build = vending;
                    profile.validate().unwrap();
                    assert_eq!(PifTarget::Gms.spoof_build(&profile), build);
                    assert_eq!(PifTarget::Gms.spoof_props(&profile), props);
                    assert_eq!(PifTarget::PlayStore.spoof_build(&profile), vending);
                    assert!(!PifTarget::PlayStore.spoof_props(&profile));
                    let fields: Vec<_> = PifTarget::PlayStore.build_fields(&profile).collect();
                    if vending {
                        let expected = profile.build_fields();
                        assert_eq!(fields.len(), expected.len());
                        assert_eq!(
                            fields.iter().map(|(name, _, _)| *name).collect::<Vec<_>>(),
                            [
                                "MANUFACTURER",
                                "MODEL",
                                "FINGERPRINT",
                                "BRAND",
                                "PRODUCT",
                                "DEVICE",
                                "RELEASE",
                                "ID",
                                "INCREMENTAL",
                                "TYPE",
                                "TAGS",
                                "SECURITY_PATCH"
                            ]
                        );
                        for (actual, expected) in fields.iter().zip(expected) {
                            assert_eq!(actual.0, expected.0);
                            assert_eq!(actual.1, expected.1);
                            assert_eq!(
                                std::mem::discriminant(&actual.2),
                                std::mem::discriminant(&expected.2)
                            );
                        }
                        assert!(!fields.iter().any(|(name, _, _)| matches!(
                            *name,
                            "SDK_INT" | "DEVICE_INITIAL_SDK_INT"
                        )));
                    } else {
                        assert!(fields.is_empty());
                    }
                    assert_eq!(
                        PifTarget::Gms.build_fields(&profile).count(),
                        if build { 12 } else { 0 }
                    );
                }
            }
        }
    }

    #[test]
    fn parses_unique_private_readable_file_mappings() {
        let maps = concat!(
            "7f000000-7f001000 r-xp 00000000 fe:01 42 /system/lib64/libone.so\n",
            "7f001000-7f002000 r--p 00001000 fe:01 42 /system/lib64/libone.so\n",
            "7f002000-7f003000 r-xp 00000000 fe:02 99 /data/app/libtwo.so\n",
            "7f003000-7f004000 r-xs 00000000 fe:03 100 /system/lib64/shared.so\n",
            "7f004000-7f005000 rw-p 00000000 fe:04 101 /system/lib64/writable.so\n",
            "7f005000-7f006000 r-xp 00000000 00:00 0 [vdso]\n",
        );
        let targets = parse_hook_targets(maps);
        assert_eq!(
            targets,
            vec![
                HookTarget {
                    device: libc::makedev(0xfe, 0x01),
                    inode: 42
                },
                HookTarget {
                    device: libc::makedev(0xfe, 0x02),
                    inode: 99
                },
                HookTarget {
                    device: libc::makedev(0xfe, 0x04),
                    inode: 101
                },
            ]
        );
    }

    #[test]
    fn maps_profile_values_to_bionic_properties() {
        let values = PropertyValues::from_profile(&test_profile()).unwrap();
        assert_eq!(
            values
                .value_for(b"ro.build.fingerprint")
                .unwrap()
                .to_bytes(),
            b"google/panther_beta/panther:14/AP2A.240905.003/1234567:user/release-keys"
        );
        // 进程内按 profile 原样返回，不抹成 1 号。
        assert_eq!(
            values
                .value_for(b"ro.vendor.build.security_patch")
                .unwrap()
                .to_bytes(),
            b"2024-09-05"
        );
        assert_eq!(
            values
                .value_for(b"ro.product.system.model")
                .unwrap()
                .to_bytes(),
            b"Pixel 7"
        );
        assert_eq!(
            values
                .value_for(b"ro.product.first_api_level")
                .unwrap()
                .to_bytes(),
            b"32"
        );
        assert_eq!(
            values.value_for(b"ro.build.product").unwrap().to_bytes(),
            b"panther"
        );
        assert_eq!(
            values.value_for(b"ro.product.name").unwrap().to_bytes(),
            b"panther_beta"
        );
        assert!(values.value_for(b"ro.boot.verifiedbootstate").is_none());
        assert!(values.value_for(b"ro.vendor.api_level").is_none());
        assert!(values.value_for(b"ro.board.api_level").is_none());
    }

    #[test]
    fn date_profile_only_spoofs_the_three_patch_properties() {
        let date = PifDateProfile::new("2026-12", "2026-11", "2026-10").unwrap();
        let values = PropertyValues::from_date(&date).unwrap();
        assert!(!values.full_profile());
        assert_eq!(
            values
                .value_for(b"ro.build.version.security_patch")
                .unwrap()
                .to_bytes(),
            b"2026-12-01"
        );
        assert_eq!(
            values
                .value_for(b"ro.vendor.build.security_patch")
                .unwrap()
                .to_bytes(),
            b"2026-11-01"
        );
        for name in [
            b"ro.boot.build.security_patch".as_slice(),
            b"ro.boot.image.build.security_patch".as_slice(),
            b"ro.vendor.boot_security_patch".as_slice(),
        ] {
            assert_eq!(values.value_for(name).unwrap().to_bytes(), b"2026-10-01");
        }
        assert!(values.value_for(b"ro.build.fingerprint").is_none());
        assert!(values.value_for(b"ro.product.model").is_none());
        assert!(values.value_for(b"ro.build.version.release").is_none());
    }

    #[test]
    fn uses_profile_launch_sdk_without_changing_board_or_vendor_api() {
        for sdk in [21, 32, 34, 37] {
            let mut profile = test_profile();
            profile.version = pif_common::PROFILE_VERSION;
            profile.device_initial_sdk_int = Some(sdk);
            let values = PropertyValues::from_profile(&profile).unwrap();
            assert_eq!(
                values
                    .value_for(b"ro.product.first_api_level")
                    .unwrap()
                    .to_bytes(),
                sdk.to_string().as_bytes()
            );
            assert_eq!(
                values
                    .value_for(b"ro.board.first_api_level")
                    .unwrap()
                    .to_bytes(),
                b"32"
            );
            assert!(values.value_for(b"ro.vendor.api_level").is_none());
        }
    }

    #[test]
    fn callback_values_accept_long_read_only_properties() {
        let mut profile = test_profile();
        profile.incremental = "1".repeat(32);
        profile.fingerprint = format!(
            "google/{}/{}:{}/{}/{}:{}/{}",
            profile.product,
            profile.device,
            profile.release,
            profile.id,
            profile.incremental,
            profile.build_type,
            profile.tags
        );
        assert!(profile.fingerprint.len() >= PROPERTY_VALUE_MAX);
        assert!(profile.fingerprint.len() <= pif_common::MAX_VALUE_BYTES);
        let values = PropertyValues::from_profile(&profile).unwrap();
        let fingerprint = values.value_for(b"ro.build.fingerprint").unwrap();
        assert_eq!(fingerprint.to_bytes(), profile.fingerprint.as_bytes());
        assert_eq!(legacy_replacement_value(fingerprint), LONG_LEGACY_ERROR);

        let short = CString::new("x".repeat(PROPERTY_VALUE_MAX - 1)).unwrap();
        assert_eq!(
            legacy_replacement_value(short.as_c_str()).to_bytes().len(),
            PROPERTY_VALUE_MAX - 1
        );
        for length in [PROPERTY_VALUE_MAX, pif_common::MAX_VALUE_BYTES] {
            let long = CString::new("x".repeat(length)).unwrap();
            let legacy = legacy_replacement_value(&long);
            assert_eq!(legacy, LONG_LEGACY_ERROR);
            assert!(legacy.to_bytes_with_nul().len() <= PROPERTY_VALUE_MAX);
        }
    }

    #[test]
    fn android_legacy_read_spoofs_with_null_or_truncated_output_name() {
        initialize_property_spoof(&test_profile()).unwrap();
        let original = resolve_symbol_address(PROPERTY_READ_LEGACY_SYMBOL).unwrap();
        let name = c"ro.product.system_ext.manufacturer";
        assert!(name.to_bytes().len() >= 32);
        // An aligned, owned prop_info fixture read by the actual bionic API.
        // No system property mapping or libc code is changed by this test.
        let mut storage = [0u32; 64];
        let bytes = unsafe {
            std::slice::from_raw_parts_mut(storage.as_mut_ptr().cast::<u8>(), storage.len() * 4)
        };
        bytes[..4].copy_from_slice(&(8u32 << 24).to_ne_bytes());
        bytes[4..13].copy_from_slice(b"original\0");
        bytes[96..96 + name.to_bytes_with_nul().len()].copy_from_slice(name.to_bytes_with_nul());
        let property = bytes.as_ptr().cast();
        for with_name in [false, true] {
            let mut output_name = [0xa5u8; 32 + 8];
            let name_ptr = if with_name {
                output_name[4..].as_mut_ptr().cast()
            } else {
                ptr::null_mut()
            };
            let mut output = [0xa5u8; PROPERTY_VALUE_MAX + 8];
            let length = forward_property_read_legacy(
                original,
                property,
                name_ptr,
                output[4..].as_mut_ptr().cast(),
            );
            assert_eq!(length, 6);
            assert_eq!(&output[4..11], b"Google\0");
            assert_eq!(&output[..4], &[0xa5; 4]);
            assert_eq!(&output[output.len() - 4..], &[0xa5; 4]);
            if with_name {
                assert_eq!(&output_name[4..35], &name.to_bytes()[..31]);
                assert_eq!(output_name[35], 0);
                assert_eq!(&output_name[..4], &[0xa5; 4]);
                assert_eq!(&output_name[36..], &[0xa5; 4]);
            } else {
                assert_eq!(output_name, [0xa5; 40]);
            }
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn decodes_android_15_property_callback_wrapper() {
        let instructions = [
            0xaa00_03e8,
            0xaa02_03e3,
            0xaa01_03e2,
            0xd503_201f,
            0x1041_1dc0,
            0xaa08_03e1,
            0x17ff_88f2,
        ];
        assert_eq!(
            decode_property_read_dispatch(&instructions, 0x7a660).unwrap(),
            PropertyReadDispatch {
                instance: 0xfca28,
                method: 0x5ca40,
                wrapper_bytes: 28
            }
        );
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn decodes_bti_and_adrp_property_callback_wrapper() {
        // The instruction PC is in a different 4 KiB subpage of its 16 KiB
        // kernel page, proving ADRP keeps its architectural 4 KiB semantics.
        let base = 0x1000_7000usize;
        let instance = 0x1001_6abcusize;
        let method = 0x0ff0_2000usize;
        let instructions = [
            0xd503_245f,
            0xaa00_03e8,
            0xaa02_03e3,
            0xaa01_03e2,
            encode_adrp(0, base + 16, instance),
            encode_add_immediate(0, 0, instance & 0xfff),
            0xaa08_03e1,
            encode_branch(base + 28, method),
        ];
        assert_eq!(
            decode_property_read_dispatch(&instructions, base).unwrap(),
            PropertyReadDispatch {
                instance,
                method,
                wrapper_bytes: 32
            }
        );
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn rejects_unknown_or_incorrect_callback_wrappers() {
        let base = 0x2000usize;
        let instance = 0x3000usize;
        let method = 0x1000usize;
        let valid = [
            0xaa02_03e3,
            0xaa01_03e2,
            0xaa00_03e1,
            encode_adr(0, base + 12, instance),
            encode_branch(base + 16, method),
        ];
        let decoded = decode_property_read_dispatch(&valid, base).unwrap();
        assert_eq!(decoded.wrapper_bytes, 20);
        assert!(decoded.wrapper_bytes < INLINE_PATCH_BYTES);

        let mut unknown = valid;
        unknown[1] = 0xd65f_03c0;
        assert!(decode_property_read_dispatch(&unknown, base).is_err());

        let mut incorrect = valid;
        incorrect[0] = 0xaa01_03e3;
        assert!(decode_property_read_dispatch(&incorrect, base).is_err());

        let mut call = valid;
        call[4] |= 0x8000_0000;
        assert!(decode_property_read_dispatch(&call, base).is_err());
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn parses_smaps_security_flags_and_permissions() {
        let mappings = parse_smaps_mappings(concat!(
            "1000-4000 r-xp 00000000 07:01 42 /apex/runtime/lib64/bionic/libc.so\n",
            "Size:                 12 kB\n",
            "VmFlags: rd ex mr mw me bt\n",
            "4000-8000 rw-p 00000000 00:00 0 [anon:.bss]\n",
            "Size:                 16 kB\n",
            "VmFlags: rd wr mr mw me mt\n",
        ));
        assert_eq!(mappings.len(), 2);
        assert!(mappings[0].private);
        assert!(mappings[0].readable());
        assert!(mappings[0].executable());
        assert!(!mappings[0].writable());
        assert!(mappings[0].bti);
        assert!(!mappings[0].mte);
        assert!(mappings[1].writable());
        assert!(mappings[1].mte);
        assert_eq!(
            mapping_containing(&mappings, 0x3ff0, 0x10),
            Some(&mappings[0])
        );
        assert!(mapping_containing(&mappings, 0x3ff0, 0x11).is_none());
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn computes_4k_and_16k_patch_page_ranges() {
        assert_eq!(patch_page_range(0x1ff0, 24, 4096), Some((0x1000, 0x2000)));
        assert_eq!(
            patch_page_range(0x4ff0, 24, 16 * 1024),
            Some((0x4000, 16 * 1024))
        );
        assert_eq!(
            patch_page_range(0x7ff0, 24, 16 * 1024),
            Some((0x4000, 32 * 1024))
        );
        assert!(patch_page_range(usize::MAX - 4, 24, 4096).is_none());
        assert!(patch_page_range(0x1000, 24, 0).is_none());
        assert!(patch_page_range(0x1000, 24, 6000).is_none());
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn recognizes_only_call_compatible_bti_landings() {
        for instruction in [0xd503_245f, 0xd503_24df, 0xd503_233f, 0xd503_237f] {
            assert!(is_call_compatible_landing_pad(instruction));
        }
        for instruction in [0xd503_201f, 0xd503_241f, 0xd503_249f, 0xd65f_03c0] {
            assert!(!is_call_compatible_landing_pad(instruction));
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    #[ignore = "mutates process-local libc; run explicitly on an Android device"]
    fn android_runtime_installs_callback_hook_without_permission_drift() {
        initialize_property_spoof(&test_profile()).unwrap();
        let target = resolve_symbol_address(PROPERTY_READ_SYMBOL).unwrap();
        let before = parse_smaps_mappings(&fs::read_to_string("/proc/self/smaps").unwrap());
        let before_target = mapping_containing(&before, target as usize, INLINE_PATCH_BYTES)
            .unwrap()
            .clone();
        let before_rwx: Vec<(usize, usize)> = before
            .iter()
            .filter(|mapping| mapping.writable() && mapping.executable())
            .map(|mapping| (mapping.start, mapping.end))
            .collect();

        assert_eq!(install_inline_property_hook().unwrap(), INLINE_PATCH_BYTES);

        let after = parse_smaps_mappings(&fs::read_to_string("/proc/self/smaps").unwrap());
        let after_target = mapping_containing(&after, target as usize, INLINE_PATCH_BYTES).unwrap();
        assert_eq!(after_target.protection, before_target.protection);
        assert_eq!(after_target.bti, before_target.bti);
        assert_eq!(after_target.mte, before_target.mte);
        let after_rwx: Vec<(usize, usize)> = after
            .iter()
            .filter(|mapping| mapping.writable() && mapping.executable())
            .map(|mapping| (mapping.start, mapping.end))
            .collect();
        assert_eq!(after_rwx, before_rwx);

        let find: PropertyFind =
            unsafe { std::mem::transmute(resolve_symbol_address(PROPERTY_FIND_SYMBOL).unwrap()) };
        let read: PropertyReadCallbackApi = unsafe { std::mem::transmute(target) };
        let property = unsafe { find(c"ro.build.fingerprint".as_ptr()) };
        assert!(!property.is_null());
        let mut probe = PropertyProbe::default();
        unsafe {
            read(
                property,
                Some(property_probe_callback),
                (&mut probe as *mut PropertyProbe).cast(),
            );
        }
        assert_eq!(
            probe.value.as_deref(),
            Some(test_profile().fingerprint.as_str())
        );
    }

    #[cfg(target_arch = "aarch64")]
    fn encode_adr(destination: u32, pc: usize, target: usize) -> u32 {
        let delta = target as i64 - pc as i64;
        assert!((-(1 << 20)..(1 << 20)).contains(&delta));
        let immediate = (delta as u64) & 0x1f_ffff;
        0x1000_0000
            | (((immediate as u32) & 0x3) << 29)
            | ((((immediate as u32) >> 2) & 0x7ffff) << 5)
            | destination
    }

    #[cfg(target_arch = "aarch64")]
    fn encode_adrp(destination: u32, pc: usize, target: usize) -> u32 {
        let pc_page = pc & !0xfff;
        let target_page = target & !0xfff;
        let delta = (target_page as i64 - pc_page as i64) / 4096;
        assert!((-(1 << 20)..(1 << 20)).contains(&delta));
        let immediate = (delta as u64) & 0x1f_ffff;
        0x9000_0000
            | (((immediate as u32) & 0x3) << 29)
            | ((((immediate as u32) >> 2) & 0x7ffff) << 5)
            | destination
    }

    #[cfg(target_arch = "aarch64")]
    fn encode_add_immediate(destination: u32, source: u32, immediate: usize) -> u32 {
        assert!(immediate < 4096);
        0x9100_0000 | ((immediate as u32) << 10) | (source << 5) | destination
    }

    #[cfg(target_arch = "aarch64")]
    fn encode_branch(pc: usize, target: usize) -> u32 {
        let delta = target as i64 - pc as i64;
        assert_eq!(delta % 4, 0);
        let immediate = delta / 4;
        assert!((-(1 << 25)..(1 << 25)).contains(&immediate));
        0x1400_0000 | ((immediate as u32) & 0x03ff_ffff)
    }

    #[test]
    fn selects_first_backup_after_deferred_commit() {
        let first_value = ();
        let second_value = ();
        let first = &first_value as *const ();
        let second = &second_value as *const ();
        assert_eq!(first_non_null(&[ptr::null(), first, second]), first);
        assert_eq!(first_non_null(&[ptr::null(), ptr::null()]), ptr::null());
    }
}
