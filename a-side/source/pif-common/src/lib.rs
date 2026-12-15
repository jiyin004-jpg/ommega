use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

pub const MAX_CATALOG_BYTES: usize = 64 * 1024;
pub const MAX_CATALOG_ENTRIES: usize = 64;
pub const MAX_PROP_BYTES: usize = 4 * 1024;
pub const MAX_BUILD_PROP_BYTES: usize = 64 * 1024;
pub const MAX_PROFILE_BYTES: usize = 4 * 1024;
pub const MAX_VALUE_BYTES: usize = 126;
pub const PROFILE_VERSION: u32 = 2;
pub const DEFAULT_INITIAL_SDK_INT: i32 = 32;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeviceEntry {
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    pub product: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PifProfile {
    pub version: u32,
    pub model: String,
    pub product: String,
    pub manufacturer: String,
    pub fingerprint: String,
    pub brand: String,
    pub device: String,
    pub release: String,
    pub id: String,
    pub incremental: String,
    pub build_type: String,
    pub tags: String,
    pub security_patch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_initial_sdk_int: Option<i32>,
    #[serde(default = "enabled_by_default", skip_serializing_if = "is_enabled")]
    pub spoof_build: bool,
    #[serde(default = "enabled_by_default", skip_serializing_if = "is_enabled")]
    pub spoof_props: bool,
    #[serde(default, skip_serializing_if = "is_disabled")]
    pub spoof_vending_build: bool,
    /// 进程内注入的补丁日期是否抹成当月 1 号。
    ///
    /// `false`（默认）按 profile 原值给 GMS 看（`2026-11-05`），`true` 则给 `2026-11-01`。
    /// 只影响 PIF 载荷注入的属性读，不动系统属性和证书。
    #[serde(default, skip_serializing_if = "is_disabled")]
    pub patch_day01: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub android_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk_int: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk_full: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_security_patch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_security_patch: Option<String>,
}

fn enabled_by_default() -> bool {
    true
}

fn is_enabled(value: &bool) -> bool {
    *value
}

fn is_disabled(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SourceProfile {
    fingerprint: String,
    manufacturer: String,
    model: String,
    security_patch: String,
    device_initial_sdk_int: Option<i32>,
    board: Option<String>,
    hardware: Option<String>,
    display_id: Option<String>,
    host: Option<String>,
    user: Option<String>,
    build_time: Option<String>,
    android_version: Option<String>,
    codename: Option<String>,
    sdk_int: Option<String>,
    sdk_full: Option<String>,
    vendor_security_patch: Option<String>,
    boot_security_patch: Option<String>,
}

#[derive(Debug, Clone, Copy)]
struct FingerprintParts<'a> {
    brand: &'a str,
    product: &'a str,
    device: &'a str,
    release: &'a str,
    id: &'a str,
    incremental: &'a str,
    build_type: &'a str,
    tags: &'a str,
}

impl DeviceEntry {
    pub fn validate(&self) -> Result<(), String> {
        validate_display_value("model", &self.model)?;
        if let Some(display) = &self.display {
            validate_display_value("display", display)?;
        }
        validate_product(&self.product)
    }
}

impl PifProfile {
    pub fn from_source(selected: &DeviceEntry, contents: &[u8]) -> Result<Self, String> {
        selected.validate()?;
        let source = parse_source_profile(contents)?;
        if source.model != selected.model {
            return Err("profile MODEL does not match the selected catalog entry".to_string());
        }

        // Keep the parsed components independent from the source string so the
        // validated source can be moved into the stored profile below.
        let fingerprint_value = source.fingerprint.clone();
        let fingerprint = parse_fingerprint(&fingerprint_value)?;
        if fingerprint.product != selected.product {
            return Err("fingerprint PRODUCT does not match the selected product".to_string());
        }
        if fingerprint.build_type != "user" || fingerprint.tags != "release-keys" {
            return Err("fingerprint must describe a user/release-keys build".to_string());
        }
        validate_security_patch_date(&source.security_patch)?;

        let profile = Self {
            version: PROFILE_VERSION,
            model: source.model,
            product: fingerprint.product.to_string(),
            manufacturer: source.manufacturer,
            fingerprint: source.fingerprint,
            brand: fingerprint.brand.to_string(),
            device: fingerprint.device.to_string(),
            release: fingerprint.release.to_string(),
            id: fingerprint.id.to_string(),
            incremental: fingerprint.incremental.to_string(),
            build_type: fingerprint.build_type.to_string(),
            tags: fingerprint.tags.to_string(),
            security_patch: source.security_patch,
            device_initial_sdk_int: source.device_initial_sdk_int,
            spoof_build: true,
            spoof_props: true,
            // 面板拉一份新 profile 时三个开关默认全开（含 Play 商店）。
            spoof_vending_build: true,
            patch_day01: false,
            board: source.board,
            hardware: source.hardware,
            display_id: source.display_id,
            host: source.host,
            user: source.user,
            build_time: source.build_time,
            android_version: source.android_version,
            codename: source.codename,
            sdk_int: source.sdk_int,
            sdk_full: source.sdk_full,
            vendor_security_patch: source.vendor_security_patch,
            boot_security_patch: source.boot_security_patch,
        };
        profile.validate()?;
        Ok(profile)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !matches!(self.version, 1 | PROFILE_VERSION) {
            return Err(format!("unsupported PIF profile version {}", self.version));
        }
        if self.version == 1
            && (self.device_initial_sdk_int.is_some()
                || !self.spoof_build
                || !self.spoof_props
                || self.spoof_vending_build
                || self.patch_day01
                || self.board.is_some()
                || self.hardware.is_some()
                || self.display_id.is_some()
                || self.host.is_some()
                || self.user.is_some()
                || self.build_time.is_some()
                || self.android_version.is_some()
                || self.codename.is_some()
                || self.sdk_int.is_some()
                || self.sdk_full.is_some()
                || self.vendor_security_patch.is_some()
                || self.boot_security_patch.is_some())
        {
            return Err("extended PIF settings require profile version 2".to_string());
        }
        if self.device_initial_sdk_int.is_some_and(|sdk| sdk <= 0) {
            return Err("DEVICE_INITIAL_SDK_INT must be a positive 32-bit integer".to_string());
        }
        validate_optional_component("BOARD", &self.board)?;
        validate_optional_component("HARDWARE", &self.hardware)?;
        validate_optional_component("DISPLAY", &self.display_id)?;
        validate_optional_component("HOST", &self.host)?;
        validate_optional_component("USER", &self.user)?;
        validate_optional_digits("TIMESTAMP", &self.build_time)?;
        validate_optional_component("ANDROID_VERSION", &self.android_version)?;
        validate_optional_component("CODENAME", &self.codename)?;
        validate_optional_digits("SDK_INT", &self.sdk_int)?;
        validate_optional_sdk_full(&self.sdk_full)?;
        validate_optional_security_patch(&self.vendor_security_patch)?;
        validate_optional_security_patch(&self.boot_security_patch)?;
        validate_display_value("model", &self.model)?;
        validate_product(&self.product)?;
        validate_display_value("manufacturer", &self.manufacturer)?;
        validate_security_patch_date(&self.security_patch)?;

        let parts = parse_fingerprint(&self.fingerprint)?;
        let expected = [
            ("brand", self.brand.as_str(), parts.brand),
            ("product", self.product.as_str(), parts.product),
            ("device", self.device.as_str(), parts.device),
            ("release", self.release.as_str(), parts.release),
            ("id", self.id.as_str(), parts.id),
            ("incremental", self.incremental.as_str(), parts.incremental),
            ("build_type", self.build_type.as_str(), parts.build_type),
            ("tags", self.tags.as_str(), parts.tags),
        ];
        for (name, actual, from_fingerprint) in expected {
            validate_component(name, actual)?;
            if actual != from_fingerprint {
                return Err(format!("stored {name} does not match fingerprint"));
            }
        }
        if self.build_type != "user" || self.tags != "release-keys" {
            return Err("stored fingerprint must describe a user/release-keys build".to_string());
        }
        Ok(())
    }

    pub fn to_canonical_json(&self) -> Result<String, String> {
        self.validate()?;
        let json = serde_json::to_string(self)
            .map_err(|error| format!("failed to serialize PIF profile: {error}"))?;
        if json.len() > MAX_PROFILE_BYTES {
            return Err("serialized PIF profile exceeds the 4 KiB limit".to_string());
        }
        Ok(json)
    }

    pub fn from_json(contents: &[u8]) -> Result<Self, String> {
        if contents.len() > MAX_PROFILE_BYTES {
            return Err("PIF profile exceeds the 4 KiB limit".to_string());
        }
        let profile: Self = serde_json::from_slice(contents)
            .map_err(|error| format!("invalid PIF profile JSON: {error}"))?;
        profile.validate()?;
        Ok(profile)
    }

    pub fn initial_sdk_int(&self) -> i32 {
        self.device_initial_sdk_int
            .unwrap_or(DEFAULT_INITIAL_SDK_INT)
    }

    /// 生成内置 PIF 引擎读的配置 JSON（COPG-VD 字段格式）。
    pub fn engine_config_json(&self) -> Result<String, String> {
        self.validate()?;
        let patch = if self.patch_day01 {
            first_of_month(&self.security_patch)
        } else {
            self.security_patch.clone()
        };
        let targets: &[&str] = if self.spoof_vending_build {
            &[
                "com.google.android.gms",
                "com.google.android.gms.unstable",
                "com.google.android.gms.persistent",
                "com.android.vending",
            ]
        } else {
            &[
                "com.google.android.gms",
                "com.google.android.gms.unstable",
                "com.google.android.gms.persistent",
            ]
        };
        let mut device = serde_json::Map::new();
        device.insert("BRAND".to_string(), serde_json::json!(self.brand));
        device.insert("DEVICE".to_string(), serde_json::json!(self.device));
        device.insert(
            "MANUFACTURER".to_string(),
            serde_json::json!(self.manufacturer),
        );
        device.insert("MODEL".to_string(), serde_json::json!(self.model));
        device.insert(
            "FINGERPRINT".to_string(),
            serde_json::json!(self.fingerprint),
        );
        device.insert("PRODUCT".to_string(), serde_json::json!(self.product));
        device.insert("ID".to_string(), serde_json::json!(self.id));
        device.insert(
            "INCREMENTAL".to_string(),
            serde_json::json!(self.incremental),
        );
        device.insert("SECURITY_PATCH".to_string(), serde_json::json!(patch));
        device.insert(
            "FIRST_API_LEVEL".to_string(),
            serde_json::json!(self.initial_sdk_int().to_string()),
        );
        device.insert(
            "ANDROID_VERSION".to_string(),
            serde_json::json!(self.android_version.as_deref().unwrap_or(&self.release)),
        );
        let optional = [
            ("BOARD", &self.board),
            ("HARDWARE", &self.hardware),
            ("DISPLAY", &self.display_id),
            ("HOST", &self.host),
            ("USER", &self.user),
            ("TIMESTAMP", &self.build_time),
            ("CODENAME", &self.codename),
            ("SDK_INT", &self.sdk_int),
            ("SDK_FULL", &self.sdk_full),
        ];
        for (key, value) in optional {
            if let Some(value) = value {
                device.insert(key.to_string(), serde_json::json!(value));
            }
        }
        let config = serde_json::json!({
            "scope_mode": "playstore",
            "scope_playstore_targets": targets,
            "COPG-VD": device,
            "motor_jni": self.spoof_build,
            "motor_prop_hook": self.spoof_props,
            "prop_method": if self.spoof_props { "mmap" } else { "off" },
            "motor_drm": false,
            "verbose_logs": false,
            "COPG-VD-Settings": {
                "autoupdate": false,
                "resetprop": false,
                "spoof_version": "force",
            },
        });
        let text = serde_json::to_string(&config)
            .map_err(|error| format!("failed to serialize PIF engine config: {error}"))?;
        if text.len() > MAX_PROFILE_BYTES {
            return Err("serialized PIF engine config exceeds the 4 KiB limit".to_string());
        }
        Ok(text)
    }
}

pub fn parse_catalog(contents: &[u8]) -> Result<Vec<DeviceEntry>, String> {
    if contents.len() > MAX_CATALOG_BYTES {
        return Err("PIF device catalog exceeds the 64 KiB limit".to_string());
    }
    let entries: Vec<DeviceEntry> = serde_json::from_slice(contents)
        .map_err(|error| format!("invalid PIF device catalog JSON: {error}"))?;
    if entries.is_empty() {
        return Err("PIF device catalog is empty".to_string());
    }
    if entries.len() > MAX_CATALOG_ENTRIES {
        return Err(format!(
            "PIF device catalog contains more than {MAX_CATALOG_ENTRIES} entries"
        ));
    }

    let mut products = BTreeSet::new();
    for entry in &entries {
        entry.validate()?;
        if !products.insert(entry.product.as_str()) {
            return Err(format!(
                "PIF device catalog contains duplicate product {}",
                entry.product
            ));
        }
    }
    Ok(entries)
}

/// 补丁日期统一成当月 1 号（安全补丁的惯例）。
///
/// PIF 的设备表给的是 `2026-11-05` 这种（Google 每月 5 号发），而我们证书和
/// 系统属性那边的日一律是 01。进程内伪装必须跟着同一个值，不然 GMS 读属性
/// 得到 05、证书是 01，一比就露。形状不对的输入原样返回，交给调用方校验。
pub fn first_of_month(patch: &str) -> String {
    let text = patch.trim();
    let mut fields = text.split('-');
    let (Some(year), Some(month)) = (fields.next(), fields.next()) else {
        return text.to_string();
    };
    if year.len() != 4 || month.len() != 2 || !fields.next().map(|d| d.len() == 2).unwrap_or(true) {
        return text.to_string();
    }
    if year.parse::<u32>().is_err() || month.parse::<u32>().is_err() {
        return text.to_string();
    }
    format!("{year}-{month}-01")
}

#[cfg(test)]
mod first_of_month_tests {
    use super::first_of_month;

    #[test]
    fn day_is_forced_to_first() {
        assert_eq!(first_of_month("2026-11-05"), "2026-11-01");
        assert_eq!(first_of_month("2024-09-01"), "2024-09-01");
    }

    #[test]
    fn odd_input_is_left_alone() {
        assert_eq!(first_of_month("auto"), "auto");
        assert_eq!(first_of_month("2026-11"), "2026-11");
    }
}

pub fn validate_product(value: &str) -> Result<(), String> {
    validate_length_and_ascii("product", value)?;
    let mut bytes = value.bytes();
    let Some(first) = bytes.next() else {
        return Err("product must not be empty".to_string());
    };
    if !first.is_ascii_alphanumeric() {
        return Err("product must start with an ASCII letter or digit".to_string());
    }
    if !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')) {
        return Err("product contains an unsupported character".to_string());
    }
    if value.contains("..") || value.starts_with('.') {
        return Err("product must not contain path traversal".to_string());
    }
    Ok(())
}

fn parse_source_profile(contents: &[u8]) -> Result<SourceProfile, String> {
    if contents.len() > MAX_BUILD_PROP_BYTES {
        return Err("PIF source profile exceeds the 64 KiB limit".to_string());
    }
    let text = std::str::from_utf8(contents)
        .map_err(|error| format!("PIF source profile is not UTF-8: {error}"))?;
    if text.contains('\0') {
        return Err("PIF source profile contains NUL".to_string());
    }
    let normalized = text.replace("\r\n", "\n");
    if normalized.contains('\r') {
        return Err("PIF source profile contains an invalid line ending".to_string());
    }
    if normalized
        .lines()
        .any(|line| line.trim_start().starts_with("ro.") && line.contains('='))
    {
        return parse_build_prop_source(&normalized);
    }
    if contents.len() > MAX_PROP_BYTES {
        return Err("PIF source profile exceeds the 4 KiB limit".to_string());
    }

    let mut fingerprint = None;
    let mut manufacturer = None;
    let mut model = None;
    let mut security_patch = None;
    let mut device_initial_sdk_int = None;
    let mut board = None;
    let mut hardware = None;
    let mut display_id = None;
    let mut host = None;
    let mut user = None;
    let mut build_time = None;
    let mut android_version = None;
    let mut codename = None;
    let mut sdk_int = None;
    let mut sdk_full = None;
    let mut vendor_security_patch = None;
    let mut boot_security_patch = None;
    for (index, line) in normalized.split('\n').enumerate() {
        if line.is_empty() && index + 1 == normalized.split('\n').count() {
            continue;
        }
        if line.is_empty() {
            return Err("PIF source profile contains an empty line".to_string());
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("PIF source profile line {} has no '='", index + 1))?;
        validate_length_and_ascii(key, value)?;
        let slot = match key {
            "FINGERPRINT" => &mut fingerprint,
            "MANUFACTURER" => &mut manufacturer,
            "MODEL" => &mut model,
            "SECURITY_PATCH" => &mut security_patch,
            "DEVICE_INITIAL_SDK_INT" => &mut device_initial_sdk_int,
            "BOARD" => &mut board,
            "HARDWARE" => &mut hardware,
            "DISPLAY" => &mut display_id,
            "HOST" => &mut host,
            "USER" => &mut user,
            "TIMESTAMP" => &mut build_time,
            "ANDROID_VERSION" => &mut android_version,
            "CODENAME" => &mut codename,
            "SDK_INT" => &mut sdk_int,
            "SDK_FULL" => &mut sdk_full,
            "VENDOR_SECURITY_PATCH" => &mut vendor_security_patch,
            "BOOT_SECURITY_PATCH" => &mut boot_security_patch,
            _ => return Err(format!("PIF source profile contains unknown key {key}")),
        };
        if slot.replace(value.to_string()).is_some() {
            return Err(format!("PIF source profile contains duplicate key {key}"));
        }
    }

    let device_initial_sdk_int = if let Some(value) = device_initial_sdk_int {
        if !value.bytes().all(|byte| byte.is_ascii_digit())
            || !matches!(value.parse::<i32>(), Ok(sdk) if sdk > 0)
        {
            return Err("DEVICE_INITIAL_SDK_INT must be a positive 32-bit integer".to_string());
        }
        Some(value.parse::<i32>().map_err(|error| error.to_string())?)
    } else {
        None
    };

    let source = SourceProfile {
        fingerprint: fingerprint
            .ok_or_else(|| "PIF source profile lacks FINGERPRINT".to_string())?,
        manufacturer: manufacturer
            .ok_or_else(|| "PIF source profile lacks MANUFACTURER".to_string())?,
        model: model.ok_or_else(|| "PIF source profile lacks MODEL".to_string())?,
        security_patch: security_patch
            .ok_or_else(|| "PIF source profile lacks SECURITY_PATCH".to_string())?,
        device_initial_sdk_int,
        board,
        hardware,
        display_id,
        host,
        user,
        build_time,
        android_version,
        codename,
        sdk_int,
        sdk_full,
        vendor_security_patch,
        boot_security_patch,
    };
    validate_optional_component("BOARD", &source.board)?;
    validate_optional_component("HARDWARE", &source.hardware)?;
    validate_optional_component("DISPLAY", &source.display_id)?;
    validate_optional_component("HOST", &source.host)?;
    validate_optional_component("USER", &source.user)?;
    validate_optional_digits("TIMESTAMP", &source.build_time)?;
    validate_optional_component("ANDROID_VERSION", &source.android_version)?;
    validate_optional_component("CODENAME", &source.codename)?;
    validate_optional_digits("SDK_INT", &source.sdk_int)?;
    validate_optional_sdk_full(&source.sdk_full)?;
    validate_optional_security_patch(&source.vendor_security_patch)?;
    validate_optional_security_patch(&source.boot_security_patch)?;
    validate_display_value("MANUFACTURER", &source.manufacturer)?;
    validate_display_value("MODEL", &source.model)?;
    Ok(source)
}

fn parse_build_prop_source(text: &str) -> Result<SourceProfile, String> {
    let mut values: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
    for (index, raw_line) in text.lines().enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("build.prop line {} has no '='", index + 1))?;
        if key.is_empty() || key.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(format!("build.prop line {} has an invalid key", index + 1));
        }
        values.insert(key, value);
    }
    let first = |keys: &[&str]| -> Option<String> {
        keys.iter().find_map(|key| {
            values
                .get(*key)
                .copied()
                .filter(|value| !value.trim().is_empty())
                .map(str::to_string)
        })
    };
    let product_field = |field: &str| -> Option<String> {
        let order = values
            .get("ro.product.property_source_order")
            .copied()
            .unwrap_or("");
        for source in order.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let key = format!("ro.product.{source}.{field}");
            if let Some(value) = values
                .get(key.as_str())
                .copied()
                .filter(|value| !value.trim().is_empty())
            {
                return Some(value.to_string());
            }
        }
        None
    };
    let brand = first(&["ro.product.brand"]).or_else(|| product_field("brand"));
    let product = first(&["ro.product.name"]).or_else(|| product_field("name"));
    let device = first(&["ro.product.device"]).or_else(|| product_field("device"));
    let fingerprint = match first(&["ro.build.fingerprint"]) {
        Some(value) => value,
        None => {
            let brand = brand
                .as_deref()
                .ok_or_else(|| "build.prop lacks ro.product.brand".to_string())?;
            let product = product
                .as_deref()
                .ok_or_else(|| "build.prop lacks ro.product.name".to_string())?;
            let device = device
                .as_deref()
                .ok_or_else(|| "build.prop lacks ro.product.device".to_string())?;
            let release = first(&["ro.build.version.release"])
                .ok_or_else(|| "build.prop lacks ro.build.version.release".to_string())?;
            let id = first(&["ro.build.id"])
                .ok_or_else(|| "build.prop lacks ro.build.id".to_string())?;
            let incremental = first(&["ro.build.version.incremental"])
                .ok_or_else(|| "build.prop lacks ro.build.version.incremental".to_string())?;
            let build_type = first(&["ro.build.type"])
                .ok_or_else(|| "build.prop lacks ro.build.type".to_string())?;
            let tags = first(&["ro.build.tags"])
                .ok_or_else(|| "build.prop lacks ro.build.tags".to_string())?;
            format!("{brand}/{product}/{device}:{release}/{id}/{incremental}:{build_type}/{tags}")
        }
    };
    let manufacturer = product_field("manufacturer")
        .or_else(|| {
            first(&[
                "ro.product.system_dlkm.manufacturer",
                "ro.product.manufacturer_for_attestation",
                "ro.product.manufacturer",
                "ro.product.odm.manufacturer",
                "ro.product.vendor.manufacturer",
            ])
        })
        .ok_or_else(|| "build.prop lacks manufacturer".to_string())?;
    let model = product_field("model")
        .or_else(|| {
            first(&[
                "ro.product.system_dlkm.model",
                "ro.product.model_for_attestation",
                "ro.product.model",
                "ro.product.odm.model",
                "ro.product.vendor.model",
            ])
        })
        .ok_or_else(|| "build.prop lacks model".to_string())?;
    let security_patch = first(&["ro.build.version.security_patch"])
        .ok_or_else(|| "build.prop lacks ro.build.version.security_patch".to_string())?;
    let device_initial_sdk_int =
        match first(&["ro.product.first_api_level", "ro.board.first_api_level"]) {
            Some(value) => {
                if !value.bytes().all(|byte| byte.is_ascii_digit())
                    || !matches!(value.parse::<i32>(), Ok(sdk) if sdk > 0)
                {
                    return Err(
                        "DEVICE_INITIAL_SDK_INT must be a positive 32-bit integer".to_string()
                    );
                }
                Some(value.parse::<i32>().map_err(|error| error.to_string())?)
            }
            None => None,
        };
    let board = first(&["ro.product.board"]);
    let hardware = first(&["ro.hardware", "ro.boot.hardware"]);
    let display_id = first(&["ro.build.display.id", "ro.product.build.id", "ro.build.id"]);
    let host = first(&["ro.build.host"]);
    let user = first(&["ro.build.user"]);
    let build_time = first(&["ro.build.date.utc"]);
    let android_version = first(&["ro.build.version.release"]);
    let codename = first(&["ro.build.version.codename"]);
    let sdk_int = first(&["ro.build.version.sdk"]);
    let sdk_full = first(&["ro.build.version.sdk_full"]);
    let vendor_security_patch =
        first(&["ro.vendor.build.security_patch"]).or_else(|| Some(security_patch.clone()));
    let boot_security_patch = first(&[
        "ro.boot.image.build.security_patch",
        "ro.boot.build.security_patch",
        "ro.vendor.boot_security_patch",
    ])
    .or_else(|| {
        first(&["ro.bootimage.build.date.utc"])
            .and_then(|value| value.parse::<i64>().ok())
            .and_then(epoch_to_month_date)
    });
    let source = SourceProfile {
        fingerprint,
        manufacturer,
        model,
        security_patch,
        device_initial_sdk_int,
        board,
        hardware,
        display_id,
        host,
        user,
        build_time,
        android_version,
        codename,
        sdk_int,
        sdk_full,
        vendor_security_patch,
        boot_security_patch,
    };
    validate_optional_component("BOARD", &source.board)?;
    validate_optional_component("HARDWARE", &source.hardware)?;
    validate_optional_component("DISPLAY", &source.display_id)?;
    validate_optional_component("HOST", &source.host)?;
    validate_optional_component("USER", &source.user)?;
    validate_optional_digits("TIMESTAMP", &source.build_time)?;
    validate_optional_component("ANDROID_VERSION", &source.android_version)?;
    validate_optional_component("CODENAME", &source.codename)?;
    validate_optional_digits("SDK_INT", &source.sdk_int)?;
    validate_optional_sdk_full(&source.sdk_full)?;
    validate_optional_security_patch(&source.vendor_security_patch)?;
    validate_optional_security_patch(&source.boot_security_patch)?;
    validate_display_value("MANUFACTURER", &source.manufacturer)?;
    validate_display_value("MODEL", &source.model)?;
    Ok(source)
}

fn epoch_to_month_date(epoch: i64) -> Option<String> {
    if epoch <= 0 {
        return None;
    }
    let days = epoch.div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    if !(2000..=9999).contains(&year) || !(1..=12).contains(&m) || d <= 0 {
        return None;
    }
    Some(format!("{year:04}-{m:02}-{d:02}"))
}

fn parse_fingerprint(value: &str) -> Result<FingerprintParts<'_>, String> {
    validate_length_and_ascii("FINGERPRINT", value)?;
    let colon_parts: Vec<&str> = value.split(':').collect();
    if colon_parts.len() != 3 {
        return Err("fingerprint must contain exactly eight components".to_string());
    }
    let identity: Vec<&str> = colon_parts[0].split('/').collect();
    let build: Vec<&str> = colon_parts[1].split('/').collect();
    let variant: Vec<&str> = colon_parts[2].split('/').collect();
    if identity.len() != 3 || build.len() != 3 || variant.len() != 2 {
        return Err("fingerprint must contain exactly eight components".to_string());
    }
    let parts = FingerprintParts {
        brand: identity[0],
        product: identity[1],
        device: identity[2],
        release: build[0],
        id: build[1],
        incremental: build[2],
        build_type: variant[0],
        tags: variant[1],
    };
    for (name, part) in [
        ("brand", parts.brand),
        ("product", parts.product),
        ("device", parts.device),
        ("release", parts.release),
        ("id", parts.id),
        ("incremental", parts.incremental),
        ("build_type", parts.build_type),
        ("tags", parts.tags),
    ] {
        validate_component(name, part)?;
    }
    validate_product(parts.product)?;
    Ok(parts)
}

fn validate_component(name: &str, value: &str) -> Result<(), String> {
    validate_length_and_ascii(name, value)?;
    if !value.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b'+' | b',')
    }) {
        return Err(format!("{name} contains an unsupported character"));
    }
    Ok(())
}

fn validate_display_value(name: &str, value: &str) -> Result<(), String> {
    validate_length_and_ascii(name, value)?;
    if !value.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(byte, b' ' | b'_' | b'.' | b'-' | b'+' | b'(' | b')')
    }) {
        return Err(format!("{name} contains an unsupported character"));
    }
    Ok(())
}

fn validate_optional_component(name: &str, value: &Option<String>) -> Result<(), String> {
    if let Some(value) = value {
        validate_component(name, value)?;
    }
    Ok(())
}

fn validate_optional_digits(name: &str, value: &Option<String>) -> Result<(), String> {
    if let Some(value) = value {
        validate_length_and_ascii(name, value)?;
        if !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(format!("{name} must be an unsigned integer"));
        }
    }
    Ok(())
}

fn validate_optional_sdk_full(value: &Option<String>) -> Result<(), String> {
    if let Some(value) = value {
        validate_length_and_ascii("SDK_FULL", value)?;
        let mut parts = value.split('.');
        let major = parts.next().unwrap_or_default();
        let minor = parts.next();
        if parts.next().is_some()
            || major.is_empty()
            || !major.bytes().all(|byte| byte.is_ascii_digit())
            || minor.is_some_and(|minor| {
                minor.is_empty() || !minor.bytes().all(|byte| byte.is_ascii_digit())
            })
        {
            return Err("SDK_FULL must look like 37 or 37.2".to_string());
        }
    }
    Ok(())
}

fn validate_optional_security_patch(value: &Option<String>) -> Result<(), String> {
    if let Some(value) = value {
        validate_security_patch_date(value)?;
    }
    Ok(())
}

fn validate_length_and_ascii(name: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{name} must not be empty"));
    }
    if value.len() > MAX_VALUE_BYTES {
        return Err(format!("{name} exceeds the {MAX_VALUE_BYTES} byte limit"));
    }
    if value.trim() != value || !value.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        return Err(format!("{name} must be trimmed printable ASCII"));
    }
    Ok(())
}

fn validate_security_patch_date(value: &str) -> Result<(), String> {
    validate_length_and_ascii("SECURITY_PATCH", value)?;
    let bytes = value.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes
            .iter()
            .enumerate()
            .any(|(index, byte)| index != 4 && index != 7 && !byte.is_ascii_digit())
    {
        return Err("SECURITY_PATCH must use YYYY-MM-DD".to_string());
    }
    let year = value[0..4].parse::<u32>().map_err(|_| "invalid year")?;
    let month = value[5..7].parse::<u32>().map_err(|_| "invalid month")?;
    let day = value[8..10].parse::<u32>().map_err(|_| "invalid day")?;
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err("SECURITY_PATCH contains an invalid month".to_string()),
    };
    if year < 2000 || day == 0 || day > max_day {
        return Err("SECURITY_PATCH is not a valid calendar date".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROP: &str = "FINGERPRINT=google/oriole_beta/oriole:CANARY/ZP11.260717.006/16004061:user/release-keys\nMANUFACTURER=Google\nMODEL=Pixel 6\nSECURITY_PATCH=2026-08-05\n";

    fn selected() -> DeviceEntry {
        DeviceEntry {
            model: "Pixel 6".to_string(),
            display: None,
            product: "oriole_beta".to_string(),
        }
    }

    #[test]
    fn parses_catalog_and_rejects_duplicates_or_unknown_fields() {
        let catalog = br#"[{"model":"Pixel 6","product":"oriole_beta"}]"#;
        assert_eq!(parse_catalog(catalog).unwrap(), vec![selected()]);
        assert!(parse_catalog(
            br#"[{"model":"Pixel 6","product":"oriole_beta"},{"model":"Other","product":"oriole_beta"}]"#
        )
        .is_err());
        assert!(parse_catalog(
            br#"[{"model":"Pixel 6","product":"oriole_beta","url":"https://example.com"}]"#
        )
        .is_err());
    }

    #[test]
    fn catalog_enforces_entry_and_byte_limits() {
        let entries = (0..=MAX_CATALOG_ENTRIES)
            .map(|index| format!(r#"{{"model":"Pixel {index}","product":"pixel_{index}"}}"#))
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_catalog(format!("[{entries}]").as_bytes()).is_err());
        assert!(parse_catalog(&vec![b' '; MAX_CATALOG_BYTES + 1]).is_err());
    }

    #[test]
    fn product_validation_blocks_path_syntax_and_mixed_case() {
        for product in ["oriole_beta", "pixel10", "a_b"] {
            validate_product(product).unwrap();
        }
        for product in ["", "../oriole", "oriole.prop", "Pixel_6", "a-b", "_oriole"] {
            assert!(validate_product(product).is_err(), "{product}");
        }
    }

    #[test]
    fn source_profile_expands_all_fingerprint_fields() {
        let profile = PifProfile::from_source(&selected(), PROP.as_bytes()).unwrap();
        assert_eq!(profile.brand, "google");
        assert_eq!(profile.product, "oriole_beta");
        assert_eq!(profile.device, "oriole");
        assert_eq!(profile.release, "CANARY");
        assert_eq!(profile.id, "ZP11.260717.006");
        assert_eq!(profile.incremental, "16004061");
        assert_eq!(profile.build_type, "user");
        assert_eq!(profile.tags, "release-keys");
        let engine: serde_json::Value =
            serde_json::from_str(&profile.engine_config_json().unwrap()).unwrap();
        assert_eq!(engine["scope_mode"], "playstore");
        assert_eq!(engine["COPG-VD"]["BRAND"], "google");
        assert_eq!(engine["COPG-VD"]["ANDROID_VERSION"], "CANARY");
        assert_eq!(engine["COPG-VD"]["SECURITY_PATCH"], "2026-08-05");
        assert_eq!(engine["COPG-VD"]["FIRST_API_LEVEL"], "32");
        assert_eq!(engine["motor_jni"], true);
        assert_eq!(engine["motor_prop_hook"], true);
        assert_eq!(engine["prop_method"], "mmap");
        assert_eq!(engine["COPG-VD-Settings"]["spoof_version"], "force");
        assert_eq!(
            engine["scope_playstore_targets"],
            serde_json::json!([
                "com.google.android.gms",
                "com.google.android.gms.unstable",
                "com.google.android.gms.persistent",
                "com.android.vending"
            ])
        );
    }

    #[test]
    fn engine_config_maps_switches_and_patch_day() {
        let mut profile = PifProfile::from_source(&selected(), PROP.as_bytes()).unwrap();
        profile.spoof_build = false;
        profile.spoof_props = false;
        profile.spoof_vending_build = false;
        profile.patch_day01 = true;
        let engine: serde_json::Value =
            serde_json::from_str(&profile.engine_config_json().unwrap()).unwrap();
        assert_eq!(engine["motor_jni"], false);
        assert_eq!(engine["motor_prop_hook"], false);
        assert_eq!(engine["prop_method"], "off");
        assert_eq!(engine["COPG-VD"]["SECURITY_PATCH"], "2026-08-01");
        assert_eq!(
            engine["scope_playstore_targets"],
            serde_json::json!([
                "com.google.android.gms",
                "com.google.android.gms.unstable",
                "com.google.android.gms.persistent"
            ])
        );
    }

    #[test]
    fn source_profile_accepts_crlf_but_rejects_other_shape_changes() {
        PifProfile::from_source(&selected(), PROP.replace('\n', "\r\n").as_bytes()).unwrap();
        for malformed in [
            PROP.replace("MODEL=", "UNKNOWN="),
            format!("{PROP}MODEL=Pixel 6\n"),
            PROP.replace("MODEL=Pixel 6\n", ""),
            PROP.replace("MODEL=Pixel 6", "MODEL=Pixel 6\n\n"),
        ] {
            assert!(PifProfile::from_source(&selected(), malformed.as_bytes()).is_err());
        }
    }

    #[test]
    fn source_profile_parses_full_build_prop() {
        let build_prop = "# comment\n\
ro.build.fingerprint=google/oriole_beta/oriole:CANARY/ZP11.260717.006/16004061:user/release-keys\n\
ro.build.id=ZP11.260717.006\n\
ro.build.version.incremental=16004061\n\
ro.build.version.release=17\n\
ro.build.version.codename=CANARY\n\
ro.build.version.sdk=37\n\
ro.build.version.sdk_full=37.2\n\
ro.build.version.security_patch=2026-08-05\n\
ro.vendor.build.security_patch=2026-07-05\n\
ro.boot.image.build.security_patch=2026-06-05\n\
ro.product.system_dlkm.model=Pixel 6\n\
ro.product.system_dlkm.manufacturer=Google\n\
ro.product.board=oriole\n\
ro.product.first_api_level=34\n\
ro.build.display.id=ZP11.260717.006\n\
ro.build.host=build-host\n\
ro.build.user=android-build\n\
ro.build.date.utc=1793211232\n\
ro.hardware=oriole\n";
        let profile = PifProfile::from_source(&selected(), build_prop.as_bytes()).unwrap();
        assert_eq!(profile.security_patch, "2026-08-05");
        assert_eq!(profile.vendor_security_patch.as_deref(), Some("2026-07-05"));
        assert_eq!(profile.boot_security_patch.as_deref(), Some("2026-06-05"));
        assert_eq!(profile.board.as_deref(), Some("oriole"));
        assert_eq!(profile.hardware.as_deref(), Some("oriole"));
        assert_eq!(profile.display_id.as_deref(), Some("ZP11.260717.006"));
        assert_eq!(profile.host.as_deref(), Some("build-host"));
        assert_eq!(profile.user.as_deref(), Some("android-build"));
        assert_eq!(profile.build_time.as_deref(), Some("1793211232"));
        assert_eq!(profile.android_version.as_deref(), Some("17"));
        assert_eq!(profile.codename.as_deref(), Some("CANARY"));
        assert_eq!(profile.sdk_int.as_deref(), Some("37"));
        assert_eq!(profile.sdk_full.as_deref(), Some("37.2"));
        assert_eq!(profile.device_initial_sdk_int, Some(34));
        let json = profile.to_canonical_json().unwrap();
        assert_eq!(PifProfile::from_json(json.as_bytes()).unwrap(), profile);
    }

    #[test]
    fn raw_build_prop_derives_global_identity_from_partition_keys() {
        let build_prop = "ro.product.property_source_order=odm,vendor,product,system_ext,system\n\
ro.product.odm.model=Pixel 6\n\
ro.product.odm.manufacturer=Google\n\
ro.product.odm.brand=google\n\
ro.product.odm.name=oriole\n\
ro.product.odm.device=oriole\n\
ro.product.system_dlkm.model=mainline\n\
ro.build.version.release=17\n\
ro.build.id=ZP11.260717.006\n\
ro.build.version.incremental=16004061\n\
ro.build.type=user\n\
ro.build.tags=release-keys\n\
ro.build.version.security_patch=2026-08-05\n\
ro.product.first_api_level=34\n";
        let selected = DeviceEntry {
            model: "Pixel 6".to_string(),
            display: None,
            product: "oriole".to_string(),
        };
        let profile = PifProfile::from_source(&selected, build_prop.as_bytes()).unwrap();
        assert_eq!(profile.manufacturer, "Google");
        assert_eq!(
            profile.fingerprint,
            "google/oriole/oriole:17/ZP11.260717.006/16004061:user/release-keys"
        );
        assert_eq!(profile.brand, "google");
        assert_eq!(profile.device, "oriole");
        assert_eq!(profile.boot_security_patch, None);
    }

    #[test]
    fn build_prop_boot_patch_can_come_from_bootimage_date() {
        let build_prop = "ro.build.fingerprint=google/oriole_beta/oriole:CANARY/ZP11.260717.006/16004061:user/release-keys\n\
ro.build.id=ZP11.260717.006\n\
ro.build.version.incremental=16004061\n\
ro.build.version.release=17\n\
ro.build.version.security_patch=2026-08-05\n\
ro.product.system_dlkm.model=Pixel 6\n\
ro.product.system_dlkm.manufacturer=Google\n\
ro.product.first_api_level=32\n\
ro.bootimage.build.date.utc=1786343020\n";
        let profile = PifProfile::from_source(&selected(), build_prop.as_bytes()).unwrap();
        assert_eq!(profile.vendor_security_patch.as_deref(), Some("2026-08-05"));
        assert_eq!(profile.boot_security_patch.as_deref(), Some("2026-08-10"));
    }

    #[test]
    fn source_profile_preserves_optional_launch_sdk() {
        let default = PifProfile::from_source(&selected(), PROP.as_bytes()).unwrap();
        assert_eq!(default.initial_sdk_int(), 32);
        for sdk in ["21", "32", "34", "37"] {
            let source = format!("{PROP}DEVICE_INITIAL_SDK_INT={sdk}\n");
            for source in [source.clone(), source.replace('\n', "\r\n")] {
                let profile = PifProfile::from_source(&selected(), source.as_bytes()).unwrap();
                assert_eq!(profile.device_initial_sdk_int, Some(sdk.parse().unwrap()));
                assert_eq!(profile.initial_sdk_int(), sdk.parse::<i32>().unwrap());
                assert_eq!(
                    PifProfile::from_json(profile.to_canonical_json().unwrap().as_bytes()).unwrap(),
                    profile
                );
            }
        }
    }

    #[test]
    fn source_profile_carries_extended_build_fields() {
        let source = format!(
            "{PROP}BOARD=oriole\nHARDWARE=oriole\nDISPLAY=ZP11.260717.006\nHOST=e4df75f83a59\nUSER=android-build\nTIMESTAMP=1793211232\nANDROID_VERSION=17\nCODENAME=CANARY\nSDK_INT=37\nSDK_FULL=37.2\n"
        );
        let profile = PifProfile::from_source(&selected(), source.as_bytes()).unwrap();
        assert_eq!(profile.board.as_deref(), Some("oriole"));
        assert_eq!(profile.hardware.as_deref(), Some("oriole"));
        assert_eq!(profile.display_id.as_deref(), Some("ZP11.260717.006"));
        assert_eq!(profile.host.as_deref(), Some("e4df75f83a59"));
        assert_eq!(profile.user.as_deref(), Some("android-build"));
        assert_eq!(profile.build_time.as_deref(), Some("1793211232"));
        assert_eq!(profile.android_version.as_deref(), Some("17"));
        assert_eq!(profile.codename.as_deref(), Some("CANARY"));
        assert_eq!(profile.sdk_int.as_deref(), Some("37"));
        assert_eq!(profile.sdk_full.as_deref(), Some("37.2"));
        let json = profile.to_canonical_json().unwrap();
        assert_eq!(PifProfile::from_json(json.as_bytes()).unwrap(), profile);
        let engine: serde_json::Value =
            serde_json::from_str(&profile.engine_config_json().unwrap()).unwrap();
        assert_eq!(engine["COPG-VD"]["BOARD"], "oriole");
        assert_eq!(engine["COPG-VD"]["HARDWARE"], "oriole");
        assert_eq!(engine["COPG-VD"]["DISPLAY"], "ZP11.260717.006");
        assert_eq!(engine["COPG-VD"]["HOST"], "e4df75f83a59");
        assert_eq!(engine["COPG-VD"]["USER"], "android-build");
        assert_eq!(engine["COPG-VD"]["TIMESTAMP"], "1793211232");
        assert_eq!(engine["COPG-VD"]["ANDROID_VERSION"], "17");
        assert_eq!(engine["COPG-VD"]["CODENAME"], "CANARY");
        assert_eq!(engine["COPG-VD"]["SDK_INT"], "37");
        assert_eq!(engine["COPG-VD"]["SDK_FULL"], "37.2");
    }

    #[test]
    fn source_profile_rejects_malformed_extended_fields() {
        for extra in [
            "SDK_INT=abc\n",
            "SDK_FULL=37.2.1\n",
            "SDK_FULL=37.\n",
            "TIMESTAMP=-1\n",
            "BOARD=bad value\n",
        ] {
            let source = format!("{PROP}{extra}");
            assert!(
                PifProfile::from_source(&selected(), source.as_bytes()).is_err(),
                "{extra}"
            );
        }
    }

    #[test]
    fn legacy_profiles_remain_canonical_and_default_to_enabled_paths() {
        let mut legacy = PifProfile::from_source(&selected(), PROP.as_bytes()).unwrap();
        legacy.version = 1;
        // v1 不允许任何扩展选项（含 Play 商店和补丁日期模式），关掉再序列化。
        legacy.spoof_vending_build = false;
        legacy.patch_day01 = false;
        let json = legacy.to_canonical_json().unwrap();
        assert!(!json.contains("device_initial_sdk_int"));
        assert!(!json.contains("spoof_build"));
        assert!(!json.contains("spoof_props"));
        assert!(!json.contains("spoof_vending_build"));
        let loaded = PifProfile::from_json(json.as_bytes()).unwrap();
        assert_eq!(loaded.to_canonical_json().unwrap(), json);
        assert!(loaded.spoof_build && loaded.spoof_props);
        assert!(loaded.spoof_vending_build);
        assert_eq!(loaded.initial_sdk_int(), 32);
        legacy.spoof_props = false;
        assert!(legacy.validate().is_err());
        legacy.spoof_props = true;
        legacy.spoof_vending_build = true;
        assert!(legacy.validate().is_err());
    }

    #[test]
    fn profile_roundtrips_independent_spoof_options() {
        for spoof_build in [false, true] {
            for spoof_props in [false, true] {
                for spoof_vending_build in [false, true] {
                    let mut profile =
                        PifProfile::from_source(&selected(), PROP.as_bytes()).unwrap();
                    profile.spoof_build = spoof_build;
                    profile.spoof_props = spoof_props;
                    profile.spoof_vending_build = spoof_vending_build;
                    let json = profile.to_canonical_json().unwrap();
                    assert_eq!(PifProfile::from_json(json.as_bytes()).unwrap(), profile);
                    assert_eq!(json.contains("spoof_vending_build"), spoof_vending_build);
                }
            }
        }
    }

    #[test]
    fn fresh_profiles_default_to_store_spoofing_on() {
        let profile = PifProfile::from_source(&selected(), PROP.as_bytes()).unwrap();
        let json = profile.to_canonical_json().unwrap();
        let loaded = PifProfile::from_json(json.as_bytes()).unwrap();
        assert!(loaded.spoof_vending_build);
        assert_eq!(loaded.to_canonical_json().unwrap(), json);
        for value in ["1", "null", "\"true\""] {
            let invalid = format!(
                "{},\"spoof_vending_build\":{value}}}",
                json.trim_end_matches('}')
            );
            assert!(PifProfile::from_json(invalid.as_bytes()).is_err());
        }
    }

    #[test]
    fn fingerprint_only_option_does_not_implicitly_enable_store_build() {
        let profile = PifProfile::from_source(&selected(), PROP.as_bytes()).unwrap();
        let json = profile.to_canonical_json().unwrap();
        let unsupported = format!(
            "{},\"spoof_vending_fingerprint\":true}}",
            json.trim_end_matches('}')
        );
        assert!(PifProfile::from_json(unsupported.as_bytes()).is_err());
    }

    #[test]
    fn source_profile_parses_pixel_11_feed() {
        let selected = DeviceEntry {
            model: "Pixel 11 Pro XL".to_string(),
            display: None,
            product: "kodiak_beta".to_string(),
        };
        let source = b"FINGERPRINT=google/kodiak_beta/kodiak:CANARY/ZP11.260918.007/16484274:user/release-keys\nMANUFACTURER=Google\nMODEL=Pixel 11 Pro XL\nSECURITY_PATCH=2026-10-05\nDEVICE_INITIAL_SDK_INT=37\n";
        let profile = PifProfile::from_source(&selected, source).unwrap();
        assert_eq!(profile.model, selected.model);
        assert_eq!(profile.product, selected.product);
        assert_eq!(profile.security_patch, "2026-10-05");
        let stored = profile.to_canonical_json().unwrap();
        assert_eq!(PifProfile::from_json(stored.as_bytes()).unwrap(), profile);
    }

    #[test]
    fn source_profile_rejects_invalid_or_duplicate_launch_sdk() {
        for value in ["", "0", "-1", "+37", "37.0", "37x", " 37", "2147483648"] {
            let source = format!("{PROP}DEVICE_INITIAL_SDK_INT={value}\n");
            assert!(PifProfile::from_source(&selected(), source.as_bytes()).is_err());
        }
        let source = format!("{PROP}DEVICE_INITIAL_SDK_INT=37\nDEVICE_INITIAL_SDK_INT=37\n");
        assert!(PifProfile::from_source(&selected(), source.as_bytes()).is_err());
        let source = format!("{PROP}DEVICE_INITIAL_SDK_INT=37\nUNKNOWN=37\n");
        assert!(PifProfile::from_source(&selected(), source.as_bytes()).is_err());
        let source = format!(
            "{}DEVICE_INITIAL_SDK_INT=37\n",
            PROP.replace("SECURITY_PATCH=2026-08-05\n", "")
        );
        assert!(PifProfile::from_source(&selected(), source.as_bytes()).is_err());
    }

    #[test]
    fn source_profile_requires_catalog_model_and_product_match() {
        assert!(PifProfile::from_source(
            &DeviceEntry {
                model: "Pixel 6 Pro".to_string(),
                display: None,
                product: "oriole_beta".to_string()
            },
            PROP.as_bytes(),
        )
        .is_err());
        assert!(PifProfile::from_source(
            &DeviceEntry {
                model: "Pixel 6".to_string(),
                display: None,
                product: "raven_beta".to_string()
            },
            PROP.as_bytes(),
        )
        .is_err());
    }

    #[test]
    fn source_profile_rejects_non_google_devices() {
        let non_google = PROP
            .replace("google/oriole_beta", "example/oriole_beta")
            .replace("MANUFACTURER=Google", "MANUFACTURER=Example");
        assert!(PifProfile::from_source(&selected(), non_google.as_bytes()).is_err());
    }

    #[test]
    fn source_profile_requires_exact_eight_part_release_fingerprint() {
        for fingerprint in [
            "google/oriole_beta/oriole:CANARY/ZP11.260717.006:user/release-keys",
            "google/oriole_beta/oriole/extra:CANARY/ZP11.260717.006/1:user/release-keys",
            "google/oriole_beta/oriole:CANARY/ZP11.260717.006/1:user/debug-keys",
            "google/oriole_beta/oriole:CANARY/ZP11.260717.006/1:userdebug/release-keys",
        ] {
            let malformed = PROP.replace(
                "google/oriole_beta/oriole:CANARY/ZP11.260717.006/16004061:user/release-keys",
                fingerprint,
            );
            assert!(PifProfile::from_source(&selected(), malformed.as_bytes()).is_err());
        }
    }

    #[test]
    fn validates_real_calendar_patch_dates() {
        let mut profile = PifProfile::from_source(&selected(), PROP.as_bytes()).unwrap();
        for valid in ["2024-02-29", "2026-08-05"] {
            profile.security_patch = valid.to_string();
            profile.validate().unwrap();
        }
        for invalid in ["2023-02-29", "2026-13-05", "2026-04-31", "1999-12-31"] {
            profile.security_patch = invalid.to_string();
            assert!(profile.validate().is_err(), "{invalid}");
        }
    }

    #[test]
    fn stored_json_rejects_unknown_or_inconsistent_fields() {
        let profile = PifProfile::from_source(&selected(), PROP.as_bytes()).unwrap();
        let json = profile.to_canonical_json().unwrap();
        assert_eq!(PifProfile::from_json(json.as_bytes()).unwrap(), profile);
        assert!(PifProfile::from_json(
            json.replace("\"brand\":\"google\"", "\"brand\":\"evil\"")
                .as_bytes()
        )
        .is_err());
        assert!(PifProfile::from_json(
            json.strip_suffix('}')
                .map(|prefix| format!("{prefix},\"extra\":true}}"))
                .unwrap()
                .as_bytes()
        )
        .is_err());
    }

    #[test]
    fn every_external_value_obeys_the_byte_limit() {
        let oversized = "A".repeat(MAX_VALUE_BYTES + 1);
        let malformed = PROP.replace("Pixel 6", &oversized);
        assert!(PifProfile::from_source(&selected(), malformed.as_bytes()).is_err());
    }
}
