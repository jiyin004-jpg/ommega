//! 开机一次性对齐属性（替代原来的 attributes.sh）。
//!
//! 1. Build 描述族：`ro.build.{description,product,tags,type}`、`ro.system.build.{tags,type}`、
//!    `ro.product.system.model`、`ro.build.version.real_security_patch`
//! 2. 分区级 product 命名空间：覆盖成伪装值（不删，删会在属性区留空槽）
//! 3. 启动链配套：`vendor.boot.*`、`warranty_bit`、`veritymode.managed`
//!
//! 只改已经存在的属性，值一样就不写。数据源：remote_identity（来源/装置一致才算）→ PIF profile。
//! 由守护进程在启动时调用一次，不参与任何周期循环。

use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::consts;
use crate::flat_conf;
use crate::pif_profile;
use crate::plat::resetprop;

const LOG: &str = "/data/misc/keystore/ommega/logs/daemon.log";

/// 分区级命名空间里要覆盖的字段。
const NS_PARTS: [&str; 4] = ["odm", "vendor", "product", "system_ext"];
const NS_FIELDS: [&str; 5] = ["brand", "device", "manufacturer", "model", "name"];

struct Fingerprint {
    brand: String,
    product: String,
    device: String,
    release: String,
    id: String,
    incremental: String,
    build_type: String,
    tags: String,
}

impl Fingerprint {
    /// `brand/product/device:release/id/incremental:type/tags`
    fn parse(raw: &str) -> Option<Self> {
        let (head, tail) = raw.split_once(':')?;
        let mut head_parts = head.split('/');
        let brand = head_parts.next()?.to_string();
        let product = head_parts.next()?.to_string();
        let device = head_parts.next().unwrap_or(&product).to_string();

        let (release, rest) = tail.split_once('/')?;
        let (id, rest) = rest.split_once('/')?;
        let (incremental, tail2) = rest.split_once(':')?;
        let (build_type, tags) = match tail2.split_once('/') {
            Some((t, g)) => (t, g),
            None => (tail2, "release-keys"),
        };

        let pick = |s: &str, fallback: &str| {
            if s.trim().is_empty() {
                fallback.to_string()
            } else {
                s.to_string()
            }
        };

        Some(Self {
            brand: pick(&brand, "google"),
            product: pick(&product, "unknown"),
            device: pick(&device, "unknown"),
            release: pick(release, "unknown"),
            id: pick(id, "unknown"),
            incremental: pick(incremental, "0"),
            build_type: pick(build_type, "user"),
            tags: pick(tags, "release-keys"),
        })
    }

    fn description(&self) -> String {
        format!(
            "{}-{} {} {} {} {}",
            self.product, self.build_type, self.release, self.id, self.incremental, self.tags
        )
    }
}

fn log(message: &str) {
    if !flat_conf::flag(&flat_conf::config_text(), "debug_logging") {
        return;
    }
    if let Some(parent) = std::path::Path::new(LOG).parent() {
        let _ = fs::create_dir_all(parent);
    }
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(LOG) {
        use std::io::Write;
        let _ = writeln!(file, "{secs} [INFO] attrs: {message}");
    }
}

/// 只改已经存在的属性，值一样不写。
fn set_if_diff(name: &str, value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let Some(current) = resetprop::read_string_property(name) else {
        return false;
    };
    if current == value {
        return true;
    }
    resetprop::direct_write_and_verify_property(name, value).is_ok()
}

fn identity_value(identity: &str, key: &str) -> Option<String> {
    identity.lines().find_map(|line| {
        let (k, v) = line.split_once('=')?;
        (k.trim() == key).then(|| v.trim().to_string())
    })
}

/// remote_identity 必须是「当前服务器 + 当前装置」写下的那份。
fn identity_text() -> Option<String> {
    let identity = fs::read_to_string(consts::REMOTE_IDENTITY_STATE).ok()?;
    let config = flat_conf::config_text();
    let want_url = identity_value(&identity, "source_url")?;
    let want_device = identity_value(&identity, "source_device_id")?;
    let cur_url = flat_conf::value(&config, "url").unwrap_or_default();
    let cur_device = flat_conf::value(&config, "device_id").unwrap_or_default();
    if want_url.trim() != cur_url.trim() || want_device.trim() != cur_device.trim() {
        return None;
    }
    Some(identity)
}

fn spoof_source() -> Option<(String, Option<Fingerprint>, String)> {
    // 返回 (指纹, 解析结果, security_patch)
    let profile = pif_profile::load().ok().flatten();
    let patch = profile
        .as_ref()
        .and_then(|p| p.patch_date())
        .unwrap_or_default();

    if let Some(identity) = identity_text() {
        if let Some(fp) = identity_value(&identity, "fingerprint") {
            let parsed = Fingerprint::parse(&fp);
            return Some((fp, parsed, patch));
        }
    }
    let profile = profile?;
    if !profile.profile.spoof_build {
        return None;
    }
    let fp = profile.profile.fingerprint.clone();
    let parsed = Fingerprint::parse(&fp);
    Some((fp, parsed, patch))
}

/// 启动链配套：只按声明值对齐已存在的属性。
fn unify_boot_state() {
    let state = resetprop::read_string_property("ro.boot.verifiedbootstate")
        .unwrap_or_else(|| "green".to_string());
    let state = match state.trim() {
        "green" | "yellow" | "orange" | "red" => state.trim().to_string(),
        _ => "green".to_string(),
    };
    let device_state = resetprop::read_string_property("ro.boot.vbmeta.device_state")
        .unwrap_or_else(|| "locked".to_string());
    let locked = device_state.trim() != "unlocked";

    set_if_diff("vendor.boot.verifiedbootstate", &state);
    set_if_diff(
        "vendor.boot.vbmeta.device_state",
        if locked { "locked" } else { "unlocked" },
    );
    set_if_diff("vendor.boot.veritymode", "enforcing");
    for name in ["vendor.boot.mode", "vendor.boot.bootmode"] {
        if resetprop::read_string_property(name).as_deref() == Some("recovery") {
            set_if_diff(name, "unknown");
        }
    }
    if !locked {
        return;
    }
    for name in [
        "ro.boot.warranty_bit",
        "ro.vendor.warranty_bit",
        "ro.vendor.boot.warranty_bit",
        "ro.warranty_bit",
    ] {
        set_if_diff(name, "0");
    }
    set_if_diff("ro.boot.veritymode.managed", "yes");
}

/// 开机跑一次，由守护进程启动时调用。
pub fn apply_once() {
    let config = flat_conf::config_text();
    if let Some(value) = flat_conf::value(&config, "props_unify") {
        if matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "0" | "off" | "false" | "no"
        ) {
            log("props_unify=off，跳过");
            return;
        }
    }

    let mut changed = 0usize;
    if let Some((fingerprint, parsed, patch)) = spoof_source() {
        if let Some(fp) = parsed {
            set_if_diff("ro.build.product", &fp.product);
            set_if_diff("ro.build.description", &fp.description());
            set_if_diff("ro.build.tags", &fp.tags);
            set_if_diff("ro.build.type", &fp.build_type);
            set_if_diff("ro.system.build.tags", &fp.tags);
            set_if_diff("ro.system.build.type", &fp.build_type);
            set_if_diff("ro.product.system.model", &fp.product);
            changed += 1;
            log(&format!(
                "build props <- {}/{} ({} / {}) from {}",
                fp.product,
                fp.device,
                fp.build_type,
                fp.tags,
                if fingerprint.is_empty() {
                    "-"
                } else {
                    "source"
                }
            ));

            // 分区级命名空间：覆盖成伪装值，不删（删会留空槽）
            let model = resetprop::read_string_property("ro.product.model").unwrap_or_default();
            let manufacturer =
                resetprop::read_string_property("ro.product.manufacturer").unwrap_or_default();
            let current_name =
                resetprop::read_string_property("ro.product.name").unwrap_or_default();
            for part in NS_PARTS {
                for field in NS_FIELDS {
                    let value = match field {
                        "brand" => fp.brand.clone(),
                        "device" => fp.device.clone(),
                        "manufacturer" => {
                            if manufacturer.is_empty() {
                                fp.brand.clone()
                            } else {
                                manufacturer.clone()
                            }
                        }
                        "model" => {
                            if model.is_empty() {
                                fp.product.clone()
                            } else {
                                model.clone()
                            }
                        }
                        "name" => {
                            if current_name.is_empty() {
                                fp.product.clone()
                            } else {
                                current_name.clone()
                            }
                        }
                        _ => continue,
                    };
                    set_if_diff(&format!("ro.product.{part}.{field}"), &value);
                }
            }
        }
        if !patch.is_empty() {
            set_if_diff("ro.build.version.real_security_patch", &patch);
        }
    }

    unify_boot_state();
    log(&format!(
        "selfcheck desc={} sp={} warranty={} vendor_state={}",
        resetprop::read_string_property("ro.build.description").unwrap_or_default(),
        resetprop::read_string_property("ro.build.version.real_security_patch").unwrap_or_default(),
        resetprop::read_string_property("ro.boot.warranty_bit").unwrap_or_default(),
        resetprop::read_string_property("vendor.boot.verifiedbootstate").unwrap_or_default(),
    ));
    if changed == 0 {
        log("no spoof source; only boot state kept in sync");
    }
}
