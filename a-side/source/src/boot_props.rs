//! 开机一次性对齐启动链配套属性。
//!
//! 只处理 `vendor.boot.*`、`warranty_bit`、`veritymode.managed` 这些 bootloader 状态位。
//!
//! PIF 那一类（Build 指纹族、ro.product.*）不写系统属性：它们在 zygisk 载荷
//! 里按 profile 在目标进程内伪装（pif-engine），系统属性保持真值，才不会出现
//! 「属性说 A、证书说 B」的自相矛盾，也不会让属性区被动态改写。
//!
//! 只改已经存在的属性，值一样就不写。由守护进程启动时调用一次，不参与周期循环。

use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::flat_conf;
use crate::plat::resetprop;

const LOG: &str = "/data/misc/keystore/ommega/logs/daemon.log";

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
    unify_boot_state();
    log(&format!(
        "selfcheck warranty={} vendor_state={} vendor_dev={} managed={}",
        resetprop::read_string_property("ro.boot.warranty_bit").unwrap_or_default(),
        resetprop::read_string_property("vendor.boot.verifiedbootstate").unwrap_or_default(),
        resetprop::read_string_property("vendor.boot.vbmeta.device_state").unwrap_or_default(),
        resetprop::read_string_property("ro.boot.veritymode.managed").unwrap_or_default(),
    ));
}
