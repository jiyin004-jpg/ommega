//! Zygisk 运行状态与两个 zygisk 开关（补丁动态同步 / 受信根证书数组）的读写。
//!
//! - 补丁动态同步：zygote 开机就把 `Build$VERSION.SECURITY_PATCH` 定死了，载荷在每个
//!   app 进程起来时按当前 `ro.build.version.security_patch` 改掉。
//! - 受信根证书数组：GMS / Play 商店 / 测试包读
//!   `array/vendor_required_attestation_certificates` 时，接上我们当前发出的证书链。
//!
//! 开关落在 app 进程也读得到的文件里：模块目录 0755 + 文件 0644，载荷用 zygisk 给的
//! 模块目录 fd 直接 openat。文件不存在、键没写都按开处理。

use std::{fs, io::Write, os::unix::fs::OpenOptionsExt, path::Path};

use anyhow::{Context, Result};

/// 载荷读的那份开关文件（模块目录下，随模块一起被 root 管）。
pub const FLAG_PATH: &str = "/data/adb/modules/ommega/zygisk.conf";

/// 面板上的开关名，写进 `zygisk.conf` 的键；顺序就是写文件的顺序。
pub const FLAGS: [&str; 2] = ["patch_sync", "roots_array"];

/// zygisk 守护在不在（Zygisk Next 的守护进程是 `zn-daemon`）。
fn zygisk_running() -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) else {
            continue;
        };
        if comm.trim().starts_with("zn-daemon") {
            return true;
        }
    }
    false
}

/// 读一个开关；没写过、写坏了都按默认开。
fn flag_enabled(name: &str) -> bool {
    let Ok(text) = fs::read_to_string(FLAG_PATH) else {
        return true;
    };
    !text.lines().any(|line| {
        let Some((key, value)) = line.split_once('=') else {
            return false;
        };
        key.trim() == name && value.trim() == "0"
    })
}

/// Zygisk Next 自己的加载配置：链接器与内存映射方式。这两项归 Zygisk 管，我们只读、
/// 只显示，不去改它。
fn zygisk_setting(path: &str, on: &str, off: &str) -> String {
    match fs::read_to_string(path) {
        Ok(text) if text.trim() == "1" => on.to_string(),
        Ok(text) if !text.trim().is_empty() => off.to_string(),
        _ => "default".to_string(),
    }
}

pub fn state_json() -> Result<String> {
    let flags = FLAGS
        .iter()
        .map(|name| format!("\"{name}\":{}", flag_enabled(name)))
        .collect::<Vec<_>>()
        .join(",");
    let linker = zygisk_setting("/data/adb/zygisksu/linker", "builtin", "system");
    let memory = zygisk_setting("/data/adb/zygisksu/memory_type", "anonymous", "default");
    Ok(format!(
        "{{\"running\":{},\"linker\":\"{linker}\",\"memory\":\"{memory}\",{flags}}}",
        zygisk_running()
    ))
}

/// 改一个开关，整份文件按 `FLAGS` 顺序重写（原子替换，权限 0644）。
pub fn set_flag(name: &str, on: bool) -> Result<String> {
    if !FLAGS.contains(&name) {
        anyhow::bail!("unknown zygisk flag: {name}");
    }
    let path = Path::new(FLAG_PATH);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("create {} failed", parent.display()))?;
    }
    let mut body = String::new();
    for key in FLAGS {
        let value = if key == name { on } else { flag_enabled(key) };
        body.push_str(&format!("{key}={}\n", u8::from(value)));
    }
    let tmp = path.with_extension("conf.tmp");
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&tmp)
            .with_context(|| format!("open {} failed", tmp.display()))?;
        file.write_all(body.as_bytes())
            .context("write zygisk.conf failed")?;
        file.sync_all().context("sync zygisk.conf failed")?;
    }
    fs::rename(&tmp, path).context("replace zygisk.conf failed")?;
    state_json()
}
