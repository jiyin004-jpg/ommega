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

/// 开关的只读副本属性，供 app 进程内的 zygisk 载荷直接读取，不走 companion IPC。
pub const FLAG_PROP: &str = "persist.sys.compat_flags";

/// 各家 zygisk 实现的守护进程名（comm、cmdline 的 argv0、exe 的 basename 任意一处命中就算）：
/// - Zygisk Next：`zn-daemon` / `zn-daemon32` / `zn-daemon64`，companion `zygiskd-zn-companion`
/// - Magisk 内置 Zygisk：`zygiskd64` / `zygiskd32`
/// - 内置 Zygisk（SukiSU 等）/ ReZygisk / NeoZygisk / NyaZygisk / YukiZygisk / FolkPatch：
///   `zygiskd`（含 `zygiskd32/64`、companion `zygiskd-<id>`）、`zygisk-ptrace*`、
///   `zygisk-comp` / `zygisk_comp`、`rezygisk*`、`nyazygisk*`、`neozygisk*`、`yukizygisk*`
///
/// 兜底规则：basename 里带 `zygisk` 的都算（覆盖上面没列到的新实现 / companion）。
fn is_daemon_name(name: &str) -> bool {
    let base = name.trim().rsplit('/').next().unwrap_or("");
    // 带点的多半是包名（app 进程），不按守护认，免得某个包名里带 zygisk 的 app 被当成守护。
    if base.contains('.') {
        return false;
    }
    let lower = base.to_ascii_lowercase();
    base.starts_with("zn-daemon") || lower.contains("zygisk")
}

/// zygisk 守护在不在。
///
/// 有的实现会改名、或者通过 `execveat(AT_EMPTY_PATH)` 起进程让 `comm` 变成 fd 号，
/// 所以 comm、cmdline 的 argv0、exe 的 basename 三处都看。
pub fn running() -> bool {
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
        if let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) {
            if is_daemon_name(&comm) {
                return true;
            }
        }
        if let Ok(cmdline) = fs::read(format!("/proc/{pid}/cmdline")) {
            let argv0 = cmdline.split(|b| *b == 0).next().unwrap_or(&[]);
            if let Ok(argv0) = std::str::from_utf8(argv0) {
                if is_daemon_name(argv0) {
                    return true;
                }
            }
        }
        if let Ok(exe) = fs::read_link(format!("/proc/{pid}/exe")) {
            if let Some(name) = exe.file_name().and_then(|name| name.to_str()) {
                if is_daemon_name(name) {
                    return true;
                }
            }
        }
    }
    false
}

/// 读一个开关；没写过、写坏了都按默认开。
fn flag_enabled(name: &str) -> bool {
    flag_enabled_in(&fs::read_to_string(FLAG_PATH).unwrap_or_default(), name)
}

fn flag_enabled_in(text: &str, name: &str) -> bool {
    !text.lines().any(|line| {
        let Some((key, value)) = line.split_once('=') else {
            return false;
        };
        key.trim() == name && value.trim() == "0"
    })
}

/// 把文件里的两个开关编码成属性值（短、单行，74 字节上限内）。
fn flags_prop_value(text: &str) -> String {
    FLAGS
        .iter()
        .map(|key| format!("{key}={}", u8::from(flag_enabled_in(text, key))))
        .collect::<Vec<_>>()
        .join(",")
}

/// 把 `zygisk.conf` 同步到 app 可读的属性；值没变不写。
pub fn sync_flag_property() {
    let text = fs::read_to_string(FLAG_PATH).unwrap_or_default();
    let want = flags_prop_value(&text);
    if crate::plat::resetprop::read_string_property(FLAG_PROP).as_deref() == Some(want.as_str()) {
        return;
    }
    if let Err(error) = crate::plat::resetprop::direct_write_and_verify_property(FLAG_PROP, &want) {
        log::warn!("sync {FLAG_PROP} failed: {error:#}");
    }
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
        running()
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
    sync_flag_property();
    state_json()
}

#[cfg(test)]
mod tests {
    use super::is_daemon_name;

    #[test]
    fn daemon_names_cover_next_and_builtin() {
        for name in [
            "zn-daemon",
            "zn-daemon64",
            "zygiskd",
            "zygiskd32",
            "zygiskd64",
            "zygiskd-zn-companion",
            "zygiskd-my-module",
            "zygisk-ptrace",
            "zygisk-ptrace64",
            "zygisk-comp",
            "zygisk_comp",
            "/data/adb/ksu/zygisk/zygiskd",
            "rezygiskd",
            "rezygisk",
            "nyazygiskd",
            "neozygiskd",
            "yukizygiskd",
            "folkzygiskd",
        ] {
            assert!(is_daemon_name(name), "{name}");
        }
        for name in [
            "zygote",
            "zygote64",
            "ksud",
            "magiskd",
            "sh",
            "",
            "com.example.zygisk",
        ] {
            assert!(!is_daemon_name(name), "{name}");
        }
    }
}
