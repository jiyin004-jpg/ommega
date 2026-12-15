//! 内置 PIF profile 的唯一读取入口。
//!
//! 这个文件有三个 Rust 读者：TA/keystore 侧的补丁快照（`pif_state`）、面板命令行
//! （`pif_spoof`）、补丁优先级（`patch_policy`）。以前各自打开文件、各自判断
//! "算不算生效"，于是出现过"面板显示开着、证书按另一套走"的不一致。
//!
//! 校验统一在这里：
//! - 只用 `O_NOFOLLOW` 打开，只认普通文件；
//! - 属主必须是 keystore，组/其他人不可写；
//! - 大小不超过上限；
//! - JSON 必须和规范化输出逐字节一致，手工编辑过的非 canonical 文件会被拒。
//!
//! 引擎读的 `pif_engine.json` 由面板按同一份 profile 生成，不需要自己再校验。

use std::{
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};

use anyhow::{bail, Context, Result};
use pif_common::{PifProfile, MAX_PROFILE_BYTES};

use crate::consts;

/// 校验过的 profile。
pub struct Loaded {
    pub profile: PifProfile,
}

impl Loaded {
    /// 三处补丁该用的日期。
    ///
    /// `spoof_props` 关掉时返回 `None`：那种配置只伪装 Build 字段，属性里的安全
    /// 补丁还是真值，证书就不能擅自换成 PIF 的日期。
    pub fn patch_levels(&self) -> Option<(String, String, String)> {
        if !self.profile.spoof_props {
            return None;
        }
        let os = self.profile.security_patch.trim();
        if os.is_empty() {
            return None;
        }
        let vendor = self
            .profile
            .vendor_security_patch
            .as_deref()
            .unwrap_or(os)
            .trim();
        let boot = self
            .profile
            .boot_security_patch
            .as_deref()
            .unwrap_or(vendor)
            .trim();
        if vendor.is_empty() || boot.is_empty() {
            return None;
        }
        Some((os.to_string(), vendor.to_string(), boot.to_string()))
    }

    pub fn patch_date(&self) -> Option<String> {
        self.patch_levels().map(|(os, _, _)| os)
    }

    /// 状态展示用：开关是否算"已启用"（手机上的 PIF 页面照这个显示）。
    pub fn enabled(&self) -> bool {
        self.profile.spoof_build || self.profile.spoof_props
    }
}

/// 读 profile。没有文件 = `Ok(None)`（面板没开 PIF）。
pub fn load() -> Result<Option<Loaded>> {
    let path = consts::PIF_PROFILE;
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("open PIF profile {path}")),
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect PIF profile {path}"))?;
    if !metadata.is_file() {
        bail!("PIF profile is not a regular file");
    }
    if metadata.len() > MAX_PROFILE_BYTES as u64 {
        bail!("PIF profile exceeds its size limit");
    }
    if metadata.uid() != kmr_common::consts::KEYSTORE_UID {
        bail!(
            "PIF profile is owned by uid {}, expected keystore",
            metadata.uid()
        );
    }
    if metadata.mode() & 0o022 != 0 {
        bail!("PIF profile is writable by group/other");
    }
    let mut contents = Vec::new();
    (&file)
        .take(MAX_PROFILE_BYTES as u64 + 1)
        .read_to_end(&mut contents)
        .context("read PIF profile")?;
    if contents.len() > MAX_PROFILE_BYTES {
        bail!("PIF profile exceeds its size limit");
    }
    let profile = PifProfile::from_json(&contents).map_err(anyhow::Error::msg)?;
    let canonical = profile.to_canonical_json().map_err(anyhow::Error::msg)?;
    if contents != canonical.as_bytes() {
        bail!("PIF profile is not canonical JSON");
    }
    Ok(Some(Loaded { profile }))
}
