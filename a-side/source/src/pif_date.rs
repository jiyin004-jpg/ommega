//! 「仅 PIF 日期」配置：只伪装系统、厂商、启动三项补丁日期。
//!
//! 与内置 PIF 互斥，只存一份三项目期的 canonical JSON；读取校验与 pif_profile
//! 同一套（普通文件、属主 keystore、组/其他人不可写、内容与规范化输出一致）。

use std::{
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use anyhow::{anyhow, bail, Context, Result};
use kmr_common::{
    consts::{KEYSTORE_GID, KEYSTORE_UID},
    runtime::fs::atomic_replace_preserving_metadata,
};
use pif_common::{PifDateProfile, MAX_PROFILE_BYTES};
use serde::Serialize;

use crate::{consts, ommega_data};

#[derive(Debug, Serialize)]
struct DisabledState {
    enabled: bool,
}

#[derive(Debug, Serialize)]
struct EnabledState<'a> {
    enabled: bool,
    os_patch: &'a str,
    vendor_patch: &'a str,
    boot_patch: &'a str,
}

fn profile_path() -> &'static Path {
    Path::new(consts::PIF_DATE_PROFILE)
}

/// 读当前配置；没有文件返回 `None`。
pub fn load() -> Result<Option<PifDateProfile>> {
    let path = consts::PIF_DATE_PROFILE;
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("open PIF date profile {path}")),
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect PIF date profile {path}"))?;
    if !metadata.is_file() {
        bail!("PIF date profile is not a regular file");
    }
    if metadata.len() > MAX_PROFILE_BYTES as u64 {
        bail!("PIF date profile exceeds its size limit");
    }
    if metadata.uid() != KEYSTORE_UID {
        bail!(
            "PIF date profile is owned by uid {}, expected keystore",
            metadata.uid()
        );
    }
    if metadata.mode() & 0o022 != 0 {
        bail!("PIF date profile is writable by group/other");
    }
    let mut contents = Vec::new();
    (&file)
        .take(MAX_PROFILE_BYTES as u64 + 1)
        .read_to_end(&mut contents)
        .context("read PIF date profile")?;
    if contents.len() > MAX_PROFILE_BYTES {
        bail!("PIF date profile exceeds its size limit");
    }
    let profile = PifDateProfile::from_json(&contents).map_err(anyhow::Error::msg)?;
    let canonical = profile.to_canonical_json().map_err(anyhow::Error::msg)?;
    if contents != canonical.as_bytes() {
        bail!("PIF date profile is not canonical JSON");
    }
    Ok(Some(profile))
}

pub fn file_exists() -> bool {
    fs::symlink_metadata(profile_path()).is_ok()
}

pub fn state_json() -> Result<String> {
    match load()? {
        Some(profile) => state_for(Some(&profile)),
        None => state_for(None),
    }
}

fn state_for(profile: Option<&PifDateProfile>) -> Result<String> {
    match profile {
        Some(profile) => serde_json::to_string(&EnabledState {
            enabled: true,
            os_patch: &profile.os_patch,
            vendor_patch: &profile.vendor_patch,
            boot_patch: &profile.boot_patch,
        }),
        None => serde_json::to_string(&DisabledState { enabled: false }),
    }
    .context("serialize PIF date state")
}

/// 应用三项目期，并清掉内置 PIF profile（两者互斥）。
pub fn apply(os: &str, vendor: &str, boot: &str) -> Result<String> {
    let profile = PifDateProfile::new(os, vendor, boot).map_err(anyhow::Error::msg)?;
    let _lock = ommega_data::lock_data_operation(true)?;
    let unchanged = load()?.as_ref() == Some(&profile);
    if unchanged && !crate::pif_spoof::profile_file_exists() {
        return state_json();
    }
    persist_profile(&profile)?;
    crate::pif_spoof::remove_profile()?;
    ommega_data::kill_package_processes(&crate::pif_spoof::TARGET_PACKAGES)
        .context("refresh processes after PIF date update")?;
    state_json()
}

pub fn disable() -> Result<String> {
    let _lock = ommega_data::lock_data_operation(true)?;
    let existed = file_exists();
    remove_profile()?;
    if existed {
        ommega_data::kill_package_processes(&crate::pif_spoof::TARGET_PACKAGES)
            .context("refresh processes after PIF date update")?;
    }
    state_json()
}

pub(crate) fn remove_profile() -> Result<()> {
    let path = profile_path();
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.file_type().is_file() => {
            bail!(
                "PIF date profile path is not a regular file: {}",
                path.display()
            )
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect PIF date profile before removal"),
    }
    fs::remove_file(path).with_context(|| format!("remove PIF date profile {}", path.display()))?;
    if let Some(parent) = path.parent() {
        fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .context("sync PIF date directory after removal")?;
    }
    Ok(())
}

fn persist_profile(profile: &PifDateProfile) -> Result<()> {
    let contents = profile.to_canonical_json().map_err(anyhow::Error::msg)?;
    let path = profile_path();
    validate_profile_target(path)?;
    atomic_replace_preserving_metadata(
        path,
        contents.as_bytes(),
        0o600,
        KEYSTORE_UID,
        KEYSTORE_GID,
    )
    .with_context(|| format!("atomically replace PIF date profile {}", path.display()))?;
    validate_profile_target(path)?;
    enforce_profile_metadata(path)?;
    let saved = load()?.ok_or_else(|| anyhow!("PIF date profile vanished after write"))?;
    if &saved != profile {
        bail!("PIF date profile read-back does not match the requested profile");
    }
    Ok(())
}

fn validate_profile_target(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("PIF date profile path has no parent"))?;
    let parent_metadata = fs::symlink_metadata(parent)
        .with_context(|| format!("inspect PIF date directory {}", parent.display()))?;
    if parent_metadata.file_type().is_symlink() || !parent_metadata.file_type().is_dir() {
        bail!(
            "PIF date profile parent is not a real directory: {}",
            parent.display()
        );
    }
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            bail!(
                "PIF date profile path is not a regular file: {}",
                path.display()
            );
        }
    }
    Ok(())
}

fn enforce_profile_metadata(path: &Path) -> Result<()> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("reopen PIF date profile {}", path.display()))?;
    use std::os::fd::AsRawFd;
    if unsafe { libc::fchown(file.as_raw_fd(), KEYSTORE_UID, KEYSTORE_GID) } != 0 {
        return Err(std::io::Error::last_os_error()).context("set PIF date profile owner");
    }
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
        return Err(std::io::Error::last_os_error()).context("set PIF date profile mode");
    }
    file.sync_all().context("sync PIF date profile metadata")?;
    Ok(())
}
