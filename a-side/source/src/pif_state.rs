//! Low-frequency cached view of the panel's PIF profile.
//!
//! Attestation is a hot path: it must not open the PIF profile or read system
//! properties on every request.  This module keeps a tiny in-memory snapshot
//! (`enabled` + the profile's security patch), refreshed at startup, when the
//! profile file changes, and on a slow periodic timer as a fallback.
//!
//! When enabled, the three attestation patch levels (OS/vendor/boot) use the
//! PIF profile's `security_patch`; when disabled the normal config-derived
//! values are used.  The TA itself already caches those levels, so the
//! attestation path does no file or property I/O.

use std::{
    fs,
    path::Path,
    sync::{Mutex, Once, RwLock},
    time::Duration,
};

use anyhow::{bail, Context, Result};
use pif_common::{PifProfile, MAX_PROFILE_BYTES};

const PROFILE_PATH: &str = "/data/misc/keystore/ommega/data/pif_fingerprint.json";
const REFRESH_INTERVAL: Duration = Duration::from_secs(10);

/// Effective numeric patch levels used by the remote attestation context.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PatchLevels {
    pub os: Option<u32>,
    pub vendor: Option<u32>,
    pub boot: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PifSnapshot {
    pub enabled: bool,
    /// `YYYY-MM-DD` from the PIF profile.  `None` when disabled or invalid.
    pub security_patch: Option<String>,
    /// Cached effective levels: PIF's date when enabled, otherwise the normal
    /// config/property values.  Remote attestation reads this, never the file.
    pub patch_levels: PatchLevels,
    /// Config generation this snapshot was built from.  A request compares it
    /// with `config::generation()` and ignores the snapshot on a mismatch, so
    /// it never pairs fields from two config versions.
    pub generation: u64,
}

static SNAPSHOT: RwLock<PifSnapshot> = RwLock::new(PifSnapshot {
    enabled: false,
    security_patch: None,
    patch_levels: PatchLevels {
        os: None,
        vendor: None,
        boot: None,
    },
    generation: 0,
});
static REFRESH_LOCK: Mutex<()> = Mutex::new(());
static STARTED: Once = Once::new();

/// Current snapshot.  Cheap in-memory read; safe on the attestation path.
pub fn snapshot() -> PifSnapshot {
    match SNAPSHOT.read() {
        Ok(guard) => guard.clone(),
        // A panic elsewhere must not turn attestation into an empty cache.
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

/// Load the profile once and start the watcher + periodic refresher.
pub fn start() {
    STARTED.call_once(|| {
        if let Err(error) = refresh_and_apply() {
            log::warn!("initial PIF state load failed: {error:#}");
        }
        match kmr_common::runtime::file_watch::spawn_path_watcher_including_removal(
            "pif-state-watch",
            std::path::PathBuf::from(PROFILE_PATH),
            |_trigger| {
                if let Err(error) = refresh_and_apply() {
                    log::warn!("PIF state refresh after file change failed: {error:#}");
                }
            },
        ) {
            Ok(()) => {}
            // The profile does not exist until the panel enables PIF.  The
            // periodic refresher below still catches its first appearance.
            Err(error) => log::debug!("PIF state watcher not installed: {error:#}"),
        }
        if let Err(error) = std::thread::Builder::new()
            .name("pif-state-cache".to_string())
            .spawn(|| loop {
                std::thread::sleep(REFRESH_INTERVAL);
                if let Err(error) = refresh_and_apply() {
                    log::warn!("periodic PIF state refresh failed: {error:#}");
                }
            })
        {
            log::warn!("failed to start PIF state refresher: {error:#}");
        }
    });
}

/// Re-read the profile and, if the snapshot changed, update the live TA patch
/// levels.  Serialized so the watcher and periodic timer cannot race.
pub fn refresh_and_apply() -> Result<()> {
    let _guard = match REFRESH_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    // Read the config and its generation together.  A config publish installs
    // the matching snapshot under the config write lock; this path rebuilds
    // only when a PIF/profile tick asks for it.
    let next = {
        let guard = match crate::config::config().read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let generation = crate::config::generation();
        snapshot_for_config(&guard, generation)
    };
    if install(next) {
        crate::keymaster::keymint_device::reapply_pif_attestation_patchlevels()
            .context("apply PIF attestation patch levels")?;
    }
    Ok(())
}

/// Build the snapshot that belongs to `cfg` at `generation`.  This does the
/// file/property I/O, so it is only called from a refresh or from the config
/// publish path — never from the attestation path.
pub(crate) fn snapshot_for_config(cfg: &crate::config::Config, generation: u64) -> PifSnapshot {
    // base 惰性算：PIF 开着且日期能用时根本用不上它，不必为了刷新去 exec resetprop。
    let base = || -> PatchLevels {
        if cfg.remote.enabled && !cfg.remote.url.is_empty() {
            let (os, vendor, boot) = crate::remote::current_patch_levels_for_config(cfg);
            PatchLevels { os, vendor, boot }
        } else {
            PatchLevels::default()
        }
    };
    // A corrupt or unreadable profile is treated as disabled instead of keeping
    // a stale patch override from the previous successful read.
    match load_snapshot(&base, generation) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            warn_once("ignoring unusable PIF profile", &error);
            disabled_snapshot(base(), generation)
        }
    }
}

/// 同一个错误只打一次：坏 profile 会让 10 秒一轮的刷新一直重复同一条 warn。
fn warn_once(context: &str, error: &anyhow::Error) {
    use std::sync::Mutex;
    static LAST: Mutex<Option<String>> = Mutex::new(None);
    let message = format!("{context}: {error:#}");
    let mut guard = match LAST.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if guard.as_deref() == Some(message.as_str()) {
        return;
    }
    log::warn!("{message}");
    *guard = Some(message);
}

/// Install `next` unless a newer generation is already cached: a refresh that
/// read the config before a publish must not roll the cache back afterwards.
/// Returns whether the snapshot changed.  Poisoned locks are recovered so a
/// panic while holding the cache cannot disable it permanently.
pub(crate) fn install(next: PifSnapshot) -> bool {
    let mut current = match SNAPSHOT.write() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if current.generation > next.generation || *current == next {
        return false;
    }
    log::info!(
        "PIF state changed: enabled={} patch={}",
        next.enabled,
        next.security_patch.as_deref().unwrap_or("-")
    );
    *current = next;
    true
}

/// `base` 只在真的需要回落到真实值时才算：算它要 exec resetprop，而这条路径
/// 可能是在持配置锁时跑的，不该给普通刷新添开销。
fn load_snapshot(base: &dyn Fn() -> PatchLevels, generation: u64) -> Result<PifSnapshot> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let path = Path::new(PROFILE_PATH);
    // O_NOFOLLOW + 只认打开后的元数据：先 symlink_metadata 再看路径会留下换文件的窗口，
    // 也不校验属主/权限。属性文件只应属于 keystore，且不可能被组/其他人写。
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(disabled_snapshot(base(), generation))
        }
        Err(error) => {
            return Err(error).with_context(|| format!("open PIF profile {}", path.display()))
        }
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect PIF profile {}", path.display()))?;
    if !metadata.is_file() {
        bail!("PIF profile path is not a regular file: {}", path.display());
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
        .with_context(|| format!("read PIF profile {}", path.display()))?;
    if contents.len() > MAX_PROFILE_BYTES {
        bail!("PIF profile exceeds its size limit");
    }
    let profile = PifProfile::from_json(&contents).map_err(anyhow::Error::msg)?;
    // 和 app 侧读者（pif_spoof / Zygisk 载荷）保持同一口径：非 canonical 的文件
    // 那边直接拒载，这里如果照用就会出现“属性没伪装、证书补丁却改了”。
    let canonical = profile.to_canonical_json().map_err(anyhow::Error::msg)?;
    if contents != canonical.as_bytes() {
        bail!("PIF profile is not canonical JSON");
    }
    // 属性伪装关掉时（面板只让改 Build 字段），属性里的安全补丁还是真值；
    // 证书这边就不能擅自换成 PIF 的补丁，否则应用读到的属性和证书自相矛盾。
    if !profile.spoof_props {
        log::info!("PIF profile has property spoofing disabled; patch levels stay real");
        return Ok(disabled_snapshot(base(), generation));
    }
    let security_patch = if crate::config::is_security_patch_date(&profile.security_patch) {
        Some(profile.security_patch)
    } else {
        log::warn!("PIF profile security_patch is invalid; not overriding patch levels");
        None
    };
    // Both consumers expand the date through `remote::pif_patch_levels`:
    // this snapshot's `patch_levels` (read by the remote relay) and the local
    // TA's `pif_attestation_patchlevels_from`.  A date that fails to expand
    // therefore falls back to the real values on BOTH paths, never on just one.
    let patch_levels = match security_patch
        .as_deref()
        .and_then(crate::remote::pif_patch_levels)
    {
        Some((os, vendor, boot)) => PatchLevels {
            os: Some(os),
            vendor: Some(vendor),
            boot: Some(boot),
        },
        None => base(),
    };
    Ok(PifSnapshot {
        enabled: true,
        security_patch,
        patch_levels,
        generation,
    })
}

fn disabled_snapshot(base: PatchLevels, generation: u64) -> PifSnapshot {
    PifSnapshot {
        enabled: false,
        security_patch: None,
        patch_levels: base,
        generation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_is_cheap_clone_and_empty_when_unset() {
        let snapshot = snapshot();
        assert!(!snapshot.enabled);
        assert!(snapshot.security_patch.is_none());
    }

    #[test]
    fn security_patch_date_validation_rejects_garbage() {
        assert!(crate::config::is_security_patch_date("2026-08-05"));
        assert!(!crate::config::is_security_patch_date("bad"));
        assert!(!crate::config::is_security_patch_date("2026-8-5"));
    }
}
