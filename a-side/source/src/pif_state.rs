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

use anyhow::{anyhow, bail, Context, Result};
use pif_common::{PifProfile, MAX_PROFILE_BYTES};

const PROFILE_PATH: &str = "/data/misc/keystore/ommega/data/pif_fingerprint.json";
const REFRESH_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PifSnapshot {
    pub enabled: bool,
    /// `YYYY-MM-DD` from the PIF profile.  `None` when disabled or invalid.
    pub security_patch: Option<String>,
}

static SNAPSHOT: RwLock<PifSnapshot> = RwLock::new(PifSnapshot {
    enabled: false,
    security_patch: None,
});
static REFRESH_LOCK: Mutex<()> = Mutex::new(());
static STARTED: Once = Once::new();

/// Current snapshot.  Cheap in-memory read; safe on the attestation path.
pub fn snapshot() -> PifSnapshot {
    match SNAPSHOT.read() {
        Ok(guard) => guard.clone(),
        Err(_) => PifSnapshot::default(),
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
    let _guard = REFRESH_LOCK
        .lock()
        .map_err(|_| anyhow!("PIF state refresh lock poisoned"))?;
    // A corrupt or unreadable profile is treated as disabled instead of keeping
    // a stale patch override from the previous successful read.
    let next = match load_snapshot() {
        Ok(snapshot) => snapshot,
        Err(error) => {
            log::warn!("ignoring unusable PIF profile: {error:#}");
            PifSnapshot::default()
        }
    };
    let changed = {
        let mut current = SNAPSHOT
            .write()
            .map_err(|_| anyhow!("PIF state lock poisoned"))?;
        if *current == next {
            false
        } else {
            log::info!(
                "PIF state changed: enabled={} patch={}",
                next.enabled,
                next.security_patch.as_deref().unwrap_or("-")
            );
            *current = next;
            true
        }
    };
    if changed {
        crate::keymaster::keymint_device::reapply_effective_patchlevels()
            .context("apply PIF patch levels to KeyMint")?;
    }
    Ok(())
}

fn load_snapshot() -> Result<PifSnapshot> {
    let path = Path::new(PROFILE_PATH);
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PifSnapshot::default())
        }
        Err(error) => {
            return Err(error).with_context(|| format!("inspect PIF profile {}", path.display()))
        }
    };
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        bail!("PIF profile path is not a regular file: {}", path.display());
    }
    if metadata.len() > MAX_PROFILE_BYTES as u64 {
        bail!("PIF profile exceeds its size limit");
    }
    let contents =
        fs::read(path).with_context(|| format!("read PIF profile {}", path.display()))?;
    let profile = PifProfile::from_json(&contents).map_err(anyhow::Error::msg)?;
    let security_patch = if crate::config::is_security_patch_date(&profile.security_patch) {
        Some(profile.security_patch)
    } else {
        log::warn!("PIF profile security_patch is invalid; not overriding patch levels");
        None
    };
    Ok(PifSnapshot {
        enabled: true,
        security_patch,
    })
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
