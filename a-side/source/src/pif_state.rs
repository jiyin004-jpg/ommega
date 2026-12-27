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

use std::sync::{Mutex, Once, RwLock};
use std::time::Duration;

use anyhow::{Context, Result};

const PROFILE_PATH: &str = crate::consts::PIF_PROFILE;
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
        for (name, path) in [
            ("pif-state-watch", PROFILE_PATH),
            ("patch-state-watch", crate::consts::PATCH_STATE),
        ] {
            match kmr_common::runtime::file_watch::spawn_path_watcher_including_removal(
                name,
                std::path::PathBuf::from(path),
                |_trigger| {
                    if let Err(error) = refresh_and_apply() {
                        log::warn!("PIF state refresh after file change failed: {error:#}");
                    }
                },
            ) {
                Ok(()) => {}
                // The profile does not exist until the panel enables PIF.  The
                // periodic refresher below still catches its first appearance.
                Err(error) => log::debug!("{name} not installed: {error:#}"),
            }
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
    install(next);
    // 证书里的补丁级别统一跟 daemon 落的 `patch.state`：PIF、面板伪装、config.toml、
    // 设备真值的优先级已经在那边算过一次。daemon 是另一个进程，改了 state 不会通知
    // 这里，所以每轮都读一次对一遍（10 秒一次，文件很小）。
    //
    // 之前只有 PIF 那条覆盖是运行期更新的，PIF 一关就回到 HAL 启动时固化的旧值，
    // 于是"关掉 PIF 证书还是 PIF 的日期"。
    let wire = crate::patch_policy::read_state()
        .and_then(|levels| crate::patch_policy::wire_levels(&levels));
    // 值没变就不去抢 keymint 的锁：这个函数 10 秒跑一次，抢锁会和正在出证的
    // 请求互相等，没必要。
    {
        use std::sync::Mutex;
        static LAST: Mutex<Option<Option<(u32, u32, u32)>>> = Mutex::new(None);
        let mut guard = match LAST.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if *guard == Some(wire) {
            return Ok(());
        }
        *guard = Some(wire);
    }
    crate::keymaster::keymint_device::apply_attestation_patch_levels(wire)
        .context("apply attestation patch levels")?;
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

/// 读 profile 并翻译成补丁快照。读取与校验统一走 `pif_profile`
/// （普通文件、属主、权限、canonical JSON），这里只管缓存语义。
///
/// `base` 是"没有 PIF 时该用什么"，惰性求值：算它要 exec resetprop，而这条
/// 路径可能是在持配置锁时跑的。
fn load_snapshot(base: &dyn Fn() -> PatchLevels, generation: u64) -> Result<PifSnapshot> {
    let loaded = match crate::pif_profile::load()? {
        Some(loaded) => loaded,
        None => return Ok(disabled_snapshot(base(), generation)),
    };
    // 属性伪装关掉时，属性里的安全补丁还是真值；证书这边也不能换。
    if !loaded.profile.spoof_props {
        log::info!("PIF profile has property spoofing disabled; patch levels stay real");
        return Ok(disabled_snapshot(base(), generation));
    }
    let security_patch = loaded.patch_date();
    if security_patch.is_none() {
        log::warn!("PIF profile security_patch is invalid; not overriding patch levels");
    }
    // 远程上报读取这份快照，通过 `remote::pif_patch_levels` 展开。
    // 展开失败时回落到 `base`。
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
