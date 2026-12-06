//! Shared private storage and cross-process lock for panel-driven features.
//!
//! PIF profiles and RKP issuance results live under the same `data/` tree the
//! keystore database uses.  Every mutating operation takes the same exclusive
//! `flock`, so the WebUI cannot run an RKP issuance while a PIF profile write is
//! in flight (and vice versa).

use std::{
    fs::{File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};

/// Persistent data root.  Matches `global::OMMEGA_DB_ROOT` and the AGENTS rule
/// that all persistent state lives under `/data/misc/keystore/ommega/data/`.
pub const DATA_ROOT: &str = "/data/misc/keystore/ommega/data";

/// Root-private staging area for locally issued RKP Keyboxes.
pub const RKP_ARTIFACTS_ROOT: &str = "/data/misc/keystore/ommega/data/rkp-artifacts";

/// Serializes panel-driven writes (PIF profile / RKP issuance).  Deliberately a
/// separate file so it never contends with soter_store's directory flock.
const PANEL_LOCK_NAME: &str = ".panel.lock";

pub fn data_root() -> &'static Path {
    Path::new(DATA_ROOT)
}

pub fn data_path(relative: &str) -> PathBuf {
    data_root().join(relative)
}

/// Validate the data directory and take the panel-wide exclusive lock.
///
/// The returned `File` holds the lock until dropped.  The lock is a dedicated
/// file, not the directory, so it never contends with SOTER's directory flock.
/// Failure to open the directory or an unsafe owner/permission state is an
/// error: callers must not silently fall back to a world-writable location.
pub fn lock_data_operation(create: bool) -> Result<File> {
    use std::os::unix::fs::{chown, PermissionsExt};

    if create && !Path::new(DATA_ROOT).exists() {
        std::fs::create_dir_all(DATA_ROOT).context("create ommega data directory")?;
        // Match what customize.sh/layout.sh set up.  Creating it with the
        // process umask would leave it world-accessible and fail the checks
        // below on an otherwise valid install.
        std::fs::set_permissions(DATA_ROOT, std::fs::Permissions::from_mode(0o770))
            .context("set ommega data directory mode")?;
        chown(
            DATA_ROOT,
            Some(kmr_common::consts::KEYSTORE_UID),
            Some(kmr_common::consts::KEYSTORE_GID),
        )
        .context("set ommega data directory owner")?;
    }
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(DATA_ROOT)
        .context("open ommega data directory")?;
    let metadata = directory.metadata()?;
    if !metadata.is_dir() {
        bail!("ommega data path is not a directory");
    }
    // `data/` is shared with the SOTER ATTK cache: soter_store requires
    // uid == keystore and no other-user bits.  A hot update from an older
    // layout may have left it root-owned, so repair it when running as root
    // instead of leaving SOTER broken.
    if metadata.uid() != kmr_common::consts::KEYSTORE_UID || metadata.mode() & 0o007 != 0 {
        if unsafe { libc::geteuid() } != 0 {
            bail!("ommega data directory has an unsafe owner or mode");
        }
        chown(
            DATA_ROOT,
            Some(kmr_common::consts::KEYSTORE_UID),
            Some(kmr_common::consts::KEYSTORE_GID),
        )
        .context("repair ommega data directory owner")?;
        std::fs::set_permissions(DATA_ROOT, std::fs::Permissions::from_mode(0o770))
            .context("repair ommega data directory mode")?;
    }

    // Use a dedicated lock file, not the directory itself.  soter_store locks
    // the `data/` directory while reading/generating the ATTK; holding that
    // same flock across the RKP network round-trip would block SOTER.
    let lock_path = data_path(PANEL_LOCK_NAME);
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&lock_path)
        .with_context(|| format!("open panel lock {}", lock_path.display()))?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        bail!("another ommega panel operation is in progress");
    }
    Ok(lock)
}

/// Kill every process whose `cmdline` starts with one of `names` or with
/// `name:` (Android app sub-processes).  Best effort: a process that exits
/// mid-scan is not an error.
pub fn kill_processes_matching(names: &[&str]) -> Result<()> {
    kill_processes_where(|name| names.iter().any(|base| process_name_matches(name, base)))
}

/// 杀掉属于这些包的全部进程：包名本身、`pkg:子进程`、`pkg.子进程`（GMS 那种
/// `com.google.android.gms.unstable` 就是点分子进程）。
pub fn kill_package_processes(packages: &[&str]) -> Result<()> {
    kill_processes_where(|name| {
        packages
            .iter()
            .any(|package| process_in_package(name, package))
    })
}

fn kill_processes_where(mut matched: impl FnMut(&str) -> bool) -> Result<()> {
    for entry in std::fs::read_dir("/proc").context("scan /proc")? {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<libc::pid_t>().ok())
        else {
            continue;
        };
        if pid <= 0 || pid == unsafe { libc::getpid() } {
            continue;
        }
        let Ok(raw) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
            continue;
        };
        let Some(name) = raw.split(|byte| *byte == 0).next() else {
            continue;
        };
        let Ok(name) = std::str::from_utf8(name) else {
            continue;
        };
        if matched(name) {
            // Process may already be gone; ignore ESRCH.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
    Ok(())
}

pub(crate) fn process_name_matches(name: &str, base: &str) -> bool {
    name == base
        || name
            .strip_prefix(base)
            .is_some_and(|suffix| suffix.starts_with(':') && suffix.len() > 1)
}

/// 进程是否属于这个包：包名本身，或 `:` / `.` 开头的子进程后缀。
pub(crate) fn process_in_package(name: &str, package: &str) -> bool {
    name.strip_prefix(package).is_some_and(|suffix| {
        suffix.is_empty()
            || (suffix.len() > 1 && (suffix.starts_with(':') || suffix.starts_with('.')))
    })
}
