//! Bounded, root-private exchange files used by the isolated RKP worker.
//!
//! Adapted from Duck-ToolBox (MIT).  The vendor KeyMint adapter is loaded in a
//! disposable child process; only small request/reply files cross that boundary.

#[cfg(all(target_os = "android", target_arch = "aarch64"))]
use std::{
    ffi::{CStr, CString, OsString},
    fs::{self, OpenOptions},
    io::Read,
    os::unix::{
        ffi::OsStringExt,
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[cfg(all(target_os = "android", target_arch = "aarch64"))]
use anyhow::{bail, Context, Result};
#[cfg(all(target_os = "android", target_arch = "aarch64"))]
use std::process::{Child, ExitStatus};

#[cfg(all(target_os = "android", target_arch = "aarch64"))]
const TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(all(target_os = "android", target_arch = "aarch64"))]
const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Maximum single field accepted from a CSR exchange.
///
/// 只有 aarch64 Android 走这条隔离 worker 的路（以及跑单测时），别的 ABI 上
/// `MAX_REPLY` 整块被 cfg 掉了，这个常量也得跟着同一套 cfg，否则那边报 dead_code。
#[cfg(any(all(target_os = "android", target_arch = "aarch64"), test))]
pub(crate) const MAX_FIELD: usize = 0xa000;
/// Maximum reply file size (status word plus up to three bounded fields).
#[cfg(any(all(target_os = "android", target_arch = "aarch64"), test))]
pub(crate) const MAX_REPLY: usize = 4 + 3 * (4 + MAX_FIELD);

#[cfg(all(target_os = "android", target_arch = "aarch64"))]
pub(crate) fn write_private_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("create temporary RKP file {}", path.display()))?;
    use std::io::Write;
    file.write_all(bytes)
        .with_context(|| format!("write temporary RKP file {}", path.display()))
}

#[cfg(all(target_os = "android", target_arch = "aarch64"))]
pub(crate) fn read_bounded_reply(path: &Path) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .context("open RKP reply")?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_REPLY as u64 {
        bail!("RKP reply must be a regular file under its size limit");
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_REPLY as u64 + 1)
        .read_to_end(&mut bytes)
        .context("read RKP reply")?;
    if bytes.len() > MAX_REPLY {
        bail!("RKP reply exceeded its size limit while reading");
    }
    Ok(bytes)
}

#[cfg(all(target_os = "android", target_arch = "aarch64"))]
pub(crate) fn wait_bounded(child: &mut Child) -> Result<ExitStatus> {
    let started = Instant::now();
    loop {
        let status = match child.try_wait() {
            Ok(status) => status,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error).context("wait for RKP worker");
            }
        };
        if let Some(status) = status {
            return Ok(status);
        }
        if started.elapsed() >= TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            bail!("RKP worker timed out after {} seconds", TIMEOUT.as_secs());
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

#[cfg(all(target_os = "android", target_arch = "aarch64"))]
pub(crate) struct ExchangeDir {
    pub(crate) path: PathBuf,
    cleaned: bool,
}

#[cfg(all(target_os = "android", target_arch = "aarch64"))]
impl ExchangeDir {
    pub(crate) fn create() -> Result<Self> {
        let data = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(crate::ommega_data::DATA_ROOT)
            .context("open ommega data directory for temporary RKP exchange")?;
        let metadata = data.metadata()?;
        let acceptable_owner =
            metadata.uid() == 0 || metadata.uid() == kmr_common::consts::KEYSTORE_UID;
        if !metadata.is_dir() || !acceptable_owner || metadata.mode() & 0o007 != 0 {
            bail!("ommega data directory permissions are unsafe for RKP exchange");
        }

        let mut template =
            CString::new(format!("{}/rkp-v1-XXXXXX", crate::ommega_data::DATA_ROOT))?
                .into_bytes_with_nul();
        // SAFETY: `template` is a mutable, NUL-terminated buffer and remains alive
        // while mkdtemp writes the generated directory name into it.
        let created = unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) };
        if created.is_null() {
            return Err(std::io::Error::last_os_error())
                .context("create private RKP exchange directory");
        }
        // SAFETY: mkdtemp returned a pointer into the still-live NUL-terminated buffer.
        let path_bytes = unsafe { CStr::from_ptr(created) }.to_bytes().to_vec();
        let path = PathBuf::from(OsString::from_vec(path_bytes));
        let mut exchange = Self {
            path,
            cleaned: false,
        };
        let setup = (|| -> Result<()> {
            let metadata = fs::symlink_metadata(&exchange.path)?;
            if !metadata.is_dir() || metadata.uid() != 0 {
                bail!("temporary RKP exchange directory is not root-owned");
            }
            fs::set_permissions(&exchange.path, fs::Permissions::from_mode(0o700))?;
            Ok(())
        })();
        if let Err(error) = setup {
            let _ = exchange.cleanup();
            return Err(error);
        }
        Ok(exchange)
    }

    pub(crate) fn cleanup(&mut self) -> Result<()> {
        match fs::remove_dir_all(&self.path) {
            Ok(()) => {
                self.cleaned = true;
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.cleaned = true;
                Ok(())
            }
            Err(error) => Err(error).context("remove private RKP exchange directory"),
        }
    }
}

#[cfg(all(target_os = "android", target_arch = "aarch64"))]
impl Drop for ExchangeDir {
    fn drop(&mut self) {
        if !self.cleaned {
            let _ = self.cleanup();
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn reply_limit_covers_status_and_three_fields() {
        assert_eq!(super::MAX_REPLY, 4 + 3 * (4 + super::MAX_FIELD));
    }
}
