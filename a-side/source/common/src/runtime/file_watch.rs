// Copyright 2026, The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::io;
use std::path::{Path, PathBuf};
use std::string::ToString;
use std::thread;
use std::time::{Duration, SystemTime};
use std::{format, fs, vec};

use anyhow::{Context, Result};

const WATCH_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum WatchTrigger {
    CloseWrite,
    ReplaceSave,
    /// 被监视的文件被删除或被改名移走。只有用
    /// [`spawn_path_watcher_including_removal`] 装的 watcher 才会报它。
    Removed,
    Polling,
    Overflow,
}

impl WatchTrigger {
    pub fn label(self) -> &'static str {
        match self {
            Self::CloseWrite => "close-write",
            Self::ReplaceSave => "replace-save",
            Self::Removed => "removed",
            Self::Polling => "polling",
            Self::Overflow => "overflow",
        }
    }

    pub fn should_retry_reads(self) -> bool {
        matches!(self, Self::ReplaceSave | Self::Polling)
    }

    pub fn priority(self) -> u8 {
        match self {
            Self::CloseWrite => 0,
            Self::Overflow => 1,
            Self::Removed => 2,
            Self::ReplaceSave => 3,
            Self::Polling => 4,
        }
    }

    fn from_inotify_mask(mask: u32, include_removal: bool) -> Option<Self> {
        if (mask & libc::IN_Q_OVERFLOW) != 0 {
            return Some(Self::Overflow);
        }
        if (mask & (libc::IN_CREATE | libc::IN_MOVED_TO)) != 0 {
            return Some(Self::ReplaceSave);
        }
        if (mask & libc::IN_CLOSE_WRITE) != 0 {
            return Some(Self::CloseWrite);
        }
        if include_removal && (mask & (libc::IN_DELETE | libc::IN_MOVED_FROM)) != 0 {
            return Some(Self::Removed);
        }
        None
    }
}

pub fn spawn_path_watcher<F>(thread_name: &str, path: PathBuf, on_change: F) -> Result<()>
where
    F: Fn(WatchTrigger) + Send + Sync + 'static,
{
    spawn_path_watcher_inner(thread_name, path, on_change, false)
}

/// 同 [`spawn_path_watcher`]，但 inotify 也把「被监视的名字被删除或改名移走」报成
/// [`WatchTrigger::Removed`]。
///
/// 只在删除必须立刻生效的地方用（keybox 这类：WebUI 和用户都可能直接删文件，不重载就
/// 一直拿内存里那份旧的）。配置文件别用它 —— 配置被删时要保留当前配置，不能跟着重置。
pub fn spawn_path_watcher_including_removal<F>(
    thread_name: &str,
    path: PathBuf,
    on_change: F,
) -> Result<()>
where
    F: Fn(WatchTrigger) + Send + Sync + 'static,
{
    spawn_path_watcher_inner(thread_name, path, on_change, true)
}

fn spawn_path_watcher_inner<F>(
    thread_name: &str,
    path: PathBuf,
    on_change: F,
    include_removal: bool,
) -> Result<()>
where
    F: Fn(WatchTrigger) + Send + Sync + 'static,
{
    thread::Builder::new()
        .name(thread_name.to_string())
        .spawn(move || {
            if let Err(error) = watch_loop_inotify(&path, &on_change, include_removal) {
                log::error!(
                    "inotify watcher failed for {}: {}; falling back to polling",
                    path.display(),
                    error
                );
                watch_loop_polling(&path, &on_change);
            }
        })
        .with_context(|| format!("failed to spawn watcher thread {thread_name}"))?;
    Ok(())
}

fn inspect_path(path: &Path) -> Option<(u64, Option<SystemTime>)> {
    let metadata = fs::metadata(path).ok()?;
    Some((metadata.len(), metadata.modified().ok()))
}

fn watch_loop_polling<F>(path: &Path, callback: &F)
where
    F: Fn(WatchTrigger) + Send + Sync + 'static,
{
    let mut last_seen = inspect_path(path);
    loop {
        thread::sleep(WATCH_INTERVAL);

        let current = inspect_path(path);
        if current == last_seen {
            continue;
        }
        last_seen = current;
        callback(WatchTrigger::Polling);
    }
}

fn watch_loop_inotify<F>(path: &Path, callback: &F, include_removal: bool) -> io::Result<()>
where
    F: Fn(WatchTrigger) + Send + Sync + 'static,
{
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("watch path has no parent: {}", path.display()),
        )
    })?;
    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("watch path has no filename: {}", path.display()),
        )
    })?;
    let parent_cstr = CString::new(parent.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("watch path contains NUL byte: {}", parent.display()),
        )
    })?;
    let mut watch_mask =
        libc::IN_CLOSE_WRITE | libc::IN_CREATE | libc::IN_MOVED_TO | libc::IN_Q_OVERFLOW;
    if include_removal {
        watch_mask |= libc::IN_DELETE | libc::IN_MOVED_FROM;
    }

    let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let watch = unsafe { libc::inotify_add_watch(fd, parent_cstr.as_ptr(), watch_mask) };
    if watch < 0 {
        let error = io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(error);
    }

    let watched_name = file_name.as_bytes().to_vec();
    let mut buffer = vec![0u8; 4096];
    loop {
        let read =
            unsafe { libc::read(fd, buffer.as_mut_ptr() as *mut libc::c_void, buffer.len()) };
        if read < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            unsafe {
                libc::close(fd);
            }
            return Err(error);
        }

        let mut reload_trigger: Option<WatchTrigger> = None;
        let mut offset = 0usize;
        while offset < read as usize {
            let event = unsafe { &*(buffer[offset..].as_ptr() as *const libc::inotify_event) };
            let name_start = offset + std::mem::size_of::<libc::inotify_event>();
            let name_end = name_start + event.len as usize;
            let name_bytes = &buffer[name_start..name_end.min(read as usize)];
            let name = name_bytes
                .split(|byte| *byte == 0)
                .next()
                .unwrap_or_default();

            if (event.mask & libc::IN_Q_OVERFLOW) != 0 || name == watched_name.as_slice() {
                if let Some(candidate) =
                    WatchTrigger::from_inotify_mask(event.mask, include_removal)
                {
                    reload_trigger = Some(reload_trigger.map_or(candidate, |current| {
                        std::cmp::min_by_key(current, candidate, |trigger| trigger.priority())
                    }));
                }
            }

            offset += std::mem::size_of::<libc::inotify_event>() + event.len as usize;
        }

        if let Some(trigger) = reload_trigger {
            callback(trigger);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn higher_priority_trigger_is_retained() {
        let selected = std::cmp::min_by_key(
            WatchTrigger::CloseWrite,
            WatchTrigger::ReplaceSave,
            |trigger| trigger.priority(),
        );

        assert_eq!(selected, WatchTrigger::CloseWrite);
    }

    /// 删除只在显式要求时才当成事件：普通 watcher（配置文件那条）不能因为文件被删
    /// 就去重载，否则「删掉配置」会被当成「配置变空」而重置成默认值。
    #[test]
    fn removal_is_reported_only_when_requested() {
        assert_eq!(
            WatchTrigger::from_inotify_mask(libc::IN_DELETE, false),
            None
        );
        assert_eq!(
            WatchTrigger::from_inotify_mask(libc::IN_DELETE, true),
            Some(WatchTrigger::Removed)
        );
        assert_eq!(
            WatchTrigger::from_inotify_mask(libc::IN_MOVED_FROM, true),
            Some(WatchTrigger::Removed)
        );
    }

    /// 改名覆盖（IN_MOVED_TO）走的是 ReplaceSave，不能被误认成删除。
    #[test]
    fn a_rename_in_is_not_a_removal() {
        assert_eq!(
            WatchTrigger::from_inotify_mask(libc::IN_MOVED_TO, true),
            Some(WatchTrigger::ReplaceSave)
        );
    }
}
