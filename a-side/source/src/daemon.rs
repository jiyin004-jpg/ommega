//! keymint 守护进程（`keymint --daemon`）。
//!
//! 配置与属性值全部直接读文件比较，只有真要写属性时才 exec 一次。
//!
//!   - 单实例（flock + `run/keymint-daemon.lock` 的 pid/starttime 校验，防 PID 复用）；
//!   - 定位 KeyMint 二进制（模块内 `libs/<abi>/ommega-inject`）；
//!   - 干掉残留实例、导出出证要用的几个属性、拉起 keymint、盯着它；
//!   - 每 10 秒把 `remote_identity` 里的身份/哈希/boot 补丁同步到本机属性（幂等）；
//!   - `run/restart.keymint` 出现就重启 keymint（面板操作 / watchdog 触发）。

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

use crate::flat_conf;
use crate::patch_policy;
use crate::plat::resetprop;

const STATE_DIR: &str = "/data/adb/ommega";
const RUN_DIR: &str = "/data/adb/ommega/run";
const MODDIR: &str = "/data/adb/modules/ommega";

const CONF_PATH: &str = crate::consts::CONF_FILE;
const LOG_FILE: &str = "/data/misc/keystore/ommega/logs/daemon.log";
/// 系统自己的 uid→包名 表，只有 root（本守护）读得到。
const PACKAGES_LIST: &str = "/data/system/packages.list";
/// 抄给 keystore 域看的 AAID 表：`packages.list` 是 `0640 system:package_info` +
/// `packages_list_file`，DAC 与 SELinux 两头都拦，只有本守护（root）读得到。
const AAID_TABLE: &str = "/data/misc/keystore/ommega/aaid_table";
const REMOTE_IDENTITY: &str = crate::consts::REMOTE_IDENTITY_STATE;
const REMOTE_IDENTITY_APPLIED: &str = "/data/adb/ommega/conf/remote_identity.applied";
const REMOTE_IDENTITY_UPDATED: &str = "/data/adb/ommega/conf/remote_identity.updated";
const PROPS_CONF: &str = crate::consts::PROPS_CONF;

const RESTART_FILE: &str = "/data/adb/ommega/run/restart.keymint";

/// 日志里/崩溃文件里会出现本模块名字的位置标记。
const TRACE_MARKERS: [&str; 6] = [
    "ommega",
    "Ommega",
    "pathmask",
    "daemon-injector",
    "kmod-loader",
    "soterta",
];
/// 需要静音的 log tag（logd 源头丢弃，不产生缓冲区条目）。
const TRACE_LOG_TAGS: [&str; 9] = [
    "ommega",
    "Ommega",
    "ommega-boot",
    "ommega-cli",
    "injector",
    "keymint",
    "soterta",
    "pathmask",
    "daemon-injector",
];
/// 单个崩溃文件超过这个大小就跳过（避免整文件重写）。
const TRACE_MAX_BYTES: u64 = 8 * 1024 * 1024;
/// 痕迹清理间隔。
const TRACE_INTERVAL: Duration = Duration::from_secs(1800);

const LOCK_DIR: &str = "/data/adb/ommega/run/keymint-daemon.lock";

/// 身份同步周期：同步的是「链里声明的身份」，只在远程出证时才变一次。
const SYNC_INTERVAL: Duration = Duration::from_secs(10);
/// 子进程存活检查周期（比同步密，重启请求能尽快生效）。
const TICK: Duration = Duration::from_secs(1);
/// AAID 表的巡检周期：只 stat `packages.list`，变了才重抄（装/卸包才会变）。
const AAID_CHECK_INTERVAL: Duration = Duration::from_secs(30);

const KEYMINT_ENV: [&str; 6] = [
    "ro.boot.vbmeta.digest",
    "ro.boot.vbmeta.public_key_digest",
    "ro.build.version.security_patch",
    "ro.vendor.build.security_patch",
    "ro.boot.build.security_patch",
    // 顺序有意义：它被最后写进 OMMEGA_PATCH_BOOT，覆盖前面同名键的值。
    "ro.boot.image.build.security_patch",
];

/// 把 init 命名空间里的最终 APEX 列表同步到 ommega 目录。
///
/// keystore2 的 mount namespace 里 `/apex/apex-info-list.xml` 是开机早期副本
/// （实测 4 条）；daemon 在 ksu 域能看到最终的 44 条，用 `su -Z` 以 keystore
/// 域写进 ommega 目录，inproc 直接读这份。
/// 日志痕迹：静音自身 tag，并定期删除 ANR / tombstone 中提到本模块的行。
///
/// 用现有的守护线程跑，不再单独起一个常驻进程。config 里 trace_scrub: off 关闭。
fn trace_hygiene_loop() {
    let configured = fs::read_to_string(CONF_PATH).unwrap_or_default();
    if let Some(value) = flat_conf::value(&configured, "trace_scrub") {
        if matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "0" | "off" | "false" | "no"
        ) {
            log("trace hygiene disabled by config");
            return;
        }
    }
    // 只静音已经存在的属性：新建属性会在 prop_area 里多占条目（可被检测出空洞）
    for tag in TRACE_LOG_TAGS {
        let name = format!("persist.log.tag.{tag}");
        if resetprop::read_string_property(&name).is_some() {
            set_prop(&name, "S");
        }
    }
    loop {
        sleep(TRACE_INTERVAL);
        trace_scrub_once();
    }
}

/// 扫一遍 ANR / tombstone，把带本模块标记的行删掉（逐行过滤，不清空文件）。
fn trace_scrub_once() {
    let mut cleaned = 0usize;
    for (dir, matches) in [
        (
            "/data/anr",
            TraceMatcher::PrefixOrEqual(&["anr_"], "traces.txt"),
        ),
        (
            "/data/tombstones",
            TraceMatcher::PrefixOrEqual(&["tombstone_"], ""),
        ),
    ] {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !matches.hit(&name) {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.len() > TRACE_MAX_BYTES {
                continue;
            }
            let path = entry.path();
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            if !TRACE_MARKERS.iter().any(|marker| text.contains(marker)) {
                continue;
            }
            let mut kept = String::with_capacity(text.len());
            for line in text.lines() {
                if TRACE_MARKERS.iter().any(|marker| line.contains(marker)) {
                    continue;
                }
                kept.push_str(line);
                kept.push('\n');
            }
            if fs::write(&path, kept).is_ok() {
                cleaned += 1;
            }
        }
    }
    if cleaned > 0 {
        log(&format!("trace scrub: cleaned {cleaned} file(s)"));
    }
}

enum TraceMatcher {
    PrefixOrEqual(&'static [&'static str], &'static str),
}

impl TraceMatcher {
    fn hit(&self, name: &str) -> bool {
        match self {
            TraceMatcher::PrefixOrEqual(prefixes, exact) => {
                (!exact.is_empty() && name == *exact)
                    || prefixes.iter().any(|prefix| name.starts_with(prefix))
            }
        }
    }
}

fn module_info_sync_loop() {
    use crate::keymaster::apex::{FINAL_APEX_INFO_LIST_PATH, GLOBAL_APEX_INFO_LIST_PATH};
    let script = format!(
        "cat {src} > {dst} && chmod 644 {dst} && chown keystore:keystore {dst}",
        src = GLOBAL_APEX_INFO_LIST_PATH,
        dst = FINAL_APEX_INFO_LIST_PATH
    );
    loop {
        if crate::global::boot_done_present() {
            match Command::new("/system/bin/su")
                .args(["-Z", "u:r:keystore:s0", "-c", script.as_str()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
            {
                Ok(status) if status.success() => {
                    log("module info synced from init namespace");
                }
                Ok(status) => log(&format!("module info sync exit={status}")),
                Err(error) => log(&format!("module info sync failed: {error}")),
            }
        }
        sleep(Duration::from_secs(60));
    }
}

/// How long the system-uid reader keeps waiting for telephony to come up.
///
/// The daemon starts in post-fs-data, before system_server registers the
/// `phone`/`iphonesubinfo` Binder services.  A one-shot attempt at startup
/// therefore always reports every service as unavailable.
const TELEPHONY_SEED_WAIT: Duration = Duration::from_secs(120);
/// Interval between telephony read attempts inside that window.
const TELEPHONY_SEED_INTERVAL: Duration = Duration::from_secs(2);
/// With the Binder services registered, give up after this many consecutive
/// rounds without a new identifier (device without telephony, or absent slot).
const TELEPHONY_SEED_QUIET_ROUNDS: u8 = 15;

/// Fork the system-uid reader while the daemon is still single-threaded.
///
/// Returns `(pid, read_fd)` for [`finish_telephony_seed`], or `None` when an
/// existing sidecar is reused or the config disables auto-fill.  The child
/// waits for telephony by itself, so daemon startup is not delayed.
fn start_telephony_seed() -> Option<(libc::pid_t, libc::c_int)> {
    let Ok(config_file) = crate::config::load_config_file() else {
        log("telephony ID seed: cannot read config.toml");
        return None;
    };
    if config_file.device.override_telephony_properties {
        return None;
    }

    // IMEIs are stable for the life of the device, so a previously persisted
    // sidecar is authoritative across reboots: reuse it and skip the system-uid
    // telephony probe entirely (no startup wait).  Delete the file to force a
    // fresh read.
    if crate::att_mgr::load_telephony_ids().is_some() {
        log("telephony ID seed: reusing persisted telephony_ids");
        return None;
    }

    let mut fds = [0 as libc::c_int; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        log("telephony ID seed: pipe failed");
        return None;
    }
    let (read_fd, write_fd) = (fds[0], fds[1]);
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        unsafe {
            libc::close(read_fd);
            libc::close(write_fd);
        }
        log("telephony ID seed: fork failed");
        return None;
    }
    if pid == 0 {
        // Child: no logging and no daemon locks — only the direct Binder calls.
        unsafe { libc::close(read_fd) };
        // 守护进程手里的单实例锁、pidfile 这些描述符不能跟着子进程活到 telephony 起来：
        // flock 挂在打开的文件描述上，子进程活着就等于守护进程还占着锁。
        drop_inherited_fds(write_fd);
        // 换个 comm。启动校验按 comm + memfd 认「更早的同名实例」，子进程顶着守护进程的
        // 名字会被当成残留实例，把新起的守护进程挡回去。
        if let Some(name) = crate::stealth::cached_name("helper") {
            if let Some(base) = name.rsplit('/').next() {
                crate::stealth::set_comm(base);
            }
        }
        read_telephony_ids_as_system(write_fd);
        unsafe { libc::_exit(0) };
    }

    unsafe { libc::close(write_fd) };
    Some((pid, read_fd))
}

/// Child half of the seed: drop to system (uid 1000), where telephony accepts
/// the `android` package, then wait for the Binder services and read the IDs.
fn read_telephony_ids_as_system(write_fd: libc::c_int) {
    let system = kmr_common::consts::AID_SYSTEM;
    let dropped = unsafe {
        libc::setgroups(0, std::ptr::null()) == 0
            && libc::setgid(system as libc::gid_t) == 0
            && libc::setuid(system as libc::uid_t) == 0
    };
    if !dropped {
        write_all(write_fd, b"drop_err\tfailed to drop to system uid\n");
        return;
    }

    let deadline = std::time::Instant::now() + TELEPHONY_SEED_WAIT;
    let mut ids: [Option<String>; 3] = [None, None, None];
    let mut errors: [Option<String>; 3] = [None, None, None];
    let mut quiet_rounds: u8 = 0;
    let mut empty_rounds: u8 = 0;
    loop {
        let mut new_value = false;
        let mut services_unavailable = false;
        for (index, read) in [
            (0usize, crate::plat::resetprop::read_imei_direct(0)),
            (1, crate::plat::resetprop::read_imei_direct(1)),
            (2, crate::plat::resetprop::read_meid_direct(0)),
        ] {
            match read {
                Ok(Some(value)) => {
                    if ids[index].as_deref() != Some(value.as_str()) {
                        ids[index] = Some(value);
                        new_value = true;
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    if crate::plat::resetprop::is_binder_service_unavailable(&error) {
                        services_unavailable = true;
                    }
                    let message = format!("{error:#}").replace(['\n', '\r', '\t'], " ");
                    errors[index] = Some(message);
                }
            }
        }

        let have_value = ids.iter().any(Option::is_some);
        if services_unavailable {
            quiet_rounds = 0;
            empty_rounds = 0;
        } else if have_value {
            empty_rounds = 0;
            quiet_rounds = if new_value { 0 } else { quiet_rounds + 1 };
        } else {
            quiet_rounds = 0;
            empty_rounds += 1;
        }

        // Two unchanged rounds after the first hit: slot 1/MEID had time to
        // report as well.  Without any hit, stop once the services have been
        // up for a while (a device with no usable telephony identifiers).
        if have_value && quiet_rounds >= 2 {
            break;
        }
        if empty_rounds >= TELEPHONY_SEED_QUIET_ROUNDS {
            break;
        }
        if std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(TELEPHONY_SEED_INTERVAL);
    }

    let mut out = String::new();
    for (index, key) in ["imei", "imei2", "meid"].iter().enumerate() {
        if let Some(value) = &ids[index] {
            out.push_str(&format!("{key}\t{value}\n"));
        } else if let Some(error) = &errors[index] {
            out.push_str(&format!("{key}_err\t{error}\n"));
        }
    }
    write_all(write_fd, out.as_bytes());
}

/// Parent half of the seed, run in a background thread: collect the child's
/// result, persist it atomically, and log probe failures.
fn finish_telephony_seed(pid: libc::pid_t, read_fd: libc::c_int) {
    let output = read_child_output(read_fd, TELEPHONY_SEED_WAIT + Duration::from_secs(30));
    unsafe { libc::close(read_fd) };
    let mut status = 0;
    if !wait_child_exit(pid, &mut status) {
        // The child is still alive after the read timeout; do not leave it behind.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, &mut status, 0);
        }
        log("telephony ID seed: helper timed out");
        return;
    }

    let Some(output) = output else {
        log("telephony ID seed: no output from helper");
        return;
    };
    let mut imei = None;
    let mut imei2 = None;
    let mut meid = None;
    let mut failures = Vec::new();
    for line in output.lines() {
        let Some((key, value)) = line.split_once('\t') else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match key {
            "imei" => imei = Some(value.to_string()),
            "imei2" => imei2 = Some(value.to_string()),
            "meid" => meid = Some(value.to_string()),
            "drop_err" | "imei_err" | "imei2_err" | "meid_err" => {
                failures.push(format!("{key}: {value}"));
            }
            _ => {}
        }
    }
    for failure in &failures {
        log(&format!("telephony ID seed: {failure}"));
    }

    if imei.is_some() || imei2.is_some() || meid.is_some() {
        match write_telephony_ids(imei.as_deref(), imei2.as_deref(), meid.as_deref()) {
            Ok(()) => log("telephony ID seed: telephony_ids persisted"),
            Err(error) => log(&format!("telephony ID seed: persist failed: {error:#}")),
        }
    } else {
        log("telephony ID seed: no usable identifiers");
    }
}

/// Write the daemon-owned identity file.  It is deliberately **not** config.toml:
/// the values are device identifiers, and config.toml is user-editable and gets
/// rewritten as a whole by other processes.
fn write_telephony_ids(
    imei: Option<&str>,
    imei2: Option<&str>,
    meid: Option<&str>,
) -> std::io::Result<()> {
    let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
    let mut body = format!("boot_id={}\n", boot_id.trim());
    body.push_str("source=telephony\n");
    for (key, value) in [("imei", imei), ("imei2", imei2), ("meid", meid)] {
        if let Some(value) = value.filter(|value| !value.is_empty()) {
            body.push_str(&format!("{key}={value}\n"));
        }
    }

    write_telephony_ids_file(body.as_bytes())
}

fn write_telephony_ids_file(body: &[u8]) -> std::io::Result<()> {
    use nix::fcntl::{open, openat, renameat, OFlag};
    use nix::sys::stat::Mode;
    use nix::unistd::{unlinkat, UnlinkatFlags};
    use std::{io::Write, os::fd::AsRawFd};

    // The module layout creates these directories before the daemon starts.
    // Open each one without following links and keep subsequent writes relative
    // to the opened directory, even if its pathname changes.
    let dir_flags = OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let keystore = open("/data/misc/keystore", dir_flags, Mode::empty())?;
    let ommega = openat(&keystore, "ommega", dir_flags, Mode::empty())?;
    let data = openat(&ommega, "data", dir_flags, Mode::empty())?;
    let destination = Path::new(crate::consts::TELEPHONY_IDS)
        .file_name()
        .expect("telephony state path has a filename");
    let tmp = format!(".telephony_ids.tmp.{}", std::process::id());
    let temp_flags =
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let mut file = fs::File::from(openat(
        &data,
        tmp.as_str(),
        temp_flags,
        Mode::S_IRUSR | Mode::S_IWUSR,
    )?);

    let result = (|| {
        file.write_all(body)?;
        if unsafe {
            libc::fchown(
                file.as_raw_fd(),
                kmr_common::consts::KEYSTORE_UID,
                kmr_common::consts::KEYSTORE_GID,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.sync_all()?;
        renameat(&data, tmp.as_str(), &data, destination)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = unlinkat(&data, tmp.as_str(), UnlinkatFlags::NoRemoveDir);
    }
    result
}

/// 关掉从守护进程继承来的描述符，只留标准流和结果管道。
fn drop_inherited_fds(keep: libc::c_int) {
    let limit = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
    let limit = if limit > 0 { limit.min(1024) } else { 1024 } as libc::c_int;
    for fd in 3..limit {
        if fd != keep {
            unsafe { libc::close(fd) };
        }
    }
}

/// 等子进程真正退出。
///
/// 管道读到 EOF 时子进程可能还在走 exit，`waitpid(WNOHANG)` 会先回 0。这时候按
/// 「超时」处理会把刚采到的 ID 丢掉，而采集整轮只在开机跑一次。
fn wait_child_exit(pid: libc::pid_t, status: &mut libc::c_int) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let rc = unsafe { libc::waitpid(pid, status, libc::WNOHANG) };
        if rc == pid {
            return true;
        }
        if rc < 0 {
            // EINTR 接着等；ECHILD 说明已经有人回收过，没什么可等的了。
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        sleep(Duration::from_millis(20));
    }
}

fn write_all(fd: libc::c_int, mut data: &[u8]) {
    while !data.is_empty() {
        let written = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if written <= 0 {
            return;
        }
        data = &data[written as usize..];
    }
}

fn read_child_output(fd: libc::c_int, timeout: Duration) -> Option<String> {
    let deadline = std::time::Instant::now() + timeout;
    let mut out = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let mut pollfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pollfd, 1, remaining.as_millis() as i32) };
        if ready <= 0 {
            return None;
        }
        let read = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if read <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..read as usize]);
        if out.len() >= 4096 {
            break;
        }
    }
    String::from_utf8(out).ok()
}

/// 守护进程入口。`extra` 是原始参数里除 `--daemon` 以外的部分，原样交给 keymint。
pub fn run(extra: Vec<String>) -> ! {
    // cwd 不能留在模块目录：`/proc/<pid>/cwd` 一读就露出模块文件。
    let _ = std::env::set_current_dir("/");
    // 单实例靠内核锁（flock）：锁不主动放，进程一死内核自动释放。
    let singleton = acquire_flock();
    if singleton.is_none() || !acquire_singleton() {
        log("another instance is running; exiting");
        std::process::exit(0);
    }
    // 抢到锁后再核一道：同名的更早实例还在就退。
    if let Some(name) = crate::stealth::cached_name("daemon") {
        if let Some(old) = older_same_name(&name) {
            log(&format!("older daemon pid {old} is alive; exiting"));
            std::process::exit(0);
        }
    }
    // pidfile 格式是 `pid starttime`，判活比 starttime：自举会换掉 cmdline，
    // pid 被复用后只有启动时刻能对上。
    write_pidfile();
    log("keymint daemon started");
    // Establish the startup state before the first runtime configuration check.
    normalize_all();
    crate::zygisk::sync_flag_property();
    // 先把 props.conf 的基线取下来，别把开机后头几秒内的保存当成“首轮基线”吞掉。
    // 必须排在身份采集之前：子进程可能还在等 telephony 起来，期间的面板保存要能在
    // 下一拍被比对出来，而不是被当成初始基线。
    watch_props_conf();
    // In-process KeyMint 读不到 IMEI。fork 必须在起线程之前做；daemon 在
    // post-fs-data 就起来了，那时 telephony 服务还没注册，所以子进程自己等，
    // 结果由后台线程落盘，不拖慢 keymint 启动。
    let telephony_seed = start_telephony_seed();
    // AAID 兜底表跑在单独线程里：里面要 fork 一次 `pm`，不能拖住主循环。
    std::thread::spawn(aaid_sync_loop);
    // 看护线程：每 5 秒确认注入器与 adbr 在位，不在就重拉。
    std::thread::spawn(supervisor_loop);
    // 把 init 命名空间的最终 APEX 列表同步给 inproc（keystore2 看到的是早期副本）。
    std::thread::spawn(module_info_sync_loop);
    std::thread::spawn(trace_hygiene_loop);
    // 属性对齐只做一次（启动时），不进任何周期循环
    std::thread::spawn(crate::boot_props::apply_once);
    if let Some((pid, read_fd)) = telephony_seed {
        std::thread::spawn(move || finish_telephony_seed(pid, read_fd));
    }

    let mut last_sync = std::time::Instant::now();
    let started = std::time::Instant::now();
    // 心跳一直不新鲜就计数，连着 20 拍就认为进程内没起来。
    let mut missing_ticks = 0u32;
    // 独立 HAL 起不来时的退避：它要是每次都在启动阶段就死，别每 100 秒重拉一次。
    let mut hal_backoff = Duration::ZERO;
    let mut using_fallback = false;
    let mut last_handoff = None;
    let mut handoff_deadline = None;
    loop {
        watch_props_conf();
        // With no child running, the next launch already satisfies a HAL restart.
        take_restart_request();
        let inproc_wanted = inproc_keymint_enabled();

        if inproc_wanted {
            if inproc_heartbeat().is_some_and(|heartbeat| heartbeat.serving) {
                missing_ticks = 0;
                using_fallback = false;
                last_handoff = None;
                handoff_deadline = None;
                idle_tick(&mut last_sync);
                continue;
            }
            if handoff_deadline.is_some_and(|deadline| std::time::Instant::now() < deadline) {
                idle_tick(&mut last_sync);
                continue;
            }
            // payload 明确报错时直接退到独立 HAL，不再等宽限期。
            if let Ok(reason) = fs::read_to_string(crate::inproc::FAILED_PATH) {
                let reason = reason.trim();
                if !reason.is_empty() {
                    log(&format!(
                        "in-process KeyMint gave up ({reason}); starting the standalone HAL"
                    ));
                }
                let _ = fs::remove_file(crate::inproc::FAILED_PATH);
                missing_ticks = 0;
                // 落到下面：拉独立 HAL。
            } else if !using_fallback {
                let in_grace = started.elapsed() < INPROC_GRACE;
                if !in_grace {
                    missing_ticks += 1;
                }
                if in_grace || missing_ticks < 20 {
                    idle_tick(&mut last_sync);
                    continue;
                }
                log("in-process KeyMint is not coming up; starting the standalone HAL");
                missing_ticks = 0;
                // 落到下面：拉独立 HAL。
            }
        }
        if handoff_deadline.take().is_some() && inproc_wanted {
            log("in-process KeyMint did not take the endpoint in time; restoring standalone HAL");
        }
        using_fallback = true;

        let Some(target) = find_module_bin() else {
            log("keymint binary not found");
            sleep(Duration::from_secs(5));
            continue;
        };
        stop_stale_instances(&target);

        // 出证要用的几个属性提前落成文件（而不是塞环境变量）：进程 environ 是
        // root 一条命令就能看的东西，`OMMEGA_BOOT_HASH` 那种名字太直白。
        write_env_file(&target);

        let mut child = match spawn_keymint(&target, &extra) {
            Ok(child) => child,
            Err(error) => {
                log(&format!("failed to start {}: {error}", target.display()));
                sleep(Duration::from_secs(5));
                continue;
            }
        };
        log(&format!("keymint started (pid {})", child.id()));

        let spawned = std::time::Instant::now();
        last_sync = std::time::Instant::now();
        loop {
            let config_changed = watch_props_conf();
            let restart_requested = take_restart_request();
            let heartbeat = inproc_keymint_enabled().then(inproc_heartbeat).flatten();
            if let Some(heartbeat) = heartbeat
                .as_ref()
                .filter(|beat| beat.serving || beat.can_take_over(last_handoff))
            {
                if heartbeat.serving {
                    log("in-process KeyMint is serving; stopping the standalone HAL");
                } else {
                    log("in-process KeyMint is waiting for the endpoint; releasing standalone HAL");
                    last_handoff = Some(heartbeat.owner);
                    handoff_deadline = Some(std::time::Instant::now() + INPROC_HANDOFF_TIMEOUT);
                }
                let _ = child.kill();
                let _ = child.wait();
                break;
            } else if restart_requested || config_changed {
                log("restarting the standalone HAL");
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            if last_sync.elapsed() >= SYNC_INTERVAL {
                last_sync = std::time::Instant::now();
                sync_remote_identity();
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    let lived = spawned.elapsed();
                    log(&format!("keymint exited ({status}) after {lived:?}"));
                    if status.code() == Some(crate::consts::EXIT_RENDEZVOUS_HELD) {
                        // HAL 自己说的：抽象会合点在进程内那份手上，它没抢 rpc.sock 就退了。
                        // 这不是故障，只是个信号不对的情况，隔一段时间再试就够。
                        hal_backoff = if hal_backoff.is_zero() {
                            RENDEZVOUS_HELD_BACKOFF
                        } else {
                            (hal_backoff * 2).min(HAL_BACKOFF_MAX)
                        };
                        log(&format!(
                            "in-process KeyMint already holds the rendezvous; next attempt in {hal_backoff:?}"
                        ));
                        sleep_restartable(hal_backoff);
                    } else if !status.success() && lived < Duration::from_secs(30) {
                        // 启动阶段（30 秒内）就死的，基本都是同一类原因（域名/权限不对），
                        // 重拉一次还是一样。逐次拉长间隔，不把 keymint.log 一遍遍刷掉。
                        hal_backoff = if hal_backoff.is_zero() {
                            Duration::from_secs(60)
                        } else {
                            (hal_backoff * 2).min(HAL_BACKOFF_MAX)
                        };
                        log(&format!(
                            "standalone HAL dies during startup; next attempt in {hal_backoff:?}"
                        ));
                        sleep_restartable(hal_backoff);
                    } else {
                        hal_backoff = Duration::ZERO;
                    }
                    break;
                }
                Ok(None) => sleep(TICK),
                Err(error) => {
                    log(&format!("wait failed: {error}"));
                    break;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 日志
// ---------------------------------------------------------------------------

/// 开机之后这么长时间内不算「没起来」——keystore2 注入 + 起服务本来就慢一点。
const INPROC_GRACE: Duration = Duration::from_secs(90);
/// 心跳超过这么久没刷就当作进程内已经不在了。
const HEARTBEAT_TTL: u64 = 90;
const INPROC_HANDOFF_TIMEOUT: Duration = Duration::from_secs(10);

/// KeyMint 主体是不是跑在 keystore2 里（`/data/misc/keystore/ommega/inproc`，默认开）。
/// 写 `0` 就改用独立的 HAL 进程。
fn inproc_keymint_enabled() -> bool {
    match fs::read_to_string("/data/misc/keystore/ommega/inproc") {
        Ok(text) => text.trim() != "0",
        Err(_) => true,
    }
}

#[derive(Debug)]
struct InprocHeartbeat {
    owner: (u32, u64),
    serving: bool,
    waiting: bool,
}

impl InprocHeartbeat {
    fn can_take_over(&self, last_handoff: Option<(u32, u64)>) -> bool {
        self.waiting && last_handoff != Some(self.owner)
    }
}

fn inproc_heartbeat() -> Option<InprocHeartbeat> {
    let text = fs::read_to_string(crate::inproc::HEARTBEAT_PATH).ok()?;
    parse_inproc_heartbeat(&text, unix_now(), start_time)
}

fn parse_inproc_heartbeat(
    text: &str,
    now: u64,
    process_start: impl FnOnce(u32) -> Option<u64>,
) -> Option<InprocHeartbeat> {
    let mut pid = 0u32;
    let mut start: Option<u64> = None;
    let mut ts = 0u64;
    let mut serving = false;
    let mut waiting = false;
    for field in text.split_whitespace() {
        if let Some(value) = field.strip_prefix("pid=") {
            pid = value.parse().ok()?;
        } else if let Some(value) = field.strip_prefix("start=") {
            start = Some(value.parse().ok()?);
        } else if let Some(value) = field.strip_prefix("ts=") {
            ts = value.parse().ok()?;
        } else if let Some(value) = field.strip_prefix("rpc=") {
            serving = value == "1";
        } else if let Some(value) = field.strip_prefix("waiting=") {
            waiting = value == "1";
        }
    }
    if pid == 0 || ts == 0 || now == 0 || now.saturating_sub(ts) > HEARTBEAT_TTL {
        return None;
    }
    let live_start = process_start(pid)?;
    if start.is_some_and(|start| start != live_start) {
        return None;
    }
    Some(InprocHeartbeat {
        owner: (pid, live_start),
        serving,
        waiting: waiting && start.is_some(),
    })
}

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 空转一拍：到点就同步一次远端的身份，然后睡一个 TICK。
fn idle_tick(last_sync: &mut std::time::Instant) {
    if last_sync.elapsed() >= SYNC_INTERVAL {
        *last_sync = std::time::Instant::now();
        sync_remote_identity();
    }
    sleep(TICK);
}

/// Apply changes in either service mode. A running standalone HAL must reload its startup state.
fn watch_props_conf() -> bool {
    use std::sync::Mutex;
    type Stamp = Option<std::time::SystemTime>;
    /// props.conf 的内容、它的修改时间、PIF profile 的修改时间、仅 PIF 日期的修改时间、
    /// config.toml 的修改时间、以及“zygisk 在不在跑”：PIF 只有 zygisk 跑起来才算一档来源，
    /// 开关翻转也得重算。
    type Baseline = (Option<String>, Stamp, Stamp, Stamp, Stamp, bool);
    // `None` = 还没取过基线。
    static LAST: Mutex<Option<Baseline>> = Mutex::new(None);

    if !props_stage_ready() && crate::global::boot_done_present() {
        if let Err(error) = apply_boot_props_once() {
            log(&format!("apply boot props failed: {error:#}"));
        }
    }
    const PIF_PROFILE: &str = crate::consts::PIF_PROFILE;
    const PIF_DATE_PROFILE: &str = crate::consts::PIF_DATE_PROFILE;
    let current = fs::read_to_string(PROPS_CONF).ok();
    sync_patch_props(current.as_deref().unwrap_or(""));
    let mtime = fs::metadata(PROPS_CONF)
        .and_then(|meta| meta.modified())
        .ok();
    // PIF 开关/机型变了也要重算：它优先级最高，面板保存不会碰 props.conf。
    let pif_mtime = fs::metadata(PIF_PROFILE)
        .and_then(|meta| meta.modified())
        .ok();
    let pif_date_mtime = fs::metadata(PIF_DATE_PROFILE)
        .and_then(|meta| meta.modified())
        .ok();
    // config.toml 的 [trust] 也是补丁的一档来源：手改它之后 daemon 要重算，
    // 否则 patch.state 还是旧的，会把 config 里新写的值压回去。
    let config_mtime = fs::metadata(crate::consts::CONFIG_TOML)
        .and_then(|meta| meta.modified())
        .ok();
    let zygisk_running = crate::zygisk::running();
    let mut guard = match LAST.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    match guard.as_ref() {
        None => {
            // 基线：开机时 normalize_all() 已经按当前内容算过一次。
            *guard = Some((
                current,
                mtime,
                pif_mtime,
                pif_date_mtime,
                config_mtime,
                zygisk_running,
            ));
            return false;
        }
        Some((
            previous,
            previous_mtime,
            previous_pif,
            previous_pif_date,
            previous_config,
            previous_zygisk,
        )) => {
            if *previous == current
                && mtime == *previous_mtime
                && pif_mtime == *previous_pif
                && pif_date_mtime == *previous_pif_date
                && config_mtime == *previous_config
                && zygisk_running == *previous_zygisk
            {
                return false;
            }
        }
    }
    *guard = Some((
        current,
        mtime,
        pif_mtime,
        pif_date_mtime,
        config_mtime,
        zygisk_running,
    ));
    drop(guard);

    log("property configuration changed; refreshing runtime state");
    // 所有归一都重跑：面板上「清空某一项」也走这里，只重算 boot 的话其余项会
    // 一直停在开机时写的旧值上，用户以为清掉了。
    normalize_vbmeta_digest();
    normalize_identity_props();
    normalize_extra_props();
    refresh_patch_levels();
    true
}

/// 独立 HAL 在启动阶段反复失败时，两次尝试中间最长停多久。
const HAL_BACKOFF_MAX: Duration = Duration::from_secs(600);
/// 会合点被进程内那份占着时的首次退避：这不算故障，只是个信号不对的情况。
const RENDEZVOUS_HELD_BACKOFF: Duration = Duration::from_secs(120);

/// 退避期间照样响应面板的「重启」：分片睡，中间来了标记就当已经重启过（下次循环会重拉）。
fn sleep_restartable(total: Duration) {
    const SLICE: Duration = Duration::from_secs(5);
    let mut left = total;
    while left > Duration::ZERO {
        if take_restart_request() {
            return;
        }
        let step = left.min(SLICE);
        sleep(step);
        left -= step;
    }
}

/// 只有面板开了「调试日志」时才落文件；开关每轮现读。
fn log(message: &str) {
    if !debug_logging() {
        return;
    }
    if let Some(parent) = Path::new(LOG_FILE).parent() {
        let _ = fs::create_dir_all(parent);
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let stamp = utc_stamp(secs);
    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(LOG_FILE)
    {
        use std::io::Write;
        let _ = writeln!(file, "{stamp} [INFO] {message}");
    }
}

fn utc_stamp(epoch: u64) -> String {
    let days = (epoch / 86_400) as i64;
    let secs = epoch % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// 天数 → (年, 月, 日)，是 `days_from_civil` 的反向换算。
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

/// 「调试日志」开关。每轮现读，面板改完即时生效。
fn debug_logging() -> bool {
    flat_conf::flag(&flat_conf::config_text(), "debug_logging")
}

// ---------------------------------------------------------------------------
// AAID 兜底表
// ---------------------------------------------------------------------------
// 出证要往证书里塞 `attestationApplicationId`（tag 709），系统只给 Keystore /
// Credstore 的 uid 提供；TA 注入 keystore2 后拿不到，`packages.list` 又是
// `0640 system:package_info` + `packages_list_file` 两头都拦。本守护是 root，
// 抄一份到数据根给 TA 读。
//
// 行格式：`uid 包名 版本号 签名摘要`（`#` 注释；摘要拿不到写 `-`）。版本号与 APK
// 路径来自 `pm list packages -f --show-versioncode`，摘要就是 709 的 signatureDigests。
fn aaid_sync_loop() {
    let mut last_stamp: Option<(u64, u64)> = None;
    loop {
        let stamp = fs::metadata(PACKAGES_LIST).ok().map(|meta| {
            let secs = meta
                .modified()
                .ok()
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|delta| delta.as_secs())
                .unwrap_or(0);
            (secs, meta.len())
        });
        if stamp != last_stamp {
            let written = sync_aaid_table();
            if written {
                last_stamp = stamp;
            }
        }
        sleep(AAID_CHECK_INTERVAL);
    }
}

/// 抄一遍。返回是否已经把表写成（写失败就下轮再来，不丢状态）。
fn sync_aaid_table() -> bool {
    let Ok(list) = fs::read_to_string(PACKAGES_LIST) else {
        log("aaid table: cannot read packages.list");
        return false;
    };
    let entries = package_entries();
    // 包名 → 条目：直接查表，不要在每行上线性扫一遍。
    let by_package: std::collections::HashMap<&str, &PackageEntry> = entries
        .iter()
        .map(|entry| (entry.package.as_str(), entry))
        .collect();
    let mut body =
        String::from("# uid package versionCode sigDigest  (from packages.list + APK)\n");
    let mut count = 0usize;
    for line in list.lines() {
        let mut fields = line.split_whitespace();
        let Some(name) = fields.next() else { continue };
        let Some(uid) = fields
            .next()
            .filter(|v| v.bytes().all(|b| b.is_ascii_digit()))
        else {
            continue;
        };
        let entry = by_package.get(name).copied();
        let version = entry.map(|entry| entry.version).unwrap_or(1);
        let digest = entry
            .and_then(|entry| signing_cert_digest(&entry.apk))
            .map(hex::encode)
            .unwrap_or_else(|| "-".to_string());
        body.push_str(&format!("{uid} {name} {version} {digest}\n"));
        count += 1;
    }
    if count == 0 {
        log("aaid table: packages.list had no entries");
        return false;
    }
    if fs::read_to_string(AAID_TABLE).ok().as_deref() == Some(body.as_str()) {
        return true;
    }
    // 先落临时文件再 rename：TA 那边随时可能来读，不能读到半张表。
    let tmp = format!("{AAID_TABLE}.tmp");
    if let Err(error) = fs::write(&tmp, body.as_bytes()) {
        log(&format!("aaid table: cannot write {tmp}: {error}"));
        return false;
    }
    // 0644：TA 跑在 keystore 域，跟本守护不是一个 uid。
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
    if let Err(error) = fs::rename(&tmp, AAID_TABLE) {
        log(&format!("aaid table: cannot rename into place: {error}"));
        let _ = fs::remove_file(&tmp);
        return false;
    }
    log(&format!("aaid table: {count} packages"));
    true
}

struct PackageEntry {
    package: String,
    version: i64,
    apk: PathBuf,
}

/// `pm list packages -f --show-versioncode` 的输出解析：
/// `package:/data/app/~~xxxx/base.apk=com.foo versionCode:123`。
fn package_entries() -> Vec<PackageEntry> {
    let output = match Command::new("/system/bin/pm")
        .args(["list", "packages", "-f", "--show-versioncode"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        Ok(output) if output.status.success() => output,
        _ => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut entries = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("package:") else {
            continue;
        };
        // 路径里带着 `~~xxxx==` 这种哈希，里面就有 `=`；包名一定是最后一个 `=` 后面那段。
        let Some((apk, tail)) = rest.rsplit_once('=') else {
            continue;
        };
        let mut fields = tail.split_whitespace();
        let Some(package) = fields.next() else {
            continue;
        };
        let version = fields
            .next()
            .and_then(|value| value.strip_prefix("versionCode:"))
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or(1);
        entries.push(PackageEntry {
            package: package.to_string(),
            version,
            apk: PathBuf::from(apk),
        });
    }
    entries
}

// APK 签名块里的 scheme id（v2 / v3），跟 AOSP apksig 里的常量一致。
const APK_SIG_SCHEME_V2: u32 = 0x7109_871a;
const APK_SIG_SCHEME_V3: u32 = 0xf053_68c0;
const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";

/// APK 签名证书的 SHA-256 —— AAID（tag 709）里 `signatureDigests` 就是这个值。
/// 拿不到就 None（表里写 `-`）：宁可空着，也不能塞个假摘要。
fn signing_cert_digest(apk: &Path) -> Option<Vec<u8>> {
    use kmr_common::crypto::Sha256;
    let cert = apk_signing_cert(apk)?;
    kmr_crypto_ommega::sha256::OmmegaSha256 {}
        .hash(&cert)
        .ok()
        .map(|digest| digest.to_vec())
}

/// 先 v3 再 v2（跟 apksig 一样优先新方案）。
/// 从 EOCD 拿中央目录偏移，中央目录紧前面就是签名块，块里取
/// `signed_data.certificates` 的第一张证书。
fn apk_signing_cert(apk: &Path) -> Option<Vec<u8>> {
    match apk_signing_cert_inner(apk) {
        Ok(cert) => Some(cert),
        Err(stage) => {
            log(&format!("aaid: {} failed at {stage}", apk.display()));
            None
        }
    }
}

fn apk_signing_cert_inner(apk: &Path) -> Result<Vec<u8>, &'static str> {
    use std::io::{Read, Seek, SeekFrom};

    let mut file = fs::File::open(apk).map_err(|_| "open")?;
    let len = file.metadata().map_err(|_| "stat")?.len();
    if len < 64 {
        return Err("too-small");
    }

    // EOCD 从文件尾 22 字节起，前面最多还有 64KiB 的注释。
    let tail_len = std::cmp::min(len, 64 * 1024 + 22) as usize;
    let mut tail = vec![0u8; tail_len];
    file.seek(SeekFrom::Start(len - tail_len as u64))
        .map_err(|_| "seek-tail")?;
    file.read_exact(&mut tail).map_err(|_| "read-tail")?;
    let mut eocd = None;
    for i in (0..tail.len().saturating_sub(21)).rev() {
        if tail[i..i + 4] == [b'P', b'K', 5, 6] {
            eocd = Some(i);
            break;
        }
    }
    let eocd = eocd.ok_or("no-eocd")?;
    let cd_offset = le_u32(&tail, eocd + 16).ok_or("no-cd-offset")? as u64;
    if cd_offset < 32 || cd_offset > len {
        return Err("bad-cd-offset");
    }

    // 中央目录前面 24 字节：块长(8) + magic(16)。
    let mut footer = [0u8; 24];
    file.seek(SeekFrom::Start(cd_offset - 24))
        .map_err(|_| "seek-footer")?;
    file.read_exact(&mut footer).map_err(|_| "read-footer")?;
    if &footer[8..24] != APK_SIG_BLOCK_MAGIC {
        return Err("no-block-magic");
    }
    let block_size = u64::from_le_bytes(footer[0..8].try_into().map_err(|_| "footer-size")?);
    if block_size + 8 > cd_offset {
        return Err("block-too-big");
    }
    let block_start = cd_offset - block_size - 8;
    let mut block = vec![0u8; (block_size + 8) as usize];
    file.seek(SeekFrom::Start(block_start))
        .map_err(|_| "seek-block")?;
    file.read_exact(&mut block).map_err(|_| "read-block")?;

    // 布局：size(8) + (len(8)+id(4)+value)* + size(8) + magic(16)
    let pairs_end = block.len().checked_sub(24).ok_or("short-block")?;
    let mut pos = 8usize;
    let mut v2 = None;
    let mut v3 = None;
    while pos + 12 <= pairs_end {
        let pair_len = u64::from_le_bytes(
            block
                .get(pos..pos + 8)
                .and_then(|raw| raw.try_into().ok())
                .ok_or("pair-len")?,
        ) as usize;
        pos += 8;
        if pair_len < 4 || pos + pair_len > block.len() {
            break;
        }
        let id = u32::from_le_bytes(block[pos..pos + 4].try_into().map_err(|_| "pair-id")?);
        let value = &block[pos + 4..pos + pair_len];
        match id {
            APK_SIG_SCHEME_V3 => v3 = Some(value),
            APK_SIG_SCHEME_V2 => v2 = Some(value),
            _ => {}
        }
        pos += pair_len;
    }

    let value = v3.or(v2).ok_or("no-v2-v3")?;
    first_signer_cert(value)
        .map(<[u8]>::to_vec)
        .ok_or("no-cert")
}

/// 长度前缀（u32 小端）切一段，返回 (这一段, 剩下)。
fn lp32(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    if buf.len() < 4 {
        return None;
    }
    let len = u32::from_le_bytes(buf[0..4].try_into().ok()?) as usize;
    let body = buf.get(4..4 + len)?;
    Some((body, &buf[4 + len..]))
}

/// v2/v3 的值：signers → 第一个 signer → signed_data → (digests, certificates) → 第一张证书。
/// 注意层级：`certificates` 已经是「证书序列」那个 blob 了，里面第一段就是第一张证书的
/// 长度前缀 + DER，不要再往下一层。
fn first_signer_cert(value: &[u8]) -> Option<&[u8]> {
    let (signers, _) = lp32(value)?;
    let (signer, _) = lp32(signers)?;
    let (signed_data, _) = lp32(signer)?;
    let (_digests, rest) = lp32(signed_data)?;
    let (certificates, _) = lp32(rest)?;
    let (cert, _) = lp32(certificates)?;
    (!cert.is_empty()).then_some(cert)
}

fn le_u32(buf: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(buf.get(at..at + 4)?.try_into().ok()?))
}

// ---------------------------------------------------------------------------
// 单实例
// ---------------------------------------------------------------------------

/// 内核级排他锁。返回的 File 要活到进程结束（drop 就释放锁）。
fn acquire_flock() -> Option<fs::File> {
    use std::os::unix::io::AsRawFd;
    let dir = Path::new(RUN_DIR);
    fs::create_dir_all(dir).ok()?;
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("keymint-daemon.flock"))
        .ok()?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return None;
    }
    Some(file)
}

fn acquire_singleton() -> bool {
    let _ = fs::create_dir_all(STATE_DIR);
    let _ = fs::create_dir_all(STATE_DIR);
    let _ = fs::create_dir_all(RUN_DIR);
    let lock = Path::new(LOCK_DIR);

    if fs::create_dir(lock).is_err() {
        if lock_holder().is_some_and(|(pid, start)| holder_is_daemon(pid, start)) {
            return false;
        }
        // 陈锁（进程没了，或那个 pid 早被别的进程复用）：清掉重抢。
        let _ = fs::remove_dir_all(lock);
        if fs::create_dir(lock).is_err() {
            return false;
        }
    }
    let me = owner_stamp();
    let _ = fs::write(lock.join("pid"), &me);
    // 抢锁有竞态：两个实例同时认定「这是陈锁」时，先清后建的那份会把对方刚建的
    // 删掉。拿到之后隔一秒再核一次归属，确认还是自己才算数。
    sleep(Duration::from_secs(1));
    fs::read_to_string(lock.join("pid"))
        .ok()
        .is_some_and(|text| text.trim() == me)
}

/// 锁里记的身份：`pid starttime`。
fn owner_stamp() -> String {
    let pid = std::process::id();
    format!("{pid} {}", start_time(pid).unwrap_or(0))
}

/// `/proc/<pid>/stat` 第 22 个字段（进程启动时刻，单位 jiffies）。
pub(crate) fn start_time(pid: u32) -> Option<u64> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // comm 里可能带空格和括号，按最后一个 ')' 切才不会错位。
    let rest = &text[text.rfind(')')? + 1..];
    rest.split_whitespace().nth(19)?.parse().ok()
}

fn write_pidfile() {
    let _ = fs::create_dir_all(RUN_DIR);
    let _ = fs::write(format!("{RUN_DIR}/keymint-daemon.pid"), owner_stamp());
}

/// 有没有比自己早起的同名守护（comm 就是这个伪装名的前 15 字节、exe 在 memfd 里）。
fn older_same_name(name: &str) -> Option<u32> {
    let me = std::process::id();
    let want = comm_prefix(name);
    let entries = fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|value| value.parse::<u32>().ok())
        else {
            continue;
        };
        if pid >= me {
            continue;
        }
        let Ok(comm) = fs::read_to_string(entry.path().join("comm")) else {
            continue;
        };
        if comm.trim() != want {
            continue;
        }
        let hid = matches!(fs::read_link(entry.path().join("exe")), Ok(exe) if exe.to_string_lossy().starts_with("/memfd:"));
        if hid {
            return Some(pid);
        }
    }
    None
}

fn lock_holder() -> Option<(u32, u64)> {
    let text = fs::read_to_string(Path::new(LOCK_DIR).join("pid")).ok()?;
    let mut parts = text.split_whitespace();
    let pid = parts.next()?.parse().ok()?;
    let start = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    Some((pid, start))
}

/// 锁里记的 pid 现在跑的确实是本守护（而不是内核线程或别的程序复用了这个号）。
fn holder_is_daemon(pid: u32, start: u64) -> bool {
    let Some(now) = start_time(pid) else {
        return false;
    };
    // starttime 为 0 的老格式锁只能看进程是否还在。
    if start == 0 {
        return true;
    }
    now == start
}

// ---------------------------------------------------------------------------
// keymint 生命周期
// ---------------------------------------------------------------------------

/// KeyMint 的位置：模块内 `libs/<abi>/ommega-inject`。同一份文件既是 HAL 也是
/// 注入器/payload，模块里只装一份。ELF 只要 ksu 域能 execute 即可，不需要 read。
fn find_module_bin() -> Option<PathBuf> {
    // ABI 用编译期常量，不读属性。
    let abi_dir = if cfg!(target_arch = "aarch64") {
        "arm64-v8a"
    } else if cfg!(target_arch = "arm") {
        "armeabi-v7a"
    } else if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else {
        "x86"
    };
    let path = PathBuf::from(format!("{MODDIR}/libs/{abi_dir}/ommega-inject"));
    path.is_file().then_some(path)
}

/// 杀掉跑着 HAL 伪装名的残留实例。
///
/// 按 **comm** 认人，不读 cmdline：读卡在 D 状态进程的 `/proc/<pid>/cmdline`
/// 会把调用方一起卡住，comm 在 task_struct 里、读取不会阻塞。
fn stop_stale_instances(target: &Path) {
    let me = std::process::id();
    let mut wanted: Vec<String> = Vec::new();
    if let Some(hal) = crate::stealth::cached_name("hal") {
        wanted.push(comm_prefix(&hal));
    }
    // 没自举成功的老进程 comm 就还是 keymint。
    wanted.push("keymint".to_string());

    let Ok(entries) = fs::read_dir("/proc") else {
        return;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == me {
            continue;
        }
        let Ok(comm) = fs::read_to_string(entry.path().join("comm")) else {
            continue;
        };
        let comm = comm.trim();
        if !wanted.iter().any(|name| name == comm) {
            continue;
        }
        // 只杀自己人：exe 是 memfd，或者就是模块里那个二进制。
        let exe = fs::read_link(entry.path().join("exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let ours = exe.starts_with("/memfd:") || Path::new(&exe) == target;
        if !ours {
            continue;
        }
        let _ = Command::new("/system/bin/kill")
            .args(["-KILL", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    sleep(Duration::from_secs(1));
}

/// 伪装路径的 comm（basename 前 15 字节，跟内核一致）。
fn comm_prefix(path: &str) -> String {
    let base = Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let bytes = base.as_bytes();
    String::from_utf8_lossy(&bytes[..bytes.len().min(15)]).into_owned()
}

fn spawn_keymint(target: &Path, extra: &[String]) -> std::io::Result<Child> {
    // 没有伪装名（table 没挑出来）就直接从模块目录 exec。
    let fake = crate::stealth::cached_name("hal").unwrap_or_default();
    let mut memfd = None;
    let mut command = if fake.starts_with('/') {
        let base = fake.rsplit('/').next().unwrap_or("hal").to_string();
        match crate::stealth::memfd_from(target, &base) {
            Some(fd) => {
                memfd = Some(fd);
                crate::stealth::command_from_memfd(fd, &fake)
            }
            None => Command::new(target),
        }
    } else {
        Command::new(target)
    };
    // 出证要用的属性不走环境变量了（见 write_env_file）。
    // 这份二进制默认是注入器，`--hal` 才是 KeyMint 本体，不加会把 HAL 子进程带成注入器。
    command
        .args(["--hal"])
        .args(extra)
        // 守护自己的模式标记不能传给 HAL：子进程继承之后会以为自己是第二个守护。
        .env_remove("DAEMON_MODE")
        // cwd 不能是模块目录：`/proc/<pid>/cwd` 一读就露出所有模块文件。
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .inspect(|_| {
            // 子进程已拿到 fd，父进程这份要关掉。
            if let Some(fd) = memfd {
                unsafe { libc::close(fd) };
            }
        })
}

// ---------------------------------------------------------------------------
// 看护
// ---------------------------------------------------------------------------

/// 每 5 秒看一眼：注入器和 adbr 的监管脚本还在不在？不在就用「memfd + 伪装名」
/// 那个启动方式（`sh -s`，脚本从标准输入读）重新拉起来。
fn supervisor_loop() {
    let mut last_soterta = std::time::Instant::now();
    loop {
        sleep(Duration::from_secs(5));
        // 先刷 pidfile：清理脚本会删它，而看护/注入器/面板都靠它判断死活；
        // 文件不在就会被当成「守护挂了」，每 5 秒重拉一个 8MB 进程。
        write_pidfile();
        ensure_script("injector", &format!("{MODDIR}/daemon-injector"), &[]);
        let adbr = format!("{MODDIR}/adbr-daemon.sh");
        // 关着的时候不要去拉：adbr-daemon.sh 启动后发现自己被关会立即退出，
        // 每 5 秒拉一次就是每 5 秒一个短命进程，白白多出一串痕迹。
        if Path::new(&adbr).is_file() && flat_conf::flag(&flat_conf::config_text(), "adbr") {
            ensure_script("adbr", &adbr, &["--a"]);
        }
        // SOTER 接管状态每 30 秒收敛一次（这个脚本跑一两秒就退）。
        if last_soterta.elapsed() >= Duration::from_secs(30) {
            last_soterta = std::time::Instant::now();
            let script = format!("{MODDIR}/soterta.sh");
            if Path::new(&script).is_file() {
                reap_later(spawn_script("soterta", &script, &[]));
            }
        }
    }
}

/// 每个子进程配一个等待线程，收掉退出状态。
fn reap_later(child: std::io::Result<Child>) {
    match child {
        Ok(mut child) => {
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        }
        Err(error) => log(&format!("spawn failed: {error}")),
    }
}

fn ensure_script(role: &str, script: &str, args: &[&str]) {
    // 先按 comm 认人：脚本启动后会把 comm 改成伪装名，比 pidfile 可靠（
    // pidfile 会被清理/被上一次运行时覆盖，判错就会每 5 秒重拉一个）。
    if let Some(name) = crate::stealth::cached_name(role) {
        if comm_running(&comm_prefix(&name)) {
            return;
        }
    }
    let pidfile = match role {
        "injector" => format!("{RUN_DIR}/injector-daemon.pid"),
        _ => format!("{RUN_DIR}/adbr-daemon.lock/pid"),
    };
    if pidfile_stamp_alive(&pidfile) {
        return;
    }
    log(&format!("{role} not running; respawning"));
    reap_later(spawn_script(role, script, args));
}

/// 有没有进程的 comm 就是这个名字（comm 读取不会阻塞）。
fn comm_running(want: &str) -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    for entry in entries.flatten() {
        if let Ok(comm) = fs::read_to_string(entry.path().join("comm")) {
            if comm.trim() == want {
                return true;
            }
        }
    }
    false
}

/// pidfile 里是 `pid starttime`；两列都对得上才算活着。
///
/// 没有 starttime 就不认（pid 复用会让这里永远「活着」）；宁肯重拉一次 ——
/// 脚本自己会抢锁，多拉一份也不会真起两份。
fn pidfile_stamp_alive(path: &str) -> bool {
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    let mut parts = text.split_whitespace();
    let Some(pid) = parts.next().and_then(|v| v.parse::<u32>().ok()) else {
        return false;
    };
    let Some(stamp) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
        return false;
    };
    if stamp == 0 {
        return false;
    }
    if unsafe { libc::kill(pid as i32, 0) } != 0 {
        return false;
    }
    start_time(pid) == Some(stamp)
}

/// 脚本也走 memfd：内容读进内存，`sh -s` 从标准输入读，cmdline 里就只剩一个
/// 伪装过的系统服务名。
fn spawn_script(role: &str, script: &str, args: &[&str]) -> std::io::Result<Child> {
    use std::os::unix::io::FromRawFd;
    use std::os::unix::process::CommandExt;

    let fake = crate::stealth::cached_name(role).unwrap_or_default();
    let base = fake.rsplit('/').next().unwrap_or("hal").to_string();
    let fd = crate::stealth::memfd_from(Path::new(script), &base)
        .ok_or_else(|| std::io::Error::other("memfd failed"))?;
    let stdin = unsafe { fs::File::from_raw_fd(fd) };
    let mut command = Command::new("/system/bin/sh");
    command
        .arg0(&fake)
        .arg("-s")
        // `--` 后面才是脚本自己的参数（adbr-daemon.sh 收 `--a`），
        // 不加的话 sh 会把它当自己的选项。
        .arg("--")
        .args(args)
        // 环境里不带我们的名字（脚本自己知道模块在哪里）。
        .env_remove("DAEMON_MODE")
        .env_remove("OMMEGA_MODDIR")
        .env_remove("OMMEGA_STEALTH")
        .env_remove("OMMEGA_SELF_PATH")
        // KernelSU 给模块脚本塞的，直接把模块名写在环境里。
        .env_remove("KSU_MODULE")
        .env("PWD", "/")
        // 脚本守护的 cwd 也必须在根目录。
        .current_dir("/")
        .stdin(Stdio::from(stdin))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command.spawn()
}

/// 把出证要用的几个属性写进 `run/keymint.env`，HAL 启动时自己读。
/// 不走环境变量：`/proc/<pid>/environ` root 一句 `tr` 就能看，里面的
/// `OMMEGA_BOOT_HASH` 这类名字等于把菜单贴在门上。
///
/// boot 补丁这一项**不与属性同源**：`ro.boot.*` 落在 bootloader_prop 属性区，
/// init 随时可能把它刷回 bootloader 上报的原始值（实测写进去后会被打回）。
/// 本地 TA 读的是 `patch.state`，远程出证要跟它一致，所以这里也以 patch.state
/// 为准；属性只在读不到状态文件时才退回。
///
/// 同一个 `OMMEGA_*` 名字只保留一条（`KEYMINT_ENV` 里 boot 有两个候选属性，
/// 都映射到 `OMMEGA_PATCH_BOOT`）。
fn write_env_file(_target: &Path) {
    let patch_state_boot = read_patch_state_boot();
    let mut props: std::collections::HashMap<&str, String> = std::collections::HashMap::new();
    for name in KEYMINT_ENV {
        if let Some(value) = resetprop::read_string_property(name) {
            props.insert(name, value);
        }
    }
    let text = build_env_text(patch_state_boot, &props);
    let path = format!("{RUN_DIR}/keymint.env");
    if fs::write(&path, text).is_ok() {
        let _ = fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
    }
}

/// 组装 `keymint.env` 的正文（纯函数，便于单测）。
///
/// boot 补丁以 `patch_state_boot` 为准；它缺失时才用属性里的值。同名只保留
/// 一条（`KEYMINT_ENV` 里 boot 有两个候选属性，都映射到 `OMMEGA_PATCH_BOOT`）。
fn build_env_text(
    patch_state_boot: Option<String>,
    props: &std::collections::HashMap<&str, String>,
) -> String {
    fn upsert(entries: &mut Vec<(&'static str, String)>, name: &'static str, value: String) {
        match entries.iter_mut().find(|(existing, _)| *existing == name) {
            Some(slot) => slot.1 = value,
            None => entries.push((name, value)),
        }
    }

    let mut entries: Vec<(&'static str, String)> = Vec::new();
    for name in KEYMINT_ENV {
        let env_name = env_name_for(name);
        if env_name == "OMMEGA_PATCH_BOOT" {
            if let Some(value) = patch_state_boot.as_deref() {
                upsert(&mut entries, env_name, value.to_string());
                continue;
            }
        }
        if let Some(value) = props.get(name) {
            upsert(&mut entries, env_name, value.clone());
        }
    }
    if let Some(value) = patch_state_boot {
        if !entries.iter().any(|(name, _)| *name == "OMMEGA_PATCH_BOOT") {
            entries.push(("OMMEGA_PATCH_BOOT", value));
        }
    }

    let mut text = String::new();
    for (name, value) in entries {
        text.push_str(name);
        text.push('=');
        text.push_str(&value);
        text.push('\n');
    }
    text
}

/// 读 `/data/misc/keystore/ommega/patch.state` 里 daemon 算好的 boot 补丁值。
fn read_patch_state_boot() -> Option<String> {
    let text = fs::read_to_string("/data/misc/keystore/ommega/patch.state").ok()?;
    text.lines()
        .find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == "boot_patchlevel").then(|| value.trim().to_string())
        })
        .filter(|value| !value.is_empty())
}

fn env_name_for(prop: &str) -> &'static str {
    match prop {
        "ro.boot.vbmeta.digest" => "OMMEGA_BOOT_HASH",
        "ro.boot.vbmeta.public_key_digest" => "OMMEGA_BOOT_KEY",
        "ro.build.version.security_patch" => "OMMEGA_PATCH_SECURITY",
        "ro.vendor.build.security_patch" => "OMMEGA_PATCH_VENDOR",
        _ => "OMMEGA_PATCH_BOOT",
    }
}

/// The script supervisor expands restart.all into the two runtime requests.
fn take_restart_request() -> bool {
    fs::remove_file(RESTART_FILE).is_ok()
}

// ---------------------------------------------------------------------------
// 身份同步
// ---------------------------------------------------------------------------

fn set_prop(name: &str, value: &str) -> bool {
    if name.is_empty() || value.is_empty() {
        return true;
    }
    // 值一样就不写（这个函数每 10 秒跑一次，不幂等会一直在改属性）。
    if resetprop::read_string_property(name).as_deref() == Some(value) {
        return true;
    }
    match resetprop::direct_write_and_verify_property(name, value) {
        Ok(()) => true,
        Err(error) => {
            // 写不进去只记一条。**不要**让调用方因此不记账：`ro.product.*` 这类
            // 属性本来大多只读，写失败是常态，不记账就会变成每 10 秒一轮 resetprop
            // （每轮还会挨个试候选二进制），日志也会被刷满。
            log(&format!("failed to set {name}={value}: {error:#}"));
            false
        }
    }
}

/// 身份字段 → 本机属性名。
///
/// 归一（回真值）、远端同步（写链里的值）、伪装判定都查这一张表：以前归一
/// 用的属性列表和 `identity_prop` 的映射各写一遍，加字段要改两处，序列号
/// 当初就是这么漏掉的。
const IDENTITY_PROPS: [(&str, &str); 9] = [
    ("brand", "ro.product.brand"),
    ("device", "ro.product.device"),
    ("product", "ro.product.name"),
    ("manufacturer", "ro.product.manufacturer"),
    ("model", "ro.product.model"),
    ("serial", "ro.serialno"),
    ("vbmeta_digest", "ro.boot.vbmeta.digest"),
    ("fingerprint", "ro.build.fingerprint"),
    ("release", "ro.build.version.release"),
];

const PRODUCT_ATTEST_PROPS: [&str; 5] = [
    "ro.product.brand_for_attestation",
    "ro.product.device_for_attestation",
    "ro.product.name_for_attestation",
    "ro.product.manufacturer_for_attestation",
    "ro.product.model_for_attestation",
];

const PROPS_BASELINE: &str = "/data/adb/ommega/conf/props.baseline";
const NATIVE_PATCH_TRUTH: &str = "/data/misc/keystore/ommega/data/native_patch.props";
const PROPS_STAGE_MARKER: &str = "/data/adb/ommega/run/props.applied";

fn props_stage_ready() -> bool {
    Path::new(PROPS_STAGE_MARKER).is_file()
}

fn authored_prop(key: &str) -> Option<String> {
    if patch_policy::pif_ui_enabled() {
        return None;
    }
    props_conf_value(key)
}

fn load_props_baseline() -> Vec<(String, String)> {
    fs::read_to_string(PROPS_BASELINE)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let (key, value) = line.split_once('=')?;
            Some((key.trim().to_string(), value.to_string()))
        })
        .collect()
}

fn save_props_baseline(entries: &[(String, String)]) {
    if entries.is_empty() {
        let _ = fs::remove_file(PROPS_BASELINE);
        return;
    }
    let mut text = String::new();
    for (key, value) in entries {
        text.push_str(key);
        text.push('=');
        text.push_str(value);
        text.push('\n');
    }
    let _ = fs::write(PROPS_BASELINE, text);
}

/// 身份属性：props.conf 写了就实时下发，清掉后优先恢复首次覆盖前记下的原值，
/// 没有记录时再回 build.prop / bootloader 真值。
fn normalize_identity_props() {
    if !props_stage_ready() {
        return;
    }
    let props = fs::read_to_string(PROPS_CONF).unwrap_or_default();
    let pif_on = patch_policy::pif_ui_enabled();
    let authored = |key: &str| {
        if pif_on {
            return None;
        }
        flat_conf::value(&props, key)
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    };
    let mut baseline = load_props_baseline();
    let mut baseline_changed = false;
    let mut sync_prop = |prop: &str| {
        let current = resetprop::read_string_property(prop).unwrap_or_default();
        if let Some(value) = authored(prop) {
            if current != value {
                if !baseline.iter().any(|(key, _)| key == prop) {
                    baseline.push((prop.to_string(), current.clone()));
                    baseline_changed = true;
                }
                set_prop(prop, &value);
                log(&format!("identity: {prop} set to {value} (props.conf)"));
            }
            return;
        }
        if let Some(index) = baseline.iter().position(|(key, _)| key == prop) {
            let (_, saved) = baseline.remove(index);
            baseline_changed = true;
            if !saved.is_empty() && current != saved {
                set_prop(prop, &saved);
                log(&format!(
                    "identity: {prop} was {current}, restored to {saved} (props.conf baseline)"
                ));
            }
            return;
        }
        let Some(truth) = crate::plat::vbmeta::build_prop_value(prop) else {
            return;
        };
        if current == truth {
            return;
        }
        set_prop(prop, &truth);
        log(&format!(
            "identity: {prop} was {current}, restored to {truth} (build.prop)"
        ));
    };
    for (field, prop) in IDENTITY_PROPS {
        // 序列号和 vbmeta 摘要不来自 build.prop，各有专门来源，见下。
        if matches!(field, "serial" | "vbmeta_digest") {
            continue;
        }
        sync_prop(prop);
    }
    for prop in PRODUCT_ATTEST_PROPS {
        sync_prop(prop);
    }
    // 序列号没有 build.prop 来源：它只在 bootloader 传下来的 ro.boot.serialno 里。
    // 不还原的话，换了一台 B 之后旧序列号会一直留着，私卡绑定那套还拿它去比。
    let current = resetprop::read_string_property("ro.serialno").unwrap_or_default();
    if let Some(value) = authored("ro.serialno") {
        if current != value {
            if !baseline.iter().any(|(key, _)| key == "ro.serialno") {
                baseline.push(("ro.serialno".to_string(), current.clone()));
                baseline_changed = true;
            }
            set_prop("ro.serialno", &value);
            log(&format!(
                "identity: ro.serialno set to {value} (props.conf)"
            ));
        }
    } else if let Some(index) = baseline.iter().position(|(key, _)| key == "ro.serialno") {
        let (_, saved) = baseline.remove(index);
        baseline_changed = true;
        if !saved.is_empty() && current != saved {
            set_prop("ro.serialno", &saved);
            log(&format!(
                "identity: ro.serialno was {current}, restored to {saved} (props.conf baseline)"
            ));
        }
    } else {
        let truth = resetprop::read_string_property("ro.boot.serialno")
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        if let Some(truth) = truth {
            if current != truth {
                set_prop("ro.serialno", &truth);
                log(&format!(
                    "identity: ro.serialno was {current}, restored to {truth} (bootloader)"
                ));
            }
        }
    }
    if baseline_changed {
        save_props_baseline(&baseline);
    }
}

/// 开机对齐一次所有归一化项，之后出链、面板、检测器读的都是同一个值。
fn normalize_all() {
    refresh_patch_levels();
    normalize_vbmeta_digest();
    normalize_vbmeta_public_key();
    normalize_identity_props();
}

fn prop_handled_specifically(key: &str) -> bool {
    key == patch_policy::OS_PROP
        || key == patch_policy::VENDOR_PROP
        || patch_policy::BOOT_PROPS.contains(&key)
        || key == "ro.bootimage.build.date.utc"
        || key == "ro.boot.vbmeta.digest"
        || key == "ro.boot.vbmeta.public_key_digest"
        || key == "ro.serialno"
        || IDENTITY_PROPS.iter().any(|(_, prop)| *prop == key)
        || PRODUCT_ATTEST_PROPS.contains(&key)
}

fn is_extra_prop_key(key: &str) -> bool {
    if prop_handled_specifically(key) || key.starts_with("ro.boot.") {
        return false;
    }
    key.starts_with("ro.") || key.starts_with("persist.") || key.starts_with("sys.")
}

fn props_conf_has_overrides() -> bool {
    fs::read_to_string(PROPS_CONF)
        .unwrap_or_default()
        .lines()
        .any(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return false;
            }
            let Some((_, value)) = line.split_once(':') else {
                return false;
            };
            !value.trim().is_empty()
        })
}

/// props.conf 中不由专用逻辑处理的其余属性（包括 bootimage 日期字符串）。
fn normalize_extra_props() {
    if !props_stage_ready() {
        return;
    }
    let props = fs::read_to_string(PROPS_CONF).unwrap_or_default();
    let pif_on = patch_policy::pif_ui_enabled();
    let mut baseline = load_props_baseline();
    let mut baseline_changed = false;
    let mut active: Vec<String> = Vec::new();
    if !pif_on {
        for line in props.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, raw)) = line.split_once(':') else {
                continue;
            };
            let key = key.trim();
            let value = raw.trim();
            let value = if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
                &value[1..value.len() - 1]
            } else {
                value
            };
            if value.is_empty() || !is_extra_prop_key(key) {
                continue;
            }
            active.push(key.to_string());
            let current = resetprop::read_string_property(key).unwrap_or_default();
            if current == value {
                continue;
            }
            if !baseline.iter().any(|(saved_key, _)| saved_key == key) {
                baseline.push((key.to_string(), current.clone()));
                baseline_changed = true;
            }
            set_prop(key, value);
            log(&format!("extra prop: {key} set to {value} (props.conf)"));
        }
    }
    let restore: Vec<String> = baseline
        .iter()
        .map(|(key, _)| key.clone())
        .filter(|key| is_extra_prop_key(key) && !active.contains(key))
        .collect();
    for key in restore {
        let Some(index) = baseline.iter().position(|(saved_key, _)| *saved_key == key) else {
            continue;
        };
        let (_, saved) = baseline.remove(index);
        baseline_changed = true;
        let current = resetprop::read_string_property(&key).unwrap_or_default();
        if current != saved && !saved.is_empty() {
            set_prop(&key, &saved);
            log(&format!(
                "extra prop: {key} was {current}, restored to {saved} (props.conf baseline)"
            ));
        }
    }
    if baseline_changed {
        save_props_baseline(&baseline);
    }
}

fn write_native_patch_truth() {
    let truth = patch_policy::truth_levels();
    let (Some(os), Some(vendor), Some(boot)) = (truth.os, truth.vendor, truth.boot) else {
        log("native patch truth unavailable; keeping previous record");
        return;
    };
    let mut text = format!("os={os}\nvendor={vendor}\nboot={boot}\n");
    for (name, key) in [
        ("ro.bootimage.build.date", "date"),
        ("ro.bootimage.build.date.utc", "utc"),
    ] {
        let value = resetprop::read_string_property(name).unwrap_or_default();
        if !value.is_empty() {
            text.push_str(&format!("{key}={value}\n"));
        }
    }
    if let Some(parent) = Path::new(NATIVE_PATCH_TRUTH).parent() {
        if let Err(error) = fs::create_dir_all(parent) {
            log(&format!("native patch truth: cannot create dir: {error}"));
            return;
        }
    }
    if let Err(error) = fs::write(NATIVE_PATCH_TRUTH, text.as_bytes()) {
        log(&format!("native patch truth: write failed: {error}"));
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(NATIVE_PATCH_TRUTH, fs::Permissions::from_mode(0o644));
    match std::process::Command::new("/system/bin/chcon")
        .args(["u:object_r:keystore_data_file:s0", NATIVE_PATCH_TRUTH])
        .status()
    {
        Ok(status) if status.success() => {}
        Ok(status) => log(&format!("native patch truth: chcon exited with {status}")),
        Err(error) => log(&format!("native patch truth: chcon failed: {error}")),
    }
}

/// service 阶段一次性应用补丁与伪装参数属性。
pub fn apply_boot_props_once() -> anyhow::Result<()> {
    write_native_patch_truth();
    if let Some(parent) = Path::new(PROPS_STAGE_MARKER).parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(PROPS_STAGE_MARKER, b"1\n")?;
    let refresh_processes = props_conf_has_overrides() || patch_policy::pif_ui_enabled();
    crate::zygisk::sync_flag_property();
    refresh_patch_levels();
    normalize_vbmeta_digest();
    normalize_vbmeta_public_key();
    normalize_identity_props();
    normalize_extra_props();
    if refresh_processes {
        std::thread::sleep(Duration::from_millis(200));
        let targets = ["com.google.android.gms", "com.android.vending"];
        if let Err(error) = crate::ommega_data::kill_package_processes(&targets) {
            log(&format!(
                "refresh GMS/Play store after props failed: {error:#}"
            ));
        }
    }
    Ok(())
}

/// 三处补丁：采集 → 解析 → 落 `patch.state`（出证/上报消费）。
///
/// 系统属性另行处理：只在 PIF 没开、且 `props.conf` 写了补丁项时同步。
fn refresh_patch_levels() {
    if !props_stage_ready() {
        return;
    }
    let candidates = patch_policy::collect();
    let (levels, source) = patch_policy::resolve(&candidates);
    match patch_policy::write_state(&levels, source) {
        Ok(true) => log(&format!(
            "patch levels: os={} vendor={} boot={} (source={})",
            levels.os.as_deref().unwrap_or("-"),
            levels.vendor.as_deref().unwrap_or("-"),
            levels.boot.as_deref().unwrap_or("-"),
            source.as_str()
        )),
        Ok(false) => {}
        Err(error) => log(&format!("patch levels: cannot write state: {error}")),
    }
    sync_patch_props(&flat_conf::props_text());
}

/// 补丁属性同步：PIF 开着时不写 PIF 日期；伪装参数里写了的项下发，
/// 以前下发过但现在已经清空（或开启了 PIF）的项恢复为设备真值。
fn sync_patch_props(props_text: &str) {
    if !props_stage_ready() {
        return;
    }
    use std::sync::Mutex;
    static APPLIED: Mutex<patch_policy::PatchLevels> = Mutex::new(patch_policy::PatchLevels {
        os: None,
        vendor: None,
        boot: None,
    });
    let authored = if patch_policy::pif_ui_enabled() {
        patch_policy::PatchLevels::default()
    } else {
        patch_policy::authored_levels_from_props(props_text)
    };
    let truth = patch_policy::truth_levels();
    let mut applied = match APPLIED.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let restore = |previous: &Option<String>, truth: &Option<String>| -> Option<String> {
        previous.as_ref().and_then(|_| truth.clone())
    };
    let target = patch_policy::PatchLevels {
        os: authored
            .os
            .clone()
            .or_else(|| restore(&applied.os, &truth.os)),
        vendor: authored
            .vendor
            .clone()
            .or_else(|| restore(&applied.vendor, &truth.vendor)),
        boot: authored
            .boot
            .clone()
            .or_else(|| restore(&applied.boot, &truth.boot)),
    };
    if target.os.is_some() || target.vendor.is_some() || target.boot.is_some() {
        apply_patch_props(&target);
    }
    *applied = authored;
}

/// 把解析结果写进属性。boot 的多个变体连同编译日期一起写，检测器读哪个都一致。
fn apply_patch_props(levels: &patch_policy::PatchLevels) {
    // 有的 ROM 上这几个属性写不进去，同一个结果一分钟只试一轮就够。
    if !patch_write_due(&format!("{levels:?}")) {
        return;
    }
    let mut pairs: Vec<(&'static str, String)> = Vec::new();
    if let Some(value) = &levels.os {
        pairs.push((patch_policy::OS_PROP, value.clone()));
    }
    if let Some(value) = &levels.vendor {
        pairs.push((patch_policy::VENDOR_PROP, value.clone()));
    }
    if let Some(value) = &levels.boot {
        for prop in patch_policy::BOOT_PROPS {
            pairs.push((prop, value.clone()));
        }
        if let Some(epoch) = patch_policy::boot_epoch(value) {
            pairs.push(("ro.bootimage.build.date.utc", epoch.to_string()));
        }
    }
    let mut failed = Vec::new();
    for (prop, value) in &pairs {
        if !set_prop(prop, value) {
            failed.push(*prop);
        }
    }
    if !failed.is_empty() {
        log(&format!(
            "patch levels: {} did not stick; readers must use patch.state",
            failed.join(", ")
        ));
    }
}

/// 链上的 `verifiedBootKey` 是 SHA256(vbmeta 公钥)。bootloader 只在 bootconfig 里给
/// digest（那就是 verifiedBootHash），不给公钥摘要 —— 原生 HAL 自己读分区算。
/// 不算这一份就只能发全零或者自己派生的假值，两个都是明显指纹。
fn normalize_vbmeta_public_key() {
    if !props_stage_ready() {
        return;
    }
    // 伪装优先：props.conf 里写了就用写的，没写才按 vbmeta 公钥算真值。
    if let Some(value) = authored_prop("ro.boot.vbmeta.public_key_digest") {
        let current =
            resetprop::read_string_property("ro.boot.vbmeta.public_key_digest").unwrap_or_default();
        if !current.eq_ignore_ascii_case(&value) {
            set_prop("ro.boot.vbmeta.public_key_digest", &value);
            log("vbmeta key: property set from props.conf override");
        }
        return;
    }
    let current =
        resetprop::read_string_property("ro.boot.vbmeta.public_key_digest").unwrap_or_default();
    if !current.is_empty() && current.chars().any(|c| c != '0') {
        return;
    }
    match crate::plat::vbmeta::boot_image_public_key_digest() {
        Ok(value) => {
            set_prop("ro.boot.vbmeta.public_key_digest", &value);
            log(&format!(
                "vbmeta key: property set to {value} (from vbmeta public key)"
            ));
        }
        Err(error) => log(&format!("vbmeta key: cannot read vbmeta: {error:#}")),
    }
}

/// vbmeta 摘要（链上的 `verifiedBootHash`）对齐到 bootloader 的真值。
/// 属性被改过后回不去，`/proc/bootconfig` 只读，拿它当准。
fn normalize_vbmeta_digest() {
    if !props_stage_ready() {
        return;
    }
    const PROP: &str = "ro.boot.vbmeta.digest";
    let mut baseline = load_props_baseline();
    let mut baseline_changed = false;
    let current = resetprop::read_string_property(PROP).unwrap_or_default();
    if let Some(value) = authored_prop(PROP) {
        if !current.eq_ignore_ascii_case(&value) {
            if !baseline.iter().any(|(key, _)| key == PROP) {
                baseline.push((PROP.to_string(), current.clone()));
                baseline_changed = true;
            }
            set_prop(PROP, &value);
            log(&format!(
                "vbmeta digest: property was {current}, set to {value}"
            ));
        }
    } else {
        let truth = if let Some(index) = baseline.iter().position(|(key, _)| key == PROP) {
            let (_, saved) = baseline.remove(index);
            baseline_changed = true;
            (!saved.is_empty()).then_some(saved)
        } else {
            crate::plat::vbmeta::bootloader_vbmeta_digest()
        };
        if let Some(truth) = truth {
            if !current.eq_ignore_ascii_case(&truth) {
                set_prop(PROP, &truth);
                log(&format!(
                    "vbmeta digest: property was {current}, restored to {truth}"
                ));
            }
        }
    }
    if baseline_changed {
        save_props_baseline(&baseline);
    }
}

fn props_conf_value(key: &str) -> Option<String> {
    let text = fs::read_to_string(PROPS_CONF).ok()?;
    flat_conf::value(&text, key)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// 把链里声明的身份（`remote_identity`，TA 每次收到链都写）同步到本机属性。
/// 值相同不写，因此必须幂等；本地模式下这个文件不更新。
fn sync_remote_identity() {
    crate::zygisk::sync_flag_property();
    let configured = fs::read_to_string(CONF_PATH).unwrap_or_default();
    let remote_mode = flat_conf::value(&configured, "remote").is_some_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    });

    if !remote_mode {
        // 本地模式：把上次远程留下的 boot 状态改回「已锁定 + 已验证」，
        // 跟证书那侧的口径保持一致。
        lock_down_boot_state();
        return;
    }

    // token 配好就说明远端这条路真在用；device_id 留空是面板默认，由服务端挑 B，
    // 链一样是远端出的，不能因为留空就整条同步不生效（旧值/别的服务器由下面的
    // 来源标记 + 开机标记拦住）。
    let remote_ready =
        flat_conf::value(&configured, "token").is_some_and(|value| !value.trim().is_empty());
    if !remote_ready {
        lock_down_boot_state();
        return;
    }

    let Ok(identity) = fs::read_to_string(REMOTE_IDENTITY) else {
        return;
    };
    // 存档必需是「当前这台服务器、这个装置 ID、这次开机」写下的。配置换过或者
    // 不是这次开机写的（比如服务器上根本没有 B、链是本地出的），旧值就不能再
    // 往属性上刷 —— 直接丢掉，回退到伪装值或设备真值。
    if let Err(reason) = remote_identity_is_current(&identity, &configured) {
        // 删之前再看一眼：刚写完的文件可能刚好被重写，这轮先放过。
        if fs::read_to_string(REMOTE_IDENTITY).ok().as_deref() != Some(identity.as_str()) {
            return;
        }
        log(&format!(
            "remote identity: {reason}; dropping it and falling back to authored/real values"
        ));
        let _ = fs::remove_file(REMOTE_IDENTITY);
        let _ = fs::remove_file(REMOTE_IDENTITY_APPLIED);
        // 身份和摘要也跟着回真实值，不然删了档证书对上了、属性还停在旧 B 上。
        normalize_identity_props();
        normalize_vbmeta_digest();
        refresh_patch_levels();
        lock_down_boot_state();
        return;
    }
    // 面板手写过身份就以面板为准。
    if authored_prop("ro.product.model").is_some() {
        lock_down_boot_state();
        return;
    }

    let applied_text = fs::read_to_string(REMOTE_IDENTITY_APPLIED).unwrap_or_default();
    let mut applied: Vec<(String, String)> = applied_text
        .lines()
        .filter_map(|line| {
            let (k, v) = line.split_once('=')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect();

    let mut changed = false;
    for key in [
        "brand",
        "device",
        "product",
        "manufacturer",
        "model",
        "serial",
        "vbmeta_digest",
    ] {
        let Some(value) = identity_value(&identity, key) else {
            continue;
        };
        if applied.iter().any(|(k, v)| k == key && v == value) {
            continue;
        }
        if let Some(prop) = identity_prop(key) {
            if authored_prop(prop).is_some() {
                continue;
            }
            // 写失败也照样记账：`ro.product.*` 未必写得进去，不记账就会每 10 秒
            // 重试一轮。身份值真变了（B 换机器）时比对不命中，自然还会再写一次。
            set_prop(prop, value);
        }
        applied.retain(|(k, _)| k != key);
        applied.push((key.to_string(), value.to_string()));
        changed = true;
    }

    if changed {
        let mut text = String::new();
        for (key, value) in &applied {
            text.push_str(&format!("{key}={value}\n"));
        }
        let _ = fs::write(REMOTE_IDENTITY_APPLIED, text);
    }

    // 远端证书里的补丁值只记录在 remote_identity 里备查：属性、上报、出证
    // 统一由 `refresh_patch_levels` 按「PIF > 伪装 > 真值」决定，远端不参与。

    lock_down_boot_state();

    if changed {
        let brand = applied_value(&applied, "brand").unwrap_or_default();
        let model = applied_value(&applied, "model").unwrap_or_default();
        log(&format!("remote identity applied: {brand}/{model}"));
        // 只落标记，不自动重启 zygote。
        let _ = fs::write(REMOTE_IDENTITY_UPDATED, format!("{brand}/{model}\n"));
    }
}

/// 属性写入节流：同一个结果一分钟只写一轮。
///
/// 这几个属性在不少 ROM 上写不进去或被 init 刷回原值，不节流就是每 10 秒一轮
/// resetprop（每轮还要试几个候选二进制），日志和 fork 都撑不住。
fn patch_write_due(value: &str) -> bool {
    use std::sync::Mutex;
    const RETRY: Duration = Duration::from_secs(60);
    static LAST: Mutex<Option<(String, std::time::Instant)>> = Mutex::new(None);
    let mut guard = match LAST.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some((previous, at)) = guard.as_ref() {
        if previous == value && at.elapsed() < RETRY {
            return false;
        }
    }
    *guard = Some((value.to_string(), std::time::Instant::now()));
    true
}

/// 证书那边固定声明「已锁定 + 已验证」，属性必须同一口径 —— 不看 B 自报的状态。
fn lock_down_boot_state() {
    set_prop("ro.boot.vbmeta.device_state", "locked");
    set_prop("ro.boot.flash.locked", "1");
    set_prop("ro.boot.verifiedbootstate", "green");
}

/// 存档是不是「当前这台服务器、这个装置 ID、这次开机」留下的。
///
/// 老版本存档没有这些标记，一律算过期：它可能来自另一台服务器，也可能是上一次
/// 开机留下的，拿它刷属性就会出现「服务器上根本没有设备，属性却还是旧 B 的值」。
fn remote_identity_is_current(identity: &str, configured: &str) -> Result<(), &'static str> {
    let source_url = identity_value(identity, "source_url").ok_or("存档没有来源标记")?;
    // 装置 ID 留空（服务端自动挑 B）是合法配置：两边都空就算对得上。
    let source_device = identity_value(identity, "source_device_id").unwrap_or("");
    let want_url = flat_conf::value(configured, "url").unwrap_or_default();
    let want_url = want_url.trim();
    let want_device = flat_conf::value(configured, "device_id").unwrap_or_default();
    let want_device = want_device.trim();
    if source_url.trim() != want_url {
        return Err("服务器地址改过了");
    }
    if source_device.trim() != want_device {
        return Err("跟随的装置 ID 改过了");
    }
    // 新鲜度：内核那次开机的标识能对上最好；没写或读不到就退到写入时间跟
    // 开机时刻比（时钟刚校准时会误判一次，下一次出证又写回来）。
    if let (Some(stored), Some(current)) = (identity_value(identity, "boot_id"), read_boot_id()) {
        return if stored.trim() == current.trim() {
            Ok(())
        } else {
            Err("不是这次开机写的")
        };
    }
    let written = identity_value(identity, "written_at")
        .and_then(|value| value.trim().parse::<u64>().ok())
        .ok_or("存档没有开机标记")?;
    let boot = boot_epoch().ok_or("读不到开机时刻")?;
    // 容差给时钟校正留空间，宁可多用一会也不能一开机就误删。
    if written + 300 < boot {
        return Err("不是这次开机写的");
    }
    Ok(())
}

/// 本次开机时刻（墙钟秒）。用 uptime 反推，不受时钟被改过的影响。
fn boot_epoch() -> Option<u64> {
    let uptime = fs::read_to_string("/proc/uptime").ok()?;
    let secs: f64 = uptime.split_whitespace().next()?.parse().ok()?;
    if !(0.0..1e9).contains(&secs) {
        return None;
    }
    Some(unix_now().saturating_sub(secs as u64))
}

/// 本次开机的标识：内核每次开机换一个，拿它判断存档是不是这次写的。
fn read_boot_id() -> Option<String> {
    let text = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let text = text.trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn identity_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        let (k, v) = line.split_once('=')?;
        let v = v.trim();
        (k.trim() == key && !v.is_empty()).then_some(v)
    })
}

fn applied_value<'a>(applied: &'a [(String, String)], key: &str) -> Option<&'a str> {
    applied
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn identity_prop(key: &str) -> Option<&'static str> {
    IDENTITY_PROPS
        .iter()
        .find_map(|(field, prop)| (*field == key).then_some(*prop))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handoff_waits_for_a_live_waiting_process_and_only_tries_each_generation_once() {
        let body = "pid=42 start=8 ts=100 rpc=0 waiting=1";
        let heartbeat = parse_inproc_heartbeat(body, 101, |pid| {
            assert_eq!(pid, 42);
            Some(8)
        })
        .unwrap();
        assert!(!heartbeat.serving);
        assert!(heartbeat.can_take_over(None));
        assert!(heartbeat.can_take_over(Some((42, 7))));
        assert!(!heartbeat.can_take_over(Some(heartbeat.owner)));
        assert!(parse_inproc_heartbeat(body, 101, |_| Some(9)).is_none());
        assert!(parse_inproc_heartbeat(body, 101, |_| None).is_none());
        assert!(parse_inproc_heartbeat(body, 191, |_| Some(8)).is_none());
    }

    #[test]
    fn legacy_serving_heartbeat_remains_healthy_without_requesting_handoff() {
        let heartbeat = parse_inproc_heartbeat("pid=42 ts=100 rpc=1", 101, |_| Some(8)).unwrap();
        assert!(heartbeat.serving);
        assert!(!heartbeat.can_take_over(None));
        let starting =
            parse_inproc_heartbeat("pid=42 start=8 ts=100 rpc=0 waiting=0", 101, |_| Some(8))
                .unwrap();
        assert!(!starting.serving);
        assert!(!starting.can_take_over(None));
    }

    #[test]
    fn recognizes_binder_and_io_endpoint_conflicts() {
        for errno in [libc::EADDRINUSE, -libc::EADDRINUSE] {
            assert!(crate::is_addr_in_use(
                &rsbinder::StatusCode::Errno(errno).into()
            ));
        }
        let io = std::io::Error::from_raw_os_error(libc::EADDRINUSE);
        assert!(crate::is_addr_in_use(&io.into()));
    }

    #[test]
    fn config_value_reads_first_match() {
        let text = "# 注释\ndebug_logging: 1\nremote: true\n";
        assert_eq!(
            flat_conf::value(text, "debug_logging").as_deref(),
            Some("1")
        );
        assert_eq!(flat_conf::value(text, "remote").as_deref(), Some("true"));
        assert_eq!(flat_conf::value(text, "missing"), None);
    }

    #[test]
    fn identity_value_skips_empty() {
        let text = "brand=OnePlus\nmodel=\nserial=ABC\n";
        assert_eq!(identity_value(text, "brand"), Some("OnePlus"));
        assert_eq!(identity_value(text, "model"), None);
        assert_eq!(identity_value(text, "serial"), Some("ABC"));
    }

    #[test]
    fn env_file_boot_patch_comes_from_patch_state() {
        use std::collections::HashMap;
        let mut props = HashMap::new();
        // 属性里是 bootloader 的 11 月（会被 init 打回的那个）。
        props.insert(
            "ro.boot.image.build.security_patch",
            "2026-11-05".to_string(),
        );
        props.insert("ro.boot.build.security_patch", "2026-11-05".to_string());
        props.insert("ro.build.version.security_patch", "2026-08-01".to_string());
        let text = build_env_text(Some("2026-09-01".to_string()), &props);
        // OMMEGA_PATCH_BOOT 只有一个，取 patch.state 的 9 月。
        assert_eq!(text.matches("OMMEGA_PATCH_BOOT=").count(), 1);
        assert!(text.contains("OMMEGA_PATCH_BOOT=2026-09-01"));
        assert!(!text.contains("2026-11-05"));
        // patch.state 缺失时才退回属性。
        let text = build_env_text(None, &props);
        assert!(text.contains("OMMEGA_PATCH_BOOT=2026-11-05"));
    }

    #[test]
    fn utc_stamp_formats_epoch_zero() {
        assert_eq!(utc_stamp(0), "1970-01-01 00:00:00");
    }
}
