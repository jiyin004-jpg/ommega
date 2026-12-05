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

use crate::plat::resetprop;

const STATE_DIR: &str = "/data/adb/ommega";
const RUN_DIR: &str = "/data/adb/ommega/run";
const MODDIR: &str = "/data/adb/modules/ommega";

const CONF_PATH: &str = "/data/misc/keystore/ommega/config";
const LOG_FILE: &str = "/data/misc/keystore/ommega/logs/daemon.log";
/// 系统自己的 uid→包名 表，只有 root（本守护）读得到。
const PACKAGES_LIST: &str = "/data/system/packages.list";
/// 抄给 keystore 域看的 AAID 表：`packages.list` 是 `0640 system:package_info` +
/// `packages_list_file`，DAC 与 SELinux 两头都拦，只有本守护（root）读得到。
const AAID_TABLE: &str = "/data/misc/keystore/ommega/aaid_table";
const REMOTE_IDENTITY: &str = "/data/misc/keystore/ommega/remote_identity";
const CONFIG_TOML: &str = "/data/misc/keystore/ommega/config.toml";
const REMOTE_IDENTITY_APPLIED: &str = "/data/adb/ommega/conf/remote_identity.applied";
const REMOTE_IDENTITY_UPDATED: &str = "/data/adb/ommega/conf/remote_identity.updated";
const PROPS_CONF: &str = "/data/adb/ommega/conf/props.conf";

const RESTART_FILE: &str = "/data/adb/ommega/run/restart.keymint";
const PEER_RESTART_FILE: &str = "/data/adb/ommega/run/restart.injector";
const RESTART_ALL_FILE: &str = "/data/adb/ommega/run/restart.all";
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
    // 伪装参数只在开机（或本守护重启）时算一次：面板保存只写 props.conf，
    // 不会即时改运行时；这样属性和证书永远是同一份，不会一边新一边旧。
    normalize_all();
    // 先把 props.conf 的基线取下来，别把开机后头几秒内的保存当成“首轮基线”吞掉。
    watch_props_conf();
    // AAID 兜底表跑在单独线程里：里面要 fork 一次 `pm`，不能拖住主循环。
    std::thread::spawn(aaid_sync_loop);
    // 看护线程：每 5 秒确认注入器与 adbr 在位，不在就重拉。
    std::thread::spawn(supervisor_loop);
    // 把 init 命名空间的最终 APEX 列表同步给 inproc（keystore2 看到的是早期副本）。
    std::thread::spawn(module_info_sync_loop);

    let mut last_sync = std::time::Instant::now();
    let started = std::time::Instant::now();
    // 心跳一直不新鲜就计数，连着 20 拍就认为进程内没起来。
    let mut missing_ticks = 0u32;
    // 独立 HAL 起不来时的退避：它要是每次都在启动阶段就死，别每 100 秒重拉一次。
    let mut hal_backoff = Duration::ZERO;
    loop {
        // props.conf 变化与 inproc 健不健康无关，每拍都看一次（内部按内容比对，很便宜）。
        watch_props_conf();
        let inproc_wanted = inproc_keymint_enabled();
        let healthy = inproc_wanted && inproc_healthy();

        if inproc_wanted {
            if healthy {
                missing_ticks = 0;
                idle_tick(&mut last_sync);
                continue;
            }
            // payload 明确报错时直接退到独立 HAL，不再等宽限期。
            if let Ok(reason) = fs::read_to_string(INPROC_FAILED_PATH) {
                let reason = reason.trim();
                if !reason.is_empty() {
                    log(&format!(
                        "in-process KeyMint gave up ({reason}); starting the standalone HAL"
                    ));
                }
                let _ = fs::remove_file(INPROC_FAILED_PATH);
                missing_ticks = 0;
                // 落到下面：拉独立 HAL。
            } else {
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
            if take_restart_request() {
                log("restart requested");
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            // HAL 跑着的时候也盯着心跳：进程内要是起来了，就把 HAL 退掉。
            if inproc_keymint_enabled() && inproc_healthy() {
                log("in-process KeyMint came up; stopping the standalone HAL");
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
                        // 这不是故障，只是心跳没跟上；隔一段时间再试就够，别当成崩溃来回拉。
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

/// 进程内服务的「活着」凭据：payload 每 30 秒刷一次，带 pid / 时间戳 / RPC 是否已绑。
const HEARTBEAT_PATH: &str = "/data/misc/keystore/ommega/inproc.heartbeat";
/// payload 起服务失败时落的标记（理由写在里面）。存在即说明这台机器上进程内那条路
/// 跑不了，不用等心跳超时，直接拉独立 HAL。
const INPROC_FAILED_PATH: &str = "/data/misc/keystore/ommega/inproc.failed";
/// 开机之后这么长时间内不算「没起来」——keystore2 注入 + 起服务本来就慢一点。
const INPROC_GRACE: Duration = Duration::from_secs(90);
/// 心跳超过这么久没刷就当作进程内已经不在了。
const HEARTBEAT_TTL: u64 = 90;

/// KeyMint 主体是不是跑在 keystore2 里（`/data/misc/keystore/ommega/inproc`，默认开）。
/// 写 `0` 就改用独立的 HAL 进程。
fn inproc_keymint_enabled() -> bool {
    match fs::read_to_string("/data/misc/keystore/ommega/inproc") {
        Ok(text) => text.trim() != "0",
        Err(_) => true,
    }
}

/// 进程内那套还在、而且 RPC 已经挂上了吗。
/// 看 payload 自己刷的心跳，不看 `/proc/net/unix`：独立 HAL 也在听同一个 socket 名。
fn inproc_healthy() -> bool {
    let Ok(text) = fs::read_to_string(HEARTBEAT_PATH) else {
        return false;
    };
    let mut pid = 0u32;
    let mut ts = 0u64;
    let mut rpc = false;
    for field in text.split_whitespace() {
        if let Some(value) = field.strip_prefix("pid=") {
            pid = value.parse().unwrap_or(0);
        } else if let Some(value) = field.strip_prefix("ts=") {
            ts = value.parse().unwrap_or(0);
        } else if let Some(value) = field.strip_prefix("rpc=") {
            rpc = value == "1";
        }
    }
    if !rpc || pid == 0 || ts == 0 {
        return false;
    }
    let now = unix_now();
    if now == 0 || now.saturating_sub(ts) > HEARTBEAT_TTL {
        return false;
    }
    // pid 还活着：心跳文件残留（payload 挂了但文件还在）也算不健康。
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

fn unix_now() -> u64 {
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

/// props.conf（面板「伪装参数」）变化后就重算补丁值并重启 keymint。
///
/// 面板保存只写 props.conf，不会即时改运行时；以前必须手动重启守护才生效。
/// 这里按「内容 + 修改时间」轮询（1 秒一拍，一次读文件，开销可忽略）：只要文件
/// 被重写过（mtime 变新）就重算一遇，幂等、代价很小。只看内容的话，
/// 基线抬到的正好是用户刚保存的那份，这次保存会被吞掉。
fn watch_props_conf() {
    use std::sync::Mutex;
    type Stamp = Option<std::time::SystemTime>;
    /// props.conf 的内容、它的修改时间、PIF profile 的修改时间。
    type Baseline = (Option<String>, Stamp, Stamp);
    // `None` = 还没取过基线。
    static LAST: Mutex<Option<Baseline>> = Mutex::new(None);

    const PIF_PROFILE: &str = "/data/misc/keystore/ommega/data/pif_fingerprint.json";
    let current = fs::read_to_string(PROPS_CONF).ok();
    let mtime = fs::metadata(PROPS_CONF)
        .and_then(|meta| meta.modified())
        .ok();
    // PIF 开关/机型变了也要重算：它优先级最高，面板保存不会碰 props.conf。
    let pif_mtime = fs::metadata(PIF_PROFILE)
        .and_then(|meta| meta.modified())
        .ok();
    let mut guard = match LAST.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    match guard.as_ref() {
        None => {
            // 基线：开机时 normalize_all() 已经按当前内容算过一次。
            *guard = Some((current, mtime, pif_mtime));
            return;
        }
        Some((previous, previous_mtime, previous_pif)) => {
            let rewritten = match (mtime, previous_mtime) {
                (Some(now), Some(before)) => now > *before,
                _ => false,
            };
            let pif_rewritten = match (pif_mtime, previous_pif) {
                (Some(now), Some(before)) => now > *before,
                // 从无到有（刚启用 PIF）或刚删掉，都算变化。
                (now, before) => now != *before,
            };
            if *previous == current && !rewritten && !pif_rewritten {
                return;
            }
        }
    }
    *guard = Some((current, mtime, pif_mtime));
    drop(guard);

    log("props.conf changed; recomputing patch values and restarting keymint");
    // 所有归一都重跑：面板上「清空某一项」也走这里，只重算 boot 的话其余项会
    // 一直停在开机时写的旧值上，用户以为清掉了。
    normalize_vbmeta_digest();
    normalize_patch_props();
    normalize_identity_props();
    normalize_boot_patch();
    // 进程内模式没有独立 HAL 要重启（TA 每笔现读 patch.state），写这个标记只会
    // 在以后落到独立 HAL 时被误吃，变成一次没人要求的重启。
    if !inproc_healthy() {
        let _ = fs::write(RESTART_FILE, b"");
    }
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

fn debug_logging() -> bool {
    let Ok(text) = fs::read_to_string(CONF_PATH) else {
        return false;
    };
    config_value(&text, "debug_logging").is_some_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// 平铺配置里 `key: value` 的第一个值。
fn config_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        (k.trim() == key).then(|| v.trim())
    })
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
fn start_time(pid: u32) -> Option<u64> {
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
        if Path::new(&adbr).is_file() && config_flag("adbr") {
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

/// 平铺 config 里的开关（`key: 1/true/on`）。读不到就当关。
fn config_flag(key: &str) -> bool {
    let Ok(text) = fs::read_to_string(CONF_PATH) else {
        return false;
    };
    for line in text.lines() {
        let Some((left, right)) = line.split_once(':') else {
            continue;
        };
        if !left.trim().eq_ignore_ascii_case(key) {
            continue;
        }
        let value = right.trim().to_ascii_lowercase();
        return matches!(value.as_str(), "1" | "true" | "yes" | "on");
    }
    false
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

/// `run/restart.all` 是「两个都重启」的快捷方式，先展开成各自的一份。
fn take_restart_request() -> bool {
    if Path::new(RESTART_ALL_FILE).exists() {
        let _ = fs::write(RESTART_FILE, b"");
        let _ = fs::write(PEER_RESTART_FILE, b"");
        let _ = fs::remove_file(RESTART_ALL_FILE);
    }
    if Path::new(RESTART_FILE).exists() {
        let _ = fs::remove_file(RESTART_FILE);
        return true;
    }
    false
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

/// boot 补丁的三个属性变体，第一个是权威名（bootloader 与检测器读的都是它）。
const BOOT_PATCH_PROPS: [&str; 3] = [
    "ro.boot.image.build.security_patch",
    "ro.boot.build.security_patch",
    "ro.vendor.boot_security_patch",
];

/// 开机对齐一次所有归一化项，之后出链、面板、检测器读的都是同一个值。
fn normalize_all() {
    normalize_boot_patch();
    normalize_vbmeta_digest();
    normalize_vbmeta_public_key();
    normalize_patch_props();
    normalize_identity_props();
}

/// 伪装清掉后，机型/指纹/系统版本这些属性也得回 build.prop 的真值。
///
/// 分区级那份（ro.product.system.* 等）不在 build.prop 明文里，读不到就不动 —— 宁可不改也比
/// 写一个错值强。
fn normalize_identity_props() {
    for prop in [
        "ro.product.brand",
        "ro.product.device",
        "ro.product.name",
        "ro.product.manufacturer",
        "ro.product.model",
        "ro.build.fingerprint",
        "ro.build.version.release",
    ] {
        if props_conf_value(prop).is_some() {
            continue;
        }
        let Some(truth) = crate::plat::vbmeta::build_prop_value(prop) else {
            continue;
        };
        let current = resetprop::read_string_property(prop).unwrap_or_default();
        if current == truth {
            continue;
        }
        set_prop(prop, &truth);
        log(&format!(
            "identity: {prop} was {current}, restored to {truth} (build.prop)"
        ));
    }
    // 序列号没有 build.prop 来源：它只在 bootloader 传下来的 ro.boot.serialno 里。
    // 不还原的话，换了一台 B 之后旧序列号会一直留着，私卡绑定那套还拿它去比。
    if props_conf_value("ro.serialno").is_none() {
        let truth = resetprop::read_string_property("ro.boot.serialno")
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        if let Some(truth) = truth {
            let current = resetprop::read_string_property("ro.serialno").unwrap_or_default();
            if current != truth {
                set_prop("ro.serialno", &truth);
                log(&format!(
                    "identity: ro.serialno was {current}, restored to {truth} (bootloader)"
                ));
            }
        }
    }
}

/// PIF（内置补丁伪装）当前生效的补丁日期。
///
/// 读面板写的那份 profile，和 app 侧/TA 侧同一个文件同一个口径：只有属性伪装开着
/// 才算数。它是三个补丁的最高优先级 —— PIF 开着就用它的值，关掉或没配置才往下
/// 降到面板伪装参数、最后才是设备真值。
fn pif_boot_patchlevel() -> Option<String> {
    const PROFILE: &str = "/data/misc/keystore/ommega/data/pif_fingerprint.json";
    let text = fs::read_to_string(PROFILE).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    if value.get("spoof_props").and_then(|v| v.as_bool()) == Some(false) {
        return None;
    }
    let patch = value.get("security_patch")?.as_str()?.trim().to_string();
    clean_patchlevel(patch)
}

/// 人工指定的 boot 补丁：PIF 开着用 PIF 的，否则用面板伪装参数。
///
/// 两者都没有就是 `None`，让调用方继续降到 config.toml / AVB 真值。
fn authored_boot_patch() -> Option<String> {
    pif_boot_patchlevel().or_else(props_conf_explicit_boot_patch)
}

/// os / vendor 补丁清掉伪装后回 build.prop 的真值，每次归一都对一遍。
fn normalize_patch_props() {
    // PIF 开着时三个补丁都用它的日期，和证书、上报保持一套。
    let pif = pif_boot_patchlevel();
    for prop in [
        "ro.build.version.security_patch",
        "ro.vendor.build.security_patch",
    ] {
        if let Some(value) = pif.as_deref() {
            if resetprop::read_string_property(prop).as_deref() != Some(value) {
                set_prop(prop, value);
                log(&format!("patch level: {prop} set to {value} (PIF)"));
            }
            continue;
        }
        if props_conf_value(prop).is_some() {
            continue;
        }
        let Some(truth) = crate::plat::vbmeta::build_prop_value(prop) else {
            continue;
        };
        let current = resetprop::read_string_property(prop).unwrap_or_default();
        if current == truth {
            continue;
        }
        set_prop(prop, &truth);
        log(&format!(
            "patch level: {prop} was {current}, restored to {truth} (build.prop)"
        ));
    }
}

/// 开机把三个 boot 补丁属性变体统一到同一个来源上。
///
/// 优先级与出证路径（`plat::vbmeta::resolve_patch_levels`）保持一致：
///   1. props.conf（面板「伪装参数」手填的）
///   2. config.toml `[trust] boot_patchlevel` 的显式值
///   3. boot 分区内嵌 vbmeta 里的补丁日期（真值，随 OTA 更新）
///   4. vendor 的补丁日期（AVB 读不到时退它，跟出证侧兜底一致）
///   5. `ro.bootimage.build.date.utc` 换算出来的编译日期 —— **只作最后兜底**：
///      它是 boot 镜像的编译时间，跟安全补丁级别不是一回事，可能差好几个月。
fn normalize_boot_patch() {
    let (value, source) = match resolve_boot_patch_source(
        authored_boot_patch(),
        declared_boot_patchlevel(),
        crate::plat::vbmeta::boot_image_patchlevel_date(),
        resetprop::read_string_property("ro.vendor.build.security_patch"),
        crate::plat::vbmeta::bootimage_date_patchlevel(),
    ) {
        Some(resolved) => resolved,
        None => {
            log("boot patch: no source available (props.conf/config.toml/AVB/vendor/build date all failed)");
            return;
        }
    };
    write_patch_state(&value, source);
    let mut changed = false;
    let mut stuck = Vec::new();
    for prop in BOOT_PATCH_PROPS {
        if resetprop::read_string_property(prop).as_deref() == Some(value.as_str()) {
            continue;
        }
        if set_prop(prop, &value) {
            changed = true;
        }
        // 回读确认。`ro.boot.*` 落在 bootloader_prop 属性区，init 的属性服务
        // 可能把值刷回 bootloader 上报的原始值；写不进去必须留痕，否则属性
        // 和证书会悄悄分叉。
        if resetprop::read_string_property(prop).as_deref() != Some(value.as_str()) {
            stuck.push(prop);
        }
    }
    if changed {
        log(&format!("boot patch: properties set to {value} ({source})"));
    }
    if !stuck.is_empty() {
        log(&format!(
            "boot patch: {value} ({source}) did not stick for [{}]; readers must use patch.state, not the property",
            stuck.join(", ")
        ));
    }
}

/// boot 补丁的取值来源决策（纯函数，便于单测）。
///
/// 顺序与出证路径一致：props.conf → config.toml → boot 分区 AVB 真值 →
/// vendor → `ro.bootimage.build.date.utc` 编译日期（仅最后兜底）。
fn resolve_boot_patch_source(
    props_conf: Option<String>,
    declared: Option<String>,
    boot_image: Result<String, anyhow::Error>,
    vendor: Option<String>,
    bootimage_date: Option<String>,
) -> Option<(String, &'static str)> {
    // 手填值先过一道格式校验：脏值（带注释、少一位、写成 latest 之类）如果直接
    // 落进 patch.state，出证侧会解析失败，连 KeyMint 都起不来。宁可不采用这一档，
    // 落到下面的真值上。
    let authored_present = props_conf.is_some() || declared.is_some();
    if let Some(value) = props_conf.and_then(clean_patchlevel) {
        return Some((value, "props.conf"));
    }
    if let Some(value) = declared.and_then(clean_patchlevel) {
        return Some((value, "config.toml"));
    }
    match boot_image {
        Ok(value) => return Some((value, "boot image")),
        Err(error) => {
            log(&format!(
                "boot patch: cannot read boot image metadata: {error:#}"
            ));
        }
    }
    // 伪装值写了但不合法时，上面会落到真值；留一条日志免得看着像没生效。
    if authored_present {
        log("boot patch: authored value is not YYYY-MM-DD/YYYYMMDD; using the real one");
    }
    if let Some(value) = vendor
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
    {
        return Some((value, "vendor"));
    }
    bootimage_date.map(|value| (value, "bootimage build date"))
}

/// 补丁级别只认 `YYYY-MM-DD` / `YYYYMMDD` 两种形状（以及 `2026-09` 这种只到月的）。
fn clean_patchlevel(value: String) -> Option<String> {
    let text = value.trim();
    let digits: String = text.chars().filter(|c| c.is_ascii_digit()).collect();
    let shaped = matches!(text.len(), 7 | 8 | 10)
        && digits.len() == text.len() - text.chars().filter(|c| *c == '-').count();
    let dashed = text.len() == 10
        && text.as_bytes().get(4) == Some(&b'-')
        && text.as_bytes().get(7) == Some(&b'-');
    let compact = text.len() == 8;
    let monthly = text.len() == 7 && text.as_bytes().get(4) == Some(&b'-');
    (shaped && (dashed || compact || monthly)).then(|| text.to_string())
}

/// props.conf 里手写的 boot 补丁（伪装参数那页）。三个变体任一有值即算。
fn props_conf_explicit_boot_patch() -> Option<String> {
    BOOT_PATCH_PROPS
        .iter()
        .find_map(|key| props_conf_value(key))
}

/// 把最终值告诉 keymint：`/data/misc/keystore/ommega/patch.state`。
fn write_patch_state(value: &str, source: &str) {
    let body = format!("boot_patchlevel={value}\nsource={source}\n");
    let path = "/data/misc/keystore/ommega/patch.state";
    if fs::read_to_string(path).ok().as_deref() == Some(body.as_str()) {
        return;
    }
    if let Err(error) = fs::write(path, body.as_bytes()) {
        log(&format!("boot patch: cannot write {path}: {error}"));
        return;
    }
    // keystore 域要读这份；守护的 umask 若是 077，写出来就是 0600 root，
    // TA 读不到会静默退回 AVB 值，两边又不一致。
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
}

/// config.toml `[trust] boot_patchlevel` 里手写的值（auto/latest 不算）。
fn declared_boot_patchlevel() -> Option<String> {
    let text = fs::read_to_string(CONFIG_TOML).ok()?;
    let value = text.lines().find_map(|line| {
        let line = line.trim();
        let (key, value) = line.split_once('=')?;
        (key.trim() == "boot_patchlevel").then(|| {
            value
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_string()
        })
    })?;
    (!value.is_empty() && !matches!(value.as_str(), "auto" | "latest")).then_some(value)
}

/// 链上的 `verifiedBootKey` 是 SHA256(vbmeta 公钥)。bootloader 只在 bootconfig 里给
/// digest（那就是 verifiedBootHash），不给公钥摘要 —— 原生 HAL 自己读分区算。
/// 不算这一份就只能发全零或者自己派生的假值，两个都是明显指纹。
fn normalize_vbmeta_public_key() {
    // 伪装优先：props.conf 里写了就用写的，没写才按 vbmeta 公钥算真值。
    if let Some(value) = props_conf_value("ro.boot.vbmeta.public_key_digest") {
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
    // 伪装优先：写了就用写的（并保证属性也真是它），没写才用 bootloader 的真值。
    let truth = props_conf_value("ro.boot.vbmeta.digest")
        .or_else(crate::plat::vbmeta::bootloader_vbmeta_digest);
    let Some(truth) = truth else {
        return;
    };
    let current = resetprop::read_string_property("ro.boot.vbmeta.digest").unwrap_or_default();
    if current.eq_ignore_ascii_case(&truth) {
        return;
    }
    set_prop("ro.boot.vbmeta.digest", &truth);
    log(&format!(
        "vbmeta digest: property was {current}, set to {truth}"
    ));
}

fn props_conf_value(key: &str) -> Option<String> {
    let text = fs::read_to_string(PROPS_CONF).ok()?;
    config_value(&text, key)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// 把链里声明的身份（`remote_identity`，TA 每次收到链都写）同步到本机属性。
/// 值相同不写，因此必须幂等；本地模式下这个文件不更新。
fn sync_remote_identity() {
    let configured = fs::read_to_string(CONF_PATH).unwrap_or_default();
    let remote_mode = config_value(&configured, "remote").is_some_and(|value| {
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
        config_value(&configured, "token").is_some_and(|value| !value.trim().is_empty());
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
        normalize_boot_patch();
        lock_down_boot_state();
        return;
    }
    // 面板手写过身份就以面板为准。
    if props_conf_value("ro.product.model").is_some() {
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

    // boot 补丁日期：链里是 YYYYMMDD（tag 708），和面板那套属性对齐。
    //
    // 面板手填了就不再拿 B 的值覆盖：patch.state（出证用）记的是伪装值，
    // 两边谁最后跑谁赢，会造成证书和属性各说一套。
    if authored_boot_patch().is_none() {
        if let Some(boot) = identity_value(&identity, "boot_patchlevel") {
            if boot.len() == 8 && boot.chars().all(|c| c.is_ascii_digit()) {
                let (y, m, d) = (&boot[0..4], &boot[4..6], &boot[6..8]);
                let text = format!("{y}-{m}-{d}");
                // 同一台机器上这几个属性可能写不进去，每 10 秒重试一轮会把日志和
                // resetprop 都刷满；同一个值一分钟内只试一次就够。
                if boot_patch_write_due(&text) {
                    for prop in BOOT_PATCH_PROPS {
                        set_prop(prop, &text);
                    }
                    if let Some(epoch) = epoch_from_ymd(y, m, d) {
                        set_prop("ro.bootimage.build.date.utc", &epoch.to_string());
                    }
                    // 出证侧只认 patch.state：这里不一起写的话，属性是 B 的值、
                    // 证书还是 daemon 开机算的 AVB 真值，两边又分叉。
                    write_patch_state(&text, "remote identity");
                }
            }
        }
    }

    lock_down_boot_state();

    if changed {
        let brand = applied_value(&applied, "brand").unwrap_or_default();
        let model = applied_value(&applied, "model").unwrap_or_default();
        log(&format!("remote identity applied: {brand}/{model}"));
        // 只落标记，不自动重启 zygote。
        let _ = fs::write(REMOTE_IDENTITY_UPDATED, format!("{brand}/{model}\n"));
    }
}

/// boot 补丁属性的重试节流：同一个值一分钟内只写一轮。
///
/// 这几个属性在不少 ROM 上写不进去或被 init 刷回原值，不节流就是每 10 秒一轮
/// resetprop（每轮还要试几个候选二进制），日志和 fork 都撑不住。
fn boot_patch_write_due(value: &str) -> bool {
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
    let want_url = config_value(configured, "url").unwrap_or_default().trim();
    let want_device = config_value(configured, "device_id")
        .unwrap_or_default()
        .trim();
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
    Some(match key {
        "brand" => "ro.product.brand",
        "device" => "ro.product.device",
        "product" => "ro.product.name",
        "manufacturer" => "ro.product.manufacturer",
        "model" => "ro.product.model",
        "serial" => "ro.serialno",
        "vbmeta_digest" => "ro.boot.vbmeta.digest",
        _ => return None,
    })
}

/// `YYYY-MM-DD` → Unix 时间戳（UTC 零点）。
fn epoch_from_ymd(year: &str, month: &str, day: &str) -> Option<i64> {
    let year: i64 = year.parse().ok()?;
    let month: i64 = month.parse().ok()?;
    let day: i64 = day.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400)
}

/// 公历日期 → day 计数。
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_value_reads_first_match() {
        let text = "# 注释\ndebug_logging: 1\nremote: true\n";
        assert_eq!(config_value(text, "debug_logging"), Some("1"));
        assert_eq!(config_value(text, "remote"), Some("true"));
        assert_eq!(config_value(text, "missing"), None);
    }

    #[test]
    fn identity_value_skips_empty() {
        let text = "brand=OnePlus\nmodel=\nserial=ABC\n";
        assert_eq!(identity_value(text, "brand"), Some("OnePlus"));
        assert_eq!(identity_value(text, "model"), None);
        assert_eq!(identity_value(text, "serial"), Some("ABC"));
    }

    #[test]
    fn epoch_matches_known_dates() {
        assert_eq!(epoch_from_ymd("1970", "01", "01"), Some(0));
        assert_eq!(epoch_from_ymd("2025", "08", "01"), Some(1_754_006_400));
        assert_eq!(epoch_from_ymd("2025", "13", "01"), None);
    }

    #[test]
    fn boot_patch_prefers_authored_value_over_bootloader_facts() {
        // 伪装参数填了 9 月，优先级最高，压过 AVB/vendor/编译日期。
        assert_eq!(
            resolve_boot_patch_source(
                Some("2026-09-01".into()),
                Some("2026-07-01".into()),
                Ok("2026-06-01".into()),
                Some("2026-05-01".into()),
                Some("2026-04-01".into()),
            ),
            Some(("2026-09-01".to_string(), "props.conf"))
        );
        // 没有 props.conf 时用 config.toml。
        assert_eq!(
            resolve_boot_patch_source(
                None,
                Some("2026-07-01".into()),
                Ok("2026-06-01".into()),
                Some("2026-05-01".into()),
                Some("2026-04-01".into()),
            ),
            Some(("2026-07-01".to_string(), "config.toml"))
        );
    }

    #[test]
    fn boot_patch_uses_build_date_only_as_last_resort() {
        // 有 AVB 真值：绝不用编译日期。
        assert_eq!(
            resolve_boot_patch_source(
                None,
                None,
                Ok("2026-06-01".into()),
                Some("2026-05-01".into()),
                Some("2026-04-01".into()),
            ),
            Some(("2026-06-01".to_string(), "boot image"))
        );
        // AVB 读不到：退 vendor，仍不用编译日期。
        assert_eq!(
            resolve_boot_patch_source(
                None,
                None,
                Err(anyhow::anyhow!("no avb")),
                Some("2026-05-01".into()),
                Some("2026-04-01".into()),
            ),
            Some(("2026-05-01".to_string(), "vendor"))
        );
        // 全都没有：才用编译日期兜底。
        assert_eq!(
            resolve_boot_patch_source(
                None,
                None,
                Err(anyhow::anyhow!("no avb")),
                None,
                Some("2026-04-01".into()),
            ),
            Some(("2026-04-01".to_string(), "bootimage build date"))
        );
        // 什么都没有：放弃（返回 None，不改任何属性）。
        assert_eq!(
            resolve_boot_patch_source(None, None, Err(anyhow::anyhow!("no avb")), None, None),
            None
        );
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
