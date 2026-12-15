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

//! Remote TEE relay client (A-side).
//!
//! When `[remote].enabled` is set in `config.toml`, attestation / sign / decrypt
//! for A-side keys are forwarded to the relay_server (and from there to a B-side
//! real hardware TEE).  This module uses `reqwest::blocking::Client` to talk to
//! the relay_server API, mirroring the protocol used by the B-side relay agent
//! (`ommegaclient-b`).
//!
//! The relay_server uses a self-signed certificate by default, so
//! `tls_insecure` (default true) accepts any server certificate — matching the
//! B-side client behaviour.
//!
//! One long-lived client per (`tls_insecure`, bound interface) is kept in
//! `CLIENT_CACHE`, picked per request from the current config value and the
//! outgoing interface traffic should use (see `desired_iface`).  Each client
//! carries its own connection pool, so concurrent requests are not serialised
//! through a single Mutex.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use base64::Engine as _;
use reqwest::blocking::Client;
use reqwest::Method;
use serde_json::{json, Value};

use crate::config;

const CONNECT_TIMEOUT_MS: u64 = 3000;
const READ_TIMEOUT_MS: u64 = 30_000;

/// A relay-server client.  All configuration is read from `config().remote`.
pub struct RemoteRelay;

// ── reqwest client management ──────────────────────────────────────────

/// A cached client together with the inputs it was built from.
///
/// The interface is part of the identity: it follows VPN state, so it must not
/// be pinned once for the process lifetime.
struct CachedClient {
    insecure: bool,
    iface: Option<String>,
    client: Client,
}

/// The connection pool.  Keyed by (`tls_insecure`, bound interface), a few
/// combinations kept at once: the unbound client and the probe-picked bound one
/// must coexist, otherwise consecutive requests evict each other's pool and
/// reopen TCP every time.
static CLIENT_CACHE: Mutex<Vec<CachedClient>> = Mutex::new(Vec::new());

fn cached_client(insecure: bool, iface: Option<String>) -> Result<Client> {
    let mut slot = CLIENT_CACHE
        .lock()
        .map_err(|_| anyhow!("client cache lock poisoned"))?;
    if let Some(hit) = slot
        .iter()
        .find(|c| c.insecure == insecure && c.iface == iface)
    {
        return Ok(hit.client.clone());
    }
    let client = build_client(insecure, iface.as_deref());
    if slot.len() >= 4 {
        slot.remove(0);
    }
    slot.push(CachedClient {
        insecure,
        iface,
        client: client.clone(),
    });
    Ok(client)
}

/// 不探测、不绑接口的 client：直接交给 OS 默认路由。
/// 探测只在真有 VPN 吞流量时才有意义，每笔请求都探一次是 0.3~0.5s 的纯开销。
fn unbound_client() -> Result<Client> {
    let insecure = config::config()
        .read()
        .map_err(|_| anyhow!("config lock poisoned"))?
        .remote
        .tls_insecure;
    cached_client(insecure, None)
}

/// Returns a reqwest blocking client for the current `tls_insecure` setting and
/// the interface traffic should leave from.
fn get_client() -> Result<Client> {
    // Snapshot just the fields we need.  Picking an interface can probe the
    // candidate links, which blocks for up to `PROBE_TIMEOUT` per candidate, and
    // that must not happen while the config lock is held.
    let (insecure, bind_iface, base_url) = {
        let guard = config::config()
            .read()
            .map_err(|_| anyhow!("config lock poisoned"))?;
        (
            guard.remote.tls_insecure,
            guard.remote.bind_iface.clone(),
            guard.remote.url.clone(),
        )
    };
    let iface = desired_iface(&bind_iface, &base_url);

    if let Some(name) = iface.as_deref() {
        log::info!("relay traffic bound to interface {name}");
    }
    cached_client(insecure, iface)
}

fn build_client(insecure: bool, iface: Option<&str>) -> Client {
    let mut builder = Client::builder()
        .connect_timeout(Duration::from_millis(CONNECT_TIMEOUT_MS))
        .timeout(Duration::from_millis(READ_TIMEOUT_MS))
        // 空闲连接留 300s：attest 这类请求隔几分钟才来一笔，用默认 90s 会次次都
        // 落到「池里没可用连接」上，每笔白付一个 TCP 握手；死连接由 keepalive 兜。
        .pool_idle_timeout(Duration::from_secs(300))
        .pool_max_idle_per_host(8)
        .tcp_keepalive(Duration::from_secs(30))
        .user_agent("ommegaclient-a/1.3");

    if insecure {
        builder = builder.danger_accept_invalid_certs(true);
    }

    if let Some(name) = iface {
        // `SO_BINDTODEVICE`: pin the socket to a physical uplink so the routing
        // rules that steer traffic into a VPN tunnel do not capture it.
        builder = builder.interface(name);
    }

    builder
        .build()
        .expect("failed to build reqwest blocking client")
}

// ── outgoing interface selection ───────────────────────────────────────

/// What the `bind_iface` config value means.
#[derive(Debug, PartialEq, Eq)]
enum BindChoice {
    /// `none` / `off` — never bind.
    Never,
    /// Empty or `auto` (the default) — try the OS default route first, bind only
    /// when that route cannot reach the relay.
    Auto,
    /// `always` / `on` — always look for an uplink to bind to.
    Always,
    /// A literal interface name, used as given.
    Named(String),
}

fn classify_bind_iface(raw: &str) -> BindChoice {
    let v = raw.trim();
    if v.eq_ignore_ascii_case("none") || v.eq_ignore_ascii_case("off") {
        BindChoice::Never
    } else if v.eq_ignore_ascii_case("always") || v.eq_ignore_ascii_case("on") {
        BindChoice::Always
    } else if v.is_empty() || v.eq_ignore_ascii_case("auto") {
        BindChoice::Auto
    } else {
        BindChoice::Named(v.to_string())
    }
}

const SYS_CLASS_NET: &str = "/sys/class/net";

/// Decides which interface (if any) this request should leave from.
///
/// With a VPN up, netd steers ordinary traffic into the tunnel, and traffic to
/// our own relay server is caught by the same rules — slower, jittery and in the
/// bad cases simply unreachable.  The only way out is `SO_BINDTODEVICE` (what
/// reqwest's `.interface()` sets).
///
/// Ladder: no VPN → bind nothing, keeping the OS's own "WiFi dropped, fall back
/// to cellular" switching.  With a VPN, the OS default route is tried first and
/// only a route that cannot reach the relay makes an uplink get picked; nothing
/// usable also leaves the socket unbound.
///
/// The file-reading step is not cached (it is cheap); the steps that send probes
/// are, see `PICK_TTL`.
fn desired_iface(bind_iface: &str, base_url: &str) -> Option<String> {
    let choice = classify_bind_iface(bind_iface);
    match &choice {
        // These two need no probe, so there is nothing to cache.
        BindChoice::Never => return None,
        // 显式写的接口名先探一下再绑：Wi-Fi 断了、接口名写错、hotspot 还没起来的时候，
        // 直接 `SO_BINDTODEVICE` 上去等于把整条远程链弄断（请求连 SYN 都发不出去）。
        // 探不通就退回自动选一个能到服务器的上联。
        BindChoice::Named(name) => {
            if let Some(hit) = cached_pick(bind_iface, base_url) {
                return hit;
            }
            let picked = if probe_iface(Some(name), base_url) {
                Some(name.clone())
            } else {
                log::warn!(
                    "uplink: configured interface {name} cannot reach the relay, picking one"
                );
                pick_uplink(base_url)
            };
            store_pick(bind_iface, base_url, picked.clone());
            return picked;
        }
        _ => {}
    }
    if choice == BindChoice::Auto && !vpn_present() {
        return None;
    }
    if let Some(hit) = cached_pick(bind_iface, base_url) {
        return hit;
    }
    let picked = match choice {
        BindChoice::Always => pick_uplink(base_url),
        // `auto`: try the OS default route first; only a route that cannot reach
        // the relay is worth overriding.
        _ if probe_iface(None, base_url) => {
            log::info!("uplink: the OS default route reaches the relay, nothing bound");
            None
        }
        _ => {
            log::warn!("uplink: the OS default route cannot reach the relay, picking one");
            pick_uplink(base_url)
        }
    };
    store_pick(bind_iface, base_url, picked.clone());
    match &picked {
        Some(name) => log::info!("uplink: settled on {name} (cached for {PICK_TTL:?})"),
        None => log::info!("uplink: unbound, using the OS default route"),
    }
    picked
}

/// A cached pick, and what it was computed from.
///
/// Picking sends probes, and `desired_iface` is asked on every request — holding
/// the answer for a few seconds is what stops that from doubling the traffic.
static PICK_CACHE: Mutex<Option<CachedPick>> = Mutex::new(None);

struct CachedPick {
    bind_iface: String,
    base_url: String,
    iface: Option<String>,
    at: Instant,
}

/// How long a pick is trusted: a dead link is re-picked after at most this long,
/// much shorter and the cache does nothing.  Losing the network is covered by
/// re-probing on failure and by `invalidate_pick()` on request failure.
const PICK_TTL: Duration = Duration::from_secs(60);

/// 「结论是不绑接口」的缓存时间，跟选中某个接口的一样长。
/// unbound 就是把包交给 OS 默认路由：换网、Wi-Fi 掉到蜂窝、VPN 断开都能自己跟随，
/// 没有需要重探的理由；选中具体接口的那份才是真的会断。
const PICK_TTL_UNBOUND: Duration = Duration::from_secs(60);

fn cached_pick(bind_iface: &str, base_url: &str) -> Option<Option<String>> {
    let guard = PICK_CACHE.lock().ok()?;
    let cached = guard.as_ref()?;
    let ttl = if cached.iface.is_none() {
        PICK_TTL_UNBOUND
    } else {
        PICK_TTL
    };
    if cached.bind_iface == bind_iface && cached.base_url == base_url && cached.at.elapsed() < ttl {
        Some(cached.iface.clone())
    } else {
        None
    }
}

fn store_pick(bind_iface: &str, base_url: &str, iface: Option<String>) {
    if let Ok(mut guard) = PICK_CACHE.lock() {
        *guard = Some(CachedPick {
            bind_iface: bind_iface.to_string(),
            base_url: base_url.to_string(),
            iface,
            at: Instant::now(),
        });
    }
}

/// 把选路缓存清掉。
/// 只在「按这个选路出去结果没通」的时候调：TTL 到点之前，那条路可能已经死了。
fn invalidate_pick() {
    if let Ok(mut guard) = PICK_CACHE.lock() {
        *guard = None;
    }
}

/// Whether a VPN is currently up.  `VpnService` always leaves a `tun` device in
/// `/sys/class/net`, older pptp/l2tp paths a `ppp`, bridged VPNs a `tap`.
///
/// The name alone is not enough, it has to be up: `tunl0` / `ip6tnl0` are
/// kernel-default tunnel devices that sit there forever and are down.
///
/// It only decides whether picking starts: missing one means "behave like there
/// is no VPN" (nothing is bound), never a wrong link; a false positive costs at
/// most one extra probe.
fn vpn_present() -> bool {
    // 每笔请求都会问到（auto 模式下）；readdir `/sys/class/net` + 每个接口
    // 读 flags，同样存 3 秒。
    static CACHE: Mutex<Option<(bool, Instant)>> = Mutex::new(None);
    const TTL: Duration = Duration::from_secs(3);
    if let Ok(guard) = CACHE.lock() {
        if let Some((present, at)) = *guard {
            if at.elapsed() < TTL {
                return present;
            }
        }
    }
    let Ok(entries) = std::fs::read_dir(SYS_CLASS_NET) else {
        return false;
    };
    let present = entries.flatten().any(|e| {
        e.file_name()
            .to_str()
            .is_some_and(|n| is_vpn_name(n) && iface_is_up(n))
    });
    if let Ok(mut guard) = CACHE.lock() {
        *guard = Some((present, Instant::now()));
    }
    present
}

/// Whether the name looks like a VPN tunnel.
fn is_vpn_name(name: &str) -> bool {
    name.starts_with("tun") || name.starts_with("ppp") || name.starts_with("tap")
}

/// Whether the interface is up.  `/sys/class/net/<name>/flags` is a `0x...`
/// hex string whose lowest bit is IFF_UP.
///
/// Unreadable (SELinux denies it in some domains) counts as up: one extra probe
/// is cheaper than missing a real VPN and not picking at all.
fn iface_is_up(name: &str) -> bool {
    match std::fs::read_to_string(format!("{SYS_CLASS_NET}/{name}/flags")) {
        Ok(text) => u32::from_str_radix(text.trim().trim_start_matches("0x"), 16)
            .is_ok_and(|flags| flags & 0x1 != 0),
        Err(_) => true,
    }
}

/// Picks an uplink that can actually reach the relay.  Nothing usable leaves the
/// socket unbound — pinning one that just proved it cannot carry traffic would
/// throw away the OS's own ability to follow the network.
fn pick_uplink(base_url: &str) -> Option<String> {
    let (preferred, rest) = candidates();
    if preferred.is_empty() && rest.is_empty() {
        log::warn!("no interface holds an IPv4 route; leaving the socket unbound");
        return None;
    }
    // Two rounds: the interfaces that look like real NICs race first, and only
    // when none of them answers does the rest (tunnels, vendor devices) get a
    // turn.  With more than one usable path that prefers physical links over
    // whichever one happens to answer first.
    if let Some(winner) = race_uplink(&preferred, base_url) {
        return Some(winner);
    }
    if rest.is_empty() {
        return None;
    }
    log::warn!(
        "no physical-looking uplink answered; trying the rest ({})",
        rest.join(",")
    );
    race_uplink(&rest, base_url)
}

/// Whether this interface looks like a real network card rather than a tunnel,
/// bridge or dummy device.
///
/// Names are never consulted: a vendor tunnel such as `vgate0` cannot be
/// pre-listed.  What the kernel says about the device is what counts:
///
/// - `/sys/class/net/<n>/device` exists only for devices hanging off a bus
///   (PCIe / SDIO / USB); tun, dummy, bridges and vlan interfaces have none.
/// - The link-layer `type` is 1 (ethernet) or 519 (RAWIP, which cellular
///   `rmnet` / `ccmni` report).
///
/// Both unreadable (SELinux denies them in some domains) counts as "not
/// physical": that only pushes the device to the second round, it is never
/// dropped — the reachability probe has the final say either way.
fn physical_like(name: &str) -> bool {
    let base = format!("{SYS_CLASS_NET}/{name}");
    if std::path::Path::new(&format!("{base}/device")).exists() {
        return true;
    }
    match std::fs::read_to_string(format!("{base}/type")) {
        Ok(t) => t.trim().parse::<u32>().is_ok_and(|n| n == 1 || n == 519),
        Err(_) => false,
    }
}

/// The relay's liveness endpoint, and the body it answers with.
///
/// `/api/ping/` returns a fixed `pong` without touching any state: cheap enough
/// to hit while picking an interface, and its body identifies the relay.
/// Probing `/` instead would accept any HTTP answer, including a captive portal.
const PING_PATH: &str = "/api/ping/";
const PING_BODY: &str = "pong";

/// How long a single reachability probe may take before that interface is
/// written off.
const PROBE_TIMEOUT: Duration = Duration::from_millis(800);

/// Where a reachability probe goes.  A trailing slash on the configured URL must
/// not double up.
fn probe_url(base_url: &str) -> String {
    format!("{}{PING_PATH}", base_url.trim_end_matches('/'))
}

/// Whether traffic sent through `iface` actually reaches the relay server.
///
/// Holding an IPv4 address is not the same as having a working route: a phone on
/// a WiFi network with a dead upstream still gets a DHCP lease.  A short request
/// is the only honest test — a transport failure means the interface cannot
/// carry the request, an answer that is not `pong` means something in between
/// swallowed it.
///
/// `None` probes whichever route the OS picks on its own — the "does the default
/// path reach the relay at all" question.
fn probe_iface(iface: Option<&str>, base_url: &str) -> bool {
    // Nothing to probe against (unconfigured or malformed URL) — do not turn a
    // configuration problem into "no interface works".
    if !(base_url.starts_with("http://") || base_url.starts_with("https://")) {
        return true;
    }
    let mut builder = Client::builder()
        .no_proxy()
        .connect_timeout(PROBE_TIMEOUT)
        .timeout(PROBE_TIMEOUT)
        // The probe only asks whether packets get there; a certificate problem
        // is not a routing problem.
        .danger_accept_invalid_certs(true);
    if let Some(name) = iface {
        builder = builder.interface(name);
    }
    let Ok(client) = builder.build() else {
        return false;
    };
    let Ok(resp) = client.get(probe_url(base_url)).send() else {
        return false;
    };
    resp.status().is_success() && resp.text().is_ok_and(|body| body.trim() == PING_BODY)
}

/// Races the candidate uplinks against each other and returns whichever one
/// answers the probe first.
///
/// Racing is self-correcting: a WiFi link whose upstream died never answers and
/// loses on its own.  Only the probe races; the real request goes out exactly
/// once, over the winner — attestation is not idempotent, and sending it down
/// both links would make the B-side TEE do the work twice.
fn race_uplink(candidates: &[String], base_url: &str) -> Option<String> {
    if candidates.is_empty() {
        return None;
    }
    // The closure must be `'static` to move into the probe threads, so the URL is
    // captured by value instead of borrowed.
    let url = base_url.to_string();
    let probe: Arc<dyn Fn(&str) -> bool + Send + Sync> =
        Arc::new(move |name: &str| probe_iface(Some(name), &url));
    race_with(candidates, probe)
}

/// The racing itself, with the probe injected so it can be tested without a
/// network.
fn race_with(
    candidates: &[String],
    probe: Arc<dyn Fn(&str) -> bool + Send + Sync>,
) -> Option<String> {
    if candidates.is_empty() {
        return None;
    }

    let (tx, rx) = std::sync::mpsc::channel();
    for name in candidates {
        let tx = tx.clone();
        let name = name.clone();
        let probe = Arc::clone(&probe);
        std::thread::spawn(move || {
            if probe(&name) {
                let _ = tx.send(name);
            }
        });
    }
    // Without this the channel would stay open as long as any clone of the
    // sender lives, so a race where every probe fails would block for the full
    // timeout instead of returning as soon as the last probe reports.
    drop(tx);
    match rx.recv_timeout(PROBE_TIMEOUT + Duration::from_millis(200)) {
        Ok(winner) => {
            log::info!(
                "relay uplink race won by {winner} (candidates: {})",
                candidates.join(",")
            );
            Some(winner)
        }
        // Nothing answered.  Leave the socket unbound rather than pinning a link
        // that just failed: an unbound socket at least lets the OS follow the
        // network.  This also covers a `url` that resolves through the tunnel
        // (Clash fake-IP), where no physical link can ever answer.
        Err(_) => {
            log::warn!(
                "no uplink answered a probe; leaving the socket unbound (candidates: {})",
                candidates.join(",")
            );
            None
        }
    }
}

/// The interfaces currently holding an IPv4 address, as listed in
/// `/proc/net/route` (header row skipped).
fn ifaces_with_ipv4() -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let Ok(text) = std::fs::read_to_string("/proc/net/route") else {
        return names;
    };
    for line in text.lines().skip(1) {
        let Some(name) = line.split_whitespace().next() else {
            continue;
        };
        if !names.iter().any(|n| n == name) {
            names.push(name.to_string());
        }
    }
    names
}

/// The interfaces that hold an IPv4 route right now, split into (looks like a
/// real NIC, everything else), each group best first.
///
/// An interface has to appear in `/proc/net/route` to count at all.  No name is
/// filtered here — a name list goes stale as soon as another vendor shows up, and
/// a missed real uplink is worse than an extra probe.  Reachability is decided
/// by `probe_iface`.
///
/// `operstate` that says `down` is skipped, but an *unreadable* one is not
/// (SELinux denies it in some domains): `/proc/net/route` already proved the
/// route exists.  Cellular reports `unknown`, so that value has to pass too.
fn candidates() -> (Vec<String>, Vec<String>) {
    let with_ip = ifaces_with_ipv4();
    if with_ip.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let live: Vec<String> = with_ip
        .into_iter()
        .filter(|name| {
            let state = std::fs::read_to_string(format!("{SYS_CLASS_NET}/{name}/operstate"))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            state.is_empty() || state == "up" || state == "unknown"
        })
        .collect();
    split_candidates(live, physical_like)
}

/// 本机有没有任何非环回的 IPv4 地址（跟选哪张路由表无关）。
///
/// `/proc/net/route` 只反映主表（main），而 Android 把蜂窝默认路由放进按接口分的表
/// （靠 fwmark 规则选表），主表空着；`/proc/net/fib_trie` 是内核 FIB 全量视图，用它补。
fn has_ipv4_address() -> bool {
    let Ok(text) = std::fs::read_to_string("/proc/net/fib_trie") else {
        // 读不到就当有：宁可多发一次请求，也别把能用的网络判成离线。
        return true;
    };
    has_ipv4_address_in(&text)
}

/// `has_ipv4_address` 的纯文本版：单抽出来是为了能拿真实 fib_trie 片段写测试。
fn has_ipv4_address_in(text: &str) -> bool {
    let mut pending: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(addr) = line.strip_prefix("|-- ") {
            pending = Some(addr.trim().to_string());
            continue;
        }
        // 形如 `/32 host LOCAL` 的前一行才是本机地址；`127.*` 是环回，不算上行。
        if line.contains("host LOCAL") {
            if let Some(addr) = pending.take() {
                if !addr.starts_with("127.") && addr != "0.0.0.0" {
                    return true;
                }
            }
        }
    }
    false
}

/// 这台机器现在有没有任何持 IPv4 路由的接口。
///
/// 跟 `pick_uplink` 里“一个都没有就留空”那个判断同一件事，但这里要的是个是非题：
/// 飞行模式、数据与 WiFi 都关的时候，把请求发出去只会白撞一轮连接超时（还要重试
/// 一次），App 那边早就不等了 —— 看起来就是「远程不通也不回退本地」。
///
/// 主表没路由不等于没网（见 `has_ipv4_address`），两样都空才算离线。
fn uplink_absent() -> bool {
    // 这条路每笔请求都会问一次，而 `candidates()` 要读 `/proc/net/route`
    // + 每个接口的 `operstate` / `physical_like` —— 几十微秒到几毫秒的纯 IO，
    // 跟“快速失败”这个目的比起来划不来。存 3 秒：飞行模式切回来时最晚 3 秒
    // 后就能重新发请求，而平时每笔都省掉这一下。
    static CACHE: Mutex<Option<(bool, Instant)>> = Mutex::new(None);
    const TTL: Duration = Duration::from_secs(3);
    if let Ok(guard) = CACHE.lock() {
        if let Some((absent, at)) = *guard {
            if at.elapsed() < TTL {
                return absent;
            }
        }
    }
    let (preferred, rest) = candidates();
    let absent = preferred.is_empty() && rest.is_empty() && !has_ipv4_address();
    if let Ok(mut guard) = CACHE.lock() {
        *guard = Some((absent, Instant::now()));
    }
    absent
}

/// Splits candidates by "does it look physical", best first inside each group.
///
/// Separate from `candidates` so a test can inject its own verdict: a dev box has
/// no `/sys/class/net`, so `physical_like` is false for everything there.
fn split_candidates(
    live: Vec<String>,
    is_physical: impl Fn(&str) -> bool,
) -> (Vec<String>, Vec<String>) {
    let mut preferred: Vec<(u8, String)> = Vec::new();
    let mut rest: Vec<(u8, String)> = Vec::new();
    for name in live {
        let ranked = (uplink_rank(&name), name);
        if is_physical(&ranked.1) {
            preferred.push(ranked);
        } else {
            rest.push(ranked);
        }
    }
    preferred.sort();
    rest.sort();
    (
        preferred.into_iter().map(|(_, name)| name).collect(),
        rest.into_iter().map(|(_, name)| name).collect(),
    )
}

/// Preference among physical uplinks: wired, then WiFi, then cellular, then
/// anything else.  Matches how Android itself ranks networks.  This only orders
/// the log output; which link is used is still decided by the probe race.
fn uplink_rank(name: &str) -> u8 {
    if name.starts_with("eth") {
        0
    } else if name.starts_with("wlan") {
        1
    } else if name.starts_with("rmnet") || name.starts_with("ccmni") || name.starts_with("pdp") {
        2
    } else {
        3
    }
}

fn http_request_with(
    client: &Client,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    timeout: Option<Duration>,
) -> Result<(u16, Vec<u8>)> {
    let method = method
        .parse::<Method>()
        .map_err(|e| anyhow!("invalid HTTP method {method}: {e}"))?;

    let mut req = client.request(method, url);
    for (k, v) in headers {
        req = req.header(k, v);
    }
    if let Some(b) = body {
        req = req.body(b.to_vec());
    }
    // 走建钥/签名这条路的小请求可以自己压一个更短的超时；大请求按客户端的默认来。
    if let Some(timeout) = timeout {
        req = req.timeout(timeout);
    }

    let resp = req
        .send()
        .with_context(|| format!("HTTP request to {url}"))?;

    let status = resp.status().as_u16();
    let body_bytes = resp
        .bytes()
        .with_context(|| format!("reading response body from {url}"))?
        .to_vec();

    Ok((status, body_bytes))
}

// ── RemoteRelay public API ─────────────────────────────────────────────

/// 取转发地址。`require_keymint_remote` 是「这条请求要不要远程 keymint 那个开关放行」：
/// KeyMint 出证/签名那条路要，SOTER 那条路不要 —— 它有自己的 `soter_remote`。
fn base_url_of(r: &config::RemoteConfig, require_keymint_remote: bool) -> Result<String> {
    if require_keymint_remote && !r.enabled {
        return Err(anyhow!("remote relay not enabled"));
    }
    if r.url.is_empty() {
        return Err(anyhow!("remote url not configured"));
    }
    Ok(r.url.trim_end_matches('/').to_string())
}

impl RemoteRelay {
    fn remote() -> Result<config::RemoteConfig> {
        let guard = config::config()
            .read()
            .map_err(|_| anyhow!("config lock poisoned"))?;
        Ok(guard.remote.clone())
    }

    /// KeyMint 出证/签名用的地址：必须「远程 keymint」这个开关是开的。
    fn base_url() -> Result<String> {
        Self::base_url_with(true)
    }

    /// SOTER 用的地址：只看 URL。SOTER 走不走远程由它自己的 `soter_remote` 决定
    /// （`soter_relay` 已经判过），这里再拿 `remote` 拦一刀就等于两个开关又绑在一起。
    fn base_url_for_soter() -> Result<String> {
        Self::base_url_with(false)
    }

    fn base_url_with(require_keymint_remote: bool) -> Result<String> {
        let r = Self::remote()?;
        base_url_of(&r, require_keymint_remote)
    }

    fn token() -> Result<String> {
        let r = Self::remote()?;
        if r.token.is_empty() {
            return Err(anyhow!("remote token not configured"));
        }
        Ok(r.token)
    }

    /// 要落哪台 B。留空时服务端用控制台配的默认设备 id，没配就按负载挑一台在线的。
    pub(crate) fn device_id() -> Result<String> {
        let r = Self::remote()?;
        Ok(r.device_id.trim().to_string())
    }

    /// POST a JSON body to a relay endpoint.  Returns `Ok(Some(json))` on 2xx
    /// with a JSON body, `Ok(None)` if the remote is unreachable/non-2xx.
    fn post_json(path: &str, body: &Value) -> Result<Option<Value>> {
        Self::post_json_at(&Self::base_url()?, path, body)
    }

    /// SOTER 专用：不要求「远程 keymint」是开的，见 [`Self::base_url_for_soter`]。
    fn post_json_soter(path: &str, body: &Value) -> Result<Option<Value>> {
        Self::post_json_at(&Self::base_url_for_soter()?, path, body)
    }

    fn post_json_at(base_url: &str, path: &str, body: &Value) -> Result<Option<Value>> {
        let url = format!("{base_url}{path}");
        // 根本没有上行就先别发：一轮 3 秒连接超时再加一次重试，App 那边早就超时
        // 放弃了，看到的就成了「远程不通也不回退」。这里直接报错，上层（attest /
        // sign / soter 那几条）立刻落到本地兜底，这也就是“快速失败”。
        if uplink_absent() {
            anyhow::bail!(
                "no interface holds an IPv4 route; skipping the remote attempt and going local"
            );
        }
        let body_str = serde_json::to_string(body)?;
        // 设备指纹：服务端拿它给私卡做首次绑定与后续一致性校验。
        // `ro.serialno` 与 `ro.boot.serialno` 两个都带上，服务端比对非空的那项。
        // IMEI1 作为第一绑手：序列号被改过、只对得上 IMEI 也放行。
        let dev_serial =
            crate::plat::resetprop::read_string_property("ro.serialno").unwrap_or_default();
        let dev_sn =
            crate::plat::resetprop::read_string_property("ro.boot.serialno").unwrap_or_default();
        let headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("X-Relay-Token".to_string(), Self::token()?),
            ("X-Device-Serial".to_string(), dev_serial),
            ("X-Device-Sn".to_string(), dev_sn),
            (
                "X-Device-Imei".to_string(),
                crate::plat::device_ids::imei1(),
            ),
        ];
        // 传输层失败（连接超时、网络抖动、TLS 握手）重试一次；HTTP 错误响应不重试。
        // 主路走 `get_client()`（按 `bind_iface` 选/验证接口），不通时退回不绑的客户端。
        let (status, resp) = match http_request_with(
            &get_client()?,
            "POST",
            &url,
            &headers,
            Some(body_str.as_bytes()),
            None,
        ) {
            Ok(v) => v,
            Err(first) => {
                log::warn!(
                    "remote {path} transport error on the bound route, retrying unbound: {first:#}"
                );
                // 这条接口刚死（Wi-Fi 掉了、切网了）：把选路缓存清掉，下一笔重新探。
                invalidate_pick();
                http_request_with(
                    &unbound_client()?,
                    "POST",
                    &url,
                    &headers,
                    Some(body_str.as_bytes()),
                    None,
                )
                .map_err(|second| anyhow!("{first:#}; retry also failed: {second:#}"))?
            }
        };
        if !(200..300).contains(&status) {
            log::warn!("remote {path} HTTP {status}");
            return Ok(None);
        }
        if resp.is_empty() {
            return Ok(None);
        }
        // A 2xx response that is not JSON is a server/protocol error, not
        // "remote unavailable" — surface it loudly instead of silently falling
        // back to the local software keybox (which would emit a self-signed
        // chain and hide the real failure).
        serde_json::from_slice(&resp)
            .map(Some)
            .map_err(|e| anyhow!("relay returned malformed JSON (status {status}): {e}"))
    }

    /// Forward an attestation request.  `challenge` is the caller's nonce.
    pub fn attest(
        challenge: &[u8],
        alias: &str,
        app_id_der: &[u8],
        params: &kmr_ta::device::RemoteAttestParams,
        cert_serial: Option<&[u8]>,
    ) -> Result<Option<Value>> {
        let mut ctx = serde_json::Map::new();
        // 调用方自带的证明密钥：让 B 端真 TEE 用这把已有的 ATTEST_KEY 原生签发
        // 子证书（`generateKey(.., AttestationKey)`）。只下发 alias 与 Subject，
        // 私钥和 keyblob 永不离开 B。
        if let Some(issuer) = &params.attestation_key {
            ctx.insert(
                "attestation_key".to_string(),
                json!({
                    "alias": issuer.alias,
                    "issuer_subject_name": base64_encode(&issuer.issuer_subject_name),
                    // 这把 AK 的出生地：服务端据此把子钥钉回同一台 B。
                    "device_id": issuer.device_id,
                    // AOSP 的 `AttestationKey.keyBlob`：B 端优先用它，找不到 session 也能签。
                    "key_blob": base64_encode(&issuer.key_blob),
                }),
            );
        }
        ctx.insert(
            "attestation_application_id".to_string(),
            Value::String(base64_encode(app_id_der)),
        );
        // RootOfTrust：**固定声明锁定 + 已验证**，不跟设备真实状态走。
        //
        // 目的是让链看起来就是一台锁着、验证过的机器；设备实际是 orange /
        // unlocked 也一样这么写。属性那边由 daemon 一并改成 locked / green，
        // 两边口径一致，检测器拿证书和 `ro.boot.flash.locked`、
        // `ro.boot.verifiedbootstate` 去比不会出现矛盾。
        //
        // RootOfTrust：key / hash 取**当刻属性**（daemon 传进来的环境变量优先，
        // 其次自己读），锁定与验证状态固定「已锁定 + 已验证」（不在代码里分两处写）。
        // 这套值早先来自 `[trust]` 配置的开机快照，属性一变就和证书对不上。
        let (vb_key, vb_hash, device_locked, verified_boot_state) =
            crate::plat::vbmeta::runtime_root_of_trust();
        ctx.insert(
            "verified_boot_key".to_string(),
            Value::String(base64_encode(&vb_key)),
        );
        ctx.insert(
            "verified_boot_hash".to_string(),
            Value::String(base64_encode(&vb_hash)),
        );
        ctx.insert("device_locked".to_string(), Value::Bool(device_locked));
        ctx.insert(
            "verified_boot_state".to_string(),
            Value::from(verified_boot_state),
        );
        ctx.insert(
            "creation_datetime_ms".to_string(),
            Value::from(Self::now_ms()),
        );
        // Forward the app's key-generation parameters (mirroring client-a) so
        // the B-side TEE mints a key matching the request, not an EC-P256 default.
        put(&mut ctx, "key_algorithm", params.key_algorithm);
        put(&mut ctx, "key_size", params.key_size);
        put(&mut ctx, "ec_curve", params.ec_curve);
        put_list(&mut ctx, "purpose", &params.purpose);
        put_list(&mut ctx, "digest", &params.digest);
        put_list(&mut ctx, "padding", &params.padding);
        put(&mut ctx, "mgf_digest", params.mgf_digest);
        put(&mut ctx, "rsa_public_exponent", params.rsa_public_exponent);
        put(
            &mut ctx,
            "certificate_subject",
            params.certificate_subject.as_deref().map(base64_encode),
        );
        put(
            &mut ctx,
            "certificate_not_before_ms",
            params.certificate_not_before_ms,
        );
        put(
            &mut ctx,
            "certificate_not_after_ms",
            params.certificate_not_after_ms,
        );
        // 时间授权：不转出去的话，服务端铸出来的链授权集里没有 400/401/402，
        // 检测器会判「密钥生效时间授权缺失」。
        put(&mut ctx, "active_datetime_ms", params.active_datetime_ms);
        put(
            &mut ctx,
            "origination_expire_ms",
            params.origination_expire_ms,
        );
        put(&mut ctx, "usage_expire_ms", params.usage_expire_ms);
        // challenge 是本端替调用方补的：中继不能拿它去写证明扩展。
        if params.synthetic_challenge {
            ctx.insert("synthetic_challenge".to_string(), Value::Bool(true));
        }
        put(
            &mut ctx,
            "certificate_serial",
            cert_serial.map(base64_encode),
        );
        // Forward the requesting security level (1 = TEE, 2 = StrongBox) so the
        // relay tags the attestation extension the same way the A-side reported
        // it. Without this a STRONGBOX request minted remotely is mislabelled as
        // TEE (the relay's `attestation_security_level` default is 1).
        put(
            &mut ctx,
            "attestation_security_level",
            params.security_level.map(i64::from),
        );
        // User-authentication / authorization-list entries the app asked for, as
        // `[tag, value]` pairs (502/503/504/505/506/507/508/509; the value is
        // only meaningful for 504 USER_AUTH_TYPE and 505 AUTH_TIMEOUT, the rest
        // are presence markers). The A-side software KeyMint does enforce the
        // policy locally, but the *attestation* is minted remotely, so the
        // entries have to travel with the request: a leaf that says
        // `NO_AUTH_REQUIRED` for a key created with
        // `setUserAuthenticationRequired(true)` contradicts itself, and one
        // without `USER_AUTH_TYPE`/`AUTH_TIMEOUT` drops the policy — both are
        // detectable from an app (TrustAttestor:
        // `hardware.attestation.user_auth_metadata` / `user_auth_policy`).
        // The server keybox layer writes every tag here except 502 (AOSP emits
        // the SID for `importWrappedKey()` only); the B-side real TEE needs 502
        // as well.
        if !params.user_auth.is_empty() {
            ctx.insert(
                "user_auth".to_string(),
                Value::Array(
                    params
                        .user_auth
                        .iter()
                        .map(|(tag, value)| json!([*tag, *value]))
                        .collect(),
                ),
            );
        }
        // Device-ID attestation (KM_TAG_ATTESTATION_ID_*, 710..717 + 723 second
        // IMEI). Values are the A-side's own (config `[device]`), picked and
        // validated by the TA — the caller's declared values are never trusted.
        // Without these the relay-minted leaf carries no device properties at
        // all and self-check apps report `hardware.attestation.device_properties`.
        // 只铸证：把本机的叶子公钥送上去，让中继用对应级别的身份 keybox 签一张
        // 叶子证书就收工 —— 私钥、auth 校验、签名都留在本机。
        if let Some(spki) = params
            .subject_public_key
            .as_deref()
            .filter(|v| !v.is_empty())
        {
            ctx.insert(
                "subject_public_key".to_string(),
                Value::String(base64_encode(spki)),
            );
        }
        // UNIQUE_ID：AOSP 的 KeyDescription 有一栏专门放它，不转发就永远空着。
        if let Some(id) = params.unique_id.as_deref().filter(|v| !v.is_empty()) {
            ctx.insert("unique_id".to_string(), Value::String(base64_encode(id)));
        }
        if !params.attestation_ids.is_empty() {
            ctx.insert(
                "attestation_ids".to_string(),
                Value::Array(
                    params
                        .attestation_ids
                        .iter()
                        .map(|(tag, value)| json!([*tag, base64_encode(value)]))
                        .collect(),
                ),
            );
        }
        // Forward the device's OS version + security patch level so the relay
        // can emit KM_TAG_OS_VERSION (705) / KM_TAG_OS_PATCH_LEVEL (706) in the
        // teeEnforced authorization list. Software attestations that omit these
        // two tags are flagged as tampered by self-check apps (e.g. 密钥认证
        // 1.7's `checkTagOrderMisordered` requires 704/705/706 all present).
        // Read the config once for the fields this request needs, then release
        // the lock immediately: `device_id()` / `get_client()` below take the
        // same lock again, and a hot reload waiting for the write lock would
        // deadlock with a nested read held on this thread.
        //
        // The patch snapshot is consistent with `cfg` by construction rather
        // than by a generation check here: `apply_runtime_config_update`
        // builds the snapshot from the candidate config and installs it while
        // holding the config write lock, immediately before publishing that
        // config.  So any reader holding this read lock observes a snapshot
        // built from the config it just read — or a *newer* one if a second
        // publish landed in between, which is still a consistent pair.
        // In-memory read only: no file or property I/O on the attestation path.
        let (os_version, patch_levels) = {
            let cfg = config::config().read().ok();
            let cfg = cfg.as_deref();
            let os_version = match cfg {
                Some(g) => (g.trust.os_version.max(0) as u32) * 10000,
                None => {
                    (kmr_common::android_version::android_major_version().unwrap_or(16) as u32)
                        * 10000
                }
            };
            let patch_levels = crate::pif_state::snapshot().patch_levels;
            (os_version, patch_levels)
        };
        if os_version > 0 {
            ctx.insert("os_version".to_string(), Value::from(os_version));
        }
        // A 端自己的版本。B 端拿它当闸门：低于 1.7.0 的老客户端不认识「跟随补丁日期」
        // 这套（上报的 vendor/boot 格式也还是旧的 YYYYMM），遇到就只当普通请求处理，
        // 不去改属性、不弹 HAL。
        ctx.insert(
            "client_version".to_string(),
            Value::from(env!("CARGO_PKG_VERSION")),
        );
        // 本机对外宣称的 KeyMint 版本也带上。服务端 keybox 层读不到这两个字段时
        // 只能按 `os_version` 猜，猜出来的 attestationVersion/keymasterVersion 未必
        // 等于本机 HAL 的；同一台设备的 EC/RSA 两条认证只要一条走 keybox、另一条
        // 走真机 TEE，画像就对不上（TrustAttestor:
        // `hardware.attestation.algorithm_differential`）。
        let record_version =
            crate::plat::keymint_profile::advertised_version(params.security_level.unwrap_or(1));
        if record_version > 0 {
            ctx.insert(
                "attest_record_version".to_string(),
                Value::from(i64::from(record_version)),
            );
            ctx.insert(
                "keymint_record_version".to_string(),
                Value::from(i64::from(record_version)),
            );
        }
        // Patch levels come from the low-frequency cache: the PIF profile's
        // date when PIF is enabled, otherwise the config-derived device values.
        // Both are read straight from the in-memory snapshot installed under
        // the config write lock (see above), so this path performs no file or
        // property I/O.
        if let Some(patch) = patch_levels.os {
            ctx.insert("os_patch_level".to_string(), Value::from(patch));
        }
        if let Some(patch) = patch_levels.vendor {
            ctx.insert("vendor_patch_level".to_string(), Value::from(patch));
        }
        if let Some(patch) = patch_levels.boot {
            ctx.insert("boot_patch_level".to_string(), Value::from(patch));
        }
        // MODULE_HASH (KeyMint tag 724): the local software keybox path already
        // receives the APEX module-info digest through
        // `SetAdditionalAttestationInfo`, but the relay never saw it, so the
        // minted leaf omitted `[724]` while `getSupplementaryAttestationInfo`
        // still returned the local bundle.  Forward it verbatim.
        if let Some(hash) = params.module_hash.as_deref().filter(|h| !h.is_empty()) {
            ctx.insert("module_hash".to_string(), Value::from(base64_encode(hash)));
        }
        // The B-side reads `device_attest_context` (nested form) for the
        // appid and optional serial; the full key params are passed through.
        let body = json!({
            "challenge": base64_encode(challenge),
            "alias": alias,
            "device_id": Self::device_id()?,
            "device_attest_context": Value::Object(ctx),
        });
        Self::post_json("/api/attest/", &body)
    }

    /// Millis since epoch (used for `creation_datetime_ms`).
    fn now_ms() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }

    /// Forward a sign request for a remote key.
    ///
    /// `key_device` = 这把钥匙铸在哪台 B（keyblob 的 `RemoteRef::device_id`）。服务端
    /// 据此把请求钉回那一台：另一台没有这把私钥，换台只会报 `no key for alias`。
    pub fn sign(
        alias: &str,
        data: &[u8],
        algorithm: &str,
        key_device: Option<&str>,
    ) -> Result<Option<Value>> {
        let mut body = json!({
            "alias": alias,
            "data": base64_encode(data),
            "algorithm": algorithm,
            "device_id": Self::device_id()?,
        });
        if let Some(owner) = key_device.filter(|d| !d.is_empty()) {
            body["key_device_id"] = Value::from(owner);
        }
        Self::post_json("/api/sign/", &body)
    }

    /// Forward a decrypt request for a remote key.
    pub fn decrypt(
        alias: &str,
        data: &[u8],
        algorithm: &str,
        key_device: Option<&str>,
    ) -> Result<Option<Value>> {
        let mut body = json!({
            "alias": alias,
            "data": base64_encode(data),
            "algorithm": algorithm,
            "device_id": Self::device_id()?,
        });
        if let Some(owner) = key_device.filter(|d| !d.is_empty()) {
            body["key_device_id"] = Value::from(owner);
        }
        Self::post_json("/api/decrypt/", &body)
    }

    /// Forward an ECDH agreement for a remote key (`data` = peer public key SPKI).
    pub fn agree(
        alias: &str,
        data: &[u8],
        algorithm: &str,
        key_device: Option<&str>,
    ) -> Result<Option<Value>> {
        let mut body = json!({
            "alias": alias,
            "data": base64_encode(data),
            "algorithm": algorithm,
            "device_id": Self::device_id()?,
        });
        if let Some(owner) = key_device.filter(|d| !d.is_empty()) {
            body["key_device_id"] = Value::from(owner);
        }
        Self::post_json("/api/agree/", &body)
    }

    /// Forward one SOTER operation to a B-side device.
    ///
    /// `payload` is the operation plus its arguments (`{"op": "export_ask_public_key",
    /// "uid": 10373, ...}`); `device_id` is filled in here so the server prefers a
    /// B端 carrying this device's own id and otherwise load-balances to another one
    /// that reported SOTER support.
    ///
    /// `Ok(None)` means no B-side can serve SOTER right now — the server answers a
    /// capability error (`no B-side device reporting SOTER support is online`, or
    /// the chosen device's own HAL error) and this method maps it to "not
    /// available", so the caller falls back to whatever it does without
    /// forwarding instead of inventing an answer.
    pub fn soter(payload: &Value) -> Result<Option<Value>> {
        let mut body = match payload.as_object() {
            Some(map) => map.clone(),
            None => return Err(anyhow!("soter payload must be a JSON object")),
        };
        body.insert("device_id".to_string(), Value::from(Self::device_id()?));
        Self::post_json_soter("/api/soter/", &Value::Object(body))
    }
}

fn base64_encode(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// 可选字段：有值才写。
fn put<V: Into<Value>>(ctx: &mut serde_json::Map<String, Value>, key: &str, value: Option<V>) {
    if let Some(v) = value {
        ctx.insert(key.to_string(), v.into());
    }
}

/// 非空列表才写。
fn put_list<T: Copy + Into<Value>>(
    ctx: &mut serde_json::Map<String, Value>,
    key: &str,
    items: &[T],
) {
    if !items.is_empty() {
        ctx.insert(
            key.to_string(),
            Value::Array(items.iter().copied().map(Into::into).collect()),
        );
    }
}

/// 读一个属性，但**优先用 daemon 启动时传进来的环境变量**。
///
/// 为什么：keymint 自己读属性不可靠 —— `rsproperties` 在静态进程里拿不到属性区，
/// 失败后要 exec 一次 resetprop 兜底，那可是 fork。daemon 是 shell 域，开机时
/// `getprop` 读一次就够了：这几个属性运行期几乎不变（只有刷机 / 改伪装参数才变，
/// 而那时 keymint 会被 daemon 重启）。于是正常路径**一次 fork 都没有**。
///
/// 环境变量没传（手动启动、旧 daemon）就退回真实读属性。
fn patch_property(env: &str, prop: &str) -> Option<String> {
    crate::plat::vbmeta::value_from_file_or_env(env)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .or_else(|| crate::plat::resetprop::read_string_property(prop))
}

/// PIF's single `YYYY-MM-DD` date expanded to the three numeric patch levels.
///
/// The PIF profile carries one date, but attestation has three levels:
/// `os_patch_level` is YYYYMM (tag 706), while `vendor_patch_level` (718) and
/// `boot_patch_level` (719) are YYYYMMDD. All three must describe the same
/// patch date, so one date yields `(YYYYMM, YYYYMMDD, YYYYMMDD)`.
///
/// This is the single expansion used by both the remote relay (`remote`) and
/// the local TA (`keymaster::keymint_device`), so a device that mints one
/// certificate locally and another through the relay reports identical dates.
pub(crate) fn pif_patch_levels(patch: &str) -> Option<(u32, u32, u32)> {
    pif_patch_levels_from(patch, patch, patch)
}

pub(crate) fn pif_patch_levels_from(os: &str, vendor: &str, boot: &str) -> Option<(u32, u32, u32)> {
    Some((
        patch_level_to_yyyymm(os)?,
        patch_level_to_yyyymmdd(vendor)?,
        patch_level_to_yyyymmdd(boot)?,
    ))
}

/// Read the normal (non-PIF) three patch levels from `cfg`, using the same
/// sources and precedence the remote attestation context used to read on every
/// request.
///
/// Callers pass the config snapshot they are working from rather than letting
/// this read the live config.  The PIF cache builds this once per config
/// publish (under the config write lock) and stores the result in the snapshot,
/// so the request path reads those numbers from memory instead of hitting
/// properties here.
pub(crate) fn current_patch_levels_for_config(
    cfg: &config::Config,
) -> (Option<u32>, Option<u32>, Option<u32>) {
    patch_levels_from_config(cfg)
}

fn patch_levels_from_config(cfg: &config::Config) -> (Option<u32>, Option<u32>, Option<u32>) {
    // 三处补丁都以 daemon 落的 `patch.state` 为准：属性、出证、上报同一份。
    // 直接读 ro.boot.* 会把上一轮远端证书同步刷上去的值原样发回去，形成自锁
    // （远端签 11-05 → 守护刷属性 → 下次上报 11-05 → 远端照做）。
    if let Some(levels) = crate::patch_policy::read_state() {
        let os = levels.os.as_deref().and_then(patch_level_to_yyyymm);
        let vendor = levels.vendor.as_deref().and_then(patch_level_to_yyyymmdd);
        let boot = levels.boot.as_deref().and_then(patch_level_to_yyyymmdd);
        if os.is_some() || vendor.is_some() || boot.is_some() {
            return (os, vendor, boot);
        }
    }
    // 兜底：patch.state 还没有（刚装完、daemon 还没跑过）时按老路子取。
    let os = patch_level_to_yyyymm(&cfg.trust.os_patchlevel).or_else(|| {
        patch_property("OMMEGA_PATCH_SECURITY", "ro.build.version.security_patch")
            .as_deref()
            .and_then(patch_level_to_yyyymm)
    });
    let vendor = patch_property("OMMEGA_PATCH_VENDOR", "ro.vendor.build.security_patch")
        .as_deref()
        .and_then(patch_level_to_yyyymmdd)
        .or_else(|| patch_level_to_yyyymmdd(&cfg.trust.vendor_patchlevel))
        .or(os);
    let boot = patch_property("OMMEGA_PATCH_BOOT", "ro.boot.image.build.security_patch")
        .or_else(|| patch_property("OMMEGA_PATCH_BOOT", "ro.boot.build.security_patch"))
        .or_else(|| {
            (!matches!(cfg.trust.boot_patchlevel.trim(), "auto" | "latest"))
                .then(|| cfg.trust.boot_patchlevel.clone())
        })
        .as_deref()
        .and_then(patch_level_to_yyyymmdd)
        .or(os);
    (os, vendor, boot)
}
/// Convert a "YYYY-MM-DD" patch level string to the YYYYMM integer the relay
/// expects for KM_TAG_OS_PATCH_LEVEL (706).
pub(crate) fn patch_level_to_yyyymm(value: &str) -> Option<u32> {
    let s = value.trim();
    // 属性值不做任何假设：ROM 会写成 "2026-8"，也可能被写进别的东西。直接按字节
    // 切片一旦越界或落在非 char 边界就 panic，而 release 是 panic=abort —— 一笔
    // generateKey 就能把整个 keystore 打死。先卡成纯数字+-，再按段解析。
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        return None;
    }
    let mut parts = s.split('-');
    let head = parts.next()?;
    let (year, month) = if head.len() == 4 {
        let month = parts.next()?;
        (head.parse::<u32>().ok()?, month.parse::<u32>().ok()?)
    } else if head.len() == 6 {
        // 裸 "YYYYMM"
        (
            head.get(0..4)?.parse::<u32>().ok()?,
            head.get(4..6)?.parse::<u32>().ok()?,
        )
    } else {
        return None;
    };
    if (1..=12).contains(&month) {
        return Some(year * 100 + month);
    }
    None
}

/// "YYYY-MM-DD" 的补丁日期转成 relay 要的 YYYYMMDD 整数（718/719 用这个格式，706 是 YYYYMM）。
pub(crate) fn patch_level_to_yyyymmdd(value: &str) -> Option<u32> {
    let s = value.trim();
    // 带破折号的写法：给了日就用它（哪怕是 05），没给日才补 01。
    if s.as_bytes().get(4) == Some(&b'-') {
        let mut parts = s.split('-');
        let year = parts.next()?.parse::<u32>().ok()?;
        let month = parts.next()?.parse::<u32>().ok()?;
        let day = match parts.next() {
            Some(d) => d.parse::<u32>().ok()?,
            None => 1,
        };
        if parts.next().is_some() {
            return None;
        }
        if (1..=12).contains(&month) && (1..=31).contains(&day) {
            return Some(year * 10000 + month * 100 + day);
        }
        return None;
    }
    match s.len() {
        // 裸 YYYYMMDD
        8 => {
            let v = s.parse::<u32>().ok()?;
            let (month, day) = ((v / 100) % 100, v % 100);
            ((1..=12).contains(&month) && (1..=31).contains(&day)).then_some(v)
        }
        // 裸 YYYYMM：缺日，补 01
        6 => {
            let v = s.parse::<u32>().ok()?;
            ((1..=12).contains(&(v % 100))).then_some(v * 100 + 1)
        }
        // 其它交给月级帮工（它接受 "2026-8" 这类），同样只在缺日时补 01。
        _ => patch_level_to_yyyymm(s).map(|v| v * 100 + 1),
    }
}

/// Convenience: `true` if remote relay is enabled in config.
pub fn remote_enabled() -> bool {
    match config::config().read() {
        Ok(g) => g.remote.enabled && !g.remote.url.is_empty(),
        Err(_) => false,
    }
}

/// SOTER 是否走远程：跟 KeyMint 的 `remote_enabled()` 完全独立，各自一个开关。
///
/// SOTER 转发只看 `soter_remote`，出证只看 `remote`；URL 空则两边都发不出去。
pub fn soter_remote_enabled() -> bool {
    match config::config().read() {
        Ok(g) => g.remote.soter_remote && !g.remote.url.is_empty(),
        Err(_) => false,
    }
}

/// Convenience: `true` if the remote chain may fall back to local processing.
///
/// The flat A-side config spells this `local_hw` (`RemoteConfig::fallback_local`
/// is what the WebUI writes under that name); a lock poisoned by another thread
/// means we cannot tell, and the legacy client-a behaviour always fell back, so
/// answer `true`.
pub fn fallback_local() -> bool {
    match config::config().read() {
        Ok(g) => g.remote.fallback_local,
        Err(_) => true,
    }
}

// ── 认证绑定 key 的落点策略 ────────────────────────────────────────────

/// 中继 `/api/health/` 报的 `auth_bound` 缓存多久。这是运维在控制台改的策略，
/// 分钟级足够新；每笔建钥都去问一次就太贵了。
const AUTH_BOUND_TTL: Duration = Duration::from_secs(60);
/// 拿不到策略（旧中继没这个字段 / 网络不通）时的退避：这段时间一律按本地走，
/// 也就是改这一版之前的行为，不会因为问不到就把认证绑定的钥匙送去远程。
const AUTH_BOUND_FAIL_TTL: Duration = Duration::from_secs(30);
/// 问 `auth_bound` 那笔 `/api/health/` 的上限。它跑在 TA 的建钥路径上，中继卡住时
/// 最多等这么久就按「取不到」处理，别把一次 generateKey 拖成客户端读超时。
const AUTH_BOUND_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy)]
struct AuthBoundCache {
    at: Instant,
    /// `None` = 上一次没问到。
    route: Option<kmr_ta::device::AuthBoundRoute>,
}

static AUTH_BOUND_CACHE: Mutex<Option<AuthBoundCache>> = Mutex::new(None);

/// 认证绑定（504/505）的 key 该在哪铸证。问中继，问不到就当本地。
fn auth_bound_route() -> kmr_ta::device::AuthBoundRoute {
    if !remote_enabled() {
        return kmr_ta::device::AuthBoundRoute::Local;
    }
    let now = Instant::now();
    if let Ok(guard) = AUTH_BOUND_CACHE.lock() {
        if let Some(hit) = *guard {
            let ttl = if hit.route.is_some() {
                AUTH_BOUND_TTL
            } else {
                AUTH_BOUND_FAIL_TTL
            };
            if now.duration_since(hit.at) < ttl {
                return hit.route.unwrap_or_default();
            }
        }
    }
    let route = fetch_auth_bound();
    if let Ok(mut guard) = AUTH_BOUND_CACHE.lock() {
        *guard = Some(AuthBoundCache { at: now, route });
    }
    if route.is_none() {
        log::debug!("relay auth_bound policy unavailable; treating as local");
    }
    route.unwrap_or_default()
}

/// 读 `/api/health/` 里的 `auth_bound`（`server` / `device` / `local`）。
fn fetch_auth_bound() -> Option<kmr_ta::device::AuthBoundRoute> {
    let url = format!("{}/api/health/", RemoteRelay::base_url().ok()?);
    let client = get_client().ok()?;
    let headers = vec![("X-Relay-Token".to_string(), RemoteRelay::token().ok()?)];
    // 这笔探针跑在建钥路径上（TA 里同步调用）：中继卡住时最多等 3 秒，拿不到就按
    // 本地走，不能让它把一次 generateKey 拖到客户端读超时。
    let (status, body) = http_request_with(
        &client,
        "GET",
        &url,
        &headers,
        None,
        Some(AUTH_BOUND_PROBE_TIMEOUT),
    )
    .ok()?;
    if !(200..300).contains(&status) {
        log::debug!("relay health returned HTTP {status}");
        return None;
    }
    let v: Value = serde_json::from_slice(&body).ok()?;
    let route = match v.get("auth_bound").and_then(Value::as_str)? {
        "server" => kmr_ta::device::AuthBoundRoute::Server,
        "device" => kmr_ta::device::AuthBoundRoute::Device,
        "local" => kmr_ta::device::AuthBoundRoute::Local,
        other => {
            log::debug!("relay auth_bound policy {other:?} unknown; treating as local");
            return None;
        }
    };
    log::info!("relay auth_bound policy = {route:?}");
    Some(route)
}

/// Adapts [`RemoteRelay`] to the TA's [`kmr_ta::device::RemoteBackend`] trait.
pub struct RemoteRelayBackend;

impl kmr_ta::device::RemoteBackend for RemoteRelayBackend {
    fn auth_bound_route(&self) -> kmr_ta::device::AuthBoundRoute {
        auth_bound_route()
    }

    fn attest(
        &self,
        challenge: &[u8],
        app_id_der: &[u8],
        alias: &str,
        cert_serial: Option<&[u8]>,
        params: &kmr_ta::device::RemoteAttestParams,
    ) -> Result<Option<kmr_ta::device::RemoteAttestChain>, kmr_common::Error> {
        // Transport-level failure (connect timeout / network unreachable / TLS
        // handshake) means the relay is unavailable — report `Ok(None)` so the
        // TA falls back to the local software keybox (matching client-a, which
        // treats an unreachable remote as "do it locally").
        let resp = match RemoteRelay::attest(challenge, alias, app_id_der, params, cert_serial) {
            Ok(resp) => resp,
            Err(e) => {
                log::warn!("remote relay unavailable, falling back to local: {e:#}");
                return Ok(None);
            }
        };
        let Some(resp) = resp else {
            return Ok(None);
        };
        // The relay wraps the result as `{ result: { cert_chain: [...] } }`.
        let result = resp.get("result").cloned().unwrap_or(resp);
        // Smart-mode StrongBox policy: when the relay decides the B device HAS a
        // StrongBox HAL but cannot deliver (attestation keys not provisioned /
        // hardware type unavailable), it returns a 200 body carrying the B error
        // verbatim plus a `relay_error_kind` marker. That must reach the calling
        // app as a real KeyMint error — NOT fall back to the local software
        // keybox, which would mint a StrongBox-level chain from the A-side's own
        // keybox and hide the true device state. Only these marked responses
        // error out; every other failure keeps returning `Ok(None)` so the local
        // fallback path (incl. Smart-mode branch 4) is unchanged.
        let kind = result.get("relay_error_kind").and_then(Value::as_str);
        if let Some(kind) = kind {
            let msg = result
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("relay: StrongBox attestation refused by B device");
            log::warn!("remote StrongBox attestation refused by B device (kind={kind}): {msg}");
            return Err(match kind {
                "strongbox_unprovisioned" => {
                    kmr_common::km_err!(AttestationKeysNotProvisioned, "{msg}")
                }
                "strongbox_unavailable" => {
                    kmr_common::km_err!(HardwareTypeUnavailable, "{msg}")
                }
                // 服务端那层也有这把证明密钥的 session 才能代签子证书。session
                // 没了（被淘汰 / 换过层 / 服务端重启过）就不能再用它签，也不能偷
                // 换别的签发密钥。回 InvalidKeyBlob 让 keystore2 / 应用把这把
                // 证明密钥作废重建，而不是笼统的 UnknownError 一直重试。
                "issuer_missing" => kmr_common::km_err!(InvalidKeyBlob, "{msg}"),
                // 认证绑定 key 的「只铸证」请求被策略挡下（物理模式默认就是这条）：
                // 这不是错误，本地出证就是合法落点。
                "chain_only_refused" => {
                    log::info!("relay declined cert-only attestation ({msg}); minting locally");
                    return Ok(None);
                }
                _ => kmr_common::km_err!(UnknownError, "{msg}"),
            });
        }
        let chain = match result.get("cert_chain") {
            Some(Value::Array(certs)) => certs
                .iter()
                .filter_map(|c| c.as_str())
                .filter_map(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
                .collect::<Vec<Vec<u8>>>(),
            _ => Vec::new(),
        };
        if chain.is_empty() {
            log::warn!("remote attest returned empty cert chain");
            return Ok(None);
        }
        // 显式委派拿到只有一张的链，说明签发密钥不是调用方指定那把，按 InvalidKeyBlob 处理。
        if params.attestation_key.is_some() && chain.len() < 2 {
            log::warn!(
                "remote delegation returned {} certs only; treating the issuer as gone",
                chain.len()
            );
            return Err(kmr_common::km_err!(
                InvalidKeyBlob,
                "remote delegation returned no issuer certificate; the attestation key must be recreated"
            ));
        }
        // 这张链是哪台 B 铸的：记下来，以后拿这把 AK 签子钥得回到同一台。
        let born_on = result
            .get("device_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        Ok(Some((chain, born_on)))
    }

    fn sign(
        &self,
        alias: &str,
        data: &[u8],
        algorithm: &str,
        key_device: Option<&str>,
    ) -> Result<Option<Vec<u8>>, kmr_common::Error> {
        let Some(resp) = RemoteRelay::sign(alias, data, algorithm, key_device)
            .map_err(|e| kmr_common::km_err!(UnknownError, "remote sign: {e:#}"))?
        else {
            return Ok(None);
        };
        let result = resp.get("result").cloned().unwrap_or(resp);
        // 远端回「这个 alias 的私钥不在我这」时把原因带出去，让调用方回 KEY_NOT_FOUND。
        if let Some(kind) = result.get("relay_error_kind").and_then(Value::as_str) {
            let msg = result
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("relay sign refused");
            log::warn!("remote sign refused (kind={kind}): {msg}");
            return Err(match kind {
                // 真机上「attest key 的 blob 指向的钥匙已经不在」就是 INVALID_KEY_BLOB，
                // 调用方据此作废并重建，而不是一直把它当 -1000 重试。
                "key_not_found" => kmr_common::km_err!(InvalidKeyBlob, "{msg}"),
                // 钥匙所在的那台 B 暂时离线：这是「那台机器不在线」，不是「钥匙没了」。
                // 不能跟着 key_not_found 一起作废钥匙，交回可重试的 -1000 就行。
                "key_device_offline" => kmr_common::km_err!(UnknownError, "{msg}"),
                _ => kmr_common::km_err!(UnknownError, "{msg}"),
            });
        }
        let sig_b64 = result
            .get("signature")
            .or_else(|| result.get("data"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                kmr_common::km_err!(UnknownError, "remote sign response missing signature")
            })?;
        let sig = base64::engine::general_purpose::STANDARD
            .decode(sig_b64)
            .map_err(|e| kmr_common::km_err!(UnknownError, "bad remote signature base64: {e}"))?;
        Ok(Some(sig))
    }

    fn decrypt(
        &self,
        alias: &str,
        data: &[u8],
        algorithm: &str,
        key_device: Option<&str>,
    ) -> Result<Option<Vec<u8>>, kmr_common::Error> {
        let Some(resp) = RemoteRelay::decrypt(alias, data, algorithm, key_device)
            .map_err(|e| kmr_common::km_err!(UnknownError, "remote decrypt: {e:#}"))?
        else {
            return Ok(None);
        };
        let result = resp.get("result").cloned().unwrap_or(resp);
        // 跟 `sign` 同理：钥匙不存在的确定答复要原样带出去，不能退成 -1000。
        if let Some(kind) = result.get("relay_error_kind").and_then(Value::as_str) {
            let msg = result
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("relay decrypt refused");
            log::warn!("remote decrypt refused (kind={kind}): {msg}");
            return Err(match kind {
                "key_not_found" => kmr_common::km_err!(InvalidKeyBlob, "{msg}"),
                // 同上：设备不在线不算钥匙丢了。
                "key_device_offline" => kmr_common::km_err!(UnknownError, "{msg}"),
                _ => kmr_common::km_err!(UnknownError, "{msg}"),
            });
        }
        let plain_b64 = result.get("data").and_then(Value::as_str).ok_or_else(|| {
            kmr_common::km_err!(UnknownError, "remote decrypt response missing data")
        })?;
        let plain = base64::engine::general_purpose::STANDARD
            .decode(plain_b64)
            .map_err(|e| kmr_common::km_err!(UnknownError, "bad remote decrypt base64: {e}"))?;
        Ok(Some(plain))
    }

    fn agree(
        &self,
        alias: &str,
        data: &[u8],
        algorithm: &str,
        key_device: Option<&str>,
    ) -> Result<Option<Vec<u8>>, kmr_common::Error> {
        let Some(resp) = RemoteRelay::agree(alias, data, algorithm, key_device)
            .map_err(|e| kmr_common::km_err!(UnknownError, "remote agree: {e:#}"))?
        else {
            return Ok(None);
        };
        let result = resp.get("result").cloned().unwrap_or(resp);
        if let Some(kind) = result.get("relay_error_kind").and_then(Value::as_str) {
            let msg = result
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("relay agree refused");
            log::warn!("remote agree refused (kind={kind}): {msg}");
            return Err(match kind {
                "key_not_found" => kmr_common::km_err!(InvalidKeyBlob, "{msg}"),
                // 同上：设备不在线不算钥匙丢了。
                "key_device_offline" => kmr_common::km_err!(UnknownError, "{msg}"),
                _ => kmr_common::km_err!(UnknownError, "{msg}"),
            });
        }
        let secret_b64 = result
            .get("secret")
            .or_else(|| result.get("data"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                kmr_common::km_err!(UnknownError, "remote agree response missing secret")
            })?;
        let secret = base64::engine::general_purpose::STANDARD
            .decode(secret_b64)
            .map_err(|e| kmr_common::km_err!(UnknownError, "bad remote agree base64: {e}"))?;
        Ok(Some(secret))
    }

    fn enabled(&self) -> bool {
        remote_enabled()
    }

    fn fallback_local(&self) -> bool {
        fallback_local()
    }
}

#[cfg(test)]
mod iface_choice_tests {
    use super::*;

    /// SOTER 走不走远程只看它自己的开关，地址照常要拿。
    #[test]
    fn soter_url_does_not_need_the_keymint_remote_switch() {
        let r = config::RemoteConfig {
            enabled: false,
            url: "https://example.com:8443/".to_string(),
            ..Default::default()
        };
        assert_eq!(base_url_of(&r, false).unwrap(), "https://example.com:8443");
        assert!(base_url_of(&r, true).is_err());
    }

    #[test]
    fn an_empty_url_is_still_an_error_for_both() {
        let r = config::RemoteConfig::default();
        assert!(base_url_of(&r, false).is_err());
        assert!(base_url_of(&r, true).is_err());
    }

    #[test]
    fn bind_iface_spellings_map_to_the_right_choice() {
        assert_eq!(classify_bind_iface(""), BindChoice::Auto);
        assert_eq!(classify_bind_iface("  auto "), BindChoice::Auto);
        assert_eq!(classify_bind_iface("none"), BindChoice::Never);
        assert_eq!(classify_bind_iface("OFF"), BindChoice::Never);
        assert_eq!(classify_bind_iface("always"), BindChoice::Always);
        assert_eq!(classify_bind_iface("On"), BindChoice::Always);
        assert_eq!(
            classify_bind_iface(" wlan0 "),
            BindChoice::Named("wlan0".to_string())
        );
        // A real device name that happens to start with a keyword must not be
        // mistaken for the keyword itself.
        assert_eq!(
            classify_bind_iface("offload0"),
            BindChoice::Named("offload0".to_string())
        );
        assert_eq!(
            classify_bind_iface("ccmni0"),
            BindChoice::Named("ccmni0".to_string())
        );
    }

    #[test]
    fn never_binds() {
        assert_eq!(desired_iface("none", "http://1.2.3.4:10886"), None);
        assert_eq!(desired_iface("off", ""), None);
    }

    /// A name list is not what decides any more: whatever the kernel calls a
    /// device, it still gets tried — the strange names simply land in the second
    /// round instead of being thrown away.
    #[test]
    fn candidate_grouping_only_asks_the_kernel() {
        let live: Vec<String> = ["vgate0", "wlan0", "rmnet_data3", "something0"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        // Stand-in verdict: only wlan0 has a `device` link.
        let (preferred, rest) = split_candidates(live, |n| n == "wlan0");
        assert_eq!(preferred, vec!["wlan0"]);
        // Nothing was dropped, it is only queued for round two.
        assert_eq!(rest, vec!["rmnet_data3", "something0", "vgate0"]);
    }

    #[test]
    fn host_without_sysfs_reports_nothing_physical() {
        // A dev box has no `/sys/class/net`; unreadable counts as "not physical",
        // which only pushes the device to the second round.
        #[cfg(not(target_os = "android"))]
        assert!(!physical_like("wlan0"));
    }

    #[test]
    fn wired_beats_wifi_beats_cellular() {
        assert!(uplink_rank("eth0") < uplink_rank("wlan0"));
        assert!(uplink_rank("wlan0") < uplink_rank("rmnet_data3"));
        assert!(uplink_rank("rmnet_data0") < uplink_rank("something0"));
    }

    /// The probe must hit the liveness endpoint, not the root: only `/api/ping/`
    /// answers a body that identifies the relay.
    #[test]
    fn the_probe_goes_to_the_liveness_endpoint() {
        assert_eq!(
            probe_url("http://1.2.3.4:10886"),
            "http://1.2.3.4:10886/api/ping/"
        );
        // A trailing slash on the configured URL must not double up.
        assert_eq!(
            probe_url("http://1.2.3.4:10886/"),
            "http://1.2.3.4:10886/api/ping/"
        );
    }

    /// The reported failure: the phone is joined to a WiFi network with no
    /// upstream, so `wlan0` holds a lease and looks healthy while nothing sent
    /// through it arrives.  It never answers the probe, so it loses the race on
    /// its own and cellular carries the traffic — no ranking involved.
    #[test]
    fn a_wifi_link_with_no_upstream_loses_the_race() {
        let cands = vec!["wlan0".to_string(), "rmnet_data2".to_string()];
        let probe: Arc<dyn Fn(&str) -> bool + Send + Sync> =
            Arc::new(|name: &str| name == "rmnet_data2");
        assert_eq!(race_with(&cands, probe).as_deref(), Some("rmnet_data2"));
    }

    /// The link that answers first wins, whatever its name — this is what makes
    /// the choice follow the network rather than a fixed preference.
    #[test]
    fn the_faster_link_wins_the_race() {
        let cands = vec!["wlan0".to_string(), "rmnet_data2".to_string()];
        let probe: Arc<dyn Fn(&str) -> bool + Send + Sync> = Arc::new(|name: &str| {
            if name == "wlan0" {
                std::thread::sleep(Duration::from_millis(250));
            }
            true
        });
        assert_eq!(race_with(&cands, probe).as_deref(), Some("rmnet_data2"));
    }

    /// A lone candidate is probed like any other: if it cannot reach the relay
    /// the socket stays unbound, which beats pinning a link that carries nothing.
    #[test]
    fn a_single_uplink_is_probed_too() {
        let probe: Arc<dyn Fn(&str) -> bool + Send + Sync> = Arc::new(|_: &str| false);
        assert_eq!(race_with(&["wlan0".to_string()], probe), None);
    }

    /// If nothing answers, the socket is left unbound instead of pinned to a
    /// link that just proved it cannot reach the relay — pinning one anyway is
    /// the original bug.
    #[test]
    fn when_nothing_answers_the_socket_is_left_unbound() {
        let cands = vec!["wlan0".to_string(), "rmnet_data2".to_string()];
        let dead: Arc<dyn Fn(&str) -> bool + Send + Sync> = Arc::new(|_: &str| false);
        assert_eq!(race_with(&cands, dead), None);
    }

    /// An empty candidate list is not a race at all — and must not make the
    /// caller wait for a timeout that can never be won.
    #[test]
    fn no_candidates_is_not_a_race() {
        let probe: Arc<dyn Fn(&str) -> bool + Send + Sync> =
            Arc::new(|_: &str| panic!("an empty race must not probe"));
        assert_eq!(race_with(&[], probe), None::<String>);
    }

    /// 主表空着、路由全在按接口分的表里（Android 蜂窝网络就这样）：
    /// `/proc/net/route` 空了，但本机有非环回 IPv4 地址 —— 不能判成离线。
    #[test]
    fn a_routed_cellular_uplink_counts_as_online() {
        let fib_trie = "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 0.0.0.0\n        /0 universe UNICAST\n  +-- 10.189.150.0/24 2 0 2\n     |-- 10.189.150.0\n        /24 link UNICAST\n     |-- 10.189.150.217\n        /32 host LOCAL\n";
        assert!(has_ipv4_address_in(fib_trie));
    }

    /// 只有环回（飞行模式 + 没网）才算离线。
    #[test]
    fn loopback_alone_is_still_offline() {
        let fib_trie = "Main:\n  +-- 127.0.0.0/8 2 0 2\n     |-- 127.0.0.0\n        /8 host LOCAL\n     |-- 127.0.0.1\n        /32 host LOCAL\n";
        assert!(!has_ipv4_address_in(fib_trie));
    }
}

#[cfg(test)]
mod patch_level_tests {
    use super::*;

    /// 706 是 YYYYMM，718/719 是 YYYYMMDD。给 718/719 用错帮工就会把「日」吃掉：
    /// A 本地出链是 2026-08-01，走远程变成 202608，两边对不上。
    #[test]
    fn month_level_and_day_level_stay_apart() {
        assert_eq!(patch_level_to_yyyymm("2026-08-01"), Some(202608));
        assert_eq!(patch_level_to_yyyymmdd("2026-08-01"), Some(2026_0801));
        assert_eq!(patch_level_to_yyyymmdd("2026-08"), Some(2026_0801));
        assert_eq!(patch_level_to_yyyymmdd("202608"), Some(2026_0801));
        assert_eq!(patch_level_to_yyyymmdd("20260801"), Some(2026_0801));
    }

    #[test]
    fn day_is_only_filled_when_missing() {
        // 给了日就用它，05/15 不能被抹成 01
        assert_eq!(patch_level_to_yyyymmdd("2026-08-15"), Some(2026_0815));
        assert_eq!(patch_level_to_yyyymmdd("2026-08-05"), Some(2026_0805));
        assert_eq!(patch_level_to_yyyymmdd("20260815"), Some(2026_0815));
        assert_eq!(patch_level_to_yyyymmdd("2026-8-5"), Some(2026_0805));
        // 缺日才补 01
        assert_eq!(patch_level_to_yyyymmdd("2026-08"), Some(2026_0801));
        assert_eq!(patch_level_to_yyyymmdd("202608"), Some(2026_0801));
    }

    #[test]
    fn garbage_patch_levels_are_rejected() {
        assert_eq!(patch_level_to_yyyymmdd("auto"), None);
        assert_eq!(patch_level_to_yyyymmdd("2026-30"), None);
        assert_eq!(patch_level_to_yyyymmdd(""), None);
    }
}
