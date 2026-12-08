//! 探测机（春秋 / 鸭子）的 SOTER 请求：用服务端内置物料就地作答，一个字节都不落 B 端。
//!
//! 判据只对 `/api/soter/` 生效，attest 走另一条路、一个字都不动。只看别名不够：探测机的
//! ASK 那几个 op（`has_ask_already` / `export_ask_public_key` / `generate_ask_key_pair` /
//! `remove_all_uid_key`）本来就不带别名，所以还要记「槽位」`(点名设备, uid)`：见过探测别名
//! 就按探测机对待，见过真应用别名就放回真机（uid 在不同设备上复用，宁可漏拦）。
//! 判据必须留在服务端：自写的 A 端不一定带本地兜底，这些流量只有服务端看得见
//! （A 端那份见 `a-side/source/src/soter_relay.rs`）。

use std::collections::HashMap;
use std::sync::Mutex;

use crate::config::Config;

/// 真应用（微信 / 支付宝 / GMS 都走这套名字）的别名前缀。
///
/// 规则是反向的：**命中这里的交给真机，其余一律用内置料就地作答**。探测机自己的
/// `*_soter_probe_*` 不在里面，所以它那几笔不带别名的 ASK 也落到内置料上。
/// 命中还会把 `(点名设备, uid)` 槽位记成真应用（见 `REAL_SLOT_TTL_MS`）：漏一个真应用命名，
/// 代价不是那一笔被拦，而是那台机器整个流程都留在内置料上，ASK 与 AuthKey 从此不同源。
pub const DEFAULT_REAL_APP_PREFIXES: &str = "SoterAuthKey,WechatAuthKeyPay&,Wechatuid";

/// 槽位上见过真应用别名之后，多久内它「不带别名的调用」（ASK / getDeviceId 那套）也照样
/// 交给真机。真应用的 uid 是诚实的（SDK 拿自己的 `Binder.getCallingUid()` 填）。
const REAL_SLOT_TTL_MS: i64 = 24 * 60 * 60 * 1000;

/// 「这个槽位上一笔是谁答的」记多久。
///
/// ASK 与 AuthKey 必须同源 —— 内置料那把 ASK 和真机那把不是同一把，混着给 App 就验不过。
/// 所以一笔 ASK 刚在内置料上答过，紧接着同槽位的 AuthKey 不再去真机。
const STICKY_MS: i64 = 90 * 1000;

/// 最多记多少个槽位。满了按「最后一次见到探测别名」的时间丢一半。
const NOTE_CAP: usize = 8192;

/// 判据用的槽位备注。
#[derive(Debug, Clone, Default)]
struct SlotNote {
    /// 最后一次见到真应用别名。
    real_ms: i64,
    /// 最后一笔是谁答的（`true` = 真机）。
    served_real: bool,
    /// 最后一笔答的时间。
    served_ms: i64,
}

/// 槽位备注表。生产里由 `NOTES` 持有。
#[derive(Debug, Default)]
struct Notes {
    map: HashMap<String, SlotNote>,
}

impl Notes {
    fn key(device: &str, uid: i32) -> String {
        format!("{device}|{uid}")
    }

    /// 记一笔：这个槽位上刚见到了真应用别名。
    fn observe(&mut self, device: &str, uid: i32, now: i64) {
        let key = Self::key(device, uid);
        let note = self.map.entry(key).or_default();
        note.real_ms = now;
        if self.map.len() > NOTE_CAP {
            self.trim(now);
        }
    }

    /// 记一笔：这个槽位的这一笔是谁答的。
    fn served(&mut self, device: &str, uid: i32, real: bool, now: i64) {
        let key = Self::key(device, uid);
        let note = self.map.entry(key).or_default();
        note.served_real = real;
        note.served_ms = now;
    }

    /// 超出容量：把过期的先清了；还超就按「最后见过真应用别名」的时间丢一半。
    fn trim(&mut self, now: i64) {
        self.map.retain(|_, n| {
            now.saturating_sub(n.real_ms) <= REAL_SLOT_TTL_MS
                || now.saturating_sub(n.served_ms) <= STICKY_MS
        });
        if self.map.len() <= NOTE_CAP {
            return;
        }
        let mut seen: Vec<(String, i64)> = self
            .map
            .iter()
            .map(|(k, n)| (k.clone(), n.real_ms))
            .collect();
        seen.sort_by_key(|(_, at)| *at);
        for (key, _) in seen.into_iter().take(self.map.len() - NOTE_CAP / 2) {
            self.map.remove(&key);
        }
    }

    /// 这个槽位刚用过真应用别名（长期）。
    fn is_real_slot(&self, device: &str, uid: i32, now: i64) -> bool {
        let Some(note) = self.map.get(&Self::key(device, uid)) else {
            return false;
        };
        now.saturating_sub(note.real_ms) <= REAL_SLOT_TTL_MS
    }

    /// 这个槽位上上一笔是谁答的（短期，只为了把 ASK 与 AuthKey 绑到同一个源上）。
    /// `None` = 还没来得及记、或者已经过期。
    fn last_side(&self, device: &str, uid: i32, now: i64) -> Option<bool> {
        let note = self.map.get(&Self::key(device, uid))?;
        (note.served_ms != 0 && now.saturating_sub(note.served_ms) <= STICKY_MS)
            .then_some(note.served_real)
    }
}

static NOTES: Mutex<Option<Notes>> = Mutex::new(None);

/// 会话号（`init_sign` 开的）→ 这一轮是在哪一侧开的（`true` = 真机）。
///
/// `finish_sign` 那笔**不带别名也不带 uid**，只有会话号；不能拿它去重新判「这是谁」，
/// 必须送回开会话的那一侧 —— 真机的会话拿到内置料上只会回 -5。
const SESSION_SIDE_TTL_MS: i64 = 10 * 60 * 1000;
static SESSION_SIDES: Mutex<Option<HashMap<String, (bool, i64)>>> = Mutex::new(None);

/// 记一笔：这个会话是哪一侧开的。
pub fn note_session_side(device: &str, session: i64, real: bool) {
    let Ok(mut guard) = SESSION_SIDES.lock() else {
        return;
    };
    let map = guard.get_or_insert_with(HashMap::new);
    let now = chrono::Utc::now().timestamp_millis();
    map.retain(|_, (_, at)| now.saturating_sub(*at) <= SESSION_SIDE_TTL_MS);
    map.insert(format!("{device}|{session}"), (real, now));
}

/// 这个会话是哪一侧开的。`None` = 不知道（老服务端、重启后丢了）。
pub fn session_side(device: &str, session: i64) -> Option<bool> {
    let guard = SESSION_SIDES.lock().ok()?;
    let map = guard.as_ref()?;
    let (real, at) = map.get(&format!("{device}|{session}"))?;
    let now = chrono::Utc::now().timestamp_millis();
    (now.saturating_sub(*at) <= SESSION_SIDE_TTL_MS).then_some(*real)
}

/// 「这台设备上一笔 SOTER 落在哪一层」记多久。
///
/// `get_device_id` 没有 uid 参数，A 端的 `caller_pkg` 是拿「当前前台应用」凑的，不能拿它
/// 定层；它跟 `finish_sign` 一样是会话类调用，只能跟着这台设备上一笔走，否则两边的
/// `cpu_id` 一撞就是检测器那条 C5b。一轮流程是亚秒级，30 秒足够，再长会把紧跟着的
/// 真应用也拽到本地。
const DEVICE_SIDE_MS: i64 = 30 * 1000;

/// 这台设备上一笔 SOTER 是谁答的。
///
/// 三态而不是布尔：`keybox` / `self_signed` / `attk` 是**服务端自己造料**（用 A 端带上来的
/// `cpu_id`），跟「A 端本地作答」是两回事；混成一个 `false` 会让 ASK 走服务端造料、
/// getDeviceId 退回本机派生号，两个 `cpu_id` 一撞就是检测器的 C5b。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Side {
    /// B 端真机。
    Real,
    /// 服务端自己那几层，带层名（`keybox` / `self_signed` / `attk`）。
    Server(String),
    /// A 端本地作答（探测机那种 `local_only`）。
    Local,
}

static DEVICE_SIDES: Mutex<Option<HashMap<String, (Side, i64)>>> = Mutex::new(None);

/// 记一笔：这台设备的这一笔是谁答的。
/// 只有 `get_device_id` 读它（见 [`device_side`]）：那个 op 翻不出调用者，只能跟着上一笔走。
pub fn note_device_side(device: &str, side: Side) {
    let device = device.trim();
    if device.is_empty() {
        return;
    }
    let Ok(mut guard) = DEVICE_SIDES.lock() else {
        return;
    };
    let map = guard.get_or_insert_with(HashMap::new);
    let now = chrono::Utc::now().timestamp_millis();
    if map.len() > NOTE_CAP {
        map.retain(|_, (_, at)| now.saturating_sub(*at) <= DEVICE_SIDE_MS);
    }
    map.insert(device.to_string(), (side, now));
}

/// 这台设备上一笔 SOTER 落在哪一层。`None` = 没证据（刚起来、过期了），
/// 调用方照老办法自己判。
pub fn device_side(device: &str) -> Option<Side> {
    let guard = DEVICE_SIDES.lock().ok()?;
    let map = guard.as_ref()?;
    let (side, at) = map.get(device.trim())?;
    let now = chrono::Utc::now().timestamp_millis();
    (now.saturating_sub(*at) <= DEVICE_SIDE_MS).then(|| side.clone())
}

/// 上一笔是服务端自己造料时，它用的是哪一层。
///
/// `get_device_id` 要钉回同一层：只有同一层才用同一个 `cpu_id`。
pub fn server_layer(device: &str) -> Option<String> {
    match device_side(device)? {
        Side::Server(layer) => Some(layer),
        _ => None,
    }
}

/// `get_device_id` 这一笔归哪一层（`None` = 交给真机）。
///
/// 这个 op 没有 uid 参数，A 端的 `caller_pkg` 是拿「当前前台应用」凑的，不能像别的 op 那样
/// 直接定生死；也不能只看「上一笔谁答的」—— 真应用的 getDeviceId 常是一轮流程的第一笔，
/// 被上一笔的本地答案拉回本地就会跟紧跟着走 B 的 ASK 撞成两个 cpu_id。优先级：
///
/// 1. 包名命中白名单 → 真机（这条信号比上一笔硬）；
/// 2. 包名不在名单里 / 拿不到 → 看这台设备上一笔落在哪一层；
/// 3. 什么证据都没有 → 本地作答。
pub fn get_device_id_side(
    cfg: &Config,
    caller_pkg: Option<&str>,
    device_side: Option<Side>,
) -> Option<String> {
    if is_listed_real_app(cfg, caller_pkg) {
        return None;
    }
    match device_side {
        // 真机，或者服务端自己造料：两种都得让层序去答。服务端造料那一笔由调用方
        // 钉回同一层（见 `server_layer`），才能跟 ASK 报同一个 `cpu_id`。
        Some(Side::Real) | Some(Side::Server(_)) => None,
        Some(Side::Local) => Some("这台设备上一笔 SOTER 是 A 端本地答的".to_string()),
        None => Some(format!(
            "getDeviceId 翻不出真调用者（前台包名 {}），按老规矩本地作答",
            caller_pkg
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .unwrap_or("-")
        )),
    }
}

/// 名单里的分隔符：逗号、分号、空白都算；写成 `none` / `off` / `-` 就是关掉。
fn split_list(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || matches!(trimmed.to_lowercase().as_str(), "none" | "off" | "-") {
        return Vec::new();
    }
    trimmed
        .split([',', ';', ' ', '\t', '\n', '\r'])
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

/// 别名有没有命中探测前缀。认的是前缀，不是「包含」——别的名字里夹着它不算。
fn prefix_hit(alias: &str, prefixes: &str) -> bool {
    !alias.is_empty()
        && split_list(prefixes)
            .iter()
            .any(|prefix| alias.starts_with(prefix.as_str()))
}

/// uid 在不在手写的名单里。写法两种：`10401`（哪台设备都算）和
/// `device-b-c3f204aa:10401`（只认这台点名设备）。
fn uid_listed(device: &str, uid: i32, list: &str) -> bool {
    split_list(list)
        .iter()
        .any(|item| match item.split_once(':') {
            Some((dev, num)) => dev.trim() == device && num.trim() == uid.to_string(),
            None => item == &uid.to_string(),
        })
}

/// `caller_pkg` 字段名：A 端把「真正调用者是谁」的包名带过来（设备本地解析，精确）。
/// 带了就按它判白名单；没带（老 A 端）就沿用下面那套别名/槽位逻辑。
pub const CALLER_PKG_FIELD: &str = "caller_pkg";
/// `caller_pkg` 的来源：`arg` = 请求参数里 App 填的 uid 翻出来的，`foreground` = 用前台应用兜底。
pub const CALLER_PKG_SRC_FIELD: &str = "caller_pkg_src";

/// 真应用的包名白名单：这些才交给真机，其余一律内置料。
///
/// 别名是调用方自己起的、请求里的 uid 也是自己填的，两者都不可信；包名由 A 端按内核给的
/// 真调用者 uid 在设备本地翻出来，是唯一精确的判据。名单漏一个真应用，它拿到内置料就直接
/// 坏；名单里多一个什么也不会发生。但**探测/测试类的包一个都不能放进来**（放进来就是把
/// 真机那个 cpu_id 递出去）。要加硬就改环境变量 `RELAY_SOTER_REAL_APP_PACKAGES`（逗号分隔，
/// 写了就不看这份缺省）。
pub const DEFAULT_REAL_APP_PACKAGES: &str = concat!(
    // 只写主包名。`caller_pkg` 来自 packages.list / AAID，天生只是包名、不带冒号；即使哪天
    // 带了 `:tools` / `:push`，`same_app` 也会剥掉后缀再比，一个 App 一条就覆盖它所有进程。
    "com.tencent.mm,",
    "com.tencent.mobileqq,",
    "com.eg.android.AlipayGphone,",
    // 电商 / 生活服务 / 出行：这几家的支付和实名环节都会走指纹。
    "com.jingdong.app.mall,",
    "com.jd.jrapp,",
    "com.unionpay,",
    "com.sankuai.meituan,",
    "me.ele,",
    "com.sdu.didi.psnger,",
    "ctrip.android.view,",
    "com.dianping.v1,",
    "com.MobileTicket,",
    // 银行 App：转账、登录、大额确认都靠本地指纹授权。
    "cmb.pb,",
    "com.ccb.longjiLife,",
    "com.chinamworld.bocmbci,",
    "com.icbc,",
    "com.android.bankabc,",
    "com.bankcomm.Bankcomm,",
    "com.yitong.mbank.psbc,",
    // 检测器：它要拿真机的 cpu_id 跟自己的 getDeviceId 对一遍，落本地作答就对不上。
    "com.andrealyz.soterchecker",
);

/// 这笔要不要就地作答（用内置料）；要的话给出理由（拿去打日志）。
///
/// 反向白名单：
/// 1. 别名命中真应用前缀 → `None`（交给真机），同时把这个槽位标成真应用；
/// 2. 有别名但不在名单里（探测机自己起的名字、其它自定义名）→ 就地作答；
/// 3. 没别名（ASK / getDeviceId 那套）：槽位刚用过真应用别名 → 交给真机；否则就地作答。
///
/// `soter_local_only_prefixes` / `soter_local_only_uids` 两个旧名单是人工口子：前者点名
/// 「永远本地」，后者点名「永远当真应用」。
pub fn reason(cfg: &Config, device: &str, uid: Option<i32>, alias: Option<&str>) -> Option<String> {
    reason_with_caller(cfg, device, uid, alias, None, None)
}

/// 这个调用方包名在不在真应用名单里。
///
/// 给入口闸门用：闸门只在探测机上省 CPU，真应用一轮流程里 ASK / generate / export 的间隔
/// 经常不到 100ms，被闸下来就变成「这一笔本地答、下一笔走 B」——两边的 cpu_id 和钥匙对不上，
/// 检测器的 C5b / T10 就是这么红的。
///
/// 跟 [`reason_with_caller`] 用同一份名单，但**不写任何状态**（不带 observe/served），
/// 因为它要在真正路由之前跑。包名由 A 端按内核给的 `Binder.getCallingUid()` 在设备本地翻出，
/// 探测机伪造不了。
pub fn is_listed_real_app(cfg: &Config, caller_pkg: Option<&str>) -> bool {
    let Some(pkg) = caller_pkg.map(str::trim).filter(|p| !p.is_empty()) else {
        return false;
    };
    let packages = if cfg.soter_real_app_packages.trim().is_empty() {
        DEFAULT_REAL_APP_PACKAGES.to_string()
    } else {
        cfg.soter_real_app_packages.clone()
    };
    // 控制台上写了名单就盖掉上面那套（`soter_policy` 是运行时可改的）。
    let packages = crate::soter_policy::real_packages(&packages);
    let known = split_list(&packages);
    split_list(pkg)
        .iter()
        .any(|caller| known.iter().any(|name| same_app(name, caller)))
}

/// 两个包名算不算同一个 App 的进程。
///
/// `com.tencent.mm:tools` 与 `com.tencent.mm` 是同一个应用：名单里写一条主包就覆盖它所有
/// 进程，不然每个 `:push` / `:tools` / `:remote` 都得枚举一遍，漏一个那条进程就拿不到真机。
fn same_app(listed: &str, caller: &str) -> bool {
    fn base(name: &str) -> &str {
        name.split(':').next().unwrap_or(name).trim()
    }
    let (a, b) = (base(listed), base(caller));
    !a.is_empty() && a == b
}

/// 真应用别名前缀名单的生效值（控制台改过就用控制台的）。
fn real_prefixes_of(cfg: &Config) -> String {
    let fallback = if cfg.soter_real_app_prefixes.trim().is_empty() {
        DEFAULT_REAL_APP_PREFIXES.to_string()
    } else {
        cfg.soter_real_app_prefixes.clone()
    };
    crate::soter_policy::real_prefixes(&fallback)
}

/// 带「调用者包名」的 [`reason`]：带了包名就按白名单判（精确），没带就退回别名/槽位逻辑。
pub fn reason_with_caller(
    cfg: &Config,
    device: &str,
    uid: Option<i32>,
    alias: Option<&str>,
    caller_pkg: Option<&str>,
    caller_pkg_src: Option<&str>,
) -> Option<String> {
    let pkg_is_arg = caller_pkg_src.is_some_and(|src| {
        let src = src.trim();
        src.eq_ignore_ascii_case("arg") || src.eq_ignore_ascii_case("foreground")
    });
    if let Some(pkg) = caller_pkg.map(str::trim).filter(|p| !p.is_empty()) {
        let packages = if cfg.soter_real_app_packages.trim().is_empty() {
            DEFAULT_REAL_APP_PACKAGES.to_string()
        } else {
            cfg.soter_real_app_packages.clone()
        };
        let packages = crate::soter_policy::real_packages(&packages);
        let known = split_list(&packages);
        // 一个 uid 可能挂着好几个包（GMS 那种共享 uid），A 端把本机解析出来的包名
        // 逗号连起来一起报；命中任意一个就算真应用。
        let callers = split_list(pkg);
        let is_real = callers
            .iter()
            .any(|caller| known.iter().any(|name| same_app(name, caller)));
        if is_real {
            // 真应用：交给真机，顺便把它的槽位标上（下一笔不带包名时不至于判错）。
            let now = chrono::Utc::now().timestamp_millis();
            if let (Some(uid), Ok(mut guard)) = (uid, NOTES.lock()) {
                let notes = guard.get_or_insert_with(Notes::default);
                notes.observe(device, uid, now);
                notes.served(device, uid, true, now);
            }
            if pkg_is_arg {
                tracing::debug!("soter: 包名 {pkg} 命中白名单（uid 由 SoterService 用 Binder.getCallingUid 提供）");
            }
            return None;
        }
        return Some(format!("调用者包名 {pkg} 不在真应用名单里"));
    }
    reason_without_caller(cfg, device, uid, alias)
}

fn reason_without_caller(
    cfg: &Config,
    device: &str,
    uid: Option<i32>,
    alias: Option<&str>,
) -> Option<String> {
    let alias = alias.unwrap_or("").trim();
    let real_prefixes = real_prefixes_of(cfg);
    let local_only_prefixes =
        crate::soter_policy::local_only_prefixes(&cfg.soter_local_only_prefixes);
    let local_only_uids = crate::soter_policy::local_only_uids(&cfg.soter_local_only_uids);
    let now = chrono::Utc::now().timestamp_millis();
    let force_real = uid
        .map(|uid| uid_listed(device, uid, local_only_uids.as_str()))
        .unwrap_or(false);

    // 带 uid 但没包名 = 老 A 端，没有可信判据，一律服务端作答；想落到真机就自己更新 A 端。
    // 没 uid 的那几笔（`finish_sign` / `getDeviceId`）是会话类调用，必须回到开会话的那一侧，
    // 由 handler 的会话路由决定，这里不拍板。`soter_local_only_uids` 点名的 uid 是人工逃生口，
    // 仍然走真机。
    if uid.is_some() && !force_real {
        return Some("调用方没携带可识别的包名（老 A 端），服务端就地作答".to_string());
    }

    let mut guard = NOTES.lock().ok()?;
    let notes = guard.get_or_insert_with(Notes::default);
    // 上一笔是谁答的：ASK 与 AuthKey 必须同源（两把 ASK 不是同一把，混着给 App 就验不过）。
    let sticky = uid.and_then(|uid| notes.last_side(device, uid, now));

    if prefix_hit(alias, &local_only_prefixes) {
        if let Some(uid) = uid {
            notes.served(device, uid, false, now);
        }
        return Some("别名命中人工指定的本地兜底前缀".to_string());
    }

    let is_real_alias = prefix_hit(alias, &real_prefixes);
    let has_alias = !alias.is_empty() && alias != "-";
    let (real, why) = if is_real_alias {
        if sticky == Some(false) {
            // 这一笔仍跟着内置料答（不拆 ASK/AuthKey 的同源性），但**槽位必须记上**：不记
            // 就是死锁 —— 每轮先来一笔不带别名的 ASK（判内置料）→ 90 秒 sticky → 紧跟着
            // 带真别名的 AuthKey 也被钉成内置料 → 槽位永远标不上。记上之后，下一轮那笔不带
            // 别名的 ASK 就放行，整条流程回到真机。
            if let Some(uid) = uid {
                notes.observe(device, uid, now);
            }
            (
                false,
                "上一笔刚在内置料上答过，这一笔跟着内置（不拆 ASK/AuthKey）".to_string(),
            )
        } else {
            if let Some(uid) = uid {
                notes.observe(device, uid, now);
            }
            (true, "别名命中真应用名单".to_string())
        }
    } else if has_alias {
        if sticky == Some(true) {
            (true, "上一笔是真机答的，这一笔跟着给真机".to_string())
        } else {
            (false, format!("别名 {alias:?} 不在真应用名单里"))
        }
    } else if let Some(uid) = uid {
        if force_real || notes.is_real_slot(device, uid, now) || sticky == Some(true) {
            (
                true,
                format!("槽位 {device}|{uid} 用过真应用别名，交给真机"),
            )
        } else {
            (
                false,
                format!("没别名的调用，槽位 {device}|{uid} 没见过真应用别名"),
            )
        }
    } else {
        // 没别名也没 uid（`finish_sign` / `getDeviceId` 这种）：默认交给真机。它是会话类
        // 调用，必须回到开会话的那一侧，而那一侧是不是内置料由 `session_side` 在外面判。
        // 这里不能拍板内置 —— 真机的会话拿到内置料上问只会回 -5。
        (true, "没别名也没 uid 的调用，默认交给真机".to_string())
    };

    if let Some(uid) = uid {
        notes.served(device, uid, real, now);
    }
    if real {
        None
    } else {
        Some(why)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEV: &str = "device-b-c3f204aa";

    /// 真应用那套名字在缺省名单里，探测机自己起的名字不在。
    #[test]
    fn the_real_app_names_are_the_default_prefixes() {
        for real in [
            "SoterAuthKeyV2_salt11d8ba34_scene1",
            "SoterAuthKey_salt0d4a5c11_scene2",
            "WechatAuthKeyPay&dx20079023",
            // 生产日志里出现过的另一种微信命名。
            "Wechatuid10248__scene0",
        ] {
            assert!(prefix_hit(real, DEFAULT_REAL_APP_PREFIXES), "{real}");
        }
        for probe in [
            "chunqiu_soter_probe_1791022575713",
            "duckdetector_soter_probe_1791022480012",
        ] {
            assert!(!prefix_hit(probe, DEFAULT_REAL_APP_PREFIXES), "{probe}");
        }
        assert!(!prefix_hit("", DEFAULT_REAL_APP_PREFIXES));
        // 认前缀不是「包含」。
        assert!(!prefix_hit(
            "x_SoterAuthKeyV2_salt11d8ba34_scene1",
            DEFAULT_REAL_APP_PREFIXES
        ));
    }

    #[test]
    fn the_list_can_be_switched_off() {
        for off in ["", "none", "off", "-", "  ", "NONE"] {
            assert!(!prefix_hit("chunqiu_soter_probe_1", off), "{off:?}");
            assert!(!uid_listed(DEV, 10401, off), "{off:?}");
        }
    }

    #[test]
    fn a_uid_may_be_listed_for_one_device_only() {
        assert!(uid_listed(DEV, 10401, "10401"));
        assert!(uid_listed(DEV, 10401, "10388, 10401"));
        assert!(uid_listed(DEV, 10401, &format!("{DEV}:10401")));
        assert!(!uid_listed(
            "device-b-other",
            10401,
            &format!("{DEV}:10401")
        ));
        assert!(!uid_listed(DEV, 10402, &format!("{DEV}:10401")));
        // 坏项丢掉，好的还得管用。
        assert!(uid_listed(DEV, 10401, "乱写,:,10388,10401"));
    }

    /// 真应用别名进过的槽位=真应用的槽位：它的不带别名的 op（ASK 那套）也照旧给真机。
    #[test]
    fn a_slot_that_used_a_real_alias_stays_a_real_slot() {
        let mut notes = Notes::default();
        let now = 1_000_000i64;
        assert!(!notes.is_real_slot(DEV, 10401, now));
        notes.observe(DEV, 10401, now);
        assert!(notes.is_real_slot(DEV, 10401, now + 2_000));
        // 别的槽位、别的设备不受影响。
        assert!(!notes.is_real_slot(DEV, 10402, now));
        assert!(!notes.is_real_slot("device-b-other", 10401, now));
    }

    #[test]
    fn a_stale_note_stops_mattering() {
        let mut notes = Notes::default();
        let now = 1_000_000i64;
        notes.observe(DEV, 10401, now);
        assert!(notes.is_real_slot(DEV, 10401, now + REAL_SLOT_TTL_MS));
        assert!(!notes.is_real_slot(DEV, 10401, now + REAL_SLOT_TTL_MS + 1));
    }

    /// 粘性：同一槽位上一笔是谁答的，紧接着那一笔得跟着走（ASK 与 AuthKey 不能拆源）。
    #[test]
    fn the_sticky_side_holds_for_a_moment_only() {
        let mut notes = Notes::default();
        let now = 1_000_000i64;
        assert_eq!(notes.last_side(DEV, 10401, now), None);
        notes.served(DEV, 10401, false, now);
        assert_eq!(notes.last_side(DEV, 10401, now + 1_000), Some(false));
        assert_eq!(notes.last_side(DEV, 10401, now + STICKY_MS + 1), None);
        notes.served(DEV, 10401, true, now);
        assert_eq!(notes.last_side(DEV, 10401, now), Some(true));
    }

    /// `get_device_id` 跟着这台设备上一笔落在的那一层；没证据时返回 `None`（让调用方
    /// 照老判据走），别的设备不跟着走。
    #[test]
    fn the_device_side_follows_the_last_answer_on_that_device() {
        let device = "device-b-side-test";
        assert_eq!(device_side(device), None);
        note_device_side(device, Side::Local);
        assert_eq!(device_side(device), Some(Side::Local));
        note_device_side(device, Side::Real);
        assert_eq!(device_side(device), Some(Side::Real));
        note_device_side(device, Side::Server("attk".to_string()));
        assert_eq!(device_side(device), Some(Side::Server("attk".to_string())));
        assert_eq!(server_layer(device), Some("attk".to_string()));
        assert_eq!(device_side("device-b-other-side"), None);
        // 空设备名不该记进去（A 端不带 device_id 又没配默认设备时就是空的）。
        note_device_side("  ", Side::Real);
        assert_eq!(device_side("  "), None);
    }

    /// `get_device_id` 的优先级：包名在白名单里就该走真机，哪怕这台设备上一笔是本地答的；
    /// 包名不可信时才看上一笔；都没有才回落本地。
    #[test]
    fn get_device_id_prefers_a_listed_caller_over_the_last_side() {
        let cfg = Config::default();
        // 真应用：三种 device_side 都给真机。
        for side in [
            None,
            Some(Side::Real),
            Some(Side::Local),
            Some(Side::Server("keybox".to_string())),
        ] {
            assert_eq!(
                get_device_id_side(&cfg, Some("com.tencent.mm"), side.clone()),
                None,
                "真应用不该被上一笔的本地答案拉回本地（device_side={side:?}）"
            );
        }
        // 检测器（包名不在名单）：跟着上一笔。
        assert_eq!(
            get_device_id_side(&cfg, Some("com.andrealyz.soterchecker"), Some(Side::Real)),
            None,
            "上一笔在真机，这一笔也给它"
        );
        // 上一笔是服务端造料：让层序去答（调用方会钉回同一层），不能退回 A 端本地。
        assert_eq!(
            get_device_id_side(
                &cfg,
                Some("com.andrealyz.soterchecker"),
                Some(Side::Server("attk".to_string()))
            ),
            None,
            "ASK 是服务端造料时，getDeviceId 也得服务端答，否则两个 cpu_id 不一致"
        );
        assert!(
            get_device_id_side(&cfg, Some("com.eltavine.duckdetector"), Some(Side::Local))
                .is_some()
        );
        // 没证据：本地作答。
        assert!(get_device_id_side(&cfg, Some("com.zte.mifavor.launcher"), None).is_some());
        assert!(get_device_id_side(&cfg, None, None).is_some());
    }

    #[test]
    fn the_note_table_does_not_grow_forever() {
        let mut notes = Notes::default();
        for i in 0..(NOTE_CAP * 2) as i32 {
            notes.observe(DEV, i, 1_000 + i as i64);
        }
        assert!(
            notes.map.len() <= NOTE_CAP,
            "备注表涨到了 {} 条",
            notes.map.len()
        );
    }

    /// 带了 `caller_pkg` 就按包名白名单判：名单里给真机，名单外一律内置。
    #[test]
    fn a_caller_package_decides_by_the_package_list() {
        let cfg = Config::default();
        for real in ["com.tencent.mm", "com.eg.android.AlipayGphone"] {
            assert_eq!(
                reason_with_caller(
                    &cfg,
                    DEV,
                    Some(10490),
                    Some("SoterAuthKeyV2_x"),
                    Some(real),
                    None
                ),
                None,
                "{real} 应当给真机"
            );
        }
        for outside in ["com.duck.detector", "com.example.app"] {
            let why = reason_with_caller(&cfg, DEV, Some(10490), None, Some(outside), None)
                .expect("不在名单里的得判内置");
            assert!(why.contains(outside), "{why}");
        }
        // 没带包名 → 老逻辑。用一个没在别处碰过的 uid：真应用那几笔会把这个槽位
        // 记成粘性的「真机答的」，用同一个 uid 验就验不到别名那条路了。
        assert!(
            reason_with_caller(&cfg, DEV, Some(10666), Some("SomeRandomAlias"), None, None)
                .is_some()
        );
    }

    /// `arg` 来源的包名照常按白名单判。
    #[test]
    fn an_arg_sourced_package_is_trusted() {
        let cfg = Config::default();
        assert_eq!(
            reason_with_caller(
                &cfg,
                DEV,
                Some(10667),
                Some("SomeRandomAlias"),
                Some("com.tencent.mm"),
                Some("arg")
            ),
            None,
            "arg 来源的白名单包名应当放行"
        );
        let why = reason_with_caller(
            &cfg,
            DEV,
            Some(10668),
            Some("SoterAuthKeyV2_x"),
            Some("com.duck.detector"),
            Some("arg"),
        )
        .expect("不在白名单应当判内置");
        assert!(why.contains("com.duck.detector"), "{why}");
    }

    #[test]
    fn any_package_of_a_shared_uid_counts_as_a_real_app() {
        let cfg = Config::default();
        for pkg in [
            "com.tencent.mm,com.tencent.mm:tools",
            "com.tencent.mobileqq,com.tencent.mm",
            "a.b.c,com.eg.android.AlipayGphone",
        ] {
            assert_eq!(
                reason_with_caller(&cfg, DEV, Some(10490), None, Some(pkg), None),
                None,
                "{pkg} 里有一个真应用就该给真机"
            );
        }
        // 一个都不在名单里 → 内置。
        assert!(reason_with_caller(
            &cfg,
            DEV,
            Some(10490),
            None,
            Some("com.a.one,com.b.two"),
            None
        )
        .is_some());
    }

    /// 缺省名单里就那几类真会走腾讯 SOTER 的包（微信、QQ、支付宝、电商/出行、银行、
    /// SOTER 检测器），漏一个就是一台真应用被内置料顶掉。名单外的（含探测/测试类）
    /// 一个都不能在里面。
    #[test]
    fn the_default_package_list_covers_the_known_real_apps() {
        let known = split_list(DEFAULT_REAL_APP_PACKAGES);
        for pkg in [
            // 真走 SOTER 的三个
            "com.tencent.mm",
            "com.tencent.mobileqq",
            "com.eg.android.AlipayGphone",
            // 支付/银行
            "com.unionpay",
            "com.icbc",
            "cmb.pb",
            "com.jd.jrapp",
            // 电商/出行
            "com.jingdong.app.mall",
            "com.sankuai.meituan",
            "com.sdu.didi.psnger",
            // 检测器：它要拿真机 cpu_id 跟自己的 getDeviceId 对一遍
            "com.andrealyz.soterchecker",
        ] {
            assert!(
                known.iter().any(|name| name == pkg),
                "{pkg} 不在缺省真应用名单里"
            );
        }
        // 抖音（含极速版）已按要求移出，别再手滑加回来。
        for pulled in [
            "com.ss.android.ugc.aweme",
            "com.ss.android.ugc.aweme.lite",
            // GMS 这些不走腾讯 SOTER 的保持在外面。
            "com.google.android.gms",
            "com.android.vending",
        ] {
            assert!(
                !known.iter().any(|name| name == pulled),
                "{pulled} 不在真应用名单里，别加回来"
            );
        }
        // 探测/测试类一个都不能在里面 —— 放进来就是把真机那个 cpu_id 递出去。
        for probe in [
            "com.eltavine.duckdetector",
            "io.github.vvb2060.keyattestation",
            "com.tsng.hidemyapplist",
            "me.weishu.kernelsu",
        ] {
            assert!(
                !known.iter().any(|name| name == probe),
                "{probe} 是探测/测试类，不该进真应用名单"
            );
        }
    }
}
