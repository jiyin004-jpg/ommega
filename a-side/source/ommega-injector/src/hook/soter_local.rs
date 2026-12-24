//! A 端本地的 SOTER 后端（自签兜底）。
//!
//! 用设备持久保存的 ATTK 签 ASK 的认证信封；ASK 按 uid 现生成、落盘复用。三种返回同一个形状
//!（与服务端 `soter_mint.rs` 一致）：
//!
//! ```text
//! [i32 le JSON 长度][JSON][256 字节 RSA-PSS-SHA256 签名]
//! ```
//!
//! - `exportAskPublicKey`：ASK 自描述，用 ATTK 私钥签；
//! - `exportAuthKeyPublicKey`：AuthKey 自描述，用 ASK 私钥签；
//! - `finishSign`：签名现场 JSON，用 AuthKey 签**原文**，不是 challenge 的字节。
//!
//! 键序和字段名照真机现场，`uid` 是字符串。设备信息只按本机属性推，不用转发链路学来的
//! B 端号；读不到就报空串，不编造。
//!
//! 边界：自签链用于本机兜底，默认私钥保存在 keystore 的数据目录中。
//! 错误码跟真机宿主一致（-5 = 钥匙不在这台设备上）。

use kmr_common::soter_store::{self as store, ask_gone_key, auth_id, Change};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use crate::hook::soter;

/// SOTER 的成功码。
const OK: i32 = 0;
/// "这把钥匙不在这台设备上"（hasAskAlready / exportAuthKeyPublicKey 都回它）。
const NOT_FOUND: i32 = -5;
/// AuthKey 还没建（AUTH_KEY_NOT_READY）；答 -5 会被当成 ASK 没就绪。
const AUTH_KEY_NOT_READY: i32 = -6;
/// 高通那边「没经过生物认证不许签」的码（真机无指纹 finishSign 就回它）。
const QCOM_VERIFICATION_FAILED: i32 = -26;
/// initSign 到 finishSign 至少隔这么久，才当成中间走过生物认证：真应用是
/// initSign → 弹指纹（阻塞到用户按）→ finishSign，普通直连探测是毫秒级紧跟。
pub(crate) const BIOMETRIC_PROMPT_MIN_MS: u64 = 200;
/// ASK 里写死的盐长，腾讯按 JSON 里的 `rsa_pss_saltlen` 验签；声明与签名用同一个值。
const SALT_LEN: i32 = 32;
/// 换本地兜底 ATTK 用的文件（PKCS#8 或 PKCS#1 PEM）：存在且解析得过就用它。
const ATTK_FILE_PATH: &str = "/data/misc/keystore/ommega/soter_attk.pem";
/// 环境变量覆盖 ATTK，写测试和临时探针用。
const ATTK_FILE_ENV: &str = "OMMEGA_SOTER_ATTK_PEM";

/// 强制覆盖 cpu_id 的文件；daemon 不写这个文件。
const CPU_ID_OVERRIDE: &str = "/data/misc/keystore/ommega/soter_cpu_id.force";
/// `fid` 在序列号读不到时的兜底种子。`cpu_id` **不用**它（读不到就不报，绝不编一个）。
const FALLBACK_SEED: &str = "ommega-a-side-local";

/// 一对 RSA，加它的公钥 PEM（SOTER 里的"证书"就是拿这个验的）。
#[derive(Clone)]
struct Key {
    private: openssl::pkey::PKey<openssl::pkey::Private>,
    /// 公钥 PEM，`exportXxxPublicKey` 吐出去的就是它。
    pem: String,
}

impl Key {
    fn from_pem(pem: &str) -> Option<Self> {
        let private = ommega::soter_store::parse_rsa_private_key(pem)?;
        let pem = String::from_utf8(private.public_key_to_pem().ok()?).ok()?;
        Some(Self { private, pem })
    }

    fn generate() -> Option<Self> {
        // 走 OpenSSL 的 `RSA_generate_key_ex`：2048 位约 40ms，纯 Rust 的素数搜索要 260ms。
        let rsa = openssl::rsa::Rsa::generate(2048).ok()?;
        let private = openssl::pkey::PKey::from_rsa(rsa).ok()?;
        let pem = String::from_utf8(private.public_key_to_pem().ok()?).ok()?;
        Some(Self { private, pem })
    }

    /// RSA-PSS-SHA256，盐长 = `SALT_LEN`（JSON 里那个字段也是它）。
    fn sign(&self, message: &[u8]) -> Option<Vec<u8>> {
        let md = openssl::hash::MessageDigest::sha256();
        let mut signer = openssl::sign::Signer::new(md, &self.private).ok()?;
        signer
            .set_rsa_padding(openssl::rsa::Padding::PKCS1_PSS)
            .ok()?;
        signer
            .set_rsa_pss_saltlen(openssl::sign::RsaPssSaltlen::custom(SALT_LEN))
            .ok()?;
        signer.sign_oneshot_to_vec(message).ok()
    }
}

/// 本地签名自检：拿当前生效的 ATTK 签一段固定文本再验一遍。不走网络和 TEE。
pub(crate) fn selftest() -> anyhow::Result<()> {
    state().ok_or_else(|| anyhow::anyhow!("soter local state unavailable"))?;
    let message: &[u8] = b"ommega-soter-selftest";
    let attk = current_attk().ok_or_else(|| anyhow::anyhow!("soter local ATTK unavailable"))?;
    let raw = attk
        .sign(message)
        .ok_or_else(|| anyhow::anyhow!("the local ATTK could not sign"))?;
    // 验签也走 OpenSSL，与签名同一条路径。
    let md = openssl::hash::MessageDigest::sha256();
    let mut verifier = openssl::sign::Verifier::new(md, &attk.private)
        .map_err(|e| anyhow::anyhow!("verifier: {e}"))?;
    verifier
        .set_rsa_padding(openssl::rsa::Padding::PKCS1_PSS)
        .map_err(|e| anyhow::anyhow!("pss padding: {e}"))?;
    verifier
        .set_rsa_pss_saltlen(openssl::sign::RsaPssSaltlen::custom(SALT_LEN))
        .map_err(|e| anyhow::anyhow!("pss saltlen: {e}"))?;
    verifier
        .verify_oneshot(&raw, message)
        .map_err(|e| anyhow::anyhow!("the signature did not verify: {e}"))
        .and_then(|ok| {
            if ok {
                Ok(())
            } else {
                Err(anyhow::anyhow!("the signature did not verify"))
            }
        })
}

/// 一次 initSign 挂起来的会话。
#[derive(Clone)]
struct SignSession {
    uid: i32,
    alias: String,
    /// 挑战原文，宿主传下来什么样就存什么样。真机把它写进签名 JSON 的 `raw`，不去解它。
    raw: String,
    /// 会话开启时刻；超过服务端那 60 秒就作废。
    created: Instant,
    /// 开这笔会话的调用方（内核填的 `sender_euid`）。本地兜底有时拿不到，那就只靠 TTL。
    caller: Option<i32>,
}

impl SignSession {
    /// 这次调用能不能花掉这个会话：在 TTL 内，且调用方就是开它的那个。
    /// 两边都拿得到 caller 才比。
    fn is_usable(&self, caller: Option<i32>) -> bool {
        if self.created.elapsed() > SESSION_TTL {
            return false;
        }
        match (self.caller, caller) {
            (Some(owner), Some(actual)) => owner == actual,
            _ => true,
        }
    }
}

/// 后端状态在首次成功加载 ATTK 后初始化。
struct State {
    /// 签名根（ATTK），全设备只一把；外面用 [`current_attk`] 取（文件换了会现读）。
    attk: Mutex<(Key, Option<SystemTime>)>,
    /// Only ASK keys that could not be persisted are kept in process memory.
    volatile_asks: Mutex<HashMap<i32, Key>>,
    /// uid -> 签名计数器（ASK JSON 里的 counter）。
    counters: Mutex<HashMap<i32, u64>>,
    /// 已经建过 ASK 的 uid。
    ask_built: Mutex<HashSet<i32>>,
    /// 会话号 -> 这一次要签的挑战。
    sessions: Mutex<HashMap<i64, SignSession>>,
    /// 下一个会话号。起点用当前毫秒，看起来像真的。
    next_session: Mutex<i64>,
}

/// ATTK 到底从哪儿来的（换 key 之后一眼看得出生效没有）。
static ATTK_ORIGIN: OnceLock<String> = OnceLock::new();
/// uid -> 该 uid 的 ASK 来自哪里（per-uid store / 旧 per-uid 文件迁移 / 现生成）。
static ASK_ORIGINS: std::sync::LazyLock<Mutex<HashMap<i32, String>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

/// ATTK 和已经加载过的 ASK 的来源描述，`state()` 初始化之前是 `None`。
#[cfg(test)]
pub(crate) fn ask_origin() -> Option<String> {
    let attk = ATTK_ORIGIN.get()?;
    let mut parts: Vec<String> = match ASK_ORIGINS.lock() {
        Ok(map) => map
            .iter()
            .map(|(uid, origin)| format!("uid={uid}:{origin}"))
            .collect(),
        Err(_) => Vec::new(),
    };
    parts.sort();
    if parts.is_empty() {
        Some(format!("attk={attk}"))
    } else {
        Some(format!("attk={attk}; {}", parts.join(", ")))
    }
}

fn read_attk_file(path: &Path) -> Option<(Key, String)> {
    let pem = std::fs::read_to_string(path).ok()?;
    match Key::from_pem(&pem) {
        Some(key) => Some((key, path.display().to_string())),
        None => {
            log::warn!("ignoring unusable SOTER ATTK at {}", path.display());
            None
        }
    }
}

fn load_attk_key_with(
    override_path: Option<&Path>,
    load_default: impl FnOnce() -> Option<(Key, String)>,
) -> Option<(Key, String)> {
    override_path.and_then(read_attk_file).or_else(load_default)
}

fn load_attk_key() -> Option<(Key, String)> {
    let override_path = std::env::var_os(ATTK_FILE_ENV);
    load_attk_key_with(override_path.as_deref().map(Path::new), default_attk)
}

#[cfg(not(test))]
fn default_attk() -> Option<(Key, String)> {
    if let Some(imported) = read_attk_file(Path::new(ATTK_FILE_PATH)) {
        return Some(imported);
    }
    let name = ommega::soter_store::ATTK_STATE_NAME;
    let pem = match crate::ipc::read_state(name) {
        Ok(pem) => pem?,
        Err(error) => {
            log::debug!("failed to load the local SOTER ATTK over maintenance RPC: {error:#}");
            return None;
        }
    };
    Some((Key::from_pem(&pem)?, "maintenance service".to_string()))
}

#[cfg(test)]
fn default_attk() -> Option<(Key, String)> {
    static KEY: OnceLock<Key> = OnceLock::new();
    let key = KEY.get_or_init(|| Key::generate().expect("test ATTK generation failed"));
    Some((key.clone(), "test fixture".to_string()))
}

/// 按 uid 散落的 ASK 文件，读到就迁进 store 并删掉。
fn legacy_ask_file_paths(uid: i32) -> [String; 1] {
    [format!("/data/misc/keystore/ommega/soter_ask_{uid}.pem")]
}

/// store 路径。`OMMEGA_SOTER_ASK_STORE` 是真机单测的隔离口（测试与线上模块共用同一个
/// 文件会互相踩），跑测试时指到 /data/local/tmp 下的临时文件。
fn ask_store_path() -> &'static str {
    static PATH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PATH.get_or_init(|| {
        std::env::var_os("OMMEGA_SOTER_ASK_STORE")
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_else(|| store::PATH.to_string())
    })
    .as_str()
}
fn attk_fingerprint() -> Option<String> {
    let attk = current_attk()?;
    let digest =
        openssl::hash::hash(openssl::hash::MessageDigest::sha256(), attk.pem.as_bytes()).ok()?;
    Some(digest.iter().map(|b| format!("{b:02x}")).collect())
}

fn read_store_pem(section: &str, key: &str) -> Option<String> {
    let path = ask_store_path();
    let attk = attk_fingerprint()?;
    match store::read_entry(Path::new(path), &attk, section, key) {
        Ok(pem) => pem,
        Err(error)
            if path == store::PATH && error.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            crate::ipc::read_soter_store_entry(&attk, section, key).ok()?
        }
        Err(error) => {
            log::warn!("cannot read the SOTER store: {error}");
            None
        }
    }
}

fn update_ask_store(change: &Change) -> Option<bool> {
    let attk = attk_fingerprint()?;
    let path = ask_store_path();
    match store::update(Path::new(path), &attk, change) {
        Ok(updated) => Some(updated),
        Err(error)
            if path == store::PATH && error.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            match crate::ipc::update_soter_store(&attk, change) {
                Ok(updated) => Some(updated),
                Err(error) => {
                    log::warn!(
                        "event=soter maintenance RPC could not update the SOTER store: {error:#}"
                    );
                    None
                }
            }
        }
        Err(error) => {
            log::warn!("event=soter cannot update the SOTER store: {error}");
            None
        }
    }
}

const MAX_SIGN_SESSIONS: usize = 256;
const SESSION_TTL: Duration = Duration::from_secs(60);

fn is_gone(key: &str) -> bool {
    read_store_pem(store::GONE_SECTION, key).is_some()
}

/// 测试用：把本地兜底的内存态和 store 全清掉，让「这把钥匙还没建」这类前提在重复跑时也成立。
#[cfg(test)]
pub(crate) fn reset_local_state_for_test() {
    if let Some(state) = state() {
        if let Ok(mut map) = state.volatile_asks.lock() {
            map.clear();
        }
        if let Ok(mut map) = state.counters.lock() {
            map.clear();
        }
        if let Ok(mut set) = state.ask_built.lock() {
            set.clear();
        }
    }
    if let Ok(mut origins) = ASK_ORIGINS.lock() {
        origins.clear();
    }
    let _ = std::fs::remove_file(ask_store_path());
}

fn attk_stamp() -> Option<SystemTime> {
    std::fs::metadata(ATTK_FILE_PATH)
        .and_then(|meta| meta.modified())
        .ok()
}

/// 当前生效的 ATTK。文件没变就吃缓存，变了就现读 —— 换 key 不用重启 payload。
fn current_attk() -> Option<Key> {
    let state = state()?;
    let stamp = attk_stamp();
    {
        let cached = state.attk.lock().ok()?;
        if cached.1 == stamp {
            return Some(cached.0.clone());
        }
    }
    // A reload can call maintenance RPC. Keep it outside the state lock.
    let (key, origin) = load_attk_key()?;
    let mut cached = state.attk.lock().ok()?;
    if cached.1 == stamp {
        return Some(cached.0.clone());
    }
    if attk_stamp() != stamp {
        return None;
    }
    if cached.0.pem != key.pem {
        // ATTK 换了，内存里的 ASK 和计数器属于旧链。磁盘 store 单独校验指纹。
        if let Ok(mut map) = state.volatile_asks.lock() {
            map.clear();
        }
        if let Ok(mut map) = state.counters.lock() {
            map.clear();
        }
        if let Ok(mut set) = state.ask_built.lock() {
            set.clear();
        }
        log::info!(
            "event=soter ATTK hot-reloaded from {origin}; cleared in-memory ASK and counter"
        );
    }
    *cached = (key.clone(), stamp);
    Some(key)
}

/// 只看已有的 ASK（内存或盘上），不现造。
fn ask_existing(state: &State, uid: i32) -> Option<Key> {
    stored_ask(uid)
        .map(|(key, _)| key)
        .or_else(|| volatile_ask(state, uid))
}

fn volatile_ask(state: &State, uid: i32) -> Option<Key> {
    let key = state.volatile_asks.lock().ok()?.get(&uid).cloned()?;
    (!is_gone(&ask_gone_key(uid))).then_some(key)
}

/// 取（必要时造）某个 uid 的 ASK：先读 store，再看内存和旧文件，最后现生成并落盘。
fn ask_for(state: &State, uid: i32) -> Option<Key> {
    let (key, origin) = load_or_generate_ask(state, uid)?;
    if let Ok(mut map) = ASK_ORIGINS.lock() {
        map.insert(uid, origin.clone());
    }
    if let Ok(mut set) = state.ask_built.lock() {
        set.insert(uid);
    }
    log::info!("soter local ASK for uid {uid} loaded from {origin}");
    Some(key)
}

fn load_or_generate_ask(state: &State, uid: i32) -> Option<(Key, String)> {
    let mut replace = false;
    if let Some(pem) = read_store_pem(store::ASK_SECTION, &uid.to_string()) {
        match Key::from_pem(&pem) {
            Some(key) => return Some((key, format!("store:uid={uid}"))),
            None => {
                log::warn!(
                    "soter local ask for uid {uid} in the store is not a usable RSA PEM; ignoring it"
                );
                replace = true;
            }
        }
    }
    if let Some(key) = volatile_ask(state, uid) {
        return Some((key, format!("generated:memory:{uid}")));
    }

    // 按 uid 散落的 pem：读到就迁进 store 并删掉。
    for path in legacy_ask_file_paths(uid) {
        let Ok(pem) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Some(key) = Key::from_pem(&pem) else {
            log::warn!(
                "soter local ask for uid {uid} at {path} is not a usable RSA PEM; ignoring it"
            );
            continue;
        };
        let change = Change::PutAsk { uid, pem, replace };
        match update_ask_store(&change) {
            Some(true) => {
                let _ = std::fs::remove_file(&path);
                return Some((key, format!("migrated:{path}->{}", ask_store_path())));
            }
            Some(false) => return stored_ask(uid),
            None => return Some((key, format!("file:{path}"))),
        }
    }

    generate_ask_for(state, uid, replace)
}

fn stored_ask(uid: i32) -> Option<(Key, String)> {
    let pem = read_store_pem(store::ASK_SECTION, &uid.to_string())?;
    Some((Key::from_pem(&pem)?, format!("store:uid={uid}")))
}

fn generate_ask_for(state: &State, uid: i32, replace: bool) -> Option<(Key, String)> {
    let key = Key::generate()?;
    let pem = String::from_utf8(key.private.private_key_to_pem_pkcs8().ok()?).ok()?;
    match update_ask_store(&Change::PutAsk { uid, pem, replace }) {
        Some(true) => {
            if let Ok(mut asks) = state.volatile_asks.lock() {
                asks.remove(&uid);
            }
            let path = ask_store_path();
            log::info!("soter local generated a new ASK for uid {uid} in {path}");
            Some((key, format!("generated:{path}#uid={uid}")))
        }
        Some(false) => stored_ask(uid),
        None => {
            state.volatile_asks.lock().ok()?.insert(uid, key.clone());
            log::warn!(
                "soter local is using an in-memory ASK for uid {uid}; it changes after restart"
            );
            Some((key, format!("generated:memory:{uid}")))
        }
    }
}

fn state() -> Option<&'static State> {
    static STATE: OnceLock<State> = OnceLock::new();
    if let Some(state) = STATE.get() {
        return Some(state);
    }
    // A temporary maintenance failure must leave initialization retryable.
    let stamp = attk_stamp();
    let Some((attk, origin)) = load_attk_key() else {
        return STATE.get();
    };
    Some(STATE.get_or_init(|| {
        log::info!("soter local ATTK loaded from {origin}");
        let _ = ATTK_ORIGIN.set(origin);
        State {
            attk: Mutex::new((attk, stamp)),
            volatile_asks: Mutex::new(HashMap::new()),
            counters: Mutex::new(HashMap::new()),
            ask_built: Mutex::new(HashSet::new()),
            sessions: Mutex::new(HashMap::new()),
            next_session: Mutex::new(now_millis()),
        }
    }))
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// 一台"看起来像真机"的设备号：平台前缀 + 12 字节十六进制。
/// 两个来源：daemon 写下的文件，或按本机序列号现派生；都拿不到就是空串（本地这条路不答）。
pub(crate) fn device_id() -> String {
    cpu_id()
}

/// 本地兜底报的 cpu_id。
///
/// 1. `soter_cpu_id.force`：这份 ATTK 自带的号；
/// 2. 本机序列号派生（本地 ATTK 是现造的，身份就是这台机器）。
///
/// 不读 `/data/misc/keystore/ommega/soter_cpu_id`（那是转发链路学来的 B 端号）；序列号在部分域
/// 读不到时用 [`LOCAL_CPU_ID_PATH`] 那份缓存。都拿不到就报空串，不编造。
fn cpu_id() -> String {
    // 这笔被问得很频（每次导出/签名都要），而它要读两个文件；app 域那两个读还是 RPC。
    // 缓存几秒：强制的 cpu_id 是人手工改的，不需要毫秒级生效。
    const CPU_ID_TTL: Duration = Duration::from_secs(10);
    static CACHE: Mutex<Option<(Instant, String)>> = Mutex::new(None);

    if let Ok(guard) = CACHE.lock() {
        if let Some((at, value)) = guard.as_ref() {
            if at.elapsed() <= CPU_ID_TTL {
                return value.clone();
            }
        }
    }
    let value = cpu_id_uncached();
    if let Ok(mut guard) = CACHE.lock() {
        *guard = Some((Instant::now(), value.clone()));
    }
    value
}

fn cpu_id_uncached() -> String {
    let forced = crate::state::read("soter_cpu_id.force");
    let derived = device_info().derived_cpu_id.as_deref();
    match local_cpu_id(forced.as_deref(), derived) {
        (value, "forced") => {
            log::info!("event=soter cpu_id forced by {CPU_ID_OVERRIDE}");
            return value;
        }
        (value, "derived") if !value.is_empty() => {
            publish_local_cpu_id(&value);
            return value;
        }
        _ => {}
    }
    read_local_cpu_id().unwrap_or_default()
}

/// 本机派生 cpu_id 的落盘位置。`system_data_file`，宿主那份 payload 读得到。
const LOCAL_CPU_ID_PATH: &str = "/data/misc/keystore/ommega/soter_local_cpu_id";

/// 把算出来的派生号落盘给 app 域的 payload 用（best effort，内容没变就不写）。
pub(crate) fn publish_local_cpu_id(value: &str) {
    if value.is_empty() || read_local_cpu_id().as_deref() == Some(value) {
        return;
    }
    let line = format!("soter_cpu_id: {value}\n");
    if crate::state::write("soter_local_cpu_id", &line) {
        log::info!("event=soter published local cpu_id to {LOCAL_CPU_ID_PATH}");
    }
}

fn read_local_cpu_id() -> Option<String> {
    let text = crate::state::read("soter_local_cpu_id")?;
    kmr_common::soter_relay::parse_cpu_id(&text)
}

/// `cpu_id()` 里跟文件读写无关的那半（测试要拿假输入跑）。
fn local_cpu_id(forced: Option<&str>, derived: Option<&str>) -> (String, &'static str) {
    if let Some(text) = forced {
        match kmr_common::soter_relay::parse_cpu_id(text) {
            Some(id) => return (id, "forced"),
            None => log::warn!(
                "event=soter {CPU_ID_OVERRIDE} exists but holds no valid cpu_id; falling back to this machine's own id"
            ),
        }
    }
    (derived.unwrap_or_default().to_string(), "derived")
}

// ---------------------------------------------------------------------------
// 本机设备信息：本地模式该拿这台机器自己的东西填，不编常量
// ---------------------------------------------------------------------------

#[cfg(target_os = "android")]
extern "C" {
    /// bionic 里现成的属性读取，返回写进 value 的长度（0 = 没这条属性）。
    fn __system_property_get(name: *const libc::c_char, value: *mut libc::c_char) -> libc::c_int;
}

/// 读一条系统属性（走 `getprop`：payload 里 `__system_property_get` 拿不到值）。
/// app 域连 fork 都会被拒，那种进程只能靠 [`LOCAL_CPU_ID_PATH`] 的缓存。
#[cfg(target_os = "android")]
pub(crate) fn prop(name: &str) -> Option<String> {
    let output = std::process::Command::new("/system/bin/getprop")
        .arg(name)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (!value.is_empty()).then_some(value)
}

/// 非 Android（开发机上 `cargo check`）读不到属性，一律当没有，走兜底值。
#[cfg(not(target_os = "android"))]
fn prop(_name: &str) -> Option<String> {
    None
}

/// 这台机器的 SOTER 设备信息。属性只读一次，之后复用。
struct DeviceInfo {
    /// 按本机真实序列号派生的号（平台前缀 + 12 字节十六进制）；序列号读不到就是 `None`。
    derived_cpu_id: Option<String>,
    fp_n: String,
    fp_v: String,
    tee_n: String,
    tee_v: String,
    /// 签名 JSON 里那个 `fid`（指纹 id）。
    fid: String,
}

fn device_info() -> &'static DeviceInfo {
    static INFO: OnceLock<DeviceInfo> = OnceLock::new();
    INFO.get_or_init(|| {
        let serial = prop("ro.boot.serialno").or_else(|| prop("ro.serialno"));
        // cpu_id 为空时本地层整笔不答，这条日志说明是属性读不到还是派生失败。
        log::info!(
            "event=soter device_info serial={:?} derived_cpu_id={:?}",
            serial,
            serial.as_deref().map(cpu_id_from)
        );
        DeviceInfo {
            derived_cpu_id: serial.as_deref().map(cpu_id_from),
            fp_n: fingerprint_name(),
            fp_v: fingerprint_version(),
            tee_n: tee_name(),
            tee_v: tee_version(),
            fid: fid_from(serial.as_deref()),
        }
    })
}

/// 一台像真机的设备号：平台前缀（高通 `00000000` / MTK `09000000`）+ 12 字节十六进制，只拿真实序列号算。
fn cpu_id_from(serial: &str) -> String {
    let mut input = Vec::with_capacity(24 + serial.len());
    input.extend_from_slice(b"ommega-a-side-soter:");
    input.extend_from_slice(serial.as_bytes());
    let digest = openssl::sha::sha256(&input);
    let mut out = String::from(platform().cpu_prefix);
    for byte in &digest[..12] {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// 指纹 id：真值在 TA 里拿不到，按本机派生一个稳定的十位十进制串。
fn fid_from(serial: Option<&str>) -> String {
    let serial = serial.unwrap_or(FALLBACK_SEED);
    let mut input = Vec::with_capacity(26 + serial.len());
    input.extend_from_slice(b"ommega-a-side-soter-fid:");
    input.extend_from_slice(serial.as_bytes());
    let digest = openssl::sha::sha256(&input);
    let n = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 4_000_000_000;
    (1_000_000_000u64 + n as u64).to_string()
}

/// 指纹厂商，归一成原厂那几种拼法；认不出来就用平台默认。不能报 `unknown`（一眼壳）。
fn fingerprint_name() -> String {
    if prop("ro.vendor.feature.zte_fingerprint_default_goodix_g7_aidl").is_some()
        || prop("ro.vendor.feature.zte_fingerprint_default_goodix_gf96xx_g7_cali").is_some()
    {
        return "Goodix".to_string();
    }
    let hardware = prop("ro.hardware.fingerprint")
        .unwrap_or_default()
        .to_lowercase();
    for (needle, name) in [
        ("fpc", "FPC"),
        ("goodix", "Goodix"),
        ("silead", "Silead"),
        ("egis", "Egis"),
        ("qbt", "QBT"),
    ] {
        if hardware.contains(needle) {
            return name.to_string();
        }
    }
    platform().fp_n.to_string()
}

/// 指纹固件版本。有真版本号就用真的，没有就用平台默认。
fn fingerprint_version() -> String {
    for name in [
        "persist.vendor.fingerprint.fw_version",
        "vendor.fingerprint.fw_version",
        "ro.vendor.fingerprint.fw_version",
        "persist.goodix.fw_version",
    ] {
        if let Some(value) = prop(name) {
            return value;
        }
    }
    if prop("ro.vendor.feature.zte_fingerprint_default_goodix_gf96xx_g7_cali").is_some() {
        return "GF96xx".to_string();
    }
    platform().fp_v.to_string()
}

/// TEE 名字，取平台定义的原厂名（高通 QSEE / MTK Kinibi）。
fn tee_name() -> String {
    platform().tee_n.to_string()
}

/// TEE 版本，取平台定义的原厂号（高通 `5` / Kinibi `10018`）。
fn tee_version() -> String {
    platform().tee_v.to_string()
}

/// 后端给出来的一笔应答。三个分支跟 HAL 的方法签名一一对应，别混：形状错了宿主解出来的是垃圾。
pub(crate) enum Answer {
    /// 只有返回值的那些 op（generate* / has* / remove*）。
    Code(i32),
    /// 带 `out SoterBufferReturn` 的那些（exportXxxPublicKey / finishSign / getDeviceId）：
    /// 返回值加一份数据。`data` 为 `None` 时那 4 字节非空标记写 0，形状不能省。
    Buffer { code: i32, data: Option<Vec<u8>> },
    /// `initSign` 的回复，它返回的是 `SoterInitReturn`（status + session）。
    Init { status: i32, session: i64 },
}

/// 本地后端实现了的 HAL 号码（1..14 全部）。
pub(crate) const HANDLED_CODES: [u32; 14] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];

/// 这个号码本地有没有实现。参数不够时 `answer` 仍返回 `None`，由上层透给真 HAL。
pub(crate) fn answerable(code: u32) -> bool {
    HANDLED_CODES.contains(&code)
}

/// 这个会话号是不是本进程开的：本进程开的 `initSign`，它对应的 `finishSign` 也必须本地答
/// （问远程就是 B 端不认识这个句柄，直接回 -204）。
pub(crate) fn has_session(session: i64) -> bool {
    state()
        .and_then(|state| {
            state.sessions.lock().ok().map(|map| {
                map.get(&session)
                    .is_some_and(|s| s.created.elapsed() <= SESSION_TTL)
            })
        })
        .unwrap_or(false)
}

/// 按号码算一笔应答。认不出来、或少参数就返回 `None`，让上层透给真 HAL。///
/// 只处理 HAL 那半边（`call.hal`）：App 面向那半边由宿主自己包成 `SoterExportResult` 给 App。
pub(crate) fn answer(call: &soter::SoterCall) -> Option<Answer> {
    let result = answer_inner(call);
    // 记一笔应答：得知道它回来了什么，才能分清是没答（透传）还是答错。`data` 只记长度。
    match &result {
        Some(Answer::Code(code)) => {
            log::info!("event=soter local answer op={} code={}", call.code, code)
        }
        Some(Answer::Buffer { code, data }) => log::info!(
            "event=soter local answer op={} code={} len={}",
            call.code,
            code,
            data.as_ref().map(|bytes| bytes.len()).unwrap_or(0)
        ),
        Some(Answer::Init { status, session }) => log::info!(
            "event=soter local answer op={} status={} session={}",
            call.code,
            status,
            session
        ),
        None => {
            log::info!(
                "event=soter local answer op={} = none (passthrough)",
                call.code
            );
            // app 域进程里文件日志是哑的，本地这条路答不出来时只能顺 RPC 报给 daemon。
            crate::ipc::report_event(format!(
                "event=soter local answer op={} = none (passthrough)",
                call.code
            ));
        }
    }
    result
}

/// 实际的应答逻辑，外壳在 [`answer`]。
fn answer_inner(call: &soter::SoterCall) -> Option<Answer> {
    if !call.hal {
        return None;
    }
    // 产线 provisioning 三兄弟最先处理：不碰本机身份、也不建钥匙，所以不用过 cpu_id 前置检查
    // （工程模式跑在 vendor 域，那份 cpu_id 文件它常常读不到）。
    match call.code {
        14 => return Some(Answer::Code(OK)),
        6 => return Some(Answer::Code(OK)),
        2 => {
            return Some(Answer::Buffer {
                code: OK,
                data: Some(ask_public_document(call.uid.unwrap_or(-1))),
            })
        }
        _ => {}
    }
    let Some(state) = state() else {
        crate::ipc::report_event(format!(
            "event=soter local bail op={} reason=no-attk",
            call.code
        ));
        return None;
    };
    // 没有任何真实身份来源（daemon 那份没读到、序列号也读不到）时这一笔不答，让上层透传。
    // 不许编一个（编出来的号在业务侧一眼假）。
    if cpu_id().is_empty() {
        log::warn!("event=soter local has no real cpu_id; not answering this call locally");
        crate::ipc::report_event(format!(
            "event=soter local bail op={} reason=empty-cpu-id",
            call.code
        ));
        return None;
    }
    match call.code {
        // exportAskPublicKey(uid) —— 这个 uid 的 ASK 自描述，由 ATTK 签（ATTK 是 ASK 的根）
        1 => {
            let uid = call.uid?;
            // 有料就导出；没料但墓碑在就不现造（真机删了就是删了）。
            let ask = match ask_existing(state, uid) {
                Some(key) => Some(key),
                None if is_gone(&ask_gone_key(uid)) => None,
                None => ask_for(state, uid),
            };
            let Some(ask) = ask else {
                return Some(Answer::Buffer {
                    code: NOT_FOUND,
                    data: None,
                });
            };
            let counter = bump_counter(state, uid);
            let document = ask_json(&ask.pem, uid, counter).ok()?;
            let signature = current_attk()?.sign(&document)?;
            let data = envelope(&document, &signature);
            log::info!(
                "soter local export ASK uid={uid} document={} envelope={}",
                document.len(),
                data.len()
            );
            Some(Answer::Buffer {
                code: OK,
                data: Some(data),
            })
        }
        // exportAuthKeyPublicKey(uid, alias) —— 回的是 AuthKey 的自描述信封，
        // 拿 ASK 私钥签（App 先有 ASK 公钥，验的就是这把）。
        3 => {
            let (uid, alias) = (call.uid?, call.alias.as_deref()?);
            // 有料就导出，跟 ASK（1 号）同源：都看 store，不看墓碑。
            let Some(key) = auth_key(uid, alias) else {
                return Some(Answer::Buffer {
                    code: AUTH_KEY_NOT_READY,
                    data: None,
                });
            };
            let counter = bump_counter(state, uid);
            let document = auth_json(&key, uid, counter);
            // 这层必须用 **该 uid 的 ASK** 签：App 手里只有这个 uid 的 ASK 公钥
            //（ASK 自己那一层才是 ATTK 签的）。
            let signature = ask_for(state, uid)?.sign(&document)?;
            Some(Answer::Buffer {
                code: OK,
                data: Some(envelope(&document, &signature)),
            })
        }
        // finishSign(session) —— 签的是那段 JSON 原文（不是 challenge 的字节），
        // 拿 AuthKey 签，回「JSON + 签名」的信封。
        4 => {
            let session = call.session?;
            // 先取授权 key、确认拿得到再摘会话（反过来做的话 store 一失败会话就没了、不可重试）。
            // 过期的会话顺手抹掉；调用方对不上的不动它。
            let peeked = state.sessions.lock().ok()?.get(&session).cloned();
            if peeked
                .as_ref()
                .is_some_and(|s| s.created.elapsed() > SESSION_TTL)
            {
                state.sessions.lock().ok()?.remove(&session);
            }
            let found = peeked
                .filter(|s| s.is_usable(call.caller_uid))
                .and_then(|s| auth_key(s.uid, &s.alias).map(|k| (s, k)));
            match found {
                Some((s, key)) => {
                    state.sessions.lock().ok()?.remove(&session);
                    // 真机 QSEE 只在刚做过指纹后给签；initSign 后紧跟着的 finishSign
                    // 没有指纹，真机回 -26（会话同时作废）。
                    if platform().sign_requires_biometric
                        && s.created.elapsed() < Duration::from_millis(BIOMETRIC_PROMPT_MIN_MS)
                    {
                        log::info!(
                            "event=soter local finishSign too early ({} ms); answering -26",
                            s.created.elapsed().as_millis()
                        );
                        return Some(Answer::Buffer {
                            code: QCOM_VERIFICATION_FAILED,
                            data: None,
                        });
                    }
                    let counter = bump_counter(state, s.uid);
                    let document = sign_json(s.uid, &s.raw, counter);
                    let signature = key.sign(&document)?;
                    Some(Answer::Buffer {
                        code: OK,
                        data: Some(envelope(&document, &signature)),
                    })
                }
                // 本地没这个会话：initSign 是托管端落的号，得透出去让上层转给托管端（回 -1000 就永远签不成）。
                None => None,
            }
        }
        // generateAskKeyPair(uid)：已有 ASK 按幂等成功返回。
        // 有的 App/检测器把 MTK 的 -5 当成准备失败；本地后端已经能导出同一把 ASK，
        // 继续回 -5 只会让它删掉重建。counter 不能重置 —— 回退会被 App 当重放。
        5 => {
            let uid = call.uid?;
            if platform().generate_rotates {
                let (_, origin) = generate_ask_for(state, uid, true)?;
                if let Ok(mut map) = ASK_ORIGINS.lock() {
                    map.insert(uid, origin);
                }
                if let Ok(mut set) = state.ask_built.lock() {
                    set.insert(uid);
                }
                return Some(Answer::Code(OK));
            }
            let built = state
                .ask_built
                .lock()
                .map(|set| set.contains(&uid))
                .unwrap_or(false);
            if built && ask_exists(state, uid) {
                return Some(Answer::Code(OK));
            }
            ask_for(state, uid)?;
            if let Ok(mut set) = state.ask_built.lock() {
                set.insert(uid);
            }
            Some(Answer::Code(OK))
        }
        // generateAuthKeyPair(uid, alias) —— 已有 AuthKey 也按幂等成功返回。
        // 同 ASK：检测器把 -5 当准备失败，而本地已经能导出/签名，不应再报错。
        7 => {
            let (uid, alias) = (call.uid?, call.alias.as_deref()?);
            let replace = platform().generate_rotates;
            if !replace && auth_key(uid, alias).is_some() {
                return Some(Answer::Code(OK));
            }
            let pem = Key::generate()
                .and_then(|key| key.private.private_key_to_pem_pkcs8().ok())
                .and_then(|pem| String::from_utf8(pem).ok());
            let Some(pem) = pem else {
                return Some(Answer::Code(AUTH_KEY_NOT_READY));
            };
            let change = Change::PutAuth {
                uid,
                alias: alias.to_string(),
                pem,
                replace,
            };
            let code = match update_ask_store(&change) {
                Some(true) | Some(false) => OK,
                None => AUTH_KEY_NOT_READY,
            };
            Some(Answer::Code(code))
        }
        // getDeviceId()：真机回 **32 个 ASCII 十六进制字符 + 结尾 `\0`**（33 字节，MTK）或
        // 16 字节二进制（高通），形状要跟真机一致。
        8 => Some(Answer::Buffer {
            code: OK,
            data: Some(device_id_reply(&device_id())),
        }),
        // hasAskAlready(uid)：本地 ASK 是自签的，答「有」会让应用跳过上报、拿假 ASK 建 AuthKey
        // → 被拒 → 自删重试。
        9 => {
            // 看内存/盘上真有没有，不能只看 `ask_built`（会出现「答没有、但导出却有料」的不一致）。
            let uid = call.uid?;
            Some(Answer::Code(if ask_exists(state, uid) {
                OK
            } else {
                NOT_FOUND
            }))
        }
        // hasAuthKey(uid, alias)
        10 => {
            let (uid, alias) = (call.uid?, call.alias.as_deref()?);
            let present = auth_key(uid, alias).is_some();
            Some(Answer::Code(if present { OK } else { AUTH_KEY_NOT_READY }))
        }
        // initSign(uid, alias, challenge)
        11 => {
            let (uid, alias) = (call.uid?, call.alias.as_deref()?);
            if auth_key(uid, alias).is_none() {
                return Some(Answer::Init {
                    status: AUTH_KEY_NOT_READY,
                    session: 0,
                });
            }
            // 挑战原文照存：真机把它写进签名 JSON 的 `raw` 里，我们照做。
            let raw = call.challenge.as_deref()?.to_string();
            let mut next = state.next_session.lock().ok()?;
            *next += 1;
            let session = *next;
            {
                // 未完成的会话不会自己消失（探测机、App 中退、进程被杀），不清就只增不减。
                // 清了最多让那次签名重来，不会弄错数据。
                let mut sessions = state.sessions.lock().ok()?;
                if sessions.len() >= MAX_SIGN_SESSIONS {
                    // 先清过期的，还超才整表清。
                    sessions.retain(|_, s| s.created.elapsed() <= SESSION_TTL);
                    if sessions.len() >= MAX_SIGN_SESSIONS {
                        sessions.clear();
                    }
                }
                sessions.insert(
                    session,
                    SignSession {
                        uid,
                        alias: alias.to_string(),
                        raw,
                        created: Instant::now(),
                        caller: call.caller_uid,
                    },
                );
            }
            Some(Answer::Init {
                status: OK,
                session,
            })
        }
        // removeAllUidKey(uid)：连同该 uid 的 ASK 一起删（ASK 是 per-uid 的），下次 9 号答「没有」。
        12 => {
            let uid = call.uid?;
            if update_ask_store(&Change::RemoveUid { uid }) != Some(true) {
                return Some(Answer::Code(NOT_FOUND));
            }
            if let Ok(mut map) = state.volatile_asks.lock() {
                map.remove(&uid);
            }
            if let Ok(mut map) = ASK_ORIGINS.lock() {
                map.remove(&uid);
            }
            for path in legacy_ask_file_paths(uid) {
                let _ = std::fs::remove_file(path);
            }
            if let Ok(mut set) = state.ask_built.lock() {
                set.remove(&uid);
            }
            Some(Answer::Code(OK))
        }
        // removeAuthKey(uid, alias)
        13 => {
            let (uid, alias) = (call.uid?, call.alias.as_deref()?);
            let change = Change::RemoveAuth {
                uid,
                alias: alias.to_string(),
            };
            let code = if update_ask_store(&change) == Some(true) {
                OK
            } else {
                AUTH_KEY_NOT_READY
            };
            Some(Answer::Code(code))
        }
        _ => None,
    }
}

/// 产线 provisioning（2 号 `exportAttkPublicKey`）要的 ATTK 自描述：`pub_key` 是 ATTK 自己，
/// 签名也用 ATTK 私钥（链的根，它自签）。跟 1 号不同：1 号的 `pub_key` 是该 uid 的 ASK。
pub(crate) fn ask_public_document(uid: i32) -> Vec<u8> {
    let Some(state) = state() else {
        return Vec::new();
    };
    let counter = bump_counter(state, uid);
    let Some(attk) = current_attk() else {
        return Vec::new();
    };
    let Ok(document) = ask_json(&attk.pem, uid, counter) else {
        return Vec::new();
    };
    let Some(signature) = attk.sign(&document) else {
        return Vec::new();
    };
    envelope(&document, &signature)
}

/// 这个 uid 的 ASK 在不在（内存缓存或盘上那份都算）。给 `generateAskKeyPair` 用：
/// 真机对已有 ASK 的请求回 -5，不重铸。
fn ask_exists(state: &State, uid: i32) -> bool {
    read_store_pem(store::ASK_SECTION, &uid.to_string()).is_some()
        || volatile_ask(state, uid).is_some()
}

fn auth_key(uid: i32, alias: &str) -> Option<Key> {
    let pem = read_store_pem(store::AUTH_SECTION, &auth_id(uid, alias))?;
    Key::from_pem(&pem)
}

fn bump_counter(state: &State, uid: i32) -> u64 {
    use kmr_common::soter_counter::{counter_for, next_counter, set_counter};

    // counter 必须单调递增、重启不能回退：App 记着上次看到的值，小回去就当重放删钥匙。
    // 所有 App 共用一个文件（每行 `uid=counter`），读-改-写放在文件锁里（几个进程共用）。
    const PATH: &str = "/data/misc/keystore/ommega/soter_counter";

    let mem = state
        .counters
        .lock()
        .ok()
        .and_then(|map| map.get(&uid).copied())
        .unwrap_or(0);

    let next = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(PATH)
    {
        Ok(mut file) => {
            let _lock = file.lock(); // 锁跟着 fd，文件关闭（drop）时自动释放
            let mut text = String::new();
            let _ = file.read_to_string(&mut text);
            let next = next_counter(counter_for(&text, uid), mem);
            let updated = set_counter(&text, uid, next);
            let _ = file.seek(SeekFrom::Start(0));
            // 先写后截：反过来一旦 write_all 失败（ENOSPC/EDQUOT）文件就空了，
            // 所有 uid 的计数一起丢，下轮全部从 1 开始。
            if file.write_all(updated.as_bytes()).is_ok() {
                let _ = file.set_len(updated.len() as u64);
            }
            next
        }
        // 开不了文件（app 域进不去数据根）：让 daemon 在它那边加。它拿的是同一把 flock、
        // 同一份格式，所以两边不会互相盖；RPC 也不通就只留内存，**绝不**拿读不动的文本
        // 写回——那会把别的 uid 的计数整份抹掉。
        Err(_) => match crate::ipc::bump_counter(uid, mem) {
            Ok(next) => next,
            Err(error) => {
                log::warn!(
                    "event=soter counter rpc failed ({error:#}); keeping the value in memory"
                );
                mem.saturating_add(1)
                    .max(kmr_common::soter_counter::COUNTER_BASE)
            }
        },
    };

    if let Ok(mut map) = state.counters.lock() {
        map.insert(uid, next);
    }
    next
}

/// 把某个 uid 的计数写回去（已有就替换、没有就追加），其它行原样保留。
/// 文本格式跟 daemon 共用一份，这里只是转发。
#[cfg(test)]
fn set_counter(text: &str, uid: i32, value: u64) -> String {
    kmr_common::soter_counter::set_counter(text, uid, value)
}
/// 包 SOTER 的信封：`[i32 le JSON 长度][JSON][签名]`（小端，跟真机一致）。
fn envelope(document: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + document.len() + signature.len());
    out.extend_from_slice(&(document.len() as i32).to_le_bytes());
    out.extend_from_slice(document);
    out.extend_from_slice(signature);
    out
}

/// AuthKey 那份 JSON，`pub_key` 是 AuthKey 自己的公钥 —— **拿 ASK 私钥签**。
fn auth_json(key: &Key, uid: i32, counter: u64) -> Vec<u8> {
    format!(
        "{{\"pub_key\":{},\"cpu_id\":\"{}\",\"counter\":{},\"uid\":\"{}\"{}}}",
        json_string(&key.pem),
        cpu_id(),
        counter,
        uid,
        salt_field()
    )
    .into_bytes()
}

/// 签名现场那份 JSON。字段名和键序照真机：`raw` 在最前，一个字段都不能少（App 拿它当设备指纹）。
/// 平台差异见 [`platform`]。
struct Platform {
    cpu_prefix: &'static str,
    device_id_ascii: bool,
    declares_salt: bool,
    generate_rotates: bool,
    /// 签名文档（`sign_json`）里报的 TEE / 指纹身份：真机上这四格是 TA 报的原厂值，
    /// 本地拿不到真值就报平台那套，不写自己的名字和版本。
    tee_n: &'static str,
    tee_v: &'static str,
    fp_n: &'static str,
    fp_v: &'static str,
    /// 真机签名前要现场走过生物认证：initSign 之后立刻 finishSign 会回 -26。
    sign_requires_biometric: bool,
}

fn platform() -> &'static Platform {
    static P: OnceLock<Platform> = OnceLock::new();
    P.get_or_init(|| {
        let soc = prop("ro.soc.manufacturer")
            .unwrap_or_default()
            .to_lowercase();
        let board = prop("ro.board.platform").unwrap_or_default().to_lowercase();
        let mtk = soc.contains("mediatek") || soc.contains("mtk") || board.starts_with("mt");
        if mtk {
            Platform {
                cpu_prefix: "09000000",
                device_id_ascii: true,
                declares_salt: true,
                generate_rotates: false,
                tee_n: "Kinibi",
                tee_v: "10018",
                fp_n: "FPC",
                fp_v: "1",
                sign_requires_biometric: false,
            }
        } else {
            Platform {
                cpu_prefix: "00000000",
                device_id_ascii: false,
                declares_salt: false,
                generate_rotates: true,
                tee_n: "QSEE",
                tee_v: "5",
                fp_n: "fingerprint",
                fp_v: "1",
                sign_requires_biometric: true,
            }
        }
    })
}

/// 这台机器上「签名前要走过生物认证」吗（高通真机语义）。
pub(crate) fn sign_requires_biometric() -> bool {
    platform().sign_requires_biometric
}

/// 丢掉一笔签名会话（finishSign 太早被拒时按单次使用处理）。
pub(crate) fn forget_session(session: i64) {
    if let Some(state) = state() {
        if let Ok(mut sessions) = state.sessions.lock() {
            sessions.remove(&session);
        }
    }
}

/// 一份自描述文档的尾巴：盐长字段（高通那套不放，验签方按默认的摘要长度算）。
fn salt_field() -> String {
    if platform().declares_salt {
        format!(",\"rsa_pss_saltlen\":{SALT_LEN}")
    } else {
        String::new()
    }
}

fn sign_json(uid: i32, raw: &str, counter: u64) -> Vec<u8> {
    let info = device_info();
    format!(
        "{{\"raw\":{},\"fid\":{},\"counter\":{},\"tee_n\":{},\"tee_v\":{},\"fp_n\":{},\"fp_v\":{},\"cpu_id\":{},\"uid\":{}{}}}",
        json_string(raw),
        json_string(&info.fid),
        counter,
        json_string(&info.tee_n),
        json_string(&info.tee_v),
        json_string(&info.fp_n),
        json_string(&info.fp_v),
        json_string(&cpu_id()),
        json_string(&uid.to_string()),
        salt_field()
    )
    .into_bytes()
}

/// ASK 那份 JSON。键序照现场抓到的来，`uid` 是字符串别写成数字。
/// `pub_pem` 是 **ASK 自己的公钥**（也可能是 ATTK）。
fn ask_json(pub_pem: &str, uid: i32, counter: u64) -> Result<Vec<u8>, ()> {
    let document = format!(
        "{{\"pub_key\":{},\"cpu_id\":\"{}\",\"counter\":{},\"uid\":\"{}\"{}}}",
        json_string(pub_pem),
        cpu_id(),
        counter,
        uid,
        salt_field()
    );
    Ok(document.into_bytes())
}

/// 32 个 hex 字符转 16 字节。
fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Some(out)
}

/// `getDeviceId` 的答复字节：高通回 16 字节 raw，MTK 回 32 个 ASCII hex + NUL。
fn device_id_reply(cpu: &str) -> Vec<u8> {
    if platform().device_id_ascii {
        let mut out = cpu.as_bytes().to_vec();
        out.push(0);
        out
    } else {
        hex_bytes(cpu).unwrap_or_default()
    }
}

/// 把一段文本包成 JSON 字符串字面量（转义引号、反斜杠和换行）。
fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RSA-PSS-SHA256 验签（盐长 `SALT_LEN`），测试里共用。
    fn verify_pss<T>(
        key: &openssl::pkey::PKey<T>,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), anyhow::Error>
    where
        T: openssl::pkey::HasPublic,
    {
        let md = openssl::hash::MessageDigest::sha256();
        let mut verifier =
            openssl::sign::Verifier::new(md, key).map_err(|e| anyhow::anyhow!("verifier: {e}"))?;
        verifier
            .set_rsa_padding(openssl::rsa::Padding::PKCS1_PSS)
            .map_err(|e| anyhow::anyhow!("pss padding: {e}"))?;
        verifier
            .set_rsa_pss_saltlen(openssl::sign::RsaPssSaltlen::custom(SALT_LEN))
            .map_err(|e| anyhow::anyhow!("pss saltlen: {e}"))?;
        let ok = verifier
            .verify_oneshot(signature, message)
            .map_err(|e| anyhow::anyhow!("verify: {e}"))?;
        if ok {
            Ok(())
        } else {
            Err(anyhow::anyhow!("signature did not verify"))
        }
    }

    /// 测试一律把 store 指到临时文件：默认位置在 /data/misc/keystore/ommega，
    /// 属主是 keystore，测试进程写不进去（删了也白删，删完还能导出）。
    /// 已经由外部指定就不覆盖。
    fn use_temp_store() {
        use std::sync::OnceLock;
        static ONCE: OnceLock<()> = OnceLock::new();
        ONCE.get_or_init(|| {
            if std::env::var_os("OMMEGA_SOTER_ASK_STORE").is_some() {
                return;
            }
            let mut path = std::env::temp_dir();
            path.push(format!(
                "ommega_soter_asks_test_{}.json",
                std::process::id()
            ));
            // SAFETY: 仅在测试里、且只设一次（OnceLock 兵）。
            unsafe { std::env::set_var("OMMEGA_SOTER_ASK_STORE", path) };
        });
    }

    fn call(code: u32, uid: Option<i32>, alias: Option<&str>) -> soter::SoterCall {
        use_temp_store();
        soter::SoterCall {
            hal: true,
            hidl: false,
            // 这里只比回答内容的型号，回包形状用不上，取高通那套。
            has_return_code: true,
            code,
            wire_code: code,
            op: "test",
            uid,
            alias: alias.map(str::to_string),
            challenge: None,
            session: None,
            key: None,
            caller_uid: None,
            data_size: 0,
        }
    }

    fn as_buffer(answer: Option<Answer>) -> Vec<u8> {
        match answer {
            Some(Answer::Buffer {
                data: Some(data), ..
            }) => data,
            _ => panic!("expected a buffer answer"),
        }
    }

    fn as_buffer_code(answer: Option<Answer>) -> i32 {
        match answer {
            Some(Answer::Buffer { code, .. }) => code,
            _ => panic!("expected a buffer answer"),
        }
    }

    fn as_code(answer: Option<Answer>) -> i32 {
        match answer {
            Some(Answer::Code(code)) => code,
            _ => panic!("expected a code answer"),
        }
    }

    #[test]
    fn the_attk_fixture_loads() {
        assert!(state().is_some(), "the fixture ATTK must load");
    }

    #[test]
    fn device_id_looks_like_a_real_one() {
        let id = device_id();
        assert_eq!(id.len(), 32, "SOTER device ids are 32 hex chars");
        assert!(id.starts_with(platform().cpu_prefix), "platform prefix");
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(id, device_id(), "the device id must be stable");
    }

    #[test]
    fn ask_payload_splits_and_verifies_with_the_attk() {
        let data = as_buffer(answer(&call(1, Some(10373), None)));
        assert!(
            data.len() > 4 + 256,
            "ASK payload holds json plus a signature"
        );
        let len = i32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
        let document = &data[4..4 + len];
        let signature = &data[4 + len..];
        assert_eq!(signature.len(), 256, "RSA-2048 signature is 256 bytes");

        // 键序和字段名是现场抓的，别改。盐长字段按平台：MTK 带、高通不带。
        let text = String::from_utf8(document.to_vec()).unwrap();
        assert!(text.starts_with("{\"pub_key\":"), "got {text}");
        for field in ["\"cpu_id\":", "\"counter\":", "\"uid\":\"10373\""] {
            assert!(text.contains(field), "ASK json is missing {field}: {text}");
        }
        if platform().declares_salt {
            assert!(text.contains("\"rsa_pss_saltlen\":32"), "got {text}");
        } else {
            assert!(
                !text.contains("rsa_pss_saltlen"),
                "高通那套不带这个字段: {text}"
            );
        }

        // 文档是 ASK 的自描述，签名那把是 ATTK（ATTK 签 ASK 的认证）
        verify_pss(&current_attk().unwrap().private, document, signature)
            .expect("the ASK document must verify");
    }

    #[test]
    fn the_app_facing_side_is_left_to_the_host() {
        let mut c = call(1, Some(10373), None);
        c.hal = false;
        assert!(answer(&c).is_none(), "only the HAL side is ours to answer");
    }

    /// 2 号（exportAttkPublicKey）由我们自己答；只有真没实现的号才交给真 HAL。
    #[test]
    fn unimplemented_codes_fall_through_to_the_real_hal() {
        assert!(
            answer(&call(2, Some(1), None)).is_some(),
            "exportAttkPublicKey 是我们自己答的"
        );
        assert!(
            answer(&call(99, Some(1), None)).is_none(),
            "99 号没人实现，得透传"
        );
    }

    #[test]
    fn missing_arguments_do_not_pretend_to_be_an_answer() {
        assert!(
            answer(&call(1, None, None)).is_none(),
            "exportAsk needs a uid"
        );
        assert!(
            answer(&call(3, Some(1), None)).is_none(),
            "exportAuth needs an alias"
        );
        assert!(
            answer(&call(4, None, None)).is_none(),
            "finishSign needs a session"
        );
    }

    #[test]
    fn device_id_answer_follows_the_platform_shape() {
        let data = as_buffer(answer(&call(8, None, None)));
        if platform().device_id_ascii {
            // MTK：33 字节 = 32 个 ASCII hex + `\0`。
            assert_eq!(data.len(), 33);
            assert_eq!(&data[..32], device_id().as_bytes());
            assert_eq!(data[32], 0, "末尾那个字节是 NUL");
            assert!(data[..32].iter().all(|b| b.is_ascii_hexdigit()));
        } else {
            // 高通：16 字节 raw，hex 出来就是 cpu_id。
            assert_eq!(data.len(), 16);
            let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, device_id());
        }
    }

    /// generate 的语义按平台走：MTK 第二次回 -5；高通每次重铸回 0。
    #[test]
    fn generate_follows_the_platform_semantics() {
        let uid = 4701;
        assert_eq!(as_code(answer(&call(5, Some(uid), None))), OK);
        let alias = "SecondGenerate";
        assert_eq!(as_code(answer(&call(7, Some(uid), Some(alias)))), OK);
        let first_auth = pem_of(
            &String::from_utf8(
                split_envelope(&as_buffer(answer(&call(3, Some(uid), Some(alias))))).0,
            )
            .unwrap(),
        );

        if platform().generate_rotates {
            assert_eq!(as_code(answer(&call(5, Some(uid), None))), OK);
            assert_eq!(as_code(answer(&call(7, Some(uid), Some(alias)))), OK);
            let second_auth = pem_of(
                &String::from_utf8(
                    split_envelope(&as_buffer(answer(&call(3, Some(uid), Some(alias))))).0,
                )
                .unwrap(),
            );
            assert_ne!(first_auth, second_auth, "高通那套每次 generate 都重铸");
        } else {
            assert_eq!(as_code(answer(&call(5, Some(uid), None))), NOT_FOUND);
            assert_eq!(
                as_code(answer(&call(7, Some(uid), Some(alias)))),
                NOT_FOUND,
                "MTK 那套已经在了就不重铸"
            );
            assert_eq!(as_code(answer(&call(10, Some(uid), Some(alias)))), OK);
        }
    }

    #[test]
    fn auth_keys_are_created_found_and_removed() {
        let uid = 4242;
        assert_eq!(
            as_code(answer(&call(10, Some(uid), Some("SoterAuthKey")))),
            AUTH_KEY_NOT_READY
        );

        assert_eq!(
            as_code(answer(&call(7, Some(uid), Some("SoterAuthKey")))),
            OK
        );
        assert_eq!(
            as_code(answer(&call(10, Some(uid), Some("SoterAuthKey")))),
            OK
        );

        // 导出 AuthKey 公钥：回的是信封，里面那把公钥的自描述得拿 ASK 公钥验得过
        let auth_envelope = as_buffer(answer(&call(3, Some(uid), Some("SoterAuthKey"))));
        let (auth_document, _) = split_envelope(&auth_envelope);
        let text = String::from_utf8(auth_document).unwrap();
        assert!(text.contains("BEGIN PUBLIC KEY"), "got {text}");

        assert_eq!(
            as_code(answer(&call(13, Some(uid), Some("SoterAuthKey")))),
            OK
        );
        assert_eq!(
            as_code(answer(&call(10, Some(uid), Some("SoterAuthKey")))),
            AUTH_KEY_NOT_READY
        );
    }

    #[test]
    fn remove_all_uid_key_only_takes_that_uid() {
        let (a, b) = (5100, 5200);
        assert_eq!(as_code(answer(&call(7, Some(a), Some("k")))), OK);
        assert_eq!(as_code(answer(&call(7, Some(b), Some("k")))), OK);

        assert_eq!(as_code(answer(&call(12, Some(a), None))), OK);
        assert_eq!(
            as_code(answer(&call(10, Some(a), Some("k")))),
            AUTH_KEY_NOT_READY
        );
        assert_eq!(as_code(answer(&call(10, Some(b), Some("k")))), OK);
    }

    #[test]
    fn sign_round_trip_verifies_with_the_auth_key() {
        let uid = 6001;
        let alias = "SignMe";
        assert_eq!(as_code(answer(&call(7, Some(uid), Some(alias)))), OK);

        let mut init = call(11, Some(uid), Some(alias));
        init.challenge = Some("deadbeef".to_string());
        let session = match answer(&init) {
            Some(Answer::Init { status, session }) => {
                assert_eq!(status, OK);
                session
            }
            _ => panic!("initSign must answer with a session"),
        };

        let mut finish = call(4, None, None);
        finish.session = Some(session);
        if sign_requires_biometric() {
            backdate_session(session);
        }
        let envelope = as_buffer(answer(&finish));
        let (document, signature) = split_envelope(&envelope);
        assert_eq!(signature.len(), 256, "RSA-2048 signature is 256 bytes");

        // 签的是 JSON 原文，`raw` 就是宿主传下来的挑战原文
        let text = String::from_utf8(document.clone()).unwrap();
        assert!(text.contains("\"raw\":\"deadbeef\""), "got {text}");

        // 拿导出的那把 AuthKey 公钥验这段 JSON —— 验得过才叫闭环
        let auth_envelope = as_buffer(answer(&call(3, Some(uid), Some(alias))));
        let (auth_document, _) = split_envelope(&auth_envelope);
        let auth_pem = pem_of(&String::from_utf8(auth_document).unwrap());
        assert!(
            verifies(&auth_pem, &document, &signature),
            "the sign document must verify with the exported AuthKey"
        );
        // 反过来，拿 ASK 的公钥是验不过的（签名那把确实是 AuthKey）
        assert!(
            !verifies(&ask_pem(uid), &document, &signature),
            "the sign document must not verify with the ASK key"
        );
    }

    #[test]
    fn init_sign_without_a_key_reports_not_found() {
        let mut c = call(11, Some(7777), Some("NoSuchKey"));
        c.challenge = Some("00".to_string());
        assert!(
            matches!(answer(&c), Some(Answer::Init { status, .. }) if status == AUTH_KEY_NOT_READY),
            "a missing auth key must come back as a -6 status"
        );
    }

    /// 高通平台上 initSign 之后立刻 finishSign（中间没走过指纹）必须回 -26 且不带数据，
    /// 会话也不能留着给第二次用；天玑那套不设门槛。
    #[test]
    fn finish_sign_immediately_after_init_follows_the_platform_semantics() {
        let uid = 6101;
        let alias = "TooFast";
        assert_eq!(as_code(answer(&call(7, Some(uid), Some(alias)))), OK);

        let mut init = call(11, Some(uid), Some(alias));
        init.challenge = Some("cafebabe".to_string());
        let session = match answer(&init) {
            Some(Answer::Init { status, session }) => {
                assert_eq!(status, OK);
                session
            }
            _ => panic!("initSign must answer with a session"),
        };

        let mut finish = call(4, None, None);
        finish.session = Some(session);
        let reply = answer(&finish);
        if sign_requires_biometric() {
            match reply {
                Some(Answer::Buffer { code, data }) => {
                    assert_eq!(code, QCOM_VERIFICATION_FAILED);
                    assert!(data.is_none(), "-26 不该带签名");
                }
                other => panic!("高通过早 finishSign 期望 -26，拿到 {other:?}"),
            }
            assert!(
                !has_session(session),
                "被拒的会话必须作废，不能给第二次 finishSign 再用"
            );
        } else {
            match reply {
                Some(Answer::Buffer { code, data }) if code == OK && data.is_some() => {}
                other => panic!("天玑过早 finishSign 期望正常签名，拿到 {other:?}"),
            }
        }
    }

    /// 把测试会话的开场时刻往前拨，跳过生物认证间隔门槛。
    fn backdate_session(session: i64) {
        if let Some(state) = state() {
            if let Ok(mut sessions) = state.sessions.lock() {
                if let Some(sign) = sessions.get_mut(&session) {
                    sign.created = Instant::now() - Duration::from_secs(1);
                }
            }
        }
    }

    #[test]
    fn finish_sign_with_an_unknown_session_falls_through() {
        // 不认识的会话号不能本地硬回 -1000：那可能正是托管端落的号，得放行。
        let mut c = call(4, None, None);
        c.session = Some(1);
        assert!(answer(&c).is_none());
    }

    /// 拆信封：`[i32 le JSON 长度][JSON][签名]`。
    fn split_envelope(data: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let len = i32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
        (data[4..4 + len].to_vec(), data[4 + len..].to_vec())
    }

    /// 从一份 JSON 里抠出 `pub_key` 的 PEM（够用就行，不引 JSON 库）。
    fn pem_of(document: &str) -> String {
        const BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
        const END: &str = "-----END PUBLIC KEY-----";
        let start = document.find(BEGIN).expect("the document carries a pem");
        let end = document.find(END).expect("the pem has a tail") + END.len();
        document[start..end].replace("\\n", "\n")
    }

    /// 拿一把 PEM 公钥验一段签名（RSA-PSS-SHA256）。
    fn verifies(pem: &str, message: &[u8], signature: &[u8]) -> bool {
        let Ok(public) = openssl::pkey::PKey::public_key_from_pem(pem.as_bytes()) else {
            return false;
        };
        verify_pss(&public, message, signature).is_ok()
    }

    /// 某个 uid 的 ASK 公钥 PEM。
    fn ask_pem(uid: i32) -> String {
        ask_for(state().unwrap(), uid)
            .expect("the uid has an ASK")
            .pem
            .clone()
    }

    #[test]
    fn the_auth_key_document_is_signed_by_the_ask() {
        let uid = 6100;
        let alias = "SoterAuthKeyPay";
        assert_eq!(as_code(answer(&call(7, Some(uid), Some(alias)))), OK);

        let envelope = as_buffer(answer(&call(3, Some(uid), Some(alias))));
        let (document, signature) = split_envelope(&envelope);
        let text = String::from_utf8(document.clone()).unwrap();

        // 字段名和键序照真机抓的来；盐长那格只有 MTK 那套才有，高通机型不能硬要求。
        let mut keys = vec!["pub_key", "cpu_id", "counter", "uid"];
        if platform().declares_salt {
            keys.push("rsa_pss_saltlen");
        }
        let order: Vec<usize> = keys
            .iter()
            .map(|k| text.find(&format!("\"{k}\"")).expect("key present"))
            .collect();
        assert!(
            order.windows(2).all(|w| w[0] < w[1]),
            "key order changed: {text}"
        );

        // App 是拿 ASK 公钥验这个信封的 —— 这一步验得过，AuthKey 这条链才算自洽
        assert!(
            verifies(&ask_pem(uid), &document, &signature),
            "the AuthKey document must verify with the ASK key"
        );
    }

    /// 2 号（exportAttkPublicKey）的 ATTK 自描述：`pub_key` 是 ATTK，签名也是 ATTK 自己。
    #[test]
    fn the_attk_certificate_is_self_signed() {
        let uid = 6401;
        let attk_pem = current_attk().expect("attk").pem.clone();

        let envelope = as_buffer(answer(&call(2, Some(uid), None)));
        let (document, signature) = split_envelope(&envelope);
        let text = String::from_utf8(document.clone()).unwrap();
        assert_eq!(
            pem_of(&text),
            attk_pem.trim_end(),
            "pub_key 必须是 ATTK 自己那把"
        );
        assert!(
            verifies(&attk_pem, &document, &signature),
            "ATTK 证书是自签的"
        );
        assert!(
            !verifies(&ask_pem(uid), &document, &signature),
            "ATTK 证书不是 ASK 签的，别把两层搞反"
        );
    }

    /// 本地兜底也跟着 uid 分家（跟真机 TA 一样）：机主与工作资料是两个槽位。
    #[test]
    fn local_material_is_per_uid() {
        let (owner, work_profile) = (10490, 1_010_490);
        let alias = "SoterAuthKey";
        // 重复跑时先清掉上一遍留下的料。
        reset_local_state_for_test();

        let owner_ask = ask_pem(owner);
        let work_ask = ask_pem(work_profile);
        assert_ne!(owner_ask, work_ask, "不同用户不能共用一把 ASK");
        assert_eq!(ask_pem(owner), owner_ask, "同一 uid 的 ASK 要稳定");

        // AuthKey 也在 uid 下面：机主建了，工作资料那边就当没建。
        assert_eq!(as_code(answer(&call(7, Some(owner), Some(alias)))), OK);
        assert_eq!(as_code(answer(&call(10, Some(owner), Some(alias)))), OK);
        assert_eq!(
            as_code(answer(&call(10, Some(work_profile), Some(alias)))),
            AUTH_KEY_NOT_READY
        );

        // 工作资料那边自己建一把：两边的 AuthKey 和各自的 ASK 对得上，不串。
        assert_eq!(
            as_code(answer(&call(7, Some(work_profile), Some(alias)))),
            OK
        );
        let owner_auth = pem_of(
            &String::from_utf8(
                split_envelope(&as_buffer(answer(&call(3, Some(owner), Some(alias))))).0,
            )
            .unwrap(),
        );
        let work_auth = pem_of(
            &String::from_utf8(
                split_envelope(&as_buffer(answer(&call(
                    3,
                    Some(work_profile),
                    Some(alias),
                ))))
                .0,
            )
            .unwrap(),
        );
        assert_ne!(owner_auth, work_auth, "两个 uid 的 AuthKey 不能是同一把");
    }

    #[test]
    fn the_sign_document_carries_the_device_fields() {
        let uid = 6200;
        let alias = "SignFields";
        assert_eq!(as_code(answer(&call(7, Some(uid), Some(alias)))), OK);

        let mut init = call(11, Some(uid), Some(alias));
        init.challenge = Some("0a1b2c3d".to_string());
        let session = match answer(&init) {
            Some(Answer::Init { session, .. }) => session,
            _ => panic!("initSign must answer with a session"),
        };
        let mut finish = call(4, None, None);
        finish.session = Some(session);
        if sign_requires_biometric() {
            backdate_session(session);
        }
        let (document, _) = split_envelope(&as_buffer(answer(&finish)));
        let text = String::from_utf8(document).unwrap();

        // 字段和键序照 B 端 TEE 现场抓的来；盐长字段按平台（MTK 带、高通不带）。
        let mut fields = vec![
            "raw", "fid", "counter", "tee_n", "tee_v", "fp_n", "fp_v", "cpu_id", "uid",
        ];
        if platform().declares_salt {
            fields.push("rsa_pss_saltlen");
        }
        let order: Vec<usize> = fields
            .iter()
            .map(|k| text.find(&format!("\"{k}\":")).expect("key present"))
            .collect();
        assert!(
            order.windows(2).all(|w| w[0] < w[1]),
            "key order changed: {text}"
        );
        assert!(text.contains("\"uid\":\"6200\""), "uid is a string: {text}");
        if platform().declares_salt {
            assert!(text.contains("\"rsa_pss_saltlen\":32"), "salt len: {text}");
        } else {
            assert!(
                !text.contains("rsa_pss_saltlen"),
                "高通那套不带这个字段: {text}"
            );
        }
    }

    /// 删过了就是删过了：`removeAllUidKey` / `removeAuthKey` 之后 `export*` 不能现造一把顶上。
    #[test]
    fn a_deleted_key_does_not_grow_back() {
        let uid = 4801;
        let alias = "DeletedGone";
        assert_eq!(as_code(answer(&call(5, Some(uid), None))), OK);
        assert_eq!(as_code(answer(&call(7, Some(uid), Some(alias)))), OK);

        // 删单个 AuthKey：它会消失，而且导不出来（不现造）。
        assert_eq!(as_code(answer(&call(13, Some(uid), Some(alias)))), OK);
        assert_eq!(
            as_code(answer(&call(10, Some(uid), Some(alias)))),
            AUTH_KEY_NOT_READY
        );
        assert_eq!(
            as_buffer_code(answer(&call(3, Some(uid), Some(alias)))),
            AUTH_KEY_NOT_READY
        );

        // 删整个 uid：ASK 也没了，导出不能把它变回来。
        assert_eq!(as_code(answer(&call(12, Some(uid), None))), OK);
        assert_eq!(as_buffer_code(answer(&call(1, Some(uid), None))), NOT_FOUND);
        assert_eq!(
            as_buffer_code(answer(&call(3, Some(uid), Some(alias)))),
            AUTH_KEY_NOT_READY
        );

        // 重建之后又能导出（墓碑被清）。
        assert_eq!(as_code(answer(&call(5, Some(uid), None))), OK);
        assert_eq!(as_buffer_code(answer(&call(1, Some(uid), None))), OK);
    }

    #[test]
    fn the_device_info_is_derived_from_this_machine() {
        let info = device_info();
        let derived = info
            .derived_cpu_id
            .as_deref()
            .expect("真机/真设备上序列号读得到；读不到这儿就该是 None");
        assert_eq!(derived.len(), 32, "SOTER device ids are 32 hex chars");
        assert!(derived.starts_with(platform().cpu_prefix));
        assert!(derived.chars().all(|c| c.is_ascii_hexdigit()));
        // `device_id()` 报的是「当前该报的那个」（文件里有就用文件里的，没有才用它）。
        assert_eq!(device_id(), cpu_id(), "device_id() 就是那个 cpu_id");
        assert_eq!(device_id(), device_id(), "同一个进程里报的号要稳");

        assert!(!info.fp_n.is_empty());
        assert!(!info.fp_v.is_empty());
        assert!(!info.tee_n.is_empty());
        assert!(!info.tee_v.is_empty());
        // 这四格是检测器直接摊给人看的：只能是原厂拼法，不能有我们自己的名字/版本/`unknown`。
        for value in [&info.tee_n, &info.tee_v, &info.fp_n, &info.fp_v] {
            assert!(
                !value.eq_ignore_ascii_case("unknown"),
                "占位值不能进文档: {value}"
            );
            assert!(
                !value.to_lowercase().contains("ommega"),
                "不能报自己的名字: {value}"
            );
            assert!(
                !value.contains(env!("CARGO_PKG_VERSION")),
                "不能报自己的版本号: {value}"
            );
        }
        assert!(
            info.tee_n == "QSEE" || info.tee_n == "Kinibi",
            "tee_n 得是原厂拼法: {}",
            info.tee_n
        );
        assert!(info.fid.len() >= 10, "fid 像真机那样是十位数字");
        assert!(info.fid.chars().all(|c| c.is_ascii_digit()));
    }

    /// 本地这条路的号只认两份：ATTK 自带的 force 号、本机派生号；B 端学来的号不参与。
    #[test]
    fn the_local_cpu_id_belongs_to_the_local_identity() {
        let forced = "090000005171734c42866bea148b21f5";
        let derived = device_info()
            .derived_cpu_id
            .as_deref()
            .expect("真机/真设备上序列号读得到");

        // force 文件（这份 ATTK 自己的号）优先。
        assert_eq!(
            local_cpu_id(Some(forced), Some(derived)),
            (forced.to_string(), "forced")
        );
        // 没带号就用本机派生那份。
        assert_eq!(
            local_cpu_id(None, Some(derived)),
            (derived.to_string(), "derived")
        );
        // 形状不对的 force 文件不采纳，回落本机号（绝不编一个）。
        assert_eq!(
            local_cpu_id(Some("nonsense"), Some(derived)),
            (derived.to_string(), "derived")
        );
        // 两个来源都没有：空串，上层据此整笔不答。
        assert_eq!(local_cpu_id(None, None), (String::new(), "derived"));
        assert_eq!(cpu_id(), device_id(), "device_id() 就是本地这个号");
        // 两台设备的号本来就不该一样。
        assert_ne!(forced, derived, "跟转发那条路的号必须是两个");
    }

    #[test]
    fn json_string_escapes_the_pem() {
        let escaped = json_string("a\"b\\c\nd");
        assert_eq!(escaped, "\"a\\\"b\\\\c\\nd\"");
    }

    /// 写一份临时 PEM，返回路径（测试完不删，临时目录自有清理）。
    fn temp_pem(name: &str, contents: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("ommega-soter-ask-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, contents).unwrap();
        path
    }

    /// 一把随机 RSA 的私钥 PEM（PKCS#8）。
    fn fresh_pem() -> String {
        let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
        let pkey = openssl::pkey::PKey::from_rsa(rsa).unwrap();
        String::from_utf8(pkey.private_key_to_pem_pkcs8().unwrap()).unwrap()
    }

    #[test]
    fn a_supplied_attk_file_wins_over_the_default() {
        let pem = fresh_pem();
        let path = temp_pem("soter_attk.pem", &pem);
        let (key, origin) = load_attk_key_with(Some(&path), || panic!("unused fallback"))
            .expect("the file must be used");

        // 用的确实是文件里那把，不是编进来的那把
        assert_eq!(key.pem, Key::from_pem(&pem).unwrap().pem);
        assert_eq!(origin, path.display().to_string());
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_missing_attk_file_falls_back_to_the_default() {
        let path = temp_pem("unused.pem", "");
        let missing = path.with_file_name("missing.pem");
        let (key, origin) = load_attk_key_with(Some(&missing), default_attk).unwrap();
        assert_eq!(key.pem, default_attk().unwrap().0.pem);
        assert_eq!(origin, "test fixture");
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_broken_attk_file_falls_back_to_the_default() {
        let path = temp_pem("broken.pem", "-----BEGIN PRIVATE KEY-----\nnope\n");
        let (key, origin) = load_attk_key_with(Some(&path), default_attk).unwrap();
        assert_eq!(key.pem, default_attk().unwrap().0.pem);
        assert_eq!(origin, "test fixture");
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn the_loaded_ask_reports_where_it_came_from() {
        // 这个进程里 `state()` 建过之后，来源一定是非空的（换 key 之后靠它看生效）
        assert!(state().is_some());
        let origin = ask_origin().expect("state() 初始化时写下了来源");
        assert!(!origin.is_empty());
    }

    #[test]
    fn counter_file_keeps_every_uid_on_its_own_line() {
        // 文本格式与递增规则在 `kmr_common::soter_counter`（daemon 那份也用同一个），
        // 这里只确认注入器转出去的那一层没走偏。
        use kmr_common::soter_counter::counter_for;
        let text = "10491=100\n10494=200\n";
        assert_eq!(counter_for(text, 10491), Some(100));
        assert_eq!(counter_for(text, 10494), Some(200));
        assert_eq!(counter_for(text, 99999), None);

        // 已有 uid：只改那一行，别的行原样保留
        let updated = set_counter(text, 10494, 300);
        assert_eq!(updated, "10491=100\n10494=300\n");

        // 新 uid：追加到末尾
        let appended = set_counter(text, 55555, 7);
        assert_eq!(appended, "10491=100\n10494=200\n55555=7\n");
    }
}
