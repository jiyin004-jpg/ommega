use rsbinder::BinderFeatures;

/// Magic prefix used by the km_compat C++ code to mark a key that is owned by an
/// underlying Keymaster hardware device that has been wrapped by km_compat. (The
/// final zero byte indicates that the blob is not software emulated.)
pub const KEYMASTER_BLOB_HW_PREFIX: &[u8] = b"pKMblob\x00";

/// Magic prefix used by the km_compat C++ code to mark a key that is owned by an
/// software emulation device that has been wrapped by km_compat. (The final one
/// byte indicates that the blob is software emulated.)
pub const KEYMASTER_BLOB_SW_PREFIX: &[u8] = b"pKMblob\x01";

pub const RPC_SOCKET_CONTEXT: &str = "u:r:keystore:s0";

/// Peer list the injector keeps so the daemon can recognize a process it injected.
///
/// The peer pid arrives over SO_PEERCRED and cannot be forged, but the kernel hides other
/// uids' /proc entries from the keystore uid (hidepid), so their command line is not
/// readable and there is nothing else in the peer credentials to go on. The injector runs
/// as root and writes the pids it injected here; this is what the app-socket authorizer
/// matches against. Written by `ommega-injector` (the path is named there too).
pub const RPC_PEER_STATE: &str = "/data/misc/keystore/ommega/rpc.peers";

/// 远端链里声明的设备身份落盘到这个文件，root 侧 `daemon` 读走并用 resetprop 对齐本机。
/// 文件写在 keystore 状态目录（0700 keystore）。
pub const REMOTE_IDENTITY_STATE: &str = "/data/misc/keystore/ommega/remote_identity";

/// Second RPC rendezvous point, on the abstract unix namespace.
///
/// The file socket lives under the keystore state dir, which is 0700 keystore, so
/// an app-domain process (the SOTER host, uid 1000) cannot traverse into it. An
/// abstract socket has no filesystem entry, so DAC does not apply and admission
/// rests on SELinux plus the server authorizer. The name is duplicated in
/// `ommega-injector`'s `ipc.rs`: the two crates share no code.
pub const RPC_ABSTRACT_NAME: &[u8] = b"ommega.soter.rpc";

// ---------------------------------------------------------------------------
// 状态目录与文件名：所有模块都从这里取，别再各自写字面量
// ---------------------------------------------------------------------------

/// keystore 域的状态根（TA、守护、SOTER 宿主共用）。
pub const DATA_ROOT: &str = "/data/misc/keystore/ommega";
/// 面板与守护共用的状态根（root 侧，keystore 域读不到）。
pub const STATE_ROOT: &str = "/data/adb/ommega";

/// 平铺配置（`键: 值`）：远端开关、device_id、调试日志等。
pub const CONF_FILE: &str = "/data/misc/keystore/ommega/config";
/// `config.toml`：`[trust]` 等结构化配置。
pub const CONFIG_TOML: &str = "/data/misc/keystore/ommega/config.toml";
/// daemon 归一后的三处补丁级别（出证、上报都读它）。
pub const PATCH_STATE: &str = "/data/misc/keystore/ommega/patch.state";
/// 面板「伪装参数」，一行一项 `键: 值`。
pub const PROPS_CONF: &str = "/data/adb/ommega/conf/props.conf";
/// 内置 PIF 的 profile（面板写、app 与 TA 读）。
pub const PIF_PROFILE: &str = "/data/misc/keystore/ommega/data/pif_fingerprint.json";
/// 仅 PIF 日期配置（只改三项补丁日期，不碰指纹等其他属性）。
pub const PIF_DATE_PROFILE: &str = "/data/misc/keystore/ommega/data/pif_date.json";
/// daemon 用 system 子进程解析出的 IMEI/IMEI2/MEID。
///
/// 单独落在 `data/`（0600 keystore）而不是 `config.toml`：这是设备标识，
/// 不能跟面板可编辑、会被整体回写的配置混在一起。IMEI 一次写入长期不变，
/// 文件跨开重复用；里面的 `boot_id` 只供日志对照，不参与是否作废。
pub const TELEPHONY_IDS: &str = "/data/misc/keystore/ommega/data/telephony_ids";
/// PIF 设备表缓存（面板打开时先读它，避免等 GitHub）。
pub const PIF_CATALOG_CACHE: &str = "/data/misc/keystore/ommega/data/pif_catalog_cache.json";

/// keystore 状态目录下的一个文件。
pub fn data_path(name: &str) -> String {
    format!("{DATA_ROOT}/{name}")
}

/// 独立 HAL 发现抽象会合点已经被进程内那份占着时的退出码。
/// 这不代表出错：说明这台机器上已经有我们在服务，守护看到它就别再拉 HAL 了。
pub const EXIT_RENDEZVOUS_HELD: i32 = 3;

pub fn sid_features() -> BinderFeatures {
    let mut features = BinderFeatures::default();
    features.set_requesting_sid = true;

    features
}
