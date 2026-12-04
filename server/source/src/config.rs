//! Runtime configuration.
//!
//! Precedence: environment variables override `.env` file values.
//! Values are read once at startup.

use std::path::Path;

/// 版本号唯一来源 = 仓库根的 `VERSION`（三端同号，b-app 跟 B 端一起走）。
/// 这里用 `env!` 读 `Cargo.toml` 的 version，由 `version_tests` 强制它等于 `VERSION` 文件，
/// 只改一处会让 `cargo test` 直接红。
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone)]
pub struct Config {
    pub bind_addr: String,
    pub http_port: u16,
    pub https_port: u16,
    pub use_tls: bool,
    pub tls_cert_file: String,
    pub tls_key_file: String,
    pub relay_token: String,
    pub admin_user: String,
    pub admin_password: String,
    /// Extra admin accounts in `user:pass,user2:pass2` form (RELAY_ADMIN_EXTRA).
    pub admin_extra: String,
    /// Secret key used to derive the Fernet key for encrypting stored private
    /// keys (RELAY_SECRET_KEY). Empty => plaintext fallback.
    pub secret_key: String,
    /// Auto keybox refresh enable (KEYBOX_REFRESH_ENABLED).
    pub keybox_refresh_enabled: bool,
    /// Auto keybox refresh interval in seconds (KEYBOX_REFRESH_INTERVAL_SEC).
    pub keybox_refresh_interval_secs: u64,
    /// `physical` (default) routes A/B tasks through the queue; `server_keybox`
    /// fulfils tasks locally using the stored DeviceServerIdentity.
    pub attest_source: String,
    /// SOTER 点名那台 B 离线时统一落到哪台（空 = 按负载挑）。
    /// 仅非写操作生效：写操作仍严格跟着点名那台，不换设备。
    /// `RELAY_SOTER_FALLBACK_DEVICE`
    pub soter_fallback_device: String,
    /// B 端接到任务后必须交结果的死线（秒），超时任务回队列，免得一台卡住的设备
    /// 拖住整条请求。TEE 里一次 keymint 调用是百毫秒量级，设备又在长轮询上等着，
    /// 3s 已很宽松。`RELAY_ASSIGNMENT_TIMEOUT`
    pub assignment_timeout_secs: u64,
    /// A 端等 B 设备结果的上限（秒）。必须小于 a 端的 HTTP 读超时
    /// （`a-side/source/src/remote.rs` 的
    /// `READ_TIMEOUT_MS = 30_000`），否则就是 a 端已放弃、服务端还在等，用户什么都
    /// 拿不到。也必须足够短：TEE 认证正常是百毫秒到一两秒，等几十秒说明设备已异常，
    /// 让回退阶梯（服务端密钥 → 自签 → a 端本地）接手更快也更可靠；
    /// 3s 覆盖「一次长轮询空档 + TEE 运算 + 回传」。`RELAY_WAIT_RESULT_TIMEOUT`
    /// 代价：b 端重试回传（最多 4×33s + 7s 退避）时这次结果可能晚于 a 端超时作废，
    /// 但那时 a 端已从回退层拿到可用的链。
    pub wait_result_timeout_secs: u64,
    /// SOTER 单独用一份等待超时（`RELAY_SOTER_WAIT_RESULT_TIMEOUT`，默认 15）。
    /// 同一槽位的 ASK / AuthKey / 签名必须出自同一层，早一步换层就是给 App 递了
    /// 另一把钥匙，所以 SOTER 多等一会儿，宁可慢也别换错身份。
    pub soter_wait_result_timeout_secs: u64,
    /// 「这些 SOTER 调用只在服务端内置物料上作答、不落 B 端」的别名前缀名单
    /// （`RELAY_SOTER_LOCAL_ONLY_PREFIXES`，缺省是两台探测机春秋/鸭子）。
    /// 写 `none`/`off`/`-` 关掉；见 `soter_probe`：attest 那条路不受影响。
    pub soter_local_only_prefixes: String,
    /// 手写的 uid 名单（`RELAY_SOTER_LOCAL_ONLY_UIDS`，缺省空）。写法两种：
    /// `10401`（哪台点名设备都算）和 `device-b-c3f204aa:10401`（只认这台）。
    /// uid 号跨设备复用，手写一条等于拍板把该槽位当探测机，所以交给人决定。
    pub soter_local_only_uids: String,
    /// 「这些 SOTER 调用交给真机（B）答」的别名前缀名单
    /// （`RELAY_SOTER_REAL_APP_PREFIXES`，缺省是 SOTER SDK 那套真应用名字）。
    /// 反向白名单：命中这里给真机，其余（探测机自起的名字、其它自定义名、
    /// 不带别名的 ASK）一律用内置料就地作答。写空字符串就用缺省那套。
    pub soter_real_app_prefixes: String,
    /// 「这些包名算真应用、交给真机答」的白名单
    /// （`RELAY_SOTER_REAL_APP_PACKAGES`）。A 端转发时带的 `caller_pkg` 按它判；
    /// 没带包名（老 A 端）就退回上面的别名/槽位逻辑。写空字符串就用缺省那套。
    pub soter_real_app_packages: String,
    /// Long-poll default timeout, seconds.
    pub poll_timeout_secs: u64,
    /// MySQL connection URL: `mysql://user:pass@host:port/dbname`
    pub mysql_url: String,
    /// MySQL session time zone (e.g. `+08:00` for Beijing time).
    pub mysql_time_zone: String,
    /// ip2region.xdb path for offline IP-to-region lookup. Empty => disabled.
    pub geo_db_path: String,
    /// Rate limit: max valid requests per client IP per window.
    pub rate_limit_requests: u64,
    /// Rate limit: max invalid (failed-auth) requests per IP per window.
    pub invalid_rate_limit_requests: u64,
    pub rate_limit_window_secs: u64,
    /// 聚合支付(易支付/码支付)网关地址，例如 https://pay.example.com/submit.php
    pub pay_gateway: String,
    /// 聚合支付商户号 (pid)
    pub pay_pid: String,
    /// 聚合支付商户密钥 (key)，用于签名
    pub pay_key: String,
    /// 聚合支付异步通知地址 (notify_url)
    pub pay_notify_url: String,
    /// 聚合支付同步跳转地址 (return_url)
    pub pay_return_url: String,
    /// 商品名称前缀，例如 "OMMEGA激活卡"
    pub pay_product_name: String,
    /// 回调验签通过后可用的备用校验串（向后兼容 CARD_CALLBACK_SECRET）
    pub pay_callback_secret: String,
    /// 支付渠道：`epay`（易支付/码支付，默认）或 `xunhupay`（虎皮椒）。
    pub pay_provider: String,
    /// 月卡 / 年卡价格（分）。页面与下单共用。
    pub pay_price_month_cents: i64,
    pub pay_price_year_cents: i64,
    /// 卡店出售的端：逗号分隔的 `a`/`b`，例如 `a` 或 `a,b`。
    pub card_sell_roles: String,
    /// 卡店出售的时长：逗号分隔的 `month`/`year`，例如 `year`。
    pub card_sell_terms: String,
    /// 买家能否自定义配对组（8443 卡店开启，8080 关闭）。
    pub card_allow_custom_pair: bool,
    /// 不允许自定义时使用的默认配对组；留空表示不限制（与任意私卡互通）。
    pub card_default_pair_id: String,
    /// 本实例卡店的产品名（统一页面上显示）。
    pub card_shop_title: String,
    /// 统一页面上的第二个商品入口（API 前缀），例如 `/s8080`；空 = 只有一个商品。
    pub card_extra_shop_base: String,
    /// 虎皮椒微信商户号（appid / appsecret）。
    pub pay_wx_appid: String,
    pub pay_wx_secret: String,
    /// 虎皮椒支付宝商户号（appid / appsecret）。
    pub pay_ali_appid: String,
    pub pay_ali_secret: String,
    /// 是否要求认证（默认 true）。设为 false 时，若未配置任何 token 则允许匿名访问。
    pub auth_required: bool,
    /// Pending 任务 TTL（秒）。超过此时间未被领取的 pending 任务会标记为失败。
    pub pending_ttl_secs: u64,
    /// 已完成/失败任务的最大保留数量（每类独立计数）。
    pub completed_max: usize,
    /// 已完成/失败任务的保留时间（秒）。
    pub completed_ttl_secs: u64,
    /// B 端一连上就替它排一次自检认证，把设备 TEE 状态（启动信息）落到状态页。
    /// 默认开；`RELAY_B_SELFCHECK=0` 关掉。
    pub b_selfcheck: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0".to_string(),
            http_port: 10886,
            https_port: 8443,
            use_tls: true,
            tls_cert_file: "data/tls/server.crt".to_string(),
            tls_key_file: "data/tls/server.key".to_string(),
            relay_token: String::new(),
            admin_user: "admin".to_string(),
            admin_password: String::new(),
            admin_extra: String::new(),
            secret_key: String::new(),
            keybox_refresh_enabled: true,
            keybox_refresh_interval_secs: 7200,
            attest_source: "physical".to_string(),
            soter_fallback_device: String::new(),
            assignment_timeout_secs: 3,
            wait_result_timeout_secs: 3,
            // SOTER 要「快 + 准」：等不到真机就快速失败，让 App 重试（重试靠槽位标记
            // 直接走真机），不能把 App 拖在这里，更不能拿服务端自己造的料顶上。
            soter_wait_result_timeout_secs: 2,
            // 反向白名单：不需要人工名单，留空就行（见 `soter_probe::reason`）。
            soter_local_only_prefixes: String::new(),
            soter_local_only_uids: String::new(),
            soter_real_app_prefixes: crate::soter_probe::DEFAULT_REAL_APP_PREFIXES.to_string(),
            soter_real_app_packages: crate::soter_probe::DEFAULT_REAL_APP_PACKAGES.to_string(),
            poll_timeout_secs: 30,
            mysql_url: String::new(),
            mysql_time_zone: "+08:00".to_string(),
            geo_db_path: "ip2region.xdb".to_string(),
            rate_limit_requests: 60000,
            invalid_rate_limit_requests: 40,
            rate_limit_window_secs: 60,
            pay_gateway: String::new(),
            pay_pid: String::new(),
            pay_key: String::new(),
            pay_notify_url: String::new(),
            pay_return_url: String::new(),
            pay_product_name: String::new(),
            pay_callback_secret: String::new(),
            pay_provider: "epay".to_string(),
            pay_price_month_cents: 1000,
            pay_price_year_cents: 5000,
            card_sell_roles: "a,b".to_string(),
            card_sell_terms: "month,year".to_string(),
            card_allow_custom_pair: true,
            card_default_pair_id: String::new(),
            card_shop_title: "A/B 私卡（自己转发）".to_string(),
            card_extra_shop_base: String::new(),
            pay_wx_appid: String::new(),
            pay_wx_secret: String::new(),
            pay_ali_appid: String::new(),
            pay_ali_secret: String::new(),
            auth_required: true,
            pending_ttl_secs: 300,
            completed_max: 10000,
            completed_ttl_secs: 60,
            b_selfcheck: true,
        }
    }
}

fn env_str(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn env_u64(name: &str, dflt: u64) -> u64 {
    env_str(name)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(dflt)
}

fn env_u16(name: &str, dflt: u16) -> u16 {
    env_str(name)
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(dflt)
}

fn env_bool(name: &str, dflt: bool) -> bool {
    match env_str(name).as_deref() {
        Some("1" | "true" | "yes" | "on" | "True" | "TRUE") => true,
        Some("0" | "false" | "no" | "off" | "False" | "FALSE") => false,
        Some(_) => dflt,
        None => dflt,
    }
}

/// Parse a `.env`-style file (KEY=VALUE, `#` comments) into a map.
pub fn load_dotenv(path: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let Ok(contents) = std::fs::read_to_string(path) else {
        return map;
    };
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(eq) = line.find('=') {
            let k = line[..eq].trim().to_string();
            let v = line[eq + 1..].trim().to_string();
            let v = v.trim_matches('"').trim_matches('\'').to_string();
            map.insert(k, v);
        }
    }
    map
}

fn env_or_dotenv(dotenv: &std::collections::HashMap<String, String>, name: &str) -> Option<String> {
    env_str(name).or_else(|| dotenv.get(name).cloned().filter(|v| !v.is_empty()))
}

impl Config {
    pub fn load() -> Self {
        // Read .env from the executable's working directory.
        let mut cfg = Config::default();
        let dotenv = if Path::new(".env").exists() {
            load_dotenv(".env")
        } else {
            std::collections::HashMap::new()
        };

        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_BIND") {
            cfg.bind_addr = v;
        }
        cfg.http_port = env_u16("RELAY_HTTP_PORT", 10886);
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_HTTP_PORT") {
            if let Ok(p) = v.parse() {
                cfg.http_port = p;
            }
        }
        cfg.https_port = env_u16("RELAY_HTTPS_PORT", 8443);
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_HTTPS_PORT") {
            if let Ok(p) = v.parse() {
                cfg.https_port = p;
            }
        }
        cfg.use_tls = env_bool("RELAY_USE_TLS", true);
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_USE_TLS") {
            cfg.use_tls = matches!(v.as_str(), "1" | "true" | "True" | "TRUE" | "yes" | "on");
        }
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_TLS_CERTFILE") {
            cfg.tls_cert_file = v;
        }
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_TLS_KEYFILE") {
            cfg.tls_key_file = v;
        }
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_TOKEN") {
            cfg.relay_token = v;
        }
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_ADMIN_USER") {
            cfg.admin_user = v;
        }
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_ADMIN_PASSWORD") {
            cfg.admin_password = v;
        }
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_ADMIN_EXTRA") {
            cfg.admin_extra = v;
        }
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_SECRET_KEY") {
            cfg.secret_key = v;
        }
        cfg.keybox_refresh_enabled = env_bool("KEYBOX_REFRESH_ENABLED", cfg.keybox_refresh_enabled);
        cfg.keybox_refresh_interval_secs = env_u64(
            "KEYBOX_REFRESH_INTERVAL_SEC",
            cfg.keybox_refresh_interval_secs,
        );
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_ATTEST_SOURCE") {
            cfg.attest_source = v;
        }
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_SOTER_FALLBACK_DEVICE") {
            cfg.soter_fallback_device = v.trim().to_string();
        }
        cfg.assignment_timeout_secs = env_u64("RELAY_ASSIGNMENT_TIMEOUT", 3);
        cfg.wait_result_timeout_secs = env_u64("RELAY_WAIT_RESULT_TIMEOUT", 3);
        cfg.soter_wait_result_timeout_secs =
            env_u64("RELAY_SOTER_WAIT_RESULT_TIMEOUT", 15).max(cfg.wait_result_timeout_secs);
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_SOTER_LOCAL_ONLY_PREFIXES") {
            cfg.soter_local_only_prefixes = v;
        }
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_SOTER_LOCAL_ONLY_UIDS") {
            cfg.soter_local_only_uids = v;
        }
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_SOTER_REAL_APP_PREFIXES") {
            cfg.soter_real_app_prefixes = v.trim().to_string();
        }
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_SOTER_REAL_APP_PACKAGES") {
            cfg.soter_real_app_packages = v.trim().to_string();
        }
        cfg.poll_timeout_secs = env_u64("RELAY_POLL_TIMEOUT", 30);
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_MYSQL_URL") {
            cfg.mysql_url = v;
        }
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_MYSQL_TIME_ZONE") {
            cfg.mysql_time_zone = v;
        }
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_GEO_DB_PATH") {
            cfg.geo_db_path = v;
        }
        // 按 IP 限、额度给得很宽：正常客户端（尤其 B 的长轮询）碰不到，只有死循环
        // 或者刷接口的才会被拦。额度给窄了会让一台 B 端自己吃满自己的配额，
        // 然后 429 -> 退避 -> 任务干等。
        cfg.rate_limit_requests = env_u64("RELAY_RATE_LIMIT_REQUESTS", 60000);
        cfg.invalid_rate_limit_requests = env_u64("RELAY_INVALID_RATE_LIMIT_REQUESTS", 40);
        cfg.rate_limit_window_secs = env_u64("RELAY_RATE_LIMIT_WINDOW", 60);
        if let Some(v) = env_or_dotenv(&dotenv, "PAY_GATEWAY") {
            cfg.pay_gateway = v;
        }
        if let Some(v) = env_or_dotenv(&dotenv, "PAY_PID") {
            cfg.pay_pid = v;
        }
        if let Some(v) = env_or_dotenv(&dotenv, "PAY_KEY") {
            cfg.pay_key = v;
        }
        if let Some(v) = env_or_dotenv(&dotenv, "PAY_NOTIFY_URL") {
            cfg.pay_notify_url = v;
        }
        if let Some(v) = env_or_dotenv(&dotenv, "PAY_RETURN_URL") {
            cfg.pay_return_url = v;
        }
        if let Some(v) = env_or_dotenv(&dotenv, "PAY_PRODUCT_NAME") {
            cfg.pay_product_name = v;
        }
        if let Some(v) = env_or_dotenv(&dotenv, "CARD_CALLBACK_SECRET") {
            cfg.pay_callback_secret = v;
        }
        if let Some(v) = env_or_dotenv(&dotenv, "PAY_PROVIDER") {
            cfg.pay_provider = v.trim().to_ascii_lowercase();
        }
        for (env, key) in [
            ("PAY_PRICE_MONTH_CENTS", 0usize),
            ("PAY_PRICE_YEAR_CENTS", 1usize),
        ] {
            if let Some(v) = env_or_dotenv(&dotenv, env) {
                if let Ok(n) = v.trim().parse::<i64>() {
                    if n > 0 {
                        if key == 0 {
                            cfg.pay_price_month_cents = n;
                        } else {
                            cfg.pay_price_year_cents = n;
                        }
                    }
                }
            }
        }
        if let Some(v) = env_or_dotenv(&dotenv, "CARD_SELL_ROLES") {
            cfg.card_sell_roles = v.trim().to_ascii_lowercase();
        }
        if let Some(v) = env_or_dotenv(&dotenv, "CARD_SELL_TERMS") {
            cfg.card_sell_terms = v.trim().to_ascii_lowercase();
        }
        if let Some(v) = env_or_dotenv(&dotenv, "CARD_ALLOW_CUSTOM_PAIR") {
            cfg.card_allow_custom_pair =
                matches!(v.trim(), "1" | "true" | "True" | "TRUE" | "yes" | "on");
        }
        if let Some(v) = env_or_dotenv(&dotenv, "CARD_DEFAULT_PAIR_ID") {
            cfg.card_default_pair_id = v.trim().to_string();
        }
        if let Some(v) = env_or_dotenv(&dotenv, "CARD_SHOP_TITLE") {
            cfg.card_shop_title = v.trim().to_string();
        }
        if let Some(v) = env_or_dotenv(&dotenv, "CARD_EXTRA_SHOP_BASE") {
            cfg.card_extra_shop_base = v.trim().trim_end_matches('/').to_string();
        }
        for (env, dst) in [
            ("PAY_WX_APPID", &mut cfg.pay_wx_appid),
            ("PAY_WX_SECRET", &mut cfg.pay_wx_secret),
            ("PAY_ALI_APPID", &mut cfg.pay_ali_appid),
            ("PAY_ALI_SECRET", &mut cfg.pay_ali_secret),
        ] {
            if let Some(v) = env_or_dotenv(&dotenv, env) {
                *dst = v;
            }
        }
        cfg.auth_required = env_bool("RELAY_AUTH_REQUIRED", cfg.auth_required);
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_AUTH_REQUIRED") {
            cfg.auth_required = matches!(v.as_str(), "1" | "true" | "True" | "TRUE" | "yes" | "on");
        }
        cfg.pending_ttl_secs = env_u64("RELAY_PENDING_TTL", cfg.pending_ttl_secs);
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_PENDING_TTL") {
            if let Ok(n) = v.parse::<u64>() {
                cfg.pending_ttl_secs = n;
            }
        }
        cfg.completed_ttl_secs = env_u64("RELAY_COMPLETED_TTL", cfg.completed_ttl_secs);
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_COMPLETED_TTL") {
            if let Ok(n) = v.parse::<u64>() {
                cfg.completed_ttl_secs = n;
            }
        }
        cfg.b_selfcheck = env_bool("RELAY_B_SELFCHECK", cfg.b_selfcheck);
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_B_SELFCHECK") {
            cfg.b_selfcheck = matches!(v.as_str(), "1" | "true" | "True" | "TRUE" | "yes" | "on");
        }
        if let Ok(v) = std::env::var("RELAY_COMPLETED_MAX") {
            if let Ok(n) = v.parse::<usize>() {
                cfg.completed_max = n;
            }
        }
        if let Some(v) = env_or_dotenv(&dotenv, "RELAY_COMPLETED_MAX") {
            if let Ok(n) = v.parse::<usize>() {
                cfg.completed_max = n;
            }
        }
        cfg
    }

    pub fn server_keybox_enabled(&self) -> bool {
        self.attest_source.eq_ignore_ascii_case("server_keybox")
    }
}

#[cfg(test)]
mod version_tests {
    use super::VERSION;

    #[test]
    fn version_matches_the_repo_version_file() {
        assert_eq!(
            VERSION,
            include_str!("../../../VERSION").trim(),
            "Cargo.toml 的 version 必须等于仓库根的 VERSION（两个都要改）"
        );
    }

    /// A/B 模块与 b-app 的 versionCode 由 major*1000000+minor*1000+patch 推出，
    /// 版本号必须是这个三段格式，否则它们算不出来。
    #[test]
    fn version_is_major_minor_patch() {
        let parts: Vec<&str> = VERSION.split('.').collect();
        assert_eq!(
            parts.len(),
            3,
            "VERSION 必须是 MAJOR.MINOR.PATCH: {VERSION}"
        );
        for p in parts {
            assert!(
                p.parse::<u32>().is_ok(),
                "VERSION 的每一段都得是数字: {VERSION}"
            );
        }
    }
}
