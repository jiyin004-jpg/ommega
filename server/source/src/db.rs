//! MySQL persistence mirroring `relay_server/apps/portal/models.py`.
//!
//! Tables (reuse the Django portal_* schema, but with relay_rs-specific names):
//!   - `device_server_identity`: DeviceServerIdentity (server_keybox keybox)
//!   - `api_token`: ApiToken (issued A/B tokens)
//!   - `token_usage_log`: token -> IP usage history
//!   - `card_order`: card orders
//!   - `card_lottery`: card lottery records
//!   - `client_report`: ClientReport (diagnostics from A-side)
//!
//! All DATETIME columns are stored in Beijing time (session time_zone set to
//! `+08:00` on connect), matching the relay_server / Django convention.

use mysql::prelude::*;
use mysql::{params, Column, OptsBuilder, Pool, Value};
use serde_json::Value as JsonValue;

/// Card token durations (seconds), applied when a card is delivered.
pub const YEAR_SECS: i64 = 31_536_000;
pub const MONTH_SECS: i64 = 2_592_000;
pub const WEEK_SECS: i64 = 604_800; // 7 days

/// Find the positional index of a column by name in the row's column list.
fn col_index(row: &mysql::Row, col: &str) -> Option<usize> {
    row.columns_ref()
        .iter()
        .position(|c: &Column| c.name_str() == col)
}

/// Read an optional string / datetime / numeric column without panicking.
/// `row.get::<Option<String>>()` panics on `Value::Date(..)` / `Value::Int(..)`,
/// so decode by the actual `Value` variant instead.
fn row_str_opt(row: &mysql::Row, col: &str) -> Option<String> {
    // 先按普通 VARCHAR 解，解不出再落到原始 Value。
    match row.get_opt::<Option<String>, _>(col) {
        Some(Ok(Some(s))) => return Some(s),
        Some(Ok(None)) => return None,
        _ => {}
    }
    let idx = col_index(row, col)?;
    value_to_string(row.as_ref(idx)?.clone())
}

/// Same as `row_str_opt` but by positional index — aggregate columns
/// (`MIN(..)`, `MAX(..)`) come back anonymous.
fn row_str_opt_pos(row: &mysql::Row, idx: usize) -> Option<String> {
    value_to_string(row.as_ref(idx)?.clone())
}

/// Convert a raw MySQL `Value` into an optional display string.
fn value_to_string(v: Value) -> Option<String> {
    match v {
        Value::NULL => None,
        Value::Bytes(b) => Some(String::from_utf8_lossy(&b).into_owned()),
        Value::Int(n) => Some(n.to_string()),
        Value::UInt(n) => Some(n.to_string()),
        Value::Float(f) => Some(f.to_string()),
        Value::Double(f) => Some(f.to_string()),
        Value::Date(y, mo, d, h, mi, s, _us) => Some(format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            y, mo, d, h, mi, s
        )),
        Value::Time(neg, d, h, mi, s, _us) => {
            let sign = if neg { "-" } else { "" };
            Some(format!("{sign}{d}d {h:02}:{mi:02}:{s:02}"))
        }
    }
}

/// Same as `row_str_opt` but returning empty string on NULL.
fn row_str(row: &mysql::Row, col: &str) -> String {
    row_str_opt(row, col).unwrap_or_default()
}

/// 数值列：NULL 或类型不符一律当 0。
/// 不能用 `row.get::<i64>()` —— 它在值为 NULL 时直接 panic（不是返回 None）。
fn row_i64(row: &mysql::Row, col: &str) -> i64 {
    match row.get_opt::<i64, _>(col) {
        Some(Ok(v)) => v,
        _ => 0,
    }
}

/// 可空数值列（如 `card_order.token_id` 在未支付时就是 NULL）。
fn row_i64_opt(row: &mysql::Row, col: &str) -> Option<i64> {
    match row.get_opt::<Option<i64>, _>(col) {
        Some(Ok(v)) => v,
        _ => None,
    }
}

pub struct Db {
    pool: Pool,
}

#[derive(Debug, Clone)]
pub struct DeviceIdentity {
    pub device_id: String,
    pub algorithm: String, // "ec" | "rsa"
    pub certificate_chain_pem: String,
    pub private_key_pem_cipher: String,
    pub active: bool,
    pub machine_id: String,
    pub created_at: String,
}

/// 服务端密钥模式下的一把 SOTER 身份（ATTK 私钥 + 它对应的 cpu_id）。
/// 列表接口不吐私钥，只有真正要用时（`pick_soter_attk`）才解密。
#[derive(Debug, Clone)]
pub struct SoterAttkRow {
    pub id: i64,
    pub name: String,
    /// 这把 ATTK 属于哪台 B（服务端密钥模式按请求的设备 id 匹配它）。
    /// 空 = 没绑定设备，只能当兜底用。
    pub device_id: String,
    pub cpu_id: String,
    pub enabled: bool,
    pub is_default: bool,
    pub remark: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct ApiTokenRow {
    pub id: i64,
    pub token: String,
    pub role: String, // "a" | "b"
    pub duration_seconds: i64,
    pub note: String,
    pub enabled: bool,
    pub activated_at: String,
    pub created_at: String,
    pub last_ip: String,
    pub last_used_at: String,
    /// 配对组 id：同组的 A/B 才能互通（仅对非 public 卡生效）。空 = 未填组，
    /// 非 public 卡之间视为无约束；public 卡仍只与 public 卡互通。
    pub pair_id: String,
    /// `"pair"`（专用配对，绑定设备）/ `"public"`（公开测试，不绑）/ 空
    /// （老卡密，不绑，但配对时按私卡的 `pair_id` 规则处理）。
    pub kind: String,
    /// 首次激活时绑定的设备序列号（`ro.serialno`）。空 = 还没绑定。
    pub bound_serial: String,
    /// 首次激活时绑定的设备 SN（`ro.boot.serialno`）。空 = 还没绑定。
    pub bound_sn: String,
    /// 首次激活时绑定的 IMEI1（硬件写死）。与 `bound_sn` 互为备份，任意一项对得上
    /// 就算同一台机器。空 = 绑定时没读到。
    pub bound_imei: String,
    /// 绑卡时那台设备所在省份，解绑要求同省。空 = 没识别出来。
    pub bound_province: String,
    /// 绑定的时间（北京时间字符串）。
    pub bound_at: String,
}

#[derive(Debug, Clone)]
pub struct CardOrderRow {
    pub id: i64,
    pub order_id: String,
    pub card_type: String, // "year" | "month"
    pub role: String,      // "a" | "b"
    pub price_cents: i64,
    pub status: String, // "pending" | "paid" | "delivered"
    pub bonus_draws: i64,
    pub contact: String,
    pub token_id: Option<i64>,
    pub created_at: String,
    pub paid_at: String,
    pub pay_type: String, // "alipay" | "wxpay" | ""
    pub trade_no: String, // 支付平台流水号
}

/// 一张卡订单的写入字段。
pub struct NewCardOrder<'a> {
    pub order_id: &'a str,
    pub card_type: &'a str, // "year" | "month"
    pub role: &'a str,      // "a" | "b"
    pub price_cents: i64,
    pub bonus_draws: i64,
    pub contact: &'a str,
    pub pay_type: &'a str, // "alipay" | "wxpay" | ""
    pub pair_id: &'a str,  // 发卡时写入的配对组，空 = 不限制
}

#[derive(Debug, Clone)]
pub struct ClientReportRow {
    pub device_id: String,
    pub level: String,
    pub code: String,
    pub message: String,
    pub detail_json: String,
    pub client_ip: String,
    pub user_agent: String,
    pub created_at: String,
}

impl Db {
    /// Connect to MySQL (`mysql://user:pass@host:port/dbname`). Session time zone
    /// is pinned to Beijing time (`+08:00`) so every `NOW()` is local time.
    pub fn open(url: &str) -> anyhow::Result<Self> {
        let base = mysql::Opts::from_url(url)?;
        let opts = OptsBuilder::from_opts(base).init(vec![
            "SET time_zone = '+08:00'".to_string(),
            "SET NAMES utf8mb4".to_string(),
        ]);
        let pool = Pool::new(opts)?;
        // Verify connection: check out once and immediately return it.
        let _conn = pool.get_conn()?;
        Ok(Self { pool })
    }

    /// Check out a pooled connection. `OptsBuilder::init` already applied the
    /// session time zone and charset to every new connection.
    fn conn(&self) -> anyhow::Result<mysql::PooledConn> {
        Ok(self.pool.get_conn()?)
    }

    // ---- DeviceServerIdentity ----

    pub fn upsert_device_identity(&self, id: &DeviceIdentity) -> anyhow::Result<()> {
        let mut conn = self.conn()?;
        // Encrypt the private key at rest (Fernet; no-op if no secret key).
        let private_key_cipher = crate::crypto::encrypt_private_pem(&id.private_key_pem_cipher);
        conn.exec_drop(
            r#"
            INSERT INTO device_server_identity
                (device_id, algorithm, certificate_chain_pem, private_key_pem_cipher,
                 active, machine_id, created_at)
            VALUES (:device_id, :algorithm, :cert, :key, :active, :machine_id,
                    COALESCE(:created_at, NOW()))
            ON DUPLICATE KEY UPDATE
                certificate_chain_pem = VALUES(certificate_chain_pem),
                private_key_pem_cipher = VALUES(private_key_pem_cipher),
                active = VALUES(active),
                machine_id = VALUES(machine_id)
            "#,
            params! {
                "device_id" => &id.device_id,
                "algorithm" => &id.algorithm,
                "cert" => &id.certificate_chain_pem,
                "key" => &private_key_cipher,
                "active" => id.active as i64,
                "machine_id" => &id.machine_id,
                "created_at" => if id.created_at.is_empty() { None } else { Some(&id.created_at) },
            },
        )?;
        Ok(())
    }

    fn device_identity_from_row(row: mysql::Row) -> anyhow::Result<DeviceIdentity> {
        let device_id = row_str(&row, "device_id");
        let algorithm = row_str(&row, "algorithm");
        let certificate_chain_pem = row_str(&row, "certificate_chain_pem");
        let private_key_pem_cipher = row_str(&row, "private_key_pem_cipher");
        let active = row_i64(&row, "active");
        let machine_id = row_str(&row, "machine_id");
        let created_at = row_str(&row, "created_at");
        Ok(DeviceIdentity {
            device_id,
            algorithm,
            certificate_chain_pem,
            private_key_pem_cipher,
            active: active != 0,
            machine_id,
            created_at,
        })
    }

    pub fn get_active_device_identity(&self) -> anyhow::Result<Option<DeviceIdentity>> {
        let mut conn = self.conn()?;
        let rows: Vec<mysql::Row> = conn.exec(
            "SELECT device_id, algorithm, certificate_chain_pem, private_key_pem_cipher,
                    active, machine_id, created_at
             FROM device_server_identity WHERE active = 1 ORDER BY id DESC LIMIT 1",
            (),
        )?;
        match rows.into_iter().next() {
            Some(r) => {
                let mut d = Self::device_identity_from_row(r)?;
                d.private_key_pem_cipher =
                    crate::crypto::decrypt_private_pem(&d.private_key_pem_cipher);
                Ok(Some(d))
            }
            None => Ok(None),
        }
    }

    pub fn get_device_identity_by_id(
        &self,
        device_id: &str,
        algorithm: &str,
    ) -> anyhow::Result<Option<DeviceIdentity>> {
        let mut conn = self.conn()?;
        let rows: Vec<mysql::Row> = conn.exec(
            "SELECT device_id, algorithm, certificate_chain_pem, private_key_pem_cipher,
                    active, machine_id, created_at
             FROM device_server_identity WHERE device_id = :device_id AND algorithm = :algorithm AND active = 1 LIMIT 1",
            params! {
                "device_id" => device_id,
                "algorithm" => algorithm,
            },
        )?;
        match rows.into_iter().next() {
            Some(r) => {
                let mut d = Self::device_identity_from_row(r)?;
                d.private_key_pem_cipher =
                    crate::crypto::decrypt_private_pem(&d.private_key_pem_cipher);
                Ok(Some(d))
            }
            None => Ok(None),
        }
    }

    /// 随便挑一条能用的身份（`active = 1`）：自动采集的（`machine_id` 以 `auto` 开头）
    /// 优先，手动上传 / 真机自传的真身份只当最后手段。定序固定，同一库里结果稳定。
    pub fn get_any_usable_identity(&self) -> anyhow::Result<Option<DeviceIdentity>> {
        let mut conn = self.conn()?;
        let rows: Vec<mysql::Row> = conn.exec(
            "SELECT device_id, algorithm, certificate_chain_pem, private_key_pem_cipher,
                    active, machine_id, created_at
             FROM device_server_identity WHERE active = 1
             ORDER BY (machine_id LIKE 'auto%') DESC, created_at DESC, device_id LIMIT 1",
            (),
        )?;
        match rows.into_iter().next() {
            Some(r) => {
                let mut d = Self::device_identity_from_row(r)?;
                d.private_key_pem_cipher =
                    crate::crypto::decrypt_private_pem(&d.private_key_pem_cipher);
                Ok(Some(d))
            }
            None => Ok(None),
        }
    }

    /// 随便挑一条能用的身份（`active = 1`），但**限定同算法**。
    ///
    /// 叶子必须由同算法钥匙签发：RSA 叶子不拿 EC 钥匙签。这台设备自己没存这种
    /// 算法的身份时，直接复用库里同算法的另一条（自动采集的优先）；真没有才由
    /// 同算法、**同级别**的一条身份。级别必须一起筛：StrongBox 的 RSA 请求不能
    /// 掉到 TEE 的 RSA 身份上（反之亦然）；同级别里没有这种算法时，再由调用方
    /// 退到「同级别另一把算法」。
    pub fn get_any_usable_identity_for_algorithm(
        &self,
        algorithm: &str,
        want_strongbox: bool,
    ) -> anyhow::Result<Option<DeviceIdentity>> {
        let mut conn = self.conn()?;
        let rows: Vec<mysql::Row> = conn.exec(
            "SELECT device_id, algorithm, certificate_chain_pem, private_key_pem_cipher,
                    active, machine_id, created_at
             FROM device_server_identity WHERE active = 1 AND algorithm = :algorithm
             ORDER BY (machine_id LIKE 'auto%') DESC, created_at DESC, device_id",
            params! { "algorithm" => algorithm },
        )?;
        let mut untagged: Option<DeviceIdentity> = None;
        for r in rows {
            let mut d = Self::device_identity_from_row(r)?;
            match crate::cert::chain_security_level(&d.certificate_chain_pem) {
                Some(2) => {
                    if !want_strongbox {
                        continue;
                    }
                }
                Some(_) => {
                    if want_strongbox {
                        continue;
                    }
                }
                None => {
                    if want_strongbox {
                        continue;
                    }
                    if untagged.is_none() {
                        untagged = Some(d);
                    }
                    continue;
                }
            }
            d.private_key_pem_cipher =
                crate::crypto::decrypt_private_pem(&d.private_key_pem_cipher);
            return Ok(Some(d));
        }
        if let Some(mut d) = untagged {
            d.private_key_pem_cipher =
                crate::crypto::decrypt_private_pem(&d.private_key_pem_cipher);
            return Ok(Some(d));
        }
        Ok(None)
    }

    /// 按链上标的级别挑一条能用的身份（`want_strongbox` = 要 StrongBox 那份）。
    /// 级别对不上的一律不能顶：库里同时有 TEE 和 StrongBox 时，TEE 请求会拿到
    /// `O=StrongBox` 的链。没标级别的链（软件链 / 自签链 / 老 keybox）排在最后，
    /// 只在没有同级身份时才用。排序同 `get_any_usable_identity`，结果稳定。
    pub fn get_any_usable_identity_for_level(
        &self,
        want_strongbox: bool,
    ) -> anyhow::Result<Option<DeviceIdentity>> {
        let mut conn = self.conn()?;
        let rows: Vec<mysql::Row> = conn.exec(
            "SELECT device_id, algorithm, certificate_chain_pem, private_key_pem_cipher,
                    active, machine_id, created_at
             FROM device_server_identity WHERE active = 1
             ORDER BY (machine_id LIKE 'auto%') DESC, created_at DESC, device_id",
            (),
        )?;
        let mut untagged: Option<DeviceIdentity> = None;
        for r in rows {
            let mut d = Self::device_identity_from_row(r)?;
            match crate::cert::chain_security_level(&d.certificate_chain_pem) {
                Some(2) => {
                    if !want_strongbox {
                        continue;
                    }
                }
                Some(_) => {
                    if want_strongbox {
                        continue;
                    }
                }
                None => {
                    if want_strongbox {
                        continue;
                    }
                    if untagged.is_none() {
                        untagged = Some(d);
                    }
                    continue;
                }
            }
            d.private_key_pem_cipher =
                crate::crypto::decrypt_private_pem(&d.private_key_pem_cipher);
            return Ok(Some(d));
        }
        if let Some(mut d) = untagged {
            d.private_key_pem_cipher =
                crate::crypto::decrypt_private_pem(&d.private_key_pem_cipher);
            return Ok(Some(d));
        }
        Ok(None)
    }

    /// 取一台设备的一条 `active = 1` 身份，**优先请求的算法**。
    ///
    /// 一台设备可能按算法存着好几行（EC 一行、RSA 一行）。排序要按「是不是请求的
    /// 那种算法」打头，否则 `LIMIT 1` 会永远落在 `ec` 上，RSA 叶子就只能拿 EC 钥匙
    /// 签 —— 那就是跨算法签发，可被直接看出来。同算法优先、定序固定，两条算法
    /// 各自拿自己那一行。
    pub fn get_any_device_identity(
        &self,
        device_id: &str,
        prefer_algorithm: &str,
    ) -> anyhow::Result<Option<DeviceIdentity>> {
        let mut conn = self.conn()?;
        let rows: Vec<mysql::Row> = conn.exec(
            "SELECT device_id, algorithm, certificate_chain_pem, private_key_pem_cipher,
                    active, machine_id, created_at
             FROM device_server_identity WHERE device_id = :device_id AND active = 1
             ORDER BY (algorithm = :prefer) DESC, algorithm, created_at LIMIT 1",
            params! { "device_id" => device_id, "prefer" => prefer_algorithm },
        )?;
        match rows.into_iter().next() {
            Some(r) => {
                let mut d = Self::device_identity_from_row(r)?;
                d.private_key_pem_cipher =
                    crate::crypto::decrypt_private_pem(&d.private_key_pem_cipher);
                Ok(Some(d))
            }
            None => Ok(None),
        }
    }

    /// List identity metadata without private-key decryption — only display
    /// fields (device_id, algorithm, cert_count, active, ...) are populated.
    pub fn list_device_identities_meta(&self) -> anyhow::Result<Vec<DeviceIdentity>> {
        let mut conn = self.conn()?;
        let rows: Vec<mysql::Row> = conn.exec(
            "SELECT device_id, algorithm, certificate_chain_pem, private_key_pem_cipher,
                    active, machine_id, created_at
             FROM device_server_identity ORDER BY id DESC",
            (),
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(Self::device_identity_from_row(r)?);
        }
        Ok(out)
    }

    pub fn set_device_identity_active(&self, device_id: &str, active: bool) -> anyhow::Result<()> {
        let mut conn = self.conn()?;
        conn.exec_drop(
            "UPDATE device_server_identity SET active = :active WHERE device_id = :device_id",
            params! {
                "active" => active as i64,
                "device_id" => device_id,
            },
        )?;
        Ok(())
    }

    pub fn delete_device_identity(&self, device_id: &str) -> anyhow::Result<()> {
        let mut conn = self.conn()?;
        conn.exec_drop(
            "DELETE FROM device_server_identity WHERE device_id = :device_id",
            params! {
                "device_id" => device_id,
            },
        )?;
        Ok(())
    }

    // ---- SOTER ATTK（服务端密钥模式的身份库）----

    /// 建表（幂等）。服务端没有 migration，启动时自己 ensure 一次。
    pub fn ensure_soter_attk_table(&self) -> anyhow::Result<()> {
        let mut conn = self.conn()?;
        conn.query_drop(
            r#"
            CREATE TABLE IF NOT EXISTS soter_attk (
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
                name VARCHAR(128) NOT NULL,
                device_id VARCHAR(96) NOT NULL DEFAULT '',
                cpu_id VARCHAR(64) NOT NULL,
                private_key_pem_cipher TEXT NOT NULL,
                enabled TINYINT NOT NULL DEFAULT 1,
                is_default TINYINT NOT NULL DEFAULT 0,
                remark VARCHAR(256) NOT NULL DEFAULT '',
                created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
                KEY idx_soter_attk_device (device_id, enabled)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            "#,
        )?;
        // 老库里这张表没有 device_id，补列；列已存在时 MySQL 报 1060，忽略。
        if let Err(e) = conn.query_drop(
            "ALTER TABLE soter_attk ADD COLUMN device_id VARCHAR(96) NOT NULL DEFAULT '' AFTER name",
        ) {
            let text = format!("{e}");
            if !text.contains("1060") && !text.contains("Duplicate column") {
                tracing::warn!("soter_attk: device_id 列补不上（{text}），按老表继续跑");
            }
        }
        Ok(())
    }

    /// 列表。私钥不解、也不吐出去 —— 管理页只需要知道「有几把、开没开、是不是默认」。
    pub fn list_soter_attks(&self) -> anyhow::Result<Vec<SoterAttkRow>> {
        let mut conn = self.conn()?;
        let rows: Vec<mysql::Row> = conn.exec(
            "SELECT id, name, device_id, cpu_id, enabled, is_default, remark,
                    DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s')
             FROM soter_attk ORDER BY is_default DESC, id ASC",
            (),
        )?;
        Ok(rows.into_iter().map(Self::soter_attk_from_row).collect())
    }

    fn soter_attk_from_row(row: mysql::Row) -> SoterAttkRow {
        let (id, name, device_id, cpu_id, enabled, is_default, remark, created_at) =
            mysql::from_row::<(i64, String, String, String, i8, i8, String, Option<String>)>(row);
        SoterAttkRow {
            id,
            name,
            device_id,
            cpu_id,
            enabled: enabled != 0,
            is_default: is_default != 0,
            remark,
            created_at: created_at.unwrap_or_default(),
        }
    }

    /// 取一把 ATTK 的私钥（解密后的 PEM）。
    pub fn get_soter_attk_key(&self, id: i64) -> anyhow::Result<Option<String>> {
        let mut conn = self.conn()?;
        let rows: Vec<mysql::Row> = conn.exec(
            "SELECT private_key_pem_cipher FROM soter_attk WHERE id = :id AND enabled = 1",
            params! { "id" => id },
        )?;
        let Some(row) = rows.into_iter().next() else {
            return Ok(None);
        };
        let cipher = mysql::from_row::<String>(row);
        Ok(Some(crate::crypto::decrypt_private_pem(&cipher)))
    }

    /// 这一笔该用哪把 ATTK。顺序即身份归属顺序，一步都不能跳：
    /// 1. `preferred_id`（身份绑定规则点名的那把）；
    /// 2. 绑定在请求那台设备上的那把（`device_id`）—— 服务端密钥模式默认走这条；
    ///    请求 device_id 为空时 handler 已用控制台配的 SOTER 默认设备填过，所以这支
    ///    就是「默认 id 对应的那把 ATTK」；
    /// 3. `fallback_id`（控制台显式指定的兜底那把）；
    /// 4. 库里标了默认 / 最早启用的那把。
    ///
    /// 只有前一步那把被禁 / 被删才往下走，指定的东西不该因一次禁用只剩自签。
    pub fn pick_soter_attk(
        &self,
        device: Option<&str>,
        preferred_id: Option<i64>,
        fallback_id: Option<i64>,
    ) -> anyhow::Result<Option<(SoterAttkRow, String)>> {
        let mut conn = self.conn()?;
        const COLS: &str = "SELECT id, name, device_id, cpu_id, enabled, is_default, remark,
                    DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s'), private_key_pem_cipher
             FROM soter_attk";
        let device = device.map(str::trim).filter(|d| !d.is_empty());

        let fetch = |rows: Vec<mysql::Row>| -> Option<(SoterAttkRow, String)> {
            let row = rows.into_iter().next()?;
            let (id, name, device_id, cpu_id, enabled, is_default, remark, created_at, cipher) =
                mysql::from_row::<(
                    i64,
                    String,
                    String,
                    String,
                    i8,
                    i8,
                    String,
                    Option<String>,
                    String,
                )>(row);
            Some((
                SoterAttkRow {
                    id,
                    name,
                    device_id,
                    cpu_id,
                    enabled: enabled != 0,
                    is_default: is_default != 0,
                    remark,
                    created_at: created_at.unwrap_or_default(),
                },
                crate::crypto::decrypt_private_pem(&cipher),
            ))
        };

        // 1/3. 点名的那把（规则优先，其次控制台兜底）—— 两个 id 都走「按 id 查」。
        for wanted in [preferred_id, fallback_id].into_iter().flatten() {
            let rows: Vec<mysql::Row> = conn.exec(
                format!("{COLS} WHERE id = :id AND enabled = 1 LIMIT 1"),
                params! { "id" => wanted },
            )?;
            if let Some(hit) = fetch(rows) {
                return Ok(Some(hit));
            }
        }
        // 2. 绑定在请求那台设备上的那一把（多台 B 各用各的身份）。
        if let Some(device) = device {
            let rows: Vec<mysql::Row> = conn.exec(
                format!(
                    "{COLS} WHERE enabled = 1 AND device_id = :device \
                     ORDER BY is_default DESC, id ASC LIMIT 1"
                ),
                params! { "device" => device },
            )?;
            if let Some(hit) = fetch(rows) {
                return Ok(Some(hit));
            }
        }
        // 4. 人工兜底：库里标默认的 / 最早启用的。
        let rows: Vec<mysql::Row> = conn.exec(
            format!("{COLS} WHERE enabled = 1 ORDER BY is_default DESC, id ASC LIMIT 1"),
            (),
        )?;
        Ok(fetch(rows))
    }

    /// 上传一把 ATTK。`device_id` 是它属于哪台 B（空 = 只能当兜底）。返回新行 id。
    pub fn insert_soter_attk(
        &self,
        name: &str,
        device_id: &str,
        cpu_id: &str,
        private_key_pem: &str,
        remark: &str,
    ) -> anyhow::Result<i64> {
        let mut conn = self.conn()?;
        let cipher = crate::crypto::encrypt_private_pem(private_key_pem);
        conn.exec_drop(
            "INSERT INTO soter_attk (name, device_id, cpu_id, private_key_pem_cipher, remark)
             VALUES (:name, :device_id, :cpu_id, :cipher, :remark)",
            params! {
                "name" => name,
                "device_id" => device_id,
                "cpu_id" => cpu_id,
                "cipher" => cipher,
                "remark" => remark,
            },
        )?;
        Ok(conn.last_insert_id() as i64)
    }

    pub fn set_soter_attk_active(&self, id: i64, active: bool) -> anyhow::Result<()> {
        let mut conn = self.conn()?;
        conn.exec_drop(
            "UPDATE soter_attk SET enabled = :active WHERE id = :id",
            params! { "active" => active as i64, "id" => id },
        )?;
        Ok(())
    }

    /// 指定默认那把：先全清再置一条，保证库里最多一个 `is_default`。
    pub fn set_soter_attk_default(&self, id: i64) -> anyhow::Result<()> {
        let mut conn = self.conn()?;
        conn.exec_drop(
            "UPDATE soter_attk SET is_default = 0 WHERE is_default = 1",
            (),
        )?;
        conn.exec_drop(
            "UPDATE soter_attk SET is_default = 1, enabled = 1 WHERE id = :id",
            params! { "id" => id },
        )?;
        Ok(())
    }

    pub fn delete_soter_attk(&self, id: i64) -> anyhow::Result<()> {
        let mut conn = self.conn()?;
        conn.exec_drop(
            "DELETE FROM soter_attk WHERE id = :id",
            params! { "id" => id },
        )?;
        Ok(())
    }

    /// Delete identity rows whose `machine_id` starts with `prefix`
    /// (e.g. `"auto-cover"`), returning the deleted count. Only auto-cover rows
    /// are targeted; manually-uploaded and `auto:<source>` rows must survive.
    pub fn delete_device_identities_by_machine_prefix(&self, prefix: &str) -> anyhow::Result<u64> {
        let mut conn = self.conn()?;
        conn.exec_drop(
            "DELETE FROM device_server_identity WHERE machine_id LIKE CONCAT(:prefix, '%')",
            params! {
                "prefix" => prefix,
            },
        )?;
        Ok(conn.affected_rows())
    }

    // ---- ApiToken ----

    fn api_token_from_row(row: mysql::Row) -> anyhow::Result<ApiTokenRow> {
        let id = row_i64(&row, "id");
        let token = row_str(&row, "token");
        let role = row_str(&row, "role");
        let duration_seconds = row_i64(&row, "duration_seconds");
        let note = row_str(&row, "note");
        let enabled = row_i64(&row, "enabled");
        Ok(ApiTokenRow {
            id,
            token,
            role,
            duration_seconds,
            note,
            enabled: enabled != 0,
            activated_at: row_str(&row, "activated_at"),
            created_at: row_str(&row, "created_at"),
            last_ip: row_str(&row, "last_ip"),
            last_used_at: row_str(&row, "last_used_at"),
            pair_id: row_str(&row, "pair_id"),
            kind: row_str(&row, "kind"),
            bound_serial: row_str(&row, "bound_serial"),
            bound_sn: row_str(&row, "bound_sn"),
            bound_imei: row_str(&row, "bound_imei"),
            bound_province: row_str(&row, "bound_province"),
            bound_at: row_str(&row, "bound_at"),
        })
    }

    pub fn insert_api_token(
        &self,
        token: &str,
        role: &str,
        duration_seconds: i64,
        note: &str,
    ) -> anyhow::Result<()> {
        self.insert_api_token_full(token, role, duration_seconds, note, "", "")
    }

    /// 同 [`insert_api_token`]，额外带上配对组与类型（`pair` / `public`）。
    pub fn insert_api_token_full(
        &self,
        token: &str,
        role: &str,
        duration_seconds: i64,
        note: &str,
        pair_id: &str,
        kind: &str,
    ) -> anyhow::Result<()> {
        let mut conn = self.conn()?;
        conn.exec_drop(
            "INSERT INTO api_token (token, role, duration_seconds, note, enabled, created_at, pair_id, kind)
             VALUES (:token, :role, :duration_seconds, :note, :enabled, NOW(), :pair_id, :kind)",
            params! {
                "token" => token,
                "role" => role,
                "duration_seconds" => duration_seconds,
                "note" => note,
                // enabled / created_at 在线上库里都是 NOT NULL 且没有默认值，少写一个
                // MySQL 严格模式就报 ERROR 1364（控制台生成 token 失败）。
                "enabled" => 1i64,
                "pair_id" => pair_id,
                "kind" => kind,
            },
        )?;
        Ok(())
    }

    pub fn list_api_tokens(&self) -> anyhow::Result<Vec<ApiTokenRow>> {
        let mut conn = self.conn()?;
        let rows: Vec<mysql::Row> = conn.exec(
            "SELECT id, token, role, duration_seconds, note, enabled, activated_at,
                    created_at, last_ip, last_used_at, pair_id, kind,
                    bound_serial, bound_sn, bound_imei, bound_province, bound_at
             FROM api_token ORDER BY id DESC",
            (),
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(Self::api_token_from_row(r)?);
        }
        Ok(out)
    }

    /// Look up a token row by its token string. Used for DB-token auth.
    pub fn get_api_token(&self, token: &str) -> anyhow::Result<Option<ApiTokenRow>> {
        let mut conn = self.conn()?;
        let rows: Vec<mysql::Row> = conn.exec(
            "SELECT id, token, role, duration_seconds, note, enabled, activated_at,
                    created_at, last_ip, last_used_at, pair_id, kind,
                    bound_serial, bound_sn, bound_imei, bound_province, bound_at
             FROM api_token WHERE token = :token LIMIT 1",
            params! {
                "token" => token,
            },
        )?;
        match rows.into_iter().next() {
            Some(r) => Ok(Some(Self::api_token_from_row(r)?)),
            None => Ok(None),
        }
    }

    /// 首次给卡密绑设备（只写还没绑的那行）。返回 true = 本次真的写进去了。
    /// `WHERE bound_serial IS NULL OR bound_serial = ''` 是乐观锁：两台设备同时首次
    /// 请求时只有一台能绑上，另一台拿到 `Ok(false)` 由调用方复核并按「不匹配」拒绝 ——
    /// 卡密跟着第一台设备走。
    pub fn bind_token_device(
        &self,
        token: &str,
        serial: &str,
        sn: &str,
        imei: &str,
        province: &str,
    ) -> anyhow::Result<bool> {
        let mut conn = self.conn()?;
        conn.exec_drop(
            "UPDATE api_token
                SET bound_serial = :serial, bound_sn = :sn, bound_imei = :imei,
                    bound_province = :province, bound_at = NOW()
              WHERE token = :token AND (bound_serial IS NULL OR bound_serial = '')",
            params! {
                "serial" => serial,
                "sn" => sn,
                "imei" => imei,
                "province" => province,
                "token" => token,
            },
        )?;
        Ok(conn.affected_rows() > 0)
    }

    /// 解绑：清掉设备指纹，不改激活时间与有效期（下次使用重新绑定）。
    pub fn unbind_token_device(&self, token: &str) -> anyhow::Result<bool> {
        let mut conn = self.conn()?;
        conn.exec_drop(
            "UPDATE api_token
                SET bound_serial = NULL, bound_sn = NULL, bound_imei = NULL,
                    bound_province = NULL, bound_at = NULL
              WHERE token = :token",
            params! { "token" => token },
        )?;
        Ok(conn.affected_rows() > 0)
    }

    /// 自助解绑：一条条件更新把两个额度一起判（累计上限 + 本月上限），
    /// 并发也安全。返回 false = 额度不够，什么都没动。
    ///
    /// `unbind_month_n` 只在同一个自然月内累加，跨月重计时；
    /// MySQL 的 SET 是从左到右求值，所以 `unbind_month_n` 那行要写在
    /// `unbind_month_at = NOW()` 前面，不然拿到的是已经刷新过的月份。
    pub fn unbind_token_device_limited(
        &self,
        token: &str,
        max_total: i64,
        max_month: i64,
    ) -> anyhow::Result<bool> {
        let mut conn = self.conn()?;
        conn.exec_drop(
            "UPDATE api_token
                SET bound_serial = NULL, bound_sn = NULL, bound_imei = NULL,
                    bound_province = NULL, bound_at = NULL,
                    unbind_month_n = IF(unbind_month_at IS NULL
                                        OR DATE_FORMAT(unbind_month_at, '%Y-%m')
                                           <> DATE_FORMAT(NOW(), '%Y-%m'),
                                        1, unbind_month_n + 1),
                    unbind_month_at = NOW(),
                    unbind_total = unbind_total + 1
              WHERE token = :token
                AND unbind_total < :max_total
                AND (unbind_month_at IS NULL
                     OR DATE_FORMAT(unbind_month_at, '%Y-%m')
                        <> DATE_FORMAT(NOW(), '%Y-%m')
                     OR unbind_month_n < :max_month)",
            params! {
                "token" => token,
                "max_total" => max_total,
                "max_month" => max_month,
            },
        )?;
        Ok(conn.affected_rows() > 0)
    }

    /// 同一台设备换了伪装串号后，把绑定记录跟到当前指纹。
    /// `ro.serialno`（`serial`）可写，A 端开机后会按 `remote_identity` / `props.conf`
    /// 重写；`ro.boot.serialno`（`sn`）只读，鉴权以它为准。`sn` 对得上、`serial` 变了时
    /// 只更新指纹，不动 `activated_at`、有效期和 `bound_at`。
    pub fn refresh_token_device(
        &self,
        token: &str,
        serial: &str,
        sn: &str,
        imei: &str,
        province: &str,
    ) -> anyhow::Result<()> {
        let mut conn = self.conn()?;
        conn.exec_drop(
            "UPDATE api_token
                SET bound_serial = :serial, bound_sn = :sn, bound_imei = :imei,
                    bound_province = :province
              WHERE token = :token",
            params! {
                "serial" => serial,
                "sn" => sn,
                "imei" => imei,
                "province" => province,
                "token" => token,
            },
        )?;
        Ok(())
    }

    /// 旧库补列（线上 `api_token` 是手工建的，没有 DDL 文件）。
    /// 用 information_schema 先查再加 —— `ADD COLUMN IF NOT EXISTS` 只有 MariaDB 有。
    pub fn ensure_token_device_columns(&self) -> anyhow::Result<()> {
        let mut conn = self.conn()?;
        let existing: Vec<String> = conn.exec(
            "SELECT column_name FROM information_schema.columns
              WHERE table_schema = DATABASE() AND table_name = 'api_token'",
            (),
        )?;
        for (col, ddl) in [
            (
                "bound_serial",
                "ALTER TABLE api_token ADD COLUMN bound_serial VARCHAR(64) NULL",
            ),
            (
                "bound_sn",
                "ALTER TABLE api_token ADD COLUMN bound_sn VARCHAR(64) NULL",
            ),
            (
                "bound_imei",
                "ALTER TABLE api_token ADD COLUMN bound_imei VARCHAR(64) NULL",
            ),
            (
                "bound_province",
                "ALTER TABLE api_token ADD COLUMN bound_province VARCHAR(64) NULL",
            ),
            (
                "unbind_total",
                "ALTER TABLE api_token ADD COLUMN unbind_total INT NOT NULL DEFAULT 0",
            ),
            (
                "unbind_month_at",
                "ALTER TABLE api_token ADD COLUMN unbind_month_at DATETIME NULL",
            ),
            (
                "unbind_month_n",
                "ALTER TABLE api_token ADD COLUMN unbind_month_n INT NOT NULL DEFAULT 0",
            ),
            (
                "bound_at",
                "ALTER TABLE api_token ADD COLUMN bound_at DATETIME NULL",
            ),
        ] {
            if existing.iter().any(|c| c.eq_ignore_ascii_case(col)) {
                continue;
            }
            conn.query_drop(ddl)?;
            tracing::info!("api_token: added column {col}");
            // 新列刚加上时，本月已经解过的那几次要补记一笔，不然老卡会多出额度：
            // 旧逻辑每月只放 1 次，`unbind_month_at` 落在本月就说明本月解过 1 次。
            if col == "unbind_month_n" {
                conn.query_drop(
                    "UPDATE api_token SET unbind_month_n = 1
                      WHERE unbind_month_n = 0 AND unbind_month_at IS NOT NULL
                        AND DATE_FORMAT(unbind_month_at, '%Y-%m')
                            = DATE_FORMAT(NOW(), '%Y-%m')",
                )?;
            }
        }
        Ok(())
    }

    /// Set `activated_at` on first use (activation-based expiry). Returns true
    /// if this call performed the activation.
    pub fn activate_token_if_needed(&self, token: &str) -> anyhow::Result<bool> {
        let mut conn = self.conn()?;
        let rows: Vec<mysql::Row> = conn.exec(
            "SELECT activated_at FROM api_token WHERE token = :token LIMIT 1",
            params! { "token" => token },
        )?;
        let already = rows.first().and_then(|r| row_str_opt(r, "activated_at"));
        if already.is_some() {
            return Ok(false);
        }
        conn.exec_drop(
            "UPDATE api_token SET activated_at = NOW() WHERE token = :token",
            params! { "token" => token },
        )?;
        Ok(true)
    }

    /// Record the client IP and last-used time for a token, appending a row to
    /// the usage log (for historical IP listing).
    pub fn record_token_use(&self, token: &str, ip: &str) -> anyhow::Result<()> {
        let mut conn = self.conn()?;
        // BEGIN/COMMIT 必须走文本协议：mysql crate 的 `exec_drop` 即使没有参数也走
        // 预编译协议，MySQL 对 BEGIN/COMMIT 会报 ERROR 1295。
        // 中途失败必须 ROLLBACK 再还连接：否则带着未提交事务和 api_token 行锁回到
        // 连接池，后续同名 token 的写操作全被阻塞到 wait_timeout。
        let txn = (|| -> anyhow::Result<()> {
            conn.query_drop("BEGIN")?;
            conn.exec_drop(
                "UPDATE api_token SET last_ip = :ip, last_used_at = NOW() WHERE token = :token",
                params! {
                    "ip" => ip,
                    "token" => token,
                },
            )?;
            conn.exec_drop(
                "INSERT INTO token_usage_log (token, ip) VALUES (:token, :ip)",
                params! {
                    "token" => token,
                    "ip" => ip,
                },
            )?;
            conn.query_drop("COMMIT")?;
            Ok(())
        })();
        if txn.is_err() {
            let _ = conn.query_drop("ROLLBACK");
        }
        txn
    }

    /// Distinct historical IPs used by a token, with first/last use time and
    /// use count, ordered by most recent first.
    pub fn token_usage_ips(&self, token: &str) -> anyhow::Result<Vec<JsonValue>> {
        let mut conn = self.conn()?;
        let rows: Vec<mysql::Row> = conn.exec(
            "SELECT ip, MIN(used_at), MAX(used_at), COUNT(*)
             FROM token_usage_log WHERE token = :token
             GROUP BY ip ORDER BY MAX(used_at) DESC",
            params! { "token" => token },
        )?;
        let mut out = Vec::new();
        for r in rows {
            let ip = row_str(&r, "ip");
            let first = row_str_opt_pos(&r, 1).unwrap_or_default();
            let last = row_str_opt_pos(&r, 2).unwrap_or_default();
            let count: i64 = r.get(3).unwrap_or(0);
            out.push(serde_json::json!({
                "ip": ip,
                "first_used_at": first,
                "last_used_at": last,
                "count": count,
            }));
        }
        Ok(out)
    }

    /// Whether any DB token exists (used for anonymous-allow fallback parity).
    pub fn has_any_token(&self) -> anyhow::Result<bool> {
        let mut conn = self.conn()?;
        let n: Option<i64> = conn.exec_first("SELECT count(*) FROM api_token", ())?;
        Ok(n.unwrap_or(0) > 0)
    }

    pub fn set_token_enabled(&self, id: i64, enabled: bool) -> anyhow::Result<()> {
        let mut conn = self.conn()?;
        conn.exec_drop(
            "UPDATE api_token SET enabled = :enabled WHERE id = :id",
            params! {
                "enabled" => enabled as i64,
                "id" => id,
            },
        )?;
        Ok(())
    }

    /// 改一张卡的配对组（控制台上可编辑；空字符串 = 不配对）。
    pub fn set_token_pair_id(&self, id: i64, pair_id: &str) -> anyhow::Result<()> {
        let mut conn = self.conn()?;
        conn.exec_drop(
            "UPDATE api_token SET pair_id = :pair_id WHERE id = :id",
            params! {
                "pair_id" => pair_id,
                "id" => id,
            },
        )?;
        Ok(())
    }

    pub fn delete_token(&self, id: i64) -> anyhow::Result<()> {
        let mut conn = self.conn()?;
        conn.exec_drop(
            "DELETE FROM api_token WHERE id = :id",
            params! { "id" => id },
        )?;
        Ok(())
    }

    /// Look up a token row by its numeric id.
    pub fn get_token_by_id(&self, id: i64) -> anyhow::Result<Option<ApiTokenRow>> {
        let mut conn = self.conn()?;
        let rows: Vec<mysql::Row> = conn.exec(
            "SELECT id, token, role, duration_seconds, note, enabled, activated_at,
                    created_at, last_ip, last_used_at
             FROM api_token WHERE id = :id LIMIT 1",
            params! { "id" => id },
        )?;
        match rows.into_iter().next() {
            Some(r) => Ok(Some(Self::api_token_from_row(r)?)),
            None => Ok(None),
        }
    }

    // ---- Card orders ----

    fn card_order_from_row(row: mysql::Row) -> anyhow::Result<CardOrderRow> {
        let id = row_i64(&row, "id");
        let order_id = row_str(&row, "order_id");
        let card_type = row_str(&row, "card_type");
        let role = row_str(&row, "role");
        let price_cents = row_i64(&row, "price_cents");
        let status = row_str(&row, "status");
        let bonus_draws = row_i64(&row, "bonus_draws");
        let contact = row_str(&row, "contact");
        let token_id = row_i64_opt(&row, "token_id");
        Ok(CardOrderRow {
            id,
            order_id,
            card_type,
            role,
            price_cents,
            status,
            bonus_draws,
            contact,
            token_id,
            created_at: row_str(&row, "created_at"),
            paid_at: row_str(&row, "paid_at"),
            pay_type: row_str(&row, "pay_type"),
            trade_no: row_str(&row, "trade_no"),
        })
    }

    pub fn create_card_order(&self, order: NewCardOrder<'_>) -> anyhow::Result<()> {
        let NewCardOrder {
            order_id,
            card_type,
            role,
            price_cents,
            bonus_draws,
            contact,
            pay_type,
            pair_id,
        } = order;
        let mut conn = self.conn()?;
        conn.exec_drop(
            "INSERT INTO card_order (order_id, card_type, role, price_cents, bonus_draws, contact, pay_type, pair_id)
             VALUES (:order_id, :card_type, :role, :price_cents, :bonus_draws, :contact, :pay_type, :pair_id)",
            params! {
                "order_id" => order_id,
                "card_type" => card_type,
                "role" => role,
                "price_cents" => price_cents,
                "bonus_draws" => bonus_draws,
                "contact" => contact,
                "pay_type" => pay_type,
                "pair_id" => pair_id,
            },
        )?;
        Ok(())
    }

    /// 保存支付平台返回的流水号。
    pub fn set_order_trade_no(&self, order_id: &str, trade_no: &str) -> anyhow::Result<()> {
        let mut conn = self.conn()?;
        conn.exec_drop(
            "UPDATE card_order SET trade_no = :trade_no WHERE order_id = :order_id",
            params! {
                "trade_no" => trade_no,
                "order_id" => order_id,
            },
        )?;
        Ok(())
    }

    pub fn get_card_order(&self, order_id: &str) -> anyhow::Result<Option<CardOrderRow>> {
        let mut conn = self.conn()?;
        let rows: Vec<mysql::Row> = conn.exec(
            "SELECT id, order_id, card_type, role, price_cents, status, bonus_draws,
                    contact, token_id, created_at, paid_at, pay_type, trade_no
             FROM card_order WHERE order_id = :order_id LIMIT 1",
            params! { "order_id" => order_id },
        )?;
        match rows.into_iter().next() {
            Some(r) => Ok(Some(Self::card_order_from_row(r)?)),
            None => Ok(None),
        }
    }

    pub fn list_card_orders(&self) -> anyhow::Result<Vec<CardOrderRow>> {
        let mut conn = self.conn()?;
        let rows: Vec<mysql::Row> = conn.exec(
            "SELECT id, order_id, card_type, role, price_cents, status, bonus_draws,
                    contact, token_id, created_at, paid_at, pay_type, trade_no
             FROM card_order ORDER BY id DESC",
            (),
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(Self::card_order_from_row(r)?);
        }
        Ok(out)
    }

    /// Find delivered orders by exact contact match, returning their card
    /// tokens (look up via token_id) for the "query card by contact" feature.
    pub fn find_orders_by_contact(&self, contact: &str) -> anyhow::Result<Vec<CardOrderRow>> {
        let mut conn = self.conn()?;
        let rows: Vec<mysql::Row> = conn.exec(
            "SELECT id, order_id, card_type, role, price_cents, status, bonus_draws,
                    contact, token_id, created_at, paid_at, pay_type, trade_no
             FROM card_order WHERE contact = :contact AND status = 'delivered'
             ORDER BY id DESC",
            params! { "contact" => contact },
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(Self::card_order_from_row(r)?);
        }
        Ok(out)
    }

    /// Atomically mark an order delivered and create/link its API token.
    /// Single transaction + `SELECT ... FOR UPDATE` serializes concurrent payment
    /// callbacks (or platform retries) on the order row: exactly one token per
    /// order, and a `paid` row left by an interrupted attempt is recovered.
    /// Returns `Ok(Some(token))` when delivered, `Ok(None)` when delivered but no
    /// token is resolvable, `Err` for a missing order or a DB failure.
    pub fn deliver_order_with_token(
        &self,
        order_id: &str,
        role: &str,
        card_type: &str,
    ) -> anyhow::Result<Option<String>> {
        let mut conn = self.conn()?;
        conn.query_drop("BEGIN")?;
        let rows: Vec<mysql::Row> = conn
            .exec(
                "SELECT id, status, token_id, pair_id FROM card_order WHERE order_id = :oid FOR UPDATE",
                params! { "oid" => order_id },
            )
            .inspect_err(|_| {
                let _ = conn.query_drop("ROLLBACK");
            })?;
        let Some(row) = rows.first() else {
            conn.query_drop("ROLLBACK")?;
            anyhow::bail!("order not found");
        };
        let status = row_str(row, "status");
        let token_id = row_i64_opt(row, "token_id");
        if status == "delivered" {
            conn.query_drop("COMMIT")?;
            let token = token_id
                .and_then(|id| self.get_token_by_id(id).ok().flatten())
                .map(|t| t.token)
                .unwrap_or_default();
            return Ok(if token.is_empty() { None } else { Some(token) });
        }
        let token = crate::util::generate_token_string();
        let duration = match card_type {
            "year" => YEAR_SECS,
            "week" => WEEK_SECS,
            _ => MONTH_SECS,
        };
        let note = format!("card:{card_type}");
        let pair_id = row_str(row, "pair_id");
        if let Err(e) = conn.exec_drop(
            "INSERT INTO api_token (token, role, duration_seconds, note, enabled, created_at, pair_id, kind)
             VALUES (:t, :r, :d, :n, 1, NOW(), :p, 'pair')",
            params! { "t" => &token, "r" => role, "d" => duration, "n" => &note, "p" => &pair_id },
        ) {
            let _ = conn.query_drop("ROLLBACK");
            return Err(e.into());
        }
        let inserted_id: Option<i64> = conn
            .exec_first(
                "SELECT id FROM api_token WHERE token = :t LIMIT 1",
                params! { "t" => &token },
            )
            .inspect_err(|_| {
                let _ = conn.query_drop("ROLLBACK");
            })?;
        let inserted_id = inserted_id.unwrap_or(0);
        if let Err(e) = conn.exec_drop(
            "UPDATE card_order SET status='delivered', token_id=:tid,
                    paid_at=COALESCE(paid_at, NOW())
             WHERE order_id=:oid",
            params! { "tid" => inserted_id, "oid" => order_id },
        ) {
            let _ = conn.query_drop("ROLLBACK");
            return Err(e.into());
        }
        conn.query_drop("COMMIT")?;
        Ok(Some(token))
    }

    // ---- Card lottery ----

    /// Count today's lottery draws for a client key (IP/device fingerprint).
    pub fn lottery_draws_today(&self, client_key: &str, today: &str) -> anyhow::Result<i64> {
        let mut conn = self.conn()?;
        let n: Option<i64> = conn.exec_first(
            "SELECT count(*) FROM card_lottery WHERE client_key = :client_key AND draw_date = :today",
            params! {
                "client_key" => client_key,
                "today" => today,
            },
        )?;
        Ok(n.unwrap_or(0))
    }

    pub fn insert_lottery_record(
        &self,
        client_key: &str,
        today: &str,
        won: bool,
        card_type: &str,
    ) -> anyhow::Result<()> {
        let mut conn = self.conn()?;
        conn.exec_drop(
            "INSERT INTO card_lottery (client_key, draw_date, won, card_type)
             VALUES (:client_key, :today, :won, :card_type)",
            params! {
                "client_key" => client_key,
                "today" => today,
                "won" => won as i64,
                "card_type" => card_type,
            },
        )?;
        Ok(())
    }

    // ---- ClientReport ----

    pub fn insert_client_report(&self, r: &ClientReportRow) -> anyhow::Result<()> {
        let mut conn = self.conn()?;
        conn.exec_drop(
            "INSERT INTO client_report
                (device_id, level, code, message, detail_json, client_ip, user_agent, created_at)
             VALUES (:device_id, :level, :code, :message, :detail_json, :client_ip, :user_agent, :created_at)",
            params! {
                "device_id" => &r.device_id,
                "level" => &r.level,
                "code" => &r.code,
                "message" => &r.message,
                "detail_json" => &r.detail_json,
                "client_ip" => &r.client_ip,
                "user_agent" => &r.user_agent,
                "created_at" => &r.created_at,
            },
        )?;
        Ok(())
    }

    pub fn list_client_reports(&self, limit: usize) -> anyhow::Result<Vec<ClientReportRow>> {
        let mut conn = self.conn()?;
        let rows: Vec<mysql::Row> = conn.exec(
            "SELECT device_id, level, code, message, detail_json, client_ip, user_agent, created_at
             FROM client_report ORDER BY id DESC LIMIT :limit",
            params! { "limit" => limit as i64 },
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(ClientReportRow {
                device_id: row_str(&r, "device_id"),
                level: row_str(&r, "level"),
                code: row_str(&r, "code"),
                message: row_str(&r, "message"),
                detail_json: row_str(&r, "detail_json"),
                client_ip: row_str(&r, "client_ip"),
                user_agent: row_str(&r, "user_agent"),
                created_at: row_str(&r, "created_at"),
            });
        }
        Ok(out)
    }
}
