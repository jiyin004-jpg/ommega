//! 聚合支付（易支付/码支付协议）。
//!
//! `.env` 配置：`PAY_GATEWAY` 下单地址、`PAY_PID` 商户号、`PAY_KEY` 商户密钥、
//! `PAY_NOTIFY_URL` 异步通知地址（本服务 `/api/card/pay_callback/`）、
//! `PAY_RETURN_URL` 支付完成后同步跳转地址。
//!
//! 协议（易支付标准）：
//!   - 下单：向网关 POST 表单 pid/type/out_trade_no/notify_url/return_url/name/money
//!     连同 MD5 签名，平台返回 JSON：{ code, msg, trade_no, qrcode, cashier_url, url }。
//!   - 签名：参数名升序拼接 `k1=v1&k2=v2&...&key=商户密钥`，取 MD5 小写。
//!   - 通知：平台回调 notify_url（GET/POST 表单）带 sign，验签通过且
//!     trade_status == "TRADE_SUCCESS" 即支付成功，需应答纯文本 `success`。

use std::collections::BTreeMap;

use openssl::hash::{hash, MessageDigest};
use serde_json::Value;

/// Lowercase MD5 hex digest of a string.
pub fn md5_hex(s: &str) -> String {
    let digest = hash(MessageDigest::md5(), s.as_bytes()).expect("OpenSSL MD5 failed");
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest.iter() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Render a QR code as an inline SVG `data:` URI, so the front-end can use a
/// plain `<img>` tag with no external JS/CDN dependency.
pub fn qrcode_svg_data_uri(content: &str) -> Option<String> {
    use qrcode::render::svg;
    let code = qrcode::QrCode::new(content.as_bytes()).ok()?;
    let svg_text = code
        .render::<svg::Color>()
        .min_dimensions(260, 260)
        .quiet_zone(true)
        .build();
    let encoded =
        percent_encoding::utf8_percent_encode(&svg_text, percent_encoding::NON_ALPHANUMERIC)
            .to_string();
    Some(format!("data:image/svg+xml;charset=utf-8,{encoded}"))
}

/// 易支付签名：参数按 key 升序，跳过空值，末尾拼 `key=商户密钥`，MD5 小写。
pub fn sign(params: &BTreeMap<String, String>, key: &str) -> String {
    let mut s = String::new();
    for (k, v) in params {
        if k == "sign" || k == "sign_type" || v.is_empty() {
            continue;
        }
        s.push_str(k);
        s.push('=');
        s.push_str(v);
        s.push('&');
    }
    s.push_str("key=");
    s.push_str(key);
    md5_hex(&s)
}

/// 校验回调签名（不区分大小写比较）。
pub fn verify_sign(params: &BTreeMap<String, String>, key: &str) -> bool {
    let Some(got) = params.get("sign") else {
        return false;
    };
    let expected = sign(params, key);
    got.eq_ignore_ascii_case(&expected)
}

/// 虎皮椒签名：参数按 key 升序、跳过空值，末尾**直接**拼 AppSecret（无分隔符），
/// MD5 小写。和易支付的区别只在末尾：易支付是 `&key=...`，虎皮椒是裸拼。
pub fn xunhupay_sign(params: &BTreeMap<String, String>, secret: &str) -> String {
    let mut s = String::new();
    for (k, v) in params {
        if k == "hash" || v.is_empty() {
            continue;
        }
        if !s.is_empty() {
            s.push('&');
        }
        s.push_str(k);
        s.push('=');
        s.push_str(v);
    }
    s.push_str(secret);
    md5_hex(&s)
}

/// 校验虎皮椒回调/响应签名。
pub fn verify_xunhupay_sign(params: &BTreeMap<String, String>, secret: &str) -> bool {
    if secret.is_empty() {
        return false;
    }
    match params.get("hash") {
        Some(got) => got.eq_ignore_ascii_case(&xunhupay_sign(params, secret)),
        None => false,
    }
}

/// 虎皮椒下单返回：二维码图片地址（PC 扫码）、手机跳转地址、平台内部单号。
pub struct XunhuOrderResp {
    pub open_order_id: String,
    pub url_qrcode: String,
    pub url: String,
}

/// 调用虎皮椒 `payment/do.html` 创建支付单。
///
/// 微信和支付宝是两个独立商户号，`Gateway::pid` / `Gateway::key` 由调用方按
/// `pay_type` 选好；`order.pay_type` 在这里不参与签名。
pub async fn submit_xunhupay(
    gw: Gateway<'_>,
    order: OrderReq<'_>,
) -> Result<XunhuOrderResp, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut nonce = [0u8; 16];
    openssl::rand::rand_bytes(&mut nonce).map_err(|e| format!("nonce_str 生成失败: {e}"))?;
    let nonce: String = nonce.iter().map(|b| format!("{b:02x}")).collect();

    let mut params = BTreeMap::new();
    params.insert("version".to_string(), "1.1".to_string());
    params.insert("appid".to_string(), gw.pid.to_string());
    params.insert("trade_order_id".to_string(), order.out_trade_no.to_string());
    params.insert("total_fee".to_string(), order.money.to_string());
    params.insert("title".to_string(), order.name.to_string());
    params.insert("time".to_string(), now.to_string());
    params.insert("notify_url".to_string(), gw.notify_url.to_string());
    if !gw.return_url.is_empty() {
        params.insert("return_url".to_string(), gw.return_url.to_string());
    }
    params.insert("nonce_str".to_string(), nonce);
    let hash = xunhupay_sign(&params, gw.key);
    params.insert("hash".to_string(), hash);

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| format!("client build failed: {e}"))?;
    let body = serde_json::to_vec(&params).map_err(|e| format!("虎皮椒请求序列化失败: {e}"))?;
    let resp = client
        .post(gw.url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|e| format!("虎皮椒请求失败: {e}"))?;
    let text = resp
        .text()
        .await
        .map_err(|e| format!("读取虎皮椒响应失败: {e}"))?;
    let v: Value =
        serde_json::from_str(&text).map_err(|_| format!("虎皮椒响应格式错误: {text}"))?;
    let errcode = v.get("errcode").and_then(|c| c.as_i64()).unwrap_or(-1);
    if errcode != 0 {
        let msg = v
            .get("errmsg")
            .and_then(|m| m.as_str())
            .unwrap_or("unknown");
        return Err(format!("虎皮椒下单失败(errcode={errcode}): {msg}"));
    }
    Ok(XunhuOrderResp {
        open_order_id: v
            .get("openid")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string(),
        url_qrcode: v
            .get("url_qrcode")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string(),
        url: v
            .get("url")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string(),
    })
}

/// 聚合支付下单返回的数据。
pub struct OrderResp {
    /// 平台流水号
    pub trade_no: String,
    /// 二维码内容（可直接用于生成二维码）
    pub qrcode: String,
    /// 收银台地址（可直接打开）
    pub cashier_url: String,
    /// 通用跳转链接
    pub url: String,
}

/// 网关侧的配置：下单地址、商户凭证、回调地址。
pub struct Gateway<'a> {
    pub url: &'a str,
    pub pid: &'a str,
    pub key: &'a str,
    /// 异步通知地址（本服务 /api/card/pay_callback/）
    pub notify_url: &'a str,
    /// 支付完成后同步跳转地址
    pub return_url: &'a str,
}

/// 一笔订单自己的业务参数。
pub struct OrderReq<'a> {
    /// 支付方式，"alipay" | "wxpay"
    pub pay_type: &'a str,
    /// 商户订单号
    pub out_trade_no: &'a str,
    /// 商品名
    pub name: &'a str,
    /// 金额，元，两位小数
    pub money: &'a str,
}

/// 调用聚合支付平台创建支付单。
pub async fn submit_order(gw: Gateway<'_>, order: OrderReq<'_>) -> Result<OrderResp, String> {
    let mut params = BTreeMap::new();
    params.insert("pid".to_string(), gw.pid.to_string());
    params.insert("type".to_string(), order.pay_type.to_string());
    params.insert("out_trade_no".to_string(), order.out_trade_no.to_string());
    params.insert("notify_url".to_string(), gw.notify_url.to_string());
    params.insert("return_url".to_string(), gw.return_url.to_string());
    params.insert("name".to_string(), order.name.to_string());
    params.insert("money".to_string(), order.money.to_string());
    let sign = sign(&params, gw.key);
    params.insert("sign".to_string(), sign);
    params.insert("sign_type".to_string(), "MD5".to_string());

    // 总超时兜底：网关挂起时不能阻塞下单接口（会泄漏 tokio 任务）
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| format!("client build failed: {e}"))?;
    let resp = client
        .post(gw.url)
        .form(&params)
        .send()
        .await
        .map_err(|e| format!("网关请求失败: {e}"))?;
    let text = resp
        .text()
        .await
        .map_err(|e| format!("读取网关响应失败: {e}"))?;

    let v: Value = serde_json::from_str(&text).map_err(|_| format!("网关响应格式错误: {text}"))?;
    let code = v.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
    if code != 1 {
        let msg = v.get("msg").and_then(|m| m.as_str()).unwrap_or("unknown");
        return Err(format!("平台下单失败(code={code}): {msg}"));
    }

    Ok(OrderResp {
        trade_no: v
            .get("trade_no")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string(),
        qrcode: v
            .get("qrcode")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string(),
        cashier_url: v
            .get("cashier_url")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string(),
        url: v
            .get("url")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string(),
    })
}

/// Parse a URL-encoded form / query string into a map.
pub fn parse_form(input: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for pair in input.split('&') {
        if pair.is_empty() {
            continue;
        }
        let mut it = pair.splitn(2, '=');
        let k = it.next().unwrap_or("");
        let v = it.next().unwrap_or("");
        let k = percent_decode(k);
        let v = percent_decode(v);
        if !k.is_empty() {
            m.insert(k, v);
        }
    }
    m
}

fn percent_decode(s: &str) -> String {
    // `+` denotes space in form encoding.
    let s = s.replace('+', " ");
    percent_encoding::percent_decode_str(&s)
        .decode_utf8_lossy()
        .to_string()
}
