//! Card sales: yearly/monthly API-token cards, lottery, and a payment callback.
//!
//! - `POST /api/card/order/`   — create a pending order (year card, role a/b).
//! - `POST /api/card/lottery/` — daily lottery (1 free draw/day; buying a year
//!   card grants bonus draws).
//! - `POST /api/card/pay_callback/` — payment callback (called by your payment
//!   / card platform) to mark an order paid and issue the API token.
//!
//! A "card" is just an existing API token (role a/b, duration year/month), so
//! the purchased credential plugs straight into the A/B-side auth.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::sync::Arc;

use crate::handlers::AppState;

fn json_err(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "error": msg }))).into_response()
}

/// 把同步的 MySQL 调用挪到阻塞线程池：这组 handler 都在 async 上下文里，
/// 直接调用会把 tokio worker 堵住。返回的 Err 已经是可直出的文案。
async fn db_call<T, F>(db: Arc<crate::db::Db>, f: F) -> Result<T, String>
where
    F: FnOnce(&crate::db::Db) -> anyhow::Result<T> + Send + 'static,
    T: Send + 'static,
{
    match tokio::task::spawn_blocking(move || f(db.as_ref())).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(format!("db error: {e}")),
        Err(e) => Err(format!("join error: {e}")),
    }
}

fn client_ip(headers: &HeaderMap) -> String {
    crate::handlers::client_ip(headers)
}

fn today_str() -> String {
    chrono::Utc::now().format("%Y-%m-%d").to_string()
}

fn generate_order_id() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("ord{}", hex_encode(&bytes))
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// Order creation
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct OrderBody {
    pub card_type: String, // "month" | "year"
    pub role: String,      // "a" | "b"
    #[serde(default)]
    pub contact: String, // buyer contact (used to query the card later)
    #[serde(default)]
    pub pay_type: String, // "alipay" | "wxpay"
    /// 可选配对组；只在允许自定义的实例（8443 卡店）生效。
    #[serde(default)]
    pub pair_id: String,
}

/// 逗号分隔的白名单是否包含该项（端 / 时长）。
fn list_allowed(list: &str, value: &str) -> bool {
    list.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .any(|s| s == value)
}

/// POST /api/card/order/ — create a pending month/year card order.
pub async fn card_order(State(state): State<AppState>, Json(body): Json<OrderBody>) -> Response {
    let cfg = &state.cfg;
    let card_type = body.card_type.trim().to_ascii_lowercase();
    if card_type != "month" && card_type != "year" {
        return json_err(
            StatusCode::BAD_REQUEST,
            "card_type must be 'month' or 'year'",
        );
    }
    let role = body.role.trim().to_ascii_lowercase();
    if role != "a" && role != "b" {
        return json_err(StatusCode::BAD_REQUEST, "role must be 'a' or 'b'");
    }
    if !list_allowed(&cfg.card_sell_terms, &card_type) {
        return json_err(StatusCode::BAD_REQUEST, "this card term is not sold here");
    }
    if !list_allowed(&cfg.card_sell_roles, &role) {
        return json_err(StatusCode::BAD_REQUEST, "this role is not sold here");
    }
    if body.contact.trim().is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "contact is required");
    }
    let is_xunhupay = cfg.pay_provider.eq_ignore_ascii_case("xunhupay");
    let want_wx = body.pay_type.trim().eq_ignore_ascii_case("wxpay");
    if want_wx && is_xunhupay && (cfg.pay_wx_appid.is_empty() || cfg.pay_wx_secret.is_empty()) {
        return json_err(StatusCode::BAD_REQUEST, "wechat pay is not available");
    }
    let pay_type = if want_wx { "wxpay" } else { "alipay" };
    let (price_cents, label) = if card_type == "year" {
        (cfg.pay_price_year_cents.max(1), "年卡")
    } else {
        (cfg.pay_price_month_cents.max(1), "月卡")
    };
    let pair_id = if cfg.card_allow_custom_pair {
        body.pair_id.trim().to_string()
    } else {
        cfg.card_default_pair_id.trim().to_string()
    };
    if pair_id.len() > 64 {
        return json_err(StatusCode::BAD_REQUEST, "pair_id too long (<= 64)");
    }
    let Some(db) = &state.db else {
        return json_err(StatusCode::NOT_FOUND, "no db");
    };
    let order_id = generate_order_id();
    // Buying a card grants 1 bonus lottery draw.
    {
        let oid = order_id.clone();
        let role = role.clone();
        let card_type = card_type.clone();
        let pair_id = pair_id.clone();
        let contact = body.contact.trim().to_string();
        let created = db_call(db.clone(), move |db| {
            db.create_card_order(crate::db::NewCardOrder {
                order_id: &oid,
                card_type: &card_type,
                role: &role,
                price_cents,
                bonus_draws: 1,
                contact: &contact,
                pay_type,
                pair_id: &pair_id,
            })
        })
        .await;
        if let Err(e) = created {
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
        }
    }

    let mut resp = json!({
        "status": "ok",
        "order_id": order_id,
        "card_type": card_type,
        "role": role,
        "price_cents": price_cents,
        "pay_type": pay_type,
        "pair_id": pair_id,
        "contact": body.contact.trim(),
        "message": "order created; awaiting payment",
    });

    // 配了支付渠道就下单并把二维码/跳转地址直接返回给前端。
    // `epay`：`PAY_PID`/`PAY_KEY` 一套；`xunhupay`：微信/支付宝各一套商户号。
    let gateway_url = if cfg.pay_gateway.is_empty() && is_xunhupay {
        "https://api.xunhupay.com/payment/do.html"
    } else {
        cfg.pay_gateway.as_str()
    };
    let (appid, secret) = if is_xunhupay {
        if pay_type == "wxpay" {
            (cfg.pay_wx_appid.as_str(), cfg.pay_wx_secret.as_str())
        } else {
            (cfg.pay_ali_appid.as_str(), cfg.pay_ali_secret.as_str())
        }
    } else {
        (cfg.pay_pid.as_str(), cfg.pay_key.as_str())
    };
    if gateway_url.is_empty() || appid.is_empty() || secret.is_empty() {
        resp["message"] = json!("order created; payment gateway not configured");
        return Json(resp).into_response();
    }

    let money = format!("{:.2}", price_cents as f64 / 100.0);
    let base = if cfg.pay_product_name.is_empty() {
        "OMMEGA".to_string()
    } else {
        cfg.pay_product_name.clone()
    };
    let name = format!("{base} {label}({}端)", if role == "a" { "A" } else { "B" });
    let gw = crate::pay::Gateway {
        url: gateway_url,
        pid: appid,
        key: secret,
        notify_url: &cfg.pay_notify_url,
        return_url: &cfg.pay_return_url,
    };
    let order = crate::pay::OrderReq {
        pay_type,
        out_trade_no: &order_id,
        name: &name,
        money: &money,
    };

    if is_xunhupay {
        match crate::pay::submit_xunhupay(gw, order).await {
            Ok(pay_resp) => {
                resp["pay_provider"] = json!("xunhupay");
                resp["pay_trade_no"] = json!(pay_resp.open_order_id);
                resp["pay_qr_url"] = json!(pay_resp.url_qrcode);
                resp["pay_url"] = json!(pay_resp.url);
                resp["message"] = json!("order created; scan the QR code to complete payment");
            }
            Err(e) => {
                tracing::warn!("xunhupay submit failed: {e}");
                resp["pay_error"] = json!(e);
                resp["message"] =
                    json!("order created; payment gateway unavailable, contact admin");
            }
        }
    } else {
        match crate::pay::submit_order(gw, order).await {
            Ok(pay_resp) => {
                let oid = order_id.clone();
                let trade_no = pay_resp.trade_no.clone();
                let _ = db_call(db.clone(), move |db| db.set_order_trade_no(&oid, &trade_no)).await;
                let pay_url = if !pay_resp.url.is_empty() {
                    pay_resp.url
                } else {
                    pay_resp.cashier_url.clone()
                };
                resp["pay_provider"] = json!("epay");
                resp["pay_trade_no"] = json!(pay_resp.trade_no);
                resp["pay_qrcode"] = json!(pay_resp.qrcode);
                resp["pay_url"] = json!(pay_url);
                resp["pay_cashier"] = json!(pay_resp.cashier_url);
                if !pay_resp.qrcode.is_empty() {
                    if let Some(svg) = crate::pay::qrcode_svg_data_uri(&pay_resp.qrcode) {
                        resp["pay_qr_svg"] = json!(svg);
                    }
                }
                resp["message"] = json!("order created; scan the QR code to complete payment");
            }
            Err(e) => {
                tracing::warn!("pay gateway submit failed: {e}");
                resp["pay_error"] = json!(e);
                resp["message"] =
                    json!("order created; payment gateway unavailable, contact admin");
            }
        }
    }

    Json(resp).into_response()
}

// ---------------------------------------------------------------------------
// Lottery
// ---------------------------------------------------------------------------

/// POST /api/card/lottery/ — three free draws per day; bonus draws from purchases.
pub async fn card_lottery(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(db) = &state.db else {
        return json_err(StatusCode::NOT_FOUND, "no db");
    };
    let ip = client_ip(&headers);
    let today = today_str();
    let client_key = format!("ip:{ip}");

    // Strict daily limit: at most 3 draws per client per day.
    let drawn_today = db_call(db.clone(), {
        let key = client_key.clone();
        let day = today.clone();
        move |db| db.lottery_draws_today(&key, &day)
    })
    .await;
    match drawn_today {
        Ok(n) if n >= 3 => {
            return json_err(
                StatusCode::TOO_MANY_REQUESTS,
                "daily draw limit reached (3/day)",
            );
        }
        Ok(_) => {}
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }

    // Draw: 10% chance to win a 7-day A-side card.
    let won = draw_won();
    let card_type = if won { "week" } else { "none" };

    let recorded = db_call(db.clone(), {
        let key = client_key.clone();
        let day = today.clone();
        move |db| db.insert_lottery_record(&key, &day, won, card_type)
    })
    .await;
    if let Err(e) = recorded {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }

    if won {
        let token = crate::util::generate_token_string();
        let issued = db_call(db.clone(), {
            let token = token.clone();
            move |db| db.insert_api_token(&token, "a", crate::db::WEEK_SECS, "card:week")
        })
        .await;
        if let Err(e) = issued {
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("issue failed: {e}"),
            );
        }
        return Json(json!({
            "status": "ok",
            "won": true,
            "card_type": "week",
            "role": "a",
            "token": token,
            "message": "congratulations! you won a 7-day A-side card",
        }))
        .into_response();
    }

    Json(json!({
        "status": "ok",
        "won": false,
        "message": "better luck next time",
    }))
    .into_response()
}

fn draw_won() -> bool {
    use rand::Rng;
    let mut rng = rand::rngs::OsRng;
    rng.gen_bool(0.1)
}

// ---------------------------------------------------------------------------
// Payment callback (aggregate payment / card platform integration)
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct PayCallbackBody {
    pub order_id: String,
    #[serde(default)]
    pub secret: String,
}

/// POST/GET /api/card/pay_callback/ — entry point for both the aggregate
/// payment async notification (URL-encoded form POST or GET query) and the
/// legacy secret callback (JSON POST).
pub async fn card_pay_callback(
    State(state): State<AppState>,
    query: axum::extract::RawQuery,
    body: axum::body::Bytes,
) -> Response {
    let text = match std::str::from_utf8(&body) {
        Ok(t) => t,
        Err(_) => return json_err(StatusCode::BAD_REQUEST, "bad body"),
    };
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') {
        // Legacy JSON callback with secret.
        let parsed: serde_json::Result<PayCallbackBody> = serde_json::from_str(trimmed);
        let body = match parsed {
            Ok(b) => b,
            Err(_) => return json_err(StatusCode::BAD_REQUEST, "invalid JSON"),
        };
        return legacy_pay_callback(state, body).await;
    }
    // Aggregate payment async notification: parameters may arrive in the
    // query string (GET) and/or the form body (POST). Merge both.
    let mut params = crate::pay::parse_form(trimmed);
    if let Some(q) = query.0 {
        for (k, v) in crate::pay::parse_form(&q) {
            params.entry(k).or_insert(v);
        }
    }
    aggregate_pay_notify(state, params).await
}

/// Mark an order paid and deliver the card token. Idempotent for paid/delivered.
/// 同步实现，必须在 `spawn_blocking` 里调（见 `db_call`）。
fn pay_and_deliver(db: &crate::db::Db, order_id: &str) -> Result<Option<String>, String> {
    let order = match db.get_card_order(order_id) {
        Ok(Some(o)) => o,
        Ok(None) => return Err("order not found".into()),
        Err(e) => return Err(format!("db error: {e}")),
    };
    // Atomic claim+deliver: concurrent callbacks serialize, exactly one token
    // is minted, and a claimed-but-undelivered order is recovered.
    db.deliver_order_with_token(order_id, &order.role, &order.card_type)
        .map_err(|e| format!("deliver failed: {e}"))
}

/// Aggregate payment async notification: verify `sign`, then mark paid & deliver.
/// Responds with plain-text `success` (the ack token platforms expect), or
/// `fail` so the platform retries.
async fn aggregate_pay_notify(
    state: AppState,
    params: std::collections::BTreeMap<String, String>,
) -> Response {
    if state.cfg.pay_provider.eq_ignore_ascii_case("xunhupay") {
        return xunhupay_notify(state, params).await;
    }
    let Some(db) = &state.db else {
        return "fail".into_response();
    };
    let cfg = &state.cfg;
    if cfg.pay_key.is_empty() {
        return "fail".into_response();
    }
    // Verify signature.
    if !crate::pay::verify_sign(&params, &cfg.pay_key) {
        tracing::warn!(
            "pay callback: bad signature {:?}",
            params.get("out_trade_no")
        );
        return "fail".into_response();
    }
    // Check pid matches ours (if provided).
    if let Some(pid) = params.get("pid") {
        if !cfg.pay_pid.is_empty() && pid != &cfg.pay_pid {
            tracing::warn!("pay callback: pid mismatch");
            return "fail".into_response();
        }
    }
    // Only TRADE_SUCCESS means paid.
    if params.get("trade_status").map(|s| s.as_str()) != Some("TRADE_SUCCESS") {
        return "success".into_response(); // acknowledged, nothing to do
    }
    let Some(order_id) = params.get("out_trade_no") else {
        return "fail".into_response();
    };
    // Cross-check amount (optional but recommended): money in CNY string.
    if let Some(money) = params.get("money") {
        if let Ok(amt) = money.parse::<f64>() {
            let cents = (amt * 100.0).round() as i64;
            let looked_up = db_call(db.clone(), {
                let oid = order_id.to_string();
                move |db| db.get_card_order(&oid)
            })
            .await;
            if let Ok(Some(order)) = looked_up {
                if order.price_cents > 0 && cents != order.price_cents {
                    tracing::warn!(
                        "pay callback: amount mismatch order={order_id} expect={} got={cents}",
                        order.price_cents
                    );
                    return "fail".into_response();
                }
            }
        }
    }
    if let Some(trade_no) = params.get("trade_no") {
        let oid = order_id.to_string();
        let tno = trade_no.clone();
        let _ = db_call(db.clone(), move |db| db.set_order_trade_no(&oid, &tno)).await;
    }
    let oid = order_id.to_string();
    let delivered = tokio::task::spawn_blocking({
        let db = db.clone();
        move || pay_and_deliver(db.as_ref(), &oid)
    })
    .await
    .unwrap_or_else(|e| Err(format!("join error: {e}")));
    match delivered {
        Ok(_) => "success".into_response(),
        Err(e) => {
            tracing::error!("pay callback deliver failed: {e}");
            "fail".into_response()
        }
    }
}

/// 虎皮椒异步通知：微信/支付宝两套商户号用各自的 AppSecret 验签，
/// `status == "OD"` 才算支付成功；应答纯文本 `success`。
async fn xunhupay_notify(
    state: AppState,
    params: std::collections::BTreeMap<String, String>,
) -> Response {
    let Some(db) = &state.db else {
        return "fail".into_response();
    };
    let cfg = &state.cfg;
    let wx_ok = !cfg.pay_wx_secret.is_empty()
        && crate::pay::verify_xunhupay_sign(&params, &cfg.pay_wx_secret);
    let ali_ok = !cfg.pay_ali_secret.is_empty()
        && crate::pay::verify_xunhupay_sign(&params, &cfg.pay_ali_secret);
    if !wx_ok && !ali_ok {
        tracing::warn!(
            "xunhupay callback: bad signature {:?}",
            params.get("trade_order_id")
        );
        return "fail".into_response();
    }
    match params.get("status").map(String::as_str) {
        Some("OD") => {}
        other => {
            tracing::info!("xunhupay callback: status {other:?}, not paid");
            return "success".into_response();
        }
    }
    let Some(order_id) = params.get("trade_order_id") else {
        return "fail".into_response();
    };
    if let Some(fee) = params.get("total_fee") {
        if let Ok(amt) = fee.parse::<f64>() {
            let cents = (amt * 100.0).round() as i64;
            let looked_up = db_call(db.clone(), {
                let oid = order_id.to_string();
                move |db| db.get_card_order(&oid)
            })
            .await;
            if let Ok(Some(order)) = looked_up {
                if order.price_cents > 0 && cents != order.price_cents {
                    tracing::warn!(
                        "xunhupay callback: amount mismatch order={order_id} expect={} got={cents}",
                        order.price_cents
                    );
                    return "fail".into_response();
                }
            }
        }
    }
    if let Some(txn) = params.get("transaction_id") {
        let oid = order_id.to_string();
        let tno = txn.clone();
        let _ = db_call(db.clone(), move |db| db.set_order_trade_no(&oid, &tno)).await;
    }
    let oid = order_id.to_string();
    let delivered = tokio::task::spawn_blocking({
        let db = db.clone();
        move || pay_and_deliver(db.as_ref(), &oid)
    })
    .await
    .unwrap_or_else(|e| Err(format!("join error: {e}")));
    match delivered {
        Ok(_) => "success".into_response(),
        Err(e) => {
            tracing::error!("xunhupay callback deliver failed: {e}");
            "fail".into_response()
        }
    }
}

/// GET /api/card/config/ — 卡店配置：可售端、价格、支付方式、配对组规则。
pub async fn card_config(State(state): State<AppState>) -> Response {
    let cfg = &state.cfg;
    let roles: Vec<&str> = cfg
        .card_sell_roles
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let terms: Vec<&str> = cfg
        .card_sell_terms
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    Json(json!({
        "status": "ok",
        "title": cfg.card_shop_title,
        "extra_shop_base": cfg.card_extra_shop_base,
        "roles": roles,
        "terms": terms,
        "month_price_cents": cfg.pay_price_month_cents,
        "year_price_cents": cfg.pay_price_year_cents,
        "currency": "CNY",
        "show_wechat": !cfg.pay_wx_appid.is_empty() && !cfg.pay_wx_secret.is_empty(),
        "allow_custom_pair": cfg.card_allow_custom_pair,
        "default_pair_id": cfg.card_default_pair_id,
    }))
    .into_response()
}

/// GET /api/card/price/ — 价格（兼容旧页面）。
pub async fn card_price(State(state): State<AppState>) -> Response {
    Json(json!({
        "status": "ok",
        "month_price_cents": state.cfg.pay_price_month_cents,
        "year_price_cents": state.cfg.pay_price_year_cents,
        "currency": "CNY",
    }))
    .into_response()
}

/// Legacy JSON callback authenticated with `CARD_CALLBACK_SECRET`.
async fn legacy_pay_callback(state: AppState, body: PayCallbackBody) -> Response {
    // Verify the callback secret (must match CARD_CALLBACK_SECRET).
    let expected = state.cfg.pay_callback_secret.clone();
    if expected.is_empty() || body.secret != expected {
        return json_err(StatusCode::UNAUTHORIZED, "invalid callback secret");
    }
    let Some(db) = &state.db else {
        return json_err(StatusCode::NOT_FOUND, "no db");
    };
    let oid = body.order_id.clone();
    let delivered = tokio::task::spawn_blocking({
        let db = db.clone();
        move || pay_and_deliver(db.as_ref(), &oid)
    })
    .await
    .unwrap_or_else(|e| Err(format!("join error: {e}")));
    match delivered {
        Ok(Some(token)) => Json(json!({
            "status": "ok",
            "order_id": body.order_id,
            "token": token,
        }))
        .into_response(),
        Ok(None) => {
            // Already paid/delivered or still processing.
            let oid = body.order_id.clone();
            let order = db_call(db.clone(), move |db| db.get_card_order(&oid))
                .await
                .ok()
                .flatten();
            let status = order.map(|o| o.status).unwrap_or_default();
            Json(json!({
                "status": "already",
                "order_id": body.order_id,
                "order_status": status,
            }))
            .into_response()
        }
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("deliver failed: {e}"),
        ),
    }
}

// ---------------------------------------------------------------------------
// Order status query (front-end polls after paying)
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct OrderStatusBody {
    pub order_id: String,
}

/// POST /api/card/order/status/ — query an order; when delivered, includes the token.
pub async fn card_order_status(
    State(state): State<AppState>,
    Json(body): Json<OrderStatusBody>,
) -> Response {
    let Some(db) = &state.db else {
        return json_err(StatusCode::NOT_FOUND, "no db");
    };
    let oid = body.order_id.clone();
    let order = db_call(db.clone(), move |db| db.get_card_order(&oid)).await;
    let order = match order {
        Ok(Some(o)) => o,
        Ok(None) => return json_err(StatusCode::NOT_FOUND, "order not found"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    };
    let token = match order.token_id {
        Some(id) => db_call(db.clone(), move |db| db.get_token_by_id(id))
            .await
            .ok()
            .flatten()
            .map(|t| t.token)
            .unwrap_or_default(),
        None => String::new(),
    };
    Json(json!({
        "status": "ok",
        "order_id": order.order_id,
        "order_status": order.status,
        "role": order.role,
        "card_type": order.card_type,
        "pay_type": order.pay_type,
        "price_cents": order.price_cents,
        "token": if order.status == "delivered" { token } else { String::new() },
        "paid_at": order.paid_at,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Query card by contact
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct QueryCardBody {
    pub contact: String,
}

/// POST /api/card/query/ — query delivered card(s) by exact contact match.
/// Returns the card token(s) for any delivered order matching the contact.
/// Rate-limited by client IP so contacts cannot be trivially enumerated.
pub async fn card_query_by_contact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<QueryCardBody>,
) -> Response {
    let ip = crate::handlers::client_ip(&headers);
    if !state.auth.allow(&ip) {
        return json_err(
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded, try again later",
        );
    }
    let contact = body.contact.trim().to_string();
    if contact.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "contact is required");
    }
    let Some(db) = &state.db else {
        return json_err(StatusCode::NOT_FOUND, "no db");
    };
    let found = db_call(db.clone(), move |db| db.find_orders_by_contact(&contact)).await;
    let orders = match found {
        Ok(o) => o,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    };
    if orders.is_empty() {
        return Json(json!({ "status": "ok", "cards": [] })).into_response();
    }
    // Resolve each order's token (if delivered).
    let mut cards: Vec<Value> = Vec::new();
    for o in &orders {
        let token = match o.token_id {
            Some(id) => db_call(db.clone(), move |db| db.get_token_by_id(id))
                .await
                .ok()
                .flatten()
                .map(|t| t.token)
                .unwrap_or_default(),
            None => String::new(),
        };
        cards.push(json!({
            "order_id": o.order_id,
            "role": o.role,
            "card_type": o.card_type,
            "token": token,
            "paid_at": o.paid_at,
        }));
    }
    Json(json!({ "status": "ok", "cards": cards })).into_response()
}

// ---------------------------------------------------------------------------
// 卡密自助查询 / 解绑
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct CardTokenBody {
    pub token: String,
}

fn fmt_bj(unix: i64) -> String {
    let off = match chrono::FixedOffset::east_opt(8 * 3600) {
        Some(o) => o,
        None => return String::new(),
    };
    chrono::DateTime::from_timestamp(unix, 0)
        .unwrap_or_default()
        .with_timezone(&off)
        .format("%Y-%m-%d %H:%M:%S")
        .to_string()
}

/// 作用域文案：A/B 端 + 配对/公开/私卡。
fn card_scope(role: &str, kind: &str, pair_id: &str) -> String {
    let side = match role {
        "a" => "A 端",
        "b" => "B 端",
        _ => role,
    };
    let k = kind.trim();
    let scope = if k.is_empty() || k.eq_ignore_ascii_case("public") {
        "公开卡（不限设备）".to_string()
    } else if k.eq_ignore_ascii_case("pair") {
        if pair_id.is_empty() {
            "配对卡（绑定设备）".to_string()
        } else {
            format!("配对卡 · {pair_id}（绑定设备）")
        }
    } else {
        "私卡（绑定设备）".to_string()
    };
    format!("{side} · {scope}")
}

/// POST /api/card/lookup/ — 凭卡密自助查询。卡密必须完全一致才返回内容。
pub async fn card_lookup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CardTokenBody>,
) -> Response {
    let ip = client_ip(&headers);
    if !state.auth.allow(&ip) {
        return json_err(
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded, try again later",
        );
    }
    let token = body.token.trim().to_string();
    if token.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "卡密不能为空");
    }
    let Some(db) = &state.db else {
        return json_err(StatusCode::NOT_FOUND, "no db");
    };
    let looked_up = db_call(db.clone(), {
        let token = token.clone();
        move |db| db.get_api_token(&token)
    })
    .await;
    let row = match looked_up {
        Ok(Some(r)) => r,
        Ok(None) => return json_err(StatusCode::NOT_FOUND, "卡密不存在"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    };

    // 只有激活过才有到期时间；没激活的卡是「首次使用开始计时」。
    let now = chrono::Utc::now().timestamp();
    let mut expires_at = String::new();
    let mut remaining_seconds: i64 = -1;
    if let Some(act) = crate::util::parse_bj_seconds(&row.activated_at) {
        if row.duration_seconds > 0 {
            let end = act + row.duration_seconds;
            expires_at = fmt_bj(end);
            remaining_seconds = end - now;
        } else {
            expires_at = "永久".to_string();
            remaining_seconds = 0;
        }
    }

    Json(json!({
        "status": "ok",
        "token": row.token,
        "role": row.role,
        "kind": row.kind,
        "scope": card_scope(&row.role, &row.kind, &row.pair_id),
        "note": row.note,
        "enabled": row.enabled,
        "activated_at": row.activated_at,
        "expires_at": expires_at,
        "remaining_seconds": remaining_seconds,
        "duration_seconds": row.duration_seconds,
        "bound_serial": row.bound_serial,
        "bound_sn": row.bound_sn,
        "bound_imei": row.bound_imei,
        "bound_at": row.bound_at,
        "last_ip": row.last_ip,
        "last_used_at": row.last_used_at,
        "created_at": row.created_at,
    }))
    .into_response()
}

/// 自助解绑额度：累计 6 次，且每个自然月最多 3 次。控制台解绑不受限。
const UNBIND_MAX_TOTAL: i64 = 6;
/// 每月（自然月）上限，跨月重计。
const UNBIND_MAX_MONTH: i64 = 3;

/// 不给解绑门槛时统一的回话。
const UNBIND_REFUSED: &str = "暂时无法自助解绑，请联系管理员或群主处理";

/// POST /api/card/unbind/ — 凭卡密解绑设备。只清指纹，不动激活时间与有效期。
/// 三道门槛（同省 / 累计 6 次 / 每月 3 次）没过都回同一句话。
pub async fn card_unbind(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CardTokenBody>,
) -> Response {
    let ip = client_ip(&headers);
    if !state.auth.allow(&ip) {
        return json_err(
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded, try again later",
        );
    }
    let token = body.token.trim().to_string();
    if token.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "卡密不能为空");
    }
    let Some(db) = &state.db else {
        return json_err(StatusCode::NOT_FOUND, "no db");
    };
    let looked_up = db_call(db.clone(), {
        let token = token.clone();
        move |db| db.get_api_token(&token)
    })
    .await;
    let row = match looked_up {
        Ok(Some(r)) => r,
        Ok(None) => return json_err(StatusCode::NOT_FOUND, "卡密不存在"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    };
    if row.bound_serial.is_empty() && row.bound_sn.is_empty() && row.bound_imei.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "这张卡还没有绑定设备");
    }

    // 跨省不给解；任一边识别不出省份就放行。
    let province = state
        .geo
        .as_ref()
        .map(|g| g.province(&ip))
        .unwrap_or_default();
    if !crate::geo::same_province(&row.bound_province, &province) {
        tracing::warn!(
            "card unbind: cross-province token={} bound={} now={} ip={}",
            token,
            row.bound_province,
            province,
            ip
        );
        return json_err(StatusCode::FORBIDDEN, UNBIND_REFUSED);
    }

    let unbind_token = token.clone();
    match db_call(db.clone(), move |db| {
        db.unbind_token_device_limited(&unbind_token, UNBIND_MAX_TOTAL, UNBIND_MAX_MONTH)
    })
    .await
    {
        Ok(true) => Json(json!({
            "status": "ok",
            "message": "已解绑，下次使用会绑定到新的设备",
            "released_serial": row.bound_serial,
            "released_sn": row.bound_sn,
            "released_imei": row.bound_imei,
        }))
        .into_response(),
        Ok(false) => {
            tracing::warn!("card unbind: quota used token={token} ip={ip}");
            json_err(StatusCode::FORBIDDEN, UNBIND_REFUSED)
        }
        Err(e) => {
            tracing::error!("card unbind failed token={token} err={e}");
            json_err(StatusCode::INTERNAL_SERVER_ERROR, UNBIND_REFUSED)
        }
    }
}
