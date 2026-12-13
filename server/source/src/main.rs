//! relay_rs — Rust port of the ommega relay_server.
//!
//! Endpoints (parity with relay_server):
//!   A-side  : GET  /api/ping/ , GET /api/health/ , POST /api/attest/,
//!             POST /api/sign/, POST /api/decrypt/, POST /api/client_report/
//!   B-side  : GET  /api/b/poll/?device_id=..&machine_id=..&timeout=N
//!             POST /api/b/result/
//!             POST /api/b/upload_keybox_identity/, POST /api/b/revoke_server_identity/
//!   Admin   : GET /api/status/, POST /api/admin/cancel_task/
//!
//! Auth: `X-Relay-Token` header must match RELAY_TOKEN.

// 模块只在 lib 侧声明（见 `lib.rs`），这里一律复用，别再用 `mod xxx;` 重编一遍。
// 同一份源码被 lib 和 bin 各编一次，不只是编译量翻倍：`dead_code` 是按各自目标算的，
// lib 里 `pub` 算对外 API 不报，bin 里同一份 `pub` 就成了「never used」，
// 于是每次 clippy 都多出一批只跟目标有关的假警告，把真问题盖住。

// musl 的 malloc 多线程下只有一个全局锁，并发出证时全堵这儿；换 mimalloc。
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::sync::Arc;

use axum::extract::ConnectInfo;
use axum::middleware;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Router;
use std::future::IntoFuture;
use std::net::SocketAddr;
use tracing_subscriber::EnvFilter;

use relay_rs::admin;
use relay_rs::card;
use relay_rs::config::Config;
use relay_rs::db::Db;
use relay_rs::fulfill::Fulfill;
use relay_rs::handlers;
use relay_rs::queue::TaskStore;
use relay_rs::soter_stats;

/// Serve the embedded background image (compiled into the binary).
async fn serve_bg() -> impl axum::response::IntoResponse {
    let bytes: &[u8] = include_bytes!("static/bg.png");
    (
        [(axum::http::header::CONTENT_TYPE, "image/png")],
        bytes.to_vec(),
    )
}

/// Card purchase page (public).
/// Serve the WeChat reward QR code uploaded by the operator (data/paycode.png).
async fn serve_paycode() -> axum::response::Response {
    match tokio::fs::read("data/paycode.png").await {
        Ok(bytes) => ([(axum::http::header::CONTENT_TYPE, "image/png")], bytes).into_response(),
        Err(_) => (
            axum::http::StatusCode::NOT_FOUND,
            "paycode.png not uploaded",
        )
            .into_response(),
    }
}

async fn card_page() -> impl axum::response::IntoResponse {
    (
        axum::http::StatusCode::FOUND,
        [(
            axum::http::header::LOCATION,
            "https://jiyin004.dedyn.io/shop/",
        )],
    )
}

/// Middleware: inject the real client IP as `X-Real-IP` header from the TCP
/// socket address, so downstream handlers can log it even when no proxy is
/// present (e.g. B-side devices connecting directly).
async fn inject_client_ip(
    mut req: axum::http::Request<axum::body::Body>,
    next: middleware::Next,
) -> impl axum::response::IntoResponse {
    // The ConnectInfo is injected by into_make_service_with_connect_info.
    if let Some(connect_info) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
        let ip = connect_info.0.ip().to_string();
        if let Ok(val) = ip.parse() {
            req.headers_mut().insert("X-Real-IP", val);
        }
    }
    next.run(req).await
}

fn build_router(cfg: &Arc<Config>) -> Router {
    let store = TaskStore::new(
        cfg.assignment_timeout_secs,
        cfg.pending_ttl_secs,
        cfg.completed_max,
        cfg.completed_ttl_secs,
        cfg.b_selfcheck,
    );
    // Initialize the Fernet cipher used to encrypt stored private keys.
    relay_rs::crypto::init_fernet(&cfg.secret_key);
    let db = if cfg.mysql_url.is_empty() {
        None
    } else {
        match Db::open(&cfg.mysql_url) {
            Ok(d) => {
                // 旧库补列：卡密绑设备 + 自助解绑额度（线上 api_token 是手工建的，没 DDL）。
                if let Err(e) = d.ensure_token_device_columns() {
                    tracing::warn!("api_token device-binding columns not ensured: {e}");
                }
                // SOTER 服务端密钥模式的 ATTK 库（新表，启动时自己建）。
                if let Err(e) = d.ensure_soter_attk_table() {
                    tracing::warn!("soter_attk table not ensured: {e}");
                }
                Some(Arc::new(d))
            }
            Err(e) => {
                tracing::warn!("DB open failed ({e}); running without persistence");
                None
            }
        }
    };
    // Load the offline IP-to-region database (non-fatal if missing).
    // 绑卡要记省份，所以得在构造 auth 之前加载。
    let geo = relay_rs::geo::Ip2Region::load(&cfg.geo_db_path).map(Arc::new);
    if geo.is_none() {
        tracing::warn!(
            "ip2region database not found at '{}'; IP region lookup disabled",
            cfg.geo_db_path
        );
    }

    let auth = Arc::new(
        relay_rs::auth::AuthState::new(
            cfg.relay_token.clone(),
            cfg.rate_limit_requests,
            cfg.rate_limit_window_secs,
            cfg.auth_required,
        )
        .with_db(db.clone())
        .with_geo(geo.clone())
        .with_invalid_rate_limit(cfg.invalid_rate_limit_requests)
        .with_admin_credentials(&cfg.admin_user, &cfg.admin_password, &cfg.admin_extra),
    );
    let fulfill = Fulfill::new(cfg.server_keybox_enabled(), db.clone());

    // Start the auto keybox refresh loop (background thread) when enabled.
    // `store` is passed so the auto-cover step can snapshot online B device ids.
    // 实际开关 = 管理接口改过并落盘的值（有的话），否则用启动配置。
    let keybox_refresh = relay_rs::autokeybox::desired_from_state(cfg.keybox_refresh_enabled);
    if keybox_refresh {
        if let Some(db_ref) = db.clone() {
            relay_rs::autokeybox::set_enabled(true);
            relay_rs::autokeybox::start_background(
                db_ref,
                store.clone(),
                std::time::Duration::from_secs(cfg.keybox_refresh_interval_secs),
            );
        }
    }

    // 吊销名单：采集那轮也会看一眼，可那个循环是能关的，而出证接口一直要查，
    // 所以另起一个常驻线程每小时自己对一次表（`ensure` 里有 TTL，够新就不联网）。
    std::thread::Builder::new()
        .name("attstatus".to_string())
        .spawn(|| loop {
            relay_rs::attstatus::ensure(false);
            std::thread::sleep(std::time::Duration::from_secs(3600));
        })
        .ok();

    let state = handlers::AppState {
        cfg: cfg.clone(),
        auth,
        store,
        fulfill,
        db,
        geo,
        soter_gate: Arc::new(relay_rs::soter_gate::SoterGate::new()),
        sign_sessions: Arc::new(relay_rs::soter_sign_sessions::SignSessions::new()),
    };

    Router::new()
        // PIF 设备表与机型 profile：由我们自己的服务器提供
        .route("/pif/device_list.json", get(handlers::pif_catalog))
        .route("/pif/device_prop/:product", get(handlers::pif_prop))
        .route("/api/ping/", get(handlers::ping))
        .route("/api/health/", get(handlers::health))
        .route("/api/status/", get(admin::public_status))
        .route("/status/", get(admin::status_page))
        .route("/status", get(admin::status_page))
        // 24 小时内 A 端各包名的 SOTER 请求次数（页 + 原始数据）
        .route("/soter/", get(soter_stats::page_handler))
        .route("/soter", get(soter_stats::page_handler))
        .route("/api/soter_stats/", get(soter_stats::json_handler))
        .route("/api/soter_stats", get(soter_stats::json_handler))
        // Card sales (public)
        .route("/card/", get(card_page))
        .route("/card", get(card_page))
        .route("/api/card/order/", post(card::card_order))
        .route("/api/card/config/", get(card::card_config))
        .route("/api/card/price/", get(card::card_price))
        .route("/api/card/lottery/", post(card::card_lottery))
        .route(
            "/api/card/pay_callback/",
            get(card::card_pay_callback).post(card::card_pay_callback),
        )
        .route("/api/card/order/status/", post(card::card_order_status))
        .route("/api/card/query/", post(card::card_query_by_contact))
        // 卡密自助查询 / 解绑（凭卡密本身，无需登录）
        .route("/api/card/lookup/", post(card::card_lookup))
        .route("/api/card/unbind/", post(card::card_unbind))
        .route("/api/cert_chain_dump/", get(handlers::cert_chain_dump))
        // 公开 keybox：A 端匿名取，内容是从公开仓库采的，无需鉴权。
        .route("/api/keybox/public/", get(handlers::public_keybox))
        .route("/api/keybox/public", get(handlers::public_keybox))
        .route("/api/attest/", post(handlers::attest))
        .route("/api/sign/", post(handlers::sign))
        .route("/api/decrypt/", post(handlers::decrypt))
        .route("/api/agree/", post(handlers::agree))
        // SOTER 转发：跟认证/签名不是一条链，单独一个入口。
        .route("/api/soter/", post(handlers::soter))
        .route("/api/client_report/", post(handlers::client_report))
        .route("/api/b/poll/", get(handlers::b_poll))
        .route("/api/b/result/", post(handlers::b_result))
        .route(
            "/api/b/upload_keybox_identity/",
            post(handlers::b_upload_keybox_identity),
        )
        .route(
            "/api/b/revoke_server_identity/",
            post(handlers::b_revoke_server_identity),
        )
        .route("/api/admin/cancel_task/", post(handlers::admin_cancel_task))
        // Admin web console (hidden path, not /admin/)
        .route("/jiyin004/", get(admin::admin_page))
        .route("/jiyin004", get(admin::admin_page))
        .route("/login/", get(admin::login_page))
        // Static background image (compiled into the binary)
        .route("/static/bg.png", get(serve_bg))
        .route("/paycode.png", get(serve_paycode))
        .route("/api/admin/login/", post(admin::admin_login))
        .route("/api/admin/logout/", post(admin::admin_logout))
        .route("/api/admin/session/", get(admin::admin_session))
        .route("/api/admin/overview/", get(admin::admin_overview))
        .route("/api/admin/devices/", get(admin::admin_devices))
        .route("/api/admin/tasks/", get(admin::admin_tasks))
        .route("/api/admin/reports/", get(admin::admin_reports))
        .route("/api/admin/keybox/", post(admin::admin_upload_keybox))
        .route("/api/admin/mode/", post(admin::admin_set_mode))
        .route(
            "/api/admin/soter_attk/",
            get(admin::admin_soter_attk_list).post(admin::admin_soter_attk_upload),
        )
        .route(
            "/api/admin/soter_attk/:id/active/",
            post(admin::admin_soter_attk_active),
        )
        .route(
            "/api/admin/soter_attk/:id/default/",
            post(admin::admin_soter_attk_default),
        )
        .route(
            "/api/admin/soter_attk/:id/",
            axum::routing::delete(admin::admin_soter_attk_delete),
        )
        .route(
            "/api/admin/soter_policy/",
            get(admin::admin_soter_policy_status).post(admin::admin_soter_policy_set),
        )
        .route("/api/admin/soter_slots/", get(admin::admin_soter_slots))
        .route(
            "/api/admin/default_device/",
            get(admin::admin_default_device_status).post(admin::admin_default_device_set),
        )
        .route("/api/admin/tokens/", get(admin::admin_tokens))
        .route("/api/admin/tokens/", post(admin::admin_generate_token))
        .route("/api/admin/token_unbind/", post(admin::admin_token_unbind))
        .route(
            "/api/admin/autokeybox/",
            get(admin::admin_autokeybox_status),
        )
        .route(
            "/api/admin/autokeybox/",
            post(admin::admin_autokeybox_toggle),
        )
        .route(
            "/api/admin/autokeybox/refresh/",
            post(admin::admin_autokeybox_refresh),
        )
        .route(
            "/api/admin/autokeybox/device/",
            post(admin::admin_autokeybox_set_device),
        )
        .route(
            "/api/admin/autokeybox/cover/",
            post(admin::admin_autokeybox_cover_toggle),
        )
        .route(
            "/api/admin/autokeybox/cover/clear/",
            post(admin::admin_autokeybox_cover_clear),
        )
        .route(
            "/api/admin/autokeybox/cover/source/",
            post(admin::admin_autokeybox_cover_source),
        )
        .route("/api/admin/cards/", get(admin::admin_card_orders))
        .route("/api/admin/ipfilter/", get(admin::admin_ipfilter_status))
        .route(
            "/api/admin/ipfilter/config/",
            post(admin::admin_ipfilter_config),
        )
        .route("/api/admin/ipfilter/add/", post(admin::admin_ipfilter_add))
        .route(
            "/api/admin/ipfilter/remove/",
            post(admin::admin_ipfilter_remove),
        )
        .route("/api/admin/strongbox/", get(admin::admin_strongbox_status))
        .route("/api/admin/strongbox/", post(admin::admin_strongbox_toggle))
        .route(
            "/api/admin/identity_policy/",
            get(admin::admin_identity_policy_status).post(admin::admin_identity_policy_set),
        )
        .route(
            "/api/admin/attest_policy/",
            get(admin::admin_attest_policy_status).post(admin::admin_attest_policy_set),
        )
        .route(
            // B 端接入名额（0 = 不限制）
            "/api/admin/b_limit/",
            get(admin::admin_b_limit_status).post(admin::admin_b_limit_set),
        )
        .route("/api/admin/tokens/:token/ips/", get(admin::admin_token_ips))
        .route("/api/admin/tokens/:id/", post(admin::admin_toggle_token))
        .route(
            "/api/admin/tokens/:id/",
            axum::routing::delete(admin::admin_delete_token),
        )
        .route(
            "/api/admin/devices/:device_id/active/",
            post(admin::admin_set_device_active),
        )
        .route(
            "/api/admin/devices/:device_id/",
            axum::routing::delete(admin::admin_delete_device),
        )
        .with_state(state)
        .layer(middleware::from_fn(inject_client_ip))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Explicitly select rustls crypto provider (ring) to avoid runtime panic
    // when both `ring` and `aws-lc-rs` features are enabled transitively.
    let _ = rustls::crypto::ring::default_provider().install_default();

    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive(tracing::Level::INFO.into()))
        .init();

    let cfg = Arc::new(Config::load());
    // 长期状态库（会话表 + 槽位登记表）先开出来：开不了就直接退出，别带着空会话表跑
    // —— 那等于 A 端所有远程钥匙当场判死（见 statedb::open_checked 里的理由）。
    relay_rs::statedb::open_checked()?;
    // 「默认设备 id」：A 端留空时用哪台 B。文件/环境变量读一次，之后控制台可改。
    relay_rs::default_device::init();
    // Attest layer-order switches: env vars seed the defaults, the persisted
    // file (data/attest_policy.json) wins afterwards. The console can flip them
    // at runtime without a restart.
    relay_rs::attest_policy::init();
    relay_rs::b_limit::load();
    tracing::info!(
        "relay_rs starting: version={} mode={} bind={} http={} https={} tls={}",
        relay_rs::config::VERSION,
        if cfg.server_keybox_enabled() {
            "server_keybox"
        } else {
            "physical"
        },
        cfg.bind_addr,
        cfg.http_port,
        cfg.https_port,
        cfg.use_tls
    );

    let app = build_router(&cfg);

    // HTTP server. `RELAY_HTTP_PORT=0` 表示不监听明文端口（拆分部署时给只走
    // TLS 的实例用），这时只是把 HTTP 那半边关掉，HTTPS 那段照旧。
    let http_enabled = cfg.http_port != 0;
    let http_addr = format!("{}:{}", cfg.bind_addr, cfg.http_port);
    if !http_enabled {
        tracing::info!("HTTP disabled (RELAY_HTTP_PORT=0)");
    }
    let http_server = if http_enabled {
        let http_listener = tokio::net::TcpListener::bind(&http_addr).await?;
        tracing::info!("HTTP listening on {http_addr}");
        Some(
            axum::serve(
                http_listener,
                app.clone()
                    .into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .into_future(),
        )
    } else {
        None
    };

    // HTTPS server (if TLS enabled and cert files exist)
    if cfg.use_tls {
        let cert_path = std::path::Path::new(&cfg.tls_cert_file);
        let key_path = std::path::Path::new(&cfg.tls_key_file);
        if cert_path.exists() && key_path.exists() {
            let https_addr = format!("{}:{}", cfg.bind_addr, cfg.https_port);
            tracing::info!("HTTPS listening on {https_addr}");
            let https_server = axum_server::bind_rustls(
                https_addr.parse()?,
                axum_server::tls_rustls::RustlsConfig::from_pem_file(
                    &cfg.tls_cert_file,
                    &cfg.tls_key_file,
                )
                .await?,
            )
            .serve(
                app.clone()
                    .into_make_service_with_connect_info::<std::net::SocketAddr>(),
            );
            // Run both servers concurrently (HTTP only when enabled).
            match http_server {
                Some(hs) => {
                    tokio::select! {
                        r = hs => { r?; }
                        r = https_server => { r?; }
                    }
                }
                None => {
                    https_server.await?;
                }
            }
            return Ok(());
        }
        tracing::warn!(
            "TLS enabled but cert/key missing ({} / {}); falling back to HTTP only",
            cfg.tls_cert_file,
            cfg.tls_key_file
        );
    }

    if let Some(hs) = http_server {
        hs.await?;
    }
    Ok(())
}
