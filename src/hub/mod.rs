use crate::cli::FLETCH_VERSION;
use crate::feedback::DialFeedbackStore;
use crate::log_store::{LogHub, LogLevel};
use crate::tunnel::{Tunnel, TunnelMode};
use anyhow::Result;
use axum::body::Body;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{Message as WsMsg, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, Request, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use bytes::Bytes;
use futures_util::stream;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::ServeDir;

pub trait ProviderControllerHook: Send + Sync {
    fn proxy_providers_json(&self) -> serde_json::Value;
    fn rule_providers_json(&self) -> serde_json::Value;
    fn refresh_proxy_provider(&self, name: &str) -> bool;
    fn refresh_rule_provider(&self, name: &str) -> bool;
}

#[derive(Clone)]
pub struct HubState {
    pub tunnel: Arc<Tunnel>,
    pub secret: String,
    pub provider_hook: Option<Arc<dyn ProviderControllerHook>>,
}

pub async fn start_controller(
    listen: &str,
    secret: String,
    external_ui: Option<PathBuf>,
    tunnel: Arc<Tunnel>,
    provider_hook: Option<Arc<dyn ProviderControllerHook>>,
    shutdown: CancellationToken,
) -> Result<SocketAddr> {
    let addr: SocketAddr = listen.parse().map_err(|e| {
        anyhow::anyhow!("External controller listen error: invalid address '{listen}': {e}")
    })?;
    let listener = TcpListener::bind(addr).await.map_err(|e| {
        anyhow::anyhow!("External controller listen error: bind {addr}: {e}")
    })?;
    let local = listener.local_addr()?;

    let state = HubState {
        tunnel,
        secret,
        provider_hook,
    };

    let api = Router::new()
        .route("/", get(root_handler))
        .route("/version", get(version_handler))
        .route("/configs", get(get_configs).patch(patch_configs).put(put_configs))
        .route("/proxies", get(get_proxies))
        .route("/proxies/{name}", get(get_proxy_one).put(put_proxy_select))
        .route("/proxies/{name}/delay", get(get_proxy_delay))
        .route("/connections", get(get_connections).delete(delete_all_connections))
        .route("/connections/{id}", delete(delete_one_connection))
        .route("/traffic", get(get_traffic))
        .route("/logs", get(get_logs))
        .route("/rules", get(get_rules))
        .route("/providers/proxies", get(get_proxy_providers))
        .route("/providers/proxies/{name}", put(update_proxy_provider))
        .route("/providers/rules", get(get_rule_providers))
        .route("/providers/rules/{name}", put(update_rule_provider))
        .route("/cache/dns/flush", post(flush_dns_cache))
        .route("/cache/fakeip/flush", post(flush_fakeip_cache))
        .route("/fletch/info", get(fletch_info_handler))
        .route("/fletch/dns/records", get(get_dns_records).delete(clear_dns_records))
        .route("/fletch/geodata/compile", post(compile_geodata_handler))
        .route("/fletch/geodata/reload", post(reload_geodata_handler))
        .route("/fletch/dial-feedback", get(get_dial_feedback))
        .route("/dart/dial-feedback", get(get_dial_feedback))
        .route_layer(middleware::from_fn_with_state(state.clone(), auth_middleware))
        .with_state(state);

    let mut app = api;
    if let Some(ui_dir) = external_ui {
        if ui_dir.is_dir() {
            app = app.nest_service("/ui", ServeDir::new(ui_dir));
        }
    }

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers(Any);
    let app = app.layer(cors);

    crate::flog_event!(
        LogLevel::Info,
        "api",
        "api_ready",
        "Controller API listening at {local}"
    );
    tokio::spawn(async move {
        let server = axum::serve(listener, app).with_graceful_shutdown(async move {
            shutdown.cancelled().await;
        });
        let _ = server.await;
    });

    Ok(local)
}

async fn auth_middleware(State(state): State<HubState>, req: Request, next: Next) -> Response {
    if state.secret.is_empty() || req.method() == Method::OPTIONS {
        return next.run(req).await;
    }
    let path = req.uri().path();
    if path == "/" || path.starts_with("/ui") {
        return next.run(req).await;
    }

    // Check Bearer header or `?token=...` query parameter (for WebSocket clients)
    let authorized = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
        .map(|tok| tok == state.secret)
        .unwrap_or(false)
        || req
            .uri()
            .query()
            .map(|q| {
                q.split('&').any(|kv| {
                    kv.split_once('=')
                        .map(|(k, v)| k == "token" && v == state.secret)
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);

    if !authorized {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Unauthorized" }))).into_response();
    }
    next.run(req).await
}

async fn root_handler() -> impl IntoResponse {
    Json(json!({ "hello": "fletch" }))
}

async fn version_handler() -> impl IntoResponse {
    Json(json!({
        "fletch": true,
        "meta": true,
        "version": FLETCH_VERSION
    }))
}

async fn fletch_info_handler(State(state): State<HubState>) -> impl IntoResponse {
    let tun_active = state.tunnel.tun_active.load(Ordering::Relaxed);
    let tun_mtu = state.tunnel.get_tun_mtu();
    let tun_stack = state.tunnel.get_tun_stack();
    let (geodata_backend, fgd_geosite, fgd_geoip) = state.tunnel.geo.backend_info();
    let (fgd_has_asn, fgd_asn_ranges) = state.tunnel.geo.backend_asn_info();
    Json(json!({
        "engine": "fletch",
        "version": FLETCH_VERSION,
        "smart": true,
        "smartModes": ["balanced", "latency", "stable"],
        "tun": true,
        "tunActive": tun_active,
        "tunMtu": tun_mtu,
        "tunStack": tun_stack,
        "mrs": true,
        "fgd": true,
        "geodataBackend": geodata_backend,
        "fgdGeositeCategories": fgd_geosite,
        "fgdGeoipCategories": fgd_geoip,
        "fgdHasAsn": fgd_has_asn,
        "fgdAsnRanges": fgd_asn_ranges
    }))
}

async fn compile_geodata_handler(State(state): State<HubState>) -> Response {
    let geo = state.tunnel.geo.clone();
    let res = tokio::task::spawn_blocking(move || geo.compile_and_activate_fgd(None)).await;
    match res {
        Ok(Ok(stats)) => (StatusCode::OK, Json(json!(stats))).into_response(),
        Ok(Err(err)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "message": format!("{err:#}") })),
        )
            .into_response(),
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "message": format!("geodata compile task failed: {join_err}") })),
        )
            .into_response(),
    }
}

async fn reload_geodata_handler(State(state): State<HubState>) -> Response {
    let geo = state.tunnel.geo.clone();
    let res = tokio::task::spawn_blocking(move || geo.reload_staged_or_active_fgd()).await;
    match res {
        Ok(Ok(report)) => (StatusCode::OK, Json(json!(report))).into_response(),
        Ok(Err(err)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "message": format!("{err:#}") })),
        )
            .into_response(),
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "message": format!("geodata reload task failed: {join_err}") })),
        )
            .into_response(),
    }
}

async fn get_configs(State(state): State<HubState>) -> impl IntoResponse {
    let cfg = state.tunnel.config.read().clone();
    let mode = state.tunnel.get_mode().as_str().to_string();
    let tun_enable = state.tunnel.tun_active.load(Ordering::Relaxed) || cfg.tun.enable;
    let tun_mtu = state.tunnel.get_tun_mtu();
    let tun_stack = state.tunnel.get_tun_stack();
    Json(json!({
        "port": cfg.port,
        "socks-port": cfg.socks_port,
        "mixed-port": cfg.mixed_port,
        "allow-lan": cfg.allow_lan,
        "bind-address": cfg.bind_address,
        "mode": mode,
        "log-level": LogHub::global().level().as_str(),
        "ipv6": cfg.ipv6,
        "tun": {
            "enable": tun_enable,
            "device": cfg.tun.device,
            "stack": tun_stack,
            "mtu": tun_mtu,
        }
    }))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case", default)]
struct PatchTunConfigBody {
    mtu: Option<u32>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case", default)]
struct PatchConfigBody {
    mode: Option<String>,
    log_level: Option<String>,
    allow_lan: Option<bool>,
    tun_mtu: Option<u32>,
    tun: Option<PatchTunConfigBody>,
}

async fn patch_configs(
    State(state): State<HubState>,
    Json(body): Json<PatchConfigBody>,
) -> impl IntoResponse {
    if let Some(m) = body.mode {
        state.tunnel.set_mode(TunnelMode::parse(&m));
    }
    if let Some(lvl) = body.log_level {
        let parsed = LogLevel::parse(&lvl);
        LogHub::global().set_level(parsed);
        state.tunnel.config.write().log_level = parsed.as_str().to_string();
    }
    if let Some(lan) = body.allow_lan {
        state.tunnel.config.write().allow_lan = lan;
    }
    if let Some(mtu) = body.tun.and_then(|t| t.mtu).or(body.tun_mtu) {
        state.tunnel.set_tun_mtu(mtu);
    }
    StatusCode::NO_CONTENT
}

async fn put_configs() -> impl IntoResponse {
    StatusCode::NO_CONTENT
}

async fn get_proxies(State(state): State<HubState>) -> impl IntoResponse {
    let map = state.tunnel.all_proxies_json();
    Json(json!({ "proxies": map }))
}

async fn get_proxy_one(
    State(state): State<HubState>,
    Path(raw_name): Path<String>,
) -> impl IntoResponse {
    let name = percent_encoding::percent_decode_str(&raw_name)
        .decode_utf8_lossy()
        .into_owned();
    match state.tunnel.get_proxy(&name) {
        Some(p) => (StatusCode::OK, Json(json!(p.info_json()))).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "message": format!("proxy '{name}' not found") })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct SelectBody {
    name: String,
}

async fn put_proxy_select(
    State(state): State<HubState>,
    Path(raw_name): Path<String>,
    Json(body): Json<SelectBody>,
) -> impl IntoResponse {
    let group_name = percent_encoding::percent_decode_str(&raw_name)
        .decode_utf8_lossy()
        .into_owned();
    let Some(group) = state.tunnel.get_proxy(&group_name) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "message": format!("proxy group '{group_name}' not found") })),
        )
            .into_response();
    };
    match group.select_member(&body.name) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "message": err.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct DelayQuery {
    url: Option<String>,
    timeout: Option<u64>,
}

async fn get_proxy_delay(
    State(state): State<HubState>,
    Path(raw_name): Path<String>,
    Query(q): Query<DelayQuery>,
) -> impl IntoResponse {
    let name = percent_encoding::percent_decode_str(&raw_name)
        .decode_utf8_lossy()
        .into_owned();
    let url = q
        .url
        .unwrap_or_else(|| "http://www.gstatic.com/generate_204".to_string());
    let timeout = q.timeout.unwrap_or(5000);
    match state.tunnel.probe_proxy_delay(&name, &url, timeout).await {
        Ok(delay) => (StatusCode::OK, Json(json!({ "delay": delay }))).into_response(),
        Err(err) => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(json!({ "message": err.to_string() })),
        )
            .into_response(),
    }
}

async fn get_connections(State(state): State<HubState>) -> impl IntoResponse {
    Json(state.tunnel.connections.snapshot())
}

async fn delete_all_connections(State(state): State<HubState>) -> impl IntoResponse {
    state.tunnel.connections.close_all();
    StatusCode::NO_CONTENT
}

async fn delete_one_connection(
    State(state): State<HubState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let _ = state.tunnel.connections.close_one(&id);
    StatusCode::NO_CONTENT
}

#[derive(Serialize)]
struct TrafficTick {
    up: u64,
    down: u64,
}

async fn get_traffic(
    State(state): State<HubState>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let traffic = state.tunnel.connections.traffic.clone();
    if let Ok(ws) = ws {
        return ws.on_upgrade(move |socket| stream_traffic_ws(socket, traffic));
    }

    let (init_up, init_down) = traffic.totals();
    let byte_stream = stream::unfold(
        (traffic, init_up, init_down),
        |(counters, last_up, last_down)| async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let (cur_up, cur_down) = counters.totals();
            let tick = TrafficTick {
                up: cur_up.saturating_sub(last_up),
                down: cur_down.saturating_sub(last_down),
            };
            let mut line = serde_json::to_string(&tick).unwrap_or_else(|_| "{\"up\":0,\"down\":0}".to_string());
            line.push('\n');
            Some((Ok::<Bytes, std::io::Error>(Bytes::from(line)), (counters, cur_up, cur_down)))
        },
    );

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .header(CACHE_CONTROL, HeaderValue::from_static("no-store"))
        .body(Body::from_stream(byte_stream))
        .unwrap()
}

async fn stream_traffic_ws(mut socket: WebSocket, counters: Arc<crate::common::TrafficCounters>) {
    let (mut last_up, mut last_down) = counters.totals();
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    loop {
        interval.tick().await;
        let (cur_up, cur_down) = counters.totals();
        let tick = TrafficTick {
            up: cur_up.saturating_sub(last_up),
            down: cur_down.saturating_sub(last_down),
        };
        last_up = cur_up;
        last_down = cur_down;
        if let Ok(text) = serde_json::to_string(&tick) {
            if socket.send(WsMsg::Text(text.into())).await.is_err() {
                break;
            }
        }
    }
}

async fn get_logs(ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>) -> Response {
    let rx = LogHub::global().subscribe();
    if let Ok(ws) = ws {
        return ws.on_upgrade(move |mut socket| async move {
            let mut rx = rx;
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if let Ok(text) = serde_json::to_string(&ev) {
                            if socket.send(WsMsg::Text(text.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
        });
    }

    let byte_stream = stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let mut line = serde_json::to_string(&ev).unwrap_or_default();
                    line.push('\n');
                    return Some((Ok::<Bytes, std::io::Error>(Bytes::from(line)), rx));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => return None,
            }
        }
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(Body::from_stream(byte_stream))
        .unwrap()
}

async fn get_rules(State(state): State<HubState>) -> impl IntoResponse {
    Json(json!({ "rules": state.tunnel.rules_summary() }))
}

async fn get_proxy_providers(State(state): State<HubState>) -> impl IntoResponse {
    if let Some(hook) = &state.provider_hook {
        return Json(hook.proxy_providers_json());
    }
    Json(json!({ "providers": HashMap::<String, serde_json::Value>::new() }))
}

async fn update_proxy_provider(
    State(state): State<HubState>,
    Path(raw_name): Path<String>,
) -> impl IntoResponse {
    let name = percent_encoding::percent_decode_str(&raw_name)
        .decode_utf8_lossy()
        .into_owned();
    if let Some(hook) = &state.provider_hook {
        if hook.refresh_proxy_provider(&name) {
            return StatusCode::NO_CONTENT.into_response();
        }
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn get_rule_providers(State(state): State<HubState>) -> impl IntoResponse {
    if let Some(hook) = &state.provider_hook {
        return Json(hook.rule_providers_json());
    }
    Json(json!({ "providers": HashMap::<String, serde_json::Value>::new() }))
}

async fn update_rule_provider(
    State(state): State<HubState>,
    Path(raw_name): Path<String>,
) -> impl IntoResponse {
    let name = percent_encoding::percent_decode_str(&raw_name)
        .decode_utf8_lossy()
        .into_owned();
    if let Some(hook) = &state.provider_hook {
        if hook.refresh_rule_provider(&name) {
            return StatusCode::NO_CONTENT.into_response();
        }
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn flush_dns_cache(State(state): State<HubState>) -> impl IntoResponse {
    state.tunnel.dns.flush_cache();
    StatusCode::NO_CONTENT
}

async fn flush_fakeip_cache(State(state): State<HubState>) -> impl IntoResponse {
    state.tunnel.dns.fakeip.flush();
    StatusCode::NO_CONTENT
}

async fn get_dns_records(State(state): State<HubState>) -> Response {
    let snap = state.tunnel.dns.records_snapshot();
    let mut resp = Json(snap).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn clear_dns_records(State(state): State<HubState>) -> impl IntoResponse {
    state.tunnel.dns.clear_records();
    StatusCode::NO_CONTENT
}

#[derive(Deserialize)]
struct DialFeedbackQuery {
    since: Option<String>,
    signals: Option<String>,
}

async fn get_dial_feedback(Query(q): Query<DialFeedbackQuery>) -> Response {
    let since = match q.since.as_deref() {
        None | Some("") => 0u64,
        Some(raw) => match raw.parse::<u64>() {
            Ok(v) => v,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "message": "invalid since sequence" })),
                )
                    .into_response();
            }
        },
    };
    let detailed = q.signals.as_deref() == Some("1");
    let snap = DialFeedbackStore::global().snapshot_since(since, detailed);
    let mut resp = Json(snap).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}
