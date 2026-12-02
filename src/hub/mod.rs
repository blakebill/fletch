use crate::cli::FLETCH_VERSION;
use crate::feedback::DialFeedbackStore;
use crate::log_store::{LogHub, LogLevel};
use crate::tunnel::{Tunnel, TunnelMode};
use anyhow::Result;
use axum::body::Body;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{Message as WsMsg, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, Request, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, ORIGIN};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use bytes::Bytes;
use futures_util::stream;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::ServeDir;

#[async_trait::async_trait]
pub trait ProviderControllerHook: Send + Sync {
    fn proxy_providers_json(&self) -> serde_json::Value;
    fn rule_providers_json(&self) -> serde_json::Value;
    async fn refresh_proxy_provider(&self, name: &str) -> Option<anyhow::Result<usize>>;
    async fn refresh_rule_provider(&self, name: &str) -> Option<anyhow::Result<usize>>;
}

#[derive(Clone)]
pub struct HubState {
    pub tunnel: Arc<Tunnel>,
    pub secret: String,
    pub provider_hook: Option<Arc<dyn ProviderControllerHook>>,
    pub shutdown: CancellationToken,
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
        shutdown: shutdown.clone(),
    };

    let api = Router::new()
        .route("/", get(root_handler))
        .route("/version", get(version_handler))
        .route("/configs", get(get_configs).patch(patch_configs).put(put_configs))
        .route("/proxies", get(get_proxies))
        .route("/proxies/{name}", get(get_proxy_one).put(put_proxy_select))
        .route("/proxies/{name}/delay", get(get_proxy_delay))
        .route("/group/{name}/delay", get(get_group_delay))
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

fn secret_matches_constant_time(candidate: &str, expected: &str) -> bool {
    let a = Sha256::digest(candidate.as_bytes());
    let b = Sha256::digest(expected.as_bytes());
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn is_allowed_unauthenticated_origin(origin: &str) -> bool {
    let Ok(parsed) = url::Url::parse(origin.trim()) else {
        return false;
    };
    let scheme = parsed.scheme();
    if scheme.eq_ignore_ascii_case("tauri")
        || scheme.eq_ignore_ascii_case("app")
        || scheme.eq_ignore_ascii_case("chrome-extension")
    {
        return true;
    }
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare.eq_ignore_ascii_case("localhost") || bare == "127.0.0.1" || bare == "::1"
}

async fn auth_middleware(State(state): State<HubState>, req: Request, next: Next) -> Response {
    if req.method() == Method::OPTIONS {
        return next.run(req).await;
    }
    let path = req.uri().path();
    if path == "/" || path == "/ui" || path.starts_with("/ui/") {
        return next.run(req).await;
    }

    if state.secret.is_empty() {
        // Block cross-origin browser requests from non-localhost origins when no secret is configured.
        if let Some(origin_val) = req.headers().get(ORIGIN) {
            let allowed = origin_val
                .to_str()
                .map(is_allowed_unauthenticated_origin)
                .unwrap_or(false);
            if !allowed {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "message": "Forbidden cross-origin request without controller secret" })),
                )
                    .into_response();
            }
        }
        return next.run(req).await;
    }

    // Check case-insensitive `Bearer <token>` header or percent-decoded `?token=...` query param
    let bearer_ok = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| {
            let trimmed = s.trim();
            if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
                Some(trimmed[7..].trim())
            } else {
                None
            }
        })
        .map(|tok| secret_matches_constant_time(tok, &state.secret))
        .unwrap_or(false);

    let query_ok = !bearer_ok
        && req
            .uri()
            .query()
            .map(|q| {
                q.split('&').any(|kv| {
                    let Some((k, v)) = kv.split_once('=') else {
                        return false;
                    };
                    if k != "token" {
                        return false;
                    }
                    let decoded = percent_encoding::percent_decode_str(v).decode_utf8_lossy();
                    secret_matches_constant_time(&decoded, &state.secret)
                })
            })
            .unwrap_or(false);

    if !bearer_ok && !query_ok {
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
    bind_address: Option<String>,
    tun_mtu: Option<u32>,
    tun: Option<PatchTunConfigBody>,
}

async fn patch_configs(
    State(state): State<HubState>,
    Json(body): Json<PatchConfigBody>,
) -> Response {
    if let Some(m) = body.mode {
        state.tunnel.set_mode(TunnelMode::parse(&m));
    }
    if let Some(lvl) = body.log_level {
        let parsed = LogLevel::parse(&lvl);
        LogHub::global().set_level(parsed);
        state.tunnel.config.write().log_level = parsed.as_str().to_string();
    }
    let mut need_rebind = false;
    if let Some(lan) = body.allow_lan {
        let mut cfg = state.tunnel.config.write();
        if cfg.allow_lan != lan {
            cfg.allow_lan = lan;
            need_rebind = true;
        }
    }
    if let Some(bind) = body.bind_address {
        let mut cfg = state.tunnel.config.write();
        if cfg.bind_address != bind {
            cfg.bind_address = bind;
            need_rebind = true;
        }
    }
    if let Some(mtu) = body.tun.and_then(|t| t.mtu).or(body.tun_mtu) {
        state.tunnel.set_tun_mtu(mtu);
    }
    if need_rebind {
        if let Err(err) = state.tunnel.apply_inbound_rebind().await {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "message": format!("Failed to rebind inbound listeners: {err:#}") })),
            )
                .into_response();
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PutConfigBody {
    path: Option<String>,
    payload: Option<String>,
}

async fn put_configs(State(state): State<HubState>, body_bytes: Bytes) -> Response {
    let body: PutConfigBody = if body_bytes.is_empty() {
        PutConfigBody::default()
    } else {
        match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "message": format!("Invalid PUT /configs body: {err}") })),
                )
                    .into_response();
            }
        }
    };

    let parsed_cfg = if let Some(payload) = body.payload.as_deref().filter(|s| !s.trim().is_empty()) {
        crate::config::parse_and_validate_yaml(payload)
    } else if let Some(path_str) = body.path.as_deref().filter(|s| !s.trim().is_empty()) {
        crate::config::load_config_from_file(std::path::Path::new(path_str.trim()))
    } else if let Some(saved_path) = state.tunnel.config_path() {
        crate::config::load_config_from_file(&saved_path)
    } else {
        return StatusCode::NO_CONTENT.into_response();
    };

    let cfg = match parsed_cfg {
        Ok(c) => c,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "message": format!("Config reload parse failed: {err:#}") })),
            )
                .into_response();
        }
    };

    if let Err(err) = state.tunnel.reload_config(cfg).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "message": format!("Config reload failed: {err:#}") })),
        )
            .into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn get_proxies(State(state): State<HubState>) -> impl IntoResponse {
    let map = state.tunnel.all_proxies_json();
    Json(json!({ "proxies": map }))
}

async fn get_proxy_one(
    State(state): State<HubState>,
    Path(name): Path<String>,
) -> impl IntoResponse {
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
    Path(group_name): Path<String>,
    Json(body): Json<SelectBody>,
) -> impl IntoResponse {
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
    Path(name): Path<String>,
    Query(q): Query<DelayQuery>,
) -> impl IntoResponse {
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

async fn get_group_delay(
    State(state): State<HubState>,
    Path(group_name): Path<String>,
    Query(q): Query<DelayQuery>,
) -> Response {
    let Some(group) = state.tunnel.get_proxy(&group_name) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "message": format!("proxy group '{group_name}' not found") })),
        )
            .into_response();
    };
    let Some(members) = group.members() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "message": format!("'{group_name}' is not a proxy group") })),
        )
            .into_response();
    };
    let url = q
        .url
        .unwrap_or_else(|| "http://www.gstatic.com/generate_204".to_string());
    let timeout = q.timeout.unwrap_or(5000);

    let mut handles = Vec::with_capacity(members.len());
    for member in members {
        let tunnel = state.tunnel.clone();
        let url_c = url.clone();
        handles.push(tokio::spawn(async move {
            let res = tunnel.probe_proxy_delay(&member, &url_c, timeout).await;
            (member, res)
        }));
    }
    let mut delays = HashMap::new();
    for h in handles {
        if let Ok((member, Ok(delay))) = h.await {
            delays.insert(member, delay);
        }
    }
    if delays.is_empty() {
        return (
            StatusCode::GATEWAY_TIMEOUT,
            Json(json!({ "message": "all proxies in group timed out" })),
        )
            .into_response();
    }
    (StatusCode::OK, Json(json!(delays))).into_response()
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
    let shutdown = state.shutdown.clone();
    if let Ok(ws) = ws {
        return ws.on_upgrade(move |socket| stream_traffic_ws(socket, traffic, shutdown));
    }

    let (init_up, init_down) = traffic.totals();
    let byte_stream = stream::unfold(
        (traffic, shutdown, init_up, init_down),
        |(counters, sd, last_up, last_down)| async move {
            tokio::select! {
                _ = sd.cancelled() => return None,
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
            let (cur_up, cur_down) = counters.totals();
            let tick = TrafficTick {
                up: cur_up.saturating_sub(last_up),
                down: cur_down.saturating_sub(last_down),
            };
            let mut line = serde_json::to_string(&tick).unwrap_or_else(|_| "{\"up\":0,\"down\":0}".to_string());
            line.push('\n');
            Some((
                Ok::<Bytes, std::io::Error>(Bytes::from(line)),
                (counters, sd, cur_up, cur_down),
            ))
        },
    );

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .header(CACHE_CONTROL, HeaderValue::from_static("no-store"))
        .body(Body::from_stream(byte_stream))
        .unwrap()
}

async fn stream_traffic_ws(
    mut socket: WebSocket,
    counters: Arc<crate::common::TrafficCounters>,
    shutdown: CancellationToken,
) {
    let (mut last_up, mut last_down) = counters.totals();
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            msg = socket.recv() => {
                match msg {
                    None | Some(Ok(WsMsg::Close(_))) | Some(Err(_)) => break,
                    Some(Ok(_)) => continue,
                }
            }
            _ = interval.tick() => {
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
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct LogsQuery {
    level: Option<String>,
}

fn log_event_passes_filter(ev_level: &str, filter: Option<LogLevel>) -> bool {
    let Some(max_lvl) = filter else {
        return true;
    };
    if max_lvl == LogLevel::Silent {
        return false;
    }
    LogLevel::parse(ev_level) <= max_lvl
}

async fn get_logs(
    State(state): State<HubState>,
    Query(q): Query<LogsQuery>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let level_filter = q
        .level
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(LogLevel::parse);
    let rx = LogHub::global().subscribe();
    let shutdown = state.shutdown.clone();
    if let Ok(ws) = ws {
        return ws.on_upgrade(move |mut socket| async move {
            let mut rx = rx;
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    msg = socket.recv() => {
                        match msg {
                            None | Some(Ok(WsMsg::Close(_))) | Some(Err(_)) => break,
                            Some(Ok(_)) => continue,
                        }
                    }
                    res = rx.recv() => {
                        match res {
                            Ok(ev) => {
                                if !log_event_passes_filter(&ev.level, level_filter) {
                                    continue;
                                }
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
                }
            }
        });
    }

    let byte_stream = stream::unfold((rx, shutdown, level_filter), |(mut rx, sd, filter)| async move {
        loop {
            let res = tokio::select! {
                _ = sd.cancelled() => return None,
                r = rx.recv() => r,
            };
            match res {
                Ok(ev) => {
                    if !log_event_passes_filter(&ev.level, filter) {
                        continue;
                    }
                    let mut line = serde_json::to_string(&ev).unwrap_or_default();
                    line.push('\n');
                    return Some((Ok::<Bytes, std::io::Error>(Bytes::from(line)), (rx, sd, filter)));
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
    Path(name): Path<String>,
) -> impl IntoResponse {
    if let Some(hook) = &state.provider_hook {
        match hook.refresh_proxy_provider(&name).await {
            Some(Ok(_)) => return StatusCode::NO_CONTENT.into_response(),
            Some(Err(err)) => {
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({ "message": format!("{err:#}") })),
                )
                    .into_response();
            }
            None => return StatusCode::NOT_FOUND.into_response(),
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
    Path(name): Path<String>,
) -> impl IntoResponse {
    if let Some(hook) = &state.provider_hook {
        match hook.refresh_rule_provider(&name).await {
            Some(Ok(_)) => return StatusCode::NO_CONTENT.into_response(),
            Some(Err(err)) => {
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({ "message": format!("{err:#}") })),
                )
                    .into_response();
            }
            None => return StatusCode::NOT_FOUND.into_response(),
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
