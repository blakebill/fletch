use crate::cli::FLETCH_VERSION;
use crate::feedback::DialFeedbackStore;
use crate::log_store::{LogHub, LogLevel};
use crate::tunnel::{Tunnel, TunnelMode};
use anyhow::Result;
use axum::{
    body::Body,
    extract::{
        ws::{rejection::WebSocketUpgradeRejection, Message as WsMsg, WebSocket, WebSocketUpgrade},
        Path, Query, Request, State,
    },
    http::{header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, ORIGIN}, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use bytes::Bytes;
use futures_util::stream;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, net::SocketAddr, path::PathBuf, sync::{atomic::Ordering, Arc}, time::Duration};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tower_http::{cors::{Any, CorsLayer}, services::ServeDir};

#[async_trait::async_trait]
pub trait ProviderControllerHook: Send + Sync {
    fn proxy_providers_json(&self) -> serde_json::Value;
    fn rule_providers_json(&self) -> serde_json::Value;
    async fn refresh_proxy_provider(&self, name: &str) -> Option<anyhow::Result<usize>>;
    async fn refresh_rule_provider(&self, name: &str) -> Option<anyhow::Result<usize>>;
    async fn reload_providers(&self, _cfg: &crate::config::RawConfig) {}
}

#[derive(Clone)]
pub struct HubState {
    pub tunnel: Arc<Tunnel>,
    pub secret: String,
    pub provider_hook: Option<Arc<dyn ProviderControllerHook>>,
    pub shutdown: CancellationToken,
}

fn json_err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "message": msg.into() }))).into_response()
}
fn json_no_store<T: Serialize>(v: T) -> Response {
    let mut r = Json(v).into_response();
    r.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}
fn ndjson_response<S: futures_util::Stream<Item = std::result::Result<Bytes, std::io::Error>> + Send + 'static>(
    s: S, no_store: bool,
) -> Response {
    let mut b = Response::builder().status(StatusCode::OK).header(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if no_store { b = b.header(CACHE_CONTROL, HeaderValue::from_static("no-store")); }
    b.body(Body::from_stream(s)).unwrap()
}

pub async fn start_controller(
    listen: &str, secret: String, external_ui: Option<PathBuf>, tunnel: Arc<Tunnel>,
    provider_hook: Option<Arc<dyn ProviderControllerHook>>, shutdown: CancellationToken,
) -> Result<SocketAddr> {
    let addr: SocketAddr = listen.parse()
        .map_err(|e| anyhow::anyhow!("External controller listen error: invalid address '{listen}': {e}"))?;
    let listener = TcpListener::bind(addr).await
        .map_err(|e| anyhow::anyhow!("External controller listen error: bind {addr}: {e}"))?;
    let local = listener.local_addr()?;

    let state = HubState { tunnel, secret, provider_hook, shutdown: shutdown.clone() };
    let mut app = Router::new()
        .route("/", get(|| async { Json(json!({ "hello": "fletch" })) }))
        .route("/version", get(|| async { Json(json!({ "fletch": true, "meta": true, "version": FLETCH_VERSION })) }))
        .route("/configs", get(get_configs).patch(patch_configs).put(put_configs))
        .route("/proxies", get(|State(s): State<HubState>| async move { Json(json!({ "proxies": s.tunnel.all_proxies_json() })) }))
        .route("/proxies/{name}", get(get_proxy_one).put(put_proxy_select))
        .route("/proxies/{name}/delay", get(get_proxy_delay))
        .route("/group/{name}/delay", get(get_group_delay))
        .route("/connections", get(|State(s): State<HubState>| async move { Json(s.tunnel.connections.snapshot()) })
            .delete(|State(s): State<HubState>| async move { s.tunnel.connections.close_all(); StatusCode::NO_CONTENT }))
        .route("/connections/{id}", delete(|State(s): State<HubState>, Path(id): Path<String>| async move {
            let _ = s.tunnel.connections.close_one(&id); StatusCode::NO_CONTENT
        }))
        .route("/traffic", get(get_traffic))
        .route("/logs", get(get_logs))
        .route("/rules", get(|State(s): State<HubState>| async move { Json(json!({ "rules": s.tunnel.rules_summary() })) }))
        .route("/providers/proxies", get(get_proxy_providers))
        .route("/providers/proxies/{name}", put(update_proxy_provider))
        .route("/providers/rules", get(get_rule_providers))
        .route("/providers/rules/{name}", put(update_rule_provider))
        .route("/cache/dns/flush", post(|State(s): State<HubState>| async move { s.tunnel.dns.flush_cache(); StatusCode::NO_CONTENT }))
        .route("/cache/fakeip/flush", post(|State(s): State<HubState>| async move { s.tunnel.dns.fakeip.flush(); StatusCode::NO_CONTENT }))
        .route("/fletch/info", get(fletch_info_handler))
        .route("/fletch/dns/records", get(|State(s): State<HubState>| async move { json_no_store(s.tunnel.dns.records_snapshot()) })
            .delete(|State(s): State<HubState>| async move { s.tunnel.dns.clear_records(); StatusCode::NO_CONTENT }))
        .route("/fletch/geodata/compile", post(|State(s): State<HubState>| async move {
            let g = s.tunnel.geo.clone(); run_geo_blocking("compile", move || g.compile_and_activate_fgd(None)).await
        }))
        .route("/fletch/geodata/reload", post(|State(s): State<HubState>| async move {
            let g = s.tunnel.geo.clone(); run_geo_blocking("reload", move || g.reload_staged_or_active_fgd()).await
        }))
        .route("/fletch/dial-feedback", get(get_dial_feedback))
        .route("/dart/dial-feedback", get(get_dial_feedback))
        .route_layer(middleware::from_fn_with_state(state.clone(), auth_middleware))
        .with_state(state);

    if let Some(ui_dir) = external_ui.filter(|d| d.is_dir()) { app = app.nest_service("/ui", ServeDir::new(ui_dir)); }
    let cors = CorsLayer::new().allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::PATCH, Method::DELETE, Method::OPTIONS])
        .allow_headers(Any);
    let app = app.layer(cors);
    crate::flog_event!(LogLevel::Info, "api", "api_ready", "Controller API listening at {local}");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).with_graceful_shutdown(async move { shutdown.cancelled().await; }).await;
    });
    Ok(local)
}

fn secret_matches_constant_time(cand: &str, expected: &str) -> bool {
    let (a, b) = (Sha256::digest(cand.as_bytes()), Sha256::digest(expected.as_bytes()));
    std::hint::black_box(a.iter().zip(b.iter()).fold(0u8, |acc, (&x, &y)| acc | (x ^ y))) == 0
}

fn is_allowed_unauthenticated_origin(origin: &str) -> bool {
    let Ok(p) = url::Url::parse(origin.trim()) else { return false };
    let sc = p.scheme();
    if sc.eq_ignore_ascii_case("tauri") || sc.eq_ignore_ascii_case("app") || sc.eq_ignore_ascii_case("chrome-extension") {
        return true;
    }
    if !sc.eq_ignore_ascii_case("http") && !sc.eq_ignore_ascii_case("https") { return false; }
    let Some(h) = p.host_str() else { return false };
    let bare = h.trim_start_matches('[').trim_end_matches(']');
    bare.eq_ignore_ascii_case("localhost") || bare == "127.0.0.1" || bare == "::1"
}

async fn reject_auth(req: Request, status: StatusCode, msg: &str) -> Response {
    let _ = http_body_util::BodyExt::collect(http_body_util::Limited::new(req.into_body(), 4096)).await;
    json_err(status, msg)
}

async fn auth_middleware(State(state): State<HubState>, req: Request, next: Next) -> Response {
    let path = req.uri().path();
    if req.method() == Method::OPTIONS || path == "/" || path == "/ui" || path.starts_with("/ui/") {
        return next.run(req).await;
    }
    if state.secret.is_empty() {
        if let Some(orig) = req.headers().get(ORIGIN) {
            if !orig.to_str().is_ok_and(is_allowed_unauthenticated_origin) {
                return reject_auth(req, StatusCode::FORBIDDEN, "Forbidden cross-origin request without controller secret").await;
            }
        }
        return next.run(req).await;
    }
    let bearer_ok = req.headers().get(AUTHORIZATION).and_then(|h| h.to_str().ok()).and_then(|s| {
        let t = s.trim();
        (t.len() >= 7 && t[..7].eq_ignore_ascii_case("bearer ")).then(|| t[7..].trim())
    }).is_some_and(|tok| secret_matches_constant_time(tok, &state.secret));
    let query_ok = !bearer_ok && req.uri().query().is_some_and(|q| {
        q.split('&').any(|kv| kv.split_once('=').filter(|(k, _)| *k == "token").is_some_and(|(_, v)| {
            secret_matches_constant_time(&percent_encoding::percent_decode_str(v).decode_utf8_lossy(), &state.secret)
        }))
    });
    if !bearer_ok && !query_ok { return reject_auth(req, StatusCode::UNAUTHORIZED, "Unauthorized").await; }
    next.run(req).await
}

async fn fletch_info_handler(State(s): State<HubState>) -> impl IntoResponse {
    let (geodata_backend, fgd_geosite, fgd_geoip) = s.tunnel.geo.backend_info();
    let (fgd_has_asn, fgd_asn_ranges) = s.tunnel.geo.backend_asn_info();
    Json(json!({
        "engine": "fletch", "version": FLETCH_VERSION, "smart": true,
        "smartModes": ["balanced", "latency", "stable"],
        "tun": true, "tunActive": s.tunnel.tun_active.load(Ordering::Relaxed),
        "tunMtu": s.tunnel.get_tun_mtu(), "tunStack": s.tunnel.get_tun_stack(),
        "mrs": true, "fgd": true, "geodataBackend": geodata_backend,
        "fgdGeositeCategories": fgd_geosite, "fgdGeoipCategories": fgd_geoip,
        "fgdHasAsn": fgd_has_asn, "fgdAsnRanges": fgd_asn_ranges
    }))
}

async fn run_geo_blocking<T: Serialize + Send + 'static>(
    label: &str, f: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> Response {
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(json!(v))).into_response(),
        Ok(Err(e)) => json_err(StatusCode::BAD_REQUEST, format!("{e:#}")),
        Err(je) => json_err(StatusCode::INTERNAL_SERVER_ERROR, format!("geodata {label} task failed: {je}")),
    }
}

async fn get_configs(State(s): State<HubState>) -> impl IntoResponse {
    let cfg = s.tunnel.config.read().clone();
    Json(json!({
        "port": cfg.port, "socks-port": cfg.socks_port, "mixed-port": cfg.mixed_port,
        "allow-lan": cfg.allow_lan, "bind-address": cfg.bind_address,
        "mode": s.tunnel.get_mode().as_str(), "log-level": LogHub::global().level().as_str(), "ipv6": cfg.ipv6,
        "tun": {
            "enable": s.tunnel.tun_active.load(Ordering::Relaxed) || cfg.tun.enable,
            "device": cfg.tun.device, "stack": s.tunnel.get_tun_stack(), "mtu": s.tunnel.get_tun_mtu(),
        }
    }))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case", default)]
struct PatchTunConfigBody { mtu: Option<u32> }

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case", default)]
struct PatchConfigBody {
    mode: Option<String>, log_level: Option<String>, allow_lan: Option<bool>,
    bind_address: Option<String>, tun_mtu: Option<u32>, tun: Option<PatchTunConfigBody>,
    keep_alive_idle: Option<u64>, keep_alive_interval: Option<u64>,
}

async fn patch_configs(State(s): State<HubState>, Json(body): Json<PatchConfigBody>) -> Response {
    if let Some(m) = body.mode { s.tunnel.set_mode(TunnelMode::parse(&m)); }
    if let Some(lvl) = body.log_level {
        let p = LogLevel::parse(&lvl);
        LogHub::global().set_level(p);
        s.tunnel.config.write().log_level = p.as_str().into();
    }
    if body.keep_alive_idle.is_some() || body.keep_alive_interval.is_some() {
        let mut c = s.tunnel.config.write();
        if let Some(v) = body.keep_alive_idle { c.keep_alive_idle = v; }
        if let Some(v) = body.keep_alive_interval { c.keep_alive_interval = v; }
        crate::common::stream::set_tcp_keepalive_config(c.keep_alive_idle, c.keep_alive_interval);
    }
    let prev_bind = { let c = s.tunnel.config.read(); (c.allow_lan, c.bind_address.clone()) };
    let mut rebind = false;
    if let Some(lan) = body.allow_lan {
        let mut c = s.tunnel.config.write();
        if c.allow_lan != lan { c.allow_lan = lan; rebind = true; }
    }
    if let Some(bind) = body.bind_address {
        let mut c = s.tunnel.config.write();
        if c.bind_address != bind { c.bind_address = bind; rebind = true; }
    }
    if let Some(mtu) = body.tun.and_then(|t| t.mtu).or(body.tun_mtu) { s.tunnel.set_tun_mtu(mtu); }
    if rebind {
        if let Err(e) = s.tunnel.apply_inbound_rebind().await {
            { let mut c = s.tunnel.config.write(); (c.allow_lan, c.bind_address) = prev_bind; }
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to rebind inbound listeners: {e:#}"));
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PutConfigBody { path: Option<String>, payload: Option<String> }

async fn put_configs(State(s): State<HubState>, body_bytes: Bytes) -> Response {
    let body: PutConfigBody = if body_bytes.is_empty() { PutConfigBody::default() } else {
        match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, format!("Invalid PUT /configs body: {e}")),
        }
    };
    let parsed = if let Some(p) = body.payload.as_deref().filter(|x| !x.trim().is_empty()) {
        crate::config::parse_and_validate_yaml(p)
    } else if let Some(p) = body.path.as_deref().filter(|x| !x.trim().is_empty()) {
        crate::config::load_config_from_file(std::path::Path::new(p.trim()))
    } else if let Some(saved) = s.tunnel.config_path() {
        crate::config::load_config_from_file(&saved)
    } else { return StatusCode::NO_CONTENT.into_response() };
    let cfg = match parsed {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, format!("Config reload parse failed: {e:#}")),
    };
    if let Err(e) = s.tunnel.reload_config(cfg.clone()).await {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, format!("Config reload failed: {e:#}"));
    }
    if let Some(h) = &s.provider_hook { h.reload_providers(&cfg).await; }
    StatusCode::NO_CONTENT.into_response()
}

async fn get_proxy_one(State(s): State<HubState>, Path(name): Path<String>) -> Response {
    match s.tunnel.get_proxy(&name) {
        Some(p) => (StatusCode::OK, Json(json!(p.info_json()))).into_response(),
        None => json_err(StatusCode::NOT_FOUND, format!("proxy '{name}' not found")),
    }
}

#[derive(Deserialize)]
struct SelectBody { name: String }

async fn put_proxy_select(State(s): State<HubState>, Path(name): Path<String>, Json(body): Json<SelectBody>) -> Response {
    let Some(g) = s.tunnel.get_proxy(&name) else { return json_err(StatusCode::NOT_FOUND, format!("proxy group '{name}' not found")); };
    match g.select_member(&body.name) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct DelayQuery { url: Option<String>, timeout: Option<u64> }

async fn get_proxy_delay(State(s): State<HubState>, Path(name): Path<String>, Query(q): Query<DelayQuery>) -> Response {
    let url = q.url.unwrap_or_else(|| "http://www.gstatic.com/generate_204".into());
    match s.tunnel.probe_proxy_delay(&name, &url, q.timeout.unwrap_or(5000)).await {
        Ok(delay) => (StatusCode::OK, Json(json!({ "delay": delay }))).into_response(),
        Err(e) => json_err(StatusCode::GATEWAY_TIMEOUT, e.to_string()),
    }
}

async fn get_group_delay(State(s): State<HubState>, Path(name): Path<String>, Query(q): Query<DelayQuery>) -> Response {
    let Some(g) = s.tunnel.get_proxy(&name) else { return json_err(StatusCode::NOT_FOUND, format!("proxy group '{name}' not found")); };
    let Some(members) = g.members() else { return json_err(StatusCode::BAD_REQUEST, format!("'{name}' is not a proxy group")); };
    let (url, timeout) = (q.url.unwrap_or_else(|| "http://www.gstatic.com/generate_204".into()), q.timeout.unwrap_or(5000));
    let hs: Vec<_> = members.into_iter().map(|m| {
        let (t, u) = (s.tunnel.clone(), url.clone());
        tokio::spawn(async move { let r = t.probe_proxy_delay(&m, &u, timeout).await; (m, r) })
    }).collect();
    let mut delays = HashMap::new();
    for h in hs { if let Ok((m, Ok(d))) = h.await { delays.insert(m, d); } }
    if delays.is_empty() { json_err(StatusCode::GATEWAY_TIMEOUT, "all proxies in group timed out") }
    else { (StatusCode::OK, Json(json!(delays))).into_response() }
}

#[derive(Serialize)]
struct TrafficTick { up: u64, down: u64 }

async fn get_traffic(State(s): State<HubState>, ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>) -> Response {
    let (traffic, sd) = (s.tunnel.connections.traffic.clone(), s.shutdown.clone());
    if let Ok(ws) = ws { return ws.on_upgrade(move |sock| stream_traffic_ws(sock, traffic, sd)); }
    let (iu, id) = traffic.totals();
    let bs = stream::unfold((traffic, sd, iu, id), |(c, sd, lu, ld)| async move {
        tokio::select! { _ = sd.cancelled() => return None, _ = tokio::time::sleep(Duration::from_secs(1)) => {} }
        let (cu, cd) = c.totals();
        let mut line = serde_json::to_string(&TrafficTick { up: cu.saturating_sub(lu), down: cd.saturating_sub(ld) })
            .unwrap_or_else(|_| "{\"up\":0,\"down\":0}".into());
        line.push('\n');
        Some((Ok::<Bytes, std::io::Error>(Bytes::from(line)), (c, sd, cu, cd)))
    });
    ndjson_response(bs, true)
}

async fn stream_traffic_ws(mut sock: WebSocket, counters: Arc<crate::common::TrafficCounters>, sd: CancellationToken) {
    let ((mut lu, mut ld), mut iv) = (counters.totals(), tokio::time::interval(Duration::from_secs(1)));
    loop {
        tokio::select! {
            _ = sd.cancelled() => break,
            msg = sock.recv() => if matches!(msg, None | Some(Ok(WsMsg::Close(_))) | Some(Err(_))) { break; },
            _ = iv.tick() => {
                let (cu, cd) = counters.totals();
                let tick = TrafficTick { up: cu.saturating_sub(lu), down: cd.saturating_sub(ld) };
                (lu, ld) = (cu, cd);
                if let Ok(t) = serde_json::to_string(&tick) { if sock.send(WsMsg::Text(t.into())).await.is_err() { break; } }
            }
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct LogsQuery { level: Option<String> }

fn log_passes(lvl: &str, filter: Option<LogLevel>) -> bool {
    filter.is_none_or(|max| max != LogLevel::Silent && LogLevel::parse(lvl) <= max)
}

async fn get_logs(State(s): State<HubState>, Query(q): Query<LogsQuery>, ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>) -> Response {
    let filter = q.level.as_deref().map(str::trim).filter(|x| !x.is_empty()).map(LogLevel::parse);
    let (mut rx, sd) = (LogHub::global().subscribe(), s.shutdown.clone());
    if let Ok(ws) = ws {
        return ws.on_upgrade(move |mut sock| async move {
            loop {
                tokio::select! {
                    _ = sd.cancelled() => break,
                    msg = sock.recv() => if matches!(msg, None | Some(Ok(WsMsg::Close(_))) | Some(Err(_))) { break; },
                    res = rx.recv() => match res {
                        Ok(ev) if log_passes(&ev.level, filter) => if let Ok(t) = serde_json::to_string(&ev) {
                            if sock.send(WsMsg::Text(t.into())).await.is_err() { break; }
                        },
                        Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(_) => break,
                    }
                }
            }
        });
    }
    let bs = stream::unfold((rx, sd, filter), |(mut rx, sd, filter)| async move {
        loop {
            let res = tokio::select! { _ = sd.cancelled() => return None, r = rx.recv() => r };
            match res {
                Ok(ev) if log_passes(&ev.level, filter) => {
                    let mut line = serde_json::to_string(&ev).unwrap_or_default();
                    line.push('\n');
                    return Some((Ok::<Bytes, std::io::Error>(Bytes::from(line)), (rx, sd, filter)));
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(_) => return None,
            }
        }
    });
    ndjson_response(bs, false)
}

fn empty_providers() -> Json<serde_json::Value> { Json(json!({ "providers": HashMap::<String, serde_json::Value>::new() })) }
fn refresh_resp(res: Option<anyhow::Result<usize>>) -> Response {
    match res {
        Some(Ok(_)) => StatusCode::NO_CONTENT.into_response(),
        Some(Err(e)) => json_err(StatusCode::BAD_GATEWAY, format!("{e:#}")),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn get_proxy_providers(State(s): State<HubState>) -> impl IntoResponse {
    s.provider_hook.as_ref().map(|h| Json(h.proxy_providers_json())).unwrap_or_else(empty_providers)
}
async fn update_proxy_provider(State(s): State<HubState>, Path(name): Path<String>) -> Response {
    match &s.provider_hook { Some(h) => refresh_resp(h.refresh_proxy_provider(&name).await), None => StatusCode::NOT_FOUND.into_response() }
}
async fn get_rule_providers(State(s): State<HubState>) -> impl IntoResponse {
    s.provider_hook.as_ref().map(|h| Json(h.rule_providers_json())).unwrap_or_else(empty_providers)
}
async fn update_rule_provider(State(s): State<HubState>, Path(name): Path<String>) -> Response {
    match &s.provider_hook { Some(h) => refresh_resp(h.refresh_rule_provider(&name).await), None => StatusCode::NOT_FOUND.into_response() }
}

#[derive(Deserialize)]
struct DialFeedbackQuery { since: Option<String>, signals: Option<String> }

async fn get_dial_feedback(Query(q): Query<DialFeedbackQuery>) -> Response {
    let since = match q.since.as_deref() {
        None | Some("") => 0u64,
        Some(raw) => match raw.parse::<u64>() { Ok(v) => v, Err(_) => return json_err(StatusCode::BAD_REQUEST, "invalid since sequence") },
    };
    json_no_store(DialFeedbackStore::global().snapshot_since(since, q.signals.as_deref() == Some("1")))
}
