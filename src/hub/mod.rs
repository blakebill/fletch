use crate::{
    cli::FLETCH_VERSION,
    config::{
        load_config_from_file_with_report, parse_and_validate_yaml_with_report,
        parse_listen_socket_addr, ValidationOptions,
    },
    feedback::DialFeedbackStore,
    log_store::{LogHub, LogLevel},
    transport::halo::HaloTelemetry,
    tunnel::{DelayProbeError, Tunnel, TunnelMode},
};
use axum::{
    body::Body,
    extract::{
        ws::{rejection::WebSocketUpgradeRejection, Message as WsMsg, WebSocketUpgrade},
        Path, Query, Request, State,
    },
    http::{
        header::{HeaderName, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HOST, ORIGIN},
        HeaderValue, Method, StatusCode as SC,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{atomic::Ordering, Arc},
    time::Duration,
};
use {
    anyhow::Result,
    bytes::Bytes,
    futures_util::{stream, StreamExt},
    http_body_util::{BodyExt, Limited},
    serde::{Deserialize, Serialize},
    serde_json::json,
};
use {
    tokio::net::TcpListener,
    tokio_util::sync::CancellationToken,
    tower_http::{
        cors::{Any, CorsLayer},
        services::ServeDir,
    },
};
const DELAY_URL: &str = "http://www.gstatic.com/generate_204";
const NC: SC = SC::NO_CONTENT;
type S = State<HubState>;
type P = Path<String>;
type WsOpt = Result<WebSocketUpgrade, WebSocketUpgradeRejection>;
pub type StagedProviders = (
    Arc<dyn crate::proxy::group::DynamicProviderLookup>,
    Arc<dyn crate::rules::RuleSetLookup>,
);
#[async_trait::async_trait]
pub trait ProviderControllerHook: Send + Sync {
    fn proxy_providers_json(&self) -> serde_json::Value;
    fn rule_providers_json(&self) -> serde_json::Value;
    async fn refresh_proxy_provider(&self, name: &str) -> Option<anyhow::Result<usize>>;
    async fn refresh_rule_provider(&self, name: &str) -> Option<anyhow::Result<usize>>;
    async fn reload_providers(&self, _cfg: &crate::config::RawConfig) {}
    async fn prepare_reload_providers(
        &self,
        _cfg: &crate::config::RawConfig,
    ) -> Option<(StagedProviders, Box<dyn std::any::Any + Send + Sync>)> {
        None
    }
    async fn commit_prepared_reload(&self, _staged: Box<dyn std::any::Any + Send + Sync>) {}
}
#[derive(Clone)]
pub struct HubState {
    pub tunnel: Arc<Tunnel>,
    pub secret: String,
    pub provider_hook: Option<Arc<dyn ProviderControllerHook>>,
    pub shutdown: CancellationToken,
    pub disable_http_reload: bool,
}
fn json_err(st: SC, msg: impl Into<String>) -> Response {
    (st, Json(json!({ "message": msg.into() }))).into_response()
}
fn json_no_store<T: Serialize>(v: T) -> Response {
    let mut r = Json(v).into_response();
    r.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}
fn json_bytes_response(body: Bytes) -> Response {
    (
        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        body,
    )
        .into_response()
}
fn json_bytes_no_store(body: Bytes) -> Response {
    (
        [
            (CONTENT_TYPE, HeaderValue::from_static("application/json")),
            (CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        body,
    )
        .into_response()
}
fn prov_json(s: &HubState, rules: bool) -> Json<serde_json::Value> {
    Json(
        s.provider_hook
            .as_ref()
            .map(|h| {
                if rules {
                    h.rule_providers_json()
                } else {
                    h.proxy_providers_json()
                }
            })
            .unwrap_or_else(|| json!({ "providers": {} })),
    )
}
async fn prov_refresh(s: HubState, name: String, rules: bool) -> Response {
    let kind = if rules { "rule" } else { "proxy" };
    let Some(h) = &s.provider_hook else {
        return json_err(SC::NOT_FOUND, format!("{kind} provider '{name}' not found"));
    };
    match if rules {
        h.refresh_rule_provider(&name).await
    } else {
        h.refresh_proxy_provider(&name).await
    } {
        Some(Ok(_)) => NC.into_response(),
        Some(Err(e)) => json_err(SC::BAD_GATEWAY, format!("{e:#}")),
        None => json_err(SC::NOT_FOUND, format!("{kind} provider '{name}' not found")),
    }
}
async fn delete_connection(State(s): S, Path(id): P) -> Response {
    if id.parse::<u64>().is_err() {
        return json_err(SC::BAD_REQUEST, format!("invalid connection id '{id}'"));
    }
    if s.tunnel.connections.close_one(&id) {
        NC.into_response()
    } else {
        json_err(SC::NOT_FOUND, format!("connection '{id}' not found"))
    }
}
fn stream_feed<F: futures_util::Stream<Item = String> + Send + 'static>(
    ws: WsOpt,
    sd: CancellationToken,
    no_store: bool,
    feed: F,
) -> Response {
    if let Ok(ws) = ws {
        return ws.on_upgrade(move |mut sock| async move { tokio::pin!(feed);
        loop { tokio::select! { _ = sd.cancelled() => break,
            m = sock.recv() => if matches!(m, None | Some(Ok(WsMsg::Close(_))) | Some(Err(_))) { break; },
            v = feed.next() => { let Some(t) = v else { break };
                if sock.send(WsMsg::Text(t.into())).await.is_err() { break; } } } } });
    }
    let body = stream::unfold((Box::pin(feed), sd), |(mut f, sd)| async move {
        let mut l = tokio::select! { _ = sd.cancelled() => return None, v = f.next() => v? };
        l.push('\n');
        Some((Ok::<Bytes, std::io::Error>(l.into()), (f, sd)))
    });
    let mut r = (
        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        Body::from_stream(body),
    )
        .into_response();
    if no_store {
        r.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    r
}
pub async fn start_controller(
    listen: &str,
    secret: String,
    external_ui: Option<PathBuf>,
    tunnel: Arc<Tunnel>,
    provider_hook: Option<Arc<dyn ProviderControllerHook>>,
    shutdown: CancellationToken,
) -> Result<SocketAddr> {
    start_controller_with_options(
        listen,
        secret,
        external_ui,
        tunnel,
        provider_hook,
        shutdown,
        false,
    )
    .await
}
pub async fn start_controller_with_options(
    listen: &str,
    secret: String,
    external_ui: Option<PathBuf>,
    tunnel: Arc<Tunnel>,
    provider_hook: Option<Arc<dyn ProviderControllerHook>>,
    shutdown: CancellationToken,
    disable_http_reload: bool,
) -> Result<SocketAddr> {
    let addr: SocketAddr = parse_listen_socket_addr(listen)
        .map_err(|e| anyhow::anyhow!("Controller invalid address '{listen}': {e}"))?;
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| anyhow::anyhow!("Controller bind {addr}: {e}"))?;
    let (local, state) = (
        listener.local_addr()?,
        HubState {
            tunnel,
            secret,
            provider_hook,
            shutdown: shutdown.clone(),
            disable_http_reload,
        },
    );
    macro_rules! h {
        ($s:ident => $e:expr) => {
            move |State($s): S| async move { $e }
        };
        ($s:ident, $p:ident => $e:expr) => {
            move |State($s): S, Path($p): P| async move { $e }
        };
    }
    let mut app = Router::new()
        .route("/", get(|| async { Json(json!({ "hello": "fletch" })) }))
        .route("/version", get(|| async { Json(json!({ "fletch": true, "meta": true, "version": FLETCH_VERSION })) }))
        .route("/configs", get(get_configs).patch(patch_configs).put(put_configs))
        .route("/proxies", get(h!(s => json_bytes_response(s.tunnel.proxies_json_bytes()))))
        .route("/proxies/{name}", get(h!(s, n => s.tunnel.get_proxy(&n).map_or_else(
            || json_err(SC::NOT_FOUND, format!("proxy '{n}' not found")), |p| Json(p.info_json()).into_response())))
            .put(put_proxy_select))
        .route("/proxies/{name}/delay", get(get_proxy_delay)).route("/group/{name}/delay", get(get_group_delay))
        .route("/proxies/{name}/smart", get(get_proxy_smart))
        .route("/proxies/{name}/smart/pin", delete(delete_proxy_smart_pin))
        .route("/smart/decisions", get(get_smart_decisions))
        .route("/connections", get(get_connections)
            .delete(h!(s => { s.tunnel.connections.close_all(); NC })))
        .route("/connections/{id}", delete(delete_connection))
        .route(
            "/fletch/connections/summary",
            get(h!(s => json_no_store(s.tunnel.connections.summary()))),
        )
        .route("/traffic", get(get_traffic)).route("/logs", get(get_logs)).route("/fletch/info", get(fletch_info))
        .route("/rules", get(h!(s => json_bytes_response(s.tunnel.rules_json_bytes()))))
        .route("/cache/dns/flush", post(h!(s => { s.tunnel.dns.flush_cache(); NC })))
        .route("/cache/fakeip/flush", post(h!(s => flush_fakeip(s).await)))
        .route("/fletch/dns/records", get(h!(s => json_bytes_no_store(s.tunnel.dns.records_json_bytes())))
            .delete(h!(s => { s.tunnel.dns.clear_records(); NC })))
        .route("/fletch/geodata/compile", post(h!(s => geo_op(s, true).await)))
        .route("/fletch/geodata/reload", post(h!(s => geo_op(s, false).await)))
        .route("/fletch/dial-feedback", get(get_dial_feedback)).route("/dart/dial-feedback", get(get_dial_feedback))
        .route("/halo/stats", get(|| async { json_no_store(HaloTelemetry::global().stats_json()) }))
        .route("/halo/carriers", get(|| async { json_no_store(HaloTelemetry::global().carriers_json()) }))
        .route("/halo/pools", get(|| async { json_no_store(HaloTelemetry::global().pools_json()) }))
        .route("/halo/sessions", get(|| async { json_no_store(HaloTelemetry::global().sessions_json()) }))
        .route("/halo/performance", get(|| async { json_no_store(HaloTelemetry::global().performance_json()) }))
        .route("/halo/health", get(h!(s => json_no_store(HaloTelemetry::global().health_json(
            s.tunnel.config_generation(),
            crate::dns::current_egress_generation(),
            s.tunnel.tun_active.load(Ordering::Relaxed),
        )))));
    for (p, r) in [("proxies", false), ("rules", true)] {
        app = app
            .route(&format!("/providers/{p}"), get(h!(s => prov_json(&s, r))))
            .route(
                &format!("/providers/{p}/{{name}}"),
                put(h!(s, n => prov_refresh(s, n, r).await)),
            );
    }
    let mut app = app
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .with_state(state);
    if let Some(ui) = external_ui.filter(|d| d.is_dir()) {
        app = app.nest_service("/ui", ServeDir::new(ui));
    }
    crate::flog_event!(
        LogLevel::Info,
        "api",
        "api_ready",
        "Controller API listening at {local}"
    );
    let app = app.layer(
        CorsLayer::new()
            .allow_origin(Any)
            .allow_headers(Any)
            .allow_methods(Any),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                shutdown.cancelled().await;
            })
            .await;
    });
    Ok(local)
}
fn secret_eq(a: &str, b: &str) -> bool {
    let ha = crate::common::sha256_bytes(a.as_bytes());
    let hb = crate::common::sha256_bytes(b.as_bytes());
    std::hint::black_box(
        ha.iter()
            .zip(hb.iter())
            .fold(0u8, |acc, (&x, &y)| acc | (x ^ y)),
    ) == 0
}
fn allowed_origin(orig: &str) -> bool {
    let Ok(p) = url::Url::parse(orig.trim()) else {
        return false;
    };
    let sc = p.scheme();
    ["tauri", "app", "chrome-extension"]
        .iter()
        .any(|x| sc.eq_ignore_ascii_case(x))
        || ((sc.eq_ignore_ascii_case("http") || sc.eq_ignore_ascii_case("https"))
            && p.host_str().is_some_and(|h| {
                let b = h.trim_start_matches('[').trim_end_matches(']');
                b.eq_ignore_ascii_case("localhost") || b == "127.0.0.1" || b == "::1"
            }))
}
fn allowed_host(raw: &str) -> bool {
    let (h, ok_p) = (raw.trim(), |p: &str| {
        !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())
    });
    let bare = if let Some(r) = h.strip_prefix('[') {
        let Some((ip, rest)) = r.split_once(']') else {
            return false;
        };
        if !rest.is_empty() && !rest.strip_prefix(':').is_some_and(ok_p) {
            return false;
        }
        ip
    } else if h.parse::<IpAddr>().is_ok() {
        h
    } else if let Some((host, p)) = h.rsplit_once(':') {
        if !ok_p(p) {
            return false;
        }
        host
    } else {
        h
    };
    !bare.is_empty() && (bare.eq_ignore_ascii_case("localhost") || bare.parse::<IpAddr>().is_ok())
}
async fn reject(req: Request, st: SC, msg: &str) -> Response {
    let _ = Limited::new(req.into_body(), 4096).collect().await;
    json_err(st, msg)
}
async fn auth_middleware(State(s): S, req: Request, next: Next) -> Response {
    let (p, hdr) = (req.uri().path(), req.headers());
    if req.method() == Method::OPTIONS || p == "/" || p == "/ui" || p.starts_with("/ui/") {
        return next.run(req).await;
    }
    if s.secret.is_empty() {
        if hdr
            .get(ORIGIN)
            .is_some_and(|o| !o.to_str().is_ok_and(allowed_origin))
        {
            return reject(
                req,
                SC::FORBIDDEN,
                "Forbidden cross-origin request without controller secret",
            )
            .await;
        }
        let ok = hdr.get(HOST).map_or_else(
            || {
                req.uri()
                    .authority()
                    .map(|a| a.as_str())
                    .is_some_and(allowed_host)
            },
            |h| h.to_str().is_ok_and(allowed_host),
        );
        if !ok {
            return reject(
                req,
                SC::FORBIDDEN,
                "Forbidden Host header without controller secret",
            )
            .await;
        }
        return next.run(req).await;
    }
    let bearer = hdr
        .get(AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|v| {
            let t = v.trim();
            (t.len() >= 7 && t[..7].eq_ignore_ascii_case("bearer ")).then(|| t[7..].trim())
        })
        .is_some_and(|tok| secret_eq(tok, &s.secret));
    let query = !bearer
        && req.uri().query().is_some_and(|q| {
            q.split('&').any(|kv| {
                kv.split_once('=')
                    .filter(|(k, _)| *k == "token")
                    .is_some_and(|(_, v)| {
                        secret_eq(
                            &percent_encoding::percent_decode_str(v).decode_utf8_lossy(),
                            &s.secret,
                        )
                    })
            })
        });
    if !bearer && !query {
        return reject(req, SC::UNAUTHORIZED, "Unauthorized").await;
    }
    next.run(req).await
}
async fn fletch_info(State(s): S) -> impl IntoResponse {
    let ((be, gs, gi), (has_asn, asn_r)) =
        (s.tunnel.geo.backend_info(), s.tunnel.geo.backend_asn_info());
    let audit = s.tunnel.routing_snapshot().geo_deps.audit(&s.tunnel.geo);
    Json(
        json!({ "engine": "fletch", "version": FLETCH_VERSION, "smart": true, "tun": true, "mrs": true, "fgd": true,
        "tunStrictRoute": true, "tunAutoDetectInterface": true, "proxyIpVersion": true,
        "smartModes": ["balanced", "latency", "stable"], "tunActive": s.tunnel.tun_active.load(Ordering::Relaxed),
        "tunMtu": s.tunnel.get_tun_mtu(), "tunStack": s.tunnel.get_tun_stack(),
        "configGeneration": s.tunnel.config_generation(), "geodataBackend": be,
        "fgdGeositeCategories": gs, "fgdGeoipCategories": gi, "fgdHasAsn": has_asn, "fgdAsnRanges": asn_r,
        "geodataDegraded": audit.is_degraded(),
        "geodataDegradedRules": audit.degraded_rule_count(),
        "geodataDegradedDnsPolicies": audit.degraded_dns_policy_count(),
        "geodataDependencies": audit.dependencies }),
    )
}
async fn geo_op(s: HubState, compile: bool) -> Response {
    let g = s.tunnel.geo.clone();
    match tokio::task::spawn_blocking(move || {
        if compile {
            g.compile_and_activate_fgd(None).map(|v| json!(v))
        } else {
            g.reload_staged_or_active_fgd().map(|v| json!(v))
        }
    })
    .await
    {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => json_err(SC::BAD_REQUEST, format!("{e:#}")),
        Err(e) => json_err(
            SC::INTERNAL_SERVER_ERROR,
            format!("geodata task failed: {e}"),
        ),
    }
}
async fn flush_fakeip(s: HubState) -> Response {
    let fakeip = s.tunnel.dns.fakeip.clone();
    match tokio::task::spawn_blocking(move || fakeip.flush()).await {
        Ok(()) => NC.into_response(),
        Err(e) => json_err(
            SC::INTERNAL_SERVER_ERROR,
            format!("fakeip flush task failed: {e}"),
        ),
    }
}
#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct TunConfigResponse {
    enable: bool,
    device: String,
    stack: String,
    mtu: u32,
    auto_route: bool,
    strict_route: bool,
    auto_detect_interface: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct ConfigResponse {
    port: u16,
    socks_port: u16,
    mixed_port: u16,
    redir_port: u16,
    tproxy_port: u16,
    routing_mark: u32,
    interface_name: String,
    allow_lan: bool,
    bind_address: String,
    mode: &'static str,
    log_level: &'static str,
    ipv6: bool,
    tun: TunConfigResponse,
}
async fn get_configs(State(s): S) -> impl IntoResponse {
    let mut resp = {
        let c = s.tunnel.config.read();
        ConfigResponse {
            port: c.port,
            socks_port: c.socks_port,
            mixed_port: c.mixed_port,
            redir_port: c.redir_port,
            tproxy_port: c.tproxy_port,
            routing_mark: c.routing_mark,
            interface_name: c.interface_name.clone(),
            allow_lan: c.allow_lan,
            bind_address: c.bind_address.clone(),
            mode: "",
            log_level: "",
            ipv6: c.ipv6,
            tun: TunConfigResponse {
                enable: false,
                device: c.tun.device.clone(),
                stack: String::new(),
                mtu: 0,
                auto_route: c.tun.auto_route,
                strict_route: c.tun.strict_route,
                auto_detect_interface: c.tun.auto_detect_interface,
            },
        }
    };
    resp.mode = s.tunnel.get_mode().as_str();
    resp.log_level = LogHub::global().level().as_str();
    resp.tun.enable = s.tunnel.effective_tun_enabled();
    resp.tun.stack = s.tunnel.get_tun_stack();
    resp.tun.mtu = s.tunnel.get_tun_mtu();
    Json(resp)
}
#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case", default)]
struct PatchTun {
    enable: Option<bool>,
    stack: Option<String>,
    device: Option<String>,
    auto_route: Option<bool>,
    strict_route: Option<bool>,
    auto_detect_interface: Option<bool>,
    mtu: Option<u32>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}
#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case", default)]
struct PatchBody {
    mode: Option<String>,
    log_level: Option<String>,
    allow_lan: Option<bool>,
    bind_address: Option<String>,
    tun_mtu: Option<u32>,
    tun: Option<PatchTun>,
    keep_alive_idle: Option<u64>,
    keep_alive_interval: Option<u64>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}
async fn patch_configs(State(s): S, raw: Bytes) -> Response {
    let b: PatchBody = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(e) => return json_err(SC::BAD_REQUEST, format!("Invalid PATCH /configs body: {e}")),
    };
    if s.disable_http_reload {
        let disallowed_tun = b.tun.as_ref().is_some_and(|t| {
            t.enable.is_some()
                || t.stack.is_some()
                || t.device.is_some()
                || t.auto_route.is_some()
                || t.strict_route.is_some()
                || t.auto_detect_interface.is_some()
        });
        if b.allow_lan.is_some() || b.bind_address.is_some() || disallowed_tun {
            return json_err(
                SC::FORBIDDEN,
                "Privileged PATCH /configs fields are disabled in service mode",
            );
        }
    }
    let mut unknown_keys: Vec<String> = b.extra.keys().cloned().collect();
    if let Some(pt) = &b.tun {
        unknown_keys.extend(pt.extra.keys().map(|k| format!("tun.{k}")));
    }
    if !unknown_keys.is_empty() {
        unknown_keys.sort();
        return json_err(
            SC::BAD_REQUEST,
            format!(
                "Unsupported PATCH /configs field(s): {}",
                unknown_keys.join(", ")
            ),
        );
    }
    let next_mode = match b.mode.as_deref().map(TunnelMode::try_parse).transpose() {
        Ok(v) => v,
        Err(e) => return json_err(SC::BAD_REQUEST, e),
    };
    let next_log = match b.log_level.as_deref().map(LogLevel::try_parse).transpose() {
        Ok(v) => v,
        Err(e) => return json_err(SC::BAD_REQUEST, e),
    };
    if let Some(addr) = b.bind_address.as_deref() {
        if crate::config::parse_bind_ip_address(addr).is_err() {
            return json_err(
                SC::BAD_REQUEST,
                format!(
                    "invalid bind-address '{addr}' (expected '', '*', or an IPv4/IPv6 address)"
                ),
            );
        }
    }
    let validated_stack = match b
        .tun
        .as_ref()
        .and_then(|t| t.stack.as_deref())
        .map(crate::tunnel::try_normalize_stack_name)
        .transpose()
    {
        Ok(v) => v,
        Err(e) => return json_err(SC::BAD_REQUEST, e),
    };
    let _op = s.tunnel.lock_config_op().await;
    let (prev_bind, prev_tun, rebind, tun_svc_chg, stack_chg, mtu_opt, next_stack) = {
        let mut c = s.tunnel.config.write();
        let prev_bind = (c.allow_lan, c.bind_address.clone());
        let prev_tun = c.tun.clone();
        if let Some(v) = b.allow_lan {
            c.allow_lan = v;
        }
        if let Some(v) = b.bind_address {
            c.bind_address = v;
        }
        let mut mtu_opt = b.tun_mtu;
        if let Some(pt) = b.tun {
            if let Some(en) = pt.enable {
                c.tun.enable = en;
            }
            if let Some(st) = validated_stack {
                c.tun.stack = st;
            }
            if let Some(dev) = pt.device {
                c.tun.device = dev;
            }
            if let Some(ar) = pt.auto_route {
                c.tun.auto_route = ar;
            }
            if let Some(sr) = pt.strict_route {
                c.tun.strict_route = sr;
            }
            if let Some(ad) = pt.auto_detect_interface {
                c.tun.auto_detect_interface = ad;
            }
            if let Some(m) = pt.mtu {
                mtu_opt = Some(m);
            }
        }
        if let Some(m) = mtu_opt {
            c.tun.mtu = crate::config::normalize_tun_mtu(m);
        }
        let rebind = prev_bind.0 != c.allow_lan || prev_bind.1 != c.bind_address;
        let tun_svc_chg = prev_tun.enable != c.tun.enable
            || prev_tun.device != c.tun.device
            || prev_tun.auto_route != c.tun.auto_route
            || prev_tun.strict_route != c.tun.strict_route
            || prev_tun.auto_detect_interface != c.tun.auto_detect_interface
            || crate::inbound::should_use_system_tcp(&prev_tun.stack)
                != crate::inbound::should_use_system_tcp(&c.tun.stack);
        let stack_chg = prev_tun.stack != c.tun.stack;
        let next_stack = c.tun.stack.clone();
        (
            prev_bind,
            prev_tun,
            rebind,
            tun_svc_chg,
            stack_chg,
            mtu_opt,
            next_stack,
        )
    };
    if tun_svc_chg {
        if let Err(e) = s.tunnel.apply_runtime_services_sync().await {
            {
                let mut c = s.tunnel.config.write();
                (c.allow_lan, c.bind_address) = prev_bind;
                c.tun = prev_tun;
            }
            return json_err(
                SC::INTERNAL_SERVER_ERROR,
                format!("Failed to update TUN runtime state: {e:#}"),
            );
        }
    } else if rebind {
        if let Err(e) = s.tunnel.apply_inbound_rebind().await {
            {
                let mut c = s.tunnel.config.write();
                (c.allow_lan, c.bind_address) = prev_bind;
                c.tun = prev_tun;
            }
            return json_err(
                SC::INTERNAL_SERVER_ERROR,
                format!("Failed to rebind inbound listeners: {e:#}"),
            );
        }
    }
    if let Some(m) = next_mode {
        s.tunnel.set_mode(m);
    }
    if next_log.is_some() || b.keep_alive_idle.is_some() || b.keep_alive_interval.is_some() {
        let mut c = s.tunnel.config.write();
        if let Some(p) = next_log {
            LogHub::global().set_level(p);
            c.log_level = p.as_str().into();
        }
        if b.keep_alive_idle.is_some() || b.keep_alive_interval.is_some() {
            c.keep_alive_idle = b.keep_alive_idle.unwrap_or(c.keep_alive_idle);
            c.keep_alive_interval = b.keep_alive_interval.unwrap_or(c.keep_alive_interval);
            crate::common::stream::set_tcp_keepalive_config(
                c.keep_alive_idle,
                c.keep_alive_interval,
            );
        }
    }
    if let Some(mtu) = mtu_opt {
        s.tunnel.set_tun_mtu(mtu).await;
    }
    if stack_chg && !s.tunnel.tun_active.load(Ordering::Acquire) {
        s.tunnel.set_tun_stack(next_stack);
    }
    NC.into_response()
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct PutBody {
    path: Option<String>,
    payload: Option<String>,
}
async fn put_configs(State(s): S, raw: Bytes) -> Response {
    if s.disable_http_reload {
        return json_err(
            SC::FORBIDDEN,
            "HTTP PUT /configs reload is disabled in service mode",
        );
    }
    let b: PutBody = if raw.is_empty() {
        PutBody::default()
    } else {
        match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(e) => return json_err(SC::BAD_REQUEST, format!("Invalid PUT /configs body: {e}")),
        }
    };
    enum ReloadSource {
        Payload(String),
        File(PathBuf),
    }
    let _op = s.tunnel.lock_config_op().await;
    let (src, new_path) = if let Some(p) = b.payload.as_deref().filter(|x| !x.trim().is_empty()) {
        (ReloadSource::Payload(p.to_string()), None)
    } else if let Some(p) = b.path.as_deref().map(str::trim).filter(|x| !x.is_empty()) {
        let path = PathBuf::from(p);
        (ReloadSource::File(path.clone()), Some(path))
    } else if let Some(saved) = s.tunnel.config_path() {
        (ReloadSource::File(saved), None)
    } else {
        return json_err(
            SC::BAD_REQUEST,
            "No config payload, path, or tracked config file available to reload",
        );
    };
    let workdir = s.tunnel.workdir().to_path_buf();
    let parsed = match crate::provider::run_provider_blocking(move || {
        let opts = ValidationOptions::for_workdir(&workdir);
        match src {
            ReloadSource::Payload(y) => parse_and_validate_yaml_with_report(&y, &opts),
            ReloadSource::File(p) => load_config_from_file_with_report(&p, &opts),
        }
    })
    .await
    {
        Ok(res) => res,
        Err(e) => {
            return json_err(
                SC::INTERNAL_SERVER_ERROR,
                format!("Config reload task failed: {e}"),
            )
        }
    };
    let validated = match parsed {
        Ok(v) => v,
        Err(report) => {
            return json_err(
                SC::BAD_REQUEST,
                format!("Config validation failed:\n{}", report.format_human()),
            )
        }
    };
    for w in validated.report.warnings() {
        crate::flog_event!(LogLevel::Warning, "config", "reload_warning", "{w}");
    }
    let cfg = validated.config;
    let (staged_lookups, staged_state) = match s.provider_hook.as_ref() {
        Some(h) => h.prepare_reload_providers(&cfg).await.unzip(),
        None => (None, None),
    };
    let report = match s
        .tunnel
        .reload_config_with_providers_report(cfg.clone(), staged_lookups)
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return json_err(
                SC::INTERNAL_SERVER_ERROR,
                format!("Config reload failed: {e:#}"),
            );
        }
    };
    if let Some(p) = new_path {
        s.tunnel.set_config_path(p);
    }
    if let Some(h) = &s.provider_hook {
        if let Some(state) = staged_state {
            h.commit_prepared_reload(state).await;
        } else {
            h.reload_providers(&cfg).await;
        }
    }
    let mut resp = NC.into_response();
    let headers = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&report.generation.to_string()) {
        headers.insert(HeaderName::from_static("x-fletch-config-generation"), v);
    }
    let reload_warnings = validated.report.warning_count() + report.skipped_proxies;
    if let Ok(v) = HeaderValue::from_str(&reload_warnings.to_string()) {
        headers.insert(HeaderName::from_static("x-fletch-reload-warnings"), v);
    }
    resp
}
#[derive(Deserialize)]
struct SelectBody {
    name: String,
}
#[derive(Deserialize)]
struct DelayQ {
    url: Option<String>,
    timeout: Option<u64>,
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct StreamQ {
    level: Option<String>,
    since: Option<String>,
    signals: Option<String>,
}
async fn put_proxy_select(State(s): S, Path(n): P, Json(b): Json<SelectBody>) -> Response {
    let Some(g) = s.tunnel.get_proxy(&n) else {
        return json_err(SC::NOT_FOUND, format!("proxy group '{n}' not found"));
    };
    match g.select_member(&b.name) {
        Ok(()) => {
            if let Some(target) = s.tunnel.get_proxy(&b.name) {
                target.mark_group_touched();
            }
            NC.into_response()
        }
        Err(e) => json_err(SC::BAD_REQUEST, e.to_string()),
    }
}
async fn get_proxy_delay(State(s): S, Path(n): P, Query(q): Query<DelayQ>) -> Response {
    match s
        .tunnel
        .probe_proxy_delay(
            &n,
            q.url.as_deref().unwrap_or(DELAY_URL),
            q.timeout.unwrap_or(5000),
        )
        .await
    {
        Ok(delay) => Json(json!({ "delay": delay })).into_response(),
        Err(DelayProbeError::ProxyNotFound(m)) => json_err(SC::NOT_FOUND, m),
        Err(DelayProbeError::InvalidUrl(m)) => json_err(SC::BAD_REQUEST, m),
        Err(DelayProbeError::ProbeFailed(m)) => json_err(SC::GATEWAY_TIMEOUT, m),
    }
}
async fn get_group_delay(State(s): S, Path(n): P, Query(q): Query<DelayQ>) -> Response {
    let Some(g) = s.tunnel.get_proxy(&n) else {
        return json_err(SC::NOT_FOUND, format!("proxy group '{n}' not found"));
    };
    let Some(ms) = g.members() else {
        return json_err(SC::BAD_REQUEST, format!("'{n}' is not a proxy group"));
    };
    let (url, to) = (
        q.url.unwrap_or_else(|| DELAY_URL.into()),
        q.timeout.unwrap_or(5000),
    );
    let delays: std::collections::HashMap<String, u16> = stream::iter(ms)
        .map(|m| {
            let (t, u) = (s.tunnel.clone(), url.clone());
            async move { t.probe_proxy_delay(&m, &u, to).await.ok().map(|d| (m, d)) }
        })
        .buffer_unordered(16)
        .filter_map(|x| async move { x })
        .collect()
        .await;
    if delays.is_empty() {
        json_err(SC::GATEWAY_TIMEOUT, "all proxies in group timed out")
    } else {
        Json(delays).into_response()
    }
}
async fn get_traffic(State(s): S, ws: WsOpt) -> Response {
    let (c, (iu, id), mut iv) = (
        s.tunnel.connections.traffic.clone(),
        s.tunnel.connections.traffic.totals(),
        tokio::time::interval(Duration::from_secs(1)),
    );
    if ws.is_err() {
        iv.tick().await;
    }
    stream_feed(
        ws,
        s.shutdown.clone(),
        true,
        stream::unfold((c, iu, id, iv), |(c, lu, ld, mut iv)| async move {
            iv.tick().await;
            let (cu, cd) = c.totals();
            Some((
                format!(
                    "{{\"up\":{},\"down\":{}}}",
                    cu.saturating_sub(lu),
                    cd.saturating_sub(ld)
                ),
                (c, cu, cd, iv),
            ))
        }),
    )
}
async fn get_logs(State(s): S, Query(q): Query<StreamQ>, ws: WsOpt) -> Response {
    let filt = q
        .level
        .as_deref()
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(LogLevel::parse);
    stream_feed(
        ws,
        s.shutdown.clone(),
        false,
        stream::unfold(
            (LogHub::global().subscribe(), filt),
            |(mut rx, f)| async move {
                loop {
                    match rx.recv().await {
                        Ok(ev)
                            if f.is_none_or(|m| {
                                m != LogLevel::Silent && LogLevel::parse(&ev.level) <= m
                            }) =>
                        {
                            if let Ok(t) = serde_json::to_string(&ev) {
                                return Some((t, (rx, f)));
                            }
                        }
                        Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(_) => return None,
                    }
                }
            },
        ),
    )
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct SmartQ {
    group: Option<String>,
    limit: Option<usize>,
}
async fn get_smart_decisions(State(s): S, Query(q): Query<SmartQ>) -> Response {
    let limit = q.limit.unwrap_or(128).clamp(1, 512);
    let group_filter = q.group.as_deref().map(str::trim).filter(|g| !g.is_empty());
    let mut entries: Vec<(String, crate::routing::Handler)> = {
        let snap = s.tunnel.routing_snapshot();
        let map = snap.proxies.read();
        map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    };
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let (mut groups, mut decisions) = (Vec::new(), Vec::new());
    for (name, h) in entries {
        if group_filter.is_some_and(|g| g != name) {
            continue;
        }
        if let Some(decs) = h.smart_decisions_json(limit) {
            groups.push(json!({
                "name": name,
                "now": h.current_selected().unwrap_or_default(),
            }));
            decisions.extend(decs);
        }
    }
    decisions.sort_by(|a, b| {
        let ta = a.get("timestamp").and_then(|v| v.as_i64()).unwrap_or(0);
        let tb = b.get("timestamp").and_then(|v| v.as_i64()).unwrap_or(0);
        let sa = a.get("sequence").and_then(|v| v.as_u64()).unwrap_or(0);
        let sb = b.get("sequence").and_then(|v| v.as_u64()).unwrap_or(0);
        tb.cmp(&ta).then_with(|| sb.cmp(&sa))
    });
    decisions.truncate(limit);
    json_no_store(json!({ "groups": groups, "decisions": decisions }))
}
async fn get_proxy_smart(State(s): S, Path(n): P, Query(q): Query<SmartQ>) -> Response {
    let limit = q.limit.unwrap_or(128).clamp(1, 512);
    match s
        .tunnel
        .get_proxy(&n)
        .and_then(|h| h.smart_inspect_json(limit))
    {
        Some(val) => json_no_store(val),
        None => json_err(SC::NOT_FOUND, format!("smart proxy group '{n}' not found")),
    }
}
async fn delete_proxy_smart_pin(State(s): S, Path(n): P) -> Response {
    let Some(g) = s.tunnel.get_proxy(&n) else {
        return json_err(SC::NOT_FOUND, format!("proxy group '{n}' not found"));
    };
    if g.smart_inspect_json(1).is_none() {
        return json_err(SC::NOT_FOUND, format!("smart proxy group '{n}' not found"));
    }
    match g.select_member("") {
        Ok(()) => NC.into_response(),
        Err(e) => json_err(SC::BAD_REQUEST, e.to_string()),
    }
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct ConnectionsQ {
    limit: Option<String>,
    offset: Option<String>,
    summary: Option<String>,
}
async fn get_connections(State(s): S, Query(q): Query<ConnectionsQ>) -> Response {
    let limit = match q.limit.as_deref() {
        None | Some("") => None,
        Some(raw) => match raw.parse::<usize>() {
            Ok(v) => Some(v),
            Err(_) => return json_err(SC::BAD_REQUEST, "invalid limit query parameter"),
        },
    };
    let offset = match q.offset.as_deref() {
        None | Some("") => 0usize,
        Some(raw) => match raw.parse::<usize>() {
            Ok(v) => v,
            Err(_) => return json_err(SC::BAD_REQUEST, "invalid offset query parameter"),
        },
    };
    let summary = match q.summary.as_deref() {
        None | Some("") | Some("0") | Some("false") => false,
        Some("1") | Some("true") => true,
        Some(_) => return json_err(SC::BAD_REQUEST, "invalid summary query parameter"),
    };
    json_bytes_response(
        s.tunnel
            .connections
            .snapshot_json_bytes(summary, offset, limit),
    )
}
async fn get_dial_feedback(Query(q): Query<StreamQ>) -> Response {
    let since = match q.since.as_deref() {
        None | Some("") => 0u64,
        Some(r) => match r.parse() {
            Ok(v) => v,
            Err(_) => return json_err(SC::BAD_REQUEST, "invalid since sequence"),
        },
    };
    json_no_store(
        DialFeedbackStore::global().snapshot_since(since, q.signals.as_deref() == Some("1")),
    )
}
