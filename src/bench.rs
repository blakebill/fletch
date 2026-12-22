use crate::{
    cli::{
        bench_help_text, generate_keygen_output, BenchCommand, BenchLiveOpts, BenchLocalOpts,
        KeygenCommand, FLETCH_VERSION,
    },
    common::{
        stream::{tune_quic_udp_socket, tune_tcp_stream, BoxedStream},
        write_bytes_atomic, Metadata, Network, TargetAddr,
    },
    config::{
        load_config_from_file, parse_and_validate_yaml, quote_sensitive_yaml_scalars, strip_nulls,
        DnsConfig, ProxyConfig,
    },
    dns::DnsResolver,
    geodata::GeoDatabase,
    inbound::LiveInboundRebinder,
    log_store::{LogHub, LogLevel},
    provider::proxy_provider::{parse_proxy_provider_payload, parse_single_share_link},
    proxy::{outbound::build_outbound, OutboundHandler},
    transport::{
        halo::{HaloTelemetry, HALO_BENCH_TCP_TARGET, HALO_ECHO_TARGET},
        tls::{connect_tls, TlsOptions},
    },
    tunnel::Tunnel,
};
use anyhow::{anyhow, bail, Context, Result};
use parking_lot::Mutex as SyncMutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use std::{
    collections::{BinaryHeap, HashMap},
    net::{IpAddr, SocketAddr, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket},
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Mutex,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LatencySummary {
    pub ok: usize,
    pub total: usize,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    pub jitter_ms: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UdpSummary {
    pub supported: bool,
    pub sent: usize,
    pub rcvd: usize,
    pub loss_pct: f64,
    pub ooo: usize,
    pub large_ok: bool,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub jitter_ms: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoadedSummary {
    pub tcp_p95_ms: f64,
    pub tcp_bloat_ms: f64,
    pub udp_loss_pct: f64,
    pub udp_p95_ms: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModeBenchRow {
    pub label: String,
    pub node_name: String,
    pub proto: String,
    pub mode_tag: String,
    pub network: String,
    pub udp_relay_mode: String,
    pub flow: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    pub cold_ttfb_ms: Option<f64>,
    pub ttfb: LatencySummary,
    pub dl_1x_mbps: f64,
    pub dl_4x_mbps: f64,
    pub ul_1x_mbps: f64,
    pub udp_idle: UdpSummary,
    pub under_load: LoadedSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub halo_pool: Option<JsonValue>,
    pub score: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpairModeMetrics {
    pub mode_tag: String,
    pub tcp_ok_rate: f64,
    pub ttfb_p50_ms: f64,
    #[serde(default)]
    pub ttfb_p95_ms: f64,
    #[serde(default)]
    pub ttfb_jitter_ms: f64,
    pub dl_mbps: f64,
    #[serde(default)]
    pub dl_4x_mbps: f64,
    #[serde(default)]
    pub ul_1x_mbps: f64,
    pub udp_loss_pct: f64,
    pub udp_p95_ms: f64,
    #[serde(default)]
    pub udp_jitter_ms: f64,
    #[serde(default)]
    pub udp_ooo: usize,
    #[serde(default)]
    pub udp_large_ok: bool,
    #[serde(default)]
    pub loaded_udp_loss_pct: f64,
    #[serde(default)]
    pub loaded_tcp_bloat_ms: f64,
    pub carrier_used: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpairScenarioRow {
    pub scenario: String,
    pub rtt_ms: u64,
    pub jitter_ms: u64,
    pub udp_loss_pct: f64,
    #[serde(default)]
    pub udp_ul_loss_pct: f64,
    #[serde(default)]
    pub udp_burst_len: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_rate_cap_mbps: Option<f64>,
    pub tcp_loss_pct: f64,
    pub udp_blocked: bool,
    pub modes: Vec<ImpairModeMetrics>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BenchReport {
    pub schema_version: u32,
    pub fletch_version: String,
    pub timestamp_utc: String,
    pub os: String,
    pub arch: String,
    pub suite: String,
    pub rss_mb: f64,
    pub rows: Vec<ModeBenchRow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub impairment: Vec<ImpairScenarioRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnosis: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricDelta {
    pub metric: String,
    pub baseline: f64,
    pub candidate: f64,
    pub delta_pct: f64,
    pub verdict: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RowDiff {
    pub key: String,
    pub label: String,
    pub deltas: Vec<MetricDelta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BenchDiffReport {
    pub baseline_version: String,
    pub candidate_version: String,
    pub baseline_suite: String,
    pub candidate_suite: String,
    pub regressions: usize,
    pub improvements: usize,
    pub rows: Vec<RowDiff>,
}

fn r2(v: f64) -> f64 {
    if v.is_finite() {
        (v * 100.0).round() / 100.0
    } else {
        0.0
    }
}

fn pct_ms(sorted_us: &[u64], p: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_us.len() - 1) as f64) * p).round() as usize;
    r2(sorted_us[idx.min(sorted_us.len() - 1)] as f64 / 1000.0)
}

fn median_f64(mut vals: Vec<f64>) -> f64 {
    vals.retain(|v| v.is_finite() && *v > 0.0);
    if vals.is_empty() {
        return 0.0;
    }
    vals.sort_by(f64::total_cmp);
    let mid = vals.len() / 2;
    if vals.len() % 2 == 1 {
        r2(vals[mid])
    } else {
        r2((vals[mid - 1] + vals[mid]) * 0.5)
    }
}

fn summarize_latencies(mut samples_us: Vec<u64>, total: usize) -> LatencySummary {
    samples_us.sort_unstable();
    let p50 = pct_ms(&samples_us, 0.50);
    let p95 = pct_ms(&samples_us, 0.95);
    let p99 = pct_ms(&samples_us, 0.99);
    let max_ms = samples_us.last().map_or(0.0, |&v| r2(v as f64 / 1000.0));
    LatencySummary {
        ok: samples_us.len(),
        total,
        p50_ms: p50,
        p95_ms: p95,
        p99_ms: p99,
        max_ms,
        jitter_ms: r2((p95 - p50).max(0.0)),
    }
}

fn process_rss_mb() -> f64 {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::{
            ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX},
            Threading::GetCurrentProcess,
        };
        unsafe {
            let mut pmc: PROCESS_MEMORY_COUNTERS_EX = std::mem::zeroed();
            pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
            if K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc as *mut _ as *mut _, pmc.cb)
                != 0
            {
                return r2(pmc.WorkingSetSize as f64 / (1024.0 * 1024.0));
            }
        }
        0.0
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = std::fs::read_to_string("/proc/self/statm") {
            if let Some(pages) = s
                .split_whitespace()
                .nth(1)
                .and_then(|v| v.parse::<u64>().ok())
            {
                return r2((pages * 4096) as f64 / (1024.0 * 1024.0));
            }
        }
        0.0
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        0.0
    }
}

#[inline]
fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

#[inline]
fn mix_seed(base: u64, epoch: u64) -> u64 {
    let mut x = base ^ epoch.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    if x == 0 {
        base | 1
    } else {
        x
    }
}

fn free_dual_port() -> Result<u16> {
    for _ in 0..256 {
        let tcp = StdTcpListener::bind("127.0.0.1:0")?;
        let port = tcp.local_addr()?.port();
        if StdUdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return Ok(port);
        }
    }
    bail!("failed to allocate free loopback TCP+UDP port")
}

fn snapshot_halo_pool(name: &str) -> Option<JsonValue> {
    let all = HaloTelemetry::global().pools_json();
    all.get("pools").and_then(|v| v.as_array()).and_then(|arr| {
        arr.iter()
            .find(|p| p.get("name").and_then(|n| n.as_str()) == Some(name))
            .cloned()
    })
}

fn peer_has_v21(name: &str) -> bool {
    snapshot_halo_pool(name).and_then(|p| p.get("peerV21").and_then(|v| v.as_bool())) == Some(true)
}

fn carrier_from_pool(pool: Option<&JsonValue>, fallback: &str) -> String {
    let Some(p) = pool else {
        return fallback.to_string();
    };
    let q_conns = p
        .get("quicGeneralConns")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let q_fast = p
        .get("quicFastLane")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let h2_conns = p.get("h2Conns").and_then(|v| v.as_u64()).unwrap_or(0);
    let cd_rem = p.get("cooldownRemMs").and_then(|v| v.as_u64()).unwrap_or(0);
    let reason = p.get("lastReason").and_then(|v| v.as_str()).unwrap_or("");
    let carrier = p
        .get("carrier")
        .and_then(|v| v.as_str())
        .unwrap_or(fallback);
    let has_quic = q_conns > 0 || q_fast;
    let demoted = cd_rem > 0
        || reason.contains("cooldown")
        || reason.contains("fallback")
        || reason.contains("degraded");
    match (has_quic, h2_conns > 0) {
        (true, true) if demoted => "h2(demoted)".into(),
        (true, true) => "quic+h2".into(),
        (true, false) if q_conns == 0 && q_fast => "quic(fast)".into(),
        (true, false) => "quic".into(),
        (false, true) if carrier == "auto" && demoted => "h2(fb)".into(),
        (false, true) => "h2".into(),
        (false, false) if !reason.is_empty() && reason != "init" => format!("{carrier}({reason})"),
        _ => carrier.to_string(),
    }
}

pub fn load_target_proxies(
    config: Option<&Path>,
    url: Option<&str>,
    node_filter: Option<&str>,
    all_nodes: bool,
) -> Result<Vec<ProxyConfig>> {
    let mut proxies = Vec::new();
    if let Some(u) = url {
        let t = u.trim();
        if let Ok(p) = parse_single_share_link(t) {
            proxies.push(p);
        } else {
            proxies.extend(parse_proxy_provider_payload(t)?);
        }
    } else if let Some(path) = config {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        if let Ok(cfg) = load_config_from_file(path) {
            if !cfg.proxies.is_empty() {
                proxies = cfg.proxies;
            }
        }
        if proxies.is_empty() {
            if let Ok(list) = parse_proxy_provider_payload(&text) {
                if !list.is_empty() {
                    proxies = list;
                }
            }
        }
        if proxies.is_empty() {
            let quoted = quote_sensitive_yaml_scalars(&text);
            if let Ok(mut val) = serde_yaml::from_str::<serde_yaml::Value>(&quoted) {
                let _ = val.apply_merge();
                strip_nulls(&mut val);
                if let Ok(single) = serde_yaml::from_value::<ProxyConfig>(val) {
                    if !single.proto.is_empty() && !single.server.is_empty() && single.port > 0 {
                        proxies.push(single);
                    }
                }
            }
        }
    }
    proxies.retain(|p| {
        let t = p.proto.trim();
        !t.is_empty()
            && !t.eq_ignore_ascii_case("direct")
            && !t.eq_ignore_ascii_case("reject")
            && !t.eq_ignore_ascii_case("reject-drop")
    });
    if proxies.is_empty() {
        bail!("no usable proxy nodes found in input");
    }
    if let Some(nf) = node_filter.map(str::trim).filter(|s| !s.is_empty()) {
        let exact: Vec<ProxyConfig> = proxies
            .iter()
            .filter(|p| p.name.eq_ignore_ascii_case(nf))
            .cloned()
            .collect();
        let matched = if !exact.is_empty() {
            exact
        } else {
            let nfl = nf.to_ascii_lowercase();
            proxies
                .into_iter()
                .filter(|p| p.name.to_ascii_lowercase().contains(&nfl))
                .collect()
        };
        if matched.is_empty() {
            bail!("node '{nf}' not found");
        }
        proxies = matched;
    }
    if !all_nodes && proxies.len() > 1 {
        proxies.truncate(1);
    }
    for (i, p) in proxies.iter_mut().enumerate() {
        if p.name.trim().is_empty() {
            p.name = format!("{}-{}", p.proto, i + 1);
        }
    }
    Ok(proxies)
}

pub fn expand_matrix_variants(
    base: &ProxyConfig,
    matrix_opt: Option<&str>,
) -> Vec<(String, ProxyConfig)> {
    let raw_m = matrix_opt.map(str::trim);
    if !base.proto.eq_ignore_ascii_case("halo")
        || matches!(raw_m, Some(m) if m.eq_ignore_ascii_case("none") || m.eq_ignore_ascii_case("raw") || m.eq_ignore_ascii_case("asis"))
    {
        return vec![("default".to_string(), base.clone())];
    }
    let is_cdn = base
        .flow
        .as_deref()
        .is_some_and(|f| matches!(f.trim().to_ascii_lowercase().as_str(), "halo-cdn" | "cdn"));
    let modes: Vec<String> = match raw_m.filter(|s| !s.is_empty()) {
        Some(csv) => csv
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect(),
        None if is_cdn => vec!["cdn-h2".into()],
        None => vec![
            "auto".into(),
            "hybrid".into(),
            "quic".into(),
            "h2".into(),
            "tcp".into(),
        ],
    };
    let mut out = Vec::with_capacity(modes.len());
    for mode in modes {
        let mut c = base.clone();
        c.udp = Some(true);
        let tag = match mode.as_str() {
            "auto" => {
                c.network = Some("auto".into());
                c.udp_relay_mode = Some("auto".into());
                if is_cdn {
                    c.flow = Some("auto".into());
                }
                "auto"
            }
            "hybrid" | "stream" | "auto+stream" => {
                c.network = Some("auto".into());
                c.udp_relay_mode = Some("stream".into());
                if is_cdn {
                    c.flow = Some("auto".into());
                }
                "hybrid"
            }
            "quic" | "h3" => {
                c.network = Some("quic".into());
                c.udp_relay_mode = Some("quic".into());
                if is_cdn {
                    c.flow = Some("auto".into());
                }
                "quic"
            }
            "h2" | "cdn-h2" => {
                c.network = Some("h2".into());
                c.udp_relay_mode = Some("stream".into());
                if mode == "cdn-h2" {
                    "cdn-h2"
                } else {
                    "h2"
                }
            }
            "tcp" | "splice" | "halo-splice" => {
                c.network = Some("tcp".into());
                c.udp_relay_mode = Some("stream".into());
                c.flow = Some("halo-splice".into());
                "tcp"
            }
            other => {
                c.name = format!("{} [{other}]", base.name);
                out.push((other.to_string(), c));
                continue;
            }
        };
        c.name = format!("{} [{tag}]", base.name);
        out.push((tag.to_string(), c));
    }
    if out.is_empty() {
        vec![("default".into(), base.clone())]
    } else {
        out
    }
}

#[derive(Clone)]
struct ParsedHttpUrl {
    https: bool,
    host: String,
    port: u16,
    host_hdr: String,
    path_query: String,
}

fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl> {
    let u = url::Url::parse(raw.trim()).with_context(|| format!("invalid URL: {raw}"))?;
    let https = match u.scheme() {
        "https" => true,
        "http" => false,
        s => bail!("unsupported URL scheme '{s}' in {raw}"),
    };
    let host = u
        .host_str()
        .ok_or_else(|| anyhow!("missing host in URL: {raw}"))?
        .trim_matches(['[', ']'])
        .to_string();
    let default_port = if https { 443 } else { 80 };
    let port = u.port().unwrap_or(default_port);
    let host_hdr = if port == default_port {
        host.clone()
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let path_query = match u.query() {
        Some(q) => format!("{}?{q}", u.path()),
        None => u.path().to_string(),
    };
    Ok(ParsedHttpUrl {
        https,
        host,
        port,
        host_hdr,
        path_query,
    })
}

async fn dial_http_stream(
    ob: &Arc<dyn OutboundHandler>,
    u: &ParsedHttpUrl,
    dial_timeout: Duration,
) -> Result<BoxedStream> {
    let target = match u.host.parse::<IpAddr>() {
        Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, u.port)),
        Err(_) => TargetAddr::Domain(u.host.clone(), u.port),
    };
    let meta = Metadata::from_target(Network::Tcp, "Bench", None, target);
    let dialed = timeout(dial_timeout, ob.dial_tcp(&meta))
        .await
        .map_err(|_| anyhow!("TCP dial timeout ({}s)", dial_timeout.as_secs()))??;
    if u.https {
        let opts = TlsOptions {
            sni: u.host.clone(),
            alpn: vec!["http/1.1".into()],
            skip_cert_verify: false,
        };
        let tls = connect_tls(dialed.stream, &opts, dial_timeout).await?;
        Ok(Box::new(tls))
    } else {
        Ok(dialed.stream)
    }
}

struct HttpRespHead {
    status: u16,
    content_length: Option<usize>,
    chunked: bool,
    leftover: Vec<u8>,
}

async fn read_http_head(s: &mut BoxedStream, io_timeout: Duration) -> Result<HttpRespHead> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if buf.len() > 32 * 1024 {
            bail!("HTTP response header exceeded 32 KiB");
        }
        let n = timeout(io_timeout, s.read(&mut tmp))
            .await
            .map_err(|_| anyhow!("HTTP header read timeout"))??;
        if n == 0 {
            bail!("unexpected EOF before HTTP response header");
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head_str = std::str::from_utf8(&buf[..header_end]).context("non-UTF8 HTTP header")?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| anyhow!("malformed HTTP status line: {status_line}"))?;
    let (mut content_length, mut chunked) = (None, false);
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("content-length") {
                content_length = vt.parse::<usize>().ok();
            } else if kt.eq_ignore_ascii_case("transfer-encoding")
                && vt.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    let leftover = buf[header_end + 4..].to_vec();
    Ok(HttpRespHead {
        status,
        content_length,
        chunked,
        leftover,
    })
}

async fn http_ttfb_probe(
    ob: &Arc<dyn OutboundHandler>,
    u: &ParsedHttpUrl,
    probe_timeout: Duration,
) -> Result<u64> {
    let t0 = Instant::now();
    let mut s = dial_http_stream(ob, u, probe_timeout).await?;
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: fletch-bench/{FLETCH_VERSION}\r\nConnection: close\r\n\r\n",
        u.path_query, u.host_hdr
    );
    timeout(probe_timeout, s.write_all(req.as_bytes()))
        .await
        .map_err(|_| anyhow!("HTTP write timeout"))??;
    let _ = timeout(probe_timeout, s.flush()).await;
    let head = read_http_head(&mut s, probe_timeout).await?;
    let elapsed_us = t0.elapsed().as_micros() as u64;
    let _ = s.shutdown().await;
    if !(200..400).contains(&head.status) {
        bail!("unexpected HTTP status {}", head.status);
    }
    Ok(elapsed_us)
}

#[derive(Default)]
struct Dl4Win {
    first_active: Option<Instant>,
    peak_active_at: Option<Instant>,
    start: Option<(Instant, u64)>,
    end: Option<(Instant, u64)>,
    last_end: Option<Instant>,
}

#[doc(hidden)]
pub struct Dl4Meter {
    expected: usize,
    active: AtomicUsize,
    total_bytes: AtomicU64,
    start_latched: AtomicBool,
    win: SyncMutex<Dl4Win>,
}

impl Dl4Meter {
    pub fn new(expected: usize) -> Self {
        Self {
            expected: expected.max(1),
            active: AtomicUsize::new(0),
            total_bytes: AtomicU64::new(0),
            start_latched: AtomicBool::new(false),
            win: SyncMutex::new(Dl4Win::default()),
        }
    }

    pub fn on_first_byte_at(&self, leftover: usize, now: Instant) {
        if leftover > 0 {
            self.total_bytes
                .fetch_add(leftover as u64, Ordering::Relaxed);
        }
        let a = self.active.fetch_add(1, Ordering::AcqRel) + 1;
        let mut w = self.win.lock();
        w.first_active.get_or_insert(now);
        if a >= self.expected {
            w.peak_active_at.get_or_insert(now);
        }
    }

    pub fn on_chunk_at(&self, n: usize, now: Instant) {
        let cur = self.total_bytes.fetch_add(n as u64, Ordering::Relaxed) + n as u64;
        if !self.start_latched.load(Ordering::Acquire) {
            let mut w = self.win.lock();
            if w.start.is_none() {
                let peak_ready = w.peak_active_at.is_some_and(|t| {
                    now.saturating_duration_since(t) >= Duration::from_millis(120)
                });
                let fallback_ready = w.first_active.is_some_and(|t| {
                    now.saturating_duration_since(t) >= Duration::from_millis(250)
                });
                if peak_ready || fallback_ready {
                    w.start = Some((now, cur));
                    self.start_latched.store(true, Ordering::Release);
                }
            }
        }
    }

    pub fn on_done_at(&self, now: Instant, completed: bool) {
        let cur = self.total_bytes.load(Ordering::Relaxed);
        let _ = self.active.fetch_sub(1, Ordering::AcqRel);
        let mut w = self.win.lock();
        w.last_end = Some(w.last_end.map_or(now, |prev| prev.max(now)));
        if completed && w.start.is_some() && w.end.is_none() {
            w.end = Some((now, cur));
        }
    }

    pub fn mbps(&self, per_stream_target: usize, wall_elapsed_s: f64) -> f64 {
        let total = self.total_bytes.load(Ordering::Relaxed);
        if total == 0 {
            return 0.0;
        }
        let w = self.win.lock();
        if let (Some((ts, bs)), Some((te, be))) = (w.start, w.end) {
            let dur = te.saturating_duration_since(ts);
            let delta = be.saturating_sub(bs);
            if dur >= Duration::from_millis(120) && delta >= (per_stream_target as u64 / 2).max(1) {
                return r2((delta as f64 * 8.0) / (dur.as_secs_f64() * 1_000_000.0));
            }
        }
        if let (Some(t0), Some(t1)) = (w.first_active, w.last_end) {
            let dur = t1.saturating_duration_since(t0).as_secs_f64();
            if dur > 0.0 {
                return r2((total as f64 * 8.0) / (dur.max(0.001) * 1_000_000.0));
            }
        }
        r2((total as f64 * 8.0) / (wall_elapsed_s.max(0.001) * 1_000_000.0))
    }
}

struct Dl4ActiveGuard<'a> {
    meter: &'a Dl4Meter,
    finished: bool,
}

impl<'a> Dl4ActiveGuard<'a> {
    fn enter(meter: &'a Dl4Meter, leftover: usize, now: Instant) -> Self {
        meter.on_first_byte_at(leftover, now);
        Self {
            meter,
            finished: false,
        }
    }

    fn complete(mut self, now: Instant) {
        self.finished = true;
        self.meter.on_done_at(now, true);
    }
}

impl Drop for Dl4ActiveGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.meter.on_done_at(Instant::now(), false);
        }
    }
}

struct DlProbeStats {
    body_elapsed_s: f64,
    steady_bytes: usize,
    steady_elapsed_s: f64,
}

impl DlProbeStats {
    #[inline]
    fn mbps(&self) -> f64 {
        r2((self.steady_bytes as f64 * 8.0) / (self.steady_elapsed_s.max(0.001) * 1_000_000.0))
    }
}

async fn drain_chunked_body(
    s: &mut BoxedStream,
    initial: Vec<u8>,
    max_bytes: usize,
    io_timeout: Duration,
    mut on_bytes: impl FnMut(usize, usize),
) -> Result<usize> {
    let mut buf = initial;
    let mut total = 0usize;
    let mut tmp = vec![0u8; 32 * 1024];
    loop {
        while !buf.windows(2).any(|w| w == b"\r\n") {
            let n = timeout(io_timeout, s.read(&mut tmp))
                .await
                .map_err(|_| anyhow!("chunk header timeout"))??;
            if n == 0 {
                return Ok(total);
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let crlf = buf.windows(2).position(|w| w == b"\r\n").unwrap();
        let line = std::str::from_utf8(&buf[..crlf]).unwrap_or("").trim();
        let hex_part = line.split(';').next().unwrap_or("").trim();
        let sz = usize::from_str_radix(hex_part, 16).unwrap_or(0);
        buf.drain(..crlf + 2);
        if sz == 0 {
            return Ok(total);
        }
        let mut need = sz + 2;
        if !buf.is_empty() {
            let take = buf.len().min(need);
            let add = take.min(sz).min(max_bytes.saturating_sub(total));
            if add > 0 {
                total += add;
                on_bytes(add, total);
            }
            buf.drain(..take);
            need -= take;
        }
        while need > 0 {
            let want = need.min(tmp.len());
            let n = timeout(io_timeout, s.read(&mut tmp[..want]))
                .await
                .map_err(|_| anyhow!("chunk body timeout"))??;
            if n == 0 {
                return Ok(total);
            }
            let payload_add = n
                .min(need.saturating_sub(2))
                .min(max_bytes.saturating_sub(total));
            if payload_add > 0 {
                total += payload_add;
                on_bytes(payload_add, total);
            }
            need -= n;
        }
        if total >= max_bytes {
            return Ok(total);
        }
    }
}

async fn http_download_probe_with_meter(
    ob: &Arc<dyn OutboundHandler>,
    u: &ParsedHttpUrl,
    max_bytes: usize,
    stage_timeout: Duration,
    meter: Option<&Dl4Meter>,
) -> Result<DlProbeStats> {
    let mut s = dial_http_stream(ob, u, Duration::from_secs(8)).await?;
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: fletch-bench/{FLETCH_VERSION}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        u.path_query, u.host_hdr
    );
    timeout(Duration::from_secs(6), s.write_all(req.as_bytes()))
        .await
        .map_err(|_| anyhow!("DL request write timeout"))??;
    let _ = timeout(Duration::from_secs(6), s.flush()).await;
    let head = read_http_head(&mut s, Duration::from_secs(10)).await?;
    if !(200..300).contains(&head.status) {
        bail!("DL HTTP status {}", head.status);
    }
    let t_first = Instant::now();
    let expected = if head.chunked {
        max_bytes
    } else {
        head.content_length.unwrap_or(max_bytes).min(max_bytes)
    };
    let ramp_enabled = expected >= 4 * 1024 * 1024;
    let ramp_min_bytes = (expected / 4).clamp(512 * 1024, 8 * 1024 * 1024);
    let ramp_force_bytes = (expected / 3).max(ramp_min_bytes);
    let mut ramp: Option<(Instant, usize)> = None;
    let mut record_progress = |add: usize, got: usize| {
        let now = Instant::now();
        if let Some(m) = meter {
            if add > 0 {
                m.on_chunk_at(add, now);
            }
        }
        if ramp_enabled && ramp.is_none() {
            let passed_time = now.saturating_duration_since(t_first) >= Duration::from_millis(80);
            if (got >= ramp_min_bytes && passed_time) || got >= ramp_force_bytes {
                ramp = Some((now, got));
            }
        }
    };
    let (bytes, active_guard) = if head.chunked {
        let g = meter.map(|m| Dl4ActiveGuard::enter(m, 0, t_first));
        let b = drain_chunked_body(
            &mut s,
            head.leftover,
            max_bytes,
            stage_timeout,
            record_progress,
        )
        .await?;
        (b, g)
    } else {
        let target = expected;
        let mut got = head.leftover.len().min(target);
        let g = meter.map(|m| Dl4ActiveGuard::enter(m, got, t_first));
        if ramp_enabled && got >= ramp_force_bytes {
            record_progress(0, got);
        }
        let mut buf = vec![0u8; 64 * 1024];
        while got < target {
            let n = timeout(stage_timeout, s.read(&mut buf))
                .await
                .map_err(|_| anyhow!("DL read timeout at {got}/{target}"))??;
            if n == 0 {
                break;
            }
            let add = n.min(target.saturating_sub(got));
            got += add;
            record_progress(add, got);
        }
        (got, g)
    };
    let t_end = Instant::now();
    if let Some(g) = active_guard {
        g.complete(t_end);
    }
    let body_elapsed_s = t_end
        .saturating_duration_since(t_first)
        .as_secs_f64()
        .max(0.001);
    let _ = s.shutdown().await;
    if bytes == 0 {
        bail!("DL returned 0 bytes");
    }
    let (steady_bytes, steady_elapsed_s) = match ramp {
        Some((rt, rb))
            if t_end.saturating_duration_since(rt) >= Duration::from_millis(120)
                && bytes.saturating_sub(rb) >= bytes / 2 =>
        {
            (
                bytes - rb,
                t_end.saturating_duration_since(rt).as_secs_f64(),
            )
        }
        _ => (bytes, body_elapsed_s),
    };
    Ok(DlProbeStats {
        body_elapsed_s,
        steady_bytes,
        steady_elapsed_s,
    })
}

async fn http_upload_probe(
    ob: &Arc<dyn OutboundHandler>,
    u: &ParsedHttpUrl,
    ul_bytes: usize,
    stage_timeout: Duration,
) -> Result<(usize, f64)> {
    let mut s = dial_http_stream(ob, u, Duration::from_secs(8)).await?;
    let hdr = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: fletch-bench/{FLETCH_VERSION}\r\nContent-Type: application/octet-stream\r\nContent-Length: {ul_bytes}\r\nConnection: close\r\n\r\n",
        u.path_query, u.host_hdr
    );
    let t0 = Instant::now();
    timeout(Duration::from_secs(6), s.write_all(hdr.as_bytes()))
        .await
        .map_err(|_| anyhow!("UL header write timeout"))??;
    let chunk = vec![0x5Au8; 32 * 1024];
    let mut rem = ul_bytes;
    while rem > 0 {
        let n = rem.min(chunk.len());
        timeout(stage_timeout, s.write_all(&chunk[..n]))
            .await
            .map_err(|_| anyhow!("UL body write timeout"))??;
        rem -= n;
    }
    timeout(stage_timeout, s.flush())
        .await
        .map_err(|_| anyhow!("UL flush timeout"))??;
    // Wait for server response header so local kernel send buffers do not inflate UL Mbps.
    let head = read_http_head(&mut s, Duration::from_secs(12)).await?;
    let elapsed = t0.elapsed().as_secs_f64().max(0.001);
    let _ = s.shutdown().await;
    if !(200..400).contains(&head.status) {
        bail!("UL HTTP status {}", head.status);
    }
    Ok((ul_bytes, elapsed))
}

fn build_dns_query(tx_id: u16, large_probe: Option<usize>) -> Vec<u8> {
    if large_probe.is_some() {
        // Standard RFC 6891 EDNS0 (bufsize=1400, DO=1) root DNSKEY query without RFC 7830
        // option-12 padding (which public resolvers drop on unencrypted UDP/53).
        return vec![
            (tx_id >> 8) as u8,
            tx_id as u8,
            0x01,
            0x00, // RD=1
            0x00,
            0x01, // QDCOUNT=1
            0x00,
            0x00, // ANCOUNT=0
            0x00,
            0x00, // NSCOUNT=0
            0x00,
            0x01, // ARCOUNT=1 (EDNS0 OPT)
            0x00, // QNAME = "." (root)
            0x00,
            0x30, // QTYPE = DNSKEY (48)
            0x00,
            0x01, // QCLASS = IN (1)
            0x00, // OPT root name
            0x00,
            0x29, // TYPE = OPT (41)
            0x05,
            0x78, // UDP payload size = 1400
            0x00, // Extended RCODE
            0x00, // EDNS version
            0x80,
            0x00, // DO=1 (DNSSEC OK)
            0x00,
            0x00, // RDLEN = 0
        ];
    }
    let mut pkt = Vec::with_capacity(48);
    pkt.extend_from_slice(&[
        (tx_id >> 8) as u8,
        tx_id as u8,
        0x01,
        0x00,
        0x00,
        0x01,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
    ]);
    // cloudflare.com A IN
    pkt.push(10);
    pkt.extend_from_slice(b"cloudflare");
    pkt.push(3);
    pkt.extend_from_slice(b"com");
    pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
    pkt
}

fn parse_target_addr(raw: &str) -> Result<TargetAddr> {
    if let Ok(sa) = raw.trim().parse::<SocketAddr>() {
        return Ok(TargetAddr::Ip(sa));
    }
    let (h, p_str) = raw
        .trim()
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("expected HOST:PORT, got '{raw}'"))?;
    let port: u16 = p_str
        .parse()
        .with_context(|| format!("invalid port in '{raw}'"))?;
    let host = h.trim_matches(['[', ']']);
    if let Ok(ip) = host.parse::<IpAddr>() {
        Ok(TargetAddr::Ip(SocketAddr::new(ip, port)))
    } else {
        Ok(TargetAddr::Domain(host.to_string(), port))
    }
}

#[derive(Debug, Clone, Copy)]
struct UdpProbeCfg {
    count: usize,
    pace_ms: u64,
    is_dns_wire: bool,
    large_size: usize,
    micro_burst: bool,
}

async fn run_udp_probe(
    ob: &Arc<dyn OutboundHandler>,
    target: &TargetAddr,
    cfg: UdpProbeCfg,
) -> Result<UdpSummary> {
    let UdpProbeCfg {
        count,
        pace_ms,
        is_dns_wire,
        large_size,
        micro_burst,
    } = cfg;
    if !ob.support_udp() {
        return Ok(UdpSummary {
            supported: false,
            ..Default::default()
        });
    }
    let meta = Metadata::from_target(Network::Udp, "Bench", None, target.clone());
    let relay = timeout(Duration::from_secs(6), ob.dial_udp(&meta))
        .await
        .map_err(|_| anyhow!("UDP dial timeout"))??
        .conn;
    let base_id: u16 = 0x4100;
    let large_id: u16 = base_id.wrapping_sub(1);
    let sent_at = Arc::new(Mutex::new(vec![None::<Instant>; count]));
    let seen = Arc::new(Mutex::new(vec![false; count]));
    let rtts = Arc::new(Mutex::new(Vec::<u64>::with_capacity(count)));
    let ooo = Arc::new(AtomicU64::new(0));
    let large_ok = Arc::new(AtomicBool::new(false));
    let rx_done = CancellationToken::new();

    let rx_relay = relay.clone();
    let rx_sent = sent_at.clone();
    let rx_seen = seen.clone();
    let rx_rtts = rtts.clone();
    let rx_ooo = ooo.clone();
    let rx_large = large_ok.clone();
    let rx_tok = rx_done.clone();
    let rx_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        let mut max_seq: isize = -1;
        loop {
            let rec = tokio::select! {
                biased;
                _ = rx_tok.cancelled() => break,
                r = rx_relay.recv_from(&mut buf) => match r {
                    Ok(v) => v,
                    Err(_) => break,
                }
            };
            let n = rec.0;
            if n < 4 {
                continue;
            }
            let id = u16::from_be_bytes([buf[0], buf[1]]);
            if id == large_id {
                if (is_dns_wire && n >= 512) || (!is_dns_wire && n == large_size) {
                    rx_large.store(true, Ordering::Relaxed);
                }
                continue;
            }
            let seq = id.wrapping_sub(base_id) as usize;
            if seq < count {
                let mut sg = rx_seen.lock().await;
                if !sg[seq] {
                    sg[seq] = true;
                    if (seq as isize) < max_seq {
                        rx_ooo.fetch_add(1, Ordering::Relaxed);
                    } else {
                        max_seq = seq as isize;
                    }
                    let ts = rx_sent.lock().await[seq];
                    if let Some(t0) = ts {
                        rx_rtts.lock().await.push(t0.elapsed().as_micros() as u64);
                    }
                }
            }
        }
    });

    // Send up to 3 large MTU/fragmentation probes (early-exit on first echo) so random
    // packet loss does not falsely flag MTU failure, then run sequenced RTT/loss probes.
    if large_size > 0 {
        let lpkt = if is_dns_wire {
            build_dns_query(large_id, Some(large_size))
        } else {
            let mut b = vec![0xA5u8; large_size];
            b[0..2].copy_from_slice(&large_id.to_be_bytes());
            b[2..4].copy_from_slice(&[0xFE, 0xED]);
            b
        };
        for _ in 0..3 {
            let _ = timeout(Duration::from_secs(2), relay.send_to(&lpkt, target)).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
            if large_ok.load(Ordering::Relaxed) {
                break;
            }
        }
    }

    for seq in 0..count {
        let tx_id = base_id.wrapping_add(seq as u16);
        let pkt = if is_dns_wire {
            build_dns_query(tx_id, None)
        } else {
            let mut b = vec![0x5Au8; 64];
            b[0..2].copy_from_slice(&tx_id.to_be_bytes());
            b[2..4].copy_from_slice(&[0xFE, 0xED]);
            b
        };
        sent_at.lock().await[seq] = Some(Instant::now());
        if timeout(Duration::from_secs(2), relay.send_to(&pkt, target))
            .await
            .is_err()
        {
            break;
        }
        // Micro-burst mode: emit 4 zero-sleep packets back-to-back every 8th probe
        // (seq % 8 in 0..3 => zero sleep; seq % 8 == 3 finishes the 4-packet burst).
        let in_zero_sleep_burst = micro_burst && (seq % 8) < 3;
        if pace_ms > 0 && !in_zero_sleep_burst {
            tokio::time::sleep(Duration::from_millis(pace_ms)).await;
        }
    }

    // Drain trailing echoes: exit immediately once complete, extend up to 2.4s while packets
    // are still arriving (absorbs TCP/H2 RTO retransmits on busy CI VMs), or stop after 900ms quiet.
    let hard_deadline = Instant::now() + Duration::from_millis(2400);
    let mut prev_got = rtts.lock().await.len();
    let mut last_progress = Instant::now();
    while Instant::now() < hard_deadline {
        let got = rtts.lock().await.len();
        if got >= count && (large_size == 0 || large_ok.load(Ordering::Relaxed)) {
            break;
        }
        if got > prev_got {
            prev_got = got;
            last_progress = Instant::now();
        } else if last_progress.elapsed() >= Duration::from_millis(900) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    rx_done.cancel();
    let _ = timeout(Duration::from_millis(200), rx_task).await;

    let mut samples = rtts.lock().await.clone();
    samples.sort_unstable();
    let rcvd = samples.len();
    let loss_pct = if count == 0 {
        0.0
    } else {
        r2((count.saturating_sub(rcvd) as f64) * 100.0 / count as f64)
    };
    let p50 = pct_ms(&samples, 0.50);
    let p95 = pct_ms(&samples, 0.95);
    let p99 = pct_ms(&samples, 0.99);
    Ok(UdpSummary {
        supported: true,
        sent: count,
        rcvd,
        loss_pct,
        ooo: ooo.load(Ordering::Relaxed) as usize,
        large_ok: large_ok.load(Ordering::Relaxed),
        p50_ms: p50,
        p95_ms: p95,
        p99_ms: p99,
        jitter_ms: r2((p95 - p50).max(0.0)),
    })
}

fn compute_row_score(row: &ModeBenchRow, max_dl4: f64, max_ul1: f64) -> f64 {
    if row.ttfb.ok == 0 && row.dl_4x_mbps <= 0.0 {
        return 0.0;
    }
    let ok_ratio = if row.ttfb.total > 0 {
        row.ttfb.ok as f64 / row.ttfb.total as f64
    } else {
        1.0
    };
    let dl_norm = if max_dl4 > 0.0 {
        (row.dl_4x_mbps / max_dl4).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let ul_norm = if max_ul1 > 0.0 {
        (row.ul_1x_mbps / max_ul1).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let lat_norm = if row.ttfb.p50_ms > 0.0 {
        (1.0 / (1.0 + row.ttfb.p50_ms / 150.0)).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let udp_rel = if row.udp_idle.supported && row.udp_idle.sent > 0 {
        let mtu = if row.udp_idle.large_ok { 1.0 } else { 0.75 };
        (1.0 - row.udp_idle.loss_pct / 100.0).clamp(0.0, 1.0)
            * (1.0 - row.under_load.udp_loss_pct / 200.0).clamp(0.0, 1.0)
            * mtu
    } else {
        0.8
    };
    let bloat_norm = (1.0 / (1.0 + row.under_load.tcp_bloat_ms / 120.0)).clamp(0.0, 1.0);
    r2(ok_ratio
        * (dl_norm * 30.0 + ul_norm * 10.0 + udp_rel * 25.0 + lat_norm * 20.0 + bloat_norm * 15.0))
}

fn score_impair_scenario_mode(
    m: &ImpairModeMetrics,
    max_dl1: f64,
    max_dl4: f64,
    max_ul1: f64,
) -> f64 {
    let dl1_norm = if max_dl1 > 0.0 {
        (m.dl_mbps / max_dl1).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let dl4_norm = if max_dl4 > 0.0 {
        (m.dl_4x_mbps / max_dl4).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let scale_pen = if m.dl_mbps > 1.0 && m.dl_4x_mbps < m.dl_mbps {
        (m.dl_4x_mbps / m.dl_mbps).clamp(0.5, 1.0)
    } else {
        1.0
    };
    let dl_score = (0.35 * dl1_norm + 0.65 * dl4_norm) * scale_pen;
    let ul_norm = if max_ul1 > 0.0 {
        (m.ul_1x_mbps / max_ul1).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let lat_p50 = if m.ttfb_p50_ms > 0.0 {
        (1.0 / (1.0 + m.ttfb_p50_ms / 150.0)).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let lat_p95 = if m.ttfb_p95_ms > 0.0 {
        (1.0 / (1.0 + m.ttfb_p95_ms / 250.0)).clamp(0.0, 1.0)
    } else {
        lat_p50
    };
    let lat_norm = 0.55 * lat_p50 + 0.45 * lat_p95;
    let idle_rel = (1.0 - m.udp_loss_pct / 100.0).clamp(0.0, 1.0);
    let load_rel = (1.0 - m.loaded_udp_loss_pct / 100.0).clamp(0.0, 1.0);
    let mtu_factor = if m.udp_large_ok { 1.0 } else { 0.75 };
    let udp_rel = (0.55 * idle_rel + 0.45 * load_rel) * mtu_factor;
    let bloat_norm = (1.0 / (1.0 + m.loaded_tcp_bloat_ms / 100.0)).clamp(0.0, 1.0);
    m.tcp_ok_rate
        * (dl_score * 24.0 + ul_norm * 10.0 + lat_norm * 18.0 + udp_rel * 30.0 + bloat_norm * 18.0)
}

fn compute_impairment_mode_scores(impairment: &[ImpairScenarioRow]) -> HashMap<String, f64> {
    if impairment.is_empty() {
        return HashMap::new();
    }
    let max_modes = impairment.iter().map(|s| s.modes.len()).max().unwrap_or(0);
    let has_full_subset = max_modes > 0 && impairment.iter().any(|s| s.modes.len() == max_modes);
    let mut full_totals: HashMap<String, (f64, usize)> = HashMap::new();
    let mut all_totals: HashMap<String, (f64, usize)> = HashMap::new();
    let mut fail_penalties: HashMap<String, f64> = HashMap::new();
    for sc in impairment {
        let max_dl1 = sc.modes.iter().map(|m| m.dl_mbps).fold(0.0f64, f64::max);
        let max_dl4 = sc.modes.iter().map(|m| m.dl_4x_mbps).fold(0.0f64, f64::max);
        let max_ul1 = sc.modes.iter().map(|m| m.ul_1x_mbps).fold(0.0f64, f64::max);
        let is_full = !has_full_subset || sc.modes.len() == max_modes;
        for m in &sc.modes {
            let s = score_impair_scenario_mode(m, max_dl1, max_dl4, max_ul1);
            let e_all = all_totals.entry(m.mode_tag.clone()).or_insert((0.0, 0));
            e_all.0 += s;
            e_all.1 += 1;
            if is_full {
                let e_full = full_totals.entry(m.mode_tag.clone()).or_insert((0.0, 0));
                e_full.0 += s;
                e_full.1 += 1;
            } else if m.tcp_ok_rate < 0.99 {
                let p = fail_penalties.entry(m.mode_tag.clone()).or_insert(0.0);
                *p += (1.0 - m.tcp_ok_rate) * 20.0;
            }
        }
    }
    let source = if !full_totals.is_empty() {
        &full_totals
    } else {
        &all_totals
    };
    let mut out = HashMap::with_capacity(source.len());
    for (k, (sum, cnt)) in source {
        if *cnt > 0 {
            let pen = fail_penalties.get(k).copied().unwrap_or(0.0);
            out.insert(k.clone(), r2((sum / *cnt as f64 - pen).max(0.0)));
        }
    }
    for (k, (sum, cnt)) in &all_totals {
        if !out.contains_key(k) && *cnt > 0 {
            out.insert(k.clone(), r2(sum / *cnt as f64));
        }
    }
    out
}

fn recommend_mode_from_impairment(impairment: &[ImpairScenarioRow]) -> Option<String> {
    let scores = compute_impairment_mode_scores(impairment);
    scores
        .into_iter()
        .max_by(|(ka, sa), (kb, sb)| sa.total_cmp(sb).then_with(|| kb.cmp(ka)))
        .map(|(k, _)| k)
}

fn finalize_scores_and_diagnosis(
    rows: &mut [ModeBenchRow],
    impairment: &[ImpairScenarioRow],
) -> (Option<String>, Vec<String>) {
    let max_dl4 = rows.iter().map(|r| r.dl_4x_mbps).fold(0.0f64, f64::max);
    let max_ul1 = rows.iter().map(|r| r.ul_1x_mbps).fold(0.0f64, f64::max);
    for r in rows.iter_mut() {
        r.score = compute_row_score(r, max_dl4, max_ul1);
    }
    let mut diag = Vec::new();
    let imp_scores = compute_impairment_mode_scores(impairment);
    let recommended = if rows.is_empty() {
        recommend_mode_from_impairment(impairment)
    } else if imp_scores.is_empty() {
        rows.iter()
            .filter(|r| r.status != "failed")
            .max_by(|a, b| {
                a.score
                    .total_cmp(&b.score)
                    .then_with(|| b.mode_tag.cmp(&a.mode_tag))
            })
            .map(|r| r.mode_tag.clone())
    } else {
        rows.iter()
            .filter(|r| r.status != "failed")
            .map(|r| {
                let combined = match imp_scores.get(&r.mode_tag) {
                    Some(&is) => 0.35 * r.score + 0.65 * is,
                    None => r.score,
                };
                (r.mode_tag.as_str(), combined)
            })
            .max_by(|(ka, sa), (kb, sb)| sa.total_cmp(sb).then_with(|| kb.cmp(ka)))
            .map(|(k, _)| k.to_string())
            .or_else(|| recommend_mode_from_impairment(impairment))
    };

    let find = |tag: &str| rows.iter().find(|r| r.mode_tag == tag);
    if let Some(q) = find("quic") {
        if q.status == "failed" || q.ttfb.ok == 0 {
            diag.push("QUIC/UDP carrier timed out or is blocked on this path; prefer 'hybrid' or 'h2'/'tcp'.".into());
        } else if let Some(hyb) = find("hybrid") {
            let q_loss = q.udp_idle.loss_pct.max(q.under_load.udp_loss_pct);
            let h_loss = hyb.udp_idle.loss_pct.max(hyb.under_load.udp_loss_pct);
            if q_loss >= h_loss + 5.0 {
                diag.push(format!(
                    "ISP UDP QoS detected: QUIC UDP loss reached {:.1}% vs {:.1}% on hybrid (stream UDP); recommend network=auto + udp-relay-mode=stream.",
                    q_loss, h_loss
                ));
            }
        }
    }
    if let (Some(q), Some(h2)) = (find("quic"), find("h2")) {
        if q.dl_4x_mbps > h2.dl_4x_mbps * 1.25 && h2.dl_4x_mbps > 0.0 {
            diag.push(format!(
                "QUIC 4x download ({:.1} Mbps) beats H2 ({:.1} Mbps) by {:.0}%; keeping TCP on QUIC/auto maximizes throughput.",
                q.dl_4x_mbps,
                h2.dl_4x_mbps,
                (q.dl_4x_mbps - h2.dl_4x_mbps) * 100.0 / h2.dl_4x_mbps
            ));
        }
    }
    for r in rows.iter().filter(|r| r.status != "failed") {
        if r.dl_1x_mbps > 1.0 && r.dl_4x_mbps > r.dl_1x_mbps * 1.9 {
            diag.push(format!(
                "[{}] 4x DL ({:.1} Mbps) is {:.1}x single-stream ({:.1} Mbps): per-flow BDP/window or ISP single-flow policing limits 1x speed.",
                r.mode_tag,
                r.dl_4x_mbps,
                r.dl_4x_mbps / r.dl_1x_mbps,
                r.dl_1x_mbps
            ));
        }
        if r.under_load.tcp_bloat_ms > 100.0 {
            diag.push(format!(
                "[{}] Under-load TCP P95 jumped +{:.1} ms over idle P50 (bufferbloat under 4x bulk load).",
                r.mode_tag, r.under_load.tcp_bloat_ms
            ));
        }
        if r.udp_idle.supported && r.udp_idle.rcvd > 0 && !r.udp_idle.large_ok {
            diag.push(format!(
                "[{}] Small UDP succeeded ({}/{}) but large UDP probe failed (check MTU/fragmentation).",
                r.mode_tag, r.udp_idle.rcvd, r.udp_idle.sent
            ));
        }
        if r.udp_idle.supported
            && r.under_load.udp_loss_pct >= r.udp_idle.loss_pct + 5.0
            && r.under_load.udp_loss_pct >= 5.0
        {
            diag.push(format!(
                "[{}] Under-load UDP loss jumped to {:.1}% (vs {:.1}% idle) during 4x bulk download.",
                r.mode_tag, r.under_load.udp_loss_pct, r.udp_idle.loss_pct
            ));
        }
    }
    for r in rows.iter().filter(|r| !r.errors.is_empty()) {
        diag.push(format!(
            "[{}] status={} errors: {}",
            r.mode_tag,
            r.status,
            r.errors.join("; ")
        ));
    }
    for sc in impairment {
        let q = sc.modes.iter().find(|m| m.mode_tag == "quic");
        let h = sc.modes.iter().find(|m| m.mode_tag == "hybrid");
        let best_tcp = sc
            .modes
            .iter()
            .filter(|m| matches!(m.mode_tag.as_str(), "h2" | "tcp"))
            .max_by(|a, b| a.dl_4x_mbps.total_cmp(&b.dl_4x_mbps));
        if let (Some(q), Some(h)) = (q, h) {
            if sc.udp_blocked && q.tcp_ok_rate == 0.0 && h.tcp_ok_rate >= 0.99 {
                diag.push(format!(
                    "UDP Blackhole [{}]: pure QUIC failed (0% TCP OK), while hybrid fell back cleanly to {} with {:.0}% TCP OK and {:.1}% UDP loss.",
                    sc.scenario, h.carrier_used, h.tcp_ok_rate * 100.0, h.udp_loss_pct
                ));
            } else if q.udp_loss_pct >= h.udp_loss_pct + 5.0 {
                if sc.scenario == "CrossRegion-BurstQoS" || sc.udp_burst_len >= 4 {
                    diag.push(format!(
                        "CrossRegion Burst QoS [{}]: burst-{} UDP policing caused {:.1}% idle / {:.1}% loaded UDP loss on QUIC vs {:.1}% / {:.1}% on hybrid (stream UDP).",
                        sc.scenario,
                        sc.udp_burst_len.max(1),
                        q.udp_loss_pct,
                        q.loaded_udp_loss_pct,
                        h.udp_loss_pct,
                        h.loaded_udp_loss_pct
                    ));
                } else {
                    diag.push(format!(
                        "Impairment [{}]: hybrid kept UDP loss at {:.1}% vs {:.1}% on pure QUIC.",
                        sc.scenario, h.udp_loss_pct, q.udp_loss_pct
                    ));
                }
            }
        }
        if let Some(cap) = sc.udp_rate_cap_mbps {
            if let (Some(q), Some(t)) = (q, best_tcp) {
                if t.dl_mbps > q.dl_mbps * 1.25 || t.dl_4x_mbps > q.dl_4x_mbps * 1.25 {
                    diag.push(format!(
                        "CrossRegion UDP Rate Cap [{}]: {:.0} Mbps UDP policer capped QUIC to {:.1} Mbps (4x {:.1} Mbps), while uncapped {} reached {:.1} Mbps (4x {:.1} Mbps); prefer h2/tcp when ISP throttles UDP.",
                        sc.scenario,
                        cap,
                        q.dl_mbps,
                        q.dl_4x_mbps,
                        t.mode_tag,
                        t.dl_mbps,
                        t.dl_4x_mbps
                    ));
                }
            }
        }
        if (sc.scenario == "CrossRegion-LongHaul" || sc.rtt_ms >= 140) && !sc.udp_blocked {
            if let Some(top) = sc
                .modes
                .iter()
                .filter(|m| m.dl_mbps > 0.0 && m.dl_4x_mbps > 0.0)
                .max_by(|a, b| a.dl_4x_mbps.total_cmp(&b.dl_4x_mbps))
            {
                let ratio = top.dl_4x_mbps / top.dl_mbps.max(0.01);
                diag.push(format!(
                    "CrossRegion High-BDP [{}] (RTT {}ms): top mode '{}' achieved {:.1} Mbps (1x) -> {:.1} Mbps (4x, {:.2}x per-mode scaling).",
                    sc.scenario,
                    sc.rtt_ms,
                    top.mode_tag,
                    top.dl_mbps,
                    top.dl_4x_mbps,
                    ratio
                ));
            }
        }
        for m in &sc.modes {
            if m.tcp_ok_rate > 0.0 && m.loaded_tcp_bloat_ms > 100.0 {
                diag.push(format!(
                    "Impairment [{} / {}]: under-load TCP P95 jumped +{:.1} ms over idle P95 (bufferbloat under 4x bulk load).",
                    sc.scenario, m.mode_tag, m.loaded_tcp_bloat_ms
                ));
            }
            if m.udp_loss_pct < 100.0 && !m.udp_large_ok {
                diag.push(format!(
                    "Impairment [{} / {}]: small UDP succeeded ({:.1}% loss) but 1200B large UDP probe failed (check MTU/fragmentation).",
                    sc.scenario, m.mode_tag, m.udp_loss_pct
                ));
            }
            if matches!(m.mode_tag.as_str(), "auto" | "hybrid")
                && m.carrier_used.starts_with("quic")
            {
                if let Some(t) = best_tcp {
                    if t.dl_4x_mbps > 0.0
                        && (m.dl_4x_mbps < t.dl_4x_mbps * 0.5 || m.dl_mbps < t.dl_mbps * 0.5)
                    {
                        diag.push(format!(
                            "Degraded-QUIC Trap [{} / {}]: stayed on '{}' ({:.1}/{:.1} Mbps 1x/4x, {:+.1} ms bloat) while {} reached {:.1}/{:.1} Mbps.",
                            sc.scenario,
                            m.mode_tag,
                            m.carrier_used,
                            m.dl_mbps,
                            m.dl_4x_mbps,
                            m.loaded_tcp_bloat_ms,
                            t.mode_tag,
                            t.dl_mbps,
                            t.dl_4x_mbps
                        ));
                    }
                }
            }
            if m.dl_mbps > 5.0 && m.dl_4x_mbps > 0.0 && m.dl_4x_mbps < m.dl_mbps * 0.85 {
                diag.push(format!(
                    "Negative 4x Scaling [{} / {}]: 4x DL ({:.1} Mbps) dropped to {:.2}x of 1x DL ({:.1} Mbps).",
                    sc.scenario,
                    m.mode_tag,
                    m.dl_4x_mbps,
                    m.dl_4x_mbps / m.dl_mbps,
                    m.dl_mbps
                ));
            }
        }
    }
    if diag.is_empty() {
        diag.push("All tested modes performed within healthy loss and latency bounds.".into());
    }
    (recommended, diag)
}

async fn run_live_bench(opts: BenchLiveOpts) -> Result<BenchReport> {
    let proxies = load_target_proxies(
        opts.config.as_deref(),
        opts.url.as_deref(),
        opts.node.as_deref(),
        opts.all_nodes,
    )?;
    let dl_url = parse_http_url(&opts.dl_url)?;
    let ul_url = parse_http_url(&opts.ul_url)?;
    let ping_url = parse_http_url(&opts.ping_url)?;
    let udp_target = parse_target_addr(&opts.udp_target)?;
    let dl_bytes = opts.dl_bytes.unwrap_or(if opts.quick {
        2_097_152
    } else if opts.heavy {
        33_554_432
    } else {
        8_388_608
    });
    let is_default_ping = opts.ping_url.trim() == "http://cp.cloudflare.com/generate_204";
    let is_default_dl = opts
        .dl_url
        .trim()
        .starts_with("https://speed.cloudflare.com/__down");
    let is_default_ul = opts.ul_url.trim() == "https://speed.cloudflare.com/__up";
    let halo_bench_ping = parse_http_url(&format!("http://{HALO_BENCH_TCP_TARGET}/generate_204"))?;
    let halo_bench_dl = parse_http_url(&format!(
        "http://{HALO_BENCH_TCP_TARGET}/__down?bytes={dl_bytes}"
    ))?;
    let halo_bench_ul = parse_http_url(&format!("http://{HALO_BENCH_TCP_TARGET}/__up"))?;
    let ul_bytes = opts.ul_bytes.unwrap_or(if opts.quick {
        524_288
    } else if opts.heavy {
        4 * 1024 * 1024
    } else {
        2_097_152
    });
    let udp_count = opts.udp_count.unwrap_or(if opts.quick {
        20
    } else if opts.heavy {
        100
    } else {
        40
    });
    let warm_rounds = opts.rounds.unwrap_or(if opts.quick {
        8
    } else if opts.heavy {
        32
    } else {
        16
    });

    let all_non_loopback = !proxies.is_empty()
        && proxies.iter().all(|p| {
            !matches!(
                p.server.trim().trim_matches(['[', ']']),
                "127.0.0.1" | "::1" | "localhost"
            )
        });
    if all_non_loopback {
        let (eg4, eg6) = crate::inbound::tun::win_route::detect_physical_egress_for_bench();
        if eg4 != 0 || eg6 != 0 {
            eprintln!(
                "[bench] active TUN detected; bound physical egress NIC (ipv4_if={eg4}, ipv6_if={eg6}) for direct live measurement"
            );
        }
    }

    let physical_ns: Vec<String> = ["223.5.5.5", "119.29.29.29", "1.1.1.1", "8.8.8.8"]
        .into_iter()
        .map(String::from)
        .collect();
    let dns_cfg = DnsConfig {
        default_nameserver: physical_ns.clone(),
        nameserver: physical_ns,
        ..DnsConfig::default()
    };
    let dns = DnsResolver::new(
        &dns_cfg,
        &HashMap::new(),
        Arc::new(GeoDatabase::open(Path::new("."))),
        false,
    );

    let mut rows = Vec::new();
    for base in &proxies {
        let variants = expand_matrix_variants(base, opts.matrix.as_deref());
        for (mode_tag, cfg) in variants {
            eprintln!(
                "[bench] live testing '{}' (proto={}, net={}, udp-mode={}, flow={})...",
                cfg.name,
                cfg.proto,
                cfg.network.as_deref().unwrap_or("default"),
                cfg.udp_relay_mode.as_deref().unwrap_or("auto"),
                cfg.flow.as_deref().unwrap_or("auto")
            );
            let mut row = ModeBenchRow {
                label: cfg.name.clone(),
                node_name: base.name.clone(),
                proto: cfg.proto.clone(),
                mode_tag: mode_tag.clone(),
                network: cfg.network.clone().unwrap_or_else(|| "default".into()),
                udp_relay_mode: cfg.udp_relay_mode.clone().unwrap_or_else(|| "auto".into()),
                flow: cfg.flow.clone().unwrap_or_else(|| "auto".into()),
                status: "ok".into(),
                ..Default::default()
            };
            let ob = match build_outbound(&cfg, dns.clone(), true) {
                Ok(o) => o,
                Err(e) => {
                    row.status = "failed".into();
                    row.errors.push(format!("build outbound: {e:#}"));
                    rows.push(row);
                    continue;
                }
            };

            // 1. Cold + Warm TTFB
            let probe_to = Duration::from_secs(6);
            let cold_res = http_ttfb_probe(&ob, &ping_url, probe_to).await;
            if cfg.proto.eq_ignore_ascii_case("halo") && !peer_has_v21(&cfg.name) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let v21_after_cold = peer_has_v21(&cfg.name);
            match cold_res {
                Ok(us) => row.cold_ttfb_ms = Some(r2(us as f64 / 1000.0)),
                Err(_) if v21_after_cold && is_default_ping => {
                    match http_ttfb_probe(&ob, &halo_bench_ping, probe_to).await {
                        Ok(us) => row.cold_ttfb_ms = Some(r2(us as f64 / 1000.0)),
                        Err(e) => row.errors.push(format!("cold ttfb: {e}")),
                    }
                }
                Err(e) => row.errors.push(format!("cold ttfb: {e}")),
            }
            let eff_ping = if peer_has_v21(&cfg.name) && is_default_ping {
                &halo_bench_ping
            } else {
                &ping_url
            };
            let mut warm_us = Vec::with_capacity(warm_rounds);
            let mut consec_fail = 0usize;
            for _ in 0..warm_rounds {
                match http_ttfb_probe(&ob, eff_ping, probe_to).await {
                    Ok(us) => {
                        warm_us.push(us);
                        consec_fail = 0;
                    }
                    Err(e) => {
                        consec_fail += 1;
                        if row.errors.len() < 4 {
                            row.errors.push(format!("ttfb: {e}"));
                        }
                        if consec_fail >= 3 && warm_us.is_empty() {
                            break;
                        }
                    }
                }
            }
            row.ttfb = summarize_latencies(warm_us, warm_rounds);

            // 2. Idle UDP loss / OOO / RTT / 1200B PMTU probe (native aid=0 echo on Halo 0.20+ servers)
            let use_halo_echo = opts.udp_target.trim() == "1.1.1.1:53"
                && snapshot_halo_pool(&cfg.name)
                    .and_then(|p| p.get("peerV20").and_then(|v| v.as_bool()))
                    == Some(true);
            let effective_udp_target = if use_halo_echo {
                TargetAddr::Ip(HALO_ECHO_TARGET)
            } else {
                udp_target.clone()
            };
            let use_dns_wire = !use_halo_echo;
            match run_udp_probe(
                &ob,
                &effective_udp_target,
                UdpProbeCfg {
                    count: udp_count,
                    pace_ms: 15,
                    is_dns_wire: use_dns_wire,
                    large_size: 1200,
                    micro_burst: false,
                },
            )
            .await
            {
                Ok(u) => row.udp_idle = u,
                Err(e) => {
                    row.udp_idle = UdpSummary {
                        supported: ob.support_udp(),
                        sent: udp_count,
                        loss_pct: 100.0,
                        ..Default::default()
                    };
                    row.errors.push(format!("udp idle: {e}"));
                }
            }

            // 3. Throughput (1x DL, 1x UL, 4x DL + concurrent under-load bufferbloat & UDP)
            if row.ttfb.ok > 0 || row.cold_ttfb_ms.is_some() {
                let v21 = peer_has_v21(&cfg.name);
                let eff_dl = if v21 && is_default_dl {
                    &halo_bench_dl
                } else {
                    &dl_url
                };
                let eff_ul = if v21 && is_default_ul {
                    &halo_bench_ul
                } else {
                    &ul_url
                };
                let eff_ping_load = if v21 && is_default_ping {
                    &halo_bench_ping
                } else {
                    &ping_url
                };
                let mut dl4_url = eff_dl.clone();
                let mut dl4_bytes = dl_bytes;
                match http_download_probe_with_meter(
                    &ob,
                    eff_dl,
                    dl_bytes,
                    Duration::from_secs(20),
                    None,
                )
                .await
                {
                    Ok(st) => {
                        row.dl_1x_mbps = st.mbps();
                        if v21 && is_default_dl && opts.dl_bytes.is_none() && !opts.quick {
                            let adaptive_bytes = if opts.heavy && st.body_elapsed_s < 0.85 {
                                100_663_296
                            } else if !opts.heavy && st.body_elapsed_s < 0.22 {
                                67_108_864
                            } else if !opts.heavy && st.body_elapsed_s < 0.85 {
                                33_554_432
                            } else {
                                dl_bytes
                            };
                            if adaptive_bytes > dl_bytes {
                                if let Ok(adapt_url) = parse_http_url(&format!(
                                    "http://{HALO_BENCH_TCP_TARGET}/__down?bytes={adaptive_bytes}"
                                )) {
                                    if let Ok(st2) = http_download_probe_with_meter(
                                        &ob,
                                        &adapt_url,
                                        adaptive_bytes,
                                        Duration::from_secs(25),
                                        None,
                                    )
                                    .await
                                    {
                                        row.dl_1x_mbps = st2.mbps();
                                        dl4_url = adapt_url;
                                        dl4_bytes = adaptive_bytes;
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => row.errors.push(format!("dl 1x: {e}")),
                }
                match http_upload_probe(&ob, eff_ul, ul_bytes, Duration::from_secs(20)).await {
                    Ok((b, el)) => row.ul_1x_mbps = r2((b as f64 * 8.0) / (el * 1_000_000.0)),
                    Err(e) => row.errors.push(format!("ul 1x: {e}")),
                }

                // 4x Download + concurrent TCP & UDP loaded probe
                let load_stop = Arc::new(AtomicBool::new(false));
                let dl4_meter = Arc::new(Dl4Meter::new(4));
                let t_dl4 = Instant::now();
                let mut dl_tasks = Vec::with_capacity(4);
                for _ in 0..4 {
                    let obc = ob.clone();
                    let u = dl4_url.clone();
                    let meter = dl4_meter.clone();
                    dl_tasks.push(tokio::spawn(async move {
                        let _ = http_download_probe_with_meter(
                            &obc,
                            &u,
                            dl4_bytes,
                            Duration::from_secs(25),
                            Some(&meter),
                        )
                        .await;
                    }));
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
                let load_tcp_n = if opts.quick {
                    4
                } else if opts.heavy {
                    12
                } else {
                    6
                };
                let load_udp_n = if opts.quick {
                    12
                } else if opts.heavy {
                    40
                } else {
                    20
                };
                let ob_t = ob.clone();
                let pu_l = eff_ping_load.clone();
                let st_t = load_stop.clone();
                let tcp_load_fut = tokio::spawn(async move {
                    let mut v = Vec::with_capacity(load_tcp_n);
                    for _ in 0..load_tcp_n {
                        if st_t.load(Ordering::Relaxed) {
                            break;
                        }
                        if let Ok(us) = http_ttfb_probe(&ob_t, &pu_l, Duration::from_secs(6)).await
                        {
                            v.push(us);
                        }
                    }
                    v
                });
                let ob_u = ob.clone();
                let ut_l = effective_udp_target.clone();
                let udp_load_fut = tokio::spawn(async move {
                    run_udp_probe(
                        &ob_u,
                        &ut_l,
                        UdpProbeCfg {
                            count: load_udp_n,
                            pace_ms: 20,
                            is_dns_wire: use_dns_wire,
                            large_size: 0,
                            micro_burst: false,
                        },
                    )
                    .await
                });

                for t in dl_tasks {
                    let _ = t.await;
                }
                let dl4_el = t_dl4.elapsed().as_secs_f64().max(0.001);
                row.dl_4x_mbps = dl4_meter.mbps(dl4_bytes, dl4_el);
                load_stop.store(true, Ordering::Relaxed);
                let mut loaded_tcp = tcp_load_fut.await.unwrap_or_default();
                loaded_tcp.sort_unstable();
                let lt_p95 = pct_ms(&loaded_tcp, 0.95);
                let lu = udp_load_fut.await.ok().and_then(Result::ok);
                row.under_load = LoadedSummary {
                    tcp_p95_ms: lt_p95,
                    tcp_bloat_ms: r2((lt_p95 - row.ttfb.p50_ms).max(0.0)),
                    udp_loss_pct: lu.as_ref().map_or(100.0, |x| x.loss_pct),
                    udp_p95_ms: lu.as_ref().map_or(0.0, |x| x.p95_ms),
                };
            }

            row.halo_pool = snapshot_halo_pool(&cfg.name);
            row.status = if row.ttfb.ok == 0 && row.dl_4x_mbps <= 0.0 {
                "failed".into()
            } else if !row.errors.is_empty() {
                "partial".into()
            } else {
                "ok".into()
            };
            rows.push(row);
            drop(ob);
        }
    }

    let (recommended_mode, diagnosis) = finalize_scores_and_diagnosis(&mut rows, &[]);
    Ok(BenchReport {
        schema_version: 1,
        fletch_version: FLETCH_VERSION.to_string(),
        timestamp_utc: chrono::Utc::now().to_rfc3339(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        suite: "live".into(),
        rss_mb: process_rss_mb(),
        rows,
        impairment: Vec::new(),
        recommended_mode,
        diagnosis,
    })
}

// ==================== Local Deterministic Loopback + L4 Impairment Suite ====================

const UDP_BUCKET_CAPACITY_BYTES: f64 = 16.0 * 1024.0;
const TCP_MSS_BYTES: usize = 1460;

#[inline]
fn jittered_one_way_ms(ow: u64, jit: u64, prng: &mut u64) -> u64 {
    if ow == 0 {
        return 0;
    }
    if jit == 0 {
        return ow;
    }
    let span = jit.saturating_mul(2).saturating_add(1);
    let delta = xorshift64(prng) % span;
    ow.saturating_add(delta).saturating_sub(jit).max(1)
}

struct LocalImpairCtrl {
    one_way_ms: AtomicU64,
    jitter_ms: AtomicU64,
    udp_loss_bps: AtomicU64,
    udp_ul_loss_bps: AtomicU64,
    udp_burst_len: AtomicU64,
    udp_rate_kbps: AtomicU64,
    tcp_loss_bps: AtomicU64,
    udp_blackhole: AtomicBool,
    epoch: AtomicU64,
    udp_ul_bucket: SyncMutex<(Instant, f64)>,
    udp_dl_bucket: SyncMutex<(Instant, f64)>,
}

impl LocalImpairCtrl {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            one_way_ms: AtomicU64::new(1),
            jitter_ms: AtomicU64::new(0),
            udp_loss_bps: AtomicU64::new(0),
            udp_ul_loss_bps: AtomicU64::new(0),
            udp_burst_len: AtomicU64::new(1),
            udp_rate_kbps: AtomicU64::new(0),
            tcp_loss_bps: AtomicU64::new(0),
            udp_blackhole: AtomicBool::new(false),
            epoch: AtomicU64::new(1),
            udp_ul_bucket: SyncMutex::new((now, UDP_BUCKET_CAPACITY_BYTES)),
            udp_dl_bucket: SyncMutex::new((now, UDP_BUCKET_CAPACITY_BYTES)),
        }
    }

    fn apply_scenario(&self, sc: &ImpairScenarioDef) {
        self.one_way_ms.store(sc.one_way_ms, Ordering::Relaxed);
        self.jitter_ms.store(sc.jitter_ms, Ordering::Relaxed);
        self.udp_loss_bps
            .store(sc.udp_dl_loss_bps, Ordering::Relaxed);
        self.udp_ul_loss_bps
            .store(sc.udp_ul_loss_bps, Ordering::Relaxed);
        self.udp_burst_len
            .store(sc.udp_burst_len.max(1), Ordering::Relaxed);
        self.udp_rate_kbps
            .store(sc.udp_rate_kbps, Ordering::Relaxed);
        self.tcp_loss_bps.store(sc.tcp_loss_bps, Ordering::Relaxed);
        self.udp_blackhole.store(sc.udp_blocked, Ordering::Relaxed);
        self.reset_state();
    }

    fn reset_state(&self) {
        self.epoch.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        *self.udp_ul_bucket.lock() = (now, UDP_BUCKET_CAPACITY_BYTES);
        *self.udp_dl_bucket.lock() = (now, UDP_BUCKET_CAPACITY_BYTES);
    }

    #[inline]
    fn take_bucket_tokens(&self, bucket: &SyncMutex<(Instant, f64)>, pkt_len: usize) -> bool {
        let rate_kbps = self.udp_rate_kbps.load(Ordering::Relaxed);
        if rate_kbps == 0 {
            return true;
        }
        let refill_bps = rate_kbps as f64 * 1000.0 / 8.0;
        let cost = pkt_len as f64;
        let now = Instant::now();
        let mut g = bucket.lock();
        let dt = now.saturating_duration_since(g.0).as_secs_f64();
        g.0 = now;
        g.1 = (g.1 + dt * refill_bps).min(UDP_BUCKET_CAPACITY_BYTES);
        if g.1 >= cost {
            g.1 -= cost;
            true
        } else {
            false
        }
    }

    #[inline]
    fn take_udp_ul_tokens(&self, pkt_len: usize) -> bool {
        self.take_bucket_tokens(&self.udp_ul_bucket, pkt_len)
    }

    #[inline]
    fn take_udp_dl_tokens(&self, pkt_len: usize) -> bool {
        self.take_bucket_tokens(&self.udp_dl_bucket, pkt_len)
    }
}

const BURST_WINDOW_MS: u64 = 500;

#[derive(Default)]
struct BurstPolicer {
    rem: u64,
    until: Option<Instant>,
}

impl BurstPolicer {
    #[inline]
    fn reset(&mut self) {
        self.rem = 0;
        self.until = None;
    }

    #[inline]
    fn should_drop(&mut self, loss_bps: u64, burst_len: u64, prng: &mut u64, now: Instant) -> bool {
        if loss_bps == 0 {
            self.reset();
            return false;
        }
        if loss_bps >= 10_000 {
            return true;
        }
        if self.rem > 0 {
            if self.until.is_some_and(|u| now <= u) {
                self.rem -= 1;
                if self.rem == 0 {
                    self.until = None;
                }
                return true;
            }
            self.reset();
        }
        let bl = burst_len.max(1);
        // Compensate renewal-process drop dilution so steady-state burst loss matches nominal loss_bps:
        // L = (B * p) / (1 + (B - 1) * p)  =>  p = L / (B - (B - 1) * L).
        let denom = bl
            .saturating_mul(10_000)
            .saturating_sub(bl.saturating_sub(1).saturating_mul(loss_bps))
            .max(1);
        let trigger_bps = ((loss_bps.saturating_mul(10_000) + denom / 2) / denom).clamp(1, 10_000);
        if (xorshift64(prng) % 10_000) < trigger_bps {
            if bl > 1 {
                self.rem = bl - 1;
                self.until = Some(now + Duration::from_millis(BURST_WINDOW_MS));
            }
            return true;
        }
        false
    }
}

fn bind_tuned_udp(addr: SocketAddr) -> Result<UdpSocket> {
    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    tune_quic_udp_socket(&sock);
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        crate::dns::disable_udp_connreset_raw(sock.as_raw_socket() as usize);
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    Ok(UdpSocket::from_std(sock.into())?)
}

fn tune_impair_tcp(s: &TcpStream) {
    tune_tcp_stream(s);
    #[cfg(windows)]
    {
        let sr = socket2::SockRef::from(s);
        let _ = sr.set_recv_buffer_size(2 << 20);
        let _ = sr.set_send_buffer_size(2 << 20);
    }
}

struct DelayedUdp<T> {
    at: Instant,
    seq: u64,
    pkt: Vec<u8>,
    dst: T,
}

impl<T> PartialEq for DelayedUdp<T> {
    fn eq(&self, other: &Self) -> bool {
        self.at == other.at && self.seq == other.seq
    }
}

impl<T> Eq for DelayedUdp<T> {}

impl<T> Ord for DelayedUdp<T> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other
            .at
            .cmp(&self.at)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

impl<T> PartialOrd for DelayedUdp<T> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

async fn run_udp_pacer<T, F, Fut>(
    mut rx: tokio::sync::mpsc::Receiver<DelayedUdp<T>>,
    sd: CancellationToken,
    send_fn: F,
) where
    F: Fn(Vec<u8>, T) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut heap: BinaryHeap<DelayedUdp<T>> = BinaryHeap::new();
    loop {
        while let Some(top) = heap.peek() {
            if top.at <= Instant::now() {
                if let Some(item) = heap.pop() {
                    send_fn(item.pkt, item.dst).await;
                }
            } else {
                break;
            }
        }
        if let Some(next_at) = heap.peek().map(|x| x.at) {
            let sleep = tokio::time::sleep_until(tokio::time::Instant::from_std(next_at));
            tokio::select! {
                biased;
                _ = sd.cancelled() => break,
                msg = rx.recv() => match msg {
                    Some(item) => {
                        heap.push(item);
                        for _ in 0..64 {
                            match rx.try_recv() {
                                Ok(more) => heap.push(more),
                                Err(_) => break,
                            }
                        }
                    }
                    None => break,
                },
                _ = sleep => {}
            }
        } else {
            tokio::select! {
                biased;
                _ = sd.cancelled() => break,
                msg = rx.recv() => match msg {
                    Some(item) => {
                        heap.push(item);
                        for _ in 0..64 {
                            match rx.try_recv() {
                                Ok(more) => heap.push(more),
                                Err(_) => break,
                            }
                        }
                    }
                    None => break,
                }
            }
        }
    }
}

async fn local_tcp_ttfb(
    ob: &Arc<dyn OutboundHandler>,
    dst: SocketAddr,
    probe_timeout: Duration,
) -> Result<u64> {
    let meta = Metadata::from_target(Network::Tcp, "Bench", None, TargetAddr::Ip(dst));
    let t0 = Instant::now();
    let mut s = timeout(probe_timeout, ob.dial_tcp(&meta))
        .await
        .map_err(|_| anyhow!("local tcp dial timeout"))??
        .stream;
    timeout(probe_timeout, s.write_all(b"P"))
        .await
        .map_err(|_| anyhow!("local tcp write timeout"))??;
    timeout(probe_timeout, s.flush())
        .await
        .map_err(|_| anyhow!("local tcp flush timeout"))??;
    let mut rep = [0u8; 2];
    timeout(probe_timeout, s.read_exact(&mut rep))
        .await
        .map_err(|_| anyhow!("local tcp ping timeout"))??;
    if &rep != b"OK" {
        bail!("bad local ping reply");
    }
    let us = t0.elapsed().as_micros() as u64;
    let _ = s.shutdown().await;
    Ok(us)
}

async fn local_tcp_download_on_stream(mut s: BoxedStream, bytes: usize) -> Result<usize> {
    let mut req = [0u8; 5];
    req[0] = b'D';
    req[1..5].copy_from_slice(&(bytes as u32).to_be_bytes());
    timeout(Duration::from_secs(10), s.write_all(&req))
        .await
        .map_err(|_| anyhow!("local dl req write timeout"))??;
    timeout(Duration::from_secs(10), s.flush())
        .await
        .map_err(|_| anyhow!("local dl req flush timeout"))??;
    let mut buf = vec![0u8; 64 * 1024];
    let mut got = 0usize;
    while got < bytes {
        let n = timeout(Duration::from_secs(20), s.read(&mut buf))
            .await
            .map_err(|_| anyhow!("local dl read timeout at {got}/{bytes}"))??;
        if n == 0 {
            bail!("local dl EOF at {got}/{bytes}");
        }
        got += n;
    }
    let _ = s.shutdown().await;
    Ok(got)
}

async fn local_tcp_download(
    ob: &Arc<dyn OutboundHandler>,
    dst: SocketAddr,
    bytes: usize,
) -> Result<(usize, f64)> {
    let meta = Metadata::from_target(Network::Tcp, "Bench", None, TargetAddr::Ip(dst));
    let s = timeout(Duration::from_secs(8), ob.dial_tcp(&meta))
        .await
        .map_err(|_| anyhow!("local dl dial timeout"))??
        .stream;
    let t0 = Instant::now();
    let got = local_tcp_download_on_stream(s, bytes).await?;
    let el = t0.elapsed().as_secs_f64().max(0.000_001);
    Ok((got, el))
}

async fn local_tcp_download_4x(
    ob: &Arc<dyn OutboundHandler>,
    dst: SocketAddr,
    streams_n: usize,
    each_bytes: usize,
) -> f64 {
    // Dial all N streams concurrently first so DL 4x excludes cold dial setup identically to DL 1x.
    let mut dial_tasks = Vec::with_capacity(streams_n);
    for _ in 0..streams_n {
        let obc = ob.clone();
        dial_tasks.push(tokio::spawn(async move {
            let meta = Metadata::from_target(Network::Tcp, "Bench", None, TargetAddr::Ip(dst));
            timeout(Duration::from_secs(8), obc.dial_tcp(&meta))
                .await
                .ok()
                .and_then(|r| r.ok())
                .map(|d| d.stream)
        }));
    }
    let mut streams = Vec::with_capacity(streams_n);
    for dt in dial_tasks {
        if let Ok(Some(s)) = dt.await {
            streams.push(s);
        }
    }
    if streams.is_empty() {
        return 0.0;
    }
    let acc = Arc::new(AtomicU64::new(0));
    let t0 = Instant::now();
    let mut xfers = Vec::with_capacity(streams.len());
    for s in streams {
        let ac = acc.clone();
        xfers.push(tokio::spawn(async move {
            if let Ok(b) = local_tcp_download_on_stream(s, each_bytes).await {
                ac.fetch_add(b as u64, Ordering::Relaxed);
            }
        }));
    }
    for x in xfers {
        let _ = x.await;
    }
    let el = t0.elapsed().as_secs_f64().max(0.000_001);
    r2((acc.load(Ordering::Relaxed) as f64 * 8.0) / (el * 1_000_000.0))
}

async fn local_tcp_upload(
    ob: &Arc<dyn OutboundHandler>,
    dst: SocketAddr,
    bytes: usize,
) -> Result<(usize, f64)> {
    let meta = Metadata::from_target(Network::Tcp, "Bench", None, TargetAddr::Ip(dst));
    let mut s = timeout(Duration::from_secs(8), ob.dial_tcp(&meta))
        .await
        .map_err(|_| anyhow!("local ul dial timeout"))??
        .stream;
    let mut req = [0u8; 5];
    req[0] = b'U';
    req[1..5].copy_from_slice(&(bytes as u32).to_be_bytes());
    let chunk = vec![0x5Au8; 64 * 1024];
    let t0 = Instant::now();
    timeout(Duration::from_secs(10), s.write_all(&req))
        .await
        .map_err(|_| anyhow!("local ul req write timeout"))??;
    let mut rem = bytes;
    while rem > 0 {
        let n = rem.min(chunk.len());
        timeout(Duration::from_secs(20), s.write_all(&chunk[..n]))
            .await
            .map_err(|_| anyhow!("local ul write timeout"))??;
        rem -= n;
    }
    timeout(Duration::from_secs(20), s.flush())
        .await
        .map_err(|_| anyhow!("local ul flush timeout"))??;
    let mut ack = [0u8; 2];
    timeout(Duration::from_secs(30), s.read_exact(&mut ack))
        .await
        .map_err(|_| anyhow!("local ul ack timeout"))??;
    if &ack != b"OK" {
        bail!("bad local ul ack");
    }
    let el = t0.elapsed().as_secs_f64().max(0.000_001);
    let _ = s.shutdown().await;
    Ok((bytes, el))
}

async fn spawn_local_targets(sd: CancellationToken) -> Result<(SocketAddr, SocketAddr)> {
    let tcp_ln = TcpListener::bind("127.0.0.1:0").await?;
    let tcp_addr = tcp_ln.local_addr()?;
    let sd_t = sd.clone();
    tokio::spawn(async move {
        let blk = Arc::new(vec![0x5Au8; 64 * 1024]);
        loop {
            let acc = tokio::select! {
                biased;
                _ = sd_t.cancelled() => break,
                r = tcp_ln.accept() => match r { Ok(v) => v, Err(_) => break }
            };
            let (mut s, _) = acc;
            tune_impair_tcp(&s);
            let b = blk.clone();
            tokio::spawn(async move {
                let mut tag = [0u8; 1];
                if s.read_exact(&mut tag).await.is_err() {
                    return;
                }
                match tag[0] {
                    b'P' => {
                        let _ = s.write_all(b"OK").await;
                        let _ = s.flush().await;
                    }
                    b'D' => {
                        let mut lb = [0u8; 4];
                        if s.read_exact(&mut lb).await.is_err() {
                            return;
                        }
                        let mut rem = u32::from_be_bytes(lb) as usize;
                        while rem > 0 {
                            let n = rem.min(b.len());
                            if s.write_all(&b[..n]).await.is_err() {
                                return;
                            }
                            rem -= n;
                        }
                        let _ = s.flush().await;
                    }
                    b'U' => {
                        let mut lb = [0u8; 4];
                        if s.read_exact(&mut lb).await.is_err() {
                            return;
                        }
                        let mut rem = u32::from_be_bytes(lb) as usize;
                        let mut rbuf = vec![0u8; 64 * 1024];
                        while rem > 0 {
                            let want = rem.min(rbuf.len());
                            match s.read(&mut rbuf[..want]).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => rem -= n,
                            }
                        }
                        let _ = s.write_all(b"OK").await;
                        let _ = s.flush().await;
                    }
                    _ => {}
                }
            });
        }
    });

    let udp = bind_tuned_udp(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let udp_addr = udp.local_addr()?;
    let sd_u = sd.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        loop {
            let rec = tokio::select! {
                biased;
                _ = sd_u.cancelled() => break,
                r = udp.recv_from(&mut buf) => match r { Ok(v) => v, Err(_) => break }
            };
            let _ = udp.send_to(&buf[..rec.0], rec.1).await;
        }
    });
    Ok((tcp_addr, udp_addr))
}

async fn pump_tcp_delayed(
    mut r: tokio::net::tcp::OwnedReadHalf,
    mut w: tokio::net::tcp::OwnedWriteHalf,
    ic: Arc<LocalImpairCtrl>,
    mut p: u64,
    sd: CancellationToken,
) {
    // Timestamped FIFO delay queue preserves full WAN BDP throughput while applying
    // symmetric propagation latency, jitter, and per-MSS coalesced per-RTT HOL stalls.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(Instant, Vec<u8>)>(512);
    let sdr = sd.clone();
    let reader = async move {
        let mut b = vec![0u8; 32 * 1024];
        let mut last_release = Instant::now();
        let mut hol_window_end: Option<Instant> = None;
        let mut mss_acc = (xorshift64(&mut p) as usize) % TCP_MSS_BYTES;
        loop {
            let n = tokio::select! {
                biased;
                _ = sdr.cancelled() => break,
                res = r.read(&mut b) => match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                }
            };
            let ow = ic.one_way_ms.load(Ordering::Relaxed);
            let jit = ic.jitter_ms.load(Ordering::Relaxed);
            let lbps = ic.tcp_loss_bps.load(Ordering::Relaxed);
            let base_d = jittered_one_way_ms(ow, jit, &mut p);
            let mut hit_loss = false;
            if lbps > 0 {
                mss_acc += n;
                let segs = mss_acc / TCP_MSS_BYTES;
                mss_acc %= TCP_MSS_BYTES;
                for _ in 0..segs {
                    if (xorshift64(&mut p) % 10_000) < lbps {
                        hit_loss = true;
                        break;
                    }
                }
            }
            let now = Instant::now();
            let raw_release = (now + Duration::from_millis(base_d)).max(last_release);
            let can_hol = match hol_window_end {
                Some(end) => raw_release > end,
                None => true,
            };
            let hol = if hit_loss && can_hol {
                (ow * 2).max(15)
            } else {
                0
            };
            let release = raw_release + Duration::from_millis(hol);
            if hol > 0 {
                hol_window_end = Some(release);
            }
            last_release = release;
            if tx.send((release, b[..n].to_vec())).await.is_err() {
                break;
            }
        }
    };
    let writer = async move {
        while let Some((release, data)) = rx.recv().await {
            let now = Instant::now();
            if release > now {
                tokio::select! {
                    biased;
                    _ = sd.cancelled() => break,
                    _ = tokio::time::sleep_until(tokio::time::Instant::from_std(release)) => {}
                }
            }
            if w.write_all(&data).await.is_err() {
                break;
            }
        }
        let _ = w.shutdown().await;
    };
    tokio::join!(reader, writer);
}

async fn spawn_impairment_proxy(
    imp_port: u16,
    target_halo: SocketAddr,
    ctrl: Arc<LocalImpairCtrl>,
    sd: CancellationToken,
) -> Result<()> {
    let tcp_ln = TcpListener::bind(("127.0.0.1", imp_port)).await?;
    let udp_front = Arc::new(bind_tuned_udp(SocketAddr::from((
        [127, 0, 0, 1],
        imp_port,
    )))?);

    // TCP impairment relay (pipelined timestamped FIFO delay queue — TCP stays uncapped!)
    {
        let imp = ctrl.clone();
        let sdt = sd.clone();
        tokio::spawn(async move {
            let mut last_ep = imp.epoch.load(Ordering::Relaxed);
            let mut prng = mix_seed(0xCAFE_BABE_0017_0301, last_ep);
            loop {
                let acc = tokio::select! {
                    biased;
                    _ = sdt.cancelled() => break,
                    r = tcp_ln.accept() => match r { Ok(v) => v, Err(_) => break }
                };
                let cur_ep = imp.epoch.load(Ordering::Relaxed);
                if cur_ep != last_ep {
                    last_ep = cur_ep;
                    prng = mix_seed(0xCAFE_BABE_0017_0301, cur_ep);
                }
                let (cli, _) = acc;
                let impc = imp.clone();
                let sdc = sdt.clone();
                let seed = xorshift64(&mut prng) | 1;
                tokio::spawn(async move {
                    let syn_rtt = impc.one_way_ms.load(Ordering::Relaxed).saturating_mul(2);
                    if syn_rtt > 0 {
                        tokio::select! {
                            biased;
                            _ = sdc.cancelled() => return,
                            _ = tokio::time::sleep(Duration::from_millis(syn_rtt)) => {}
                        }
                    }
                    let Ok(srv) = TcpStream::connect(target_halo).await else {
                        return;
                    };
                    tune_impair_tcp(&cli);
                    tune_impair_tcp(&srv);
                    let (cr, cw) = cli.into_split();
                    let (sr, sw) = srv.into_split();
                    let t1 =
                        tokio::spawn(pump_tcp_delayed(cr, sw, impc.clone(), seed, sdc.clone()));
                    let t2 = tokio::spawn(pump_tcp_delayed(sr, cw, impc, seed ^ 0xA5A5_5A5A, sdc));
                    let _ = tokio::join!(t1, t2);
                });
            }
        });
    }

    // UDP impairment relay (burst policer + independent UL/DL token-bucket cap + monotonic min-heap pacers)
    {
        let (ul_tx, ul_rx) = tokio::sync::mpsc::channel::<DelayedUdp<Arc<UdpSocket>>>(16384);
        let (dl_tx, dl_rx) = tokio::sync::mpsc::channel::<DelayedUdp<SocketAddr>>(16384);
        {
            let sd_ul = sd.clone();
            tokio::spawn(run_udp_pacer(ul_rx, sd_ul, move |pkt, sock| async move {
                let _ = sock.send_to(&pkt, target_halo).await;
            }));
        }
        {
            let sd_dl = sd.clone();
            let fr_dl = udp_front.clone();
            tokio::spawn(run_udp_pacer(dl_rx, sd_dl, move |pkt, dst| {
                let fr = fr_dl.clone();
                async move {
                    let _ = fr.send_to(&pkt, dst).await;
                }
            }));
        }

        let imp = ctrl.clone();
        let sdu = sd.clone();
        tokio::spawn(async move {
            let mut peers: HashMap<SocketAddr, (Arc<UdpSocket>, CancellationToken)> =
                HashMap::new();
            let mut ul_last_at: HashMap<SocketAddr, Instant> = HashMap::new();
            let mut buf = vec![0u8; 65535];
            let mut last_ep = imp.epoch.load(Ordering::Relaxed);
            let mut ul_prng = mix_seed(0x1234_5678_9ABC_DEF3, last_ep);
            let mut ul_burst = BurstPolicer::default();
            let mut ul_seq = 0u64;
            let mut peer_seq = 0u64;
            let dl_seq = Arc::new(AtomicU64::new(0));
            loop {
                let rec = tokio::select! {
                    biased;
                    _ = sdu.cancelled() => break,
                    r = udp_front.recv_from(&mut buf) => match r { Ok(v) => v, Err(_) => continue }
                };
                if imp.udp_blackhole.load(Ordering::Relaxed) {
                    continue;
                }
                let cur_ep = imp.epoch.load(Ordering::Relaxed);
                if cur_ep != last_ep {
                    last_ep = cur_ep;
                    ul_prng = mix_seed(0x1234_5678_9ABC_DEF3, cur_ep);
                    ul_burst.reset();
                    for (_, (_, peer_tok)) in peers.drain() {
                        peer_tok.cancel();
                    }
                    ul_last_at.clear();
                    peer_seq = 0;
                }
                let (n, src) = rec;
                let now = Instant::now();
                let ul_lb = imp.udp_ul_loss_bps.load(Ordering::Relaxed);
                let bl = imp.udp_burst_len.load(Ordering::Relaxed);
                if ul_burst.should_drop(ul_lb, bl, &mut ul_prng, now) {
                    continue;
                }
                if !imp.take_udp_ul_tokens(n) {
                    continue;
                }
                let up = if let Some((u, _)) = peers.get(&src) {
                    u.clone()
                } else {
                    let Ok(u) = bind_tuned_udp(SocketAddr::from(([127, 0, 0, 1], 0))) else {
                        continue;
                    };
                    let ua = Arc::new(u);
                    let peer_tok = sdu.child_token();
                    peers.insert(src, (ua.clone(), peer_tok.clone()));
                    let ur = ua.clone();
                    let fr = udp_front.clone();
                    let ir = imp.clone();
                    let dtx = dl_tx.clone();
                    let dseq = dl_seq.clone();
                    let init_ep = cur_ep;
                    let peer_idx = peer_seq;
                    peer_seq = peer_seq.wrapping_add(1);
                    tokio::spawn(async move {
                        let mut rb = vec![0u8; 65535];
                        let port_mix = peer_idx.wrapping_add(1).wrapping_mul(0x517C_C1B7_2722_0A95);
                        let mut rp = mix_seed(0xFEED_FACE_1357_2469 ^ port_mix, init_ep);
                        let mut dl_burst = BurstPolicer::default();
                        let mut dl_last_at: Option<Instant> = None;
                        loop {
                            let rr = tokio::select! {
                                biased;
                                _ = peer_tok.cancelled() => break,
                                v = ur.recv_from(&mut rb) => match v {
                                    Ok(x) => x,
                                    Err(e) if crate::common::is_transient_udp_err(&e) => continue,
                                    Err(_) => break,
                                }
                            };
                            if ir.udp_blackhole.load(Ordering::Relaxed) {
                                continue;
                            }
                            if ir.epoch.load(Ordering::Relaxed) != init_ep {
                                break;
                            }
                            let dl_now = Instant::now();
                            let dl_lb = ir.udp_loss_bps.load(Ordering::Relaxed);
                            let dl_bl = ir.udp_burst_len.load(Ordering::Relaxed);
                            if dl_burst.should_drop(dl_lb, dl_bl, &mut rp, dl_now) {
                                continue;
                            }
                            if !ir.take_udp_dl_tokens(rr.0) {
                                continue;
                            }
                            let ow = ir.one_way_ms.load(Ordering::Relaxed);
                            let jit = ir.jitter_ms.load(Ordering::Relaxed);
                            let d = jittered_one_way_ms(ow, jit, &mut rp);
                            let pkt = rb[..rr.0].to_vec();
                            if ow == 0 {
                                let _ = fr.send_to(&pkt, src).await;
                            } else {
                                let raw_at = dl_now + Duration::from_millis(d);
                                let at = match dl_last_at {
                                    Some(prev) => raw_at.max(prev),
                                    None => raw_at,
                                };
                                dl_last_at = Some(at);
                                let seq = dseq.fetch_add(1, Ordering::Relaxed);
                                let _ = dtx.try_send(DelayedUdp {
                                    at,
                                    seq,
                                    pkt,
                                    dst: src,
                                });
                            }
                        }
                    });
                    ua
                };
                let ow = imp.one_way_ms.load(Ordering::Relaxed);
                let jit = imp.jitter_ms.load(Ordering::Relaxed);
                let d = jittered_one_way_ms(ow, jit, &mut ul_prng);
                let pkt = buf[..n].to_vec();
                if ow == 0 {
                    let _ = up.send_to(&pkt, target_halo).await;
                } else {
                    let raw_at = now + Duration::from_millis(d);
                    let at = match ul_last_at.get_mut(&src) {
                        Some(prev) => {
                            let clamped = raw_at.max(*prev);
                            *prev = clamped;
                            clamped
                        }
                        None => {
                            ul_last_at.insert(src, raw_at);
                            raw_at
                        }
                    };
                    ul_seq = ul_seq.wrapping_add(1);
                    let _ = ul_tx.try_send(DelayedUdp {
                        at,
                        seq: ul_seq,
                        pkt,
                        dst: up,
                    });
                }
            }
            for (_, (_, peer_tok)) in peers.drain() {
                peer_tok.cancel();
            }
        });
    }
    Ok(())
}

fn make_local_halo_proxy(name: &str, port: u16, pw: &str, mode_tag: &str) -> ProxyConfig {
    let base = ProxyConfig {
        name: name.into(),
        proto: "halo".into(),
        server: "127.0.0.1".into(),
        port,
        password: Some(pw.into()),
        sni: Some("localhost".into()),
        skip_cert_verify: Some(true),
        udp: Some(true),
        ..Default::default()
    };
    let mut cfg = expand_matrix_variants(&base, Some(mode_tag))
        .into_iter()
        .next()
        .map(|(_, c)| c)
        .unwrap_or(base);
    cfg.name = name.into();
    cfg
}

#[derive(Debug, Clone)]
struct ImpairScenarioDef {
    name: String,
    one_way_ms: u64,
    rtt_ms: u64,
    jitter_ms: u64,
    udp_dl_loss_bps: u64,
    udp_ul_loss_bps: u64,
    udp_burst_len: u64,
    udp_rate_kbps: u64,
    tcp_loss_bps: u64,
    udp_blocked: bool,
}

impl ImpairScenarioDef {
    fn is_crossregion(&self) -> bool {
        self.name.starts_with("CrossRegion-")
    }
}

fn parse_local_matrix(matrix_opt: Option<&str>) -> Option<Vec<&'static str>> {
    let raw = matrix_opt.map(str::trim).filter(|s| !s.is_empty())?;
    let mut out = Vec::new();
    for tok in raw.split(',') {
        let canonical = match tok.trim().to_ascii_lowercase().as_str() {
            "auto" => Some("auto"),
            "hybrid" | "stream" | "auto+stream" => Some("hybrid"),
            "quic" | "h3" => Some("quic"),
            "h2" => Some("h2"),
            "tcp" | "splice" | "halo-splice" => Some("tcp"),
            _ => None,
        };
        if let Some(m) = canonical {
            if !out.contains(&m) {
                out.push(m);
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn build_local_scenarios(opts: &BenchLocalOpts) -> Result<(bool, Vec<ImpairScenarioDef>)> {
    let mut all = vec![
        ImpairScenarioDef {
            name: "Clean-LAN".into(),
            one_way_ms: 1,
            rtt_ms: 2,
            jitter_ms: 0,
            udp_dl_loss_bps: 0,
            udp_ul_loss_bps: 0,
            udp_burst_len: 1,
            udp_rate_kbps: 0,
            tcp_loss_bps: 0,
            udp_blocked: false,
        },
        ImpairScenarioDef {
            name: "CrossRegion-UdpQoS".into(),
            one_way_ms: 25,
            rtt_ms: 50,
            jitter_ms: 5,
            udp_dl_loss_bps: 2000,
            udp_ul_loss_bps: 500,
            udp_burst_len: 2,
            udp_rate_kbps: 0,
            tcp_loss_bps: 20,
            udp_blocked: false,
        },
        ImpairScenarioDef {
            name: "CrossRegion-BurstQoS".into(),
            one_way_ms: 40,
            rtt_ms: 80,
            jitter_ms: 10,
            udp_dl_loss_bps: 3500,
            udp_ul_loss_bps: 1000,
            udp_burst_len: 4,
            udp_rate_kbps: 0,
            tcp_loss_bps: 80,
            udp_blocked: false,
        },
        ImpairScenarioDef {
            name: "CrossRegion-UdpRateCap".into(),
            one_way_ms: 50,
            rtt_ms: 100,
            jitter_ms: 6,
            udp_dl_loss_bps: 1500,
            udp_ul_loss_bps: 500,
            udp_burst_len: 3,
            udp_rate_kbps: 15_000,
            tcp_loss_bps: 30,
            udp_blocked: false,
        },
        ImpairScenarioDef {
            name: "CrossRegion-LongHaul".into(),
            one_way_ms: 90,
            rtt_ms: 180,
            jitter_ms: 8,
            udp_dl_loss_bps: 1500,
            udp_ul_loss_bps: 500,
            udp_burst_len: 2,
            udp_rate_kbps: 0,
            tcp_loss_bps: 50,
            udp_blocked: false,
        },
        ImpairScenarioDef {
            name: "HighLoss-Weak".into(),
            one_way_ms: 60,
            rtt_ms: 120,
            jitter_ms: 15,
            udp_dl_loss_bps: 800,
            udp_ul_loss_bps: 800,
            udp_burst_len: 2,
            udp_rate_kbps: 0,
            tcp_loss_bps: 300,
            udp_blocked: false,
        },
        ImpairScenarioDef {
            name: "UdpBlocked".into(),
            one_way_ms: 30,
            rtt_ms: 60,
            jitter_ms: 2,
            udp_dl_loss_bps: 0,
            udp_ul_loss_bps: 0,
            udp_burst_len: 1,
            udp_rate_kbps: 0,
            tcp_loss_bps: 0,
            udp_blocked: true,
        },
    ];

    let tokens: Vec<String> = opts
        .scenario
        .as_deref()
        .map(|s| {
            s.split(',')
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let has_custom = opts.custom_rtt_ms.is_some()
        || opts.custom_jitter_ms.is_some()
        || opts.custom_udp_loss_pct.is_some()
        || opts.custom_tcp_loss_pct.is_some()
        || opts.custom_udp_rate_mbps.is_some()
        || opts.custom_udp_burst.is_some()
        || tokens.iter().any(|t| t.contains("custom"));
    if has_custom {
        let rtt_ms = opts.custom_rtt_ms.unwrap_or(80);
        let dl_pct = opts.custom_udp_loss_pct.unwrap_or(20.0).clamp(0.0, 100.0);
        let dl_bps = (dl_pct * 100.0).round() as u64;
        let ul_bps = if dl_bps == 0 { 0 } else { 500.min(dl_bps) };
        let tcp_pct = opts.custom_tcp_loss_pct.unwrap_or(0.2).clamp(0.0, 100.0);
        all.push(ImpairScenarioDef {
            name: "CrossRegion-Custom".into(),
            one_way_ms: rtt_ms / 2,
            rtt_ms,
            jitter_ms: opts.custom_jitter_ms.unwrap_or(5),
            udp_dl_loss_bps: dl_bps,
            udp_ul_loss_bps: ul_bps,
            udp_burst_len: opts.custom_udp_burst.unwrap_or(2).max(1),
            udp_rate_kbps: opts.custom_udp_rate_mbps.unwrap_or(0).saturating_mul(1000),
            tcp_loss_bps: (tcp_pct * 100.0).round() as u64,
            udp_blocked: false,
        });
    }

    if tokens.is_empty() || tokens.iter().any(|t| t == "all") {
        return Ok((true, all));
    }

    let run_part_a = tokens
        .iter()
        .any(|t| matches!(t.as_str(), "all" | "clean" | "loopback"));
    let filtered: Vec<ImpairScenarioDef> = all
        .into_iter()
        .filter(|sc| {
            let nl = sc.name.to_ascii_lowercase();
            tokens.iter().any(|t| nl.contains(t.as_str()))
        })
        .collect();
    if !run_part_a && filtered.is_empty() {
        bail!(
            "no local benchmark scenarios matched '{}'",
            opts.scenario.as_deref().unwrap_or("")
        );
    }
    Ok((run_part_a, filtered))
}

#[derive(Debug, Clone, Copy)]
struct LocalWorkload {
    ttfb_rounds: usize,
    dl_1x_bytes: usize,
    dl_4x_streams: usize,
    dl_4x_each: usize,
    ul_bytes: usize,
    udp_count: usize,
    loaded_udp_count: usize,
    loaded_tcp_count: usize,
}

impl LocalWorkload {
    fn for_part_a(opts: &BenchLocalOpts) -> Self {
        let mut w = if opts.quick {
            Self {
                ttfb_rounds: 10,
                dl_1x_bytes: 4 * 1024 * 1024,
                dl_4x_streams: 4,
                dl_4x_each: 2 * 1024 * 1024,
                ul_bytes: 2 * 1024 * 1024,
                udp_count: 32,
                loaded_udp_count: 24,
                loaded_tcp_count: 8,
            }
        } else if opts.heavy {
            Self {
                ttfb_rounds: 64,
                dl_1x_bytes: 64 * 1024 * 1024,
                dl_4x_streams: 4,
                dl_4x_each: 32 * 1024 * 1024,
                ul_bytes: 32 * 1024 * 1024,
                udp_count: 300,
                loaded_udp_count: 120,
                loaded_tcp_count: 16,
            }
        } else {
            Self {
                ttfb_rounds: 32,
                dl_1x_bytes: 32 * 1024 * 1024,
                dl_4x_streams: 4,
                dl_4x_each: 16 * 1024 * 1024,
                ul_bytes: 16 * 1024 * 1024,
                udp_count: 120,
                loaded_udp_count: 64,
                loaded_tcp_count: 12,
            }
        };
        w.apply_overrides(opts);
        w
    }

    fn for_part_b(opts: &BenchLocalOpts, is_crossregion: bool) -> Self {
        let mut w = if is_crossregion {
            if opts.quick {
                Self {
                    ttfb_rounds: 8,
                    dl_1x_bytes: 1024 * 1024,
                    dl_4x_streams: 4,
                    dl_4x_each: 384 * 1024,
                    ul_bytes: 512 * 1024,
                    udp_count: 160,
                    loaded_udp_count: 20,
                    loaded_tcp_count: 6,
                }
            } else if opts.heavy {
                Self {
                    ttfb_rounds: 40,
                    dl_1x_bytes: 12 * 1024 * 1024,
                    dl_4x_streams: 4,
                    dl_4x_each: 6 * 1024 * 1024,
                    ul_bytes: 6 * 1024 * 1024,
                    udp_count: 500,
                    loaded_udp_count: 120,
                    loaded_tcp_count: 16,
                }
            } else {
                Self {
                    ttfb_rounds: 20,
                    dl_1x_bytes: 4 * 1024 * 1024,
                    dl_4x_streams: 4,
                    dl_4x_each: 2 * 1024 * 1024,
                    ul_bytes: 2 * 1024 * 1024,
                    udp_count: 200,
                    loaded_udp_count: 60,
                    loaded_tcp_count: 12,
                }
            }
        } else if opts.quick {
            Self {
                ttfb_rounds: 4,
                dl_1x_bytes: 384 * 1024,
                dl_4x_streams: 2,
                dl_4x_each: 256 * 1024,
                ul_bytes: 256 * 1024,
                udp_count: 32,
                loaded_udp_count: 12,
                loaded_tcp_count: 4,
            }
        } else if opts.heavy {
            Self {
                ttfb_rounds: 24,
                dl_1x_bytes: 6 * 1024 * 1024,
                dl_4x_streams: 4,
                dl_4x_each: 3 * 1024 * 1024,
                ul_bytes: 3 * 1024 * 1024,
                udp_count: 240,
                loaded_udp_count: 64,
                loaded_tcp_count: 16,
            }
        } else {
            Self {
                ttfb_rounds: 12,
                dl_1x_bytes: 2 * 1024 * 1024,
                dl_4x_streams: 4,
                dl_4x_each: 1024 * 1024,
                ul_bytes: 1024 * 1024,
                udp_count: 100,
                loaded_udp_count: 32,
                loaded_tcp_count: 12,
            }
        };
        w.apply_overrides(opts);
        w
    }

    fn apply_overrides(&mut self, opts: &BenchLocalOpts) {
        if let Some(b) = opts.dl_bytes {
            let b = b.max(1024);
            self.dl_1x_bytes = b;
            self.dl_4x_each = (b / 2).max((64 * 1024).min(b));
        }
        if let Some(b) = opts.ul_bytes {
            self.ul_bytes = b.max(1024);
        }
        if let Some(n) = opts.udp_count {
            self.udp_count = n.max(1);
        }
        if let Some(r) = opts.rounds {
            self.ttfb_rounds = r.max(1);
        }
    }
}

async fn run_local_bench(opts: BenchLocalOpts) -> Result<BenchReport> {
    let (run_part_a, scenarios) = build_local_scenarios(&opts)?;
    let custom_modes = parse_local_matrix(opts.matrix.as_deref());

    let sd = CancellationToken::new();
    let (tcp_dst, udp_dst) = spawn_local_targets(sd.clone()).await?;
    let halo_port = free_dual_port()?;
    let impair_port = free_dual_port()?;
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();

    let workdir = std::env::temp_dir().join(format!(
        "fletch-bench-local-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&workdir)?;

    let srv_yaml = format!(
        "log-level: error\nmode: direct\nipv6: false\nlisteners:\n  - name: bench-halo-srv\n    type: halo\n    listen: 127.0.0.1\n    port: {halo_port}\n    password: \"{pw}\"\n    network: auto\n    flow: auto\n    udp: true\n    self-signed: true\n    servername: localhost\n"
    );
    let srv_cfg = parse_and_validate_yaml(&srv_yaml)?;
    let tunnel = Tunnel::from_config(srv_cfg.clone(), &workdir)?;
    // manage_tun = false: strictly never touch system Wintun / Dart TUN!
    let rebinder = LiveInboundRebinder::new(&tunnel, workdir.clone(), sd.clone(), false);
    rebinder.sync_listeners(&srv_cfg.listeners, false).await?;

    let dns = DnsResolver::new(
        &DnsConfig::default(),
        &HashMap::new(),
        Arc::new(GeoDatabase::open(&workdir)),
        false,
    );

    let udp_tgt = TargetAddr::Ip(udp_dst);

    // Part A: Clean Loopback Mode Sweep
    let mut rows = Vec::new();
    if run_part_a {
        let wl = LocalWorkload::for_part_a(&opts);
        let part_a_modes = custom_modes
            .clone()
            .unwrap_or_else(|| vec!["auto", "hybrid", "quic", "h2", "tcp"]);
        for mode_tag in part_a_modes {
            let name = format!("local-halo [{mode_tag}]");
            let cfg = make_local_halo_proxy(&name, halo_port, &pw, mode_tag);
            eprintln!("[bench] local loopback mode '{mode_tag}'...");
            let ob = build_outbound(&cfg, dns.clone(), true)?;
            let mut row = ModeBenchRow {
                label: name.clone(),
                node_name: "local-halo".into(),
                proto: "halo".into(),
                mode_tag: mode_tag.into(),
                network: cfg.network.clone().unwrap_or_else(|| "auto".into()),
                udp_relay_mode: cfg.udp_relay_mode.clone().unwrap_or_else(|| "auto".into()),
                flow: cfg.flow.clone().unwrap_or_else(|| "auto".into()),
                status: "ok".into(),
                ..Default::default()
            };

            let probe_to = Duration::from_secs(4);
            match local_tcp_ttfb(&ob, tcp_dst, probe_to).await {
                Ok(us) => row.cold_ttfb_ms = Some(r2(us as f64 / 1000.0)),
                Err(e) => row.errors.push(format!("cold ttfb: {e}")),
            }
            let mut warm = Vec::with_capacity(wl.ttfb_rounds);
            for _ in 0..wl.ttfb_rounds {
                if let Ok(us) = local_tcp_ttfb(&ob, tcp_dst, probe_to).await {
                    warm.push(us);
                }
            }
            row.ttfb = summarize_latencies(warm, wl.ttfb_rounds);

            match run_udp_probe(
                &ob,
                &udp_tgt,
                UdpProbeCfg {
                    count: wl.udp_count,
                    pace_ms: 2,
                    is_dns_wire: false,
                    large_size: 8192,
                    micro_burst: false,
                },
            )
            .await
            {
                Ok(u) => row.udp_idle = u,
                Err(e) => row.errors.push(format!("udp idle: {e}")),
            }

            if let Ok((b, el)) = local_tcp_download(&ob, tcp_dst, wl.dl_1x_bytes).await {
                row.dl_1x_mbps = r2((b as f64 * 8.0) / (el * 1_000_000.0));
            }
            if let Ok((b, el)) = local_tcp_upload(&ob, tcp_dst, wl.ul_bytes).await {
                row.ul_1x_mbps = r2((b as f64 * 8.0) / (el * 1_000_000.0));
            }

            // 4x DL + concurrent under-load TCP & UDP probes
            let dl4_acc = Arc::new(AtomicU64::new(0));
            let stop_l = Arc::new(AtomicBool::new(false));
            let t_dl4 = Instant::now();
            let mut dls = Vec::with_capacity(wl.dl_4x_streams);
            for _ in 0..wl.dl_4x_streams {
                let obc = ob.clone();
                let ac = dl4_acc.clone();
                let each = wl.dl_4x_each;
                dls.push(tokio::spawn(async move {
                    if let Ok((b, _)) = local_tcp_download(&obc, tcp_dst, each).await {
                        ac.fetch_add(b as u64, Ordering::Relaxed);
                    }
                }));
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
            let ob_t = ob.clone();
            let st_t = stop_l.clone();
            let ltcp_n = wl.loaded_tcp_count;
            let tcp_l = tokio::spawn(async move {
                let mut v = Vec::with_capacity(ltcp_n);
                for _ in 0..ltcp_n {
                    if st_t.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Ok(us) = local_tcp_ttfb(&ob_t, tcp_dst, probe_to).await {
                        v.push(us);
                    }
                }
                v
            });
            let ob_u = ob.clone();
            let ut_l = udp_tgt.clone();
            let ludp_n = wl.loaded_udp_count;
            let udp_l = tokio::spawn(async move {
                run_udp_probe(
                    &ob_u,
                    &ut_l,
                    UdpProbeCfg {
                        count: ludp_n,
                        pace_ms: 3,
                        is_dns_wire: false,
                        large_size: 0,
                        micro_burst: false,
                    },
                )
                .await
            });

            for d in dls {
                let _ = d.await;
            }
            let dl4_el = t_dl4.elapsed().as_secs_f64().max(0.000_001);
            row.dl_4x_mbps =
                r2((dl4_acc.load(Ordering::Relaxed) as f64 * 8.0) / (dl4_el * 1_000_000.0));
            stop_l.store(true, Ordering::Relaxed);
            let mut ltcp = tcp_l.await.unwrap_or_default();
            ltcp.sort_unstable();
            let lt_p95 = pct_ms(&ltcp, 0.95);
            let lu = udp_l.await.ok().and_then(Result::ok);
            row.under_load = LoadedSummary {
                tcp_p95_ms: lt_p95,
                tcp_bloat_ms: if ltcp.is_empty() {
                    0.0
                } else {
                    r2((lt_p95 - row.ttfb.p50_ms).max(0.0))
                },
                udp_loss_pct: lu.as_ref().map_or(100.0, |x| x.loss_pct),
                udp_p95_ms: lu.as_ref().map_or(0.0, |x| x.p95_ms),
            };
            row.halo_pool = snapshot_halo_pool(&name);
            if row.ttfb.ok == 0 {
                row.status = "failed".into();
            } else if !row.errors.is_empty() {
                row.status = "partial".into();
            }
            rows.push(row);
            drop(ob);
        }
    }

    // Part B: L4 Impairment & CrossRegion Matrix
    let mut impairment = Vec::with_capacity(scenarios.len());
    if !scenarios.is_empty() {
        let impair_ctrl = Arc::new(LocalImpairCtrl::new());
        spawn_impairment_proxy(
            impair_port,
            SocketAddr::from(([127, 0, 0, 1], halo_port)),
            impair_ctrl.clone(),
            sd.clone(),
        )
        .await?;

        for sc in &scenarios {
            let is_cr = sc.is_crossregion();
            let wl = LocalWorkload::for_part_b(&opts, is_cr);
            let mode_list = custom_modes.clone().unwrap_or_else(|| {
                if is_cr {
                    vec!["quic", "auto", "hybrid", "h2", "tcp"]
                } else {
                    vec!["quic", "auto", "hybrid"]
                }
            });
            let cap_str = if sc.udp_rate_kbps > 0 {
                format!(", cap={}Mbps", sc.udp_rate_kbps / 1000)
            } else {
                String::new()
            };
            eprintln!(
                "[bench] impairment scenario '{}' (RTT={}ms±{}ms, udp_dl={:.1}%/ul={:.1}% burst={}{}, tcp_loss={:.1}%, blocked={})...",
                sc.name,
                sc.rtt_ms,
                sc.jitter_ms,
                sc.udp_dl_loss_bps as f64 / 100.0,
                sc.udp_ul_loss_bps as f64 / 100.0,
                sc.udp_burst_len,
                cap_str,
                sc.tcp_loss_bps as f64 / 100.0,
                sc.udp_blocked
            );
            impair_ctrl.apply_scenario(sc);

            let bw_trials = if opts.quick { 1 } else { 3 };
            let mut mode_rows = Vec::with_capacity(mode_list.len());
            for mode_tag in mode_list {
                impair_ctrl.reset_state();
                let name = format!("imp-{} [{mode_tag}]", sc.name);
                let cfg = make_local_halo_proxy(&name, impair_port, &pw, mode_tag);
                let ob = build_outbound(&cfg, dns.clone(), true)?;

                let probe_to = if sc.udp_blocked {
                    Duration::from_secs(3)
                } else {
                    Duration::from_secs(6)
                };
                // 1 uncounted warmup TTFB probe (Round 0) before recording warm TTFB P50/P95.
                let warmup_failed = local_tcp_ttfb(&ob, tcp_dst, probe_to).await.is_err();
                let mut lats = Vec::with_capacity(wl.ttfb_rounds);
                let mut consec_fail = usize::from(warmup_failed && sc.udp_blocked);
                for _ in 0..wl.ttfb_rounds {
                    match local_tcp_ttfb(&ob, tcp_dst, probe_to).await {
                        Ok(us) => {
                            lats.push(us);
                            consec_fail = 0;
                        }
                        Err(_) => {
                            consec_fail += 1;
                            if consec_fail >= 2 && lats.is_empty() {
                                break;
                            }
                        }
                    }
                }
                let ttfb_sum = summarize_latencies(lats, wl.ttfb_rounds);
                let tcp_ok_rate = if wl.ttfb_rounds == 0 {
                    0.0
                } else {
                    r2(ttfb_sum.ok as f64 / wl.ttfb_rounds as f64)
                };

                // Idle UDP probe (with 1200B MTU probe and CrossRegion micro-bursts)
                let udp_idle = if tcp_ok_rate == 0.0 && sc.udp_blocked && mode_tag == "quic" {
                    UdpSummary {
                        supported: true,
                        sent: wl.udp_count,
                        loss_pct: 100.0,
                        ..Default::default()
                    }
                } else {
                    match run_udp_probe(
                        &ob,
                        &udp_tgt,
                        UdpProbeCfg {
                            count: wl.udp_count,
                            pace_ms: if is_cr { 3 } else { 5 },
                            is_dns_wire: false,
                            large_size: 1200,
                            micro_burst: is_cr,
                        },
                    )
                    .await
                    {
                        Ok(u) => u,
                        Err(_) => UdpSummary {
                            supported: ob.support_udp(),
                            sent: wl.udp_count,
                            loss_pct: 100.0,
                            ..Default::default()
                        },
                    }
                };

                // Skip 1x DL, 1x UL, 4x DL, and under-load probes if carrier is dead (tcp_ok_rate == 0.0).
                let (dl_mbps, ul_1x_mbps, dl_4x_mbps, loaded_udp_loss_pct, loaded_tcp_bloat_ms) =
                    if tcp_ok_rate == 0.0 {
                        (0.0, 0.0, 0.0, 100.0, 0.0)
                    } else {
                        let mut dl1_samples = Vec::with_capacity(bw_trials);
                        for _ in 0..bw_trials {
                            let v = match local_tcp_download(&ob, tcp_dst, wl.dl_1x_bytes).await {
                                Ok((b, el)) => r2((b as f64 * 8.0) / (el * 1_000_000.0)),
                                Err(_) => local_tcp_download(&ob, tcp_dst, wl.dl_1x_bytes)
                                    .await
                                    .map_or(0.0, |(b, el)| {
                                        r2((b as f64 * 8.0) / (el * 1_000_000.0))
                                    }),
                            };
                            if v > 0.0 {
                                dl1_samples.push(v);
                            }
                        }
                        let dl1 = median_f64(dl1_samples);

                        let mut ul1_samples = Vec::with_capacity(bw_trials);
                        for _ in 0..bw_trials {
                            let v = match local_tcp_upload(&ob, tcp_dst, wl.ul_bytes).await {
                                Ok((b, el)) => r2((b as f64 * 8.0) / (el * 1_000_000.0)),
                                Err(_) => local_tcp_upload(&ob, tcp_dst, wl.ul_bytes)
                                    .await
                                    .map_or(0.0, |(b, el)| {
                                        r2((b as f64 * 8.0) / (el * 1_000_000.0))
                                    }),
                            };
                            if v > 0.0 {
                                ul1_samples.push(v);
                            }
                        }
                        let ul1 = median_f64(ul1_samples);

                        let mut dl4_samples = Vec::with_capacity(bw_trials);
                        for _ in 0..bw_trials {
                            let v = local_tcp_download_4x(
                                &ob,
                                tcp_dst,
                                wl.dl_4x_streams,
                                wl.dl_4x_each,
                            )
                            .await;
                            if v > 0.0 {
                                dl4_samples.push(v);
                            }
                        }
                        let dl4 = median_f64(dl4_samples);

                        // Continuous 4x bulk load held active until BOTH loaded TCP and UDP probes finish.
                        let load_cancel = CancellationToken::new();
                        let mut load_tasks = Vec::with_capacity(wl.dl_4x_streams);
                        for _ in 0..wl.dl_4x_streams {
                            let obc = ob.clone();
                            let each = wl.dl_4x_each;
                            let lc = load_cancel.clone();
                            load_tasks.push(tokio::spawn(async move {
                                while !lc.is_cancelled() {
                                    tokio::select! {
                                        biased;
                                        _ = lc.cancelled() => break,
                                        res = local_tcp_download(&obc, tcp_dst, each) => {
                                            if res.is_err() {
                                                tokio::select! {
                                                    biased;
                                                    _ = lc.cancelled() => break,
                                                    _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                                                }
                                            }
                                        }
                                    }
                                }
                            }));
                        }
                        tokio::time::sleep(Duration::from_millis(
                            sc.one_way_ms.saturating_mul(3).clamp(30, 300),
                        ))
                        .await;
                        let ob_t = ob.clone();
                        let ltcp_n = wl.loaded_tcp_count;
                        let tcp_l = tokio::spawn(async move {
                            let start = Instant::now();
                            let mut v = Vec::with_capacity(ltcp_n);
                            for _ in 0..ltcp_n {
                                if let Ok(us) = local_tcp_ttfb(&ob_t, tcp_dst, probe_to).await {
                                    v.push(us);
                                }
                                if v.len() >= 4 && start.elapsed() > Duration::from_secs(15) {
                                    break;
                                }
                            }
                            v
                        });
                        let ob_u = ob.clone();
                        let ut_l = udp_tgt.clone();
                        let ludp_n = wl.loaded_udp_count;
                        let udp_l = tokio::spawn(async move {
                            run_udp_probe(
                                &ob_u,
                                &ut_l,
                                UdpProbeCfg {
                                    count: ludp_n,
                                    pace_ms: 4,
                                    is_dns_wire: false,
                                    large_size: 0,
                                    micro_burst: false,
                                },
                            )
                            .await
                        });

                        let (tcp_l_res, udp_l_res) = tokio::join!(tcp_l, udp_l);
                        load_cancel.cancel();
                        for d in load_tasks {
                            let _ = d.await;
                        }
                        let mut ltcp = tcp_l_res.unwrap_or_default();
                        ltcp.sort_unstable();
                        let lt_p95 = pct_ms(&ltcp, 0.95);
                        let bloat = if ltcp.is_empty() {
                            r2((probe_to.as_secs_f64() * 1000.0 - ttfb_sum.p95_ms).max(0.0))
                        } else {
                            r2((lt_p95 - ttfb_sum.p95_ms).max(0.0))
                        };
                        let lu_loss = udp_l_res
                            .ok()
                            .and_then(Result::ok)
                            .map_or(100.0, |x| x.loss_pct);
                        (dl1, ul1, dl4, lu_loss, bloat)
                    };

                let pool = snapshot_halo_pool(&name);
                let carrier_used = carrier_from_pool(pool.as_ref(), mode_tag);
                mode_rows.push(ImpairModeMetrics {
                    mode_tag: mode_tag.into(),
                    tcp_ok_rate,
                    ttfb_p50_ms: ttfb_sum.p50_ms,
                    ttfb_p95_ms: ttfb_sum.p95_ms,
                    ttfb_jitter_ms: ttfb_sum.jitter_ms,
                    dl_mbps,
                    dl_4x_mbps,
                    ul_1x_mbps,
                    udp_loss_pct: udp_idle.loss_pct,
                    udp_p95_ms: udp_idle.p95_ms,
                    udp_jitter_ms: udp_idle.jitter_ms,
                    udp_ooo: udp_idle.ooo,
                    udp_large_ok: udp_idle.large_ok,
                    loaded_udp_loss_pct,
                    loaded_tcp_bloat_ms,
                    carrier_used,
                });
                drop(ob);
            }
            impairment.push(ImpairScenarioRow {
                scenario: sc.name.clone(),
                rtt_ms: sc.rtt_ms,
                jitter_ms: sc.jitter_ms,
                udp_loss_pct: r2(sc.udp_dl_loss_bps as f64 / 100.0),
                udp_ul_loss_pct: r2(sc.udp_ul_loss_bps as f64 / 100.0),
                udp_burst_len: sc.udp_burst_len,
                udp_rate_cap_mbps: if sc.udp_rate_kbps > 0 {
                    Some(r2(sc.udp_rate_kbps as f64 / 1000.0))
                } else {
                    None
                },
                tcp_loss_pct: r2(sc.tcp_loss_bps as f64 / 100.0),
                udp_blocked: sc.udp_blocked,
                modes: mode_rows,
            });
        }
    }

    sd.cancel();
    rebinder.shutdown_all().await;
    let _ = std::fs::remove_dir_all(&workdir);

    let (recommended_mode, diagnosis) = finalize_scores_and_diagnosis(&mut rows, &impairment);
    Ok(BenchReport {
        schema_version: 1,
        fletch_version: FLETCH_VERSION.to_string(),
        timestamp_utc: chrono::Utc::now().to_rfc3339(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        suite: "local".into(),
        rss_mb: process_rss_mb(),
        rows,
        impairment,
        recommended_mode,
        diagnosis,
    })
}

// ==================== Baseline Diff, Terminal & Markdown Renderers ====================

fn metric_delta(
    name: &str,
    base: f64,
    cand: f64,
    higher_is_better: bool,
    regress_pct: f64,
    abs_min: f64,
) -> MetricDelta {
    let diff = cand - base;
    let delta_pct = if base.abs() < 1e-6 {
        if cand.abs() < 1e-6 {
            0.0
        } else if cand > 0.0 {
            100.0
        } else {
            -100.0
        }
    } else {
        r2((diff / base.abs()) * 100.0)
    };
    let verdict = if diff.abs() < abs_min {
        "STABLE"
    } else if higher_is_better {
        if delta_pct <= -regress_pct {
            "REGRESS"
        } else if delta_pct >= regress_pct {
            "IMPROVE"
        } else {
            "STABLE"
        }
    } else if delta_pct >= regress_pct {
        "REGRESS"
    } else if delta_pct <= -regress_pct {
        "IMPROVE"
    } else {
        "STABLE"
    };
    MetricDelta {
        metric: name.into(),
        baseline: r2(base),
        candidate: r2(cand),
        delta_pct,
        verdict: verdict.into(),
    }
}

pub fn compute_diff(base: &BenchReport, cand: &BenchReport) -> BenchDiffReport {
    let mut rows = Vec::new();
    let (mut regressions, mut improvements) = (0usize, 0usize);
    for cr in &cand.rows {
        let br = base
            .rows
            .iter()
            .find(|r| r.mode_tag == cr.mode_tag && r.node_name == cr.node_name)
            .or_else(|| base.rows.iter().find(|r| r.mode_tag == cr.mode_tag));
        let Some(br) = br else {
            continue;
        };
        let deltas = vec![
            metric_delta("dl_1x_mbps", br.dl_1x_mbps, cr.dl_1x_mbps, true, 10.0, 2.0),
            metric_delta("dl_4x_mbps", br.dl_4x_mbps, cr.dl_4x_mbps, true, 10.0, 2.0),
            metric_delta("ul_1x_mbps", br.ul_1x_mbps, cr.ul_1x_mbps, true, 10.0, 1.0),
            metric_delta(
                "ttfb_p50_ms",
                br.ttfb.p50_ms,
                cr.ttfb.p50_ms,
                false,
                15.0,
                2.0,
            ),
            metric_delta(
                "ttfb_p95_ms",
                br.ttfb.p95_ms,
                cr.ttfb.p95_ms,
                false,
                15.0,
                3.0,
            ),
            metric_delta(
                "udp_loss_pct",
                br.udp_idle.loss_pct,
                cr.udp_idle.loss_pct,
                false,
                10.0,
                1.0,
            ),
            metric_delta(
                "udp_p95_ms",
                br.udp_idle.p95_ms,
                cr.udp_idle.p95_ms,
                false,
                15.0,
                2.0,
            ),
            metric_delta(
                "loaded_tcp_p95_ms",
                br.under_load.tcp_p95_ms,
                cr.under_load.tcp_p95_ms,
                false,
                15.0,
                3.0,
            ),
            metric_delta(
                "loaded_udp_loss_pct",
                br.under_load.udp_loss_pct,
                cr.under_load.udp_loss_pct,
                false,
                10.0,
                1.0,
            ),
        ];
        for d in &deltas {
            if d.verdict == "REGRESS" {
                regressions += 1;
            } else if d.verdict == "IMPROVE" {
                improvements += 1;
            }
        }
        rows.push(RowDiff {
            key: cr.mode_tag.clone(),
            label: cr.label.clone(),
            deltas,
        });
    }
    for csc in &cand.impairment {
        let Some(bsc) = base.impairment.iter().find(|s| s.scenario == csc.scenario) else {
            continue;
        };
        for cm in &csc.modes {
            let Some(bm) = bsc.modes.iter().find(|m| m.mode_tag == cm.mode_tag) else {
                continue;
            };
            let deltas = vec![
                metric_delta("dl_mbps", bm.dl_mbps, cm.dl_mbps, true, 10.0, 1.0),
                metric_delta("dl_4x_mbps", bm.dl_4x_mbps, cm.dl_4x_mbps, true, 10.0, 1.0),
                metric_delta("ul_1x_mbps", bm.ul_1x_mbps, cm.ul_1x_mbps, true, 10.0, 0.5),
                metric_delta(
                    "ttfb_p50_ms",
                    bm.ttfb_p50_ms,
                    cm.ttfb_p50_ms,
                    false,
                    15.0,
                    2.0,
                ),
                metric_delta(
                    "ttfb_p95_ms",
                    bm.ttfb_p95_ms,
                    cm.ttfb_p95_ms,
                    false,
                    15.0,
                    3.0,
                ),
                metric_delta(
                    "udp_loss_pct",
                    bm.udp_loss_pct,
                    cm.udp_loss_pct,
                    false,
                    10.0,
                    1.0,
                ),
                metric_delta("udp_p95_ms", bm.udp_p95_ms, cm.udp_p95_ms, false, 15.0, 2.0),
                metric_delta(
                    "loaded_udp_loss_pct",
                    bm.loaded_udp_loss_pct,
                    cm.loaded_udp_loss_pct,
                    false,
                    10.0,
                    1.0,
                ),
                metric_delta(
                    "loaded_tcp_bloat_ms",
                    bm.loaded_tcp_bloat_ms,
                    cm.loaded_tcp_bloat_ms,
                    false,
                    15.0,
                    10.0,
                ),
            ];
            for d in &deltas {
                if d.verdict == "REGRESS" {
                    regressions += 1;
                } else if d.verdict == "IMPROVE" {
                    improvements += 1;
                }
            }
            let key = format!("{}/{}", csc.scenario, cm.mode_tag);
            rows.push(RowDiff {
                label: format!("{} [{}]", csc.scenario, cm.mode_tag),
                key,
                deltas,
            });
        }
    }
    BenchDiffReport {
        baseline_version: base.fletch_version.clone(),
        candidate_version: cand.fletch_version.clone(),
        baseline_suite: base.suite.clone(),
        candidate_suite: cand.suite.clone(),
        regressions,
        improvements,
        rows,
    }
}

fn format_impair_condition(sc: &ImpairScenarioRow) -> String {
    if sc.udp_blocked {
        format!(
            "RTT {}ms±{}ms | UDP BLOCKED | TCP loss {:.1}%",
            sc.rtt_ms, sc.jitter_ms, sc.tcp_loss_pct
        )
    } else {
        let mut cond = format!(
            "RTT {}ms±{}ms | UDP DL {:.1}% / UL {:.1}% (burst {})",
            sc.rtt_ms,
            sc.jitter_ms,
            sc.udp_loss_pct,
            sc.udp_ul_loss_pct,
            sc.udp_burst_len.max(1)
        );
        if let Some(cap) = sc.udp_rate_cap_mbps {
            cond.push_str(&format!(" | UDP cap {:.0}Mbps", cap));
        }
        cond.push_str(&format!(" | TCP loss {:.1}%", sc.tcp_loss_pct));
        cond
    }
}

fn render_terminal_report(report: &BenchReport) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "\n==================== FLETCH {} QUANTITATIVE BENCHMARK ({}) ====================\n",
        report.fletch_version,
        report.suite.to_ascii_uppercase()
    ));
    s.push_str(&format!(
        "Host: {}/{} | RSS: {:.1} MiB | UTC: {}\n",
        report.os, report.arch, report.rss_mb, report.timestamp_utc
    ));
    if !report.rows.is_empty() {
        s.push('\n');
        s.push_str(&format!(
            "{:<10} {:<7} {:>8} {:>9} {:>9} {:>9} {:>8} {:>9} {:>8} {:>8} {:>7} {:<11} {:>5}\n",
            "Mode",
            "Status",
            "Cold(ms)",
            "TTFB P50",
            "DL 1x",
            "DL 4x",
            "UL 1x",
            "UDP Loss",
            "UDP P95",
            "LoadLoss",
            "Bloat",
            "Carrier",
            "Score"
        ));
        s.push_str(&"-".repeat(118));
        s.push('\n');
        for r in &report.rows {
            let cold = r
                .cold_ttfb_ms
                .map_or_else(|| "-".into(), |v| format!("{v:.1}"));
            let carrier = carrier_from_pool(r.halo_pool.as_ref(), &r.network);
            let udp_loss = if r.udp_idle.supported {
                format!("{:.1}%", r.udp_idle.loss_pct)
            } else {
                "off".into()
            };
            let load_loss = if !r.udp_idle.supported {
                "off".into()
            } else if r.ttfb.ok > 0 || r.dl_4x_mbps > 0.0 {
                format!("{:.1}%", r.under_load.udp_loss_pct)
            } else {
                "-".into()
            };
            s.push_str(&format!(
                "{:<10} {:<7} {:>8} {:>7.1}ms {:>6.1}Mb {:>6.1}Mb {:>5.1}Mb {:>9} {:>6.1}ms {:>8} {:>+5.1}ms {:<11} {:>5.1}\n",
                r.mode_tag,
                r.status,
                cold,
                r.ttfb.p50_ms,
                r.dl_1x_mbps,
                r.dl_4x_mbps,
                r.ul_1x_mbps,
                udp_loss,
                r.udp_idle.p95_ms,
                load_loss,
                r.under_load.tcp_bloat_ms,
                carrier,
                r.score
            ));
        }
    }
    if !report.impairment.is_empty() {
        s.push_str("\n--- L4 Impairment & CrossRegion Matrix ---\n");
        for sc in &report.impairment {
            s.push_str(&format!(
                "\n[{}] {}\n",
                sc.scenario,
                format_impair_condition(sc)
            ));
            s.push_str(&format!(
                "{:<8} {:>6} {:>14} {:>9} {:>9} {:>9} {:>8} {:>8} {:>4} {:>5} {:>8} {:>8} {:<12}\n",
                "Mode",
                "TCP OK",
                "TTFB P50/P95",
                "DL 1x",
                "DL 4x",
                "UL 1x",
                "UDP Loss",
                "UDP P95",
                "OOO",
                "1200B",
                "LoadLoss",
                "Bloat",
                "Carrier"
            ));
            s.push_str(&"-".repeat(120));
            s.push('\n');
            for m in &sc.modes {
                let ttfb_pair = format!("{:.1}/{:.1}ms", m.ttfb_p50_ms, m.ttfb_p95_ms);
                let large = if m.udp_large_ok { "OK" } else { "FAIL" };
                s.push_str(&format!(
                    "{:<8} {:>5.0}% {:>14} {:>7.1}Mb {:>7.1}Mb {:>7.1}Mb {:>7.1}% {:>6.1}ms {:>4} {:>5} {:>7.1}% {:>+6.1}ms {:<12}\n",
                    m.mode_tag,
                    m.tcp_ok_rate * 100.0,
                    ttfb_pair,
                    m.dl_mbps,
                    m.dl_4x_mbps,
                    m.ul_1x_mbps,
                    m.udp_loss_pct,
                    m.udp_p95_ms,
                    m.udp_ooo,
                    large,
                    m.loaded_udp_loss_pct,
                    m.loaded_tcp_bloat_ms,
                    m.carrier_used
                ));
            }
        }
    }
    if let Some(ref rec) = report.recommended_mode {
        s.push_str(&format!("\nRecommended mode: {rec}\n"));
    }
    s.push_str("Diagnosis:\n");
    for d in &report.diagnosis {
        s.push_str(&format!("  - {d}\n"));
    }
    s
}

fn render_markdown_report(report: &BenchReport, diff: Option<&BenchDiffReport>) -> String {
    let mut md = format!(
        "# Fletch {} Quantitative Benchmark ({})\n\n- **Host**: `{}/{}`\n- **RSS**: `{:.1} MiB`\n- **Timestamp (UTC)**: `{}`\n",
        report.fletch_version, report.suite, report.os, report.arch, report.rss_mb, report.timestamp_utc
    );
    if let Some(ref rec) = report.recommended_mode {
        md.push_str(&format!("- **Recommended Mode**: `{rec}`\n"));
    }
    if !report.rows.is_empty() {
        md.push_str("\n## Mode Comparison\n\n| Mode | Status | Cold TTFB | Warm P50 / P95 | DL 1x | DL 4x | UL 1x | UDP Loss / Large | Under-Load UDP Loss / Bloat | Carrier | Score |\n| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | ---: |\n");
        for r in &report.rows {
            let cold = r
                .cold_ttfb_ms
                .map_or_else(|| "-".into(), |v| format!("{v:.1} ms"));
            let carrier = carrier_from_pool(r.halo_pool.as_ref(), &r.network);
            let large = if r.udp_idle.large_ok { "OK" } else { "FAIL" };
            md.push_str(&format!(
                "| `{}` | `{}` | {} | {:.1} / {:.1} ms | {:.1} Mbps | {:.1} Mbps | {:.1} Mbps | {:.1}% / {} | {:.1}% / +{:.1} ms | `{}` | **{:.1}** |\n",
                r.mode_tag,
                r.status,
                cold,
                r.ttfb.p50_ms,
                r.ttfb.p95_ms,
                r.dl_1x_mbps,
                r.dl_4x_mbps,
                r.ul_1x_mbps,
                r.udp_idle.loss_pct,
                large,
                r.under_load.udp_loss_pct,
                r.under_load.tcp_bloat_ms,
                carrier,
                r.score
            ));
        }
    }
    if !report.impairment.is_empty() {
        md.push_str("\n## L4 Impairment Matrix\n");
        for sc in &report.impairment {
            md.push_str(&format!(
                "\n### `{}`\n\n- **Conditions**: {}\n\n| Mode | TCP OK | TTFB P50/P95 | DL 1x | DL 4x | UL 1x | UDP Loss | UDP P95 | OOO | 1200B | LoadLoss | Bloat | Carrier |\n| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | :--- |\n",
                sc.scenario,
                format_impair_condition(sc)
            ));
            for m in &sc.modes {
                let large = if m.udp_large_ok { "OK" } else { "FAIL" };
                md.push_str(&format!(
                    "| `{}` | {:.0}% | {:.1}/{:.1} ms | {:.1} Mbps | {:.1} Mbps | {:.1} Mbps | {:.1}% | {:.1} ms | {} | {} | {:.1}% | {:+.1} ms | `{}` |\n",
                    m.mode_tag,
                    m.tcp_ok_rate * 100.0,
                    m.ttfb_p50_ms,
                    m.ttfb_p95_ms,
                    m.dl_mbps,
                    m.dl_4x_mbps,
                    m.ul_1x_mbps,
                    m.udp_loss_pct,
                    m.udp_p95_ms,
                    m.udp_ooo,
                    large,
                    m.loaded_udp_loss_pct,
                    m.loaded_tcp_bloat_ms,
                    m.carrier_used
                ));
            }
        }
    }
    md.push_str("\n## Diagnosis\n\n");
    for d in &report.diagnosis {
        md.push_str(&format!("- {d}\n"));
    }
    if let Some(df) = diff {
        md.push('\n');
        md.push_str(&render_markdown_diff(df));
    }
    md
}

fn render_terminal_diff(diff: &BenchDiffReport) -> String {
    let key_w = diff
        .rows
        .iter()
        .map(|r| r.key.len())
        .max()
        .unwrap_or(10)
        .max(10);
    let mut s = format!(
        "\n--- Baseline Diff ({} {} -> {} {} | +{} improved, !{} regressed) ---\n",
        diff.baseline_version,
        diff.baseline_suite,
        diff.candidate_version,
        diff.candidate_suite,
        diff.improvements,
        diff.regressions
    );
    s.push_str(&format!(
        "{:<key_w$} {:<20} {:>10} {:>10} {:>9} {:<9}\n",
        "Mode", "Metric", "Baseline", "Candidate", "Delta%", "Verdict"
    ));
    s.push_str(&"-".repeat(key_w + 64));
    s.push('\n');
    for r in &diff.rows {
        for d in &r.deltas {
            s.push_str(&format!(
                "{:<key_w$} {:<20} {:>10.2} {:>10.2} {:>+8.1}% {:<9}\n",
                r.key, d.metric, d.baseline, d.candidate, d.delta_pct, d.verdict
            ));
        }
    }
    s
}

fn render_markdown_diff(diff: &BenchDiffReport) -> String {
    let mut md = format!(
        "## Baseline Diff (`{}` -> `{}` | Improved: `{}`, Regressed: `{}`)\n\n| Mode | Metric | Baseline | Candidate | Delta | Verdict |\n| :--- | :--- | ---: | ---: | ---: | :--- |\n",
        diff.baseline_version, diff.candidate_version, diff.improvements, diff.regressions
    );
    for r in &diff.rows {
        for d in &r.deltas {
            md.push_str(&format!(
                "| `{}` | `{}` | {:.2} | {:.2} | {:+.1}% | **{}** |\n",
                r.key, d.metric, d.baseline, d.candidate, d.delta_pct, d.verdict
            ));
        }
    }
    md
}

fn write_outputs(
    report: &BenchReport,
    diff: Option<&BenchDiffReport>,
    json_out: Option<&Path>,
    md_out: Option<&Path>,
) -> Result<()> {
    if let Some(jp) = json_out {
        let payload = if let Some(df) = diff {
            serde_json::to_vec_pretty(&json!({ "report": report, "diff": df }))?
        } else {
            serde_json::to_vec_pretty(report)?
        };
        write_bytes_atomic(jp, &payload)?;
        eprintln!("[bench] wrote JSON report -> {}", jp.display());
    }
    if let Some(mp) = md_out {
        let md = render_markdown_report(report, diff);
        write_bytes_atomic(mp, md.as_bytes())?;
        eprintln!("[bench] wrote Markdown report -> {}", mp.display());
    }
    Ok(())
}

fn load_bench_report(path: &Path) -> Result<BenchReport> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read benchmark JSON {}", path.display()))?;
    let val: JsonValue = serde_json::from_str(&raw)
        .with_context(|| format!("invalid JSON in {}", path.display()))?;
    if let Some(inner) = val.get("report") {
        Ok(serde_json::from_value(inner.clone())?)
    } else {
        Ok(serde_json::from_value(val)?)
    }
}

struct LogLevelGuard(LogLevel);
impl LogLevelGuard {
    fn set(level: LogLevel) -> Self {
        let prev = LogHub::global().level();
        LogHub::global().set_level(level);
        Self(prev)
    }
}
impl Drop for LogLevelGuard {
    fn drop(&mut self) {
        LogHub::global().set_level(self.0);
    }
}

pub async fn run_bench_cmd(cmd: BenchCommand) -> Result<Option<BenchReport>> {
    crate::init_crypto_provider();
    match cmd {
        BenchCommand::Help => {
            print!("{}", bench_help_text());
            Ok(None)
        }
        BenchCommand::Live(opts) => {
            let _log_guard = LogLevelGuard::set(if opts.verbose {
                LogLevel::Info
            } else {
                LogLevel::Error
            });
            let (json_out, md_out, baseline) = (
                opts.json_out.clone(),
                opts.md_out.clone(),
                opts.baseline.clone(),
            );
            let report = run_live_bench(opts).await?;
            let diff = match baseline.as_deref() {
                Some(bp) => Some(compute_diff(&load_bench_report(bp)?, &report)),
                None => None,
            };
            print!("{}", render_terminal_report(&report));
            if let Some(ref df) = diff {
                print!("{}", render_terminal_diff(df));
            }
            write_outputs(
                &report,
                diff.as_ref(),
                json_out.as_deref(),
                md_out.as_deref(),
            )?;
            Ok(Some(report))
        }
        BenchCommand::Local(opts) => {
            let _log_guard = LogLevelGuard::set(if opts.verbose {
                LogLevel::Info
            } else {
                LogLevel::Error
            });
            let (json_out, md_out, baseline) = (
                opts.json_out.clone(),
                opts.md_out.clone(),
                opts.baseline.clone(),
            );
            let report = run_local_bench(opts).await?;
            let diff = match baseline.as_deref() {
                Some(bp) => Some(compute_diff(&load_bench_report(bp)?, &report)),
                None => None,
            };
            print!("{}", render_terminal_report(&report));
            if let Some(ref df) = diff {
                print!("{}", render_terminal_diff(df));
            }
            write_outputs(
                &report,
                diff.as_ref(),
                json_out.as_deref(),
                md_out.as_deref(),
            )?;
            Ok(Some(report))
        }
        BenchCommand::Diff {
            baseline,
            candidate,
            json_out,
            md_out,
        } => {
            let b = load_bench_report(&baseline)?;
            let c = load_bench_report(&candidate)?;
            let diff = compute_diff(&b, &c);
            print!("{}", render_terminal_diff(&diff));
            if let Some(jp) = json_out.as_deref() {
                write_bytes_atomic(jp, &serde_json::to_vec_pretty(&diff)?)?;
                eprintln!("[bench] wrote JSON diff -> {}", jp.display());
            }
            if let Some(mp) = md_out.as_deref() {
                write_bytes_atomic(mp, render_markdown_diff(&diff).as_bytes())?;
                eprintln!("[bench] wrote Markdown diff -> {}", mp.display());
            }
            Ok(None)
        }
    }
}
