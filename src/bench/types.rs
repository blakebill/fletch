use crate::{
    config::{load_config_from_file, quote_sensitive_yaml_scalars, strip_nulls, ProxyConfig},
    provider::proxy_provider::{parse_proxy_provider_payload, parse_single_share_link},
    transport::halo::HaloTelemetry,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::{
    net::{TcpListener as StdTcpListener, UdpSocket as StdUdpSocket},
    path::Path,
};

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

pub(super) fn r2(v: f64) -> f64 {
    if v.is_finite() {
        (v * 100.0).round() / 100.0
    } else {
        0.0
    }
}

pub(super) fn pct_ms(sorted_us: &[u64], p: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_us.len() - 1) as f64) * p).round() as usize;
    r2(sorted_us[idx.min(sorted_us.len() - 1)] as f64 / 1000.0)
}

pub(super) fn median_f64(mut vals: Vec<f64>) -> f64 {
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

pub(super) fn summarize_latencies(mut samples_us: Vec<u64>, total: usize) -> LatencySummary {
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

pub(super) fn process_rss_mb() -> f64 {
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
pub(super) fn mix_seed(base: u64, epoch: u64) -> u64 {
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

pub(super) fn free_dual_port() -> Result<u16> {
    for _ in 0..256 {
        let tcp = StdTcpListener::bind("127.0.0.1:0")?;
        let port = tcp.local_addr()?.port();
        if StdUdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return Ok(port);
        }
    }
    bail!("failed to allocate free loopback TCP+UDP port")
}

pub(super) fn snapshot_halo_pool(name: &str) -> Option<JsonValue> {
    let all = HaloTelemetry::global().pools_json();
    all.get("pools").and_then(|v| v.as_array()).and_then(|arr| {
        arr.iter()
            .find(|p| p.get("name").and_then(|n| n.as_str()) == Some(name))
            .cloned()
    })
}

pub(super) fn peer_has_v21(name: &str) -> bool {
    snapshot_halo_pool(name).and_then(|p| p.get("peerV21").and_then(|v| v.as_bool())) == Some(true)
}

pub(super) fn carrier_from_pool(pool: Option<&JsonValue>, fallback: &str) -> String {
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
