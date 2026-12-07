use super::ProviderMeta;
pub use super::{resolve_provider_path, resolve_provider_path_checked};
use crate::config::{GrpcOpts, ProxyConfig, ProxyProviderConfig, WsOpts};
use crate::dns::DnsResolver;
use crate::proxy::group::DynamicProviderLookup;
use crate::proxy::outbound::build_outbound;
use crate::proxy::OutboundHandler;
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use parking_lot::RwLock;
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value as JsonValue};
use std::collections::HashMap;
use std::ops::Deref;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use url::Url;

pub struct ProxyProviderEntry {
    meta: ProviderMeta,
    pub filter: Option<Regex>,
    pub exclude_filter: Option<Regex>,
    pub exclude_types: Vec<String>,
    pub proxies: RwLock<Vec<Arc<dyn OutboundHandler>>>,
    generation: Option<Arc<AtomicU64>>,
}

impl Deref for ProxyProviderEntry {
    type Target = ProviderMeta;
    fn deref(&self) -> &Self::Target { &self.meta }
}

fn opt_regex(opt: Option<&str>, name: &str, label: &str) -> Option<Regex> {
    let pat = opt.filter(|s| !s.is_empty())?;
    Regex::new(pat)
        .map_err(|e| crate::klog_warn!("proxy-provider '{name}' invalid {label} regex '{pat}': {e}"))
        .ok()
}

impl ProxyProviderEntry {
    pub fn new(name: String, config: ProxyProviderConfig, workdir: &Path) -> Self {
        let meta = ProviderMeta::new(
            "proxy", "proxies", name, &config.provider_type, config.url, config.interval,
            config.path.as_deref(), "yaml", workdir,
        );
        let filter = opt_regex(config.filter.as_deref(), &meta.name, "filter");
        let exclude_filter = opt_regex(config.exclude_filter.as_deref(), &meta.name, "exclude-filter");
        let exclude_types = config.exclude_type.as_deref().unwrap_or("")
            .split('|').map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect();
        Self {
            meta, filter, exclude_filter, exclude_types,
            proxies: RwLock::new(Vec::new()), generation: None,
        }
    }

    fn with_generation(mut self, gen: Arc<AtomicU64>) -> Self { self.generation = Some(gen); self }

    pub fn load_from_disk(&self, dns: &Arc<DnsResolver>, tcp_concurrent: bool) -> Result<usize> {
        self.meta.check_path()?;
        self.apply_bytes(&self.meta.read_cached_bytes()?, dns, tcp_concurrent, false)
    }

    pub async fn refresh(&self, dns: &Arc<DnsResolver>, tcp_concurrent: bool) -> Result<usize> {
        self.meta.check_path()?;
        let _guard = self.refresh_lock.lock().await;
        let (bytes, is_http) = self.meta.fetch_source_bytes(dns).await?;
        let count = self.apply_bytes(&bytes, dns, tcp_concurrent, is_http)?;
        if is_http { self.meta.persist_raw(&bytes); }
        Ok(count)
    }

    fn apply_bytes(
        &self, raw: &[u8], dns: &Arc<DnsResolver>, tcp_concurrent: bool, require_non_empty: bool,
    ) -> Result<usize> {
        let text = std::str::from_utf8(raw)
            .context("proxy-provider payload is not valid UTF-8")?.trim_start_matches('\u{FEFF}');
        let configs = parse_proxy_provider_payload(text)?;
        if require_non_empty && configs.is_empty() {
            bail!("proxy-provider '{}' parsed 0 valid proxies (keeping existing nodes)", self.name);
        }
        let mut built = Vec::new();
        for cfg in configs {
            if !self.matches_filters(&cfg) { continue; }
            match build_outbound(&cfg, dns.clone(), tcp_concurrent) {
                Ok(h) => built.push(h),
                Err(e) => crate::klog_warn!(
                    "proxy-provider '{}' skipping node '{}': {e:#}", self.name, cfg.name
                ),
            }
        }
        if require_non_empty && built.is_empty() && !self.proxies.read().is_empty() {
            bail!("proxy-provider '{}' yielded 0 usable proxies after filtering", self.name);
        }
        let count = built.len();
        *self.proxies.write() = built;
        if let Some(ref g) = self.generation { g.fetch_add(1, Ordering::AcqRel); }
        self.meta.touch_updated();
        Ok(count)
    }

    fn matches_filters(&self, cfg: &ProxyConfig) -> bool {
        if self.filter.as_ref().is_some_and(|re| !re.is_match(&cfg.name)) { return false; }
        if self.exclude_filter.as_ref().is_some_and(|re| re.is_match(&cfg.name)) { return false; }
        if !self.exclude_types.is_empty() {
            let t = cfg.proto.to_ascii_lowercase();
            if self.exclude_types.iter().any(|x| x == &t) { return false; }
        }
        true
    }

    pub fn to_json(&self) -> JsonValue {
        let proxies: Vec<JsonValue> = self.proxies.read().iter()
            .map(|p| serde_json::to_value(p.info_json()).unwrap_or_else(|_| json!({}))).collect();
        json!({
            "name": self.name, "type": "Proxy", "vehicleType": self.vehicle_type,
            "proxies": proxies, "updatedAt": self.updated_at.read().clone(),
        })
    }
}

pub struct ProxyProviderRegistry {
    providers: RwLock<HashMap<String, Arc<ProxyProviderEntry>>>,
    generation: Arc<AtomicU64>,
}

impl ProxyProviderRegistry {
    pub fn new(configs: &HashMap<String, ProxyProviderConfig>, workdir: &Path) -> Arc<Self> {
        Self::from_previous(configs, workdir, None, true).0
    }
    pub(crate) fn from_previous(
        configs: &HashMap<String, ProxyProviderConfig>, workdir: &Path,
        prev: Option<(&Self, &HashMap<String, ProxyProviderConfig>, bool)>, tcp_concurrent: bool,
    ) -> (Arc<Self>, Vec<Arc<ProxyProviderEntry>>, Vec<Arc<ProxyProviderEntry>>) {
        let generation = match prev {
            Some((p, _, _)) => { p.generation.fetch_add(1, Ordering::AcqRel); p.generation.clone() }
            None => Arc::new(AtomicU64::new(0)),
        };
        let (mut map, mut fresh, mut reused) = (HashMap::with_capacity(configs.len()), Vec::new(), Vec::new());
        for (n, c) in configs {
            let kept = prev.filter(|(_, cfgs, tc)| *tc == tcp_concurrent && cfgs.get(n) == Some(c))
                .and_then(|(p, _, _)| p.get(n))
                .filter(|e| !e.proxies.read().is_empty() && e.is_source_unchanged());
            if let Some(old) = kept {
                reused.push(old.clone());
                map.insert(n.clone(), old);
            } else {
                let ent = Arc::new(ProxyProviderEntry::new(n.clone(), c.clone(), workdir).with_generation(generation.clone()));
                fresh.push(ent.clone());
                map.insert(n.clone(), ent);
            }
        }
        (Arc::new(Self { providers: RwLock::new(map), generation }), fresh, reused)
    }
    pub fn entries(&self) -> Vec<Arc<ProxyProviderEntry>> { self.providers.read().values().cloned().collect() }
    pub fn get(&self, name: &str) -> Option<Arc<ProxyProviderEntry>> { self.providers.read().get(name).cloned() }
    pub fn to_json(&self) -> JsonValue {
        let map: serde_json::Map<_, _> = self.providers.read().iter()
            .map(|(n, e)| (n.clone(), e.to_json())).collect();
        json!({ "providers": map })
    }
}

impl DynamicProviderLookup for ProxyProviderRegistry {
    fn provider_proxies(&self, name: &str) -> Vec<Arc<dyn OutboundHandler>> {
        self.providers.read().get(name).map(|e| e.proxies.read().clone()).unwrap_or_default()
    }
    fn all_provider_proxies(&self) -> Vec<Arc<dyn OutboundHandler>> {
        self.providers.read().values().flat_map(|e| e.proxies.read().clone()).collect()
    }
    fn generation(&self) -> u64 { self.generation.load(Ordering::Acquire) }
}

#[derive(Deserialize)]
struct ClashProviderYaml { #[serde(default)] proxies: Vec<ProxyConfig> }

fn try_parse_payload_text(t: &str, allow_bare_list: bool) -> Option<Vec<ProxyConfig>> {
    if let Ok(doc) = serde_yaml::from_str::<ClashProviderYaml>(t) {
        if !doc.proxies.is_empty() { return Some(doc.proxies); }
    }
    if allow_bare_list {
        if let Ok(list) = serde_yaml::from_str::<Vec<ProxyConfig>>(t) {
            if !list.is_empty() && list.iter().any(|p| !p.name.is_empty() && !p.proto.is_empty()) {
                return Some(list);
            }
        }
    }
    let links = parse_share_link_lines(t);
    (!links.is_empty()).then_some(links)
}

pub fn parse_proxy_provider_payload(raw: &str) -> Result<Vec<ProxyConfig>> {
    let t = raw.trim().trim_start_matches('\u{FEFF}');
    if t.is_empty() { return Ok(Vec::new()); }
    if let Some(xs) = try_parse_payload_text(t, true) { return Ok(xs); }
    if let Some(dec) = try_decode_base64_text(t) {
        if let Some(xs) = try_parse_payload_text(dec.trim().trim_start_matches('\u{FEFF}'), false) {
            return Ok(xs);
        }
    }
    Ok(Vec::new())
}

fn try_decode_base64_text(s: &str) -> Option<String> {
    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() { return None; }
    for eng in [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Some(text) = eng.decode(compact.as_bytes()).ok().and_then(|b| String::from_utf8(b).ok()) {
            return Some(text);
        }
    }
    None
}

fn parse_share_link_lines(text: &str) -> Vec<ProxyConfig> {
    let (mut out, mut seen) = (Vec::new(), HashMap::<String, usize>::new());
    for l in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        if let Ok(mut cfg) = parse_single_share_link(l) {
            if cfg.name.trim().is_empty() { cfg.name = format!("{}-{}:{}", cfg.proto, cfg.server, cfg.port); }
            let cnt = seen.entry(cfg.name.clone()).or_insert(0);
            *cnt += 1;
            if *cnt > 1 { cfg.name = format!("{} ({})", cfg.name, *cnt); }
            out.push(cfg);
        }
    }
    out
}

fn pct_decode(s: &str) -> String { percent_encoding::percent_decode_str(s).decode_utf8_lossy().into_owned() }

fn parse_alpn_csv(s: &str) -> Option<Vec<String>> {
    let xs: Vec<_> = s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
    (!xs.is_empty()).then_some(xs)
}

fn set_ws_or_grpc(cfg: &mut ProxyConfig, net: &str, host: Option<&str>, path: Option<&str>, grpc_svc: Option<&str>) {
    if !net.is_empty() && net != "tcp" && net != "none" { cfg.network = Some(net.into()); }
    if net == "ws" {
        let mut headers = HashMap::new();
        if let Some(h) = host.filter(|s| !s.is_empty()) { headers.insert("Host".into(), h.into()); }
        let p = path.filter(|s| !s.is_empty()).unwrap_or("/").into();
        cfg.ws_opts = Some(WsOpts { path: p, headers, ..Default::default() });
    } else if net == "grpc" {
        cfg.grpc_opts = Some(GrpcOpts { grpc_service_name: grpc_svc.unwrap_or("").into() });
    }
}

fn base_proxy_from_url(url: &Url, scheme: &str, proto: &str, def_port: u16) -> Result<ProxyConfig> {
    let server = url.host_str().ok_or_else(|| anyhow!("{scheme}:// missing host"))?
        .trim_start_matches('[').trim_end_matches(']').to_string();
    let port = url.port().unwrap_or(def_port);
    let name = url.fragment().map(pct_decode).filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{scheme}-{server}:{port}"));
    Ok(ProxyConfig { name, proto: proto.into(), server, port, udp: Some(true), ..Default::default() })
}

fn apply_common_transport(cfg: &mut ProxyConfig, q: &HashMap<String, String>) {
    let net = q.get("type").or_else(|| q.get("net"))
        .map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "tcp".into());
    let grpc_svc = q.get("servicename").or_else(|| q.get("service-name")).or_else(|| q.get("path")).map(String::as_str);
    set_ws_or_grpc(cfg, &net, q.get("host").map(String::as_str), q.get("path").map(String::as_str), grpc_svc);
    if let Some(sni) = q.get("sni").or_else(|| q.get("peer")).filter(|s| !s.is_empty()) {
        cfg.sni = Some(sni.clone());
    }
    if let Some(fp) = q.get("fp").or_else(|| q.get("client-fingerprint")).filter(|s| !s.is_empty()) {
        cfg.client_fingerprint = Some(fp.clone());
    }
    if let Some(alpn) = q.get("alpn").and_then(|s| parse_alpn_csv(s)) { cfg.alpn = Some(alpn); }
    let insec = q.get("allowinsecure").or_else(|| q.get("insecure"));
    if insec.is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes")) { cfg.skip_cert_verify = Some(true); }
}

pub fn parse_single_share_link(link: &str) -> Result<ProxyConfig> {
    let t = link.trim();
    if let Some(r) = t.strip_prefix("vmess://") { return parse_vmess_link(r); }
    if let Some(r) = t.strip_prefix("ss://") { return parse_ss_link(r); }
    let url = Url::parse(t).context("invalid share link URL")?;
    let q: HashMap<String, String> = url.query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned())).collect();
    let ne = |k: &str| q.get(k).cloned().filter(|s| !s.is_empty());
    let mut cfg = match url.scheme().to_ascii_lowercase().as_str() {
        "vless" => {
            let sec = q.get("security").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            let is_reality = sec == "reality" || q.get("pbk").is_some_and(|s| !s.is_empty());
            let mut c = base_proxy_from_url(&url, "vless", "vless", 443)?;
            c.uuid = Some(pct_decode(url.username()));
            c.tls = Some(sec == "tls" || is_reality);
            c.flow = ne("flow");
            c.packet_encoding = ne("packetencoding").or_else(|| ne("packet-encoding"));
            if is_reality {
                let pbk = ne("pbk").ok_or_else(|| anyhow!("vless:// reality link missing pbk"))?;
                let sid = ne("sid").unwrap_or_default();
                let _ = crate::transport::reality::parse_reality_public_key(&pbk)?;
                let _ = crate::transport::reality::parse_reality_short_id(&sid)?;
                c.reality_opts = Some(crate::config::RealityOpts { public_key: pbk, short_id: sid });
            }
            c
        }
        "trojan" => {
            let mut c = base_proxy_from_url(&url, "trojan", "trojan", 443)?;
            c.password = Some(pct_decode(url.username())); c.tls = Some(true); c
        }
        "hysteria2" | "hy2" => {
            let mut c = base_proxy_from_url(&url, "hy2", "hysteria2", 443)?;
            c.password = Some(pct_decode(url.username()));
            c.obfs = ne("obfs"); c.obfs_password = ne("obfs-password"); c
        }
        "tuic" => {
            let mut c = base_proxy_from_url(&url, "tuic", "tuic", 443)?;
            c.uuid = Some(pct_decode(url.username()));
            c.password = Some(url.password().map(pct_decode).unwrap_or_default());
            c.congestion_controller = q.get("congestion_control").cloned();
            c.udp_relay_mode = q.get("udp_relay_mode").cloned(); c
        }
        "anytls" => {
            let mut c = base_proxy_from_url(&url, "anytls", "anytls", 443)?;
            c.password = Some(pct_decode(url.username())); c.tls = Some(true); c
        }
        "socks" | "socks5" => {
            let mut c = base_proxy_from_url(&url, "socks5", "socks5", 1080)?;
            c.username = (!url.username().is_empty()).then(|| pct_decode(url.username()));
            c.password = url.password().map(pct_decode);
            return Ok(c);
        }
        other => bail!("unsupported share link scheme: {other}"),
    };
    apply_common_transport(&mut cfg, &q);
    Ok(cfg)
}

fn parse_ss_link(rest: &str) -> Result<ProxyConfig> {
    let (main_q, frag) = rest.split_once('#').map_or((rest, String::new()), |(m, f)| (m, pct_decode(f)));
    let (main, q_opt) = main_q.split_once('?').map_or((main_q, None), |(a, q)| (a, Some(q)));
    if let Some(q) = q_opt {
        for (k, v) in q.split('&').filter_map(|p| p.split_once('=')) {
            if k.trim().eq_ignore_ascii_case("plugin") && !v.trim().is_empty() {
                bail!("unsupported ss:// SIP003 plugin parameter: {}", pct_decode(v.trim()));
            }
        }
    }
    let (userinfo, hp) = if let Some((u, hp)) = main.rsplit_once('@') {
        let up = pct_decode(u);
        (try_decode_base64_text(&up).unwrap_or(up), hp.to_string())
    } else {
        let dec = try_decode_base64_text(&pct_decode(main)).ok_or_else(|| anyhow!("invalid ss:// base64"))?;
        let (u, hp) = dec.rsplit_once('@').ok_or_else(|| anyhow!("ss:// missing @"))?;
        (u.into(), hp.into())
    };
    let (cipher, password) = userinfo.split_once(':').ok_or_else(|| anyhow!("ss:// missing cipher:password"))?;
    let clean = hp.trim().split('/').next().unwrap_or("").trim();
    let (host, pstr) = if let Some(r) = clean.strip_prefix('[') {
        let c = r.find(']').ok_or_else(|| anyhow!("ss:// unclosed IPv6 bracket in '{hp}'"))?;
        (&r[..c], r[c + 1..].strip_prefix(':').ok_or_else(|| anyhow!("ss:// missing port"))?)
    } else { clean.rsplit_once(':').ok_or_else(|| anyhow!("ss:// missing port"))? };
    let port: u16 = pstr.parse().map_err(|_| anyhow!("ss:// invalid port '{pstr}'"))?;
    if host.is_empty() || port == 0 { bail!("ss:// empty host or zero port"); }
    Ok(ProxyConfig {
        name: if frag.is_empty() { format!("ss-{host}:{port}") } else { frag },
        proto: "ss".into(), server: host.into(), port, cipher: Some(cipher.into()),
        password: Some(password.into()), udp: Some(true), ..Default::default()
    })
}

fn parse_vmess_link(rest: &str) -> Result<ProxyConfig> {
    let raw = try_decode_base64_text(rest).ok_or_else(|| anyhow!("invalid vmess:// base64"))?;
    let v: JsonValue = serde_json::from_str(&raw)?;
    let s = |k: &str| v.get(k).and_then(JsonValue::as_str).unwrap_or("").to_string();
    let u16_of = |k: &str| match v.get(k) {
        Some(JsonValue::Number(n)) => n.as_u64().unwrap_or(0) as u16,
        Some(JsonValue::String(st)) => st.trim().parse().unwrap_or(0),
        _ => 0,
    };
    let truthy = |val: Option<&JsonValue>| match val {
        Some(JsonValue::Bool(b)) => *b,
        Some(JsonValue::Number(n)) => n.as_u64() == Some(1),
        Some(JsonValue::String(st)) => {
            matches!(st.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "tls")
        }
        _ => false,
    };
    let (server, uuid, port, aid) = (s("add"), s("id"), u16_of("port"), u16_of("aid"));
    if server.is_empty() || port == 0 || uuid.is_empty() { bail!("incomplete vmess:// payload"); }
    let skip_cert = ["allowInsecure", "allowinsecure", "skip-cert-verify", "insecure"]
        .iter().any(|k| truthy(v.get(*k)));
    let alpn = match v.get("alpn") {
        Some(JsonValue::String(st)) => parse_alpn_csv(st),
        Some(JsonValue::Array(arr)) => {
            let xs: Vec<_> = arr.iter().filter_map(|x| x.as_str().map(|a| a.trim().to_string()))
                .filter(|x| !x.is_empty()).collect();
            (!xs.is_empty()).then_some(xs)
        }
        _ => None,
    };
    let (ps, scy) = (s("ps"), s("scy"));
    let mut cfg = ProxyConfig {
        name: if ps.is_empty() { format!("vmess-{server}:{port}") } else { ps },
        proto: "vmess".into(), server, port, uuid: Some(uuid), alter_id: Some(aid),
        cipher: Some(if scy.is_empty() { "auto".into() } else { scy }),
        tls: Some(truthy(v.get("tls"))), alpn, skip_cert_verify: skip_cert.then_some(true),
        udp: Some(true), ..Default::default()
    };
    let (net, host, path, sni) = (s("net").to_ascii_lowercase(), s("host"), s("path"), s("sni"));
    if !sni.is_empty() { cfg.sni = Some(sni); } else if !host.is_empty() { cfg.sni = Some(host.clone()); }
    set_ws_or_grpc(&mut cfg, &net, Some(&host), Some(&path), Some(&path));
    Ok(cfg)
}
