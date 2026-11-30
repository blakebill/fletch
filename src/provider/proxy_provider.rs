use crate::config::{GrpcOpts, ProxyConfig, ProxyProviderConfig, WsOpts};
use crate::dns::DnsResolver;
use crate::provider::http_fetch::fetch_url_bytes;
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
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use url::Url;

pub struct ProxyProviderEntry {
    pub name: String,
    pub config: ProxyProviderConfig,
    pub cache_path: PathBuf,
    pub vehicle_type: String,
    pub filter: Option<Regex>,
    pub exclude_filter: Option<Regex>,
    pub exclude_types: Vec<String>,
    pub proxies: RwLock<Vec<Arc<dyn OutboundHandler>>>,
    pub updated_at: RwLock<String>,
    refresh_lock: tokio::sync::Mutex<()>,
}

impl ProxyProviderEntry {
    pub fn new(name: String, config: ProxyProviderConfig, workdir: &Path) -> Self {
        let vehicle_type = match config.provider_type.trim().to_ascii_lowercase().as_str() {
            "http" => "HTTP".to_string(),
            _ => "File".to_string(),
        };
        let cache_path = resolve_provider_path(
            workdir,
            "proxies",
            &name,
            config.path.as_deref(),
            "yaml",
        );
        let filter = config
            .filter
            .as_deref()
            .filter(|s| !s.is_empty())
            .and_then(|p| Regex::new(p).ok());
        let exclude_filter = config
            .exclude_filter
            .as_deref()
            .filter(|s| !s.is_empty())
            .and_then(|p| Regex::new(p).ok());
        let exclude_types = config
            .exclude_type
            .as_deref()
            .unwrap_or("")
            .split('|')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        Self {
            name,
            config,
            cache_path,
            vehicle_type,
            filter,
            exclude_filter,
            exclude_types,
            proxies: RwLock::new(Vec::new()),
            updated_at: RwLock::new(chrono::Utc::now().to_rfc3339()),
            refresh_lock: tokio::sync::Mutex::new(()),
        }
    }

    pub fn load_from_disk(&self, dns: &Arc<DnsResolver>, tcp_concurrent: bool) -> Result<usize> {
        let raw = std::fs::read(&self.cache_path)
            .with_context(|| format!("failed to read proxy-provider file {}", self.cache_path.display()))?;
        self.apply_bytes(&raw, dns, tcp_concurrent, false)
    }

    pub async fn refresh(&self, dns: &Arc<DnsResolver>, tcp_concurrent: bool) -> Result<usize> {
        let _guard = self.refresh_lock.lock().await;
        if self.vehicle_type == "HTTP" {
            let url = self
                .config
                .url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow!("http proxy-provider '{}' missing url", self.name))?;
            let bytes = fetch_url_bytes(url, dns, Duration::from_secs(20)).await?;
            // Validate & build proxies completely BEFORE writing to disk cache or swapping live nodes.
            let count = self.apply_bytes(&bytes, dns, tcp_concurrent, true)?;
            if let Some(parent) = self.cache_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let mut tmp_os = self.cache_path.as_os_str().to_os_string();
            tmp_os.push(".tmp");
            let tmp_path = PathBuf::from(tmp_os);
            if std::fs::write(&tmp_path, &bytes).is_ok() {
                if self.cache_path.exists() {
                    let _ = std::fs::remove_file(&self.cache_path);
                }
                let _ = std::fs::rename(&tmp_path, &self.cache_path);
            }
            Ok(count)
        } else {
            let raw = std::fs::read(&self.cache_path)
                .with_context(|| format!("failed to read proxy-provider file {}", self.cache_path.display()))?;
            self.apply_bytes(&raw, dns, tcp_concurrent, false)
        }
    }

    fn apply_bytes(
        &self,
        raw: &[u8],
        dns: &Arc<DnsResolver>,
        tcp_concurrent: bool,
        require_non_empty: bool,
    ) -> Result<usize> {
        let text = std::str::from_utf8(raw)
            .context("proxy-provider payload is not valid UTF-8")?
            .trim_start_matches('\u{FEFF}');
        let configs = parse_proxy_provider_payload(text)?;
        if require_non_empty && configs.is_empty() {
            bail!(
                "proxy-provider '{}' parsed 0 valid proxies (refusing to overwrite existing nodes)",
                self.name
            );
        }
        let mut built = Vec::new();
        for cfg in configs {
            if !self.matches_filters(&cfg) {
                continue;
            }
            match build_outbound(&cfg, dns.clone(), tcp_concurrent) {
                Ok(h) => built.push(h),
                Err(err) => {
                    crate::klog_warn!(
                        "proxy-provider '{}' skipping node '{}': {err:#}",
                        self.name,
                        cfg.name
                    );
                }
            }
        }
        if require_non_empty && built.is_empty() && !self.proxies.read().is_empty() {
            bail!(
                "proxy-provider '{}' yielded 0 usable proxies after filtering (keeping existing nodes)",
                self.name
            );
        }
        let count = built.len();
        *self.proxies.write() = built;
        *self.updated_at.write() = chrono::Utc::now().to_rfc3339();
        Ok(count)
    }

    fn matches_filters(&self, cfg: &ProxyConfig) -> bool {
        if let Some(re) = &self.filter {
            if !re.is_match(&cfg.name) {
                return false;
            }
        }
        if let Some(re) = &self.exclude_filter {
            if re.is_match(&cfg.name) {
                return false;
            }
        }
        if !self.exclude_types.is_empty() {
            let t = cfg.proto.to_ascii_lowercase();
            if self.exclude_types.iter().any(|x| x == &t) {
                return false;
            }
        }
        true
    }

    pub fn to_json(&self) -> JsonValue {
        let proxies: Vec<JsonValue> = self
            .proxies
            .read()
            .iter()
            .map(|p| serde_json::to_value(p.info_json()).unwrap_or_else(|_| json!({})))
            .collect();
        json!({
            "name": self.name,
            "type": "Proxy",
            "vehicleType": self.vehicle_type,
            "proxies": proxies,
            "updatedAt": self.updated_at.read().clone(),
        })
    }
}

pub struct ProxyProviderRegistry {
    providers: RwLock<HashMap<String, Arc<ProxyProviderEntry>>>,
}

impl ProxyProviderRegistry {
    pub fn new(configs: &HashMap<String, ProxyProviderConfig>, workdir: &Path) -> Arc<Self> {
        let mut map = HashMap::new();
        for (name, cfg) in configs {
            map.insert(
                name.clone(),
                Arc::new(ProxyProviderEntry::new(name.clone(), cfg.clone(), workdir)),
            );
        }
        Arc::new(Self {
            providers: RwLock::new(map),
        })
    }

    pub fn entries(&self) -> Vec<Arc<ProxyProviderEntry>> {
        self.providers.read().values().cloned().collect()
    }

    pub fn get(&self, name: &str) -> Option<Arc<ProxyProviderEntry>> {
        self.providers.read().get(name).cloned()
    }

    pub fn to_json(&self) -> JsonValue {
        let mut map = serde_json::Map::new();
        for (name, entry) in self.providers.read().iter() {
            map.insert(name.clone(), entry.to_json());
        }
        json!({ "providers": map })
    }
}

impl DynamicProviderLookup for ProxyProviderRegistry {
    fn provider_proxies(&self, name: &str) -> Vec<Arc<dyn OutboundHandler>> {
        self.providers
            .read()
            .get(name)
            .map(|e| e.proxies.read().clone())
            .unwrap_or_default()
    }

    fn all_provider_proxies(&self) -> Vec<Arc<dyn OutboundHandler>> {
        let mut out = Vec::new();
        for entry in self.providers.read().values() {
            out.extend(entry.proxies.read().iter().cloned());
        }
        out
    }
}

#[derive(Deserialize)]
struct ClashProviderYaml {
    #[serde(default)]
    proxies: Vec<ProxyConfig>,
}

/// Parses either Clash YAML (`proxies:` mapping or sequence) OR raw / Base64-encoded share links.
pub fn parse_proxy_provider_payload(raw: &str) -> Result<Vec<ProxyConfig>> {
    let trimmed = raw.trim().trim_start_matches('\u{FEFF}');
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    // 1. Try Clash YAML with top-level `proxies:` key
    if let Ok(doc) = serde_yaml::from_str::<ClashProviderYaml>(trimmed) {
        if !doc.proxies.is_empty() {
            return Ok(doc.proxies);
        }
    }

    // 2. Try YAML sequence of proxy entries
    if let Ok(list) = serde_yaml::from_str::<Vec<ProxyConfig>>(trimmed) {
        if !list.is_empty() && list.iter().any(|p| !p.name.is_empty() && !p.proto.is_empty()) {
            return Ok(list);
        }
    }

    // 3. Try share links directly, or after Base64 decoding
    let direct_links = parse_share_link_lines(trimmed);
    if !direct_links.is_empty() {
        return Ok(direct_links);
    }

    if let Some(decoded) = try_decode_base64_text(trimmed) {
        let decoded_trimmed = decoded.trim().trim_start_matches('\u{FEFF}');
        if let Ok(doc) = serde_yaml::from_str::<ClashProviderYaml>(decoded_trimmed) {
            if !doc.proxies.is_empty() {
                return Ok(doc.proxies);
            }
        }
        let decoded_links = parse_share_link_lines(decoded_trimmed);
        if !decoded_links.is_empty() {
            return Ok(decoded_links);
        }
    }

    Ok(Vec::new())
}

fn try_decode_base64_text(s: &str) -> Option<String> {
    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return None;
    }
    let engines = [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ];
    for eng in engines {
        if let Ok(bytes) = eng.decode(compact.as_bytes()) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Some(text);
            }
        }
    }
    None
}

fn parse_share_link_lines(text: &str) -> Vec<ProxyConfig> {
    let mut out = Vec::new();
    let mut seen_names: HashMap<String, usize> = HashMap::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Ok(mut cfg) = parse_single_share_link(l) {
            if cfg.name.trim().is_empty() {
                cfg.name = format!("{}-{}:{}", cfg.proto, cfg.server, cfg.port);
            }
            let count = seen_names.entry(cfg.name.clone()).or_insert(0);
            *count += 1;
            if *count > 1 {
                cfg.name = format!("{} ({})", cfg.name, *count);
            }
            out.push(cfg);
        }
    }
    out
}

pub fn parse_single_share_link(link: &str) -> Result<ProxyConfig> {
    let trimmed = link.trim();
    if let Some(rest) = trimmed.strip_prefix("vmess://") {
        return parse_vmess_link(rest);
    }
    if let Some(rest) = trimmed.strip_prefix("ss://") {
        return parse_ss_link(rest);
    }
    let url = Url::parse(trimmed).context("invalid share link URL")?;
    let scheme = url.scheme().to_ascii_lowercase();
    match scheme.as_str() {
        "trojan" => parse_trojan_link(&url),
        "vless" => parse_vless_link(&url),
        "hysteria2" | "hy2" => parse_hy2_link(&url),
        "tuic" => parse_tuic_link(&url),
        "anytls" => parse_anytls_link(&url),
        "socks" | "socks5" => parse_socks5_link(&url),
        other => bail!("unsupported share link scheme: {other}"),
    }
}

fn pct_decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}

fn query_map(url: &Url) -> HashMap<String, String> {
    url.query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect()
}

fn apply_common_transport(cfg: &mut ProxyConfig, q: &HashMap<String, String>) {
    let net = q
        .get("type")
        .or_else(|| q.get("net"))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "tcp".to_string());
    if net != "tcp" && net != "none" {
        cfg.network = Some(net.clone());
    }
    if net == "ws" {
        let mut headers = HashMap::new();
        if let Some(h) = q.get("host").filter(|s| !s.is_empty()) {
            headers.insert("Host".to_string(), h.clone());
        }
        cfg.ws_opts = Some(WsOpts {
            path: q.get("path").cloned().unwrap_or_else(|| "/".to_string()),
            headers,
            ..Default::default()
        });
    } else if net == "grpc" {
        cfg.grpc_opts = Some(GrpcOpts {
            grpc_service_name: q
                .get("servicename")
                .or_else(|| q.get("service-name"))
                .or_else(|| q.get("path"))
                .cloned()
                .unwrap_or_default(),
        });
    }
    if let Some(sni) = q
        .get("sni")
        .or_else(|| q.get("peer"))
        .filter(|s| !s.is_empty())
    {
        cfg.sni = Some(sni.clone());
    }
    if let Some(alpn) = q.get("alpn").filter(|s| !s.is_empty()) {
        cfg.alpn = Some(
            alpn.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect(),
        );
    }
    if let Some(insecure) = q.get("allowinsecure").or_else(|| q.get("insecure")) {
        if matches!(insecure.as_str(), "1" | "true" | "yes") {
            cfg.skip_cert_verify = Some(true);
        }
    }
}

fn clean_url_host(url: &Url, scheme: &str) -> Result<String> {
    let h = url
        .host_str()
        .ok_or_else(|| anyhow!("{scheme}:// missing host"))?;
    Ok(h.trim_start_matches('[').trim_end_matches(']').to_string())
}

fn parse_host_port_strict(hp: &str) -> Result<(String, u16)> {
    // Strip any trailing path (e.g. `1.2.3.4:80/`)
    let clean = hp.trim().split('/').next().unwrap_or("").trim();
    if let Some(rest) = clean.strip_prefix('[') {
        let close = rest
            .find(']')
            .ok_or_else(|| anyhow!("ss:// unclosed IPv6 bracket in '{hp}'"))?;
        let host = rest[..close].to_string();
        let after = &rest[close + 1..];
        let port_str = after
            .strip_prefix(':')
            .ok_or_else(|| anyhow!("ss:// missing port in '{hp}'"))?;
        let port = port_str
            .parse::<u16>()
            .map_err(|_| anyhow!("ss:// invalid port '{port_str}'"))?;
        if host.is_empty() || port == 0 {
            bail!("ss:// empty host or zero port in '{hp}'");
        }
        return Ok((host, port));
    }
    let (host, port_str) = clean
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("ss:// missing port in '{hp}'"))?;
    let port = port_str
        .parse::<u16>()
        .map_err(|_| anyhow!("ss:// invalid port '{port_str}'"))?;
    if host.is_empty() || port == 0 {
        bail!("ss:// empty host or zero port in '{hp}'");
    }
    Ok((host.to_string(), port))
}

fn parse_ss_link(rest: &str) -> Result<ProxyConfig> {
    let (main, frag) = match rest.split_once('#') {
        Some((m, f)) => (m, pct_decode(f)),
        None => (rest, String::new()),
    };
    let main = main.split_once('?').map(|(a, _)| a).unwrap_or(main);

    let (userinfo_raw, hostport) = if let Some((u, hp)) = main.rsplit_once('@') {
        let u_dec = try_decode_base64_text(u).unwrap_or_else(|| pct_decode(u));
        (u_dec, hp.to_string())
    } else {
        let dec = try_decode_base64_text(main).ok_or_else(|| anyhow!("invalid ss:// base64"))?;
        let (u, hp) = dec
            .rsplit_once('@')
            .ok_or_else(|| anyhow!("ss:// missing @"))?;
        (u.to_string(), hp.to_string())
    };

    let (cipher, password) = userinfo_raw
        .split_once(':')
        .ok_or_else(|| anyhow!("ss:// missing cipher:password"))?;
    let (server, port) = parse_host_port_strict(&hostport)?;

    Ok(ProxyConfig {
        name: if frag.is_empty() {
            format!("ss-{server}:{port}")
        } else {
            frag
        },
        proto: "ss".to_string(),
        server,
        port,
        cipher: Some(cipher.to_string()),
        password: Some(password.to_string()),
        udp: Some(true),
        ..Default::default()
    })
}

fn parse_vmess_link(rest: &str) -> Result<ProxyConfig> {
    let decoded = try_decode_base64_text(rest).ok_or_else(|| anyhow!("invalid vmess:// base64"))?;
    let v: JsonValue = serde_json::from_str(&decoded)?;
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let port = match v.get("port") {
        Some(JsonValue::Number(n)) => n.as_u64().unwrap_or(0) as u16,
        Some(JsonValue::String(st)) => st.trim().parse::<u16>().unwrap_or(0),
        _ => 0,
    };
    let aid = match v.get("aid") {
        Some(JsonValue::Number(n)) => n.as_u64().unwrap_or(0) as u16,
        Some(JsonValue::String(st)) => st.trim().parse::<u16>().unwrap_or(0),
        _ => 0,
    };
    let server = s("add");
    let uuid = s("id");
    if server.is_empty() || port == 0 || uuid.is_empty() {
        bail!("incomplete vmess:// payload");
    }
    let mut cfg = ProxyConfig {
        name: {
            let ps = s("ps");
            if ps.is_empty() {
                format!("vmess-{server}:{port}")
            } else {
                ps
            }
        },
        proto: "vmess".to_string(),
        server,
        port,
        uuid: Some(uuid),
        alter_id: Some(aid),
        cipher: Some({
            let scy = s("scy");
            if scy.is_empty() {
                "auto".to_string()
            } else {
                scy
            }
        }),
        tls: Some(s("tls").eq_ignore_ascii_case("tls")),
        udp: Some(true),
        ..Default::default()
    };
    let net = s("net").to_ascii_lowercase();
    if !net.is_empty() && net != "tcp" {
        cfg.network = Some(net.clone());
    }
    let host = s("host");
    let path = s("path");
    let sni = s("sni");
    if !sni.is_empty() {
        cfg.sni = Some(sni);
    } else if !host.is_empty() {
        cfg.sni = Some(host.clone());
    }
    if net == "ws" {
        let mut headers = HashMap::new();
        if !host.is_empty() {
            headers.insert("Host".to_string(), host);
        }
        cfg.ws_opts = Some(WsOpts {
            path: if path.is_empty() { "/".to_string() } else { path },
            headers,
            ..Default::default()
        });
    } else if net == "grpc" {
        cfg.grpc_opts = Some(GrpcOpts {
            grpc_service_name: path,
        });
    }
    Ok(cfg)
}

fn parse_vless_link(url: &Url) -> Result<ProxyConfig> {
    let q = query_map(url);
    let server = clean_url_host(url, "vless")?;
    let port = url.port().unwrap_or(443);
    let uuid = pct_decode(url.username());
    let name = url
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("vless-{server}:{port}"));
    let security = q.get("security").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let mut cfg = ProxyConfig {
        name,
        proto: "vless".to_string(),
        server,
        port,
        uuid: Some(uuid),
        tls: Some(matches!(security.as_str(), "tls" | "reality")),
        flow: q.get("flow").cloned().filter(|s| !s.is_empty()),
        udp: Some(true),
        ..Default::default()
    };
    apply_common_transport(&mut cfg, &q);
    Ok(cfg)
}

fn parse_trojan_link(url: &Url) -> Result<ProxyConfig> {
    let q = query_map(url);
    let server = clean_url_host(url, "trojan")?;
    let port = url.port().unwrap_or(443);
    let password = pct_decode(url.username());
    let name = url
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("trojan-{server}:{port}"));
    let mut cfg = ProxyConfig {
        name,
        proto: "trojan".to_string(),
        server,
        port,
        password: Some(password),
        tls: Some(true),
        udp: Some(true),
        ..Default::default()
    };
    apply_common_transport(&mut cfg, &q);
    Ok(cfg)
}

fn parse_hy2_link(url: &Url) -> Result<ProxyConfig> {
    let q = query_map(url);
    let server = clean_url_host(url, "hy2")?;
    let port = url.port().unwrap_or(443);
    let password = pct_decode(url.username());
    let name = url
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("hy2-{server}:{port}"));
    let mut cfg = ProxyConfig {
        name,
        proto: "hysteria2".to_string(),
        server,
        port,
        password: Some(password),
        obfs: q.get("obfs").cloned().filter(|s| !s.is_empty()),
        obfs_password: q.get("obfs-password").cloned().filter(|s| !s.is_empty()),
        udp: Some(true),
        ..Default::default()
    };
    apply_common_transport(&mut cfg, &q);
    Ok(cfg)
}

fn parse_tuic_link(url: &Url) -> Result<ProxyConfig> {
    let q = query_map(url);
    let server = clean_url_host(url, "tuic")?;
    let port = url.port().unwrap_or(443);
    let uuid = pct_decode(url.username());
    let password = url.password().map(pct_decode).unwrap_or_default();
    let name = url
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("tuic-{server}:{port}"));
    let mut cfg = ProxyConfig {
        name,
        proto: "tuic".to_string(),
        server,
        port,
        uuid: Some(uuid),
        password: Some(password),
        congestion_controller: q.get("congestion_control").cloned(),
        udp_relay_mode: q.get("udp_relay_mode").cloned(),
        udp: Some(true),
        ..Default::default()
    };
    apply_common_transport(&mut cfg, &q);
    Ok(cfg)
}

fn parse_anytls_link(url: &Url) -> Result<ProxyConfig> {
    let q = query_map(url);
    let server = clean_url_host(url, "anytls")?;
    let port = url.port().unwrap_or(443);
    let password = pct_decode(url.username());
    let name = url
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("anytls-{server}:{port}"));
    let mut cfg = ProxyConfig {
        name,
        proto: "anytls".to_string(),
        server,
        port,
        password: Some(password),
        tls: Some(true),
        udp: Some(true),
        ..Default::default()
    };
    apply_common_transport(&mut cfg, &q);
    Ok(cfg)
}

fn parse_socks5_link(url: &Url) -> Result<ProxyConfig> {
    let server = clean_url_host(url, "socks5")?;
    let port = url.port().unwrap_or(1080);
    let name = url
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("socks5-{server}:{port}"));
    Ok(ProxyConfig {
        name,
        proto: "socks5".to_string(),
        server,
        port,
        username: (!url.username().is_empty()).then(|| pct_decode(url.username())),
        password: url.password().map(pct_decode),
        udp: Some(true),
        ..Default::default()
    })
}

pub fn resolve_provider_path(
    workdir: &Path,
    subdir: &str,
    name: &str,
    configured: Option<&str>,
    default_ext: &str,
) -> PathBuf {
    if let Some(p) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        let pb = PathBuf::from(p);
        if pb.is_absolute() {
            return pb;
        }
        return workdir.join(pb);
    }
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    workdir.join(subdir).join(format!("{safe}.{default_ext}"))
}
