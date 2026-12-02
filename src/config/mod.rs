use anyhow::{bail, Context, Result};
use serde::{Deserialize, Deserializer, Serialize};
use serde_yaml::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", default)]
pub struct RawConfig {
    pub port: u16,
    pub socks_port: u16,
    pub mixed_port: u16,
    pub allow_lan: bool,
    pub bind_address: String,
    pub mode: String,
    pub log_level: String,
    pub ipv6: bool,
    pub find_process_mode: String,
    pub tcp_concurrent: bool,
    pub unified_delay: bool,
    pub keep_alive_idle: u64,
    pub keep_alive_interval: u64,
    pub geodata_mode: bool,
    pub geodata_loader: String,
    pub geo_auto_update: bool,
    pub external_controller: String,
    #[serde(default, deserialize_with = "de_string_lenient")]
    pub secret: String,
    pub external_ui: String,
    pub external_ui_url: String,
    pub profile: ProfileConfig,
    pub sniffer: SnifferConfig,
    pub hosts: HashMap<String, StringOrVec>,
    pub dns: DnsConfig,
    pub tun: TunConfig,
    pub proxies: Vec<ProxyConfig>,
    pub proxy_providers: HashMap<String, ProxyProviderConfig>,
    pub proxy_groups: Vec<ProxyGroupConfig>,
    pub rule_providers: HashMap<String, RuleProviderConfig>,
    pub rules: Vec<String>,
}

impl Default for RawConfig {
    fn default() -> Self {
        Self {
            port: 0,
            socks_port: 0,
            mixed_port: 0,
            allow_lan: false,
            bind_address: "*".to_string(),
            mode: "rule".to_string(),
            log_level: "info".to_string(),
            ipv6: false,
            find_process_mode: "off".to_string(),
            tcp_concurrent: true,
            unified_delay: true,
            keep_alive_idle: 15,
            keep_alive_interval: 15,
            geodata_mode: true,
            geodata_loader: "memconservative".to_string(),
            geo_auto_update: false,
            external_controller: String::new(),
            secret: String::new(),
            external_ui: String::new(),
            external_ui_url: String::new(),
            profile: ProfileConfig::default(),
            sniffer: SnifferConfig::default(),
            hosts: HashMap::new(),
            dns: DnsConfig::default(),
            tun: TunConfig::default(),
            proxies: Vec::new(),
            proxy_providers: HashMap::new(),
            proxy_groups: Vec::new(),
            rule_providers: HashMap::new(),
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum StringOrVec {
    One(String),
    Many(Vec<String>),
}

impl StringOrVec {
    pub fn into_vec(self) -> Vec<String> {
        match self {
            Self::One(s) => vec![s],
            Self::Many(v) => v,
        }
    }

    pub fn as_vec(&self) -> Vec<String> {
        match self {
            Self::One(s) => vec![s.clone()],
            Self::Many(v) => v.clone(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case", default)]
pub struct ProfileConfig {
    pub store_selected: bool,
    pub store_fake_ip: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", default)]
pub struct SnifferConfig {
    pub enable: bool,
    pub force_dns_mapping: bool,
    pub parse_pure_ip: bool,
    pub override_destination: bool,
    pub sniff: HashMap<String, SniffProtocolConfig>,
    pub skip_domain: Vec<String>,
    pub skip_dst_address: Vec<String>,
}

impl Default for SnifferConfig {
    fn default() -> Self {
        Self {
            enable: false,
            force_dns_mapping: false,
            parse_pure_ip: true,
            override_destination: false,
            sniff: HashMap::new(),
            skip_domain: Vec::new(),
            skip_dst_address: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case", default)]
pub struct SniffProtocolConfig {
    #[serde(deserialize_with = "de_string_vec_lenient")]
    pub ports: Vec<String>,
    pub override_destination: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", default)]
pub struct DnsConfig {
    pub enable: bool,
    pub ipv6: bool,
    pub use_hosts: bool,
    pub use_system_hosts: bool,
    pub respect_rules: bool,
    pub prefer_h3: bool,
    pub direct_nameserver_follow_policy: bool,
    pub listen: String,
    pub enhanced_mode: String,
    pub fake_ip_range: String,
    pub fake_ip_range6: String,
    pub fake_ip_filter_mode: String,
    pub fake_ip_filter: Vec<String>,
    pub default_nameserver: Vec<String>,
    pub proxy_server_nameserver: Vec<String>,
    pub proxy_server_nameserver_policy: HashMap<String, StringOrVec>,
    pub direct_nameserver: Vec<String>,
    pub nameserver: Vec<String>,
    pub fallback: Vec<String>,
    pub nameserver_policy: HashMap<String, StringOrVec>,
    pub fallback_filter: FallbackFilterConfig,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            ipv6: false,
            use_hosts: true,
            use_system_hosts: true,
            respect_rules: false,
            prefer_h3: false,
            direct_nameserver_follow_policy: false,
            listen: String::new(),
            enhanced_mode: "redir-host".to_string(),
            fake_ip_range: "198.18.0.1/16".to_string(),
            fake_ip_range6: "fc00::/18".to_string(),
            fake_ip_filter_mode: "blacklist".to_string(),
            fake_ip_filter: Vec::new(),
            default_nameserver: Vec::new(),
            proxy_server_nameserver: Vec::new(),
            proxy_server_nameserver_policy: HashMap::new(),
            direct_nameserver: Vec::new(),
            nameserver: Vec::new(),
            fallback: Vec::new(),
            nameserver_policy: HashMap::new(),
            fallback_filter: FallbackFilterConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case", default)]
pub struct FallbackFilterConfig {
    pub geoip: bool,
    pub geoip_code: String,
    pub ipcidr: Vec<String>,
    pub domain: Vec<String>,
}

pub const DEFAULT_TUN_MTU: u32 = 9000;

#[inline]
pub fn normalize_tun_mtu(raw: u32) -> u32 {
    if raw == 0 {
        DEFAULT_TUN_MTU
    } else {
        raw.clamp(1280, 65535)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", default)]
pub struct TunConfig {
    pub enable: bool,
    pub device: String,
    pub stack: String,
    pub mtu: u32,
    pub inet4_address: Vec<String>,
    pub inet6_address: Vec<String>,
    pub auto_route: bool,
    pub strict_route: bool,
    pub auto_detect_interface: bool,
    pub dns_hijack: Vec<String>,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            enable: false,
            device: "Dart TUN".to_string(),
            stack: "gvisor".to_string(),
            mtu: DEFAULT_TUN_MTU,
            inet4_address: vec!["198.18.0.1/30".to_string()],
            inet6_address: Vec::new(),
            auto_route: true,
            strict_route: true,
            auto_detect_interface: true,
            dns_hijack: vec!["any:53".to_string(), "tcp://any:53".to_string()],
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case", default)]
pub struct WsOpts {
    pub path: String,
    pub headers: HashMap<String, String>,
    pub max_early_data: usize,
    pub early_data_header_name: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case", default)]
pub struct H2Opts {
    pub path: String,
    pub host: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case", default)]
pub struct HttpOpts {
    pub method: String,
    pub path: Vec<String>,
    pub headers: HashMap<String, StringOrVec>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case", default)]
pub struct GrpcOpts {
    pub grpc_service_name: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case", default)]
pub struct ProxyConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub proto: String,
    pub server: String,
    #[serde(deserialize_with = "de_u16_lenient")]
    pub port: u16,
    pub cipher: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string_lenient")]
    pub password: Option<String>,
    pub uuid: Option<String>,
    #[serde(rename = "alterId", alias = "alter-id", default, deserialize_with = "de_opt_u16_lenient")]
    pub alter_id: Option<u16>,
    #[serde(default, deserialize_with = "de_opt_string_lenient")]
    pub username: Option<String>,
    pub network: Option<String>,
    pub tls: Option<bool>,
    pub sni: Option<String>,
    pub servername: Option<String>,
    pub alpn: Option<Vec<String>>,
    pub skip_cert_verify: Option<bool>,
    pub client_fingerprint: Option<String>,
    pub flow: Option<String>,
    pub udp: Option<bool>,
    pub plugin: Option<String>,
    pub plugin_opts: Option<HashMap<String, Value>>,
    pub ws_opts: Option<WsOpts>,
    pub h2_opts: Option<H2Opts>,
    pub http_opts: Option<HttpOpts>,
    pub grpc_opts: Option<GrpcOpts>,
    // Hysteria2 / TUIC / AnyTLS fields
    pub obfs: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string_lenient")]
    pub obfs_password: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string_lenient")]
    pub up: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string_lenient")]
    pub down: Option<String>,
    pub congestion_controller: Option<String>,
    pub udp_relay_mode: Option<String>,
    pub idle_session_check_interval: Option<u64>,
    pub idle_session_timeout: Option<u64>,
    pub min_idle_session: Option<usize>,
    pub disable_reuse: Option<bool>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

impl ProxyConfig {
    pub fn effective_sni(&self) -> String {
        if let Some(s) = &self.sni {
            if !s.trim().is_empty() {
                return s.trim().to_string();
            }
        }
        if let Some(s) = &self.servername {
            if !s.trim().is_empty() {
                return s.trim().to_string();
            }
        }
        if let Some(ws) = &self.ws_opts {
            for (k, v) in &ws.headers {
                if k.eq_ignore_ascii_case("host") && !v.trim().is_empty() {
                    return v.trim().to_string();
                }
            }
        }
        self.server.clone()
    }

    pub fn effective_network(&self) -> &str {
        self.network.as_deref().unwrap_or("tcp")
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case", default)]
pub struct ProxyProviderConfig {
    #[serde(rename = "type")]
    pub provider_type: String,
    pub url: Option<String>,
    pub path: Option<String>,
    pub interval: Option<u64>,
    pub filter: Option<String>,
    pub exclude_filter: Option<String>,
    pub exclude_type: Option<String>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case", default)]
pub struct ProxyGroupConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub group_type: String,
    pub proxies: Vec<String>,
    #[serde(rename = "use")]
    pub use_providers: Vec<String>,
    pub url: Option<String>,
    pub interval: Option<u64>,
    pub timeout: Option<u64>,
    pub tolerance: Option<u16>,
    pub lazy: Option<bool>,
    pub max_failed_times: Option<u32>,
    pub strategy: Option<String>,
    pub mode: Option<String>,
    pub filter: Option<String>,
    pub exclude_filter: Option<String>,
    pub exclude_type: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string_lenient")]
    pub expected_status: Option<String>,
    pub empty_fallback: Option<String>,
    pub disable_udp: Option<bool>,
    pub hidden: Option<bool>,
    pub icon: Option<String>,
    pub include_all: Option<bool>,
    pub include_all_proxies: Option<bool>,
    pub include_all_providers: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case", default)]
pub struct RuleProviderConfig {
    #[serde(rename = "type")]
    pub provider_type: String,
    pub behavior: String,
    pub format: Option<String>,
    pub url: Option<String>,
    pub path: Option<String>,
    pub interval: Option<u64>,
}

fn yaml_scalar_to_string(v: Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn de_string_lenient<'de, D>(deserializer: D) -> std::result::Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    Ok(val.and_then(yaml_scalar_to_string).unwrap_or_default())
}

fn de_opt_string_lenient<'de, D>(deserializer: D) -> std::result::Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    Ok(val.and_then(yaml_scalar_to_string))
}

fn de_string_vec_lenient<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    match val {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Sequence(values)) => Ok(values
            .into_iter()
            .filter_map(yaml_scalar_to_string)
            .collect()),
        Some(single) => Ok(yaml_scalar_to_string(single).into_iter().collect()),
    }
}

fn de_u16_lenient<'de, D>(deserializer: D) -> std::result::Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    match val {
        Value::Number(n) => n
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .ok_or_else(|| serde::de::Error::custom("invalid port number")),
        Value::String(s) => s
            .trim()
            .parse::<u16>()
            .map_err(|_| serde::de::Error::custom("invalid port string")),
        Value::Null => Ok(0),
        _ => Err(serde::de::Error::custom("invalid port type")),
    }
}

fn de_opt_u16_lenient<'de, D>(deserializer: D) -> std::result::Result<Option<u16>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => Ok(n.as_u64().and_then(|v| u16::try_from(v).ok())),
        Some(Value::String(s)) => Ok(s.trim().parse::<u16>().ok()),
        _ => Ok(None),
    }
}

pub fn load_config_from_file(path: &Path) -> Result<RawConfig> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read config file {}", path.display()))?;
    parse_and_validate_yaml(&raw)
}

/// Recursively removes `Value::Null` map entries and sequence elements so explicit YAML
/// `proxies: null`, empty sections (`rules:`), or blank list items (`- `) cleanly fall back to defaults.
fn strip_null_map_entries(val: &mut Value) {
    match val {
        Value::Mapping(map) => {
            map.retain(|_, v| !v.is_null());
            for (_, v) in map.iter_mut() {
                strip_null_map_entries(v);
            }
        }
        Value::Sequence(seq) => {
            seq.retain(|item| !item.is_null());
            for item in seq.iter_mut() {
                strip_null_map_entries(item);
            }
        }
        _ => {}
    }
}

pub fn parse_and_validate_yaml(yaml: &str) -> Result<RawConfig> {
    let cleaned = yaml.trim_start_matches('\u{FEFF}');
    let mut val: Value = serde_yaml::from_str(cleaned).context("invalid YAML configuration")?;
    if val.is_null() {
        val = Value::Mapping(serde_yaml::Mapping::new());
    }
    val.apply_merge()
        .context("invalid YAML merge key (<<) in configuration")?;
    strip_null_map_entries(&mut val);
    let mut cfg: RawConfig = serde_yaml::from_value(val).context("invalid YAML configuration")?;
    cfg.tun.mtu = normalize_tun_mtu(cfg.tun.mtu);
    validate_config(&cfg)?;
    Ok(cfg)
}

pub fn validate_config(cfg: &RawConfig) -> Result<()> {
    let mode = cfg.mode.trim().to_ascii_lowercase();
    if !matches!(mode.as_str(), "rule" | "global" | "direct" | "") {
        bail!("invalid mode: {}", cfg.mode);
    }

    let mut known_proxies: HashSet<String> = HashSet::new();
    for builtin in ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"] {
        known_proxies.insert(builtin.to_string());
    }
    let mut seen_defined_names: HashSet<String> = HashSet::new();

    for p in &cfg.proxies {
        if p.name.trim().is_empty() {
            bail!("proxy entry missing name");
        }
        if !seen_defined_names.insert(p.name.clone()) {
            bail!("duplicate proxy name '{}'", p.name);
        }
        let proto = p.proto.trim().to_ascii_lowercase();
        if proto.is_empty() {
            bail!("proxy '{}' missing type", p.name);
        }
        if !matches!(
            proto.as_str(),
            "direct" | "reject" | "dns"
        ) {
            if p.server.trim().is_empty() || p.port == 0 {
                bail!("proxy '{}' missing valid server/port", p.name);
            }
        }
        known_proxies.insert(p.name.clone());
    }

    for g in &cfg.proxy_groups {
        if g.name.trim().is_empty() {
            bail!("proxy-group entry missing name");
        }
        if !seen_defined_names.insert(g.name.clone()) {
            bail!("duplicate proxy or proxy-group name '{}'", g.name);
        }
        let gtype = g.group_type.trim().to_ascii_lowercase();
        match gtype.as_str() {
            "select" | "url-test" | "fallback" | "load-balance" | "relay" => {}
            "smart" => {
                if let Some(m) = &g.mode {
                    let norm = m.trim().to_ascii_lowercase();
                    if !matches!(norm.as_str(), "" | "balanced" | "latency" | "stable") {
                        bail!("proxy-group '{}' has unsupported smart mode '{}'", g.name, m);
                    }
                }
            }
            other => bail!("proxy-group '{}' has unsupported type '{}'", g.name, other),
        }
        known_proxies.insert(g.name.clone());
    }

    for g in &cfg.proxy_groups {
        if g.proxies.is_empty()
            && g.use_providers.is_empty()
            && g.include_all != Some(true)
            && g.include_all_proxies != Some(true)
            && g.include_all_providers != Some(true)
        {
            bail!("proxy-group '{}' has no members or providers", g.name);
        }
        for prov in &g.use_providers {
            if !cfg.proxy_providers.contains_key(prov) {
                bail!(
                    "proxy-group '{}' references unknown proxy-provider '{}'",
                    g.name,
                    prov
                );
            }
        }
        for member in &g.proxies {
            if !known_proxies.contains(member) {
                bail!(
                    "proxy-group '{}' references unknown proxy '{}'",
                    g.name,
                    member
                );
            }
        }
        if let Some(fb) = g.empty_fallback.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if !known_proxies.contains(fb) {
                bail!(
                    "proxy-group '{}' empty-fallback references unknown proxy '{}'",
                    g.name,
                    fb
                );
            }
        }
        if let Some(pat) = &g.filter {
            if !pat.is_empty() {
                regex::Regex::new(pat).with_context(|| {
                    format!("proxy-group '{}' has invalid filter regex", g.name)
                })?;
            }
        }
        if let Some(pat) = &g.exclude_filter {
            if !pat.is_empty() {
                regex::Regex::new(pat).with_context(|| {
                    format!("proxy-group '{}' has invalid exclude-filter regex", g.name)
                })?;
            }
        }
    }

    for (idx, line) in cfg.rules.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        crate::rules::parse_rule_line(trimmed)
            .with_context(|| format!("invalid rule at index {idx}: '{line}'"))?;
    }

    // Detect cyclic proxy-group references (including implicit auto-generated `GLOBAL` -> all groups).
    validate_proxy_group_acyclic(cfg)?;

    Ok(())
}

fn validate_proxy_group_acyclic(cfg: &RawConfig) -> Result<()> {
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::with_capacity(cfg.proxy_groups.len() + 1);
    let mut has_global = false;
    for g in &cfg.proxy_groups {
        if g.name == "GLOBAL" {
            has_global = true;
        }
        let mut edges: Vec<&str> = g.proxies.iter().map(|s| s.as_str()).collect();
        if let Some(fb) = g.empty_fallback.as_deref() {
            if !fb.is_empty() {
                edges.push(fb);
            }
        }
        adj.insert(g.name.as_str(), edges);
    }
    if !has_global {
        let global_edges: Vec<&str> = cfg.proxy_groups.iter().map(|g| g.name.as_str()).collect();
        adj.insert("GLOBAL", global_edges);
    }

    // 0 = unvisited, 1 = visiting (on active DFS stack), 2 = finished
    let mut state: HashMap<&str, u8> = HashMap::with_capacity(adj.len());
    let mut stack: Vec<&str> = Vec::new();

    fn dfs<'a>(
        node: &'a str,
        adj: &HashMap<&'a str, Vec<&'a str>>,
        state: &mut HashMap<&'a str, u8>,
        stack: &mut Vec<&'a str>,
    ) -> Result<()> {
        state.insert(node, 1);
        stack.push(node);
        if let Some(neighbors) = adj.get(node) {
            for &next in neighbors {
                if !adj.contains_key(next) {
                    continue;
                }
                match state.get(next).copied().unwrap_or(0) {
                    1 => {
                        let start = stack.iter().position(|&n| n == next).unwrap_or(0);
                        let mut cycle: Vec<&str> = stack[start..].to_vec();
                        cycle.push(next);
                        bail!("cyclic proxy-group reference detected: {}", cycle.join(" -> "));
                    }
                    0 => dfs(next, adj, state, stack)?,
                    _ => {}
                }
            }
        }
        stack.pop();
        state.insert(node, 2);
        Ok(())
    }

    let keys: Vec<&str> = adj.keys().copied().collect();
    for k in keys {
        if state.get(k).copied().unwrap_or(0) == 0 {
            dfs(k, &adj, &mut state, &mut stack)?;
        }
    }
    Ok(())
}
