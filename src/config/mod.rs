use anyhow::{bail, Context, Result};
use serde::{Deserialize, Deserializer, Serialize};
use serde_yaml::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;

macro_rules! cfg_struct {
    (@b [$($facc:tt)*] [$($dacc:tt)*] $name:ident) => {
        #[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
        #[serde(rename_all = "kebab-case", default)]
        pub struct $name { $($facc)* }
        impl Default for $name { fn default() -> Self { Self { $($dacc)* } } }
    };
    (@b [$($facc:tt)*] [$($dacc:tt)*] $name:ident
        $(#[$($m:tt)*])* ($f:ident): $t:ty $(= $e:expr)? $(, $($r:tt)*)?) => {
        cfg_struct!(@b [$($facc)* $(#[$($m)*])* pub $f: $t,]
            [$($dacc)* $f: cfg_struct!(@v $($e)?),] $name $($($r)*)?);
    };
    (@b [$($facc:tt)*] [$($dacc:tt)*] $name:ident
        $(#[$($m:tt)*])* ($f:ident, $($fs:ident),+): $t:ty $(= $e:expr)? $(, $($r:tt)*)?) => {
        cfg_struct!(@b [$($facc)* $(#[$($m)*])* pub $f: $t,]
            [$($dacc)* $f: cfg_struct!(@v $($e)?),]
            $name $(#[$($m)*])* ($($fs),+): $t $(= $e)? $(, $($r)*)?);
    };
    (@b [$($facc:tt)*] [$($dacc:tt)*] $name:ident
        $(#[$($m:tt)*])* $f:ident: $t:ty $(= $e:expr)? $(, $($r:tt)*)?) => {
        cfg_struct!(@b [$($facc)* $(#[$($m)*])* pub $f: $t,]
            [$($dacc)* $f: cfg_struct!(@v $($e)?),] $name $($($r)*)?);
    };
    (@v) => { Default::default() };
    (@v $e:expr) => { $e };
    ($name:ident { $($body:tt)* }) => { cfg_struct!(@b [] [] $name $($body)*); };
}

pub const DEFAULT_TUN_MTU: u32 = 9000;
#[inline]
pub fn normalize_tun_mtu(raw: u32) -> u32 { if raw == 0 { DEFAULT_TUN_MTU } else { raw.clamp(1280, 65535) } }

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum StringOrVec { One(String), Many(Vec<String>) }
impl StringOrVec {
    pub fn into_vec(self) -> Vec<String> { match self { Self::One(s) => vec![s], Self::Many(v) => v } }
    pub fn as_vec(&self) -> Vec<String> {
        match self { Self::One(s) => vec![s.clone()], Self::Many(v) => v.clone() }
    }
}

cfg_struct!(RawConfig {
    (port, socks_port, mixed_port): u16, (allow_lan, ipv6, geo_auto_update): bool,
    (tcp_concurrent, unified_delay, geodata_mode): bool = true,
    (keep_alive_idle, keep_alive_interval): u64 = 15,
    bind_address: String = "*".into(), mode: String = "rule".into(),
    log_level: String = "info".into(), find_process_mode: String = "off".into(),
    geodata_loader: String = "memconservative".into(),
    (external_controller, external_ui, external_ui_url): String,
    #[serde(default, deserialize_with = "de_string_lenient")] secret: String,
    profile: ProfileConfig, sniffer: SnifferConfig,
    hosts: HashMap<String, StringOrVec>, dns: DnsConfig, tun: TunConfig,
    proxies: Vec<ProxyConfig>, proxy_providers: HashMap<String, ProxyProviderConfig>,
    proxy_groups: Vec<ProxyGroupConfig>, rule_providers: HashMap<String, RuleProviderConfig>,
    rules: Vec<String>,
});
cfg_struct!(ProfileConfig { (store_selected, store_fake_ip): bool });
cfg_struct!(SnifferConfig {
    (enable, force_dns_mapping, override_destination): bool, parse_pure_ip: bool = true,
    sniff: HashMap<String, SniffProtocolConfig>, (skip_domain, skip_dst_address): Vec<String>,
});
cfg_struct!(SniffProtocolConfig {
    #[serde(deserialize_with = "de_string_vec_lenient")] ports: Vec<String>,
    override_destination: Option<bool>,
});
cfg_struct!(DnsConfig {
    (enable, ipv6, respect_rules, prefer_h3, direct_nameserver_follow_policy): bool,
    (use_hosts, use_system_hosts): bool = true,
    listen: String, enhanced_mode: String = "redir-host".into(),
    fake_ip_range: String = "198.18.0.1/16".into(), fake_ip_range6: String = "fc00::/18".into(),
    fake_ip_filter_mode: String = "blacklist".into(),
    (fake_ip_filter, default_nameserver, proxy_server_nameserver,
     direct_nameserver, nameserver, fallback): Vec<String>,
    (proxy_server_nameserver_policy, nameserver_policy): HashMap<String, StringOrVec>,
    fallback_filter: FallbackFilterConfig,
});
cfg_struct!(FallbackFilterConfig { geoip: bool, geoip_code: String, (ipcidr, domain): Vec<String> });
cfg_struct!(TunConfig {
    enable: bool, (auto_route, strict_route, auto_detect_interface): bool = true,
    device: String = "Dart TUN".into(), stack: String = "gvisor".into(), mtu: u32 = DEFAULT_TUN_MTU,
    inet4_address: Vec<String> = vec!["198.18.0.1/30".into()], inet6_address: Vec<String>,
    dns_hijack: Vec<String> = vec!["any:53".into(), "tcp://any:53".into()],
});
cfg_struct!(WsOpts {
    (path, early_data_header_name): String, headers: HashMap<String, String>, max_early_data: usize,
});
cfg_struct!(H2Opts { path: String, host: Vec<String> });
cfg_struct!(HttpOpts { method: String, path: Vec<String>, headers: HashMap<String, StringOrVec> });
cfg_struct!(GrpcOpts { grpc_service_name: String });
cfg_struct!(RealityOpts {
    public_key: String,
    #[serde(default, deserialize_with = "de_string_lenient")] short_id: String,
});

cfg_struct!(ProxyConfig {
    (name, server): String, #[serde(rename = "type")] proto: String,
    #[serde(deserialize_with = "de_u16_lenient")] port: u16,
    (cipher, uuid, network, sni, servername, client_fingerprint, flow, packet_encoding,
     plugin, obfs, congestion_controller, udp_relay_mode): Option<String>,
    #[serde(default, deserialize_with = "de_opt_string_lenient")]
    (password, username, obfs_password, up, down): Option<String>,
    #[serde(rename = "alterId", alias = "alter-id", default, deserialize_with = "de_opt_u16_lenient")]
    alter_id: Option<u16>,
    alpn: Option<Vec<String>>, (tls, skip_cert_verify, udp, disable_reuse): Option<bool>,
    plugin_opts: Option<HashMap<String, Value>>, ws_opts: Option<WsOpts>, h2_opts: Option<H2Opts>,
    http_opts: Option<HttpOpts>, grpc_opts: Option<GrpcOpts>, reality_opts: Option<RealityOpts>,
    (idle_session_check_interval, idle_session_timeout): Option<u64>,
    min_idle_session: Option<usize>, #[serde(flatten)] extra: HashMap<String, Value>,
});
impl ProxyConfig {
    pub fn effective_sni(&self) -> String {
        [self.sni.as_deref(), self.servername.as_deref()].into_iter().flatten()
            .chain(self.ws_opts.iter().flat_map(|w| w.headers.iter())
                .filter(|(k, _)| k.eq_ignore_ascii_case("host")).map(|(_, v)| v.as_str()))
            .map(str::trim).find(|s| !s.is_empty()).unwrap_or(&self.server).to_string()
    }
    pub fn effective_network(&self) -> &str { self.network.as_deref().unwrap_or("tcp") }
}
cfg_struct!(ProxyProviderConfig {
    #[serde(rename = "type")] provider_type: String,
    (url, path, filter, exclude_filter, exclude_type): Option<String>,
    interval: Option<u64>, #[serde(flatten)] extra: HashMap<String, Value>,
});
cfg_struct!(ProxyGroupConfig {
    name: String, #[serde(rename = "type")] group_type: String,
    proxies: Vec<String>, #[serde(rename = "use")] use_providers: Vec<String>,
    (url, strategy, mode, filter, exclude_filter, exclude_type, empty_fallback, icon): Option<String>,
    #[serde(default, deserialize_with = "de_opt_string_lenient")] expected_status: Option<String>,
    (interval, timeout): Option<u64>, tolerance: Option<u16>, max_failed_times: Option<u32>,
    (lazy, disable_udp, hidden, include_all, include_all_proxies, include_all_providers): Option<bool>,
});
cfg_struct!(RuleProviderConfig {
    #[serde(rename = "type")] provider_type: String, behavior: String,
    (format, url, path): Option<String>, interval: Option<u64>,
});

type DeRes<T, E> = std::result::Result<T, E>;
fn yaml_scalar(v: Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s), Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()), _ => None,
    }
}
fn de_string_lenient<'de, D: Deserializer<'de>>(d: D) -> DeRes<String, D::Error> {
    Ok(Option::<Value>::deserialize(d)?.and_then(yaml_scalar).unwrap_or_default())
}
fn de_opt_string_lenient<'de, D: Deserializer<'de>>(d: D) -> DeRes<Option<String>, D::Error> {
    Ok(Option::<Value>::deserialize(d)?.and_then(yaml_scalar))
}
fn de_string_vec_lenient<'de, D: Deserializer<'de>>(d: D) -> DeRes<Vec<String>, D::Error> {
    Ok(match Option::<Value>::deserialize(d)? {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Sequence(vs)) => vs.into_iter().filter_map(yaml_scalar).collect(),
        Some(v) => yaml_scalar(v).into_iter().collect(),
    })
}
fn de_u16_lenient<'de, D: Deserializer<'de>>(d: D) -> DeRes<u16, D::Error> {
    match Value::deserialize(d)? {
        Value::Number(n) => n.as_u64().and_then(|v| u16::try_from(v).ok())
            .ok_or_else(|| serde::de::Error::custom("invalid port number")),
        Value::String(s) => s.trim().parse().map_err(|_| serde::de::Error::custom("invalid port string")),
        Value::Null => Ok(0),
        _ => Err(serde::de::Error::custom("invalid port type")),
    }
}
fn de_opt_u16_lenient<'de, D: Deserializer<'de>>(d: D) -> DeRes<Option<u16>, D::Error> {
    Ok(match Option::<Value>::deserialize(d)? {
        Some(Value::Number(n)) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
        Some(Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    })
}

pub fn load_config_from_file(path: &Path) -> Result<RawConfig> {
    parse_and_validate_yaml(&std::fs::read_to_string(path)
        .with_context(|| format!("failed to read config file {}", path.display()))?)
}
fn strip_nulls(val: &mut Value) {
    match val {
        Value::Mapping(m) => { m.retain(|_, v| !v.is_null()); for (_, v) in m.iter_mut() { strip_nulls(v); } }
        Value::Sequence(s) => { s.retain(|v| !v.is_null()); s.iter_mut().for_each(strip_nulls); }
        _ => {}
    }
}
pub fn parse_and_validate_yaml(yaml: &str) -> Result<RawConfig> {
    let mut val: Value = serde_yaml::from_str(yaml.trim_start_matches('\u{FEFF}'))
        .context("invalid YAML configuration")?;
    if val.is_null() { val = Value::Mapping(serde_yaml::Mapping::new()); }
    val.apply_merge().context("invalid YAML merge key (<<) in configuration")?;
    strip_nulls(&mut val);
    let mut cfg: RawConfig = serde_yaml::from_value(val).context("invalid YAML configuration")?;
    cfg.tun.mtu = normalize_tun_mtu(cfg.tun.mtu);
    validate_config(&cfg)?;
    Ok(cfg)
}

pub fn validate_config(cfg: &RawConfig) -> Result<()> {
    if !matches!(cfg.mode.trim().to_ascii_lowercase().as_str(), "rule" | "global" | "direct" | "") {
        bail!("invalid mode: {}", cfg.mode);
    }
    let mut known: HashSet<&str> = ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"].into();
    let mut seen: HashSet<&str> = HashSet::new();
    for p in &cfg.proxies {
        if p.name.trim().is_empty() { bail!("proxy entry missing name"); }
        if !seen.insert(&p.name) { bail!("duplicate proxy name '{}'", p.name); }
        let proto = p.proto.trim().to_ascii_lowercase();
        if proto.is_empty() { bail!("proxy '{}' missing type", p.name); }
        if !matches!(proto.as_str(), "direct" | "reject" | "dns")
            && (p.server.trim().is_empty() || p.port == 0)
        { bail!("proxy '{}' missing valid server/port", p.name); }
        known.insert(&p.name);
    }
    for g in &cfg.proxy_groups {
        if g.name.trim().is_empty() { bail!("proxy-group entry missing name"); }
        if !seen.insert(&g.name) { bail!("duplicate proxy or proxy-group name '{}'", g.name); }
        match g.group_type.trim().to_ascii_lowercase().as_str() {
            "select" | "url-test" | "fallback" | "load-balance" | "relay" => {}
            "smart" => if let Some(m) = &g.mode {
                if !matches!(m.trim().to_ascii_lowercase().as_str(), "" | "balanced" | "latency" | "stable") {
                    bail!("proxy-group '{}' has unsupported smart mode '{m}'", g.name);
                }
            },
            other => bail!("proxy-group '{}' has unsupported type '{other}'", g.name),
        }
        known.insert(&g.name);
    }
    for g in &cfg.proxy_groups {
        let has_inc = [g.include_all, g.include_all_proxies, g.include_all_providers].contains(&Some(true));
        if g.proxies.is_empty() && g.use_providers.is_empty() && !has_inc {
            bail!("proxy-group '{}' has no members or providers", g.name);
        }
        for p in &g.use_providers {
            if !cfg.proxy_providers.contains_key(p) {
                bail!("proxy-group '{}' references unknown proxy-provider '{p}'", g.name);
            }
        }
        for m in &g.proxies {
            if !known.contains(m.as_str()) {
                bail!("proxy-group '{}' references unknown proxy '{m}'", g.name);
            }
        }
        if let Some(fb) = g.empty_fallback.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if !known.contains(fb) {
                bail!("proxy-group '{}' empty-fallback references unknown proxy '{fb}'", g.name);
            }
        }
        for (kind, pat) in [("filter", &g.filter), ("exclude-filter", &g.exclude_filter)] {
            if let Some(p) = pat.as_deref().filter(|s| !s.is_empty()) {
                regex::Regex::new(p)
                    .with_context(|| format!("proxy-group '{}' has invalid {kind} regex", g.name))?;
            }
        }
    }
    for (idx, line) in cfg.rules.iter().enumerate() {
        let t = line.trim();
        if !t.is_empty() && !t.starts_with('#') {
            crate::rules::parse_rule_line(t)
                .with_context(|| format!("invalid rule at index {idx}: '{line}'"))?;
        }
    }
    validate_proxy_group_acyclic(cfg)
}

fn validate_proxy_group_acyclic(cfg: &RawConfig) -> Result<()> {
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::with_capacity(cfg.proxy_groups.len() + 1);
    for g in &cfg.proxy_groups {
        let mut edges: Vec<&str> = g.proxies.iter().map(String::as_str).collect();
        if let Some(fb) = g.empty_fallback.as_deref().filter(|s| !s.is_empty()) { edges.push(fb); }
        adj.insert(&g.name, edges);
    }
    if !adj.contains_key("GLOBAL") {
        adj.insert("GLOBAL", cfg.proxy_groups.iter().map(|g| g.name.as_str()).collect());
    }
    let (mut state, mut stack) = (HashMap::<&str, u8>::with_capacity(adj.len()), Vec::new());
    fn dfs<'a>(
        n: &'a str, adj: &HashMap<&'a str, Vec<&'a str>>,
        st: &mut HashMap<&'a str, u8>, stk: &mut Vec<&'a str>,
    ) -> Result<()> {
        st.insert(n, 1); stk.push(n);
        for &nx in adj.get(n).into_iter().flatten().filter(|&&x| adj.contains_key(x)) {
            match st.get(nx).copied().unwrap_or(0) {
                1 => {
                    let i = stk.iter().position(|&x| x == nx).unwrap_or(0);
                    let mut cyc = stk[i..].to_vec(); cyc.push(nx);
                    bail!("cyclic proxy-group reference detected: {}", cyc.join(" -> "));
                }
                0 => dfs(nx, adj, st, stk)?,
                _ => {}
            }
        }
        stk.pop(); st.insert(n, 2);
        Ok(())
    }
    for &k in adj.keys() {
        if state.get(k).copied().unwrap_or(0) == 0 { dfs(k, &adj, &mut state, &mut stack)?; }
    }
    Ok(())
}
