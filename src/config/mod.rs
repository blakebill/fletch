use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    path::{Component, Path},
};
use {
    anyhow::{bail, Context, Result},
    serde::{Deserialize, Deserializer, Serialize},
    serde_yaml::Value,
};

macro_rules! cfg_struct {
    (@b [$($f:tt)*] [$($d:tt)*] $n:ident) => {
        #[derive(Debug, Clone, PartialEq, Deserialize, Serialize)] #[serde(rename_all = "kebab-case", default)]
        pub struct $n { $($f)* }
        impl Default for $n { fn default() -> Self { Self { $($d)* } } } };
    (@b [$($f:tt)*] [$($d:tt)*] $n:ident
        $(#[$($m:tt)*])* ($x:ident $(,$xs:ident)*): $t:ty $(= $e:expr)? $(,$($r:tt)*)?) => {
        cfg_struct!(@b [$($f)* $(#[$($m)*])* pub $x: $t,] [$($d)* $x: cfg_struct!(@v $($e)?),]
            $n $(#[$($m)*])* ($($xs),*): $t $(= $e)? $(,$($r)*)?); };
    (@b $f:tt $d:tt $n:ident $(#[$($m:tt)*])* (): $t:ty $(= $e:expr)? $(,$($r:tt)*)?) => {
        cfg_struct!(@b $f $d $n $($($r)*)?); };
    (@b [$($f:tt)*] [$($d:tt)*] $n:ident $(#[$($m:tt)*])* $x:ident: $t:ty $(= $e:expr)? $(,$($r:tt)*)?) => {
        cfg_struct!(@b [$($f)* $(#[$($m)*])* pub $x: $t,] [$($d)* $x: cfg_struct!(@v $($e)?),] $n $($($r)*)?); };
    (@v) => { Default::default() }; (@v $e:expr) => { $e };
    ($n:ident { $($b:tt)* }) => { cfg_struct!(@b [] [] $n $($b)*); }; }

pub const DEFAULT_TUN_MTU: u32 = 9000;
#[inline]
pub fn normalize_tun_mtu(raw: u32) -> u32 {
    if raw == 0 {
        DEFAULT_TUN_MTU
    } else {
        raw.clamp(1280, 65535)
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum StringOrVec {
    One(String),
    Many(Vec<String>),
}
impl StringOrVec {
    pub fn as_vec(&self) -> Vec<String> {
        match self {
            Self::One(s) => vec![s.clone()],
            Self::Many(v) => v.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ExplicitFlag(pub bool);
impl PartialEq for ExplicitFlag {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

cfg_struct!(RawConfig {
    (port, socks_port, mixed_port, redir_port, tproxy_port): u16,
    #[serde(deserialize_with = "de_u32_lenient")] routing_mark: u32,
    #[serde(deserialize_with = "de_string_lenient")] interface_name: String,
    #[serde(deserialize_with = "de_bool_lenient")] (allow_lan, ipv6, geo_auto_update): bool,
    #[serde(deserialize_with = "de_bool_lenient")] (tcp_concurrent, unified_delay, geodata_mode): bool = true,
    (keep_alive_idle, keep_alive_interval): u64 = 15,
    bind_address: String = "*".into(), mode: String = "rule".into(), log_level: String = "info".into(),
    find_process_mode: String = "off".into(), geodata_loader: String = "memconservative".into(),
    (external_controller, external_ui, external_ui_url): String,
    #[serde(deserialize_with = "de_string_lenient")] secret: String,
    profile: ProfileConfig, sniffer: SnifferConfig, hosts: HashMap<String, StringOrVec>,
    dns: DnsConfig, tun: TunConfig, listeners: Vec<ListenerConfig>, proxies: Vec<ProxyConfig>,
    proxy_providers: HashMap<String, ProxyProviderConfig>, proxy_groups: Vec<ProxyGroupConfig>,
    rule_providers: HashMap<String, RuleProviderConfig>, rules: Vec<String> });
cfg_struct!(ProfileConfig { #[serde(deserialize_with = "de_bool_lenient")] (store_selected, store_fake_ip): bool });
cfg_struct!(SnifferConfig {
    #[serde(deserialize_with = "de_bool_lenient")] (enable, force_dns_mapping, override_destination): bool,
    #[serde(deserialize_with = "de_bool_lenient")] parse_pure_ip: bool = true,
    sniff: HashMap<String, SniffProtocolConfig>, (skip_domain, skip_dst_address): Vec<String> });
cfg_struct!(SniffProtocolConfig {
    #[serde(deserialize_with = "de_string_vec_lenient")] ports: Vec<String>,
    #[serde(deserialize_with = "de_opt_bool_lenient")] override_destination: Option<bool> });
cfg_struct!(DnsConfig {
    #[serde(deserialize_with = "de_bool_lenient")]
    (enable, ipv6, respect_rules, prefer_h3, direct_nameserver_follow_policy): bool,
    #[serde(deserialize_with = "de_bool_lenient")] (use_hosts, use_system_hosts): bool = true,
    listen: String, enhanced_mode: String = "redir-host".into(),
    fake_ip_range: String = "198.18.0.1/16".into(), fake_ip_range6: String = "fc00::/18".into(),
    fake_ip_filter_mode: String = "blacklist".into(),
    (fake_ip_filter, default_nameserver, proxy_server_nameserver, direct_nameserver, nameserver, fallback): Vec<String>,
    (proxy_server_nameserver_policy, nameserver_policy): HashMap<String, StringOrVec>,
    fallback_filter: FallbackFilterConfig });
cfg_struct!(FallbackFilterConfig {
    #[serde(deserialize_with = "de_bool_lenient")] geoip: bool,
    geoip_code: String, (ipcidr, domain): Vec<String> });
cfg_struct!(TunConfig {
    #[serde(deserialize_with = "de_bool_lenient")] enable: bool,
    #[serde(deserialize_with = "de_bool_lenient")] (auto_route, strict_route, auto_detect_interface): bool = true,
    device: String = "Dart TUN".into(), stack: String = "gvisor".into(), mtu: u32 = DEFAULT_TUN_MTU,
    #[serde(skip)] mtu_explicit: ExplicitFlag,
    inet4_address: Vec<String> = vec!["198.18.0.1/30".into()], inet6_address: Vec<String>,
    dns_hijack: Vec<String> = vec!["any:53".into(), "tcp://any:53".into()] });
cfg_struct!(WsOpts { (path, early_data_header_name): String, headers: HashMap<String, String>, max_early_data: usize });
cfg_struct!(H2Opts { path: String, host: Vec<String> });
cfg_struct!(HttpOpts { method: String, path: Vec<String>, headers: HashMap<String, StringOrVec> });
cfg_struct!(GrpcOpts {
    grpc_service_name: String
});
cfg_struct!(RealityOpts {
    public_key: String,
    #[serde(deserialize_with = "de_string_lenient")]
    short_id: String
});
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProxyIpVersion {
    #[default]
    Dual,
    Ipv4Only,
    Ipv6Only,
    PreferIpv4,
    PreferIpv6,
}

impl ProxyIpVersion {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("ipv4" | "ipv4-only" | "ipv4_only") => Self::Ipv4Only,
            Some("ipv6" | "ipv6-only" | "ipv6_only") => Self::Ipv6Only,
            Some("ipv4-prefer" | "prefer-ipv4" | "prefer_ipv4") => Self::PreferIpv4,
            Some("ipv6-prefer" | "prefer-ipv6" | "prefer_ipv6") => Self::PreferIpv6,
            _ => Self::Dual,
        }
    }

    pub fn apply(self, mut ips: Vec<std::net::IpAddr>) -> Vec<std::net::IpAddr> {
        match self {
            Self::Dual => ips,
            Self::Ipv4Only => {
                ips.retain(std::net::IpAddr::is_ipv4);
                ips
            }
            Self::Ipv6Only => {
                ips.retain(std::net::IpAddr::is_ipv6);
                ips
            }
            Self::PreferIpv4 => {
                let (mut v4, v6): (Vec<_>, Vec<_>) =
                    ips.into_iter().partition(std::net::IpAddr::is_ipv4);
                v4.extend(v6);
                v4
            }
            Self::PreferIpv6 => {
                let (mut v6, v4): (Vec<_>, Vec<_>) =
                    ips.into_iter().partition(std::net::IpAddr::is_ipv6);
                v6.extend(v4);
                v6
            }
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Dual => "dual",
            Self::Ipv4Only => "ipv4",
            Self::Ipv6Only => "ipv6",
            Self::PreferIpv4 => "ipv4-prefer",
            Self::PreferIpv6 => "ipv6-prefer",
        }
    }
}

cfg_struct!(ProxyConfig {
    #[serde(deserialize_with = "de_string_lenient")] name: String,
    server: String, #[serde(rename = "type")] proto: String,
    #[serde(deserialize_with = "de_u16_lenient")] port: u16,
    (cipher, uuid, network, sni, servername, client_fingerprint, flow, packet_encoding,
     plugin, obfs, congestion_controller, udp_relay_mode): Option<String>,
    #[serde(rename = "ip-version", deserialize_with = "de_opt_string_lenient")] ip_version: Option<String>,
    #[serde(deserialize_with = "de_opt_string_lenient")] (password, username, obfs_password, up, down): Option<String>,
    #[serde(alias = "underlying-proxy", deserialize_with = "de_opt_string_lenient")] dialer_proxy: Option<String>,
    #[serde(rename = "alterId", alias = "alter-id", deserialize_with = "de_opt_u16_lenient")] alter_id: Option<u16>,
    #[serde(deserialize_with = "de_opt_string_vec_lenient")] alpn: Option<Vec<String>>,
    #[serde(deserialize_with = "de_opt_bool_lenient")] (tls, skip_cert_verify, udp, disable_reuse): Option<bool>,
    plugin_opts: Option<HashMap<String, Value>>, ws_opts: Option<WsOpts>, h2_opts: Option<H2Opts>,
    http_opts: Option<HttpOpts>, grpc_opts: Option<GrpcOpts>, reality_opts: Option<RealityOpts>,
    (idle_session_check_interval, idle_session_timeout): Option<u64>,
    min_idle_session: Option<usize>, #[serde(flatten)] extra: HashMap<String, Value> });
impl ProxyConfig {
    pub fn effective_sni(&self) -> String {
        [self.sni.as_deref(), self.servername.as_deref()]
            .into_iter()
            .flatten()
            .chain(
                self.ws_opts
                    .iter()
                    .flat_map(|w| w.headers.iter())
                    .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
                    .map(|(_, v)| v.as_str()),
            )
            .map(str::trim)
            .find(|s| !s.is_empty())
            .unwrap_or(&self.server)
            .to_string()
    }
    pub fn effective_network(&self) -> &str {
        self.network.as_deref().unwrap_or("tcp")
    }
    pub fn effective_ip_version(&self) -> ProxyIpVersion {
        ProxyIpVersion::parse(self.ip_version.as_deref())
    }
}
cfg_struct!(ProxyProviderConfig {
    #[serde(rename = "type")] provider_type: String,
    (url, path, filter, exclude_filter, exclude_type): Option<String>,
    interval: Option<u64>, #[serde(flatten)] extra: HashMap<String, Value> });
cfg_struct!(ProxyGroupConfig {
    #[serde(deserialize_with = "de_string_lenient")] name: String,
    #[serde(rename = "type")] group_type: String,
    #[serde(deserialize_with = "de_string_vec_lenient")] proxies: Vec<String>,
    #[serde(rename = "use", deserialize_with = "de_string_vec_lenient")] use_providers: Vec<String>,
    (url, strategy, mode, filter, exclude_filter, exclude_type, empty_fallback, icon): Option<String>,
    #[serde(deserialize_with = "de_opt_string_lenient")] expected_status: Option<String>,
    (interval, timeout): Option<u64>, tolerance: Option<u16>, max_failed_times: Option<u32>,
    #[serde(deserialize_with = "de_opt_bool_lenient")]
    (lazy, disable_udp, hidden, include_all, include_all_proxies, include_all_providers): Option<bool> });
cfg_struct!(RuleProviderConfig {
    #[serde(rename = "type")] provider_type: String, behavior: String,
    (format, url, path): Option<String>, interval: Option<u64> });
#[derive(Debug, Clone, PartialEq, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", default)]
pub struct ListenerUserConfig {
    #[serde(alias = "name", deserialize_with = "de_string_lenient")]
    pub username: String,
    #[serde(deserialize_with = "de_string_lenient")]
    pub password: String,
    #[serde(deserialize_with = "de_string_lenient")]
    pub uuid: String,
    pub flow: Option<String>,
    #[serde(
        rename = "alterId",
        alias = "alter-id",
        deserialize_with = "de_opt_u16_lenient"
    )]
    pub alter_id: Option<u16>,
}
#[derive(Debug, Clone, PartialEq, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", default)]
pub struct RealityServerConfig {
    #[serde(deserialize_with = "de_string_lenient")]
    pub dest: String,
    #[serde(deserialize_with = "de_string_lenient")]
    pub private_key: String,
    #[serde(alias = "short-ids", deserialize_with = "de_string_vec_lenient")]
    pub short_id: Vec<String>,
    #[serde(
        alias = "servername",
        alias = "sni",
        deserialize_with = "de_string_vec_lenient"
    )]
    pub server_names: Vec<String>,
    pub max_time_diff: Option<u64>,
}
cfg_struct!(ListenerConfig {
    #[serde(deserialize_with = "de_string_lenient")] name: String,
    #[serde(rename = "type")] proto: String,
    #[serde(deserialize_with = "de_string_lenient")] listen: String,
    #[serde(deserialize_with = "de_u16_lenient")] port: u16,
    (proxy, cipher, network, flow, ws_path, grpc_service_name, fallback, obfs,
     congestion_controller, sni, servername): Option<String>,
    #[serde(deserialize_with = "de_opt_string_lenient")]
    (username, password, uuid, obfs_password, up, down): Option<String>,
    #[serde(alias = "cert", deserialize_with = "de_opt_string_lenient")] certificate: Option<String>,
    #[serde(alias = "key", deserialize_with = "de_opt_string_lenient")] private_key: Option<String>,
    #[serde(deserialize_with = "de_opt_bool_lenient")]
    (tls, self_signed, udp, block_private_egress): Option<bool>,
    #[serde(deserialize_with = "de_opt_string_vec_lenient")] alpn: Option<Vec<String>>,
    #[serde(deserialize_with = "de_listener_users")] users: Vec<ListenerUserConfig>,
    ws_opts: Option<WsOpts>, h2_opts: Option<H2Opts>, http_opts: Option<HttpOpts>,
    grpc_opts: Option<GrpcOpts>,
    #[serde(alias = "reality-opts")] reality_config: Option<RealityServerConfig>,
    padding_scheme: Option<StringOrVec>,
    udp_idle_timeout: Option<u64> });
impl ListenerConfig {
    #[inline]
    pub fn udp_idle_timeout_ms(&self) -> u64 {
        self.udp_idle_timeout
            .filter(|&s| s > 0)
            .map_or(60_000, |s| s.saturating_mul(1_000))
    }
    #[inline]
    pub fn udp_sweep_interval(&self) -> std::time::Duration {
        std::time::Duration::from_millis((self.udp_idle_timeout_ms() / 2).clamp(250, 30_000))
    }
    pub fn effective_network(&self) -> &str {
        self.network.as_deref().unwrap_or("tcp")
    }
    pub fn has_pem_pair(&self) -> bool {
        self.certificate
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            && self
                .private_key
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
    }
    pub fn tls_configured(&self) -> bool {
        self.has_pem_pair() || self.self_signed == Some(true)
    }
    pub fn effective_sni(&self) -> Option<String> {
        [self.sni.as_deref(), self.servername.as_deref()]
            .into_iter()
            .flatten()
            .map(str::trim)
            .find(|s| !s.is_empty())
            .map(str::to_string)
    }
    pub fn effective_block_private_egress(&self) -> bool {
        if let Some(v) = self.block_private_egress {
            return v;
        }
        let bare = self
            .listen
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        !bare
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    }
}

type DeRes<T, E> = std::result::Result<T, E>;
fn yaml_scalar(v: Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}
fn yaml_bool(v: Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "yes" | "on" | "1" => Some(true),
            "false" | "no" | "off" | "0" => Some(false),
            _ => None,
        },
        Value::Number(n) => match n.as_u64() {
            Some(1) => Some(true),
            Some(0) => Some(false),
            _ => None,
        },
        _ => None,
    }
}
fn yaml_u16(v: Value) -> Option<u16> {
    match v {
        Value::Number(n) => u16::try_from(n.as_u64()?).ok(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}
fn yaml_u32(v: Value) -> Option<u32> {
    match v {
        Value::Number(n) => u32::try_from(n.as_u64()?).ok(),
        Value::String(s) => {
            let t = s.trim();
            if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                u32::from_str_radix(hex, 16).ok()
            } else {
                t.parse().ok()
            }
        }
        _ => None,
    }
}
macro_rules! de_lenient {
    (opt $fn:ident, $t:ty, $p:ident) => {
        fn $fn<'de, D: Deserializer<'de>>(d: D) -> DeRes<Option<$t>, D::Error> {
            Ok(Option::<Value>::deserialize(d)?.and_then($p))
        }
    };
    (req $fn:ident, $t:ty, $p:ident, $def:expr, $err:literal) => {
        fn $fn<'de, D: Deserializer<'de>>(d: D) -> DeRes<$t, D::Error> {
            match Value::deserialize(d)? {
                Value::Null => Ok($def),
                v => $p(v).ok_or_else(|| serde::de::Error::custom($err)),
            }
        }
    };
}
de_lenient!(opt de_opt_string_lenient, String, yaml_scalar);
de_lenient!(opt de_opt_bool_lenient, bool, yaml_bool);
de_lenient!(opt de_opt_u16_lenient, u16, yaml_u16);
de_lenient!(req de_bool_lenient, bool, yaml_bool, false, "invalid boolean");
de_lenient!(req de_u16_lenient, u16, yaml_u16, 0, "invalid port");
de_lenient!(req de_u32_lenient, u32, yaml_u32, 0, "invalid u32");
fn de_string_lenient<'de, D: Deserializer<'de>>(d: D) -> DeRes<String, D::Error> {
    Ok(Option::<Value>::deserialize(d)?
        .and_then(yaml_scalar)
        .unwrap_or_default())
}
fn de_string_vec_lenient<'de, D: Deserializer<'de>>(d: D) -> DeRes<Vec<String>, D::Error> {
    Ok(match Option::<Value>::deserialize(d)? {
        Some(Value::Sequence(vs)) => vs.into_iter().filter_map(yaml_scalar).collect(),
        Some(v) => yaml_scalar(v).into_iter().collect(),
        None => Vec::new(),
    })
}
fn de_opt_string_vec_lenient<'de, D: Deserializer<'de>>(
    d: D,
) -> DeRes<Option<Vec<String>>, D::Error> {
    Ok(match Option::<Value>::deserialize(d)? {
        None | Some(Value::Null) => None,
        Some(Value::Sequence(vs)) => Some(vs.into_iter().filter_map(yaml_scalar).collect()),
        Some(v) => yaml_scalar(v)
            .filter(|s| !s.trim().is_empty())
            .map(|s| vec![s]),
    })
}
fn de_listener_users<'de, D: Deserializer<'de>>(d: D) -> DeRes<Vec<ListenerUserConfig>, D::Error> {
    match Option::<Value>::deserialize(d)? {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Sequence(vs)) => vs
            .into_iter()
            .map(|v| serde_yaml::from_value(v).map_err(serde::de::Error::custom))
            .collect(),
        Some(Value::Mapping(m)) => {
            let mut out = Vec::with_capacity(m.len());
            for (k, v) in m {
                let Some(ks) = yaml_scalar(k) else {
                    continue;
                };
                let vs = yaml_scalar(v).unwrap_or_default();
                let uuid = if uuid::Uuid::parse_str(ks.trim()).is_ok() {
                    ks.trim().to_string()
                } else {
                    String::new()
                };
                out.push(ListenerUserConfig {
                    username: ks,
                    password: vs,
                    uuid,
                    flow: None,
                    alter_id: None,
                });
            }
            Ok(out)
        }
        Some(_) => Err(serde::de::Error::custom(
            "listener users must be a sequence or mapping",
        )),
    }
}

pub(crate) fn quote_sensitive_yaml_scalars(yaml: &str) -> Cow<'_, str> {
    const KEYS: &[&str] = &[
        "short-id",
        "short_id",
        "private-key",
        "private_key",
        "password",
        "secret",
        "obfs-password",
        "obfs_password",
        "username",
    ];
    const BOOLS: &[&str] = &["true", "false", "yes", "no", "on", "off", "y", "n"];
    let (b, n, mut out) = (yaml.as_bytes(), yaml.len(), None::<String>);
    let (mut i, mut flow, mut last, mut bol, mut key_pos) = (0usize, 0usize, 0usize, true, true);
    let ws = |mut p: usize| {
        while p < n && matches!(b[p], b' ' | b'\t') {
            p += 1;
        }
        p
    };
    while i < n {
        if key_pos {
            i = ws(i);
            if bol {
                while i + 1 < n && b[i] == b'-' && matches!(b[i + 1], b' ' | b'\t') {
                    i = ws(i + 2);
                }
            }
            if i >= n {
                break;
            }
            if !b"\r\n#{}[],".contains(&b[i]) {
                let q = usize::from(matches!(b[i], b'"' | b'\''));
                let ke = KEYS.iter().find_map(|k| {
                    let e = i + q + k.len();
                    (e + q <= n && &b[i + q..e] == k.as_bytes() && (q == 0 || b[e] == b[i]))
                        .then_some(e + q)
                });
                if let Some(ke) =
                    ke.filter(|&e| e + 1 < n && b[e] == b':' && b" \t".contains(&b[e + 1]))
                {
                    let mut j = ws(ke + 1);
                    if j < n && b[j] == b'&' {
                        while j < n && !b" \t\r\n,[]{}".contains(&b[j]) {
                            j += 1;
                        }
                        j = ws(j);
                    }
                    if j < n && b"\"'|>*!{[".contains(&b[j]) {
                        i = j;
                        bol = false;
                        key_pos = false;
                        continue;
                    }
                    let mut sc = j;
                    while sc < n
                        && !b"\r\n".contains(&b[sc])
                        && !(b[sc] == b'#' && (sc == j || b" \t".contains(&b[sc - 1])))
                        && !(flow > 0 && b",}]".contains(&b[sc]))
                    {
                        sc += 1;
                    }
                    let mut ve = sc;
                    while ve > j && b" \t".contains(&b[ve - 1]) {
                        ve -= 1;
                    }
                    let tok = &yaml[j..ve];
                    let needs = !tok.is_empty()
                        && tok != "~"
                        && !tok.eq_ignore_ascii_case("null")
                        && (tok.as_bytes()[0].is_ascii_digit()
                            || b"+-.".contains(&tok.as_bytes()[0])
                            || BOOLS.iter().any(|w| tok.eq_ignore_ascii_case(w)));
                    if needs {
                        let buf = out.get_or_insert_with(|| String::with_capacity(n + 32));
                        buf.push_str(&yaml[last..j]);
                        buf.push('\'');
                        for ch in tok.chars() {
                            if ch == '\'' {
                                buf.push('\'');
                            }
                            buf.push(ch);
                        }
                        buf.push('\'');
                        last = ve;
                    }
                    i = sc;
                    bol = false;
                    key_pos = false;
                    continue;
                }
            }
            key_pos = false;
        }
        let delim = i == 0 || b" \t\r\n{[,".contains(&b[i - 1]) || (flow > 0 && b[i - 1] == b':');
        match b[i] {
            b'\r' | b'\n' => {
                i += 1;
                bol = true;
                key_pos = true;
            }
            b'#' if i == 0 || b" \t\r\n".contains(&b[i - 1]) => {
                while i < n && !b"\r\n".contains(&b[i]) {
                    i += 1;
                }
                bol = false;
            }
            b'\'' if delim => {
                i += 1;
                while i < n {
                    if b[i] == b'\'' {
                        i += 1;
                        if i < n && b[i] == b'\'' {
                            i += 1;
                            continue;
                        }
                        break;
                    }
                    i += 1;
                }
                bol = false;
            }
            b'"' if delim => {
                i += 1;
                while i < n {
                    if b[i] == b'\\' {
                        i = (i + 2).min(n);
                        continue;
                    }
                    if b[i] == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                bol = false;
            }
            b'{' => {
                flow += 1;
                i += 1;
                bol = false;
                key_pos = true;
            }
            b'[' => {
                flow += 1;
                i += 1;
                bol = false;
            }
            b'}' | b']' => {
                flow = flow.saturating_sub(1);
                i += 1;
                bol = false;
            }
            b',' if flow > 0 => {
                i += 1;
                bol = false;
                key_pos = true;
            }
            _ => {
                i += 1;
                bol = false;
            }
        }
    }
    match out {
        Some(mut s) => {
            s.push_str(&yaml[last..]);
            Cow::Owned(s)
        }
        None => Cow::Borrowed(yaml),
    }
}

pub fn load_config_from_file(path: &Path) -> Result<RawConfig> {
    parse_and_validate_yaml(
        &std::fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?,
    )
}
pub(crate) fn strip_nulls(val: &mut Value) {
    match val {
        Value::Mapping(m) => {
            m.retain(|_, v| !v.is_null());
            m.iter_mut().for_each(|(_, v)| strip_nulls(v));
        }
        Value::Sequence(s) => {
            s.retain(|v| !v.is_null());
            s.iter_mut().for_each(strip_nulls);
        }
        _ => {}
    }
}
pub fn parse_and_validate_yaml(yaml: &str) -> Result<RawConfig> {
    let quoted = quote_sensitive_yaml_scalars(yaml.trim_start_matches('\u{FEFF}'));
    let mut val: Value = serde_yaml::from_str(&quoted).context("invalid YAML configuration")?;
    if val.is_null() {
        val = Value::Mapping(serde_yaml::Mapping::new());
    }
    val.apply_merge().context("invalid YAML merge key (<<)")?;
    strip_nulls(&mut val);
    let mtu_explicit = val
        .as_mapping()
        .and_then(|m| m.get(Value::String("tun".into())))
        .and_then(Value::as_mapping)
        .is_some_and(|t| t.contains_key(Value::String("mtu".into())));
    let mut cfg: RawConfig = serde_yaml::from_value(val).context("invalid YAML configuration")?;
    cfg.tun.mtu_explicit = ExplicitFlag(mtu_explicit);
    cfg.tun.mtu = normalize_tun_mtu(cfg.tun.mtu);
    normalize_listeners(&mut cfg.listeners);
    validate_config(&cfg)?;
    Ok(cfg)
}
fn normalize_listeners(ls: &mut [ListenerConfig]) {
    for l in ls {
        if l.port == 0 {
            let t = l.listen.trim();
            if let Ok(sa) = t.parse::<std::net::SocketAddr>() {
                l.listen = sa.ip().to_string();
                l.port = sa.port();
            } else if let Some((h, p)) = t.rsplit_once(':') {
                if let Ok(port) = p.parse::<u16>() {
                    l.listen = h.trim_matches(|c| c == '[' || c == ']').to_string();
                    l.port = port;
                }
            }
        }
    }
}

fn check_re(who: &str, name: &str, f: &Option<String>, ef: &Option<String>) -> Result<()> {
    for (k, pat) in [("filter", f), ("exclude-filter", ef)] {
        if let Some(p) = pat.as_deref().filter(|s| !s.is_empty()) {
            regex::Regex::new(p).with_context(|| format!("{who} '{name}' invalid {k} regex"))?;
        }
    }
    Ok(())
}
fn check_prov(
    kind: &str,
    name: &str,
    ty: &str,
    url: Option<&str>,
    path: Option<&str>,
) -> Result<()> {
    match ty.trim().to_ascii_lowercase().as_str() {
        "http" => {
            let u = url.map(str::trim).unwrap_or("");
            let ok = u
                .get(..7)
                .is_some_and(|s| s.eq_ignore_ascii_case("http://") && !u[7..].trim().is_empty())
                || u.get(..8).is_some_and(|s| {
                    s.eq_ignore_ascii_case("https://") && !u[8..].trim().is_empty()
                });
            if !ok {
                bail!("{kind}-provider '{name}' requires http:// or https:// url");
            }
        }
        "file" => {}
        o => bail!("{kind}-provider '{name}' unsupported type '{o}'"),
    }
    if let Some(p) = path.map(str::trim).filter(|s| !s.is_empty()) {
        let pb = Path::new(p);
        if matches!(p, "." | "./" | ".\\")
            || pb.components().all(|c| matches!(c, Component::CurDir))
            || pb.components().any(|c| matches!(c, Component::ParentDir))
        {
            bail!("{kind}-provider '{name}' unsafe path '{p}'");
        }
    }
    Ok(())
}

pub fn validate_config(cfg: &RawConfig) -> Result<()> {
    if !matches!(
        cfg.mode.trim().to_ascii_lowercase().as_str(),
        "rule" | "global" | "direct" | ""
    ) {
        bail!("invalid mode: {}", cfg.mode);
    }
    let mut known: HashSet<&str> = [
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "PASS",
        "COMPATIBLE",
        "GLOBAL",
    ]
    .into();
    let mut seen: HashSet<&str> = HashSet::new();
    for p in &cfg.proxies {
        if p.name.trim().is_empty() {
            bail!("proxy entry missing name");
        }
        if !seen.insert(&p.name) {
            bail!("duplicate proxy name '{}'", p.name);
        }
        let pr = p.proto.trim().to_ascii_lowercase();
        if pr.is_empty() {
            bail!("proxy '{}' missing type", p.name);
        }
        if !matches!(pr.as_str(), "direct" | "reject" | "dns")
            && (p.server.trim().is_empty() || p.port == 0)
        {
            bail!("proxy '{}' missing valid server/port", p.name);
        }
        known.insert(&p.name);
    }
    for g in &cfg.proxy_groups {
        if g.name.trim().is_empty() {
            bail!("proxy-group missing name");
        }
        if !seen.insert(&g.name) {
            bail!("duplicate proxy/group name '{}'", g.name);
        }
        match g.group_type.trim().to_ascii_lowercase().as_str() {
            "select" | "url-test" | "fallback" | "load-balance" | "relay" => {}
            "smart" => {
                if let Some(m) = &g.mode {
                    if !matches!(
                        m.trim().to_ascii_lowercase().as_str(),
                        "" | "balanced" | "latency" | "stable"
                    ) {
                        bail!("proxy-group '{}' unsupported smart mode '{m}'", g.name);
                    }
                }
            }
            o => bail!("proxy-group '{}' unsupported type '{o}'", g.name),
        }
        known.insert(&g.name);
    }
    for g in &cfg.proxy_groups {
        let inc = [
            g.include_all,
            g.include_all_proxies,
            g.include_all_providers,
        ]
        .contains(&Some(true));
        if g.proxies.is_empty() && g.use_providers.is_empty() && !inc {
            bail!("proxy-group '{}' empty", g.name);
        }
        for p in &g.use_providers {
            if !cfg.proxy_providers.contains_key(p) {
                bail!("group '{}' unknown proxy-provider '{p}'", g.name);
            }
        }
        for m in &g.proxies {
            if !known.contains(m.as_str()) {
                bail!("group '{}' unknown proxy '{m}'", g.name);
            }
        }
        if let Some(fb) = g
            .empty_fallback
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !known.contains(fb) {
                bail!("group '{}' unknown empty-fallback '{fb}'", g.name);
            }
        }
        check_re("proxy-group", &g.name, &g.filter, &g.exclude_filter)?;
    }
    for (n, p) in &cfg.proxy_providers {
        check_prov(
            "proxy",
            n,
            &p.provider_type,
            p.url.as_deref(),
            p.path.as_deref(),
        )?;
        check_re("proxy-provider", n, &p.filter, &p.exclude_filter)?;
    }
    for (n, r) in &cfg.rule_providers {
        check_prov(
            "rule",
            n,
            &r.provider_type,
            r.url.as_deref(),
            r.path.as_deref(),
        )?;
        let fmt = r
            .format
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let mrs = fmt == "mrs"
            || (fmt.is_empty()
                && r.path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        r.url
                            .as_deref()
                            .map(|u| u.split(['?', '#']).next().unwrap_or(u))
                    })
                    .is_some_and(|p| p.trim().to_ascii_lowercase().ends_with(".mrs")));
        if mrs
            && !matches!(
                r.behavior.trim().to_ascii_lowercase().as_str(),
                "domain" | "ipcidr" | "ip-cidr"
            )
        {
            bail!("rule-provider '{n}' cannot use format 'mrs' with behavior 'classical'");
        }
    }
    for (i, l) in cfg.rules.iter().enumerate() {
        let t = l.trim();
        if !t.is_empty() && !t.starts_with('#') {
            crate::rules::parse_rule_line(t).with_context(|| format!("invalid rule {i}: '{l}'"))?;
        }
    }
    validate_listeners(&cfg.listeners, &known)?;
    validate_dialer_proxy_acyclic(cfg)?;
    validate_proxy_group_acyclic(cfg)
}

fn validate_listeners(ls: &[ListenerConfig], known: &HashSet<&str>) -> Result<()> {
    let mut seen: HashSet<&str> = HashSet::with_capacity(ls.len());
    for l in ls {
        if l.name.trim().is_empty() {
            bail!("listener entry missing name");
        }
        if !seen.insert(&l.name) {
            bail!("duplicate listener name '{}'", l.name);
        }
        if l.port == 0 {
            bail!("listener '{}' missing valid port", l.name);
        }
        if let Some(p) = l.proxy.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if !known.contains(p) {
                bail!("listener '{}' references unknown proxy '{p}'", l.name);
            }
        }
        let has_cert = l
            .certificate
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let has_key = l
            .private_key
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        if has_cert != has_key {
            bail!(
                "listener '{}' must provide both certificate and private-key",
                l.name
            );
        }
        let req_tls = |what: &str| -> Result<()> {
            if !l.tls_configured() {
                bail!(
                    "listener '{}' ({what}) requires certificate+private-key or self-signed: true",
                    l.name
                );
            }
            Ok(())
        };
        let has_pw = l.password.as_deref().is_some_and(|s| !s.is_empty())
            || l.users.iter().any(|u| !u.password.is_empty());
        let check_net = |n: &str| -> Result<()> {
            let nl = n.trim().to_ascii_lowercase();
            if !matches!(
                nl.as_str(),
                "" | "tcp" | "ws" | "h2" | "grpc" | "http" | "httpupgrade"
            ) {
                bail!("listener '{}' unsupported network '{nl}'", l.name);
            }
            Ok(())
        };
        let proto = l.proto.trim().to_ascii_lowercase();
        match proto.as_str() {
            "redir" | "tproxy" => {}
            "mixed" | "http" | "socks" | "socks5" => {
                if l.tls == Some(true) {
                    req_tls(&proto)?;
                }
            }
            "ss" | "shadowsocks" => {
                let cipher = l.cipher.as_deref().unwrap_or("aes-128-gcm");
                let kind = crate::proxy::outbound::shadowsocks::SsCipherKind::parse(cipher)
                    .with_context(|| format!("listener '{}'", l.name))?;
                if kind.is_2022() {
                    let pw = l.password.as_deref().unwrap_or("");
                    if pw.is_empty() && l.users.is_empty() {
                        bail!("listener '{}' (SS-2022) requires password", l.name);
                    }
                    if !pw.is_empty() {
                        crate::proxy::outbound::shadowsocks::SsAeadKey::from_password(kind, pw)
                            .with_context(|| format!("listener '{}' password", l.name))?;
                    }
                    for u in &l.users {
                        crate::proxy::outbound::shadowsocks::SsAeadKey::from_password(
                            kind,
                            &u.password,
                        )
                        .with_context(|| format!("listener '{}' user '{}'", l.name, u.username))?;
                    }
                } else if !has_pw {
                    bail!("listener '{}' (Shadowsocks) requires password", l.name);
                }
            }
            "trojan" => {
                if !has_pw {
                    bail!("listener '{}' (Trojan) requires password or users", l.name);
                }
                check_net(l.effective_network())?;
                if l.tls.unwrap_or(true) {
                    req_tls("Trojan")?;
                }
            }
            "vless" => {
                validate_listener_uuids(l, "VLESS", false, false)?;
                check_net(l.effective_network())?;
                let check_flow = |f: Option<&str>| -> Result<bool> {
                    match crate::proxy::outbound::vless::parse_vless_flow(f) {
                        Some(v) => Ok(v >= crate::proxy::outbound::vless::FLOW_VISION),
                        None => bail!(
                            "listener '{}' unsupported VLESS flow '{}'",
                            l.name,
                            f.unwrap_or("")
                        ),
                    }
                };
                let mut any_vision = check_flow(l.flow.as_deref())?;
                for u in &l.users {
                    any_vision |= check_flow(u.flow.as_deref())?;
                }
                if any_vision
                    && !matches!(
                        l.effective_network().trim().to_ascii_lowercase().as_str(),
                        "" | "tcp"
                    )
                {
                    bail!("listener '{}' VLESS Vision requires network: tcp", l.name);
                }
                if let Some(rc) = &l.reality_config {
                    if rc.dest.trim().is_empty() {
                        bail!("listener '{}' REALITY requires dest", l.name);
                    }
                    crate::transport::reality::parse_reality_public_key(&rc.private_key)
                        .with_context(|| format!("listener '{}' REALITY private-key", l.name))?;
                    for sid in &rc.short_id {
                        crate::transport::reality::parse_reality_short_id(sid)
                            .with_context(|| format!("listener '{}' REALITY short-id", l.name))?;
                    }
                } else if l.tls == Some(true) || any_vision {
                    req_tls("VLESS")?;
                }
            }
            "vmess" => {
                validate_listener_uuids(l, "VMess", false, true)?;
                check_net(l.effective_network())?;
                if l.tls == Some(true) {
                    req_tls("VMess")?;
                }
            }
            "anytls" => {
                if !has_pw {
                    bail!("listener '{}' (AnyTLS) requires password or users", l.name);
                }
                req_tls("AnyTLS")?;
            }
            "halo" => {
                if !has_pw {
                    bail!("listener '{}' (HALO) requires password or users", l.name);
                }
                req_tls("HALO")?;
                if let Some(n) = l.network.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
                    if !matches!(n.as_str(), "" | "auto" | "quic" | "h3" | "h2" | "tcp") {
                        bail!("listener '{}' unsupported HALO network '{n}'", l.name);
                    }
                }
                if let Some(f) = l.flow.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
                    if !matches!(
                        f.as_str(),
                        "" | "auto" | "halo-splice" | "splice" | "halo-cdn" | "cdn"
                    ) {
                        bail!("listener '{}' unsupported HALO flow '{f}'", l.name);
                    }
                }
            }
            "hysteria2" | "hy2" => {
                if !has_pw {
                    bail!(
                        "listener '{}' (Hysteria2) requires password or users",
                        l.name
                    );
                }
                req_tls("Hysteria2")?;
            }
            "tuic" => {
                validate_listener_uuids(l, "TUIC", true, false)?;
                req_tls("TUIC")?;
            }
            other => bail!("listener '{}' unsupported type '{other}'", l.name),
        }
    }
    Ok(())
}

fn validate_listener_uuids(
    l: &ListenerConfig,
    proto: &str,
    fallback_username: bool,
    check_alter_id: bool,
) -> Result<()> {
    let mut cnt = 0usize;
    if let Some(u) = l.uuid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        uuid::Uuid::parse_str(u)
            .map_err(|e| anyhow::anyhow!("listener '{}' invalid uuid '{u}': {e}", l.name))?;
        cnt += 1;
    }
    for u in &l.users {
        if check_alter_id && u.alter_id.unwrap_or(0) != 0 {
            bail!(
                "listener '{}' {proto} only supports AEAD (alterId: 0)",
                l.name
            );
        }
        let raw = if !u.uuid.trim().is_empty() {
            u.uuid.trim()
        } else if fallback_username {
            u.username.trim()
        } else {
            u.password.trim()
        };
        uuid::Uuid::parse_str(raw).map_err(|e| {
            anyhow::anyhow!(
                "listener '{}' user '{}' invalid uuid '{raw}': {e}",
                l.name,
                u.username
            )
        })?;
        cnt += 1;
    }
    if cnt == 0 {
        bail!("listener '{}' ({proto}) requires uuid or users", l.name);
    }
    Ok(())
}

fn validate_dialer_proxy_acyclic(cfg: &RawConfig) -> Result<()> {
    let mut next: HashMap<&str, &str> = HashMap::new();
    for p in &cfg.proxies {
        if let Some(dp) = p
            .dialer_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if dp == p.name {
                bail!("proxy '{}' dialer-proxy cannot reference itself", p.name);
            }
            next.insert(p.name.as_str(), dp);
        }
    }
    let mut state: HashMap<&str, u8> = HashMap::with_capacity(next.len());
    for &start in next.keys() {
        if state.get(start).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut path = Vec::new();
        let mut cur = start;
        loop {
            state.insert(cur, 1);
            path.push(cur);
            let Some(&nx) = next.get(cur) else {
                break;
            };
            match state.get(nx).copied().unwrap_or(0) {
                1 => {
                    let idx = path.iter().position(|&x| x == nx).unwrap_or(0);
                    let mut cycle = path[idx..].to_vec();
                    cycle.push(nx);
                    bail!(
                        "cyclic dialer-proxy reference detected: {}",
                        cycle.join(" -> ")
                    );
                }
                2 => break,
                _ => cur = nx,
            }
        }
        for n in path {
            state.insert(n, 2);
        }
    }
    Ok(())
}

fn validate_proxy_group_acyclic(cfg: &RawConfig) -> Result<()> {
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::with_capacity(cfg.proxy_groups.len() + 1);
    for g in &cfg.proxy_groups {
        let mut e: Vec<&str> = g.proxies.iter().map(String::as_str).collect();
        if let Some(fb) = g
            .empty_fallback
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            e.push(fb);
        }
        adj.insert(&g.name, e);
    }
    adj.entry("GLOBAL")
        .or_insert_with(|| cfg.proxy_groups.iter().map(|g| g.name.as_str()).collect());
    let (mut st, mut stk) = (HashMap::<&str, u8>::with_capacity(adj.len()), Vec::new());
    fn dfs<'a>(
        n: &'a str,
        a: &HashMap<&'a str, Vec<&'a str>>,
        st: &mut HashMap<&'a str, u8>,
        stk: &mut Vec<&'a str>,
    ) -> Result<()> {
        st.insert(n, 1);
        stk.push(n);
        for &nx in a
            .get(n)
            .into_iter()
            .flatten()
            .filter(|&&x| a.contains_key(x))
        {
            match st.get(nx).copied().unwrap_or(0) {
                1 => {
                    let mut c = stk[stk.iter().position(|&x| x == nx).unwrap_or(0)..].to_vec();
                    c.push(nx);
                    bail!("cyclic proxy-group reference detected: {}", c.join(" -> "));
                }
                0 => dfs(nx, a, st, stk)?,
                _ => {}
            }
        }
        stk.pop();
        st.insert(n, 2);
        Ok(())
    }
    for &k in adj.keys() {
        if st.get(k).copied().unwrap_or(0) == 0 {
            dfs(k, &adj, &mut st, &mut stk)?;
        }
    }
    Ok(())
}
