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

cfg_struct!(RawConfig {
    (port, socks_port, mixed_port): u16,
    #[serde(deserialize_with = "de_bool_lenient")] (allow_lan, ipv6, geo_auto_update): bool,
    #[serde(deserialize_with = "de_bool_lenient")] (tcp_concurrent, unified_delay, geodata_mode): bool = true,
    (keep_alive_idle, keep_alive_interval): u64 = 15,
    bind_address: String = "*".into(), mode: String = "rule".into(), log_level: String = "info".into(),
    find_process_mode: String = "off".into(), geodata_loader: String = "memconservative".into(),
    (external_controller, external_ui, external_ui_url): String,
    #[serde(deserialize_with = "de_string_lenient")] secret: String,
    profile: ProfileConfig, sniffer: SnifferConfig, hosts: HashMap<String, StringOrVec>,
    dns: DnsConfig, tun: TunConfig, proxies: Vec<ProxyConfig>,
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
cfg_struct!(ProxyConfig {
    #[serde(deserialize_with = "de_string_lenient")] name: String,
    server: String, #[serde(rename = "type")] proto: String,
    #[serde(deserialize_with = "de_u16_lenient")] port: u16,
    (cipher, uuid, network, sni, servername, client_fingerprint, flow, packet_encoding,
     plugin, obfs, congestion_controller, udp_relay_mode): Option<String>,
    #[serde(deserialize_with = "de_opt_string_lenient")] (password, username, obfs_password, up, down): Option<String>,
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

pub(crate) fn quote_sensitive_yaml_scalars(yaml: &str) -> Cow<'_, str> {
    const KEYS: &[&str] = &[
        "short-id",
        "short_id",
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
    let mut cfg: RawConfig = serde_yaml::from_value(val).context("invalid YAML configuration")?;
    cfg.tun.mtu = normalize_tun_mtu(cfg.tun.mtu);
    validate_config(&cfg)?;
    Ok(cfg)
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
    validate_proxy_group_acyclic(cfg)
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
