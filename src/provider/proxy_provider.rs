pub use super::resolve_provider_path_checked;
use super::{rebuild_registry, ProviderMeta};
use crate::common::decode_base64_flex;
use crate::config::{
    GrpcOpts, H2Opts, HttpOpts, ProxyConfig, ProxyProviderConfig, StringOrVec, WsOpts,
};
use crate::dns::DnsResolver;
use crate::proxy::{group::DynamicProviderLookup, outbound::build_outbound, OutboundHandler};
use anyhow::{anyhow, bail, Context, Result};
use parking_lot::RwLock;
use regex::Regex;
use serde_json::{json, Value as Jv};
use std::{
    collections::HashMap,
    ops::Deref,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    sync::Arc,
};
use url::Url;
pub struct ProxyProviderEntry {
    meta: ProviderMeta,
    pub filter: Option<Regex>,
    pub exclude_filter: Option<Regex>,
    pub exclude_types: Vec<String>,
    pub proxies: RwLock<Vec<Arc<dyn OutboundHandler>>>,
    by_name: RwLock<HashMap<String, Arc<dyn OutboundHandler>>>,
    generation: Option<Arc<AtomicU64>>,
}
impl Deref for ProxyProviderEntry {
    type Target = ProviderMeta;
    fn deref(&self) -> &Self::Target {
        &self.meta
    }
}
fn opt_regex(opt: Option<&str>, name: &str, lbl: &str) -> Option<Regex> {
    let p = opt.filter(|s| !s.is_empty())?;
    Regex::new(p)
        .map_err(|e| crate::klog_warn!("proxy-provider '{name}' bad {lbl} '{p}': {e}"))
        .ok()
}
type BuiltProxies = (
    Vec<Arc<dyn OutboundHandler>>,
    HashMap<String, Arc<dyn OutboundHandler>>,
);
#[allow(clippy::too_many_arguments)]
fn build_proxy_entries(
    name: &str,
    filter: Option<&Regex>,
    exclude_filter: Option<&Regex>,
    exclude_types: &[String],
    raw: &[u8],
    dns: &Arc<DnsResolver>,
    tc: bool,
    req_ne: bool,
    has_existing: bool,
) -> Result<BuiltProxies> {
    let text = std::str::from_utf8(raw)
        .context("not UTF-8")?
        .trim_start_matches('\u{FEFF}');
    let configs = parse_proxy_provider_payload(text)?;
    if req_ne && configs.is_empty() {
        bail!("proxy-provider '{name}' parsed 0 valid proxies");
    }
    let mut built = Vec::new();
    for cfg in configs {
        if filter.is_some_and(|re| !re.is_match(&cfg.name))
            || exclude_filter.is_some_and(|re| re.is_match(&cfg.name))
            || exclude_types
                .iter()
                .any(|x| x.eq_ignore_ascii_case(&cfg.proto))
        {
            continue;
        }
        match build_outbound(&cfg, dns.clone(), tc) {
            Ok(h) => built.push(h),
            Err(e) => {
                crate::klog_warn!("proxy-provider '{name}' skip '{}': {e:#}", cfg.name)
            }
        }
    }
    if req_ne && built.is_empty() && has_existing {
        bail!("proxy-provider '{name}' yielded 0 usable proxies");
    }
    let mut idx = HashMap::with_capacity(built.len());
    for h in &built {
        idx.entry(h.name().to_string()).or_insert_with(|| h.clone());
    }
    Ok((built, idx))
}
impl ProxyProviderEntry {
    pub fn new(name: String, cfg: ProxyProviderConfig, workdir: &Path) -> Self {
        let meta = ProviderMeta::new(
            "proxy",
            name,
            &cfg.provider_type,
            cfg.url,
            cfg.interval,
            cfg.path.as_deref(),
            ("yaml", workdir),
        );
        let (filter, exclude_filter) = (
            opt_regex(cfg.filter.as_deref(), &meta.name, "filter"),
            opt_regex(cfg.exclude_filter.as_deref(), &meta.name, "exclude-filter"),
        );
        let exclude_types = cfg
            .exclude_type
            .as_deref()
            .unwrap_or("")
            .split('|')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            meta,
            filter,
            exclude_filter,
            exclude_types,
            proxies: RwLock::default(),
            by_name: RwLock::default(),
            generation: None,
        }
    }
    pub(crate) fn clone_shell_with_gen(&self, generation: Arc<AtomicU64>) -> Self {
        let proxies = self.proxies.read().clone();
        let by_name = self.by_name.read().clone();
        Self {
            meta: self.meta.clone_shell(),
            filter: self.filter.clone(),
            exclude_filter: self.exclude_filter.clone(),
            exclude_types: self.exclude_types.clone(),
            proxies: RwLock::new(proxies),
            by_name: RwLock::new(by_name),
            generation: Some(generation),
        }
    }
    pub fn load_from_disk(&self, dns: &Arc<DnsResolver>, tc: bool) -> Result<usize> {
        self.meta.check_path()?;
        self.apply_bytes(&self.meta.read_cached_bytes()?, dns, tc, false)
    }
    pub async fn refresh(&self, dns: &Arc<DnsResolver>, tc: bool) -> Result<usize> {
        self.meta.check_path()?;
        let _g = self.refresh_lock.lock().await;
        let (bytes, http) = self.meta.fetch_source_bytes(dns).await?;
        let name = self.name.clone();
        let filter = self.filter.clone();
        let exclude_filter = self.exclude_filter.clone();
        let exclude_types = self.exclude_types.clone();
        let cache_path = self.cache_path.clone();
        let dns = dns.clone();
        let has_existing = !self.proxies.read().is_empty();
        let (built, idx, new_sig) = super::run_provider_blocking(move || {
            let (built, idx) = build_proxy_entries(
                &name,
                filter.as_ref(),
                exclude_filter.as_ref(),
                &exclude_types,
                &bytes,
                &dns,
                tc,
                http,
                has_existing,
            )?;
            let new_sig = http
                .then(|| ProviderMeta::persist_raw_to_path("proxy", &name, &cache_path, &bytes))
                .flatten();
            Ok::<_, anyhow::Error>((built, idx, new_sig))
        })
        .await??;
        Ok(self.commit_built((built, idx), new_sig))
    }
    fn commit_built(
        &self,
        (built, idx): BuiltProxies,
        new_sig: Option<Option<super::FileSig>>,
    ) -> usize {
        let count = built.len();
        *self.by_name.write() = idx;
        *self.proxies.write() = built;
        if let Some(ref g) = self.generation {
            g.fetch_add(1, Ordering::AcqRel);
        }
        crate::proxy::bump_proxy_state_version();
        if let Some(sig) = new_sig {
            self.meta.set_cache_sig(sig);
        }
        self.meta.touch_updated();
        count
    }
    fn apply_bytes(
        &self,
        raw: &[u8],
        dns: &Arc<DnsResolver>,
        tc: bool,
        req_ne: bool,
    ) -> Result<usize> {
        let has_existing = !self.proxies.read().is_empty();
        let built = build_proxy_entries(
            &self.name,
            self.filter.as_ref(),
            self.exclude_filter.as_ref(),
            &self.exclude_types,
            raw,
            dns,
            tc,
            req_ne,
            has_existing,
        )?;
        Ok(self.commit_built(built, None))
    }
    pub fn to_json(&self) -> Jv {
        let ps: Vec<Jv> = self
            .proxies
            .read()
            .iter()
            .map(|p| serde_json::to_value(p.info_json()).unwrap_or_else(|_| json!({})))
            .collect();
        json!({ "name": self.name, "type": "Proxy", "vehicleType": self.vehicle_type,
      "proxies": ps, "updatedAt": self.updated_at.read().clone() })
    }
}
pub struct ProxyProviderRegistry {
    providers: HashMap<String, Arc<ProxyProviderEntry>>,
    generation: Arc<AtomicU64>,
}
impl ProxyProviderRegistry {
    pub fn new(configs: &HashMap<String, ProxyProviderConfig>, workdir: &Path) -> Arc<Self> {
        Self::from_previous(configs, workdir, None, true).0
    }
    pub(crate) fn from_previous(
        configs: &HashMap<String, ProxyProviderConfig>,
        workdir: &Path,
        prev: Option<(&Self, &HashMap<String, ProxyProviderConfig>, bool)>,
        tc: bool,
    ) -> (
        Arc<Self>,
        Vec<Arc<ProxyProviderEntry>>,
        Vec<Arc<ProxyProviderEntry>>,
    ) {
        let generation = Arc::new(AtomicU64::new(1));
        let (map, fresh, reused) = rebuild_registry(
            configs,
            |n, c| {
                prev.filter(|(_, cfgs, old_tc)| *old_tc == tc && cfgs.get(n) == Some(c))
                    .and_then(|(p, _, _)| p.get(n))
                    .filter(|e| !e.proxies.read().is_empty())
                    .map(|old| Arc::new(old.clone_shell_with_gen(generation.clone())))
            },
            |n, c| {
                let mut e = ProxyProviderEntry::new(n, c.clone(), workdir);
                e.generation = Some(generation.clone());
                Arc::new(e)
            },
        );
        (
            Arc::new(Self {
                providers: map,
                generation,
            }),
            fresh,
            reused,
        )
    }
    pub fn entries(&self) -> Vec<Arc<ProxyProviderEntry>> {
        self.providers.values().cloned().collect()
    }
    pub fn get(&self, n: &str) -> Option<Arc<ProxyProviderEntry>> {
        self.providers.get(n).cloned()
    }
    pub fn to_json(&self) -> Jv {
        json!({ "providers": self.providers.iter()
    .map(|(n, e)| (n.clone(), e.to_json())).collect::<serde_json::Map<_, _>>() })
    }
}
impl DynamicProviderLookup for ProxyProviderRegistry {
    fn provider_proxies(&self, name: &str) -> Vec<Arc<dyn OutboundHandler>> {
        self.providers
            .get(name)
            .map(|e| e.proxies.read().clone())
            .unwrap_or_default()
    }
    fn all_provider_proxies(&self) -> Vec<Arc<dyn OutboundHandler>> {
        self.providers
            .values()
            .flat_map(|e| e.proxies.read().clone())
            .collect()
    }
    fn find_proxy(&self, name: &str) -> Option<Arc<dyn OutboundHandler>> {
        for e in self.providers.values() {
            if let Some(h) = e.by_name.read().get(name) {
                return Some(h.clone());
            }
        }
        None
    }
    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
}
fn try_parse_text(t: &str, allow_bare: bool) -> Option<Vec<ProxyConfig>> {
    use serde_yaml::Value as Yv;
    if let Ok(mut val) = serde_yaml::from_str::<Yv>(&crate::config::quote_sensitive_yaml_scalars(t))
    {
        let _ = val.apply_merge();
        crate::config::strip_nulls(&mut val);
        let seq_opt = val
            .get("proxies")
            .and_then(Yv::as_sequence)
            .map(|s| (s, false))
            .or_else(|| {
                allow_bare
                    .then(|| val.as_sequence().map(|s| (s, true)))
                    .flatten()
            });
        if let Some((seq, bare)) = seq_opt {
            let mut out = Vec::with_capacity(seq.len());
            for (i, item) in seq.iter().enumerate() {
                if !item.is_mapping() {
                    continue;
                }
                match serde_yaml::from_value::<ProxyConfig>(item.clone()) {
                    Ok(c) if !bare || (!c.name.is_empty() && !c.proto.is_empty()) => out.push(c),
                    Ok(_) => {}
                    Err(e) => crate::klog_warn!("proxy-provider skip YAML node #{i}: {e}"),
                }
            }
            if !out.is_empty() {
                return Some(out);
            }
        }
    }
    let (mut out, mut seen) = (Vec::new(), HashMap::<String, usize>::new());
    for l in t
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        if let Ok(mut cfg) = parse_single_share_link(l) {
            if cfg.name.trim().is_empty() {
                cfg.name = format!("{}-{}:{}", cfg.proto, cfg.server, cfg.port);
            }
            let cnt = seen.entry(cfg.name.clone()).or_insert(0);
            *cnt += 1;
            if *cnt > 1 {
                cfg.name = format!("{} ({})", cfg.name, *cnt);
            }
            out.push(cfg);
        }
    }
    (!out.is_empty()).then_some(out)
}
pub fn parse_proxy_provider_payload(raw: &str) -> Result<Vec<ProxyConfig>> {
    let t = raw.trim().trim_start_matches('\u{FEFF}');
    if t.is_empty() {
        return Ok(Vec::new());
    }
    if let Some(xs) = try_parse_text(t, true) {
        return Ok(xs);
    }
    Ok(decode_b64(t)
        .and_then(|d| try_parse_text(d.trim().trim_start_matches('\u{FEFF}'), false))
        .unwrap_or_default())
}
fn decode_b64(s: &str) -> Option<String> {
    decode_base64_flex(s)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
}
fn pct(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}
fn csv(s: &str) -> Vec<String> {
    s.split(',')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}
fn ne_csv(s: &str) -> Option<Vec<String>> {
    let xs = csv(s);
    (!xs.is_empty()).then_some(xs)
}
fn trim_h(s: &str) -> String {
    s.trim().trim_matches(['[', ']']).into()
}
fn userinfo(u: &Url) -> String {
    u.password().map_or_else(
        || pct(u.username()),
        |pw| format!("{}:{}", pct(u.username()), pct(pw)),
    )
}
fn user_pass(url: &Url, allow_b64: bool) -> (String, Option<String>) {
    if let Some(pw) = url.password() {
        return (pct(url.username()), Some(pct(pw)));
    }
    let u = pct(url.username());
    if let Some((a, b)) = u.split_once(':') {
        return (a.into(), Some(b.into()));
    }
    if allow_b64 {
        if let Some((a, b)) = decode_b64(&u).as_deref().and_then(|d| d.split_once(':')) {
            return (a.into(), Some(b.into()));
        }
    }
    (u, None)
}
type Opt<'a> = Option<&'a str>;
fn set_transport(cfg: &mut ProxyConfig, net: &str, host: Opt, path: Opt, grpc: Opt, ht: Opt) {
    let (ht, hosts) = (
        ht.unwrap_or("").trim().to_ascii_lowercase(),
        host.map(csv).unwrap_or_default(),
    );
    let cp = path.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("/");
    if net == "ws" || net == "httpupgrade" {
        cfg.network = Some(net.into());
        let headers = hosts
            .first()
            .map(|h| HashMap::from([("Host".into(), h.clone())]))
            .unwrap_or_default();
        cfg.ws_opts = Some(WsOpts {
            path: cp.into(),
            headers,
            ..Default::default()
        });
    } else if net == "grpc" {
        cfg.network = Some("grpc".into());
        cfg.grpc_opts = Some(GrpcOpts {
            grpc_service_name: grpc.unwrap_or("").into(),
        });
    } else if net == "h2" || (net == "http" && ht != "http") {
        cfg.network = Some("h2".into());
        cfg.h2_opts = Some(H2Opts {
            path: cp.into(),
            host: hosts,
        });
    } else if matches!(net, "tcp" | "" | "http") && ht == "http" {
        cfg.network = Some("http".into());
        let headers = if hosts.is_empty() {
            HashMap::new()
        } else {
            HashMap::from([("Host".into(), StringOrVec::Many(hosts))])
        };
        let path = path.and_then(ne_csv).unwrap_or_else(|| vec!["/".into()]);
        cfg.http_opts = Some(HttpOpts {
            method: "GET".into(),
            path,
            headers,
        });
    } else if !net.is_empty() && net != "tcp" && net != "none" {
        cfg.network = Some(net.into());
    }
}
fn base_proxy(url: &Url, scheme: &str, proto: &str, def_p: u16) -> Result<ProxyConfig> {
    let (server, port) = (
        trim_h(
            url.host_str()
                .ok_or_else(|| anyhow!("{scheme}:// missing host"))?,
        ),
        url.port().unwrap_or(def_p),
    );
    let name = url
        .fragment()
        .map(pct)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{scheme}-{server}:{port}"));
    Ok(ProxyConfig {
        name,
        proto: proto.into(),
        server,
        port,
        udp: Some(true),
        ..Default::default()
    })
}
pub fn parse_single_share_link(link: &str) -> Result<ProxyConfig> {
    let t = link.trim();
    if let Some(r) = t.strip_prefix("vmess://") {
        return parse_vmess_link(r);
    }
    if let Some(r) = t.strip_prefix("ss://") {
        return parse_ss_link(r);
    }
    let url = Url::parse(t).context("invalid share link URL")?;
    let q: HashMap<_, _> = url
        .query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect();
    let ne = |k: &str| q.get(k).cloned().filter(|s| !s.is_empty());
    let q2 = |a, b| q.get(a).or_else(|| q.get(b)).filter(|s| !s.is_empty());
    let mut cfg = match url.scheme() {
        "vless" => {
            let sec = q
                .get("security")
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            let real = sec == "reality" || ne("pbk").is_some();
            let mut c = base_proxy(&url, "vless", "vless", 443)?;
            c.uuid = Some(pct(url.username()));
            c.tls = Some(sec == "tls" || real);
            c.flow = ne("flow");
            c.packet_encoding = ne("packetencoding").or_else(|| ne("packet-encoding"));
            if real {
                let pbk = ne("pbk")
                    .ok_or_else(|| anyhow!("vless:// reality missing pbk"))?
                    .replace(' ', "+");
                let sid = ne("sid").unwrap_or_default();
                crate::transport::reality::parse_reality_public_key(&pbk)?;
                crate::transport::reality::parse_reality_short_id(&sid)?;
                c.reality_opts = Some(crate::config::RealityOpts {
                    public_key: pbk,
                    short_id: sid,
                });
            }
            c
        }
        s @ ("trojan" | "anytls") => {
            let mut c = base_proxy(&url, s, s, 443)?;
            c.password = Some(userinfo(&url));
            c.tls = Some(true);
            c
        }
        "halo" => {
            let mut c = base_proxy(&url, "halo", "halo", 443)?;
            c.password = Some(userinfo(&url));
            c.tls = Some(true);
            c.flow = ne("flow");
            c.obfs = ne("obfs");
            c.obfs_password = q2("obfs-password", "obfs_password").cloned();
            c.udp_relay_mode = q2("udp-relay-mode", "udp_relay_mode")
                .or_else(|| q2("udp-mode", "udp_mode"))
                .cloned();
            c.congestion_controller = q2("congestion-controller", "congestion_control").cloned();
            for k in [
                "port-hop-interval",
                "traffic-class",
                "auto-policy",
                "auto-headstart-ms",
                "auto-cooldown-ms",
            ] {
                let alt = k.replace('-', "_");
                if let Some(v) = ne(k).or_else(|| ne(&alt)) {
                    c.extra.insert(k.into(), serde_yaml::Value::String(v));
                }
            }
            c
        }
        "hysteria2" | "hy2" => {
            let mut c = base_proxy(&url, "hy2", "hysteria2", 443)?;
            c.password = Some(userinfo(&url));
            c.obfs = ne("obfs");
            c.obfs_password = ne("obfs-password");
            c
        }
        "tuic" => {
            let mut c = base_proxy(&url, "tuic", "tuic", 443)?;
            let (u, pw) = user_pass(&url, false);
            c.uuid = Some(u);
            c.password = Some(pw.unwrap_or_default());
            c.congestion_controller = q.get("congestion_control").cloned();
            c.udp_relay_mode = q.get("udp_relay_mode").cloned();
            c
        }
        "socks" | "socks5" => {
            let mut c = base_proxy(&url, "socks5", "socks5", 1080)?;
            let (u, p) = user_pass(&url, true);
            c.username = (!u.is_empty()).then_some(u);
            c.password = p;
            return Ok(c);
        }
        other => bail!("unsupported share link scheme: {other}"),
    };
    if cfg.proto == "halo" {
        if let Some(raw_net) = q
            .get("network")
            .filter(|s| !s.is_empty())
            .or_else(|| q2("type", "net"))
        {
            let nl = raw_net.trim().to_ascii_lowercase();
            if !nl.is_empty() {
                cfg.network = Some(nl);
            }
        }
        if let Some(p) = q
            .get("path")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && *s != "/")
        {
            cfg.h2_opts = Some(H2Opts {
                path: p.to_string(),
                host: q.get("host").map(|h| csv(h)).unwrap_or_default(),
            });
        }
    } else {
        let net = q2("type", "net")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| "tcp".into());
        let grpc = q2("servicename", "service-name")
            .or_else(|| q.get("path"))
            .map(String::as_str);
        set_transport(
            &mut cfg,
            &net,
            q.get("host").map(String::as_str),
            q.get("path").map(String::as_str),
            grpc,
            q2("headertype", "header-type").map(String::as_str),
        );
    }
    if let Some(s) = q2("sni", "peer") {
        cfg.sni = Some(s.clone());
    }
    if let Some(s) = q2("fp", "client-fingerprint") {
        cfg.client_fingerprint = Some(s.clone());
    }
    if let Some(a) = q.get("alpn").and_then(|s| ne_csv(s)) {
        cfg.alpn = Some(a);
    }
    if q2("allowinsecure", "insecure")
        .or_else(|| q.get("allow_insecure").filter(|s| !s.is_empty()))
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    {
        cfg.skip_cert_verify = Some(true);
    }
    Ok(cfg)
}
fn parse_ss_link(rest: &str) -> Result<ProxyConfig> {
    let (mq, frag) = rest
        .split_once('#')
        .map_or((rest, String::new()), |(m, f)| (m, pct(f)));
    let (main, q_opt) = mq.split_once('?').map_or((mq, None), |(a, q)| (a, Some(q)));
    if let Some(q) = q_opt {
        for (k, v) in q.split('&').filter_map(|p| p.split_once('=')) {
            if k.trim().eq_ignore_ascii_case("plugin") && !v.trim().is_empty() {
                bail!("unsupported ss:// SIP003 plugin: {}", pct(v.trim()));
            }
        }
    }
    let (ui, hp) = if let Some((u, hp)) = main.rsplit_once('@') {
        let up = pct(u);
        (decode_b64(&up).unwrap_or(up), hp.to_string())
    } else {
        let dec = decode_b64(&pct(main)).ok_or_else(|| anyhow!("invalid ss:// base64"))?;
        let (u, hp) = dec
            .rsplit_once('@')
            .ok_or_else(|| anyhow!("ss:// missing @"))?;
        (u.into(), hp.into())
    };
    let (cipher, pass) = ui
        .split_once(':')
        .ok_or_else(|| anyhow!("ss:// missing cipher:password"))?;
    let clean = hp.trim().split('/').next().unwrap_or("").trim();
    let (host, pstr) = if let Some(r) = clean.strip_prefix('[') {
        let c = r
            .find(']')
            .ok_or_else(|| anyhow!("ss:// unclosed IPv6 bracket"))?;
        (
            &r[..c],
            r[c + 1..]
                .strip_prefix(':')
                .ok_or_else(|| anyhow!("ss:// missing port"))?,
        )
    } else {
        clean
            .rsplit_once(':')
            .ok_or_else(|| anyhow!("ss:// missing port"))?
    };
    let port: u16 = pstr
        .parse()
        .map_err(|_| anyhow!("ss:// invalid port '{pstr}'"))?;
    if host.is_empty() || port == 0 {
        bail!("ss:// empty host or zero port");
    }
    Ok(ProxyConfig {
        name: if frag.is_empty() {
            format!("ss-{host}:{port}")
        } else {
            frag
        },
        proto: "ss".into(),
        server: host.into(),
        port,
        cipher: Some(cipher.into()),
        password: Some(pass.into()),
        udp: Some(true),
        ..Default::default()
    })
}
fn parse_vmess_link(rest: &str) -> Result<ProxyConfig> {
    let v: Jv = serde_json::from_str(&decode_b64(rest).ok_or_else(|| anyhow!("bad vmess b64"))?)?;
    let s = |k: &str| v.get(k).and_then(Jv::as_str).unwrap_or("").to_string();
    let u16_of = |k: &str| match v.get(k) {
        Some(Jv::Number(n)) => n.as_u64().and_then(|x| u16::try_from(x).ok()).unwrap_or(0),
        Some(Jv::String(st)) => st.trim().parse().unwrap_or(0),
        _ => 0,
    };
    let truthy = |val: Option<&Jv>| match val {
        Some(Jv::Bool(b)) => *b,
        Some(Jv::Number(n)) => n.as_u64() == Some(1),
        Some(Jv::String(t)) => matches!(
            t.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "tls"
        ),
        _ => false,
    };
    let (server, uuid, port, aid) = (trim_h(&s("add")), s("id"), u16_of("port"), u16_of("aid"));
    if server.is_empty() || port == 0 || uuid.is_empty() {
        bail!("incomplete vmess:// payload");
    }
    let skip = [
        "allowInsecure",
        "allowinsecure",
        "skip-cert-verify",
        "insecure",
    ]
    .iter()
    .any(|k| truthy(v.get(*k)));
    let alpn = match v.get("alpn") {
        Some(Jv::String(st)) => ne_csv(st),
        Some(Jv::Array(a)) => {
            let xs: Vec<String> = a
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().into()))
                .filter(|x: &String| !x.is_empty())
                .collect();
            (!xs.is_empty()).then_some(xs)
        }
        _ => None,
    };
    let (ps, scy, fp, sni) = (s("ps"), s("scy"), s("fp"), s("sni"));
    let (net, host, path, ht) = (
        s("net").to_ascii_lowercase(),
        s("host"),
        s("path"),
        s("type"),
    );
    let mut cfg = ProxyConfig {
        name: if ps.is_empty() {
            format!("vmess-{server}:{port}")
        } else {
            ps
        },
        proto: "vmess".into(),
        server,
        port,
        uuid: Some(uuid),
        alter_id: Some(aid),
        cipher: Some(if scy.is_empty() { "auto".into() } else { scy }),
        client_fingerprint: (!fp.trim().is_empty()).then(|| fp.trim().into()),
        tls: Some(truthy(v.get("tls"))),
        alpn,
        skip_cert_verify: skip.then_some(true),
        sni: (!sni.trim().is_empty())
            .then(|| sni.trim().into())
            .or_else(|| {
                host.split(',')
                    .next()
                    .map(str::trim)
                    .filter(|x| !x.is_empty())
                    .map(Into::into)
            }),
        udp: Some(true),
        ..Default::default()
    };
    set_transport(
        &mut cfg,
        &net,
        Some(&host),
        Some(&path),
        Some(&path),
        Some(&ht),
    );
    Ok(cfg)
}
