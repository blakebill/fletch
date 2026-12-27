use crate::common::Network;
use crate::dns::fakeip::{wildcard_domain_match, FakeIpPool};
use crate::{
    config::{DnsConfig, StringOrVec},
    geodata::{CachedGeoIpBinding, CachedGeoSiteBinding, GeoDatabase},
};
use hickory_proto::op::ResponseCode::{self as RC, *};
use ipnet::IpNet;
use std::net::{
    IpAddr::{self},
    Ipv6Addr,
};
use std::sync::Arc;
use std::{cmp::Reverse, collections::HashMap};
use std::{path::PathBuf, time::Instant};

#[derive(Debug, Clone)]
pub enum UpstreamKind {
    System,
    Udp(String, u16),
    Tcp(String, u16),
    Tls {
        host: String,
        port: u16,
        sni: String,
        skip_cert_verify: bool,
    },
    Doh {
        url: String,
        host: String,
        port: u16,
        path: String,
        sni: String,
        skip_cert_verify: bool,
        prefer_h3: bool,
        force_h3: bool,
    },
    Doq {
        host: String,
        port: u16,
        sni: String,
        skip_cert_verify: bool,
    },
}
use UpstreamKind as UK;
pub(super) type Spec = DnsServerSpec;
#[derive(Debug, Clone)]
pub struct DnsServerSpec {
    pub raw: String,
    pub kind: UpstreamKind,
    pub detour: Option<String>,
}
impl Spec {
    pub fn upstream_endpoint(&self) -> Option<(Network, &str, u16)> {
        match &self.kind {
            UK::System => None,
            UK::Udp(h, p)
            | UK::Doq {
                host: h, port: p, ..
            } => Some((Network::Udp, h, *p)),
            UK::Doh {
                host: h,
                port: p,
                force_h3,
                ..
            } => Some((
                if *force_h3 {
                    Network::Udp
                } else {
                    Network::Tcp
                },
                h,
                *p,
            )),
            UK::Tcp(h, p)
            | UK::Tls {
                host: h, port: p, ..
            } => Some((Network::Tcp, h, *p)),
        }
    }
    pub fn parse(raw: &str) -> Option<Self> {
        Self::parse_with_prefer_h3(raw, false)
    }
    pub fn parse_with_prefer_h3(raw: &str, default_prefer_h3: bool) -> Option<Self> {
        let t = raw.trim();
        if t.is_empty() {
            return None;
        }
        let (a, f) = t
            .split_once('#')
            .map_or((t, None), |(a, f)| (a.trim(), Some(f.trim())));
        let mut detour: Option<String> = None;
        let mut sni_override: Option<String> = None;
        let mut skip_cert_verify = false;
        let mut h3_override: Option<bool> = None;
        if let Some(frag) = f {
            for part in frag.split('&').map(str::trim).filter(|s| !s.is_empty()) {
                if let Some((k, v)) = part.split_once('=') {
                    let (kl, vt) = (k.trim().to_ascii_lowercase(), v.trim());
                    let vb = matches!(
                        vt.to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    );
                    match kl.as_str() {
                        "sni" | "servername" => {
                            let clean = strip_b(vt);
                            if !clean.is_empty() {
                                sni_override = Some(clean.into());
                            }
                        }
                        "skip-cert-verify" | "skip_cert_verify" | "insecure" => {
                            skip_cert_verify = vb;
                        }
                        "h3" | "http3" => {
                            h3_override = Some(vb);
                        }
                        _ => {}
                    }
                } else if detour.is_none() {
                    detour = Some(part.into());
                }
            }
        }
        let (sc, r) = a
            .split_once("://")
            .unwrap_or(if a.eq_ignore_ascii_case("system") {
                ("dhcp", "")
            } else {
                ("udp", a)
            });
        let sc_low = sc.to_ascii_lowercase();
        let kind = match sc_low.as_str() {
            "dhcp" => UK::System,
            "https" | "doh" | "h3" | "doh3" | "http3" => {
                let norm_url = if sc_low == "https" {
                    a.to_string()
                } else {
                    format!("https://{r}")
                };
                let u = url::Url::parse(&norm_url).ok()?;
                let mut path: String = match u.path() {
                    "" | "/" => "/dns-query",
                    p => p,
                }
                .into();
                if let Some(q) = u.query() {
                    path.push('?');
                    path.push_str(q);
                }
                let host: String = strip_b(u.host_str()?).into();
                let force_h3 = matches!(sc_low.as_str(), "h3" | "doh3" | "http3");
                let prefer_h3 = force_h3 || h3_override.unwrap_or(default_prefer_h3);
                UK::Doh {
                    url: norm_url,
                    sni: sni_override.unwrap_or_else(|| host.clone()),
                    host,
                    port: u.port().unwrap_or(443),
                    path,
                    skip_cert_verify,
                    prefer_h3,
                    force_h3,
                }
            }
            "tls" | "dot" => {
                let (h, p) = split_hp(r, 853)?;
                UK::Tls {
                    sni: sni_override.unwrap_or_else(|| h.clone()),
                    host: h,
                    port: p,
                    skip_cert_verify,
                }
            }
            "quic" | "doq" => {
                let (h, p) = split_hp(r, 853)?;
                UK::Doq {
                    sni: sni_override.unwrap_or_else(|| h.clone()),
                    host: h,
                    port: p,
                    skip_cert_verify,
                }
            }
            "tcp" => {
                let (h, p) = split_hp(r, 53)?;
                UK::Tcp(h, p)
            }
            "udp" => {
                let (h, p) = split_hp(r, 53)?;
                UK::Udp(h, p)
            }
            _ => return None,
        };
        Some(Self {
            raw: t.into(),
            kind,
            detour,
        })
    }
}
#[inline]
pub(super) fn strip_b(s: &str) -> &str {
    s.trim().trim_start_matches('[').trim_end_matches(']')
}
#[inline]
pub(super) fn norm_dom(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}
#[inline]
pub(super) fn ms_since(t: Instant) -> u64 {
    t.elapsed().as_millis() as u64
}
#[inline]
pub(super) fn auth_rc(rc: RC) -> bool {
    matches!(rc, NoError | NXDomain)
}
#[inline]
pub(super) fn strip_ci<'a>(s: &'a str, p: &str) -> Option<&'a str> {
    s.get(..p.len())
        .is_some_and(|x| x.eq_ignore_ascii_case(p))
        .then(|| s[p.len()..].trim())
}
pub(super) fn split_hp(raw: &str, def: u16) -> Option<(String, u16)> {
    let s = raw.trim().split('/').next().unwrap_or("").trim();
    if s.is_empty() {
        return None;
    }
    if let Some(r) = s.strip_prefix('[') {
        let i = r.find(']')?;
        let p = r[i + 1..]
            .strip_prefix(':')
            .and_then(|v| v.parse().ok())
            .unwrap_or(def);
        return Some((r[..i].into(), p));
    }
    Some(
        (if s.parse::<Ipv6Addr>().is_ok() {
            None
        } else {
            s.rsplit_once(':')
        })
        .and_then(|(h, p)| Some((h.into(), p.parse().ok()?)))
        .unwrap_or((s.into(), def)),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Sc {
    Std,
    Dir,
    Proxy,
    Boot(u8),
}
pub(super) type CnameVia = Option<(&'static str, String)>;
pub(super) type QOut = (Vec<IpAddr>, RC, Option<u32>, CnameVia);
pub(super) enum Mat {
    Geo(String, CachedGeoSiteBinding),
    Rule(String),
    Dom(String),
}
pub(super) struct Pol {
    pub(super) ms: Vec<Mat>,
    pub(super) servers: Vec<Spec>,
}
pub(super) enum Hv {
    Ips(Vec<IpAddr>),
    Alias(String),
}
#[derive(Default)]
#[doc(hidden)]
pub struct DnsConfigView {
    pub(crate) gen: u64,
    pub(crate) ipv6: bool,
    pub(crate) has_hosts: bool,
    pub(super) respect_rules: bool,
    pub(super) direct_follow: bool,
    pub(super) fb_geoip: bool,
    pub(super) exp_proxy_ns: bool,
    pub(super) hosts: HashMap<String, Hv>,
    pub(super) whosts: Vec<(String, Hv)>,
    pub(super) def_ns: Vec<Spec>,
    pub(super) proxy_ns: Vec<Spec>,
    pub(super) proxy_pol: Vec<Pol>,
    pub(super) direct_ns: Vec<Spec>,
    pub(super) ns: Vec<Spec>,
    pub(super) fb: Vec<Spec>,
    pub(super) pol: Vec<Pol>,
    pub(super) fb_code: String,
    pub(super) fb_geoip_priv: bool,
    pub(super) fb_geoip_bind: CachedGeoIpBinding,
    pub(super) fb_cidrs: Vec<IpNet>,
    pub(super) fb_doms: Vec<String>,
    pub(super) fakeip_state: arc_swap::ArcSwap<crate::dns::fakeip::FakeIpGenState>,
}
impl DnsConfigView {
    #[inline]
    pub(crate) fn is_fake_ip(&self, ip: IpAddr) -> bool {
        self.fakeip_state.load().is_fake_ip(ip)
    }
    #[inline]
    pub(crate) fn lookup_fake_ip(&self, ip: IpAddr) -> Option<String> {
        self.fakeip_state.load().lookup(ip)
    }
}
pub(super) type Cfg = DnsConfigView;
pub(super) fn is_wc(p: &str) -> bool {
    p.contains(['*', '?']) || p.starts_with("+.") || p.starts_with('.')
}
pub(super) fn wc_key(p: &str) -> (u8, Reverse<usize>, String) {
    let sub = p.starts_with("+.") || p.starts_with('.');
    let t = if p.contains("**") || (sub && p.contains(['*', '?'])) {
        2
    } else {
        sub as u8
    };
    (
        t,
        Reverse(p.chars().filter(|c| !matches!(c, '*' | '?' | '+')).count()),
        p.into(),
    )
}
pub(super) fn host_chain_norm<'a>(
    c: &'a Cfg,
    dom_norm: &str,
) -> (Option<String>, Option<&'a [IpAddr]>) {
    if dom_norm.is_empty() || !c.has_hosts {
        return (None, None);
    }
    let lookup = |key: &str| {
        c.hosts.get(key).or_else(|| {
            c.whosts
                .iter()
                .find(|(p, _)| wildcard_domain_match(p, key))
                .map(|(_, v)| v)
        })
    };
    let mut cur = match lookup(dom_norm) {
        Some(Hv::Ips(ips)) => return (None, Some(ips)),
        Some(Hv::Alias(n)) if n != dom_norm => n.clone(),
        _ => return (None, None),
    };
    let mut seen: Vec<String> = Vec::with_capacity(6);
    seen.push(dom_norm.into());
    for hops in 1..=6 {
        match lookup(&cur) {
            Some(Hv::Ips(ips)) => return (Some(cur), Some(ips)),
            Some(Hv::Alias(n)) if hops < 6 && n != &cur && !seen.contains(n) => {
                seen.push(cur);
                cur = n.clone();
            }
            _ => return (Some(cur), None),
        }
    }
    (Some(cur), None)
}
pub(super) fn build_cfg(
    cfg: &DnsConfig,
    raw_hosts: &HashMap<String, StringOrVec>,
    geo: &GeoDatabase,
    gen: u64,
) -> Arc<Cfg> {
    let (mut hosts, mut whosts) = (HashMap::new(), Vec::new());
    if cfg.use_hosts && cfg.use_system_hosts {
        #[cfg(windows)]
        let p = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| r"C:\Windows".into())
            .join(r"System32\drivers\etc\hosts");
        #[cfg(not(windows))]
        let p = PathBuf::from("/etc/hosts");
        for l in std::fs::read_to_string(&p).unwrap_or_default().lines() {
            let mut ps = l.split('#').next().unwrap_or("").split_whitespace();
            let Some(Ok(ip)) = ps.next().map(str::parse::<IpAddr>) else {
                continue;
            };
            for n in ps.map(norm_dom).filter(|n| !n.is_empty() && !is_wc(n)) {
                if let Hv::Ips(v) = hosts.entry(n).or_insert_with(|| Hv::Ips(vec![])) {
                    if !v.contains(&ip) {
                        v.push(ip);
                    }
                }
            }
        }
    }
    if cfg.use_hosts {
        for (k, v) in raw_hosts {
            let kn = norm_dom(k);
            if kn.is_empty() {
                continue;
            }
            let vs = v.as_vec();
            let ips: Vec<_> = vs.iter().filter_map(|s| s.trim().parse().ok()).collect();
            let (val, ov) = if !ips.is_empty() {
                (Hv::Ips(ips), true)
            } else if let Some(t) = vs
                .iter()
                .map(|s| norm_dom(s))
                .find(|t| !t.is_empty() && t != &kn && !t.contains(char::is_whitespace))
            {
                (Hv::Alias(t), false)
            } else {
                continue;
            };
            if is_wc(&kn) {
                whosts.push((kn, val));
            } else if ov {
                hosts.insert(kn, val);
            } else {
                hosts.entry(kn).or_insert(val);
            }
        }
    }
    whosts.sort_by_cached_key(|(k, v)| (wc_key(k), matches!(v, Hv::Alias(_))));
    let pref_h3 = cfg.prefer_h3;
    let pl = |l: &[String]| {
        l.iter()
            .filter_map(|s| Spec::parse_with_prefer_h3(s, pref_h3))
            .collect::<Vec<_>>()
    };
    let or_fb = |s: &[String], f: &[Spec]| {
        let l = pl(s);
        if l.is_empty() {
            f.to_vec()
        } else {
            l
        }
    };
    let def_ns = or_fb(
        &cfg.default_nameserver,
        &[
            Spec::parse("223.5.5.5").unwrap(),
            Spec::parse("119.29.29.29").unwrap(),
        ],
    );
    let (ns, exp, ff) = (
        or_fb(&cfg.nameserver, &def_ns),
        pl(&cfg.proxy_server_nameserver),
        &cfg.fallback_filter,
    );
    let pp = |raw: &HashMap<String, StringOrVec>| -> Vec<Pol> {
        let mut out: Vec<_> = raw
            .iter()
            .filter_map(|(k, v)| {
                let (servers, mut pref, mut ms) = (pl(&v.as_vec()), None, Vec::new());
                for p in k.trim().split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let (rs, r) = if let Some(r) = strip_ci(p, "rule-set:") {
                        (Some(true), r)
                    } else if let Some(r) = strip_ci(p, "geosite:") {
                        (Some(false), r)
                    } else if !is_wc(p) && pref.is_some() {
                        (pref, p)
                    } else {
                        (None, p)
                    };
                    pref = rs;
                    match rs {
                        Some(true) => {
                            if !r.is_empty() {
                                ms.push(Mat::Rule(r.into()));
                            }
                        }
                        Some(false) => {
                            if !r.is_empty() {
                                let g = r.to_ascii_lowercase();
                                let b = CachedGeoSiteBinding::new(g.contains('@'));
                                geo.bind_geosite_into(&g, &b);
                                ms.push(Mat::Geo(g, b));
                            }
                        }
                        None => {
                            let d = norm_dom(r);
                            if !d.is_empty() {
                                ms.push(Mat::Dom(d));
                            }
                        }
                    }
                }
                (!servers.is_empty() && !ms.is_empty()).then_some(Pol { ms, servers })
            })
            .collect();
        out.sort_by_key(|p| {
            (
                p.ms.iter()
                    .map(|m| match m {
                        Mat::Dom(d) => is_wc(d) as u8,
                        _ => 2,
                    })
                    .min()
                    .unwrap_or(2),
                Reverse(
                    p.ms.iter()
                        .map(|m| match m {
                            Mat::Dom(d) => d.len(),
                            Mat::Geo(s, _) => s.len() + 8,
                            Mat::Rule(s) => s.len() + 9,
                        })
                        .max()
                        .unwrap_or(0),
                ),
            )
        });
        out
    };
    let exp_proxy_ns = !exp.is_empty();
    let fb_code = if ff.geoip_code.is_empty() {
        "CN".into()
    } else {
        ff.geoip_code.clone()
    };
    let fb_geoip_priv = fb_code.eq_ignore_ascii_case("PRIVATE");
    let fb_geoip_bind = CachedGeoIpBinding::default();
    if ff.geoip && !fb_geoip_priv {
        geo.bind_geoip_into(&fb_code, &fb_geoip_bind);
    }
    let fake_on = cfg.enable && cfg.enhanced_mode.eq_ignore_ascii_case("fake-ip");
    let fake_v6 =
        (cfg.ipv6 && !cfg.fake_ip_range6.is_empty()).then_some(cfg.fake_ip_range6.as_str());
    let fakeip_state = arc_swap::ArcSwap::new(FakeIpPool::build_detached_state(
        fake_on,
        &cfg.fake_ip_range,
        fake_v6,
    ));
    let has_hosts = !hosts.is_empty() || !whosts.is_empty();
    Arc::new(Cfg {
        gen,
        ipv6: cfg.ipv6,
        has_hosts,
        respect_rules: cfg.respect_rules,
        fb_geoip: ff.geoip,
        direct_follow: cfg.direct_nameserver_follow_policy,
        exp_proxy_ns,
        hosts,
        whosts,
        proxy_ns: if exp_proxy_ns { exp } else { def_ns.clone() },
        direct_ns: or_fb(&cfg.direct_nameserver, &ns),
        def_ns,
        ns,
        fb: pl(&cfg.fallback),
        proxy_pol: pp(&cfg.proxy_server_nameserver_policy),
        pol: pp(&cfg.nameserver_policy),
        fb_code,
        fb_geoip_priv,
        fb_geoip_bind,
        fb_cidrs: ff
            .ipcidr
            .iter()
            .filter_map(|s| s.trim().parse().ok())
            .collect(),
        fb_doms: ff
            .domain
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect(),
        fakeip_state,
    })
}

pub(crate) fn count_dns_geodata_dependencies(cfg: &DnsConfig) -> (usize, bool, usize) {
    let count_policy = |raw: &HashMap<String, StringOrVec>| -> usize {
        let mut count = 0usize;
        for (k, v) in raw {
            let has_servers = v
                .as_vec()
                .iter()
                .any(|s| Spec::parse_with_prefer_h3(s, cfg.prefer_h3).is_some());
            if !has_servers {
                continue;
            }
            let mut pref = None;
            for p in k.trim().split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let (rs, r) = if let Some(r) = strip_ci(p, "rule-set:") {
                    (Some(true), r)
                } else if let Some(r) = strip_ci(p, "geosite:") {
                    (Some(false), r)
                } else if !is_wc(p) && pref.is_some() {
                    (pref, p)
                } else {
                    (None, p)
                };
                pref = rs;
                if rs == Some(false) && !r.is_empty() {
                    count += 1;
                }
            }
        }
        count
    };
    let nameserver_policy_geosite =
        count_policy(&cfg.nameserver_policy) + count_policy(&cfg.proxy_server_nameserver_policy);
    let fb_code = if cfg.fallback_filter.geoip_code.is_empty() {
        "CN"
    } else {
        cfg.fallback_filter.geoip_code.as_str()
    };
    let fallback_filter_geoip =
        cfg.fallback_filter.geoip && !fb_code.eq_ignore_ascii_case("PRIVATE");
    let fake_ip_filter_geosite = if cfg.enable && cfg.enhanced_mode.eq_ignore_ascii_case("fake-ip")
    {
        cfg.fake_ip_filter
            .iter()
            .map(|raw| {
                let t = raw.trim().trim_end_matches('.').to_ascii_lowercase();
                t.strip_prefix("geosite:").map_or(0, |s| {
                    s.split(',')
                        .map(str::trim)
                        .filter(|x| !x.is_empty())
                        .count()
                })
            })
            .sum()
    } else {
        0
    };
    (
        nameserver_policy_geosite,
        fallback_filter_geoip,
        fake_ip_filter_geosite,
    )
}
