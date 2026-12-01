use crate::geodata::GeoDatabase;
use ipnet::{Ipv4Net, Ipv6Net};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FakeIpFilterMode {
    Blacklist,
    Whitelist,
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct PersistedFakeIp {
    v4: Vec<(String, Ipv4Addr)>,
    v6: Vec<(String, Ipv6Addr)>,
}

pub struct FakeIpPool {
    enabled: bool,
    v4_net: Ipv4Net,
    v6_net: Option<Ipv6Net>,
    filter_mode: FakeIpFilterMode,
    filter_patterns: Vec<String>,
    geo: Arc<GeoDatabase>,
    state: RwLock<FakeIpState>,
    store_path: Option<PathBuf>,
}

struct FakeIpState {
    v4_cursor: u32,
    v4_min: u32,
    v4_max: u32,
    v6_cursor: u128,
    v6_min: u128,
    v6_max: u128,
    host_to_v4: HashMap<String, Ipv4Addr>,
    v4_to_host: HashMap<Ipv4Addr, String>,
    host_to_v6: HashMap<String, Ipv6Addr>,
    v6_to_host: HashMap<Ipv6Addr, String>,
}

impl FakeIpPool {
    pub fn new(
        enabled: bool,
        v4_cidr: &str,
        v6_cidr: Option<&str>,
        filter_mode: &str,
        filter_patterns: Vec<String>,
        geo: Arc<GeoDatabase>,
        store_path: Option<PathBuf>,
    ) -> Self {
        let v4_net: Ipv4Net = v4_cidr
            .trim()
            .parse()
            .unwrap_or_else(|_| "198.18.0.1/16".parse().unwrap());
        let v4_base = u32::from(v4_net.network());
        let v4_bcast = u32::from(v4_net.broadcast());
        // Skip .0 (network), .1 (TUN gateway), .2 (DNS hijack / NAT peer), and .3 (default /30 broadcast)
        // so 198.18.0.3 is never allocated and rejected by Windows tcpip.sys as a subnet broadcast.
        let v4_min = v4_base.saturating_add(4).min(v4_bcast.saturating_sub(1));
        let v4_max = v4_bcast.saturating_sub(1).max(v4_min);

        let v6_net: Option<Ipv6Net> = v6_cidr.and_then(|s| s.trim().parse().ok());
        let (v6_min, v6_max) = if let Some(n6) = v6_net {
            let b = u128::from(n6.network());
            let bcast = u128::from(n6.broadcast());
            let top = b.saturating_add(65535).min(bcast);
            let min = b.saturating_add(4).min(top);
            (min, top)
        } else {
            (0, 0)
        };

        let mode = if filter_mode.eq_ignore_ascii_case("whitelist") {
            FakeIpFilterMode::Whitelist
        } else {
            FakeIpFilterMode::Blacklist
        };

        let mut state = FakeIpState {
            v4_cursor: v4_min,
            v4_min,
            v4_max,
            v6_cursor: v6_min,
            v6_min,
            v6_max,
            host_to_v4: HashMap::new(),
            v4_to_host: HashMap::new(),
            host_to_v6: HashMap::new(),
            v6_to_host: HashMap::new(),
        };

        if enabled {
            if let Some(ref path) = store_path {
                if let Ok(raw) = std::fs::read_to_string(path) {
                    if let Ok(saved) = serde_json::from_str::<PersistedFakeIp>(&raw) {
                        for (h, ip) in saved.v4 {
                            if v4_net.contains(&ip) && u32::from(ip) >= v4_min && u32::from(ip) <= v4_max {
                                state.host_to_v4.insert(h.clone(), ip);
                                state.v4_to_host.insert(ip, h);
                                state.v4_cursor = state.v4_cursor.max(u32::from(ip).saturating_add(1));
                            }
                        }
                        if let Some(n6) = v6_net {
                            for (h, ip) in saved.v6 {
                                let v = u128::from(ip);
                                if n6.contains(&ip) && v >= v6_min && v <= v6_max {
                                    state.host_to_v6.insert(h.clone(), ip);
                                    state.v6_to_host.insert(ip, h);
                                    state.v6_cursor = state.v6_cursor.max(v.saturating_add(1));
                                }
                            }
                        }
                    }
                }
            }
        }

        Self {
            enabled,
            v4_net,
            v6_net,
            filter_mode: mode,
            filter_patterns: filter_patterns
                .into_iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            geo,
            state: RwLock::new(state),
            store_path,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn len(&self) -> usize {
        let st = self.state.read();
        st.host_to_v4.len() + st.host_to_v6.len()
    }

    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        if !self.enabled {
            return false;
        }
        match ip {
            IpAddr::V4(v4) => self.v4_net.contains(&v4),
            IpAddr::V6(v6) => self.v6_net.map(|n| n.contains(&v6)).unwrap_or(false),
        }
    }

    pub fn should_fake(&self, domain: &str) -> bool {
        if !self.enabled {
            return false;
        }
        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if d.is_empty() || d.parse::<IpAddr>().is_ok() {
            return false;
        }
        let matched = self.matches_filter(&d);
        match self.filter_mode {
            FakeIpFilterMode::Blacklist => !matched,
            FakeIpFilterMode::Whitelist => matched,
        }
    }

    fn matches_filter(&self, domain: &str) -> bool {
        for pat in &self.filter_patterns {
            if let Some(gs) = pat.strip_prefix("geosite:") {
                for part in gs.split(',') {
                    if self.geo.match_geosite(part.trim(), domain) {
                        return true;
                    }
                }
                continue;
            }
            if pat.starts_with("rule-set:") {
                continue;
            }
            if wildcard_domain_match(pat, domain) {
                return true;
            }
        }
        false
    }

    pub fn allocate_v4(&self, domain: &str) -> Ipv4Addr {
        let host = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut st = self.state.write();
        if let Some(&existing) = st.host_to_v4.get(&host) {
            return existing;
        }
        if st.v4_cursor > st.v4_max || st.v4_cursor < st.v4_min {
            st.v4_cursor = st.v4_min;
        }
        let ip = Ipv4Addr::from(st.v4_cursor);
        st.v4_cursor = if st.v4_cursor >= st.v4_max {
            st.v4_min
        } else {
            st.v4_cursor + 1
        };
        if let Some(old_host) = st.v4_to_host.insert(ip, host.clone()) {
            st.host_to_v4.remove(&old_host);
        }
        st.host_to_v4.insert(host, ip);
        ip
    }

    pub fn allocate_v6(&self, domain: &str) -> Option<Ipv6Addr> {
        let _ = self.v6_net?;
        let host = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut st = self.state.write();
        if let Some(&existing) = st.host_to_v6.get(&host) {
            return Some(existing);
        }
        if st.v6_cursor > st.v6_max || st.v6_cursor < st.v6_min {
            st.v6_cursor = st.v6_min;
        }
        let ip = Ipv6Addr::from(st.v6_cursor);
        st.v6_cursor = if st.v6_cursor >= st.v6_max {
            st.v6_min
        } else {
            st.v6_cursor + 1
        };
        if let Some(old_host) = st.v6_to_host.insert(ip, host.clone()) {
            st.host_to_v6.remove(&old_host);
        }
        st.host_to_v6.insert(host, ip);
        Some(ip)
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        if !self.enabled {
            return None;
        }
        let st = self.state.read();
        match ip {
            IpAddr::V4(v4) => st.v4_to_host.get(&v4).cloned(),
            IpAddr::V6(v6) => st.v6_to_host.get(&v6).cloned(),
        }
    }

    pub fn flush(&self) {
        let mut st = self.state.write();
        st.host_to_v4.clear();
        st.v4_to_host.clear();
        st.host_to_v6.clear();
        st.v6_to_host.clear();
        st.v4_cursor = st.v4_min;
        st.v6_cursor = st.v6_min;
        if let Some(ref path) = self.store_path {
            let _ = std::fs::remove_file(path);
        }
    }

    pub fn persist(&self) {
        if !self.enabled {
            return;
        }
        let Some(ref path) = self.store_path else {
            return;
        };
        let doc = {
            let st = self.state.read();
            PersistedFakeIp {
                v4: st.host_to_v4.iter().map(|(k, &v)| (k.clone(), v)).collect(),
                v6: st.host_to_v6.iter().map(|(k, &v)| (k.clone(), v)).collect(),
            }
        };
        if let Ok(json) = serde_json::to_string(&doc) {
            let _ = write_file_atomic(path, json.as_bytes());
        }
    }
}

fn write_file_atomic(path: &Path, content: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, content)?;
    let _ = std::fs::rename(&tmp, path);
    Ok(())
}

/// Supports standard rule domain wildcards:
/// `+.example.com` (apex + any subdomain), `.example.com` (any subdomain),
/// `**.example.com` (one or more subdomain labels), `*.example.com` (single label),
/// partial-label `*` (`time*.com`, `ad-*.example.com`), `?` (single non-dot char), and exact match.
pub fn wildcard_domain_match(pattern: &str, domain: &str) -> bool {
    let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if p.is_empty() || d.is_empty() {
        return false;
    }
    if let Some(root) = p.strip_prefix("+.") {
        return d == root || d.ends_with(&format!(".{root}"));
    }
    if let Some(root) = p.strip_prefix('.') {
        return d.ends_with(&format!(".{root}"));
    }
    if !p.contains('*') && !p.contains('?') {
        return p == d;
    }
    let p_labels: Vec<&str> = p.split('.').collect();
    let d_labels: Vec<&str> = d.split('.').collect();
    labels_wildcard_match(&p_labels, &d_labels)
}

fn labels_wildcard_match(p: &[&str], d: &[&str]) -> bool {
    let pn = p.len();
    let dn = d.len();
    if pn == 0 || dn == 0 {
        return pn == dn;
    }
    // Dynamic programming over label slices: `**` matches 1+ labels; other labels use intra-label glob.
    let mut prev = vec![false; dn + 1];
    prev[0] = true;
    for &pl in p {
        let mut curr = vec![false; dn + 1];
        if pl == "**" {
            let mut seen_prev = false;
            for j in 1..=dn {
                if prev[j - 1] {
                    seen_prev = true;
                }
                curr[j] = seen_prev;
            }
        } else {
            let pb = pl.as_bytes();
            for j in 1..=dn {
                if prev[j - 1] && label_glob_match(pb, d[j - 1].as_bytes()) {
                    curr[j] = true;
                }
            }
        }
        prev = curr;
    }
    prev[dn]
}

fn label_glob_match(pat: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < text.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}
