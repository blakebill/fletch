use crate::common::{write_bytes_atomic, Metadata, Network, TargetAddr};
use crate::geodata::GeoDatabase;
use crate::rules::RuleSetLookup;
use ipnet::{Ipv4Net, Ipv6Net};
use lru::LruCache;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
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
    #[serde(default)]
    v4_cursor: Option<Ipv4Addr>,
    #[serde(default)]
    v6_cursor: Option<Ipv6Addr>,
}

pub struct FakeIpPool {
    enabled: bool,
    v4_net: Ipv4Net,
    v6_net: Option<Ipv6Net>,
    filter_mode: FakeIpFilterMode,
    filter_patterns: Vec<String>,
    geo: Arc<GeoDatabase>,
    rule_sets: RwLock<Option<Arc<dyn RuleSetLookup>>>,
    state: Mutex<FakeIpState>,
    store_path: Option<PathBuf>,
}

struct FakeIpState {
    v4_cursor: u32,
    v4_min: u32,
    v4_max: u32,
    v4_cap: usize,
    v6_cursor: u128,
    v6_min: u128,
    v6_max: u128,
    v6_cap: usize,
    host_to_v4: HashMap<String, Ipv4Addr>,
    v4_to_host: HashMap<Ipv4Addr, String>,
    v4_lru: LruCache<Ipv4Addr, ()>,
    host_to_v6: HashMap<String, Ipv6Addr>,
    v6_to_host: HashMap<Ipv6Addr, String>,
    v6_lru: LruCache<Ipv6Addr, ()>,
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
        let (v4_min, v4_max) = {
            let prefix = v4_net.prefix_len();
            let base = u32::from(v4_net.network());
            let bcast = u32::from(v4_net.broadcast());
            if prefix >= 31 {
                (base, bcast)
            } else if prefix == 30 {
                (base.saturating_add(1), bcast.saturating_sub(1))
            } else if prefix == 29 {
                (base.saturating_add(2), bcast.saturating_sub(1))
            } else {
                // Skip .0 (network), .1 (TUN gateway), .2 (DNS hijack / NAT peer), and .3 (default /30 broadcast)
                // so 198.18.0.3 is never allocated and rejected by Windows tcpip.sys as a subnet broadcast.
                let max = bcast.saturating_sub(1);
                let min = base.saturating_add(4).min(max);
                (min, max)
            }
        };
        let v4_cap = ((v4_max - v4_min) as usize).saturating_add(1).max(1);

        let v6_net: Option<Ipv6Net> = v6_cidr.and_then(|s| s.trim().parse().ok());
        let (v6_min, v6_max, v6_cap) = if let Some(n6) = v6_net {
            let prefix = n6.prefix_len();
            let b = u128::from(n6.network());
            let bcast = u128::from(n6.broadcast());
            let (min, max) = if prefix >= 127 {
                (b, bcast)
            } else if prefix == 126 {
                (b.saturating_add(1), bcast.saturating_sub(1))
            } else {
                let top = b.saturating_add(1_048_575).min(bcast);
                let min = b.saturating_add(4).min(top);
                (min, top)
            };
            let cap = ((max - min) as usize).saturating_add(1).max(1);
            (min, max, cap)
        } else {
            (0, 0, 1)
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
            v4_cap,
            v6_cursor: v6_min,
            v6_min,
            v6_max,
            v6_cap,
            host_to_v4: HashMap::new(),
            v4_to_host: HashMap::new(),
            v4_lru: LruCache::unbounded(),
            host_to_v6: HashMap::new(),
            v6_to_host: HashMap::new(),
            v6_lru: LruCache::unbounded(),
        };

        if enabled {
            if let Some(ref path) = store_path {
                if let Ok(raw) = std::fs::read_to_string(path) {
                    if let Ok(saved) = serde_json::from_str::<PersistedFakeIp>(&raw) {
                        for (raw_h, ip) in saved.v4 {
                            let h = raw_h.trim().trim_end_matches('.').to_ascii_lowercase();
                            if h.is_empty() {
                                continue;
                            }
                            let v = u32::from(ip);
                            if v4_net.contains(&ip) && v >= v4_min && v <= v4_max {
                                if let Some(prev_ip) = state.host_to_v4.insert(h.clone(), ip) {
                                    if prev_ip != ip {
                                        state.v4_to_host.remove(&prev_ip);
                                        state.v4_lru.pop(&prev_ip);
                                    }
                                }
                                if let Some(prev_host) = state.v4_to_host.insert(ip, h.clone()) {
                                    if prev_host != h
                                        && state.host_to_v4.get(&prev_host) == Some(&ip)
                                    {
                                        state.host_to_v4.remove(&prev_host);
                                    }
                                }
                                state.v4_lru.put(ip, ());
                                let next_cur = if v >= v4_max { v4_min } else { v + 1 };
                                state.v4_cursor = state.v4_cursor.max(next_cur);
                            }
                        }
                        if let Some(saved_cur) = saved.v4_cursor.map(u32::from) {
                            if saved_cur >= v4_min && saved_cur <= v4_max {
                                state.v4_cursor = saved_cur;
                            }
                        }
                        if let Some(n6) = v6_net {
                            for (raw_h, ip) in saved.v6 {
                                let h = raw_h.trim().trim_end_matches('.').to_ascii_lowercase();
                                if h.is_empty() {
                                    continue;
                                }
                                let v = u128::from(ip);
                                if n6.contains(&ip) && v >= v6_min && v <= v6_max {
                                    if let Some(prev_ip) = state.host_to_v6.insert(h.clone(), ip) {
                                        if prev_ip != ip {
                                            state.v6_to_host.remove(&prev_ip);
                                            state.v6_lru.pop(&prev_ip);
                                        }
                                    }
                                    if let Some(prev_host) = state.v6_to_host.insert(ip, h.clone()) {
                                        if prev_host != h
                                            && state.host_to_v6.get(&prev_host) == Some(&ip)
                                        {
                                            state.host_to_v6.remove(&prev_host);
                                        }
                                    }
                                    state.v6_lru.put(ip, ());
                                    let next_cur = if v >= v6_max { v6_min } else { v + 1 };
                                    state.v6_cursor = state.v6_cursor.max(next_cur);
                                }
                            }
                            if let Some(saved_cur6) = saved.v6_cursor.map(u128::from) {
                                if saved_cur6 >= v6_min && saved_cur6 <= v6_max {
                                    state.v6_cursor = saved_cur6;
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
            rule_sets: RwLock::new(None),
            state: Mutex::new(state),
            store_path,
        }
    }

    pub fn set_rule_sets(&self, rule_sets: Option<Arc<dyn RuleSetLookup>>) {
        *self.rule_sets.write() = rule_sets;
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn len(&self) -> usize {
        let st = self.state.lock();
        st.host_to_v4.len() + st.host_to_v6.len()
    }

    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        if !self.enabled {
            return false;
        }
        match ip {
            IpAddr::V4(v4) => self.v4_net.contains(&v4),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return self.v4_net.contains(&v4);
                }
                self.v6_net.map(|n| n.contains(&v6)).unwrap_or(false)
            }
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
            if let Some(rs) = pat.strip_prefix("rule-set:") {
                if let Some(lookup) = self.rule_sets.read().as_ref() {
                    let meta = Metadata::from_target(
                        Network::Tcp,
                        "FakeIP",
                        None,
                        TargetAddr::Domain(domain.to_string(), 0),
                    );
                    for part in rs.split(',') {
                        let name = part.trim();
                        if !name.is_empty() && lookup.matches_rule_set_pre_dns(name, &meta) == Some(true) {
                            return true;
                        }
                    }
                }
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
        let mut st = self.state.lock();
        if let Some(&existing) = st.host_to_v4.get(&host) {
            st.v4_lru.promote(&existing);
            return existing;
        }
        let ip = if st.v4_to_host.len() >= st.v4_cap {
            if let Some((lru_ip, ())) = st.v4_lru.pop_lru() {
                if let Some(old_host) = st.v4_to_host.remove(&lru_ip) {
                    st.host_to_v4.remove(&old_host);
                }
                lru_ip
            } else {
                Ipv4Addr::from(st.v4_min)
            }
        } else {
            if st.v4_cursor > st.v4_max || st.v4_cursor < st.v4_min {
                st.v4_cursor = st.v4_min;
            }
            let mut chosen = Ipv4Addr::from(st.v4_cursor);
            for _ in 0..st.v4_cap {
                let candidate = Ipv4Addr::from(st.v4_cursor);
                st.v4_cursor = if st.v4_cursor >= st.v4_max {
                    st.v4_min
                } else {
                    st.v4_cursor + 1
                };
                if !st.v4_to_host.contains_key(&candidate) {
                    chosen = candidate;
                    break;
                }
            }
            if let Some(old_host) = st.v4_to_host.remove(&chosen) {
                st.host_to_v4.remove(&old_host);
            }
            chosen
        };
        st.v4_to_host.insert(ip, host.clone());
        st.host_to_v4.insert(host, ip);
        st.v4_lru.put(ip, ());
        ip
    }

    pub fn allocate_v6(&self, domain: &str) -> Option<Ipv6Addr> {
        let _ = self.v6_net?;
        let host = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut st = self.state.lock();
        if let Some(&existing) = st.host_to_v6.get(&host) {
            st.v6_lru.promote(&existing);
            return Some(existing);
        }
        let ip = if st.v6_to_host.len() >= st.v6_cap {
            if let Some((lru_ip, ())) = st.v6_lru.pop_lru() {
                if let Some(old_host) = st.v6_to_host.remove(&lru_ip) {
                    st.host_to_v6.remove(&old_host);
                }
                lru_ip
            } else {
                Ipv6Addr::from(st.v6_min)
            }
        } else {
            if st.v6_cursor > st.v6_max || st.v6_cursor < st.v6_min {
                st.v6_cursor = st.v6_min;
            }
            let mut chosen = Ipv6Addr::from(st.v6_cursor);
            for _ in 0..st.v6_cap {
                let candidate = Ipv6Addr::from(st.v6_cursor);
                st.v6_cursor = if st.v6_cursor >= st.v6_max {
                    st.v6_min
                } else {
                    st.v6_cursor + 1
                };
                if !st.v6_to_host.contains_key(&candidate) {
                    chosen = candidate;
                    break;
                }
            }
            if let Some(old_host) = st.v6_to_host.remove(&chosen) {
                st.host_to_v6.remove(&old_host);
            }
            chosen
        };
        st.v6_to_host.insert(ip, host.clone());
        st.host_to_v6.insert(host, ip);
        st.v6_lru.put(ip, ());
        Some(ip)
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        if !self.enabled {
            return None;
        }
        let mut st = self.state.lock();
        match ip {
            IpAddr::V4(v4) => {
                let host = st.v4_to_host.get(&v4).cloned();
                if host.is_some() {
                    st.v4_lru.promote(&v4);
                }
                host
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    let host = st.v4_to_host.get(&v4).cloned();
                    if host.is_some() {
                        st.v4_lru.promote(&v4);
                    }
                    return host;
                }
                let host = st.v6_to_host.get(&v6).cloned();
                if host.is_some() {
                    st.v6_lru.promote(&v6);
                }
                host
            }
        }
    }

    pub fn flush(&self) {
        let mut st = self.state.lock();
        st.host_to_v4.clear();
        st.v4_to_host.clear();
        st.v4_lru.clear();
        st.host_to_v6.clear();
        st.v6_to_host.clear();
        st.v6_lru.clear();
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
            let st = self.state.lock();
            // Serialize in LRU -> MRU order so reload restores exact recency ordering
            let v4: Vec<(String, Ipv4Addr)> = st
                .v4_lru
                .iter()
                .rev()
                .filter_map(|(ip, _)| st.v4_to_host.get(ip).map(|h| (h.clone(), *ip)))
                .collect();
            let v6: Vec<(String, Ipv6Addr)> = st
                .v6_lru
                .iter()
                .rev()
                .filter_map(|(ip, _)| st.v6_to_host.get(ip).map(|h| (h.clone(), *ip)))
                .collect();
            PersistedFakeIp {
                v4,
                v6,
                v4_cursor: Some(Ipv4Addr::from(st.v4_cursor)),
                v6_cursor: Some(Ipv6Addr::from(st.v6_cursor)),
            }
        };
        if let Ok(json) = serde_json::to_string(&doc) {
            let _ = write_bytes_atomic(path, json.as_bytes());
        }
    }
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
        if root.is_empty() {
            return false;
        }
        if !root.contains('*') && !root.contains('?') {
            return d == root || d.ends_with(&format!(".{root}"));
        }
        let d_labels: Vec<&str> = d.split('.').collect();
        let r_labels: Vec<&str> = root.split('.').collect();
        if labels_wildcard_match(&r_labels, &d_labels) {
            return true;
        }
        let mut sub_labels = Vec::with_capacity(r_labels.len() + 1);
        sub_labels.push("**");
        sub_labels.extend(r_labels);
        return labels_wildcard_match(&sub_labels, &d_labels);
    }
    if let Some(root) = p.strip_prefix('.') {
        if root.is_empty() {
            return false;
        }
        if !root.contains('*') && !root.contains('?') {
            return d.ends_with(&format!(".{root}"));
        }
        let d_labels: Vec<&str> = d.split('.').collect();
        let r_labels: Vec<&str> = root.split('.').collect();
        let mut sub_labels = Vec::with_capacity(r_labels.len() + 1);
        sub_labels.push("**");
        sub_labels.extend(r_labels);
        return labels_wildcard_match(&sub_labels, &d_labels);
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
