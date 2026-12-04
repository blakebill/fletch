use parking_lot::Mutex;
use std::collections::HashMap;
use std::time::{Duration, Instant};

pub const DEFAULT_SOFT_FAIL_RATIO: f64 = 1.5;
pub const DEFAULT_SOFT_FAIL_FLOOR_MS: f64 = 80.0;
pub const DEFAULT_PENALTY_BASE: f64 = 1.0;
pub const DEFAULT_PENALTY_GROWTH: f64 = 2.0;
pub const DEFAULT_PENALTY_MAX: f64 = 64.0;
pub const DEFAULT_PENALTY_HALF_LIFE: Duration = Duration::from_secs(5 * 60);
pub const DEFAULT_HOST_STICKY_TTL: Duration = Duration::from_secs(10 * 60);
pub const DEFAULT_MAX_HOSTS: usize = 4096;
pub const DEFAULT_MAX_TARGETS: usize = 1024;
pub const DEFAULT_EXPLORATION_MS: f64 = 90.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SmartNetwork { Tcp, Udp }
impl SmartNetwork {
    pub fn as_str(&self) -> &'static str { match self { Self::Tcp => "tcp", Self::Udp => "udp" } }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome { Success, Failure, SoftFail }

#[derive(Debug, Clone, Default)]
pub struct MemberStats {
    pub tag: String, pub samples: i32, pub ewma_ms: f64, pub jitter_ms: f64,
    pub failure_rate: f64, pub consecutive_fails: i32, pub penalty: f64,
    pub last_success: Option<Instant>, pub last_failure: Option<Instant>,
    pub last_penalty_decay: Option<Instant>, pub success_since_fail: i32,
    pub weight: f64, pub alive: bool, pub url_test_latency_ms: u16, pub has_url_test_prior: bool,
    pub attempts: i32, pub first_byte_attempts: i32, pub first_byte_samples: i32,
    pub first_byte_ewma_ms: f64, pub first_byte_fail_rate: f64,
}
impl MemberStats {
    fn new(tag: String, weight: f64) -> Self { Self { tag, weight, alive: true, ..Self::default() } }
}

#[derive(Debug, Clone)]
pub struct SmartOptions {
    pub soft_fail_ratio: f64, pub soft_fail_floor_ms: f64, pub penalty_base: f64,
    pub penalty_growth: f64, pub penalty_max: f64, pub penalty_half_life: Duration,
    pub host_sticky_ttl: Duration, pub max_hosts: usize, pub max_targets: usize,
    pub exploration_ms: f64, pub rtt_weight: f64, pub first_byte_weight: f64, pub jitter_weight: f64,
}

impl Default for SmartOptions {
    fn default() -> Self {
        Self {
            soft_fail_ratio: DEFAULT_SOFT_FAIL_RATIO, soft_fail_floor_ms: DEFAULT_SOFT_FAIL_FLOOR_MS,
            penalty_base: DEFAULT_PENALTY_BASE, penalty_growth: DEFAULT_PENALTY_GROWTH,
            penalty_max: DEFAULT_PENALTY_MAX, penalty_half_life: DEFAULT_PENALTY_HALF_LIFE,
            host_sticky_ttl: DEFAULT_HOST_STICKY_TTL, max_hosts: DEFAULT_MAX_HOSTS,
            max_targets: DEFAULT_MAX_TARGETS, exploration_ms: DEFAULT_EXPLORATION_MS,
            rtt_weight: 0.45, first_byte_weight: 0.35, jitter_weight: 0.20,
        }
    }
}

impl SmartOptions {
    pub fn for_mode(mode: &str) -> Self {
        match mode.trim().to_ascii_lowercase().as_str() {
            "latency" => Self {
                soft_fail_ratio: 1.35, soft_fail_floor_ms: 60.0, penalty_half_life: Duration::from_secs(180),
                host_sticky_ttl: Duration::from_secs(240), exploration_ms: 120.0,
                rtt_weight: 0.55, first_byte_weight: 0.35, jitter_weight: 0.10, ..Self::default()
            },
            "stable" => Self {
                soft_fail_ratio: 1.80, soft_fail_floor_ms: 120.0, penalty_growth: 2.4,
                penalty_half_life: Duration::from_secs(600), host_sticky_ttl: Duration::from_secs(1800),
                exploration_ms: 45.0, rtt_weight: 0.35, first_byte_weight: 0.30, jitter_weight: 0.35, ..Self::default()
            },
            _ => Self::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Candidate { pub tag: String, pub score: f64 }
struct HostSticky { tag: String, updated_at: Instant }
struct TargetStats { updated_at: Instant, members: HashMap<String, MemberStats> }

struct EngineInner {
    opts: SmartOptions,
    members: HashMap<String, MemberStats>,
    udp_members: HashMap<String, MemberStats>,
    order: Vec<String>,
    hosts: HashMap<String, HostSticky>,
    targets: HashMap<String, TargetStats>,
    preferred: String,
}

pub struct SmartEngine { inner: Mutex<EngineInner> }

impl SmartEngine {
    pub fn new(tags: &[String], opts: SmartOptions) -> Self {
        let mut inner = EngineInner {
            opts, members: HashMap::with_capacity(tags.len()), udp_members: HashMap::with_capacity(tags.len()),
            order: Vec::with_capacity(tags.len()), hosts: HashMap::new(), targets: HashMap::new(), preferred: String::new(),
        };
        inner.sync_members(tags);
        Self { inner: Mutex::new(inner) }
    }
    pub fn sync_members(&self, tags: &[String]) { self.inner.lock().sync_members(tags); }
    pub fn preferred(&self) -> String { self.inner.lock().preferred.clone() }
    pub fn select_for(&self, host: &str, net: SmartNetwork) -> Vec<Candidate> { self.inner.lock().select_for(host, net, Instant::now()) }
    pub fn remember_host_for(&self, host: &str, net: SmartNetwork, tag: &str) { self.inner.lock().remember_host_for(host, net, tag, Instant::now()); }
    pub fn forget_host_for(&self, host: &str, net: SmartNetwork, tag: &str) { self.inner.lock().forget_host_for(host, net, tag); }

    pub fn set_url_test_prior(&self, tag: &str, latency_ms: u16) {
        let mut st = self.inner.lock();
        let st = &mut *st;
        for map in [&mut st.members, &mut st.udp_members] {
            if let Some(m) = map.get_mut(tag) { (m.url_test_latency_ms, m.has_url_test_prior) = (latency_ms, true); }
        }
    }
    pub fn set_preferred(&self, tag: &str) {
        let mut st = self.inner.lock();
        if tag.is_empty() || st.members.contains_key(tag) { st.preferred = tag.to_string(); }
    }
    pub fn soft_fail_threshold_ms(&self, tag: &str) -> f64 {
        let st = self.inner.lock();
        match st.members.get(tag) {
            Some(m) if m.samples >= 2 && m.ewma_ms > 0.0 && m.ewma_ms.is_finite() => {
                (m.ewma_ms * st.opts.soft_fail_ratio).max(m.ewma_ms + st.opts.soft_fail_floor_ms)
            }
            _ => 5000.0,
        }
    }
    pub fn record_for(&self, target: &str, net: SmartNetwork, tag: &str, outcome: Outcome, rtt_ms: f64) {
        let safe = if rtt_ms.is_finite() { rtt_ms.max(0.0) } else { 0.0 };
        self.inner.lock().update_stats(target, net, tag, Instant::now(), |m, now, opts| record_member(m, outcome, safe, now, opts));
    }
    pub fn record_first_byte_for(&self, target: &str, net: SmartNetwork, tag: &str, ok: bool, lat_ms: f64) {
        let safe = if lat_ms.is_finite() { lat_ms.max(0.0) } else { 0.0 };
        self.inner.lock().update_stats(target, net, tag, Instant::now(), |m, _, _| record_first_byte_member(m, ok, safe));
    }
    pub fn snapshot(&self, net: SmartNetwork) -> Vec<MemberStats> {
        let mut st = self.inner.lock();
        let now = Instant::now();
        let EngineInner { opts, members, udp_members, order, .. } = &mut *st;
        let map = match net { SmartNetwork::Tcp => members, SmartNetwork::Udp => udp_members };
        order.iter().filter_map(|t| { let m = map.get_mut(t)?; decay_penalty(m, now, opts); Some(m.clone()) }).collect()
    }
}

impl EngineInner {
    fn sync_members(&mut self, tags: &[String]) {
        let (mut next, mut next_u, mut order) = (
            HashMap::with_capacity(tags.len()), HashMap::with_capacity(tags.len()), Vec::with_capacity(tags.len()),
        );
        for tag in tags {
            if tag.is_empty() || next.contains_key(tag) { continue; }
            let m = self.members.remove(tag).unwrap_or_else(|| MemberStats::new(tag.clone(), 1.0));
            let mu = self.udp_members.remove(tag).unwrap_or_else(|| MemberStats::new(tag.clone(), 1.0));
            next.insert(tag.clone(), m);
            next_u.insert(tag.clone(), mu);
            order.push(tag.clone());
        }
        (self.members, self.udp_members, self.order) = (next, next_u, order);
        self.targets.retain(|_, ts| { ts.members.retain(|t, _| self.members.contains_key(t)); !ts.members.is_empty() });
        if !self.preferred.is_empty() && !self.members.contains_key(&self.preferred) { self.preferred.clear(); }
    }

    fn ensure_target(&mut self, target: &str, net: SmartNetwork, now: Instant) -> Option<String> {
        let key = target_key(target, net);
        if key.is_empty() { return None; }
        if let Some(ts) = self.targets.get_mut(&key) { ts.updated_at = now; return Some(key); }
        if self.targets.len() >= self.opts.max_targets {
            if let Some(old) = self.targets.iter().min_by_key(|(_, v)| v.updated_at).map(|(k, _)| k.clone()) {
                self.targets.remove(&old);
                self.hosts.remove(&old);
            }
        }
        self.targets.insert(key.clone(), TargetStats { updated_at: now, members: HashMap::new() });
        Some(key)
    }

    fn update_stats<F: Fn(&mut MemberStats, Instant, &SmartOptions)>(
        &mut self, target: &str, net: SmartNetwork, tag: &str, now: Instant, f: F,
    ) {
        let map = match net { SmartNetwork::Tcp => &mut self.members, SmartNetwork::Udp => &mut self.udp_members };
        let Some(m) = map.get_mut(tag) else { return };
        let weight = m.weight;
        f(m, now, &self.opts);
        if let Some(key) = self.ensure_target(target, net, now) {
            if let Some(ts) = self.targets.get_mut(&key) {
                let tm = ts.members.entry(tag.to_string()).or_insert_with(|| MemberStats::new(tag.to_string(), weight));
                f(tm, now, &self.opts);
            }
        }
    }

    fn remember_host_for(&mut self, host: &str, net: SmartNetwork, tag: &str, now: Instant) {
        let key = target_key(host, net);
        if key.is_empty() || tag.is_empty() { return; }
        if !self.hosts.contains_key(&key) && self.hosts.len() >= self.opts.max_hosts {
            if let Some(old) = self.hosts.iter().min_by_key(|(_, s)| s.updated_at).map(|(k, _)| k.clone()) {
                self.hosts.remove(&old);
            }
        }
        self.hosts.insert(key, HostSticky { tag: tag.to_string(), updated_at: now });
    }

    fn forget_host_for(&mut self, host: &str, net: SmartNetwork, tag: &str) {
        let key = target_key(host, net);
        if !key.is_empty() && self.hosts.get(&key).is_some_and(|st| st.tag == tag) { self.hosts.remove(&key); }
    }

    fn select_for(&mut self, host: &str, net: SmartNetwork, now: Instant) -> Vec<Candidate> {
        let key = target_key(host, net);
        let EngineInner { opts, members, udp_members, order, hosts, targets, preferred } = self;
        let map = match net { SmartNetwork::Tcp => members, SmartNetwork::Udp => udp_members };
        let mut tmap_opt = targets.get_mut(&key).map(|ts| { ts.updated_at = now; &mut ts.members });
        struct Row { idx: usize, score: f64, base: f64, attempts: i32 }
        let (mut rows, mut total_attempts) = (Vec::with_capacity(order.len()), 0i32);

        for (idx, tag) in order.iter().enumerate() {
            let Some(m) = map.get_mut(tag) else { continue };
            decay_penalty(m, now, opts);
            let mut score = base_cost(m, now, opts);
            let mut attempts = m.attempts + m.first_byte_attempts;
            if let Some(tmap) = tmap_opt.as_deref_mut() {
                attempts = tmap.get_mut(tag).map_or(0, |local| {
                    let la = local.attempts + local.first_byte_attempts;
                    if la > 0 {
                        decay_penalty(local, now, opts);
                        let conf = ((la as f64) / 8.0 * 0.75).min(0.75);
                        score = score * (1.0 - conf) + base_cost(local, now, opts) * conf;
                        la
                    } else { 0 }
                });
            }
            attempts = attempts.max(0);
            total_attempts = total_attempts.saturating_add(attempts);
            rows.push(Row { idx, score, base: score, attempts });
        }
        if rows.is_empty() { return Vec::new(); }
        let (log_tot, max_b) = (((total_attempts as f64) + 2.0).ln(), opts.exploration_ms * 2.0);
        for r in &mut rows { r.score -= (opts.exploration_ms * (log_tot / (r.attempts as f64 + 1.0)).sqrt()).min(max_b); }
        rows.sort_by(|a, b| a.score.total_cmp(&b.score));
        let limit = rows[0].base * 2.0 + 50.0;
        let promote = |rows: &mut Vec<Row>, want: &str| {
            if let Some(pos) = rows.iter().position(|r| order[r.idx] == want) {
                if pos > 0 && rows[pos].base <= limit { let it = rows.remove(pos); rows.insert(0, it); }
            }
        };
        if !key.is_empty() {
            if let Some(st) = hosts.get(&key) {
                if now.saturating_duration_since(st.updated_at) <= opts.host_sticky_ttl { promote(&mut rows, &st.tag); }
            }
        }
        if !preferred.is_empty() { promote(&mut rows, preferred); }
        rows.into_iter().map(|r| Candidate { tag: order[r.idx].clone(), score: r.score }).collect()
    }
}

fn target_key(target: &str, net: SmartNetwork) -> String {
    let trimmed = target.trim().trim_end_matches('.');
    if trimmed.is_empty() { return String::new(); }
    let ns = net.as_str();
    let mut out = String::with_capacity(ns.len() + 1 + trimmed.len());
    out.push_str(ns);
    out.push('\0');
    for ch in trimmed.chars() { out.push(ch.to_ascii_lowercase()); }
    out
}

fn decay_penalty(m: &mut MemberStats, now: Instant, opts: &SmartOptions) {
    if m.penalty <= 0.0 { m.last_penalty_decay = None; return; }
    let Some(since) = m.last_penalty_decay.or(m.last_failure) else { return };
    let el = now.saturating_duration_since(since);
    if el.is_zero() { return; }
    m.penalty *= 0.5_f64.powf(el.as_secs_f64() / opts.penalty_half_life.as_secs_f64().max(1.0));
    if m.penalty < 0.05 { (m.penalty, m.last_penalty_decay) = (0.0, None); } else { m.last_penalty_decay = Some(now); }
}

fn record_member(m: &mut MemberStats, outcome: Outcome, rtt_ms: f64, now: Instant, opts: &SmartOptions) {
    decay_penalty(m, now, opts);
    m.attempts = (m.attempts + 1).min(1_000_000);
    match outcome {
        Outcome::Success => {
            let rtt = rtt_ms.max(0.0);
            if m.samples == 0 { m.ewma_ms = rtt; } else {
                m.jitter_ms = m.jitter_ms * 0.7 + (rtt - m.ewma_ms).abs() * 0.3;
                m.ewma_ms = m.ewma_ms * 0.7 + rtt * 0.3;
            }
            m.samples = (m.samples + 1).min(1000);
            m.failure_rate *= 0.75;
            (m.consecutive_fails, m.last_success, m.alive) = (0, Some(now), true);
            m.success_since_fail += 1;
            m.penalty *= 0.25;
            if m.penalty < 0.05 { (m.penalty, m.last_penalty_decay) = (0.0, None); } else { m.last_penalty_decay = Some(now); }
        }
        Outcome::Failure | Outcome::SoftFail => {
            m.failure_rate = m.failure_rate * 0.75 + 0.25;
            m.consecutive_fails = (m.consecutive_fails + 1).min(16);
            (m.last_failure, m.last_penalty_decay, m.success_since_fail) = (Some(now), Some(now), 0);
            m.penalty = if m.penalty <= 0.0 { opts.penalty_base } else { (m.penalty * opts.penalty_growth).min(opts.penalty_max) };
            if outcome == Outcome::Failure { m.alive = m.consecutive_fails < 3; }
            if rtt_ms > 0.0 && m.samples > 0 { m.ewma_ms = m.ewma_ms * 0.9 + rtt_ms * 0.1; }
        }
    }
}

fn record_first_byte_member(m: &mut MemberStats, ok: bool, lat_ms: f64) {
    m.first_byte_attempts = (m.first_byte_attempts + 1).min(1_000_000);
    if !ok { m.first_byte_fail_rate += (1.0 - m.first_byte_fail_rate) * 0.25; return; }
    let lat = lat_ms.max(0.0);
    m.first_byte_ewma_ms = if m.first_byte_samples == 0 { lat } else { m.first_byte_ewma_ms * 0.7 + lat * 0.3 };
    m.first_byte_samples = (m.first_byte_samples + 1).min(1000);
    m.first_byte_fail_rate *= 0.75;
}

fn base_cost(m: &MemberStats, now: Instant, opts: &SmartOptions) -> f64 {
    let mut base = if m.samples > 0 { m.ewma_ms }
        else if m.has_url_test_prior { m.url_test_latency_ms as f64 }
        else { 800.0 + ((tag_jitter(&m.tag) % 200) as f64) };
    let fb = if m.first_byte_samples == 0 { base * 1.5 } else { m.first_byte_ewma_ms };
    base = base * opts.rtt_weight + fb * opts.first_byte_weight + m.jitter_ms * opts.jitter_weight
        + m.failure_rate * 600.0 + m.first_byte_fail_rate * 500.0
        + (m.consecutive_fails as f64) * 180.0 + m.penalty * 100.0;
    if !m.alive { base += 2000.0; }
    if m.weight > 0.0 { base *= m.weight; }
    if let Some(last_ok) = m.last_success {
        let stale = now.saturating_duration_since(last_ok);
        if stale > Duration::from_secs(180) { base += ((stale.as_secs() / 60) as f64) * 5.0; }
    }
    if base.is_finite() { base } else { 1e9 }
}

fn tag_jitter(tag: &str) -> u32 {
    tag.as_bytes().iter().fold(0x811c_9dc5u32, |h, &b| (h ^ b as u32).wrapping_mul(0x0100_0193))
}
