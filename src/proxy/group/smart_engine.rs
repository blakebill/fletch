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
pub enum SmartNetwork {
    Tcp,
    Udp,
}

impl SmartNetwork {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Failure,
    SoftFail,
}

#[derive(Debug, Clone)]
pub struct MemberStats {
    pub tag: String,
    pub samples: i32,
    pub ewma_ms: f64,
    pub jitter_ms: f64,
    pub failure_rate: f64,
    pub consecutive_fails: i32,
    pub penalty: f64,
    pub last_success: Option<Instant>,
    pub last_failure: Option<Instant>,
    pub last_penalty_decay: Option<Instant>,
    pub success_since_fail: i32,
    pub weight: f64,
    pub alive: bool,
    pub url_test_latency_ms: u16,
    pub has_url_test_prior: bool,
    pub attempts: i32,
    pub first_byte_attempts: i32,
    pub first_byte_samples: i32,
    pub first_byte_ewma_ms: f64,
    pub first_byte_fail_rate: f64,
}

impl MemberStats {
    fn new(tag: String, weight: f64) -> Self {
        Self {
            tag,
            samples: 0,
            ewma_ms: 0.0,
            jitter_ms: 0.0,
            failure_rate: 0.0,
            consecutive_fails: 0,
            penalty: 0.0,
            last_success: None,
            last_failure: None,
            last_penalty_decay: None,
            success_since_fail: 0,
            weight,
            alive: true,
            url_test_latency_ms: 0,
            has_url_test_prior: false,
            attempts: 0,
            first_byte_attempts: 0,
            first_byte_samples: 0,
            first_byte_ewma_ms: 0.0,
            first_byte_fail_rate: 0.0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SmartOptions {
    pub soft_fail_ratio: f64,
    pub soft_fail_floor_ms: f64,
    pub penalty_base: f64,
    pub penalty_growth: f64,
    pub penalty_max: f64,
    pub penalty_half_life: Duration,
    pub host_sticky_ttl: Duration,
    pub max_hosts: usize,
    pub max_targets: usize,
    pub exploration_ms: f64,
    pub rtt_weight: f64,
    pub first_byte_weight: f64,
    pub jitter_weight: f64,
}

impl Default for SmartOptions {
    fn default() -> Self {
        Self {
            soft_fail_ratio: DEFAULT_SOFT_FAIL_RATIO,
            soft_fail_floor_ms: DEFAULT_SOFT_FAIL_FLOOR_MS,
            penalty_base: DEFAULT_PENALTY_BASE,
            penalty_growth: DEFAULT_PENALTY_GROWTH,
            penalty_max: DEFAULT_PENALTY_MAX,
            penalty_half_life: DEFAULT_PENALTY_HALF_LIFE,
            host_sticky_ttl: DEFAULT_HOST_STICKY_TTL,
            max_hosts: DEFAULT_MAX_HOSTS,
            max_targets: DEFAULT_MAX_TARGETS,
            exploration_ms: DEFAULT_EXPLORATION_MS,
            rtt_weight: 0.45,
            first_byte_weight: 0.35,
            jitter_weight: 0.20,
        }
    }
}

impl SmartOptions {
    pub fn for_mode(mode: &str) -> Self {
        match mode.trim().to_ascii_lowercase().as_str() {
            "latency" => Self {
                soft_fail_ratio: 1.35,
                soft_fail_floor_ms: 60.0,
                penalty_half_life: Duration::from_secs(3 * 60),
                host_sticky_ttl: Duration::from_secs(4 * 60),
                exploration_ms: 120.0,
                rtt_weight: 0.55,
                first_byte_weight: 0.35,
                jitter_weight: 0.10,
                ..Self::default()
            },
            "stable" => Self {
                soft_fail_ratio: 1.80,
                soft_fail_floor_ms: 120.0,
                penalty_growth: 2.4,
                penalty_half_life: Duration::from_secs(10 * 60),
                host_sticky_ttl: Duration::from_secs(30 * 60),
                exploration_ms: 45.0,
                rtt_weight: 0.35,
                first_byte_weight: 0.30,
                jitter_weight: 0.35,
                ..Self::default()
            },
            _ => Self::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Candidate {
    pub tag: String,
    pub score: f64,
}

struct HostSticky {
    tag: String,
    updated_at: Instant,
}

struct TargetStats {
    updated_at: Instant,
    members: HashMap<String, MemberStats>,
}

struct EngineInner {
    opts: SmartOptions,
    members: HashMap<String, MemberStats>,
    udp_members: HashMap<String, MemberStats>,
    order: Vec<String>,
    hosts: HashMap<String, HostSticky>,
    targets: HashMap<String, TargetStats>,
    preferred: String,
}

pub struct SmartEngine {
    inner: Mutex<EngineInner>,
}

impl SmartEngine {
    pub fn new(tags: &[String], opts: SmartOptions) -> Self {
        let mut inner = EngineInner {
            opts,
            members: HashMap::with_capacity(tags.len()),
            udp_members: HashMap::with_capacity(tags.len()),
            order: Vec::with_capacity(tags.len()),
            hosts: HashMap::new(),
            targets: HashMap::new(),
            preferred: String::new(),
        };
        inner.sync_members(tags);
        Self {
            inner: Mutex::new(inner),
        }
    }

    pub fn sync_members(&self, tags: &[String]) {
        self.inner.lock().sync_members(tags);
    }

    pub fn set_url_test_prior(&self, tag: &str, latency_ms: u16) {
        let mut st = self.inner.lock();
        if let Some(m) = st.members.get_mut(tag) {
            m.url_test_latency_ms = latency_ms;
            m.has_url_test_prior = true;
        }
        if let Some(m) = st.udp_members.get_mut(tag) {
            m.url_test_latency_ms = latency_ms;
            m.has_url_test_prior = true;
        }
    }

    pub fn set_preferred(&self, tag: &str) {
        let mut st = self.inner.lock();
        if !tag.is_empty() && !st.members.contains_key(tag) {
            return;
        }
        st.preferred = tag.to_string();
    }

    pub fn preferred(&self) -> String {
        self.inner.lock().preferred.clone()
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

    pub fn record_for(&self, target: &str, network: SmartNetwork, tag: &str, outcome: Outcome, rtt_ms: f64) {
        let safe_rtt = if rtt_ms.is_finite() { rtt_ms.max(0.0) } else { 0.0 };
        self.inner
            .lock()
            .record_for(target, network, tag, outcome, safe_rtt, Instant::now());
    }

    pub fn record_first_byte_for(
        &self,
        target: &str,
        network: SmartNetwork,
        tag: &str,
        success: bool,
        latency_ms: f64,
    ) {
        let safe_lat = if latency_ms.is_finite() { latency_ms.max(0.0) } else { 0.0 };
        self.inner
            .lock()
            .record_first_byte_for(target, network, tag, success, safe_lat, Instant::now());
    }

    pub fn remember_host_for(&self, host: &str, network: SmartNetwork, tag: &str) {
        self.inner
            .lock()
            .remember_host_for(host, network, tag, Instant::now());
    }

    pub fn forget_host_for(&self, host: &str, network: SmartNetwork, tag: &str) {
        self.inner.lock().forget_host_for(host, network, tag);
    }

    pub fn select_for(&self, host: &str, network: SmartNetwork) -> Vec<Candidate> {
        self.inner.lock().select_for(host, network, Instant::now())
    }

    pub fn snapshot(&self, network: SmartNetwork) -> Vec<MemberStats> {
        let mut st = self.inner.lock();
        let now = Instant::now();
        let order = st.order.clone();
        let mut out = Vec::with_capacity(order.len());
        let opts = st.opts.clone();
        let map = st.member_map_mut(network);
        for tag in order {
            if let Some(m) = map.get_mut(&tag) {
                decay_penalty(m, now, &opts);
                out.push(m.clone());
            }
        }
        out
    }
}

impl EngineInner {
    fn sync_members(&mut self, tags: &[String]) {
        let mut next = HashMap::with_capacity(tags.len());
        let mut next_udp = HashMap::with_capacity(tags.len());
        let mut order = Vec::with_capacity(tags.len());
        for tag in tags {
            if tag.is_empty() || next.contains_key(tag) {
                continue;
            }
            let m = self
                .members
                .remove(tag)
                .unwrap_or_else(|| MemberStats::new(tag.clone(), 1.0));
            let mu = self
                .udp_members
                .remove(tag)
                .unwrap_or_else(|| MemberStats::new(tag.clone(), 1.0));
            next.insert(tag.clone(), m);
            next_udp.insert(tag.clone(), mu);
            order.push(tag.clone());
        }
        self.members = next;
        self.udp_members = next_udp;
        self.order = order;

        self.targets.retain(|_, ts| {
            ts.members.retain(|tag, _| self.members.contains_key(tag));
            !ts.members.is_empty()
        });
        if !self.preferred.is_empty() && !self.members.contains_key(&self.preferred) {
            self.preferred.clear();
        }
    }

    fn member_map_mut(&mut self, network: SmartNetwork) -> &mut HashMap<String, MemberStats> {
        match network {
            SmartNetwork::Tcp => &mut self.members,
            SmartNetwork::Udp => &mut self.udp_members,
        }
    }

    fn ensure_target(&mut self, target: &str, network: SmartNetwork, now: Instant) -> Option<String> {
        let key = target_key(target, network);
        if key.is_empty() {
            return None;
        }
        if let Some(ts) = self.targets.get_mut(&key) {
            ts.updated_at = now;
            return Some(key);
        }
        if self.targets.len() >= self.opts.max_targets {
            if let Some(oldest_key) = self
                .targets
                .iter()
                .min_by_key(|(_, v)| v.updated_at)
                .map(|(k, _)| k.clone())
            {
                self.targets.remove(&oldest_key);
                self.hosts.remove(&oldest_key);
            }
        }
        self.targets.insert(
            key.clone(),
            TargetStats {
                updated_at: now,
                members: HashMap::new(),
            },
        );
        Some(key)
    }

    fn record_for(
        &mut self,
        target: &str,
        network: SmartNetwork,
        tag: &str,
        outcome: Outcome,
        rtt_ms: f64,
        now: Instant,
    ) {
        let weight = match self.member_map_mut(network).get(tag) {
            Some(m) => m.weight,
            None => return,
        };
        let opts = self.opts.clone();
        // Always update global member stats (Success, Failure, and SoftFail) so dead or degraded
        // nodes are immediately penalized across unseen domains as well as sticky targets.
        if let Some(m) = self.member_map_mut(network).get_mut(tag) {
            record_member(m, outcome, rtt_ms, now, &opts);
        }
        let tkey = self.ensure_target(target, network, now);
        if let Some(key) = tkey {
            if let Some(ts) = self.targets.get_mut(&key) {
                let tm = ts
                    .members
                    .entry(tag.to_string())
                    .or_insert_with(|| MemberStats::new(tag.to_string(), weight));
                record_member(tm, outcome, rtt_ms, now, &opts);
            }
        }
    }

    fn record_first_byte_for(
        &mut self,
        target: &str,
        network: SmartNetwork,
        tag: &str,
        success: bool,
        latency_ms: f64,
        now: Instant,
    ) {
        let weight = match self.member_map_mut(network).get(tag) {
            Some(m) => m.weight,
            None => return,
        };
        if let Some(m) = self.member_map_mut(network).get_mut(tag) {
            record_first_byte_member(m, success, latency_ms);
        }
        let tkey = self.ensure_target(target, network, now);
        if let Some(key) = tkey {
            if let Some(ts) = self.targets.get_mut(&key) {
                let tm = ts
                    .members
                    .entry(tag.to_string())
                    .or_insert_with(|| MemberStats::new(tag.to_string(), weight));
                record_first_byte_member(tm, success, latency_ms);
            }
        }
    }

    fn remember_host_for(&mut self, host: &str, network: SmartNetwork, tag: &str, now: Instant) {
        let key = target_key(host, network);
        if key.is_empty() || tag.is_empty() {
            return;
        }
        if !self.hosts.contains_key(&key) && self.hosts.len() >= self.opts.max_hosts {
            if let Some(oldest) = self
                .hosts
                .iter()
                .min_by_key(|(_, st)| st.updated_at)
                .map(|(k, _)| k.clone())
            {
                self.hosts.remove(&oldest);
            }
        }
        self.hosts.insert(
            key,
            HostSticky {
                tag: tag.to_string(),
                updated_at: now,
            },
        );
    }

    fn forget_host_for(&mut self, host: &str, network: SmartNetwork, tag: &str) {
        let key = target_key(host, network);
        if key.is_empty() {
            return;
        }
        if self.hosts.get(&key).map(|st| st.tag.as_str()) == Some(tag) {
            self.hosts.remove(&key);
        }
    }

    fn select_for(&mut self, host: &str, network: SmartNetwork, now: Instant) -> Vec<Candidate> {
        let key = target_key(host, network);
        if let Some(ts) = self.targets.get_mut(&key) {
            ts.updated_at = now;
        }
        let opts = self.opts.clone();
        let order = self.order.clone();

        struct Row {
            tag: String,
            score: f64,
            base: f64,
            attempts: i32,
        }

        let mut rows = Vec::with_capacity(order.len());
        let mut total_attempts: i32 = 0;

        for tag in &order {
            let member = match network {
                SmartNetwork::Tcp => self.members.get_mut(tag),
                SmartNetwork::Udp => self.udp_members.get_mut(tag),
            };
            let Some(m) = member else { continue };
            decay_penalty(m, now, &opts);
            let mut score = base_cost(m, now, &opts);
            let mut attempts = m.attempts + m.first_byte_attempts;

            if let Some(ts) = self.targets.get_mut(&key) {
                if let Some(local) = ts.members.get_mut(tag) {
                    let local_attempts = local.attempts + local.first_byte_attempts;
                    if local_attempts > 0 {
                        decay_penalty(local, now, &opts);
                        let confidence = ((local_attempts as f64) / 8.0 * 0.75).min(0.75);
                        score = score * (1.0 - confidence) + base_cost(local, now, &opts) * confidence;
                        attempts = local_attempts;
                    } else {
                        attempts = 0;
                    }
                } else {
                    attempts = 0;
                }
            }
            if attempts < 0 {
                attempts = 0;
            }
            total_attempts = total_attempts.saturating_add(attempts);
            rows.push(Row {
                tag: tag.clone(),
                score,
                base: score,
                attempts,
            });
        }

        if rows.is_empty() {
            return Vec::new();
        }

        for r in &mut rows {
            let bonus = opts.exploration_ms
                * (((total_attempts as f64) + 2.0).ln() / ((r.attempts as f64) + 1.0)).sqrt();
            r.score -= bonus.min(opts.exploration_ms * 2.0);
        }

        rows.sort_by(|a, b| a.score.total_cmp(&b.score));
        let orig_best = rows[0].base;

        if !key.is_empty() {
            if let Some(sticky) = self.hosts.get(&key) {
                if now.saturating_duration_since(sticky.updated_at) <= opts.host_sticky_ttl {
                    if let Some(pos) = rows.iter().position(|r| r.tag == sticky.tag) {
                        if pos > 0 && rows[pos].base <= orig_best * 2.0 + 50.0 {
                            let item = rows.remove(pos);
                            rows.insert(0, item);
                        }
                    }
                }
            }
        }

        if !self.preferred.is_empty() {
            if let Some(pos) = rows.iter().position(|r| r.tag == self.preferred) {
                if pos > 0 && rows[pos].base <= orig_best * 2.0 + 50.0 {
                    let item = rows.remove(pos);
                    rows.insert(0, item);
                }
            }
        }

        rows.into_iter()
            .map(|r| Candidate {
                tag: r.tag,
                score: r.score,
            })
            .collect()
    }
}

fn target_key(target: &str, network: SmartNetwork) -> String {
    let cleaned = target.trim().trim_end_matches('.').to_ascii_lowercase();
    if cleaned.is_empty() {
        return String::new();
    }
    format!("{}\0{}", network.as_str(), cleaned)
}

fn decay_penalty(m: &mut MemberStats, now: Instant, opts: &SmartOptions) {
    if m.penalty <= 0.0 {
        m.last_penalty_decay = None;
        return;
    }
    let Some(since) = m.last_penalty_decay.or(m.last_failure) else {
        return;
    };
    let elapsed = now.saturating_duration_since(since);
    if elapsed.is_zero() {
        return;
    }
    let half_lives = elapsed.as_secs_f64() / opts.penalty_half_life.as_secs_f64().max(1.0);
    m.penalty *= 0.5_f64.powf(half_lives);
    m.last_penalty_decay = Some(now);
    if m.penalty < 0.05 {
        m.penalty = 0.0;
        m.last_penalty_decay = None;
    }
}

fn record_member(
    m: &mut MemberStats,
    outcome: Outcome,
    rtt_ms: f64,
    now: Instant,
    opts: &SmartOptions,
) {
    decay_penalty(m, now, opts);
    m.attempts = (m.attempts + 1).min(1_000_000);
    match outcome {
        Outcome::Success => {
            let rtt = rtt_ms.max(0.0);
            if m.samples == 0 {
                m.ewma_ms = rtt;
            } else {
                let diff = (rtt - m.ewma_ms).abs();
                m.jitter_ms = m.jitter_ms * 0.7 + diff * 0.3;
                m.ewma_ms = m.ewma_ms * 0.7 + rtt * 0.3;
            }
            m.samples = (m.samples + 1).min(1000);
            m.failure_rate *= 0.75;
            m.consecutive_fails = 0;
            m.last_success = Some(now);
            m.success_since_fail += 1;
            m.penalty *= 0.25;
            if m.penalty < 0.05 {
                m.penalty = 0.0;
                m.last_penalty_decay = None;
            } else {
                m.last_penalty_decay = Some(now);
            }
            m.alive = true;
        }
        Outcome::Failure | Outcome::SoftFail => {
            m.failure_rate = m.failure_rate * 0.75 + 0.25;
            m.consecutive_fails = (m.consecutive_fails + 1).min(16);
            m.last_failure = Some(now);
            m.last_penalty_decay = Some(now);
            m.success_since_fail = 0;
            if m.penalty <= 0.0 {
                m.penalty = opts.penalty_base;
            } else {
                m.penalty = (m.penalty * opts.penalty_growth).min(opts.penalty_max);
            }
            if outcome == Outcome::Failure {
                m.alive = m.consecutive_fails < 3;
            }
            if rtt_ms > 0.0 && m.samples > 0 {
                m.ewma_ms = m.ewma_ms * 0.9 + rtt_ms * 0.1;
            }
        }
    }
}

fn record_first_byte_member(m: &mut MemberStats, success: bool, latency_ms: f64) {
    m.first_byte_attempts = (m.first_byte_attempts + 1).min(1_000_000);
    if !success {
        m.first_byte_fail_rate += (1.0 - m.first_byte_fail_rate) * 0.25;
        return;
    }
    let lat = latency_ms.max(0.0);
    if m.first_byte_samples == 0 {
        m.first_byte_ewma_ms = lat;
    } else {
        m.first_byte_ewma_ms = m.first_byte_ewma_ms * 0.7 + lat * 0.3;
    }
    m.first_byte_samples = (m.first_byte_samples + 1).min(1000);
    m.first_byte_fail_rate *= 0.75;
}

fn base_cost(m: &MemberStats, now: Instant, opts: &SmartOptions) -> f64 {
    let mut base = m.ewma_ms;
    if m.samples == 0 {
        if m.has_url_test_prior {
            base = m.url_test_latency_ms as f64;
        } else {
            base = 800.0 + ((tag_jitter(&m.tag) % 200) as f64);
        }
    }
    let first_byte = if m.first_byte_samples == 0 {
        base * 1.5
    } else {
        m.first_byte_ewma_ms
    };
    base = base * opts.rtt_weight
        + first_byte * opts.first_byte_weight
        + m.jitter_ms * opts.jitter_weight;
    base += m.failure_rate * 600.0;
    base += m.first_byte_fail_rate * 500.0;
    base += (m.consecutive_fails as f64) * 180.0;
    base += m.penalty * 100.0;
    if !m.alive {
        base += 2000.0;
    }
    if m.weight > 0.0 {
        base *= m.weight;
    }
    if let Some(last_ok) = m.last_success {
        let stale = now.saturating_duration_since(last_ok);
        if stale > Duration::from_secs(180) {
            base += ((stale.as_secs() / 60) as f64) * 5.0;
        }
    }
    if !base.is_finite() {
        1e9
    } else {
        base
    }
}

fn tag_jitter(tag: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in tag.as_bytes() {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}
