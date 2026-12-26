use crate::common::{FastBuildHasher, FastMap};
use {
    lru::LruCache,
    parking_lot::Mutex,
    std::{
        collections::VecDeque,
        net::IpAddr,
        num::NonZeroUsize,
        time::{Duration, Instant},
    },
};
type FastLru<K, V> = LruCache<K, V, FastBuildHasher>;
const MAX_DECISIONS: usize = 128;
#[inline]
fn lru_cap(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n.max(1)).unwrap()
}
#[inline]
fn nonneg(v: f64) -> f64 {
    if v.is_finite() {
        v.max(0.0)
    } else {
        0.0
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SmartNetwork {
    Tcp,
    Udp,
}
impl SmartNetwork {
    pub fn as_str(&self) -> &'static str {
        if *self == Self::Tcp {
            "tcp"
        } else {
            "udp"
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
pub struct Candidate {
    pub tag: String,
    pub score: f64,
}
#[derive(Debug, Clone, Default)]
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
    last_url_test_seq: u64,
    pub attempts: i32,
    pub first_byte_attempts: i32,
    pub first_byte_samples: i32,
    pub first_byte_ewma_ms: f64,
    pub first_byte_fail_rate: f64,
    pub throughput_samples: i32,
    pub ewma_kbps: f64,
    pub peak_kbps: f64,
    jitter_prior_ms: f64,
    prior_gen: u64,
}
impl MemberStats {
    fn new(tag: String, weight: f64) -> Self {
        let j = tag.bytes().fold(0x811c_9dc5u32, |h, b| {
            (h ^ b as u32).wrapping_mul(0x0100_0193)
        });
        Self {
            tag,
            weight,
            alive: true,
            jitter_prior_ms: 800.0 + (j % 200) as f64,
            ..Self::default()
        }
    }
    fn clamp(&mut self, t: Instant) {
        if self.penalty < 0.05 {
            (self.penalty, self.last_penalty_decay) = (0.0, None);
        } else {
            self.last_penalty_decay = Some(t);
        }
    }
    fn decay(&mut self, now: Instant, o: &SmartOptions) {
        let s = self;
        if s.penalty <= 0.0 {
            s.last_penalty_decay = None;
            return;
        }
        let Some(el) = s
            .last_penalty_decay
            .or(s.last_failure)
            .map(|t| now.saturating_duration_since(t))
            .filter(|e| !e.is_zero())
        else {
            return;
        };
        s.penalty *= 0.5_f64.powf(el.as_secs_f64() / o.penalty_half_life.as_secs_f64().max(1.0));
        s.clamp(now);
    }
    fn record(&mut self, out: Outcome, rtt: f64, now: Instant, o: &SmartOptions) {
        let s = self;
        s.decay(now, o);
        s.attempts = (s.attempts + 1).min(1_000_000);
        if out == Outcome::Success {
            if s.samples == 0 {
                s.ewma_ms = rtt;
            } else {
                s.jitter_ms = s.jitter_ms * 0.7 + (rtt - s.ewma_ms).abs() * 0.3;
                s.ewma_ms = s.ewma_ms * 0.7 + rtt * 0.3;
            }
            s.samples = (s.samples + 1).min(1000);
            s.failure_rate *= 0.75;
            s.penalty *= 0.25;
            s.success_since_fail = s.success_since_fail.saturating_add(1);
            (s.consecutive_fails, s.last_success, s.alive) = (0, Some(now), true);
            return s.clamp(now);
        }
        s.failure_rate = s.failure_rate * 0.75 + 0.25;
        s.consecutive_fails = (s.consecutive_fails + 1).min(16);
        (s.last_failure, s.last_penalty_decay, s.success_since_fail) = (Some(now), Some(now), 0);
        s.penalty = if s.penalty <= 0.0 {
            o.penalty_base
        } else {
            (s.penalty * o.penalty_growth).min(o.penalty_max)
        };
        if out == Outcome::Failure {
            s.alive = s.consecutive_fails < 3;
        }
        if rtt > 0.0 && s.samples > 0 {
            s.ewma_ms = s.ewma_ms * 0.9 + rtt * 0.1;
        }
    }
    fn cost(&self, now: Instant, o: &SmartOptions) -> f64 {
        let s = self;
        let b = if s.samples > 0 {
            s.ewma_ms
        } else if s.has_url_test_prior {
            s.url_test_latency_ms as f64
        } else {
            s.jitter_prior_ms
        };
        let fb = if s.first_byte_samples == 0 {
            b * 1.5
        } else {
            s.first_byte_ewma_ms
        };
        let mut c = (b * o.rtt_weight
            + fb * o.first_byte_weight
            + s.jitter_ms * o.jitter_weight
            + s.failure_rate * 600.0
            + s.first_byte_fail_rate * 500.0
            + s.penalty * 100.0
            + s.consecutive_fails as f64 * 180.0
            + if s.alive { 0.0 } else { 2000.0 })
            * if s.weight > 0.0 { s.weight } else { 1.0 };
        if let Some(el) = s
            .last_success
            .map(|t| now.saturating_duration_since(t))
            .filter(|&d| d > Duration::from_secs(180))
        {
            c += (el.as_secs() / 60) as f64 * 5.0;
        }
        if s.throughput_samples > 0 && s.ewma_kbps.is_finite() && s.ewma_kbps > 0.0 {
            if s.ewma_kbps >= 32_768.0 {
                let ratio = (s.ewma_kbps / 32_768.0).clamp(1.0, 8.0);
                let bonus = (ratio.log2() / 3.0).clamp(0.0, 1.0) * o.throughput_bonus_ms;
                c = (c - bonus).max(1.0);
            } else if s.ewma_kbps < 4_096.0 {
                c += ((4_096.0 - s.ewma_kbps) / 4_096.0).clamp(0.0, 1.0) * 120.0;
            }
        }
        if c.is_finite() {
            c
        } else {
            1e9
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
    pub hysteresis_ratio: f64,
    pub hysteresis_abs_ms: f64,
    pub throughput_bonus_ms: f64,
}
impl Default for SmartOptions {
    fn default() -> Self {
        Self::for_mode("balanced")
    }
}
impl SmartOptions {
    pub fn for_mode(mode: &str) -> Self {
        let (r, f, g, hl, ttl, ex, rw, fw, jw, hr, ha, tb) =
            match mode.trim().to_ascii_lowercase().as_str() {
                "latency" => (
                    1.35, 60.0, 2.0, 180, 240, 120.0, 0.55, 0.35, 0.10, 0.18, 20.0, 20.0,
                ),
                "stable" => (
                    1.80, 120.0, 2.4, 600, 1800, 45.0, 0.35, 0.30, 0.35, 0.35, 50.0, 35.0,
                ),
                _ => (
                    1.5, 80.0, 2.0, 300, 600, 90.0, 0.45, 0.35, 0.20, 0.25, 35.0, 45.0,
                ),
            };
        Self {
            soft_fail_ratio: r,
            soft_fail_floor_ms: f,
            penalty_base: 1.0,
            penalty_growth: g,
            penalty_max: 64.0,
            penalty_half_life: Duration::from_secs(hl),
            host_sticky_ttl: Duration::from_secs(ttl),
            max_hosts: 4096,
            max_targets: 1024,
            exploration_ms: ex,
            rtt_weight: rw,
            first_byte_weight: fw,
            jitter_weight: jw,
            hysteresis_ratio: hr,
            hysteresis_abs_ms: ha,
            throughput_bonus_ms: tb,
        }
    }
}
#[derive(Debug, Clone)]
struct SmartDecisionEvent {
    sequence: u64,
    timestamp: i64,
    group: String,
    bucket: String,
    raw_host: String,
    network: SmartNetwork,
    selected: String,
    previous: Option<String>,
    reason: String,
    selected_cost: Option<f64>,
    previous_cost: Option<f64>,
    rtt_ms: Option<f64>,
    throughput_kbps: Option<f64>,
}
impl SmartDecisionEvent {
    fn to_json(&self, fallback_group: &str) -> serde_json::Value {
        let group = if self.group.is_empty() {
            fallback_group
        } else {
            self.group.as_str()
        };
        serde_json::json!({
            "sequence": self.sequence,
            "timestamp": self.timestamp,
            "group": group,
            "bucket": self.bucket,
            "rawHost": self.raw_host,
            "network": self.network.as_str(),
            "selected": self.selected,
            "previous": self.previous,
            "reason": self.reason,
            "selectedCost": self.selected_cost,
            "previousCost": self.previous_cost,
            "rttMs": self.rtt_ms,
            "throughputKbps": self.throughput_kbps,
        })
    }
}
#[inline]
fn is_two_part_ccsld(s: &str) -> bool {
    matches!(
        s,
        "co.jp"
            | "co.uk"
            | "com.hk"
            | "com.tw"
            | "com.sg"
            | "com.au"
            | "com.cn"
            | "net.cn"
            | "org.cn"
            | "co.kr"
            | "com.br"
            | "co.in"
            | "com.mx"
            | "com.nz"
            | "org.uk"
            | "gov.uk"
            | "ac.uk"
            | "ne.jp"
            | "or.jp"
    )
}
fn bucket_for_domain(low: &str) -> String {
    let bytes = low.as_bytes();
    let Some(dot1) = bytes.iter().rposition(|&b| b == b'.') else {
        return low.to_string();
    };
    let dot2 = bytes[..dot1].iter().rposition(|&b| b == b'.');
    let etld1 = match dot2 {
        None => low,
        Some(d2) => {
            let tail = &low[d2 + 1..];
            if is_two_part_ccsld(tail) {
                match bytes[..d2].iter().rposition(|&b| b == b'.') {
                    Some(d3) => &low[d3 + 1..],
                    None => low,
                }
            } else {
                tail
            }
        }
    };
    if let Some(eco) = match etld1 {
        "youtube.com"
        | "youtu.be"
        | "googlevideo.com"
        | "ytimg.com"
        | "ggpht.com"
        | "gstatic.com"
        | "googleapis.com"
        | "googleusercontent.com"
        | "gvt1.com"
        | "gvt2.com"
        | "1e100.net" => Some("@google"),
        "apple.com" | "icloud.com" | "mzstatic.com" | "cdn-apple.com" | "aaplimg.com" => {
            Some("@apple")
        }
        "microsoft.com"
        | "live.com"
        | "office.com"
        | "office365.com"
        | "bing.com"
        | "msn.com"
        | "microsoftonline.com"
        | "azureedge.net"
        | "visualstudio.com" => Some("@microsoft"),
        "github.com" | "githubusercontent.com" | "githubassets.com" | "ghcr.io" => Some("@github"),
        "openai.com" | "chatgpt.com" | "oaistatic.com" | "oaiusercontent.com" => Some("@openai"),
        "anthropic.com" | "claude.ai" => Some("@anthropic"),
        "telegram.org" | "t.me" | "tdesktop.com" | "telegra.ph" | "telesco.pe" => Some("@telegram"),
        "netflix.com" | "nflxvideo.net" | "nflximg.net" | "nflxso.net" | "nflxext.com" => {
            Some("@netflix")
        }
        "facebook.com" | "fbcdn.net" | "instagram.com" | "cdninstagram.com" | "whatsapp.com"
        | "whatsapp.net" | "threads.net" => Some("@meta"),
        "x.com" | "twitter.com" | "twimg.com" | "t.co" => Some("@x"),
        "discord.com" | "discordapp.com" | "discordapp.net" | "discord.gg" => Some("@discord"),
        "spotify.com" | "scdn.co" | "spotifycdn.com" => Some("@spotify"),
        "twitch.tv" | "ttvnw.net" | "jtvnw.net" => Some("@twitch"),
        "steampowered.com" | "steamcommunity.com" | "steamstatic.com" | "steamcontent.com" => {
            Some("@steam")
        }
        _ if etld1.starts_with("google.") => Some("@google"),
        _ => None,
    } {
        return eco.to_string();
    }
    if let Some(d2) = dot2 {
        let tail = &low[d2 + 1..];
        if let Some((sld, cc)) = tail.split_once('.') {
            if cc.len() == 2 && matches!(sld, "co" | "com") {
                let prefix = &low[..d2];
                if prefix == "google" || prefix.ends_with(".google") {
                    return "@google".to_string();
                }
            }
        }
    }
    etld1.to_string()
}
pub fn derive_smart_bucket(
    meta: &crate::common::Metadata,
    geo: Option<&crate::geodata::GeoDatabase>,
) -> String {
    let host = meta
        .effective_host()
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    let ip = if !host.is_empty() {
        if host.len() <= 256 {
            let mut buf = [0u8; 256];
            let (mut has_colon, mut all_v4) = (false, true);
            for (d, &s) in buf[..host.len()].iter_mut().zip(host.as_bytes()) {
                has_colon |= s == b':';
                all_v4 &= s.is_ascii_digit() || s == b'.';
                *d = s.to_ascii_lowercase();
            }
            let low = std::str::from_utf8(&buf[..host.len()]).unwrap_or("");
            if !has_colon && !all_v4 {
                return bucket_for_domain(low);
            }
            match low.parse::<IpAddr>() {
                Ok(ip) => Some(ip),
                Err(_) => return bucket_for_domain(low),
            }
        } else {
            let low = host.to_ascii_lowercase();
            match low.parse::<IpAddr>() {
                Ok(ip) => Some(ip),
                Err(_) => return bucket_for_domain(&low),
            }
        }
    } else {
        meta.dst_ip
    };
    if let Some(ip) = ip {
        if let Some(asn) = geo.and_then(|g| g.lookup_asn(ip)).filter(|&a| a > 0) {
            return format!("asn:{asn}");
        }
        return match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                format!("v4:{}.{}.{}.0/24", o[0], o[1], o[2])
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                format!("v6:{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
            }
        };
    }
    String::new()
}
#[derive(Debug, Clone, Copy)]
struct HostBinding {
    ts: Instant,
    idx: u16,
    offline_gen: u64,
}
#[derive(Debug, Clone, Copy, Default)]
struct PriorEpoch {
    prior_gen: u64,
    offline_gen: u64,
    recover_gen: u64,
    last_offline: Option<Instant>,
    last_recover: Option<Instant>,
}
pub(crate) struct SmartDialPlan {
    pub order: Vec<usize>,
    pub hedge_delay: Duration,
    pub soft_fail_thresholds: Vec<f64>,
}
struct EngineInner {
    opts: SmartOptions,
    tags: Vec<String>,
    tag_idx: FastMap<String, usize>,
    stats: [Vec<MemberStats>; 2],
    prior_epochs: Vec<PriorEpoch>,
    hosts: FastLru<String, HostBinding>,
    targets: FastLru<String, Vec<(u16, MemberStats)>>,
    last_selected: FastLru<String, String>,
    decisions: VecDeque<SmartDecisionEvent>,
    decision_seq: u64,
    group_name: String,
    last_egress_gen: u64,
    preferred: Option<usize>,
    recent_hard_fails: Vec<(Instant, usize)>,
    outage_until: Option<Instant>,
    scratch: Vec<(usize, f64, f64, i32)>,
}
impl EngineInner {
    fn new(opts: SmartOptions) -> Self {
        let hosts = LruCache::with_hasher(lru_cap(opts.max_hosts), FastBuildHasher);
        let targets = LruCache::with_hasher(lru_cap(opts.max_targets), FastBuildHasher);
        let last_selected = LruCache::with_hasher(lru_cap(opts.max_hosts.max(64)), FastBuildHasher);
        Self {
            opts,
            tags: Vec::new(),
            tag_idx: FastMap::default(),
            stats: [Vec::new(), Vec::new()],
            prior_epochs: Vec::new(),
            hosts,
            targets,
            last_selected,
            decisions: VecDeque::new(),
            decision_seq: 0,
            group_name: String::new(),
            last_egress_gen: crate::dns::resolver::current_egress_generation(),
            preferred: None,
            recent_hard_fails: Vec::new(),
            outage_until: None,
            scratch: Vec::new(),
        }
    }
}
pub struct SmartEngine {
    inner: Mutex<EngineInner>,
}
impl SmartEngine {
    pub fn new(tags: &[String], opts: SmartOptions) -> Self {
        let e = Self {
            inner: Mutex::new(EngineInner::new(opts)),
        };
        e.sync_members(tags);
        e
    }
    pub fn set_mode(&self, mode: &str) {
        let s = &mut *self.inner.lock();
        let opts = SmartOptions::for_mode(mode);
        s.hosts.resize(lru_cap(opts.max_hosts));
        s.targets.resize(lru_cap(opts.max_targets));
        s.last_selected.resize(lru_cap(opts.max_hosts.max(64)));
        s.opts = opts;
    }
    pub fn sync_members(&self, tags: &[String]) {
        self.inner.lock().sync_members(tags);
    }
    pub fn preferred(&self) -> String {
        let s = self.inner.lock();
        s.preferred.map(|i| s.tags[i].clone()).unwrap_or_default()
    }
    pub fn set_preferred(&self, tag: &str) {
        let s = &mut *self.inner.lock();
        s.preferred = if tag.is_empty() {
            None
        } else {
            s.tag_idx.get(tag).copied().or(s.preferred)
        };
    }
    pub fn is_member_healthy(&self, tag: &str) -> bool {
        let s = self.inner.lock();
        let Some(&i) = s.tag_idx.get(tag) else {
            return false;
        };
        if s.preferred == Some(i) {
            return true;
        }
        let m = &s.stats[SmartNetwork::Tcp as usize][i];
        m.alive && m.consecutive_fails == 0
    }
    pub fn has_active_selection(&self, tag: &str) -> bool {
        let s = self.inner.lock();
        let Some(&i) = s.tag_idx.get(tag) else {
            return false;
        };
        if s.preferred == Some(i) {
            return true;
        }
        let m = &s.stats[SmartNetwork::Tcp as usize][i];
        m.samples > 0 && m.alive && m.consecutive_fails == 0
    }
    pub fn set_url_test_prior(&self, tag: &str, ms: u16) {
        self.set_url_test_prior_seq(tag, ms, 0);
    }
    pub fn set_url_test_prior_seq(&self, tag: &str, ms: u16, seq: u64) {
        let s = &mut *self.inner.lock();
        s.apply_url_test_prior_seq(tag, ms, seq, Instant::now());
    }
    pub fn sync_url_test_priors(&self, updates: &[(&str, u16, u64)]) {
        if updates.is_empty() {
            return;
        }
        let s = &mut *self.inner.lock();
        let now = Instant::now();
        for &(tag, ms, seq) in updates {
            s.apply_url_test_prior_seq(tag, ms, seq, now);
        }
    }
    pub fn soft_fail_threshold_ms(&self, tag: &str) -> f64 {
        let s = self.inner.lock();
        s.tag_idx
            .get(tag)
            .map_or(5000.0, |&i| s.soft_fail_threshold_for_idx(i))
    }
    pub fn record_for(&self, tgt: &str, net: SmartNetwork, tag: &str, out: Outcome, rtt: f64) {
        let s = &mut *self.inner.lock();
        s.record_inner(tgt, net, tag, out, rtt, Instant::now());
    }
    pub(crate) fn record_with_host(
        &self,
        tgt: &str,
        net: SmartNetwork,
        tag: &str,
        out: Outcome,
        rtt: f64,
    ) {
        let s = &mut *self.inner.lock();
        let now = Instant::now();
        s.record_inner(tgt, net, tag, out, rtt, now);
        s.host_op_inner(tgt, net, tag, out == Outcome::Success, now);
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_success_decision(
        &self,
        group: &str,
        bucket: &str,
        raw_host: &str,
        net: SmartNetwork,
        tag: &str,
        rtt: f64,
        reason_hint: Option<&str>,
    ) {
        let s = &mut *self.inner.lock();
        let now = Instant::now();
        s.record_inner(bucket, net, tag, Outcome::Success, rtt, now);
        s.note_selection_decision_inner(
            group,
            bucket,
            raw_host,
            net,
            tag,
            reason_hint,
            Some(rtt),
            now,
        );
        s.host_op_inner(bucket, net, tag, true, now);
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_tcp_first_byte(
        &self,
        group: &str,
        bucket: &str,
        raw_host: &str,
        tag: &str,
        ok: bool,
        first_byte_ms: f64,
        commit: bool,
        commit_rtt_ms: f64,
        fail_decision: Option<(&str, f64)>,
    ) {
        let s = &mut *self.inner.lock();
        let now = Instant::now();
        s.record_first_byte_inner(bucket, SmartNetwork::Tcp, tag, ok, first_byte_ms, now);
        if !commit {
            return;
        }
        if ok {
            s.record_inner(
                bucket,
                SmartNetwork::Tcp,
                tag,
                Outcome::Success,
                commit_rtt_ms,
                now,
            );
            s.host_op_inner(bucket, SmartNetwork::Tcp, tag, true, now);
        } else {
            s.record_inner(
                bucket,
                SmartNetwork::Tcp,
                tag,
                Outcome::Failure,
                commit_rtt_ms,
                now,
            );
            if let Some((reason, decision_rtt_ms)) = fail_decision {
                s.note_selection_decision_inner(
                    group,
                    bucket,
                    raw_host,
                    SmartNetwork::Tcp,
                    tag,
                    Some(reason),
                    Some(decision_rtt_ms),
                    now,
                );
            }
            s.host_op_inner(bucket, SmartNetwork::Tcp, tag, false, now);
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_tcp_observe_failure(
        &self,
        group: &str,
        bucket: &str,
        raw_host: &str,
        tag: &str,
        fail_rtt_ms: f64,
        fail_reason: &str,
        decision_rtt_ms: f64,
    ) {
        let s = &mut *self.inner.lock();
        let now = Instant::now();
        s.record_inner(
            bucket,
            SmartNetwork::Tcp,
            tag,
            Outcome::Failure,
            fail_rtt_ms,
            now,
        );
        s.note_selection_decision_inner(
            group,
            bucket,
            raw_host,
            SmartNetwork::Tcp,
            tag,
            Some(fail_reason),
            Some(decision_rtt_ms),
            now,
        );
        s.host_op_inner(bucket, SmartNetwork::Tcp, tag, false, now);
    }
    pub fn record_first_byte_for(
        &self,
        tgt: &str,
        net: SmartNetwork,
        tag: &str,
        ok: bool,
        ms: f64,
    ) {
        let s = &mut *self.inner.lock();
        s.record_first_byte_inner(tgt, net, tag, ok, ms, Instant::now());
    }
    pub fn remember_host_for(&self, h: &str, n: SmartNetwork, t: &str) {
        let s = &mut *self.inner.lock();
        s.host_op_inner(h, n, t, true, Instant::now());
    }
    pub fn forget_host_for(&self, h: &str, n: SmartNetwork, t: &str) {
        let s = &mut *self.inner.lock();
        s.host_op_inner(h, n, t, false, Instant::now());
    }
    fn scored<R>(&self, h: &str, n: SmartNetwork, f: impl FnOnce(&EngineInner) -> R) -> R {
        let s = &mut *self.inner.lock();
        s.score_rows(h, n);
        f(s)
    }
    pub fn select_for(&self, h: &str, n: SmartNetwork) -> Vec<Candidate> {
        self.scored(h, n, |s| {
            s.scratch
                .iter()
                .map(|r| Candidate {
                    tag: s.tags[r.0].clone(),
                    score: r.1,
                })
                .collect()
        })
    }
    pub(crate) fn prepare_dial_plan(&self, h: &str, n: SmartNetwork) -> SmartDialPlan {
        self.scored(h, n, |s| {
            let mut order = Vec::with_capacity(s.scratch.len());
            let mut soft_fail_thresholds = if n == SmartNetwork::Tcp {
                Vec::with_capacity(s.scratch.len())
            } else {
                Vec::new()
            };
            for r in &s.scratch {
                order.push(r.0);
                if n == SmartNetwork::Tcp {
                    soft_fail_thresholds.push(s.soft_fail_threshold_for_idx(r.0));
                }
            }
            let hedge_delay = order
                .first()
                .map_or(Duration::from_millis(260), |&i| s.hedge_delay_for_idx(i));
            SmartDialPlan {
                order,
                hedge_delay,
                soft_fail_thresholds,
            }
        })
    }
    pub(crate) fn select_top_idx(&self, h: &str, n: SmartNetwork) -> Option<usize> {
        self.scored(h, n, |s| s.scratch.first().map(|r| r.0))
    }
    pub fn record_throughput_for(
        &self,
        tgt: &str,
        net: SmartNetwork,
        tag: &str,
        bytes: u64,
        active: Duration,
    ) {
        if bytes == 0 {
            return;
        }
        let kbps = nonneg((bytes as f64 * 8.0) / active.as_secs_f64().max(0.001) / 1000.0);
        if kbps <= 0.0 {
            return;
        }
        self.inner
            .lock()
            .update(tgt, net, tag, Instant::now(), |m, _, _| {
                if m.throughput_samples == 0 {
                    m.ewma_kbps = kbps;
                } else {
                    let a = if kbps > m.ewma_kbps { 0.45 } else { 0.15 };
                    m.ewma_kbps = m.ewma_kbps * (1.0 - a) + kbps * a;
                }
                m.peak_kbps = m.peak_kbps.max(kbps);
                m.throughput_samples = (m.throughput_samples + 1).min(1000);
            });
    }
    pub fn hedge_delay_ms(&self, tag: &str) -> Duration {
        let s = self.inner.lock();
        s.tag_idx
            .get(tag)
            .map_or(Duration::from_millis(260), |&i| s.hedge_delay_for_idx(i))
    }
    #[allow(clippy::too_many_arguments)]
    pub fn note_selection_decision(
        &self,
        group: &str,
        bucket: &str,
        raw_host: &str,
        net: SmartNetwork,
        selected: &str,
        reason_hint: Option<&str>,
        rtt_ms: Option<f64>,
    ) {
        let s = &mut *self.inner.lock();
        s.note_selection_decision_inner(
            group,
            bucket,
            raw_host,
            net,
            selected,
            reason_hint,
            rtt_ms,
            Instant::now(),
        );
    }
    pub fn decisions_json(&self, group: &str, limit: usize) -> Vec<serde_json::Value> {
        let s = self.inner.lock();
        s.decisions_json_inner(group, limit)
    }
    pub fn inspect_json(&self, group: &str, mode: &str, limit: usize) -> serde_json::Value {
        let (s, now) = (&mut *self.inner.lock(), Instant::now());
        if !group.is_empty() && s.group_name != group {
            s.group_name = group.to_string();
        }
        let mut members = Vec::with_capacity(s.tags.len());
        for i in 0..s.tags.len() {
            s.stats[SmartNetwork::Tcp as usize][i].decay(now, &s.opts);
            s.stats[SmartNetwork::Udp as usize][i].decay(now, &s.opts);
            let t = &s.stats[SmartNetwork::Tcp as usize][i];
            let u = &s.stats[SmartNetwork::Udp as usize][i];
            let cost = t.cost(now, &s.opts);
            members.push(serde_json::json!({
                "tag": t.tag,
                "alive": t.alive,
                "ewmaRttMs": nonneg(t.ewma_ms),
                "firstByteMs": nonneg(t.first_byte_ewma_ms),
                "throughputKbps": nonneg(t.ewma_kbps),
                "peakKbps": nonneg(t.peak_kbps),
                "jitterMs": nonneg(t.jitter_ms),
                "failureRate": nonneg(t.failure_rate),
                "consecutiveFails": t.consecutive_fails,
                "penalty": nonneg(t.penalty),
                "cost": cost,
                "samples": t.samples,
                "throughputSamples": t.throughput_samples,
                "urlTestLatencyMs": t.url_test_latency_ms,
                "udpEwmaRttMs": nonneg(u.ewma_ms),
                "udpAlive": u.alive,
            }));
        }
        let mut raw_buckets: Vec<(&'static str, &str, &str, u64)> = s
            .hosts
            .iter()
            .filter_map(|(k, b)| {
                let elapsed = now.saturating_duration_since(b.ts);
                if elapsed > s.opts.host_sticky_ttl || k.len() < 2 {
                    return None;
                }
                if s.prior_epochs
                    .get(b.idx as usize)
                    .is_none_or(|ep| b.offline_gen != ep.offline_gen)
                {
                    return None;
                }
                let net_str = if k.as_bytes()[0] == b'u' {
                    "udp"
                } else {
                    "tcp"
                };
                let selected = s.tags.get(b.idx as usize)?.as_str();
                let ttl_rem_ms = s.opts.host_sticky_ttl.saturating_sub(elapsed).as_millis() as u64;
                Some((net_str, &k[1..], selected, ttl_rem_ms))
            })
            .collect();
        raw_buckets.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));
        let buckets: Vec<serde_json::Value> = raw_buckets
            .into_iter()
            .map(|(network, bucket, selected, ttl_rem_ms)| {
                serde_json::json!({
                    "network": network,
                    "bucket": bucket,
                    "selected": selected,
                    "ttlRemainingMs": ttl_rem_ms,
                })
            })
            .collect();
        let decisions = s.decisions_json_inner(group, limit);
        serde_json::json!({
            "group": group,
            "mode": mode,
            "preferred": s.preferred.map(|i| s.tags[i].as_str()).unwrap_or(""),
            "egressGeneration": crate::dns::resolver::current_egress_generation(),
            "members": members,
            "buckets": buckets,
            "decisions": decisions,
        })
    }
    pub fn snapshot(&self, net: SmartNetwork) -> Vec<MemberStats> {
        let (s, now) = (&mut *self.inner.lock(), Instant::now());
        s.stats[net as usize]
            .iter_mut()
            .map(|m| {
                m.decay(now, &s.opts);
                m.clone()
            })
            .collect()
    }
}
impl EngineInner {
    fn soft_fail_threshold_for_idx(&self, i: usize) -> f64 {
        let m = &self.stats[0][i];
        if m.samples >= 2 && m.ewma_ms > 0.0 && m.ewma_ms.is_finite() {
            (m.ewma_ms * self.opts.soft_fail_ratio).max(m.ewma_ms + self.opts.soft_fail_floor_ms)
        } else {
            5000.0
        }
    }
    fn hedge_delay_for_idx(&self, i: usize) -> Duration {
        let m = &self.stats[SmartNetwork::Tcp as usize][i];
        if !m.alive || m.consecutive_fails > 0 {
            Duration::from_millis(120)
        } else if m.samples > 0 && m.ewma_ms.is_finite() && m.ewma_ms > 0.0 {
            Duration::from_millis((m.ewma_ms * 1.8).clamp(180.0, 600.0) as u64)
        } else {
            Duration::from_millis(260)
        }
    }
    fn apply_url_test_prior_seq(&mut self, tag: &str, ms: u16, seq: u64, now: Instant) {
        let Some(&i) = self.tag_idx.get(tag) else {
            return;
        };
        if seq != 0
            && self.stats[0][i].last_url_test_seq == seq
            && self.stats[1][i].last_url_test_seq == seq
        {
            return;
        }
        let fail_pen = self.opts.penalty_base * 4.0;
        for v in &mut self.stats {
            let m = &mut v[i];
            m.last_url_test_seq = seq;
            (m.url_test_latency_ms, m.has_url_test_prior) = (ms, ms > 0);
            if ms == 0 {
                m.alive = false;
                m.consecutive_fails = m.consecutive_fails.max(3);
                m.penalty = m.penalty.max(fail_pen);
                (m.last_failure, m.last_penalty_decay, m.success_since_fail) =
                    (Some(now), Some(now), 0);
            } else if !m.alive || m.consecutive_fails > 0 {
                m.alive = true;
                m.consecutive_fails = 0;
                m.penalty *= 0.25;
                m.clamp(now);
            }
        }
        let ep = &mut self.prior_epochs[i];
        ep.prior_gen = ep.prior_gen.saturating_add(1);
        if ms == 0 {
            ep.offline_gen = ep.prior_gen;
            ep.last_offline = Some(now);
        } else {
            ep.recover_gen = ep.prior_gen;
            ep.last_recover = Some(now);
        }
    }
    fn record_inner(
        &mut self,
        tgt: &str,
        net: SmartNetwork,
        tag: &str,
        out: Outcome,
        rtt: f64,
        now: Instant,
    ) {
        if out == Outcome::Success {
            self.outage_until = None;
            self.recent_hard_fails.clear();
        } else if out == Outcome::Failure {
            if let Some(&idx) = self.tag_idx.get(tag) {
                let was_healthy = self.stats[net as usize]
                    .get(idx)
                    .is_some_and(|m| m.alive && m.consecutive_fails == 0);
                self.recent_hard_fails
                    .retain(|(t, _)| now.saturating_duration_since(*t) <= Duration::from_secs(5));
                if was_healthy && !self.recent_hard_fails.iter().any(|(_, i)| *i == idx) {
                    self.recent_hard_fails.push((now, idx));
                }
                if self.recent_hard_fails.len() >= 3 {
                    self.outage_until = Some(now + Duration::from_secs(10));
                }
                if self.outage_until.is_some_and(|u| now < u) {
                    return;
                }
            }
        }
        self.update(tgt, net, tag, now, |m, now, o| {
            m.record(out, nonneg(rtt), now, o)
        });
    }
    fn record_first_byte_inner(
        &mut self,
        tgt: &str,
        net: SmartNetwork,
        tag: &str,
        ok: bool,
        ms: f64,
        now: Instant,
    ) {
        let lat = nonneg(ms);
        self.update(tgt, net, tag, now, |m, _, _| {
            m.first_byte_attempts = (m.first_byte_attempts + 1).min(1_000_000);
            if !ok {
                m.first_byte_fail_rate += (1.0 - m.first_byte_fail_rate) * 0.25;
                return;
            }
            m.first_byte_ewma_ms = if m.first_byte_samples == 0 {
                lat
            } else {
                m.first_byte_ewma_ms * 0.7 + lat * 0.3
            };
            m.first_byte_samples = (m.first_byte_samples + 1).min(1000);
            m.first_byte_fail_rate *= 0.75;
        });
    }
    fn host_op_inner(&mut self, host: &str, net: SmartNetwork, tag: &str, set: bool, now: Instant) {
        let Some(&i) = self.tag_idx.get(tag).filter(|&&i| i <= u16::MAX as usize) else {
            return;
        };
        let offline_gen = self.prior_epochs[i].offline_gen;
        with_key(host, net, |k| {
            if let Some(k) = k {
                if !set {
                    if self.hosts.peek(k).is_some_and(|b| b.idx as usize == i) {
                        self.hosts.pop(k);
                    }
                    return;
                }
                let binding = HostBinding {
                    ts: now,
                    idx: i as u16,
                    offline_gen,
                };
                if let Some(v) = self.hosts.get_mut(k) {
                    *v = binding;
                    return;
                }
                self.hosts.put(k.into(), binding);
            }
        });
    }
    #[allow(clippy::too_many_arguments)]
    fn note_selection_decision_inner(
        &mut self,
        group: &str,
        bucket: &str,
        raw_host: &str,
        net: SmartNetwork,
        selected: &str,
        reason_hint: Option<&str>,
        rtt_ms: Option<f64>,
        now: Instant,
    ) {
        if !group.is_empty() && self.group_name != group {
            self.group_name = group.to_string();
        }
        let is_notable = matches!(
            reason_hint,
            Some(
                "hedged_win"
                    | "hard_fail"
                    | "soft_fail_latency"
                    | "first_byte_fail"
                    | "relay_retry"
                    | "manual_pin"
                    | "manual_unpin"
                    | "egress_reset"
            )
        );
        let is_fail_or_meta = matches!(
            reason_hint,
            Some(
                "hard_fail"
                    | "soft_fail_latency"
                    | "first_byte_fail"
                    | "manual_unpin"
                    | "egress_reset"
            )
        );
        let key_src = if !bucket.is_empty() { bucket } else { raw_host };
        let key_str = with_key(key_src, net, |k| k.map(str::to_owned));
        let prev = key_str
            .as_deref()
            .and_then(|k| self.last_selected.peek(k))
            .cloned();
        let switched = prev.as_deref().is_some_and(|p| p != selected);
        let first_bind = prev.is_none() && !selected.is_empty() && !is_fail_or_meta;
        if !first_bind && !switched && !is_notable {
            return;
        }
        let reason = match reason_hint {
            Some(r) if !r.is_empty() => r.to_string(),
            _ if prev.is_none() => "initial_bind".to_string(),
            _ => "better_score".to_string(),
        };
        let event_prev = prev.filter(|p| p != selected);
        let (selected_cost, throughput_kbps) =
            self.member_cost_and_kbps(key_str.as_deref(), net, selected, now);
        let previous_cost = event_prev
            .as_deref()
            .and_then(|p| self.member_cost_and_kbps(key_str.as_deref(), net, p, now).0);
        if !selected.is_empty() && !is_fail_or_meta {
            if let Some(k) = key_str {
                if let Some(v) = self.last_selected.get_mut(&k) {
                    v.clear();
                    v.push_str(selected);
                } else {
                    self.last_selected.put(k, selected.to_string());
                }
            }
        }
        self.push_decision(SmartDecisionEvent {
            sequence: 0,
            timestamp: 0,
            group: group.to_string(),
            bucket: bucket.to_string(),
            raw_host: raw_host.to_string(),
            network: net,
            selected: selected.to_string(),
            previous: event_prev,
            reason,
            selected_cost,
            previous_cost,
            rtt_ms: rtt_ms.filter(|v| v.is_finite()).map(|v| v.max(0.0)),
            throughput_kbps,
        });
    }
    fn sync_members(&mut self, tags: &[String]) {
        let (mut map, mut nt, mut ni, mut ns, mut np) = (
            vec![None; self.tags.len()],
            Vec::new(),
            FastMap::default(),
            [Vec::new(), Vec::new()],
            Vec::new(),
        );
        for t in tags.iter().filter(|t| !t.is_empty()) {
            if ni.contains_key(t) {
                continue;
            }
            let (i, oi) = (nt.len(), self.tag_idx.get(t).copied());
            if let Some(o) = oi {
                if i <= u16::MAX as usize {
                    map[o] = Some(i as u16);
                }
            }
            for n in 0..2 {
                ns[n].push(oi.map_or_else(
                    || MemberStats::new(t.clone(), 1.0),
                    |o| std::mem::take(&mut self.stats[n][o]),
                ));
            }
            np.push(oi.map_or_else(PriorEpoch::default, |o| self.prior_epochs[o]));
            ni.insert(t.clone(), i);
            nt.push(t.clone());
        }
        (self.tags, self.tag_idx, self.stats, self.prior_epochs) = (nt, ni, ns, np);
        let rm = |i: &mut u16| {
            map.get(*i as usize)
                .copied()
                .flatten()
                .map(|n| *i = n)
                .is_some()
        };
        let mut stale_hosts = Vec::new();
        for (k, b) in self.hosts.iter_mut() {
            if !rm(&mut b.idx) {
                stale_hosts.push(k.clone());
            }
        }
        for k in stale_hosts {
            self.hosts.pop(&k);
        }
        self.preferred = self
            .preferred
            .and_then(|o| map.get(o).copied().flatten().map(usize::from));
        self.recent_hard_fails.clear();
        let mut empty_targets = Vec::new();
        for (k, l) in self.targets.iter_mut() {
            l.retain_mut(|(i, _)| rm(i));
            l.sort_unstable_by_key(|x| x.0);
            if l.is_empty() {
                empty_targets.push(k.clone());
            }
        }
        for k in empty_targets {
            self.targets.pop(&k);
        }
    }
    fn update(
        &mut self,
        tgt: &str,
        net: SmartNetwork,
        tag: &str,
        now: Instant,
        f: impl Fn(&mut MemberStats, Instant, &SmartOptions),
    ) {
        let Some(&idx) = self.tag_idx.get(tag) else {
            return;
        };
        let ms = &mut self.stats[net as usize];
        let w = ms[idx].weight;
        f(&mut ms[idx], now, &self.opts);
        if idx > u16::MAX as usize {
            return;
        }
        let ep = self.prior_epochs[idx];
        with_key(tgt, net, |k| {
            if let Some(k) = k {
                if let Some(ts) = self.targets.get_mut(k) {
                    match ts.binary_search_by_key(&(idx as u16), |x| x.0) {
                        Ok(p) => {
                            let l = &mut ts[p].1;
                            reconcile_local(l, &ep, &self.opts);
                            f(l, now, &self.opts);
                        }
                        Err(p) => {
                            let mut m = MemberStats::new(tag.into(), w);
                            m.prior_gen = ep.prior_gen;
                            f(&mut m, now, &self.opts);
                            ts.insert(p, (idx as u16, m));
                        }
                    }
                    return;
                }
                let mut m = MemberStats::new(tag.into(), w);
                m.prior_gen = ep.prior_gen;
                f(&mut m, now, &self.opts);
                if let Some((old, _)) = self.targets.push(k.into(), vec![(idx as u16, m)]) {
                    self.hosts.pop(&old);
                    self.last_selected.pop(&old);
                }
            }
        });
    }
    fn push_decision(&mut self, mut ev: SmartDecisionEvent) {
        self.decision_seq = self.decision_seq.saturating_add(1);
        ev.sequence = self.decision_seq;
        ev.timestamp = crate::common::unix_ms();
        if self.decisions.len() >= MAX_DECISIONS {
            self.decisions.pop_front();
        }
        self.decisions.push_back(ev);
    }
    fn decisions_json_inner(&self, group: &str, limit: usize) -> Vec<serde_json::Value> {
        self.decisions
            .iter()
            .rev()
            .take(limit)
            .map(|ev| ev.to_json(group))
            .collect()
    }
    fn member_cost_and_kbps(
        &mut self,
        key: Option<&str>,
        net: SmartNetwork,
        tag: &str,
        now: Instant,
    ) -> (Option<f64>, Option<f64>) {
        let Some(&idx) = self.tag_idx.get(tag) else {
            return (None, None);
        };
        let m = &mut self.stats[net as usize][idx];
        m.decay(now, &self.opts);
        let mut sc = m.cost(now, &self.opts);
        let mut kbps = (m.throughput_samples > 0 && m.ewma_kbps.is_finite() && m.ewma_kbps > 0.0)
            .then_some(m.ewma_kbps);
        if let Some(k) = key {
            if let Some(ts) = self.targets.peek_mut(k) {
                if let Ok(p) = ts.binary_search_by_key(&(idx as u16), |x| x.0) {
                    let l = &mut ts[p].1;
                    reconcile_local(l, &self.prior_epochs[idx], &self.opts);
                    let n = l.attempts + l.first_byte_attempts;
                    if n > 0 {
                        l.decay(now, &self.opts);
                        let c = (n as f64 * 0.09375).min(0.75);
                        sc = sc * (1.0 - c) + l.cost(now, &self.opts) * c;
                    }
                    if l.throughput_samples > 0 && l.ewma_kbps.is_finite() && l.ewma_kbps > 0.0 {
                        kbps = Some(l.ewma_kbps);
                    }
                }
            }
        }
        (sc.is_finite().then_some(sc), kbps)
    }
    fn score_rows(&mut self, host: &str, net: SmartNetwork) {
        let cur_gen = crate::dns::resolver::current_egress_generation();
        if self.last_egress_gen != 0 && cur_gen != self.last_egress_gen {
            self.last_egress_gen = cur_gen;
            self.outage_until = None;
            self.recent_hard_fails.clear();
            for v in &mut self.stats {
                for m in v.iter_mut() {
                    m.penalty *= 0.25;
                    if m.penalty < 0.05 {
                        m.penalty = 0.0;
                        m.last_penalty_decay = None;
                    }
                    m.alive = true;
                    m.consecutive_fails = m.consecutive_fails.min(1);
                }
            }
            for (_, ts) in self.targets.iter_mut() {
                for (m_idx, m) in ts.iter_mut() {
                    if let Some(ep) = self.prior_epochs.get(*m_idx as usize) {
                        reconcile_local(m, ep, &self.opts);
                    }
                    m.penalty *= 0.25;
                    if m.penalty < 0.05 {
                        m.penalty = 0.0;
                        m.last_penalty_decay = None;
                    }
                    m.alive = true;
                    m.consecutive_fails = m.consecutive_fails.min(1);
                }
            }
            let group = self.group_name.clone();
            self.push_decision(SmartDecisionEvent {
                sequence: 0,
                timestamp: 0,
                group,
                bucket: String::new(),
                raw_host: String::new(),
                network: net,
                selected: String::new(),
                previous: None,
                reason: "egress_reset".to_string(),
                selected_cost: None,
                previous_cost: None,
                rtt_ms: None,
                throughput_kbps: None,
            });
        }
        with_key(host, net, |key| {
            let (
                now,
                EngineInner {
                    opts,
                    stats,
                    prior_epochs,
                    hosts,
                    targets,
                    preferred,
                    scratch,
                    ..
                },
            ) = (Instant::now(), self);
            let members = &mut stats[net as usize];
            scratch.clear();
            if members.is_empty() {
                return;
            }
            let (mut total, mut ti, mut min_b, mut has_healthy_sampled) =
                (0i32, 0usize, f64::INFINITY, false);
            let mut tlist = key
                .and_then(|k| targets.get_mut(k))
                .map(|t| t.as_mut_slice());
            for (idx, m) in members.iter_mut().enumerate() {
                m.decay(now, opts);
                let (mut sc, mut att) = (m.cost(now, opts), m.attempts + m.first_byte_attempts);
                if m.alive && m.consecutive_fails == 0 && m.penalty < 0.5 && m.samples > 0 {
                    has_healthy_sampled = true;
                }
                if let Some(ts) = tlist.as_deref_mut() {
                    while ti < ts.len() && (ts[ti].0 as usize) < idx {
                        ti += 1;
                    }
                    att = ts
                        .get_mut(ti)
                        .filter(|x| x.0 as usize == idx)
                        .map_or(0, |(_, l)| {
                            reconcile_local(l, &prior_epochs[idx], opts);
                            let n = l.attempts + l.first_byte_attempts;
                            if n > 0 {
                                l.decay(now, opts);
                                let c = (n as f64 * 0.09375).min(0.75);
                                sc = sc * (1.0 - c) + l.cost(now, opts) * c;
                            }
                            n
                        });
                }
                att = att.max(0);
                total = total.saturating_add(att);
                min_b = min_b.min(sc);
                scratch.push((idx, sc, sc, att));
            }
            let max_bonus = if has_healthy_sampled {
                opts.exploration_ms * 0.5
            } else {
                opts.exploration_ms
            };
            let lt = (total as f64 + 2.0).ln();
            let b0 = (opts.exploration_ms * 0.5 * lt.sqrt()).min(max_bonus);
            for r in scratch.iter_mut() {
                let m = &members[r.0];
                if !m.alive || m.consecutive_fails > 0 || m.penalty >= 0.5 {
                    continue;
                }
                r.1 -= if r.3 == 0 {
                    b0
                } else {
                    (opts.exploration_ms * 0.5 * (lt / (r.3 as f64 + 1.0)).sqrt()).min(max_bonus)
                };
            }
            scratch.sort_unstable_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
            let lim = min_b * 2.0 + 50.0;
            let sticky = key
                .and_then(|k| hosts.peek(k))
                .filter(|b| {
                    now.saturating_duration_since(b.ts) <= opts.host_sticky_ttl
                        && prior_epochs
                            .get(b.idx as usize)
                            .is_some_and(|ep| b.offline_gen == ep.offline_gen)
                })
                .map(|b| b.idx as usize);
            if let Some(want) = sticky {
                if let Some(p) = scratch.iter().position(|r| r.0 == want) {
                    let sticky_base = scratch[p].2;
                    let local_healthy = tlist
                        .as_deref()
                        .and_then(|ts| {
                            ts.binary_search_by_key(&(want as u16), |x| x.0)
                                .ok()
                                .map(|i| &ts[i].1)
                        })
                        .is_none_or(|l| l.consecutive_fails == 0 && l.penalty < 0.5);
                    let healthy = members
                        .get(want)
                        .is_some_and(|m| m.alive && m.consecutive_fails == 0 && m.penalty < 0.5)
                        && local_healthy;
                    if p > 0 && healthy && sticky_base <= lim {
                        let challenger_wins = min_b <= sticky_base * (1.0 - opts.hysteresis_ratio)
                            && (sticky_base - min_b) >= opts.hysteresis_abs_ms;
                        if !challenger_wins {
                            let it = scratch.remove(p);
                            scratch.insert(0, it);
                        }
                    }
                }
            }
            if let Some(want) = *preferred {
                if let Some(p) = scratch
                    .iter()
                    .position(|r| r.0 == want)
                    .filter(|&p| p > 0 && scratch[p].2 <= lim)
                {
                    let it = scratch.remove(p);
                    scratch.insert(0, it);
                }
            }
        });
    }
}
#[inline]
fn apply_prior_offline(l: &mut MemberStats, t: Instant, fail_pen: f64) {
    l.alive = false;
    l.consecutive_fails = l.consecutive_fails.max(3);
    l.penalty = l.penalty.max(fail_pen);
    (l.last_failure, l.last_penalty_decay, l.success_since_fail) = (Some(t), Some(t), 0);
}
#[inline]
fn apply_prior_recover(l: &mut MemberStats, t: Instant) {
    if !l.alive || l.consecutive_fails > 0 {
        l.alive = true;
        l.consecutive_fails = 0;
        l.penalty *= 0.25;
        l.clamp(t);
    }
}
#[inline]
fn reconcile_local(l: &mut MemberStats, ep: &PriorEpoch, opts: &SmartOptions) {
    if l.prior_gen >= ep.prior_gen {
        return;
    }
    let fail_pen = opts.penalty_base * 4.0;
    let has_off = ep.offline_gen > l.prior_gen;
    let has_rec = ep.recover_gen > l.prior_gen;
    match (has_off, has_rec) {
        (true, true) => {
            if ep.offline_gen < ep.recover_gen {
                if let Some(t) = ep.last_offline {
                    apply_prior_offline(l, t, fail_pen);
                }
                if let Some(t) = ep.last_recover {
                    apply_prior_recover(l, t);
                }
            } else {
                if let Some(t) = ep.last_recover {
                    apply_prior_recover(l, t);
                }
                if let Some(t) = ep.last_offline {
                    apply_prior_offline(l, t, fail_pen);
                }
            }
        }
        (true, false) => {
            if let Some(t) = ep.last_offline {
                apply_prior_offline(l, t, fail_pen);
            }
        }
        (false, true) => {
            if let Some(t) = ep.last_recover {
                apply_prior_recover(l, t);
            }
        }
        (false, false) => {}
    }
    l.prior_gen = ep.prior_gen;
}
fn with_key<R>(tgt: &str, net: SmartNetwork, f: impl FnOnce(Option<&str>) -> R) -> R {
    let (t, pfx) = (
        tgt.trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.'),
        if net == SmartNetwork::Tcp { b't' } else { b'u' },
    );
    if t.is_empty() {
        return f(None);
    }
    if t.len() >= 256 {
        return f(Some(&format!("{}{}", pfx as char, t.to_ascii_lowercase())));
    }
    let mut b = [0u8; 256];
    b[0] = pfx;
    for (d, &s) in b[1..=t.len()].iter_mut().zip(t.as_bytes()) {
        *d = s.to_ascii_lowercase();
    }
    f(Some(std::str::from_utf8(&b[..=t.len()]).unwrap_or("")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_test_prior_seq_marks_sampled_member_offline_dedups_and_recovers() {
        let eng = SmartEngine::new(
            &["dead-first".into(), "healthy-second".into()],
            SmartOptions::for_mode("balanced"),
        );
        eng.record_for(
            "example.com",
            SmartNetwork::Tcp,
            "dead-first",
            Outcome::Success,
            15.0,
        );
        eng.remember_host_for("example.com", SmartNetwork::Tcp, "dead-first");
        assert!(eng.has_active_selection("dead-first"));

        // Timeout probe (ms=0, seq=1) marks both TCP and UDP offline even with samples > 0
        eng.set_url_test_prior_seq("dead-first", 0, 1);
        let tcp = eng.snapshot(SmartNetwork::Tcp);
        let udp = eng.snapshot(SmartNetwork::Udp);
        assert!(!tcp[0].alive);
        assert!(tcp[0].consecutive_fails >= 3);
        assert!(!udp[0].alive);
        assert!(!eng.is_member_healthy("dead-first"));
        assert!(!eng.has_active_selection("dead-first"));
        assert_eq!(
            eng.select_top_idx("example.com", SmartNetwork::Tcp),
            Some(1)
        );

        // Sticky host binding should have been evicted so healthy-second is picked
        let json = eng.inspect_json("Smart", "balanced", 8);
        assert!(json["buckets"].as_array().unwrap().is_empty());

        // Real-traffic success after seq=1 must NOT be clobbered when stale seq=1 is re-sent
        eng.record_for(
            "example.com",
            SmartNetwork::Tcp,
            "dead-first",
            Outcome::Success,
            20.0,
        );
        eng.set_url_test_prior_seq("dead-first", 0, 1);
        assert!(eng.is_member_healthy("dead-first"));

        // New timeout probe (seq=2) marks offline again, then positive probe (seq=3) recovers
        eng.set_url_test_prior_seq("dead-first", 0, 2);
        assert!(!eng.is_member_healthy("dead-first"));
        eng.set_url_test_prior_seq("dead-first", 32, 3);
        assert!(eng.is_member_healthy("dead-first"));
        assert!(eng.snapshot(SmartNetwork::Udp)[0].alive);
    }

    #[test]
    fn lazy_prior_reconciliation_across_unvisited_buckets_and_sticky_filtering() {
        let eng = SmartEngine::new(
            &["m0".into(), "m1".into()],
            SmartOptions::for_mode("balanced"),
        );
        // Populate two distinct target buckets + sticky bindings for m0
        for bucket in ["unvisited-a.example", "unvisited-b.example"] {
            for _ in 0..4 {
                eng.record_for(bucket, SmartNetwork::Tcp, "m0", Outcome::Success, 10.0);
                eng.record_for(bucket, SmartNetwork::Tcp, "m1", Outcome::Success, 200.0);
            }
            eng.remember_host_for(bucket, SmartNetwork::Tcp, "m0");
        }
        assert_eq!(
            eng.inspect_json("Smart", "balanced", 8)["buckets"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        // Batch prior sync: m0 goes offline (seq=1) without visiting either bucket
        eng.sync_url_test_priors(&[("m0", 0, 1), ("m1", 50, 1)]);
        // inspect_json must immediately filter out stale sticky bindings for m0
        assert!(eng.inspect_json("Smart", "balanced", 8)["buckets"]
            .as_array()
            .unwrap()
            .is_empty());
        // Selecting on unvisited-a.example lazily reconciles m0 offline and picks m1
        assert_eq!(
            eng.select_top_idx("unvisited-a.example", SmartNetwork::Tcp),
            Some(1)
        );

        // Multiple transitions before visiting unvisited-b.example: recover (seq=2), offline (seq=3), recover (seq=4)
        eng.sync_url_test_priors(&[("m0", 12, 2)]);
        // Stale sticky binding from offline_gen=0 remains filtered even after recovery
        assert!(eng.inspect_json("Smart", "balanced", 8)["buckets"]
            .as_array()
            .unwrap()
            .is_empty());
        eng.sync_url_test_priors(&[("m0", 0, 3)]);
        eng.sync_url_test_priors(&[("m0", 12, 4)]);
        assert!(eng.is_member_healthy("m0"));

        // Visiting unvisited-b.example after multiple transitions reconciles m0 to alive/healthy
        assert_eq!(
            eng.select_top_idx("unvisited-b.example", SmartNetwork::Tcp),
            Some(0)
        );
        // Re-binding sticky host on current offline_gen shows up in inspect_json
        eng.remember_host_for("unvisited-b.example", SmartNetwork::Tcp, "m0");
        assert_eq!(
            eng.inspect_json("Smart", "balanced", 8)["buckets"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
}
