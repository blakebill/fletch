use crate::common::FastBuildHasher;
use {
    lru::LruCache,
    std::{
        collections::VecDeque,
        net::IpAddr,
        num::NonZeroUsize,
        time::{Duration, Instant},
    },
};
pub(super) type FastLru<K, V> = LruCache<K, V, FastBuildHasher>;
pub(super) const MAX_DECISIONS: usize = 128;
pub(super) const DIAL_PLAN_TOP_K: usize = 16;
#[inline]
pub(super) fn lru_cap(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n.max(1)).unwrap()
}
#[inline]
pub(super) fn nonneg(v: f64) -> f64 {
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
    pub(super) last_url_test_seq: u64,
    pub attempts: i32,
    pub first_byte_attempts: i32,
    pub first_byte_samples: i32,
    pub first_byte_ewma_ms: f64,
    pub first_byte_fail_rate: f64,
    pub throughput_samples: i32,
    pub ewma_kbps: f64,
    pub peak_kbps: f64,
    pub(super) jitter_prior_ms: f64,
    pub(super) prior_gen: u64,
}
impl MemberStats {
    pub(super) fn new(tag: String, weight: f64) -> Self {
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
    #[inline]
    pub(super) fn decayed_penalty(&self, now: Instant, o: &SmartOptions) -> f64 {
        decay_penalty_value(
            self.penalty,
            self.last_penalty_decay,
            self.last_failure,
            now,
            o.penalty_half_life,
        )
        .0
    }
    pub(super) fn decay(&mut self, now: Instant, o: &SmartOptions) {
        if self.penalty <= 0.0 {
            self.last_penalty_decay = None;
            return;
        }
        let (p, decayed) = decay_penalty_value(
            self.penalty,
            self.last_penalty_decay,
            self.last_failure,
            now,
            o.penalty_half_life,
        );
        if decayed {
            self.penalty = p;
            self.clamp(now);
        }
    }
    pub(super) fn record(&mut self, out: Outcome, rtt: f64, now: Instant, o: &SmartOptions) {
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
    #[inline]
    pub(super) fn cost_with_overrides(
        &self,
        now: Instant,
        o: &SmartOptions,
        alive: bool,
        consecutive_fails: i32,
        penalty: f64,
    ) -> f64 {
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
            + penalty * 100.0
            + consecutive_fails as f64 * 180.0
            + if alive { 0.0 } else { 2000.0 })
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
pub(super) struct SmartDecisionEvent {
    pub(super) sequence: u64,
    pub(super) timestamp: i64,
    pub(super) group: String,
    pub(super) bucket: String,
    pub(super) raw_host: String,
    pub(super) network: SmartNetwork,
    pub(super) selected: String,
    pub(super) previous: Option<String>,
    pub(super) reason: String,
    pub(super) selected_cost: Option<f64>,
    pub(super) previous_cost: Option<f64>,
    pub(super) rtt_ms: Option<f64>,
    pub(super) throughput_kbps: Option<f64>,
}
impl SmartDecisionEvent {
    pub(super) fn to_json(&self, fallback_group: &str) -> serde_json::Value {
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
pub(super) struct HostBinding {
    pub(super) ts: Instant,
    pub(super) idx: u16,
    pub(super) offline_gen: u64,
}
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct PriorEpoch {
    pub(super) prior_gen: u64,
    pub(super) offline_gen: u64,
    pub(super) recover_gen: u64,
    pub(super) last_offline: Option<Instant>,
    pub(super) last_recover: Option<Instant>,
}
#[doc(hidden)]
pub struct SmartDialPlan {
    pub order: Vec<usize>,
    pub hedge_delay: Duration,
    pub soft_fail_thresholds: Vec<f64>,
}
#[derive(Clone, Copy)]
pub(super) struct ScoreRow {
    pub(super) idx: usize,
    pub(super) score: f64,
    pub(super) base: f64,
    pub(super) att: i32,
    pub(super) healthy: bool,
}
#[inline]
pub(super) fn cmp_score_row(a: &ScoreRow, b: &ScoreRow) -> std::cmp::Ordering {
    a.score.total_cmp(&b.score).then_with(|| a.idx.cmp(&b.idx))
}
#[derive(Clone, Copy)]
pub(super) struct LocalEffective {
    pub(super) alive: bool,
    pub(super) consecutive_fails: i32,
    pub(super) penalty: f64,
}
pub(super) struct DecisionLog {
    pub(super) last_selected: FastLru<String, String>,
    pub(super) decisions: VecDeque<SmartDecisionEvent>,
    pub(super) decision_seq: u64,
    pub(super) group_name: String,
}
impl DecisionLog {
    pub(super) fn new(opts: &SmartOptions) -> Self {
        Self {
            last_selected: LruCache::with_hasher(lru_cap(opts.max_hosts.max(64)), FastBuildHasher),
            decisions: VecDeque::new(),
            decision_seq: 0,
            group_name: String::new(),
        }
    }
    pub(super) fn push_decision(&mut self, mut ev: SmartDecisionEvent) {
        self.decision_seq = self.decision_seq.saturating_add(1);
        ev.sequence = self.decision_seq;
        ev.timestamp = crate::common::unix_ms();
        if self.decisions.len() >= MAX_DECISIONS {
            self.decisions.pop_front();
        }
        self.decisions.push_back(ev);
    }
    pub(super) fn decisions_json_inner(&self, group: &str, limit: usize) -> Vec<serde_json::Value> {
        self.decisions
            .iter()
            .rev()
            .take(limit)
            .map(|ev| ev.to_json(group))
            .collect()
    }
}
pub(super) struct BaseRowStats {
    pub(super) sticky: Option<usize>,
    pub(super) sticky_local_healthy: bool,
    pub(super) total: i32,
    pub(super) min_b: f64,
    pub(super) has_healthy_sampled: bool,
}
#[inline]
pub(super) fn decay_penalty_value(
    penalty: f64,
    last_decay: Option<Instant>,
    last_fail: Option<Instant>,
    now: Instant,
    half_life: Duration,
) -> (f64, bool) {
    if penalty <= 0.0 {
        return (0.0, false);
    }
    let Some(el) = last_decay
        .or(last_fail)
        .map(|t| now.saturating_duration_since(t))
        .filter(|e| !e.is_zero())
    else {
        return (penalty, false);
    };
    let p = penalty * 0.5_f64.powf(el.as_secs_f64() / half_life.as_secs_f64().max(1.0));
    (if p < 0.05 { 0.0 } else { p }, true)
}
#[derive(Clone, Copy)]
pub(super) struct PriorHealthState {
    pub(super) alive: bool,
    pub(super) consecutive_fails: i32,
    pub(super) penalty: f64,
    last_failure: Option<Instant>,
    last_penalty_decay: Option<Instant>,
    success_since_fail: i32,
}
impl PriorHealthState {
    #[inline]
    pub(super) fn from_member(m: &MemberStats) -> Self {
        Self {
            alive: m.alive,
            consecutive_fails: m.consecutive_fails,
            penalty: m.penalty,
            last_failure: m.last_failure,
            last_penalty_decay: m.last_penalty_decay,
            success_since_fail: m.success_since_fail,
        }
    }
    #[inline]
    pub(super) fn write_back(self, m: &mut MemberStats) {
        m.alive = self.alive;
        m.consecutive_fails = self.consecutive_fails;
        m.penalty = self.penalty;
        m.last_failure = self.last_failure;
        m.last_penalty_decay = self.last_penalty_decay;
        m.success_since_fail = self.success_since_fail;
    }
    #[inline]
    pub(super) fn apply_offline(&mut self, t: Instant, fail_pen: f64) {
        self.alive = false;
        self.consecutive_fails = self.consecutive_fails.max(3);
        self.penalty = self.penalty.max(fail_pen);
        (
            self.last_failure,
            self.last_penalty_decay,
            self.success_since_fail,
        ) = (Some(t), Some(t), 0);
    }
    #[inline]
    pub(super) fn apply_recover(&mut self, t: Instant) {
        if !self.alive || self.consecutive_fails > 0 {
            self.alive = true;
            self.consecutive_fails = 0;
            self.penalty *= 0.25;
            if self.penalty < 0.05 {
                (self.penalty, self.last_penalty_decay) = (0.0, None);
            } else {
                self.last_penalty_decay = Some(t);
            }
        }
    }
    #[inline]
    pub(super) fn reconcile_epoch(
        &mut self,
        local_prior_gen: u64,
        ep: &PriorEpoch,
        opts: &SmartOptions,
    ) {
        if local_prior_gen >= ep.prior_gen {
            return;
        }
        let fail_pen = opts.penalty_base * 4.0;
        let off = (ep.offline_gen > local_prior_gen)
            .then_some(ep.last_offline)
            .flatten();
        let rec = (ep.recover_gen > local_prior_gen)
            .then_some(ep.last_recover)
            .flatten();
        if ep.offline_gen < ep.recover_gen {
            if let Some(t) = off {
                self.apply_offline(t, fail_pen);
            }
            if let Some(t) = rec {
                self.apply_recover(t);
            }
        } else {
            if let Some(t) = rec {
                self.apply_recover(t);
            }
            if let Some(t) = off {
                self.apply_offline(t, fail_pen);
            }
        }
    }
}
#[inline]
pub(super) fn effective_local(
    l: &MemberStats,
    ep: &PriorEpoch,
    now: Instant,
    opts: &SmartOptions,
) -> LocalEffective {
    let mut state = PriorHealthState::from_member(l);
    state.reconcile_epoch(l.prior_gen, ep, opts);
    let eff_penalty = decay_penalty_value(
        state.penalty,
        state.last_penalty_decay,
        state.last_failure,
        now,
        opts.penalty_half_life,
    )
    .0;
    LocalEffective {
        alive: state.alive,
        consecutive_fails: state.consecutive_fails,
        penalty: eff_penalty,
    }
}
#[inline]
pub(super) fn reset_member_on_egress_change(m: &mut MemberStats) {
    m.penalty *= 0.25;
    if m.penalty < 0.05 {
        m.penalty = 0.0;
        m.last_penalty_decay = None;
    }
    m.alive = true;
    m.consecutive_fails = m.consecutive_fails.min(1);
}
#[inline]
pub(super) fn apply_prior_offline(l: &mut MemberStats, t: Instant, fail_pen: f64) {
    let mut state = PriorHealthState::from_member(l);
    state.apply_offline(t, fail_pen);
    state.write_back(l);
}
#[inline]
pub(super) fn apply_prior_recover(l: &mut MemberStats, t: Instant) {
    let mut state = PriorHealthState::from_member(l);
    state.apply_recover(t);
    state.write_back(l);
}
#[inline]
pub(super) fn reconcile_local(l: &mut MemberStats, ep: &PriorEpoch, opts: &SmartOptions) {
    if l.prior_gen >= ep.prior_gen {
        return;
    }
    let mut state = PriorHealthState::from_member(l);
    state.reconcile_epoch(l.prior_gen, ep, opts);
    state.write_back(l);
    l.prior_gen = ep.prior_gen;
}
pub(super) fn with_key<R>(tgt: &str, net: SmartNetwork, f: impl FnOnce(Option<&str>) -> R) -> R {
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
