use {
    parking_lot::Mutex,
    std::{
        collections::HashMap,
        hash::{BuildHasherDefault, Hasher},
        time::{Duration, Instant},
    },
};
#[derive(Default)]
struct FastHasher(u64);
impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, mut b: &[u8]) {
        const K: u64 = 0x517cc1b727220a95;
        let mut h = self.0;
        while b.len() >= 8 {
            h = (h.rotate_left(5) ^ u64::from_ne_bytes(b[..8].try_into().unwrap())).wrapping_mul(K);
            b = &b[8..];
        }
        for &x in b {
            h = (h.rotate_left(5) ^ x as u64).wrapping_mul(K);
        }
        self.0 = h;
    }
}
type FastMap<K, V> = HashMap<K, V, BuildHasherDefault<FastHasher>>;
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
    pub attempts: i32,
    pub first_byte_attempts: i32,
    pub first_byte_samples: i32,
    pub first_byte_ewma_ms: f64,
    pub first_byte_fail_rate: f64,
    jitter_prior_ms: f64,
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
}
impl Default for SmartOptions {
    fn default() -> Self {
        Self::for_mode("balanced")
    }
}
impl SmartOptions {
    pub fn for_mode(mode: &str) -> Self {
        let (r, f, g, hl, ttl, ex, rw, fw, jw) = match mode.trim().to_ascii_lowercase().as_str() {
            "latency" => (1.35, 60.0, 2.0, 180, 240, 120.0, 0.55, 0.35, 0.10),
            "stable" => (1.80, 120.0, 2.4, 600, 1800, 45.0, 0.35, 0.30, 0.35),
            _ => (1.5, 80.0, 2.0, 300, 600, 90.0, 0.45, 0.35, 0.20),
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
        }
    }
}
#[derive(Default)]
struct EngineInner {
    opts: SmartOptions,
    tags: Vec<String>,
    tag_idx: FastMap<String, usize>,
    stats: [Vec<MemberStats>; 2],
    hosts: FastMap<String, (Instant, u16)>,
    targets: FastMap<String, (Instant, Vec<(u16, MemberStats)>)>,
    preferred: Option<usize>,
    scratch: Vec<(usize, f64, f64, i32)>,
}
pub struct SmartEngine {
    inner: Mutex<EngineInner>,
}
impl SmartEngine {
    pub fn new(tags: &[String], opts: SmartOptions) -> Self {
        let e = Self {
            inner: Mutex::new(EngineInner {
                opts,
                ..Default::default()
            }),
        };
        e.sync_members(tags);
        e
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
    pub fn set_url_test_prior(&self, tag: &str, ms: u16) {
        let s = &mut *self.inner.lock();
        let Some(&i) = s.tag_idx.get(tag) else { return };
        for v in &mut s.stats {
            let m = &mut v[i];
            (m.url_test_latency_ms, m.has_url_test_prior) = (ms, ms > 0);
            if m.samples == 0 {
                if ms == 0 {
                    m.alive = false;
                } else if m.consecutive_fails == 0 {
                    m.alive = true;
                }
            }
        }
    }
    pub fn soft_fail_threshold_ms(&self, tag: &str) -> f64 {
        let s = self.inner.lock();
        s.tag_idx
            .get(tag)
            .map(|&i| &s.stats[0][i])
            .filter(|m| m.samples >= 2 && m.ewma_ms > 0.0 && m.ewma_ms.is_finite())
            .map_or(5000.0, |m| {
                (m.ewma_ms * s.opts.soft_fail_ratio).max(m.ewma_ms + s.opts.soft_fail_floor_ms)
            })
    }
    pub fn record_for(&self, tgt: &str, net: SmartNetwork, tag: &str, out: Outcome, rtt: f64) {
        self.inner.lock().update(tgt, net, tag, |m, now, o| {
            m.record(out, nonneg(rtt), now, o)
        });
    }
    pub fn record_first_byte_for(
        &self,
        tgt: &str,
        net: SmartNetwork,
        tag: &str,
        ok: bool,
        ms: f64,
    ) {
        let lat = nonneg(ms);
        self.inner.lock().update(tgt, net, tag, |m, _, _| {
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
    fn host_op(&self, host: &str, net: SmartNetwork, tag: &str, set: bool) {
        let s = &mut *self.inner.lock();
        let Some(&i) = s.tag_idx.get(tag).filter(|&&i| i <= u16::MAX as usize) else {
            return;
        };
        with_key(host, net, |k| {
            if let Some(k) = k {
                if !set {
                    if s.hosts.get(k).is_some_and(|&(_, h)| h as usize == i) {
                        s.hosts.remove(k);
                    }
                    return;
                }
                let now = Instant::now();
                if let Some(v) = s.hosts.get_mut(k) {
                    *v = (now, i as u16);
                    return;
                }
                if s.hosts.len() >= s.opts.max_hosts {
                    evict_oldest(&mut s.hosts);
                }
                s.hosts.insert(k.into(), (now, i as u16));
            }
        });
    }
    pub fn remember_host_for(&self, h: &str, n: SmartNetwork, t: &str) {
        self.host_op(h, n, t, true);
    }
    pub fn forget_host_for(&self, h: &str, n: SmartNetwork, t: &str) {
        self.host_op(h, n, t, false);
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
    pub(crate) fn order_indices(&self, h: &str, n: SmartNetwork, out: &mut Vec<usize>) {
        self.scored(h, n, |s| {
            out.clear();
            out.extend(s.scratch.iter().map(|r| r.0));
        });
    }
    pub(crate) fn select_top_idx(&self, h: &str, n: SmartNetwork) -> Option<usize> {
        self.scored(h, n, |s| s.scratch.first().map(|r| r.0))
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
    fn sync_members(&mut self, tags: &[String]) {
        let (mut map, mut nt, mut ni, mut ns) = (
            vec![None; self.tags.len()],
            Vec::new(),
            FastMap::default(),
            [Vec::new(), Vec::new()],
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
            ni.insert(t.clone(), i);
            nt.push(t.clone());
        }
        (self.tags, self.tag_idx, self.stats) = (nt, ni, ns);
        let rm = |i: &mut u16| {
            map.get(*i as usize)
                .copied()
                .flatten()
                .map(|n| *i = n)
                .is_some()
        };
        self.hosts.retain(|_, (_, i)| rm(i));
        self.preferred = self
            .preferred
            .and_then(|o| map.get(o).copied().flatten().map(usize::from));
        self.targets.retain(|_, (_, l)| {
            l.retain_mut(|(i, _)| rm(i));
            l.sort_unstable_by_key(|x| x.0);
            !l.is_empty()
        });
    }
    fn update(
        &mut self,
        tgt: &str,
        net: SmartNetwork,
        tag: &str,
        f: impl Fn(&mut MemberStats, Instant, &SmartOptions),
    ) {
        let Some(&idx) = self.tag_idx.get(tag) else {
            return;
        };
        let (now, ms) = (Instant::now(), &mut self.stats[net as usize]);
        let w = ms[idx].weight;
        f(&mut ms[idx], now, &self.opts);
        if idx > u16::MAX as usize {
            return;
        }
        with_key(tgt, net, |k| {
            if let Some(k) = k {
                if !self.targets.contains_key(k) {
                    if self.targets.len() >= self.opts.max_targets {
                        if let Some(old) = evict_oldest(&mut self.targets) {
                            self.hosts.remove(&old);
                        }
                    }
                    self.targets.insert(k.into(), (now, Vec::new()));
                }
                let v = self.targets.get_mut(k).unwrap();
                v.0 = now;
                let ts = &mut v.1;
                match ts.binary_search_by_key(&(idx as u16), |x| x.0) {
                    Ok(p) => f(&mut ts[p].1, now, &self.opts),
                    Err(p) => {
                        let mut m = MemberStats::new(tag.into(), w);
                        f(&mut m, now, &self.opts);
                        ts.insert(p, (idx as u16, m));
                    }
                }
            }
        });
    }
    fn score_rows(&mut self, host: &str, net: SmartNetwork) {
        with_key(host, net, |key| {
            let (
                now,
                EngineInner {
                    opts,
                    stats,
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
            let (mut total, mut ti, mut min_b) = (0i32, 0usize, f64::INFINITY);
            let mut tlist = key.and_then(|k| targets.get_mut(k)).map(|t| {
                t.0 = now;
                t.1.as_mut_slice()
            });
            for (idx, m) in members.iter_mut().enumerate() {
                m.decay(now, opts);
                let (mut sc, mut att) = (m.cost(now, opts), m.attempts + m.first_byte_attempts);
                if let Some(ts) = tlist.as_deref_mut() {
                    while ti < ts.len() && (ts[ti].0 as usize) < idx {
                        ti += 1;
                    }
                    att = ts
                        .get_mut(ti)
                        .filter(|x| x.0 as usize == idx)
                        .map_or(0, |(_, l)| {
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
            let (lt, mb) = ((total as f64 + 2.0).ln(), opts.exploration_ms * 2.0);
            let b0 = (opts.exploration_ms * lt.sqrt()).min(mb);
            for r in scratch.iter_mut() {
                r.1 -= if r.3 == 0 {
                    b0
                } else {
                    (opts.exploration_ms * (lt / (r.3 as f64 + 1.0)).sqrt()).min(mb)
                };
            }
            scratch.sort_unstable_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
            let (lim, sticky) = (
                min_b * 2.0 + 50.0,
                key.and_then(|k| hosts.get(k))
                    .filter(|(t, _)| now.saturating_duration_since(*t) <= opts.host_sticky_ttl)
                    .map(|(_, i)| *i as usize),
            );
            for want in [sticky, *preferred].into_iter().flatten() {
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
fn evict_oldest<V>(m: &mut FastMap<String, (Instant, V)>) -> Option<String> {
    let k = m.iter().min_by_key(|(_, v)| v.0)?.0.clone();
    m.remove(&k);
    Some(k)
}
fn with_key<R>(tgt: &str, net: SmartNetwork, f: impl FnOnce(Option<&str>) -> R) -> R {
    let (t, pfx) = (
        tgt.trim().trim_end_matches('.'),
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
