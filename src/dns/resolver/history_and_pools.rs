use super::*;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsQueryRecord {
    pub id: u64,
    pub time: String,
    pub domain: String,
    pub qtype: String,
    pub source: String,
    pub answers: Vec<String>,
    pub upstream: String,
    pub latency_ms: u64,
    pub cached: bool,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsRecordsSnapshot {
    pub fake_ip_enabled: bool,
    pub cache_count: usize,
    pub fake_ip_count: usize,
    pub total_queries: u64,
    pub cache_hits: u64,
    pub fake_ip_hits: u64,
    pub error_count: u64,
    pub records: Vec<DnsQueryRecord>,
}
#[derive(Clone)]
pub(super) enum Ans {
    Empty,
    One(IpAddr),
    Ips(Vec<IpAddr>),
    Strs(Vec<String>),
}
impl Ans {
    pub(super) fn from_ips(ips: &[IpAddr], qt: u16) -> Self {
        let mut it = ips
            .iter()
            .copied()
            .filter(|ip| qt == 0 || matches!((qt, ip), (1, V4(_)) | (28, V6(_))));
        match (it.next(), it.next()) {
            (None, _) => Self::Empty,
            (Some(a), None) => Self::One(a),
            (Some(a), Some(b)) => Self::Ips([a, b].into_iter().chain(it).collect()),
        }
    }
}
#[derive(Clone)]
pub(super) struct Rec {
    pub(super) id: u64,
    pub(super) unix_ms: i64,
    pub(super) dom_buf: [u8; 64],
    pub(super) dom_len: u8,
    pub(super) dom_heap: Option<Box<str>>,
    pub(super) qtype: u16,
    pub(super) source: &'static str,
    pub(super) answers: Ans,
    pub(super) up: Cow<'static, str>,
    pub(super) lat_ms: u32,
    pub(super) cached: bool,
}
impl Rec {
    fn domain_str(&self) -> &str {
        match self.dom_heap.as_deref() {
            Some(s) => s,
            None => std::str::from_utf8(&self.dom_buf[..self.dom_len as usize]).unwrap_or(""),
        }
    }
    fn qtype_cow(&self) -> Cow<'static, str> {
        match self.qtype {
            0 => Cow::Borrowed("HOST"),
            1 => Cow::Borrowed("A"),
            28 => Cow::Borrowed("AAAA"),
            64 => Cow::Borrowed("SVCB"),
            65 => Cow::Borrowed("HTTPS"),
            o => Cow::Owned(RT::from(o).to_string()),
        }
    }
}
#[derive(Default)]
pub(super) struct History {
    pub(super) ring: Vec<Rec>,
    pub(super) head: usize,
    pub(super) len: usize,
}
#[derive(Clone)]
pub(super) struct CacheEnt {
    pub(super) ips: Arc<[IpAddr]>,
    pub(super) rc: RC,
    pub(super) exp: Instant,
    pub(super) stale: Instant,
    pub(super) refresh_at: Instant,
    pub(super) cfg_gen: u64,
}
/// Expired positive answers (TTL >= 30 s) stay servable for this long while a background
/// refresh runs (RFC 8767 serve-stale / optimistic caching).
pub(super) const CACHE_STALE_SERVE: Duration = Duration::from_secs(300);
/// TTL handed to clients for a stale answer so they re-ask once the refresh has landed.
pub(super) const CACHE_STALE_REPLY_TTL: u32 = 1;
/// Backoff between background refresh attempts for the same entry.
pub(super) const CACHE_REFRESH_RETRY: Duration = Duration::from_secs(5);
pub(super) struct CacheHit {
    pub(super) ips: Arc<[IpAddr]>,
    pub(super) rc: RC,
    pub(super) ttl: u32,
    pub(super) stale: bool,
    /// This caller won the (backoff-guarded) right to start a background refresh.
    pub(super) refresh: bool,
}
#[derive(Clone, Default)]
pub(super) struct UpHealth {
    pub(super) fails: u32,
    pub(super) cd: Option<Instant>,
    pub(super) ewma: Option<u32>,
}
pub(super) type DohH2 = http2::SendRequest<Full<Bytes>>;
pub(super) type DohGen = (u64, u64, u64);
pub(super) type DialKey = (DohGen, String);
#[derive(Clone)]
pub(super) enum DohDialOut {
    H2(DohH2),
    Http1,
}
pub(super) type DohDialRes = std::result::Result<DohDialOut, String>;
pub(super) type QuicDialRes = std::result::Result<Arc<DnsQuicSession>, String>;
pub(super) type MuxDialRes<C> = std::result::Result<C, String>;
pub(super) struct PoolState<E, R> {
    pub(super) entries: HashMap<String, E>,
    pub(super) inflight: HashMap<DialKey, watch::Receiver<Option<R>>>,
    pub(super) next_id: u64,
}
impl<E, R> Default for PoolState<E, R> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            inflight: HashMap::new(),
            next_id: 0,
        }
    }
}
pub(super) enum PoolSlot<'a, P, E, R> {
    Pooled(P),
    Wait(watch::Receiver<Option<R>>),
    Lead(Option<DialGuard<'a, E, R>>),
}
impl<E, R> PoolState<E, R> {
    pub(super) fn alloc_id(&mut self) -> u64 {
        self.next_id = self.next_id.wrapping_add(1);
        self.next_id
    }
    pub(super) fn drain_all(&mut self) -> HashMap<String, E> {
        self.inflight.clear();
        std::mem::take(&mut self.entries)
    }
    pub(super) fn acquire_slot<'a, P>(
        pool_lock: &'a Mutex<Self>,
        use_pool: bool,
        gen: DohGen,
        key: &str,
        now: Instant,
        try_reuse: impl FnOnce(&mut E, Instant) -> Option<P>,
    ) -> PoolSlot<'a, P, E, R> {
        if !use_pool {
            return PoolSlot::Lead(None);
        }
        let mut pool = pool_lock.lock();
        if let Some(p) = pool.entries.get_mut(key).and_then(|e| try_reuse(e, now)) {
            return PoolSlot::Pooled(p);
        }
        let dial_key = (gen, key.to_string());
        if let Some(rx) = pool.inflight.get(&dial_key) {
            PoolSlot::Wait(rx.clone())
        } else {
            let (tx, rx) = watch::channel(None);
            pool.inflight.insert(dial_key.clone(), rx);
            PoolSlot::Lead(Some(DialGuard::new(pool_lock, dial_key, tx)))
        }
    }
    pub(super) fn prune_for_insert(
        &mut self,
        key: &str,
        now: Instant,
        is_fresh: impl Fn(&E, Instant) -> bool,
        idle_of: impl Fn(&E) -> Instant,
        to_drop: &mut Vec<E>,
    ) {
        let stale_keys: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, e)| !is_fresh(e, now))
            .map(|(k, _)| k.clone())
            .collect();
        for k in stale_keys {
            if let Some(old) = self.entries.remove(&k) {
                to_drop.push(old);
            }
        }
        if self.entries.len() >= DOH_MAX && !self.entries.contains_key(key) {
            if let Some(ev) = self
                .entries
                .iter()
                .min_by_key(|x| idle_of(x.1))
                .map(|x| x.0.clone())
            {
                if let Some(old) = self.entries.remove(&ev) {
                    to_drop.push(old);
                }
            }
        }
    }
}
pub(super) struct DialGuard<'a, E, R> {
    pool: &'a Mutex<PoolState<E, R>>,
    key: DialKey,
    tx: Option<watch::Sender<Option<R>>>,
}
impl<'a, E, R> DialGuard<'a, E, R> {
    pub(super) fn new(
        pool: &'a Mutex<PoolState<E, R>>,
        key: DialKey,
        tx: watch::Sender<Option<R>>,
    ) -> Self {
        Self {
            pool,
            key,
            tx: Some(tx),
        }
    }
    pub(super) fn take_for_locked_publish(
        &mut self,
        state: &mut PoolState<E, R>,
    ) -> Option<watch::Sender<Option<R>>> {
        let tx = self.tx.take()?;
        state.inflight.remove(&self.key);
        Some(tx)
    }
    pub(super) fn done(&mut self, res: R) {
        if let Some(tx) = self.tx.take() {
            self.pool.lock().inflight.remove(&self.key);
            let _ = tx.send(Some(res));
        }
    }
}
impl<E, R> Drop for DialGuard<'_, E, R> {
    fn drop(&mut self) {
        if self.tx.is_some() {
            self.pool.lock().inflight.remove(&self.key);
        }
    }
}
pub(super) struct PooledDoh {
    pub(super) id: u64,
    pub(super) s: DohH2,
    pub(super) exp: Instant,
    pub(super) idle: Instant,
    pub(super) g: DohGen,
}
pub(super) struct DnsQuicSession {
    pub(super) ep: quinn::Endpoint,
    pub(super) conn: quinn::Connection,
    pub(super) _h3_ctrl: Option<quinn::SendStream>,
    pub(super) relay_cancel: Option<tokio_util::sync::CancellationToken>,
}
impl Drop for DnsQuicSession {
    fn drop(&mut self) {
        if let Some(c) = self.relay_cancel.take() {
            c.cancel();
        }
        self.ep.close(0u32.into(), b"evict");
    }
}
pub(super) struct PooledDnsQuic {
    pub(super) sess: Arc<DnsQuicSession>,
    pub(super) exp: Instant,
    pub(super) idle: Instant,
    pub(super) g: DohGen,
}
pub(super) struct PooledDnsMux<C> {
    pub(super) id: u64,
    pub(super) conn: C,
    pub(super) exp: Instant,
    pub(super) idle: Instant,
    pub(super) g: DohGen,
}
pub(super) struct H3Cooldown {
    pub(super) fails: u32,
    pub(super) until: Instant,
    pub(super) g: DohGen,
    pub(super) probing: bool,
}
#[derive(Clone, Copy)]
pub(super) enum DnsTlsKind {
    Dot,
    Doh,
    Doq,
    Doh3,
}
#[derive(Clone)]
pub(super) struct FOut {
    pub(super) ips: Arc<[IpAddr]>,
    pub(super) src: &'static str,
    pub(super) up: String,
    pub(super) rc: RC,
    pub(super) ttl: u32,
}
pub(super) type FRes = std::result::Result<FOut, String>;
pub(super) type FMap = Mutex<HashMap<String, watch::Receiver<Option<FRes>>>>;
pub(super) struct Fg<'a>(
    pub(super) &'a FMap,
    pub(super) String,
    pub(super) Option<watch::Sender<Option<FRes>>>,
);
impl Fg<'_> {
    pub(super) fn done(&mut self, r: FRes) {
        if let Some(tx) = self.2.take() {
            self.0.lock().remove(&self.1);
            let _ = tx.send(Some(r));
        }
    }
}
impl Drop for Fg<'_> {
    fn drop(&mut self) {
        if self.2.is_some() {
            self.0.lock().remove(&self.1);
        }
    }
}

pub(super) type DnsRecordsCacheKey = (u64, u64, bool, usize, usize, u64, u64, u64, u64);

impl DnsResolver {
    pub fn clear_records(&self) {
        let mut h = self.history.lock();
        h.head = 0;
        h.len = 0;
        self.hist_clear_gen.fetch_add(1, AcqRel);
    }
    pub fn records_snapshot(&self) -> DnsRecordsSnapshot {
        let cache_count = self.cache.lock().len();
        let fake_ip_count = self.fakeip.len();
        let snapshot_recs: Vec<Rec> = {
            let h = self.history.lock();
            let mut v = Vec::with_capacity(h.len);
            for k in (0..h.len).rev() {
                v.push(h.ring[(h.head + k) % MAX_REC].clone());
            }
            v
        };
        let total_queries = self.hist_total.load(Relaxed);
        let cache_hits = self.hist_cache_hits.load(Relaxed);
        let fake_ip_hits = self.hist_fake_hits.load(Relaxed);
        let error_count = self.hist_errors.load(Relaxed);
        let records = snapshot_recs
            .into_iter()
            .map(|r| {
                let domain = r.domain_str().to_owned();
                let qtype = r.qtype_cow().into_owned();
                let answers = match r.answers {
                    Ans::Empty => vec![],
                    Ans::One(i) => vec![i.to_string()],
                    Ans::Strs(s) => s,
                    Ans::Ips(v) => v.iter().map(ToString::to_string).collect(),
                };
                DnsQueryRecord {
                    id: r.id,
                    domain,
                    source: r.source.into(),
                    answers,
                    qtype,
                    time: chrono::DateTime::from_timestamp_millis(r.unix_ms)
                        .unwrap_or(chrono::DateTime::UNIX_EPOCH)
                        .to_rfc3339(),
                    upstream: r.up.into_owned(),
                    latency_ms: r.lat_ms as u64,
                    cached: r.cached,
                }
            })
            .collect();
        DnsRecordsSnapshot {
            fake_ip_enabled: self.fakeip.is_enabled(),
            cache_count,
            fake_ip_count,
            total_queries,
            cache_hits,
            fake_ip_hits,
            error_count,
            records,
        }
    }
    fn records_cache_key(&self) -> DnsRecordsCacheKey {
        (
            self.hist_next_id.load(Acquire),
            self.hist_clear_gen.load(Acquire),
            self.fakeip.is_enabled(),
            self.cache.lock().len(),
            self.fakeip.len(),
            self.hist_total.load(Relaxed),
            self.hist_cache_hits.load(Relaxed),
            self.hist_fake_hits.load(Relaxed),
            self.hist_errors.load(Relaxed),
        )
    }
    pub fn records_json_bytes(&self) -> Bytes {
        struct DisplayStr<'a, T>(&'a T);
        impl<T: std::fmt::Display> Serialize for DisplayStr<'_, T> {
            fn serialize<S: serde::Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                serializer.collect_str(self.0)
            }
        }
        struct TimestampRef(i64);
        impl Serialize for TimestampRef {
            fn serialize<S: serde::Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                use chrono::{Datelike, Timelike};
                let dt = chrono::DateTime::from_timestamp_millis(self.0)
                    .unwrap_or(chrono::DateTime::UNIX_EPOCH);
                let year = dt.year();
                if !(0..=9999).contains(&year) {
                    return serializer.serialize_str(&dt.to_rfc3339());
                }
                let sub_ms = dt.timestamp_subsec_millis();
                if sub_ms == 0 {
                    serializer.collect_str(&format_args!(
                        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}+00:00",
                        year,
                        dt.month(),
                        dt.day(),
                        dt.hour(),
                        dt.minute(),
                        dt.second()
                    ))
                } else {
                    serializer.collect_str(&format_args!(
                        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}+00:00",
                        year,
                        dt.month(),
                        dt.day(),
                        dt.hour(),
                        dt.minute(),
                        dt.second(),
                        sub_ms
                    ))
                }
            }
        }
        struct AnsRef<'a>(&'a Ans);
        impl Serialize for AnsRef<'_> {
            fn serialize<S: serde::Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                use serde::ser::SerializeSeq;
                match self.0 {
                    Ans::Empty => serializer.serialize_seq(Some(0))?.end(),
                    Ans::One(ip) => {
                        let mut seq = serializer.serialize_seq(Some(1))?;
                        seq.serialize_element(&DisplayStr(ip))?;
                        seq.end()
                    }
                    Ans::Strs(s) => {
                        let mut seq = serializer.serialize_seq(Some(s.len()))?;
                        for item in s {
                            seq.serialize_element(item.as_str())?;
                        }
                        seq.end()
                    }
                    Ans::Ips(v) => {
                        let mut seq = serializer.serialize_seq(Some(v.len()))?;
                        for ip in v {
                            seq.serialize_element(&DisplayStr(ip))?;
                        }
                        seq.end()
                    }
                }
            }
        }
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct DnsQueryRecordRef<'a> {
            id: u64,
            time: TimestampRef,
            domain: &'a str,
            qtype: Cow<'static, str>,
            source: &'a str,
            answers: AnsRef<'a>,
            upstream: &'a str,
            latency_ms: u64,
            cached: bool,
        }
        struct HistoryRef<'a>(&'a History);
        impl Serialize for HistoryRef<'_> {
            fn serialize<S: serde::Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                use serde::ser::SerializeSeq;
                let h = self.0;
                let mut seq = serializer.serialize_seq(Some(h.len))?;
                for k in (0..h.len).rev() {
                    let r = &h.ring[(h.head + k) % MAX_REC];
                    seq.serialize_element(&DnsQueryRecordRef {
                        id: r.id,
                        time: TimestampRef(r.unix_ms),
                        domain: r.domain_str(),
                        qtype: r.qtype_cow(),
                        source: r.source,
                        answers: AnsRef(&r.answers),
                        upstream: r.up.as_ref(),
                        latency_ms: r.lat_ms as u64,
                        cached: r.cached,
                    })?;
                }
                seq.end()
            }
        }
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct DnsRecordsSnapshotRef<'a> {
            fake_ip_enabled: bool,
            cache_count: usize,
            fake_ip_count: usize,
            total_queries: u64,
            cache_hits: u64,
            fake_ip_hits: u64,
            error_count: u64,
            records: HistoryRef<'a>,
        }

        let key_before = self.records_cache_key();
        if let Some((cached_key, cached_bytes)) = self.records_json_cache.read().as_ref() {
            if *cached_key == key_before {
                return cached_bytes.clone();
            }
        }

        let (
            _,
            _,
            fake_ip_enabled,
            cache_count,
            fake_ip_count,
            total_queries,
            cache_hits,
            fake_ip_hits,
            error_count,
        ) = key_before;
        let bytes = {
            let h = self.history.lock();
            let mut buf = Vec::with_capacity(160 + h.len * 192);
            let _ = serde_json::to_writer(
                &mut buf,
                &DnsRecordsSnapshotRef {
                    fake_ip_enabled,
                    cache_count,
                    fake_ip_count,
                    total_queries,
                    cache_hits,
                    fake_ip_hits,
                    error_count,
                    records: HistoryRef(&h),
                },
            );
            if buf.is_empty() {
                Bytes::from_static(
                    b"{\"fakeIpEnabled\":false,\"cacheCount\":0,\"fakeIpCount\":0,\"totalQueries\":0,\"cacheHits\":0,\"fakeIpHits\":0,\"errorCount\":0,\"records\":[]}",
                )
            } else {
                Bytes::from(buf)
            }
        };

        let key_after = self.records_cache_key();
        if key_after == key_before && self.hist_commit_id.load(Acquire) == key_before.0 {
            let mut slot = self.records_json_cache.write();
            if slot
                .as_ref()
                .is_none_or(|(k, _)| (k.0, k.1) <= (key_before.0, key_before.1))
            {
                *slot = Some((key_before, bytes.clone()));
            }
        }
        bytes
    }
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn rec_q(
        &self,
        dom: &str,
        qt: u16,
        src: &'static str,
        ans: Ans,
        up: impl Into<Cow<'static, str>>,
        lat: u64,
        cached: bool,
    ) {
        let id = self.hist_next_id.fetch_add(1, Relaxed).wrapping_add(1);
        self.hist_total.fetch_add(1, Relaxed);
        if cached {
            self.hist_cache_hits.fetch_add(1, Relaxed);
        }
        if src == "fake-ip" {
            self.hist_fake_hits.fetch_add(1, Relaxed);
        }
        if src == "error" {
            self.hist_errors.fetch_add(1, Relaxed);
        }
        let unix_ms = if (id & 63) == 1 {
            let m = crate::common::unix_ms();
            self.cached_unix_ms.store(m, Relaxed);
            m
        } else {
            self.cached_unix_ms.load(Relaxed)
        };
        let up_cow = up.into();
        let lat_ms = lat.min(u32::MAX as u64) as u32;
        let db = dom.as_bytes();
        let dom_heap = if db.len() > 64 {
            Some(Box::<str>::from(dom))
        } else {
            None
        };
        let evicted = {
            let mut h = self.history.lock();
            let idx = if h.len < MAX_REC {
                let i = (h.head + h.len) % MAX_REC;
                h.len += 1;
                i
            } else {
                let i = h.head;
                h.head = if i + 1 == MAX_REC { 0 } else { i + 1 };
                i
            };
            let s = &mut h.ring[idx];
            s.id = id;
            s.unix_ms = unix_ms;
            s.qtype = qt;
            s.source = src;
            s.cached = cached;
            s.lat_ms = lat_ms;
            let old_ans = std::mem::replace(&mut s.answers, ans);
            let old_up = std::mem::replace(&mut s.up, up_cow);
            let old_dom = if db.len() <= 64 {
                s.dom_buf[..db.len()].copy_from_slice(db);
                s.dom_len = db.len() as u8;
                s.dom_heap.take()
            } else {
                s.dom_len = 0;
                std::mem::replace(&mut s.dom_heap, dom_heap)
            };
            self.hist_commit_id.fetch_add(1, Release);
            (old_ans, old_up, old_dom)
        };
        drop(evicted);
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn rec_ips(
        &self,
        d: &str,
        q: u16,
        s: &'static str,
        i: &[IpAddr],
        u: impl Into<Cow<'static, str>>,
        l: u64,
        c: bool,
    ) {
        self.rec_q(d, q, s, Ans::from_ips(i, q), u, l, c);
    }
    pub(super) fn rec_err(&self, d: &str, qt: u16, srvs: &[Spec], t: Instant) {
        self.rec_q(
            d,
            qt,
            "error",
            Ans::Empty,
            srv_lbl(srvs),
            ms_since(t),
            false,
        );
    }
}
