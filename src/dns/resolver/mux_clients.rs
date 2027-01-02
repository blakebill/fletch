use super::*;
use crate::common::{is_transient_udp_err, TargetAddr};
use crate::proxy::PacketRelay;
use hickory_proto::op::Message;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{atomic::Ordering::*, Arc};
use std::time::{Duration, Instant};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
const MAX_STREAM_INFLIGHT: usize = 64;

trait MuxPendingState {
    type Waiters;
    fn closed_err(&self) -> Option<&str>;
    fn fail_locked(&mut self, err: &str) -> Self::Waiters;
    fn notify_failed(waiters: Self::Waiters, err: &str);
}

struct MuxShared<P> {
    closed: AtomicBool,
    cancel: CancellationToken,
    pending: Mutex<P>,
}

impl<P> MuxShared<P> {
    fn new(pending: P) -> Arc<Self> {
        Arc::new(Self {
            closed: AtomicBool::new(false),
            cancel: CancellationToken::new(),
            pending: Mutex::new(pending),
        })
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Acquire) || self.cancel.is_cancelled()
    }
}

impl<P: MuxPendingState> MuxShared<P> {
    fn closed_error(&self, lbl: &str) -> anyhow::Error {
        let msg = self
            .pending
            .lock()
            .closed_err()
            .unwrap_or("connection closed")
            .to_owned();
        anyhow!("{lbl} {msg}")
    }

    fn fail_all(&self, err: String) {
        self.closed.store(true, Release);
        let waiters = self.pending.lock().fail_locked(&err);
        P::notify_failed(waiters, &err);
        self.cancel.cancel();
    }
}

struct MuxClientInner<T, P> {
    io: T,
    sem: Arc<tokio::sync::Semaphore>,
    shared: Arc<MuxShared<P>>,
}

impl<T, P> Drop for MuxClientInner<T, P> {
    fn drop(&mut self) {
        self.shared.cancel.cancel();
    }
}

struct MuxPending {
    closed_err: Option<String>,
    next_id: u16,
    waiters: HashMap<u16, tokio::sync::oneshot::Sender<std::result::Result<Vec<u8>, String>>>,
}

impl MuxPendingState for MuxPending {
    type Waiters = HashMap<u16, tokio::sync::oneshot::Sender<std::result::Result<Vec<u8>, String>>>;

    fn closed_err(&self) -> Option<&str> {
        self.closed_err.as_deref()
    }

    fn fail_locked(&mut self, err: &str) -> Self::Waiters {
        if self.closed_err.is_none() {
            self.closed_err = Some(err.to_owned());
        }
        std::mem::take(&mut self.waiters)
    }

    fn notify_failed(waiters: Self::Waiters, err: &str) {
        for (_, tx) in waiters {
            let _ = tx.send(Err(err.to_owned()));
        }
    }
}

#[derive(Clone)]
pub(super) struct DnsMuxClient {
    inner: Arc<MuxClientInner<tokio::sync::mpsc::Sender<Vec<u8>>, MuxPending>>,
}

struct PendingGuard<'a> {
    shared: &'a MuxShared<MuxPending>,
    wire_id: u16,
    armed: bool,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.shared.pending.lock().waiters.remove(&self.wire_id);
        }
    }
}

impl DnsMuxClient {
    pub(super) fn spawn<S: DnsStream>(stream: S) -> Self {
        let (mut rd, mut wr) = tokio::io::split(stream);
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(MAX_STREAM_INFLIGHT);
        let shared = MuxShared::new(MuxPending {
            closed_err: None,
            next_id: rand::random::<u16>(),
            waiters: HashMap::new(),
        });

        let wr_shared = shared.clone();
        tokio::spawn(async move {
            loop {
                let first = tokio::select! {
                    biased;
                    _ = wr_shared.cancel.cancelled() => break,
                    f = rx.recv() => match f {
                        Some(frame) => frame,
                        None => break,
                    }
                };
                let mut batch = first;
                while let Ok(next_frame) = rx.try_recv() {
                    batch.extend_from_slice(&next_frame);
                }
                let write_res: std::io::Result<()> = tokio::select! {
                    biased;
                    _ = wr_shared.cancel.cancelled() => break,
                    r = async {
                        wr.write_all(&batch).await?;
                        wr.flush().await
                    } => r,
                };
                if let Err(e) = write_res {
                    wr_shared.fail_all(format!("write error: {e}"));
                    break;
                }
            }
            wr_shared.cancel.cancel();
        });

        let rd_shared = shared.clone();
        tokio::spawn(async move {
            loop {
                let mut len_buf = [0u8; 2];
                let read_len = tokio::select! {
                    biased;
                    _ = rd_shared.cancel.cancelled() => break,
                    r = rd.read_exact(&mut len_buf) => r,
                };
                if let Err(e) = read_len {
                    rd_shared.fail_all(format!("read error: {e}"));
                    break;
                }
                let rlen = u16::from_be_bytes(len_buf) as usize;
                if rlen < 12 {
                    rd_shared.fail_all(format!("short DNS frame ({rlen}B)"));
                    break;
                }
                let mut buf = vec![0u8; rlen];
                let read_body = tokio::select! {
                    biased;
                    _ = rd_shared.cancel.cancelled() => break,
                    r = rd.read_exact(&mut buf) => r,
                };
                if let Err(e) = read_body {
                    rd_shared.fail_all(format!("read body error: {e}"));
                    break;
                }
                let wire_id = u16::from_be_bytes([buf[0], buf[1]]);
                let waiter = rd_shared.pending.lock().waiters.remove(&wire_id);
                if let Some(resp_tx) = waiter {
                    let _ = resp_tx.send(Ok(buf));
                }
            }
        });

        Self {
            inner: Arc::new(MuxClientInner {
                io: tx,
                sem: Arc::new(tokio::sync::Semaphore::new(MAX_STREAM_INFLIGHT)),
                shared,
            }),
        }
    }

    pub(super) fn is_closed(&self) -> bool {
        self.inner.shared.is_closed()
    }

    pub(super) async fn exchange(&self, req: &[u8], lbl: &str) -> Result<(Vec<u8>, Message)> {
        if req.len() < 2 {
            bail!("{lbl} short request");
        }
        let n = u16::try_from(req.len()).map_err(|_| anyhow!("{lbl} >64KiB"))?;
        let orig_id = [req[0], req[1]];
        if self.is_closed() {
            return Err(self.inner.shared.closed_error(lbl));
        }

        let mut buf = timed(3000, lbl, async {
            let _permit = tokio::select! {
                biased;
                _ = self.inner.shared.cancel.cancelled() => {
                    return Err(self.inner.shared.closed_error(lbl));
                }
                p = self.inner.sem.acquire() => p.map_err(|_| anyhow!("{lbl} semaphore closed"))?,
            };

            let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
            let wire_id = {
                let mut p = self.inner.shared.pending.lock();
                if let Some(err) = &p.closed_err {
                    bail!("{lbl} {err}");
                }
                let mut cand = p.next_id;
                let mut chosen = None;
                for _ in 0..=u16::MAX {
                    cand = cand.wrapping_add(1);
                    if !p.waiters.contains_key(&cand) {
                        p.next_id = cand;
                        chosen = Some(cand);
                        break;
                    }
                }
                let id = chosen.ok_or_else(|| anyhow!("{lbl} wire ID space exhausted"))?;
                p.waiters.insert(id, resp_tx);
                id
            };
            let mut guard = PendingGuard {
                shared: &self.inner.shared,
                wire_id,
                armed: true,
            };

            let mut frame = Vec::with_capacity(2 + req.len());
            frame.extend_from_slice(&n.to_be_bytes());
            frame.extend_from_slice(&wire_id.to_be_bytes());
            frame.extend_from_slice(&req[2..]);

            let send_res = tokio::select! {
                biased;
                _ = self.inner.shared.cancel.cancelled() => {
                    Err(self.inner.shared.closed_error(lbl))
                }
                r = self.inner.io.send(frame) => r.map_err(|_| anyhow!("{lbl} writer closed")),
            };
            send_res?;

            let resp = resp_rx
                .await
                .map_err(|_| anyhow!("{lbl} connection closed"))?
                .map_err(|e| anyhow!("{lbl} {e}"))?;
            guard.armed = false;
            Ok::<Vec<u8>, anyhow::Error>(resp)
        })
        .await?;

        if buf.len() < 2 {
            bail!("{lbl} short response");
        }
        buf[0] = orig_id[0];
        buf[1] = orig_id[1];
        let msg = validate_resp(req, &buf)?;
        Ok((buf, msg))
    }
}

trait MuxPoolConn: Clone + Send + Sync + 'static {
    fn is_closed(&self) -> bool;
    fn exchange_pooled<'a>(
        &'a self,
        req: &'a [u8],
        waits: &'a [u64],
        lbl: &'a str,
    ) -> impl Future<Output = Result<(Vec<u8>, Message)>> + Send + 'a;
}

impl MuxPoolConn for DnsMuxClient {
    fn is_closed(&self) -> bool {
        DnsMuxClient::is_closed(self)
    }

    fn exchange_pooled<'a>(
        &'a self,
        req: &'a [u8],
        _waits: &'a [u64],
        lbl: &'a str,
    ) -> impl Future<Output = Result<(Vec<u8>, Message)>> + Send + 'a {
        self.exchange(req, lbl)
    }
}

impl MuxPoolConn for DnsUdpMuxClient {
    fn is_closed(&self) -> bool {
        DnsUdpMuxClient::is_closed(self)
    }

    fn exchange_pooled<'a>(
        &'a self,
        req: &'a [u8],
        waits: &'a [u64],
        lbl: &'a str,
    ) -> impl Future<Output = Result<(Vec<u8>, Message)>> + Send + 'a {
        self.exchange(req, waits, lbl)
    }
}

pub(super) fn format_https_authority(host: &str, port: u16) -> String {
    let bare = strip_b(host);
    match (bare.contains(':'), port == 443) {
        (true, true) => format!("[{bare}]"),
        (true, false) => format!("[{bare}]:{port}"),
        (false, true) => bare.into(),
        (false, false) => format!("{bare}:{port}"),
    }
}

pub(super) enum SingleflightSlot<'a, P, E, R> {
    Pooled(P),
    Waited(R),
    Lead(SingleflightLead<'a, E, R>),
}

pub(super) struct SingleflightLead<'a, E, R> {
    r: &'a DnsResolver,
    pool_lock: &'a Mutex<PoolState<E, R>>,
    view_gen: u64,
    gen: DohGen,
    key: &'a str,
    guard: Option<DialGuard<'a, E, R>>,
}

impl<'a, E, R> SingleflightLead<'a, E, R> {
    pub(super) fn notify(&mut self, res: R) {
        if let Some(mut g) = self.guard.take() {
            g.done(res);
        }
    }

    pub(super) fn publish<T>(
        &mut self,
        should_cache: bool,
        broadcast: R,
        is_fresh: impl Fn(&E, DohGen, Instant) -> bool,
        idle_of: impl Fn(&E) -> Instant,
        insert: impl FnOnce(&mut PoolState<E, R>, &str, DohGen, Instant, &mut Vec<E>) -> T,
    ) -> Option<T> {
        let mut g = self.guard.take()?;
        let mut to_drop = Vec::new();
        let mut out = None;
        let tx = {
            let (n, mut pool) = (Instant::now(), self.pool_lock.lock());
            let cur_gen = self.r.current_doh_gen();
            if should_cache && self.gen == cur_gen && self.view_gen == cur_gen.1 {
                let gen = self.gen;
                pool.prune_for_insert(
                    self.key,
                    n,
                    |e, now| is_fresh(e, gen, now),
                    idle_of,
                    &mut to_drop,
                );
                out = Some(insert(&mut pool, self.key, gen, n, &mut to_drop));
            }
            g.take_for_locked_publish(&mut pool)
        };
        if let Some(tx) = tx {
            let _ = tx.send(Some(broadcast));
        }
        drop(to_drop);
        out
    }

    pub(super) fn publish_replace(
        &mut self,
        should_cache: bool,
        broadcast: R,
        is_fresh: impl Fn(&E, DohGen, Instant) -> bool,
        idle_of: impl Fn(&E) -> Instant,
        make_entry: impl FnOnce(u64, DohGen, Instant) -> E,
    ) -> Option<u64> {
        self.publish(
            should_cache,
            broadcast,
            is_fresh,
            idle_of,
            |pool, key, g, n, to_drop| {
                let id = pool.alloc_id();
                if let Some(old) = pool.entries.insert(key.to_string(), make_entry(id, g, n)) {
                    to_drop.push(old);
                }
                id
            },
        )
    }
}

pub(super) async fn acquire_singleflight_slot<'a, P, E, R>(
    r: &'a DnsResolver,
    pool_lock: &'a Mutex<PoolState<E, R>>,
    view_gen: u64,
    allow_pool: bool,
    key: &'a str,
    try_reuse: impl Fn(&mut E, DohGen, Instant) -> Option<P>,
) -> SingleflightSlot<'a, P, E, R>
where
    R: Clone,
{
    loop {
        let (gen, now) = (r.current_doh_gen(), Instant::now());
        let use_pool = allow_pool && view_gen == gen.1;
        match PoolState::acquire_slot(pool_lock, use_pool, gen, key, now, |e, n| {
            try_reuse(e, gen, n)
        }) {
            PoolSlot::Pooled(p) => return SingleflightSlot::Pooled(p),
            PoolSlot::Wait(mut rx) => {
                if let Some(res) = rx
                    .wait_for(Option::is_some)
                    .await
                    .ok()
                    .and_then(|v| (*v).clone())
                {
                    return SingleflightSlot::Waited(res);
                }
            }
            PoolSlot::Lead(guard) => {
                return SingleflightSlot::Lead(SingleflightLead {
                    r,
                    pool_lock,
                    view_gen,
                    gen,
                    key,
                    guard,
                });
            }
        }
    }
}

pub(super) fn evict_pool_entry_if<E, R>(
    pool_lock: &Mutex<PoolState<E, R>>,
    key: &str,
    should_evict: impl FnOnce(&E) -> bool,
) {
    let evicted = {
        let mut pool = pool_lock.lock();
        if pool.entries.get(key).is_some_and(should_evict) {
            pool.entries.remove(key)
        } else {
            None
        }
    };
    drop(evicted);
}

#[allow(clippy::too_many_arguments)]
async fn mux_dns_pooled<C, F, Fut>(
    r: &DnsResolver,
    pool_lock: &Mutex<PoolState<PooledDnsMux<C>, MuxDialRes<C>>>,
    view_gen: u64,
    key: String,
    req: &[u8],
    waits: &[u64],
    max_age: Duration,
    lbl: &str,
    dial: F,
) -> std::result::Result<(Vec<u8>, Message), UdpPoolErr>
where
    C: MuxPoolConn,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<C>>,
{
    let mut dial = Some(dial);
    let mut failed_pooled_id: Option<u64> = None;
    let is_fresh = |e: &PooledDnsMux<C>, g: DohGen, n: Instant| {
        !e.conn.is_closed() && e.g == g && n <= e.exp && n <= e.idle
    };

    loop {
        let failed_id = failed_pooled_id;
        match acquire_singleflight_slot(r, pool_lock, view_gen, true, &key, |e, g, n| {
            (is_fresh(e, g, n) && failed_id != Some(e.id)).then(|| {
                e.idle = n + DOH_IDLE;
                (e.conn.clone(), e.id)
            })
        })
        .await
        {
            SingleflightSlot::Pooled((conn, pooled_id)) => {
                match conn.exchange_pooled(req, waits, lbl).await {
                    Ok(v) => return Ok(v),
                    Err(e) => {
                        evict_pool_entry_if(pool_lock, &key, |ent| {
                            ent.id == pooled_id || ent.conn.is_closed()
                        });
                        if failed_pooled_id.is_some() {
                            return Err(UdpPoolErr::Exchange(e));
                        }
                        failed_pooled_id = Some(pooled_id);
                        continue;
                    }
                }
            }
            SingleflightSlot::Waited(res) => match res {
                Ok(conn) => {
                    return conn
                        .exchange_pooled(req, waits, lbl)
                        .await
                        .map_err(UdpPoolErr::Exchange);
                }
                Err(e) => return Err(UdpPoolErr::Dial(anyhow!(e))),
            },
            SingleflightSlot::Lead(mut lead) => {
                let dial_fn = dial
                    .take()
                    .ok_or_else(|| UdpPoolErr::Dial(anyhow!("{lbl} dial consumed")))?;
                let conn = match dial_fn().await {
                    Ok(c) => c,
                    Err(e) => {
                        lead.notify(Err(format!("{e:#}")));
                        return Err(UdpPoolErr::Dial(e));
                    }
                };
                let inserted_id = lead.publish_replace(
                    !conn.is_closed(),
                    Ok(conn.clone()),
                    is_fresh,
                    |e| e.idle,
                    |id, g, n| PooledDnsMux {
                        id,
                        conn: conn.clone(),
                        exp: n + max_age,
                        idle: n + DOH_IDLE,
                        g,
                    },
                );
                match conn.exchange_pooled(req, waits, lbl).await {
                    Ok(resp) => return Ok(resp),
                    Err(e) => {
                        if let Some(id) = inserted_id {
                            evict_pool_entry_if(pool_lock, &key, |ent| {
                                ent.id == id || ent.conn.is_closed()
                            });
                        }
                        return Err(UdpPoolErr::Exchange(e));
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn stream_dns_pooled<
    S: DnsStream,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<S>>,
>(
    r: &DnsResolver,
    view_gen: u64,
    key: String,
    tls_opts: Option<(&str, bool)>,
    req: &[u8],
    lbl: &str,
    dial: F,
) -> Result<(Vec<u8>, Message)> {
    mux_dns_pooled(
        r,
        &r.stream_pool,
        view_gen,
        key,
        req,
        &[],
        DOH_AGE,
        lbl,
        || async move {
            let stream = dial().await?;
            if let Some((sni, skip_cert_verify)) = tls_opts {
                let tls_cfg = r.client_tls(DnsTlsKind::Dot, skip_cert_verify);
                Ok(DnsMuxClient::spawn(tls_conn(&tls_cfg, sni, stream).await?))
            } else {
                Ok(DnsMuxClient::spawn(stream))
            }
        },
    )
    .await
    .map_err(UdpPoolErr::into_anyhow)
}

const MAX_UDP_INFLIGHT: usize = MAX_STREAM_INFLIGHT;

pub(super) enum UdpTransport {
    Direct {
        sock: UdpSocket,
        addr: SocketAddr,
    },
    Detour {
        relay: Arc<dyn PacketRelay>,
        target: TargetAddr,
    },
}

impl UdpTransport {
    async fn send(&self, data: &[u8]) -> Result<()> {
        match self {
            Self::Direct { sock, addr } => {
                sock.send_to(data, *addr).await?;
            }
            Self::Detour { relay, target } => {
                relay.send_to(data, target).await?;
            }
        }
        Ok(())
    }

    async fn send_with_id(&self, req: &[u8], wire_id: u16) -> Result<()> {
        let id_bytes = wire_id.to_be_bytes();
        if req.len() <= 512 {
            let mut buf = [0u8; 512];
            buf[..req.len()].copy_from_slice(req);
            buf[0..2].copy_from_slice(&id_bytes);
            self.send(&buf[..req.len()]).await
        } else {
            let mut buf = req.to_vec();
            buf[0..2].copy_from_slice(&id_bytes);
            self.send(&buf).await
        }
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<Option<usize>> {
        match self {
            Self::Direct { sock, addr } => match sock.recv_from(buf).await {
                Ok((n, from)) => Ok((from == *addr).then_some(n)),
                Err(e) if is_transient_udp_err(&e) => Ok(None),
                Err(e) => Err(e.into()),
            },
            Self::Detour { relay, .. } => relay.recv_from(buf).await.map(|(n, _)| Some(n)),
        }
    }
}

#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
enum UdpExpectedReq {
    NoQuestion,
    InlineQuestion {
        qname: [u8; 255],
        qname_len: u8,
        qtype: RT,
    },
    Fallback(Arc<[u8]>),
}

impl UdpExpectedReq {
    fn from_req(wire_id: u16, req: &[u8]) -> Self {
        match parse_wire_req_head(req) {
            Some((_, None)) => Self::NoQuestion,
            Some((_, Some((wire_qname, qtype)))) if wire_qname.len() <= 255 => {
                let mut qname = [0u8; 255];
                qname[..wire_qname.len()].copy_from_slice(wire_qname);
                Self::InlineQuestion {
                    qname,
                    qname_len: wire_qname.len() as u8,
                    qtype,
                }
            }
            _ => {
                let mut patched = req.to_vec();
                patched[0..2].copy_from_slice(&wire_id.to_be_bytes());
                Self::Fallback(Arc::from(patched))
            }
        }
    }

    fn validate(&self, wire_id: u16, resp_b: &[u8]) -> Result<Message> {
        match self {
            Self::NoQuestion => validate_resp_head(wire_id, None, resp_b),
            Self::InlineQuestion {
                qname,
                qname_len,
                qtype,
            } => validate_resp_head(
                wire_id,
                Some((&qname[..usize::from(*qname_len)], *qtype)),
                resp_b,
            ),
            Self::Fallback(req_b) => validate_resp(req_b, resp_b),
        }
    }
}

struct UdpWaiter {
    token: u64,
    expected: UdpExpectedReq,
    orig_id: [u8; 2],
    tx: tokio::sync::oneshot::Sender<std::result::Result<(Vec<u8>, Message), String>>,
}

struct UdpMuxPending {
    closed_err: Option<String>,
    next_token: u64,
    waiters: HashMap<u16, UdpWaiter>,
}

impl MuxPendingState for UdpMuxPending {
    type Waiters = HashMap<u16, UdpWaiter>;

    fn closed_err(&self) -> Option<&str> {
        self.closed_err.as_deref()
    }

    fn fail_locked(&mut self, err: &str) -> Self::Waiters {
        if self.closed_err.is_none() {
            self.closed_err = Some(err.to_owned());
        }
        std::mem::take(&mut self.waiters)
    }

    fn notify_failed(waiters: Self::Waiters, err: &str) {
        for (_, w) in waiters {
            let _ = w.tx.send(Err(err.to_owned()));
        }
    }
}

#[derive(Clone)]
pub(super) struct DnsUdpMuxClient {
    inner: Arc<MuxClientInner<Arc<UdpTransport>, UdpMuxPending>>,
}

struct UdpPendingGuard<'a> {
    shared: &'a MuxShared<UdpMuxPending>,
    wire_id: u16,
    token: u64,
    armed: bool,
}

impl Drop for UdpPendingGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut p = self.shared.pending.lock();
            if p.waiters
                .get(&self.wire_id)
                .is_some_and(|w| w.token == self.token)
            {
                p.waiters.remove(&self.wire_id);
            }
        }
    }
}

impl DnsUdpMuxClient {
    fn spawn(transport: UdpTransport) -> Self {
        let transport = Arc::new(transport);
        let shared = MuxShared::new(UdpMuxPending {
            closed_err: None,
            next_token: 0,
            waiters: HashMap::new(),
        });

        let rd_transport = transport.clone();
        let rd_shared = shared.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let recv_res = tokio::select! {
                    biased;
                    _ = rd_shared.cancel.cancelled() => break,
                    r = rd_transport.recv(&mut buf) => r,
                };
                let n = match recv_res {
                    Ok(Some(n)) => n,
                    Ok(None) => continue,
                    Err(e) => {
                        rd_shared.fail_all(format!("recv error: {e}"));
                        break;
                    }
                };
                if n < 12 {
                    continue;
                }
                let wire_id = u16::from_be_bytes([buf[0], buf[1]]);
                let candidate = {
                    let p = rd_shared.pending.lock();
                    p.waiters
                        .get(&wire_id)
                        .map(|w| (w.token, w.expected.clone()))
                };
                let Some((token, expected)) = candidate else {
                    continue;
                };
                let Ok(mut msg) = expected.validate(wire_id, &buf[..n]) else {
                    continue;
                };
                let waiter = {
                    let mut p = rd_shared.pending.lock();
                    if p.waiters.get(&wire_id).is_some_and(|w| w.token == token) {
                        p.waiters.remove(&wire_id)
                    } else {
                        None
                    }
                };
                if let Some(w) = waiter {
                    if !w.tx.is_closed() {
                        let mut resp_bytes = buf[..n].to_vec();
                        resp_bytes[0] = w.orig_id[0];
                        resp_bytes[1] = w.orig_id[1];
                        msg.set_id(u16::from_be_bytes(w.orig_id));
                        let _ = w.tx.send(Ok((resp_bytes, msg)));
                    }
                }
            }
        });

        Self {
            inner: Arc::new(MuxClientInner {
                io: transport,
                sem: Arc::new(tokio::sync::Semaphore::new(MAX_UDP_INFLIGHT)),
                shared,
            }),
        }
    }

    pub(super) fn is_closed(&self) -> bool {
        self.inner.shared.is_closed()
    }

    fn register_waiter(
        &self,
        req: &[u8],
        orig_id: [u8; 2],
        tx: tokio::sync::oneshot::Sender<std::result::Result<(Vec<u8>, Message), String>>,
        lbl: &str,
    ) -> Result<(u16, u64)> {
        let mut p = self.inner.shared.pending.lock();
        if let Some(err) = &p.closed_err {
            bail!("{lbl} {err}");
        }
        let id = (0..8)
            .map(|_| rand::random::<u16>())
            .find(|c| !p.waiters.contains_key(c))
            .or_else(|| {
                let start = rand::random::<u16>();
                (0..=u16::MAX)
                    .map(|off| start.wrapping_add(off))
                    .find(|c| !p.waiters.contains_key(c))
            })
            .ok_or_else(|| anyhow!("{lbl} wire ID space exhausted"))?;
        let token = p.next_token;
        p.next_token = p.next_token.wrapping_add(1);
        let expected = UdpExpectedReq::from_req(id, req);
        p.waiters.insert(
            id,
            UdpWaiter {
                token,
                expected,
                orig_id,
                tx,
            },
        );
        Ok((id, token))
    }

    pub(super) async fn exchange(
        &self,
        req: &[u8],
        waits: &[u64],
        lbl: &str,
    ) -> Result<(Vec<u8>, Message)> {
        if req.len() < 2 {
            bail!("{lbl} short request");
        }
        let orig_id = [req[0], req[1]];
        if self.is_closed() {
            return Err(self.inner.shared.closed_error(lbl));
        }

        let total_ms = waits.iter().copied().sum::<u64>().max(1500);
        let _permit = timed(total_ms, lbl, async {
            tokio::select! {
                biased;
                _ = self.inner.shared.cancel.cancelled() => Err(self.inner.shared.closed_error(lbl)),
                p = self.inner.sem.acquire() => p.map_err(|_| anyhow!("{lbl} semaphore closed")),
            }
        })
        .await?;

        let (resp_tx, mut resp_rx) = tokio::sync::oneshot::channel();
        let (wire_id, token) = self.register_waiter(req, orig_id, resp_tx, lbl)?;
        let mut guard = UdpPendingGuard {
            shared: &self.inner.shared,
            wire_id,
            token,
            armed: true,
        };

        for &ms in waits {
            let send_res = tokio::select! {
                biased;
                _ = self.inner.shared.cancel.cancelled() => Err(self.inner.shared.closed_error(lbl)),
                r = self.inner.io.send_with_id(req, wire_id) => r,
            };
            if let Err(e) = send_res {
                self.inner.shared.fail_all(format!("send error: {e}"));
                return Err(anyhow!("{lbl} {e}"));
            }
            match timeout(Duration::from_millis(ms), &mut resp_rx).await {
                Ok(Ok(Ok(v))) => {
                    guard.armed = false;
                    return Ok(v);
                }
                Ok(Ok(Err(e))) => {
                    guard.armed = false;
                    bail!("{lbl} {e}");
                }
                Ok(Err(_)) => {
                    guard.armed = false;
                    return Err(self.inner.shared.closed_error(lbl));
                }
                Err(_) => continue,
            }
        }
        bail!("UDP DNS timeout")
    }
}

pub(super) enum UdpPoolErr {
    Dial(anyhow::Error),
    Exchange(anyhow::Error),
}

impl UdpPoolErr {
    pub(super) fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::Dial(e) | Self::Exchange(e) => e,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn udp_dns_pooled<F, Fut>(
    r: &DnsResolver,
    view_gen: u64,
    key: String,
    req: &[u8],
    waits: &[u64],
    max_age: Duration,
    lbl: &str,
    dial: F,
) -> std::result::Result<(Vec<u8>, Message), UdpPoolErr>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<UdpTransport>>,
{
    mux_dns_pooled(
        r,
        &r.udp_pool,
        view_gen,
        key,
        req,
        waits,
        max_age,
        lbl,
        || async move { Ok(DnsUdpMuxClient::spawn(dial().await?)) },
    )
    .await
}
