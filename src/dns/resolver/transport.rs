use crate::common::{
    is_transient_udp_err,
    stream::{self as cs},
    TargetAddr,
};
use crate::proxy::PacketRelay;
use crate::rules::RuleSetLookup;
use crate::transport::h3::{
    encode_h3_data_frame, encode_h3_headers_frame, read_h3_headers_map, read_quic_varint_async,
    read_quic_varint_opt_async,
};
use hickory_proto::op::{Message, ResponseCode::*};
use hickory_proto::rr::RecordType as RT;
use hyper::{
    client::conn::{http1, http2},
    header::{ACCEPT, CONTENT_TYPE},
    Method, Request,
};
use quinn::{crypto::rustls::QuicClientConfig, Endpoint, EndpointConfig, TransportConfig, VarInt};
use std::future::Future;
use std::net::{
    IpAddr::{self, V4, V6},
    Ipv4Addr, Ipv6Addr, SocketAddr,
};
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
use std::sync::{atomic::Ordering::*, Arc, Weak};
use std::time::{Duration, Instant};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};
use tokio_util::sync::CancellationToken;
use {
    anyhow::{anyhow, bail, Result},
    bytes::Bytes,
};
use {
    http_body_util::{BodyExt, Full, Limited},
    hyper_util::rt::{TokioExecutor, TokioIo},
};
use {rustls::pki_types::ServerName, tokio_rustls::TlsConnector};
use {
    socket2::{Domain, Protocol, Socket, Type},
    tokio::time::timeout,
};

use super::config_view::UpstreamKind as UK;
use super::*;

pub(super) async fn query_one(
    r: &DnsResolver,
    c: &Cfg,
    host: &str,
    srv: &Spec,
    sc: Sc,
    rs_override: Option<&dyn RuleSetLookup>,
) -> Result<QOut> {
    if matches!(srv.kind, UK::System) {
        return system_lookup(host, c.ipv6)
            .await
            .map(|v| (v, NoError, Some(60), None));
    }
    if !c.ipv6 {
        return query_cname(r, c, host, RT::A, srv, sc, rs_override).await;
    }
    let (ra, r6) = tokio::join!(
        query_cname(r, c, host, RT::A, srv, sc, rs_override),
        query_cname(r, c, host, RT::AAAA, srv, sc, rs_override)
    );
    let (mut vs, mut ok, mut rc, mut ttl, mut empty_ttl, mut v, mut e) =
        (vec![], false, ServFail, None, None, None, None);
    for res in [ra, r6] {
        match res {
            Err(er) => {
                if e.is_none() {
                    e = Some(er);
                }
            }
            Ok((ips, c, t, vi)) => {
                ok = true;
                if rc != NoError {
                    rc = c;
                }
                if !ips.is_empty() {
                    ttl = min_ttl(ttl, t);
                    v = vi.or(v);
                } else {
                    empty_ttl = min_ttl(empty_ttl, t);
                    v = v.or(vi);
                }
                for ip in ips {
                    if !vs.contains(&ip) {
                        vs.push(ip);
                    }
                }
            }
        }
    }
    if !vs.is_empty() {
        Ok((vs, NoError, ttl, v))
    } else if ok {
        Ok((vec![], rc, empty_ttl, v))
    } else {
        Err(e.unwrap_or_else(|| anyhow!("dns {} failed", srv.raw)))
    }
}
pub(super) async fn tls_conn<S: DnsStream>(
    cfg: &Arc<rustls::ClientConfig>,
    sni: &str,
    s: S,
) -> Result<tokio_rustls::client::TlsStream<S>> {
    let sn = ServerName::try_from(sni.to_string()).map_err(|_| anyhow!("bad TLS host: {sni}"))?;
    timed(
        3000,
        "DNS TLS",
        TlsConnector::from(cfg.clone()).connect(sn, s),
    )
    .await
}
pub(super) async fn stream_one<
    S: DnsStream,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<S>>,
    K: FnOnce() -> String,
>(
    r: &DnsResolver,
    view_gen: u64,
    srv: &Spec,
    req: &[u8],
    mk_key: K,
    tr: Option<(Vec<u8>, Message)>,
    dial: F,
) -> Result<(Vec<u8>, Message)> {
    let res = match &srv.kind {
        UK::Doh {
            sni,
            port,
            path,
            skip_cert_verify,
            ..
        } => {
            doh_pooled(
                r,
                view_gen,
                mk_key(),
                sni,
                *port,
                path,
                *skip_cert_verify,
                req,
                dial,
            )
            .await
        }
        UK::Tls {
            sni,
            skip_cert_verify,
            ..
        } => {
            stream_dns_pooled(
                r,
                view_gen,
                mk_key(),
                Some((sni.as_str(), *skip_cert_verify)),
                req,
                "DoT",
                dial,
            )
            .await
        }
        _ => stream_dns_pooled(r, view_gen, mk_key(), None, req, "TCP DNS", dial).await,
    };
    match (res, tr) {
        (Ok(v), _) | (Err(_), Some(v)) => Ok(v),
        (Err(e), None) => Err(e),
    }
}
pub(super) async fn bootstrap(r: &DnsResolver, c: &Cfg, host: &str, depth: u8) -> Result<IpAddr> {
    let clean = strip_b(host);
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(ip);
    }
    if depth > 2 {
        bail!("DNS bootstrap depth exceeded for {host}");
    }
    let norm = norm_dom(clean);
    let (al_opt, hips) = host_chain_norm(c, &norm);
    let qh = al_opt.as_deref().unwrap_or(&norm);
    if let Some(ip) = hips
        .and_then(|v| v.first().copied())
        .or_else(|| strip_b(qh).parse().ok())
    {
        return Ok(ip);
    }
    let epoch0 = r.cache_epoch.load(Acquire);
    let key = format!("bootstrap:{qh}");
    let check = || {
        r.get_cached_for_gen(&key, c.gen)
            .and_then(|(ips, rc, ttl)| {
                (!ips.is_empty()).then(|| FOut {
                    ips,
                    src: "bootstrap",
                    up: String::new(),
                    rc,
                    ttl,
                })
            })
    };
    if let Some(ip) = check().and_then(|o| o.ips.first().copied()) {
        return Ok(ip);
    }
    let fk = format!("{}:{}:bootstrap:{depth}:{qh}", c.gen, epoch0);
    r.run_inflight(
        fk,
        || Ok(check()),
        || compute_bootstrap(r, c, epoch0, &norm, qh, &key, depth),
    )
    .await
    .and_then(|(o, _)| o.ips.first().copied().ok_or_else(|| anyhow!("empty")))
}
async fn compute_bootstrap(
    r: &DnsResolver,
    c: &Cfg,
    epoch0: u64,
    norm: &str,
    qh: &str,
    key: &str,
    depth: u8,
) -> Result<FOut> {
    let mut cands = vec![];
    let mut add = |l: &[Spec], d: bool| {
        for s in l {
            if !matches!(s.kind, UK::System)
                && (!d || is_dir(s))
                && !srv_eq(s, norm, qh)
                && !cands.iter().any(|x: &Spec| x.raw == s.raw)
            {
                cands.push(s.clone());
            }
        }
    };
    if depth < 2 {
        if let Some(p) = r.pol_alias(&c.proxy_pol, norm, qh, false, None) {
            add(p, false);
        }
        if let Some(p) = r.pol_alias(&c.pol, norm, qh, false, None) {
            add(p, true);
        }
    }
    add(&c.def_ns, false);
    if let Ok(((ips, _, ttl, _), _)) = race_group(
        r,
        &cands,
        |srv| Box::pin(async move { query_one(r, c, qh, &srv, Sc::Boot(depth), None).await }),
        |out| (!out.0.is_empty()).then_some(out),
    )
    .await
    {
        let ttl = ttl.or(Some(300));
        let ips: Arc<[IpAddr]> = Arc::from(ips);
        r.put_cached(c.gen, epoch0, key.to_string(), ips.clone(), NoError, ttl);
        return Ok(FOut {
            ips,
            src: "bootstrap",
            up: String::new(),
            rc: NoError,
            ttl: ttl.unwrap_or(300),
        });
    }
    let ips = system_lookup(qh, c.ipv6).await?;
    if ips.is_empty() {
        bail!("empty");
    }
    let ips: Arc<[IpAddr]> = Arc::from(ips);
    r.put_cached(
        c.gen,
        epoch0,
        key.to_string(),
        ips.clone(),
        NoError,
        Some(120),
    );
    Ok(FOut {
        ips,
        src: "bootstrap",
        up: String::new(),
        rc: NoError,
        ttl: 120,
    })
}
const MAX_STREAM_INFLIGHT: usize = 64;

struct MuxPending {
    closed_err: Option<String>,
    next_id: u16,
    waiters: HashMap<u16, tokio::sync::oneshot::Sender<std::result::Result<Vec<u8>, String>>>,
}

struct MuxShared {
    closed: AtomicBool,
    cancel: CancellationToken,
    pending: Mutex<MuxPending>,
}

impl MuxShared {
    fn fail_all(&self, err: String) {
        self.closed.store(true, Release);
        let waiters = {
            let mut p = self.pending.lock();
            if p.closed_err.is_none() {
                p.closed_err = Some(err.clone());
            }
            std::mem::take(&mut p.waiters)
        };
        for (_, tx) in waiters {
            let _ = tx.send(Err(err.clone()));
        }
        self.cancel.cancel();
    }
}

struct DnsMuxInner {
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    sem: Arc<tokio::sync::Semaphore>,
    shared: Arc<MuxShared>,
}

impl Drop for DnsMuxInner {
    fn drop(&mut self) {
        self.shared.cancel.cancel();
    }
}

#[derive(Clone)]
pub(super) struct DnsMuxClient {
    inner: Arc<DnsMuxInner>,
}

struct PendingGuard<'a> {
    shared: &'a MuxShared,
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
        let shared = Arc::new(MuxShared {
            closed: AtomicBool::new(false),
            cancel: CancellationToken::new(),
            pending: Mutex::new(MuxPending {
                closed_err: None,
                next_id: rand::random::<u16>(),
                waiters: HashMap::new(),
            }),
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
            inner: Arc::new(DnsMuxInner {
                tx,
                sem: Arc::new(tokio::sync::Semaphore::new(MAX_STREAM_INFLIGHT)),
                shared,
            }),
        }
    }

    pub(super) fn is_closed(&self) -> bool {
        self.inner.shared.closed.load(Acquire) || self.inner.shared.cancel.is_cancelled()
    }

    pub(super) async fn exchange(&self, req: &[u8], lbl: &str) -> Result<(Vec<u8>, Message)> {
        if req.len() < 2 {
            bail!("{lbl} short request");
        }
        let n = u16::try_from(req.len()).map_err(|_| anyhow!("{lbl} >64KiB"))?;
        let orig_id = [req[0], req[1]];
        if self.is_closed() {
            let msg = self
                .inner
                .shared
                .pending
                .lock()
                .closed_err
                .clone()
                .unwrap_or_else(|| "connection closed".into());
            bail!("{lbl} {msg}");
        }

        let mut buf = timed(3000, lbl, async {
            let _permit = tokio::select! {
                biased;
                _ = self.inner.shared.cancel.cancelled() => {
                    let msg = self
                        .inner
                        .shared
                        .pending
                        .lock()
                        .closed_err
                        .clone()
                        .unwrap_or_else(|| "connection closed".into());
                    bail!("{lbl} {msg}");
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
                    let msg = self
                        .inner
                        .shared
                        .pending
                        .lock()
                        .closed_err
                        .clone()
                        .unwrap_or_else(|| "connection closed".into());
                    Err(anyhow!("{lbl} {msg}"))
                }
                r = self.inner.tx.send(frame) => r.map_err(|_| anyhow!("{lbl} writer closed")),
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
    let mut dial = Some(dial);
    let mut failed_pooled_id: Option<u64> = None;

    loop {
        let (gen, now) = (r.current_doh_gen(), Instant::now());
        let use_pool = view_gen == gen.1;
        let fresh =
            |e: &PooledDnsStream, n| !e.conn.is_closed() && e.g == gen && n <= e.exp && n <= e.idle;

        let slot = PoolState::acquire_slot(&r.stream_pool, use_pool, gen, &key, now, |e, n| {
            (fresh(e, n) && failed_pooled_id != Some(e.id)).then(|| {
                e.idle = n + DOH_IDLE;
                (e.conn.clone(), e.id)
            })
        });

        match slot {
            PoolSlot::Pooled((conn, pooled_id)) => match conn.exchange(req, lbl).await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    let evicted = {
                        let mut pool = r.stream_pool.lock();
                        if pool
                            .entries
                            .get(&key)
                            .is_some_and(|ent| ent.id == pooled_id || ent.conn.is_closed())
                        {
                            pool.entries.remove(&key)
                        } else {
                            None
                        }
                    };
                    drop(evicted);
                    if failed_pooled_id.is_some() {
                        return Err(e);
                    }
                    failed_pooled_id = Some(pooled_id);
                    continue;
                }
            },
            PoolSlot::Wait(mut rx) => {
                if let Some(res) = rx
                    .wait_for(Option::is_some)
                    .await
                    .ok()
                    .and_then(|v| (*v).clone())
                {
                    match res {
                        Ok(conn) => return conn.exchange(req, lbl).await,
                        Err(e) => return Err(anyhow!(e)),
                    }
                }
                continue;
            }
            PoolSlot::Lead(mut guard) => {
                let dial_fn = dial.take().ok_or_else(|| anyhow!("{lbl} dial consumed"))?;
                if guard.is_none() {
                    let stream = dial_fn().await?;
                    return if let Some((sni, skip_cert_verify)) = tls_opts {
                        let tls_cfg = r.client_tls(DnsTlsKind::Dot, skip_cert_verify);
                        framed(tls_conn(&tls_cfg, sni, stream).await?, req, lbl).await
                    } else {
                        framed(stream, req, lbl).await
                    };
                }
                let dial_res = async {
                    let stream = dial_fn().await?;
                    if let Some((sni, skip_cert_verify)) = tls_opts {
                        let tls_cfg = r.client_tls(DnsTlsKind::Dot, skip_cert_verify);
                        let tls = tls_conn(&tls_cfg, sni, stream).await?;
                        Ok(DnsMuxClient::spawn(tls))
                    } else {
                        Ok(DnsMuxClient::spawn(stream))
                    }
                }
                .await;
                let conn = match dial_res {
                    Ok(c) => c,
                    Err(e) => {
                        if let Some(mut g) = guard.take() {
                            g.done(Err(format!("{e:#}")));
                        }
                        return Err(e);
                    }
                };
                let mut inserted_id: Option<u64> = None;
                if let Some(mut g) = guard.take() {
                    let mut to_drop = Vec::new();
                    let tx = {
                        let (n, mut pool) = (Instant::now(), r.stream_pool.lock());
                        let cur_gen = r.current_doh_gen();
                        if !conn.is_closed() && gen == cur_gen && view_gen == cur_gen.1 {
                            pool.prune_for_insert(&key, n, fresh, |e| e.idle, &mut to_drop);
                            let id = pool.alloc_id();
                            if let Some(old) = pool.entries.insert(
                                key.clone(),
                                PooledDnsStream {
                                    id,
                                    conn: conn.clone(),
                                    exp: n + DOH_AGE,
                                    idle: n + DOH_IDLE,
                                    g: gen,
                                },
                            ) {
                                to_drop.push(old);
                            }
                            inserted_id = Some(id);
                        }
                        g.take_for_locked_publish(&mut pool)
                    };
                    if let Some(tx) = tx {
                        let _ = tx.send(Some(Ok(conn.clone())));
                    }
                    drop(to_drop);
                }
                match conn.exchange(req, lbl).await {
                    Ok(resp) => return Ok(resp),
                    Err(e) => {
                        if let Some(id) = inserted_id {
                            let evicted = {
                                let mut pool = r.stream_pool.lock();
                                if pool
                                    .entries
                                    .get(&key)
                                    .is_some_and(|ent| ent.id == id || ent.conn.is_closed())
                                {
                                    pool.entries.remove(&key)
                                } else {
                                    None
                                }
                            };
                            drop(evicted);
                        }
                        return Err(e);
                    }
                }
            }
        }
    }
}

const MAX_UDP_INFLIGHT: usize = MAX_STREAM_INFLIGHT;

enum UdpTransport {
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

struct UdpWaiter {
    wire_req: Arc<Vec<u8>>,
    orig_id: [u8; 2],
    tx: tokio::sync::oneshot::Sender<std::result::Result<(Vec<u8>, Message), String>>,
}

struct UdpMuxPending {
    closed_err: Option<String>,
    waiters: HashMap<u16, UdpWaiter>,
}

struct UdpMuxShared {
    closed: AtomicBool,
    cancel: CancellationToken,
    pending: Mutex<UdpMuxPending>,
}

impl UdpMuxShared {
    fn fail_all(&self, err: String) {
        self.closed.store(true, Release);
        let waiters = {
            let mut p = self.pending.lock();
            if p.closed_err.is_none() {
                p.closed_err = Some(err.clone());
            }
            std::mem::take(&mut p.waiters)
        };
        for (_, w) in waiters {
            let _ = w.tx.send(Err(err.clone()));
        }
        self.cancel.cancel();
    }
}

struct DnsUdpMuxInner {
    transport: Arc<UdpTransport>,
    sem: Arc<tokio::sync::Semaphore>,
    shared: Arc<UdpMuxShared>,
}

impl Drop for DnsUdpMuxInner {
    fn drop(&mut self) {
        self.shared.cancel.cancel();
    }
}

#[derive(Clone)]
pub(super) struct DnsUdpMuxClient {
    inner: Arc<DnsUdpMuxInner>,
}

struct UdpPendingGuard<'a> {
    shared: &'a UdpMuxShared,
    wire_id: u16,
    wire_req: Arc<Vec<u8>>,
    armed: bool,
}

impl Drop for UdpPendingGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut p = self.shared.pending.lock();
            if p.waiters
                .get(&self.wire_id)
                .is_some_and(|w| Arc::ptr_eq(&w.wire_req, &self.wire_req))
            {
                p.waiters.remove(&self.wire_id);
            }
        }
    }
}

impl DnsUdpMuxClient {
    fn spawn(transport: UdpTransport) -> Self {
        let transport = Arc::new(transport);
        let shared = Arc::new(UdpMuxShared {
            closed: AtomicBool::new(false),
            cancel: CancellationToken::new(),
            pending: Mutex::new(UdpMuxPending {
                closed_err: None,
                waiters: HashMap::new(),
            }),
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
                let wire_req = {
                    let p = rd_shared.pending.lock();
                    p.waiters.get(&wire_id).map(|w| w.wire_req.clone())
                };
                let Some(wire_req) = wire_req else {
                    continue;
                };
                let Ok(mut msg) = validate_resp(&wire_req, &buf[..n]) else {
                    continue;
                };
                let mut resp_bytes = buf[..n].to_vec();
                let waiter = {
                    let mut p = rd_shared.pending.lock();
                    if p.waiters
                        .get(&wire_id)
                        .is_some_and(|w| Arc::ptr_eq(&w.wire_req, &wire_req))
                    {
                        p.waiters.remove(&wire_id)
                    } else {
                        None
                    }
                };
                if let Some(w) = waiter {
                    resp_bytes[0] = w.orig_id[0];
                    resp_bytes[1] = w.orig_id[1];
                    msg.set_id(u16::from_be_bytes(w.orig_id));
                    let _ = w.tx.send(Ok((resp_bytes, msg)));
                }
            }
        });

        Self {
            inner: Arc::new(DnsUdpMuxInner {
                transport,
                sem: Arc::new(tokio::sync::Semaphore::new(MAX_UDP_INFLIGHT)),
                shared,
            }),
        }
    }

    pub(super) fn is_closed(&self) -> bool {
        self.inner.shared.closed.load(Acquire) || self.inner.shared.cancel.is_cancelled()
    }

    fn closed_error(&self, lbl: &str) -> anyhow::Error {
        let msg = self
            .inner
            .shared
            .pending
            .lock()
            .closed_err
            .clone()
            .unwrap_or_else(|| "connection closed".into());
        anyhow!("{lbl} {msg}")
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
            return Err(self.closed_error(lbl));
        }

        let total_ms = waits.iter().copied().sum::<u64>().max(1500);
        let _permit = timed(total_ms, lbl, async {
            tokio::select! {
                biased;
                _ = self.inner.shared.cancel.cancelled() => Err(self.closed_error(lbl)),
                p = self.inner.sem.acquire() => p.map_err(|_| anyhow!("{lbl} semaphore closed")),
            }
        })
        .await?;

        let (resp_tx, mut resp_rx) = tokio::sync::oneshot::channel();
        let mut wire_buf = req.to_vec();
        let (wire_id, wire_req) = {
            let mut p = self.inner.shared.pending.lock();
            if let Some(err) = &p.closed_err {
                bail!("{lbl} {err}");
            }
            let mut chosen = None;
            for _ in 0..64 {
                let cand = rand::random::<u16>();
                if !p.waiters.contains_key(&cand) {
                    chosen = Some(cand);
                    break;
                }
            }
            if chosen.is_none() {
                let start = rand::random::<u16>();
                for off in 0..=u16::MAX {
                    let cand = start.wrapping_add(off);
                    if !p.waiters.contains_key(&cand) {
                        chosen = Some(cand);
                        break;
                    }
                }
            }
            let id = chosen.ok_or_else(|| anyhow!("{lbl} wire ID space exhausted"))?;
            wire_buf[0..2].copy_from_slice(&id.to_be_bytes());
            let wire_req = Arc::new(wire_buf);
            p.waiters.insert(
                id,
                UdpWaiter {
                    wire_req: wire_req.clone(),
                    orig_id,
                    tx: resp_tx,
                },
            );
            (id, wire_req)
        };
        let mut guard = UdpPendingGuard {
            shared: &self.inner.shared,
            wire_id,
            wire_req: wire_req.clone(),
            armed: true,
        };

        for &ms in waits {
            let send_res = tokio::select! {
                biased;
                _ = self.inner.shared.cancel.cancelled() => Err(self.closed_error(lbl)),
                r = self.inner.transport.send(&wire_req) => r,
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
                    return Err(self.closed_error(lbl));
                }
                Err(_) => continue,
            }
        }
        bail!("UDP DNS timeout")
    }
}

enum UdpPoolErr {
    Dial(anyhow::Error),
    Exchange(anyhow::Error),
}

impl UdpPoolErr {
    fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::Dial(e) | Self::Exchange(e) => e,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn udp_dns_pooled<F, Fut>(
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
    let mut dial = Some(dial);
    let mut failed_pooled_id: Option<u64> = None;

    loop {
        let (gen, now) = (r.current_doh_gen(), Instant::now());
        let use_pool = view_gen == gen.1;
        let fresh =
            |e: &PooledDnsUdp, n| !e.conn.is_closed() && e.g == gen && n <= e.exp && n <= e.idle;

        let slot = PoolState::acquire_slot(&r.udp_pool, use_pool, gen, &key, now, |e, n| {
            (fresh(e, n) && failed_pooled_id != Some(e.id)).then(|| {
                e.idle = n + DOH_IDLE;
                (e.conn.clone(), e.id)
            })
        });

        match slot {
            PoolSlot::Pooled((conn, pooled_id)) => match conn.exchange(req, waits, lbl).await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    let evicted = {
                        let mut pool = r.udp_pool.lock();
                        if pool
                            .entries
                            .get(&key)
                            .is_some_and(|ent| ent.id == pooled_id || ent.conn.is_closed())
                        {
                            pool.entries.remove(&key)
                        } else {
                            None
                        }
                    };
                    drop(evicted);
                    if failed_pooled_id.is_some() {
                        return Err(UdpPoolErr::Exchange(e));
                    }
                    failed_pooled_id = Some(pooled_id);
                    continue;
                }
            },
            PoolSlot::Wait(mut rx) => {
                if let Some(res) = rx
                    .wait_for(Option::is_some)
                    .await
                    .ok()
                    .and_then(|v| (*v).clone())
                {
                    match res {
                        Ok(conn) => {
                            return conn
                                .exchange(req, waits, lbl)
                                .await
                                .map_err(UdpPoolErr::Exchange)
                        }
                        Err(e) => return Err(UdpPoolErr::Dial(anyhow!(e))),
                    }
                }
                continue;
            }
            PoolSlot::Lead(mut guard) => {
                let dial_fn = dial
                    .take()
                    .ok_or_else(|| UdpPoolErr::Dial(anyhow!("{lbl} dial consumed")))?;
                if guard.is_none() {
                    let transport = dial_fn().await.map_err(UdpPoolErr::Dial)?;
                    let conn = DnsUdpMuxClient::spawn(transport);
                    return conn
                        .exchange(req, waits, lbl)
                        .await
                        .map_err(UdpPoolErr::Exchange);
                }
                let conn = match dial_fn().await {
                    Ok(transport) => DnsUdpMuxClient::spawn(transport),
                    Err(e) => {
                        if let Some(mut g) = guard.take() {
                            g.done(Err(format!("{e:#}")));
                        }
                        return Err(UdpPoolErr::Dial(e));
                    }
                };
                let mut inserted_id: Option<u64> = None;
                if let Some(mut g) = guard.take() {
                    let mut to_drop = Vec::new();
                    let tx = {
                        let (n, mut pool) = (Instant::now(), r.udp_pool.lock());
                        let cur_gen = r.current_doh_gen();
                        if !conn.is_closed() && gen == cur_gen && view_gen == cur_gen.1 {
                            pool.prune_for_insert(&key, n, fresh, |e| e.idle, &mut to_drop);
                            let id = pool.alloc_id();
                            if let Some(old) = pool.entries.insert(
                                key.clone(),
                                PooledDnsUdp {
                                    id,
                                    conn: conn.clone(),
                                    exp: n + max_age,
                                    idle: n + DOH_IDLE,
                                    g: gen,
                                },
                            ) {
                                to_drop.push(old);
                            }
                            inserted_id = Some(id);
                        }
                        g.take_for_locked_publish(&mut pool)
                    };
                    if let Some(tx) = tx {
                        let _ = tx.send(Some(Ok(conn.clone())));
                    }
                    drop(to_drop);
                }
                match conn.exchange(req, waits, lbl).await {
                    Ok(resp) => return Ok(resp),
                    Err(e) => {
                        if let Some(id) = inserted_id {
                            let evicted = {
                                let mut pool = r.udp_pool.lock();
                                if pool
                                    .entries
                                    .get(&key)
                                    .is_some_and(|ent| ent.id == id || ent.conn.is_closed())
                                {
                                    pool.entries.remove(&key)
                                } else {
                                    None
                                }
                            };
                            drop(evicted);
                        }
                        return Err(UdpPoolErr::Exchange(e));
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn doh_pooled<
    S: DnsStream,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<S>>,
>(
    r: &DnsResolver,
    view_gen: u64,
    key: String,
    h: &str,
    p: u16,
    path: &str,
    skip_cert_verify: bool,
    req: &[u8],
    dial: F,
) -> Result<(Vec<u8>, Message)> {
    let bare = strip_b(h);
    let hh = match (bare.contains(':'), p == 443) {
        (true, true) => format!("[{bare}]"),
        (true, false) => format!("[{bare}]:{p}"),
        (false, true) => bare.into(),
        (false, false) => format!("{bare}:{p}"),
    };
    let mut dial = Some(dial);
    let mut failed_pooled_id: Option<u64> = None;
    let mut force_direct = false;

    loop {
        let (gen, now) = (r.current_doh_gen(), Instant::now());
        let use_pool = !force_direct && view_gen == gen.1;
        let fresh = |e: &PooledDoh, n| !e.s.is_closed() && e.g == gen && n <= e.exp && n <= e.idle;

        let slot = PoolState::acquire_slot(&r.doh_pool, use_pool, gen, &key, now, |e, n| {
            (fresh(e, n) && failed_pooled_id != Some(e.id)).then(|| {
                e.idle = n + DOH_IDLE;
                (e.s.clone(), e.id)
            })
        });

        match slot {
            PoolSlot::Pooled((mut s, pooled_id)) => match doh_h2(&mut s, &hh, path, req).await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    let evicted = {
                        let mut pool = r.doh_pool.lock();
                        if pool
                            .entries
                            .get(&key)
                            .is_some_and(|ent| ent.id == pooled_id || ent.s.is_closed())
                        {
                            pool.entries.remove(&key)
                        } else {
                            None
                        }
                    };
                    drop(evicted);
                    if failed_pooled_id.is_some() {
                        return Err(e);
                    }
                    failed_pooled_id = Some(pooled_id);
                    continue;
                }
            },
            PoolSlot::Wait(mut rx) => {
                if let Some(res) = rx
                    .wait_for(Option::is_some)
                    .await
                    .ok()
                    .and_then(|v| (*v).clone())
                {
                    match res {
                        Ok(DohDialOut::H2(mut s)) => {
                            return doh_h2(&mut s, &hh, path, req).await;
                        }
                        Ok(DohDialOut::Http1) => {
                            force_direct = true;
                            continue;
                        }
                        Err(e) => return Err(anyhow!(e)),
                    }
                }
                continue;
            }
            PoolSlot::Lead(mut guard) => {
                let dial_fn = dial.take().ok_or_else(|| anyhow!("DoH dial consumed"))?;
                let tls_cfg = r.client_tls(DnsTlsKind::Doh, skip_cert_verify);
                let tls_res = async {
                    let stream = dial_fn().await?;
                    tls_conn(&tls_cfg, bare, stream).await
                }
                .await;
                let tls = match tls_res {
                    Ok(t) => t,
                    Err(e) => {
                        if let Some(mut g) = guard.take() {
                            g.done(Err(format!("{e:#}")));
                        }
                        return Err(e);
                    }
                };
                let (h2, io) = (
                    tls.get_ref().1.alpn_protocol() == Some(b"h2"),
                    TokioIo::new(tls),
                );
                if !h2 {
                    if let Some(mut g) = guard.take() {
                        g.done(Ok(DohDialOut::Http1));
                    }
                    let (mut s, c) = timed(3000, "DoH H1", http1::handshake(io)).await?;
                    tokio::spawn(async move {
                        let _ = c.await;
                    });
                    let q = doh_req(path, Some(&hh), req)?;
                    return doh_resp(timed(3000, "DoH H1", s.send_request(q)).await?, req).await;
                }
                let h2_res =
                    timed(3000, "DoH H2", http2::handshake(TokioExecutor::new(), io)).await;
                let (mut s, c) = match h2_res {
                    Ok(v) => v,
                    Err(e) => {
                        if let Some(mut g) = guard.take() {
                            g.done(Err(format!("{e:#}")));
                        }
                        return Err(e);
                    }
                };
                tokio::spawn(async move {
                    let _ = c.await;
                });
                let mut inserted_id: Option<u64> = None;
                if let Some(mut g) = guard.take() {
                    let mut to_drop = Vec::new();
                    let tx = {
                        let (n, mut pool) = (Instant::now(), r.doh_pool.lock());
                        let cur_gen = r.current_doh_gen();
                        if !s.is_closed() && gen == cur_gen && view_gen == cur_gen.1 {
                            pool.prune_for_insert(&key, n, fresh, |e| e.idle, &mut to_drop);
                            let id = pool.alloc_id();
                            if let Some(old) = pool.entries.insert(
                                key.clone(),
                                PooledDoh {
                                    id,
                                    s: s.clone(),
                                    exp: n + DOH_AGE,
                                    idle: n + DOH_IDLE,
                                    g: gen,
                                },
                            ) {
                                to_drop.push(old);
                            }
                            inserted_id = Some(id);
                        }
                        g.take_for_locked_publish(&mut pool)
                    };
                    if let Some(tx) = tx {
                        let _ = tx.send(Some(Ok(DohDialOut::H2(s.clone()))));
                    }
                    drop(to_drop);
                }
                match doh_h2(&mut s, &hh, path, req).await {
                    Ok(resp) => return Ok(resp),
                    Err(e) => {
                        if let Some(id) = inserted_id {
                            let mut pool = r.doh_pool.lock();
                            if pool
                                .entries
                                .get(&key)
                                .is_some_and(|ent| ent.id == id || ent.s.is_closed())
                            {
                                pool.entries.remove(&key);
                            }
                        }
                        return Err(e);
                    }
                }
            }
        }
    }
}
struct CancelOnDrop(Option<CancellationToken>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(c) = self.0.take() {
            c.cancel();
        }
    }
}
struct CloseEndpointOnDrop(Option<Endpoint>);
impl Drop for CloseEndpointOnDrop {
    fn drop(&mut self) {
        if let Some(ep) = self.0.take() {
            ep.close(0u32.into(), b"fail");
        }
    }
}

fn dns_target_addr(host: &str, port: u16) -> TargetAddr {
    strip_b(host).parse().map_or_else(
        |_| TargetAddr::Domain(host.into(), port),
        |ip| TargetAddr::Ip(SocketAddr::new(ip, port)),
    )
}

enum QuicTargetSpec<'a> {
    Direct(SocketAddr),
    Detour {
        dl: &'a dyn DnsDetourDialer,
        proxy: &'a str,
        host: &'a str,
        port: u16,
        dial_timeout_ms: u64,
    },
}

fn spawn_relay_udp_bridge(
    relay: Arc<dyn PacketRelay>,
    target: TargetAddr,
) -> Result<(SocketAddr, CancellationToken)> {
    let bridge_std = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    bridge_std.set_nonblocking(true)?;
    let bridge_addr = bridge_std.local_addr()?;
    let bridge = Arc::new(UdpSocket::from_std(bridge_std)?);
    let cancel = CancellationToken::new();
    let cancel_c = cancel.clone();
    tokio::spawn(async move {
        let mut client_peer: Option<SocketAddr> = None;
        let (mut lbuf, mut rbuf) = (vec![0u8; 4096], vec![0u8; 4096]);
        loop {
            tokio::select! {
                biased;
                _ = cancel_c.cancelled() => break,
                res = bridge.recv_from(&mut lbuf) => match res {
                    Ok((n, src)) if n > 0 => {
                        client_peer = Some(src);
                        if relay.send_to(&lbuf[..n], &target).await.is_err() {
                            break;
                        }
                    }
                    Err(e) if is_transient_udp_err(&e) => {}
                    _ => break,
                },
                res = relay.recv_from(&mut rbuf) => match res {
                    Ok((n, _)) if n > 0 => {
                        if let Some(peer) = client_peer {
                            let _ = bridge.send_to(&rbuf[..n], peer).await;
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
    });
    Ok((bridge_addr, cancel))
}

#[allow(clippy::too_many_arguments)]
async fn dial_dns_quic_conn(
    r: &DnsResolver,
    view_gen: u64,
    key: &str,
    target: &QuicTargetSpec<'_>,
    sni: &str,
    skip_cert_verify: bool,
    is_h3: bool,
    timeout_ms: u64,
) -> Result<(Arc<DnsQuicSession>, bool)> {
    loop {
        let (gen, now) = (r.current_doh_gen(), Instant::now());
        let use_pool = view_gen == gen.1;
        let fresh = |e: &PooledDnsQuic, n| {
            e.sess.conn.close_reason().is_none() && e.g == gen && n <= e.exp && n <= e.idle
        };

        let slot = PoolState::acquire_slot(&r.quic_pool, use_pool, gen, key, now, |e, n| {
            fresh(e, n).then(|| {
                e.idle = n + DOH_IDLE;
                e.sess.clone()
            })
        });

        match slot {
            PoolSlot::Pooled(sess) => return Ok((sess, true)),
            PoolSlot::Wait(mut rx) => {
                if let Some(res) = rx
                    .wait_for(Option::is_some)
                    .await
                    .ok()
                    .and_then(|v| (*v).clone())
                {
                    return res.map(|sess| (sess, false)).map_err(|e| anyhow!(e));
                }
                continue;
            }
            PoolSlot::Lead(mut guard) => {
                let dial_res: Result<Arc<DnsQuicSession>> = async {
                    let tls_cfg = r.client_tls(
                        if is_h3 {
                            DnsTlsKind::Doh3
                        } else {
                            DnsTlsKind::Doq
                        },
                        skip_cert_verify,
                    );
                    let mut tr = TransportConfig::default();
                    tr.max_idle_timeout(Some(VarInt::from_u32(30_000).into()));
                    tr.keep_alive_interval(Some(Duration::from_secs(10)));
                    let mut qcfg = quinn::ClientConfig::new(Arc::new(
                        QuicClientConfig::try_from(tls_cfg)
                            .map_err(|e| anyhow!("DNS QUIC TLS: {e}"))?,
                    ));
                    qcfg.transport_config(Arc::new(tr));

                    let (remote, relay_cancel) = match target {
                        QuicTargetSpec::Direct(sa) => (*sa, None),
                        QuicTargetSpec::Detour {
                            dl,
                            proxy,
                            host,
                            port,
                            dial_timeout_ms,
                        } => {
                            let rel = timed(
                                *dial_timeout_ms,
                                if is_h3 {
                                    "detour DoH3 UDP"
                                } else {
                                    "detour DoQ UDP"
                                },
                                dl.dial_dns_udp(proxy, host, *port),
                            )
                            .await?;
                            let tgt = dns_target_addr(host, *port);
                            let (addr, cancel) = spawn_relay_udp_bridge(rel, tgt)?;
                            (addr, Some(cancel))
                        }
                    };
                    let mut cancel_guard = CancelOnDrop(relay_cancel);
                    let udp =
                        create_std_udp_socket_for_ip(remote.is_ipv6(), remote.ip().is_loopback())?;
                    cs::tune_quic_udp_socket(&socket2::SockRef::from(&udp));
                    let rt = quinn::default_runtime().ok_or_else(|| anyhow!("no quinn runtime"))?;
                    let mut ep = Endpoint::new(EndpointConfig::default(), None, udp, rt)?;
                    ep.set_default_client_config(qcfg);
                    let mut ep_guard = CloseEndpointOnDrop(Some(ep));
                    let clean_sni = strip_b(sni);
                    let tls_name = if skip_cert_verify && clean_sni.parse::<IpAddr>().is_ok() {
                        "localhost"
                    } else {
                        clean_sni
                    };
                    let connecting = ep_guard
                        .0
                        .as_ref()
                        .unwrap()
                        .connect(remote, tls_name)
                        .map_err(|e| anyhow!("DNS QUIC connect: {e}"))?;
                    let conn =
                        timed(timeout_ms, if is_h3 { "DoH3" } else { "DoQ" }, connecting).await?;
                    let h3_ctrl = if is_h3 {
                        crate::proxy::outbound::open_h3_ctrl_uni(&conn).await
                    } else {
                        None
                    };
                    Ok(Arc::new(DnsQuicSession {
                        ep: ep_guard.0.take().unwrap(),
                        conn,
                        _h3_ctrl: h3_ctrl,
                        relay_cancel: cancel_guard.0.take(),
                    }))
                }
                .await;

                let sess = match dial_res {
                    Ok(s) => s,
                    Err(e) => {
                        if let Some(mut g) = guard.take() {
                            g.done(Err(format!("{e:#}")));
                        }
                        return Err(e);
                    }
                };

                if let Some(mut g) = guard.take() {
                    let mut to_drop = Vec::new();
                    let tx = {
                        let (n, mut p) = (Instant::now(), r.quic_pool.lock());
                        let cur_gen = r.current_doh_gen();
                        if gen == cur_gen && view_gen == cur_gen.1 {
                            p.prune_for_insert(key, n, fresh, |e| e.idle, &mut to_drop);
                            if let Some(existing) = p.entries.get_mut(key) {
                                existing.idle = n + DOH_IDLE;
                            } else {
                                p.entries.insert(
                                    key.to_string(),
                                    PooledDnsQuic {
                                        sess: sess.clone(),
                                        exp: n + DOH_AGE,
                                        idle: n + DOH_IDLE,
                                        g: gen,
                                    },
                                );
                            }
                        }
                        g.take_for_locked_publish(&mut p)
                    };
                    if let Some(tx) = tx {
                        let _ = tx.send(Some(Ok(sess.clone())));
                    }
                    drop(to_drop);
                }
                return Ok((sess, false));
            }
        }
    }
}

async fn doq_exchange(conn: &quinn::Connection, req: &[u8]) -> Result<(Vec<u8>, Message)> {
    if req.len() < 2 {
        bail!("DoQ short request");
    }
    let orig_id = [req[0], req[1]];
    let mut q = req.to_vec();
    q[0] = 0;
    q[1] = 0;
    let n = u16::try_from(q.len()).map_err(|_| anyhow!("DoQ >64KiB"))?;
    let (mut send, mut recv) = timed(2000, "DoQ open_bi", conn.open_bi()).await?;
    let mut frame = Vec::with_capacity(2 + q.len());
    frame.extend_from_slice(&n.to_be_bytes());
    frame.extend_from_slice(&q);
    timed(2500, "DoQ write", async {
        send.write_all(&frame).await?;
        send.finish().map_err(|e| anyhow!("DoQ finish: {e}"))
    })
    .await?;
    let mut lb = [0u8; 2];
    timed(3000, "DoQ len", recv.read_exact(&mut lb)).await?;
    let rlen = u16::from_be_bytes(lb) as usize;
    if rlen < 12 {
        bail!("DoQ short response ({rlen}B)");
    }
    let mut resp = vec![0u8; rlen];
    timed(3000, "DoQ body", recv.read_exact(&mut resp)).await?;
    resp[0] = orig_id[0];
    resp[1] = orig_id[1];
    let msg = validate_resp(req, &resp)?;
    Ok((resp, msg))
}

async fn doh3_exchange(
    conn: &quinn::Connection,
    authority: &str,
    path: &str,
    req: &[u8],
) -> Result<(Vec<u8>, Message)> {
    let (mut send, mut recv) = timed(2000, "DoH3 open_bi", conn.open_bi()).await?;
    let cl = req.len().to_string();
    let hdr = encode_h3_headers_frame(
        &[0, 0],
        &[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", authority),
            (":path", path),
            ("content-type", DOH_CT),
            ("accept", DOH_CT),
            ("content-length", &cl),
        ],
    );
    let data = encode_h3_data_frame(req);
    timed(2500, "DoH3 write", async {
        send.write_all(&hdr).await?;
        send.write_all(&data).await?;
        send.finish().map_err(|e| anyhow!("DoH3 finish: {e}"))
    })
    .await?;
    let resp_hdrs = timed(3000, "DoH3 headers", read_h3_headers_map(&mut recv, "DoH3")).await?;
    let status = resp_hdrs.get(":status").map(String::as_str).unwrap_or("");
    if !status.starts_with('2') {
        bail!("DoH3 status '{status}'");
    }
    let mut body = Vec::new();
    timed(3000, "DoH3 body", async {
        loop {
            let Some(ft) = read_quic_varint_opt_async(&mut recv).await? else {
                break;
            };
            let fl = read_quic_varint_async(&mut recv).await? as usize;
            if fl > 65536 || body.len().saturating_add(fl) > 65536 {
                bail!("DoH3 body > 64KiB");
            }
            if ft == 0 {
                let start = body.len();
                body.resize(start + fl, 0);
                if fl > 0 {
                    recv.read_exact(&mut body[start..]).await?;
                }
            } else if fl > 0 {
                let mut skip = vec![0u8; fl];
                recv.read_exact(&mut skip).await?;
            }
        }
        Ok::<(), anyhow::Error>(())
    })
    .await?;
    let msg = validate_resp(req, &body)?;
    Ok((body, msg))
}

#[allow(clippy::too_many_arguments)]
async fn quic_dns_pooled(
    r: &DnsResolver,
    view_gen: u64,
    key: String,
    target: &QuicTargetSpec<'_>,
    sni: &str,
    port: u16,
    path: Option<&str>,
    skip_cert_verify: bool,
    req: &[u8],
    timeout_ms: u64,
) -> Result<(Vec<u8>, Message)> {
    let is_h3 = path.is_some();
    let bare = strip_b(sni);
    let auth = match (bare.contains(':'), port == 443) {
        (true, true) => format!("[{bare}]"),
        (true, false) => format!("[{bare}]:{port}"),
        (false, true) => bare.into(),
        (false, false) => format!("{bare}:{port}"),
    };
    for attempt in 0..2 {
        let (sess, from_cache) = dial_dns_quic_conn(
            r,
            view_gen,
            &key,
            target,
            sni,
            skip_cert_verify,
            is_h3,
            timeout_ms,
        )
        .await?;
        let res = match path {
            Some(p) => doh3_exchange(&sess.conn, &auth, p, req).await,
            None => doq_exchange(&sess.conn, req).await,
        };
        match res {
            Ok(v) => return Ok(v),
            Err(e) => {
                let evicted = {
                    let mut p = r.quic_pool.lock();
                    if p.entries
                        .get(&key)
                        .is_some_and(|ent| Arc::ptr_eq(&ent.sess, &sess))
                    {
                        p.entries.remove(&key)
                    } else {
                        None
                    }
                };
                drop(evicted);
                if attempt == 0 && from_cache {
                    continue;
                }
                return Err(e);
            }
        }
    }
    bail!("DNS QUIC failed")
}

async fn try_quic_wire_one(
    r: &DnsResolver,
    view_gen: u64,
    srv: &Spec,
    port: u16,
    key_prefix: &str,
    target: QuicTargetSpec<'_>,
    req: &[u8],
) -> Option<Result<(Vec<u8>, Message)>> {
    let (proto_tag, path, sni, skip_cert_verify, force_quic, timeout_ms) = match &srv.kind {
        UK::Doq {
            sni,
            skip_cert_verify,
            ..
        } => ("doq", None, sni.as_str(), *skip_cert_verify, true, 3000u64),
        UK::Doh {
            path,
            sni,
            skip_cert_verify,
            prefer_h3: true,
            force_h3,
            ..
        } => (
            "h3",
            Some(path.as_str()),
            sni.as_str(),
            *skip_cert_verify,
            *force_h3,
            if *force_h3 { 3000 } else { 1500 },
        ),
        _ => return None,
    };
    let key = format!("{proto_tag}:{key_prefix}|{sni}|{skip_cert_verify}");
    let res = quic_dns_pooled(
        r,
        view_gen,
        key,
        &target,
        sni,
        port,
        path,
        skip_cert_verify,
        req,
        timeout_ms,
    )
    .await;
    (force_quic || res.is_ok()).then_some(res)
}

enum OwnedQuicTarget {
    Direct(SocketAddr),
    Detour {
        dl: Arc<dyn DnsDetourDialer>,
        proxy: String,
        host: String,
        port: u16,
        dial_timeout_ms: u64,
    },
}

impl OwnedQuicTarget {
    fn as_spec(&self) -> QuicTargetSpec<'_> {
        match self {
            Self::Direct(sa) => QuicTargetSpec::Direct(*sa),
            Self::Detour {
                dl,
                proxy,
                host,
                port,
                dial_timeout_ms,
            } => QuicTargetSpec::Detour {
                dl: &**dl,
                proxy,
                host,
                port: *port,
                dial_timeout_ms: *dial_timeout_ms,
            },
        }
    }
}

struct AbortH3OnDrop {
    handle: tokio::task::JoinHandle<Result<(Vec<u8>, Message)>>,
    detach: bool,
}

impl Drop for AbortH3OnDrop {
    fn drop(&mut self) {
        if !self.detach {
            self.handle.abort();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn race_prefer_h3_doh<Fut>(
    r: &DnsResolver,
    view_gen: u64,
    h3_key: String,
    target: OwnedQuicTarget,
    sni: &str,
    port: u16,
    path: &str,
    skip_cert_verify: bool,
    req: &[u8],
    tcp_fut: Fut,
) -> Result<(Vec<u8>, Message)>
where
    Fut: Future<Output = Result<(Vec<u8>, Message)>>,
{
    let gen = r.current_doh_gen();
    if r.h3_in_cooldown(&h3_key, gen) {
        return tcp_fut.await;
    }
    if r.has_fresh_quic_session(&h3_key, view_gen, gen) {
        let spec = target.as_spec();
        match quic_dns_pooled(
            r,
            view_gen,
            h3_key.clone(),
            &spec,
            sni,
            port,
            Some(path),
            skip_cert_verify,
            req,
            1500,
        )
        .await
        {
            Ok(v) => {
                r.clear_h3_cooldown(&h3_key);
                return Ok(v);
            }
            Err(_) => {
                r.record_h3_failure(&h3_key, gen);
                return tcp_fut.await;
            }
        }
    }
    let Some(r_arc) = r.self_weak.read().upgrade() else {
        return tcp_fut.await;
    };
    let h3_done = Arc::new(std::sync::atomic::AtomicU8::new(0));
    let h3_done_bg = h3_done.clone();
    let h3_key_bg = h3_key.clone();
    let sni_bg = sni.to_string();
    let path_bg = path.to_string();
    let req_bg = req.to_vec();
    let in_det = in_dns_detour();
    let run_h3 = async move {
        let spec = target.as_spec();
        let res = quic_dns_pooled(
            &r_arc,
            view_gen,
            h3_key_bg.clone(),
            &spec,
            &sni_bg,
            port,
            Some(&path_bg),
            skip_cert_verify,
            &req_bg,
            1500,
        )
        .await;
        match res {
            Ok(v) => {
                h3_done_bg.store(1, std::sync::atomic::Ordering::Release);
                r_arc.clear_h3_cooldown(&h3_key_bg);
                Ok(v)
            }
            Err(e) => {
                h3_done_bg.store(2, std::sync::atomic::Ordering::Release);
                r_arc.record_h3_failure(&h3_key_bg, gen);
                Err(e)
            }
        }
    };
    let handle = if in_det {
        tokio::spawn(IN_DNS_DETOUR.scope(true, run_h3))
    } else {
        tokio::spawn(run_h3)
    };
    let mut h3_guard = AbortH3OnDrop {
        handle,
        detach: false,
    };
    tokio::select! {
        h3_res = &mut h3_guard.handle => {
            return match h3_res {
                Ok(Ok(v)) => Ok(v),
                _ => tcp_fut.await,
            };
        }
        _ = tokio::time::sleep(H3_FALLBACK_STAGGER) => {}
    }
    let mut tcp_fut = std::pin::pin!(tcp_fut);
    tokio::select! {
        h3_res = &mut h3_guard.handle => match h3_res {
            Ok(Ok(v)) => Ok(v),
            _ => tcp_fut.await,
        },
        tcp_res = &mut tcp_fut => match tcp_res {
            Ok(v) => {
                let state = h3_done.load(std::sync::atomic::Ordering::Acquire);
                if state == 0 {
                    r.note_h3_slow_race(&h3_key, gen);
                    match h3_done.load(std::sync::atomic::Ordering::Acquire) {
                        1 => r.clear_h3_cooldown(&h3_key),
                        2 => r.record_h3_failure(&h3_key, gen),
                        _ => h3_guard.detach = true,
                    }
                }
                Ok(v)
            }
            Err(tcp_err) => match (&mut h3_guard.handle).await {
                Ok(Ok(v)) => Ok(v),
                _ => Err(tcp_err),
            },
        },
    }
}

pub(super) async fn wire_one(
    r: &DnsResolver,
    c: &Cfg,
    srv: &Spec,
    req: &[u8],
    sc: Sc,
) -> Result<(Vec<u8>, Message)> {
    let Some((net, h, p)) = srv.upstream_endpoint() else {
        bail!("no endpoint for system");
    };
    let dl = (!matches!(sc, Sc::Proxy | Sc::Boot(_)) && !in_dns_detour())
        .then(|| r.detour.read().as_ref().and_then(Weak::upgrade))
        .flatten();
    let det = dl.as_ref().and_then(|d| match srv.detour.as_deref() {
        Some(x) if x.eq_ignore_ascii_case("DIRECT") => None,
        Some(x) => Some(x.to_string()),
        None if c.respect_rules => d.resolve_dns_detour(net, h, p),
        None => None,
    });
    let is_udp = matches!(srv.kind, UK::Udp(..));
    if let (Some(nm), Some(dl)) = (det, dl) {
        return IN_DNS_DETOUR
            .scope(true, async move {
                if let UK::Doh {
                    path,
                    sni,
                    skip_cert_verify,
                    prefer_h3: true,
                    force_h3: false,
                    ..
                } = &srv.kind
                {
                    return race_prefer_h3_doh(
                        r,
                        c.gen,
                        format!("h3:detour:{nm}|{h}:{p}|{sni}|{skip_cert_verify}"),
                        OwnedQuicTarget::Detour {
                            dl: dl.clone(),
                            proxy: nm.clone(),
                            host: h.to_string(),
                            port: p,
                            dial_timeout_ms: 1500,
                        },
                        sni,
                        p,
                        path,
                        *skip_cert_verify,
                        req,
                        stream_one(
                            r,
                            c.gen,
                            srv,
                            req,
                            || format!("detour:{nm}|{h}:{p}|{}", srv.raw),
                            None,
                            || timed(3000, "detour TCP", dl.dial_dns_tcp(&nm, h, p)),
                        ),
                    )
                    .await;
                }
                let quic_to = match &srv.kind {
                    UK::Doh {
                        force_h3: false, ..
                    } => 1500,
                    _ => 3000,
                };
                if let Some(res) = try_quic_wire_one(
                    r,
                    c.gen,
                    srv,
                    p,
                    &format!("detour:{nm}|{h}:{p}"),
                    QuicTargetSpec::Detour {
                        dl: &*dl,
                        proxy: &nm,
                        host: h,
                        port: p,
                        dial_timeout_ms: quic_to,
                    },
                    req,
                )
                .await
                {
                    return res;
                }
                let mut tr = None;
                if is_udp {
                    match udp_dns_pooled(
                        r,
                        c.gen,
                        format!("detour:{nm}|{h}:{p}"),
                        req,
                        &[400, 900, 1500],
                        DOH_AGE,
                        "detour UDP",
                        || async {
                            let rel = timed(3000, "detour UDP", dl.dial_dns_udp(&nm, h, p)).await?;
                            Ok(UdpTransport::Detour {
                                relay: rel,
                                target: dns_target_addr(h, p),
                            })
                        },
                    )
                    .await
                    {
                        Ok(v) => {
                            if !is_trunc(&v.0) {
                                return Ok(v);
                            }
                            tr = Some(v);
                        }
                        Err(UdpPoolErr::Dial(_)) => {}
                        Err(UdpPoolErr::Exchange(e)) => return Err(e),
                    }
                }
                stream_one(
                    r,
                    c.gen,
                    srv,
                    req,
                    || format!("detour:{nm}|{h}:{p}|{}", srv.raw),
                    tr,
                    || timed(3000, "detour TCP", dl.dial_dns_tcp(&nm, h, p)),
                )
                .await
            })
            .await;
    }
    let sa = SocketAddr::new(
        bootstrap(
            r,
            c,
            h,
            match sc {
                Sc::Boot(d) => d + 1,
                _ => 0,
            },
        )
        .await?,
        p,
    );
    if let UK::Doh {
        path,
        sni,
        skip_cert_verify,
        prefer_h3: true,
        force_h3: false,
        ..
    } = &srv.kind
    {
        return race_prefer_h3_doh(
            r,
            c.gen,
            format!("h3:direct|{sa}|{sni}|{skip_cert_verify}"),
            OwnedQuicTarget::Direct(sa),
            sni,
            p,
            path,
            *skip_cert_verify,
            req,
            stream_one(
                r,
                c.gen,
                srv,
                req,
                || format!("direct|{sa}|{}", srv.raw),
                None,
                || dial_physical_tcp(sa, Duration::from_millis(2500)),
            ),
        )
        .await;
    }
    if let Some(res) = try_quic_wire_one(
        r,
        c.gen,
        srv,
        p,
        &format!("direct|{sa}"),
        QuicTargetSpec::Direct(sa),
        req,
    )
    .await
    {
        return res;
    }
    let mut tr = None;
    if is_udp {
        let v = udp_dns_pooled(
            r,
            c.gen,
            format!("direct|{sa}"),
            req,
            &[250, 750, 1500],
            UDP_DIRECT_AGE,
            "direct UDP",
            || async move {
                let sock = create_udp_socket_for_ip(sa.is_ipv6(), sa.ip().is_loopback())?;
                Ok(UdpTransport::Direct { sock, addr: sa })
            },
        )
        .await
        .map_err(UdpPoolErr::into_anyhow)?;
        if !is_trunc(&v.0) {
            return Ok(v);
        }
        tr = Some(v);
    }
    stream_one(
        r,
        c.gen,
        srv,
        req,
        || format!("direct|{sa}|{}", srv.raw),
        tr,
        || dial_physical_tcp(sa, Duration::from_millis(2500)),
    )
    .await
}
pub(super) fn is_dir(s: &Spec) -> bool {
    s.detour
        .as_deref()
        .is_none_or(|d| d.eq_ignore_ascii_case("DIRECT"))
}
pub(super) fn srv_eq(s: &Spec, a: &str, b: &str) -> bool {
    s.upstream_endpoint().is_some_and(|(_, h, _)| {
        let n = strip_b(h).trim_end_matches('.');
        n.eq_ignore_ascii_case(a) || n.eq_ignore_ascii_case(b)
    })
}
pub(super) fn srv_lbl(s: &[Spec]) -> String {
    match s.first() {
        None => "system".into(),
        Some(f) if s.len() > 1 => format!("{} (+{})", f.raw, s.len() - 1),
        Some(f) => f.raw.clone(),
    }
}
pub(super) async fn timed<T, E: Into<anyhow::Error>>(
    ms: u64,
    lbl: &str,
    f: impl Future<Output = std::result::Result<T, E>>,
) -> Result<T> {
    crate::common::timed(Duration::from_millis(ms), f, &format!("{lbl} timeout")).await
}
pub(super) async fn system_lookup(host: &str, ipv6: bool) -> Result<Vec<IpAddr>> {
    if TUN_IPV4_ACTIVE.load(Relaxed)
        || TUN_IPV6_ACTIVE.load(Relaxed)
        || LINUX_TUN_ACTIVE.load(Relaxed)
        || EGRESS_IPV4_IF_INDEX.load(Relaxed) != 0
        || EGRESS_IPV6_IF_INDEX.load(Relaxed) != 0
    {
        bail!("skipping system DNS while TUN active for {host}");
    }
    let (mut v4, mut v6) = (vec![], vec![]);
    for sa in timed(4000, "system DNS", tokio::net::lookup_host((host, 0u16))).await? {
        match sa.ip() {
            ip @ V4(_) if !v4.contains(&ip) => v4.push(ip),
            ip @ V6(_) if ipv6 && !v6.contains(&ip) => v6.push(ip),
            _ => {}
        }
    }
    v4.extend(v6);
    if v4.is_empty() {
        bail!("system DNS empty for {host}");
    }
    Ok(v4)
}
pub fn bind_egress_socket_options(sock: &Socket, is_v6: bool) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Networking::WinSock::*;
        let (idx, lvl, uo, mo, val) = if !is_v6 {
            let i = EGRESS_IPV4_IF_INDEX.load(Relaxed);
            (i, IPPROTO_IP, IP_UNICAST_IF, IP_MULTICAST_IF, i.to_be())
        } else {
            let i = EGRESS_IPV6_IF_INDEX.load(Relaxed);
            (i, IPPROTO_IPV6, IPV6_UNICAST_IF, IPV6_MULTICAST_IF, i)
        };
        if idx != 0 {
            let (raw, p) = (
                sock.as_raw_socket() as usize,
                &val as *const u32 as *const u8,
            );
            unsafe {
                setsockopt(raw, lvl, uo, p, 4);
                setsockopt(raw, lvl, mo, p, 4);
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let _ = is_v6;
        let mark = ROUTING_MARK.load(Relaxed);
        if mark != 0 {
            let _ = sock.set_mark(mark);
        }
        if let Some(dev) = crate::dns::resolver::current_egress_iface() {
            let _ = sock.bind_device(Some(dev.as_bytes()));
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    let _ = (sock, is_v6);
}
pub(super) fn bind_physical_socket(v6: bool, lo: bool, tcp: bool) -> Result<Socket> {
    if !lo {
        let (tun, eg) = if v6 {
            (
                TUN_IPV6_ACTIVE.load(Relaxed),
                EGRESS_IPV6_IF_INDEX.load(Relaxed),
            )
        } else {
            (
                TUN_IPV4_ACTIVE.load(Relaxed),
                EGRESS_IPV4_IF_INDEX.load(Relaxed),
            )
        };
        if tun && eg == 0 && TUN_AUTO_DETECT_INTERFACE.load(Relaxed) {
            bail!("no physical egress while TUN active");
        }
    }
    let (dom, ty, pr) = (
        if v6 { Domain::IPV6 } else { Domain::IPV4 },
        if tcp { Type::STREAM } else { Type::DGRAM },
        if tcp { Protocol::TCP } else { Protocol::UDP },
    );
    let s = Socket::new(dom, ty, Some(pr))?;
    s.set_nonblocking(true)?;
    if tcp {
        cs::tune_tcp_socket(&s);
        if lo {
            let _ = s.set_send_buffer_size(1 << 20);
            let _ = s.set_recv_buffer_size(1 << 20);
        }
    } else {
        cs::tune_udp_socket(&s);
    }
    #[cfg(windows)]
    if !tcp {
        crate::dns::disable_udp_connreset_raw(s.as_raw_socket() as usize);
    }
    if !lo {
        bind_egress_socket_options(&s, v6);
    }
    let ip = match (v6, lo) {
        (true, true) => V6(Ipv6Addr::LOCALHOST),
        (true, false) => V6(Ipv6Addr::UNSPECIFIED),
        (false, true) => V4(Ipv4Addr::LOCALHOST),
        (false, false) => V4(Ipv4Addr::UNSPECIFIED),
    };
    s.bind(&SocketAddr::new(ip, 0).into())?;
    Ok(s)
}
pub async fn dial_physical_tcp(target: SocketAddr, to: Duration) -> Result<TcpStream> {
    let s = bind_physical_socket(target.is_ipv6(), target.ip().is_loopback(), true)?;
    let c = timeout(
        to,
        tokio::net::TcpSocket::from_std_stream(s.into()).connect(target),
    )
    .await
    .map_err(|_| anyhow!("TCP connect timeout {target}"))??;
    let _ = c.set_nodelay(true);
    Ok(c)
}
pub fn create_std_udp_socket_for_ip(v6: bool, lo: bool) -> Result<std::net::UdpSocket> {
    Ok(bind_physical_socket(v6, lo, false)?.into())
}
pub fn create_udp_socket_for_ip(v6: bool, lo: bool) -> Result<UdpSocket> {
    Ok(UdpSocket::from_std(create_std_udp_socket_for_ip(v6, lo)?)?)
}
pub(super) async fn framed<S: DnsStream>(
    mut s: S,
    req: &[u8],
    lbl: &str,
) -> Result<(Vec<u8>, Message)> {
    let n = u16::try_from(req.len()).map_err(|_| anyhow!("{lbl} >64KiB"))?;
    let mut f = Vec::with_capacity(2 + req.len());
    f.extend_from_slice(&n.to_be_bytes());
    f.extend_from_slice(req);
    timed(3000, lbl, async {
        s.write_all(&f).await?;
        s.flush().await
    })
    .await?;
    let mut buf = vec![0u8; timed(3000, lbl, s.read_u16()).await? as usize];
    timed(3000, lbl, s.read_exact(&mut buf)).await?;
    let msg = validate_resp(req, &buf)?;
    Ok((buf, msg))
}
pub(super) fn doh_req(uri: &str, hh: Option<&str>, req: &[u8]) -> Result<Request<Full<Bytes>>> {
    let mut b = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(CONTENT_TYPE, DOH_CT)
        .header(ACCEPT, DOH_CT);
    if let Some(h) = hh {
        b = b.header("host", h);
    }
    Ok(b.body(Full::new(req.to_vec().into()))?)
}
pub(super) async fn doh_resp(
    resp: hyper::Response<hyper::body::Incoming>,
    req: &[u8],
) -> Result<(Vec<u8>, Message)> {
    if !resp.status().is_success() {
        bail!("DoH status {}", resp.status());
    }
    if resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .map(str::trim)
        .is_some_and(|c| !c.is_empty() && !c.eq_ignore_ascii_case(DOH_CT))
    {
        bail!("DoH bad CT");
    }
    let b = timed(3000, "DoH body", async {
        Limited::new(resp.into_body(), 65536)
            .collect()
            .await
            .map_err(|e| anyhow!("DoH body: {e}"))
    })
    .await?
    .to_bytes();
    let msg = validate_resp(req, &b)?;
    Ok((b.to_vec(), msg))
}
pub(super) async fn doh_h2(
    s: &mut DohH2,
    hh: &str,
    path: &str,
    req: &[u8],
) -> Result<(Vec<u8>, Message)> {
    timed(2000, "DoH H2 ready", s.ready()).await?;
    let r = doh_req(&format!("https://{hh}{path}"), None, req)?;
    doh_resp(timed(3000, "DoH H2", s.send_request(r)).await?, req).await
}
