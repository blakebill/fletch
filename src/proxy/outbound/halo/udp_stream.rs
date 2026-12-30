use super::*;
use crate::common::udp_frame::{
    UDP_STREAM_WRITER_QUEUE_CAP, UDP_STREAM_WRITE_BATCH_BYTES, UDP_STREAM_WRITE_BATCH_PKTS,
};
use crate::transport::halo::MAX_STREAM_UDP_PAYLOAD;

async fn write_or_drain<F>(cancel: &CancellationToken, fut: F) -> std::io::Result<()>
where
    F: Future<Output = std::io::Result<()>>,
{
    tokio::pin!(fut);
    if cancel.is_cancelled() {
        return tokio::time::timeout(Duration::from_millis(500), &mut fut)
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "HALO stream UDP writer drain timeout",
                )
            })?;
    }
    tokio::select! {
        biased;
        r = &mut fut => r,
        _ = cancel.cancelled() => {
            tokio::time::timeout(Duration::from_millis(500), &mut fut)
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "HALO stream UDP writer drain timeout",
                    )
                })?
        }
    }
}

async fn recv_queued_or_wait(
    rx: &mut mpsc::Receiver<(Bytes, TargetAddr)>,
    cancel: &CancellationToken,
) -> Option<(Bytes, TargetAddr)> {
    if let Ok(p) = rx.try_recv() {
        return Some(p);
    }
    tokio::select! {
        biased;
        p = rx.recv() => p,
        _ = cancel.cancelled() => rx.try_recv().ok(),
    }
}

struct StreamUdpWriter {
    w: tokio::io::WriteHalf<BoxS>,
    rx: mpsc::Receiver<(Bytes, TargetAddr)>,
    pre_hdr: BytesMut,
    opened: bool,
    addr_refresh_ms: u64,
    targets: HashMap<TargetAddr, (u16, u64, u64)>,
    next_assoc: u16,
    shared_assocs: Arc<SyncMutex<HashMap<u16, TargetAddr>>>,
    cancel: CancellationToken,
    write_err: Arc<SyncMutex<Option<String>>>,
}

impl StreamUdpWriter {
    fn encode_dgram(
        &mut self,
        batch: &mut BytesMut,
        data: &[u8],
        target: TargetAddr,
        now_ms: u64,
        idle_resend_ms: u64,
    ) {
        let refresh_ms = self.addr_refresh_ms;
        let (assoc_id, with_addr) = if target.port() == 0 {
            (0u16, false)
        } else if let Some((aid, last_sent_ms, last_addr_ms)) = self.targets.get_mut(&target) {
            let idle_resumed = now_ms.saturating_sub(*last_sent_ms) >= idle_resend_ms;
            *last_sent_ms = now_ms;
            let addr_stale = now_ms.saturating_sub(*last_addr_ms) >= refresh_ms;
            let wa = idle_resumed || addr_stale;
            if wa {
                *last_addr_ms = now_ms;
            }
            (*aid, wa)
        } else if self.targets.len() < 255 {
            let aid = self.next_assoc.max(UDP_FALLBACK_STREAM_AID + 1);
            self.next_assoc = aid.wrapping_add(1).max(UDP_FALLBACK_STREAM_AID + 1);
            self.targets.insert(target.clone(), (aid, now_ms, now_ms));
            self.shared_assocs.lock().insert(aid, target.clone());
            (aid, true)
        } else {
            self.shared_assocs
                .lock()
                .entry(UDP_FALLBACK_STREAM_AID)
                .or_insert_with(|| target.clone());
            (UDP_FALLBACK_STREAM_AID, true)
        };
        let prev_len = batch.len();
        if encode_halo_stream_udp(batch, assoc_id, with_addr.then_some(&target), data).is_err() {
            batch.truncate(prev_len);
        }
    }

    async fn run(mut self) {
        let mut batch = BytesMut::with_capacity(4096.max(2048 + self.pre_hdr.len()));
        let idle_resend_ms = UDP_TARGET_IDLE_RESEND_MS.min(self.addr_refresh_ms.saturating_mul(2));
        while let Some(first) = recv_queued_or_wait(&mut self.rx, &self.cancel).await {
            batch.clear();
            if !self.pre_hdr.is_empty() {
                batch.extend_from_slice(&self.pre_hdr.split());
            }
            if !self.opened {
                encode_plain_frame(&mut batch, 0, FRAME_OPEN_UDP, 0, &[]);
                self.opened = true;
            }
            let now_ms = mono_ms();
            let mut batch_cnt = 0usize;
            let mut cur = Some(first);
            while let Some((data, target)) = cur.take() {
                self.encode_dgram(&mut batch, &data, target, now_ms, idle_resend_ms);
                batch_cnt += 1;
                if batch_cnt < UDP_STREAM_WRITE_BATCH_PKTS
                    && batch.len() < UDP_STREAM_WRITE_BATCH_BYTES
                {
                    cur = self.rx.try_recv().ok();
                }
            }
            if batch.is_empty() {
                continue;
            }
            let res = write_or_drain(&self.cancel, async {
                self.w.write_all(&batch).await?;
                self.w.flush().await
            })
            .await;
            if batch.capacity() > 64 * 1024 {
                batch = BytesMut::with_capacity(4096);
            }
            if let Err(e) = res {
                *self.write_err.lock() = Some(format!("HALO stream UDP write failed: {e}"));
                break;
            }
        }
    }
}

pub(super) struct StreamUdpRx {
    pub(super) r: tokio::io::ReadHalf<BoxS>,
    pub(super) buf: BytesMut,
    pub(super) strip_http1: bool,
    pub(super) peer_cap: Option<Arc<AtomicU8>>,
    pub(super) assocs: HashMap<u16, TargetAddr>,
}

pub(super) struct StreamUdpPipe {
    pub(super) tx: mpsc::Sender<(Bytes, TargetAddr)>,
    pub(super) rx: Mutex<StreamUdpRx>,
    pub(super) shared_assocs: Arc<SyncMutex<HashMap<u16, TargetAddr>>>,
    pub(super) cancel: CancellationToken,
    pub(super) write_err: Arc<SyncMutex<Option<String>>>,
}

impl Drop for StreamUdpPipe {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl StreamUdpPipe {
    pub(super) fn new(
        raw: BoxS,
        pre_hdr: BytesMut,
        opened: bool,
        strip_http1: bool,
        addr_refresh_ms: u64,
        peer_cap: Option<Arc<AtomicU8>>,
    ) -> Self {
        let (r, w) = tokio::io::split(raw);
        let (tx, wrx) = mpsc::channel(UDP_STREAM_WRITER_QUEUE_CAP);
        let shared_assocs = Arc::new(SyncMutex::new(HashMap::new()));
        let cancel = CancellationToken::new();
        let write_err = Arc::new(SyncMutex::new(None));
        let writer = StreamUdpWriter {
            w,
            rx: wrx,
            pre_hdr,
            opened,
            addr_refresh_ms,
            targets: HashMap::new(),
            next_assoc: UDP_FALLBACK_STREAM_AID + 1,
            shared_assocs: shared_assocs.clone(),
            cancel: cancel.clone(),
            write_err: write_err.clone(),
        };
        tokio::spawn(writer.run());
        Self {
            tx,
            rx: Mutex::new(StreamUdpRx {
                r,
                buf: BytesMut::with_capacity(16 * 1024),
                strip_http1,
                peer_cap,
                assocs: HashMap::new(),
            }),
            shared_assocs,
            cancel,
            write_err,
        }
    }

    pub(super) fn fast(raw: BoxS, addr_refresh_ms: u64) -> Self {
        let mut pre = BytesMut::with_capacity(2);
        pre.put_u8(FAST_STREAM_MAGIC);
        pre.put_u8(FRAME_OPEN_UDP);
        Self::new(raw, pre, true, false, addr_refresh_ms, None)
    }

    pub(super) async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        if data.len() > MAX_STREAM_UDP_PAYLOAD {
            bail!("HALO stream UDP > {MAX_STREAM_UDP_PAYLOAD}B");
        }
        if target.port() != 0 {
            if let TargetAddr::Domain(h, _) = target {
                if h.len() > 255 {
                    bail!("domain > 255B");
                }
            }
        }
        if self
            .tx
            .send((Bytes::copy_from_slice(data), target.clone()))
            .await
            .is_err()
        {
            let msg = self
                .write_err
                .lock()
                .clone()
                .unwrap_or_else(|| "HALO stream UDP writer closed".to_string());
            bail!("{msg}");
        }
        Ok(data.len())
    }

    pub(super) async fn recv_frame<T>(&self, f: impl FnOnce(&[u8], TargetAddr) -> T) -> Result<T> {
        let StreamUdpRx {
            r,
            buf,
            strip_http1,
            peer_cap,
            assocs,
        } = &mut *self.rx.lock().await;
        loop {
            while *strip_http1 {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let end = pos + 4;
                    let (code, line) = http_status(&buf[..end]);
                    if code != Some(101) {
                        bail!("HALO UDP upgrade rejected: {line}");
                    }
                    if let Some(slot) = peer_cap.take() {
                        slot.store(peer_cap_from_http1_hdrs(&buf[..end]), Release);
                    }
                    buf.advance(end);
                    *strip_http1 = false;
                    break;
                }
                if buf.len() >= 8192 {
                    bail!("HALO UDP response header > 8192B");
                }
                buf.reserve(4096);
                if r.read_buf(buf).await? == 0 {
                    bail!("EOF HALO UDP 101");
                }
            }
            if let Some(frame) = parse_halo_stream_udp_frame(buf)? {
                match frame {
                    StreamUdpFrame::Fin { total } => {
                        buf.advance(total);
                        bail!("HALO stream UDP closed");
                    }
                    StreamUdpFrame::Other { total } => {
                        buf.advance(total);
                        continue;
                    }
                    StreamUdpFrame::Dgram {
                        aid,
                        addr: opt_addr,
                        payload_range: (po, pe),
                        total,
                    } => {
                        let resolved = if aid == 0 {
                            Some(opt_addr.unwrap_or(TargetAddr::Ip(HALO_ECHO_TARGET)))
                        } else if let Some(a) = opt_addr {
                            if aid != UDP_FALLBACK_STREAM_AID {
                                assocs.insert(aid, a.clone());
                            }
                            Some(a)
                        } else {
                            assocs
                                .get(&aid)
                                .cloned()
                                .or_else(|| self.shared_assocs.lock().get(&aid).cloned())
                        };
                        if let Some(a) = resolved {
                            let res = f(&buf[po..pe], a);
                            buf.advance(total);
                            return Ok(res);
                        }
                        buf.advance(total);
                        continue;
                    }
                }
            }
            if buf.is_empty() {
                buf.clear();
            }
            buf.reserve(16 * 1024);
            if r.read_buf(buf).await? == 0 {
                bail!("HALO stream UDP closed");
            }
        }
    }
}

#[doc(hidden)]
pub struct HaloStreamUdpRelay {
    pub(super) pipe: StreamUdpPipe,
    pub(super) _sess: UdpSessionActiveGuard,
}

impl HaloStreamUdpRelay {
    #[doc(hidden)]
    pub fn into_relay(raw: BoxS, addr_refresh_ms: u64) -> Arc<dyn PacketRelay> {
        Self::into_relay_with_opts(raw, BytesMut::new(), false, false, addr_refresh_ms, None)
    }

    #[doc(hidden)]
    pub fn into_fast_relay(raw: BoxS, addr_refresh_ms: u64) -> Arc<dyn PacketRelay> {
        Arc::new(Self {
            pipe: StreamUdpPipe::fast(raw, addr_refresh_ms),
            _sess: UdpSessionActiveGuard::open(),
        })
    }

    #[doc(hidden)]
    pub fn into_relay_with_opts(
        raw: BoxS,
        pre_hdr: BytesMut,
        opened: bool,
        strip_http1: bool,
        addr_refresh_ms: u64,
        peer_cap: Option<Arc<AtomicU8>>,
    ) -> Arc<dyn PacketRelay> {
        Arc::new(Self {
            pipe: StreamUdpPipe::new(raw, pre_hdr, opened, strip_http1, addr_refresh_ms, peer_cap),
            _sess: UdpSessionActiveGuard::open(),
        })
    }
}

#[async_trait]
impl PacketRelay for HaloStreamUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        self.pipe.send_to(data, target).await
    }

    async fn recv_from(&self, out: &mut [u8]) -> Result<(usize, TargetAddr)> {
        self.pipe.recv_frame(|s, a| (copy_out(s, out), a)).await
    }
}

type ShardPipes = Arc<[Arc<StreamUdpPipe>]>;

pub(super) fn fail_sharded_udp(
    shards: &SyncMutex<Option<ShardPipes>>,
    failed: &AtomicBool,
    fail_reason: &SyncMutex<Option<String>>,
    cancel: &CancellationToken,
    reason: String,
) {
    {
        let mut r = fail_reason.lock();
        if r.is_none() {
            *r = Some(reason);
        }
    }
    failed.store(true, Release);
    let dropped = shards.lock().take();
    drop(dropped);
    cancel.cancel();
}

pub(super) fn sharded_udp_err(fail_reason: &SyncMutex<Option<String>>) -> anyhow::Error {
    match fail_reason.lock().clone() {
        Some(msg) => anyhow!("HALO sharded QUIC stream UDP closed: {msg}"),
        None => anyhow!("HALO sharded QUIC stream UDP closed"),
    }
}

pub(super) struct ShardedQuicStreamUdpRelay {
    pub(super) shards: Arc<SyncMutex<Option<ShardPipes>>>,
    pub(super) rr: AtomicUsize,
    pub(super) rx: Option<Mutex<mpsc::Receiver<(Bytes, TargetAddr)>>>,
    pub(super) failed: Arc<AtomicBool>,
    pub(super) fail_reason: Arc<SyncMutex<Option<String>>>,
    pub(super) cancel: CancellationToken,
    pub(super) _sess: UdpSessionActiveGuard,
}

impl Drop for ShardedQuicStreamUdpRelay {
    fn drop(&mut self) {
        let dropped = self.shards.lock().take();
        drop(dropped);
        self.cancel.cancel();
    }
}

impl ShardedQuicStreamUdpRelay {
    pub(super) async fn new(dial: &HaloDial, st: &Arc<QuicConn<HaloQuicExtra>>) -> Result<Self> {
        let first = dial
            .open_quic_udp_pipe(st, true)
            .await?
            .ok_or_else(|| anyhow!("HALO QUIC stream UDP shard 0 unavailable"))?;
        let mut opened = Vec::with_capacity(QUIC_UDP_STREAM_SHARDS);
        opened.push(first);
        for _ in 1..QUIC_UDP_STREAM_SHARDS {
            if dial.shutdown.is_cancelled() {
                bail!("HALO outbound shutdown");
            }
            if is_quic_conn_dead(st) {
                bail!("HALO QUIC connection closed");
            }
            match dial.open_quic_udp_pipe(st, false).await {
                Ok(Some(pipe)) => opened.push(pipe),
                Ok(None) | Err(_) => break,
            }
        }
        let pipes: Arc<[Arc<StreamUdpPipe>]> = Arc::from(opened);
        let shards = Arc::new(SyncMutex::new(Some(pipes.clone())));
        let failed = Arc::new(AtomicBool::new(false));
        let fail_reason = Arc::new(SyncMutex::new(None));
        let cancel = st.extra.cancel.child_token();
        let rx = if pipes.len() == 1 {
            None
        } else {
            let (tx, rx) = mpsc::channel(512);
            for pipe in pipes.iter() {
                let pipe = pipe.clone();
                let tx = tx.clone();
                let c = cancel.clone();
                let sh = shards.clone();
                let fl = failed.clone();
                let fr = fail_reason.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
                            _ = c.cancelled() => break,
                            r = pipe.recv_frame(|s, a| (Bytes::copy_from_slice(s), a)) => match r {
                                Ok((pkt, addr)) => {
                                    tokio::select! {
                                        biased;
                                        _ = c.cancelled() => break,
                                        sr = tx.send((pkt, addr)) => {
                                            if sr.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    if !c.is_cancelled() {
                                        fail_sharded_udp(&sh, &fl, &fr, &c, e.to_string());
                                    }
                                    break;
                                }
                            }
                        }
                    }
                });
            }
            Some(Mutex::new(rx))
        };
        Ok(Self {
            shards,
            rr: AtomicUsize::new(0),
            rx,
            failed,
            fail_reason,
            cancel,
            _sess: UdpSessionActiveGuard::open(),
        })
    }
}

#[async_trait]
impl PacketRelay for ShardedQuicStreamUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        if self.failed.load(Acquire) || self.cancel.is_cancelled() {
            return Err(sharded_udp_err(&self.fail_reason));
        }
        let pipes = self.shards.lock().clone();
        let Some(pipes) = pipes else {
            return Err(sharded_udp_err(&self.fail_reason));
        };
        let idx = if target.port() == 0 {
            self.rr.fetch_add(1, Relaxed) % pipes.len()
        } else {
            let mut h = DefaultHasher::new();
            target.hash(&mut h);
            (h.finish() as usize) % pipes.len()
        };
        match pipes[idx].send_to(data, target).await {
            Ok(n) => Ok(n),
            Err(e) => {
                fail_sharded_udp(
                    &self.shards,
                    &self.failed,
                    &self.fail_reason,
                    &self.cancel,
                    e.to_string(),
                );
                Err(e)
            }
        }
    }

    async fn recv_from(&self, out: &mut [u8]) -> Result<(usize, TargetAddr)> {
        if let Some(ref rx) = self.rx {
            let Some((pkt, addr)) = rx.lock().await.recv().await else {
                return Err(sharded_udp_err(&self.fail_reason));
            };
            return Ok((copy_out(&pkt, out), addr));
        }
        if self.failed.load(Acquire) || self.cancel.is_cancelled() {
            return Err(sharded_udp_err(&self.fail_reason));
        }
        let pipe = self.shards.lock().as_ref().map(|p| p[0].clone());
        let Some(pipe) = pipe else {
            return Err(sharded_udp_err(&self.fail_reason));
        };
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Err(sharded_udp_err(&self.fail_reason)),
            r = pipe.recv_frame(|s, a| (copy_out(s, out), a)) => match r {
                Ok(pkt) => Ok(pkt),
                Err(e) => {
                    fail_sharded_udp(
                        &self.shards,
                        &self.failed,
                        &self.fail_reason,
                        &self.cancel,
                        e.to_string(),
                    );
                    Err(e)
                }
            }
        }
    }
}

pub(super) struct HybridStreamUdpRelay {
    pub(super) dial: Arc<HaloDial>,
    pub(super) qconn: Arc<QuicConn<HaloQuicExtra>>,
    pub(super) quic_relay: Arc<dyn PacketRelay>,
    pub(super) quic_dead: AtomicBool,
    pub(super) h2_fb: SyncMutex<Option<Arc<dyn PacketRelay>>>,
    pub(super) h2_init: Mutex<()>,
    pub(super) switched_ms: AtomicU64,
    pub(super) switch_notify: Notify,
}

impl HybridStreamUdpRelay {
    pub(super) fn new(
        dial: Arc<HaloDial>,
        qconn: Arc<QuicConn<HaloQuicExtra>>,
        quic_relay: Arc<dyn PacketRelay>,
    ) -> Self {
        Self {
            dial,
            qconn,
            quic_relay,
            quic_dead: AtomicBool::new(false),
            h2_fb: SyncMutex::new(None),
            h2_init: Mutex::new(()),
            switched_ms: AtomicU64::new(0),
            switch_notify: Notify::new(),
        }
    }

    #[inline]
    pub(super) fn quic_usable(&self) -> bool {
        !self.quic_dead.load(Acquire)
            && !self.dial.quic_health.is_demoted()
            && !is_quic_conn_dead(&self.qconn)
    }

    pub(super) async fn ensure_h2_fb(&self) -> Result<Arc<dyn PacketRelay>> {
        let existing = self.h2_fb.lock().clone();
        if let Some(fb) = existing {
            return Ok(fb);
        }
        let _g = self.h2_init.lock().await;
        let existing = self.h2_fb.lock().clone();
        if let Some(fb) = existing {
            return Ok(fb);
        }
        if self.dial.shutdown.is_cancelled() {
            bail!("HALO outbound shutdown");
        }
        if self.dial.is_auth_rejected() {
            bail!("HALO QUIC auth rejected");
        }
        let fb = self.dial.dial_h2_udp().await?;
        self.dial.spawn_prewarm_h2_pool();
        let now_ms = mono_ms().max(1);
        let _ = self
            .switched_ms
            .compare_exchange(0, now_ms, AcqRel, Acquire);
        *self.h2_fb.lock() = Some(fb.clone());
        self.switch_notify.notify_waiters();
        Ok(fb)
    }
}

#[async_trait]
impl PacketRelay for HybridStreamUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let existing = self.h2_fb.lock().clone();
        if let Some(fb) = existing {
            return fb.send_to(data, target).await;
        }
        if !is_quic_conn_dead(&self.qconn) {
            self.dial.quic_health.sample_conn(&self.qconn);
        }
        if self.quic_usable() {
            match self.quic_relay.send_to(data, target).await {
                Ok(n) => return Ok(n),
                Err(_) => {
                    self.quic_dead.store(true, Release);
                }
            }
        } else if is_quic_conn_dead(&self.qconn) {
            self.quic_dead.store(true, Release);
        }
        let fb = self.ensure_h2_fb().await?;
        fb.send_to(data, target).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let drain_ms = self.dial.udp_handoff_drain_ms;
        let mut drain_buf: Option<Vec<u8>> = None;
        loop {
            let fb_opt = self.h2_fb.lock().clone();
            if let Some(fb) = fb_opt {
                let sw = self.switched_ms.load(Acquire);
                let elapsed = if sw > 0 {
                    mono_ms().saturating_sub(sw)
                } else {
                    drain_ms
                };
                let can_drain = !self.quic_dead.load(Acquire)
                    && !is_quic_conn_dead(&self.qconn)
                    && elapsed < drain_ms;
                if can_drain {
                    let rem = Duration::from_millis(drain_ms - elapsed);
                    let qbuf = drain_buf.get_or_insert_with(|| vec![0u8; buf.len()]);
                    tokio::select! {
                        biased;
                        r = fb.recv_from(buf) => return r,
                        r = self.quic_relay.recv_from(qbuf) => match r {
                            Ok((n, addr)) => return Ok((copy_out(&qbuf[..n], buf), addr)),
                            Err(_) => {
                                self.quic_dead.store(true, Release);
                                continue;
                            }
                        },
                        _ = tokio::time::sleep(rem) => continue,
                    }
                }
                return fb.recv_from(buf).await;
            }

            if !self.quic_usable() {
                if is_quic_conn_dead(&self.qconn) {
                    self.quic_dead.store(true, Release);
                }
                let _ = self.ensure_h2_fb().await?;
                continue;
            }

            let notif = self.switch_notify.notified();
            tokio::pin!(notif);
            notif.as_mut().enable();
            let has_fb = self.h2_fb.lock().is_some();
            if has_fb {
                continue;
            }
            tokio::select! {
                biased;
                r = self.quic_relay.recv_from(buf) => match r {
                    Ok(pkt) => return Ok(pkt),
                    Err(e) => {
                        self.quic_dead.store(true, Release);
                        let has_fb = self.h2_fb.lock().is_some();
                        if has_fb {
                            continue;
                        }
                        if self.ensure_h2_fb().await.is_ok() {
                            continue;
                        }
                        return Err(e);
                    }
                },
                _ = &mut notif => continue,
            }
        }
    }
}
