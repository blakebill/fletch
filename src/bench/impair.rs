use crate::{
    common::{
        stream::{tune_quic_udp_socket, tune_tcp_stream, BoxedStream},
        Metadata, Network, TargetAddr,
    },
    proxy::OutboundHandler,
};
use anyhow::{anyhow, bail, Result};
use parking_lot::Mutex as SyncMutex;
use std::{
    collections::{BinaryHeap, HashMap},
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use super::*;
use crate::common::xorshift64;

pub(super) const UDP_BUCKET_CAPACITY_BYTES: f64 = 16.0 * 1024.0;
pub(super) const TCP_MSS_BYTES: usize = 1460;

#[inline]
pub(super) fn jittered_one_way_ms(ow: u64, jit: u64, prng: &mut u64) -> u64 {
    if ow == 0 {
        return 0;
    }
    if jit == 0 {
        return ow;
    }
    let span = jit.saturating_mul(2).saturating_add(1);
    let delta = xorshift64(prng) % span;
    ow.saturating_add(delta).saturating_sub(jit).max(1)
}

pub(super) struct LocalImpairCtrl {
    pub(super) one_way_ms: AtomicU64,
    pub(super) jitter_ms: AtomicU64,
    pub(super) udp_loss_bps: AtomicU64,
    pub(super) udp_ul_loss_bps: AtomicU64,
    pub(super) udp_burst_len: AtomicU64,
    pub(super) udp_rate_kbps: AtomicU64,
    pub(super) tcp_loss_bps: AtomicU64,
    pub(super) udp_blackhole: AtomicBool,
    pub(super) epoch: AtomicU64,
    pub(super) udp_ul_bucket: SyncMutex<(Instant, f64)>,
    pub(super) udp_dl_bucket: SyncMutex<(Instant, f64)>,
}

impl LocalImpairCtrl {
    pub(super) fn new() -> Self {
        let now = Instant::now();
        Self {
            one_way_ms: AtomicU64::new(1),
            jitter_ms: AtomicU64::new(0),
            udp_loss_bps: AtomicU64::new(0),
            udp_ul_loss_bps: AtomicU64::new(0),
            udp_burst_len: AtomicU64::new(1),
            udp_rate_kbps: AtomicU64::new(0),
            tcp_loss_bps: AtomicU64::new(0),
            udp_blackhole: AtomicBool::new(false),
            epoch: AtomicU64::new(1),
            udp_ul_bucket: SyncMutex::new((now, UDP_BUCKET_CAPACITY_BYTES)),
            udp_dl_bucket: SyncMutex::new((now, UDP_BUCKET_CAPACITY_BYTES)),
        }
    }

    pub(super) fn apply_scenario(&self, sc: &ImpairScenarioDef) {
        self.one_way_ms.store(sc.one_way_ms, Ordering::Relaxed);
        self.jitter_ms.store(sc.jitter_ms, Ordering::Relaxed);
        self.udp_loss_bps
            .store(sc.udp_dl_loss_bps, Ordering::Relaxed);
        self.udp_ul_loss_bps
            .store(sc.udp_ul_loss_bps, Ordering::Relaxed);
        self.udp_burst_len
            .store(sc.udp_burst_len.max(1), Ordering::Relaxed);
        self.udp_rate_kbps
            .store(sc.udp_rate_kbps, Ordering::Relaxed);
        self.tcp_loss_bps.store(sc.tcp_loss_bps, Ordering::Relaxed);
        self.udp_blackhole.store(sc.udp_blocked, Ordering::Relaxed);
        self.reset_state();
    }

    pub(super) fn reset_state(&self) {
        self.epoch.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        *self.udp_ul_bucket.lock() = (now, UDP_BUCKET_CAPACITY_BYTES);
        *self.udp_dl_bucket.lock() = (now, UDP_BUCKET_CAPACITY_BYTES);
    }

    #[inline]
    pub(super) fn take_bucket_tokens(
        &self,
        bucket: &SyncMutex<(Instant, f64)>,
        pkt_len: usize,
    ) -> bool {
        let rate_kbps = self.udp_rate_kbps.load(Ordering::Relaxed);
        if rate_kbps == 0 {
            return true;
        }
        let refill_bps = rate_kbps as f64 * 1000.0 / 8.0;
        let cost = pkt_len as f64;
        let now = Instant::now();
        let mut g = bucket.lock();
        let dt = now.saturating_duration_since(g.0).as_secs_f64();
        g.0 = now;
        g.1 = (g.1 + dt * refill_bps).min(UDP_BUCKET_CAPACITY_BYTES);
        if g.1 >= cost {
            g.1 -= cost;
            true
        } else {
            false
        }
    }

    #[inline]
    pub(super) fn take_udp_ul_tokens(&self, pkt_len: usize) -> bool {
        self.take_bucket_tokens(&self.udp_ul_bucket, pkt_len)
    }

    #[inline]
    pub(super) fn take_udp_dl_tokens(&self, pkt_len: usize) -> bool {
        self.take_bucket_tokens(&self.udp_dl_bucket, pkt_len)
    }
}

pub(super) const BURST_WINDOW_MS: u64 = 500;

#[derive(Default)]
pub(super) struct BurstPolicer {
    pub(super) rem: u64,
    pub(super) until: Option<Instant>,
}

impl BurstPolicer {
    #[inline]
    pub(super) fn reset(&mut self) {
        self.rem = 0;
        self.until = None;
    }

    #[inline]
    pub(super) fn should_drop(
        &mut self,
        loss_bps: u64,
        burst_len: u64,
        prng: &mut u64,
        now: Instant,
    ) -> bool {
        if loss_bps == 0 {
            self.reset();
            return false;
        }
        if loss_bps >= 10_000 {
            return true;
        }
        if self.rem > 0 {
            if self.until.is_some_and(|u| now <= u) {
                self.rem -= 1;
                if self.rem == 0 {
                    self.until = None;
                }
                return true;
            }
            self.reset();
        }
        let bl = burst_len.max(1);
        // Compensate renewal-process drop dilution so steady-state burst loss matches nominal loss_bps:
        // L = (B * p) / (1 + (B - 1) * p)  =>  p = L / (B - (B - 1) * L).
        let denom = bl
            .saturating_mul(10_000)
            .saturating_sub(bl.saturating_sub(1).saturating_mul(loss_bps))
            .max(1);
        let trigger_bps = ((loss_bps.saturating_mul(10_000) + denom / 2) / denom).clamp(1, 10_000);
        if (xorshift64(prng) % 10_000) < trigger_bps {
            if bl > 1 {
                self.rem = bl - 1;
                self.until = Some(now + Duration::from_millis(BURST_WINDOW_MS));
            }
            return true;
        }
        false
    }
}

pub(super) fn bind_tuned_udp(addr: SocketAddr) -> Result<UdpSocket> {
    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    tune_quic_udp_socket(&sock);
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        crate::dns::disable_udp_connreset_raw(sock.as_raw_socket() as usize);
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    Ok(UdpSocket::from_std(sock.into())?)
}

pub(super) fn tune_impair_tcp(s: &TcpStream) {
    tune_tcp_stream(s);
    #[cfg(windows)]
    {
        let sr = socket2::SockRef::from(s);
        let _ = sr.set_recv_buffer_size(2 << 20);
        let _ = sr.set_send_buffer_size(2 << 20);
    }
}

pub(super) struct DelayedUdp<T> {
    pub(super) at: Instant,
    pub(super) seq: u64,
    pub(super) pkt: Vec<u8>,
    pub(super) dst: T,
}

impl<T> PartialEq for DelayedUdp<T> {
    fn eq(&self, other: &Self) -> bool {
        self.at == other.at && self.seq == other.seq
    }
}

impl<T> Eq for DelayedUdp<T> {}

impl<T> Ord for DelayedUdp<T> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other
            .at
            .cmp(&self.at)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

impl<T> PartialOrd for DelayedUdp<T> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

pub(super) async fn run_udp_pacer<T, F, Fut>(
    mut rx: tokio::sync::mpsc::Receiver<DelayedUdp<T>>,
    sd: CancellationToken,
    send_fn: F,
) where
    F: Fn(Vec<u8>, T) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut heap: BinaryHeap<DelayedUdp<T>> = BinaryHeap::new();
    loop {
        while let Some(top) = heap.peek() {
            if top.at <= Instant::now() {
                if let Some(item) = heap.pop() {
                    send_fn(item.pkt, item.dst).await;
                }
            } else {
                break;
            }
        }
        if let Some(next_at) = heap.peek().map(|x| x.at) {
            let sleep = tokio::time::sleep_until(tokio::time::Instant::from_std(next_at));
            tokio::select! {
                biased;
                _ = sd.cancelled() => break,
                msg = rx.recv() => match msg {
                    Some(item) => {
                        heap.push(item);
                        for _ in 0..64 {
                            match rx.try_recv() {
                                Ok(more) => heap.push(more),
                                Err(_) => break,
                            }
                        }
                    }
                    None => break,
                },
                _ = sleep => {}
            }
        } else {
            tokio::select! {
                biased;
                _ = sd.cancelled() => break,
                msg = rx.recv() => match msg {
                    Some(item) => {
                        heap.push(item);
                        for _ in 0..64 {
                            match rx.try_recv() {
                                Ok(more) => heap.push(more),
                                Err(_) => break,
                            }
                        }
                    }
                    None => break,
                }
            }
        }
    }
}

pub(super) async fn local_tcp_ttfb(
    ob: &Arc<dyn OutboundHandler>,
    dst: SocketAddr,
    probe_timeout: Duration,
) -> Result<u64> {
    let meta = Metadata::from_target(Network::Tcp, "Bench", None, TargetAddr::Ip(dst));
    let t0 = Instant::now();
    let mut s = timeout(probe_timeout, ob.dial_tcp(&meta))
        .await
        .map_err(|_| anyhow!("local tcp dial timeout"))??
        .stream;
    timeout(probe_timeout, s.write_all(b"P"))
        .await
        .map_err(|_| anyhow!("local tcp write timeout"))??;
    timeout(probe_timeout, s.flush())
        .await
        .map_err(|_| anyhow!("local tcp flush timeout"))??;
    let mut rep = [0u8; 2];
    timeout(probe_timeout, s.read_exact(&mut rep))
        .await
        .map_err(|_| anyhow!("local tcp ping timeout"))??;
    if &rep != b"OK" {
        bail!("bad local ping reply");
    }
    let us = t0.elapsed().as_micros() as u64;
    let _ = s.shutdown().await;
    Ok(us)
}

pub(super) async fn local_tcp_download_on_stream(
    mut s: BoxedStream,
    bytes: usize,
) -> Result<usize> {
    let mut req = [0u8; 5];
    req[0] = b'D';
    req[1..5].copy_from_slice(&(bytes as u32).to_be_bytes());
    timeout(Duration::from_secs(10), s.write_all(&req))
        .await
        .map_err(|_| anyhow!("local dl req write timeout"))??;
    timeout(Duration::from_secs(10), s.flush())
        .await
        .map_err(|_| anyhow!("local dl req flush timeout"))??;
    let mut buf = vec![0u8; 64 * 1024];
    let mut got = 0usize;
    while got < bytes {
        let n = timeout(Duration::from_secs(20), s.read(&mut buf))
            .await
            .map_err(|_| anyhow!("local dl read timeout at {got}/{bytes}"))??;
        if n == 0 {
            bail!("local dl EOF at {got}/{bytes}");
        }
        got += n;
    }
    let _ = s.shutdown().await;
    Ok(got)
}

pub(super) async fn local_tcp_download(
    ob: &Arc<dyn OutboundHandler>,
    dst: SocketAddr,
    bytes: usize,
) -> Result<(usize, f64)> {
    let meta = Metadata::from_target(Network::Tcp, "Bench", None, TargetAddr::Ip(dst));
    let s = timeout(Duration::from_secs(8), ob.dial_tcp(&meta))
        .await
        .map_err(|_| anyhow!("local dl dial timeout"))??
        .stream;
    let t0 = Instant::now();
    let got = local_tcp_download_on_stream(s, bytes).await?;
    let el = t0.elapsed().as_secs_f64().max(0.000_001);
    Ok((got, el))
}

pub(super) async fn local_tcp_download_4x(
    ob: &Arc<dyn OutboundHandler>,
    dst: SocketAddr,
    streams_n: usize,
    each_bytes: usize,
) -> f64 {
    // Dial all N streams concurrently first so DL 4x excludes cold dial setup identically to DL 1x.
    let mut dial_tasks = Vec::with_capacity(streams_n);
    for _ in 0..streams_n {
        let obc = ob.clone();
        dial_tasks.push(tokio::spawn(async move {
            let meta = Metadata::from_target(Network::Tcp, "Bench", None, TargetAddr::Ip(dst));
            timeout(Duration::from_secs(8), obc.dial_tcp(&meta))
                .await
                .ok()
                .and_then(|r| r.ok())
                .map(|d| d.stream)
        }));
    }
    let mut streams = Vec::with_capacity(streams_n);
    for dt in dial_tasks {
        if let Ok(Some(s)) = dt.await {
            streams.push(s);
        }
    }
    if streams.is_empty() {
        return 0.0;
    }
    let acc = Arc::new(AtomicU64::new(0));
    let t0 = Instant::now();
    let mut xfers = Vec::with_capacity(streams.len());
    for s in streams {
        let ac = acc.clone();
        xfers.push(tokio::spawn(async move {
            if let Ok(b) = local_tcp_download_on_stream(s, each_bytes).await {
                ac.fetch_add(b as u64, Ordering::Relaxed);
            }
        }));
    }
    for x in xfers {
        let _ = x.await;
    }
    let el = t0.elapsed().as_secs_f64().max(0.000_001);
    r2((acc.load(Ordering::Relaxed) as f64 * 8.0) / (el * 1_000_000.0))
}

pub(super) async fn local_tcp_upload(
    ob: &Arc<dyn OutboundHandler>,
    dst: SocketAddr,
    bytes: usize,
) -> Result<(usize, f64)> {
    let meta = Metadata::from_target(Network::Tcp, "Bench", None, TargetAddr::Ip(dst));
    let mut s = timeout(Duration::from_secs(8), ob.dial_tcp(&meta))
        .await
        .map_err(|_| anyhow!("local ul dial timeout"))??
        .stream;
    let mut req = [0u8; 5];
    req[0] = b'U';
    req[1..5].copy_from_slice(&(bytes as u32).to_be_bytes());
    let chunk = vec![0x5Au8; 64 * 1024];
    let t0 = Instant::now();
    timeout(Duration::from_secs(10), s.write_all(&req))
        .await
        .map_err(|_| anyhow!("local ul req write timeout"))??;
    let mut rem = bytes;
    while rem > 0 {
        let n = rem.min(chunk.len());
        timeout(Duration::from_secs(20), s.write_all(&chunk[..n]))
            .await
            .map_err(|_| anyhow!("local ul write timeout"))??;
        rem -= n;
    }
    timeout(Duration::from_secs(20), s.flush())
        .await
        .map_err(|_| anyhow!("local ul flush timeout"))??;
    let mut ack = [0u8; 2];
    timeout(Duration::from_secs(30), s.read_exact(&mut ack))
        .await
        .map_err(|_| anyhow!("local ul ack timeout"))??;
    if &ack != b"OK" {
        bail!("bad local ul ack");
    }
    let el = t0.elapsed().as_secs_f64().max(0.000_001);
    let _ = s.shutdown().await;
    Ok((bytes, el))
}

pub(super) async fn spawn_local_targets(sd: CancellationToken) -> Result<(SocketAddr, SocketAddr)> {
    let tcp_ln = TcpListener::bind("127.0.0.1:0").await?;
    let tcp_addr = tcp_ln.local_addr()?;
    let sd_t = sd.clone();
    tokio::spawn(async move {
        let blk = Arc::new(vec![0x5Au8; 64 * 1024]);
        loop {
            let acc = tokio::select! {
                biased;
                _ = sd_t.cancelled() => break,
                r = tcp_ln.accept() => match r { Ok(v) => v, Err(_) => break }
            };
            let (mut s, _) = acc;
            tune_impair_tcp(&s);
            let b = blk.clone();
            tokio::spawn(async move {
                let mut tag = [0u8; 1];
                if s.read_exact(&mut tag).await.is_err() {
                    return;
                }
                match tag[0] {
                    b'P' => {
                        let _ = s.write_all(b"OK").await;
                        let _ = s.flush().await;
                    }
                    b'D' => {
                        let mut lb = [0u8; 4];
                        if s.read_exact(&mut lb).await.is_err() {
                            return;
                        }
                        let mut rem = u32::from_be_bytes(lb) as usize;
                        while rem > 0 {
                            let n = rem.min(b.len());
                            if s.write_all(&b[..n]).await.is_err() {
                                return;
                            }
                            rem -= n;
                        }
                        let _ = s.flush().await;
                    }
                    b'U' => {
                        let mut lb = [0u8; 4];
                        if s.read_exact(&mut lb).await.is_err() {
                            return;
                        }
                        let mut rem = u32::from_be_bytes(lb) as usize;
                        let mut rbuf = vec![0u8; 64 * 1024];
                        while rem > 0 {
                            let want = rem.min(rbuf.len());
                            match s.read(&mut rbuf[..want]).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => rem -= n,
                            }
                        }
                        let _ = s.write_all(b"OK").await;
                        let _ = s.flush().await;
                    }
                    _ => {}
                }
            });
        }
    });

    let udp = bind_tuned_udp(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let udp_addr = udp.local_addr()?;
    let sd_u = sd.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        loop {
            let rec = tokio::select! {
                biased;
                _ = sd_u.cancelled() => break,
                r = udp.recv_from(&mut buf) => match r { Ok(v) => v, Err(_) => break }
            };
            let _ = udp.send_to(&buf[..rec.0], rec.1).await;
        }
    });
    Ok((tcp_addr, udp_addr))
}

pub(super) async fn pump_tcp_delayed(
    mut r: tokio::net::tcp::OwnedReadHalf,
    mut w: tokio::net::tcp::OwnedWriteHalf,
    ic: Arc<LocalImpairCtrl>,
    mut p: u64,
    sd: CancellationToken,
) {
    // Timestamped FIFO delay queue preserves full WAN BDP throughput while applying
    // symmetric propagation latency, jitter, and per-MSS coalesced per-RTT HOL stalls.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(Instant, Vec<u8>)>(512);
    let sdr = sd.clone();
    let reader = async move {
        let mut b = vec![0u8; 32 * 1024];
        let mut last_release = Instant::now();
        let mut hol_window_end: Option<Instant> = None;
        let mut mss_acc = (xorshift64(&mut p) as usize) % TCP_MSS_BYTES;
        loop {
            let n = tokio::select! {
                biased;
                _ = sdr.cancelled() => break,
                res = r.read(&mut b) => match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                }
            };
            let ow = ic.one_way_ms.load(Ordering::Relaxed);
            let jit = ic.jitter_ms.load(Ordering::Relaxed);
            let lbps = ic.tcp_loss_bps.load(Ordering::Relaxed);
            let base_d = jittered_one_way_ms(ow, jit, &mut p);
            let mut hit_loss = false;
            if lbps > 0 {
                mss_acc += n;
                let segs = mss_acc / TCP_MSS_BYTES;
                mss_acc %= TCP_MSS_BYTES;
                for _ in 0..segs {
                    if (xorshift64(&mut p) % 10_000) < lbps {
                        hit_loss = true;
                        break;
                    }
                }
            }
            let now = Instant::now();
            let raw_release = (now + Duration::from_millis(base_d)).max(last_release);
            let can_hol = match hol_window_end {
                Some(end) => raw_release > end,
                None => true,
            };
            let hol = if hit_loss && can_hol {
                (ow * 2).max(15)
            } else {
                0
            };
            let release = raw_release + Duration::from_millis(hol);
            if hol > 0 {
                hol_window_end = Some(release);
            }
            last_release = release;
            if tx.send((release, b[..n].to_vec())).await.is_err() {
                break;
            }
        }
    };
    let writer = async move {
        while let Some((release, data)) = rx.recv().await {
            let now = Instant::now();
            if release > now {
                tokio::select! {
                    biased;
                    _ = sd.cancelled() => break,
                    _ = tokio::time::sleep_until(tokio::time::Instant::from_std(release)) => {}
                }
            }
            if w.write_all(&data).await.is_err() {
                break;
            }
        }
        let _ = w.shutdown().await;
    };
    tokio::join!(reader, writer);
}

pub(super) async fn spawn_impairment_proxy(
    imp_port: u16,
    target_halo: SocketAddr,
    ctrl: Arc<LocalImpairCtrl>,
    sd: CancellationToken,
) -> Result<()> {
    let tcp_ln = TcpListener::bind(("127.0.0.1", imp_port)).await?;
    let udp_front = Arc::new(bind_tuned_udp(SocketAddr::from((
        [127, 0, 0, 1],
        imp_port,
    )))?);

    // TCP impairment relay (pipelined timestamped FIFO delay queue — TCP stays uncapped!)
    {
        let imp = ctrl.clone();
        let sdt = sd.clone();
        tokio::spawn(async move {
            let mut last_ep = imp.epoch.load(Ordering::Relaxed);
            let mut prng = mix_seed(0xCAFE_BABE_0017_0301, last_ep);
            loop {
                let acc = tokio::select! {
                    biased;
                    _ = sdt.cancelled() => break,
                    r = tcp_ln.accept() => match r { Ok(v) => v, Err(_) => break }
                };
                let cur_ep = imp.epoch.load(Ordering::Relaxed);
                if cur_ep != last_ep {
                    last_ep = cur_ep;
                    prng = mix_seed(0xCAFE_BABE_0017_0301, cur_ep);
                }
                let (cli, _) = acc;
                let impc = imp.clone();
                let sdc = sdt.clone();
                let seed = xorshift64(&mut prng) | 1;
                tokio::spawn(async move {
                    let syn_rtt = impc.one_way_ms.load(Ordering::Relaxed).saturating_mul(2);
                    if syn_rtt > 0 {
                        tokio::select! {
                            biased;
                            _ = sdc.cancelled() => return,
                            _ = tokio::time::sleep(Duration::from_millis(syn_rtt)) => {}
                        }
                    }
                    let Ok(srv) = TcpStream::connect(target_halo).await else {
                        return;
                    };
                    tune_impair_tcp(&cli);
                    tune_impair_tcp(&srv);
                    let (cr, cw) = cli.into_split();
                    let (sr, sw) = srv.into_split();
                    let t1 =
                        tokio::spawn(pump_tcp_delayed(cr, sw, impc.clone(), seed, sdc.clone()));
                    let t2 = tokio::spawn(pump_tcp_delayed(sr, cw, impc, seed ^ 0xA5A5_5A5A, sdc));
                    let _ = tokio::join!(t1, t2);
                });
            }
        });
    }

    // UDP impairment relay (burst policer + independent UL/DL token-bucket cap + monotonic min-heap pacers)
    {
        let (ul_tx, ul_rx) = tokio::sync::mpsc::channel::<DelayedUdp<Arc<UdpSocket>>>(16384);
        let (dl_tx, dl_rx) = tokio::sync::mpsc::channel::<DelayedUdp<SocketAddr>>(16384);
        {
            let sd_ul = sd.clone();
            tokio::spawn(run_udp_pacer(ul_rx, sd_ul, move |pkt, sock| async move {
                let _ = sock.send_to(&pkt, target_halo).await;
            }));
        }
        {
            let sd_dl = sd.clone();
            let fr_dl = udp_front.clone();
            tokio::spawn(run_udp_pacer(dl_rx, sd_dl, move |pkt, dst| {
                let fr = fr_dl.clone();
                async move {
                    let _ = fr.send_to(&pkt, dst).await;
                }
            }));
        }

        let imp = ctrl.clone();
        let sdu = sd.clone();
        tokio::spawn(async move {
            let mut peers: HashMap<SocketAddr, (Arc<UdpSocket>, CancellationToken)> =
                HashMap::new();
            let mut ul_last_at: HashMap<SocketAddr, Instant> = HashMap::new();
            let mut buf = vec![0u8; 65535];
            let mut last_ep = imp.epoch.load(Ordering::Relaxed);
            let mut ul_prng = mix_seed(0x1234_5678_9ABC_DEF3, last_ep);
            let mut ul_burst = BurstPolicer::default();
            let mut ul_seq = 0u64;
            let mut peer_seq = 0u64;
            let dl_seq = Arc::new(AtomicU64::new(0));
            loop {
                let rec = tokio::select! {
                    biased;
                    _ = sdu.cancelled() => break,
                    r = udp_front.recv_from(&mut buf) => match r { Ok(v) => v, Err(_) => continue }
                };
                if imp.udp_blackhole.load(Ordering::Relaxed) {
                    continue;
                }
                let cur_ep = imp.epoch.load(Ordering::Relaxed);
                if cur_ep != last_ep {
                    last_ep = cur_ep;
                    ul_prng = mix_seed(0x1234_5678_9ABC_DEF3, cur_ep);
                    ul_burst.reset();
                    for (_, (_, peer_tok)) in peers.drain() {
                        peer_tok.cancel();
                    }
                    ul_last_at.clear();
                    peer_seq = 0;
                }
                let (n, src) = rec;
                let now = Instant::now();
                let ul_lb = imp.udp_ul_loss_bps.load(Ordering::Relaxed);
                let bl = imp.udp_burst_len.load(Ordering::Relaxed);
                if ul_burst.should_drop(ul_lb, bl, &mut ul_prng, now) {
                    continue;
                }
                if !imp.take_udp_ul_tokens(n) {
                    continue;
                }
                let up = if let Some((u, _)) = peers.get(&src) {
                    u.clone()
                } else {
                    let Ok(u) = bind_tuned_udp(SocketAddr::from(([127, 0, 0, 1], 0))) else {
                        continue;
                    };
                    let ua = Arc::new(u);
                    let peer_tok = sdu.child_token();
                    peers.insert(src, (ua.clone(), peer_tok.clone()));
                    let ur = ua.clone();
                    let fr = udp_front.clone();
                    let ir = imp.clone();
                    let dtx = dl_tx.clone();
                    let dseq = dl_seq.clone();
                    let init_ep = cur_ep;
                    let peer_idx = peer_seq;
                    peer_seq = peer_seq.wrapping_add(1);
                    tokio::spawn(async move {
                        let mut rb = vec![0u8; 65535];
                        let port_mix = peer_idx.wrapping_add(1).wrapping_mul(0x517C_C1B7_2722_0A95);
                        let mut rp = mix_seed(0xFEED_FACE_1357_2469 ^ port_mix, init_ep);
                        let mut dl_burst = BurstPolicer::default();
                        let mut dl_last_at: Option<Instant> = None;
                        loop {
                            let rr = tokio::select! {
                                biased;
                                _ = peer_tok.cancelled() => break,
                                v = ur.recv_from(&mut rb) => match v {
                                    Ok(x) => x,
                                    Err(e) if crate::common::is_transient_udp_err(&e) => continue,
                                    Err(_) => break,
                                }
                            };
                            if ir.udp_blackhole.load(Ordering::Relaxed) {
                                continue;
                            }
                            if ir.epoch.load(Ordering::Relaxed) != init_ep {
                                break;
                            }
                            let dl_now = Instant::now();
                            let dl_lb = ir.udp_loss_bps.load(Ordering::Relaxed);
                            let dl_bl = ir.udp_burst_len.load(Ordering::Relaxed);
                            if dl_burst.should_drop(dl_lb, dl_bl, &mut rp, dl_now) {
                                continue;
                            }
                            if !ir.take_udp_dl_tokens(rr.0) {
                                continue;
                            }
                            let ow = ir.one_way_ms.load(Ordering::Relaxed);
                            let jit = ir.jitter_ms.load(Ordering::Relaxed);
                            let d = jittered_one_way_ms(ow, jit, &mut rp);
                            let pkt = rb[..rr.0].to_vec();
                            if ow == 0 {
                                let _ = fr.send_to(&pkt, src).await;
                            } else {
                                let raw_at = dl_now + Duration::from_millis(d);
                                let at = match dl_last_at {
                                    Some(prev) => raw_at.max(prev),
                                    None => raw_at,
                                };
                                dl_last_at = Some(at);
                                let seq = dseq.fetch_add(1, Ordering::Relaxed);
                                let _ = dtx.try_send(DelayedUdp {
                                    at,
                                    seq,
                                    pkt,
                                    dst: src,
                                });
                            }
                        }
                    });
                    ua
                };
                let ow = imp.one_way_ms.load(Ordering::Relaxed);
                let jit = imp.jitter_ms.load(Ordering::Relaxed);
                let d = jittered_one_way_ms(ow, jit, &mut ul_prng);
                let pkt = buf[..n].to_vec();
                if ow == 0 {
                    let _ = up.send_to(&pkt, target_halo).await;
                } else {
                    let raw_at = now + Duration::from_millis(d);
                    let at = match ul_last_at.get_mut(&src) {
                        Some(prev) => {
                            let clamped = raw_at.max(*prev);
                            *prev = clamped;
                            clamped
                        }
                        None => {
                            ul_last_at.insert(src, raw_at);
                            raw_at
                        }
                    };
                    ul_seq = ul_seq.wrapping_add(1);
                    let _ = ul_tx.try_send(DelayedUdp {
                        at,
                        seq: ul_seq,
                        pkt,
                        dst: up,
                    });
                }
            }
            for (_, (_, peer_tok)) in peers.drain() {
                peer_tok.cancel();
            }
        });
    }
    Ok(())
}
