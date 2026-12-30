use super::{mono_ms, prelude::*, FramedStreamUdpRelay, UdpStreamCodec};
use crate::transport::tls::{connect_tls, TlsOptions};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::*};
use std::{
    collections::HashMap,
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use {
    arc_swap::ArcSwap,
    dashmap::DashMap,
    md5::{Digest, Md5},
    parking_lot::RwLock,
    rand::Rng,
};
use {
    tokio::sync::{mpsc, Notify},
    tokio_util::sync::{CancellationToken, PollSender},
};
pub(crate) const CMD_WASTE: u8 = 0;
pub(crate) const CMD_SYN: u8 = 1;
pub(crate) const CMD_PSH: u8 = 2;
pub(crate) const CMD_FIN: u8 = 3;
pub(crate) const CMD_SETTINGS: u8 = 4;
pub(crate) const CMD_ALERT: u8 = 5;
pub(crate) const CMD_UPDATE_PAD: u8 = 6;
pub(crate) const CMD_SYNACK: u8 = 7;
pub(crate) const CMD_HEART_REQ: u8 = 8;
pub(crate) const CMD_HEART_RESP: u8 = 9;
pub(crate) const DEFAULT_PAD: &str = concat!(
    "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n",
    "3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000"
);
pub(crate) const INIT_READ_SLAB_CAP: usize = 8 * 1024;
const MID_READ_SLAB_CAP: usize = 32 * 1024;
pub(crate) const READ_SLAB_CAP: usize = 128 * 1024;
pub(crate) const SMALL_CAP: usize = 4096;
pub(crate) const MAX_Q: usize = 4 * 1024 * 1024;
const STREAM_WAKE_THRESHOLD: usize = MAX_Q - 65_536;
const STREAM_STALL_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_MUX_STREAMS: usize = 4;
const WRITE_CHAN_CAP: usize = 128;
pub(crate) const CTRL_CHAN_CAP: usize = 256;
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_SESS: usize = 64;
const MAX_IDLE: usize = 4;
const HB_IDLE_MS: u64 = 12_000;
const HB_TO_MS: u64 = 8_000;

#[inline]
pub(crate) fn reserve_anytls_read_slab(slab: &mut BytesMut, rx_total: usize) {
    if slab.len() >= 7 {
        let frame_need = 7 + be16(&slab[5..]) as usize;
        if slab.capacity() < frame_need {
            slab.reserve(frame_need - slab.len());
        }
        return;
    }
    let target = if rx_total >= 64 * 1024 {
        READ_SLAB_CAP
    } else if rx_total >= 16 * 1024 {
        MID_READ_SLAB_CAP
    } else {
        INIT_READ_SLAB_CAP
    };
    let min_spare = (target / 2).max(4096);
    if slab.capacity().saturating_sub(slab.len()) < min_spare {
        slab.reserve(target);
    }
}
pub(crate) struct PaddingScheme {
    pub(crate) stop: u32,
    rules: HashMap<u32, (usize, usize)>,
}
impl PaddingScheme {
    pub(crate) fn parse(spec: &str) -> Self {
        let (mut stop, mut rules) = (0u32, HashMap::new());
        for line in spec
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            let Some((k, v)) = line.split_once('=').map(|(k, v)| (k.trim(), v.trim())) else {
                continue;
            };
            if k.eq_ignore_ascii_case("stop") {
                if let Ok(n) = v.parse::<u32>() {
                    stop = n.min(64);
                }
            } else if let Ok(idx) = k.parse::<u32>() {
                for t in v
                    .split(',')
                    .map(str::trim)
                    .filter(|t| !t.is_empty() && !t.eq_ignore_ascii_case("c"))
                {
                    let pair = t
                        .split_once('-')
                        .and_then(|(a, b)| {
                            Some((
                                a.trim().parse::<usize>().ok()?,
                                b.trim().parse::<usize>().ok()?,
                            ))
                        })
                        .or_else(|| t.parse::<usize>().ok().map(|e| (e, e)));
                    if let Some((lo, hi)) = pair {
                        let lo = lo.min(65535);
                        rules.insert(idx, (lo, hi.max(lo).min(65535)));
                        break;
                    }
                }
            }
        }
        Self { stop, rules }
    }
    pub(crate) fn target_len(&self, idx: u32) -> Option<usize> {
        let &(lo, hi) = (idx < self.stop).then(|| self.rules.get(&idx)).flatten()?;
        Some(if lo >= hi {
            lo
        } else {
            rand::thread_rng().gen_range(lo..=hi)
        })
    }
}
enum StreamMsg {
    SynAck,
    Data(Bytes),
    Error(String),
}
#[inline]
pub(crate) fn encode_into(cmd: u8, sid: u32, data: &[u8], out: &mut BytesMut) {
    out.reserve(7 + data.len());
    out.put_u8(cmd);
    out.put_u32(sid);
    out.put_u16(data.len() as u16);
    out.put_slice(data);
}
#[inline]
pub(crate) fn encode_frame(cmd: u8, sid: u32, data: &[u8]) -> Bytes {
    let mut b = BytesMut::with_capacity(7 + data.len());
    encode_into(cmd, sid, data, &mut b);
    b.freeze()
}
pub use crate::common::udp_frame::write_uot_addr;
pub async fn read_uot_addr<R: AsyncRead + Unpin>(r: &mut R) -> Result<TargetAddr> {
    match r.read_u8().await? {
        0 => Ok(TargetAddr::Ip(
            (Ipv4Addr::from(r.read_u32().await?), r.read_u16().await?).into(),
        )),
        1 => Ok(TargetAddr::Ip(
            (Ipv6Addr::from(r.read_u128().await?), r.read_u16().await?).into(),
        )),
        2 => {
            let mut d = vec![0u8; r.read_u8().await? as usize];
            r.read_exact(&mut d).await?;
            Ok(TargetAddr::Domain(
                String::from_utf8(d).map_err(|_| anyhow!("bad UoT UTF-8"))?,
                r.read_u16().await?,
            ))
        }
        other => bail!("unsupported UoT atyp 0x{other:02x}"),
    }
}
pub(crate) fn pop_anytls_frame(slab: &mut BytesMut) -> Option<(u8, u32, Bytes)> {
    if slab.len() < 7 {
        return None;
    }
    let (cmd, sid, len) = (
        slab[0],
        u32::from_be_bytes(arr(&slab[1..])),
        be16(&slab[5..]) as usize,
    );
    if slab.len() < 7 + len {
        return None;
    }
    slab.advance(7);
    let payload = if len == 0 {
        Bytes::new()
    } else if len < SMALL_CAP {
        let b = Bytes::copy_from_slice(&slab[..len]);
        slab.advance(len);
        b
    } else {
        slab.split_to(len).freeze()
    };
    Some((cmd, sid, payload))
}
#[inline]
pub(crate) fn try_send_ctrl_frame(
    ctrl_tx: &mpsc::Sender<Bytes>,
    cancel: &CancellationToken,
    frame: Bytes,
) -> bool {
    match ctrl_tx.try_send(frame) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(_)) => {
            cancel.cancel();
            false
        }
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}
pub(crate) fn send_fin_on_drop(
    sid: u32,
    wtx: &PollSender<Bytes>,
    ctrl_tx: &mpsc::Sender<Bytes>,
    cancel: &CancellationToken,
) {
    let fin = encode_frame(CMD_FIN, sid, &[]);
    if wtx
        .get_ref()
        .is_none_or(|tx| tx.try_send(fin.clone()).is_err())
    {
        let _ = try_send_ctrl_frame(ctrl_tx, cancel, fin);
    }
}
pub(crate) struct AnyTlsQueue {
    queued: AtomicUsize,
    drained: Notify,
}
impl AnyTlsQueue {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            queued: AtomicUsize::new(0),
            drained: Notify::new(),
        })
    }
    #[inline]
    pub(crate) fn on_dequeue(&self, n: usize) {
        if self.queued.fetch_sub(n, AcqRel) > STREAM_WAKE_THRESHOLD {
            self.drained.notify_one();
        }
    }
    #[inline]
    pub(crate) fn on_close(&self) {
        self.drained.notify_one();
    }
}
pub(crate) struct AnyTlsChan<M> {
    pub(crate) tx: mpsc::UnboundedSender<M>,
    pub(crate) queue: Arc<AnyTlsQueue>,
}
pub(crate) async fn dispatch_psh_frame<M>(
    streams: &DashMap<u32, AnyTlsChan<M>>,
    ctrl_tx: &mpsc::Sender<Bytes>,
    cancel: &CancellationToken,
    sid: u32,
    payload: Bytes,
    wrap: impl FnOnce(Bytes) -> M,
) -> bool {
    let Some((tx, q)) = streams.get(&sid).map(|r| (r.tx.clone(), r.queue.clone())) else {
        return true;
    };
    let pl = payload.len();
    if q.queued.load(Acquire) + pl > MAX_Q {
        let mut deadline = tokio::time::Instant::now() + STREAM_STALL_TIMEOUT;
        let mut last_q = q.queued.load(Acquire);
        loop {
            let notified = q.drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if tx.is_closed() {
                streams.remove_if(&sid, |_, ch| Arc::ptr_eq(&ch.queue, &q));
                return true;
            }
            let cur = q.queued.load(Acquire);
            if cur + pl <= MAX_Q {
                break;
            }
            if cur < last_q {
                last_q = cur;
                deadline = tokio::time::Instant::now() + STREAM_STALL_TIMEOUT;
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return false,
                _ = tokio::time::sleep_until(deadline) => {
                    streams.remove_if(&sid, |_, ch| Arc::ptr_eq(&ch.queue, &q));
                    return try_send_ctrl_frame(ctrl_tx, cancel, encode_frame(CMD_FIN, sid, &[]));
                }
                _ = &mut notified => {}
            }
        }
    }
    q.queued.fetch_add(pl, AcqRel);
    if tx.send(wrap(payload)).is_err() {
        q.queued.fetch_sub(pl, AcqRel);
        streams.remove_if(&sid, |_, ch| Arc::ptr_eq(&ch.queue, &q));
    }
    true
}
pub(crate) fn spawn_anytls_writer<W, P, E>(
    mut writer: W,
    cancel: CancellationToken,
    mut write_rx: mpsc::Receiver<Bytes>,
    mut ctrl_rx: mpsc::Receiver<Bytes>,
    mut pad_target: P,
    on_exit: E,
) -> tokio::task::JoinHandle<()>
where
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
    P: FnMut(u32) -> (Option<usize>, bool) + Send + 'static,
    E: FnOnce() + Send + 'static,
{
    tokio::spawn(async move {
        let (mut wbuf, mut batch, mut pidx) = (BytesMut::new(), Vec::with_capacity(16), 1u32);
        let mut clean_eof = false;
        loop {
            let (frame, ctrl) = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                c = ctrl_rx.recv() => match c {
                    Some(f) => (f, true),
                    None => {
                        clean_eof = true;
                        break;
                    }
                },
                d = write_rx.recv() => match d {
                    Some(f) => (f, false),
                    None => {
                        clean_eof = true;
                        break;
                    }
                },
            };
            let pad_t = (!ctrl)
                .then(|| {
                    let (t, adv) = pad_target(pidx);
                    if adv {
                        pidx = pidx.saturating_add(1);
                    }
                    t
                })
                .flatten();
            batch.clear();
            let mut total = frame.len();
            batch.push(frame);
            while total < 64 * 1024 {
                if let Ok(m) = ctrl_rx.try_recv() {
                    total += m.len();
                    batch.push(m);
                } else if let Ok(m) = write_rx.try_recv() {
                    total += m.len();
                    batch.push(m);
                } else {
                    break;
                }
            }
            let pad_len = pad_t.filter(|&t| total < t);
            let write_fut = async {
                if pad_len.is_none() && batch.len() == 1 {
                    writer.write_all(&batch[0]).await?;
                } else {
                    wbuf.clear();
                    let waste = pad_len.map(|tlen| tlen.saturating_sub(total + 7).min(65535));
                    wbuf.reserve(total + waste.map_or(0, |r| 7 + r));
                    for f in &batch {
                        wbuf.extend_from_slice(f);
                    }
                    if let Some(rem) = waste {
                        wbuf.put_slice(&[CMD_WASTE, 0, 0, 0, 0]);
                        wbuf.put_u16(rem as u16);
                        wbuf.put_bytes(0, rem);
                    }
                    writer.write_all(&wbuf).await?;
                }
                writer.flush().await
            };
            let timed_res = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                r = tokio::time::timeout(WRITE_TIMEOUT, write_fut) => r,
            };
            if !matches!(timed_res, Ok(Ok(()))) {
                break;
            }
            if wbuf.capacity() > 128 * 1024 {
                wbuf = BytesMut::with_capacity(8192);
            }
        }
        on_exit();
        if clean_eof {
            let _ = tokio::time::timeout(Duration::from_secs(2), writer.shutdown()).await;
        }
    })
}
struct SessionShared {
    ctrl_tx: mpsc::Sender<Bytes>,
    streams: DashMap<u32, AnyTlsChan<StreamMsg>>,
    active: AtomicUsize,
    idle_ms: AtomicU64,
    rx_ms: AtomicU64,
    rx_seq: AtomicU64,
    pong_ms: AtomicU64,
    egress_gen: u64,
    closed: AtomicBool,
    cancel: CancellationToken,
}
impl SessionShared {
    #[inline]
    fn is_closed(&self) -> bool {
        self.closed.load(Acquire)
            || self.cancel.is_cancelled()
            || self.egress_gen != crate::dns::current_egress_generation()
    }
    #[inline]
    fn mark_dead(&self) {
        self.closed.store(true, Release);
        self.cancel.cancel();
    }
    #[inline]
    fn try_send_ctrl(&self, frame: Bytes) -> bool {
        let ok = try_send_ctrl_frame(&self.ctrl_tx, &self.cancel, frame);
        if !ok && self.cancel.is_cancelled() {
            self.closed.store(true, Release);
        }
        ok
    }
    #[inline]
    fn release_active(&self) {
        if self.active.fetch_sub(1, AcqRel) == 1 {
            if self.is_closed() {
                self.mark_dead();
            } else {
                self.idle_ms.store(mono_ms(), Release);
            }
        }
    }
}
struct AnyTlsSession {
    write_tx: mpsc::Sender<Bytes>,
    next_sid: AtomicU32,
    shared: Arc<SessionShared>,
}
struct SessionLease {
    session: Arc<AnyTlsSession>,
    claimed: bool,
}
impl SessionLease {
    fn finish(session: Arc<AnyTlsSession>) -> Option<Self> {
        if !session.shared.is_closed() {
            session.shared.idle_ms.store(0, Release);
            Some(Self {
                session,
                claimed: true,
            })
        } else {
            session.shared.release_active();
            None
        }
    }
}
impl Drop for SessionLease {
    fn drop(&mut self) {
        if self.claimed {
            self.session.shared.release_active();
        }
    }
}
struct ConnectingGuard<'a>(&'a AtomicUsize, &'a Notify);
impl Drop for ConnectingGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, AcqRel);
        self.1.notify_waiters();
    }
}
impl AnyTlsSession {
    async fn connect(
        dns: &DnsResolver,
        core: &OutboundCore,
        pw: &[u8; 32],
        tls_opts: &TlsOptions,
        conc: bool,
    ) -> Result<Arc<Self>> {
        let (egress_gen, tcp) = (
            crate::dns::current_egress_generation(),
            core.dial_tcp(dns, conc, secs(10)).await?,
        );
        let mut tls = connect_tls(tcp, tls_opts, secs(10)).await?;
        let settings = format!(
            "v=2\nclient=fletch/{}\npadding-md5={}",
            crate::cli::FLETCH_VERSION,
            hex::encode(Md5::digest(DEFAULT_PAD.as_bytes()))
        );
        let mut hs = BytesMut::with_capacity(71 + settings.len());
        hs.put_slice(pw);
        hs.put_u16(30);
        hs.put_bytes(0, 30);
        encode_into(CMD_SETTINGS, 0, settings.as_bytes(), &mut hs);
        tls.write_all(&hs).await?;
        tls.flush().await?;
        let ((mut reader, writer), (write_tx, write_rx), (ctrl_tx, ctrl_rx)) = (
            tokio::io::split(tls),
            mpsc::channel::<Bytes>(WRITE_CHAN_CAP),
            mpsc::channel::<Bytes>(CTRL_CHAN_CAP),
        );
        let now = mono_ms();
        let shared = Arc::new(SessionShared {
            ctrl_tx,
            streams: DashMap::new(),
            active: AtomicUsize::new(0),
            idle_ms: AtomicU64::new(now),
            rx_ms: AtomicU64::new(now),
            rx_seq: AtomicU64::new(0),
            pong_ms: AtomicU64::new(0),
            egress_gen,
            closed: AtomicBool::new(false),
            cancel: CancellationToken::new(),
        });
        let padding = Arc::new(ArcSwap::from_pointee(PaddingScheme::parse(DEFAULT_PAD)));
        let (sw, pw_arc) = (shared.clone(), padding.clone());
        spawn_anytls_writer(
            writer,
            sw.cancel.clone(),
            write_rx,
            ctrl_rx,
            move |pidx| {
                let sc = pw_arc.load();
                (sc.target_len(pidx), pidx < sc.stop)
            },
            move || {
                sw.mark_dead();
                sw.streams.clear();
            },
        );
        let (sr, pr) = (shared.clone(), padding);
        tokio::spawn(async move {
            let mut slab = BytesMut::with_capacity(INIT_READ_SLAB_CAP);
            let mut rx_total = 0usize;
            'read: loop {
                while let Some((cmd, sid, payload)) = pop_anytls_frame(&mut slab) {
                    match cmd {
                        CMD_PSH => {
                            if !dispatch_psh_frame(
                                &sr.streams,
                                &sr.ctrl_tx,
                                &sr.cancel,
                                sid,
                                payload,
                                StreamMsg::Data,
                            )
                            .await
                            {
                                break 'read;
                            }
                            sr.rx_ms.store(mono_ms(), Relaxed);
                        }
                        CMD_SYNACK => {
                            if payload.is_empty() {
                                if let Some(r) = sr.streams.get(&sid) {
                                    let _ = r.tx.send(StreamMsg::SynAck);
                                }
                            } else if let Some((_, ch)) = sr.streams.remove(&sid) {
                                let _ = ch.tx.send(StreamMsg::Error(
                                    String::from_utf8_lossy(&payload).into_owned(),
                                ));
                            }
                        }
                        CMD_FIN => {
                            sr.streams.remove(&sid);
                        }
                        CMD_HEART_REQ => {
                            if !sr.try_send_ctrl(encode_frame(CMD_HEART_RESP, sid, &[])) {
                                break 'read;
                            }
                        }
                        CMD_UPDATE_PAD => {
                            if let Ok(s) = std::str::from_utf8(&payload) {
                                pr.store(Arc::new(PaddingScheme::parse(s)));
                            }
                        }
                        CMD_ALERT => break 'read,
                        CMD_HEART_RESP => sr.pong_ms.store(0, Relaxed),
                        _ => {}
                    }
                }
                reserve_anytls_read_slab(&mut slab, rx_total);
                let r = tokio::select! { biased; _ = sr.cancel.cancelled() => break 'read, r = reader.read_buf(&mut slab) => r };
                match r {
                    Ok(0) | Err(_) => break 'read,
                    Ok(n) => {
                        rx_total = rx_total.saturating_add(n);
                        sr.rx_ms.store(mono_ms(), Relaxed);
                        sr.rx_seq.fetch_add(1, Release);
                        sr.pong_ms.store(0, Relaxed);
                    }
                }
            }
            sr.mark_dead();
            sr.streams.clear();
        });
        Ok(Arc::new(Self {
            write_tx,
            next_sid: AtomicU32::new(1),
            shared,
        }))
    }
    fn open_stream(
        mut lease: SessionLease,
        target: &TargetAddr,
        budget: Duration,
    ) -> Result<AnyTlsStream> {
        let sh = &lease.session.shared;
        if sh.is_closed() {
            bail!("AnyTLS session closed");
        }
        let mut ab = BytesMut::with_capacity(64);
        target.write_socks5(&mut ab)?;
        let sid = (0..65_536)
            .map(|_| lease.session.next_sid.fetch_add(1, Relaxed))
            .find(|&id| id != 0 && !sh.streams.contains_key(&id))
            .ok_or_else(|| anyhow!("AnyTLS exhausted SIDs"))?;
        let ((rx_tx, rx), queue) = (mpsc::unbounded_channel(), AnyTlsQueue::new());
        sh.streams.insert(
            sid,
            AnyTlsChan {
                tx: rx_tx,
                queue: queue.clone(),
            },
        );
        let mut init = BytesMut::with_capacity(78 + ab.len());
        encode_into(CMD_SYN, sid, &[], &mut init);
        encode_into(CMD_PSH, sid, &ab, &mut init);
        lease.claimed = false;
        let s = lease.session.clone();
        s.shared.idle_ms.store(0, Release);
        Ok(AnyTlsStream {
            sid,
            wtx: PollSender::new(s.write_tx.clone()),
            shared: s.shared.clone(),
            queue,
            rx,
            read_buf: BytesMut::new(),
            init,
            timer: ReadFlushTimer::new(),
            budget,
            est: false,
            oseq: None,
            oto: None,
            eof: false,
            fin: false,
        })
    }
}
pub struct AnyTlsStream {
    sid: u32,
    wtx: PollSender<Bytes>,
    shared: Arc<SessionShared>,
    queue: Arc<AnyTlsQueue>,
    rx: mpsc::UnboundedReceiver<StreamMsg>,
    read_buf: BytesMut,
    init: BytesMut,
    timer: ReadFlushTimer,
    budget: Duration,
    est: bool,
    oseq: Option<u64>,
    oto: Option<Pin<Box<tokio::time::Sleep>>>,
    eof: bool,
    fin: bool,
}
impl AnyTlsStream {
    #[inline]
    fn arm_seq(&mut self) {
        if !self.est && self.oseq.is_none() {
            self.oseq = Some(self.shared.rx_seq.load(Acquire));
        }
    }
    #[inline]
    fn rsv(&mut self, cx: &mut Ctx<'_>) -> P<()> {
        self.wtx
            .poll_reserve(cx)
            .map_err(|_| io_err(K::BrokenPipe, "closed"))
    }
    fn send_item(&mut self, f: Bytes) -> IoRes<()> {
        self.wtx
            .send_item(f)
            .map_err(|_| io_err(K::BrokenPipe, "closed"))
    }
    fn take_init(&mut self, tail: Option<(u8, &[u8])>) -> Bytes {
        self.timer.disarm();
        let sid = self.sid;
        if let Some((c, d)) = tail {
            encode_into(c, sid, d, &mut self.init);
        }
        self.init.split().freeze()
    }
}
impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        self.rx.close();
        self.queue.on_close();
        self.shared
            .streams
            .remove_if(&self.sid, |_, ch| Arc::ptr_eq(&ch.queue, &self.queue));
        if !self.fin && self.init.is_empty() {
            send_fin_on_drop(
                self.sid,
                &self.wtx,
                &self.shared.ctrl_tx,
                &self.shared.cancel,
            );
        }
        self.shared.release_active();
    }
}
impl AsyncRead for AnyTlsStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>, buf: &mut ReadBuf<'_>) -> P<()> {
        if copy_buf(&mut self.read_buf, buf) || self.eof {
            return Ready(Ok(()));
        }
        if !self.init.is_empty() && self.timer.poll_ready(cx) {
            match self.rsv(cx) {
                Ready(Ok(())) => {
                    let b = self.take_init(None);
                    let _ = self.wtx.send_item(b);
                    self.arm_seq();
                }
                Ready(Err(e)) => {
                    self.init.clear();
                    self.timer.disarm();
                    self.eof = true;
                    return Ready(Err(e));
                }
                Pending => {}
            }
        }
        loop {
            match self.rx.poll_recv(cx) {
                Ready(Some(StreamMsg::SynAck)) => {
                    self.est = true;
                    self.oto = None;
                }
                Ready(None) => {
                    self.eof = true;
                    self.oto = None;
                    return Ready(Ok(()));
                }
                Ready(Some(StreamMsg::Error(m))) => {
                    self.eof = true;
                    self.oto = None;
                    return Ready(Err(io_err(K::ConnectionRefused, format!("AnyTLS: {m}"))));
                }
                Ready(Some(StreamMsg::Data(d))) => {
                    self.est = true;
                    self.oto = None;
                    self.queue.on_dequeue(d.len());
                    put_or_spill(&d, &mut self.read_buf, buf);
                    return Ready(Ok(()));
                }
                Pending => {
                    if !self.est && !self.budget.is_zero() {
                        if let Some(seq) = self.oseq {
                            let b = self.budget;
                            if self
                                .oto
                                .get_or_insert_with(|| Box::pin(tokio::time::sleep(b)))
                                .as_mut()
                                .poll(cx)
                                .is_ready()
                            {
                                if self.shared.rx_seq.load(Acquire) == seq {
                                    self.shared.mark_dead();
                                }
                                self.eof = true;
                                self.oto = None;
                                return Ready(Err(io_err(
                                    K::TimedOut,
                                    "AnyTLS response timed out",
                                )));
                            }
                        }
                    }
                    return Pending;
                }
            }
        }
    }
}
impl AsyncWrite for AnyTlsStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>, buf: &[u8]) -> P<usize> {
        if buf.is_empty() {
            return Ready(Ok(0));
        }
        ready!(self.rsv(cx))?;
        let ch = &buf[..buf.len().min(65535)];
        let f = if !self.init.is_empty() {
            self.arm_seq();
            self.take_init(Some((CMD_PSH, ch)))
        } else {
            encode_frame(CMD_PSH, self.sid, ch)
        };
        self.send_item(f)?;
        Ready(Ok(ch.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        if !self.init.is_empty() {
            ready!(self.rsv(cx))?;
            self.arm_seq();
            let b = self.take_init(None);
            self.send_item(b)?;
        }
        Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        if !self.fin {
            match self.wtx.poll_reserve(cx) {
                Pending => return Pending,
                Ready(Ok(())) => {
                    let f = if !self.init.is_empty() {
                        self.take_init(Some((CMD_FIN, &[])))
                    } else {
                        self.timer.disarm();
                        encode_frame(CMD_FIN, self.sid, &[])
                    };
                    let _ = self.wtx.send_item(f);
                }
                Ready(Err(_)) => {
                    self.init.clear();
                    self.timer.disarm();
                }
            }
            self.fin = true;
        }
        Ready(Ok(()))
    }
}
struct SessionPool {
    sessions: RwLock<Vec<Arc<AnyTlsSession>>>,
    min_idle: usize,
    idle_ms: u64,
}
impl SessionPool {
    fn is_dead(sh: &SessionShared, now: u64) -> bool {
        let p = sh.pong_ms.load(Relaxed);
        sh.is_closed() || (p != 0 && now.saturating_sub(p) > HB_TO_MS)
    }
    fn prune(&self, pool: &mut Vec<Arc<AnyTlsSession>>, now: u64) {
        pool.retain(|s| {
            let sh = &s.shared;
            if sh.is_closed() {
                if sh.active.load(Acquire) == 0 {
                    sh.mark_dead();
                }
                return false;
            }
            let p = sh.pong_ms.load(Relaxed);
            if p != 0 && now.saturating_sub(p) > HB_TO_MS {
                sh.mark_dead();
                return false;
            }
            true
        });
        let max_idle = MAX_IDLE.max(self.min_idle);
        let mut idle: Vec<(u64, usize)> = pool
            .iter()
            .enumerate()
            .filter(|(_, s)| s.shared.active.load(Acquire) == 0)
            .map(|(i, s)| (s.shared.idle_ms.load(Acquire), i))
            .collect();
        idle.sort_unstable_by_key(|&(since, _)| std::cmp::Reverse(since));
        let mut any = false;
        for (rank, (since, idx)) in idle.into_iter().enumerate() {
            if rank >= max_idle
                || (rank >= self.min_idle
                    && since != 0
                    && now.saturating_sub(since) >= self.idle_ms)
            {
                pool[idx].shared.mark_dead();
                any = true;
            }
        }
        if any {
            pool.retain(|s| !s.shared.is_closed());
        }
    }
}
pub struct AnyTlsOutbound {
    core: OutboundCore,
    pw: [u8; 32],
    tls_opts: TlsOptions,
    tcp_conc: bool,
    disable_reuse: bool,
    max_mux: usize,
    pool: Arc<SessionPool>,
    reused_to: Duration,
    fresh_to: Duration,
    dns: Arc<DnsResolver>,
    connecting: AtomicUsize,
    notify: Notify,
}
impl AnyTlsOutbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Arc<Self> {
        Self::from_config_with_concurrency(cfg, dns, true)
    }
    pub fn from_config_with_concurrency(
        cfg: &ProxyConfig,
        dns: Arc<DnsResolver>,
        conc: bool,
    ) -> Arc<Self> {
        let extra_u64 = |k: &str| -> Option<u64> {
            cfg.extra.get(k).and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
            })
        };
        let idle_ms = extra_u64("idle-session-timeout-ms").unwrap_or_else(|| {
            secs(cfg.idle_session_timeout.unwrap_or(30).max(5)).as_millis() as u64
        });
        let reused_to = extra_u64("reused-stream-timeout-ms")
            .map(Duration::from_millis)
            .unwrap_or_else(|| secs(5));
        let fresh_to = extra_u64("fresh-stream-timeout-ms")
            .map(Duration::from_millis)
            .unwrap_or_else(|| secs(10));
        let max_mux = extra_u64("max-streams-per-session")
            .map(|v| (v as usize).clamp(1, 64))
            .unwrap_or(DEFAULT_MUX_STREAMS);
        Self::build(cfg, dns, conc, idle_ms, reused_to, fresh_to, max_mux)
    }
    fn build(
        cfg: &ProxyConfig,
        dns: Arc<DnsResolver>,
        tcp_conc: bool,
        idle_ms: u64,
        reused_to: Duration,
        fresh_to: Duration,
        max_mux: usize,
    ) -> Arc<Self> {
        let pw = crate::common::sha256_bytes(cfg.password.as_deref().unwrap_or("").as_bytes());
        let tls_opts = TlsOptions {
            sni: cfg.effective_sni(),
            alpn: cfg.alpn.clone().unwrap_or_default(),
            skip_cert_verify: cfg.skip_cert_verify.unwrap_or(false),
        };
        let (disable_reuse, min_idle) = (
            cfg.disable_reuse.unwrap_or(false),
            cfg.min_idle_session.unwrap_or(0),
        );
        let pool = Arc::new(SessionPool {
            sessions: RwLock::new(Vec::with_capacity(MAX_IDLE.max(min_idle))),
            min_idle,
            idle_ms,
        });
        if !disable_reuse {
            if let Ok(h) = tokio::runtime::Handle::try_current() {
                let (weak, tick) = (
                    Arc::downgrade(&pool),
                    (secs(cfg.idle_session_check_interval.unwrap_or(30).max(5)) / 2)
                        .clamp(secs(5), secs(15)),
                );
                h.spawn(async move {
                    let mut tk = tokio::time::interval(tick);
                    tk.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    tk.tick().await;
                    loop {
                        tk.tick().await;
                        let Some(st) = weak.upgrade() else { break };
                        let (now, mut p) = (mono_ms(), st.sessions.write());
                        st.prune(&mut p, now);
                        for s in p.iter() {
                            let (sh, rx) = (&s.shared, s.shared.rx_ms.load(Relaxed));
                            if !sh.is_closed()
                                && sh.pong_ms.load(Relaxed) == 0
                                && now.saturating_sub(rx) >= HB_IDLE_MS
                            {
                                sh.pong_ms.store(now, Relaxed);
                                let _ = sh.try_send_ctrl(encode_frame(CMD_HEART_REQ, 0, &[]));
                            }
                        }
                    }
                });
            }
        }
        Arc::new(Self {
            core: OutboundCore::from_config(cfg, true),
            pw,
            tls_opts,
            tcp_conc,
            disable_reuse,
            max_mux,
            pool,
            reused_to,
            fresh_to,
            dns,
            connecting: AtomicUsize::new(0),
            notify: Notify::new(),
        })
    }
    async fn dial_claimed(&self) -> Result<Arc<AnyTlsSession>> {
        let s = AnyTlsSession::connect(
            &self.dns,
            &self.core,
            &self.pw,
            &self.tls_opts,
            self.tcp_conc,
        )
        .await?;
        s.shared.active.store(1, Release);
        s.shared.idle_ms.store(0, Release);
        Ok(s)
    }
    async fn acquire(&self) -> Result<(SessionLease, bool)> {
        if self.disable_reuse {
            return Ok((
                SessionLease {
                    session: self.dial_claimed().await?,
                    claimed: true,
                },
                false,
            ));
        }
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            let (dial, busy, wait) = {
                let (mut stale, mut healthy, mut least): (
                    bool,
                    usize,
                    Option<(usize, Arc<AnyTlsSession>)>,
                ) = (false, 0, None);
                {
                    let (p, now, tmo, min_idle) = (
                        self.pool.sessions.read(),
                        mono_ms(),
                        self.pool.idle_ms,
                        self.pool.min_idle,
                    );
                    for _ in 0..2 {
                        let mut idle_total = 0usize;
                        let mut best_cand: Option<((u8, usize, u64), usize, usize)> = None;
                        for (i, s) in p.iter().enumerate() {
                            let sh = &s.shared;
                            if SessionPool::is_dead(sh, now) {
                                stale = true;
                                continue;
                            }
                            if sh.pong_ms.load(Relaxed) != 0 {
                                continue;
                            }
                            let cur = sh.active.load(Acquire);
                            if cur >= self.max_mux {
                                continue;
                            }
                            if cur == 0 {
                                idle_total += 1;
                                let since = sh.idle_ms.load(Acquire);
                                let aged = since != 0 && now.saturating_sub(since) >= tmo;
                                if aged {
                                    if min_idle == 0 || idle_total > min_idle {
                                        stale = true;
                                    }
                                    if min_idle == 0 {
                                        continue;
                                    }
                                }
                                // Prefer packing non-full active sessions first so surplus
                                // idle sessions remain untouched and age out cleanly.
                                let key = (1u8, 0usize, u64::MAX.saturating_sub(since));
                                if best_cand.is_none_or(|(bk, _, _)| key < bk) {
                                    best_cand = Some((key, i, 0));
                                }
                            } else {
                                let key = (0u8, cur, 0u64);
                                if best_cand.is_none_or(|(bk, _, _)| key < bk) {
                                    best_cand = Some((key, i, cur));
                                }
                            }
                        }
                        let Some((_, idx, expected)) = best_cand else {
                            break;
                        };
                        let s = &p[idx];
                        if s.shared
                            .active
                            .compare_exchange(expected, expected + 1, AcqRel, Relaxed)
                            .is_ok()
                        {
                            if let Some(l) = SessionLease::finish(s.clone()) {
                                return Ok((l, true));
                            }
                        }
                    }
                    for s in p.iter().filter(|s| !s.shared.is_closed()) {
                        healthy += 1;
                        if s.shared.pong_ms.load(Relaxed) == 0 {
                            let c = s.shared.active.load(Acquire);
                            if least.as_ref().is_none_or(|(m, _)| c < *m) {
                                least = Some((c, s.clone()));
                            }
                        }
                    }
                }
                if stale {
                    self.pool.prune(&mut self.pool.sessions.write(), mono_ms());
                }
                if healthy + self.connecting.load(Acquire) < MAX_SESS {
                    (true, None, false)
                } else if let Some((_, s)) = least {
                    (false, Some(s), false)
                } else {
                    notified.as_mut().enable();
                    (false, None, true)
                }
            };
            if let Some(s) = busy {
                s.shared.active.fetch_add(1, AcqRel);
                if let Some(l) = SessionLease::finish(s) {
                    return Ok((l, true));
                }
            } else if wait {
                let _ = tokio::time::timeout(Duration::from_millis(50), notified).await;
            } else if dial {
                self.connecting.fetch_add(1, AcqRel);
                let _cg = ConnectingGuard(&self.connecting, &self.notify);
                let s = self.dial_claimed().await?;
                let mut p = self.pool.sessions.write();
                self.pool.prune(&mut p, mono_ms());
                p.push(s.clone());
                return Ok((
                    SessionLease {
                        session: s,
                        claimed: true,
                    },
                    false,
                ));
            }
        }
    }
    async fn open_with_retry(&self, target: &TargetAddr, use_to: bool) -> Result<AnyTlsStream> {
        let budget = |r: bool| {
            if !use_to {
                Duration::ZERO
            } else if r {
                self.reused_to
            } else {
                self.fresh_to
            }
        };
        let (lease, reused) = self.acquire().await?;
        let sref = lease.session.clone();
        match AnyTlsSession::open_stream(lease, target, budget(reused)) {
            Ok(s) => Ok(s),
            Err(_) if !self.disable_reuse => {
                self.pool
                    .sessions
                    .write()
                    .retain(|c| !Arc::ptr_eq(c, &sref) && !c.shared.is_closed());
                sref.shared.mark_dead();
                let (fresh, r2) = self.acquire().await?;
                AnyTlsSession::open_stream(fresh, target, budget(r2))
            }
            Err(e) => Err(e),
        }
    }
}
#[async_trait]
impl OutboundHandler for AnyTlsOutbound {
    impl_outbound_core!(core, "AnyTLS");
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        Ok(self.core.lazy_tcp(Box::new(
            self.open_with_retry(&meta.target_addr(), true).await?,
        )))
    }
    async fn dial_udp(&self, _: &Metadata) -> Result<DialedUdp> {
        self.core.require_udp("AnyTLS")?;
        let mut s: BoxS = Box::new(
            self.open_with_retry(
                &TargetAddr::Domain("sp.v2.udp-over-tcp.arpa".into(), 0),
                false,
            )
            .await?,
        );
        let mut hdr = BytesMut::with_capacity(8);
        hdr.put_u8(0);
        write_uot_addr(
            &TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
            &mut hdr,
        )?;
        s.write_all(&hdr).await?;
        s.flush().await?;
        Ok(DialedUdp::simple(
            Arc::new(FramedStreamUdpRelay::spawn(s, UdpStreamCodec::AnyTlsUot)),
            &self.core.name,
        ))
    }
}
