use super::prelude::*;
use crate::common::udp_frame::{
    encode_anytls_uot_frame, encode_trojan_udp_frame, encode_vless_udp_frame,
    parse_anytls_uot_frame, parse_trojan_udp_frame, parse_vless_udp_frame, FrameParse,
    UDP_STREAM_READ_CHUNK, UDP_STREAM_WRITER_QUEUE_CAP, UDP_STREAM_WRITE_BATCH_BYTES,
    UDP_STREAM_WRITE_BATCH_PKTS,
};
use {
    std::{
        collections::HashMap,
        future::Future,
        sync::atomic::{AtomicU64, Ordering::Relaxed},
    },
    tokio::{
        io::{ReadHalf, WriteHalf},
        sync::{mpsc, Mutex},
    },
    tokio_util::sync::CancellationToken,
};

static NEXT_WRITER_ID: AtomicU64 = AtomicU64::new(1);
const SMALL_UDP_COPY_THRESHOLD: usize = 4096;

#[inline]
fn take_frame_payload(rx_buf: &mut BytesMut, payload_range: (usize, usize), total: usize) -> Bytes {
    let (po, pe) = payload_range;
    let len = pe - po;
    if len == 0 {
        rx_buf.advance(total);
        Bytes::new()
    } else if len < SMALL_UDP_COPY_THRESHOLD {
        let b = Bytes::copy_from_slice(&rx_buf[po..pe]);
        rx_buf.advance(total);
        b
    } else {
        rx_buf.advance(po);
        let b = rx_buf.split_to(len).freeze();
        if pe < total {
            rx_buf.advance(total - pe);
        }
        b
    }
}

async fn recv_pkt(
    rx: &Mutex<mpsc::Receiver<(Bytes, TargetAddr)>>,
    buf: &mut [u8],
    l: &str,
) -> Result<(usize, TargetAddr)> {
    let Some((p, a)) = rx.lock().await.recv().await else {
        bail!("{l} UDP closed")
    };
    Ok((copy_out(&p, buf), a))
}

pub type SubstreamDialer<S> =
    Box<dyn Fn(TargetAddr) -> Pin<Box<dyn Future<Output = Result<S>> + Send>> + Send + Sync>;

struct StreamWriterHandle {
    id: u64,
    tx: mpsc::Sender<Bytes>,
    err: Arc<parking_lot::Mutex<Option<String>>>,
}

impl StreamWriterHandle {
    async fn send(&self, frame: Bytes, label: &str) -> Result<()> {
        if self.tx.send(frame).await.is_err() {
            let msg = self
                .err
                .lock()
                .clone()
                .unwrap_or_else(|| format!("{label} UDP writer closed"));
            bail!("{msg}");
        }
        Ok(())
    }
}

type PerTargetWriter = Arc<StreamWriterHandle>;
type Writers = Arc<Mutex<HashMap<TargetAddr, PerTargetWriter>>>;

async fn evict_writer_by_id(ws: &Writers, t: &TargetAddr, id: u64) {
    let mut m = ws.lock().await;
    if m.get(t).is_some_and(|x| x.id == id) {
        m.remove(t);
    }
}

async fn write_or_drain<F>(cancel: &CancellationToken, fut: F) -> std::io::Result<()>
where
    F: Future<Output = std::io::Result<()>>,
{
    tokio::pin!(fut);
    if cancel.is_cancelled() {
        return tokio::time::timeout(Duration::from_millis(500), &mut fut)
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "UDP writer drain timeout")
            })?;
    }
    tokio::select! {
        biased;
        r = &mut fut => r,
        _ = cancel.cancelled() => {
            tokio::time::timeout(Duration::from_millis(500), &mut fut)
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "UDP writer drain timeout")
                })?
        }
    }
}

async fn run_stream_writer<S: AsyncWrite + Unpin>(
    mut w: WriteHalf<S>,
    mut rx: mpsc::Receiver<Bytes>,
    coalesce: bool,
    cancel: CancellationToken,
    err_slot: Arc<parking_lot::Mutex<Option<String>>>,
    label: &'static str,
) {
    if coalesce {
        let mut batch = BytesMut::with_capacity(4096);
        while let Some(first) = rx.recv().await {
            let mut batch_cnt = 1usize;
            let mut batch_bytes = first.len();
            let res = if batch_cnt < UDP_STREAM_WRITE_BATCH_PKTS
                && batch_bytes < UDP_STREAM_WRITE_BATCH_BYTES
            {
                if let Ok(second) = rx.try_recv() {
                    batch.clear();
                    batch.extend_from_slice(&first);
                    batch.extend_from_slice(&second);
                    batch_cnt += 1;
                    batch_bytes += second.len();
                    while batch_cnt < UDP_STREAM_WRITE_BATCH_PKTS
                        && batch_bytes < UDP_STREAM_WRITE_BATCH_BYTES
                    {
                        let Ok(next) = rx.try_recv() else {
                            break;
                        };
                        batch.extend_from_slice(&next);
                        batch_cnt += 1;
                        batch_bytes += next.len();
                    }
                    write_or_drain(&cancel, async {
                        w.write_all(&batch).await?;
                        w.flush().await
                    })
                    .await
                } else {
                    write_or_drain(&cancel, async {
                        w.write_all(&first).await?;
                        w.flush().await
                    })
                    .await
                }
            } else {
                write_or_drain(&cancel, async {
                    w.write_all(&first).await?;
                    w.flush().await
                })
                .await
            };
            if let Err(e) = res {
                *err_slot.lock() = Some(format!("{label} UDP write failed: {e}"));
                break;
            }
        }
    } else {
        while let Some(first) = rx.recv().await {
            let mut batch_cnt = 1usize;
            let mut batch_bytes = first.len();
            let res = write_or_drain(&cancel, async {
                w.write_all(&first).await?;
                while batch_cnt < UDP_STREAM_WRITE_BATCH_PKTS
                    && batch_bytes < UDP_STREAM_WRITE_BATCH_BYTES
                {
                    let Ok(next) = rx.try_recv() else {
                        break;
                    };
                    batch_cnt += 1;
                    batch_bytes += next.len();
                    w.write_all(&next).await?;
                }
                w.flush().await
            })
            .await;
            if let Err(e) = res {
                *err_slot.lock() = Some(format!("{label} UDP write failed: {e}"));
                break;
            }
        }
    }
}

pub struct PerTargetStreamUdpRelay<S> {
    dialer: SubstreamDialer<S>,
    ws: Writers,
    rx_tx: mpsc::Sender<(Bytes, TargetAddr)>,
    rx: Mutex<mpsc::Receiver<(Bytes, TargetAddr)>>,
    cancel: CancellationToken,
    lp: bool,
    max_p: usize,
    label: &'static str,
}

impl<S> Drop for PerTargetStreamUdpRelay<S> {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> PerTargetStreamUdpRelay<S> {
    fn spawn_stream_pair(
        &self,
        r: ReadHalf<S>,
        w: WriteHalf<S>,
        target: TargetAddr,
    ) -> PerTargetWriter {
        let id = NEXT_WRITER_ID.fetch_add(1, Relaxed);
        let (wtx, wrx) = mpsc::channel(UDP_STREAM_WRITER_QUEUE_CAP);
        let err = Arc::new(parking_lot::Mutex::new(None));
        let writer = Arc::new(StreamWriterHandle {
            id,
            tx: wtx,
            err: err.clone(),
        });
        self.spawn_reader(r, target.clone(), id);
        let (ws, cancel, lp, label) = (self.ws.clone(), self.cancel.clone(), self.lp, self.label);
        tokio::spawn(async move {
            run_stream_writer(w, wrx, lp, cancel, err, label).await;
            evict_writer_by_id(&ws, &target, id).await;
        });
        writer
    }

    fn spawn_reader(&self, mut r: ReadHalf<S>, target: TargetAddr, writer_id: u64) {
        let (tx, cancel, lp, ws) = (
            self.rx_tx.clone(),
            self.cancel.clone(),
            self.lp,
            self.ws.clone(),
        );
        tokio::spawn(async move {
            if lp {
                let mut rx_buf = BytesMut::with_capacity(UDP_STREAM_READ_CHUNK);
                'outer: loop {
                    loop {
                        match parse_vless_udp_frame(&rx_buf) {
                            FrameParse::Incomplete => break,
                            FrameParse::Malformed(_) => break 'outer,
                            FrameParse::Complete(frame) => {
                                let payload = take_frame_payload(
                                    &mut rx_buf,
                                    frame.payload_range,
                                    frame.total,
                                );
                                let sent = tokio::select! {
                                    biased;
                                    _ = cancel.cancelled() => false,
                                    res = tx.send((payload, target.clone())) => res.is_ok(),
                                };
                                if !sent {
                                    break 'outer;
                                }
                            }
                        }
                    }
                    if rx_buf.is_empty() {
                        if rx_buf.capacity() > 64 * 1024 {
                            rx_buf = BytesMut::with_capacity(UDP_STREAM_READ_CHUNK);
                        } else {
                            rx_buf.clear();
                        }
                    }
                    rx_buf.reserve(UDP_STREAM_READ_CHUNK);
                    let res = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        res = r.read_buf(&mut rx_buf) => res,
                    };
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            } else {
                let mut buf = vec![0u8; 65_536];
                loop {
                    let res = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        res = r.read(&mut buf) => res,
                    };
                    let Ok(n) = res else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let payload = Bytes::copy_from_slice(&buf[..n]);
                    let sent = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => false,
                        res = tx.send((payload, target.clone())) => res.is_ok(),
                    };
                    if !sent {
                        break;
                    }
                }
            }
            evict_writer_by_id(&ws, &target, writer_id).await;
        });
    }

    pub fn new_with_initial(
        dialer: SubstreamDialer<S>,
        init_t: TargetAddr,
        init_s: S,
        lp: bool,
        max_p: usize,
        label: &'static str,
    ) -> Self {
        let ((rx_tx, rx), (r, w)) = (mpsc::channel(128), tokio::io::split(init_s));
        let ws = Arc::new(Mutex::new(HashMap::new()));
        let me = Self {
            dialer,
            ws,
            rx_tx,
            rx: Mutex::new(rx),
            cancel: CancellationToken::new(),
            lp,
            max_p,
            label,
        };
        let writer = me.spawn_stream_pair(r, w, init_t.clone());
        me.ws
            .try_lock()
            .expect("fresh writer map lock")
            .insert(init_t, writer);
        me
    }

    async fn get_or_open(&self, t: &TargetAddr) -> Result<PerTargetWriter> {
        {
            let m = self.ws.lock().await;
            if let Some(w) = m.get(t) {
                return Ok(w.clone());
            }
            if m.len() >= 32 {
                bail!("{} UDP > 32 targets", self.label);
            }
        }
        let (r, w) = tokio::io::split((self.dialer)(t.clone()).await?);
        let mut m = self.ws.lock().await;
        Ok(m.entry(t.clone())
            .or_insert_with(|| self.spawn_stream_pair(r, w, t.clone()))
            .clone())
    }
}

#[async_trait]
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> PacketRelay
    for PerTargetStreamUdpRelay<S>
{
    async fn send_to(&self, data: &[u8], t: &TargetAddr) -> Result<usize> {
        if data.len() > self.max_p {
            bail!("{} UDP > {}B", self.label, self.max_p);
        }
        let frame = if self.lp {
            let mut pkt = BytesMut::with_capacity(2 + data.len());
            encode_vless_udp_frame(&mut pkt, data)?;
            pkt.freeze()
        } else {
            Bytes::copy_from_slice(data)
        };
        let writer = self.get_or_open(t).await?;
        if let Err(err) = writer.send(frame, self.label).await {
            evict_writer_by_id(&self.ws, t, writer.id).await;
            return Err(err);
        }
        Ok(data.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        recv_pkt(&self.rx, buf, self.label).await
    }
}

#[derive(Clone, Copy)]
pub enum UdpStreamCodec {
    Trojan,
    AnyTlsUot,
}

pub struct FramedStreamUdpRelay {
    rx: Mutex<mpsc::Receiver<(Bytes, TargetAddr)>>,
    writer: StreamWriterHandle,
    cancel: CancellationToken,
    codec: UdpStreamCodec,
}

impl Drop for FramedStreamUdpRelay {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl FramedStreamUdpRelay {
    pub fn spawn(stream: BoxS, codec: UdpStreamCodec) -> Self {
        let ((mut r, w), (tx, rx), cancel) = (
            tokio::io::split(stream),
            mpsc::channel(128),
            CancellationToken::new(),
        );
        let (wtx, wrx) = mpsc::channel(UDP_STREAM_WRITER_QUEUE_CAP);
        let err = Arc::new(parking_lot::Mutex::new(None));
        let cr = cancel.clone();
        tokio::spawn(async move {
            let mut rx_buf = BytesMut::with_capacity(UDP_STREAM_READ_CHUNK);
            'outer: loop {
                loop {
                    let parsed = match codec {
                        UdpStreamCodec::Trojan => parse_trojan_udp_frame(&rx_buf),
                        UdpStreamCodec::AnyTlsUot => parse_anytls_uot_frame(&rx_buf, true),
                    };
                    match parsed {
                        FrameParse::Incomplete => break,
                        FrameParse::Malformed(_) => break 'outer,
                        FrameParse::Complete(frame) => {
                            let Some(addr) = frame.addr else {
                                break 'outer;
                            };
                            let payload =
                                take_frame_payload(&mut rx_buf, frame.payload_range, frame.total);
                            let sent = tokio::select! {
                                biased;
                                _ = cr.cancelled() => false,
                                res = tx.send((payload, addr)) => res.is_ok(),
                            };
                            if !sent {
                                break 'outer;
                            }
                        }
                    }
                }
                if rx_buf.is_empty() {
                    if rx_buf.capacity() > 64 * 1024 {
                        rx_buf = BytesMut::with_capacity(UDP_STREAM_READ_CHUNK);
                    } else {
                        rx_buf.clear();
                    }
                }
                rx_buf.reserve(UDP_STREAM_READ_CHUNK);
                let res = tokio::select! {
                    biased;
                    _ = cr.cancelled() => break,
                    res = r.read_buf(&mut rx_buf) => res,
                };
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });
        let cw = cancel.clone();
        let err_w = err.clone();
        tokio::spawn(async move {
            run_stream_writer(w, wrx, true, cw, err_w, "framed").await;
        });
        Self {
            rx: Mutex::new(rx),
            writer: StreamWriterHandle {
                id: NEXT_WRITER_ID.fetch_add(1, Relaxed),
                tx: wtx,
                err,
            },
            cancel,
            codec,
        }
    }
}

#[async_trait]
impl PacketRelay for FramedStreamUdpRelay {
    async fn send_to(&self, data: &[u8], t: &TargetAddr) -> Result<usize> {
        if data.len() > u16::MAX as usize {
            bail!("framed UDP > 65535B");
        }
        let mut pkt = BytesMut::with_capacity(24 + data.len());
        match self.codec {
            UdpStreamCodec::Trojan => encode_trojan_udp_frame(&mut pkt, t, data)?,
            UdpStreamCodec::AnyTlsUot => encode_anytls_uot_frame(&mut pkt, Some(t), data)?,
        }
        self.writer.send(pkt.freeze(), "framed").await?;
        Ok(data.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        recv_pkt(&self.rx, buf, "framed").await
    }
}
