use super::{anytls, prelude::*};
use {
    std::{collections::HashMap, future::Future},
    tokio::{
        io::{ReadHalf, WriteHalf},
        sync::{mpsc, Mutex},
    },
    tokio_util::sync::CancellationToken,
};
async fn recv_pkt(
    rx: &Mutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
    buf: &mut [u8],
    l: &str,
) -> Result<(usize, TargetAddr)> {
    let Some((p, a)) = rx.lock().await.recv().await else {
        bail!("{l} UDP closed")
    };
    Ok((copy_out(&p, buf), a))
}
pub(crate) type SubstreamDialer<S> =
    Box<dyn Fn(TargetAddr) -> Pin<Box<dyn Future<Output = Result<S>> + Send>> + Send + Sync>;
type FramedWriter<S> = Arc<Mutex<(WriteHalf<S>, BytesMut)>>;
type Writers<S> = Arc<Mutex<HashMap<TargetAddr, FramedWriter<S>>>>;
async fn drain_udp_write_buf<W: AsyncWrite + Unpin>(
    w: &mut W,
    buf: &mut BytesMut,
    label: &str,
) -> Result<()> {
    while !buf.is_empty() {
        let n = w.write(buf).await?;
        if n == 0 {
            bail!("{label} UDP write zero");
        }
        buf.advance(n);
    }
    buf.clear();
    Ok(())
}
async fn evict_writer<S>(ws: &Writers<S>, t: &TargetAddr, w: &FramedWriter<S>) {
    let mut m = ws.lock().await;
    if m.get(t).is_some_and(|x| Arc::ptr_eq(x, w)) {
        m.remove(t);
    }
}
pub(crate) struct PerTargetStreamUdpRelay<S> {
    dialer: SubstreamDialer<S>,
    ws: Writers<S>,
    rx_tx: mpsc::Sender<(Vec<u8>, TargetAddr)>,
    rx: Mutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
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
    fn spawn_reader(&self, mut r: ReadHalf<S>, target: TargetAddr, writer: FramedWriter<S>) {
        let (tx, cancel, lp, ws) = (
            self.rx_tx.clone(),
            self.cancel.clone(),
            self.lp,
            self.ws.clone(),
        );
        tokio::spawn(async move {
            let mut buf = vec![0u8; if lp { 0 } else { 65_536 }];
            loop {
                let res = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    r = async {
                        if lp {
                            let l = r.read_u16().await? as usize;
                            buf.resize(l, 0);
                            r.read_exact(&mut buf).await?;
                            Ok(l)
                        } else {
                            r.read(&mut buf).await
                        }
                    } => r,
                };
                let Ok(n) = res else {
                    break;
                };
                if (!lp && n == 0) || tx.send((buf[..n].to_vec(), target.clone())).await.is_err() {
                    break;
                }
            }
            evict_writer(&ws, &target, &writer).await;
        });
    }
    pub(crate) fn new_with_initial(
        dialer: SubstreamDialer<S>,
        init_t: TargetAddr,
        init_s: S,
        lp: bool,
        max_p: usize,
        label: &'static str,
    ) -> Self {
        let ((rx_tx, rx), (r, w)) = (mpsc::channel(128), tokio::io::split(init_s));
        let w = Arc::new(Mutex::new((w, BytesMut::with_capacity(2048))));
        let ws = Arc::new(Mutex::new(HashMap::from([(init_t.clone(), w.clone())])));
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
        me.spawn_reader(r, init_t, w);
        me
    }
    async fn get_or_open(&self, t: &TargetAddr) -> Result<FramedWriter<S>> {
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
        let (w, mut m) = (
            Arc::new(Mutex::new((w, BytesMut::with_capacity(2048)))),
            self.ws.lock().await,
        );
        Ok(m.entry(t.clone())
            .or_insert_with(|| {
                self.spawn_reader(r, t.clone(), w.clone());
                w
            })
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
        let writer = self.get_or_open(t).await?;
        let mut guard = writer.lock().await;
        let (w, pkt) = &mut *guard;
        let res = async {
            drain_udp_write_buf(w, pkt, self.label).await?;
            pkt.reserve(self.lp as usize * 2 + data.len());
            if self.lp {
                pkt.put_u16(data.len() as u16);
            }
            pkt.put_slice(data);
            drain_udp_write_buf(w, pkt, self.label).await?;
            w.flush().await?;
            Ok::<(), anyhow::Error>(())
        }
        .await;
        if let Err(err) = res {
            drop(guard);
            evict_writer(&self.ws, t, &writer).await;
            return Err(err);
        }
        Ok(data.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        recv_pkt(&self.rx, buf, self.label).await
    }
}
#[derive(Clone, Copy)]
pub(crate) enum UdpStreamCodec {
    Trojan,
    AnyTlsUot,
}
pub(crate) struct FramedStreamUdpRelay {
    rx: Mutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
    writer: Mutex<(WriteHalf<BoxS>, BytesMut)>,
    cancel: CancellationToken,
    codec: UdpStreamCodec,
}
impl Drop for FramedStreamUdpRelay {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
impl FramedStreamUdpRelay {
    pub(crate) fn spawn(stream: BoxS, codec: UdpStreamCodec) -> Self {
        let ((mut r, w), (tx, rx), cancel) = (
            tokio::io::split(stream),
            mpsc::channel(128),
            CancellationToken::new(),
        );
        let cr = cancel.clone();
        tokio::spawn(async move {
            let mut pbuf = Vec::new();
            loop {
                let res = tokio::select! {
                    biased;
                    _ = cr.cancelled() => break,
                    r = async {
                        let (a, l) = match codec {
                            UdpStreamCodec::Trojan => {
                                let (a, l) = (
                                    TargetAddr::read_socks5(&mut r).await?,
                                    r.read_u16().await? as usize,
                                );
                                if r.read_u16().await? != 0x0d0a {
                                    bail!("bad Trojan UDP");
                                }
                                (a, l)
                            }
                            UdpStreamCodec::AnyTlsUot => (
                                anytls::read_uot_addr(&mut r).await?,
                                r.read_u16().await? as usize,
                            ),
                        };
                        pbuf.resize(l, 0);
                        r.read_exact(&mut pbuf).await?;
                        Ok::<_, anyhow::Error>((pbuf.clone(), a))
                    } => r,
                };
                let Ok(pkt) = res else {
                    break;
                };
                if tx.send(pkt).await.is_err() {
                    break;
                }
            }
        });
        Self {
            rx: Mutex::new(rx),
            writer: Mutex::new((w, BytesMut::with_capacity(2048))),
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
        let mut guard = self.writer.lock().await;
        let (w, pkt) = &mut *guard;
        drain_udp_write_buf(w, pkt, "framed").await?;
        let prev_len = pkt.len();
        pkt.reserve(64 + data.len());
        let enc_res = match self.codec {
            UdpStreamCodec::Trojan => t.write_socks5(pkt).map(|()| {
                pkt.put_u16(data.len() as u16);
                pkt.put_u16(0x0d0a);
            }),
            UdpStreamCodec::AnyTlsUot => anytls::write_uot_addr(t, pkt).map(|()| {
                pkt.put_u16(data.len() as u16);
            }),
        };
        if let Err(e) = enc_res {
            pkt.truncate(prev_len);
            return Err(e);
        }
        pkt.put_slice(data);
        drain_udp_write_buf(w, pkt, "framed").await?;
        w.flush().await?;
        Ok(data.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        recv_pkt(&self.rx, buf, "framed").await
    }
}
