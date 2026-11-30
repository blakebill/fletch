use crate::common::stream::BoxedStream;
use crate::common::{Metadata, TargetAddr};
use crate::config::ProxyConfig;
use crate::dns::DnsResolver;
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
use crate::transport::tcp::dial_proxy_tcp;
use crate::transport::tls::{connect_tls, TlsOptions};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use md5::Md5;
use sha2::{Digest, Sha256};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Mutex};

const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQUEST: u8 = 8;
const CMD_HEART_RESPONSE: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;

const DEFAULT_PADDING_SCHEME: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

fn encode_frame(cmd: u8, sid: u32, data: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(7 + data.len());
    buf.put_u8(cmd);
    buf.put_u32(sid);
    buf.put_u16(data.len() as u16);
    buf.put_slice(data);
    buf.freeze()
}

struct AnyTlsSession {
    write_tx: mpsc::UnboundedSender<Bytes>,
    streams: Arc<DashMap<u32, mpsc::UnboundedSender<Bytes>>>,
    next_sid: AtomicU32,
    closed: Arc<AtomicBool>,
    created_at: Instant,
}

impl AnyTlsSession {
    async fn connect(
        dns: &DnsResolver,
        server: &str,
        port: u16,
        password_sha256: &[u8; 32],
        tls_opts: &TlsOptions,
    ) -> Result<Arc<Self>> {
        let tcp = dial_proxy_tcp(dns, server, port, true, Duration::from_secs(10)).await?;
        let mut tls = connect_tls(tcp, tls_opts, Duration::from_secs(10)).await?;

        // Initial AnyTLS auth: SHA256(password) + padding_len(2B BE) + zero padding
        let pad_len: u16 = 30;
        let mut auth = BytesMut::with_capacity(32 + 2 + pad_len as usize);
        auth.put_slice(password_sha256);
        auth.put_u16(pad_len);
        auth.put_bytes(0u8, pad_len as usize);
        tls.write_all(&auth).await?;

        let md5_hex = hex::encode(Md5::digest(DEFAULT_PADDING_SCHEME.as_bytes()));
        let settings_payload = format!(
            "v=2\nclient=fletch/{}\npadding-md5={md5_hex}",
            crate::cli::FLETCH_VERSION
        );
        let settings_frame = encode_frame(CMD_SETTINGS, 0, settings_payload.as_bytes());
        tls.write_all(&settings_frame).await?;
        tls.flush().await?;

        let (mut reader, mut writer) = tokio::io::split(tls);
        let (write_tx, mut write_rx) = mpsc::unbounded_channel::<Bytes>();
        let streams: Arc<DashMap<u32, mpsc::UnboundedSender<Bytes>>> = Arc::new(DashMap::new());
        let closed = Arc::new(AtomicBool::new(false));

        let closed_w = closed.clone();
        tokio::spawn(async move {
            while let Some(frame) = write_rx.recv().await {
                if writer.write_all(&frame).await.is_err() {
                    break;
                }
                // Drain queued frames before flushing
                let mut ok = true;
                while let Ok(more) = write_rx.try_recv() {
                    if writer.write_all(&more).await.is_err() {
                        ok = false;
                        break;
                    }
                }
                if !ok || writer.flush().await.is_err() {
                    break;
                }
            }
            closed_w.store(true, Ordering::Release);
            let _ = writer.shutdown().await;
        });

        let streams_r = streams.clone();
        let closed_r = closed.clone();
        let write_tx_r = write_tx.clone();
        tokio::spawn(async move {
            let mut hdr = [0u8; 7];
            loop {
                if reader.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let cmd = hdr[0];
                let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                let mut payload = vec![0u8; len];
                if len > 0 && reader.read_exact(&mut payload).await.is_err() {
                    break;
                }
                match cmd {
                    CMD_PSH => {
                        if let Some(tx) = streams_r.get(&sid) {
                            let _ = tx.send(Bytes::from(payload));
                        }
                    }
                    CMD_FIN => {
                        streams_r.remove(&sid);
                    }
                    CMD_HEART_REQUEST => {
                        let _ = write_tx_r.send(encode_frame(CMD_HEART_RESPONSE, sid, &[]));
                    }
                    CMD_ALERT => {
                        break;
                    }
                    CMD_WASTE | CMD_SYNACK | CMD_SERVER_SETTINGS | CMD_UPDATE_PADDING_SCHEME
                    | CMD_HEART_RESPONSE => {}
                    _ => {}
                }
            }
            closed_r.store(true, Ordering::Release);
            streams_r.clear();
        });

        Ok(Arc::new(Self {
            write_tx,
            streams,
            next_sid: AtomicU32::new(1),
            closed,
            created_at: Instant::now(),
        }))
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn open_stream(&self, target: &TargetAddr) -> Result<AnyTlsStream> {
        if self.is_closed() {
            bail!("AnyTLS session is closed");
        }
        let sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
        let (rx_tx, rx) = mpsc::unbounded_channel();
        self.streams.insert(sid, rx_tx);

        self.write_tx
            .send(encode_frame(CMD_SYN, sid, &[]))
            .map_err(|_| anyhow!("AnyTLS session writer closed"))?;

        let mut addr_buf = BytesMut::with_capacity(64);
        target.write_socks5(&mut addr_buf)?;
        self.write_tx
            .send(encode_frame(CMD_PSH, sid, &addr_buf))
            .map_err(|_| anyhow!("AnyTLS session writer closed"))?;

        Ok(AnyTlsStream {
            sid,
            write_tx: self.write_tx.clone(),
            streams: self.streams.clone(),
            rx,
            read_buf: BytesMut::new(),
            eof: false,
            fin_sent: false,
        })
    }
}

pub struct AnyTlsStream {
    sid: u32,
    write_tx: mpsc::UnboundedSender<Bytes>,
    streams: Arc<DashMap<u32, mpsc::UnboundedSender<Bytes>>>,
    rx: mpsc::UnboundedReceiver<Bytes>,
    read_buf: BytesMut,
    eof: bool,
    fin_sent: bool,
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        self.streams.remove(&self.sid);
        if !self.fin_sent {
            let _ = self.write_tx.send(encode_frame(CMD_FIN, self.sid, &[]));
        }
    }
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let n = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf.split_to(n));
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(data)) => {
                let n = data.len().min(buf.remaining());
                buf.put_slice(&data[..n]);
                if n < data.len() {
                    self.read_buf.extend_from_slice(&data[n..]);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk = &buf[..buf.len().min(16384)];
        self.write_tx
            .send(encode_frame(CMD_PSH, self.sid, chunk))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "AnyTLS session closed"))?;
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.fin_sent {
            self.fin_sent = true;
            let _ = self.write_tx.send(encode_frame(CMD_FIN, self.sid, &[]));
        }
        Poll::Ready(Ok(()))
    }
}

struct AnyTlsUotRelay {
    reader: Mutex<tokio::io::ReadHalf<BoxedStream>>,
    writer: Mutex<tokio::io::WriteHalf<BoxedStream>>,
}

#[async_trait]
impl PacketRelay for AnyTlsUotRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let mut pkt = BytesMut::with_capacity(64 + data.len());
        target.write_socks5(&mut pkt)?;
        pkt.put_u16(data.len() as u16);
        pkt.put_slice(data);
        let mut w = self.writer.lock().await;
        w.write_all(&pkt).await?;
        w.flush().await?;
        Ok(data.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut r = self.reader.lock().await;
        let addr = TargetAddr::read_socks5(&mut *r).await?;
        let len = r.read_u16().await? as usize;
        let mut payload = vec![0u8; len];
        r.read_exact(&mut payload).await?;
        let copy_len = len.min(buf.len());
        buf[..copy_len].copy_from_slice(&payload[..copy_len]);
        Ok((copy_len, addr))
    }
}

pub struct AnyTlsOutbound {
    name: String,
    server: String,
    port: u16,
    password_sha256: [u8; 32],
    tls_opts: TlsOptions,
    udp: bool,
    disable_reuse: bool,
    idle_timeout: Duration,
    dns: Arc<DnsResolver>,
    session: Mutex<Option<Arc<AnyTlsSession>>>,
    history: DelayHistory,
}

impl AnyTlsOutbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Arc<Self> {
        let pw = cfg.password.as_deref().unwrap_or("");
        let password_sha256: [u8; 32] = Sha256::digest(pw.as_bytes()).into();
        let tls_opts = TlsOptions {
            sni: cfg.effective_sni(),
            alpn: cfg.alpn.clone().unwrap_or_default(),
            skip_cert_verify: cfg.skip_cert_verify.unwrap_or(false),
        };
        Arc::new(Self {
            name: cfg.name.clone(),
            server: cfg.server.clone(),
            port: cfg.port,
            password_sha256,
            tls_opts,
            udp: cfg.udp.unwrap_or(true),
            disable_reuse: cfg.disable_reuse.unwrap_or(false),
            idle_timeout: Duration::from_secs(cfg.idle_session_timeout.unwrap_or(30).max(5)),
            dns,
            session: Mutex::new(None),
            history: DelayHistory::default(),
        })
    }

    async fn acquire_session(&self) -> Result<Arc<AnyTlsSession>> {
        if self.disable_reuse {
            return AnyTlsSession::connect(
                &self.dns,
                &self.server,
                self.port,
                &self.password_sha256,
                &self.tls_opts,
            )
            .await;
        }
        let mut guard = self.session.lock().await;
        if let Some(existing) = guard.as_ref() {
            if !existing.is_closed() && existing.created_at.elapsed() < self.idle_timeout * 10 {
                return Ok(existing.clone());
            }
        }
        let fresh = AnyTlsSession::connect(
            &self.dns,
            &self.server,
            self.port,
            &self.password_sha256,
            &self.tls_opts,
        )
        .await?;
        *guard = Some(fresh.clone());
        Ok(fresh)
    }
}

#[async_trait]
impl OutboundHandler for AnyTlsOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_type(&self) -> &str {
        "AnyTLS"
    }

    fn support_udp(&self) -> bool {
        self.udp
    }

    fn delay_history(&self) -> Option<&DelayHistory> {
        Some(&self.history)
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let sess = self.acquire_session().await?;
        let stream = sess.open_stream(&meta.target_addr())?;
        Ok(DialedTcp::simple(Box::new(stream), &self.name))
    }

    async fn dial_udp(&self, _meta: &Metadata) -> Result<DialedUdp> {
        if !self.udp {
            bail!("UDP disabled on AnyTLS outbound '{}'", self.name);
        }
        let sess = self.acquire_session().await?;
        let uot_target = TargetAddr::Domain("sp.v2.udp-over-tcp.arpa".to_string(), 0);
        let mut stream: BoxedStream = Box::new(sess.open_stream(&uot_target)?);
        // UoT v2 header: isConnect = 0 (packet mode)
        stream.write_all(&[0x00]).await?;
        stream.flush().await?;
        let (r, w) = tokio::io::split(stream);
        Ok(DialedUdp::simple(
            Arc::new(AnyTlsUotRelay {
                reader: Mutex::new(r),
                writer: Mutex::new(w),
            }),
            &self.name,
        ))
    }
}
