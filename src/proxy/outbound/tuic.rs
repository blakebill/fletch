use super::{build_quic_client_config, dial_quic_connection, parse_salamander_pw, QuicBbrFactory, QuicConnSlot, ReadFlushTimer, UdpFragReassembler};
use crate::common::{Metadata, TargetAddr};
use crate::config::ProxyConfig;
use crate::dns::DnsResolver;
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
use crate::transport::io_err;
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use quinn::{Endpoint, RecvStream, SendStream, TransportConfig};
use quinn_proto::congestion::{BbrConfig, CubicConfig, NewRenoConfig};
use std::{
    future::Future, io, pin::Pin,
    sync::{atomic::{AtomicU16, Ordering}, Arc},
    task::{ready, Context, Poll}, time::Duration,
};
use tokio::{io::{AsyncRead, AsyncWrite, ReadBuf}, sync::{mpsc, Mutex, Semaphore}};
use uuid::Uuid;

const TUIC_V5_VER: u8 = 0x05;
const CMD_AUTHENTICATE: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_PACKET: u8 = 0x02;
const CMD_DISSOCIATE: u8 = 0x03;
const CMD_HEARTBEAT: u8 = 0x04;

struct TuicTcpStream { send: SendStream, recv: RecvStream, pending_hdr: Bytes, read_flush_timer: ReadFlushTimer }

impl TuicTcpStream {
    fn flush_pending_hdr(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending_hdr.is_empty() {
            let mut chunks = [self.pending_hdr.clone()];
            let res = { std::pin::pin!(self.send.write_chunks(&mut chunks)).as_mut().poll(cx) };
            match res {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(io_err(io::ErrorKind::BrokenPipe, e))),
                Poll::Ready(Ok(_)) => self.pending_hdr = chunks[0].clone(),
            }
        }
        self.read_flush_timer.disarm();
        Poll::Ready(Ok(()))
    }
}
impl Drop for TuicTcpStream { fn drop(&mut self) { let _ = self.recv.stop(0u32.into()); } }

impl AsyncRead for TuicTcpStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if !self.pending_hdr.is_empty() && self.read_flush_timer.poll_ready(cx) { let _ = self.flush_pending_hdr(cx); }
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for TuicTcpStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.pending_hdr.is_empty() {
            return Pin::new(&mut self.send).poll_write(cx, buf).map_err(|e| io_err(io::ErrorKind::Other, e));
        }
        if buf.is_empty() { return Poll::Ready(Ok(0)); }
        let (take, hdr_len) = (buf.len().min(32768), self.pending_hdr.len());
        let mut chunks = [self.pending_hdr.clone(), Bytes::copy_from_slice(&buf[..take])];
        let res = { std::pin::pin!(self.send.write_chunks(&mut chunks)).as_mut().poll(cx) };
        match res {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(io_err(io::ErrorKind::BrokenPipe, e))),
            Poll::Ready(Ok(w)) => {
                self.pending_hdr = chunks[0].clone();
                self.read_flush_timer.disarm();
                let written = w.bytes.saturating_sub(hdr_len);
                if written > 0 { return Poll::Ready(Ok(written)); }
                if self.pending_hdr.is_empty() {
                    return Pin::new(&mut self.send).poll_write(cx, buf).map_err(|e| io_err(io::ErrorKind::BrokenPipe, e));
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.pending_hdr.is_empty() { ready!(self.flush_pending_hdr(cx))?; }
        Pin::new(&mut self.send).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.pending_hdr.is_empty() { ready!(self.flush_pending_hdr(cx))?; }
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

struct TuicUdpRelay {
    conn: quinn::Connection, assoc_id: u16, assoc_token: Arc<()>, native_datagram: bool,
    rx: Mutex<mpsc::Receiver<Bytes>>, sessions: Arc<DashMap<u16, (mpsc::Sender<Bytes>, Arc<()>)>>,
    next_pkt_id: AtomicU16, reassembly: Mutex<UdpFragReassembler>,
}

impl Drop for TuicUdpRelay {
    fn drop(&mut self) {
        self.sessions.remove_if(&self.assoc_id, |_, (_, tok)| Arc::ptr_eq(tok, &self.assoc_token));
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let (conn, b) = (self.conn.clone(), self.assoc_id.to_be_bytes());
            handle.spawn(async move {
                if let Ok(mut uni) = conn.open_uni().await {
                    let _ = uni.write_all(&[TUIC_V5_VER, CMD_DISSOCIATE, b[0], b[1]]).await;
                    let _ = uni.finish();
                }
            });
        }
    }
}

#[async_trait]
impl PacketRelay for TuicUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        if !self.native_datagram && data.len() > u16::MAX as usize { bail!("TUIC v5 stream UDP > 65535B"); }
        let pkt_id = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
        let mut addr_buf = BytesMut::with_capacity(64);
        target.write_tuic(&mut addr_buf)?;
        let max_c = if self.native_datagram {
            self.conn.max_datagram_size().unwrap_or(1200).saturating_sub(10 + addr_buf.len()).max(64)
        } else { data.len().max(1) };
        let chunks: Vec<&[u8]> = if data.is_empty() { vec![&[]] } else { data.chunks(max_c).collect() };
        if chunks.len() > 255 { bail!("TUIC v5 UDP exceeds 255 fragments"); }
        let frag_total = chunks.len() as u8;
        for (frag_id, chunk) in chunks.into_iter().enumerate() {
            let mut pkt = BytesMut::with_capacity(10 + addr_buf.len() + chunk.len());
            pkt.put_slice(&[TUIC_V5_VER, CMD_PACKET]);
            pkt.put_u16(self.assoc_id); pkt.put_u16(pkt_id);
            pkt.put_u8(frag_total); pkt.put_u8(frag_id as u8); pkt.put_u16(chunk.len() as u16);
            if frag_id == 0 { pkt.put_slice(&addr_buf); } else { pkt.put_u8(0xff); }
            pkt.put_slice(chunk);
            if self.native_datagram {
                self.conn.send_datagram(pkt.freeze()).map_err(|e| anyhow!("TUIC v5 send_datagram failed: {e}"))?;
            } else {
                let mut uni = self.conn.open_uni().await?;
                uni.write_all(&pkt).await?;
                uni.finish()?;
            }
        }
        Ok(data.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut rx = self.rx.lock().await;
        loop {
            let Some(raw) = rx.recv().await else { bail!("TUIC v5 UDP association {} closed", self.assoc_id) };
            if raw.len() < 11 || raw[0] != TUIC_V5_VER || raw[1] != CMD_PACKET { continue; }
            let (pkt_id, frag_total, frag_id, size) = (u16::from_be_bytes([raw[4], raw[5]]), raw[6], raw[7] as usize, u16::from_be_bytes([raw[8], raw[9]]) as usize);
            let Ok((maybe_addr, consumed)) = TargetAddr::parse_tuic_slice(&raw[10..]) else { continue };
            let start = 10 + consumed;
            if start + size > raw.len() { continue; }
            let payload = &raw[start..start + size];
            if frag_total <= 1 {
                let Some(addr) = maybe_addr else { continue };
                let n = payload.len().min(buf.len());
                buf[..n].copy_from_slice(&payload[..n]);
                return Ok((n, addr));
            }
            if let Some((full, Some(addr))) = self.reassembly.lock().await.insert(pkt_id, frag_id, frag_total, maybe_addr, payload) {
                let n = full.len().min(buf.len());
                buf[..n].copy_from_slice(&full[..n]);
                return Ok((n, addr));
            }
        }
    }
}

struct TuicConnState { _endpoint: Endpoint, conn: quinn::Connection, udp_sessions: Arc<DashMap<u16, (mpsc::Sender<Bytes>, Arc<()>)>> }

pub struct TuicOutbound {
    name: String, server: String, port: u16, uuid: [u8; 16], password: String, sni: String,
    client_cfg: quinn::ClientConfig, obfs_salamander_pw: Option<Vec<u8>>, native_udp: bool,
    udp: bool, dns: Arc<DnsResolver>, slot: QuicConnSlot<TuicConnState>, next_assoc_id: AtomicU16, history: DelayHistory,
}

impl TuicOutbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Result<Arc<Self>> {
        let uuid_str = cfg.uuid.as_deref().unwrap_or("");
        let parsed = Uuid::parse_str(uuid_str.trim()).map_err(|e| anyhow!("invalid TUIC UUID '{uuid_str}': {e}"))?;
        let sni = cfg.effective_sni();
        let alpn = cfg.alpn.clone().filter(|v| !v.is_empty()).unwrap_or_else(|| vec!["h3".into()]);
        let native_udp = !cfg.udp_relay_mode.as_deref().is_some_and(|s| s.eq_ignore_ascii_case("quic"));
        let mut tr = TransportConfig::default();
        tr.max_idle_timeout(Some(Duration::from_secs(30).try_into()?));
        tr.keep_alive_interval(Some(Duration::from_secs(10)));
        tr.max_concurrent_bidi_streams(512u32.into());
        tr.max_concurrent_uni_streams(512u32.into());
        tr.stream_receive_window((8u32 * 1024 * 1024).into());
        tr.receive_window((32u32 * 1024 * 1024).into());
        tr.send_window(32 * 1024 * 1024);
        tr.initial_rtt(Duration::from_millis(20));
        tr.send_fairness(false);
        tr.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        match cfg.congestion_controller.as_deref().unwrap_or("bbr").trim().to_ascii_lowercase().as_str() {
            "cubic" => { tr.congestion_controller_factory(Arc::new(CubicConfig::default())); }
            "new_reno" | "newreno" => { tr.congestion_controller_factory(Arc::new(NewRenoConfig::default())); }
            _ => { let mut b = BbrConfig::default(); b.initial_window(256 * 1024); tr.congestion_controller_factory(Arc::new(QuicBbrFactory(Arc::new(b)))); }
        }
        let client_cfg = build_quic_client_config(&sni, &alpn, cfg.skip_cert_verify.unwrap_or(false), tr)?;
        Ok(Arc::new(Self {
            name: cfg.name.clone(), server: cfg.server.clone(), port: cfg.port, uuid: *parsed.as_bytes(),
            password: cfg.password.clone().unwrap_or_default(), sni, client_cfg,
            obfs_salamander_pw: parse_salamander_pw(cfg), native_udp, udp: cfg.udp.unwrap_or(true),
            dns, slot: QuicConnSlot::new(), next_assoc_id: AtomicU16::new(1), history: DelayHistory::default(),
        }))
    }

    async fn get_connection(&self) -> Result<Arc<TuicConnState>> {
        self.slot.get_or_connect(|st| st.conn.close_reason().is_none(), || async {
            let (ep, conn) = dial_quic_connection(
                &self.dns, &self.server, self.port, &self.sni,
                self.client_cfg.clone(), self.obfs_salamander_pw.as_deref(), "TUIC v5",
            ).await?;
            let mut token = [0u8; 32];
            conn.export_keying_material(&mut token, &self.uuid, self.password.as_bytes())
                .map_err(|_| anyhow!("TUIC v5 TLS export_keying_material failed"))?;
            let mut auth_uni = conn.open_uni().await?;
            let mut auth_pkt = [0u8; 50];
            auth_pkt[0] = TUIC_V5_VER; auth_pkt[1] = CMD_AUTHENTICATE;
            auth_pkt[2..18].copy_from_slice(&self.uuid); auth_pkt[18..50].copy_from_slice(&token);
            auth_uni.write_all(&auth_pkt).await?;
            auth_uni.finish()?;

            let hb = conn.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(15)).await;
                    if hb.close_reason().is_some() { break; }
                    match hb.open_uni().await {
                        Ok(mut u) => { if u.write_all(&[TUIC_V5_VER, CMD_HEARTBEAT]).await.is_ok() { let _ = u.finish(); } }
                        _ => break,
                    }
                }
            });

            let udp_sessions: Arc<DashMap<u16, (mpsc::Sender<Bytes>, Arc<()>)>> = Arc::new(DashMap::new());
            let (dc, ds) = (conn.clone(), udp_sessions.clone());
            if self.native_udp {
                tokio::spawn(async move {
                    while let Ok(d) = dc.read_datagram().await {
                        if d.len() >= 11 && d[0] == TUIC_V5_VER && d[1] == CMD_PACKET {
                            if let Some(e) = ds.get(&u16::from_be_bytes([d[2], d[3]])) { let _ = e.value().0.try_send(d); }
                        }
                    }
                    ds.clear();
                });
            } else {
                let sem = Arc::new(Semaphore::new(256));
                tokio::spawn(async move {
                    while let Ok(mut uni) = dc.accept_uni().await {
                        let Ok(permit) = sem.clone().try_acquire_owned() else { let _ = uni.stop(0u32.into()); continue; };
                        let sessions = ds.clone();
                        tokio::spawn(async move {
                            let _p = permit;
                            if let Ok(Ok(raw)) = tokio::time::timeout(Duration::from_secs(5), uni.read_to_end(66_048)).await {
                                if raw.len() >= 11 && raw[0] == TUIC_V5_VER && raw[1] == CMD_PACKET {
                                    if let Some(e) = sessions.get(&u16::from_be_bytes([raw[2], raw[3]])) { let _ = e.value().0.try_send(Bytes::from(raw)); }
                                }
                            }
                        });
                    }
                    ds.clear();
                });
            }
            Ok(Arc::new(TuicConnState { _endpoint: ep, conn, udp_sessions }))
        }).await
    }

    fn invalidate(&self, st: &Arc<TuicConnState>) { self.slot.invalidate(st, |c| c.conn.close(0u32.into(), b"evict")); }
}

#[async_trait]
impl OutboundHandler for TuicOutbound {
    fn name(&self) -> &str { &self.name }
    fn proto_type(&self) -> &str { "Tuic" }
    fn support_udp(&self) -> bool { self.udp }
    fn delay_history(&self) -> Option<&DelayHistory> { Some(&self.history) }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let mut hdr = BytesMut::with_capacity(64);
        hdr.put_slice(&[TUIC_V5_VER, CMD_CONNECT]);
        meta.target_addr().write_tuic(&mut hdr)?;
        let hdr_bytes = hdr.freeze();
        let mut last_err = None;
        for attempt in 0..2 {
            let st = self.get_connection().await?;
            match st.conn.open_bi().await {
                Ok((send, recv)) => return Ok(DialedTcp::simple(Box::new(TuicTcpStream { send, recv, pending_hdr: hdr_bytes, read_flush_timer: ReadFlushTimer::new() }), &self.name)),
                Err(e) => {
                    let dead = st.conn.close_reason().is_some();
                    if dead { self.invalidate(&st); }
                    last_err = Some(e.into());
                    if attempt == 0 && dead { continue; } else { break; }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("TUIC TCP dial failed")))
    }

    async fn dial_udp(&self, _: &Metadata) -> Result<DialedUdp> {
        if !self.udp { bail!("UDP disabled on TUIC outbound '{}'", self.name); }
        let mut st = self.get_connection().await?;
        if st.conn.close_reason().is_some() { self.invalidate(&st); st = self.get_connection().await?; }
        let assoc_id = (0..=u16::MAX)
            .map(|_| self.next_assoc_id.fetch_add(1, Ordering::Relaxed))
            .find(|id| !st.udp_sessions.contains_key(id))
            .ok_or_else(|| anyhow!("TUIC v5 UDP association ID space exhausted"))?;
        let (tx, rx) = mpsc::channel(256);
        let assoc_token = Arc::new(());
        st.udp_sessions.insert(assoc_id, (tx, assoc_token.clone()));
        Ok(DialedUdp::simple(Arc::new(TuicUdpRelay {
            conn: st.conn.clone(), assoc_id, assoc_token, native_datagram: self.native_udp,
            rx: Mutex::new(rx), sessions: st.udp_sessions.clone(),
            next_pkt_id: AtomicU16::new(1), reassembly: Mutex::new(UdpFragReassembler::default()),
        }), &self.name))
    }
}
