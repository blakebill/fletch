use crate::common::{Metadata, TargetAddr};
use crate::config::ProxyConfig;
use crate::dns::{create_std_udp_socket_for_ip, DnsResolver};
use crate::proxy::outbound::hysteria2::SalamanderUdpSocket;
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
use crate::transport::tls::{build_rustls_client_config, TlsOptions};
use anyhow::{anyhow, bail, Result};
use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{Endpoint, EndpointConfig, RecvStream, SendStream, TransportConfig};
use quinn_proto::congestion::{
    Bbr, BbrConfig, Controller, ControllerFactory, ControllerMetrics, CubicConfig, NewRenoConfig,
};
use quinn_proto::RttEstimator;
use std::any::Any;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Mutex};
use uuid::Uuid;

const TUIC_V5_VER: u8 = 0x05;
const CMD_AUTHENTICATE: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_PACKET: u8 = 0x02;
const CMD_DISSOCIATE: u8 = 0x03;

/// BBR wrapper that preserves full `quinn_proto::congestion::Bbr` dynamics on WAN links while
/// enforcing a multiplex-safe congestion window floor so 16+ concurrent short QUIC streams never
/// stall behind `4 * MTU` during `ProbeRtt` or sub-millisecond loopback `min_rtt` truncation.
struct TuicBbrFactory {
    inner: Arc<BbrConfig>,
}

impl TuicBbrFactory {
    fn new() -> Self {
        let mut cfg = BbrConfig::default();
        cfg.initial_window(256 * 1024);
        Self {
            inner: Arc::new(cfg),
        }
    }
}

#[derive(Clone)]
struct TuicBbrController {
    inner: Bbr,
    min_floor: u64,
}

impl Controller for TuicBbrController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.inner.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.inner.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.inner
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.inner
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        let mtu = new_mtu.max(1200);
        self.min_floor = 64 * (mtu as u64);
        self.inner.on_mtu_update(mtu);
    }

    fn window(&self) -> u64 {
        self.inner.window().max(self.min_floor)
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = self.inner.metrics();
        m.congestion_window = m.congestion_window.max(self.min_floor);
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.inner.initial_window().max(self.min_floor)
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

impl ControllerFactory for TuicBbrFactory {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let mtu = current_mtu.max(1200);
        Box::new(TuicBbrController {
            inner: Bbr::new(self.inner.clone(), mtu),
            min_floor: 64 * (mtu as u64),
        })
    }
}

/// Lazy header-coalescing TUIC v5 TCP stream: combines `CMD_CONNECT + target_addr` with the
/// client's first `poll_write` payload into a single QUIC `STREAM` frame via cancel-safe
/// `SendStream::write_chunks`, while still supporting server-speaks-first protocols via a 5ms timer.
struct TuicTcpStream {
    send: SendStream,
    recv: RecvStream,
    pending_hdr: Bytes,
    read_flush_timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl TuicTcpStream {
    fn new(send: SendStream, recv: RecvStream, pending_hdr: Bytes) -> Self {
        Self {
            send,
            recv,
            pending_hdr,
            read_flush_timer: None,
        }
    }

    fn flush_pending_hdr(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending_hdr.is_empty() {
            let mut chunks = [self.pending_hdr.clone()];
            let res = {
                let mut fut = std::pin::pin!(self.send.write_chunks(&mut chunks));
                fut.as_mut().poll(cx)
            };
            match res {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        e.to_string(),
                    )));
                }
                Poll::Ready(Ok(_)) => {
                    self.pending_hdr = chunks[0].clone();
                }
            }
        }
        self.read_flush_timer = None;
        Poll::Ready(Ok(()))
    }
}

impl Drop for TuicTcpStream {
    fn drop(&mut self) {
        let _ = self.recv.stop(0u32.into());
    }
}

impl AsyncRead for TuicTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.pending_hdr.is_empty() {
            let timer = self
                .read_flush_timer
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(5))));
            if timer.as_mut().poll(cx).is_ready() {
                let _ = self.flush_pending_hdr(cx);
            }
        }
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for TuicTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.pending_hdr.is_empty() {
            return Pin::new(&mut self.send)
                .poll_write(cx, buf)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(32768);
        let hdr_len = self.pending_hdr.len();
        let mut chunks = [
            self.pending_hdr.clone(),
            Bytes::copy_from_slice(&buf[..take]),
        ];
        let res = {
            let mut fut = std::pin::pin!(self.send.write_chunks(&mut chunks));
            fut.as_mut().poll(cx)
        };
        match res {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e.to_string())))
            }
            Poll::Ready(Ok(written)) => {
                self.pending_hdr = chunks[0].clone();
                self.read_flush_timer = None;
                let payload_written = written.bytes.saturating_sub(hdr_len);
                if payload_written > 0 {
                    return Poll::Ready(Ok(payload_written));
                }
                if self.pending_hdr.is_empty() {
                    return Pin::new(&mut self.send)
                        .poll_write(cx, buf)
                        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()));
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.pending_hdr.is_empty() {
            match self.flush_pending_hdr(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.pending_hdr.is_empty() {
            match self.flush_pending_hdr(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

struct TuicUdpRelay {
    conn: quinn::Connection,
    assoc_id: u16,
    native_datagram: bool,
    rx: Mutex<mpsc::Receiver<Bytes>>,
    sessions: Arc<DashMap<u16, mpsc::Sender<Bytes>>>,
    next_pkt_id: AtomicU16,
    reassembly: Mutex<HashMap<u16, (u8, Vec<Option<Vec<u8>>>, Option<TargetAddr>)>>,
}

impl Drop for TuicUdpRelay {
    fn drop(&mut self) {
        self.sessions.remove(&self.assoc_id);
        let conn = self.conn.clone();
        let assoc_id = self.assoc_id;
        tokio::spawn(async move {
            if let Ok(mut uni) = conn.open_uni().await {
                let mut pkt = [0u8; 4];
                pkt[0] = TUIC_V5_VER;
                pkt[1] = CMD_DISSOCIATE;
                pkt[2..4].copy_from_slice(&assoc_id.to_be_bytes());
                let _ = uni.write_all(&pkt).await;
                let _ = uni.finish();
            }
        });
    }
}

#[async_trait]
impl PacketRelay for TuicUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let pkt_id = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
        let mut addr_buf = BytesMut::with_capacity(64);
        target.write_tuic(&mut addr_buf)?;

        let max_chunk = if self.native_datagram {
            self.conn
                .max_datagram_size()
                .unwrap_or(1200)
                .saturating_sub(10 + addr_buf.len())
                .max(64)
        } else {
            data.len().max(1)
        };

        let chunks: Vec<&[u8]> = if data.is_empty() {
            vec![&[]]
        } else {
            data.chunks(max_chunk).collect()
        };
        let frag_total = chunks.len().min(255) as u8;

        for (frag_id, chunk) in chunks.into_iter().take(255).enumerate() {
            let mut pkt = BytesMut::with_capacity(10 + addr_buf.len() + chunk.len());
            pkt.put_u8(TUIC_V5_VER);
            pkt.put_u8(CMD_PACKET);
            pkt.put_u16(self.assoc_id);
            pkt.put_u16(pkt_id);
            pkt.put_u8(frag_total);
            pkt.put_u8(frag_id as u8);
            pkt.put_u16(chunk.len() as u16);
            if frag_id == 0 {
                pkt.put_slice(&addr_buf);
            } else {
                pkt.put_u8(0xff); // AddressTypeNone for continuation fragments
            }
            pkt.put_slice(chunk);

            if self.native_datagram {
                self.conn
                    .send_datagram(pkt.freeze())
                    .map_err(|e| anyhow!("TUIC v5 send_datagram failed: {e}"))?;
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
            let Some(raw) = rx.recv().await else {
                bail!("TUIC v5 UDP association {} closed", self.assoc_id);
            };
            if raw.len() < 11 || raw[0] != TUIC_V5_VER || raw[1] != CMD_PACKET {
                continue;
            }
            let pkt_id = u16::from_be_bytes([raw[4], raw[5]]);
            let frag_total = raw[6];
            let frag_id = raw[7] as usize;
            let size = u16::from_be_bytes([raw[8], raw[9]]) as usize;
            let Ok((maybe_addr, addr_consumed)) = TargetAddr::parse_tuic_slice(&raw[10..]) else {
                continue;
            };
            let payload_start = 10 + addr_consumed;
            if payload_start + size > raw.len() {
                continue;
            }
            let payload = &raw[payload_start..payload_start + size];

            if frag_total <= 1 {
                let Some(addr) = maybe_addr else {
                    continue;
                };
                let n = payload.len().min(buf.len());
                buf[..n].copy_from_slice(&payload[..n]);
                return Ok((n, addr));
            }

            let mut map = self.reassembly.lock().await;
            if map.len() >= 64 && !map.contains_key(&pkt_id) {
                map.clear();
            }
            let entry = map
                .entry(pkt_id)
                .or_insert_with(|| (frag_total, vec![None; frag_total as usize], None));
            if let Some(a) = maybe_addr {
                entry.2 = Some(a);
            }
            if frag_id < entry.1.len() {
                entry.1[frag_id] = Some(payload.to_vec());
            }
            if entry.1.iter().all(Option::is_some) {
                let (_, frags, saved_addr) = map.remove(&pkt_id).unwrap();
                let Some(addr) = saved_addr else {
                    continue;
                };
                let mut full = Vec::new();
                for f in frags.into_iter().flatten() {
                    full.extend_from_slice(&f);
                }
                let n = full.len().min(buf.len());
                buf[..n].copy_from_slice(&full[..n]);
                return Ok((n, addr));
            }
        }
    }
}

struct TuicConnState {
    _endpoint: Endpoint,
    conn: quinn::Connection,
    udp_sessions: Arc<DashMap<u16, mpsc::Sender<Bytes>>>,
}

pub struct TuicOutbound {
    name: String,
    server: String,
    port: u16,
    uuid: [u8; 16],
    password: String,
    sni: String,
    alpn: Vec<String>,
    skip_cert_verify: bool,
    obfs_salamander_pw: Option<Vec<u8>>,
    congestion: String,
    native_udp: bool,
    dns: Arc<DnsResolver>,
    conn: ArcSwapOption<TuicConnState>,
    connect_lock: Mutex<()>,
    next_assoc_id: AtomicU16,
    history: DelayHistory,
}

impl TuicOutbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Result<Arc<Self>> {
        let uuid_str = cfg.uuid.as_deref().unwrap_or("");
        let parsed = Uuid::parse_str(uuid_str.trim())
            .map_err(|e| anyhow!("invalid TUIC UUID '{}': {e}", uuid_str))?;
        let alpn = cfg
            .alpn
            .clone()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec!["h3".to_string()]);
        let native_udp = !cfg
            .udp_relay_mode
            .as_deref()
            .map(|s| s.eq_ignore_ascii_case("quic"))
            .unwrap_or(false);
        let obfs_salamander_pw = if cfg
            .obfs
            .as_deref()
            .map(|s| s.eq_ignore_ascii_case("salamander"))
            .unwrap_or(false)
        {
            cfg.obfs_password
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|s| s.as_bytes().to_vec())
        } else {
            None
        };
        Ok(Arc::new(Self {
            name: cfg.name.clone(),
            server: cfg.server.clone(),
            port: cfg.port,
            uuid: *parsed.as_bytes(),
            password: cfg.password.clone().unwrap_or_default(),
            sni: cfg.effective_sni(),
            alpn,
            skip_cert_verify: cfg.skip_cert_verify.unwrap_or(false),
            obfs_salamander_pw,
            congestion: cfg
                .congestion_controller
                .clone()
                .unwrap_or_else(|| "bbr".to_string()),
            native_udp,
            dns,
            conn: ArcSwapOption::empty(),
            connect_lock: Mutex::new(()),
            next_assoc_id: AtomicU16::new(1),
            history: DelayHistory::default(),
        }))
    }

    async fn get_connection(&self) -> Result<Arc<TuicConnState>> {
        // Lock-free hot path: zero async mutex contention across concurrent dial_tcp/dial_udp calls
        if let Some(st) = self.conn.load_full() {
            if st.conn.close_reason().is_none() {
                return Ok(st);
            }
        }

        let _guard = self.connect_lock.lock().await;
        if let Some(st) = self.conn.load_full() {
            if st.conn.close_reason().is_none() {
                return Ok(st);
            }
        }

        let ips = self.dns.resolve_proxy_server(&self.server).await?;
        let ip = *ips
            .first()
            .ok_or_else(|| anyhow!("no IP for TUIC server {}", self.server))?;
        let remote = SocketAddr::new(ip, self.port);

        let tls_cfg = build_rustls_client_config(&TlsOptions {
            sni: self.sni.clone(),
            alpn: self.alpn.clone(),
            skip_cert_verify: self.skip_cert_verify,
        });
        let quic_crypto = QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| anyhow!("TUIC QUIC TLS config error: {e}"))?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

        let mut transport = TransportConfig::default();
        transport.max_idle_timeout(Some(Duration::from_secs(30).try_into()?));
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        transport.max_concurrent_bidi_streams(512u32.into());
        transport.max_concurrent_uni_streams(512u32.into());
        transport.stream_receive_window((8u32 * 1024 * 1024).into());
        transport.receive_window((32u32 * 1024 * 1024).into());
        transport.send_window(32 * 1024 * 1024);
        transport.initial_rtt(Duration::from_millis(20));
        transport.send_fairness(false);
        transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        match self.congestion.trim().to_ascii_lowercase().as_str() {
            "cubic" => {
                transport.congestion_controller_factory(Arc::new(CubicConfig::default()));
            }
            "new_reno" | "newreno" => {
                transport.congestion_controller_factory(Arc::new(NewRenoConfig::default()));
            }
            _ => {
                transport.congestion_controller_factory(Arc::new(TuicBbrFactory::new()));
            }
        }
        client_cfg.transport_config(Arc::new(transport));

        let std_udp = create_std_udp_socket_for_ip(remote.is_ipv6(), remote.ip().is_loopback())?;
        let sock_ref = socket2::SockRef::from(&std_udp);
        let _ = sock_ref.set_recv_buffer_size(4 * 1024 * 1024);
        let _ = sock_ref.set_send_buffer_size(4 * 1024 * 1024);
        let runtime = quinn::default_runtime().ok_or_else(|| anyhow!("no quinn runtime"))?;
        let endpoint = if let Some(ref pw) = self.obfs_salamander_pw {
            let base_sock = runtime.wrap_udp_socket(std_udp)?;
            let obf_sock = Arc::new(SalamanderUdpSocket::new(base_sock, pw.clone()));
            Endpoint::new_with_abstract_socket(EndpointConfig::default(), None, obf_sock, runtime)?
        } else {
            Endpoint::new(EndpointConfig::default(), None, std_udp, runtime)?
        };

        let conn = tokio::time::timeout(
            Duration::from_secs(10),
            endpoint.connect_with(client_cfg, remote, &self.sni)?,
        )
        .await
        .map_err(|_| anyhow!("TUIC v5 QUIC connect timeout"))??;

        // Export 32-byte TUIC v5 auth token from TLS exporter
        let mut token = [0u8; 32];
        conn.export_keying_material(&mut token, &self.uuid, self.password.as_bytes())
            .map_err(|_| anyhow!("TUIC v5 TLS export_keying_material failed"))?;

        let mut auth_uni = conn.open_uni().await?;
        let mut auth_pkt = [0u8; 2 + 16 + 32];
        auth_pkt[0] = TUIC_V5_VER;
        auth_pkt[1] = CMD_AUTHENTICATE;
        auth_pkt[2..18].copy_from_slice(&self.uuid);
        auth_pkt[18..50].copy_from_slice(&token);
        auth_uni.write_all(&auth_pkt).await?;
        auth_uni.finish()?;

        let udp_sessions: Arc<DashMap<u16, mpsc::Sender<Bytes>>> = Arc::new(DashMap::new());
        if self.native_udp {
            let demux_conn = conn.clone();
            let demux_sessions = udp_sessions.clone();
            tokio::spawn(async move {
                loop {
                    match demux_conn.read_datagram().await {
                        Ok(dgram) => {
                            if dgram.len() < 11 || dgram[0] != TUIC_V5_VER || dgram[1] != CMD_PACKET {
                                continue;
                            }
                            let assoc_id = u16::from_be_bytes([dgram[2], dgram[3]]);
                            if let Some(tx) = demux_sessions.get(&assoc_id) {
                                let _ = tx.try_send(dgram);
                            }
                        }
                        Err(_) => break,
                    }
                }
                demux_sessions.clear();
            });
        } else {
            let demux_conn = conn.clone();
            let demux_sessions = udp_sessions.clone();
            tokio::spawn(async move {
                loop {
                    match demux_conn.accept_uni().await {
                        Ok(mut uni) => {
                            let sessions = demux_sessions.clone();
                            tokio::spawn(async move {
                                if let Ok(raw) = uni.read_to_end(65535).await {
                                    if raw.len() >= 11 && raw[0] == TUIC_V5_VER && raw[1] == CMD_PACKET {
                                        let assoc_id = u16::from_be_bytes([raw[2], raw[3]]);
                                        if let Some(tx) = sessions.get(&assoc_id) {
                                            let _ = tx.try_send(Bytes::from(raw));
                                        }
                                    }
                                }
                            });
                        }
                        Err(_) => break,
                    }
                }
                demux_sessions.clear();
            });
        }

        let st = Arc::new(TuicConnState {
            _endpoint: endpoint,
            conn,
            udp_sessions,
        });
        self.conn.store(Some(st.clone()));
        Ok(st)
    }

    fn invalidate_connection(&self, failed: &Arc<TuicConnState>) {
        let cur = self.conn.load();
        if cur
            .as_ref()
            .map(|c| Arc::ptr_eq(c, failed))
            .unwrap_or(false)
        {
            self.conn.compare_and_swap(&cur, None);
        }
        failed.conn.close(0u32.into(), b"evict");
    }
}

#[async_trait]
impl OutboundHandler for TuicOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_type(&self) -> &str {
        "Tuic"
    }

    fn support_udp(&self) -> bool {
        true
    }

    fn delay_history(&self) -> Option<&DelayHistory> {
        Some(&self.history)
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let mut hdr = BytesMut::with_capacity(64);
        hdr.put_u8(TUIC_V5_VER);
        hdr.put_u8(CMD_CONNECT);
        meta.target_addr().write_tuic(&mut hdr)?;
        let hdr_bytes = hdr.freeze();

        let mut last_err: Option<anyhow::Error> = None;
        for attempt in 0..2 {
            let st = self.get_connection().await?;
            let (send, recv) = match st.conn.open_bi().await {
                Ok(pair) => pair,
                Err(e) => {
                    self.invalidate_connection(&st);
                    last_err = Some(e.into());
                    if attempt == 0 {
                        continue;
                    }
                    break;
                }
            };
            return Ok(DialedTcp::simple(
                Box::new(TuicTcpStream::new(send, recv, hdr_bytes)),
                &self.name,
            ));
        }
        Err(last_err.unwrap_or_else(|| anyhow!("TUIC TCP dial failed")))
    }

    async fn dial_udp(&self, _meta: &Metadata) -> Result<DialedUdp> {
        let mut st = self.get_connection().await?;
        if st.conn.close_reason().is_some() {
            self.invalidate_connection(&st);
            st = self.get_connection().await?;
        }
        let assoc_id = self.next_assoc_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel::<Bytes>(256);
        st.udp_sessions.insert(assoc_id, tx);
        Ok(DialedUdp::simple(
            Arc::new(TuicUdpRelay {
                conn: st.conn.clone(),
                assoc_id,
                native_datagram: self.native_udp,
                rx: Mutex::new(rx),
                sessions: st.udp_sessions.clone(),
                next_pkt_id: AtomicU16::new(1),
                reassembly: Mutex::new(HashMap::new()),
            }),
            &self.name,
        ))
    }
}
