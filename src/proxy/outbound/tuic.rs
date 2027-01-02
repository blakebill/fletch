use super::{
    apply_quic_congestion, base_quic_transport, build_quic_client_config, dial_quic_connection,
    prelude::*,
};
use super::{
    parse_salamander_pw, quic_chunks, FragAssembler, OwnedQuicBiStream, QuicBiStream, QuicConn,
    QuicEndpointPool,
};
use dashmap::DashMap;
use futures_util::{stream::FuturesUnordered, FutureExt, StreamExt};
use {
    std::sync::atomic::{AtomicU16, Ordering},
    tokio::sync::{mpsc, Mutex},
    uuid::Uuid,
};
pub(crate) const TUIC_V5: u8 = 0x05;
pub(crate) const CMD_AUTH: u8 = 0x00;
pub(crate) const CMD_CONNECT: u8 = 0x01;
pub(crate) const CMD_PACKET: u8 = 0x02;
pub(crate) const CMD_DISSOCIATE: u8 = 0x03;
pub(crate) const CMD_HEARTBEAT: u8 = 0x04;
pub(crate) const TUIC_UNI_MAX_LEN: usize = 66_048;
pub(crate) const TUIC_UNI_MAX_INFLIGHT: usize = 256;

#[derive(Copy, Clone, Eq, PartialEq)]
enum ServerUniState {
    NeedMore,
    Complete,
    Invalid,
}

#[inline]
fn server_uni_state(buf: &[u8]) -> ServerUniState {
    if buf.is_empty() {
        return ServerUniState::NeedMore;
    }
    if buf[0] != TUIC_V5 {
        return ServerUniState::Invalid;
    }
    if buf.len() < 2 {
        return ServerUniState::NeedMore;
    }
    match buf[1] {
        CMD_AUTH => {
            if buf.len() >= 50 {
                ServerUniState::Complete
            } else {
                ServerUniState::NeedMore
            }
        }
        CMD_DISSOCIATE => {
            if buf.len() >= 4 {
                ServerUniState::Complete
            } else {
                ServerUniState::NeedMore
            }
        }
        CMD_HEARTBEAT => ServerUniState::Complete,
        CMD_PACKET => ServerUniState::NeedMore,
        _ => ServerUniState::Invalid,
    }
}

#[inline]
fn server_uni_eof_valid(buf: &[u8]) -> bool {
    if buf.len() < 2 || buf[0] != TUIC_V5 {
        return false;
    }
    match buf[1] {
        CMD_PACKET | CMD_HEARTBEAT => true,
        CMD_AUTH => buf.len() >= 50,
        CMD_DISSOCIATE => buf.len() >= 4,
        _ => false,
    }
}

pub(crate) enum UniFastRead {
    Complete(Bytes),
    Pending(BytesMut, quinn::RecvStream),
    Failed,
}

pub(crate) fn try_read_tuic_uni_fast(
    mut stream: quinn::RecvStream,
    max_len: usize,
    server_mode: bool,
) -> UniFastRead {
    let first = match stream.read_chunk(max_len + 1, true).now_or_never() {
        Some(Ok(Some(ch))) => ch,
        Some(Ok(None)) => {
            return if server_mode {
                UniFastRead::Failed
            } else {
                UniFastRead::Complete(Bytes::new())
            };
        }
        Some(Err(_)) => return UniFastRead::Failed,
        None => return UniFastRead::Pending(BytesMut::new(), stream),
    };
    if first.bytes.len() > max_len {
        let _ = stream.stop(0u32.into());
        return UniFastRead::Failed;
    }
    if server_mode {
        match server_uni_state(&first.bytes) {
            ServerUniState::Invalid => {
                let _ = stream.stop(0u32.into());
                return UniFastRead::Failed;
            }
            ServerUniState::Complete => return UniFastRead::Complete(first.bytes),
            ServerUniState::NeedMore => {}
        }
    }
    let rem = max_len - first.bytes.len();
    match stream.read_chunk(rem + 1, true).now_or_never() {
        Some(Ok(None)) => {
            if server_mode && !server_uni_eof_valid(&first.bytes) {
                return UniFastRead::Failed;
            }
            UniFastRead::Complete(first.bytes)
        }
        Some(Err(_)) => UniFastRead::Failed,
        None => {
            let mut buf = BytesMut::with_capacity(first.bytes.len());
            buf.extend_from_slice(&first.bytes);
            UniFastRead::Pending(buf, stream)
        }
        Some(Ok(Some(second))) => {
            let total = first.bytes.len() + second.bytes.len();
            if total > max_len {
                let _ = stream.stop(0u32.into());
                return UniFastRead::Failed;
            }
            let mut buf = BytesMut::with_capacity(total);
            buf.extend_from_slice(&first.bytes);
            buf.extend_from_slice(&second.bytes);
            loop {
                if server_mode {
                    match server_uni_state(&buf) {
                        ServerUniState::Invalid => {
                            let _ = stream.stop(0u32.into());
                            return UniFastRead::Failed;
                        }
                        ServerUniState::Complete => return UniFastRead::Complete(buf.freeze()),
                        ServerUniState::NeedMore => {}
                    }
                }
                let rem = max_len - buf.len();
                match stream.read_chunk(rem + 1, true).now_or_never() {
                    Some(Ok(None)) => {
                        if server_mode && !server_uni_eof_valid(&buf) {
                            return UniFastRead::Failed;
                        }
                        return UniFastRead::Complete(buf.freeze());
                    }
                    Some(Ok(Some(ch))) => {
                        if buf.len() + ch.bytes.len() > max_len {
                            let _ = stream.stop(0u32.into());
                            return UniFastRead::Failed;
                        }
                        buf.extend_from_slice(&ch.bytes);
                    }
                    Some(Err(_)) => return UniFastRead::Failed,
                    None => return UniFastRead::Pending(buf, stream),
                }
            }
        }
    }
}

pub(crate) async fn read_tuic_uni_slow(
    mut buf: BytesMut,
    mut stream: quinn::RecvStream,
    max_len: usize,
    server_mode: bool,
    timeout: Duration,
) -> Option<Bytes> {
    let res = tokio::time::timeout(timeout, async {
        loop {
            if server_mode {
                match server_uni_state(&buf) {
                    ServerUniState::Invalid => {
                        let _ = stream.stop(0u32.into());
                        return None;
                    }
                    ServerUniState::Complete => return Some(buf.split().freeze()),
                    ServerUniState::NeedMore => {}
                }
            }
            let rem = max_len.saturating_sub(buf.len());
            match stream.read_chunk(rem + 1, true).await {
                Ok(Some(ch)) => {
                    if buf.len() + ch.bytes.len() > max_len {
                        let _ = stream.stop(0u32.into());
                        return None;
                    }
                    buf.extend_from_slice(&ch.bytes);
                }
                Ok(None) => {
                    if server_mode && !server_uni_eof_valid(&buf) {
                        return None;
                    }
                    return Some(buf.split().freeze());
                }
                Err(_) => return None,
            }
        }
    })
    .await;
    match res {
        Ok(v) => v,
        Err(_) => {
            let _ = stream.stop(0u32.into());
            None
        }
    }
}
#[cfg_attr(not(feature = "server"), allow(dead_code))]
pub(crate) struct TuicUdpPacket<'a> {
    pub assoc_id: u16,
    pub pid: u16,
    pub ft: u8,
    pub fid: usize,
    pub addr: Option<TargetAddr>,
    pub payload: &'a [u8],
}
pub(crate) fn parse_tuic_udp_packet(raw: &[u8]) -> Option<TuicUdpPacket<'_>> {
    if raw.len() < 11 || raw[0] != TUIC_V5 || raw[1] != CMD_PACKET {
        return None;
    }
    let (assoc_id, pid, ft, fid, sz) = (
        be16(&raw[2..]),
        be16(&raw[4..]),
        raw[6],
        raw[7] as usize,
        be16(&raw[8..]) as usize,
    );
    let (addr, c) = TargetAddr::parse_tuic_slice(&raw[10..]).ok()?;
    let st = 10 + c;
    (st + sz <= raw.len()).then_some(TuicUdpPacket {
        assoc_id,
        pid,
        ft,
        fid,
        addr,
        payload: &raw[st..st + sz],
    })
}
fn build_tuic_udp_first_pkt<'a>(
    conn: &quinn::Connection,
    native: bool,
    assoc_id: u16,
    pid: u16,
    target: &TargetAddr,
    data: &'a [u8],
) -> Result<(BytesMut, u8, super::QuicChunks<'a>)> {
    let mut ab_buf = [0u8; 260];
    let ab_len = target.write_tuic_stack(&mut ab_buf)?;
    let ab = &ab_buf[..ab_len];
    let max_c = if native {
        conn.max_datagram_size()
            .unwrap_or(1200)
            .saturating_sub(10 + ab_len)
            .max(64)
    } else {
        data.len().min(u16::MAX as usize).max(1)
    };
    let (ft, mut chunks) = quic_chunks(data, max_c, "TUIC v5")?;
    let first = chunks.next().unwrap_or(&[]);
    let mut pkt = BytesMut::with_capacity(10 + ab_len + first.len());
    pkt.put_slice(&[TUIC_V5, CMD_PACKET]);
    pkt.put_u16(assoc_id);
    pkt.put_u16(pid);
    pkt.put_u8(ft);
    pkt.put_u8(0);
    pkt.put_u16(first.len() as u16);
    pkt.put_slice(ab);
    pkt.put_slice(first);
    Ok((pkt, ft, chunks))
}
pub(crate) async fn send_tuic_udp_packet(
    conn: &quinn::Connection,
    native: bool,
    assoc_id: u16,
    pid: u16,
    target: &TargetAddr,
    data: &[u8],
) -> Result<()> {
    let (first_pkt, ft, chunks) =
        build_tuic_udp_first_pkt(conn, native, assoc_id, pid, target, data)?;
    if native {
        conn.send_datagram(first_pkt.freeze())
            .map_err(|e| anyhow!("TUIC dgram: {e}"))?;
    } else {
        let mut u = conn.open_uni().await?;
        u.write_all(&first_pkt).await?;
        u.finish()?;
    }
    for (fid, ch) in (1u8..).zip(chunks) {
        let mut pkt = BytesMut::with_capacity(11 + ch.len());
        pkt.put_slice(&[TUIC_V5, CMD_PACKET]);
        pkt.put_u16(assoc_id);
        pkt.put_u16(pid);
        pkt.put_u8(ft);
        pkt.put_u8(fid);
        pkt.put_u16(ch.len() as u16);
        pkt.put_u8(0xff);
        pkt.put_slice(ch);
        if native {
            conn.send_datagram(pkt.freeze())
                .map_err(|e| anyhow!("TUIC dgram: {e}"))?;
        } else {
            let mut u = conn.open_uni().await?;
            u.write_all(&pkt).await?;
            u.finish()?;
        }
    }
    Ok(())
}
type AssocMap = Arc<DashMap<u16, (mpsc::Sender<Bytes>, Arc<()>)>>;
fn dispatch_tuic_udp(ds: &AssocMap, d: Bytes) {
    if d.len() >= 11 && d[0] == TUIC_V5 && d[1] == CMD_PACKET {
        if let Some(e) = ds.get(&be16(&d[2..])) {
            let _ = e.value().0.try_send(d);
        }
    }
}
struct TuicUdpRelay {
    conn: Arc<QuicConn<AssocMap>>,
    assoc_id: u16,
    token: Arc<()>,
    native: bool,
    rx: Mutex<mpsc::Receiver<Bytes>>,
    sessions: AssocMap,
    next_pid: AtomicU16,
    reasm: Mutex<FragAssembler>,
}
impl Drop for TuicUdpRelay {
    fn drop(&mut self) {
        self.sessions
            .remove_if(&self.assoc_id, |_, (_, tok)| Arc::ptr_eq(tok, &self.token));
        if self.conn.conn.close_reason().is_none() {
            if let Ok(h) = tokio::runtime::Handle::try_current() {
                let (conn, b) = (self.conn.conn.clone(), self.assoc_id.to_be_bytes());
                h.spawn(async move {
                    if let Ok(mut u) = conn.open_uni().await {
                        let _ = u.write_all(&[TUIC_V5, CMD_DISSOCIATE, b[0], b[1]]).await;
                        let _ = u.finish();
                    }
                });
            }
        }
    }
}
#[async_trait]
impl PacketRelay for TuicUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        if !self.native && data.len() > u16::MAX as usize {
            bail!("TUIC v5 stream UDP > 65535B");
        }
        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        send_tuic_udp_packet(
            &self.conn.conn,
            self.native,
            self.assoc_id,
            pid,
            target,
            data,
        )
        .await?;
        Ok(data.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut rx = self.rx.lock().await;
        loop {
            let Some(raw) = rx.recv().await else {
                bail!("TUIC UDP assoc {} closed", self.assoc_id)
            };
            let Some(p) = parse_tuic_udp_packet(&raw) else {
                continue;
            };
            if p.ft <= 1 {
                let Some(addr) = p.addr else { continue };
                return Ok((copy_out(p.payload, buf), addr));
            }
            if let Some((full, Some(addr))) = self
                .reasm
                .lock()
                .await
                .insert(p.pid, p.fid, p.ft, p.addr, p.payload)
            {
                return Ok((copy_out(&full, buf), addr));
            }
        }
    }
}
pub struct TuicOutbound {
    core: OutboundCore,
    uuid: [u8; 16],
    pw: String,
    sni: String,
    client_cfg: quinn::ClientConfig,
    sal_pw: Option<Vec<u8>>,
    native_udp: bool,
    dns: Arc<DnsResolver>,
    pool: QuicEndpointPool<AssocMap>,
    next_assoc: AtomicU16,
}
impl TuicOutbound {
    pub(crate) fn validate_config(
        cfg: &ProxyConfig,
    ) -> Result<([u8; 16], String, quinn::ClientConfig, bool)> {
        crate::init_crypto_provider();
        let u = cfg.uuid.as_deref().unwrap_or("");
        let parsed =
            Uuid::parse_str(u.trim()).map_err(|e| anyhow!("invalid TUIC UUID '{u}': {e}"))?;
        let (sni, alpn) = (
            cfg.effective_sni(),
            cfg.alpn
                .clone()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| vec!["h3".into()]),
        );
        let native_udp = !cfg
            .udp_relay_mode
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("quic"));
        let mut tr = base_quic_transport(512);
        apply_quic_congestion(&mut tr, cfg.congestion_controller.as_deref());
        let client_cfg =
            build_quic_client_config(&sni, &alpn, cfg.skip_cert_verify.unwrap_or(false), tr)?;
        Ok((*parsed.as_bytes(), sni, client_cfg, native_udp))
    }
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Result<Arc<Self>> {
        let (uuid, sni, client_cfg, native_udp) = Self::validate_config(cfg)?;
        let egress = dns.egress().clone();
        Ok(Arc::new(Self {
            core: OutboundCore::from_config(cfg, true),
            uuid,
            pw: cfg.password.clone().unwrap_or_default(),
            sni,
            client_cfg,
            sal_pw: parse_salamander_pw(cfg),
            native_udp,
            dns,
            pool: QuicEndpointPool::new_with_egress(egress),
            next_assoc: AtomicU16::new(1),
        }))
    }
    async fn dial_conn(&self) -> Result<QuicConn<AssocMap>> {
        let (ep, conn) = dial_quic_connection(
            &self.dns,
            &self.core,
            &self.sni,
            self.client_cfg.clone(),
            self.sal_pw.as_deref(),
            "TUIC v5",
        )
        .await?;
        let (mut tok, mut pkt) = ([0u8; 32], [0u8; 50]);
        conn.export_keying_material(&mut tok, &self.uuid, self.pw.as_bytes())
            .map_err(|_| anyhow!("TUIC EKM failed"))?;
        pkt[0] = TUIC_V5;
        pkt[1] = CMD_AUTH;
        pkt[2..18].copy_from_slice(&self.uuid);
        pkt[18..50].copy_from_slice(&tok);
        let mut au = conn.open_uni().await?;
        au.write_all(&pkt).await?;
        au.finish()?;
        let hb = conn.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = hb.closed() => break,
                    _ = tokio::time::sleep(secs(15)) => {}
                }
                if hb.close_reason().is_some() {
                    break;
                }
                let Ok(mut u) = hb.open_uni().await else {
                    break;
                };
                if u.write_all(&[TUIC_V5, CMD_HEARTBEAT]).await.is_ok() {
                    let _ = u.finish();
                }
            }
        });
        let sessions: AssocMap = Arc::new(DashMap::new());
        let (dc, ds) = (conn.clone(), sessions.clone());
        if self.native_udp {
            tokio::spawn(async move {
                while let Ok(d) = dc.read_datagram().await {
                    dispatch_tuic_udp(&ds, d);
                }
                ds.clear();
            });
        } else {
            tokio::spawn(async move {
                let mut pending = FuturesUnordered::new();
                loop {
                    tokio::select! {
                        biased;
                        Some(res) = pending.next(), if !pending.is_empty() => {
                            if let Some(pkt) = res {
                                dispatch_tuic_udp(&ds, pkt);
                            }
                        }
                        r = dc.accept_uni() => match r {
                            Ok(u) => {
                                match try_read_tuic_uni_fast(u, TUIC_UNI_MAX_LEN, false) {
                                    UniFastRead::Complete(pkt) => dispatch_tuic_udp(&ds, pkt),
                                    UniFastRead::Pending(buf, mut stream) => {
                                        if pending.len() >= TUIC_UNI_MAX_INFLIGHT {
                                            let _ = stream.stop(0u32.into());
                                        } else {
                                            pending.push(read_tuic_uni_slow(
                                                buf,
                                                stream,
                                                TUIC_UNI_MAX_LEN,
                                                false,
                                                secs(5),
                                            ));
                                        }
                                    }
                                    UniFastRead::Failed => {}
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
                ds.clear();
            });
        }
        Ok(QuicConn {
            _ep: ep,
            conn,
            extra: sessions,
        })
    }
}
#[async_trait]
impl OutboundHandler for TuicOutbound {
    impl_outbound_core!(core, "Tuic");
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let mut hdr = BytesMut::with_capacity(64);
        hdr.put_slice(&[TUIC_V5, CMD_CONNECT]);
        meta.target_addr().write_tuic(&mut hdr)?;
        let bi = self
            .pool
            .retry_conn(
                || self.dial_conn(),
                |st| async move {
                    let (send, recv) = st.conn.open_bi().await?;
                    Ok(OwnedQuicBiStream::new(QuicBiStream { send, recv }, st))
                },
            )
            .await?;
        Ok(self.core.lazy_tcp(Box::new(LazyHeaderStream::new(
            bi,
            hdr,
            RespHeaderMode::None,
        ))))
    }
    async fn dial_udp(&self, _: &Metadata) -> Result<DialedUdp> {
        self.core.require_udp("TUIC")?;
        let st = self.pool.get_live(|| self.dial_conn()).await?;
        let assoc_id = (0..=u16::MAX)
            .map(|_| self.next_assoc.fetch_add(1, Ordering::Relaxed))
            .find(|id| !st.extra.contains_key(id))
            .ok_or_else(|| anyhow!("TUIC UDP assoc IDs exhausted"))?;
        let ((tx, rx), token) = (mpsc::channel(256), Arc::new(()));
        st.extra.insert(assoc_id, (tx, token.clone()));
        let r = TuicUdpRelay {
            sessions: st.extra.clone(),
            conn: st,
            assoc_id,
            token,
            native: self.native_udp,
            rx: Mutex::new(rx),
            next_pid: AtomicU16::new(1),
            reasm: Mutex::new(FragAssembler::default()),
        };
        Ok(DialedUdp::simple(Arc::new(r), &self.core.name))
    }
}
