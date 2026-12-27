use super::{
    base_quic_transport, build_quic_client_config, dial_quic_connection, open_h3_ctrl_uni,
    parse_salamander_pw, prelude::*,
};
use super::{quic_chunks, FragAssembler, OwnedQuicBiStream, QuicConn, QuicEndpointPool};
pub use super::{QuicBiStream, SalamanderUdpSocket};
use crate::transport::h2::{decode_h3_headers, encode_h3_headers_frame, read_h3_headers_raw};
pub use crate::transport::h2::{read_quic_varint_async, read_quic_varint_slice, write_quic_varint};
use std::{
    any::Any,
    sync::atomic::{AtomicU16, AtomicU32, Ordering},
    time::Instant,
};
use {
    dashmap::DashMap,
    rand::Rng,
    tokio::sync::{mpsc, Mutex},
};
use {
    quinn::SendStream,
    quinn_proto::{congestion::*, RttEstimator},
};
type Hy2Extra = (
    Option<SendStream>,
    Arc<DashMap<u32, mpsc::Sender<Bytes>>>,
    bool,
);
#[derive(Debug, Clone)]
pub struct BrutalConfig {
    pub bytes_per_sec: u64,
}
#[derive(Debug, Clone)]
struct BrutalController {
    bps: u64,
    mtu: u16,
    window: u64,
    ack_rate: f64,
}
impl Controller for BrutalController {
    fn on_ack(&mut self, _: Instant, _: Instant, _: u64, _: bool, rtt: &RttEstimator) {
        self.ack_rate = (self.ack_rate * 0.95 + 0.05).min(1.0);
        let w = (self.bps as f64) * rtt.get().as_secs_f64().clamp(0.01, 2.0) * 2.0
            / self.ack_rate.clamp(0.2, 1.0);
        self.window = (w as u64).max(16 * self.mtu as u64);
    }
    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: u64) {
        self.ack_rate = (self.ack_rate * 0.92).max(0.2);
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu.max(1200);
    }
    fn window(&self) -> u64 {
        self.window
    }
    fn initial_window(&self) -> u64 {
        self.window
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}
impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, _: Instant, mtu: u16) -> Box<dyn Controller> {
        let (m, bps) = (mtu.max(1200), self.bytes_per_sec);
        Box::new(BrutalController {
            bps,
            mtu: m,
            window: (bps / 5).max(32 * m as u64),
            ack_rate: 1.0,
        })
    }
}
pub(crate) fn make_hy2_padding() -> String {
    const AL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..rng.gen_range(32usize..=96))
        .map(|_| AL[rng.gen_range(0..AL.len())] as char)
        .collect()
}
pub(crate) fn build_hy2_transport(up_bps: u64, down_bps: u64) -> quinn::TransportConfig {
    let mut tr = base_quic_transport(128);
    if down_bps > 0 {
        let sw = (down_bps / 2).clamp(2 << 20, 64 << 20) as u32;
        tr.stream_receive_window(sw.into());
        tr.receive_window(sw.saturating_mul(2).min(64 << 20).into());
    }
    if up_bps > 0 {
        tr.send_window(up_bps.clamp(8 << 20, 64 << 20));
        tr.congestion_controller_factory(Arc::new(BrutalConfig {
            bytes_per_sec: up_bps,
        }));
    }
    tr
}
pub(crate) async fn skip_hy2_padding(recv: &mut quinn::RecvStream) -> Result<()> {
    let mut rem = read_quic_varint_async(recv).await? as usize;
    if rem > 65536 {
        bail!("Hy2 pad > 64KiB");
    }
    let mut sc = [0u8; 1024];
    while rem > 0 {
        let t = rem.min(1024);
        recv.read_exact(&mut sc[..t]).await?;
        rem -= t;
    }
    Ok(())
}
fn fmt_target_host_port<'a>(
    target: &TargetAddr,
    stack: &'a mut [u8; 64],
    heap: &'a mut String,
) -> &'a [u8] {
    use std::io::Write;
    let mut cur = &mut stack[..];
    let ok = match target {
        TargetAddr::Ip(sa) => write!(cur, "{sa}").is_ok(),
        TargetAddr::Domain(h, p) => write!(cur, "{h}:{p}").is_ok(),
    };
    if ok {
        let len = 64 - cur.len();
        &stack[..len]
    } else {
        *heap = target.host_port_string();
        heap.as_bytes()
    }
}
#[cfg_attr(not(feature = "server"), allow(dead_code))]
pub(crate) struct Hy2UdpPacket<'a> {
    pub sid: u32,
    pub pid: u16,
    pub fid: usize,
    pub fc: u8,
    pub addr: TargetAddr,
    pub payload: &'a [u8],
}
pub(crate) fn parse_hy2_udp_packet(raw: &[u8]) -> Option<Hy2UdpPacket<'_>> {
    if raw.len() < 9 {
        return None;
    }
    let (sid, pid, fid, fc) = (
        u32::from_be_bytes(arr(&raw[..4])),
        be16(&raw[4..]),
        raw[6] as usize,
        raw[7],
    );
    let (al, vl) = read_quic_varint_slice(&raw[8..])?;
    let off = 8 + vl;
    let end = usize::try_from(al)
        .ok()
        .and_then(|a| off.checked_add(a))
        .filter(|&e| e <= raw.len())?;
    let s = std::str::from_utf8(&raw[off..end]).ok()?;
    let addr = TargetAddr::parse_host_port(s).ok()?;
    Some(Hy2UdpPacket {
        sid,
        pid,
        fid,
        fc,
        addr,
        payload: &raw[end..],
    })
}
pub(crate) fn send_hy2_udp_packet(
    conn: &quinn::Connection,
    sid: u32,
    pid: u16,
    target: &TargetAddr,
    data: &[u8],
) -> Result<()> {
    let (mut stack, mut heap) = ([0u8; 64], String::new());
    let ab = fmt_target_host_port(target, &mut stack, &mut heap);
    let ov = 12 + ab.len();
    let max_p = conn
        .max_datagram_size()
        .unwrap_or(1200)
        .max(256)
        .saturating_sub(ov)
        .max(64);
    let chs = quic_chunks(data, max_p, "Hy2")?;
    let fc = chs.len() as u8;
    for (i, ch) in chs.into_iter().enumerate() {
        let mut pkt = BytesMut::with_capacity(ov + ch.len());
        pkt.put_u32(sid);
        pkt.put_u16(pid);
        pkt.put_slice(&[i as u8, fc]);
        write_quic_varint(ab.len() as u64, &mut pkt);
        pkt.put_slice(ab);
        pkt.put_slice(ch);
        conn.send_datagram(pkt.freeze())
            .map_err(|e| anyhow!("Hy2 dgram: {e}"))?;
    }
    Ok(())
}
fn encode_auth_h3(pw: &str, cc_rx: u64) -> Bytes {
    let pad = make_hy2_padding();
    let cc = cc_rx.to_string();
    encode_h3_headers_frame(
        &[0, 0, 0xc0 | 20, 0xc0 | 23],
        &[
            (":authority", "hysteria"),
            (":path", "/auth"),
            ("hysteria-auth", pw),
            ("hysteria-cc-rx", cc.as_str()),
            ("hysteria-padding", pad.as_str()),
        ],
    )
    .freeze()
}
pub fn parse_hy2_auth_response(qp: &[u8]) -> (bool, bool) {
    if qp == b"\x00\x00233" {
        return (true, true);
    }
    let hdrs = decode_h3_headers(qp);
    let status_ok = hdrs.get(":status").is_some_and(|s| s.trim() == "233");
    let peer_udp = hdrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("hysteria-udp"))
        .is_some_and(|(_, v)| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"));
    (status_ok, peer_udp)
}
pub fn check_h3_status_233(qp: &[u8]) -> bool {
    parse_hy2_auth_response(qp).0
}
pub fn parse_bandwidth_bps(spec: Option<&str>) -> u64 {
    let Some(s) = spec.map(|r| r.trim().to_ascii_lowercase()) else {
        return 0;
    };
    let d: String = s
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let Ok(v) = d.parse::<f64>() else { return 0 };
    (v * match s[d.len()..].trim() {
        "bps" | "b" => 0.125,
        "kbps" | "k" => 125.0,
        "gbps" | "g" => 125e6,
        _ => 125e3,
    }) as u64
}
struct Hy2UdpRelay {
    conn: Arc<QuicConn<Hy2Extra>>,
    sid: u32,
    rx: Mutex<mpsc::Receiver<Bytes>>,
    sessions: Arc<DashMap<u32, mpsc::Sender<Bytes>>>,
    next_pid: AtomicU16,
    reasm: Mutex<FragAssembler>,
}
impl Drop for Hy2UdpRelay {
    fn drop(&mut self) {
        self.sessions.remove(&self.sid);
    }
}
#[async_trait]
impl PacketRelay for Hy2UdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        send_hy2_udp_packet(&self.conn.conn, self.sid, pid, target, data)?;
        Ok(data.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut rx = self.rx.lock().await;
        loop {
            let Some(d) = rx.recv().await else {
                bail!("Hy2 UDP {} closed", self.sid)
            };
            let Some(p) = parse_hy2_udp_packet(&d) else {
                continue;
            };
            if p.fc <= 1 {
                return Ok((copy_out(p.payload, buf), p.addr));
            }
            if let Some((full, ca)) =
                self.reasm
                    .lock()
                    .await
                    .insert(p.pid, p.fid, p.fc, Some(p.addr.clone()), p.payload)
            {
                return Ok((copy_out(&full, buf), ca.unwrap_or(p.addr)));
            }
        }
    }
}
pub struct Hysteria2Outbound {
    core: OutboundCore,
    pw: String,
    sni: String,
    client_cfg: quinn::ClientConfig,
    sal_pw: Option<Vec<u8>>,
    down_bps: u64,
    dns: Arc<DnsResolver>,
    pool: QuicEndpointPool<Hy2Extra>,
    next_sid: AtomicU32,
}
impl Hysteria2Outbound {
    pub(crate) fn validate_config(cfg: &ProxyConfig) -> Result<(String, quinn::ClientConfig, u64)> {
        crate::init_crypto_provider();
        let alpn = cfg
            .alpn
            .clone()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec!["h3".into()]);
        let (sni, up_bps, down_bps) = (
            cfg.effective_sni(),
            parse_bandwidth_bps(cfg.up.as_deref()),
            parse_bandwidth_bps(cfg.down.as_deref()),
        );
        let tr = build_hy2_transport(up_bps, down_bps);
        let client_cfg =
            build_quic_client_config(&sni, &alpn, cfg.skip_cert_verify.unwrap_or(false), tr)?;
        Ok((sni, client_cfg, down_bps))
    }
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Result<Arc<Self>> {
        let (sni, client_cfg, down_bps) = Self::validate_config(cfg)?;
        Ok(Arc::new(Self {
            core: OutboundCore::from_config(cfg, true),
            pw: cfg.password.clone().unwrap_or_default(),
            sni,
            client_cfg,
            sal_pw: parse_salamander_pw(cfg),
            down_bps,
            dns,
            pool: QuicEndpointPool::new(),
            next_sid: AtomicU32::new(1),
        }))
    }
    async fn dial_conn(&self) -> Result<QuicConn<Hy2Extra>> {
        let (ep, conn) = dial_quic_connection(
            &self.dns,
            &self.core,
            &self.sni,
            self.client_cfg.clone(),
            self.sal_pw.as_deref(),
            "Hysteria2",
        )
        .await?;
        let auth = timed(
            secs(8),
            async {
                let h3 = open_h3_ctrl_uni(&conn).await;
                let (mut s, mut r) = conn.open_bi().await?;
                s.write_all(&encode_auth_h3(&self.pw, self.down_bps))
                    .await?;
                s.finish()?;
                let body = read_h3_headers_raw(&mut r, "Hy2 auth").await?;
                let (auth_ok, peer_udp) = parse_hy2_auth_response(&body);
                if !auth_ok {
                    bail!("Hy2 auth rejected");
                }
                Ok::<_, anyhow::Error>((h3, peer_udp))
            },
            "Hy2 auth timeout",
        )
        .await;
        let (h3, peer_udp) = auth.inspect_err(|_| conn.close(0x100u32.into(), b"auth failed"))?;
        let (sess, dc): (Arc<DashMap<u32, mpsc::Sender<Bytes>>>, _) =
            (Arc::new(DashMap::new()), conn.clone());
        let ds = sess.clone();
        tokio::spawn(async move {
            while let Ok(d) = dc.read_datagram().await {
                if d.len() >= 9 {
                    if let Some(tx) = ds.get(&u32::from_be_bytes(arr(&d))) {
                        let _ = tx.try_send(d);
                    }
                }
            }
            ds.clear();
        });
        Ok(QuicConn {
            _ep: ep,
            conn,
            extra: (h3, sess, peer_udp),
        })
    }
}
#[async_trait]
impl OutboundHandler for Hysteria2Outbound {
    impl_outbound_core!(core, "Hysteria2");
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let addr = meta.target_addr().host_port_string();
        let mut req = BytesMut::with_capacity(64 + addr.len());
        write_quic_varint(0x401, &mut req);
        write_quic_varint(addr.len() as u64, &mut req);
        req.put_slice(addr.as_bytes());
        write_quic_varint(0, &mut req);
        let req = req.freeze();
        let bi = self
            .pool
            .retry_conn(
                || self.dial_conn(),
                |st| {
                    let req = req.clone();
                    async move {
                        let (mut send, mut recv) = st.conn.open_bi().await?;
                        send.write_all(&req).await?;
                        timed(
                            secs(8),
                            async {
                                let (status, ml) = (
                                    recv.read_u8().await?,
                                    read_quic_varint_async(&mut recv).await? as usize,
                                );
                                if ml > 65536 {
                                    bail!("Hy2 msg > 64KiB");
                                }
                                let mut msg = vec![0u8; ml];
                                if ml > 0 {
                                    recv.read_exact(&mut msg).await?;
                                }
                                skip_hy2_padding(&mut recv).await?;
                                if status != 0 {
                                    bail!("Hy2 TCP ({status}): {}", String::from_utf8_lossy(&msg));
                                }
                                Ok::<_, anyhow::Error>(OwnedQuicBiStream::new(
                                    QuicBiStream { send, recv },
                                    st,
                                ))
                            },
                            "Hy2 TCP resp timeout",
                        )
                        .await
                    }
                },
            )
            .await?;
        Ok(DialedTcp::simple(Box::new(bi), &self.core.name))
    }
    async fn dial_udp(&self, _: &Metadata) -> Result<DialedUdp> {
        self.core.require_udp("Hysteria2")?;
        let st = self.pool.get_live(|| self.dial_conn()).await?;
        if !st.extra.2 {
            bail!(
                "Hysteria2 server '{}' disabled UDP (hysteria-udp: false)",
                self.core.name
            );
        }
        let (sid, (tx, rx)) = (
            self.next_sid.fetch_add(1, Ordering::Relaxed),
            mpsc::channel(256),
        );
        st.extra.1.insert(sid, tx);
        let r = Hy2UdpRelay {
            sessions: st.extra.1.clone(),
            conn: st,
            sid,
            rx: Mutex::new(rx),
            next_pid: AtomicU16::new(1),
            reasm: Mutex::new(FragAssembler::default()),
        };
        Ok(DialedUdp::simple(Arc::new(r), &self.core.name))
    }
}
