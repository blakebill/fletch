pub use super::QuicBiStream;
use super::{
    base_quic_transport, build_quic_client_config, dial_quic_connection, parse_salamander_pw,
    prelude::*,
};
use super::{quic_chunks, FragAssembler, QuicConn, QuicEndpointPool};
use std::{
    any::Any,
    io::{self, IoSliceMut},
    sync::atomic::{AtomicU16, AtomicU32, Ordering},
    time::Instant,
};
use {
    blake2::{Blake2b, Digest},
    dashmap::DashMap,
    rand::Rng,
    tokio::sync::{mpsc, Mutex},
};
use {
    quinn::{
        udp::{RecvMeta, Transmit},
        AsyncUdpSocket, SendStream, UdpPoller,
    },
    quinn_proto::{congestion::*, RttEstimator},
};
type Blake2b256 = Blake2b<blake2::digest::consts::U32>;
type Hy2Extra = (Option<SendStream>, Arc<DashMap<u32, mpsc::Sender<Bytes>>>);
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
#[inline]
fn sal_key(pw: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut h = Blake2b256::new();
    h.update(pw);
    h.update(salt);
    h.finalize().into()
}
#[inline]
fn xor_key32(data: &mut [u8], key: &[u8; 32]) {
    let ks = [0, 8, 16, 24].map(|o| u64::from_ne_bytes(arr(&key[o..])));
    let mut ch = data.chunks_exact_mut(32);
    for c in &mut ch {
        for (i, &k) in ks.iter().enumerate() {
            let o = i * 8;
            let v = u64::from_ne_bytes(arr(&c[o..])) ^ k;
            c[o..o + 8].copy_from_slice(&v.to_ne_bytes());
        }
    }
    for (b, &kb) in ch.into_remainder().iter_mut().zip(key) {
        *b ^= kb;
    }
}
#[inline]
fn obf_into(pw: &[u8], payload: &[u8], dst: &mut [u8]) {
    rand_bytes(&mut dst[..8]);
    let k = sal_key(pw, &dst[..8]);
    dst[8..].copy_from_slice(payload);
    xor_key32(&mut dst[8..], &k);
}
#[derive(Debug)]
pub struct SalamanderUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    password: Vec<u8>,
}
impl SalamanderUdpSocket {
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, password: Vec<u8>) -> Self {
        Self { inner, password }
    }
}
impl AsyncUdpSocket for SalamanderUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        let (tot, mut stack, mut heap) = (8 + t.contents.len(), [0u8; 2048], Vec::new());
        let obf: &[u8] = if tot <= 2048 {
            obf_into(&self.password, t.contents, &mut stack[..tot]);
            &stack[..tot]
        } else {
            heap.resize(tot, 0);
            obf_into(&self.password, t.contents, &mut heap);
            &heap
        };
        self.inner.try_send(&Transmit {
            destination: t.destination,
            ecn: t.ecn,
            contents: obf,
            segment_size: None,
            src_ip: t.src_ip,
        })
    }
    fn poll_recv(
        &self,
        cx: &mut Ctx<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> P<usize> {
        loop {
            let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
            let mut widx = 0usize;
            for i in 0..count {
                let len = meta[i].len;
                if len <= 8 {
                    continue;
                }
                let stride = if meta[i].stride > 0 && meta[i].stride < len {
                    meta[i].stride
                } else {
                    len
                };
                let (mut off, mut ss, mut ok, segs) =
                    (0usize, 0usize, true, (len + stride - 1) / stride);
                let sl = &mut bufs[i][..len];
                for seg in 0..segs {
                    let (s, e) = (seg * stride, ((seg + 1) * stride).min(len));
                    if e - s <= 8 {
                        ok = false;
                        break;
                    }
                    let (key, plen) = (sal_key(&self.password, &sl[s..s + 8]), e - s - 8);
                    if seg == 0 {
                        ss = plen;
                    } else if (seg + 1 < segs && plen != ss) || plen > ss {
                        ok = false;
                        break;
                    }
                    sl.copy_within(s + 8..e, off);
                    xor_key32(&mut sl[off..off + plen], &key);
                    off += plen;
                }
                if !ok || off == 0 {
                    continue;
                }
                let fl = if widx != i {
                    let (l, r) = bufs.split_at_mut(i);
                    copy_out(&r[0][..off], &mut l[widx])
                } else {
                    off
                };
                let mut m = meta[i];
                m.len = fl;
                m.stride = ss.min(fl).max(1);
                meta[widx] = m;
                widx += 1;
            }
            if widx > 0 {
                return Ready(Ok(widx));
            }
            if count == 0 {
                return Pending;
            }
        }
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        1
    }
    fn max_receive_segments(&self) -> usize {
        1
    }
    fn may_fragment(&self) -> bool {
        true
    }
}
pub fn write_quic_varint(v: u64, out: &mut BytesMut) {
    if v < (1 << 6) {
        out.put_u8(v as u8);
    } else if v < (1 << 14) {
        out.put_u16((v as u16) | 0x4000);
    } else if v < (1 << 30) {
        out.put_u32((v as u32) | 0x8000_0000);
    } else {
        out.put_u64(v | 0xc000_0000_0000_0000);
    }
}
pub fn read_quic_varint_slice(buf: &[u8]) -> Option<(u64, usize)> {
    let f = *buf.first()?;
    let len = 1usize << (f >> 6);
    (buf.len() >= len).then(|| {
        (
            buf[1..len]
                .iter()
                .fold((f & 0x3f) as u64, |v, &b| (v << 8) | b as u64),
            len,
        )
    })
}
pub async fn read_quic_varint_async<R: AsyncRead + Unpin>(r: &mut R) -> Result<u64> {
    let f = r.read_u8().await?;
    let mut v = (f & 0x3f) as u64;
    for _ in 1..(1usize << (f >> 6)) {
        v = (v << 8) | r.read_u8().await? as u64;
    }
    Ok(v)
}
fn put_qpack_int(bits: u8, mask: u8, mut v: usize, out: &mut BytesMut) {
    let mp = ((1u16 << bits) - 1) as usize;
    if v < mp {
        out.put_u8(mask | v as u8);
    } else {
        out.put_u8(mask | mp as u8);
        v -= mp;
        while v >= 128 {
            out.put_u8(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        out.put_u8(v as u8);
    }
}
fn encode_auth_h3(pw: &str, cc_rx: u64) -> Bytes {
    const AL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    let pad: String = (0..rng.gen_range(32usize..=96))
        .map(|_| AL[rng.gen_range(0..AL.len())] as char)
        .collect();
    let (cc, mut qp) = (cc_rx.to_string(), BytesMut::with_capacity(256 + pad.len()));
    qp.put_slice(&[0, 0, 0xc0 | 20, 0xc0 | 23]);
    for (k, v) in [
        (":authority", "hysteria"),
        (":path", "/auth"),
        ("hysteria-auth", pw),
        ("hysteria-cc-rx", cc.as_str()),
        ("hysteria-padding", pad.as_str()),
    ] {
        put_qpack_int(3, 0x20, k.len(), &mut qp);
        qp.put_slice(k.as_bytes());
        put_qpack_int(7, 0, v.len(), &mut qp);
        qp.put_slice(v.as_bytes());
    }
    let mut f = BytesMut::with_capacity(16 + qp.len());
    write_quic_varint(1, &mut f);
    write_quic_varint(qp.len() as u64, &mut f);
    f.put_slice(&qp);
    f.freeze()
}
fn read_qpack_int(buf: &[u8], pos: &mut usize, bits: u8) -> Option<usize> {
    let mp = ((1u16 << bits) - 1) as usize;
    let mut v = (*buf.get(*pos)? as usize) & mp;
    *pos += 1;
    if v < mp {
        return Some(v);
    }
    let mut sh = 0u32;
    loop {
        let b = *buf.get(*pos)?;
        *pos += 1;
        v = v.checked_add(((b & 0x7f) as usize).checked_shl(sh)?)?;
        if (b & 0x80) == 0 {
            return Some(v);
        }
        sh = sh.checked_add(7)?;
        if sh > 28 {
            return None;
        }
    }
}
fn read_qpack_str<'a>(buf: &'a [u8], pos: &mut usize, bits: u8) -> Option<(bool, &'a [u8])> {
    let h = (*buf.get(*pos)? & (1u8 << bits)) != 0;
    let len = read_qpack_int(buf, pos, bits)?;
    let end = pos.checked_add(len)?;
    let s = buf.get(*pos..end)?;
    *pos = end;
    Some((h, s))
}
pub fn check_h3_status_233(qp: &[u8]) -> bool {
    if qp == b"\x00\x00233" {
        return true;
    }
    if qp.len() < 3 {
        return false;
    }
    let (mut pos, is_233) = (0usize, |h: bool, v: &[u8]| {
        if h {
            v == [0x13, 0x2c, 0xff]
        } else {
            v == b"233"
        }
    });
    if read_qpack_int(qp, &mut pos, 8).is_none() || read_qpack_int(qp, &mut pos, 7).is_none() {
        return false;
    }
    while pos < qp.len() {
        match qp[pos] {
            b if (b & 0x80) != 0 => {
                if read_qpack_int(qp, &mut pos, 6).is_none() {
                    break;
                }
            }
            b if (b & 0xc0) == 0x40 => {
                let (st, Some(idx)) = ((b & 0x10) != 0, read_qpack_int(qp, &mut pos, 4)) else {
                    break;
                };
                let Some((vh, val)) = read_qpack_str(qp, &mut pos, 7) else {
                    break;
                };
                if st && matches!(idx, 24..=28 | 63..=71) {
                    return is_233(vh, val);
                }
            }
            b if (b & 0xe0) == 0x20 => {
                let Some((nh, name)) = read_qpack_str(qp, &mut pos, 3) else {
                    break;
                };
                let Some((vh, val)) = read_qpack_str(qp, &mut pos, 7) else {
                    break;
                };
                if if nh {
                    name == [0xb8, 0x84, 0x8d, 0x36, 0xa3]
                } else {
                    name == b":status"
                } {
                    return is_233(vh, val);
                }
            }
            b if (b & 0xf0) == 0x10 => {
                if read_qpack_int(qp, &mut pos, 4).is_none() {
                    break;
                }
            }
            _ => {
                if read_qpack_int(qp, &mut pos, 3).is_none()
                    || read_qpack_str(qp, &mut pos, 7).is_none()
                {
                    break;
                }
            }
        }
    }
    false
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
    conn: quinn::Connection,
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
        let addr = target.host_port_string();
        let (ab, ov) = (addr.as_bytes(), 12 + addr.len());
        let max_p = self
            .conn
            .max_datagram_size()
            .unwrap_or(1200)
            .max(256)
            .saturating_sub(ov)
            .max(64);
        let (pid, chs) = (
            self.next_pid.fetch_add(1, Ordering::Relaxed),
            quic_chunks(data, max_p, "Hy2")?,
        );
        let fc = chs.len() as u8;
        for (i, ch) in chs.into_iter().enumerate() {
            let mut pkt = BytesMut::with_capacity(ov + ch.len());
            pkt.put_u32(self.sid);
            pkt.put_u16(pid);
            pkt.put_slice(&[i as u8, fc]);
            write_quic_varint(ab.len() as u64, &mut pkt);
            pkt.put_slice(ab);
            pkt.put_slice(ch);
            self.conn
                .send_datagram(pkt.freeze())
                .map_err(|e| anyhow!("Hy2 dgram: {e}"))?;
        }
        Ok(data.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut rx = self.rx.lock().await;
        loop {
            let Some(d) = rx.recv().await else {
                bail!("Hy2 UDP {} closed", self.sid)
            };
            if d.len() < 9 {
                continue;
            }
            let (pid, fid, fc) = (be16(&d[4..]), d[6] as usize, d[7]);
            let Some((al, vl)) = read_quic_varint_slice(&d[8..]) else {
                continue;
            };
            let off = 8 + vl;
            let Some(end) = usize::try_from(al)
                .ok()
                .and_then(|a| off.checked_add(a))
                .filter(|&e| e <= d.len())
            else {
                continue;
            };
            let Ok(s) = std::str::from_utf8(&d[off..end]) else {
                continue;
            };
            let Ok(addr) = TargetAddr::parse_host_port(s) else {
                continue;
            };
            if fc <= 1 {
                return Ok((copy_out(&d[end..], buf), addr));
            }
            if let Some((full, ca)) =
                self.reasm
                    .lock()
                    .await
                    .insert(pid, fid, fc, Some(addr.clone()), &d[end..])
            {
                return Ok((copy_out(&full, buf), ca.unwrap_or(addr)));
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
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Arc<Self> {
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
        let client_cfg =
            build_quic_client_config(&sni, &alpn, cfg.skip_cert_verify.unwrap_or(false), tr)
                .expect("Hy2");
        Arc::new(Self {
            core: OutboundCore::from_config(cfg, true),
            pw: cfg.password.clone().unwrap_or_default(),
            sni,
            client_cfg,
            sal_pw: parse_salamander_pw(cfg),
            down_bps,
            dns,
            pool: QuicEndpointPool::new(),
            next_sid: AtomicU32::new(1),
        })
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
                let h3 = match conn.open_uni().await {
                    Ok(mut c) => c.write_all(&[0, 4, 0]).await.is_ok().then_some(c),
                    _ => None,
                };
                let (mut s, mut r) = conn.open_bi().await?;
                s.write_all(&encode_auth_h3(&self.pw, self.down_bps))
                    .await?;
                s.finish()?;
                for _ in 0..8 {
                    let (ft, fl) = (
                        read_quic_varint_async(&mut r).await?,
                        read_quic_varint_async(&mut r).await? as usize,
                    );
                    if fl > 16_384 {
                        bail!("Hy2 auth frame > 16KiB");
                    }
                    let mut body = vec![0u8; fl];
                    if fl > 0 {
                        r.read_exact(&mut body).await?;
                    }
                    if ft == 1 {
                        if !check_h3_status_233(&body) {
                            bail!("Hy2 auth rejected");
                        }
                        return Ok::<_, anyhow::Error>(h3);
                    }
                }
                bail!("Hy2 auth missing HEADERS")
            },
            "Hy2 auth timeout",
        )
        .await;
        let h3 = auth.inspect_err(|_| conn.close(0x100u32.into(), b"auth failed"))?;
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
            extra: (h3, sess),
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
                                let (st, ml) = (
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
                                let mut rem = read_quic_varint_async(&mut recv).await? as usize;
                                if rem > 65536 {
                                    bail!("Hy2 pad > 64KiB");
                                }
                                let mut sc = [0u8; 1024];
                                while rem > 0 {
                                    let t = rem.min(1024);
                                    recv.read_exact(&mut sc[..t]).await?;
                                    rem -= t;
                                }
                                if st != 0 {
                                    bail!("Hy2 TCP ({st}): {}", String::from_utf8_lossy(&msg));
                                }
                                Ok::<_, anyhow::Error>(QuicBiStream { send, recv })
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
        let (sid, (tx, rx)) = (
            self.next_sid.fetch_add(1, Ordering::Relaxed),
            mpsc::channel(256),
        );
        st.extra.1.insert(sid, tx);
        let r = Hy2UdpRelay {
            conn: st.conn.clone(),
            sid,
            rx: Mutex::new(rx),
            sessions: st.extra.1.clone(),
            next_pid: AtomicU16::new(1),
            reasm: Mutex::new(FragAssembler::default()),
        };
        Ok(DialedUdp::simple(Arc::new(r), &self.core.name))
    }
}
