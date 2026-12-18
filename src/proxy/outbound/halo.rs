use super::{
    base_quic_transport, build_quic_client_config, dial_quic_connection,
    hysteria2::SalamanderUdpSocket, mono_ms, new_quic_client_udp, open_h3_ctrl_uni,
    parse_salamander_pw, prelude::*, FragAssembler, QuicBiStream, QuicConn, QuicEndpointPool,
};
use crate::transport::{
    clean_path, format_uri_host,
    h2::{connect_http_upgrade_with_headers, read_h3_headers_map, H2Stream},
    halo::{
        build_http1_upgrade_request, decode_halo_quic_dgram, decode_halo_stream_udp,
        derive_master_key, encode_auth_token, encode_h3_request_headers, encode_halo_quic_dgrams,
        encode_halo_stream_udp, encode_plain_frame, HaloOuter, HaloProfile, HaloStream,
        RespStripMode, EKM_CTX, EKM_LABEL, FLAG_FIN, FRAME_FIN, FRAME_HDR_LEN, FRAME_OPEN_UDP,
        FRAME_UDP_DGRAM, HINT_ENCRYPTED, HINT_LOW_LATENCY, MAX_FRAME_PAYLOAD,
    },
    tls::{connect_tls, TlsOptions},
    vision::RustlsRecordStream,
};
use dashmap::DashMap;
use http::{Method, Request};
use parking_lot::Mutex as SyncMutex;
use rand::Rng;
use std::{
    collections::HashMap,
    future::Future,
    sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering::*},
    time::Instant,
};
use tokio::sync::{mpsc, Mutex};
use tokio_util::sync::CancellationToken;

const H2_POOL_WIDTH: usize = 2;
const QUIC_COOLDOWN_MS: u64 = 30_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HaloCarrier {
    Auto,
    Quic,
    H2,
    TcpSplice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HaloFlow {
    Auto,
    Splice,
    Cdn,
}

struct H2ConnEntry {
    sender: h2::client::SendRequest<Bytes>,
    ekm: [u8; 32],
    created: Instant,
    bytes: Arc<AtomicU64>,
    active: Arc<AtomicUsize>,
    egress_gen: u64,
    dead: Arc<AtomicBool>,
}

impl H2ConnEntry {
    #[inline]
    fn is_eligible(&self, profile: &HaloProfile) -> bool {
        !self.dead.load(Acquire)
            && self.egress_gen == crate::dns::current_egress_generation()
            && self.created.elapsed() < profile.rot_max_age
            && self.bytes.load(Relaxed) < profile.rot_max_bytes
            && self.active.load(Relaxed) < 64
    }
}

struct HaloH2Pool {
    entries: SyncMutex<Vec<Arc<H2ConnEntry>>>,
    rr: AtomicUsize,
    dial_lock: Mutex<()>,
}

impl HaloH2Pool {
    fn new() -> Self {
        Self {
            entries: SyncMutex::new(Vec::with_capacity(H2_POOL_WIDTH)),
            rr: AtomicUsize::new(0),
            dial_lock: Mutex::new(()),
        }
    }

    fn pick_eligible(&self, profile: &HaloProfile) -> Option<(Arc<H2ConnEntry>, usize)> {
        let mut guard = self.entries.lock();
        guard.retain(|e| e.is_eligible(profile));
        let len = guard.len();
        if len == 0 {
            return None;
        }
        let idx = self.rr.fetch_add(1, Relaxed) % len;
        Some((guard[idx].clone(), len))
    }

    fn push_entry(&self, entry: Arc<H2ConnEntry>, profile: &HaloProfile) {
        let mut guard = self.entries.lock();
        guard.retain(|e| e.is_eligible(profile));
        if guard.len() >= H2_POOL_WIDTH {
            guard.remove(0);
        }
        guard.push(entry);
    }

    fn evict(&self, entry: &Arc<H2ConnEntry>) {
        entry.dead.store(true, Release);
        self.entries.lock().retain(|e| !Arc::ptr_eq(e, entry));
    }
}

struct HaloQuicExtra {
    ekm: [u8; 32],
    next_sid: AtomicU32,
    next_assoc: AtomicU16,
    udp_demux: Arc<DashMap<u16, mpsc::Sender<Bytes>>>,
    _ctrl_uni: Option<quinn::SendStream>,
    cancel: CancellationToken,
}

impl Drop for HaloQuicExtra {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

struct HaloQuicUdpRelay {
    conn: Arc<QuicConn<HaloQuicExtra>>,
    targets: Mutex<HashMap<TargetAddr, (u16, u8)>>,
    assoc_targets: Arc<DashMap<u16, TargetAddr>>,
    acked: Arc<DashMap<u16, bool>>,
    rx_tx: mpsc::Sender<Bytes>,
    rx: Mutex<(mpsc::Receiver<Bytes>, FragAssembler)>,
    next_pid: AtomicU16,
}

impl Drop for HaloQuicUdpRelay {
    fn drop(&mut self) {
        for entry in self.assoc_targets.iter() {
            self.conn.extra.udp_demux.remove(entry.key());
        }
    }
}

#[async_trait]
impl PacketRelay for HaloQuicUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let (assoc_id, with_addr) = {
            let mut map = self.targets.lock().await;
            if let Some((aid, cnt)) = map.get_mut(target) {
                let is_acked = self.acked.get(aid).is_some_and(|v| *v);
                let wa = !is_acked || *cnt < 4;
                if *cnt < 4 {
                    *cnt += 1;
                }
                (*aid, wa)
            } else {
                if map.len() >= 128 {
                    bail!("HALO QUIC UDP > 128 targets per relay");
                }
                let mut aid = self.conn.extra.next_assoc.fetch_add(1, Relaxed);
                if aid == 0 {
                    aid = self.conn.extra.next_assoc.fetch_add(1, Relaxed).max(1);
                }
                self.conn.extra.udp_demux.insert(aid, self.rx_tx.clone());
                self.assoc_targets.insert(aid, target.clone());
                map.insert(target.clone(), (aid, 1));
                (aid, true)
            }
        };
        let pid = self.next_pid.fetch_add(1, Relaxed);
        let max_d = self.conn.conn.max_datagram_size().unwrap_or(1200);
        for pkt in encode_halo_quic_dgrams(data, assoc_id, pid, with_addr.then_some(target), max_d)?
        {
            self.conn
                .conn
                .send_datagram(pkt)
                .map_err(|e| anyhow!("HALO QUIC datagram: {e}"))?;
        }
        Ok(data.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let (rx, reasm) = &mut *self.rx.lock().await;
        loop {
            let Some(raw) = rx.recv().await else {
                bail!("HALO QUIC UDP closed");
            };
            let Some((aid, pid, fid, fc, opt_addr, payload)) = decode_halo_quic_dgram(&raw) else {
                continue;
            };
            self.acked.insert(aid, true);
            let Some(addr) = opt_addr.or_else(|| self.assoc_targets.get(&aid).map(|v| v.clone()))
            else {
                continue;
            };
            if fc <= 1 {
                return Ok((copy_out(payload, buf), addr));
            }
            if let Some((full, ca)) = reasm.insert(pid, fid, fc, Some(addr.clone()), payload) {
                return Ok((copy_out(&full, buf), ca.unwrap_or(addr)));
            }
        }
    }
}

struct StreamUdpTx {
    w: tokio::io::WriteHalf<BoxS>,
    buf: BytesMut,
    opened: bool,
    targets: HashMap<TargetAddr, u16>,
    next_assoc: u16,
}

struct StreamUdpRx {
    r: tokio::io::ReadHalf<BoxS>,
    buf: BytesMut,
    assocs: HashMap<u16, TargetAddr>,
}

struct HaloStreamUdpRelay {
    tx: Mutex<StreamUdpTx>,
    rx: Mutex<StreamUdpRx>,
    shared_assocs: Arc<DashMap<u16, TargetAddr>>,
}

impl HaloStreamUdpRelay {
    fn new(raw: BoxS) -> Arc<dyn PacketRelay> {
        let (r, w) = tokio::io::split(raw);
        Arc::new(Self {
            tx: Mutex::new(StreamUdpTx {
                w,
                buf: BytesMut::with_capacity(2048),
                opened: false,
                targets: HashMap::new(),
                next_assoc: 1,
            }),
            rx: Mutex::new(StreamUdpRx {
                r,
                buf: BytesMut::with_capacity(8192),
                assocs: HashMap::new(),
            }),
            shared_assocs: Arc::new(DashMap::new()),
        })
    }
}

#[async_trait]
impl PacketRelay for HaloStreamUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        let mut st = self.tx.lock().await;
        if !st.opened {
            encode_plain_frame(&mut st.buf, 0, FRAME_OPEN_UDP, 0, &[]);
            st.opened = true;
        }
        let (assoc_id, with_addr) = if let Some(&aid) = st.targets.get(target) {
            (aid, false)
        } else {
            if st.targets.len() >= 512 {
                st.targets.clear();
            }
            let aid = st.next_assoc.max(1);
            st.next_assoc = aid.wrapping_add(1).max(1);
            st.targets.insert(target.clone(), aid);
            self.shared_assocs.insert(aid, target.clone());
            (aid, true)
        };
        encode_halo_stream_udp(&mut st.buf, assoc_id, with_addr.then_some(target), data)?;
        let mut out = st.buf.split();
        while !out.is_empty() {
            let n = st.w.write(&out).await?;
            if n == 0 {
                bail!("HALO stream UDP write zero");
            }
            out.advance(n);
        }
        st.w.flush().await?;
        Ok(data.len())
    }

    async fn recv_from(&self, out: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let StreamUdpRx { r, buf, assocs } = &mut *self.rx.lock().await;
        loop {
            if buf.len() >= FRAME_HDR_LEN {
                let (flags, ftype) = (buf[0], buf[1]);
                let plen = be16(&buf[2..4]) as usize;
                let aid = u32::from_be_bytes(arr(&buf[4..8])) as u16;
                if plen > MAX_FRAME_PAYLOAD {
                    bail!("HALO stream UDP frame > 16KiB");
                }
                let total = FRAME_HDR_LEN + plen;
                if buf.len() >= total {
                    let res = if ftype == FRAME_UDP_DGRAM {
                        decode_halo_stream_udp(flags, &buf[FRAME_HDR_LEN..total]).and_then(
                            |(opt_addr, payload)| {
                                let addr = if let Some(a) = opt_addr {
                                    assocs.insert(aid, a.clone());
                                    a
                                } else {
                                    assocs.get(&aid).cloned().or_else(|| {
                                        self.shared_assocs.get(&aid).map(|v| v.clone())
                                    })?
                                };
                                Some((copy_out(payload, out), addr))
                            },
                        )
                    } else {
                        None
                    };
                    buf.advance(total);
                    if let Some(pkt) = res {
                        return Ok(pkt);
                    }
                    if ftype == FRAME_FIN {
                        bail!("HALO stream UDP closed");
                    }
                    continue;
                }
            }
            if buf.is_empty() {
                buf.clear();
            }
            buf.reserve(8192);
            if r.read_buf(buf).await? == 0 {
                bail!("HALO stream UDP closed");
            }
        }
    }
}

struct HaloDial {
    core: OutboundCore,
    master_key: [u8; 32],
    profile: HaloProfile,
    carrier: HaloCarrier,
    flow: HaloFlow,
    sni: String,
    path: String,
    alpn: Vec<String>,
    skip_cert_verify: bool,
    sal_pw: Option<Vec<u8>>,
    port_hop_secs: u64,
    tcp_concurrent: bool,
    dns: Arc<DnsResolver>,
    quic_pool: QuicEndpointPool<HaloQuicExtra>,
    h2_pool: HaloH2Pool,
    next_stream_id: AtomicU32,
    quic_retry_after_ms: AtomicU64,
}

impl HaloDial {
    fn is_cdn(&self) -> bool {
        self.flow == HaloFlow::Cdn
    }

    fn hints_for_meta(meta: &Metadata) -> u8 {
        let mut h = 0u8;
        if meta.dst_port == 443 || meta.dst_port == 853 || meta.sniffed_host.is_some() {
            h |= HINT_ENCRYPTED;
        }
        if meta.dst_port == 53 || matches!(meta.network, crate::common::Network::Udp) {
            h |= HINT_LOW_LATENCY;
        }
        h
    }

    fn next_sid(&self) -> u32 {
        let s = self.next_stream_id.fetch_add(1, Relaxed);
        if s == 0 {
            self.next_stream_id.fetch_add(1, Relaxed).max(1)
        } else {
            s
        }
    }

    async fn try_quic_or<T, Q, F>(&self, quic_fut: Q, fb_fut: F) -> Result<T>
    where
        Q: Future<Output = Result<T>>,
        F: Future<Output = Result<T>>,
    {
        if mono_ms() >= self.quic_retry_after_ms.load(Acquire) {
            match quic_fut.await {
                Ok(v) => return Ok(v),
                Err(_) => {
                    self.quic_retry_after_ms
                        .store(mono_ms() + QUIC_COOLDOWN_MS, Release);
                }
            }
        }
        fb_fut.await
    }

    async fn dial_quic(&self) -> Result<QuicConn<HaloQuicExtra>> {
        let mut tr = base_quic_transport(32);
        tr.datagram_send_buffer_size(2 << 20);
        let alpn = if self.alpn.is_empty() {
            vec!["h3".to_string()]
        } else {
            self.alpn.clone()
        };
        let cfg = build_quic_client_config(&self.sni, &alpn, self.skip_cert_verify, tr)?;
        let dial_to = if self.carrier == HaloCarrier::Auto {
            secs(3)
        } else {
            secs(10)
        };
        let (ep, conn) = timed(
            dial_to,
            dial_quic_connection(
                &self.dns,
                &self.core,
                &self.sni,
                cfg,
                self.sal_pw.as_deref(),
                "HALO",
            ),
            "HALO QUIC dial timeout",
        )
        .await?;
        let mut ekm = [0u8; 32];
        conn.export_keying_material(&mut ekm, EKM_LABEL, EKM_CTX)
            .map_err(|_| anyhow!("HALO QUIC export_keying_material failed"))?;

        let ctrl_uni = open_h3_ctrl_uni(&conn).await;

        let (mut asend, mut arecv) = conn.open_bi().await?;
        let token = encode_auth_token(&self.master_key, &ekm, false);
        let mut auth_buf = encode_h3_request_headers(&self.sni, &self.path, &token);
        encode_plain_frame(&mut auth_buf, FLAG_FIN, FRAME_FIN, 0, &[]);
        asend.write_all(&auth_buf).await?;
        let _ = asend.finish();
        let hdrs = timed(
            secs(5),
            read_h3_headers_map(&mut arecv, "HALO auth"),
            "HALO QUIC auth timeout",
        )
        .await?;
        let st = hdrs.get(":status").map(String::as_str).unwrap_or("");
        if st != "200" {
            bail!("HALO QUIC auth rejected (status '{st}')");
        }

        let cancel = CancellationToken::new();
        let udp_demux: Arc<DashMap<u16, mpsc::Sender<Bytes>>> = Arc::new(DashMap::new());
        {
            let (rc, dm, cc) = (conn.clone(), udp_demux.clone(), cancel.clone());
            tokio::spawn(async move {
                loop {
                    let pkt = tokio::select! {
                        biased;
                        _ = cc.cancelled() => break,
                        r = rc.read_datagram() => match r {
                            Ok(d) => d,
                            Err(_) => break,
                        }
                    };
                    if pkt.len() >= 7 {
                        if let Some(tx) = dm.get(&be16(&pkt[1..3])).map(|v| v.clone()) {
                            let _ = tx.try_send(pkt);
                        }
                    }
                }
                dm.clear();
            });
        }

        if self.port_hop_secs > 0 {
            let (hop_ep, hop_conn, hop_cancel, remote, sal_pw, base_secs) = (
                ep.clone(),
                conn.clone(),
                cancel.clone(),
                conn.remote_address(),
                self.sal_pw.clone(),
                self.port_hop_secs,
            );
            tokio::spawn(async move {
                loop {
                    let wait_ms = if base_secs == 1 {
                        rand::thread_rng().gen_range(850u64..=1050)
                    } else {
                        let lo = (base_secs * 800).max(1000);
                        rand::thread_rng().gen_range(lo..=(base_secs * 1200).max(lo + 1))
                    };
                    tokio::select! {
                        biased;
                        _ = hop_cancel.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
                    }
                    if hop_conn.close_reason().is_some() {
                        break;
                    }
                    let Ok(udp) = new_quic_client_udp(remote) else {
                        continue;
                    };
                    if let Some(ref pw) = sal_pw {
                        if let Some(rt) = quinn::default_runtime() {
                            if let Ok(wrapped) = rt.wrap_udp_socket(udp) {
                                let obf = Arc::new(SalamanderUdpSocket::new(wrapped, pw.clone()));
                                let _ = hop_ep.rebind_abstract(obf);
                            }
                        }
                    } else {
                        let _ = hop_ep.rebind(udp);
                    }
                }
            });
        }

        Ok(QuicConn {
            _ep: ep,
            conn,
            extra: HaloQuicExtra {
                ekm,
                next_sid: AtomicU32::new(1),
                next_assoc: AtomicU16::new(1),
                udp_demux,
                _ctrl_uni: ctrl_uni,
                cancel,
            },
        })
    }

    async fn dial_quic_tcp(&self, meta: &Metadata) -> Result<BoxS> {
        let (target, hints) = (meta.target_addr(), Self::hints_for_meta(meta));
        self.quic_pool
            .retry_conn(
                || self.dial_quic(),
                move |st| {
                    let target = target.clone();
                    async move {
                        let (send, recv) = st.conn.open_bi().await?;
                        let sid = st.extra.next_sid.fetch_add(1, Relaxed).max(1);
                        let token = encode_auth_token(&self.master_key, &st.extra.ekm, false);
                        let h3_hdr = encode_h3_request_headers(&self.sni, &self.path, &token);
                        Ok(Box::new(HaloStream::new_client(
                            HaloOuter::Boxed(Box::new(QuicBiStream { send, recv })),
                            sid,
                            self.profile.clone(),
                            h3_hdr,
                            RespStripMode::H3Headers,
                            hints,
                            target,
                            false,
                        )) as BoxS)
                    }
                },
            )
            .await
    }

    async fn dial_quic_udp(&self) -> Result<Arc<dyn PacketRelay>> {
        let st = self.quic_pool.get_live(|| self.dial_quic()).await?;
        let (rx_tx, rx_rx) = mpsc::channel(256);
        Ok(Arc::new(HaloQuicUdpRelay {
            conn: st,
            targets: Mutex::new(HashMap::new()),
            assoc_targets: Arc::new(DashMap::new()),
            acked: Arc::new(DashMap::new()),
            rx_tx,
            rx: Mutex::new((rx_rx, FragAssembler::default())),
            next_pid: AtomicU16::new(1),
        }))
    }

    async fn dial_new_h2_entry(&self) -> Result<Arc<H2ConnEntry>> {
        let egress_gen = crate::dns::current_egress_generation();
        let tcp = dial_proxy_tcp(
            &self.dns,
            &self.core.server,
            self.core.port,
            self.tcp_concurrent,
            secs(10),
        )
        .await?;
        let tls = connect_tls(
            tcp,
            &TlsOptions {
                sni: self.sni.clone(),
                alpn: vec!["h2".into()],
                skip_cert_verify: self.skip_cert_verify,
            },
            secs(10),
        )
        .await?;
        let mut ekm = [0u8; 32];
        tls.get_ref()
            .1
            .export_keying_material(&mut ekm, EKM_LABEL, Some(EKM_CTX))
            .map_err(|e| anyhow!("HALO H2 export_keying_material: {e}"))?;
        let (sender, conn) = timed(
            secs(10),
            h2::client::handshake(tls),
            "HALO H2 handshake timeout",
        )
        .await?;
        let dead = Arc::new(AtomicBool::new(false));
        let dead_bg = dead.clone();
        tokio::spawn(async move {
            let _ = conn.await;
            dead_bg.store(true, Release);
        });
        Ok(Arc::new(H2ConnEntry {
            sender,
            ekm,
            created: Instant::now(),
            bytes: Arc::new(AtomicU64::new(0)),
            active: Arc::new(AtomicUsize::new(0)),
            egress_gen,
            dead,
        }))
    }

    async fn get_h2_entry(&self) -> Result<Arc<H2ConnEntry>> {
        if let Some((entry, len)) = self.h2_pool.pick_eligible(&self.profile) {
            if len >= H2_POOL_WIDTH || entry.active.load(Relaxed) < 8 {
                return Ok(entry);
            }
        }
        let _g = self.h2_pool.dial_lock.lock().await;
        if let Some((entry, len)) = self.h2_pool.pick_eligible(&self.profile) {
            if len >= H2_POOL_WIDTH {
                return Ok(entry);
            }
        }
        let entry = self.dial_new_h2_entry().await?;
        self.h2_pool.push_entry(entry.clone(), &self.profile);
        Ok(entry)
    }

    async fn open_h2_raw_stream(&self) -> Result<BoxS> {
        let mut last_err = anyhow!("HALO H2 pool open failed");
        for _ in 0..2 {
            let entry = self.get_h2_entry().await?;
            let mut cli = match timed(
                secs(8),
                entry.sender.clone().ready(),
                "HALO H2 ready timeout",
            )
            .await
            {
                Ok(c) => c,
                Err(e) => {
                    self.h2_pool.evict(&entry);
                    last_err = e;
                    continue;
                }
            };
            let token = encode_auth_token(&self.master_key, &entry.ekm, self.is_cdn());
            let uri = format!(
                "https://{}{}",
                format_uri_host(&self.sni),
                clean_path(&self.path)
            );
            let req = Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header("content-type", "application/octet-stream")
                .header("user-agent", "Mozilla/5.0")
                .header("authorization", format!("Bearer {token}"))
                .body(())?;
            match cli.send_request(req, false) {
                Ok((resp, send)) => {
                    entry.active.fetch_add(1, AcqRel);
                    return Ok(Box::new(H2Stream::from_client_parts(
                        send,
                        resp,
                        entry.bytes.clone(),
                        entry.active.clone(),
                    )));
                }
                Err(e) => {
                    self.h2_pool.evict(&entry);
                    last_err = e.into();
                }
            }
        }
        Err(last_err)
    }

    async fn dial_h2_tcp(&self, meta: &Metadata) -> Result<BoxS> {
        let raw = self.open_h2_raw_stream().await?;
        Ok(Box::new(HaloStream::new_client(
            HaloOuter::Boxed(raw),
            self.next_sid(),
            self.profile.clone(),
            BytesMut::new(),
            RespStripMode::None,
            Self::hints_for_meta(meta),
            meta.target_addr(),
            false,
        )))
    }

    async fn dial_h2_udp(&self) -> Result<Arc<dyn PacketRelay>> {
        Ok(HaloStreamUdpRelay::new(self.open_h2_raw_stream().await?))
    }

    async fn wrap_tcp_splice(&self, base: BoxS, meta: &Metadata) -> Result<BoxS> {
        let tls = RustlsRecordStream::connect(
            base,
            &TlsOptions {
                sni: self.sni.clone(),
                alpn: vec!["http/1.1".into()],
                skip_cert_verify: self.skip_cert_verify,
            },
            secs(10),
        )
        .await?;
        let mut ekm = [0u8; 32];
        tls.engine()
            .export_keying_material(&mut ekm, EKM_LABEL, EKM_CTX)?;
        let token = encode_auth_token(&self.master_key, &ekm, self.is_cdn());
        let hdr = build_http1_upgrade_request(&self.sni, &self.path, &token);
        Ok(Box::new(HaloStream::new_client(
            HaloOuter::Splice(tls),
            self.next_sid(),
            self.profile.clone(),
            hdr,
            RespStripMode::Http1Upgrade,
            Self::hints_for_meta(meta),
            meta.target_addr(),
            true,
        )))
    }

    async fn dial_tcp_splice(&self, meta: &Metadata) -> Result<BoxS> {
        let tcp = dial_proxy_tcp(
            &self.dns,
            &self.core.server,
            self.core.port,
            self.tcp_concurrent,
            secs(10),
        )
        .await?;
        self.wrap_tcp_splice(Box::new(tcp), meta).await
    }

    async fn dial_tcp_splice_udp(&self) -> Result<Arc<dyn PacketRelay>> {
        let tcp = dial_proxy_tcp(
            &self.dns,
            &self.core.server,
            self.core.port,
            self.tcp_concurrent,
            secs(10),
        )
        .await?;
        let tls = connect_tls(
            tcp,
            &TlsOptions {
                sni: self.sni.clone(),
                alpn: vec!["http/1.1".into()],
                skip_cert_verify: self.skip_cert_verify,
            },
            secs(10),
        )
        .await?;
        let mut ekm = [0u8; 32];
        tls.get_ref()
            .1
            .export_keying_material(&mut ekm, EKM_LABEL, Some(EKM_CTX))
            .map_err(|e| anyhow!("HALO UDP export_keying_material: {e}"))?;
        let token = encode_auth_token(&self.master_key, &ekm, self.is_cdn());
        let hdrs = [
            ("User-Agent".into(), "Mozilla/5.0".into()),
            ("Authorization".into(), format!("Bearer {token}")),
        ];
        let raw = connect_http_upgrade_with_headers(
            Box::new(tls),
            "GET",
            &self.sni,
            &self.path,
            &hdrs,
            secs(10),
        )
        .await?;
        Ok(HaloStreamUdpRelay::new(raw))
    }

    async fn dial_tcp_fallback(&self, meta: &Metadata) -> Result<BoxS> {
        if self.flow == HaloFlow::Splice {
            self.dial_tcp_splice(meta).await
        } else {
            self.dial_h2_tcp(meta).await
        }
    }
}

pub struct HaloOutbound {
    p: Arc<HaloDial>,
}

impl HaloOutbound {
    pub fn from_config_with_concurrency(
        cfg: &ProxyConfig,
        dns: Arc<DnsResolver>,
        conc: bool,
    ) -> Result<Arc<Self>> {
        let pw = cfg
            .password
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("HALO '{}' requires password", cfg.name))?;
        let master_key = derive_master_key(pw);
        let profile = HaloProfile::from_master_key(&master_key);
        let flow = match cfg
            .flow
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("") | Some("auto") => HaloFlow::Auto,
            Some("halo-splice" | "splice") => HaloFlow::Splice,
            Some("halo-cdn" | "cdn") => HaloFlow::Cdn,
            Some(o) => bail!("HALO '{}' unsupported flow '{o}'", cfg.name),
        };
        let carrier = match cfg
            .network
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("") | Some("auto") => {
                if flow == HaloFlow::Cdn {
                    HaloCarrier::H2
                } else {
                    HaloCarrier::Auto
                }
            }
            Some("quic" | "h3") => HaloCarrier::Quic,
            Some("h2") => HaloCarrier::H2,
            Some("tcp") => HaloCarrier::TcpSplice,
            Some(o) => bail!("HALO '{}' unsupported network '{o}'", cfg.name),
        };
        let custom_path = cfg
            .h2_opts
            .as_ref()
            .map(|h| h.path.as_str())
            .or_else(|| cfg.http_opts.as_ref()?.path.first().map(String::as_str))
            .or_else(|| cfg.ws_opts.as_ref().map(|w| w.path.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "/");
        let path = custom_path
            .map(clean_path)
            .unwrap_or_else(|| profile.default_path.clone());
        let port_hop_secs = cfg
            .extra
            .get("port-hop-interval")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
            })
            .unwrap_or(45);
        Ok(Arc::new(Self {
            p: Arc::new(HaloDial {
                core: OutboundCore::from_config(cfg, true),
                master_key,
                profile,
                carrier,
                flow,
                sni: cfg.effective_sni(),
                path,
                alpn: cfg.alpn.clone().unwrap_or_default(),
                skip_cert_verify: cfg.skip_cert_verify.unwrap_or(false),
                sal_pw: parse_salamander_pw(cfg),
                port_hop_secs,
                tcp_concurrent: conc,
                dns,
                quic_pool: QuicEndpointPool::new(),
                h2_pool: HaloH2Pool::new(),
                next_stream_id: AtomicU32::new(1),
                quic_retry_after_ms: AtomicU64::new(0),
            }),
        }))
    }
}

#[async_trait]
impl OutboundHandler for HaloOutbound {
    impl_outbound_core!(relay p.core, "Halo");

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let stream = match self.p.carrier {
            HaloCarrier::Quic => self.p.dial_quic_tcp(meta).await?,
            HaloCarrier::H2 => self.p.dial_h2_tcp(meta).await?,
            HaloCarrier::TcpSplice => self.p.dial_tcp_splice(meta).await?,
            HaloCarrier::Auto => {
                self.p
                    .try_quic_or(self.p.dial_quic_tcp(meta), self.p.dial_tcp_fallback(meta))
                    .await?
            }
        };
        Ok(self.p.core.lazy_tcp(stream))
    }

    async fn dial_tcp_over(&self, stream: BoxS, meta: &Metadata) -> Result<DialedTcp> {
        Ok(self
            .p
            .core
            .lazy_tcp(self.p.wrap_tcp_splice(stream, meta).await?))
    }

    async fn dial_udp(&self, _meta: &Metadata) -> Result<DialedUdp> {
        self.p.core.require_udp("HALO")?;
        let relay: Arc<dyn PacketRelay> = match self.p.carrier {
            HaloCarrier::Quic => self.p.dial_quic_udp().await?,
            HaloCarrier::H2 => self.p.dial_h2_udp().await?,
            HaloCarrier::TcpSplice => self.p.dial_tcp_splice_udp().await?,
            HaloCarrier::Auto => {
                self.p
                    .try_quic_or(self.p.dial_quic_udp(), self.p.dial_h2_udp())
                    .await?
            }
        };
        Ok(DialedUdp::simple(relay, &self.p.core.name))
    }
}
