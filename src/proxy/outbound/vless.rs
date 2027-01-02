use super::{
    is_delay_probe, pre_connect_limits, prelude::*, recv_queued_or_wait, write_or_drain,
    PerTargetStreamUdpRelay, StandbyPool, SubstreamDialer,
};
use crate::common::udp_frame::{
    encode_vless_xudp_frame, UDP_STREAM_WRITER_QUEUE_CAP, UDP_STREAM_WRITE_BATCH_BYTES,
    UDP_STREAM_WRITE_BATCH_PKTS,
};
use crate::transport::reality::{
    parse_reality_public_key, parse_reality_short_id, BrowserFingerprint,
};
use crate::transport::reality::{RealityClientOptions, RealityTlsStream};
use crate::transport::{
    tls::TlsOptions,
    vision::{RustlsRecordStream, VisionOuterStream, VisionStream, VISION_ADDONS},
};
use crate::transport::{wrap_stream_network, wrap_stream_transport, StreamTransportOptions};
use {
    tokio::{
        io::{ReadHalf, WriteHalf},
        sync::{mpsc, Mutex},
    },
    tokio_util::sync::CancellationToken,
    uuid::Uuid,
};
pub(crate) const FLOW_NONE: u8 = 0;
pub(crate) const FLOW_VISION: u8 = 1;
pub(crate) const FLOW_VISION_443: u8 = 2;
pub(crate) fn parse_vless_flow(raw: Option<&str>) -> Option<u8> {
    let s = raw.map(str::trim).unwrap_or("");
    if s.is_empty() {
        Some(FLOW_NONE)
    } else if s.eq_ignore_ascii_case("xtls-rprx-vision") {
        Some(FLOW_VISION)
    } else if s.eq_ignore_ascii_case("xtls-rprx-vision-udp443") {
        Some(FLOW_VISION_443)
    } else {
        None
    }
}
#[cfg_attr(not(feature = "server"), allow(dead_code))]
pub(crate) struct XudpFrame {
    pub sid: u16,
    pub status: u8,
    pub addr: Option<Result<TargetAddr>>,
    pub payload_range: Option<(usize, usize)>,
    pub frame_end: usize,
}
pub(crate) enum XudpParse {
    Incomplete,
    InvalidMeta(usize),
    Ready(XudpFrame),
}
pub(crate) fn parse_xudp_frame(buf: &[u8]) -> XudpParse {
    if buf.len() < 2 {
        return XudpParse::Incomplete;
    }
    let ml = be16(buf) as usize;
    if ml < 4 {
        return XudpParse::InvalidMeta(ml);
    }
    if buf.len() < 2 + ml {
        return XudpParse::Incomplete;
    }
    let has_data = (buf[5] & 1) != 0;
    let (payload_range, frame_end) = if !has_data {
        (None, 2 + ml)
    } else if buf.len() >= 4 + ml {
        let pl = be16(&buf[2 + ml..]) as usize;
        if buf.len() >= 4 + ml + pl {
            (Some((4 + ml, pl)), 4 + ml + pl)
        } else {
            return XudpParse::Incomplete;
        }
    } else {
        return XudpParse::Incomplete;
    };
    let (sid, status) = (be16(&buf[2..4]), buf[4]);
    let addr = if matches!(status, 1 | 2) && ml > 5 && buf[6] == 2 {
        Some(TargetAddr::parse_vless_slice(&buf[7..2 + ml]).map(|(a, _)| a))
    } else {
        None
    };
    XudpParse::Ready(XudpFrame {
        sid,
        status,
        addr,
        payload_range,
        frame_end,
    })
}
struct VlessDial {
    core: OutboundCore,
    uuid: [u8; 16],
    tr: StreamTransportOptions,
    reality: Option<RealityClientOptions>,
    flow: u8,
    use_xudp: bool,
    dns: Arc<DnsResolver>,
    standby: Option<Arc<StandbyPool<VlessOuter>>>,
}
/// Handshaked VLESS carrier (TLS / REALITY [+ stream network]) before the VLESS header.
#[allow(clippy::large_enum_variant)]
enum VlessOuter {
    Vision(VisionOuterStream),
    Stream(BoxS),
}
impl VlessDial {
    fn build_hdr(&self, cmd: u8, target: Option<&TargetAddr>) -> Result<BytesMut> {
        let mut b = BytesMut::with_capacity(80);
        b.put_u8(0);
        b.put_slice(&self.uuid);
        if self.flow >= FLOW_VISION {
            b.put_u8(VISION_ADDONS.len() as u8);
            b.put_slice(VISION_ADDONS);
        } else {
            b.put_u8(0);
        }
        b.put_u8(cmd);
        if cmd != 3 {
            target
                .ok_or_else(|| anyhow!("VLESS cmd 0x{cmd:02x} needs target"))?
                .write_vless(&mut b)?;
        }
        Ok(b)
    }
    async fn connect_outer(&self, raw: BoxS, to: Duration) -> Result<VlessOuter> {
        if let Some(ro) = &self.reality {
            let rtls = RealityTlsStream::connect(raw, ro, to).await?;
            if self.flow >= FLOW_VISION {
                return Ok(VlessOuter::Vision(VisionOuterStream::Reality(rtls)));
            }
            return Ok(VlessOuter::Stream(
                wrap_stream_network(
                    Box::new(rtls),
                    &self.core.server,
                    self.core.port,
                    &self.tr,
                    true,
                    to,
                )
                .await?,
            ));
        }
        if self.flow >= FLOW_VISION {
            let o = TlsOptions {
                sni: self.tr.sni.clone(),
                alpn: self.tr.alpn.clone(),
                skip_cert_verify: self.tr.skip_cert_verify,
            };
            return Ok(VlessOuter::Vision(VisionOuterStream::Rustls(
                RustlsRecordStream::connect(raw, &o, to).await?,
            )));
        }
        Ok(VlessOuter::Stream(
            wrap_stream_transport(raw, &self.core.server, self.core.port, &self.tr, to).await?,
        ))
    }
    fn finish(&self, outer: VlessOuter, hdr: BytesMut) -> BoxS {
        match outer {
            VlessOuter::Vision(o) => Box::new(VisionStream::new(o, self.uuid, hdr)),
            VlessOuter::Stream(s) => {
                Box::new(LazyHeaderStream::new(s, hdr, RespHeaderMode::Vless(None)))
            }
        }
    }
    async fn wrap(
        &self,
        raw: BoxS,
        cmd: u8,
        target: Option<&TargetAddr>,
        to: Duration,
    ) -> Result<BoxS> {
        let hdr = self.build_hdr(cmd, target)?;
        Ok(self.finish(self.connect_outer(raw, to).await?, hdr))
    }
    async fn dial_outer(&self) -> Result<VlessOuter> {
        let tcp = self
            .core
            .dial_tcp(&self.dns, self.tr.tcp_concurrent, secs(10))
            .await?;
        self.connect_outer(Box::new(tcp), secs(10)).await
    }
    async fn dial(
        self: &Arc<Self>,
        cmd: u8,
        target: Option<&TargetAddr>,
        replenish: bool,
    ) -> Result<BoxS> {
        let hdr = self.build_hdr(cmd, target)?;
        let outer = match &self.standby {
            Some(pool) => {
                let weak = Arc::downgrade(self);
                pool.acquire(replenish, move || {
                    let d = weak.upgrade();
                    async move {
                        d.ok_or_else(|| anyhow!("VLESS outbound dropped"))?
                            .dial_outer()
                            .await
                    }
                })
                .await?
            }
            None => self.dial_outer().await?,
        };
        Ok(self.finish(outer, hdr))
    }
}
async fn run_xudp_writer(
    mut w: WriteHalf<BoxS>,
    mut rx: mpsc::Receiver<(Bytes, TargetAddr)>,
    gid: [u8; 8],
    cancel: CancellationToken,
    write_err: Arc<parking_lot::Mutex<Option<String>>>,
) {
    let mut batch = BytesMut::with_capacity(4096);
    let mut sent = false;
    while let Some(first) = recv_queued_or_wait(&mut rx, &cancel).await {
        batch.clear();
        let mut batch_cnt = 0usize;
        let mut cur = Some(first);
        while let Some((data, target)) = cur.take() {
            let is_new = !sent;
            let prev_len = batch.len();
            if encode_vless_xudp_frame(
                &mut batch,
                1,
                if is_new { 1 } else { 2 },
                &target,
                is_new.then_some(&gid),
                &data,
            )
            .is_ok()
            {
                sent = true;
                batch_cnt += 1;
            } else {
                batch.truncate(prev_len);
            }
            if batch_cnt < UDP_STREAM_WRITE_BATCH_PKTS && batch.len() < UDP_STREAM_WRITE_BATCH_BYTES
            {
                cur = rx.try_recv().ok();
            }
        }
        if batch.is_empty() {
            continue;
        }
        let res = write_or_drain(&cancel, async {
            w.write_all(&batch).await?;
            w.flush().await
        })
        .await;
        if batch.capacity() > 64 * 1024 {
            batch = BytesMut::with_capacity(4096);
        }
        if let Err(e) = res {
            *write_err.lock() = Some(format!("VLESS XUDP write failed: {e}"));
            break;
        }
    }
}
#[doc(hidden)]
pub struct XudpStreamRelay {
    rx: Mutex<(ReadHalf<BoxS>, BytesMut, TargetAddr)>,
    tx: mpsc::Sender<(Bytes, TargetAddr)>,
    write_err: Arc<parking_lot::Mutex<Option<String>>>,
    cancel: CancellationToken,
    block_443: bool,
}
impl Drop for XudpStreamRelay {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
impl XudpStreamRelay {
    pub fn new(stream: BoxS, initial_target: TargetAddr, block_443: bool) -> Self {
        let (r, w) = tokio::io::split(stream);
        let (tx, wrx) = mpsc::channel(UDP_STREAM_WRITER_QUEUE_CAP);
        let write_err = Arc::new(parking_lot::Mutex::new(None));
        let cancel = CancellationToken::new();
        let gid: [u8; 8] = rand::random();
        tokio::spawn(run_xudp_writer(
            w,
            wrx,
            gid,
            cancel.clone(),
            write_err.clone(),
        ));
        Self {
            rx: Mutex::new((r, BytesMut::with_capacity(16 * 1024), initial_target)),
            tx,
            write_err,
            cancel,
            block_443,
        }
    }
}
#[async_trait]
impl PacketRelay for XudpStreamRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        if self.block_443 && target.port() == 443 {
            bail!("XTLS Vision blocks UDP 443; use xtls-rprx-vision-udp443");
        }
        if data.len() > u16::MAX as usize {
            bail!("XUDP > 65535B");
        }
        if let TargetAddr::Domain(d, _) = target {
            if d.trim().is_empty() || d.len() > 255 {
                bail!("invalid VLESS domain: {d}");
            }
        }
        if self
            .tx
            .send((Bytes::copy_from_slice(data), target.clone()))
            .await
            .is_err()
        {
            let msg = self
                .write_err
                .lock()
                .clone()
                .unwrap_or_else(|| "VLESS XUDP writer closed".to_string());
            bail!("{msg}");
        }
        Ok(data.len())
    }
    async fn recv_from(&self, out: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let (r, buf, last_addr) = &mut *self.rx.lock().await;
        loop {
            match parse_xudp_frame(buf) {
                XudpParse::InvalidMeta(ml) => bail!("XUDP meta {ml} < 4"),
                XudpParse::Ready(f) => {
                    if f.status == 3 {
                        buf.advance(f.frame_end);
                        bail!("VLESS XUDP closed");
                    }
                    let addr = match f.addr {
                        Some(Ok(a)) => {
                            *last_addr = a.clone();
                            a
                        }
                        Some(Err(e)) => {
                            buf.advance(f.frame_end);
                            return Err(e);
                        }
                        None => last_addr.clone(),
                    };
                    if matches!(f.status, 1 | 2) {
                        if let Some((po, pl)) = f.payload_range {
                            let n = copy_out(&buf[po..po + pl], out);
                            buf.advance(f.frame_end);
                            return Ok((n, addr));
                        }
                    }
                    buf.advance(f.frame_end);
                    continue;
                }
                XudpParse::Incomplete => {}
            }
            if buf.is_empty() {
                if buf.capacity() > 64 * 1024 {
                    *buf = BytesMut::with_capacity(16 * 1024);
                } else {
                    buf.clear();
                }
            }
            buf.reserve(8192);
            if r.read_buf(buf).await? == 0 {
                bail!("VLESS XUDP closed");
            }
        }
    }
}
pub struct VlessOutbound {
    p: Arc<VlessDial>,
}
impl Drop for VlessOutbound {
    fn drop(&mut self) {
        if let Some(pool) = &self.p.standby {
            pool.close();
        }
    }
}
impl VlessOutbound {
    #[allow(clippy::type_complexity)]
    pub(crate) fn validate_config(
        cfg: &ProxyConfig,
        conc: bool,
    ) -> Result<(
        [u8; 16],
        StreamTransportOptions,
        Option<RealityClientOptions>,
        u8,
        bool,
    )> {
        let u = cfg.uuid.as_deref().unwrap_or("");
        let parsed =
            Uuid::parse_str(u.trim()).map_err(|e| anyhow!("invalid VLESS UUID '{u}': {e}"))?;
        let flow = parse_vless_flow(cfg.flow.as_deref()).ok_or_else(|| {
            anyhow!(
                "VLESS '{}' unsupported flow '{}'",
                cfg.name,
                cfg.flow.as_deref().unwrap_or("")
            )
        })?;
        let tr = StreamTransportOptions::from_proxy_with_concurrency(
            cfg,
            cfg.reality_opts.is_some(),
            conc,
        );
        tr.validate_network()?;
        let reality = cfg
            .reality_opts
            .as_ref()
            .map(|ro| -> Result<_> {
                Ok(RealityClientOptions {
                    sni: tr.sni.clone(),
                    alpn: tr.alpn.clone(),
                    public_key: parse_reality_public_key(&ro.public_key)
                        .map_err(|e| anyhow!("VLESS '{}' pk: {e}", cfg.name))?,
                    short_id: parse_reality_short_id(&ro.short_id)
                        .map_err(|e| anyhow!("VLESS '{}' sid: {e}", cfg.name))?,
                    fingerprint: BrowserFingerprint::from_opt(cfg.client_fingerprint.as_deref()),
                })
            })
            .transpose()?;
        if flow >= FLOW_VISION && !matches!(tr.network.as_str(), "" | "tcp") {
            bail!("VLESS '{}' Vision needs TCP", cfg.name);
        }
        if flow >= FLOW_VISION && reality.is_none() && !tr.tls {
            bail!("VLESS '{}' Vision needs TLS/REALITY", cfg.name);
        }
        let use_xudp = match cfg
            .packet_encoding
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("xudp") => true,
            None | Some("" | "none") => flow >= FLOW_VISION,
            Some(o) => bail!("VLESS '{}' bad packet-encoding '{o}'", cfg.name),
        };
        Ok((*parsed.as_bytes(), tr, reality, flow, use_xudp))
    }
    pub fn from_config_with_concurrency(
        cfg: &ProxyConfig,
        dns: Arc<DnsResolver>,
        conc: bool,
    ) -> Result<Arc<Self>> {
        let (uuid, tr, reality, flow, use_xudp) = Self::validate_config(cfg, conc)?;
        let standby = pre_connect_limits(cfg, &tr, reality.is_some()).map(StandbyPool::new);
        Ok(Arc::new(Self {
            p: Arc::new(VlessDial {
                core: OutboundCore::from_config(cfg, true),
                uuid,
                tr,
                reality,
                flow,
                use_xudp,
                dns,
                standby,
            }),
        }))
    }
}
#[async_trait]
impl OutboundHandler for VlessOutbound {
    impl_outbound_core!(relay p.core, "Vless");
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        Ok(self.p.core.lazy_tcp(
            self.p
                .dial(1, Some(&meta.target_addr()), !is_delay_probe(meta))
                .await?,
        ))
    }
    async fn dial_tcp_over(&self, s: BoxS, meta: &Metadata) -> Result<DialedTcp> {
        Ok(self.p.core.lazy_tcp(
            self.p
                .wrap(s, 1, Some(&meta.target_addr()), secs(10))
                .await?,
        ))
    }
    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        self.p.core.require_udp("VLESS")?;
        let (target, b443) = (meta.target_addr(), self.p.flow == FLOW_VISION);
        if b443 && target.port() == 443 {
            bail!("XTLS Vision blocks UDP 443; use xtls-rprx-vision-udp443");
        }
        if self.p.use_xudp {
            let relay = XudpStreamRelay::new(self.p.dial(3, None, true).await?, target, b443);
            return Ok(DialedUdp::simple(Arc::new(relay), &self.p.core.name));
        }
        let mut init = self.p.dial(2, Some(&target), true).await?;
        init.flush().await?;
        let p = self.p.clone();
        let dialer: SubstreamDialer<BoxS> = Box::new(move |t| {
            let p = p.clone();
            Box::pin(async move {
                let mut s = p.dial(2, Some(&t), true).await?;
                s.flush().await?;
                Ok(s)
            })
        });
        let r = PerTargetStreamUdpRelay::new_with_initial(
            dialer,
            target,
            init,
            true,
            u16::MAX as usize,
            "VLESS",
        );
        Ok(DialedUdp::simple(Arc::new(r), &self.p.core.name))
    }
}
