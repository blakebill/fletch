use super::{prelude::*, PerTargetStreamUdpRelay, SubstreamDialer};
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
        sync::Mutex,
    },
    uuid::Uuid,
};
pub type VlessStream = LazyHeaderStream<BoxS>;
const FLOW_NONE: u8 = 0;
const FLOW_VISION: u8 = 1;
const FLOW_VISION_443: u8 = 2;
struct VlessDial {
    core: OutboundCore,
    uuid: [u8; 16],
    tr: StreamTransportOptions,
    reality: Option<RealityClientOptions>,
    flow: u8,
    use_xudp: bool,
    dns: Arc<DnsResolver>,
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
    async fn wrap(
        &self,
        raw: BoxS,
        cmd: u8,
        target: Option<&TargetAddr>,
        to: Duration,
    ) -> Result<BoxS> {
        let hdr = self.build_hdr(cmd, target)?;
        let mk = |s, h| Box::new(LazyHeaderStream::new(s, h, RespHeaderMode::Vless(None))) as BoxS;
        if let Some(ro) = &self.reality {
            let rtls = RealityTlsStream::connect(raw, ro, to).await?;
            if self.flow >= FLOW_VISION {
                return Ok(Box::new(VisionStream::new(
                    VisionOuterStream::Reality(rtls),
                    self.uuid,
                    hdr,
                )));
            }
            return Ok(mk(
                wrap_stream_network(
                    Box::new(rtls),
                    &self.core.server,
                    self.core.port,
                    &self.tr,
                    true,
                    to,
                )
                .await?,
                hdr,
            ));
        }
        if self.flow >= FLOW_VISION {
            let o = TlsOptions {
                sni: self.tr.sni.clone(),
                alpn: self.tr.alpn.clone(),
                skip_cert_verify: self.tr.skip_cert_verify,
            };
            return Ok(Box::new(VisionStream::new(
                VisionOuterStream::Rustls(RustlsRecordStream::connect(raw, &o, to).await?),
                self.uuid,
                hdr,
            )));
        }
        Ok(mk(
            wrap_stream_transport(raw, &self.core.server, self.core.port, &self.tr, to).await?,
            hdr,
        ))
    }
    async fn dial(&self, cmd: u8, target: Option<&TargetAddr>) -> Result<BoxS> {
        let tcp = dial_proxy_tcp(
            &self.dns,
            &self.core.server,
            self.core.port,
            self.tr.tcp_concurrent,
            secs(10),
        )
        .await?;
        self.wrap(Box::new(tcp), cmd, target, secs(10)).await
    }
}
async fn drain_buf(w: &mut WriteHalf<BoxS>, buf: &mut BytesMut) -> Result<()> {
    while !buf.is_empty() {
        let n = w.write(buf).await?;
        if n == 0 {
            bail!("XUDP write zero");
        }
        buf.advance(n);
    }
    Ok(())
}
struct XudpStreamRelay {
    rx: Mutex<(ReadHalf<BoxS>, BytesMut, TargetAddr)>,
    tx: Mutex<(WriteHalf<BoxS>, BytesMut, bool)>,
    gid: [u8; 8],
    block_443: bool,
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
        let (w, buf, sent) = &mut *self.tx.lock().await;
        drain_buf(w, buf).await?;
        let is_new = !*sent;
        buf.reserve(280 + data.len());
        buf.put_slice(&[0, 0, 0, 1, if is_new { 1 } else { 2 }, 1, 2]);
        if let Err(e) = target.write_vless(buf) {
            buf.clear();
            return Err(e);
        }
        if is_new {
            buf.put_slice(&self.gid);
        }
        let ml = (buf.len() - 2) as u16;
        buf[0..2].copy_from_slice(&ml.to_be_bytes());
        buf.put_u16(data.len() as u16);
        buf.put_slice(data);
        *sent = true;
        drain_buf(w, buf).await?;
        w.flush().await?;
        Ok(data.len())
    }
    async fn recv_from(&self, out: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let (r, buf, last_addr) = &mut *self.rx.lock().await;
        loop {
            if buf.len() >= 2 {
                let ml = be16(buf) as usize;
                if ml < 4 {
                    bail!("XUDP meta {ml} < 4");
                }
                if buf.len() >= 2 + ml {
                    let has_data = (buf[5] & 1) != 0;
                    let done = if !has_data {
                        Some((0, 0, 2 + ml))
                    } else if buf.len() >= 4 + ml {
                        let pl = be16(&buf[2 + ml..]) as usize;
                        (buf.len() >= 4 + ml + pl).then_some((4 + ml, pl, 4 + ml + pl))
                    } else {
                        None
                    };
                    if let Some((po, pl, fend)) = done {
                        let status = buf[4];
                        if status == 3 {
                            buf.advance(fend);
                            bail!("VLESS XUDP closed");
                        }
                        let addr = if matches!(status, 1 | 2) && ml > 5 && buf[6] == 2 {
                            match TargetAddr::parse_vless_slice(&buf[7..2 + ml]) {
                                Ok((a, _)) => {
                                    *last_addr = a.clone();
                                    a
                                }
                                Err(e) => {
                                    buf.advance(fend);
                                    return Err(e);
                                }
                            }
                        } else {
                            last_addr.clone()
                        };
                        if matches!(status, 1 | 2) && has_data {
                            let n = copy_out(&buf[po..po + pl], out);
                            buf.advance(fend);
                            return Ok((n, addr));
                        }
                        buf.advance(fend);
                        continue;
                    }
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
impl VlessOutbound {
    pub fn from_config_with_concurrency(
        cfg: &ProxyConfig,
        dns: Arc<DnsResolver>,
        conc: bool,
    ) -> Result<Arc<Self>> {
        let u = cfg.uuid.as_deref().unwrap_or("");
        let parsed =
            Uuid::parse_str(u.trim()).map_err(|e| anyhow!("invalid VLESS UUID '{u}': {e}"))?;
        let flow = match cfg
            .flow
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("") => FLOW_NONE,
            Some("xtls-rprx-vision") => FLOW_VISION,
            Some("xtls-rprx-vision-udp443") => FLOW_VISION_443,
            Some(o) => bail!("VLESS '{}' unsupported flow '{o}'", cfg.name),
        };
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
        Ok(Arc::new(Self {
            p: Arc::new(VlessDial {
                core: OutboundCore::from_config(cfg, true),
                uuid: *parsed.as_bytes(),
                tr,
                reality,
                flow,
                use_xudp,
                dns,
            }),
        }))
    }
}
#[async_trait]
impl OutboundHandler for VlessOutbound {
    impl_outbound_core!(relay p.core, "Vless");
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        Ok(self
            .p
            .core
            .lazy_tcp(self.p.dial(1, Some(&meta.target_addr())).await?))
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
            let (r, w) = tokio::io::split(self.p.dial(3, None).await?);
            let relay = XudpStreamRelay {
                rx: Mutex::new((r, BytesMut::with_capacity(16 * 1024), target)),
                tx: Mutex::new((w, BytesMut::with_capacity(2048), false)),
                gid: rand::random(),
                block_443: b443,
            };
            return Ok(DialedUdp::simple(Arc::new(relay), &self.p.core.name));
        }
        let mut init = self.p.dial(2, Some(&target)).await?;
        init.flush().await?;
        let p = self.p.clone();
        let dialer: SubstreamDialer<BoxS> = Box::new(move |t| {
            let p = p.clone();
            Box::pin(async move {
                let mut s = p.dial(2, Some(&t)).await?;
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
