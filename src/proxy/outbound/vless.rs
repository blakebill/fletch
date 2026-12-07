use super::PerTargetStreamUdpRelay;
use crate::{common::{stream::BoxedStream, Metadata, TargetAddr}, config::ProxyConfig, dns::DnsResolver};
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
use crate::transport::{
    delegate_async_io, reality::{parse_reality_public_key, parse_reality_short_id, BrowserFingerprint, RealityClientOptions, RealityTlsStream},
    tcp::dial_proxy_tcp, tls::TlsOptions, vision::{RustlsRecordStream, VisionOuterStream, VisionStream, VISION_ADDONS},
    wrap_stream_transport, LazyHeaderStream, RespHeaderMode, StreamTransportOptions,
};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use bytes::{Buf, BufMut, BytesMut};
use std::{sync::Arc, time::Duration};
use tokio::{io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf}, sync::Mutex};
use uuid::Uuid;

pub struct VlessStream(LazyHeaderStream<BoxedStream>);
impl VlessStream {
    pub fn new(inner: BoxedStream) -> Self { Self::with_request_header(inner, BytesMut::new()) }
    pub fn with_request_header(inner: BoxedStream, req_header: BytesMut) -> Self {
        Self(LazyHeaderStream::new(inner, req_header, RespHeaderMode::Vless { skip_addons: None }))
    }
}
delegate_async_io!(VlessStream, 0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VlessFlow { None, Vision { allow_udp_443: bool } }
impl VlessFlow {
    fn is_vision(self) -> bool { matches!(self, Self::Vision { .. }) }
    fn blocks_udp_443(self) -> bool { matches!(self, Self::Vision { allow_udp_443: false }) }
}
#[derive(Clone)]
struct VlessDialParams {
    server: String, port: u16, uuid: [u8; 16], transport: StreamTransportOptions,
    reality: Option<RealityClientOptions>, flow: VlessFlow, use_xudp: bool, dns: Arc<DnsResolver>,
}
impl VlessDialParams {
    fn build_header(&self, cmd: u8, target: Option<&TargetAddr>) -> Result<BytesMut> {
        let mut buf = BytesMut::with_capacity(80);
        buf.put_u8(0); buf.put_slice(&self.uuid);
        if self.flow.is_vision() { buf.put_u8(VISION_ADDONS.len() as u8); buf.put_slice(VISION_ADDONS); } else { buf.put_u8(0); }
        buf.put_u8(cmd);
        if cmd != 0x03 { target.ok_or_else(|| anyhow!("VLESS cmd 0x{cmd:02x} requires target"))?.write_vless(&mut buf)?; }
        Ok(buf)
    }
    async fn wrap_vless_stream(&self, raw: BoxedStream, cmd: u8, target: Option<&TargetAddr>, timeout: Duration) -> Result<BoxedStream> {
        let hdr = self.build_header(cmd, target)?;
        if let Some(ro) = &self.reality {
            let rtls = RealityTlsStream::connect(raw, ro, timeout).await?;
            if self.flow.is_vision() { return Ok(Box::new(VisionStream::new(VisionOuterStream::Reality(rtls), self.uuid, hdr))); }
            let mut sub_tr = self.transport.clone(); sub_tr.tls = false;
            let s = wrap_stream_transport(Box::new(rtls), &self.server, self.port, &sub_tr, timeout).await?;
            return Ok(Box::new(VlessStream::with_request_header(s, hdr)));
        }
        if self.flow.is_vision() {
            let opts = TlsOptions { sni: self.transport.sni.clone(), alpn: self.transport.alpn.clone(), skip_cert_verify: self.transport.skip_cert_verify };
            return Ok(Box::new(VisionStream::new(VisionOuterStream::Rustls(RustlsRecordStream::connect(raw, &opts, timeout).await?), self.uuid, hdr)));
        }
        Ok(Box::new(VlessStream::with_request_header(wrap_stream_transport(raw, &self.server, self.port, &self.transport, timeout).await?, hdr)))
    }
    async fn dial_vless_stream(&self, cmd: u8, target: Option<&TargetAddr>) -> Result<BoxedStream> {
        let timeout = Duration::from_secs(10);
        let tcp = dial_proxy_tcp(&self.dns, &self.server, self.port, self.transport.tcp_concurrent, timeout).await?;
        self.wrap_vless_stream(Box::new(tcp), cmd, target, timeout).await
    }
}

// ==================== Zero-Alloc, Cancel-Safe XUDP (Mux.Cool) Relay ====================
struct XudpRx { r: ReadHalf<BoxedStream>, buf: BytesMut, last_addr: TargetAddr }
struct XudpStreamRelay {
    rx: Mutex<XudpRx>, tx: Mutex<(WriteHalf<BoxedStream>, BytesMut, bool)>, global_id: [u8; 8], block_udp_443: bool,
}
impl XudpStreamRelay {
    fn new(stream: BoxedStream, initial_target: TargetAddr, block_udp_443: bool) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self {
            rx: Mutex::new(XudpRx { r, buf: BytesMut::with_capacity(16 * 1024), last_addr: initial_target }),
            tx: Mutex::new((w, BytesMut::with_capacity(2048), false)), global_id: rand::random(), block_udp_443,
        }
    }
}

#[async_trait]
impl PacketRelay for XudpStreamRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        if self.block_udp_443 && target.port() == 443 {
            bail!("XTLS Vision blocks UDP port 443 (QUIC); use flow xtls-rprx-vision-udp443 to allow");
        }
        if data.len() > u16::MAX as usize { bail!("XUDP datagram > 65535B"); }
        let (w, buf, sent) = &mut *self.tx.lock().await;
        let is_new = !*sent;
        buf.clear(); buf.reserve(280 + data.len());
        buf.put_slice(&[0, 0, 0, 1, if is_new { 0x01 } else { 0x02 }, 0x01, 0x02]);
        target.write_vless(buf)?;
        if is_new { buf.put_slice(&self.global_id); }
        let mlen = (buf.len() - 2) as u16;
        buf[0..2].copy_from_slice(&mlen.to_be_bytes());
        buf.put_u16(data.len() as u16); buf.put_slice(data);
        w.write_all(buf).await?; w.flush().await?;
        *sent = true;
        Ok(data.len())
    }

    async fn recv_from(&self, out: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let st = &mut *self.rx.lock().await;
        loop {
            if st.buf.len() >= 2 {
                let mlen = u16::from_be_bytes([st.buf[0], st.buf[1]]) as usize;
                if mlen < 4 { bail!("XUDP frame metadata length {mlen} < 4"); }
                if st.buf.len() >= 2 + mlen {
                    let has_data = (st.buf[5] & 0x01) != 0;
                    let complete = if !has_data { Some((0, 0, 2 + mlen)) } else if st.buf.len() >= 4 + mlen {
                        let plen = u16::from_be_bytes([st.buf[2 + mlen], st.buf[3 + mlen]]) as usize;
                        (st.buf.len() >= 4 + mlen + plen).then_some((4 + mlen, plen, 4 + mlen + plen))
                    } else { None };
                    if let Some((poff, plen, fend)) = complete {
                        let status = st.buf[4];
                        if status == 0x03 { st.buf.advance(fend); bail!("VLESS XUDP relay closed"); }
                        let addr = if matches!(status, 0x01 | 0x02) && mlen > 5 && st.buf[6] == 0x02 {
                            let (a, _) = TargetAddr::parse_vless_slice(&st.buf[7..2 + mlen])?; st.last_addr = a.clone(); a
                        } else { st.last_addr.clone() };
                        if matches!(status, 0x01 | 0x02) && has_data {
                            let n = plen.min(out.len()); out[..n].copy_from_slice(&st.buf[poff..poff + n]);
                            st.buf.advance(fend); return Ok((n, addr));
                        }
                        st.buf.advance(fend); continue;
                    }
                }
            }
            st.buf.reserve(8192);
            if st.r.read_buf(&mut st.buf).await? == 0 { bail!("VLESS XUDP relay closed"); }
        }
    }
}

// ==================== VlessOutbound ====================
pub struct VlessOutbound { name: String, params: VlessDialParams, udp: bool, history: DelayHistory }

impl VlessOutbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Result<Arc<Self>> {
        Self::from_config_with_concurrency(cfg, dns, true)
    }

    pub fn from_config_with_concurrency(cfg: &ProxyConfig, dns: Arc<DnsResolver>, tcp_concurrent: bool) -> Result<Arc<Self>> {
        let uuid_str = cfg.uuid.as_deref().unwrap_or("");
        let parsed = Uuid::parse_str(uuid_str.trim()).map_err(|e| anyhow!("invalid VLESS UUID '{uuid_str}': {e}"))?;
        let flow = match cfg.flow.as_deref().map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            None | Some("") => VlessFlow::None,
            Some("xtls-rprx-vision") => VlessFlow::Vision { allow_udp_443: false },
            Some("xtls-rprx-vision-udp443") => VlessFlow::Vision { allow_udp_443: true },
            Some(other) => bail!("VLESS proxy '{}' specifies unsupported flow '{other}'", cfg.name),
        };
        let transport = StreamTransportOptions::from_proxy_with_concurrency(cfg, cfg.reality_opts.is_some(), tcp_concurrent);
        transport.validate_network()?;
        let reality = cfg.reality_opts.as_ref().map(|ro| -> Result<_> {
            Ok(RealityClientOptions {
                sni: transport.sni.clone(), alpn: transport.alpn.clone(),
                public_key: parse_reality_public_key(&ro.public_key).map_err(|e| anyhow!("VLESS '{}' reality public-key: {e}", cfg.name))?,
                short_id: parse_reality_short_id(&ro.short_id).map_err(|e| anyhow!("VLESS '{}' reality short-id: {e}", cfg.name))?,
                fingerprint: BrowserFingerprint::from_opt(cfg.client_fingerprint.as_deref()),
            })
        }).transpose()?;
        if flow.is_vision() && !matches!(transport.network.as_str(), "" | "tcp") {
            bail!("VLESS proxy '{}' XTLS Vision requires TCP transport (got '{}')", cfg.name, transport.network);
        }
        if flow.is_vision() && reality.is_none() && !transport.tls {
            bail!("VLESS proxy '{}' XTLS Vision requires TLS or REALITY", cfg.name);
        }
        let use_xudp = match cfg.packet_encoding.as_deref().map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("xudp") => true, None | Some("" | "none") => flow.is_vision(),
            Some(other) => bail!("VLESS proxy '{}' specifies unsupported packet-encoding '{other}'", cfg.name),
        };
        Ok(Arc::new(Self {
            name: cfg.name.clone(), udp: cfg.udp.unwrap_or(true), history: DelayHistory::default(),
            params: VlessDialParams { server: cfg.server.clone(), port: cfg.port, uuid: *parsed.as_bytes(), transport, reality, flow, use_xudp, dns },
        }))
    }
}

#[async_trait]
impl OutboundHandler for VlessOutbound {
    fn name(&self) -> &str { &self.name }
    fn proto_type(&self) -> &str { "Vless" }
    fn support_udp(&self) -> bool { self.udp }
    fn delay_history(&self) -> Option<&DelayHistory> { Some(&self.history) }
    fn relay_endpoint(&self, _: &Metadata) -> Option<(String, u16)> { Some((self.params.server.clone(), self.params.port)) }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let stream = self.params.dial_vless_stream(0x01, Some(&meta.target_addr())).await?;
        Ok(DialedTcp { stream, chain: vec![self.name.clone()], needs_handshake_on_first_write: true })
    }
    async fn dial_tcp_over(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        let wrapped = self.params.wrap_vless_stream(stream, 0x01, Some(&meta.target_addr()), Duration::from_secs(10)).await?;
        Ok(DialedTcp { stream: wrapped, chain: vec![self.name.clone()], needs_handshake_on_first_write: true })
    }
    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        if !self.udp { bail!("UDP disabled on VLESS outbound '{}'", self.name); }
        let target = meta.target_addr();
        if self.params.flow.blocks_udp_443() && target.port() == 443 {
            bail!("XTLS Vision blocks UDP port 443 (QUIC); use flow xtls-rprx-vision-udp443 to allow");
        }
        if self.params.use_xudp {
            let s = self.params.dial_vless_stream(0x03, None).await?;
            return Ok(DialedUdp::simple(Arc::new(XudpStreamRelay::new(s, target, self.params.flow.blocks_udp_443())), &self.name));
        }
        let mut init = self.params.dial_vless_stream(0x02, Some(&target)).await?; init.flush().await?;
        let p = self.params.clone();
        let dialer = Box::new(move |t: TargetAddr| {
            let p = p.clone();
            Box::pin(async move { let mut s = p.dial_vless_stream(0x02, Some(&t)).await?; s.flush().await?; Ok(s) })
                as std::pin::Pin<Box<dyn std::future::Future<Output = Result<BoxedStream>> + Send>>
        });
        Ok(DialedUdp::simple(Arc::new(PerTargetStreamUdpRelay::new_with_initial(dialer, target, init, true, u16::MAX as usize, "VLESS")), &self.name))
    }
}
