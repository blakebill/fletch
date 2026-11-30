use crate::common::{Metadata, TargetAddr};
use crate::config::ProxyConfig;
use crate::dns::{create_std_udp_socket_for_ip, DnsResolver};
use crate::proxy::outbound::hysteria2::{QuicBiStream, SalamanderUdpSocket};
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
use crate::transport::tls::{build_rustls_client_config, TlsOptions};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{Endpoint, EndpointConfig, TransportConfig};
use quinn_proto::congestion::{BbrConfig, CubicConfig, NewRenoConfig};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex};
use uuid::Uuid;

const TUIC_V5_VER: u8 = 0x05;
const CMD_AUTHENTICATE: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_PACKET: u8 = 0x02;
const CMD_DISSOCIATE: u8 = 0x03;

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
    conn: Mutex<Option<Arc<TuicConnState>>>,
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
            conn: Mutex::new(None),
            next_assoc_id: AtomicU16::new(1),
            history: DelayHistory::default(),
        }))
    }

    async fn get_connection(&self) -> Result<Arc<TuicConnState>> {
        let mut guard = self.conn.lock().await;
        if let Some(st) = guard.as_ref() {
            if st.conn.close_reason().is_none() {
                return Ok(st.clone());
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
        transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        match self.congestion.trim().to_ascii_lowercase().as_str() {
            "cubic" => {
                transport.congestion_controller_factory(Arc::new(CubicConfig::default()));
            }
            "new_reno" | "newreno" => {
                transport.congestion_controller_factory(Arc::new(NewRenoConfig::default()));
            }
            _ => {
                transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
            }
        }
        client_cfg.transport_config(Arc::new(transport));

        let std_udp = create_std_udp_socket_for_ip(remote.is_ipv6(), remote.ip().is_loopback())?;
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
        *guard = Some(st.clone());
        Ok(st)
    }

    async fn invalidate_connection(&self, failed: &Arc<TuicConnState>) {
        let mut guard = self.conn.lock().await;
        if guard
            .as_ref()
            .map(|cur| Arc::ptr_eq(cur, failed))
            .unwrap_or(false)
        {
            *guard = None;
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
            let (mut send, recv) = match st.conn.open_bi().await {
                Ok(pair) => pair,
                Err(e) => {
                    self.invalidate_connection(&st).await;
                    last_err = Some(e.into());
                    if attempt == 0 {
                        continue;
                    }
                    break;
                }
            };
            if let Err(e) = send.write_all(&hdr_bytes).await {
                self.invalidate_connection(&st).await;
                last_err = Some(e.into());
                if attempt == 0 {
                    continue;
                }
                break;
            }
            return Ok(DialedTcp::simple(
                Box::new(QuicBiStream { send, recv }),
                &self.name,
            ));
        }
        Err(last_err.unwrap_or_else(|| anyhow!("TUIC TCP dial failed")))
    }

    async fn dial_udp(&self, _meta: &Metadata) -> Result<DialedUdp> {
        let mut st = self.get_connection().await?;
        if st.conn.close_reason().is_some() {
            self.invalidate_connection(&st).await;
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
