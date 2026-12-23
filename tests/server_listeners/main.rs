#[path = "../common/mod.rs"]
mod common;

mod halo_carriers;
mod halo_resilience;
mod halo_v020_v022;
mod protocols;

use base64::{engine::general_purpose as b64, Engine};
use common::{start_tcp_echo_server, start_udp_echo_server};
use fletch::{
    cli::{generate_keygen_output, CliArgs, KeygenCommand},
    common::{Metadata, Network, TargetAddr},
    config::{parse_and_validate_yaml, ProxyConfig},
    dns::DnsResolver,
    geodata::GeoDatabase,
    inbound::LiveInboundRebinder,
    init_crypto_provider,
    proxy::{outbound::build_outbound, OutboundHandler},
    transport::{
        reality::{parse_reality_key, x25519_basepoint},
        tls::{build_rustls_server_config, connect_tls, ServerTlsOptions, TlsOptions},
    },
    tunnel::Tunnel,
};
use std::{
    net::{SocketAddr, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

fn free_port() -> u16 {
    static USED: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
    for _ in 0..256 {
        let tcp = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        let mut used = USED.lock().unwrap();
        if !used.contains(&port) && StdUdpSocket::bind(("127.0.0.1", port)).is_ok() {
            used.push(port);
            return port;
        }
    }
    panic!("failed to reserve shared TCP/UDP port");
}

struct ServerTestHarness {
    _sdir: tempfile::TempDir,
    _cdir: tempfile::TempDir,
    tun: Arc<Tunnel>,
    rb: Arc<LiveInboundRebinder>,
    sd: CancellationToken,
    dns: Arc<DnsResolver>,
}

impl ServerTestHarness {
    async fn start(yaml: &str) -> Self {
        init_crypto_provider();
        let sdir = tempfile::tempdir().unwrap();
        let cfg = parse_and_validate_yaml(yaml).expect("valid server YAML");
        let tun = Tunnel::from_config(cfg.clone(), sdir.path()).expect("init tunnel");
        let sd = CancellationToken::new();
        let rb = LiveInboundRebinder::new(&tun, sdir.path().to_path_buf(), sd.clone(), false);
        tun.set_inbound_rebinder(rb.clone());
        rb.sync_listeners(&cfg.listeners, cfg.ipv6)
            .await
            .expect("start server listeners");
        let cdir = tempfile::tempdir().unwrap();
        let dns = DnsResolver::new(
            &Default::default(),
            &Default::default(),
            Arc::new(GeoDatabase::open(cdir.path())),
            false,
        );
        Self {
            _sdir: sdir,
            _cdir: cdir,
            tun,
            rb,
            sd,
            dns,
        }
    }

    fn outbound(&self, yaml: &str) -> Arc<dyn OutboundHandler> {
        let cfg: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        build_outbound(&cfg, self.dns.clone(), true).unwrap()
    }

    async fn assert_tcp(&self, yaml: &str, echo: SocketAddr, msg: &[u8]) {
        assert_tcp_echo(&self.outbound(yaml), echo, msg).await;
    }

    async fn assert_tcp_udp(
        &self,
        yaml: &str,
        tcp_echo: SocketAddr,
        udp_echo: SocketAddr,
        tcp_msg: &[u8],
        udp_msg: &[u8],
    ) -> Arc<dyn OutboundHandler> {
        let ob = self.outbound(yaml);
        assert_tcp_echo(&ob, tcp_echo, tcp_msg).await;
        assert_udp_echo(&ob, udp_echo, udp_msg).await;
        ob
    }

    async fn shutdown(self) {
        self.sd.cancel();
        self.rb.shutdown_all().await;
    }
}

async fn assert_tcp_echo(ob: &Arc<dyn OutboundHandler>, echo_addr: SocketAddr, payload: &[u8]) {
    let meta = Metadata::from_target(Network::Tcp, "Test", None, TargetAddr::Ip(echo_addr));
    let mut s = ob.dial_tcp(&meta).await.expect("dial_tcp").stream;
    s.write_all(payload).await.expect("write");
    s.flush().await.expect("flush");
    let mut got = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut got))
        .await
        .expect("tcp echo timeout")
        .expect("tcp echo read");
    assert_eq!(got, payload);
    let _ = s.shutdown().await;
}

async fn assert_udp_echo(ob: &Arc<dyn OutboundHandler>, echo_addr: SocketAddr, payload: &[u8]) {
    let target = TargetAddr::Ip(echo_addr);
    let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
    let relay = ob.dial_udp(&meta).await.expect("dial_udp").conn;
    let mut buf = vec![0u8; payload.len().max(65535)];
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        relay.send_to(payload, &target).await.expect("udp send_to");
        if let Ok(res) =
            tokio::time::timeout(Duration::from_millis(250), relay.recv_from(&mut buf)).await
        {
            let (n, _src) = res.expect("udp echo recv");
            if &buf[..n] == payload {
                return;
            }
        }
    }
    panic!("udp echo timeout after retries ({}B)", payload.len());
}

async fn assert_tcp_closed_or_err(ob: &Arc<dyn OutboundHandler>, dst: SocketAddr) {
    let meta = Metadata::from_target(Network::Tcp, "Test", None, TargetAddr::Ip(dst));
    if let Ok(d) = ob.dial_tcp(&meta).await {
        let mut s = d.stream;
        let _ = s.write_all(b"ping").await;
        let _ = s.flush().await;
        let mut b = [0u8; 16];
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(3), s.read(&mut b)).await,
            Ok(Ok(0)) | Ok(Err(_))
        ));
    }
}

// ==================== Shared Helpers for H1, H2, H3 & J1 Tests ====================

const TEST_UDP_PASS: u8 = 0;
const TEST_UDP_DROP35: u8 = 1;
const TEST_UDP_DROP_ALL: u8 = 2;

struct SplitHaloFaultProxy {
    port: u16,
    udp_up_port: Arc<std::sync::atomic::AtomicU16>,
    udp_mode: Arc<std::sync::atomic::AtomicU8>,
    udp_seq: Arc<std::sync::atomic::AtomicU32>,
    tcp_block: Arc<std::sync::atomic::AtomicBool>,
    tcp_kill_gen: Arc<std::sync::atomic::AtomicU64>,
    tcp_kill_notify: Arc<tokio::sync::Notify>,
    sd: CancellationToken,
}

impl SplitHaloFaultProxy {
    async fn start(udp_srv_port: u16, tcp_srv_port: u16) -> Self {
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};
        use tokio::net::UdpSocket;

        let port = free_port();
        let udp_up_port = Arc::new(AtomicU16::new(udp_srv_port));
        let udp_mode = Arc::new(AtomicU8::new(TEST_UDP_PASS));
        let udp_seq = Arc::new(AtomicU32::new(0));
        let tcp_block = Arc::new(AtomicBool::new(false));
        let tcp_kill_gen = Arc::new(AtomicU64::new(0));
        let tcp_kill_notify = Arc::new(tokio::sync::Notify::new());
        let sd = CancellationToken::new();

        // Controllable TCP forwarder (H2 path)
        let tcp_ln = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let tcp_srv_addr: SocketAddr = ([127, 0, 0, 1], tcp_srv_port).into();
        {
            let (sd_t, blk, kgen, knot) = (
                sd.clone(),
                tcp_block.clone(),
                tcp_kill_gen.clone(),
                tcp_kill_notify.clone(),
            );
            tokio::spawn(async move {
                loop {
                    let (mut cli, _) = tokio::select! {
                        _ = sd_t.cancelled() => break,
                        r = tcp_ln.accept() => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    if blk.load(Ordering::Acquire) {
                        drop(cli);
                        continue;
                    }
                    let my_gen = kgen.load(Ordering::Acquire);
                    let (sd_c, kgen_c, knot_c) = (sd_t.clone(), kgen.clone(), knot.clone());
                    tokio::spawn(async move {
                        let Ok(mut srv) = TcpStream::connect(tcp_srv_addr).await else {
                            return;
                        };
                        let kill_wait = async {
                            loop {
                                let n = knot_c.notified();
                                tokio::pin!(n);
                                n.as_mut().enable();
                                if kgen_c.load(Ordering::Acquire) != my_gen {
                                    break;
                                }
                                n.await;
                            }
                        };
                        tokio::select! {
                            _ = sd_c.cancelled() => {}
                            _ = kill_wait => {}
                            _ = tokio::io::copy_bidirectional(&mut cli, &mut srv) => {}
                        }
                    });
                }
            });
        }

        // Controllable UDP forwarder (QUIC path)
        let cli_sock = Arc::new(UdpSocket::bind(("127.0.0.1", port)).await.unwrap());
        {
            let (sd_u, up_p, mode_u, seq_u) = (
                sd.clone(),
                udp_up_port.clone(),
                udp_mode.clone(),
                udp_seq.clone(),
            );
            tokio::spawn(async move {
                let mut peers: HashMap<(SocketAddr, u16), Arc<UdpSocket>> = HashMap::new();
                let mut buf = vec![0u8; 65535];
                loop {
                    let (n, peer) = tokio::select! {
                        _ = sd_u.cancelled() => break,
                        r = cli_sock.recv_from(&mut buf) => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    if mode_u.load(Ordering::Acquire) == TEST_UDP_DROP_ALL {
                        continue;
                    }
                    let cur_up = up_p.load(Ordering::Acquire);
                    let key = (peer, cur_up);
                    let up = if let Some(u) = peers.get(&key) {
                        u.clone()
                    } else {
                        let u = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                        u.connect(SocketAddr::from(([127, 0, 0, 1], cur_up)))
                            .await
                            .unwrap();
                        peers.insert(key, u.clone());
                        let (u_rx, c_tx, m_rx, s_rx, sd_rx) = (
                            u.clone(),
                            cli_sock.clone(),
                            mode_u.clone(),
                            seq_u.clone(),
                            sd_u.clone(),
                        );
                        tokio::spawn(async move {
                            let mut rbuf = vec![0u8; 65535];
                            loop {
                                let rn = tokio::select! {
                                    _ = sd_rx.cancelled() => break,
                                    r = u_rx.recv(&mut rbuf) => match r {
                                        Ok(n) => n,
                                        Err(_) => break,
                                    }
                                };
                                let cur_mode = m_rx.load(Ordering::Acquire);
                                if cur_mode == TEST_UDP_DROP_ALL {
                                    continue;
                                }
                                if cur_mode == TEST_UDP_DROP35 && rn >= 180 && (rbuf[0] & 0x80) == 0
                                {
                                    let idx = s_rx.fetch_add(1, Ordering::Relaxed) + 1;
                                    if matches!(idx % 20, 0 | 3 | 6 | 9 | 11 | 14 | 17) {
                                        continue;
                                    }
                                }
                                let _ = c_tx.send_to(&rbuf[..rn], peer).await;
                            }
                        });
                        u
                    };
                    let _ = up.send(&buf[..n]).await;
                }
            });
        }

        Self {
            port,
            udp_up_port,
            udp_mode,
            udp_seq,
            tcp_block,
            tcp_kill_gen,
            tcp_kill_notify,
            sd,
        }
    }

    fn set_udp_mode(&self, m: u8) {
        use std::sync::atomic::Ordering;
        self.udp_seq.store(0, Ordering::Release);
        self.udp_mode.store(m, Ordering::Release);
    }

    fn set_udp_upstream(&self, new_port: u16) {
        use std::sync::atomic::Ordering;
        self.udp_up_port.store(new_port, Ordering::Release);
    }

    fn set_tcp_block(&self, b: bool) {
        use std::sync::atomic::Ordering;
        self.tcp_block.store(b, Ordering::Release);
    }

    fn kill_all_tcp(&self) {
        use std::sync::atomic::Ordering;
        self.tcp_kill_gen.fetch_add(1, Ordering::AcqRel);
        self.tcp_kill_notify.notify_waiters();
    }

    fn stop(&self) {
        self.sd.cancel();
    }
}

fn find_halo_pool_snap(name: &str) -> Option<serde_json::Value> {
    let v = fletch::transport::halo::HaloTelemetry::global().pools_json();
    v["pools"]
        .as_array()?
        .iter()
        .find(|p| p["name"].as_str() == Some(name))
        .cloned()
}

fn halo_h2_dials_count() -> u64 {
    use std::sync::atomic::Ordering;
    fletch::transport::halo::HaloTelemetry::global().carriers[fletch::transport::halo::CARRIER_H2]
        .dials
        .load(Ordering::Relaxed)
}

fn make_udp_pkt(tag: &str, len: usize) -> Vec<u8> {
    let mut v = tag.as_bytes().to_vec();
    if v.len() < len {
        v.resize(len, b'Z');
    }
    v
}

async fn start_halo_single_listener(port: u16, pw: &str, network: &str) -> ServerTestHarness {
    let yaml = format!(
        r#"mode: direct
listeners:
  - name: halo-{network}-{port}
    type: halo
    listen: 127.0.0.1
    port: {port}
    password: "{pw}"
    network: {network}
    self-signed: true
    servername: localhost
    udp: true
"#
    );
    ServerTestHarness::start(&yaml).await
}

fn build_mock_halo_quic_endpoint(port: u16) -> quinn::Endpoint {
    let tls_cfg = build_rustls_server_config(&ServerTlsOptions {
        cert: None,
        key: None,
        self_signed: true,
        sni_hint: Some("localhost".into()),
        alpn: vec!["h3".into()],
        workdir: std::path::PathBuf::from("."),
        reload_interval_secs: 0,
    })
    .unwrap();
    let q_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg).unwrap();
    let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(q_tls));
    let mut tr = quinn::TransportConfig::default();
    tr.datagram_receive_buffer_size(Some(1 << 20));
    tr.datagram_send_buffer_size(1 << 20);
    srv_cfg.transport_config(Arc::new(tr));
    quinn::Endpoint::server(srv_cfg, ([127, 0, 0, 1], port).into()).unwrap()
}

async fn drive_udp_to_fallback(
    proxy: &SplitHaloFaultProxy,
    pool_name: &str,
    relay: &Arc<dyn fletch::proxy::PacketRelay>,
    target: &TargetAddr,
    tag: &str,
) {
    let mut buf = [0u8; 2048];
    proxy.set_udp_mode(TEST_UDP_DROP35);
    let mut switched = false;
    for i in 1u32..=120 {
        let pkt = make_udp_pkt(&format!("{tag}:{i:03}:"), 220);
        relay.send_to(&pkt, target).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(5), relay.recv_from(&mut buf)).await;
        if find_halo_pool_snap(pool_name)
            .and_then(|p| {
                p["udpSessions"][0]["state"]
                    .as_str()
                    .map(|s| s == "fallback")
            })
            .unwrap_or(false)
        {
            switched = true;
            break;
        }
    }
    assert!(
        switched,
        "pool '{pool_name}' failed to enter fallback under 35% UDP drop: {:?}",
        find_halo_pool_snap(pool_name)
    );
}

async fn start_local_http_bench_server(sd: CancellationToken) -> SocketAddr {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        static BLOCK: [u8; 64 * 1024] = [0x42u8; 64 * 1024];
        loop {
            let (mut s, _) = tokio::select! {
                _ = sd.cancelled() => break,
                r = ln.accept() => match r {
                    Ok(v) => v,
                    Err(_) => break,
                }
            };
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(1024);
                let mut tmp = [0u8; 1024];
                let head_end = loop {
                    if buf.len() > 16 * 1024 {
                        return;
                    }
                    let Ok(n) = s.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]);
                let first = head.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                if method == "GET" && path.starts_with("/generate_204") {
                    let _ = s
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    let _ = s.shutdown().await;
                } else if method == "GET" && path.starts_with("/__down") {
                    let bytes = path
                        .split("bytes=")
                        .nth(1)
                        .and_then(|v| v.split('&').next())
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(0);
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {bytes}\r\nConnection: close\r\n\r\n"
                    );
                    if s.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    let mut rem = bytes;
                    while rem > 0 {
                        let take = rem.min(BLOCK.len());
                        if s.write_all(&BLOCK[..take]).await.is_err() {
                            return;
                        }
                        rem -= take;
                    }
                    let _ = s.shutdown().await;
                } else if method == "POST" && path.starts_with("/__up") {
                    let cl = head
                        .lines()
                        .skip(1)
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let mut got = buf.len().saturating_sub(head_end + 4);
                    let mut sink = [0u8; 64 * 1024];
                    while got < cl {
                        let need = (cl - got).min(sink.len());
                        let Ok(n) = s.read(&mut sink[..need]).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        got += n;
                    }
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });
    addr
}
