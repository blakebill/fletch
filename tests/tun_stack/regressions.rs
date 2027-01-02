use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn regression_v0182_n11_tun_udp_per_target_nonblocking_and_pool_64_cap() {
    use fletch::inbound::LiveInboundRebinder;
    use fletch::proxy::{DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::net::TcpStream;
    use tokio::sync::{Barrier, Mutex as AsyncMutex};

    init_crypto_provider();

    fn parse_udp_reply(pkt: &[u8]) -> (SocketAddr, Vec<u8>) {
        let p = parse_ip_packet(pkt).expect("valid IP packet");
        assert_eq!(p.proto, 17, "expected UDP packet");
        assert!(p.payload.len() >= 8, "truncated UDP header");
        let src_port = u16::from_be_bytes([p.payload[0], p.payload[1]]);
        (SocketAddr::new(p.src_ip, src_port), p.payload[8..].to_vec())
    }

    // -------------------------------------------------------------------------
    // (a) Mock OutboundHandler/PacketRelay: slow 700ms send_to on target B must
    //     NOT block target A on the same TUN source port, and B1/B2 keep FIFO.
    // -------------------------------------------------------------------------
    {
        struct TargetDelayRelay {
            slow_target: TargetAddr,
            delay: Duration,
            tx: mpsc::UnboundedSender<(TargetAddr, Vec<u8>)>,
            rx: AsyncMutex<mpsc::UnboundedReceiver<(TargetAddr, Vec<u8>)>>,
        }
        #[async_trait::async_trait]
        impl PacketRelay for TargetDelayRelay {
            async fn send_to(&self, data: &[u8], target: &TargetAddr) -> anyhow::Result<usize> {
                if *target == self.slow_target {
                    tokio::time::sleep(self.delay).await;
                }
                let _ = self.tx.send((target.clone(), data.to_vec()));
                Ok(data.len())
            }
            async fn recv_from(&self, buf: &mut [u8]) -> anyhow::Result<(usize, TargetAddr)> {
                let mut rx = self.rx.lock().await;
                let Some((src, data)) = rx.recv().await else {
                    anyhow::bail!("mock relay closed");
                };
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok((n, src))
            }
        }

        struct TargetDelayOutbound {
            name: String,
            slow_target: TargetAddr,
            delay: Duration,
        }
        #[async_trait::async_trait]
        impl OutboundHandler for TargetDelayOutbound {
            fn name(&self) -> &str {
                &self.name
            }
            fn proto_type(&self) -> &str {
                "MockDelayUdp"
            }
            fn support_udp(&self) -> bool {
                true
            }
            async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<DialedTcp> {
                anyhow::bail!("tcp unused")
            }
            async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<DialedUdp> {
                let (tx, rx) = mpsc::unbounded_channel();
                Ok(DialedUdp::simple(
                    Arc::new(TargetDelayRelay {
                        slow_target: self.slow_target.clone(),
                        delay: self.delay,
                        tx,
                        rx: AsyncMutex::new(rx),
                    }),
                    &self.name,
                ))
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let cfg = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
proxies:
  - { name: MockSlow, type: direct }
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,MockSlow
"#,
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let cli: SocketAddr = "198.18.0.1:44555".parse().unwrap();
        let tgt_a: SocketAddr = "10.250.1.1:9000".parse().unwrap();
        let tgt_b: SocketAddr = "10.250.1.2:9000".parse().unwrap();
        tunnel.proxies.write().insert(
            "MockSlow".into(),
            Arc::new(TargetDelayOutbound {
                name: "MockSlow".into(),
                slow_target: TargetAddr::Ip(tgt_b),
                delay: Duration::from_millis(700),
            }),
        );
        tunnel.sync_all_groups();

        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(64);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel,
            in_rx,
            out_tx,
            sd.clone(),
        ));

        // Warm target A
        in_tx
            .send(build_udp_ip_packet(cli, tgt_a, b"A-warm").unwrap())
            .await
            .unwrap();
        let r0 = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("warm A echo timeout")
            .unwrap();
        assert_eq!(parse_udp_reply(&r0), (tgt_a, b"A-warm".to_vec()));

        // Send B1 and B2 to slow target B (each sleeps 700ms in send_to)
        in_tx
            .send(build_udp_ip_packet(cli, tgt_b, b"B1").unwrap())
            .await
            .unwrap();
        in_tx
            .send(build_udp_ip_packet(cli, tgt_b, b"B2").unwrap())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // 3 trials to target A must each complete < 120ms BEFORE B1/B2 arrive
        for i in 0..3 {
            let msg = format!("A-fast-{i}").into_bytes();
            let t0 = Instant::now();
            in_tx
                .send(build_udp_ip_packet(cli, tgt_a, &msg).unwrap())
                .await
                .unwrap();
            let pkt = tokio::time::timeout(Duration::from_secs(1), out_rx.recv())
                .await
                .expect("fast A reply timeout")
                .unwrap();
            let elapsed = t0.elapsed();
            let (from, payload) = parse_udp_reply(&pkt);
            assert_eq!(
                from, tgt_a,
                "trial {i}: A must return ahead of slow target B (got reply from {from})"
            );
            assert_eq!(payload, msg);
            assert!(
                elapsed < Duration::from_millis(550),
                "trial {i}: target A blocked for {elapsed:?} (>= 550ms) behind slow target B"
            );
        }

        // B1 and B2 must complete afterwards in strict FIFO order
        let rb1 = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
            .await
            .expect("B1 reply timeout")
            .unwrap();
        assert_eq!(parse_udp_reply(&rb1), (tgt_b, b"B1".to_vec()));
        let rb2 = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
            .await
            .expect("B2 reply timeout")
            .unwrap();
        assert_eq!(parse_udp_reply(&rb2), (tgt_b, b"B2".to_vec()));

        sd.cancel();
    }

    // -------------------------------------------------------------------------
    // (b) Real VMess and VLESS outbounds via run_tun_stack: stalled 700ms TCP
    //     substream handshake for target B must NOT block warmed target A.
    // -------------------------------------------------------------------------
    {
        async fn spawn_udp_echo(sd: CancellationToken) -> SocketAddr {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = sock.local_addr().unwrap();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                loop {
                    tokio::select! {
                        biased;
                        _ = sd.cancelled() => break,
                        r = sock.recv_from(&mut buf) => match r {
                            Ok((n, peer)) => {
                                let _ = sock.send_to(&buf[..n], peer).await;
                            }
                            Err(_) => break,
                        }
                    }
                }
            });
            addr
        }

        async fn spawn_stall_second_tcp_proxy(
            upstream: SocketAddr,
            delay: Duration,
            sd: CancellationToken,
        ) -> SocketAddr {
            let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = ln.local_addr().unwrap();
            let seq = Arc::new(AtomicUsize::new(0));
            tokio::spawn(async move {
                loop {
                    let (mut client, _) = tokio::select! {
                        biased;
                        _ = sd.cancelled() => break,
                        r = ln.accept() => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    let idx = seq.fetch_add(1, Ordering::AcqRel);
                    let sd_c = sd.clone();
                    tokio::spawn(async move {
                        if idx >= 1 {
                            tokio::select! {
                                biased;
                                _ = sd_c.cancelled() => return,
                                _ = tokio::time::sleep(delay) => {}
                            }
                        }
                        if let Ok(mut up) = TcpStream::connect(upstream).await {
                            tokio::select! {
                                biased;
                                _ = sd_c.cancelled() => {}
                                _ = tokio::io::copy_bidirectional(&mut client, &mut up) => {}
                            }
                        }
                    });
                }
            });
            addr
        }

        let srv_sd = CancellationToken::new();
        let echo_a = spawn_udp_echo(srv_sd.clone()).await;
        let echo_b = spawn_udp_echo(srv_sd.clone()).await;
        let uid = uuid::Uuid::new_v4();
        let p_vmess = free_port();
        let p_vless = free_port();

        let srv_dir = tempfile::tempdir().unwrap();
        let srv_cfg = parse_and_validate_yaml(&format!(
            r#"
mode: direct
log-level: silent
listeners:
  - name: vm-n11
    type: vmess
    listen: 127.0.0.1
    port: {p_vmess}
    tls: true
    self-signed: true
    uuid: "{uid}"
  - name: vl-n11
    type: vless
    listen: 127.0.0.1
    port: {p_vless}
    tls: true
    self-signed: true
    uuid: "{uid}"
"#
        ))
        .unwrap();
        let srv_tun = Tunnel::from_config(srv_cfg.clone(), srv_dir.path()).unwrap();
        let srv_rb = LiveInboundRebinder::new(
            &srv_tun,
            srv_dir.path().to_path_buf(),
            srv_sd.clone(),
            false,
        );
        srv_tun.set_inbound_rebinder(srv_rb.clone());
        srv_rb
            .sync_listeners(&srv_cfg.listeners, srv_cfg.ipv6)
            .await
            .unwrap();

        let vm_proxy = spawn_stall_second_tcp_proxy(
            SocketAddr::from(([127, 0, 0, 1], p_vmess)),
            Duration::from_millis(700),
            srv_sd.clone(),
        )
        .await;
        let vl_proxy = spawn_stall_second_tcp_proxy(
            SocketAddr::from(([127, 0, 0, 1], p_vless)),
            Duration::from_millis(700),
            srv_sd.clone(),
        )
        .await;

        let cases = [
            (
                "VMess",
                format!(
                    r#"
mode: rule
log-level: silent
proxies:
  - name: RealOb
    type: vmess
    server: 127.0.0.1
    port: {}
    uuid: "{uid}"
    alterId: 0
    cipher: auto
    tls: true
    skip-cert-verify: true
    udp: true
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,RealOb
"#,
                    vm_proxy.port()
                ),
            ),
            (
                "VLESS",
                format!(
                    r#"
mode: rule
log-level: silent
proxies:
  - name: RealOb
    type: vless
    server: 127.0.0.1
    port: {}
    uuid: "{uid}"
    tls: true
    skip-cert-verify: true
    packet-encoding: none
    udp: true
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,RealOb
"#,
                    vl_proxy.port()
                ),
            ),
        ];

        for (label, client_yaml) in cases {
            let cli_dir = tempfile::tempdir().unwrap();
            let cli_cfg = parse_and_validate_yaml(&client_yaml).unwrap();
            let cli_tun = Tunnel::from_config(cli_cfg.clone(), cli_dir.path()).unwrap();
            let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(64);
            let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
            let sd = CancellationToken::new();
            tokio::spawn(run_tun_stack(
                cli_cfg.tun.clone(),
                cli_tun,
                in_rx,
                out_tx,
                sd.clone(),
            ));

            let cli: SocketAddr = "198.18.0.1:44556".parse().unwrap();
            // 1. Warm target A via TCP connection #1 (0ms delay)
            in_tx
                .send(build_udp_ip_packet(cli, echo_a, b"real-A-warm").unwrap())
                .await
                .unwrap();
            let r_warm = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("{label}: warm A echo timeout"))
                .unwrap();
            assert_eq!(parse_udp_reply(&r_warm), (echo_a, b"real-A-warm".to_vec()));

            // 2. Trigger new per-target UDP substream to B (connection #2 stalls 700ms)
            in_tx
                .send(build_udp_ip_packet(cli, echo_b, b"real-B-slow").unwrap())
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(25)).await;

            // 3. Target A on the same TUN source port must echo < 150ms BEFORE B
            let t0 = Instant::now();
            in_tx
                .send(build_udp_ip_packet(cli, echo_a, b"real-A-fast").unwrap())
                .await
                .unwrap();
            let r_fast = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("{label}: fast A echo timeout"))
                .unwrap();
            let elapsed = t0.elapsed();
            let (from_fast, body_fast) = parse_udp_reply(&r_fast);
            assert_eq!(
                from_fast, echo_a,
                "{label}: A must arrive ahead of stalled target B (got {from_fast})"
            );
            assert_eq!(body_fast, b"real-A-fast");
            assert!(
                elapsed < Duration::from_millis(550),
                "{label}: warmed target A took {elapsed:?} (>= 550ms) behind stalled B"
            );

            // 4. Stalled target B must still complete cleanly after the 700ms handshake
            let r_slow = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("{label}: slow B echo timeout"))
                .unwrap();
            assert_eq!(parse_udp_reply(&r_slow), (echo_b, b"real-B-slow".to_vec()));

            sd.cancel();
        }

        srv_sd.cancel();
        srv_rb.shutdown_all().await;
    }

    // -------------------------------------------------------------------------
    // (c) Concurrent 64-cap test: pre-warm 63 distinct UDP relay slots, fire 4
    //     barrier-synchronized concurrent dial_udp calls, assert active <= 64.
    // -------------------------------------------------------------------------
    {
        struct EchoCapRelay {
            tx: mpsc::UnboundedSender<(TargetAddr, Vec<u8>)>,
            rx: AsyncMutex<mpsc::UnboundedReceiver<(TargetAddr, Vec<u8>)>>,
        }
        #[async_trait::async_trait]
        impl PacketRelay for EchoCapRelay {
            async fn send_to(&self, data: &[u8], target: &TargetAddr) -> anyhow::Result<usize> {
                let _ = self.tx.send((target.clone(), data.to_vec()));
                Ok(data.len())
            }
            async fn recv_from(&self, buf: &mut [u8]) -> anyhow::Result<(usize, TargetAddr)> {
                let mut rx = self.rx.lock().await;
                let Some((src, data)) = rx.recv().await else {
                    anyhow::bail!("cap relay closed");
                };
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok((n, src))
            }
        }

        struct BarrierCapOutbound {
            name: String,
            armed: Arc<AtomicBool>,
            barrier: Arc<Barrier>,
            barrier_hits: Arc<AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl OutboundHandler for BarrierCapOutbound {
            fn name(&self) -> &str {
                &self.name
            }
            fn proto_type(&self) -> &str {
                "MockCapUdp"
            }
            fn support_udp(&self) -> bool {
                true
            }
            async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<DialedTcp> {
                anyhow::bail!("tcp unused")
            }
            async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<DialedUdp> {
                if self.armed.load(Ordering::Acquire) {
                    self.barrier_hits.fetch_add(1, Ordering::AcqRel);
                    self.barrier.wait().await;
                }
                let (tx, rx) = mpsc::unbounded_channel();
                Ok(DialedUdp::simple(
                    Arc::new(EchoCapRelay {
                        tx,
                        rx: AsyncMutex::new(rx),
                    }),
                    &self.name,
                ))
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let cfg = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
proxies:
  - { name: CapMock, type: direct }
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,CapMock
"#,
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let armed = Arc::new(AtomicBool::new(false));
        let barrier = Arc::new(Barrier::new(4));
        let barrier_hits = Arc::new(AtomicUsize::new(0));
        tunnel.proxies.write().insert(
            "CapMock".into(),
            Arc::new(BarrierCapOutbound {
                name: "CapMock".into(),
                armed: armed.clone(),
                barrier: barrier.clone(),
                barrier_hits: barrier_hits.clone(),
            }),
        );
        tunnel.sync_all_groups();

        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(128);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel.clone(),
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let cli: SocketAddr = "198.18.0.1:44666".parse().unwrap();
        let fake_ips: Vec<Ipv4Addr> = (0..67)
            .map(|i| tunnel.dns.fakeip.allocate_v4(&format!("cap-{i}.test")))
            .collect();

        // Pre-warm 63 distinct UDP relay slots on the same TUN source port
        for (i, fip) in fake_ips.iter().take(63).enumerate() {
            let dst = SocketAddr::new(IpAddr::V4(*fip), 443);
            let msg = format!("w{i}").into_bytes();
            in_tx
                .send(build_udp_ip_packet(cli, dst, &msg).unwrap())
                .await
                .unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("pre-warm {i} timeout"))
                .unwrap();
            assert_eq!(parse_udp_reply(&reply), (dst, msg));
        }
        assert_eq!(
            tunnel.connections.snapshot().connections.len(),
            63,
            "expected exactly 63 pre-warmed UDP relay slots"
        );

        // Advance monotonic ms timestamp so LRU eviction targets pre-warmed slots,
        // not one of the 4 freshly dialed concurrent slots.
        tokio::time::sleep(Duration::from_millis(5)).await;
        armed.store(true, Ordering::Release);

        // Fire 4 concurrent dials starting from 63 entries (all sync at 4-way Barrier)
        for (idx, fip) in fake_ips[63..67].iter().enumerate() {
            let dst = SocketAddr::new(IpAddr::V4(*fip), 443);
            let msg = format!("c{idx}").into_bytes();
            in_tx
                .send(build_udp_ip_packet(cli, dst, &msg).unwrap())
                .await
                .unwrap();
        }

        for k in 0..4 {
            let reply = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("concurrent dial reply {k} timeout"))
                .unwrap();
            let (from, _) = parse_udp_reply(&reply);
            assert_eq!(from.port(), 443);
        }
        assert_eq!(
            barrier_hits.load(Ordering::Acquire),
            4,
            "all 4 concurrent dials must have synchronized inside dial_udp"
        );
        let active = tunnel.connections.snapshot().connections.len();
        assert!(
            active <= 64,
            "UdpRelayPool exceeded MAX_UDP_RELAYS=64 under concurrent dials: active={active}"
        );
        assert_eq!(active, 64, "pool should saturate cleanly at 64 entries");

        sd.cancel();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn regression_k1_k2_three_entrypoints_fakeip_overload_and_cancel() {
    use fletch::config::ProxyConfig;
    use fletch::inbound::mixed::start_mixed_listener;
    use fletch::inbound::{LiveInboundRebinder, UdpPoolStatsSnapshot};
    use fletch::proxy::outbound::build_outbound;
    use fletch::proxy::{DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::net::TcpStream;
    use tokio::sync::{Barrier, Mutex as AsyncMutex, Notify};

    init_crypto_provider();

    struct Latch {
        entered: AtomicUsize,
        entered_ntf: Notify,
        released: AtomicBool,
        release_ntf: Notify,
    }
    impl Latch {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                entered: AtomicUsize::new(0),
                entered_ntf: Notify::new(),
                released: AtomicBool::new(false),
                release_ntf: Notify::new(),
            })
        }
        async fn enter_and_wait(&self) {
            self.entered.fetch_add(1, Ordering::AcqRel);
            self.entered_ntf.notify_waiters();
            while !self.released.load(Ordering::Acquire) {
                let fut = self.release_ntf.notified();
                tokio::pin!(fut);
                fut.as_mut().enable();
                if self.released.load(Ordering::Acquire) {
                    break;
                }
                fut.await;
            }
        }
        async fn wait_entered(&self, n: usize) {
            tokio::time::timeout(Duration::from_secs(3), async {
                while self.entered.load(Ordering::Acquire) < n {
                    let fut = self.entered_ntf.notified();
                    tokio::pin!(fut);
                    fut.as_mut().enable();
                    if self.entered.load(Ordering::Acquire) >= n {
                        break;
                    }
                    fut.await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("latch wait_entered({n}) timeout"));
        }
        fn release(&self) {
            self.released.store(true, Ordering::Release);
            self.release_ntf.notify_waiters();
        }
    }

    async fn wait_for_stats<F>(tun: &Tunnel, label: &str, pred: F) -> UdpPoolStatsSnapshot
    where
        F: Fn(&UdpPoolStatsSnapshot) -> bool,
    {
        let dl = Instant::now() + Duration::from_secs(3);
        loop {
            let s = tun.udp_pool_stats();
            if pred(&s) {
                return s;
            }
            assert!(
                Instant::now() < dl,
                "timed out waiting for stats ({label}); last={s:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn parse_udp_reply(pkt: &[u8]) -> (SocketAddr, Vec<u8>) {
        let p = parse_ip_packet(pkt).expect("valid IP packet");
        assert_eq!(p.proto, 17, "expected UDP packet");
        assert!(p.payload.len() >= 8, "truncated UDP header");
        let src_port = u16::from_be_bytes([p.payload[0], p.payload[1]]);
        (SocketAddr::new(p.src_ip, src_port), p.payload[8..].to_vec())
    }

    async fn spawn_udp_echo(sd: CancellationToken) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                tokio::select! {
                    biased;
                    _ = sd.cancelled() => break,
                    r = sock.recv_from(&mut buf) => match r {
                        Ok((n, peer)) => {
                            let _ = sock.send_to(&buf[..n], peer).await;
                        }
                        Err(_) => break,
                    }
                }
            }
        });
        addr
    }

    async fn spawn_latch_dns(
        slow_host: &'static str,
        latch: Arc<Latch>,
        sd: CancellationToken,
    ) -> SocketAddr {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
        let sock_bg = sock.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let (n, peer) = tokio::select! {
                    biased;
                    _ = sd.cancelled() => break,
                    r = sock_bg.recv_from(&mut buf) => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let Ok(req) = Message::from_vec(&buf[..n]) else {
                    continue;
                };
                let (s, l, sd_q) = (sock_bg.clone(), latch.clone(), sd.clone());
                tokio::spawn(async move {
                    let qn = req
                        .queries()
                        .first()
                        .map(|q| {
                            q.name()
                                .to_utf8()
                                .trim_end_matches('.')
                                .to_ascii_lowercase()
                        })
                        .unwrap_or_default();
                    if qn == slow_host {
                        tokio::select! {
                            biased;
                            _ = sd_q.cancelled() => return,
                            _ = l.enter_and_wait() => {}
                        }
                    }
                    let mut resp = Message::new();
                    resp.set_id(req.id());
                    resp.set_message_type(MessageType::Response);
                    resp.set_op_code(OpCode::Query);
                    resp.set_recursion_desired(true);
                    resp.set_recursion_available(true);
                    if let Some(q) = req.queries().first().cloned() {
                        resp.add_query(q.clone());
                        if q.query_type() == RecordType::A {
                            resp.add_answer(hickory_proto::rr::Record::from_rdata(
                                q.name().clone(),
                                60,
                                RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::LOCALHOST)),
                            ));
                        }
                    }
                    if let Ok(wire) = resp.to_vec() {
                        let _ = s.send_to(&wire, peer).await;
                    }
                });
            }
        });
        addr
    }

    struct LatchEchoRelay {
        tag: String,
        slow_target: Option<TargetAddr>,
        send_latch: Option<Arc<Latch>>,
        tx: mpsc::UnboundedSender<(TargetAddr, Vec<u8>)>,
        rx: AsyncMutex<mpsc::UnboundedReceiver<(TargetAddr, Vec<u8>)>>,
    }
    #[async_trait::async_trait]
    impl PacketRelay for LatchEchoRelay {
        async fn send_to(&self, data: &[u8], target: &TargetAddr) -> anyhow::Result<usize> {
            if let (Some(st), Some(l)) = (&self.slow_target, &self.send_latch) {
                if target == st {
                    l.enter_and_wait().await;
                }
            }
            let mut out = self.tag.as_bytes().to_vec();
            out.extend_from_slice(data);
            let _ = self.tx.send((target.clone(), out));
            Ok(data.len())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> anyhow::Result<(usize, TargetAddr)> {
            let mut rx = self.rx.lock().await;
            let Some((src, data)) = rx.recv().await else {
                anyhow::bail!("latch relay closed");
            };
            let n = data.len().min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            Ok((n, src))
        }
    }

    struct LatchUdpOutbound {
        name: String,
        tag: String,
        dial_latch: Option<Arc<Latch>>,
        slow_send_target: Option<TargetAddr>,
        send_latch: Option<Arc<Latch>>,
    }
    #[async_trait::async_trait]
    impl OutboundHandler for LatchUdpOutbound {
        fn name(&self) -> &str {
            &self.name
        }
        fn proto_type(&self) -> &str {
            "MockLatchUdp"
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<DialedTcp> {
            anyhow::bail!("tcp unused")
        }
        async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<DialedUdp> {
            if let Some(l) = &self.dial_latch {
                l.enter_and_wait().await;
            }
            let (tx, rx) = mpsc::unbounded_channel();
            Ok(DialedUdp::simple(
                Arc::new(LatchEchoRelay {
                    tag: self.tag.clone(),
                    slow_target: self.slow_send_target.clone(),
                    send_latch: self.send_latch.clone(),
                    tx,
                    rx: AsyncMutex::new(rx),
                }),
                &self.name,
            ))
        }
    }

    let tgt_send_a: SocketAddr = "10.251.1.1:9000".parse().unwrap();
    let tgt_send_b: SocketAddr = "10.251.1.2:9000".parse().unwrap();
    let tgt_dial_a: SocketAddr = "10.251.2.1:9000".parse().unwrap();
    let tgt_dial_b: SocketAddr = "10.251.2.2:9000".parse().unwrap();

    // -------------------------------------------------------------------------
    // (a) All 3 entrypoints (TUN, Mixed/SOCKS5 UDP, Live ServerUdpDispatcher):
    //     warm target A, block target B on slow send_to, slow dial_udp, and
    //     slow DNS with explicit Notify latches -> prove A returns BEFORE B's
    //     latch is released, then release B and verify B1, B2 FIFO order.
    // -------------------------------------------------------------------------
    // (a1) TUN entrypoint
    {
        let sd = CancellationToken::new();
        let echo_a = spawn_udp_echo(sd.clone()).await;
        let echo_b = spawn_udp_echo(sd.clone()).await;
        let send_latch = Latch::new();
        let dial_latch = Latch::new();
        let dns_latch = Latch::new();
        let dns_addr = spawn_latch_dns("slowdns.k1.test", dns_latch.clone(), sd.clone()).await;

        let tmp = tempfile::tempdir().unwrap();
        let cfg = parse_and_validate_yaml(&format!(
            r#"
mode: rule
log-level: silent
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - {dns_addr}
  direct-nameserver:
    - {dns_addr}
proxies:
  - {{ name: LatchSend, type: direct }}
  - {{ name: LatchDialFast, type: direct }}
  - {{ name: LatchDialSlow, type: direct }}
tun:
  enable: true
  mtu: 1500
rules:
  - IP-CIDR,10.251.1.0/24,LatchSend,no-resolve
  - IP-CIDR,10.251.2.1/32,LatchDialFast,no-resolve
  - IP-CIDR,10.251.2.2/32,LatchDialSlow,no-resolve
  - DOMAIN,fastdns.k1.test,DIRECT
  - DOMAIN,slowdns.k1.test,DIRECT
  - MATCH,DIRECT
"#
        ))
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        {
            let mut ps = tunnel.proxies.write();
            ps.insert(
                "LatchSend".into(),
                Arc::new(LatchUdpOutbound {
                    name: "LatchSend".into(),
                    tag: String::new(),
                    dial_latch: None,
                    slow_send_target: Some(TargetAddr::Ip(tgt_send_b)),
                    send_latch: Some(send_latch.clone()),
                }),
            );
            ps.insert(
                "LatchDialFast".into(),
                Arc::new(LatchUdpOutbound {
                    name: "LatchDialFast".into(),
                    tag: String::new(),
                    dial_latch: None,
                    slow_send_target: None,
                    send_latch: None,
                }),
            );
            ps.insert(
                "LatchDialSlow".into(),
                Arc::new(LatchUdpOutbound {
                    name: "LatchDialSlow".into(),
                    tag: String::new(),
                    dial_latch: Some(dial_latch.clone()),
                    slow_send_target: None,
                    send_latch: None,
                }),
            );
        }
        tunnel.sync_all_groups();

        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(128);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel.clone(),
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let cli: SocketAddr = "198.18.0.1:44601".parse().unwrap();
        let fip_fast = SocketAddr::new(
            IpAddr::V4(tunnel.dns.fakeip.allocate_v4("fastdns.k1.test")),
            echo_a.port(),
        );
        let fip_slow = SocketAddr::new(
            IpAddr::V4(tunnel.dns.fakeip.allocate_v4("slowdns.k1.test")),
            echo_b.port(),
        );

        for (case_name, ta, tb, latch) in [
            ("TUN/slow-send", tgt_send_a, tgt_send_b, send_latch),
            ("TUN/slow-dial", tgt_dial_a, tgt_dial_b, dial_latch),
            ("TUN/slow-dns", fip_fast, fip_slow, dns_latch),
        ] {
            in_tx
                .send(build_udp_ip_packet(cli, ta, b"A-warm").unwrap())
                .await
                .unwrap();
            let r0 = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("{case_name}: warm A timeout"))
                .unwrap();
            assert_eq!(parse_udp_reply(&r0), (ta, b"A-warm".to_vec()));

            in_tx
                .send(build_udp_ip_packet(cli, tb, b"B1").unwrap())
                .await
                .unwrap();
            in_tx
                .send(build_udp_ip_packet(cli, tb, b"B2").unwrap())
                .await
                .unwrap();
            latch.wait_entered(1).await;

            // A must return BEFORE B's latch is released
            in_tx
                .send(build_udp_ip_packet(cli, ta, b"A-while-B-blocked").unwrap())
                .await
                .unwrap();
            let ra = tokio::time::timeout(Duration::from_secs(1), out_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("{case_name}: A blocked while B held at latch"))
                .unwrap();
            assert_eq!(parse_udp_reply(&ra), (ta, b"A-while-B-blocked".to_vec()));
            assert!(
                !latch.released.load(Ordering::Acquire),
                "{case_name}: A must finish before releasing B's latch"
            );

            latch.release();
            let rb1 = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("{case_name}: B1 timeout"))
                .unwrap();
            let rb2 = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("{case_name}: B2 timeout"))
                .unwrap();
            assert_eq!(parse_udp_reply(&rb1), (tb, b"B1".to_vec()));
            assert_eq!(parse_udp_reply(&rb2), (tb, b"B2".to_vec()));
        }

        sd.cancel();
        wait_for_stats(&tunnel, "a1-tun-cleanup", |s| {
            s.active_relays == 0 && s.inflight_dials == 0 && s.slow_targets == 0
        })
        .await;
    }

    // (a2) Mixed / SOCKS5 UDP entrypoint
    {
        let sd = CancellationToken::new();
        let echo_a = spawn_udp_echo(sd.clone()).await;
        let echo_b = spawn_udp_echo(sd.clone()).await;
        let send_latch = Latch::new();
        let dial_latch = Latch::new();
        let dns_latch = Latch::new();
        let dns_addr = spawn_latch_dns("slowdns.k1.test", dns_latch.clone(), sd.clone()).await;

        let tmp = tempfile::tempdir().unwrap();
        let cfg = parse_and_validate_yaml(&format!(
            r#"
mode: rule
log-level: silent
dns:
  enable: true
  ipv6: false
  enhanced-mode: redir-host
  nameserver:
    - {dns_addr}
  direct-nameserver:
    - {dns_addr}
proxies:
  - {{ name: LatchSend, type: direct }}
  - {{ name: LatchDialFast, type: direct }}
  - {{ name: LatchDialSlow, type: direct }}
rules:
  - IP-CIDR,10.251.1.0/24,LatchSend,no-resolve
  - IP-CIDR,10.251.2.1/32,LatchDialFast,no-resolve
  - IP-CIDR,10.251.2.2/32,LatchDialSlow,no-resolve
  - DOMAIN,fastdns.k1.test,DIRECT
  - DOMAIN,slowdns.k1.test,DIRECT
  - MATCH,DIRECT
"#
        ))
        .unwrap();
        let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
        {
            let mut ps = tunnel.proxies.write();
            ps.insert(
                "LatchSend".into(),
                Arc::new(LatchUdpOutbound {
                    name: "LatchSend".into(),
                    tag: String::new(),
                    dial_latch: None,
                    slow_send_target: Some(TargetAddr::Ip(tgt_send_b)),
                    send_latch: Some(send_latch.clone()),
                }),
            );
            ps.insert(
                "LatchDialFast".into(),
                Arc::new(LatchUdpOutbound {
                    name: "LatchDialFast".into(),
                    tag: String::new(),
                    dial_latch: None,
                    slow_send_target: None,
                    send_latch: None,
                }),
            );
            ps.insert(
                "LatchDialSlow".into(),
                Arc::new(LatchUdpOutbound {
                    name: "LatchDialSlow".into(),
                    tag: String::new(),
                    dial_latch: Some(dial_latch.clone()),
                    slow_send_target: None,
                    send_latch: None,
                }),
            );
        }
        tunnel.sync_all_groups();

        let mixed_addr =
            start_mixed_listener("127.0.0.1:0".parse().unwrap(), tunnel.clone(), sd.clone())
                .await
                .unwrap();
        let mut ctrl = TcpStream::connect(mixed_addr).await.unwrap();
        ctrl.write_all(&[5, 1, 0]).await.unwrap();
        let mut g = [0u8; 2];
        ctrl.read_exact(&mut g).await.unwrap();
        ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        ctrl.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0);
        let relay_addr = SocketAddr::from(([127, 0, 0, 1], u16::from_be_bytes([rep[8], rep[9]])));
        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let pack_s5 = |t: &TargetAddr, payload: &[u8]| {
            let mut p = BytesMut::with_capacity(64 + payload.len());
            p.put_slice(&[0, 0, 0]);
            t.write_socks5(&mut p).unwrap();
            p.put_slice(payload);
            p.to_vec()
        };
        let mut rbuf = [0u8; 2048];
        for (case_name, ta, tb, latch) in [
            (
                "Mixed/slow-send",
                TargetAddr::Ip(tgt_send_a),
                TargetAddr::Ip(tgt_send_b),
                send_latch,
            ),
            (
                "Mixed/slow-dial",
                TargetAddr::Ip(tgt_dial_a),
                TargetAddr::Ip(tgt_dial_b),
                dial_latch,
            ),
            (
                "Mixed/slow-dns",
                TargetAddr::Domain("fastdns.k1.test".into(), echo_a.port()),
                TargetAddr::Domain("slowdns.k1.test".into(), echo_b.port()),
                dns_latch,
            ),
        ] {
            cli_udp
                .send_to(&pack_s5(&ta, b"A-warm"), relay_addr)
                .await
                .unwrap();
            let (n0, _) =
                tokio::time::timeout(Duration::from_secs(2), cli_udp.recv_from(&mut rbuf))
                    .await
                    .unwrap_or_else(|_| panic!("{case_name}: warm A timeout"))
                    .unwrap();
            let (_, off0) = TargetAddr::parse_socks5_slice(&rbuf[3..n0]).unwrap();
            assert_eq!(&rbuf[3 + off0..n0], b"A-warm");

            cli_udp
                .send_to(&pack_s5(&tb, b"B1"), relay_addr)
                .await
                .unwrap();
            cli_udp
                .send_to(&pack_s5(&tb, b"B2"), relay_addr)
                .await
                .unwrap();
            latch.wait_entered(1).await;

            cli_udp
                .send_to(&pack_s5(&ta, b"A-while-B-blocked"), relay_addr)
                .await
                .unwrap();
            let (na, _) =
                tokio::time::timeout(Duration::from_secs(1), cli_udp.recv_from(&mut rbuf))
                    .await
                    .unwrap_or_else(|_| panic!("{case_name}: A blocked while B held at latch"))
                    .unwrap();
            let (_, offa) = TargetAddr::parse_socks5_slice(&rbuf[3..na]).unwrap();
            assert_eq!(&rbuf[3 + offa..na], b"A-while-B-blocked");
            assert!(!latch.released.load(Ordering::Acquire));

            latch.release();
            let (nb1, _) =
                tokio::time::timeout(Duration::from_secs(2), cli_udp.recv_from(&mut rbuf))
                    .await
                    .unwrap_or_else(|_| panic!("{case_name}: B1 timeout"))
                    .unwrap();
            let (_, offb1) = TargetAddr::parse_socks5_slice(&rbuf[3..nb1]).unwrap();
            assert_eq!(&rbuf[3 + offb1..nb1], b"B1");

            let (nb2, _) =
                tokio::time::timeout(Duration::from_secs(2), cli_udp.recv_from(&mut rbuf))
                    .await
                    .unwrap_or_else(|_| panic!("{case_name}: B2 timeout"))
                    .unwrap();
            let (_, offb2) = TargetAddr::parse_socks5_slice(&rbuf[3..nb2]).unwrap();
            assert_eq!(&rbuf[3 + offb2..nb2], b"B2");
        }
        drop(ctrl);
        sd.cancel();
        wait_for_stats(&tunnel, "a2-mixed-cleanup", |s| {
            s.active_relays == 0 && s.inflight_dials == 0 && s.slow_targets == 0
        })
        .await;
    }

    // (a3) Live Server UDP listener via ServerUdpDispatcher (Trojan TLS UDP)
    {
        let sd = CancellationToken::new();
        let echo_a = spawn_udp_echo(sd.clone()).await;
        let echo_b = spawn_udp_echo(sd.clone()).await;
        let send_latch = Latch::new();
        let dial_latch = Latch::new();
        let dns_latch = Latch::new();
        let dns_addr = spawn_latch_dns("slowdns.k1.test", dns_latch.clone(), sd.clone()).await;
        let tr_port = free_port();

        let srv_dir = tempfile::tempdir().unwrap();
        let srv_cfg = parse_and_validate_yaml(&format!(
            r#"
mode: rule
log-level: silent
dns:
  enable: true
  ipv6: false
  enhanced-mode: redir-host
  nameserver:
    - {dns_addr}
  direct-nameserver:
    - {dns_addr}
proxies:
  - {{ name: LatchSend, type: direct }}
  - {{ name: LatchDialFast, type: direct }}
  - {{ name: LatchDialSlow, type: direct }}
rules:
  - IP-CIDR,10.251.1.0/24,LatchSend,no-resolve
  - IP-CIDR,10.251.2.1/32,LatchDialFast,no-resolve
  - IP-CIDR,10.251.2.2/32,LatchDialSlow,no-resolve
  - DOMAIN,fastdns.k1.test,DIRECT
  - DOMAIN,slowdns.k1.test,DIRECT
  - MATCH,DIRECT
listeners:
  - name: tr-k1
    type: trojan
    listen: 127.0.0.1
    port: {tr_port}
    self-signed: true
    password: k1-server-password
"#
        ))
        .unwrap();
        let srv_tun = Tunnel::from_config(srv_cfg.clone(), srv_dir.path()).unwrap();
        {
            let mut ps = srv_tun.proxies.write();
            ps.insert(
                "LatchSend".into(),
                Arc::new(LatchUdpOutbound {
                    name: "LatchSend".into(),
                    tag: String::new(),
                    dial_latch: None,
                    slow_send_target: Some(TargetAddr::Ip(tgt_send_b)),
                    send_latch: Some(send_latch.clone()),
                }),
            );
            ps.insert(
                "LatchDialFast".into(),
                Arc::new(LatchUdpOutbound {
                    name: "LatchDialFast".into(),
                    tag: String::new(),
                    dial_latch: None,
                    slow_send_target: None,
                    send_latch: None,
                }),
            );
            ps.insert(
                "LatchDialSlow".into(),
                Arc::new(LatchUdpOutbound {
                    name: "LatchDialSlow".into(),
                    tag: String::new(),
                    dial_latch: Some(dial_latch.clone()),
                    slow_send_target: None,
                    send_latch: None,
                }),
            );
        }
        srv_tun.sync_all_groups();

        let srv_rb =
            LiveInboundRebinder::new(&srv_tun, srv_dir.path().to_path_buf(), sd.clone(), false);
        srv_tun.set_inbound_rebinder(srv_rb.clone());
        srv_rb
            .sync_listeners(&srv_cfg.listeners, srv_cfg.ipv6)
            .await
            .unwrap();

        let cli_dir = tempfile::tempdir().unwrap();
        let cli_dns = DnsResolver::new(
            &Default::default(),
            &Default::default(),
            Arc::new(GeoDatabase::open(cli_dir.path())),
            false,
        );
        let tr_cfg: ProxyConfig = serde_yaml::from_str(&format!(
            "name: tr-cli\ntype: trojan\nserver: 127.0.0.1\nport: {tr_port}\npassword: k1-server-password\nskip-cert-verify: true\nudp: true\n"
        ))
        .unwrap();
        let tr_ob = build_outbound(&tr_cfg, cli_dns, true).unwrap();
        let relay = tr_ob
            .dial_udp(&Metadata::from_target(
                Network::Udp,
                "Test",
                None,
                TargetAddr::Ip(tgt_send_a),
            ))
            .await
            .unwrap()
            .conn;

        let mut rbuf = [0u8; 2048];
        for (case_name, ta, tb, latch) in [
            (
                "Server/slow-send",
                TargetAddr::Ip(tgt_send_a),
                TargetAddr::Ip(tgt_send_b),
                send_latch,
            ),
            (
                "Server/slow-dial",
                TargetAddr::Ip(tgt_dial_a),
                TargetAddr::Ip(tgt_dial_b),
                dial_latch,
            ),
            (
                "Server/slow-dns",
                TargetAddr::Domain("fastdns.k1.test".into(), echo_a.port()),
                TargetAddr::Domain("slowdns.k1.test".into(), echo_b.port()),
                dns_latch,
            ),
        ] {
            relay.send_to(b"A-warm", &ta).await.unwrap();
            let (n0, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut rbuf))
                .await
                .unwrap_or_else(|_| panic!("{case_name}: warm A timeout"))
                .unwrap();
            assert_eq!(&rbuf[..n0], b"A-warm");

            relay.send_to(b"B1", &tb).await.unwrap();
            relay.send_to(b"B2", &tb).await.unwrap();
            latch.wait_entered(1).await;

            relay.send_to(b"A-while-B-blocked", &ta).await.unwrap();
            let (na, _) = tokio::time::timeout(Duration::from_secs(1), relay.recv_from(&mut rbuf))
                .await
                .unwrap_or_else(|_| panic!("{case_name}: A blocked while B held at latch"))
                .unwrap();
            assert_eq!(&rbuf[..na], b"A-while-B-blocked");
            assert!(!latch.released.load(Ordering::Acquire));

            latch.release();
            let (nb1, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut rbuf))
                .await
                .unwrap_or_else(|_| panic!("{case_name}: B1 timeout"))
                .unwrap();
            assert_eq!(&rbuf[..nb1], b"B1");
            let (nb2, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut rbuf))
                .await
                .unwrap_or_else(|_| panic!("{case_name}: B2 timeout"))
                .unwrap();
            assert_eq!(&rbuf[..nb2], b"B2");
        }
        drop(relay);
        sd.cancel();
        srv_rb.shutdown_all().await;
        wait_for_stats(&srv_tun, "a3-server-cleanup", |s| {
            s.active_relays == 0 && s.inflight_dials == 0 && s.slow_targets == 0
        })
        .await;
    }

    // -------------------------------------------------------------------------
    // (b) Two distinct Fake-IPs mapping to the SAME real IP:port from the SAME
    //     TUN source port must NEVER cross-talk responses.
    // -------------------------------------------------------------------------
    {
        let sd = CancellationToken::new();
        let shared_echo = spawn_udp_echo(sd.clone()).await;
        let noop_latch = Latch::new();
        let dns_addr = spawn_latch_dns("never.match", noop_latch, sd.clone()).await;

        let tmp = tempfile::tempdir().unwrap();
        let cfg = parse_and_validate_yaml(&format!(
            r#"
mode: direct
log-level: silent
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - {dns_addr}
  direct-nameserver:
    - {dns_addr}
tun:
  enable: true
  mtu: 1500
"#
        ))
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(128);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel.clone(),
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let fip_alpha = SocketAddr::new(
            IpAddr::V4(tunnel.dns.fakeip.allocate_v4("alpha.sameip.test")),
            shared_echo.port(),
        );
        let fip_beta = SocketAddr::new(
            IpAddr::V4(tunnel.dns.fakeip.allocate_v4("beta.sameip.test")),
            shared_echo.port(),
        );
        assert_ne!(fip_alpha.ip(), fip_beta.ip());
        let cli: SocketAddr = "198.18.0.1:44700".parse().unwrap();

        for i in 0..8usize {
            in_tx
                .send(build_udp_ip_packet(cli, fip_alpha, format!("ALPHA-{i}").as_bytes()).unwrap())
                .await
                .unwrap();
            in_tx
                .send(build_udp_ip_packet(cli, fip_beta, format!("BETA-{i}").as_bytes()).unwrap())
                .await
                .unwrap();
        }
        let (mut alpha_seen, mut beta_seen) = (0usize, 0usize);
        for k in 0..16 {
            let pkt = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("Fake-IP shared-real-IP reply {k} timeout"))
                .unwrap();
            let (from, body) = parse_udp_reply(&pkt);
            let txt = std::str::from_utf8(&body).unwrap();
            if txt.starts_with("ALPHA-") {
                assert_eq!(
                    from, fip_alpha,
                    "ALPHA reply cross-talked onto wrong Fake-IP {from}"
                );
                alpha_seen += 1;
            } else if txt.starts_with("BETA-") {
                assert_eq!(
                    from, fip_beta,
                    "BETA reply cross-talked onto wrong Fake-IP {from}"
                );
                beta_seen += 1;
            } else {
                panic!("unexpected payload {txt}");
            }
        }
        assert_eq!((alpha_seen, beta_seen), (8, 8));

        sd.cancel();
        wait_for_stats(&tunnel, "b-fakeip-cleanup", |s| {
            s.active_relays == 0 && s.inflight_dials == 0 && s.slow_targets == 0
        })
        .await;
    }

    // -------------------------------------------------------------------------
    // (c1) 63 warm slots + 4 concurrent barrier dials: peak_relays <= 64 and
    //      peak_inflight_dials == 4.
    // -------------------------------------------------------------------------
    {
        struct BarrierCapRelay {
            tx: mpsc::UnboundedSender<(TargetAddr, Vec<u8>)>,
            rx: AsyncMutex<mpsc::UnboundedReceiver<(TargetAddr, Vec<u8>)>>,
        }
        #[async_trait::async_trait]
        impl PacketRelay for BarrierCapRelay {
            async fn send_to(&self, data: &[u8], target: &TargetAddr) -> anyhow::Result<usize> {
                let _ = self.tx.send((target.clone(), data.to_vec()));
                Ok(data.len())
            }
            async fn recv_from(&self, buf: &mut [u8]) -> anyhow::Result<(usize, TargetAddr)> {
                let mut rx = self.rx.lock().await;
                let Some((src, data)) = rx.recv().await else {
                    anyhow::bail!("cap relay closed");
                };
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok((n, src))
            }
        }
        struct BarrierCapOutbound {
            name: String,
            armed: Arc<AtomicBool>,
            barrier: Arc<Barrier>,
        }
        #[async_trait::async_trait]
        impl OutboundHandler for BarrierCapOutbound {
            fn name(&self) -> &str {
                &self.name
            }
            fn proto_type(&self) -> &str {
                "MockCapK2"
            }
            fn support_udp(&self) -> bool {
                true
            }
            async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<DialedTcp> {
                anyhow::bail!("tcp unused")
            }
            async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<DialedUdp> {
                if self.armed.load(Ordering::Acquire) {
                    self.barrier.wait().await;
                }
                let (tx, rx) = mpsc::unbounded_channel();
                Ok(DialedUdp::simple(
                    Arc::new(BarrierCapRelay {
                        tx,
                        rx: AsyncMutex::new(rx),
                    }),
                    &self.name,
                ))
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let cfg = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
proxies:
  - { name: CapK2, type: direct }
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,CapK2
"#,
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let armed = Arc::new(AtomicBool::new(false));
        let barrier = Arc::new(Barrier::new(4));
        tunnel.proxies.write().insert(
            "CapK2".into(),
            Arc::new(BarrierCapOutbound {
                name: "CapK2".into(),
                armed: armed.clone(),
                barrier,
            }),
        );
        tunnel.sync_all_groups();

        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(128);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel.clone(),
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let cli: SocketAddr = "198.18.0.1:44800".parse().unwrap();
        let fips: Vec<Ipv4Addr> = (0..67)
            .map(|i| tunnel.dns.fakeip.allocate_v4(&format!("k2-cap-{i}.test")))
            .collect();
        for (i, fip) in fips.iter().take(63).enumerate() {
            let dst = SocketAddr::new(IpAddr::V4(*fip), 443);
            let msg = format!("w{i}").into_bytes();
            in_tx
                .send(build_udp_ip_packet(cli, dst, &msg).unwrap())
                .await
                .unwrap();
            let r = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(parse_udp_reply(&r), (dst, msg));
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
        armed.store(true, Ordering::Release);
        for (i, fip) in fips[63..67].iter().enumerate() {
            let dst = SocketAddr::new(IpAddr::V4(*fip), 443);
            in_tx
                .send(build_udp_ip_packet(cli, dst, format!("c{i}").as_bytes()).unwrap())
                .await
                .unwrap();
        }
        for _ in 0..4 {
            let _ = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
        }
        let st = tunnel.udp_pool_stats();
        assert!(
            st.peak_relays <= 64 && st.active_relays == 64,
            "expected peak_relays <= 64 and active == 64, got {st:?}"
        );
        assert_eq!(
            st.peak_inflight_dials, 4,
            "expected peak_inflight_dials == 4, got {st:?}"
        );
        assert_eq!(st.inflight_dials, 0);

        sd.cancel();
        wait_for_stats(&tunnel, "c1-cap-cleanup", |s| {
            s.active_relays == 0
                && s.inflight_dials == 0
                && s.slow_targets == 0
                && s.queued_packets == 0
                && s.queued_bytes == 0
        })
        .await;
    }

    // -------------------------------------------------------------------------
    // (c2) Held worker triggering entry-cap (drop_queue_full >= 1) and byte-cap
    //      (drop_byte_cap >= 1) while unaffected target A still succeeds.
    // -------------------------------------------------------------------------
    for is_byte_cap in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
proxies:
  - { name: HoldOb, type: direct }
tun:
  enable: true
  mtu: 9000
rules:
  - MATCH,HoldOb
"#,
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let tgt_a: SocketAddr = "10.252.1.1:9000".parse().unwrap();
        let tgt_b: SocketAddr = "10.252.1.2:9000".parse().unwrap();
        let hold_latch = Latch::new();
        tunnel.proxies.write().insert(
            "HoldOb".into(),
            Arc::new(LatchUdpOutbound {
                name: "HoldOb".into(),
                tag: String::new(),
                dial_latch: None,
                slow_send_target: Some(TargetAddr::Ip(tgt_b)),
                send_latch: Some(hold_latch.clone()),
            }),
        );
        tunnel.sync_all_groups();

        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(1024);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(1024);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel.clone(),
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let cli: SocketAddr = "198.18.0.1:44805".parse().unwrap();
        in_tx
            .send(build_udp_ip_packet(cli, tgt_a, b"A-warm").unwrap())
            .await
            .unwrap();
        let rw = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_udp_reply(&rw), (tgt_a, b"A-warm".to_vec()));

        // Hold target B's worker on packet 0
        let first_payload = if is_byte_cap {
            vec![0x5Au8; 8192]
        } else {
            vec![0x11u8; 32]
        };
        in_tx
            .send(build_udp_ip_packet(cli, tgt_b, &first_payload).unwrap())
            .await
            .unwrap();
        hold_latch.wait_entered(1).await;

        if !is_byte_cap {
            // Entry cap: > 256 small packets (260 * 256B = 65 KiB << 256 KiB)
            for i in 0..260u16 {
                let mut p = [0u8; 32];
                p[0..2].copy_from_slice(&i.to_be_bytes());
                in_tx
                    .send(build_udp_ip_packet(cli, tgt_b, &p).unwrap())
                    .await
                    .unwrap();
                if i % 32 == 31 {
                    tokio::task::yield_now().await;
                }
            }
            let st = wait_for_stats(&tunnel, "c2-entry-cap", |s| s.drop_queue_full >= 1).await;
            assert!(st.drop_queue_full >= 1, "expected drop_queue_full >= 1");
        } else {
            // Byte cap: 40 * 8 KiB = 320 KiB > 256 KiB
            for i in 0..40u16 {
                let mut p = vec![0x6Bu8; 8192];
                p[0..2].copy_from_slice(&i.to_be_bytes());
                in_tx
                    .send(build_udp_ip_packet(cli, tgt_b, &p).unwrap())
                    .await
                    .unwrap();
                if i % 8 == 7 {
                    tokio::task::yield_now().await;
                }
            }
            let st = wait_for_stats(&tunnel, "c2-byte-cap", |s| s.drop_byte_cap >= 1).await;
            assert!(st.drop_byte_cap >= 1, "expected drop_byte_cap >= 1");
        }

        // Unaffected target A on the SAME TUN source port must STILL succeed while B is overloaded!
        in_tx
            .send(build_udp_ip_packet(cli, tgt_a, b"A-unaffected").unwrap())
            .await
            .unwrap();
        let ra = tokio::time::timeout(Duration::from_secs(1), out_rx.recv())
            .await
            .expect("unaffected target A must succeed while target B is overloaded")
            .unwrap();
        assert_eq!(parse_udp_reply(&ra), (tgt_a, b"A-unaffected".to_vec()));

        // Cancel while B is still held & overloaded -> full cleanup after drain
        sd.cancel();
        hold_latch.release();
        wait_for_stats(&tunnel, "c2-overload-cleanup", |s| {
            s.active_relays == 0
                && s.inflight_dials == 0
                && s.slow_targets == 0
                && s.queued_packets == 0
                && s.queued_bytes == 0
        })
        .await;
        assert_eq!(tunnel.connections.snapshot().connections.len(), 0);
    }

    // -------------------------------------------------------------------------
    // (c3) Selector switch mid-dial, config reload mid-dial (same slot_key),
    //      and cancel mid-dial: verify drop_stale_gen, zero overwrite of newer
    //      relay, and full queue/task/connection cleanup after drain.
    // -------------------------------------------------------------------------
    // Selector switch mid-dial
    {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
proxies:
  - { name: NodeSlow, type: direct }
  - { name: NodeFast, type: direct }
proxy-groups:
  - name: Proxy
    type: select
    proxies: [NodeSlow, NodeFast]
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,Proxy
"#,
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let sel_latch = Latch::new();
        {
            let mut ps = tunnel.proxies.write();
            ps.insert(
                "NodeSlow".into(),
                Arc::new(LatchUdpOutbound {
                    name: "NodeSlow".into(),
                    tag: "SLOW:".into(),
                    dial_latch: Some(sel_latch.clone()),
                    slow_send_target: None,
                    send_latch: None,
                }),
            );
            ps.insert(
                "NodeFast".into(),
                Arc::new(LatchUdpOutbound {
                    name: "NodeFast".into(),
                    tag: "FAST:".into(),
                    dial_latch: None,
                    slow_send_target: None,
                    send_latch: None,
                }),
            );
        }
        tunnel.sync_all_groups();

        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(64);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel.clone(),
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let cli: SocketAddr = "198.18.0.1:44810".parse().unwrap();
        let dst1: SocketAddr = "10.252.3.1:9000".parse().unwrap();
        let dst2: SocketAddr = "10.252.3.2:9000".parse().unwrap();

        in_tx
            .send(build_udp_ip_packet(cli, dst1, b"stale-pkt").unwrap())
            .await
            .unwrap();
        sel_latch.wait_entered(1).await;

        // Switch Selector Proxy -> NodeFast while NodeSlow dial is in-flight
        tunnel
            .get_proxy("Proxy")
            .unwrap()
            .select_member("NodeFast")
            .unwrap();
        in_tx
            .send(build_udp_ip_packet(cli, dst2, b"after-switch").unwrap())
            .await
            .unwrap();
        let r_fast = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("NodeFast must dial and echo immediately without waiting on stale NodeSlow")
            .unwrap();
        assert_eq!(
            parse_udp_reply(&r_fast),
            (dst2, b"FAST:after-switch".to_vec())
        );

        // Release stale NodeSlow dial -> must increment drop_stale_gen and NOT overwrite NodeFast
        sel_latch.release();
        wait_for_stats(&tunnel, "c3-selector-stale", |s| {
            s.drop_stale_gen >= 1 && s.inflight_dials == 0
        })
        .await;

        in_tx
            .send(build_udp_ip_packet(cli, dst2, b"still-fast").unwrap())
            .await
            .unwrap();
        let r_check = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            parse_udp_reply(&r_check),
            (dst2, b"FAST:still-fast".to_vec()),
            "stale NodeSlow dial must NOT overwrite newer NodeFast relay"
        );
        assert_eq!(tunnel.connections.snapshot().connections.len(), 1);

        sd.cancel();
        wait_for_stats(&tunnel, "c3-selector-cleanup", |s| {
            s.active_relays == 0
                && s.inflight_dials == 0
                && s.slow_targets == 0
                && s.queued_packets == 0
                && s.queued_bytes == 0
        })
        .await;
        assert_eq!(tunnel.connections.snapshot().connections.len(), 0);
    }

    // Config reload mid-dial (same slot_key) + cancel mid-dial cleanup
    {
        let echo_sd = CancellationToken::new();
        let echo_gen2 = spawn_udp_echo(echo_sd.clone()).await;

        let tmp = tempfile::tempdir().unwrap();
        let yaml_same_slot = r#"
mode: rule
log-level: silent
proxies:
  - { name: ReloadSlot, type: direct }
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,ReloadSlot
"#;
        let cfg1 = parse_and_validate_yaml(yaml_same_slot).unwrap();
        let tunnel = Tunnel::from_config(cfg1.clone(), tmp.path()).unwrap();
        let reload_latch = Latch::new();
        tunnel.proxies.write().insert(
            "ReloadSlot".into(),
            Arc::new(LatchUdpOutbound {
                name: "ReloadSlot".into(),
                tag: "GEN1:".into(),
                dial_latch: Some(reload_latch.clone()),
                slow_send_target: None,
                send_latch: None,
            }),
        );
        tunnel.sync_all_groups();

        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(64);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg1.tun.clone(),
            tunnel.clone(),
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let cli: SocketAddr = "198.18.0.1:44820".parse().unwrap();
        let dst_gen1: SocketAddr = "10.252.4.1:9000".parse().unwrap();

        in_tx
            .send(build_udp_ip_packet(cli, dst_gen1, b"gen1-stale").unwrap())
            .await
            .unwrap();
        reload_latch.wait_entered(1).await;

        // Reload config (gen 1 -> gen 2) with the SAME slot_key "ReloadSlot" (now real DirectOutbound)
        tunnel
            .reload_config(parse_and_validate_yaml(yaml_same_slot).unwrap())
            .await
            .unwrap();

        in_tx
            .send(build_udp_ip_packet(cli, echo_gen2, b"gen2-live").unwrap())
            .await
            .unwrap();
        let rg2 = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("gen2 relay must dial and echo without blocking on stale gen1 dial")
            .unwrap();
        assert_eq!(parse_udp_reply(&rg2), (echo_gen2, b"gen2-live".to_vec()));

        // Release stale gen1 dial -> must increment drop_stale_gen and NOT overwrite gen2 relay
        reload_latch.release();
        wait_for_stats(&tunnel, "c3-reload-stale", |s| {
            s.drop_stale_gen >= 1 && s.inflight_dials == 0
        })
        .await;

        in_tx
            .send(build_udp_ip_packet(cli, echo_gen2, b"gen2-intact").unwrap())
            .await
            .unwrap();
        let rg2_after = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            parse_udp_reply(&rg2_after),
            (echo_gen2, b"gen2-intact".to_vec()),
            "stale gen1 dial must NOT overwrite newer gen2 relay on same slot_key"
        );
        assert_eq!(tunnel.connections.snapshot().connections.len(), 1);

        sd.cancel();
        echo_sd.cancel();
        wait_for_stats(&tunnel, "c3-reload-cleanup", |s| {
            s.active_relays == 0
                && s.inflight_dials == 0
                && s.slow_targets == 0
                && s.queued_packets == 0
                && s.queued_bytes == 0
        })
        .await;
        assert_eq!(tunnel.connections.snapshot().connections.len(), 0);
    }

    // Explicit cancel mid-dial verification (session cancelled while dial_udp is blocked)
    {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
proxies:
  - { name: CancelMidDial, type: direct }
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,CancelMidDial
"#,
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let cancel_latch = Latch::new();
        tunnel.proxies.write().insert(
            "CancelMidDial".into(),
            Arc::new(LatchUdpOutbound {
                name: "CancelMidDial".into(),
                tag: String::new(),
                dial_latch: Some(cancel_latch.clone()),
                slow_send_target: None,
                send_latch: None,
            }),
        );
        tunnel.sync_all_groups();

        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(64);
        let (out_tx, _out_rx) = mpsc::channel::<Vec<u8>>(64);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel.clone(),
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let cli: SocketAddr = "198.18.0.1:44830".parse().unwrap();
        let dst: SocketAddr = "10.252.5.1:9000".parse().unwrap();
        in_tx
            .send(build_udp_ip_packet(cli, dst, b"cancel-me").unwrap())
            .await
            .unwrap();
        cancel_latch.wait_entered(1).await;

        sd.cancel();
        cancel_latch.release();
        wait_for_stats(&tunnel, "c3-cancel-mid-dial-cleanup", |s| {
            s.active_relays == 0
                && s.inflight_dials == 0
                && s.slow_targets == 0
                && s.queued_packets == 0
                && s.queued_bytes == 0
        })
        .await;
        assert_eq!(tunnel.connections.snapshot().connections.len(), 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn regression_v0190_udp_route_selected_before_reload_never_pools_stale_generation() {
    use fletch::inbound::UdpPoolStatsSnapshot;
    use fletch::proxy::{DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::{Mutex as AsyncMutex, Notify};

    init_crypto_provider();

    struct Latch {
        entered: AtomicUsize,
        entered_ntf: Notify,
        released: AtomicBool,
        release_ntf: Notify,
    }
    impl Latch {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                entered: AtomicUsize::new(0),
                entered_ntf: Notify::new(),
                released: AtomicBool::new(false),
                release_ntf: Notify::new(),
            })
        }
        async fn enter_and_wait(&self) {
            self.entered.fetch_add(1, Ordering::AcqRel);
            self.entered_ntf.notify_waiters();
            while !self.released.load(Ordering::Acquire) {
                let fut = self.release_ntf.notified();
                tokio::pin!(fut);
                fut.as_mut().enable();
                if self.released.load(Ordering::Acquire) {
                    break;
                }
                fut.await;
            }
        }
        async fn wait_entered(&self, n: usize) {
            tokio::time::timeout(Duration::from_secs(3), async {
                while self.entered.load(Ordering::Acquire) < n {
                    let fut = self.entered_ntf.notified();
                    tokio::pin!(fut);
                    fut.as_mut().enable();
                    if self.entered.load(Ordering::Acquire) >= n {
                        break;
                    }
                    fut.await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("latch wait_entered({n}) timeout"));
        }
        fn release(&self) {
            self.released.store(true, Ordering::Release);
            self.release_ntf.notify_waiters();
        }
    }

    async fn wait_for_stats<F>(tun: &Tunnel, label: &str, pred: F) -> UdpPoolStatsSnapshot
    where
        F: Fn(&UdpPoolStatsSnapshot) -> bool,
    {
        let dl = Instant::now() + Duration::from_secs(3);
        loop {
            let s = tun.udp_pool_stats();
            if pred(&s) {
                return s;
            }
            assert!(
                Instant::now() < dl,
                "timed out waiting for stats ({label}); last={s:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn parse_udp_reply(pkt: &[u8]) -> (SocketAddr, Vec<u8>) {
        let p = parse_ip_packet(pkt).expect("valid IP packet");
        assert_eq!(p.proto, 17, "expected UDP packet");
        assert!(p.payload.len() >= 8, "truncated UDP header");
        let src_port = u16::from_be_bytes([p.payload[0], p.payload[1]]);
        (SocketAddr::new(p.src_ip, src_port), p.payload[8..].to_vec())
    }

    fn is_icmp_port_unreachable(pkt: &[u8]) -> bool {
        parse_ip_packet(pkt).is_some_and(|p| {
            !p.is_v6
                && p.proto == 1
                && p.payload.len() >= 8
                && p.payload[0] == 3
                && p.payload[1] == 3
        })
    }

    async fn spawn_udp_echo(sd: CancellationToken) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                tokio::select! {
                    biased;
                    _ = sd.cancelled() => break,
                    r = sock.recv_from(&mut buf) => match r {
                        Ok((n, peer)) => {
                            let _ = sock.send_to(&buf[..n], peer).await;
                        }
                        Err(_) => break,
                    }
                }
            }
        });
        addr
    }

    struct TaggedEchoRelay {
        tag: String,
        tx: mpsc::UnboundedSender<(TargetAddr, Vec<u8>)>,
        rx: AsyncMutex<mpsc::UnboundedReceiver<(TargetAddr, Vec<u8>)>>,
    }
    #[async_trait::async_trait]
    impl PacketRelay for TaggedEchoRelay {
        async fn send_to(&self, data: &[u8], target: &TargetAddr) -> anyhow::Result<usize> {
            let mut out = self.tag.as_bytes().to_vec();
            out.extend_from_slice(data);
            let _ = self.tx.send((target.clone(), out));
            Ok(data.len())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> anyhow::Result<(usize, TargetAddr)> {
            let mut rx = self.rx.lock().await;
            let Some((src, data)) = rx.recv().await else {
                anyhow::bail!("tagged echo relay closed");
            };
            let n = data.len().min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            Ok((n, src))
        }
    }

    struct GatedDialOutbound {
        name: String,
        tag: String,
        latch: Arc<Latch>,
        dial_count: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl OutboundHandler for GatedDialOutbound {
        fn name(&self) -> &str {
            &self.name
        }
        fn proto_type(&self) -> &str {
            "MockGatedDial"
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<DialedTcp> {
            anyhow::bail!("tcp unused")
        }
        async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<DialedUdp> {
            self.dial_count.fetch_add(1, Ordering::AcqRel);
            self.latch.enter_and_wait().await;
            let (tx, rx) = mpsc::unbounded_channel();
            Ok(DialedUdp::simple(
                Arc::new(TaggedEchoRelay {
                    tag: self.tag.clone(),
                    tx,
                    rx: AsyncMutex::new(rx),
                }),
                &self.name,
            ))
        }
    }

    // -------------------------------------------------------------------------
    // Window 1a (A -> B REJECT): reload AFTER fast-path route selection while
    // queued before dial (both slow-worker queue AND dial_locks gate).
    // -------------------------------------------------------------------------
    {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_a = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
proxies:
  - { name: NodeA, type: direct }
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,NodeA
"#,
        )
        .unwrap();
        let cfg_b_reject = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,REJECT
"#,
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg_a.clone(), tmp.path()).unwrap();
        let latch = Latch::new();
        let dial_count = Arc::new(AtomicUsize::new(0));
        tunnel.proxies.write().insert(
            "NodeA".into(),
            Arc::new(GatedDialOutbound {
                name: "NodeA".into(),
                tag: "GEN1:".into(),
                latch: latch.clone(),
                dial_count: dial_count.clone(),
            }),
        );
        tunnel.sync_all_groups();

        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(64);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg_a.tun.clone(),
            tunnel.clone(),
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let cli: SocketAddr = "198.18.0.1:44901".parse().unwrap();
        let dst1: SocketAddr = "10.253.1.1:9000".parse().unwrap();
        let dst2: SocketAddr = "10.253.1.2:9000".parse().unwrap();

        // P1 enters NodeA::dial_udp (holding dst1 slow worker & dial_locks[("NodeA", 1, None)])
        in_tx
            .send(build_udp_ip_packet(cli, dst1, b"p1-mid-dial").unwrap())
            .await
            .unwrap();
        latch.wait_entered(1).await;

        // P2 queues behind P1 on dst1 before dial; P3 selects Gen-1 NodeA on fast path
        // and blocks on dial_locks[("NodeA", 1, None)] BEFORE calling dial_udp.
        in_tx
            .send(build_udp_ip_packet(cli, dst1, b"p2-queued-worker").unwrap())
            .await
            .unwrap();
        in_tx
            .send(build_udp_ip_packet(cli, dst2, b"p3-queued-lock").unwrap())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;

        // Reload Config A -> Config B (REJECT) before releasing latch
        tunnel.reload_config(cfg_b_reject).await.unwrap();
        assert_eq!(tunnel.config_generation(), 2);

        latch.release();
        wait_for_stats(&tunnel, "w1a-stale-drop", |s| {
            s.drop_stale_gen >= 2 && s.inflight_dials == 0
        })
        .await;

        // P2 re-evaluated Config B (REJECT) and emitted ICMP Port Unreachable
        let r_icmp = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("expected ICMP Port Unreachable for P2 under Config B REJECT")
            .unwrap();
        assert!(
            is_icmp_port_unreachable(&r_icmp),
            "queued P2 must enforce Config B REJECT via ICMP Port Unreachable"
        );
        assert_eq!(
            dial_count.load(Ordering::Acquire),
            1,
            "stale Gen-1 P3 waiting before dial must NOT call NodeA::dial_udp"
        );
        let st = tunnel.udp_pool_stats();
        assert_eq!(
            st.active_relays, 0,
            "stale Gen-1 relay must never pool under Gen-2"
        );
        assert_eq!(tunnel.connections.snapshot().connections.len(), 0);

        // Subsequent packet to dst2 also enforces Config B REJECT
        in_tx
            .send(build_udp_ip_packet(cli, dst2, b"p4-after-reload").unwrap())
            .await
            .unwrap();
        let r_icmp2 = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("expected ICMP Port Unreachable for P4 under Config B REJECT")
            .unwrap();
        assert!(is_icmp_port_unreachable(&r_icmp2));

        sd.cancel();
        wait_for_stats(&tunnel, "w1a-cleanup", |s| {
            s.active_relays == 0 && s.inflight_dials == 0 && s.slow_targets == 0
        })
        .await;
    }

    // -------------------------------------------------------------------------
    // Window 1b (A -> B OutboundB, then reverse B -> C REJECT): queued before
    // dial switches cleanly to Gen-2 OutboundB (same slot_key), then reverse
    // reload invalidates Gen-2 warm relay immediately.
    // -------------------------------------------------------------------------
    {
        let echo_sd = CancellationToken::new();
        let echo_srv = spawn_udp_echo(echo_sd.clone()).await;

        let tmp = tempfile::tempdir().unwrap();
        let yaml_shared = r#"
mode: rule
log-level: silent
proxies:
  - { name: SlotShared, type: direct }
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,SlotShared
"#;
        let yaml_reject = r#"
mode: rule
log-level: silent
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,REJECT
"#;
        let cfg_a = parse_and_validate_yaml(yaml_shared).unwrap();
        let tunnel = Tunnel::from_config(cfg_a.clone(), tmp.path()).unwrap();
        let latch = Latch::new();
        let dial_count = Arc::new(AtomicUsize::new(0));
        tunnel.proxies.write().insert(
            "SlotShared".into(),
            Arc::new(GatedDialOutbound {
                name: "SlotShared".into(),
                tag: "GEN1:".into(),
                latch: latch.clone(),
                dial_count: dial_count.clone(),
            }),
        );
        tunnel.sync_all_groups();

        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(64);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg_a.tun.clone(),
            tunnel.clone(),
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let cli: SocketAddr = "198.18.0.1:44902".parse().unwrap();
        in_tx
            .send(build_udp_ip_packet(cli, echo_srv, b"p1-gen1").unwrap())
            .await
            .unwrap();
        latch.wait_entered(1).await;

        // Queue P2 on echo_srv before dial while P1 holds the slow worker
        in_tx
            .send(build_udp_ip_packet(cli, echo_srv, b"p2-gen2").unwrap())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Reload A (gen=1 GatedDialOutbound) -> B (gen=2 real DirectOutbound on same slot_key)
        tunnel
            .reload_config(parse_and_validate_yaml(yaml_shared).unwrap())
            .await
            .unwrap();
        assert_eq!(tunnel.config_generation(), 2);

        latch.release();
        let r_p2 = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("queued P2 must re-evaluate Config B and echo via Gen-2 DirectOutbound")
            .unwrap();
        assert_eq!(
            parse_udp_reply(&r_p2),
            (echo_srv, b"p2-gen2".to_vec()),
            "P2 must use Gen-2 DirectOutbound, never stale Gen-1 GEN1: relay"
        );
        wait_for_stats(&tunnel, "w1b-stale-gen", |s| {
            s.drop_stale_gen >= 1 && s.inflight_dials == 0
        })
        .await;
        let conns = tunnel.connections.snapshot().connections;
        assert_eq!(conns.len(), 1);
        assert_eq!(conns[0].config_generation, 2);

        // Reverse reload B (gen=2 Direct) -> C (gen=3 REJECT): warm Gen-2 relay must NOT be reused
        tunnel
            .reload_config(parse_and_validate_yaml(yaml_reject).unwrap())
            .await
            .unwrap();
        assert_eq!(tunnel.config_generation(), 3);

        in_tx
            .send(build_udp_ip_packet(cli, echo_srv, b"p3-gen3-reject").unwrap())
            .await
            .unwrap();
        let r_rev = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("expected ICMP Port Unreachable after reverse reload to REJECT")
            .unwrap();
        assert!(
            is_icmp_port_unreachable(&r_rev),
            "reverse reload to REJECT must bypass stale Gen-2 warm relay"
        );

        sd.cancel();
        echo_sd.cancel();
        wait_for_stats(&tunnel, "w1b-cleanup", |s| {
            s.active_relays == 0
                && s.inflight_dials == 0
                && s.slow_targets == 0
                && s.queued_packets == 0
                && s.queued_bytes == 0
        })
        .await;
        assert_eq!(tunnel.connections.snapshot().connections.len(), 0);
    }

    // -------------------------------------------------------------------------
    // Window 2 (mid-dial A -> B REJECT, then reverse B -> A DIRECT):
    // ob.dial_udp paused across Gen-1 -> Gen-2 REJECT reload asserts
    // drop_stale_gen >= 1, 0 stale relay pooled, Config B enforced, then
    // reload Gen-2 REJECT -> Gen-3 DIRECT restores forwarding cleanly.
    // -------------------------------------------------------------------------
    {
        let echo_sd = CancellationToken::new();
        let echo_srv = spawn_udp_echo(echo_sd.clone()).await;

        let tmp = tempfile::tempdir().unwrap();
        let cfg_a = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
proxies:
  - { name: MidDialOb, type: direct }
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,MidDialOb
"#,
        )
        .unwrap();
        let cfg_b_reject = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,REJECT
"#,
        )
        .unwrap();
        let cfg_c_direct = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,DIRECT
"#,
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg_a.clone(), tmp.path()).unwrap();
        let mid_latch = Latch::new();
        let dial_count = Arc::new(AtomicUsize::new(0));
        tunnel.proxies.write().insert(
            "MidDialOb".into(),
            Arc::new(GatedDialOutbound {
                name: "MidDialOb".into(),
                tag: "STALE:".into(),
                latch: mid_latch.clone(),
                dial_count,
            }),
        );
        tunnel.sync_all_groups();

        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(64);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg_a.tun.clone(),
            tunnel.clone(),
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let cli: SocketAddr = "198.18.0.1:44903".parse().unwrap();
        in_tx
            .send(build_udp_ip_packet(cli, echo_srv, b"mid-dial-stale").unwrap())
            .await
            .unwrap();
        mid_latch.wait_entered(1).await;

        // Reload Gen-1 -> Gen-2 (REJECT) while dial_udp is paused
        tunnel.reload_config(cfg_b_reject).await.unwrap();
        assert_eq!(tunnel.config_generation(), 2);

        mid_latch.release();
        let st = wait_for_stats(&tunnel, "w2-mid-dial-stale", |s| {
            s.drop_stale_gen >= 1 && s.inflight_dials == 0
        })
        .await;
        assert_eq!(
            st.active_relays, 0,
            "mid-dial stale Gen-1 relay must never be pooled under Gen-2"
        );
        assert_eq!(tunnel.connections.snapshot().connections.len(), 0);
        assert!(
            out_rx.try_recv().is_err(),
            "stale Gen-1 relay must not emit any echoed reply after reload to REJECT"
        );

        // Subsequent packet follows Config B (REJECT -> ICMP Port Unreachable)
        in_tx
            .send(build_udp_ip_packet(cli, echo_srv, b"gen2-reject").unwrap())
            .await
            .unwrap();
        let r_rej = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("expected ICMP Port Unreachable under Config B")
            .unwrap();
        assert!(is_icmp_port_unreachable(&r_rej));

        // Reverse reload Gen-2 (REJECT) -> Gen-3 (DIRECT)
        tunnel.reload_config(cfg_c_direct).await.unwrap();
        assert_eq!(tunnel.config_generation(), 3);

        in_tx
            .send(build_udp_ip_packet(cli, echo_srv, b"gen3-direct-ok").unwrap())
            .await
            .unwrap();
        let r_dir = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("expected echo after reverse reload to DIRECT")
            .unwrap();
        assert_eq!(
            parse_udp_reply(&r_dir),
            (echo_srv, b"gen3-direct-ok".to_vec())
        );
        let conns = tunnel.connections.snapshot().connections;
        assert_eq!(conns.len(), 1);
        assert_eq!(conns[0].config_generation, 3);

        sd.cancel();
        echo_sd.cancel();
        wait_for_stats(&tunnel, "w2-cleanup", |s| {
            s.active_relays == 0
                && s.inflight_dials == 0
                && s.slow_targets == 0
                && s.queued_packets == 0
                && s.queued_bytes == 0
        })
        .await;
        assert_eq!(tunnel.connections.snapshot().connections.len(), 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quality_v0190_scale_100k_udp_and_tcp_session_churn_and_drain() {
    use fletch::inbound::tun::stack::{internet_checksum, IpFragReassembler};
    use fletch::inbound::{LiveInboundRebinder, UdpPoolStatsSnapshot};
    use fletch::proxy::{DialedTcp, DialedUdp, OutboundHandler, PacketRelay, TrySendUdp};
    use fletch::tunnel::InboundRebinder;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::{Mutex as AsyncMutex, Notify};

    init_crypto_provider();

    async fn wait_stats<F>(tun: &Tunnel, label: &str, pred: F) -> UdpPoolStatsSnapshot
    where
        F: Fn(&UdpPoolStatsSnapshot) -> bool,
    {
        let dl = Instant::now() + Duration::from_secs(5);
        loop {
            let s = tun.udp_pool_stats();
            if pred(&s) {
                return s;
            }
            assert!(
                Instant::now() < dl,
                "timed out waiting for stats ({label}); last={s:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn parse_udp_reply(pkt: &[u8]) -> (SocketAddr, Vec<u8>) {
        let p = parse_ip_packet(pkt).expect("valid IP packet");
        assert_eq!(p.proto, 17);
        let sp = u16::from_be_bytes([p.payload[0], p.payload[1]]);
        (SocketAddr::new(p.src_ip, sp), p.payload[8..].to_vec())
    }

    struct FastEchoRelay {
        tx: mpsc::UnboundedSender<(TargetAddr, Vec<u8>)>,
        rx: AsyncMutex<mpsc::UnboundedReceiver<(TargetAddr, Vec<u8>)>>,
    }
    #[async_trait::async_trait]
    impl PacketRelay for FastEchoRelay {
        fn try_send_to(&self, data: &[u8], target: &TargetAddr) -> TrySendUdp {
            let _ = self.tx.send((target.clone(), data.to_vec()));
            TrySendUdp::Sent(Ok(data.len()))
        }
        async fn send_to(&self, data: &[u8], target: &TargetAddr) -> anyhow::Result<usize> {
            let _ = self.tx.send((target.clone(), data.to_vec()));
            Ok(data.len())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> anyhow::Result<(usize, TargetAddr)> {
            let mut rx = self.rx.lock().await;
            let Some((src, data)) = rx.recv().await else {
                anyhow::bail!("closed");
            };
            let n = data.len().min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            Ok((n, src))
        }
    }

    struct FastScaleOutbound;
    #[async_trait::async_trait]
    impl OutboundHandler for FastScaleOutbound {
        fn name(&self) -> &str {
            "ScaleFast"
        }
        fn proto_type(&self) -> &str {
            "ScaleFast"
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _meta: &Metadata) -> anyhow::Result<DialedTcp> {
            let (client_side, mut server_side) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match server_side.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if server_side.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = server_side.shutdown().await;
            });
            Ok(DialedTcp::simple(Box::new(client_side), "ScaleFast"))
        }
        async fn dial_udp(&self, _meta: &Metadata) -> anyhow::Result<DialedUdp> {
            let (tx, rx) = mpsc::unbounded_channel();
            Ok(DialedUdp::simple(
                Arc::new(FastEchoRelay {
                    tx,
                    rx: AsyncMutex::new(rx),
                }),
                "ScaleFast",
            ))
        }
    }

    let (_, priv_before) = common::process_memory_bytes();

    // -------------------------------------------------------------------------
    // 1. Per-target burst isolation: tight zero-yield 320 KiB burst to held slow
    //    target B on same TUN source port must NEVER starve healthy target A.
    // -------------------------------------------------------------------------
    {
        struct BurstLatch {
            entered: AtomicUsize,
            ent_n: Notify,
            released: AtomicBool,
            rel_n: Notify,
        }
        impl BurstLatch {
            fn new() -> Arc<Self> {
                Arc::new(Self {
                    entered: AtomicUsize::new(0),
                    ent_n: Notify::new(),
                    released: AtomicBool::new(false),
                    rel_n: Notify::new(),
                })
            }
            async fn hold(&self) {
                self.entered.fetch_add(1, Ordering::AcqRel);
                self.ent_n.notify_waiters();
                while !self.released.load(Ordering::Acquire) {
                    let f = self.rel_n.notified();
                    tokio::pin!(f);
                    f.as_mut().enable();
                    if self.released.load(Ordering::Acquire) {
                        break;
                    }
                    f.await;
                }
            }
            async fn wait(&self) {
                while self.entered.load(Ordering::Acquire) < 1 {
                    let f = self.ent_n.notified();
                    tokio::pin!(f);
                    f.as_mut().enable();
                    if self.entered.load(Ordering::Acquire) >= 1 {
                        break;
                    }
                    f.await;
                }
            }
            fn release(&self) {
                self.released.store(true, Ordering::Release);
                self.rel_n.notify_waiters();
            }
        }
        struct HeldTargetRelay {
            slow: TargetAddr,
            latch: Arc<BurstLatch>,
            tx: mpsc::UnboundedSender<(TargetAddr, Vec<u8>)>,
            rx: AsyncMutex<mpsc::UnboundedReceiver<(TargetAddr, Vec<u8>)>>,
        }
        #[async_trait::async_trait]
        impl PacketRelay for HeldTargetRelay {
            async fn send_to(&self, data: &[u8], target: &TargetAddr) -> anyhow::Result<usize> {
                if target == &self.slow {
                    self.latch.hold().await;
                }
                let _ = self.tx.send((target.clone(), data.to_vec()));
                Ok(data.len())
            }
            async fn recv_from(&self, buf: &mut [u8]) -> anyhow::Result<(usize, TargetAddr)> {
                let mut rx = self.rx.lock().await;
                let Some((src, data)) = rx.recv().await else {
                    anyhow::bail!("closed");
                };
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok((n, src))
            }
        }
        struct HeldTargetOb {
            slow: TargetAddr,
            latch: Arc<BurstLatch>,
        }
        #[async_trait::async_trait]
        impl OutboundHandler for HeldTargetOb {
            fn name(&self) -> &str {
                "BurstHold"
            }
            fn proto_type(&self) -> &str {
                "BurstHold"
            }
            fn support_udp(&self) -> bool {
                true
            }
            async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<DialedTcp> {
                anyhow::bail!("unused")
            }
            async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<DialedUdp> {
                let (tx, rx) = mpsc::unbounded_channel();
                Ok(DialedUdp::simple(
                    Arc::new(HeldTargetRelay {
                        slow: self.slow.clone(),
                        latch: self.latch.clone(),
                        tx,
                        rx: AsyncMutex::new(rx),
                    }),
                    "BurstHold",
                ))
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let cfg = parse_and_validate_yaml(
            "mode: rule\nlog-level: silent\nproxies:\n  - { name: BurstHold, type: direct }\ntun:\n  enable: true\n  mtu: 9000\nrules:\n  - MATCH,BurstHold\n",
        )
        .unwrap();
        let tun = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let tgt_a: SocketAddr = "10.254.2.1:9000".parse().unwrap();
        let tgt_b: SocketAddr = "10.254.2.2:9000".parse().unwrap();
        let latch = BurstLatch::new();
        tun.proxies.write().insert(
            "BurstHold".into(),
            Arc::new(HeldTargetOb {
                slow: TargetAddr::Ip(tgt_b),
                latch: latch.clone(),
            }),
        );
        tun.sync_all_groups();
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(512);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(512);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tun.clone(),
            in_rx,
            out_tx,
            sd.clone(),
        ));
        let cli: SocketAddr = "198.18.0.1:45001".parse().unwrap();
        in_tx
            .send(build_udp_ip_packet(cli, tgt_a, b"warm-a").unwrap())
            .await
            .unwrap();
        let rw = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_udp_reply(&rw), (tgt_a, b"warm-a".to_vec()));

        in_tx
            .send(build_udp_ip_packet(cli, tgt_b, &vec![0xAB; 8192]).unwrap())
            .await
            .unwrap();
        latch.wait().await;
        // Tight zero-yield 40 * 8 KiB = 320 KiB burst to slow target B followed immediately by target A
        for i in 0..40u16 {
            let mut p = vec![0xCDu8; 8192];
            p[0..2].copy_from_slice(&i.to_be_bytes());
            in_tx
                .send(build_udp_ip_packet(cli, tgt_b, &p).unwrap())
                .await
                .unwrap();
        }
        in_tx
            .send(build_udp_ip_packet(cli, tgt_a, b"zero-yield-a-ok").unwrap())
            .await
            .unwrap();
        let ra = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("B-01: target A must not be dropped by a tight zero-yield burst to target B")
            .unwrap();
        assert_eq!(parse_udp_reply(&ra), (tgt_a, b"zero-yield-a-ok".to_vec()));
        let st = wait_stats(&tun, "b01-byte-cap", |s| s.drop_byte_cap >= 1).await;
        assert!(st.drop_byte_cap >= 1);

        sd.cancel();
        latch.release();
        wait_stats(&tun, "b01-drain", |s| {
            s.active_relays == 0
                && s.inflight_dials == 0
                && s.slow_targets == 0
                && s.queued_packets == 0
                && s.queued_bytes == 0
        })
        .await;
        assert_eq!(tun.connections.snapshot().connections.len(), 0);
    }

    // -------------------------------------------------------------------------
    // 2. 100,000 UDP datagram + 5,000 NAT session churn (> 2x MAX_UDP_SESS=2048)
    //    and 200 TCP bridge lifecycles through in-memory TUN stack -> full drain.
    // -------------------------------------------------------------------------
    {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = parse_and_validate_yaml(
            "mode: rule\nlog-level: silent\nproxies:\n  - { name: ScaleFast, type: direct }\ntun:\n  enable: true\n  mtu: 1500\nrules:\n  - MATCH,ScaleFast\n",
        )
        .unwrap();
        let tun = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        tun.proxies
            .write()
            .insert("ScaleFast".into(), Arc::new(FastScaleOutbound));
        tun.sync_all_groups();

        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(1024);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(1024);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tun.clone(),
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let dst: SocketAddr = "10.254.9.1:9090".parse().unwrap();
        const WAVES: usize = 25;
        const PORTS_PER_WAVE: usize = 200; // 5,000 total unique source ports (> 2x 2048)
        const PKTS_PER_PORT: usize = 20; // 100,000 total UDP datagrams
        const TOTAL_UDP: usize = WAVES * PORTS_PER_WAVE * PKTS_PER_PORT;

        let mut udp_echoed = 0usize;
        for wave in 0..WAVES {
            let base_port = 10_000u16 + (wave * PORTS_PER_WAVE) as u16;
            let wave_pkts = PORTS_PER_WAVE * PKTS_PER_PORT;
            let tx_clone = in_tx.clone();
            let send_task = tokio::spawn(async move {
                let mut payload = [0u8; 24];
                for p in 0..PORTS_PER_WAVE {
                    let cli = SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
                        base_port + p as u16,
                    );
                    for seq in 0..PKTS_PER_PORT {
                        payload[0..2].copy_from_slice(&(p as u16).to_be_bytes());
                        payload[2..4].copy_from_slice(&(seq as u16).to_be_bytes());
                        tx_clone
                            .send(build_udp_ip_packet(cli, dst, &payload).unwrap())
                            .await
                            .unwrap();
                    }
                }
            });
            for _ in 0..wave_pkts {
                let pkt = tokio::time::timeout(Duration::from_secs(10), out_rx.recv())
                    .await
                    .unwrap_or_else(|_| panic!("UDP churn wave {wave} timed out at {udp_echoed}"))
                    .unwrap();
                let (from, body) = parse_udp_reply(&pkt);
                assert_eq!(from, dst);
                assert_eq!(body.len(), 24);
                udp_echoed += 1;
            }
            send_task.await.unwrap();
        }
        assert_eq!(udp_echoed, TOTAL_UDP);

        // 200 TCP connect -> echo -> FIN close lifecycles (20 waves x 10 sockets)
        let mut cli_dev = MockTunDevice::new(1500);
        let t0 = Instant::now();
        let now_fn = || SmolInstant::from_millis(t0.elapsed().as_millis() as i64);
        let mut cli_iface =
            Interface::new(SmolConfig::new(HardwareAddress::Ip), &mut cli_dev, now_fn());
        cli_iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(198, 18, 0, 1), 0));
        });
        let _ = cli_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));
        let mut cli_sockets = SocketSet::new(Vec::new());
        let mut tcp_done = 0usize;
        for wave in 0..20usize {
            let mut hs = Vec::with_capacity(10);
            let mut sent = [false; 10];
            let mut got: Vec<Vec<u8>> = (0..10).map(|_| Vec::new()).collect();
            let mut exp: Vec<Vec<u8>> = Vec::with_capacity(10);
            for i in 0..10usize {
                let h = cli_sockets.add(TcpSocket::new(
                    TcpSocketBuffer::new(vec![0u8; 4096]),
                    TcpSocketBuffer::new(vec![0u8; 4096]),
                ));
                let sport = 50_000u16 + (wave * 10 + i) as u16;
                cli_sockets
                    .get_mut::<TcpSocket>(h)
                    .connect(
                        cli_iface.context(),
                        IpEndpoint::new(IpAddress::v4(10, 254, 10, 1), 443),
                        sport,
                    )
                    .unwrap();
                hs.push(h);
                exp.push(format!("tcp-churn-{wave}-{i}").into_bytes());
            }
            let dl = Instant::now() + Duration::from_secs(5);
            while Instant::now() < dl {
                let _ = cli_iface.poll(now_fn(), &mut cli_dev, &mut cli_sockets);
                while let Some(pkt) = cli_dev.tx.pop_front() {
                    let _ = in_tx.send(pkt).await;
                }
                for (i, &h) in hs.iter().enumerate() {
                    let s = cli_sockets.get_mut::<TcpSocket>(h);
                    if !sent[i] && s.can_send() {
                        s.send_slice(&exp[i]).unwrap();
                        s.close();
                        sent[i] = true;
                    }
                    if s.can_recv() {
                        let _ = s.recv(|d| {
                            got[i].extend_from_slice(d);
                            (d.len(), ())
                        });
                    }
                }
                let _ = cli_iface.poll(now_fn(), &mut cli_dev, &mut cli_sockets);
                while let Some(pkt) = cli_dev.tx.pop_front() {
                    let _ = in_tx.send(pkt).await;
                }
                if (0..10).all(|i| got[i] == exp[i]) {
                    break;
                }
                if let Ok(Some(in_pkt)) =
                    tokio::time::timeout(Duration::from_millis(5), out_rx.recv()).await
                {
                    cli_dev.rx.push_back(in_pkt);
                    while let Ok(more) = out_rx.try_recv() {
                        cli_dev.rx.push_back(more);
                    }
                }
            }
            for (i, &h) in hs.iter().enumerate() {
                assert_eq!(got[i], exp[i], "TCP churn wave {wave} stream {i} mismatch");
                cli_sockets.get_mut::<TcpSocket>(h).abort();
                cli_sockets.remove(h);
                tcp_done += 1;
            }
            let _ = cli_iface.poll(now_fn(), &mut cli_dev, &mut cli_sockets);
            while let Some(pkt) = cli_dev.tx.pop_front() {
                let _ = in_tx.send(pkt).await;
            }
        }
        assert_eq!(tcp_done, 200);

        sd.cancel();
        let drained = wait_stats(&tun, "100k-udp-drain", |s| {
            s.active_relays == 0
                && s.inflight_dials == 0
                && s.slow_targets == 0
                && s.queued_packets == 0
                && s.queued_bytes == 0
        })
        .await;
        assert_eq!(drained.active_relays, 0);
        let dl_conn = Instant::now() + Duration::from_secs(3);
        while Instant::now() < dl_conn && !tun.connections.snapshot().connections.is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            tun.connections.snapshot().connections.len(),
            0,
            "all TCP & UDP ActiveConnections must drain to 0"
        );
    }

    // -------------------------------------------------------------------------
    // 3. B-07 regression: IpFragReassembler 64-segment per-flow cap
    // -------------------------------------------------------------------------
    {
        let mut reasm = IpFragReassembler::default();
        let make_v4_frag = |id: u16, off_bytes: u16, more: bool, data: &[u8]| -> Vec<u8> {
            let mut pkt = vec![0u8; 20 + data.len()];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&((20 + data.len()) as u16).to_be_bytes());
            pkt[4..6].copy_from_slice(&id.to_be_bytes());
            let fl = (off_bytes / 8) | if more { 0x2000 } else { 0 };
            pkt[6..8].copy_from_slice(&fl.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&[198, 18, 0, 1]);
            pkt[16..20].copy_from_slice(&[10, 254, 0, 9]);
            let ck = internet_checksum(0, &pkt[..20]);
            pkt[10..12].copy_from_slice(&ck.to_be_bytes());
            pkt[20..].copy_from_slice(data);
            pkt
        };
        for seg in 0..65u16 {
            let f = make_v4_frag(0x1234, seg * 8, true, &[0x42u8; 8]);
            assert!(reasm.feed(&f).is_none());
        }
        // Finalizing fragment after 65th segment must NOT reassemble because abusive flow was dropped
        let fin = make_v4_frag(0x1234, 65 * 8, false, &[0x42u8; 8]);
        assert!(
            reasm.feed(&fin).is_none(),
            "B-07: flow exceeding 64 segments must be dropped"
        );
        // Legitimate 2-fragment packet still reassembles cleanly
        let f0 = make_v4_frag(0x5678, 0, true, &[1u8; 16]);
        let f1 = make_v4_frag(0x5678, 16, false, &[2u8; 16]);
        assert!(reasm.feed(&f0).is_none());
        let full = reasm
            .feed(&f1)
            .expect("B-07: legitimate 2-fragment packet must still reassemble");
        assert_eq!(full.len(), 20 + 32);
    }

    // -------------------------------------------------------------------------
    // 4. B-06 & B-03 regression: LiveInboundRebinder op_lock + rollback keeps
    //    prior mixed listener alive, and mixed listener works under Semaphore.
    // -------------------------------------------------------------------------
    {
        let tmp = tempfile::tempdir().unwrap();
        let port = free_port();
        let yaml_ok = format!(
            "mixed-port: {port}\nallow-lan: false\nbind-address: 127.0.0.1\nlog-level: silent\nmode: direct\n"
        );
        let cfg_ok = parse_and_validate_yaml(&yaml_ok).unwrap();
        let tun = Tunnel::from_config(cfg_ok.clone(), tmp.path()).unwrap();
        let root = CancellationToken::new();
        let rb = LiveInboundRebinder::new(&tun, tmp.path().to_path_buf(), root.clone(), false);
        rb.bind_initial_mixed(&cfg_ok).await.unwrap();

        // Concurrent rebind + failing sync_runtime_services (invalid dns.listen) must serialize via op_lock & preserve listener
        let mut bad_cfg = cfg_ok.clone();
        bad_cfg.dns.enable = true;
        bad_cfg.dns.listen = "not-a-valid-socket-addr".to_string();
        let (r1, r2) = tokio::join!(
            rb.rebind(false, "127.0.0.1".to_string(), false, vec![port]),
            rb.sync_runtime_services(&bad_cfg),
        );
        assert!(r1.is_ok(), "concurrent rebind must succeed cleanly: {r1:?}");
        assert!(
            r2.is_err(),
            "invalid dns.listen sync must fail and rollback"
        );

        // Verify the mixed listener remained bound & responsive under MAX_MIXED_TCP_CONNS Semaphore
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("mixed listener must remain bound after rollback");
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut rep = [0u8; 2];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [0x05, 0x00]);
        drop(s);

        rb.shutdown_all().await;
        root.cancel();
    }

    let (_, priv_after) = common::process_memory_bytes();
    let delta_mb = priv_after.saturating_sub(priv_before) as f64 / (1024.0 * 1024.0);
    assert!(
        delta_mb < 256.0,
        "RSS private usage delta too large after 100k churn + drain: {delta_mb:.1} MiB"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn regression_fake_rev_cold_to_warm_slot_affinity_fifo_and_real_coexistence() {
    let sd = CancellationToken::new();

    fn parse_udp_reply(pkt: &[u8]) -> (SocketAddr, Vec<u8>) {
        let p = parse_ip_packet(pkt).expect("valid IP packet");
        assert_eq!(p.proto, 17);
        let sp = u16::from_be_bytes([p.payload[0], p.payload[1]]);
        (SocketAddr::new(p.src_ip, sp), p.payload[8..].to_vec())
    }

    async fn spawn_seq_echo(sd: CancellationToken) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                tokio::select! {
                    biased;
                    _ = sd.cancelled() => break,
                    r = sock.recv_from(&mut buf) => match r {
                        Ok((n, peer)) => {
                            let _ = sock.send_to(&buf[..n], peer).await;
                        }
                        Err(_) => break,
                    }
                }
            }
        });
        addr
    }

    async fn spawn_local_a_dns(sd: CancellationToken) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let (n, peer) = tokio::select! {
                    biased;
                    _ = sd.cancelled() => break,
                    r = sock.recv_from(&mut buf) => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let Ok(req) = Message::from_vec(&buf[..n]) else {
                    continue;
                };
                let mut resp = Message::new();
                resp.set_id(req.id());
                resp.set_message_type(MessageType::Response);
                resp.set_op_code(OpCode::Query);
                resp.set_recursion_desired(true);
                resp.set_recursion_available(true);
                if let Some(q) = req.queries().first().cloned() {
                    resp.add_query(q.clone());
                    if q.query_type() == RecordType::A {
                        resp.add_answer(hickory_proto::rr::Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::LOCALHOST)),
                        ));
                    }
                }
                if let Ok(wire) = resp.to_vec() {
                    let _ = sock.send_to(&wire, peer).await;
                }
            }
        });
        addr
    }

    let echo_a = spawn_seq_echo(sd.clone()).await;
    let echo_b = spawn_seq_echo(sd.clone()).await;
    let echo_c = spawn_seq_echo(sd.clone()).await;
    assert_ne!(echo_a.port(), echo_b.port());
    assert_ne!(echo_a.port(), echo_c.port());
    let dns_addr = spawn_local_a_dns(sd.clone()).await;

    let tmp = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml(&format!(
        r#"
mode: direct
log-level: silent
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - {dns_addr}
  direct-nameserver:
    - {dns_addr}
tun:
  enable: true
  mtu: 1500
"#
    ))
    .unwrap();
    let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(128);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);
    let stack_task = tokio::spawn(run_tun_stack(
        cfg.tun.clone(),
        tunnel.clone(),
        in_rx,
        out_tx,
        sd.clone(),
    ));

    let cli: SocketAddr = "198.18.0.1:45500".parse().unwrap();
    let fip_a = SocketAddr::new(
        IpAddr::V4(tunnel.dns.fakeip.allocate_v4("a.cdn.test")),
        echo_a.port(),
    );
    let fip_b = SocketAddr::new(
        IpAddr::V4(tunnel.dns.fakeip.allocate_v4("b.cdn.test")),
        echo_b.port(),
    );
    assert_ne!(fip_a.ip(), fip_b.ip());

    // 1. Cold DNS packet #0 for fip_a:port_a, fip_b:port_b (same real IP 127.0.0.1,
    //    different ports), and real-IP 127.0.0.1:port_c. All share 1 relay slot.
    for (dst, msg) in [
        (fip_a, &b"A-0"[..]),
        (fip_b, &b"B-0"[..]),
        (echo_c, &b"RC-0"[..]),
    ] {
        in_tx
            .send(build_udp_ip_packet(cli, dst, msg).unwrap())
            .await
            .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
            .await
            .expect("cold packet echo timeout")
            .unwrap();
        assert_eq!(parse_udp_reply(&reply), (dst, msg.to_vec()));
    }
    assert_eq!(
        tunnel.udp_pool_stats().peak_relays,
        1,
        "fip_a:port_a, fip_b:port_b, and real:port_c must share a single relay slot"
    );

    // 2. Warm DNS packets 1..12 for fip_a and fip_b must keep peak_relays == 1 and strict FIFO.
    for i in 1..12usize {
        in_tx
            .send(build_udp_ip_packet(cli, fip_a, format!("A-{i}").as_bytes()).unwrap())
            .await
            .unwrap();
        in_tx
            .send(build_udp_ip_packet(cli, fip_b, format!("B-{i}").as_bytes()).unwrap())
            .await
            .unwrap();
    }
    let (mut got_a, mut got_b) = (Vec::new(), Vec::new());
    for _ in 0..22 {
        let reply = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
            .await
            .expect("warm packet echo timeout")
            .unwrap();
        let (from, body) = parse_udp_reply(&reply);
        let txt = String::from_utf8(body).unwrap();
        if let Some(n) = txt.strip_prefix("A-") {
            assert_eq!(from, fip_a, "wrong Fake-IP source for {txt}");
            got_a.push(n.parse::<usize>().unwrap());
        } else if let Some(n) = txt.strip_prefix("B-") {
            assert_eq!(from, fip_b, "wrong Fake-IP source for {txt}");
            got_b.push(n.parse::<usize>().unwrap());
        } else {
            panic!("unexpected reply payload: {txt} from {from}");
        }
    }
    assert_eq!(got_a, (1..12).collect::<Vec<_>>());
    assert_eq!(got_b, (1..12).collect::<Vec<_>>());
    assert_eq!(
        tunnel.udp_pool_stats().peak_relays,
        1,
        "cold-to-warm DNS must never switch Fake-IP UDP flows onto a second relay slot"
    );

    // 3. Real-IP colliding with Fake-IP on SAME IP AND SAME PORT (127.0.0.1:port_a)
    //    must route via RealBypass so neither flow rewrites the other's reply source IP.
    for i in 12..16usize {
        in_tx
            .send(build_udp_ip_packet(cli, echo_a, format!("RA-{i}").as_bytes()).unwrap())
            .await
            .unwrap();
        in_tx
            .send(build_udp_ip_packet(cli, fip_a, format!("A-{i}").as_bytes()).unwrap())
            .await
            .unwrap();
    }
    let (mut got_ra, mut got_a2) = (Vec::new(), Vec::new());
    for _ in 0..8 {
        let reply = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
            .await
            .expect("same-port real/fake coexistence timeout")
            .unwrap();
        let (from, body) = parse_udp_reply(&reply);
        let txt = String::from_utf8(body).unwrap();
        if let Some(n) = txt.strip_prefix("RA-") {
            assert_eq!(
                from, echo_a,
                "real-IP reply on shared port must preserve real source {echo_a}, got {from}"
            );
            got_ra.push(n.parse::<usize>().unwrap());
        } else if let Some(n) = txt.strip_prefix("A-") {
            assert_eq!(
                from, fip_a,
                "Fake-IP reply on shared port must preserve Fake-IP source {fip_a}, got {from}"
            );
            got_a2.push(n.parse::<usize>().unwrap());
        } else {
            panic!("unexpected coexistence payload: {txt} from {from}");
        }
    }
    assert_eq!(got_ra, (12..16).collect::<Vec<_>>());
    assert_eq!(got_a2, (12..16).collect::<Vec<_>>());
    assert_eq!(
        tunnel.udp_pool_stats().peak_relays,
        2,
        "same-port real-IP collision must allocate exactly one RealBypass slot alongside Shared"
    );

    sd.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), stack_task).await;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let s = tunnel.udp_pool_stats();
        if s.active_relays == 0 && s.inflight_dials == 0 && s.slow_targets == 0 {
            break;
        }
        assert!(Instant::now() < deadline, "UDP pool did not drain: {s:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn regression_smol_shard_dirty_queue_no_idle_scan_and_reap() {
    use fletch::inbound::tun::stack::SmolShardProbe;
    use fletch::proxy::{DialedTcp, DialedUdp, OutboundHandler};

    struct DirtyTestOutbound {
        sd: CancellationToken,
    }
    #[async_trait::async_trait]
    impl OutboundHandler for DirtyTestOutbound {
        fn name(&self) -> &str {
            "dirty-test"
        }
        fn proto_type(&self) -> &str {
            "Direct"
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(&self, meta: &Metadata) -> anyhow::Result<DialedTcp> {
            match meta.dst_port {
                8080 => {
                    let (client, server) = tokio::io::duplex(4096);
                    let sd = self.sd.clone();
                    tokio::spawn(async move {
                        let _keep = server;
                        sd.cancelled().await;
                    });
                    Ok(DialedTcp::simple(Box::new(client), "dirty-idle"))
                }
                444 => {
                    let (client, mut server) = tokio::io::duplex(16384);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        loop {
                            match server.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if server.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                    Ok(DialedTcp::simple(Box::new(client), "dirty-echo"))
                }
                _ => {
                    let (client, mut server) = tokio::io::duplex(4096);
                    tokio::spawn(async move {
                        let _ = server.write_all(b"bye").await;
                        let _ = server.shutdown().await;
                    });
                    Ok(DialedTcp::simple(Box::new(client), "dirty-close"))
                }
            }
        }
        async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<DialedUdp> {
            anyhow::bail!("no udp")
        }
    }

    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml(
        r#"
mode: rule
log-level: silent
dns:
  enable: false
tun:
  enable: true
  stack: gvisor
  mtu: 1500
  inet4-address:
    - 198.18.0.1/30
rules:
  - MATCH,dirty-test
"#,
    )
    .unwrap();
    let tun_cfg = cfg.tun.clone();
    let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
    let sd = CancellationToken::new();
    tunnel.proxies.write().insert(
        "dirty-test".to_string(),
        Arc::new(DirtyTestOutbound { sd: sd.clone() }),
    );
    tunnel.sync_all_groups();

    let (mut shard, mut out_rx, shard_sd) = SmolShardProbe::new(&tun_cfg, tunnel);
    let mut cdev = MockTunDevice::new(1500);
    let mut ccfg = SmolConfig::new(HardwareAddress::Ip);
    ccfg.random_seed = 0xDEAD_BEEF;
    let mut ciface = Interface::new(ccfg, &mut cdev, SmolInstant::from_millis(0));
    ciface.update_ip_addrs(|a| {
        a.push(IpCidr::new(IpAddress::v4(198, 18, 0, 1), 30))
            .unwrap();
    });
    ciface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 2))
        .unwrap();
    let mut csocks = SocketSet::new(Vec::new());

    let step = |shard: &mut SmolShardProbe,
                ciface: &mut Interface,
                cdev: &mut MockTunDevice,
                csocks: &mut SocketSet<'_>,
                out_rx: &mut mpsc::Receiver<Vec<u8>>,
                sweep: bool| {
        let now = shard.smol_now();
        let _ = ciface.poll(now, cdev, csocks);
        while let Some(p) = cdev.tx.pop_front() {
            shard.feed_inbound(p);
        }
        shard.pump(sweep);
        while let Ok(p) = out_rx.try_recv() {
            cdev.rx.push_back(p);
        }
        let now = shard.smol_now();
        let _ = ciface.poll(now, cdev, csocks);
        while let Some(p) = cdev.tx.pop_front() {
            shard.feed_inbound(p);
        }
        shard.pump(false);
        while let Ok(p) = out_rx.try_recv() {
            cdev.rx.push_back(p);
        }
    };

    // 1. Open 512 idle connections
    const IDLE: usize = 512;
    let mut idle_h = Vec::with_capacity(IDLE);
    for i in 0..IDLE {
        let mut s = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 4096]),
            TcpSocketBuffer::new(vec![0u8; 4096]),
        );
        s.set_nagle_enabled(false);
        s.set_ack_delay(None);
        s.connect(
            ciface.context(),
            (IpAddress::v4(10, 254, 254, 9), 8080),
            20000 + i as u16,
        )
        .unwrap();
        idle_h.push(csocks.add(s));
    }
    for _ in 0..64 {
        step(
            &mut shard,
            &mut ciface,
            &mut cdev,
            &mut csocks,
            &mut out_rx,
            false,
        );
        if shard.rx_queue_is_empty()
            && shard.expiring_is_empty()
            && idle_h
                .iter()
                .all(|&h| csocks.get::<TcpSocket>(h).state() == TcpState::Established)
        {
            break;
        }
    }
    assert_eq!(shard.active_conns(), IDLE);
    assert!(
        shard.expiring_is_empty(),
        "all 512 established idle connections should leave expiring_slots"
    );

    // 2. Open 1 active connection (echo port 444)
    let mut act = TcpSocket::new(
        TcpSocketBuffer::new(vec![0u8; 16384]),
        TcpSocketBuffer::new(vec![0u8; 16384]),
    );
    act.set_nagle_enabled(false);
    act.set_ack_delay(None);
    act.connect(
        ciface.context(),
        (IpAddress::v4(10, 254, 254, 9), 444),
        45000,
    )
    .unwrap();
    let act_h = csocks.add(act);
    for _ in 0..8 {
        step(
            &mut shard,
            &mut ciface,
            &mut cdev,
            &mut csocks,
            &mut out_rx,
            false,
        );
        if csocks.get::<TcpSocket>(act_h).state() == TcpState::Established {
            break;
        }
    }
    assert_eq!(shard.active_conns(), IDLE + 1);
    assert!(shard.expiring_is_empty());

    // 3. Pump 20 active echo rounds and verify idle bridges are NOT scanned
    tokio::task::yield_now().await;
    shard.pump(false);
    let _ = shard.take_bridge_visits();
    for round in 0..20u8 {
        let msg = [round; 32];
        csocks.get_mut::<TcpSocket>(act_h).send_slice(&msg).unwrap();
        let mut got = 0usize;
        for _ in 0..20 {
            step(
                &mut shard,
                &mut ciface,
                &mut cdev,
                &mut csocks,
                &mut out_rx,
                false,
            );
            tokio::task::yield_now().await;
            shard.pump(false);
            while let Ok(p) = out_rx.try_recv() {
                cdev.rx.push_back(p);
            }
            let now = shard.smol_now();
            let _ = ciface.poll(now, &mut cdev, &mut csocks);
            let s = csocks.get_mut::<TcpSocket>(act_h);
            while s.can_recv() {
                got += s.recv(|d| (d.len(), d.len())).unwrap_or(0);
            }
            if got >= msg.len() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(got, msg.len(), "active echo round {round} failed");
    }
    let echo_visits = shard.take_bridge_visits();
    assert!(
        echo_visits < 200,
        "pumping 1 active connection over 20 rounds with 512 idle connections scanned too many bridges: {echo_visits}"
    );

    // 4. Verify aborted (ab == 2) connection is reaped without scanning idle bridges
    let mut ab_s = TcpSocket::new(
        TcpSocketBuffer::new(vec![0u8; 4096]),
        TcpSocketBuffer::new(vec![0u8; 4096]),
    );
    ab_s.connect(
        ciface.context(),
        (IpAddress::v4(10, 254, 254, 9), 8080),
        46001,
    )
    .unwrap();
    let ab_h = csocks.add(ab_s);
    for _ in 0..8 {
        step(
            &mut shard,
            &mut ciface,
            &mut cdev,
            &mut csocks,
            &mut out_rx,
            false,
        );
        if csocks.get::<TcpSocket>(ab_h).state() == TcpState::Established {
            break;
        }
    }
    assert_eq!(shard.active_conns(), IDLE + 2);
    let ab_key = (
        "198.18.0.1:46001".parse().unwrap(),
        "10.254.254.9:8080".parse().unwrap(),
    );
    let _ = shard.take_bridge_visits();
    shard.force_abort(ab_key);
    shard.pump(false);
    assert_eq!(
        shard.active_conns(),
        IDLE + 1,
        "aborted slot must be reaped"
    );
    assert!(!shard.contains_key(ab_key));
    let ab_visits = shard.take_bridge_visits();
    assert!(
        ab_visits <= 4,
        "reaping aborted slot scanned too many bridges: {ab_visits}"
    );
    csocks.remove(ab_h);

    // 5. Verify SynReceived (>15s) connection is reaped on sweep without scanning idle bridges
    let mut syn_s = TcpSocket::new(
        TcpSocketBuffer::new(vec![0u8; 4096]),
        TcpSocketBuffer::new(vec![0u8; 4096]),
    );
    syn_s
        .connect(
            ciface.context(),
            (IpAddress::v4(10, 254, 254, 9), 8080),
            46002,
        )
        .unwrap();
    let syn_h = csocks.add(syn_s);
    let now = shard.smol_now();
    let _ = ciface.poll(now, &mut cdev, &mut csocks);
    // Deliver ONLY the SYN (do not feed SYN-ACK back to client so shard stays in SynReceived)
    while let Some(p) = cdev.tx.pop_front() {
        shard.feed_inbound(p);
    }
    shard.pump(false);
    while out_rx.try_recv().is_ok() {}
    let syn_key = (
        "198.18.0.1:46002".parse().unwrap(),
        "10.254.254.9:8080".parse().unwrap(),
    );
    assert_eq!(shard.tcp_state(syn_key), Some(TcpState::SynReceived));
    assert!(shard.is_expiring(syn_key));
    shard.backdate_created(syn_key, Duration::from_secs(16));
    let _ = shard.take_bridge_visits();
    shard.pump(true);
    assert_eq!(
        shard.active_conns(),
        IDLE + 1,
        "expired SynReceived slot must be reaped"
    );
    assert!(shard.expiring_is_empty());
    let syn_visits = shard.take_bridge_visits();
    assert!(
        syn_visits <= 4,
        "reaping SynReceived scanned too many bridges: {syn_visits}"
    );
    csocks.remove(syn_h);

    // 6. Verify TimeWait (>2s) connection is reaped on sweep without scanning idle bridges
    let mut tw_s = TcpSocket::new(
        TcpSocketBuffer::new(vec![0u8; 4096]),
        TcpSocketBuffer::new(vec![0u8; 4096]),
    );
    tw_s.connect(
        ciface.context(),
        (IpAddress::v4(10, 254, 254, 9), 445),
        46003,
    )
    .unwrap();
    let tw_h = csocks.add(tw_s);
    let tw_key = (
        "198.18.0.1:46003".parse().unwrap(),
        "10.254.254.9:445".parse().unwrap(),
    );
    for _ in 0..20 {
        step(
            &mut shard,
            &mut ciface,
            &mut cdev,
            &mut csocks,
            &mut out_rx,
            false,
        );
        let s = csocks.get_mut::<TcpSocket>(tw_h);
        while s.can_recv() {
            let _ = s.recv(|d| (d.len(), ()));
        }
        if s.state() == TcpState::CloseWait {
            s.close();
        }
        tokio::task::yield_now().await;
        if shard.tcp_state(tw_key) == Some(TcpState::TimeWait) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(
        shard.tcp_state(tw_key),
        Some(TcpState::TimeWait),
        "TimeWait slot should still exist"
    );
    assert!(shard.is_expiring(tw_key));
    shard.backdate_closing(tw_key, Duration::from_secs(3));
    let _ = shard.take_bridge_visits();
    shard.pump(true);
    assert_eq!(
        shard.active_conns(),
        IDLE + 1,
        "expired TimeWait slot must be reaped"
    );
    assert!(shard.expiring_is_empty());
    let tw_visits = shard.take_bridge_visits();
    assert!(
        tw_visits <= 4,
        "reaping TimeWait scanned too many bridges: {tw_visits}"
    );
    csocks.remove(tw_h);

    shard_sd.cancel();
    sd.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn regression_udp_pool_cold_lookup_dead_reclaim_and_lru_eviction() {
    use fletch::inbound::{NoopUdpRxHandler, UdpRelayPool, UdpSlotKey, MAX_UDP_RELAYS};
    use fletch::proxy::{DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::{Barrier, Notify};

    init_crypto_provider();

    struct ControllableRelay {
        kill: Arc<Notify>,
        killed: Arc<AtomicBool>,
    }

    #[async_trait::async_trait]
    impl PacketRelay for ControllableRelay {
        async fn send_to(&self, data: &[u8], _target: &TargetAddr) -> anyhow::Result<usize> {
            Ok(data.len())
        }
        async fn recv_from(&self, _buf: &mut [u8]) -> anyhow::Result<(usize, TargetAddr)> {
            while !self.killed.load(Ordering::Acquire) {
                let fut = self.kill.notified();
                tokio::pin!(fut);
                fut.as_mut().enable();
                if self.killed.load(Ordering::Acquire) {
                    break;
                }
                fut.await;
            }
            anyhow::bail!("relay closed")
        }
    }

    struct ControllableOutbound {
        name: String,
        kills: parking_lot::Mutex<Vec<(Arc<AtomicBool>, Arc<Notify>)>>,
        barrier: parking_lot::Mutex<Option<Arc<Barrier>>>,
    }

    impl ControllableOutbound {
        fn new(name: &str) -> Self {
            Self {
                name: name.to_string(),
                kills: parking_lot::Mutex::new(Vec::new()),
                barrier: parking_lot::Mutex::new(None),
            }
        }

        fn kill_idx(&self, idx: usize) {
            let (flag, ntf) = self.kills.lock()[idx].clone();
            flag.store(true, Ordering::Release);
            ntf.notify_waiters();
        }

        fn set_barrier(&self, b: Option<Arc<Barrier>>) {
            *self.barrier.lock() = b;
        }
    }

    #[async_trait::async_trait]
    impl OutboundHandler for ControllableOutbound {
        fn name(&self) -> &str {
            &self.name
        }
        fn proto_type(&self) -> &str {
            "MockCtrlUdp"
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<DialedTcp> {
            anyhow::bail!("tcp unused")
        }
        async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<DialedUdp> {
            let b = self.barrier.lock().clone();
            if let Some(barrier) = b {
                barrier.wait().await;
            }
            let killed = Arc::new(AtomicBool::new(false));
            let kill = Arc::new(Notify::new());
            self.kills.lock().push((killed.clone(), kill.clone()));
            Ok(DialedUdp::simple(
                Arc::new(ControllableRelay { kill, killed }),
                &self.name,
            ))
        }
    }

    let make_tun = || {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
proxies:
  - { name: CtrlOb, type: direct }
rules:
  - MATCH,CtrlOb
"#,
        )
        .unwrap();
        let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
        (tmp, tun)
    };

    let slot_for = |ob_arc: &Arc<str>, idx: u16| {
        let hi = ((idx >> 8) & 0xff) as u8;
        let lo = (idx & 0xff) as u8;
        UdpSlotKey::PinnedFake(ob_arc.clone(), IpAddr::V4(Ipv4Addr::new(198, 18, hi, lo)))
    };

    let meta = Metadata::from_target(
        Network::Udp,
        "Test",
        None,
        TargetAddr::Ip("198.18.0.1:443".parse().unwrap()),
    );
    let ob_arc: Arc<str> = Arc::from("CtrlOb");

    let wait_warm_none = |pool: Arc<UdpRelayPool>,
                          key: UdpSlotKey,
                          route_gen: u64,
                          ob: Arc<dyn OutboundHandler>| async move {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if pool.try_get_warm(&key, route_gen, &ob).is_none() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for killed relay to become dead"
            );
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };

    // -------------------------------------------------------------------------
    // 1. Cold-flow lookup below capacity (no unconditional sweep of unrelated dead
    //    entries; target dead slot is replaced in O(1)).
    // -------------------------------------------------------------------------
    {
        let (_tmp, tun) = make_tun();
        let route_gen = tun.config_generation();
        let cancel = CancellationToken::new();
        let pool = Arc::new(UdpRelayPool::new(tun.clone(), cancel.clone()));
        let handle = pool.handle();
        let ob_ctrl = Arc::new(ControllableOutbound::new("CtrlOb"));
        let ob: Arc<dyn OutboundHandler> = ob_ctrl.clone();

        let mut act_ids = Vec::new();
        for i in 0..4u16 {
            let (_, _, act) = handle
                .get_or_dial(
                    slot_for(&ob_arc, i),
                    ob.clone(),
                    "MATCH".into(),
                    String::new(),
                    route_gen,
                    &meta,
                    None,
                    NoopUdpRxHandler,
                )
                .await
                .unwrap()
                .unwrap();
            act_ids.push(act.id);
        }
        assert_eq!(tun.udp_pool_stats().active_relays, 4);

        // Kill slot 1 (with on_dead: None so background sweep does not run).
        ob_ctrl.kill_idx(1);
        wait_warm_none(pool.clone(), slot_for(&ob_arc, 1), route_gen, ob.clone()).await;

        // Cold-flow dial for an unrelated slot 4 below capacity must succeed without
        // sweeping unrelated dead slot 1.
        let (_, _, act4) = handle
            .get_or_dial(
                slot_for(&ob_arc, 4),
                ob.clone(),
                "MATCH".into(),
                String::new(),
                route_gen,
                &meta,
                None,
                NoopUdpRxHandler,
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tun.udp_pool_stats().active_relays, 5);
        let conns: Vec<String> = tun
            .connections
            .snapshot()
            .connections
            .into_iter()
            .map(|c| c.id)
            .collect();
        assert!(
            conns.contains(&act_ids[1].to_string()),
            "unrelated dead slot 1 should not be swept on cold lookup below capacity"
        );
        assert!(conns.contains(&act4.id.to_string()));

        // Cold-flow dial for dead slot 1 itself must replace it in O(1) and unregister old conn.
        let (_, _, act1_new) = handle
            .get_or_dial(
                slot_for(&ob_arc, 1),
                ob.clone(),
                "MATCH".into(),
                String::new(),
                route_gen,
                &meta,
                None,
                NoopUdpRxHandler,
            )
            .await
            .unwrap()
            .unwrap();
        assert_ne!(act1_new.id, act_ids[1]);
        assert_eq!(tun.udp_pool_stats().active_relays, 5);
        let conns: Vec<String> = tun
            .connections
            .snapshot()
            .connections
            .into_iter()
            .map(|c| c.id)
            .collect();
        assert!(
            !conns.contains(&act_ids[1].to_string()),
            "old dead slot 1 connection must be unregistered when replaced"
        );
        assert!(conns.contains(&act1_new.id.to_string()));
        assert!(pool
            .try_get_warm(&slot_for(&ob_arc, 1), route_gen, &ob)
            .is_some());

        cancel.cancel();
        pool.teardown();
    }

    // -------------------------------------------------------------------------
    // 2. Pre-dial dead-before-live reclamation at MAX_UDP_RELAYS + live LRU eviction.
    // -------------------------------------------------------------------------
    {
        let (_tmp, tun) = make_tun();
        let route_gen = tun.config_generation();
        let cancel = CancellationToken::new();
        let pool = Arc::new(UdpRelayPool::new(tun.clone(), cancel.clone()));
        let handle = pool.handle();
        let ob_ctrl = Arc::new(ControllableOutbound::new("CtrlOb"));
        let ob: Arc<dyn OutboundHandler> = ob_ctrl.clone();

        let mut acts = Vec::new();
        for i in 0..MAX_UDP_RELAYS as u16 {
            let (_, _, act) = handle
                .get_or_dial(
                    slot_for(&ob_arc, i),
                    ob.clone(),
                    "MATCH".into(),
                    String::new(),
                    route_gen,
                    &meta,
                    None,
                    NoopUdpRxHandler,
                )
                .await
                .unwrap()
                .unwrap();
            acts.push(act);
        }
        assert_eq!(tun.udp_pool_stats().active_relays, MAX_UDP_RELAYS as u64);

        // Make slot 0 strictly the oldest live LRU entry.
        tokio::time::sleep(Duration::from_millis(5)).await;
        for i in 1..MAX_UDP_RELAYS as u16 {
            assert!(pool
                .try_get_warm(&slot_for(&ob_arc, i), route_gen, &ob)
                .is_some());
        }

        // Kill slot 50 (with on_dead: None so it stays in the map until capacity check).
        ob_ctrl.kill_idx(50);
        wait_warm_none(pool.clone(), slot_for(&ob_arc, 50), route_gen, ob.clone()).await;

        // Dial slot 64 at capacity: dead slot 50 must be reclaimed BEFORE live LRU slot 0.
        let (_, _, act64) = handle
            .get_or_dial(
                slot_for(&ob_arc, 64),
                ob.clone(),
                "MATCH".into(),
                String::new(),
                route_gen,
                &meta,
                None,
                NoopUdpRxHandler,
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tun.udp_pool_stats().active_relays, MAX_UDP_RELAYS as u64);
        assert_eq!(tun.connections.snapshot().connections.len(), MAX_UDP_RELAYS);

        let (_, warm0) = pool
            .try_get_warm(&slot_for(&ob_arc, 0), route_gen, &ob)
            .expect("live LRU slot 0 must survive when dead slot 50 can be reclaimed");
        assert_eq!(warm0.id, acts[0].id);
        let conns: Vec<String> = tun
            .connections
            .snapshot()
            .connections
            .into_iter()
            .map(|c| c.id)
            .collect();
        assert!(
            !conns.contains(&acts[50].id.to_string()),
            "dead slot 50 must be closed and unregistered on pre-dial capacity reclamation"
        );
        assert!(conns.contains(&act64.id.to_string()));

        // Now all 64 relays are live. Make slot 0 oldest LRU again and dial slot 65.
        tokio::time::sleep(Duration::from_millis(5)).await;
        for i in 1..=64u16 {
            if i == 50 {
                continue;
            }
            assert!(pool
                .try_get_warm(&slot_for(&ob_arc, i), route_gen, &ob)
                .is_some());
        }
        let (_, _, act65) = handle
            .get_or_dial(
                slot_for(&ob_arc, 65),
                ob.clone(),
                "MATCH".into(),
                String::new(),
                route_gen,
                &meta,
                None,
                NoopUdpRxHandler,
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tun.udp_pool_stats().active_relays, MAX_UDP_RELAYS as u64);
        assert_eq!(tun.connections.snapshot().connections.len(), MAX_UDP_RELAYS);
        assert!(
            pool.try_get_warm(&slot_for(&ob_arc, 0), route_gen, &ob)
                .is_none(),
            "oldest live LRU slot 0 must be evicted when pool is full of live relays"
        );
        assert!(acts[0].stats.cancel.is_cancelled());
        let conns: Vec<String> = tun
            .connections
            .snapshot()
            .connections
            .into_iter()
            .map(|c| c.id)
            .collect();
        assert!(!conns.contains(&acts[0].id.to_string()));
        assert!(conns.contains(&act65.id.to_string()));

        cancel.cancel();
        pool.teardown();
    }

    // -------------------------------------------------------------------------
    // 3. Post-dial dead-before-live reclamation under concurrent dials at capacity.
    // -------------------------------------------------------------------------
    {
        let (_tmp, tun) = make_tun();
        let route_gen = tun.config_generation();
        let cancel = CancellationToken::new();
        let pool = Arc::new(UdpRelayPool::new(tun.clone(), cancel.clone()));
        let handle = pool.handle();
        let ob_ctrl = Arc::new(ControllableOutbound::new("CtrlOb"));
        let ob: Arc<dyn OutboundHandler> = ob_ctrl.clone();

        let mut acts = Vec::new();
        for i in 0..(MAX_UDP_RELAYS - 1) as u16 {
            let (_, _, act) = handle
                .get_or_dial(
                    slot_for(&ob_arc, i),
                    ob.clone(),
                    "MATCH".into(),
                    String::new(),
                    route_gen,
                    &meta,
                    None,
                    NoopUdpRxHandler,
                )
                .await
                .unwrap()
                .unwrap();
            acts.push(act);
        }
        assert_eq!(
            tun.udp_pool_stats().active_relays,
            (MAX_UDP_RELAYS - 1) as u64
        );

        // Make slot 0 strictly oldest live LRU.
        tokio::time::sleep(Duration::from_millis(5)).await;
        for i in 1..(MAX_UDP_RELAYS - 1) as u16 {
            assert!(pool
                .try_get_warm(&slot_for(&ob_arc, i), route_gen, &ob)
                .is_some());
        }

        // Synchronize 2 concurrent dials + test task at a 3-way barrier inside dial_udp.
        let barrier = Arc::new(Barrier::new(3));
        ob_ctrl.set_barrier(Some(barrier.clone()));

        let h1 = handle.clone();
        let ob1 = ob.clone();
        let k63 = slot_for(&ob_arc, 63);
        let m1 = meta.clone();
        let t1 = tokio::spawn(async move {
            h1.get_or_dial(
                k63,
                ob1,
                "MATCH".into(),
                String::new(),
                route_gen,
                &m1,
                None,
                NoopUdpRxHandler,
            )
            .await
        });

        let h2 = handle.clone();
        let ob2 = ob.clone();
        let k64 = slot_for(&ob_arc, 64);
        let m2 = meta.clone();
        let t2 = tokio::spawn(async move {
            h2.get_or_dial(
                k64,
                ob2,
                "MATCH".into(),
                String::new(),
                route_gen,
                &m2,
                None,
                NoopUdpRxHandler,
            )
            .await
        });

        // Wait until both dials are in flight (past pre-dial check, blocked at barrier).
        // Kill slot 20 while both dials are in flight so post-dial insert must drain it first.
        tokio::time::sleep(Duration::from_millis(10)).await;
        ob_ctrl.kill_idx(20);
        wait_warm_none(pool.clone(), slot_for(&ob_arc, 20), route_gen, ob.clone()).await;

        // Release both concurrent dials.
        barrier.wait().await;
        assert!(t1.await.unwrap().unwrap().is_some());
        assert!(t2.await.unwrap().unwrap().is_some());

        assert_eq!(tun.udp_pool_stats().active_relays, MAX_UDP_RELAYS as u64);
        assert_eq!(tun.connections.snapshot().connections.len(), MAX_UDP_RELAYS);
        assert!(
            pool.try_get_warm(&slot_for(&ob_arc, 0), route_gen, &ob)
                .is_some(),
            "live LRU slot 0 must survive post-dial insert when dead slot 20 is present"
        );
        let conns: Vec<String> = tun
            .connections
            .snapshot()
            .connections
            .into_iter()
            .map(|c| c.id)
            .collect();
        assert!(
            !conns.contains(&acts[20].id.to_string()),
            "dead slot 20 must be reclaimed during post-dial insert"
        );
        assert!(pool
            .try_get_warm(&slot_for(&ob_arc, 63), route_gen, &ob)
            .is_some());
        assert!(pool
            .try_get_warm(&slot_for(&ob_arc, 64), route_gen, &ob)
            .is_some());

        cancel.cancel();
        pool.teardown();
    }

    // -------------------------------------------------------------------------
    // 4. on_dead notification + sweep_dead cleanup.
    // -------------------------------------------------------------------------
    {
        let (_tmp, tun) = make_tun();
        let route_gen = tun.config_generation();
        let cancel = CancellationToken::new();
        let pool = Arc::new(UdpRelayPool::new(tun.clone(), cancel.clone()));
        let handle = pool.handle();
        let ob_ctrl = Arc::new(ControllableOutbound::new("CtrlOb"));
        let ob: Arc<dyn OutboundHandler> = ob_ctrl.clone();
        let on_dead = Arc::new(Notify::new());

        let key = slot_for(&ob_arc, 1);
        let (_, _, act) = handle
            .get_or_dial(
                key.clone(),
                ob.clone(),
                "MATCH".into(),
                String::new(),
                route_gen,
                &meta,
                Some(on_dead.clone()),
                NoopUdpRxHandler,
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tun.udp_pool_stats().active_relays, 1);

        let notified = on_dead.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        ob_ctrl.kill_idx(0);
        tokio::time::timeout(Duration::from_secs(2), notified)
            .await
            .expect("on_dead notify must fire when relay task exits");

        pool.sweep_dead();
        assert!(pool.try_get_warm(&key, route_gen, &ob).is_none());
        assert_eq!(tun.udp_pool_stats().active_relays, 0);
        let act_id_str = act.id.to_string();
        assert!(
            tun.connections
                .snapshot()
                .connections
                .iter()
                .all(|c| c.id != act_id_str),
            "sweep_dead must unregister dead relay connection"
        );

        cancel.cancel();
        pool.teardown();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn regression_udp_pool_rx_handler_borrowed_slice_and_lifecycle() {
    use fletch::inbound::{SyncUdpRxHandler, UdpRelayPool, UdpSlotKey};
    use fletch::proxy::{DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
    use std::sync::atomic::Ordering;
    use tokio::sync::Notify;

    init_crypto_provider();

    enum RxStep {
        Packet(TargetAddr, Vec<u8>),
        TransientErr,
    }

    struct ScriptedRelay {
        steps: parking_lot::Mutex<VecDeque<RxStep>>,
        gate: Arc<Notify>,
    }

    #[async_trait::async_trait]
    impl PacketRelay for ScriptedRelay {
        async fn send_to(&self, data: &[u8], _target: &TargetAddr) -> anyhow::Result<usize> {
            Ok(data.len())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> anyhow::Result<(usize, TargetAddr)> {
            loop {
                if let Some(step) = self.steps.lock().pop_front() {
                    match step {
                        RxStep::Packet(src, data) => {
                            buf[..data.len()].copy_from_slice(&data);
                            return Ok((data.len(), src));
                        }
                        RxStep::TransientErr => {
                            return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock).into());
                        }
                    }
                }
                self.gate.notified().await;
            }
        }
    }

    struct ScriptedOutbound {
        relay: Arc<ScriptedRelay>,
    }

    #[async_trait::async_trait]
    impl OutboundHandler for ScriptedOutbound {
        fn name(&self) -> &str {
            "ScriptedOb"
        }
        fn proto_type(&self) -> &str {
            "Scripted"
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<DialedTcp> {
            anyhow::bail!("tcp unused")
        }
        async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<DialedUdp> {
            Ok(DialedUdp::simple(self.relay.clone(), self.name()))
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml(
        r#"
mode: rule
log-level: silent
proxies:
  - { name: ScriptedOb, type: direct }
rules:
  - MATCH,ScriptedOb
"#,
    )
    .unwrap();
    let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
    let route_gen = tun.config_generation();
    let cancel = CancellationToken::new();
    let pool = Arc::new(UdpRelayPool::new(tun.clone(), cancel.clone()));
    let handle = pool.handle();

    let src1 = TargetAddr::Ip("1.1.1.1:53".parse().unwrap());
    let src2 = TargetAddr::Ip("8.8.8.8:443".parse().unwrap());
    let src3 = TargetAddr::Ip("9.9.9.9:53".parse().unwrap());
    let relay = Arc::new(ScriptedRelay {
        steps: parking_lot::Mutex::new(VecDeque::from([
            RxStep::Packet(src1.clone(), b"hello-udp".to_vec()),
            RxStep::TransientErr,
            RxStep::Packet(src2.clone(), b"second-frame!".to_vec()),
            RxStep::Packet(src3.clone(), b"stop-now".to_vec()),
        ])),
        gate: Arc::new(Notify::new()),
    });
    let ob: Arc<dyn OutboundHandler> = Arc::new(ScriptedOutbound {
        relay: relay.clone(),
    });
    let key = UdpSlotKey::Shared(Arc::from("ScriptedOb"));
    let meta = Metadata::from_target(
        Network::Udp,
        "Test",
        None,
        TargetAddr::Ip("1.1.1.1:53".parse().unwrap()),
    );

    let seen = Arc::new(parking_lot::Mutex::new(Vec::<(TargetAddr, Vec<u8>)>::new()));
    let seen_c = seen.clone();
    let on_dead = Arc::new(Notify::new());
    let dl_before = tun.connections.traffic.totals().1;

    let notified = on_dead.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();

    let (_, _, act) = handle
        .get_or_dial(
            key.clone(),
            ob.clone(),
            "MATCH".into(),
            String::new(),
            route_gen,
            &meta,
            Some(on_dead.clone()),
            SyncUdpRxHandler(move |src, payload: &[u8]| {
                seen_c.lock().push((src, payload.to_vec()));
                payload != b"stop-now"
            }),
        )
        .await
        .unwrap()
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), notified)
        .await
        .expect("on_dead must fire when UdpRxHandler::on_rx returns false");

    let recorded = seen.lock().clone();
    assert_eq!(
        recorded,
        vec![
            (src1, b"hello-udp".to_vec()),
            (src2, b"second-frame!".to_vec()),
            (src3, b"stop-now".to_vec()),
        ],
        "transient error must be skipped and all borrowed slices delivered in order"
    );

    // Download accounting counts only packets where on_rx returned true.
    let expected_bytes = (b"hello-udp".len() + b"second-frame!".len()) as u64;
    assert_eq!(act.stats.download.load(Ordering::Relaxed), expected_bytes);
    let dl_after = tun.connections.traffic.totals().1;
    assert_eq!(dl_after.saturating_sub(dl_before), expected_bytes);

    // Dead entry must be marked dead and swept cleanly.
    assert!(pool.try_get_warm(&key, route_gen, &ob).is_none());
    pool.sweep_dead();
    assert_eq!(tun.udp_pool_stats().active_relays, 0);

    cancel.cancel();
    relay.gate.notify_waiters();
    pool.teardown();
}
