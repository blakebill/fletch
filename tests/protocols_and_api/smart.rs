use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_health_check_lazy_skip_and_cross_group_singleflight() {
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use tokio::sync::Barrier;

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_port = ln.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let delay_ms = Arc::new(AtomicU64::new(120));
    let sd = CancellationToken::new();
    {
        let h = hits.clone();
        let d = delay_ms.clone();
        let c = sd.clone();
        tokio::spawn(async move {
            loop {
                let acc = tokio::select! {
                    biased;
                    _ = c.cancelled() => break,
                    r = ln.accept() => match r { Ok(v) => v, Err(_) => break }
                };
                let (mut s, _) = acc;
                let hc = h.clone();
                let dc = d.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    hc.fetch_add(1, Ordering::AcqRel);
                    let wait = dc.load(Ordering::Relaxed);
                    if wait > 0 {
                        tokio::time::sleep(Duration::from_millis(wait)).await;
                    }
                    let _ = s
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    let _ = s.shutdown().await;
                });
            }
        });
    }

    let tmp = tempfile::tempdir().unwrap();
    let probe_url = format!("http://127.0.0.1:{probe_port}/generate_204");

    // 1. Default lazy (omitted -> true): Smart & Fallback with interval=5 must NOT probe while idle.
    let cfg_lazy = parse_and_validate_yaml(&format!(
        r#"
mixed-port: 0
mode: rule
log-level: silent
proxy-groups:
  - name: SmartLazy
    type: smart
    proxies: [DIRECT]
    url: "{probe_url}"
    interval: 5
  - name: FallbackLazy
    type: fallback
    proxies: [DIRECT]
    url: "{probe_url}"
    interval: 5
rules:
  - MATCH,DIRECT
"#
    ))
    .unwrap();
    let tun = Tunnel::from_config(cfg_lazy, tmp.path()).unwrap();
    tokio::time::sleep(Duration::from_millis(5600)).await;
    assert_eq!(
        hits.load(Ordering::Acquire),
        0,
        "idle lazy=default groups must not fire background health probes"
    );

    // 2. Concurrent probe_proxy_delay calls on same (proxy, url) coalesce via singleflight.
    let bar = Arc::new(Barrier::new(6));
    let mut tasks = Vec::with_capacity(6);
    for _ in 0..6 {
        let t = tun.clone();
        let u = probe_url.clone();
        let b = bar.clone();
        tasks.push(tokio::spawn(async move {
            b.wait().await;
            t.probe_proxy_delay("DIRECT", &u, 4000).await.unwrap()
        }));
    }
    for t in tasks {
        assert!(t.await.unwrap() >= 1);
    }
    assert_eq!(
        hits.load(Ordering::Acquire),
        1,
        "6 simultaneous probe_proxy_delay calls for same (node, url) must coalesce into 1 upstream probe"
    );

    // 3. Two non-lazy groups sharing the same member & URL with interval=5 coalesce into 1 probe per tick.
    hits.store(0, Ordering::Release);
    delay_ms.store(80, Ordering::Release);
    let cfg_eager = parse_and_validate_yaml(&format!(
        r#"
mixed-port: 0
mode: rule
log-level: silent
proxy-groups:
  - name: SmartEager
    type: smart
    lazy: false
    proxies: [DIRECT]
    url: "{probe_url}"
    interval: 5
  - name: FallbackEager
    type: fallback
    lazy: false
    proxies: [DIRECT]
    url: "{probe_url}"
    interval: 5
rules:
  - MATCH,DIRECT
"#
    ))
    .unwrap();
    tun.reload_config_with_providers(cfg_eager, None)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(5700)).await;
    let eager_hits = hits.load(Ordering::Acquire);
    assert_eq!(
        eager_hits, 1,
        "two lazy:false groups sharing same (member, url) must coalesce into 1 background probe per interval, got {eager_hits}"
    );

    drop(tun);
    sd.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smart_v2_ecosystem_asn_throughput_hysteresis_hedged_relay_and_decisions_api() {
    use fletch::geodata::fgd::{compile_fgd_v2_with_asn_bytes, FgdAsnInput};
    use fletch::proxy::group::smart::SmartGroup;
    use fletch::proxy::group::smart_engine::derive_smart_bucket;
    use fletch::proxy::group::MemberSource;
    use fletch::proxy::{DialedTcp, DialedUdp, OutboundHandler};
    use std::collections::HashMap;
    use std::net::Ipv6Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    init_crypto_provider();

    fn meta_domain(host: &str) -> Metadata {
        Metadata::from_target(
            Network::Tcp,
            "smart-v2-test",
            None,
            TargetAddr::Domain(host.to_string(), 443),
        )
    }

    fn meta_ip(ip: IpAddr) -> Metadata {
        Metadata::from_target(
            Network::Tcp,
            "smart-v2-test",
            None,
            TargetAddr::Ip(SocketAddr::new(ip, 443)),
        )
    }

    async fn http_call_full(addr: SocketAddr, method: &str, path: &str) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let req =
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut raw))
            .await
            .expect("HTTP controller response timed out")
            .unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (code, head.to_ascii_lowercase(), body.to_string())
    }

    struct MockSmartOutbound {
        name: String,
        dial_delay: Duration,
        paced_payload: Option<(usize, Duration, usize)>,
    }
    #[async_trait::async_trait]
    impl OutboundHandler for MockSmartOutbound {
        fn name(&self) -> &str {
            &self.name
        }
        fn proto_type(&self) -> &str {
            "Mock"
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(&self, _meta: &Metadata) -> anyhow::Result<DialedTcp> {
            if !self.dial_delay.is_zero() {
                tokio::time::sleep(self.dial_delay).await;
            }
            let (cli, mut srv) = tokio::io::duplex(64 * 1024);
            let paced = self.paced_payload;
            tokio::spawn(async move {
                if let Some((c1, pause, c2)) = paced {
                    let mut trig = [0u8; 1];
                    if srv.read_exact(&mut trig).await.is_err() {
                        return;
                    }
                    if c1 > 0 {
                        let chunk = vec![0x5Au8; c1];
                        if srv.write_all(&chunk).await.is_err() {
                            return;
                        }
                        let _ = srv.flush().await;
                    }
                    if !pause.is_zero() {
                        tokio::time::sleep(pause).await;
                    }
                    if c2 > 0 {
                        let chunk = vec![0xA5u8; c2];
                        let _ = srv.write_all(&chunk).await;
                        let _ = srv.flush().await;
                    }
                    let _ = srv.shutdown().await;
                } else {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = srv.read(&mut buf).await {
                        if n > 0 {
                            let _ = srv.write_all(&buf[..n]).await;
                            let _ = srv.flush().await;
                        }
                    }
                }
            });
            Ok(DialedTcp {
                stream: Box::new(cli),
                chain: vec![self.name.clone()],
                needs_handshake_on_first_write: false,
            })
        }
        async fn dial_udp(&self, _meta: &Metadata) -> anyhow::Result<DialedUdp> {
            anyhow::bail!("no udp")
        }
    }

    fn make_smart_group(
        name: &str,
        mode: &str,
        members: Vec<Arc<dyn OutboundHandler>>,
        geo: Option<Arc<GeoDatabase>>,
    ) -> Arc<SmartGroup> {
        let mut map = HashMap::new();
        let mut tags = Vec::with_capacity(members.len());
        for m in &members {
            tags.push(m.name().to_string());
            map.insert(m.name().to_string(), m.clone());
        }
        let fallback = members[0].clone();
        let src = MemberSource::new(
            tags,
            vec![],
            false,
            false,
            vec![],
            None,
            None,
            None,
            Arc::new(parking_lot::RwLock::new(map)),
            Arc::new(parking_lot::RwLock::new(None)),
        );
        SmartGroup::new_with_geo(
            name.to_string(),
            mode.to_string(),
            String::new(),
            false,
            false,
            None,
            src,
            fallback,
            geo,
        )
    }

    // (a) Ecosystem & eTLD+1 & .fgd ASN Bucketing
    let tmp = tempfile::tempdir().unwrap();
    let asn_in = FgdAsnInput {
        v4: vec![(
            u32::from(Ipv4Addr::new(142, 250, 0, 0)),
            u32::from(Ipv4Addr::new(142, 250, 255, 255)),
            15169,
        )],
        v6: vec![],
    };
    let (fgd_bytes, _, _, asn_cnt) = compile_fgd_v2_with_asn_bytes(&[], &[], Some(&asn_in));
    assert!(asn_cnt >= 1, "expected >=1 ASN range in compiled .fgd v2");
    std::fs::write(tmp.path().join("fletch.fgd"), &fgd_bytes).unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));

    for host in [
        "www.youtube.com",
        "rr3---sn-i3b7kn7d.googlevideo.com",
        "accounts.google.com",
        "www.google.co.jp",
        "i.ytimg.com",
        "youtubei.googleapis.com",
    ] {
        assert_eq!(
            derive_smart_bucket(&meta_domain(host), Some(geo.as_ref())),
            "@google",
            "expected @google ecosystem bucket for {host}"
        );
    }
    assert_eq!(
        derive_smart_bucket(&meta_domain("api.v2.github.com"), Some(geo.as_ref())),
        "@github"
    );
    assert_eq!(
        derive_smart_bucket(
            &meta_domain("objects.githubusercontent.com"),
            Some(geo.as_ref())
        ),
        "@github"
    );
    assert_eq!(
        derive_smart_bucket(&meta_domain("cdn1.sub.example.co.jp"), Some(geo.as_ref())),
        "example.co.jp"
    );
    assert_eq!(
        derive_smart_bucket(&meta_domain("img.sub.mysite.com"), Some(geo.as_ref())),
        "mysite.com"
    );
    assert_eq!(
        derive_smart_bucket(
            &meta_ip(IpAddr::V4(Ipv4Addr::new(142, 250, 10, 1))),
            Some(geo.as_ref())
        ),
        "asn:15169"
    );
    assert_eq!(
        derive_smart_bucket(
            &meta_ip(IpAddr::V4(Ipv4Addr::new(142, 250, 200, 99))),
            Some(geo.as_ref())
        ),
        "asn:15169"
    );
    assert_eq!(
        derive_smart_bucket(
            &meta_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))),
            Some(geo.as_ref())
        ),
        "v4:203.0.113.0/24"
    );
    assert_eq!(
        derive_smart_bucket(
            &meta_ip(IpAddr::V6(Ipv6Addr::new(
                0x2001, 0xdb8, 0xabcd, 0, 0, 0, 0, 1
            ))),
            Some(geo.as_ref())
        ),
        "v6:2001:db8:abcd::/48"
    );

    {
        let node_a: Arc<dyn OutboundHandler> = Arc::new(MockSmartOutbound {
            name: "Eco-Node-A".to_string(),
            dial_delay: Duration::from_millis(5),
            paced_payload: None,
        });
        let node_b: Arc<dyn OutboundHandler> = Arc::new(MockSmartOutbound {
            name: "Eco-Node-B".to_string(),
            dial_delay: Duration::from_millis(5),
            paced_payload: None,
        });
        let smart_eco = make_smart_group(
            "Smart-Eco",
            "balanced",
            vec![node_a, node_b],
            Some(geo.clone()),
        );
        smart_eco.engine().set_url_test_prior("Eco-Node-A", 25);
        smart_eco.engine().set_url_test_prior("Eco-Node-B", 90);

        let mut d1 = smart_eco
            .dial_tcp(&meta_domain("www.youtube.com"))
            .await
            .unwrap();
        d1.stream.write_all(b"yt1").await.unwrap();
        let mut r1 = [0u8; 3];
        d1.stream.read_exact(&mut r1).await.unwrap();
        assert_eq!(&r1, b"yt1");

        let mut d2 = smart_eco
            .dial_tcp(&meta_domain("rr9---sn-xyz.googlevideo.com"))
            .await
            .unwrap();
        d2.stream.write_all(b"yt2").await.unwrap();
        let mut r2 = [0u8; 3];
        d2.stream.read_exact(&mut r2).await.unwrap();
        assert_eq!(&r2, b"yt2");

        assert_eq!(
            d1.chain[0], d2.chain[0],
            "YouTube & googlevideo must bind to the exact same Smart node"
        );
        assert_eq!(d1.chain[0], "Eco-Node-A");

        let insp = smart_eco.engine().inspect_json("Smart-Eco", "balanced", 32);
        let buckets = insp["buckets"].as_array().expect("buckets array");
        assert_eq!(
            buckets.len(),
            1,
            "YouTube & googlevideo must coalesce into a single @google bucket: {buckets:?}"
        );
        assert_eq!(buckets[0]["bucket"], "@google");
        assert_eq!(buckets[0]["selected"], "Eco-Node-A");
    }

    // (b) Passive Transfer Speed Scoring (with Anti-Noise Gate)
    {
        let tiny_node: Arc<dyn OutboundHandler> = Arc::new(MockSmartOutbound {
            name: "Tiny-Stream".to_string(),
            dial_delay: Duration::from_millis(5),
            paced_payload: Some((4 * 1024, Duration::ZERO, 0)),
        });
        let smart_tiny = make_smart_group("Smart-Tiny", "balanced", vec![tiny_node], None);
        let mut d_tiny = smart_tiny
            .dial_tcp(&meta_domain("small.example.com"))
            .await
            .unwrap();
        d_tiny.stream.write_all(b"G").await.unwrap();
        d_tiny.stream.flush().await.unwrap();
        let mut tiny_buf = Vec::new();
        d_tiny.stream.read_to_end(&mut tiny_buf).await.unwrap();
        assert_eq!(tiny_buf.len(), 4 * 1024);
        drop(d_tiny);
        let tiny_snap = smart_tiny.engine().snapshot(SmartNetwork::Tcp);
        assert_eq!(
            tiny_snap[0].throughput_samples, 0,
            "4 KiB transfer must be filtered out by the 256 KiB / 80ms anti-noise gate"
        );

        let bulk_node: Arc<dyn OutboundHandler> = Arc::new(MockSmartOutbound {
            name: "Bulk-Stream".to_string(),
            dial_delay: Duration::from_millis(5),
            paced_payload: Some((160 * 1024, Duration::from_millis(120), 160 * 1024)),
        });
        let smart_bulk = make_smart_group("Smart-Bulk", "balanced", vec![bulk_node], None);
        let mut d_bulk = smart_bulk
            .dial_tcp(&meta_domain("video.example.com"))
            .await
            .unwrap();
        d_bulk.stream.write_all(b"G").await.unwrap();
        d_bulk.stream.flush().await.unwrap();
        let mut bulk_buf = Vec::new();
        d_bulk.stream.read_to_end(&mut bulk_buf).await.unwrap();
        assert_eq!(bulk_buf.len(), 320 * 1024);
        drop(d_bulk);
        let bulk_snap = smart_bulk.engine().snapshot(SmartNetwork::Tcp);
        assert_eq!(
            bulk_snap[0].throughput_samples, 1,
            "320 KiB transfer over >=100ms must record 1 passive throughput sample"
        );
        assert!(
            bulk_snap[0].ewma_kbps > 5_000.0 && bulk_snap[0].peak_kbps >= bulk_snap[0].ewma_kbps,
            "expected positive measured kbps, got ewma={} peak={}",
            bulk_snap[0].ewma_kbps,
            bulk_snap[0].peak_kbps
        );

        let eng = SmartEngine::new(
            &["LowLat-Throttled".to_string(), "Fast-Bulk".to_string()],
            SmartOptions::for_mode("balanced"),
        );
        for _ in 0..3 {
            eng.record_for(
                "@google",
                SmartNetwork::Tcp,
                "LowLat-Throttled",
                Outcome::Success,
                15.0,
            );
            eng.record_for(
                "@google",
                SmartNetwork::Tcp,
                "Fast-Bulk",
                Outcome::Success,
                35.0,
            );
        }
        assert_eq!(
            eng.select_for("@google", SmartNetwork::Tcp)[0].tag,
            "LowLat-Throttled",
            "before throughput data, lower-latency node should rank #0"
        );
        eng.record_throughput_for(
            "@google",
            SmartNetwork::Tcp,
            "LowLat-Throttled",
            280 * 1024,
            Duration::from_millis(1200),
        );
        eng.record_throughput_for(
            "@google",
            SmartNetwork::Tcp,
            "Fast-Bulk",
            512 * 1024,
            Duration::from_millis(95),
        );
        let reranked = eng.select_for("@google", SmartNetwork::Tcp);
        assert_eq!(
            reranked[0].tag, "Fast-Bulk",
            "high-throughput node must beat low-latency throttled node: {reranked:?}"
        );
        eng.set_mode("latency");
        assert_eq!(
            eng.select_for("@google", SmartNetwork::Tcp)[0].tag,
            "Fast-Bulk"
        );
        eng.set_mode("balanced");
    }

    // (c) Hysteresis Stickiness (Anti-Flap) + Instant Failover + Staggered Hedged Dial
    {
        let eng = SmartEngine::new(
            &["Sticky-Node".to_string(), "Challenger-Node".to_string()],
            SmartOptions::for_mode("balanced"),
        );
        for _ in 0..5 {
            eng.record_for(
                "hyst.example.com",
                SmartNetwork::Tcp,
                "Sticky-Node",
                Outcome::Success,
                90.0,
            );
            eng.record_for(
                "hyst.example.com",
                SmartNetwork::Tcp,
                "Challenger-Node",
                Outcome::Success,
                75.0,
            );
        }
        eng.remember_host_for("hyst.example.com", SmartNetwork::Tcp, "Sticky-Node");
        let hold = eng.select_for("hyst.example.com", SmartNetwork::Tcp);
        assert_eq!(
            hold[0].tag, "Sticky-Node",
            "healthy sticky node must stay rank #0 against marginal challenger: {hold:?}"
        );

        for _ in 0..20 {
            eng.record_for(
                "hyst.example.com",
                SmartNetwork::Tcp,
                "Challenger-Node",
                Outcome::Success,
                20.0,
            );
        }
        let switched = eng.select_for("hyst.example.com", SmartNetwork::Tcp);
        assert_eq!(
            switched[0].tag, "Challenger-Node",
            "decisively faster challenger must overtake sticky node: {switched:?}"
        );

        let eng_fail = SmartEngine::new(
            &["Primary".to_string(), "Secondary".to_string()],
            SmartOptions::for_mode("balanced"),
        );
        for _ in 0..4 {
            eng_fail.record_for(
                "instant.example.com",
                SmartNetwork::Tcp,
                "Primary",
                Outcome::Success,
                55.0,
            );
            eng_fail.record_for(
                "instant.example.com",
                SmartNetwork::Tcp,
                "Secondary",
                Outcome::Success,
                65.0,
            );
        }
        eng_fail.remember_host_for("instant.example.com", SmartNetwork::Tcp, "Primary");
        assert_eq!(
            eng_fail.select_for("instant.example.com", SmartNetwork::Tcp)[0].tag,
            "Primary"
        );
        let healthy_hedge = eng_fail.hedge_delay_ms("Primary");
        assert!(
            healthy_hedge >= Duration::from_millis(180)
                && healthy_hedge <= Duration::from_millis(600),
            "unexpected healthy hedge delay: {healthy_hedge:?}"
        );
        eng_fail.record_for(
            "instant.example.com",
            SmartNetwork::Tcp,
            "Primary",
            Outcome::Failure,
            0.0,
        );
        assert_eq!(
            eng_fail.hedge_delay_ms("Primary"),
            Duration::from_millis(120),
            "node with recent failure must tighten hedge delay to 120ms"
        );
        let after_fail = eng_fail.select_for("instant.example.com", SmartNetwork::Tcp);
        assert_eq!(
            after_fail[0].tag, "Secondary",
            "single failure must immediately revoke stickiness: {after_fail:?}"
        );

        let stalled: Arc<dyn OutboundHandler> = Arc::new(MockSmartOutbound {
            name: "Stalled-Node".to_string(),
            dial_delay: Duration::from_secs(3),
            paced_payload: None,
        });
        let backup: Arc<dyn OutboundHandler> = Arc::new(MockSmartOutbound {
            name: "Backup-Node".to_string(),
            dial_delay: Duration::from_millis(10),
            paced_payload: None,
        });
        let smart_hedge = make_smart_group("Smart-Hedge", "balanced", vec![stalled, backup], None);
        smart_hedge.engine().set_url_test_prior("Stalled-Node", 20);
        smart_hedge.engine().set_url_test_prior("Backup-Node", 80);

        let t0 = Instant::now();
        let mut dialed = smart_hedge
            .dial_tcp(&meta_domain("blackhole.example.com"))
            .await
            .unwrap();
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(900),
            "hedged failover must complete via Backup-Node in <900ms (not 3s), took {elapsed:?}"
        );
        assert_eq!(
            dialed.chain[0], "Backup-Node",
            "hedged dial must win via Backup-Node, chain={:?}",
            dialed.chain
        );
        dialed.stream.write_all(b"hedged").await.unwrap();
        let mut hbuf = [0u8; 6];
        dialed.stream.read_exact(&mut hbuf).await.unwrap();
        assert_eq!(&hbuf, b"hedged");

        let hedge_decisions = smart_hedge.engine().decisions_json("Smart-Hedge", 32);
        assert!(
            hedge_decisions
                .iter()
                .any(|d| d["reason"] == "hedged_win" && d["selected"] == "Backup-Node"),
            "expected hedged_win decision for Backup-Node, got: {hedge_decisions:?}"
        );
    }

    // (d) & (e) Underlying Proxy Auto-Retry (type: relay + dialer-proxy / underlying-proxy),
    //           Hot-Reload State Preservation, and Controller REST API
    {
        let cyclic_self = r#"
mixed-port: 0
log-level: silent
proxies:
  - { name: SelfLoop, type: socks5, server: 127.0.0.1, port: 1080, dialer-proxy: SelfLoop }
"#;
        assert!(
            parse_and_validate_yaml(cyclic_self).is_err(),
            "self-referencing dialer-proxy must be rejected"
        );
        let cyclic_pair = r#"
mixed-port: 0
log-level: silent
proxies:
  - { name: NodeA, type: socks5, server: 127.0.0.1, port: 1080, dialer-proxy: NodeB }
  - { name: NodeB, type: socks5, server: 127.0.0.1, port: 1081, underlying-proxy: NodeA }
"#;
        assert!(
            parse_and_validate_yaml(cyclic_pair).is_err(),
            "cyclic dialer-proxy / underlying-proxy must be rejected"
        );

        let sd = CancellationToken::new();
        let echo_addr = start_tcp_echo_server().await;

        async fn spawn_failing_socks5(hits: Arc<AtomicUsize>, sd: CancellationToken) -> u16 {
            let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = ln.local_addr().unwrap().port();
            tokio::spawn(async move {
                loop {
                    let acc = tokio::select! {
                        biased;
                        _ = sd.cancelled() => break,
                        r = ln.accept() => match r { Ok(v) => v, Err(_) => break }
                    };
                    let (mut s, _) = acc;
                    hits.fetch_add(1, Ordering::AcqRel);
                    tokio::spawn(async move {
                        let mut g = [0u8; 3];
                        let _ = s.read(&mut g).await;
                        let _ = s.write_all(&[0x05, 0xff]).await;
                        let _ = s.shutdown().await;
                    });
                }
            });
            port
        }

        async fn spawn_smart_socks5(echo_addr: SocketAddr, sd: CancellationToken) -> u16 {
            let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = ln.local_addr().unwrap().port();
            tokio::spawn(async move {
                loop {
                    let acc = tokio::select! {
                        biased;
                        _ = sd.cancelled() => break,
                        r = ln.accept() => match r { Ok(v) => v, Err(_) => break }
                    };
                    let (mut s, _) = acc;
                    tokio::spawn(async move {
                        let mut ver_nm = [0u8; 2];
                        if s.read_exact(&mut ver_nm).await.is_err() || ver_nm[0] != 5 {
                            return;
                        }
                        let mut methods = vec![0u8; ver_nm[1] as usize];
                        if s.read_exact(&mut methods).await.is_err() {
                            return;
                        }
                        if s.write_all(&[0x05, 0x00]).await.is_err() {
                            return;
                        }
                        let mut req = [0u8; 3];
                        if s.read_exact(&mut req).await.is_err() || req[0] != 5 || req[1] != 1 {
                            return;
                        }
                        let Ok(tgt) = TargetAddr::read_socks5(&mut s).await else {
                            return;
                        };
                        match tgt {
                            TargetAddr::Domain(ref host, _) if host == "bulk.youtube.com" => {
                                if s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                                let _ = s.flush().await;
                                let mut trig = [0u8; 1];
                                if s.read_exact(&mut trig).await.is_err() {
                                    return;
                                }
                                let half = vec![0x5Au8; 160 * 1024];
                                if s.write_all(&half).await.is_err() {
                                    return;
                                }
                                let _ = s.flush().await;
                                tokio::time::sleep(Duration::from_millis(130)).await;
                                if s.write_all(&half).await.is_err() {
                                    return;
                                }
                                let _ = s.flush().await;
                                let _ = s.shutdown().await;
                            }
                            TargetAddr::Domain(_, _) => {
                                let Ok(mut up) = TcpStream::connect(echo_addr).await else {
                                    return;
                                };
                                if s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                                let _ = s.flush().await;
                                let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                            }
                            TargetAddr::Ip(addr) => {
                                let Ok(mut up) = TcpStream::connect(addr).await else {
                                    return;
                                };
                                if s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                                let _ = s.flush().await;
                                let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                            }
                        }
                    });
                }
            });
            port
        }

        let dead_hits_relay = Arc::new(AtomicUsize::new(0));
        let dead_hits_dialer = Arc::new(AtomicUsize::new(0));
        let dead_port_relay = spawn_failing_socks5(dead_hits_relay.clone(), sd.clone()).await;
        let dead_port_dialer = spawn_failing_socks5(dead_hits_dialer.clone(), sd.clone()).await;
        let good_entry_port = spawn_smart_socks5(echo_addr, sd.clone()).await;
        let exit_socks_port = spawn_smart_socks5(echo_addr, sd.clone()).await;

        let build_yaml = |main_mode: &str, main_members: &str| {
            format!(
                r#"
mixed-port: 0
mode: rule
log-level: silent
proxies:
  - {{ name: Dead-Relay-Entry, type: socks5, server: 127.0.0.1, port: {dead_port_relay} }}
  - {{ name: Dead-Dialer-Entry, type: socks5, server: 127.0.0.1, port: {dead_port_dialer} }}
  - {{ name: Good-Entry, type: socks5, server: 127.0.0.1, port: {good_entry_port} }}
  - {{ name: Exit-Plain, type: socks5, server: 127.0.0.1, port: {exit_socks_port} }}
  - {{ name: Exit-Via-Dialer, type: socks5, server: 127.0.0.1, port: {exit_socks_port}, dialer-proxy: Smart-Entry-Dialer }}
  - {{ name: Exit-Via-Underlying, type: socks5, server: 127.0.0.1, port: {exit_socks_port}, underlying-proxy: Smart-Entry-Dialer }}
proxy-groups:
  - name: Smart-Entry-Relay
    type: smart
    mode: balanced
    proxies: [Dead-Relay-Entry, Good-Entry]
  - name: Smart-Entry-Dialer
    type: smart
    mode: balanced
    proxies: [Dead-Dialer-Entry, Good-Entry]
  - name: Relay-Over-Smart
    type: relay
    proxies: [Smart-Entry-Relay, Exit-Plain]
  - name: Smart-Main
    type: smart
    mode: {main_mode}
    proxies: [{main_members}]
rules:
  - MATCH,Smart-Main
"#
            )
        };

        let cfg_v1 = parse_and_validate_yaml(&build_yaml("balanced", "Good-Entry")).unwrap();
        let tun = Tunnel::from_config(cfg_v1, tmp.path()).unwrap();

        // Pin Dead entries first so both relay and dialer-proxy genuinely hit Dead first and auto-retry Good-Entry
        tun.get_proxy("Smart-Entry-Relay")
            .unwrap()
            .select_member("Dead-Relay-Entry")
            .unwrap();
        tun.get_proxy("Smart-Entry-Dialer")
            .unwrap()
            .select_member("Dead-Dialer-Entry")
            .unwrap();

        let echo_meta = Metadata::from_target(
            Network::Tcp,
            "smart-v2-relay",
            None,
            TargetAddr::Ip(echo_addr),
        );

        // 1) type: relay with Smart hop 0 auto-retries Good-Entry on first attempt
        let relay_ob = tun.get_proxy("Relay-Over-Smart").unwrap();
        let mut d_relay = relay_ob
            .dial_tcp(&echo_meta)
            .await
            .expect("Relay-Over-Smart must auto-retry Good-Entry on first attempt");
        d_relay.stream.write_all(b"RELAY-RETRY-OK").await.unwrap();
        let mut rbuf = [0u8; 14];
        d_relay.stream.read_exact(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf, b"RELAY-RETRY-OK");
        assert!(
            dead_hits_relay.load(Ordering::Acquire) >= 1,
            "Dead-Relay-Entry must be attempted before retrying Good-Entry"
        );
        let relay_insp = tun
            .get_proxy("Smart-Entry-Relay")
            .unwrap()
            .smart_inspect_json(64)
            .expect("Smart-Entry-Relay must expose smart_inspect_json");
        let dead_relay_stat = relay_insp["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["tag"] == "Dead-Relay-Entry")
            .expect("Dead-Relay-Entry member stats");
        assert!(
            dead_relay_stat["consecutiveFails"].as_i64().unwrap_or(0) >= 1
                && dead_relay_stat["penalty"].as_f64().unwrap_or(0.0) > 0.0,
            "Dead-Relay-Entry must receive failure feedback: {dead_relay_stat}"
        );

        // 2) dialer-proxy and underlying-proxy alias auto-retry Good-Entry on first attempt
        let dialer_ob = tun.get_proxy("Exit-Via-Dialer").unwrap();
        let mut d_dialer = dialer_ob
            .dial_tcp(&echo_meta)
            .await
            .expect("Exit-Via-Dialer must auto-retry Good-Entry on first attempt");
        d_dialer.stream.write_all(b"DIALER-RETRY-OK").await.unwrap();
        let mut dbuf = [0u8; 15];
        d_dialer.stream.read_exact(&mut dbuf).await.unwrap();
        assert_eq!(&dbuf, b"DIALER-RETRY-OK");
        assert!(
            dead_hits_dialer.load(Ordering::Acquire) >= 1,
            "Dead-Dialer-Entry must be attempted before retrying Good-Entry"
        );
        let alias_ob = tun.get_proxy("Exit-Via-Underlying").unwrap();
        let mut d_alias = alias_ob
            .dial_tcp(&echo_meta)
            .await
            .expect("underlying-proxy alias must succeed");
        d_alias.stream.write_all(b"ALIAS-OK").await.unwrap();
        let mut abuf = [0u8; 8];
        d_alias.stream.read_exact(&mut abuf).await.unwrap();
        assert_eq!(&abuf, b"ALIAS-OK");
        let dialer_insp = tun
            .get_proxy("Smart-Entry-Dialer")
            .unwrap()
            .smart_inspect_json(64)
            .expect("Smart-Entry-Dialer must expose smart_inspect_json");
        let dead_dialer_stat = dialer_insp["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["tag"] == "Dead-Dialer-Entry")
            .expect("Dead-Dialer-Entry member stats");
        assert!(
            dead_dialer_stat["consecutiveFails"].as_i64().unwrap_or(0) >= 1
                && dead_dialer_stat["penalty"].as_f64().unwrap_or(0.0) > 0.0,
            "Dead-Dialer-Entry must receive failure feedback: {dead_dialer_stat}"
        );

        // 3) Populate Smart-Main with @google bucket + real passive throughput sample before hot-reload
        let smart_main = tun.get_proxy("Smart-Main").unwrap();
        let mut d_yt = smart_main
            .dial_tcp(&meta_domain("www.youtube.com"))
            .await
            .unwrap();
        d_yt.stream.write_all(b"yt-main").await.unwrap();
        let mut ybuf = [0u8; 7];
        d_yt.stream.read_exact(&mut ybuf).await.unwrap();
        assert_eq!(&ybuf, b"yt-main");
        drop(d_yt);

        let mut d_bulk = smart_main
            .dial_tcp(&meta_domain("bulk.youtube.com"))
            .await
            .unwrap();
        d_bulk.stream.write_all(b"G").await.unwrap();
        d_bulk.stream.flush().await.unwrap();
        let mut bulk_out = Vec::new();
        d_bulk.stream.read_to_end(&mut bulk_out).await.unwrap();
        assert_eq!(bulk_out.len(), 320 * 1024);
        drop(d_bulk);

        // 4) Hot-reload preserves learned Smart stats, throughput, and @google bucket on same-name group
        let cfg_v2 =
            parse_and_validate_yaml(&build_yaml("latency", "Good-Entry, Exit-Plain")).unwrap();
        tun.reload_config_with_providers(cfg_v2, None)
            .await
            .unwrap();

        // 5) Controller REST API: GET /smart/decisions & GET /proxies/{name}/smart
        let api_addr = start_controller(
            "127.0.0.1:0",
            String::new(),
            None,
            tun.clone(),
            None,
            sd.clone(),
        )
        .await
        .unwrap();

        let (st_insp, hdr_insp, body_insp) =
            http_call_full(api_addr, "GET", "/proxies/Smart-Main/smart").await;
        assert_eq!(
            st_insp, 200,
            "GET /proxies/Smart-Main/smart failed: {body_insp}"
        );
        assert!(
            hdr_insp.contains("cache-control: no-store"),
            "GET /proxies/{{name}}/smart must return Cache-Control: no-store, got:\n{hdr_insp}"
        );
        let insp: serde_json::Value = serde_json::from_str(&body_insp).unwrap();
        assert_eq!(insp["group"], "Smart-Main");
        assert_eq!(insp["mode"], "latency");
        assert!(insp["preferred"].is_string());
        assert!(insp["egressGeneration"].is_u64());
        let good_member = insp["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["tag"] == "Good-Entry")
            .expect("Good-Entry preserved across hot-reload");
        assert!(
            good_member["samples"].as_i64().unwrap_or(0) >= 2,
            "Smart learned RTT samples must survive hot-reload: {good_member}"
        );
        assert!(
            good_member["throughputSamples"].as_i64().unwrap_or(0) >= 1
                && good_member["throughputKbps"].as_f64().unwrap_or(0.0) > 0.0,
            "Smart passive throughputKbps must be populated and survive hot-reload: {good_member}"
        );
        let buckets = insp["buckets"].as_array().unwrap();
        assert!(
            buckets
                .iter()
                .any(|b| b["bucket"] == "@google" && b["selected"] == "Good-Entry"),
            "Smart @google bucket binding must survive hot-reload: {buckets:?}"
        );
        let main_decisions = insp["decisions"].as_array().unwrap();
        assert!(
            main_decisions.iter().any(|d| d["bucket"] == "@google"),
            "expected @google decision event in Smart-Main inspect_json: {main_decisions:?}"
        );

        let (st_dec, hdr_dec, body_dec) = http_call_full(api_addr, "GET", "/smart/decisions").await;
        assert_eq!(st_dec, 200, "GET /smart/decisions failed: {body_dec}");
        assert!(
            hdr_dec.contains("cache-control: no-store"),
            "GET /smart/decisions must return Cache-Control: no-store, got:\n{hdr_dec}"
        );
        let dec_json: serde_json::Value = serde_json::from_str(&body_dec).unwrap();
        let groups = dec_json["groups"].as_array().expect("groups array");
        assert!(
            groups.iter().any(|g| {
                g.as_str() == Some("Smart-Main") || g["name"].as_str() == Some("Smart-Main")
            }),
            "expected Smart-Main in /smart/decisions groups: {groups:?}"
        );
        let all_decisions = dec_json["decisions"].as_array().expect("decisions array");
        assert!(
            all_decisions.iter().any(|d| d["bucket"] == "@google"),
            "expected @google decision in /smart/decisions: {all_decisions:?}"
        );
        assert!(
            all_decisions.iter().any(|d| d["reason"] == "relay_retry"),
            "expected relay_retry decision in /smart/decisions: {all_decisions:?}"
        );

        let (st_filt, hdr_filt, body_filt) =
            http_call_full(api_addr, "GET", "/smart/decisions?group=Smart-Main&limit=5").await;
        assert_eq!(st_filt, 200);
        assert!(hdr_filt.contains("cache-control: no-store"));
        let filt_json: serde_json::Value = serde_json::from_str(&body_filt).unwrap();
        let filt_decisions = filt_json["decisions"].as_array().unwrap();
        assert!(!filt_decisions.is_empty() && filt_decisions.len() <= 5);
        assert!(
            filt_decisions.iter().all(|d| d["group"] == "Smart-Main"),
            "filtered /smart/decisions must only contain Smart-Main events: {filt_decisions:?}"
        );

        let (st_404_direct, _, _) = http_call_full(api_addr, "GET", "/proxies/DIRECT/smart").await;
        assert_eq!(st_404_direct, 404, "non-smart proxy DIRECT must return 404");
        let (st_404_missing, _, _) =
            http_call_full(api_addr, "GET", "/proxies/NoSuchProxy/smart").await;
        assert_eq!(st_404_missing, 404, "missing proxy must return 404");

        sd.cancel();
        drop(tun);
    }

    drop(geo);
}

#[test]
fn smart_engine_lazy_prior_reconciliation_and_lru_eviction() {
    let eng = SmartEngine::new(
        &["m0".into(), "m1".into()],
        SmartOptions::for_mode("balanced"),
    );

    // 1. Lazy prior reconciliation across unvisited target buckets & inspect_json sticky filtering
    for bucket in ["unvisited-a.example", "unvisited-b.example"] {
        for _ in 0..4 {
            eng.record_for(bucket, SmartNetwork::Tcp, "m0", Outcome::Success, 10.0);
            eng.record_for(bucket, SmartNetwork::Tcp, "m1", Outcome::Success, 200.0);
        }
        eng.remember_host_for(bucket, SmartNetwork::Tcp, "m0");
    }
    assert_eq!(
        eng.inspect_json("Smart", "balanced", 8)["buckets"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // Batch prior sync: m0 goes offline (seq=1) without visiting either target bucket
    eng.sync_url_test_priors(&[("m0", 0, 1), ("m1", 50, 1)]);
    assert!(
        eng.inspect_json("Smart", "balanced", 8)["buckets"]
            .as_array()
            .unwrap()
            .is_empty(),
        "stale sticky bindings for offline member must be filtered in inspect_json"
    );
    assert_eq!(
        eng.select_for("unvisited-a.example", SmartNetwork::Tcp)[0].tag,
        "m1",
        "unvisited bucket must lazily reconcile offline prior and switch to m1"
    );

    // Multiple offline -> recover -> offline -> recover transitions before visiting unvisited-b.example
    eng.sync_url_test_priors(&[("m0", 12, 2)]);
    assert!(
        eng.inspect_json("Smart", "balanced", 8)["buckets"]
            .as_array()
            .unwrap()
            .is_empty(),
        "old sticky binding from prior offline_gen must remain filtered after recovery"
    );
    eng.sync_url_test_priors(&[("m0", 0, 3)]);
    assert!(!eng.is_member_healthy("m0"));
    eng.sync_url_test_priors(&[("m0", 12, 4)]);
    assert!(eng.is_member_healthy("m0"));

    assert_eq!(
        eng.select_for("unvisited-b.example", SmartNetwork::Tcp)[0].tag,
        "m0",
        "unvisited bucket must lazily reconcile multiple transitions back to healthy m0"
    );
    eng.remember_host_for("unvisited-b.example", SmartNetwork::Tcp, "m0");
    assert_eq!(
        eng.inspect_json("Smart", "balanced", 8)["buckets"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 2. LRU eviction coupling: evicting oldest target bucket also evicts its host binding
    let mut small_opts = SmartOptions::for_mode("balanced");
    small_opts.max_targets = 2;
    small_opts.max_hosts = 8;
    let small = SmartEngine::new(&["m0".into(), "m1".into()], small_opts);
    small.record_for(
        "first.example",
        SmartNetwork::Tcp,
        "m0",
        Outcome::Success,
        10.0,
    );
    small.remember_host_for("first.example", SmartNetwork::Tcp, "m0");
    small.record_for(
        "second.example",
        SmartNetwork::Tcp,
        "m0",
        Outcome::Success,
        10.0,
    );
    small.remember_host_for("second.example", SmartNetwork::Tcp, "m0");
    // Inserting a 3rd target evicts LRU target ("first.example") and removes its sticky host entry
    small.record_for(
        "third.example",
        SmartNetwork::Tcp,
        "m0",
        Outcome::Success,
        10.0,
    );
    small.remember_host_for("third.example", SmartNetwork::Tcp, "m0");

    let buckets = small.inspect_json("Smart", "balanced", 8)["buckets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["bucket"].as_str().unwrap().to_string())
        .collect::<Vec<_>>();
    assert!(
        !buckets.contains(&"first.example".to_string()),
        "evicted target bucket must also be removed from sticky hosts: {buckets:?}"
    );
    assert!(buckets.contains(&"second.example".to_string()));
    assert!(buckets.contains(&"third.example".to_string()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smart_engine_rwlock_concurrent_dial_plan_decay_and_bg_prior_sync() {
    use fletch::proxy::group::smart::SmartGroup;
    use fletch::proxy::group::MemberSource;
    use fletch::proxy::OutboundHandler;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};

    // 1. Exact equivalence between prepare_dial_plan top-K, select_top_idx, and select_for
    //    including O(1) sticky + preferred promotion edge cases.
    const MEMBERS: usize = 64;
    let tags: Vec<String> = (0..MEMBERS).map(|i| format!("m{i:02}")).collect();
    let eng = Arc::new(SmartEngine::new(&tags, SmartOptions::for_mode("balanced")));
    for (i, tag) in tags.iter().enumerate() {
        eng.record_for(
            "equiv.example",
            SmartNetwork::Tcp,
            tag,
            Outcome::Success,
            20.0 + (i as f64) * 1.5,
        );
    }
    // Promote both preferred (idx 3) and sticky (idx 0) — tests cur_pos remapping when sticky == 0
    eng.set_preferred("m03");
    eng.remember_host_for("equiv.example", SmartNetwork::Tcp, "m00");
    let full = eng.select_for("equiv.example", SmartNetwork::Tcp);
    let plan = eng.prepare_dial_plan("equiv.example", SmartNetwork::Tcp);
    assert_eq!(plan.order.len(), MEMBERS);
    assert_eq!(plan.soft_fail_thresholds.len(), MEMBERS);
    assert_eq!(full[0].tag, "m03");
    assert_eq!(full[1].tag, "m00");
    for k in 0..16 {
        assert_eq!(
            tags[plan.order[k]], full[k].tag,
            "prepare_dial_plan top-K mismatch at pos {k}"
        );
    }
    assert_eq!(
        eng.select_top_idx("equiv.example", SmartNetwork::Tcp),
        Some(3),
        "select_top_idx must match preferred top member"
    );
    // Clear preferred, keep sticky at idx 5
    eng.set_preferred("");
    eng.remember_host_for("equiv.example", SmartNetwork::Tcp, "m05");
    let full_sticky = eng.select_for("equiv.example", SmartNetwork::Tcp);
    let top_sticky = eng
        .select_top_idx("equiv.example", SmartNetwork::Tcp)
        .unwrap();
    assert_eq!(tags[top_sticky], full_sticky[0].tag);

    // 2. Concurrent stress test: parallel prepare_dial_plan + select_for + select_top_idx + writes
    let stop = Arc::new(AtomicBool::new(false));
    let mut reader_joins = Vec::new();
    for tid in 0..6usize {
        let e = eng.clone();
        let st = stop.clone();
        reader_joins.push(tokio::spawn(async move {
            let mut iters = 0usize;
            while iters < 400 || !st.load(Ordering::Acquire) {
                let bucket = format!("stress-{}.example", (tid * 7 + iters) % 32);
                let p = e.prepare_dial_plan(&bucket, SmartNetwork::Tcp);
                assert_eq!(p.order.len(), MEMBERS);
                assert_eq!(p.soft_fail_thresholds.len(), MEMBERS);
                let mut seen = [false; MEMBERS];
                for &idx in &p.order {
                    assert!(idx < MEMBERS);
                    assert!(!seen[idx], "duplicate member idx {idx} in dial plan");
                    seen[idx] = true;
                }
                if iters.is_multiple_of(8) {
                    let top = e.select_top_idx(&bucket, SmartNetwork::Tcp);
                    assert!(top.is_some_and(|i| i < MEMBERS));
                }
                if iters.is_multiple_of(32) {
                    let _ = e.inspect_json("StressGroup", "balanced", 16);
                    let _ = e.decisions_json("StressGroup", 16);
                }
                iters += 1;
                if iters >= 2000 {
                    break;
                }
            }
        }));
    }
    let mut writer_joins = Vec::new();
    for wid in 0..2usize {
        let e = eng.clone();
        let tags_w = tags.clone();
        writer_joins.push(tokio::spawn(async move {
            for op in 0..300usize {
                let bucket = format!("stress-{}.example", (wid * 13 + op) % 32);
                let tag = &tags_w[(wid * 17 + op) % MEMBERS];
                let out = if op.is_multiple_of(11) {
                    Outcome::Failure
                } else {
                    Outcome::Success
                };
                e.record_for(
                    &bucket,
                    SmartNetwork::Tcp,
                    tag,
                    out,
                    15.0 + (op % 40) as f64,
                );
                e.remember_host_for(&bucket, SmartNetwork::Tcp, tag);
                e.note_selection_decision(
                    "StressGroup",
                    &bucket,
                    &bucket,
                    SmartNetwork::Tcp,
                    tag,
                    None,
                    Some(20.0),
                );
                if op.is_multiple_of(50) {
                    let seq = (wid * 1000 + op + 1) as u64;
                    e.sync_url_test_priors(&[(tag.as_str(), 25, seq)]);
                }
            }
        }));
    }
    for j in writer_joins {
        tokio::time::timeout(Duration::from_secs(10), j)
            .await
            .expect("writer task timed out (possible deadlock)")
            .unwrap();
    }
    stop.store(true, Ordering::Release);
    for j in reader_joins {
        tokio::time::timeout(Duration::from_secs(10), j)
            .await
            .expect("reader task timed out (possible deadlock)")
            .unwrap();
    }

    // 3. Pure read-time decay stability across repeated prepare_dial_plan / select_for / inspect_json
    let decay_eng = SmartEngine::new(
        &["Dead".to_string(), "Alive".to_string()],
        SmartOptions::for_mode("balanced"),
    );
    for _ in 0..3 {
        decay_eng.record_for(
            "decay.example",
            SmartNetwork::Tcp,
            "Dead",
            Outcome::Failure,
            0.0,
        );
    }
    let p_before = decay_eng.snapshot(SmartNetwork::Tcp)[0].penalty;
    assert!(p_before >= 3.5);
    tokio::time::sleep(Duration::from_millis(20)).await;
    for _ in 0..300 {
        let _ = decay_eng.prepare_dial_plan("decay.example", SmartNetwork::Tcp);
        let _ = decay_eng.select_for("decay.example", SmartNetwork::Tcp);
        let _ = decay_eng.select_top_idx("decay.example", SmartNetwork::Tcp);
    }
    let p_after = decay_eng.snapshot(SmartNetwork::Tcp)[0].penalty;
    assert!(
        p_after <= p_before && p_after > p_before * 0.95,
        "read-time decay must not compound across repeated reads: before={p_before}, after={p_after}"
    );

    // 4. Non-blocking 500ms prior sync in SmartGroup::ensure_synced (while force sync stays inline)
    use fletch::proxy::{DialedTcp, DialedUdp};
    use parking_lot::RwLock;

    struct SlowPriorOutbound {
        name: String,
        delay_ms: AtomicU16,
        seq: AtomicU64,
        slow_enabled: AtomicBool,
        calls: AtomicUsize,
    }
    #[async_trait::async_trait]
    impl OutboundHandler for SlowPriorOutbound {
        fn name(&self) -> &str {
            &self.name
        }
        fn proto_type(&self) -> &str {
            "Mock"
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(&self, _meta: &Metadata) -> anyhow::Result<DialedTcp> {
            anyhow::bail!("unused in test")
        }
        async fn dial_udp(&self, _meta: &Metadata) -> anyhow::Result<DialedUdp> {
            anyhow::bail!("unused in test")
        }
        fn last_delay_with_seq(&self, _u: &str) -> Option<(u16, u64)> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            if self.slow_enabled.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(120));
            }
            Some((
                self.delay_ms.load(Ordering::Acquire),
                self.seq.load(Ordering::Acquire),
            ))
        }
    }

    let m0 = Arc::new(SlowPriorOutbound {
        name: "M0".into(),
        delay_ms: AtomicU16::new(20),
        seq: AtomicU64::new(1),
        slow_enabled: AtomicBool::new(false),
        calls: AtomicUsize::new(0),
    });
    let m1 = Arc::new(SlowPriorOutbound {
        name: "M1".into(),
        delay_ms: AtomicU16::new(80),
        seq: AtomicU64::new(1),
        slow_enabled: AtomicBool::new(false),
        calls: AtomicUsize::new(0),
    });
    let mut reg: HashMap<String, Arc<dyn OutboundHandler>> = HashMap::new();
    reg.insert("M0".into(), m0.clone());
    reg.insert("M1".into(), m1.clone());
    let source = MemberSource::new(
        vec!["M0".into(), "M1".into()],
        vec![],
        false,
        false,
        vec![],
        None,
        None,
        None,
        Arc::new(RwLock::new(reg)),
        Arc::new(RwLock::new(None)),
    );
    let group = SmartGroup::new(
        "SmartBgPrior".into(),
        "balanced".into(),
        "http://test.invalid/204".into(),
        true,
        false,
        None,
        source,
        m0.clone(),
    );
    let meta = Metadata::from_target(
        Network::Tcp,
        "bg-prior-test",
        None,
        TargetAddr::Domain("bg.example.com".into(), 443),
    );
    // Initial sync (last == 0) runs inline
    let _ = group.select_relay_member(&meta);
    let snap0 = group.engine().snapshot(SmartNetwork::Tcp);
    assert_eq!(snap0[0].url_test_latency_ms, 20);
    assert_eq!(snap0[1].url_test_latency_ms, 80);

    // Enable 120ms delay in last_delay_with_seq and update priors for periodic 500ms refresh
    m0.delay_ms.store(200, Ordering::Release);
    m0.seq.store(2, Ordering::Release);
    m0.slow_enabled.store(true, Ordering::Release);
    m1.delay_ms.store(10, Ordering::Release);
    m1.seq.store(2, Ordering::Release);
    m1.slow_enabled.store(true, Ordering::Release);

    tokio::time::sleep(Duration::from_millis(520)).await;
    let t0 = Instant::now();
    let _ = group.select_relay_member(&meta);
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(80),
        "500ms periodic prior sync must be offloaded off the dial path, took {elapsed:?}"
    );

    // Wait for background task to apply updated priors
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let snap = group.engine().snapshot(SmartNetwork::Tcp);
        if snap[0].url_test_latency_ms == 200 && snap[1].url_test_latency_ms == 10 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "background prior sync did not complete in time: {:?}",
            snap.iter()
                .map(|m| (&m.tag, m.url_test_latency_ms))
                .collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Force sync (sync_dynamic_members) must still execute inline immediately
    m0.slow_enabled.store(false, Ordering::Release);
    m1.slow_enabled.store(false, Ordering::Release);
    m1.delay_ms.store(5, Ordering::Release);
    m1.seq.store(3, Ordering::Release);
    group.sync_dynamic_members();
    let snap_force = group.engine().snapshot(SmartNetwork::Tcp);
    assert_eq!(
        snap_force[1].url_test_latency_ms, 5,
        "force sync (sync_dynamic_members) must apply priors inline"
    );
}
