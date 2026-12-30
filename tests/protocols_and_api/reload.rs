use super::*;

macro_rules! arm_notify {
    ($n:expr, $fut:ident) => {
        let $fut = ($n).notified();
        tokio::pin!($fut);
        $fut.as_mut().enable();
    };
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_v0172_network_n1_n2_n3_n4_n8_n11() {
    use fletch::proxy::group::DynamicProviderLookup;
    use fletch::proxy::outbound::direct::DirectOutbound;
    use fletch::proxy::OutboundHandler;
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query},
        rr::{
            rdata::{A, CNAME},
            Name, RData, Record, RecordType,
        },
    };
    use std::str::FromStr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    init_crypto_provider();

    fn build_dns_a_query(domain: &str, id: u16) -> Vec<u8> {
        let mut m = Message::new();
        m.set_id(id);
        m.set_message_type(MessageType::Query);
        m.set_op_code(OpCode::Query);
        m.set_recursion_desired(true);
        m.add_query(Query::query(
            Name::from_str(&format!("{domain}.")).unwrap(),
            RecordType::A,
        ));
        m.to_vec().unwrap()
    }

    fn build_tls_client_hello(sni: &str) -> Vec<u8> {
        let host = sni.as_bytes();
        let mut sni_ext = Vec::with_capacity(9 + host.len());
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        let sni_data_len = (5 + host.len()) as u16;
        sni_ext.extend_from_slice(&sni_data_len.to_be_bytes());
        let list_len = (3 + host.len()) as u16;
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut body = Vec::with_capacity(64 + sni_ext.len());
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0x11; 32]); // random
        body.push(0x00); // session id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.extend_from_slice(&[0x01, 0x00]); // compression
        body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni_ext);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(0x01); // ClientHello
        let bl = body.len();
        hs.extend_from_slice(&[(bl >> 16) as u8, (bl >> 8) as u8, bl as u8]);
        hs.extend_from_slice(&body);

        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.push(0x16); // Handshake
        rec.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record header
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    let bg_sd = CancellationToken::new();

    // ---- N1: DNS reload isolates in-flight queries and blocks stale cache writeback ----
    {
        let sock_slow = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port_slow = sock_slow.local_addr().unwrap().port();
        let sock_fast = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port_fast = sock_fast.local_addr().unwrap().port();
        let slow_seen = Arc::new(tokio::sync::Notify::new());
        {
            let (sock, seen, sd) = (sock_slow.clone(), slow_seen.clone(), bg_sd.clone());
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let (n, peer) = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = sock.recv_from(&mut buf) => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    let req = Message::from_vec(&buf[..n]).unwrap();
                    let sock_r = sock.clone();
                    seen.notify_waiters();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(800)).await;
                        let mut resp = Message::new();
                        resp.set_id(req.id());
                        resp.set_message_type(MessageType::Response);
                        resp.set_op_code(OpCode::Query);
                        resp.set_recursion_desired(true);
                        resp.set_recursion_available(true);
                        if let Some(q) = req.queries().first().cloned() {
                            resp.add_query(q.clone());
                            if q.query_type() == RecordType::A {
                                resp.add_answer(Record::from_rdata(
                                    q.name().clone(),
                                    300,
                                    RData::A(A(Ipv4Addr::new(1, 1, 1, 1))),
                                ));
                            }
                        }
                        let _ = sock_r.send_to(&resp.to_vec().unwrap(), peer).await;
                    });
                }
            });
        }
        {
            let (sock, sd) = (sock_fast.clone(), bg_sd.clone());
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let (n, peer) = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = sock.recv_from(&mut buf) => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    let req = Message::from_vec(&buf[..n]).unwrap();
                    let mut resp = Message::new();
                    resp.set_id(req.id());
                    resp.set_message_type(MessageType::Response);
                    resp.set_op_code(OpCode::Query);
                    resp.set_recursion_desired(true);
                    resp.set_recursion_available(true);
                    if let Some(q) = req.queries().first().cloned() {
                        resp.add_query(q.clone());
                        if q.query_type() == RecordType::A {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                300,
                                RData::A(A(Ipv4Addr::new(2, 2, 2, 2))),
                            ));
                        }
                    }
                    let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
                }
            });
        }

        let dir = tempfile::tempdir().unwrap();
        let cfg_a = parse_and_validate_yaml(&format!(
            "dns:\n  enable: true\n  ipv6: false\n  enhanced-mode: redir-host\n  nameserver:\n    - 127.0.0.1:{port_slow}\n"
        ))
        .unwrap();
        let cfg_b = parse_and_validate_yaml(&format!(
            "dns:\n  enable: true\n  ipv6: false\n  enhanced-mode: redir-host\n  nameserver:\n    - 127.0.0.1:{port_fast}\n"
        ))
        .unwrap();
        let dns = DnsResolver::new(
            &cfg_a.dns,
            &cfg_a.hosts,
            Arc::new(GeoDatabase::open(dir.path())),
            false,
        );
        let d1 = dns.clone();
        arm_notify!(slow_seen, slow_seen_fut);
        let old_task = tokio::spawn(async move { d1.resolve("reload-race.test").await });
        tokio::time::timeout(Duration::from_secs(2), slow_seen_fut)
            .await
            .expect("slow upstream must receive pre-reload query");

        // Reload to fast upstream while old query is still in flight
        dns.reload_from_config(&cfg_b.dns, &cfg_b.hosts, false);
        let t0 = Instant::now();
        let fresh = dns.resolve("reload-race.test").await.unwrap();
        assert_eq!(
            fresh,
            vec![IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2))],
            "N1: post-reload query must use new resolver instead of coalescing onto stale inflight"
        );
        assert!(
            t0.elapsed() < Duration::from_millis(550),
            "N1: post-reload query waited on old resolver ({:?})",
            t0.elapsed()
        );

        // Wait for old in-flight query to finish and verify it did NOT overwrite post-reload cache
        let _ = old_task.await.unwrap();
        let after = dns.resolve("reload-race.test").await.unwrap();
        assert_eq!(
            after,
            vec![IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2))],
            "N1: completed pre-reload query must not poison post-reload cache"
        );
    }

    // ---- N3: DNS TTL=0 preserved (not clamped to 1 or cached) & CNAME+A minimum TTL ----
    {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port = sock.local_addr().unwrap().port();
        let zero_hits = Arc::new(AtomicUsize::new(0));
        let alias_hits = Arc::new(AtomicUsize::new(0));
        {
            let (sock, zh, ah, sd) = (
                sock.clone(),
                zero_hits.clone(),
                alias_hits.clone(),
                bg_sd.clone(),
            );
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let (n, peer) = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = sock.recv_from(&mut buf) => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    let req = Message::from_vec(&buf[..n]).unwrap();
                    let mut resp = Message::new();
                    resp.set_id(req.id());
                    resp.set_message_type(MessageType::Response);
                    resp.set_op_code(OpCode::Query);
                    resp.set_recursion_desired(true);
                    resp.set_recursion_available(true);
                    if let Some(q) = req.queries().first().cloned() {
                        resp.add_query(q.clone());
                        let qn = q
                            .name()
                            .to_utf8()
                            .trim_end_matches('.')
                            .to_ascii_lowercase();
                        if q.query_type() == RecordType::A && qn == "zero.ttl.test" {
                            zh.fetch_add(1, Ordering::SeqCst);
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                0,
                                RData::A(A(Ipv4Addr::new(9, 9, 9, 9))),
                            ));
                        } else if q.query_type() == RecordType::A && qn == "alias.ttl.test" {
                            ah.fetch_add(1, Ordering::SeqCst);
                            let target = Name::from_str("real.ttl.test.").unwrap();
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                5,
                                RData::CNAME(CNAME(target.clone())),
                            ));
                            resp.add_answer(Record::from_rdata(
                                target,
                                600,
                                RData::A(A(Ipv4Addr::new(8, 8, 8, 8))),
                            ));
                        }
                    }
                    let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
                }
            });
        }

        let dir = tempfile::tempdir().unwrap();
        let cfg = parse_and_validate_yaml(&format!(
            "dns:\n  enable: true\n  ipv6: false\n  enhanced-mode: redir-host\n  nameserver:\n    - 127.0.0.1:{port}\n"
        ))
        .unwrap();
        let dns = DnsResolver::new(
            &cfg.dns,
            &cfg.hosts,
            Arc::new(GeoDatabase::open(dir.path())),
            false,
        );

        for id in [101u16, 102u16] {
            let wire = dns
                .handle_dns_packet(&build_dns_a_query("zero.ttl.test", id))
                .await
                .unwrap();
            let msg = Message::from_vec(&wire).unwrap();
            assert_eq!(msg.answers().len(), 1);
            assert_eq!(
                msg.answers()[0].ttl(),
                0,
                "N3: TTL=0 must be preserved as 0, never clamped to 1"
            );
        }
        assert!(
            zero_hits.load(Ordering::SeqCst) >= 2,
            "N3: TTL=0 answer must not be cached"
        );

        let w1 = dns
            .handle_dns_packet(&build_dns_a_query("alias.ttl.test", 201))
            .await
            .unwrap();
        let m1 = Message::from_vec(&w1).unwrap();
        assert_eq!(m1.answers().len(), 1);
        assert!(
            m1.answers()[0].ttl() <= 5 && m1.answers()[0].ttl() >= 1,
            "N3: 5s CNAME + 600s A must return TTL <= 5, got {}",
            m1.answers()[0].ttl()
        );
        let w2 = dns
            .handle_dns_packet(&build_dns_a_query("alias.ttl.test", 202))
            .await
            .unwrap();
        let m2 = Message::from_vec(&w2).unwrap();
        assert!(
            m2.answers()[0].ttl() <= 5,
            "N3: cached 5s CNAME + 600s A must retain TTL <= 5, got {}",
            m2.answers()[0].ttl()
        );
        assert_eq!(
            alias_hits.load(Ordering::SeqCst),
            1,
            "N3: second alias query should hit cache with min TTL"
        );
    }

    // ---- N2: HTTP CONNECT / HTTP Plain / SOCKS4 / SOCKS5 under MATCH,REJECT + sniffer regression ----
    {
        let echo_addr = start_tcp_echo_server().await;
        let dir = tempfile::tempdir().unwrap();
        let reject_yaml = format!(
            r#"mode: rule
sniffer:
  enable: true
  parse-pure-ip: true
  sniff:
    TLS:
      ports: [443, {}]
    HTTP:
      ports: [80]
rules:
  - MATCH,REJECT
"#,
            echo_addr.port()
        );
        let tunnel =
            Tunnel::from_config(parse_and_validate_yaml(&reject_yaml).unwrap(), dir.path())
                .unwrap();
        let sd = CancellationToken::new();
        let mixed_addr =
            start_mixed_listener("127.0.0.1:0".parse().unwrap(), tunnel.clone(), sd.clone())
                .await
                .unwrap();

        // HTTP CONNECT -> 403 Forbidden (NOT 200 Connection Established)
        {
            let mut s = TcpStream::connect(mixed_addr).await.unwrap();
            s.write_all(
                b"CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\n\r\n",
            )
            .await
            .unwrap();
            let mut buf = [0u8; 256];
            let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let txt = String::from_utf8_lossy(&buf[..n]);
            assert!(
                txt.starts_with("HTTP/1.1 403"),
                "N2: HTTP CONNECT on MATCH,REJECT must return 403, got: {txt:?}"
            );
        }
        // HTTP Plain -> 403 Forbidden
        {
            let mut s = TcpStream::connect(mixed_addr).await.unwrap();
            s.write_all(b"GET http://blocked.example/ HTTP/1.1\r\nHost: blocked.example\r\n\r\n")
                .await
                .unwrap();
            let mut buf = [0u8; 256];
            let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let txt = String::from_utf8_lossy(&buf[..n]);
            assert!(
                txt.starts_with("HTTP/1.1 403"),
                "N2: HTTP Plain on MATCH,REJECT must return 403, got: {txt:?}"
            );
        }
        // SOCKS4 -> 0x5b (NOT 0x5a)
        {
            let mut s = TcpStream::connect(mixed_addr).await.unwrap();
            let p = echo_addr.port().to_be_bytes();
            s.write_all(&[4, 1, p[0], p[1], 127, 0, 0, 1, 0])
                .await
                .unwrap();
            let mut rep = [0u8; 8];
            tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut rep))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                rep[1], 0x5b,
                "N2: SOCKS4 on MATCH,REJECT must reply 0x5b, got 0x{:02x}",
                rep[1]
            );
        }
        // SOCKS5 -> 0x02 (NOT 0x00)
        {
            let mut s = TcpStream::connect(mixed_addr).await.unwrap();
            s.write_all(&[5, 1, 0]).await.unwrap();
            let mut g = [0u8; 2];
            s.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [5, 0]);
            let p = echo_addr.port().to_be_bytes();
            s.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, p[0], p[1]])
                .await
                .unwrap();
            let mut rep = [0u8; 10];
            tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut rep))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                rep[1], 0x02,
                "N2: SOCKS5 on MATCH,REJECT must reply 0x02, got 0x{:02x}",
                rep[1]
            );
        }

        // First-packet TLS SNI sniffing regression over pure-IP HTTP CONNECT & SOCKS5
        let sniff_yaml = format!(
            r#"mode: rule
sniffer:
  enable: true
  parse-pure-ip: true
  override-destination: false
  sniff:
    TLS:
      ports: [443, {}]
rules:
  - DOMAIN-SUFFIX,allow.sniff.test,DIRECT
  - MATCH,REJECT
"#,
            echo_addr.port()
        );
        tunnel
            .reload_config(parse_and_validate_yaml(&sniff_yaml).unwrap())
            .await
            .unwrap();
        let ch = build_tls_client_hello("app.allow.sniff.test");
        assert_eq!(sniff_tls_sni(&ch).as_deref(), Some("app.allow.sniff.test"));

        // Pure-IP HTTP CONNECT -> pre-ACK enables TLS SNI sniff -> routes DIRECT to echo_addr
        {
            let mut s = TcpStream::connect(mixed_addr).await.unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                echo_addr.port(),
                echo_addr.port()
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut hdr = [0u8; 64];
            let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut hdr))
                .await
                .unwrap()
                .unwrap();
            assert!(
                String::from_utf8_lossy(&hdr[..n]).starts_with("HTTP/1.1 200"),
                "N2 sniff: pure-IP CONNECT with domain rule must ACK for first-packet SNI"
            );
            s.write_all(&ch).await.unwrap();
            let mut echoed = vec![0u8; ch.len()];
            tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut echoed))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(echoed, ch);
        }
        // Pure-IP SOCKS5 -> pre-ACK enables TLS SNI sniff -> routes DIRECT to echo_addr
        {
            let mut s = TcpStream::connect(mixed_addr).await.unwrap();
            s.write_all(&[5, 1, 0]).await.unwrap();
            let mut g = [0u8; 2];
            s.read_exact(&mut g).await.unwrap();
            let p = echo_addr.port().to_be_bytes();
            s.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, p[0], p[1]])
                .await
                .unwrap();
            let mut rep = [0u8; 10];
            s.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0x00);
            s.write_all(&ch).await.unwrap();
            let mut echoed = vec![0u8; ch.len()];
            tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut echoed))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(echoed, ch);
        }
        // Known-domain HTTP CONNECT hitting MATCH,REJECT still returns 403 directly
        {
            let mut s = TcpStream::connect(mixed_addr).await.unwrap();
            let req = format!(
                "CONNECT blocked.sniff.test:{} HTTP/1.1\r\nHost: blocked.sniff.test:{}\r\n\r\n",
                echo_addr.port(),
                echo_addr.port()
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut hdr = [0u8; 128];
            let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut hdr))
                .await
                .unwrap()
                .unwrap();
            let txt = String::from_utf8_lossy(&hdr[..n]);
            assert!(
                txt.starts_with("HTTP/1.1 403"),
                "N2: domain CONNECT hitting MATCH,REJECT must return 403, got {txt:?}"
            );
        }
        sd.cancel();
    }

    // ---- N4: Health check reads past 103 Early Hints to final 503 vs 204 ----
    {
        async fn spawn_interim_server(final_status: &'static str, sd: CancellationToken) -> u16 {
            let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = ln.local_addr().unwrap().port();
            tokio::spawn(async move {
                loop {
                    let (mut s, _) = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = ln.accept() => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    tokio::spawn(async move {
                        let mut req = [0u8; 512];
                        let _ = s.read(&mut req).await;
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n",
                            )
                            .await;
                        let _ = s.flush().await;
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        let _ = s.write_all(final_status.as_bytes()).await;
                        let _ = s.flush().await;
                    });
                }
            });
            port
        }

        let p503 = spawn_interim_server(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
            bg_sd.clone(),
        )
        .await;
        let p204 = spawn_interim_server("HTTP/1.1 204 No Content\r\n\r\n", bg_sd.clone()).await;

        let dir = tempfile::tempdir().unwrap();
        let tun = Tunnel::from_config(parse_and_validate_yaml("mode: rule\n").unwrap(), dir.path())
            .unwrap();
        let url503 = format!("http://127.0.0.1:{p503}/");
        let err_res = tun.probe_proxy_delay("DIRECT", &url503, 2000).await;
        assert!(
            err_res.is_err(),
            "N4: 103 Early Hints followed by 503 must fail health probe, got {err_res:?}"
        );
        assert_eq!(
            tun.get_proxy("DIRECT").unwrap().last_delay(&url503),
            Some(0),
            "N4: failed 103->503 probe must record delay 0"
        );
        let ok_res = tun
            .probe_proxy_delay("DIRECT", &format!("http://127.0.0.1:{p204}/"), 2000)
            .await;
        assert!(
            ok_res.as_ref().is_ok_and(|&ms| ms >= 1),
            "N4: 103 Early Hints followed by 204 must succeed, got {ok_res:?}"
        );
    }

    // ---- N8: Missing route targets & offline dynamic providers fail closed (never silent DIRECT) ----
    {
        struct ToggleProvider {
            online: AtomicBool,
            node: Arc<dyn OutboundHandler>,
        }
        impl DynamicProviderLookup for ToggleProvider {
            fn provider_proxies(&self, name: &str) -> Vec<Arc<dyn OutboundHandler>> {
                if name == "sub" && self.online.load(Ordering::Acquire) {
                    vec![self.node.clone()]
                } else {
                    vec![]
                }
            }
            fn all_provider_proxies(&self) -> Vec<Arc<dyn OutboundHandler>> {
                if self.online.load(Ordering::Acquire) {
                    vec![self.node.clone()]
                } else {
                    vec![]
                }
            }
            fn find_proxy(&self, name: &str) -> Option<Arc<dyn OutboundHandler>> {
                (name == "DynNode" && self.online.load(Ordering::Acquire))
                    .then(|| self.node.clone())
            }
        }
        struct EmptyRuleSets;
        impl fletch::rules::RuleSetLookup for EmptyRuleSets {
            fn matches_rule_set(&self, _: &str, _: &Metadata) -> bool {
                false
            }
            fn needs_ip_resolution(&self, _: &str) -> bool {
                false
            }
        }

        let target_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_ln.local_addr().unwrap().port();
        let direct_hits = Arc::new(AtomicUsize::new(0));
        {
            let (hits, sd) = (direct_hits.clone(), bg_sd.clone());
            tokio::spawn(async move {
                loop {
                    let (mut s, _) = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = target_ln.accept() => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    hits.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let _ = s.write_all(b"OK").await;
                    });
                }
            });
        }

        let dir = tempfile::tempdir().unwrap();
        let yaml = r#"mode: rule
hosts:
  typo.n8.test: 127.0.0.1
  direct-dyn.n8.test: 127.0.0.1
  group-fail.n8.test: 127.0.0.1
  group-fb.n8.test: 127.0.0.1
proxy-providers:
  sub:
    type: file
    path: sub.yaml
proxy-groups:
  - name: DynNoFallback
    type: select
    use: [sub]
  - name: DynWithDirect
    type: select
    use: [sub]
    empty-fallback: DIRECT
rules:
  - DOMAIN-SUFFIX,typo.n8.test,PorxyTypo
  - DOMAIN-SUFFIX,direct-dyn.n8.test,DynNode
  - DOMAIN-SUFFIX,group-fail.n8.test,DynNoFallback
  - DOMAIN-SUFFIX,group-fb.n8.test,DynWithDirect
  - MATCH,REJECT
"#;
        let tun = Tunnel::from_config(parse_and_validate_yaml(yaml).unwrap(), dir.path()).unwrap();
        let dyn_node: Arc<dyn OutboundHandler> =
            DirectOutbound::new("DynNode", tun.dns.clone(), true);
        let prov = Arc::new(ToggleProvider {
            online: AtomicBool::new(true),
            node: dyn_node,
        });
        tun.set_providers(prov.clone(), Arc::new(EmptyRuleSets));

        // 1. Typo proxy target must fail closed, never silently dial DIRECT
        let mut m_typo = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Domain("typo.n8.test".into(), target_port),
        );
        let (ob_typo, _, _) = tun.resolve_route(&mut m_typo).await;
        assert_eq!(ob_typo.proto_type(), "Missing");
        assert!(
            ob_typo.dial_tcp(&m_typo).await.is_err(),
            "N8: misspelled rule target must fail closed"
        );
        assert_eq!(direct_hits.load(Ordering::SeqCst), 0);

        // 2. Online dynamic node works (direct rule & group)
        let mut m_dyn = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Domain("direct-dyn.n8.test".into(), target_port),
        );
        let (ob_dyn, _, _) = tun.resolve_route(&mut m_dyn).await;
        assert!(ob_dyn.dial_tcp(&m_dyn).await.is_ok());

        let mut m_grp = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Domain("group-fail.n8.test".into(), target_port),
        );
        let (ob_grp, _, _) = tun.resolve_route(&mut m_grp).await;
        assert!(ob_grp.dial_tcp(&m_grp).await.is_ok());
        tokio::time::sleep(Duration::from_millis(30)).await;
        let hits_before_offline = direct_hits.load(Ordering::SeqCst);
        assert_eq!(hits_before_offline, 2);

        // 3. Dynamic provider goes offline -> both direct node rule and group without empty-fallback fail closed
        prov.online.store(false, Ordering::Release);
        tun.sync_all_groups();
        let (ob_dyn_off, _, _) = tun.resolve_route(&mut m_dyn).await;
        assert!(
            ob_dyn_off.dial_tcp(&m_dyn).await.is_err(),
            "N8: offline dynamic provider node must fail closed"
        );
        let (ob_grp_off, _, _) = tun.resolve_route(&mut m_grp).await;
        assert!(
            ob_grp_off.dial_tcp(&m_grp).await.is_err(),
            "N8: empty proxy group without empty-fallback must fail closed"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            direct_hits.load(Ordering::SeqCst),
            hits_before_offline,
            "N8: offline nodes must never silently connect DIRECT"
        );

        // 4. Explicit empty-fallback: DIRECT still works as configured
        let mut m_fb = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Domain("group-fb.n8.test".into(), target_port),
        );
        let (ob_fb, _, _) = tun.resolve_route(&mut m_fb).await;
        assert!(
            ob_fb.dial_tcp(&m_fb).await.is_ok(),
            "N8: explicit empty-fallback: DIRECT must still succeed"
        );
    }

    // ---- N11: SOCKS5 UDP slow target DNS resolution must not head-of-line block fast targets ----
    {
        let dns_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let dns_port = dns_sock.local_addr().unwrap().port();
        {
            let (sock, sd) = (dns_sock.clone(), bg_sd.clone());
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let (n, peer) = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = sock.recv_from(&mut buf) => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    let req = Message::from_vec(&buf[..n]).unwrap();
                    let sock_r = sock.clone();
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
                        if qn == "slow.n11.test" {
                            tokio::time::sleep(Duration::from_millis(700)).await;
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
                                resp.add_answer(Record::from_rdata(
                                    q.name().clone(),
                                    60,
                                    RData::A(A(Ipv4Addr::LOCALHOST)),
                                ));
                            }
                        }
                        let _ = sock_r.send_to(&resp.to_vec().unwrap(), peer).await;
                    });
                }
            });
        }

        let udp_echo = start_udp_echo_server().await;
        let dir = tempfile::tempdir().unwrap();
        let yaml = format!(
            "mode: direct\ndns:\n  enable: true\n  ipv6: false\n  enhanced-mode: redir-host\n  nameserver:\n    - 127.0.0.1:{dns_port}\n  direct-nameserver:\n    - 127.0.0.1:{dns_port}\n"
        );
        let tun = Tunnel::from_config(parse_and_validate_yaml(&yaml).unwrap(), dir.path()).unwrap();
        let sd = CancellationToken::new();
        let mixed_addr = start_mixed_listener("127.0.0.1:0".parse().unwrap(), tun, sd.clone())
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
        let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
        let relay_addr = SocketAddr::from(([127, 0, 0, 1], relay_port));

        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let build_s5_udp = |dom: &str, port: u16, payload: &[u8]| {
            let mut p = BytesMut::with_capacity(64 + payload.len());
            p.put_slice(&[0, 0, 0]);
            TargetAddr::Domain(dom.into(), port)
                .write_socks5(&mut p)
                .unwrap();
            p.put_slice(payload);
            p.to_vec()
        };

        cli_udp
            .send_to(
                &build_s5_udp("slow.n11.test", udp_echo.port(), b"SLOW_PKT"),
                relay_addr,
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        let t_fast = Instant::now();
        cli_udp
            .send_to(
                &build_s5_udp("fast.n11.test", udp_echo.port(), b"FAST_PKT"),
                relay_addr,
            )
            .await
            .unwrap();

        let mut buf = [0u8; 1024];
        let mut fast_ms = None;
        let mut got_slow = false;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && (fast_ms.is_none() || !got_slow) {
            let rem = deadline.saturating_duration_since(Instant::now());
            let (n, _) = tokio::time::timeout(rem, cli_udp.recv_from(&mut buf))
                .await
                .expect("N11 SOCKS5 UDP recv timeout")
                .unwrap();
            let (_, off) = TargetAddr::parse_socks5_slice(&buf[3..n]).unwrap();
            let body = &buf[3 + off..n];
            if body == b"FAST_PKT" && fast_ms.is_none() {
                fast_ms = Some(t_fast.elapsed());
            } else if body == b"SLOW_PKT" {
                got_slow = true;
            }
        }
        let fdt = fast_ms.expect("N11: must receive FAST_PKT");
        assert!(
            fdt < Duration::from_millis(550),
            "N11: fast target was blocked by 700ms slow target DNS (took {:?})",
            fdt
        );
        assert!(got_slow, "N11: slow target must still complete after DNS");
        sd.cancel();
    }

    bg_sd.cancel();
}
#[tokio::test]
async fn regression_k3_single_generation_routing_rollback_and_dns_epoch_isolation() {
    use fletch::config::load_config_from_file;
    use fletch::hub::ProviderControllerHook;
    use fletch::inbound::LiveInboundRebinder;
    use fletch::provider::ProviderManager;
    use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record, RecordType};
    use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
    use tokio::sync::Notify;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();

    async fn spawn_tagged_socks5_exit(
        tag: &'static [u8],
        hits: Arc<AtomicUsize>,
        sd: CancellationToken,
    ) -> u16 {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = ln.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = ln.accept() => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let hits_c = hits.clone();
                tokio::spawn(async move {
                    let mut g = [0u8; 2];
                    if s.read_exact(&mut g).await.is_err() || g[0] != 5 {
                        return;
                    }
                    let mut methods = vec![0u8; g[1] as usize];
                    if s.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    if s.write_all(&[5, 0]).await.is_err() {
                        return;
                    }
                    let mut hdr = [0u8; 4];
                    if s.read_exact(&mut hdr).await.is_err() || hdr[0] != 5 || hdr[1] != 1 {
                        return;
                    }
                    let skip = match hdr[3] {
                        1 => 6usize,
                        3 => {
                            let mut l = [0u8; 1];
                            if s.read_exact(&mut l).await.is_err() {
                                return;
                            }
                            l[0] as usize + 2
                        }
                        4 => 18usize,
                        _ => return,
                    };
                    let mut addr_buf = vec![0u8; skip];
                    if s.read_exact(&mut addr_buf).await.is_err() {
                        return;
                    }
                    hits_c.fetch_add(1, Ordering::SeqCst);
                    if s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.is_err() {
                        return;
                    }
                    if s.write_all(tag).await.is_err() || s.flush().await.is_err() {
                        return;
                    }
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if s.write_all(&buf[..n]).await.is_err() || s.flush().await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        port
    }

    async fn socks5_connect_read_tag(
        proxy_port: u16,
        host: &str,
        dst_port: u16,
    ) -> anyhow::Result<(TcpStream, [u8; 7])> {
        let mut s = TcpStream::connect(("127.0.0.1", proxy_port)).await?;
        s.write_all(&[5, 1, 0]).await?;
        let mut g = [0u8; 2];
        s.read_exact(&mut g).await?;
        if g != [5, 0] {
            anyhow::bail!("unexpected socks5 greeting {g:?}");
        }
        let mut req = vec![5, 1, 0, 3, host.len() as u8];
        req.extend_from_slice(host.as_bytes());
        req.extend_from_slice(&dst_port.to_be_bytes());
        s.write_all(&req).await?;
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await?;
        if rep[1] != 0 {
            anyhow::bail!("socks5 connect failed code={}", rep[1]);
        }
        let mut tag = [0u8; 7];
        s.read_exact(&mut tag).await?;
        Ok((s, tag))
    }

    async fn ctl_http(
        ctl: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> (u16, String) {
        let req = match body {
            Some(b) => format!(
                "{method} {path} HTTP/1.1\r\nHost: {ctl}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                b.len()
            ),
            None => format!("{method} {path} HTTP/1.1\r\nHost: {ctl}\r\nConnection: close\r\n\r\n"),
        };
        let mut raw = Vec::new();
        for attempt in 0..8 {
            raw.clear();
            let mut s = TcpStream::connect(ctl).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            s.flush().await.unwrap();
            let mut buf = [0u8; 4096];
            let ok = loop {
                match s.read(&mut buf).await {
                    Ok(0) => break true,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                    Err(e)
                        if e.kind() == std::io::ErrorKind::ConnectionReset && !raw.is_empty() =>
                    {
                        break true
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset && attempt < 7 => {
                        break false
                    }
                    Err(e) => panic!("ctl_http read failed: {e:?}"),
                }
            };
            if ok {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (hdr, rest) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code: u16 = hdr
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (code, rest.to_string())
    }

    // Direct trap server to prove 0 unauthorized DIRECT connections anywhere in K3
    let direct_trap_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_trap_port = direct_trap_ln.local_addr().unwrap().port();
    let direct_hits = Arc::new(AtomicUsize::new(0));
    {
        let (hits, sd) = (direct_hits.clone(), bg_sd.clone());
        tokio::spawn(async move {
            loop {
                let (mut s, _) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = direct_trap_ln.accept() => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                hits.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let _ = s.write_all(b"DIRECT\n").await;
                });
            }
        });
    }

    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::new(AtomicUsize::new(0));
    let socks_a = spawn_tagged_socks5_exit(b"EXIT_A\n", hits_a.clone(), bg_sd.clone()).await;
    let socks_b = spawn_tagged_socks5_exit(b"EXIT_B\n", hits_b.clone(), bg_sd.clone()).await;
    let socks_c = spawn_tagged_socks5_exit(b"TORN_C\n", hits_c.clone(), bg_sd.clone()).await;

    // Controllable UDP DNS server with TTL=0 and explicit Notify barrier + optional small jitter
    let dns_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let dns_port = dns_sock.local_addr().unwrap().port();
    let dns_hold = Arc::new(AtomicBool::new(false));
    let dns_jitter_ms = Arc::new(AtomicUsize::new(0));
    let dns_arrived = Arc::new(Notify::new());
    let dns_release = Arc::new(Notify::new());
    {
        let (sock, hold, jitter, arrived, release, sd) = (
            dns_sock.clone(),
            dns_hold.clone(),
            dns_jitter_ms.clone(),
            dns_arrived.clone(),
            dns_release.clone(),
            bg_sd.clone(),
        );
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let (n, peer) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = sock.recv_from(&mut buf) => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let pkt = buf[..n].to_vec();
                let (sock_r, hold_c, jitter_c, arrived_c, release_c) = (
                    sock.clone(),
                    hold.clone(),
                    jitter.clone(),
                    arrived.clone(),
                    release.clone(),
                );
                tokio::spawn(async move {
                    let Ok(req) = Message::from_vec(&pkt) else {
                        return;
                    };
                    if hold_c.load(Ordering::Acquire) {
                        let fut = release_c.notified();
                        tokio::pin!(fut);
                        fut.as_mut().enable();
                        arrived_c.notify_waiters();
                        if hold_c.load(Ordering::Acquire) {
                            fut.await;
                        }
                    } else {
                        let j = jitter_c.load(Ordering::Relaxed);
                        if j > 0 {
                            tokio::time::sleep(Duration::from_millis(j as u64)).await;
                        }
                    }
                    let mut resp = Message::new();
                    resp.set_id(req.id())
                        .set_message_type(MessageType::Response)
                        .set_op_code(OpCode::Query)
                        .set_recursion_desired(true)
                        .set_recursion_available(true)
                        .set_response_code(ResponseCode::NoError);
                    if let Some(q) = req.queries().first().cloned() {
                        resp.add_query(q.clone());
                        if q.query_type() == RecordType::A {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                0, // TTL=0 so every request hits DNS barrier
                                RData::A(A(Ipv4Addr::LOCALHOST)),
                            ));
                        }
                    }
                    if let Ok(wire) = resp.to_vec() {
                        let _ = sock_r.send_to(&wire, peer).await;
                    }
                });
            }
        });
    }

    let mixed_port = free_port();
    let make_yaml_a = |mp: u16| {
        format!(
            "mixed-port: {mp}\nallow-lan: false\nmode: rule\nlog-level: silent\ndns:\n  enable: true\n  ipv6: false\n  enhanced-mode: redir-host\n  nameserver:\n    - 127.0.0.1:{dns_port}\nproxies:\n  - {{ name: ExitA, type: socks5, server: 127.0.0.1, port: {socks_a} }}\nproxy-groups:\n  - name: GroupK3\n    type: select\n    proxies: [ExitA]\nrules:\n  - IP-CIDR,203.0.113.99/32,REJECT\n  - DOMAIN,target.k3.test,GroupK3\n  - MATCH,REJECT\n"
        )
    };
    let make_yaml_b = |mp: u16| {
        format!(
            "mixed-port: {mp}\nallow-lan: false\nmode: rule\nlog-level: silent\ndns:\n  enable: true\n  ipv6: false\n  enhanced-mode: redir-host\n  nameserver:\n    - 127.0.0.1:{dns_port}\nproxies:\n  - {{ name: ExitB, type: socks5, server: 127.0.0.1, port: {socks_b} }}\n  - {{ name: TornExitC, type: socks5, server: 127.0.0.1, port: {socks_c} }}\nproxy-groups:\n  - name: GroupBOnly\n    type: select\n    proxies: [ExitB]\n  - name: GroupK3\n    type: select\n    proxies: [TornExitC]\nrules:\n  - IP-CIDR,203.0.113.99/32,REJECT\n  - DOMAIN,target.k3.test,GroupBOnly\n  - MATCH,REJECT\n"
        )
    };

    let tmp = tempfile::tempdir().unwrap();
    let yaml_a = make_yaml_a(mixed_port);
    let yaml_b = make_yaml_b(mixed_port);
    let path_a = tmp.path().join("cfg_a.yaml");
    let path_b = tmp.path().join("cfg_b.yaml");
    std::fs::write(&path_a, &yaml_a).unwrap();
    std::fs::write(&path_b, &yaml_b).unwrap();

    let cfg_a = parse_and_validate_yaml(&yaml_a).unwrap();
    let tun = Tunnel::from_config(cfg_a.clone(), tmp.path()).unwrap();
    assert_eq!(tun.config_generation(), 1);
    let rebinder = LiveInboundRebinder::new(&tun, tmp.path().to_path_buf(), bg_sd.clone(), false);
    tun.set_inbound_rebinder(rebinder.clone());
    rebinder.bind_initial_mixed(&cfg_a).await.unwrap();
    let ctl_addr = start_controller(
        "127.0.0.1:0",
        String::new(),
        None,
        tun.clone(),
        None,
        bg_sd.clone(),
    )
    .await
    .unwrap();

    // ---- (a1) Deterministic DNS barrier pause across A -> B reload ----
    dns_hold.store(true, Ordering::Release);
    arm_notify!(dns_arrived, dns_arrived_fut);
    let mut paused_tasks = Vec::new();
    for _ in 0..8 {
        let t = tun.clone();
        paused_tasks.push(tokio::spawn(async move {
            let snap = t.routing_snapshot();
            let mut meta = Metadata::from_target(
                Network::Tcp,
                "K3Barrier",
                None,
                TargetAddr::Domain("target.k3.test".into(), direct_trap_port),
            );
            let dec = t.resolve_route_decision(&snap, &mut meta).await;
            let mut d = dec.handler.dial_tcp(&meta).await.unwrap();
            let mut tag = [0u8; 7];
            d.stream.read_exact(&mut tag).await.unwrap();
            (dec.generation, dec.handler.name().to_string(), d.chain, tag)
        }));
    }
    tokio::time::timeout(Duration::from_secs(2), dns_arrived_fut)
        .await
        .expect("K3(a1): parked requests must reach DNS barrier");

    // Reload A -> B via PUT /configs while all 8 gen-1 requests are paused inside DNS
    let put_b = serde_json::json!({ "path": path_b.to_string_lossy() }).to_string();
    let (st_b, body_b) = ctl_http(ctl_addr, "PUT", "/configs", Some(&put_b)).await;
    assert_eq!(st_b, 204, "PUT /configs B failed: {body_b}");
    assert_eq!(tun.config_generation(), 2);

    // Release DNS barrier: every parked gen-1 request MUST finish on (gen=1, GroupK3 -> ExitA)
    dns_hold.store(false, Ordering::Release);
    dns_release.notify_waiters();
    for jh in paused_tasks {
        let (gen, grp, chain, tag) = jh.await.unwrap();
        assert_eq!(gen, 1, "K3(a1): parked request must preserve gen=1");
        assert_eq!(grp, "GroupK3");
        assert!(
            chain.iter().any(|c| c == "ExitA"),
            "K3(a1): gen=1 request must route to ExitA, got chain={chain:?}"
        );
        assert_eq!(&tag, b"EXIT_A\n");
    }
    assert_eq!(hits_c.load(Ordering::SeqCst), 0, "K3(a1): 0 TornExitC hits");
    assert_eq!(
        direct_hits.load(Ordering::SeqCst),
        0,
        "K3(a1): 0 unauthorized DIRECT hits"
    );

    // ---- (a2) Rapid A <-> B reload storm via PUT /configs AND file-backed reload_config ----
    dns_jitter_ms.store(2, Ordering::Relaxed);
    let storm_stop = Arc::new(AtomicBool::new(false));
    let storm_missing = Arc::new(AtomicUsize::new(0));
    let storm_direct_ok = Arc::new(AtomicUsize::new(0));
    let storm_mixed_ok = Arc::new(AtomicUsize::new(0));
    let mut storm_workers = Vec::new();
    for wi in 0..6 {
        let (t, stop, miss, d_ok, m_ok) = (
            tun.clone(),
            storm_stop.clone(),
            storm_missing.clone(),
            storm_direct_ok.clone(),
            storm_mixed_ok.clone(),
        );
        storm_workers.push(tokio::spawn(async move {
            while !stop.load(Ordering::Acquire) {
                if wi < 4 {
                    let snap = t.routing_snapshot();
                    let mut meta = Metadata::from_target(
                        Network::Tcp,
                        "K3Storm",
                        None,
                        TargetAddr::Domain("target.k3.test".into(), direct_trap_port),
                    );
                    let dec = t.resolve_route_decision(&snap, &mut meta).await;
                    if dec.handler.proto_type() == "Missing" {
                        miss.fetch_add(1, Ordering::SeqCst);
                        panic!(
                            "K3(a2): torn route resolved to Missing on gen={}",
                            dec.generation
                        );
                    }
                    let mut d = dec.handler.dial_tcp(&meta).await.unwrap();
                    let mut tag = [0u8; 7];
                    d.stream.read_exact(&mut tag).await.unwrap();
                    if dec.generation % 2 == 1 {
                        assert_eq!(dec.handler.name(), "GroupK3");
                        assert_eq!(
                            &tag,
                            b"EXIT_A\n",
                            "K3(a2): odd gen={} must hit ExitA, got {:?}",
                            dec.generation,
                            String::from_utf8_lossy(&tag)
                        );
                    } else {
                        assert_eq!(dec.handler.name(), "GroupBOnly");
                        assert_eq!(
                            &tag,
                            b"EXIT_B\n",
                            "K3(a2): even gen={} must hit ExitB, got {:?}",
                            dec.generation,
                            String::from_utf8_lossy(&tag)
                        );
                    }
                    d_ok.fetch_add(1, Ordering::Relaxed);
                } else if let Ok((_s, tag)) =
                    socks5_connect_read_tag(mixed_port, "target.k3.test", direct_trap_port).await
                {
                    assert!(
                        &tag == b"EXIT_A\n" || &tag == b"EXIT_B\n",
                        "K3(a2): mixed request hit unexpected exit {:?}",
                        String::from_utf8_lossy(&tag)
                    );
                    m_ok.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }

    // Current gen == 2 (Config B). Alternate odd->A, even->B across 20 rapid reloads.
    for step in 0..20usize {
        let to_a = step % 2 == 0;
        let expected_gen = 3 + step as u64;
        match step % 4 {
            0 => {
                let body = serde_json::json!({ "payload": &yaml_a }).to_string();
                let (st, resp) = ctl_http(ctl_addr, "PUT", "/configs", Some(&body)).await;
                assert_eq!(st, 204, "PUT payload A failed: {resp}");
            }
            1 => {
                let body = serde_json::json!({ "path": path_b.to_string_lossy() }).to_string();
                let (st, resp) = ctl_http(ctl_addr, "PUT", "/configs", Some(&body)).await;
                assert_eq!(st, 204, "PUT path B failed: {resp}");
            }
            _ => {
                let p = if to_a { &path_a } else { &path_b };
                let cfg = load_config_from_file(p).unwrap();
                tun.reload_config(cfg).await.unwrap();
            }
        }
        assert_eq!(tun.config_generation(), expected_gen);
        tokio::time::sleep(Duration::from_millis(4)).await;
    }
    storm_stop.store(true, Ordering::Release);
    for w in storm_workers {
        w.await.unwrap();
    }
    dns_jitter_ms.store(0, Ordering::Relaxed);
    assert!(storm_direct_ok.load(Ordering::Relaxed) > 0);
    assert!(storm_mixed_ok.load(Ordering::Relaxed) > 0);
    assert!(hits_a.load(Ordering::SeqCst) > 0);
    assert!(hits_b.load(Ordering::SeqCst) > 0);
    assert_eq!(
        storm_missing.load(Ordering::SeqCst),
        0,
        "K3(a2): 0 Missing hits"
    );
    assert_eq!(hits_c.load(Ordering::SeqCst), 0, "K3(a2): 0 TornExitC hits");
    assert_eq!(
        direct_hits.load(Ordering::SeqCst),
        0,
        "K3(a2): 0 unauthorized DIRECT hits"
    );

    // ---- (b) Established TCP stream survives reload + configGeneration audit ----
    // Move cleanly to Config A (gen 23, odd)
    tun.reload_config(load_config_from_file(&path_a).unwrap())
        .await
        .unwrap();
    let gen_before = tun.config_generation();
    assert_eq!(gen_before % 2, 1);
    let (mut long_conn, long_tag) =
        socks5_connect_read_tag(mixed_port, "target.k3.test", direct_trap_port)
            .await
            .unwrap();
    assert_eq!(&long_tag, b"EXIT_A\n");
    long_conn.write_all(b"BEFORE_RELOAD").await.unwrap();
    let mut echo1 = [0u8; 13];
    long_conn.read_exact(&mut echo1).await.unwrap();
    assert_eq!(&echo1, b"BEFORE_RELOAD");

    let (st_c1, conns_body_1) = ctl_http(ctl_addr, "GET", "/connections", None).await;
    assert_eq!(st_c1, 200);
    let conns_json_1: serde_json::Value = serde_json::from_str(&conns_body_1).unwrap();
    assert!(
        conns_json_1["connections"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["configGeneration"].as_u64() == Some(gen_before)
                && c["metadata"]["host"].as_str() == Some("target.k3.test")),
        "K3(b): active connection must expose configGeneration={gen_before}, got {conns_json_1}"
    );

    // Reload to Config B via PUT /configs while long_conn stays open
    let put_b_live = serde_json::json!({ "payload": &yaml_b }).to_string();
    let (st_rb, resp_rb) = ctl_http(ctl_addr, "PUT", "/configs", Some(&put_b_live)).await;
    assert_eq!(st_rb, 204, "K3(b) reload B failed: {resp_rb}");
    let gen_after = tun.config_generation();
    assert_eq!(gen_after, gen_before + 1);

    // Existing established TCP stream must still pass bidirectional data cleanly
    long_conn.write_all(b"AFTER_RELOAD!").await.unwrap();
    let mut echo2 = [0u8; 13];
    long_conn.read_exact(&mut echo2).await.unwrap();
    assert_eq!(&echo2, b"AFTER_RELOAD!");

    // New connection uses Config B (gen_after) while old connection keeps gen_before
    let (mut new_conn, new_tag) =
        socks5_connect_read_tag(mixed_port, "target.k3.test", direct_trap_port)
            .await
            .unwrap();
    assert_eq!(&new_tag, b"EXIT_B\n");
    let (st_c2, conns_body_2) = ctl_http(ctl_addr, "GET", "/connections", None).await;
    assert_eq!(st_c2, 200);
    let conns_json_2: serde_json::Value = serde_json::from_str(&conns_body_2).unwrap();
    let arr2 = conns_json_2["connections"].as_array().unwrap();
    assert!(arr2
        .iter()
        .any(|c| c["configGeneration"].as_u64() == Some(gen_before)));
    assert!(arr2
        .iter()
        .any(|c| c["configGeneration"].as_u64() == Some(gen_after)));
    let _ = long_conn.shutdown().await;
    let _ = new_conn.shutdown().await;
    drop(long_conn);
    drop(new_conn);

    // ---- (c) Occupied-port bind failure & invalid YAML reload fail cleanly, Config A still serves ----
    tun.reload_config(load_config_from_file(&path_a).unwrap())
        .await
        .unwrap();
    let gen_stable = tun.config_generation();
    let blocker = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied_port = blocker.local_addr().unwrap().port();

    let bad_yaml_body = serde_json::json!({ "payload": "mode: [unclosed\n" }).to_string();
    let (st_bad, _) = ctl_http(ctl_addr, "PUT", "/configs", Some(&bad_yaml_body)).await;
    assert_eq!(st_bad, 400, "K3(c): invalid YAML must return 400");
    assert_eq!(tun.config_generation(), gen_stable);

    let occ_yaml = make_yaml_b(occupied_port);
    let occ_body = serde_json::json!({ "payload": &occ_yaml }).to_string();
    let (st_occ, _) = ctl_http(ctl_addr, "PUT", "/configs", Some(&occ_body)).await;
    assert_eq!(
        st_occ, 500,
        "K3(c): occupied port reload via API must fail with 500"
    );
    assert_eq!(tun.config_generation(), gen_stable);

    assert!(
        tun.reload_config(parse_and_validate_yaml(&occ_yaml).unwrap())
            .await
            .is_err(),
        "K3(c): occupied port reload_config must return Err"
    );
    assert_eq!(tun.config_generation(), gen_stable);

    let (_, after_fail_tag) =
        socks5_connect_read_tag(mixed_port, "target.k3.test", direct_trap_port)
            .await
            .unwrap();
    assert_eq!(
        &after_fail_tag, b"EXIT_A\n",
        "K3(c): Config A must remain live and serving after failed reloads"
    );
    drop(blocker);

    // ---- (d) Failing HTTP provider without cache fails closed; failing refresh keeps previous good proxies ----
    let prov_hits = Arc::new(AtomicUsize::new(0));
    let prov_socks = spawn_tagged_socks5_exit(b"PROV_X\n", prov_hits.clone(), bg_sd.clone()).await;
    let prov_http_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let prov_http_port = prov_http_ln.local_addr().unwrap().port();
    let prov_mode = Arc::new(AtomicU8::new(0)); // 0=500, 1=valid, 2=empty
    {
        let (mode, sd) = (prov_mode.clone(), bg_sd.clone());
        tokio::spawn(async move {
            loop {
                let (mut s, _) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = prov_http_ln.accept() => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let mode_c = mode.clone();
                tokio::spawn(async move {
                    let mut req = Vec::with_capacity(512);
                    let mut chunk = [0u8; 512];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") && req.len() < 4096 {
                        match tokio::time::timeout(Duration::from_secs(2), s.read(&mut chunk)).await
                        {
                            Ok(Ok(n)) if n > 0 => req.extend_from_slice(&chunk[..n]),
                            _ => return,
                        }
                    }
                    let resp = match mode_c.load(Ordering::Acquire) {
                        1 => {
                            let b = format!(
                                "proxies:\n  - {{ name: ProvExit, type: socks5, server: 127.0.0.1, port: {prov_socks} }}\n"
                            );
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
                        }
                        2 => {
                            let b = "proxies: []\n";
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
                        }
                        _ => "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nFAIL".to_string(),
                    };
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.flush().await;
                    let _ = s.shutdown().await;
                });
            }
        });
    }

    let tmp_d = tempfile::tempdir().unwrap();
    let yaml_d = format!(
        "mixed-port: 0\nmode: rule\nlog-level: silent\nhosts:\n  prov.k3.test: 127.0.0.1\nproxy-providers:\n  sub_http:\n    type: http\n    url: http://127.0.0.1:{prov_http_port}/sub.yaml\n    path: sub_http.yaml\n    interval: 3600\nproxy-groups:\n  - name: GroupProv\n    type: select\n    use: [sub_http]\nrules:\n  - DOMAIN,prov.k3.test,GroupProv\n  - MATCH,REJECT\n"
    );
    let cfg_d = parse_and_validate_yaml(&yaml_d).unwrap();
    let tun_d = Tunnel::from_config(cfg_d.clone(), tmp_d.path()).unwrap();
    let pm_d = ProviderManager::new(&cfg_d, tmp_d.path(), tun_d.clone());
    pm_d.start(bg_sd.clone()).await;

    let mut m_prov = Metadata::from_target(
        Network::Tcp,
        "K3Prov",
        None,
        TargetAddr::Domain("prov.k3.test".into(), direct_trap_port),
    );
    let (ob_unready, _, _) = tun_d.resolve_route(&mut m_prov).await;
    assert!(
        ob_unready.dial_tcp(&m_prov).await.is_err(),
        "K3(d): unready/failing HTTP provider without cache must fail closed"
    );
    assert_eq!(
        direct_hits.load(Ordering::SeqCst),
        0,
        "K3(d): unready provider must cause 0 unauthorized DIRECT hits"
    );

    // Provider recovers -> loads ProvExit
    prov_mode.store(1, Ordering::Release);
    let n_loaded = pm_d
        .refresh_proxy_provider("sub_http")
        .await
        .expect("sub_http registered")
        .expect("valid HTTP refresh must succeed");
    assert_eq!(n_loaded, 1);
    let (ob_ready, _, _) = tun_d.resolve_route(&mut m_prov).await;
    let mut d_ok = ob_ready.dial_tcp(&m_prov).await.unwrap();
    let mut ptag = [0u8; 7];
    d_ok.stream.read_exact(&mut ptag).await.unwrap();
    assert_eq!(&ptag, b"PROV_X\n");
    assert_eq!(prov_hits.load(Ordering::SeqCst), 1);

    // Subsequent HTTP 500 AND empty-payload refreshes fail while retaining ProvExit
    for bad_mode in [0u8, 2u8] {
        prov_mode.store(bad_mode, Ordering::Release);
        assert!(
            pm_d.refresh_proxy_provider("sub_http")
                .await
                .unwrap()
                .is_err(),
            "K3(d): bad refresh mode={bad_mode} must return Err"
        );
        let (ob_ret, _, _) = tun_d.resolve_route(&mut m_prov).await;
        let mut d_ret = ob_ret.dial_tcp(&m_prov).await.unwrap();
        d_ret.stream.read_exact(&mut ptag).await.unwrap();
        assert_eq!(&ptag, b"PROV_X\n");
    }
    assert_eq!(prov_hits.load(Ordering::SeqCst), 3);
    assert_eq!(direct_hits.load(Ordering::SeqCst), 0);

    // ---- (e) Slow pre-reload DNS response arriving AFTER reload_config does NOT pollute post-reload cache ----
    let dns_a_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let dns_a_port = dns_a_sock.local_addr().unwrap().port();
    let dns_a_hold = Arc::new(AtomicBool::new(true));
    let dns_a_arrived = Arc::new(Notify::new());
    let dns_a_release = Arc::new(Notify::new());
    {
        let (sock, hold, arrived, release, sd) = (
            dns_a_sock.clone(),
            dns_a_hold.clone(),
            dns_a_arrived.clone(),
            dns_a_release.clone(),
            bg_sd.clone(),
        );
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let (n, peer) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = sock.recv_from(&mut buf) => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let pkt = buf[..n].to_vec();
                let (sock_r, hold_c, arrived_c, release_c) =
                    (sock.clone(), hold.clone(), arrived.clone(), release.clone());
                tokio::spawn(async move {
                    let Ok(req) = Message::from_vec(&pkt) else {
                        return;
                    };
                    if hold_c.load(Ordering::Acquire) {
                        let fut = release_c.notified();
                        tokio::pin!(fut);
                        fut.as_mut().enable();
                        arrived_c.notify_waiters();
                        if hold_c.load(Ordering::Acquire) {
                            fut.await;
                        }
                    }
                    let mut resp = Message::new();
                    resp.set_id(req.id())
                        .set_message_type(MessageType::Response)
                        .set_op_code(OpCode::Query)
                        .set_recursion_desired(true)
                        .set_recursion_available(true);
                    if let Some(q) = req.queries().first().cloned() {
                        resp.add_query(q.clone());
                        if q.query_type() == RecordType::A {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                300,
                                RData::A(A(Ipv4Addr::new(198, 51, 100, 11))),
                            ));
                        }
                    }
                    if let Ok(wire) = resp.to_vec() {
                        let _ = sock_r.send_to(&wire, peer).await;
                    }
                });
            }
        });
    }

    let dns_b_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let dns_b_port = dns_b_sock.local_addr().unwrap().port();
    {
        let (sock, sd) = (dns_b_sock.clone(), bg_sd.clone());
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let (n, peer) = tokio::select! {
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
                resp.set_id(req.id())
                    .set_message_type(MessageType::Response)
                    .set_op_code(OpCode::Query)
                    .set_recursion_desired(true)
                    .set_recursion_available(true);
                if let Some(q) = req.queries().first().cloned() {
                    resp.add_query(q.clone());
                    if q.query_type() == RecordType::A {
                        resp.add_answer(Record::from_rdata(
                            q.name().clone(),
                            300,
                            RData::A(A(Ipv4Addr::new(203, 0, 113, 22))),
                        ));
                    }
                }
                if let Ok(wire) = resp.to_vec() {
                    let _ = sock.send_to(&wire, peer).await;
                }
            }
        });
    }

    let tmp_e = tempfile::tempdir().unwrap();
    let yaml_e1 = format!(
        "mixed-port: 0\nmode: rule\nlog-level: silent\ndns:\n  enable: true\n  ipv6: false\n  enhanced-mode: redir-host\n  nameserver:\n    - 127.0.0.1:{dns_a_port}\nrules:\n  - MATCH,DIRECT\n"
    );
    let yaml_e2 = format!(
        "mixed-port: 0\nmode: rule\nlog-level: silent\ndns:\n  enable: true\n  ipv6: false\n  enhanced-mode: redir-host\n  nameserver:\n    - 127.0.0.1:{dns_b_port}\nrules:\n  - MATCH,DIRECT\n"
    );
    let tun_e =
        Tunnel::from_config(parse_and_validate_yaml(&yaml_e1).unwrap(), tmp_e.path()).unwrap();

    // Case 1: Slow pre-reload response finishes after reload (empty cache stays clean)
    let ep0 = tun_e.dns.cache_epoch();
    arm_notify!(dns_a_arrived, dns_a_arrived_1);
    let slow1 = tokio::spawn({
        let d = tun_e.dns.clone();
        async move { d.resolve("epoch.k3.test").await }
    });
    tokio::time::timeout(Duration::from_secs(2), dns_a_arrived_1)
        .await
        .expect("K3(e1): slow DNS A query must arrive");
    tun_e
        .reload_config(parse_and_validate_yaml(&yaml_e2).unwrap())
        .await
        .unwrap();
    assert!(tun_e.dns.cache_epoch() > ep0);
    dns_a_hold.store(false, Ordering::Release);
    dns_a_release.notify_waiters();
    assert_eq!(
        slow1.await.unwrap().unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11))]
    );
    assert!(
        tun_e.dns.try_resolve_cached("epoch.k3.test").is_none(),
        "K3(e1): stale pre-reload DNS response must NOT populate post-reload cache"
    );
    assert_eq!(
        tun_e.dns.resolve("epoch.k3.test").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 22))]
    );

    // Case 2: Slow pre-reload response finishes AFTER Config B already cached 203.0.113.22
    tun_e
        .reload_config(parse_and_validate_yaml(&yaml_e1).unwrap())
        .await
        .unwrap();
    dns_a_hold.store(true, Ordering::Release);
    arm_notify!(dns_a_arrived, dns_a_arrived_2);
    let slow2 = tokio::spawn({
        let d = tun_e.dns.clone();
        async move { d.resolve("epoch.k3.test").await }
    });
    tokio::time::timeout(Duration::from_secs(2), dns_a_arrived_2)
        .await
        .expect("K3(e2): slow DNS A query must arrive");
    tun_e
        .reload_config(parse_and_validate_yaml(&yaml_e2).unwrap())
        .await
        .unwrap();
    assert_eq!(
        tun_e.dns.resolve("epoch.k3.test").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 22))]
    );
    dns_a_hold.store(false, Ordering::Release);
    dns_a_release.notify_waiters();
    assert_eq!(
        slow2.await.unwrap().unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11))]
    );
    assert_eq!(
        tun_e.dns.try_resolve_cached("epoch.k3.test"),
        Some(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 22))]),
        "K3(e2): stale pre-reload DNS response must NOT overwrite Config B cache"
    );

    // Case 3: Explicit flush_cache() also advances cache_epoch and blocks stale inserts
    tun_e
        .reload_config(parse_and_validate_yaml(&yaml_e1).unwrap())
        .await
        .unwrap();
    dns_a_hold.store(true, Ordering::Release);
    let ep_pre_flush = tun_e.dns.cache_epoch();
    arm_notify!(dns_a_arrived, dns_a_arrived_3);
    let slow3 = tokio::spawn({
        let d = tun_e.dns.clone();
        async move { d.resolve("flush.k3.test").await }
    });
    tokio::time::timeout(Duration::from_secs(2), dns_a_arrived_3)
        .await
        .expect("K3(e3): slow DNS A query must arrive");
    tun_e.dns.flush_cache();
    assert!(tun_e.dns.cache_epoch() > ep_pre_flush);
    dns_a_hold.store(false, Ordering::Release);
    dns_a_release.notify_waiters();
    assert_eq!(
        slow3.await.unwrap().unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11))]
    );
    assert!(
        tun_e.dns.try_resolve_cached("flush.k3.test").is_none(),
        "K3(e3): pre-flush DNS response must NOT pollute post-flush cache"
    );

    bg_sd.cancel();
}
#[tokio::test]
async fn regression_k4_fast_full_and_linear_reference_equivalence() {
    use fletch::proxy::group::DynamicProviderLookup;
    use fletch::proxy::OutboundHandler;
    use fletch::rules::RuleSetLookup;
    use hickory_proto::op::{Message, MessageType, OpCode};
    use hickory_proto::rr::rdata::{A, AAAA};
    use hickory_proto::rr::{RData, Record, RecordType};
    use ipnet::IpNet;
    use std::collections::HashMap;
    use std::net::Ipv6Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    init_crypto_provider();
    let bg_sd = CancellationToken::new();

    struct EmptyProviders;
    impl DynamicProviderLookup for EmptyProviders {
        fn provider_proxies(&self, _: &str) -> Vec<Arc<dyn OutboundHandler>> {
            vec![]
        }
        fn all_provider_proxies(&self) -> Vec<Arc<dyn OutboundHandler>> {
            vec![]
        }
    }

    struct DynTestRuleSets {
        ip_cidrs: Vec<IpNet>,
    }
    impl RuleSetLookup for DynTestRuleSets {
        fn matches_rule_set(&self, name: &str, meta: &Metadata) -> bool {
            let h = meta
                .effective_host()
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            match name {
                "dyn-domains" => h == "rs-dom.k4.test" || h.ends_with(".rs-dom.k4.test"),
                "dyn-ips" => meta
                    .dst_ip
                    .is_some_and(|ip| self.ip_cidrs.iter().any(|c| c.contains(&ip))),
                _ => false,
            }
        }
        fn needs_ip_resolution(&self, name: &str) -> bool {
            name == "dyn-ips"
        }
    }

    // Mock UDP DNS server supporting A and AAAA with exact query counter
    let dns_table: HashMap<&'static str, Vec<IpAddr>> = HashMap::from([
        (
            "exact.prio.test",
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))],
        ),
        (
            "sub.prio.test",
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5))],
        ),
        (
            "rs-dom.k4.test",
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 6))],
        ),
        (
            "api.rs-dom.k4.test",
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))],
        ),
        (
            "missing-node.k4.test",
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8))],
        ),
        (
            "res-v4.k4.test",
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))],
        ),
        (
            "res-v4-fake.k4.test",
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))],
        ),
        (
            "res-v6.k4.test",
            vec![IpAddr::V6("2001:db8:beef::7".parse::<Ipv6Addr>().unwrap())],
        ),
        (
            "rs-ip4.k4.test",
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 88))],
        ),
        (
            "rs-ip6.k4.test",
            vec![IpAddr::V6("2001:db8:abcd::9".parse::<Ipv6Addr>().unwrap())],
        ),
        (
            "my-kwmatch.k4.test",
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))],
        ),
        (
            "port-only.k4.test",
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 101, 5))],
        ),
        (
            "unmatched.k4.test",
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 101, 9))],
        ),
        (
            "never-resolve.k4.test",
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))],
        ),
    ]);
    let dns_queries_total = Arc::new(AtomicUsize::new(0));
    let dns_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let dns_port = dns_sock.local_addr().unwrap().port();
    {
        let (sock, total, sd) = (dns_sock.clone(), dns_queries_total.clone(), bg_sd.clone());
        let tbl: HashMap<String, Vec<IpAddr>> = dns_table
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let (n, peer) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = sock.recv_from(&mut buf) => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let Ok(req) = Message::from_vec(&buf[..n]) else {
                    continue;
                };
                total.fetch_add(1, Ordering::SeqCst);
                let mut resp = Message::new();
                resp.set_id(req.id())
                    .set_message_type(MessageType::Response)
                    .set_op_code(OpCode::Query)
                    .set_recursion_desired(true)
                    .set_recursion_available(true);
                if let Some(q) = req.queries().first().cloned() {
                    let dom = q
                        .name()
                        .to_utf8()
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    resp.add_query(q.clone());
                    if let Some(ips) = tbl.get(&dom) {
                        for &ip in ips {
                            match (q.query_type(), ip) {
                                (RecordType::A, IpAddr::V4(v4)) => {
                                    resp.add_answer(Record::from_rdata(
                                        q.name().clone(),
                                        60,
                                        RData::A(A(v4)),
                                    ));
                                }
                                (RecordType::AAAA, IpAddr::V6(v6)) => {
                                    resp.add_answer(Record::from_rdata(
                                        q.name().clone(),
                                        60,
                                        RData::AAAA(AAAA(v6)),
                                    ));
                                }
                                _ => {}
                            }
                        }
                    }
                }
                if let Ok(wire) = resp.to_vec() {
                    let _ = sock.send_to(&wire, peer).await;
                }
            }
        });
    }

    // Test-local independent linear-scan reference matcher (strictly top-to-bottom, lazy DNS)
    #[derive(Clone)]
    enum RefKind {
        Domain(String),
        DomainSuffix(String),
        DomainKeyword(String),
        IpCidr { net: IpNet, no_resolve: bool },
        RuleSet(String),
        DstPort(u16),
        Match,
    }
    #[derive(Clone)]
    struct RefRule {
        rule_type: &'static str,
        payload: String,
        target: &'static str,
        kind: RefKind,
    }
    let ref_rules = vec![
        RefRule {
            rule_type: "DOMAIN",
            payload: "exact.prio.test".into(),
            target: "OutExact",
            kind: RefKind::Domain("exact.prio.test".into()),
        },
        RefRule {
            rule_type: "IP-CIDR",
            payload: "198.51.100.0/24".into(),
            target: "OutNoResV4",
            kind: RefKind::IpCidr {
                net: "198.51.100.0/24".parse().unwrap(),
                no_resolve: true,
            },
        },
        RefRule {
            rule_type: "IP-CIDR6",
            payload: "2001:db8:cafe::/48".into(),
            target: "OutNoResV6",
            kind: RefKind::IpCidr {
                net: "2001:db8:cafe::/48".parse().unwrap(),
                no_resolve: true,
            },
        },
        RefRule {
            rule_type: "DOMAIN-SUFFIX",
            payload: "prio.test".into(),
            target: "OutSuffix",
            kind: RefKind::DomainSuffix("prio.test".into()),
        },
        RefRule {
            rule_type: "RULE-SET",
            payload: "dyn-domains".into(),
            target: "OutDynDomain",
            kind: RefKind::RuleSet("dyn-domains".into()),
        },
        RefRule {
            rule_type: "DOMAIN",
            payload: "missing-node.k4.test".into(),
            target: "NoSuchOutbound",
            kind: RefKind::Domain("missing-node.k4.test".into()),
        },
        RefRule {
            rule_type: "IP-CIDR",
            payload: "203.0.113.0/24".into(),
            target: "OutResV4",
            kind: RefKind::IpCidr {
                net: "203.0.113.0/24".parse().unwrap(),
                no_resolve: false,
            },
        },
        RefRule {
            rule_type: "IP-CIDR6",
            payload: "2001:db8:beef::/48".into(),
            target: "OutResV6",
            kind: RefKind::IpCidr {
                net: "2001:db8:beef::/48".parse().unwrap(),
                no_resolve: false,
            },
        },
        RefRule {
            rule_type: "RULE-SET",
            payload: "dyn-ips".into(),
            target: "OutDynIp",
            kind: RefKind::RuleSet("dyn-ips".into()),
        },
        RefRule {
            rule_type: "DOMAIN-KEYWORD",
            payload: "kwmatch".into(),
            target: "OutKeyword",
            kind: RefKind::DomainKeyword("kwmatch".into()),
        },
        RefRule {
            rule_type: "DST-PORT",
            payload: "8443".into(),
            target: "OutPort",
            kind: RefKind::DstPort(8443),
        },
        RefRule {
            rule_type: "MATCH",
            payload: String::new(),
            target: "OutFallback",
            kind: RefKind::Match,
        },
    ];

    let linear_reference = |rules: &[RefRule],
                            init_meta: &Metadata,
                            dns: &DnsResolver,
                            rs: &dyn RuleSetLookup,
                            table: &HashMap<&'static str, Vec<IpAddr>>|
     -> (String, String, String, bool) {
        let mut m = init_meta.clone();
        if m.dst_ip.is_none() && !m.dst_host.is_empty() {
            if let Ok(ip) = m.dst_host.trim().trim_matches(['[', ']']).parse::<IpAddr>() {
                m.dst_ip = Some(ip);
                m.dst_host.clear();
            }
        }
        if let Some(ip) = m.dst_ip.filter(|&ip| dns.fakeip.is_fake_ip(ip)) {
            m.is_fake_ip = true;
            if m.dst_host.is_empty() {
                if let Some(h) = dns.fakeip.lookup(ip) {
                    m.dst_host = h;
                }
            }
            m.dst_ip = None;
        }
        let host = m
            .effective_host()
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let mut resolved_via_dns = false;
        let mut attempted_dns = false;
        let ensure_dns = |m: &mut Metadata, host: &str, attempted: &mut bool, used: &mut bool| {
            if m.dst_ip.is_none() && !*attempted && !host.is_empty() {
                *attempted = true;
                *used = true;
                if let Some(ip) = table.get(host).and_then(|v| v.first().copied()) {
                    m.dst_ip = Some(ip);
                }
            }
        };
        for r in rules {
            let matched = match &r.kind {
                RefKind::Domain(d) => !host.is_empty() && host == *d,
                RefKind::DomainSuffix(s) => {
                    !host.is_empty()
                        && (host == *s
                            || (host.len() > s.len()
                                && host.as_bytes()[host.len() - s.len() - 1] == b'.'
                                && host.ends_with(s.as_str())))
                }
                RefKind::DomainKeyword(kw) => !host.is_empty() && host.contains(kw.as_str()),
                RefKind::IpCidr { net, no_resolve } => {
                    if !*no_resolve {
                        ensure_dns(&mut m, &host, &mut attempted_dns, &mut resolved_via_dns);
                    }
                    m.dst_ip.is_some_and(|ip| net.contains(&ip))
                }
                RefKind::RuleSet(name) => {
                    if rs.needs_ip_resolution(name) {
                        ensure_dns(&mut m, &host, &mut attempted_dns, &mut resolved_via_dns);
                    }
                    rs.matches_rule_set(name, &m)
                }
                RefKind::DstPort(p) => m.dst_port == *p,
                RefKind::Match => true,
            };
            if matched {
                return (
                    r.rule_type.to_string(),
                    r.payload.clone(),
                    r.target.to_string(),
                    resolved_via_dns,
                );
            }
        }
        (
            "MATCH".into(),
            String::new(),
            "DIRECT".into(),
            resolved_via_dns,
        )
    };

    let tmp = tempfile::tempdir().unwrap();
    let yaml = format!(
        "mixed-port: 0\nmode: rule\nlog-level: silent\ndns:\n  enable: true\n  ipv6: true\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.1/16\n  nameserver:\n    - 127.0.0.1:{dns_port}\nproxies:\n  - {{ name: OutExact, type: direct }}\n  - {{ name: OutNoResV4, type: direct }}\n  - {{ name: OutNoResV6, type: direct }}\n  - {{ name: OutSuffix, type: direct }}\n  - {{ name: OutDynDomain, type: direct }}\n  - {{ name: OutResV4, type: direct }}\n  - {{ name: OutResV6, type: direct }}\n  - {{ name: OutDynIp, type: direct }}\n  - {{ name: OutKeyword, type: direct }}\n  - {{ name: OutPort, type: direct }}\n  - {{ name: OutFallback, type: direct }}\nrules:\n  - DOMAIN,exact.prio.test,OutExact\n  - IP-CIDR,198.51.100.0/24,OutNoResV4,no-resolve\n  - IP-CIDR6,2001:db8:cafe::/48,OutNoResV6,no-resolve\n  - DOMAIN-SUFFIX,prio.test,OutSuffix\n  - RULE-SET,dyn-domains,OutDynDomain\n  - DOMAIN,missing-node.k4.test,NoSuchOutbound\n  - IP-CIDR,203.0.113.0/24,OutResV4\n  - IP-CIDR6,2001:db8:beef::/48,OutResV6\n  - RULE-SET,dyn-ips,OutDynIp\n  - DOMAIN-KEYWORD,kwmatch,OutKeyword\n  - DST-PORT,8443,OutPort\n  - MATCH,OutFallback\n"
    );
    let tun = Tunnel::from_config(parse_and_validate_yaml(&yaml).unwrap(), tmp.path()).unwrap();
    let dyn_rs = Arc::new(DynTestRuleSets {
        ip_cidrs: vec![
            "192.0.2.0/24".parse().unwrap(),
            "2001:db8:abcd::/48".parse().unwrap(),
        ],
    });
    tun.set_providers(Arc::new(EmptyProviders), dyn_rs.clone());
    let snap = tun.routing_snapshot();

    let fake_suffix = tun.dns.fakeip.allocate_v4("sub.prio.test");
    let fake_res_v4 = tun.dns.fakeip.allocate_v4("res-v4-fake.k4.test");
    let fake_missing = tun.dns.fakeip.allocate_v4("missing-node.k4.test");

    let cases: Vec<(&str, Metadata)> = vec![
        (
            "exact_prio",
            Metadata::from_target(
                Network::Tcp,
                "K4",
                None,
                TargetAddr::Domain("exact.prio.test".into(), 443),
            ),
        ),
        (
            "suffix_skips_no_resolve",
            Metadata::from_target(
                Network::Tcp,
                "K4",
                None,
                TargetAddr::Domain("sub.prio.test".into(), 443),
            ),
        ),
        (
            "lit_v4_no_resolve",
            Metadata::from_target(
                Network::Tcp,
                "K4",
                None,
                TargetAddr::Ip("198.51.100.55:443".parse().unwrap()),
            ),
        ),
        (
            "lit_v6_no_resolve",
            Metadata::from_target(
                Network::Tcp,
                "K4",
                None,
                TargetAddr::Ip("[2001:db8:cafe::1]:443".parse().unwrap()),
            ),
        ),
        (
            "dyn_ruleset_domain",
            Metadata::from_target(
                Network::Tcp,
                "K4",
                None,
                TargetAddr::Domain("api.rs-dom.k4.test".into(), 443),
            ),
        ),
        (
            "missing_outbound",
            Metadata::from_target(
                Network::Tcp,
                "K4",
                None,
                TargetAddr::Domain("missing-node.k4.test".into(), 443),
            ),
        ),
        (
            "resolve_v4",
            Metadata::from_target(
                Network::Tcp,
                "K4",
                None,
                TargetAddr::Domain("res-v4.k4.test".into(), 443),
            ),
        ),
        (
            "resolve_v6",
            Metadata::from_target(
                Network::Tcp,
                "K4",
                None,
                TargetAddr::Domain("res-v6.k4.test".into(), 443),
            ),
        ),
        (
            "dyn_ruleset_ip4",
            Metadata::from_target(
                Network::Tcp,
                "K4",
                None,
                TargetAddr::Domain("rs-ip4.k4.test".into(), 443),
            ),
        ),
        (
            "dyn_ruleset_ip6",
            Metadata::from_target(
                Network::Tcp,
                "K4",
                None,
                TargetAddr::Domain("rs-ip6.k4.test".into(), 443),
            ),
        ),
        (
            "keyword_no_retro_nores",
            Metadata::from_target(
                Network::Tcp,
                "K4",
                None,
                TargetAddr::Domain("my-kwmatch.k4.test".into(), 443),
            ),
        ),
        (
            "dst_port_after_ip",
            Metadata::from_target(
                Network::Tcp,
                "K4",
                None,
                TargetAddr::Domain("port-only.k4.test".into(), 8443),
            ),
        ),
        (
            "match_fallback",
            Metadata::from_target(
                Network::Tcp,
                "K4",
                None,
                TargetAddr::Domain("unmatched.k4.test".into(), 80),
            ),
        ),
        (
            "fakeip_suffix",
            Metadata::from_target(
                Network::Tcp,
                "K4",
                None,
                TargetAddr::Ip(SocketAddr::new(IpAddr::V4(fake_suffix), 443)),
            ),
        ),
        (
            "fakeip_resolve_v4",
            Metadata::from_target(
                Network::Tcp,
                "K4",
                None,
                TargetAddr::Ip(SocketAddr::new(IpAddr::V4(fake_res_v4), 443)),
            ),
        ),
        (
            "fakeip_missing",
            Metadata::from_target(
                Network::Tcp,
                "K4",
                None,
                TargetAddr::Ip(SocketAddr::new(IpAddr::V4(fake_missing), 443)),
            ),
        ),
        (
            "lit_v4_res_rule",
            Metadata::from_target(
                Network::Tcp,
                "K4",
                None,
                TargetAddr::Ip("203.0.113.9:80".parse().unwrap()),
            ),
        ),
        (
            "lit_v6_res_rule",
            Metadata::from_target(
                Network::Tcp,
                "K4",
                None,
                TargetAddr::Ip("[2001:db8:beef::9]:80".parse().unwrap()),
            ),
        ),
    ];

    for (label, base_meta) in cases {
        let (ref_rt, ref_rp, ref_ob, ref_needs_dns) = linear_reference(
            &ref_rules,
            &base_meta,
            &tun.dns,
            dyn_rs.as_ref(),
            &dns_table,
        );

        // 1. Cold fast path
        let q0 = dns_queries_total.load(Ordering::SeqCst);
        let mut m_cold = base_meta.clone();
        let fast_cold = tun.try_resolve_route_decision_fast(&snap, &mut m_cold);
        assert_eq!(
            dns_queries_total.load(Ordering::SeqCst),
            q0,
            "K4[{label}]: try_resolve_route_decision_fast must NEVER issue network DNS"
        );
        if !ref_needs_dns {
            let dec = fast_cold.unwrap_or_else(|| {
                panic!("K4[{label}]: non-DNS case must hit try_resolve_route_decision_fast")
            });
            assert_eq!(dec.generation, snap.generation);
            assert_eq!(dec.rule_type, ref_rt, "K4[{label}] cold fast rule_type");
            assert_eq!(
                dec.rule_payload, ref_rp,
                "K4[{label}] cold fast rule_payload"
            );
            assert_eq!(dec.handler.name(), ref_ob, "K4[{label}] cold fast outbound");
        } else {
            assert!(
                fast_cold.is_none(),
                "K4[{label}]: uncached DNS-dependent case must return None on cold fast path"
            );
        }

        // 2. Full async path
        let q1 = dns_queries_total.load(Ordering::SeqCst);
        let mut m_full = base_meta.clone();
        let dec_full = tun.resolve_route_decision(&snap, &mut m_full).await;
        let q_delta = dns_queries_total.load(Ordering::SeqCst) - q1;
        if ref_needs_dns {
            assert!(
                q_delta >= 2,
                "K4[{label}]: ipv6=true uncached lookup should issue A + AAAA DNS queries, got {q_delta}"
            );
        } else {
            assert_eq!(
                q_delta, 0,
                "K4[{label}]: non-DNS case must issue exactly 0 DNS queries"
            );
        }
        assert_eq!(dec_full.generation, snap.generation);
        assert_eq!(dec_full.rule_type, ref_rt, "K4[{label}] full rule_type");
        assert_eq!(
            dec_full.rule_payload, ref_rp,
            "K4[{label}] full rule_payload"
        );
        assert_eq!(dec_full.handler.name(), ref_ob, "K4[{label}] full outbound");
        if ref_ob == "NoSuchOutbound" {
            assert_eq!(dec_full.handler.proto_type(), "Missing");
            assert!(
                dec_full.handler.dial_tcp(&m_full).await.is_err(),
                "K4[{label}]: missing outbound must fail closed"
            );
        }

        // 3. Indexed sync RuleEngine vs RuleEngine linear reference on post-resolution metadata
        let sync_res = snap
            .rules
            .match_rule_sync(&m_full, snap.rule_providers.as_deref());
        let eng_lin_res = snap
            .rules
            .match_rule_linear_reference(&m_full, snap.rule_providers.as_deref());
        assert_eq!(
            sync_res, eng_lin_res,
            "K4[{label}]: indexed RuleEngine must match linear reference identically"
        );

        // 4. Warm fast path (0 new DNS queries, exact match with full & linear reference)
        let q2 = dns_queries_total.load(Ordering::SeqCst);
        let mut m_warm = base_meta.clone();
        let dec_warm = tun
            .try_resolve_route_decision_fast(&snap, &mut m_warm)
            .unwrap_or_else(|| panic!("K4[{label}]: warm cache fast path must return Some"));
        assert_eq!(
            dns_queries_total.load(Ordering::SeqCst),
            q2,
            "K4[{label}]: warm fast path must issue 0 DNS queries"
        );
        assert_eq!(dec_warm.generation, dec_full.generation);
        assert_eq!(dec_warm.rule_type, dec_full.rule_type);
        assert_eq!(dec_warm.rule_payload, dec_full.rule_payload);
        assert_eq!(dec_warm.handler.name(), dec_full.handler.name());
        assert_eq!(dec_warm.handler.proto_type(), dec_full.handler.proto_type());
    }

    // Dedicated no-resolve-only verification: IP-CIDR/IP-CIDR6(..., no-resolve) must issue 0 DNS queries
    let tmp_nr = tempfile::tempdir().unwrap();
    let yaml_nr = format!(
        "mixed-port: 0\nmode: rule\nlog-level: silent\ndns:\n  enable: true\n  ipv6: true\n  enhanced-mode: redir-host\n  nameserver:\n    - 127.0.0.1:{dns_port}\nproxies:\n  - {{ name: OutNoResV4, type: direct }}\n  - {{ name: OutNoResV6, type: direct }}\n  - {{ name: OutFallback, type: direct }}\nrules:\n  - IP-CIDR,198.51.100.0/24,OutNoResV4,no-resolve\n  - IP-CIDR6,2001:db8:cafe::/48,OutNoResV6,no-resolve\n  - MATCH,OutFallback\n"
    );
    let tun_nr =
        Tunnel::from_config(parse_and_validate_yaml(&yaml_nr).unwrap(), tmp_nr.path()).unwrap();
    let snap_nr = tun_nr.routing_snapshot();
    let q_nr0 = dns_queries_total.load(Ordering::SeqCst);
    let mut m_nr1 = Metadata::from_target(
        Network::Tcp,
        "K4NoRes",
        None,
        TargetAddr::Domain("never-resolve.k4.test".into(), 443),
    );
    let d_nr_fast = tun_nr
        .try_resolve_route_decision_fast(&snap_nr, &mut m_nr1)
        .expect("K4 no-resolve-only must resolve on fast path with 0 DNS");
    assert_eq!(d_nr_fast.handler.name(), "OutFallback");
    assert_eq!(d_nr_fast.rule_type, "MATCH");
    let mut m_nr2 = Metadata::from_target(
        Network::Tcp,
        "K4NoRes",
        None,
        TargetAddr::Domain("never-resolve.k4.test".into(), 443),
    );
    let d_nr_full = tun_nr.resolve_route_decision(&snap_nr, &mut m_nr2).await;
    assert_eq!(d_nr_full.handler.name(), "OutFallback");
    assert_eq!(d_nr_full.rule_type, "MATCH");
    assert_eq!(
        dns_queries_total.load(Ordering::SeqCst),
        q_nr0,
        "K4: IP-CIDR/IP-CIDR6(..., no-resolve) must issue exactly 0 DNS queries"
    );

    bg_sd.cancel();
}
#[tokio::test]
async fn regression_v0190_k3_snapshot_dns_consistency_and_reload_matrix() {
    use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record, RecordType};
    use std::sync::atomic::{AtomicUsize, Ordering};

    init_crypto_provider();
    let bg_sd = CancellationToken::new();

    // ---- 1. Exact snapshot_before_dns reproducer + A->B, B->A, >=20 repeated hosts reloads ----
    {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = |addr: &str| {
            parse_and_validate_yaml(&format!(
                "mixed-port: 0\nmode: rule\nlog-level: silent\nhosts: {{review.test: {addr}}}\ndns:\n  enable: true\n  use-hosts: true\n  ipv6: false\n  enhanced-mode: redir-host\n  nameserver: [127.0.0.1:9]\nrules:\n  - IP-CIDR,{addr}/32,REJECT\n  - MATCH,DIRECT\n"
            ))
            .unwrap()
        };
        let meta = || {
            Metadata::from_target(
                Network::Tcp,
                "review",
                None,
                TargetAddr::Domain("review.test".into(), 443),
            )
        };
        let tun = Tunnel::from_config(cfg("192.0.2.1"), tmp.path()).unwrap();
        let a = tun.routing_snapshot();
        let mut m = meta();
        let aa = tun.resolve_route_decision(&a, &mut m).await;
        assert_eq!(aa.generation, 1);
        assert_eq!(aa.handler.name(), "REJECT");
        assert_eq!(m.dst_ip, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));

        tun.reload_config(cfg("192.0.2.2")).await.unwrap();
        let b = tun.routing_snapshot();
        let mut m = meta();
        let bb = tun.resolve_route_decision(&b, &mut m).await;
        assert_eq!(bb.generation, 2);
        assert_eq!(bb.handler.name(), "REJECT");
        assert_eq!(m.dst_ip, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))));

        // Exact held-snapshot-A reproducer after B is live
        let mut m = meta();
        let ab = tun.resolve_route_decision(&a, &mut m).await;
        assert_eq!(ab.generation, 1);
        assert_eq!(
            ab.handler.name(),
            "REJECT",
            "request captured A before reload, resolved after B"
        );
        assert_eq!(m.dst_ip, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));

        // Fast path on held A must also match A's hosts and REJECT
        let mut mf = meta();
        let ab_fast = tun
            .try_resolve_route_decision_fast(&a, &mut mf)
            .expect("held A hosts fast path must resolve");
        assert_eq!(ab_fast.generation, 1);
        assert_eq!(ab_fast.handler.name(), "REJECT");
        assert_eq!(mf.dst_ip, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));

        // Reverse reload B -> A and >= 20 repeated A<->B reloads
        let mut held_snaps = vec![
            (a, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            (b, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        ];
        for step in 0..24usize {
            let (addr_str, expected_ip) = if step % 2 == 0 {
                ("192.0.2.1", IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
            } else {
                ("192.0.2.2", IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
            };
            tun.reload_config(cfg(addr_str)).await.unwrap();
            let cur = tun.routing_snapshot();
            assert_eq!(cur.generation, 3 + step as u64);
            held_snaps.push((cur, expected_ip));

            // Check live snapshot + previous generation snapshot + original A & B
            for &idx in &[0usize, 1, held_snaps.len() - 2, held_snaps.len() - 1] {
                let (ref snap, exp_ip) = held_snaps[idx];
                let mut m_async = meta();
                let d_async = tun.resolve_route_decision(snap, &mut m_async).await;
                assert_eq!(d_async.generation, snap.generation);
                assert_eq!(d_async.handler.name(), "REJECT");
                assert_eq!(m_async.dst_ip, Some(exp_ip));

                let mut m_fast = meta();
                let d_fast = tun
                    .try_resolve_route_decision_fast(snap, &mut m_fast)
                    .expect("hosts fast path must hit for pinned snapshot");
                assert_eq!(d_fast.generation, snap.generation);
                assert_eq!(d_fast.handler.name(), "REJECT");
                assert_eq!(m_fast.dst_ip, Some(exp_ip));
            }
        }
    }

    // ---- 2. Cached DNS hits (CacheEnt.cfg_gen isolation) & cold upstream UDP DNS ----
    {
        async fn spawn_fixed_dns(
            ip: Ipv4Addr,
            hits: Arc<AtomicUsize>,
            sd: CancellationToken,
        ) -> u16 {
            let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let port = sock.local_addr().unwrap().port();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let (n, peer) = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = sock.recv_from(&mut buf) => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    let Ok(req) = Message::from_vec(&buf[..n]) else {
                        continue;
                    };
                    hits.fetch_add(1, Ordering::SeqCst);
                    let mut resp = Message::new();
                    resp.set_id(req.id())
                        .set_message_type(MessageType::Response)
                        .set_op_code(OpCode::Query)
                        .set_recursion_desired(true)
                        .set_recursion_available(true)
                        .set_response_code(ResponseCode::NoError);
                    if let Some(q) = req.queries().first().cloned() {
                        resp.add_query(q.clone());
                        if q.query_type() == RecordType::A {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                300,
                                RData::A(A(ip)),
                            ));
                        }
                    }
                    if let Ok(wire) = resp.to_vec() {
                        let _ = sock.send_to(&wire, peer).await;
                    }
                }
            });
            port
        }

        let hits_a = Arc::new(AtomicUsize::new(0));
        let hits_b = Arc::new(AtomicUsize::new(0));
        let ip_a = Ipv4Addr::new(192, 0, 2, 10);
        let ip_b = Ipv4Addr::new(192, 0, 2, 20);
        let port_a = spawn_fixed_dns(ip_a, hits_a.clone(), bg_sd.clone()).await;
        let port_b = spawn_fixed_dns(ip_b, hits_b.clone(), bg_sd.clone()).await;

        let make_cfg = |dns_port: u16, ip: Ipv4Addr| {
            parse_and_validate_yaml(&format!(
                "mixed-port: 0\nmode: rule\nlog-level: silent\ndns:\n  enable: true\n  use-hosts: false\n  ipv6: false\n  enhanced-mode: redir-host\n  nameserver: [127.0.0.1:{dns_port}]\nrules:\n  - IP-CIDR,{ip}/32,REJECT\n  - MATCH,DIRECT\n"
            ))
            .unwrap()
        };
        let mk_meta = |dom: &str| {
            Metadata::from_target(
                Network::Tcp,
                "K3DnsIso",
                None,
                TargetAddr::Domain(dom.into(), 443),
            )
        };

        let tmp = tempfile::tempdir().unwrap();
        let tun = Tunnel::from_config(make_cfg(port_a, ip_a), tmp.path()).unwrap();
        let snap_a = tun.routing_snapshot();

        // Populate A's DNS cache
        let mut m = mk_meta("cached.k3.test");
        let da = tun.resolve_route_decision(&snap_a, &mut m).await;
        assert_eq!(da.handler.name(), "REJECT");
        assert_eq!(m.dst_ip, Some(IpAddr::V4(ip_a)));
        assert_eq!(hits_a.load(Ordering::SeqCst), 1);

        // Warm fast hit under A (0 extra upstream queries)
        let mut mf = mk_meta("cached.k3.test");
        let daf = tun
            .try_resolve_route_decision_fast(&snap_a, &mut mf)
            .expect("warm A cache must hit fast path");
        assert_eq!(daf.handler.name(), "REJECT");
        assert_eq!(mf.dst_ip, Some(IpAddr::V4(ip_a)));
        assert_eq!(hits_a.load(Ordering::SeqCst), 1);

        // Reload A -> B and populate B's DNS cache
        tun.reload_config(make_cfg(port_b, ip_b)).await.unwrap();
        let snap_b = tun.routing_snapshot();
        let mut mb = mk_meta("cached.k3.test");
        let db = tun.resolve_route_decision(&snap_b, &mut mb).await;
        assert_eq!(db.handler.name(), "REJECT");
        assert_eq!(mb.dst_ip, Some(IpAddr::V4(ip_b)));
        assert_eq!(hits_b.load(Ordering::SeqCst), 1);

        // Held A must NOT see B's cache entry (CacheEnt.cfg_gen isolation)
        let mut mf_held_a = mk_meta("cached.k3.test");
        assert!(
            tun.try_resolve_route_decision_fast(&snap_a, &mut mf_held_a)
                .is_none(),
            "held A fast path must NOT read B's cfg_gen cache entry"
        );
        // Full resolve on held A queries A's upstream (ip_a) and does NOT pollute B's cache
        let mut m_held_a = mk_meta("cached.k3.test");
        let d_held_a = tun.resolve_route_decision(&snap_a, &mut m_held_a).await;
        assert_eq!(d_held_a.generation, snap_a.generation);
        assert_eq!(d_held_a.handler.name(), "REJECT");
        assert_eq!(m_held_a.dst_ip, Some(IpAddr::V4(ip_a)));
        assert_eq!(hits_a.load(Ordering::SeqCst), 2);
        assert_eq!(
            tun.dns.try_resolve_cached("cached.k3.test"),
            Some(vec![IpAddr::V4(ip_b)]),
            "held A lookup must NOT overwrite B's cached answer"
        );
        let mut mb_warm = mk_meta("cached.k3.test");
        let db_warm = tun
            .try_resolve_route_decision_fast(&snap_b, &mut mb_warm)
            .expect("B cache must remain intact");
        assert_eq!(db_warm.handler.name(), "REJECT");
        assert_eq!(mb_warm.dst_ip, Some(IpAddr::V4(ip_b)));
        assert_eq!(hits_b.load(Ordering::SeqCst), 1);

        // Cold upstream domain resolved via held A must query dns_a and leave B's cache clean
        let mut m_cold = mk_meta("cold-only-a.k3.test");
        let d_cold = tun.resolve_route_decision(&snap_a, &mut m_cold).await;
        assert_eq!(d_cold.handler.name(), "REJECT");
        assert_eq!(m_cold.dst_ip, Some(IpAddr::V4(ip_a)));
        assert_eq!(hits_a.load(Ordering::SeqCst), 3);
        assert!(
            tun.dns.try_resolve_cached("cold-only-a.k3.test").is_none(),
            "held A cold DNS query must NOT pollute B's live cache"
        );

        // Reverse reload B -> A: held B must NOT read A's cache and must still resolve via dns_b
        tun.reload_config(make_cfg(port_a, ip_a)).await.unwrap();
        let snap_a2 = tun.routing_snapshot();
        let mut ma2 = mk_meta("cached.k3.test");
        let da2 = tun.resolve_route_decision(&snap_a2, &mut ma2).await;
        assert_eq!(da2.handler.name(), "REJECT");
        assert_eq!(ma2.dst_ip, Some(IpAddr::V4(ip_a)));
        let mut mf_held_b = mk_meta("cached.k3.test");
        assert!(
            tun.try_resolve_route_decision_fast(&snap_b, &mut mf_held_b)
                .is_none(),
            "held B fast path must NOT read A2's cfg_gen cache entry"
        );
        let mut m_held_b = mk_meta("cached.k3.test");
        let d_held_b = tun.resolve_route_decision(&snap_b, &mut m_held_b).await;
        assert_eq!(d_held_b.generation, snap_b.generation);
        assert_eq!(d_held_b.handler.name(), "REJECT");
        assert_eq!(m_held_b.dst_ip, Some(IpAddr::V4(ip_b)));
        assert_eq!(hits_b.load(Ordering::SeqCst), 2);
        assert_eq!(
            tun.dns.try_resolve_cached("cached.k3.test"),
            Some(vec![IpAddr::V4(ip_a)]),
            "held B lookup must NOT pollute A2's live cache"
        );
    }

    // ---- 3. Live TCP stream stalled inside 80ms sniff window across reloads ----
    {
        let echo_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_ln.local_addr().unwrap().port();
        let echo_hits = Arc::new(AtomicUsize::new(0));
        {
            let (hits, sd) = (echo_hits.clone(), bg_sd.clone());
            tokio::spawn(async move {
                loop {
                    let (mut s, _) = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = echo_ln.accept() => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    hits.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        while let Ok(n) = s.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            if s.write_all(&buf[..n]).await.is_err() || s.flush().await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
        }

        let make_sniff_cfg = |target_action: &str| {
            parse_and_validate_yaml(&format!(
                "mixed-port: 0\nmode: rule\nlog-level: silent\nhosts:\n  stall.review.test: 127.0.0.1\ndns:\n  enable: true\n  use-hosts: true\n  ipv6: false\n  enhanced-mode: redir-host\nsniffer:\n  enable: true\n  parse-pure-ip: true\n  override-destination: true\n  sniff:\n    HTTP:\n      ports: [{echo_port}]\nrules:\n  - DOMAIN,stall.review.test,{target_action}\n  - MATCH,{target_action}\n"
            ))
            .unwrap()
        };

        struct SniffReadBarrierStream<S> {
            inner: S,
            entered: Arc<tokio::sync::Notify>,
            notified: bool,
        }
        impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for SniffReadBarrierStream<S> {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                if !self.notified {
                    self.notified = true;
                    self.entered.notify_waiters();
                }
                std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
        impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for SniffReadBarrierStream<S> {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let tun = Tunnel::from_config(make_sniff_cfg("DIRECT"), tmp.path()).unwrap();
        let http_req = b"GET /k3-sniff HTTP/1.1\r\nHost: stall.review.test\r\n\r\n";

        // 3a: A=DIRECT -> reload to B=REJECT while stream is stalled inside the 80ms sniff window
        let (mut cli1, srv1) = tokio::io::duplex(4096);
        let entered1 = Arc::new(tokio::sync::Notify::new());
        let entered1_fut = entered1.notified();
        tokio::pin!(entered1_fut);
        entered1_fut.as_mut().enable();
        let m1 = Metadata::from_target(
            Network::Tcp,
            "TUN",
            None,
            TargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], echo_port))),
        );
        let h1 = tokio::spawn({
            let t = tun.clone();
            let s = SniffReadBarrierStream {
                inner: srv1,
                entered: entered1.clone(),
                notified: false,
            };
            async move { t.handle_tcp_stream(Box::new(s), m1).await }
        });
        tokio::time::timeout(Duration::from_secs(2), entered1_fut)
            .await
            .expect("3a stream must enter sniff poll_read");
        tun.reload_config(make_sniff_cfg("REJECT")).await.unwrap();
        let _ = cli1.write_all(http_req).await;
        let _ = cli1.flush().await;
        let r1 = tokio::time::timeout(Duration::from_secs(2), h1)
            .await
            .expect("3a handle_tcp_stream timed out")
            .unwrap();
        assert!(
            r1.is_err(),
            "TCP stream stalled in sniff window across DIRECT->REJECT reload must reject"
        );
        assert_eq!(
            echo_hits.load(Ordering::SeqCst),
            0,
            "DIRECT->REJECT sniff-stalled stream must NOT dial DIRECT"
        );
        drop(cli1);

        // 3b: A=REJECT -> reload to B=DIRECT while stream is stalled inside the 80ms sniff window
        let (mut cli2, srv2) = tokio::io::duplex(4096);
        let entered2 = Arc::new(tokio::sync::Notify::new());
        let entered2_fut = entered2.notified();
        tokio::pin!(entered2_fut);
        entered2_fut.as_mut().enable();
        let m2 = Metadata::from_target(
            Network::Tcp,
            "TUN",
            None,
            TargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], echo_port))),
        );
        let h2 = tokio::spawn({
            let t = tun.clone();
            let s = SniffReadBarrierStream {
                inner: srv2,
                entered: entered2.clone(),
                notified: false,
            };
            async move { t.handle_tcp_stream(Box::new(s), m2).await }
        });
        tokio::time::timeout(Duration::from_secs(2), entered2_fut)
            .await
            .expect("3b stream must enter sniff poll_read");
        tun.reload_config(make_sniff_cfg("DIRECT")).await.unwrap();
        cli2.write_all(http_req).await.unwrap();
        cli2.flush().await.unwrap();
        let mut echoed = vec![0u8; http_req.len()];
        tokio::time::timeout(Duration::from_secs(2), cli2.read_exact(&mut echoed))
            .await
            .expect("3b echo read timed out")
            .expect(
                "REJECT->DIRECT sniff-stalled stream must connect DIRECT and preserve peek bytes",
            );
        assert_eq!(&echoed, http_req);
        assert_eq!(echo_hits.load(Ordering::SeqCst), 1);
        let _ = cli2.shutdown().await;
        drop(cli2);
        let _ = tokio::time::timeout(Duration::from_secs(2), h2).await;
    }

    bg_sd.cancel();
}
#[tokio::test]
async fn regression_v0190_doh_pool_generation_no_stale_reinsert_across_reload() {
    use bytes::Bytes;
    use fletch::config::DnsConfig;
    use fletch::transport::tls::{build_rustls_client_config, TlsOptions};
    use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record, RecordType};
    use http_body_util::{BodyExt, Full};
    use hyper::header::CONTENT_TYPE;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use parking_lot::Mutex;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::Notify;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();

    let (cert, key) = generate_self_signed_tls();
    let mut srv_tls = fletch::ring_server_config_builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    srv_tls.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(srv_tls));

    let client_tls = build_rustls_client_config(&TlsOptions {
        sni: String::new(),
        alpn: vec!["h2".into(), "http/1.1".into()],
        skip_cert_verify: true,
    });

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh_port = ln.local_addr().unwrap().port();
    let conn_reqs: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));
    let total_reqs = Arc::new(AtomicUsize::new(0));
    let hold_first = Arc::new(AtomicBool::new(true));
    let first_arrived = Arc::new(Notify::new());
    let first_release = Arc::new(Notify::new());
    {
        let (acc, reqs, total, hold, arrived, release, sd) = (
            acceptor,
            conn_reqs.clone(),
            total_reqs.clone(),
            hold_first.clone(),
            first_arrived.clone(),
            first_release.clone(),
            bg_sd.clone(),
        );
        tokio::spawn(async move {
            loop {
                let (tcp, _) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = ln.accept() => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let conn_idx = {
                    let mut v = reqs.lock();
                    let idx = v.len();
                    v.push(0);
                    idx
                };
                let (acc_c, reqs_c, total_c, hold_c, arrived_c, release_c) = (
                    acc.clone(),
                    reqs.clone(),
                    total.clone(),
                    hold.clone(),
                    arrived.clone(),
                    release.clone(),
                );
                tokio::spawn(async move {
                    let Ok(tls) = acc_c.accept(tcp).await else {
                        return;
                    };
                    let io = TokioIo::new(tls);
                    let svc = hyper::service::service_fn(
                        move |req: hyper::Request<hyper::body::Incoming>| {
                            let (reqs_r, total_r, hold_r, arrived_r, release_r) = (
                                reqs_c.clone(),
                                total_c.clone(),
                                hold_c.clone(),
                                arrived_c.clone(),
                                release_c.clone(),
                            );
                            async move {
                                {
                                    let mut v = reqs_r.lock();
                                    v[conn_idx] += 1;
                                }
                                let seq = total_r.fetch_add(1, Ordering::SeqCst);
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                if seq == 0 && hold_r.load(Ordering::Acquire) {
                                    let fut = release_r.notified();
                                    tokio::pin!(fut);
                                    fut.as_mut().enable();
                                    arrived_r.notify_waiters();
                                    if hold_r.load(Ordering::Acquire) {
                                        fut.await;
                                    }
                                }
                                let qmsg = Message::from_vec(&body).unwrap();
                                let mut resp = Message::new();
                                resp.set_id(qmsg.id())
                                    .set_message_type(MessageType::Response)
                                    .set_op_code(OpCode::Query)
                                    .set_recursion_desired(true)
                                    .set_recursion_available(true)
                                    .set_response_code(ResponseCode::NoError);
                                if let Some(q) = qmsg.queries().first().cloned() {
                                    resp.add_query(q.clone());
                                    if q.query_type() == RecordType::A {
                                        resp.add_answer(Record::from_rdata(
                                            q.name().clone(),
                                            60,
                                            RData::A(A(Ipv4Addr::new(198, 51, 100, 42))),
                                        ));
                                    }
                                }
                                let wire = resp.to_vec().unwrap();
                                Ok::<_, hyper::Error>(
                                    hyper::Response::builder()
                                        .status(200)
                                        .header(CONTENT_TYPE, "application/dns-message")
                                        .body(Full::new(Bytes::from(wire)))
                                        .unwrap(),
                                )
                            }
                        },
                    );
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });
    }

    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let cfg = DnsConfig {
        enable: true,
        ipv6: false,
        nameserver: vec![format!("https://127.0.0.1:{doh_port}/dns-query")],
        ..Default::default()
    };
    let resolver =
        DnsResolver::new_with_doh_tls(&cfg, &HashMap::new(), geo, false, Some(client_tls));

    // Query #1 starts and pauses inside DoH H2 server on connection #1
    arm_notify!(first_arrived, first_arrived_fut);
    let q1 = tokio::spawn({
        let r = resolver.clone();
        async move { r.resolve("doh-q1.v0190.test").await }
    });
    tokio::time::timeout(Duration::from_secs(3), first_arrived_fut)
        .await
        .expect("DoH query #1 must arrive at local H2 server");

    // Reload with the IDENTICAL DoH URL while query #1 is still in flight
    resolver.reload_from_config(&cfg, &HashMap::new(), false);

    // Release query #1 -> completes cleanly, MUST NOT re-insert stale conn #1 into doh_pool
    hold_first.store(false, Ordering::Release);
    first_release.notify_waiters();
    assert_eq!(
        q1.await.unwrap().unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))]
    );

    // Query #2 must open fresh conn #2; Query #3 must reuse fresh conn #2
    assert_eq!(
        resolver.resolve("doh-q2.v0190.test").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))]
    );
    assert_eq!(
        resolver.resolve("doh-q3.v0190.test").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))]
    );

    let counts = conn_reqs.lock().clone();
    assert_eq!(
        counts.len(),
        2,
        "post-reload queries must dial fresh conn #2 and reuse it (got per-conn reqs={counts:?})"
    );
    assert_eq!(
        counts[0], 1,
        "pre-reload conn #1 must serve only query #1 (got {counts:?})"
    );
    assert_eq!(
        counts[1], 2,
        "post-reload conn #2 must serve query #2 and query #3 (got {counts:?})"
    );

    bg_sd.cancel();
}

#[tokio::test]
async fn regression_v0190_delta_named_and_provider_direct_snapshot_tcp_and_udp() {
    use fletch::hub::ProviderControllerHook;
    use fletch::provider::ProviderManager;
    use fletch::proxy::OutboundHandler;

    let bg_sd = CancellationToken::new();

    // Bind two loopback TCP listeners on the exact same port (127.0.0.1:p -> "A", 127.0.0.2:p -> "B").
    let (tcp_a, tcp_b, tcp_port) = {
        let mut bound = None;
        for _ in 0..32 {
            let la = TcpListener::bind((Ipv4Addr::new(127, 0, 0, 1), 0))
                .await
                .unwrap();
            let p = la.local_addr().unwrap().port();
            if let Ok(lb) = TcpListener::bind((Ipv4Addr::new(127, 0, 0, 2), p)).await {
                bound = Some((la, lb, p));
                break;
            }
        }
        bound.expect("must bind same-port loopback TCP pair on 127.0.0.1 and 127.0.0.2")
    };

    // Bind two loopback UDP responders on the exact same port (127.0.0.1:p -> "UDP-A", 127.0.0.2:p -> "UDP-B").
    let (udp_a, udp_b, udp_port) = {
        let mut bound = None;
        for _ in 0..32 {
            let sa = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 1), 0))
                .await
                .unwrap();
            let p = sa.local_addr().unwrap().port();
            if let Ok(sb) = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), p)).await {
                bound = Some((sa, sb, p));
                break;
            }
        }
        bound.expect("must bind same-port loopback UDP pair on 127.0.0.1 and 127.0.0.2")
    };

    for (listener, tag) in [(tcp_a, b"A" as &'static [u8]), (tcp_b, b"B")] {
        let sd = bg_sd.clone();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = listener.accept() => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                tokio::spawn(async move {
                    let _ = s.write_all(tag).await;
                    let _ = s.shutdown().await;
                });
            }
        });
    }

    for (sock, tag) in [(udp_a, b"UDP-A" as &'static [u8]), (udp_b, b"UDP-B")] {
        let sd = bg_sd.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            loop {
                let (_, peer) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = sock.recv_from(&mut buf) => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let _ = sock.send_to(tag, peer).await;
            }
        });
    }

    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("prov.yaml"),
        "proxies:\n  - name: ProvDirect\n    type: direct\n",
    )
    .unwrap();

    let make_cfg = |host_ip: &str| {
        parse_and_validate_yaml(&format!(
            concat!(
                "mixed-port: 0\n",
                "mode: rule\n",
                "log-level: silent\n",
                "dns:\n",
                "  enable: true\n",
                "  use-hosts: true\n",
                "  ipv6: false\n",
                "  enhanced-mode: redir-host\n",
                "  nameserver: [127.0.0.1:1]\n",
                "hosts:\n",
                "  review.test: {host_ip}\n",
                "proxies:\n",
                "  - name: Named\n",
                "    type: direct\n",
                "proxy-providers:\n",
                "  prov:\n",
                "    type: file\n",
                "    path: prov.yaml\n",
                "proxy-groups:\n",
                "  - name: SelNamed\n",
                "    type: select\n",
                "    proxies: [Named]\n",
                "  - name: SelProv\n",
                "    type: select\n",
                "    use: [prov]\n",
                "rules:\n",
                "  - MATCH,Named\n",
            ),
            host_ip = host_ip
        ))
        .unwrap()
    };

    let cfg_a = make_cfg("127.0.0.1");
    let cfg_b = make_cfg("127.0.0.2");

    let tun = Tunnel::from_config(cfg_a.clone(), tmp.path()).unwrap();
    let pm = ProviderManager::new(&cfg_a, tmp.path(), tun.clone());
    pm.start(bg_sd.clone()).await;

    // Capture snapshot A and resolve MATCH,Named BEFORE reloading to B (no pre-resolved dst_ip).
    let snap_a = tun.routing_snapshot();
    assert_eq!(snap_a.generation, 1);
    let mut route_meta_a = Metadata::from_target(
        Network::Tcp,
        "ReviewNamedDirect",
        None,
        TargetAddr::Domain("review.test".into(), tcp_port),
    );
    let decision_a = tun.resolve_route_decision(&snap_a, &mut route_meta_a).await;
    assert_eq!(decision_a.generation, 1);
    assert_eq!(decision_a.handler.name(), "Named");
    assert!(
        route_meta_a.dst_ip.is_none(),
        "MATCH,Named must not pre-resolve dst_ip"
    );

    let prov_a = snap_a
        .get_proxy("ProvDirect")
        .expect("ProvDirect must exist in snapshot A");
    assert_eq!(prov_a.name(), "ProvDirect");
    prov_a
        .delay_history()
        .expect("DirectOutbound must expose DelayHistory")
        .record("http://review.test", 42);

    // Reload config A -> B and reload providers (unchanged file -> reused ProvDirect entry).
    tun.reload_config(cfg_b.clone()).await.unwrap();
    pm.reload_providers(&cfg_b).await;
    let snap_b = tun.routing_snapshot();
    assert_eq!(snap_b.generation, 2);

    let mut route_meta_b = Metadata::from_target(
        Network::Tcp,
        "ReviewNamedDirect",
        None,
        TargetAddr::Domain("review.test".into(), tcp_port),
    );
    let decision_b = tun.resolve_route_decision(&snap_b, &mut route_meta_b).await;
    assert_eq!(decision_b.generation, 2);
    assert_eq!(decision_b.handler.name(), "Named");
    assert!(route_meta_b.dst_ip.is_none());

    let prov_b = snap_b
        .get_proxy("ProvDirect")
        .expect("ProvDirect must exist in snapshot B");
    assert_eq!(prov_b.name(), "ProvDirect");
    assert_eq!(
        prov_b.last_delay("http://review.test"),
        Some(42),
        "rebound ProvDirect must share DelayHistory across snapshots"
    );
    prov_b
        .delay_history()
        .unwrap()
        .record("http://review.test", 77);
    assert_eq!(
        prov_a.last_delay("http://review.test"),
        Some(77),
        "DelayHistory mutations on B's rebound ProvDirect must reflect on A's bound handle"
    );

    async fn read_tcp_tag(handler: &Arc<dyn OutboundHandler>, port: u16) -> String {
        let meta = Metadata::from_target(
            Network::Tcp,
            "ReviewTcp",
            None,
            TargetAddr::Domain("review.test".into(), port),
        );
        assert!(meta.dst_ip.is_none());
        let mut dialed = handler.dial_tcp(&meta).await.unwrap();
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), dialed.stream.read_to_end(&mut out))
            .await
            .expect("TCP read timed out")
            .unwrap();
        String::from_utf8(out).unwrap()
    }

    async fn read_udp_tag(handler: &Arc<dyn OutboundHandler>, port: u16) -> String {
        let meta = Metadata::from_target(
            Network::Udp,
            "ReviewUdp",
            None,
            TargetAddr::Domain("review.test".into(), port),
        );
        assert!(meta.dst_ip.is_none());
        let dialed = handler.dial_udp(&meta).await.unwrap();
        let target = TargetAddr::Domain("review.test".into(), port);
        dialed.conn.send_to(b"ping", &target).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), dialed.conn.recv_from(&mut buf))
            .await
            .expect("UDP recv timed out")
            .unwrap();
        String::from_utf8(buf[..n].to_vec()).unwrap()
    }

    // 1. Exact MATCH,Named decision handles (A hits "A", B hits "B")
    assert_eq!(read_tcp_tag(&decision_a.handler, tcp_port).await, "A");
    assert_eq!(read_tcp_tag(&decision_b.handler, tcp_port).await, "B");
    assert_eq!(read_udp_tag(&decision_a.handler, udp_port).await, "UDP-A");
    assert_eq!(read_udp_tag(&decision_b.handler, udp_port).await, "UDP-B");

    // 2. DIRECT, Named, Selector->Named, dynamic ProvDirect, and Selector->use:[prov] on TCP & UDP
    for proxy_name in ["DIRECT", "Named", "SelNamed", "ProvDirect", "SelProv"] {
        let ha = snap_a
            .get_proxy(proxy_name)
            .unwrap_or_else(|| panic!("missing '{proxy_name}' in snap_a"));
        let hb = snap_b
            .get_proxy(proxy_name)
            .unwrap_or_else(|| panic!("missing '{proxy_name}' in snap_b"));
        assert_eq!(ha.name(), proxy_name);
        assert_eq!(hb.name(), proxy_name);

        assert_eq!(
            read_tcp_tag(&ha, tcp_port).await,
            "A",
            "held snap_a '{proxy_name}' TCP must use A's DNS view"
        );
        assert_eq!(
            read_tcp_tag(&hb, tcp_port).await,
            "B",
            "live snap_b '{proxy_name}' TCP must use B's DNS view"
        );
        assert_eq!(
            read_udp_tag(&ha, udp_port).await,
            "UDP-A",
            "held snap_a '{proxy_name}' UDP must use A's DNS view"
        );
        assert_eq!(
            read_udp_tag(&hb, udp_port).await,
            "UDP-B",
            "live snap_b '{proxy_name}' UDP must use B's DNS view"
        );
    }

    bg_sd.cancel();
}

#[tokio::test]
async fn regression_v0190_delta_fakeip_range_mode_transitions_and_retry_cap() {
    use fletch::tunnel::ProxyHandshake;
    use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::{rdata::A, RData, Record, RecordType};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let bg_sd = CancellationToken::new();

    // ---- Part 1: Exact review_fake_range_switch reproducer (redir-host -> overlapping fake-ip) ----
    {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_a = parse_and_validate_yaml(concat!(
            "mixed-port: 0\n",
            "mode: rule\n",
            "log-level: silent\n",
            "dns:\n",
            "  enable: true\n",
            "  ipv6: false\n",
            "  enhanced-mode: redir-host\n",
            "  nameserver: [127.0.0.1:1]\n",
            "rules:\n",
            "  - IP-CIDR,192.0.2.1/32,REJECT\n",
            "  - MATCH,DIRECT\n",
        ))
        .unwrap();
        let cfg_b = parse_and_validate_yaml(concat!(
            "mixed-port: 0\n",
            "mode: rule\n",
            "log-level: silent\n",
            "dns:\n",
            "  enable: true\n",
            "  ipv6: false\n",
            "  enhanced-mode: fake-ip\n",
            "  fake-ip-range: 192.0.2.1/24\n",
            "  nameserver: [127.0.0.1:1]\n",
            "rules:\n",
            "  - IP-CIDR,203.0.113.2/32,REJECT\n",
            "  - MATCH,DIRECT\n",
        ))
        .unwrap();

        let tun = Tunnel::from_config(cfg_a, tmp.path()).unwrap();
        let snap_a = tun.routing_snapshot();
        tun.reload_config(cfg_b).await.unwrap();
        let snap_b = tun.routing_snapshot();
        assert!(tun
            .dns
            .fakeip
            .is_fake_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));

        let ip_meta = |ip: Ipv4Addr| {
            Metadata::from_target(
                Network::Tcp,
                "FakeRangeSwitch",
                None,
                TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), 443)),
            )
        };

        let mut m_fast = ip_meta(Ipv4Addr::new(192, 0, 2, 1));
        let d_fast = tun
            .try_resolve_route_decision_fast(&snap_a, &mut m_fast)
            .expect("held redir-host snap_a fast path must match IP-CIDR");
        assert_eq!(d_fast.generation, 1);
        assert_eq!(d_fast.handler.name(), "REJECT");
        assert_eq!(m_fast.dst_ip, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));

        let mut m_full = ip_meta(Ipv4Addr::new(192, 0, 2, 1));
        let d_full = tun.resolve_route_decision(&snap_a, &mut m_full).await;
        assert_eq!(d_full.generation, 1);
        assert_eq!(d_full.handler.name(), "REJECT");
        assert_eq!(m_full.dst_ip, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));

        // Under B, 192.0.2.1 is an unmapped Fake-IP (does not match IP-CIDR) while 203.0.113.2 matches REJECT.
        let mut mb_real = ip_meta(Ipv4Addr::new(203, 0, 113, 2));
        let db_real = tun
            .try_resolve_route_decision_fast(&snap_b, &mut mb_real)
            .expect("snap_b must match real IP-CIDR");
        assert_eq!(db_real.generation, 2);
        assert_eq!(db_real.handler.name(), "REJECT");
    }

    // ---- Part 2: Disabling Fake-IP (A: fake-ip 198.18.0.1/16 -> B: redir-host) ----
    {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_a = parse_and_validate_yaml(concat!(
            "mixed-port: 0\n",
            "mode: rule\n",
            "log-level: silent\n",
            "dns:\n",
            "  enable: true\n",
            "  ipv6: false\n",
            "  enhanced-mode: fake-ip\n",
            "  fake-ip-range: 198.18.0.1/16\n",
            "  nameserver: [127.0.0.1:1]\n",
            "rules:\n",
            "  - DOMAIN,review.test,REJECT\n",
            "  - MATCH,DIRECT\n",
        ))
        .unwrap();
        let cfg_b = parse_and_validate_yaml(concat!(
            "mixed-port: 0\n",
            "mode: rule\n",
            "log-level: silent\n",
            "dns:\n",
            "  enable: true\n",
            "  ipv6: false\n",
            "  enhanced-mode: redir-host\n",
            "  nameserver: [127.0.0.1:1]\n",
            "rules:\n",
            "  - MATCH,DIRECT\n",
        ))
        .unwrap();

        let tun = Tunnel::from_config(cfg_a, tmp.path()).unwrap();
        let fake_v4 = tun.dns.fakeip.allocate_v4("review.test");
        let snap_a = tun.routing_snapshot();

        tun.reload_config(cfg_b).await.unwrap();
        assert!(!tun.dns.fakeip.is_enabled());

        let mk = || {
            Metadata::from_target(
                Network::Tcp,
                "DisableFakeIp",
                None,
                TargetAddr::Ip(SocketAddr::new(IpAddr::V4(fake_v4), 443)),
            )
        };

        let mut m_fast = mk();
        let d_fast = tun
            .try_resolve_route_decision_fast(&snap_a, &mut m_fast)
            .expect("held fake-ip snap_a fast path must still reverse fake_v4");
        assert_eq!(d_fast.handler.name(), "REJECT");
        assert_eq!(m_fast.dst_host, "review.test");
        assert!(m_fast.is_fake_ip);

        let mut m_full = mk();
        let d_full = tun.resolve_route_decision(&snap_a, &mut m_full).await;
        assert_eq!(d_full.handler.name(), "REJECT");
        assert_eq!(m_full.dst_host, "review.test");
        assert!(m_full.is_fake_ip);

        let mut m_udp = Metadata::from_target(
            Network::Udp,
            "DisableFakeIpUdp",
            None,
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(fake_v4), 443)),
        );
        tun.prepare_udp_meta_with_snap(&snap_a, &mut m_udp, None)
            .unwrap();
        assert_eq!(m_udp.dst_host, "review.test");
        assert!(m_udp.is_fake_ip);
    }

    // ---- Part 3a: IPv4 + IPv6 Fake-IP range switches & flush() in B without breaking held A ----
    {
        let tmp = tempfile::tempdir().unwrap();
        let make_fake_cfg = |v4: &str, v6: &str, dom4: &str, dom6: &str| {
            parse_and_validate_yaml(&format!(
                concat!(
                    "mixed-port: 0\n",
                    "mode: rule\n",
                    "log-level: silent\n",
                    "ipv6: true\n",
                    "dns:\n",
                    "  enable: true\n",
                    "  ipv6: true\n",
                    "  enhanced-mode: fake-ip\n",
                    "  fake-ip-range: {v4}\n",
                    "  fake-ip-range6: {v6}\n",
                    "  nameserver: [127.0.0.1:1]\n",
                    "rules:\n",
                    "  - DOMAIN,{dom4},REJECT\n",
                    "  - DOMAIN,{dom6},REJECT\n",
                    "  - MATCH,DIRECT\n",
                ),
                v4 = v4,
                v6 = v6,
                dom4 = dom4,
                dom6 = dom6
            ))
            .unwrap()
        };

        let tun = Tunnel::from_config(
            make_fake_cfg(
                "198.18.0.1/16",
                "fc00::/18",
                "v4a.switch.test",
                "v6a.switch.test",
            ),
            tmp.path(),
        )
        .unwrap();
        let fake_v4_a = tun.dns.fakeip.allocate_v4("v4a.switch.test");
        let fake_v6_a = tun
            .dns
            .fakeip
            .allocate_v6("v6a.switch.test")
            .expect("v6 fake-ip must allocate under fc00::/18");
        let snap_a = tun.routing_snapshot();

        // Reload to new IPv4 + IPv6 ranges (198.19.0.1/16 & fd00::/18).
        tun.reload_config(make_fake_cfg(
            "198.19.0.1/16",
            "fd00::/18",
            "v4b.switch.test",
            "v6b.switch.test",
        ))
        .await
        .unwrap();
        let fake_v4_b = tun.dns.fakeip.allocate_v4("v4b.switch.test");
        let fake_v6_b = tun
            .dns
            .fakeip
            .allocate_v6("v6b.switch.test")
            .expect("v6 fake-ip must allocate under fd00::/18");
        let snap_b = tun.routing_snapshot();

        // Flush live B's fake-ip pool; held A must remain completely untouched.
        tun.dns.fakeip.flush();
        assert!(tun.dns.fakeip.lookup(IpAddr::V4(fake_v4_b)).is_none());
        assert!(tun.dns.fakeip.lookup(IpAddr::V6(fake_v6_b)).is_none());

        for (ip, expected_host) in [
            (IpAddr::V4(fake_v4_a), "v4a.switch.test"),
            (IpAddr::V6(fake_v6_a), "v6a.switch.test"),
        ] {
            let mut mf = Metadata::from_target(
                Network::Tcp,
                "SwitchFast",
                None,
                TargetAddr::Ip(SocketAddr::new(ip, 443)),
            );
            let df = tun
                .try_resolve_route_decision_fast(&snap_a, &mut mf)
                .expect("held snap_a must still resolve after range switch + flush");
            assert_eq!(df.handler.name(), "REJECT");
            assert_eq!(mf.dst_host, expected_host);
            assert!(mf.is_fake_ip);

            let mut m = Metadata::from_target(
                Network::Tcp,
                "SwitchFull",
                None,
                TargetAddr::Ip(SocketAddr::new(ip, 443)),
            );
            let d = tun.resolve_route_decision(&snap_a, &mut m).await;
            assert_eq!(d.handler.name(), "REJECT");
            assert_eq!(m.dst_host, expected_host);
            assert!(m.is_fake_ip);
        }

        // Re-allocate in B after flush and verify live snap_b still sees post-flush mappings,
        // and stays isolated after switching back to 198.18.0.1/16 + fc00::/18.
        let fake_v4_b2 = tun.dns.fakeip.allocate_v4("v4b.switch.test");
        let fake_v6_b2 = tun.dns.fakeip.allocate_v6("v6b.switch.test").unwrap();
        tun.reload_config(make_fake_cfg(
            "198.18.0.1/16",
            "fc00::/18",
            "v4a.switch.test",
            "v6a.switch.test",
        ))
        .await
        .unwrap();
        for (ip, expected_host) in [
            (IpAddr::V4(fake_v4_b2), "v4b.switch.test"),
            (IpAddr::V6(fake_v6_b2), "v6b.switch.test"),
        ] {
            let mut mf = Metadata::from_target(
                Network::Tcp,
                "SwitchBackFast",
                None,
                TargetAddr::Ip(SocketAddr::new(ip, 443)),
            );
            let df = tun
                .try_resolve_route_decision_fast(&snap_b, &mut mf)
                .expect("held snap_b must still resolve after switching back");
            assert_eq!(df.handler.name(), "REJECT");
            assert_eq!(mf.dst_host, expected_host);
            assert!(mf.is_fake_ip);
        }
    }

    // ---- Part 3b: DirectOutbound (DIRECT & Named) dialing A's redir-host IP overlapped by B's Fake-IP range ----
    {
        let tcp_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_srv.local_addr().unwrap().port();
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_srv.local_addr().unwrap().port();

        {
            let sd = bg_sd.clone();
            tokio::spawn(async move {
                loop {
                    let (mut s, _) = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = tcp_srv.accept() => match r { Ok(v) => v, Err(_) => break }
                    };
                    tokio::spawn(async move {
                        let _ = s.write_all(b"OVERLAP-OK").await;
                        let _ = s.shutdown().await;
                    });
                }
            });
        }
        {
            let sd = bg_sd.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 128];
                loop {
                    let (_, peer) = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = udp_srv.recv_from(&mut buf) => match r { Ok(v) => v, Err(_) => break }
                    };
                    let _ = udp_srv.send_to(b"UDP-OVERLAP-OK", peer).await;
                }
            });
        }

        let tmp = tempfile::tempdir().unwrap();
        let cfg_a = parse_and_validate_yaml(concat!(
            "mixed-port: 0\n",
            "mode: rule\n",
            "log-level: silent\n",
            "dns:\n",
            "  enable: true\n",
            "  use-hosts: true\n",
            "  ipv6: false\n",
            "  enhanced-mode: redir-host\n",
            "  nameserver: [127.0.0.1:1]\n",
            "hosts:\n",
            "  overlap.test: 127.0.0.1\n",
            "proxies:\n",
            "  - name: Named\n",
            "    type: direct\n",
            "rules:\n",
            "  - MATCH,DIRECT\n",
        ))
        .unwrap();
        let cfg_b = parse_and_validate_yaml(concat!(
            "mixed-port: 0\n",
            "mode: rule\n",
            "log-level: silent\n",
            "dns:\n",
            "  enable: true\n",
            "  use-hosts: true\n",
            "  ipv6: false\n",
            "  enhanced-mode: fake-ip\n",
            "  fake-ip-range: 127.0.0.1/24\n",
            "  nameserver: [127.0.0.1:1]\n",
            "hosts:\n",
            "  overlap.test: 127.0.0.1\n",
            "proxies:\n",
            "  - name: Named\n",
            "    type: direct\n",
            "rules:\n",
            "  - MATCH,DIRECT\n",
        ))
        .unwrap();

        let tun = Tunnel::from_config(cfg_a, tmp.path()).unwrap();
        let snap_a = tun.routing_snapshot();
        tun.reload_config(cfg_b).await.unwrap();
        let snap_b = tun.routing_snapshot();
        assert!(tun.dns.fakeip.is_fake_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));

        for name in ["DIRECT", "Named"] {
            let ha = snap_a.get_proxy(name).unwrap();
            let hb = snap_b.get_proxy(name).unwrap();

            // B rejects 127.0.0.1 as unroutable/fake on both TCP and UDP.
            let mb_tcp = Metadata::from_target(
                Network::Tcp,
                "OverlapB",
                None,
                TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), tcp_port)),
            );
            assert!(
                hb.dial_tcp(&mb_tcp).await.is_err(),
                "snap_b '{name}' TCP must treat 127.0.0.1 as Fake-IP/unroutable"
            );
            let mb_udp = Metadata::from_target(
                Network::Udp,
                "OverlapBUdp",
                None,
                TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_port)),
            );
            let rb_udp = hb.dial_udp(&mb_udp).await.unwrap();
            assert!(
                rb_udp
                    .conn
                    .send_to(
                        b"x",
                        &TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_port)),
                    )
                    .await
                    .is_err(),
                "snap_b '{name}' UDP must treat 127.0.0.1 as Fake-IP/unroutable"
            );

            // Held A still dials 127.0.0.1 cleanly via both literal IP and hosts domain on TCP & UDP.
            for tgt in [
                TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), tcp_port)),
                TargetAddr::Domain("overlap.test".into(), tcp_port),
            ] {
                let ma_tcp = Metadata::from_target(Network::Tcp, "OverlapA", None, tgt);
                let mut d = ha.dial_tcp(&ma_tcp).await.unwrap();
                let mut out = Vec::new();
                d.stream.read_to_end(&mut out).await.unwrap();
                assert_eq!(&out, b"OVERLAP-OK");
            }
            for tgt in [
                TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_port)),
                TargetAddr::Domain("overlap.test".into(), udp_port),
            ] {
                let ma_udp = Metadata::from_target(Network::Udp, "OverlapAUdp", None, tgt.clone());
                let d = ha.dial_udp(&ma_udp).await.unwrap();
                d.conn.send_to(b"ping", &tgt).await.unwrap();
                let mut buf = [0u8; 64];
                let (n, _) =
                    tokio::time::timeout(Duration::from_secs(3), d.conn.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(&buf[..n], b"UDP-OVERLAP-OK");
            }
        }
    }

    // ---- Part 4: Tunnel 8-retry exhaustion error (0 stale dials across TCP, Proxy TCP, and UDP) ----
    {
        let trap_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trap_tcp_port = trap_tcp.local_addr().unwrap().port();
        let tcp_dials = Arc::new(AtomicUsize::new(0));
        {
            let sd = bg_sd.clone();
            let dials = tcp_dials.clone();
            tokio::spawn(async move {
                loop {
                    let r = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = trap_tcp.accept() => r,
                    };
                    if r.is_ok() {
                        dials.fetch_add(1, Ordering::SeqCst);
                    } else {
                        break;
                    }
                }
            });
        }

        let trap_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let trap_udp_port = trap_udp.local_addr().unwrap().port();
        let udp_dials = Arc::new(AtomicUsize::new(0));
        {
            let sd = bg_sd.clone();
            let dials = udp_dials.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                loop {
                    let r = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = trap_udp.recv_from(&mut buf) => r,
                    };
                    if r.is_ok() {
                        dials.fetch_add(1, Ordering::SeqCst);
                    } else {
                        break;
                    }
                }
            });
        }

        let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_port = dns_sock.local_addr().unwrap().port();
        let make_retry_cfg = move || {
            parse_and_validate_yaml(&format!(
                concat!(
                    "mixed-port: 0\n",
                    "mode: rule\n",
                    "log-level: silent\n",
                    "dns:\n",
                    "  enable: true\n",
                    "  use-hosts: false\n",
                    "  ipv6: false\n",
                    "  enhanced-mode: redir-host\n",
                    "  nameserver: [127.0.0.1:{dns_port}]\n",
                    "rules:\n",
                    "  - IP-CIDR,203.0.113.1/32,REJECT\n",
                    "  - MATCH,DIRECT\n",
                ),
                dns_port = dns_port
            ))
            .unwrap()
        };

        let tmp = tempfile::tempdir().unwrap();
        let tun = Tunnel::from_config(make_retry_cfg(), tmp.path()).unwrap();
        let dns_queries = Arc::new(AtomicUsize::new(0));

        // On every DNS query, trigger a config reload BEFORE replying so config_generation always advances.
        {
            let sd = bg_sd.clone();
            let t = tun.clone();
            let qcnt = dns_queries.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let (n, peer) = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = dns_sock.recv_from(&mut buf) => match r { Ok(v) => v, Err(_) => break }
                    };
                    let Ok(req) = Message::from_vec(&buf[..n]) else {
                        continue;
                    };
                    qcnt.fetch_add(1, Ordering::SeqCst);
                    let _ = t.reload_config(make_retry_cfg()).await;
                    let mut resp = Message::new();
                    resp.set_id(req.id())
                        .set_message_type(MessageType::Response)
                        .set_op_code(OpCode::Query)
                        .set_recursion_desired(true)
                        .set_recursion_available(true)
                        .set_response_code(ResponseCode::NoError);
                    if let Some(q) = req.queries().first().cloned() {
                        resp.add_query(q.clone());
                        if q.query_type() == RecordType::A {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                0,
                                RData::A(A(Ipv4Addr::LOCALHOST)),
                            ));
                        }
                    }
                    if let Ok(wire) = resp.to_vec() {
                        let _ = dns_sock.send_to(&wire, peer).await;
                    }
                }
            });
        }

        // 4a. handle_tcp_stream_with_abort must abort with "did not stabilize" and 0 dials.
        let (c1, _peer1) = tokio::io::duplex(256);
        let tcp_meta = Metadata::from_target(
            Network::Tcp,
            "RetryCapTcp",
            None,
            TargetAddr::Domain("exhaust-tcp.retry.test".into(), trap_tcp_port),
        );
        let err_tcp = tun
            .handle_tcp_stream_with_abort(Box::new(c1), tcp_meta, None)
            .await
            .expect_err("TCP routing must fail after 8 concurrent reload retries");
        assert!(
            format!("{err_tcp:#}").contains("did not stabilize"),
            "unexpected TCP retry-cap error: {err_tcp:#}"
        );
        assert_eq!(dns_queries.swap(0, Ordering::SeqCst), 9);

        // 4b. handle_proxy_tcp_stream must send HTTP 502 error response, fail with "did not stabilize", and 0 dials.
        let (c2, mut peer2) = tokio::io::duplex(512);
        let proxy_meta = Metadata::from_target(
            Network::Tcp,
            "RetryCapProxy",
            None,
            TargetAddr::Domain("exhaust-proxy.retry.test".into(), trap_tcp_port),
        );
        let err_proxy = tun
            .handle_proxy_tcp_stream(
                Box::new(c2),
                Vec::new(),
                proxy_meta,
                ProxyHandshake::HttpConnect,
                None,
                &bg_sd,
            )
            .await
            .expect_err("proxy TCP routing must fail after 8 concurrent reload retries");
        assert!(
            format!("{err_proxy:#}").contains("did not stabilize"),
            "unexpected proxy TCP retry-cap error: {err_proxy:#}"
        );
        let mut resp_buf = [0u8; 256];
        let rn = peer2.read(&mut resp_buf).await.unwrap();
        assert!(
            std::str::from_utf8(&resp_buf[..rn])
                .unwrap_or("")
                .starts_with("HTTP/1.1 502"),
            "proxy TCP retry exhaustion must reply 502 before failing"
        );
        assert_eq!(dns_queries.swap(0, Ordering::SeqCst), 9);

        // 4c. dial_udp_for_meta must fail with "did not stabilize" and 0 dials.
        let mut udp_meta = Metadata::from_target(
            Network::Udp,
            "RetryCapUdp",
            None,
            TargetAddr::Domain("exhaust-udp.retry.test".into(), trap_udp_port),
        );
        let err_udp = tun
            .dial_udp_for_meta(&mut udp_meta, None)
            .await
            .err()
            .expect("UDP routing must fail after 8 concurrent reload retries");
        assert!(
            format!("{err_udp:#}").contains("did not stabilize"),
            "unexpected UDP retry-cap error: {err_udp:#}"
        );
        assert_eq!(dns_queries.swap(0, Ordering::SeqCst), 9);

        assert_eq!(
            tcp_dials.load(Ordering::SeqCst),
            0,
            "stale generation must never dial TCP trap listener"
        );
        assert_eq!(
            udp_dials.load(Ordering::SeqCst),
            0,
            "stale generation must never dial UDP trap socket"
        );
    }

    bg_sd.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_v0190_fakeip_same_subnet_reload_barrier_and_concurrent_stress() {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct BarrierRebinder {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        armed: AtomicBool,
    }
    #[async_trait::async_trait]
    impl fletch::tunnel::InboundRebinder for BarrierRebinder {
        async fn rebind(&self, _: bool, _: String, _: bool, _: Vec<u16>) -> anyhow::Result<()> {
            Ok(())
        }
        async fn sync_runtime_services(
            &self,
            _cfg: &fletch::config::RawConfig,
        ) -> anyhow::Result<()> {
            if self.armed.swap(false, Ordering::AcqRel) {
                self.entered.notify_one();
                let _ = tokio::time::timeout(Duration::from_secs(5), self.release.notified()).await;
            }
            Ok(())
        }
    }

    // ---- Part 1: Deterministic InboundRebinder Barrier on Same-Subnet Reload (IPv4 & IPv6) ----
    {
        let tmp = tempfile::tempdir().unwrap();
        let make_cfg = || {
            parse_and_validate_yaml(concat!(
                "mixed-port: 0\n",
                "mode: rule\n",
                "log-level: silent\n",
                "ipv6: true\n",
                "dns:\n",
                "  enable: true\n",
                "  ipv6: true\n",
                "  enhanced-mode: fake-ip\n",
                "  fake-ip-range: 198.18.0.1/16\n",
                "  fake-ip-range6: 'fd00::1/64'\n",
                "  nameserver: [127.0.0.1:1]\n",
                "rules:\n",
                "  - DOMAIN,pre4.test,REJECT\n",
                "  - DOMAIN,pre6.test,REJECT\n",
                "  - DOMAIN,bar4.test,REJECT\n",
                "  - DOMAIN,bar6.test,REJECT\n",
                "  - DOMAIN,post4.test,REJECT\n",
                "  - DOMAIN,post6.test,REJECT\n",
                "  - MATCH,DIRECT\n",
            ))
            .unwrap()
        };

        let tun = Tunnel::from_config(make_cfg(), tmp.path()).unwrap();
        let pool = tun.dns.fakeip.clone();
        let pre4 = pool.allocate_v4("pre4.test");
        let pre6 = pool
            .allocate_v6("pre6.test")
            .expect("IPv6 fake-ip must allocate under fd00::1/64");
        let snap_before = tun.routing_snapshot();

        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        tun.set_inbound_rebinder(Arc::new(BarrierRebinder {
            entered: entered.clone(),
            release: release.clone(),
            armed: AtomicBool::new(true),
        }));

        let reload_task = tokio::spawn({
            let t = tun.clone();
            async move { t.reload_config(make_cfg()).await }
        });

        tokio::time::timeout(Duration::from_secs(3), entered.notified())
            .await
            .expect("same-subnet reload InboundRebinder barrier must fire");

        // Allocate IPv4 & IPv6 strictly inside the post-build / pre-commit window.
        let bar4 = pool.allocate_v4("bar4.test");
        let bar6 = pool
            .allocate_v6("bar6.test")
            .expect("concurrent IPv6 fake-ip allocation during barrier must succeed");

        release.notify_one();
        reload_task.await.unwrap().unwrap();

        let snap_after = tun.routing_snapshot();
        assert_eq!(
            pool.allocate_v4("pre4.test"),
            pre4,
            "same-subnet reload must preserve existing IPv4 mapping"
        );
        assert_eq!(
            pool.allocate_v6("pre6.test"),
            Some(pre6),
            "same-subnet reload must preserve existing IPv6 mapping"
        );
        let post4 = pool.allocate_v4("post4.test");
        let post6 = pool
            .allocate_v6("post6.test")
            .expect("post-reload IPv6 fake-ip allocation must succeed");

        assert_ne!(bar4, pre4);
        assert_ne!(post4, bar4);
        assert_ne!(post4, pre4);
        assert_ne!(bar6, pre6);
        assert_ne!(post6, bar6);
        assert_ne!(post6, pre6);

        let expected: [(IpAddr, &str); 6] = [
            (IpAddr::V4(pre4), "pre4.test"),
            (IpAddr::V4(bar4), "bar4.test"),
            (IpAddr::V4(post4), "post4.test"),
            (IpAddr::V6(pre6), "pre6.test"),
            (IpAddr::V6(bar6), "bar6.test"),
            (IpAddr::V6(post6), "post6.test"),
        ];
        for (ip, dom) in expected {
            assert_eq!(
                pool.lookup(ip).as_deref(),
                Some(dom),
                "live pool lookup mismatch for {ip}"
            );
            for (lbl, snap) in [("snap_before", &snap_before), ("snap_after", &snap_after)] {
                let mut mf = Metadata::from_target(
                    Network::Tcp,
                    "SameSubnetBarrier",
                    None,
                    TargetAddr::Ip(SocketAddr::new(ip, 443)),
                );
                let df = tun
                    .try_resolve_route_decision_fast(snap, &mut mf)
                    .unwrap_or_else(|| panic!("{lbl} fast path must resolve {ip} -> {dom}"));
                assert_eq!(df.handler.name(), "REJECT");
                assert_eq!(mf.dst_host, dom);
                assert!(mf.is_fake_ip);
            }
        }
    }

    // ---- Part 2: Deterministic Retire-Handoff Barrier on CIDR Switch ----
    {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_a = parse_and_validate_yaml(concat!(
            "mixed-port: 0\n",
            "mode: rule\n",
            "log-level: silent\n",
            "ipv6: true\n",
            "dns:\n",
            "  enable: true\n",
            "  ipv6: true\n",
            "  enhanced-mode: fake-ip\n",
            "  fake-ip-range: 198.18.0.1/16\n",
            "  fake-ip-range6: 'fc00::1/64'\n",
            "  nameserver: [127.0.0.1:1]\n",
            "rules:\n",
            "  - DOMAIN,before.cidr.test,REJECT\n",
            "  - DOMAIN,during.cidr.test,REJECT\n",
            "  - MATCH,DIRECT\n",
        ))
        .unwrap();
        let cfg_b = parse_and_validate_yaml(concat!(
            "mixed-port: 0\n",
            "mode: rule\n",
            "log-level: silent\n",
            "ipv6: true\n",
            "dns:\n",
            "  enable: true\n",
            "  ipv6: true\n",
            "  enhanced-mode: fake-ip\n",
            "  fake-ip-range: 198.19.0.1/16\n",
            "  fake-ip-range6: 'fd00::1/64'\n",
            "  nameserver: [127.0.0.1:1]\n",
            "rules:\n",
            "  - DOMAIN,after.cidr.test,REJECT\n",
            "  - MATCH,DIRECT\n",
        ))
        .unwrap();

        let tun = Tunnel::from_config(cfg_a, tmp.path()).unwrap();
        let pool = tun.dns.fakeip.clone();
        let before4 = pool.allocate_v4("before.cidr.test");
        let before6 = pool.allocate_v6("before.cidr.test").unwrap();
        assert_eq!(&before4.octets()[..2], &[198, 18]);
        assert_eq!(before6.segments()[0], 0xfc00);
        let snap_before = tun.routing_snapshot();

        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        tun.set_inbound_rebinder(Arc::new(BarrierRebinder {
            entered: entered.clone(),
            release: release.clone(),
            armed: AtomicBool::new(true),
        }));

        let reload_task = tokio::spawn({
            let t = tun.clone();
            async move { t.reload_config(cfg_b).await }
        });

        tokio::time::timeout(Duration::from_secs(3), entered.notified())
            .await
            .expect("CIDR-switch InboundRebinder barrier must fire");

        let during4 = pool.allocate_v4("during.cidr.test");
        let during6 = pool.allocate_v6("during.cidr.test").unwrap();
        assert_eq!(&during4.octets()[..2], &[198, 18]);
        assert_eq!(during6.segments()[0], 0xfc00);

        let racer_stop = Arc::new(AtomicBool::new(false));
        let racer = std::thread::spawn({
            let p = pool.clone();
            let stop = racer_stop.clone();
            move || {
                let mut v4s = Vec::new();
                let mut v6s = Vec::new();
                for i in 0..2000usize {
                    let h4 = format!("race4-{i}.cidr.test");
                    v4s.push((p.allocate_v4(&h4), h4));
                    let h6 = format!("race6-{i}.cidr.test");
                    if let Some(ip6) = p.allocate_v6(&h6) {
                        v6s.push((ip6, h6));
                    }
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    std::thread::sleep(Duration::from_micros(50));
                }
                (v4s, v6s)
            }
        });

        std::thread::sleep(Duration::from_millis(2));
        release.notify_one();
        reload_task.await.unwrap().unwrap();
        std::thread::sleep(Duration::from_millis(2));
        racer_stop.store(true, Ordering::Release);
        let (race_v4s, race_v6s) = racer.join().unwrap();

        let snap_after = tun.routing_snapshot();
        assert!(
            pool.lookup(IpAddr::V4(before4)).is_none(),
            "live pool must retire old IPv4 CIDR mapping on switch"
        );
        assert!(
            pool.lookup(IpAddr::V6(before6)).is_none(),
            "live pool must retire old IPv6 CIDR mapping on switch"
        );
        let after4 = pool.allocate_v4("after.cidr.test");
        let after6 = pool.allocate_v6("after.cidr.test").unwrap();
        assert_eq!(
            &after4.octets()[..2],
            &[198, 19],
            "post-switch IPv4 must land in 198.19.0.0/16"
        );
        assert_eq!(
            after6.segments()[0],
            0xfd00,
            "post-switch IPv6 must land in fd00::/64"
        );
        assert_eq!(
            pool.lookup(IpAddr::V4(after4)).as_deref(),
            Some("after.cidr.test")
        );
        assert_eq!(
            pool.lookup(IpAddr::V6(after6)).as_deref(),
            Some("after.cidr.test")
        );

        // Held snap_before keeps 198.18.* and fc00::* isolated and resolvable.
        for (ip, dom) in [
            (IpAddr::V4(before4), "before.cidr.test"),
            (IpAddr::V4(during4), "during.cidr.test"),
            (IpAddr::V6(before6), "before.cidr.test"),
            (IpAddr::V6(during6), "during.cidr.test"),
        ] {
            let mut mf = Metadata::from_target(
                Network::Tcp,
                "CidrBefore",
                None,
                TargetAddr::Ip(SocketAddr::new(ip, 443)),
            );
            let df = tun
                .try_resolve_route_decision_fast(&snap_before, &mut mf)
                .expect("held snap_before must resolve pre-switch Fake-IP");
            assert_eq!(df.handler.name(), "REJECT");
            assert_eq!(mf.dst_host, dom);
            assert!(mf.is_fake_ip);
        }

        // Every concurrent allocation during the retire handoff resolves cleanly on its owning snapshot.
        for (ip4, dom) in race_v4s {
            let oct = ip4.octets();
            let snap = if oct[0] == 198 && oct[1] == 18 {
                &snap_before
            } else {
                assert_eq!(&oct[..2], &[198, 19]);
                assert_eq!(pool.lookup(IpAddr::V4(ip4)).as_deref(), Some(dom.as_str()));
                &snap_after
            };
            let mut m = Metadata::from_target(
                Network::Udp,
                "CidrRaceV4",
                None,
                TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip4), 443)),
            );
            tun.prepare_udp_meta_with_snap(snap, &mut m, None).unwrap();
            assert_eq!(m.dst_host, dom);
            assert!(m.is_fake_ip);
        }
        for (ip6, dom) in race_v6s {
            let s0 = ip6.segments()[0];
            let snap = if s0 == 0xfc00 {
                &snap_before
            } else {
                assert_eq!(s0, 0xfd00);
                assert_eq!(pool.lookup(IpAddr::V6(ip6)).as_deref(), Some(dom.as_str()));
                &snap_after
            };
            let mut m = Metadata::from_target(
                Network::Udp,
                "CidrRaceV6",
                None,
                TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip6), 443)),
            );
            tun.prepare_udp_meta_with_snap(snap, &mut m, None).unwrap();
            assert_eq!(m.dst_host, dom);
            assert!(m.is_fake_ip);
        }
    }

    // ---- Part 3: Exact review_reload Concurrent Stress Test (4,000 IPv6 prefill + 20 reloads) ----
    {
        let dir = tempfile::tempdir().unwrap();
        let cfg = || {
            parse_and_validate_yaml(concat!(
                "mixed-port: 0\n",
                "mode: rule\n",
                "log-level: silent\n",
                "ipv6: true\n",
                "dns:\n",
                "  enable: true\n",
                "  ipv6: true\n",
                "  enhanced-mode: fake-ip\n",
                "  fake-ip-range: 198.18.0.1/16\n",
                "  fake-ip-range6: 'fd00::1/64'\n",
                "rules:\n",
                "  - MATCH,REJECT\n",
            ))
            .unwrap()
        };

        let t = Tunnel::from_config(cfg(), dir.path()).unwrap();
        let p = t.dns.fakeip.clone();
        let mut prefilled = Vec::with_capacity(4000);
        for i in 0..4000usize {
            let h = format!("v{i}.test");
            let ip6 = p.allocate_v6(&h).unwrap();
            if i == 0 || i == 1999 || i == 3999 {
                prefilled.push((ip6, h));
            }
        }

        let stop = Arc::new(AtomicBool::new(false));
        let j_v4 = std::thread::spawn({
            let s = stop.clone();
            let pool = p.clone();
            move || {
                let mut a = Vec::new();
                for i in 0..2000usize {
                    let h = format!("x{i}.test");
                    let ip = pool.allocate_v4(&h);
                    a.push((ip, h));
                    if s.load(Ordering::Acquire) {
                        break;
                    }
                    std::thread::sleep(Duration::from_micros(100));
                }
                a
            }
        });
        let j_v6 = std::thread::spawn({
            let s = stop.clone();
            let pool = p.clone();
            move || {
                let mut a = Vec::new();
                for i in 0..2000usize {
                    let h = format!("w{i}.test");
                    let ip = pool.allocate_v6(&h).unwrap();
                    a.push((ip, h));
                    if s.load(Ordering::Acquire) {
                        break;
                    }
                    std::thread::sleep(Duration::from_micros(100));
                }
                a
            }
        });

        tokio::time::sleep(Duration::from_millis(5)).await;
        for _ in 0..20 {
            t.reload_config(cfg()).await.unwrap();
        }
        stop.store(true, Ordering::Release);
        let a_v4 = j_v4.join().unwrap();
        let a_v6 = j_v6.join().unwrap();
        assert!(!a_v4.is_empty(), "IPv4 stress thread must allocate entries");
        assert!(!a_v6.is_empty(), "IPv6 stress thread must allocate entries");

        let bad_v4: Vec<_> = a_v4
            .iter()
            .filter(|(ip, h)| p.lookup(IpAddr::V4(*ip)).as_ref() != Some(h))
            .collect();
        let bad_v6: Vec<_> = a_v6
            .iter()
            .filter(|(ip, h)| p.lookup(IpAddr::V6(*ip)).as_ref() != Some(h))
            .collect();
        assert!(
            bad_v4.is_empty(),
            "IPv4 same-subnet reload mismatches: total={} wrong={} first={:?}",
            a_v4.len(),
            bad_v4.len(),
            bad_v4
                .first()
                .map(|(ip, h)| (ip, h, p.lookup(IpAddr::V4(*ip))))
        );
        assert!(
            bad_v6.is_empty(),
            "IPv6 same-subnet reload mismatches: total={} wrong={} first={:?}",
            a_v6.len(),
            bad_v6.len(),
            bad_v6
                .first()
                .map(|(ip, h)| (ip, h, p.lookup(IpAddr::V6(*ip))))
        );
        for (ip6, dom) in prefilled {
            assert_eq!(p.lookup(IpAddr::V6(ip6)).as_deref(), Some(dom.as_str()));
        }
    }
}

#[tokio::test]
async fn regression_v0190_with_providers_snapshot_isolation_direct_and_groups() {
    use fletch::proxy::group::DynamicProviderLookup;
    use fletch::proxy::{DialedTcp, DialedUdp, OutboundHandler};
    use fletch::rules::RuleSetLookup;

    struct FixedTcpOutbound {
        name: String,
        addr: SocketAddr,
    }

    #[async_trait::async_trait]
    impl OutboundHandler for FixedTcpOutbound {
        fn name(&self) -> &str {
            &self.name
        }
        fn proto_type(&self) -> &str {
            "Fixed"
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(&self, _meta: &Metadata) -> anyhow::Result<DialedTcp> {
            let s = TcpStream::connect(self.addr).await?;
            Ok(DialedTcp::simple(Box::new(s), &self.name))
        }
        async fn dial_udp(&self, _meta: &Metadata) -> anyhow::Result<DialedUdp> {
            anyhow::bail!("UDP not supported on FixedTcpOutbound")
        }
    }

    struct MockProxyProvider {
        gen: u64,
        proxies: Vec<Arc<dyn OutboundHandler>>,
    }

    impl DynamicProviderLookup for MockProxyProvider {
        fn provider_proxies(&self, name: &str) -> Vec<Arc<dyn OutboundHandler>> {
            if name == "sub" {
                self.proxies.clone()
            } else {
                Vec::new()
            }
        }
        fn all_provider_proxies(&self) -> Vec<Arc<dyn OutboundHandler>> {
            self.proxies.clone()
        }
        fn generation(&self) -> u64 {
            self.gen
        }
    }

    struct MockRuleSet {
        domain: String,
    }

    impl RuleSetLookup for MockRuleSet {
        fn matches_rule_set(&self, name: &str, meta: &Metadata) -> bool {
            name == "subr" && meta.effective_host().eq_ignore_ascii_case(&self.domain)
        }
        fn needs_ip_resolution(&self, _name: &str) -> bool {
            false
        }
    }

    let bg_sd = CancellationToken::new();
    let srv_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = srv_a.local_addr().unwrap();
    let srv_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = srv_b.local_addr().unwrap();

    for (listener, tag) in [
        (srv_a, b"NODE-A" as &'static [u8]),
        (srv_b, b"NODE-B" as &'static [u8]),
    ] {
        let sd = bg_sd.clone();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = listener.accept() => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                tokio::spawn(async move {
                    let _ = s.write_all(tag).await;
                    let _ = s.shutdown().await;
                });
            }
        });
    }

    let tmp = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml(concat!(
        "mixed-port: 0\n",
        "mode: rule\n",
        "log-level: silent\n",
        "dns:\n",
        "  enable: true\n",
        "  ipv6: false\n",
        "  enhanced-mode: redir-host\n",
        "  nameserver: [127.0.0.1:1]\n",
        "proxy-providers:\n",
        "  sub:\n",
        "    type: file\n",
        "    path: sub.yaml\n",
        "proxy-groups:\n",
        "  - name: GroupSel\n",
        "    type: select\n",
        "    use: [sub]\n",
        "  - name: GroupSmart\n",
        "    type: smart\n",
        "    use: [sub]\n",
        "rules:\n",
        "  - RULE-SET,subr,GroupSel\n",
        "  - MATCH,REJECT\n",
    ))
    .unwrap();

    let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
    let pp_a: Arc<dyn DynamicProviderLookup> = Arc::new(MockProxyProvider {
        gen: 1,
        proxies: vec![Arc::new(FixedTcpOutbound {
            name: "SharedNode".into(),
            addr: addr_a,
        })],
    });
    let rp_a: Arc<dyn RuleSetLookup> = Arc::new(MockRuleSet {
        domain: "only-a.prov.test".into(),
    });
    tun.set_providers(pp_a, rp_a);
    let snap_a = tun.routing_snapshot();

    async fn dial_tag(handler: &Arc<dyn OutboundHandler>, host: &str) -> String {
        let meta = Metadata::from_target(
            Network::Tcp,
            "WithProvidersIso",
            None,
            TargetAddr::Domain(host.into(), 443),
        );
        let mut d = handler.dial_tcp(&meta).await.unwrap();
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), d.stream.read_to_end(&mut out))
            .await
            .expect("dial_tag read timed out")
            .unwrap();
        String::from_utf8(out).unwrap()
    }

    // Warm snap_a's PolicyGroup & SmartGroup before switching providers.
    assert_eq!(
        dial_tag(&snap_a.get_proxy("GroupSel").unwrap(), "only-a.prov.test").await,
        "NODE-A"
    );
    assert_eq!(
        dial_tag(&snap_a.get_proxy("GroupSmart").unwrap(), "only-a.prov.test").await,
        "NODE-A"
    );

    // Publish provider set B with the exact same proxy name ("SharedNode") -> NODE-B and rule-set -> only-b.
    let pp_b: Arc<dyn DynamicProviderLookup> = Arc::new(MockProxyProvider {
        gen: 2,
        proxies: vec![Arc::new(FixedTcpOutbound {
            name: "SharedNode".into(),
            addr: addr_b,
        })],
    });
    let rp_b: Arc<dyn RuleSetLookup> = Arc::new(MockRuleSet {
        domain: "only-b.prov.test".into(),
    });
    tun.set_providers(pp_b, rp_b);
    let snap_b = tun.routing_snapshot();
    assert_eq!(
        snap_a.generation, snap_b.generation,
        "with_providers must preserve snapshot generation while deep-forking"
    );

    // Held snap_a must remain 100% bound to NODE-A and only-a.prov.test across direct, GroupSel, GroupSmart, and RULE-SET.
    for proxy_name in ["SharedNode", "GroupSel", "GroupSmart"] {
        let ha = snap_a
            .get_proxy(proxy_name)
            .unwrap_or_else(|| panic!("missing '{proxy_name}' in held snap_a"));
        assert_eq!(
            dial_tag(&ha, "only-a.prov.test").await,
            "NODE-A",
            "held snap_a '{proxy_name}' must remain isolated on NODE-A"
        );
        let hb = snap_b
            .get_proxy(proxy_name)
            .unwrap_or_else(|| panic!("missing '{proxy_name}' in live snap_b"));
        assert_eq!(
            dial_tag(&hb, "only-b.prov.test").await,
            "NODE-B",
            "live snap_b '{proxy_name}' must resolve to NODE-B"
        );
    }

    // RULE-SET(subr) routing on held snap_a vs live snap_b (both fast and full paths).
    let mk_meta = |host: &str| {
        Metadata::from_target(
            Network::Tcp,
            "RuleSetIso",
            None,
            TargetAddr::Domain(host.into(), 443),
        )
    };

    let mut ma_ok_fast = mk_meta("only-a.prov.test");
    let da_ok_fast = tun
        .try_resolve_route_decision_fast(&snap_a, &mut ma_ok_fast)
        .expect("snap_a fast path must match only-a.prov.test");
    assert_eq!(da_ok_fast.handler.name(), "GroupSel");
    assert_eq!(
        dial_tag(&da_ok_fast.handler, "only-a.prov.test").await,
        "NODE-A"
    );

    let mut ma_ok_full = mk_meta("only-a.prov.test");
    let da_ok_full = tun.resolve_route_decision(&snap_a, &mut ma_ok_full).await;
    assert_eq!(da_ok_full.handler.name(), "GroupSel");
    assert_eq!(
        dial_tag(&da_ok_full.handler, "only-a.prov.test").await,
        "NODE-A"
    );

    let mut ma_rej_fast = mk_meta("only-b.prov.test");
    let da_rej_fast = tun
        .try_resolve_route_decision_fast(&snap_a, &mut ma_rej_fast)
        .expect("snap_a fast path must reject only-b.prov.test");
    assert_eq!(da_rej_fast.handler.name(), "REJECT");

    let mut ma_rej_full = mk_meta("only-b.prov.test");
    let da_rej_full = tun.resolve_route_decision(&snap_a, &mut ma_rej_full).await;
    assert_eq!(da_rej_full.handler.name(), "REJECT");

    let mut mb_ok_fast = mk_meta("only-b.prov.test");
    let db_ok_fast = tun
        .try_resolve_route_decision_fast(&snap_b, &mut mb_ok_fast)
        .expect("snap_b fast path must match only-b.prov.test");
    assert_eq!(db_ok_fast.handler.name(), "GroupSel");
    assert_eq!(
        dial_tag(&db_ok_fast.handler, "only-b.prov.test").await,
        "NODE-B"
    );

    let mut mb_ok_full = mk_meta("only-b.prov.test");
    let db_ok_full = tun.resolve_route_decision(&snap_b, &mut mb_ok_full).await;
    assert_eq!(db_ok_full.handler.name(), "GroupSel");
    assert_eq!(
        dial_tag(&db_ok_full.handler, "only-b.prov.test").await,
        "NODE-B"
    );

    let mut mb_rej_fast = mk_meta("only-a.prov.test");
    let db_rej_fast = tun
        .try_resolve_route_decision_fast(&snap_b, &mut mb_rej_fast)
        .expect("snap_b fast path must reject only-a.prov.test");
    assert_eq!(db_rej_fast.handler.name(), "REJECT");

    let mut mb_rej_full = mk_meta("only-a.prov.test");
    let db_rej_full = tun.resolve_route_decision(&snap_b, &mut mb_rej_full).await;
    assert_eq!(db_rej_full.handler.name(), "REJECT");

    bg_sd.cancel();
}

#[tokio::test]
async fn regression_v0190_proxy_registry_reclamation_across_reload_providers_and_inflight() {
    use fletch::config::RawConfig;
    use fletch::proxy::group::DynamicProviderLookup;
    use fletch::proxy::outbound::direct::DirectOutbound;
    use fletch::proxy::OutboundHandler;
    use fletch::rules::RuleSetLookup;

    // ---- Scenario 1: Exact old_registry minimal-config reproducer (+ gen=1 capture) ----
    {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = || {
            parse_and_validate_yaml(concat!(
                "mode: rule\n",
                "log-level: silent\n",
                "rules:\n",
                "  - MATCH,REJECT\n",
            ))
            .unwrap()
        };
        let tun = Tunnel::from_config(cfg(), tmp.path()).unwrap();
        let mut old = Vec::with_capacity(21);
        old.push(Arc::downgrade(&tun.routing_snapshot().proxies));
        for _ in 0..20 {
            tun.reload_config(cfg()).await.unwrap();
            old.push(Arc::downgrade(&tun.routing_snapshot().proxies));
        }
        tun.reload_config(cfg()).await.unwrap();

        let live_while_alive = old.iter().filter(|w| w.upgrade().is_some()).count();
        assert_eq!(
            live_while_alive,
            0,
            "all 21 replaced registries must drop while Tunnel is still alive (gen1 refs={})",
            old[0].strong_count()
        );
        assert_eq!(old[0].strong_count(), 0);

        drop(tun);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let live_after_drop = old.iter().filter(|w| w.upgrade().is_some()).count();
        assert_eq!(
            live_after_drop,
            0,
            "all 21 replaced registries must remain reclaimed after Tunnel drop (gen1 refs={})",
            old[0].strong_count()
        );
        assert_eq!(old[0].strong_count(), 0);
    }

    // ---- Scenario 2: Mutually cyclic & nested groups (G1 <-> G2, GLOBAL, mutual empty-fallback, Smart, UrlTest, Fallback) ----
    {
        let tmp = tempfile::tempdir().unwrap();
        let cyclic_yaml = concat!(
            "mixed-port: 0\n",
            "mode: rule\n",
            "log-level: silent\n",
            "proxy-groups:\n",
            "  - name: G1\n",
            "    type: select\n",
            "    proxies: [G2]\n",
            "    empty-fallback: G2\n",
            "  - name: G2\n",
            "    type: select\n",
            "    proxies: [G1]\n",
            "    empty-fallback: G1\n",
            "  - name: GSmart\n",
            "    type: smart\n",
            "    proxies: [G1, G2, DIRECT]\n",
            "  - name: GUrl\n",
            "    type: url-test\n",
            "    proxies: [G1, G2, DIRECT]\n",
            "  - name: GFb\n",
            "    type: fallback\n",
            "    proxies: [G1, G2, DIRECT]\n",
            "rules:\n",
            "  - MATCH,G1\n",
        );
        let mk_cfg = || -> RawConfig { serde_yaml::from_str(cyclic_yaml).unwrap() };
        let tun = Tunnel::from_config(mk_cfg(), tmp.path()).unwrap();
        let warm_groups = |t: &Tunnel| {
            for name in ["G1", "G2", "GSmart", "GUrl", "GFb", "GLOBAL"] {
                let h = t
                    .get_proxy(name)
                    .unwrap_or_else(|| panic!("group '{name}' must exist"));
                let ms = h.members().unwrap_or_default();
                assert!(!ms.is_empty(), "group '{name}' must resolve members");
                let _ = h.current_selected();
            }
        };

        warm_groups(&tun);
        let mut old = vec![Arc::downgrade(&tun.routing_snapshot().proxies)];
        for _ in 0..20 {
            tun.reload_config(mk_cfg()).await.unwrap();
            warm_groups(&tun);
            old.push(Arc::downgrade(&tun.routing_snapshot().proxies));
        }
        tun.reload_config(mk_cfg()).await.unwrap();
        warm_groups(&tun);

        let live = old.iter().filter(|w| w.upgrade().is_some()).count();
        assert_eq!(
            live,
            0,
            "mutually cyclic & nested group registries must drop immediately (first refs={})",
            old[0].strong_count()
        );
        drop(tun);
        assert_eq!(old.iter().filter(|w| w.upgrade().is_some()).count(), 0);
    }

    // ---- Scenario 3: Provider-only updates (set_providers 15x while warming PolicyGroup, SmartGroup, GLOBAL) ----
    {
        struct StepProxyProvider {
            gen: u64,
            proxies: Vec<Arc<dyn OutboundHandler>>,
        }
        impl DynamicProviderLookup for StepProxyProvider {
            fn provider_proxies(&self, name: &str) -> Vec<Arc<dyn OutboundHandler>> {
                if name == "sub" {
                    self.proxies.clone()
                } else {
                    Vec::new()
                }
            }
            fn all_provider_proxies(&self) -> Vec<Arc<dyn OutboundHandler>> {
                self.proxies.clone()
            }
            fn generation(&self) -> u64 {
                self.gen
            }
        }
        struct NoopRuleSet;
        impl RuleSetLookup for NoopRuleSet {
            fn matches_rule_set(&self, _name: &str, _meta: &Metadata) -> bool {
                false
            }
            fn needs_ip_resolution(&self, _name: &str) -> bool {
                false
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let cfg = parse_and_validate_yaml(concat!(
            "mixed-port: 0\n",
            "mode: rule\n",
            "log-level: silent\n",
            "proxy-providers:\n",
            "  sub:\n",
            "    type: file\n",
            "    path: sub.yaml\n",
            "proxy-groups:\n",
            "  - name: GroupSel\n",
            "    type: select\n",
            "    use: [sub]\n",
            "  - name: GroupSmart\n",
            "    type: smart\n",
            "    use: [sub]\n",
            "rules:\n",
            "  - MATCH,GroupSel\n",
        ))
        .unwrap();
        let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
        let mut old = vec![Arc::downgrade(&tun.routing_snapshot().proxies)];

        for step in 1..=15u64 {
            let pp: Arc<dyn DynamicProviderLookup> = Arc::new(StepProxyProvider {
                gen: step,
                proxies: vec![DirectOutbound::new(
                    &format!("DynNode{step}"),
                    tun.dns.clone(),
                    false,
                )],
            });
            let rp: Arc<dyn RuleSetLookup> = Arc::new(NoopRuleSet);
            tun.set_providers(pp, rp);
            for g in ["GroupSel", "GroupSmart", "GLOBAL"] {
                let h = tun.get_proxy(g).unwrap();
                let ms = h.members().unwrap_or_default();
                assert!(
                    ms.iter().any(|n| n == &format!("DynNode{step}")),
                    "group '{g}' must see DynNode{step}"
                );
                let _ = h.current_selected();
            }
            if step < 15 {
                old.push(Arc::downgrade(&tun.routing_snapshot().proxies));
            }
        }

        let live = old.iter().filter(|w| w.upgrade().is_some()).count();
        assert_eq!(
            live,
            0,
            "all 15 registries replaced by set_providers must drop immediately (first refs={})",
            old[0].strong_count()
        );
        let final_w = Arc::downgrade(&tun.routing_snapshot().proxies);
        assert!(final_w.upgrade().is_some());
        drop(tun);
        assert!(
            final_w.upgrade().is_none(),
            "final provider registry must drop immediately when Tunnel drops"
        );
    }

    // ---- Scenario 4: Held snapshot & in-flight group Handlers (resolve_route + LazyFbGroup) across 5 reloads (A -> B) ----
    {
        let bg_sd = CancellationToken::new();
        let (tcp_a, tcp_b, tcp_port) = {
            let mut bound = None;
            for _ in 0..32 {
                let la = TcpListener::bind((Ipv4Addr::new(127, 0, 0, 1), 0))
                    .await
                    .unwrap();
                let p = la.local_addr().unwrap().port();
                if let Ok(lb) = TcpListener::bind((Ipv4Addr::new(127, 0, 0, 2), p)).await {
                    bound = Some((la, lb, p));
                    break;
                }
            }
            bound.expect("must bind same-port loopback TCP pair on 127.0.0.1 and 127.0.0.2")
        };

        for (listener, tag) in [
            (tcp_a, b"ECHO-A" as &'static [u8]),
            (tcp_b, b"ECHO-B" as &'static [u8]),
        ] {
            let sd = bg_sd.clone();
            tokio::spawn(async move {
                loop {
                    let (mut s, _) = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = listener.accept() => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    tokio::spawn(async move {
                        let _ = s.write_all(tag).await;
                        let _ = s.shutdown().await;
                    });
                }
            });
        }

        let tmp = tempfile::tempdir().unwrap();
        let make_cfg = |host_ip: &str| {
            parse_and_validate_yaml(&format!(
                concat!(
                    "mixed-port: 0\n",
                    "mode: rule\n",
                    "log-level: silent\n",
                    "dns:\n",
                    "  enable: true\n",
                    "  use-hosts: true\n",
                    "  ipv6: false\n",
                    "  enhanced-mode: redir-host\n",
                    "  nameserver: [127.0.0.1:1]\n",
                    "hosts:\n",
                    "  inflight.test: {host_ip}\n",
                    "proxies:\n",
                    "  - name: NamedDir\n",
                    "    type: direct\n",
                    "proxy-providers:\n",
                    "  empty_sub:\n",
                    "    type: file\n",
                    "    path: empty_sub.yaml\n",
                    "proxy-groups:\n",
                    "  - name: InnerGrp\n",
                    "    type: select\n",
                    "    proxies: [NamedDir]\n",
                    "  - name: OuterGrp\n",
                    "    type: select\n",
                    "    proxies: [InnerGrp]\n",
                    "  - name: LazyFbGroup\n",
                    "    type: select\n",
                    "    use: [empty_sub]\n",
                    "    empty-fallback: InnerGrp\n",
                    "rules:\n",
                    "  - MATCH,OuterGrp\n",
                ),
                host_ip = host_ip
            ))
            .unwrap()
        };

        let tun = Tunnel::from_config(make_cfg("127.0.0.1"), tmp.path()).unwrap();
        let snap_1 = tun.routing_snapshot();
        let w_1 = Arc::downgrade(&snap_1.proxies);

        let mut m_inflight = Metadata::from_target(
            Network::Tcp,
            "InflightGroup",
            None,
            TargetAddr::Domain("inflight.test".into(), tcp_port),
        );
        let inflight_group = tun.resolve_route(&mut m_inflight).await.0;
        assert_eq!(inflight_group.name(), "OuterGrp");
        let inflight_lazy_fb = tun
            .get_proxy("LazyFbGroup")
            .expect("LazyFbGroup must exist in gen 1");
        assert_eq!(inflight_lazy_fb.name(), "LazyFbGroup");

        // Reload 5 times to backend B, tracking intermediate unheld generations (gens 2..=5).
        let mut intermediate = Vec::new();
        for step in 0..5usize {
            tun.reload_config(make_cfg("127.0.0.2")).await.unwrap();
            if step < 4 {
                intermediate.push(Arc::downgrade(&tun.routing_snapshot().proxies));
            }
        }
        assert_eq!(
            intermediate
                .iter()
                .filter(|w| w.upgrade().is_some())
                .count(),
            0,
            "intermediate unheld registries (gens 2..=5) must drop immediately"
        );

        // Dropping snap_1 must NOT reclaim gen 1 while in-flight group handlers are still held.
        drop(snap_1);
        assert!(
            w_1.upgrade().is_some(),
            "gen 1 registry must stay pinned while inflight_group & inflight_lazy_fb are alive"
        );

        async fn dial_echo(h: &Arc<dyn OutboundHandler>, port: u16) -> String {
            let meta = Metadata::from_target(
                Network::Tcp,
                "InflightDial",
                None,
                TargetAddr::Domain("inflight.test".into(), port),
            );
            let mut d = h.dial_tcp(&meta).await.unwrap();
            let mut out = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), d.stream.read_to_end(&mut out))
                .await
                .expect("dial_echo read timed out")
                .unwrap();
            String::from_utf8(out).unwrap()
        }

        // Both held gen-1 handlers still dial echo server A; fresh gen-6 handlers dial echo server B.
        assert_eq!(dial_echo(&inflight_group, tcp_port).await, "ECHO-A");
        assert_eq!(dial_echo(&inflight_lazy_fb, tcp_port).await, "ECHO-A");

        let mut m_fresh = Metadata::from_target(
            Network::Tcp,
            "FreshGroup",
            None,
            TargetAddr::Domain("inflight.test".into(), tcp_port),
        );
        let fresh_group = tun.resolve_route(&mut m_fresh).await.0;
        let fresh_lazy_fb = tun.get_proxy("LazyFbGroup").unwrap();
        assert_eq!(dial_echo(&fresh_group, tcp_port).await, "ECHO-B");
        assert_eq!(dial_echo(&fresh_lazy_fb, tcp_port).await, "ECHO-B");

        // Dropping both in-flight gen-1 handlers must immediately reclaim gen 1 while Tunnel is alive.
        drop(inflight_group);
        drop(inflight_lazy_fb);
        assert!(
            w_1.upgrade().is_none(),
            "gen 1 registry must reclaim immediately after all in-flight handlers drop (refs={})",
            w_1.strong_count()
        );
        assert_eq!(w_1.strong_count(), 0);

        bg_sd.cancel();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quality_v0190_scale_10k_reloads_10k_providers_100_egress_and_ab_consistency() {
    use common::process_memory_bytes;
    use fletch::config::RawConfig;
    use fletch::dns::bump_egress_generation;
    use fletch::hub::ProviderControllerHook;
    use fletch::provider::ProviderManager;
    use fletch::proxy::group::DynamicProviderLookup;
    use fletch::proxy::outbound::direct::DirectOutbound;
    use fletch::proxy::OutboundHandler;
    use fletch::routing::{RoutingSnapshot, TunnelMode};
    use fletch::rules::RuleSetLookup;
    use fletch::transport::tls::{build_rustls_client_config, TlsOptions};
    use hickory_proto::op::{Message, MessageType, OpCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record};
    use http::header::CONTENT_TYPE;
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use parking_lot::RwLock;
    use std::collections::{HashMap, HashSet};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    init_crypto_provider();

    async fn http_call(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> (u16, String) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let payload = body.unwrap_or("");
        let req = if body.is_some() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            )
        } else {
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        };
        s.write_all(req.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut raw))
            .await
            .expect("HTTP controller response timed out")
            .unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (code, body_part.to_string())
    }

    fn make_dns_a_resp(req_bytes: &[u8], ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
        let req = Message::from_vec(req_bytes).expect("valid dns query");
        let q = req.queries()[0].clone();
        let mut resp = Message::new();
        resp.set_id(req.id());
        resp.set_message_type(MessageType::Response);
        resp.set_op_code(OpCode::Query);
        resp.set_recursion_desired(true);
        resp.set_recursion_available(true);
        resp.add_query(q.clone());
        resp.add_answer(Record::from_rdata(q.name().clone(), ttl, RData::A(A(ip))));
        resp.to_vec().expect("encode dns response")
    }

    struct ToggleFailRebinder {
        fail: AtomicBool,
    }
    #[async_trait::async_trait]
    impl fletch::tunnel::InboundRebinder for ToggleFailRebinder {
        async fn rebind(&self, _: bool, _: String, _: bool, _: Vec<u16>) -> anyhow::Result<()> {
            if self.fail.load(Ordering::Acquire) {
                anyhow::bail!("forced inbound rebind failure");
            }
            Ok(())
        }
        async fn sync_runtime_services(&self, _: &RawConfig) -> anyhow::Result<()> {
            if self.fail.load(Ordering::Acquire) {
                anyhow::bail!("forced runtime services sync failure");
            }
            Ok(())
        }
    }

    // ---- (a) 10,000 Config Hot-Reloads + 10,000 Provider Updates + Rollback + RSS Telemetry ----
    {
        struct DynStep {
            gen: u64,
            proxies: Vec<Arc<dyn OutboundHandler>>,
        }
        impl DynamicProviderLookup for DynStep {
            fn provider_proxies(&self, name: &str) -> Vec<Arc<dyn OutboundHandler>> {
                if name == "sub" {
                    self.proxies.clone()
                } else {
                    Vec::new()
                }
            }
            fn all_provider_proxies(&self) -> Vec<Arc<dyn OutboundHandler>> {
                self.proxies.clone()
            }
            fn generation(&self) -> u64 {
                self.gen
            }
        }
        struct NoopRs;
        impl RuleSetLookup for NoopRs {
            fn matches_rule_set(&self, _: &str, _: &Metadata) -> bool {
                false
            }
            fn needs_ip_resolution(&self, _: &str) -> bool {
                false
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let base_cfg = parse_and_validate_yaml(concat!(
            "mixed-port: 0\n",
            "mode: rule\n",
            "log-level: silent\n",
            "dns:\n",
            "  enable: true\n",
            "  ipv6: false\n",
            "  enhanced-mode: redir-host\n",
            "  nameserver: [127.0.0.1:1]\n",
            "proxy-providers:\n",
            "  sub:\n",
            "    type: file\n",
            "    path: sub.yaml\n",
            "proxy-groups:\n",
            "  - name: GScale\n",
            "    type: select\n",
            "    use: [sub]\n",
            "    proxies: [DIRECT]\n",
            "rules:\n",
            "  - MATCH,GScale\n",
        ))
        .unwrap();

        let (ws_pre, priv_pre) = process_memory_bytes();
        let tun = Tunnel::from_config(base_cfg.clone(), tmp.path()).unwrap();
        let fail_rb = Arc::new(ToggleFailRebinder {
            fail: AtomicBool::new(false),
        });
        tun.set_inbound_rebinder(fail_rb.clone());

        let mut old_snaps = Vec::with_capacity(20_002);
        let mut old_regs = Vec::with_capacity(20_002);

        let t0 = Instant::now();
        for _ in 0..10_000usize {
            let cur = tun.routing_snapshot();
            old_snaps.push(Arc::downgrade(&cur));
            old_regs.push(Arc::downgrade(&cur.proxies));
            drop(cur);
            tun.reload_config(base_cfg.clone()).await.unwrap();
        }
        let reload_ms = t0.elapsed().as_millis();

        // Rollback preservation on invalid/failing reload.
        let gen_before_fail = tun.config_generation();
        let snap_before_fail = tun.routing_snapshot();
        fail_rb.fail.store(true, Ordering::Release);
        let err = tun.reload_config(base_cfg.clone()).await;
        assert!(err.is_err(), "failing sync_runtime_services must error");
        assert_eq!(
            tun.config_generation(),
            gen_before_fail,
            "failed reload must preserve generation"
        );
        assert!(
            Arc::ptr_eq(&snap_before_fail, &tun.routing_snapshot()),
            "failed reload must preserve live RoutingSnapshot Arc"
        );
        drop(snap_before_fail);
        fail_rb.fail.store(false, Ordering::Release);

        let t1 = Instant::now();
        let shared_rp: Arc<dyn RuleSetLookup> = Arc::new(NoopRs);
        let shared_ob = DirectOutbound::new("ScaleDyn", tun.dns.clone(), false);
        for step in 1..=10_000u64 {
            let cur = tun.routing_snapshot();
            old_snaps.push(Arc::downgrade(&cur));
            old_regs.push(Arc::downgrade(&cur.proxies));
            drop(cur);
            let pp: Arc<dyn DynamicProviderLookup> = Arc::new(DynStep {
                gen: step,
                proxies: vec![shared_ob.clone()],
            });
            tun.set_providers(pp, shared_rp.clone());
        }
        let prov_ms = t1.elapsed().as_millis();

        let retained_snaps = old_snaps.iter().filter(|w| w.upgrade().is_some()).count();
        let retained_regs = old_regs.iter().filter(|w| w.upgrade().is_some()).count();
        assert_eq!(
            retained_snaps, 0,
            "0 old RoutingSnapshots may remain alive after 10k reloads + 10k provider updates"
        );
        assert_eq!(
            retained_regs, 0,
            "0 old ProxyRegistries may remain alive after 10k reloads + 10k provider updates"
        );

        let (ws_post, priv_post) = process_memory_bytes();
        let final_snap_w = Arc::downgrade(&tun.routing_snapshot());
        let final_reg_w = Arc::downgrade(&tun.routing_snapshot().proxies);
        drop(tun);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(final_snap_w.upgrade().is_none());
        assert!(final_reg_w.upgrade().is_none());
        let (ws_drop, priv_drop) = process_memory_bytes();
        let delta_mb = ws_post.saturating_sub(ws_pre) as f64 / (1024.0 * 1024.0);
        eprintln!(
            "[scale] 10k reloads ({reload_ms}ms) + 10k provider updates ({prov_ms}ms): retained_snaps={retained_snaps} retained_regs={retained_regs} ws={:.1}/{:.1}/{:.1}MiB priv={:.1}/{:.1}/{:.1}MiB delta_ws={:.1}MiB",
            ws_pre as f64 / (1024.0 * 1024.0),
            ws_post as f64 / (1024.0 * 1024.0),
            ws_drop as f64 / (1024.0 * 1024.0),
            priv_pre as f64 / (1024.0 * 1024.0),
            priv_post as f64 / (1024.0 * 1024.0),
            priv_drop as f64 / (1024.0 * 1024.0),
            delta_mb
        );
        assert!(
            delta_mb < 64.0,
            "RSS grew by {delta_mb:.1} MiB across 20k reload/provider cycles (limit 64 MiB)"
        );
    }

    // ---- (b) 100 Egress Switches + DoH H2 Pool Eviction/Recovery + Q-04 Cross-Gen Isolation ----
    {
        let bg_sd = CancellationToken::new();
        let cert = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
        ])
        .unwrap();
        let mut srv_tls = fletch::ring_server_config_builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
                ),
            )
            .unwrap();
        srv_tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(srv_tls));
        let client_tls = build_rustls_client_config(&TlsOptions {
            sni: String::new(),
            alpn: vec!["h2".into(), "http/1.1".into()],
            skip_cert_verify: true,
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let doh_port = listener.local_addr().unwrap().port();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let accept_c = accept_count.clone();
        let sd_c = bg_sd.clone();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = tokio::select! {
                    _ = sd_c.cancelled() => break,
                    r = listener.accept() => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                accept_c.fetch_add(1, Ordering::SeqCst);
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acc.accept(tcp).await {
                        let io = TokioIo::new(tls);
                        let svc = hyper::service::service_fn(
                            |req: http::Request<hyper::body::Incoming>| async move {
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                let resp_wire =
                                    make_dns_a_resp(&body, Ipv4Addr::new(198, 51, 100, 77), 60);
                                Ok::<_, hyper::Error>(
                                    hyper::Response::builder()
                                        .status(200)
                                        .header(CONTENT_TYPE, "application/dns-message")
                                        .body(Full::new(bytes::Bytes::from(resp_wire)))
                                        .unwrap(),
                                )
                            },
                        );
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await;
                    }
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let geo = Arc::new(GeoDatabase::open(tmp.path()));
        let make_doh_cfg = |tag: &str| {
            parse_and_validate_yaml(&format!(
                concat!(
                    "mixed-port: 0\n",
                    "mode: rule\n",
                    "log-level: silent\n",
                    "dns:\n",
                    "  enable: true\n",
                    "  ipv6: false\n",
                    "  enhanced-mode: redir-host\n",
                    "  nameserver: ['https://127.0.0.1:{doh_port}/dns-query']\n",
                    "hosts:\n",
                    "  marker.{tag}.test: 127.0.0.1\n",
                    "rules:\n",
                    "  - IP-CIDR,198.51.100.0/24,DIRECT\n",
                    "  - MATCH,REJECT\n",
                ),
                doh_port = doh_port,
                tag = tag,
            ))
            .unwrap()
        };
        let cfg_a = make_doh_cfg("a");
        let cfg_b = make_doh_cfg("b");
        let dns = DnsResolver::new_with_doh_tls(
            &cfg_a.dns,
            &cfg_a.hosts,
            geo.clone(),
            false,
            Some(client_tls),
        );
        let local_ports = Arc::new(RwLock::new(HashSet::new()));
        let snap_a = RoutingSnapshot::from_config(
            1,
            &cfg_a,
            geo.clone(),
            dns.clone(),
            local_ports.clone(),
            None,
            None,
        );
        // Advance live resolver to gen B while snap_a stays pinned to gen A.
        dns.reload_from_config(&cfg_b.dns, &cfg_b.hosts, false);
        let snap_b = RoutingSnapshot::from_config(
            2,
            &cfg_b,
            geo.clone(),
            dns.clone(),
            local_ports.clone(),
            None,
            None,
        );

        async fn resolve_on(dns: &Arc<DnsResolver>, snap: &RoutingSnapshot, host: &str) {
            let mut m = Metadata::from_target(
                Network::Tcp,
                "DohQ04",
                None,
                TargetAddr::Domain(host.into(), 443),
            );
            let d = snap.resolve_route_decision(dns, &mut m).await;
            assert_eq!(d.handler.name(), "DIRECT");
            assert_eq!(m.dst_ip, Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))));
        }

        // Populate live gen B DoH pool (conn #1) and verify reuse.
        resolve_on(&dns, &snap_b, "b1.doh.test").await;
        resolve_on(&dns, &snap_b, "b2.doh.test").await;
        assert_eq!(
            accept_count.load(Ordering::SeqCst),
            1,
            "live gen B must reuse its single pooled DoH H2 connection"
        );

        // Q-04: held snap_a (gen A != live gen B) must bypass doh_pool read & write.
        resolve_on(&dns, &snap_a, "a1.doh.test").await;
        assert_eq!(
            accept_count.load(Ordering::SeqCst),
            2,
            "held old snap_a must NOT reuse live gen B's pooled DoH H2 connection"
        );
        resolve_on(&dns, &snap_b, "b3.doh.test").await;
        assert_eq!(
            accept_count.load(Ordering::SeqCst),
            2,
            "held old snap_a must NOT poison or evict live gen B's pooled DoH H2 connection"
        );

        // 100 egress switches: verify pool eviction & recovery.
        for i in 1..=100usize {
            bump_egress_generation();
            if matches!(i, 1 | 50 | 100) {
                let before = accept_count.load(Ordering::SeqCst);
                let ips1 = dns
                    .resolve(&format!("egress-{i}-a.doh.test"))
                    .await
                    .unwrap();
                assert_eq!(ips1, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);
                let mid = accept_count.load(Ordering::SeqCst);
                assert_eq!(
                    mid,
                    before + 1,
                    "egress switch #{i} must evict old DoH H2 pool and open a fresh connection"
                );
                let ips2 = dns
                    .resolve(&format!("egress-{i}-b.doh.test"))
                    .await
                    .unwrap();
                assert_eq!(ips2, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);
                assert_eq!(
                    accept_count.load(Ordering::SeqCst),
                    mid,
                    "post-switch #{i} follow-up query must reuse the newly established H2 connection"
                );
            }
        }
        bg_sd.cancel();
    }

    // ---- (c) Q-05 Singleflight 3-Consecutive-Leader-Cancel Resilience ----
    {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_addr = sock.local_addr().unwrap();
        let bg_sd = CancellationToken::new();
        let sd_c = bg_sd.clone();
        let sock_srv = sock.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let (n, peer) = tokio::select! {
                    _ = sd_c.cancelled() => break,
                    r = sock_srv.recv_from(&mut buf) => match r {
                        Ok(v) => v,
                        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                        Err(_) => break,
                    }
                };
                let req = buf[..n].to_vec();
                let resp = make_dns_a_resp(&req, Ipv4Addr::new(203, 0, 113, 55), 60);
                let s_tx = sock_srv.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    let _ = s_tx.send_to(&resp, peer).await;
                });
            }
        });
        let tmp = tempfile::tempdir().unwrap();
        let geo = Arc::new(GeoDatabase::open(tmp.path()));
        let cfg = fletch::config::DnsConfig {
            enable: true,
            nameserver: vec![format!("udp://{udp_addr}")],
            ..Default::default()
        };
        let dns = DnsResolver::new(&cfg, &HashMap::new(), geo, false);

        let leader1 = tokio::spawn({
            let d = dns.clone();
            async move { d.resolve("cancel-resilience.test").await }
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        let follower = tokio::spawn({
            let d = dns.clone();
            async move { d.resolve("cancel-resilience.test").await }
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        leader1.abort();
        // Spawn and abort two more transient leaders while follower retries coalescing.
        for _ in 0..2 {
            let l = tokio::spawn({
                let d = dns.clone();
                async move { d.resolve("cancel-resilience.test").await }
            });
            tokio::time::sleep(Duration::from_millis(15)).await;
            l.abort();
        }
        let ips = tokio::time::timeout(Duration::from_secs(3), follower)
            .await
            .expect("singleflight follower timed out")
            .unwrap()
            .expect("Q-05 follower must recover after consecutive leader cancellations");
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))]);
        bg_sd.cancel();
    }

    // ---- (d) A/B 3rd-Outcome Consistency Matrix + Q-01 / Q-02 / Q-03 / Q-06 ----
    {
        let bg_sd = CancellationToken::new();
        let (srv_a, srv_b, srv_trap, srv_port) = {
            let mut bound = None;
            for _ in 0..64 {
                let la = TcpListener::bind((Ipv4Addr::new(127, 0, 0, 1), 0))
                    .await
                    .unwrap();
                let p = la.local_addr().unwrap().port();
                if let (Ok(lb), Ok(lt)) = (
                    TcpListener::bind((Ipv4Addr::new(127, 0, 0, 2), p)).await,
                    TcpListener::bind((Ipv4Addr::new(127, 0, 0, 3), p)).await,
                ) {
                    bound = Some((la, lb, lt, p));
                    break;
                }
            }
            bound.expect("must bind 127.0.0.{1,2,3} on shared TCP port")
        };
        let trap_hits = Arc::new(AtomicUsize::new(0));
        for (listener, tag, counter) in [
            (srv_a, b"OUTCOME-A" as &'static [u8], None),
            (srv_b, b"OUTCOME-B" as &'static [u8], None),
            (srv_trap, b"TRAP" as &'static [u8], Some(trap_hits.clone())),
        ] {
            let sd = bg_sd.clone();
            tokio::spawn(async move {
                loop {
                    let (mut s, _) = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = listener.accept() => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    if let Some(ref c) = counter {
                        c.fetch_add(1, Ordering::SeqCst);
                    }
                    tokio::spawn(async move {
                        let _ = s.write_all(tag).await;
                        let _ = s.shutdown().await;
                    });
                }
            });
        }

        // Bounded 204 delay-probe server for Q-06.
        let delay_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let delay_port = delay_srv.local_addr().unwrap().port();
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        {
            let sd = bg_sd.clone();
            let cur_f = in_flight.clone();
            let max_f = max_in_flight.clone();
            tokio::spawn(async move {
                loop {
                    let (mut s, _) = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = delay_srv.accept() => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    let cf = cur_f.clone();
                    let mf = max_f.clone();
                    tokio::spawn(async move {
                        let now = cf.fetch_add(1, Ordering::AcqRel) + 1;
                        mf.fetch_max(now, Ordering::AcqRel);
                        let mut req_buf = [0u8; 512];
                        let _ = s.read(&mut req_buf).await;
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                            .await;
                        let _ = s.shutdown().await;
                        cf.fetch_sub(1, Ordering::AcqRel);
                    });
                }
            });
        }

        let tmp = tempfile::tempdir().unwrap();
        let sub_path = tmp.path().join("sub.yaml");
        let sub_b_path = tmp.path().join("sub_b.yaml");
        let rs_path = tmp.path().join("rs.yaml");
        std::fs::write(&sub_path, "proxies:\n  - name: ProvDir\n    type: direct\n").unwrap();
        std::fs::write(&sub_b_path, "proxies:\n  - name: ProvB\n    type: direct\n").unwrap();
        std::fs::write(&rs_path, "payload:\n  - only-a.rule.test\n").unwrap();

        let mut delay_proxies = String::new();
        let mut delay_names = Vec::new();
        for i in 0..32usize {
            delay_proxies.push_str(&format!("  - name: D{i}\n    type: direct\n"));
            delay_names.push(format!("D{i}"));
        }
        let delay_list = delay_names.join(", ");

        let yaml_a = format!(
            concat!(
                "mixed-port: 0\n",
                "allow-lan: false\n",
                "bind-address: 127.0.0.1\n",
                "mode: rule\n",
                "log-level: silent\n",
                "tun:\n",
                "  enable: false\n",
                "  stack: gvisor\n",
                "  mtu: 9000\n",
                "dns:\n",
                "  enable: true\n",
                "  use-hosts: true\n",
                "  ipv6: false\n",
                "  enhanced-mode: redir-host\n",
                "  nameserver: [127.0.0.1:1]\n",
                "hosts:\n",
                "  ab.test: 127.0.0.1\n",
                "  trap.test: 127.0.0.3\n",
                "proxies:\n",
                "  - name: NamedDir\n",
                "    type: direct\n",
                "{delay_proxies}",
                "proxy-providers:\n",
                "  sub:\n",
                "    type: file\n",
                "    path: sub.yaml\n",
                "rule-providers:\n",
                "  rs:\n",
                "    type: file\n",
                "    behavior: domain\n",
                "    path: rs.yaml\n",
                "proxy-groups:\n",
                "  - name: ProvGrp\n",
                "    type: select\n",
                "    use: [sub]\n",
                "  - name: DelayGroup\n",
                "    type: select\n",
                "    proxies: [{delay_list}]\n",
                "rules:\n",
                "  - DOMAIN,trap.test,REJECT\n",
                "  - RULE-SET,rs,ProvGrp\n",
                "  - MATCH,DIRECT\n",
            ),
            delay_proxies = delay_proxies,
            delay_list = delay_list,
        );
        let yaml_b = format!(
            concat!(
                "mixed-port: 0\n",
                "allow-lan: false\n",
                "bind-address: 127.0.0.1\n",
                "mode: rule\n",
                "log-level: silent\n",
                "tun:\n",
                "  enable: false\n",
                "  stack: gvisor\n",
                "  mtu: 9000\n",
                "dns:\n",
                "  enable: true\n",
                "  use-hosts: true\n",
                "  ipv6: false\n",
                "  enhanced-mode: redir-host\n",
                "  nameserver: [127.0.0.1:1]\n",
                "hosts:\n",
                "  ab.test: 127.0.0.2\n",
                "  trap.test: 127.0.0.3\n",
                "proxies:\n",
                "  - name: NamedDir\n",
                "    type: direct\n",
                "{delay_proxies}",
                "proxy-providers:\n",
                "  sub:\n",
                "    type: file\n",
                "    path: sub.yaml\n",
                "  sub_b:\n",
                "    type: file\n",
                "    path: sub_b.yaml\n",
                "rule-providers:\n",
                "  rs:\n",
                "    type: file\n",
                "    behavior: domain\n",
                "    path: rs.yaml\n",
                "proxy-groups:\n",
                "  - name: ProvGrp\n",
                "    type: select\n",
                "    use: [sub]\n",
                "  - name: GroupB\n",
                "    type: select\n",
                "    use: [sub_b]\n",
                "  - name: DelayGroup\n",
                "    type: select\n",
                "    proxies: [{delay_list}]\n",
                "rules:\n",
                "  - DOMAIN,trap.test,DIRECT\n",
                "  - RULE-SET,rs,ProvGrp\n",
                "  - MATCH,DIRECT\n",
            ),
            delay_proxies = delay_proxies,
            delay_list = delay_list,
        );

        let cfg_a = parse_and_validate_yaml(&yaml_a).unwrap();
        let tun = Tunnel::from_config(cfg_a.clone(), tmp.path()).unwrap();
        let pm = ProviderManager::new(&cfg_a, tmp.path(), tun.clone());
        pm.start(bg_sd.clone()).await;
        let fail_rb = Arc::new(ToggleFailRebinder {
            fail: AtomicBool::new(false),
        });
        tun.set_inbound_rebinder(fail_rb.clone());
        let api_addr = start_controller(
            "127.0.0.1:0",
            String::new(),
            None,
            tun.clone(),
            Some(pm.clone() as Arc<dyn ProviderControllerHook>),
            bg_sd.clone(),
        )
        .await
        .unwrap();

        let snap_a = tun.routing_snapshot();

        // Q-01: PUT /configs stages providers atomically alongside Config B.
        let put_body = serde_json::json!({ "payload": yaml_b }).to_string();
        let (st, resp) = http_call(api_addr, "PUT", "/configs", Some(&put_body)).await;
        assert_eq!(st, 204, "PUT /configs must succeed: {resp}");
        let snap_b = tun.routing_snapshot();
        assert_eq!(
            snap_b
                .get_proxy("GroupB")
                .and_then(|g| g.members())
                .unwrap_or_default(),
            vec!["ProvB".to_string()],
            "Q-01: GroupB must have ProvB immediately upon PUT /configs commit"
        );

        // Failed PUT /configs must NOT disturb ProviderManager or live snap_b.
        fail_rb.fail.store(true, Ordering::Release);
        let put_fail_body = serde_json::json!({ "payload": yaml_a }).to_string();
        let (st_fail, _) = http_call(api_addr, "PUT", "/configs", Some(&put_fail_body)).await;
        assert_eq!(st_fail, 500);
        assert!(Arc::ptr_eq(&snap_b, &tun.routing_snapshot()));
        assert_eq!(
            tun.routing_snapshot()
                .get_proxy("GroupB")
                .and_then(|g| g.members())
                .unwrap_or_default(),
            vec!["ProvB".to_string()],
            "failed PUT /configs must leave live providers intact"
        );
        fail_rb.fail.store(false, Ordering::Release);

        // A/B 3rd-outcome consistency across built-in DIRECT, NamedDir, and provider ProvDir/ProvGrp.
        async fn dial_read(h: &Arc<dyn OutboundHandler>, host: &str, port: u16) -> String {
            let m = Metadata::from_target(
                Network::Tcp,
                "AbMatrix",
                None,
                TargetAddr::Domain(host.into(), port),
            );
            let mut d = h.dial_tcp(&m).await.unwrap();
            let mut out = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), d.stream.read_to_end(&mut out))
                .await
                .unwrap()
                .unwrap();
            String::from_utf8(out).unwrap()
        }
        for name in ["DIRECT", "NamedDir", "ProvDir", "ProvGrp"] {
            assert_eq!(
                dial_read(&snap_a.get_proxy(name).unwrap(), "ab.test", srv_port).await,
                "OUTCOME-A",
                "held snap_a '{name}' must resolve ab.test to OUTCOME-A"
            );
            assert_eq!(
                dial_read(&snap_b.get_proxy(name).unwrap(), "ab.test", srv_port).await,
                "OUTCOME-B",
                "live snap_b '{name}' must resolve ab.test to OUTCOME-B"
            );
        }
        // Held snap_a must REJECT trap.test (0 unauthorized direct dials).
        let mut trap_meta = Metadata::from_target(
            Network::Tcp,
            "TrapCheck",
            None,
            TargetAddr::Domain("trap.test".into(), srv_port),
        );
        let trap_dec = tun.resolve_route_decision(&snap_a, &mut trap_meta).await;
        assert_eq!(trap_dec.handler.name(), "REJECT");
        assert_eq!(trap_hits.load(Ordering::SeqCst), 0);

        // Q-02: Refreshing reused providers in gen B must NOT mutate held snap_a.
        std::fs::write(
            &sub_path,
            "proxies:\n  - name: ProvDirV2\n    type: direct\n",
        )
        .unwrap();
        std::fs::write(&rs_path, "payload:\n  - only-b.rule.test\n").unwrap();
        assert_eq!(
            http_call(api_addr, "PUT", "/providers/proxies/sub", None)
                .await
                .0,
            204
        );
        assert_eq!(
            http_call(api_addr, "PUT", "/providers/rules/rs", None)
                .await
                .0,
            204
        );
        assert_eq!(
            snap_a
                .get_proxy("ProvGrp")
                .and_then(|g| g.members())
                .unwrap_or_default(),
            vec!["ProvDir".to_string()],
            "Q-02: held snap_a ProxyProviderEntry must stay immutable after gen B refresh"
        );
        assert_eq!(
            snap_b
                .get_proxy("ProvGrp")
                .and_then(|g| g.members())
                .unwrap_or_default(),
            vec!["ProvDirV2".to_string()],
            "Q-02: live snap_b must observe refreshed ProvDirV2"
        );
        let check_rs = |snap: &RoutingSnapshot, host: &str| {
            let mut m = Metadata::from_target(
                Network::Tcp,
                "Q02Rs",
                None,
                TargetAddr::Domain(host.into(), 443),
            );
            tun.try_resolve_route_decision_fast(snap, &mut m)
                .unwrap()
                .handler
                .name()
                .to_string()
        };
        assert_eq!(check_rs(&snap_a, "only-a.rule.test"), "ProvGrp");
        assert_eq!(check_rs(&snap_a, "only-b.rule.test"), "DIRECT");
        assert_eq!(check_rs(&snap_b, "only-b.rule.test"), "ProvGrp");
        assert_eq!(check_rs(&snap_b, "only-a.rule.test"), "DIRECT");

        // Q-03: Transactional PATCH /configs rollback on both TUN sync failure and rebind failure.
        fail_rb.fail.store(true, Ordering::Release);
        let patch_tun_fail = serde_json::json!({
            "mode": "global",
            "log-level": "debug",
            "allow-lan": true,
            "bind-address": "0.0.0.0",
            "tun": { "enable": true, "stack": "system", "mtu": 1500 }
        })
        .to_string();
        assert_eq!(
            http_call(api_addr, "PATCH", "/configs", Some(&patch_tun_fail))
                .await
                .0,
            500
        );
        assert_eq!(tun.get_mode(), TunnelMode::Rule);
        assert_eq!(tun.get_tun_mtu(), 9000);
        assert_eq!(tun.get_tun_stack(), "gvisor");
        assert!(!tun.config.read().allow_lan);
        assert_eq!(tun.config.read().bind_address, "127.0.0.1");
        assert_eq!(tun.config.read().log_level, "silent");

        let patch_rebind_fail = serde_json::json!({
            "mode": "direct",
            "log-level": "info",
            "allow-lan": true
        })
        .to_string();
        assert_eq!(
            http_call(api_addr, "PATCH", "/configs", Some(&patch_rebind_fail))
                .await
                .0,
            500
        );
        assert_eq!(tun.get_mode(), TunnelMode::Rule);
        assert!(!tun.config.read().allow_lan);
        assert_eq!(tun.config.read().log_level, "silent");
        fail_rb.fail.store(false, Ordering::Release);

        // Q-06: GET /group/{name}/delay caps concurrency at 16 across 32 members.
        let delay_path = format!(
            "/group/DelayGroup/delay?url=http://127.0.0.1:{delay_port}/generate_204&timeout=5000"
        );
        let (st_d, body_d) = http_call(api_addr, "GET", &delay_path, None).await;
        assert_eq!(st_d, 200, "GET group delay failed: {body_d}");
        let parsed: HashMap<String, u16> = serde_json::from_str(&body_d).unwrap();
        assert_eq!(parsed.len(), 32);
        let peak = max_in_flight.load(Ordering::Acquire);
        assert!(
            (1..=16).contains(&peak),
            "Q-06: group delay concurrency must be bounded to <= 16 (observed peak={peak})"
        );
        bg_sd.cancel();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_doh_pool_coalesces_concurrent_dials_and_handles_cancel_reload_h1() {
    use bytes::Bytes;
    use fletch::config::DnsConfig;
    use fletch::transport::tls::{build_rustls_client_config, TlsOptions};
    use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record, RecordType};
    use http_body_util::{BodyExt, Full};
    use hyper::header::CONTENT_TYPE;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::Notify;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();

    fn build_dns_resp(body: &[u8], ip: Ipv4Addr) -> Vec<u8> {
        let qmsg = Message::from_vec(body).unwrap();
        let mut resp = Message::new();
        resp.set_id(qmsg.id())
            .set_message_type(MessageType::Response)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true)
            .set_recursion_available(true)
            .set_response_code(ResponseCode::NoError);
        if let Some(q) = qmsg.queries().first().cloned() {
            resp.add_query(q.clone());
            if q.query_type() == RecordType::A {
                resp.add_answer(Record::from_rdata(q.name().clone(), 60, RData::A(A(ip))));
            }
        }
        resp.to_vec().unwrap()
    }

    // 1. Gated DoH H2 server for burst coalescing, leader cancellation, and reload isolation
    let (cert, key) = generate_self_signed_tls();
    let mut srv_tls = fletch::ring_server_config_builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    srv_tls.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(srv_tls));

    let client_tls = build_rustls_client_config(&TlsOptions {
        sni: String::new(),
        alpn: vec!["h2".into(), "http/1.1".into()],
        skip_cert_verify: true,
    });

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh_port = ln.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let hold_tls = Arc::new(AtomicBool::new(true));
    let tcp_arrived = Arc::new(Notify::new());
    let tls_release = Arc::new(Notify::new());
    {
        let (acc, accepted_c, hold_c, arrived_c, release_c, sd) = (
            acceptor,
            accepted.clone(),
            hold_tls.clone(),
            tcp_arrived.clone(),
            tls_release.clone(),
            bg_sd.clone(),
        );
        tokio::spawn(async move {
            loop {
                let (tcp, _) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = ln.accept() => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                accepted_c.fetch_add(1, Ordering::SeqCst);
                let (acc_t, hold_t, arrived_t, release_t) = (
                    acc.clone(),
                    hold_c.clone(),
                    arrived_c.clone(),
                    release_c.clone(),
                );
                tokio::spawn(async move {
                    if hold_t.load(Ordering::Acquire) {
                        let fut = release_t.notified();
                        tokio::pin!(fut);
                        fut.as_mut().enable();
                        arrived_t.notify_waiters();
                        if hold_t.load(Ordering::Acquire) {
                            fut.await;
                        }
                    }
                    let Ok(tls) = acc_t.accept(tcp).await else {
                        return;
                    };
                    let io = TokioIo::new(tls);
                    let svc = hyper::service::service_fn(
                        move |req: hyper::Request<hyper::body::Incoming>| async move {
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let wire = build_dns_resp(&body, Ipv4Addr::new(198, 51, 100, 91));
                            Ok::<_, hyper::Error>(
                                hyper::Response::builder()
                                    .status(200)
                                    .header(CONTENT_TYPE, "application/dns-message")
                                    .body(Full::new(Bytes::from(wire)))
                                    .unwrap(),
                            )
                        },
                    );
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });
    }

    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let cfg = DnsConfig {
        enable: true,
        ipv6: true,
        nameserver: vec![format!("https://127.0.0.1:{doh_port}/dns-query")],
        ..Default::default()
    };
    let resolver = DnsResolver::new_with_doh_tls(
        &cfg,
        &HashMap::new(),
        geo.clone(),
        false,
        Some(client_tls.clone()),
    );

    // 1a. Concurrent burst of 8 distinct domains with IPv6 enabled (16 A+AAAA queries) -> 1 handshake
    arm_notify!(tcp_arrived, burst_arrived);
    let mut handles = Vec::new();
    for i in 0..8 {
        let r = resolver.clone();
        handles.push(tokio::spawn(async move {
            r.resolve(&format!("burst-{i}.doh.coalesce.test")).await
        }));
    }
    tokio::time::timeout(Duration::from_secs(3), burst_arrived)
        .await
        .expect("leader DoH dial must reach server");
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "all 8 distinct domains (16 A+AAAA queries) must coalesce onto 1 inflight DoH dial"
    );
    hold_tls.store(false, Ordering::Release);
    tls_release.notify_waiters();
    for h in handles {
        assert_eq!(
            h.await.unwrap().unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 91))]
        );
    }
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "post-burst DoH handshake count must remain 1"
    );

    // 1b. Follower recovery on leader cancellation
    resolver.flush_cache();
    let before_cancel = accepted.load(Ordering::SeqCst);
    hold_tls.store(true, Ordering::Release);
    arm_notify!(tcp_arrived, cancel_arrived);
    let leader = tokio::spawn({
        let r = resolver.clone();
        async move { r.resolve("cancel-leader.doh.coalesce.test").await }
    });
    tokio::time::timeout(Duration::from_secs(3), cancel_arrived)
        .await
        .expect("cancel leader must reach server");
    let follower = tokio::spawn({
        let r = resolver.clone();
        async move { r.resolve("cancel-follower.doh.coalesce.test").await }
    });
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        before_cancel + 1,
        "follower must wait on leader's inflight DoH dial"
    );
    leader.abort();
    let _ = leader.await;
    hold_tls.store(false, Ordering::Release);
    tls_release.notify_waiters();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), follower)
            .await
            .expect("follower must recover after leader cancellation")
            .unwrap()
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 91))]
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        before_cancel + 2,
        "cancelled leader + recovered follower must total 2 handshakes"
    );

    // 1c. Generation isolation across config reload
    resolver.flush_cache();
    let before_reload = accepted.load(Ordering::SeqCst);
    hold_tls.store(true, Ordering::Release);
    arm_notify!(tcp_arrived, reload_arrived);
    let old_gen_q = tokio::spawn({
        let r = resolver.clone();
        async move { r.resolve("gen1.doh.coalesce.test").await }
    });
    tokio::time::timeout(Duration::from_secs(3), reload_arrived)
        .await
        .expect("gen1 DoH dial must reach server");
    // Let the sibling AAAA branch in old_gen_q's join! queue behind the gen1 leader before reload.
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Reload resolver while gen1 dial is still blocked in TLS handshake
    resolver.reload_from_config(&cfg, &HashMap::new(), false);
    hold_tls.store(false, Ordering::Release);
    // Launch 4 distinct-domain queries on gen2; they must coalesce onto 1 fresh gen2 handshake
    // without waiting on gen1 (note: gen1's TLS task is still paused on tls_release until we notify).
    let gen2_futs = (0..4).map(|i| {
        let r = resolver.clone();
        async move { r.resolve(&format!("gen2-{i}.doh.coalesce.test")).await }
    });
    for res in futures_util::future::join_all(gen2_futs).await {
        assert_eq!(
            res.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 91))]
        );
    }
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        before_reload + 2,
        "gen2 burst must dial exactly 1 fresh connection isolated from gen1"
    );
    // Now release gen1 and confirm it completes without poisoning gen2's pooled connection
    tls_release.notify_waiters();
    assert_eq!(
        old_gen_q.await.unwrap().unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 91))]
    );
    assert_eq!(
        resolver
            .resolve("gen2-reuse.doh.coalesce.test")
            .await
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 91))]
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        before_reload + 2,
        "gen1 completion must not evict or overwrite gen2's pooled DoH connection"
    );

    // 2. HTTP/1.1 non-poolable fallback notifies followers so each dials its own HTTP/1.1 connection
    let (h1_cert, h1_key) = generate_self_signed_tls();
    let mut h1_tls = fletch::ring_server_config_builder()
        .with_no_client_auth()
        .with_single_cert(vec![h1_cert], h1_key)
        .unwrap();
    h1_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let h1_acceptor = TlsAcceptor::from(Arc::new(h1_tls));
    let h1_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h1_port = h1_ln.local_addr().unwrap().port();
    let h1_accepted = Arc::new(AtomicUsize::new(0));
    let h1_hold_first = Arc::new(AtomicBool::new(true));
    let h1_arrived = Arc::new(Notify::new());
    let h1_release = Arc::new(Notify::new());
    {
        let (acc, cnt, hold, arrived, release, sd) = (
            h1_acceptor,
            h1_accepted.clone(),
            h1_hold_first.clone(),
            h1_arrived.clone(),
            h1_release.clone(),
            bg_sd.clone(),
        );
        tokio::spawn(async move {
            loop {
                let (tcp, _) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = h1_ln.accept() => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let seq = cnt.fetch_add(1, Ordering::SeqCst);
                let (acc_t, hold_t, arrived_t, release_t) =
                    (acc.clone(), hold.clone(), arrived.clone(), release.clone());
                tokio::spawn(async move {
                    if seq == 0 && hold_t.load(Ordering::Acquire) {
                        let fut = release_t.notified();
                        tokio::pin!(fut);
                        fut.as_mut().enable();
                        arrived_t.notify_waiters();
                        if hold_t.load(Ordering::Acquire) {
                            fut.await;
                        }
                    }
                    let Ok(tls) = acc_t.accept(tcp).await else {
                        return;
                    };
                    let io = TokioIo::new(tls);
                    let svc = hyper::service::service_fn(
                        move |req: hyper::Request<hyper::body::Incoming>| async move {
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let wire = build_dns_resp(&body, Ipv4Addr::new(198, 51, 100, 92));
                            Ok::<_, hyper::Error>(
                                hyper::Response::builder()
                                    .status(200)
                                    .header(CONTENT_TYPE, "application/dns-message")
                                    .body(Full::new(Bytes::from(wire)))
                                    .unwrap(),
                            )
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });
    }
    let h1_cfg = DnsConfig {
        enable: true,
        ipv6: false,
        nameserver: vec![format!("https://127.0.0.1:{h1_port}/dns-query")],
        ..Default::default()
    };
    let h1_resolver =
        DnsResolver::new_with_doh_tls(&h1_cfg, &HashMap::new(), geo, false, Some(client_tls));
    arm_notify!(h1_arrived, h1_arrived_fut);
    let mut h1_handles = Vec::new();
    for i in 0..3 {
        let r = h1_resolver.clone();
        h1_handles.push(tokio::spawn(async move {
            r.resolve(&format!("h1-{i}.doh.coalesce.test")).await
        }));
    }
    tokio::time::timeout(Duration::from_secs(3), h1_arrived_fut)
        .await
        .expect("HTTP/1.1 leader must reach server");
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        h1_accepted.load(Ordering::SeqCst),
        1,
        "waiters must coalesce until ALPN negotiates HTTP/1.1"
    );
    h1_hold_first.store(false, Ordering::Release);
    h1_release.notify_waiters();
    for h in h1_handles {
        assert_eq!(
            h.await.unwrap().unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 92))]
        );
    }
    assert_eq!(
        h1_accepted.load(Ordering::SeqCst),
        3,
        "after HTTP/1.1 ALPN notification, each waiter must dial its own HTTP/1.1 connection"
    );

    bg_sd.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_quic_pool_coalesces_concurrent_doq_and_doh3_dials() {
    use fletch::config::DnsConfig;
    use fletch::transport::h3::{
        encode_h3_data_frame, encode_h3_response_headers, read_h3_headers_map,
        read_quic_varint_async,
    };
    use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record, RecordType};
    use quinn::{
        crypto::rustls::QuicServerConfig, Endpoint, EndpointConfig,
        ServerConfig as QuinnServerConfig,
    };
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::Notify;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();

    fn make_dns_answer(req: &[u8], ip: Ipv4Addr) -> Vec<u8> {
        let qmsg = Message::from_vec(req).unwrap();
        let mut resp = Message::new();
        resp.set_id(qmsg.id())
            .set_message_type(MessageType::Response)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true)
            .set_recursion_available(true)
            .set_response_code(ResponseCode::NoError);
        if let Some(q) = qmsg.queries().first().cloned() {
            resp.add_query(q.clone());
            if q.query_type() == RecordType::A {
                resp.add_answer(Record::from_rdata(q.name().clone(), 60, RData::A(A(ip))));
            }
        }
        resp.to_vec().unwrap()
    }

    // 1. In-process DoQ server counting accepted QUIC handshakes
    let doq_conns = Arc::new(AtomicUsize::new(0));
    let doq_addr = {
        let (cert, key) = generate_self_signed_tls();
        let mut srv_tls = fletch::ring_server_config_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"doq".to_vec()];
        let qsrv =
            QuinnServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(srv_tls).unwrap()));
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = udp.local_addr().unwrap();
        let ep = Endpoint::new(
            EndpointConfig::default(),
            Some(qsrv),
            udp,
            quinn::default_runtime().unwrap(),
        )
        .unwrap();
        let (conns_c, sd) = (doq_conns.clone(), bg_sd.clone());
        tokio::spawn(async move {
            loop {
                let inc = tokio::select! {
                    _ = sd.cancelled() => break,
                    opt = ep.accept() => match opt {
                        Some(v) => v,
                        None => break,
                    }
                };
                let cc = conns_c.clone();
                tokio::spawn(async move {
                    let Ok(conn) = inc.await else {
                        return;
                    };
                    cc.fetch_add(1, Ordering::SeqCst);
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        tokio::spawn(async move {
                            let mut lb = [0u8; 2];
                            if recv.read_exact(&mut lb).await.is_err() {
                                return;
                            }
                            let n = u16::from_be_bytes(lb) as usize;
                            let mut q = vec![0u8; n];
                            if recv.read_exact(&mut q).await.is_err() {
                                return;
                            }
                            let resp = make_dns_answer(&q, Ipv4Addr::new(203, 0, 113, 81));
                            let mut frame = Vec::with_capacity(2 + resp.len());
                            frame.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                            frame.extend_from_slice(&resp);
                            let _ = send.write_all(&frame).await;
                            let _ = send.finish();
                        });
                    }
                });
            }
        });
        addr
    };

    // 2. In-process DoH3 server counting accepted QUIC handshakes
    let doh3_conns = Arc::new(AtomicUsize::new(0));
    let doh3_addr = {
        let (cert, key) = generate_self_signed_tls();
        let mut srv_tls = fletch::ring_server_config_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let qsrv =
            QuinnServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(srv_tls).unwrap()));
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = udp.local_addr().unwrap();
        let ep = Endpoint::new(
            EndpointConfig::default(),
            Some(qsrv),
            udp,
            quinn::default_runtime().unwrap(),
        )
        .unwrap();
        let (conns_c, sd) = (doh3_conns.clone(), bg_sd.clone());
        tokio::spawn(async move {
            loop {
                let inc = tokio::select! {
                    _ = sd.cancelled() => break,
                    opt = ep.accept() => match opt {
                        Some(v) => v,
                        None => break,
                    }
                };
                let cc = conns_c.clone();
                tokio::spawn(async move {
                    let Ok(conn) = inc.await else {
                        return;
                    };
                    cc.fetch_add(1, Ordering::SeqCst);
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        tokio::spawn(async move {
                            let Ok(_hdrs) = read_h3_headers_map(&mut recv, "test-doh3").await
                            else {
                                return;
                            };
                            let Ok(ft) = read_quic_varint_async(&mut recv).await else {
                                return;
                            };
                            assert_eq!(ft, 0);
                            let Ok(fl) = read_quic_varint_async(&mut recv).await else {
                                return;
                            };
                            let mut q = vec![0u8; fl as usize];
                            if recv.read_exact(&mut q).await.is_err() {
                                return;
                            }
                            let resp = make_dns_answer(&q, Ipv4Addr::new(198, 51, 100, 82));
                            let rh = encode_h3_response_headers(
                                "200",
                                &[("content-type", "application/dns-message")],
                            );
                            let rd = encode_h3_data_frame(&resp);
                            let _ = send.write_all(&rh).await;
                            let _ = send.write_all(&rd).await;
                            let _ = send.finish();
                        });
                    }
                });
            }
        });
        addr
    };

    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));

    // 2a. Direct DoQ burst of 8 distinct domains with IPv6 enabled (16 A+AAAA queries) -> 1 handshake
    let cfg_doq = DnsConfig {
        enable: true,
        ipv6: true,
        nameserver: vec![format!(
            "quic://127.0.0.1:{}#sni=localhost&skip-cert-verify=true",
            doq_addr.port()
        )],
        ..Default::default()
    };
    let r_doq = DnsResolver::new(&cfg_doq, &HashMap::new(), geo.clone(), false);
    let doq_futs = (0..8).map(|i| {
        let r = r_doq.clone();
        async move { r.resolve(&format!("direct-{i}.doq.coalesce.test")).await }
    });
    for res in futures_util::future::join_all(doq_futs).await {
        assert_eq!(
            res.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 81))]
        );
    }
    assert_eq!(
        doq_conns.load(Ordering::SeqCst),
        1,
        "8 concurrent distinct-domain DoQ queries (IPv6 enabled) must coalesce into 1 QUIC handshake"
    );

    // 2b. Direct DoH3 burst of 8 distinct domains with IPv6 enabled (16 A+AAAA queries) -> 1 handshake
    let cfg_h3 = DnsConfig {
        enable: true,
        ipv6: true,
        nameserver: vec![format!(
            "h3://127.0.0.1:{}/dns-query#sni=localhost&skip-cert-verify=true",
            doh3_addr.port()
        )],
        ..Default::default()
    };
    let r_h3 = DnsResolver::new(&cfg_h3, &HashMap::new(), geo.clone(), false);
    let h3_futs = (0..8).map(|i| {
        let r = r_h3.clone();
        async move { r.resolve(&format!("direct-{i}.h3.coalesce.test")).await }
    });
    for res in futures_util::future::join_all(h3_futs).await {
        assert_eq!(
            res.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 82))]
        );
    }
    assert_eq!(
        doh3_conns.load(Ordering::SeqCst),
        1,
        "8 concurrent distinct-domain DoH3 queries (IPv6 enabled) must coalesce into 1 QUIC handshake"
    );

    // 3. Deterministic gated detoured DoQ: burst coalescing, leader cancellation, and reload isolation
    struct MockUdpRelay {
        sock: tokio::net::UdpSocket,
    }
    #[async_trait::async_trait]
    impl fletch::proxy::PacketRelay for MockUdpRelay {
        async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> anyhow::Result<usize> {
            let TargetAddr::Ip(sa) = target else {
                anyhow::bail!("mock relay expects IP");
            };
            Ok(self.sock.send_to(payload, *sa).await?)
        }
        async fn recv_from(&self, buf: &mut [u8]) -> anyhow::Result<(usize, TargetAddr)> {
            let (n, sa) = self.sock.recv_from(buf).await?;
            Ok((n, TargetAddr::Ip(sa)))
        }
    }
    struct GatedDetourDialer {
        udp_dials: AtomicUsize,
        hold: AtomicBool,
        entered: Notify,
        release: Notify,
    }
    #[async_trait::async_trait]
    impl fletch::dns::DnsDetourDialer for GatedDetourDialer {
        async fn dial_dns_tcp(
            &self,
            _proxy_name: &str,
            host: &str,
            port: u16,
        ) -> anyhow::Result<fletch::common::stream::BoxedStream> {
            Ok(Box::new(TcpStream::connect((host, port)).await?))
        }
        async fn dial_dns_udp(
            &self,
            _proxy: &str,
            _host: &str,
            _port: u16,
        ) -> anyhow::Result<Arc<dyn fletch::proxy::PacketRelay>> {
            self.udp_dials.fetch_add(1, Ordering::SeqCst);
            if self.hold.load(Ordering::Acquire) {
                let fut = self.release.notified();
                tokio::pin!(fut);
                fut.as_mut().enable();
                self.entered.notify_waiters();
                if self.hold.load(Ordering::Acquire) {
                    fut.await;
                }
            }
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            Ok(Arc::new(MockUdpRelay { sock }))
        }
    }

    let dialer = Arc::new(GatedDetourDialer {
        udp_dials: AtomicUsize::new(0),
        hold: AtomicBool::new(true),
        entered: Notify::new(),
        release: Notify::new(),
    });
    let cfg_det = DnsConfig {
        enable: true,
        ipv6: true,
        nameserver: vec![format!(
            "quic://127.0.0.1:{}#PROXY&sni=localhost&skip-cert-verify=true",
            doq_addr.port()
        )],
        ..Default::default()
    };
    let r_det = DnsResolver::new(&cfg_det, &HashMap::new(), geo, false);
    let dialer_dyn: Arc<dyn fletch::dns::DnsDetourDialer> = dialer.clone();
    r_det.set_detour_dialer(Arc::downgrade(&dialer_dyn));

    // 3a. Gated burst of 6 distinct domains (12 A+AAAA queries) -> 1 detour UDP dial & 1 QUIC conn
    let conns_before_det = doq_conns.load(Ordering::SeqCst);
    arm_notify!(dialer.entered, det_burst_entered);
    let mut det_handles = Vec::new();
    for i in 0..6 {
        let r = r_det.clone();
        det_handles.push(tokio::spawn(async move {
            r.resolve(&format!("det-burst-{i}.doq.coalesce.test")).await
        }));
    }
    tokio::time::timeout(Duration::from_secs(3), det_burst_entered)
        .await
        .expect("detour DoQ leader must enter dial_dns_udp");
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        dialer.udp_dials.load(Ordering::SeqCst),
        1,
        "all 6 distinct domains (12 A+AAAA queries) must coalesce onto 1 detour QUIC dial"
    );
    dialer.hold.store(false, Ordering::Release);
    dialer.release.notify_waiters();
    for h in det_handles {
        assert_eq!(
            h.await.unwrap().unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 81))]
        );
    }
    assert_eq!(dialer.udp_dials.load(Ordering::SeqCst), 1);
    assert_eq!(doq_conns.load(Ordering::SeqCst), conns_before_det + 1);

    // 3b. Follower recovery when QUIC leader is cancelled mid-dial
    r_det.flush_cache();
    let dials_before_cancel = dialer.udp_dials.load(Ordering::SeqCst);
    let conns_before_cancel = doq_conns.load(Ordering::SeqCst);
    dialer.hold.store(true, Ordering::Release);
    arm_notify!(dialer.entered, det_cancel_entered);
    let q_leader = tokio::spawn({
        let r = r_det.clone();
        async move { r.resolve("det-cancel-leader.doq.coalesce.test").await }
    });
    tokio::time::timeout(Duration::from_secs(3), det_cancel_entered)
        .await
        .expect("QUIC cancel leader must enter dial_dns_udp");
    let q_follower = tokio::spawn({
        let r = r_det.clone();
        async move { r.resolve("det-cancel-follower.doq.coalesce.test").await }
    });
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        dialer.udp_dials.load(Ordering::SeqCst),
        dials_before_cancel + 1,
        "QUIC follower must wait on leader's inflight dial"
    );
    q_leader.abort();
    let _ = q_leader.await;
    dialer.hold.store(false, Ordering::Release);
    dialer.release.notify_waiters();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), q_follower)
            .await
            .expect("QUIC follower must recover after leader cancellation")
            .unwrap()
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 81))]
    );
    assert_eq!(
        dialer.udp_dials.load(Ordering::SeqCst),
        dials_before_cancel + 2,
        "aborted leader + recovered follower must total 2 detour dials"
    );
    assert_eq!(
        doq_conns.load(Ordering::SeqCst),
        conns_before_cancel + 1,
        "only the recovered follower must complete a QUIC handshake"
    );

    // 3c. Generation isolation across reload for QUIC pool
    r_det.flush_cache();
    let dials_before_reload = dialer.udp_dials.load(Ordering::SeqCst);
    let conns_before_reload = doq_conns.load(Ordering::SeqCst);
    dialer.hold.store(true, Ordering::Release);
    arm_notify!(dialer.entered, det_reload_entered);
    let q_gen1 = tokio::spawn({
        let r = r_det.clone();
        async move { r.resolve("det-gen1.doq.coalesce.test").await }
    });
    tokio::time::timeout(Duration::from_secs(3), det_reload_entered)
        .await
        .expect("gen1 QUIC leader must enter dial_dns_udp");
    tokio::time::sleep(Duration::from_millis(40)).await;
    r_det.reload_from_config(&cfg_det, &HashMap::new(), false);
    dialer.hold.store(false, Ordering::Release);

    // gen2 burst must coalesce into 1 fresh dial without waiting on gen1
    let gen2_futs = (0..4).map(|i| {
        let r = r_det.clone();
        async move { r.resolve(&format!("det-gen2-{i}.doq.coalesce.test")).await }
    });
    for res in futures_util::future::join_all(gen2_futs).await {
        assert_eq!(
            res.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 81))]
        );
    }
    assert_eq!(
        dialer.udp_dials.load(Ordering::SeqCst),
        dials_before_reload + 2,
        "gen2 QUIC burst must dial once independently of gen1"
    );
    assert_eq!(
        doq_conns.load(Ordering::SeqCst),
        conns_before_reload + 1,
        "gen2 QUIC burst must complete 1 handshake before gen1 is released"
    );

    // Release gen1 and ensure it does not poison gen2's pooled QUIC session
    dialer.release.notify_waiters();
    assert_eq!(
        q_gen1.await.unwrap().unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 81))]
    );
    assert_eq!(
        r_det
            .resolve("det-gen2-reuse.doq.coalesce.test")
            .await
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 81))]
    );
    assert_eq!(
        dialer.udp_dials.load(Ordering::SeqCst),
        dials_before_reload + 2,
        "gen1 completion must not evict gen2's pooled QUIC session"
    );

    bg_sd.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bench_dot_and_tcp_dns_dual_stack_workload() {
    use fletch::config::DnsConfig;
    use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::rdata::{A, AAAA};
    use hickory_proto::rr::{RData, Record, RecordType};
    use std::collections::HashMap;
    use std::net::Ipv6Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    init_crypto_provider();
    let bg_sd = CancellationToken::new();

    fn build_dual_stack_resp(body: &[u8]) -> Vec<u8> {
        let qmsg = Message::from_vec(body).unwrap();
        let mut resp = Message::new();
        resp.set_id(qmsg.id())
            .set_message_type(MessageType::Response)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true)
            .set_recursion_available(true)
            .set_response_code(ResponseCode::NoError);
        if let Some(q) = qmsg.queries().first().cloned() {
            resp.add_query(q.clone());
            match q.query_type() {
                RecordType::A => {
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        60,
                        RData::A(A(Ipv4Addr::new(198, 51, 100, 42))),
                    ));
                }
                RecordType::AAAA => {
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        60,
                        RData::AAAA(AAAA(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x42))),
                    ));
                }
                _ => {}
            }
        }
        resp.to_vec().unwrap()
    }

    async fn serve_framed_dns<S>(stream: S, query_delay: Duration)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (mut rd, wr) = tokio::io::split(stream);
        let wr = Arc::new(tokio::sync::Mutex::new(wr));
        loop {
            let mut len_buf = [0u8; 2];
            if rd.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let len = u16::from_be_bytes(len_buf) as usize;
            let mut req = vec![0u8; len];
            if rd.read_exact(&mut req).await.is_err() {
                break;
            }
            let wr_c = wr.clone();
            tokio::spawn(async move {
                if !query_delay.is_zero() {
                    tokio::time::sleep(query_delay).await;
                }
                let resp = build_dual_stack_resp(&req);
                let mut frame = Vec::with_capacity(2 + resp.len());
                frame.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                frame.extend_from_slice(&resp);
                let mut w = wr_c.lock().await;
                let _ = w.write_all(&frame).await;
                let _ = w.flush().await;
            });
        }
    }

    let handshake_rtt = Duration::from_millis(12);
    let query_rtt = Duration::from_millis(2);

    // 1. Local loopback TCP DNS server with simulated RTT
    let tcp_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = tcp_ln.local_addr().unwrap().port();
    let tcp_accepted = Arc::new(AtomicUsize::new(0));
    {
        let (cnt, sd) = (tcp_accepted.clone(), bg_sd.clone());
        tokio::spawn(async move {
            loop {
                let (tcp, _) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = tcp_ln.accept() => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                cnt.fetch_add(1, Ordering::SeqCst);
                let _ = tcp.set_nodelay(true);
                tokio::spawn(async move {
                    tokio::time::sleep(handshake_rtt).await;
                    serve_framed_dns(tcp, query_rtt).await;
                });
            }
        });
    }

    // 2. Local loopback DoT server with simulated RTT
    let (cert, key) = generate_self_signed_tls();
    let srv_tls = fletch::ring_server_config_builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(srv_tls));
    let dot_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dot_port = dot_ln.local_addr().unwrap().port();
    let dot_accepted = Arc::new(AtomicUsize::new(0));
    {
        let (acc, cnt, sd) = (acceptor, dot_accepted.clone(), bg_sd.clone());
        tokio::spawn(async move {
            loop {
                let (tcp, _) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = dot_ln.accept() => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                cnt.fetch_add(1, Ordering::SeqCst);
                let _ = tcp.set_nodelay(true);
                let acc_t = acc.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(handshake_rtt).await;
                    let Ok(tls) = acc_t.accept(tcp).await else {
                        return;
                    };
                    serve_framed_dns(tls, query_rtt).await;
                });
            }
        });
    }

    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));

    async fn run_workload(
        label: &str,
        upstream: String,
        accepted: &Arc<AtomicUsize>,
        geo: &Arc<GeoDatabase>,
    ) -> (usize, Duration, Duration, Duration) {
        let cfg = DnsConfig {
            enable: true,
            ipv6: true,
            nameserver: vec![upstream],
            ..Default::default()
        };
        let resolver = DnsResolver::new(&cfg, &HashMap::new(), geo.clone(), false);
        let total_start = Instant::now();
        let mut lats = Vec::with_capacity(50);
        for i in 0..50 {
            let t0 = Instant::now();
            let ips = resolver
                .resolve(&format!("bench-{label}-{i}.dualstack.test"))
                .await
                .unwrap();
            assert_eq!(
                ips.len(),
                2,
                "{label} dual-stack query {i} must return A+AAAA"
            );
            lats.push(t0.elapsed());
        }
        let total = total_start.elapsed();
        lats.sort_unstable();
        let p50 = lats[lats.len() / 2];
        let p95 = lats[(lats.len() * 95) / 100];
        let conns = accepted.load(Ordering::SeqCst);
        eprintln!(
            "[BENCH] {label}: 50 dual-stack queries (100 DNS exchanges) -> accepted_conns={conns}, p50={:.2}ms, p95={:.2}ms, total={:.2}ms",
            p50.as_secs_f64() * 1000.0,
            p95.as_secs_f64() * 1000.0,
            total.as_secs_f64() * 1000.0,
        );
        (conns, p50, p95, total)
    }

    let (tcp_conns, _, _, _) = run_workload(
        "tcp",
        format!("tcp://127.0.0.1:{tcp_port}"),
        &tcp_accepted,
        &geo,
    )
    .await;
    let (dot_conns, _, _, _) = run_workload(
        "dot",
        format!("tls://127.0.0.1:{dot_port}#skip-cert-verify=true"),
        &dot_accepted,
        &geo,
    )
    .await;

    assert_eq!(
        tcp_conns, 1,
        "50 dual-stack TCP DNS queries must reuse 1 coalesced connection"
    );
    assert_eq!(
        dot_conns, 1,
        "50 dual-stack DoT queries must reuse 1 coalesced TLS connection"
    );
    bg_sd.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_dot_and_tcp_pool_coalescing_pipelining_eviction_and_retry() {
    use fletch::config::DnsConfig;
    use fletch::dns::bump_egress_generation;
    use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::rdata::{A, AAAA, CNAME};
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use std::collections::HashMap;
    use std::net::Ipv6Addr;
    use std::str::FromStr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Notify;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();

    fn build_resp(body: &[u8]) -> (Vec<u8>, bool) {
        let qmsg = Message::from_vec(body).unwrap();
        let mut resp = Message::new();
        resp.set_id(qmsg.id())
            .set_message_type(MessageType::Response)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true)
            .set_recursion_available(true)
            .set_response_code(ResponseCode::NoError);
        let mut delay_for_ooo = false;
        if let Some(q) = qmsg.queries().first().cloned() {
            resp.add_query(q.clone());
            let qname = q.name().to_utf8().to_ascii_lowercase();
            let trimmed = qname.trim_end_matches('.');
            if let Some(rest) = trimmed.strip_prefix("cname-hop-") {
                if let Some((hop_s, _)) = rest.split_once('.') {
                    if let Ok(hop) = hop_s.parse::<u8>() {
                        if hop < 5 {
                            let next = Name::from_str(&format!("cname-hop-{}.pool.test.", hop + 1))
                                .unwrap();
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                60,
                                RData::CNAME(CNAME(next)),
                            ));
                            return (resp.to_vec().unwrap(), false);
                        }
                    }
                }
            }
            match q.query_type() {
                RecordType::A => {
                    // Delay A slightly longer than AAAA to force out-of-order pipelined responses
                    delay_for_ooo = true;
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        60,
                        RData::A(A(Ipv4Addr::new(198, 51, 100, 77))),
                    ));
                }
                RecordType::AAAA => {
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        60,
                        RData::AAAA(AAAA(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x77))),
                    ));
                }
                _ => {}
            }
        }
        (resp.to_vec().unwrap(), delay_for_ooo)
    }

    async fn serve_pipelined<S>(stream: S, force_close: Arc<Notify>)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (mut rd, wr) = tokio::io::split(stream);
        let wr = Arc::new(tokio::sync::Mutex::new(wr));
        loop {
            let mut len_buf = [0u8; 2];
            let read_res = tokio::select! {
                biased;
                _ = force_close.notified() => break,
                r = rd.read_exact(&mut len_buf) => r,
            };
            if read_res.is_err() {
                break;
            }
            let len = u16::from_be_bytes(len_buf) as usize;
            let mut req = vec![0u8; len];
            if rd.read_exact(&mut req).await.is_err() {
                break;
            }
            let wr_c = wr.clone();
            tokio::spawn(async move {
                let (resp, delay_ooo) = build_resp(&req);
                if delay_ooo {
                    tokio::time::sleep(Duration::from_millis(8)).await;
                }
                let mut frame = Vec::with_capacity(2 + resp.len());
                frame.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                frame.extend_from_slice(&resp);
                let mut w = wr_c.lock().await;
                let _ = w.write_all(&frame).await;
                let _ = w.flush().await;
            });
        }
    }

    let expected_ips = vec![
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x77)),
    ];

    for is_dot in [false, true] {
        let mode = if is_dot { "DoT" } else { "TCP" };
        let acceptor = if is_dot {
            let (cert, key) = generate_self_signed_tls();
            let srv_tls = fletch::ring_server_config_builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap();
            Some(TlsAcceptor::from(Arc::new(srv_tls)))
        } else {
            None
        };

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = ln.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let hold_gate = Arc::new(AtomicBool::new(true));
        let tcp_arrived = Arc::new(Notify::new());
        let gate_release = Arc::new(Notify::new());
        let force_close = Arc::new(Notify::new());

        {
            let (acc, accepted_c, hold_c, arrived_c, release_c, close_c, sd) = (
                acceptor,
                accepted.clone(),
                hold_gate.clone(),
                tcp_arrived.clone(),
                gate_release.clone(),
                force_close.clone(),
                bg_sd.clone(),
            );
            tokio::spawn(async move {
                loop {
                    let (tcp, _) = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = ln.accept() => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    let _ = tcp.set_nodelay(true);
                    accepted_c.fetch_add(1, Ordering::SeqCst);
                    let (acc_t, hold_t, arrived_t, release_t, close_t) = (
                        acc.clone(),
                        hold_c.clone(),
                        arrived_c.clone(),
                        release_c.clone(),
                        close_c.clone(),
                    );
                    tokio::spawn(async move {
                        if hold_t.load(Ordering::Acquire) {
                            let fut = release_t.notified();
                            tokio::pin!(fut);
                            fut.as_mut().enable();
                            arrived_t.notify_waiters();
                            if hold_t.load(Ordering::Acquire) {
                                fut.await;
                            }
                        }
                        if let Some(acc_tls) = acc_t {
                            let Ok(tls) = acc_tls.accept(tcp).await else {
                                return;
                            };
                            serve_pipelined(tls, close_t).await;
                        } else {
                            serve_pipelined(tcp, close_t).await;
                        }
                    });
                }
            });
        }

        let upstream = if is_dot {
            format!("tls://127.0.0.1:{port}#skip-cert-verify=true")
        } else {
            format!("tcp://127.0.0.1:{port}")
        };
        let tmp = tempfile::tempdir().unwrap();
        let geo = Arc::new(GeoDatabase::open(tmp.path()));
        let cfg = DnsConfig {
            enable: true,
            ipv6: true,
            nameserver: vec![upstream],
            ..Default::default()
        };
        let resolver = DnsResolver::new(&cfg, &HashMap::new(), geo.clone(), false);

        // 1. Concurrent dual-stack burst (8 domains = 16 A+AAAA queries) with out-of-order responses
        //    must coalesce onto 1 accepted connection.
        arm_notify!(tcp_arrived, burst_arrived);
        let mut handles = Vec::new();
        for i in 0..8 {
            let r = resolver.clone();
            handles.push(tokio::spawn(async move {
                r.resolve(&format!("burst-{i}.{mode}.pool.test")).await
            }));
        }
        tokio::time::timeout(Duration::from_secs(3), burst_arrived)
            .await
            .expect("leader dial must reach server");
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "{mode}: 8 dual-stack queries (16 A+AAAA) must coalesce onto 1 inflight dial"
        );
        hold_gate.store(false, Ordering::Release);
        gate_release.notify_waiters();
        for h in handles {
            assert_eq!(h.await.unwrap().unwrap(), expected_ips);
        }
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "{mode}: post-burst accepted connection count must remain 1"
        );

        // 2. Multi-hop CNAME chain (6 hops, A+AAAA) + subsequent uncached queries reuse warm connection
        assert_eq!(
            resolver.resolve("cname-hop-0.pool.test").await.unwrap(),
            expected_ips
        );
        for i in 0..3 {
            assert_eq!(
                resolver
                    .resolve(&format!("warm-{i}.{mode}.pool.test"))
                    .await
                    .unwrap(),
                expected_ips
            );
        }
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "{mode}: 6-hop CNAME chain and subsequent uncached queries must reuse warm connection"
        );

        // 3. Server-side idle close triggers transparent single retry on a fresh dial
        let before_close = accepted.load(Ordering::SeqCst);
        force_close.notify_one();
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            resolver
                .resolve(&format!("after-server-close.{mode}.pool.test"))
                .await
                .unwrap(),
            expected_ips,
            "{mode}: server-side idle close must transparently retry once on a fresh dial"
        );
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            before_close + 1,
            "{mode}: transparent retry after server close must open exactly 1 fresh connection"
        );

        // 4. flush_cache evicts pooled stream and forces fresh dial
        let before_flush = accepted.load(Ordering::SeqCst);
        resolver.flush_cache();
        assert_eq!(
            resolver
                .resolve(&format!("after-flush.{mode}.pool.test"))
                .await
                .unwrap(),
            expected_ips
        );
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            before_flush + 1,
            "{mode}: flush_cache must evict pooled stream"
        );

        // 5. Egress generation bump evicts pooled stream and forces fresh dial
        let before_egress = accepted.load(Ordering::SeqCst);
        bump_egress_generation();
        assert_eq!(
            resolver
                .resolve(&format!("after-egress.{mode}.pool.test"))
                .await
                .unwrap(),
            expected_ips
        );
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            before_egress + 1,
            "{mode}: egress generation bump must evict pooled stream"
        );

        // 6. Idle expiry evicts pooled stream and forces fresh dial
        let before_idle = accepted.load(Ordering::SeqCst);
        resolver.backdate_stream_pool_for_test(Some(Duration::from_secs(31)), None);
        assert_eq!(
            resolver
                .resolve(&format!("after-idle-exp.{mode}.pool.test"))
                .await
                .unwrap(),
            expected_ips
        );
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            before_idle + 1,
            "{mode}: idle expiry must evict pooled stream"
        );

        // 7. Leader cancellation & 8. Generation isolation across config reload (commit_config_view)
        if is_dot {
            // DoT pauses mid-TLS handshake on the server gate
            resolver.flush_cache();
            let before_cancel = accepted.load(Ordering::SeqCst);
            hold_gate.store(true, Ordering::Release);
            arm_notify!(tcp_arrived, dot_cancel_arrived);
            let leader = tokio::spawn({
                let r = resolver.clone();
                async move { r.resolve(&format!("cancel-leader.{mode}.pool.test")).await }
            });
            tokio::time::timeout(Duration::from_secs(3), dot_cancel_arrived)
                .await
                .expect("cancel leader must reach server");
            let follower = tokio::spawn({
                let r = resolver.clone();
                async move {
                    r.resolve(&format!("cancel-follower.{mode}.pool.test"))
                        .await
                }
            });
            tokio::time::sleep(Duration::from_millis(60)).await;
            assert_eq!(
                accepted.load(Ordering::SeqCst),
                before_cancel + 1,
                "{mode}: follower must wait on leader's inflight dial"
            );
            leader.abort();
            let _ = leader.await;
            hold_gate.store(false, Ordering::Release);
            gate_release.notify_waiters();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(3), follower)
                    .await
                    .expect("follower must recover after leader cancellation")
                    .unwrap()
                    .unwrap(),
                expected_ips
            );
            assert_eq!(
                accepted.load(Ordering::SeqCst),
                before_cancel + 2,
                "{mode}: cancelled leader + recovered follower must total 2 dials"
            );

            resolver.flush_cache();
            let before_reload = accepted.load(Ordering::SeqCst);
            hold_gate.store(true, Ordering::Release);
            arm_notify!(tcp_arrived, dot_reload_arrived);
            let old_gen_q = tokio::spawn({
                let r = resolver.clone();
                async move { r.resolve(&format!("gen1.{mode}.pool.test")).await }
            });
            tokio::time::timeout(Duration::from_secs(3), dot_reload_arrived)
                .await
                .expect("gen1 dial must reach server");
            tokio::time::sleep(Duration::from_millis(40)).await;

            resolver.reload_from_config(&cfg, &HashMap::new(), false);
            hold_gate.store(false, Ordering::Release);
            let gen2_futs = (0..4).map(|i| {
                let r = resolver.clone();
                async move { r.resolve(&format!("gen2-{i}.{mode}.pool.test")).await }
            });
            for res in futures_util::future::join_all(gen2_futs).await {
                assert_eq!(res.unwrap(), expected_ips);
            }
            assert_eq!(
                accepted.load(Ordering::SeqCst),
                before_reload + 2,
                "{mode}: gen2 burst must dial 1 fresh connection isolated from gen1"
            );
            gate_release.notify_waiters();
            assert_eq!(old_gen_q.await.unwrap().unwrap(), expected_ips);
            assert_eq!(
                resolver
                    .resolve(&format!("gen2-reuse.{mode}.pool.test"))
                    .await
                    .unwrap(),
                expected_ips
            );
            assert_eq!(
                accepted.load(Ordering::SeqCst),
                before_reload + 2,
                "{mode}: gen1 completion must not poison or evict gen2's pooled stream"
            );
        } else {
            // Detoured TCP DNS pauses inside dial_dns_tcp so we deterministically test
            // inflight dial coalescing, leader cancellation, and stale-dial reload isolation.
            struct GatedTcpDetourDialer {
                tcp_dials: AtomicUsize,
                hold: AtomicBool,
                entered: Notify,
                release: Notify,
            }
            #[async_trait::async_trait]
            impl fletch::dns::DnsDetourDialer for GatedTcpDetourDialer {
                async fn dial_dns_tcp(
                    &self,
                    _proxy_name: &str,
                    host: &str,
                    port: u16,
                ) -> anyhow::Result<fletch::common::stream::BoxedStream> {
                    self.tcp_dials.fetch_add(1, Ordering::SeqCst);
                    if self.hold.load(Ordering::Acquire) {
                        let fut = self.release.notified();
                        tokio::pin!(fut);
                        fut.as_mut().enable();
                        self.entered.notify_waiters();
                        if self.hold.load(Ordering::Acquire) {
                            fut.await;
                        }
                    }
                    let s = tokio::net::TcpStream::connect((host, port)).await?;
                    let _ = s.set_nodelay(true);
                    Ok(Box::new(s))
                }
                async fn dial_dns_udp(
                    &self,
                    _proxy: &str,
                    _host: &str,
                    _port: u16,
                ) -> anyhow::Result<Arc<dyn fletch::proxy::PacketRelay>> {
                    anyhow::bail!("unused")
                }
            }

            let dialer = Arc::new(GatedTcpDetourDialer {
                tcp_dials: AtomicUsize::new(0),
                hold: AtomicBool::new(true),
                entered: Notify::new(),
                release: Notify::new(),
            });
            let det_cfg = DnsConfig {
                enable: true,
                ipv6: true,
                nameserver: vec![format!("tcp://127.0.0.1:{port}#PROXY")],
                ..Default::default()
            };
            let r_det = DnsResolver::new(&det_cfg, &HashMap::new(), geo.clone(), false);
            let dialer_dyn: Arc<dyn fletch::dns::DnsDetourDialer> = dialer.clone();
            r_det.set_detour_dialer(Arc::downgrade(&dialer_dyn));

            // 7a. Leader cancellation mid-TCP-dial wakes follower cleanly
            arm_notify!(dialer.entered, tcp_cancel_entered);
            let leader = tokio::spawn({
                let r = r_det.clone();
                async move { r.resolve("cancel-leader.det-tcp.pool.test").await }
            });
            tokio::time::timeout(Duration::from_secs(3), tcp_cancel_entered)
                .await
                .expect("detour TCP cancel leader must enter dial_dns_tcp");
            let follower = tokio::spawn({
                let r = r_det.clone();
                async move { r.resolve("cancel-follower.det-tcp.pool.test").await }
            });
            tokio::time::sleep(Duration::from_millis(60)).await;
            assert_eq!(
                dialer.tcp_dials.load(Ordering::SeqCst),
                1,
                "TCP detour follower must wait on leader's inflight dial"
            );
            leader.abort();
            let _ = leader.await;
            dialer.hold.store(false, Ordering::Release);
            dialer.release.notify_waiters();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(3), follower)
                    .await
                    .expect("TCP detour follower must recover after leader cancellation")
                    .unwrap()
                    .unwrap(),
                expected_ips
            );
            assert_eq!(
                dialer.tcp_dials.load(Ordering::SeqCst),
                2,
                "cancelled TCP detour leader + recovered follower must total 2 dials"
            );

            // 8a. Generation isolation across reload when stale TCP detour dial completes later
            r_det.flush_cache();
            let before_reload_dials = dialer.tcp_dials.load(Ordering::SeqCst);
            dialer.hold.store(true, Ordering::Release);
            arm_notify!(dialer.entered, tcp_reload_entered);
            let old_gen_q = tokio::spawn({
                let r = r_det.clone();
                async move { r.resolve("gen1.det-tcp.pool.test").await }
            });
            tokio::time::timeout(Duration::from_secs(3), tcp_reload_entered)
                .await
                .expect("gen1 TCP detour dial must enter dial_dns_tcp");
            tokio::time::sleep(Duration::from_millis(40)).await;

            r_det.reload_from_config(&det_cfg, &HashMap::new(), false);
            dialer.hold.store(false, Ordering::Release);
            let gen2_futs = (0..4).map(|i| {
                let r = r_det.clone();
                async move { r.resolve(&format!("gen2-{i}.det-tcp.pool.test")).await }
            });
            for res in futures_util::future::join_all(gen2_futs).await {
                assert_eq!(res.unwrap(), expected_ips);
            }
            assert_eq!(
                dialer.tcp_dials.load(Ordering::SeqCst),
                before_reload_dials + 2,
                "gen2 TCP detour burst must dial 1 fresh connection isolated from gen1"
            );
            dialer.release.notify_waiters();
            assert_eq!(old_gen_q.await.unwrap().unwrap(), expected_ips);
            assert_eq!(
                r_det.resolve("gen2-reuse.det-tcp.pool.test").await.unwrap(),
                expected_ips
            );
            assert_eq!(
                dialer.tcp_dials.load(Ordering::SeqCst),
                before_reload_dials + 2,
                "gen1 TCP detour completion must not poison or evict gen2's pooled stream"
            );
        }
    }

    bg_sd.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn config_reload_offloads_blocking_work_low_worker_jitter() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let _timer_res = fletch::common::HighResTimerGuard::acquire();
    let tmp = tempfile::tempdir().unwrap();
    let prev_log = fletch::log_store::LogHub::global().level();

    // Build a config with 10,000 rules (mix of DOMAIN-SUFFIX, IP-CIDR, DOMAIN-KEYWORD)
    let mut yaml = String::with_capacity(512 * 1024);
    yaml.push_str(
        "mode: rule\nlog-level: warning\ndns:\n  enable: true\n  ipv6: false\n  enhanced-mode: redir-host\n  nameserver:\n    - 127.0.0.1:53\nrules:\n",
    );
    for i in 0..10_000usize {
        match i % 3 {
            0 => yaml.push_str(&format!(
                "  - DOMAIN-SUFFIX,rule-{i}.bench.example,DIRECT\n"
            )),
            1 => yaml.push_str(&format!(
                "  - IP-CIDR,10.{}.{}.0/24,DIRECT,no-resolve\n",
                (i / 256) % 256,
                i % 256
            )),
            _ => yaml.push_str(&format!("  - DOMAIN-KEYWORD,kw-{i}-bench,DIRECT\n")),
        }
    }
    yaml.push_str("  - MATCH,DIRECT\n");

    let base_cfg =
        parse_and_validate_yaml("mode: rule\nlog-level: warning\nrules:\n  - MATCH,DIRECT\n")
            .unwrap();
    let large_cfg = parse_and_validate_yaml(&yaml).unwrap();
    let tun = Tunnel::from_config(base_cfg, tmp.path()).unwrap();

    // Warm up Tokio's blocking pool so thread creation time doesn't skew jitter measurement.
    fletch::provider::run_provider_blocking(|| {})
        .await
        .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_probe = stop.clone();
    let probe = tokio::spawn(async move {
        let tick = Duration::from_millis(2);
        let mut interval = tokio::time::interval(tick);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;
        let mut last = Instant::now();
        let mut max_lag = Duration::ZERO;
        let mut ticks = 0usize;
        while !stop_probe.load(Ordering::Acquire) {
            interval.tick().await;
            let now = Instant::now();
            let elapsed = now.saturating_duration_since(last);
            let lag = elapsed.saturating_sub(tick);
            if lag > max_lag {
                max_lag = lag;
            }
            last = now;
            ticks += 1;
        }
        (ticks, max_lag)
    });

    // Let the timer probe start ticking before triggering reloads.
    tokio::time::sleep(Duration::from_millis(10)).await;

    let tun_reload = tun.clone();
    let reload_elapsed = tokio::spawn(async move {
        let t0 = Instant::now();
        for _ in 0..5 {
            tun_reload.reload_config(large_cfg.clone()).await.unwrap();
        }
        t0.elapsed()
    })
    .await
    .unwrap();

    stop.store(true, Ordering::Release);
    let (ticks, max_lag) = probe.await.unwrap();
    fletch::log_store::LogHub::global().set_level(prev_log);

    eprintln!(
        "[reload_jitter] 5x 10,000-rule reloads took {:?}, probe ticks={}, max_tick_lag={:?}",
        reload_elapsed, ticks, max_lag
    );
    assert!(
        ticks >= 5,
        "timer probe should tick concurrently during 10,000-rule reload (got {ticks} ticks)"
    );
    assert!(
        max_lag < Duration::from_millis(40),
        "single-worker Tokio timer lag during 10,000-rule reload too high: {:?} (reload took {:?}, ticks={})",
        max_lag,
        reload_elapsed,
        ticks
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_reload_rollback_local_ports_egress_fakeip_and_mtu_order() {
    use fletch::config::RawConfig;
    use std::sync::atomic::{AtomicBool, Ordering};

    let prev_log = fletch::log_store::LogHub::global().level();
    let prev_mark = fletch::dns::ROUTING_MARK.load(Ordering::Relaxed);
    let prev_iface = fletch::dns::current_egress_iface().unwrap_or_default();

    // ---- 1. Rollback of local_ports and egress options on sync_runtime_services failure ----
    {
        struct FailSyncRebinder {
            fail: AtomicBool,
            mtu_events: Arc<parking_lot::Mutex<Vec<String>>>,
        }
        #[async_trait::async_trait]
        impl fletch::tunnel::InboundRebinder for FailSyncRebinder {
            async fn rebind(&self, _: bool, _: String, _: bool, _: Vec<u16>) -> anyhow::Result<()> {
                Ok(())
            }
            async fn sync_runtime_services(&self, _: &RawConfig) -> anyhow::Result<()> {
                if self.fail.load(Ordering::Acquire) {
                    anyhow::bail!("forced sync_runtime_services failure");
                }
                Ok(())
            }
            fn sync_tun_mtu(&self, mtu: u32) {
                self.mtu_events.lock().push(format!("rebinder:{mtu}"));
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let initial_yaml = concat!(
            "mixed-port: 17890\n",
            "mode: rule\n",
            "log-level: warning\n",
            "routing-mark: 111\n",
            "interface-name: eth-init0\n",
            "rules:\n",
            "  - MATCH,DIRECT\n",
        );
        let next_yaml = concat!(
            "mixed-port: 18890\n",
            "mode: rule\n",
            "log-level: warning\n",
            "routing-mark: 222\n",
            "interface-name: eth-next1\n",
            "rules:\n",
            "  - MATCH,DIRECT\n",
        );

        let tun = Tunnel::from_config(parse_and_validate_yaml(initial_yaml).unwrap(), tmp.path())
            .unwrap();
        let rb = Arc::new(FailSyncRebinder {
            fail: AtomicBool::new(true),
            mtu_events: Arc::new(parking_lot::Mutex::new(Vec::new())),
        });
        tun.set_inbound_rebinder(rb.clone());

        assert!(tun.local_inbound_ports().read().contains(&17890));
        assert_eq!(fletch::dns::ROUTING_MARK.load(Ordering::Relaxed), 111);
        assert_eq!(
            fletch::dns::current_egress_iface().as_deref(),
            Some("eth-init0")
        );

        let gen_before = tun.config_generation();
        let snap_before = tun.routing_snapshot();
        let err = tun
            .reload_config(parse_and_validate_yaml(next_yaml).unwrap())
            .await;
        assert!(
            err.is_err(),
            "failing sync_runtime_services must return Err"
        );
        assert_eq!(tun.config_generation(), gen_before);
        assert!(Arc::ptr_eq(&snap_before, &tun.routing_snapshot()));
        {
            let ports = tun.local_inbound_ports();
            let guard = ports.read();
            assert!(
                guard.contains(&17890) && !guard.contains(&18890),
                "failed reload must roll back local_ports, got: {:?}",
                *guard
            );
        }
        assert_eq!(
            fletch::dns::ROUTING_MARK.load(Ordering::Relaxed),
            111,
            "failed reload must roll back routing_mark"
        );
        assert_eq!(
            fletch::dns::current_egress_iface().as_deref(),
            Some("eth-init0"),
            "failed reload must roll back egress interface_name"
        );

        // ---- 2. Async MTU update notification order ----
        let (waker_tx, mut waker_rx) = tokio::sync::mpsc::unbounded_channel();
        tun.add_tun_stack_waker(waker_tx);
        #[cfg(target_os = "linux")]
        tun.register_linux_tun_device("fletch-nonexistent-tun0");

        let events = rb.mtu_events.clone();
        let first_wake = tokio::spawn(async move {
            let got = waker_rx.recv().await.is_some();
            if got {
                events.lock().push("waker".to_string());
            }
            (got, waker_rx)
        });

        let applied = tun.set_tun_mtu(1400).await;
        assert_eq!(applied, 1400);
        assert_eq!(tun.get_tun_mtu(), 1400);

        let (got_first, mut waker_rx) = tokio::time::timeout(Duration::from_secs(2), first_wake)
            .await
            .expect("MTU waker must fire")
            .unwrap();
        assert!(got_first, "waker channel must receive initial MTU update");
        let recorded = rb.mtu_events.lock().clone();
        assert_eq!(
            recorded,
            vec!["rebinder:1400".to_string(), "waker".to_string()],
            "rebinder.sync_tun_mtu must run before waker notification"
        );

        // No-op MTU update must not fire waker again.
        let noop = tun.set_tun_mtu(1400).await;
        assert_eq!(noop, 1400);
        assert!(
            waker_rx.try_recv().is_err(),
            "waker must not fire on no-op MTU update"
        );
    }

    // ---- 3. Fake-IP cache reload behavior through offloaded commit_config_view ----
    {
        let tmp = tempfile::tempdir().unwrap();
        let fakeip_yaml = concat!(
            "mode: rule\n",
            "log-level: warning\n",
            "profile:\n",
            "  store-fake-ip: true\n",
            "dns:\n",
            "  enable: true\n",
            "  ipv6: false\n",
            "  enhanced-mode: fake-ip\n",
            "  fake-ip-range: 198.18.0.1/16\n",
            "  nameserver:\n",
            "    - 127.0.0.1:53\n",
            "rules:\n",
            "  - MATCH,DIRECT\n",
        );
        let redir_yaml = concat!(
            "mode: rule\n",
            "log-level: warning\n",
            "profile:\n",
            "  store-fake-ip: true\n",
            "dns:\n",
            "  enable: true\n",
            "  ipv6: false\n",
            "  enhanced-mode: redir-host\n",
            "  nameserver:\n",
            "    - 127.0.0.1:53\n",
            "rules:\n",
            "  - MATCH,DIRECT\n",
        );

        let tun =
            Tunnel::from_config(parse_and_validate_yaml(fakeip_yaml).unwrap(), tmp.path()).unwrap();
        let ip1 = tun.dns.fakeip.allocate_v4("persisted.fakeip.test");
        assert_eq!(
            tun.dns.fakeip.lookup(IpAddr::V4(ip1)).as_deref(),
            Some("persisted.fakeip.test")
        );

        // Retire Fake-IP pool via reload -> persists fake-ip-cache.json on blocking pool.
        tun.reload_config(parse_and_validate_yaml(redir_yaml).unwrap())
            .await
            .unwrap();
        assert!(!tun.dns.fakeip.is_enabled());
        let cache_path = tmp.path().join("fake-ip-cache.json");
        assert!(
            cache_path.exists(),
            "retiring fake-ip pool with store-fake-ip=true must persist fake-ip-cache.json"
        );
        let persisted_json = std::fs::read_to_string(&cache_path).unwrap();
        assert!(
            persisted_json.contains("persisted.fakeip.test"),
            "persisted fake-ip-cache.json must contain allocated domain"
        );

        // Re-enable Fake-IP via reload -> loads persisted fake-ip-cache.json on blocking pool.
        tun.reload_config(parse_and_validate_yaml(fakeip_yaml).unwrap())
            .await
            .unwrap();
        assert!(tun.dns.fakeip.is_enabled());
        assert_eq!(
            tun.dns.fakeip.lookup(IpAddr::V4(ip1)).as_deref(),
            Some("persisted.fakeip.test"),
            "reloaded Fake-IP pool must restore persisted reverse mapping from fake-ip-cache.json"
        );
        assert_eq!(
            tun.dns.fakeip.allocate_v4("persisted.fakeip.test"),
            ip1,
            "reloaded Fake-IP pool must return the same IP for persisted domain"
        );
    }

    // Restore global process state so subsequent tests in --test-threads=1 are unaffected.
    fletch::dns::set_linux_egress_options(prev_mark, &prev_iface);
    fletch::log_store::LogHub::global().set_level(prev_log);
}
