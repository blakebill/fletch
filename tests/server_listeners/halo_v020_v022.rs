use super::*;

#[tokio::test]
async fn halo_v0200_pipelined_quic_auth_h2_fast_stream_echo_pmtu_and_resumption() {
    use bytes::{BufMut, BytesMut};
    use fletch::transport::h2::{h2_client_handshake, read_h3_headers_map, H2Stream};
    use fletch::transport::halo::{
        derive_master_key, encode_auth_token, encode_h3_halo_headers, encode_halo_quic_dgrams,
        encode_plain_frame, HaloOuter, HaloProfile, HaloStream, HaloTelemetry, RespStripMode,
        EKM_CTX, EKM_LABEL, FAST_STREAM_MAGIC, FLAG_FIN, FRAME_FIN, FRAME_OPEN_TCP,
        HALO_ECHO_TARGET,
    };
    use fletch::transport::tls::{
        build_rustls_client_config, build_rustls_server_config, connect_tls, ServerTlsOptions,
        TlsOptions,
    };
    use quinn::crypto::rustls::QuicClientConfig;
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    init_crypto_provider();
    let halo_pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let mk = derive_master_key(&halo_pw);
    let profile = HaloProfile::from_master_key(&mk);

    let tcp_echo = start_tcp_echo_server().await;
    let udp_echo = start_udp_echo_server().await;
    let p_halo = free_port();
    let h = ServerTestHarness::start(&format!(
        r#"
log-level: silent
listeners:
  - name: halo-v0200
    type: halo
    listen: 127.0.0.1
    port: {p_halo}
    password: "{halo_pw}"
    self-signed: true
"#
    ))
    .await;

    // ==================== P0-1: 1-RTT Pipelined QUIC Auth, Server Auth Barrier & Headstart ====================
    {
        let auto_name = "halo-v0200-auto-hs";
        let ob_auto = h.outbound(&format!(
            "name: {auto_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: auto\nsni: localhost\nskip-cert-verify: true\n"
        ));
        let snap0 = find_halo_pool_snap(auto_name).expect("auto pool registered");
        assert_eq!(
            snap0["headstartMs"].as_u64(),
            Some(220),
            "cold dynamic headstart must start at 220ms: {snap0}"
        );

        // Cold QUIC TCP (1-RTT inline H3 auth) + warm QUIC TCP (0xFE fast stream)
        assert_tcp_echo(&ob_auto, tcp_echo, b"v0200-cold-quic-tcp").await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        let snap1 = find_halo_pool_snap(auto_name).expect("auto pool warm");
        assert_eq!(
            snap1["peerV20"], true,
            "QUIC auth 200 must discover peerV20=true: {snap1}"
        );
        assert_eq!(
            snap1["peerV21"], true,
            "QUIC auth 200 must discover peerV21=true: {snap1}"
        );
        let hs1 = snap1["headstartMs"].as_u64().unwrap_or(0);
        assert!(
            (75..=800).contains(&hs1),
            "sampled headstart must stay in [75, 800]: {snap1}"
        );
        let fs_before = HaloTelemetry::global().fast_streams.load(Ordering::Relaxed);
        let fs_bytes_before = HaloTelemetry::global()
            .bytes_fast_stream
            .load(Ordering::Relaxed);
        assert_tcp_echo(&ob_auto, tcp_echo, b"v0200-warm-quic-fast-stream").await;
        assert!(
            HaloTelemetry::global().fast_streams.load(Ordering::Relaxed) > fs_before,
            "warm QUIC TCP must use 0xFE fast_streams"
        );
        assert!(
            HaloTelemetry::global()
                .bytes_fast_stream
                .load(Ordering::Relaxed)
                > fs_bytes_before,
            "warm QUIC TCP must account bytes_fast_stream"
        );

        // Cold UDP-only QUIC outbound succeeds without prior TCP stream
        let ob_udp_only = h.outbound(&format!(
            "name: halo-v0200-cold-udp\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: quic\nsni: localhost\nskip-cert-verify: true\n"
        ));
        assert_udp_echo(&ob_udp_only, udp_echo, b"v0200-cold-quic-udp").await;

        // Raw QUIC server auth barrier: open 0xFE fast stream BEFORE sending H3 auth stream
        let tls_cli = build_rustls_client_config(&TlsOptions {
            sni: "localhost".into(),
            alpn: vec!["h3".into()],
            skip_cert_verify: true,
        });
        let qcfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls_cli).unwrap()));
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(qcfg);
        let conn = ep
            .connect(SocketAddr::from(([127, 0, 0, 1], p_halo)), "localhost")
            .unwrap()
            .await
            .unwrap();
        let mut ekm = [0u8; 32];
        conn.export_keying_material(&mut ekm, EKM_LABEL, EKM_CTX)
            .unwrap();

        let (mut fsend, mut frecv) = conn.open_bi().await.unwrap();
        let mut fhdr = BytesMut::new();
        fhdr.put_u8(FAST_STREAM_MAGIC);
        fhdr.put_u8(FRAME_OPEN_TCP);
        fhdr.put_u8(0);
        TargetAddr::Ip(tcp_echo).write_socks5(&mut fhdr).unwrap();
        fhdr.extend_from_slice(b"pipelined-before-auth");
        fsend.write_all(&fhdr).await.unwrap();
        fsend.finish().unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;
        let (mut asend, mut arecv) = conn.open_bi().await.unwrap();
        let tok = encode_auth_token(&mk, &ekm, false);
        let mut abuf = encode_h3_halo_headers("localhost", &profile.default_path, &tok);
        encode_plain_frame(&mut abuf, FLAG_FIN, FRAME_FIN, 0, &[]);
        asend.write_all(&abuf).await.unwrap();
        asend.finish().unwrap();
        let ahdrs = read_h3_headers_map(&mut arecv, "v0200-raw-auth")
            .await
            .unwrap();
        assert_eq!(ahdrs.get(":status").map(String::as_str), Some("200"));
        assert_eq!(
            ahdrs.get("accept-ranges").map(String::as_str),
            Some("bytes")
        );

        let mut fgot = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), frecv.read_to_end(256))
            .await
            .unwrap()
            .unwrap()
            .into_iter()
            .for_each(|b| fgot.push(b));
        assert_eq!(
            &fgot, b"pipelined-before-auth",
            "0xFE stream opened before auth must succeed via HaloQuicConnAuth barrier"
        );
        conn.close(0u32.into(), b"done");

        // Unauthenticated 0xFE fast stream & unauthenticated aid=0 datagram must receive 0 bytes
        let unauth_conn = ep
            .connect(SocketAddr::from(([127, 0, 0, 1], p_halo)), "localhost")
            .unwrap()
            .await
            .unwrap();
        let dgrams = encode_halo_quic_dgrams(b"unauth-echo-probe", 0, 1, None, 1200).unwrap();
        for d in dgrams {
            let _ = unauth_conn.send_datagram(d);
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(250), unauth_conn.read_datagram())
                .await
                .is_err(),
            "unauthenticated aid=0 datagram must receive 0 responses"
        );
        let (mut usend, mut urecv) = unauth_conn.open_bi().await.unwrap();
        usend.write_all(&fhdr).await.unwrap();
        usend.finish().unwrap();
        if let Ok(Ok(bytes)) =
            tokio::time::timeout(Duration::from_secs(3), urecv.read_to_end(256)).await
        {
            assert!(
                bytes.is_empty(),
                "unauthenticated 0xFE stream must return 0 bytes, got {}",
                bytes.len()
            );
        }
        unauth_conn.close(0u32.into(), b"done");
        ep.close(0u32.into(), b"done");
    }

    // ==================== P0-2 & P1-4: H2 Fast-Lane Isolation, 0xFE Fast Stream & Legacy Framed Interop ====================
    {
        let h2_name = "halo-v0200-h2";
        let ob_h2 = h.outbound(&format!(
            "name: {h2_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: h2\nsni: localhost\nskip-cert-verify: true\n"
        ));

        // Stream #1 discovers peerV20=true; Stream #2 triggers prewarm & uses 0xFE fast stream
        assert_tcp_echo(&ob_h2, tcp_echo, b"v0200-h2-stream-1").await;
        let snap_h1 = find_halo_pool_snap(h2_name).expect("h2 pool registered");
        assert_eq!(
            snap_h1["peerV20"], true,
            "H2 stream #1 must discover peerV20=true: {snap_h1}"
        );

        let fs_before = HaloTelemetry::global().fast_streams.load(Ordering::Relaxed);
        let fs_bytes_before = HaloTelemetry::global()
            .bytes_fast_stream
            .load(Ordering::Relaxed);
        assert_tcp_echo(&ob_h2, tcp_echo, b"v0200-h2-fast-stream-2").await;
        assert!(
            HaloTelemetry::global().fast_streams.load(Ordering::Relaxed) >= fs_before + 2,
            "H2 stream #2 must use 0xFE fast stream on both client and server"
        );
        assert!(
            HaloTelemetry::global()
                .bytes_fast_stream
                .load(Ordering::Relaxed)
                > fs_bytes_before,
            "H2 0xFE fast stream must account bytes_fast_stream"
        );
        assert_udp_echo(&ob_h2, udp_echo, b"v0200-h2-fast-udp").await;

        // Wait for prewarmed 4 general + 1 fast_lane H2 connections
        let prewarm_dl = Instant::now() + Duration::from_secs(4);
        while Instant::now() < prewarm_dl {
            if let Some(s) = find_halo_pool_snap(h2_name) {
                if s["h2FastLane"] == true && s["h2Conns"].as_u64().unwrap_or(0) >= 5 {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let snap_pw = find_halo_pool_snap(h2_name).unwrap();
        assert_eq!(
            snap_pw["h2FastLane"], true,
            "expected h2FastLane prewarmed: {snap_pw}"
        );

        // Hold 4 active H2 streams (<128 KiB so h2BulkStreams == 0!) and verify a 5th short stream succeeds via fast_lane
        let meta_tcp = Metadata::from_target(Network::Tcp, "Test", None, TargetAddr::Ip(tcp_echo));
        let mut holders = Vec::with_capacity(4);
        for i in 0..4u8 {
            let mut s = ob_h2.dial_tcp(&meta_tcp).await.unwrap().stream;
            let msg = [b'H', i];
            s.write_all(&msg).await.unwrap();
            s.flush().await.unwrap();
            let mut got = [0u8; 2];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(got, msg);
            holders.push(s);
        }
        let snap_hold = find_halo_pool_snap(h2_name).unwrap();
        assert_eq!(snap_hold["h2ActiveStreams"].as_u64(), Some(4));
        assert_eq!(snap_hold["h2BulkStreams"].as_u64(), Some(0));
        assert_tcp_echo(&ob_h2, tcp_echo, b"v0200-h2-fastlane-before-bulk").await;
        drop(holders);

        // 4 MiB H2 upload + echo throughput sanity check (new 512 KiB send buf + 4 MiB server window)
        let ul_4m: Vec<u8> = (0..(4 * 1024 * 1024usize))
            .map(|i| ((i.wrapping_mul(131).wrapping_add(7)) & 0xff) as u8)
            .collect();
        assert_tcp_echo(&ob_h2, tcp_echo, &ul_4m).await;

        // Legacy framed HaloStream over raw H2 still interoperates 100% cleanly with 0.20.0 server
        let tcp = TcpStream::connect(("127.0.0.1", p_halo)).await.unwrap();
        let tls = connect_tls(
            tcp,
            &TlsOptions {
                sni: "localhost".into(),
                alpn: vec!["h2".into()],
                skip_cert_verify: true,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let mut ekm = [0u8; 32];
        tls.get_ref()
            .1
            .export_keying_material(&mut ekm, EKM_LABEL, Some(EKM_CTX))
            .unwrap();
        let (sender, h2_conn) = h2_client_handshake(tls, Duration::from_secs(5), "legacy h2")
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = h2_conn.await;
        });
        let mut cli = sender.ready().await.unwrap();
        let tok = encode_auth_token(&mk, &ekm, false);
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(format!("https://localhost{}", profile.default_path))
            .header("content-type", "application/octet-stream")
            .header("authorization", format!("Bearer {tok}"))
            .body(())
            .unwrap();
        let (resp, send) = cli.send_request(req, false).unwrap();
        let raw_h2 = H2Stream::from_client_parts(
            send,
            resp,
            Arc::new(std::sync::atomic::AtomicU64::new(0)),
            Arc::new(std::sync::atomic::AtomicUsize::new(1)),
        );
        let mut legacy = HaloStream::new_client(
            HaloOuter::Boxed(Box::new(raw_h2)),
            1,
            profile.clone(),
            BytesMut::new(),
            RespStripMode::None,
            0,
            TargetAddr::Ip(tcp_echo),
            false,
        );
        legacy.write_all(b"legacy-v0190-framed-h2").await.unwrap();
        legacy.flush().await.unwrap();
        let mut lgot = [0u8; 22];
        legacy.read_exact(&mut lgot).await.unwrap();
        assert_eq!(&lgot, b"legacy-v0190-framed-h2");
        let _ = legacy.shutdown().await;
    }

    // ==================== P1-3: TLS 1.3 Multi-Ticket Session Resumption ====================
    {
        let srv_cfg = build_rustls_server_config(&ServerTlsOptions {
            cert: None,
            key: None,
            self_signed: true,
            sni_hint: Some("resume.halo.test".into()),
            alpn: vec!["h2".into()],
            workdir: h._sdir.path().to_path_buf(),
            reload_interval_secs: 60,
        })
        .unwrap();
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let acc = TlsAcceptor::from(srv_cfg);
        let srv_task = tokio::spawn(async move {
            for _ in 0..3 {
                let (s, _) = ln.accept().await.unwrap();
                let mut tls = acc.accept(s).await.unwrap();
                let mut b = [0u8; 4];
                let _ = tls.read_exact(&mut b).await;
                let _ = tls.write_all(b"PONG").await;
                let _ = tls.flush().await;
                let _ = tls.shutdown().await;
            }
        });
        let opts = TlsOptions {
            sni: "resume.halo.test".into(),
            alpn: vec!["h2".into()],
            skip_cert_verify: true,
        };
        let mut kinds = Vec::new();
        for _ in 0..3 {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut tls = connect_tls(tcp, &opts, Duration::from_secs(5))
                .await
                .unwrap();
            tls.write_all(b"PING").await.unwrap();
            tls.flush().await.unwrap();
            let mut resp = [0u8; 4];
            tls.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp, b"PONG");
            kinds.push(tls.get_ref().1.handshake_kind());
            let _ = tls.shutdown().await;
        }
        srv_task.await.unwrap();
        assert_eq!(
            kinds[0],
            Some(rustls::HandshakeKind::Full),
            "1st TLS connection should be Full"
        );
        assert_eq!(
            kinds[1],
            Some(rustls::HandshakeKind::Resumed),
            "2nd TLS connection must resume via TLS 1.3 session ticket"
        );
        assert_eq!(
            kinds[2],
            Some(rustls::HandshakeKind::Resumed),
            "3rd TLS connection must resume via multi-ticket store"
        );
    }

    // ==================== P2-5: Authenticated aid=0 ECHO / PMTU Control Frame Across All Carriers ====================
    {
        let echo_tgt = TargetAddr::Ip(HALO_ECHO_TARGET);
        let echo_meta = Metadata::from_target(Network::Udp, "Test", None, echo_tgt.clone());
        let p_small: Vec<u8> = (0..64usize).map(|i| (i as u8) ^ 0x5A).collect();
        let p_1200: Vec<u8> = (0..1200usize)
            .map(|i| ((i * 37 + 11) & 0xff) as u8)
            .collect();
        let p_4096: Vec<u8> = (0..4096usize)
            .map(|i| ((i * 73 + 5) & 0xff) as u8)
            .collect();

        for (tag, extra) in [
            ("quic", "network: quic\nudp-relay-mode: quic"),
            ("h2", "network: h2"),
            ("tcp", "network: tcp\nflow: halo-splice"),
            ("auto", "network: auto"),
        ] {
            let ob = h.outbound(&format!(
                "name: halo-v0200-echo-{tag}\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nsni: localhost\nskip-cert-verify: true\n{extra}\n"
            ));
            // Discover peerV20 first via TCP echo on all carriers
            assert_tcp_echo(&ob, tcp_echo, format!("pre-echo-{tag}").as_bytes()).await;
            let snap = find_halo_pool_snap(&format!("halo-v0200-echo-{tag}")).unwrap();
            assert_eq!(
                snap["peerV20"], true,
                "carrier {tag} must discover peerV20=true: {snap}"
            );

            let relay = ob.dial_udp(&echo_meta).await.expect("dial_udp echo").conn;
            let opened_before = HaloTelemetry::global()
                .udp_sessions_opened
                .load(Ordering::Relaxed);
            let mut rbuf = vec![0u8; 8192];
            for payload in [&p_small, &p_1200, &p_4096] {
                relay.send_to(payload, &echo_tgt).await.unwrap();
                let (n, from) =
                    tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut rbuf))
                        .await
                        .expect("aid=0 echo timeout")
                        .unwrap();
                assert_eq!(from, echo_tgt, "carrier {tag} echo target mismatch");
                assert_eq!(
                    &rbuf[..n],
                    payload.as_slice(),
                    "carrier {tag} aid=0 echo payload ({}B) mismatch",
                    payload.len()
                );
            }
            assert_eq!(
                HaloTelemetry::global()
                    .udp_sessions_opened
                    .load(Ordering::Relaxed),
                opened_before,
                "carrier {tag}: aid=0 echo must not open server outbound UDP sessions"
            );
        }
    }

    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_v0201_bbr_policer_health_gating_hybrid_quic_udp_standby_and_bench_stream() {
    use bytes::BytesMut;
    #[cfg(feature = "bench")]
    use fletch::bench::run_bench_cmd;
    #[cfg(feature = "bench")]
    use fletch::cli::{BenchCommand, BenchLiveOpts};
    use fletch::common::stream::PrefixedStream;
    use fletch::transport::h2::{
        encode_h3_headers_frame, h2_client_handshake, h2_server_handshake, read_h3_headers_map,
        H2Stream,
    };
    #[cfg(feature = "bench")]
    use fletch::transport::halo::HALO_BENCH_TCP_TARGET;
    use fletch::transport::halo::{
        derive_master_key, read_initial_frame, HaloOuter, HaloProfile, HaloStream,
        FAST_STREAM_MAGIC, FRAME_OPEN_TCP,
    };
    use fletch::transport::tls::{
        build_rustls_client_config, build_rustls_server_config, connect_tls, ServerTlsOptions,
        TlsOptions,
    };
    use quinn::crypto::rustls::QuicClientConfig;
    use std::collections::HashMap;
    use std::time::Instant;
    use tokio::net::UdpSocket;

    async fn start_delayed_dual_proxy(
        up_port: u16,
        udp_one_way_ms: u64,
        tcp_connect_delay_ms: u64,
        sd: CancellationToken,
    ) -> u16 {
        let port = free_port();
        let tcp_ln = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let up_addr: SocketAddr = ([127, 0, 0, 1], up_port).into();
        {
            let sd_t = sd.clone();
            tokio::spawn(async move {
                loop {
                    let (mut cli, _) = tokio::select! {
                        _ = sd_t.cancelled() => break,
                        r = tcp_ln.accept() => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    let sd_c = sd_t.clone();
                    tokio::spawn(async move {
                        if tcp_connect_delay_ms > 0 {
                            tokio::select! {
                                _ = sd_c.cancelled() => return,
                                _ = tokio::time::sleep(Duration::from_millis(tcp_connect_delay_ms)) => {}
                            }
                        }
                        let Ok(mut srv) = TcpStream::connect(up_addr).await else {
                            return;
                        };
                        tokio::select! {
                            _ = sd_c.cancelled() => {}
                            _ = tokio::io::copy_bidirectional(&mut cli, &mut srv) => {}
                        }
                    });
                }
            });
        }

        let cli_sock = Arc::new(UdpSocket::bind(("127.0.0.1", port)).await.unwrap());
        {
            let sd_u = sd.clone();
            tokio::spawn(async move {
                let mut peers: HashMap<
                    SocketAddr,
                    tokio::sync::mpsc::UnboundedSender<(Instant, Vec<u8>)>,
                > = HashMap::new();
                let mut buf = vec![0u8; 65535];
                loop {
                    let (n, peer) = tokio::select! {
                        _ = sd_u.cancelled() => break,
                        r = cli_sock.recv_from(&mut buf) => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    let tx = if let Some(tx) = peers.get(&peer) {
                        tx.clone()
                    } else {
                        let up_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                        up_sock.connect(up_addr).await.unwrap();
                        let (c2s_tx, mut c2s_rx) =
                            tokio::sync::mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
                        let (s2c_tx, mut s2c_rx) =
                            tokio::sync::mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
                        peers.insert(peer, c2s_tx.clone());

                        let (up_send, sd_c2s) = (up_sock.clone(), sd_u.clone());
                        tokio::spawn(async move {
                            loop {
                                let (rel, pkt) = tokio::select! {
                                    _ = sd_c2s.cancelled() => break,
                                    r = c2s_rx.recv() => match r {
                                        Some(v) => v,
                                        None => break,
                                    }
                                };
                                let now = Instant::now();
                                if rel > now {
                                    tokio::select! {
                                        _ = sd_c2s.cancelled() => break,
                                        _ = tokio::time::sleep(rel - now) => {}
                                    }
                                }
                                let _ = up_send.send(&pkt).await;
                            }
                        });

                        let (cli_send, sd_s2c) = (cli_sock.clone(), sd_u.clone());
                        tokio::spawn(async move {
                            loop {
                                let (rel, pkt) = tokio::select! {
                                    _ = sd_s2c.cancelled() => break,
                                    r = s2c_rx.recv() => match r {
                                        Some(v) => v,
                                        None => break,
                                    }
                                };
                                let now = Instant::now();
                                if rel > now {
                                    tokio::select! {
                                        _ = sd_s2c.cancelled() => break,
                                        _ = tokio::time::sleep(rel - now) => {}
                                    }
                                }
                                let _ = cli_send.send_to(&pkt, peer).await;
                            }
                        });

                        let (up_rx, sd_rx) = (up_sock.clone(), sd_u.clone());
                        tokio::spawn(async move {
                            let mut rbuf = vec![0u8; 65535];
                            loop {
                                let rn = tokio::select! {
                                    _ = sd_rx.cancelled() => break,
                                    r = up_rx.recv(&mut rbuf) => match r {
                                        Ok(v) => v,
                                        Err(_) => break,
                                    }
                                };
                                let rel = Instant::now() + Duration::from_millis(udp_one_way_ms);
                                if s2c_tx.send((rel, rbuf[..rn].to_vec())).is_err() {
                                    break;
                                }
                            }
                        });

                        c2s_tx
                    };
                    let rel = Instant::now() + Duration::from_millis(udp_one_way_ms);
                    let _ = tx.send((rel, buf[..n].to_vec()));
                }
            });
        }
        port
    }

    init_crypto_provider();
    let bg_sd = CancellationToken::new();
    let halo_pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let mk = derive_master_key(&halo_pw);
    let profile = HaloProfile::from_master_key(&mk);

    let tcp_echo = start_tcp_echo_server().await;
    let udp_echo = start_udp_echo_server().await;
    let p_halo = free_port();
    let h = ServerTestHarness::start(&format!(
        r#"
log-level: silent
listeners:
  - name: halo-v0201
    type: halo
    listen: 127.0.0.1
    port: {p_halo}
    password: "{halo_pw}"
    self-signed: true
"#
    ))
    .await;

    // ==================== 1. peerV20/peerV21 Discovery, Decoy Stealth & 0.20.0 H2 Compat ====================
    {
        for (tag, extra) in [
            ("quic", "network: quic"),
            ("h2", "network: h2"),
            ("tcp", "network: tcp\nflow: halo-splice"),
        ] {
            let name = format!("halo-v0201-cap-{tag}");
            let ob = h.outbound(&format!(
                "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nsni: localhost\nskip-cert-verify: true\n{extra}\n"
            ));
            assert_tcp_echo(&ob, tcp_echo, format!("v0201-cap-{tag}").as_bytes()).await;
            let dl = Instant::now() + Duration::from_secs(2);
            let mut snap = find_halo_pool_snap(&name).expect("pool registered");
            while Instant::now() < dl && snap["peerV21"] != true {
                tokio::time::sleep(Duration::from_millis(15)).await;
                snap = find_halo_pool_snap(&name).expect("pool registered");
            }
            assert_eq!(
                snap["peerV20"], true,
                "carrier {tag} must report peerV20=true: {snap}"
            );
            assert_eq!(
                snap["peerV21"], true,
                "carrier {tag} must report peerV21=true: {snap}"
            );
        }

        // Unauthenticated HTTP/1.1 decoy omits accept-ranges & x-content-type-options
        {
            let tcp = TcpStream::connect(("127.0.0.1", p_halo)).await.unwrap();
            let mut tls = connect_tls(
                tcp,
                &TlsOptions {
                    sni: "localhost".into(),
                    alpn: vec!["http/1.1".into()],
                    skip_cert_verify: true,
                },
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            tls.flush().await.unwrap();
            let mut resp = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), tls.read_to_end(&mut resp))
                .await
                .unwrap()
                .unwrap();
            let head_end = resp
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("HTTP/1.1 decoy headers");
            let hdr_lc = String::from_utf8_lossy(&resp[..head_end]).to_ascii_lowercase();
            assert!(
                hdr_lc.starts_with("http/1.1 200"),
                "expected 200 decoy, got: {hdr_lc}"
            );
            assert!(
                !hdr_lc.contains("accept-ranges"),
                "HTTP/1.1 decoy must omit accept-ranges: {hdr_lc}"
            );
            assert!(
                !hdr_lc.contains("x-content-type-options"),
                "HTTP/1.1 decoy must omit x-content-type-options: {hdr_lc}"
            );
        }

        // Unauthenticated H2 decoy omits accept-ranges & x-content-type-options
        {
            let tcp = TcpStream::connect(("127.0.0.1", p_halo)).await.unwrap();
            let tls = connect_tls(
                tcp,
                &TlsOptions {
                    sni: "localhost".into(),
                    alpn: vec!["h2".into()],
                    skip_cert_verify: true,
                },
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            let (sender, h2_conn) = h2_client_handshake(tls, Duration::from_secs(5), "decoy h2")
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ = h2_conn.await;
            });
            let mut cli = sender.ready().await.unwrap();
            let req = http::Request::builder()
                .method(http::Method::GET)
                .uri("https://localhost/")
                .body(())
                .unwrap();
            let (resp_fut, _send) = cli.send_request(req, true).unwrap();
            let resp = tokio::time::timeout(Duration::from_secs(3), resp_fut)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp.status().as_u16(), 200);
            assert!(
                !resp.headers().contains_key("accept-ranges"),
                "H2 decoy must omit accept-ranges: {:?}",
                resp.headers()
            );
            assert!(
                !resp.headers().contains_key("x-content-type-options"),
                "H2 decoy must omit x-content-type-options: {:?}",
                resp.headers()
            );
        }

        // Unauthenticated H3 decoy omits accept-ranges & x-content-type-options
        {
            let tls_cli = build_rustls_client_config(&TlsOptions {
                sni: "localhost".into(),
                alpn: vec!["h3".into()],
                skip_cert_verify: true,
            });
            let qcfg =
                quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls_cli).unwrap()));
            let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            ep.set_default_client_config(qcfg);
            let conn = ep
                .connect(SocketAddr::from(([127, 0, 0, 1], p_halo)), "localhost")
                .unwrap()
                .await
                .unwrap();
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            let req = encode_h3_headers_frame(
                &[0, 0],
                &[
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":authority", "localhost"),
                    (":path", "/"),
                ],
            );
            send.write_all(&req).await.unwrap();
            send.finish().unwrap();
            let hdrs = tokio::time::timeout(
                Duration::from_secs(3),
                read_h3_headers_map(&mut recv, "decoy-h3"),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(hdrs.get(":status").map(String::as_str), Some("200"));
            assert!(
                !hdrs.contains_key("accept-ranges"),
                "H3 decoy must omit accept-ranges: {hdrs:?}"
            );
            assert!(
                !hdrs.contains_key("x-content-type-options"),
                "H3 decoy must omit x-content-type-options: {hdrs:?}"
            );
            conn.close(0u32.into(), b"done");
            ep.close(0u32.into(), b"done");
        }

        // Backward compatibility: mock 0.20.0 H2 server (accept-ranges only, no x-content-type-options)
        {
            let srv_cfg = build_rustls_server_config(&ServerTlsOptions {
                cert: None,
                key: None,
                self_signed: true,
                sni_hint: Some("localhost".into()),
                alpn: vec!["h2".into()],
                workdir: h._sdir.path().to_path_buf(),
                reload_interval_secs: 60,
            })
            .unwrap();
            let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mock_port = ln.local_addr().unwrap().port();
            let acc = TlsAcceptor::from(srv_cfg);
            let sd_m = bg_sd.clone();
            let prof_m = profile.clone();
            tokio::spawn(async move {
                loop {
                    let (tcp, _) = tokio::select! {
                        _ = sd_m.cancelled() => break,
                        r = ln.accept() => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    let (acc_c, prof_c) = (acc.clone(), prof_m.clone());
                    tokio::spawn(async move {
                        let Ok(tls) = acc_c.accept(tcp).await else {
                            return;
                        };
                        let Ok(mut h2_conn) =
                            h2_server_handshake(tls, Duration::from_secs(5), "mock v20 h2").await
                        else {
                            return;
                        };
                        while let Some(Ok((req, mut respond))) = h2_conn.accept().await {
                            let resp = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/octet-stream")
                                .header("cache-control", "no-store")
                                .header("accept-ranges", "bytes")
                                .body(())
                                .unwrap();
                            let Ok(send) = respond.send_response(resp, false) else {
                                continue;
                            };
                            let mut h2s = H2Stream::from_server_parts(send, req.into_body(), false);
                            let p = prof_c.clone();
                            tokio::spawn(async move {
                                let mut pre = BytesMut::with_capacity(256);
                                if h2s.read_buf(&mut pre).await.unwrap_or(0) == 0 {
                                    return;
                                }
                                if pre[0] == FAST_STREAM_MAGIC {
                                    let mut pr = PrefixedStream::new(pre[1..].to_vec(), h2s);
                                    if pr.read_u8().await.ok() != Some(FRAME_OPEN_TCP) {
                                        return;
                                    }
                                    if pr.read_u8().await.is_err()
                                        || TargetAddr::read_socks5(&mut pr).await.is_err()
                                    {
                                        return;
                                    }
                                    let mut buf = [0u8; 1024];
                                    while let Ok(n) = pr.read(&mut buf).await {
                                        if n == 0
                                            || pr.write_all(&buf[..n]).await.is_err()
                                            || pr.flush().await.is_err()
                                        {
                                            break;
                                        }
                                    }
                                } else {
                                    let Ok((_fl, ft, sid, body)) =
                                        read_initial_frame(&mut h2s, &mut pre).await
                                    else {
                                        return;
                                    };
                                    if ft != FRAME_OPEN_TCP || body.len() < 2 {
                                        return;
                                    }
                                    let Ok((_, alen)) = TargetAddr::parse_socks5_slice(&body[1..])
                                    else {
                                        return;
                                    };
                                    let mut hs = HaloStream::new_server(
                                        HaloOuter::Boxed(Box::new(h2s)),
                                        sid,
                                        p,
                                        pre,
                                        body[1 + alen..].to_vec(),
                                        false,
                                    );
                                    let mut buf = [0u8; 1024];
                                    while let Ok(n) = hs.read(&mut buf).await {
                                        if n == 0
                                            || hs.write_all(&buf[..n]).await.is_err()
                                            || hs.flush().await.is_err()
                                        {
                                            break;
                                        }
                                    }
                                }
                            });
                        }
                    });
                }
            });

            let compat_name = "halo-v0201-compat-v20";
            let ob_compat = h.outbound(&format!(
                "name: {compat_name}\ntype: halo\nserver: 127.0.0.1\nport: {mock_port}\npassword: \"{halo_pw}\"\nnetwork: h2\nsni: localhost\nskip-cert-verify: true\n"
            ));
            assert_tcp_echo(&ob_compat, tcp_echo, b"v20-compat-framed-1").await;
            let snap_c1 = find_halo_pool_snap(compat_name).unwrap();
            assert_eq!(
                snap_c1["peerV20"], true,
                "mock 0.20.0 H2 peer must set peerV20=true: {snap_c1}"
            );
            assert_eq!(
                snap_c1["peerV21"], false,
                "mock 0.20.0 H2 peer without x-content-type-options must keep peerV21=false: {snap_c1}"
            );
            assert_tcp_echo(&ob_compat, tcp_echo, b"v20-compat-fast-2").await;
            let snap_c2 = find_halo_pool_snap(compat_name).unwrap();
            assert_eq!(snap_c2["peerV20"], true);
            assert_eq!(snap_c2["peerV21"], false);
        }
    }

    // ==================== 2. Authenticated HALO_BENCH_TCP_TARGET & Offline BenchCommand::Live ====================
    #[cfg(feature = "bench")]
    {
        let p_offline = free_port();
        let h_offline = ServerTestHarness::start(&format!(
            r#"
log-level: silent
listeners:
  - name: halo-v0201-offline
    type: halo
    listen: 127.0.0.1
    port: {p_offline}
    password: "{halo_pw}"
    self-signed: true
rules:
  - MATCH,REJECT
"#
        ))
        .await;

        let meta_bench = Metadata::from_target(
            Network::Tcp,
            "BenchTest",
            None,
            TargetAddr::Ip(HALO_BENCH_TCP_TARGET),
        );
        for (tag, extra) in [
            ("quic", "network: quic"),
            ("h2", "network: h2"),
            ("tcp", "network: tcp\nflow: halo-splice"),
        ] {
            let ob = h_offline.outbound(&format!(
                "name: halo-v0201-bench-{tag}\ntype: halo\nserver: 127.0.0.1\nport: {p_offline}\npassword: \"{halo_pw}\"\nsni: localhost\nskip-cert-verify: true\n{extra}\n"
            ));

            // GET /generate_204 -> 204
            let mut s204 = ob.dial_tcp(&meta_bench).await.unwrap().stream;
            s204.write_all(
                b"GET /generate_204 HTTP/1.1\r\nHost: 198.18.0.0:1\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            s204.flush().await.unwrap();
            let mut r204 = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), s204.read_to_end(&mut r204))
                .await
                .unwrap()
                .unwrap();
            let e204 = r204
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("204 header");
            assert!(
                r204[..e204].starts_with(b"HTTP/1.1 204"),
                "carrier {tag}: expected 204, got {:?}",
                String::from_utf8_lossy(&r204[..e204])
            );
            assert!(
                r204[e204 + 4..].is_empty(),
                "carrier {tag}: 204 body must be empty"
            );

            // GET /__down?bytes=262144 -> 200 + exact 262,144 bytes
            let mut sdl = ob.dial_tcp(&meta_bench).await.unwrap().stream;
            sdl.write_all(
                b"GET /__down?bytes=262144 HTTP/1.1\r\nHost: 198.18.0.0:1\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            sdl.flush().await.unwrap();
            let mut rdl = Vec::with_capacity(262_144 + 256);
            tokio::time::timeout(Duration::from_secs(5), sdl.read_to_end(&mut rdl))
                .await
                .unwrap()
                .unwrap();
            let edl = rdl
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("DL header");
            assert!(
                rdl[..edl].starts_with(b"HTTP/1.1 200"),
                "carrier {tag}: expected 200 for /__down"
            );
            assert_eq!(
                rdl.len() - (edl + 4),
                262_144,
                "carrier {tag}: /__down body length mismatch"
            );

            // POST /__up (131,072 bytes) -> 200 "ok"
            let mut sul = ob.dial_tcp(&meta_bench).await.unwrap().stream;
            sul.write_all(
                b"POST /__up HTTP/1.1\r\nHost: 198.18.0.0:1\r\nContent-Length: 131072\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let body = vec![0x5Au8; 131_072];
            sul.write_all(&body).await.unwrap();
            sul.flush().await.unwrap();
            let mut rul = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), sul.read_to_end(&mut rul))
                .await
                .unwrap()
                .unwrap();
            let eul = rul
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("UL header");
            assert!(
                rul[..eul].starts_with(b"HTTP/1.1 200"),
                "carrier {tag}: expected 200 for /__up"
            );
            assert_eq!(
                &rul[eul + 4..],
                b"ok",
                "carrier {tag}: /__up body must be 'ok'"
            );
        }

        // Offline BenchCommand::Live (quick: true) across all 5 modes via default Cloudflare URLs -> 198.18.0.0:1 / :0
        let live_url = format!(
            "halo://{halo_pw}@127.0.0.1:{p_offline}?sni=localhost&insecure=1#offline-v0201"
        );
        let rep = run_bench_cmd(BenchCommand::Live(BenchLiveOpts {
            config: None,
            url: Some(live_url),
            node: None,
            all_nodes: false,
            matrix: None,
            quick: true,
            heavy: false,
            verbose: false,
            dl_url: "https://speed.cloudflare.com/__down?bytes=2097152".into(),
            ul_url: "https://speed.cloudflare.com/__up".into(),
            ping_url: "http://cp.cloudflare.com/generate_204".into(),
            udp_target: "1.1.1.1:53".into(),
            dl_bytes: None,
            ul_bytes: None,
            udp_count: None,
            rounds: None,
            json_out: None,
            md_out: None,
            baseline: None,
        }))
        .await
        .expect("offline BenchCommand::Live must succeed")
        .expect("BenchCommand::Live must return BenchReport");

        let expected_modes = ["auto", "hybrid", "quic", "h2", "tcp"];
        assert_eq!(
            rep.rows.len(),
            expected_modes.len(),
            "expected all 5 modes in live report: {:?}",
            rep.rows.iter().map(|r| &r.mode_tag).collect::<Vec<_>>()
        );
        for mode in expected_modes {
            let r = rep
                .rows
                .iter()
                .find(|r| r.mode_tag == mode)
                .unwrap_or_else(|| panic!("missing mode '{mode}' in live report"));
            assert_eq!(
                r.status, "ok",
                "offline mode '{mode}' must finish ok, errors={:?}",
                r.errors
            );
            assert!(
                r.errors.is_empty(),
                "offline mode '{mode}' had unexpected errors: {:?}",
                r.errors
            );
            assert!(
                r.cold_ttfb_ms.is_some(),
                "offline mode '{mode}' missing cold_ttfb_ms"
            );
            assert!(
                r.dl_1x_mbps > 0.0,
                "offline mode '{mode}' dl_1x_mbps must be > 0"
            );
            assert!(
                r.dl_4x_mbps > 0.0,
                "offline mode '{mode}' dl_4x_mbps must be > 0"
            );
            assert!(
                r.ul_1x_mbps > 0.0,
                "offline mode '{mode}' ul_1x_mbps must be > 0"
            );
            assert!(
                r.udp_idle.large_ok,
                "offline mode '{mode}' udp_idle.large_ok must be true"
            );
            assert_eq!(
                r.halo_pool.as_ref().and_then(|p| p["peerV21"].as_bool()),
                Some(true),
                "offline mode '{mode}' must detect peerV21=true"
            );
        }

        h_offline.shutdown().await;
    }

    #[cfg(not(feature = "bench"))]
    {
        let p_offline = free_port();
        let h_offline = ServerTestHarness::start(&format!(
            r#"
log-level: silent
listeners:
  - name: halo-v0201-no-bench
    type: halo
    listen: 127.0.0.1
    port: {p_offline}
    password: "{halo_pw}"
    self-signed: true
rules:
  - MATCH,REJECT
"#
        ))
        .await;
        let ob = h_offline.outbound(&format!(
            "name: halo-v0201-no-bench-cli\ntype: halo\nserver: 127.0.0.1\nport: {p_offline}\npassword: \"{halo_pw}\"\nsni: localhost\nskip-cert-verify: true\nnetwork: h2\n"
        ));
        let bench_addr: SocketAddr = "198.18.0.0:1".parse().unwrap();
        assert_tcp_closed_or_err(&ob, bench_addr).await;
        h_offline.shutdown().await;
    }

    // ==================== 3. High-RTT Dynamic Headstart (<=800ms) & Background QUIC Harvest ====================
    {
        // (3a) ~360ms UDP RTT + 500ms delayed TCP connect -> QUIC wins at ~360ms, scaling headstartMs into (350, 800]
        let p_hirtt = start_delayed_dual_proxy(p_halo, 180, 500, bg_sd.clone()).await;
        let hirtt_name = "halo-v0201-hirtt";
        let ob_hirtt = h.outbound(&format!(
            "name: {hirtt_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_hirtt}\npassword: \"{halo_pw}\"\nnetwork: auto\nsni: localhost\nskip-cert-verify: true\n"
        ));
        let snap0 = find_halo_pool_snap(hirtt_name).unwrap();
        assert_eq!(snap0["headstartMs"].as_u64(), Some(220));
        assert_tcp_echo(&ob_hirtt, tcp_echo, b"v0201-hi-rtt-1").await;
        let snap1 = find_halo_pool_snap(hirtt_name).unwrap();
        let q_ewma = snap1["quicEwmaMs"].as_u64().unwrap_or(0);
        let hs = snap1["headstartMs"].as_u64().unwrap_or(0);
        assert!(
            q_ewma >= 250,
            "expected quicEwmaMs >= 250 under ~360ms RTT: {snap1}"
        );
        assert!(
            hs > 350 && hs <= 800,
            "high-RTT dynamic headstartMs must scale into (350, 800], got {hs}: {snap1}"
        );
        assert_eq!(snap1["cooldownRemMs"].as_u64(), Some(0));

        // (3b) Cold-race H2 win (~230ms) while QUIC (~320ms) finishes in background harvest -> quicGeneralConns >= 1 & cooldownRemMs == 0
        let p_harvest = start_delayed_dual_proxy(p_halo, 160, 0, bg_sd.clone()).await;
        let harv_name = "halo-v0201-harvest";
        let ob_harv = h.outbound(&format!(
            "name: {harv_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_harvest}\npassword: \"{halo_pw}\"\nnetwork: auto\nsni: localhost\nskip-cert-verify: true\n"
        ));
        assert_tcp_echo(&ob_harv, tcp_echo, b"v0201-harvest-1").await;
        let snap_h0 = find_halo_pool_snap(harv_name).unwrap();
        assert_eq!(
            snap_h0["lastReason"], "fallback-race-win",
            "H2 must win cold race when QUIC RTT (~320ms) exceeds 220ms headstart: {snap_h0}"
        );
        let dl = Instant::now() + Duration::from_secs(3);
        let mut harvested = false;
        while Instant::now() < dl {
            if let Some(s) = find_halo_pool_snap(harv_name) {
                if s["quicGeneralConns"].as_u64().unwrap_or(0) >= 1 {
                    harvested = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let snap_h1 = find_halo_pool_snap(harv_name).unwrap();
        assert!(
            harvested,
            "background QUIC harvest must populate quicGeneralConns >= 1: {snap_h1}"
        );
        assert_eq!(
            snap_h1["cooldownRemMs"].as_u64(),
            Some(0),
            "timely background QUIC harvest must NOT impose 10s SlowRace cooldown: {snap_h1}"
        );
        assert_eq!(snap_h1["consecQuicFails"].as_u64(), Some(0));
        assert_tcp_echo(&ob_harv, tcp_echo, b"v0201-harvest-2").await;
        let snap_h2 = find_halo_pool_snap(harv_name).unwrap();
        assert_eq!(
            snap_h2["lastReason"], "quic-live-pool",
            "subsequent dial must reuse harvested QUIC pool: {snap_h2}"
        );
    }

    // ==================== 4. Hybrid QUIC Stream-UDP + Clean H2 fast_lane Failover ====================
    {
        let (p_q, p_h2) = (free_port(), free_port());
        let h_q = start_halo_single_listener(p_q, &halo_pw, "quic").await;
        let h_h2 = start_halo_single_listener(p_h2, &halo_pw, "h2").await;
        let proxy = SplitHaloFaultProxy::start(p_q, p_h2).await;

        let hyb_name = "halo-v0201-hybrid";
        let ob_hyb = h_h2.outbound(&format!(
            "name: {hyb_name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{halo_pw}\"\nnetwork: auto\nudp-relay-mode: stream\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));

        // Warm QUIC pool via TCP; verify 0 H2 connections opened
        assert_tcp_echo(&ob_hyb, tcp_echo, b"v0201-hybrid-warm").await;
        let snap_w = find_halo_pool_snap(hyb_name).unwrap();
        assert!(
            snap_w["quicGeneralConns"].as_u64().unwrap_or(0) >= 1,
            "hybrid must warm QUIC pool: {snap_w}"
        );
        assert_eq!(snap_w["h2Conns"].as_u64(), Some(0));

        // Dial Stream-UDP while QUIC is healthy -> stays on QUIC Stream-UDP with 0 H2 dials & 0% loss
        let target = TargetAddr::Ip(udp_echo);
        let udp_meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
        let h2_before = halo_h2_dials_count();
        let relay = ob_hyb.dial_udp(&udp_meta).await.unwrap().conn;
        let mut ubuf = [0u8; 2048];
        for i in 0u32..10 {
            let msg = format!("HYB-QUIC-STREAM:{i:02}");
            relay.send_to(msg.as_bytes(), &target).await.unwrap();
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut ubuf))
                    .await
                    .expect("hybrid QUIC stream-UDP echo timeout")
                    .unwrap();
            assert_eq!(from, target);
            assert_eq!(&ubuf[..n], msg.as_bytes());
        }
        assert_eq!(
            halo_h2_dials_count(),
            h2_before,
            "warm healthy hybrid stream-UDP must open 0 H2 connections"
        );
        assert_eq!(
            find_halo_pool_snap(hyb_name).unwrap()["h2Conns"].as_u64(),
            Some(0)
        );

        // Shut down QUIC listener & block UDP -> same HybridStreamUdpRelay fails over cleanly to H2 fast_lane
        h_q.shutdown().await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        proxy.set_udp_mode(TEST_UDP_DROP_ALL);
        for i in 0u32..5 {
            let msg = format!("HYB-H2-FAILOVER:{i:02}");
            relay.send_to(msg.as_bytes(), &target).await.unwrap();
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut ubuf))
                    .await
                    .expect("hybrid H2 failover echo timeout")
                    .unwrap();
            assert_eq!(from, target);
            assert_eq!(&ubuf[..n], msg.as_bytes());
        }
        let snap_fb = find_halo_pool_snap(hyb_name).unwrap();
        assert!(
            halo_h2_dials_count() > h2_before,
            "hybrid failover must dial H2: {snap_fb}"
        );
        assert_eq!(
            snap_fb["h2FastLane"], true,
            "hybrid failover must populate H2 fast_lane: {snap_fb}"
        );
        assert!(snap_fb["h2Conns"].as_u64().unwrap_or(0) >= 1);

        // Mode 4 cold stream-UDP while UDP is blocked still immediately dials H2
        let h2_cold_before = halo_h2_dials_count();
        let ob_cold = h_h2.outbound(&format!(
            "name: halo-v0201-hybrid-cold\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{halo_pw}\"\nnetwork: auto\nudp-relay-mode: stream\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let r_cold = ob_cold.dial_udp(&udp_meta).await.unwrap().conn;
        assert!(
            halo_h2_dials_count() > h2_cold_before,
            "cold hybrid stream-UDP with UDP blocked must immediately dial H2"
        );
        r_cold.send_to(b"HYB-COLD-H2", &target).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), r_cold.recv_from(&mut ubuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&ubuf[..n], b"HYB-COLD-H2");

        drop(relay);
        drop(r_cold);
        proxy.stop();
        h_h2.shutdown().await;
    }

    // ==================== 5. [tcp] (halo-splice) Standby Pool Proactive Replenishment (Max=6) ====================
    {
        let tcp_name = "halo-v0201-tcp-standby";
        let ob_tcp = h.outbound(&format!(
            "name: {tcp_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: tcp\nflow: halo-splice\nsni: localhost\nskip-cert-verify: true\n"
        ));
        assert_tcp_echo(&ob_tcp, tcp_echo, b"v0201-standby-warm").await;
        let dl = Instant::now() + Duration::from_secs(4);
        let mut standby = 0u64;
        while Instant::now() < dl {
            if let Some(s) = find_halo_pool_snap(tcp_name) {
                standby = s["tcpStandbyConns"].as_u64().unwrap_or(0);
                if standby >= 5 {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let snap_sb1 = find_halo_pool_snap(tcp_name).unwrap();
        assert!(
            (5..=6).contains(&standby),
            "tcp standby pool must proactively replenish to [5, 6] (TCP_STANDBY_MAX=6): {snap_sb1}"
        );

        // Consume 2 standby conns (dropping to <= TCP_STANDBY_LOW_WATERMARK=4) and confirm re-replenishment
        assert_tcp_echo(&ob_tcp, tcp_echo, b"v0201-standby-use-1").await;
        assert_tcp_echo(&ob_tcp, tcp_echo, b"v0201-standby-use-2").await;
        let dl2 = Instant::now() + Duration::from_secs(4);
        let mut standby2 = 0u64;
        while Instant::now() < dl2 {
            if let Some(s) = find_halo_pool_snap(tcp_name) {
                standby2 = s["tcpStandbyConns"].as_u64().unwrap_or(0);
                if standby2 >= 5 {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let snap_sb2 = find_halo_pool_snap(tcp_name).unwrap();
        assert!(
            (5..=6).contains(&standby2),
            "tcp standby pool must replenish back to [5, 6] after dropping <= low watermark 4: {snap_sb2}"
        );
    }

    bg_sd.cancel();
    h.shutdown().await;
}

async fn start_ecmp_udp_proxy<F>(up_port: u16, delay_for_idx: F, sd: CancellationToken) -> u16
where
    F: Fn(usize) -> u64 + Send + Sync + 'static,
{
    use std::collections::HashMap;
    use std::time::Instant;
    use tokio::net::UdpSocket;

    type DelayedPktTx = tokio::sync::mpsc::UnboundedSender<(Instant, Vec<u8>)>;
    let cli_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let port = cli_sock.local_addr().unwrap().port();
    let up_addr: SocketAddr = ([127, 0, 0, 1], up_port).into();
    let delay_fn = Arc::new(delay_for_idx);
    tokio::spawn(async move {
        let mut peers: HashMap<SocketAddr, (u64, DelayedPktTx)> = HashMap::new();
        let mut next_idx = 0usize;
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, peer) = tokio::select! {
                _ = sd.cancelled() => break,
                r = cli_sock.recv_from(&mut buf) => match r {
                    Ok(v) => v,
                    Err(_) => break,
                }
            };
            let (one_way_ms, tx) = if let Some((ms, tx)) = peers.get(&peer) {
                (*ms, tx.clone())
            } else {
                let one_way_ms = delay_fn(next_idx);
                next_idx += 1;
                let up_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                up_sock.connect(up_addr).await.unwrap();
                let (c2s_tx, mut c2s_rx) =
                    tokio::sync::mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
                let (s2c_tx, mut s2c_rx) =
                    tokio::sync::mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
                peers.insert(peer, (one_way_ms, c2s_tx.clone()));

                let (up_send, sd_c2s) = (up_sock.clone(), sd.clone());
                tokio::spawn(async move {
                    loop {
                        let (rel, pkt) = tokio::select! {
                            _ = sd_c2s.cancelled() => break,
                            r = c2s_rx.recv() => match r {
                                Some(v) => v,
                                None => break,
                            }
                        };
                        if one_way_ms > 0 {
                            let now = Instant::now();
                            if rel > now {
                                tokio::select! {
                                    _ = sd_c2s.cancelled() => break,
                                    _ = tokio::time::sleep(rel - now) => {}
                                }
                            }
                        }
                        let _ = up_send.send(&pkt).await;
                    }
                });

                let (cli_send, sd_s2c) = (cli_sock.clone(), sd.clone());
                tokio::spawn(async move {
                    loop {
                        let (rel, pkt) = tokio::select! {
                            _ = sd_s2c.cancelled() => break,
                            r = s2c_rx.recv() => match r {
                                Some(v) => v,
                                None => break,
                            }
                        };
                        if one_way_ms > 0 {
                            let now = Instant::now();
                            if rel > now {
                                tokio::select! {
                                    _ = sd_s2c.cancelled() => break,
                                    _ = tokio::time::sleep(rel - now) => {}
                                }
                            }
                        }
                        let _ = cli_send.send_to(&pkt, peer).await;
                    }
                });

                let (up_rx, sd_rx) = (up_sock.clone(), sd.clone());
                tokio::spawn(async move {
                    let mut rbuf = vec![0u8; 65535];
                    loop {
                        let rn = tokio::select! {
                            _ = sd_rx.cancelled() => break,
                            r = up_rx.recv(&mut rbuf) => match r {
                                Ok(v) => v,
                                Err(_) => break,
                            }
                        };
                        let rel = if one_way_ms > 0 {
                            Instant::now() + Duration::from_millis(one_way_ms)
                        } else {
                            Instant::now()
                        };
                        if s2c_tx.send((rel, rbuf[..rn].to_vec())).is_err() {
                            break;
                        }
                    }
                });

                (one_way_ms, c2s_tx)
            };
            let rel = if one_way_ms > 0 {
                Instant::now() + Duration::from_millis(one_way_ms)
            } else {
                Instant::now()
            };
            let _ = tx.send((rel, buf[..n].to_vec()));
        }
    });
    port
}

async fn bench_204(ob: &Arc<dyn OutboundHandler>, target: SocketAddr) {
    let meta = Metadata::from_target(Network::Tcp, "Bench204", None, TargetAddr::Ip(target));
    let mut s = ob.dial_tcp(&meta).await.expect("bench 204 dial").stream;
    let req = format!("GET /generate_204 HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.expect("bench 204 write");
    s.flush().await.expect("bench 204 flush");
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut resp))
        .await
        .expect("bench 204 timeout")
        .expect("bench 204 read");
    let end = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("204 header end");
    assert!(
        resp[..end].starts_with(b"HTTP/1.1 204"),
        "expected 204, got {:?}",
        String::from_utf8_lossy(&resp[..end])
    );
    assert!(resp[end + 4..].is_empty(), "204 body must be empty");
}

async fn bench_down(ob: &Arc<dyn OutboundHandler>, target: SocketAddr, bytes: usize) {
    let meta = Metadata::from_target(Network::Tcp, "BenchDown", None, TargetAddr::Ip(target));
    let mut s = ob.dial_tcp(&meta).await.expect("bench down dial").stream;
    let req = format!(
        "GET /__down?bytes={bytes} HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.expect("bench down write");
    s.flush().await.expect("bench down flush");
    let mut hdr = Vec::with_capacity(512);
    let mut tmp = vec![0u8; 64 * 1024];
    let mut body_len = 0usize;
    let mut hdr_done = false;
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let n = s.read(&mut tmp).await.expect("bench down read");
            if n == 0 {
                break;
            }
            if !hdr_done {
                hdr.extend_from_slice(&tmp[..n]);
                if let Some(pos) = hdr.windows(4).position(|w| w == b"\r\n\r\n") {
                    assert!(
                        hdr[..pos].starts_with(b"HTTP/1.1 200"),
                        "expected 200 for /__down, got {:?}",
                        String::from_utf8_lossy(&hdr[..pos])
                    );
                    let rem = &hdr[pos + 4..];
                    assert!(
                        rem.iter().all(|&b| b == 0x42),
                        "bench down initial body byte mismatch"
                    );
                    body_len += rem.len();
                    hdr_done = true;
                }
            } else {
                assert!(
                    tmp[..n].iter().all(|&b| b == 0x42),
                    "bench down body byte mismatch"
                );
                body_len += n;
            }
        }
    })
    .await
    .expect("bench down timeout");
    assert!(hdr_done, "missing HTTP header in /__down response");
    assert_eq!(body_len, bytes, "bench down body length mismatch");
}

async fn bench_up(ob: &Arc<dyn OutboundHandler>, target: SocketAddr, bytes: usize) {
    let meta = Metadata::from_target(Network::Tcp, "BenchUp", None, TargetAddr::Ip(target));
    let mut s = ob.dial_tcp(&meta).await.expect("bench up dial").stream;
    let hdr = format!(
        "POST /__up HTTP/1.1\r\nHost: {target}\r\nContent-Length: {bytes}\r\nConnection: close\r\n\r\n"
    );
    s.write_all(hdr.as_bytes()).await.expect("bench up hdr");
    let chunk = vec![0x5Au8; 64 * 1024];
    let mut rem = bytes;
    while rem > 0 {
        let take = rem.min(chunk.len());
        s.write_all(&chunk[..take]).await.expect("bench up body");
        rem -= take;
    }
    s.flush().await.expect("bench up flush");
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), s.read_to_end(&mut resp))
        .await
        .expect("bench up timeout")
        .expect("bench up read");
    let end = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("up header end");
    assert!(
        resp[..end].starts_with(b"HTTP/1.1 200"),
        "expected 200 for /__up, got {:?}",
        String::from_utf8_lossy(&resp[..end])
    );
    assert_eq!(&resp[end + 4..], b"ok", "expected 'ok' from /__up");
}

async fn duplex_echo_split(
    rd: &mut (impl tokio::io::AsyncRead + Unpin),
    wr: &mut (impl tokio::io::AsyncWrite + Unpin),
    payload: &[u8],
) {
    let mut got = vec![0u8; payload.len()];
    let w_fut = async {
        wr.write_all(payload).await?;
        wr.flush().await
    };
    let r_fut = async {
        rd.read_exact(&mut got).await?;
        Ok::<_, std::io::Error>(())
    };
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(w_fut, r_fut)
    })
    .await
    .expect("duplex echo timeout")
    .expect("duplex echo io");
    assert_eq!(got, payload, "duplex echo byte-for-byte mismatch");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_v0210_quic_0rtt_resumption_replay_and_1rtt_fallback() {
    use fletch::transport::halo::{
        derive_0rtt_bind_key, derive_master_key, encode_0rtt_auth_token_at, encode_auth_token_at,
        HaloServerAuth, HaloTelemetry, AUTH_MODE_0RTT, AUTH_MODE_EKM,
    };
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    init_crypto_provider();
    let halo_pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let mk = derive_master_key(&halo_pw);

    let tcp_echo = start_tcp_echo_server().await;
    let udp_echo = start_udp_echo_server().await;
    let bench_sd = CancellationToken::new();
    let http_bench = start_local_http_bench_server(bench_sd.clone()).await;

    // ==================== (a) QUIC 0-RTT Resumption, Anti-Replay & Seamless 1-RTT Fallback ====================
    let zr_sni = "zr-v0210.halo.test";
    let p_a = free_port();
    let h_a = ServerTestHarness::start(&format!(
        r#"
log-level: silent
listeners:
  - name: halo-v0210-zr-a
    type: halo
    listen: 127.0.0.1
    port: {p_a}
    password: "{halo_pw}"
    servername: "{zr_sni}"
    self-signed: true
    udp: true
"#
    ))
    .await;

    let ob_a1 = h_a.outbound(&format!(
            "name: halo-v0210-0rtt-warm\ntype: halo\nserver: 127.0.0.1\nport: {p_a}\npassword: \"{halo_pw}\"\nnetwork: quic\nsni: {zr_sni}\nskip-cert-verify: true\nudp: true\n"
        ));
    assert_tcp_echo(&ob_a1, tcp_echo, b"v0210-0rtt-warmup").await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    let tel = HaloTelemetry::global();
    let zr_srv_before = tel.zero_rtt_accepted.load(Ordering::Relaxed);
    let perf_before = tel.performance_json()["quicZeroRttAccepted"]
        .as_u64()
        .unwrap_or(0);

    let ob_a2_name = "halo-v0210-0rtt-resumed";
    let ob_a2 = h_a.outbound(&format!(
            "name: {ob_a2_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_a}\npassword: \"{halo_pw}\"\nnetwork: quic\nsni: {zr_sni}\nskip-cert-verify: true\nudp: true\n"
        ));
    assert_tcp_echo(&ob_a2, tcp_echo, b"v0210-0rtt-resumed-echo").await;
    bench_204(&ob_a2, http_bench).await;
    bench_sd.cancel();

    let dl = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl && tel.zero_rtt_accepted.load(Ordering::Relaxed) <= zr_srv_before {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let snap_zr = find_halo_pool_snap(ob_a2_name).expect("0-RTT pool snapshot");
    assert!(
        snap_zr["quicZeroRttConns"].as_u64().unwrap_or(0) >= 1,
        "resumed QUIC outbound must report quicZeroRttConns >= 1: {snap_zr}"
    );
    assert!(
        tel.zero_rtt_accepted.load(Ordering::Relaxed) > zr_srv_before,
        "HaloTelemetry::zero_rtt_accepted must increase on 0-RTT resumption"
    );
    assert!(
        tel.performance_json()["quicZeroRttAccepted"]
            .as_u64()
            .unwrap_or(0)
            > perf_before,
        "performance_json().quicZeroRttAccepted must reflect accepted 0-RTT auth"
    );

    // Direct unit check on HaloServerAuth::verify_quic_token_at (fresh, replay, +/-120s skew, sni_bind mismatch)
    let auth = HaloServerAuth::new(vec![("u1".into(), halo_pw.clone())], false).unwrap();
    let sni_bind = derive_0rtt_bind_key(zr_sni);
    let wrong_bind = derive_0rtt_bind_key("wrong-sni.halo.test");
    let now = 1_750_000_000u64;
    let tok_ok = encode_0rtt_auth_token_at(&mk, &sni_bind, now, [0x11; 8]);
    let res_ok = auth.verify_quic_token_at(&tok_ok, None, &sni_bind, now);
    assert!(
        matches!(res_ok, Some((ref u, _, m)) if u == "u1" && m == AUTH_MODE_0RTT),
        "valid 0-RTT token must verify once"
    );

    let replay_before = tel.auth_fail_replay.load(Ordering::Relaxed);
    assert!(
        auth.verify_quic_token_at(&tok_ok, None, &sni_bind, now)
            .is_none(),
        "immediate replay of 0-RTT token must be rejected"
    );
    assert!(
        tel.auth_fail_replay.load(Ordering::Relaxed) > replay_before,
        "replayed 0-RTT token must increment auth_fail_replay"
    );

    let skew_before = tel.auth_fail_skew.load(Ordering::Relaxed);
    let tok_past = encode_0rtt_auth_token_at(&mk, &sni_bind, now - 121, [0x22; 8]);
    let tok_future = encode_0rtt_auth_token_at(&mk, &sni_bind, now + 121, [0x33; 8]);
    assert!(
        auth.verify_quic_token_at(&tok_past, None, &sni_bind, now)
            .is_none(),
        "0-RTT token older than -120s must fail"
    );
    assert!(
        auth.verify_quic_token_at(&tok_future, None, &sni_bind, now)
            .is_none(),
        "0-RTT token newer than +120s must fail"
    );
    assert!(
        tel.auth_fail_skew.load(Ordering::Relaxed) >= skew_before + 2,
        "out-of-window skew must increment auth_fail_skew"
    );

    let mac_before = tel.auth_fail_mac.load(Ordering::Relaxed);
    let tok_mis = encode_0rtt_auth_token_at(&mk, &sni_bind, now, [0x44; 8]);
    assert!(
        auth.verify_quic_token_at(&tok_mis, None, &wrong_bind, now)
            .is_none(),
        "mismatched sni_bind must fail MAC verification"
    );
    assert!(
        tel.auth_fail_mac.load(Ordering::Relaxed) > mac_before,
        "mismatched sni_bind must increment auth_fail_mac"
    );

    let ekm = [0xABu8; 32];
    let tok_ekm = encode_auth_token_at(&mk, &ekm, false, now, [0x55; 8]);
    assert!(
        auth.verify_quic_token_at(&tok_ekm, None, &sni_bind, now)
            .is_none(),
        "AUTH_MODE_EKM without EKM must be rejected"
    );
    assert!(
        matches!(
            auth.verify_quic_token_at(&tok_ekm, Some(&ekm), &sni_bind, now),
            Some((ref u, _, m)) if u == "u1" && m == AUTH_MODE_EKM
        ),
        "AUTH_MODE_EKM with valid EKM must succeed"
    );

    drop(ob_a1);
    drop(ob_a2);
    h_a.shutdown().await;

    // Freshly restarted Server B (same SNI & password, fresh TLS server ticket key -> rejects Server A's 0-RTT ticket)
    let p_b = free_port();
    let h_b = ServerTestHarness::start(&format!(
        r#"
log-level: silent
listeners:
  - name: halo-v0210-zr-b
    type: halo
    listen: 127.0.0.1
    port: {p_b}
    password: "{halo_pw}"
    servername: "{zr_sni}"
    self-signed: true
    udp: true
"#
    ))
    .await;

    let ekm_before = tel.auth_ok_ekm.load(Ordering::Relaxed);
    let ob_b_name = "halo-v0210-1rtt-fallback";
    let ob_b = h_b.outbound(&format!(
            "name: {ob_b_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_b}\npassword: \"{halo_pw}\"\nnetwork: quic\nsni: {zr_sni}\nskip-cert-verify: true\nudp: true\n"
        ));
    assert_tcp_echo(&ob_b, tcp_echo, b"v0210-1rtt-fallback-tcp").await;

    let dl_ekm = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl_ekm && tel.auth_ok_ekm.load(Ordering::Relaxed) <= ekm_before {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let snap_fb = find_halo_pool_snap(ob_b_name).expect("1-RTT fallback snapshot");
    assert_eq!(
        snap_fb["quicZeroRttConns"].as_u64(),
        Some(0),
        "Server B with fresh ticket key must reject Server A's 0-RTT ticket: {snap_fb}"
    );
    assert!(
        tel.auth_ok_ekm.load(Ordering::Relaxed) > ekm_before,
        "rejected 0-RTT must fall back cleanly to AUTH_MODE_EKM"
    );

    // Confirm UDP continues working cleanly over the fallen-back 1-RTT session
    assert_udp_echo(&ob_b, udp_echo, b"v0210-1rtt-fallback-udp").await;

    drop(ob_b);
    h_b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_v0210_ecmp_rtt_pinning_and_fastlane_promotion() {
    use std::time::Instant;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();
    let halo_pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let tcp_echo = start_tcp_echo_server().await;
    let udp_echo = start_udp_echo_server().await;

    let p_main = free_port();
    let h_main = ServerTestHarness::start(&format!(
        r#"
log-level: silent
listeners:
  - name: halo-v0210-ecmp-main
    type: halo
    listen: 127.0.0.1
    port: {p_main}
    password: "{halo_pw}"
    self-signed: true
    udp: true
"#
    ))
    .await;

    // ==================== (b) ECMP RTT-Aware Path Pinning & fast_lane Promotion ====================
    // (b1) Slow initial source port (+50ms RTT) vs fast subsequent ports (0ms) -> maybe_reroll_slow_ecmp swaps it out
    let p_ecmp1 =
        start_ecmp_udp_proxy(p_main, |idx| if idx == 0 { 25 } else { 0 }, bg_sd.clone()).await;
    let ecmp1_name = "halo-v0210-ecmp-reroll";
    let ob_ecmp1 = h_main.outbound(&format!(
            "name: {ecmp1_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_ecmp1}\npassword: \"{halo_pw}\"\nnetwork: quic\nsni: ecmp1-v0210.halo.test\nskip-cert-verify: true\nudp: true\n"
        ));
    let snap0 = find_halo_pool_snap(ecmp1_name).expect("ecmp pool registered");
    for field in [
        "quicMinRttMs",
        "quicFastLaneRttMs",
        "quicEcmpSwaps",
        "quicZeroRttConns",
    ] {
        assert!(
            snap0.get(field).and_then(|v| v.as_u64()).is_some(),
            "pool_snapshot() missing u64 field '{field}': {snap0}"
        );
    }

    // Echo #1 creates general[0] (~50ms); Echo #2 triggers fast_lane prewarm (0ms)
    assert_tcp_echo(&ob_ecmp1, tcp_echo, b"v0210-ecmp1-a").await;
    assert_tcp_echo(&ob_ecmp1, tcp_echo, b"v0210-ecmp1-b").await;
    let dl_fl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl_fl {
        if find_halo_pool_snap(ecmp1_name).is_some_and(|s| s["quicFastLane"] == true) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Trigger warm hits so maybe_reroll_slow_ecmp detects slow general[0] and swaps it out
    let dl_sw = Instant::now() + Duration::from_secs(4);
    while Instant::now() < dl_sw {
        assert_tcp_echo(&ob_ecmp1, tcp_echo, b"v0210-ecmp1-probe").await;
        if find_halo_pool_snap(ecmp1_name)
            .is_some_and(|s| s["quicEcmpSwaps"].as_u64().unwrap_or(0) >= 1)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let snap_e1 = find_halo_pool_snap(ecmp1_name).unwrap();
    assert!(
        snap_e1["quicEcmpSwaps"].as_u64().unwrap_or(0) >= 1,
        "ECMP reroll must swap out +50ms slow initial path: {snap_e1}"
    );
    assert_eq!(
        snap_e1["quicFastLane"], true,
        "fast_lane must stay populated: {snap_e1}"
    );
    let fl_rtt1 = snap_e1["quicFastLaneRttMs"].as_u64().unwrap_or(999);
    assert!(
        fl_rtt1 > 0 && fl_rtt1 < 40,
        "fast_lane must pin fast path (<40ms), got {fl_rtt1}ms: {snap_e1}"
    );

    // (b2) Slow fast_lane source port (+50ms RTT) vs fast general[0] (0ms) -> maybe_promote_fastest_to_fast_lane swaps fast conn onto fast_lane
    let p_ecmp2 =
        start_ecmp_udp_proxy(p_main, |idx| if idx == 1 { 25 } else { 0 }, bg_sd.clone()).await;
    let ecmp2_name = "halo-v0210-ecmp-promote";
    let ob_ecmp2 = h_main.outbound(&format!(
            "name: {ecmp2_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_ecmp2}\npassword: \"{halo_pw}\"\nnetwork: quic\nsni: ecmp2-v0210.halo.test\nskip-cert-verify: true\nudp: true\n"
        ));
    assert_tcp_echo(&ob_ecmp2, tcp_echo, b"v0210-ecmp2-a").await;
    assert_tcp_echo(&ob_ecmp2, tcp_echo, b"v0210-ecmp2-b").await;
    let dl_fl2 = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl_fl2 {
        if find_halo_pool_snap(ecmp2_name).is_some_and(|s| s["quicFastLane"] == true) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Interactive UDP dial hits pick_fast_lane() -> maybe_promote_fastest_to_fast_lane()
    assert_udp_echo(&ob_ecmp2, udp_echo, b"v0210-ecmp2-promote-udp").await;
    let snap_e2 = find_halo_pool_snap(ecmp2_name).unwrap();
    assert!(
        snap_e2["quicEcmpSwaps"].as_u64().unwrap_or(0) >= 1,
        "maybe_promote_fastest_to_fast_lane must promote faster general conn: {snap_e2}"
    );
    let fl_rtt2 = snap_e2["quicFastLaneRttMs"].as_u64().unwrap_or(999);
    assert!(
        fl_rtt2 > 0 && fl_rtt2 < 40,
        "promoted fast_lane must have RTT < 40ms, got {fl_rtt2}ms: {snap_e2}"
    );
    drop(ob_ecmp1);
    drop(ob_ecmp2);
    bg_sd.cancel();
    h_main.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_v0210_fastlane_bulk_isolation_sharded_udp_and_salamander_gso() {
    use fletch::transport::halo::HALO_ECHO_TARGET;
    use std::collections::HashSet;
    use std::time::Instant;
    use tokio::net::UdpSocket;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();
    let halo_pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let tcp_echo = start_tcp_echo_server().await;
    let http_bench = start_local_http_bench_server(bg_sd.clone()).await;

    let p_main = free_port();
    let h_main = ServerTestHarness::start(&format!(
        r#"
log-level: silent
listeners:
  - name: halo-v0210-main
    type: halo
    listen: 127.0.0.1
    port: {p_main}
    password: "{halo_pw}"
    self-signed: true
    udp: true
"#
    ))
    .await;

    // ==================== (c) QUIC quicFastLane Short-Flow Overflow & Bulk-Poisoning Rotation ====================
    {
        let bulk_name = "halo-v0210-bulk-bloat";
        let ob_bulk = h_main.outbound(&format!(
            "name: {bulk_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_main}\npassword: \"{halo_pw}\"\nnetwork: auto\nsni: bulk-v0210.halo.test\nskip-cert-verify: true\n"
        ));
        assert_tcp_echo(&ob_bulk, tcp_echo, b"v0210-bulk-warm-1").await;
        assert_tcp_echo(&ob_bulk, tcp_echo, b"v0210-bulk-warm-2").await;
        let dl_fl = Instant::now() + Duration::from_secs(3);
        while Instant::now() < dl_fl {
            if find_halo_pool_snap(bulk_name).is_some_and(|s| s["quicFastLane"] == true) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // 4 concurrent 2 MiB downloads + 8 concurrent short-flow /generate_204 probes
        let mut dl_tasks = Vec::with_capacity(4);
        for _ in 0..4 {
            let ob = ob_bulk.clone();
            dl_tasks.push(tokio::spawn(async move {
                bench_down(&ob, http_bench, 2 * 1024 * 1024).await;
            }));
        }
        let mut probe_tasks = Vec::with_capacity(8);
        for _ in 0..8 {
            let ob = ob_bulk.clone();
            probe_tasks.push(tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                bench_204(&ob, http_bench).await;
            }));
        }
        for t in dl_tasks {
            t.await.unwrap();
        }
        for t in probe_tasks {
            t.await.unwrap();
        }
        let snap_after_dl = find_halo_pool_snap(bulk_name).unwrap();
        assert_eq!(
            snap_after_dl["quicHealthState"], "healthy",
            "4x 2MiB bulk downloads + short probes must keep quicHealthState == healthy: {snap_after_dl}"
        );

        // Wait until pool is idle, then fill all 4 general conns with bulk streams, overflow 5th onto fast_lane,
        // promote 5th to bulk (>128 KiB), and verify fast_lane rotates away to a fresh clean connection.
        let dl_idle = Instant::now() + Duration::from_secs(3);
        while Instant::now() < dl_idle {
            if find_halo_pool_snap(bulk_name).is_some_and(|s| {
                s["quicActiveStreams"].as_u64() == Some(0) && s["quicFastLane"] == true
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let meta_tcp = Metadata::from_target(Network::Tcp, "Test", None, TargetAddr::Ip(tcp_echo));
        let bulk_payload: Vec<u8> = (0..(200 * 1024usize))
            .map(|i| ((i * 29 + 3) & 0xff) as u8)
            .collect();
        let mut holders = Vec::with_capacity(5);
        for _ in 0..4 {
            let s = ob_bulk.dial_tcp(&meta_tcp).await.unwrap().stream;
            let (mut rd, mut wr) = tokio::io::split(s);
            duplex_echo_split(&mut rd, &mut wr, &bulk_payload).await;
            holders.push((rd, wr));
        }
        let snap_4 = find_halo_pool_snap(bulk_name).unwrap();
        assert_eq!(snap_4["quicGeneralConns"].as_u64(), Some(4));
        assert_eq!(snap_4["quicBulkStreams"].as_u64(), Some(4));
        assert_eq!(snap_4["quicFastLane"], true);

        // 5th stream overflows onto fast_lane and promotes fast_lane to bulk
        let s5 = ob_bulk.dial_tcp(&meta_tcp).await.unwrap().stream;
        let (mut rd5, mut wr5) = tokio::io::split(s5);
        duplex_echo_split(&mut rd5, &mut wr5, &bulk_payload).await;
        let snap_5 = find_halo_pool_snap(bulk_name).unwrap();
        assert_eq!(
            snap_5["quicBulkStreams"].as_u64(),
            Some(5),
            "5th stream must overflow onto fast_lane and promote it to bulk: {snap_5}"
        );

        // 6th short stream triggers pick_fast_lane() rotation + fresh clean fast_lane prewarm
        assert_tcp_echo(&ob_bulk, tcp_echo, b"v0210-rotate-trigger").await;
        let dl_rot = Instant::now() + Duration::from_secs(3);
        let mut rotated = false;
        while Instant::now() < dl_rot {
            if let Some(s) = find_halo_pool_snap(bulk_name) {
                if s["quicFastLane"] == true && s["quicBulkStreams"].as_u64() == Some(4) {
                    rotated = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let snap_rot = find_halo_pool_snap(bulk_name).unwrap();
        assert!(
            rotated,
            "fast_lane must rotate away from bulk-poisoned conn and prewarm a clean replacement (quicBulkStreams=4, quicFastLane=true): {snap_rot}"
        );
        assert_eq!(
            snap_rot["quicHealthState"], "healthy",
            "short flow during bulk rotation must keep quicHealthState == healthy: {snap_rot}"
        );
        // Existing 5th bulk stream on rotated-out conn remains alive and lossless
        duplex_echo_split(&mut rd5, &mut wr5, b"still-alive-after-rotation").await;
        drop((rd5, wr5));
        drop(holders);
    }

    // ==================== (d) 4-Way Sharded Zero-HOL ShardedQuicStreamUdpRelay ====================
    {
        let sharded_name = "halo-v0210-sharded-udp";
        let ob_sharded = h_main.outbound(&format!(
            "name: {sharded_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_main}\npassword: \"{halo_pw}\"\nnetwork: auto\nudp-relay-mode: stream\nsni: sharded-v0210.halo.test\nskip-cert-verify: true\nudp: true\n"
        ));
        assert_tcp_echo(&ob_sharded, tcp_echo, b"v0210-sharded-warm").await;
        let snap_w = find_halo_pool_snap(sharded_name).unwrap();
        assert!(snap_w["quicGeneralConns"].as_u64().unwrap_or(0) >= 1);
        assert_eq!(snap_w["h2Conns"].as_u64(), Some(0));

        let h2_before = halo_h2_dials_count();
        let echo_tgt = TargetAddr::Ip(HALO_ECHO_TARGET);
        let udp_meta = Metadata::from_target(Network::Udp, "ShardedUdp", None, echo_tgt.clone());
        let relay = ob_sharded.dial_udp(&udp_meta).await.unwrap().conn;
        assert_eq!(
            halo_h2_dials_count(),
            h2_before,
            "warm hybrid stream-UDP must stay on ShardedQuicStreamUdpRelay with 0 H2 dials"
        );

        // 64 probes to HALO_ECHO_TARGET (198.18.0.0:0) across all 4 shards with 0% loss
        let mut expected = HashSet::with_capacity(64);
        for i in 0u32..64 {
            let msg = format!("SHARD-ECHO:{i:03}");
            relay.send_to(msg.as_bytes(), &echo_tgt).await.unwrap();
            expected.insert(msg);
        }
        let mut received = HashSet::with_capacity(64);
        let mut ubuf = [0u8; 2048];
        let dl_echo = Instant::now() + Duration::from_secs(5);
        while received.len() < 64 && Instant::now() < dl_echo {
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut ubuf))
                    .await
                    .expect("sharded echo recv timeout")
                    .unwrap();
            assert_eq!(from, echo_tgt);
            received.insert(String::from_utf8(ubuf[..n].to_vec()).unwrap());
        }
        assert_eq!(
            received, expected,
            "64 HALO_ECHO_TARGET probes over 4-way ShardedQuicStreamUdpRelay must have 0% loss"
        );

        // 16 packets to a local UDP echo server verifying identical server-side source SocketAddr (hash(target) & 3)
        let rec_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let rec_addr = rec_sock.local_addr().unwrap();
        let seen_peers: Arc<std::sync::Mutex<Vec<SocketAddr>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        {
            let (rs, sp, sd) = (rec_sock.clone(), seen_peers.clone(), bg_sd.clone());
            tokio::spawn(async move {
                let mut rbuf = [0u8; 2048];
                loop {
                    let (n, peer) = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = rs.recv_from(&mut rbuf) => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    sp.lock().unwrap().push(peer);
                    let _ = rs.send_to(&rbuf[..n], peer).await;
                }
            });
        }
        let rec_tgt = TargetAddr::Ip(rec_addr);
        for i in 0u32..16 {
            let msg = format!("SHARD-STICKY:{i:02}");
            relay.send_to(msg.as_bytes(), &rec_tgt).await.unwrap();
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut ubuf))
                    .await
                    .expect("sharded sticky UDP recv timeout")
                    .unwrap();
            assert_eq!(from, rec_tgt);
            assert_eq!(&ubuf[..n], msg.as_bytes());
        }
        let peers = seen_peers.lock().unwrap().clone();
        assert_eq!(peers.len(), 16, "expected 16 recorded UDP echo packets");
        assert!(
            peers.iter().all(|&p| p == peers[0]),
            "all 16 packets to the same external target must share one server-side source SocketAddr (hash affinity), got {:?}",
            peers
        );
        assert_eq!(halo_h2_dials_count(), h2_before);
        drop(relay);
    }

    // ==================== (e) Salamander Multi-Segment GSO/GRO & 24/64 MiB High-BDP Transfer ====================
    {
        let p_sal = free_port();
        let sal_pw = "v0210-salamander-gso-secret";
        let h_sal = ServerTestHarness::start(&format!(
            r#"
log-level: silent
listeners:
  - name: halo-v0210-sal-gso
    type: halo
    listen: 127.0.0.1
    port: {p_sal}
    password: "{halo_pw}"
    network: quic
    obfs: salamander
    obfs-password: "{sal_pw}"
    servername: "sal-v0210.halo.test"
    self-signed: true
    udp: true
"#
        ))
        .await;

        let ob_sal = h_sal.outbound(&format!(
            "name: halo-v0210-sal-client\ntype: halo\nserver: 127.0.0.1\nport: {p_sal}\npassword: \"{halo_pw}\"\nnetwork: quic\nobfs: salamander\nobfs-password: \"{sal_pw}\"\nsni: sal-v0210.halo.test\nskip-cert-verify: true\nudp: true\n"
        ));

        // 4 MiB upload + 4 MiB download byte-for-byte echo integrity over Salamander GSO/GRO
        let payload_4m: Vec<u8> = (0..(4 * 1024 * 1024usize))
            .map(|i| ((i.wrapping_mul(131).wrapping_add(17)) & 0xff) as u8)
            .collect();
        let meta_echo =
            Metadata::from_target(Network::Tcp, "SalGso", None, TargetAddr::Ip(tcp_echo));
        let s = ob_sal.dial_tcp(&meta_echo).await.expect("sal dial").stream;
        let (mut rd, mut wr) = tokio::io::split(s);
        duplex_echo_split(&mut rd, &mut wr, &payload_4m).await;
        drop((rd, wr));

        // 4 MiB bench upload + 4 MiB bench download over Salamander QUIC
        bench_up(&ob_sal, http_bench, 4 * 1024 * 1024).await;
        bench_down(&ob_sal, http_bench, 4 * 1024 * 1024).await;

        drop(ob_sal);
        h_sal.shutdown().await;
    }

    bg_sd.cancel();
    h_main.shutdown().await;
}

// ==================== Shared Helpers for v0.21.1 P1 Fault-Injection & Lifecycle Tests ====================

struct ShardResetTrigger {
    fired: std::sync::atomic::AtomicBool,
    notify: tokio::sync::Notify,
}

impl ShardResetTrigger {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            fired: std::sync::atomic::AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        })
    }

    fn fire(&self) {
        self.fired.store(true, std::sync::atomic::Ordering::Release);
        self.notify.notify_waiters();
    }

    async fn wait(&self) {
        loop {
            let n = self.notify.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            if self.fired.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            n.await;
        }
    }
}

struct MockHaloQuicPeer {
    ep: quinn::Endpoint,
    opened_udp_streams: Arc<std::sync::atomic::AtomicUsize>,
    active_bi_streams: Arc<std::sync::atomic::AtomicUsize>,
    authed_conns: Arc<std::sync::atomic::AtomicUsize>,
    dgram_mode: Arc<std::sync::atomic::AtomicU8>,
    sd: CancellationToken,
}

impl MockHaloQuicPeer {
    fn stop(self) {
        self.sd.cancel();
        self.ep.close(0u32.into(), b"done");
    }
}

fn start_mock_halo_quic_peer(
    port: u16,
    pw: &str,
    max_bidi_streams: u32,
    reset_shard_idx: Option<(usize, Arc<ShardResetTrigger>)>,
) -> MockHaloQuicPeer {
    use bytes::{Buf, BytesMut};
    use fletch::common::stream::PrefixedStream;
    use fletch::transport::h2::{encode_h3_response_headers, read_h3_headers_map};
    use fletch::transport::halo::{
        decode_halo_quic_dgram, decode_halo_stream_udp, derive_master_key, encode_halo_quic_dgrams,
        encode_halo_stream_udp, peek_frame_header, read_initial_frame, HaloOuter, HaloProfile,
        HaloStream, FAST_STREAM_MAGIC, FRAME_FIN, FRAME_HDR_LEN, FRAME_OPEN_TCP, FRAME_OPEN_UDP,
        FRAME_UDP_DGRAM,
    };
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

    struct ActiveBiGuard(Arc<AtomicUsize>);
    impl ActiveBiGuard {
        fn enter(ctr: Arc<AtomicUsize>) -> Self {
            ctr.fetch_add(1, Ordering::AcqRel);
            Self(ctr)
        }
    }
    impl Drop for ActiveBiGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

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
    tr.max_concurrent_bidi_streams(max_bidi_streams.into());
    tr.datagram_receive_buffer_size(Some(1 << 20));
    tr.datagram_send_buffer_size(1 << 20);
    srv_cfg.transport_config(Arc::new(tr));
    let ep = quinn::Endpoint::server(srv_cfg, ([127, 0, 0, 1], port).into()).unwrap();

    let opened_udp_streams = Arc::new(AtomicUsize::new(0));
    let active_bi_streams = Arc::new(AtomicUsize::new(0));
    let authed_conns = Arc::new(AtomicUsize::new(0));
    let dgram_mode = Arc::new(AtomicU8::new(0));
    let sd = CancellationToken::new();
    let prof_root = HaloProfile::from_master_key(&derive_master_key(pw));

    let (ep_srv, udp_cnt, bi_cnt, auth_cnt, dg_mode, sd_srv) = (
        ep.clone(),
        opened_udp_streams.clone(),
        active_bi_streams.clone(),
        authed_conns.clone(),
        dgram_mode.clone(),
        sd.clone(),
    );
    tokio::spawn(async move {
        loop {
            let inc = tokio::select! {
                biased;
                _ = sd_srv.cancelled() => break,
                r = ep_srv.accept() => match r {
                    Some(i) => i,
                    None => break,
                }
            };
            let (udp_c, bi_c, auth_c, dg_c, sd_c, prof_c, reset_c) = (
                udp_cnt.clone(),
                bi_cnt.clone(),
                auth_cnt.clone(),
                dg_mode.clone(),
                sd_srv.clone(),
                prof_root.clone(),
                reset_shard_idx.clone(),
            );
            tokio::spawn(async move {
                let Ok(conn) = inc.await else { return };

                // Datagram echo / fault-injection loop
                let (conn_dg, dg_m, sd_dg) = (conn.clone(), dg_c, sd_c.clone());
                tokio::spawn(async move {
                    let mut assocs: HashMap<u16, TargetAddr> = HashMap::new();
                    let mut srv_pid = 0u16;
                    loop {
                        let raw = tokio::select! {
                            biased;
                            _ = sd_dg.cancelled() => break,
                            r = conn_dg.read_datagram() => match r {
                                Ok(d) => d,
                                Err(_) => break,
                            }
                        };
                        let Some((aid, _pid, _fid, _fc, opt_addr, payload)) =
                            decode_halo_quic_dgram(&raw)
                        else {
                            continue;
                        };
                        let reply_addr = if let Some(a) = opt_addr {
                            if aid != 0 {
                                assocs.insert(aid, a.clone());
                            }
                            Some(a)
                        } else {
                            assocs.get(&aid).cloned()
                        };
                        let mode = dg_m.load(Ordering::Acquire);
                        if mode == 2 {
                            continue;
                        }
                        srv_pid = if mode == 1 {
                            srv_pid.wrapping_add(2)
                        } else {
                            srv_pid.wrapping_add(1)
                        };
                        if let Ok(pkts) = encode_halo_quic_dgrams(
                            payload,
                            aid,
                            srv_pid,
                            reply_addr.as_ref(),
                            1200,
                        ) {
                            for p in pkts {
                                let _ = conn_dg.send_datagram(p);
                            }
                        }
                    }
                });

                // Bidi stream accept loop
                loop {
                    let bi = tokio::select! {
                        biased;
                        _ = sd_c.cancelled() => break,
                        r = conn.accept_bi() => match r {
                            Ok(pair) => pair,
                            Err(_) => break,
                        }
                    };
                    let (udp_s, bi_s, auth_s, sd_s, prof_s, reset_s) = (
                        udp_c.clone(),
                        bi_c.clone(),
                        auth_c.clone(),
                        sd_c.clone(),
                        prof_c.clone(),
                        reset_c.clone(),
                    );
                    tokio::spawn(async move {
                        let _active_guard = ActiveBiGuard::enter(bi_s);
                        let (mut send, mut recv) = bi;
                        let mut pre = BytesMut::with_capacity(512);
                        let first = tokio::select! {
                            biased;
                            _ = sd_s.cancelled() => return,
                            r = recv.read_buf(&mut pre) => r.unwrap_or(0),
                        };
                        if first == 0 {
                            return;
                        }
                        if pre[0] != FAST_STREAM_MAGIC {
                            let mut pr = PrefixedStream::new(pre.to_vec(), recv);
                            if read_h3_headers_map(&mut pr, "mock-halo-h3").await.is_err() {
                                return;
                            }
                            let resp = encode_h3_response_headers(
                                "200",
                                &[
                                    ("accept-ranges", "bytes"),
                                    ("x-content-type-options", "nosniff"),
                                ],
                            );
                            if send.write_all(&resp).await.is_err() {
                                return;
                            }
                            let (rem, recv) = pr.into_parts();
                            let mut bi_io = tokio::io::join(recv, send);
                            let mut rx_buf = BytesMut::from(&rem[..]);
                            let Ok((_fl, ft, sid, body)) =
                                read_initial_frame(&mut bi_io, &mut rx_buf).await
                            else {
                                return;
                            };
                            if ft == FRAME_FIN {
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(200),
                                    bi_io.shutdown(),
                                )
                                .await;
                                let mut sink = [0u8; 64];
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(200),
                                    bi_io.read(&mut sink),
                                )
                                .await;
                                auth_s.fetch_add(1, Ordering::AcqRel);
                                return;
                            }
                            if ft == FRAME_OPEN_TCP && body.len() >= 2 {
                                let Ok((_, alen)) = TargetAddr::parse_socks5_slice(&body[1..])
                                else {
                                    return;
                                };
                                let mut hs = HaloStream::new_server(
                                    HaloOuter::Boxed(Box::new(bi_io)),
                                    sid,
                                    prof_s,
                                    rx_buf,
                                    body[1 + alen..].to_vec(),
                                    false,
                                );
                                let mut b = [0u8; 4096];
                                loop {
                                    let n = tokio::select! {
                                        biased;
                                        _ = sd_s.cancelled() => break,
                                        r = hs.read(&mut b) => match r {
                                            Ok(0) | Err(_) => break,
                                            Ok(n) => n,
                                        }
                                    };
                                    if hs.write_all(&b[..n]).await.is_err()
                                        || hs.flush().await.is_err()
                                    {
                                        break;
                                    }
                                }
                                let _ = hs.shutdown().await;
                            }
                            return;
                        }

                        let mut pr = PrefixedStream::new(pre[1..].to_vec(), recv);
                        let Ok(ftype) = pr.read_u8().await else {
                            return;
                        };
                        if ftype == FRAME_OPEN_TCP {
                            if pr.read_u8().await.is_err()
                                || TargetAddr::read_socks5(&mut pr).await.is_err()
                            {
                                return;
                            }
                            let mut b = [0u8; 4096];
                            loop {
                                let n = tokio::select! {
                                    biased;
                                    _ = sd_s.cancelled() => break,
                                    r = pr.read(&mut b) => match r {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => n,
                                    }
                                };
                                if send.write_all(&b[..n]).await.is_err() {
                                    break;
                                }
                            }
                            let _ = send.finish();
                            return;
                        }
                        if ftype == FRAME_OPEN_UDP {
                            let shard_idx = udp_s.fetch_add(1, Ordering::AcqRel);
                            let reset_hook = match reset_s {
                                Some((idx, trig)) if idx == shard_idx => Some(trig),
                                _ => None,
                            };
                            let (rem, mut recv) = pr.into_parts();
                            let mut rx_buf = BytesMut::from(&rem[..]);
                            let mut assocs: HashMap<u16, TargetAddr> = HashMap::new();
                            let mut out = BytesMut::with_capacity(2048);
                            loop {
                                loop {
                                    match peek_frame_header(&rx_buf) {
                                        Ok(Some((flags, ft, sid, total))) => {
                                            if ft == FRAME_FIN {
                                                let _ = send.finish();
                                                return;
                                            }
                                            if ft == FRAME_UDP_DGRAM {
                                                let aid = sid as u16;
                                                if let Some((opt_addr, payload)) =
                                                    decode_halo_stream_udp(
                                                        flags,
                                                        &rx_buf[FRAME_HDR_LEN..total],
                                                    )
                                                {
                                                    let reply_addr = if let Some(a) = opt_addr {
                                                        if aid != 0 && aid != 1 {
                                                            assocs.insert(aid, a.clone());
                                                        }
                                                        Some(a)
                                                    } else {
                                                        assocs.get(&aid).cloned()
                                                    };
                                                    out.clear();
                                                    if encode_halo_stream_udp(
                                                        &mut out,
                                                        aid,
                                                        reply_addr.as_ref(),
                                                        payload,
                                                    )
                                                    .is_ok()
                                                        && send.write_all(&out).await.is_err()
                                                    {
                                                        return;
                                                    }
                                                }
                                            }
                                            rx_buf.advance(total);
                                        }
                                        Ok(None) => break,
                                        Err(_) => return,
                                    }
                                }
                                if let Some(ref trig) = reset_hook {
                                    tokio::select! {
                                        biased;
                                        _ = sd_s.cancelled() => break,
                                        _ = trig.wait() => {
                                            let _ = send.reset(1u32.into());
                                            let _ = recv.stop(1u32.into());
                                            return;
                                        }
                                        r = recv.read_buf(&mut rx_buf) => match r {
                                            Ok(0) | Err(_) => break,
                                            Ok(_) => {}
                                        }
                                    }
                                } else {
                                    tokio::select! {
                                        biased;
                                        _ = sd_s.cancelled() => break,
                                        r = recv.read_buf(&mut rx_buf) => match r {
                                            Ok(0) | Err(_) => break,
                                            Ok(_) => {}
                                        }
                                    }
                                }
                            }
                            let _ = send.finish();
                        }
                    });
                }
            });
        }
    });

    MockHaloQuicPeer {
        ep,
        opened_udp_streams,
        active_bi_streams,
        authed_conns,
        dgram_mode,
        sd,
    }
}

async fn warm_halo_quic_general(
    ob: &Arc<dyn OutboundHandler>,
    pool_name: &str,
    tcp_echo: SocketAddr,
    mock: &MockHaloQuicPeer,
) {
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    assert_tcp_echo(ob, tcp_echo, b"warm-gen-1").await;
    let dl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl {
        if mock.authed_conns.load(Ordering::Acquire) >= 1
            && mock.active_bi_streams.load(Ordering::Acquire) == 0
            && find_halo_pool_snap(pool_name)
                .is_some_and(|s| s["peerV21"] == true && s["quicActiveStreams"].as_u64() == Some(0))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(25)).await;
}

async fn warm_halo_quic_fast_lane(
    ob: &Arc<dyn OutboundHandler>,
    pool_name: &str,
    tcp_echo: SocketAddr,
    mock: &MockHaloQuicPeer,
) {
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    assert_tcp_echo(ob, tcp_echo, b"warm-fl-1").await;
    assert_tcp_echo(ob, tcp_echo, b"warm-fl-2").await;
    let dl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl {
        if find_halo_pool_snap(pool_name)
            .is_some_and(|s| s["quicFastLane"] == true && s["peerV21"] == true)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(
        find_halo_pool_snap(pool_name).unwrap()["quicFastLane"],
        true,
        "expected quicFastLane=true for {pool_name}"
    );
    // Drive one short echo on fast_lane so its auth stream #0 finishes and retires its bidi credit
    assert_tcp_echo(ob, tcp_echo, b"warm-fl-3").await;
    let dl_idle = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl_idle {
        if mock.authed_conns.load(Ordering::Acquire) >= 2
            && mock.active_bi_streams.load(Ordering::Acquire) == 0
            && find_halo_pool_snap(pool_name)
                .is_some_and(|s| s["quicActiveStreams"].as_u64() == Some(0))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(25)).await;
}

async fn open_held_tcp_echo(
    ob: &Arc<dyn OutboundHandler>,
    tcp_echo: SocketAddr,
    tag: &[u8],
) -> fletch::common::stream::BoxedStream {
    let meta = Metadata::from_target(Network::Tcp, "HoldTcp", None, TargetAddr::Ip(tcp_echo));
    let mut s = ob.dial_tcp(&meta).await.expect("hold dial_tcp").stream;
    s.write_all(tag).await.expect("hold write");
    s.flush().await.expect("hold flush");
    let mut got = vec![0u8; tag.len()];
    tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut got))
        .await
        .expect("hold echo timeout")
        .expect("hold echo read");
    assert_eq!(got, tag);
    s
}

async fn assert_live_tcp_echo(s: &mut fletch::common::stream::BoxedStream, tag: &[u8]) {
    s.write_all(tag).await.expect("live write");
    s.flush().await.expect("live flush");
    let mut got = vec![0u8; tag.len()];
    tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut got))
        .await
        .expect("live echo timeout")
        .expect("live echo read");
    assert_eq!(got, tag);
}

async fn spawn_bucketed_udp_echo_targets(
    per_bucket: usize,
    sd: CancellationToken,
) -> Vec<TargetAddr> {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    use tokio::net::UdpSocket;

    let mut buckets: [Vec<TargetAddr>; 4] = Default::default();
    while buckets.iter().any(|b| b.len() < per_bucket) {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let tgt = TargetAddr::Ip(sock.local_addr().unwrap());
        let mut h = DefaultHasher::new();
        tgt.hash(&mut h);
        let idx = (h.finish() as usize) % 4;
        if buckets[idx].len() < per_bucket {
            buckets[idx].push(tgt);
            let sd_s = sd.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let (n, peer) = tokio::select! {
                        biased;
                        _ = sd_s.cancelled() => break,
                        r = sock.recv_from(&mut buf) => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    let _ = sock.send_to(&buf[..n], peer).await;
                }
            });
        }
    }
    let mut out = Vec::with_capacity(per_bucket * 4);
    for k in 0..per_bucket {
        for bucket in &buckets {
            out.push(bucket[k].clone());
        }
    }
    out
}

async fn spawn_tcp_reject_stub(port: u16, sd: CancellationToken) {
    let ln = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = sd.cancelled() => break,
                r = ln.accept() => match r {
                    Ok((s, _)) => drop(s),
                    Err(_) => break,
                }
            }
        }
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_v0211_sharded_udp_stream_credit_exhaustion_and_shutdown() {
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let tcp_echo = start_tcp_echo_server().await;
    let udp_echo = start_udp_echo_server().await;
    let dummy_h = ServerTestHarness::start("mode: direct\n").await;
    let targets_8 = spawn_bucketed_udp_echo_targets(2, bg_sd.clone()).await;
    let mut ubuf = [0u8; 2048];

    // ---- Subcase 1: max_concurrent_bidi_streams = 1 ----
    {
        let port = free_port();
        let mock = start_mock_halo_quic_peer(port, &pw, 1, None);
        let name = "halo-v0211-credit-1";
        let ob = dummy_h.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {port}\npassword: \"{pw}\"\nnetwork: auto\nudp-relay-mode: stream\ntraffic-class: interactive\nsni: v0211-sc1.halo.test\nskip-cert-verify: true\nudp: true\n"
        ));
        warm_halo_quic_general(&ob, name, tcp_echo, &mock).await;

        let meta = Metadata::from_target(Network::Udp, "Credit1", None, targets_8[0].clone());
        let t0 = Instant::now();
        let relay = ob.dial_udp(&meta).await.expect("sc1 dial_udp").conn;
        relay.send_to(b"C1-FIRST", &targets_8[0]).await.unwrap();
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut ubuf))
            .await
            .expect("sc1 first echo timeout")
            .unwrap();
        let first_rtt = t0.elapsed();
        assert_eq!(from, targets_8[0]);
        assert_eq!(&ubuf[..n], b"C1-FIRST");
        assert!(
            first_rtt < Duration::from_millis(200),
            "max_bidi=1 dial_udp + first echo must complete in <200ms (no shard stall), took {first_rtt:?}"
        );

        for (i, tgt) in targets_8.iter().take(4).enumerate() {
            let msg = format!("C1-MULTI:{i}");
            relay.send_to(msg.as_bytes(), tgt).await.unwrap();
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut ubuf))
                    .await
                    .expect("sc1 multi echo timeout")
                    .unwrap();
            assert_eq!(&from, tgt);
            assert_eq!(&ubuf[..n], msg.as_bytes());
        }
        assert_eq!(
            mock.opened_udp_streams.load(Ordering::Acquire),
            1,
            "max_bidi=1 must open exactly 1 UDP shard stream"
        );
        drop(relay);
        drop(ob);
        mock.stop();
    }

    // ---- Subcase 2: max_concurrent_bidi_streams = 2 ----
    {
        let port = free_port();
        let mock = start_mock_halo_quic_peer(port, &pw, 2, None);
        let name = "halo-v0211-credit-2";
        let ob = dummy_h.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {port}\npassword: \"{pw}\"\nnetwork: auto\nudp-relay-mode: stream\ntraffic-class: interactive\nsni: v0211-sc2.halo.test\nskip-cert-verify: true\nudp: true\n"
        ));
        warm_halo_quic_general(&ob, name, tcp_echo, &mock).await;

        let meta = Metadata::from_target(Network::Udp, "Credit2", None, targets_8[0].clone());
        let t0 = Instant::now();
        let relay = ob.dial_udp(&meta).await.expect("sc2 dial_udp").conn;
        assert!(
            t0.elapsed() < Duration::from_millis(200),
            "max_bidi=2 dial_udp must not block waiting for shards 3..4, took {:?}",
            t0.elapsed()
        );
        for (i, tgt) in targets_8.iter().enumerate() {
            let msg = format!("C2-MULTI:{i}");
            relay.send_to(msg.as_bytes(), tgt).await.unwrap();
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut ubuf))
                    .await
                    .expect("sc2 multi echo timeout")
                    .unwrap();
            assert_eq!(&from, tgt);
            assert_eq!(&ubuf[..n], msg.as_bytes());
        }
        let n_udp = mock.opened_udp_streams.load(Ordering::Acquire);
        assert!(
            (1..=2).contains(&n_udp),
            "max_bidi=2 must open 1..=2 UDP shards, got {n_udp}"
        );
        drop(relay);
        drop(ob);
        mock.stop();
    }

    // ---- Subcase 3: max_concurrent_bidi_streams = 4 with 2 held TCP streams ----
    {
        let port = free_port();
        let mock = start_mock_halo_quic_peer(port, &pw, 4, None);
        let name = "halo-v0211-credit-4-held2";
        let ob = dummy_h.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {port}\npassword: \"{pw}\"\nnetwork: auto\nudp-relay-mode: stream\ntraffic-class: interactive\nsni: v0211-sc3.halo.test\nskip-cert-verify: true\nudp: true\n"
        ));
        warm_halo_quic_fast_lane(&ob, name, tcp_echo, &mock).await;

        let mut tcp1 = open_held_tcp_echo(&ob, tcp_echo, b"SC3-HOLD-1").await;
        let mut tcp2 = open_held_tcp_echo(&ob, tcp_echo, b"SC3-HOLD-2").await;
        assert_eq!(mock.active_bi_streams.load(Ordering::Acquire), 2);

        let meta = Metadata::from_target(Network::Udp, "Credit4", None, targets_8[0].clone());
        let t0 = Instant::now();
        let relay = ob.dial_udp(&meta).await.expect("sc3 dial_udp").conn;
        assert!(
            t0.elapsed() < Duration::from_millis(200),
            "max_bidi=4 with 2 held TCP streams must open <=2 UDP shards without blocking, took {:?}",
            t0.elapsed()
        );
        for (i, tgt) in targets_8.iter().enumerate() {
            let msg = format!("C3-UDP:{i}");
            relay.send_to(msg.as_bytes(), tgt).await.unwrap();
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut ubuf))
                    .await
                    .expect("sc3 udp echo timeout")
                    .unwrap();
            assert_eq!(&from, tgt);
            assert_eq!(&ubuf[..n], msg.as_bytes());
        }
        let n_udp = mock.opened_udp_streams.load(Ordering::Acquire);
        assert!(
            (1..=2).contains(&n_udp),
            "max_bidi=4 with 2 held TCP streams must open 1..=2 UDP shards, got {n_udp}"
        );
        assert_live_tcp_echo(&mut tcp1, b"SC3-STILL-1").await;
        assert_live_tcp_echo(&mut tcp2, b"SC3-STILL-2").await;

        drop(relay);
        drop(tcp1);
        drop(tcp2);
        drop(ob);
        mock.stop();
    }

    // ---- Subcase 4: max_concurrent_bidi_streams = 3 with 3 held TCP streams (100% exhaustion) + real H2 on same port ----
    {
        let port = free_port();
        let h_h2 = start_halo_single_listener(port, &pw, "h2").await;
        let mock = start_mock_halo_quic_peer(port, &pw, 3, None);
        let name = "halo-v0211-credit-3-exhaust-h2";
        let ob = h_h2.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {port}\npassword: \"{pw}\"\nnetwork: auto\nudp-relay-mode: stream\ntraffic-class: interactive\nsni: v0211-sc4.halo.test\nskip-cert-verify: true\nudp: true\n"
        ));
        warm_halo_quic_fast_lane(&ob, name, tcp_echo, &mock).await;

        let mut tcp1 = open_held_tcp_echo(&ob, tcp_echo, b"SC4-HOLD-1").await;
        let mut tcp2 = open_held_tcp_echo(&ob, tcp_echo, b"SC4-HOLD-2").await;
        let mut tcp3 = open_held_tcp_echo(&ob, tcp_echo, b"SC4-HOLD-3").await;
        assert_eq!(mock.active_bi_streams.load(Ordering::Acquire), 3);

        let h2_before = halo_h2_dials_count();
        let target = TargetAddr::Ip(udp_echo);
        let meta = Metadata::from_target(Network::Udp, "CreditExhaust", None, target.clone());
        let t0 = Instant::now();
        let relay = ob
            .dial_udp(&meta)
            .await
            .expect("sc4 H2 fallback dial_udp")
            .conn;
        assert!(
            t0.elapsed() < Duration::from_millis(1500),
            "100% credit-exhausted dial_udp must fall back to H2 in <1.5s, took {:?}",
            t0.elapsed()
        );
        assert!(
            halo_h2_dials_count() > h2_before,
            "100% credit-exhausted dial_udp must dial H2 fallback"
        );
        assert_eq!(
            mock.opened_udp_streams.load(Ordering::Acquire),
            0,
            "credit-exhausted QUIC peer must have 0 opened UDP streams"
        );
        for i in 0u32..8 {
            let msg = format!("C4-H2-FB:{i:02}");
            relay.send_to(msg.as_bytes(), &target).await.unwrap();
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut ubuf))
                    .await
                    .expect("sc4 H2 UDP echo timeout")
                    .unwrap();
            assert_eq!(from, target);
            assert_eq!(&ubuf[..n], msg.as_bytes());
        }
        assert_live_tcp_echo(&mut tcp1, b"SC4-ALIVE-1").await;
        assert_live_tcp_echo(&mut tcp2, b"SC4-ALIVE-2").await;
        assert_live_tcp_echo(&mut tcp3, b"SC4-ALIVE-3").await;

        drop(relay);
        drop(tcp1);
        drop(tcp2);
        drop(tcp3);
        drop(ob);
        mock.stop();
        h_h2.shutdown().await;
    }

    // ---- Subcase 5: Shutdown/drop during credit-exhausted dial_udp & failover ----
    {
        // (5a) Credit-exhausted dial_udp on auto peer with no H2 fallback aborts promptly (<500ms) with Err
        let port = free_port();
        spawn_tcp_reject_stub(port, bg_sd.clone()).await;
        let mock = start_mock_halo_quic_peer(port, &pw, 2, None);
        let name = "halo-v0211-credit-shutdown-a";
        let ob = dummy_h.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {port}\npassword: \"{pw}\"\nnetwork: auto\nudp-relay-mode: stream\ntraffic-class: interactive\nsni: v0211-sc5a.halo.test\nskip-cert-verify: true\nudp: true\n"
        ));
        warm_halo_quic_fast_lane(&ob, name, tcp_echo, &mock).await;

        let tcp1 = open_held_tcp_echo(&ob, tcp_echo, b"SC5A-HOLD-1").await;
        let tcp2 = open_held_tcp_echo(&ob, tcp_echo, b"SC5A-HOLD-2").await;
        assert_eq!(mock.active_bi_streams.load(Ordering::Acquire), 2);

        let meta = Metadata::from_target(Network::Udp, "CreditSd", None, targets_8[0].clone());
        let ob_task = ob.clone();
        let t0 = Instant::now();
        let dial_task = tokio::spawn(async move { ob_task.dial_udp(&meta).await });
        drop(ob);
        let res = tokio::time::timeout(Duration::from_millis(500), dial_task)
            .await
            .expect("credit-exhausted dial_udp must abort within <500ms")
            .expect("dial_udp task panicked");
        assert!(
            res.is_err(),
            "credit-exhausted dial_udp without H2 fallback must return Err"
        );
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "credit-exhausted dial_udp abort took {:?}",
            t0.elapsed()
        );
        drop(tcp1);
        drop(tcp2);
        mock.stop();

        // (5b) Dropping HaloOutbound cancels shutdown token immediately on active HybridStreamUdpRelay failover
        let port_b = free_port();
        let trig_b = ShardResetTrigger::new();
        let mock_b = start_mock_halo_quic_peer(port_b, &pw, 8, Some((0, trig_b.clone())));
        let name_b = "halo-v0211-credit-shutdown-b";
        let ob_b = dummy_h.outbound(&format!(
            "name: {name_b}\ntype: halo\nserver: 127.0.0.1\nport: {port_b}\npassword: \"{pw}\"\nnetwork: auto\nudp-relay-mode: stream\ntraffic-class: interactive\nsni: v0211-sc5b.halo.test\nskip-cert-verify: true\nudp: true\n"
        ));
        warm_halo_quic_general(&ob_b, name_b, tcp_echo, &mock_b).await;
        let meta_b = Metadata::from_target(Network::Udp, "CreditSdB", None, targets_8[0].clone());
        let relay_b = ob_b.dial_udp(&meta_b).await.expect("sc5b dial_udp").conn;
        relay_b.send_to(b"SC5B-WARM", &targets_8[0]).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay_b.recv_from(&mut ubuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&ubuf[..n], b"SC5B-WARM");
        relay_b
            .send_to(b"SC5B-WARM-1", &targets_8[1])
            .await
            .unwrap();
        let (n1, _) = tokio::time::timeout(Duration::from_secs(2), relay_b.recv_from(&mut ubuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&ubuf[..n1], b"SC5B-WARM-1");
        assert_eq!(mock_b.active_bi_streams.load(Ordering::Acquire), 2);

        // Drop HaloOutbound right away (cancelling shutdown) and reset shard 0 -> failover aborts immediately with Err
        drop(ob_b);
        trig_b.fire();
        let dl_drop = Instant::now() + Duration::from_secs(1);
        while Instant::now() < dl_drop && mock_b.active_bi_streams.load(Ordering::Acquire) > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let t_sd = Instant::now();
        let send_res = tokio::time::timeout(
            Duration::from_millis(500),
            relay_b.send_to(b"SC5B-AFTER-DROP", &targets_8[0]),
        )
        .await
        .expect("post-drop failover send_to must abort in <500ms");
        assert!(
            send_res.is_err(),
            "post-drop HybridStreamUdpRelay failover must fail immediately via shutdown cancellation"
        );
        assert!(
            t_sd.elapsed() < Duration::from_millis(500),
            "post-drop failover abort took {:?}",
            t_sd.elapsed()
        );
        drop(relay_b);
        mock_b.stop();
    }

    bg_sd.cancel();
    dummy_h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_v0211_sharded_udp_single_shard_failure_and_partial_stream_reset() {
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let tcp_echo = start_tcp_echo_server().await;
    let dummy_h = ServerTestHarness::start("mode: direct\n").await;
    // 8 real UDP echo targets: 2 per DefaultHasher % 4 bucket, ordered [b0_0, b1_0, b2_0, b3_0, b0_1, b1_1, b2_1, b3_1]
    let targets = spawn_bucketed_udp_echo_targets(2, bg_sd.clone()).await;
    assert_eq!(targets.len(), 8);
    let mut ubuf = [0u8; 2048];

    // ---- Subcase A: HybridStreamUdpRelay (network: auto, udp-relay-mode: stream + real H2 on same port) ----
    {
        let port = free_port();
        let h_h2 = start_halo_single_listener(port, &pw, "h2").await;
        let trig_a = ShardResetTrigger::new();
        let mock = start_mock_halo_quic_peer(port, &pw, 16, Some((1, trig_a.clone())));
        let name = "halo-v0211-shard-reset-hybrid";
        let ob = h_h2.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {port}\npassword: \"{pw}\"\nnetwork: auto\nudp-relay-mode: stream\ntraffic-class: interactive\nsni: v0211-reset-a.halo.test\nskip-cert-verify: true\nudp: true\n"
        ));
        warm_halo_quic_fast_lane(&ob, name, tcp_echo, &mock).await;

        let mut live_tcp = open_held_tcp_echo(&ob, tcp_echo, b"HYB-TCP-PRE").await;
        let h2_before = halo_h2_dials_count();
        let udp_meta = Metadata::from_target(Network::Udp, "ResetHybrid", None, targets[0].clone());
        let relay = ob.dial_udp(&udp_meta).await.expect("hyb dial_udp").conn;

        for (i, tgt) in targets.iter().enumerate() {
            let msg = format!("HYB-PRE:{i:02}");
            relay.send_to(msg.as_bytes(), tgt).await.unwrap();
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut ubuf))
                    .await
                    .expect("hyb pre-reset recv timeout")
                    .unwrap();
            assert_eq!(&from, tgt);
            assert_eq!(&ubuf[..n], msg.as_bytes());
        }
        assert_eq!(
            mock.opened_udp_streams.load(Ordering::Acquire),
            4,
            "HybridStreamUdpRelay must open all 4 QUIC UDP shards"
        );
        assert_eq!(
            halo_h2_dials_count(),
            h2_before,
            "warm HybridStreamUdpRelay must have 0 H2 dials before shard reset"
        );
        assert_eq!(mock.active_bi_streams.load(Ordering::Acquire), 5);

        // Reset ONLY UDP shard #1 while shards #0/#2/#3 and concurrent TCP stream remain alive
        trig_a.fire();
        let dl_prop = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl_prop && mock.active_bi_streams.load(Ordering::Acquire) > 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            mock.active_bi_streams.load(Ordering::Acquire),
            1,
            "single-shard #1 reset must propagate and tear down all 4 UDP shards while leaving live TCP stream intact"
        );

        // Start with bucket-1 target (targets[1]) then verify ALL 8 targets deliver 100% via H2 fallback
        let check_order = [1usize, 5, 0, 2, 3, 4, 6, 7];
        for idx in check_order {
            let tgt = &targets[idx];
            let msg = format!("HYB-POST:{idx:02}");
            relay.send_to(msg.as_bytes(), tgt).await.unwrap();
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut ubuf))
                    .await
                    .expect("hyb post-reset H2 recv timeout")
                    .unwrap();
            assert_eq!(&from, tgt);
            assert_eq!(&ubuf[..n], msg.as_bytes());
        }
        assert!(
            halo_h2_dials_count() > h2_before,
            "HybridStreamUdpRelay must transition cleanly to H2 fallback after shard #1 reset"
        );
        assert_live_tcp_echo(&mut live_tcp, b"HYB-TCP-POST").await;

        drop(relay);
        drop(live_tcp);
        drop(ob);
        mock.stop();
        h_h2.shutdown().await;
    }

    // ---- Subcase B: AdaptiveHaloUdpRelay (network: quic, udp-relay-mode: auto, QuicStream fallback rebuild) ----
    {
        let port = free_port();
        let trig_b = ShardResetTrigger::new();
        let mock = start_mock_halo_quic_peer(port, &pw, 16, Some((1, trig_b.clone())));
        let name = "halo-v0211-shard-reset-adaptive";
        let ob = dummy_h.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {port}\npassword: \"{pw}\"\nnetwork: quic\nudp-relay-mode: auto\nudp-reprobe-ms: 60000\nudp-handoff-drain-ms: 50\ntraffic-class: interactive\nsni: v0211-reset-b.halo.test\nskip-cert-verify: true\nudp: true\n"
        ));
        warm_halo_quic_fast_lane(&ob, name, tcp_echo, &mock).await;

        let mut live_tcp = open_held_tcp_echo(&ob, tcp_echo, b"ADAPT-TCP-PRE").await;
        let h2_before = halo_h2_dials_count();
        let udp_meta =
            Metadata::from_target(Network::Udp, "ResetAdaptive", None, targets[0].clone());
        let relay = ob
            .dial_udp(&udp_meta)
            .await
            .expect("adaptive dial_udp")
            .conn;

        // Prime primary datagrams, then inject 50% PID loss to force QuicStream fallback
        relay.send_to(b"PRIME:WARM", &targets[0]).await.unwrap();
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut ubuf))
            .await
            .expect("adaptive prime recv timeout")
            .unwrap();
        assert_eq!(from, targets[0]);
        assert_eq!(&ubuf[..n], b"PRIME:WARM");

        mock.dgram_mode.store(1, Ordering::Release);
        let mut entered_fb = false;
        for i in 0u32..60 {
            let pkt = format!("PRIME:LOSS:{i:02}");
            relay.send_to(pkt.as_bytes(), &targets[0]).await.unwrap();
            let _ =
                tokio::time::timeout(Duration::from_millis(15), relay.recv_from(&mut ubuf)).await;
            if find_halo_pool_snap(name).is_some_and(|s| s["udpSessions"][0]["state"] == "fallback")
            {
                entered_fb = true;
                break;
            }
        }
        assert!(
            entered_fb,
            "AdaptiveHaloUdpRelay must enter QuicStream fallback under 50% datagram PID loss: {:?}",
            find_halo_pool_snap(name)
        );
        mock.dgram_mode.store(2, Ordering::Release);
        // Let 50ms handoff drain expire so no stale primary datagrams remain
        tokio::time::sleep(Duration::from_millis(70)).await;

        // Verify all 8 targets echo over 4-way ShardedQuicStreamUdpRelay with 0 H2 dials
        for (i, tgt) in targets.iter().enumerate() {
            let msg = format!("ADAPT-PRE:{i:02}");
            relay.send_to(msg.as_bytes(), tgt).await.unwrap();
            let dl = Instant::now() + Duration::from_secs(3);
            let mut matched = false;
            while Instant::now() < dl {
                let rem = dl.saturating_duration_since(Instant::now());
                let (n, from) = tokio::time::timeout(rem, relay.recv_from(&mut ubuf))
                    .await
                    .expect("adaptive pre-reset recv timeout")
                    .unwrap();
                if ubuf[..n].starts_with(b"PRIME:") {
                    continue;
                }
                assert_eq!(&from, tgt);
                assert_eq!(&ubuf[..n], msg.as_bytes());
                matched = true;
                break;
            }
            assert!(matched, "missing adaptive pre-reset echo for target {i}");
        }
        assert_eq!(mock.opened_udp_streams.load(Ordering::Acquire), 4);
        assert_eq!(halo_h2_dials_count(), h2_before);
        let snap_pre = find_halo_pool_snap(name).unwrap();
        let conn_id_pre = snap_pre["udpSessions"][0]["quicConnId"].as_u64().unwrap();
        let fb_id_pre = snap_pre["udpSessions"][0]["activeFallbackId"]
            .as_u64()
            .unwrap();
        assert_eq!(mock.active_bi_streams.load(Ordering::Acquire), 5);

        // Reset ONLY UDP shard #1 while the QUIC connection and concurrent TCP stream stay alive
        trig_b.fire();
        let dl_prop = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl_prop && mock.active_bi_streams.load(Ordering::Acquire) > 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            mock.active_bi_streams.load(Ordering::Acquire),
            1,
            "adaptive single-shard #1 reset must tear down all 4 old shards while keeping live TCP stream alive"
        );

        // Send all 8 targets starting with bucket-1 targets -> must rebuild fresh 4-shard relay on same live QUIC conn
        let check_order = [1usize, 5, 0, 2, 3, 4, 6, 7];
        for idx in check_order {
            let tgt = &targets[idx];
            let msg = format!("ADAPT-POST:{idx:02}");
            relay.send_to(msg.as_bytes(), tgt).await.unwrap();
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut ubuf))
                    .await
                    .expect("adaptive post-reset rebuilt recv timeout")
                    .unwrap();
            assert_eq!(&from, tgt);
            assert_eq!(&ubuf[..n], msg.as_bytes());
        }
        assert_eq!(
            mock.opened_udp_streams.load(Ordering::Acquire),
            8,
            "AdaptiveHaloUdpRelay must rebuild a fresh 4-shard ShardedQuicStreamUdpRelay (4 + 4 = 8 streams)"
        );
        assert_eq!(
            halo_h2_dials_count(),
            h2_before,
            "AdaptiveHaloUdpRelay (network: quic) rebuild must have 0 H2 dials"
        );
        let snap_post = find_halo_pool_snap(name).unwrap();
        assert_eq!(snap_post["udpSessions"][0]["primaryDead"], false);
        assert_eq!(
            snap_post["udpSessions"][0]["quicConnId"].as_u64(),
            Some(conn_id_pre),
            "rebuilt ShardedQuicStreamUdpRelay must reuse the live QUIC connection: {snap_post}"
        );
        assert!(
            snap_post["udpSessions"][0]["activeFallbackId"]
                .as_u64()
                .unwrap_or(0)
                > fb_id_pre,
            "rebuilt fallback slot must increment activeFallbackId: {snap_post}"
        );
        assert_live_tcp_echo(&mut live_tcp, b"ADAPT-TCP-POST").await;

        drop(relay);
        drop(live_tcp);
        drop(ob);
        mock.stop();
    }

    bg_sd.cancel();
    dummy_h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_v0211_background_task_cancellation_readonly_telemetry_and_baseline() {
    use fletch::transport::halo::{HaloTelemetry, CARRIER_H2, CARRIER_QUIC, HALO_ECHO_TARGET};
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    init_crypto_provider();
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let tcp_echo = start_tcp_echo_server().await;
    let udp_echo = start_udp_echo_server().await;
    let tel = HaloTelemetry::global();

    // Let any preceding test's async teardown settle before capturing baseline
    let dl_settle = Instant::now() + Duration::from_millis(500);
    while Instant::now() < dl_settle {
        if tel.carriers[CARRIER_QUIC]
            .active_conns
            .load(Ordering::Relaxed)
            == 0
            && tel.carriers[CARRIER_H2]
                .active_conns
                .load(Ordering::Relaxed)
                == 0
            && tel.udp_sessions_active.load(Ordering::Relaxed) == 0
            && tel.udp_queued_bytes.load(Ordering::Relaxed) == 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let base_q = tel.carriers[CARRIER_QUIC]
        .active_conns
        .load(Ordering::Relaxed);
    let base_h2 = tel.carriers[CARRIER_H2]
        .active_conns
        .load(Ordering::Relaxed);
    let base_udp_sess = tel.udp_sessions_active.load(Ordering::Relaxed);
    let base_udp_qb = tel.udp_queued_bytes.load(Ordering::Relaxed);

    let p_srv = free_port();
    let h_srv = start_halo_single_listener(p_srv, &pw, "auto").await;

    let hyb_name = "halo-v0211-life-hyb";
    let adapt_name = "halo-v0211-life-adapt";
    let h2_name = "halo-v0211-life-h2";
    let tcp_name = "halo-v0211-life-tcp";

    let ob_hyb = h_srv.outbound(&format!(
        "name: {hyb_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_srv}\npassword: \"{pw}\"\nnetwork: auto\nudp-relay-mode: stream\nport-hop-interval: 1\nsni: v0211-life-hyb.halo.test\nskip-cert-verify: true\nudp: true\n"
    ));
    let ob_adapt = h_srv.outbound(&format!(
        "name: {adapt_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_srv}\npassword: \"{pw}\"\nnetwork: auto\nudp-relay-mode: auto\nport-hop-interval: 1\nsni: v0211-life-adapt.halo.test\nskip-cert-verify: true\nudp: true\n"
    ));
    let ob_h2 = h_srv.outbound(&format!(
        "name: {h2_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_srv}\npassword: \"{pw}\"\nnetwork: h2\nport-hop-interval: 1\nsni: v0211-life-h2.halo.test\nskip-cert-verify: true\nudp: true\n"
    ));
    let ob_tcp = h_srv.outbound(&format!(
        "name: {tcp_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_srv}\npassword: \"{pw}\"\nnetwork: tcp\nflow: halo-splice\nsni: v0211-life-tcp.halo.test\nskip-cert-verify: true\nudp: true\n"
    ));

    // Warm QUIC pools + fast_lane, H2 prewarm, and TCP standby replenish
    assert_tcp_echo(&ob_hyb, tcp_echo, b"life-hyb-1").await;
    assert_tcp_echo(&ob_hyb, tcp_echo, b"life-hyb-2").await;
    assert_tcp_echo(&ob_adapt, tcp_echo, b"life-adapt-1").await;
    assert_tcp_echo(&ob_adapt, tcp_echo, b"life-adapt-2").await;
    assert_tcp_echo(&ob_h2, tcp_echo, b"life-h2-1").await;
    assert_tcp_echo(&ob_h2, tcp_echo, b"life-h2-2").await;
    assert_tcp_echo(&ob_tcp, tcp_echo, b"life-tcp-1").await;

    let dl_warm = Instant::now() + Duration::from_secs(4);
    while Instant::now() < dl_warm {
        let hyb_ok = find_halo_pool_snap(hyb_name).is_some_and(|s| {
            s["quicFastLane"] == true && s["quicActiveStreams"].as_u64() == Some(0)
        });
        let adapt_ok = find_halo_pool_snap(adapt_name).is_some_and(|s| {
            s["quicFastLane"] == true && s["quicActiveStreams"].as_u64() == Some(0)
        });
        let h2_ok = find_halo_pool_snap(h2_name).is_some_and(|s| {
            s["h2FastLane"] == true
                && s["h2Conns"].as_u64() == Some(5)
                && s["h2ActiveStreams"].as_u64() == Some(0)
        });
        let tcp_ok =
            find_halo_pool_snap(tcp_name).is_some_and(|s| s["tcpStandbyConns"].as_u64() == Some(6));
        if hyb_ok && adapt_ok && h2_ok && tcp_ok {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(find_halo_pool_snap(hyb_name).unwrap()["quicFastLane"], true);
    assert_eq!(find_halo_pool_snap(h2_name).unwrap()["h2FastLane"], true);
    assert!(
        find_halo_pool_snap(tcp_name).unwrap()["tcpStandbyConns"]
            .as_u64()
            .unwrap_or(0)
            >= 5
    );

    // Verify opening 1 4-shard HybridStreamUdpRelay increments udp_sessions_active by EXACTLY 1 (NOT 4),
    // and dropping it decrements udp_sessions_active back by 1.
    let mut ubuf = [0u8; 2048];
    let echo_tgt = TargetAddr::Ip(HALO_ECHO_TARGET);
    let echo_meta = Metadata::from_target(Network::Udp, "LifeHybUdp", None, echo_tgt.clone());
    let sess_before = tel.udp_sessions_active.load(Ordering::Relaxed);
    let hyb_relay = ob_hyb.dial_udp(&echo_meta).await.unwrap().conn;
    for i in 0u32..8 {
        let msg = format!("LIFE-SHARD:{i}");
        hyb_relay.send_to(msg.as_bytes(), &echo_tgt).await.unwrap();
        let (n, from) =
            tokio::time::timeout(Duration::from_secs(2), hyb_relay.recv_from(&mut ubuf))
                .await
                .expect("life sharded echo timeout")
                .unwrap();
        assert_eq!(from, echo_tgt);
        assert_eq!(&ubuf[..n], msg.as_bytes());
    }
    assert_eq!(
        find_halo_pool_snap(hyb_name).unwrap()["h2Conns"].as_u64(),
        Some(0),
        "life HybridStreamUdpRelay must run over 4-shard QUIC, not H2"
    );
    assert_eq!(
        tel.udp_sessions_active.load(Ordering::Relaxed),
        sess_before + 1,
        "1 4-shard HybridStreamUdpRelay must increment udp_sessions_active by exactly 1 (not 4)"
    );
    drop(hyb_relay);
    assert_eq!(
        tel.udp_sessions_active.load(Ordering::Relaxed),
        sess_before,
        "dropping 4-shard HybridStreamUdpRelay must decrement udp_sessions_active back by 1"
    );

    // Exercise AdaptiveHaloUdpRelay alongside 50 concurrent pools_json() reads
    let udp_tgt = TargetAddr::Ip(udp_echo);
    let adapt_meta = Metadata::from_target(Network::Udp, "LifeAdaptUdp", None, udp_tgt.clone());
    let adapt_relay = ob_adapt.dial_udp(&adapt_meta).await.unwrap().conn;
    assert_eq!(
        tel.udp_sessions_active.load(Ordering::Relaxed),
        sess_before + 1
    );

    let traffic_ob = ob_hyb.clone();
    let traffic_relay = adapt_relay.clone();
    let traffic_tgt = udp_tgt.clone();
    let traffic_task = tokio::spawn(async move {
        let mut rbuf = [0u8; 2048];
        for i in 0u32..6 {
            let msg = format!("LIFE-ADAPT:{i}");
            traffic_relay
                .send_to(msg.as_bytes(), &traffic_tgt)
                .await
                .unwrap();
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(2), traffic_relay.recv_from(&mut rbuf))
                    .await
                    .expect("life adapt recv timeout")
                    .unwrap();
            assert_eq!(from, traffic_tgt);
            assert_eq!(&rbuf[..n], msg.as_bytes());
            if i.is_multiple_of(2) {
                assert_tcp_echo(&traffic_ob, tcp_echo, b"life-concurrent-tcp").await;
            }
        }
    });

    let mut read_tasks = Vec::with_capacity(50);
    for _ in 0..50 {
        read_tasks.push(tokio::spawn(async move {
            let v = HaloTelemetry::global().pools_json();
            let arr = v["pools"].as_array().expect("pools_json().pools array");
            assert_eq!(v["count"].as_u64(), Some(arr.len() as u64));
            assert!(
                arr.iter().any(|p| p["name"] == hyb_name),
                "pools_json missing {hyb_name}"
            );
            assert!(
                arr.iter().any(|p| p["name"] == adapt_name),
                "pools_json missing {adapt_name}"
            );
            assert!(
                arr.iter().any(|p| p["name"] == h2_name),
                "pools_json missing {h2_name}"
            );
            assert!(
                arr.iter().any(|p| p["name"] == tcp_name),
                "pools_json missing {tcp_name}"
            );
        }));
    }
    traffic_task.await.unwrap();
    for t in read_tasks {
        t.await.unwrap();
    }

    // Verify pools_json() is strictly read-only: 50 concurrent reads must not mutate any pool counts
    let pool_counts = |name: &str| {
        let s = find_halo_pool_snap(name).unwrap();
        (
            s["quicGeneralConns"].as_u64().unwrap(),
            s["quicFastLane"].as_bool().unwrap(),
            s["h2Conns"].as_u64().unwrap(),
            s["h2FastLane"].as_bool().unwrap(),
            s["tcpStandbyConns"].as_u64().unwrap(),
        )
    };
    let dl_ro_idle = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl_ro_idle {
        if find_halo_pool_snap(hyb_name).is_some_and(|s| s["quicActiveStreams"].as_u64() == Some(0))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let names = [hyb_name, adapt_name, h2_name, tcp_name];
    let counts_before: Vec<_> = names.into_iter().map(pool_counts).collect();
    let mut ro_tasks = Vec::with_capacity(50);
    for _ in 0..50 {
        ro_tasks.push(tokio::spawn(async move {
            let v = HaloTelemetry::global().pools_json();
            assert!(v["pools"].is_array());
        }));
    }
    for t in ro_tasks {
        t.await.unwrap();
    }
    let counts_after: Vec<_> = names.into_iter().map(pool_counts).collect();
    assert_eq!(
        counts_before, counts_after,
        "50 concurrent pools_json() reads must not mutate pool counts"
    );

    // Drop all relays and HaloOutbounds (hot-reload teardown) while server stays up -> verify full reclamation <= 2s
    drop(adapt_relay);
    drop(ob_hyb);
    drop(ob_adapt);
    drop(ob_h2);
    drop(ob_tcp);

    let dl_reclaim = Instant::now() + Duration::from_secs(2);
    loop {
        let cur_q = tel.carriers[CARRIER_QUIC]
            .active_conns
            .load(Ordering::Relaxed);
        let cur_h2 = tel.carriers[CARRIER_H2]
            .active_conns
            .load(Ordering::Relaxed);
        let cur_udp = tel.udp_sessions_active.load(Ordering::Relaxed);
        let cur_qb = tel.udp_queued_bytes.load(Ordering::Relaxed);
        let all_unregistered = names.iter().all(|n| find_halo_pool_snap(n).is_none());
        if cur_q == base_q
            && cur_h2 == base_h2
            && cur_udp == base_udp_sess
            && cur_qb == base_udp_qb
            && all_unregistered
        {
            break;
        }
        assert!(
            Instant::now() < dl_reclaim,
            "Halo teardown did not return to pre-test baseline within 2s: quic={cur_q} (base={base_q}), h2={cur_h2} (base={base_h2}), udp_sessions={cur_udp} (base={base_udp_sess}), udp_queued={cur_qb} (base={base_udp_qb}), all_unregistered={all_unregistered}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    h_srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_quic_pool_atomic_slot_reservation_scales_four_concurrent() {
    use fletch::transport::halo::{HaloTelemetry, CARRIER_QUIC};
    use std::sync::atomic::Ordering;
    use std::time::Instant;
    use tokio::sync::Barrier;

    init_crypto_provider();
    let halo_pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let tcp_echo = start_tcp_echo_server().await;
    let p_srv = free_port();
    let h_srv = ServerTestHarness::start(&format!(
        r#"
log-level: silent
listeners:
  - name: halo-slot-srv
    type: halo
    listen: 127.0.0.1
    port: {p_srv}
    password: "{halo_pw}"
    self-signed: true
    udp: true
"#
    ))
    .await;

    let tel = HaloTelemetry::global();
    let base_q = tel.carriers[CARRIER_QUIC]
        .active_conns
        .load(Ordering::Relaxed);
    let meta = Metadata::from_target(Network::Tcp, "SlotTest", None, TargetAddr::Ip(tcp_echo));

    // Case A: Warm 1-conn QUIC pool -> 4 simultaneous dial_tcp calls deterministically scale to 4 conns.
    let warm_name = "halo-slot-warm-4x";
    let ob_warm = h_srv.outbound(&format!(
        "name: {warm_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_srv}\npassword: \"{halo_pw}\"\nnetwork: quic\nsni: slot-warm.halo.test\nskip-cert-verify: true\n"
    ));
    assert_tcp_echo(&ob_warm, tcp_echo, b"slot-warm-init").await;
    let dl_idle = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl_idle {
        if find_halo_pool_snap(warm_name).is_some_and(|s| {
            s["quicGeneralConns"].as_u64() == Some(1) && s["quicActiveStreams"].as_u64() == Some(0)
        }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let snap_w0 = find_halo_pool_snap(warm_name).unwrap();
    assert_eq!(snap_w0["quicGeneralConns"].as_u64(), Some(1));
    assert_eq!(snap_w0["quicActiveStreams"].as_u64(), Some(0));

    let barrier_a = Arc::new(Barrier::new(4));
    let mut tasks_a = Vec::with_capacity(4);
    for i in 0..4usize {
        let ob = ob_warm.clone();
        let m = meta.clone();
        let b = barrier_a.clone();
        tasks_a.push(tokio::spawn(async move {
            b.wait().await;
            let s = ob.dial_tcp(&m).await.unwrap().stream;
            let (mut rd, mut wr) = tokio::io::split(s);
            let msg = format!("slot-warm-stream-{i}");
            duplex_echo_split(&mut rd, &mut wr, msg.as_bytes()).await;
            (rd, wr)
        }));
    }
    let mut holders_a = Vec::with_capacity(4);
    for t in tasks_a {
        holders_a.push(t.await.unwrap());
    }
    let snap_wa = find_halo_pool_snap(warm_name).unwrap();
    assert_eq!(
        snap_wa["quicGeneralConns"].as_u64(),
        Some(4),
        "4 simultaneous dial_tcp calls on warm 1-conn pool must scale quicGeneralConns to 4: {snap_wa}"
    );
    assert_eq!(
        snap_wa["quicActiveStreams"].as_u64(),
        Some(4),
        "4 open streams must report exact quicActiveStreams == 4 (no ActiveSlotGuard double-count): {snap_wa}"
    );
    drop(holders_a);
    let snap_wa_done = find_halo_pool_snap(warm_name).unwrap();
    assert_eq!(
        snap_wa_done["quicActiveStreams"].as_u64(),
        Some(0),
        "dropping all 4 streams must return quicActiveStreams to 0: {snap_wa_done}"
    );

    // Case B: Cold 0-conn Auto pool -> 4 simultaneous dial_tcp calls scale in parallel to 4 conns.
    let cold_name = "halo-slot-cold-4x";
    let ob_cold = h_srv.outbound(&format!(
        "name: {cold_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_srv}\npassword: \"{halo_pw}\"\nnetwork: auto\nsni: slot-cold.halo.test\nskip-cert-verify: true\n"
    ));
    let barrier_b = Arc::new(Barrier::new(4));
    let mut tasks_b = Vec::with_capacity(4);
    for i in 0..4usize {
        let ob = ob_cold.clone();
        let m = meta.clone();
        let b = barrier_b.clone();
        tasks_b.push(tokio::spawn(async move {
            b.wait().await;
            let s = ob.dial_tcp(&m).await.unwrap().stream;
            let (mut rd, mut wr) = tokio::io::split(s);
            let msg = format!("slot-cold-stream-{i}");
            duplex_echo_split(&mut rd, &mut wr, msg.as_bytes()).await;
            (rd, wr)
        }));
    }
    let mut holders_b = Vec::with_capacity(4);
    for t in tasks_b {
        holders_b.push(t.await.unwrap());
    }
    let snap_cb = find_halo_pool_snap(cold_name).unwrap();
    assert_eq!(
        snap_cb["quicGeneralConns"].as_u64(),
        Some(4),
        "4 simultaneous dial_tcp calls on cold 0-conn pool must scale quicGeneralConns to 4: {snap_cb}"
    );
    assert_eq!(
        snap_cb["quicActiveStreams"].as_u64(),
        Some(4),
        "4 open cold streams must report exact quicActiveStreams == 4: {snap_cb}"
    );
    drop(holders_b);
    let snap_cb_done = find_halo_pool_snap(cold_name).unwrap();
    assert_eq!(
        snap_cb_done["quicActiveStreams"].as_u64(),
        Some(0),
        "dropping all 4 cold streams must return quicActiveStreams to 0: {snap_cb_done}"
    );

    drop(ob_warm);
    drop(ob_cold);
    let dl_reclaim = Instant::now() + Duration::from_secs(2);
    loop {
        let cur_q = tel.carriers[CARRIER_QUIC]
            .active_conns
            .load(Ordering::Relaxed);
        if cur_q == base_q
            && find_halo_pool_snap(warm_name).is_none()
            && find_halo_pool_snap(cold_name).is_none()
        {
            break;
        }
        assert!(
            Instant::now() < dl_reclaim,
            "QUIC pool active_conns did not reclaim to {base_q}, got {cur_q}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    h_srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_delay_probe_skips_prewarm_and_idle_reaper_reclaims() {
    use fletch::transport::halo::{HaloTelemetry, CARRIER_H2};
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    init_crypto_provider();
    let halo_pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let tcp_echo = start_tcp_echo_server().await;
    let p_srv = free_port();
    let h_srv = ServerTestHarness::start(&format!(
        r#"
log-level: silent
listeners:
  - name: halo-probe-reap-srv
    type: halo
    listen: 127.0.0.1
    port: {p_srv}
    password: "{halo_pw}"
    self-signed: true
    udp: true
"#
    ))
    .await;

    let tel = HaloTelemetry::global();
    let base_h2 = tel.carriers[CARRIER_H2]
        .active_conns
        .load(Ordering::Relaxed);

    let h2_name = "halo-probe-reap-h2";
    let ob_h2 = h_srv.outbound(&format!(
        "name: {h2_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_srv}\npassword: \"{halo_pw}\"\nnetwork: h2\nsni: probe-reap-h2.halo.test\nskip-cert-verify: true\npool-idle-timeout-ms: 150\npool-reap-tick-ms: 40\n"
    ));
    let tcp_name = "halo-probe-reap-tcp";
    let ob_tcp = h_srv.outbound(&format!(
        "name: {tcp_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_srv}\npassword: \"{halo_pw}\"\nnetwork: tcp\nflow: halo-splice\nsni: probe-reap-tcp.halo.test\nskip-cert-verify: true\n"
    ));

    let probe_meta =
        Metadata::from_target(Network::Tcp, "DelayProbe", None, TargetAddr::Ip(tcp_echo));
    for i in 0..5u8 {
        let mut s = ob_h2.dial_tcp(&probe_meta).await.unwrap().stream;
        let msg = [b'p', i];
        s.write_all(&msg).await.unwrap();
        s.flush().await.unwrap();
        let mut r = [0u8; 2];
        s.read_exact(&mut r).await.unwrap();
        assert_eq!(r, msg);
        drop(s);
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    let snap_h2 = find_halo_pool_snap(h2_name).unwrap();
    assert_eq!(
        snap_h2["h2Conns"].as_u64(),
        Some(1),
        "DelayProbe must NOT prewarm 5 H2 connections: {snap_h2}"
    );
    assert_eq!(
        snap_h2["h2FastLane"], false,
        "DelayProbe must NOT spawn H2 fast_lane prewarm: {snap_h2}"
    );
    assert_eq!(
        tel.carriers[CARRIER_H2]
            .active_conns
            .load(Ordering::Relaxed),
        base_h2 + 1,
        "only 1 H2 connection should exist after 5 DelayProbes"
    );

    for i in 0..5u8 {
        let mut s = ob_tcp.dial_tcp(&probe_meta).await.unwrap().stream;
        let msg = [b't', i];
        s.write_all(&msg).await.unwrap();
        s.flush().await.unwrap();
        let mut r = [0u8; 2];
        s.read_exact(&mut r).await.unwrap();
        assert_eq!(r, msg);
        drop(s);
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    let snap_tcp = find_halo_pool_snap(tcp_name).unwrap();
    assert_eq!(
        snap_tcp["tcpStandbyConns"].as_u64(),
        Some(0),
        "DelayProbe must NOT replenish TCP standby connections: {snap_tcp}"
    );

    // Without calling ob_h2 again (and while ob_h2 is still alive!), the on-demand idle reaper
    // must automatically close the expired H2 connection after pool-idle-timeout-ms (150ms).
    let dl_reap = Instant::now() + Duration::from_secs(2);
    loop {
        let cur_h2 = tel.carriers[CARRIER_H2]
            .active_conns
            .load(Ordering::Relaxed);
        let pool_h2 = find_halo_pool_snap(h2_name)
            .and_then(|s| s["h2Conns"].as_u64())
            .unwrap_or(99);
        if cur_h2 == base_h2 && pool_h2 == 0 {
            break;
        }
        assert!(
            Instant::now() < dl_reap,
            "on-demand idle reaper did not reclaim idle H2 conn while outbound remained alive: active_conns={cur_h2} (base={base_h2}), pool_h2={pool_h2}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    drop(ob_h2);
    drop(ob_tcp);
    h_srv.shutdown().await;
}
