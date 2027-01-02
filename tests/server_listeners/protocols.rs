use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keygen_config_rules_hotreload_and_self_loop() {
    init_crypto_provider();

    // 1. CLI keygen parsing & generation
    let a1 = CliArgs::parse_from_iter(["fletch", "keygen", "reality"]).unwrap();
    assert_eq!(a1.keygen_cmd, Some(KeygenCommand::Reality));
    let out = generate_keygen_output(KeygenCommand::Reality);
    let (mut priv_k, mut pub_k) = (None, None);
    for line in out.lines() {
        if let Some(v) = line.strip_prefix("PrivateKey: ") {
            priv_k = Some(parse_reality_key(v).unwrap());
        } else if let Some(v) = line.strip_prefix("PublicKey: ") {
            pub_k = Some(parse_reality_key(v).unwrap());
        }
    }
    assert_eq!(x25519_basepoint(priv_k.unwrap()), pub_k.unwrap());
    assert!(uuid::Uuid::parse_str(generate_keygen_output(KeygenCommand::Uuid).trim()).is_ok());
    assert_eq!(
        b64::STANDARD
            .decode(generate_keygen_output(KeygenCommand::Ss2022_128).trim())
            .unwrap()
            .len(),
        16
    );
    assert_eq!(
        b64::STANDARD
            .decode(generate_keygen_output(KeygenCommand::Ss2022_256).trim())
            .unwrap()
            .len(),
        32
    );

    // 2. Validation rejections
    assert!(parse_and_validate_yaml(
        "listeners:\n  - name: bad-tls\n    type: trojan\n    port: 443\n    password: p\n"
    )
    .is_err());
    assert!(parse_and_validate_yaml(
        "listeners:\n  - name: bad-proxy\n    type: mixed\n    port: 1080\n    proxy: MISSING\n"
    )
    .is_err());

    // 3. IN-NAME / IN-PORT / IN-USER rules, per-listener proxy override, self-loop protection, hot-reload
    let echo_addr = start_tcp_echo_server().await;
    let (p_allow, p_reject, p_reload) = (free_port(), free_port(), free_port());
    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: l-allow
    type: socks5
    listen: 127.0.0.1
    port: {p_allow}
    users:
      - username: alice
        password: secret
      - username: bob
        password: secret
  - name: l-reject
    type: socks5
    listen: 127.0.0.1:{p_reject}
    proxy: REJECT
rules:
  - IN-USER,bob,REJECT
  - IN-NAME,l-allow,DIRECT
  - IN-PORT,{p_allow},DIRECT
  - MATCH,REJECT
"#
    ))
    .await;

    let loop_meta = Metadata::from_target(
        Network::Tcp,
        "Test",
        None,
        TargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], p_allow))),
    );
    assert!(h.tun.is_self_loop_target(&loop_meta));

    h.assert_tcp(
        &format!("name: c-alice\ntype: socks5\nserver: 127.0.0.1\nport: {p_allow}\nusername: alice\npassword: secret\n"),
        echo_addr,
        b"hello-alice-rule",
    )
    .await;
    assert_tcp_closed_or_err(
        &h.outbound(&format!("name: c-bob\ntype: socks5\nserver: 127.0.0.1\nport: {p_allow}\nusername: bob\npassword: secret\n")),
        echo_addr,
    )
    .await;
    assert_tcp_closed_or_err(
        &h.outbound(&format!(
            "name: c-rej\ntype: socks5\nserver: 127.0.0.1\nport: {p_reject}\n"
        )),
        echo_addr,
    )
    .await;

    // Hot-reload listeners to a new port
    let yaml2 = format!(
        "listeners:\n  - name: l-reloaded\n    type: socks5\n    listen: 127.0.0.1\n    port: {p_reload}\n"
    );
    h.tun
        .reload_config(parse_and_validate_yaml(&yaml2).unwrap())
        .await
        .expect("hot-reload listeners");
    h.assert_tcp(
        &format!("name: c-rel\ntype: socks5\nserver: 127.0.0.1\nport: {p_reload}\n"),
        echo_addr,
        b"after-hot-reload",
    )
    .await;
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_cert_mtime_hot_reload_and_self_signed() {
    init_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path) = (dir.path().join("srv.crt"), dir.path().join("srv.key"));

    let write_cert = |host: &str| {
        let cert = rcgen::generate_simple_self_signed(vec![host.into()]).unwrap();
        let der = cert.cert.der().as_ref().to_vec();
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
        der
    };
    let der_a = write_cert("alpha.local");

    let srv_cfg = build_rustls_server_config(&ServerTlsOptions {
        cert: Some("srv.crt".into()),
        key: Some("srv.key".into()),
        self_signed: false,
        sni_hint: None,
        alpn: vec!["http/1.1".into()],
        workdir: dir.path().to_path_buf(),
        reload_interval_secs: 0,
    })
    .unwrap();

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let acc = TlsAcceptor::from(srv_cfg);
    tokio::spawn(async move {
        for _ in 0..2 {
            let (s, _) = ln.accept().await.unwrap();
            let a = acc.clone();
            tokio::spawn(async move {
                if let Ok(mut ts) = a.accept(s).await {
                    let _ = ts.write_all(b"ok").await;
                    let _ = ts.shutdown().await;
                }
            });
        }
    });

    let cli_opts = TlsOptions {
        sni: "localhost".into(),
        alpn: vec!["http/1.1".into()],
        skip_cert_verify: true,
    };
    let fetch_peer_der = || async {
        let s = connect_tls(
            TcpStream::connect(addr).await.unwrap(),
            &cli_opts,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        s.get_ref().1.peer_certificates().unwrap()[0]
            .as_ref()
            .to_vec()
    };

    assert_eq!(fetch_peer_der().await, der_a);
    tokio::time::sleep(Duration::from_millis(60)).await;
    let der_b = write_cert("beta.local");
    assert_ne!(der_a, der_b);
    assert_eq!(fetch_peer_der().await, der_b);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_http_socks5_server_auth_tls_and_udp() {
    let (tcp_echo, udp_echo) = (start_tcp_echo_server().await, start_udp_echo_server().await);
    let (p_mix, p_tls, p_s5_tls) = (free_port(), free_port(), free_port());

    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: mix-auth
    type: mixed
    listen: 127.0.0.1
    port: {p_mix}
    users:
      alice: pass123
  - name: http-tls
    type: http
    listen: 127.0.0.1
    port: {p_tls}
    tls: true
    self-signed: true
    username: bob
    password: secret
  - name: s5-tls
    type: socks5
    listen: 127.0.0.1
    port: {p_s5_tls}
    tls: true
    self-signed: true
    username: bob
    password: secret
"#
    ))
    .await;

    h.assert_tcp_udp(
        &format!("name: s5\ntype: socks5\nserver: 127.0.0.1\nport: {p_mix}\nusername: alice\npassword: pass123\nudp: true\n"),
        tcp_echo,
        udp_echo,
        b"socks5-auth-tcp",
        b"socks5-auth-udp",
    )
    .await;
    let ob_bad = h.outbound(&format!(
        "name: s5b\ntype: socks5\nserver: 127.0.0.1\nport: {p_mix}\nusername: alice\npassword: wrong\n"
    ));
    let meta = Metadata::from_target(Network::Tcp, "Test", None, TargetAddr::Ip(tcp_echo));
    assert!(ob_bad.dial_tcp(&meta).await.is_err());

    h.assert_tcp(
        &format!("name: ht\ntype: http\nserver: 127.0.0.1\nport: {p_mix}\nusername: alice\npassword: pass123\n"),
        tcp_echo,
        b"http-basic-auth",
    )
    .await;
    h.assert_tcp(
        &format!("name: hts\ntype: http\nserver: 127.0.0.1\nport: {p_tls}\ntls: true\nskip-cert-verify: true\nusername: bob\npassword: secret\n"),
        tcp_echo,
        b"https-tls-basic-auth",
    )
    .await;
    h.assert_tcp_udp(
        &format!("name: s5t\ntype: socks5\nserver: 127.0.0.1\nport: {p_s5_tls}\ntls: true\nskip-cert-verify: true\nusername: bob\npassword: secret\nudp: true\n"),
        tcp_echo,
        udp_echo,
        b"socks5-tls-tcp",
        b"socks5-tls-udp",
    )
    .await;
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_classic_and_ss2022_eih_tcp_udp() {
    let (tcp_echo, udp_echo) = (start_tcp_echo_server().await, start_udp_echo_server().await);
    let (p_classic, p_2022, p_eih, p_xchacha) =
        (free_port(), free_port(), free_port(), free_port());
    let (psk16_srv, psk16_usr, psk32) = (
        b64::STANDARD.encode([0x11u8; 16]),
        b64::STANDARD.encode([0x22u8; 16]),
        b64::STANDARD.encode([0x33u8; 32]),
    );

    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: ss-classic
    type: shadowsocks
    listen: 127.0.0.1
    port: {p_classic}
    cipher: aes-256-gcm
    password: classic-password
  - name: ss-2022
    type: ss
    listen: 127.0.0.1
    port: {p_2022}
    cipher: 2022-blake3-aes-128-gcm
    password: "{psk16_srv}"
  - name: ss-2022-eih
    type: ss
    listen: 127.0.0.1
    port: {p_eih}
    cipher: 2022-blake3-aes-128-gcm
    password: "{psk16_srv}"
    users:
      - username: alice
        password: "{psk16_usr}"
  - name: ss-2022-chacha
    type: ss
    listen: 127.0.0.1
    port: {p_xchacha}
    cipher: 2022-blake3-chacha20-poly1305
    password: "{psk32}"
"#
    ))
    .await;

    for (port, cipher, pw) in [
        (p_classic, "aes-256-gcm", "classic-password".to_string()),
        (p_2022, "2022-blake3-aes-128-gcm", psk16_srv.clone()),
        (
            p_eih,
            "2022-blake3-aes-128-gcm",
            format!("{psk16_srv}:{psk16_usr}"),
        ),
        (p_xchacha, "2022-blake3-chacha20-poly1305", psk32),
    ] {
        h.assert_tcp_udp(
            &format!("name: c-{port}\ntype: ss\nserver: 127.0.0.1\nport: {port}\ncipher: {cipher}\npassword: \"{pw}\"\nudp: true\n"),
            tcp_echo,
            udp_echo,
            format!("ss-tcp-{cipher}-{port}").as_bytes(),
            format!("ss-udp-{cipher}-{port}").as_bytes(),
        )
        .await;
    }
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_udp_replay_protection_and_nat_roaming() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::UdpSocket;

    async fn start_counting_udp_echo() -> (SocketAddr, Arc<AtomicUsize>, CancellationToken) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = CancellationToken::new();
        let (h, s) = (hits.clone(), stop.clone());
        tokio::spawn(async move {
            let mut buf = [0u8; 65535];
            loop {
                let (n, peer) = tokio::select! {
                    _ = s.cancelled() => break,
                    r = sock.recv_from(&mut buf) => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                h.fetch_add(1, Ordering::SeqCst);
                let _ = sock.send_to(&buf[..n], peer).await;
            }
        });
        (addr, hits, stop)
    }

    async fn capture_ss_udp_packets(
        h: &ServerTestHarness,
        cipher: &str,
        pw: &str,
        target: SocketAddr,
        payloads: &[&[u8]],
    ) -> Vec<Vec<u8>> {
        let cap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cap_port = cap.local_addr().unwrap().port();
        let ob = h.outbound(&format!(
            "name: cap-{cap_port}\ntype: ss\nserver: 127.0.0.1\nport: {cap_port}\ncipher: {cipher}\npassword: \"{pw}\"\nudp: true\n"
        ));
        let tgt = TargetAddr::Ip(target);
        let meta = Metadata::from_target(Network::Udp, "Test", None, tgt.clone());
        let relay = ob.dial_udp(&meta).await.expect("dial_udp").conn;
        let mut out = Vec::with_capacity(payloads.len());
        let mut buf = [0u8; 65535];
        for p in payloads {
            relay.send_to(p, &tgt).await.expect("send_to capture");
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), cap.recv_from(&mut buf))
                .await
                .expect("capture recv timeout")
                .expect("capture recv");
            out.push(buf[..n].to_vec());
        }
        out
    }

    let (p_classic, p_classic_multi, p_2022, p_eih, p_xchacha, p_2022_short_ttl) = (
        free_port(),
        free_port(),
        free_port(),
        free_port(),
        free_port(),
        free_port(),
    );
    let (psk16_srv, psk16_usr, psk32) = (
        b64::STANDARD.encode([0x41u8; 16]),
        b64::STANDARD.encode([0x52u8; 16]),
        b64::STANDARD.encode([0x63u8; 32]),
    );

    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: ss-classic-single
    type: ss
    listen: 127.0.0.1
    port: {p_classic}
    cipher: aes-128-gcm
    password: classic-single-pw
  - name: ss-classic-multi
    type: ss
    listen: 127.0.0.1
    port: {p_classic_multi}
    cipher: aes-256-gcm
    users:
      - username: alice
        password: classic-alice-pw
      - username: bob
        password: classic-bob-pw
  - name: ss-2022-aes
    type: ss
    listen: 127.0.0.1
    port: {p_2022}
    cipher: 2022-blake3-aes-128-gcm
    password: "{psk16_srv}"
  - name: ss-2022-eih
    type: ss
    listen: 127.0.0.1
    port: {p_eih}
    cipher: 2022-blake3-aes-128-gcm
    password: "{psk16_srv}"
    users:
      - username: alice
        password: "{psk16_usr}"
  - name: ss-2022-xchacha
    type: ss
    listen: 127.0.0.1
    port: {p_xchacha}
    cipher: 2022-blake3-chacha20-poly1305
    password: "{psk32}"
  - name: ss-2022-short-ttl
    type: ss
    listen: 127.0.0.1
    port: {p_2022_short_ttl}
    cipher: 2022-blake3-aes-128-gcm
    password: "{psk16_srv}"
    udp-idle-timeout: 1
"#
    ))
    .await;

    // 1. Classic AEAD UDP (single-key and multi-user): same-port and cross-port replays must be dropped.
    for (port, cipher, pw) in [
        (p_classic, "aes-128-gcm", "classic-single-pw"),
        (p_classic_multi, "aes-256-gcm", "classic-bob-pw"),
    ] {
        let (sink_addr, hits, stop) = start_counting_udp_echo().await;
        let pkts = capture_ss_udp_packets(
            &h,
            cipher,
            pw,
            sink_addr,
            &[b"classic-pkt-1", b"classic-pkt-2"],
        )
        .await;
        let srv: SocketAddr = ([127, 0, 0, 1], port).into();
        let c1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let c2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut rbuf = [0u8; 2048];

        // Initial packet succeeds.
        c1.send_to(&pkts[0], srv).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), c1.recv_from(&mut rbuf))
            .await
            .expect("classic initial echo timeout")
            .unwrap();
        assert!(n > 0);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Same-port replay must be dropped.
        c1.send_to(&pkts[0], srv).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), c1.recv_from(&mut rbuf))
                .await
                .is_err(),
            "classic {cipher} accepted same-port replay"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Cross-port replay must be dropped.
        c2.send_to(&pkts[0], srv).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), c2.recv_from(&mut rbuf))
                .await
                .is_err(),
            "classic {cipher} accepted cross-port replay"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Fresh packet with a new salt still succeeds.
        c1.send_to(&pkts[1], srv).await.unwrap();
        let (n2, _) = tokio::time::timeout(Duration::from_secs(2), c1.recv_from(&mut rbuf))
            .await
            .expect("classic fresh packet timeout")
            .unwrap();
        assert!(n2 > 0);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        stop.cancel();
    }

    // 2. SS-2022 UDP (AES-GCM, EIH multi-user, XChaCha20-Poly1305):
    //    same-port & cross-port replays rejected, NAT port roaming with higher pid preserved.
    for (port, cipher, pw) in [
        (p_2022, "2022-blake3-aes-128-gcm", psk16_srv.clone()),
        (
            p_eih,
            "2022-blake3-aes-128-gcm",
            format!("{psk16_srv}:{psk16_usr}"),
        ),
        (p_xchacha, "2022-blake3-chacha20-poly1305", psk32.clone()),
    ] {
        let (sink_addr, hits, stop) = start_counting_udp_echo().await;
        let pkts = capture_ss_udp_packets(
            &h,
            cipher,
            &pw,
            sink_addr,
            &[
                b"ss2022-pid0",
                b"ss2022-pid1-roam",
                b"ss2022-pid2-roam-back",
            ],
        )
        .await;
        let srv: SocketAddr = ([127, 0, 0, 1], port).into();
        let s1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let s2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut rbuf = [0u8; 2048];

        // Initial packet (pid=0) from s1 reaches sink and returns encrypted response.
        s1.send_to(&pkts[0], srv).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), s1.recv_from(&mut rbuf))
            .await
            .expect("ss2022 initial echo timeout")
            .unwrap();
        assert!(n > 0);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Same-port replay of pid=0 must be dropped.
        s1.send_to(&pkts[0], srv).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), s1.recv_from(&mut rbuf))
                .await
                .is_err(),
            "ss2022 {cipher} accepted same-port replay"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Cross-port replay of pid=0 from s2 must be dropped (no fresh replay=(0,0) session).
        s2.send_to(&pkts[0], srv).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), s2.recv_from(&mut rbuf))
                .await
                .is_err(),
            "ss2022 {cipher} accepted cross-port replay"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Legitimate NAT port roaming: fresh pid=1 from s2 succeeds and updates reply peer to s2.
        s2.send_to(&pkts[1], srv).await.unwrap();
        let (n2, _) = tokio::time::timeout(Duration::from_secs(2), s2.recv_from(&mut rbuf))
            .await
            .expect("ss2022 NAT roam echo timeout on new port")
            .unwrap();
        assert!(n2 > 0);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        // s1 must not receive s2's roamed reply.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), s1.recv_from(&mut rbuf))
                .await
                .is_err()
        );

        // Replay of pid=1 from old port s1 must be dropped and must not hijack peer back to s1.
        s1.send_to(&pkts[1], srv).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(150), s1.recv_from(&mut rbuf))
                .await
                .is_err()
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // Fresh pid=2 from s1 succeeds again.
        s1.send_to(&pkts[2], srv).await.unwrap();
        let (n3, _) = tokio::time::timeout(Duration::from_secs(2), s1.recv_from(&mut rbuf))
            .await
            .expect("ss2022 roam-back echo timeout")
            .unwrap();
        assert!(n3 > 0);
        assert_eq!(hits.load(Ordering::SeqCst), 3);
        stop.cancel();
    }

    // 3. Session-table eviction resistance & replay persistence after idle expiry.
    {
        let (sink_addr, hits, stop) = start_counting_udp_echo().await;
        let pkts = capture_ss_udp_packets(
            &h,
            "2022-blake3-aes-128-gcm",
            &psk16_srv,
            sink_addr,
            &[b"expire-pid0", b"expire-pid1"],
        )
        .await;
        let srv: SocketAddr = ([127, 0, 0, 1], p_2022_short_ttl).into();
        let s1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut rbuf = [0u8; 2048];

        s1.send_to(&pkts[0], srv).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), s1.recv_from(&mut rbuf))
            .await
            .expect("short-ttl initial echo")
            .unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Flood replays from 32 distinct source ports: none may reach sink or create sessions.
        for _ in 0..32 {
            let spoof = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            spoof.send_to(&pkts[0], srv).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Wait past udp-idle-timeout (1s) + sweep interval (0.5s) so the session is idle-evicted.
        tokio::time::sleep(Duration::from_millis(1600)).await;

        // Replaying pid=0 after session eviction must STILL be rejected by the 65s replay cache.
        let s_after = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s_after.send_to(&pkts[0], srv).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), s_after.recv_from(&mut rbuf))
                .await
                .is_err(),
            "ss2022 accepted replay after session idle-expiry"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Sending a fresh pid=1 recreates the session and succeeds.
        s_after.send_to(&pkts[1], srv).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), s_after.recv_from(&mut rbuf))
            .await
            .expect("fresh pid after idle-expiry timeout")
            .unwrap();
        assert!(n > 0);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        stop.cancel();
    }

    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_classic_udp_cached_peer_key_and_switching() {
    use fletch::inbound::server::shadowsocks::ClassicSsUdpBenchHarness;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::UdpSocket;

    // 1. Direct unit checks on decrypt_ss_udp_req via ClassicSsUdpBenchHarness
    {
        let mut yaml = String::from(
            "mode: rule\nlog-level: silent\nlisteners:\n  - name: ss-unit\n    type: ss\n    listen: 127.0.0.1\n    port: 19999\n    cipher: aes-128-gcm\n    users:\n",
        );
        for i in 0..8 {
            yaml.push_str(&format!(
                "      - username: user-{i}\n        password: pw-unit-{i}\n"
            ));
        }
        let cfg = parse_and_validate_yaml(&yaml).unwrap();
        let lcfg = cfg.listeners[0].clone();
        let tmp = tempfile::tempdir().unwrap();
        let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();

        let mut harness = ClassicSsUdpBenchHarness::new(&lcfg).unwrap();
        let peer: SocketAddr = "127.0.0.1:45678".parse().unwrap();
        let target = TargetAddr::Ip("127.0.0.1:5353".parse().unwrap());
        harness.cache_peer(tun, &lcfg, peer, 7).unwrap();

        // Cached fast-path hit for last user (user-7)
        let pkt_u7 = harness
            .encrypt_for_user(7, &target, b"cached-hit-payload")
            .unwrap();
        let mut pkt_u7_try = pkt_u7.clone();
        let (u, addr, pl) = harness
            .decrypt_cached_reused_scratch(peer, &mut pkt_u7_try)
            .expect("cached hit must decrypt");
        assert_eq!(u.as_deref(), Some("user-7"));
        assert_eq!(addr, target);
        assert_eq!(pl, b"cached-hit-payload");

        // Replay of the exact same salt on cached hit must fail immediately
        let mut pkt_u7_replay = pkt_u7;
        assert!(
            harness
                .decrypt_cached_reused_scratch(peer, &mut pkt_u7_replay)
                .is_err(),
            "replayed salt on cached hit must be rejected"
        );

        // Invalid packet from cached peer must fail without corrupting state
        let mut garbage = vec![0xAAu8; 96];
        assert!(harness
            .decrypt_cached_reused_scratch(peer, &mut garbage)
            .is_err());

        // Fallback to another user (user-2) from the same cached peer must succeed
        // (verifying failed cached trial did not mutate `rest`)
        let mut pkt_u2 = harness
            .encrypt_for_user(2, &target, b"fallback-user-2")
            .unwrap();
        let (u2, addr2, pl2) = harness
            .decrypt_cached_reused_scratch(peer, &mut pkt_u2)
            .expect("fallback scan must succeed when peer switches key");
        assert_eq!(u2.as_deref(), Some("user-2"));
        assert_eq!(addr2, target);
        assert_eq!(pl2, b"fallback-user-2");

        // Subsequent cached-key packet still succeeds
        let mut pkt_u7_fresh = harness
            .encrypt_for_user(7, &target, b"still-cached")
            .unwrap();
        let (u7b, _, pl7b) = harness
            .decrypt_cached_reused_scratch(peer, &mut pkt_u7_fresh)
            .expect("cached key must still work after invalid/fallback packets");
        assert_eq!(u7b.as_deref(), Some("user-7"));
        assert_eq!(pl7b, b"still-cached");
    }

    // 2. End-to-end Classic multi-user UDP listener tests:
    //    cached hits, replay rejection, invalid packets, same-peer key switch & IN-USER routing.
    let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_sock.local_addr().unwrap();
    let echo_hits = Arc::new(AtomicUsize::new(0));
    let echo_stop = CancellationToken::new();
    {
        let hits = echo_hits.clone();
        let stop = echo_stop.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 65535];
            loop {
                let (n, peer) = tokio::select! {
                    _ = stop.cancelled() => break,
                    r = echo_sock.recv_from(&mut buf) => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                hits.fetch_add(1, Ordering::SeqCst);
                let _ = echo_sock.send_to(&buf[..n], peer).await;
            }
        });
    }

    let port = free_port();
    let listener_yaml = format!(
        r#"
listeners:
  - name: ss-classic-cache
    type: ss
    listen: 127.0.0.1
    port: {port}
    cipher: aes-128-gcm
    users:
      - username: alice
        password: pw-alice-cache
      - username: bob
        password: pw-bob-cache
      - username: charlie
        password: pw-charlie-cache
rules:
  - IN-USER,charlie,REJECT
  - MATCH,DIRECT
"#
    );
    let h = ServerTestHarness::start(&listener_yaml).await;
    let parsed_cfg = parse_and_validate_yaml(&listener_yaml).unwrap();
    let lcfg = parsed_cfg.listeners[0].clone();
    let codec = ClassicSsUdpBenchHarness::new(&lcfg).unwrap();

    // Per-user single-key decoders to verify which key encrypted the server response
    let single_user_decoder = |uname: &str, pw: &str| {
        let y = format!(
            "listeners:\n  - name: dec-{uname}\n    type: ss\n    listen: 127.0.0.1\n    port: 1\n    cipher: aes-128-gcm\n    users:\n      - username: {uname}\n        password: {pw}\n"
        );
        let c = parse_and_validate_yaml(&y).unwrap();
        ClassicSsUdpBenchHarness::new(&c.listeners[0]).unwrap()
    };
    let dec_alice = single_user_decoder("alice", "pw-alice-cache");
    let dec_bob = single_user_decoder("bob", "pw-bob-cache");

    let srv: SocketAddr = ([127, 0, 0, 1], port).into();
    let target = TargetAddr::Ip(echo_addr);
    let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dummy_peer: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let mut rbuf = [0u8; 4096];

    // Step A: Multiple packets from the same peer using alice (index 0) -> cached fast-path hits
    let alice_pkt1 = codec.encrypt_for_user(0, &target, b"alice-msg-1").unwrap();
    for (idx, payload) in [
        (1usize, b"alice-msg-1".as_slice()),
        (2, b"alice-msg-2".as_slice()),
        (3, b"alice-msg-3".as_slice()),
    ] {
        let pkt = if idx == 1 {
            alice_pkt1.clone()
        } else {
            codec.encrypt_for_user(0, &target, payload).unwrap()
        };
        cli.send_to(&pkt, srv).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), cli.recv_from(&mut rbuf))
            .await
            .expect("alice echo timeout")
            .unwrap();
        let mut resp_for_bob = rbuf[..n].to_vec();
        assert!(
            dec_bob
                .decrypt_uncached_fresh_scratch(dummy_peer, &mut resp_for_bob)
                .is_err(),
            "alice response must not decrypt with bob's key"
        );
        let mut resp_for_alice = rbuf[..n].to_vec();
        let (_, _, dec_pl) = dec_alice
            .decrypt_uncached_fresh_scratch(dummy_peer, &mut resp_for_alice)
            .expect("alice response must decrypt with alice's key");
        assert_eq!(dec_pl, payload);
        assert_eq!(echo_hits.load(Ordering::SeqCst), idx);
    }

    // Step B: Replay salt on cached hit must be rejected
    cli.send_to(&alice_pkt1, srv).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(200), cli.recv_from(&mut rbuf))
            .await
            .is_err(),
        "replayed packet on cached peer must be dropped"
    );
    assert_eq!(echo_hits.load(Ordering::SeqCst), 3);

    // Step C: Invalid packet from cached peer must be dropped and leave session intact
    cli.send_to(&[0xDEu8; 64], srv).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(150), cli.recv_from(&mut rbuf))
            .await
            .is_err(),
        "invalid packet must be dropped"
    );
    assert_eq!(echo_hits.load(Ordering::SeqCst), 3);

    let alice_pkt4 = codec
        .encrypt_for_user(0, &target, b"alice-after-bad")
        .unwrap();
    cli.send_to(&alice_pkt4, srv).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), cli.recv_from(&mut rbuf))
        .await
        .expect("alice echo after invalid packet")
        .unwrap();
    let mut resp = rbuf[..n].to_vec();
    let (_, _, dec_pl) = dec_alice
        .decrypt_uncached_fresh_scratch(dummy_peer, &mut resp)
        .expect("alice cached session must remain intact");
    assert_eq!(dec_pl, b"alice-after-bad");
    assert_eq!(echo_hits.load(Ordering::SeqCst), 4);

    // Step D: Same-peer key switch from alice -> bob (index 1) refreshes session and response key
    for (expected_hits, payload) in [
        (5usize, b"bob-switch-1".as_slice()),
        (6, b"bob-cached-2".as_slice()),
    ] {
        let pkt = codec.encrypt_for_user(1, &target, payload).unwrap();
        cli.send_to(&pkt, srv).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), cli.recv_from(&mut rbuf))
            .await
            .expect("bob echo timeout after key switch")
            .unwrap();
        let mut resp_alice = rbuf[..n].to_vec();
        assert!(
            dec_alice
                .decrypt_uncached_fresh_scratch(dummy_peer, &mut resp_alice)
                .is_err(),
            "bob response must not decrypt with old alice key"
        );
        let mut resp_bob = rbuf[..n].to_vec();
        let (_, _, dec_pl) = dec_bob
            .decrypt_uncached_fresh_scratch(dummy_peer, &mut resp_bob)
            .expect("bob response must decrypt with new bob key");
        assert_eq!(dec_pl, payload);
        assert_eq!(echo_hits.load(Ordering::SeqCst), expected_hits);
    }

    // Step E: Same-peer key switch to charlie (index 2, blocked by IN-USER,charlie,REJECT)
    let charlie_pkt = codec
        .encrypt_for_user(2, &target, b"charlie-blocked")
        .unwrap();
    cli.send_to(&charlie_pkt, srv).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(250), cli.recv_from(&mut rbuf))
            .await
            .is_err(),
        "charlie must be rejected by IN-USER rule after same-peer key switch"
    );
    assert_eq!(echo_hits.load(Ordering::SeqCst), 6);

    // Switching back from charlie -> alice on the same peer works again
    let alice_back = codec.encrypt_for_user(0, &target, b"alice-back").unwrap();
    cli.send_to(&alice_back, srv).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), cli.recv_from(&mut rbuf))
        .await
        .expect("alice echo after switching back from charlie")
        .unwrap();
    let mut resp_back = rbuf[..n].to_vec();
    let (_, _, dec_pl) = dec_alice
        .decrypt_uncached_fresh_scratch(dummy_peer, &mut resp_back)
        .expect("alice response after switching back");
    assert_eq!(dec_pl, b"alice-back");
    assert_eq!(echo_hits.load(Ordering::SeqCst), 7);

    echo_stop.cancel();
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_server_tls_ws_grpc_udp_and_fallback() {
    let (tcp_echo, udp_echo) = (start_tcp_echo_server().await, start_udp_echo_server().await);

    let fb_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fb_addr = fb_ln.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = fb_ln.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nDECOY_WEB_OK")
                    .await;
                let _ = s.shutdown().await;
            });
        }
    });

    let (p_tls, p_ws, p_grpc) = (free_port(), free_port(), free_port());
    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: tr-tls
    type: trojan
    listen: 127.0.0.1
    port: {p_tls}
    self-signed: true
    password: tr-secret-password
    fallback: "{fb_addr}"
  - name: tr-ws
    type: trojan
    listen: 127.0.0.1
    port: {p_ws}
    self-signed: true
    password: tr-ws-password
    network: ws
    ws-opts:
      path: /trojan-ws
  - name: tr-grpc
    type: trojan
    listen: 127.0.0.1
    port: {p_grpc}
    self-signed: true
    password: tr-grpc-password
    network: grpc
    grpc-opts:
      grpc-service-name: TrGun
"#
    ))
    .await;

    h.assert_tcp_udp(
        &format!("name: tr1\ntype: trojan\nserver: 127.0.0.1\nport: {p_tls}\npassword: tr-secret-password\nskip-cert-verify: true\nudp: true\n"),
        tcp_echo,
        udp_echo,
        b"trojan-tls-tcp",
        b"trojan-tls-udp",
    )
    .await;

    // Short HTTP probe (< 58B) must immediately reach decoy fallback without hanging
    let mut probe = connect_tls(
        TcpStream::connect(("127.0.0.1", p_tls)).await.unwrap(),
        &TlsOptions {
            sni: "localhost".into(),
            alpn: vec!["http/1.1".into()],
            skip_cert_verify: true,
        },
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    probe
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    probe.flush().await.unwrap();
    let mut fb_resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), probe.read_to_end(&mut fb_resp))
        .await
        .expect("trojan fallback must not hang on short HTTP probe")
        .unwrap();
    assert!(String::from_utf8_lossy(&fb_resp).contains("DECOY_WEB_OK"));

    h.assert_tcp(
        &format!("name: tr2\ntype: trojan\nserver: 127.0.0.1\nport: {p_ws}\npassword: tr-ws-password\nskip-cert-verify: true\nnetwork: ws\nws-opts:\n  path: /trojan-ws\n"),
        tcp_echo,
        b"trojan-ws",
    )
    .await;
    h.assert_tcp(
        &format!("name: tr3\ntype: trojan\nserver: 127.0.0.1\nport: {p_grpc}\npassword: tr-grpc-password\nskip-cert-verify: true\nnetwork: grpc\ngrpc-opts:\n  grpc-service-name: TrGun\n"),
        tcp_echo,
        b"trojan-grpc",
    )
    .await;
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_server_tls_ws_h2_grpc_vision_and_reality_fallback() {
    let (tcp_echo, udp_echo_1, udp_echo_2) = (
        start_tcp_echo_server().await,
        start_udp_echo_server().await,
        start_udp_echo_server().await,
    );

    // Inner TLS 1.3 echo server to verify Vision Mode::RawDirect splice
    let inner_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let inner_addr = inner_ln.local_addr().unwrap();
    let inner_acc = TlsAcceptor::from(
        build_rustls_server_config(&ServerTlsOptions {
            cert: None,
            key: None,
            self_signed: true,
            sni_hint: Some("inner.local".into()),
            alpn: vec!["http/1.1".into()],
            workdir: std::env::temp_dir(),
            reload_interval_secs: 5,
        })
        .unwrap(),
    );
    tokio::spawn(async move {
        while let Ok((s, _)) = inner_ln.accept().await {
            let a = inner_acc.clone();
            tokio::spawn(async move {
                if let Ok(mut ts) = a.accept(s).await {
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = ts.read(&mut buf).await {
                        if n == 0
                            || ts.write_all(&buf[..n]).await.is_err()
                            || ts.flush().await.is_err()
                        {
                            break;
                        }
                    }
                    let _ = ts.shutdown().await;
                }
            });
        }
    });

    // REALITY fallback decoy server (answers both plain HTTP probes and raw TCP)
    let decoy_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_addr = decoy_ln.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = decoy_ln.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let resp: &[u8] = if n > 0 && buf[0] == b'G' {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nREALITY_DECOY"
                } else {
                    b"REALITY_FALLBACK_RAW"
                };
                let _ = s.write_all(resp).await;
                let _ = s.shutdown().await;
            });
        }
    });

    let uid = uuid::Uuid::new_v4();
    let mut priv_k = [0x55u8; 32];
    priv_k[0] &= 248;
    priv_k[31] = (priv_k[31] & 127) | 64;
    let (priv_b64, pub_b64) = (
        b64::URL_SAFE_NO_PAD.encode(priv_k),
        b64::URL_SAFE_NO_PAD.encode(x25519_basepoint(priv_k)),
    );
    let sid_hex = "0123456789abcdef";
    let (p_reality, p_vision_tls, p_ws, p_h2, p_grpc) = (
        free_port(),
        free_port(),
        free_port(),
        free_port(),
        free_port(),
    );

    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: vl-reality
    type: vless
    listen: 127.0.0.1
    port: {p_reality}
    users:
      - username: real-user
        uuid: "{uid}"
        flow: xtls-rprx-vision-udp443
    reality-config:
      dest: "{decoy_addr}"
      private-key: "{priv_b64}"
      short-id:
        - "{sid_hex}"
      server-names:
        - "www.microsoft.com"
  - name: vl-vision-tls
    type: vless
    listen: 127.0.0.1
    port: {p_vision_tls}
    self-signed: true
    uuid: "{uid}"
    flow: xtls-rprx-vision
  - name: vl-ws
    type: vless
    listen: 127.0.0.1
    port: {p_ws}
    tls: true
    self-signed: true
    uuid: "{uid}"
    network: ws
    ws-opts:
      path: /vless-ws
  - name: vl-h2
    type: vless
    listen: 127.0.0.1
    port: {p_h2}
    tls: true
    self-signed: true
    uuid: "{uid}"
    network: h2
    h2-opts:
      path: /vless-h2
  - name: vl-grpc
    type: vless
    listen: 127.0.0.1
    port: {p_grpc}
    tls: true
    self-signed: true
    uuid: "{uid}"
    network: grpc
    grpc-opts:
      grpc-service-name: VlGun
"#
    ))
    .await;

    // 1. VLESS + REALITY + Vision: plain TCP, inner TLS 1.3 RawDirect, multi-target XUDP
    let ob_real = h.outbound(&format!(
        "name: vl-r\ntype: vless\nserver: 127.0.0.1\nport: {p_reality}\nuuid: \"{uid}\"\nflow: xtls-rprx-vision-udp443\nservername: www.microsoft.com\nudp: true\nreality-opts:\n  public-key: \"{pub_b64}\"\n  short-id: \"{sid_hex}\"\n"
    ));
    assert_tcp_echo(&ob_real, tcp_echo, b"vless-reality-vision-plain-tcp").await;

    let inner_meta = Metadata::from_target(Network::Tcp, "Test", None, TargetAddr::Ip(inner_addr));
    let mut inner_tls_s = connect_tls(
        ob_real.dial_tcp(&inner_meta).await.unwrap().stream,
        &TlsOptions {
            sni: "inner.local".into(),
            alpn: vec!["http/1.1".into()],
            skip_cert_verify: true,
        },
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let bulk = vec![0x5au8; 48 * 1024];
    inner_tls_s.write_all(&bulk).await.unwrap();
    inner_tls_s.flush().await.unwrap();
    let mut got_bulk = vec![0u8; bulk.len()];
    inner_tls_s.read_exact(&mut got_bulk).await.unwrap();
    assert_eq!(got_bulk, bulk);

    let xudp = ob_real
        .dial_udp(&Metadata::from_target(
            Network::Udp,
            "Test",
            None,
            TargetAddr::Ip(udp_echo_1),
        ))
        .await
        .unwrap()
        .conn;
    for (dst, msg) in [
        (udp_echo_1, b"xudp-one".as_slice()),
        (udp_echo_2, b"xudp-two".as_slice()),
    ] {
        let mut ub = [0u8; 2048];
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut matched = false;
        while std::time::Instant::now() < deadline {
            xudp.send_to(msg, &TargetAddr::Ip(dst)).await.unwrap();
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_millis(250), xudp.recv_from(&mut ub)).await
            {
                if &ub[..n] == msg {
                    matched = true;
                    break;
                }
            }
        }
        assert!(matched, "XUDP echo timed out for {dst}");
    }

    // 2. REALITY active probe fallback & wrong short-id rejection
    let mut http_probe = TcpStream::connect(("127.0.0.1", p_reality)).await.unwrap();
    http_probe
        .write_all(b"GET / HTTP/1.1\r\nHost: www.microsoft.com\r\n\r\n")
        .await
        .unwrap();
    let mut decoy_resp = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        http_probe.read_to_end(&mut decoy_resp),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(String::from_utf8_lossy(&decoy_resp).contains("REALITY_DECOY"));

    let ob_bad = h.outbound(&format!(
        "name: vl-bad\ntype: vless\nserver: 127.0.0.1\nport: {p_reality}\nuuid: \"{uid}\"\nservername: www.microsoft.com\nreality-opts:\n  public-key: \"{pub_b64}\"\n  short-id: \"deadbeef00000000\"\n"
    ));
    assert!(ob_bad.dial_tcp(&inner_meta).await.is_err());

    // 3. VLESS + TLS+Vision, WS (+std UDP), H2, gRPC
    h.assert_tcp(
        &format!("name: vl-v\ntype: vless\nserver: 127.0.0.1\nport: {p_vision_tls}\nuuid: \"{uid}\"\ntls: true\nskip-cert-verify: true\nflow: xtls-rprx-vision\n"),
        tcp_echo,
        b"vless-tls-vision",
    )
    .await;
    h.assert_tcp_udp(
        &format!("name: vl-w\ntype: vless\nserver: 127.0.0.1\nport: {p_ws}\nuuid: \"{uid}\"\ntls: true\nskip-cert-verify: true\nnetwork: ws\npacket-encoding: none\nudp: true\nws-opts:\n  path: /vless-ws\n"),
        tcp_echo,
        udp_echo_1,
        b"vless-ws-tcp",
        b"vless-ws-std-udp",
    )
    .await;
    h.assert_tcp(
        &format!("name: vl-h2\ntype: vless\nserver: 127.0.0.1\nport: {p_h2}\nuuid: \"{uid}\"\ntls: true\nskip-cert-verify: true\nnetwork: h2\nh2-opts:\n  path: /vless-h2\n"),
        tcp_echo,
        b"vless-h2-tcp",
    )
    .await;
    h.assert_tcp(
        &format!("name: vl-g\ntype: vless\nserver: 127.0.0.1\nport: {p_grpc}\nuuid: \"{uid}\"\ntls: true\nskip-cert-verify: true\nnetwork: grpc\ngrpc-opts:\n  grpc-service-name: VlGun\n"),
        tcp_echo,
        b"vless-grpc-tcp",
    )
    .await;
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vmess_server_aead_multiuser_ciphers_ws_grpc_and_udp() {
    let (tcp_echo, udp_echo) = (start_tcp_echo_server().await, start_udp_echo_server().await);
    let (u1, u2) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    let (p_tcp, p_ws, p_grpc) = (free_port(), free_port(), free_port());

    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: vm-tcp
    type: vmess
    listen: 127.0.0.1
    port: {p_tcp}
    users:
      - username: u1
        uuid: "{u1}"
      - username: u2
        uuid: "{u2}"
  - name: vm-ws
    type: vmess
    listen: 127.0.0.1
    port: {p_ws}
    tls: true
    self-signed: true
    uuid: "{u1}"
    network: ws
    ws-opts:
      path: /vmess-ws
  - name: vm-grpc
    type: vmess
    listen: 127.0.0.1
    port: {p_grpc}
    tls: true
    self-signed: true
    uuid: "{u2}"
    network: grpc
    grpc-opts:
      grpc-service-name: VmGun
"#
    ))
    .await;

    for (uid, cipher) in [(u1, "aes-128-gcm"), (u2, "chacha20-poly1305"), (u1, "zero")] {
        h.assert_tcp_udp(
            &format!("name: vm-{cipher}\ntype: vmess\nserver: 127.0.0.1\nport: {p_tcp}\nuuid: \"{uid}\"\nalterId: 0\ncipher: {cipher}\nudp: true\n"),
            tcp_echo,
            udp_echo,
            format!("vmess-{cipher}-tcp").as_bytes(),
            format!("vmess-{cipher}-udp").as_bytes(),
        )
        .await;
    }
    h.assert_tcp(
        &format!("name: vm-w\ntype: vmess\nserver: 127.0.0.1\nport: {p_ws}\nuuid: \"{u1}\"\nalterId: 0\ncipher: auto\ntls: true\nskip-cert-verify: true\nnetwork: ws\nws-opts:\n  path: /vmess-ws\n"),
        tcp_echo,
        b"vmess-ws-tcp",
    )
    .await;
    h.assert_tcp(
        &format!("name: vm-g\ntype: vmess\nserver: 127.0.0.1\nport: {p_grpc}\nuuid: \"{u2}\"\nalterId: 0\ncipher: auto\ntls: true\nskip-cert-verify: true\nnetwork: grpc\ngrpc-opts:\n  grpc-service-name: VmGun\n"),
        tcp_echo,
        b"vmess-grpc-tcp",
    )
    .await;
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anytls_server_mux_uot_and_custom_padding() {
    let (tcp_echo, udp_echo) = (start_tcp_echo_server().await, start_udp_echo_server().await);
    let p_any = free_port();

    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: any-in
    type: anytls
    listen: 127.0.0.1
    port: {p_any}
    self-signed: true
    users:
      alice: anytls-pass-a
      bob: anytls-pass-b
    padding-scheme:
      - "stop=4"
      - "0=30-30"
      - "1=120-200"
      - "2=200-300"
      - "3=100-150"
"#
    ))
    .await;

    let ob = h.outbound(&format!(
        "name: any1\ntype: anytls\nserver: 127.0.0.1\nport: {p_any}\npassword: anytls-pass-a\nskip-cert-verify: true\nudp: true\n"
    ));

    // Concurrent multiplexed TCP streams over shared AnyTLS v2 session
    let mut joins = Vec::new();
    for i in 0..4 {
        let obc = ob.clone();
        joins.push(tokio::spawn(async move {
            assert_tcp_echo(&obc, tcp_echo, format!("anytls-mux-stream-{i}").as_bytes()).await;
        }));
    }
    for j in joins {
        j.await.unwrap();
    }
    assert_udp_echo(&ob, udp_echo, b"anytls-uot-udp-payload").await;

    // AnyTLS UoT v2 (exact sing-box / mihomo wire format: Request header uses SOCKS5 ATYP 0x01,
    // while per-packet frames use UoT AddrParser ATYP 0x00)
    {
        use bytes::{BufMut, BytesMut};
        use fletch::common::udp_frame::{parse_anytls_uot_frame, FrameParse};
        use fletch::proxy::outbound::anytls::write_uot_addr;
        use sha2::{Digest, Sha256};

        let mut tls = connect_tls(
            TcpStream::connect(("127.0.0.1", p_any)).await.unwrap(),
            &TlsOptions {
                sni: "localhost".into(),
                alpn: Vec::new(),
                skip_cert_verify: true,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let mut hs = BytesMut::new();
        hs.put_slice(&Sha256::digest(b"anytls-pass-a"));
        hs.put_u16(0);
        let push_frame = |dst: &mut BytesMut, cmd: u8, sid: u32, body: &[u8]| {
            dst.put_u8(cmd);
            dst.put_u32(sid);
            dst.put_u16(body.len() as u16);
            dst.put_slice(body);
        };
        push_frame(&mut hs, 4, 0, b"v=2\nclient=sing-test");
        push_frame(&mut hs, 1, 1, &[]);
        let mut init = BytesMut::new();
        TargetAddr::Domain("sp.v2.udp-over-tcp.arpa".into(), 0)
            .write_socks5(&mut init)
            .unwrap();
        init.put_u8(0);
        TargetAddr::Ip(udp_echo).write_socks5(&mut init).unwrap();
        push_frame(&mut hs, 2, 1, &init);
        tls.write_all(&hs).await.unwrap();
        tls.flush().await.unwrap();

        let msg = b"sing-uot-v2-socksaddr-hdr";
        let mut pkt = BytesMut::new();
        write_uot_addr(&TargetAddr::Ip(udp_echo), &mut pkt).unwrap();
        pkt.put_u16(msg.len() as u16);
        pkt.put_slice(msg);
        let mut psh = BytesMut::new();
        push_frame(&mut psh, 2, 1, &pkt);

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let (mut got_echo, mut saw_server_settings) = (false, false);
        while std::time::Instant::now() < deadline && !got_echo {
            tls.write_all(&psh).await.unwrap();
            tls.flush().await.unwrap();
            let step_dl = std::time::Instant::now() + Duration::from_millis(250);
            while std::time::Instant::now() < step_dl {
                let rem = step_dl.saturating_duration_since(std::time::Instant::now());
                let mut hdr = [0u8; 7];
                let Ok(Ok(_)) = tokio::time::timeout(rem, tls.read_exact(&mut hdr)).await else {
                    break;
                };
                let flen = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                let mut body = vec![0u8; flen];
                tls.read_exact(&mut body).await.unwrap();
                if hdr[0] == 10 {
                    saw_server_settings = true;
                } else if hdr[0] == 2 && !body.is_empty() {
                    let FrameParse::Complete(frame) = parse_anytls_uot_frame(&body, true) else {
                        panic!("expected complete AnyTLS UoT frame");
                    };
                    let from = frame.addr.expect("UoT frame missing address");
                    let data = &body[frame.payload_range.0..frame.payload_range.1];
                    assert_eq!(from, TargetAddr::Ip(udp_echo));
                    assert_eq!(data, msg);
                    got_echo = true;
                    break;
                }
            }
        }
        assert!(
            saw_server_settings,
            "expected AnyTLS v2 CMD_SERVER_SETTINGS"
        );
        assert!(got_echo, "sing-style AnyTLS UoT v2 UDP echo timed out");
    }

    assert_tcp_closed_or_err(
        &h.outbound(&format!(
            "name: any-bad\ntype: anytls\nserver: 127.0.0.1\nport: {p_any}\npassword: wrong-pw\nskip-cert-verify: true\n"
        )),
        tcp_echo,
    )
    .await;
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anytls_mux_4x_bulk_backpressure_completes_without_truncation() {
    const STREAM_BYTES: usize = 8 * 1024 * 1024;
    let bulk_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bulk_addr = bulk_ln.local_addr().unwrap();
    let bulk_sd = CancellationToken::new();
    let srv_sd = bulk_sd.clone();
    tokio::spawn(async move {
        let block = Arc::new(vec![0x5Au8; 64 * 1024]);
        loop {
            let (mut s, _) = tokio::select! {
                biased;
                _ = srv_sd.cancelled() => break,
                r = bulk_ln.accept() => match r {
                    Ok(v) => v,
                    Err(_) => break,
                },
            };
            let _ = s.set_nodelay(true);
            let blk = block.clone();
            tokio::spawn(async move {
                let mut req = [0u8; 4];
                if s.read_exact(&mut req).await.is_err() {
                    return;
                }
                let mut rem = u32::from_be_bytes(req) as usize;
                while rem > 0 {
                    let n = rem.min(blk.len());
                    if s.write_all(&blk[..n]).await.is_err() {
                        return;
                    }
                    rem -= n;
                }
                let _ = s.shutdown().await;
            });
        }
    });

    let p_any = free_port();
    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: any-bp
    type: anytls
    listen: 127.0.0.1
    port: {p_any}
    self-signed: true
    users:
      alice: anytls-bp-pass
"#
    ))
    .await;

    let ob = h.outbound(&format!(
        "name: any-bp-cli\ntype: anytls\nserver: 127.0.0.1\nport: {p_any}\npassword: anytls-bp-pass\nsni: localhost\nskip-cert-verify: true\nmax-streams-per-session: 4\n"
    ));

    // Warm the shared AnyTLS v2 session first so all 4 streams multiplex on one TLS connection.
    {
        let meta = Metadata::from_target(Network::Tcp, "Test", None, TargetAddr::Ip(bulk_addr));
        let mut s = ob.dial_tcp(&meta).await.unwrap().stream;
        s.write_all(&64u32.to_be_bytes()).await.unwrap();
        s.flush().await.unwrap();
        let mut buf = [0u8; 64];
        s.read_exact(&mut buf).await.unwrap();
        assert!(buf.iter().all(|&b| b == 0x5A));
    }

    let mut handles = Vec::with_capacity(4);
    for idx in 0..4usize {
        let obc = ob.clone();
        handles.push(tokio::spawn(async move {
            let meta = Metadata::from_target(Network::Tcp, "Test", None, TargetAddr::Ip(bulk_addr));
            let mut s = obc.dial_tcp(&meta).await.expect("dial_tcp").stream;
            s.write_all(&(STREAM_BYTES as u32).to_be_bytes())
                .await
                .unwrap();
            s.flush().await.unwrap();
            let mut buf = vec![0u8; 64 * 1024];
            let mut got = 0usize;
            let mut paused = false;
            while got < STREAM_BYTES {
                let n = tokio::time::timeout(Duration::from_secs(15), s.read(&mut buf))
                    .await
                    .unwrap_or_else(|_| panic!("stream {idx} timed out at {got}/{STREAM_BYTES}"))
                    .unwrap_or_else(|e| {
                        panic!("stream {idx} read error at {got}/{STREAM_BYTES}: {e}")
                    });
                assert!(
                    n > 0,
                    "stream {idx} hit premature EOF at {got}/{STREAM_BYTES}"
                );
                assert!(buf[..n].iter().all(|&b| b == 0x5A));
                got += n;
                // Deliberately pause stream 0 after 64 KiB so its RX queue exceeds MAX_Q (4 MiB)
                // while streams 1..3 pump at full speed over the shared AnyTLS session.
                if idx == 0 && !paused && got >= 64 * 1024 {
                    paused = true;
                    tokio::time::sleep(Duration::from_millis(60)).await;
                }
            }
            assert_eq!(got, STREAM_BYTES);
            let _ = s.shutdown().await;
        }));
    }
    for jh in handles {
        jh.await.unwrap();
    }

    bulk_sd.cancel();
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anytls_server_closes_stalled_session_on_control_queue_overflow() {
    use bytes::{BufMut, BytesMut};
    use sha2::{Digest, Sha256};

    let tcp_echo = start_tcp_echo_server().await;
    let p_any = free_port();
    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: any-stalled
    type: anytls
    listen: 127.0.0.1
    port: {p_any}
    self-signed: true
    users:
      alice: verify-anytls-password
"#
    ))
    .await;

    let mut tls = connect_tls(
        TcpStream::connect(("127.0.0.1", p_any)).await.unwrap(),
        &TlsOptions {
            sni: "localhost".into(),
            alpn: Vec::new(),
            skip_cert_verify: true,
        },
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    let push_frame = |dst: &mut BytesMut, cmd: u8, sid: u32, body: &[u8]| {
        dst.put_u8(cmd);
        dst.put_u32(sid);
        dst.put_u16(body.len() as u16);
        dst.put_slice(body);
    };

    let mut hs = BytesMut::new();
    hs.put_slice(&Sha256::digest(b"verify-anytls-password"));
    hs.put_u16(0);
    push_frame(&mut hs, 4, 0, b"v=2\n"); // CMD_SETTINGS
    push_frame(&mut hs, 1, 1, &[]); // initial CMD_SYN sid=1
    tls.write_all(&hs).await.unwrap();
    tls.flush().await.unwrap();

    // Build a burst of duplicate CMD_SYN (sid=1) and CMD_HEART_REQ frames while never reading
    // server responses. Once the socket buffer fills and ctrl_tx overflows, the server must
    // cancel and close the stalled session instead of queuing unbounded control frames.
    let mut burst = BytesMut::with_capacity(7 * 1000);
    for _ in 0..800 {
        push_frame(&mut burst, 1, 1, &[]); // duplicate CMD_SYN -> CMD_SYNACK error
    }
    for _ in 0..200 {
        push_frame(&mut burst, 8, 0, &[]); // CMD_HEART_REQ -> CMD_HEART_RESP
    }
    let burst = burst.freeze();

    let closed_by_server = tokio::time::timeout(Duration::from_secs(15), async {
        for _ in 0..1000 {
            if tls.write_all(&burst).await.is_err() || tls.flush().await.is_err() {
                return true;
            }
        }
        false
    })
    .await
    .expect("stalled AnyTLS session test timed out");
    assert!(
        closed_by_server,
        "expected server to close stalled AnyTLS session on control queue overflow"
    );
    drop(tls);

    // Verify the listener remains healthy for normal AnyTLS clients.
    let ob = h.outbound(&format!(
        "name: any-ok\ntype: anytls\nserver: 127.0.0.1\nport: {p_any}\npassword: verify-anytls-password\nskip-cert-verify: true\n"
    ));
    assert_tcp_echo(&ob, tcp_echo, b"anytls-after-stalled-peer").await;
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hysteria2_server_quic_salamander_and_fragmented_udp() {
    let (tcp_echo, udp_echo) = (start_tcp_echo_server().await, start_udp_echo_server().await);
    let (p_hy2, p_sal) = (free_port(), free_port());

    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: hy2-plain
    type: hysteria2
    listen: 127.0.0.1
    port: {p_hy2}
    self-signed: true
    users:
      alice: hy2-secret
  - name: hy2-sal
    type: hy2
    listen: 127.0.0.1
    port: {p_sal}
    self-signed: true
    password: hy2-sal-password
    obfs: salamander
    obfs-password: sal-obfs-key
"#
    ))
    .await;

    let ob1 = h
        .assert_tcp_udp(
            &format!("name: h1\ntype: hysteria2\nserver: 127.0.0.1\nport: {p_hy2}\npassword: alice:hy2-secret\nskip-cert-verify: true\nudp: true\n"),
            tcp_echo,
            udp_echo,
            b"hy2-tcp-hello",
            b"hy2-udp-small",
        )
        .await;
    assert_udp_echo(&ob1, udp_echo, &vec![0x42u8; 3200]).await;

    let ob_bad = h.outbound(&format!(
        "name: h-bad\ntype: hysteria2\nserver: 127.0.0.1\nport: {p_hy2}\npassword: wrong-password\nskip-cert-verify: true\n"
    ));
    let meta = Metadata::from_target(Network::Tcp, "Test", None, TargetAddr::Ip(tcp_echo));
    assert!(ob_bad.dial_tcp(&meta).await.is_err());

    h.assert_tcp_udp(
        &format!("name: h2\ntype: hysteria2\nserver: 127.0.0.1\nport: {p_sal}\npassword: hy2-sal-password\nobfs: salamander\nobfs-password: sal-obfs-key\nskip-cert-verify: true\nudp: true\n"),
        tcp_echo,
        udp_echo,
        b"hy2-salamander-tcp",
        b"hy2-salamander-udp",
    )
    .await;
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tuic_v5_server_ekm_tcp_native_and_stream_udp() {
    let (tcp_echo, udp_echo) = (start_tcp_echo_server().await, start_udp_echo_server().await);
    let p_tuic = free_port();
    let uid = uuid::Uuid::new_v4();

    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: tuic-in
    type: tuic
    listen: 127.0.0.1
    port: {p_tuic}
    self-signed: true
    users:
      "{uid}": tuic-secret
"#
    ))
    .await;

    let ob_nat = h
        .assert_tcp_udp(
            &format!("name: t1\ntype: tuic\nserver: 127.0.0.1\nport: {p_tuic}\nuuid: \"{uid}\"\npassword: tuic-secret\nskip-cert-verify: true\nudp-relay-mode: native\nudp: true\n"),
            tcp_echo,
            udp_echo,
            b"tuic-v5-tcp-hello",
            b"tuic-v5-native-udp",
        )
        .await;
    assert_udp_echo(&ob_nat, udp_echo, &vec![0x7au8; 3200]).await;

    let ob_quic = h.outbound(&format!(
        "name: t2\ntype: tuic\nserver: 127.0.0.1\nport: {p_tuic}\nuuid: \"{uid}\"\npassword: tuic-secret\nskip-cert-verify: true\nudp-relay-mode: quic\nudp: true\n"
    ));
    assert_udp_echo(&ob_quic, udp_echo, b"tuic-v5-quic-stream-udp").await;

    assert_tcp_closed_or_err(
        &h.outbound(&format!(
            "name: t-bad\ntype: tuic\nserver: 127.0.0.1\nport: {p_tuic}\nuuid: \"{uid}\"\npassword: wrong-secret\nskip-cert-verify: true\n"
        )),
        tcp_echo,
    )
    .await;
    h.shutdown().await;
}

async fn dial_raw_tuic_v5(
    port: u16,
    uid: uuid::Uuid,
    password: &str,
    max_uni_streams: u32,
    stream_recv_window: Option<u32>,
) -> (quinn::Endpoint, quinn::Connection) {
    let mut tls = fletch::ring_client_config_builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TestSkipCertVerify))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut tr = quinn::TransportConfig::default();
    tr.max_concurrent_uni_streams(quinn::VarInt::from_u32(max_uni_streams));
    tr.datagram_receive_buffer_size(Some(65536));
    tr.datagram_send_buffer_size(65536);
    if let Some(win) = stream_recv_window {
        tr.stream_receive_window(quinn::VarInt::from_u32(win));
        tr.receive_window(quinn::VarInt::from_u32(256 * 1024));
    }
    let mut qcfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
    ));
    qcfg.transport_config(Arc::new(tr));
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(qcfg);
    let conn = ep
        .connect(([127, 0, 0, 1], port).into(), "localhost")
        .unwrap()
        .await
        .unwrap();

    // TUIC v5 CMD_AUTH (version=0x05, cmd=0x00, uuid[16], ekm_token[32])
    let mut tok = [0u8; 32];
    conn.export_keying_material(&mut tok, uid.as_bytes(), password.as_bytes())
        .unwrap();
    let mut auth_pkt = [0u8; 50];
    auth_pkt[0] = 0x05;
    auth_pkt[1] = 0x00;
    auth_pkt[2..18].copy_from_slice(uid.as_bytes());
    auth_pkt[18..50].copy_from_slice(&tok);
    let mut au = conn.open_uni().await.unwrap();
    au.write_all(&auth_pkt).await.unwrap();
    au.finish().unwrap();
    (ep, conn)
}

fn encode_tuic_udp_pkt(assoc_id: u16, pid: u16, dst: SocketAddr, payload: &[u8]) -> bytes::Bytes {
    use bytes::{BufMut, BytesMut};
    let mut ab = BytesMut::with_capacity(32);
    TargetAddr::Ip(dst).write_tuic(&mut ab).unwrap();
    let mut pkt = BytesMut::with_capacity(10 + ab.len() + payload.len());
    pkt.put_slice(&[0x05, 0x02]);
    pkt.put_u16(assoc_id);
    pkt.put_u16(pid);
    pkt.put_u8(1);
    pkt.put_u8(0);
    pkt.put_u16(payload.len() as u16);
    pkt.put_slice(&ab);
    pkt.put_slice(payload);
    pkt.freeze()
}

fn decode_tuic_udp_v4_pkt(raw: &[u8]) -> Option<(u16, &[u8])> {
    if raw.len() < 17 || raw[0] != 0x05 || raw[1] != 0x02 || raw[10] != 0x01 {
        return None;
    }
    let assoc_id = u16::from_be_bytes([raw[2], raw[3]]);
    let sz = u16::from_be_bytes([raw[8], raw[9]]) as usize;
    if 17 + sz > raw.len() {
        return None;
    }
    Some((assoc_id, &raw[17..17 + sz]))
}

async fn send_tuic_uni_pkt(conn: &quinn::Connection, pkt: &[u8]) {
    let mut u = conn.open_uni().await.unwrap();
    u.write_all(pkt).await.unwrap();
    u.finish().unwrap();
}

async fn send_tuic_dissociate(conn: &quinn::Connection, assoc_id: u16) {
    let mut u = conn.open_uni().await.unwrap();
    let mut pkt = [0u8; 4];
    pkt[0] = 0x05;
    pkt[1] = 0x03;
    pkt[2..4].copy_from_slice(&assoc_id.to_be_bytes());
    u.write_all(&pkt).await.unwrap();
    u.finish().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tuic_v5_udp_rx_tx_split_no_hol_blocking() {
    let udp_echo = start_udp_echo_server().await;
    // Delayed UDP responder (150 ms delay) to verify CMD_DISSOCIATE takes effect while uni-stream is stalled
    let delayed_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let delayed_addr = delayed_sock.local_addr().unwrap();
    let delayed_stop = CancellationToken::new();
    {
        let (sock, stop) = (delayed_sock.clone(), delayed_stop.clone());
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let (n, peer) = tokio::select! {
                    _ = stop.cancelled() => break,
                    r = sock.recv_from(&mut buf) => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let data = buf[..n].to_vec();
                let s = sock.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    let _ = s.send_to(&data, peer).await;
                });
            }
        });
    }

    let p_tuic = free_port();
    let uid = uuid::Uuid::new_v4();
    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: tuic-hol
    type: tuic
    listen: 127.0.0.1
    port: {p_tuic}
    self-signed: true
    users:
      "{uid}": tuic-hol-secret
"#
    ))
    .await;

    // Part A: Low uni-stream limit (2) + small stream_receive_window (512B).
    // Stall assoc 1 in QUIC uni-stream write_all, then verify:
    //  1. Assoc 2 (QUIC uni-stream) echoes within 100 ms.
    //  2. Assoc 3 (native datagram) echoes within 100 ms.
    //  3. CMD_DISSOCIATE for assoc 4 processes immediately and drops its delayed reply.
    {
        let (_ep, conn) = dial_raw_tuic_v5(p_tuic, uid, "tuic-hol-secret", 2, Some(512)).await;

        // Assoc 1: send 4096B packet in QUIC stream mode; accept server uni-stream and leave unread
        let stall_payload = vec![0x5au8; 4096];
        let pkt1 = encode_tuic_udp_pkt(1, 1, udp_echo, &stall_payload);
        send_tuic_uni_pkt(&conn, &pkt1).await;
        let _stalled_uni = tokio::time::timeout(Duration::from_secs(2), conn.accept_uni())
            .await
            .expect("assoc 1 uni-stream open timeout")
            .expect("assoc 1 uni-stream accept");
        // Give the server a moment to fill the 512B window and block in write_all()
        tokio::time::sleep(Duration::from_millis(30)).await;

        // 1. Assoc 2 (QUIC stream mode) must complete echo well before the 2s stall timeout
        let t_quic = std::time::Instant::now();
        let pkt2 = encode_tuic_udp_pkt(2, 1, udp_echo, b"assoc-2-quic-fast");
        send_tuic_uni_pkt(&conn, &pkt2).await;
        let mut s2 = tokio::time::timeout(Duration::from_millis(500), conn.accept_uni())
            .await
            .expect("assoc 2 uni-stream blocked by assoc 1 stall (>500ms)")
            .expect("assoc 2 accept_uni");
        let raw2 = tokio::time::timeout(Duration::from_millis(500), s2.read_to_end(4096))
            .await
            .expect("assoc 2 read_to_end timeout")
            .expect("assoc 2 read_to_end");
        let (aid2, body2) = decode_tuic_udp_v4_pkt(&raw2).expect("valid assoc 2 reply");
        assert_eq!(aid2, 2);
        assert_eq!(body2, b"assoc-2-quic-fast");
        assert!(
            t_quic.elapsed() < Duration::from_millis(500),
            "assoc 2 QUIC stream echo took {:?} (expected <500ms)",
            t_quic.elapsed()
        );

        // 2. Assoc 3 (native datagram mode) must complete echo well before the 2s stall timeout
        let t_nat = std::time::Instant::now();
        let pkt3 = encode_tuic_udp_pkt(3, 1, udp_echo, b"assoc-3-native-fast");
        conn.send_datagram(pkt3).unwrap();
        let raw3 = tokio::time::timeout(Duration::from_millis(500), conn.read_datagram())
            .await
            .expect("assoc 3 native datagram blocked by assoc 1 stall (>500ms)")
            .expect("assoc 3 read_datagram");
        let (aid3, body3) = decode_tuic_udp_v4_pkt(&raw3).expect("valid assoc 3 reply");
        assert_eq!(aid3, 3);
        assert_eq!(body3, b"assoc-3-native-fast");
        assert!(
            t_nat.elapsed() < Duration::from_millis(500),
            "assoc 3 native datagram echo took {:?} (expected <500ms)",
            t_nat.elapsed()
        );

        // 3. Inbound CMD_DISSOCIATE must process while assoc 1 is still stalled
        let pkt4 = encode_tuic_udp_pkt(4, 1, delayed_addr, b"assoc-4-dissoc");
        conn.send_datagram(pkt4).unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        send_tuic_dissociate(&conn, 4).await;
        // Wait past the 150 ms delayed echo; assoc 4 reply must NOT arrive
        let unexpected =
            tokio::time::timeout(Duration::from_millis(260), conn.read_datagram()).await;
        assert!(
            unexpected.is_err(),
            "received reply for dissociated assoc 4 while uni-stream was stalled: {:?}",
            unexpected
        );

        conn.close(0u32.into(), b"done");
    }

    // Part B: Exhausted MAX_STREAMS (max_concurrent_uni_streams = 1).
    // Stall server open_uni().await on assoc 10, then verify native datagrams on assoc 11 still echo within 100 ms.
    {
        let (_ep, conn) = dial_raw_tuic_v5(p_tuic, uid, "tuic-hol-secret", 1, None).await;

        // First packet consumes the single uni-stream credit; keep it unclosed/unread
        let pkt_a = encode_tuic_udp_pkt(10, 1, udp_echo, b"consume-slot-1");
        send_tuic_uni_pkt(&conn, &pkt_a).await;
        let _held_uni = tokio::time::timeout(Duration::from_secs(2), conn.accept_uni())
            .await
            .expect("assoc 10 first uni-stream timeout")
            .expect("assoc 10 accept_uni");

        // Second packet forces server open_uni().await to stall on MAX_STREAMS for 2s
        let pkt_b = encode_tuic_udp_pkt(10, 2, udp_echo, b"stall-open-uni");
        send_tuic_uni_pkt(&conn, &pkt_b).await;
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Native datagram on assoc 11 must still echo well before the 2s stall timeout
        let t_nat = std::time::Instant::now();
        let pkt11 = encode_tuic_udp_pkt(11, 1, udp_echo, b"native-under-max-streams");
        conn.send_datagram(pkt11).unwrap();
        let raw11 = tokio::time::timeout(Duration::from_millis(500), conn.read_datagram())
            .await
            .expect("native datagram blocked by MAX_STREAMS uni-stream stall (>500ms)")
            .expect("assoc 11 read_datagram");
        let (aid11, body11) = decode_tuic_udp_v4_pkt(&raw11).expect("valid assoc 11 reply");
        assert_eq!(aid11, 11);
        assert_eq!(body11, b"native-under-max-streams");
        assert!(
            t_nat.elapsed() < Duration::from_millis(500),
            "assoc 11 native datagram echo took {:?} (expected <500ms)",
            t_nat.elapsed()
        );

        conn.close(0u32.into(), b"done");
    }

    delayed_stop.cancel();
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tuic_v5_udp_32_assoc_backpressure_latency() {
    let udp_echo = start_udp_echo_server().await;
    let p_tuic = free_port();
    let uid = uuid::Uuid::new_v4();
    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: tuic-bench
    type: tuic
    listen: 127.0.0.1
    port: {p_tuic}
    self-signed: true
    users:
      "{uid}": tuic-bench-secret
"#
    ))
    .await;

    let (_ep, conn) = dial_raw_tuic_v5(p_tuic, uid, "tuic-bench-secret", 64, Some(512)).await;

    // Stall association 0 in QUIC uni-stream write_all (4096B > 512B stream_receive_window)
    let stall_pkt = encode_tuic_udp_pkt(0, 1, udp_echo, &vec![0xabu8; 4096]);
    send_tuic_uni_pkt(&conn, &stall_pkt).await;
    let _stalled = tokio::time::timeout(Duration::from_secs(2), conn.accept_uni())
        .await
        .expect("stalled assoc 0 uni-stream timeout")
        .expect("stalled assoc 0 accept_uni");
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Dispatch 32 concurrent uncongested associations x 5 packets = 160 packets
    const ASSOCS: u16 = 32;
    const PKTS_PER_ASSOC: u16 = 5;
    let total_expected = (ASSOCS as usize) * (PKTS_PER_ASSOC as usize);

    let sent_at: Arc<dashmap::DashMap<(u16, u16), std::time::Instant>> =
        Arc::new(dashmap::DashMap::new());
    let latencies_us: Arc<parking_lot::Mutex<Vec<u64>>> =
        Arc::new(parking_lot::Mutex::new(Vec::with_capacity(total_expected)));

    // Reader task draining all incoming uni-stream replies
    let reader_done = CancellationToken::new();
    let reader_handle = {
        let (rc, rs, rl, rstop) = (
            conn.clone(),
            sent_at.clone(),
            latencies_us.clone(),
            reader_done.clone(),
        );
        tokio::spawn(async move {
            let mut tasks = Vec::new();
            loop {
                let mut u = tokio::select! {
                    biased;
                    _ = rstop.cancelled() => break,
                    r = rc.accept_uni() => match r {
                        Ok(s) => s,
                        Err(_) => break,
                    }
                };
                let (rs2, rl2) = (rs.clone(), rl.clone());
                tasks.push(tokio::spawn(async move {
                    if let Ok(raw) = u.read_to_end(4096).await {
                        if let Some((aid, body)) = decode_tuic_udp_v4_pkt(&raw) {
                            if body.len() >= 2 {
                                let seq = u16::from_be_bytes([body[0], body[1]]);
                                if let Some((_, t0)) = rs2.remove(&(aid, seq)) {
                                    rl2.lock().push(t0.elapsed().as_micros() as u64);
                                }
                            }
                        }
                    }
                }));
            }
            for t in tasks {
                let _ = t.await;
            }
        })
    };

    // Spawn 32 concurrent sender tasks
    let mut senders = Vec::with_capacity(ASSOCS as usize);
    for assoc_id in 1..=ASSOCS {
        let (sc, ss) = (conn.clone(), sent_at.clone());
        senders.push(tokio::spawn(async move {
            for seq in 0..PKTS_PER_ASSOC {
                let mut payload = [0u8; 16];
                payload[..2].copy_from_slice(&seq.to_be_bytes());
                payload[2..4].copy_from_slice(&assoc_id.to_be_bytes());
                let pkt = encode_tuic_udp_pkt(assoc_id, seq + 1, udp_echo, &payload);
                ss.insert((assoc_id, seq), std::time::Instant::now());
                send_tuic_uni_pkt(&sc, &pkt).await;
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }));
    }
    for s in senders {
        s.await.unwrap();
    }

    // Wait up to 3 seconds for all 160 replies
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while latencies_us.lock().len() < total_expected && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    reader_done.cancel();
    let _ = reader_handle.await;

    let mut samples = latencies_us.lock().clone();
    samples.sort_unstable();
    let delivered = samples.len();
    let delivery_pct = (delivered as f64 / total_expected as f64) * 100.0;
    let p50_ms = samples.get(delivered / 2).copied().unwrap_or(0) as f64 / 1000.0;
    let p95_ms = samples
        .get(((delivered as f64) * 0.95) as usize)
        .copied()
        .unwrap_or(0) as f64
        / 1000.0;
    let p99_ms = samples
        .get(((delivered as f64) * 0.99).min((delivered.saturating_sub(1)) as f64) as usize)
        .copied()
        .unwrap_or(0) as f64
        / 1000.0;
    println!(
        "[TUIC 32-assoc backpressure] delivered={delivered}/{total_expected} ({delivery_pct:.1}%) p50={p50_ms:.2}ms p95={p95_ms:.2}ms p99={p99_ms:.2}ms"
    );

    conn.close(0u32.into(), b"done");
    h.shutdown().await;

    assert_eq!(
        delivered, total_expected,
        "expected all {total_expected} uncongested packets delivered, got {delivered}"
    );
    assert!(
        p99_ms < 500.0,
        "expected p99 latency < 500ms under uni-stream backpressure, got {p99_ms:.2}ms (p95={p95_ms:.2}ms)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tuic_v5_uni_stream_multiplexer_stalled_and_backpressure() {
    let udp_echo = start_udp_echo_server().await;
    let p_tuic = free_port();
    let uid = uuid::Uuid::new_v4();
    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: tuic-mux
    type: tuic
    listen: 127.0.0.1
    port: {p_tuic}
    self-signed: true
    users:
      "{uid}": tuic-mux-secret
"#
    ))
    .await;

    let (_ep, conn) = dial_raw_tuic_v5(p_tuic, uid, "tuic-mux-secret", 512, None).await;

    // Prime auth with one normal packet so OnceAuthGate is guaranteed populated
    let prime_pkt = encode_tuic_udp_pkt(1, 1, udp_echo, b"prime-mux");
    send_tuic_uni_pkt(&conn, &prime_pkt).await;
    let mut s_prime = tokio::time::timeout(Duration::from_secs(2), conn.accept_uni())
        .await
        .expect("prime accept_uni timeout")
        .expect("prime accept_uni");
    let raw_prime = tokio::time::timeout(Duration::from_secs(2), s_prime.read_to_end(4096))
        .await
        .expect("prime read timeout")
        .expect("prime read");
    let (aid_p, body_p) = decode_tuic_udp_v4_pkt(&raw_prime).expect("valid prime reply");
    assert_eq!(aid_p, 1);
    assert_eq!(body_p, b"prime-mux");

    // Part A: Stalled partial uni-streams (no FIN) must not block healthy packets or oversized rejection.
    let mut stalled_streams = Vec::with_capacity(280);
    for _ in 0..32 {
        let mut u = conn.open_uni().await.unwrap();
        u.write_all(&[0x05, 0x02, 0x00, 0x01]).await.unwrap();
        // Deliberately do NOT call finish() so the server holds it in FuturesUnordered
        stalled_streams.push(u);
    }
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Healthy packets on assoc 10 must echo promptly despite 32 stalled streams
    for seq in 0u16..10 {
        let payload = format!("healthy-a-{seq}");
        let pkt = encode_tuic_udp_pkt(10, seq + 1, udp_echo, payload.as_bytes());
        send_tuic_uni_pkt(&conn, &pkt).await;
        let mut r = tokio::time::timeout(Duration::from_millis(500), conn.accept_uni())
            .await
            .expect("healthy packet blocked by stalled uni-streams")
            .expect("healthy accept_uni");
        let raw = tokio::time::timeout(Duration::from_millis(500), r.read_to_end(4096))
            .await
            .expect("healthy read timeout")
            .expect("healthy read");
        let (aid, body) = decode_tuic_udp_v4_pkt(&raw).expect("valid healthy reply");
        assert_eq!(aid, 10);
        assert_eq!(body, payload.as_bytes());
    }

    // Oversized uni-stream (> 66,048 bytes) must be stopped by the server without disrupting traffic
    {
        let mut big = conn.open_uni().await.unwrap();
        let mut oversized = vec![0x41u8; 66_048 + 512];
        oversized[0] = 0x05;
        oversized[1] = 0x02;
        let _ = big.write_all(&oversized).await;
        let stopped = tokio::time::timeout(Duration::from_secs(2), big.stopped()).await;
        assert!(
            matches!(stopped, Ok(Ok(Some(_)))),
            "expected server to stop oversized uni-stream, got {stopped:?}"
        );
    }

    // Part B: Exceed the 256 slow-stream cap (256 + 16 extra = 272 total stalled streams).
    // Excess streams must receive STOP_SENDING while fast-path healthy packets still echo.
    for _ in stalled_streams.len()..272 {
        let mut u = conn.open_uni().await.unwrap();
        u.write_all(&[0x05, 0x02]).await.unwrap();
        stalled_streams.push(u);
    }

    let mut stopped_count = 0usize;
    for s in stalled_streams.iter_mut().skip(256) {
        if matches!(
            tokio::time::timeout(Duration::from_secs(2), s.stopped()).await,
            Ok(Ok(Some(_)))
        ) {
            stopped_count += 1;
        }
    }
    assert!(
        stopped_count >= 10,
        "expected excess slow uni-streams above 256 cap to be stopped, got {stopped_count}/16"
    );

    // Even with the slow-stream set completely full (256 stalled), a complete fast-path
    // CMD_PACKET uni-stream must still process inline and echo promptly.
    let fast_pkt = encode_tuic_udp_pkt(20, 1, udp_echo, b"fast-path-while-full");
    send_tuic_uni_pkt(&conn, &fast_pkt).await;
    let mut r_fast = tokio::time::timeout(Duration::from_millis(500), conn.accept_uni())
        .await
        .expect("fast-path packet blocked while slow-stream set is full")
        .expect("fast-path accept_uni");
    let raw_fast = tokio::time::timeout(Duration::from_millis(500), r_fast.read_to_end(4096))
        .await
        .expect("fast-path read timeout")
        .expect("fast-path read");
    let (aid_f, body_f) = decode_tuic_udp_v4_pkt(&raw_fast).expect("valid fast-path reply");
    assert_eq!(aid_f, 20);
    assert_eq!(body_f, b"fast-path-while-full");

    // Release stalled streams and verify CMD_DISSOCIATE + burst backpressure stays healthy
    for mut s in stalled_streams {
        let _ = s.reset(0u32.into());
    }
    send_tuic_dissociate(&conn, 20).await;

    // Part C: Rapid burst exceeding the 256-slot inbound UDP channel must not wedge the loop.
    for seq in 0u16..350 {
        let pkt = encode_tuic_udp_pkt(30, seq + 1, udp_echo, b"burst-backpressure");
        send_tuic_uni_pkt(&conn, &pkt).await;
    }
    // Drain whatever replies arrived from the burst, then verify a fresh probe on assoc 31 echoes.
    let drain_deadline = std::time::Instant::now() + Duration::from_millis(300);
    while std::time::Instant::now() < drain_deadline {
        match tokio::time::timeout(Duration::from_millis(30), conn.accept_uni()).await {
            Ok(Ok(mut u)) => {
                let _ = tokio::time::timeout(Duration::from_millis(50), u.read_to_end(4096)).await;
            }
            _ => break,
        }
    }
    let probe_pkt = encode_tuic_udp_pkt(31, 1, udp_echo, b"post-burst-probe");
    send_tuic_uni_pkt(&conn, &probe_pkt).await;
    let probe_deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut got_probe = false;
    while std::time::Instant::now() < probe_deadline {
        if let Ok(Ok(mut u)) =
            tokio::time::timeout(Duration::from_millis(200), conn.accept_uni()).await
        {
            if let Ok(Ok(raw)) =
                tokio::time::timeout(Duration::from_millis(200), u.read_to_end(4096)).await
            {
                if let Some((aid, body)) = decode_tuic_udp_v4_pkt(&raw) {
                    if aid == 31 && body == b"post-burst-probe" {
                        got_probe = true;
                        break;
                    }
                }
            }
        }
    }
    assert!(
        got_probe,
        "expected post-burst probe on assoc 31 to echo after backpressure burst"
    );

    conn.close(0u32.into(), b"done");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tuic_v5_udp_tx_uni_stream_cap_drop_native_echo_and_shutdown() {
    let udp_echo = start_udp_echo_server().await;
    let p_tuic = free_port();
    let uid = uuid::Uuid::new_v4();
    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: tuic-tx-cap
    type: tuic
    listen: 127.0.0.1
    port: {p_tuic}
    self-signed: true
    users:
      "{uid}": tuic-tx-cap-secret
"#
    ))
    .await;

    // Allow >64 concurrent server-initiated uni-streams with a small 512B per-stream window
    // so 64 large replies open streams and stall inside write_all(), saturating
    // TUIC_UNI_TX_MAX_INFLIGHT (64) without hitting MAX_STREAMS.
    let (_ep, conn) = dial_raw_tuic_v5(p_tuic, uid, "tuic-tx-cap-secret", 128, Some(512)).await;

    const TX_CAP: usize = 64;
    let stall_payload = vec![0x5bu8; 4096];
    let mut stalled_unis = Vec::with_capacity(TX_CAP);
    for i in 0..TX_CAP {
        let pkt = encode_tuic_udp_pkt(1, (i + 1) as u16, udp_echo, &stall_payload);
        send_tuic_uni_pkt(&conn, &pkt).await;
        let u = tokio::time::timeout(Duration::from_secs(2), conn.accept_uni())
            .await
            .unwrap_or_else(|_| panic!("stalled uni-stream {i}/{TX_CAP} accept timeout"))
            .expect("stalled uni-stream accept");
        stalled_unis.push(u);
    }
    // Give the server TX task a moment to fill the 512B window on all 64 streams and park in write_all().
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 1. Excess stream-mode replies beyond TUIC_UNI_TX_MAX_INFLIGHT must be dropped.
    for seq in 0u16..8 {
        let pkt = encode_tuic_udp_pkt(2, seq + 1, udp_echo, b"excess-stream-drop");
        send_tuic_uni_pkt(&conn, &pkt).await;
    }
    let excess = tokio::time::timeout(Duration::from_millis(200), conn.accept_uni()).await;
    assert!(
        excess.is_err(),
        "expected excess stream-mode replies to drop when TUIC_UNI_TX_MAX_INFLIGHT is saturated"
    );

    // 2. Native QUIC datagram replies must still echo promptly while all 64 uni-streams are stalled.
    let t_nat = std::time::Instant::now();
    let nat_pkt = encode_tuic_udp_pkt(3, 1, udp_echo, b"native-while-tx-saturated");
    conn.send_datagram(nat_pkt).unwrap();
    let raw_nat = tokio::time::timeout(Duration::from_millis(500), conn.read_datagram())
        .await
        .expect("native datagram blocked while uni-stream TX queue is saturated (>500ms)")
        .expect("assoc 3 read_datagram");
    let (aid_nat, body_nat) = decode_tuic_udp_v4_pkt(&raw_nat).expect("valid native reply");
    assert_eq!(aid_nat, 3);
    assert_eq!(body_nat, b"native-while-tx-saturated");
    assert!(
        t_nat.elapsed() < Duration::from_millis(500),
        "native datagram echo took {:?} (expected <500ms)",
        t_nat.elapsed()
    );

    // 3. Server shutdown while all 64 uni-streams are stalled must cancel pending sends cleanly
    //    and complete well before the 2-second per-stream send timeout.
    let t_shutdown = std::time::Instant::now();
    h.shutdown().await;
    tokio::time::timeout(Duration::from_millis(500), conn.closed())
        .await
        .expect("client connection did not observe server close promptly after shutdown");
    assert!(
        t_shutdown.elapsed() < Duration::from_millis(500),
        "server shutdown with 64 stalled uni-streams took {:?} (expected <500ms)",
        t_shutdown.elapsed()
    );
    drop(stalled_unis);
}

fn hpack_huffman_encode(input: &[u8]) -> Vec<u8> {
    const TABLE: &[(u8, u32, u8)] = &[
        (b'0', 0x00, 5),
        (b'1', 0x01, 5),
        (b'2', 0x02, 5),
        (b'a', 0x03, 5),
        (b'c', 0x04, 5),
        (b'e', 0x05, 5),
        (b'i', 0x06, 5),
        (b'o', 0x07, 5),
        (b's', 0x08, 5),
        (b't', 0x09, 5),
        (b' ', 0x14, 6),
        (b'%', 0x15, 6),
        (b'-', 0x16, 6),
        (b'.', 0x17, 6),
        (b'/', 0x18, 6),
        (b'3', 0x19, 6),
        (b'4', 0x1a, 6),
        (b'5', 0x1b, 6),
        (b'6', 0x1c, 6),
        (b'7', 0x1d, 6),
        (b'8', 0x1e, 6),
        (b'9', 0x1f, 6),
        (b'=', 0x20, 6),
        (b'A', 0x21, 6),
        (b'_', 0x22, 6),
        (b'b', 0x23, 6),
        (b'd', 0x24, 6),
        (b'f', 0x25, 6),
        (b'g', 0x26, 6),
        (b'h', 0x27, 6),
        (b'l', 0x28, 6),
        (b'm', 0x29, 6),
        (b'n', 0x2a, 6),
        (b'p', 0x2b, 6),
        (b'r', 0x2c, 6),
        (b'u', 0x2d, 6),
        (b':', 0x5c, 7),
        (b'j', 0x74, 7),
        (b'k', 0x75, 7),
        (b'q', 0x76, 7),
        (b'v', 0x77, 7),
        (b'w', 0x78, 7),
        (b'x', 0x79, 7),
        (b'y', 0x7a, 7),
        (b'z', 0x7b, 7),
    ];
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u64, 0u8);
    for &ch in input {
        let &(_, code, len) = TABLE
            .iter()
            .find(|&&(b, _, _)| b == ch)
            .unwrap_or_else(|| panic!("missing huffman code for {ch}"));
        acc = (acc << len) | code as u64;
        bits += len;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits > 0 {
        let rem = 8 - bits;
        out.push((((acc << rem) | ((1u64 << rem) - 1)) & 0xff) as u8);
    }
    out
}

fn push_qpack_int_test(bits: u8, prefix_mask: u8, mut val: usize, out: &mut Vec<u8>) {
    let mp = ((1u16 << bits) - 1) as usize;
    if val < mp {
        out.push(prefix_mask | val as u8);
    } else {
        out.push(prefix_mask | mp as u8);
        val -= mp;
        while val >= 128 {
            out.push(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

#[derive(Debug)]
struct TestSkipCertVerify;
impl rustls::client::danger::ServerCertVerifier for TestSkipCertVerify {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hysteria2_qpack_huffman_auth_and_vmess_masking_global_padding() {
    use aes::{
        cipher::{BlockEncrypt, KeyInit},
        Aes128,
    };
    use bytes::{BufMut, BytesMut};
    use fletch::proxy::outbound::{
        hysteria2::{read_quic_varint_async, write_quic_varint},
        vmess::vmess_kdf,
    };
    use md5::{Digest, Md5};
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
    use sha2::Sha256;
    use sha3::{
        digest::{ExtendableOutput, Update as ShakeUpdate, XofReader},
        Shake128,
    };

    let tcp_echo = start_tcp_echo_server().await;
    let (p_hy2, p_vm) = (free_port(), free_port());
    let vm_uid = uuid::Uuid::new_v4();

    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: hy2-huff
    type: hysteria2
    listen: 127.0.0.1
    port: {p_hy2}
    self-signed: true
    users:
      alice: hy2-huff-secret
  - name: vm-mask
    type: vmess
    listen: 127.0.0.1
    port: {p_vm}
    uuid: "{vm_uid}"
"#
    ))
    .await;

    // 1. Hysteria2 RFC 7541 Huffman-encoded QPACK /auth (matching quic-go/http3 wire output)
    {
        let mut tls = fletch::ring_client_config_builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TestSkipCertVerify))
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let qcfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
        ));
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(qcfg);
        let conn = ep
            .connect(([127, 0, 0, 1], p_hy2).into(), "localhost")
            .unwrap()
            .await
            .unwrap();
        let mut ctrl = conn.open_uni().await.unwrap();
        ctrl.write_all(&[0x00, 0x04, 0x00]).await.unwrap();

        let mut qp = vec![0x00, 0x00, 0xc0 | 20, 0xc0 | 23];
        for (idx, val) in [(0u8, b"hysteria".as_slice()), (1u8, b"/auth".as_slice())] {
            let enc = hpack_huffman_encode(val);
            qp.push(0x50 | idx);
            push_qpack_int_test(7, 0x80, enc.len(), &mut qp);
            qp.extend_from_slice(&enc);
        }
        let (h_name, h_val) = (
            hpack_huffman_encode(b"hysteria-auth"),
            hpack_huffman_encode(b"alice:hy2-huff-secret"),
        );
        push_qpack_int_test(3, 0x28, h_name.len(), &mut qp);
        qp.extend_from_slice(&h_name);
        push_qpack_int_test(7, 0x80, h_val.len(), &mut qp);
        qp.extend_from_slice(&h_val);

        let mut frame = BytesMut::new();
        write_quic_varint(1, &mut frame);
        write_quic_varint(qp.len() as u64, &mut frame);
        frame.put_slice(&qp);
        let (mut asend, mut arecv) = conn.open_bi().await.unwrap();
        asend.write_all(&frame).await.unwrap();
        asend.finish().unwrap();

        assert_eq!(read_quic_varint_async(&mut arecv).await.unwrap(), 1);
        let resp_len = read_quic_varint_async(&mut arecv).await.unwrap() as usize;
        let mut resp_qp = vec![0u8; resp_len];
        arecv.read_exact(&mut resp_qp).await.unwrap();
        assert!(resp_qp.windows(3).any(|w| w == b"233"));

        let (mut ts, mut tr) = conn.open_bi().await.unwrap();
        let mut req = BytesMut::new();
        let addr_s = tcp_echo.to_string();
        write_quic_varint(0x401, &mut req);
        write_quic_varint(addr_s.len() as u64, &mut req);
        req.put_slice(addr_s.as_bytes());
        write_quic_varint(0, &mut req);
        ts.write_all(&req).await.unwrap();
        let mut rh = [0u8; 3];
        tr.read_exact(&mut rh).await.unwrap();
        assert_eq!(rh[0], 0);
        ts.write_all(b"hy2-huffman-ok").await.unwrap();
        let mut got = [0u8; 14];
        tr.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hy2-huffman-ok");
        conn.close(0u32.into(), b"done");
        ep.wait_idle().await;
    }

    // 2. VMess AEAD with ChunkMasking (opt=0x05) and ChunkMasking|GlobalPadding (opt=0x0d)
    let seal_gcm = |key: &[u8], iv: &[u8], aad: &[u8], data: &[u8]| {
        let mut out = data.to_vec();
        LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key[..16]).unwrap())
            .seal_in_place_append_tag(
                Nonce::try_assume_unique_for_key(&iv[..12]).unwrap(),
                Aad::from(aad),
                &mut out,
            )
            .unwrap();
        out
    };
    let open_gcm = |key: &[u8], iv: &[u8], aad: &[u8], buf: &mut [u8]| -> Vec<u8> {
        LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key[..16]).unwrap())
            .open_in_place(
                Nonce::try_assume_unique_for_key(&iv[..12]).unwrap(),
                Aad::from(aad),
                buf,
            )
            .unwrap()
            .to_vec()
    };
    let next_u16 = |r: &mut sha3::Shake128Reader| {
        let mut b = [0u8; 2];
        r.read(&mut b);
        u16::from_be_bytes(b)
    };

    let mut mh = Md5::new();
    Digest::update(&mut mh, vm_uid.as_bytes());
    Digest::update(&mut mh, b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    let cmd_key: [u8; 16] = mh.finalize().into();
    let auth_c =
        Aes128::new_from_slice(&vmess_kdf(&cmd_key, &[b"AES Auth ID Encryption"])[..16]).unwrap();

    for opt in [0x05u8, 0x0du8] {
        let mut s = TcpStream::connect(("127.0.0.1", p_vm)).await.unwrap();
        let (riv, rkey, rv) = ([opt; 16], [opt ^ 0x5a; 16], 0x42u8);
        let skey: [u8; 16] = Sha256::digest(rkey)[..16].try_into().unwrap();
        let siv: [u8; 16] = Sha256::digest(riv)[..16].try_into().unwrap();

        let mut hdr = BytesMut::new();
        hdr.put_u8(1);
        hdr.put_slice(&riv);
        hdr.put_slice(&rkey);
        hdr.put_slice(&[rv, opt, 3, 0, 1]);
        TargetAddr::Ip(tcp_echo).write_vless(&mut hdr).unwrap();
        let fnv = hdr.iter().fold(0x811c_9dc5u32, |h, &b| {
            (h ^ b as u32).wrapping_mul(0x0100_0193)
        });
        hdr.put_u32(fnv);

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let mut p = [0u8; 16];
        p[..8].copy_from_slice(&now.to_be_bytes());
        p[8..12].copy_from_slice(&[opt, 1, 2, 3]);
        let crc = crc32fast::hash(&p[..12]).to_be_bytes();
        p[12..16].copy_from_slice(&crc);
        let mut blk = aes::Block::from(p);
        auth_c.encrypt_block(&mut blk);
        let (aid, nonce): ([u8; 16], [u8; 8]) = (blk.into(), [opt; 8]);

        let mut wire = Vec::new();
        wire.extend_from_slice(&aid);
        wire.extend_from_slice(&seal_gcm(
            &vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key_Length", &aid, &nonce]),
            &vmess_kdf(&cmd_key, &[b"VMess Header AEAD Nonce_Length", &aid, &nonce]),
            &aid,
            &(hdr.len() as u16).to_be_bytes(),
        ));
        wire.extend_from_slice(&nonce);
        wire.extend_from_slice(&seal_gcm(
            &vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key", &aid, &nonce]),
            &vmess_kdf(&cmd_key, &[b"VMess Header AEAD Nonce", &aid, &nonce]),
            &aid,
            &hdr,
        ));

        let mk_shake = |iv: &[u8; 16]| {
            let mut sh = Shake128::default();
            ShakeUpdate::update(&mut sh, iv);
            sh.finalize_xof()
        };
        let (mut tx_mask, mut rx_mask) = (mk_shake(&riv), mk_shake(&siv));

        let payload = format!("vmess-opt-0x{opt:02x}-echo").into_bytes();
        let mut c_nonce = [0u8; 12];
        c_nonce[2..12].copy_from_slice(&riv[2..12]);
        let chunk_ct = seal_gcm(&rkey, &c_nonce, &[], &payload);
        let pad_len = if (opt & 0x08) != 0 {
            (next_u16(&mut tx_mask) % 64) as usize
        } else {
            0
        };
        let wire_len = ((chunk_ct.len() + pad_len) as u16) ^ next_u16(&mut tx_mask);
        wire.extend_from_slice(&wire_len.to_be_bytes());
        wire.extend_from_slice(&chunk_ct);
        wire.resize(wire.len() + pad_len, 0xaa);
        s.write_all(&wire).await.unwrap();
        s.flush().await.unwrap();

        let mut rlen_ct = [0u8; 18];
        s.read_exact(&mut rlen_ct).await.unwrap();
        let rlen_p = open_gcm(
            &vmess_kdf(&skey, &[b"AEAD Resp Header Len Key"]),
            &vmess_kdf(&siv, &[b"AEAD Resp Header Len IV"]),
            &[],
            &mut rlen_ct,
        );
        let mut rh_ct = vec![0u8; u16::from_be_bytes([rlen_p[0], rlen_p[1]]) as usize + 16];
        s.read_exact(&mut rh_ct).await.unwrap();
        let rh_p = open_gcm(
            &vmess_kdf(&skey, &[b"AEAD Resp Header Key"]),
            &vmess_kdf(&siv, &[b"AEAD Resp Header IV"]),
            &[],
            &mut rh_ct,
        );
        assert_eq!((rh_p[0], rh_p[1]), (rv, opt));

        let (mut got, mut seq) = (Vec::new(), 0u16);
        while got.len() < payload.len() {
            let mut lb = [0u8; 2];
            s.read_exact(&mut lb).await.unwrap();
            let rpad = if (opt & 0x08) != 0 {
                (next_u16(&mut rx_mask) % 64) as usize
            } else {
                0
            };
            let clen = (u16::from_be_bytes(lb) ^ next_u16(&mut rx_mask)) as usize;
            let mut cbuf = vec![0u8; clen];
            s.read_exact(&mut cbuf).await.unwrap();
            let mut rn = [0u8; 12];
            rn[..2].copy_from_slice(&seq.to_be_bytes());
            rn[2..12].copy_from_slice(&siv[2..12]);
            got.extend_from_slice(&open_gcm(&skey, &rn, &[], &mut cbuf[..clen - rpad]));
            seq = seq.wrapping_add(1);
        }
        assert_eq!(got, payload, "VMess opt=0x{opt:02x} echo mismatch");
    }

    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_classic_salt_after_auth_replay_and_reserved_length_bits() {
    use hkdf::Hkdf;
    use md5::{Digest as _, Md5};
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
    use sha1::Sha1;

    init_crypto_provider();
    let tcp_echo = start_tcp_echo_server().await;
    let p_ss = free_port();
    let pw = "ss-sec-test-password-0221";
    let h = ServerTestHarness::start(&format!(
        r#"
log-level: silent
listeners:
  - name: ss-sec
    type: shadowsocks
    listen: 127.0.0.1
    port: {p_ss}
    cipher: aes-128-gcm
    password: "{pw}"
"#
    ))
    .await;

    let master_key: [u8; 16] = Md5::digest(pw.as_bytes()).into();
    let make_valid_frame =
        |salt: [u8; 16], addr: SocketAddr, body: &[u8], set_reserved_bits: bool| -> Vec<u8> {
            let hk = Hkdf::<Sha1>::new(Some(&salt), &master_key);
            let mut subkey = [0u8; 16];
            hk.expand(b"ss-subkey", &mut subkey).unwrap();
            let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &subkey).unwrap());
            let mut plain = Vec::new();
            match addr {
                SocketAddr::V4(v4) => {
                    plain.push(0x01);
                    plain.extend_from_slice(&v4.ip().octets());
                    plain.extend_from_slice(&v4.port().to_be_bytes());
                }
                SocketAddr::V6(_) => unreachable!(),
            }
            plain.extend_from_slice(body);
            let mut raw_len = plain.len() as u16;
            if set_reserved_bits {
                raw_len |= 0x4000;
            }
            let mut len_buf = raw_len.to_be_bytes().to_vec();
            let mut nonce = [0u8; 12];
            aead.seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut len_buf,
            )
            .unwrap();
            nonce[0] = 1;
            let mut pay_buf = plain;
            aead.seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut pay_buf,
            )
            .unwrap();
            let mut out = Vec::with_capacity(salt.len() + len_buf.len() + pay_buf.len());
            out.extend_from_slice(&salt);
            out.extend_from_slice(&len_buf);
            out.extend_from_slice(&pay_buf);
            out
        };

    let fixed_salt = [0x4Au8; 16];

    // 1. Send an unauthenticated stream with `fixed_salt` + invalid AEAD tag.
    // Because salt recording happens ONLY AFTER AEAD verification, this must NOT poison `fixed_salt`.
    {
        let mut s = TcpStream::connect(("127.0.0.1", p_ss)).await.unwrap();
        let mut bogus = Vec::with_capacity(64);
        bogus.extend_from_slice(&fixed_salt);
        bogus.extend_from_slice(&[0xFFu8; 48]);
        s.write_all(&bogus).await.unwrap();
        let _ = s.shutdown().await;
        let mut b = [0u8; 16];
        let _ = tokio::time::timeout(Duration::from_secs(2), s.read(&mut b)).await;
    }

    // 2. A valid client with the exact same `fixed_salt` must still authenticate and echo data.
    let valid_wire = make_valid_frame(fixed_salt, tcp_echo, b"ss-auth-after-salt", false);
    {
        let mut s = TcpStream::connect(("127.0.0.1", p_ss)).await.unwrap();
        s.write_all(&valid_wire).await.unwrap();
        s.flush().await.unwrap();
        let mut srv_salt = [0u8; 16];
        tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut srv_salt))
            .await
            .expect("valid ss salt read timeout")
            .expect("valid ss must succeed despite earlier unauthenticated probe with same salt");
    }

    // 3. Replaying the exact authenticated `valid_wire` (same salt) must be rejected.
    {
        let mut s = TcpStream::connect(("127.0.0.1", p_ss)).await.unwrap();
        s.write_all(&valid_wire).await.unwrap();
        s.flush().await.unwrap();
        let mut b = [0u8; 32];
        let res = tokio::time::timeout(Duration::from_secs(2), s.read(&mut b)).await;
        assert!(
            matches!(res, Ok(Ok(0)) | Ok(Err(_))),
            "replayed Classic SS salt must be rejected, got {res:?}"
        );
    }

    // 4. Classic SS AEAD chunk length with non-zero reserved top 2 bits (0xC000) must be rejected.
    {
        let wire = make_valid_frame([0x7Bu8; 16], tcp_echo, b"reserved-bits", true);
        let mut s = TcpStream::connect(("127.0.0.1", p_ss)).await.unwrap();
        s.write_all(&wire).await.unwrap();
        s.flush().await.unwrap();
        let mut b = [0u8; 32];
        let res = tokio::time::timeout(Duration::from_secs(2), s.read(&mut b)).await;
        assert!(
            matches!(res, Ok(Ok(0)) | Ok(Err(_))),
            "Classic SS length with reserved upper bits must be rejected, got {res:?}"
        );
    }

    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn controller_disable_http_reload_and_smart_unpin_outage_suppression() {
    use fletch::hub::start_controller_with_options;
    use fletch::proxy::group::smart_engine::{Outcome, SmartEngine, SmartNetwork, SmartOptions};

    init_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml(
        r#"
mode: rule
log-level: silent
proxies:
  - name: node-a
    type: direct
  - name: node-b
    type: direct
  - name: node-c
    type: direct
proxy-groups:
  - name: SmartAuto
    type: smart
    proxies:
      - node-a
      - node-b
      - node-c
rules:
  - MATCH,SmartAuto
"#,
    )
    .unwrap();
    let tun = Tunnel::from_config(cfg, dir.path()).unwrap();
    let sd = CancellationToken::new();
    let api_addr = start_controller_with_options(
        "127.0.0.1:0",
        "test-secret".into(),
        None,
        tun.clone(),
        None,
        sd.clone(),
        true,
    )
    .await
    .unwrap();

    let send_http = |req: String| async move {
        let mut s = TcpStream::connect(api_addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        String::from_utf8_lossy(&resp).into_owned()
    };

    // 1. PUT /configs must be rejected with 403 when disable_http_reload is true.
    let put_body = r#"{"path":"/tmp/evil.yaml"}"#;
    let put_resp = send_http(format!(
        "PUT /configs HTTP/1.1\r\nHost: {api_addr}\r\nAuthorization: Bearer test-secret\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{put_body}",
        put_body.len()
    ))
    .await;
    assert!(
        put_resp.starts_with("HTTP/1.1 403"),
        "PUT /configs must return 403 when disabled: {put_resp}"
    );

    // 2. Privileged PATCH /configs (allow-lan) must return 403, while safe mode PATCH succeeds (204).
    let priv_body = r#"{"allow-lan":true}"#;
    let priv_resp = send_http(format!(
        "PATCH /configs HTTP/1.1\r\nHost: {api_addr}\r\nAuthorization: Bearer test-secret\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{priv_body}",
        priv_body.len()
    ))
    .await;
    assert!(
        priv_resp.starts_with("HTTP/1.1 403"),
        "privileged PATCH allow-lan must return 403: {priv_resp}"
    );

    let safe_body = r#"{"mode":"global"}"#;
    let safe_resp = send_http(format!(
        "PATCH /configs HTTP/1.1\r\nHost: {api_addr}\r\nAuthorization: Bearer test-secret\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{safe_body}",
        safe_body.len()
    ))
    .await;
    assert!(
        safe_resp.starts_with("HTTP/1.1 204"),
        "safe PATCH mode must succeed: {safe_resp}"
    );

    // 3. Smart manual pin via PUT and unpin via DELETE /proxies/{name}/smart/pin and PUT {"name":""}.
    let pin_body = r#"{"name":"node-b"}"#;
    let pin_resp = send_http(format!(
        "PUT /proxies/SmartAuto HTTP/1.1\r\nHost: {api_addr}\r\nAuthorization: Bearer test-secret\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pin_body}",
        pin_body.len()
    ))
    .await;
    assert!(
        pin_resp.starts_with("HTTP/1.1 204"),
        "pin failed: {pin_resp}"
    );

    let inspect_pinned = send_http(format!(
        "GET /proxies/SmartAuto/smart HTTP/1.1\r\nHost: {api_addr}\r\nAuthorization: Bearer test-secret\r\nConnection: close\r\n\r\n"
    ))
    .await;
    assert!(
        inspect_pinned.contains("\"preferred\":\"node-b\""),
        "expected preferred=node-b: {inspect_pinned}"
    );

    let del_resp = send_http(format!(
        "DELETE /proxies/SmartAuto/smart/pin HTTP/1.1\r\nHost: {api_addr}\r\nAuthorization: Bearer test-secret\r\nConnection: close\r\n\r\n"
    ))
    .await;
    assert!(
        del_resp.starts_with("HTTP/1.1 204"),
        "DELETE smart pin failed: {del_resp}"
    );

    let inspect_unpinned = send_http(format!(
        "GET /proxies/SmartAuto/smart HTTP/1.1\r\nHost: {api_addr}\r\nAuthorization: Bearer test-secret\r\nConnection: close\r\n\r\n"
    ))
    .await;
    assert!(
        inspect_unpinned.contains("\"preferred\":\"\""),
        "expected empty preferred after DELETE: {inspect_unpinned}"
    );

    // Pin again then unpin with PUT {"name":""}
    let _ = send_http(format!(
        "PUT /proxies/SmartAuto HTTP/1.1\r\nHost: {api_addr}\r\nAuthorization: Bearer test-secret\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pin_body}",
        pin_body.len()
    ))
    .await;
    let clear_body = r#"{"name":""}"#;
    let clear_resp = send_http(format!(
        "PUT /proxies/SmartAuto HTTP/1.1\r\nHost: {api_addr}\r\nAuthorization: Bearer test-secret\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{clear_body}",
        clear_body.len()
    ))
    .await;
    assert!(
        clear_resp.starts_with("HTTP/1.1 204"),
        "PUT empty name unpin failed: {clear_resp}"
    );
    let inspect_cleared = send_http(format!(
        "GET /proxies/SmartAuto/smart HTTP/1.1\r\nHost: {api_addr}\r\nAuthorization: Bearer test-secret\r\nConnection: close\r\n\r\n"
    ))
    .await;
    assert!(
        inspect_cleared.contains("\"preferred\":\"\""),
        "expected empty preferred after empty PUT: {inspect_cleared}"
    );

    // 4. SmartEngine correlated local-outage suppression (>=3 distinct healthy nodes fail within 5s).
    let tags = vec![
        "n1".to_string(),
        "n2".to_string(),
        "n3".to_string(),
        "n4".to_string(),
    ];
    let eng = SmartEngine::new(&tags, SmartOptions::default());
    for t in &tags {
        eng.record_for(
            "example.com:443",
            SmartNetwork::Tcp,
            t,
            Outcome::Success,
            40.0,
        );
    }
    eng.record_for(
        "example.com:443",
        SmartNetwork::Tcp,
        "n1",
        Outcome::Failure,
        0.0,
    );
    eng.record_for(
        "example.com:443",
        SmartNetwork::Tcp,
        "n2",
        Outcome::Failure,
        0.0,
    );
    // 3rd distinct healthy node fails -> outage suppression triggers and skips penalizing n3/n4
    eng.record_for(
        "example.com:443",
        SmartNetwork::Tcp,
        "n3",
        Outcome::Failure,
        0.0,
    );
    eng.record_for(
        "example.com:443",
        SmartNetwork::Tcp,
        "n4",
        Outcome::Failure,
        0.0,
    );
    let snap = eng.snapshot(SmartNetwork::Tcp);
    assert_eq!(
        snap[2].consecutive_fails, 0,
        "n3 should be outage-suppressed"
    );
    assert_eq!(
        snap[3].consecutive_fails, 0,
        "n4 should be outage-suppressed"
    );

    sd.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_xudp_rejects_invalid_meta_length_and_closes_connection() {
    use bytes::{BufMut, BytesMut};

    let udp_echo = start_udp_echo_server().await;
    let uid = uuid::Uuid::new_v4();
    let p_vless = free_port();

    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: vl-xudp-plain
    type: vless
    listen: 127.0.0.1
    port: {p_vless}
    uuid: "{uid}"
    udp: true
    block-private-egress: false
"#
    ))
    .await;

    // Invalid XUDP metadata lengths (< 4) must close the session immediately without
    // keeping the connection open to buffer subsequent stream bytes.
    for invalid_ml in [0u16, 1, 2, 3] {
        let mut s = TcpStream::connect(("127.0.0.1", p_vless)).await.unwrap();
        let mut payload = Vec::with_capacity(19 + 2 + 4096);
        payload.push(0); // VLESS version
        payload.extend_from_slice(uid.as_bytes());
        payload.push(0); // addons_len = 0
        payload.push(3); // cmd = 3 (XUDP)
        payload.extend_from_slice(&invalid_ml.to_be_bytes());
        if invalid_ml == 0 {
            // Send only the invalid metadata length first while keeping the write half open,
            // proving the server actively closes the connection on InvalidMeta(0).
            s.write_all(&payload).await.unwrap();
            s.flush().await.unwrap();
        } else {
            // Follow invalid metadata length with additional zero bytes.
            payload.resize(payload.len() + 4096, 0);
            let _ = s.write_all(&payload).await;
            let _ = s.flush().await;
        }

        let mut rb = [0u8; 64];
        let closed = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match s.read(&mut rb).await {
                    Ok(0) | Err(_) => return true,
                    Ok(_) => continue,
                }
            }
        })
        .await
        .unwrap_or(false);
        assert!(
            closed,
            "server must close XUDP connection immediately for invalid metadata length {invalid_ml}"
        );
    }

    // Valid XUDP traffic (including partial/split frame writes) must continue working.
    let mut s = TcpStream::connect(("127.0.0.1", p_vless)).await.unwrap();
    let mut hdr = Vec::with_capacity(19);
    hdr.push(0);
    hdr.extend_from_slice(uid.as_bytes());
    hdr.push(0);
    hdr.push(3);
    s.write_all(&hdr).await.unwrap();

    let msg = b"valid-xudp-after-invalid";
    let mut frame = BytesMut::new();
    frame.put_u16(0); // placeholder for ml
    frame.put_u16(1); // sid
    frame.put_u8(1); // status = New
    frame.put_u8(1); // opt = Data
    frame.put_u8(2); // network = UDP
    TargetAddr::Ip(udp_echo).write_vless(&mut frame).unwrap();
    let ml = (frame.len() - 2) as u16;
    frame[0..2].copy_from_slice(&ml.to_be_bytes());
    frame.put_u16(msg.len() as u16);
    frame.put_slice(msg);

    // Split frame across two writes to exercise XudpParse::Incomplete.
    let split_at = 5;
    s.write_all(&frame[..split_at]).await.unwrap();
    s.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    s.write_all(&frame[split_at..]).await.unwrap();
    s.flush().await.unwrap();

    // Server responds with 2-byte VLESS response header [0, 0] followed by XUDP reply frame.
    let mut resp_hdr = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut resp_hdr))
        .await
        .expect("VLESS response header timeout")
        .expect("VLESS response header read");
    assert_eq!(resp_hdr, [0, 0]);

    let mut ml_buf = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut ml_buf))
        .await
        .expect("XUDP reply ml timeout")
        .expect("XUDP reply ml read");
    let reply_ml = u16::from_be_bytes(ml_buf) as usize;
    assert!(reply_ml >= 4);
    let mut meta_buf = vec![0u8; reply_ml];
    s.read_exact(&mut meta_buf).await.unwrap();
    let mut pl_buf = [0u8; 2];
    s.read_exact(&mut pl_buf).await.unwrap();
    let reply_pl = u16::from_be_bytes(pl_buf) as usize;
    let mut data_buf = vec![0u8; reply_pl];
    s.read_exact(&mut data_buf).await.unwrap();
    assert_eq!(data_buf, msg);

    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_udp_buffer_reuse_varying_sizes_roundtrip() {
    use fletch::config::ProxyConfig;
    use fletch::proxy::outbound::shadowsocks::ShadowsocksOutbound;
    use fletch::proxy::OutboundHandler;

    let udp_echo = start_udp_echo_server().await;
    let (p_classic, p_xchacha, p_aes2022, p_aes2022_eih) =
        (free_port(), free_port(), free_port(), free_port());
    let (psk16_srv, psk16_usr, psk32) = (
        b64::STANDARD.encode([0x41u8; 16]),
        b64::STANDARD.encode([0x42u8; 16]),
        b64::STANDARD.encode([0x43u8; 32]),
    );

    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: ss-classic-reuse
    type: shadowsocks
    listen: 127.0.0.1
    port: {p_classic}
    cipher: aes-128-gcm
    password: classic-reuse-pw
  - name: ss-xchacha-reuse
    type: ss
    listen: 127.0.0.1
    port: {p_xchacha}
    cipher: 2022-blake3-chacha20-poly1305
    password: "{psk32}"
  - name: ss-aes2022-reuse
    type: ss
    listen: 127.0.0.1
    port: {p_aes2022}
    cipher: 2022-blake3-aes-128-gcm
    password: "{psk16_srv}"
  - name: ss-aes2022-eih-reuse
    type: ss
    listen: 127.0.0.1
    port: {p_aes2022_eih}
    cipher: 2022-blake3-aes-128-gcm
    password: "{psk16_srv}"
    users:
      - username: alice
        password: "{psk16_usr}"
"#
    ))
    .await;

    // Varying payload sizes: grow to high-water mark then shrink back to small/empty
    // to verify reused send/enc/scratch buffers clear cleanly without leaking trailing bytes.
    let sizes = [1usize, 64, 512, 1400, 4096, 16, 0, 2048, 7, 1200, 3];
    let target = TargetAddr::Ip(udp_echo);
    let mut recv_buf = vec![0u8; 8192];

    for (port, cipher, pw) in [
        (p_classic, "aes-128-gcm", "classic-reuse-pw".to_string()),
        (p_xchacha, "2022-blake3-chacha20-poly1305", psk32),
        (p_aes2022, "2022-blake3-aes-128-gcm", psk16_srv.clone()),
        (
            p_aes2022_eih,
            "2022-blake3-aes-128-gcm",
            format!("{psk16_srv}:{psk16_usr}"),
        ),
    ] {
        let pcfg: ProxyConfig = serde_yaml::from_str(&format!(
            "name: c-{port}\ntype: ss\nserver: 127.0.0.1\nport: {port}\ncipher: {cipher}\npassword: \"{pw}\"\nudp: true\n"
        ))
        .unwrap();
        let outbound =
            ShadowsocksOutbound::from_config_with_concurrency(&pcfg, h.dns.clone(), false).unwrap();
        let relay = outbound
            .dial_udp(&fletch::common::Metadata::from_target(
                fletch::common::Network::Udp,
                "test",
                None,
                target.clone(),
            ))
            .await
            .unwrap()
            .conn;

        for (seq, &sz) in sizes.iter().enumerate() {
            let payload: Vec<u8> = (0..sz)
                .map(|i| ((i.wrapping_mul(31) + seq.wrapping_mul(17) + 1) & 0xff) as u8)
                .collect();
            let sent = relay.send_to(&payload, &target).await.unwrap();
            assert_eq!(sent, sz, "cipher={cipher} seq={seq} size={sz}");

            let (n, src) =
                tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut recv_buf))
                    .await
                    .unwrap_or_else(|_| panic!("timeout for cipher={cipher} seq={seq} size={sz}"))
                    .unwrap();
            assert_eq!(src, target, "cipher={cipher} seq={seq} size={sz}");
            assert_eq!(
                &recv_buf[..n],
                payload.as_slice(),
                "payload mismatch for cipher={cipher} seq={seq} size={sz}"
            );
        }
    }

    h.shutdown().await;
}

/// Accepting TCP forwarder that counts accepted and currently open client connections.
async fn counting_tcp_forwarder(
    dst_port: u16,
) -> (
    u16,
    Arc<std::sync::atomic::AtomicUsize>,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = ln.local_addr().unwrap().port();
    let (accepted, active) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (acc, act) = (accepted.clone(), active.clone());
    tokio::spawn(async move {
        while let Ok((mut cli, _)) = ln.accept().await {
            acc.fetch_add(1, Ordering::SeqCst);
            act.fetch_add(1, Ordering::SeqCst);
            let act = act.clone();
            tokio::spawn(async move {
                if let Ok(mut srv) = TcpStream::connect(("127.0.0.1", dst_port)).await {
                    let _ = tokio::io::copy_bidirectional(&mut cli, &mut srv).await;
                }
                act.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    (port, accepted, active)
}

async fn wait_count(c: &std::sync::atomic::AtomicUsize, pred: impl Fn(usize) -> bool, ms: u64) {
    let deadline = std::time::Instant::now() + Duration::from_millis(ms);
    while !pred(c.load(std::sync::atomic::Ordering::SeqCst)) && std::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn echo_dial_ms(ob: &Arc<dyn OutboundHandler>, echo: SocketAddr, inbound: &str) -> f64 {
    let meta = Metadata::from_target(Network::Tcp, inbound, None, TargetAddr::Ip(echo));
    let t = std::time::Instant::now();
    let mut s = ob.dial_tcp(&meta).await.expect("dial_tcp").stream;
    s.write_all(b"pre-connect").await.unwrap();
    s.flush().await.unwrap();
    let mut got = [0u8; 11];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut got))
        .await
        .expect("echo timeout")
        .expect("echo read");
    assert_eq!(&got, b"pre-connect");
    let ms = t.elapsed().as_secs_f64() * 1e3;
    let _ = s.shutdown().await;
    ms
}

/// `pre-connect` standby pool for TLS stream outbounds: Trojan / VLESS Vision / VMess TLS
/// reuse pre-handshaked carriers, delay probes never refill, and expired standbys are reaped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_outbound_pre_connect_standby_pool_reuses_and_reaps() {
    use std::sync::atomic::Ordering;
    let echo = start_tcp_echo_server().await;
    let uid = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let (p_tr, p_vl, p_vm) = (free_port(), free_port(), free_port());
    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: sb-trojan
    type: trojan
    listen: 127.0.0.1
    port: {p_tr}
    self-signed: true
    password: sb-pw
  - name: sb-vless
    type: vless
    listen: 127.0.0.1
    port: {p_vl}
    self-signed: true
    uuid: "{uid}"
    flow: xtls-rprx-vision
  - name: sb-vmess
    type: vmess
    listen: 127.0.0.1
    port: {p_vm}
    tls: true
    self-signed: true
    uuid: "{uid}"
"#
    ))
    .await;
    let protos = [
        (
            "trojan",
            p_tr,
            "type: trojan\npassword: sb-pw\n".to_string(),
        ),
        (
            "vless-vision",
            p_vl,
            format!("type: vless\nuuid: \"{uid}\"\nflow: xtls-rprx-vision\ntls: true\n"),
        ),
        (
            "vmess-tls",
            p_vm,
            format!("type: vmess\nuuid: \"{uid}\"\ncipher: aes-128-gcm\ntls: true\n"),
        ),
    ];
    for (i, (label, port, body)) in protos.into_iter().enumerate() {
        let (fwd, accepted, active) = counting_tcp_forwarder(port).await;
        let yaml = |name: &str, extra: &str| {
            format!(
                "name: {name}\nserver: 127.0.0.1\nport: {fwd}\nskip-cert-verify: true\n{body}{extra}"
            )
        };
        let plain = h.outbound(&yaml(&format!("{label}-nopool"), "pre-connect: 0\n"));
        let mut cold = Vec::new();
        for _ in 0..8 {
            cold.push(echo_dial_ms(&plain, echo, "Test").await);
        }
        drop(plain);
        wait_count(&active, |n| n == 0, 3000).await;
        let base = accepted.load(Ordering::SeqCst);
        assert_eq!(
            base, 8,
            "{label}: pre-connect: 0 must dial exactly once per request"
        );

        let pooled = h.outbound(&yaml(&format!("{label}-pool"), ""));
        // First real dial misses and fills the pool (default 4 standbys) in the background.
        echo_dial_ms(&pooled, echo, "Test").await;
        wait_count(&accepted, |n| n >= base + 1 + 4, 3000).await;
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            base + 1 + 4,
            "{label}: standby fill"
        );
        let mut warm = Vec::new();
        for _ in 0..8 {
            warm.push(echo_dial_ms(&pooled, echo, "Test").await);
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
        cold.sort_by(f64::total_cmp);
        warm.sort_by(f64::total_cmp);
        eprintln!(
            "[pre-connect] {label}: dial+echo p50 no-pool {:.2} ms -> pooled {:.2} ms",
            cold[cold.len() / 2],
            warm[warm.len() / 2]
        );
        if i == 0 {
            // Idle outbound: every standby expires (3 s TTL) and is closed by the reaper.
            wait_count(&active, |n| n == 0, 6000).await;
            assert_eq!(active.load(Ordering::SeqCst), 0, "{label}: standbys reaped");
            // Delay probes take a fresh connection and never trigger a refill.
            let before = accepted.load(Ordering::SeqCst);
            echo_dial_ms(&pooled, echo, "DelayProbe").await;
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(
                accepted.load(Ordering::SeqCst),
                before + 1,
                "{label}: probe refill"
            );
        }
        drop(pooled);
        wait_count(&active, |n| n == 0, 3000).await;
        assert_eq!(
            active.load(Ordering::SeqCst),
            0,
            "{label}: drop closes standbys"
        );
    }
    h.shutdown().await;
}

/// TCP forwarder adding a fixed one-way delay per direction (order-preserving), to model RTT.
async fn delayed_tcp_forwarder(dst_port: u16, one_way: Duration) -> u16 {
    async fn pipe(
        mut r: tokio::net::tcp::OwnedReadHalf,
        mut w: tokio::net::tcp::OwnedWriteHalf,
        one_way: Duration,
    ) {
        let (tx, mut rx) =
            tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
        let writer = tokio::spawn(async move {
            while let Some((due, buf)) = rx.recv().await {
                tokio::time::sleep_until(due).await;
                if w.write_all(&buf).await.is_err() {
                    return;
                }
            }
            let _ = w.shutdown().await;
        });
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok(n) = r.read(&mut buf).await {
            if n == 0
                || tx
                    .send((tokio::time::Instant::now() + one_way, buf[..n].to_vec()))
                    .is_err()
            {
                break;
            }
        }
        drop(tx);
        let _ = writer.await;
    }
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = ln.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((cli, _)) = ln.accept().await {
            tokio::spawn(async move {
                let _ = cli.set_nodelay(true);
                let Ok(srv) = TcpStream::connect(("127.0.0.1", dst_port)).await else {
                    return;
                };
                let _ = srv.set_nodelay(true);
                let ((cr, cw), (sr, sw)) = (cli.into_split(), srv.into_split());
                tokio::join!(pipe(cr, sw, one_way), pipe(sr, cw, one_way));
            });
        }
    });
    port
}

/// With a real RTT, a pooled carrier saves the TCP and TLS round trips of every new connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_outbound_pre_connect_saves_round_trips_under_rtt() {
    let echo = start_tcp_echo_server().await;
    let uid = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let (p_tr, p_vl) = (free_port(), free_port());
    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: rtt-trojan
    type: trojan
    listen: 127.0.0.1
    port: {p_tr}
    self-signed: true
    password: rtt-pw
  - name: rtt-vless
    type: vless
    listen: 127.0.0.1
    port: {p_vl}
    self-signed: true
    uuid: "{uid}"
    flow: xtls-rprx-vision
"#
    ))
    .await;
    let one_way = Duration::from_millis(25);
    // Precise delay emulation on Windows (default 15.6 ms tick would distort the RTT).
    let _timer_res = fletch::common::HighResTimerGuard::acquire();
    for (label, port, body) in [
        (
            "trojan",
            p_tr,
            "type: trojan\npassword: rtt-pw\n".to_string(),
        ),
        (
            "vless-vision",
            p_vl,
            format!("type: vless\nuuid: \"{uid}\"\nflow: xtls-rprx-vision\ntls: true\n"),
        ),
    ] {
        let fwd = delayed_tcp_forwarder(port, one_way).await;
        let mk = |name: &str, extra: &str| {
            h.outbound(&format!(
                "name: {name}\nserver: 127.0.0.1\nport: {fwd}\nskip-cert-verify: true\n{body}{extra}"
            ))
        };
        let (plain, pooled) = (
            mk(&format!("{label}-rtt-nopool"), "pre-connect: 0\n"),
            mk(&format!("{label}-rtt-pool"), ""),
        );
        let (mut cold, mut warm) = (Vec::new(), Vec::new());
        echo_dial_ms(&pooled, echo, "Test").await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        for _ in 0..5 {
            cold.push(echo_dial_ms(&plain, echo, "Test").await);
            tokio::time::sleep(Duration::from_millis(200)).await;
            warm.push(echo_dial_ms(&pooled, echo, "Test").await);
        }
        cold.sort_by(f64::total_cmp);
        warm.sort_by(f64::total_cmp);
        let (c, w) = (cold[cold.len() / 2], warm[warm.len() / 2]);
        eprintln!(
            "[pre-connect RTT {} ms] {label}: dial+first-echo p50 no-pool {c:.1} ms -> pooled {w:.1} ms",
            one_way.as_millis() * 2
        );
        assert!(
            w < c * 0.65,
            "{label}: pooled {w:.1} ms vs no-pool {c:.1} ms"
        );
    }
    h.shutdown().await;
}

/// Diagnostic (ignored): fresh-connection latency distribution through fletch client+server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn diag_fresh_tls_dial_latency_distribution() {
    let echo = start_tcp_echo_server().await;
    let _timer_res = fletch::common::HighResTimerGuard::acquire();
    let uid = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let (p_tr, p_vl) = (free_port(), free_port());
    let h = ServerTestHarness::start(&format!(
        "listeners:\n  - name: d-trojan\n    type: trojan\n    listen: 127.0.0.1\n    port: {p_tr}\n    self-signed: true\n    password: d-pw\n  - name: d-vless\n    type: vless\n    listen: 127.0.0.1\n    port: {p_vl}\n    self-signed: true\n    uuid: \"{uid}\"\n    flow: xtls-rprx-vision\n"
    ))
    .await;
    let n: usize = std::env::var("DIAG_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(150);
    {
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            let t = std::time::Instant::now();
            let mut s = TcpStream::connect(echo).await.unwrap();
            s.set_nodelay(true).unwrap();
            s.write_all(b"pre-connect").await.unwrap();
            let mut got = [0u8; 11];
            s.read_exact(&mut got).await.unwrap();
            v.push(t.elapsed().as_secs_f64() * 1e3);
            drop(s);
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        v.sort_by(f64::total_cmp);
        let slow = v.iter().filter(|&&x| x > 5.0).count();
        eprintln!(
            "[diag] plain-tcp     direct          p50 {:.2} p90 {:.2} p99 {:.2} max {:.2} ms | >5ms: {slow}",
            v[n / 2],
            v[n * 9 / 10],
            v[n * 99 / 100],
            v[n - 1]
        );
    }
    for (label, port, body) in [
        ("trojan", p_tr, "type: trojan\npassword: d-pw\n".to_string()),
        (
            "vless-vision",
            p_vl,
            format!("type: vless\nuuid: \"{uid}\"\nflow: xtls-rprx-vision\ntls: true\n"),
        ),
    ] {
        for pc in ["pre-connect: 0\n", ""] {
            let ob = h.outbound(&format!(
                "name: d-{label}-{}\nserver: 127.0.0.1\nport: {port}\nskip-cert-verify: true\n{body}{pc}",
                pc.len()
            ));
            for _ in 0..10 {
                echo_dial_ms(&ob, echo, "Test").await;
            }
            let mut v = Vec::with_capacity(n);
            for _ in 0..n {
                v.push(echo_dial_ms(&ob, echo, "Test").await);
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            v.sort_by(f64::total_cmp);
            let slow: Vec<String> = v
                .iter()
                .filter(|&&x| x > 5.0)
                .map(|x| format!("{x:.1}"))
                .collect();
            eprintln!(
                "[diag] {label:<13} {:<15} p50 {:.2} p90 {:.2} p99 {:.2} max {:.2} ms | >5ms: {slow:?}",
                if pc.is_empty() { "pre-connect:4" } else { "pre-connect:0" },
                v[n / 2],
                v[n * 9 / 10],
                v[n * 99 / 100],
                v[n - 1]
            );
        }
    }
    h.shutdown().await;
}
