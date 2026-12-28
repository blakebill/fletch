use super::*;

#[tokio::test]
async fn halo_dual_stack_carriers_splice_fallback_and_probe_immunity() {
    init_crypto_provider();

    // 1. CLI keygen, share-link parsing, and config validation
    let parsed_cli = CliArgs::parse_from_iter(["fletch", "keygen", "halo"]).unwrap();
    assert_eq!(parsed_cli.keygen_cmd, Some(KeygenCommand::Halo));
    let halo_pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    assert_eq!(b64::URL_SAFE_NO_PAD.decode(&halo_pw).unwrap().len(), 32);

    let link = format!(
        "halo://{halo_pw}@127.0.0.1:443?sni=cdn.example.com&flow=halo-splice&path=/api/v2/stream&insecure=1#HaloNode"
    );
    let link_cfg = fletch::provider::proxy_provider::parse_single_share_link(&link).unwrap();
    assert_eq!(link_cfg.name, "HaloNode");
    assert_eq!(link_cfg.proto, "halo");
    assert_eq!(link_cfg.password.as_deref(), Some(halo_pw.as_str()));
    assert_eq!(link_cfg.flow.as_deref(), Some("halo-splice"));
    assert_eq!(link_cfg.network, None);
    assert_eq!(
        link_cfg.h2_opts.as_ref().map(|h| h.path.as_str()),
        Some("/api/v2/stream")
    );
    assert_eq!(link_cfg.skip_cert_verify, Some(true));

    assert!(parse_and_validate_yaml(
        "listeners:\n  - name: bad-halo-pw\n    type: halo\n    port: 443\n    self-signed: true\n"
    )
    .is_err());
    assert!(parse_and_validate_yaml(
        "listeners:\n  - name: bad-halo-tls\n    type: halo\n    port: 443\n    password: p\n"
    )
    .is_err());

    let tcp_echo = start_tcp_echo_server().await;
    let udp_echo = start_udp_echo_server().await;
    let (p_dual, p_cdn, p_h2_only, p_socks) = (free_port(), free_port(), free_port(), free_port());

    let h = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: halo-dual
    type: halo
    listen: 127.0.0.1
    port: {p_dual}
    password: "{halo_pw}"
    self-signed: true
  - name: halo-cdn
    type: halo
    listen: 127.0.0.1
    port: {p_cdn}
    password: "{halo_pw}"
    flow: halo-cdn
    self-signed: true
  - name: halo-h2-only
    type: halo
    listen: 127.0.0.1
    port: {p_h2_only}
    network: h2
    password: "{halo_pw}"
    self-signed: true
"#
    ))
    .await;
    let h_socks = ServerTestHarness::start(&format!(
        r#"
listeners:
  - name: hop-socks
    type: socks5
    listen: 127.0.0.1
    port: {p_socks}
"#
    ))
    .await;

    // Confirm share-link ProxyConfig builds a working outbound handler
    let _ = build_outbound(&link_cfg, h.dns.clone(), true).unwrap();

    // 2. QUIC (h3) primary mode: small + 128 KiB TCP, compact AssocID + 8 KiB fragmented UDP, and live port hopping
    let ob_quic = h.outbound(&format!(
        r#"
name: halo-quic
type: halo
server: 127.0.0.1
port: {p_dual}
network: quic
password: "{halo_pw}"
sni: localhost
skip-cert-verify: true
port-hop-interval: 1
"#
    ));
    assert_tcp_echo(&ob_quic, tcp_echo, b"halo-quic-small").await;
    let big_tcp: Vec<u8> = (0..131_072usize).map(|i| ((i * 31) & 0xff) as u8).collect();
    assert_tcp_echo(&ob_quic, tcp_echo, &big_tcp).await;

    // Compact AssocID UDP across sequential packets + oversized 8 KiB fragmented UDP
    let udp_meta = Metadata::from_target(Network::Udp, "Test", None, TargetAddr::Ip(udp_echo));
    let quic_udp = ob_quic
        .dial_udp(&udp_meta)
        .await
        .expect("dial_udp quic")
        .conn;
    let mut ubuf = vec![0u8; 16_384];
    for i in 0..6u8 {
        let msg = format!("halo-quic-udp-{i}").into_bytes();
        quic_udp
            .send_to(&msg, &TargetAddr::Ip(udp_echo))
            .await
            .unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), quic_udp.recv_from(&mut ubuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&ubuf[..n], &msg[..]);
    }
    let big_udp: Vec<u8> = (0..8192usize)
        .map(|i| ((i * 17 + 3) & 0xff) as u8)
        .collect();
    assert_udp_echo(&ob_quic, udp_echo, &big_udp).await;

    // Wait past 1s port-hop-interval to exercise live Endpoint::rebind 5-tuple migration
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert_tcp_echo(&ob_quic, tcp_echo, b"halo-quic-post-hop-tcp").await;
    assert_udp_echo(&ob_quic, udp_echo, b"halo-quic-post-hop-udp").await;

    // 3. HTTP/2 mimetic pool (high-BDP 4MiB/16MiB windows, concurrent 4x512KiB TCP + UDP-over-stream) & Tier-3 CDN mode + downgrade protection
    {
        use fletch::transport::h2::{accept_h2_connection, connect_h2};
        use tokio::sync::{oneshot, Mutex};

        let (cli_io, srv_io) = tokio::io::duplex(2 * 1024 * 1024);
        let c2s_payload: Vec<u8> = (0..(512 * 1024))
            .map(|i| ((i * 29 + 7) & 0xff) as u8)
            .collect();
        let s2c_payload: Vec<u8> = (0..(512 * 1024))
            .map(|i| ((i * 53 + 11) & 0xff) as u8)
            .collect();
        let (c2s_sent_tx, c2s_sent_rx) = oneshot::channel::<()>();
        let (s2c_sent_tx, s2c_sent_rx) = oneshot::channel::<()>();
        let (c2s_done_tx, c2s_done_rx) = oneshot::channel::<Vec<u8>>();
        let c2s_rx_cell = Arc::new(Mutex::new(Some(c2s_sent_rx)));
        let s2c_tx_cell = Arc::new(Mutex::new(Some(s2c_sent_tx)));
        let done_tx_cell = Arc::new(Mutex::new(Some(c2s_done_tx)));
        let s2c_srv = s2c_payload.clone();

        let srv_task = tokio::spawn(async move {
            let _ = accept_h2_connection(
                srv_io,
                false,
                "/bdp".into(),
                Duration::from_secs(3),
                move |mut s| {
                    let c2s_rx_cell = c2s_rx_cell.clone();
                    let s2c_tx_cell = s2c_tx_cell.clone();
                    let done_tx_cell = done_tx_cell.clone();
                    let s2c_srv = s2c_srv.clone();
                    async move {
                        let mut ping = [0u8; 1];
                        s.read_exact(&mut ping).await.unwrap();
                        s.write_all(&[0x5a]).await.unwrap();
                        s.flush().await.unwrap();

                        if let Some(rx) = c2s_rx_cell.lock().await.take() {
                            let _ = rx.await;
                        }
                        let mut got = vec![0u8; 512 * 1024];
                        s.read_exact(&mut got).await.unwrap();
                        if let Some(tx) = done_tx_cell.lock().await.take() {
                            let _ = tx.send(got);
                        }

                        s.write_all(&s2c_srv).await.unwrap();
                        s.flush().await.unwrap();
                        if let Some(tx) = s2c_tx_cell.lock().await.take() {
                            let _ = tx.send(());
                        }
                        let _ = s.shutdown().await;
                    }
                },
            )
            .await;
        });

        let mut cli = connect_h2(
            Box::new(cli_io),
            "localhost",
            "/bdp",
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        cli.write_all(&[0xa5]).await.unwrap();
        cli.flush().await.unwrap();
        let mut pong = [0u8; 1];
        cli.read_exact(&mut pong).await.unwrap();
        assert_eq!(pong, [0x5a]);

        tokio::time::timeout(Duration::from_secs(2), async {
            cli.write_all(&c2s_payload).await.unwrap();
            cli.flush().await.unwrap();
        })
        .await
        .expect("H2 client->server stalled on 512 KiB in-flight (window too small)");
        let _ = c2s_sent_tx.send(());
        let srv_got = tokio::time::timeout(Duration::from_secs(3), c2s_done_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(srv_got, c2s_payload);

        tokio::time::timeout(Duration::from_secs(2), s2c_sent_rx)
            .await
            .expect("H2 server->client stalled on 512 KiB in-flight (window too small)")
            .unwrap();
        let mut cli_got = vec![0u8; 512 * 1024];
        cli.read_exact(&mut cli_got).await.unwrap();
        assert_eq!(cli_got, s2c_payload);
        let _ = cli.shutdown().await;
        drop(cli);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    }

    let ob_h2 = h.outbound(&format!(
        r#"
name: halo-h2
type: halo
server: 127.0.0.1
port: {p_dual}
network: h2
password: "{halo_pw}"
sni: localhost
skip-cert-verify: true
"#
    ));
    let mut futs = Vec::new();
    for i in 0..4usize {
        let ob = ob_h2.clone();
        futs.push(tokio::spawn(async move {
            let msg: Vec<u8> = (0..(512 * 1024usize))
                .map(|j| ((j.wrapping_mul(31).wrapping_add(i * 17)) & 0xff) as u8)
                .collect();
            assert_tcp_echo(&ob, tcp_echo, &msg).await;
        }));
    }
    for f in futs {
        f.await.unwrap();
    }
    assert_udp_echo(&ob_h2, udp_echo, b"halo-h2-udp-stream").await;

    let ob_cdn_ok = h.outbound(&format!(
        r#"
name: halo-cdn-ok
type: halo
server: 127.0.0.1
port: {p_cdn}
flow: halo-cdn
password: "{halo_pw}"
sni: localhost
skip-cert-verify: true
"#
    ));
    assert_tcp_echo(&ob_cdn_ok, tcp_echo, b"halo-cdn-tcp").await;
    assert_udp_echo(&ob_cdn_ok, udp_echo, b"halo-cdn-udp").await;

    let ob_cdn_downgrade = h.outbound(&format!(
        r#"
name: halo-cdn-rejected
type: halo
server: 127.0.0.1
port: {p_dual}
flow: halo-cdn
password: "{halo_pw}"
sni: localhost
skip-cert-verify: true
"#
    ));
    assert_tcp_closed_or_err(&ob_cdn_downgrade, tcp_echo).await;

    // 4. Dedicated TCP Direct-Splice carrying real inner TLS 1.3 (morphed handshake + SWITCH_DIRECT raw splice)
    let inner_tls_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let inner_tls_addr = inner_tls_ln.local_addr().unwrap();
    let inner_srv_cfg = build_rustls_server_config(&ServerTlsOptions {
        cert: None,
        key: None,
        self_signed: true,
        sni_hint: Some("inner.halo.test".into()),
        alpn: vec!["http/1.1".into()],
        workdir: h._sdir.path().to_path_buf(),
        reload_interval_secs: 60,
    })
    .unwrap();
    let inner_acceptor = TlsAcceptor::from(inner_srv_cfg);
    let inner_cancel = h.sd.child_token();
    let ic = inner_cancel.clone();
    tokio::spawn(async move {
        loop {
            let res = tokio::select! {
                _ = ic.cancelled() => break,
                r = inner_tls_ln.accept() => r,
            };
            let Ok((s, _)) = res else {
                break;
            };
            let acc = inner_acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acc.accept(s).await {
                    let mut buf = vec![0u8; 16_384];
                    while let Ok(n) = tls.read(&mut buf).await {
                        if n == 0
                            || tls.write_all(&buf[..n]).await.is_err()
                            || tls.flush().await.is_err()
                        {
                            break;
                        }
                    }
                    let _ = tls.shutdown().await;
                }
            });
        }
    });

    let ob_splice = h.outbound(&format!(
        r#"
name: halo-splice
type: halo
server: 127.0.0.1
port: {p_dual}
network: tcp
flow: halo-splice
password: "{halo_pw}"
sni: localhost
skip-cert-verify: true
"#
    ));
    assert_tcp_echo(
        &ob_splice,
        tcp_echo,
        b"halo-splice-plain-http-stays-encrypted",
    )
    .await;
    assert_udp_echo(&ob_splice, udp_echo, b"halo-splice-udp").await;

    let splice_meta =
        Metadata::from_target(Network::Tcp, "Test", None, TargetAddr::Ip(inner_tls_addr));
    let outer_stream = ob_splice.dial_tcp(&splice_meta).await.unwrap().stream;
    let mut inner_tls = connect_tls(
        outer_stream,
        &TlsOptions {
            sni: "inner.halo.test".into(),
            alpn: vec!["http/1.1".into()],
            skip_cert_verify: true,
        },
        Duration::from_secs(5),
    )
    .await
    .expect("inner TLS 1.3 over HALO direct-splice");
    let inner_payload: Vec<u8> = (0..65_536usize)
        .map(|i| ((i * 13 + 7) & 0xff) as u8)
        .collect();
    let mut inner_got = vec![0u8; inner_payload.len()];
    {
        let (mut r, mut w) = tokio::io::split(&mut inner_tls);
        let (wres, rres) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                async {
                    w.write_all(&inner_payload).await?;
                    w.flush().await
                },
                r.read_exact(&mut inner_got),
            )
        })
        .await
        .expect("inner TLS splice echo timeout");
        wres.expect("inner TLS splice echo write");
        rres.expect("inner TLS splice echo read");
    }
    assert_eq!(inner_got, inner_payload);
    let _ = inner_tls.shutdown().await;
    inner_cancel.cancel();

    // 5. Automatic QUIC -> TCP/H2 fallback when UDP is unavailable (network: auto against h2-only listener)
    let ob_auto = h.outbound(&format!(
        r#"
name: halo-auto-fallback
type: halo
server: 127.0.0.1
port: {p_h2_only}
password: "{halo_pw}"
sni: localhost
skip-cert-verify: true
"#
    ));
    assert_tcp_echo(&ob_auto, tcp_echo, b"halo-auto-fallback-tcp").await;
    assert_udp_echo(&ob_auto, udp_echo, b"halo-auto-fallback-udp").await;

    // 6. Active probe immunity (HTTP/1.1 200 index + alt-svc, 404 unknown/bad-auth) & EKM replay rejection
    let probe_opts = TlsOptions {
        sni: "localhost".into(),
        alpn: vec!["http/1.1".into()],
        skip_cert_verify: true,
    };
    {
        let tcp = TcpStream::connect(("127.0.0.1", p_dual)).await.unwrap();
        let mut tls = connect_tls(tcp, &probe_opts, Duration::from_secs(5))
            .await
            .unwrap();
        tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        tls.flush().await.unwrap();
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "got: {text}");
        assert!(text.to_ascii_lowercase().contains("alt-svc: h3="));
        assert!(text.contains("Welcome"));
    }
    {
        let tcp = TcpStream::connect(("127.0.0.1", p_dual)).await.unwrap();
        let mut tls = connect_tls(tcp, &probe_opts, Duration::from_secs(5))
            .await
            .unwrap();
        tls.write_all(
            b"GET /admin HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer invalidtoken\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        tls.flush().await.unwrap();
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 404 Not Found"), "got: {text}");
    }
    {
        // Cross-connection replay test: token bound to TLS conn 1's EKM must fail on TLS conn 2
        let tcp1 = TcpStream::connect(("127.0.0.1", p_dual)).await.unwrap();
        let tls1 = connect_tls(tcp1, &probe_opts, Duration::from_secs(5))
            .await
            .unwrap();
        let mut ekm1 = [0u8; 32];
        tls1.get_ref()
            .1
            .export_keying_material(
                &mut ekm1,
                fletch::transport::halo::EKM_LABEL,
                Some(fletch::transport::halo::EKM_CTX),
            )
            .unwrap();
        let mk = fletch::transport::halo::derive_master_key(&halo_pw);
        let stolen_tok = fletch::transport::halo::encode_auth_token(&mk, &ekm1, false);
        drop(tls1);

        let tcp2 = TcpStream::connect(("127.0.0.1", p_dual)).await.unwrap();
        let mut tls2 = connect_tls(tcp2, &probe_opts, Duration::from_secs(5))
            .await
            .unwrap();
        let req = format!(
            "GET /api/v1/test HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {stolen_tok}\r\nConnection: close\r\n\r\n"
        );
        tls2.write_all(req.as_bytes()).await.unwrap();
        tls2.flush().await.unwrap();
        let mut resp = Vec::new();
        tls2.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.starts_with("HTTP/1.1 404 Not Found"),
            "cross-conn replay should be rejected, got: {text}"
        );
    }

    // 7. Multi-hop relay chaining (socks5 -> halo via dial_tcp_over)
    let relay_cfg = parse_and_validate_yaml(&format!(
        r#"
proxies:
  - name: hop-s5
    type: socks5
    server: 127.0.0.1
    port: {p_socks}
  - name: hop-halo
    type: halo
    server: 127.0.0.1
    port: {p_dual}
    network: tcp
    password: "{halo_pw}"
    sni: localhost
    skip-cert-verify: true
proxy-groups:
  - name: RelayChain
    type: relay
    proxies:
      - hop-s5
      - hop-halo
"#
    ))
    .unwrap();
    let relay_tun = Tunnel::from_config(relay_cfg, h._cdir.path()).unwrap();
    let chain_ob = relay_tun.get_proxy("RelayChain").unwrap();
    assert_tcp_echo(&chain_ob, tcp_echo, b"halo-relay-chained-echo").await;

    h_socks.shutdown().await;
    h.shutdown().await;
}

async fn start_bulk_tcp_source(cancel: CancellationToken) -> SocketAddr {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let chunk = Arc::new(vec![0x5Au8; 128 * 1024]);
        loop {
            let res = tokio::select! {
                _ = cancel.cancelled() => break,
                r = ln.accept() => r,
            };
            let Ok((mut s, _)) = res else {
                break;
            };
            let _ = s.set_nodelay(true);
            let ch = chunk.clone();
            tokio::spawn(async move {
                let mut req = [0u8; 8];
                if s.read_exact(&mut req).await.is_err() {
                    return;
                }
                let mut rem = u64::from_be_bytes(req) as usize;
                while rem > 0 {
                    let w = rem.min(ch.len());
                    if s.write_all(&ch[..w]).await.is_err() {
                        return;
                    }
                    rem -= w;
                }
                let _ = s.flush().await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

async fn start_bulk_tls_source(workdir: &std::path::Path, cancel: CancellationToken) -> SocketAddr {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let srv_cfg = build_rustls_server_config(&ServerTlsOptions {
        cert: None,
        key: None,
        self_signed: true,
        sni_hint: Some("bulk.halo.test".into()),
        alpn: vec!["http/1.1".into()],
        workdir: workdir.to_path_buf(),
        reload_interval_secs: 60,
    })
    .unwrap();
    let acc = TlsAcceptor::from(srv_cfg);
    tokio::spawn(async move {
        let chunk = Arc::new(vec![0x3Cu8; 128 * 1024]);
        loop {
            let res = tokio::select! {
                _ = cancel.cancelled() => break,
                r = ln.accept() => r,
            };
            let Ok((s, _)) = res else {
                break;
            };
            let _ = s.set_nodelay(true);
            let (a, ch) = (acc.clone(), chunk.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = a.accept(s).await else {
                    return;
                };
                let mut req = [0u8; 8];
                if tls.read_exact(&mut req).await.is_err() {
                    return;
                }
                let mut rem = u64::from_be_bytes(req) as usize;
                while rem > 0 {
                    let w = rem.min(ch.len());
                    if tls.write_all(&ch[..w]).await.is_err() {
                        return;
                    }
                    rem -= w;
                }
                let _ = tls.flush().await;
                let _ = tls.shutdown().await;
            });
        }
    });
    addr
}

async fn bench_bulk_tcp(
    ob: &Arc<dyn OutboundHandler>,
    src: SocketAddr,
    streams: usize,
    bytes_each: usize,
) -> f64 {
    let t0 = std::time::Instant::now();
    let mut futs = Vec::with_capacity(streams);
    for _ in 0..streams {
        let ob = ob.clone();
        futs.push(tokio::spawn(async move {
            let meta = Metadata::from_target(Network::Tcp, "Bench", None, TargetAddr::Ip(src));
            let mut s = ob.dial_tcp(&meta).await.expect("dial_tcp bulk").stream;
            s.write_all(&(bytes_each as u64).to_be_bytes())
                .await
                .expect("write len");
            s.flush().await.expect("flush len");
            let mut buf = vec![0u8; 128 * 1024];
            let mut got = 0usize;
            while got < bytes_each {
                let n = s.read(&mut buf).await.expect("read bulk");
                if n == 0 {
                    break;
                }
                got += n;
            }
            assert_eq!(got, bytes_each, "bulk transfer truncated");
            let _ = s.shutdown().await;
        }));
    }
    for f in futs {
        f.await.unwrap();
    }
    let dt = t0.elapsed().as_secs_f64();
    ((streams * bytes_each) as f64) / (1024.0 * 1024.0) / dt
}

async fn bench_bulk_inner_tls(
    ob: &Arc<dyn OutboundHandler>,
    src: SocketAddr,
    streams: usize,
    bytes_each: usize,
) -> f64 {
    let t0 = std::time::Instant::now();
    let mut futs = Vec::with_capacity(streams);
    for _ in 0..streams {
        let ob = ob.clone();
        futs.push(tokio::spawn(async move {
            let meta = Metadata::from_target(Network::Tcp, "Bench", None, TargetAddr::Ip(src));
            let outer = ob.dial_tcp(&meta).await.expect("dial_tcp tls bulk").stream;
            let mut tls = connect_tls(
                outer,
                &TlsOptions {
                    sni: "bulk.halo.test".into(),
                    alpn: vec!["http/1.1".into()],
                    skip_cert_verify: true,
                },
                Duration::from_secs(10),
            )
            .await
            .expect("inner tls connect");
            tls.write_all(&(bytes_each as u64).to_be_bytes())
                .await
                .expect("write len");
            tls.flush().await.expect("flush len");
            let mut buf = vec![0u8; 128 * 1024];
            let mut got = 0usize;
            while got < bytes_each {
                let n = tls.read(&mut buf).await.expect("read tls bulk");
                if n == 0 {
                    break;
                }
                got += n;
            }
            assert_eq!(got, bytes_each, "inner tls bulk truncated");
            let _ = tls.shutdown().await;
        }));
    }
    for f in futs {
        f.await.unwrap();
    }
    let dt = t0.elapsed().as_secs_f64();
    ((streams * bytes_each) as f64) / (1024.0 * 1024.0) / dt
}

async fn bench_short_storm(
    ob: &Arc<dyn OutboundHandler>,
    echo: SocketAddr,
    workers: usize,
    iters: usize,
) -> (f64, f64, f64, f64) {
    let t0 = std::time::Instant::now();
    let mut futs = Vec::with_capacity(workers);
    for w in 0..workers {
        let ob = ob.clone();
        futs.push(tokio::spawn(async move {
            let mut lats = Vec::with_capacity(iters);
            let mut req = [0u8; 64];
            let mut resp = [0u8; 64];
            for i in 0..iters {
                req[0] = w as u8;
                req[1] = i as u8;
                let s0 = std::time::Instant::now();
                let meta = Metadata::from_target(Network::Tcp, "Short", None, TargetAddr::Ip(echo));
                let mut s = ob.dial_tcp(&meta).await.expect("short dial").stream;
                s.write_all(&req).await.expect("short write");
                s.flush().await.expect("short flush");
                s.read_exact(&mut resp).await.expect("short read");
                assert_eq!(resp, req);
                let _ = s.shutdown().await;
                lats.push(s0.elapsed().as_micros() as u64);
            }
            lats
        }));
    }
    let mut all = Vec::with_capacity(workers * iters);
    for f in futs {
        all.extend(f.await.unwrap());
    }
    let wall = t0.elapsed().as_secs_f64();
    all.sort_unstable();
    let qps = (all.len() as f64) / wall;
    (
        qps,
        common::percentile_us(&all, 0.50),
        common::percentile_us(&all, 0.95),
        common::percentile_us(&all, 0.99),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn halo_benchmark_and_jitter_profile() {
    init_crypto_provider();
    fletch::log_store::LogHub::global().set_level(fletch::log_store::LogLevel::Silent);

    {
        let probe_udp = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        fletch::common::stream::tune_quic_udp_socket(&probe_udp);
        assert!(
            probe_udp.recv_buffer_size().unwrap() >= 256 * 1024,
            "QUIC UDP recv buffer fell back below 256 KiB"
        );
        assert!(
            probe_udp.send_buffer_size().unwrap() >= 256 * 1024,
            "QUIC UDP send buffer fell back below 256 KiB"
        );
    }

    let halo_pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let p_dual = free_port();
    let h = ServerTestHarness::start(&format!(
        r#"
log-level: silent
listeners:
  - name: halo-bench
    type: halo
    listen: 127.0.0.1
    port: {p_dual}
    password: "{halo_pw}"
    self-signed: true
"#
    ))
    .await;

    let bg_cancel = h.sd.child_token();
    let bulk_src = start_bulk_tcp_source(bg_cancel.clone()).await;
    let tls_bulk_src = start_bulk_tls_source(h._sdir.path(), bg_cancel.clone()).await;
    let tcp_echo = start_tcp_echo_server().await;
    let udp_echo = start_udp_echo_server().await;

    let ob_quic = h.outbound(&format!(
        r#"
name: bench-halo-quic
type: halo
server: 127.0.0.1
port: {p_dual}
network: quic
password: "{halo_pw}"
sni: localhost
skip-cert-verify: true
"#
    ));
    let ob_h2 = h.outbound(&format!(
        r#"
name: bench-halo-h2
type: halo
server: 127.0.0.1
port: {p_dual}
network: h2
password: "{halo_pw}"
sni: localhost
skip-cert-verify: true
"#
    ));
    let ob_splice = h.outbound(&format!(
        r#"
name: bench-halo-splice
type: halo
server: 127.0.0.1
port: {p_dual}
network: tcp
flow: halo-splice
password: "{halo_pw}"
sni: localhost
skip-cert-verify: true
"#
    ));

    // Warmup 1 small echo per carrier
    assert_tcp_echo(&ob_quic, tcp_echo, b"warmup").await;
    assert_tcp_echo(&ob_h2, tcp_echo, b"warmup").await;
    assert_tcp_echo(&ob_splice, tcp_echo, b"warmup").await;

    // 1. HALO-QUIC throughput & Short16x30
    let q_1x = bench_bulk_tcp(&ob_quic, bulk_src, 1, 32 * 1024 * 1024).await;
    let q_4x = bench_bulk_tcp(&ob_quic, bulk_src, 4, 16 * 1024 * 1024).await;
    let (q_qps, q_p50, q_p95, q_p99) = bench_short_storm(&ob_quic, tcp_echo, 16, 30).await;

    // 2. HALO-QUIC Under-4x-Bulk-Load Latency Jitter (TCP + UDP probes while 4 bulk streams saturate)
    let stop_load = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut load_tasks = Vec::new();
    for _ in 0..4 {
        let (ob, stop) = (ob_quic.clone(), stop_load.clone());
        load_tasks.push(tokio::spawn(async move {
            let mut rounds = 0u32;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = bench_bulk_tcp(&ob, bulk_src, 1, 8 * 1024 * 1024).await;
                rounds += 1;
            }
            rounds
        }));
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut tcp_probe_lats = Vec::with_capacity(200);
    let mut req = [0x42u8; 64];
    let mut resp = [0u8; 64];
    for seq in 0..200u32 {
        req[..4].copy_from_slice(&seq.to_be_bytes());
        let s0 = std::time::Instant::now();
        let meta = Metadata::from_target(Network::Tcp, "Probe", None, TargetAddr::Ip(tcp_echo));
        let mut s = ob_quic.dial_tcp(&meta).await.expect("probe dial").stream;
        s.write_all(&req).await.expect("probe write");
        s.flush().await.expect("probe flush");
        s.read_exact(&mut resp).await.expect("probe read");
        assert_eq!(resp, req);
        let _ = s.shutdown().await;
        tcp_probe_lats.push(s0.elapsed().as_micros() as u64);
    }

    let udp_target = TargetAddr::Ip(udp_echo);
    let udp_meta = Metadata::from_target(Network::Udp, "ProbeUdp", None, udp_target.clone());
    let udp_relay = ob_quic.dial_udp(&udp_meta).await.expect("probe udp").conn;
    let mut udp_probe_lats = Vec::with_capacity(200);
    let mut ubuf = [0u8; 256];
    let mut udp_ok = 0usize;
    for seq in 0..200u32 {
        req[..4].copy_from_slice(&seq.to_be_bytes());
        let s0 = std::time::Instant::now();
        udp_relay.send_to(&req, &udp_target).await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
        while let Ok(Ok((n, _))) =
            tokio::time::timeout_at(deadline, udp_relay.recv_from(&mut ubuf)).await
        {
            if n >= 4 {
                let got_seq = u32::from_be_bytes([ubuf[0], ubuf[1], ubuf[2], ubuf[3]]);
                if got_seq < seq {
                    continue;
                }
            }
            if n == req.len() && ubuf[..n] == req {
                udp_ok += 1;
                udp_probe_lats.push(s0.elapsed().as_micros() as u64);
            }
            break;
        }
    }

    stop_load.store(true, std::sync::atomic::Ordering::Relaxed);
    let mut bg_rounds = 0u32;
    for t in load_tasks {
        bg_rounds += t.await.unwrap();
    }
    tcp_probe_lats.sort_unstable();
    udp_probe_lats.sort_unstable();
    let (tp50, tp95, tp99, tmax) = (
        common::percentile_us(&tcp_probe_lats, 0.50),
        common::percentile_us(&tcp_probe_lats, 0.95),
        common::percentile_us(&tcp_probe_lats, 0.99),
        (*tcp_probe_lats.last().unwrap_or(&0) as f64) / 1000.0,
    );
    let (up50, up95, up99, umax) = (
        common::percentile_us(&udp_probe_lats, 0.50),
        common::percentile_us(&udp_probe_lats, 0.95),
        common::percentile_us(&udp_probe_lats, 0.99),
        (*udp_probe_lats.last().unwrap_or(&0) as f64) / 1000.0,
    );

    // 3. HALO-H2 throughput & Short16x30
    let h2_1x = bench_bulk_tcp(&ob_h2, bulk_src, 1, 32 * 1024 * 1024).await;
    let h2_4x = bench_bulk_tcp(&ob_h2, bulk_src, 4, 16 * 1024 * 1024).await;
    let (h2_qps, h2_p50, h2_p95, h2_p99) = bench_short_storm(&ob_h2, tcp_echo, 16, 30).await;

    // 4. HALO-TCP-Splice (Inner TLS 1.3) & HALO-TCP-Plain (Non-TLS1.3 encrypted)
    let sp_tls_1x = bench_bulk_inner_tls(&ob_splice, tls_bulk_src, 1, 32 * 1024 * 1024).await;
    let sp_tls_4x = bench_bulk_inner_tls(&ob_splice, tls_bulk_src, 4, 16 * 1024 * 1024).await;
    let sp_plain_1x = bench_bulk_tcp(&ob_splice, bulk_src, 1, 32 * 1024 * 1024).await;
    let sp_plain_4x = bench_bulk_tcp(&ob_splice, bulk_src, 4, 16 * 1024 * 1024).await;

    println!("\n================ HALO BENCHMARK & JITTER PROFILE ================");
    println!(
        "[HALO-QUIC]       1x={q_1x:6.1} MB/s | 4x={q_4x:6.1} MB/s | Short16x30={q_qps:6.0} QPS (P50={q_p50:.2}ms P95={q_p95:.2}ms P99={q_p99:.2}ms)"
    );
    println!(
        "[QUIC Under 4x]   bg_rounds={bg_rounds} | TCP-Probe P50={tp50:.2}ms P95={tp95:.2}ms P99={tp99:.2}ms Max={tmax:.2}ms (Jitter={:.2}ms)",
        tp99 - tp50
    );
    println!(
        "[QUIC Under 4x]   UDP-Probe ok={udp_ok}/200 | P50={up50:.2}ms P95={up95:.2}ms P99={up99:.2}ms Max={umax:.2}ms (Jitter={:.2}ms)",
        up99 - up50
    );
    println!(
        "[HALO-H2]         1x={h2_1x:6.1} MB/s | 4x={h2_4x:6.1} MB/s | Short16x30={h2_qps:6.0} QPS (P50={h2_p50:.2}ms P95={h2_p95:.2}ms P99={h2_p99:.2}ms)"
    );
    println!("[HALO-TCP-Splice] InnerTLS1.3 1x={sp_tls_1x:6.1} MB/s | 4x={sp_tls_4x:6.1} MB/s");
    println!("[HALO-TCP-Plain]  Encrypted   1x={sp_plain_1x:6.1} MB/s | 4x={sp_plain_4x:6.1} MB/s");
    println!("=================================================================\n");

    assert!(udp_ok >= 195, "QUIC UDP probe loss too high: {udp_ok}/200");
    bg_cancel.cancel();
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_security_hardening_and_edge_cases() {
    use fletch::transport::h2::{decode_h3_headers, encode_h3_headers_frame, h2_client_handshake};
    use fletch::transport::halo::{
        derive_master_key, encode_auth_token, encode_plain_frame, extract_bearer_or_cookie_token,
        HaloServerAuth, EKM_CTX, EKM_LABEL, FRAME_OPEN_TCP,
    };

    init_crypto_provider();
    let halo_pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let mk = derive_master_key(&halo_pw);

    // 1. Anti-replay eviction immunity (>5,000 tokens cannot evict earlier token) & DoS guard
    {
        let auth = HaloServerAuth::new(
            vec![
                ("alice".into(), halo_pw.clone()),
                ("bob".into(), "secondary-user-secret".into()),
            ],
            true,
        )
        .unwrap();
        let tok0 = encode_auth_token(&mk, &[0u8; 32], true);
        assert!(auth.verify_with_mode(&tok0, &[0u8; 32]).is_some());
        assert!(
            auth.verify_with_mode(&tok0, &[0u8; 32]).is_none(),
            "immediate replay must fail"
        );
        for _ in 0..5_000 {
            let t = encode_auth_token(&mk, &[0u8; 32], true);
            assert!(auth.verify_with_mode(&t, &[0u8; 32]).is_some());
        }
        assert!(
            auth.verify_with_mode(&tok0, &[0u8; 32]).is_none(),
            "token must NOT be evicted from anti-replay window after 5,000 subsequent tokens"
        );
        let huge = "A".repeat(16_384);
        assert!(
            auth.verify_with_mode(&huge, &[0u8; 32]).is_none(),
            "oversized base64 token must be rejected cleanly"
        );
    }

    // 2. QPACK split Cookie headers join cleanly
    {
        let h3_frame = encode_h3_headers_frame(
            &[0, 0],
            &[
                (":method", "POST"),
                ("cookie", "theme=dark"),
                ("cookie", "__Host-s=sampletoken123"),
            ],
        );
        // Skip frame type (1B) + frame len varint (1-2B)
        let (_, tl) = fletch::transport::h2::read_quic_varint_slice(&h3_frame).unwrap();
        let (_, ll) = fletch::transport::h2::read_quic_varint_slice(&h3_frame[tl..]).unwrap();
        let map = decode_h3_headers(&h3_frame[tl + ll..]);
        assert_eq!(
            extract_bearer_or_cookie_token(None, map.get("cookie").map(String::as_str)),
            Some("sampletoken123")
        );
    }

    // Start local HTTP/1.1 fallback decoy server, TCP echo, inner TLS 1.3 echo, and HALO listeners
    let bg_cancel = CancellationToken::new();
    let fb_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fb_addr = fb_ln.local_addr().unwrap();
    let fb_can = bg_cancel.clone();
    tokio::spawn(async move {
        loop {
            let res = tokio::select! {
                _ = fb_can.cancelled() => break,
                r = fb_ln.accept() => r,
            };
            let Ok((mut s, _)) = res else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 18\r\nConnection: close\r\n\r\nCUSTOM-FALLBACK-OK";
                let _ = s.write_all(resp).await;
                let _ = s.flush().await;
                let _ = s.shutdown().await;
            });
        }
    });

    let tcp_echo = start_tcp_echo_server().await;
    let udp_echo = start_udp_echo_server().await;
    let (p_fb, p_cdn, p_h2_only, p_socks) = (free_port(), free_port(), free_port(), free_port());

    let h = ServerTestHarness::start(&format!(
        r#"
log-level: silent
listeners:
  - name: halo-with-fb
    type: halo
    listen: 127.0.0.1
    port: {p_fb}
    password: "{halo_pw}"
    fallback: "127.0.0.1:{}"
    self-signed: true
  - name: halo-cdn-sec
    type: halo
    listen: 127.0.0.1
    port: {p_cdn}
    password: "{halo_pw}"
    flow: halo-cdn
    self-signed: true
  - name: halo-h2-sec
    type: halo
    listen: 127.0.0.1
    port: {p_h2_only}
    network: h2
    password: "{halo_pw}"
    self-signed: true
"#,
        fb_addr.port()
    ))
    .await;
    let h_socks = ServerTestHarness::start(&format!(
        r#"
log-level: silent
listeners:
  - name: sec-socks
    type: socks5
    listen: 127.0.0.1
    port: {p_socks}
"#
    ))
    .await;

    // 3. Fallback parity across HTTP/1.1, HTTP/2, and HTTP/3 (QUIC)
    {
        // 3a. HTTP/1.1
        let tcp = TcpStream::connect(("127.0.0.1", p_fb)).await.unwrap();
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
        tokio::time::timeout(Duration::from_secs(10), tls.read_to_end(&mut resp))
            .await
            .expect("H1 fallback read timed out")
            .unwrap();
        assert!(
            String::from_utf8_lossy(&resp).contains("CUSTOM-FALLBACK-OK"),
            "H1 fallback mismatch"
        );

        // 3b. HTTP/2
        let tcp = TcpStream::connect(("127.0.0.1", p_fb)).await.unwrap();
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
        let (sender, conn) = h2_client_handshake(tls, Duration::from_secs(5), "h2 fb")
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut cli = sender.ready().await.unwrap();
        let req = http::Request::builder()
            .method(http::Method::GET)
            .uri("https://localhost/")
            .body(())
            .unwrap();
        let (rf, _) = cli.send_request(req, true).unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(10), rf)
            .await
            .expect("H2 fallback response timed out")
            .unwrap();
        assert_eq!(resp.status(), 200);
        let mut body = resp.into_body();
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(Ok(ch)) = body.data().await {
                got.extend_from_slice(&ch);
            }
        })
        .await
        .expect("H2 fallback body timed out");
        assert_eq!(got, b"CUSTOM-FALLBACK-OK", "H2 fallback mismatch");

        // 3c. HTTP/3 (QUIC)
        let tls_cfg = fletch::transport::tls::build_rustls_client_config(&TlsOptions {
            sni: "localhost".into(),
            alpn: vec!["h3".into()],
            skip_cert_verify: true,
        });
        let qcfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg).unwrap(),
        ));
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(qcfg);
        let conn = ep
            .connect(SocketAddr::from(([127, 0, 0, 1], p_fb)), "localhost")
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let h3_req = encode_h3_headers_frame(
            &[0, 0],
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "localhost"),
                (":path", "/"),
            ],
        );
        send.write_all(&h3_req).await.unwrap();
        send.finish().unwrap();
        let raw_h3 = tokio::time::timeout(Duration::from_secs(10), recv.read_to_end(65_536))
            .await
            .expect("H3 fallback read timed out")
            .unwrap();
        assert!(
            String::from_utf8_lossy(&raw_h3).contains("CUSTOM-FALLBACK-OK"),
            "H3 fallback mismatch: {:?}",
            String::from_utf8_lossy(&raw_h3)
        );
        conn.close(0u32.into(), b"done");
    }

    // 4. Split multi-Cookie header authentication over HTTP/1.1 and HTTP/2 + oversized Bearer rejection
    {
        // 4a. HTTP/1.1 split Cookie headers
        let tcp = TcpStream::connect(("127.0.0.1", p_fb)).await.unwrap();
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
        let mut ekm = [0u8; 32];
        tls.get_ref()
            .1
            .export_keying_material(&mut ekm, EKM_LABEL, Some(EKM_CTX))
            .unwrap();
        let tok = encode_auth_token(&mk, &ekm, false);
        let req = format!(
            "GET /api HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nCookie: theme=dark\r\nCookie: __Host-s={tok}\r\n\r\n"
        );
        tls.write_all(req.as_bytes()).await.unwrap();
        let mut body = bytes::BytesMut::new();
        body.extend_from_slice(&[0]);
        TargetAddr::Ip(tcp_echo).write_socks5(&mut body).unwrap();
        body.extend_from_slice(b"h1-split-cookie");
        let mut frame = bytes::BytesMut::new();
        encode_plain_frame(&mut frame, 0, FRAME_OPEN_TCP, 1, &body);
        tls.write_all(&frame).await.unwrap();
        tls.flush().await.unwrap();
        let mut resp = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(3), tls.read(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 101"),
            "split H1 Cookie auth failed: {}",
            String::from_utf8_lossy(&resp[..n])
        );

        // 4b. HTTP/2 split Cookie headers
        let tcp = TcpStream::connect(("127.0.0.1", p_fb)).await.unwrap();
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
        let tok = encode_auth_token(&mk, &ekm, false);
        let (sender, conn) = h2_client_handshake(tls, Duration::from_secs(5), "h2 cookie")
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut cli = sender.ready().await.unwrap();
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://localhost/api")
            .header("cookie", "theme=dark")
            .header("cookie", format!("__Host-s={tok}"))
            .body(())
            .unwrap();
        let (rf, mut send) = cli.send_request(req, false).unwrap();
        send.send_data(frame.freeze(), true).unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(10), rf)
            .await
            .expect("split H2 Cookie response timed out")
            .unwrap();
        assert_eq!(resp.status(), 200, "split H2 Cookie auth failed");
    }

    // 5. Inner TLS 1.3 echo server for CDN splice-safety & large multi-record (>48 KiB) Direct-Splice tests
    let inner_tls_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let inner_tls_addr = inner_tls_ln.local_addr().unwrap();
    let inner_srv_cfg = build_rustls_server_config(&ServerTlsOptions {
        cert: None,
        key: None,
        self_signed: true,
        sni_hint: Some("inner.halo.test".into()),
        alpn: vec!["http/1.1".into()],
        workdir: h._sdir.path().to_path_buf(),
        reload_interval_secs: 60,
    })
    .unwrap();
    let inner_acc = TlsAcceptor::from(inner_srv_cfg);
    let ic = bg_cancel.clone();
    tokio::spawn(async move {
        loop {
            let res = tokio::select! {
                _ = ic.cancelled() => break,
                r = inner_tls_ln.accept() => r,
            };
            let Ok((s, _)) = res else { break };
            let _ = socket2::SockRef::from(&s).set_send_buffer_size(16 * 1024);
            let acc = inner_acc.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acc.accept(s).await {
                    let mut buf = vec![0u8; 64 * 1024];
                    while let Ok(n) = tls.read(&mut buf).await {
                        if n == 0
                            || tls.write_all(&buf[..n]).await.is_err()
                            || tls.flush().await.is_err()
                        {
                            break;
                        }
                    }
                    let _ = tls.shutdown().await;
                }
            });
        }
    });

    async fn tls_echo_roundtrip<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        tls: &mut S,
        payload: &[u8],
        label: &str,
    ) {
        let (mut r, mut w) = tokio::io::split(tls);
        let write_fut = async {
            w.write_all(payload).await?;
            w.flush().await
        };
        let mut got = vec![0u8; payload.len()];
        let read_fut = async { r.read_exact(&mut got).await };
        let (wres, rres) = tokio::time::timeout(Duration::from_secs(15), async {
            tokio::join!(write_fut, read_fut)
        })
        .await
        .unwrap_or_else(|_| panic!("{label} timed out"));
        wres.unwrap_or_else(|e| panic!("{label} write failed: {e}"));
        rres.unwrap_or_else(|e| panic!("{label} read failed: {e}"));
        assert_eq!(got, payload, "{label} payload mismatch");
    }

    // 5a. Large multi-record (48 KiB + 256 KiB) inner TLS 1.3 over halo-splice
    {
        let ob_splice = h.outbound(&format!(
            r#"
name: sec-splice
type: halo
server: 127.0.0.1
port: {p_fb}
network: tcp
flow: halo-splice
password: "{halo_pw}"
sni: localhost
skip-cert-verify: true
"#
        ));
        let meta =
            Metadata::from_target(Network::Tcp, "Test", None, TargetAddr::Ip(inner_tls_addr));
        let mut tls = connect_tls(
            ob_splice.dial_tcp(&meta).await.unwrap().stream,
            &TlsOptions {
                sni: "inner.halo.test".into(),
                alpn: vec!["http/1.1".into()],
                skip_cert_verify: true,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let big1: Vec<u8> = (0..(48 * 1024))
            .map(|i| ((i * 37 + 5) & 0xff) as u8)
            .collect();
        tls_echo_roundtrip(&mut tls, &big1, "halo-splice 48KiB echo").await;

        let big2: Vec<u8> = (0..(256 * 1024))
            .map(|i| ((i * 19 + 11) & 0xff) as u8)
            .collect();
        tls_echo_roundtrip(&mut tls, &big2, "halo-splice 256KiB echo").await;
        let _ = tls.shutdown().await;
    }

    // 5b. CDN mode over TCP + RelayChain (socks5 -> halo-cdn) carrying inner TLS 1.3 must NOT splice outer TLS
    {
        let ob_cdn_tcp = h.outbound(&format!(
            r#"
name: sec-cdn-tcp
type: halo
server: 127.0.0.1
port: {p_cdn}
network: tcp
flow: halo-cdn
password: "{halo_pw}"
sni: localhost
skip-cert-verify: true
"#
        ));
        let meta =
            Metadata::from_target(Network::Tcp, "Test", None, TargetAddr::Ip(inner_tls_addr));
        let mut tls = connect_tls(
            ob_cdn_tcp.dial_tcp(&meta).await.unwrap().stream,
            &TlsOptions {
                sni: "inner.halo.test".into(),
                alpn: vec!["http/1.1".into()],
                skip_cert_verify: true,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let payload: Vec<u8> = (0..(64 * 1024))
            .map(|i| ((i * 23 + 1) & 0xff) as u8)
            .collect();
        tls_echo_roundtrip(&mut tls, &payload, "halo-cdn 64KiB echo").await;
        let _ = tls.shutdown().await;

        let relay_cfg = parse_and_validate_yaml(&format!(
            r#"
log-level: silent
proxies:
  - name: hop-s5
    type: socks5
    server: 127.0.0.1
    port: {p_socks}
  - name: hop-halo-cdn
    type: halo
    server: 127.0.0.1
    port: {p_cdn}
    flow: halo-cdn
    password: "{halo_pw}"
    sni: localhost
    skip-cert-verify: true
proxy-groups:
  - name: CdnChain
    type: relay
    proxies:
      - hop-s5
      - hop-halo-cdn
"#
        ))
        .unwrap();
        let relay_tun = Tunnel::from_config(relay_cfg, h._cdir.path()).unwrap();
        let chain_ob = relay_tun.get_proxy("CdnChain").unwrap();
        let mut tls = connect_tls(
            chain_ob.dial_tcp(&meta).await.unwrap().stream,
            &TlsOptions {
                sni: "inner.halo.test".into(),
                alpn: vec!["http/1.1".into()],
                skip_cert_verify: true,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        tls_echo_roundtrip(&mut tls, &payload, "CdnChain 64KiB echo").await;
        let _ = tls.shutdown().await;
    }

    // 6. >128 distinct UDP destinations on a single PacketRelay (both HALO-QUIC and HALO-H2)
    {
        let mut udp_addrs = Vec::with_capacity(140);
        let mut _skipped_socks = Vec::new();
        while udp_addrs.len() < 140 {
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = sock.local_addr().unwrap();
            let probe = Metadata::from_target(Network::Udp, "Halo", None, TargetAddr::Ip(addr));
            if [p_fb, p_cdn, p_h2_only, p_socks].contains(&addr.port())
                || h.tun.is_self_loop_target(&probe)
            {
                _skipped_socks.push(sock);
                continue;
            }
            udp_addrs.push(addr);
            let uc = bg_cancel.clone();
            tokio::spawn(async move {
                let mut b = [0u8; 256];
                loop {
                    tokio::select! {
                        biased;
                        _ = uc.cancelled() => break,
                        r = sock.recv_from(&mut b) => match r {
                            Ok((n, src)) => { let _ = sock.send_to(&b[..n], src).await; }
                            Err(_) => break,
                        }
                    }
                }
            });
        }
        let ob_quic = h.outbound(&format!(
            r#"
name: sec-quic-udp140
type: halo
server: 127.0.0.1
port: {p_fb}
network: quic
password: "{halo_pw}"
sni: localhost
skip-cert-verify: true
"#
        ));
        let ob_h2 = h.outbound(&format!(
            r#"
name: sec-h2-udp140
type: halo
server: 127.0.0.1
port: {p_fb}
network: h2
password: "{halo_pw}"
sni: localhost
skip-cert-verify: true
"#
        ));
        for (label, ob) in [("QUIC", ob_quic), ("H2", ob_h2)] {
            let meta =
                Metadata::from_target(Network::Udp, "Udp140", None, TargetAddr::Ip(udp_addrs[0]));
            let relay = ob.dial_udp(&meta).await.expect(label).conn;
            let mut rbuf = [0u8; 256];
            for (idx, &addr) in udp_addrs.iter().enumerate() {
                let msg = format!("{label}-tgt-{idx}").into_bytes();
                let tgt = TargetAddr::Ip(addr);
                let deadline = std::time::Instant::now() + Duration::from_secs(3);
                let src = loop {
                    relay.send_to(&msg, &tgt).await.expect("send >128 targets");
                    let wait_until =
                        (std::time::Instant::now() + Duration::from_millis(300)).min(deadline);
                    let got = loop {
                        let rem = wait_until.saturating_duration_since(std::time::Instant::now());
                        if rem.is_zero() {
                            break None;
                        }
                        match tokio::time::timeout(rem, relay.recv_from(&mut rbuf)).await {
                            Ok(Ok((n, src))) => {
                                if &rbuf[..n] == msg.as_slice() {
                                    break Some(src);
                                }
                            }
                            Ok(Err(e)) => panic!("recv err >128 ({label} target {idx}): {e}"),
                            Err(_) => break None,
                        }
                    };
                    if let Some(src) = got {
                        break src;
                    }
                    assert!(
                        std::time::Instant::now() < deadline,
                        "recv timeout >128 ({label} target {idx})"
                    );
                };
                assert_eq!(src, tgt, "{label} target {idx} src mismatch");
            }
        }
    }

    // 7. Fast Auto Happy Eyeballs failover (< 1.2s against H2-only listener, down from 3.01s)
    {
        let ob_auto = h.outbound(&format!(
            r#"
name: sec-auto-fast
type: halo
server: 127.0.0.1
port: {p_h2_only}
password: "{halo_pw}"
sni: localhost
skip-cert-verify: true
"#
        ));
        let t0 = std::time::Instant::now();
        assert_tcp_echo(&ob_auto, tcp_echo, b"fast-failover-tcp").await;
        assert_udp_echo(&ob_auto, udp_echo, b"fast-failover-udp").await;
        let dt = t0.elapsed();
        assert!(
            dt < Duration::from_millis(1200),
            "Auto failover took {:?}, expected < 1200ms",
            dt
        );
    }

    bg_cancel.cancel();
    h_socks.shutdown().await;
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn halo_tun_smoltcp_multi_segment_all_carriers() {
    use common::MockTunDevice;
    use fletch::inbound::tun::stack::{build_udp_ip_packet, parse_ip_packet, run_tun_stack};
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query},
        rr::{Name, RData, RecordType},
    };
    use smoltcp::{
        iface::{Config as SmolConfig, Interface, SocketSet},
        socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState},
        time::Instant as SmolInstant,
        wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address},
    };
    use std::{
        net::{IpAddr, Ipv4Addr},
        str::FromStr,
        time::Instant,
    };
    use tokio::sync::mpsc;

    init_crypto_provider();

    let tcp_echo = start_tcp_echo_server().await;
    let udp_echo = start_udp_echo_server().await;
    let halo_pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();

    // Mock UDP DNS server resolving any A query to 127.0.0.1 for TUN Fake-IP round-trips.
    let dns_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mock_dns_port = dns_sock.local_addr().unwrap().port();
    let bg_cancel = CancellationToken::new();
    {
        let dc = bg_cancel.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let (n, peer) = tokio::select! {
                    biased;
                    _ = dc.cancelled() => break,
                    r = dns_sock.recv_from(&mut buf) => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                if let Ok(req) = Message::from_vec(&buf[..n]) {
                    let mut resp = Message::new();
                    resp.set_id(req.id());
                    resp.set_message_type(MessageType::Response);
                    resp.set_op_code(OpCode::Query);
                    resp.set_recursion_desired(req.recursion_desired());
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
                        let _ = dns_sock.send_to(&wire, peer).await;
                    }
                }
            }
        });
    }

    // Start real 0.19.0+ HALO listener on p_halo
    let p_halo = free_port();
    let h_halo = ServerTestHarness::start(&format!(
        r#"
hosts:
  tun-halo.example: 127.0.0.1
listeners:
  - name: halo-tun
    type: halo
    listen: 127.0.0.1
    port: {p_halo}
    password: "{halo_pw}"
    self-signed: true
"#
    ))
    .await;

    // Helper: run a real smoltcp TUN stack (Fake-IP + Sniffer + multi-segment TCP + UDP NAT)
    async fn run_tun_multi_segment(
        label: &str,
        proxy_yaml: &str,
        tcp_echo: SocketAddr,
        udp_echo: SocketAddr,
        mock_dns_port: u16,
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let yaml = format!(
            r#"
mixed-port: 0
mode: rule
log-level: silent
sniffer:
  enable: true
  parse-pure-ip: true
  sniff:
    TLS:
      ports: [443, {tcp_port}]
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - 127.0.0.1:{mock_dns_port}
tun:
  enable: true
  device: Dart TUN
  mtu: 1500
  dns-hijack:
    - any:53
proxies:
{proxy_yaml}
rules:
  - MATCH,HaloTunNode
"#,
            tcp_port = tcp_echo.port()
        );
        let cfg = parse_and_validate_yaml(&yaml).unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let sd = CancellationToken::new();
        let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(256);
        let (from_stack_tx, mut from_stack_rx) = mpsc::channel::<Vec<u8>>(256);
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel.clone(),
            to_stack_rx,
            from_stack_tx,
            sd.clone(),
        ));

        // 2a. Allocate Fake-IP via TUN DNS hijack
        let mut dns_req = Message::new();
        dns_req.set_id(0x4321);
        dns_req.set_message_type(MessageType::Query);
        dns_req.set_op_code(OpCode::Query);
        dns_req.set_recursion_desired(true);
        dns_req.add_query(Query::query(
            Name::from_str("tun-halo.example.").unwrap(),
            RecordType::A,
        ));
        let client_ip = Ipv4Addr::new(198, 18, 0, 1);
        let dns_pkt = build_udp_ip_packet(
            SocketAddr::new(IpAddr::V4(client_ip), 51000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
            &dns_req.to_vec().unwrap(),
        )
        .unwrap();
        to_stack_tx.send(dns_pkt).await.unwrap();
        let dns_reply = tokio::time::timeout(Duration::from_secs(3), from_stack_rx.recv())
            .await
            .expect("DNS hijack timeout")
            .unwrap();
        let parsed = parse_ip_packet(&dns_reply).unwrap();
        let dns_resp = Message::from_vec(&parsed.payload[8..]).unwrap();
        let fake_ip = dns_resp
            .answers()
            .iter()
            .find_map(|r| match r.data() {
                Some(RData::A(a)) => Some(a.0),
                _ => None,
            })
            .expect("Fake-IP answer");

        // 2b. Drive 8 separate uncoalesced TCP segments through smoltcp TUN (surpassing MAX_MORPH_FRAMES=4)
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
        let sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 32768]),
            TcpSocketBuffer::new(vec![0u8; 32768]),
        );
        let handle = cli_sockets.add(sock);
        cli_sockets
            .get_mut::<TcpSocket>(handle)
            .connect(
                cli_iface.context(),
                IpEndpoint::new(IpAddress::Ipv4(fake_ip), tcp_echo.port()),
                54400,
            )
            .unwrap();

        let segments: Vec<Vec<u8>> = (0..8u8)
            .map(|i| format!("tun-seg-{label}-{i}-payload-0123456789abcdef").into_bytes())
            .collect();
        let mut seg_idx = 0usize;
        let mut seg_sent = false;
        let mut seg_got = Vec::new();
        let dl = Instant::now() + Duration::from_secs(8);
        while Instant::now() < dl && seg_idx < segments.len() {
            let _ = cli_iface.poll(now_fn(), &mut cli_dev, &mut cli_sockets);
            {
                let s = cli_sockets.get_mut::<TcpSocket>(handle);
                assert!(
                    s.state() != TcpState::Closed,
                    "{label}: TUN TCP connection was reset (RST) at segment {seg_idx}!"
                );
                if !seg_sent && s.can_send() {
                    s.send_slice(&segments[seg_idx]).unwrap();
                    seg_sent = true;
                }
                if s.can_recv() {
                    let _ = s.recv(|d| {
                        seg_got.extend_from_slice(d);
                        (d.len(), ())
                    });
                }
                if seg_sent && seg_got.len() >= segments[seg_idx].len() {
                    assert_eq!(
                        seg_got, segments[seg_idx],
                        "{label}: segment {seg_idx} echo mismatch"
                    );
                    seg_got.clear();
                    seg_sent = false;
                    seg_idx += 1;
                }
            }
            let _ = cli_iface.poll(now_fn(), &mut cli_dev, &mut cli_sockets);
            while let Some(out_pkt) = cli_dev.tx.pop_front() {
                to_stack_tx.send(out_pkt).await.unwrap();
            }
            if let Ok(Some(in_pkt)) =
                tokio::time::timeout(Duration::from_millis(15), from_stack_rx.recv()).await
            {
                cli_dev.rx.push_back(in_pkt);
                while let Ok(more) = from_stack_rx.try_recv() {
                    cli_dev.rx.push_back(more);
                }
            }
        }
        assert_eq!(
            seg_idx,
            segments.len(),
            "{label}: only completed {seg_idx}/{} TUN TCP segments",
            segments.len()
        );

        // 2c. Send 5 sequential UDP packets (including >1200B packet) through TUN UDP NAT
        let udp_payloads: Vec<Vec<u8>> = vec![
            format!("tun-udp-{label}-0").into_bytes(),
            format!("tun-udp-{label}-1").into_bytes(),
            format!("tun-udp-{label}-2").into_bytes(),
            format!("tun-udp-{label}-3").into_bytes(),
            vec![0x5au8; 1350],
        ];
        for (idx, body) in udp_payloads.iter().enumerate() {
            let pkt = build_udp_ip_packet(
                SocketAddr::new(IpAddr::V4(client_ip), 55600),
                udp_echo,
                body,
            )
            .unwrap();
            to_stack_tx.send(pkt.clone()).await.unwrap();
            let udl = Instant::now() + Duration::from_secs(4);
            let mut matched = false;
            while Instant::now() < udl {
                match tokio::time::timeout(Duration::from_millis(200), from_stack_rx.recv()).await {
                    Ok(Some(raw)) => {
                        if let Some(p) = parse_ip_packet(&raw) {
                            if p.proto == 17
                                && p.payload.len() >= 8
                                && &p.payload[8..] == body.as_slice()
                            {
                                matched = true;
                                break;
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {
                        let _ = to_stack_tx.send(pkt.clone()).await;
                    }
                }
            }
            assert!(
                matched,
                "{label}: TUN UDP packet #{idx} failed or corrupted"
            );
        }

        sd.cancel();
    }

    // Exercise 0.19.0+ client -> server across all 5 carrier / UDP modes in TUN mode
    for (label, net, udp_mode) in [
        ("halo-quic", "quic", "auto"),
        ("halo-h2", "h2", "auto"),
        ("halo-tcp", "tcp", "auto"),
        ("halo-auto", "auto", "auto"),
        ("halo-hybrid", "auto", "stream"),
    ] {
        let proxy_yaml = format!(
            r#"  - name: HaloTunNode
    type: halo
    server: 127.0.0.1
    port: {p_halo}
    network: {net}
    udp-relay-mode: {udp_mode}
    password: "{halo_pw}"
    sni: localhost
    skip-cert-verify: true"#
        );
        run_tun_multi_segment(label, &proxy_yaml, tcp_echo, udp_echo, mock_dns_port).await;
    }

    bg_cancel.cancel();
    h_halo.shutdown().await;
}
