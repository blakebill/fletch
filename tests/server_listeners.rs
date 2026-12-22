mod common;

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
        use fletch::proxy::outbound::anytls::{read_uot_addr, write_uot_addr};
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
                    let mut cur = std::io::Cursor::new(&body[..]);
                    let from = read_uot_addr(&mut cur).await.unwrap();
                    let plen = cur.read_u16().await.unwrap() as usize;
                    let mut data = vec![0u8; plen];
                    cur.read_exact(&mut data).await.unwrap();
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
        let mut tls = rustls::ClientConfig::builder()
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
        for _ in 0..140 {
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = sock.local_addr().unwrap();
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
                relay.send_to(&msg, &tgt).await.expect("send >128 targets");
                let (n, src) =
                    tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut rbuf))
                        .await
                        .expect("recv timeout >128")
                        .expect("recv err >128");
                assert_eq!(
                    &rbuf[..n],
                    &msg[..],
                    "{label} target {idx} payload mismatch"
                );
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

#[tokio::test]
async fn halo_m1_to_m7_state_auth_qos_smart_api_and_1000x_reload() {
    use bytes::BytesMut;
    use common::xorshift64;
    use fletch::feedback::{classify_error, DialFeedbackStore};
    use fletch::hub::start_controller;
    use fletch::proxy::group::{smart::SmartGroup, smart_engine::SmartNetwork, MemberSource};
    use fletch::proxy::{DialedTcp, DialedUdp};
    use fletch::transport::halo::{
        decode_halo_quic_dgram, decode_halo_stream_udp, derive_master_key, encode_auth_token_at,
        encode_halo_quic_dgrams, encode_halo_stream_udp, encode_padded_frame, encode_plain_frame,
        peek_frame_header, read_initial_frame, unpad_payload, HaloOuter, HaloProfile,
        HaloServerAuth, HaloStream, HaloTelemetry, RespStripMode, AUTH_MODE_CDN, AUTH_MODE_EKM,
        CARRIER_H2, CARRIER_QUIC, FLAG_PADDED, FRAME_DATA, FRAME_FIN, FRAME_HDR_LEN,
        FRAME_OPEN_TCP, FRAME_SWITCH_DIRECT, FRAME_SWITCH_PASSTHROUGH, MAX_AUTH_SKEW_SECS,
        REPLAY_BUCKET_SECS, REPLAY_SHARDS, REPLAY_SHARD_CAP,
    };
    use parking_lot::RwLock;
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::Ordering;

    init_crypto_provider();
    let tcp_echo = start_tcp_echo_server().await;
    let udp_echo = start_udp_echo_server().await;

    // ==================== Part A: Deterministic RFC-Style Test Vectors ====================
    let vec_secret = "halo-v1-rfc-test-vector-secret-2026";
    let vec_mk = derive_master_key(vec_secret);
    let vec_prof = HaloProfile::from_master_key(&vec_mk);
    let mut vec_ekm = [0u8; 32];
    for (i, b) in vec_ekm.iter_mut().enumerate() {
        *b = 0x10u8 + i as u8;
    }
    let vec_ts = 1_760_000_000u64;
    let vec_nonce_ekm = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let vec_nonce_cdn = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let tok_ekm = encode_auth_token_at(&vec_mk, &vec_ekm, false, vec_ts, vec_nonce_ekm);
    let tok_cdn = encode_auth_token_at(&vec_mk, &vec_ekm, true, vec_ts, vec_nonce_cdn);
    assert_eq!(tok_ekm.len(), 66);
    assert_eq!(tok_cdn.len(), 66);

    let vec_auth = HaloServerAuth::new(vec![("rfc-user".into(), vec_secret.into())], true).unwrap();
    let (u1, p1, m1) = vec_auth
        .verify_at(&tok_ekm, &vec_ekm, vec_ts)
        .expect("EKM vector must verify");
    assert_eq!(u1, "rfc-user");
    assert_eq!(m1, AUTH_MODE_EKM);
    assert_eq!(p1.default_path, vec_prof.default_path);
    assert_eq!(p1.buckets, vec_prof.buckets);
    let (u2, _, m2) = vec_auth
        .verify_at(&tok_cdn, &[0xffu8; 32], vec_ts)
        .expect("CDN vector must verify regardless of conn EKM");
    assert_eq!(u2, "rfc-user");
    assert_eq!(m2, AUTH_MODE_CDN);
    assert!(
        vec_auth.verify_at(&tok_ekm, &vec_ekm, vec_ts).is_none(),
        "immediate EKM replay must be rejected"
    );

    let mut frame_vec = BytesMut::new();
    encode_padded_frame(&mut frame_vec, 0, FRAME_DATA, 7, b"hello-halo", 6);
    let (fv_fl, fv_ty, fv_sid, fv_tot) = peek_frame_header(&frame_vec).unwrap().unwrap();
    assert_eq!(
        (fv_fl, fv_ty, fv_sid, fv_tot),
        (FLAG_PADDED, FRAME_DATA, 7, 26)
    );
    assert_eq!(
        unpad_payload(fv_fl, &frame_vec[FRAME_HDR_LEN..fv_tot]).unwrap(),
        b"hello-halo"
    );

    let udp_tgt = TargetAddr::Ip(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        5353,
    ));
    let qd_full = encode_halo_quic_dgrams(b"halo-udp-vec", 42, 100, Some(&udp_tgt), 1200).unwrap();
    assert_eq!(qd_full.len(), 1);
    let (qa, qp, qfid, qfc, qaddr, qpl) = decode_halo_quic_dgram(&qd_full[0]).unwrap();
    assert_eq!((qa, qp, qfid, qfc), (42, 100, 0, 1));
    assert_eq!(qaddr, Some(udp_tgt.clone()));
    assert_eq!(qpl, b"halo-udp-vec");

    let qd_cmp = encode_halo_quic_dgrams(b"halo-udp-cmp", 42, 101, None, 1200).unwrap();
    let (_, _, _, _, qaddr2, qpl2) = decode_halo_quic_dgram(&qd_cmp[0]).unwrap();
    assert_eq!(qaddr2, None);
    assert_eq!(qpl2, b"halo-udp-cmp");

    let qd_frag =
        encode_halo_quic_dgrams(&vec![0x5Au8; 300], 42, 102, Some(&udp_tgt), 256).unwrap();
    assert_eq!(qd_frag.len(), 2);
    assert_eq!(
        decode_halo_quic_dgram(&qd_frag[0]).unwrap().3 as usize,
        qd_frag.len()
    );

    let mut su_full = BytesMut::new();
    encode_halo_stream_udp(&mut su_full, 9, Some(&udp_tgt), b"stream-udp-1").unwrap();
    let (suf_fl, _, suf_sid, suf_tot) = peek_frame_header(&su_full).unwrap().unwrap();
    assert_eq!(suf_sid, 9);
    let (su_a, su_p) = decode_halo_stream_udp(suf_fl, &su_full[FRAME_HDR_LEN..suf_tot]).unwrap();
    assert_eq!(su_a, Some(udp_tgt.clone()));
    assert_eq!(su_p, b"stream-udp-1");

    let mut su_cmp = BytesMut::new();
    encode_halo_stream_udp(&mut su_cmp, 9, None, b"stream-udp-2").unwrap();
    let (suc_fl, _, _, suc_tot) = peek_frame_header(&su_cmp).unwrap().unwrap();
    let (suc_a, suc_p) = decode_halo_stream_udp(suc_fl, &su_cmp[FRAME_HDR_LEN..suc_tot]).unwrap();
    assert_eq!(suc_a, None);
    assert_eq!(suc_p, b"stream-udp-2");

    println!("=== HALO_V1_TEST_VECTORS ===");
    println!("master_key_hex={}", hex::encode(vec_mk));
    println!("profile_default_path={}", vec_prof.default_path);
    println!("profile_buckets={:?}", vec_prof.buckets);
    println!("profile_morph_budget={}", vec_prof.morph_budget);
    println!(
        "profile_rot_max_age_secs={}",
        vec_prof.rot_max_age.as_secs()
    );
    println!("profile_rot_max_bytes={}", vec_prof.rot_max_bytes);
    println!("token_ekm={tok_ekm}");
    println!("token_cdn={tok_cdn}");
    println!("frame_padded_hex={}", hex::encode(&frame_vec));
    println!("quic_dgram_full_hex={}", hex::encode(&qd_full[0]));
    println!("quic_dgram_compact_hex={}", hex::encode(&qd_cmp[0]));
    println!("stream_udp_full_hex={}", hex::encode(&su_full));
    println!("stream_udp_compact_hex={}", hex::encode(&su_cmp));

    // ==================== Part B: Seeded State-Machine Property Test ====================
    {
        let (cli_io, mut srv_io) = tokio::io::duplex(64);
        let cli = HaloStream::new_client(
            HaloOuter::Boxed(Box::new(cli_io)),
            1,
            vec_prof.clone(),
            BytesMut::new(),
            RespStripMode::None,
            0,
            TargetAddr::Ip(tcp_echo),
            false,
        );

        let mut prng = 0x4841_4c4f_2026_0171u64;
        let total = 64 * 1024usize;
        let mut c2s = vec![0u8; total];
        let mut s2c = vec![0u8; total];
        for b in &mut c2s {
            *b = (xorshift64(&mut prng) & 0xff) as u8;
        }
        for b in &mut s2c {
            *b = (xorshift64(&mut prng) & 0xff) as u8;
        }
        let c2s_exp = c2s.clone();
        let s2c_exp = s2c.clone();
        let prof_srv = vec_prof.clone();
        let srv_task = tokio::spawn(async move {
            let mut rx_buf = BytesMut::with_capacity(4096);
            let (_fl, ft, sid, body) = read_initial_frame(&mut srv_io, &mut rx_buf).await.unwrap();
            assert_eq!(ft, FRAME_OPEN_TCP);
            let (_, alen) = TargetAddr::parse_socks5_slice(&body[1..]).unwrap();
            let init_plain = body[1 + alen..].to_vec();
            let srv = HaloStream::new_server(
                HaloOuter::Boxed(Box::new(srv_io)),
                sid,
                prof_srv,
                rx_buf,
                init_plain,
                false,
            );
            let (mut sr, mut sw) = tokio::io::split(srv);
            let w_task = tokio::spawn(async move {
                let mut sp = 0x1111_2222_3333_4444u64;
                let mut off = 0usize;
                while off < s2c.len() {
                    let step = ((xorshift64(&mut sp) as usize) % 2048 + 1).min(s2c.len() - off);
                    sw.write_all(&s2c[off..off + step]).await.unwrap();
                    off += step;
                }
                sw.flush().await.unwrap();
                sw.shutdown().await.unwrap();
            });
            let mut got = Vec::with_capacity(total);
            sr.read_to_end(&mut got).await.unwrap();
            w_task.await.unwrap();
            assert_eq!(got, c2s_exp, "seeded client->server bytes mismatch");
        });

        let (mut cr, mut cw) = tokio::io::split(cli);
        let cw_task = tokio::spawn(async move {
            let mut cp = 0x5555_6666_7777_8888u64;
            let mut off = 0usize;
            while off < c2s.len() {
                let step = ((xorshift64(&mut cp) as usize) % 2048 + 1).min(c2s.len() - off);
                cw.write_all(&c2s[off..off + step]).await.unwrap();
                off += step;
            }
            cw.flush().await.unwrap();
            cw.shutdown().await.unwrap();
        });
        let mut got_s2c = Vec::with_capacity(total);
        cr.read_to_end(&mut got_s2c).await.unwrap();
        cw_task.await.unwrap();
        srv_task.await.unwrap();
        assert_eq!(got_s2c, s2c_exp, "seeded server->client bytes mismatch");
    }

    // Illegal control frame rejections (including unassigned 0x04 removed in 0.19.0)
    {
        let tel = HaloTelemetry::global();
        let bad_cases: [(&str, u8, u8, &[u8]); 4] = [
            ("non-empty FIN", 0, FRAME_FIN, b"x"),
            ("unassigned 0x04 frame", 0, 0x04, &[0, 0, 1, 0]),
            (
                "padded SWITCH_PASSTHROUGH",
                FLAG_PADDED,
                FRAME_SWITCH_PASSTHROUGH,
                b"",
            ),
            ("SWITCH_DIRECT on non-splice", 0, FRAME_SWITCH_DIRECT, b""),
        ];
        for (label, fl, ft, body) in bad_cases {
            let rej_before = tel.illegal_frame_rejects.load(Ordering::Relaxed);
            let (a, mut b) = tokio::io::duplex(1024);
            let mut hs = HaloStream::new_server(
                HaloOuter::Boxed(Box::new(a)),
                1,
                vec_prof.clone(),
                BytesMut::new(),
                Vec::new(),
                false,
            );
            let mut w = BytesMut::new();
            if (fl & FLAG_PADDED) != 0 {
                encode_padded_frame(&mut w, 0, ft, 1, body, 2);
            } else {
                encode_plain_frame(&mut w, fl, ft, 1, body);
            }
            b.write_all(&w).await.unwrap();
            let mut tmp = [0u8; 16];
            let err = hs
                .read(&mut tmp)
                .await
                .expect_err(&format!("{label} must fail"));
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{label}");
            assert!(
                tel.illegal_frame_rejects.load(Ordering::Relaxed) > rej_before,
                "{label} must bump illegal_frame_rejects"
            );
        }
    }

    // ==================== Part C: Rotation, Skew, Epoch & 8192 Shard Capacity ====================
    {
        let pw_old = "alice-old-secret-v1";
        let pw_new = "alice-new-secret-v2";
        let mk_old = derive_master_key(pw_old);
        let mk_new = derive_master_key(pw_new);
        let base_t = (2_000_000_000u64 / REPLAY_BUCKET_SECS) * REPLAY_BUCKET_SECS;

        let rot_both = HaloServerAuth::new(
            vec![
                ("alice".into(), pw_old.into()),
                ("alice".into(), pw_new.into()),
            ],
            true,
        )
        .unwrap();
        let t_old = encode_auth_token_at(&mk_old, &vec_ekm, false, base_t, [1; 8]);
        let t_new = encode_auth_token_at(&mk_new, &vec_ekm, false, base_t, [2; 8]);
        assert_eq!(
            rot_both.verify_at(&t_old, &vec_ekm, base_t).unwrap().0,
            "alice"
        );
        assert_eq!(
            rot_both.verify_at(&t_new, &vec_ekm, base_t).unwrap().0,
            "alice"
        );

        let rot_only_new =
            HaloServerAuth::new(vec![("alice".into(), pw_new.into())], true).unwrap();
        assert!(rot_only_new.verify_at(&t_old, &vec_ekm, base_t).is_none());
        let t_new2 = encode_auth_token_at(&mk_new, &vec_ekm, false, base_t, [3; 8]);
        assert_eq!(
            rot_only_new.verify_at(&t_new2, &vec_ekm, base_t).unwrap().0,
            "alice"
        );

        // Skew boundaries: +/-120s OK, +/-121s REJECT
        let t_sk1 = encode_auth_token_at(&mk_new, &vec_ekm, false, base_t, [4; 8]);
        assert!(rot_only_new
            .verify_at(&t_sk1, &vec_ekm, base_t + MAX_AUTH_SKEW_SECS)
            .is_some());
        let t_sk2 = encode_auth_token_at(&mk_new, &vec_ekm, false, base_t, [5; 8]);
        assert!(rot_only_new
            .verify_at(&t_sk2, &vec_ekm, base_t + MAX_AUTH_SKEW_SECS + 1)
            .is_none());
        let t_sk3 = encode_auth_token_at(&mk_new, &vec_ekm, false, base_t, [6; 8]);
        assert!(rot_only_new
            .verify_at(&t_sk3, &vec_ekm, base_t - MAX_AUTH_SKEW_SECS)
            .is_some());
        let t_sk4 = encode_auth_token_at(&mk_new, &vec_ekm, false, base_t, [7; 8]);
        assert!(rot_only_new
            .verify_at(&t_sk4, &vec_ekm, base_t - MAX_AUTH_SKEW_SECS - 1)
            .is_none());

        // Cross-connection EKM binding
        let mut other_ekm = vec_ekm;
        other_ekm[0] ^= 0xff;
        let t_bind = encode_auth_token_at(&mk_new, &vec_ekm, false, base_t, [8; 8]);
        assert!(rot_only_new
            .verify_at(&t_bind, &other_ekm, base_t)
            .is_none());

        // Single-shard 8,192 capacity boundary + +1 / +2 epoch rollover
        let cap_auth = HaloServerAuth::new(vec![("cap".into(), pw_new.into())], false).unwrap();
        let mut seq = 1u64;
        let mut filled = 0usize;
        let mut first_shard0_tok = String::new();
        while filled < REPLAY_SHARD_CAP {
            let nonce = seq.to_le_bytes();
            seq += 1;
            let tok = encode_auth_token_at(&mk_new, &vec_ekm, false, base_t, nonce);
            let raw = b64::URL_SAFE_NO_PAD.decode(&tok).unwrap();
            let tag = u128::from_ne_bytes(raw[17..33].try_into().unwrap());
            if ((tag as usize) & (REPLAY_SHARDS - 1)) != 0 {
                continue;
            }
            if filled == 0 {
                first_shard0_tok = tok.clone();
            }
            assert!(
                cap_auth.verify_at(&tok, &vec_ekm, base_t).is_some(),
                "shard0 fill #{filled} must succeed"
            );
            filled += 1;
        }
        assert_eq!(
            cap_auth.replay_occupancy(),
            (REPLAY_SHARD_CAP, REPLAY_SHARD_CAP)
        );

        // 8193rd entry in shard 0 must be rejected with auth_fail_cap
        let cap_before = HaloTelemetry::global()
            .auth_fail_cap
            .load(Ordering::Relaxed);
        let overflow_tok = loop {
            let nonce = seq.to_le_bytes();
            seq += 1;
            let tok = encode_auth_token_at(&mk_new, &vec_ekm, false, base_t, nonce);
            let raw = b64::URL_SAFE_NO_PAD.decode(&tok).unwrap();
            let tag = u128::from_ne_bytes(raw[17..33].try_into().unwrap());
            if ((tag as usize) & (REPLAY_SHARDS - 1)) == 0 {
                break tok;
            }
        };
        assert!(cap_auth
            .verify_at(&overflow_tok, &vec_ekm, base_t)
            .is_none());
        assert_eq!(
            HaloTelemetry::global()
                .auth_fail_cap
                .load(Ordering::Relaxed),
            cap_before + 1
        );

        // +1 epoch rollover: prev still catches old replays, new tokens accepted again
        let ep1_t = base_t + REPLAY_BUCKET_SECS;
        let first_dup_t = encode_auth_token_at(&mk_new, &vec_ekm, false, ep1_t, {
            let mut k = seq;
            loop {
                let n = k.to_le_bytes();
                k += 1;
                let t = encode_auth_token_at(&mk_new, &vec_ekm, false, ep1_t, n);
                let raw = b64::URL_SAFE_NO_PAD.decode(&t).unwrap();
                let tag = u128::from_ne_bytes(raw[17..33].try_into().unwrap());
                if ((tag as usize) & (REPLAY_SHARDS - 1)) == 0 {
                    break n;
                }
            }
        });
        assert!(
            cap_auth.verify_at(&first_dup_t, &vec_ekm, ep1_t).is_some(),
            "shard0 must recover on +1 epoch"
        );
        // Old token at base_t is now > 120s skewed, verify with base_t + 120s wouldn't roll epoch;
        // verify rollover cleared curr and moved 8192 entries into prev:
        assert_eq!(cap_auth.replay_occupancy(), (REPLAY_SHARD_CAP + 1, 1));
        assert!(!first_shard0_tok.is_empty());

        // +2 epoch jump clears both curr and prev
        let ep3_t = ep1_t + REPLAY_BUCKET_SECS * 2;
        let ep3_tok = loop {
            let nonce = seq.to_le_bytes();
            seq += 1;
            let tok = encode_auth_token_at(&mk_new, &vec_ekm, false, ep3_t, nonce);
            let raw = b64::URL_SAFE_NO_PAD.decode(&tok).unwrap();
            let tag = u128::from_ne_bytes(raw[17..33].try_into().unwrap());
            if ((tag as usize) & (REPLAY_SHARDS - 1)) == 0 {
                break tok;
            }
        };
        assert!(cap_auth.verify_at(&ep3_tok, &vec_ekm, ep3_t).is_some());
        assert_eq!(cap_auth.replay_occupancy(), (1, 1));
    }

    // ==================== Part D: Auto Policy, CC, QoS, UDP Mode & Smart Feedback ====================
    let secret_pw = "halo-roadmap-secret-DO-NOT-LEAK";
    let halo_port = free_port();
    let srv_yaml = format!(
        r#"mixed-port: 0
log-level: warning
listeners:
  - name: halo-m1m7
    type: halo
    listen: 127.0.0.1
    port: {halo_port}
    self-signed: true
    password: "{secret_pw}"
    congestion-controller: cubic
    allow-cdn: true
    sni: localhost
rules:
  - IP-CIDR,192.0.2.0/24,REJECT,no-resolve
"#
    );
    let h = ServerTestHarness::start(&srv_yaml).await;

    for (label, extra) in [
        (
            "quic-cubic-interactive",
            "network: quic\ncongestion-controller: cubic\ntraffic-class: interactive",
        ),
        (
            "quic-newreno-bulk-streamudp",
            "network: quic\ncongestion-controller: new_reno\ntraffic-class: bulk\nudp-relay-mode: stream",
        ),
        (
            "auto-dynamic-standard",
            "network: auto\nauto-policy: dynamic\ntraffic-class: standard\nauto-headstart-ms: 120\nauto-cooldown-ms: 10000",
        ),
        ("auto-fixed", "network: auto\nauto-policy: fixed"),
    ] {
        let yaml = format!(
            "name: {label}\ntype: halo\nserver: 127.0.0.1\nport: {halo_port}\npassword: \"{secret_pw}\"\nsni: localhost\nskip-cert-verify: true\n{extra}\n"
        );
        h.assert_tcp_udp(
            &yaml,
            tcp_echo,
            udp_echo,
            format!("tcp-{label}").as_bytes(),
            format!("udp-{label}").as_bytes(),
        )
        .await;
    }

    // Auth error fail-fast in dynamic Auto (1-RTT pipelined QUIC auth + zero H2 fallback)
    {
        let auth_before = HaloTelemetry::global().carriers[CARRIER_QUIC]
            .fail_auth
            .load(Ordering::Relaxed);
        let h2_dials_before = HaloTelemetry::global().carriers[CARRIER_H2]
            .dials
            .load(Ordering::Relaxed);
        let bad_ob = h.outbound(&format!(
            "name: halo-bad-auth\ntype: halo\nserver: 127.0.0.1\nport: {halo_port}\npassword: \"wrong-password-123\"\nnetwork: auto\nauto-policy: dynamic\nsni: localhost\nskip-cert-verify: true\n"
        ));
        let meta = Metadata::from_target(Network::Tcp, "Test", None, TargetAddr::Ip(tcp_echo));
        let first_res: std::io::Result<()> = match bad_ob.dial_tcp(&meta).await {
            Ok(mut d) => {
                let _ = d.stream.write_all(b"ping").await;
                let _ = d.stream.flush().await;
                let mut b = [0u8; 8];
                match tokio::time::timeout(Duration::from_secs(5), d.stream.read(&mut b)).await {
                    Ok(Ok(0)) => Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "closed on bad auth",
                    )),
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(e)) => Err(e),
                    Err(_) => Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "bad auth read timeout",
                    )),
                }
            }
            Err(e) => Err(std::io::Error::other(e)),
        };
        assert!(first_res.is_err(), "bad password cold stream must fail");
        assert!(
            HaloTelemetry::global().carriers[CARRIER_QUIC]
                .fail_auth
                .load(Ordering::Relaxed)
                > auth_before,
            "bad password must bump QUIC fail_auth"
        );
        assert_eq!(
            HaloTelemetry::global().carriers[CARRIER_H2]
                .dials
                .load(Ordering::Relaxed),
            h2_dials_before,
            "bad password must not fall back to H2"
        );
        assert!(
            bad_ob.dial_tcp(&meta).await.is_err(),
            "subsequent dial_tcp after QUIC auth rejection must fail fast"
        );
        fletch::dns::bump_egress_generation();
    }

    // Smart + Auto dual-layer feedback classification
    {
        assert_eq!(
            classify_error(&anyhow::anyhow!("HALO auth rejected: status '403'")),
            "auth"
        );
        assert_eq!(
            classify_error(&anyhow::anyhow!("target connection refused")),
            "target"
        );
        assert_eq!(
            classify_error(&anyhow::anyhow!("operation canceled")),
            "canceled"
        );

        struct FailStub {
            name: String,
            msg: String,
        }
        #[async_trait::async_trait]
        impl OutboundHandler for FailStub {
            fn name(&self) -> &str {
                &self.name
            }
            fn proto_type(&self) -> &str {
                "Stub"
            }
            fn support_udp(&self) -> bool {
                true
            }
            async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<DialedTcp> {
                anyhow::bail!("{}", self.msg)
            }
            async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<DialedUdp> {
                anyhow::bail!("{}", self.msg)
            }
        }

        let reg: Arc<RwLock<HashMap<String, Arc<dyn OutboundHandler>>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let cancel_node: Arc<dyn OutboundHandler> = Arc::new(FailStub {
            name: "CancelNode".into(),
            msg: "request canceled by caller".into(),
        });
        let target_node: Arc<dyn OutboundHandler> = Arc::new(FailStub {
            name: "TargetNode".into(),
            msg: "target unreachable".into(),
        });
        reg.write().insert("CancelNode".into(), cancel_node.clone());
        reg.write().insert("TargetNode".into(), target_node.clone());

        let mk_group = |member: &str, fb: Arc<dyn OutboundHandler>| {
            let src = MemberSource::new(
                vec![member.into()],
                vec![],
                false,
                false,
                vec![member.into()],
                None,
                None,
                None,
                reg.clone(),
                Arc::new(RwLock::new(None)),
            );
            SmartGroup::new(
                format!("Smart-{member}"),
                "balanced".into(),
                String::new(),
                false,
                false,
                None,
                src,
                fb,
            )
        };
        let meta = Metadata::from_target(
            Network::Tcp,
            "Test",
            None,
            TargetAddr::Domain("example.com".into(), 443),
        );
        let g_can = mk_group("CancelNode", cancel_node);
        for _ in 0..4 {
            let _ = g_can.dial_tcp(&meta).await;
        }
        let s_can = g_can.engine().snapshot(SmartNetwork::Tcp);
        assert_eq!(
            s_can[0].consecutive_fails, 0,
            "canceled must not penalize Smart node"
        );
        assert!(s_can[0].alive, "canceled must keep Smart node alive");

        let g_tgt = mk_group("TargetNode", target_node);
        for _ in 0..3 {
            let _ = g_tgt.dial_tcp(&meta).await;
        }
        let s_tgt = g_tgt.engine().snapshot(SmartNetwork::Tcp);
        assert!(
            s_tgt[0].alive,
            "target SoftFail must not mark whole proxy node dead after 3 fails"
        );

        let net_node: Arc<dyn OutboundHandler> = Arc::new(FailStub {
            name: "NetNode".into(),
            msg: "connection reset by peer".into(),
        });
        reg.write().insert("NetNode".into(), net_node.clone());
        let g_net = mk_group("NetNode", net_node);
        for _ in 0..3 {
            let _ = g_net.dial_tcp(&meta).await;
        }
        let s_net = g_net.engine().snapshot(SmartNetwork::Tcp);
        assert!(
            !s_net[0].alive,
            "3 hard network failures must mark Smart node dead"
        );

        let snap = DialFeedbackStore::global().snapshot_since(0, true);
        assert!(snap.events.iter().any(|e| e.error_class == "canceled"));
        assert!(snap.events.iter().any(|e| e.error_class == "target"));
    }

    // ==================== Part E: /halo/* Controller API Auth, no-store & Redaction ====================
    {
        let ctrl_sd = CancellationToken::new();
        let ctrl_secret = "ctrl-halo-secret-99";
        let ctrl_addr = start_controller(
            "127.0.0.1:0",
            ctrl_secret.into(),
            None,
            h.tun.clone(),
            None,
            ctrl_sd.clone(),
        )
        .await
        .unwrap();

        async fn http_get(
            addr: SocketAddr,
            path: &str,
            auth: Option<&str>,
        ) -> (u16, String, String) {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let mut req =
                format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
            if let Some(a) = auth {
                req.push_str(&format!("Authorization: Bearer {a}\r\n"));
            }
            req.push_str("\r\n");
            s.write_all(req.as_bytes()).await.unwrap();
            let mut raw = Vec::new();
            s.read_to_end(&mut raw).await.unwrap();
            let text = String::from_utf8_lossy(&raw).into_owned();
            let (hdrs, body) = text.split_once("\r\n\r\n").unwrap();
            let status: u16 = hdrs
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            (status, hdrs.to_ascii_lowercase(), body.to_string())
        }

        let (st_unauth, _, _) = http_get(ctrl_addr, "/halo/stats", None).await;
        assert_eq!(st_unauth, 401, "/halo/stats without secret must return 401");

        let (st_info, _, body_info) = http_get(ctrl_addr, "/fletch/info", Some(ctrl_secret)).await;
        assert_eq!(st_info, 200);
        let j_info: serde_json::Value = serde_json::from_str(&body_info).unwrap();
        assert!(j_info["configGeneration"].as_u64().unwrap_or(0) >= 1);

        for ep in [
            "/halo/stats",
            "/halo/carriers",
            "/halo/pools",
            "/halo/sessions",
            "/halo/performance",
            "/halo/health",
        ] {
            let (st, hdrs, body) = http_get(ctrl_addr, ep, Some(ctrl_secret)).await;
            assert_eq!(st, 200, "{ep} must return 200");
            assert!(
                hdrs.contains("cache-control: no-store"),
                "{ep} must set Cache-Control: no-store"
            );
            let v: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
            assert!(v.is_object(), "{ep} must return JSON object");
            assert!(!body.contains(secret_pw), "{ep} leaked HALO password!");
            assert!(
                !body.contains("127.0.0.1"),
                "{ep} leaked server IP address!"
            );
        }

        let (_, _, st_body) = http_get(ctrl_addr, "/halo/stats", Some(ctrl_secret)).await;
        let st_json: serde_json::Value = serde_json::from_str(&st_body).unwrap();
        assert_eq!(st_json["protocol"], "halo-v1");
        assert!(st_json["auth"]["okEkm"].as_u64().unwrap() > 0);

        let (_, _, car_body) = http_get(ctrl_addr, "/halo/carriers", Some(ctrl_secret)).await;
        let car_json: serde_json::Value = serde_json::from_str(&car_body).unwrap();
        assert!(car_json["totalDials"].as_u64().unwrap() > 0);

        ctrl_sd.cancel();
    }

    // ==================== Part F: 1,000x Hot-Reload + Failed Rebind Rollback ====================
    {
        let (mut app_side, tun_side) = tokio::io::duplex(4096);
        let tun_active_stream = h.tun.clone();
        let active_relay = tokio::spawn(async move {
            let meta =
                Metadata::from_target(Network::Tcp, "ReloadTest", None, TargetAddr::Ip(tcp_echo));
            let _ = tun_active_stream
                .handle_tcp_stream(Box::new(tun_side), meta)
                .await;
        });

        // Verify live stream works before reloads
        app_side.write_all(b"pre-reload").await.unwrap();
        let mut rbuf = [0u8; 10];
        app_side.read_exact(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf, b"pre-reload");

        let cfg_a = parse_and_validate_yaml(&srv_yaml).unwrap();
        let cfg_b =
            parse_and_validate_yaml(&srv_yaml.replace("log-level: warning", "log-level: error"))
                .unwrap();
        let gen_start = h.tun.config_generation();
        for i in 0..1000usize {
            let c = if i % 2 == 0 {
                cfg_a.clone()
            } else {
                cfg_b.clone()
            };
            h.tun
                .reload_config(c)
                .await
                .unwrap_or_else(|e| panic!("reload #{i} failed: {e:#}"));
            if i == 500 {
                app_side.write_all(b"mid-reload").await.unwrap();
                app_side.read_exact(&mut rbuf).await.unwrap();
                assert_eq!(&rbuf, b"mid-reload");
            }
        }
        assert_eq!(h.tun.config_generation(), gen_start + 1000);

        // Active stream must remain completely intact after 1,000 reloads
        app_side.write_all(b"end-reload").await.unwrap();
        app_side.read_exact(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf, b"end-reload");
        drop(app_side);
        let _ = tokio::time::timeout(Duration::from_secs(2), active_relay).await;

        // Failed listener rebind rollback: occupy a port, attempt reload, verify rollback
        let blocker = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let busy_port = blocker.local_addr().unwrap().port();
        let bad_yaml = format!(
            r#"mixed-port: 0
log-level: warning
listeners:
  - name: halo-conflict
    type: halo
    listen: 127.0.0.1
    port: {busy_port}
    self-signed: true
    password: "{secret_pw}"
    sni: localhost
"#
        );
        let bad_cfg = parse_and_validate_yaml(&bad_yaml).unwrap();
        let gen_before_fail = h.tun.config_generation();
        assert!(
            h.tun.reload_config(bad_cfg).await.is_err(),
            "occupied listener port must fail reload_config"
        );
        assert_eq!(
            h.tun.config_generation(),
            gen_before_fail,
            "failed reload must not advance config_generation"
        );
        drop(blocker);

        // Old Halo listener must still serve traffic cleanly after rollback!
        h.assert_tcp(
            &format!(
                "name: post-rollback\ntype: halo\nserver: 127.0.0.1\nport: {halo_port}\npassword: \"{secret_pw}\"\nnetwork: quic\nsni: localhost\nskip-cert-verify: true\n"
            ),
            tcp_echo,
            b"alive-after-rollback",
        )
        .await;
    }

    // ==================== Part G: Server No-DIRECT Logs & No-MATCH Rules ====================
    {
        use fletch::log_store::{LogHub, LogLevel};

        // 1. Server config with only SSRF REJECT rule (no MATCH,DIRECT) rejects 192.0.2.1:80
        //    and forwards unmatched targets directly without needing MATCH,DIRECT.
        let mut rej_meta = Metadata::from_target(
            Network::Tcp,
            "HALO",
            None,
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 80)),
        );
        rej_meta.inbound_name = "halo-m1m7".into();
        let (ob_rej, _, _) = h.tun.resolve_route(&mut rej_meta).await;
        assert_eq!(ob_rej.name(), "REJECT");

        // 2. Under INFO level, server listener traffic emits zero "using DIRECT" access logs,
        //    while client inbound (empty inbound_name) still emits its INFO route log.
        let hub = LogHub::global();
        let prev_lvl = hub.level();
        hub.set_level(LogLevel::Info);
        let mut rx = hub.subscribe();
        h.assert_tcp(
            &format!(
                "name: silent-srv-log\ntype: halo\nserver: 127.0.0.1\nport: {halo_port}\npassword: \"{secret_pw}\"\nnetwork: quic\nsni: localhost\nskip-cert-verify: true\n"
            ),
            tcp_echo,
            b"server-no-info-log",
        )
        .await;
        let mut srv_info_logs = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            srv_info_logs.push(ev.payload);
        }
        assert!(
            !srv_info_logs.iter().any(|p| p.contains("using DIRECT") || p.contains(&tcp_echo.to_string())),
            "server listener INFO must not log 'using DIRECT' or target access logs: {srv_info_logs:?}"
        );

        // Client inbound (inbound_name empty) must still emit INFO route log
        let (mut cli_end, tun_end) = tokio::io::duplex(1024);
        let tun_c = h.tun.clone();
        let cli_task = tokio::spawn(async move {
            let meta = Metadata::from_target(Network::Tcp, "Mixed", None, TargetAddr::Ip(tcp_echo));
            let _ = tun_c.handle_tcp_stream(Box::new(tun_end), meta).await;
        });
        cli_end.write_all(b"cli-log-ok").await.unwrap();
        let mut cb = [0u8; 10];
        cli_end.read_exact(&mut cb).await.unwrap();
        assert_eq!(&cb, b"cli-log-ok");
        drop(cli_end);
        let _ = tokio::time::timeout(Duration::from_secs(2), cli_task).await;

        let mut cli_info_logs = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            cli_info_logs.push(ev.payload);
        }
        assert!(
            cli_info_logs
                .iter()
                .any(|p| p.contains("Mixed") && p.contains("using DIRECT")),
            "client inbound INFO must keep normal route log: {cli_info_logs:?}"
        );

        // 3. Under DEBUG level, server listener logs concise trace without "using DIRECT"
        hub.set_level(LogLevel::Debug);
        h.assert_tcp(
            &format!(
                "name: debug-srv-log\ntype: halo\nserver: 127.0.0.1\nport: {halo_port}\npassword: \"{secret_pw}\"\nnetwork: quic\nsni: localhost\nskip-cert-verify: true\n"
            ),
            tcp_echo,
            b"server-debug-trace",
        )
        .await;
        let mut srv_dbg_logs = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            srv_dbg_logs.push(ev.payload);
        }
        assert!(
            srv_dbg_logs
                .iter()
                .any(|p| p.contains("[halo-m1m7]") && p.contains(&tcp_echo.to_string())),
            "server listener DEBUG must log concise trace: {srv_dbg_logs:?}"
        );
        assert!(
            !srv_dbg_logs.iter().any(|p| p.contains("using DIRECT")),
            "server listener DEBUG must not print 'using DIRECT': {srv_dbg_logs:?}"
        );
        hub.set_level(prev_lvl);

        // 4. Post-DNS private-egress SSRF / DNS-rebinding guard defaults & enforcement
        let pub_cfg = parse_and_validate_yaml(
            "listeners:\n  - name: p1\n    type: socks5\n    listen: \"*\"\n    port: 1080\n  - name: p2\n    type: socks5\n    listen: 127.0.0.1\n    port: 1081\n  - name: p3\n    type: socks5\n    listen: \"*\"\n    port: 1082\n    block-private-egress: false\n  - name: p4\n    type: socks5\n    listen: 127.0.0.1\n    port: 1083\n    block-private-egress: true\n",
        )
        .unwrap();
        assert!(pub_cfg.listeners[0].effective_block_private_egress());
        assert!(!pub_cfg.listeners[1].effective_block_private_egress());
        assert!(!pub_cfg.listeners[2].effective_block_private_egress());
        assert!(pub_cfg.listeners[3].effective_block_private_egress());

        let ssrf_yaml = format!(
            r#"mixed-port: 0
log-level: warning
hosts:
  rebind-loopback.test: 127.0.0.1
  rebind-imds.test: 169.254.169.254
listeners:
  - name: halo-ssrf
    type: halo
    listen: 127.0.0.1
    port: {halo_port}
    self-signed: true
    password: "{secret_pw}"
    block-private-egress: true
    sni: localhost
"#
        );
        h.tun
            .reload_config(parse_and_validate_yaml(&ssrf_yaml).unwrap())
            .await
            .unwrap();
        let ob_ssrf = h.outbound(&format!(
            "name: ssrf-cli\ntype: halo\nserver: 127.0.0.1\nport: {halo_port}\npassword: \"{secret_pw}\"\nnetwork: quic\nsni: localhost\nskip-cert-verify: true\n"
        ));
        for (dom, port) in [
            ("rebind-loopback.test", tcp_echo.port()),
            ("rebind-imds.test", 80),
        ] {
            let meta = Metadata::from_target(
                Network::Tcp,
                "Test",
                None,
                TargetAddr::Domain(dom.into(), port),
            );
            if let Ok(mut d) = ob_ssrf.dial_tcp(&meta).await {
                let _ = d.stream.write_all(b"probe").await;
                let _ = d.stream.flush().await;
                let mut buf = [0u8; 16];
                let res =
                    tokio::time::timeout(Duration::from_millis(800), d.stream.read(&mut buf)).await;
                assert!(
                    matches!(res, Ok(Ok(0)) | Ok(Err(_))),
                    "DNS-rebinding TCP to {dom}:{port} must be blocked post-DNS, got {res:?}"
                );
            }
        }
        // UDP DNS-rebinding to 127.0.0.1 must also be blocked post-DNS
        let udp_meta = Metadata::from_target(
            Network::Udp,
            "Test",
            None,
            TargetAddr::Domain("rebind-loopback.test".into(), udp_echo.port()),
        );
        let udp_conn = ob_ssrf.dial_udp(&udp_meta).await.unwrap().conn;
        let _ = udp_conn
            .send_to(
                b"rebind-udp",
                &TargetAddr::Domain("rebind-loopback.test".into(), udp_echo.port()),
            )
            .await;
        let mut ub = [0u8; 64];
        assert!(
            tokio::time::timeout(Duration::from_millis(300), udp_conn.recv_from(&mut ub))
                .await
                .is_err(),
            "DNS-rebinding UDP to 127.0.0.1 must not receive echo when block-private-egress is true"
        );
    }

    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_v0172_n5_vmess_udp_n7_halo_close_n9_hy2_udp_disabled_n11_server_udp() {
    use async_trait::async_trait;
    use fletch::proxy::{DialedTcp, DialedUdp, PacketRelay};
    use hickory_proto::{
        op::{Message, MessageType, OpCode},
        rr::{rdata::A, RData, Record, RecordType},
    };
    use std::net::Ipv4Addr;
    use std::time::Instant;
    use tokio::net::UdpSocket;

    init_crypto_provider();
    let tcp_echo = start_tcp_echo_server().await;
    let udp_echo = start_udp_echo_server().await;
    let bg_sd = CancellationToken::new();

    // ---- N5: VMess UDP 20,000B reply must NEVER split into 16,368 + 3,632; valid replies remain intact ----
    {
        struct InjectOversizeUdpRelay {
            rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
            tx: tokio::sync::mpsc::Sender<(Vec<u8>, TargetAddr)>,
        }
        #[async_trait]
        impl PacketRelay for InjectOversizeUdpRelay {
            async fn send_to(&self, data: &[u8], target: &TargetAddr) -> anyhow::Result<usize> {
                if data == b"BIG20K" {
                    let _ = self.tx.send((vec![0xAB; 20_000], target.clone())).await;
                } else if data == b"OK12K" {
                    let _ = self.tx.send((vec![0xCD; 12_000], target.clone())).await;
                }
                Ok(data.len())
            }
            async fn recv_from(&self, buf: &mut [u8]) -> anyhow::Result<(usize, TargetAddr)> {
                let (pkt, src) = self
                    .rx
                    .lock()
                    .await
                    .recv()
                    .await
                    .ok_or_else(|| anyhow::anyhow!("closed"))?;
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                Ok((n, src))
            }
        }
        struct InjectOversizeOutbound;
        #[async_trait]
        impl OutboundHandler for InjectOversizeOutbound {
            fn name(&self) -> &str {
                "INJECT20K"
            }
            fn proto_type(&self) -> &str {
                "Mock"
            }
            fn support_udp(&self) -> bool {
                true
            }
            async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<DialedTcp> {
                anyhow::bail!("no tcp")
            }
            async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<DialedUdp> {
                let (tx, rx) = tokio::sync::mpsc::channel(16);
                Ok(DialedUdp::simple(
                    Arc::new(InjectOversizeUdpRelay {
                        rx: tokio::sync::Mutex::new(rx),
                        tx,
                    }),
                    "INJECT20K",
                ))
            }
        }

        let p_vm = free_port();
        let uuid = "11111111-2222-3333-4444-555555555555";
        let yaml = format!(
            r#"mode: rule
rules:
  - MATCH,INJECT20K
listeners:
  - name: vm-n5
    type: vmess
    listen: 127.0.0.1
    port: {p_vm}
    uuid: "{uuid}"
    udp: true
"#
        );
        let h = ServerTestHarness::start(&yaml).await;
        h.tun
            .proxies
            .write()
            .insert("INJECT20K".into(), Arc::new(InjectOversizeOutbound));

        let ob = h.outbound(&format!(
            "name: vm-n5-cli\ntype: vmess\nserver: 127.0.0.1\nport: {p_vm}\nuuid: \"{uuid}\"\ncipher: aes-128-gcm\nudp: true\n"
        ));
        let target = TargetAddr::Ip(udp_echo);
        let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
        let relay = ob.dial_udp(&meta).await.unwrap().conn;

        // Client-side send_to > max_udp_payload must also reject atomically instead of splitting
        let oversize_tx = vec![0xEF; 20_000];
        assert!(
            relay.send_to(&oversize_tx, &target).await.is_err(),
            "N5: VMess client send_to 20,000B must reject rather than split"
        );

        // Trigger server-side 20,000B reply followed by valid 12,000B reply
        relay.send_to(b"BIG20K", &target).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        relay.send_to(b"OK12K", &target).await.unwrap();

        let mut buf = vec![0u8; 65535];
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut buf))
            .await
            .expect("N5: valid 12,000B reply must arrive after dropped 20,000B reply")
            .unwrap();
        assert_ne!(
            n, 16_368,
            "N5: 20,000B reply must NOT be split into 16,368B"
        );
        assert_ne!(n, 3_632, "N5: 20,000B reply must NOT be split into 3,632B");
        assert_eq!(
            n, 12_000,
            "N5: subsequent 12,000B datagram must stay intact"
        );
        assert!(buf[..n].iter().all(|&b| b == 0xCD));

        h.shutdown().await;
    }

    // ---- N7: Halo QUIC connection close wakes blocked HaloQuicUdpRelay::recv_from ----
    {
        let p_halo = free_port();
        let pw = generate_keygen_output(KeygenCommand::Halo)
            .trim()
            .to_string();
        let yaml = format!(
            r#"mode: direct
listeners:
  - name: halo-n7
    type: halo
    listen: 127.0.0.1
    port: {p_halo}
    password: "{pw}"
    network: quic
    self-signed: true
    servername: localhost
    udp: true
"#
        );
        let h = ServerTestHarness::start(&yaml).await;
        let ob = h.outbound(&format!(
            "name: halo-n7-cli\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{pw}\"\nnetwork: quic\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
        ));
        let target = TargetAddr::Ip(udp_echo);
        let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        relay.send_to(b"n7-warmup", &target).await.unwrap();
        let mut buf = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"n7-warmup");

        let recv_task = tokio::spawn(async move {
            let mut b = [0u8; 256];
            relay.recv_from(&mut b).await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let t_close = Instant::now();
        h.shutdown().await;
        let res = tokio::time::timeout(Duration::from_secs(2), recv_task)
            .await
            .expect("N7: Halo QUIC recv_from must wake promptly after QUIC close")
            .unwrap();
        assert!(
            res.is_err(),
            "N7: Halo QUIC recv_from must return Err on connection close, got {res:?}"
        );
        assert!(
            t_close.elapsed() < Duration::from_secs(1),
            "N7: wakeup took too long ({:?})",
            t_close.elapsed()
        );
    }

    // ---- N9: Hysteria2 server with udp: false causes client dial_udp to fail explicitly ----
    {
        let p_hy2 = free_port();
        let yaml = format!(
            r#"mode: direct
listeners:
  - name: hy2-no-udp
    type: hysteria2
    listen: 127.0.0.1
    port: {p_hy2}
    password: "hy2-n9-secret"
    self-signed: true
    servername: localhost
    udp: false
"#
        );
        let h = ServerTestHarness::start(&yaml).await;
        let ob = h.outbound(&format!(
            "name: hy2-n9-cli\ntype: hysteria2\nserver: 127.0.0.1\nport: {p_hy2}\npassword: \"hy2-n9-secret\"\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
        ));
        assert_tcp_echo(&ob, tcp_echo, b"hy2-tcp-ok").await;
        let udp_meta = Metadata::from_target(Network::Udp, "Test", None, TargetAddr::Ip(udp_echo));
        let err = match ob.dial_udp(&udp_meta).await {
            Ok(_) => {
                panic!("N9: Hysteria2 dial_udp must fail when server declares hysteria-udp: false")
            }
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("disabled UDP"),
            "N9: expected explicit disabled UDP error, got: {err:#}"
        );
        h.shutdown().await;
    }

    // ---- N11 (Server): slow target DNS on Halo & Shadowsocks must not block fast targets ----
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
                        if qn.starts_with("slow-srv") {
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

        let p_halo = free_port();
        let p_ss = free_port();
        let halo_pw = generate_keygen_output(KeygenCommand::Halo)
            .trim()
            .to_string();
        let ss_pw = b64::STANDARD.encode([0x42u8; 16]);
        let yaml = format!(
            r#"mode: direct
dns:
  enable: true
  ipv6: false
  enhanced-mode: redir-host
  nameserver:
    - 127.0.0.1:{dns_port}
  direct-nameserver:
    - 127.0.0.1:{dns_port}
listeners:
  - name: halo-n11
    type: halo
    listen: 127.0.0.1
    port: {p_halo}
    password: "{halo_pw}"
    network: quic
    self-signed: true
    servername: localhost
    udp: true
  - name: ss-n11
    type: shadowsocks
    listen: 127.0.0.1
    port: {p_ss}
    cipher: 2022-blake3-aes-128-gcm
    password: "{ss_pw}"
    udp: true
"#
        );
        let h = ServerTestHarness::start(&yaml).await;
        let ob_halo = h.outbound(&format!(
            "name: halo-n11-cli\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: quic\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
        ));
        let ob_ss = h.outbound(&format!(
            "name: ss-n11-cli\ntype: ss\nserver: 127.0.0.1\nport: {p_ss}\ncipher: 2022-blake3-aes-128-gcm\npassword: \"{ss_pw}\"\nudp: true\n"
        ));

        for (label, ob, slow_dom, fast_dom) in [
            (
                "HALO",
                ob_halo,
                "slow-srv-halo.n11.test",
                "fast-srv-halo.n11.test",
            ),
            (
                "SS2022",
                ob_ss,
                "slow-srv-ss.n11.test",
                "fast-srv-ss.n11.test",
            ),
        ] {
            let slow_t = TargetAddr::Domain(slow_dom.into(), udp_echo.port());
            let fast_t = TargetAddr::Domain(fast_dom.into(), udp_echo.port());
            let meta = Metadata::from_target(Network::Udp, "Test", None, slow_t.clone());
            let relay = ob.dial_udp(&meta).await.unwrap().conn;
            relay.send_to(b"SRV_SLOW", &slow_t).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            let t0 = Instant::now();
            relay.send_to(b"SRV_FAST", &fast_t).await.unwrap();
            let mut buf = [0u8; 512];
            let mut fast_dt = None;
            let mut got_slow = false;
            let dl = Instant::now() + Duration::from_secs(3);
            while Instant::now() < dl && (fast_dt.is_none() || !got_slow) {
                let rem = dl.saturating_duration_since(Instant::now());
                let (n, _) = tokio::time::timeout(rem, relay.recv_from(&mut buf))
                    .await
                    .unwrap_or_else(|_| panic!("N11 {label} recv timeout"))
                    .unwrap();
                if &buf[..n] == b"SRV_FAST" && fast_dt.is_none() {
                    fast_dt = Some(t0.elapsed());
                } else if &buf[..n] == b"SRV_SLOW" {
                    got_slow = true;
                }
            }
            let fdt = fast_dt.unwrap_or_else(|| panic!("N11 {label}: missing SRV_FAST"));
            assert!(
                fdt < Duration::from_millis(550),
                "N11 {label}: fast target blocked by 700ms slow target DNS (took {:?})",
                fdt
            );
            assert!(got_slow, "N11 {label}: slow target must still reply");
        }
        h.shutdown().await;
    }

    bg_sd.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_v0172_n6_100s_idle_and_n10_90s_downlink_longevity() {
    use std::time::Instant;
    use tokio::net::UdpSocket;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();

    // Two distinct UDP echo targets A and B for N6
    let udp_echo_a = start_udp_echo_server().await;
    let udp_echo_b = start_udp_echo_server().await;

    // Helper: UDP downlink streamer that receives ONE uplink packet and then pushes 10 pkt/s for 4.2s
    async fn spawn_downlink_streamer(sd: CancellationToken) -> SocketAddr {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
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
                let s2 = sock.clone();
                let sd2 = sd.clone();
                tokio::spawn(async move {
                    let mut tick = tokio::time::interval(Duration::from_millis(100));
                    for seq in 1u32..=42 {
                        tokio::select! {
                            _ = sd2.cancelled() => break,
                            _ = tick.tick() => {
                                let msg = format!("DL:{seq:04}");
                                let _ = s2.send_to(msg.as_bytes(), peer).await;
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    let p_halo = free_port();
    let p_tuic = free_port();
    let p_hy2 = free_port();
    let p_ss = free_port();
    let halo_pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let tuic_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let ss_pw = b64::STANDARD.encode([0x55u8; 16]);
    let yaml = format!(
        r#"mode: direct
listeners:
  - name: halo-long
    type: halo
    listen: 127.0.0.1
    port: {p_halo}
    password: "{halo_pw}"
    network: auto
    self-signed: true
    servername: localhost
    udp: true
    udp-idle-timeout: 2
  - name: tuic-long
    type: tuic
    listen: 127.0.0.1
    port: {p_tuic}
    uuid: "{tuic_uuid}"
    password: "tuic-long-pw"
    self-signed: true
    servername: localhost
    udp: true
    udp-idle-timeout: 2
  - name: hy2-long
    type: hysteria2
    listen: 127.0.0.1
    port: {p_hy2}
    password: "hy2-long-pw"
    self-signed: true
    servername: localhost
    udp: true
    udp-idle-timeout: 2
  - name: ss-long
    type: shadowsocks
    listen: 127.0.0.1
    port: {p_ss}
    cipher: 2022-blake3-aes-128-gcm
    password: "{ss_pw}"
    udp: true
    udp-idle-timeout: 2
"#
    );
    let h = ServerTestHarness::start(&yaml).await;

    let ob_halo_quic_n6 = h.outbound(&format!(
        "name: halo-quic-n6\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: quic\nsni: localhost\nskip-cert-verify: true\nudp: true\nudp-addr-refresh-ms: 600\n"
    ));
    let ob_halo_h2_n6 = h.outbound(&format!(
        "name: halo-h2-n6\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: h2\nsni: localhost\nskip-cert-verify: true\nudp: true\nudp-addr-refresh-ms: 600\n"
    ));
    let ob_halo_quic_n10 = h.outbound(&format!(
        "name: halo-quic-n10\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: quic\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
    ));
    let ob_halo_h2_n10 = h.outbound(&format!(
        "name: halo-h2-n10\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: h2\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
    ));
    let ob_tuic_n10 = h.outbound(&format!(
        "name: tuic-n10\ntype: tuic\nserver: 127.0.0.1\nport: {p_tuic}\nuuid: \"{tuic_uuid}\"\npassword: \"tuic-long-pw\"\nudp-relay-mode: native\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
    ));
    let ob_hy2_n10 = h.outbound(&format!(
        "name: hy2-n10\ntype: hysteria2\nserver: 127.0.0.1\nport: {p_hy2}\npassword: \"hy2-long-pw\"\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
    ));
    let ob_ss_n10 = h.outbound(&format!(
        "name: ss-n10\ntype: ss\nserver: 127.0.0.1\nport: {p_ss}\ncipher: 2022-blake3-aes-128-gcm\npassword: \"{ss_pw}\"\nudp: true\n"
    ));

    async fn run_n6_idle_target_check(
        label: &'static str,
        ob: Arc<dyn OutboundHandler>,
        echo_a: SocketAddr,
        echo_b: SocketAddr,
    ) -> anyhow::Result<()> {
        let ta = TargetAddr::Ip(echo_a);
        let tb = TargetAddr::Ip(echo_b);
        let meta = Metadata::from_target(Network::Udp, "Test", None, ta.clone());
        let relay = ob.dial_udp(&meta).await?.conn;
        let mut buf = [0u8; 256];

        // Warm up Target A (5 packets so QUIC cnt>=4 & is_acked=true, and H2 compact mode active)
        for i in 0..5u8 {
            let msg = format!("A-init-{i}");
            relay.send_to(msg.as_bytes(), &ta).await?;
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf)).await??;
            anyhow::ensure!(&buf[..n] == msg.as_bytes(), "{label}: warmup A mismatch");
        }
        // Keep Target B active every 250ms for 3.6s (> 2s server udp-idle-timeout + 1s sweep) while Target A stays completely silent
        let idle_start = Instant::now();
        let mut seq = 0u32;
        while idle_start.elapsed() < Duration::from_millis(3_600) {
            seq += 1;
            let msg = format!("B-keep-{seq}");
            relay.send_to(msg.as_bytes(), &tb).await?;
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut buf)).await??;
            anyhow::ensure!(&buf[..n] == msg.as_bytes(), "{label}: active B mismatch");
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        // Resume Target A: BOTH consecutive probes must succeed on the very first attempt (0 timeouts)
        for probe in [b"A-resume-1".as_slice(), b"A-resume-2".as_slice()] {
            relay.send_to(probe, &ta).await?;
            let (n, _) =
                tokio::time::timeout(Duration::from_millis(1500), relay.recv_from(&mut buf))
                    .await
                    .map_err(|_| {
                        anyhow::anyhow!(
                            "N6 {label}: Target A timed out after server idle sweep on probe {:?}",
                            String::from_utf8_lossy(probe)
                        )
                    })??;
            anyhow::ensure!(
                &buf[..n] == probe,
                "N6 {label}: unexpected reply {:?} for {:?}",
                String::from_utf8_lossy(&buf[..n]),
                String::from_utf8_lossy(probe)
            );
        }
        Ok(())
    }

    async fn run_n10_sustained_downlink_check(
        label: &'static str,
        ob: Arc<dyn OutboundHandler>,
        streamer: SocketAddr,
    ) -> anyhow::Result<()> {
        let target = TargetAddr::Ip(streamer);
        let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
        let relay = ob.dial_udp(&meta).await?.conn;
        // Single uplink packet only; zero uplink traffic across >1.8x server udp-idle-timeout
        relay.send_to(b"START", &target).await?;
        let t0 = Instant::now();
        let mut buf = [0u8; 256];
        let mut count = 0u32;
        while t0.elapsed() < Duration::from_millis(3_600) {
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
                .await
                .map_err(|_| {
                    anyhow::anyhow!(
                        "N10 {label}: downlink stopped prematurely at {:?} (received {count} pkts)",
                        t0.elapsed()
                    )
                })??;
            if buf[..n].starts_with(b"DL:") {
                count += 1;
            }
        }
        anyhow::ensure!(
            count >= 30,
            "N10 {label}: expected >=30 continuous downlink packets over 3.6s, got {count}"
        );
        Ok(())
    }

    let dl_halo_q = spawn_downlink_streamer(bg_sd.clone()).await;
    let dl_halo_h2 = spawn_downlink_streamer(bg_sd.clone()).await;
    let dl_tuic = spawn_downlink_streamer(bg_sd.clone()).await;
    let dl_hy2 = spawn_downlink_streamer(bg_sd.clone()).await;
    let dl_ss = spawn_downlink_streamer(bg_sd.clone()).await;

    let res = tokio::try_join!(
        run_n6_idle_target_check("HALO-QUIC", ob_halo_quic_n6, udp_echo_a, udp_echo_b),
        run_n6_idle_target_check("HALO-H2", ob_halo_h2_n6, udp_echo_a, udp_echo_b),
        run_n10_sustained_downlink_check("HALO-QUIC", ob_halo_quic_n10, dl_halo_q),
        run_n10_sustained_downlink_check("HALO-H2", ob_halo_h2_n10, dl_halo_h2),
        run_n10_sustained_downlink_check("TUIC-v5", ob_tuic_n10, dl_tuic),
        run_n10_sustained_downlink_check("Hysteria2", ob_hy2_n10, dl_hy2),
        run_n10_sustained_downlink_check("Shadowsocks-2022", ob_ss_n10, dl_ss),
    );
    bg_sd.cancel();
    h.shutdown().await;
    res.expect("N6 100s idle and N10 >90s downlink longevity checks must all pass");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_v0182_udp_reorder_handoff_n6_and_cold_probe_regressions() {
    use bytes::{Buf, BytesMut};
    use fletch::transport::{
        h2::encode_h3_response_headers,
        halo::{
            decode_halo_quic_dgram, decode_halo_stream_udp, encode_halo_quic_dgrams,
            encode_halo_stream_udp, HaloTelemetry, CARRIER_H2, FRAME_FIN, FRAME_HDR_LEN,
            FRAME_UDP_DGRAM,
        },
    };
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
    use std::time::Instant;
    use tokio::net::UdpSocket;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();
    let tcp_echo = start_tcp_echo_server().await;
    let udp_echo = start_udp_echo_server().await;

    const MODE_PASS: u8 = 0;
    const MODE_REORDER_15_16: u8 = 1;
    const MODE_DROP35: u8 = 2;

    struct FaultProxy {
        port: u16,
        mode: Arc<AtomicU8>,
        seq: Arc<AtomicU32>,
        sd: CancellationToken,
    }

    impl FaultProxy {
        async fn start(srv_port: u16) -> Self {
            let port = free_port();
            let srv_addr: SocketAddr = ([127, 0, 0, 1], srv_port).into();
            let mode = Arc::new(AtomicU8::new(MODE_PASS));
            let seq = Arc::new(AtomicU32::new(0));
            let sd = CancellationToken::new();

            // Clean TCP forwarder (H2 fallback path)
            let tcp_ln = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
            {
                let sd_tcp = sd.clone();
                tokio::spawn(async move {
                    loop {
                        let (mut cli, _) = tokio::select! {
                            _ = sd_tcp.cancelled() => break,
                            r = tcp_ln.accept() => match r {
                                Ok(v) => v,
                                Err(_) => break,
                            }
                        };
                        tokio::spawn(async move {
                            if let Ok(mut srv) = TcpStream::connect(srv_addr).await {
                                let _ = tokio::io::copy_bidirectional(&mut cli, &mut srv).await;
                            }
                        });
                    }
                });
            }

            // Fault-injecting UDP forwarder (QUIC path)
            let cli_sock = Arc::new(UdpSocket::bind(("127.0.0.1", port)).await.unwrap());
            {
                let (sd_u, mode_u, seq_u) = (sd.clone(), mode.clone(), seq.clone());
                tokio::spawn(async move {
                    let mut peers: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
                    let mut buf = vec![0u8; 65535];
                    loop {
                        let (n, peer) = tokio::select! {
                            _ = sd_u.cancelled() => break,
                            r = cli_sock.recv_from(&mut buf) => match r {
                                Ok(v) => v,
                                Err(_) => break,
                            }
                        };
                        let up = if let Some(u) = peers.get(&peer) {
                            u.clone()
                        } else {
                            let u = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                            u.connect(srv_addr).await.unwrap();
                            peers.insert(peer, u.clone());
                            let (u_rx, c_tx, m_rx, s_rx, sd_rx) = (
                                u.clone(),
                                cli_sock.clone(),
                                mode_u.clone(),
                                seq_u.clone(),
                                sd_u.clone(),
                            );
                            tokio::spawn(async move {
                                let mut rbuf = vec![0u8; 65535];
                                let mut held: Vec<Vec<u8>> = Vec::new();
                                loop {
                                    let rn = tokio::select! {
                                        _ = sd_rx.cancelled() => break,
                                        r = u_rx.recv(&mut rbuf) => match r {
                                            Ok(n) => n,
                                            Err(_) => break,
                                        }
                                    };
                                    let pkt = &rbuf[..rn];
                                    let cur_mode = m_rx.load(Ordering::Acquire);
                                    if !(180..=1150).contains(&rn) || cur_mode == MODE_PASS {
                                        let _ = c_tx.send_to(pkt, peer).await;
                                        continue;
                                    }
                                    let idx = s_rx.fetch_add(1, Ordering::Relaxed) + 1;
                                    match cur_mode {
                                        MODE_REORDER_15_16 => {
                                            if idx == 15 || idx == 16 {
                                                held.push(pkt.to_vec());
                                            } else if idx == 17 {
                                                let _ = c_tx.send_to(pkt, peer).await;
                                                let delayed = std::mem::take(&mut held);
                                                let c_del = c_tx.clone();
                                                tokio::spawn(async move {
                                                    tokio::time::sleep(Duration::from_millis(15))
                                                        .await;
                                                    for d in delayed {
                                                        let _ = c_del.send_to(&d, peer).await;
                                                    }
                                                });
                                            } else {
                                                let _ = c_tx.send_to(pkt, peer).await;
                                            }
                                        }
                                        MODE_DROP35 => {
                                            if matches!(idx % 20, 0 | 3 | 6 | 9 | 11 | 14 | 17) {
                                                continue;
                                            }
                                            let _ = c_tx.send_to(pkt, peer).await;
                                        }
                                        _ => {
                                            let _ = c_tx.send_to(pkt, peer).await;
                                        }
                                    }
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
                mode,
                seq,
                sd,
            }
        }

        fn set_mode(&self, m: u8) {
            self.seq.store(0, Ordering::Release);
            self.mode.store(m, Ordering::Release);
        }

        fn stop(&self) {
            self.sd.cancel();
        }
    }

    fn find_pool(name: &str) -> Option<serde_json::Value> {
        let v = HaloTelemetry::global().pools_json();
        v["pools"]
            .as_array()?
            .iter()
            .find(|p| p["name"].as_str() == Some(name))
            .cloned()
    }

    fn h2_dials() -> u64 {
        HaloTelemetry::global().carriers[CARRIER_H2]
            .dials
            .load(Ordering::Relaxed)
    }

    fn make_200b(tag: &str) -> Vec<u8> {
        let mut v = tag.as_bytes().to_vec();
        v.resize(200, b'X');
        v
    }

    let p_halo = free_port();
    let halo_pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let srv_yaml = format!(
        r#"mode: direct
listeners:
  - name: halo-v0182
    type: halo
    listen: 127.0.0.1
    port: {p_halo}
    password: "{halo_pw}"
    network: auto
    self-signed: true
    servername: localhost
    udp: true
"#
    );
    let h = ServerTestHarness::start(&srv_yaml).await;

    // ---- (a) Reorder (1..=14, 17, 15, 16, 18..=28) + sustained 35% UDP drop ----
    {
        let target = TargetAddr::Ip(udp_echo);
        let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
        let mut buf = [0u8; 2048];

        // (a1) Halo AUTO: 0 false degradation on reorder, then switches cleanly on 35% drop
        let proxy_auto = FaultProxy::start(p_halo).await;
        let auto_name = "halo-v0182-a-auto";
        let ob_auto = h.outbound(&format!(
            "name: {auto_name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{halo_pw}\"\nnetwork: auto\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy_auto.port
        ));
        let relay_auto = ob_auto.dial_udp(&meta).await.unwrap().conn;
        relay_auto.send_to(b"WARM-AUTO", &target).await.unwrap();
        let (wn, _) = tokio::time::timeout(Duration::from_secs(3), relay_auto.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..wn], b"WARM-AUTO");

        let h2_before_reorder = h2_dials();
        proxy_auto.set_mode(MODE_REORDER_15_16);
        for i in 1u32..=14 {
            let pkt = make_200b(&format!("R:{i:02}:"));
            relay_auto.send_to(&pkt, &target).await.unwrap();
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), relay_auto.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&buf[..n], pkt.as_slice());
        }
        // Pipeline 15, 16, 17 so proxy holds 15 & 16 by 15ms and delivers 17 first
        for i in 15u32..=17 {
            let pkt = make_200b(&format!("R:{i:02}:"));
            relay_auto.send_to(&pkt, &target).await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut reordered = Vec::with_capacity(3);
        for _ in 0..3 {
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), relay_auto.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            reordered.push(String::from_utf8_lossy(&buf[..5.min(n)]).into_owned());
        }
        assert_eq!(
            reordered,
            vec!["R:17:", "R:15:", "R:16:"],
            "fault proxy must deliver 17 before 15ms-delayed 15 & 16"
        );
        for i in 18u32..=28 {
            let pkt = make_200b(&format!("R:{i:02}:"));
            relay_auto.send_to(&pkt, &target).await.unwrap();
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), relay_auto.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&buf[..n], pkt.as_slice());
        }
        let snap_auto_ok = find_pool(auto_name).expect("auto pool registered");
        assert_eq!(
            snap_auto_ok["quicHealthState"], "healthy",
            "reorder 1..=14,17,15,16,18..=28 must not degrade QUIC: {snap_auto_ok}"
        );
        assert_eq!(
            h2_dials(),
            h2_before_reorder,
            "AUTO must stay on QUIC under benign reorder"
        );

        // Now inject sustained 35% UDP drop -> AUTO must switch to stream UDP with 0% subsequent loss
        proxy_auto.set_mode(MODE_DROP35);
        let mut demoted = false;
        for i in 1u32..=90 {
            let pkt = make_200b(&format!("D:{i:03}:"));
            relay_auto.send_to(&pkt, &target).await.unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(6), relay_auto.recv_from(&mut buf))
                .await;
            if find_pool(auto_name)
                .and_then(|p| p["quicHealthState"].as_str().map(|s| s == "demoted"))
                .unwrap_or(false)
            {
                demoted = true;
                break;
            }
        }
        assert!(
            demoted,
            "AUTO must demote QUIC under sustained 35% UDP drop"
        );
        // Trigger fallback switch on next send_to and drain any in-flight D: echoes
        relay_auto
            .send_to(&make_200b("SWITCH-NOW:"), &target)
            .await
            .unwrap();
        let drain_dl = Instant::now() + Duration::from_millis(80);
        while Instant::now() < drain_dl {
            if tokio::time::timeout(Duration::from_millis(15), relay_auto.recv_from(&mut buf))
                .await
                .is_err()
            {
                break;
            }
        }
        assert!(
            h2_dials() > h2_before_reorder,
            "AUTO must switch to H2 stream UDP after sustained 35% UDP drop"
        );
        // Send 20 packets while 35% UDP drop is STILL active -> must observe 0% loss on H2 stream
        for k in 0u32..20 {
            let tag = format!("POST:{k:02}:");
            let pkt = make_200b(&tag);
            relay_auto.send_to(&pkt, &target).await.unwrap();
            let dl = Instant::now() + Duration::from_secs(2);
            let mut got = false;
            while Instant::now() < dl {
                let rem = dl.saturating_duration_since(Instant::now());
                let (n, _) = tokio::time::timeout(rem, relay_auto.recv_from(&mut buf))
                    .await
                    .expect("post-switch stream UDP packet timed out")
                    .unwrap();
                if buf[..n].starts_with(tag.as_bytes()) {
                    assert_eq!(&buf[..n], pkt.as_slice());
                    got = true;
                    break;
                }
            }
            assert!(got, "AUTO stream UDP fallback lost packet {k}");
        }
        proxy_auto.stop();

        // (a2) Explicit udp-relay-mode: quic -> 0 loss on reorder, stays raw QUIC under 35% drop
        let proxy_quic = FaultProxy::start(p_halo).await;
        let quic_name = "halo-v0182-a-quic";
        let ob_quic = h.outbound(&format!(
            "name: {quic_name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{halo_pw}\"\nnetwork: auto\nudp-relay-mode: quic\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy_quic.port
        ));
        let relay_quic = ob_quic.dial_udp(&meta).await.unwrap().conn;
        relay_quic.send_to(b"WARM-QUIC", &target).await.unwrap();
        let (wn, _) = tokio::time::timeout(Duration::from_secs(3), relay_quic.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..wn], b"WARM-QUIC");

        proxy_quic.set_mode(MODE_REORDER_15_16);
        for i in 1u32..=14 {
            let pkt = make_200b(&format!("Q:{i:02}:"));
            relay_quic.send_to(&pkt, &target).await.unwrap();
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), relay_quic.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&buf[..n], pkt.as_slice());
        }
        for i in 15u32..=17 {
            let pkt = make_200b(&format!("Q:{i:02}:"));
            relay_quic.send_to(&pkt, &target).await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut q_reordered = Vec::with_capacity(3);
        for _ in 0..3 {
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), relay_quic.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            q_reordered.push(String::from_utf8_lossy(&buf[..5.min(n)]).into_owned());
        }
        assert_eq!(q_reordered, vec!["Q:17:", "Q:15:", "Q:16:"]);
        for i in 18u32..=28 {
            let pkt = make_200b(&format!("Q:{i:02}:"));
            relay_quic.send_to(&pkt, &target).await.unwrap();
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), relay_quic.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&buf[..n], pkt.as_slice());
        }
        assert_eq!(
            find_pool(quic_name).unwrap()["quicHealthState"],
            "healthy",
            "explicit udp-relay-mode: quic must remain healthy under reorder"
        );

        let h2_before_qdrop = h2_dials();
        proxy_quic.set_mode(MODE_DROP35);
        let mut q_rx = 0u32;
        for i in 1u32..=60 {
            let pkt = make_200b(&format!("QD:{i:02}:"));
            relay_quic.send_to(&pkt, &target).await.unwrap();
            if tokio::time::timeout(Duration::from_millis(6), relay_quic.recv_from(&mut buf))
                .await
                .is_ok()
            {
                q_rx += 1;
            }
        }
        while tokio::time::timeout(Duration::from_millis(40), relay_quic.recv_from(&mut buf))
            .await
            .is_ok()
        {
            q_rx += 1;
        }
        assert_eq!(
            h2_dials(),
            h2_before_qdrop,
            "explicit udp-relay-mode: quic must NEVER switch to H2 stream UDP"
        );
        assert!(
            (20..52).contains(&q_rx),
            "explicit udp-relay-mode: quic should observe raw ~35% UDP drop, got {q_rx}/60"
        );
        proxy_quic.stop();
    }

    // ---- (b) Switch handoff late-packet delivery (120ms-delayed primary echo while fb silent) ----
    {
        let delayed_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let delayed_addr = delayed_sock.local_addr().unwrap();
        {
            let (s, sd) = (delayed_sock.clone(), bg_sd.clone());
            tokio::spawn(async move {
                let mut b = vec![0u8; 4096];
                loop {
                    let (n, peer) = tokio::select! {
                        _ = sd.cancelled() => break,
                        r = s.recv_from(&mut b) => match r {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    };
                    let data = b[..n].to_vec();
                    let s2 = s.clone();
                    if data.starts_with(b"LATE-ECHO:") {
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(120)).await;
                            let _ = s2.send_to(&data, peer).await;
                        });
                    } else {
                        let _ = s2.send_to(&data, peer).await;
                    }
                }
            });
        }
        let silent_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent_sock.local_addr().unwrap();

        let proxy_b = FaultProxy::start(p_halo).await;
        let b_name = "halo-v0182-b-handoff";
        let ob_b = h.outbound(&format!(
            "name: {b_name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{halo_pw}\"\nnetwork: auto\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy_b.port
        ));
        let t_echo = TargetAddr::Ip(udp_echo);
        let t_delayed = TargetAddr::Ip(delayed_addr);
        let t_silent = TargetAddr::Ip(silent_addr);
        let meta = Metadata::from_target(Network::Udp, "Test", None, t_echo.clone());
        let relay = ob_b.dial_udp(&meta).await.unwrap().conn;
        let mut buf = [0u8; 2048];

        // Warm both targets
        relay.send_to(b"W1", &t_echo).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"W1");
        relay.send_to(b"W2", &t_delayed).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"W2");

        // Advance to 1 bad window (28 packets -> max_pid ~30, still healthy before window 2 at ~36)
        proxy_b.set_mode(MODE_DROP35);
        for i in 1u32..=28 {
            let pkt = make_200b(&format!("B1:{i:02}:"));
            relay.send_to(&pkt, &t_echo).await.unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(5), relay.recv_from(&mut buf)).await;
        }
        assert_eq!(
            find_pool(b_name).unwrap()["quicHealthState"],
            "healthy",
            "must still be healthy right before queuing late primary echo"
        );

        // Queue the 120ms-delayed echo on PRIMARY QUIC datagram before demotion
        let late_pkt = make_200b("LATE-ECHO:120ms:");
        relay.send_to(&late_pkt, &t_delayed).await.unwrap();

        let h2_before_b = h2_dials();
        // Push past window 2 in a tight burst (<5ms << 120ms) so demotion happens long before echo
        for i in 29u32..=56 {
            if find_pool(b_name)
                .and_then(|p| p["quicHealthState"].as_str().map(|s| s == "demoted"))
                .unwrap_or(false)
            {
                break;
            }
            let mut pkt = format!("B2:{i:02}:").into_bytes();
            pkt.resize(450, b'Y');
            relay.send_to(&pkt, &t_echo).await.unwrap();
            tokio::task::yield_now().await;
        }
        let mut demoted = false;
        let demote_dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < demote_dl {
            if find_pool(b_name)
                .and_then(|p| p["quicHealthState"].as_str().map(|s| s == "demoted"))
                .unwrap_or(false)
            {
                demoted = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(demoted, "handoff test must demote QUIC before 120ms echo");

        // Stop dropping so the 120ms-delayed primary echo is guaranteed to arrive
        proxy_b.set_mode(MODE_PASS);
        // Trigger fallback switch to H2 stream UDP using silent target (fb sends nothing back)
        relay
            .send_to(b"TRIGGER-FB-SILENT", &t_silent)
            .await
            .unwrap();
        assert!(
            h2_dials() > h2_before_b,
            "fallback H2 stream must be opened on silent trigger packet"
        );
        assert_eq!(
            find_pool(b_name).unwrap()["udpSessions"][0]["state"],
            "fallback"
        );

        // Send NOTHING new; recv_from must wake and return the 120ms-delayed primary QUIC echo!
        let mut got_late = false;
        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl {
            let rem = dl.saturating_duration_since(Instant::now());
            let (n, _) = tokio::time::timeout(rem, relay.recv_from(&mut buf))
                .await
                .expect("AdaptiveHaloUdpRelay::recv_from stranded 120ms-delayed primary echo")
                .unwrap();
            if buf[..n].starts_with(b"LATE-ECHO:120ms:") {
                assert_eq!(&buf[..n], late_pkt.as_slice());
                got_late = true;
                break;
            }
        }
        assert!(got_late, "missing 120ms-delayed primary QUIC echo");
        drop(silent_sock);
        proxy_b.stop();
    }

    // ---- (c) N6 continuous sending (<50ms cadence) across server mapping expiry ----
    {
        // (c1) Fault-injected Halo QUIC server clearing assoc table after packet #6
        {
            let mock_q_port = free_port();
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
            let q_ep =
                quinn::Endpoint::server(srv_cfg, ([127, 0, 0, 1], mock_q_port).into()).unwrap();

            let dropped_no_addr = Arc::new(AtomicU32::new(0));
            let recovered = Arc::new(AtomicBool::new(false));
            let (sd_q, drop_c, rec_c) = (bg_sd.clone(), dropped_no_addr.clone(), recovered.clone());
            let q_ep_srv = q_ep.clone();
            tokio::spawn(async move {
                let inc = tokio::select! {
                    _ = sd_q.cancelled() => return,
                    r = q_ep_srv.accept() => match r {
                        Some(i) => i,
                        None => return,
                    }
                };
                let Ok(conn) = inc.await else { return };
                // Auth stream -> reply 200 + fast1
                let c_auth = conn.clone();
                tokio::spawn(async move {
                    if let Ok((mut send, mut recv)) = c_auth.accept_bi().await {
                        let mut tmp = [0u8; 1024];
                        let _ = recv.read(&mut tmp).await;
                        let resp = encode_h3_response_headers("200", &[]);
                        let _ = send.write_all(&resp).await;
                        let _ = send.finish();
                    }
                });
                let mut assocs: HashMap<u16, TargetAddr> = HashMap::new();
                let mut echoed = 0u32;
                let mut swept = false;
                loop {
                    let raw = tokio::select! {
                        _ = sd_q.cancelled() => break,
                        r = conn.read_datagram() => match r {
                            Ok(d) => d,
                            Err(_) => break,
                        }
                    };
                    let Some((aid, pid, _fid, _fc, opt_addr, payload)) =
                        decode_halo_quic_dgram(&raw)
                    else {
                        continue;
                    };
                    if let Some(a) = opt_addr {
                        assocs.insert(aid, a);
                        if swept {
                            rec_c.store(true, Ordering::Release);
                        }
                    }
                    if assocs.contains_key(&aid) {
                        if let Ok(pkts) = encode_halo_quic_dgrams(payload, aid, pid, None, 1200) {
                            for p in pkts {
                                let _ = conn.send_datagram(p);
                            }
                        }
                        echoed += 1;
                        if echoed == 6 && !swept {
                            assocs.clear();
                            swept = true;
                        }
                    } else {
                        drop_c.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });

            let ob_mq = h.outbound(&format!(
                "name: halo-v0182-c-quic\ntype: halo\nserver: 127.0.0.1\nport: {mock_q_port}\npassword: \"{halo_pw}\"\nnetwork: quic\nudp-relay-mode: quic\nudp-addr-refresh-ms: 350\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
            ));
            let target = TargetAddr::Ip(udp_echo);
            let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
            let relay = ob_mq.dial_udp(&meta).await.unwrap().conn;
            let mut buf = [0u8; 512];

            for i in 1u32..=6 {
                let msg = format!("N6Q:{i:02}");
                relay.send_to(msg.as_bytes(), &target).await.unwrap();
                let (n, _) =
                    tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(&buf[..n], msg.as_bytes());
            }
            // Server just swept assoc map; keep sending every 25ms (<50ms, never pausing!)
            let mut recovered_seq = None;
            for i in 7u32..=45 {
                let msg = format!("N6Q:{i:02}");
                relay.send_to(msg.as_bytes(), &target).await.unwrap();
                if let Ok(Ok((n, _))) =
                    tokio::time::timeout(Duration::from_millis(25), relay.recv_from(&mut buf)).await
                {
                    if buf[..n].starts_with(b"N6Q:") {
                        recovered_seq = Some(i);
                        break;
                    }
                }
            }
            assert!(
                dropped_no_addr.load(Ordering::Relaxed) >= 1,
                "N6 QUIC test must observe compact packet dropped after server sweep"
            );
            assert!(
                recovered.load(Ordering::Acquire) && recovered_seq.is_some(),
                "N6 QUIC continuous sender (<50ms) must recover via periodic TargetAddr refresh"
            );
            for j in 0u32..3 {
                let msg = format!("N6Q-OK:{j}");
                relay.send_to(msg.as_bytes(), &target).await.unwrap();
                let (n, _) =
                    tokio::time::timeout(Duration::from_secs(1), relay.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(&buf[..n], msg.as_bytes());
            }
            q_ep.close(0u32.into(), b"done");
        }

        // (c2) Fault-injected Halo Stream-UDP server clearing assoc table after packet #6
        {
            let mock_s_port = free_port();
            let tls_cfg = build_rustls_server_config(&ServerTlsOptions {
                cert: None,
                key: None,
                self_signed: true,
                sni_hint: Some("localhost".into()),
                alpn: vec!["http/1.1".into()],
                workdir: std::path::PathBuf::from("."),
                reload_interval_secs: 0,
            })
            .unwrap();
            let acceptor = TlsAcceptor::from(tls_cfg);
            let ln = TcpListener::bind(("127.0.0.1", mock_s_port)).await.unwrap();
            let dropped_no_addr = Arc::new(AtomicU32::new(0));
            let recovered = Arc::new(AtomicBool::new(false));
            let (sd_s, drop_c, rec_c) = (bg_sd.clone(), dropped_no_addr.clone(), recovered.clone());
            tokio::spawn(async move {
                let (tcp, _) = tokio::select! {
                    _ = sd_s.cancelled() => return,
                    r = ln.accept() => match r {
                        Ok(v) => v,
                        Err(_) => return,
                    }
                };
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut rx = BytesMut::with_capacity(4096);
                let hdr_end = loop {
                    if let Some(pos) = rx.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    if tls.read_buf(&mut rx).await.unwrap_or(0) == 0 {
                        return;
                    }
                };
                rx.advance(hdr_end);
                if tls
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                    )
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tls.flush().await;
                let mut assocs: HashMap<u16, TargetAddr> = HashMap::new();
                let mut echoed = 0u32;
                let mut swept = false;
                let mut out = BytesMut::with_capacity(1024);
                loop {
                    while rx.len() >= FRAME_HDR_LEN {
                        let flags = rx[0];
                        let ftype = rx[1];
                        let plen = u16::from_be_bytes([rx[2], rx[3]]) as usize;
                        let sid = u32::from_be_bytes([rx[4], rx[5], rx[6], rx[7]]);
                        let total = FRAME_HDR_LEN + plen;
                        if rx.len() < total {
                            break;
                        }
                        if ftype == FRAME_FIN {
                            return;
                        }
                        if ftype == FRAME_UDP_DGRAM {
                            let aid = sid as u16;
                            if let Some((opt_addr, payload)) =
                                decode_halo_stream_udp(flags, &rx[FRAME_HDR_LEN..total])
                            {
                                if let Some(a) = opt_addr {
                                    assocs.insert(aid, a);
                                    if swept {
                                        rec_c.store(true, Ordering::Release);
                                    }
                                }
                                if assocs.contains_key(&aid) {
                                    out.clear();
                                    if encode_halo_stream_udp(&mut out, aid, None, payload).is_ok()
                                    {
                                        let _ = tls.write_all(&out).await;
                                        let _ = tls.flush().await;
                                    }
                                    echoed += 1;
                                    if echoed == 6 && !swept {
                                        assocs.clear();
                                        swept = true;
                                    }
                                } else {
                                    drop_c.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        rx.advance(total);
                    }
                    let r = tokio::select! {
                        _ = sd_s.cancelled() => break,
                        res = tls.read_buf(&mut rx) => res,
                    };
                    if matches!(r, Ok(0) | Err(_)) {
                        break;
                    }
                }
            });

            let ob_ms = h.outbound(&format!(
                "name: halo-v0182-c-stream\ntype: halo\nserver: 127.0.0.1\nport: {mock_s_port}\npassword: \"{halo_pw}\"\nnetwork: tcp\nudp-relay-mode: stream\nudp-addr-refresh-ms: 350\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
            ));
            let target = TargetAddr::Ip(udp_echo);
            let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
            let relay = ob_ms.dial_udp(&meta).await.unwrap().conn;
            let mut buf = [0u8; 512];

            for i in 1u32..=6 {
                let msg = format!("N6S:{i:02}");
                relay.send_to(msg.as_bytes(), &target).await.unwrap();
                let (n, _) =
                    tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(&buf[..n], msg.as_bytes());
            }
            let mut recovered_seq = None;
            for i in 7u32..=45 {
                let msg = format!("N6S:{i:02}");
                relay.send_to(msg.as_bytes(), &target).await.unwrap();
                if let Ok(Ok((n, _))) =
                    tokio::time::timeout(Duration::from_millis(25), relay.recv_from(&mut buf)).await
                {
                    if buf[..n].starts_with(b"N6S:") {
                        recovered_seq = Some(i);
                        break;
                    }
                }
            }
            assert!(
                dropped_no_addr.load(Ordering::Relaxed) >= 1,
                "N6 Stream-UDP test must observe compact packet dropped after server sweep"
            );
            assert!(
                recovered.load(Ordering::Acquire) && recovered_seq.is_some(),
                "N6 Stream-UDP continuous sender (<50ms) must recover via periodic TargetAddr refresh"
            );
        }
    }

    // ---- (d) Persistent AUTO TCP across 2x 600ms think-time + cold 1st stream prewarm guard ----
    {
        let meta = Metadata::from_target(Network::Tcp, "Test", None, TargetAddr::Ip(tcp_echo));
        let auto_d_name = "halo-v0182-d-auto";
        let ob_auto_d = h.outbound(&format!(
            "name: {auto_d_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: auto\nsni: localhost\nskip-cert-verify: true\n"
        ));

        let mut s1 = ob_auto_d.dial_tcp(&meta).await.unwrap().stream;
        let payload = vec![0x5Au8; 100 * 1024];
        let mut rbuf = vec![0u8; payload.len()];
        for round in 0..3 {
            s1.write_all(&payload).await.unwrap();
            s1.flush().await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), s1.read_exact(&mut rbuf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(rbuf, payload);
            if round < 2 {
                tokio::time::sleep(Duration::from_millis(600)).await;
                if round == 0 {
                    let snap1 = find_pool(auto_d_name).expect("d-auto pool registered");
                    assert_eq!(
                        snap1["quicFastLane"], false,
                        "cold 1st AUTO TCP stream must not prewarm quicFastLane: {snap1}"
                    );
                    assert_eq!(
                        snap1["h2FastLane"], false,
                        "cold 1st AUTO TCP stream must not prewarm h2FastLane: {snap1}"
                    );
                }
            }
        }
        let _ = s1.shutdown().await;
        drop(s1);
        tokio::time::sleep(Duration::from_millis(30)).await;

        let snap_after = find_pool(auto_d_name).expect("d-auto pool registered");
        assert_eq!(
            snap_after["quicHealthState"], "healthy",
            "persistent AUTO TCP across 2x 600ms pauses must remain healthy: {snap_after}"
        );
        assert_ne!(
            snap_after["quicDemoteReason"], "quic-bulk-stall",
            "persistent AUTO TCP must not trigger quic-bulk-stall: {snap_after}"
        );
        assert_eq!(snap_after["quicFastLane"], false);
        assert_eq!(snap_after["h2FastLane"], false);

        // Stream #2 must trigger QUIC fast-lane prewarm
        assert_tcp_echo(&ob_auto_d, tcp_echo, b"auto-stream-2-prewarm").await;
        let dl = Instant::now() + Duration::from_secs(3);
        let mut q_prewarmed = false;
        while Instant::now() < dl {
            if find_pool(auto_d_name)
                .and_then(|p| p["quicFastLane"].as_bool())
                .unwrap_or(false)
            {
                q_prewarmed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            q_prewarmed,
            "AUTO stream #2+ must trigger background quicFastLane prewarm"
        );

        // H2 cold 1st stream prewarm guard -> stream #2 triggers h2FastLane
        let h2_d_name = "halo-v0182-d-h2";
        let ob_h2_d = h.outbound(&format!(
            "name: {h2_d_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: h2\nsni: localhost\nskip-cert-verify: true\n"
        ));
        assert_tcp_echo(&ob_h2_d, tcp_echo, b"h2-cold-stream-1").await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        let snap_h2_1 = find_pool(h2_d_name).expect("d-h2 pool registered");
        assert_eq!(
            snap_h2_1["h2FastLane"], false,
            "cold 1st H2 TCP stream must not fire background prewarm: {snap_h2_1}"
        );
        assert_eq!(
            snap_h2_1["h2Conns"], 1,
            "cold 1st H2 TCP stream must keep only 1 H2 conn: {snap_h2_1}"
        );

        assert_tcp_echo(&ob_h2_d, tcp_echo, b"h2-warm-stream-2").await;
        let dl_h2 = Instant::now() + Duration::from_secs(3);
        let mut h2_prewarmed = false;
        while Instant::now() < dl_h2 {
            if find_pool(h2_d_name)
                .and_then(|p| p["h2FastLane"].as_bool())
                .unwrap_or(false)
            {
                h2_prewarmed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            h2_prewarmed,
            "H2 stream #2+ must trigger background h2FastLane prewarm"
        );
    }

    bg_sd.cancel();
    h.shutdown().await;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_h1_independent_path_close_shared_fate_and_handoff_drain() {
    use std::collections::HashSet;
    use std::time::Instant;

    init_crypto_provider();
    let udp_echo = start_udp_echo_server().await;
    let target = TargetAddr::Ip(udp_echo);
    let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let mut buf = [0u8; 2048];

    // ---- Row 1 & Row 5a: Primary QUIC closes while H2 fallback is active -> H2 keeps working;
    //      then H2 also closes -> recv_from returns Err promptly without hanging ----
    {
        let (p_q, p_h2) = (free_port(), free_port());
        let h_q = start_halo_single_listener(p_q, &pw, "quic").await;
        let h_h2 = start_halo_single_listener(p_h2, &pw, "h2").await;
        let proxy = SplitHaloFaultProxy::start(p_q, p_h2).await;

        let name = "halo-h1-row1-5a";
        let ob = h_h2.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 200\nudp-handoff-drain-ms: 300\nudp-reprobe-ms: 400\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        relay.send_to(b"H1-WARM-1", &target).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"H1-WARM-1");

        drive_udp_to_fallback(&proxy, name, &relay, &target, "R1").await;
        // Close ONLY the primary QUIC server while H2 server remains live
        h_q.shutdown().await;
        tokio::time::sleep(Duration::from_millis(60)).await;

        for k in 0u32..5 {
            let tag = format!("H1-FB-ALIVE:{k}:");
            let pkt = make_udp_pkt(&tag, 120);
            relay.send_to(&pkt, &target).await.unwrap();
            let dl = Instant::now() + Duration::from_secs(2);
            let mut got = false;
            while Instant::now() < dl {
                let rem = dl.saturating_duration_since(Instant::now());
                let (n, _) = tokio::time::timeout(rem, relay.recv_from(&mut buf))
                    .await
                    .expect("H2 fallback must survive primary QUIC close")
                    .unwrap();
                if buf[..n].starts_with(tag.as_bytes()) {
                    got = true;
                    break;
                }
            }
            assert!(got, "H2 fallback missed packet {k} after primary close");
        }
        let snap1 = find_halo_pool_snap(name).unwrap();
        assert_eq!(snap1["udpSessions"][0]["primaryDead"], true);
        assert_eq!(snap1["udpSessions"][0]["state"], "fallback");
        assert_eq!(snap1["udpSessions"][0]["hasActiveFallback"], true);

        // Now kill H2 fallback too (both primary and fallback dead) -> recv_from returns Err promptly
        proxy.set_tcp_block(true);
        proxy.kill_all_tcp();
        let res = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .expect("recv_from must not hang when both primary and fallback close");
        assert!(
            res.is_err(),
            "recv_from must return Err when both paths are dead, got {res:?}"
        );

        proxy.stop();
        h_h2.shutdown().await;
    }

    // ---- Row 2 & Row 3: Dead fallback eviction + fresh redial, retired_fb drain timeout,
    //      and retired_fb EOF while primary stays healthy ----
    {
        let (p_q, p_h2) = (free_port(), free_port());
        let h_q = start_halo_single_listener(p_q, &pw, "quic").await;
        let h_h2 = start_halo_single_listener(p_h2, &pw, "h2").await;
        let proxy = SplitHaloFaultProxy::start(p_q, p_h2).await;

        let name = "halo-h1-row2-3";
        let ob = h_h2.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 350\nudp-handoff-drain-ms: 300\nudp-reprobe-ms: 400\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        relay.send_to(b"H1-WARM-2", &target).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"H1-WARM-2");

        drive_udp_to_fallback(&proxy, name, &relay, &target, "R2").await;
        let fb_id_1 = find_halo_pool_snap(name).unwrap()["udpSessions"][0]["activeFallbackId"]
            .as_u64()
            .unwrap();
        assert!(fb_id_1 >= 1);

        // Drain any buffered pre-switch packets then park recv_from and kill active H2 fallback
        while tokio::time::timeout(Duration::from_millis(20), relay.recv_from(&mut buf))
            .await
            .is_ok()
        {}
        let r_bg = relay.clone();
        let rx_task = tokio::spawn(async move {
            let mut b = [0u8; 2048];
            let dl = Instant::now() + Duration::from_secs(3);
            while Instant::now() < dl {
                let rem = dl.saturating_duration_since(Instant::now());
                let (n, _) = tokio::time::timeout(rem, r_bg.recv_from(&mut b))
                    .await
                    .unwrap()
                    .unwrap();
                if b[..n].starts_with(b"REDIAL-FB-2:") {
                    return b[..n].to_vec();
                }
            }
            panic!("did not receive REDIAL-FB-2 after dead fallback eviction");
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        proxy.kill_all_tcp();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let pkt_redial = make_udp_pkt("REDIAL-FB-2:", 120);
        relay.send_to(&pkt_redial, &target).await.unwrap();
        let got_redial = rx_task.await.unwrap();
        assert_eq!(got_redial, pkt_redial);
        let fb_id_2 = find_halo_pool_snap(name).unwrap()["udpSessions"][0]["activeFallbackId"]
            .as_u64()
            .unwrap();
        assert!(
            fb_id_2 > fb_id_1,
            "dead fallback slot must be evicted and replaced with a new slot ({fb_id_2} > {fb_id_1})"
        );

        // Recover Fallback -> Primary: active_fb moves to retired_fb and drops after handoff_drain_ms
        proxy.set_udp_mode(TEST_UDP_PASS);
        tokio::time::sleep(Duration::from_millis(450)).await;
        let mut back_primary = false;
        for i in 0u32..32 {
            let pkt = make_udp_pkt(&format!("REC1:{i:02}:"), 220);
            relay.send_to(&pkt, &target).await.unwrap();
            let _ =
                tokio::time::timeout(Duration::from_millis(30), relay.recv_from(&mut buf)).await;
            if find_halo_pool_snap(name)
                .and_then(|p| {
                    p["udpSessions"][0]["state"]
                        .as_str()
                        .map(|s| s == "primary")
                })
                .unwrap_or(false)
            {
                back_primary = true;
                break;
            }
        }
        assert!(back_primary, "must promote back to Primary after recovery");
        assert_eq!(
            find_halo_pool_snap(name).unwrap()["udpSessions"][0]["hasRetiredFallback"],
            true,
            "promoted relay must hold retired_fb during handoff drain window"
        );
        // Wait past handoff_drain_ms (300ms) -> retired_fb must be dropped automatically
        tokio::time::sleep(Duration::from_millis(380)).await;
        assert_eq!(
            find_halo_pool_snap(name).unwrap()["udpSessions"][0]["hasRetiredFallback"],
            false,
            "retired_fb must be cleared once handoff_drain_ms expires"
        );

        // Second cycle: trigger retired_fb EOF immediately after promotion -> primary continues cleanly
        drive_udp_to_fallback(&proxy, name, &relay, &target, "R3").await;
        let fb_id_3 = find_halo_pool_snap(name).unwrap()["udpSessions"][0]["activeFallbackId"]
            .as_u64()
            .unwrap();
        assert!(
            fb_id_3 > fb_id_2,
            "new degradation must dial brand-new fallback slot"
        );
        proxy.set_udp_mode(TEST_UDP_PASS);
        tokio::time::sleep(Duration::from_millis(450)).await;
        let mut back_primary_2 = false;
        for i in 0u32..32 {
            let pkt = make_udp_pkt(&format!("REC2:{i:02}:"), 220);
            relay.send_to(&pkt, &target).await.unwrap();
            let _ =
                tokio::time::timeout(Duration::from_millis(30), relay.recv_from(&mut buf)).await;
            if find_halo_pool_snap(name)
                .and_then(|p| {
                    p["udpSessions"][0]["state"]
                        .as_str()
                        .map(|s| s == "primary")
                })
                .unwrap_or(false)
            {
                back_primary_2 = true;
                break;
            }
        }
        assert!(back_primary_2, "cycle 2 must promote back to Primary");
        // Kill retired_fb via TCP close while still inside drain window -> primary must NOT fail!
        proxy.kill_all_tcp();
        let _ = tokio::time::timeout(Duration::from_millis(80), relay.recv_from(&mut buf)).await;
        assert_eq!(
            find_halo_pool_snap(name).unwrap()["udpSessions"][0]["hasRetiredFallback"],
            false,
            "retired_fb must be evicted promptly upon EOF"
        );
        let pkt_ok = make_udp_pkt("PRIMARY-AFTER-RET-EOF:", 120);
        relay.send_to(&pkt_ok, &target).await.unwrap();
        let dl = Instant::now() + Duration::from_secs(2);
        let mut got_ok = false;
        while Instant::now() < dl {
            let rem = dl.saturating_duration_since(Instant::now());
            let (n, _) = tokio::time::timeout(rem, relay.recv_from(&mut buf))
                .await
                .expect("primary must stay healthy after retired_fb EOF")
                .unwrap();
            if buf[..n].starts_with(b"PRIMARY-AFTER-RET-EOF:") {
                got_ok = true;
                break;
            }
        }
        assert!(got_ok, "primary failed after retired_fb EOF");

        proxy.stop();
        h_q.shutdown().await;
        h_h2.shutdown().await;
    }

    // ---- Row 4: Shared-fate UdpFallbackKind::QuicStream close -> evict dead QuicConn & rebuild ----
    {
        let (p_sf1, p_sf2) = (free_port(), free_port());
        let h_sf1 = start_halo_single_listener(p_sf1, &pw, "quic").await;
        let h_sf2 = start_halo_single_listener(p_sf2, &pw, "quic").await;
        let proxy = SplitHaloFaultProxy::start(p_sf1, p_sf1).await;

        let name = "halo-h1-row4-sf";
        let ob = h_sf1.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: quic\nudp-relay-mode: auto\nudp-handoff-drain-ms: 300\nudp-reprobe-ms: 400\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        relay.send_to(b"SF-WARM", &target).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"SF-WARM");

        drive_udp_to_fallback(&proxy, name, &relay, &target, "SF").await;
        let snap_sf = find_halo_pool_snap(name).unwrap();
        assert_eq!(snap_sf["udpSessions"][0]["kind"], "quic_stream");
        let cid1 = snap_sf["udpSessions"][0]["quicConnId"].as_u64().unwrap();

        // Point proxy at fresh QUIC server p_sf2 and shut down p_sf1 -> triggers shared-fate close!
        proxy.set_udp_upstream(p_sf2);
        proxy.set_udp_mode(TEST_UDP_PASS);
        h_sf1.shutdown().await;
        tokio::time::sleep(Duration::from_millis(60)).await;

        let pkt_rb = make_udp_pkt("SF-REBUILT-OK:", 120);
        relay.send_to(&pkt_rb, &target).await.unwrap();
        let dl = Instant::now() + Duration::from_secs(3);
        let mut got_rb = false;
        while Instant::now() < dl {
            let rem = dl.saturating_duration_since(Instant::now());
            let (n, _) = tokio::time::timeout(rem, relay.recv_from(&mut buf))
                .await
                .expect("shared-fate rebuild must deliver echo on new QuicConn")
                .unwrap();
            if buf[..n].starts_with(b"SF-REBUILT-OK:") {
                got_rb = true;
                break;
            }
        }
        assert!(got_rb, "missing echo after shared-fate QUIC rebuild");
        let snap_after = find_halo_pool_snap(name).unwrap();
        let cid2 = snap_after["udpSessions"][0]["quicConnId"].as_u64().unwrap();
        assert_ne!(
            cid2, cid1,
            "shared-fate rebuild must allocate a new QuicConn"
        );
        assert_eq!(snap_after["udpSessions"][0]["state"], "primary");
        assert!(
            snap_after["udpSessions"][0]["transitions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["reason"] == "quic-shared-fate-rebuild"),
            "missing quic-shared-fate-rebuild transition: {snap_after}"
        );

        // Shut down h_sf2 with NO replacement -> rebuild must fail with clear error (no hang)
        proxy.set_udp_mode(TEST_UDP_DROP_ALL);
        h_sf2.shutdown().await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        let rx_err = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf)).await;
        assert!(
            matches!(rx_err, Ok(Err(_)) | Err(_)),
            "dead server must not hang/succeed"
        );

        proxy.stop();
    }

    // ---- Row 5b: Concurrent cancel during handoff -> 0 duplicates, 0 hangs ----
    {
        let p_c = free_port();
        let h_c = start_halo_single_listener(p_c, &pw, "auto").await;
        let proxy = SplitHaloFaultProxy::start(p_c, p_c).await;
        let name = "halo-h1-row5b-cancel";
        let ob = h_c.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 200\nudp-handoff-drain-ms: 300\nudp-reprobe-ms: 400\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        relay.send_to(b"C-WARM", &target).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"C-WARM");

        let cancel = CancellationToken::new();
        let (r_tx, r_rx, t_tx, c_rx) =
            (relay.clone(), relay.clone(), target.clone(), cancel.clone());
        let recv_handle = tokio::spawn(async move {
            let mut b = [0u8; 2048];
            let mut seen = HashSet::new();
            let mut dups = 0u32;
            loop {
                let res = tokio::select! {
                    _ = c_rx.cancelled() => break,
                    r = r_rx.recv_from(&mut b) => r,
                };
                let Ok((n, _)) = res else { break };
                let s = String::from_utf8_lossy(&b[..n.min(16)]).into_owned();
                if !seen.insert(s) {
                    dups += 1;
                }
            }
            dups
        });
        proxy.set_udp_mode(TEST_UDP_DROP35);
        for i in 0u32..45 {
            let pkt = make_udp_pkt(&format!("CSEQ:{i:04}:"), 220);
            let _ = r_tx.send_to(&pkt, &t_tx).await;
            if i == 30 {
                proxy.set_udp_mode(TEST_UDP_PASS);
            }
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
        cancel.cancel();
        let dups = tokio::time::timeout(Duration::from_secs(2), recv_handle)
            .await
            .expect("cancelled receiver must exit promptly")
            .unwrap();
        assert_eq!(
            dups, 0,
            "at-most-once submission must produce 0 duplicate echoes"
        );
        drop(r_tx);
        drop(relay);
        proxy.stop();
        h_c.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_h2_multi_relay_isolation_two_cycle_recovery_and_forced_modes() {
    use fletch::transport::{
        h2::encode_h3_response_headers,
        halo::{decode_halo_quic_dgram, encode_halo_quic_dgrams},
    };
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::time::Instant;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();
    let udp_echo = start_udp_echo_server().await;
    let target = TargetAddr::Ip(udp_echo);
    let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let mut buf = [0u8; 2048];

    // ---- (1) Tracker edge cases: u16 wraparound (65530..=25), duplicates, low-freq & >5s silence ----
    {
        let mock_port = free_port();
        let q_ep = build_mock_halo_quic_endpoint(mock_port);
        let (sd_m, ep_m) = (bg_sd.clone(), q_ep.clone());
        tokio::spawn(async move {
            let inc = tokio::select! {
                _ = sd_m.cancelled() => return,
                r = ep_m.accept() => match r {
                    Some(i) => i,
                    None => return,
                }
            };
            let Ok(conn) = inc.await else { return };
            let c_auth = conn.clone();
            tokio::spawn(async move {
                if let Ok((mut send, mut recv)) = c_auth.accept_bi().await {
                    let mut tmp = [0u8; 1024];
                    let _ = recv.read(&mut tmp).await;
                    let resp = encode_h3_response_headers("200", &[]);
                    let _ = send.write_all(&resp).await;
                    let _ = send.finish();
                }
            });
            // Wait for 1 trigger packet to capture aid, then emit controlled PID sequence
            let first = tokio::select! {
                _ = sd_m.cancelled() => return,
                r = conn.read_datagram() => match r {
                    Ok(d) => d,
                    Err(_) => return,
                }
            };
            let Some((aid, _, _, _, _, _)) = decode_halo_quic_dgram(&first) else {
                return;
            };
            let send_pid = |pid: u16, tag: &str| {
                if let Ok(pkts) = encode_halo_quic_dgrams(tag.as_bytes(), aid, pid, None, 1200) {
                    for p in pkts {
                        let _ = conn.send_datagram(p);
                    }
                }
            };
            // Wraparound 65530..=65535 -> 0..=25 with duplicates & benign reorder (12, 10, 11)
            let seq: Vec<u16> = vec![
                65530, 65531, 65532, 65532, 65533, 65534, 65535, 0, 1, 2, 0, 3, 4, 5, 6, 7, 8, 9,
                12, 10, 11, 10, 65535, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
            ];
            for pid in seq {
                send_pid(pid, &format!("WRAP:{pid}"));
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            // Low-frequency clean traffic (6 packets spaced 150ms apart)
            for pid in 26u16..=31 {
                tokio::time::sleep(Duration::from_millis(150)).await;
                send_pid(pid, &format!("LOWF:{pid}"));
            }
            // >5s silence then 22 clean packets
            tokio::time::sleep(Duration::from_millis(5_150)).await;
            for pid in 32u16..=53 {
                send_pid(pid, &format!("SIL:{pid}"));
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            sd_m.cancelled().await;
        });

        let dummy_h = ServerTestHarness::start("mode: direct\n").await;
        let name = "halo-h2-edge";
        let ob = dummy_h.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {mock_port}\npassword: \"{pw}\"\nnetwork: auto\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
        ));
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        relay.send_to(b"START-EDGE", &target).await.unwrap();
        let dl = Instant::now() + Duration::from_secs(10);
        let mut saw_final = false;
        while Instant::now() < dl {
            let rem = dl.saturating_duration_since(Instant::now());
            let (n, _) = tokio::time::timeout(rem, relay.recv_from(&mut buf))
                .await
                .expect("edge tracker test timed out")
                .unwrap();
            if &buf[..n] == b"SIL:53" {
                saw_final = true;
                break;
            }
        }
        assert!(
            saw_final,
            "did not receive final post-silence packet SIL:53"
        );
        let snap = find_halo_pool_snap(name).unwrap();
        assert_eq!(
            snap["quicHealthState"], "healthy",
            "wraparound/dups/low-freq/>5s silence must cause 0 false degradation: {snap}"
        );
        assert_eq!(snap["udpSessions"][0]["state"], "primary");
        q_ep.close(0u32.into(), b"done");
        dummy_h.shutdown().await;
    }

    let p_srv = free_port();
    let h_srv = start_halo_single_listener(p_srv, &pw, "auto").await;

    // ---- (2) 2 sibling relays sharing 1 QuicConn under 35% loss across >=2 reprobe cycles ----
    {
        let proxy = SplitHaloFaultProxy::start(p_srv, p_srv).await;
        let name = "halo-h2-sib";
        let ob = h_srv.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 250\nudp-handoff-drain-ms: 250\nudp-reprobe-ms: 300\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        // Dial r1 and r2 back-to-back so both attach to the same QuicConn
        let r1 = ob.dial_udp(&meta).await.unwrap().conn;
        let r2 = ob.dial_udp(&meta).await.unwrap().conn;
        for (tag, r) in [("S1W", &r1), ("S2W", &r2)] {
            r.send_to(tag.as_bytes(), &target).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), r.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], tag.as_bytes());
        }
        let s0 = find_halo_pool_snap(name).unwrap();
        let sess = s0["udpSessions"].as_array().unwrap();
        assert_eq!(sess.len(), 2);
        assert_eq!(
            sess[0]["quicConnId"], sess[1]["quicConnId"],
            "sibling relays must share 1 QuicConn: {s0}"
        );

        // Drive into Fallback under 35% UDP drop
        drive_udp_to_fallback(&proxy, name, &r1, &target, "SIB1").await;
        r2.send_to(&make_udp_pkt("SIB2-SW:", 120), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(100), r2.recv_from(&mut buf)).await;
        let s_fb = find_halo_pool_snap(name).unwrap();
        assert_eq!(s_fb["udpSessions"][0]["state"], "fallback");
        assert_eq!(s_fb["udpSessions"][1]["state"], "fallback");

        // Keep 35% drop active across >=2 reprobe cycles (~1.6s) while both relays send concurrently
        let stop_sib = Arc::new(AtomicBool::new(false));
        let concurrent_probers_max = Arc::new(AtomicU32::new(0));
        let (st_m, cpm_m) = (stop_sib.clone(), concurrent_probers_max.clone());
        let mon = tokio::spawn(async move {
            while !st_m.load(Ordering::Relaxed) {
                if let Some(s) = find_halo_pool_snap(name) {
                    if let Some(arr) = s["udpSessions"].as_array() {
                        let p = arr
                            .iter()
                            .filter(|x| x["state"] == "probing_primary")
                            .count() as u32;
                        cpm_m.fetch_max(p, Ordering::Relaxed);
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let run_sib = |r: Arc<dyn fletch::proxy::PacketRelay>,
                       t: TargetAddr,
                       prefix: &'static str,
                       stop: Arc<AtomicBool>| {
            tokio::spawn(async move {
                let mut b = [0u8; 2048];
                let mut seq = 0u32;
                while !stop.load(Ordering::Relaxed) {
                    seq += 1;
                    let pkt = make_udp_pkt(&format!("{prefix}:{seq:04}:"), 220);
                    let _ = r.send_to(&pkt, &t).await;
                    let _ =
                        tokio::time::timeout(Duration::from_millis(12), r.recv_from(&mut b)).await;
                    tokio::time::sleep(Duration::from_millis(3)).await;
                }
            })
        };
        let t1 = run_sib(r1.clone(), target.clone(), "SR1", stop_sib.clone());
        let t2 = run_sib(r2.clone(), target.clone(), "SR2", stop_sib.clone());
        tokio::time::sleep(Duration::from_millis(1_900)).await;
        stop_sib.store(true, Ordering::Relaxed);
        let _ = tokio::join!(mon, t1, t2);

        assert!(
            concurrent_probers_max.load(Ordering::Relaxed) <= 1,
            "at most 1 sibling relay may probe a shared QuicConn concurrently"
        );
        let s_end = find_halo_pool_snap(name).unwrap();
        let arr = s_end["udpSessions"].as_array().unwrap();
        let total_probes: u64 = arr
            .iter()
            .map(|x| x["probeAttempts"].as_u64().unwrap_or(0))
            .sum();
        let max_bo: u64 = arr
            .iter()
            .map(|x| x["reprobeBackoffMs"].as_u64().unwrap_or(0))
            .max()
            .unwrap_or(0);
        let false_recoveries: usize = arr
            .iter()
            .flat_map(|x| x["transitions"].as_array().into_iter().flatten())
            .filter(|t| {
                matches!(
                    t["reason"].as_str(),
                    Some("probe-recovered" | "conn-recovered")
                )
            })
            .count();
        assert_eq!(
            false_recoveries, 0,
            "0 false probe-recovered/conn-recovered transitions allowed while TEST_UDP_DROP35 is active: {s_end}"
        );
        assert!(
            total_probes >= 2,
            "expected >=2 reprobe cycles across siblings, got {total_probes}: {s_end}"
        );
        assert!(
            max_bo >= 600,
            "failed reprobe must exponentially back off (>=600ms), got {max_bo}: {s_end}"
        );
        proxy.stop();
    }

    // ---- (3) >=2 full Normal -> Loss -> Recover -> Loss -> Recover cycles ----
    {
        let proxy = SplitHaloFaultProxy::start(p_srv, p_srv).await;
        let name = "halo-h2-cycles";
        let ob = h_srv.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 200\nudp-handoff-drain-ms: 250\nudp-reprobe-ms: 300\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        relay.send_to(b"CYC-WARM", &target).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"CYC-WARM");

        for cyc in 1u32..=2 {
            drive_udp_to_fallback(&proxy, name, &relay, &target, &format!("CYC{cyc}L")).await;
            // Verify clean 5/5 delivery in Fallback while 35% UDP drop is active
            for k in 0u32..5 {
                let tag = format!("CYC{cyc}FB:{k}:");
                let pkt = make_udp_pkt(&tag, 180);
                relay.send_to(&pkt, &target).await.unwrap();
                let dl = Instant::now() + Duration::from_secs(2);
                let mut ok = false;
                while Instant::now() < dl {
                    let rem = dl.saturating_duration_since(Instant::now());
                    let (n, _) = tokio::time::timeout(rem, relay.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                    if buf[..n].starts_with(tag.as_bytes()) {
                        ok = true;
                        break;
                    }
                }
                assert!(ok, "cycle {cyc} fallback lost pkt {k}");
            }

            // Recover link -> probe -> promote to Primary
            proxy.set_udp_mode(TEST_UDP_PASS);
            tokio::time::sleep(Duration::from_millis(380)).await;
            let mut recovered = false;
            for i in 0u32..36 {
                let pkt = make_udp_pkt(&format!("CYC{cyc}R:{i:02}:"), 220);
                relay.send_to(&pkt, &target).await.unwrap();
                let _ = tokio::time::timeout(Duration::from_millis(25), relay.recv_from(&mut buf))
                    .await;
                if find_halo_pool_snap(name)
                    .and_then(|p| {
                        p["udpSessions"][0]["state"]
                            .as_str()
                            .map(|s| s == "primary")
                    })
                    .unwrap_or(false)
                {
                    recovered = true;
                    break;
                }
            }
            assert!(
                recovered,
                "cycle {cyc} failed to recover back to Primary: {:?}",
                find_halo_pool_snap(name)
            );
        }

        let snap_cyc = find_halo_pool_snap(name).unwrap();
        let trs = snap_cyc["udpSessions"][0]["transitions"]
            .as_array()
            .unwrap();
        let n_p2f = trs
            .iter()
            .filter(|t| t["from"] == "primary" && t["to"] == "fallback")
            .count();
        let n_f2pr = trs
            .iter()
            .filter(|t| t["from"] == "fallback" && t["to"] == "probing_primary")
            .count();
        let n_pr2p = trs
            .iter()
            .filter(|t| {
                t["from"] == "probing_primary"
                    && t["to"] == "primary"
                    && t["reason"] == "probe-recovered"
            })
            .count();
        assert!(
            n_p2f >= 2 && n_f2pr >= 2 && n_pr2p >= 2,
            "expected >=2 full recovery cycles in transitions (p2f={n_p2f}, f2pr={n_f2pr}, pr2p={n_pr2p}): {snap_cyc}"
        );
        proxy.stop();
    }

    // ---- (4) All 4 mode combinations strictly obeying user config ----
    {
        let proxy = SplitHaloFaultProxy::start(p_srv, p_srv).await;

        // Mode 1: network: auto + udp-relay-mode: auto -> h2_stream fallback
        let ob_m1 = h_srv.outbound(&format!(
            "name: halo-h2-m1\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nudp-relay-mode: auto\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let r_m1 = ob_m1.dial_udp(&meta).await.unwrap().conn;
        r_m1.send_to(b"M1W", &target).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), r_m1.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            find_halo_pool_snap("halo-h2-m1").unwrap()["udpSessions"][0]["kind"],
            "h2_stream"
        );

        // Mode 2: network: quic + udp-relay-mode: auto -> quic_stream fallback (0 H2 dials)
        let h2_before_m2 = halo_h2_dials_count();
        let ob_m2 = h_srv.outbound(&format!(
            "name: halo-h2-m2\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: quic\nudp-relay-mode: auto\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let r_m2 = ob_m2.dial_udp(&meta).await.unwrap().conn;
        r_m2.send_to(b"M2W", &target).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), r_m2.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        drive_udp_to_fallback(&proxy, "halo-h2-m2", &r_m2, &target, "M2").await;
        assert_eq!(
            find_halo_pool_snap("halo-h2-m2").unwrap()["udpSessions"][0]["kind"],
            "quic_stream"
        );
        assert_eq!(
            halo_h2_dials_count(),
            h2_before_m2,
            "network: quic + udp-relay-mode: auto must NEVER dial H2"
        );

        // Mode 3: forced udp-relay-mode: quic -> raw HaloQuicUdpRelay (never switches)
        let h2_before_m3 = halo_h2_dials_count();
        let ob_m3 = h_srv.outbound(&format!(
            "name: halo-h2-m3\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nudp-relay-mode: quic\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        proxy.set_udp_mode(TEST_UDP_PASS);
        let r_m3 = ob_m3.dial_udp(&meta).await.unwrap().conn;
        r_m3.send_to(b"M3W", &target).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), r_m3.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(
            find_halo_pool_snap("halo-h2-m3").unwrap()["udpSessions"]
                .as_array()
                .unwrap()
                .is_empty(),
            "forced udp-relay-mode: quic must use raw HaloQuicUdpRelay without adaptive wrapper"
        );
        assert_eq!(halo_h2_dials_count(), h2_before_m3);

        // Mode 4: forced udp-relay-mode: stream -> immediate H2 stream even under UDP DropAll
        proxy.set_udp_mode(TEST_UDP_DROP_ALL);
        let h2_before_m4 = halo_h2_dials_count();
        let ob_m4 = h_srv.outbound(&format!(
            "name: halo-h2-m4\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nudp-relay-mode: stream\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let r_m4 = ob_m4.dial_udp(&meta).await.unwrap().conn;
        assert!(
            halo_h2_dials_count() > h2_before_m4,
            "forced udp-relay-mode: stream must immediately dial H2 stream"
        );
        r_m4.send_to(b"M4-STREAM-ONLY", &target).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), r_m4.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"M4-STREAM-ONLY");

        proxy.stop();
    }

    bg_sd.cancel();
    h_srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_h3_per_target_n6_default_timer_and_fragment_delivery_accounting() {
    use bytes::{Buf, BytesMut};
    use fletch::transport::{
        h2::encode_h3_response_headers,
        halo::{
            decode_halo_quic_dgram, decode_halo_stream_udp, encode_halo_quic_dgrams,
            encode_halo_stream_udp, HaloTelemetry, FRAME_FIN, FRAME_HDR_LEN, FRAME_UDP_DGRAM,
        },
    };
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::time::Instant;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();
    let udp_echo_a = start_udp_echo_server().await;
    let udp_echo_b = start_udp_echo_server().await;
    let ta = TargetAddr::Ip(udp_echo_a);
    let tb = TargetAddr::Ip(udp_echo_b);
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let dummy_h = ServerTestHarness::start("mode: direct\n").await;

    // ---- Part 1: Fragment delivery accounting, dedup, timeout & post-reassembly PID loss ----
    {
        let mock_frag_port = free_port();
        let q_ep = build_mock_halo_quic_endpoint(mock_frag_port);
        let (sd_f, ep_f) = (bg_sd.clone(), q_ep.clone());
        let step_notify = Arc::new(tokio::sync::Notify::new());
        let step_srv = step_notify.clone();
        tokio::spawn(async move {
            let inc = tokio::select! {
                _ = sd_f.cancelled() => return,
                r = ep_f.accept() => match r {
                    Some(i) => i,
                    None => return,
                }
            };
            let Ok(conn) = inc.await else { return };
            let c_auth = conn.clone();
            tokio::spawn(async move {
                if let Ok((mut send, mut recv)) = c_auth.accept_bi().await {
                    let mut tmp = [0u8; 1024];
                    let _ = recv.read(&mut tmp).await;
                    let resp = encode_h3_response_headers("200", &[]);
                    let _ = send.write_all(&resp).await;
                    let _ = send.finish();
                }
            });
            let first = match conn.read_datagram().await {
                Ok(d) => d,
                Err(_) => return,
            };
            let Some((aid, _, _, _, _, payload)) = decode_halo_quic_dgram(&first) else {
                return;
            };
            // Echo warmup pid=1
            for p in encode_halo_quic_dgrams(payload, aid, 1, None, 1200).unwrap() {
                let _ = conn.send_datagram(p);
            }
            step_srv.notified().await;

            // (i) Drop 1-of-3 fragments for pid=100 (send only fid 0 and 1, drop fid 2)
            let big1 = vec![0xA1u8; 700];
            let frags100 = encode_halo_quic_dgrams(&big1, aid, 100, None, 300).unwrap();
            assert_eq!(
                frags100.len(),
                3,
                "expected 3 fragments for 700B @ max_dgram=300"
            );
            let _ = conn.send_datagram(frags100[0].clone());
            let _ = conn.send_datagram(frags100[1].clone());
            step_srv.notified().await;

            // (ii) Reordered + duplicate fragments for pid=101: fid 2, 0, dup(2), 1, dup(0), dup(2)
            let big2 = vec![0xB2u8; 700];
            let frags101 = encode_halo_quic_dgrams(&big2, aid, 101, None, 300).unwrap();
            assert_eq!(frags101.len(), 3);
            for idx in [2usize, 0, 2, 1, 0, 2] {
                let _ = conn.send_datagram(frags101[idx].clone());
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            step_srv.notified().await;

            // (iv) 48 consecutive 3-frag packets dropping fid=2 on 35% of PIDs -> must demote QUIC!
            let big3 = vec![0xC3u8; 700];
            for i in 0u16..48 {
                let pid = 200 + i;
                let frags = encode_halo_quic_dgrams(&big3, aid, pid, None, 300).unwrap();
                assert_eq!(frags.len(), 3);
                let drop_third = matches!(i % 20, 0 | 3 | 6 | 9 | 11 | 14 | 17);
                let _ = conn.send_datagram(frags[0].clone());
                let _ = conn.send_datagram(frags[1].clone());
                if !drop_third {
                    let _ = conn.send_datagram(frags[2].clone());
                }
                tokio::time::sleep(Duration::from_millis(3)).await;
            }
            sd_f.cancelled().await;
        });

        let name = "halo-h3-frag";
        let ob = dummy_h.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {mock_frag_port}\npassword: \"{pw}\"\nnetwork: auto\nudp-relay-mode: quic\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
        ));
        let meta = Metadata::from_target(Network::Udp, "Test", None, ta.clone());
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        let mut buf = [0u8; 2048];

        relay.send_to(b"FRAG-WARM", &ta).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"FRAG-WARM");

        let tel = HaloTelemetry::global();
        let snap_udp = || {
            let u = &tel.sessions_json()["udp"];
            (
                u["dgramsRx"].as_u64().unwrap(),
                u["pidsSeen"].as_u64().unwrap(),
                u["fragsReassembled"].as_u64().unwrap(),
                u["fragTimeouts"].as_u64().unwrap(),
                u["dgramsDelivered"].as_u64().unwrap(),
            )
        };
        let (rx0, pids0, reasm0, tout0, deliv0) = snap_udp();

        // Step (i): 2-of-3 incomplete packet -> 0 delivered, 1 distinct pid seen, 2 dgramsRx
        step_notify.notify_one();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), relay.recv_from(&mut buf))
                .await
                .is_err(),
            "incomplete 2-of-3 fragmented packet must NOT be delivered"
        );
        let (rx1, pids1, reasm1, _, deliv1) = snap_udp();
        assert_eq!(rx1 - rx0, 2, "expected 2 wire fragments in dgramsRx");
        assert_eq!(pids1 - pids0, 1, "expected 1 distinct PID in pidsSeen");
        assert_eq!(
            reasm1 - reasm0,
            0,
            "incomplete packet must not increment fragsReassembled"
        );
        assert_eq!(
            deliv1 - deliv0,
            0,
            "incomplete packet must have dgramsDelivered == 0"
        );

        // Step (ii): reordered + duplicate 3-frag packet -> delivered exactly ONCE, 0 duplicates
        step_notify.notify_one();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .expect("reordered 3-frag packet must reassemble")
            .unwrap();
        assert_eq!(n, 700);
        assert!(buf[..n].iter().all(|&b| b == 0xB2));
        assert!(
            tokio::time::timeout(Duration::from_millis(180), relay.recv_from(&mut buf))
                .await
                .is_err(),
            "duplicate fragments must produce 0 duplicate deliveries"
        );
        let (_, pids2, reasm2, _, deliv2) = snap_udp();
        assert_eq!(
            pids2 - pids0,
            2,
            "pidsSeen must count only 2 distinct PIDs (100 & 101)"
        );
        assert_eq!(reasm2 - reasm0, 1, "fragsReassembled must equal 1");
        assert_eq!(deliv2 - deliv0, 1, "dgramsDelivered must equal 1");

        // Step (iii): wait for incomplete pid=100 to expire (>5s) -> fragTimeouts == 1
        let tout_dl = Instant::now() + Duration::from_secs(8);
        let mut timed_out = false;
        while Instant::now() < tout_dl {
            let (_, _, _, t_now, _) = snap_udp();
            if t_now - tout0 >= 1 {
                timed_out = true;
                assert_eq!(
                    t_now - tout0,
                    1,
                    "late duplicates of completed pid=101 must not spawn bogus extra timeout"
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        assert!(
            timed_out,
            "incomplete 2-of-3 packet must increment fragTimeouts after 5s"
        );

        // Step (iv): 35% drop of 3rd fragment across 40 PIDs -> post-reassembly tracker MUST demote QUIC!
        step_notify.notify_one();
        let dem_dl = Instant::now() + Duration::from_secs(3);
        let mut demoted = false;
        while Instant::now() < dem_dl {
            if let Some(p) = find_halo_pool_snap(name) {
                if p["quicHealthState"] == "demoted" && p["quicDemoteReason"] == "quic-udp-pid-loss"
                {
                    demoted = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            demoted,
            "dropping 1-of-3 fragments on 35% of PIDs must trigger post-reassembly quic-udp-pid-loss: {:?}",
            find_halo_pool_snap(name)
        );
        q_ep.close(0u32.into(), b"done");
    }

    // ---- Part 2: Per-target N6 (A & B sharing 1 conn; B healthy, only A swept) on REAL 15s default timer ----
    let quic_n6_fut = async {
        let mock_q_port = free_port();
        let q_ep = build_mock_halo_quic_endpoint(mock_q_port);
        let dropped_compact_a = Arc::new(AtomicU32::new(0));
        let dropped_first_refresh_a = Arc::new(AtomicBool::new(false));
        let recovered_a = Arc::new(AtomicBool::new(false));
        let (sd_q, ep_q, dc_a, dfr_a, rec_a) = (
            bg_sd.clone(),
            q_ep.clone(),
            dropped_compact_a.clone(),
            dropped_first_refresh_a.clone(),
            recovered_a.clone(),
        );
        let ta_srv = ta.clone();
        tokio::spawn(async move {
            let inc = tokio::select! {
                _ = sd_q.cancelled() => return,
                r = ep_q.accept() => match r {
                    Some(i) => i,
                    None => return,
                }
            };
            let Ok(conn) = inc.await else { return };
            let c_auth = conn.clone();
            tokio::spawn(async move {
                if let Ok((mut send, mut recv)) = c_auth.accept_bi().await {
                    let mut tmp = [0u8; 1024];
                    let _ = recv.read(&mut tmp).await;
                    let resp = encode_h3_response_headers("200", &[]);
                    let _ = send.write_all(&resp).await;
                    let _ = send.finish();
                }
            });
            let mut assocs: HashMap<u16, TargetAddr> = HashMap::new();
            let mut aid_a: Option<u16> = None;
            let mut echoed_a = 0u32;
            let mut swept_a = false;
            let mut next_pid = 1u16;
            loop {
                let raw = tokio::select! {
                    _ = sd_q.cancelled() => break,
                    r = conn.read_datagram() => match r {
                        Ok(d) => d,
                        Err(_) => break,
                    }
                };
                let Some((aid, _pid, _fid, _fc, opt_addr, payload)) = decode_halo_quic_dgram(&raw)
                else {
                    continue;
                };
                if let Some(a) = opt_addr {
                    if a == ta_srv {
                        aid_a = Some(aid);
                        if swept_a && !dfr_a.swap(true, Ordering::AcqRel) {
                            // Explicitly drop the 1st refresh packet for A to confirm immediate retry!
                            continue;
                        }
                        if swept_a {
                            rec_a.store(true, Ordering::Release);
                        }
                    }
                    assocs.insert(aid, a);
                }
                if assocs.contains_key(&aid) {
                    let pid = next_pid;
                    next_pid = next_pid.wrapping_add(1);
                    if let Ok(pkts) = encode_halo_quic_dgrams(payload, aid, pid, None, 1200) {
                        for p in pkts {
                            let _ = conn.send_datagram(p);
                        }
                    }
                    if Some(aid) == aid_a {
                        echoed_a += 1;
                        if echoed_a == 6 && !swept_a {
                            // Sweep ONLY target A while target B remains untouched!
                            assocs.remove(&aid);
                            swept_a = true;
                        }
                    }
                } else if Some(aid) == aid_a {
                    dc_a.fetch_add(1, Ordering::Relaxed);
                }
            }
        });

        let ob = dummy_h.outbound(&format!(
            "name: halo-h3-n6-quic\ntype: halo\nserver: 127.0.0.1\nport: {mock_q_port}\npassword: \"{pw}\"\nnetwork: quic\nudp-relay-mode: quic\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
        ));
        let meta = Metadata::from_target(Network::Udp, "Test", None, ta.clone());
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        let mut buf = [0u8; 512];

        // Warm A and B (6 packets each -> compact mode active, server sweeps ONLY A after #6)
        for i in 1u32..=6 {
            let ma = format!("QA:{i:02}");
            relay.send_to(ma.as_bytes(), &ta).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], ma.as_bytes());
            let mb = format!("QB:{i:02}");
            relay.send_to(mb.as_bytes(), &tb).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], mb.as_bytes());
        }

        // Real 15s default refresh timer: send continuously every 400ms to BOTH A and B
        let t_sweep = Instant::now();
        let mut a_recovered_at = None;
        let mut b_ok = 0u32;
        let mut b_sent = 0u32;
        for step in 7u32..=60 {
            let mb = format!("QB:{step:02}");
            let ma = format!("QA:{step:02}");
            relay.send_to(mb.as_bytes(), &tb).await.unwrap();
            b_sent += 1;
            relay.send_to(ma.as_bytes(), &ta).await.unwrap();

            let tick_dl = Instant::now() + Duration::from_millis(400);
            let mut got_b_this = false;
            while Instant::now() < tick_dl {
                let rem = tick_dl.saturating_duration_since(Instant::now());
                match tokio::time::timeout(rem, relay.recv_from(&mut buf)).await {
                    Ok(Ok((n, _))) => {
                        if &buf[..n] == mb.as_bytes() {
                            got_b_this = true;
                            b_ok += 1;
                        } else if buf[..n].starts_with(b"QA:") && a_recovered_at.is_none() {
                            a_recovered_at = Some(t_sweep.elapsed());
                        }
                    }
                    _ => break,
                }
            }
            assert!(
                got_b_this,
                "healthy target B must never drop on step {step}"
            );
            if a_recovered_at.is_some() {
                break;
            }
        }
        let rec_dt = a_recovered_at.expect("QUIC target A must recover on real 15s default timer");
        assert_eq!(
            b_ok, b_sent,
            "target B must remain 100% healthy while A recovers"
        );
        assert!(
            dropped_compact_a.load(Ordering::Relaxed) >= 5,
            "QUIC target A must observe compact drops while swept"
        );
        assert!(
            dropped_first_refresh_a.load(Ordering::Acquire),
            "test must have dropped 1st refresh packet for A"
        );
        assert!(recovered_a.load(Ordering::Acquire));
        // 15s refresh + 1 dropped refresh + 1 retry send_interval (400ms) + slack
        assert!(
            rec_dt <= Duration::from_millis(17_000),
            "QUIC N6 recovery after dropped 1st refresh took too long: {rec_dt:?}"
        );
        q_ep.close(0u32.into(), b"done");
    };

    let stream_n6_fut = async {
        let mock_s_port = free_port();
        let tls_cfg = build_rustls_server_config(&ServerTlsOptions {
            cert: None,
            key: None,
            self_signed: true,
            sni_hint: Some("localhost".into()),
            alpn: vec!["http/1.1".into()],
            workdir: std::path::PathBuf::from("."),
            reload_interval_secs: 0,
        })
        .unwrap();
        let acceptor = TlsAcceptor::from(tls_cfg);
        let ln = TcpListener::bind(("127.0.0.1", mock_s_port)).await.unwrap();
        let dropped_compact_a = Arc::new(AtomicU32::new(0));
        let recovered_a = Arc::new(AtomicBool::new(false));
        let (sd_s, dc_a, rec_a) = (
            bg_sd.clone(),
            dropped_compact_a.clone(),
            recovered_a.clone(),
        );
        let ta_srv = ta.clone();
        tokio::spawn(async move {
            let (tcp, _) = tokio::select! {
                _ = sd_s.cancelled() => return,
                r = ln.accept() => match r {
                    Ok(v) => v,
                    Err(_) => return,
                }
            };
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                return;
            };
            let mut rx = BytesMut::with_capacity(4096);
            let hdr_end = loop {
                if let Some(pos) = rx.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if tls.read_buf(&mut rx).await.unwrap_or(0) == 0 {
                    return;
                }
            };
            rx.advance(hdr_end);
            if tls
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                )
                .await
                .is_err()
            {
                return;
            }
            let _ = tls.flush().await;
            let mut assocs: HashMap<u16, TargetAddr> = HashMap::new();
            let mut aid_a: Option<u16> = None;
            let mut echoed_a = 0u32;
            let mut swept_a = false;
            let mut out = BytesMut::with_capacity(1024);
            loop {
                while rx.len() >= FRAME_HDR_LEN {
                    let flags = rx[0];
                    let ftype = rx[1];
                    let plen = u16::from_be_bytes([rx[2], rx[3]]) as usize;
                    let sid = u32::from_be_bytes([rx[4], rx[5], rx[6], rx[7]]);
                    let total = FRAME_HDR_LEN + plen;
                    if rx.len() < total {
                        break;
                    }
                    if ftype == FRAME_FIN {
                        return;
                    }
                    if ftype == FRAME_UDP_DGRAM {
                        let aid = sid as u16;
                        if let Some((opt_addr, payload)) =
                            decode_halo_stream_udp(flags, &rx[FRAME_HDR_LEN..total])
                        {
                            if let Some(a) = opt_addr {
                                if a == ta_srv {
                                    aid_a = Some(aid);
                                    if swept_a {
                                        rec_a.store(true, Ordering::Release);
                                    }
                                }
                                assocs.insert(aid, a);
                            }
                            if assocs.contains_key(&aid) {
                                out.clear();
                                if encode_halo_stream_udp(&mut out, aid, None, payload).is_ok() {
                                    let _ = tls.write_all(&out).await;
                                    let _ = tls.flush().await;
                                }
                                if Some(aid) == aid_a {
                                    echoed_a += 1;
                                    if echoed_a == 6 && !swept_a {
                                        assocs.remove(&aid);
                                        swept_a = true;
                                    }
                                }
                            } else if Some(aid) == aid_a {
                                dc_a.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    rx.advance(total);
                }
                let r = tokio::select! {
                    _ = sd_s.cancelled() => break,
                    res = tls.read_buf(&mut rx) => res,
                };
                if matches!(r, Ok(0) | Err(_)) {
                    break;
                }
            }
        });

        let ob = dummy_h.outbound(&format!(
            "name: halo-h3-n6-stream\ntype: halo\nserver: 127.0.0.1\nport: {mock_s_port}\npassword: \"{pw}\"\nnetwork: tcp\nudp-relay-mode: stream\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
        ));
        let meta = Metadata::from_target(Network::Udp, "Test", None, ta.clone());
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        let mut buf = [0u8; 512];

        for i in 1u32..=6 {
            let ma = format!("SA:{i:02}");
            relay.send_to(ma.as_bytes(), &ta).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], ma.as_bytes());
            let mb = format!("SB:{i:02}");
            relay.send_to(mb.as_bytes(), &tb).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], mb.as_bytes());
        }

        let t_sweep = Instant::now();
        let mut a_recovered_at = None;
        for step in 7u32..=60 {
            let mb = format!("SB:{step:02}");
            let ma = format!("SA:{step:02}");
            relay.send_to(mb.as_bytes(), &tb).await.unwrap();
            relay.send_to(ma.as_bytes(), &ta).await.unwrap();

            let tick_dl = Instant::now() + Duration::from_millis(400);
            let mut got_b_this = false;
            while Instant::now() < tick_dl {
                let rem = tick_dl.saturating_duration_since(Instant::now());
                match tokio::time::timeout(rem, relay.recv_from(&mut buf)).await {
                    Ok(Ok((n, _))) => {
                        if &buf[..n] == mb.as_bytes() {
                            got_b_this = true;
                        } else if buf[..n].starts_with(b"SA:") && a_recovered_at.is_none() {
                            a_recovered_at = Some(t_sweep.elapsed());
                        }
                    }
                    _ => break,
                }
            }
            assert!(
                got_b_this,
                "Stream-UDP healthy target B must never drop on step {step}"
            );
            if a_recovered_at.is_some() {
                break;
            }
        }
        let rec_dt =
            a_recovered_at.expect("Stream-UDP target A must recover on real 15s default timer");
        assert!(dropped_compact_a.load(Ordering::Relaxed) >= 5);
        assert!(recovered_a.load(Ordering::Acquire));
        assert!(
            rec_dt <= Duration::from_millis(16_500),
            "Stream-UDP N6 recovery took too long: {rec_dt:?}"
        );
    };

    tokio::join!(quic_n6_fut, stream_n6_fut);

    bg_sd.cancel();
    dummy_h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_j1_end_to_end_tun_session_continuity_any_vs_strict_source() {
    use fletch::inbound::tun::stack::{build_udp_ip_packet, parse_ip_packet, run_tun_stack};
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query},
        rr::{rdata::A, Name, RData, Record, RecordType},
    };
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr};
    use std::str::FromStr;
    use std::time::Instant;
    use tokio::net::UdpSocket;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();

    // 1. Remote Any-Source UDP Echo Server (delays "LATE:" packets by 120ms, logs observed (seq, peer))
    let any_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let any_addr = any_sock.local_addr().unwrap();
    let any_log: Arc<parking_lot::Mutex<Vec<(u32, SocketAddr)>>> =
        Arc::new(parking_lot::Mutex::new(Vec::new()));
    {
        let (s, log, sd) = (any_sock.clone(), any_log.clone(), bg_sd.clone());
        tokio::spawn(async move {
            let mut b = vec![0u8; 4096];
            loop {
                let (n, peer) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = s.recv_from(&mut b) => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let data = b[..n].to_vec();
                let text = String::from_utf8_lossy(&data);
                if let Some(rest) = text.strip_prefix("SEQ:") {
                    if let Some(num_s) = rest.split(':').next() {
                        if let Ok(seq) = num_s.parse::<u32>() {
                            log.lock().push((seq, peer));
                        }
                    }
                }
                let s2 = s.clone();
                if text.contains(":LATE:") {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        let _ = s2.send_to(&data, peer).await;
                    });
                } else {
                    let _ = s2.send_to(&data, peer).await;
                }
            }
        });
    }

    // 2. Remote Strict-First-Source UDP Echo Servers (one for AUTO, one for pinned mode)
    async fn spawn_strict_server(
        sd: CancellationToken,
    ) -> (
        SocketAddr,
        Arc<parking_lot::Mutex<Vec<(u32, SocketAddr, bool)>>>,
    ) {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
        let log: Arc<parking_lot::Mutex<Vec<(u32, SocketAddr, bool)>>> =
            Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (s, l) = (sock.clone(), log.clone());
        tokio::spawn(async move {
            let mut b = vec![0u8; 4096];
            let mut first_peer: Option<SocketAddr> = None;
            loop {
                let (n, peer) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = s.recv_from(&mut b) => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let fp = *first_peer.get_or_insert(peer);
                let accepted = peer == fp;
                let text = String::from_utf8_lossy(&b[..n]);
                if let Some(rest) = text.strip_prefix("SEQ:") {
                    if let Some(num_s) = rest.split(':').next() {
                        if let Ok(seq) = num_s.parse::<u32>() {
                            l.lock().push((seq, peer, accepted));
                        }
                    }
                }
                if accepted {
                    let _ = s.send_to(&b[..n], peer).await;
                }
            }
        });
        (addr, log)
    }
    let (strict_auto_addr, strict_auto_log) = spawn_strict_server(bg_sd.clone()).await;
    let (strict_pin_addr, strict_pin_log) = spawn_strict_server(bg_sd.clone()).await;

    // 3. Local mock DNS answering j1-any.test -> 127.0.0.1 for client TUN Fake-IP allocation
    let dns_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let dns_port = dns_sock.local_addr().unwrap().port();
    {
        let (s, sd) = (dns_sock.clone(), bg_sd.clone());
        tokio::spawn(async move {
            let mut b = [0u8; 2048];
            loop {
                let (n, peer) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = s.recv_from(&mut b) => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                if let Ok(req) = Message::from_vec(&b[..n]) {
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
                    if let Ok(w) = resp.to_vec() {
                        let _ = s.send_to(&w, peer).await;
                    }
                }
            }
        });
    }

    // 4. Real Halo Server + 2 SplitHaloFaultProxies (isolated for Any-Source and Strict-Source)
    let p_srv = free_port();
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let srv_yaml = format!(
        r#"mode: direct
hosts:
  j1-any.test: 127.0.0.1
listeners:
  - name: halo-j1-srv
    type: halo
    listen: 127.0.0.1
    port: {p_srv}
    password: "{pw}"
    network: auto
    self-signed: true
    servername: localhost
    udp: true
"#
    );
    let h_srv = ServerTestHarness::start(&srv_yaml).await;
    let proxy_any = SplitHaloFaultProxy::start(p_srv, p_srv).await;
    let proxy_strict = SplitHaloFaultProxy::start(p_srv, p_srv).await;

    // 5. Client Tunnel + in-memory TUN stack (Fake-IP 198.18.0.1/16 + direct IP)
    let cli_dir = tempfile::tempdir().unwrap();
    let cli_yaml = format!(
        r#"mixed-port: 0
mode: rule
log-level: silent
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - 127.0.0.1:{dns_port}
tun:
  enable: true
  device: J1 Mock TUN
  mtu: 1500
  dns-hijack:
    - any:53
proxies:
  - name: HALO-J1-ANY
    type: halo
    server: 127.0.0.1
    port: {}
    password: "{pw}"
    network: auto
    auto-cooldown-ms: 250
    udp-handoff-drain-ms: 2000
    udp-reprobe-ms: 300
    sni: localhost
    skip-cert-verify: true
    udp: true
  - name: HALO-J1-STRICT
    type: halo
    server: 127.0.0.1
    port: {}
    password: "{pw}"
    network: auto
    auto-cooldown-ms: 250
    udp-handoff-drain-ms: 2000
    udp-reprobe-ms: 300
    sni: localhost
    skip-cert-verify: true
    udp: true
  - name: HALO-J1-PINNED
    type: halo
    server: 127.0.0.1
    port: {p_srv}
    password: "{pw}"
    network: h2
    udp-relay-mode: stream
    sni: localhost
    skip-cert-verify: true
    udp: true
rules:
  - DOMAIN,j1-any.test,HALO-J1-ANY
  - DST-PORT,{},HALO-J1-PINNED
  - IP-CIDR,127.0.0.1/32,HALO-J1-STRICT,no-resolve
  - MATCH,DIRECT
"#,
        proxy_any.port,
        proxy_strict.port,
        strict_pin_addr.port(),
    );
    let cli_cfg = parse_and_validate_yaml(&cli_yaml).unwrap();
    let cli_tun = Tunnel::from_config(cli_cfg.clone(), cli_dir.path()).unwrap();
    let tun_sd = CancellationToken::new();
    let (to_stack_tx, to_stack_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(512);
    let (from_stack_tx, mut from_stack_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(512);
    tokio::spawn(run_tun_stack(
        cli_cfg.tun.clone(),
        cli_tun.clone(),
        to_stack_rx,
        from_stack_tx,
        tun_sd.clone(),
    ));

    let client_ip = Ipv4Addr::new(198, 18, 0, 1);

    // Hijack DNS query for j1-any.test -> Fake-IP
    let mut dns_req = Message::new();
    dns_req.set_id(0x4242);
    dns_req.set_message_type(MessageType::Query);
    dns_req.set_op_code(OpCode::Query);
    dns_req.set_recursion_desired(true);
    dns_req.add_query(Query::query(
        Name::from_str("j1-any.test.").unwrap(),
        RecordType::A,
    ));
    let dns_pkt = build_udp_ip_packet(
        SocketAddr::new(IpAddr::V4(client_ip), 50001),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
        &dns_req.to_vec().unwrap(),
    )
    .unwrap();
    to_stack_tx.send(dns_pkt).await.unwrap();
    let dns_reply_raw = tokio::time::timeout(Duration::from_secs(3), from_stack_rx.recv())
        .await
        .expect("TUN DNS hijack reply timeout")
        .unwrap();
    let dns_parsed = parse_ip_packet(&dns_reply_raw).unwrap();
    let dns_resp = Message::from_vec(&dns_parsed.payload[8..]).unwrap();
    let fake_ip = dns_resp
        .answers()
        .iter()
        .find_map(|r| match r.data() {
            Some(RData::A(a)) => Some(a.0),
            _ => None,
        })
        .expect("Fake-IP A record");
    assert_eq!(fake_ip.octets()[0], 198);
    assert_eq!(fake_ip.octets()[1], 18);

    // ---- Phase 1: Fake-IP + Any-Source Server across Primary -> Fallback (with 120ms delayed pre-switch response) -> Primary ----
    let app_src_any = SocketAddr::new(IpAddr::V4(client_ip), 44444);
    let fake_dst_any = SocketAddr::new(IpAddr::V4(fake_ip), any_addr.port());
    let mut tun_rx_any: Vec<(u32, SocketAddr, SocketAddr)> = Vec::new();
    async fn recv_one_tun(
        rx: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
        to: Duration,
    ) -> Option<(SocketAddr, SocketAddr, Vec<u8>)> {
        let raw = tokio::time::timeout(to, rx.recv()).await.ok()??;
        let p = parse_ip_packet(&raw)?;
        if p.proto != 17 || p.payload.len() < 8 {
            return None;
        }
        let sp = u16::from_be_bytes([p.payload[0], p.payload[1]]);
        let dp = u16::from_be_bytes([p.payload[2], p.payload[3]]);
        let body = p.payload[8..].to_vec();
        Some((
            SocketAddr::new(p.src_ip, sp),
            SocketAddr::new(p.dst_ip, dp),
            body,
        ))
    }

    // Pre-switch Primary (seq 1..=5)
    for seq in 1u32..=5 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:P1:"), 120);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_any, fake_dst_any, &body).unwrap())
            .await
            .unwrap();
        let (src, dst, rbody) = recv_one_tun(&mut from_stack_rx, Duration::from_secs(3))
            .await
            .expect("J1 pre-switch TUN UDP echo timeout");
        assert_eq!(src, fake_dst_any, "Fake-IP reverse src must match");
        assert_eq!(dst, app_src_any, "App dst 4-tuple must match");
        assert_eq!(rbody, body);
        tun_rx_any.push((seq, src, dst));
    }

    // Advance under 35% drop up to 28 packets (still Primary), then queue 120ms-delayed pre-switch SEQ:0034:LATE:
    proxy_any.set_udp_mode(TEST_UDP_DROP35);
    for seq in 6u32..=33 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:D1:"), 220);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_any, fake_dst_any, &body).unwrap())
            .await
            .unwrap();
        let _ = recv_one_tun(&mut from_stack_rx, Duration::from_millis(4)).await;
    }
    let late_body = make_udp_pkt("SEQ:0034:LATE:", 200);
    to_stack_tx
        .send(build_udp_ip_packet(app_src_any, fake_dst_any, &late_body).unwrap())
        .await
        .unwrap();
    // Rapid burst to trigger demotion (<10ms << 120ms)
    for seq in 35u32..=62 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:D2:"), 450);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_any, fake_dst_any, &body).unwrap())
            .await
            .unwrap();
        tokio::task::yield_now().await;
    }
    let dem_dl = Instant::now() + Duration::from_secs(3);
    let mut demoted_any = false;
    while Instant::now() < dem_dl {
        if find_halo_pool_snap("HALO-J1-ANY")
            .and_then(|p| p["quicHealthState"].as_str().map(|s| s == "demoted"))
            .unwrap_or(false)
        {
            demoted_any = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(demoted_any, "HALO-J1-ANY must demote under 35% drop");

    // Stop dropping so 120ms-delayed SEQ:0034 arrives cleanly while Fallback (H2) is active!
    proxy_any.set_udp_mode(TEST_UDP_PASS);
    let h2_before_j1 = halo_h2_dials_count();
    for seq in 63u32..=67 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:FB:"), 180);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_any, fake_dst_any, &body).unwrap())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut saw_late_34 = false;
    let mut fb_seqs_got = HashSet::new();
    let fb_dl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < fb_dl && (!saw_late_34 || fb_seqs_got.len() < 5) {
        if let Some((src, dst, rbody)) =
            recv_one_tun(&mut from_stack_rx, Duration::from_millis(200)).await
        {
            assert_eq!(
                src, fake_dst_any,
                "Fake-IP src must remain continuous across switch"
            );
            assert_eq!(
                dst, app_src_any,
                "App dst port must remain continuous across switch"
            );
            let text = String::from_utf8_lossy(&rbody);
            if text.starts_with("SEQ:0034:LATE:") {
                saw_late_34 = true;
            } else if let Some(rest) = text.strip_prefix("SEQ:") {
                if let Some(ns) = rest.split(':').next() {
                    if let Ok(n) = ns.parse::<u32>() {
                        if (63..=67).contains(&n) {
                            fb_seqs_got.insert(n);
                        }
                    }
                }
            }
        }
    }
    assert!(
        saw_late_34,
        "J1 Layer 1: 120ms-delayed pre-switch SEQ:0034 must arrive cleanly through TUN with Fake-IP fidelity"
    );
    assert_eq!(
        fb_seqs_got.len(),
        5,
        "J1 Layer 1: all 5 fallback packets must arrive through TUN"
    );
    assert!(
        halo_h2_dials_count() > h2_before_j1,
        "J1 Layer 2: H2 fallback must open"
    );
    assert_eq!(
        find_halo_pool_snap("HALO-J1-ANY").unwrap()["udpSessions"][0]["state"],
        "fallback"
    );

    // Recover Fallback -> Primary (Pass mode already active)
    tokio::time::sleep(Duration::from_millis(350)).await;
    let mut recovered_j1 = false;
    for seq in 68u32..=104 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:REC:"), 220);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_any, fake_dst_any, &body).unwrap())
            .await
            .unwrap();
        let _ = recv_one_tun(&mut from_stack_rx, Duration::from_millis(25)).await;
        if find_halo_pool_snap("HALO-J1-ANY")
            .and_then(|p| {
                p["udpSessions"][0]["state"]
                    .as_str()
                    .map(|s| s == "primary")
            })
            .unwrap_or(false)
        {
            recovered_j1 = true;
            break;
        }
    }
    assert!(
        recovered_j1,
        "J1 Layer 2: HALO-J1-ANY must recover to Primary"
    );
    // Send 3 post-recovery packets on Primary
    for seq in 105u32..=107 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:P2:"), 120);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_any, fake_dst_any, &body).unwrap())
            .await
            .unwrap();
        let dl = Instant::now() + Duration::from_secs(2);
        let mut got = false;
        while Instant::now() < dl {
            if let Some((src, dst, rbody)) =
                recv_one_tun(&mut from_stack_rx, Duration::from_millis(200)).await
            {
                assert_eq!(src, fake_dst_any);
                assert_eq!(dst, app_src_any);
                if rbody.starts_with(format!("SEQ:{seq:04}:P2:").as_bytes()) {
                    got = true;
                    break;
                }
            }
        }
        assert!(got, "J1 Layer 1: post-recovery seq {seq} missed");
    }

    // Assert Layer 3 (Any-Source Server observed remote (src_ip, src_port) per phase)
    let (any_port_p1, any_port_fb, any_port_p2) = {
        let lg = any_log.lock();
        let p1 = lg.iter().find(|&&(s, _)| s == 1).map(|&(_, a)| a).unwrap();
        let fb = lg.iter().find(|&&(s, _)| s == 65).map(|&(_, a)| a).unwrap();
        let p2 = lg
            .iter()
            .find(|&&(s, _)| s == 106)
            .map(|&(_, a)| a)
            .unwrap();
        (p1, fb, p2)
    };
    assert_ne!(
        any_port_fb.port(),
        any_port_p1.port(),
        "J1 Layer 3: cross-carrier QUIC->H2 fallback uses a distinct server egress UDP source port"
    );
    assert_eq!(
        any_port_p2.port(),
        any_port_p1.port(),
        "J1 Layer 3: recovery back to Primary QUIC reuses the original QUIC egress UDP socket"
    );

    // ---- Phase 2: Direct-IP + Strict-First-Source Server (AUTO boundary vs Pinned mitigation) ----
    while recv_one_tun(&mut from_stack_rx, Duration::from_millis(30))
        .await
        .is_some()
    {}
    let app_src_strict = SocketAddr::new(IpAddr::V4(client_ip), 44445);
    for seq in 1u32..=5 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:SP1:"), 120);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_strict, strict_auto_addr, &body).unwrap())
            .await
            .unwrap();
        let (src, dst, rbody) = recv_one_tun(&mut from_stack_rx, Duration::from_secs(3))
            .await
            .expect("J1 Strict pre-switch echo timeout");
        assert_eq!(src, strict_auto_addr);
        assert_eq!(dst, app_src_strict);
        assert_eq!(rbody, body);
    }
    proxy_strict.set_udp_mode(TEST_UDP_DROP35);
    let mut strict_fb = false;
    for seq in 6u32..=120 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:SD:"), 220);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_strict, strict_auto_addr, &body).unwrap())
            .await
            .unwrap();
        let _ = recv_one_tun(&mut from_stack_rx, Duration::from_millis(5)).await;
        if find_halo_pool_snap("HALO-J1-STRICT")
            .and_then(|p| {
                p["udpSessions"][0]["state"]
                    .as_str()
                    .map(|s| s == "fallback")
            })
            .unwrap_or(false)
        {
            strict_fb = true;
            break;
        }
    }
    assert!(
        strict_fb,
        "HALO-J1-STRICT must switch to Fallback under 35% drop"
    );
    // Send seq 200..=204 in Fallback (H2) -> Strict server MUST observe new port & drop (accepted == false)
    for seq in 200u32..=204 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:SFB:"), 120);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_strict, strict_auto_addr, &body).unwrap())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    // Recover back to Primary QUIC -> Strict server sees original first_peer again (accepted == true)!
    proxy_strict.set_udp_mode(TEST_UDP_PASS);
    tokio::time::sleep(Duration::from_millis(350)).await;
    let mut strict_rec = false;
    for seq in 300u32..=340 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:SREC:"), 220);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_strict, strict_auto_addr, &body).unwrap())
            .await
            .unwrap();
        let _ = recv_one_tun(&mut from_stack_rx, Duration::from_millis(25)).await;
        if find_halo_pool_snap("HALO-J1-STRICT")
            .and_then(|p| {
                p["udpSessions"][0]["state"]
                    .as_str()
                    .map(|s| s == "primary")
            })
            .unwrap_or(false)
        {
            strict_rec = true;
            break;
        }
    }
    assert!(strict_rec, "HALO-J1-STRICT must recover back to Primary");
    let body_after = make_udp_pkt("SEQ:0400:SP2:", 120);
    to_stack_tx
        .send(build_udp_ip_packet(app_src_strict, strict_auto_addr, &body_after).unwrap())
        .await
        .unwrap();
    let mut got_400 = false;
    let dl400 = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl400 {
        if let Some((src, dst, rbody)) =
            recv_one_tun(&mut from_stack_rx, Duration::from_millis(200)).await
        {
            assert_eq!(src, strict_auto_addr);
            assert_eq!(dst, app_src_strict);
            if rbody.starts_with(b"SEQ:0400:SP2:") {
                got_400 = true;
                break;
            }
        }
    }
    assert!(
        got_400,
        "Strict server must resume echoing once Primary QUIC recovers"
    );
    {
        let lg = strict_auto_log.lock();
        assert!(lg.iter().any(|&(s, _, ok)| s == 1 && ok));
        assert!(
            lg.iter().any(|&(s, _, ok)| (200..=204).contains(&s) && !ok),
            "J1 Layer 3: Strict-First-Source server must reject cross-carrier H2 egress port: {lg:?}"
        );
        assert!(lg.iter().any(|&(s, _, ok)| s == 400 && ok));
    }

    // Pinned carrier (udp-relay-mode: stream) on Strict-First-Source server -> 10/10 accepted from 1 port!
    let app_src_pin = SocketAddr::new(IpAddr::V4(client_ip), 44446);
    for seq in 1u32..=10 {
        let body = make_udp_pkt(&format!("SEQ:{seq:04}:PIN:"), 120);
        to_stack_tx
            .send(build_udp_ip_packet(app_src_pin, strict_pin_addr, &body).unwrap())
            .await
            .unwrap();
        let (src, dst, rbody) = recv_one_tun(&mut from_stack_rx, Duration::from_secs(3))
            .await
            .expect("J1 Pinned Strict echo timeout");
        assert_eq!(src, strict_pin_addr);
        assert_eq!(dst, app_src_pin);
        assert_eq!(rbody, body);
    }
    let pin_peers: HashSet<SocketAddr> = {
        let lg = strict_pin_log.lock();
        assert_eq!(lg.len(), 10);
        assert!(lg.iter().all(|&(_, _, ok)| ok));
        lg.iter().map(|&(_, p, _)| p).collect()
    };
    assert_eq!(
        pin_peers.len(),
        1,
        "J1 Layer 3: pinned udp-relay-mode: stream must preserve a single remote egress (ip, port)"
    );

    eprintln!(
        "[J1-E2E] Layer1(TUN FakeIP={fake_ip} late34={saw_late_34} fb5={}) Layer2(any_state={} strict_state={}) Layer3(any_ports={any_port_p1}->{any_port_fb}->{any_port_p2} pinned_unique_ports={})",
        fb_seqs_got.len(),
        find_halo_pool_snap("HALO-J1-ANY").unwrap()["udpSessions"][0]["state"],
        find_halo_pool_snap("HALO-J1-STRICT").unwrap()["udpSessions"][0]["state"],
        pin_peers.len(),
    );

    tun_sd.cancel();
    bg_sd.cancel();
    proxy_any.stop();
    proxy_strict.stop();
    h_srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_h2_v0190_idle_cancelled_and_dropped_probe_owner_takeover_and_recovery() {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::time::Instant;

    init_crypto_provider();
    let udp_echo = start_udp_echo_server().await;
    let target = TargetAddr::Ip(udp_echo);
    let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let p_srv = free_port();
    let h_srv = start_halo_single_listener(p_srv, &pw, "auto").await;
    let mut buf = [0u8; 2048];

    // ---- Sub-case 1: Idle probe owner stays alive & silent -> sibling takes over after 2s lease ----
    {
        let proxy = SplitHaloFaultProxy::start(p_srv, p_srv).await;
        let name = "halo-h2-v0190-idle";
        let ob = h_srv.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 250\nudp-handoff-drain-ms: 250\nudp-reprobe-ms: 300\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let r1 = ob.dial_udp(&meta).await.unwrap().conn;
        let r2 = ob.dial_udp(&meta).await.unwrap().conn;
        for (tag, r) in [("I1W", &r1), ("I2W", &r2)] {
            r.send_to(tag.as_bytes(), &target).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), r.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], tag.as_bytes());
        }
        let s0 = find_halo_pool_snap(name).unwrap();
        let sess0 = s0["udpSessions"].as_array().unwrap();
        assert_eq!(sess0.len(), 2);
        assert_eq!(
            sess0[0]["quicConnId"], sess0[1]["quicConnId"],
            "r1 and r2 must share 1 QuicConn: {s0}"
        );

        // 35% drop -> both r1 and r2 in fallback
        drive_udp_to_fallback(&proxy, name, &r1, &target, "I1D").await;
        r2.send_to(&make_udp_pkt("I2-SW:", 120), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r2.recv_from(&mut buf)).await;
        let s_fb = find_halo_pool_snap(name).unwrap();
        assert_eq!(s_fb["udpSessions"][0]["state"], "fallback");
        assert_eq!(s_fb["udpSessions"][1]["state"], "fallback");

        // Link recovers; wait past cooldown & reprobe backoff
        proxy.set_udp_mode(TEST_UDP_PASS);
        tokio::time::sleep(Duration::from_millis(420)).await;

        // r1 sends 1 packet entering probing_primary, then stays alive and completely silent
        r1.send_to(&make_udp_pkt("I1-PROBE-1:", 220), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r1.recv_from(&mut buf)).await;
        let s_p1 = find_halo_pool_snap(name).unwrap();
        assert_eq!(s_p1["udpSessions"][0]["state"], "probing_primary");
        assert_eq!(s_p1["udpSessions"][0]["probeAttempts"], 1);

        // Monitor concurrent probing_primary count while r2 sends 100 packets spaced 35ms apart
        let stop_mon = Arc::new(AtomicBool::new(false));
        let max_concurrent_probers = Arc::new(AtomicU32::new(0));
        let (sm, mcp) = (stop_mon.clone(), max_concurrent_probers.clone());
        let mon = tokio::spawn(async move {
            while !sm.load(Ordering::Relaxed) {
                if let Some(s) = find_halo_pool_snap(name) {
                    if let Some(arr) = s["udpSessions"].as_array() {
                        let cnt = arr
                            .iter()
                            .filter(|x| x["state"] == "probing_primary")
                            .count() as u32;
                        mcp.fetch_max(cnt, Ordering::Relaxed);
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });

        for i in 0u32..100 {
            let t_step = Instant::now();
            let pkt = make_udp_pkt(&format!("I2-ACT:{i:03}:"), 220);
            r2.send_to(&pkt, &target).await.unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(25), r2.recv_from(&mut buf)).await;
            let rem = Duration::from_millis(35).saturating_sub(t_step.elapsed());
            if !rem.is_zero() {
                tokio::time::sleep(rem).await;
            }
        }
        stop_mon.store(true, Ordering::Relaxed);
        let _ = mon.await;

        // (a) <= 1 concurrent probing_primary during the lease window
        assert!(
            max_concurrent_probers.load(Ordering::Relaxed) <= 1,
            "at most 1 concurrent probing_primary allowed on shared QuicConn"
        );

        let s_end = find_halo_pool_snap(name).unwrap();
        let arr_end = s_end["udpSessions"].as_array().unwrap();
        // (b) No stale probe owner left stuck in probing_primary(probeAttempts==1) + r1 expired
        assert!(
            arr_end
                .iter()
                .all(|s| s["state"] != "probing_primary" || s["probeAttempts"] != 1),
            "idle prober must not remain stuck in probing_primary: {s_end}"
        );
        let r1_trs = arr_end[0]["transitions"].as_array().unwrap();
        assert!(
            r1_trs.iter().any(|t| {
                t["from"] == "probing_primary"
                    && t["to"] == "fallback"
                    && t["reason"] == "probe-lease-expired"
            }),
            "r1 must record probing_primary -> fallback (probe-lease-expired): {s_end}"
        );
        // (c) Active sibling r2 fully recovered to primary
        assert_eq!(
            arr_end[1]["state"], "primary",
            "active sibling r2 must take over and recover primary: {s_end}"
        );

        // (d) Waking r1 afterwards promotes r1 cleanly via conn-recovered without disturbing r2
        for k in 0u32..3 {
            let tag = format!("I1-WAKE:{k}:");
            let pkt = make_udp_pkt(&tag, 140);
            r1.send_to(&pkt, &target).await.unwrap();
            let dl = Instant::now() + Duration::from_secs(2);
            let mut got = false;
            while Instant::now() < dl {
                let rem = dl.saturating_duration_since(Instant::now());
                let (n, _) = tokio::time::timeout(rem, r1.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                if buf[..n].starts_with(tag.as_bytes()) {
                    got = true;
                    break;
                }
            }
            assert!(got, "woken r1 missed packet {k}");
        }
        for k in 0u32..3 {
            let tag = format!("I2-STILL:{k}:");
            let pkt = make_udp_pkt(&tag, 140);
            r2.send_to(&pkt, &target).await.unwrap();
            let dl = Instant::now() + Duration::from_secs(2);
            let mut got = false;
            while Instant::now() < dl {
                let rem = dl.saturating_duration_since(Instant::now());
                let (n, _) = tokio::time::timeout(rem, r2.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                if buf[..n].starts_with(tag.as_bytes()) {
                    got = true;
                    break;
                }
            }
            assert!(got, "r2 disturbed after r1 wakeup on packet {k}");
        }
        let s_wake = find_halo_pool_snap(name).unwrap();
        let arr_wake = s_wake["udpSessions"].as_array().unwrap();
        assert_eq!(arr_wake[0]["state"], "primary");
        assert_eq!(arr_wake[1]["state"], "primary");
        assert!(
            arr_wake[0]["transitions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| {
                    t["from"] == "fallback"
                        && t["to"] == "primary"
                        && t["reason"] == "conn-recovered"
                }),
            "woken r1 must promote via conn-recovered: {s_wake}"
        );
        proxy.stop();
    }

    // ---- Sub-case 2: Dropped/closed prober immediate handover (<500ms) ----
    {
        let proxy = SplitHaloFaultProxy::start(p_srv, p_srv).await;
        let name = "halo-h2-v0190-drop";
        let ob = h_srv.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 250\nudp-handoff-drain-ms: 250\nudp-reprobe-ms: 300\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let r1 = ob.dial_udp(&meta).await.unwrap().conn;
        let r2 = ob.dial_udp(&meta).await.unwrap().conn;
        for (tag, r) in [("D1W", &r1), ("D2W", &r2)] {
            r.send_to(tag.as_bytes(), &target).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), r.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], tag.as_bytes());
        }
        let s0 = find_halo_pool_snap(name).unwrap();
        let sess0 = s0["udpSessions"].as_array().unwrap();
        assert_eq!(sess0.len(), 2);
        assert_eq!(sess0[0]["quicConnId"], sess0[1]["quicConnId"]);

        drive_udp_to_fallback(&proxy, name, &r1, &target, "D1D").await;
        r2.send_to(&make_udp_pkt("D2-SW:", 120), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r2.recv_from(&mut buf)).await;
        proxy.set_udp_mode(TEST_UDP_PASS);
        tokio::time::sleep(Duration::from_millis(420)).await;

        // r1 enters probing_primary, then immediately drops!
        r1.send_to(&make_udp_pkt("D1-PROBE:", 220), &target)
            .await
            .unwrap();
        assert_eq!(
            find_halo_pool_snap(name).unwrap()["udpSessions"][0]["state"],
            "probing_primary"
        );
        let t_drop = Instant::now();
        drop(r1);

        // r2 must take over immediately (<< 500ms, never waiting 2s!) and recover primary
        let mut takeover_dt = None;
        let mut r2_primary = false;
        for i in 0u32..40 {
            let pkt = make_udp_pkt(&format!("D2-TAKE:{i:02}:"), 220);
            r2.send_to(&pkt, &target).await.unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(25), r2.recv_from(&mut buf)).await;
            if let Some(s) = find_halo_pool_snap(name) {
                if let Some(st) = s["udpSessions"][0]["state"].as_str() {
                    if (st == "probing_primary" || st == "primary") && takeover_dt.is_none() {
                        takeover_dt = Some(t_drop.elapsed());
                    }
                    if st == "primary" {
                        r2_primary = true;
                        break;
                    }
                }
            }
        }
        let dt = takeover_dt.expect("r2 must take over probing after r1 drops");
        assert!(
            dt < Duration::from_millis(500),
            "dropped prober handover must happen immediately (<500ms), took {dt:?}"
        );
        assert!(
            r2_primary,
            "r2 must recover primary after taking over from dropped r1: {:?}",
            find_halo_pool_snap(name)
        );
        proxy.stop();
    }

    // ---- Sub-case 3: Un-paced zero-sleep coalesced bursts + quic-demoted expiry under 35% drop ----
    {
        let proxy = SplitHaloFaultProxy::start(p_srv, p_srv).await;
        let name = "halo-h2-v0190-burst";
        let ob = h_srv.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 250\nudp-handoff-drain-ms: 250\nudp-reprobe-ms: 300\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let r1 = ob.dial_udp(&meta).await.unwrap().conn;
        let r2 = ob.dial_udp(&meta).await.unwrap().conn;
        for (tag, r) in [("B1W", &r1), ("B2W", &r2)] {
            r.send_to(tag.as_bytes(), &target).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), r.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], tag.as_bytes());
        }
        let s0 = find_halo_pool_snap(name).unwrap();
        let sess0 = s0["udpSessions"].as_array().unwrap();
        assert_eq!(sess0.len(), 2);
        assert_eq!(sess0[0]["quicConnId"], sess0[1]["quicConnId"]);

        // Drive r1 into fallback under 35% drop; r2 switches via quic-demoted
        drive_udp_to_fallback(&proxy, name, &r1, &target, "B1D").await;
        r2.send_to(&make_udp_pkt("B2-SW:", 120), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r2.recv_from(&mut buf)).await;
        let s_fb = find_halo_pool_snap(name).unwrap();
        assert_eq!(s_fb["udpSessions"][0]["state"], "fallback");
        assert_eq!(s_fb["udpSessions"][1]["state"], "fallback");

        // Drain echoes concurrently while blasting zero-sleep 220B bursts across cooldown expiry
        let drain_sd = CancellationToken::new();
        let spawn_drain = |r: Arc<dyn fletch::proxy::PacketRelay>, sd: CancellationToken| {
            tokio::spawn(async move {
                let mut b = [0u8; 2048];
                loop {
                    tokio::select! {
                        biased;
                        _ = sd.cancelled() => break,
                        res = r.recv_from(&mut b) => {
                            if res.is_err() {
                                break;
                            }
                        }
                    }
                }
            })
        };
        let d1 = spawn_drain(r1.clone(), drain_sd.clone());
        let d2 = spawn_drain(r2.clone(), drain_sd.clone());

        for round in 0u32..2 {
            // Wait past both auto-cooldown-ms (250ms, triggering needs_canary) and reprobe (300ms)
            tokio::time::sleep(Duration::from_millis(360)).await;
            let blast = |r: Arc<dyn fletch::proxy::PacketRelay>,
                         t: TargetAddr,
                         tag: &'static str| async move {
                for i in 0u32..72 {
                    let pkt = make_udp_pkt(&format!("{tag}:{round}:{i:03}:"), 220);
                    let _ = r.send_to(&pkt, &t).await;
                }
            };
            tokio::join!(
                blast(r1.clone(), target.clone(), "BR1"),
                blast(r2.clone(), target.clone(), "BR2"),
            );
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        for (tag, r) in [("B1-CHK:", &r1), ("B2-CHK:", &r2)] {
            let _ = r.send_to(&make_udp_pkt(tag, 220), &target).await;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        drain_sd.cancel();
        let _ = tokio::join!(d1, d2);

        let s_burst = find_halo_pool_snap(name).unwrap();
        let arr_b = s_burst["udpSessions"].as_array().unwrap();
        let total_probes: u64 = arr_b
            .iter()
            .map(|x| x["probeAttempts"].as_u64().unwrap_or(0))
            .sum();
        assert!(
            total_probes >= 1,
            "zero-sleep burst after cooldown expiry must attempt >=1 probe: {s_burst}"
        );
        for (idx, sess) in arr_b.iter().enumerate() {
            assert_ne!(
                sess["state"], "primary",
                "session {idx} must not falsely recover to primary under active TEST_UDP_DROP35: {s_burst}"
            );
        }
        let false_recoveries: usize = arr_b
            .iter()
            .flat_map(|x| x["transitions"].as_array().into_iter().flatten())
            .filter(|t| {
                matches!(
                    t["reason"].as_str(),
                    Some("probe-recovered" | "conn-recovered")
                )
            })
            .count();
        assert_eq!(
            false_recoveries, 0,
            "zero-sleep coalesced bursts under TEST_UDP_DROP35 must produce 0 probe-recovered/conn-recovered transitions: {s_burst}"
        );
        proxy.stop();
    }

    h_srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halo_h2_v0190_delta_weak_upgrade_last_arc_drop_barrier_and_no_poll_recovery() {
    use std::time::Instant;

    init_crypto_provider();
    let udp_echo = start_udp_echo_server().await;
    let target = TargetAddr::Ip(udp_echo);
    let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let p_srv = free_port();
    let h_srv = start_halo_single_listener(p_srv, &pw, "auto").await;
    let mut buf = [0u8; 2048];

    // ---- Part 1a: Concurrent unexpired-lease owner drop vs sibling send_to (no deadlock) ----
    {
        let proxy = SplitHaloFaultProxy::start(p_srv, p_srv).await;
        let name = "halo-h2-v0190-bar-unexp";
        let ob = h_srv.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 250\nudp-handoff-drain-ms: 250\nudp-reprobe-ms: 300\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let r1 = ob.dial_udp(&meta).await.unwrap().conn;
        let r2 = ob.dial_udp(&meta).await.unwrap().conn;
        for (tag, r) in [("BU1W", &r1), ("BU2W", &r2)] {
            r.send_to(tag.as_bytes(), &target).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), r.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], tag.as_bytes());
        }
        let s0 = find_halo_pool_snap(name).unwrap();
        let sess0 = s0["udpSessions"].as_array().unwrap();
        assert_eq!(sess0.len(), 2);
        assert_eq!(sess0[0]["quicConnId"], sess0[1]["quicConnId"]);

        drive_udp_to_fallback(&proxy, name, &r1, &target, "BU1D").await;
        r2.send_to(&make_udp_pkt("BU2-SW:", 120), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r2.recv_from(&mut buf)).await;
        proxy.set_udp_mode(TEST_UDP_PASS);
        tokio::time::sleep(Duration::from_millis(420)).await;

        r1.send_to(&make_udp_pkt("BU1-P:", 220), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r1.recv_from(&mut buf)).await;
        assert_eq!(
            find_halo_pool_snap(name).unwrap()["udpSessions"][0]["state"],
            "probing_primary"
        );

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let (b1, b2, r2_c, t_c) = (barrier.clone(), barrier, r2.clone(), target.clone());
        let t_drop = tokio::spawn(async move {
            b1.wait().await;
            drop(r1);
        });
        let t_r2 = tokio::spawn(async move {
            b2.wait().await;
            r2_c.send_to(&make_udp_pkt("BU2-HIT:", 220), &t_c).await
        });
        let (res_drop, res_r2) =
            tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(t_drop, t_r2) })
                .await
                .expect("concurrent drop(r1) + r2.send_to must never deadlock");
        res_drop.unwrap();
        res_r2.unwrap().unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r2.recv_from(&mut buf)).await;

        // After r1 dropped, r2 takes over probing immediately on its next send (if not already)
        r2.send_to(&make_udp_pkt("BU2-NEXT:", 220), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r2.recv_from(&mut buf)).await;
        let s_next = find_halo_pool_snap(name).unwrap();
        let arr_next = s_next["udpSessions"].as_array().unwrap();
        assert_eq!(arr_next.len(), 1, "dropped r1 must be pruned: {s_next}");
        assert!(
            matches!(
                arr_next[0]["state"].as_str(),
                Some("probing_primary" | "primary")
            ),
            "r2 must immediately enter probing_primary after r1 drop: {s_next}"
        );

        let mut r2_primary = arr_next[0]["state"] == "primary";
        for i in 0u32..40 {
            if r2_primary {
                break;
            }
            let pkt = make_udp_pkt(&format!("BU2-REC:{i:02}:"), 220);
            r2.send_to(&pkt, &target).await.unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(25), r2.recv_from(&mut buf)).await;
            if find_halo_pool_snap(name)
                .and_then(|s| {
                    s["udpSessions"][0]["state"]
                        .as_str()
                        .map(|v| v == "primary")
                })
                .unwrap_or(false)
            {
                r2_primary = true;
                break;
            }
        }
        assert!(
            r2_primary,
            "r2 must recover primary after unexpired-lease concurrent drop: {:?}",
            find_halo_pool_snap(name)
        );
        proxy.stop();
    }

    // ---- Part 1b: Pure read-only telemetry proof + expired-lease takeover & drop ----
    {
        let proxy = SplitHaloFaultProxy::start(p_srv, p_srv).await;
        let name = "halo-h2-v0190-bar-exp";
        let ob = h_srv.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 250\nudp-handoff-drain-ms: 250\nudp-reprobe-ms: 300\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let r1 = ob.dial_udp(&meta).await.unwrap().conn;
        let r2 = ob.dial_udp(&meta).await.unwrap().conn;
        for (tag, r) in [("BE1W", &r1), ("BE2W", &r2)] {
            r.send_to(tag.as_bytes(), &target).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), r.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], tag.as_bytes());
        }
        let s0 = find_halo_pool_snap(name).unwrap();
        let sess0 = s0["udpSessions"].as_array().unwrap();
        assert_eq!(sess0.len(), 2);
        assert_eq!(sess0[0]["quicConnId"], sess0[1]["quicConnId"]);

        drive_udp_to_fallback(&proxy, name, &r1, &target, "BE1D").await;
        r2.send_to(&make_udp_pkt("BE2-SW:", 120), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r2.recv_from(&mut buf)).await;
        proxy.set_udp_mode(TEST_UDP_PASS);
        tokio::time::sleep(Duration::from_millis(420)).await;

        // r1 enters probing_primary; sleep 2,100ms past UDP_REPROBE_WINDOW_MS
        r1.send_to(&make_udp_pkt("BE1-P:", 220), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r1.recv_from(&mut buf)).await;
        tokio::time::sleep(Duration::from_millis(2_100)).await;

        // Read-only telemetry proof: polling telemetry MUST NOT mutate or expire r1's probing_primary state!
        let s_ro = find_halo_pool_snap(name).unwrap();
        assert_eq!(
            s_ro["udpSessions"][0]["state"], "probing_primary",
            "read-only telemetry snapshot must NOT mutate/expire r1's probing state: {s_ro}"
        );

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let (b1, b2, r2_c, t_c) = (barrier.clone(), barrier, r2.clone(), target.clone());
        let t_drop = tokio::spawn(async move {
            b1.wait().await;
            drop(r1);
        });
        let t_r2 = tokio::spawn(async move {
            b2.wait().await;
            r2_c.send_to(&make_udp_pkt("BE2-TAKE:", 220), &t_c).await
        });
        let (res_drop, res_r2) =
            tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(t_drop, t_r2) })
                .await
                .expect("concurrent expired-lease takeover + drop(r1) must never deadlock");
        res_drop.unwrap();
        res_r2.unwrap().unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r2.recv_from(&mut buf)).await;

        let s_take = find_halo_pool_snap(name).unwrap();
        let arr_take = s_take["udpSessions"].as_array().unwrap();
        assert_eq!(arr_take.len(), 1, "dropped r1 must be pruned: {s_take}");
        assert_eq!(
            arr_take[0]["state"], "probing_primary",
            "r2 must claim probing_primary on expired takeover: {s_take}"
        );
        assert_eq!(arr_take[0]["probeAttempts"], 1);

        let mut r2_primary = false;
        for i in 0u32..40 {
            let pkt = make_udp_pkt(&format!("BE2-REC:{i:02}:"), 220);
            r2.send_to(&pkt, &target).await.unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(25), r2.recv_from(&mut buf)).await;
            if find_halo_pool_snap(name)
                .and_then(|s| {
                    s["udpSessions"][0]["state"]
                        .as_str()
                        .map(|v| v == "primary")
                })
                .unwrap_or(false)
            {
                r2_primary = true;
                break;
            }
        }
        let s_done = find_halo_pool_snap(name).unwrap();
        assert!(
            r2_primary,
            "r2 must complete recovery to primary after expired takeover: {s_done}"
        );
        assert_eq!(
            s_done["udpSessions"][0]["probeAttempts"], 1,
            "r1's old token must not release r2's new lease (would force re-probe): {s_done}"
        );
        let r2_exp_cnt = s_done["udpSessions"][0]["transitions"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|t| t["reason"] == "probe-lease-expired")
            .count();
        assert_eq!(
            r2_exp_cnt, 0,
            "r2 must have 0 probe-lease-expired transitions after r1's old token drops: {s_done}"
        );
        proxy.stop();
    }

    // ---- Part 2: Zero-telemetry-polling sibling recovery proof ----
    {
        let proxy = SplitHaloFaultProxy::start(p_srv, p_srv).await;
        let name = "halo-h2-v0190-nopoll";
        let ob = h_srv.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 250\nudp-handoff-drain-ms: 250\nudp-reprobe-ms: 300\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
            proxy.port
        ));
        let r1 = ob.dial_udp(&meta).await.unwrap().conn;
        let r2 = ob.dial_udp(&meta).await.unwrap().conn;
        for (tag, r) in [("NP1W", &r1), ("NP2W", &r2)] {
            r.send_to(tag.as_bytes(), &target).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), r.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], tag.as_bytes());
        }
        let s0 = find_halo_pool_snap(name).unwrap();
        let sess0 = s0["udpSessions"].as_array().unwrap();
        assert_eq!(sess0.len(), 2);
        assert_eq!(sess0[0]["quicConnId"], sess0[1]["quicConnId"]);

        drive_udp_to_fallback(&proxy, name, &r1, &target, "NP1D").await;
        r2.send_to(&make_udp_pkt("NP2-SW:", 120), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r2.recv_from(&mut buf)).await;
        let s_fb = find_halo_pool_snap(name).unwrap();
        assert_eq!(s_fb["udpSessions"][0]["state"], "fallback");
        assert_eq!(s_fb["udpSessions"][1]["state"], "fallback");

        proxy.set_udp_mode(TEST_UDP_PASS);
        tokio::time::sleep(Duration::from_millis(420)).await;

        // ZERO find_halo_pool_snap / pools_json() calls from here until after r2's 100-packet loop
        let t_probe_start = Instant::now();
        r1.send_to(&make_udp_pkt("NP1-PROBE:", 220), &target)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(120), r1.recv_from(&mut buf)).await;

        for i in 0u32..100 {
            let t_step = Instant::now();
            let pkt = make_udp_pkt(&format!("NP2-ACT:{i:03}:"), 220);
            r2.send_to(&pkt, &target).await.unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(25), r2.recv_from(&mut buf)).await;
            let rem = Duration::from_millis(35).saturating_sub(t_step.elapsed());
            if !rem.is_zero() {
                tokio::time::sleep(rem).await;
            }
        }

        let snap_elapsed_ms = t_probe_start.elapsed().as_millis() as u64;
        let s_end = find_halo_pool_snap(name).unwrap();
        let arr_end = s_end["udpSessions"].as_array().unwrap();
        assert_eq!(arr_end.len(), 2);
        assert_eq!(
            arr_end[0]["state"], "fallback",
            "idle r1 must already be fallback (expired by business-path send_to): {s_end}"
        );
        assert_eq!(
            arr_end[1]["state"], "primary",
            "active r2 must recover primary with zero telemetry polling: {s_end}"
        );

        let r1_trs = arr_end[0]["transitions"].as_array().unwrap();
        let r2_trs = arr_end[1]["transitions"].as_array().unwrap();
        let r1_probe_ts = r1_trs
            .iter()
            .rev()
            .find(|t| {
                t["from"] == "fallback"
                    && t["to"] == "probing_primary"
                    && t["reason"] == "reprobe-timer"
            })
            .and_then(|t| t["tsMs"].as_u64())
            .expect("r1 must record fallback -> probing_primary (reprobe-timer)");
        let r1_expire_ts = r1_trs
            .iter()
            .rev()
            .find(|t| {
                t["from"] == "probing_primary"
                    && t["to"] == "fallback"
                    && t["reason"] == "probe-lease-expired"
            })
            .and_then(|t| t["tsMs"].as_u64())
            .expect("r1 must record probing_primary -> fallback (probe-lease-expired)");
        let r2_reprobe_ts = r2_trs
            .iter()
            .rev()
            .find(|t| {
                t["from"] == "fallback"
                    && t["to"] == "probing_primary"
                    && t["reason"] == "reprobe-timer"
            })
            .and_then(|t| t["tsMs"].as_u64())
            .expect("r2 must record fallback -> probing_primary (reprobe-timer)");

        assert!(
            r1_expire_ts.abs_diff(r2_reprobe_ts) <= 50,
            "r1 probe-lease-expired tsMs ({r1_expire_ts}) must match r2 reprobe-timer tsMs ({r2_reprobe_ts}): {s_end}"
        );
        let expire_age_before_snap_ms =
            snap_elapsed_ms.saturating_sub(r1_expire_ts.saturating_sub(r1_probe_ts));
        assert!(
            expire_age_before_snap_ms >= 800,
            "r1 lease expiry must occur >=800ms before post-loop snapshot (age={expire_age_before_snap_ms}ms, snap_elapsed={snap_elapsed_ms}ms): {s_end}"
        );
        proxy.stop();
    }

    h_srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quality_v0190_halo_telemetry_readonly_and_concurrency_safety() {
    use fletch::transport::halo::HaloTelemetry;
    use std::sync::atomic::{AtomicBool, Ordering};

    init_crypto_provider();
    let udp_echo = start_udp_echo_server().await;
    let target = TargetAddr::Ip(udp_echo);
    let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let p_srv = free_port();
    let h_srv = start_halo_single_listener(p_srv, &pw, "auto").await;

    let stop = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    for _ in 0..4 {
        let st = stop.clone();
        readers.push(tokio::spawn(async move {
            let mut iters = 0u64;
            while !st.load(Ordering::Relaxed) {
                let _ = HaloTelemetry::global().pools_json();
                let _ = HaloTelemetry::global().sessions_json();
                iters += 1;
                if iters.is_multiple_of(32) {
                    tokio::task::yield_now().await;
                }
            }
            iters
        }));
    }

    let mut buf = [0u8; 512];
    for i in 0u32..30 {
        let name = format!("halo-tel-conc-{i}");
        let ob = h_srv.outbound(&format!(
            "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {p_srv}\npassword: \"{pw}\"\nnetwork: auto\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
        ));
        let r = ob.dial_udp(&meta).await.unwrap().conn;
        r.send_to(b"TEL-PING", &target).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), r.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"TEL-PING");
        drop(r);
        drop(ob);
    }

    stop.store(true, Ordering::Release);
    for t in readers {
        let iters = tokio::time::timeout(Duration::from_secs(3), t)
            .await
            .expect("telemetry reader task must never deadlock")
            .unwrap();
        assert!(iters > 0);
    }
    h_srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quality_v0190_quic_idle_close_on_drop_and_egress_change() {
    use fletch::transport::h2::encode_h3_response_headers;

    init_crypto_provider();
    let dummy_h = ServerTestHarness::start("mode: direct\n").await;
    let target = TargetAddr::Domain("example.com".into(), 443);
    let meta = Metadata::from_target(Network::Tcp, "Test", None, target);

    // ---- (1) Hysteria2: OwnedQuicBiStream keeps conn alive; drop & egress bump close promptly (<1s) ----
    {
        let port = free_port();
        let q_ep = build_mock_halo_quic_endpoint(port);
        let (conn_closed_tx, mut conn_closed_rx) = tokio::sync::mpsc::unbounded_channel::<u32>();
        let ep_srv = q_ep.clone();
        let bg_sd = CancellationToken::new();
        let sd_srv = bg_sd.clone();
        tokio::spawn(async move {
            let mut cid = 0u32;
            loop {
                let inc = tokio::select! {
                    _ = sd_srv.cancelled() => break,
                    r = ep_srv.accept() => match r {
                        Some(i) => i,
                        None => break,
                    }
                };
                cid += 1;
                let my_id = cid;
                let tx = conn_closed_tx.clone();
                tokio::spawn(async move {
                    let Ok(conn) = inc.await else { return };
                    let c_auth = conn.clone();
                    tokio::spawn(async move {
                        let mut first = true;
                        while let Ok((mut send, mut recv)) = c_auth.accept_bi().await {
                            if first {
                                first = false;
                                let mut tmp = [0u8; 1024];
                                let _ = recv.read(&mut tmp).await;
                                let resp = encode_h3_response_headers(
                                    "233",
                                    &[("hysteria-udp", "true"), ("hysteria-cc-rx", "0")],
                                );
                                let _ = send.write_all(&resp).await;
                                let _ = send.finish();
                            } else {
                                tokio::spawn(async move {
                                    let mut hdr = [0u8; 256];
                                    let _ = recv.read(&mut hdr).await;
                                    // Hy2 TCP OK response: status=0, msg_len=0, pad_len=0
                                    let _ = send.write_all(&[0u8, 0u8, 0u8]).await;
                                    let mut b = [0u8; 256];
                                    while let Ok(Some(n)) = recv.read(&mut b).await {
                                        if send.write_all(&b[..n]).await.is_err() {
                                            break;
                                        }
                                    }
                                });
                            }
                        }
                    });
                    conn.closed().await;
                    let _ = tx.send(my_id);
                });
            }
        });

        // (1a) In-flight stream keeps QUIC conn alive after outbound drop, then closes in <1s on stream drop
        let ob1 = dummy_h.outbound(&format!(
            "name: hy2-q01-drop\ntype: hysteria2\nserver: 127.0.0.1\nport: {port}\npassword: \"secret\"\nsni: localhost\nskip-cert-verify: true\n"
        ));
        let mut s1 = ob1.dial_tcp(&meta).await.unwrap().stream;
        s1.write_all(b"HY2-ALIVE-1").await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), s1.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"HY2-ALIVE-1");
        drop(ob1);
        // Connection MUST remain alive while s1 is open
        s1.write_all(b"HY2-ALIVE-2").await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), s1.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"HY2-ALIVE-2");
        drop(s1);
        let closed_1 = tokio::time::timeout(Duration::from_secs(1), conn_closed_rx.recv())
            .await
            .expect(
                "Hysteria2 idle QUIC conn must close promptly (<1s) after stream & outbound drop",
            )
            .unwrap();
        assert_eq!(closed_1, 1);

        // (1b) bump_egress_generation() closes stale pooled conn promptly (<1s) on next dial
        let ob2 = dummy_h.outbound(&format!(
            "name: hy2-q01-egress\ntype: hysteria2\nserver: 127.0.0.1\nport: {port}\npassword: \"secret\"\nsni: localhost\nskip-cert-verify: true\n"
        ));
        let s2 = ob2.dial_tcp(&meta).await.unwrap().stream;
        drop(s2);
        fletch::dns::bump_egress_generation();
        let s3 = ob2.dial_tcp(&meta).await.unwrap().stream;
        let closed_2 = tokio::time::timeout(Duration::from_secs(1), conn_closed_rx.recv())
            .await
            .expect("stale Hysteria2 QUIC conn must close promptly (<1s) on egress generation swap")
            .unwrap();
        assert_eq!(closed_2, 2);
        drop(s3);
        drop(ob2);
        let closed_3 = tokio::time::timeout(Duration::from_secs(1), conn_closed_rx.recv())
            .await
            .expect("replacement Hysteria2 QUIC conn must close promptly (<1s) on drop")
            .unwrap();
        assert_eq!(closed_3, 3);

        bg_sd.cancel();
        q_ep.close(0u32.into(), b"done");
    }

    // ---- (2) Halo QUIC: PriorityQuicBiStream._owner + HaloOutbound drop closes conn promptly (<1s) ----
    {
        let port = free_port();
        let pw = generate_keygen_output(KeygenCommand::Halo)
            .trim()
            .to_string();
        let q_ep = build_mock_halo_quic_endpoint(port);
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
        let ep_srv = q_ep.clone();
        let pw_srv = pw.clone();
        tokio::spawn(async move {
            let Some(inc) = ep_srv.accept().await else {
                return;
            };
            let Ok(conn) = inc.await else { return };
            let c_auth = conn.clone();
            let prof_srv = fletch::transport::halo::HaloProfile::from_master_key(
                &fletch::transport::halo::derive_master_key(&pw_srv),
            );
            tokio::spawn(async move {
                while let Ok((mut send, mut recv)) = c_auth.accept_bi().await {
                    let prof = prof_srv.clone();
                    tokio::spawn(async move {
                        use bytes::BytesMut;
                        use fletch::common::stream::PrefixedStream;
                        use fletch::transport::h2::read_h3_headers_map;
                        use fletch::transport::halo::{
                            read_initial_frame, HaloOuter, HaloStream, FAST_STREAM_MAGIC,
                            FRAME_FIN, FRAME_OPEN_TCP,
                        };
                        let mut pre = BytesMut::with_capacity(512);
                        if recv.read_buf(&mut pre).await.unwrap_or(0) == 0 {
                            return;
                        }
                        if pre[0] == FAST_STREAM_MAGIC {
                            let _ = send.write_all(b"HALO-OK").await;
                            let mut b = [0u8; 512];
                            while let Ok(Some(k)) = recv.read(&mut b).await {
                                if send.write_all(&b[..k]).await.is_err() {
                                    break;
                                }
                            }
                            return;
                        }
                        let mut pr = PrefixedStream::new(pre.to_vec(), recv);
                        if read_h3_headers_map(&mut pr, "mock-halo").await.is_err() {
                            return;
                        }
                        let resp = encode_h3_response_headers("200", &[("accept-ranges", "bytes")]);
                        if send.write_all(&resp).await.is_err() {
                            return;
                        }
                        let (rem, recv) = pr.into_parts();
                        let mut bi = tokio::io::join(recv, send);
                        let mut rx_buf = BytesMut::from(&rem[..]);
                        let Ok((_fl, ft, sid, body)) =
                            read_initial_frame(&mut bi, &mut rx_buf).await
                        else {
                            return;
                        };
                        if ft == FRAME_FIN {
                            let _ = bi.shutdown().await;
                            return;
                        }
                        if ft == FRAME_OPEN_TCP && body.len() >= 2 {
                            let Ok((_, alen)) = TargetAddr::parse_socks5_slice(&body[1..]) else {
                                return;
                            };
                            let mut hs = HaloStream::new_server(
                                HaloOuter::Boxed(Box::new(bi)),
                                sid,
                                prof,
                                rx_buf,
                                body[1 + alen..].to_vec(),
                                false,
                            );
                            let mut b = [0u8; 512];
                            let Ok(n) = hs.read(&mut b).await else {
                                return;
                            };
                            if n > 0 {
                                let _ = hs.write_all(b"HALO-OK").await;
                                let _ = hs.flush().await;
                            }
                            while let Ok(k) = hs.read(&mut b).await {
                                if k == 0
                                    || hs.write_all(&b[..k]).await.is_err()
                                    || hs.flush().await.is_err()
                                {
                                    break;
                                }
                            }
                        }
                    });
                }
            });
            conn.closed().await;
            let _ = closed_tx.send(());
        });

        let ob = dummy_h.outbound(&format!(
            "name: halo-q01-drop\ntype: halo\nserver: 127.0.0.1\nport: {port}\npassword: \"{pw}\"\nnetwork: quic\nsni: localhost\nskip-cert-verify: true\n"
        ));
        let mut s = ob.dial_tcp(&meta).await.unwrap().stream;
        s.write_all(b"PING").await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"HALO-OK");
        drop(ob);
        // Active PriorityQuicBiStream._owner keeps conn alive after HaloOutbound drop
        s.write_all(b"STILL-UP").await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"STILL-UP");
        drop(s);
        tokio::time::timeout(Duration::from_secs(1), closed_rx)
            .await
            .expect("Halo QUIC conn must close promptly (<1s) after last stream & outbound drop")
            .unwrap();
        q_ep.close(0u32.into(), b"done");
    }

    dummy_h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quality_v0190_halo_udp_fallback_aid_multi_target_fidelity() {
    use tokio::net::UdpSocket;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();
    let p_srv = free_port();
    let h_srv = start_halo_single_listener(p_srv, &pw, "auto").await;

    // Overflow Target A delays echo by 50ms so Target B is sent BEFORE Target A's reply returns!
    let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr_a = sock_a.local_addr().unwrap();
    {
        let (s, sd) = (sock_a.clone(), bg_sd.clone());
        tokio::spawn(async move {
            let mut b = [0u8; 2048];
            loop {
                let (n, peer) = tokio::select! {
                    _ = sd.cancelled() => break,
                    r = s.recv_from(&mut b) => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let data = b[..n].to_vec();
                let s2 = s.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let _ = s2.send_to(&data, peer).await;
                });
            }
        });
    }
    let addr_b = start_udp_echo_server().await;
    let ta = TargetAddr::Ip(addr_a);
    let tb = TargetAddr::Ip(addr_b);
    let meta = Metadata::from_target(Network::Udp, "Test", None, ta.clone());

    // ---- (1) Stream UDP: fill 255 dedicated AIDs, then overflow A & B share aid == 1 ----
    {
        let ob = h_srv.outbound(&format!(
            "name: halo-h05-stream\ntype: halo\nserver: 127.0.0.1\nport: {p_srv}\npassword: \"{pw}\"\nnetwork: h2\nudp-relay-mode: stream\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
        ));
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        for port in 19_000u16..19_255u16 {
            let dummy = TargetAddr::Ip(([127, 0, 0, 1], port).into());
            relay.send_to(b"FILL", &dummy).await.unwrap();
        }
        relay.send_to(b"OVF-STREAM-A", &ta).await.unwrap();
        relay.send_to(b"OVF-STREAM-B", &tb).await.unwrap();
        let mut got_a = false;
        let mut got_b = false;
        let mut buf = [0u8; 512];
        for _ in 0..2 {
            let (n, src) = tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut buf))
                .await
                .expect("stream overflow reply timeout")
                .unwrap();
            match &buf[..n] {
                b"OVF-STREAM-A" => {
                    assert_eq!(
                        src, ta,
                        "stream aid==1 must preserve exact src for target A"
                    );
                    got_a = true;
                }
                b"OVF-STREAM-B" => {
                    assert_eq!(
                        src, tb,
                        "stream aid==1 must preserve exact src for target B"
                    );
                    got_b = true;
                }
                other => panic!("unexpected stream overflow payload: {other:?}"),
            }
        }
        assert!(got_a && got_b);
    }

    // ---- (2) QUIC UDP: fill 128 dedicated AIDs, then overflow A (delayed 50ms) & B share fallback_aid ----
    {
        let ob = h_srv.outbound(&format!(
            "name: halo-h05-quic\ntype: halo\nserver: 127.0.0.1\nport: {p_srv}\npassword: \"{pw}\"\nnetwork: quic\nudp-relay-mode: quic\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
        ));
        let relay = ob.dial_udp(&meta).await.unwrap().conn;
        for port in 19_300u16..19_428u16 {
            let dummy = TargetAddr::Ip(([127, 0, 0, 1], port).into());
            relay.send_to(b"FILL", &dummy).await.unwrap();
        }
        relay.send_to(b"OVF-QUIC-A", &ta).await.unwrap();
        relay.send_to(b"OVF-QUIC-B", &tb).await.unwrap();
        let mut got_a = false;
        let mut got_b = false;
        let mut buf = [0u8; 512];
        for _ in 0..2 {
            let (n, src) = tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut buf))
                .await
                .expect("QUIC overflow reply timeout")
                .unwrap();
            match &buf[..n] {
                b"OVF-QUIC-A" => {
                    assert_eq!(
                        src, ta,
                        "QUIC fallback_aid must preserve exact src for target A"
                    );
                    got_a = true;
                }
                b"OVF-QUIC-B" => {
                    assert_eq!(
                        src, tb,
                        "QUIC fallback_aid must preserve exact src for target B"
                    );
                    got_b = true;
                }
                other => panic!("unexpected QUIC overflow payload: {other:?}"),
            }
        }
        assert!(got_a && got_b);
    }

    bg_sd.cancel();
    h_srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quality_v0190_halo_1000_cycle_degrade_recover_stress() {
    use fletch::transport::{
        h2::encode_h3_response_headers,
        halo::{decode_halo_quic_dgram, encode_halo_quic_dgrams, HaloTelemetry},
    };
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    init_crypto_provider();
    let bg_sd = CancellationToken::new();
    let udp_echo = start_udp_echo_server().await;
    let target = TargetAddr::Ip(udp_echo);
    let meta = Metadata::from_target(Network::Udp, "Test", None, target.clone());
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();

    // Real Halo H2 listener for fallback + deterministic mock Halo QUIC server for exact PID bursts
    let p_h2 = free_port();
    let p_q = free_port();
    let h_h2 = start_halo_single_listener(p_h2, &pw, "h2").await;
    let q_ep = build_mock_halo_quic_endpoint(p_q);
    {
        let (ep_srv, sd_srv) = (q_ep.clone(), bg_sd.clone());
        tokio::spawn(async move {
            let inc = tokio::select! {
                _ = sd_srv.cancelled() => return,
                r = ep_srv.accept() => match r {
                    Some(i) => i,
                    None => return,
                }
            };
            let Ok(conn) = inc.await else { return };
            let c_auth = conn.clone();
            tokio::spawn(async move {
                if let Ok((mut send, mut recv)) = c_auth.accept_bi().await {
                    let mut tmp = [0u8; 1024];
                    let _ = recv.read(&mut tmp).await;
                    let resp = encode_h3_response_headers("200", &[]);
                    let _ = send.write_all(&resp).await;
                    let _ = send.finish();
                }
            });
            let mut srv_pid = 1u16;
            loop {
                let raw = tokio::select! {
                    _ = sd_srv.cancelled() => break,
                    r = conn.read_datagram() => match r {
                        Ok(d) => d,
                        Err(_) => break,
                    }
                };
                let Some((aid, _pid, _fid, _fc, _opt_addr, payload)) = decode_halo_quic_dgram(&raw)
                else {
                    continue;
                };
                if let Some(rest) = payload.strip_prefix(b"DROP:") {
                    // 20 packets advancing +2 per packet (50% PID loss across >=2 eval windows)
                    for idx in 0u16..20 {
                        srv_pid = srv_pid.wrapping_add(2);
                        let body = if idx == 19 {
                            [b"DROP-DONE:".as_slice(), rest].concat()
                        } else {
                            b"D".to_vec()
                        };
                        if let Ok(pkts) = encode_halo_quic_dgrams(&body, aid, srv_pid, None, 1200) {
                            for p in pkts {
                                let _ = conn.send_datagram(p);
                            }
                        }
                    }
                } else if let Some(rest) = payload.strip_prefix(b"CLEAN:") {
                    // 21 consecutive clean PIDs (0% loss -> immediate udp_recovered_seq update)
                    for idx in 0u16..21 {
                        srv_pid = srv_pid.wrapping_add(1);
                        let body = if idx == 20 {
                            [b"CLEAN-DONE:".as_slice(), rest].concat()
                        } else {
                            b"C".to_vec()
                        };
                        if let Ok(pkts) = encode_halo_quic_dgrams(&body, aid, srv_pid, None, 1200) {
                            for p in pkts {
                                let _ = conn.send_datagram(p);
                            }
                        }
                    }
                } else {
                    srv_pid = srv_pid.wrapping_add(1);
                    if let Ok(pkts) = encode_halo_quic_dgrams(payload, aid, srv_pid, None, 1200) {
                        for p in pkts {
                            let _ = conn.send_datagram(p);
                        }
                    }
                }
            }
        });
    }

    let proxy = SplitHaloFaultProxy::start(p_q, p_h2).await;
    let name = "halo-stress-1000";
    let ob = h_h2.outbound(&format!(
        "name: {name}\ntype: halo\nserver: 127.0.0.1\nport: {}\npassword: \"{pw}\"\nnetwork: auto\nauto-cooldown-ms: 1\nudp-handoff-drain-ms: 1\nudp-reprobe-ms: 1\nsni: localhost\nskip-cert-verify: true\nudp: true\n",
        proxy.port
    ));
    let relay = ob.dial_udp(&meta).await.unwrap().conn;
    let mut buf = [0u8; 2048];
    let recv_until_prefix = |relay: Arc<dyn fletch::proxy::PacketRelay>,
                             prefix: Vec<u8>,
                             mut buf: Vec<u8>| async move {
        let dl = Instant::now() + Duration::from_secs(3);
        while Instant::now() < dl {
            let rem = dl.saturating_duration_since(Instant::now());
            let (n, _) = tokio::time::timeout(rem, relay.recv_from(&mut buf))
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "timed out waiting for {:?}",
                        String::from_utf8_lossy(&prefix)
                    )
                })
                .unwrap();
            if buf[..n].starts_with(&prefix) {
                return buf;
            }
        }
        panic!(
            "did not receive expected prefix {:?}",
            String::from_utf8_lossy(&prefix)
        );
    };

    // Warm primary
    relay.send_to(b"WARM:0", &target).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"WARM:0");

    let base_sessions = HaloTelemetry::global()
        .udp_sessions_active
        .load(Ordering::Relaxed);
    let mut rbuf = vec![0u8; 2048];
    let t0 = Instant::now();

    for cyc in 1u64..=1_000 {
        // 1. Trigger deterministic 50% PID loss burst -> primary demoted
        relay
            .send_to(format!("DROP:{cyc}").as_bytes(), &target)
            .await
            .unwrap();
        rbuf =
            recv_until_prefix(relay.clone(), format!("DROP-DONE:{cyc}").into_bytes(), rbuf).await;

        // 2. Send fallback packet -> Primary -> Fallback (H2 stream UDP)
        let fb_tag = format!("FB:{cyc}");
        relay.send_to(fb_tag.as_bytes(), &target).await.unwrap();
        rbuf = recv_until_prefix(relay.clone(), fb_tag.into_bytes(), rbuf).await;

        // 3. Advance monotonic clock >= 2ms past auto-cooldown-ms(1) & udp-reprobe-ms(1)
        let wait_t0 = Instant::now();
        while wait_t0.elapsed() < Duration::from_millis(2) {
            tokio::task::yield_now().await;
        }

        // 4. Send CLEAN trigger -> Fallback -> ProbingPrimary -> 21 clean PIDs -> recovered
        relay
            .send_to(format!("CLEAN:{cyc}").as_bytes(), &target)
            .await
            .unwrap();
        rbuf = recv_until_prefix(
            relay.clone(),
            format!("CLEAN-DONE:{cyc}").into_bytes(),
            rbuf,
        )
        .await;

        // 5. Promote ProbingPrimary -> Primary & verify QUIC primary echo
        let prom_tag = format!("PROM:{cyc}");
        relay.send_to(prom_tag.as_bytes(), &target).await.unwrap();
        rbuf = recv_until_prefix(relay.clone(), prom_tag.into_bytes(), rbuf).await;

        if cyc.is_multiple_of(100) || cyc == 1_000 {
            let snap = find_halo_pool_snap(name).unwrap();
            let sess = &snap["udpSessions"][0];
            assert_eq!(
                sess["state"], "primary",
                "cycle {cyc} must finish in primary: {snap}"
            );
            assert_eq!(
                snap["quicHealthState"], "healthy",
                "cycle {cyc} must promote quicHealthState to healthy: {snap}"
            );
            assert_eq!(
                sess["probeAttempts"], cyc,
                "cycle {cyc} probeAttempts mismatch: {snap}"
            );
            assert_eq!(
                sess["hasActiveFallback"], false,
                "cycle {cyc} must not leak active fallback: {snap}"
            );
            let cur_sessions = HaloTelemetry::global()
                .udp_sessions_active
                .load(Ordering::Relaxed);
            assert!(
                cur_sessions <= base_sessions + 2,
                "cycle {cyc} leaked UDP sessions (cur={cur_sessions}, base={base_sessions})"
            );
        }
    }

    let elapsed = t0.elapsed();
    let final_snap = find_halo_pool_snap(name).unwrap();
    assert_eq!(final_snap["udpSessions"][0]["probeAttempts"], 1_000);
    assert_eq!(final_snap["udpSessions"][0]["state"], "primary");
    assert_eq!(final_snap["quicHealthState"], "healthy");
    eprintln!("[STRESS-1000] completed 1000 full Halo degrade->fallback->reprobe->recover cycles in {elapsed:?}");

    drop(relay);
    drop(ob);
    bg_sd.cancel();
    proxy.stop();
    q_ep.close(0u32.into(), b"done");
    h_h2.shutdown().await;
}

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
    use fletch::bench::run_bench_cmd;
    use fletch::cli::{BenchCommand, BenchLiveOpts};
    use fletch::common::stream::PrefixedStream;
    use fletch::transport::h2::{
        encode_h3_headers_frame, h2_client_handshake, h2_server_handshake, read_h3_headers_map,
        H2Stream,
    };
    use fletch::transport::halo::{
        derive_master_key, read_initial_frame, HaloOuter, HaloProfile, HaloStream,
        FAST_STREAM_MAGIC, FRAME_OPEN_TCP, HALO_BENCH_TCP_TARGET,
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

async fn bench_204(ob: &Arc<dyn OutboundHandler>) {
    use fletch::transport::halo::HALO_BENCH_TCP_TARGET;

    let meta = Metadata::from_target(
        Network::Tcp,
        "Bench204",
        None,
        TargetAddr::Ip(HALO_BENCH_TCP_TARGET),
    );
    let mut s = ob.dial_tcp(&meta).await.expect("bench 204 dial").stream;
    s.write_all(b"GET /generate_204 HTTP/1.1\r\nHost: 198.18.0.0:1\r\nConnection: close\r\n\r\n")
        .await
        .expect("bench 204 write");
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

async fn bench_down(ob: &Arc<dyn OutboundHandler>, bytes: usize) {
    use fletch::transport::halo::HALO_BENCH_TCP_TARGET;

    let meta = Metadata::from_target(
        Network::Tcp,
        "BenchDown",
        None,
        TargetAddr::Ip(HALO_BENCH_TCP_TARGET),
    );
    let mut s = ob.dial_tcp(&meta).await.expect("bench down dial").stream;
    let req = format!(
        "GET /__down?bytes={bytes} HTTP/1.1\r\nHost: 198.18.0.0:1\r\nConnection: close\r\n\r\n"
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

async fn bench_up(ob: &Arc<dyn OutboundHandler>, bytes: usize) {
    use fletch::transport::halo::HALO_BENCH_TCP_TARGET;

    let meta = Metadata::from_target(
        Network::Tcp,
        "BenchUp",
        None,
        TargetAddr::Ip(HALO_BENCH_TCP_TARGET),
    );
    let mut s = ob.dial_tcp(&meta).await.expect("bench up dial").stream;
    let hdr = format!(
        "POST /__up HTTP/1.1\r\nHost: 198.18.0.0:1\r\nContent-Length: {bytes}\r\nConnection: close\r\n\r\n"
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
    bench_204(&ob_a2).await;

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
    assert_udp_echo(&ob_b, udp_echo, b"v0210-1rtt-fallback-udp").await;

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
                bench_down(&ob, 2 * 1024 * 1024).await;
            }));
        }
        let mut probe_tasks = Vec::with_capacity(8);
        for _ in 0..8 {
            let ob = ob_bulk.clone();
            probe_tasks.push(tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                bench_204(&ob).await;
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
        bench_up(&ob_sal, 4 * 1024 * 1024).await;
        bench_down(&ob_sal, 4 * 1024 * 1024).await;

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
