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
                        if n == 0 || ts.write_all(&buf[..n]).await.is_err() {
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

    // 3. HTTP/2 mimetic pool (concurrent TCP + UDP-over-stream) & Tier-3 CDN mode + downgrade protection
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
            let msg = format!("halo-h2-concurrent-{i}").into_bytes();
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
                        if n == 0 || tls.write_all(&buf[..n]).await.is_err() {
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
    inner_tls.write_all(&inner_payload).await.unwrap();
    inner_tls.flush().await.unwrap();
    let mut inner_got = vec![0u8; inner_payload.len()];
    tokio::time::timeout(Duration::from_secs(5), inner_tls.read_exact(&mut inner_got))
        .await
        .expect("inner TLS splice echo timeout")
        .expect("inner TLS splice echo read");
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
