use super::*;

#[test]
fn cli_version_and_dart_smart_probe_yaml_contract() {
    let banner = CliArgs::version_banner();
    assert!(banner.starts_with(&format!("Fletch {FLETCH_VERSION}")));

    let parsed_args = CliArgs::parse_from_iter([
        "fletch",
        "--config",
        "config.yaml",
        "--workdir",
        "work",
        "--log-format",
        "json",
        "--check",
    ])
    .unwrap();
    assert!(parsed_args.test_config);
    assert_eq!(parsed_args.log_format, LogFormat::Json);
    assert_eq!(
        parsed_args.config_file.as_deref(),
        Some(std::path::Path::new("config.yaml"))
    );

    // Exact YAML sent by Dart's CoreManager.BuildSmartProbeYaml(includeMode: true)
    let probe_yaml = r#"
mixed-port: 7890
allow-lan: false
mode: rule
log-level: silent
proxies: []
proxy-groups:
  - name: Dart Smart Capability Probe
    type: smart
    proxies:
      - DIRECT
    url: http://www.gstatic.com/generate_204
    mode: balanced
rules:
  - MATCH,Dart Smart Capability Probe
"#;
    let cfg = parse_and_validate_yaml(probe_yaml).expect("Dart smart probe YAML must pass");
    assert_eq!(cfg.proxy_groups.len(), 1);
    assert_eq!(cfg.proxy_groups[0].group_type, "smart");
    assert_eq!(cfg.proxy_groups[0].mode.as_deref(), Some("balanced"));
}

#[test]
fn target_addr_wire_codecs_all_protocols() {
    let domain = TargetAddr::Domain("example.com".to_string(), 443);

    // SOCKS5 / SS / Trojan: 0x03 + len + domain + port
    let mut b1 = BytesMut::new();
    domain.write_socks5(&mut b1).unwrap();
    assert_eq!(b1[0], 0x03);
    assert_eq!(b1[1], 11);
    let (parsed, n) = TargetAddr::parse_socks5_slice(&b1).unwrap();
    assert_eq!(parsed, domain);
    assert_eq!(n, b1.len());

    // VLESS / VMess: port(2B) + 0x02 + len + domain
    let mut b2 = BytesMut::new();
    domain.write_vless(&mut b2).unwrap();
    assert_eq!(u16::from_be_bytes([b2[0], b2[1]]), 443);
    assert_eq!(b2[2], 0x02);
    assert_eq!(b2[3], 11);

    // TUIC v5: 0x00 + len + domain + port
    let mut b3 = BytesMut::new();
    domain.write_tuic(&mut b3).unwrap();
    assert_eq!(b3[0], 0x00);
    let (parsed_tuic, n3) = TargetAddr::parse_tuic_slice(&b3).unwrap();
    assert_eq!(parsed_tuic, Some(domain));
    assert_eq!(n3, b3.len());
}

#[test]
fn target_addr_write_tuic_stack_matches_write_tuic_and_rejects_invalid_domains() {
    let cases = [
        TargetAddr::Ip(SocketAddr::from(([1, 2, 3, 4], 443))),
        TargetAddr::Ip(SocketAddr::new(
            "2001:db8::1".parse::<IpAddr>().unwrap(),
            8443,
        )),
        TargetAddr::Domain("example.com".to_string(), 443),
        TargetAddr::Domain("a".repeat(255), 65535),
    ];

    for addr in &cases {
        let mut heap = BytesMut::new();
        addr.write_tuic(&mut heap).unwrap();

        let mut stack = [0xAAu8; 260];
        let n = addr.write_tuic_stack(&mut stack).unwrap();
        assert_eq!(&stack[..n], &heap[..], "wire mismatch for {addr:?}");

        let (parsed, consumed) = TargetAddr::parse_tuic_slice(&stack[..n]).unwrap();
        assert_eq!(parsed.as_ref(), Some(addr));
        assert_eq!(consumed, n);
    }

    for invalid in ["", "   \t ", &"b".repeat(256)] {
        let addr = TargetAddr::Domain(invalid.to_string(), 53);
        let mut heap = BytesMut::new();
        let heap_err = addr.write_tuic(&mut heap).unwrap_err().to_string();

        let mut stack = [0u8; 260];
        let stack_err = addr.write_tuic_stack(&mut stack).unwrap_err().to_string();
        assert_eq!(stack_err, heap_err);
    }
}

#[test]
fn quic_chunks_covers_empty_single_multi_and_overflow() {
    use fletch::proxy::outbound::{quic_chunks, QuicChunks};

    fn assert_send<T: Send>() {}
    assert_send::<QuicChunks<'_>>();

    // Empty payload still yields one empty slice (fc = 1, fid = 0)
    let (fc, iter) = quic_chunks(&[], 1200, "Hy2").unwrap();
    assert_eq!(fc, 1);
    assert_eq!(iter.len(), 1);
    let collected: Vec<&[u8]> = iter.collect();
    assert_eq!(collected, vec![b"".as_slice()]);

    // Single datagram (< max_p and == max_p)
    let (fc, iter) = quic_chunks(b"hello", 10, "TUIC v5").unwrap();
    assert_eq!(fc, 1);
    assert_eq!(iter.len(), 1);
    assert_eq!(iter.collect::<Vec<_>>(), vec![b"hello".as_slice()]);

    let (fc, iter) = quic_chunks(b"abcdef", 6, "TUIC v5").unwrap();
    assert_eq!(fc, 1);
    assert_eq!(iter.len(), 1);
    assert_eq!(iter.collect::<Vec<_>>(), vec![b"abcdef".as_slice()]);

    // Multi-fragment
    let (fc, iter) = quic_chunks(b"abcdefg", 3, "HALO").unwrap();
    assert_eq!(fc, 3);
    assert_eq!(iter.len(), 3);
    assert_eq!(
        iter.collect::<Vec<_>>(),
        vec![b"abc".as_slice(), b"def".as_slice(), b"g".as_slice()]
    );

    // Exact 255-fragment boundary succeeds
    let max_ok = vec![0x5Au8; 255 * 4];
    let (fc, iter) = quic_chunks(&max_ok, 4, "TUIC v5").unwrap();
    assert_eq!(fc, 255);
    assert_eq!(iter.len(), 255);
    assert_eq!(iter.count(), 255);

    // 256 fragments fails before yielding
    let too_many = vec![0x5Au8; 255 * 4 + 1];
    let err = quic_chunks(&too_many, 4, "TUIC v5").err().unwrap();
    assert!(err.to_string().contains("TUIC v5 UDP > 255 fragments"));
}

#[test]
fn sniffer_http_and_tls_extract_host() {
    let http_req = b"GET /test HTTP/1.1\r\nHost: api.github.com:80\r\nUser-Agent: curl\r\n\r\n";
    assert_eq!(sniff_http_host(http_req).as_deref(), Some("api.github.com"));

    // Build minimal TLS ClientHello with SNI = "www.google.com"
    let sni = b"www.google.com";
    let mut sni_ext = BytesMut::new();
    sni_ext.put_u16((sni.len() + 3) as u16); // list len
    sni_ext.put_u8(0x00); // host_name
    sni_ext.put_u16(sni.len() as u16);
    sni_ext.put_slice(sni);

    let mut exts = BytesMut::new();
    exts.put_u16(0x0000); // SNI ext type
    exts.put_u16(sni_ext.len() as u16);
    exts.put_slice(&sni_ext);

    let mut ch = BytesMut::new();
    ch.put_u16(0x0303); // TLS 1.2
    ch.put_bytes(0x11, 32); // Random
    ch.put_u8(0); // SessionID len
    ch.put_u16(2); // CipherSuites len
    ch.put_u16(0x1301);
    ch.put_u8(1); // Compression len
    ch.put_u8(0);
    ch.put_u16(exts.len() as u16);
    ch.put_slice(&exts);

    let mut hs = BytesMut::new();
    hs.put_u8(0x01); // ClientHello
    let len = ch.len();
    hs.put_u8(((len >> 16) & 0xff) as u8);
    hs.put_u8(((len >> 8) & 0xff) as u8);
    hs.put_u8((len & 0xff) as u8);
    hs.put_slice(&ch);

    let mut rec = BytesMut::new();
    rec.put_u8(0x16);
    rec.put_u16(0x0301);
    rec.put_u16(hs.len() as u16);
    rec.put_slice(&hs);

    assert_eq!(sniff_tls_sni(&rec).as_deref(), Some("www.google.com"));
}

#[test]
fn smart_engine_ranking_failover_and_preferred_pin() {
    let tags = vec![
        "Node-A".to_string(),
        "Node-B".to_string(),
        "Node-C".to_string(),
    ];
    let eng = SmartEngine::new(&tags, SmartOptions::for_mode("balanced"));
    eng.set_url_test_prior("Node-A", 78);
    eng.set_url_test_prior("Node-B", 45);
    eng.set_url_test_prior("Node-C", 320);

    for _ in 0..5 {
        eng.record_for(
            "example.com",
            SmartNetwork::Tcp,
            "Node-B",
            Outcome::Success,
            42.0,
        );
        eng.record_for(
            "example.com",
            SmartNetwork::Tcp,
            "Node-A",
            Outcome::Success,
            78.0,
        );
        eng.record_for(
            "example.com",
            SmartNetwork::Tcp,
            "Node-C",
            Outcome::Failure,
            0.0,
        );
    }
    let ranked = eng.select_for("example.com", SmartNetwork::Tcp);
    assert_eq!(ranked[0].tag, "Node-B");
    assert_eq!(ranked.last().unwrap().tag, "Node-C");

    // Soft-pin preferred node promotes it when competitive (base <= best * 2 + 50ms)
    eng.set_preferred("Node-A");
    let pinned = eng.select_for("example.com", SmartNetwork::Tcp);
    assert_eq!(pinned[0].tag, "Node-A");

    // Soft-pin must NOT promote a severely degraded node above healthy Node-B
    eng.set_preferred("Node-C");
    let degraded = eng.select_for("example.com", SmartNetwork::Tcp);
    assert_eq!(degraded[0].tag, "Node-B");
}

#[tokio::test]
async fn mixed_inbound_http_socks5_smart_failover_and_rest_api() {
    init_crypto_provider();
    let echo_tcp = start_tcp_echo_server().await;
    let echo_udp = start_udp_echo_server().await;

    // Spin up a 204 HTTP test endpoint for /proxies/{name}/delay
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_addr = probe_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = probe_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = s.flush().await;
                let _ = tokio::time::timeout(Duration::from_millis(100), s.read(&mut buf)).await;
            });
        }
    });

    // Dead port to prove Smart group automatically fails over to working DIRECT member
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);

    let tmp = tempfile::tempdir().unwrap();
    let yaml = format!(
        r#"
mixed-port: 0
allow-lan: false
mode: rule
log-level: silent
proxies:
  - name: Dead-Node
    type: socks5
    server: 127.0.0.1
    port: {dead_port}
  - name: Working-Direct
    type: direct
proxy-groups:
  - name: "🧠 Smart"
    type: smart
    mode: balanced
    url: "http://127.0.0.1:{}/generate_204"
    proxies:
      - Dead-Node
      - Working-Direct
  - name: "🚀 Proxy"
    type: select
    proxies:
      - "🧠 Smart"
      - DIRECT
rules:
  - MATCH,🚀 Proxy
"#,
        probe_addr.port()
    );
    let cfg = parse_and_validate_yaml(&yaml).unwrap();
    let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
    let shutdown = CancellationToken::new();

    let mixed_addr = start_mixed_listener(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        tunnel.clone(),
        shutdown.clone(),
    )
    .await
    .unwrap();

    let api_addr = start_controller(
        "127.0.0.1:0",
        "test-secret".to_string(),
        None,
        tunnel.clone(),
        None,
        shutdown.clone(),
    )
    .await
    .unwrap();

    // Pin Dead-Node first so Smart MUST attempt Dead-Node, fail, record feedback, and failover to Working-Direct!
    let smart_group = tunnel.get_proxy("🧠 Smart").unwrap();
    smart_group.select_member("Dead-Node").unwrap();

    // 1. Test HTTP CONNECT through Mixed -> Smart failover -> echo_tcp
    {
        let mut s = TcpStream::connect(mixed_addr).await.unwrap();
        let req = format!("CONNECT {echo_tcp} HTTP/1.1\r\nHost: {echo_tcp}\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 64];
        let n = s.read(&mut resp).await.unwrap();
        assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("200"));
        s.write_all(b"hello-smart-failover").await.unwrap();
        let mut echo = [0u8; 64];
        let en = s.read(&mut echo).await.unwrap();
        assert_eq!(&echo[..en], b"hello-smart-failover");
    }

    // 2. Test SOCKS5 TCP CONNECT + UDP ASSOCIATE through Mixed
    {
        let mut s = TcpStream::connect(mixed_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        s.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x00]);
        let mut req = BytesMut::new();
        req.put_slice(&[0x05, 0x01, 0x00]);
        TargetAddr::Ip(echo_tcp).write_socks5(&mut req).unwrap();
        s.write_all(&req).await.unwrap();
        let mut head = [0u8; 3];
        s.read_exact(&mut head).await.unwrap();
        assert_eq!(head[1], 0x00);
        let _ = TargetAddr::read_socks5(&mut s).await.unwrap();
        s.write_all(b"socks5-tcp-ok").await.unwrap();
        let mut out = [0u8; 32];
        let n = s.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"socks5-tcp-ok");
    }
    {
        let mut ctrl = TcpStream::connect(mixed_addr).await.unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        ctrl.read_exact(&mut m).await.unwrap();
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut head = [0u8; 3];
        ctrl.read_exact(&mut head).await.unwrap();
        assert_eq!(head[1], 0x00);
        let relay = match TargetAddr::read_socks5(&mut ctrl).await.unwrap() {
            TargetAddr::Ip(sa) => sa,
            _ => panic!("expected IP relay addr"),
        };
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut pkt = BytesMut::new();
        pkt.put_slice(&[0, 0, 0]);
        TargetAddr::Ip(echo_udp).write_socks5(&mut pkt).unwrap();
        pkt.put_slice(b"socks5-udp-ok");
        let mut rbuf = [0u8; 256];
        let mut rn = 0usize;
        let udp_deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < udp_deadline {
            udp.send_to(&pkt, relay).await.unwrap();
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_millis(250), udp.recv_from(&mut rbuf)).await
            {
                rn = n;
                break;
            }
        }
        assert!(rn > 3, "timed out waiting for SOCKS5 UDP echo");
        let (_, consumed) = TargetAddr::parse_socks5_slice(&rbuf[3..rn]).unwrap();
        assert_eq!(&rbuf[3 + consumed..rn], b"socks5-udp-ok");
    }

    // 3. Test REST API endpoints (/version, /configs, /proxies, /delay, /dart/dial-feedback)
    async fn api_request(addr: SocketAddr, method: &str, path: &str, body: Option<&str>) -> String {
        for attempt in 0..3 {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let b = body.unwrap_or("");
            let req = format!(
                "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer test-secret\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                b.len()
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match s.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                    Err(e)
                        if e.kind() == std::io::ErrorKind::ConnectionReset && !raw.is_empty() =>
                    {
                        break;
                    }
                    Err(_) if attempt < 2 => {
                        raw.clear();
                        break;
                    }
                    Err(e) => panic!("api_request failed: {e}"),
                }
            }
            if !raw.is_empty() {
                return String::from_utf8_lossy(&raw).into_owned();
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        panic!("api_request failed after retries for {method} {path}");
    }

    let ver_resp = api_request(api_addr, "GET", "/version", None).await;
    assert!(ver_resp.contains(FLETCH_VERSION));

    let info_resp = api_request(api_addr, "GET", "/fletch/info", None).await;
    let info_body = info_resp.split("\r\n\r\n").nth(1).unwrap();
    let info_json: serde_json::Value = serde_json::from_str(info_body).unwrap();
    assert_eq!(info_json["engine"], "fletch");
    assert_eq!(info_json["version"], FLETCH_VERSION);
    assert_eq!(info_json["smart"], true);
    assert_eq!(info_json["tunStrictRoute"], true);
    assert_eq!(info_json["tunAutoDetectInterface"], true);
    assert_eq!(info_json["proxyIpVersion"], true);

    let fb_resp = api_request(
        api_addr,
        "GET",
        "/fletch/dial-feedback?since=0&signals=1",
        None,
    )
    .await;
    let fb_body = fb_resp.split("\r\n\r\n").nth(1).unwrap();
    let fb_json: serde_json::Value = serde_json::from_str(fb_body).unwrap();
    let events = fb_json["events"].as_array().unwrap();
    assert!(!events.is_empty(), "expected Smart dial feedback events");
    assert!(events.iter().any(|e| e["proxy"] == "Working-Direct"
        && e["success"] == true
        && !e["phase"].as_str().unwrap_or("").is_empty()));
    assert!(events
        .iter()
        .any(|e| e["proxy"] == "Dead-Node" && e["success"] == false));

    let delay_path = format!(
        "/proxies/Working-Direct/delay?url=http://127.0.0.1:{}/generate_204&timeout=3000",
        probe_addr.port()
    );
    let delay_resp = api_request(api_addr, "GET", &delay_path, None).await;
    let delay_body = delay_resp.split("\r\n\r\n").nth(1).unwrap();
    let delay_json: serde_json::Value = serde_json::from_str(delay_body).unwrap();
    assert!(delay_json["delay"].as_u64().unwrap() >= 1);

    let prev_log_level = fletch::log_store::LogHub::global().level();
    fletch::log_store::LogHub::global().set_level(fletch::log_store::LogLevel::Silent);

    fn assert_configs_key_parity(v: &serde_json::Value) {
        let obj = v.as_object().expect("GET /configs must return JSON object");
        let mut root_keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        root_keys.sort_unstable();
        let mut expected_root = vec![
            "port",
            "socks-port",
            "mixed-port",
            "redir-port",
            "tproxy-port",
            "routing-mark",
            "interface-name",
            "allow-lan",
            "bind-address",
            "mode",
            "log-level",
            "ipv6",
            "tun",
        ];
        expected_root.sort_unstable();
        assert_eq!(root_keys, expected_root, "root /configs keys mismatch");

        let tun = obj["tun"]
            .as_object()
            .expect("GET /configs tun must be JSON object");
        let mut tun_keys: Vec<&str> = tun.keys().map(String::as_str).collect();
        tun_keys.sort_unstable();
        let mut expected_tun = vec![
            "enable",
            "device",
            "stack",
            "mtu",
            "auto-route",
            "strict-route",
            "auto-detect-interface",
        ];
        expected_tun.sort_unstable();
        assert_eq!(tun_keys, expected_tun, "tun /configs keys mismatch");
    }

    // Verify all 19 fields before PATCH /configs
    let initial_cfg_resp = api_request(api_addr, "GET", "/configs", None).await;
    assert!(initial_cfg_resp.starts_with("HTTP/1.1 200"));
    let initial_cfg_body = initial_cfg_resp.split("\r\n\r\n").nth(1).unwrap();
    let initial_cfg_json: serde_json::Value = serde_json::from_str(initial_cfg_body).unwrap();
    assert_configs_key_parity(&initial_cfg_json);
    assert_eq!(initial_cfg_json["port"], 0);
    assert_eq!(initial_cfg_json["socks-port"], 0);
    assert_eq!(initial_cfg_json["mixed-port"], 0);
    assert_eq!(initial_cfg_json["redir-port"], 0);
    assert_eq!(initial_cfg_json["tproxy-port"], 0);
    assert_eq!(initial_cfg_json["routing-mark"], 0);
    assert_eq!(initial_cfg_json["interface-name"], "");
    assert_eq!(initial_cfg_json["allow-lan"], false);
    assert_eq!(initial_cfg_json["bind-address"], "*");
    assert_eq!(initial_cfg_json["mode"], "rule");
    assert_eq!(initial_cfg_json["log-level"], "silent");
    assert_eq!(initial_cfg_json["ipv6"], false);
    assert_eq!(initial_cfg_json["tun"]["enable"], false);
    assert_eq!(initial_cfg_json["tun"]["device"], "Dart TUN");
    assert_eq!(initial_cfg_json["tun"]["stack"], "gvisor");
    assert_eq!(
        initial_cfg_json["tun"]["mtu"],
        fletch::config::DEFAULT_TUN_MTU
    );
    assert_eq!(initial_cfg_json["tun"]["auto-route"], true);
    assert_eq!(initial_cfg_json["tun"]["strict-route"], true);
    assert_eq!(initial_cfg_json["tun"]["auto-detect-interface"], true);

    let patch_resp = api_request(
        api_addr,
        "PATCH",
        "/configs",
        Some(r#"{"mode":"global","log-level":"warning","allow-lan":true,"bind-address":"127.0.0.1"}"#),
    )
    .await;
    assert!(patch_resp.contains("204"));
    let cfg_resp = api_request(api_addr, "GET", "/configs", None).await;
    assert!(cfg_resp.starts_with("HTTP/1.1 200"));
    let cfg_body = cfg_resp.split("\r\n\r\n").nth(1).unwrap();
    let cfg_json: serde_json::Value = serde_json::from_str(cfg_body).unwrap();
    assert_configs_key_parity(&cfg_json);
    assert_eq!(cfg_json["port"], 0);
    assert_eq!(cfg_json["socks-port"], 0);
    assert_eq!(cfg_json["mixed-port"], 0);
    assert_eq!(cfg_json["redir-port"], 0);
    assert_eq!(cfg_json["tproxy-port"], 0);
    assert_eq!(cfg_json["routing-mark"], 0);
    assert_eq!(cfg_json["interface-name"], "");
    assert_eq!(cfg_json["allow-lan"], true);
    assert_eq!(cfg_json["bind-address"], "127.0.0.1");
    assert_eq!(cfg_json["mode"], "global");
    assert_eq!(cfg_json["log-level"], "warning");
    assert_eq!(cfg_json["ipv6"], false);
    assert_eq!(cfg_json["tun"]["enable"], false);
    assert_eq!(cfg_json["tun"]["device"], "Dart TUN");
    assert_eq!(cfg_json["tun"]["stack"], "gvisor");
    assert_eq!(cfg_json["tun"]["mtu"], fletch::config::DEFAULT_TUN_MTU);
    assert_eq!(cfg_json["tun"]["auto-route"], true);
    assert_eq!(cfg_json["tun"]["strict-route"], true);
    assert_eq!(cfg_json["tun"]["auto-detect-interface"], true);

    let patch_tun_resp = api_request(
        api_addr,
        "PATCH",
        "/configs",
        Some(r#"{"tun":{"device":"FletchTun","stack":"mixed","mtu":1420,"auto-route":false,"strict-route":false,"auto-detect-interface":false}}"#),
    )
    .await;
    assert!(patch_tun_resp.contains("204"));
    let cfg_resp2 = api_request(api_addr, "GET", "/configs", None).await;
    assert!(cfg_resp2.starts_with("HTTP/1.1 200"));
    let cfg_body2 = cfg_resp2.split("\r\n\r\n").nth(1).unwrap();
    let cfg_json2: serde_json::Value = serde_json::from_str(cfg_body2).unwrap();
    assert_configs_key_parity(&cfg_json2);
    assert_eq!(cfg_json2["tun"]["enable"], false);
    assert_eq!(cfg_json2["tun"]["device"], "FletchTun");
    assert_eq!(cfg_json2["tun"]["stack"], "mixed");
    assert_eq!(cfg_json2["tun"]["mtu"], 1420);
    assert_eq!(cfg_json2["tun"]["auto-route"], false);
    assert_eq!(cfg_json2["tun"]["strict-route"], false);
    assert_eq!(cfg_json2["tun"]["auto-detect-interface"], false);

    // Verify all 19 fields after PUT /configs reload
    let put_yaml = r#"
port: 7890
socks-port: 7891
mixed-port: 7892
redir-port: 7893
tproxy-port: 7894
routing-mark: 6666
interface-name: eth0
allow-lan: false
bind-address: "0.0.0.0"
mode: direct
log-level: debug
ipv6: true
tun:
  enable: false
  device: "ReloadedTun"
  stack: system
  mtu: 1400
  auto-route: true
  strict-route: false
  auto-detect-interface: true
rules:
  - MATCH,DIRECT
"#;
    let put_body = serde_json::json!({ "payload": put_yaml }).to_string();
    let put_resp = api_request(api_addr, "PUT", "/configs", Some(&put_body)).await;
    assert!(put_resp.contains("204"), "PUT /configs failed: {put_resp}");
    let cfg_resp3 = api_request(api_addr, "GET", "/configs", None).await;
    assert!(cfg_resp3.starts_with("HTTP/1.1 200"));
    let cfg_body3 = cfg_resp3.split("\r\n\r\n").nth(1).unwrap();
    let cfg_json3: serde_json::Value = serde_json::from_str(cfg_body3).unwrap();
    assert_configs_key_parity(&cfg_json3);
    assert_eq!(cfg_json3["port"], 7890);
    assert_eq!(cfg_json3["socks-port"], 7891);
    assert_eq!(cfg_json3["mixed-port"], 7892);
    assert_eq!(cfg_json3["redir-port"], 7893);
    assert_eq!(cfg_json3["tproxy-port"], 7894);
    assert_eq!(cfg_json3["routing-mark"], 6666);
    assert_eq!(cfg_json3["interface-name"], "eth0");
    assert_eq!(cfg_json3["allow-lan"], false);
    assert_eq!(cfg_json3["bind-address"], "0.0.0.0");
    assert_eq!(cfg_json3["mode"], "direct");
    assert_eq!(cfg_json3["log-level"], "debug");
    assert_eq!(cfg_json3["ipv6"], true);
    assert_eq!(cfg_json3["tun"]["enable"], false);
    assert_eq!(cfg_json3["tun"]["device"], "ReloadedTun");
    assert_eq!(cfg_json3["tun"]["stack"], "system");
    assert_eq!(cfg_json3["tun"]["mtu"], 1400);
    assert_eq!(cfg_json3["tun"]["auto-route"], true);
    assert_eq!(cfg_json3["tun"]["strict-route"], false);
    assert_eq!(cfg_json3["tun"]["auto-detect-interface"], true);

    fletch::log_store::LogHub::global().set_level(prev_log_level);
    fletch::dns::set_linux_egress_options(0, "");
    shutdown.cancel();
    let _ = DialFeedbackStore::global().snapshot_since(0, true);
}

#[tokio::test]
async fn tier1_protocols_roundtrip_shadowsocks_trojan_vless_vmess_anytls_hy2_tuic() {
    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let dns = DnsResolver::new(&Default::default(), &Default::default(), geo, false);
    let target = TargetAddr::Domain("echo.local".to_string(), 8080);
    let meta = Metadata::from_target(Network::Tcp, "Test", None, target.clone());

    // 1) Classic Shadowsocks AEAD (aes-128-gcm) loopback server + client roundtrip
    {
        let ss_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ss_addr = ss_listener.local_addr().unwrap();
        let pw = "ss-secret-pass";
        let master_key: [u8; 16] = Md5::digest(pw.as_bytes()).into();

        tokio::spawn(async move {
            let (mut s, _) = ss_listener.accept().await.unwrap();
            let mut salt = [0u8; 16];
            s.read_exact(&mut salt).await.unwrap();
            let hk = Hkdf::<Sha1>::new(Some(&salt), &master_key);
            let mut subkey = [0u8; 16];
            hk.expand(b"ss-subkey", &mut subkey).unwrap();
            let dec = Aes128Gcm::new_from_slice(&subkey).unwrap();

            let mut enc_len = [0u8; 18];
            s.read_exact(&mut enc_len).await.unwrap();
            let len_plain = dec
                .decrypt(Nonce::from_slice(&[0u8; 12]), &enc_len[..])
                .unwrap();
            let clen = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
            let mut enc_body = vec![0u8; clen + 16];
            s.read_exact(&mut enc_body).await.unwrap();
            let mut n1 = [0u8; 12];
            n1[0] = 1;
            let body = dec.decrypt(Nonce::from_slice(&n1), &enc_body[..]).unwrap();
            let (addr, off) = TargetAddr::parse_socks5_slice(&body).unwrap();
            assert_eq!(addr.host_str(), "echo.local");
            let payload = &body[off..];

            // Reply with salt + encrypted chunk
            let resp_salt = [7u8; 16];
            let hk2 = Hkdf::<Sha1>::new(Some(&resp_salt), &master_key);
            let mut rsub = [0u8; 16];
            hk2.expand(b"ss-subkey", &mut rsub).unwrap();
            let enc = Aes128Gcm::new_from_slice(&rsub).unwrap();
            let rlen = enc
                .encrypt(
                    Nonce::from_slice(&[0u8; 12]),
                    &(payload.len() as u16).to_be_bytes()[..],
                )
                .unwrap();
            let rbody = enc.encrypt(Nonce::from_slice(&n1), payload).unwrap();
            s.write_all(&resp_salt).await.unwrap();
            s.write_all(&rlen).await.unwrap();
            s.write_all(&rbody).await.unwrap();
            let _ = s.shutdown().await;
            let mut drain = [0u8; 8];
            let _ = tokio::time::timeout(Duration::from_millis(100), s.read(&mut drain)).await;
        });

        let cfg = serde_yaml::from_str(&format!(
            "name: ss1\ntype: ss\nserver: 127.0.0.1\nport: {}\ncipher: aes-128-gcm\npassword: {pw}",
            ss_addr.port()
        ))
        .unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let mut dialed = ob.dial_tcp(&meta).await.unwrap();
        dialed.stream.write_all(b"ping-ss-aead").await.unwrap();
        dialed.stream.flush().await.unwrap();
        let mut resp = [0u8; 32];
        let n = dialed.stream.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"ping-ss-aead");
    }

    // 2) Shadowsocks-2022 (2022-blake3-aes-128-gcm) loopback server + client roundtrip
    {
        let ss22_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ss22_addr = ss22_listener.local_addr().unwrap();
        let psk = [0x42u8; 16];
        let psk_b64 = base64::engine::general_purpose::STANDARD.encode(psk);

        tokio::spawn(async move {
            let (mut s, _) = ss22_listener.accept().await.unwrap();
            let mut salt = [0u8; 16];
            s.read_exact(&mut salt).await.unwrap();
            let mut mat = Vec::new();
            mat.extend_from_slice(&psk);
            mat.extend_from_slice(&salt);
            let sub = blake3::derive_key("shadowsocks 2022 session subkey", &mat);
            let dec = Aes128Gcm::new_from_slice(&sub[..16]).unwrap();

            let mut enc_fixed = [0u8; 11 + 16];
            s.read_exact(&mut enc_fixed).await.unwrap();
            let fixed = dec
                .decrypt(Nonce::from_slice(&[0u8; 12]), &enc_fixed[..])
                .unwrap();
            assert_eq!(fixed[0], 0x00);
            let vlen = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
            let mut enc_var = vec![0u8; vlen + 16];
            s.read_exact(&mut enc_var).await.unwrap();
            let mut n1 = [0u8; 12];
            n1[0] = 1;
            let var = dec.decrypt(Nonce::from_slice(&n1), &enc_var[..]).unwrap();
            let (addr, off) = TargetAddr::parse_socks5_slice(&var).unwrap();
            assert_eq!(addr.host_str(), "echo.local");
            let pad_len = u16::from_be_bytes([var[off], var[off + 1]]) as usize;
            let payload = &var[off + 2 + pad_len..];

            let resp_salt = [9u8; 16];
            let mut rmat = Vec::new();
            rmat.extend_from_slice(&psk);
            rmat.extend_from_slice(&resp_salt);
            let rsub = blake3::derive_key("shadowsocks 2022 session subkey", &rmat);
            let enc = Aes128Gcm::new_from_slice(&rsub[..16]).unwrap();
            let now_ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let mut rfixed = BytesMut::new();
            rfixed.put_u8(0x01);
            rfixed.put_u64(now_ts);
            rfixed.put_slice(&salt);
            rfixed.put_u16(payload.len() as u16);
            let enc_rfixed = enc
                .encrypt(Nonce::from_slice(&[0u8; 12]), rfixed.as_ref())
                .unwrap();
            let enc_rbody = enc.encrypt(Nonce::from_slice(&n1), payload).unwrap();
            s.write_all(&resp_salt).await.unwrap();
            s.write_all(&enc_rfixed).await.unwrap();
            s.write_all(&enc_rbody).await.unwrap();
            let _ = s.shutdown().await;
            let mut drain = [0u8; 8];
            let _ = tokio::time::timeout(Duration::from_millis(100), s.read(&mut drain)).await;
        });

        let cfg = serde_yaml::from_str(&format!(
            "name: ss22\ntype: ss\nserver: 127.0.0.1\nport: {}\ncipher: 2022-blake3-aes-128-gcm\npassword: {psk_b64}",
            ss22_addr.port()
        ))
        .unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let mut dialed = ob.dial_tcp(&meta).await.unwrap();
        dialed.stream.write_all(b"ping-ss2022").await.unwrap();
        dialed.stream.flush().await.unwrap();
        let mut resp = [0u8; 32];
        let n = dialed.stream.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"ping-ss2022");
    }

    // 3) Trojan over TLS loopback server + client roundtrip
    {
        let (cert, key) = generate_self_signed_tls();
        let server_cfg = Arc::new(
            fletch::ring_server_config_builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        );
        let acceptor = TlsAcceptor::from(server_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_hash = hex::encode(Sha224::digest(b"trojan-pw"));

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut hbuf = [0u8; 58];
            tls.read_exact(&mut hbuf).await.unwrap();
            assert_eq!(&hbuf[..56], expected_hash.as_bytes());
            assert_eq!(&hbuf[56..58], b"\r\n");
            let cmd = tls.read_u8().await.unwrap();
            assert_eq!(cmd, 0x01);
            let dst = TargetAddr::read_socks5(&mut tls).await.unwrap();
            assert_eq!(dst.host_str(), "echo.local");
            let mut crlf = [0u8; 2];
            tls.read_exact(&mut crlf).await.unwrap();
            let mut p = [0u8; 11];
            tls.read_exact(&mut p).await.unwrap();
            tls.write_all(&p).await.unwrap();
            let _ = tls.shutdown().await;
            let mut drain = [0u8; 8];
            let _ = tokio::time::timeout(Duration::from_millis(100), tls.read(&mut drain)).await;
        });

        let cfg = serde_yaml::from_str(&format!(
            "name: tj1\ntype: trojan\nserver: 127.0.0.1\nport: {}\npassword: trojan-pw\nsni: localhost\nskip-cert-verify: true",
            addr.port()
        ))
        .unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let mut dialed = ob.dial_tcp(&meta).await.unwrap();
        dialed.stream.write_all(b"ping-trojan").await.unwrap();
        dialed.stream.flush().await.unwrap();
        let mut resp = [0u8; 11];
        dialed.stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"ping-trojan");
    }

    // 4) VLESS over WebSocket loopback server + client roundtrip
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uid = uuid::Uuid::new_v4();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let first = ws.next().await.unwrap().unwrap().into_data();
            assert_eq!(first[0], 0x00);
            assert_eq!(&first[1..17], uid.as_bytes());
            let addons_len = first[17] as usize;
            let cmd_off = 18 + addons_len;
            assert_eq!(first[cmd_off], 0x01);
            // Parse VLESS target address: port(2B) + atype(1B) + domain(len + bytes)
            let addr_off = cmd_off + 1;
            let atype = first[addr_off + 2];
            let hdr_end = match atype {
                0x01 => addr_off + 3 + 4,
                0x02 => addr_off + 4 + (first[addr_off + 3] as usize),
                0x03 => addr_off + 3 + 16,
                other => panic!("unexpected VLESS atype {other}"),
            };
            let data = if first.len() > hdr_end {
                first[hdr_end..].to_vec()
            } else {
                ws.next().await.unwrap().unwrap().into_data().to_vec()
            };
            let mut reply = Vec::new();
            reply.extend_from_slice(&[0x00, 0x00]); // VLESS response header
            reply.extend_from_slice(&data);
            ws.send(tokio_tungstenite::tungstenite::Message::Binary(
                reply.into(),
            ))
            .await
            .unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(100), ws.next()).await;
        });

        let cfg = serde_yaml::from_str(&format!(
            "name: vl1\ntype: vless\nserver: 127.0.0.1\nport: {}\nuuid: {uid}\ntls: false\nnetwork: ws\nws-opts:\n  path: /vl",
            addr.port()
        ))
        .unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let mut dialed = ob.dial_tcp(&meta).await.unwrap();
        dialed.stream.write_all(b"ping-vless-ws").await.unwrap();
        dialed.stream.flush().await.unwrap();
        let mut resp = [0u8; 13];
        dialed.stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"ping-vless-ws");
    }

    // 5) VMess AEAD loopback server + client roundtrip
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uid = uuid::Uuid::new_v4();
        let mut mh = Md5::new();
        mh.update(uid.as_bytes());
        mh.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        let cmd_key: [u8; 16] = mh.finalize().into();

        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut auth_id = [0u8; 16];
            s.read_exact(&mut auth_id).await.unwrap();
            // Verify AuthID decrypts cleanly with AES Auth ID Encryption key
            let auth_key = vmess_kdf(&cmd_key, &[b"AES Auth ID Encryption"]);
            let mut blk = aes::Block::from(auth_id);
            Aes128::new_from_slice(&auth_key[..16])
                .unwrap()
                .decrypt_block(&mut blk);
            let crc = u32::from_be_bytes([blk[12], blk[13], blk[14], blk[15]]);
            assert_eq!(crc, crc32fast::hash(&blk[..12]));

            let mut enc_len = [0u8; 18];
            s.read_exact(&mut enc_len).await.unwrap();
            let mut conn_nonce = [0u8; 8];
            s.read_exact(&mut conn_nonce).await.unwrap();
            let lkey = vmess_kdf(
                &cmd_key,
                &[b"VMess Header AEAD Key_Length", &auth_id, &conn_nonce],
            );
            let liv = vmess_kdf(
                &cmd_key,
                &[b"VMess Header AEAD Nonce_Length", &auth_id, &conn_nonce],
            );
            let lplain = Aes128Gcm::new_from_slice(&lkey[..16])
                .unwrap()
                .decrypt(
                    Nonce::from_slice(&liv[..12]),
                    aes_gcm::aead::Payload {
                        msg: &enc_len,
                        aad: &auth_id,
                    },
                )
                .unwrap();
            let hlen = u16::from_be_bytes([lplain[0], lplain[1]]) as usize;
            let mut enc_hdr = vec![0u8; hlen + 16];
            s.read_exact(&mut enc_hdr).await.unwrap();
            let hkey = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key", &auth_id, &conn_nonce]);
            let hiv = vmess_kdf(
                &cmd_key,
                &[b"VMess Header AEAD Nonce", &auth_id, &conn_nonce],
            );
            let hplain = Aes128Gcm::new_from_slice(&hkey[..16])
                .unwrap()
                .decrypt(
                    Nonce::from_slice(&hiv[..12]),
                    aes_gcm::aead::Payload {
                        msg: &enc_hdr,
                        aad: &auth_id,
                    },
                )
                .unwrap();
            let req_iv: [u8; 16] = hplain[1..17].try_into().unwrap();
            let req_key: [u8; 16] = hplain[17..33].try_into().unwrap();
            let resp_v = hplain[33];

            let resp_key_full: [u8; 32] = Sha256::digest(req_key).into();
            let resp_iv_full: [u8; 32] = Sha256::digest(req_iv).into();
            let resp_key = &resp_key_full[..16];
            let resp_iv = &resp_iv_full[..16];

            // Read 1 encrypted data chunk
            let clen = s.read_u16().await.unwrap() as usize;
            let mut ct = vec![0u8; clen];
            s.read_exact(&mut ct).await.unwrap();
            let mut dnonce = [0u8; 12];
            dnonce[2..12].copy_from_slice(&req_iv[2..12]);
            let plain = Aes128Gcm::new_from_slice(&req_key)
                .unwrap()
                .decrypt(Nonce::from_slice(&dnonce), ct.as_ref())
                .unwrap();

            // Send AEAD response header + encrypted echo chunk
            let rlkey = vmess_kdf(resp_key, &[b"AEAD Resp Header Len Key"]);
            let rliv = vmess_kdf(resp_iv, &[b"AEAD Resp Header Len IV"]);
            let enc_rlen = Aes128Gcm::new_from_slice(&rlkey[..16])
                .unwrap()
                .encrypt(Nonce::from_slice(&rliv[..12]), &4u16.to_be_bytes()[..])
                .unwrap();
            let rhkey = vmess_kdf(resp_key, &[b"AEAD Resp Header Key"]);
            let rhiv = vmess_kdf(resp_iv, &[b"AEAD Resp Header IV"]);
            let enc_rhdr = Aes128Gcm::new_from_slice(&rhkey[..16])
                .unwrap()
                .encrypt(Nonce::from_slice(&rhiv[..12]), &[resp_v, 0, 0, 0][..])
                .unwrap();
            s.write_all(&enc_rlen).await.unwrap();
            s.write_all(&enc_rhdr).await.unwrap();

            let mut rnonce = [0u8; 12];
            rnonce[2..12].copy_from_slice(&resp_iv[2..12]);
            let enc_chunk = Aes128Gcm::new_from_slice(resp_key)
                .unwrap()
                .encrypt(Nonce::from_slice(&rnonce), plain.as_ref())
                .unwrap();
            s.write_u16(enc_chunk.len() as u16).await.unwrap();
            s.write_all(&enc_chunk).await.unwrap();
            let _ = s.shutdown().await;
            let mut drain = [0u8; 8];
            let _ = tokio::time::timeout(Duration::from_millis(100), s.read(&mut drain)).await;
        });

        let cfg = serde_yaml::from_str(&format!(
            "name: vm1\ntype: vmess\nserver: 127.0.0.1\nport: {}\nuuid: {uid}\ncipher: aes-128-gcm\ntls: false",
            addr.port()
        ))
        .unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let mut dialed = ob.dial_tcp(&meta).await.unwrap();
        dialed.stream.write_all(b"ping-vmess-aead").await.unwrap();
        dialed.stream.flush().await.unwrap();
        let mut resp = [0u8; 15];
        dialed.stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"ping-vmess-aead");
    }

    // 6) AnyTLS over TLS loopback server + client roundtrip
    {
        let (cert, key) = generate_self_signed_tls();
        let server_cfg = Arc::new(
            fletch::ring_server_config_builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        );
        let acceptor = TlsAcceptor::from(server_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_pw: [u8; 32] = Sha256::digest(b"anytls-pw").into();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut pw = [0u8; 32];
            tls.read_exact(&mut pw).await.unwrap();
            assert_eq!(pw, expected_pw);
            let pad_len = tls.read_u16().await.unwrap() as usize;
            let mut pad = vec![0u8; pad_len];
            tls.read_exact(&mut pad).await.unwrap();

            let mut hdr = [0u8; 7];
            let mut got_addr = false;
            loop {
                tls.read_exact(&mut hdr).await.unwrap();
                let cmd = hdr[0];
                let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                let mut payload = vec![0u8; len];
                if len > 0 {
                    tls.read_exact(&mut payload).await.unwrap();
                }
                if cmd == 2 {
                    if !got_addr {
                        let (dst, _) = TargetAddr::parse_socks5_slice(&payload).unwrap();
                        assert_eq!(dst.host_str(), "echo.local");
                        got_addr = true;
                    } else {
                        // Echo back PSH frame on same stream ID
                        let mut frame = BytesMut::new();
                        frame.put_u8(2);
                        frame.put_u32(sid);
                        frame.put_u16(payload.len() as u16);
                        frame.put_slice(&payload);
                        tls.write_all(&frame).await.unwrap();
                        tls.flush().await.unwrap();
                        let mut drain = [0u8; 8];
                        let _ =
                            tokio::time::timeout(Duration::from_millis(100), tls.read(&mut drain))
                                .await;
                        break;
                    }
                }
            }
        });

        let cfg = serde_yaml::from_str(&format!(
            "name: any1\ntype: anytls\nserver: 127.0.0.1\nport: {}\npassword: anytls-pw\nsni: localhost\nskip-cert-verify: true",
            addr.port()
        ))
        .unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let mut dialed = ob.dial_tcp(&meta).await.unwrap();
        dialed.stream.write_all(b"ping-anytls").await.unwrap();
        dialed.stream.flush().await.unwrap();
        let mut resp = [0u8; 11];
        dialed.stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"ping-anytls");
    }

    // 7) Hysteria2 QUIC + Brutal + Salamander loopback server + client roundtrip
    {
        let (cert, key) = generate_self_signed_tls();
        let mut srv_tls = fletch::ring_server_config_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let qsrv =
            QuinnServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(srv_tls).unwrap()));
        let std_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_addr = std_udp.local_addr().unwrap();
        let runtime = quinn::default_runtime().unwrap();
        let base_sock = runtime.wrap_udp_socket(std_udp).unwrap();
        let obf_sock = Arc::new(SalamanderUdpSocket::new(base_sock, b"sal-pw".to_vec()));
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(qsrv),
            obf_sock,
            runtime,
        )
        .unwrap();

        tokio::spawn(async move {
            let incoming = endpoint.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            // Handle H3 auth stream
            let (mut auth_s, mut auth_r) = conn.accept_bi().await.unwrap();
            let ftype = read_quic_varint_async(&mut auth_r).await.unwrap();
            assert_eq!(ftype, 0x01);
            let flen = read_quic_varint_async(&mut auth_r).await.unwrap() as usize;
            let mut body = vec![0u8; flen];
            auth_r.read_exact(&mut body).await.unwrap();
            assert!(body.windows(6).any(|w| w == b"hy2-pw"));
            // Send H3 HEADERS response containing status "233"
            let mut resp = BytesMut::new();
            let qpack = b"\x00\x00233";
            write_quic_varint(0x01, &mut resp);
            write_quic_varint(qpack.len() as u64, &mut resp);
            resp.put_slice(qpack);
            auth_s.write_all(&resp).await.unwrap();
            let _ = auth_s.finish();

            // Accept Hysteria2 TCP stream (0x401)
            let (mut s, mut r) = conn.accept_bi().await.unwrap();
            let stype = read_quic_varint_async(&mut r).await.unwrap();
            assert_eq!(stype, 0x401);
            let alen = read_quic_varint_async(&mut r).await.unwrap() as usize;
            let mut abuf = vec![0u8; alen];
            r.read_exact(&mut abuf).await.unwrap();
            assert_eq!(&abuf, b"echo.local:8080");
            let plen = read_quic_varint_async(&mut r).await.unwrap() as usize;
            if plen > 0 {
                let mut pbuf = vec![0u8; plen];
                r.read_exact(&mut pbuf).await.unwrap();
            }
            // Send status=0x00, msg_len=0, pad_len=0
            s.write_all(&[0x00, 0x00, 0x00]).await.unwrap();
            let mut payload = [0u8; 14];
            r.read_exact(&mut payload).await.unwrap();
            s.write_all(&payload).await.unwrap();
            let _ = s.finish();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let cfg = serde_yaml::from_str(&format!(
            "name: hy2\ntype: hysteria2\nserver: 127.0.0.1\nport: {}\npassword: hy2-pw\nobfs: salamander\nobfs-password: sal-pw\nup: 50 Mbps\ndown: 100 Mbps\nsni: localhost\nskip-cert-verify: true",
            srv_addr.port()
        ))
        .unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let mut dialed = ob.dial_tcp(&meta).await.unwrap();
        dialed.stream.write_all(b"ping-hysteria2").await.unwrap();
        dialed.stream.flush().await.unwrap();
        let mut resp = [0u8; 14];
        dialed.stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"ping-hysteria2");
    }

    // 8) TUIC v5 QUIC loopback server + client roundtrip
    {
        let (cert, key) = generate_self_signed_tls();
        let mut srv_tls = fletch::ring_server_config_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let qsrv =
            QuinnServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(srv_tls).unwrap()));
        let std_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_addr = std_udp.local_addr().unwrap();
        let runtime = quinn::default_runtime().unwrap();
        let base_sock = runtime.wrap_udp_socket(std_udp).unwrap();
        let obf_sock = Arc::new(SalamanderUdpSocket::new(base_sock, b"tuic-sal".to_vec()));
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(qsrv),
            obf_sock,
            runtime,
        )
        .unwrap();
        let uid = uuid::Uuid::new_v4();

        tokio::spawn(async move {
            let incoming = endpoint.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            // Verify Authenticate uni stream (0x05 0x00 + uuid + 32B exporter token)
            let mut auth_uni = conn.accept_uni().await.unwrap();
            let mut auth = [0u8; 50];
            auth_uni.read_exact(&mut auth).await.unwrap();
            assert_eq!(auth[0], 0x05);
            assert_eq!(auth[1], 0x00);
            assert_eq!(&auth[2..18], uid.as_bytes());
            let mut expected_tok = [0u8; 32];
            conn.export_keying_material(&mut expected_tok, uid.as_bytes(), b"tuic-pw")
                .unwrap();
            assert_eq!(&auth[18..50], &expected_tok);

            // Accept Connect bi stream (0x05 0x01 + TUICAddr)
            let (mut s, mut r) = conn.accept_bi().await.unwrap();
            let mut head = [0u8; 2];
            r.read_exact(&mut head).await.unwrap();
            assert_eq!(head, [0x05, 0x01]);
            let mut abuf = [0u8; 14]; // 0x00 + len(10) + "echo.local" + port(2)
            r.read_exact(&mut abuf).await.unwrap();
            let (parsed, _) = TargetAddr::parse_tuic_slice(&abuf).unwrap();
            assert_eq!(parsed.unwrap().host_str(), "echo.local");

            let mut payload = [0u8; 11];
            r.read_exact(&mut payload).await.unwrap();
            s.write_all(&payload).await.unwrap();
            let _ = s.finish();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let cfg = serde_yaml::from_str(&format!(
            "name: tuic1\ntype: tuic\nserver: 127.0.0.1\nport: {}\nuuid: {uid}\npassword: tuic-pw\nobfs: salamander\nobfs-password: tuic-sal\nsni: localhost\nskip-cert-verify: true",
            srv_addr.port()
        ))
        .unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let mut dialed = ob.dial_tcp(&meta).await.unwrap();
        dialed.stream.write_all(b"ping-tuicv5").await.unwrap();
        dialed.stream.flush().await.unwrap();
        let mut resp = [0u8; 11];
        dialed.stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"ping-tuicv5");
    }
}

// ==================== 3. Multi-Session Concurrent UDP Demux (Hysteria2 & TUIC v5) ====================

#[tokio::test]
async fn multi_session_concurrent_udp_demux_hy2_and_tuic() {
    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let dns = DnsResolver::new(&Default::default(), &Default::default(), geo, false);

    // --- A) Hysteria2 8 concurrent UDP sessions on 1 shared QUIC connection ---
    {
        let (cert, key) = generate_self_signed_tls();
        let mut srv_tls = fletch::ring_server_config_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let qsrv =
            QuinnServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(srv_tls).unwrap()));
        let std_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_addr = std_udp.local_addr().unwrap();
        let runtime = quinn::default_runtime().unwrap();
        let base_sock = runtime.wrap_udp_socket(std_udp).unwrap();
        let obf_sock = Arc::new(SalamanderUdpSocket::new(base_sock, b"sal-demux".to_vec()));
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(qsrv),
            obf_sock,
            runtime,
        )
        .unwrap();

        let srv_stop = CancellationToken::new();
        let srv_stop_c = srv_stop.clone();
        tokio::spawn(async move {
            let Some(incoming) = endpoint.accept().await else {
                return;
            };
            let Ok(conn) = incoming.await else {
                return;
            };
            let (mut auth_s, mut auth_r) = conn.accept_bi().await.unwrap();
            let _ = read_quic_varint_async(&mut auth_r).await.unwrap();
            let flen = read_quic_varint_async(&mut auth_r).await.unwrap() as usize;
            let mut body = vec![0u8; flen];
            auth_r.read_exact(&mut body).await.unwrap();
            let mut resp = BytesMut::new();
            let qpack = b"\x00\x00233";
            write_quic_varint(0x01, &mut resp);
            write_quic_varint(qpack.len() as u64, &mut resp);
            resp.put_slice(qpack);
            auth_s.write_all(&resp).await.unwrap();
            let _ = auth_s.finish();

            // Echo every incoming Hysteria2 UDP datagram right back with the exact same session_id
            loop {
                tokio::select! {
                    _ = srv_stop_c.cancelled() => break,
                    res = conn.read_datagram() => {
                        let Ok(dgram) = res else { break; };
                        if dgram.len() >= 9 {
                            let sid = u32::from_be_bytes([dgram[0], dgram[1], dgram[2], dgram[3]]);
                            let pid = u16::from_be_bytes([dgram[4], dgram[5]]);
                            if let Some((alen, vlen)) = read_quic_varint_slice(&dgram[8..]) {
                                let aend = 8 + vlen + alen as usize;
                                if aend <= dgram.len() {
                                    let mut out = BytesMut::with_capacity(dgram.len());
                                    out.put_u32(sid);
                                    out.put_u16(pid);
                                    out.put_u8(0);
                                    out.put_u8(1);
                                    out.put_slice(&dgram[8..aend]);
                                    out.put_slice(&dgram[aend..]);
                                    let _ = conn.send_datagram(out.freeze());
                                }
                            }
                        }
                    }
                }
            }
        });

        let cfg = serde_yaml::from_str(&format!(
            "name: hy2-mux\ntype: hysteria2\nserver: 127.0.0.1\nport: {}\npassword: hy2-pw\nobfs: salamander\nobfs-password: sal-demux\nsni: localhost\nskip-cert-verify: true",
            srv_addr.port()
        ))
        .unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();

        let mut handles = Vec::new();
        for sess_idx in 0..8usize {
            let ob_c = ob.clone();
            handles.push(tokio::spawn(async move {
                let target = TargetAddr::Ip(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    5300 + sess_idx as u16,
                ));
                let meta = Metadata::from_target(Network::Udp, "test", None, target.clone());
                let dialed = ob_c.dial_udp(&meta).await.unwrap();
                let mut rbuf = [0u8; 256];
                for seq in 0..10u32 {
                    let msg = format!("hy2-s{sess_idx}-p{seq}");
                    let pkt_deadline = Instant::now() + Duration::from_secs(4);
                    let mut matched = false;
                    while Instant::now() < pkt_deadline {
                        dialed.conn.send_to(msg.as_bytes(), &target).await.unwrap();
                        if let Ok(Ok((n, from))) = tokio::time::timeout(
                            Duration::from_millis(250),
                            dialed.conn.recv_from(&mut rbuf),
                        )
                        .await
                        {
                            if &rbuf[..n] == msg.as_bytes() && from == target {
                                matched = true;
                                break;
                            }
                        }
                    }
                    assert!(matched, "Hysteria2 UDP demux timeout for {msg}");
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        srv_stop.cancel();
    }

    // --- B) TUIC v5 8 concurrent UDP sessions on 1 shared QUIC connection ---
    {
        let (cert, key) = generate_self_signed_tls();
        let mut srv_tls = fletch::ring_server_config_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let qsrv =
            QuinnServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(srv_tls).unwrap()));
        let std_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_addr = std_udp.local_addr().unwrap();
        let runtime = quinn::default_runtime().unwrap();
        let base_sock = runtime.wrap_udp_socket(std_udp).unwrap();
        let obf_sock = Arc::new(SalamanderUdpSocket::new(
            base_sock,
            b"tuic-demux-sal".to_vec(),
        ));
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(qsrv),
            obf_sock,
            runtime,
        )
        .unwrap();
        let uid = uuid::Uuid::new_v4();

        let srv_stop = CancellationToken::new();
        let srv_stop_c = srv_stop.clone();
        tokio::spawn(async move {
            let Some(incoming) = endpoint.accept().await else {
                return;
            };
            let Ok(conn) = incoming.await else {
                return;
            };
            let mut auth_uni = conn.accept_uni().await.unwrap();
            let mut auth = [0u8; 50];
            auth_uni.read_exact(&mut auth).await.unwrap();

            loop {
                tokio::select! {
                    _ = srv_stop_c.cancelled() => break,
                    res = conn.read_datagram() => {
                        let Ok(dgram) = res else { break; };
                        if dgram.len() >= 11 && dgram[0] == 0x05 && dgram[1] == 0x02 {
                            let _ = conn.send_datagram(dgram);
                        }
                    }
                }
            }
        });

        let cfg = serde_yaml::from_str(&format!(
            "name: tuic-mux\ntype: tuic\nserver: 127.0.0.1\nport: {}\nuuid: {uid}\npassword: tuic-pw\nudp-relay-mode: native\nobfs: salamander\nobfs-password: tuic-demux-sal\nsni: localhost\nskip-cert-verify: true",
            srv_addr.port()
        ))
        .unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();

        let mut handles = Vec::new();
        for sess_idx in 0..8usize {
            let ob_c = ob.clone();
            handles.push(tokio::spawn(async move {
                let target = TargetAddr::Ip(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                    6300 + sess_idx as u16,
                ));
                let meta = Metadata::from_target(Network::Udp, "test", None, target.clone());
                let dialed = ob_c.dial_udp(&meta).await.unwrap();
                let mut rbuf = [0u8; 256];
                for seq in 0..10u32 {
                    let msg = format!("tuic-s{sess_idx}-p{seq}");
                    let pkt_deadline = Instant::now() + Duration::from_secs(4);
                    let mut matched = false;
                    while Instant::now() < pkt_deadline {
                        dialed.conn.send_to(msg.as_bytes(), &target).await.unwrap();
                        if let Ok(Ok((n, from))) = tokio::time::timeout(
                            Duration::from_millis(250),
                            dialed.conn.recv_from(&mut rbuf),
                        )
                        .await
                        {
                            if &rbuf[..n] == msg.as_bytes() && from == target {
                                matched = true;
                                break;
                            }
                        }
                    }
                    assert!(matched, "TUIC UDP demux timeout for {msg}");
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        srv_stop.cancel();
    }
}

// ==================== 5. Server-Speaks-First + 2 MiB Multi-Chunk In-Place AEAD Stress ====================

#[tokio::test]
async fn aead_in_place_and_server_first_protocol_stress() {
    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let dns = DnsResolver::new(&Default::default(), &Default::default(), geo, false);
    let meta = Metadata::from_target(
        Network::Tcp,
        "test",
        None,
        TargetAddr::Domain("ssh.stress.local".to_string(), 22),
    );

    // 1) Server-speaks-first banner over VLESS (client calls `read` BEFORE any `write`!)
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uid = uuid::Uuid::new_v4();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut hdr = [0u8; 19];
            s.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], 0x00);
            assert_eq!(&hdr[1..17], uid.as_bytes());
            assert_eq!(hdr[18], 0x01);
            let _port = s.read_u16().await.unwrap();
            let atype = s.read_u8().await.unwrap();
            assert_eq!(atype, 0x02);
            let dlen = s.read_u8().await.unwrap() as usize;
            let mut dbuf = vec![0u8; dlen];
            s.read_exact(&mut dbuf).await.unwrap();
            assert_eq!(&dbuf, b"ssh.stress.local");
            // Immediately send VLESS resp header + SSH server banner without waiting for client payload!
            s.write_all(b"\x00\x00SSH-2.0-FletchVLESS\r\n")
                .await
                .unwrap();
            s.flush().await.unwrap();
            let _ = s.shutdown().await;
            let mut drain = [0u8; 16];
            let _ = tokio::time::timeout(Duration::from_millis(50), s.read(&mut drain)).await;
        });

        let cfg = serde_yaml::from_str(&format!(
            "name: vl-sf\ntype: vless\nserver: 127.0.0.1\nport: {}\nuuid: {uid}\ntls: false",
            addr.port()
        ))
        .unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let mut dialed = ob.dial_tcp(&meta).await.unwrap();
        assert!(dialed.needs_handshake_on_first_write);
        let mut banner = [0u8; 21];
        tokio::time::timeout(
            Duration::from_secs(3),
            dialed.stream.read_exact(&mut banner),
        )
        .await
        .expect("VLESS server-speaks-first timed out")
        .unwrap();
        assert_eq!(&banner, b"SSH-2.0-FletchVLESS\r\n");
    }

    // 2) Server-speaks-first banner over Trojan over TLS
    {
        let (cert, key) = generate_self_signed_tls();
        let server_cfg = Arc::new(
            fletch::ring_server_config_builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        );
        let acceptor = TlsAcceptor::from(server_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_hash = hex::encode(Sha224::digest(b"tj-sf-pw"));
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut hbuf = [0u8; 58];
            tls.read_exact(&mut hbuf).await.unwrap();
            assert_eq!(&hbuf[..56], expected_hash.as_bytes());
            let _cmd = tls.read_u8().await.unwrap();
            let dst = TargetAddr::read_socks5(&mut tls).await.unwrap();
            assert_eq!(dst.host_str(), "ssh.stress.local");
            let mut crlf = [0u8; 2];
            tls.read_exact(&mut crlf).await.unwrap();
            tls.write_all(b"SSH-2.0-FletchTrojan\r\n").await.unwrap();
            tls.flush().await.unwrap();
            let _ = tls.shutdown().await;
            let mut drain = [0u8; 16];
            let _ = tokio::time::timeout(Duration::from_millis(50), tls.read(&mut drain)).await;
        });

        let cfg = serde_yaml::from_str(&format!(
            "name: tj-sf\ntype: trojan\nserver: 127.0.0.1\nport: {}\npassword: tj-sf-pw\nsni: localhost\nskip-cert-verify: true",
            addr.port()
        ))
        .unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let mut dialed = ob.dial_tcp(&meta).await.unwrap();
        assert!(dialed.needs_handshake_on_first_write);
        let mut banner = [0u8; 22];
        tokio::time::timeout(
            Duration::from_secs(3),
            dialed.stream.read_exact(&mut banner),
        )
        .await
        .expect("Trojan server-speaks-first timed out")
        .unwrap();
        assert_eq!(&banner, b"SSH-2.0-FletchTrojan\r\n");
    }

    // 3) Server-speaks-first + 2 MiB randomized-chunk streaming over Shadowsocks-2022 (`2022-blake3-aes-128-gcm`)
    {
        let psk = [0x77u8; 16];
        let psk_b64 = base64::engine::general_purpose::STANDARD.encode(psk);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = s.set_nodelay(true);
            let mut salt = [0u8; 16];
            s.read_exact(&mut salt).await.unwrap();
            let mut mat = Vec::with_capacity(32);
            mat.extend_from_slice(&psk);
            mat.extend_from_slice(&salt);
            let sub = blake3::derive_key("shadowsocks 2022 session subkey", &mat);
            let dec = Aes128Gcm::new_from_slice(&sub[..16]).unwrap();

            let mut dnonce = [0u8; 12];
            let mut enc_fixed = [0u8; 11 + 16];
            s.read_exact(&mut enc_fixed).await.unwrap();
            let fixed = dec
                .decrypt(Nonce::from_slice(&dnonce), &enc_fixed[..])
                .unwrap();
            inc_nonce_le(&mut dnonce);
            let vlen = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
            let mut enc_var = vec![0u8; vlen + 16];
            s.read_exact(&mut enc_var).await.unwrap();
            let var = dec
                .decrypt(Nonce::from_slice(&dnonce), &enc_var[..])
                .unwrap();
            inc_nonce_le(&mut dnonce);
            let (_, off) = TargetAddr::parse_socks5_slice(&var).unwrap();
            let pad_len = u16::from_be_bytes([var[off], var[off + 1]]) as usize;
            let init_payload = &var[off + 2 + pad_len..];
            assert!(
                init_payload.is_empty(),
                "server-first should arrive with empty initial payload"
            );

            let resp_salt = [0x99u8; 16];
            let mut rmat = Vec::with_capacity(32);
            rmat.extend_from_slice(&psk);
            rmat.extend_from_slice(&resp_salt);
            let rsub = blake3::derive_key("shadowsocks 2022 session subkey", &rmat);
            let enc = Aes128Gcm::new_from_slice(&rsub[..16]).unwrap();
            let mut enonce = [0u8; 12];

            let now_ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let banner = b"SSH-2.0-FletchSS22\r\n";
            let mut rfixed = BytesMut::new();
            rfixed.put_u8(0x01);
            rfixed.put_u64(now_ts);
            rfixed.put_slice(&salt);
            rfixed.put_u16(banner.len() as u16);
            let enc_rfixed = enc
                .encrypt(Nonce::from_slice(&enonce), rfixed.as_ref())
                .unwrap();
            inc_nonce_le(&mut enonce);
            let enc_banner = enc
                .encrypt(Nonce::from_slice(&enonce), &banner[..])
                .unwrap();
            inc_nonce_le(&mut enonce);
            s.write_all(&resp_salt).await.unwrap();
            s.write_all(&enc_rfixed).await.unwrap();
            s.write_all(&enc_banner).await.unwrap();
            s.flush().await.unwrap();

            // Echo arbitrary multi-chunk SS2022 stream back using in-place AEAD
            let mut out = BytesMut::with_capacity(32 * 1024);
            let mut enc_len = [0u8; 2 + 16];
            let mut body_buf = Vec::new();
            loop {
                if s.read_exact(&mut enc_len).await.is_err() {
                    break;
                }
                let plain_len = dec
                    .decrypt(Nonce::from_slice(&dnonce), &enc_len[..])
                    .unwrap();
                inc_nonce_le(&mut dnonce);
                let clen = u16::from_be_bytes([plain_len[0], plain_len[1]]) as usize;
                body_buf.resize(clen + 16, 0);
                if s.read_exact(&mut body_buf).await.is_err() {
                    break;
                }
                let (ct, tag) = body_buf.split_at_mut(clen);
                dec.decrypt_in_place_detached(
                    Nonce::from_slice(&dnonce),
                    b"",
                    ct,
                    Tag::from_slice(tag),
                )
                .unwrap();
                inc_nonce_le(&mut dnonce);

                out.clear();
                let l_off = out.len();
                out.extend_from_slice(&(clen as u16).to_be_bytes());
                let ltag = enc
                    .encrypt_in_place_detached(Nonce::from_slice(&enonce), b"", &mut out[l_off..])
                    .unwrap();
                out.extend_from_slice(ltag.as_slice());
                inc_nonce_le(&mut enonce);

                let b_off = out.len();
                out.extend_from_slice(ct);
                let btag = enc
                    .encrypt_in_place_detached(Nonce::from_slice(&enonce), b"", &mut out[b_off..])
                    .unwrap();
                out.extend_from_slice(btag.as_slice());
                inc_nonce_le(&mut enonce);

                if s.write_all(&out).await.is_err() {
                    break;
                }
            }
            let _ = s.shutdown().await;
        });

        let cfg = serde_yaml::from_str(&format!(
            "name: ss22-stress\ntype: ss\nserver: 127.0.0.1\nport: {}\ncipher: 2022-blake3-aes-128-gcm\npassword: {psk_b64}",
            addr.port()
        ))
        .unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let mut dialed = ob.dial_tcp(&meta).await.unwrap();

        // First: read server-first banner BEFORE writing anything!
        let mut banner = [0u8; 20];
        tokio::time::timeout(
            Duration::from_secs(3),
            dialed.stream.read_exact(&mut banner),
        )
        .await
        .expect("SS2022 server-speaks-first timed out")
        .unwrap();
        assert_eq!(&banner, b"SSH-2.0-FletchSS22\r\n");

        // Second: stream 2 MiB with irregular chunk sizes concurrently
        let total = 2 * 1024 * 1024usize;
        let payload: Vec<u8> = (0..total).map(|i| ((i * 131 + 17) & 0xff) as u8).collect();
        let expected_hash = Sha256::digest(&payload);
        let (mut r, mut w) = tokio::io::split(dialed.stream);

        let payload_w = payload.clone();
        let writer = tokio::spawn(async move {
            let chunk_sizes = [137, 4096, 16383, 16384, 32768, 997, 25000];
            let mut off = 0;
            let mut step = 0;
            while off < payload_w.len() {
                let sz = chunk_sizes[step % chunk_sizes.len()].min(payload_w.len() - off);
                w.write_all(&payload_w[off..off + sz]).await.unwrap();
                off += sz;
                step += 1;
            }
            w.flush().await.unwrap();
            w
        });

        let mut received = Vec::with_capacity(total);
        let mut rbuf = vec![0u8; 24576];
        while received.len() < total {
            let n = r.read(&mut rbuf).await.unwrap();
            assert!(n > 0, "premature EOF at {} / {}", received.len(), total);
            received.extend_from_slice(&rbuf[..n]);
        }
        let mut w = writer.await.unwrap();
        let _ = w.shutdown().await;
        assert_eq!(Sha256::digest(&received), expected_hash);
    }

    // 4) 2 MiB streaming over VMess ChaCha20-Poly1305 in-place AEAD
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uid = uuid::Uuid::new_v4();
        let mut mh = Md5::new();
        mh.update(uid.as_bytes());
        mh.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        let cmd_key: [u8; 16] = mh.finalize().into();

        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = s.set_nodelay(true);
            let mut auth_id = [0u8; 16];
            s.read_exact(&mut auth_id).await.unwrap();
            let auth_key = vmess_kdf(&cmd_key, &[b"AES Auth ID Encryption"]);
            let mut blk = aes::Block::from(auth_id);
            Aes128::new_from_slice(&auth_key[..16])
                .unwrap()
                .decrypt_block(&mut blk);

            let mut enc_len = [0u8; 18];
            s.read_exact(&mut enc_len).await.unwrap();
            let mut conn_nonce = [0u8; 8];
            s.read_exact(&mut conn_nonce).await.unwrap();
            let lkey = vmess_kdf(
                &cmd_key,
                &[b"VMess Header AEAD Key_Length", &auth_id, &conn_nonce],
            );
            let liv = vmess_kdf(
                &cmd_key,
                &[b"VMess Header AEAD Nonce_Length", &auth_id, &conn_nonce],
            );
            let lplain = Aes128Gcm::new_from_slice(&lkey[..16])
                .unwrap()
                .decrypt(
                    Nonce::from_slice(&liv[..12]),
                    aes_gcm::aead::Payload {
                        msg: &enc_len,
                        aad: &auth_id,
                    },
                )
                .unwrap();
            let hlen = u16::from_be_bytes([lplain[0], lplain[1]]) as usize;
            let mut enc_hdr = vec![0u8; hlen + 16];
            s.read_exact(&mut enc_hdr).await.unwrap();
            let hkey = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key", &auth_id, &conn_nonce]);
            let hiv = vmess_kdf(
                &cmd_key,
                &[b"VMess Header AEAD Nonce", &auth_id, &conn_nonce],
            );
            let hplain = Aes128Gcm::new_from_slice(&hkey[..16])
                .unwrap()
                .decrypt(
                    Nonce::from_slice(&hiv[..12]),
                    aes_gcm::aead::Payload {
                        msg: &enc_hdr,
                        aad: &auth_id,
                    },
                )
                .unwrap();
            let req_iv: [u8; 16] = hplain[1..17].try_into().unwrap();
            let req_key: [u8; 16] = hplain[17..33].try_into().unwrap();
            let resp_v = hplain[33];

            let resp_key_full: [u8; 32] = Sha256::digest(req_key).into();
            let resp_iv_full: [u8; 32] = Sha256::digest(req_iv).into();
            let resp_key: [u8; 16] = resp_key_full[..16].try_into().unwrap();
            let resp_iv: [u8; 16] = resp_iv_full[..16].try_into().unwrap();

            let derive_cc_key = |k16: &[u8; 16]| -> [u8; 32] {
                let mut k32 = [0u8; 32];
                let t1: [u8; 16] = Md5::digest(k16).into();
                k32[..16].copy_from_slice(&t1);
                let t2: [u8; 16] = Md5::digest(&k32[..16]).into();
                k32[16..].copy_from_slice(&t2);
                k32
            };
            let dec = ChaCha20Poly1305::new_from_slice(&derive_cc_key(&req_key)).unwrap();
            let enc = ChaCha20Poly1305::new_from_slice(&derive_cc_key(&resp_key)).unwrap();

            // Write AEAD response header immediately
            let rlkey = vmess_kdf(&resp_key, &[b"AEAD Resp Header Len Key"]);
            let rliv = vmess_kdf(&resp_iv, &[b"AEAD Resp Header Len IV"]);
            let enc_rlen = Aes128Gcm::new_from_slice(&rlkey[..16])
                .unwrap()
                .encrypt(Nonce::from_slice(&rliv[..12]), &4u16.to_be_bytes()[..])
                .unwrap();
            let rhkey = vmess_kdf(&resp_key, &[b"AEAD Resp Header Key"]);
            let rhiv = vmess_kdf(&resp_iv, &[b"AEAD Resp Header IV"]);
            let enc_rhdr = Aes128Gcm::new_from_slice(&rhkey[..16])
                .unwrap()
                .encrypt(Nonce::from_slice(&rhiv[..12]), &[resp_v, 0, 0, 0][..])
                .unwrap();
            s.write_all(&enc_rlen).await.unwrap();
            s.write_all(&enc_rhdr).await.unwrap();

            let mut dcnt = 0u16;
            let mut ecnt = 0u16;
            let mut ct_buf = Vec::new();
            let mut out = BytesMut::with_capacity(32 * 1024);
            while let Ok(clen) = s.read_u16().await {
                let clen = clen as usize;
                if clen < 16 {
                    break;
                }
                ct_buf.resize(clen, 0);
                if s.read_exact(&mut ct_buf).await.is_err() {
                    break;
                }
                let mut dnonce = [0u8; 12];
                dnonce[..2].copy_from_slice(&dcnt.to_be_bytes());
                dnonce[2..12].copy_from_slice(&req_iv[2..12]);
                let plen = clen - 16;
                let (ct, tag) = ct_buf.split_at_mut(plen);
                dec.decrypt_in_place_detached(
                    Nonce::from_slice(&dnonce),
                    b"",
                    ct,
                    Tag::from_slice(tag),
                )
                .unwrap();
                dcnt = dcnt.wrapping_add(1);

                let mut enonce = [0u8; 12];
                enonce[..2].copy_from_slice(&ecnt.to_be_bytes());
                enonce[2..12].copy_from_slice(&resp_iv[2..12]);
                out.clear();
                out.put_u16((plen + 16) as u16);
                let off = out.len();
                out.extend_from_slice(ct);
                let etag = enc
                    .encrypt_in_place_detached(Nonce::from_slice(&enonce), b"", &mut out[off..])
                    .unwrap();
                out.extend_from_slice(etag.as_slice());
                ecnt = ecnt.wrapping_add(1);
                if s.write_all(&out).await.is_err() {
                    break;
                }
            }
            let _ = s.shutdown().await;
        });

        let cfg = serde_yaml::from_str(&format!(
            "name: vm-cc\ntype: vmess\nserver: 127.0.0.1\nport: {}\nuuid: {uid}\ncipher: chacha20-poly1305\ntls: false",
            addr.port()
        ))
        .unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let dialed = ob.dial_tcp(&meta).await.unwrap();
        let total = 2 * 1024 * 1024usize;
        let payload: Vec<u8> = (0..total).map(|i| ((i * 73 + 5) & 0xff) as u8).collect();
        let expected_hash = Sha256::digest(&payload);
        let (mut r, mut w) = tokio::io::split(dialed.stream);
        let pw = payload.clone();
        let writer = tokio::spawn(async move {
            for chunk in pw.chunks(19_111) {
                w.write_all(chunk).await.unwrap();
            }
            w.flush().await.unwrap();
            w
        });
        let mut received = Vec::with_capacity(total);
        let mut rbuf = vec![0u8; 32768];
        while received.len() < total {
            let n = r.read(&mut rbuf).await.unwrap();
            assert!(n > 0);
            received.extend_from_slice(&rbuf[..n]);
        }
        let mut w = writer.await.unwrap();
        let _ = w.shutdown().await;
        assert_eq!(Sha256::digest(&received), expected_hash);
    }

    // 5) Classic SS (`aes-256-gcm`) sanity check for in-place AEAD
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pw = b"classic-256-pw";
        let mut mkey = Vec::new();
        let mut prev: Vec<u8> = Vec::new();
        while mkey.len() < 32 {
            let mut h = Md5::new();
            h.update(&prev);
            h.update(pw);
            prev = h.finalize().to_vec();
            mkey.extend_from_slice(&prev);
        }
        mkey.truncate(32);
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut salt = [0u8; 32];
            s.read_exact(&mut salt).await.unwrap();
            let hk = Hkdf::<Sha1>::new(Some(&salt), &mkey);
            let mut sub = [0u8; 32];
            hk.expand(b"ss-subkey", &mut sub).unwrap();
            let dec = Aes256Gcm::new_from_slice(&sub).unwrap();
            let mut dnonce = [0u8; 12];
            let mut elen = [0u8; 18];
            s.read_exact(&mut elen).await.unwrap();
            let plen = dec.decrypt(Nonce::from_slice(&dnonce), &elen[..]).unwrap();
            inc_nonce_le(&mut dnonce);
            let clen = (u16::from_be_bytes([plen[0], plen[1]]) & 0x3fff) as usize;
            let mut ebody = vec![0u8; clen + 16];
            s.read_exact(&mut ebody).await.unwrap();
            let pbody = dec.decrypt(Nonce::from_slice(&dnonce), &ebody[..]).unwrap();
            let (_, off) = TargetAddr::parse_socks5_slice(&pbody).unwrap();
            let msg = &pbody[off..];

            let rsalt = [0x33u8; 32];
            let rhk = Hkdf::<Sha1>::new(Some(&rsalt), &mkey);
            let mut rsub = [0u8; 32];
            rhk.expand(b"ss-subkey", &mut rsub).unwrap();
            let enc = Aes256Gcm::new_from_slice(&rsub).unwrap();
            let mut enonce = [0u8; 12];
            let rl = enc
                .encrypt(
                    Nonce::from_slice(&enonce),
                    &(msg.len() as u16).to_be_bytes()[..],
                )
                .unwrap();
            inc_nonce_le(&mut enonce);
            let rb = enc.encrypt(Nonce::from_slice(&enonce), msg).unwrap();
            s.write_all(&rsalt).await.unwrap();
            s.write_all(&rl).await.unwrap();
            s.write_all(&rb).await.unwrap();
            let _ = s.flush().await;
            let _ = s.shutdown().await;
            let mut drain = [0u8; 16];
            let _ = tokio::time::timeout(Duration::from_millis(50), s.read(&mut drain)).await;
        });

        let cfg = serde_yaml::from_str(&format!(
            "name: ss256\ntype: ss\nserver: 127.0.0.1\nport: {}\ncipher: aes-256-gcm\npassword: classic-256-pw",
            addr.port()
        ))
        .unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let mut dialed = ob.dial_tcp(&meta).await.unwrap();
        dialed.stream.write_all(b"classic-256-ok").await.unwrap();
        dialed.stream.flush().await.unwrap();
        let mut out = [0u8; 14];
        dialed.stream.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"classic-256-ok");
    }
}

// ==================== Full-Pipeline Audit Regression Suite ====================

#[tokio::test]
async fn full_pipeline_audit_regressions() {
    use fletch::common::stream::{BoxedStream, FirstByteObserveStream};
    use fletch::common::udp_frame::{parse_anytls_uot_frame, FrameParse};
    use fletch::dns::fakeip::{wildcard_domain_match, FakeIpPool};
    use fletch::dns::resolver::{dial_physical_tcp, EGRESS_IPV6_IF_INDEX, TUN_IPV6_ACTIVE};
    use fletch::provider::proxy_provider::{parse_single_share_link, ProxyProviderEntry};
    use fletch::provider::rule_provider::RuleProviderEntry;
    use fletch::proxy::group::smart::SmartGroup;
    use fletch::proxy::group::smart_engine::{Outcome, SmartEngine, SmartNetwork, SmartOptions};
    use fletch::proxy::group::MemberSource;
    use fletch::proxy::outbound::anytls::write_uot_addr;
    use fletch::proxy::outbound::hysteria2::{
        parse_hy2_auth_response, read_quic_varint_async, write_quic_varint,
    };
    use fletch::proxy::outbound::vmess::{vmess_kdf, VmessSecurity, VmessStream};
    use fletch::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler};
    use fletch::rules::parse_rule_line;
    use fletch::sniffer::sniff_quic_sni;
    use fletch::transport::h2::{connect_grpc, decode_grpc_gun_frames};
    use fletch::transport::tls::normalize_tls_sni;
    use fletch::transport::ws::connect_ws;
    use futures_util::{SinkExt, StreamExt};
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RData, RecordType};
    use std::str::FromStr;
    use std::sync::atomic::Ordering;

    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));

    // 1) Fake-IP skips 198.18.0.3 (/30 broadcast), advances IPv6 cursor on reload, & wildcards
    {
        let store = tmp.path().join("fakeip-audit.json");
        let pool = FakeIpPool::new(
            true,
            "198.18.0.1/16",
            Some("fc00::/18"),
            "blacklist",
            vec![],
            geo.clone(),
            Some(store.clone()),
        );
        let first_v4 = pool.allocate_v4("first.audit.test");
        assert_eq!(
            first_v4,
            Ipv4Addr::new(198, 18, 0, 4),
            "must skip 198.18.0.3 broadcast"
        );
        let first_v6 = pool.allocate_v6("first.audit.test").unwrap();
        assert_eq!(first_v6, "fc00::4".parse::<std::net::Ipv6Addr>().unwrap());
        pool.persist();

        // Inject a stale legacy 198.18.0.3 record into persisted JSON and reload
        let mut persisted: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&store).unwrap()).unwrap();
        persisted["v4"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!(["stale.bcast.test", "198.18.0.3"]));
        std::fs::write(&store, persisted.to_string()).unwrap();

        let reloaded = FakeIpPool::new(
            true,
            "198.18.0.1/16",
            Some("fc00::/18"),
            "blacklist",
            vec![],
            geo.clone(),
            Some(store),
        );
        assert!(
            reloaded
                .lookup(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 3)))
                .is_none(),
            "stale 198.18.0.3 must be ignored on reload"
        );
        let second_v6 = reloaded.allocate_v6("second.audit.test").unwrap();
        assert_ne!(
            second_v6, first_v6,
            "IPv6 cursor must advance past persisted entries"
        );
        assert_eq!(
            reloaded.lookup(IpAddr::V6(first_v6)).as_deref(),
            Some("first.audit.test")
        );

        assert!(wildcard_domain_match(
            "host?.example.com",
            "host1.example.com"
        ));
        assert!(!wildcard_domain_match(
            "host?.example.com",
            "host12.example.com"
        ));
        assert!(wildcard_domain_match("time*.com", "time123.com"));
        assert!(wildcard_domain_match(
            "ad-*.example.com",
            "ad-banner.example.com"
        ));
        assert!(wildcard_domain_match("**.example.com", "a.b.c.example.com"));
        assert!(!wildcard_domain_match("**.example.com", "example.com"));
        assert!(!wildcard_domain_match("*.example.com", "a.b.example.com"));
    }

    // 2) TUN IPv6 active without physical IPv6 egress refuses direct non-loopback dial (zero loop)
    {
        let prev_v6_active = TUN_IPV6_ACTIVE.swap(true, Ordering::Relaxed);
        let prev_v6_if = EGRESS_IPV6_IF_INDEX.swap(0, Ordering::Relaxed);
        let res = dial_physical_tcp(
            "[2606:4700:4700::1111]:443".parse().unwrap(),
            Duration::from_millis(500),
        )
        .await;
        TUN_IPV6_ACTIVE.store(prev_v6_active, Ordering::Relaxed);
        EGRESS_IPV6_IF_INDEX.store(prev_v6_if, Ordering::Relaxed);
        assert!(
            res.is_err(),
            "direct IPv6 dial must fail fast when TUN IPv6 has no egress"
        );
    }

    // 3) SmartGroup total_ms RTT (no 0.05ms poisoning), SmartEngine decay & global failures, FirstByteObserveStream
    {
        struct DelayedHandshakeOutbound {
            name: String,
            dial_delay: Duration,
        }
        #[async_trait::async_trait]
        impl OutboundHandler for DelayedHandshakeOutbound {
            fn name(&self) -> &str {
                &self.name
            }
            fn proto_type(&self) -> &str {
                "Trojan"
            }
            fn support_udp(&self) -> bool {
                false
            }
            async fn dial_tcp(&self, _meta: &Metadata) -> anyhow::Result<DialedTcp> {
                tokio::time::sleep(self.dial_delay).await;
                let (client, mut server) = tokio::io::duplex(4096);
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    let n = server.read(&mut buf).await.unwrap_or(0);
                    if n > 0 {
                        let _ = server.write_all(&buf[..n]).await;
                    }
                });
                Ok(DialedTcp {
                    stream: Box::new(client),
                    chain: vec![self.name.clone()],
                    needs_handshake_on_first_write: true,
                })
            }
            async fn dial_udp(&self, _meta: &Metadata) -> anyhow::Result<DialedUdp> {
                anyhow::bail!("no udp")
            }
        }

        let reg: Arc<
            parking_lot::RwLock<std::collections::HashMap<String, Arc<dyn OutboundHandler>>>,
        > = Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new()));
        let slow_node: Arc<dyn OutboundHandler> = Arc::new(DelayedHandshakeOutbound {
            name: "Slow-Overseas".to_string(),
            dial_delay: Duration::from_millis(120),
        });
        reg.write()
            .insert("Slow-Overseas".to_string(), slow_node.clone());
        let src = MemberSource::new(
            vec!["Slow-Overseas".to_string()],
            vec![],
            false,
            false,
            vec![],
            None,
            None,
            None,
            reg,
            Arc::new(parking_lot::RwLock::new(None)),
        );
        let smart = SmartGroup::new(
            "Smart-Audit".to_string(),
            "balanced".to_string(),
            String::new(),
            false,
            false,
            None,
            src,
            slow_node,
        );
        let m = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Domain("overseas.example".to_string(), 443),
        );
        for _ in 0..2 {
            let mut d = smart.dial_tcp(&m).await.unwrap();
            d.stream.write_all(b"ping").await.unwrap();
            d.stream.flush().await.unwrap();
            let mut out = [0u8; 4];
            d.stream.read_exact(&mut out).await.unwrap();
            assert_eq!(&out, b"ping");
        }
        let stats = smart.engine().snapshot(SmartNetwork::Tcp);
        assert!(
            stats[0].ewma_ms >= 90.0,
            "Smart EWMA must record dial+write RTT (~120ms), got {:.2}ms",
            stats[0].ewma_ms
        );
        assert_eq!(
            stats[0].consecutive_fails, 0,
            "second 120ms dial must NOT soft-fail"
        );

        // SmartEngine penalty decay must not compound on repeated reads, and global failures must apply to unseen domains
        let eng = SmartEngine::new(
            &["Dead".to_string(), "Alive".to_string()],
            SmartOptions::for_mode("balanced"),
        );
        eng.set_url_test_prior("Dead", 30);
        eng.set_url_test_prior("Alive", 80);
        for _ in 0..3 {
            eng.record_for(
                "site-a.com",
                SmartNetwork::Tcp,
                "Dead",
                Outcome::Failure,
                0.0,
            );
        }
        let p_before = eng.snapshot(SmartNetwork::Tcp)[0].penalty;
        assert!(p_before >= 3.5);
        tokio::time::sleep(Duration::from_millis(25)).await;
        for _ in 0..200 {
            let _ = eng.select_for("site-b.com", SmartNetwork::Tcp);
        }
        let p_after = eng.snapshot(SmartNetwork::Tcp)[0].penalty;
        assert!(
            p_after > p_before * 0.95,
            "penalty decayed abnormally fast on reads: before={p_before}, after={p_after}"
        );
        let unseen = eng.select_for("brand-new-unseen.org", SmartNetwork::Tcp);
        assert_eq!(
            unseen[0].tag, "Alive",
            "globally failing node must rank behind Alive even on unseen domain"
        );

        // FirstByteObserveStream must ignore preconnect idle before client writes
        let (cli_raw, mut srv_raw) = tokio::io::duplex(4096);
        let observed_ms = Arc::new(parking_lot::Mutex::new(None::<f64>));
        let obs_clone = observed_ms.clone();
        let mut obs_stream = FirstByteObserveStream::new(Box::new(cli_raw), move |err, dur| {
            assert!(err.is_none());
            *obs_clone.lock() = Some(dur.as_secs_f64() * 1000.0);
        });
        let srv_task = tokio::spawn(async move {
            let mut b = [0u8; 4];
            srv_raw.read_exact(&mut b).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            srv_raw.write_all(b"pong").await.unwrap();
        });
        // Trigger a Pending poll_read first, sleep 160ms (simulating preconnect idle), THEN write
        let mut rbuf = [0u8; 4];
        let _ = tokio::time::timeout(Duration::from_millis(10), obs_stream.read(&mut rbuf)).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        obs_stream.write_all(b"ping").await.unwrap();
        obs_stream.read_exact(&mut rbuf).await.unwrap();
        srv_task.await.unwrap();
        let ttfb = observed_ms.lock().unwrap();
        assert!(
            ttfb < 100.0,
            "FirstByteObserveStream included 150ms preconnect idle time: {ttfb:.1}ms"
        );
    }

    // 4) Forward-referenced SelectorGroup lazy init + YAML cycle detection + DelayHistory cap
    {
        let fwd_yaml = r#"
proxies:
  - name: Node-1
    type: direct
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - Auto
      - DIRECT
  - name: Auto
    type: url-test
    proxies:
      - Node-1
rules:
  - MATCH,PROXY
"#;
        let cfg = parse_and_validate_yaml(fwd_yaml).unwrap();
        let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
        assert_eq!(
            tun.get_proxy("PROXY")
                .unwrap()
                .current_selected()
                .as_deref(),
            Some("Auto"),
            "forward-referenced child group must be selected instead of DIRECT"
        );

        let cyclic_yaml = r#"
proxies: []
proxy-groups:
  - name: A
    type: select
    proxies: [B]
  - name: B
    type: select
    proxies: [A]
"#;
        assert!(
            parse_and_validate_yaml(cyclic_yaml).is_err(),
            "A->B->A cycle must be rejected"
        );

        let global_cycle_yaml = r#"
proxies: []
proxy-groups:
  - name: Proxy
    type: select
    proxies: [GLOBAL]
"#;
        assert!(
            parse_and_validate_yaml(global_cycle_yaml).is_err(),
            "Proxy->GLOBAL cycle must be rejected"
        );

        let dh = DelayHistory::default();
        for i in 0..25 {
            dh.record(&format!("http://url-{i}.test"), 10 + i);
        }
        assert_eq!(dh.last_delay(""), Some(34));
        assert_eq!(dh.history_snapshot().last().unwrap().delay, 34);
    }

    // 5) SS-2022 full 16-bit chunk lengths (>= 16384 = 0x4000 & 20000 = 0x4e20)
    {
        let dns = DnsResolver::new(&Default::default(), &Default::default(), geo.clone(), false);
        let ss22_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ss22_addr = ss22_listener.local_addr().unwrap();
        let psk = [0x33u8; 16];
        let psk_b64 = base64::engine::general_purpose::STANDARD.encode(psk);
        let chunk1 = vec![0xABu8; 16384]; // 0x4000 -> previously masked to 0!
        let chunk2 = vec![0xCDu8; 20000]; // 0x4e20 -> previously masked to 3616!
        let c1 = chunk1.clone();
        let c2 = chunk2.clone();

        tokio::spawn(async move {
            let (mut s, _) = ss22_listener.accept().await.unwrap();
            let mut salt = [0u8; 16];
            s.read_exact(&mut salt).await.unwrap();
            let mut mat = Vec::new();
            mat.extend_from_slice(&psk);
            mat.extend_from_slice(&salt);
            let sub = blake3::derive_key("shadowsocks 2022 session subkey", &mat);
            let dec = Aes128Gcm::new_from_slice(&sub[..16]).unwrap();
            let mut enc_fixed = [0u8; 27];
            s.read_exact(&mut enc_fixed).await.unwrap();
            let fixed = dec
                .decrypt(Nonce::from_slice(&[0u8; 12]), &enc_fixed[..])
                .unwrap();
            let vlen = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
            let mut enc_var = vec![0u8; vlen + 16];
            s.read_exact(&mut enc_var).await.unwrap();

            let resp_salt = [0x99u8; 16];
            let mut rmat = Vec::new();
            rmat.extend_from_slice(&psk);
            rmat.extend_from_slice(&resp_salt);
            let rsub = blake3::derive_key("shadowsocks 2022 session subkey", &rmat);
            let enc = Aes128Gcm::new_from_slice(&rsub[..16]).unwrap();
            let mut enonce = [0u8; 12];
            let now_ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let mut rfixed = BytesMut::new();
            rfixed.put_u8(0x01);
            rfixed.put_u64(now_ts);
            rfixed.put_slice(&salt);
            rfixed.put_u16(0);
            let ef = enc
                .encrypt(Nonce::from_slice(&enonce), rfixed.as_ref())
                .unwrap();
            inc_nonce_le(&mut enonce);
            s.write_all(&resp_salt).await.unwrap();
            s.write_all(&ef).await.unwrap();

            for chunk in [&c1, &c2] {
                let el = enc
                    .encrypt(
                        Nonce::from_slice(&enonce),
                        &(chunk.len() as u16).to_be_bytes()[..],
                    )
                    .unwrap();
                inc_nonce_le(&mut enonce);
                let eb = enc
                    .encrypt(Nonce::from_slice(&enonce), chunk.as_slice())
                    .unwrap();
                inc_nonce_le(&mut enonce);
                s.write_all(&el).await.unwrap();
                s.write_all(&eb).await.unwrap();
            }
            s.flush().await.unwrap();
            let mut drain = [0u8; 8];
            let _ = tokio::time::timeout(Duration::from_millis(200), s.read(&mut drain)).await;
        });

        let cfg = serde_yaml::from_str(&format!(
            "name: ss22-big\ntype: ss\nserver: 127.0.0.1\nport: {}\ncipher: 2022-blake3-aes-128-gcm\npassword: {psk_b64}",
            ss22_addr.port()
        ))
        .unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns, true).unwrap();
        let meta = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Domain("big.ss2022.test".to_string(), 443),
        );
        let mut d = ob.dial_tcp(&meta).await.unwrap();
        d.stream.write_all(b"go").await.unwrap();
        d.stream.flush().await.unwrap();
        let mut got = vec![0u8; 16384 + 20000];
        d.stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got[..16384], chunk1.as_slice());
        assert_eq!(&got[16384..], chunk2.as_slice());
    }

    // 6) Hysteria2 QPACK Huffman `:status: 233` & persistent HTTP/3 control stream (no early FIN)
    {
        // RFC 9204 static name ref `:status` (index 24 = 0x5f 0x09) + Huffman "233" (`0x83 0x13 0x2c 0xff`)
        let qpack_huff_233 = [0x00u8, 0x00, 0x5f, 0x09, 0x83, 0x13, 0x2c, 0xff];
        assert!(parse_hy2_auth_response(&qpack_huff_233).0);
        // Plain ASCII `:status: 233`
        let qpack_plain_233 = [0x00u8, 0x00, 0x5f, 0x09, 0x03, b'2', b'3', b'3'];
        assert!(parse_hy2_auth_response(&qpack_plain_233).0);
        // Must reject `:status: 404` even if padding header contains "233"
        let qpack_404_with_233_pad = [
            0x00u8,
            0x00,
            0xc0 | 27, // indexed :status 404
            0x23,
            b'p',
            b'a',
            b'd',
            0x03,
            b'2',
            b'3',
            b'3',
        ];
        assert!(!parse_hy2_auth_response(&qpack_404_with_233_pad).0);

        // Live QUIC check: H3 control uni-stream stays open (no FIN) & Huffman 233 auth succeeds
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let mut srv_tls = fletch::ring_server_config_builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
                ),
            )
            .unwrap();
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let qsrv = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls).unwrap(),
        ));
        let std_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_addr = std_udp.local_addr().unwrap();
        let rt = quinn::default_runtime().unwrap();
        let base_sock = rt.wrap_udp_socket(std_udp).unwrap();
        let obf_sock = Arc::new(
            fletch::proxy::outbound::hysteria2::SalamanderUdpSocket::new(
                base_sock,
                b"audit-sal".to_vec(),
            ),
        );
        let ep = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(qsrv),
            obf_sock,
            rt,
        )
        .unwrap();
        let ctrl_remained_open = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ctrl_flag = ctrl_remained_open.clone();
        tokio::spawn(async move {
            let conn = ep.accept().await.unwrap().await.unwrap();
            let mut ctrl = conn.accept_uni().await.unwrap();
            let mut settings = [0u8; 3];
            ctrl.read_exact(&mut settings).await.unwrap();
            assert_eq!(settings, [0x00, 0x04, 0x00]);
            // Verify control stream does NOT receive FIN during handshake
            let fin_check = tokio::time::timeout(Duration::from_millis(60), ctrl.read_u8()).await;
            ctrl_flag.store(fin_check.is_err(), Ordering::Release);

            let (mut auth_s, mut auth_r) = conn.accept_bi().await.unwrap();
            let _ft = read_quic_varint_async(&mut auth_r).await.unwrap();
            let flen = read_quic_varint_async(&mut auth_r).await.unwrap() as usize;
            let mut body = vec![0u8; flen];
            auth_r.read_exact(&mut body).await.unwrap();
            let mut resp = BytesMut::new();
            write_quic_varint(0x01, &mut resp);
            write_quic_varint(qpack_huff_233.len() as u64, &mut resp);
            resp.put_slice(&qpack_huff_233);
            auth_s.write_all(&resp).await.unwrap();
            let _ = auth_s.finish();

            let (mut s, mut r) = conn.accept_bi().await.unwrap();
            let _st = read_quic_varint_async(&mut r).await.unwrap();
            let alen = read_quic_varint_async(&mut r).await.unwrap() as usize;
            let mut ab = vec![0u8; alen];
            r.read_exact(&mut ab).await.unwrap();
            let _plen = read_quic_varint_async(&mut r).await.unwrap();
            s.write_all(&[0x00, 0x00, 0x00]).await.unwrap();
            let mut p = [0u8; 6];
            r.read_exact(&mut p).await.unwrap();
            s.write_all(&p).await.unwrap();
            let _ = s.finish();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let dns = DnsResolver::new(&Default::default(), &Default::default(), geo.clone(), false);
        let cfg = serde_yaml::from_str(&format!(
            "name: hy2-huff\ntype: hysteria2\nserver: 127.0.0.1\nport: {}\npassword: pw\nobfs: salamander\nobfs-password: audit-sal\nsni: localhost\nskip-cert-verify: true",
            srv_addr.port()
        ))
        .unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns, true).unwrap();
        let meta = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Domain("hy2.huff.test".to_string(), 443),
        );
        let mut d = ob.dial_tcp(&meta).await.unwrap();
        d.stream.write_all(b"hy2-ok").await.unwrap();
        d.stream.flush().await.unwrap();
        let mut out = [0u8; 6];
        d.stream.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"hy2-ok");
        assert!(
            ctrl_remained_open.load(Ordering::Acquire),
            "HTTP/3 control uni-stream must remain open without sending FIN"
        );
    }

    // 7) AnyTLS UoT v2 address codec (`0x00/0x01/0x02`) & 8-byte UoT v2 request header
    {
        for addr in [
            TargetAddr::Ip("1.2.3.4:53".parse().unwrap()),
            TargetAddr::Ip("[2001:db8::1]:443".parse().unwrap()),
            TargetAddr::Domain("dns.google".to_string(), 53),
        ] {
            let payload = b"uot-test";
            let mut buf = BytesMut::new();
            write_uot_addr(&addr, &mut buf).unwrap();
            buf.put_u16(payload.len() as u16);
            buf.put_slice(payload);
            let FrameParse::Complete(frame) = parse_anytls_uot_frame(&buf, true) else {
                panic!("expected complete AnyTLS UoT frame for {addr:?}");
            };
            assert_eq!(frame.addr, Some(addr));
            assert_eq!(&buf[frame.payload_range.0..frame.payload_range.1], payload);
            assert_eq!(frame.total, buf.len());
        }

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let srv_cfg = Arc::new(
            fletch::ring_server_config_builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.cert.der().clone()],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(
                        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
                    ),
                )
                .unwrap(),
        );
        let acceptor = tokio_rustls::TlsAcceptor::from(srv_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut auth = [0u8; 32];
            tls.read_exact(&mut auth).await.unwrap();
            let pad_len = tls.read_u16().await.unwrap() as usize;
            let mut pad = vec![0u8; pad_len];
            tls.read_exact(&mut pad).await.unwrap();
            let mut stream_data = Vec::new();
            let mut got_target = false;
            let mut hdr = [0u8; 7];
            loop {
                tls.read_exact(&mut hdr).await.unwrap();
                let cmd = hdr[0];
                let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                let mut payload = vec![0u8; len];
                if len > 0 {
                    tls.read_exact(&mut payload).await.unwrap();
                }
                if cmd == 2 {
                    if !got_target {
                        let (tgt, _) = TargetAddr::parse_socks5_slice(&payload).unwrap();
                        assert_eq!(tgt.host_str(), "sp.v2.udp-over-tcp.arpa");
                        got_target = true;
                    } else {
                        stream_data.extend_from_slice(&payload);
                        // Wait for 8B UoT v2 header + UoT packet (1+4+2+2+6 = 15B) = 23B
                        if stream_data.len() >= 23 {
                            assert_eq!(&stream_data[..8], &[0, 0, 0, 0, 0, 0, 0, 0]);
                            let FrameParse::Complete(frame) =
                                parse_anytls_uot_frame(&stream_data[8..], true)
                            else {
                                panic!("expected complete AnyTLS UoT frame");
                            };
                            let dst = frame.addr.expect("UoT frame missing address");
                            assert_eq!(dst, TargetAddr::Ip("8.8.8.8:53".parse().unwrap()));
                            let body =
                                &stream_data[8 + frame.payload_range.0..8 + frame.payload_range.1];
                            // Echo back UoT packet frame
                            let mut reply_pkt = BytesMut::new();
                            write_uot_addr(&dst, &mut reply_pkt).unwrap();
                            reply_pkt.put_u16(body.len() as u16);
                            reply_pkt.put_slice(body);
                            let mut frame = BytesMut::new();
                            frame.put_u8(2);
                            frame.put_u32(sid);
                            frame.put_u16(reply_pkt.len() as u16);
                            frame.put_slice(&reply_pkt);
                            tls.write_all(&frame).await.unwrap();
                            tls.flush().await.unwrap();
                            break;
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        });

        let dns = DnsResolver::new(&Default::default(), &Default::default(), geo.clone(), false);
        let cfg = serde_yaml::from_str(&format!(
            "name: any-uot\ntype: anytls\nserver: 127.0.0.1\nport: {}\npassword: pw\nsni: localhost\nskip-cert-verify: true",
            addr.port()
        ))
        .unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns, true).unwrap();
        let meta = Metadata::from_target(
            Network::Udp,
            "test",
            None,
            TargetAddr::Ip("8.8.8.8:53".parse().unwrap()),
        );
        let dialed = ob.dial_udp(&meta).await.unwrap();
        let tgt: TargetAddr = TargetAddr::Ip("8.8.8.8:53".parse().unwrap());
        dialed.conn.send_to(b"uot-v2", &tgt).await.unwrap();
        let mut rbuf = [0u8; 64];
        let (n, from) = dialed.conn.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf[..n], b"uot-v2");
        assert_eq!(from, tgt);
    }

    // 8) gRPC lazy response headers (no deadlock) + 256 KiB upload (no backpressure duplication) + varint overflow safety
    {
        // Varint overflow must return Err(InvalidData), NEVER panic
        let mut hostile = BytesMut::from(
            &[
                0x00, 0x00, 0x00, 0x00, 0x0c, 0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0x01, 0x00,
            ][..],
        );
        let mut decoded = BytesMut::new();
        assert!(decode_grpc_gun_frames(&mut hostile, &mut decoded).is_err());

        // Live H2 gRPC test: server waits for client's first DATA frame BEFORE sending HTTP/2 200 headers
        let (c_io, s_io) = tokio::io::duplex(32 * 1024);
        let upload_payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected_upload = upload_payload.clone();
        let srv_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(s_io).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            let driver = tokio::spawn(async move { while conn.accept().await.is_some() {} });
            let mut body = req.into_body();
            let mut raw = BytesMut::new();
            let mut out = BytesMut::new();
            let mut sent_resp_hdrs = false;
            let mut send_stream = None;
            while let Some(chunk) = body.data().await {
                let data = chunk.unwrap();
                let _ = body.flow_control().release_capacity(data.len());
                raw.extend_from_slice(&data);
                decode_grpc_gun_frames(&mut raw, &mut out).unwrap();
                if !sent_resp_hdrs && !out.is_empty() {
                    sent_resp_hdrs = true;
                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    send_stream = Some(respond.send_response(resp, false).unwrap());
                }
            }
            assert_eq!(
                out.len(),
                expected_upload.len(),
                "gRPC upload size mismatch (backpressure duplication bug!)"
            );
            assert_eq!(out.as_ref(), expected_upload.as_slice());
            // Send 1 small gRPC Gun reply frame ("ok")
            let mut send = send_stream.unwrap();
            let reply =
                bytes::Bytes::from_static(&[0x00, 0x00, 0x00, 0x00, 0x04, 0x0a, 0x02, b'o', b'k']);
            send.send_data(reply, true).unwrap();
            drop(send);
            let _ = driver.await;
        });

        let mut grpc = connect_grpc(
            Box::new(c_io),
            "grpc.local",
            "GunService",
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        grpc.write_all(&upload_payload).await.unwrap();
        grpc.shutdown().await.unwrap();
        let mut ack = [0u8; 2];
        grpc.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"ok");
        drop(grpc);
        srv_task.await.unwrap();
    }

    // 9) WebSocket half-close must NOT send Close frame; TLS SNI normalization
    {
        assert_eq!(normalize_tls_sni("example.com:443"), "example.com");
        assert_eq!(normalize_tls_sni("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(normalize_tls_sni("2001:db8::1"), "2001:db8::1");

        let (c_io, s_io) = tokio::io::duplex(8192);
        let srv_task = tokio::spawn(async move {
            let mut ws = tokio_tungstenite::accept_async(s_io).await.unwrap();
            let msg = ws.next().await.unwrap().unwrap();
            assert_eq!(msg.into_data().as_ref(), b"req");
            // Wait briefly so client's `shutdown()` runs first, then send response
            tokio::time::sleep(Duration::from_millis(30)).await;
            ws.send(tokio_tungstenite::tungstenite::Message::Binary(
                bytes::Bytes::from_static(b"after-half-close"),
            ))
            .await
            .unwrap();
            let _ = ws.close(None).await;
        });
        let mut ws_cli = connect_ws(
            c_io,
            "ws.local",
            "/ws?ed=2048",
            &[],
            false,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        ws_cli.write_all(b"req").await.unwrap();
        ws_cli.shutdown().await.unwrap();
        let mut resp = [0u8; 16];
        ws_cli.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"after-half-close");
        srv_task.await.unwrap();
    }

    // 10) VMess UDP preserves datagram boundaries (no coalescing) & handles EOF chunk
    {
        let (c_io, mut s_io) = tokio::io::duplex(16 * 1024);
        let cmd_key = [0x11u8; 16];
        let srv_task = tokio::spawn(async move {
            let mut auth_id = [0u8; 16];
            s_io.read_exact(&mut auth_id).await.unwrap();
            let mut enc_len = [0u8; 18];
            s_io.read_exact(&mut enc_len).await.unwrap();
            let mut conn_nonce = [0u8; 8];
            s_io.read_exact(&mut conn_nonce).await.unwrap();
            let lkey = vmess_kdf(
                &cmd_key,
                &[b"VMess Header AEAD Key_Length", &auth_id, &conn_nonce],
            );
            let liv = vmess_kdf(
                &cmd_key,
                &[b"VMess Header AEAD Nonce_Length", &auth_id, &conn_nonce],
            );
            let lplain = Aes128Gcm::new_from_slice(&lkey[..16])
                .unwrap()
                .decrypt(
                    Nonce::from_slice(&liv[..12]),
                    aes_gcm::aead::Payload {
                        msg: &enc_len,
                        aad: &auth_id,
                    },
                )
                .unwrap();
            let hlen = u16::from_be_bytes([lplain[0], lplain[1]]) as usize;
            let mut enc_hdr = vec![0u8; hlen + 16];
            s_io.read_exact(&mut enc_hdr).await.unwrap();
            let hkey = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key", &auth_id, &conn_nonce]);
            let hiv = vmess_kdf(
                &cmd_key,
                &[b"VMess Header AEAD Nonce", &auth_id, &conn_nonce],
            );
            let hplain = Aes128Gcm::new_from_slice(&hkey[..16])
                .unwrap()
                .decrypt(
                    Nonce::from_slice(&hiv[..12]),
                    aes_gcm::aead::Payload {
                        msg: &enc_hdr,
                        aad: &auth_id,
                    },
                )
                .unwrap();
            let req_iv: [u8; 16] = hplain[1..17].try_into().unwrap();
            let req_key: [u8; 16] = hplain[17..33].try_into().unwrap();
            let resp_v = hplain[33];
            let resp_key_full: [u8; 32] = sha2::Sha256::digest(req_key).into();
            let resp_iv_full: [u8; 32] = sha2::Sha256::digest(req_iv).into();
            let resp_key = &resp_key_full[..16];
            let resp_iv = &resp_iv_full[..16];

            // Coalesce response header + 2 separate UDP chunks + empty EOF chunk into ONE write!
            let mut out = BytesMut::new();
            let rlkey = vmess_kdf(resp_key, &[b"AEAD Resp Header Len Key"]);
            let rliv = vmess_kdf(resp_iv, &[b"AEAD Resp Header Len IV"]);
            out.extend_from_slice(
                &Aes128Gcm::new_from_slice(&rlkey[..16])
                    .unwrap()
                    .encrypt(Nonce::from_slice(&rliv[..12]), &4u16.to_be_bytes()[..])
                    .unwrap(),
            );
            let rhkey = vmess_kdf(resp_key, &[b"AEAD Resp Header Key"]);
            let rhiv = vmess_kdf(resp_iv, &[b"AEAD Resp Header IV"]);
            out.extend_from_slice(
                &Aes128Gcm::new_from_slice(&rhkey[..16])
                    .unwrap()
                    .encrypt(Nonce::from_slice(&rhiv[..12]), &[resp_v, 0, 0, 0][..])
                    .unwrap(),
            );
            let enc = Aes128Gcm::new_from_slice(resp_key).unwrap();
            for (idx, pkt) in [b"PKT-1".as_slice(), b"PKT-TWO".as_slice(), b"".as_slice()]
                .iter()
                .enumerate()
            {
                let mut nonce = [0u8; 12];
                nonce[..2].copy_from_slice(&(idx as u16).to_be_bytes());
                nonce[2..12].copy_from_slice(&resp_iv[2..12]);
                let ct = enc.encrypt(Nonce::from_slice(&nonce), *pkt).unwrap();
                out.put_u16(ct.len() as u16);
                out.extend_from_slice(&ct);
            }
            s_io.write_all(&out).await.unwrap();
            s_io.flush().await.unwrap();
        });

        let mut vs = VmessStream::connect(
            Box::new(c_io) as BoxedStream,
            &cmd_key,
            VmessSecurity::Aes128Gcm,
            &TargetAddr::Ip("8.8.8.8:53".parse().unwrap()),
            true,
        )
        .await
        .unwrap();
        let mut b = [0u8; 64];
        let n1 = vs.read(&mut b).await.unwrap();
        assert_eq!(
            &b[..n1],
            b"PKT-1",
            "UDP packet 1 must not coalesce with packet 2"
        );
        let n2 = vs.read(&mut b).await.unwrap();
        assert_eq!(&b[..n2], b"PKT-TWO");
        let n3 = vs.read(&mut b).await.unwrap();
        assert_eq!(n3, 0, "empty VMess AEAD chunk must signal clean EOF");
        srv_task.await.unwrap();
    }

    // 11) DNS hosts: beats Fake-IP, Metadata::target_addr honors override-destination=false,
    //     YAML merge/null/numeric, DOMAIN-REGEX commas, share links, provider atomicity, QUIC sniffer
    {
        // hosts: overrides Fake-IP
        let yaml_hosts = r#"
hosts:
  pinned.local: 10.9.8.7
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
"#;
        let cfg_h = parse_and_validate_yaml(yaml_hosts).unwrap();
        let dns_h = DnsResolver::new(&cfg_h.dns, &cfg_h.hosts, geo.clone(), false);
        let mut q = Message::new();
        q.set_id(0x1111);
        q.set_message_type(MessageType::Query);
        q.set_op_code(OpCode::Query);
        q.add_query(Query::query(
            Name::from_str("pinned.local.").unwrap(),
            RecordType::A,
        ));
        let wire_r = dns_h.handle_dns_packet(&q.to_vec().unwrap()).await.unwrap();
        let rmsg = Message::from_vec(&wire_r).unwrap();
        match rmsg.answers()[0].data() {
            Some(RData::A(a)) => assert_eq!(a.0, Ipv4Addr::new(10, 9, 8, 7)),
            other => panic!("expected hosts IP 10.9.8.7, got {other:?}"),
        }

        // Metadata::target_addr honors override-destination=false
        let mut meta_no_override = Metadata::from_target(
            Network::Tcp,
            "tun",
            None,
            TargetAddr::Ip("93.184.216.34:443".parse().unwrap()),
        );
        meta_no_override.sniffed_host = Some("example.com".to_string());
        assert_eq!(meta_no_override.effective_host(), "example.com");
        assert_eq!(
            meta_no_override.target_addr(),
            TargetAddr::Ip("93.184.216.34:443".parse().unwrap())
        );

        // YAML merge keys (<<: *anchor), null sections, and numeric passwords/secret/status
        let complex_yaml = r#"
_common: &common_proxy
  type: ss
  cipher: aes-128-gcm
  udp: true
secret: 123456
hosts: null
rules: null
proxies:
  - <<: *common_proxy
    name: NumPwNode
    server: 1.2.3.4
    port: "8388"
    password: 987654321
proxy-groups:
  - name: G1
    type: url-test
    expected-status: 204
    proxies:
      - NumPwNode
"#;
        let parsed_complex = parse_and_validate_yaml(complex_yaml).unwrap();
        assert_eq!(parsed_complex.secret, "123456");
        assert_eq!(
            parsed_complex.proxies[0].password.as_deref(),
            Some("987654321")
        );
        assert_eq!(parsed_complex.proxies[0].port, 8388);
        assert_eq!(
            parsed_complex.proxy_groups[0].expected_status.as_deref(),
            Some("204")
        );

        // DOMAIN-REGEX with `{1,5}` comma quantifier
        let regex_rule =
            parse_rule_line(r"DOMAIN-REGEX,^api-[a-z]{1,5}\.example\.com$,PROXY").unwrap();
        assert_eq!(regex_rule.target, "PROXY");
        let meta_re = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Domain("api-abc.example.com".to_string(), 443),
        );
        assert!(regex_rule.matches(&meta_re, &geo, None));

        // SS port-80 share link & IPv6 bracket stripping in share links
        let ss80 = parse_single_share_link(&format!(
            "ss://{}@1.2.3.4:80#Port80",
            base64::engine::general_purpose::STANDARD.encode("aes-128-gcm:pw")
        ))
        .unwrap();
        assert_eq!(ss80.server, "1.2.3.4");
        assert_eq!(ss80.port, 80);
        let vl_v6 = parse_single_share_link(
            "vless://22222222-2222-2222-2222-222222222222@[2001:db8::1]:443?security=tls#V6",
        )
        .unwrap();
        assert_eq!(vl_v6.server, "2001:db8::1");

        // Provider atomicity: HTML error response must NOT clobber active rules/proxies or disk cache
        let html_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let html_addr = html_srv.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = html_srv.accept().await {
                tokio::spawn(async move {
                    let mut req = [0u8; 512];
                    let _ = s.read(&mut req).await;
                    let body = b"<!DOCTYPE html><html><body>502 Bad Gateway</body></html>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.write_all(body).await;
                    let _ = s.flush().await;
                });
            }
        });
        let dns_local =
            DnsResolver::new(&Default::default(), &Default::default(), geo.clone(), false);
        let rp_cfg: fletch::config::RuleProviderConfig = serde_yaml::from_str(&format!(
            "type: http\nbehavior: domain\nformat: yaml\nurl: http://{html_addr}/bad.yaml\npath: atomic_rules.yaml"
        ))
        .unwrap();
        let rp = RuleProviderEntry::new("atomic-rp".to_string(), rp_cfg, tmp.path());
        let good_rules = b"payload:\n  - '+.keep-alive.test'\n";
        std::fs::write(&rp.cache_path, good_rules).unwrap();
        assert_eq!(rp.load_from_disk(&geo).unwrap(), 1);
        assert!(rp.refresh(&dns_local, &geo).await.is_err());
        assert_eq!(
            rp.data.read().count(),
            1,
            "HTML error must NOT wipe live rule-provider"
        );
        assert_eq!(
            std::fs::read(&rp.cache_path).unwrap(),
            good_rules,
            "HTML error must NOT overwrite rule-provider disk cache"
        );

        let pp_cfg: fletch::config::ProxyProviderConfig = serde_yaml::from_str(&format!(
            "type: http\nurl: http://{html_addr}/bad_proxies.yaml\npath: atomic_proxies.yaml"
        ))
        .unwrap();
        let pp = ProxyProviderEntry::new("atomic-pp".to_string(), pp_cfg, tmp.path());
        let good_proxies = b"proxies:\n  - name: Keep-Me\n    type: direct\n";
        std::fs::write(&pp.cache_path, good_proxies).unwrap();
        assert_eq!(pp.load_from_disk(&dns_local, true).unwrap(), 1);
        assert!(pp.refresh(&dns_local, true).await.is_err());
        assert_eq!(
            pp.proxies.read().len(),
            1,
            "HTML error must NOT wipe live proxy-provider"
        );
        assert_eq!(
            std::fs::read(&pp.cache_path).unwrap(),
            good_proxies,
            "HTML error must NOT overwrite proxy-provider disk cache"
        );

        // QUIC SNI sniffer varint overflow safety (must return None, never panic)
        let mut evil_quic = vec![0xc0u8, 0x00, 0x00, 0x00, 0x01, 0x04, 1, 2, 3, 4, 0x00];
        // Max 62-bit QUIC varint as token_len (`0xff * 8`)
        evil_quic.extend_from_slice(&[0xff; 8]);
        evil_quic.extend_from_slice(&[0x00; 32]);
        assert_eq!(sniff_quic_sni(&evil_quic), None);
    }
}

#[tokio::test]
async fn scoped_proxy_server_policy_and_hosts_alias_chain_isolates_private_dns() {
    use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record, RecordType};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::UdpSocket;

    async fn spawn_mock_dns(
        records: Vec<(&'static str, Ipv4Addr)>,
        unexpected_counter: Option<Arc<AtomicUsize>>,
    ) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let Ok(req) = Message::from_vec(&buf[..n]) else {
                    continue;
                };
                let mut resp = Message::new();
                resp.set_id(req.id());
                resp.set_message_type(MessageType::Response);
                resp.set_op_code(OpCode::Query);
                resp.set_recursion_desired(req.recursion_desired());
                resp.set_recursion_available(true);
                if let Some(q) = req.queries().first().cloned() {
                    let qname = q
                        .name()
                        .to_utf8()
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    resp.add_query(q.clone());
                    if let Some((_, ip)) = records.iter().find(|(d, _)| *d == qname) {
                        if q.query_type() == RecordType::A {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                60,
                                RData::A(A(*ip)),
                            ));
                        }
                        resp.set_response_code(ResponseCode::NoError);
                    } else {
                        if let Some(ref c) = unexpected_counter {
                            c.fetch_add(1, Ordering::Relaxed);
                        }
                        resp.set_response_code(ResponseCode::NXDomain);
                    }
                }
                if let Ok(wire) = resp.to_vec() {
                    let _ = sock.send_to(&wire, peer).await;
                }
            }
        });
        addr
    }

    let leaked_to_private = Arc::new(AtomicUsize::new(0));
    let pub_addr = spawn_mock_dns(
        vec![("www.normal.example", Ipv4Addr::new(203, 0, 113, 10))],
        None,
    )
    .await;
    let priv_addr = spawn_mock_dns(
        vec![("real-node.vendor.example", Ipv4Addr::new(198, 51, 100, 77))],
        Some(leaked_to_private.clone()),
    )
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let yaml = format!(
        r#"
hosts:
  alias-node.vendor.example: real-node.vendor.example
  chained-ip.vendor.example: static-target.vendor.example
  static-target.vendor.example: 10.77.88.99
dns:
  enable: true
  use-hosts: true
  default-nameserver:
    - {pub_addr}
  proxy-server-nameserver:
    - {pub_addr}
  proxy-server-nameserver-policy:
    'alias-node.vendor.example,real-node.vendor.example':
      - {priv_addr}
  nameserver:
    - {pub_addr}
"#
    );
    let cfg = parse_and_validate_yaml(&yaml).unwrap();
    let dns = DnsResolver::new(&cfg.dns, &cfg.hosts, geo, false);

    // 1. Static alias chain -> IP resolves directly from hosts
    assert_eq!(
        dns.lookup_hosts("chained-ip.vendor.example"),
        Some(vec![IpAddr::V4(Ipv4Addr::new(10, 77, 88, 99))])
    );

    // 2. Proxy server alias expands to real-node.vendor.example and routes strictly to private DNS
    let node_ips = dns
        .resolve_proxy_server("alias-node.vendor.example")
        .await
        .unwrap();
    assert_eq!(node_ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);

    // 3. Normal browsing resolves via public DNS and never leaks to private DNS
    let normal_ips = dns.resolve("www.normal.example").await.unwrap();
    assert_eq!(normal_ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]);
    assert_eq!(
        leaked_to_private.load(Ordering::Relaxed),
        0,
        "Normal site queries must never be sent to node-scoped private DNS"
    );
}

// ==================== 10. Comprehensive Audit Regression Tests ====================

#[tokio::test]
async fn audit_regressions_cli_mixed_hub_dns_and_smart() {
    use fletch::cli::CliArgs;
    use fletch::inbound::mixed::{start_mixed_listener, try_resolve_inbound_bind_ips};
    use fletch::log_store::{LogHub, LogLevel};
    use fletch::proxy::group::smart_engine::{Outcome, SmartEngine, SmartNetwork, SmartOptions};
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::rdata::{A, CNAME};
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use std::str::FromStr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn raw_http_req(port: u16, req: &str) -> (u16, String) {
        let mut raw = Vec::new();
        for attempt in 0..6 {
            raw.clear();
            let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            s.flush().await.unwrap();
            let mut buf = [0u8; 4096];
            let ok = loop {
                match s.read(&mut buf).await {
                    Ok(0) => break !raw.is_empty() || attempt == 5,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                    Err(e)
                        if e.kind() == std::io::ErrorKind::ConnectionReset && !raw.is_empty() =>
                    {
                        break true
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset && attempt < 5 => {
                        break false
                    }
                    Err(e) => panic!("raw_http_req read failed: {e:?}"),
                }
            };
            if ok {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        let text = String::from_utf8_lossy(&raw).into_owned();
        let status: u16 = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (status, body)
    }

    init_crypto_provider();

    // 1. CLI argument parsing & try_resolve_inbound_bind_ips
    let help_args = CliArgs::parse_from_iter(["fletch", "-h"]).unwrap();
    assert!(help_args.show_help);
    let help_long = CliArgs::parse_from_iter(["fletch", "--help"]).unwrap();
    assert!(help_long.show_help);
    assert!(CliArgs::parse_from_iter(["fletch", "--unknown-flag"]).is_err());

    let binds_lan = try_resolve_inbound_bind_ips(true, "*", false).unwrap();
    assert_eq!(binds_lan, vec![(IpAddr::V4(Ipv4Addr::UNSPECIFIED), true)]);
    let binds_specific = try_resolve_inbound_bind_ips(true, "127.0.0.1", true).unwrap();
    assert_eq!(
        binds_specific,
        vec![(IpAddr::V4(Ipv4Addr::LOCALHOST), true)]
    );
    let binds_localhost = try_resolve_inbound_bind_ips(false, "not-an-ip", false).unwrap();
    assert_eq!(
        binds_localhost,
        vec![(IpAddr::V4(Ipv4Addr::LOCALHOST), true)]
    );
    assert!(try_resolve_inbound_bind_ips(true, "not-an-ip", false).is_err());

    // 2. LogLevel::Silent drops normal Error/Info logs, permits only fatal event
    {
        let hub = LogHub::global();
        let prev = hub.level();
        hub.set_level(LogLevel::Silent);
        let mut rx = hub.subscribe();
        hub.emit(LogLevel::Error, "test", "normal_err", "should be dropped");
        hub.emit(LogLevel::Info, "test", "normal_info", "should be dropped");
        hub.emit(LogLevel::Error, "runtime", "fatal", "fatal crash");
        let item = rx.try_recv().expect("fatal event must pass under Silent");
        assert!(
            item.payload.contains("fatal crash"),
            "unexpected payload: {}",
            item.payload
        );
        assert!(rx.try_recv().is_err());
        hub.set_level(prev);
    }

    // 3. Mixed inbound: SOCKS5 no-auth rejection (0xFF), HTTP scheme check, Host rewrite, bare-\n defense, IPv6 Host
    {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                tokio::spawn(async move {
                    let mut req_buf = Vec::with_capacity(512);
                    let mut chunk = [0u8; 512];
                    while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") && req_buf.len() < 8192 {
                        match tokio::time::timeout(Duration::from_secs(2), s.read(&mut chunk)).await
                        {
                            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                            Ok(Ok(n)) => req_buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    if req_buf.is_empty() {
                        return;
                    }
                    let req_str = String::from_utf8_lossy(&req_buf).into_owned();
                    let body = format!("GOT:{req_str}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    if s.write_all(resp.as_bytes()).await.is_ok() {
                        let _ = s.flush().await;
                        let _ = s.shutdown().await;
                        let _ = tokio::time::timeout(Duration::from_millis(50), s.read(&mut chunk))
                            .await;
                    }
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let yaml = r#"
mixed-port: 0
mode: direct
log-level: silent
"#;
        let cfg = parse_and_validate_yaml(yaml).unwrap();
        let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
        let shutdown = CancellationToken::new();
        let mixed_port = start_mixed_listener(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tunnel.clone(),
            shutdown.clone(),
        )
        .await
        .unwrap()
        .port();

        // A) SOCKS5 without No-Auth (only 0x02) -> server replies [0x05, 0xFF]
        {
            let mut c = TcpStream::connect(("127.0.0.1", mixed_port)).await.unwrap();
            c.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
            let mut rep = [0u8; 2];
            c.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep, [0x05, 0xFF]);
        }

        // B) HTTP non-http:// scheme rejected (ftp://)
        {
            let mut c = TcpStream::connect(("127.0.0.1", mixed_port)).await.unwrap();
            c.write_all(b"GET ftp://example.com/file HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .await
                .unwrap();
            let mut buf = vec![0u8; 256];
            let n = match c.read(&mut buf).await {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => 0,
                Err(e) => panic!("unexpected error reading ftp:// rejection: {e:?}"),
            };
            let s = String::from_utf8_lossy(&buf[..n]);
            assert!(
                n == 0 || s.starts_with("HTTP/1.1 400") || s.starts_with("HTTP/1.1 501"),
                "expected reject/close or 400/501 for ftp:// scheme, got: {s}"
            );
        }

        // C) Absolute URI forces Host: rewrite to match URI authority (cannot spoof Host)
        {
            let req = format!(
                "GET http://127.0.0.1:{up_port}/check HTTP/1.1\r\nHost: spoofed.evil\r\nConnection: close\r\n\r\n"
            );
            let mut raw = Vec::new();
            for attempt in 0..6 {
                raw.clear();
                let mut c = TcpStream::connect(("127.0.0.1", mixed_port)).await.unwrap();
                c.write_all(req.as_bytes()).await.unwrap();
                c.flush().await.unwrap();
                let mut buf = [0u8; 4096];
                let ok = loop {
                    match c.read(&mut buf).await {
                        Ok(0) => break !raw.is_empty() || attempt == 5,
                        Ok(n) => raw.extend_from_slice(&buf[..n]),
                        Err(e)
                            if e.kind() == std::io::ErrorKind::ConnectionReset
                                && !raw.is_empty() =>
                        {
                            break true
                        }
                        Err(e)
                            if e.kind() == std::io::ErrorKind::ConnectionReset && attempt < 5 =>
                        {
                            break false
                        }
                        Err(e) => panic!("Host rewrite check failed: {e:?}"),
                    }
                };
                if ok {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            let out = String::from_utf8_lossy(&raw).into_owned();
            assert!(
                out.contains(&format!("Host: 127.0.0.1:{up_port}\r\n")),
                "Host header must be rewritten to absolute URI authority, got: {out}"
            );
            assert!(!out.contains("spoofed.evil"));
        }

        // D) Bare-\n header smuggling cannot inject extra Host header
        {
            let req = format!(
                "GET http://127.0.0.1:{up_port}/smug HTTP/1.1\r\nX-Test: a\nHost: smuggled.evil\r\nConnection: close\r\n\r\n"
            );
            let mut raw = Vec::new();
            for attempt in 0..6 {
                raw.clear();
                let mut c = TcpStream::connect(("127.0.0.1", mixed_port)).await.unwrap();
                c.write_all(req.as_bytes()).await.unwrap();
                c.flush().await.unwrap();
                let mut buf = [0u8; 4096];
                let ok = loop {
                    match c.read(&mut buf).await {
                        Ok(0) => break !raw.is_empty() || attempt == 5,
                        Ok(n) => raw.extend_from_slice(&buf[..n]),
                        Err(e)
                            if e.kind() == std::io::ErrorKind::ConnectionReset
                                && !raw.is_empty() =>
                        {
                            break true
                        }
                        Err(e)
                            if e.kind() == std::io::ErrorKind::ConnectionReset && attempt < 5 =>
                        {
                            break false
                        }
                        Err(e) => panic!("bare-LF smuggling check failed: {e:?}"),
                    }
                };
                if ok {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            let out = String::from_utf8_lossy(&raw).into_owned();
            assert!(
                !out.contains("smuggled.evil"),
                "bare-LF smuggled Host header must be stripped, got: {out}"
            );
        }

        shutdown.cancel();
    }

    // 4. Hub API: % encoded token auth, /ui boundary, non-localhost Origin guard, literal % proxy path, PUT /configs
    {
        let tmp = tempfile::tempdir().unwrap();
        // A) Authenticated controller with special chars in secret + proxy name with literal '%'
        let yaml_auth = r#"
mixed-port: 0
mode: rule
log-level: silent
secret: "my sec+ret"
proxies:
  - name: "Node%50"
    type: socks5
    server: 127.0.0.1
    port: 1
rules:
  - MATCH,DIRECT
"#;
        let cfg_auth = parse_and_validate_yaml(yaml_auth).unwrap();
        let tun_auth = Tunnel::from_config(cfg_auth, tmp.path()).unwrap();
        let shut_auth = CancellationToken::new();
        let hub_port_auth = fletch::hub::start_controller(
            "127.0.0.1:0",
            "my sec+ret".to_string(),
            None,
            tun_auth.clone(),
            None,
            shut_auth.clone(),
        )
        .await
        .unwrap()
        .port();

        // Percent-encoded query token works
        let (st_ok, _) = raw_http_req(
            hub_port_auth,
            &format!("GET /version?token=my%20sec%2Bret HTTP/1.1\r\nHost: 127.0.0.1:{hub_port_auth}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(st_ok, 200);
        // Wrong token rejected
        let (st_bad, _) = raw_http_req(
            hub_port_auth,
            &format!("GET /version?token=wrong HTTP/1.1\r\nHost: 127.0.0.1:{hub_port_auth}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(st_bad, 401);
        // Case-insensitive Bearer auth works
        let (st_bearer, _) = raw_http_req(
            hub_port_auth,
            &format!("GET /version HTTP/1.1\r\nHost: 127.0.0.1:{hub_port_auth}\r\nAuthorization: bearer my sec+ret\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(st_bearer, 200);
        // /uifake must NOT match /ui prefix
        let (st_uifake, _) = raw_http_req(
            hub_port_auth,
            &format!("GET /uifake HTTP/1.1\r\nHost: 127.0.0.1:{hub_port_auth}\r\nAuthorization: Bearer my sec+ret\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(st_uifake, 404);
        // Literal '%' in proxy name ("Node%50") encoded once as "Node%2550" (no double-decode!)
        let (st_pct, pct_body) = raw_http_req(
            hub_port_auth,
            &format!("GET /proxies/Node%2550 HTTP/1.1\r\nHost: 127.0.0.1:{hub_port_auth}\r\nAuthorization: Bearer my sec+ret\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(st_pct, 200);
        let pct_json: serde_json::Value = serde_json::from_str(&pct_body).unwrap();
        assert_eq!(pct_json["name"], "Node%50");

        // PUT /configs hot-reloads new config file in place
        let new_cfg_path = tmp.path().join("reloaded.yaml");
        std::fs::write(
            &new_cfg_path,
            "mixed-port: 0\nmode: global\nlog-level: silent\nrules:\n  - MATCH,DIRECT\n",
        )
        .unwrap();
        let put_body = serde_json::json!({ "path": new_cfg_path.to_string_lossy() }).to_string();
        let (st_put, _) = raw_http_req(
            hub_port_auth,
            &format!(
                "PUT /configs HTTP/1.1\r\nHost: 127.0.0.1:{hub_port_auth}\r\nAuthorization: Bearer my sec+ret\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{put_body}",
                put_body.len()
            ),
        )
        .await;
        assert_eq!(st_put, 204);
        assert_eq!(tun_auth.get_mode().as_str(), "global");
        shut_auth.cancel();

        // B) Empty secret controller blocks non-localhost Origin header (403)
        let cfg_open =
            parse_and_validate_yaml("mixed-port: 0\nmode: rule\nlog-level: silent\n").unwrap();
        let tun_open = Tunnel::from_config(cfg_open, tmp.path()).unwrap();
        let shut_open = CancellationToken::new();
        let hub_port_open = fletch::hub::start_controller(
            "127.0.0.1:0",
            String::new(),
            None,
            tun_open,
            None,
            shut_open.clone(),
        )
        .await
        .unwrap()
        .port();
        let (st_evil, _) = raw_http_req(
            hub_port_open,
            &format!("GET /version HTTP/1.1\r\nHost: 127.0.0.1:{hub_port_open}\r\nOrigin: https://evil.attacker.example\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(st_evil, 403);
        let (st_local, _) = raw_http_req(
            hub_port_open,
            &format!("GET /version HTTP/1.1\r\nHost: 127.0.0.1:{hub_port_open}\r\nOrigin: http://127.0.0.1:9090\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(st_local, 200);
        shut_open.cancel();
    }

    // 5. DNS: reject incoming QR=1 response packet, TTL=0 not cached, CNAME chaining
    {
        let dns_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = dns_hits.clone();
        let mock_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = mock_sock.recv_from(&mut buf).await {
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
                    let qname = q
                        .name()
                        .to_utf8()
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    resp.add_query(q.clone());
                    if qname == "ttl0.test" && q.query_type() == RecordType::A {
                        hits_clone.fetch_add(1, Ordering::Relaxed);
                        resp.add_answer(Record::from_rdata(
                            q.name().clone(),
                            0, // TTL = 0 -> must NOT be cached!
                            RData::A(A(Ipv4Addr::new(198, 51, 100, 10))),
                        ));
                    } else if qname == "alias.cname.test" && q.query_type() == RecordType::A {
                        resp.add_answer(Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::CNAME(CNAME(Name::from_str("final.cname.test.").unwrap())),
                        ));
                    } else if qname == "final.cname.test" && q.query_type() == RecordType::A {
                        resp.add_answer(Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::A(A(Ipv4Addr::new(203, 0, 113, 55))),
                        ));
                    } else {
                        resp.set_response_code(ResponseCode::NoError);
                    }
                }
                if let Ok(wire) = resp.to_vec() {
                    let _ = mock_sock.send_to(&wire, peer).await;
                }
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let geo = Arc::new(GeoDatabase::open(tmp.path()));
        let yaml = format!("dns:\n  enable: true\n  nameserver:\n    - {mock_addr}\n");
        let cfg = parse_and_validate_yaml(&yaml).unwrap();
        let dns = DnsResolver::new(&cfg.dns, &cfg.hosts, geo, false);

        // Incoming QR=1 response packet must be rejected (returns Err)
        let mut fake_resp = Message::new();
        fake_resp.set_id(0x4242);
        fake_resp.set_message_type(MessageType::Response);
        fake_resp.add_query(Query::query(
            Name::from_str("example.com.").unwrap(),
            RecordType::A,
        ));
        assert!(dns
            .handle_dns_packet(&fake_resp.to_vec().unwrap())
            .await
            .is_err());

        // TTL=0 is never cached -> 2 resolves = 2 upstream queries
        let ip1 = dns.resolve("ttl0.test").await.unwrap();
        let ip2 = dns.resolve("ttl0.test").await.unwrap();
        assert_eq!(ip1, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))]);
        assert_eq!(ip2, ip1);
        assert!(
            dns_hits.load(Ordering::Relaxed) >= 2,
            "TTL=0 record must not be cached"
        );

        // CNAME chain resolution without inline A record chases CNAME to final IP
        let cname_ips = dns.resolve("alias.cname.test").await.unwrap();
        assert_eq!(cname_ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))]);
    }

    // 6. SmartEngine prior preservation, samples>=2 soft-fail threshold, and probe_proxy_delay records 0 on dead node
    {
        let eng = SmartEngine::new(&["node-a".to_string()], SmartOptions::for_mode("balanced"));
        eng.record_for(
            "example.com:443",
            SmartNetwork::Tcp,
            "node-a",
            Outcome::Success,
            120.0,
        );
        // Prior MUST NOT overwrite measured EWMA!
        eng.set_url_test_prior("node-a", 30);
        let snap = eng.snapshot(SmartNetwork::Tcp);
        assert!(
            (snap[0].ewma_ms - 120.0).abs() < 1.0,
            "prior must not overwrite measured ewma_ms"
        );
        // Single sample (samples == 1) must keep default 5000ms threshold
        assert_eq!(eng.soft_fail_threshold_ms("node-a"), 5000.0);
        eng.record_for(
            "example.com:443",
            SmartNetwork::Tcp,
            "node-a",
            Outcome::Success,
            120.0,
        );
        assert!(eng.soft_fail_threshold_ms("node-a") < 500.0);

        // probe_proxy_delay on dead node records 0 (alive = false) instead of leaving stale non-zero delay
        let tmp = tempfile::tempdir().unwrap();
        let dead_port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let yaml = format!(
            "mixed-port: 0\nlog-level: silent\nproxies:\n  - name: DeadNode\n    type: socks5\n    server: 127.0.0.1\n    port: {dead_port}\n"
        );
        let cfg = parse_and_validate_yaml(&yaml).unwrap();
        let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
        let dead = tunnel.get_proxy("DeadNode").unwrap();
        dead.record_delay("http://example.com", 55);
        assert_eq!(dead.last_delay("http://example.com"), Some(55));
        let res = tunnel
            .probe_proxy_delay("DeadNode", "http://127.0.0.1:1/generate_204", 600)
            .await;
        assert!(res.is_err());
        assert_eq!(
            dead.last_delay("http://127.0.0.1:1/generate_204"),
            Some(0),
            "failed probe must record 0ms so dead node is marked not alive"
        );

        // Trojan failed first-byte handshake (server closes connection before sending any response byte)
        // must NOT record Success or lock sticky host onto the broken node.
        let bad_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_port = bad_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = bad_l.accept().await {
                tokio::spawn(async move {
                    let mut tmp = [0u8; 256];
                    let _ = s.read(&mut tmp).await;
                    drop(s);
                });
            }
        });
        let good_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_port = good_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = good_l.accept().await {
                tokio::spawn(async move {
                    let mut g = [0u8; 2];
                    if s.read_exact(&mut g).await.is_err() {
                        return;
                    }
                    let mut m = vec![0u8; g[1] as usize];
                    let _ = s.read_exact(&mut m).await;
                    let _ = s.write_all(&[0x05, 0x00]).await;
                    let mut req = [0u8; 3];
                    if s.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    let _ = TargetAddr::read_socks5(&mut s).await;
                    let _ = s
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                        .await;
                    let _ = s.write_all(b"GOOD-OK").await;
                });
            }
        });
        let smart_yaml = format!(
            r#"
mixed-port: 0
log-level: silent
proxies:
  - name: BadTrojan
    type: trojan
    server: 127.0.0.1
    port: {bad_port}
    password: wrong
    tls: false
  - name: GoodSocks
    type: socks5
    server: 127.0.0.1
    port: {good_port}
proxy-groups:
  - name: SmartHandshake
    type: smart
    proxies:
      - BadTrojan
      - GoodSocks
"#
        );
        let scfg = parse_and_validate_yaml(&smart_yaml).unwrap();
        let stun = Tunnel::from_config(scfg, tmp.path()).unwrap();
        let sgrp = stun.get_proxy("SmartHandshake").unwrap();
        let smeta = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Domain("sticky-fail.example".to_string(), 80),
        );
        // First attempt may pick BadTrojan; trigger write+read EOF (auth failure)
        let mut sd = sgrp.dial_tcp(&smeta).await.unwrap();
        let first_picked = sd.chain.last().cloned().unwrap_or_default();
        sd.stream
            .write_all(b"GET / HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        sd.stream.flush().await.unwrap();
        let mut sbuf = [0u8; 32];
        let _ = sd.stream.read(&mut sbuf).await;
        drop(sd);
        if first_picked == "BadTrojan" {
            // Next dial to the SAME host must NOT stick to BadTrojan; it must switch to GoodSocks!
            let sd2 = sgrp.dial_tcp(&smeta).await.unwrap();
            assert_eq!(
                sd2.chain.last().map(|s| s.as_str()),
                Some("GoodSocks"),
                "failed first-byte Trojan handshake must not poison sticky host onto BadTrojan"
            );
        }
        let info = sgrp.info_json();
        assert_eq!(info.proto_type, "Smart");
    }
}

#[tokio::test]
async fn audit_regressions_protocols_ss2022_vmess_vless_relay_and_tuic_drop() {
    use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as AesKeyInit};
    use aes::Aes128;
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes128Gcm, Nonce};
    use base64::Engine;
    use fletch::proxy::outbound::vmess::{vmess_kdf, VmessSecurity, VmessStream};
    use md5::{Digest as _, Md5};
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    use sha3::Shake128;

    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let dns = DnsResolver::new(&Default::default(), &Default::default(), geo.clone(), false);

    // 1. SS-2022: reflected salt rejection + stale timestamp rejection + SIP022 iPSK:uPSK TCP & UDP EIH roundtrip
    {
        let psk = [0x42u8; 16];
        let psk_b64 = base64::engine::general_purpose::STANDARD.encode(psk);

        // A) Reflected salt server -> client read MUST error
        let l_ref = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ref_port = l_ref.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l_ref.accept().await.unwrap();
            let mut salt = [0u8; 16];
            s.read_exact(&mut salt).await.unwrap();
            // Reflect exact client salt back!
            let _ = s.write_all(&salt).await;
            let _ = s.flush().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let cfg_ref = serde_yaml::from_str(&format!(
            "name: ss-ref\ntype: ss\nserver: 127.0.0.1\nport: {ref_port}\ncipher: 2022-blake3-aes-128-gcm\npassword: {psk_b64}"
        ))
        .unwrap();
        let ob_ref = fletch::proxy::outbound::build_outbound(&cfg_ref, dns.clone(), true).unwrap();
        let meta = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Domain("echo.local".to_string(), 80),
        );
        let mut d_ref = ob_ref.dial_tcp(&meta).await.unwrap();
        d_ref.stream.write_all(b"hi").await.unwrap();
        d_ref.stream.flush().await.unwrap();
        let mut rbuf = [0u8; 16];
        assert!(
            d_ref.stream.read(&mut rbuf).await.is_err(),
            "reflected Shadowsocks salt must be rejected"
        );

        // B) Stale timestamp (now - 120s) -> client read MUST error
        let l_stale = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stale_port = l_stale.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l_stale.accept().await.unwrap();
            let mut salt = [0u8; 16];
            s.read_exact(&mut salt).await.unwrap();
            let mut fixed_ct = [0u8; 27];
            s.read_exact(&mut fixed_ct).await.unwrap();
            let resp_salt = [0x11u8; 16];
            let mut rmat = Vec::new();
            rmat.extend_from_slice(&psk);
            rmat.extend_from_slice(&resp_salt);
            let rsub = blake3::derive_key("shadowsocks 2022 session subkey", &rmat);
            let enc = Aes128Gcm::new_from_slice(&rsub[..16]).unwrap();
            let stale_ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                .saturating_sub(120);
            let mut rfixed = BytesMut::new();
            rfixed.put_u8(0x01);
            rfixed.put_u64(stale_ts);
            rfixed.put_slice(&salt);
            rfixed.put_u16(0);
            let ef = enc
                .encrypt(Nonce::from_slice(&[0u8; 12]), rfixed.as_ref())
                .unwrap();
            let _ = s.write_all(&resp_salt).await;
            let _ = s.write_all(&ef).await;
            let _ = s.flush().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let cfg_stale = serde_yaml::from_str(&format!(
            "name: ss-stale\ntype: ss\nserver: 127.0.0.1\nport: {stale_port}\ncipher: 2022-blake3-aes-128-gcm\npassword: {psk_b64}"
        ))
        .unwrap();
        let ob_stale =
            fletch::proxy::outbound::build_outbound(&cfg_stale, dns.clone(), true).unwrap();
        let mut d_stale = ob_stale.dial_tcp(&meta).await.unwrap();
        d_stale.stream.write_all(b"hi").await.unwrap();
        d_stale.stream.flush().await.unwrap();
        assert!(
            d_stale.stream.read(&mut rbuf).await.is_err(),
            "SS-2022 response timestamp outside +/-30s window must be rejected"
        );

        // C) SIP022 iPSK:uPSK multi-user EIH TCP + UDP roundtrip, and chacha20 rejects EIH
        let ipsk = [0x11u8; 16];
        let upsk = [0x22u8; 16];
        let multi_pw = format!(
            "{}:{}",
            base64::engine::general_purpose::STANDARD.encode(ipsk),
            base64::engine::general_purpose::STANDARD.encode(upsk),
        );
        let bad_chacha: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
            "name: ss-chacha\ntype: ss\nserver: 127.0.0.1\nport: 1\ncipher: 2022-blake3-chacha20-poly1305\npassword: {}:{}",
            base64::engine::general_purpose::STANDARD.encode([0x33u8; 32]),
            base64::engine::general_purpose::STANDARD.encode([0x44u8; 32]),
        ))
        .unwrap();
        assert!(fletch::proxy::outbound::build_outbound(&bad_chacha, dns.clone(), true).is_err());

        // TCP EIH mock server
        let l_eih = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let eih_port = l_eih.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l_eih.accept().await.unwrap();
            let mut salt = [0u8; 16];
            s.read_exact(&mut salt).await.unwrap();
            let mut eih = [0u8; 16];
            s.read_exact(&mut eih).await.unwrap();
            // Decrypt EIH using iPSK identity subkey and verify blake3(uPSK)[..16]
            let mut id_mat = Vec::new();
            id_mat.extend_from_slice(&ipsk);
            id_mat.extend_from_slice(&salt);
            let id_subkey = blake3::derive_key("shadowsocks 2022 identity subkey", &id_mat);
            let mut blk = aes::Block::from(eih);
            Aes128::new_from_slice(&id_subkey[..16])
                .unwrap()
                .decrypt_block(&mut blk);
            assert_eq!(&blk[..], &blake3::hash(&upsk).as_bytes()[..16]);

            // Decrypt client fixed+var headers with uPSK
            let mut mat = Vec::new();
            mat.extend_from_slice(&upsk);
            mat.extend_from_slice(&salt);
            let sub = blake3::derive_key("shadowsocks 2022 session subkey", &mat);
            let dec = Aes128Gcm::new_from_slice(&sub[..16]).unwrap();
            let mut fixed_ct = [0u8; 27];
            s.read_exact(&mut fixed_ct).await.unwrap();
            let fixed = dec
                .decrypt(Nonce::from_slice(&[0u8; 12]), &fixed_ct[..])
                .unwrap();
            let vlen = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
            let mut var_ct = vec![0u8; vlen + 16];
            s.read_exact(&mut var_ct).await.unwrap();
            let mut n1 = [0u8; 12];
            n1[0] = 1;
            let var = dec.decrypt(Nonce::from_slice(&n1), &var_ct[..]).unwrap();
            let (_addr, off) = TargetAddr::parse_socks5_slice(&var).unwrap();
            let pad_len = u16::from_be_bytes([var[off], var[off + 1]]) as usize;
            let payload = &var[off + 2 + pad_len..];

            let resp_salt = [0x55u8; 16];
            let mut rmat = Vec::new();
            rmat.extend_from_slice(&upsk);
            rmat.extend_from_slice(&resp_salt);
            let rsub = blake3::derive_key("shadowsocks 2022 session subkey", &rmat);
            let enc = Aes128Gcm::new_from_slice(&rsub[..16]).unwrap();
            let now_ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let mut rfixed = BytesMut::new();
            rfixed.put_u8(0x01);
            rfixed.put_u64(now_ts);
            rfixed.put_slice(&salt);
            rfixed.put_u16(payload.len() as u16);
            let ef = enc
                .encrypt(Nonce::from_slice(&[0u8; 12]), rfixed.as_ref())
                .unwrap();
            let eb = enc.encrypt(Nonce::from_slice(&n1), payload).unwrap();
            s.write_all(&resp_salt).await.unwrap();
            s.write_all(&ef).await.unwrap();
            s.write_all(&eb).await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let cfg_eih = serde_yaml::from_str(&format!(
            "name: ss-eih\ntype: ss\nserver: 127.0.0.1\nport: {eih_port}\ncipher: 2022-blake3-aes-128-gcm\npassword: \"{multi_pw}\""
        ))
        .unwrap();
        let ob_eih = fletch::proxy::outbound::build_outbound(&cfg_eih, dns.clone(), true).unwrap();
        let mut d_eih = ob_eih.dial_tcp(&meta).await.unwrap();
        d_eih.stream.write_all(b"eih-tcp-ok").await.unwrap();
        d_eih.stream.flush().await.unwrap();
        let mut got = [0u8; 10];
        d_eih.stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"eih-tcp-ok");

        // UDP EIH mock server
        let u_eih = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let u_port = u_eih.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut srv_pkt_id = 0u64;
            while let Ok((n, peer)) = u_eih.recv_from(&mut buf).await {
                // Separate header (16B, enc with iPSK) + EIH (16B, enc with iPSK) + body (enc with uPSK)
                let mut hdr_blk = *aes::Block::from_slice(&buf[..16]);
                Aes128::new_from_slice(&ipsk)
                    .unwrap()
                    .decrypt_block(&mut hdr_blk);
                let mut eih_blk = *aes::Block::from_slice(&buf[16..32]);
                Aes128::new_from_slice(&ipsk)
                    .unwrap()
                    .decrypt_block(&mut eih_blk);
                let mut expected_eih = [0u8; 16];
                let upsk_hash = blake3::hash(&upsk);
                for j in 0..16 {
                    expected_eih[j] = upsk_hash.as_bytes()[j] ^ hdr_blk[j];
                }
                assert_eq!(&eih_blk[..], &expected_eih[..]);

                let client_sid = u64::from_be_bytes(hdr_blk[0..8].try_into().unwrap());
                let mut sub_in = [0u8; 24];
                sub_in[..16].copy_from_slice(&upsk);
                sub_in[16..24].copy_from_slice(&hdr_blk[0..8]);
                let sub = blake3::derive_key("shadowsocks 2022 session subkey", &sub_in);
                let dec = Aes128Gcm::new_from_slice(&sub[..16]).unwrap();
                let plain = dec
                    .decrypt(Nonce::from_slice(&hdr_blk[4..16]), &buf[32..n])
                    .unwrap();
                assert_eq!(plain[0], 0x00);
                let pad_len = u16::from_be_bytes([plain[9], plain[10]]) as usize;
                let (addr, consumed) =
                    TargetAddr::parse_socks5_slice(&plain[11 + pad_len..]).unwrap();
                let payload = &plain[11 + pad_len + consumed..];

                // Build valid server response (type 0x01, fresh ts, client_sid, distinct server_sid)
                srv_pkt_id += 1;
                let srv_sid = client_sid ^ 0xdead_beef_cafe_0001;
                let mut rhdr = [0u8; 16];
                rhdr[0..8].copy_from_slice(&srv_sid.to_be_bytes());
                rhdr[8..16].copy_from_slice(&srv_pkt_id.to_be_bytes());
                let mut rsub_in = [0u8; 24];
                rsub_in[..16].copy_from_slice(&upsk);
                rsub_in[16..24].copy_from_slice(&rhdr[0..8]);
                let rsub = blake3::derive_key("shadowsocks 2022 session subkey", &rsub_in);
                let enc = Aes128Gcm::new_from_slice(&rsub[..16]).unwrap();
                let now_ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let mut rbody = BytesMut::new();
                rbody.put_u8(0x01);
                rbody.put_u64(now_ts);
                rbody.put_u64(client_sid);
                rbody.put_u16(0);
                addr.write_socks5(&mut rbody).unwrap();
                rbody.put_slice(payload);
                let enc_body = enc
                    .encrypt(Nonce::from_slice(&rhdr[4..16]), rbody.as_ref())
                    .unwrap();
                let mut rblk = aes::Block::from(rhdr);
                Aes128::new_from_slice(&upsk)
                    .unwrap()
                    .encrypt_block(&mut rblk);
                let mut resp = Vec::new();
                resp.extend_from_slice(&rblk);
                resp.extend_from_slice(&enc_body);
                let _ = u_eih.send_to(&resp, peer).await;
            }
        });
        let cfg_ueih = serde_yaml::from_str(&format!(
            "name: ss-ueih\ntype: ss\nserver: 127.0.0.1\nport: {u_port}\ncipher: 2022-blake3-aes-128-gcm\npassword: \"{multi_pw}\""
        ))
        .unwrap();
        let ob_ueih =
            fletch::proxy::outbound::build_outbound(&cfg_ueih, dns.clone(), true).unwrap();
        let umeta = Metadata::from_target(
            Network::Udp,
            "test",
            None,
            TargetAddr::Ip("8.8.8.8:53".parse().unwrap()),
        );
        let dialed_u = ob_ueih.dial_udp(&umeta).await.unwrap();
        let tgt: TargetAddr = TargetAddr::Ip("8.8.8.8:53".parse().unwrap());
        let mut uout = [0u8; 64];
        let mut got_ueih = None;
        for _ in 0..4 {
            dialed_u.conn.send_to(b"eih-udp-ok", &tgt).await.unwrap();
            if let Ok(Ok(res)) = tokio::time::timeout(
                Duration::from_millis(500),
                dialed_u.conn.recv_from(&mut uout),
            )
            .await
            {
                got_ueih = Some(res);
                break;
            }
        }
        let (un, ufrom) = got_ueih.expect("SS-2022 EIH UDP echo timed out after retries");
        assert_eq!(&uout[..un], b"eih-udp-ok");
        assert_eq!(ufrom, tgt);
    }

    // 2. VMess: Shake128 masked response lengths (0x04), "zero" unframed mode, invalid cipher rejection, truncated EOF
    {
        assert!(VmessSecurity::parse("unknown-cipher").is_err());
        assert_eq!(VmessSecurity::parse("zero").unwrap(), VmessSecurity::Zero);
        assert_eq!(VmessSecurity::parse("none").unwrap(), VmessSecurity::None);

        let uid = uuid::Uuid::new_v4();
        let mut md5 = Md5::new();
        md5::Digest::update(&mut md5, uid.as_bytes());
        md5::Digest::update(&mut md5, b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        let cmd_key: [u8; 16] = md5.finalize().into();

        // A) Shake128 masked response chunk lengths (resp_opt = 0x04)
        let (client_io, mut server_io) = tokio::io::duplex(8192);
        let srv_task = tokio::spawn(async move {
            let mut auth_id = [0u8; 16];
            server_io.read_exact(&mut auth_id).await.unwrap();
            let mut enc_len = [0u8; 18];
            server_io.read_exact(&mut enc_len).await.unwrap();
            let mut conn_nonce = [0u8; 8];
            server_io.read_exact(&mut conn_nonce).await.unwrap();
            let lkey = vmess_kdf(
                &cmd_key,
                &[b"VMess Header AEAD Key_Length", &auth_id, &conn_nonce],
            );
            let liv = vmess_kdf(
                &cmd_key,
                &[b"VMess Header AEAD Nonce_Length", &auth_id, &conn_nonce],
            );
            let ldec = Aes128Gcm::new_from_slice(&lkey[..16]).unwrap();
            let plen = ldec
                .decrypt(
                    Nonce::from_slice(&liv[..12]),
                    aes_gcm::aead::Payload {
                        msg: &enc_len,
                        aad: &auth_id,
                    },
                )
                .unwrap();
            let hlen = u16::from_be_bytes([plen[0], plen[1]]) as usize;
            let mut enc_hdr = vec![0u8; hlen + 16];
            server_io.read_exact(&mut enc_hdr).await.unwrap();
            let hkey = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key", &auth_id, &conn_nonce]);
            let hiv = vmess_kdf(
                &cmd_key,
                &[b"VMess Header AEAD Nonce", &auth_id, &conn_nonce],
            );
            let hdec = Aes128Gcm::new_from_slice(&hkey[..16]).unwrap();
            let hdr = hdec
                .decrypt(
                    Nonce::from_slice(&hiv[..12]),
                    aes_gcm::aead::Payload {
                        msg: &enc_hdr,
                        aad: &auth_id,
                    },
                )
                .unwrap();
            let req_iv: [u8; 16] = hdr[1..17].try_into().unwrap();
            let req_key: [u8; 16] = hdr[17..33].try_into().unwrap();
            let resp_v = hdr[33];
            let rkey_full: [u8; 32] = Sha256::digest(req_key).into();
            let riv_full: [u8; 32] = Sha256::digest(req_iv).into();
            let rkey = &rkey_full[..16];
            let riv = &riv_full[..16];

            // Response header with OptionChunkMasking (0x04) set!
            let r_hdr_plain = [resp_v, 0x05, 0x00, 0x00];
            let rlkey = vmess_kdf(rkey, &[b"AEAD Resp Header Len Key"]);
            let rliv = vmess_kdf(riv, &[b"AEAD Resp Header Len IV"]);
            let rlen_enc = Aes128Gcm::new_from_slice(&rlkey[..16])
                .unwrap()
                .encrypt(Nonce::from_slice(&rliv[..12]), &4u16.to_be_bytes()[..])
                .unwrap();
            let rhkey = vmess_kdf(rkey, &[b"AEAD Resp Header Key"]);
            let rhiv = vmess_kdf(riv, &[b"AEAD Resp Header IV"]);
            let rhdr_enc = Aes128Gcm::new_from_slice(&rhkey[..16])
                .unwrap()
                .encrypt(Nonce::from_slice(&rhiv[..12]), &r_hdr_plain[..])
                .unwrap();
            server_io.write_all(&rlen_enc).await.unwrap();
            server_io.write_all(&rhdr_enc).await.unwrap();

            // Mask chunk length with Shake128(resp_iv)
            let mut shake = Shake128::default();
            Update::update(&mut shake, riv);
            let mut xof = shake.finalize_xof();
            let mut m = [0u8; 2];
            xof.read(&mut m);
            let body = b"masked-vmess-ok";
            let data_enc = Aes128Gcm::new_from_slice(rkey).unwrap();
            let mut dnonce = [0u8; 12];
            dnonce[2..12].copy_from_slice(&riv[2..12]);
            let ct = data_enc
                .encrypt(Nonce::from_slice(&dnonce), &body[..])
                .unwrap();
            let masked_len = (ct.len() as u16) ^ u16::from_be_bytes(m);
            server_io
                .write_all(&masked_len.to_be_bytes())
                .await
                .unwrap();
            server_io.write_all(&ct).await.unwrap();
            server_io.flush().await.unwrap();
            server_io.shutdown().await.unwrap();
        });
        let mut vs = VmessStream::connect(
            Box::new(client_io),
            &cmd_key,
            VmessSecurity::Aes128Gcm,
            &TargetAddr::Domain("shake.local".to_string(), 443),
            false,
        )
        .await
        .unwrap();
        let mut got = [0u8; 15];
        vs.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"masked-vmess-ok");
        srv_task.await.unwrap();

        // B) VMess "zero" raw unframed passthrough
        let (c_zero, mut s_zero) = tokio::io::duplex(8192);
        let z_task = tokio::spawn(async move {
            let mut auth_id = [0u8; 16];
            s_zero.read_exact(&mut auth_id).await.unwrap();
            let mut enc_len = [0u8; 18];
            s_zero.read_exact(&mut enc_len).await.unwrap();
            let mut conn_nonce = [0u8; 8];
            s_zero.read_exact(&mut conn_nonce).await.unwrap();
            let lkey = vmess_kdf(
                &cmd_key,
                &[b"VMess Header AEAD Key_Length", &auth_id, &conn_nonce],
            );
            let liv = vmess_kdf(
                &cmd_key,
                &[b"VMess Header AEAD Nonce_Length", &auth_id, &conn_nonce],
            );
            let plen = Aes128Gcm::new_from_slice(&lkey[..16])
                .unwrap()
                .decrypt(
                    Nonce::from_slice(&liv[..12]),
                    aes_gcm::aead::Payload {
                        msg: &enc_len,
                        aad: &auth_id,
                    },
                )
                .unwrap();
            let hlen = u16::from_be_bytes([plen[0], plen[1]]) as usize;
            let mut enc_hdr = vec![0u8; hlen + 16];
            s_zero.read_exact(&mut enc_hdr).await.unwrap();
            let hkey = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key", &auth_id, &conn_nonce]);
            let hiv = vmess_kdf(
                &cmd_key,
                &[b"VMess Header AEAD Nonce", &auth_id, &conn_nonce],
            );
            let hdr = Aes128Gcm::new_from_slice(&hkey[..16])
                .unwrap()
                .decrypt(
                    Nonce::from_slice(&hiv[..12]),
                    aes_gcm::aead::Payload {
                        msg: &enc_hdr,
                        aad: &auth_id,
                    },
                )
                .unwrap();
            assert_eq!(
                hdr[34], 0x00,
                "VMess Zero mode must send option 0x00 (unframed)"
            );
            let req_iv: [u8; 16] = hdr[1..17].try_into().unwrap();
            let req_key: [u8; 16] = hdr[17..33].try_into().unwrap();
            let resp_v = hdr[33];
            let rkey_full: [u8; 32] = Sha256::digest(req_key).into();
            let riv_full: [u8; 32] = Sha256::digest(req_iv).into();
            let rkey = &rkey_full[..16];
            let riv = &riv_full[..16];

            // Raw unframed client bytes arrive directly after header!
            let mut req_raw = [0u8; 11];
            s_zero.read_exact(&mut req_raw).await.unwrap();
            assert_eq!(&req_raw, b"raw-zero-tx");

            let r_hdr_plain = [resp_v, 0x00, 0x00, 0x00];
            let rlkey = vmess_kdf(rkey, &[b"AEAD Resp Header Len Key"]);
            let rliv = vmess_kdf(riv, &[b"AEAD Resp Header Len IV"]);
            let rlen_enc = Aes128Gcm::new_from_slice(&rlkey[..16])
                .unwrap()
                .encrypt(Nonce::from_slice(&rliv[..12]), &4u16.to_be_bytes()[..])
                .unwrap();
            let rhkey = vmess_kdf(rkey, &[b"AEAD Resp Header Key"]);
            let rhiv = vmess_kdf(riv, &[b"AEAD Resp Header IV"]);
            let rhdr_enc = Aes128Gcm::new_from_slice(&rhkey[..16])
                .unwrap()
                .encrypt(Nonce::from_slice(&rhiv[..12]), &r_hdr_plain[..])
                .unwrap();
            s_zero.write_all(&rlen_enc).await.unwrap();
            s_zero.write_all(&rhdr_enc).await.unwrap();
            // Send raw unframed response bytes!
            s_zero.write_all(b"raw-zero-rx").await.unwrap();
            s_zero.flush().await.unwrap();
            s_zero.shutdown().await.unwrap();
        });
        let mut vz = VmessStream::connect(
            Box::new(c_zero),
            &cmd_key,
            VmessSecurity::Zero,
            &TargetAddr::Domain("zero.local".to_string(), 80),
            false,
        )
        .await
        .unwrap();
        vz.write_all(b"raw-zero-tx").await.unwrap();
        vz.flush().await.unwrap();
        let mut zgot = [0u8; 11];
        vz.read_exact(&mut zgot).await.unwrap();
        assert_eq!(&zgot, b"raw-zero-rx");
        z_task.await.unwrap();

        // C) Truncated EOF before response header returns UnexpectedEof
        let (c_trunc, s_trunc) = tokio::io::duplex(4096);
        let mut vt = VmessStream::connect(
            Box::new(c_trunc),
            &cmd_key,
            VmessSecurity::Aes128Gcm,
            &TargetAddr::Domain("trunc.local".to_string(), 443),
            false,
        )
        .await
        .unwrap();
        drop(s_trunc);
        let mut tbuf = [0u8; 8];
        let err = vt.read(&mut tbuf).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    // 3. VLESS rejects unsupported flow & reality-opts; supports multi-target UDP on one dial_udp handle
    {
        let uid = uuid::Uuid::new_v4();
        let bad_flow: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
            "name: vl-flow\ntype: vless\nserver: 127.0.0.1\nport: 443\nuuid: {uid}\nflow: xtls-rprx-vision"
        ))
        .unwrap();
        assert!(fletch::proxy::outbound::build_outbound(&bad_flow, dns.clone(), true).is_err());

        let bad_reality: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
            "name: vl-real\ntype: vless\nserver: 127.0.0.1\nport: 443\nuuid: {uid}\nreality-opts:\n  public-key: abc"
        ))
        .unwrap();
        assert!(fletch::proxy::outbound::build_outbound(&bad_reality, dns.clone(), true).is_err());

        // Multi-target VLESS UDP mock server (accepts multiple TCP connections, one per target)
        let l_vl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let vl_port = l_vl.local_addr().unwrap().port();
        tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, _) = l_vl.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut hdr = [0u8; 19]; // ver(1)+uuid(16)+addon_len(1)+cmd(1)
                    s.read_exact(&mut hdr).await.unwrap();
                    assert_eq!(hdr[18], 0x02); // UDP
                    let _port = s.read_u16().await.unwrap();
                    let atyp = s.read_u8().await.unwrap();
                    match atyp {
                        1 => {
                            let mut ip = [0u8; 4];
                            s.read_exact(&mut ip).await.unwrap();
                        }
                        2 => {
                            let dlen = s.read_u8().await.unwrap() as usize;
                            let mut dbuf = vec![0u8; dlen];
                            s.read_exact(&mut dbuf).await.unwrap();
                        }
                        3 => {
                            let mut ip = [0u8; 16];
                            s.read_exact(&mut ip).await.unwrap();
                        }
                        other => panic!("unexpected VLESS atyp {other}"),
                    }
                    // Reply header: ver=0, addon_len=0
                    s.write_all(&[0x00, 0x00]).await.unwrap();
                    let plen = s.read_u16().await.unwrap() as usize;
                    let mut body = vec![0u8; plen];
                    s.read_exact(&mut body).await.unwrap();
                    s.write_all(&(plen as u16).to_be_bytes()).await.unwrap();
                    s.write_all(&body).await.unwrap();
                    s.flush().await.unwrap();
                    tokio::time::sleep(Duration::from_millis(80)).await;
                });
            }
        });
        let vl_cfg = serde_yaml::from_str(&format!(
            "name: vl-udp\ntype: vless\nserver: 127.0.0.1\nport: {vl_port}\nuuid: {uid}\ntls: false\nudp: true"
        ))
        .unwrap();
        let ob_vl = fletch::proxy::outbound::build_outbound(&vl_cfg, dns.clone(), true).unwrap();
        let t1 = TargetAddr::Ip("1.1.1.1:53".parse().unwrap());
        let t2 = TargetAddr::Ip("8.8.8.8:53".parse().unwrap());
        let m_vl = Metadata::from_target(Network::Udp, "test", None, t1.clone());
        let dialed = ob_vl.dial_udp(&m_vl).await.unwrap();
        dialed.conn.send_to(b"pkt-one", &t1).await.unwrap();
        dialed.conn.send_to(b"pkt-two", &t2).await.unwrap();
        let mut seen = std::collections::HashMap::new();
        for _ in 0..2 {
            let mut buf = [0u8; 64];
            let (n, src) =
                tokio::time::timeout(Duration::from_secs(2), dialed.conn.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            seen.insert(src, buf[..n].to_vec());
        }
        assert_eq!(seen.get(&t1).map(|v| v.as_slice()), Some(&b"pkt-one"[..]));
        assert_eq!(seen.get(&t2).map(|v| v.as_slice()), Some(&b"pkt-two"[..]));
    }

    // 4. 2-hop RelayGroup chain (SOCKS5 hop1 -> HTTP CONNECT hop2 -> TCP echo target)
    {
        // Final TCP echo target
        let echo_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = echo_l.accept().await.unwrap();
            let mut b = [0u8; 64];
            let n = s.read(&mut b).await.unwrap();
            s.write_all(&b[..n]).await.unwrap();
        });

        // Hop 2: HTTP CONNECT proxy forwarding to final target
        let hop2_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hop2_port = hop2_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = hop2_l.accept().await.unwrap();
            let mut req = Vec::new();
            let mut tmp = [0u8; 256];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut tmp).await.unwrap();
                req.extend_from_slice(&tmp[..n]);
            }
            let first_line = String::from_utf8_lossy(&req)
                .lines()
                .next()
                .unwrap()
                .to_string();
            let dst = first_line.split_whitespace().nth(1).unwrap();
            let mut up = TcpStream::connect(dst).await.unwrap();
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
        });

        // Hop 1: SOCKS5 proxy forwarding to Hop 2
        let hop1_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hop1_port = hop1_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = hop1_l.accept().await.unwrap();
            let mut g = [0u8; 2];
            s.read_exact(&mut g).await.unwrap();
            let mut m = vec![0u8; g[1] as usize];
            s.read_exact(&mut m).await.unwrap();
            s.write_all(&[0x05, 0x00]).await.unwrap();
            let mut req = [0u8; 3];
            s.read_exact(&mut req).await.unwrap();
            let dst = TargetAddr::read_socks5(&mut s).await.unwrap();
            let mut up = TcpStream::connect(dst.host_port_string()).await.unwrap();
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
        });

        let relay_yaml = format!(
            r#"
mixed-port: 0
log-level: silent
proxies:
  - name: Hop1
    type: socks5
    server: 127.0.0.1
    port: {hop1_port}
  - name: Hop2
    type: http
    server: 127.0.0.1
    port: {hop2_port}
proxy-groups:
  - name: Chain2
    type: relay
    proxies:
      - Hop1
      - Hop2
rules:
  - MATCH,Chain2
"#
        );
        let rcfg = parse_and_validate_yaml(&relay_yaml).unwrap();
        let rtun = Tunnel::from_config(rcfg, tmp.path()).unwrap();
        let relay = rtun.get_proxy("Chain2").unwrap();
        let rmeta = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_port)),
        );
        let mut rd = relay.dial_tcp(&rmeta).await.unwrap();
        assert_eq!(rd.chain, vec!["Hop2", "Hop1", "Chain2"]);
        rd.stream.write_all(b"two-hop-relay").await.unwrap();
        rd.stream.flush().await.unwrap();
        let mut rresp = [0u8; 13];
        rd.stream.read_exact(&mut rresp).await.unwrap();
        assert_eq!(&rresp, b"two-hop-relay");
    }

    // 5. Dropping TuicUdpRelay outside a Tokio runtime (plain std::thread::spawn) must NOT panic/abort!
    {
        let (cert, key) = generate_self_signed_tls();
        let mut srv_tls = fletch::ring_server_config_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let qsrv =
            QuinnServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(srv_tls).unwrap()));
        let std_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_port = std_udp.local_addr().unwrap().port();
        let runtime = quinn::default_runtime().unwrap();
        let obf_sock = Arc::new(SalamanderUdpSocket::new(
            runtime.wrap_udp_socket(std_udp).unwrap(),
            b"drop-sal".to_vec(),
        ));
        let ep = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(qsrv),
            obf_sock,
            runtime,
        )
        .unwrap();
        tokio::spawn(async move {
            if let Some(inc) = ep.accept().await {
                if let Ok(conn) = inc.await {
                    let _ = conn.accept_uni().await;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        });
        let uid = uuid::Uuid::new_v4();
        let tcfg = serde_yaml::from_str(&format!(
            "name: tuic-drop\ntype: tuic\nserver: 127.0.0.1\nport: {srv_port}\nuuid: {uid}\npassword: pw\nobfs: salamander\nobfs-password: drop-sal\nsni: localhost\nskip-cert-verify: true"
        ))
        .unwrap();
        let ob_tuic = fletch::proxy::outbound::build_outbound(&tcfg, dns.clone(), true).unwrap();
        let tmeta = Metadata::from_target(
            Network::Udp,
            "test",
            None,
            TargetAddr::Ip("8.8.8.8:53".parse().unwrap()),
        );
        let dialed_udp = ob_tuic.dial_udp(&tmeta).await.unwrap();
        // Move `dialed_udp` onto a plain OS thread with NO Tokio runtime context and drop it there!
        std::thread::spawn(move || {
            drop(dialed_udp);
        })
        .join()
        .expect("dropping TuicUdpRelay outside Tokio runtime must not panic");
    }
}

#[test]
fn regression_cli_unpack_utf8_multibyte_paths() {
    use fletch::cli::default_unpack_output_path;
    use std::path::{Path, PathBuf};

    assert_eq!(
        default_unpack_output_path(Path::new("a测试")),
        PathBuf::from("a测试.fgd")
    );
    assert_eq!(
        default_unpack_output_path(Path::new(r"目录\归档文件")),
        PathBuf::from(r"目录\归档文件.fgd")
    );
    assert_eq!(
        default_unpack_output_path(Path::new(r"目录\规则.fgd.ZST")),
        PathBuf::from(r"目录\规则.fgd")
    );
    assert_eq!(
        default_unpack_output_path(Path::new(r"目录\规则.fgd")),
        PathBuf::from(r"目录\规则.fgd.unpacked.fgd")
    );
}

#[tokio::test]
async fn regression_h2_zero_window_suspends_without_busy_spin() {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};
    use tokio::io::AsyncWrite;

    init_crypto_provider();
    struct CountWaker(AtomicUsize);
    impl Wake for CountWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
    let (first_rx_tx, first_rx_done) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let mut h2_srv = h2::server::Builder::new()
            .initial_window_size(64)
            .handshake::<_, bytes::Bytes>(srv_io)
            .await
            .unwrap();
        let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
        tokio::spawn(async move { while h2_srv.accept().await.is_some() {} });
        let _ = respond
            .send_response(
                http::Response::builder().status(200).body(()).unwrap(),
                false,
            )
            .unwrap();
        let mut body = req.into_body();
        let mut total = Vec::new();
        while total.len() < 64 {
            let chunk = body.data().await.unwrap().unwrap();
            total.extend_from_slice(&chunk);
        }
        let _ = first_rx_tx.send(());
        let _ = release_rx.await;
        body.flow_control().release_capacity(64).unwrap();
        while let Some(res) = body.data().await {
            let chunk = res.unwrap();
            let n = chunk.len();
            total.extend_from_slice(&chunk);
            if n > 0 {
                let _ = body.flow_control().release_capacity(n);
            }
        }
        total
    });

    let mut h2_cli = fletch::transport::h2::connect_h2(
        Box::new(cli_io),
        "localhost",
        "/flow",
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    h2_cli.write_all(&[b'A'; 64]).await.unwrap();
    first_rx_done.await.unwrap();

    let counter = Arc::new(CountWaker(AtomicUsize::new(0)));
    let waker = Waker::from(counter.clone());
    let mut cx = Context::from_waker(&waker);
    for _ in 0..3 {
        let poll = Pin::new(&mut h2_cli).poll_write(&mut cx, &[b'B'; 64]);
        assert!(
            matches!(poll, Poll::Pending),
            "exhausted H2 send window must return Poll::Pending"
        );
        assert_eq!(
            counter.0.load(Ordering::SeqCst),
            0,
            "poll_capacity must NOT self-wake in a busy-spin loop"
        );
    }

    let _ = release_tx.send(());
    h2_cli.write_all(&[b'B'; 64]).await.unwrap();
    h2_cli.shutdown().await.unwrap();
    let received = tokio::time::timeout(Duration::from_secs(2), srv_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.len(), 128);
    assert_eq!(&received[..64], &[b'A'; 64]);
    assert_eq!(&received[64..], &[b'B'; 64]);
}

#[tokio::test]
async fn regression_egress_generation_evicts_pooled_tuic_and_anytls() {
    use fletch::dns::bump_egress_generation;
    use std::sync::atomic::{AtomicUsize, Ordering};

    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let dns = DnsResolver::new(&Default::default(), &Default::default(), geo, false);

    let (cert, key) = generate_self_signed_tls();
    let mut tuic_tls = fletch::ring_server_config_builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key.clone_key())
        .unwrap();
    tuic_tls.alpn_protocols = vec![b"h3".to_vec()];
    let qsrv =
        QuinnServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tuic_tls).unwrap()));
    let std_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let tuic_port = std_udp.local_addr().unwrap().port();
    let runtime = quinn::default_runtime().unwrap();
    let obf_sock = Arc::new(SalamanderUdpSocket::new(
        runtime.wrap_udp_socket(std_udp).unwrap(),
        b"eg-sal".to_vec(),
    ));
    let ep = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        Some(qsrv),
        obf_sock,
        runtime,
    )
    .unwrap();
    let tuic_conns = Arc::new(AtomicUsize::new(0));
    let tc_cnt = tuic_conns.clone();
    tokio::spawn(async move {
        while let Some(inc) = ep.accept().await {
            if let Ok(conn) = inc.await {
                tc_cnt.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let _ = conn.accept_uni().await;
                    while let Ok((mut s, mut r)) = conn.accept_bi().await {
                        tokio::spawn(async move {
                            let mut hdr = [0u8; 2];
                            if r.read_exact(&mut hdr).await.is_err() {
                                return;
                            }
                            let atyp = r.read_u8().await.unwrap_or(0xff);
                            let skip = match atyp {
                                0x01 => 6,
                                0x04 => 18,
                                0x00 => (r.read_u8().await.unwrap_or(0) as usize) + 2,
                                _ => return,
                            };
                            let mut dummy = vec![0u8; skip];
                            if r.read_exact(&mut dummy).await.is_err() {
                                return;
                            }
                            let mut buf = [0u8; 64];
                            if let Ok(Some(n)) = r.read(&mut buf).await {
                                if n > 0 {
                                    let _ = s.write_all(&buf[..n]).await;
                                    let _ = s.finish();
                                }
                            }
                        });
                    }
                });
            }
        }
    });

    let any_tls_cfg = Arc::new(
        fletch::ring_server_config_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
    );
    let any_acceptor = TlsAcceptor::from(any_tls_cfg);
    let any_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let any_port = any_ln.local_addr().unwrap().port();
    let any_conns = Arc::new(AtomicUsize::new(0));
    let ac_cnt = any_conns.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = any_ln.accept().await {
            let acc = any_acceptor.clone();
            let cnt = ac_cnt.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                cnt.fetch_add(1, Ordering::SeqCst);
                let mut pw = [0u8; 32];
                if tls.read_exact(&mut pw).await.is_err() {
                    return;
                }
                let Ok(plen) = tls.read_u16().await else {
                    return;
                };
                let mut pad = vec![0u8; plen as usize];
                if tls.read_exact(&mut pad).await.is_err() {
                    return;
                }
                let mut hdr = [0u8; 7];
                let mut seen_addr = std::collections::HashSet::new();
                while tls.read_exact(&mut hdr).await.is_ok() {
                    let (cmd, sid, len) = (
                        hdr[0],
                        u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]),
                        u16::from_be_bytes([hdr[5], hdr[6]]) as usize,
                    );
                    let mut p = vec![0u8; len];
                    if len > 0 && tls.read_exact(&mut p).await.is_err() {
                        break;
                    }
                    if cmd == 3 {
                        seen_addr.remove(&sid);
                    } else if cmd == 2 {
                        if seen_addr.insert(sid) {
                            let mut sa = BytesMut::with_capacity(7);
                            sa.put_u8(7);
                            sa.put_u32(sid);
                            sa.put_u16(0);
                            if tls.write_all(&sa).await.is_err() || tls.flush().await.is_err() {
                                break;
                            }
                        } else {
                            let mut fr = BytesMut::with_capacity(14 + p.len());
                            fr.put_u8(2);
                            fr.put_u32(sid);
                            fr.put_u16(p.len() as u16);
                            fr.put_slice(&p);
                            fr.put_u8(3);
                            fr.put_u32(sid);
                            fr.put_u16(0);
                            if tls.write_all(&fr).await.is_err() || tls.flush().await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    let uid = uuid::Uuid::new_v4();
    let tuic_ob = fletch::proxy::outbound::build_outbound(
        &serde_yaml::from_str(&format!(
            "name: tuic-eg\ntype: tuic\nserver: 127.0.0.1\nport: {tuic_port}\nuuid: {uid}\npassword: pw\nobfs: salamander\nobfs-password: eg-sal\nsni: localhost\nskip-cert-verify: true"
        )).unwrap(),
        dns.clone(), true,
    ).unwrap();
    let any_ob = fletch::proxy::outbound::build_outbound(
        &serde_yaml::from_str(&format!(
            "name: any-eg\ntype: anytls\nserver: 127.0.0.1\nport: {any_port}\npassword: pw\nsni: localhost\nskip-cert-verify: true"
        )).unwrap(),
        dns.clone(), true,
    ).unwrap();
    let meta = Metadata::from_target(
        Network::Tcp,
        "test",
        None,
        TargetAddr::Ip("127.0.0.1:9".parse().unwrap()),
    );

    async fn rt(ob: &Arc<dyn fletch::proxy::OutboundHandler>, meta: &Metadata, msg: &[u8]) {
        let mut d = ob.dial_tcp(meta).await.unwrap();
        d.stream.write_all(msg).await.unwrap();
        d.stream.flush().await.unwrap();
        let mut b = vec![0u8; msg.len()];
        d.stream.read_exact(&mut b).await.unwrap();
        assert_eq!(b, msg);
    }
    let conns = || {
        (
            tuic_conns.load(Ordering::SeqCst),
            any_conns.load(Ordering::SeqCst),
        )
    };
    for _ in 0..2 {
        rt(&tuic_ob, &meta, b"ping").await;
        rt(&any_ob, &meta, b"pong").await;
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(
        conns(),
        (1, 1),
        "same egress generation must reuse pooled TUIC / AnyTLS sessions"
    );
    bump_egress_generation();
    rt(&tuic_ob, &meta, b"next").await;
    rt(&any_ob, &meta, b"next").await;
    assert_eq!(
        conns(),
        (2, 2),
        "egress change must evict stale TUIC / AnyTLS sessions and redial"
    );
}

#[tokio::test]
async fn regression_configs_hot_reload_provider_reuse_and_rollback() {
    use fletch::inbound::LiveInboundRebinder;
    use std::sync::atomic::{AtomicUsize, Ordering};

    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();
    let echo_addr = start_tcp_echo_server().await;
    let port1 = free_port();
    let port2 = free_port();
    let blocker = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied_port = blocker.local_addr().unwrap().port();

    // Local mock HTTP proxy-provider server counting GET hits across hot-reloads
    let prov_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let prov_port = prov_ln.local_addr().unwrap().port();
    let http_hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = http_hits.clone();
    let prov_sd = CancellationToken::new();
    let prov_sd_c = prov_sd.clone();
    tokio::spawn(async move {
        let body = "proxies:\n  - {name: HotDirectNode, type: direct}\n";
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/yaml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        loop {
            tokio::select! {
                _ = prov_sd_c.cancelled() => break,
                res = prov_ln.accept() => if let Ok((mut s, _)) = res {
                    let hits_c = hits_srv.clone();
                    let resp_c = resp.clone();
                    tokio::spawn(async move {
                        let mut req_buf = Vec::with_capacity(512);
                        let mut chunk = [0u8; 512];
                        while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") && req_buf.len() < 8192 {
                            match tokio::time::timeout(Duration::from_secs(2), s.read(&mut chunk)).await {
                                Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                                Ok(Ok(n)) => req_buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                        if !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            return;
                        }
                        hits_c.fetch_add(1, Ordering::SeqCst);
                        if s.write_all(resp_c.as_bytes()).await.is_ok() {
                            let _ = s.flush().await;
                            let _ = s.shutdown().await;
                            let _ = tokio::time::timeout(Duration::from_millis(50), s.read(&mut chunk)).await;
                        }
                    });
                }
            }
        }
    });

    let init_yaml = format!(
        "mixed-port: {port1}\nallow-lan: false\nmode: rule\ndns:\n  enable: true\n  enhanced-mode: redir-host\nrules:\n  - MATCH,DIRECT\n"
    );
    let init_cfg = parse_and_validate_yaml(&init_yaml).unwrap();
    let tunnel = Tunnel::from_config(init_cfg.clone(), tmp.path()).unwrap();
    let shutdown = CancellationToken::new();
    let rebinder =
        LiveInboundRebinder::new(&tunnel, tmp.path().to_path_buf(), shutdown.clone(), false);
    tunnel.set_inbound_rebinder(rebinder.clone());
    rebinder.bind_initial_mixed(&init_cfg).await.unwrap();
    let pm = fletch::provider::ProviderManager::new(&init_cfg, tmp.path(), tunnel.clone());
    pm.start(shutdown.clone()).await;
    let ctl_addr = start_controller(
        "127.0.0.1:0",
        String::new(),
        None,
        tunnel.clone(),
        Some(pm),
        shutdown.clone(),
    )
    .await
    .unwrap();

    async fn socks5_echo(proxy_port: u16, host: &str, dst_port: u16, msg: &[u8]) {
        let mut s = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).await.unwrap();
        assert_eq!(g, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
        req.extend_from_slice(host.as_bytes());
        req.extend_from_slice(&dst_port.to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(
            rep[1], 0x00,
            "SOCKS5 dial to {host}:{dst_port} failed with code {}",
            rep[1]
        );
        s.write_all(msg).await.unwrap();
        let mut out = vec![0u8; msg.len()];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(out, msg);
    }

    async fn http_req(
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
            None => format!(
                "{method} {path} HTTP/1.1\r\nHost: {ctl}\r\nConnection: close\r\n\r\n"
            ),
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
                    Err(e) => panic!("http_req read failed: {e:?}"),
                }
            };
            if ok {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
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

    socks5_echo(port1, "127.0.0.1", echo_addr.port(), b"init-ok").await;
    assert!(!tunnel.dns.fakeip.is_enabled());
    assert!(!tunnel.dns.fakeip.is_fake_ip("198.18.0.5".parse().unwrap()));

    // 1. Disjoint port conflict on PUT /configs must fail cleanly without dropping `port1`
    let bad_put = serde_json::json!({
        "payload": format!("mixed-port: {occupied_port}\nmode: rule\nrules:\n  - MATCH,DIRECT\n")
    })
    .to_string();
    assert_eq!(
        http_req(ctl_addr, "PUT", "/configs", Some(&bad_put))
            .await
            .0,
        500
    );
    socks5_echo(
        port1,
        "127.0.0.1",
        echo_addr.port(),
        b"survived-disjoint-conflict",
    )
    .await;

    // 2. Overlapping-port invalid bind-address on PATCH /configs must rollback to `127.0.0.1:{port1}`
    let bad_patch = r#"{"allow-lan":true,"bind-address":"203.0.113.199"}"#;
    assert_eq!(
        http_req(ctl_addr, "PATCH", "/configs", Some(bad_patch))
            .await
            .0,
        500
    );
    let (_, cfg_json) = http_req(ctl_addr, "GET", "/configs", None).await;
    assert!(
        cfg_json.contains(r#""allow-lan":false"#),
        "failed PATCH must restore config fields: {cfg_json}"
    );
    socks5_echo(
        port1,
        "127.0.0.1",
        echo_addr.port(),
        b"survived-same-port-rollback",
    )
    .await;

    // 3. Multi-step PUT /configs failure (Mixed port2 succeeds, invalid DNS listen fails) must rollback Mixed + keep Fake-IP disabled
    let bad_dns_put = serde_json::json!({
        "payload": format!(
            "mixed-port: {port2}\nmode: rule\ndns:\n  enable: true\n  listen: 203.0.113.199:5353\n  enhanced-mode: fake-ip\nrules:\n  - MATCH,REJECT\n"
        )
    }).to_string();
    assert_eq!(
        http_req(ctl_addr, "PUT", "/configs", Some(&bad_dns_put))
            .await
            .0,
        500
    );
    assert!(
        !tunnel.dns.fakeip.is_enabled(),
        "failed PUT /configs must NOT mutate Fake-IP or tunnel state"
    );
    socks5_echo(
        port1,
        "127.0.0.1",
        echo_addr.port(),
        b"survived-multistep-rollback",
    )
    .await;

    // 4. Valid PUT /configs loads HTTP proxy-provider + File rule-provider + IPv4/IPv6 Fake-IP + switches to `port2`
    std::fs::create_dir_all(tmp.path().join("ruleset")).unwrap();
    std::fs::write(
        tmp.path().join("ruleset/hot.yaml"),
        "payload:\n  - +.hot-reload.test\n",
    )
    .unwrap();
    let make_yaml = |log_lvl: &str, url_suffix: &str| {
        format!(concat!(
        "mixed-port: {}\nmode: rule\nlog-level: {}\nhosts: {{app.hot-reload.test: 127.0.0.1}}\n",
        "dns: {{enable: true, ipv6: true, enhanced-mode: fake-ip, fake-ip-range: 198.18.0.1/16, fake-ip-range6: 'fc00::/18'}}\n",
        "proxy-providers: {{http_sub: {{type: http, url: 'http://127.0.0.1:{}/sub.yaml{}', path: ./providers/http_sub.yaml}}}}\n",
        "rule-providers: {{subr: {{type: file, behavior: domain, format: yaml, path: ./ruleset/hot.yaml}}}}\n",
        "proxy-groups: [{{name: HotGroup, type: select, use: [http_sub]}}]\n",
        "rules: ['RULE-SET,subr,HotGroup', 'MATCH,REJECT']\n",
    ), port2, log_lvl, prov_port, url_suffix)
    };

    let good_put = serde_json::json!({ "payload": make_yaml("info", "") }).to_string();
    assert_eq!(
        http_req(ctl_addr, "PUT", "/configs", Some(&good_put))
            .await
            .0,
        204
    );
    assert_eq!(
        http_hits.load(Ordering::SeqCst),
        1,
        "initial HTTP provider must fetch once"
    );

    assert!(tunnel.dns.fakeip.is_enabled());
    let fip = tunnel.dns.fakeip.allocate_v4("demo.hot-reload.test");
    assert_eq!(fip.octets()[..2], [198, 18]);
    assert!(tunnel.dns.fakeip.is_fake_ip(IpAddr::V4(fip)));
    assert!(tunnel.dns.fakeip.is_fake_ip("fc00::5".parse().unwrap()));
    assert!(!tunnel.dns.fakeip.is_fake_ip("1.1.1.1".parse().unwrap()));
    assert!(!tunnel
        .dns
        .fakeip
        .is_fake_ip("2001:4860:4860::8888".parse().unwrap()));

    let (cp, body_p) = http_req(ctl_addr, "GET", "/providers/proxies", None).await;
    assert_eq!(cp, 200);
    assert!(
        body_p.contains("http_sub") && body_p.contains("HotDirectNode"),
        "proxy-providers must reload: {body_p}"
    );
    let (cr, body_r) = http_req(ctl_addr, "GET", "/providers/rules", None).await;
    assert_eq!(cr, 200);
    assert!(
        body_r.contains("subr"),
        "rule-providers must reload: {body_r}"
    );
    socks5_echo(
        port2,
        "app.hot-reload.test",
        echo_addr.port(),
        b"hot-reload-providers-ok",
    )
    .await;

    // 5. Reload with unchanged HTTP provider config must REUSE existing provider without re-fetching
    let unchanged_put = serde_json::json!({ "payload": make_yaml("debug", "") }).to_string();
    assert_eq!(
        http_req(ctl_addr, "PUT", "/configs", Some(&unchanged_put))
            .await
            .0,
        204
    );
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        http_hits.load(Ordering::SeqCst),
        1,
        "unchanged HTTP provider must be reused without re-fetching"
    );
    socks5_echo(
        port2,
        "app.hot-reload.test",
        echo_addr.port(),
        b"reused-provider-still-routes",
    )
    .await;

    // 6. Reload changing HTTP provider URL must re-fetch
    let changed_put = serde_json::json!({ "payload": make_yaml("debug", "?v=2") }).to_string();
    assert_eq!(
        http_req(ctl_addr, "PUT", "/configs", Some(&changed_put))
            .await
            .0,
        204
    );
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        http_hits.load(Ordering::SeqCst) >= 2,
        "changed HTTP provider URL must trigger a fresh fetch"
    );

    prov_sd.cancel();
    shutdown.cancel();
    rebinder.shutdown_all().await;
    drop(blocker);
}

#[tokio::test]
async fn private_dns_doq_and_doh3_and_sni_override_roundtrip() {
    use fletch::transport::h3::{
        encode_h3_data_frame, encode_h3_response_headers, read_h3_headers_map,
    };
    use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record};

    init_crypto_provider();
    let make_dns_answer = |req_wire: &[u8], ip: Ipv4Addr| -> Vec<u8> {
        let req = Message::from_vec(req_wire).unwrap();
        let mut resp = Message::new();
        resp.set_id(req.id())
            .set_message_type(MessageType::Response)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true)
            .set_recursion_available(true)
            .set_response_code(ResponseCode::NoError);
        if let Some(q) = req.queries().first() {
            resp.add_query(q.clone());
            resp.add_answer(Record::from_rdata(q.name().clone(), 60, RData::A(A(ip))));
        }
        resp.to_vec().unwrap()
    };

    // 1. In-process DoQ (RFC 9250) server verifying query ID == 0 & connection reuse
    let doq_conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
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
        let conns_c = doq_conns.clone();
        tokio::spawn(async move {
            while let Some(inc) = ep.accept().await {
                let cc = conns_c.clone();
                tokio::spawn(async move {
                    let Ok(conn) = inc.await else {
                        return;
                    };
                    cc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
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
                            assert_eq!(
                                (q[0], q[1]),
                                (0, 0),
                                "RFC 9250 DoQ query message ID must be 0"
                            );
                            let resp = make_dns_answer(&q, Ipv4Addr::new(203, 0, 113, 77));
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

    // 2. In-process DoH3 server verifying custom path & :authority SNI override
    let doh3_conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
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
        let conns_c = doh3_conns.clone();
        tokio::spawn(async move {
            while let Some(inc) = ep.accept().await {
                let cc = conns_c.clone();
                tokio::spawn(async move {
                    let Ok(conn) = inc.await else {
                        return;
                    };
                    cc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        tokio::spawn(async move {
                            let hdrs = read_h3_headers_map(&mut recv, "test-doh3").await.unwrap();
                            assert_eq!(
                                hdrs.get(":path").map(String::as_str),
                                Some("/dns-query/dev42")
                            );
                            assert_eq!(
                                hdrs.get(":authority").map(String::as_str),
                                Some(format!("www.example.com:{}", addr.port()).as_str())
                            );
                            let ft = read_quic_varint_async(&mut recv).await.unwrap();
                            assert_eq!(ft, 0);
                            let fl = read_quic_varint_async(&mut recv).await.unwrap() as usize;
                            let mut q = vec![0u8; fl];
                            recv.read_exact(&mut q).await.unwrap();
                            let resp = make_dns_answer(&q, Ipv4Addr::new(198, 51, 100, 88));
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

    // 3. In-process TCP DoH (HTTP/1.1+TLS) server without UDP QUIC to verify prefer-h3 fallback
    let doh_tcp_addr = {
        let (cert, key) = generate_self_signed_tls();
        let mut srv_tls = fletch::ring_server_config_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(srv_tls));
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = ln.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let mut buf = vec![0u8; 4096];
                    let mut total = 0usize;
                    let header_end = loop {
                        let Ok(n) = tls.read(&mut buf[total..]).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        total += n;
                        if let Some(p) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                            break p + 4;
                        }
                    };
                    let hdr_str = String::from_utf8_lossy(&buf[..header_end]);
                    let cl: usize = hdr_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while total < header_end + cl {
                        let Ok(n) = tls.read(&mut buf[total..]).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        total += n;
                    }
                    let resp = make_dns_answer(
                        &buf[header_end..header_end + cl],
                        Ipv4Addr::new(192, 0, 2, 55),
                    );
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp.len()
                    );
                    let _ = tls.write_all(http.as_bytes()).await;
                    let _ = tls.write_all(&resp).await;
                    let _ = tls.flush().await;
                });
            }
        });
        addr
    };

    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));

    // Verify DoQ + connection pooling across 2 distinct domains
    let cfg_doq = fletch::config::DnsConfig {
        enable: true,
        nameserver: vec![format!(
            "quic://127.0.0.1:{}#sni=localhost&skip-cert-verify=true",
            doq_addr.port()
        )],
        ..Default::default()
    };
    let r_doq = DnsResolver::new(&cfg_doq, &Default::default(), geo.clone(), false);
    let ips1 = r_doq.resolve("a.doq.test").await.unwrap();
    let ips2 = r_doq.resolve("b.doq.test").await.unwrap();
    assert_eq!(ips1, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))]);
    assert_eq!(ips2, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))]);
    assert_eq!(
        doq_conns.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "DoQ resolver must reuse pooled QUIC connection"
    );

    // Verify DoH3 + custom path + SNI override
    let cfg_h3 = fletch::config::DnsConfig {
        enable: true,
        nameserver: vec![format!(
            "h3://127.0.0.1:{}/dns-query/dev42#sni=www.example.com&skip-cert-verify=true",
            doh3_addr.port()
        )],
        ..Default::default()
    };
    let r_h3 = DnsResolver::new(&cfg_h3, &Default::default(), geo.clone(), false);
    let ips_h3 = r_h3.resolve("app.doh3.test").await.unwrap();
    assert_eq!(ips_h3, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))]);

    // Verify direct prefer-h3: true pools QUIC session when H3 is reachable (no TCP fallback)
    let conns_before_prefer = doh3_conns.load(std::sync::atomic::Ordering::SeqCst);
    let cfg_prefer_h3_ok = fletch::config::DnsConfig {
        enable: true,
        prefer_h3: true,
        nameserver: vec![format!(
            "https://127.0.0.1:{}/dns-query/dev42#sni=www.example.com&skip-cert-verify=true",
            doh3_addr.port()
        )],
        ..Default::default()
    };
    let r_prefer_h3_ok =
        DnsResolver::new(&cfg_prefer_h3_ok, &Default::default(), geo.clone(), false);
    assert_eq!(
        r_prefer_h3_ok.resolve("p1.doh3.test").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))]
    );
    assert_eq!(
        r_prefer_h3_ok.resolve("p2.doh3.test").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))]
    );
    assert_eq!(
        doh3_conns.load(std::sync::atomic::Ordering::SeqCst) - conns_before_prefer,
        1,
        "reachable prefer-h3 must reuse pooled QUIC session across uncached lookups"
    );

    // Verify prefer-h3: true gracefully falls back to TCP DoH when UDP/QUIC fails,
    // using staggered race + cooldown so 5 sequential uncached lookups stay far below 1500ms total.
    let cfg_fb = fletch::config::DnsConfig {
        enable: true,
        prefer_h3: true,
        nameserver: vec![format!(
            "https://127.0.0.1:{}/dns-query#sni=localhost&skip-cert-verify=true",
            doh_tcp_addr.port()
        )],
        ..Default::default()
    };
    let r_fb = DnsResolver::new(&cfg_fb, &Default::default(), geo.clone(), false);
    let fb_t0 = std::time::Instant::now();
    for i in 0..5 {
        let ips_fb = r_fb
            .resolve(&format!("fallback{i}.doh.test"))
            .await
            .unwrap();
        assert_eq!(ips_fb, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55))]);
    }
    let fb_elapsed = fb_t0.elapsed();
    eprintln!(
        "prefer-h3 direct TCP fallback (5 sequential uncached lookups): {:?}",
        fb_elapsed
    );
    assert!(
        fb_elapsed < std::time::Duration::from_millis(1200),
        "5 sequential prefer-h3 fallback lookups took {:?}, expected < 1200ms (stagger + cooldown)",
        fb_elapsed
    );

    // Verify trailing-slash quic://host:port/ parsing and 8-way concurrent cold-start safety
    let cfg_conc = fletch::config::DnsConfig {
        enable: true,
        nameserver: vec![format!(
            "quic://127.0.0.1:{}/#sni=localhost&skip-cert-verify=true",
            doq_addr.port()
        )],
        ..Default::default()
    };
    let r_conc = DnsResolver::new(&cfg_conc, &Default::default(), geo.clone(), false);
    let futs = (0..8).map(|i| {
        let rr = r_conc.clone();
        async move { rr.resolve(&format!("c{i}.conc.doq.test")).await }
    });
    for res in futures_util::future::join_all(futs).await {
        assert_eq!(
            res.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))]
        );
    }

    // Verify detoured #PROXY DoQ/DoH3 lazy UDP dial reuse, prefer-h3 fallback, and forced h3 error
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
    struct MockDetourDialer {
        udp_enabled: bool,
        udp_dials: std::sync::atomic::AtomicUsize,
        tcp_dials: std::sync::atomic::AtomicUsize,
    }
    #[async_trait::async_trait]
    impl fletch::dns::DnsDetourDialer for MockDetourDialer {
        async fn dial_dns_tcp(
            &self,
            _proxy_name: &str,
            host: &str,
            port: u16,
        ) -> anyhow::Result<fletch::common::stream::BoxedStream> {
            self.tcp_dials
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let s = TcpStream::connect((host, port)).await?;
            Ok(Box::new(s))
        }
        async fn dial_dns_udp(
            &self,
            _proxy: &str,
            _host: &str,
            _port: u16,
        ) -> anyhow::Result<Arc<dyn fletch::proxy::PacketRelay>> {
            self.udp_dials
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if !self.udp_enabled {
                anyhow::bail!("mock proxy UDP disabled");
            }
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            Ok(Arc::new(MockUdpRelay { sock }))
        }
    }

    // 4a. Detoured DoQ reuses pooled QUIC session without dialing a second proxy UDP relay
    let dl_doq = Arc::new(MockDetourDialer {
        udp_enabled: true,
        udp_dials: std::sync::atomic::AtomicUsize::new(0),
        tcp_dials: std::sync::atomic::AtomicUsize::new(0),
    });
    let cfg_det_doq = fletch::config::DnsConfig {
        enable: true,
        nameserver: vec![format!(
            "quic://127.0.0.1:{}#PROXY&sni=localhost&skip-cert-verify=true",
            doq_addr.port()
        )],
        ..Default::default()
    };
    let r_det_doq = DnsResolver::new(&cfg_det_doq, &Default::default(), geo.clone(), false);
    let dl_doq_trait: Arc<dyn fletch::dns::DnsDetourDialer> = dl_doq.clone();
    r_det_doq.set_detour_dialer(Arc::downgrade(&dl_doq_trait));
    assert_eq!(
        r_det_doq.resolve("d1.doq.test").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))]
    );
    assert_eq!(
        r_det_doq.resolve("d2.doq.test").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))]
    );
    assert_eq!(
        dl_doq.udp_dials.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "detoured DoQ cache hit must not dial extra proxy UDP relays"
    );

    // 4b. Detoured prefer-h3 tries H3 over proxy UDP first and reuses single relay
    let dl_h3 = Arc::new(MockDetourDialer {
        udp_enabled: true,
        udp_dials: std::sync::atomic::AtomicUsize::new(0),
        tcp_dials: std::sync::atomic::AtomicUsize::new(0),
    });
    let cfg_det_h3 = fletch::config::DnsConfig {
        enable: true,
        prefer_h3: true,
        nameserver: vec![format!(
            "https://127.0.0.1:{}/dns-query/dev42#PROXY&sni=www.example.com&skip-cert-verify=true",
            doh3_addr.port()
        )],
        ..Default::default()
    };
    let r_det_h3 = DnsResolver::new(&cfg_det_h3, &Default::default(), geo.clone(), false);
    let dl_h3_trait: Arc<dyn fletch::dns::DnsDetourDialer> = dl_h3.clone();
    r_det_h3.set_detour_dialer(Arc::downgrade(&dl_h3_trait));
    assert_eq!(
        r_det_h3.resolve("d1.h3.test").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))]
    );
    assert_eq!(
        r_det_h3.resolve("d2.h3.test").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))]
    );
    assert_eq!(dl_h3.udp_dials.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(dl_h3.tcp_dials.load(std::sync::atomic::Ordering::SeqCst), 0);

    // 4c. When proxy UDP is disabled: prefer-h3 falls back to TCP DoH, while forced h3:// errors
    let dl_no_udp = Arc::new(MockDetourDialer {
        udp_enabled: false,
        udp_dials: std::sync::atomic::AtomicUsize::new(0),
        tcp_dials: std::sync::atomic::AtomicUsize::new(0),
    });
    let dl_no_udp_trait: Arc<dyn fletch::dns::DnsDetourDialer> = dl_no_udp.clone();
    let cfg_det_fb = fletch::config::DnsConfig {
        enable: true,
        prefer_h3: true,
        nameserver: vec![format!(
            "https://127.0.0.1:{}/dns-query#PROXY&sni=localhost&skip-cert-verify=true",
            doh_tcp_addr.port()
        )],
        ..Default::default()
    };
    let r_det_fb = DnsResolver::new(&cfg_det_fb, &Default::default(), geo.clone(), false);
    r_det_fb.set_detour_dialer(Arc::downgrade(&dl_no_udp_trait));
    for i in 0..5 {
        assert_eq!(
            r_det_fb
                .resolve(&format!("fb{i}.detour.test"))
                .await
                .unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55))]
        );
    }
    assert_eq!(
        dl_no_udp
            .udp_dials
            .load(std::sync::atomic::Ordering::SeqCst),
        1,
        "H3 cooldown must skip repeated proxy UDP dials on subsequent uncached lookups"
    );
    assert!(
        dl_no_udp
            .tcp_dials
            .load(std::sync::atomic::Ordering::SeqCst)
            >= 1
    );

    // flush_cache() must clear H3 cooldown so the next lookup probes H3 again
    r_det_fb.flush_cache();
    assert_eq!(
        r_det_fb
            .resolve("fb-after-flush.detour.test")
            .await
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55))]
    );
    assert_eq!(
        dl_no_udp
            .udp_dials
            .load(std::sync::atomic::Ordering::SeqCst),
        2,
        "flush_cache must clear H3 cooldown so H3 is probed again"
    );

    // Network/egress generation bump must invalidate stale H3 cooldown
    fletch::dns::bump_egress_generation();
    assert_eq!(
        r_det_fb
            .resolve("fb-after-egress.detour.test")
            .await
            .unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55))]
    );
    assert_eq!(
        dl_no_udp
            .udp_dials
            .load(std::sync::atomic::Ordering::SeqCst),
        3,
        "egress generation bump must invalidate stale H3 cooldown"
    );

    let tcp_dials_before_force = dl_no_udp
        .tcp_dials
        .load(std::sync::atomic::Ordering::SeqCst);
    let cfg_force_h3 = fletch::config::DnsConfig {
        enable: true,
        nameserver: vec![format!(
            "h3://127.0.0.1:{}/dns-query#PROXY&sni=localhost&skip-cert-verify=true",
            doh_tcp_addr.port()
        )],
        ..Default::default()
    };
    let r_force_h3 = DnsResolver::new(&cfg_force_h3, &Default::default(), geo.clone(), false);
    r_force_h3.set_detour_dialer(Arc::downgrade(&dl_no_udp_trait));
    assert!(
        r_force_h3.resolve("force-h3-fail.test").await.is_err(),
        "forced h3://#PROXY must not silently downgrade to TCP DoH"
    );
    assert_eq!(
        dl_no_udp
            .tcp_dials
            .load(std::sync::atomic::Ordering::SeqCst),
        tcp_dials_before_force,
        "forced h3:// must not dial TCP on failure"
    );

    // 4d. High-RTT (>180ms) healthy DoH3: TCP wins query #1 after stagger, but background H3
    // completes without poisoning H3 into a 30s failure cooldown, so query #2 uses pooled H3.
    struct RedirectUdpRelay {
        sock: tokio::net::UdpSocket,
        target: SocketAddr,
    }
    #[async_trait::async_trait]
    impl fletch::proxy::PacketRelay for RedirectUdpRelay {
        async fn send_to(&self, payload: &[u8], _target: &TargetAddr) -> anyhow::Result<usize> {
            Ok(self.sock.send_to(payload, self.target).await?)
        }
        async fn recv_from(&self, buf: &mut [u8]) -> anyhow::Result<(usize, TargetAddr)> {
            let (n, sa) = self.sock.recv_from(buf).await?;
            Ok((n, TargetAddr::Ip(sa)))
        }
    }
    struct SlowH3DetourDialer {
        tcp_addr: SocketAddr,
        udp_addr: SocketAddr,
        udp_delay: Duration,
        udp_dials: std::sync::atomic::AtomicUsize,
    }
    #[async_trait::async_trait]
    impl fletch::dns::DnsDetourDialer for SlowH3DetourDialer {
        async fn dial_dns_tcp(
            &self,
            _proxy_name: &str,
            _host: &str,
            _port: u16,
        ) -> anyhow::Result<fletch::common::stream::BoxedStream> {
            Ok(Box::new(TcpStream::connect(self.tcp_addr).await?))
        }
        async fn dial_dns_udp(
            &self,
            _proxy: &str,
            _host: &str,
            _port: u16,
        ) -> anyhow::Result<Arc<dyn fletch::proxy::PacketRelay>> {
            self.udp_dials
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(self.udp_delay).await;
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            Ok(Arc::new(RedirectUdpRelay {
                sock,
                target: self.udp_addr,
            }))
        }
    }

    let dl_slow_h3 = Arc::new(SlowH3DetourDialer {
        tcp_addr: doh_tcp_addr,
        udp_addr: doh3_addr,
        udp_delay: Duration::from_millis(240),
        udp_dials: std::sync::atomic::AtomicUsize::new(0),
    });
    let dl_slow_h3_trait: Arc<dyn fletch::dns::DnsDetourDialer> = dl_slow_h3.clone();
    let cfg_slow_h3 = fletch::config::DnsConfig {
        enable: true,
        prefer_h3: true,
        nameserver: vec![format!(
            "https://127.0.0.1:{}/dns-query/dev42#PROXY&sni=www.example.com&skip-cert-verify=true",
            doh3_addr.port()
        )],
        ..Default::default()
    };
    let r_slow_h3 = DnsResolver::new(&cfg_slow_h3, &Default::default(), geo, false);
    r_slow_h3.set_detour_dialer(Arc::downgrade(&dl_slow_h3_trait));

    // Query #1 finishes via TCP fallback once the 180ms stagger elapses
    assert_eq!(
        r_slow_h3.resolve("slow-h3-1.detour.test").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55))]
    );
    // Allow the detached background H3 handshake (~240ms + local QUIC RTT) to complete & populate pool
    tokio::time::sleep(Duration::from_millis(350)).await;
    // Query #2 must reuse the warm pooled DoH3 QUIC session instead of being stuck in a 30s cooldown
    assert_eq!(
        r_slow_h3.resolve("slow-h3-2.detour.test").await.unwrap(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))]
    );
    assert_eq!(
        dl_slow_h3
            .udp_dials
            .load(std::sync::atomic::Ordering::SeqCst),
        1,
        "high-RTT healthy H3 must complete in background and be reused on query #2 without redialing"
    );
}

#[test]
fn linux_router_config_fields_and_listeners_validate() {
    let yaml = r#"
mixed-port: 7890
redir-port: 7892
tproxy-port: 7893
routing-mark: "0x1a0a"
interface-name: eth1
allow-lan: true
listeners:
  - name: in-tproxy
    type: tproxy
    listen: 0.0.0.0
    port: 7894
    udp: true
  - name: in-redir
    type: redir
    listen: 0.0.0.0
    port: 7895
dns:
  enable: true
  listen: 0.0.0.0:7874
  prefer-h3: true
  nameserver:
    - quic://dns.adguard-dns.com:853#PROXY
    - h3://dns.nextdns.io/abc123#PROXY
    - https://223.5.5.5/dns-query#DIRECT&sni=dns.alidns.com
    - tls://192.168.1.2:853#DIRECT&skip-cert-verify=true
rules:
  - MATCH,DIRECT
"#;
    let cfg = parse_and_validate_yaml(yaml).unwrap();
    assert_eq!(cfg.redir_port, 7892);
    assert_eq!(cfg.tproxy_port, 7893);
    assert_eq!(cfg.routing_mark, 0x1a0a);
    assert_eq!(cfg.interface_name, "eth1");
    assert_eq!(cfg.listeners.len(), 2);

    let cfg_dec =
        parse_and_validate_yaml("routing-mark: 6666\nrules:\n  - MATCH,DIRECT\n").unwrap();
    assert_eq!(cfg_dec.routing_mark, 6666);
}

#[tokio::test]
async fn controller_connections_summary_endpoint_matches_snapshot_and_headers() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml("mode: rule\nrules:\n  - MATCH,DIRECT\n").unwrap();
    let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
    let shutdown = CancellationToken::new();

    // Register multiple active connections and accumulate traffic counters
    let mut ids = Vec::new();
    for i in 0..12u16 {
        let meta = Metadata::from_target(
            Network::Tcp,
            "mixed",
            None,
            TargetAddr::Domain(format!("svc{i}.example.com"), 443),
        );
        let conn = tunnel.connections.register(
            &meta,
            "MATCH".to_string(),
            "".to_string(),
            vec!["DIRECT".to_string()],
        );
        ids.push(conn.id);
    }
    tunnel.connections.traffic.add_upload(123_456);
    tunnel.connections.traffic.add_download(987_654);

    // Direct ConnectionManager::summary() matches snapshot()
    let direct_summary = tunnel.connections.summary();
    let direct_snap = tunnel.connections.snapshot();
    assert_eq!(direct_summary.upload_total, direct_snap.upload_total);
    assert_eq!(direct_summary.download_total, direct_snap.download_total);
    assert_eq!(
        direct_summary.active_connections,
        direct_snap.connections.len()
    );
    assert_eq!(direct_summary.active_connections, 12);

    let api_addr = start_controller(
        "127.0.0.1:0",
        "summary-secret".to_string(),
        None,
        tunnel.clone(),
        None,
        shutdown.clone(),
    )
    .await
    .unwrap();

    async fn http_get(addr: SocketAddr, path: &str, secret: Option<&str>) -> (String, String) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let auth = secret
            .map(|tok| format!("Authorization: Bearer {tok}\r\n"))
            .unwrap_or_default();
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Connection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8(buf).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        (head.to_string(), body.to_string())
    }

    // Unauthorized request must be rejected
    let (unauth_head, _) = http_get(api_addr, "/fletch/connections/summary", None).await;
    assert!(
        unauth_head.starts_with("HTTP/1.1 401"),
        "expected 401 without secret, got: {unauth_head}"
    );

    // Authorized GET /fletch/connections/summary must return 200, Cache-Control: no-store, < 128B body
    let (sum_head, sum_body) = http_get(
        api_addr,
        "/fletch/connections/summary",
        Some("summary-secret"),
    )
    .await;
    assert!(
        sum_head.starts_with("HTTP/1.1 200"),
        "expected 200, got: {sum_head}"
    );
    assert!(
        sum_head
            .to_ascii_lowercase()
            .contains("cache-control: no-store"),
        "missing Cache-Control: no-store header: {sum_head}"
    );
    assert!(
        sum_body.len() < 128,
        "summary payload must stay < 128 bytes, got {} bytes: {sum_body}",
        sum_body.len()
    );

    let (full_head, full_body) = http_get(api_addr, "/connections", Some("summary-secret")).await;
    assert!(full_head.starts_with("HTTP/1.1 200"));

    let sum_json: serde_json::Value = serde_json::from_str(&sum_body).unwrap();
    let full_json: serde_json::Value = serde_json::from_str(&full_body).unwrap();
    assert_eq!(sum_json["uploadTotal"], full_json["uploadTotal"]);
    assert_eq!(sum_json["downloadTotal"], full_json["downloadTotal"]);
    assert_eq!(
        sum_json["activeConnections"].as_u64(),
        Some(full_json["connections"].as_array().unwrap().len() as u64)
    );
    assert_eq!(sum_json["uploadTotal"].as_u64(), Some(123_456));
    assert_eq!(sum_json["downloadTotal"].as_u64(), Some(987_654));
    assert_eq!(sum_json["activeConnections"].as_u64(), Some(12));

    // Unregistering connections updates summary immediately
    for id in ids.iter().take(5) {
        tunnel.connections.unregister(*id);
    }
    let (_, sum_body_after) = http_get(
        api_addr,
        "/fletch/connections/summary",
        Some("summary-secret"),
    )
    .await;
    let sum_after: serde_json::Value = serde_json::from_str(&sum_body_after).unwrap();
    assert_eq!(sum_after["activeConnections"].as_u64(), Some(7));

    // Read-only: POST must be rejected with 405
    let mut s = TcpStream::connect(api_addr).await.unwrap();
    s.write_all(
        b"POST /fletch/connections/summary HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer summary-secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut post_resp = Vec::new();
    s.read_to_end(&mut post_resp).await.unwrap();
    let post_text = String::from_utf8(post_resp).unwrap();
    assert!(
        post_text.starts_with("HTTP/1.1 405"),
        "expected 405 for POST, got: {post_text}"
    );

    shutdown.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn controller_rules_proxies_cache_and_compact_connections_contract() {
    use fletch::proxy::group::DynamicProviderLookup;
    use fletch::proxy::outbound::direct::DirectOutbound;
    use fletch::proxy::OutboundHandler;
    use fletch::rules::RuleSetLookup;
    use parking_lot::RwLock;
    use std::sync::atomic::{AtomicU64, Ordering};

    init_crypto_provider();

    struct MockProxyProvider {
        proxies: RwLock<Vec<Arc<dyn OutboundHandler>>>,
        gen: AtomicU64,
    }
    impl DynamicProviderLookup for MockProxyProvider {
        fn provider_proxies(&self, _name: &str) -> Vec<Arc<dyn OutboundHandler>> {
            self.proxies.read().clone()
        }
        fn all_provider_proxies(&self) -> Vec<Arc<dyn OutboundHandler>> {
            self.proxies.read().clone()
        }
        fn find_proxy(&self, name: &str) -> Option<Arc<dyn OutboundHandler>> {
            self.proxies
                .read()
                .iter()
                .find(|p| p.name() == name)
                .cloned()
        }
        fn generation(&self) -> u64 {
            self.gen.load(Ordering::Acquire)
        }
    }
    struct EmptyRuleSets;
    impl RuleSetLookup for EmptyRuleSets {
        fn matches_rule_set(&self, _name: &str, _meta: &Metadata) -> bool {
            false
        }
        fn needs_ip_resolution(&self, _name: &str) -> bool {
            false
        }
    }

    async fn http_req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let body_bytes = body.unwrap_or("").as_bytes();
        let req = if body.is_some() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_bytes.len()
            )
        } else {
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        };
        s.write_all(req.as_bytes()).await.unwrap();
        if !body_bytes.is_empty() {
            s.write_all(body_bytes).await.unwrap();
        }
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let raw = String::from_utf8_lossy(&resp).into_owned();
        let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let content_type = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-type")
                    .then(|| v.trim().to_string())
            })
            .unwrap_or_default();
        (status, content_type, resp_body.to_string())
    }

    let tmp = tempfile::tempdir().unwrap();
    let yaml_v1 = r#"
mode: rule
log-level: silent
proxies:
  - name: NODE_A
    type: socks5
    server: 127.0.0.1
    port: 10801
  - name: NODE_B
    type: socks5
    server: 127.0.0.1
    port: 10802
proxy-groups:
  - name: SELECT_G
    type: select
    proxies:
      - NODE_A
      - NODE_B
  - name: URL_G
    type: url-test
    url: http://www.gstatic.com/generate_204
    proxies:
      - NODE_A
      - NODE_B
  - name: SMART_G
    type: smart
    proxies:
      - NODE_A
      - NODE_B
rules:
  - DOMAIN,alpha.example.com,SELECT_G
  - DOMAIN-SUFFIX,beta.example.com,URL_G
  - MATCH,DIRECT
"#;
    let cfg = parse_and_validate_yaml(yaml_v1).unwrap();
    let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
    let sd = CancellationToken::new();
    let addr = start_controller(
        "127.0.0.1:0",
        String::new(),
        None,
        tunnel.clone(),
        None,
        sd.clone(),
    )
    .await
    .unwrap();

    // 1. /rules cache reuse + exact JSON schema
    let rb1 = tunnel.rules_json_bytes();
    let rb2 = tunnel.rules_json_bytes();
    assert_eq!(
        rb1.as_ptr(),
        rb2.as_ptr(),
        "/rules cache must reuse the exact same Bytes allocation across polls"
    );
    assert_eq!(rb1, rb2);
    let (st, ct, body_r1) = http_req(addr, "GET", "/rules", None).await;
    assert_eq!(st, 200);
    assert!(ct.contains("application/json"));
    let expected_rules: serde_json::Value = serde_json::json!({ "rules": tunnel.rules_summary() });
    let got_rules: serde_json::Value = serde_json::from_str(&body_r1).unwrap();
    assert_eq!(got_rules, expected_rules);

    // 2. /proxies cache reuse + exact JSON schema
    let pb1 = tunnel.proxies_json_bytes();
    let pb2 = tunnel.proxies_json_bytes();
    assert_eq!(
        pb1.as_ptr(),
        pb2.as_ptr(),
        "/proxies cache must reuse the exact same Bytes allocation when unchanged"
    );
    assert_eq!(pb1, pb2);
    let (st, ct, body_p1) = http_req(addr, "GET", "/proxies", None).await;
    assert_eq!(st, 200);
    assert!(ct.contains("application/json"));
    let got_p1: serde_json::Value = serde_json::from_str(&body_p1).unwrap();
    assert_eq!(got_p1["proxies"]["SELECT_G"]["now"], "NODE_A");

    // 3. PUT /proxies/{name} bumps proxy_state_version and invalidates /proxies immediately
    let v_before_sel = tunnel.proxy_state_version();
    let (st, _, _) = http_req(
        addr,
        "PUT",
        "/proxies/SELECT_G",
        Some(r#"{"name":"NODE_B"}"#),
    )
    .await;
    assert_eq!(st, 204);
    assert!(tunnel.proxy_state_version() > v_before_sel);
    let pb_after_sel = tunnel.proxies_json_bytes();
    assert_ne!(pb_after_sel.as_ptr(), pb1.as_ptr());
    let (st, _, body_p2) = http_req(addr, "GET", "/proxies", None).await;
    assert_eq!(st, 200);
    let got_p2: serde_json::Value = serde_json::from_str(&body_p2).unwrap();
    assert_eq!(got_p2["proxies"]["SELECT_G"]["now"], "NODE_B");

    // 4. Smart pin & unpin invalidate /proxies immediately
    let v_before_pin = tunnel.proxy_state_version();
    let (st, _, _) = http_req(
        addr,
        "PUT",
        "/proxies/SMART_G",
        Some(r#"{"name":"NODE_B"}"#),
    )
    .await;
    assert_eq!(st, 204);
    assert!(tunnel.proxy_state_version() > v_before_pin);
    let (_, _, body_pin) = http_req(addr, "GET", "/proxies", None).await;
    let got_pin: serde_json::Value = serde_json::from_str(&body_pin).unwrap();
    assert_eq!(got_pin["proxies"]["SMART_G"]["now"], "NODE_B");

    let v_before_unpin = tunnel.proxy_state_version();
    let (st, _, _) = http_req(addr, "DELETE", "/proxies/SMART_G/smart/pin", None).await;
    assert_eq!(st, 204);
    assert!(tunnel.proxy_state_version() > v_before_unpin);

    // 4b. SmartEngine failure/health transitions must also invalidate cached /proxies immediately
    {
        use fletch::proxy::group::smart_engine::{Outcome, SmartEngine, SmartNetwork};

        let pb_before_fail = tunnel.proxies_json_bytes();
        let (_, _, body_before_fail) = http_req(addr, "GET", "/proxies", None).await;
        let got_before_fail: serde_json::Value = serde_json::from_str(&body_before_fail).unwrap();
        let active_now = got_before_fail["proxies"]["SMART_G"]["now"]
            .as_str()
            .unwrap()
            .to_string();
        let other_node = if active_now == "NODE_A" {
            "NODE_B"
        } else {
            "NODE_A"
        };
        let eng = tunnel
            .get_proxy("SMART_G")
            .unwrap()
            .export_smart_engine_any()
            .unwrap()
            .downcast::<SmartEngine>()
            .unwrap();
        let v_before_fail = tunnel.proxy_state_version();
        eng.record_for("", SmartNetwork::Tcp, &active_now, Outcome::Failure, 500.0);
        assert!(
            tunnel.proxy_state_version() > v_before_fail,
            "SmartEngine failure must bump proxy_state_version"
        );
        let pb_after_fail = tunnel.proxies_json_bytes();
        assert_ne!(
            pb_after_fail.as_ptr(),
            pb_before_fail.as_ptr(),
            "/proxies cache must invalidate immediately after SmartEngine failure"
        );
        let (_, _, body_after_fail) = http_req(addr, "GET", "/proxies", None).await;
        let got_after_fail: serde_json::Value = serde_json::from_str(&body_after_fail).unwrap();
        assert_eq!(
            got_after_fail["proxies"]["SMART_G"]["now"], other_node,
            "GET /proxies must reflect SmartGroup failover to healthy node immediately"
        );
    }

    // 5. Delay probe (DelayHistory::record) + URLTest auto-switch invalidate /proxies immediately
    let v_before_delay = tunnel.proxy_state_version();
    tunnel
        .get_proxy("NODE_A")
        .unwrap()
        .record_delay("http://www.gstatic.com/generate_204", 250);
    tunnel
        .get_proxy("NODE_B")
        .unwrap()
        .record_delay("http://www.gstatic.com/generate_204", 15);
    assert!(tunnel.proxy_state_version() > v_before_delay);
    let (_, _, body_delay) = http_req(addr, "GET", "/proxies", None).await;
    let got_delay: serde_json::Value = serde_json::from_str(&body_delay).unwrap();
    assert_eq!(got_delay["proxies"]["NODE_B"]["history"][0]["delay"], 15);
    assert_eq!(got_delay["proxies"]["URL_G"]["now"], "NODE_B");

    // 6. Proxy provider refresh invalidates /proxies immediately
    let prov = Arc::new(MockProxyProvider {
        proxies: RwLock::new(vec![]),
        gen: AtomicU64::new(1),
    });
    tunnel.set_providers(prov.clone(), Arc::new(EmptyRuleSets));
    let pb_before_prov = tunnel.proxies_json_bytes();
    let v_before_prov = tunnel.proxy_state_version();
    prov.proxies.write().push(DirectOutbound::new(
        "PROV_NODE_1",
        tunnel.dns.clone(),
        false,
    ));
    prov.gen.fetch_add(1, Ordering::AcqRel);
    tunnel.sync_all_groups();
    assert!(tunnel.proxy_state_version() > v_before_prov);
    let pb_after_prov = tunnel.proxies_json_bytes();
    assert_ne!(pb_after_prov.as_ptr(), pb_before_prov.as_ptr());
    let (_, _, body_prov) = http_req(addr, "GET", "/proxies", None).await;
    let got_prov: serde_json::Value = serde_json::from_str(&body_prov).unwrap();
    assert!(got_prov["proxies"].get("PROV_NODE_1").is_some());

    // 7. PUT /configs replaces RoutingSnapshot and updates both /rules and /proxies
    let yaml_v2 = r#"
mode: rule
log-level: silent
proxies:
  - name: NODE_C
    type: socks5
    server: 127.0.0.1
    port: 10803
rules:
  - DOMAIN,gamma.example.com,NODE_C
  - MATCH,DIRECT
"#;
    let reload_body = serde_json::json!({ "payload": yaml_v2 }).to_string();
    let (st, _, _) = http_req(addr, "PUT", "/configs", Some(&reload_body)).await;
    assert_eq!(st, 204);
    let rb_after_reload = tunnel.rules_json_bytes();
    assert_ne!(rb_after_reload.as_ptr(), rb1.as_ptr());
    let (st, _, body_r2) = http_req(addr, "GET", "/rules", None).await;
    assert_eq!(st, 200);
    let got_r2: serde_json::Value = serde_json::from_str(&body_r2).unwrap();
    assert_eq!(got_r2["rules"].as_array().unwrap().len(), 2);
    assert_eq!(got_r2["rules"][0]["payload"], "gamma.example.com");
    let (st, _, body_p_v2) = http_req(addr, "GET", "/proxies", None).await;
    assert_eq!(st, 200);
    let got_p_v2: serde_json::Value = serde_json::from_str(&body_p_v2).unwrap();
    assert!(got_p_v2["proxies"].get("NODE_C").is_some());
    assert!(got_p_v2["proxies"].get("NODE_A").is_none());

    // 8. /connections default, live atomic updates, summary=1, limit/offset, and 400 validation
    tunnel.connections.traffic.add_upload(1234);
    tunnel.connections.traffic.add_download(5678);
    let mut registered = Vec::new();
    for i in 0..5u16 {
        let mut meta = Metadata::from_target(
            Network::Tcp,
            "Mixed",
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000 + i)),
            TargetAddr::Domain(format!("host-{i}.example.com"), 443),
        );
        meta.dst_ip = Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
        meta.process_name = Some("dart.exe".into());
        meta.process_path = Some("/opt/dart".into());
        let conn = tunnel.connections.register_with_gen(
            &meta,
            "DOMAIN".into(),
            format!("host-{i}.example.com"),
            vec!["DIRECT".into()],
            2,
        );
        conn.stats
            .upload
            .fetch_add(100 + i as u64, Ordering::Relaxed);
        conn.stats
            .download
            .fetch_add(200 + i as u64, Ordering::Relaxed);
        registered.push(conn);
    }

    let (st, ct, body_c_full) = http_req(addr, "GET", "/connections", None).await;
    assert_eq!(st, 200);
    assert!(ct.contains("application/json"));
    let got_c_full: serde_json::Value = serde_json::from_str(&body_c_full).unwrap();
    assert_eq!(got_c_full["uploadTotal"], 1234);
    assert_eq!(got_c_full["downloadTotal"], 5678);
    assert_eq!(got_c_full["activeConnections"], 5);
    let conns_arr = got_c_full["connections"].as_array().unwrap();
    assert_eq!(conns_arr.len(), 5);
    let sample = &conns_arr[0];
    assert!(sample["id"].is_string());
    assert!(sample["start"].is_string());
    assert_eq!(sample["rule"], "DOMAIN");
    assert_eq!(sample["configGeneration"], 2);
    assert_eq!(sample["metadata"]["destinationIP"], "93.184.216.34");
    assert_eq!(sample["metadata"]["destinationPort"], "443");
    assert_eq!(sample["metadata"]["network"], "tcp");
    assert_eq!(sample["metadata"]["type"], "Mixed");
    assert_eq!(sample["metadata"]["sourceIP"], "127.0.0.1");
    assert_eq!(sample["metadata"]["process"], "dart.exe");
    assert_eq!(sample["metadata"]["processPath"], "/opt/dart");

    // Live atomic counter update is visible on next poll
    registered[0].stats.upload.fetch_add(900, Ordering::Relaxed);
    let (_, _, body_c_live) = http_req(addr, "GET", "/connections", None).await;
    let got_c_live: serde_json::Value = serde_json::from_str(&body_c_live).unwrap();
    let target_id = registered[0].id.to_string();
    let updated_entry = got_c_live["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == target_id)
        .unwrap();
    assert_eq!(updated_entry["upload"], 1000);

    // summary=1 returns totals, activeConnections, and empty connections array
    let (st, _, body_c_sum) = http_req(addr, "GET", "/connections?summary=1", None).await;
    assert_eq!(st, 200);
    let got_c_sum: serde_json::Value = serde_json::from_str(&body_c_sum).unwrap();
    assert_eq!(got_c_sum["uploadTotal"], 1234);
    assert_eq!(got_c_sum["downloadTotal"], 5678);
    assert_eq!(got_c_sum["activeConnections"], 5);
    assert_eq!(got_c_sum["connections"].as_array().unwrap().len(), 0);

    // limit & offset bound returned slice while preserving activeConnections total
    let (st, _, body_c_page) = http_req(addr, "GET", "/connections?limit=2&offset=1", None).await;
    assert_eq!(st, 200);
    let got_c_page: serde_json::Value = serde_json::from_str(&body_c_page).unwrap();
    assert_eq!(got_c_page["activeConnections"], 5);
    assert_eq!(got_c_page["connections"].as_array().unwrap().len(), 2);

    let (st, _, body_c_tail) = http_req(addr, "GET", "/connections?limit=10&offset=4", None).await;
    assert_eq!(st, 200);
    let got_c_tail: serde_json::Value = serde_json::from_str(&body_c_tail).unwrap();
    assert_eq!(got_c_tail["activeConnections"], 5);
    assert_eq!(got_c_tail["connections"].as_array().unwrap().len(), 1);

    let (st, _, body_c_zero) = http_req(addr, "GET", "/connections?limit=0", None).await;
    assert_eq!(st, 200);
    let got_c_zero: serde_json::Value = serde_json::from_str(&body_c_zero).unwrap();
    assert_eq!(got_c_zero["activeConnections"], 5);
    assert_eq!(got_c_zero["connections"].as_array().unwrap().len(), 0);

    // Invalid query parameters return HTTP 400
    for bad in [
        "/connections?limit=abc",
        "/connections?offset=-1",
        "/connections?limit=10&offset=nope",
        "/connections?summary=maybe",
    ] {
        let (st, _, _) = http_req(addr, "GET", bad, None).await;
        assert_eq!(st, 400, "expected 400 for {bad}");
    }

    sd.cancel();
}

#[tokio::test]
async fn test_controller_api_strict_validation_and_error_mapping() {
    use fletch::hub::{start_controller, ProviderControllerHook};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn http_req_full(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> (u16, std::collections::HashMap<String, String>, String) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let req = match body {
            Some(b) => format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                b.len()
            ),
            None => format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            ),
        };
        s.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let mut headers = std::collections::HashMap::new();
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        (status, headers, resp_body.to_string())
    }

    fn parse_err_message(body: &str) -> String {
        let v: serde_json::Value = serde_json::from_str(body)
            .unwrap_or_else(|e| panic!("expected JSON body, got {body:?}: {e}"));
        v["message"]
            .as_str()
            .unwrap_or_else(|| panic!("expected string 'message' in {v}"))
            .to_string()
    }

    let tmp = tempfile::tempdir().unwrap();
    let prev_global_log = fletch::log_store::LogHub::global().level();
    fletch::log_store::LogHub::global().set_level(fletch::log_store::LogLevel::Info);
    let cfg = parse_and_validate_yaml(
        "mixed-port: 0\nmode: rule\nlog-level: info\nallow-lan: false\nbind-address: 127.0.0.1\ntun:\n  stack: gvisor\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
    let sd = CancellationToken::new();
    let addr = start_controller(
        "127.0.0.1:0",
        String::new(),
        None,
        tunnel.clone(),
        None,
        sd.clone(),
    )
    .await
    .unwrap();

    // 1. PATCH /configs rejects invalid mode, log-level, bind-address, tun.stack, and unknown keys
    for (payload, expected_substr) in [
        (r#"{"mode":"bogus"}"#, "mode"),
        (r#"{"log-level":"verbose"}"#, "log-level"),
        (
            r#"{"allow-lan":true,"bind-address":"not-an-ip"}"#,
            "bind-address",
        ),
        (r#"{"allow-lan":true,"bind-address":"[]"}"#, "bind-address"),
        (
            r#"{"allow-lan":true,"bind-address":"127.0.0.1:7890"}"#,
            "bind-address",
        ),
        (r#"{"tun":{"stack":"bogus"}}"#, "tun.stack"),
        (r#"{"tun":{"stack":""}}"#, "tun.stack"),
        (r#"{"mode":"global","unknown-top":123}"#, "unknown-top"),
        (
            r#"{"tun":{"stack":"system","unknown-nested":true}}"#,
            "tun.unknown-nested",
        ),
    ] {
        let (st, _, body) = http_req_full(addr, "PATCH", "/configs", Some(payload)).await;
        assert_eq!(
            st, 400,
            "expected 400 for PATCH {payload}, got {st} ({body})"
        );
        let msg = parse_err_message(&body);
        assert!(
            msg.contains(expected_substr),
            "expected error message for {payload} to mention '{expected_substr}', got: {msg}"
        );
    }

    // Active configuration must remain completely untouched after all failed PATCH calls
    let (st, _, cfg_body) = http_req_full(addr, "GET", "/configs", None).await;
    assert_eq!(st, 200);
    let cfg_json: serde_json::Value = serde_json::from_str(&cfg_body).unwrap();
    assert_eq!(cfg_json["mode"], "rule");
    assert_eq!(cfg_json["log-level"], "info");
    assert_eq!(cfg_json["allow-lan"], false);
    assert_eq!(cfg_json["bind-address"], "127.0.0.1");
    assert_eq!(cfg_json["tun"]["stack"], "gvisor");

    // Valid PATCH /configs updates succeed with 204
    let (st, _, _) = http_req_full(
        addr,
        "PATCH",
        "/configs",
        Some(r#"{"mode":"direct","log-level":"warn","bind-address":"[::1]","tun":{"stack":"mixed"}}"#),
    )
    .await;
    assert_eq!(st, 204);
    let (_, _, cfg_body2) = http_req_full(addr, "GET", "/configs", None).await;
    let cfg_json2: serde_json::Value = serde_json::from_str(&cfg_body2).unwrap();
    assert_eq!(cfg_json2["mode"], "direct");
    assert_eq!(cfg_json2["log-level"], "warning");
    assert_eq!(cfg_json2["bind-address"], "[::1]");
    assert_eq!(cfg_json2["tun"]["stack"], "mixed");

    // 2. PUT /configs returns 400 with JSON message on empty body when no config path is tracked
    let (st, _, body) = http_req_full(addr, "PUT", "/configs", None).await;
    assert_eq!(st, 400);
    assert!(!parse_err_message(&body).is_empty());
    let (st, _, body) = http_req_full(addr, "PUT", "/configs", Some("{}")).await;
    assert_eq!(st, 400);
    assert!(!parse_err_message(&body).is_empty());

    // 3. PUT /configs rejects unsupported static proxy protocols with 400, and returns 204 with
    //    X-Fletch-Config-Generation and X-Fletch-Reload-Warnings on non-fatal validation warnings
    let yaml_with_bad_proxy = serde_json::json!({
        "payload": "mixed-port: 0\nmode: rule\nproxies:\n  - name: BrokenProxy\n    type: unsupported-proto\n    server: 127.0.0.1\n    port: 443\nrules:\n  - MATCH,DIRECT\n"
    })
    .to_string();
    let (st, _, bad_body) =
        http_req_full(addr, "PUT", "/configs", Some(&yaml_with_bad_proxy)).await;
    assert_eq!(st, 400);
    assert!(parse_err_message(&bad_body).contains("unsupported-proto"));

    let yaml_with_lenient_warning = serde_json::json!({
        "payload": "mixed-port: 0\nmode: rule\nproxies:\n  - name: WarnProxy\n    type: socks5\n    server: 127.0.0.1\n    port: 1080\n    udp: maybe\nrules:\n  - MATCH,DIRECT\n"
    })
    .to_string();
    let (st, hdrs, _) =
        http_req_full(addr, "PUT", "/configs", Some(&yaml_with_lenient_warning)).await;
    assert_eq!(st, 204);
    let gen1: u64 = hdrs
        .get("x-fletch-config-generation")
        .expect("missing X-Fletch-Config-Generation header")
        .parse()
        .unwrap();
    assert!(gen1 >= 2);
    assert_eq!(
        hdrs.get("x-fletch-reload-warnings").map(String::as_str),
        Some("1")
    );

    let yaml_clean = serde_json::json!({
        "payload": "mixed-port: 0\nmode: rule\nrules:\n  - MATCH,DIRECT\n"
    })
    .to_string();
    let (st, hdrs2, _) = http_req_full(addr, "PUT", "/configs", Some(&yaml_clean)).await;
    assert_eq!(st, 204);
    let gen2: u64 = hdrs2
        .get("x-fletch-config-generation")
        .expect("missing X-Fletch-Config-Generation header")
        .parse()
        .unwrap();
    assert_eq!(gen2, gen1 + 1);
    assert_eq!(
        hdrs2.get("x-fletch-reload-warnings").map(String::as_str),
        Some("0")
    );

    // 4. GET /proxies/{name}/delay maps missing proxy -> 404, invalid URL -> 400, probe failure -> 504
    let (st, _, body) = http_req_full(
        addr,
        "GET",
        "/proxies/NoSuchProxy/delay?url=http://127.0.0.1:1/generate_204&timeout=500",
        None,
    )
    .await;
    assert_eq!(st, 404);
    assert!(parse_err_message(&body).contains("NoSuchProxy"));

    for bad_url in [
        "/proxies/DIRECT/delay?url=not-a-valid-url&timeout=500",
        "/proxies/DIRECT/delay?url=ftp://example.com/file&timeout=500",
        "/proxies/DIRECT/delay?url=http://&timeout=500",
        "/proxies/DIRECT/delay?url=http://:80/&timeout=500",
    ] {
        let (st, _, body) = http_req_full(addr, "GET", bad_url, None).await;
        assert_eq!(st, 400, "expected 400 for {bad_url}, got {st} ({body})");
        assert!(!parse_err_message(&body).is_empty());
    }

    let (st, _, body) = http_req_full(
        addr,
        "GET",
        "/proxies/DIRECT/delay?url=http://127.0.0.1:1/generate_204&timeout=500",
        None,
    )
    .await;
    assert_eq!(st, 504);
    assert!(!parse_err_message(&body).is_empty());

    // 5. PUT /providers/*/{name} returns 404 with non-empty JSON message (without & with provider hook)
    for path in ["/providers/proxies/missing", "/providers/rules/missing"] {
        let (st, _, body) = http_req_full(addr, "PUT", path, None).await;
        assert_eq!(st, 404, "expected 404 for {path}");
        assert!(parse_err_message(&body).contains("missing"));
    }

    struct EmptyHook;
    #[async_trait::async_trait]
    impl ProviderControllerHook for EmptyHook {
        fn proxy_providers_json(&self) -> serde_json::Value {
            serde_json::json!({ "providers": {} })
        }
        fn rule_providers_json(&self) -> serde_json::Value {
            serde_json::json!({ "providers": {} })
        }
        async fn refresh_proxy_provider(&self, _name: &str) -> Option<anyhow::Result<usize>> {
            None
        }
        async fn refresh_rule_provider(&self, _name: &str) -> Option<anyhow::Result<usize>> {
            None
        }
    }
    let sd_hook = CancellationToken::new();
    let addr_hook = start_controller(
        "127.0.0.1:0",
        String::new(),
        None,
        tunnel.clone(),
        Some(Arc::new(EmptyHook)),
        sd_hook.clone(),
    )
    .await
    .unwrap();
    for path in ["/providers/proxies/ghost", "/providers/rules/ghost"] {
        let (st, _, body) = http_req_full(addr_hook, "PUT", path, None).await;
        assert_eq!(st, 404, "expected 404 for {path} with provider hook");
        assert!(parse_err_message(&body).contains("ghost"));
    }
    sd_hook.cancel();

    // 6. DELETE /connections/{id} returns 400 for non-numeric, 404 for unknown numeric, 204 for active
    for bad_id in ["/connections/not-a-number", "/connections/-5"] {
        let (st, _, body) = http_req_full(addr, "DELETE", bad_id, None).await;
        assert_eq!(st, 400, "expected 400 for {bad_id}");
        assert!(!parse_err_message(&body).is_empty());
    }
    let (st, _, body) = http_req_full(addr, "DELETE", "/connections/999999", None).await;
    assert_eq!(st, 404);
    assert!(parse_err_message(&body).contains("999999"));

    let mut meta = Metadata::from_target(
        Network::Tcp,
        "Mixed",
        Some("127.0.0.1:50000".parse().unwrap()),
        TargetAddr::Domain("example.com".into(), 443),
    );
    meta.dst_ip = Some("93.184.216.34".parse().unwrap());
    let active =
        tunnel
            .connections
            .register(&meta, "MATCH".into(), String::new(), vec!["DIRECT".into()]);
    let active_path = format!("/connections/{}", active.id);
    let (st, _, _) = http_req_full(addr, "DELETE", &active_path, None).await;
    assert_eq!(st, 204);
    assert!(active.stats.cancel.is_cancelled());
    let (st, _, body) = http_req_full(addr, "DELETE", &active_path, None).await;
    assert_eq!(st, 404);
    assert!(!parse_err_message(&body).is_empty());

    fletch::log_store::LogHub::global().set_level(prev_global_log);
    sd.cancel();
}

#[test]
fn test_connection_manager_snapshot_json_cache_and_equivalence() {
    use fletch::tunnel::ConnectionManager;
    use std::sync::atomic::Ordering;

    let mgr = ConnectionManager::new();

    // 1. Empty snapshot matches snapshot() byte-for-byte and reuses cached Bytes pointer
    let empty_a = mgr.snapshot_json_bytes(false, 0, None);
    let empty_b = mgr.snapshot_json_bytes(false, 0, None);
    assert_eq!(empty_a.as_ptr(), empty_b.as_ptr());
    assert_eq!(
        empty_a.as_ref(),
        serde_json::to_vec(&mgr.snapshot()).unwrap().as_slice()
    );

    // 2. Single connection with special characters: exact byte-for-byte equivalence with snapshot()
    let mut meta1 = Metadata::from_target(
        Network::Tcp,
        "Mixed",
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41001)),
        TargetAddr::Domain("a.example.com".into(), 443),
    );
    meta1.dst_ip = Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
    meta1.process_name = Some("proc \"quoted\" \\ test".into());
    meta1.process_path = Some("C:\\Program Files\\Fletch\\app.exe".into());
    let c1 = mgr.register_with_gen(
        &meta1,
        "DOMAIN-SUFFIX".into(),
        "example.com".into(),
        vec!["PROXY".into(), "NODE \"1\"".into()],
        7,
    );
    c1.stats.upload.fetch_add(123, Ordering::Relaxed);
    c1.stats.download.fetch_add(456, Ordering::Relaxed);

    let b1 = mgr.snapshot_json_bytes(false, 0, None);
    let b2 = mgr.snapshot_json_bytes(false, 0, None);
    assert_ne!(b1.as_ptr(), empty_a.as_ptr());
    assert_eq!(
        b1.as_ptr(),
        b2.as_ptr(),
        "repeated full polls must reuse cached Bytes pointer"
    );
    assert_eq!(
        b1.as_ref(),
        serde_json::to_vec(&mgr.snapshot()).unwrap().as_slice(),
        "pre-serialized connection JSON must match snapshot() byte-for-byte"
    );

    // 3. Direct atomic counter updates invalidate cache immediately
    c1.stats.upload.fetch_add(1000, Ordering::Relaxed);
    let b3 = mgr.snapshot_json_bytes(false, 0, None);
    assert_ne!(b3.as_ptr(), b1.as_ptr());
    assert_eq!(
        b3.as_ref(),
        serde_json::to_vec(&mgr.snapshot()).unwrap().as_slice()
    );
    assert_eq!(
        b3.as_ptr(),
        mgr.snapshot_json_bytes(false, 0, None).as_ptr()
    );

    c1.stats.download.fetch_add(2000, Ordering::Relaxed);
    let b4 = mgr.snapshot_json_bytes(false, 0, None);
    assert_ne!(b4.as_ptr(), b3.as_ptr());
    assert_eq!(
        b4.as_ref(),
        serde_json::to_vec(&mgr.snapshot()).unwrap().as_slice()
    );

    // 4. Global traffic totals invalidate cache immediately
    mgr.traffic.add_upload(50);
    let b5 = mgr.snapshot_json_bytes(false, 0, None);
    assert_ne!(b5.as_ptr(), b4.as_ptr());
    assert_eq!(
        b5.as_ref(),
        serde_json::to_vec(&mgr.snapshot()).unwrap().as_slice()
    );
    mgr.traffic.add_download(75);
    let b6 = mgr.snapshot_json_bytes(false, 0, None);
    assert_ne!(b6.as_ptr(), b5.as_ptr());
    assert_eq!(
        b6.as_ref(),
        serde_json::to_vec(&mgr.snapshot()).unwrap().as_slice()
    );

    // 5. Connection churn (register, unregister, close_one, close_all) invalidates cache
    let meta2 = Metadata::from_target(
        Network::Udp,
        "TUN",
        None,
        TargetAddr::Domain("b.example.com".into(), 53),
    );
    let c2 = mgr.register_with_gen(
        &meta2,
        "MATCH".into(),
        String::new(),
        vec!["DIRECT".into()],
        8,
    );
    let c3 = mgr.register_with_gen(
        &meta2,
        "MATCH".into(),
        String::new(),
        vec!["DIRECT".into()],
        9,
    );
    let b7 = mgr.snapshot_json_bytes(false, 0, None);
    assert_ne!(b7.as_ptr(), b6.as_ptr());
    let v7: serde_json::Value = serde_json::from_slice(&b7).unwrap();
    let v7_expected: serde_json::Value = serde_json::to_value(mgr.snapshot()).unwrap();
    assert_eq!(v7["uploadTotal"], v7_expected["uploadTotal"]);
    assert_eq!(v7["downloadTotal"], v7_expected["downloadTotal"]);
    assert_eq!(v7["activeConnections"], 3);
    assert_eq!(v7["connections"].as_array().unwrap().len(), 3);
    assert_eq!(
        b7.as_ptr(),
        mgr.snapshot_json_bytes(false, 0, None).as_ptr()
    );

    // Paginated and summary polls do not corrupt full cache
    let page = mgr.snapshot_json_bytes(false, 1, Some(1));
    let v_page: serde_json::Value = serde_json::from_slice(&page).unwrap();
    assert_eq!(v_page["activeConnections"], 3);
    assert_eq!(v_page["connections"].as_array().unwrap().len(), 1);
    let sum = mgr.snapshot_json_bytes(true, 0, None);
    let v_sum: serde_json::Value = serde_json::from_slice(&sum).unwrap();
    assert_eq!(v_sum["activeConnections"], 3);
    assert_eq!(v_sum["connections"].as_array().unwrap().len(), 0);
    assert_eq!(
        b7.as_ptr(),
        mgr.snapshot_json_bytes(false, 0, None).as_ptr()
    );

    // unregister invalidates
    mgr.unregister(c3.id);
    let b8 = mgr.snapshot_json_bytes(false, 0, None);
    assert_ne!(b8.as_ptr(), b7.as_ptr());
    let v8: serde_json::Value = serde_json::from_slice(&b8).unwrap();
    assert_eq!(v8["activeConnections"], 2);

    // close_one invalidates
    assert!(mgr.close_one(&c2.id.to_string()));
    let b9 = mgr.snapshot_json_bytes(false, 0, None);
    assert_ne!(b9.as_ptr(), b8.as_ptr());
    assert_eq!(
        b9.as_ref(),
        serde_json::to_vec(&mgr.snapshot()).unwrap().as_slice()
    );

    // close_all invalidates
    mgr.close_all();
    let b10 = mgr.snapshot_json_bytes(false, 0, None);
    assert_ne!(b10.as_ptr(), b9.as_ptr());
    assert_eq!(
        b10.as_ref(),
        serde_json::to_vec(&mgr.snapshot()).unwrap().as_slice()
    );
    assert_eq!(
        b10.as_ptr(),
        mgr.snapshot_json_bytes(false, 0, None).as_ptr()
    );
}

#[test]
fn test_connection_manager_snapshot_json_cold_and_traffic_miss_paths() {
    use fletch::tunnel::ConnectionManager;
    use std::sync::atomic::Ordering;

    // 1. Cold-cache miss with pre-registered active connections (never polled while empty)
    let mgr = ConnectionManager::new();
    let mut registered = Vec::new();
    for i in 0..4u16 {
        let mut meta = Metadata::from_target(
            Network::Tcp,
            "Mixed",
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42000 + i)),
            TargetAddr::Domain(format!("cold-{i}.example.com"), 443),
        );
        meta.dst_ip = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, (i + 1) as u8)));
        let c = mgr.register_with_gen(
            &meta,
            "DOMAIN-SUFFIX".into(),
            "example.com".into(),
            vec!["PROXY".into()],
            i as u64 + 1,
        );
        c.stats
            .upload
            .fetch_add((i as u64 + 1) * 100, Ordering::Relaxed);
        c.stats
            .download
            .fetch_add((i as u64 + 1) * 250, Ordering::Relaxed);
        registered.push(c);
    }
    mgr.traffic.add_upload(1000);
    mgr.traffic.add_download(2500);

    let cold = mgr.snapshot_json_bytes(false, 0, None);
    let cold_v: serde_json::Value = serde_json::from_slice(&cold).unwrap();
    let expected_v: serde_json::Value = serde_json::to_value(mgr.snapshot()).unwrap();
    assert_eq!(cold_v["uploadTotal"], 1000);
    assert_eq!(cold_v["downloadTotal"], 2500);
    assert_eq!(cold_v["activeConnections"], 4);
    assert_eq!(cold_v["connections"].as_array().unwrap().len(), 4);
    assert_eq!(cold_v["uploadTotal"], expected_v["uploadTotal"]);
    assert_eq!(cold_v["downloadTotal"], expected_v["downloadTotal"]);
    assert_eq!(cold_v["activeConnections"], expected_v["activeConnections"]);
    assert_eq!(
        cold.as_ptr(),
        mgr.snapshot_json_bytes(false, 0, None).as_ptr(),
        "second poll after cold-cache miss must hit cache"
    );

    // 2. Active-traffic miss: both per-connection stats and global TrafficCounters advance
    registered[0].stats.upload.fetch_add(512, Ordering::Relaxed);
    mgr.traffic.add_upload(512);
    let active_up = mgr.snapshot_json_bytes(false, 0, None);
    assert_ne!(active_up.as_ptr(), cold.as_ptr());
    let active_up_v: serde_json::Value = serde_json::from_slice(&active_up).unwrap();
    assert_eq!(active_up_v["uploadTotal"], 1512);
    assert_eq!(active_up_v["downloadTotal"], 2500);
    assert_eq!(active_up_v["activeConnections"], 4);
    assert_eq!(
        active_up.as_ptr(),
        mgr.snapshot_json_bytes(false, 0, None).as_ptr(),
        "idle poll after active-traffic upload miss must hit cache"
    );

    registered[1]
        .stats
        .download
        .fetch_add(1024, Ordering::Relaxed);
    mgr.traffic.add_download(1024);
    let active_down = mgr.snapshot_json_bytes(false, 0, None);
    assert_ne!(active_down.as_ptr(), active_up.as_ptr());
    let active_down_v: serde_json::Value = serde_json::from_slice(&active_down).unwrap();
    assert_eq!(active_down_v["uploadTotal"], 1512);
    assert_eq!(active_down_v["downloadTotal"], 3524);
    assert_eq!(active_down_v["activeConnections"], 4);
    assert_eq!(
        active_down.as_ptr(),
        mgr.snapshot_json_bytes(false, 0, None).as_ptr(),
        "idle poll after active-traffic download miss must hit cache"
    );

    // 3. Large u64 totals near u64::MAX fit cleanly within the 144-byte reserved header prefix
    let mgr_large = ConnectionManager::new();
    let meta_large = Metadata::from_target(
        Network::Tcp,
        "Mixed",
        None,
        TargetAddr::Domain("large.example.com".into(), 443),
    );
    let _c_large = mgr_large.register(&meta_large, "MATCH".into(), String::new(), vec![]);
    let large_up = u64::MAX - 10;
    let large_down = u64::MAX - 20;
    mgr_large.traffic.add_upload(large_up);
    mgr_large.traffic.add_download(large_down);

    let large_bytes = mgr_large.snapshot_json_bytes(false, 0, None);
    assert_eq!(
        large_bytes.as_ref(),
        serde_json::to_vec(&mgr_large.snapshot())
            .unwrap()
            .as_slice(),
        "max-width decimal header totals must match snapshot() byte-for-byte"
    );
    assert_eq!(
        large_bytes.as_ptr(),
        mgr_large.snapshot_json_bytes(false, 0, None).as_ptr()
    );
}

#[tokio::test]
async fn test_dns_records_json_bytes_cache_equivalence_and_http_route() {
    use fletch::hub::start_controller;
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use std::str::FromStr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Start a tiny local UDP DNS responder so we can populate DnsResolver::cache and test flush_cache().
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = udp.local_addr().unwrap();
    let udp_stop = CancellationToken::new();
    let udp_stop_bg = udp_stop.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            tokio::select! {
                _ = udp_stop_bg.cancelled() => break,
                res = udp.recv_from(&mut buf) => {
                    let Ok((n, peer)) = res else { break; };
                    if let Ok(req) = Message::from_vec(&buf[..n]) {
                        let mut resp = Message::new();
                        resp.set_id(req.id());
                        resp.set_message_type(MessageType::Response);
                        resp.set_op_code(OpCode::Query);
                        resp.set_recursion_desired(true);
                        resp.set_recursion_available(true);
                        resp.set_response_code(ResponseCode::NoError);
                        if let Some(q) = req.queries().first() {
                            resp.add_query(q.clone());
                            if q.query_type() == RecordType::A {
                                resp.add_answer(Record::from_rdata(
                                    q.name().clone(),
                                    300,
                                    RData::A(Ipv4Addr::new(93, 184, 216, 34).into()),
                                ));
                            }
                        }
                        if let Ok(wire) = resp.to_vec() {
                            let _ = udp.send_to(&wire, peer).await;
                        }
                    }
                }
            }
        }
    });

    let yaml = format!(
        "mode: rule\nlog-level: silent\nhosts:\n  pinned.hosts.test: 10.20.30.40\ndns:\n  enable: true\n  ipv6: false\n  enhanced-mode: fake-ip\n  fake-ip-filter:\n    - cached.example.com\n  nameserver:\n    - {dns_addr}\nrules:\n  - MATCH,DIRECT\n"
    );
    let tmp = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml(&yaml).unwrap();
    let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();

    let make_wire = |dom: &str, rt: RecordType| -> Vec<u8> {
        let mut qmsg = Message::new();
        qmsg.set_id(0x1337);
        qmsg.set_message_type(MessageType::Query);
        qmsg.set_op_code(OpCode::Query);
        qmsg.set_recursion_desired(true);
        qmsg.add_query(Query::query(
            Name::from_str(&format!("{dom}.")).unwrap(),
            rt,
        ));
        qmsg.to_vec().unwrap()
    };

    // 1. Initial empty cache hit & exact equivalence
    let b0 = tunnel.dns.records_json_bytes();
    assert_eq!(b0.as_ptr(), tunnel.dns.records_json_bytes().as_ptr());
    assert_eq!(
        b0.as_ref(),
        serde_json::to_vec(&tunnel.dns.records_snapshot())
            .unwrap()
            .as_slice()
    );

    // 2. Insert hosts, fake-ip short domain, and >64-byte dom_heap domain
    let mut out = [0u8; 512];
    assert!(tunnel
        .dns
        .try_handle_dns_wire_fast(&make_wire("pinned.hosts.test", RecordType::A), &mut out)
        .is_some());
    assert!(tunnel
        .dns
        .try_handle_dns_wire_fast(&make_wire("short.example.com", RecordType::A), &mut out)
        .is_some());
    let long_dom =
        "label01.label02.label03.label04.label05.label06.label07.label08.long-domain.example.com";
    assert!(long_dom.len() > 64);
    assert!(tunnel
        .dns
        .try_handle_dns_wire_fast(&make_wire(long_dom, RecordType::A), &mut out)
        .is_some());

    let b1 = tunnel.dns.records_json_bytes();
    assert_ne!(b1.as_ptr(), b0.as_ptr());
    assert_eq!(
        b1.as_ptr(),
        tunnel.dns.records_json_bytes().as_ptr(),
        "repeated DNS records polls must reuse cached Bytes pointer"
    );
    assert_eq!(
        b1.as_ref(),
        serde_json::to_vec(&tunnel.dns.records_snapshot())
            .unwrap()
            .as_slice(),
        "records_json_bytes must match records_snapshot() byte-for-byte"
    );

    // 3. Populate DNS cache via upstream resolution and verify flush_cache() invalidates cached Bytes
    let resolved = tunnel.dns.resolve("cached.example.com").await.unwrap();
    assert_eq!(resolved, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    let b2 = tunnel.dns.records_json_bytes();
    assert_ne!(b2.as_ptr(), b1.as_ptr());
    let v2: serde_json::Value = serde_json::from_slice(&b2).unwrap();
    assert!(v2["cacheCount"].as_u64().unwrap() >= 1);
    assert_eq!(
        b2.as_ref(),
        serde_json::to_vec(&tunnel.dns.records_snapshot())
            .unwrap()
            .as_slice()
    );

    tunnel.dns.flush_cache();
    let b3 = tunnel.dns.records_json_bytes();
    assert_ne!(
        b3.as_ptr(),
        b2.as_ptr(),
        "flush_cache() must invalidate cached DNS records JSON"
    );
    let v3: serde_json::Value = serde_json::from_slice(&b3).unwrap();
    assert_eq!(v3["cacheCount"], 0);
    assert_eq!(
        b3.as_ref(),
        serde_json::to_vec(&tunnel.dns.records_snapshot())
            .unwrap()
            .as_slice()
    );
    assert_eq!(
        b3.as_ptr(),
        tunnel.dns.records_json_bytes().as_ptr(),
        "post-flush snapshot must be cached and reused"
    );

    // 4. Verify HTTP GET /fletch/dns/records returns 200, application/json, Cache-Control: no-store, exact body
    let sd = CancellationToken::new();
    let addr = start_controller(
        "127.0.0.1:0",
        String::new(),
        None,
        tunnel.clone(),
        None,
        sd.clone(),
    )
    .await
    .unwrap();
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(
            b"GET /fletch/dns/records HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp);
    let (hdrs, body) = resp_str.split_once("\r\n\r\n").unwrap();
    assert!(hdrs.starts_with("HTTP/1.1 200"));
    assert!(
        hdrs.to_ascii_lowercase()
            .contains("content-type: application/json"),
        "missing content-type header: {hdrs}"
    );
    assert!(
        hdrs.to_ascii_lowercase()
            .contains("cache-control: no-store"),
        "missing cache-control: no-store header: {hdrs}"
    );
    assert_eq!(body.as_bytes(), b3.as_ref());

    // 5. clear_records() invalidates cached Bytes while preserving cumulative counters
    tunnel.dns.clear_records();
    let b4 = tunnel.dns.records_json_bytes();
    assert_ne!(
        b4.as_ptr(),
        b3.as_ptr(),
        "clear_records() must invalidate cached DNS records JSON"
    );
    let v4: serde_json::Value = serde_json::from_slice(&b4).unwrap();
    assert_eq!(v4["records"].as_array().unwrap().len(), 0);
    assert_eq!(v4["totalQueries"], v3["totalQueries"]);
    assert_eq!(
        b4.as_ref(),
        serde_json::to_vec(&tunnel.dns.records_snapshot())
            .unwrap()
            .as_slice()
    );
    assert_eq!(b4.as_ptr(), tunnel.dns.records_json_bytes().as_ptr());

    sd.cancel();
    udp_stop.cancel();
}

// ==================== VLESS REALITY + uTLS + XTLS-Vision + XUDP Tests ====================

struct CountingDuplex {
    inner: tokio::io::DuplexStream,
    flushes: Arc<std::sync::atomic::AtomicUsize>,
}

impl tokio::io::AsyncRead for CountingDuplex {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for CountingDuplex {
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
        self.flushes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn ws_stream_coalesces_small_writes_and_defers_flush() {
    use fletch::transport::ws::connect_ws;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (c_io, s_io) = tokio::io::duplex(64 * 1024);
    let flushes = Arc::new(AtomicUsize::new(0));
    let counting = CountingDuplex {
        inner: c_io,
        flushes: flushes.clone(),
    };

    let srv_task = tokio::spawn(async move {
        let mut ws = tokio_tungstenite::accept_async(s_io).await.unwrap();
        let first = ws.next().await.unwrap().unwrap();
        assert_eq!(first.into_data().as_ref(), b"alpha-beta-gamma-delta");

        let second = ws.next().await.unwrap().unwrap();
        assert_eq!(second.into_data().as_ref(), b"tail-1-tail-2");

        // Half-close must still allow server reply after client shutdown
        ws.send(tokio_tungstenite::tungstenite::Message::Binary(
            bytes::Bytes::from_static(b"ok-after-shutdown"),
        ))
        .await
        .unwrap();
        let _ = ws.close(None).await;
    });

    let mut ws_cli = connect_ws(
        counting,
        "ws.local",
        "/ws",
        &[],
        false,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    flushes.store(0, Ordering::Relaxed);

    ws_cli.write_all(b"alpha-").await.unwrap();
    ws_cli.write_all(b"beta-").await.unwrap();
    ws_cli.write_all(b"gamma-").await.unwrap();
    ws_cli.write_all(b"delta").await.unwrap();
    assert_eq!(
        flushes.load(Ordering::Relaxed),
        0,
        "small writes must not flush underlying stream before poll_flush"
    );

    ws_cli.flush().await.unwrap();
    assert_eq!(
        flushes.load(Ordering::Relaxed),
        1,
        "explicit flush should trigger a single underlying flush"
    );

    // Buffered writes followed directly by shutdown must drain into one frame before half-close
    ws_cli.write_all(b"tail-1-").await.unwrap();
    ws_cli.write_all(b"tail-2").await.unwrap();
    assert_eq!(
        flushes.load(Ordering::Relaxed),
        1,
        "writes before shutdown must stay buffered until poll_shutdown"
    );
    ws_cli.shutdown().await.unwrap();
    assert_eq!(
        flushes.load(Ordering::Relaxed),
        2,
        "shutdown should flush buffered bytes once before half-closing"
    );

    let mut ack = [0u8; 17];
    ws_cli.read_exact(&mut ack).await.unwrap();
    assert_eq!(&ack, b"ok-after-shutdown");
    srv_task.await.unwrap();
}

#[tokio::test]
async fn ws_stream_burst_64_chunks_coalesces_and_defers_flush() {
    use fletch::transport::ws::connect_ws;
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn run_burst(chunk_size: usize, chunks: usize) -> (usize, usize, usize, Duration) {
        let (c_io, s_io) = tokio::io::duplex(256 * 1024);
        let flushes = Arc::new(AtomicUsize::new(0));
        let counting = CountingDuplex {
            inner: c_io,
            flushes: flushes.clone(),
        };

        let expected: Vec<u8> = (0..(chunk_size * chunks))
            .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
            .collect();
        let expected_len = expected.len();

        let srv_task = tokio::spawn(async move {
            let mut ws = tokio_tungstenite::accept_async(s_io).await.unwrap();
            let mut received = Vec::with_capacity(expected_len);
            let mut frame_count = 0usize;
            while received.len() < expected_len {
                let msg = ws.next().await.unwrap().unwrap();
                frame_count += 1;
                received.extend_from_slice(&msg.into_data());
            }
            (received, frame_count)
        });

        let mut ws_cli = connect_ws(
            counting,
            "ws.local",
            "/ws",
            &[],
            false,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        flushes.store(0, Ordering::Relaxed);

        let start = std::time::Instant::now();
        for chunk in expected.chunks(chunk_size) {
            ws_cli.write_all(chunk).await.unwrap();
        }
        let flushes_before_flush = flushes.load(Ordering::Relaxed);
        ws_cli.flush().await.unwrap();
        let flushes_after_flush = flushes.load(Ordering::Relaxed);
        let (received, frame_count) = srv_task.await.unwrap();
        let elapsed = start.elapsed();

        assert_eq!(
            received, expected,
            "received payload must match written burst"
        );
        (
            frame_count,
            flushes_before_flush,
            flushes_after_flush,
            elapsed,
        )
    }

    // 64 x 64-byte burst (4 KiB total): coalesces into 1 frame, 0 flushes before explicit flush
    let (frames_64b, flushes_pre_64b, flushes_64b, dt_64b) = run_burst(64, 64).await;
    eprintln!(
        "ws_burst 64x64B: frames={frames_64b} flushes_pre={flushes_pre_64b} flushes={flushes_64b} elapsed={dt_64b:?}"
    );
    assert_eq!(
        flushes_pre_64b, 0,
        "64x64B burst must not flush before explicit flush"
    );
    assert!(
        frames_64b < 64,
        "64x64B burst must coalesce into fewer than 64 frames (got {frames_64b})"
    );
    assert!(
        flushes_64b < 64,
        "64x64B burst must trigger fewer than 64 flushes (got {flushes_64b})"
    );
    assert_eq!(frames_64b, 1);
    assert_eq!(flushes_64b, 1);

    // 64 x 1 KiB burst (64 KiB total): coalesces into 1 frame, 0 flushes before explicit flush
    let (frames_1k, flushes_pre_1k, flushes_1k, dt_1k) = run_burst(1024, 64).await;
    eprintln!(
        "ws_burst 64x1KiB: frames={frames_1k} flushes_pre={flushes_pre_1k} flushes={flushes_1k} elapsed={dt_1k:?}"
    );
    assert_eq!(
        flushes_pre_1k, 0,
        "64x1KiB burst must not flush before explicit flush"
    );
    assert!(
        frames_1k < 64,
        "64x1KiB burst must coalesce into fewer than 64 frames (got {frames_1k})"
    );
    assert!(
        flushes_1k < 64,
        "64x1KiB burst must trigger fewer than 64 flushes (got {flushes_1k})"
    );
    assert_eq!(frames_1k, 1);
    assert_eq!(flushes_1k, 1);

    // Large write exceeding 64 KiB threshold + backpressure on small duplex must preserve order & bytes
    {
        let (c_io, s_io) = tokio::io::duplex(4096);
        let part1 = vec![0x11u8; 10 * 1024];
        let part2 = vec![0x22u8; 70 * 1024];
        let part3 = vec![0x33u8; 5 * 1024];
        let mut expected = Vec::with_capacity(part1.len() + part2.len() + part3.len());
        expected.extend_from_slice(&part1);
        expected.extend_from_slice(&part2);
        expected.extend_from_slice(&part3);
        let expected_len = expected.len();

        let srv_task = tokio::spawn(async move {
            let mut ws = tokio_tungstenite::accept_async(s_io).await.unwrap();
            let mut out = Vec::with_capacity(expected_len);
            let mut frame_lens = Vec::new();
            while out.len() < expected_len {
                let msg = ws.next().await.unwrap().unwrap();
                let data = msg.into_data();
                frame_lens.push(data.len());
                out.extend_from_slice(&data);
            }
            (out, frame_lens)
        });

        let mut ws_cli = connect_ws(c_io, "ws.local", "/ws", &[], false, Duration::from_secs(3))
            .await
            .unwrap();
        ws_cli.write_all(&part1).await.unwrap();
        ws_cli.write_all(&part2).await.unwrap();
        ws_cli.write_all(&part3).await.unwrap();
        ws_cli.flush().await.unwrap();
        ws_cli.shutdown().await.unwrap();

        let (out, frame_lens) = srv_task.await.unwrap();
        assert_eq!(out, expected, "large-write + backpressure payload mismatch");
        assert_eq!(
            frame_lens,
            vec![10 * 1024, 70 * 1024, 5 * 1024],
            "buffered bytes must flush in order before oversized direct write"
        );
    }
}

async fn send_keepalive_http(stream: &mut TcpStream, req: &str) -> (u16, Vec<u8>) {
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF reading HTTP response");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let hdrs = std::str::from_utf8(&buf[..hdr_end]).unwrap();
            let status: u16 = hdrs
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse().ok())
                .unwrap();
            let content_len: usize = hdrs
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            let total = hdr_end + 4 + content_len;
            while buf.len() < total {
                let m = stream.read(&mut tmp).await.unwrap();
                assert!(m > 0, "unexpected EOF reading HTTP response body");
                buf.extend_from_slice(&tmp[..m]);
            }
            return (status, buf[hdr_end + 4..total].to_vec());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_configs_concurrent_patch_no_deadlock() {
    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();
    let yaml = r#"
mixed-port: 0
allow-lan: false
mode: rule
log-level: silent
rules:
  - MATCH,DIRECT
"#;
    let cfg = parse_and_validate_yaml(yaml).unwrap();
    // No rebinder attached so effective_tun_enabled() acquires self.config.read().
    let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
    let shutdown = CancellationToken::new();
    let api_addr = start_controller(
        "127.0.0.1:0",
        "stress-secret".to_string(),
        None,
        tunnel,
        None,
        shutdown.clone(),
    )
    .await
    .unwrap();

    let work = async {
        let mut handles = Vec::new();
        for _ in 0..4 {
            handles.push(tokio::spawn(async move {
                let mut stream = TcpStream::connect(api_addr).await.unwrap();
                stream.set_nodelay(true).unwrap();
                let req = format!(
                    "GET /configs HTTP/1.1\r\nHost: {api_addr}\r\nAuthorization: Bearer stress-secret\r\nConnection: keep-alive\r\n\r\n"
                );
                for _ in 0..60 {
                    let (status, body) = send_keepalive_http(&mut stream, &req).await;
                    assert_eq!(status, 200);
                    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert!(v.get("tun").and_then(|t| t.get("enable")).is_some());
                }
            }));
        }
        for w in 0..2 {
            handles.push(tokio::spawn(async move {
                let mut stream = TcpStream::connect(api_addr).await.unwrap();
                stream.set_nodelay(true).unwrap();
                let payloads = [
                    r#"{"mode":"rule","allow-lan":false,"tun":{"strict-route":true,"mtu":1500}}"#,
                    r#"{"mode":"global","allow-lan":true,"tun":{"strict-route":false,"mtu":1420}}"#,
                ];
                for i in 0..40 {
                    let body = payloads[(i + w) % payloads.len()];
                    let req = format!(
                        "PATCH /configs HTTP/1.1\r\nHost: {api_addr}\r\nAuthorization: Bearer stress-secret\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                        body.len()
                    );
                    let (status, _) = send_keepalive_http(&mut stream, &req).await;
                    assert_eq!(status, 204);
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
    };

    tokio::time::timeout(Duration::from_secs(15), work)
        .await
        .expect("concurrent GET/PATCH /configs timed out (possible RwLock deadlock)");

    shutdown.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_configs_flat_latency_across_profile_sizes() {
    init_crypto_provider();

    fn build_profile(num_proxies: usize, num_rules: usize) -> String {
        let mut s = String::with_capacity(num_proxies * 90 + num_rules * 40 + 512);
        s.push_str("mixed-port: 0\nallow-lan: false\nmode: rule\nlog-level: silent\nproxies:\n");
        for i in 0..num_proxies {
            s.push_str(&format!(
                "  - name: node-{i}\n    type: socks5\n    server: 127.0.0.1\n    port: {}\n",
                20000 + (i % 40000)
            ));
        }
        s.push_str(
            "proxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n      - DIRECT\n",
        );
        for i in 0..num_proxies.min(50) {
            s.push_str(&format!("      - node-{i}\n"));
        }
        s.push_str("rules:\n");
        for i in 0..num_rules {
            s.push_str(&format!("  - DOMAIN,host-{i}.example.com,DIRECT\n"));
        }
        s.push_str("  - MATCH,DIRECT\n");
        s
    }

    async fn measure_avg(num_proxies: usize, num_rules: usize, iters: usize) -> Duration {
        let tmp = tempfile::tempdir().unwrap();
        let yaml = build_profile(num_proxies, num_rules);
        let cfg = parse_and_validate_yaml(&yaml).unwrap();
        let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
        let shutdown = CancellationToken::new();
        let api_addr = start_controller(
            "127.0.0.1:0",
            "perf-secret".to_string(),
            None,
            tunnel,
            None,
            shutdown.clone(),
        )
        .await
        .unwrap();

        let mut stream = TcpStream::connect(api_addr).await.unwrap();
        stream.set_nodelay(true).unwrap();
        let req = format!(
            "GET /configs HTTP/1.1\r\nHost: {api_addr}\r\nAuthorization: Bearer perf-secret\r\nConnection: keep-alive\r\n\r\n"
        );
        for _ in 0..10 {
            let (status, _) = send_keepalive_http(&mut stream, &req).await;
            assert_eq!(status, 200);
        }
        let t0 = Instant::now();
        for _ in 0..iters {
            let (status, _) = send_keepalive_http(&mut stream, &req).await;
            assert_eq!(status, 200);
        }
        let elapsed = t0.elapsed();
        shutdown.cancel();
        elapsed / iters as u32
    }

    let minimal_avg = measure_avg(1, 1, 100).await;
    let large_avg = measure_avg(1000, 10000, 100).await;
    eprintln!("get_configs latency: minimal={minimal_avg:?}/req large={large_avg:?}/req");

    // Latency must stay O(1) across profile sizes rather than scaling linearly with RawConfig size.
    let budget = minimal_avg.saturating_mul(3) + Duration::from_millis(1);
    assert!(
        large_avg <= budget,
        "GET /configs latency regressed on large profile: minimal={minimal_avg:?}, large={large_avg:?}, budget={budget:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn cache_fakeip_flush_clears_pools_and_cache_file() {
    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();
    let yaml = r#"
mixed-port: 0
allow-lan: false
mode: rule
log-level: silent
profile:
  store-fake-ip: true
dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-range6: "fc00::/18"
rules:
  - MATCH,DIRECT
"#;
    let cfg = parse_and_validate_yaml(yaml).unwrap();
    let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
    let shutdown = CancellationToken::new();
    let api_addr = start_controller(
        "127.0.0.1:0",
        "flush-secret".to_string(),
        None,
        tunnel.clone(),
        None,
        shutdown.clone(),
    )
    .await
    .unwrap();

    let v4 = tunnel.dns.fakeip.allocate_v4("flush-v4.example.test");
    let v6 = tunnel
        .dns
        .fakeip
        .allocate_v6("flush-v6.example.test")
        .expect("IPv6 fake-ip must be allocated");
    assert_eq!(
        tunnel.dns.fakeip.lookup(IpAddr::V4(v4)).as_deref(),
        Some("flush-v4.example.test")
    );
    assert_eq!(
        tunnel.dns.fakeip.lookup(IpAddr::V6(v6)).as_deref(),
        Some("flush-v6.example.test")
    );

    tunnel.dns.fakeip.persist();
    let cache_path = tmp.path().join("fake-ip-cache.json");
    assert!(
        cache_path.exists(),
        "fake-ip-cache.json must exist before flush"
    );

    let mut stream = TcpStream::connect(api_addr).await.unwrap();
    stream.set_nodelay(true).unwrap();
    let req = format!(
        "POST /cache/fakeip/flush HTTP/1.1\r\nHost: {api_addr}\r\nAuthorization: Bearer flush-secret\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
    );
    let (status, body) = send_keepalive_http(&mut stream, &req).await;
    assert_eq!(status, 204);
    assert!(body.is_empty());

    assert_eq!(
        tunnel.dns.fakeip.lookup(IpAddr::V4(v4)),
        None,
        "v4_pool must be cleared after POST /cache/fakeip/flush"
    );
    assert_eq!(
        tunnel.dns.fakeip.lookup(IpAddr::V6(v6)),
        None,
        "v6_pool must be cleared after POST /cache/fakeip/flush"
    );
    assert!(
        !cache_path.exists(),
        "fake-ip-cache.json must be removed after POST /cache/fakeip/flush"
    );

    shutdown.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn cache_fakeip_flush_does_not_block_async_worker_during_reload() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();
    let make_yaml = |range: &str| {
        format!(
            r#"
mixed-port: 0
allow-lan: false
mode: rule
log-level: silent
profile:
  store-fake-ip: true
dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: {range}
  fake-ip-range6: "fc00::/18"
rules:
  - MATCH,DIRECT
"#
        )
    };
    let cfg = parse_and_validate_yaml(&make_yaml("198.18.0.1/16")).unwrap();
    let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
    let shutdown = CancellationToken::new();
    let api_addr = start_controller(
        "127.0.0.1:0",
        "stall-secret".to_string(),
        None,
        tunnel.clone(),
        None,
        shutdown.clone(),
    )
    .await
    .unwrap();

    // Populate a large fake-IP pool (~30k v4 + 30k v6 entries) and persist it so a range-changing
    // config reload holds reload_mu across JSON deserialization and persist_state atomic disk I/O.
    for i in 0..30_000 {
        let host = format!("host-{i:05}.fakeip-stall-test.example.com");
        let _ = tunnel.dns.fakeip.allocate_v4(&host);
        let _ = tunnel.dns.fakeip.allocate_v6(&host);
    }
    tunnel.dns.fakeip.persist();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_probe = stop.clone();
    let ticks = Arc::new(AtomicUsize::new(0));
    let ticks_probe = ticks.clone();

    // Heartbeat task on the single Tokio worker thread measures scheduling stall gaps.
    let probe = tokio::spawn(async move {
        let mut max_gap = Duration::ZERO;
        let mut last = Instant::now();
        while !stop_probe.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_millis(1)).await;
            let now = Instant::now();
            let gap = now.saturating_duration_since(last);
            if gap > max_gap {
                max_gap = gap;
            }
            last = now;
            ticks_probe.fetch_add(1, Ordering::Relaxed);
        }
        max_gap
    });

    // Trigger a range-changing PUT /configs reload (which runs reload_returning_state on a
    // blocking thread while holding reload_mu across disk read + persist_state write).
    let reload_started = Arc::new(tokio::sync::Notify::new());
    let reload_started_tx = reload_started.clone();
    let reload_task = tokio::spawn({
        let yaml_b = make_yaml("198.19.0.1/16");
        async move {
            let mut stream = TcpStream::connect(api_addr).await.unwrap();
            stream.set_nodelay(true).unwrap();
            let body = serde_json::json!({ "payload": yaml_b }).to_string();
            let req = format!(
                "PUT /configs HTTP/1.1\r\nHost: {api_addr}\r\nAuthorization: Bearer stall-secret\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            reload_started_tx.notify_one();
            let mut buf = Vec::with_capacity(256);
            let mut tmp = [0u8; 256];
            loop {
                let n = stream.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF reading PUT /configs response");
                buf.extend_from_slice(&tmp[..n]);
                if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdrs = std::str::from_utf8(&buf[..hdr_end]).unwrap();
                    let status: u16 = hdrs
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .and_then(|s| s.parse().ok())
                        .unwrap();
                    assert_eq!(status, 204);
                    break;
                }
            }
        }
    });

    // Wait briefly so PUT /configs has parsed the small YAML and entered reload_returning_state
    // (holding reload_mu across disk read + persist_state write), then send POST /cache/fakeip/flush
    // concurrently and verify that both the single-worker probe and a concurrent GET /version
    // continue making progress while the flush waits on reload_mu.
    let flush_started = Arc::new(tokio::sync::Notify::new());
    let flush_started_tx = flush_started.clone();
    let flush_task = tokio::spawn(async move {
        reload_started.notified().await;
        tokio::time::sleep(Duration::from_millis(2)).await;
        let mut stream = TcpStream::connect(api_addr).await.unwrap();
        stream.set_nodelay(true).unwrap();
        let req = format!(
            "POST /cache/fakeip/flush HTTP/1.1\r\nHost: {api_addr}\r\nAuthorization: Bearer stall-secret\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
        );
        let t0 = Instant::now();
        stream.write_all(req.as_bytes()).await.unwrap();
        flush_started_tx.notify_one();
        let mut buf = Vec::with_capacity(256);
        let mut tmp = [0u8; 256];
        loop {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(
                n > 0,
                "unexpected EOF reading POST /cache/fakeip/flush response"
            );
            buf.extend_from_slice(&tmp[..n]);
            if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let hdrs = std::str::from_utf8(&buf[..hdr_end]).unwrap();
                let status: u16 = hdrs
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|s| s.parse().ok())
                    .unwrap();
                assert_eq!(status, 204);
                break;
            }
        }
        t0.elapsed()
    });

    let version_task = tokio::spawn(async move {
        flush_started.notified().await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        let t0 = Instant::now();
        let mut stream = TcpStream::connect(api_addr).await.unwrap();
        stream.set_nodelay(true).unwrap();
        let req = format!(
            "GET /version HTTP/1.1\r\nHost: {api_addr}\r\nAuthorization: Bearer stall-secret\r\nConnection: keep-alive\r\n\r\n"
        );
        let (status, _) = send_keepalive_http(&mut stream, &req).await;
        assert_eq!(status, 200);
        t0.elapsed()
    });

    let (r1, r2, r3) = tokio::join!(reload_task, flush_task, version_task);
    r1.unwrap();
    let flush_elapsed = r2.unwrap();
    let version_elapsed = r3.unwrap();

    stop.store(true, Ordering::Relaxed);
    let max_gap = probe.await.unwrap();
    let total_ticks = ticks.load(Ordering::Relaxed);
    eprintln!(
        "cache_fakeip_flush single-worker probe: max_gap={max_gap:?}, total_ticks={total_ticks}, flush_elapsed={flush_elapsed:?}, version_elapsed={version_elapsed:?}"
    );
    assert!(
        total_ticks >= 2,
        "concurrent Tokio probe task must make progress during flush and reload (ticks={total_ticks}, max_gap={max_gap:?})"
    );
    assert!(
        max_gap < Duration::from_millis(250),
        "single Tokio worker stalled during concurrent fake-IP flush and reload: max_gap={max_gap:?}, flush_elapsed={flush_elapsed:?}, version_elapsed={version_elapsed:?}"
    );

    shutdown.cancel();
}
