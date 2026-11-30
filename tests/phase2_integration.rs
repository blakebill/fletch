use base64::Engine;
use fletch::common::{Metadata, Network, TargetAddr};
use fletch::config::parse_and_validate_yaml;
use fletch::geodata::fgd::{assemble_fgd_v2_bytes, encode_geoip_payload, FgdGeoIpInput};
use fletch::hub::start_controller;
use fletch::inbound::tun::stack::{build_udp_ip_packet, parse_ip_packet, run_tun_stack};
use fletch::inbound::tun::wintun_ffi::{
    compute_deterministic_wintun_guid, ensure_extracted_wintun_dll, EMBEDDED_WINTUN_AMD64_DLL,
};
use fletch::init_crypto_provider;
use fletch::provider::mrs::{
    encode_mrs_domain_set_zstd, encode_mrs_ipcidr_set_zstd, parse_mrs, MrsBehavior, MrsRuleSet,
};
use fletch::provider::proxy_provider::parse_proxy_provider_payload;
use fletch::provider::ProviderManager;
use fletch::tunnel::Tunnel;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use ipnet::IpNet;
use sha2::{Digest, Sha256};
use smoltcp::iface::{Config as SmolConfig, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[test]
fn wintun_deterministic_guid_and_embedded_dll_extraction_match_dart_contract() {
    // Exact contract verified in Dart's StoreAndSmartEngineTests.cs:548-549
    assert_eq!(
        compute_deterministic_wintun_guid("Dart TUN").to_string(),
        "0852f836-7a45-8746-4072-f9274bc31c13"
    );
    assert_eq!(
        compute_deterministic_wintun_guid("Dart").to_string(),
        "5045daf9-0d65-77bd-295f-b44f15309704"
    );

    let tmp = tempfile::tempdir().unwrap();
    let dll_path = ensure_extracted_wintun_dll(tmp.path()).unwrap();
    let extracted = std::fs::read(&dll_path).unwrap();
    assert_eq!(extracted.len(), EMBEDDED_WINTUN_AMD64_DLL.len());
    assert!(extracted.len() > 300_000);
    assert_eq!(
        Sha256::digest(&extracted),
        Sha256::digest(EMBEDDED_WINTUN_AMD64_DLL)
    );
}

#[test]
fn mrs_v1_zstd_domain_and_ipcidr_roundtrip_and_share_link_parsing() {
    // 1. MRSv1 zstd DomainSet
    let dom_bytes = encode_mrs_domain_set_zstd(&[
        "+.google.com".to_string(),
        ".github.io".to_string(),
        "exact.only.dev".to_string(),
    ]);
    match parse_mrs(&dom_bytes, MrsBehavior::Domain).unwrap() {
        MrsRuleSet::Domain(ds) => {
            assert!(ds.matches("google.com"));
            assert!(ds.matches("www.google.com"));
            assert!(ds.matches("docs.github.io"));
            assert!(!ds.matches("github.io"));
            assert!(ds.matches("exact.only.dev"));
            assert!(!ds.matches("sub.exact.only.dev"));
            assert!(!ds.matches("evilgoogle.com"));
        }
        _ => panic!("expected DomainSet"),
    }

    // 2. MRSv1 zstd IpCidrSet
    let cidrs: Vec<IpNet> = vec![
        "10.20.0.0/16".parse().unwrap(),
        "203.0.113.0/24".parse().unwrap(),
        "2001:db8::/32".parse().unwrap(),
    ];
    let ip_bytes = encode_mrs_ipcidr_set_zstd(&cidrs);
    match parse_mrs(&ip_bytes, MrsBehavior::IpCidr).unwrap() {
        MrsRuleSet::IpCidr(set) => {
            assert_eq!(set.count(), 3);
            assert!(set.matches(IpAddr::V4(Ipv4Addr::new(10, 20, 5, 9))));
            assert!(set.matches(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))));
            assert!(!set.matches(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
            assert!(set.matches("2001:db8::1".parse().unwrap()));
        }
        _ => panic!("expected IpCidrSet"),
    }

    // 3. Base64 multi-protocol share links parser
    let ss_creds = base64::engine::general_purpose::STANDARD.encode("aes-128-gcm:pass123");
    let vmess_json = r#"{"v":"2","ps":"VMess-JP","add":"1.2.3.4","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","net":"ws","host":"cdn.example.com","path":"/ws","tls":"tls"}"#;
    let vmess_b64 = base64::engine::general_purpose::STANDARD.encode(vmess_json);
    let raw_links = format!(
        "ss://{ss_creds}@10.0.0.1:8388#SS-HK\n\
         vmess://{vmess_b64}\n\
         vless://22222222-2222-2222-2222-222222222222@10.0.0.2:443?security=tls&type=ws&path=%2Fvless&sni=vl.example.com#VLESS-SG\n\
         trojan://secretpw@10.0.0.3:443?sni=tr.example.com#Trojan-US\n\
         hy2://hy2pw@10.0.0.4:443?sni=hy.example.com&obfs=salamander&obfs-password=obfspw#Hy2-TW\n\
         tuic://33333333-3333-3333-3333-333333333333:tuicpw@10.0.0.5:443?sni=tu.example.com#TUIC-KR\n\
         anytls://anypw@10.0.0.6:443?sni=any.example.com#AnyTLS-EU\n"
    );
    let sub_b64 = base64::engine::general_purpose::STANDARD.encode(raw_links);
    let parsed = parse_proxy_provider_payload(&sub_b64).unwrap();
    assert_eq!(parsed.len(), 7);
    assert_eq!(parsed[0].proto, "ss");
    assert_eq!(parsed[0].name, "SS-HK");
    assert_eq!(parsed[1].proto, "vmess");
    assert_eq!(parsed[1].name, "VMess-JP");
    assert_eq!(parsed[2].proto, "vless");
    assert_eq!(parsed[2].network.as_deref(), Some("ws"));
    assert_eq!(parsed[3].proto, "trojan");
    assert_eq!(parsed[4].proto, "hysteria2");
    assert_eq!(parsed[4].obfs.as_deref(), Some("salamander"));
    assert_eq!(parsed[5].proto, "tuic");
    assert_eq!(parsed[6].proto, "anytls");
}

#[tokio::test]
async fn proxy_and_rule_providers_http_file_mrs_and_rest_api() {
    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();

    // Local HTTP server serving a Base64 proxy-provider and a zstd MRSv1 rule-provider
    let ss_creds = base64::engine::general_purpose::STANDARD.encode("aes-128-gcm:http-pass");
    let http_proxy_body = base64::engine::general_purpose::STANDARD
        .encode(format!("ss://{ss_creds}@127.0.0.1:18388#HTTP-SS-Node\ntrojan://tpw@127.0.0.1:18443#HTTP-Trojan-Node\n"));
    let http_mrs_body = encode_mrs_domain_set_zstd(&["+.remote-mrs.example".to_string()]);

    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let p_body = http_proxy_body.into_bytes();
    let m_body = http_mrs_body.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = http_listener.accept().await {
            let pb = p_body.clone();
            let mb = m_body.clone();
            tokio::spawn(async move {
                let mut req = [0u8; 2048];
                let n = s.read(&mut req).await.unwrap_or(0);
                let text = String::from_utf8_lossy(&req[..n]);
                let payload = if text.contains("GET /proxies") { &pb } else { &mb };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(payload).await;
                let _ = s.flush().await;
                let _ = tokio::time::timeout(Duration::from_millis(150), s.read(&mut req)).await;
            });
        }
    });

    // Write local file proxy provider (YAML) + local file rule providers (YAML text + MRS IP-CIDR)
    std::fs::write(
        tmp.path().join("local_proxies.yaml"),
        "proxies:\n  - name: File-Direct-Node\n    type: direct\n",
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("local_domain_rules.yaml"),
        "payload:\n  - '+.local-yaml.example'\n",
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("local_ip_rules.mrs"),
        encode_mrs_ipcidr_set_zstd(&["198.51.100.0/24".parse().unwrap()]),
    )
    .unwrap();

    let yaml = format!(
        r#"
mixed-port: 0
mode: rule
log-level: silent
proxy-providers:
  file-prov:
    type: file
    path: local_proxies.yaml
  http-prov:
    type: http
    url: http://{http_addr}/proxies
    path: proxies/http_prov.txt
    interval: 3600
rule-providers:
  yaml-dom:
    type: file
    behavior: domain
    format: yaml
    path: local_domain_rules.yaml
  mrs-ip:
    type: file
    behavior: ipcidr
    format: mrs
    path: local_ip_rules.mrs
  mrs-remote:
    type: http
    behavior: domain
    format: mrs
    url: http://{http_addr}/rules.mrs
    path: rules/remote.mrs
    interval: 3600
proxy-groups:
  - name: "🧠 Smart"
    type: smart
    mode: balanced
    use:
      - file-prov
      - http-prov
rules:
  - RULE-SET,yaml-dom,REJECT
  - RULE-SET,mrs-ip,REJECT
  - RULE-SET,mrs-remote,🧠 Smart
  - MATCH,DIRECT
"#
    );

    let cfg = parse_and_validate_yaml(&yaml).unwrap();
    let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
    let shutdown = CancellationToken::new();
    let provider_mgr = ProviderManager::new(&cfg, tmp.path(), tunnel.clone());
    provider_mgr.start(shutdown.clone()).await;

    // Verify dynamic provider proxies were synced into Smart group
    let smart_info = tunnel.get_proxy("🧠 Smart").unwrap().info_json();
    let members = smart_info.all.unwrap_or_default();
    assert!(members.contains(&"File-Direct-Node".to_string()));
    assert!(members.contains(&"HTTP-SS-Node".to_string()));
    assert!(members.contains(&"HTTP-Trojan-Node".to_string()));

    // Verify RULE-SET routing across YAML, MRS IpCidr, and HTTP MRS Domain
    let mut m1 = Metadata::from_target(
        Network::Tcp,
        "test",
        None,
        TargetAddr::Domain("sub.local-yaml.example".to_string(), 443),
    );
    let (ob1, rt1, rp1) = tunnel.resolve_route(&mut m1).await;
    assert_eq!(ob1.name(), "REJECT");
    assert_eq!(rt1, "RULE-SET");
    assert_eq!(rp1, "yaml-dom");

    let mut m2 = Metadata::from_target(
        Network::Tcp,
        "test",
        None,
        TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)), 443)),
    );
    let (ob2, _, rp2) = tunnel.resolve_route(&mut m2).await;
    assert_eq!(ob2.name(), "REJECT");
    assert_eq!(rp2, "mrs-ip");

    let mut m3 = Metadata::from_target(
        Network::Tcp,
        "test",
        None,
        TargetAddr::Domain("api.remote-mrs.example".to_string(), 443),
    );
    let (ob3, _, rp3) = tunnel.resolve_route(&mut m3).await;
    assert_eq!(ob3.name(), "🧠 Smart");
    assert_eq!(rp3, "mrs-remote");

    // Verify REST /providers/proxies and /providers/rules endpoints
    let api_addr = start_controller(
        "127.0.0.1:0",
        String::new(),
        None,
        tunnel.clone(),
        Some(provider_mgr.clone()),
        shutdown.clone(),
    )
    .await
    .unwrap();

    let pp_json = http_get_json(api_addr, "/providers/proxies").await;
    assert_eq!(pp_json["providers"]["http-prov"]["proxies"].as_array().unwrap().len(), 2);
    assert_eq!(pp_json["providers"]["file-prov"]["proxies"].as_array().unwrap().len(), 1);

    let rp_json = http_get_json(api_addr, "/providers/rules").await;
    assert_eq!(rp_json["providers"]["mrs-remote"]["format"], "MrsRule");
    assert_eq!(rp_json["providers"]["mrs-remote"]["ruleCount"], 1);
    assert_eq!(rp_json["providers"]["mrs-ip"]["behavior"], "IPCIDR");

    shutdown.cancel();
}

// Client-side virtual smoltcp device used in the in-memory L3 TUN integration test
struct TestClientDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct TestRxToken(Vec<u8>);
impl RxToken for TestRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct TestTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for TestTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut b = vec![0u8; len];
        let r = f(&mut b);
        self.0.push_back(b);
        r
    }
}

impl Device for TestClientDevice {
    type RxToken<'a> = TestRxToken where Self: 'a;
    type TxToken<'a> = TestTxToken<'a> where Self: 'a;
    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let p = self.rx.pop_front()?;
        Some((TestRxToken(p), TestTxToken(&mut self.tx)))
    }
    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TestTxToken(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1500;
        c
    }
}

#[tokio::test]
async fn tun_stack_in_memory_dns_hijack_fakeip_and_smoltcp_tcp_udp_roundtrip() {
    init_crypto_provider();

    // 1. Start local loopback TCP + UDP echo targets
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_echo_port = tcp_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_echo_port = udp_sock.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            let _ = udp_sock.send_to(&buf[..n], peer).await;
        }
    });

    // 2. Start local mock UDP DNS answering `tun-target.example -> 127.0.0.1` so Fake-IP
    //    is allocated on TUN DNS hijack (static `hosts:` now properly bypasses Fake-IP)
    //    while DirectOutbound resolves `tun-target.example` to 127.0.0.1.
    let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mock_dns_port = dns_sock.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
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

    let tmp = tempfile::tempdir().unwrap();
    let yaml = format!(
        r#"
mixed-port: 0
mode: rule
log-level: silent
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
    - tcp://any:53
rules:
  - DOMAIN,tun-target.example,DIRECT
  - MATCH,DIRECT
"#
    );
    let cfg = parse_and_validate_yaml(&yaml).unwrap();
    let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
    let shutdown = CancellationToken::new();

    let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(256);
    let (from_stack_tx, mut from_stack_rx) = mpsc::channel::<Vec<u8>>(256);

    tokio::spawn(run_tun_stack(
        cfg.tun.clone(),
        tunnel.clone(),
        to_stack_rx,
        from_stack_tx,
        shutdown.clone(),
    ));

    // 3. Send a raw L3 IPv4 UDP DNS query for `tun-target.example` -> 8.8.8.8:53
    let mut dns_req = Message::new();
    dns_req.set_id(0x1234);
    dns_req.set_message_type(MessageType::Query);
    dns_req.set_op_code(OpCode::Query);
    dns_req.set_recursion_desired(true);
    dns_req.add_query(Query::query(
        Name::from_str("tun-target.example.").unwrap(),
        RecordType::A,
    ));
    let dns_wire = dns_req.to_vec().unwrap();

    let client_ip = Ipv4Addr::new(198, 18, 0, 1);
    let dns_pkt = build_udp_ip_packet(
        SocketAddr::new(IpAddr::V4(client_ip), 50000),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
        &dns_wire,
    )
    .unwrap();
    to_stack_tx.send(dns_pkt).await.unwrap();

    let dns_reply_pkt = tokio::time::timeout(Duration::from_secs(3), from_stack_rx.recv())
        .await
        .expect("timed out waiting for hijacked DNS reply")
        .unwrap();
    let parsed_reply = parse_ip_packet(&dns_reply_pkt).unwrap();
    assert_eq!(parsed_reply.proto, 17);
    assert_eq!(parsed_reply.src_ip, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
    assert_eq!(parsed_reply.dst_ip, IpAddr::V4(client_ip));
    let dns_resp = Message::from_vec(&parsed_reply.payload[8..]).unwrap();
    let fake_ip = dns_resp
        .answers()
        .iter()
        .find_map(|r| match r.data() {
            Some(RData::A(a)) => Some(a.0),
            _ => None,
        })
        .expect("expected Fake-IP A answer");
    assert_eq!(fake_ip.octets()[0], 198);
    assert_eq!(fake_ip.octets()[1], 18);

    // 4. Perform a full L3 TCP 3-way handshake + echo to `fake_ip:tcp_echo_port` via a client smoltcp stack!
    let mut cli_dev = TestClientDevice {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
    };
    let t0 = Instant::now();
    let now_fn = || SmolInstant::from_millis(t0.elapsed().as_millis() as i64);
    let mut cli_iface = Interface::new(SmolConfig::new(HardwareAddress::Ip), &mut cli_dev, now_fn());
    cli_iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::v4(198, 18, 0, 1), 0));
    });
    let _ = cli_iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));

    let mut cli_sockets = SocketSet::new(Vec::new());
    let sock = TcpSocket::new(
        TcpSocketBuffer::new(vec![0u8; 16384]),
        TcpSocketBuffer::new(vec![0u8; 16384]),
    );
    let handle = cli_sockets.add(sock);
    let dst_ep = IpEndpoint::new(IpAddress::Ipv4(fake_ip), tcp_echo_port);
    cli_sockets
        .get_mut::<TcpSocket>(handle)
        .connect(cli_iface.context(), dst_ep, 54321)
        .unwrap();

    let payload = b"hello-smoltcp-tun-fakeip";
    let mut sent = false;
    let mut echoed = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && echoed.len() < payload.len() {
        let _ = cli_iface.poll(now_fn(), &mut cli_dev, &mut cli_sockets);
        {
            let s = cli_sockets.get_mut::<TcpSocket>(handle);
            if !sent && s.can_send() {
                s.send_slice(payload).unwrap();
                sent = true;
            }
            if s.can_recv() {
                let _ = s.recv(|d| {
                    echoed.extend_from_slice(d);
                    (d.len(), ())
                });
            }
        }
        let _ = cli_iface.poll(now_fn(), &mut cli_dev, &mut cli_sockets);

        while let Some(out_pkt) = cli_dev.tx.pop_front() {
            to_stack_tx.send(out_pkt).await.unwrap();
        }
        if let Ok(Some(in_pkt)) =
            tokio::time::timeout(Duration::from_millis(20), from_stack_rx.recv()).await
        {
            cli_dev.rx.push_back(in_pkt);
            while let Ok(more) = from_stack_rx.try_recv() {
                cli_dev.rx.push_back(more);
            }
        }
    }
    assert_eq!(echoed.as_slice(), payload);

    // 5. Verify raw IPv4 UDP NAT fast-path roundtrip through TUN stack
    let udp_pkt = build_udp_ip_packet(
        SocketAddr::new(IpAddr::V4(client_ip), 55555),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_echo_port),
        b"hello-tun-udp-nat",
    )
    .unwrap();
    to_stack_tx.send(udp_pkt.clone()).await.unwrap();

    let mut got_udp_echo = false;
    let udp_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < udp_deadline {
        match tokio::time::timeout(Duration::from_millis(250), from_stack_rx.recv()).await {
            Ok(Some(pkt)) => {
                if let Some(p) = parse_ip_packet(&pkt) {
                    if p.proto == 17 && p.payload.len() >= 8 && &p.payload[8..] == b"hello-tun-udp-nat" {
                        assert_eq!(p.src_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
                        assert_eq!(p.dst_ip, IpAddr::V4(client_ip));
                        got_udp_echo = true;
                        break;
                    }
                }
            }
            Ok(None) => break,
            Err(_) => {
                let _ = to_stack_tx.send(udp_pkt.clone()).await;
            }
        }
    }
    assert!(got_udp_echo, "expected UDP NAT echo packet back from TUN stack");

    shutdown.cancel();
}

#[tokio::test]
async fn fake_ip_does_not_match_198_18_ip_cidr_and_resolves_real_ip_for_geoip_cn() {
    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();

    // Build a synthetic fletch.fgd containing CN = 114.114.114.0/24
    let cn_net: IpNet = "114.114.114.0/24".parse().unwrap();
    let cn_input = FgdGeoIpInput::from_cidrs(&[cn_net], false);
    let (cn_payload, cn_cnt) = encode_geoip_payload(&cn_input);
    let (fgd_bytes, _, _) = assemble_fgd_v2_bytes(vec![], vec![("cn".to_string(), cn_payload, cn_cnt)]);
    std::fs::write(tmp.path().join("fletch.fgd"), &fgd_bytes).unwrap();

    // Start a tiny local SOCKS5 echo proxy so we can also test handle_tcp_stream end-to-end
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let (proxy_hit_tx, mut proxy_hit_rx) = mpsc::channel::<String>(8);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = proxy_listener.accept().await {
            let tx = proxy_hit_tx.clone();
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if s.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                if s.read_exact(&mut methods).await.is_err() {
                    return;
                }
                let _ = s.write_all(&[0x05, 0x00]).await;
                let mut req = [0u8; 3];
                if s.read_exact(&mut req).await.is_err() {
                    return;
                }
                if let Ok(target) = TargetAddr::read_socks5(&mut s).await {
                    let _ = tx.send(target.host_port_string()).await;
                    let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]).await;
                    let _ = s.write_all(b"VIA-PROXY-OK").await;
                }
            });
        }
    });

    let yaml = format!(
        r#"
mixed-port: 0
mode: rule
log-level: silent
hosts:
  github.com: 20.205.243.166
  cn-site.example: 114.114.114.114
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - system
sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: true
  sniff:
    HTTP:
      ports: [80]
      override-destination: true
proxies:
  - name: Proxy-US
    type: socks5
    server: 127.0.0.1
    port: {proxy_port}
rules:
  - DOMAIN-SUFFIX,fast-proxy.example,Proxy-US
  - IP-CIDR,198.18.0.0/16,DIRECT,no-resolve
  - GEOIP,PRIVATE,DIRECT,no-resolve
  - GEOIP,CN,DIRECT
  - MATCH,Proxy-US
"#
    );

    let cfg = parse_and_validate_yaml(&yaml).unwrap();
    let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();

    // 1. Fake-IP mapped to foreign domain `github.com` MUST skip `IP-CIDR,198.18.0.0/16,DIRECT,no-resolve`
    //    and `GEOIP,PRIVATE`, resolve real IP `20.205.243.166` for `GEOIP,CN`, and match `MATCH -> Proxy-US`.
    let fake_gh = tunnel.dns.fakeip.allocate_v4("github.com");
    let mut meta_gh = Metadata::from_target(
        Network::Tcp,
        "tun",
        None,
        TargetAddr::Ip(SocketAddr::new(IpAddr::V4(fake_gh), 443)),
    );
    let (out_gh, rule_type_gh, rule_payload_gh) = tunnel.resolve_route(&mut meta_gh).await;
    assert_eq!(out_gh.name(), "Proxy-US");
    assert_eq!(rule_type_gh, "MATCH");
    assert_eq!(rule_payload_gh, "");
    assert_eq!(meta_gh.dst_host, "github.com");
    assert!(meta_gh.is_fake_ip);
    assert_eq!(meta_gh.dst_ip, Some(IpAddr::V4(Ipv4Addr::new(20, 205, 243, 166))));

    // 2. Fake-IP mapped to CN domain `cn-site.example` MUST skip `IP-CIDR,198.18.0.0/16,DIRECT,no-resolve`,
    //    resolve real IP `114.114.114.114`, and hit `GEOIP,CN -> DIRECT`.
    let fake_cn = tunnel.dns.fakeip.allocate_v4("cn-site.example");
    let mut meta_cn = Metadata::from_target(
        Network::Tcp,
        "tun",
        None,
        TargetAddr::Ip(SocketAddr::new(IpAddr::V4(fake_cn), 443)),
    );
    let (out_cn, rule_type_cn, rule_payload_cn) = tunnel.resolve_route(&mut meta_cn).await;
    assert_eq!(out_cn.name(), "DIRECT");
    assert_eq!(rule_type_cn, "GEOIP");
    assert_eq!(rule_payload_cn, "CN");
    assert_eq!(meta_cn.dst_host, "cn-site.example");
    assert!(meta_cn.is_fake_ip);
    assert_eq!(meta_cn.dst_ip, Some(IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))));

    // 3. Domain rule matched before any IP rule leaves dst_ip as None (no Fake-IP leak, no unnecessary DNS)
    let fake_fast = tunnel.dns.fakeip.allocate_v4("api.fast-proxy.example");
    let mut meta_fast = Metadata::from_target(
        Network::Tcp,
        "tun",
        None,
        TargetAddr::Ip(SocketAddr::new(IpAddr::V4(fake_fast), 443)),
    );
    let (out_fast, rule_type_fast, _) = tunnel.resolve_route(&mut meta_fast).await;
    assert_eq!(out_fast.name(), "Proxy-US");
    assert_eq!(rule_type_fast, "DOMAIN-SUFFIX");
    assert_eq!(meta_fast.dst_ip, None);

    // 4. End-to-end handle_tcp_stream with a stale unmapped Fake-IP (198.18.9.9) whose Host is recovered via HTTP sniffing
    //    MUST clear dst_ip and route to Proxy-US instead of matching `IP-CIDR,198.18.0.0/16,DIRECT,no-resolve`.
    let (mut client_side, server_side) = tokio::io::duplex(4096);
    let stale_meta = Metadata::from_target(
        Network::Tcp,
        "tun",
        None,
        TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 9, 9)), 80)),
    );
    let tun_clone = tunnel.clone();
    let relay_task = tokio::spawn(async move {
        tun_clone.handle_tcp_stream(Box::new(server_side), stale_meta).await
    });
    client_side
        .write_all(b"GET / HTTP/1.1\r\nHost: github.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = vec![0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(3), client_side.read(&mut resp))
        .await
        .expect("timed out waiting for proxied response")
        .unwrap();
    assert_eq!(&resp[..n], b"VIA-PROXY-OK");
    let dialed_target = tokio::time::timeout(Duration::from_secs(2), proxy_hit_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dialed_target, "github.com:80");
    drop(client_side);
    let _ = tokio::time::timeout(Duration::from_secs(2), relay_task).await;

    // 5. Verify DNS query records snapshot + flush cache / flush fake-ip / clear records
    let snap = tunnel.dns.records_snapshot();
    assert!(snap.fake_ip_enabled);
    assert!(snap.fake_ip_count >= 3);
    assert!(snap.total_queries >= 2);
    assert!(snap.records.iter().any(|r| r.domain == "github.com"));
    assert!(snap.records.iter().any(|r| r.domain == "cn-site.example"));

    tunnel.dns.flush_cache();
    tunnel.dns.fakeip.flush();
    tunnel.dns.clear_records();
    let after = tunnel.dns.records_snapshot();
    assert_eq!(after.cache_count, 0);
    assert_eq!(after.fake_ip_count, 0);
    assert!(after.records.is_empty());
}

async fn http_get_json(addr: SocketAddr, path: &str) -> serde_json::Value {
    for attempt in 0..3 {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match s.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => raw.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset && !raw.is_empty() => {
                    break;
                }
                Err(_) if attempt < 2 => {
                    raw.clear();
                    break;
                }
                Err(e) => panic!("http_get_json failed: {e}"),
            }
        }
        if !raw.is_empty() {
            let text = String::from_utf8_lossy(&raw);
            let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
            return serde_json::from_str(body).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("http_get_json failed after retries for {path}");
}
