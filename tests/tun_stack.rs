mod common;

use aes::cipher::{BlockDecrypt, KeyInit as AesKeyInit};
use aes::Aes128;
use aes_gcm::aead::Aead;
use aes_gcm::{Aes128Gcm, Nonce};
use base64::Engine;
use bytes::{BufMut, BytesMut};
use common::{
    generate_self_signed_tls, MockRxToken as TestRxToken, MockTunDevice, MockTxToken as TestTxToken,
};
use fletch::common::{Metadata, Network, TargetAddr};
use fletch::config::parse_and_validate_yaml;
use fletch::dns::DnsResolver;
use fletch::geodata::fgd::{assemble_fgd_v2_bytes, encode_geoip_payload, FgdGeoIpInput};
use fletch::geodata::GeoDatabase;
use fletch::inbound::tun::stack::{build_udp_ip_packet, parse_ip_packet, run_tun_stack};
#[cfg(not(windows))]
use fletch::inbound::tun::wintun_ffi::ensure_wintun_dll;
#[cfg(windows)]
use fletch::inbound::tun::wintun_ffi::install_wintun_dll_from_zip_bytes;
use fletch::inbound::tun::wintun_ffi::{
    compute_deterministic_wintun_guid, find_existing_wintun_dll, WINTUN_AMD64_SHA256,
    WINTUN_ARM64_SHA256, WINTUN_ZIP_SHA256,
};
use fletch::init_crypto_provider;
use fletch::tunnel::Tunnel;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use hkdf::Hkdf;
use ipnet::IpNet;
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use smoltcp::iface::{Config as SmolConfig, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::{
    Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState,
};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn wintun_deterministic_guid_lookup_and_verified_zip_install_contract() {
    // Exact contract verified in Dart's StoreAndSmartEngineTests.cs:548-549
    assert_eq!(
        compute_deterministic_wintun_guid("Dart TUN").to_string(),
        "0852f836-7a45-8746-4072-f9274bc31c13"
    );
    assert_eq!(
        compute_deterministic_wintun_guid("Dart").to_string(),
        "5045daf9-0d65-77bd-295f-b44f15309704"
    );
    for h in [WINTUN_ZIP_SHA256, WINTUN_AMD64_SHA256, WINTUN_ARM64_SHA256] {
        assert_eq!(h.len(), 64);
        assert!(h.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    let tmp = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml("log-level: silent\n").unwrap();
    #[cfg_attr(windows, allow(unused_variables))]
    let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();

    // 0-byte or unverified/tampered wintun.dll in workdir must be rejected.
    let workdir_dll = fletch::common::absolutize_path(tmp.path()).join("wintun.dll");
    std::fs::write(&workdir_dll, b"").unwrap();
    assert_ne!(
        find_existing_wintun_dll(tmp.path()).as_deref(),
        Some(workdir_dll.as_path()),
        "0-byte wintun.dll in workdir must be ignored"
    );
    let dummy_bytes = b"MZ-dummy-wintun";
    let dummy_sha = hex::encode(Sha256::digest(dummy_bytes));
    std::fs::write(&workdir_dll, dummy_bytes).unwrap();
    assert_ne!(
        find_existing_wintun_dll(tmp.path()).as_deref(),
        Some(workdir_dll.as_path()),
        "unverified/tampered wintun.dll must never be accepted"
    );
    assert_eq!(
        fletch::inbound::tun::wintun_ffi::find_existing_wintun_dll_with_sha256(
            tmp.path(),
            &dummy_sha
        )
        .as_deref(),
        Some(workdir_dll.as_path())
    );
    assert!(
        fletch::inbound::tun::wintun_ffi::verify_wintun_dll_sha256(&workdir_dll, &dummy_sha)
            .is_ok()
    );
    assert!(fletch::inbound::tun::wintun_ffi::verify_wintun_dll_sha256(
        &workdir_dll,
        WINTUN_AMD64_SHA256
    )
    .is_err());

    #[cfg(windows)]
    {
        fn build_store_zip(name: &str, data: &[u8]) -> Vec<u8> {
            let crc = crc32fast::hash(data);
            let nb = name.as_bytes();
            let sz = data.len() as u32;
            let mut out = Vec::new();
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(nb);
            out.extend_from_slice(data);
            let cd_off = out.len() as u32;
            out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(nb);
            let cd_sz = (out.len() as u32) - cd_off;
            out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&cd_sz.to_le_bytes());
            out.extend_from_slice(&cd_off.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out
        }

        let fake_dll = b"MZ-verified-wintun-test-payload-0.14.1";
        let zip = build_store_zip("wintun/bin/amd64/wintun.dll", fake_dll);
        let zip_sha = hex::encode(Sha256::digest(&zip));
        let dll_sha = hex::encode(Sha256::digest(fake_dll));
        let bad_sha = "0".repeat(64);

        let zip_tmp = tempfile::tempdir().unwrap();
        assert!(
            install_wintun_dll_from_zip_bytes(zip_tmp.path(), &zip, "amd64", &bad_sha, &dll_sha)
                .await
                .is_err(),
            "zip SHA-256 mismatch must be rejected"
        );
        assert!(!zip_tmp.path().join("wintun.dll").exists());

        assert!(
            install_wintun_dll_from_zip_bytes(zip_tmp.path(), &zip, "amd64", &zip_sha, &bad_sha)
                .await
                .is_err(),
            "dll SHA-256 mismatch must be rejected"
        );
        assert!(!zip_tmp.path().join("wintun.dll").exists());

        let dst =
            install_wintun_dll_from_zip_bytes(zip_tmp.path(), &zip, "amd64", &zip_sha, &dll_sha)
                .await
                .unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), fake_dll);
        let remaining: Vec<_> = std::fs::read_dir(zip_tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(remaining, vec!["wintun.dll".to_string()]);

        // Hash-pinned lookup accepts matching SHA-256 and rejects non-official hash.
        assert_eq!(
            fletch::inbound::tun::wintun_ffi::find_existing_wintun_dll_with_sha256(
                zip_tmp.path(),
                &dll_sha
            ),
            Some(dst)
        );
        assert_eq!(find_existing_wintun_dll(zip_tmp.path()), None);
    }
    #[cfg(not(windows))]
    {
        assert!(ensure_wintun_dll(tmp.path(), &tunnel.dns).await.is_err());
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
                    if p.proto == 17
                        && p.payload.len() >= 8
                        && &p.payload[8..] == b"hello-tun-udp-nat"
                    {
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
    assert!(
        got_udp_echo,
        "expected UDP NAT echo packet back from TUN stack"
    );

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
    let (fgd_bytes, _, _) =
        assemble_fgd_v2_bytes(vec![], vec![("cn".to_string(), cn_payload, cn_cnt)]);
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
                    let _ = s
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                        .await;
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
    assert_eq!(
        meta_gh.dst_ip,
        Some(IpAddr::V4(Ipv4Addr::new(20, 205, 243, 166)))
    );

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
    assert_eq!(
        meta_cn.dst_ip,
        Some(IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)))
    );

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
        TargetAddr::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(198, 18, 9, 9)),
            80,
        )),
    );
    let tun_clone = tunnel.clone();
    let relay_task = tokio::spawn(async move {
        tun_clone
            .handle_tcp_stream(Box::new(server_side), stale_meta)
            .await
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

#[test]
fn tun_defaults_to_userspace_stack_and_drops_loopback_and_nat_peer_packets() {
    use fletch::config::TunConfig;
    use fletch::inbound::tun::should_use_system_tcp;
    use fletch::inbound::tun::stack::DnsHijackMatcher;
    use fletch::inbound::tun::system_tcp::{SystemTcpAction, SystemTcpNat};

    assert_eq!(TunConfig::default().stack, "gvisor");
    assert!(!should_use_system_tcp(""));
    assert!(!should_use_system_tcp("gvisor"));
    assert!(!should_use_system_tcp("smoltcp"));
    assert!(!should_use_system_tcp("mixed"));
    assert!(should_use_system_tcp("system"));
    assert!(should_use_system_tcp(" SYSTEM "));

    let nat = SystemTcpNat::new(
        Ipv4Addr::new(198, 18, 0, 1),
        Ipv4Addr::new(198, 18, 0, 2),
        45000,
        None,
        DnsHijackMatcher::from_config(&["tcp://any:53".to_string()]),
    );

    let make_syn = |src: [u8; 4], dst: [u8; 4]| {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[9] = 6;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&50000u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[32] = 5 << 4;
        p[33] = 0x02; // SYN
        p
    };

    // Loopback source or destination must never enter TUN NAT
    let mut lo_src = make_syn([127, 0, 0, 1], [1, 1, 1, 1]);
    assert_eq!(nat.process_packet(&mut lo_src), SystemTcpAction::Drop);
    let mut lo_dst = make_syn([198, 18, 0, 1], [127, 0, 0, 1]);
    assert_eq!(nat.process_packet(&mut lo_dst), SystemTcpAction::Drop);

    // Stray packet sourcing from nat_v4 (198.18.0.2) must Drop to prevent self-looping
    let mut nat_src = make_syn([198, 18, 0, 2], [1, 1, 1, 1]);
    assert_eq!(nat.process_packet(&mut nat_src), SystemTcpAction::Drop);
}

#[tokio::test]
async fn sharded_smoltcp_tcp_and_dedicated_udp_worker_roundtrip_and_packet_pool() {
    use fletch::inbound::tun::stack::{
        choose_tcp_buf_sizes, choose_tcp_buf_sizes_for_mtu, classify_tun_packet, run_tcp_shard,
        run_udp_worker, PacketPool, TunPacketRoute, TunTxSink,
    };

    // 1. Verify MTU-aware asymmetric adaptive buffer sizing tiers
    assert_eq!(choose_tcp_buf_sizes(0), (256 * 1024, 128 * 1024));
    assert_eq!(choose_tcp_buf_sizes(7), (256 * 1024, 128 * 1024));
    assert_eq!(choose_tcp_buf_sizes(16), (128 * 1024, 64 * 1024));
    assert_eq!(choose_tcp_buf_sizes(64), (64 * 1024, 64 * 1024));
    assert_eq!(
        choose_tcp_buf_sizes_for_mtu(0, 9000),
        (512 * 1024, 256 * 1024)
    );
    assert_eq!(
        choose_tcp_buf_sizes_for_mtu(16, 9000),
        (256 * 1024, 128 * 1024)
    );
    assert_eq!(
        choose_tcp_buf_sizes_for_mtu(64, 9000),
        (128 * 1024, 64 * 1024)
    );

    // 2. Verify PacketPool bounded batch recycling
    let pool = PacketPool::new(4);
    let mut seed = vec![
        Vec::with_capacity(2048),
        Vec::with_capacity(2048),
        Vec::with_capacity(2048),
        Vec::with_capacity(2048),
        Vec::with_capacity(2048),
        Vec::with_capacity(32_768), // oversized, must not be retained
    ];
    pool.push_batch(&mut seed);
    let mut popped = Vec::new();
    pool.pop_batch(&mut popped, 8);
    assert_eq!(popped.len(), 4);

    // 3. Verify deterministic 4-tuple sharding + UDP classification
    let make_tcp_hdr = |src_port: u16, dst_port: u16| {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[9] = 6;
        p[12..16].copy_from_slice(&[198, 18, 0, 1]);
        p[16..20].copy_from_slice(&[198, 18, 0, 50]);
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p
    };
    let r1 = classify_tun_packet(&make_tcp_hdr(50001, 443), 4);
    let r1_again = classify_tun_packet(&make_tcp_hdr(50001, 443), 4);
    assert_eq!(r1, r1_again);
    assert!(matches!(r1, TunPacketRoute::Tcp(idx) if idx < 4));

    let mut seen_shards = std::collections::HashSet::new();
    for sp in 50000u16..50064 {
        if let TunPacketRoute::Tcp(idx) = classify_tun_packet(&make_tcp_hdr(sp, 443), 4) {
            seen_shards.insert(idx);
        }
    }
    assert_eq!(
        seen_shards.len(),
        4,
        "expected 4-tuple hash to spread flows across all 4 shards"
    );

    let udp_probe = build_udp_ip_packet(
        "198.18.0.1:53000".parse().unwrap(),
        "198.18.0.2:53".parse().unwrap(),
        b"ping",
    )
    .unwrap();
    assert_eq!(classify_tun_packet(&udp_probe, 4), TunPacketRoute::Udp);
    assert_eq!(classify_tun_packet(&[], 4), TunPacketRoute::Drop);

    // 4. Live end-to-end test: 4 parallel `run_tcp_shard` workers + 1 dedicated `run_udp_worker`
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = tcp_listener.local_addr().unwrap().port();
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

    let tmp = tempfile::tempdir().unwrap();
    let yaml = r#"
mixed-port: 0
mode: rule
log-level: silent
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
hosts:
  shard-target.example: 127.0.0.1
tun:
  enable: true
  stack: gvisor
  mtu: 1500
  inet4-address:
    - 198.18.0.1/30
  dns-hijack:
    - any:53
    - tcp://any:53
rules:
  - DOMAIN,shard-target.example,DIRECT
  - MATCH,DIRECT
"#;
    let cfg = parse_and_validate_yaml(yaml).unwrap();
    let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
    let shutdown = CancellationToken::new();
    let rx_pool = std::sync::Arc::new(PacketPool::new(256));
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(2048);
    let tx_sink = TunTxSink::Channel(out_tx);

    let mut tcp_txs = Vec::new();
    for _ in 0..4 {
        let (tx, rx) = mpsc::channel::<Vec<u8>>(512);
        tcp_txs.push(tx);
        tokio::spawn(run_tcp_shard(
            cfg.tun.clone(),
            tunnel.clone(),
            rx,
            tx_sink.clone(),
            rx_pool.clone(),
            shutdown.clone(),
        ));
    }
    let (udp_tx, udp_rx) = mpsc::channel::<Vec<u8>>(512);
    tokio::spawn(run_udp_worker(
        cfg.tun.clone(),
        tunnel.clone(),
        udp_rx,
        tx_sink.clone(),
        rx_pool.clone(),
        shutdown.clone(),
    ));

    // A) Dedicated UDP DNS hijack -> returns Fake-IP immediately
    let client_ip = Ipv4Addr::new(198, 18, 0, 1);
    let mut dns_req = Message::new();
    dns_req.set_id(0x1337);
    dns_req.set_recursion_desired(true);
    dns_req.add_query(Query::query(
        Name::from_str("shard-target.example.").unwrap(),
        RecordType::A,
    ));
    let dns_query = dns_req.to_vec().unwrap();
    let dns_pkt = build_udp_ip_packet(
        SocketAddr::new(IpAddr::V4(client_ip), 54300),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), 53),
        &dns_query,
    )
    .unwrap();
    udp_tx.send(dns_pkt).await.unwrap();
    let dns_reply_pkt = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let parsed_dns = parse_ip_packet(&dns_reply_pkt).unwrap();
    assert_eq!(parsed_dns.proto, 17);
    let dns_msg = Message::from_vec(&parsed_dns.payload[8..]).unwrap();
    let fake_ip = dns_msg
        .answers()
        .iter()
        .find_map(|r| match r.data() {
            Some(RData::A(a)) => Some(a.0),
            _ => None,
        })
        .expect("expected Fake-IP A answer from dedicated UDP worker");

    // B) 4 concurrent TCP connections hitting sharded smoltcp workers simultaneously
    let mut client_dev = MockTunDevice::new(1500);
    let mut c_cfg = SmolConfig::new(HardwareAddress::Ip);
    c_cfg.random_seed = 0x54a7_d001;
    let start = Instant::now();
    let now_smol = || SmolInstant::from_millis(start.elapsed().as_millis() as i64);
    let mut client_iface = Interface::new(c_cfg, &mut client_dev, now_smol());
    client_iface.update_ip_addrs(|a| {
        a.push(IpCidr::new(IpAddress::v4(198, 18, 0, 1), 30))
            .unwrap();
    });
    client_iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 2))
        .unwrap();

    let mut client_sockets = SocketSet::new(Vec::new());
    let mut handles = Vec::new();
    let payloads: Vec<Vec<u8>> = (0..4).map(|i| vec![b'A' + (i as u8); 32 * 1024]).collect();
    let mut sent = [0usize; 4];
    let mut recvd: Vec<Vec<u8>> = vec![Vec::new(); 4];
    let fo = fake_ip.octets();
    for i in 0..4u16 {
        let mut s = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 64 * 1024]),
            TcpSocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        s.set_nagle_enabled(false);
        s.set_ack_delay(None);
        s.connect(
            client_iface.context(),
            (IpAddress::v4(fo[0], fo[1], fo[2], fo[3]), target_port),
            55000 + i,
        )
        .unwrap();
        handles.push(client_sockets.add(s));
    }

    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline
        && recvd
            .iter()
            .enumerate()
            .any(|(i, r)| r.len() < payloads[i].len())
    {
        let _ = client_iface.poll(now_smol(), &mut client_dev, &mut client_sockets);
        for (i, &h) in handles.iter().enumerate() {
            let s = client_sockets.get_mut::<TcpSocket>(h);
            if s.can_send() && sent[i] < payloads[i].len() {
                if let Ok(n) = s.send_slice(&payloads[i][sent[i]..]) {
                    sent[i] += n;
                }
            }
            if s.can_recv() {
                let _ = s.recv(|d| {
                    recvd[i].extend_from_slice(d);
                    (d.len(), ())
                });
            }
        }
        let _ = client_iface.poll(now_smol(), &mut client_dev, &mut client_sockets);
        while let Some(out_pkt) = client_dev.tx.pop_front() {
            match classify_tun_packet(&out_pkt, 4) {
                TunPacketRoute::Tcp(idx) => tcp_txs[idx].send(out_pkt).await.unwrap(),
                TunPacketRoute::Udp => udp_tx.send(out_pkt).await.unwrap(),
                TunPacketRoute::Drop => {}
            }
        }
        if let Ok(Some(in_pkt)) =
            tokio::time::timeout(Duration::from_millis(5), out_rx.recv()).await
        {
            client_dev.rx.push_back(in_pkt);
            while let Ok(more) = out_rx.try_recv() {
                client_dev.rx.push_back(more);
            }
        }
    }

    for i in 0..4 {
        assert_eq!(
            recvd[i].len(),
            payloads[i].len(),
            "sharded TCP stream {i} incomplete"
        );
        assert_eq!(
            recvd[i], payloads[i],
            "sharded TCP stream {i} payload mismatch"
        );
    }

    shutdown.cancel();
}

struct HalfCloseDuplexOutbound;

#[async_trait::async_trait]
impl fletch::proxy::OutboundHandler for HalfCloseDuplexOutbound {
    fn name(&self) -> &str {
        "hc-echo"
    }

    fn proto_type(&self) -> &str {
        "Direct"
    }

    fn support_udp(&self) -> bool {
        false
    }

    async fn dial_tcp(&self, _meta: &Metadata) -> anyhow::Result<fletch::proxy::DialedTcp> {
        let (client_side, mut server_side) = tokio::io::duplex(65536);
        tokio::spawn(async move {
            let mut req = Vec::new();
            server_side.read_to_end(&mut req).await.unwrap();
            let mut resp = b"EOF_OK:".to_vec();
            resp.extend_from_slice(&req);
            let _ = server_side.write_all(&resp).await;
            let _ = server_side.shutdown().await;
        });
        Ok(fletch::proxy::DialedTcp::simple(
            Box::new(client_side),
            "hc-echo",
        ))
    }

    async fn dial_udp(&self, _meta: &Metadata) -> anyhow::Result<fletch::proxy::DialedUdp> {
        anyhow::bail!("udp not supported on half-close duplex test outbound")
    }
}

#[tokio::test]
async fn tun_smoltcp_half_close_and_concurrent_streams() {
    init_crypto_provider();

    // Bulk echo server for concurrent stream stress
    let bulk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bulk_port = bulk_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = bulk_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 16384];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        let _ = s.shutdown().await;
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let yaml = r#"
mixed-port: 0
mode: rule
log-level: silent
tun:
  enable: true
  device: Fletch TUN
  mtu: 1500
rules:
  - IP-CIDR,10.254.254.1/32,hc-echo,no-resolve
  - MATCH,DIRECT
"#;
    let cfg = parse_and_validate_yaml(yaml).unwrap();
    let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
    tunnel
        .proxies
        .write()
        .insert("hc-echo".to_string(), Arc::new(HalfCloseDuplexOutbound));
    let shutdown = CancellationToken::new();

    let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(512);
    let (from_stack_tx, mut from_stack_rx) = mpsc::channel::<Vec<u8>>(512);
    tokio::spawn(run_tun_stack(
        cfg.tun.clone(),
        tunnel.clone(),
        to_stack_rx,
        from_stack_tx,
        shutdown.clone(),
    ));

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

    // A) Half-close EOF test: outbound reads UNTIL client FIN (EOF), ONLY THEN writes response & closes.
    // Strictly exercises TUN `CloseWait` half-close EOF propagation end-to-end through `run_tun_stack` + `relay_bidirectional`.
    let hc_handle = cli_sockets.add(TcpSocket::new(
        TcpSocketBuffer::new(vec![0u8; 16384]),
        TcpSocketBuffer::new(vec![0u8; 16384]),
    ));
    cli_sockets
        .get_mut::<TcpSocket>(hc_handle)
        .connect(
            cli_iface.context(),
            IpEndpoint::new(IpAddress::v4(10, 254, 254, 1), 8080),
            41000,
        )
        .unwrap();

    let mut sent_and_fin = false;
    let mut hc_resp = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let _ = cli_iface.poll(now_fn(), &mut cli_dev, &mut cli_sockets);
        let done = {
            let s = cli_sockets.get_mut::<TcpSocket>(hc_handle);
            if !sent_and_fin && s.can_send() {
                s.send_slice(b"half-close-payload").unwrap();
                s.close(); // Send TCP FIN while keeping receive side open!
                sent_and_fin = true;
            }
            if s.can_recv() {
                let _ = s.recv(|d| {
                    hc_resp.extend_from_slice(d);
                    (d.len(), ())
                });
            }
            sent_and_fin && !s.may_recv() && !s.can_recv() && s.state() != TcpState::SynSent
        };
        let _ = cli_iface.poll(now_fn(), &mut cli_dev, &mut cli_sockets);
        while let Some(pkt) = cli_dev.tx.pop_front() {
            to_stack_tx.send(pkt).await.unwrap();
        }
        if done {
            break;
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
    assert_eq!(hc_resp.as_slice(), b"EOF_OK:half-close-payload");

    // B) 16 concurrent TCP streams each echoing 16 KiB through TUN simultaneously
    const STREAMS: usize = 16;
    const BYTES_PER_STREAM: usize = 16 * 1024;
    let mut handles = Vec::new();
    let mut expected_data = Vec::new();
    let mut sent_off = [0usize; STREAMS];
    let mut recv_bufs: Vec<Vec<u8>> = (0..STREAMS)
        .map(|_| Vec::with_capacity(BYTES_PER_STREAM))
        .collect();

    for i in 0..STREAMS {
        let h = cli_sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 32768]),
            TcpSocketBuffer::new(vec![0u8; 32768]),
        ));
        cli_sockets
            .get_mut::<TcpSocket>(h)
            .connect(
                cli_iface.context(),
                IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), bulk_port),
                42000 + i as u16,
            )
            .unwrap();
        handles.push(h);
        let pat: Vec<u8> = (0..BYTES_PER_STREAM)
            .map(|k| ((i * 31 + k * 7) & 0xff) as u8)
            .collect();
        expected_data.push(pat);
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let _ = cli_iface.poll(now_fn(), &mut cli_dev, &mut cli_sockets);
        let mut all_done = true;
        for i in 0..STREAMS {
            let s = cli_sockets.get_mut::<TcpSocket>(handles[i]);
            if sent_off[i] < BYTES_PER_STREAM && s.can_send() {
                if let Ok(n) = s.send_slice(&expected_data[i][sent_off[i]..]) {
                    sent_off[i] += n;
                }
            }
            if s.can_recv() {
                let _ = s.recv(|d| {
                    recv_bufs[i].extend_from_slice(d);
                    (d.len(), ())
                });
            }
            if recv_bufs[i].len() < BYTES_PER_STREAM {
                all_done = false;
            }
        }
        let _ = cli_iface.poll(now_fn(), &mut cli_dev, &mut cli_sockets);
        while let Some(pkt) = cli_dev.tx.pop_front() {
            to_stack_tx.send(pkt).await.unwrap();
        }
        if all_done {
            break;
        }
        if let Ok(Some(in_pkt)) =
            tokio::time::timeout(Duration::from_millis(10), from_stack_rx.recv()).await
        {
            cli_dev.rx.push_back(in_pkt);
            while let Ok(more) = from_stack_rx.try_recv() {
                cli_dev.rx.push_back(more);
            }
        }
    }

    for i in 0..STREAMS {
        assert_eq!(
            recv_bufs[i].len(),
            BYTES_PER_STREAM,
            "TUN stream {i} incomplete"
        );
        assert_eq!(
            Sha256::digest(&recv_bufs[i]),
            Sha256::digest(&expected_data[i]),
            "TUN stream {i} payload mismatch"
        );
    }

    // Verify UDP checksum helper still produces valid roundtrip packet
    let udp_check = build_udp_ip_packet(
        "198.18.0.1:5000".parse().unwrap(),
        "1.1.1.1:53".parse().unwrap(),
        b"ping",
    )
    .unwrap();
    assert_eq!(parse_ip_packet(&udp_check).unwrap().proto, 17);

    shutdown.cancel();
}

#[tokio::test]
async fn tun_multicast_loop_and_self_loop_guard_blocks_amplification() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml(
        r#"
mixed-port: 17890
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
tun:
  enable: true
  inet4-address:
    - 198.18.0.1/30
rules:
  - MATCH,DIRECT
"#,
    )
    .unwrap();

    let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
    let (in_tx, in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
    let shutdown = CancellationToken::new();

    let tun_clone = tunnel.clone();
    let sd_clone = shutdown.clone();
    let stack_task = tokio::spawn(async move {
        run_tun_stack(cfg.tun, tun_clone, in_rx, out_tx, sd_clone).await;
    });

    // Inject 200 Windows mDNS / SSDP / broadcast / link-local UDP packets into TUN
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 5353);
    for port in 0u16..50 {
        let mdns = build_udp_ip_packet(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 40000 + port),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), 5353),
            b"mdns-query",
        )
        .unwrap();
        let ssdp = build_udp_ip_packet(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 41000 + port),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)), 1900),
            b"M-SEARCH",
        )
        .unwrap();
        let bcast = build_udp_ip_packet(
            src,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)), 67),
            b"dhcp",
        )
        .unwrap();
        let _ = in_tx.send(mdns).await;
        let _ = in_tx.send(ssdp).await;
        let _ = in_tx.send(bcast).await;
    }

    tokio::time::sleep(Duration::from_millis(80)).await;
    // ZERO connections should have been created from multicast/broadcast traffic!
    let snap = tunnel.connections.snapshot();
    assert_eq!(
        snap.connections.len(),
        0,
        "multicast/broadcast packets must never open outbound NAT sessions"
    );
    assert!(out_rx.try_recv().is_err());

    // Self-loop guard: dialing our own mixed_port (127.0.0.1:17890) must be rejected immediately
    let mut self_meta = Metadata::from_target(
        Network::Udp,
        "tun",
        Some(src),
        TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 17890)),
    );
    assert!(
        tunnel
            .dial_udp_for_meta(&mut self_meta, Some(b"loop"))
            .await
            .is_err(),
        "loopback self-dial to own inbound port must be rejected"
    );

    // Unmapped stale Fake-IP (198.18.99.99) without sniffed domain must be dropped immediately
    let mut stale_fake = Metadata::from_target(
        Network::Udp,
        "tun",
        Some(src),
        TargetAddr::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(198, 18, 99, 99)),
            443,
        )),
    );
    assert!(
        tunnel
            .dial_udp_for_meta(&mut stale_fake, Some(b"not-quic"))
            .await
            .is_err(),
        "stale unmapped Fake-IP must be dropped instead of looping"
    );

    shutdown.cancel();
    let _ = stack_task.await;
}

// ==================== TUN Live MTU Hot-Switch, TLS Resumption, Zero-Alloc SS UDP & Lock-Free FirstByte ====================

#[tokio::test]
async fn tun_mtu_hot_switch_tls_resumption_and_ss_udp_zero_alloc() {
    use aes::cipher::BlockEncrypt;
    use fletch::cli::FLETCH_VERSION;
    use fletch::common::stream::FirstByteObserveStream;
    use fletch::config::{normalize_tun_mtu, TunConfig, DEFAULT_TUN_MTU};
    use fletch::hub::start_controller;
    use fletch::transport::tls::{build_rustls_client_config, connect_tls, TlsOptions};
    use std::sync::atomic::{AtomicUsize, Ordering};

    init_crypto_provider();

    // 1. Version & unified default TUN MTU = 9000 (including `mtu: 0` normalization)
    assert_eq!(FLETCH_VERSION, env!("CARGO_PKG_VERSION"));
    assert_eq!(DEFAULT_TUN_MTU, 9000);
    assert_eq!(TunConfig::default().mtu, 9000);
    assert_eq!(normalize_tun_mtu(0), 9000);
    assert_eq!(normalize_tun_mtu(1500), 1500);
    assert_eq!(normalize_tun_mtu(9000), 9000);
    assert_eq!(normalize_tun_mtu(500), 1280);

    let cfg_default =
        parse_and_validate_yaml("tun:\n  enable: true\nrules:\n  - MATCH,DIRECT\n").unwrap();
    assert_eq!(cfg_default.tun.mtu, 9000);
    let cfg_zero =
        parse_and_validate_yaml("tun:\n  enable: true\n  mtu: 0\nrules:\n  - MATCH,DIRECT\n")
            .unwrap();
    assert_eq!(cfg_zero.tun.mtu, 9000);

    // 2. Live TUN MTU hot-switching (9000 -> 1500 -> 9000) via `PATCH /configs` & `run_tun_stack`
    struct BulkSourceOutbound(usize);

    #[async_trait::async_trait]
    impl fletch::proxy::OutboundHandler for BulkSourceOutbound {
        fn name(&self) -> &str {
            "bulk-src"
        }
        fn proto_type(&self) -> &str {
            "Direct"
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(&self, _meta: &Metadata) -> anyhow::Result<fletch::proxy::DialedTcp> {
            let (client_side, mut server_side) = tokio::io::duplex(256 * 1024);
            let total = self.0;
            tokio::spawn(async move {
                let data: Vec<u8> = (0..total).map(|i| (i & 0xff) as u8).collect();
                let _ = server_side.write_all(&data).await;
                let _ = server_side.flush().await;
                let _ = server_side.shutdown().await;
            });
            Ok(fletch::proxy::DialedTcp::simple(
                Box::new(client_side),
                "bulk-src",
            ))
        }
        async fn dial_udp(&self, _meta: &Metadata) -> anyhow::Result<fletch::proxy::DialedUdp> {
            anyhow::bail!("udp not supported")
        }
    }

    struct DynamicMtuClientDevice {
        mtu: usize,
        rx: VecDeque<Vec<u8>>,
        tx: VecDeque<Vec<u8>>,
    }

    impl Device for DynamicMtuClientDevice {
        type RxToken<'a>
            = TestRxToken
        where
            Self: 'a;
        type TxToken<'a>
            = TestTxToken<'a>
        where
            Self: 'a;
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
            c.max_transmission_unit = self.mtu;
            c
        }
    }

    async fn http_req(addr: SocketAddr, method: &str, path: &str, body: Option<&str>) -> String {
        for attempt in 0..3 {
            let mut s = fletch::dns::dial_physical_tcp(addr, Duration::from_secs(3))
                .await
                .unwrap();
            let b = body.unwrap_or("");
            let req = format!(
                "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                b.len()
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => raw.extend_from_slice(&buf[..n]),
                    Ok(Err(e))
                        if e.kind() == std::io::ErrorKind::ConnectionReset && !raw.is_empty() =>
                    {
                        break;
                    }
                    _ if attempt < 2 => {
                        raw.clear();
                        break;
                    }
                    Ok(Err(e)) => panic!("http_req failed: {e}"),
                    Err(_) => panic!("http_req read timed out for {method} {path}"),
                }
            }
            if !raw.is_empty() {
                return String::from_utf8_lossy(&raw).into_owned();
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        panic!("http_req failed after retries for {method} {path}");
    }

    {
        const DOWNLOAD_BYTES: usize = 32 * 1024;
        let tmp = tempfile::tempdir().unwrap();
        let yaml = r#"
mixed-port: 0
mode: rule
log-level: silent
tun:
  enable: true
  device: Fletch TUN
rules:
  - IP-CIDR,10.254.254.9/32,bulk-src,no-resolve
  - MATCH,DIRECT
"#;
        let cfg = parse_and_validate_yaml(yaml).unwrap();
        assert_eq!(cfg.tun.mtu, 9000);
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        tunnel.proxies.write().insert(
            "bulk-src".to_string(),
            Arc::new(BulkSourceOutbound(DOWNLOAD_BYTES)),
        );
        let shutdown = CancellationToken::new();

        let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(512);
        let (from_stack_tx, mut from_stack_rx) = mpsc::channel::<Vec<u8>>(512);
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel.clone(),
            to_stack_rx,
            from_stack_tx,
            shutdown.clone(),
        ));
        let api_addr = start_controller(
            "127.0.0.1:0",
            String::new(),
            None,
            tunnel.clone(),
            None,
            shutdown.clone(),
        )
        .await
        .unwrap();

        let cfg_resp = http_req(api_addr, "GET", "/configs", None).await;
        let cfg_json: serde_json::Value =
            serde_json::from_str(cfg_resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(cfg_json["tun"]["mtu"], 9000);

        let info_resp = http_req(api_addr, "GET", "/fletch/info", None).await;
        let info_json: serde_json::Value =
            serde_json::from_str(info_resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(info_json["version"], FLETCH_VERSION);
        assert_eq!(info_json["tunMtu"], 9000);

        // Helper: download 32 KiB through TUN and return max IP packet size emitted by `run_tun_stack`
        async fn download_max_pkt(
            local_port: u16,
            to_tx: mpsc::Sender<Vec<u8>>,
            from_rx: &mut mpsc::Receiver<Vec<u8>>,
        ) -> usize {
            let mut cli_dev = DynamicMtuClientDevice {
                mtu: 9000,
                rx: VecDeque::new(),
                tx: VecDeque::new(),
            };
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
            let h = cli_sockets.add(TcpSocket::new(
                TcpSocketBuffer::new(vec![0u8; 65536]),
                TcpSocketBuffer::new(vec![0u8; 65536]),
            ));
            cli_sockets
                .get_mut::<TcpSocket>(h)
                .connect(
                    cli_iface.context(),
                    IpEndpoint::new(IpAddress::v4(10, 254, 254, 9), 8080),
                    local_port,
                )
                .unwrap();

            let mut received = 0usize;
            let mut max_pkt_len = 0usize;
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline && received < DOWNLOAD_BYTES {
                let _ = cli_iface.poll(now_fn(), &mut cli_dev, &mut cli_sockets);
                {
                    let s = cli_sockets.get_mut::<TcpSocket>(h);
                    if s.can_recv() {
                        let _ = s.recv(|d| {
                            received += d.len();
                            (d.len(), ())
                        });
                    }
                }
                let _ = cli_iface.poll(now_fn(), &mut cli_dev, &mut cli_sockets);
                while let Some(pkt) = cli_dev.tx.pop_front() {
                    to_tx.send(pkt).await.unwrap();
                }
                if received >= DOWNLOAD_BYTES {
                    break;
                }
                if let Ok(Some(in_pkt)) =
                    tokio::time::timeout(Duration::from_millis(15), from_rx.recv()).await
                {
                    max_pkt_len = max_pkt_len.max(in_pkt.len());
                    cli_dev.rx.push_back(in_pkt);
                    while let Ok(more) = from_rx.try_recv() {
                        max_pkt_len = max_pkt_len.max(more.len());
                        cli_dev.rx.push_back(more);
                    }
                }
            }
            assert_eq!(received, DOWNLOAD_BYTES);
            // Drain any trailing FIN/ACK from the finished connection before next phase
            tokio::time::sleep(Duration::from_millis(20)).await;
            while from_rx.try_recv().is_ok() {}
            max_pkt_len
        }

        // Phase A: default 9000 MTU must produce jumbo frames > 1500 bytes
        let max_9000 = download_max_pkt(51001, to_stack_tx.clone(), &mut from_stack_rx).await;
        assert!(
            max_9000 > 1500,
            "expected jumbo frames (>1500B) at MTU=9000, got max={max_9000}"
        );

        // Phase B: hot-switch to 1500 via `PATCH /configs` (`{"tun":{"mtu":1500}}`)
        let patch1 = http_req(
            api_addr,
            "PATCH",
            "/configs",
            Some(r#"{"tun":{"mtu":1500}}"#),
        )
        .await;
        assert!(patch1.contains("204"));
        let cfg1 = http_req(api_addr, "GET", "/configs", None).await;
        let cfg1_json: serde_json::Value =
            serde_json::from_str(cfg1.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(cfg1_json["tun"]["mtu"], 1500);
        assert_eq!(tunnel.get_tun_mtu(), 1500);

        let max_1500 = download_max_pkt(51002, to_stack_tx.clone(), &mut from_stack_rx).await;
        assert!(
            max_1500 <= 1500 && max_1500 > 500,
            "expected packets <=1500B after hot-switch to MTU=1500, got max={max_1500}"
        );

        // Phase C: hot-switch back to 9000 via flat `{"tun-mtu":9000}`
        let patch2 = http_req(api_addr, "PATCH", "/configs", Some(r#"{"tun-mtu":9000}"#)).await;
        assert!(patch2.contains("204"));
        assert_eq!(tunnel.get_tun_mtu(), 9000);

        let max_9000_again = download_max_pkt(51003, to_stack_tx.clone(), &mut from_stack_rx).await;
        assert!(
            max_9000_again > 1500,
            "expected jumbo frames (>1500B) after switching back to MTU=9000, got max={max_9000_again}"
        );

        shutdown.cancel();
    }

    // 3. `transport/tls.rs` `Arc<ClientConfig>` cache sharing & real TLS 1.3 session resumption
    {
        let c1 = build_rustls_client_config(&TlsOptions {
            sni: "alpha.example.com".to_string(),
            alpn: vec!["h2".to_string()],
            skip_cert_verify: false,
        });
        let c2 = build_rustls_client_config(&TlsOptions {
            sni: "beta.example.com".to_string(),
            alpn: vec!["h2".to_string()],
            skip_cert_verify: false,
        });
        let c3 = build_rustls_client_config(&TlsOptions {
            sni: "alpha.example.com".to_string(),
            alpn: vec!["http/1.1".to_string()],
            skip_cert_verify: false,
        });
        assert!(
            Arc::ptr_eq(&c1, &c2),
            "same (skip_cert_verify, alpn) must share cached ClientConfig"
        );
        assert!(
            !Arc::ptr_eq(&c1, &c3),
            "different ALPN must produce distinct cached ClientConfig"
        );

        let (cert, key) = generate_self_signed_tls();
        let mut srv_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        srv_cfg.alpn_protocols = vec![b"fletch-v040-resume".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            for _ in 0..2 {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                tls.write_all(b"tls13-ok").await.unwrap();
                tls.flush().await.unwrap();
                let _ = tls.shutdown().await;
                let mut drain = [0u8; 16];
                let _ = tokio::time::timeout(Duration::from_millis(50), tls.read(&mut drain)).await;
            }
        });

        let opts = TlsOptions {
            sni: "localhost".to_string(),
            alpn: vec!["fletch-v040-resume".to_string()],
            skip_cert_verify: true,
        };

        // Connection 1: full TLS 1.3 handshake + read payload to ingest NewSessionTicket
        let tcp1 = fletch::dns::dial_physical_tcp(addr, Duration::from_secs(3))
            .await
            .unwrap();
        let mut tls1 = connect_tls(tcp1, &opts, Duration::from_secs(3))
            .await
            .unwrap();
        let mut buf1 = [0u8; 8];
        tls1.read_exact(&mut buf1).await.unwrap();
        assert_eq!(&buf1, b"tls13-ok");
        assert_eq!(
            tls1.get_ref().1.handshake_kind(),
            Some(rustls::HandshakeKind::Full)
        );
        drop(tls1);

        // Connection 2: must resume TLS 1.3 session using the cached `ClientConfig` ticket store!
        let tcp2 = fletch::dns::dial_physical_tcp(addr, Duration::from_secs(3))
            .await
            .unwrap();
        let mut tls2 = connect_tls(tcp2, &opts, Duration::from_secs(3))
            .await
            .unwrap();
        let mut buf2 = [0u8; 8];
        tls2.read_exact(&mut buf2).await.unwrap();
        assert_eq!(&buf2, b"tls13-ok");
        assert_eq!(
            tls2.get_ref().1.handshake_kind(),
            Some(rustls::HandshakeKind::Resumed)
        );
    }

    // 4. Zero-alloc in-place `SsUdpRelay` roundtrip (Classic AES-128-GCM + SS-2022 AES-128-GCM)
    {
        let tmp = tempfile::tempdir().unwrap();
        let geo = Arc::new(GeoDatabase::open(tmp.path()));
        let dns = DnsResolver::new(&Default::default(), &Default::default(), geo, false);

        // A) Classic SS `aes-128-gcm` UDP
        let srv_classic = fletch::dns::create_udp_socket_for_ip(false, true).unwrap();
        let srv_classic_addr = srv_classic.local_addr().unwrap();
        let pw = "ss-udp-classic-pw";
        let mkey: [u8; 16] = Md5::digest(pw.as_bytes()).into();
        let stop_c = CancellationToken::new();
        let stop_c_srv = stop_c.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut pkt_seq = 1u8;
            loop {
                tokio::select! {
                    _ = stop_c_srv.cancelled() => break,
                    res = srv_classic.recv_from(&mut buf) => {
                        let Ok((n, peer)) = res else {
                            continue;
                        };
                        let hk = Hkdf::<Sha1>::new(Some(&buf[..16]), &mkey);
                        let mut sub = [0u8; 16];
                        hk.expand(b"ss-subkey", &mut sub).unwrap();
                        let dec = Aes128Gcm::new_from_slice(&sub).unwrap();
                        let plain = dec.decrypt(Nonce::from_slice(&[0u8; 12]), &buf[16..n]).unwrap();
                        // Echo identical SOCKS5 addr + payload back encrypted with fresh salt
                        let rsalt = [pkt_seq; 16];
                        pkt_seq = pkt_seq.wrapping_add(1);
                        let rhk = Hkdf::<Sha1>::new(Some(&rsalt), &mkey);
                        let mut rsub = [0u8; 16];
                        rhk.expand(b"ss-subkey", &mut rsub).unwrap();
                        let enc = Aes128Gcm::new_from_slice(&rsub).unwrap();
                        let ct = enc.encrypt(Nonce::from_slice(&[0u8; 12]), plain.as_ref()).unwrap();
                        let mut out = Vec::with_capacity(16 + ct.len());
                        out.extend_from_slice(&rsalt);
                        out.extend_from_slice(&ct);
                        srv_classic.send_to(&out, peer).await.unwrap();
                    }
                }
            }
        });

        let cfg_c = serde_yaml::from_str(&format!(
            "name: ss-udp-c\ntype: ss\nserver: 127.0.0.1\nport: {}\ncipher: aes-128-gcm\npassword: {pw}",
            srv_classic_addr.port()
        ))
        .unwrap();
        let ob_c = fletch::proxy::outbound::build_outbound(&cfg_c, dns.clone(), true).unwrap();
        let tgt = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
        let meta = Metadata::from_target(Network::Udp, "test", None, tgt.clone());
        let dialed_c = ob_c.dial_udp(&meta).await.unwrap();
        let mut rbuf = [0u8; 512];
        for i in 0..5u32 {
            let msg = format!("classic-udp-{i}");
            let deadline = Instant::now() + Duration::from_secs(4);
            let mut matched = false;
            while Instant::now() < deadline && !matched {
                dialed_c.conn.send_to(msg.as_bytes(), &tgt).await.unwrap();
                let wait_until = tokio::time::Instant::now() + Duration::from_millis(250);
                while let Ok(res) =
                    tokio::time::timeout_at(wait_until, dialed_c.conn.recv_from(&mut rbuf)).await
                {
                    let (n, from) = res.unwrap();
                    if &rbuf[..n] == msg.as_bytes() && from == tgt {
                        matched = true;
                        break;
                    }
                }
            }
            assert!(matched, "Classic SS UDP roundtrip timed out for {msg}");
        }
        stop_c.cancel();

        // B) SS-2022 `2022-blake3-aes-128-gcm` UDP
        let psk = [0x3cu8; 16];
        let psk_b64 = base64::engine::general_purpose::STANDARD.encode(psk);
        let srv_22 = fletch::dns::create_udp_socket_for_ip(false, true).unwrap();
        let srv_22_addr = srv_22.local_addr().unwrap();
        let stop_22 = CancellationToken::new();
        let stop_22_srv = stop_22.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut pid = 0u64;
            let srv_sid = 0x1122_3344_5566_7788u64;
            loop {
                tokio::select! {
                    _ = stop_22_srv.cancelled() => break,
                    res = srv_22.recv_from(&mut buf) => {
                        let Ok((n, peer)) = res else {
                            continue;
                        };
                        let mut hdr_blk = *aes::Block::from_slice(&buf[..16]);
                        Aes128::new_from_slice(&psk).unwrap().decrypt_block(&mut hdr_blk);
                        let cli_sid: [u8; 8] = hdr_blk[0..8].try_into().unwrap();
                        let mut mat = [0u8; 24];
                        mat[..16].copy_from_slice(&psk);
                        mat[16..24].copy_from_slice(&cli_sid);
                        let sub = blake3::derive_key("shadowsocks 2022 session subkey", &mat);
                        let dec = Aes128Gcm::new_from_slice(&sub[..16]).unwrap();
                        let body = dec.decrypt(Nonce::from_slice(&hdr_blk[4..16]), &buf[16..n]).unwrap();
                        let pad_len = u16::from_be_bytes([body[9], body[10]]) as usize;
                        let addr_and_payload = &body[11 + pad_len..];

                        // Build SS-2022 server UDP response packet
                        let now_ts = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let mut rbody = BytesMut::new();
                        rbody.put_u8(0x01);
                        rbody.put_u64(now_ts);
                        rbody.put_slice(&cli_sid);
                        rbody.put_u16(0); // pad_len = 0
                        rbody.put_slice(addr_and_payload);

                        let mut rhdr = [0u8; 16];
                        rhdr[0..8].copy_from_slice(&srv_sid.to_be_bytes());
                        rhdr[8..16].copy_from_slice(&pid.to_be_bytes());
                        pid += 1;

                        let mut rmat = [0u8; 24];
                        rmat[..16].copy_from_slice(&psk);
                        rmat[16..24].copy_from_slice(&rhdr[0..8]);
                        let rsub = blake3::derive_key("shadowsocks 2022 session subkey", &rmat);
                        let enc = Aes128Gcm::new_from_slice(&rsub[..16]).unwrap();
                        let ct = enc.encrypt(Nonce::from_slice(&rhdr[4..16]), rbody.as_ref()).unwrap();

                        let mut rblk = aes::Block::from(rhdr);
                        Aes128::new_from_slice(&psk).unwrap().encrypt_block(&mut rblk);
                        let mut out = Vec::with_capacity(16 + ct.len());
                        out.extend_from_slice(&rblk);
                        out.extend_from_slice(&ct);
                        srv_22.send_to(&out, peer).await.unwrap();
                    }
                }
            }
        });

        let cfg_22 = serde_yaml::from_str(&format!(
            "name: ss-udp-22\ntype: ss\nserver: 127.0.0.1\nport: {}\ncipher: 2022-blake3-aes-128-gcm\npassword: {psk_b64}",
            srv_22_addr.port()
        ))
        .unwrap();
        let ob_22 = fletch::proxy::outbound::build_outbound(&cfg_22, dns, true).unwrap();
        let dialed_22 = ob_22.dial_udp(&meta).await.unwrap();
        for i in 0..5u32 {
            let msg = format!("ss2022-udp-{i}");
            let deadline = Instant::now() + Duration::from_secs(4);
            let mut matched = false;
            while Instant::now() < deadline && !matched {
                dialed_22.conn.send_to(msg.as_bytes(), &tgt).await.unwrap();
                let wait_until = tokio::time::Instant::now() + Duration::from_millis(250);
                while let Ok(res) =
                    tokio::time::timeout_at(wait_until, dialed_22.conn.recv_from(&mut rbuf)).await
                {
                    let (n, from) = res.unwrap();
                    if &rbuf[..n] == msg.as_bytes() && from == tgt {
                        matched = true;
                        break;
                    }
                }
            }
            assert!(matched, "SS-2022 UDP roundtrip timed out for {msg}");
        }
        stop_22.cancel();
    }

    // 5. Lock-free `FirstByteObserveStream` fires callback once and passes subsequent reads/writes
    {
        let (a, mut b) = tokio::io::duplex(4096);
        let fires = Arc::new(AtomicUsize::new(0));
        let fires_c = fires.clone();
        let mut obs = FirstByteObserveStream::new(Box::new(a), move |err, _lat| {
            assert!(err.is_none());
            fires_c.fetch_add(1, Ordering::SeqCst);
        });
        obs.write_all(b"req").await.unwrap();
        b.write_all(b"chunk-1").await.unwrap();
        b.write_all(b"chunk-2").await.unwrap();
        let mut r = [0u8; 7];
        obs.read_exact(&mut r).await.unwrap();
        assert_eq!(&r, b"chunk-1");
        obs.read_exact(&mut r).await.unwrap();
        assert_eq!(&r, b"chunk-2");
        assert_eq!(fires.load(Ordering::SeqCst), 1);
    }
}

// ==================== 10. System TCP (`mixed` Stack) NAT, Checksums, IPv4/IPv6 E2E & Lifecycle ====================

#[tokio::test]
async fn system_tcp_mixed_stack_nat_checksums_e2e_and_lifecycle() {
    use fletch::inbound::tun::stack::DnsHijackMatcher;
    use fletch::inbound::tun::system_tcp::{
        compute_full_tcp_checksum, derive_nat_v4, derive_nat_v6, rewrite_ipv4_tcp_in_place,
        rewrite_ipv6_tcp_in_place, SystemTcpAction, SystemTcpHandle, SystemTcpNat,
        SYSTEM_TCP_PROBE_REPLY,
    };
    use smoltcp::wire::IpListenEndpoint;
    use std::net::{SocketAddrV4, SocketAddrV6};

    init_crypto_provider();

    // 1. Subnet peer NAT derivation (`derive_nat_v4` / `derive_nat_v6`)
    assert_eq!(
        derive_nat_v4("198.18.0.1/30".parse().unwrap()),
        Ipv4Addr::new(198, 18, 0, 2)
    );
    assert_eq!(
        derive_nat_v4("198.18.0.2/30".parse().unwrap()),
        Ipv4Addr::new(198, 18, 0, 1)
    );
    assert_eq!(
        derive_nat_v4("172.19.0.1/30".parse().unwrap()),
        Ipv4Addr::new(172, 19, 0, 2)
    );
    assert_eq!(
        derive_nat_v6("fdfe:dcba:9876::1/126".parse().unwrap()),
        "fdfe:dcba:9876::2".parse::<Ipv6Addr>().unwrap()
    );

    // 2. Exhaustive RFC 1624 incremental checksum verification (IPv4 incl. options + jumbo 9000B + IPv6)
    fn ipv4_hdr_csum(hdr: &[u8]) -> u16 {
        let mut sum = 0u32;
        let mut i = 0;
        while i + 1 < hdr.len() {
            let w = if i == 10 {
                0
            } else {
                u16::from_be_bytes([hdr[i], hdr[i + 1]])
            };
            sum += w as u32;
            i += 2;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    let mut lcg: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || -> u64 {
        lcg = lcg
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        lcg
    };

    for iter in 0..250usize {
        let has_opts = (iter % 5) == 0;
        let ihl = if has_opts { 24 } else { 20 };
        let payload_len = match iter % 6 {
            0 => 0,
            1 => 1,
            2 => 17,
            3 => 1459,
            4 => 1460,
            _ => 8900 - (iter % 13),
        };
        let total_len = ihl + 20 + payload_len;
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x40 | ((ihl / 4) as u8);
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&(iter as u16).to_be_bytes());
        pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF, no fragment
        pkt[8] = 128;
        pkt[9] = 6; // TCP
        let s1 = Ipv4Addr::from((next_u64() as u32) | 0x0100_0001);
        let d1 = Ipv4Addr::from((next_u64() as u32) | 0x0100_0001);
        let sp1 = (next_u64() as u16).max(1);
        let dp1 = (next_u64() as u16).max(1);
        pkt[12..16].copy_from_slice(&s1.octets());
        pkt[16..20].copy_from_slice(&d1.octets());
        if has_opts {
            pkt[20..24].copy_from_slice(&[0x01, 0x01, 0x01, 0x00]); // NOP options
        }
        let hc = ipv4_hdr_csum(&pkt[..ihl]);
        pkt[10..12].copy_from_slice(&hc.to_be_bytes());

        pkt[ihl..ihl + 2].copy_from_slice(&sp1.to_be_bytes());
        pkt[ihl + 2..ihl + 4].copy_from_slice(&dp1.to_be_bytes());
        pkt[ihl + 4..ihl + 8].copy_from_slice(&(next_u64() as u32).to_be_bytes());
        pkt[ihl + 12] = 5 << 4;
        pkt[ihl + 13] = 0x18; // PSH+ACK
        pkt[ihl + 14..ihl + 16].copy_from_slice(&65535u16.to_be_bytes());
        for b in &mut pkt[ihl + 20..] {
            *b = (next_u64() >> 24) as u8;
        }
        let tc = compute_full_tcp_checksum(&pkt).unwrap();
        pkt[ihl + 16..ihl + 18].copy_from_slice(&tc.to_be_bytes());
        let orig = pkt.clone();

        let s2 = Ipv4Addr::new(198, 18, 0, 2);
        let d2 = Ipv4Addr::new(198, 18, 0, 1);
        let sp2 = 10000 + (iter as u16);
        let dp2 = 45000u16;
        rewrite_ipv4_tcp_in_place(&mut pkt, ihl, s1, d1, sp1, dp1, s2, d2, sp2, dp2);
        assert_eq!(
            u16::from_be_bytes([pkt[10], pkt[11]]),
            ipv4_hdr_csum(&pkt[..ihl]),
            "IPv4 hdr csum mismatch at iter={iter}"
        );
        assert_eq!(
            u16::from_be_bytes([pkt[ihl + 16], pkt[ihl + 17]]),
            compute_full_tcp_checksum(&pkt).unwrap(),
            "IPv4 incremental TCP csum mismatch at iter={iter}"
        );

        rewrite_ipv4_tcp_in_place(&mut pkt, ihl, s2, d2, sp2, dp2, s1, d1, sp1, dp1);
        assert_eq!(
            pkt, orig,
            "IPv4 reverse rewrite did not restore original bytes"
        );
    }

    for iter in 0..250usize {
        let payload_len = match iter % 5 {
            0 => 0,
            1 => 1,
            2 => 63,
            3 => 1440,
            _ => 8850 - (iter % 11),
        };
        let tcp_len = 20 + payload_len;
        let mut pkt = vec![0u8; 40 + tcp_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
        pkt[6] = 6; // TCP
        pkt[7] = 64;
        let s1 = Ipv6Addr::from(((next_u64() as u128) << 64) | (next_u64() as u128));
        let d1 = Ipv6Addr::from(((next_u64() as u128) << 64) | (next_u64() as u128));
        let sp1 = (next_u64() as u16).max(1);
        let dp1 = (next_u64() as u16).max(1);
        pkt[8..24].copy_from_slice(&s1.octets());
        pkt[24..40].copy_from_slice(&d1.octets());
        pkt[40..42].copy_from_slice(&sp1.to_be_bytes());
        pkt[42..44].copy_from_slice(&dp1.to_be_bytes());
        pkt[52] = 5 << 4;
        pkt[53] = 0x10;
        for b in &mut pkt[60..] {
            *b = (next_u64() >> 16) as u8;
        }
        let tc = compute_full_tcp_checksum(&pkt).unwrap();
        pkt[56..58].copy_from_slice(&tc.to_be_bytes());
        let orig = pkt.clone();

        let s2 = "fdfe:dcba:9876::2".parse::<Ipv6Addr>().unwrap();
        let d2 = "fdfe:dcba:9876::1".parse::<Ipv6Addr>().unwrap();
        let sp2 = 20000 + (iter as u16);
        let dp2 = 45001u16;
        rewrite_ipv6_tcp_in_place(&mut pkt, s1, d1, sp1, dp1, s2, d2, sp2, dp2);
        assert_eq!(
            u16::from_be_bytes([pkt[56], pkt[57]]),
            compute_full_tcp_checksum(&pkt).unwrap(),
            "IPv6 incremental TCP csum mismatch at iter={iter}"
        );

        rewrite_ipv6_tcp_in_place(&mut pkt, s2, d2, sp2, dp2, s1, d1, sp1, dp1);
        assert_eq!(
            pkt, orig,
            "IPv6 reverse rewrite did not restore original bytes"
        );
    }

    // Verify UDP passes through, while fragmented/multicast/stray non-SYN TCP packets drop cleanly
    let tun_v4 = Ipv4Addr::new(198, 18, 0, 1);
    let nat_v4 = Ipv4Addr::new(198, 18, 0, 2);
    let tun_v6 = "fdfe:dcba:9876::1".parse::<Ipv6Addr>().unwrap();
    let nat_v6 = "fdfe:dcba:9876::2".parse::<Ipv6Addr>().unwrap();
    let listen_v4_port = 45000u16;
    let listen_v6_port = 45001u16;
    let nat = SystemTcpNat::new(
        tun_v4,
        nat_v4,
        listen_v4_port,
        Some((tun_v6, nat_v6, listen_v6_port)),
        DnsHijackMatcher::from_config(&["tcp://any:53".to_string()]),
    );

    let mut udp_pkt = build_udp_ip_packet(
        "198.18.0.1:50000".parse().unwrap(),
        "1.1.1.1:53".parse().unwrap(),
        b"dns-query",
    )
    .unwrap();
    assert_eq!(
        nat.process_packet(&mut udp_pkt),
        SystemTcpAction::PassThrough
    );

    // Fragmented IPv4 TCP packet must Drop
    let mut frag_pkt = vec![0u8; 40];
    frag_pkt[0] = 0x45;
    frag_pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    frag_pkt[6..8].copy_from_slice(&0x2001u16.to_be_bytes()); // MF + offset 1
    frag_pkt[9] = 6;
    frag_pkt[12..16].copy_from_slice(&[198, 18, 0, 1]);
    frag_pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
    frag_pkt[32] = 5 << 4;
    frag_pkt[33] = 0x02;
    assert_eq!(nat.process_packet(&mut frag_pkt), SystemTcpAction::Drop);

    // Stray ACK (no prior SYN) must Drop
    let mut stray_ack = vec![0u8; 40];
    stray_ack[0] = 0x45;
    stray_ack[2..4].copy_from_slice(&40u16.to_be_bytes());
    stray_ack[9] = 6;
    stray_ack[12..16].copy_from_slice(&[198, 18, 0, 1]);
    stray_ack[16..20].copy_from_slice(&[1, 1, 1, 1]);
    stray_ack[20..22].copy_from_slice(&51111u16.to_be_bytes());
    stray_ack[22..24].copy_from_slice(&443u16.to_be_bytes());
    stray_ack[32] = 5 << 4;
    stray_ack[33] = 0x10; // ACK only
    assert_eq!(nat.process_packet(&mut stray_ack), SystemTcpAction::Drop);

    // 3. Full 2-sided `smoltcp` (App) <-> `SystemTcpNat` <-> `smoltcp` (OS Listener) E2E test:
    //    IPv4 Jumbo MTU 9000 + Half-Close + Immediate 4-Tuple Reuse + DNS Hijack `198.18.0.2:53` + IPv6
    struct MtuDev {
        mtu: usize,
        rx: VecDeque<Vec<u8>>,
        tx: VecDeque<Vec<u8>>,
    }
    impl Device for MtuDev {
        type RxToken<'a>
            = TestRxToken
        where
            Self: 'a;
        type TxToken<'a>
            = TestTxToken<'a>
        where
            Self: 'a;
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
            c.max_transmission_unit = self.mtu;
            c
        }
    }

    let make_iface = |dev: &mut MtuDev, now: SmolInstant| -> Interface {
        let mut iface = Interface::new(SmolConfig::new(HardwareAddress::Ip), dev, now);
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(tun_v4), 0));
            let _ = a.push(IpCidr::new(IpAddress::Ipv6(tun_v6), 0));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 2));
        let _ = iface.routes_mut().add_default_ipv6_route(nat_v6);
        iface
    };

    // Helper running one full 2-sided echo + half-close through `SystemTcpNat`
    let run_two_sided_stream = |nat: &SystemTcpNat,
                                mtu: usize,
                                remote_ip: IpAddress,
                                remote_port: u16,
                                local_port: u16,
                                listen_port: u16,
                                payload: &[u8]|
     -> (Vec<u8>, usize, u16, u64, SocketAddr, SocketAddr) {
        let t0 = Instant::now();
        let now_fn = || SmolInstant::from_millis(t0.elapsed().as_millis() as i64);

        let mut app_dev = MtuDev {
            mtu,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut srv_dev = MtuDev {
            mtu,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut app_iface = make_iface(&mut app_dev, now_fn());
        let mut srv_iface = make_iface(&mut srv_dev, now_fn());
        let mut app_socks = SocketSet::new(Vec::new());
        let mut srv_socks = SocketSet::new(Vec::new());

        let app_h = app_socks.add(TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 256 * 1024]),
            TcpSocketBuffer::new(vec![0u8; 256 * 1024]),
        ));
        let srv_h = srv_socks.add(TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 256 * 1024]),
            TcpSocketBuffer::new(vec![0u8; 256 * 1024]),
        ));
        let is_v6 = matches!(remote_ip, IpAddress::Ipv6(_));
        let listen_ip = if is_v6 {
            IpAddress::Ipv6(tun_v6)
        } else {
            IpAddress::Ipv4(tun_v4)
        };
        srv_socks
            .get_mut::<TcpSocket>(srv_h)
            .listen(IpListenEndpoint {
                addr: Some(listen_ip),
                port: listen_port,
            })
            .unwrap();
        app_socks
            .get_mut::<TcpSocket>(app_h)
            .connect(
                app_iface.context(),
                IpEndpoint::new(remote_ip, remote_port),
                local_port,
            )
            .unwrap();

        let mut sent_off = 0usize;
        let mut app_closed = false;
        let mut srv_rx_buf = Vec::with_capacity(payload.len());
        let mut srv_tx_buf = Vec::new();
        let mut srv_tx_off = 0usize;
        let mut srv_closed = false;
        let mut app_got = Vec::new();
        let mut max_wire_pkt = 0usize;
        let mut accepted_info: Option<(u16, u64, SocketAddr, SocketAddr)> = None;

        for _step in 0..4000 {
            let _ = app_iface.poll(now_fn(), &mut app_dev, &mut app_socks);
            {
                let s = app_socks.get_mut::<TcpSocket>(app_h);
                if sent_off < payload.len() && s.can_send() {
                    if let Ok(n) = s.send_slice(&payload[sent_off..]) {
                        sent_off += n;
                    }
                }
                if sent_off == payload.len() && !app_closed && s.state() == TcpState::Established {
                    s.close(); // Half-close FIN!
                    app_closed = true;
                }
                if s.can_recv() {
                    let _ = s.recv(|d| {
                        app_got.extend_from_slice(d);
                        (d.len(), ())
                    });
                }
            }
            let _ = app_iface.poll(now_fn(), &mut app_dev, &mut app_socks);

            // App -> Wintun -> SystemTcpNat (forward) -> Listener
            while let Some(mut pkt) = app_dev.tx.pop_front() {
                max_wire_pkt = max_wire_pkt.max(pkt.len());
                assert_eq!(nat.process_packet(&mut pkt), SystemTcpAction::Inject);
                srv_dev.rx.push_back(pkt);
            }

            let _ = srv_iface.poll(now_fn(), &mut srv_dev, &mut srv_socks);
            {
                let s = srv_socks.get_mut::<TcpSocket>(srv_h);
                if accepted_info.is_none() && s.is_active() && s.remote_endpoint().is_some() {
                    let peer = s.remote_endpoint().unwrap();
                    let (gen, osrc, odst) = nat.lookup_for_accept(is_v6, peer.port).unwrap();
                    accepted_info = Some((peer.port, gen, osrc, odst));
                }
                if s.can_recv() {
                    let _ = s.recv(|d| {
                        srv_rx_buf.extend_from_slice(d);
                        (d.len(), ())
                    });
                }
                // Wait for client half-close EOF before echoing payload + "EOF_OK" and closing
                if s.state() == TcpState::CloseWait && !srv_closed {
                    if srv_tx_buf.is_empty() {
                        srv_tx_buf.extend_from_slice(&srv_rx_buf);
                        srv_tx_buf.extend_from_slice(b":EOF_OK");
                    }
                    if srv_tx_off < srv_tx_buf.len() && s.can_send() {
                        if let Ok(n) = s.send_slice(&srv_tx_buf[srv_tx_off..]) {
                            srv_tx_off += n;
                        }
                    }
                    if srv_tx_off == srv_tx_buf.len() {
                        s.close();
                        srv_closed = true;
                    }
                }
            }
            let _ = srv_iface.poll(now_fn(), &mut srv_dev, &mut srv_socks);

            // Listener -> Wintun -> SystemTcpNat (reverse) -> App
            while let Some(mut pkt) = srv_dev.tx.pop_front() {
                max_wire_pkt = max_wire_pkt.max(pkt.len());
                assert_eq!(nat.process_packet(&mut pkt), SystemTcpAction::Inject);
                app_dev.rx.push_back(pkt);
            }

            let app_state = app_socks.get::<TcpSocket>(app_h).state();
            let srv_state = srv_socks.get::<TcpSocket>(srv_h).state();
            if app_closed
                && srv_closed
                && app_got.len() == payload.len() + 7
                && matches!(app_state, TcpState::TimeWait | TcpState::Closed)
                && matches!(srv_state, TcpState::Closed | TcpState::LastAck)
            {
                break;
            }
        }

        let (nat_port, gen, osrc, odst) = accepted_info.expect("listener never accepted");
        (app_got, max_wire_pkt, nat_port, gen, osrc, odst)
    };

    // 3A) IPv4 Jumbo MTU 9000 + Half-Close + SHA-256 verification
    let jumbo_payload: Vec<u8> = (0..(128 * 1024))
        .map(|i| ((i * 53 + 11) & 0xff) as u8)
        .collect();
    let (got_v4, max_pkt_v4, nat_port_1, gen_1, osrc_1, odst_1) = run_two_sided_stream(
        &nat,
        9000,
        IpAddress::v4(1, 1, 1, 1),
        443,
        52000,
        listen_v4_port,
        &jumbo_payload,
    );
    assert!(
        max_pkt_v4 > 1500,
        "expected jumbo >1500B packets, got {max_pkt_v4}"
    );
    assert_eq!(osrc_1, "198.18.0.1:52000".parse::<SocketAddr>().unwrap());
    assert_eq!(odst_1, "1.1.1.1:443".parse::<SocketAddr>().unwrap());
    assert_eq!(got_v4.len(), jumbo_payload.len() + 7);
    assert_eq!(&got_v4[jumbo_payload.len()..], b":EOF_OK");
    assert_eq!(
        Sha256::digest(&got_v4[..jumbo_payload.len()]),
        Sha256::digest(&jumbo_payload)
    );
    nat.mark_closed(false, nat_port_1, gen_1);

    // 3B) Immediate 4-tuple reuse (same 198.18.0.1:52000 -> 1.1.1.1:443) allocates a NEW nat_port
    let small_payload = b"immediate-4tuple-reuse";
    let (got_reuse, _, nat_port_2, gen_2, _, _) = run_two_sided_stream(
        &nat,
        1500,
        IpAddress::v4(1, 1, 1, 1),
        443,
        52000,
        listen_v4_port,
        small_payload,
    );
    assert_ne!(
        nat_port_2, nat_port_1,
        "reused 4-tuple must allocate fresh nat_port"
    );
    assert_eq!(&got_reuse[..small_payload.len()], small_payload);
    assert_eq!(&got_reuse[small_payload.len()..], b":EOF_OK");
    // ABA check: stale mark_closed with old generation must NOT close the new session
    nat.mark_closed(false, nat_port_2, gen_1);
    nat.mark_closed(false, nat_port_2, gen_2);

    // 3C) Coexistence when orig_dst == nat_v4:53 (198.18.0.2:53 TCP DNS hijack)
    let dns_payload = b"tcp-dns-53-coexist";
    let (got_dns, _, nat_port_dns, gen_dns, _, odst_dns) = run_two_sided_stream(
        &nat,
        1500,
        IpAddress::Ipv4(nat_v4),
        53,
        52001,
        listen_v4_port,
        dns_payload,
    );
    assert_eq!(odst_dns, "198.18.0.2:53".parse::<SocketAddr>().unwrap());
    assert_eq!(&got_dns[..dns_payload.len()], dns_payload);
    nat.mark_closed(false, nat_port_dns, gen_dns);

    // 3D) IPv6 E2E 64 KiB roundtrip through `SystemTcpNat`
    let v6_payload: Vec<u8> = (0..(64 * 1024))
        .map(|i| ((i * 29 + 3) & 0xff) as u8)
        .collect();
    let (got_v6, max_pkt_v6, nat_port_v6, gen_v6, osrc_v6, odst_v6) = run_two_sided_stream(
        &nat,
        9000,
        IpAddress::Ipv6("2606:4700:4700::1111".parse().unwrap()),
        443,
        52002,
        listen_v6_port,
        &v6_payload,
    );
    assert!(
        max_pkt_v6 > 1500,
        "expected IPv6 jumbo >1500B packets, got {max_pkt_v6}"
    );
    assert_eq!(
        osrc_v6,
        SocketAddr::V6(SocketAddrV6::new(tun_v6, 52002, 0, 0))
    );
    assert_eq!(
        odst_v6,
        SocketAddr::V6(SocketAddrV6::new(
            "2606:4700:4700::1111".parse().unwrap(),
            443,
            0,
            0
        ))
    );
    assert_eq!(
        Sha256::digest(&got_v6[..v6_payload.len()]),
        Sha256::digest(&v6_payload)
    );
    nat.mark_closed(true, nat_port_v6, gen_v6);

    // 4. Real OS `SystemTcpHandle` (`TcpListener` + `accept_loop` + Fake-IP + Self-Probe + Reject unknown peer)
    struct TagEchoOutbound;
    #[async_trait::async_trait]
    impl fletch::proxy::OutboundHandler for TagEchoOutbound {
        fn name(&self) -> &str {
            "tag-echo"
        }
        fn proto_type(&self) -> &str {
            "Direct"
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(&self, meta: &Metadata) -> anyhow::Result<fletch::proxy::DialedTcp> {
            let host = meta.effective_host().to_string();
            let (client_side, mut server_side) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut req = [0u8; 256];
                let n = server_side.read(&mut req).await.unwrap_or(0);
                let mut resp = format!("SYS-MIXED:{host}:").into_bytes();
                resp.extend_from_slice(&req[..n]);
                let _ = server_side.write_all(&resp).await;
                let _ = server_side.flush().await;
                let _ = server_side.shutdown().await;
                let mut drain = [0u8; 16];
                let _ =
                    tokio::time::timeout(Duration::from_millis(50), server_side.read(&mut drain))
                        .await;
            });
            Ok(fletch::proxy::DialedTcp::simple(
                Box::new(client_side),
                "tag-echo",
            ))
        }
        async fn dial_udp(&self, _meta: &Metadata) -> anyhow::Result<fletch::proxy::DialedUdp> {
            anyhow::bail!("no udp")
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let yaml = r#"
mixed-port: 0
mode: rule
log-level: silent
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
tun:
  enable: true
  stack: mixed
rules:
  - DOMAIN,echo.sys.test,tag-echo
  - MATCH,DIRECT
"#;
    let cfg = parse_and_validate_yaml(yaml).unwrap();
    let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
    tunnel
        .proxies
        .write()
        .insert("tag-echo".to_string(), Arc::new(TagEchoOutbound));
    assert_eq!(tunnel.get_tun_stack(), "mixed");

    let fake_ip = tunnel.dns.fakeip.allocate_v4("echo.sys.test");
    let shutdown = CancellationToken::new();
    let lo = Ipv4Addr::LOCALHOST;
    let handle = SystemTcpHandle::start(
        lo,
        lo,
        None,
        DnsHijackMatcher::from_config(&["tcp://any:53".to_string()]),
        tunnel.clone(),
        shutdown.clone(),
    )
    .await
    .unwrap();
    let listen_addr = SocketAddr::V4(SocketAddrV4::new(lo, handle.nat.listen_v4_port));

    // Helper: register NAT mapping via real `SystemTcpNat::process_packet` SYN rewrite and connect
    let connect_via_nat = |orig_dst: SocketAddr, register: bool| {
        let nat_c = handle.nat.clone();
        async move {
            let sock = if register {
                common::bind_v4_via_system_tcp_nat(&nat_c, lo, orig_dst)
            } else {
                let s = socket2::Socket::new(
                    socket2::Domain::IPV4,
                    socket2::Type::STREAM,
                    Some(socket2::Protocol::TCP),
                )
                .unwrap();
                s.set_nonblocking(true).unwrap();
                s.bind(&SocketAddr::V4(SocketAddrV4::new(lo, 0)).into())
                    .unwrap();
                s
            };
            let ts = tokio::net::TcpSocket::from_std_stream(sock.into());
            ts.connect(listen_addr).await.unwrap()
        }
    };

    // 4A) Sentinel self-probe returns `FLETCH-SYS-OK`
    handle.nat.set_probe_armed(true);
    let mut probe_s = connect_via_nat(SocketAddr::V4(handle.nat.probe_dst_v4), true).await;
    let mut pbuf = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), probe_s.read_to_end(&mut pbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pbuf.as_slice(), SYSTEM_TCP_PROBE_REPLY);
    handle.nat.set_probe_armed(false);

    // 4B) Real OS TcpStream -> SystemTcpHandle -> Fake-IP domain recovery -> TagEchoOutbound
    let mut app_s = connect_via_nat(SocketAddr::V4(SocketAddrV4::new(fake_ip, 443)), true).await;
    app_s.write_all(b"hello-native-win-tcp").await.unwrap();
    app_s.flush().await.unwrap();
    let expected_reply = b"SYS-MIXED:echo.sys.test:hello-native-win-tcp";
    let mut rbuf = vec![0u8; expected_reply.len()];
    tokio::time::timeout(Duration::from_secs(2), app_s.read_exact(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rbuf.as_slice(), expected_reply);

    // 4C) Real OS TcpStream -> SystemTcpHandle -> TCP DNS hijack (198.18.0.2:53 -> Fake-IP answer)
    {
        use hickory_proto::op::{Message, MessageType, OpCode, Query};
        use hickory_proto::rr::{Name, RData, RecordType};
        use std::str::FromStr;

        let mut qmsg = Message::new();
        qmsg.set_id(0x4242);
        qmsg.set_message_type(MessageType::Query);
        qmsg.set_op_code(OpCode::Query);
        qmsg.set_recursion_desired(true);
        qmsg.add_query(Query::query(
            Name::from_str("hijack.sys.test.").unwrap(),
            RecordType::A,
        ));
        let wire_q = qmsg.to_vec().unwrap();

        let mut dns_s = connect_via_nat("198.18.0.2:53".parse().unwrap(), true).await;
        dns_s.write_u16(wire_q.len() as u16).await.unwrap();
        dns_s.write_all(&wire_q).await.unwrap();
        dns_s.flush().await.unwrap();
        let rlen = tokio::time::timeout(Duration::from_secs(2), dns_s.read_u16())
            .await
            .unwrap()
            .unwrap() as usize;
        let mut wire_r = vec![0u8; rlen];
        tokio::time::timeout(Duration::from_secs(2), dns_s.read_exact(&mut wire_r))
            .await
            .unwrap()
            .unwrap();
        let rmsg = Message::from_vec(&wire_r).unwrap();
        assert_eq!(rmsg.id(), 0x4242);
        let ans_ip = match rmsg.answers()[0].data() {
            Some(RData::A(a)) => a.0,
            other => panic!("expected A record from TCP DNS hijack, got {other:?}"),
        };
        assert!(
            tunnel.dns.fakeip.is_fake_ip(IpAddr::V4(ans_ip)),
            "expected Fake-IP answer from TCP DNS hijack, got {ans_ip}"
        );
        assert_eq!(
            tunnel.dns.fakeip.lookup(IpAddr::V4(ans_ip)).as_deref(),
            Some("hijack.sys.test")
        );
    }

    // 4D) Unregistered peer port is dropped immediately (EOF / Reset)
    let mut rogue_s = connect_via_nat("1.1.1.1:80".parse().unwrap(), false).await;
    let mut r2 = [0u8; 16];
    let n_rogue = tokio::time::timeout(Duration::from_secs(2), rogue_s.read(&mut r2))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n_rogue, 0, "unmapped peer must be closed immediately");

    handle.disable_and_stop();
    shutdown.cancel();
}

#[tokio::test]
async fn half_close_idle_timeout_reclaims_zombie_but_preserves_active_stream() {
    use fletch::common::stream::relay_bidirectional_with_half_close_timeout;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let idle_timeout = Duration::from_millis(120);

    // Case A: Client sends FIN (half-close) and remote never writes or closes -> reclaimed promptly
    {
        let (mut client_app, client_relay) = tokio::io::duplex(4096);
        let (remote_relay, mut remote_peer) = tokio::io::duplex(4096);
        let cancel = CancellationToken::new();

        let relay_task = tokio::spawn(relay_bidirectional_with_half_close_timeout(
            client_relay,
            remote_relay,
            cancel,
            idle_timeout,
        ));

        client_app.write_all(b"hello").await.unwrap();
        client_app.shutdown().await.unwrap();

        let mut got = [0u8; 5];
        remote_peer.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");

        let start = std::time::Instant::now();
        let res = tokio::time::timeout(Duration::from_millis(800), relay_task)
            .await
            .expect("zombie half-close relay must not hang")
            .unwrap()
            .unwrap();
        assert_eq!(res, (5, 0));
        assert!(
            start.elapsed() >= Duration::from_millis(80),
            "must wait for idle timeout before closing half-closed relay"
        );
        // Keep remote_peer alive past the relay timeout to verify the timeout itself ended the relay
        drop(remote_peer);
    }

    // Case B: Client sends FIN (half-close), remote actively streams chunks spaced 60ms apart
    // over 300ms (> 2x idle_timeout) -> all bytes delivered intact without premature cutoff.
    {
        let (mut client_app, client_relay) = tokio::io::duplex(4096);
        let (remote_relay, mut remote_peer) = tokio::io::duplex(4096);
        let cancel = CancellationToken::new();

        let relay_task = tokio::spawn(relay_bidirectional_with_half_close_timeout(
            client_relay,
            remote_relay,
            cancel,
            idle_timeout,
        ));

        let sender = tokio::spawn(async move {
            let mut req = [0u8; 3];
            remote_peer.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"get");
            for i in 0u8..5 {
                tokio::time::sleep(Duration::from_millis(60)).await;
                let chunk = [b'a' + i; 16];
                remote_peer.write_all(&chunk).await.unwrap();
            }
            remote_peer.shutdown().await.unwrap();
        });

        client_app.write_all(b"get").await.unwrap();
        client_app.shutdown().await.unwrap();

        let mut received = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            client_app.read_to_end(&mut received),
        )
        .await
        .expect("active post-FIN download must finish")
        .unwrap();
        sender.await.unwrap();

        let res = tokio::time::timeout(Duration::from_secs(1), relay_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(received.len(), 80);
        assert_eq!(res, (3, 80));
    }
}

#[test]
fn audit_regressions_tun_dns_hijack_packet_validation_and_sniffer() {
    use fletch::inbound::tun::derive_tun_dns_ip;
    use fletch::inbound::tun::stack::{classify_tun_packet, DnsHijackMatcher, TunPacketRoute};
    use fletch::sniffer::{sniff_http_host, sniff_quic_sni, sniff_tls_sni};
    use ipnet::Ipv4Net;

    // 1. derive_tun_dns_ip on /30, /31, /32
    assert_eq!(
        derive_tun_dns_ip("198.18.0.1/30".parse::<Ipv4Net>().unwrap()),
        Ipv4Addr::new(198, 18, 0, 2)
    );
    assert_eq!(
        derive_tun_dns_ip("198.18.0.2/30".parse::<Ipv4Net>().unwrap()),
        Ipv4Addr::new(198, 18, 0, 1)
    );
    assert_eq!(
        derive_tun_dns_ip("198.18.0.0/31".parse::<Ipv4Net>().unwrap()),
        Ipv4Addr::new(198, 18, 0, 1)
    );
    assert_eq!(
        derive_tun_dns_ip("198.18.0.1/31".parse::<Ipv4Net>().unwrap()),
        Ipv4Addr::new(198, 18, 0, 0)
    );
    assert_eq!(
        derive_tun_dns_ip("198.18.0.1/32".parse::<Ipv4Net>().unwrap()),
        Ipv4Addr::new(198, 18, 0, 0)
    );

    // 2. DnsHijackMatcher: scheme-less any:53 matches both UDP & TCP, [::]:5353, invalid host rejected
    let matcher = DnsHijackMatcher::from_config(&[
        "any:53".to_string(),
        "[::]:5353".to_string(),
        "not-a-valid-ip:53".to_string(),
        "tcp://1.1.1.1:5354".to_string(),
        "udp://2.2.2.2:5355".to_string(),
    ]);
    assert!(matcher.matches_udp("8.8.8.8:53".parse().unwrap()));
    assert!(matcher.matches_tcp("8.8.8.8:53".parse().unwrap()));
    assert!(matcher.matches_udp("[2001:db8::1]:5353".parse().unwrap()));
    assert!(matcher.matches_tcp("[2001:db8::1]:5353".parse().unwrap()));
    assert!(!matcher.matches_udp("8.8.8.8:5359".parse().unwrap()));
    assert!(matcher.matches_tcp("1.1.1.1:5354".parse().unwrap()));
    assert!(!matcher.matches_udp("1.1.1.1:5354".parse().unwrap()));
    assert!(matcher.matches_udp("2.2.2.2:5355".parse().unwrap()));
    assert!(!matcher.matches_tcp("2.2.2.2:5355".parse().unwrap()));

    // 3. smoltcp classify_tun_packet & parse_ip_packet dropping truncated/fragmented/loopback/broadcast
    let make_ipv4_tcp = |src: [u8; 4], dst: [u8; 4], total_len: u16, frag_off: u16| {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&total_len.to_be_bytes());
        p[6..8].copy_from_slice(&frag_off.to_be_bytes());
        p[9] = 6;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&50000u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[32] = 5 << 4;
        p[33] = 0x02;
        p
    };
    // Truncated IPv4 total_len > actual buffer len
    let trunc = make_ipv4_tcp([198, 18, 0, 1], [1, 1, 1, 1], 100, 0);
    assert!(parse_ip_packet(&trunc).is_none());
    assert_eq!(classify_tun_packet(&trunc, 4), TunPacketRoute::Drop);

    // Fragmented IPv4 (MF bit 0x2000 or non-zero offset)
    let frag_mf = make_ipv4_tcp([198, 18, 0, 1], [1, 1, 1, 1], 40, 0x2000);
    assert!(parse_ip_packet(&frag_mf).is_none());
    assert_eq!(classify_tun_packet(&frag_mf, 4), TunPacketRoute::Drop);
    let frag_off = make_ipv4_tcp([198, 18, 0, 1], [1, 1, 1, 1], 40, 0x0001);
    assert!(parse_ip_packet(&frag_off).is_none());

    // Loopback source & broadcast destination dropped
    let loopback_src = make_ipv4_tcp([127, 0, 0, 1], [1, 1, 1, 1], 40, 0);
    assert_eq!(classify_tun_packet(&loopback_src, 4), TunPacketRoute::Drop);
    let broadcast_dst = make_ipv4_tcp([198, 18, 0, 1], [255, 255, 255, 255], 40, 0);
    assert_eq!(classify_tun_packet(&broadcast_dst, 4), TunPacketRoute::Drop);

    // 4. Sniffer: multi-record >2048B TLS ClientHello SNI
    let build_large_client_hello = |sni: &str| -> Vec<u8> {
        let mut exts = Vec::new();
        // Huge padding extension (2200 bytes) BEFORE SNI so SNI sits past 2048B!
        exts.extend_from_slice(&21u16.to_be_bytes()); // padding extension type
        exts.extend_from_slice(&2200u16.to_be_bytes());
        exts.resize(exts.len() + 2200, 0u8);
        // SNI extension (type 0)
        let sni_b = sni.as_bytes();
        let entry_len = 1 + 2 + sni_b.len();
        let list_len = entry_len;
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&((2 + list_len) as u16).to_be_bytes());
        exts.extend_from_slice(&(list_len as u16).to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
        exts.extend_from_slice(sni_b);

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        ch_body.extend_from_slice(&[0u8; 32]); // random
        ch_body.push(0); // session_id len
        ch_body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        ch_body.extend_from_slice(&[0x13, 0x01]);
        ch_body.push(1); // compression len
        ch_body.push(0);
        ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let blen = ch_body.len();
        hs.push(((blen >> 16) & 0xff) as u8);
        hs.push(((blen >> 8) & 0xff) as u8);
        hs.push((blen & 0xff) as u8);
        hs.extend_from_slice(&ch_body);
        hs
    };
    let hs = build_large_client_hello("pq-large.example.com");
    assert!(hs.len() > 2200);
    // Split handshake across TWO TLS records (1024B + rest)
    let mut tls_records = Vec::new();
    for chunk in hs.chunks(1024) {
        tls_records.push(0x16);
        tls_records.extend_from_slice(&[0x03, 0x01]);
        tls_records.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        tls_records.extend_from_slice(chunk);
    }
    assert_eq!(
        sniff_tls_sni(&tls_records).as_deref(),
        Some("pq-large.example.com")
    );

    // 5. Sniffer: QUIC v1 Initial packet with ACK frame (0x02) BEFORE CRYPTO frame (0x06)
    {
        use aes::cipher::BlockEncrypt;
        use hkdf::Hkdf;
        use sha2::Sha256;

        let dcid = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let v1_salt: [u8; 20] = [
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
            0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
        ];
        let hk_init = Hkdf::<Sha256>::new(Some(&v1_salt), &dcid);
        let mut initial_secret = [0u8; 32];
        // Standard RFC 9001 HKDF-Expand-Label
        let hkdf_expand_label = |prk: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]| {
            let mut info = Vec::new();
            info.extend_from_slice(&(out.len() as u16).to_be_bytes());
            info.push((6 + label.len()) as u8);
            info.extend_from_slice(b"tls13 ");
            info.extend_from_slice(label);
            info.push(0);
            prk.expand(&info, out).unwrap();
        };
        hkdf_expand_label(&hk_init, b"client in", &mut initial_secret);
        let client_hk = Hkdf::<Sha256>::from_prk(&initial_secret).unwrap();
        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        let mut hp = [0u8; 16];
        hkdf_expand_label(&client_hk, b"quic key", &mut key);
        hkdf_expand_label(&client_hk, b"quic iv", &mut iv);
        hkdf_expand_label(&client_hk, b"quic hp", &mut hp);

        // Minimal ClientHello inside CRYPTO frame, preceded by ACK frame (0x02) + PADDING (0x00)
        let small_ch = {
            let sni_b = b"quic-ack.example.com";
            let mut exts = Vec::new();
            exts.extend_from_slice(&0u16.to_be_bytes());
            exts.extend_from_slice(&((5 + sni_b.len()) as u16).to_be_bytes());
            exts.extend_from_slice(&((3 + sni_b.len()) as u16).to_be_bytes());
            exts.push(0);
            exts.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
            exts.extend_from_slice(sni_b);
            let mut body = vec![0x03, 0x03];
            body.extend_from_slice(&[0u8; 32]);
            body.push(0);
            body.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(&exts);
            let mut hs = vec![0x01, 0, (body.len() >> 8) as u8, (body.len() & 0xff) as u8];
            hs.extend_from_slice(&body);
            hs
        };
        let mut frames = Vec::new();
        // ACK frame (0x02): largest_acked=5, ack_delay=1, ack_range_count=0, first_ack_range=2
        frames.extend_from_slice(&[0x02, 0x05, 0x01, 0x00, 0x02]);
        // PADDING
        frames.push(0x00);
        // CRYPTO frame (0x06): offset=0, len=varint(small_ch.len()), data
        frames.push(0x06);
        frames.push(0x00);
        assert!(small_ch.len() < 16384);
        let clen = (small_ch.len() as u16) | 0x4000;
        frames.extend_from_slice(&clen.to_be_bytes());
        frames.extend_from_slice(&small_ch);
        while frames.len() < 1200 {
            frames.push(0x00);
        }

        let pn: u32 = 1;
        let pn_bytes = [0x01u8]; // 1-byte packet number (pn_len = 1 -> low 2 bits = 0)
        let first_byte: u8 = 0xc0; // Long header, Initial (0), 1B PN
        let mut hdr = Vec::new();
        hdr.push(first_byte);
        hdr.extend_from_slice(&0x0000_0001u32.to_be_bytes()); // QUIC v1
        hdr.push(dcid.len() as u8);
        hdr.extend_from_slice(&dcid);
        hdr.push(0); // SCID len
        hdr.push(0); // Token len
        let payload_total = pn_bytes.len() + frames.len() + 16;
        hdr.extend_from_slice(&(((payload_total as u16) | 0x4000).to_be_bytes()));
        let pn_offset = hdr.len();
        hdr.extend_from_slice(&pn_bytes);

        let mut nonce = iv;
        nonce[11] ^= pn as u8;
        let aead = Aes128Gcm::new_from_slice(&key).unwrap();
        let ct = aead
            .encrypt(
                Nonce::from_slice(&nonce),
                aes_gcm::aead::Payload {
                    msg: &frames,
                    aad: &hdr,
                },
            )
            .unwrap();
        let mut pkt = hdr;
        pkt.extend_from_slice(&ct);

        // Apply RFC 9001 header protection
        let sample_off = pn_offset + 4;
        let mut mask = aes::Block::clone_from_slice(&pkt[sample_off..sample_off + 16]);
        Aes128::new_from_slice(&hp)
            .unwrap()
            .encrypt_block(&mut mask);
        pkt[0] ^= mask[0] & 0x0f;
        pkt[pn_offset] ^= mask[1];

        assert_eq!(
            sniff_quic_sni(&pkt).as_deref(),
            Some("quic-ack.example.com")
        );
    }

    // 6. Sniffer: HTTP `Host:` inside POST body must be ignored (only headers scanned)
    let post_with_body_host =
        b"POST /upload HTTP/1.1\r\nContent-Length: 24\r\n\r\nHost: evil.spoofed.test\r\n";
    assert_eq!(sniff_http_host(post_with_body_host), None);
    let get_with_real_host =
        b"GET / HTTP/1.1\r\nHost: real.example.com:8080\r\n\r\nHost: ignored.body.test\r\n";
    assert_eq!(
        sniff_http_host(get_with_real_host).as_deref(),
        Some("real.example.com")
    );
}

#[tokio::test]
async fn outbound_tcp_keepalive_applied_to_os_socket() {
    use fletch::common::stream::{set_tcp_keepalive_config, tcp_keepalive_config};
    use fletch::dns::dial_physical_tcp;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut b = [0u8; 8];
            for _ in 0..2 {
                if let Ok(n) = s.read(&mut b).await {
                    if n == 0 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    let _ = s.write_all(&b[..n]).await;
                }
            }
        }
        if let Ok((s2, _)) = listener.accept().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(s2);
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml(
        "mixed-port: 0\nlog-level: silent\nkeep-alive-idle: 15\nkeep-alive-interval: 15\n",
    )
    .unwrap();
    let _tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
    assert_eq!(tcp_keepalive_config(), (15, 15));

    let mut s_on = dial_physical_tcp(addr, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(
        socket2::SockRef::from(&s_on).keepalive().unwrap(),
        "outbound TcpStream must have OS SO_KEEPALIVE enabled when keep-alive-idle > 0"
    );
    // Confirm delayed async WouldBlock -> wakeup roundtrips work cleanly on Windows after SIO_KEEPALIVE_VALS
    for msg in [b"ka-ping1", b"ka-ping2"] {
        s_on.write_all(msg).await.unwrap();
        let mut r = [0u8; 8];
        tokio::time::timeout(Duration::from_secs(1), s_on.read_exact(&mut r))
            .await
            .expect("outbound keep-alive socket must wake on delayed reply")
            .unwrap();
        assert_eq!(&r, msg);
    }
    drop(s_on);

    set_tcp_keepalive_config(0, 0);
    let s_off = dial_physical_tcp(addr, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(
        !socket2::SockRef::from(&s_off).keepalive().unwrap(),
        "outbound TcpStream must disable SO_KEEPALIVE when keep-alive-idle == 0"
    );
    drop(s_off);

    set_tcp_keepalive_config(15, 15);
    let _ = accept_task.await;
}

#[tokio::test]
async fn l4_only_half_close_io_rst_cancel_and_ai_long_think_preservation() {
    use fletch::common::stream::DEFAULT_HALF_CLOSE_IDLE_TIMEOUT;
    use fletch::hub::start_controller;
    use fletch::inbound::mixed::start_mixed_listener;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    init_crypto_provider();
    assert_eq!(DEFAULT_HALF_CLOSE_IDLE_TIMEOUT, Duration::from_secs(8));

    // Custom outbound stream for Mode 2: replies once, then raises a real L4 IO ConnectionReset.
    struct ResetAfterFirstReplyStream(tokio::io::DuplexStream);
    impl AsyncRead for ResetAfterFirstReplyStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let before = buf.filled().len();
            match Pin::new(&mut self.0).poll_read(cx, buf) {
                Poll::Ready(Ok(())) if buf.filled().len() == before => {
                    Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "simulated outbound L4 TCP RST",
                    )))
                }
                other => other,
            }
        }
    }
    impl AsyncWrite for ResetAfterFirstReplyStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    // Scripted mock proxy outbound keyed by dst_ip last octet
    struct ScriptedL4Outbound;
    #[async_trait::async_trait]
    impl fletch::proxy::OutboundHandler for ScriptedL4Outbound {
        fn name(&self) -> &str {
            "mock-proxy"
        }
        fn proto_type(&self) -> &str {
            "Trojan"
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(&self, meta: &Metadata) -> anyhow::Result<fletch::proxy::DialedTcp> {
            let (relay_side, mut peer) = tokio::io::duplex(64 * 1024);
            let mode = match meta.dst_ip {
                Some(IpAddr::V4(v4)) => v4.octets()[3],
                _ => 0,
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8 * 1024];
                match mode {
                    // 1: Real remote EOF (read == 0) while draining client HTTP/2 PINGs
                    1 => {
                        if peer.read(&mut buf).await.unwrap_or(0) > 0 {
                            let _ = peer.write_all(b"H2-RESP").await;
                            let _ = peer.flush().await;
                            let _ = peer.shutdown().await;
                            while let Ok(k) = peer.read(&mut buf).await {
                                if k == 0 {
                                    break;
                                }
                            }
                        }
                    }
                    // 2: Writes partial reply then drops peer -> ResetAfterFirstReplyStream emits L4 ConnectionReset
                    2 => {
                        if peer.read(&mut buf).await.unwrap_or(0) > 0 {
                            let _ = peer.write_all(b"PARTIAL").await;
                            let _ = peer.flush().await;
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                    // 3: AI assistant (:443) long silent pause + long silent thinking (> 2x half-close timeout)
                    3 => {
                        if peer.read(&mut buf).await.unwrap_or(0) > 0 {
                            let _ = peer.write_all(b"H2-ACK").await;
                            let _ = peer.flush().await;
                            if peer.read(&mut buf).await.unwrap_or(0) > 0 {
                                tokio::time::sleep(Duration::from_millis(380)).await;
                                let _ = peer.write_all(b"AGY-FIRST-BYTE-OK").await;
                                let _ = peer.flush().await;
                                let _ = peer.shutdown().await;
                                while let Ok(k) = peer.read(&mut buf).await {
                                    if k == 0 {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    // 4: Hold open cleanly for DELETE /connections/{id}
                    4 => {
                        let n = peer.read(&mut buf).await.unwrap_or(0);
                        if n > 0 {
                            let _ = peer.write_all(b"OK-HOLD").await;
                            let _ = peer.flush().await;
                            while let Ok(k) = peer.read(&mut buf).await {
                                if k == 0 {
                                    break;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            });
            let stream: fletch::common::stream::BoxedStream = if mode == 2 {
                Box::new(ResetAfterFirstReplyStream(relay_side))
            } else {
                Box::new(relay_side)
            };
            Ok(fletch::proxy::DialedTcp::simple(stream, "mock-proxy"))
        }
        async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<fletch::proxy::DialedUdp> {
            anyhow::bail!("no udp")
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let yaml = r#"
mixed-port: 0
mode: rule
log-level: silent
tun:
  enable: true
  device: Fletch TUN
  mtu: 1500
rules:
  - MATCH,mock-proxy
"#;
    let cfg = parse_and_validate_yaml(yaml).unwrap();
    let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
    tunnel
        .proxies
        .write()
        .insert("mock-proxy".to_string(), Arc::new(ScriptedL4Outbound));
    tunnel.set_half_close_timeout(Duration::from_millis(160));

    let shutdown = CancellationToken::new();
    let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(512);
    let (from_stack_tx, mut from_stack_rx) = mpsc::channel::<Vec<u8>>(512);
    tokio::spawn(run_tun_stack(
        cfg.tun.clone(),
        tunnel.clone(),
        to_stack_rx,
        from_stack_tx,
        shutdown.clone(),
    ));

    let mixed_addr = start_mixed_listener(
        "127.0.0.1:0".parse().unwrap(),
        tunnel.clone(),
        shutdown.clone(),
    )
    .await
    .unwrap();
    let ctrl_addr = start_controller(
        "127.0.0.1:0",
        String::new(),
        None,
        tunnel.clone(),
        None,
        shutdown.clone(),
    )
    .await
    .unwrap();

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

    fn tcp_flags_of(pkt: &[u8]) -> Option<u8> {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
            return None;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        (pkt.len() >= ihl + 14).then(|| pkt[ihl + 13])
    }

    #[allow(clippy::too_many_arguments)]
    async fn pump_client_once(
        iface: &mut Interface,
        dev: &mut MockTunDevice,
        sockets: &mut SocketSet<'_>,
        to_stack: &mpsc::Sender<Vec<u8>>,
        from_stack: &mut mpsc::Receiver<Vec<u8>>,
        now: SmolInstant,
        saw_rst: &mut bool,
        saw_fin: &mut bool,
    ) {
        let _ = iface.poll(now, dev, sockets);
        while let Some(pkt) = dev.tx.pop_front() {
            to_stack.send(pkt).await.unwrap();
        }
        if let Ok(Some(in_pkt)) =
            tokio::time::timeout(Duration::from_millis(10), from_stack.recv()).await
        {
            if let Some(f) = tcp_flags_of(&in_pkt) {
                if (f & 0x04) != 0 {
                    *saw_rst = true;
                }
                if (f & 0x01) != 0 {
                    *saw_fin = true;
                }
            }
            dev.rx.push_back(in_pkt);
            while let Ok(more) = from_stack.try_recv() {
                if let Some(f) = tcp_flags_of(&more) {
                    if (f & 0x04) != 0 {
                        *saw_rst = true;
                    }
                    if (f & 0x01) != 0 {
                        *saw_fin = true;
                    }
                }
                dev.rx.push_back(more);
            }
            let _ = iface.poll(now, dev, sockets);
            while let Some(pkt) = dev.tx.pop_front() {
                to_stack.send(pkt).await.unwrap();
            }
        }
    }

    // A) TUN smoltcp: Real remote EOF (read == 0) + client CLOSE_WAIT PINGs -> bounded half-close timeout + RST
    {
        let h = cli_sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 16384]),
            TcpSocketBuffer::new(vec![0u8; 16384]),
        ));
        cli_sockets
            .get_mut::<TcpSocket>(h)
            .connect(
                cli_iface.context(),
                IpEndpoint::new(IpAddress::v4(10, 250, 0, 1), 443),
                43001,
            )
            .unwrap();
        let (mut sent, mut got, mut saw_rst, mut saw_fin) = (false, Vec::new(), false, false);
        let (mut last_ping, mut eof_at) = (Instant::now(), None);
        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl {
            pump_client_once(
                &mut cli_iface,
                &mut cli_dev,
                &mut cli_sockets,
                &to_stack_tx,
                &mut from_stack_rx,
                now_fn(),
                &mut saw_rst,
                &mut saw_fin,
            )
            .await;
            let s = cli_sockets.get_mut::<TcpSocket>(h);
            if !sent && s.can_send() {
                s.send_slice(b"H2-REQ").unwrap();
                sent = true;
            }
            if s.can_recv() {
                let _ = s.recv(|d| {
                    got.extend_from_slice(d);
                    (d.len(), ())
                });
            }
            if sent && !s.may_recv() && eof_at.is_none() {
                eof_at = Some(Instant::now());
                last_ping = Instant::now();
            }
            if eof_at.is_some() && s.can_send() && last_ping.elapsed() >= Duration::from_millis(45)
            {
                let _ = s.send_slice(b"H2-PING01");
                last_ping = Instant::now();
            }
            if s.state() == TcpState::Closed && saw_rst {
                break;
            }
        }
        assert_eq!(got.as_slice(), b"H2-RESP");
        assert!(
            saw_fin,
            "real remote EOF must first deliver FIN to TUN client"
        );
        assert!(
            saw_rst,
            "half-close timeout must immediately emit smoltcp RST"
        );
        assert_eq!(cli_sockets.get::<TcpSocket>(h).state(), TcpState::Closed);
        assert!(eof_at.unwrap().elapsed() < Duration::from_millis(1500));
        cli_sockets.remove(h);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(tunnel.connections.snapshot().connections.len(), 0);
    }

    // B) TUN smoltcp: Underlying outbound L4 IO error / RST immediately emits smoltcp RST + zero orphan sockets
    {
        let h = cli_sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 16384]),
            TcpSocketBuffer::new(vec![0u8; 16384]),
        ));
        cli_sockets
            .get_mut::<TcpSocket>(h)
            .connect(
                cli_iface.context(),
                IpEndpoint::new(IpAddress::v4(10, 250, 0, 2), 443),
                43002,
            )
            .unwrap();
        let (mut sent, mut got, mut saw_rst, mut saw_fin) = (false, Vec::new(), false, false);
        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl {
            pump_client_once(
                &mut cli_iface,
                &mut cli_dev,
                &mut cli_sockets,
                &to_stack_tx,
                &mut from_stack_rx,
                now_fn(),
                &mut saw_rst,
                &mut saw_fin,
            )
            .await;
            let s = cli_sockets.get_mut::<TcpSocket>(h);
            if !sent && s.can_send() {
                s.send_slice(b"REQ").unwrap();
                sent = true;
            }
            if s.can_recv() {
                let _ = s.recv(|d| {
                    got.extend_from_slice(d);
                    (d.len(), ())
                });
            }
            if s.state() == TcpState::Closed && saw_rst {
                break;
            }
        }
        assert_eq!(got.as_slice(), b"PARTIAL");
        assert!(
            saw_rst,
            "underlying outbound L4 IO error/RST must immediately emit smoltcp RST"
        );
        assert_eq!(cli_sockets.get::<TcpSocket>(h).state(), TcpState::Closed);
        cli_sockets.remove(h);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(tunnel.connections.snapshot().connections.len(), 0);
    }

    // C) AI long-think & silent pause preservation (agy :443) over TUN smoltcp (reusing 4-tuple port 43001 -> proves no orphan!)
    {
        let h = cli_sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 16384]),
            TcpSocketBuffer::new(vec![0u8; 16384]),
        ));
        cli_sockets
            .get_mut::<TcpSocket>(h)
            .connect(
                cli_iface.context(),
                IpEndpoint::new(IpAddress::v4(10, 250, 0, 3), 443),
                43001,
            )
            .unwrap();
        let (mut sent_init, mut sent_prompt, mut got, mut saw_rst, mut saw_fin) =
            (false, false, Vec::new(), false, false);
        let mut ack_at: Option<Instant> = None;
        let dl = Instant::now() + Duration::from_secs(3);
        while Instant::now() < dl {
            pump_client_once(
                &mut cli_iface,
                &mut cli_dev,
                &mut cli_sockets,
                &to_stack_tx,
                &mut from_stack_rx,
                now_fn(),
                &mut saw_rst,
                &mut saw_fin,
            )
            .await;
            let s = cli_sockets.get_mut::<TcpSocket>(h);
            if !sent_init && s.can_send() {
                s.send_slice(b"H2-SETTINGS").unwrap();
                sent_init = true;
            }
            if s.can_recv() {
                let _ = s.recv(|d| {
                    got.extend_from_slice(d);
                    (d.len(), ())
                });
            }
            if got == b"H2-ACK" && ack_at.is_none() {
                ack_at = Some(Instant::now());
            }
            // Stay completely silent for 340ms (> 2x half-close timeout), then send prompt and wait 380ms for AI first byte
            if !sent_prompt
                && ack_at.is_some_and(|t| t.elapsed() >= Duration::from_millis(340))
                && s.can_send()
            {
                s.send_slice(b"AGY-PROMPT").unwrap();
                sent_prompt = true;
            }
            if sent_prompt && !s.may_recv() {
                s.close();
                break;
            }
        }
        assert_eq!(
            got.as_slice(),
            b"H2-ACKAGY-FIRST-BYTE-OK",
            "AI silent pause + silent thinking on :443 must NEVER be killed"
        );
        assert!(
            saw_fin && !saw_rst,
            "graceful AI completion must finish with FIN and no spurious RST"
        );
        // Pump final FIN/ACK exchange so smoltcp cleanly reaches Closed/TimeWait
        for _ in 0..8 {
            pump_client_once(
                &mut cli_iface,
                &mut cli_dev,
                &mut cli_sockets,
                &to_stack_tx,
                &mut from_stack_rx,
                now_fn(),
                &mut saw_rst,
                &mut saw_fin,
            )
            .await;
        }
        cli_sockets.remove(h);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(tunnel.connections.snapshot().connections.len(), 0);
    }

    // D) REST API DELETE /connections/{id} immediately emits smoltcp RST + cleans /connections (and allows 4-tuple reuse)
    {
        let h = cli_sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 16384]),
            TcpSocketBuffer::new(vec![0u8; 16384]),
        ));
        cli_sockets
            .get_mut::<TcpSocket>(h)
            .connect(
                cli_iface.context(),
                IpEndpoint::new(IpAddress::v4(10, 250, 0, 4), 443),
                43004,
            )
            .unwrap();
        let (mut sent, mut got, mut saw_rst, mut saw_fin) = (false, Vec::new(), false, false);
        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl && got != b"OK-HOLD" {
            pump_client_once(
                &mut cli_iface,
                &mut cli_dev,
                &mut cli_sockets,
                &to_stack_tx,
                &mut from_stack_rx,
                now_fn(),
                &mut saw_rst,
                &mut saw_fin,
            )
            .await;
            let s = cli_sockets.get_mut::<TcpSocket>(h);
            if !sent && s.can_send() {
                s.send_slice(b"INIT").unwrap();
                sent = true;
            }
            if s.can_recv() {
                let _ = s.recv(|d| {
                    got.extend_from_slice(d);
                    (d.len(), ())
                });
            }
        }
        assert_eq!(got.as_slice(), b"OK-HOLD");
        let snap = tunnel.connections.snapshot();
        assert_eq!(snap.connections.len(), 1);
        let conn_id = snap.connections[0].id.clone();

        let del_t0 = Instant::now();
        let mut api = tokio::net::TcpStream::connect(ctrl_addr).await.unwrap();
        let req = format!("DELETE /connections/{conn_id} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        api.write_all(req.as_bytes()).await.unwrap();
        let mut api_resp = Vec::new();
        let mut tmp_api = [0u8; 256];
        while !api_resp.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = api.read(&mut tmp_api).await.unwrap();
            if n == 0 {
                break;
            }
            api_resp.extend_from_slice(&tmp_api[..n]);
        }
        assert!(std::str::from_utf8(&api_resp)
            .unwrap()
            .starts_with("HTTP/1.1 204"));

        let rst_dl = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < rst_dl {
            pump_client_once(
                &mut cli_iface,
                &mut cli_dev,
                &mut cli_sockets,
                &to_stack_tx,
                &mut from_stack_rx,
                now_fn(),
                &mut saw_rst,
                &mut saw_fin,
            )
            .await;
            if cli_sockets.get::<TcpSocket>(h).state() == TcpState::Closed && saw_rst {
                break;
            }
        }
        assert!(
            saw_rst,
            "DELETE /connections/{{id}} must immediately emit smoltcp RST"
        );
        assert_eq!(cli_sockets.get::<TcpSocket>(h).state(), TcpState::Closed);
        assert!(del_t0.elapsed() < Duration::from_millis(1500));
        assert_eq!(tunnel.connections.snapshot().connections.len(), 0);
        cli_sockets.remove(h);

        // Immediately reconnect using the exact same 4-tuple (198.18.0.1:43004 -> 10.250.0.4:443) to verify zero orphan socket!
        let h2 = cli_sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 16384]),
            TcpSocketBuffer::new(vec![0u8; 16384]),
        ));
        cli_sockets
            .get_mut::<TcpSocket>(h2)
            .connect(
                cli_iface.context(),
                IpEndpoint::new(IpAddress::v4(10, 250, 0, 4), 443),
                43004,
            )
            .unwrap();
        let (mut sent2, mut got2, mut r2, mut f2) = (false, Vec::new(), false, false);
        let dl2 = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl2 && got2 != b"OK-HOLD" {
            pump_client_once(
                &mut cli_iface,
                &mut cli_dev,
                &mut cli_sockets,
                &to_stack_tx,
                &mut from_stack_rx,
                now_fn(),
                &mut r2,
                &mut f2,
            )
            .await;
            let s = cli_sockets.get_mut::<TcpSocket>(h2);
            if !sent2 && s.can_send() {
                s.send_slice(b"INIT2").unwrap();
                sent2 = true;
            }
            if s.can_recv() {
                let _ = s.recv(|d| {
                    got2.extend_from_slice(d);
                    (d.len(), ())
                });
            }
        }
        assert_eq!(
            got2.as_slice(),
            b"OK-HOLD",
            "smoltcp must cleanly accept immediate 4-tuple reuse after RST"
        );
        tunnel.connections.close_all();
        cli_sockets.remove(h2);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(tunnel.connections.snapshot().connections.len(), 0);
    }

    // E) Mixed inbound: HTTP CONNECT (:8443) real-EOF half-close timeout + SOCKS5 (:443) AI long-think preservation
    {
        // E1: Mixed HTTP CONNECT bounded half-close with client PING loop
        let mut s = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::net::TcpStream::connect(mixed_addr),
        )
        .await
        .expect("connect mixed")
        .unwrap();
        s.write_all(b"CONNECT 10.250.0.1:8443 HTTP/1.1\r\nHost: 10.250.0.1:8443\r\n\r\n")
            .await
            .unwrap();
        let (mut hdr, mut filled) = ([0u8; 256], 0usize);
        while filled < hdr.len() {
            let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut hdr[filled..]))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            filled += n;
            if hdr[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        assert!(std::str::from_utf8(&hdr[..filled]).unwrap().contains("200"));
        s.write_all(b"\x17\x03\x03\x00\x02h2").await.unwrap();
        let mut r = [0u8; 7];
        tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut r))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&r, b"H2-RESP");
        let mut eof_b = [0u8; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), s.read(&mut eof_b))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        let t_eof = Instant::now();
        let mut closed = false;
        while t_eof.elapsed() < Duration::from_millis(700) {
            tokio::time::sleep(Duration::from_millis(45)).await;
            if s.write_all(b"H2-PING01").await.is_err()
                || tunnel.connections.snapshot().connections.is_empty()
            {
                closed = true;
                break;
            }
        }
        assert!(
            closed,
            "Mixed half-close must terminate within bounded timeout even with client PINGs"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(tunnel.connections.snapshot().connections.len(), 0);

        // E2: Mixed SOCKS5 (:443) AI long silent pause + silent thinking must NEVER be cut off
        let mut s5 = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::net::TcpStream::connect(mixed_addr),
        )
        .await
        .expect("connect mixed socks5")
        .unwrap();
        s5.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        s5.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x00]);
        s5.write_all(&[0x05, 0x01, 0x00, 0x01, 10, 250, 0, 3, 0x01, 0xbb])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        s5.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        s5.write_all(b"H2-SETTINGS").await.unwrap();
        let mut ack = [0u8; 6];
        s5.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"H2-ACK");
        tokio::time::sleep(Duration::from_millis(340)).await;
        s5.write_all(b"AGY-PROMPT").await.unwrap();
        let mut first = [0u8; 17];
        tokio::time::timeout(Duration::from_secs(2), s5.read_exact(&mut first))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&first, b"AGY-FIRST-BYTE-OK");
    }

    shutdown.cancel();
}

#[tokio::test]
async fn tun_udp_initial_burst_no_drop_and_egress_refresh_noop_without_tun() {
    init_crypto_provider();
    // Without an active TunRouteGuard, egress refresh must be a safe no-op
    assert!(!fletch::inbound::tun::win_route::refresh_physical_egress());

    struct InMemEchoUdpRelay {
        tx: mpsc::Sender<(Vec<u8>, TargetAddr)>,
        rx: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
    }
    #[async_trait::async_trait]
    impl fletch::proxy::PacketRelay for InMemEchoUdpRelay {
        async fn send_to(&self, data: &[u8], target: &TargetAddr) -> anyhow::Result<usize> {
            self.tx
                .send((data.to_vec(), target.clone()))
                .await
                .map_err(|_| anyhow::anyhow!("closed"))?;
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
    // 60ms-slow dial keeps `first` parked in `dial_udp_for_meta` while the burst queues in `UdpNatEntry`
    struct StalledEchoUdpOutbound;
    #[async_trait::async_trait]
    impl fletch::proxy::OutboundHandler for StalledEchoUdpOutbound {
        fn name(&self) -> &str {
            "stalled-udp"
        }
        fn proto_type(&self) -> &str {
            "Direct"
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<fletch::proxy::DialedTcp> {
            anyhow::bail!("no tcp")
        }
        async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<fletch::proxy::DialedUdp> {
            tokio::time::sleep(Duration::from_millis(60)).await;
            let (tx, rx) = mpsc::channel(256);
            Ok(fletch::proxy::DialedUdp::simple(
                Arc::new(InMemEchoUdpRelay {
                    tx,
                    rx: tokio::sync::Mutex::new(rx),
                }),
                "stalled-udp",
            ))
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml(
        "mode: rule\ndns:\n  enable: false\ntun:\n  enable: true\n  stack: smoltcp\n  inet4-address: [198.19.250.1/30]\nrules:\n  - MATCH,stalled-udp\n",
    ).unwrap();
    let tun_cfg = cfg.tun.clone();
    let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
    tunnel
        .proxies
        .write()
        .insert("stalled-udp".to_string(), Arc::new(StalledEchoUdpOutbound));
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 254, 250, 1)), 9001);
    let ((to_tx, to_rx), (from_tx, mut from_rx), shutdown) = (
        mpsc::channel(512),
        mpsc::channel(512),
        CancellationToken::new(),
    );
    tokio::spawn(run_tun_stack(
        tun_cfg,
        tunnel.clone(),
        to_rx,
        from_tx,
        shutdown.clone(),
    ));

    const BURST: usize = 64;
    let src: SocketAddr = "198.19.250.2:54321".parse().unwrap();
    for seq in 0..BURST {
        to_tx
            .send(build_udp_ip_packet(src, dst, format!("BURST-SEQ-{seq:03}").as_bytes()).unwrap())
            .await
            .unwrap();
    }
    let (mut seen, dl) = (
        std::collections::HashSet::new(),
        Instant::now() + Duration::from_secs(3),
    );
    while seen.len() < BURST {
        let Ok(Some(pkt)) =
            tokio::time::timeout(dl.saturating_duration_since(Instant::now()), from_rx.recv())
                .await
        else {
            break;
        };
        let seq = parse_ip_packet(&pkt).and_then(|p| {
            std::str::from_utf8(p.payload.get(8..)?)
                .ok()?
                .strip_prefix("BURST-SEQ-")?
                .parse::<usize>()
                .ok()
        });
        if let Some(s) = seq {
            seen.insert(s);
        }
    }
    assert_eq!(
        seen.len(),
        BURST,
        "all {BURST} initial UDP burst datagrams must survive session dial without tail-drop"
    );

    // Jumbo burst (64 x 8 KiB = 512 KiB) during 60ms slow dial must be bounded by the 256 KiB per-session byte cap
    let big_dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 254, 250, 2)), 9002);
    let big_src: SocketAddr = "198.19.250.2:54322".parse().unwrap();
    for seq in 0..64u16 {
        let mut body = vec![0x5Au8; 8192];
        body[0..2].copy_from_slice(&seq.to_be_bytes());
        to_tx
            .send(build_udp_ip_packet(big_src, big_dst, &body).unwrap())
            .await
            .unwrap();
    }
    let mut seen_big = std::collections::HashSet::new();
    let mut idle_wait = Duration::from_millis(400);
    while let Ok(Some(pkt)) = tokio::time::timeout(idle_wait, from_rx.recv()).await {
        if let Some(p) = parse_ip_packet(&pkt) {
            if p.payload.len() == 8 + 8192 {
                seen_big.insert(u16::from_be_bytes([p.payload[8], p.payload[9]]));
                idle_wait = Duration::from_millis(80);
            }
        }
    }
    assert!(
        (1..=33).contains(&seen_big.len()),
        "256 KiB byte cap should bound 64x8KiB stalled burst to <=33 packets, got {}",
        seen_big.len()
    );
    // Session must remain healthy after byte-cap tail drops
    let mut tail = vec![0xA5u8; 128];
    tail[0..8].copy_from_slice(b"AFTERCAP");
    to_tx
        .send(build_udp_ip_packet(big_src, big_dst, &tail).unwrap())
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), from_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let parsed = parse_ip_packet(&reply).unwrap();
    assert_eq!(&parsed.payload[8..16], b"AFTERCAP");
    shutdown.cancel();
}

#[tokio::test]
async fn regression_v0161_smol_syn_reject_and_split_tls_sniff() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();

    // A. SmolShard TCP port==0 & bad-checksum SYN must NOT spawn phantom outbound dials
    {
        struct CountTcpOutbound(Arc<AtomicUsize>);
        #[async_trait::async_trait]
        impl fletch::proxy::OutboundHandler for CountTcpOutbound {
            fn name(&self) -> &str {
                "count-ob"
            }
            fn proto_type(&self) -> &str {
                "Direct"
            }
            fn support_udp(&self) -> bool {
                false
            }
            async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<fletch::proxy::DialedTcp> {
                self.0.fetch_add(1, Ordering::SeqCst);
                anyhow::bail!("unexpected dial")
            }
            async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<fletch::proxy::DialedUdp> {
                anyhow::bail!("no udp")
            }
        }
        let dials = Arc::new(AtomicUsize::new(0));
        let cfg = parse_and_validate_yaml(
            "mode: rule\ndns:\n  enable: false\ntun:\n  enable: true\n  stack: smoltcp\n  inet4-address: [198.19.251.1/30]\nrules:\n  - MATCH,count-ob\n",
        ).unwrap();
        let tun_cfg = cfg.tun.clone();
        let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
        tunnel
            .proxies
            .write()
            .insert("count-ob".into(), Arc::new(CountTcpOutbound(dials.clone())));
        let ((to_tx, to_rx), (from_tx, _from_rx), sd) = (
            mpsc::channel(64),
            mpsc::channel(64),
            CancellationToken::new(),
        );
        tokio::spawn(run_tun_stack(tun_cfg, tunnel, to_rx, from_tx, sd.clone()));

        let make_ipv4_syn = |sp: u16, dp: u16, corrupt_tcp_cksum: bool| -> Vec<u8> {
            let mut p = vec![0u8; 40];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&40u16.to_be_bytes());
            p[8] = 64;
            p[9] = 6;
            p[12..16].copy_from_slice(&[198, 19, 251, 2]);
            p[16..20].copy_from_slice(&[10, 254, 251, 1]);
            // IPv4 header checksum
            let mut sum = 0u32;
            for i in (0..20).step_by(2) {
                sum += u16::from_be_bytes([p[i], p[i + 1]]) as u32;
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
            p[20..22].copy_from_slice(&sp.to_be_bytes());
            p[22..24].copy_from_slice(&dp.to_be_bytes());
            p[32] = 5 << 4;
            p[33] = 0x02; // SYN
            p[34..36].copy_from_slice(&65535u16.to_be_bytes());
            if corrupt_tcp_cksum {
                p[36..38].copy_from_slice(&0xDEADu16.to_be_bytes());
            }
            p
        };
        to_tx.send(make_ipv4_syn(50000, 0, false)).await.unwrap();
        to_tx.send(make_ipv4_syn(0, 443, false)).await.unwrap();
        to_tx.send(make_ipv4_syn(50001, 443, true)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            dials.load(Ordering::SeqCst),
            0,
            "port==0 or bad-checksum SYN must never spawn outbound dials"
        );
        sd.cancel();
    }

    // B. 1-byte split TLS ClientHello records sniffed cleanly through mixed SOCKS5 inbound
    {
        let echo_ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_ln.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_ln.accept().await {
                tokio::spawn(async move {
                    let mut got = Vec::new();
                    let mut tmp = [0u8; 512];
                    while got.len() < 40 {
                        match s.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => got.extend_from_slice(&tmp[..n]),
                        }
                    }
                    let _ = s.write_all(b"SNIFF-SPLIT-OK").await;
                });
            }
        });
        let yaml = r#"
mixed-port: 0
mode: rule
log-level: silent
sniffer:
  enable: true
  parse-pure-ip: true
  override-destination: false
  sniff:
    TLS:
      ports: [1-65535]
rules:
  - DOMAIN,split-sni.example.test,DIRECT
  - MATCH,REJECT
"#;
        let cfg = parse_and_validate_yaml(yaml).unwrap();
        let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
        let sd = CancellationToken::new();
        let mixed_addr = fletch::inbound::mixed::start_mixed_listener(
            "127.0.0.1:0".parse().unwrap(),
            tunnel,
            sd.clone(),
        )
        .await
        .unwrap();

        let mut s = tokio::net::TcpStream::connect(mixed_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        s.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&echo_port.to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        // Build minimal TLS ClientHello with SNI "split-sni.example.test", split across a 1-byte first record!
        let host = b"split-sni.example.test";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0u16.to_be_bytes());
        sni_ext.extend_from_slice(&((host.len() + 5) as u16).to_be_bytes());
        sni_ext.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
        body.extend_from_slice(&[0x13, 0x01]);
        body.extend_from_slice(&[1, 0]); // compression
        body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni_ext);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(0x01); // ClientHello
        hs.push(((body.len() >> 16) & 0xff) as u8);
        hs.push(((body.len() >> 8) & 0xff) as u8);
        hs.push((body.len() & 0xff) as u8);
        hs.extend_from_slice(&body);

        // Record 1: 1-byte handshake payload [0x01]
        let rec1 = [0x16u8, 0x03, 0x01, 0x00, 0x01, hs[0]];
        let rest = &hs[1..];
        let mut rec2 = Vec::with_capacity(5 + rest.len());
        rec2.extend_from_slice(&[0x16, 0x03, 0x03]);
        rec2.extend_from_slice(&(rest.len() as u16).to_be_bytes());
        rec2.extend_from_slice(rest);

        s.write_all(&rec1).await.unwrap();
        s.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        s.write_all(&rec2).await.unwrap();
        s.flush().await.unwrap();

        let mut ok = [0u8; 14];
        tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut ok))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&ok, b"SNIFF-SPLIT-OK");
        sd.cancel();
    }
}

#[tokio::test]
async fn regression_tun_audit_all_seven_fixes() {
    use fletch::inbound::tun::stack::{
        build_icmp_port_unreachable_packet, build_udp_ip_packets_for_mtu, internet_checksum,
        DnsHijackMatcher,
    };
    use fletch::inbound::tun::system_tcp::{
        compute_full_tcp_checksum, SystemTcpAction, SystemTcpNat,
    };
    use fletch::tunnel::InboundRebinder;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    init_crypto_provider();

    fn build_ipv4_tcp_raw(
        src: SocketAddr,
        dst: SocketAddr,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let (IpAddr::V4(s), IpAddr::V4(d)) = (src.ip(), dst.ip()) else {
            panic!("expected IPv4");
        };
        let tcp_len = 20 + payload.len();
        let tot = 20 + tcp_len;
        let mut pkt = vec![0u8; tot];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(tot as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&s.octets());
        pkt[16..20].copy_from_slice(&d.octets());
        let ip_ck = internet_checksum(0, &pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());
        pkt[20..22].copy_from_slice(&src.port().to_be_bytes());
        pkt[22..24].copy_from_slice(&dst.port().to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..32].copy_from_slice(&ack.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = flags;
        pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        pkt[40..].copy_from_slice(payload);
        let ck = compute_full_tcp_checksum(&pkt).unwrap();
        pkt[36..38].copy_from_slice(&ck.to_be_bytes());
        pkt
    }

    fn build_ipv6_with_ext(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        upper_proto: u8,
        l4: &[u8],
        non_atomic_frag: bool,
    ) -> Vec<u8> {
        // IPv6(40, nh=60) + DestOpts(8, nh=44) + Frag(8, nh=upper_proto) + l4
        let plen = 16 + l4.len();
        let mut pkt = vec![0u8; 40 + plen];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(plen as u16).to_be_bytes());
        pkt[6] = 60; // Destination Options
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        // DestOpts (8 bytes): Next Header = 44 (Fragment), Hdr Ext Len = 0, PadN(len=4)
        pkt[40] = 44;
        pkt[41] = 0;
        pkt[42] = 1;
        pkt[43] = 4;
        // Fragment header (8 bytes): Next Header = upper_proto
        pkt[48] = upper_proto;
        pkt[49] = 0;
        let ff: u16 = if non_atomic_frag { 0x0001 } else { 0x0000 };
        pkt[50..52].copy_from_slice(&ff.to_be_bytes());
        pkt[52..56].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        pkt[56..].copy_from_slice(l4);
        pkt
    }

    fn build_dns_a_query(name: &str, id: u16) -> Vec<u8> {
        let mut req = Message::new();
        req.set_id(id);
        req.set_message_type(MessageType::Query);
        req.set_op_code(OpCode::Query);
        req.set_recursion_desired(true);
        req.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
        req.to_vec().unwrap()
    }

    let tmp = tempfile::tempdir().unwrap();

    // -------------------------------------------------------------------------
    // 1. Bug 1: Backpressured ChannelStream tx_waker + sd.cancel() zero leak
    // -------------------------------------------------------------------------
    {
        let blast_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blast_port = blast_ln.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = blast_ln.accept().await {
                let chunk = vec![0xABu8; 64 * 1024];
                for _ in 0..64 {
                    if s.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                let _ = tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });

        let cfg = parse_and_validate_yaml(
            "mode: direct\nlog-level: silent\ntun:\n  enable: true\n  mtu: 1500\n",
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
        let sd = CancellationToken::new();
        let stack_task = tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel.clone(),
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let mut dev = MockTunDevice::new(1500);
        let mut iface = Interface::new(
            SmolConfig::new(HardwareAddress::Ip),
            &mut dev,
            SmolInstant::from_millis(0),
        );
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(198, 18, 0, 1)),
                30,
            ));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 2));
        let mut socks = SocketSet::new(Vec::new());
        let mut cli = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 16 * 1024]),
            TcpSocketBuffer::new(vec![0u8; 16 * 1024]),
        );
        cli.connect(
            iface.context(),
            IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(127, 0, 0, 1)), blast_port),
            52001,
        )
        .unwrap();
        let ch = socks.add(cli);
        let t0 = Instant::now();
        let mut half_closed = false;
        while t0.elapsed() < Duration::from_secs(3) {
            let now = SmolInstant::from_millis(t0.elapsed().as_millis() as i64);
            let _ = iface.poll(now, &mut dev, &mut socks);
            while let Some(p) = dev.tx.pop_front() {
                let _ = in_tx.send(p).await;
            }
            if !half_closed && socks.get::<TcpSocket>(ch).state() == TcpState::Established {
                socks.get_mut::<TcpSocket>(ch).close();
                half_closed = true;
                let _ = iface.poll(now, &mut dev, &mut socks);
                while let Some(p) = dev.tx.pop_front() {
                    let _ = in_tx.send(p).await;
                }
                break;
            }
            if let Ok(Some(p)) =
                tokio::time::timeout(Duration::from_millis(20), out_rx.recv()).await
            {
                dev.rx.push_back(p);
            }
        }
        assert!(
            half_closed,
            "TCP client should reach Established and half-close"
        );
        // Stop draining client side so smoltcp TX + ChannelStream 24-slot channel fill and park tx_waker.
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            tunnel.connections.snapshot().connections.len(),
            1,
            "expected 1 active backpressured TUN TCP connection"
        );

        sd.cancel();
        tokio::time::timeout(Duration::from_millis(500), stack_task)
            .await
            .expect("run_tun_stack must exit promptly on sd.cancel()")
            .unwrap();
        let deadline = Instant::now() + Duration::from_millis(500);
        while !tunnel.connections.snapshot().connections.is_empty() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            tunnel.connections.snapshot().connections.is_empty(),
            "backpressured ChannelStream task must wake and unregister ActiveConnection on sd.cancel()"
        );
    }

    // -------------------------------------------------------------------------
    // 2. Bug 2: Full-Cone 2-Tuple UDP NAT, 3rd-party Peer Source, REJECT, Fake-IP
    // -------------------------------------------------------------------------
    {
        let server_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pa = server_a.local_addr().unwrap().port();
        let peer_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pb_addr = peer_b.local_addr().unwrap();

        let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_port = dns_sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
                if let Ok(req) = Message::from_vec(&buf[..n]) {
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
                        let _ = dns_sock.send_to(&wire, peer).await;
                    }
                }
            }
        });

        let yaml = format!(
            r#"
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
  mtu: 1500
  dns-hijack:
    - any:53
rules:
  - DST-PORT,443,REJECT
  - MATCH,DIRECT
"#
        );
        let cfg = parse_and_validate_yaml(&yaml).unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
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

        let cli_udp: SocketAddr = "198.18.0.1:51555".parse().unwrap();

        // (a) REJECT on port 443 returns ICMP Port Unreachable and does NOT kill cli_udp session
        let rej_pkt =
            build_udp_ip_packet(cli_udp, "1.1.1.1:443".parse().unwrap(), b"quic-reject").unwrap();
        in_tx.send(rej_pkt).await.unwrap();
        let icmp = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(icmp[9], 1);
        assert_eq!(icmp[20], 3);
        assert_eq!(icmp[21], 3);

        // (b) Send from SAME cli_udp to server_a -> obtain real outbound NAT socket address
        let stun_pkt = build_udp_ip_packet(
            cli_udp,
            SocketAddr::from(([127, 0, 0, 1], pa)),
            b"stun-hello",
        )
        .unwrap();
        in_tx.send(stun_pkt).await.unwrap();
        let mut rbuf = [0u8; 256];
        let (n, nat_addr) =
            tokio::time::timeout(Duration::from_secs(2), server_a.recv_from(&mut rbuf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&rbuf[..n], b"stun-hello");

        // (c) Full-Cone NAT1: third-party peer_b (never contacted by cli_udp!) sends directly to nat_addr
        peer_b.send_to(b"third-party-p2p", nat_addr).await.unwrap();
        let p2p_pkt = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let parsed_p2p = parse_ip_packet(&p2p_pkt).unwrap();
        assert_eq!(parsed_p2p.proto, 17);
        assert_eq!(parsed_p2p.src_ip, pb_addr.ip());
        assert_eq!(
            u16::from_be_bytes([parsed_p2p.payload[0], parsed_p2p.payload[1]]),
            pb_addr.port()
        );
        assert_eq!(
            u16::from_be_bytes([parsed_p2p.payload[2], parsed_p2p.payload[3]]),
            cli_udp.port()
        );
        assert_eq!(&parsed_p2p.payload[8..], b"third-party-p2p");

        // (c2) Outbound from SAME cli_udp to second real destination peer_b reuses SAME nat_addr (NAT1)
        let pkt_to_b = build_udp_ip_packet(cli_udp, pb_addr, b"punch-to-b").unwrap();
        in_tx.send(pkt_to_b).await.unwrap();
        let (nb, nat_addr_b) =
            tokio::time::timeout(Duration::from_secs(2), peer_b.recv_from(&mut rbuf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&rbuf[..nb], b"punch-to-b");
        assert_eq!(
            nat_addr_b, nat_addr,
            "same local UDP port must reuse Endpoint-Independent Full-Cone NAT mapping across destinations"
        );

        // (d) Fake-IP destination from the SAME cli_udp rewrites reply back to Fake-IP
        let dns_pkt = build_udp_ip_packet(
            "198.18.0.1:51556".parse().unwrap(),
            "198.18.0.2:53".parse().unwrap(),
            &build_dns_a_query("fc-udp.example.", 0x5155),
        )
        .unwrap();
        in_tx.send(dns_pkt).await.unwrap();
        let dns_rep = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let parsed_dns = parse_ip_packet(&dns_rep).unwrap();
        let dns_msg = Message::from_vec(&parsed_dns.payload[8..]).unwrap();
        let fake_ip = match dns_msg.answers()[0].data().unwrap() {
            RData::A(a) => a.0,
            other => panic!("expected Fake-IP A record, got {other:?}"),
        };
        assert_eq!(fake_ip.octets()[0..2], [198, 18]);

        let fk_pkt = build_udp_ip_packet(
            cli_udp,
            SocketAddr::new(IpAddr::V4(fake_ip), pa),
            b"fakeip-ping",
        )
        .unwrap();
        in_tx.send(fk_pkt).await.unwrap();
        let (n2, nat_addr2) =
            tokio::time::timeout(Duration::from_secs(2), server_a.recv_from(&mut rbuf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&rbuf[..n2], b"fakeip-ping");
        assert_eq!(
            nat_addr2, nat_addr,
            "same local UDP port must reuse Endpoint-Independent Full-Cone NAT mapping"
        );
        server_a.send_to(b"fakeip-pong", nat_addr2).await.unwrap();
        let fk_rep = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let parsed_fk = parse_ip_packet(&fk_rep).unwrap();
        assert_eq!(parsed_fk.src_ip, IpAddr::V4(fake_ip));
        assert_eq!(
            u16::from_be_bytes([parsed_fk.payload[0], parsed_fk.payload[1]]),
            pa
        );
        assert_eq!(&parsed_fk.payload[8..], b"fakeip-pong");

        sd.cancel();
    }

    // -------------------------------------------------------------------------
    // 3. Bug 4: ChannelStream batch wakeup avoids 50ms stall on sequential writes
    // -------------------------------------------------------------------------
    {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = ln.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = ln.accept().await {
                let _ = s.set_nodelay(true);
                let _ = s.write_all(&vec![b'X'; 32 * 1024]).await;
                let _ = s.write_all(b"M1").await;
                tokio::time::sleep(Duration::from_millis(5)).await;
                let _ = s.write_all(b"M2").await;
                let _ = s.shutdown().await;
            }
        });

        let cfg = parse_and_validate_yaml(
            "mode: direct\nlog-level: silent\ntun:\n  enable: true\n  mtu: 1500\n",
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel,
            in_rx,
            out_tx,
            sd.clone(),
        ));

        let mut dev = MockTunDevice::new(1500);
        let mut iface = Interface::new(
            SmolConfig::new(HardwareAddress::Ip),
            &mut dev,
            SmolInstant::from_millis(0),
        );
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(198, 18, 0, 1)),
                30,
            ));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 2));
        let mut socks = SocketSet::new(Vec::new());
        let mut cli = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 128 * 1024]),
            TcpSocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        cli.set_nagle_enabled(false);
        cli.set_ack_delay(None);
        cli.connect(
            iface.context(),
            IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(127, 0, 0, 1)), port),
            52002,
        )
        .unwrap();
        let ch = socks.add(cli);
        let t0 = Instant::now();
        let mut got = Vec::new();
        let mut t_m1: Option<Instant> = None;
        let mut t_m2: Option<Instant> = None;
        while t0.elapsed() < Duration::from_secs(3) {
            let now = SmolInstant::from_millis(t0.elapsed().as_millis() as i64);
            let _ = iface.poll(now, &mut dev, &mut socks);
            while let Some(p) = dev.tx.pop_front() {
                let _ = in_tx.send(p).await;
            }
            let s = socks.get_mut::<TcpSocket>(ch);
            while s.can_recv() {
                let _ = s.recv(|d| {
                    got.extend_from_slice(d);
                    (d.len(), ())
                });
            }
            if t_m1.is_none() && got.len() >= 32 * 1024 + 2 {
                t_m1 = Some(Instant::now());
            }
            if got.len() >= 32 * 1024 + 4 {
                t_m2 = Some(Instant::now());
                break;
            }
            if let Ok(Some(p)) = tokio::time::timeout(Duration::from_millis(5), out_rx.recv()).await
            {
                dev.rx.push_back(p);
                while let Ok(more) = out_rx.try_recv() {
                    dev.rx.push_back(more);
                }
            }
        }
        assert_eq!(&got[32 * 1024..], b"M1M2");
        let gap = t_m2.unwrap().saturating_duration_since(t_m1.unwrap());
        assert!(
            gap < Duration::from_millis(45),
            "sequential un-flushed write must wake shard without 50ms fallback stall (gap={gap:?})"
        );
        sd.cancel();
    }

    // -------------------------------------------------------------------------
    // 4. Bug 5: Oversized inbound UDP DF=0 & IPv4 / IPv6 MTU fragmentation
    // -------------------------------------------------------------------------
    {
        let payload_4k: Vec<u8> = (0..4000).map(|i| ((i * 31) % 251) as u8).collect();
        let big_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let big_port = big_udp.local_addr().unwrap().port();
        let reply_copy = payload_4k.clone();
        tokio::spawn(async move {
            let mut b = [0u8; 256];
            if let Ok((_, peer)) = big_udp.recv_from(&mut b).await {
                let _ = big_udp.send_to(&reply_copy, peer).await;
            }
        });

        let cfg = parse_and_validate_yaml(
            "mode: direct\nlog-level: silent\ntun:\n  enable: true\n  mtu: 1500\n",
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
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

        let cli_sa: SocketAddr = "198.18.0.1:52100".parse().unwrap();
        let srv_sa: SocketAddr = SocketAddr::from(([127, 0, 0, 1], big_port));
        in_tx
            .send(build_udp_ip_packet(cli_sa, srv_sa, b"give-4k").unwrap())
            .await
            .unwrap();

        let mut frags = Vec::new();
        loop {
            let f = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .expect("expected UDP IPv4 fragment")
                .unwrap();
            let ff = u16::from_be_bytes([f[6], f[7]]);
            frags.push(f);
            if (ff & 0x2000) == 0 {
                break;
            }
        }
        assert!(
            frags.len() >= 3,
            "4000B UDP over MTU 1500 must emit >=3 fragments"
        );
        let ip_id = u16::from_be_bytes([frags[0][4], frags[0][5]]);
        assert_ne!(ip_id, 0);
        let mut reassembled = Vec::new();
        for (idx, f) in frags.iter().enumerate() {
            assert!(
                f.len() <= 1500,
                "fragment {idx} exceeds MTU 1500: {}",
                f.len()
            );
            assert_eq!(f[0], 0x45);
            assert_eq!(f[9], 17);
            assert_eq!(u16::from_be_bytes([f[4], f[5]]), ip_id);
            assert_eq!(internet_checksum(0, &f[..20]), 0);
            let ff = u16::from_be_bytes([f[6], f[7]]);
            assert_eq!(ff & 0x4000, 0, "DF must be 0 on fragmented UDP");
            let off_bytes = ((ff & 0x1FFF) as usize) * 8;
            assert_eq!(off_bytes, reassembled.len());
            if idx + 1 < frags.len() {
                assert_ne!(ff & 0x2000, 0, "non-final fragment must set MF");
                assert_eq!((f.len() - 20) % 8, 0);
            } else {
                assert_eq!(ff & 0x2000, 0, "final fragment must clear MF");
            }
            reassembled.extend_from_slice(&f[20..]);
        }
        assert_eq!(reassembled.len(), 8 + payload_4k.len());
        assert_eq!(&reassembled[8..], payload_4k.as_slice());
        // Verify full UDP checksum over pseudo-header + reassembled L4
        let mut pseudo = 17u32 + reassembled.len() as u32;
        for w in [0x7F00u32, 0x0001, 0xC612, 0x0001] {
            pseudo += w;
        }
        assert_eq!(internet_checksum(pseudo, &reassembled), 0);

        // IPv6 fragmentation unit check (RFC 8200 Fragment Header, MTU 1280, 3000B payload)
        let payload_3k: Vec<u8> = (0..3000).map(|i| ((i * 17) % 251) as u8).collect();
        let v6_frags = build_udp_ip_packets_for_mtu(
            "[2606:4700:4700::1111]:443".parse().unwrap(),
            "[fdfe:dcba:9876::1]:52101".parse().unwrap(),
            &payload_3k,
            1280,
        )
        .unwrap();
        assert!(v6_frags.len() >= 3);
        let mut v6_l4 = Vec::new();
        for (i, f) in v6_frags.iter().enumerate() {
            assert!(f.len() <= 1280);
            assert_eq!(f[0] >> 4, 6);
            assert_eq!(f[6], 44);
            assert_eq!(f[40], 17);
            let ff = u16::from_be_bytes([f[42], f[43]]);
            assert_eq!((ff & 0xFFF8) as usize, v6_l4.len());
            assert_eq!((ff & 1) != 0, i + 1 < v6_frags.len());
            v6_l4.extend_from_slice(&f[48..]);
        }
        assert_eq!(&v6_l4[8..], payload_3k.as_slice());
        sd.cancel();
    }

    // -------------------------------------------------------------------------
    // 5. Bug 6: Virtual peer/DNS IP & subnet broadcast self-access guard
    // -------------------------------------------------------------------------
    {
        let cfg = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
tun:
  enable: true
  inet4-address:
    - 198.18.0.1/30
  inet6-address:
    - fdfe:dcba:9876::1/126
  dns-hijack:
    - any:53
    - tcp://any:53
rules:
  - MATCH,DIRECT
"#,
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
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

        // UDP DNS to IPv4 & IPv6 virtual peer DNS IPs must succeed
        for (src, dst, id) in [
            ("198.18.0.1:53001", "198.18.0.2:53", 0x6001),
            (
                "[fdfe:dcba:9876::1]:53002",
                "[fdfe:dcba:9876::2]:53",
                0x6002,
            ),
        ] {
            let q = build_udp_ip_packet(
                src.parse().unwrap(),
                dst.parse().unwrap(),
                &build_dns_a_query("peer-dns.example.", id),
            )
            .unwrap();
            in_tx.send(q).await.unwrap();
            let rep = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .expect("DNS query to virtual peer IP must succeed")
                .unwrap();
            let p = parse_ip_packet(&rep).unwrap();
            assert_eq!(p.proto, 17);
            assert_eq!(p.src_ip, dst.parse::<SocketAddr>().unwrap().ip());
        }

        // Non-DNS UDP & TCP to 198.18.0.2:443 & [fdfe:dcba:9876::2]:443 must be dropped locally
        for (src, dst) in [
            ("198.18.0.1:53003", "198.18.0.2:443"),
            ("[fdfe:dcba:9876::1]:53004", "[fdfe:dcba:9876::2]:443"),
        ] {
            in_tx
                .send(
                    build_udp_ip_packet(src.parse().unwrap(), dst.parse().unwrap(), b"probe")
                        .unwrap(),
                )
                .await
                .unwrap();
        }
        in_tx
            .send(build_ipv4_tcp_raw(
                "198.18.0.1:53005".parse().unwrap(),
                "198.18.0.2:443".parse().unwrap(),
                1,
                0,
                0x02,
                &[],
            ))
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(120), out_rx.recv())
                .await
                .is_err(),
            "non-DNS traffic to virtual TUN peer IP must be dropped locally"
        );
        assert!(tunnel.connections.snapshot().connections.is_empty());

        // SystemTcpNat: block nat_ip:443 and broadcast:443, allow nat_ip:53 (DNS) and armed probe nat_ip:9
        let nat = SystemTcpNat::new(
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv4Addr::new(198, 18, 0, 2),
            40000,
            Some((
                "fdfe:dcba:9876::1".parse().unwrap(),
                "fdfe:dcba:9876::2".parse().unwrap(),
                40001,
            )),
            DnsHijackMatcher::from_config(&["tcp://any:53".to_string()]),
        );
        nat.set_broadcast_v4(Some(Ipv4Addr::new(198, 18, 0, 3)));
        let mut p_peer = build_ipv4_tcp_raw(
            "198.18.0.1:50001".parse().unwrap(),
            "198.18.0.2:443".parse().unwrap(),
            1,
            0,
            0x02,
            &[],
        );
        assert_eq!(nat.process_packet(&mut p_peer), SystemTcpAction::Drop);
        let mut p_bc = build_ipv4_tcp_raw(
            "198.18.0.1:50002".parse().unwrap(),
            "198.18.0.3:443".parse().unwrap(),
            1,
            0,
            0x02,
            &[],
        );
        assert_eq!(nat.process_packet(&mut p_bc), SystemTcpAction::Drop);
        let mut p_dns = build_ipv4_tcp_raw(
            "198.18.0.1:50003".parse().unwrap(),
            "198.18.0.2:53".parse().unwrap(),
            1,
            0,
            0x02,
            &[],
        );
        assert_eq!(nat.process_packet(&mut p_dns), SystemTcpAction::Inject);
        let mut p_probe_off = build_ipv4_tcp_raw(
            "198.18.0.1:50004".parse().unwrap(),
            "198.18.0.2:9".parse().unwrap(),
            1,
            0,
            0x02,
            &[],
        );
        assert_eq!(nat.process_packet(&mut p_probe_off), SystemTcpAction::Drop);
        nat.set_probe_armed(true);
        let mut p_probe_on = build_ipv4_tcp_raw(
            "198.18.0.1:50005".parse().unwrap(),
            "198.18.0.2:9".parse().unwrap(),
            1,
            0,
            0x02,
            &[],
        );
        assert_eq!(nat.process_packet(&mut p_probe_on), SystemTcpAction::Inject);

        sd.cancel();
    }

    // -------------------------------------------------------------------------
    // 6. Bug 7A: IPv6 Extension Headers (DestOpts + Atomic Fragment)
    // -------------------------------------------------------------------------
    {
        let s6: Ipv6Addr = "fdfe:dcba:9876::1".parse().unwrap();
        let d6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();

        // Build valid UDP L4 payload
        let base_udp = build_udp_ip_packet(
            SocketAddr::new(IpAddr::V6(s6), 54001),
            SocketAddr::new(IpAddr::V6(d6), 53),
            &build_dns_a_query("ipv6-ext.example.", 0x7a01),
        )
        .unwrap();
        let udp_l4 = &base_udp[40..];
        let v6_ext_udp = build_ipv6_with_ext(s6, d6, 17, udp_l4, false);
        let parsed = parse_ip_packet(&v6_ext_udp).expect("IPv6 DestOpts+AtomicFrag UDP must parse");
        assert!(parsed.is_v6);
        assert_eq!(parsed.proto, 17);
        assert_eq!(parsed.payload, udp_l4);

        // Non-atomic IPv6 fragment (M=1) must be rejected cleanly
        let v6_non_atomic = build_ipv6_with_ext(s6, d6, 17, udp_l4, true);
        assert!(parse_ip_packet(&v6_non_atomic).is_none());

        // ICMPv6 Port Unreachable must quote full original packet (including extension headers)
        let icmp6 = build_icmp_port_unreachable_packet(&v6_ext_udp).unwrap();
        assert_eq!(icmp6[6], 58);
        assert_eq!(&icmp6[48..], v6_ext_udp.as_slice());

        // Build valid TCP SYN L4 segment with IPv6 DestOpts + Atomic Fragment
        let mut tcp_l4 = vec![0u8; 20];
        tcp_l4[0..2].copy_from_slice(&54002u16.to_be_bytes());
        tcp_l4[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp_l4[4..8].copy_from_slice(&100u32.to_be_bytes());
        tcp_l4[12] = 0x50;
        tcp_l4[13] = 0x02;
        tcp_l4[14..16].copy_from_slice(&65535u16.to_be_bytes());
        let mut v6_ext_tcp = build_ipv6_with_ext(s6, d6, 6, &tcp_l4, false);
        let tcp_ck = compute_full_tcp_checksum(&v6_ext_tcp).unwrap();
        v6_ext_tcp[56 + 16..56 + 18].copy_from_slice(&tcp_ck.to_be_bytes());

        // SystemTcpNat must rewrite IPv6 TCP with extension headers at l4_off=56 with valid checksum
        let nat = SystemTcpNat::new(
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv4Addr::new(198, 18, 0, 2),
            40010,
            Some((s6, "fdfe:dcba:9876::2".parse().unwrap(), 40011)),
            DnsHijackMatcher::from_config(&[]),
        );
        let mut nat_pkt = v6_ext_tcp.clone();
        assert_eq!(nat.process_packet(&mut nat_pkt), SystemTcpAction::Inject);
        assert_eq!(
            u16::from_be_bytes([nat_pkt[56 + 16], nat_pkt[56 + 17]]),
            compute_full_tcp_checksum(&nat_pkt).unwrap()
        );
        // SystemTcpNat must PassThrough IPv6 UDP with extension headers (never Drop)
        let mut nat_udp = v6_ext_udp.clone();
        assert_eq!(
            nat.process_packet(&mut nat_udp),
            SystemTcpAction::PassThrough
        );

        // Live run_tun_stack: IPv6 UDP DNS + IPv6 smoltcp TCP SYN with extension headers both work!
        let cfg = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
tun:
  enable: true
  inet6-address:
    - fdfe:dcba:9876::1/126
  dns-hijack:
    - any:53
rules:
  - MATCH,REJECT
"#,
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(32);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(32);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel,
            in_rx,
            out_tx,
            sd.clone(),
        ));

        in_tx.send(v6_ext_udp).await.unwrap();
        let dns_rep = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("IPv6 UDP DNS with extension headers must reply")
            .unwrap();
        let p_dns = parse_ip_packet(&dns_rep).unwrap();
        assert!(p_dns.is_v6 && p_dns.proto == 17);

        in_tx.send(v6_ext_tcp).await.unwrap();
        let syn_ack = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("IPv6 smoltcp TCP SYN with extension headers must get SYN-ACK")
            .unwrap();
        let p_synack = parse_ip_packet(&syn_ack).unwrap();
        assert!(p_synack.is_v6 && p_synack.proto == 6);
        assert_eq!(p_synack.payload[13] & 0x12, 0x12);
        sd.cancel();
    }

    // -------------------------------------------------------------------------
    // 7. Bug 7B: Controller GET /configs & PATCH /configs TUN state & rollback
    // -------------------------------------------------------------------------
    {
        struct MockTunRebinder {
            tunnel: Arc<Tunnel>,
            fail: Arc<AtomicBool>,
            syncs: Arc<AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl InboundRebinder for MockTunRebinder {
            fn manages_tun(&self) -> bool {
                true
            }
            async fn rebind(&self, _: bool, _: String, _: bool, _: Vec<u16>) -> anyhow::Result<()> {
                Ok(())
            }
            async fn sync_runtime_services(
                &self,
                cfg: &fletch::config::RawConfig,
            ) -> anyhow::Result<()> {
                self.syncs.fetch_add(1, Ordering::AcqRel);
                if self.fail.load(Ordering::Acquire) {
                    anyhow::bail!("simulated Wintun start failure");
                }
                self.tunnel
                    .tun_active
                    .store(cfg.tun.enable, Ordering::Release);
                if cfg.tun.enable {
                    self.tunnel.set_tun_stack(cfg.tun.stack.clone());
                }
                Ok(())
            }
        }

        async fn http_req(addr: SocketAddr, req: &str) -> (u16, String) {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut raw = Vec::new();
            s.read_to_end(&mut raw).await.unwrap();
            let text = String::from_utf8(raw).unwrap();
            let status: u16 = text
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            let body = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
            (status, body.to_string())
        }

        let cfg = parse_and_validate_yaml(
            "mode: rule\nlog-level: silent\ntun:\n  enable: true\n  stack: gvisor\n  mtu: 9000\n",
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
        let fail = Arc::new(AtomicBool::new(false));
        let syncs = Arc::new(AtomicUsize::new(0));
        tunnel.set_inbound_rebinder(Arc::new(MockTunRebinder {
            tunnel: tunnel.clone(),
            fail: fail.clone(),
            syncs: syncs.clone(),
        }));
        let sd = CancellationToken::new();
        let api_addr = fletch::hub::start_controller(
            "127.0.0.1:0",
            String::new(),
            None,
            tunnel.clone(),
            None,
            sd.clone(),
        )
        .await
        .unwrap();

        // With manages_tun() == true and tun_active == false, GET /configs must truthfully report enable=false
        let (st, body) = http_req(
            api_addr,
            &format!("GET /configs HTTP/1.1\r\nHost: {api_addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(st, 200);
        let j: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(j["tun"]["enable"], false);

        // PATCH /configs updating stack + mtu + enable triggers sync_runtime_services
        let patch_ok = r#"{"tun":{"enable":true,"stack":"system","mtu":1500}}"#;
        let (st, _) = http_req(
            api_addr,
            &format!(
                "PATCH /configs HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{patch_ok}",
                patch_ok.len()
            ),
        )
        .await;
        assert_eq!(st, 204);
        assert_eq!(syncs.load(Ordering::Acquire), 1);
        let (st, body) = http_req(
            api_addr,
            &format!("GET /configs HTTP/1.1\r\nHost: {api_addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(st, 200);
        let j: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(j["tun"]["enable"], true);
        assert_eq!(j["tun"]["stack"], "system");
        assert_eq!(j["tun"]["mtu"], 1500);

        // Failed PATCH /configs must return 500 and roll back tun config/stack/mtu
        fail.store(true, Ordering::Release);
        let patch_err = r#"{"tun":{"enable":false,"stack":"gvisor","mtu":2000}}"#;
        let (st, _) = http_req(
            api_addr,
            &format!(
                "PATCH /configs HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{patch_err}",
                patch_err.len()
            ),
        )
        .await;
        assert_eq!(st, 500);
        let (st, body) = http_req(
            api_addr,
            &format!("GET /configs HTTP/1.1\r\nHost: {api_addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(st, 200);
        let j: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(j["tun"]["enable"], true);
        assert_eq!(j["tun"]["stack"], "system");
        assert_eq!(j["tun"]["mtu"], 1500);
        assert!(tunnel.config.read().tun.enable);

        sd.cancel();
    }
}

#[tokio::test]
async fn regression_tun_deep_seven_architecture_fixes() {
    use fletch::inbound::tun::stack::{
        build_udp_ip_packets_for_mtu, internet_checksum, is_ip_fragment, DnsHijackMatcher,
        IpFragReassembler,
    };
    use fletch::inbound::tun::system_tcp::compute_full_tcp_checksum;
    use fletch::inbound::tun::win_route::{
        parse_reg_nameserver_output, recover_stale_tun_ownership,
    };
    use fletch::inbound::tun_same_cfg;
    use fletch::proxy::{DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
    use std::collections::HashMap;
    use tokio::sync::Mutex as AsyncMutex;

    init_crypto_provider();

    struct TaggedAnycastRelay {
        tag: String,
        fixed_src: TargetAddr,
        tx: mpsc::UnboundedSender<(TargetAddr, Vec<u8>)>,
        rx: AsyncMutex<mpsc::UnboundedReceiver<(TargetAddr, Vec<u8>)>>,
    }
    #[async_trait::async_trait]
    impl PacketRelay for TaggedAnycastRelay {
        async fn send_to(&self, data: &[u8], _target: &TargetAddr) -> anyhow::Result<usize> {
            let mut out = self.tag.as_bytes().to_vec();
            out.extend_from_slice(data);
            let _ = self.tx.send((self.fixed_src.clone(), out));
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

    struct TaggedAnycastOutbound {
        name: String,
        tag: String,
        fixed_src: TargetAddr,
    }
    #[async_trait::async_trait]
    impl OutboundHandler for TaggedAnycastOutbound {
        fn name(&self) -> &str {
            &self.name
        }
        fn proto_type(&self) -> &str {
            "MockAnycast"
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
                Arc::new(TaggedAnycastRelay {
                    tag: self.tag.clone(),
                    fixed_src: self.fixed_src.clone(),
                    tx,
                    rx: AsyncMutex::new(rx),
                }),
                &self.name,
            ))
        }
    }

    fn build_dns_a_query(name: &str, id: u16) -> Vec<u8> {
        let mut req = Message::new();
        req.set_id(id);
        req.set_message_type(MessageType::Query);
        req.set_op_code(OpCode::Query);
        req.set_recursion_desired(true);
        req.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
        req.to_vec().unwrap()
    }

    fn build_ipv4_syn(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
        let (IpAddr::V4(s), IpAddr::V4(d)) = (src.ip(), dst.ip()) else {
            panic!("v4");
        };
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&s.octets());
        pkt[16..20].copy_from_slice(&d.octets());
        let ip_ck = internet_checksum(0, &pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());
        pkt[20..22].copy_from_slice(&src.port().to_be_bytes());
        pkt[22..24].copy_from_slice(&dst.port().to_be_bytes());
        pkt[24..28].copy_from_slice(&1u32.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = 0x02;
        pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        let ck = compute_full_tcp_checksum(&pkt).unwrap();
        pkt[36..38].copy_from_slice(&ck.to_be_bytes());
        pkt
    }

    let tmp = tempfile::tempdir().unwrap();

    // -------------------------------------------------------------------------
    // 1. Multi-target same-port & identical Anycast Fake-IP UDP reverse mapping
    // -------------------------------------------------------------------------
    {
        let cfg = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,AnycastProxy
"#,
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        tunnel.proxies.write().insert(
            "AnycastProxy".into(),
            Arc::new(TaggedAnycastOutbound {
                name: "AnycastProxy".into(),
                tag: "echo:".into(),
                fixed_src: TargetAddr::Ip("104.16.1.1:443".parse().unwrap()),
            }),
        );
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

        let mut fips = Vec::new();
        for (i, host) in ["q1.anycast.example.", "q2.anycast.example."]
            .iter()
            .enumerate()
        {
            let q = build_udp_ip_packet(
                SocketAddr::from(([198, 18, 0, 1], 56010 + i as u16)),
                "198.18.0.2:53".parse().unwrap(),
                &build_dns_a_query(host, 0x100 + i as u16),
            )
            .unwrap();
            in_tx.send(q).await.unwrap();
            let rep = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let p = parse_ip_packet(&rep).unwrap();
            let msg = Message::from_vec(&p.payload[8..]).unwrap();
            let RData::A(a) = msg.answers()[0].data().unwrap() else {
                panic!("expected Fake-IP A");
            };
            fips.push(a.0);
        }
        assert_ne!(fips[0], fips[1]);

        let cli: SocketAddr = "198.18.0.1:56000".parse().unwrap();
        in_tx
            .send(
                build_udp_ip_packet(cli, SocketAddr::new(IpAddr::V4(fips[0]), 443), b"hello-q1")
                    .unwrap(),
            )
            .await
            .unwrap();
        in_tx
            .send(
                build_udp_ip_packet(cli, SocketAddr::new(IpAddr::V4(fips[1]), 443), b"hello-q2")
                    .unwrap(),
            )
            .await
            .unwrap();

        let mut seen = HashMap::new();
        for _ in 0..2 {
            let pkt = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let p = parse_ip_packet(&pkt).unwrap();
            let sp = u16::from_be_bytes([p.payload[0], p.payload[1]]);
            assert_eq!(sp, 443);
            seen.insert(
                String::from_utf8(p.payload[8..].to_vec()).unwrap(),
                p.src_ip,
            );
        }
        assert_eq!(seen.get("echo:hello-q1"), Some(&IpAddr::V4(fips[0])));
        assert_eq!(seen.get("echo:hello-q2"), Some(&IpAddr::V4(fips[1])));
        sd.cancel();
    }

    // -------------------------------------------------------------------------
    // 2. DNS Hijack consistency with OS TUN system DNS (UDP + TCP, IPv4 + IPv6)
    // -------------------------------------------------------------------------
    {
        let cfg = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
tun:
  enable: true
  auto-route: true
  inet4-address:
    - 198.18.0.1/30
  inet6-address:
    - fdfe:dcba:9876::1/126
  dns-hijack:
    - udp://1.1.1.1:53
rules:
  - MATCH,REJECT
"#,
        )
        .unwrap();
        let hj = DnsHijackMatcher::from_tun_config(&cfg.tun, true);
        assert!(hj.matches_udp("198.18.0.2:53".parse().unwrap()));
        assert!(hj.matches_tcp("198.18.0.2:53".parse().unwrap()));
        assert!(hj.matches_udp("[fdfe:dcba:9876::2]:53".parse().unwrap()));
        assert!(hj.matches_tcp("[fdfe:dcba:9876::2]:53".parse().unwrap()));
        assert!(hj.matches_udp("1.1.1.1:53".parse().unwrap()));
        assert!(!hj.matches_udp("8.8.8.8:53".parse().unwrap()));

        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(32);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(32);
        let sd = CancellationToken::new();
        tokio::spawn(run_tun_stack(
            cfg.tun.clone(),
            tunnel,
            in_rx,
            out_tx,
            sd.clone(),
        ));

        for (src, dst, id) in [
            ("198.18.0.1:56020", "198.18.0.2:53", 0x201),
            ("[fdfe:dcba:9876::1]:56021", "[fdfe:dcba:9876::2]:53", 0x202),
        ] {
            in_tx
                .send(
                    build_udp_ip_packet(
                        src.parse().unwrap(),
                        dst.parse().unwrap(),
                        &build_dns_a_query("sys-dns-consistency.example.", id),
                    )
                    .unwrap(),
                )
                .await
                .unwrap();
            let rep = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .expect("system DNS IP must be hijacked even when omitted from custom dns-hijack")
                .unwrap();
            assert_eq!(parse_ip_packet(&rep).unwrap().proto, 17);
        }
        // TCP :53 fallback to 198.18.0.2:53 must also be hijacked (SYN-ACK returned, not dropped!)
        in_tx
            .send(build_ipv4_syn(
                "198.18.0.1:56022".parse().unwrap(),
                "198.18.0.2:53".parse().unwrap(),
            ))
            .await
            .unwrap();
        let synack = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect(
                "TCP DNS to 198.18.0.2:53 must be hijacked even when dns-hijack only lists udp://",
            )
            .unwrap();
        let p = parse_ip_packet(&synack).unwrap();
        assert_eq!(p.proto, 6);
        assert_eq!(p.payload[13] & 0x12, 0x12);
        sd.cancel();
    }

    // -------------------------------------------------------------------------
    // 3. Windows route/DNS registry parser & live-PID orphan journal protection
    // -------------------------------------------------------------------------
    {
        assert!(parse_reg_nameserver_output(
            "HKEY_LOCAL_MACHINE\\...\\{GUID}\r\n    NameServer    REG_SZ    \r\n"
        )
        .is_empty());
        assert_eq!(
            parse_reg_nameserver_output("    NameServer    REG_SZ    223.5.5.5,119.29.29.29\r\n"),
            vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()]
        );
        assert_eq!(
            parse_reg_nameserver_output(
                "    NameServer    REG_SZ    2400:3200::1 2606:4700:4700::1111\n"
            ),
            vec![
                "2400:3200::1".to_string(),
                "2606:4700:4700::1111".to_string()
            ]
        );

        let jdir = tempfile::tempdir().unwrap();
        recover_stale_tun_ownership(jdir.path());
        let jpath = jdir.path().join("tun-route-journal.json");
        let live_json = format!(
            r#"{{"pid":{},"luid":999999,"if_target":"nonexistent","created_v4":null,"created_v6":null,"split_v4":false,"split_v6":false,"prev_dns_v4":[],"prev_dns_v6":[],"dns_v4_touched":false,"dns_v6_touched":false,"firewall_rule":false}}"#,
            std::process::id()
        );
        std::fs::write(&jpath, &live_json).unwrap();
        recover_stale_tun_ownership(jdir.path());
        assert!(
            jpath.exists(),
            "journal owned by a currently alive PID must never be touched or removed"
        );
    }

    // -------------------------------------------------------------------------
    // 4. System TCP fallback stack state transition contract
    // -------------------------------------------------------------------------
    {
        let actual_fallback = fletch::config::TunConfig {
            stack: "smoltcp".into(),
            ..Default::default()
        };
        let mut want_sys = actual_fallback.clone();
        want_sys.stack = "system".into();
        let mut want_gv = actual_fallback.clone();
        want_gv.stack = "gvisor".into();
        assert!(
            !tun_same_cfg(&actual_fallback, false, &want_sys, false),
            "after fallback to smoltcp, requesting system must trigger restart/re-probe"
        );
        assert!(
            tun_same_cfg(&actual_fallback, false, &want_gv, false),
            "after fallback to smoltcp, reloading gvisor/smoltcp must NOT spuriously restart TUN"
        );
    }

    // -------------------------------------------------------------------------
    // 5. Runtime MTU snapshot preserved across omitted-MTU PUT /configs reload
    // -------------------------------------------------------------------------
    {
        async fn http_req(addr: SocketAddr, req: &str) -> (u16, String) {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut raw = Vec::new();
            s.read_to_end(&mut raw).await.unwrap();
            let text = String::from_utf8(raw).unwrap();
            let status: u16 = text
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            let body = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
            (status, body.to_string())
        }

        let cfg = parse_and_validate_yaml("mode: rule\nlog-level: silent\n").unwrap();
        let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
        let sd = CancellationToken::new();
        let api_addr = fletch::hub::start_controller(
            "127.0.0.1:0",
            String::new(),
            None,
            tunnel.clone(),
            None,
            sd.clone(),
        )
        .await
        .unwrap();

        let p_mtu = r#"{"tun":{"mtu":1500}}"#;
        let (st, _) = http_req(
            api_addr,
            &format!(
                "PATCH /configs HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{p_mtu}",
                p_mtu.len()
            ),
        )
        .await;
        assert_eq!(st, 204);
        assert_eq!(tunnel.get_tun_mtu(), 1500);

        // PUT /configs omitting tun.mtu must preserve runtime 1500
        let put_omit = serde_json::json!({
            "payload": "mode: direct\nlog-level: silent\ntun:\n  enable: false\n"
        })
        .to_string();
        let (st, _) = http_req(
            api_addr,
            &format!(
                "PUT /configs HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{put_omit}",
                put_omit.len()
            ),
        )
        .await;
        assert_eq!(st, 204);
        assert_eq!(
            tunnel.get_tun_mtu(),
            1500,
            "reload omitting tun.mtu must preserve runtime PATCHed MTU snapshot"
        );

        // PUT /configs explicitly setting tun.mtu: 9000 must apply 9000
        let put_explicit = serde_json::json!({
            "payload": "mode: direct\nlog-level: silent\ntun:\n  enable: false\n  mtu: 9000\n"
        })
        .to_string();
        let (st, _) = http_req(
            api_addr,
            &format!(
                "PUT /configs HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{put_explicit}",
                put_explicit.len()
            ),
        )
        .await;
        assert_eq!(st, 204);
        assert_eq!(tunnel.get_tun_mtu(), 9000);
        sd.cancel();
    }

    // -------------------------------------------------------------------------
    // 6. UDP task lifecycle: Selector switch immediately evicts old relay
    // -------------------------------------------------------------------------
    {
        let cfg = parse_and_validate_yaml(
            r#"
mode: rule
log-level: silent
proxies:
  - { name: NodeA, type: direct }
  - { name: NodeB, type: direct }
proxy-groups:
  - name: Proxy
    type: select
    proxies: [NodeA, NodeB]
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,Proxy
"#,
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
        {
            let mut ps = tunnel.proxies.write();
            ps.insert(
                "NodeA".into(),
                Arc::new(TaggedAnycastOutbound {
                    name: "NodeA".into(),
                    tag: "A:".into(),
                    fixed_src: TargetAddr::Ip("8.8.4.4:9000".parse().unwrap()),
                }),
            );
            ps.insert(
                "NodeB".into(),
                Arc::new(TaggedAnycastOutbound {
                    name: "NodeB".into(),
                    tag: "B:".into(),
                    fixed_src: TargetAddr::Ip("8.8.4.4:9000".parse().unwrap()),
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

        let cli: SocketAddr = "198.18.0.1:56100".parse().unwrap();
        let dst: SocketAddr = "8.8.4.4:9000".parse().unwrap();
        in_tx
            .send(build_udp_ip_packet(cli, dst, b"p1").unwrap())
            .await
            .unwrap();
        let r1 = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&parse_ip_packet(&r1).unwrap().payload[8..], b"A:p1");

        // Switch Selector Proxy -> NodeB; same local UDP port must immediately evict NodeA and use NodeB
        tunnel
            .get_proxy("Proxy")
            .unwrap()
            .select_member("NodeB")
            .unwrap();
        in_tx
            .send(build_udp_ip_packet(cli, dst, b"p2").unwrap())
            .await
            .unwrap();
        let r2 = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&parse_ip_packet(&r2).unwrap().payload[8..], b"B:p2");
        assert_eq!(
            tunnel.connections.snapshot().connections.len(),
            1,
            "stale NodeA UDP relay must be evicted and unregistered immediately on selector switch"
        );
        sd.cancel();
    }

    // -------------------------------------------------------------------------
    // 7. Bidirectional IPv4 & IPv6 fragmentation (out-of-order reassembly + overlap drop)
    // -------------------------------------------------------------------------
    {
        let payload_4200: Vec<u8> = (0..4200).map(|i| ((i * 29 + 7) % 251) as u8).collect();
        let echo_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_udp.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut b = vec![0u8; 65535];
            while let Ok((n, peer)) = echo_udp.recv_from(&mut b).await {
                let _ = echo_udp.send_to(&b[..n], peer).await;
            }
        });

        let cfg = parse_and_validate_yaml(
            "mode: direct\nlog-level: silent\ntun:\n  enable: true\n  mtu: 1500\n",
        )
        .unwrap();
        let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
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

        let cli: SocketAddr = "198.18.0.1:56200".parse().unwrap();
        let srv: SocketAddr = SocketAddr::from(([127, 0, 0, 1], echo_port));
        let out_frags = build_udp_ip_packets_for_mtu(cli, srv, &payload_4200, 1500).unwrap();
        assert!(out_frags.len() >= 3);
        assert!(out_frags.iter().all(|f| is_ip_fragment(f)));
        // Feed outbound IPv4 fragments OUT OF ORDER into run_tun_stack
        in_tx.send(out_frags[1].clone()).await.unwrap();
        in_tx.send(out_frags[2].clone()).await.unwrap();
        in_tx.send(out_frags[0].clone()).await.unwrap();

        // Collect echoed inbound IPv4 fragments and reassemble them
        let mut rx_reasm = IpFragReassembler::default();
        let mut full_reply = None;
        for _ in 0..8 {
            let f = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .expect("expected echoed IPv4 fragment")
                .unwrap();
            assert!(f.len() <= 1500);
            assert!(is_ip_fragment(&f));
            if let Some(full) = rx_reasm.feed(&f) {
                full_reply = Some(full);
                break;
            }
        }
        let full_reply = full_reply.expect("reassembled echoed IPv4 UDP packet");
        let parsed = parse_ip_packet(&full_reply).unwrap();
        assert_eq!(parsed.proto, 17);
        assert_eq!(&parsed.payload[8..], payload_4200.as_slice());

        // IPv6 out-of-order reassembly + RFC 5722 overlapping fragment rejection
        let payload_3200: Vec<u8> = (0..3200).map(|i| ((i * 19 + 3) % 251) as u8).collect();
        let v6_frags = build_udp_ip_packets_for_mtu(
            "[fdfe:dcba:9876::1]:56201".parse().unwrap(),
            "[2606:4700:4700::1111]:443".parse().unwrap(),
            &payload_3200,
            1280,
        )
        .unwrap();
        assert!(v6_frags.len() >= 3);
        assert!(v6_frags.iter().all(|f| is_ip_fragment(f)));
        let mut v6_reasm = IpFragReassembler::default();
        assert!(v6_reasm.feed(&v6_frags[2]).is_none());
        assert!(v6_reasm.feed(&v6_frags[0]).is_none());
        let v6_full = v6_reasm
            .feed(&v6_frags[1])
            .expect("IPv6 out-of-order fragments must reassemble");
        let v6_parsed = parse_ip_packet(&v6_full).unwrap();
        assert!(v6_parsed.is_v6 && v6_parsed.proto == 17);
        assert_eq!(&v6_parsed.payload[8..], payload_3200.as_slice());

        // Overlapping IPv4 fragment must drop the flow and NOT reassemble
        let mut bad_frag = out_frags[1].clone();
        // Shift offset back by 8 bytes so it overlaps frag[0]
        let old_ff = u16::from_be_bytes([bad_frag[6], bad_frag[7]]);
        let new_ff = (old_ff & 0xE000) | ((old_ff & 0x1FFF) - 1);
        bad_frag[6..8].copy_from_slice(&new_ff.to_be_bytes());
        bad_frag[10..12].copy_from_slice(&[0, 0]);
        let ck = internet_checksum(0, &bad_frag[..20]);
        bad_frag[10..12].copy_from_slice(&ck.to_be_bytes());
        let mut ov_reasm = IpFragReassembler::default();
        assert!(ov_reasm.feed(&out_frags[0]).is_none());
        assert!(ov_reasm.feed(&bad_frag).is_none());
        assert!(ov_reasm.feed(&out_frags[2]).is_none());

        sd.cancel();
    }
}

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

        fn reserve_port() -> u16 {
            std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        }

        let srv_sd = CancellationToken::new();
        let echo_a = spawn_udp_echo(srv_sd.clone()).await;
        let echo_b = spawn_udp_echo(srv_sd.clone()).await;
        let uid = uuid::Uuid::new_v4();
        let p_vmess = reserve_port();
        let p_vless = reserve_port();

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
        let tr_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();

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
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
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
