mod common;

use aes::cipher::{BlockDecrypt, KeyInit as AesKeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, AeadInPlace};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce, Tag};
use base64::Engine;
use bytes::{BufMut, BytesMut};
use chacha20poly1305::ChaCha20Poly1305;
use common::{
    generate_self_signed_tls, inc_nonce_le, start_tcp_echo_server, start_udp_echo_server,
};
use fletch::cli::{CliArgs, FLETCH_VERSION};
use fletch::common::{Metadata, Network, TargetAddr};
use fletch::config::parse_and_validate_yaml;
use fletch::dns::DnsResolver;
use fletch::feedback::DialFeedbackStore;
use fletch::geodata::GeoDatabase;
use fletch::hub::start_controller;
use fletch::inbound::mixed::start_mixed_listener;
use fletch::init_crypto_provider;
use fletch::log_store::LogFormat;
use fletch::proxy::group::smart_engine::{Outcome, SmartEngine, SmartNetwork, SmartOptions};
use fletch::proxy::outbound::hysteria2::{
    read_quic_varint_async, read_quic_varint_slice, write_quic_varint, SalamanderUdpSocket,
};
use fletch::proxy::outbound::vmess::vmess_kdf;
use fletch::sniffer::{sniff_http_host, sniff_tls_sni};
use fletch::tunnel::Tunnel;
use futures_util::{SinkExt, StreamExt};
use hkdf::Hkdf;
use md5::{Digest, Md5};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, EndpointConfig, ServerConfig as QuinnServerConfig};
use sha1::Sha1;
use sha2::{Sha224, Sha256};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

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

    let patch_resp = api_request(api_addr, "PATCH", "/configs", Some(r#"{"mode":"global"}"#)).await;
    assert!(patch_resp.contains("204"));
    let cfg_resp = api_request(api_addr, "GET", "/configs", None).await;
    assert!(cfg_resp.contains(r#""mode":"global""#));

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
            rustls::ServerConfig::builder()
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
            rustls::ServerConfig::builder()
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
        let mut srv_tls = rustls::ServerConfig::builder()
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
        let mut srv_tls = rustls::ServerConfig::builder()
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
        let mut srv_tls = rustls::ServerConfig::builder()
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
        let mut srv_tls = rustls::ServerConfig::builder()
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
            rustls::ServerConfig::builder()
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
    use fletch::dns::fakeip::{wildcard_domain_match, FakeIpPool};
    use fletch::dns::resolver::{dial_physical_tcp, EGRESS_IPV6_IF_INDEX, TUN_IPV6_ACTIVE};
    use fletch::provider::proxy_provider::{parse_single_share_link, ProxyProviderEntry};
    use fletch::provider::rule_provider::RuleProviderEntry;
    use fletch::proxy::group::smart::SmartGroup;
    use fletch::proxy::group::smart_engine::{Outcome, SmartEngine, SmartNetwork, SmartOptions};
    use fletch::proxy::group::MemberSource;
    use fletch::proxy::outbound::anytls::{read_uot_addr, write_uot_addr};
    use fletch::proxy::outbound::hysteria2::{
        check_h3_status_233, read_quic_varint_async, write_quic_varint,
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
        assert!(check_h3_status_233(&qpack_huff_233));
        // Plain ASCII `:status: 233`
        let qpack_plain_233 = [0x00u8, 0x00, 0x5f, 0x09, 0x03, b'2', b'3', b'3'];
        assert!(check_h3_status_233(&qpack_plain_233));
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
        assert!(!check_h3_status_233(&qpack_404_with_233_pad));

        // Live QUIC check: H3 control uni-stream stays open (no FIN) & Huffman 233 auth succeeds
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let mut srv_tls = rustls::ServerConfig::builder()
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
            let mut buf = BytesMut::new();
            write_uot_addr(&addr, &mut buf).unwrap();
            let mut cursor = std::io::Cursor::new(buf.as_ref());
            let decoded = read_uot_addr(&mut cursor).await.unwrap();
            assert_eq!(decoded, addr);
        }

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let srv_cfg = Arc::new(
            rustls::ServerConfig::builder()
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
                            let mut cur = std::io::Cursor::new(&stream_data[8..]);
                            let dst = read_uot_addr(&mut cur).await.unwrap();
                            assert_eq!(dst, TargetAddr::Ip("8.8.8.8:53".parse().unwrap()));
                            let plen = cur.read_u16().await.unwrap() as usize;
                            let mut body = vec![0u8; plen];
                            cur.read_exact(&mut body).await.unwrap();
                            // Echo back UoT packet frame
                            let mut reply_pkt = BytesMut::new();
                            write_uot_addr(&dst, &mut reply_pkt).unwrap();
                            reply_pkt.put_u16(body.len() as u16);
                            reply_pkt.put_slice(&body);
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
    use fletch::inbound::mixed::{resolve_inbound_bind_ips, start_mixed_listener};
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

    // 1. CLI argument parsing & resolve_inbound_bind_ips
    let help_args = CliArgs::parse_from_iter(["fletch", "-h"]).unwrap();
    assert!(help_args.show_help);
    let help_long = CliArgs::parse_from_iter(["fletch", "--help"]).unwrap();
    assert!(help_long.show_help);
    assert!(CliArgs::parse_from_iter(["fletch", "--unknown-flag"]).is_err());

    let binds_lan = resolve_inbound_bind_ips(true, "*", false);
    assert_eq!(binds_lan, vec![(IpAddr::V4(Ipv4Addr::UNSPECIFIED), true)]);
    let binds_specific = resolve_inbound_bind_ips(true, "127.0.0.1", true);
    assert_eq!(
        binds_specific,
        vec![(IpAddr::V4(Ipv4Addr::LOCALHOST), true)]
    );
    let binds_invalid = resolve_inbound_bind_ips(false, "not-an-ip", false);
    assert_eq!(binds_invalid, vec![(IpAddr::V4(Ipv4Addr::LOCALHOST), true)]);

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
        let mixed_port = {
            let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
            probe.local_addr().unwrap().port()
        };
        start_mixed_listener(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), mixed_port),
            tunnel.clone(),
            shutdown.clone(),
        )
        .await
        .unwrap();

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
        let hub_port_auth = {
            let p = TcpListener::bind("127.0.0.1:0").await.unwrap();
            p.local_addr().unwrap().port()
        };
        let shut_auth = CancellationToken::new();
        fletch::hub::start_controller(
            &format!("127.0.0.1:{hub_port_auth}"),
            "my sec+ret".to_string(),
            None,
            tun_auth.clone(),
            None,
            shut_auth.clone(),
        )
        .await
        .unwrap();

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
        let hub_port_open = {
            let p = TcpListener::bind("127.0.0.1:0").await.unwrap();
            p.local_addr().unwrap().port()
        };
        let shut_open = CancellationToken::new();
        fletch::hub::start_controller(
            &format!("127.0.0.1:{hub_port_open}"),
            String::new(),
            None,
            tun_open,
            None,
            shut_open.clone(),
        )
        .await
        .unwrap();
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
        let mut srv_tls = rustls::ServerConfig::builder()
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
    let mut tuic_tls = rustls::ServerConfig::builder()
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
        rustls::ServerConfig::builder()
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
    let port1 = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let port2 = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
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

// ==================== VLESS REALITY + uTLS + XTLS-Vision + XUDP Tests ====================

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + val.len());
    out.push(tag);
    if val.len() < 0x80 {
        out.push(val.len() as u8);
    } else if val.len() <= 0xff {
        out.push(0x81);
        out.push(val.len() as u8);
    } else {
        out.push(0x82);
        out.push((val.len() >> 8) as u8);
        out.push((val.len() & 0xff) as u8);
    }
    out.extend_from_slice(val);
    out
}

fn build_mock_reality_ed25519_cert(ed_pub: &[u8; 32], sig64: &[u8; 64]) -> Vec<u8> {
    let alg_ed = der_tlv(0x30, &der_tlv(0x06, &[0x2b, 0x65, 0x70]));
    let ver = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
    let serial = der_tlv(0x02, &[0x01]);
    let cn = der_tlv(
        0x30,
        &der_tlv(
            0x31,
            &der_tlv(
                0x30,
                &[
                    der_tlv(0x06, &[0x55, 0x04, 0x03]),
                    der_tlv(0x0c, b"www.example.com"),
                ]
                .concat(),
            ),
        ),
    );
    let validity = der_tlv(
        0x30,
        &[
            der_tlv(0x17, b"240101000000Z"),
            der_tlv(0x17, b"350101000000Z"),
        ]
        .concat(),
    );
    let mut pk_bits = Vec::with_capacity(33);
    pk_bits.push(0x00);
    pk_bits.extend_from_slice(ed_pub);
    let spki = der_tlv(0x30, &[alg_ed.clone(), der_tlv(0x03, &pk_bits)].concat());
    let tbs = der_tlv(
        0x30,
        &[ver, serial, alg_ed.clone(), cn.clone(), validity, cn, spki].concat(),
    );
    let mut sig_bits = Vec::with_capacity(65);
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(sig64);
    der_tlv(0x30, &[tbs, alg_ed, der_tlv(0x03, &sig_bits)].concat())
}

fn tls13_hkdf_expand_label_256(secret: &[u8], label: &[u8], ctx: &[u8], len: usize) -> Vec<u8> {
    let mut info = Vec::with_capacity(16 + label.len() + ctx.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(ctx.len() as u8);
    info.extend_from_slice(ctx);
    let mut out = vec![0u8; len];
    Hkdf::<Sha256>::from_prk(secret)
        .unwrap()
        .expand(&info, &mut out)
        .unwrap();
    out
}

fn tls13_seal_256(
    key: &Aes128Gcm,
    iv: &[u8; 12],
    seq: &mut u64,
    inner_type: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut nonce = *iv;
    let sb = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= sb[i];
    }
    *seq += 1;
    let enc_len = payload.len() + 1 + 16;
    let hdr = [
        0x17,
        0x03,
        0x03,
        ((enc_len >> 8) & 0xff) as u8,
        (enc_len & 0xff) as u8,
    ];
    let mut pt = Vec::with_capacity(payload.len() + 1);
    pt.extend_from_slice(payload);
    pt.push(inner_type);
    let ct = key
        .encrypt(
            Nonce::from_slice(&nonce),
            aes_gcm::aead::Payload {
                msg: &pt,
                aad: &hdr,
            },
        )
        .unwrap();
    let mut out = Vec::with_capacity(5 + ct.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&ct);
    out
}

fn tls13_open_256(
    key: &Aes128Gcm,
    iv: &[u8; 12],
    seq: &mut u64,
    hdr: &[u8; 5],
    body: &[u8],
) -> (u8, Vec<u8>) {
    let mut nonce = *iv;
    let sb = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= sb[i];
    }
    *seq += 1;
    let pt = key
        .decrypt(
            Nonce::from_slice(&nonce),
            aes_gcm::aead::Payload {
                msg: body,
                aad: hdr,
            },
        )
        .unwrap();
    let idx = pt.iter().rposition(|&b| b != 0).unwrap();
    (pt[idx], pt[..idx].to_vec())
}

async fn read_tls_rec(s: &mut TcpStream) -> std::io::Result<([u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).await?;
    Ok((hdr, body))
}

fn extract_client_x25519_key_share(ch: &[u8]) -> [u8; 32] {
    let mut pos = 4 + 2 + 32;
    let sid_len = ch[pos] as usize;
    pos += 1 + sid_len;
    let cs_len = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
    pos += 2 + cs_len;
    let comp_len = ch[pos] as usize;
    pos += 1 + comp_len;
    let ext_len = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
    pos += 2;
    let end = pos + ext_len;
    while pos + 4 <= end {
        let et = u16::from_be_bytes([ch[pos], ch[pos + 1]]);
        let el = u16::from_be_bytes([ch[pos + 2], ch[pos + 3]]) as usize;
        pos += 4;
        if et == 0x0033 {
            let mut kpos = pos + 2;
            let kend = pos + el;
            while kpos + 4 <= kend {
                let grp = u16::from_be_bytes([ch[kpos], ch[kpos + 1]]);
                let kl = u16::from_be_bytes([ch[kpos + 2], ch[kpos + 3]]) as usize;
                kpos += 4;
                if grp == 0x001d && kl == 32 {
                    return ch[kpos..kpos + 32].try_into().unwrap();
                }
                kpos += kl;
            }
        }
        pos += el;
    }
    panic!("ClientHello missing X25519 key_share");
}

fn self_signed_server_config() -> Arc<rustls::ServerConfig> {
    let (cert, key) = generate_self_signed_tls();
    Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
    )
}

async fn read_tls_server_flight(up: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(2048);
    let mut seen_app = false;
    loop {
        let mut hdr = [0u8; 5];
        if seen_app {
            match tokio::time::timeout(Duration::from_millis(15), up.read_exact(&mut hdr)).await {
                Ok(Ok(_)) => {}
                _ => break,
            }
        } else {
            up.read_exact(&mut hdr).await?;
        }
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; len];
        up.read_exact(&mut body).await?;
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&body);
        if hdr[0] == 0x17 {
            seen_app = true;
        }
    }
    Ok(out)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_reality_vision_utls_and_xudp_e2e() {
    use fletch::transport::reality::{
        extract_ed25519_cert_pubkey_and_sig, parse_reality_public_key, parse_reality_short_id,
        x25519, x25519_basepoint, x25519_checked,
    };
    use hmac::Mac;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use sha2::Sha512;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    init_crypto_provider();

    // 1. RFC 7748 X25519 official test vectors + ring::agreement cross-check + low-order rejection
    {
        let s1: [u8; 32] =
            hex::decode("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
                .unwrap()
                .try_into()
                .unwrap();
        let u1: [u8; 32] =
            hex::decode("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
                .unwrap()
                .try_into()
                .unwrap();
        let exp1: [u8; 32] =
            hex::decode("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
                .unwrap()
                .try_into()
                .unwrap();
        assert_eq!(x25519(s1, u1), exp1, "RFC 7748 §5.2 vector 1 failed");

        let alice_priv: [u8; 32] =
            hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .unwrap()
                .try_into()
                .unwrap();
        let alice_pub: [u8; 32] =
            hex::decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
                .unwrap()
                .try_into()
                .unwrap();
        let bob_priv: [u8; 32] =
            hex::decode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
                .unwrap()
                .try_into()
                .unwrap();
        let bob_pub: [u8; 32] =
            hex::decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
                .unwrap()
                .try_into()
                .unwrap();
        let shared: [u8; 32] =
            hex::decode("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
                .unwrap()
                .try_into()
                .unwrap();
        assert_eq!(x25519_basepoint(alice_priv), alice_pub);
        assert_eq!(x25519_basepoint(bob_priv), bob_pub);
        assert_eq!(x25519_checked(alice_priv, bob_pub).unwrap(), shared);
        assert_eq!(x25519_checked(bob_priv, alice_pub).unwrap(), shared);

        // Cross-check against ring::agreement::X25519
        let rng = ring::rand::SystemRandom::new();
        let r_priv =
            ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::X25519, &rng).unwrap();
        let r_pub: [u8; 32] = r_priv
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let our_shared = x25519_checked(alice_priv, r_pub).unwrap();
        let ring_shared: [u8; 32] = ring::agreement::agree_ephemeral(
            r_priv,
            &ring::agreement::UnparsedPublicKey::new(&ring::agreement::X25519, &alice_pub),
            |k| k.try_into().unwrap(),
        )
        .unwrap();
        assert_eq!(
            our_shared, ring_shared,
            "X25519 must match ring::agreement bit-for-bit"
        );
        assert!(
            x25519_checked(alice_priv, [0u8; 32]).is_err(),
            "low-order all-zero point must be rejected"
        );
    }

    // 2. Config validation: YAML numeric short-id, URL-safe/standard base64 pubkey, Vision constraints
    let tmp_geo = tempfile::tempdir().unwrap();
    let dns = DnsResolver::new(
        &Default::default(),
        &Default::default(),
        Arc::new(GeoDatabase::open(tmp_geo.path())),
        false,
    );
    let uid = uuid::Uuid::new_v4();
    let srv_priv: [u8; 32] = [0x42; 32];
    let srv_pub = x25519_basepoint(srv_priv);
    let srv_pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(srv_pub);
    assert_eq!(parse_reality_public_key(&srv_pub_b64).unwrap(), srv_pub);
    assert_eq!(
        parse_reality_short_id("12345678").unwrap(),
        [0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0]
    );
    assert_eq!(
        parse_reality_short_id("abc").unwrap(),
        [0xab, 0xc0, 0, 0, 0, 0, 0, 0]
    );
    assert!(parse_reality_short_id("zzzz").is_err());

    let numeric_sid_cfg: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
        "name: num-sid\ntype: vless\nserver: 127.0.0.1\nport: 443\nuuid: {uid}\nflow: xtls-rprx-vision\nreality-opts:\n  public-key: {srv_pub_b64}\n  short-id: 12345678\n"
    )).unwrap();
    assert!(fletch::proxy::outbound::build_outbound(&numeric_sid_cfg, dns.clone(), true).is_ok());

    let vision_ws_cfg: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
        "name: bad-v-ws\ntype: vless\nserver: 127.0.0.1\nport: 443\nuuid: {uid}\ntls: true\nnetwork: ws\nflow: xtls-rprx-vision\n"
    )).unwrap();
    assert!(fletch::proxy::outbound::build_outbound(&vision_ws_cfg, dns.clone(), true).is_err());

    // 3. In-process mock REALITY + Vision + XUDP server
    let expected_sid = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
    let observed_direct_splice = Arc::new(AtomicBool::new(false));
    let observed_plain_end = Arc::new(AtomicBool::new(false));
    let observed_decoy_post_hs_bytes = Arc::new(AtomicUsize::new(0));
    let observed_xudp_targets = Arc::new(AtomicUsize::new(0));

    let inner_tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let inner_tls_port = inner_tls_listener.local_addr().unwrap().port();
    let inner_srv_cfg = self_signed_server_config();
    let inner_acceptor = TlsAcceptor::from(inner_srv_cfg);
    tokio::spawn(async move {
        while let Ok((s, _)) = inner_tls_listener.accept().await {
            let acc = inner_acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut ts) = acc.accept(s).await {
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = ts.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if ts.write_all(&buf[..n]).await.is_err() || ts.flush().await.is_err() {
                            break;
                        }
                    }
                    let _ = ts.shutdown().await;
                }
            });
        }
    });

    let plain_echo_addr = start_tcp_echo_server().await;
    let udp_echo_1 = start_udp_echo_server().await;
    let udp_echo_2 = start_udp_echo_server().await;

    let reality_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reality_port = reality_listener.local_addr().unwrap().port();
    let obs_direct_c = observed_direct_splice.clone();
    let obs_end_c = observed_plain_end.clone();
    let obs_decoy_c = observed_decoy_post_hs_bytes.clone();
    let obs_xudp_c = observed_xudp_targets.clone();
    let uid_bytes = *uid.as_bytes();

    tokio::spawn(async move {
        while let Ok((mut s, _)) = reality_listener.accept().await {
            let obs_direct = obs_direct_c.clone();
            let obs_end = obs_end_c.clone();
            let obs_decoy = obs_decoy_c.clone();
            let obs_xudp = obs_xudp_c.clone();
            tokio::spawn(async move {
                // Read ClientHello TLS record
                let (ch_hdr, ch) = match read_tls_rec(&mut s).await {
                    Ok(v) => v,
                    Err(_) => return,
                };
                assert_eq!(ch_hdr[0], 0x16);
                assert_eq!(ch[0], 0x01);
                let client_random: [u8; 32] = ch[6..38].try_into().unwrap();
                assert_eq!(ch[38], 0x20);
                let sealed_sid: [u8; 32] = ch[39..71].try_into().unwrap();
                let client_pub = extract_client_x25519_key_share(&ch);

                let auth_shared = x25519(srv_priv, client_pub);
                let mut auth_key = [0u8; 32];
                Hkdf::<Sha256>::new(Some(&client_random[..20]), &auth_shared)
                    .expand(b"REALITY", &mut auth_key)
                    .unwrap();
                let mut aad = ch.clone();
                aad[39..71].fill(0);
                let auth_aead = Aes256Gcm::new_from_slice(&auth_key).unwrap();
                let dec_sid = auth_aead.decrypt(
                    Nonce::from_slice(&client_random[20..32]),
                    aes_gcm::aead::Payload {
                        msg: &sealed_sid,
                        aad: &aad,
                    },
                );
                let is_authed = dec_sid
                    .as_ref()
                    .is_ok_and(|pt| pt.len() == 16 && pt[8..16] == expected_sid);

                // ServerHello (TLS 1.3 + AES_128_GCM_SHA256 + X25519)
                let srv_eph_priv: [u8; 32] = rand::random();
                let srv_eph_pub = x25519_basepoint(srv_eph_priv);
                let mut sh_body = Vec::new();
                sh_body.extend_from_slice(&[0x03, 0x03]);
                let srv_rand: [u8; 32] = rand::random();
                sh_body.extend_from_slice(&srv_rand);
                sh_body.push(0x20);
                sh_body.extend_from_slice(&sealed_sid);
                sh_body.extend_from_slice(&0x1301u16.to_be_bytes());
                sh_body.push(0x00);
                let mut sh_exts = Vec::new();
                sh_exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
                sh_exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
                sh_exts.extend_from_slice(&srv_eph_pub);
                sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&sh_exts);
                let mut sh = vec![
                    0x02,
                    0,
                    (sh_body.len() >> 8) as u8,
                    (sh_body.len() & 0xff) as u8,
                ];
                sh.extend_from_slice(&sh_body);
                let mut sh_rec = vec![
                    0x16,
                    0x03,
                    0x03,
                    (sh.len() >> 8) as u8,
                    (sh.len() & 0xff) as u8,
                ];
                sh_rec.extend_from_slice(&sh);
                sh_rec.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
                if s.write_all(&sh_rec).await.is_err() {
                    return;
                }

                // Key schedule (SHA-256)
                let mut tr = Sha256::new();
                tr.update(&ch);
                tr.update(&sh);
                let th_sh = tr.clone().finalize().to_vec();
                let tls_shared = x25519(srv_eph_priv, client_pub);
                let empty_h = Sha256::digest([]).to_vec();
                let (early, _) = Hkdf::<Sha256>::extract(Some(&[0u8; 32]), &[0u8; 32]);
                let d1 = tls13_hkdf_expand_label_256(&early, b"derived", &empty_h, 32);
                let (hs_sec, _) = Hkdf::<Sha256>::extract(Some(&d1), &tls_shared);
                let c_hs = tls13_hkdf_expand_label_256(&hs_sec, b"c hs traffic", &th_sh, 32);
                let s_hs = tls13_hkdf_expand_label_256(&hs_sec, b"s hs traffic", &th_sh, 32);
                let s_hs_key =
                    Aes128Gcm::new_from_slice(&tls13_hkdf_expand_label_256(&s_hs, b"key", &[], 16))
                        .unwrap();
                let s_hs_iv: [u8; 12] = tls13_hkdf_expand_label_256(&s_hs, b"iv", &[], 12)
                    .try_into()
                    .unwrap();
                let c_hs_key =
                    Aes128Gcm::new_from_slice(&tls13_hkdf_expand_label_256(&c_hs, b"key", &[], 16))
                        .unwrap();
                let c_hs_iv: [u8; 12] = tls13_hkdf_expand_label_256(&c_hs, b"iv", &[], 12)
                    .try_into()
                    .unwrap();
                let (mut s_hs_seq, mut c_hs_seq) = (0u64, 0u64);

                // EncryptedExtensions + Certificate (valid REALITY HMAC if is_authed, else decoy invalid sig) + CertVerify + Finished
                let ee = vec![0x08, 0, 0, 2, 0, 0];
                tr.update(&ee);

                let pkcs8 =
                    Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
                let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
                let ed_pub: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
                let sig64: [u8; 64] = if is_authed {
                    let mut mac = <hmac::Hmac<Sha512> as Mac>::new_from_slice(&auth_key).unwrap();
                    mac.update(&ed_pub);
                    mac.finalize().into_bytes().as_slice().try_into().unwrap()
                } else {
                    [0xde; 64] // Decoy / non-REALITY signature
                };
                let cert_der = build_mock_reality_ed25519_cert(&ed_pub, &sig64);
                assert_eq!(
                    extract_ed25519_cert_pubkey_and_sig(&cert_der).unwrap(),
                    (ed_pub, sig64)
                );
                let mut cert_body = vec![0x00]; // empty context
                let entry_len = 3 + cert_der.len() + 2;
                cert_body.extend_from_slice(&[
                    (entry_len >> 16) as u8,
                    (entry_len >> 8) as u8,
                    (entry_len & 0xff) as u8,
                ]);
                cert_body.extend_from_slice(&[
                    (cert_der.len() >> 16) as u8,
                    (cert_der.len() >> 8) as u8,
                    (cert_der.len() & 0xff) as u8,
                ]);
                cert_body.extend_from_slice(&cert_der);
                cert_body.extend_from_slice(&[0x00, 0x00]);
                let mut cert_msg = vec![
                    0x0b,
                    (cert_body.len() >> 16) as u8,
                    (cert_body.len() >> 8) as u8,
                    (cert_body.len() & 0xff) as u8,
                ];
                cert_msg.extend_from_slice(&cert_body);
                tr.update(&cert_msg);
                let th_cert = tr.clone().finalize().to_vec();

                let mut cv_input = vec![0x20u8; 64];
                cv_input.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                cv_input.extend_from_slice(&th_cert);
                let cv_sig = kp.sign(&cv_input);
                let mut cv_msg = vec![
                    0x0f,
                    0,
                    0,
                    (4 + cv_sig.as_ref().len()) as u8,
                    0x08,
                    0x07,
                    0,
                    cv_sig.as_ref().len() as u8,
                ];
                cv_msg.extend_from_slice(cv_sig.as_ref());
                tr.update(&cv_msg);
                let th_cv = tr.clone().finalize().to_vec();

                let s_fin_key = tls13_hkdf_expand_label_256(&s_hs, b"finished", &[], 32);
                let mut mac = <hmac::Hmac<Sha256> as Mac>::new_from_slice(&s_fin_key).unwrap();
                mac.update(&th_cv);
                let s_fin_data = mac.finalize().into_bytes();
                let mut s_fin = vec![0x14, 0, 0, 32];
                s_fin.extend_from_slice(&s_fin_data);
                tr.update(&s_fin);
                let th_sfin = tr.clone().finalize().to_vec();

                let mut flight = Vec::new();
                flight.extend_from_slice(&ee);
                flight.extend_from_slice(&cert_msg);
                flight.extend_from_slice(&cv_msg);
                flight.extend_from_slice(&s_fin);
                let enc_flight = tls13_seal_256(&s_hs_key, &s_hs_iv, &mut s_hs_seq, 0x16, &flight);
                if s.write_all(&enc_flight).await.is_err() {
                    return;
                }

                // Read client CCS + Finished
                let client_fin_ok = loop {
                    match read_tls_rec(&mut s).await {
                        Ok((h, _)) if h[0] == 0x14 => continue,
                        Ok((h, b)) if h[0] == 0x17 => {
                            let (it, _) =
                                tls13_open_256(&c_hs_key, &c_hs_iv, &mut c_hs_seq, &h, &b);
                            break it == 0x16;
                        }
                        _ => break false,
                    }
                };
                if !is_authed {
                    if client_fin_ok {
                        obs_decoy.fetch_add(1, Ordering::SeqCst);
                    }
                    return;
                }
                assert!(client_fin_ok);

                // Application traffic secrets + send a post-handshake NewSessionTicket (0x04) like Go crypto/tls
                let d2 = tls13_hkdf_expand_label_256(&hs_sec, b"derived", &empty_h, 32);
                let (master, _) = Hkdf::<Sha256>::extract(Some(&d2), &[0u8; 32]);
                let c_ap = tls13_hkdf_expand_label_256(&master, b"c ap traffic", &th_sfin, 32);
                let s_ap = tls13_hkdf_expand_label_256(&master, b"s ap traffic", &th_sfin, 32);
                let s_ap_key =
                    Aes128Gcm::new_from_slice(&tls13_hkdf_expand_label_256(&s_ap, b"key", &[], 16))
                        .unwrap();
                let s_ap_iv: [u8; 12] = tls13_hkdf_expand_label_256(&s_ap, b"iv", &[], 12)
                    .try_into()
                    .unwrap();
                let c_ap_key =
                    Aes128Gcm::new_from_slice(&tls13_hkdf_expand_label_256(&c_ap, b"key", &[], 16))
                        .unwrap();
                let c_ap_iv: [u8; 12] = tls13_hkdf_expand_label_256(&c_ap, b"iv", &[], 12)
                    .try_into()
                    .unwrap();
                let (mut s_ap_seq, mut c_ap_seq) = (0u64, 0u64);

                let fake_nst = [0x04, 0, 0, 4, 0, 0, 0, 1];
                let _ = s
                    .write_all(&tls13_seal_256(
                        &s_ap_key,
                        &s_ap_iv,
                        &mut s_ap_seq,
                        0x16,
                        &fake_nst,
                    ))
                    .await;

                // Read first VLESS + Vision application record from client
                let mut plain_buf = BytesMut::new();
                async fn read_app(
                    s: &mut TcpStream,
                    key: &Aes128Gcm,
                    iv: &[u8; 12],
                    seq: &mut u64,
                ) -> std::io::Result<Vec<u8>> {
                    let (h, b) = read_tls_rec(s).await?;
                    let (it, p) = tls13_open_256(key, iv, seq, &h, &b);
                    assert_eq!(it, 0x17);
                    Ok(p)
                }
                while plain_buf.len() < 40 {
                    let p = match read_app(&mut s, &c_ap_key, &c_ap_iv, &mut c_ap_seq).await {
                        Ok(v) => v,
                        Err(_) => return,
                    };
                    plain_buf.extend_from_slice(&p);
                }
                assert_eq!(plain_buf[0], 0x00);
                assert_eq!(&plain_buf[1..17], &uid_bytes);
                let addons_len = plain_buf[17] as usize;
                assert_eq!(&plain_buf[18..18 + addons_len], b"\x0a\x10xtls-rprx-vision");
                let mut pos = 18 + addons_len;
                let cmd = plain_buf[pos];
                pos += 1;

                if cmd == 0x03 {
                    // XUDP over Vision!
                    let _ = plain_buf.split_to(pos);
                    while plain_buf.len() < 21 {
                        let p = read_app(&mut s, &c_ap_key, &c_ap_iv, &mut c_ap_seq)
                            .await
                            .unwrap();
                        plain_buf.extend_from_slice(&p);
                    }
                    assert_eq!(&plain_buf[..16], &uid_bytes);
                    let vcmd = plain_buf[16];
                    assert_eq!(vcmd, 0x01, "XUDP over Vision should emit CMD_END (0x01)");
                    let clen = u16::from_be_bytes([plain_buf[17], plain_buf[18]]) as usize;
                    let plen = u16::from_be_bytes([plain_buf[19], plain_buf[20]]) as usize;
                    let _ = plain_buf.split_to(21);
                    while plain_buf.len() < clen + plen {
                        let p = read_app(&mut s, &c_ap_key, &c_ap_iv, &mut c_ap_seq)
                            .await
                            .unwrap();
                        plain_buf.extend_from_slice(&p);
                    }
                    let mut xudp_stream = plain_buf.split_to(clen);
                    let _ = plain_buf.split_to(plen);

                    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    let mut first_resp = true;
                    for pkt_idx in 0..2 {
                        while xudp_stream.len() < 2 {
                            xudp_stream.extend_from_slice(&plain_buf.split());
                            if xudp_stream.len() < 2 {
                                let p = read_app(&mut s, &c_ap_key, &c_ap_iv, &mut c_ap_seq)
                                    .await
                                    .unwrap();
                                xudp_stream.extend_from_slice(&p);
                            }
                        }
                        let mlen = u16::from_be_bytes([xudp_stream[0], xudp_stream[1]]) as usize;
                        while xudp_stream.len() < 2 + mlen + 2 {
                            let p = read_app(&mut s, &c_ap_key, &c_ap_iv, &mut c_ap_seq)
                                .await
                                .unwrap();
                            xudp_stream.extend_from_slice(&p);
                        }
                        let meta = &xudp_stream[2..2 + mlen];
                        let status = meta[2];
                        assert_eq!(status, if pkt_idx == 0 { 0x01 } else { 0x02 });
                        assert_eq!(meta[4], 0x02);
                        let (target, consumed) = TargetAddr::parse_vless_slice(&meta[5..]).unwrap();
                        if pkt_idx == 0 {
                            assert_eq!(
                                meta.len() - 5 - consumed,
                                8,
                                "XUDP New frame must carry 8-byte GlobalID"
                            );
                        }
                        let dlen =
                            u16::from_be_bytes([xudp_stream[2 + mlen], xudp_stream[3 + mlen]])
                                as usize;
                        while xudp_stream.len() < 4 + mlen + dlen {
                            let p = read_app(&mut s, &c_ap_key, &c_ap_iv, &mut c_ap_seq)
                                .await
                                .unwrap();
                            xudp_stream.extend_from_slice(&p);
                        }
                        let data = xudp_stream[4 + mlen..4 + mlen + dlen].to_vec();
                        let _ = xudp_stream.split_to(4 + mlen + dlen);
                        obs_xudp.fetch_add(1, Ordering::SeqCst);

                        let dst: SocketAddr = target.host_port_string().parse().unwrap();
                        let mut rbuf = [0u8; 2048];
                        let (rn, rsrc) = loop {
                            udp_sock.send_to(&data, dst).await.unwrap();
                            if let Ok(Ok(res)) = tokio::time::timeout(
                                Duration::from_millis(250),
                                udp_sock.recv_from(&mut rbuf),
                            )
                            .await
                            {
                                break res;
                            }
                        };

                        let mut rmeta = BytesMut::new();
                        rmeta.put_u16(1);
                        rmeta.put_u8(0x02); // Keep
                        rmeta.put_u8(0x01); // OptionData
                        rmeta.put_u8(0x02); // UDP
                        TargetAddr::Ip(rsrc).write_vless(&mut rmeta).unwrap();
                        let mut rframe = BytesMut::new();
                        rframe.put_u16(rmeta.len() as u16);
                        rframe.put_slice(&rmeta);
                        rframe.put_u16(rn as u16);
                        rframe.put_slice(&rbuf[..rn]);

                        let mut out_plain = BytesMut::new();
                        if first_resp {
                            first_resp = false;
                            out_plain.put_slice(&[0x00, 0x00]); // VLESS resp hdr
                            out_plain.put_slice(&uid_bytes);
                            out_plain.put_u8(0x01); // CMD_END
                            out_plain.put_u16(rframe.len() as u16);
                            out_plain.put_u16(16);
                            out_plain.put_slice(&rframe);
                            out_plain.put_slice(&[0xaa; 16]);
                        } else {
                            out_plain.put_slice(&rframe);
                        }
                        let rec =
                            tls13_seal_256(&s_ap_key, &s_ap_iv, &mut s_ap_seq, 0x17, &out_plain);
                        s.write_all(&rec).await.unwrap();
                    }
                    return;
                }

                // TCP cmd == 0x01
                assert_eq!(cmd, 0x01);
                let (target, consumed) = TargetAddr::parse_vless_slice(&plain_buf[pos..]).unwrap();
                let _ = plain_buf.split_to(pos + consumed);
                let dst: SocketAddr = target.host_port_string().parse().unwrap();
                let mut up = TcpStream::connect(dst).await.unwrap();

                // Read client's first Vision frame (UUID + cmd + clen + plen + content + pad)
                while plain_buf.len() < 21 {
                    let p = read_app(&mut s, &c_ap_key, &c_ap_iv, &mut c_ap_seq)
                        .await
                        .unwrap();
                    plain_buf.extend_from_slice(&p);
                }
                assert_eq!(&plain_buf[..16], &uid_bytes);
                let vcmd1 = plain_buf[16];
                let clen1 = u16::from_be_bytes([plain_buf[17], plain_buf[18]]) as usize;
                let plen1 = u16::from_be_bytes([plain_buf[19], plain_buf[20]]) as usize;
                let _ = plain_buf.split_to(21);
                while plain_buf.len() < clen1 + plen1 {
                    let p = read_app(&mut s, &c_ap_key, &c_ap_iv, &mut c_ap_seq)
                        .await
                        .unwrap();
                    plain_buf.extend_from_slice(&p);
                }
                let content1 = plain_buf.split_to(clen1);
                let _ = plain_buf.split_to(plen1);

                if vcmd1 == 0x01 {
                    // Plain HTTP / non-TLS: stayed inside outer REALITY TLS
                    obs_end.store(true, Ordering::SeqCst);
                    up.write_all(&content1).await.unwrap();
                    let mut rbuf = vec![0u8; content1.len()];
                    up.read_exact(&mut rbuf).await.unwrap();
                    let mut out_plain = BytesMut::new();
                    out_plain.put_slice(&[0x00, 0x00]);
                    out_plain.put_slice(&uid_bytes);
                    out_plain.put_u8(0x01); // CMD_END
                    out_plain.put_u16(rbuf.len() as u16);
                    out_plain.put_u16(24);
                    out_plain.put_slice(&rbuf);
                    out_plain.put_slice(&[0x55; 24]);
                    let rec = tls13_seal_256(&s_ap_key, &s_ap_iv, &mut s_ap_seq, 0x17, &out_plain);
                    s.write_all(&rec).await.unwrap();
                    return;
                }

                // Inner TLS 1.3 handshake over Vision -> forward ClientHello to inner TLS server
                assert_eq!(vcmd1, 0x00);
                up.write_all(&content1).await.unwrap();

                // Read complete inner server TLS 1.3 flight (ServerHello + CCS + EncryptedExtensions/Cert/CertVerify/Finished)
                let srv_hs = read_tls_server_flight(&mut up).await.unwrap();
                // Split server flight before first 0x17 0x03 0x03 record if present, send ServerHello.. with CMD_DIRECT (0x02)!
                let mut out_plain = BytesMut::new();
                out_plain.put_slice(&[0x00, 0x00]); // VLESS resp hdr
                out_plain.put_slice(&uid_bytes);
                out_plain.put_u8(0x02); // CMD_DIRECT -> switches client RX to raw TCP immediately after this frame!
                out_plain.put_u16(srv_hs.len() as u16);
                out_plain.put_u16(32);
                out_plain.put_slice(&srv_hs);
                out_plain.put_slice(&[0x77; 32]);
                let rec = tls13_seal_256(&s_ap_key, &s_ap_iv, &mut s_ap_seq, 0x17, &out_plain);
                s.write_all(&rec).await.unwrap();
                s.flush().await.unwrap();

                // Read client Vision frames until client emits CMD_DIRECT (0x02) on its inner TLS 1.3 Finished/AppData!
                loop {
                    while plain_buf.len() < 5 {
                        let p = read_app(&mut s, &c_ap_key, &c_ap_iv, &mut c_ap_seq)
                            .await
                            .unwrap();
                        plain_buf.extend_from_slice(&p);
                    }
                    let vcmd = plain_buf[0];
                    let clen = u16::from_be_bytes([plain_buf[1], plain_buf[2]]) as usize;
                    let plen = u16::from_be_bytes([plain_buf[3], plain_buf[4]]) as usize;
                    let _ = plain_buf.split_to(5);
                    while plain_buf.len() < clen + plen {
                        let p = read_app(&mut s, &c_ap_key, &c_ap_iv, &mut c_ap_seq)
                            .await
                            .unwrap();
                        plain_buf.extend_from_slice(&p);
                    }
                    let content = plain_buf.split_to(clen);
                    let _ = plain_buf.split_to(plen);
                    up.write_all(&content).await.unwrap();
                    if vcmd == 0x02 {
                        obs_direct.store(true, Ordering::SeqCst);
                        break;
                    }
                }
                // Both directions are now RAW TCP direct copy (no outer TLS encryption/decryption!)
                let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
            });
        }
    });

    // (a) Inner TLS 1.3 128 KiB roundtrip over VLESS + REALITY + Vision (verifies CMD_DIRECT raw splice!)
    {
        let cfg: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
            "name: vl-reality\ntype: vless\nserver: 127.0.0.1\nport: {reality_port}\nuuid: {uid}\ntls: true\nservername: www.example.com\nclient-fingerprint: chrome\nflow: xtls-rprx-vision\nreality-opts:\n  public-key: {srv_pub_b64}\n  short-id: '0123456789abcdef'\n"
        )).unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let meta = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], inner_tls_port))),
        );
        let dialed = ob.dial_tcp(&meta).await.unwrap();
        let inner_tls = fletch::transport::tls::connect_tls(
            dialed.stream,
            &fletch::transport::tls::TlsOptions {
                sni: "inner.vision.test".into(),
                alpn: vec![],
                skip_cert_verify: true,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let payload: Vec<u8> = (0..(128 * 1024))
            .map(|i| ((i * 31 + 7) & 0xff) as u8)
            .collect();
        let (mut r, mut w) = tokio::io::split(inner_tls);
        let p_tx = payload.clone();
        let tx_task = tokio::spawn(async move {
            w.write_all(&p_tx).await.unwrap();
            w.flush().await.unwrap();
        });
        let mut got = vec![0u8; payload.len()];
        r.read_exact(&mut got).await.unwrap();
        tx_task.await.unwrap();
        assert_eq!(
            got, payload,
            "128 KiB inner TLS 1.3 payload over REALITY+Vision must match byte-for-byte"
        );
        assert!(
            observed_direct_splice.load(Ordering::SeqCst),
            "Vision CMD_DIRECT (0x02) raw TCP splice must engage"
        );
    }

    // (b) Plain TCP/HTTP over VLESS + REALITY + Vision (firefox fingerprint -> CMD_END 0x01)
    {
        let cfg: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
            "name: vl-reality-ff\ntype: vless\nserver: 127.0.0.1\nport: {reality_port}\nuuid: {uid}\ntls: true\nservername: www.example.com\nclient-fingerprint: firefox\nflow: xtls-rprx-vision\nreality-opts:\n  public-key: {srv_pub_b64}\n  short-id: '0123456789abcdef'\n"
        )).unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let meta =
            Metadata::from_target(Network::Tcp, "test", None, TargetAddr::Ip(plain_echo_addr));
        let mut dialed = ob.dial_tcp(&meta).await.unwrap();
        let req = b"PLAIN-VISION-ECHO-PAYLOAD-0123456789-ABCDEFGHIJK";
        dialed.stream.write_all(req).await.unwrap();
        dialed.stream.flush().await.unwrap();
        let mut got = vec![0u8; req.len()];
        dialed.stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, req);
        assert!(
            observed_plain_end.load(Ordering::SeqCst),
            "Plain HTTP over Vision must trigger CMD_END (0x01)"
        );
    }

    // (c) Decoy fallback / wrong short-id MUST fail handshake with 0 VLESS UUID bytes leaked
    {
        let cfg: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
            "name: vl-bad-sid\ntype: vless\nserver: 127.0.0.1\nport: {reality_port}\nuuid: {uid}\ntls: true\nservername: www.example.com\nflow: xtls-rprx-vision\nreality-opts:\n  public-key: {srv_pub_b64}\n  short-id: 'deadbeef'\n"
        )).unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let meta =
            Metadata::from_target(Network::Tcp, "test", None, TargetAddr::Ip(plain_echo_addr));
        let err = ob
            .dial_tcp(&meta)
            .await
            .err()
            .expect("wrong short-id must be rejected on REALITY cert HMAC");
        assert!(
            err.to_string().contains("REALITY"),
            "unexpected error: {err}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            observed_decoy_post_hs_bytes.load(Ordering::SeqCst),
            0,
            "must abort before sending Client Finished or VLESS UUID"
        );
    }

    // (d) XUDP multi-target UDP over REALITY+Vision + UDP :443 block check
    {
        let cfg: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
            "name: vl-xudp\ntype: vless\nserver: 127.0.0.1\nport: {reality_port}\nuuid: {uid}\ntls: true\nudp: true\nservername: www.example.com\nflow: xtls-rprx-vision\nreality-opts:\n  public-key: {srv_pub_b64}\n  short-id: '0123456789abcdef'\n"
        )).unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let meta_443 = Metadata::from_target(
            Network::Udp,
            "test",
            None,
            TargetAddr::Ip(SocketAddr::from(([1, 1, 1, 1], 443))),
        );
        assert!(
            ob.dial_udp(&meta_443).await.is_err(),
            "xtls-rprx-vision must block UDP :443 (QUIC)"
        );

        let meta_u = Metadata::from_target(Network::Udp, "test", None, TargetAddr::Ip(udp_echo_1));
        let dialed = ob.dial_udp(&meta_u).await.unwrap();
        dialed
            .conn
            .send_to(b"xudp-one", &TargetAddr::Ip(udp_echo_1))
            .await
            .unwrap();
        let mut rbuf = [0u8; 256];
        let (n1, src1) =
            tokio::time::timeout(Duration::from_secs(5), dialed.conn.recv_from(&mut rbuf))
                .await
                .expect("e2e stage (d) XUDP #1 timed out")
                .unwrap();
        assert_eq!(&rbuf[..n1], b"xudp-one");
        assert_eq!(src1, TargetAddr::Ip(udp_echo_1));

        dialed
            .conn
            .send_to(b"xudp-two", &TargetAddr::Ip(udp_echo_2))
            .await
            .unwrap();
        let (n2, src2) =
            tokio::time::timeout(Duration::from_secs(5), dialed.conn.recv_from(&mut rbuf))
                .await
                .expect("e2e stage (d) XUDP #2 timed out")
                .unwrap();
        assert_eq!(&rbuf[..n2], b"xudp-two");
        assert_eq!(src2, TargetAddr::Ip(udp_echo_2));
        assert_eq!(observed_xudp_targets.load(Ordering::SeqCst), 2);
    }

    // (e) Standard TLS (rustls) + XTLS-Vision raw TCP splice (non-REALITY node with flow: xtls-rprx-vision)
    {
        let outer_srv_cfg = self_signed_server_config();
        let std_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std_port = std_listener.local_addr().unwrap().port();
        let std_direct = Arc::new(AtomicBool::new(false));
        let std_direct_c = std_direct.clone();
        tokio::spawn(async move {
            let (mut s, _) = std_listener.accept().await.unwrap();
            let mut conn = rustls::ServerConnection::new(outer_srv_cfg).unwrap();
            let mut raw_in = BytesMut::with_capacity(8192);
            let mut tmp = [0u8; 4096];
            while conn.is_handshaking() {
                while conn.wants_write() {
                    let mut out = Vec::new();
                    conn.write_tls(&mut out).unwrap();
                    s.write_all(&out).await.unwrap();
                }
                if !conn.is_handshaking() {
                    break;
                }
                while raw_in.len() < 5 {
                    let n = match s.read(&mut tmp).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    raw_in.extend_from_slice(&tmp[..n]);
                }
                let rl = u16::from_be_bytes([raw_in[3], raw_in[4]]) as usize;
                while raw_in.len() < 5 + rl {
                    let n = match s.read(&mut tmp).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    raw_in.extend_from_slice(&tmp[..n]);
                }
                let rec = raw_in.split_to(5 + rl);
                let mut cur = std::io::Cursor::new(&rec[..]);
                conn.read_tls(&mut cur).unwrap();
                conn.process_new_packets().unwrap();
            }
            while conn.wants_write() {
                let mut out = Vec::new();
                conn.write_tls(&mut out).unwrap();
                s.write_all(&out).await.unwrap();
            }
            async fn read_one(
                s: &mut TcpStream,
                raw_in: &mut BytesMut,
                conn: &mut rustls::ServerConnection,
            ) -> std::io::Result<Vec<u8>> {
                let mut t = [0u8; 4096];
                loop {
                    let mut out = [0u8; 4096];
                    match std::io::Read::read(&mut conn.reader(), &mut out) {
                        Ok(n) if n > 0 => return Ok(out[..n].to_vec()),
                        _ => {}
                    }
                    while raw_in.len() < 5 {
                        let n = s.read(&mut t).await?;
                        if n == 0 {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "EOF",
                            ));
                        }
                        raw_in.extend_from_slice(&t[..n]);
                    }
                    let rl = u16::from_be_bytes([raw_in[3], raw_in[4]]) as usize;
                    while raw_in.len() < 5 + rl {
                        let n = s.read(&mut t).await?;
                        if n == 0 {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "EOF",
                            ));
                        }
                        raw_in.extend_from_slice(&t[..n]);
                    }
                    let rec = raw_in.split_to(5 + rl);
                    let mut cur = std::io::Cursor::new(&rec[..]);
                    conn.read_tls(&mut cur).unwrap();
                    conn.process_new_packets().unwrap();
                }
            }
            let mut pb = BytesMut::new();
            while pb.len() < 40 {
                let Ok(chunk) = read_one(&mut s, &mut raw_in, &mut conn).await else {
                    return;
                };
                pb.extend_from_slice(&chunk);
            }
            let addons_len = pb[17] as usize;
            let pos = 18 + addons_len + 1;
            let (target, consumed) = TargetAddr::parse_vless_slice(&pb[pos..]).unwrap();
            let _ = pb.split_to(pos + consumed);
            let mut up = TcpStream::connect(target.host_port_string()).await.unwrap();
            while pb.len() < 21 {
                let Ok(chunk) = read_one(&mut s, &mut raw_in, &mut conn).await else {
                    return;
                };
                pb.extend_from_slice(&chunk);
            }
            let clen = u16::from_be_bytes([pb[17], pb[18]]) as usize;
            let plen = u16::from_be_bytes([pb[19], pb[20]]) as usize;
            let _ = pb.split_to(21);
            while pb.len() < clen + plen {
                let Ok(chunk) = read_one(&mut s, &mut raw_in, &mut conn).await else {
                    return;
                };
                pb.extend_from_slice(&chunk);
            }
            let ch_inner = pb.split_to(clen);
            let _ = pb.split_to(plen);
            up.write_all(&ch_inner).await.unwrap();
            let sh_inner = read_tls_server_flight(&mut up).await.unwrap();
            let mut resp = BytesMut::new();
            resp.put_slice(&[0x00, 0x00]);
            resp.put_slice(&uid_bytes);
            resp.put_u8(0x02);
            resp.put_u16(sh_inner.len() as u16);
            resp.put_u16(16);
            resp.put_slice(&sh_inner);
            resp.put_slice(&[0x33; 16]);
            std::io::Write::write_all(&mut conn.writer(), &resp).unwrap();
            while conn.wants_write() {
                let mut out = Vec::new();
                conn.write_tls(&mut out).unwrap();
                s.write_all(&out).await.unwrap();
            }
            loop {
                while pb.len() < 5 {
                    let Ok(chunk) = read_one(&mut s, &mut raw_in, &mut conn).await else {
                        return;
                    };
                    pb.extend_from_slice(&chunk);
                }
                let vcmd = pb[0];
                let cl = u16::from_be_bytes([pb[1], pb[2]]) as usize;
                let pl = u16::from_be_bytes([pb[3], pb[4]]) as usize;
                let _ = pb.split_to(5);
                while pb.len() < cl + pl {
                    let Ok(chunk) = read_one(&mut s, &mut raw_in, &mut conn).await else {
                        return;
                    };
                    pb.extend_from_slice(&chunk);
                }
                let c = pb.split_to(cl);
                let _ = pb.split_to(pl);
                up.write_all(&c).await.unwrap();
                if vcmd == 0x02 {
                    std_direct_c.store(true, Ordering::SeqCst);
                    break;
                }
            }
            if !raw_in.is_empty() {
                up.write_all(&raw_in).await.unwrap();
            }
            let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
        });

        let cfg: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
            "name: vl-std-vision\ntype: vless\nserver: 127.0.0.1\nport: {std_port}\nuuid: {uid}\ntls: true\nskip-cert-verify: true\nservername: outer.vision.test\nflow: xtls-rprx-vision-udp443\n"
        )).unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let meta = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], inner_tls_port))),
        );
        let dialed = ob.dial_tcp(&meta).await.unwrap();
        let inner_tls = fletch::transport::tls::connect_tls(
            dialed.stream,
            &fletch::transport::tls::TlsOptions {
                sni: "inner.vision.test".into(),
                alpn: vec![],
                skip_cert_verify: true,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let payload: Vec<u8> = (0..(64 * 1024))
            .map(|i| ((i * 17 + 3) & 0xff) as u8)
            .collect();
        let (mut r, mut w) = tokio::io::split(inner_tls);
        let p_tx = payload.clone();
        let tx = tokio::spawn(async move {
            w.write_all(&p_tx).await.unwrap();
            w.flush().await.unwrap();
        });
        let mut got = vec![0u8; payload.len()];
        r.read_exact(&mut got).await.unwrap();
        tx.await.unwrap();
        assert_eq!(got, payload);
        assert!(
            std_direct.load(Ordering::SeqCst),
            "Standard TLS + Vision must also engage CMD_DIRECT raw splice"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_reality_vision_xudp_live_sing_box_interop() {
    let sb_exe = std::path::Path::new(r"d:\WorkFiles\Kernel\sing-box\sing-box.exe");
    if !sb_exe.exists() {
        return; // Gracefully skipped on CI runners without local sing-box binary
    }
    init_crypto_provider();

    // Local TLS 1.3 decoy server for sing-box REALITY handshake fallback target
    let decoy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_port = decoy_listener.local_addr().unwrap().port();
    let decoy_tls_cfg = self_signed_server_config();
    let decoy_acc = TlsAcceptor::from(decoy_tls_cfg);
    tokio::spawn(async move {
        while let Ok((s, _)) = decoy_listener.accept().await {
            let acc = decoy_acc.clone();
            tokio::spawn(async move {
                if let Ok(mut ts) = acc.accept(s).await {
                    let mut b = [0u8; 1024];
                    let _ = ts.read(&mut b).await;
                    let _ = ts.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nDECOY").await;
                    let _ = ts.shutdown().await;
                }
            });
        }
    });

    // Inner TLS 1.3 echo target + plain TCP echo + 2 UDP echo targets
    let inner_tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let inner_tls_port = inner_tls_listener.local_addr().unwrap().port();
    let inner_tls_cfg = self_signed_server_config();
    let inner_acc = TlsAcceptor::from(inner_tls_cfg);
    tokio::spawn(async move {
        while let Ok((s, _)) = inner_tls_listener.accept().await {
            let acc = inner_acc.clone();
            tokio::spawn(async move {
                if let Ok(mut ts) = acc.accept(s).await {
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = ts.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if ts.write_all(&buf[..n]).await.is_err() || ts.flush().await.is_err() {
                            break;
                        }
                    }
                    let _ = ts.shutdown().await;
                }
            });
        }
    });
    let plain_echo_addr = start_tcp_echo_server().await;
    let udp_echo_1 = start_udp_echo_server().await;
    let udp_echo_2 = start_udp_echo_server().await;

    // Reserve a free port for sing-box REALITY inbound
    let sb_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("sing-box-reality.json");
    let sb_uuid = "11111111-2222-3333-4444-555555555555";
    let sb_priv = "KLHaJcBtZAQmkTRcl9dQXziUs9X-vT6abAjECys071M";
    let sb_pub = "JIW9uxUzrvRXHKaPfzkSDrqrunIUelrajXlOSTk2EUU";
    let sb_json = format!(
        r#"{{
  "log": {{ "level": "warn" }},
  "inbounds": [{{
    "type": "vless",
    "listen": "127.0.0.1",
    "listen_port": {sb_port},
    "users": [{{ "uuid": "{sb_uuid}", "flow": "xtls-rprx-vision" }}],
    "tls": {{
      "enabled": true,
      "server_name": "www.example.com",
      "reality": {{
        "enabled": true,
        "handshake": {{ "server": "127.0.0.1", "server_port": {decoy_port} }},
        "private_key": "{sb_priv}",
        "short_id": ["0123456789abcdef"]
      }}
    }}
  }}],
  "outbounds": [{{ "type": "direct" }}]
}}"#
    );
    std::fs::write(&cfg_path, sb_json).unwrap();
    let sb_log_path = tmp.path().join("sing-box.log");
    let sb_log_file = std::fs::File::create(&sb_log_path).unwrap();

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _sb = ChildGuard(
        std::process::Command::new(sb_exe)
            .args(["run", "-c", cfg_path.to_str().unwrap()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::from(sb_log_file))
            .spawn()
            .expect("spawn sing-box.exe"),
    );

    // Wait until sing-box REALITY inbound starts listening
    let mut ready = false;
    for _ in 0..40 {
        if TcpStream::connect(("127.0.0.1", sb_port)).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        ready,
        "sing-box REALITY inbound did not start listening on 127.0.0.1:{sb_port}"
    );

    let dns = DnsResolver::new(
        &Default::default(),
        &Default::default(),
        Arc::new(GeoDatabase::open(tmp.path())),
        false,
    );
    let cfg: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
        "name: sb-reality\ntype: vless\nserver: 127.0.0.1\nport: {sb_port}\nuuid: {sb_uuid}\ntls: true\nudp: true\nservername: www.example.com\nclient-fingerprint: chrome\nflow: xtls-rprx-vision\nreality-opts:\n  public-key: {sb_pub}\n  short-id: '0123456789abcdef'\n"
    )).unwrap();
    let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();

    // 1. Live sing-box REALITY + Vision + Inner TLS 1.3 (128 KiB direct splice!)
    {
        let meta = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], inner_tls_port))),
        );
        let dialed = ob.dial_tcp(&meta).await.unwrap_or_else(|e| {
            let log = std::fs::read_to_string(&sb_log_path).unwrap_or_default();
            panic!("live sing-box REALITY handshake failed: {e}\nsing-box log:\n{log}");
        });
        let inner_tls = fletch::transport::tls::connect_tls(
            dialed.stream,
            &fletch::transport::tls::TlsOptions { sni: "inner.singbox.test".into(), alpn: vec![], skip_cert_verify: true },
            Duration::from_secs(5),
        ).await.unwrap_or_else(|e| {
            let log = std::fs::read_to_string(&sb_log_path).unwrap_or_default();
            panic!("inner TLS 1.3 handshake over live sing-box REALITY+Vision failed: {e}\nsing-box log:\n{log}");
        });
        let payload: Vec<u8> = (0..(128 * 1024))
            .map(|i| ((i * 29 + 11) & 0xff) as u8)
            .collect();
        let (mut r, mut w) = tokio::io::split(inner_tls);
        let p_tx = payload.clone();
        let tx = tokio::spawn(async move {
            w.write_all(&p_tx).await.unwrap();
            w.flush().await.unwrap();
        });
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(5), r.read_exact(&mut got))
            .await
            .unwrap_or_else(|_| {
                let log = std::fs::read_to_string(&sb_log_path).unwrap_or_default();
                panic!("stage 1 timed out waiting for 128 KiB echo\nsing-box log:\n{log}");
            })
            .unwrap();
        tx.await.unwrap();
        assert_eq!(
            got, payload,
            "live sing-box REALITY+Vision 128 KiB inner TLS 1.3 payload mismatch"
        );
    }

    // 2. Live sing-box REALITY + Vision plain TCP (CMD_END 0x01)
    {
        let meta =
            Metadata::from_target(Network::Tcp, "test", None, TargetAddr::Ip(plain_echo_addr));
        let mut dialed = ob.dial_tcp(&meta).await.unwrap();
        let req = b"PLAIN-SINGBOX-VISION-ECHO-0123456789-ABCDEF";
        dialed.stream.write_all(req).await.unwrap();
        dialed.stream.flush().await.unwrap();
        let mut got = vec![0u8; req.len()];
        tokio::time::timeout(Duration::from_secs(5), dialed.stream.read_exact(&mut got))
            .await
            .unwrap_or_else(|_| {
                let log = std::fs::read_to_string(&sb_log_path).unwrap_or_default();
                panic!("stage 2 plain TCP timed out\nsing-box log:\n{log}");
            })
            .unwrap();
        assert_eq!(&got, req, "live sing-box REALITY+Vision plain TCP mismatch");
    }

    // 3. Live sing-box REALITY + Vision + multi-target XUDP
    {
        let meta = Metadata::from_target(Network::Udp, "test", None, TargetAddr::Ip(udp_echo_1));
        let dialed = ob.dial_udp(&meta).await.unwrap();
        let mut rbuf = [0u8; 256];
        let mut got1 = None;
        for _ in 0..4 {
            dialed
                .conn
                .send_to(b"sb-xudp-1", &TargetAddr::Ip(udp_echo_1))
                .await
                .unwrap();
            if let Ok(res) =
                tokio::time::timeout(Duration::from_millis(600), dialed.conn.recv_from(&mut rbuf))
                    .await
            {
                got1 = Some(res.unwrap());
                break;
            }
        }
        let (n1, src1) = got1.unwrap_or_else(|| {
            let log = std::fs::read_to_string(&sb_log_path).unwrap_or_default();
            panic!("stage 3 XUDP #1 timed out after retries\nsing-box log:\n{log}");
        });
        assert_eq!(&rbuf[..n1], b"sb-xudp-1");
        assert_eq!(src1, TargetAddr::Ip(udp_echo_1));

        let mut got2 = None;
        for _ in 0..4 {
            dialed
                .conn
                .send_to(b"sb-xudp-2", &TargetAddr::Ip(udp_echo_2))
                .await
                .unwrap();
            if let Ok(res) =
                tokio::time::timeout(Duration::from_millis(600), dialed.conn.recv_from(&mut rbuf))
                    .await
            {
                got2 = Some(res.unwrap());
                break;
            }
        }
        let (n2, src2) = got2.unwrap_or_else(|| {
            let log = std::fs::read_to_string(&sb_log_path).unwrap_or_default();
            panic!("stage 3 XUDP #2 timed out after retries\nsing-box log:\n{log}");
        });
        assert_eq!(&rbuf[..n2], b"sb-xudp-2");
        assert_eq!(src2, TargetAddr::Ip(udp_echo_2));
    }

    // 4. Live sing-box wrong short-id -> decoy fallback rejected cleanly
    {
        let bad_cfg: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
            "name: sb-bad-sid\ntype: vless\nserver: 127.0.0.1\nport: {sb_port}\nuuid: {sb_uuid}\ntls: true\nservername: www.example.com\nflow: xtls-rprx-vision\nreality-opts:\n  public-key: {sb_pub}\n  short-id: 'ffffffff'\n"
        )).unwrap();
        let bad_ob = fletch::proxy::outbound::build_outbound(&bad_cfg, dns.clone(), true).unwrap();
        let meta =
            Metadata::from_target(Network::Tcp, "test", None, TargetAddr::Ip(plain_echo_addr));
        let err = bad_ob
            .dial_tcp(&meta)
            .await
            .err()
            .expect("sing-box decoy fallback must be rejected");
        assert!(
            err.to_string().contains("REALITY"),
            "unexpected decoy rejection error: {err}"
        );
    }
}

#[tokio::test]
async fn regression_v0161_anytls_fin_order_http_uri_hub_host_relay_lb_and_smart() {
    use fletch::proxy::group::smart::SmartGroup;
    use fletch::proxy::group::smart_engine::SmartNetwork;
    use fletch::proxy::group::MemberSource;
    use fletch::proxy::outbound::direct::DirectOutbound;
    use fletch::proxy::OutboundHandler;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio_util::sync::CancellationToken;

    async fn send_raw_http(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            match tokio::time::timeout(Duration::from_secs(2), s.read(&mut tmp)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => out.extend_from_slice(&tmp[..n]),
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let dns = DnsResolver::new(&Default::default(), &Default::default(), geo.clone(), false);

    // A. AnyTLS rapid write + immediate shutdown(): CMD_FIN must NEVER overtake CMD_SYN/CMD_PSH
    {
        let (cert, key) = generate_self_signed_tls();
        let srv_tls = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        );
        let acc = TlsAcceptor::from(srv_tls);
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = ln.local_addr().unwrap().port();
        let violations = Arc::new(AtomicUsize::new(0));
        let v_srv = violations.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = ln.accept().await {
                let acc = acc.clone();
                let v = v_srv.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else {
                        return;
                    };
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
                    let mut opened = std::collections::HashSet::<u32>::new();
                    let mut got_payload = std::collections::HashMap::<u32, Vec<u8>>::new();
                    let mut seen_addr = std::collections::HashSet::<u32>::new();
                    let mut hdr = [0u8; 7];
                    while tls.read_exact(&mut hdr).await.is_ok() {
                        let cmd = hdr[0];
                        let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                        let dlen = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                        let mut body = vec![0u8; dlen];
                        if dlen > 0 && tls.read_exact(&mut body).await.is_err() {
                            break;
                        }
                        match cmd {
                            1 => {
                                opened.insert(sid);
                            }
                            2 => {
                                if !opened.contains(&sid) {
                                    v.fetch_add(1, Ordering::SeqCst);
                                }
                                if seen_addr.insert(sid) {
                                    // First PSH carries SOCKS5 target address (+ possibly coalesced payload)
                                    let (_, off) = TargetAddr::parse_socks5_slice(&body).unwrap();
                                    got_payload
                                        .entry(sid)
                                        .or_default()
                                        .extend_from_slice(&body[off..]);
                                } else {
                                    got_payload.entry(sid).or_default().extend_from_slice(&body);
                                }
                            }
                            3 => {
                                // CMD_FIN must arrive AFTER CMD_SYN and full "HELLO-ANYTLS" payload!
                                let buf = got_payload.remove(&sid).unwrap_or_default();
                                if !opened.remove(&sid) || buf != b"HELLO-ANYTLS" {
                                    v.fetch_add(1, Ordering::SeqCst);
                                }
                                let mut resp = Vec::with_capacity(16);
                                resp.push(2);
                                resp.extend_from_slice(&sid.to_be_bytes());
                                resp.extend_from_slice(&2u16.to_be_bytes());
                                resp.extend_from_slice(b"OK");
                                resp.push(3);
                                resp.extend_from_slice(&sid.to_be_bytes());
                                resp.extend_from_slice(&0u16.to_be_bytes());
                                let _ = tls.write_all(&resp).await;
                                let _ = tls.flush().await;
                            }
                            _ => {}
                        }
                    }
                });
            }
        });
        let cfg: fletch::config::ProxyConfig = serde_yaml::from_str(&format!(
            "name: any-ord\ntype: anytls\nserver: 127.0.0.1\nport: {port}\npassword: pw\nskip-cert-verify: true\n"
        )).unwrap();
        let ob = fletch::proxy::outbound::build_outbound(&cfg, dns.clone(), true).unwrap();
        let meta = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Ip("127.0.0.1:80".parse().unwrap()),
        );
        for _ in 0..16 {
            let mut d = ob.dial_tcp(&meta).await.unwrap();
            d.stream.write_all(b"HELLO-ANYTLS").await.unwrap();
            d.stream.shutdown().await.unwrap();
            let mut ok = [0u8; 2];
            tokio::time::timeout(Duration::from_secs(3), d.stream.read_exact(&mut ok))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&ok, b"OK");
        }
        assert_eq!(
            violations.load(Ordering::SeqCst),
            0,
            "AnyTLS CMD_FIN overtook CMD_SYN/CMD_PSH"
        );
    }

    // B. Mixed HTTP inbound origin-form query containing `://` + port 0 rejection
    {
        let up_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up_ln.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = up_ln.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 512];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    }
                    let first = std::str::from_utf8(&buf)
                        .unwrap_or("")
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{first}",
                        first.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        let cfg =
            parse_and_validate_yaml("mixed-port: 0\nmode: direct\nlog-level: silent\n").unwrap();
        let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
        let sd = CancellationToken::new();
        let mixed_addr = fletch::inbound::mixed::start_mixed_listener(
            "127.0.0.1:0".parse().unwrap(),
            tun,
            sd.clone(),
        )
        .await
        .unwrap();
        let req = format!("GET /cb?url=https://example.com/a HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nConnection: close\r\n\r\n");
        let resp = send_raw_http(mixed_addr, &req).await;
        assert!(
            resp.contains("GET /cb?url=https://example.com/a HTTP/1.1"),
            "origin-form query with :// dropped: {resp}"
        );
        let mut s0 = TcpStream::connect(mixed_addr).await.unwrap();
        s0.write_all(b"CONNECT 127.0.0.1:0 HTTP/1.1\r\nHost: 127.0.0.1:0\r\n\r\n")
            .await
            .unwrap();
        let mut b0 = [0u8; 64];
        let n0 = tokio::time::timeout(Duration::from_secs(2), s0.read(&mut b0))
            .await
            .unwrap()
            .unwrap_or(0);
        assert!(
            !std::str::from_utf8(&b0[..n0]).unwrap_or("").contains("200"),
            "port 0 CONNECT must be rejected"
        );
        sd.cancel();
    }

    // C. Hub API unauthenticated DNS-rebinding Host header guard
    {
        let cfg = parse_and_validate_yaml("mixed-port: 0\nlog-level: silent\n").unwrap();
        let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
        let sd = CancellationToken::new();
        let ctl = fletch::hub::start_controller(
            "127.0.0.1:0",
            String::new(),
            None,
            tun,
            None,
            sd.clone(),
        )
        .await
        .unwrap();
        let bad = send_raw_http(ctl, "GET /version HTTP/1.1\r\nHost: evil.attacker.example:9090\r\nConnection: close\r\n\r\n").await;
        assert!(
            bad.starts_with("HTTP/1.1 403"),
            "DNS-rebinding Host must be 403: {bad}"
        );
        let ok_ip = send_raw_http(
            ctl,
            &format!(
                "GET /version HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                ctl.port()
            ),
        )
        .await;
        assert!(
            ok_ip.starts_with("HTTP/1.1 200"),
            "loopback IP Host must be 200: {ok_ip}"
        );
        let ok_lh = send_raw_http(
            ctl,
            &format!(
                "GET /version HTTP/1.1\r\nHost: localhost:{}\r\nConnection: close\r\n\r\n",
                ctl.port()
            ),
        )
        .await;
        assert!(
            ok_lh.starts_with("HTTP/1.1 200"),
            "localhost Host must be 200: {ok_lh}"
        );
        sd.cancel();
    }

    // D. RelayGroup with LoadBalanceGroup (round-robin) as Hop 1: TCP target & auth handshake must hit same node
    {
        async fn spawn_auth_socks5(expected_user: &'static str) -> u16 {
            let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = ln.local_addr().unwrap().port();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = ln.accept().await {
                    tokio::spawn(async move {
                        let mut g = [0u8; 2];
                        if s.read_exact(&mut g).await.is_err() {
                            return;
                        }
                        let mut m = vec![0u8; g[1] as usize];
                        if s.read_exact(&mut m).await.is_err() {
                            return;
                        }
                        if !m.contains(&0x02) {
                            let _ = s.write_all(&[0x05, 0xff]).await;
                            return;
                        }
                        let _ = s.write_all(&[0x05, 0x02]).await;
                        let mut uh = [0u8; 2];
                        if s.read_exact(&mut uh).await.is_err() {
                            return;
                        }
                        let mut u = vec![0u8; uh[1] as usize];
                        if s.read_exact(&mut u).await.is_err() {
                            return;
                        }
                        let Ok(pl) = s.read_u8().await else { return };
                        let mut p = vec![0u8; pl as usize];
                        if s.read_exact(&mut p).await.is_err() {
                            return;
                        }
                        if u != expected_user.as_bytes() {
                            let _ = s.write_all(&[0x01, 0x01]).await;
                            return;
                        }
                        let _ = s.write_all(&[0x01, 0x00]).await;
                        let mut req = [0u8; 3];
                        if s.read_exact(&mut req).await.is_err() {
                            return;
                        }
                        let Ok(tgt) = TargetAddr::read_socks5(&mut s).await else {
                            return;
                        };
                        let Ok(mut up) = TcpStream::connect(tgt.to_string()).await else {
                            return;
                        };
                        let _ = s
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                    });
                }
            });
            port
        }
        let echo_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_ln.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_ln.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 32];
                    if let Ok(n) = s.read(&mut b).await {
                        let _ = s.write_all(&b[..n]).await;
                    }
                });
            }
        });
        let entry_port = spawn_auth_socks5("entry").await;
        let exit_a = spawn_auth_socks5("exit-a").await;
        let exit_b = spawn_auth_socks5("exit-b").await;
        let relay_yaml = format!(
            r#"
mixed-port: 0
log-level: silent
proxies:
  - {{ name: Entry, type: socks5, server: 127.0.0.1, port: {entry_port}, username: entry, password: p }}
  - {{ name: ExitA, type: socks5, server: 127.0.0.1, port: {exit_a}, username: exit-a, password: p }}
  - {{ name: ExitB, type: socks5, server: 127.0.0.1, port: {exit_b}, username: exit-b, password: p }}
proxy-groups:
  - name: ExitLB
    type: load-balance
    strategy: round-robin
    proxies: [ExitA, ExitB]
  - name: Chain
    type: relay
    proxies: [Entry, ExitLB]
"#
        );
        let cfg = parse_and_validate_yaml(&relay_yaml).unwrap();
        let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
        let chain_ob = tun.get_proxy("Chain").unwrap();
        let meta = Metadata::from_target(Network::Tcp, "test", None, TargetAddr::Ip(echo_addr));
        for i in 0..6 {
            let mut d = chain_ob
                .dial_tcp(&meta)
                .await
                .unwrap_or_else(|e| panic!("relay hop #{i} mismatched: {e:#}"));
            d.stream.write_all(b"RELAY-OK").await.unwrap();
            let mut got = [0u8; 8];
            d.stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"RELAY-OK");
        }
    }

    // E. SmartGroup deferred-handshake slow origin TTFB must record Success (0 false SoftFail)
    {
        struct DeferredOriginOutbound {
            call: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl fletch::proxy::OutboundHandler for DeferredOriginOutbound {
            fn name(&self) -> &str {
                "DeferredNode"
            }
            fn proto_type(&self) -> &str {
                "Vless"
            }
            fn support_udp(&self) -> bool {
                false
            }
            async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<fletch::proxy::DialedTcp> {
                let n = self.call.fetch_add(1, Ordering::SeqCst);
                let delay_ms = if n < 2 { 15 } else { 350 };
                let (cli, mut srv) = tokio::io::duplex(4096);
                tokio::spawn(async move {
                    let mut b = [0u8; 4];
                    if srv.read_exact(&mut b).await.is_ok() {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        let _ = srv.write_all(&b).await;
                    }
                });
                Ok(fletch::proxy::DialedTcp {
                    stream: Box::new(cli),
                    chain: vec!["DeferredNode".into()],
                    needs_handshake_on_first_write: true,
                })
            }
            async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<fletch::proxy::DialedUdp> {
                anyhow::bail!("no udp")
            }
        }
        let ob: Arc<dyn fletch::proxy::OutboundHandler> = Arc::new(DeferredOriginOutbound {
            call: AtomicUsize::new(0),
        });
        let reg = Arc::new(parking_lot::RwLock::new(std::collections::HashMap::from([
            ("DeferredNode".to_string(), ob.clone()),
        ])));
        let src = MemberSource::new(
            vec!["DeferredNode".into()],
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
            "SmartSlowOrigin".into(),
            "balanced".into(),
            String::new(),
            false,
            false,
            None,
            src,
            DirectOutbound::new("DIRECT", dns, true),
        );
        let meta = Metadata::from_target(
            Network::Tcp,
            "test",
            None,
            TargetAddr::Domain("slow.origin.test".into(), 443),
        );
        for _ in 0..3 {
            let mut d = smart.dial_tcp(&meta).await.unwrap();
            d.stream.write_all(b"ping").await.unwrap();
            let mut out = [0u8; 4];
            d.stream.read_exact(&mut out).await.unwrap();
            assert_eq!(&out, b"ping");
        }
        let snap = smart.engine().snapshot(SmartNetwork::Tcp);
        assert_eq!(
            snap[0].consecutive_fails, 0,
            "slow origin TTFB on deferred proxy must NOT trigger SoftFail"
        );
        assert_eq!(
            snap[0].penalty, 0.0,
            "slow origin TTFB must not add penalty"
        );
    }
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
        let old_task = tokio::spawn(async move { d1.resolve("reload-race.test").await });
        tokio::time::timeout(Duration::from_secs(2), slow_seen.notified())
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

    let mixed_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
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
    tokio::time::timeout(Duration::from_secs(2), dns_arrived.notified())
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
    let slow1 = tokio::spawn({
        let d = tun_e.dns.clone();
        async move { d.resolve("epoch.k3.test").await }
    });
    tokio::time::timeout(Duration::from_secs(2), dns_a_arrived.notified())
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
    let slow2 = tokio::spawn({
        let d = tun_e.dns.clone();
        async move { d.resolve("epoch.k3.test").await }
    });
    tokio::time::timeout(Duration::from_secs(2), dns_a_arrived.notified())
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
    let slow3 = tokio::spawn({
        let d = tun_e.dns.clone();
        async move { d.resolve("flush.k3.test").await }
    });
    tokio::time::timeout(Duration::from_secs(2), dns_a_arrived.notified())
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
    let mut srv_tls = rustls::ServerConfig::builder()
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
    let q1 = tokio::spawn({
        let r = resolver.clone();
        async move { r.resolve("doh-q1.v0190.test").await }
    });
    tokio::time::timeout(Duration::from_secs(3), first_arrived.notified())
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
        let mut srv_tls = rustls::ServerConfig::builder()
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
