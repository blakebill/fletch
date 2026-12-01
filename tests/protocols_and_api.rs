mod common;

use aes::cipher::{BlockDecrypt, KeyInit as AesKeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, AeadInPlace};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce, Tag};
use base64::Engine;
use bytes::{BufMut, BytesMut};
use chacha20poly1305::ChaCha20Poly1305;
use common::{generate_self_signed_tls, inc_nonce_le, start_tcp_echo_server, start_udp_echo_server};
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
    let tags = vec!["Node-A".to_string(), "Node-B".to_string(), "Node-C".to_string()];
    let eng = SmartEngine::new(&tags, SmartOptions::for_mode("balanced"));
    eng.set_url_test_prior("Node-A", 78);
    eng.set_url_test_prior("Node-B", 45);
    eng.set_url_test_prior("Node-C", 320);

    for _ in 0..5 {
        eng.record_for("example.com", SmartNetwork::Tcp, "Node-B", Outcome::Success, 42.0);
        eng.record_for("example.com", SmartNetwork::Tcp, "Node-A", Outcome::Success, 78.0);
        eng.record_for("example.com", SmartNetwork::Tcp, "Node-C", Outcome::Failure, 0.0);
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
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset && !raw.is_empty() => {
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

    let fb_resp = api_request(api_addr, "GET", "/fletch/dial-feedback?since=0&signals=1", None).await;
    let fb_body = fb_resp.split("\r\n\r\n").nth(1).unwrap();
    let fb_json: serde_json::Value = serde_json::from_str(fb_body).unwrap();
    let events = fb_json["events"].as_array().unwrap();
    assert!(!events.is_empty(), "expected Smart dial feedback events");
    assert!(events.iter().any(|e| e["proxy"] == "Working-Direct"
        && e["success"] == true
        && !e["phase"].as_str().unwrap_or("").is_empty()));
    assert!(events.iter().any(|e| e["proxy"] == "Dead-Node" && e["success"] == false));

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
            let len_plain = dec.decrypt(Nonce::from_slice(&[0u8; 12]), &enc_len[..]).unwrap();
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
                .encrypt(Nonce::from_slice(&[0u8; 12]), &(payload.len() as u16).to_be_bytes()[..])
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
            let fixed = dec.decrypt(Nonce::from_slice(&[0u8; 12]), &enc_fixed[..]).unwrap();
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
            let mut rfixed = BytesMut::new();
            rfixed.put_u8(0x01);
            rfixed.put_u64(0);
            rfixed.put_slice(&salt);
            rfixed.put_u16(payload.len() as u16);
            let enc_rfixed = enc.encrypt(Nonce::from_slice(&[0u8; 12]), rfixed.as_ref()).unwrap();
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
            ws.send(tokio_tungstenite::tungstenite::Message::Binary(reply.into()))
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
            Aes128::new_from_slice(&auth_key[..16]).unwrap().decrypt_block(&mut blk);
            let crc = u32::from_be_bytes([blk[12], blk[13], blk[14], blk[15]]);
            assert_eq!(crc, crc32fast::hash(&blk[..12]));

            let mut enc_len = [0u8; 18];
            s.read_exact(&mut enc_len).await.unwrap();
            let mut conn_nonce = [0u8; 8];
            s.read_exact(&mut conn_nonce).await.unwrap();
            let lkey = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key_Length", &auth_id, &conn_nonce]);
            let liv = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Nonce_Length", &auth_id, &conn_nonce]);
            let lplain = Aes128Gcm::new_from_slice(&lkey[..16])
                .unwrap()
                .decrypt(
                    Nonce::from_slice(&liv[..12]),
                    aes_gcm::aead::Payload { msg: &enc_len, aad: &auth_id },
                )
                .unwrap();
            let hlen = u16::from_be_bytes([lplain[0], lplain[1]]) as usize;
            let mut enc_hdr = vec![0u8; hlen + 16];
            s.read_exact(&mut enc_hdr).await.unwrap();
            let hkey = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key", &auth_id, &conn_nonce]);
            let hiv = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Nonce", &auth_id, &conn_nonce]);
            let hplain = Aes128Gcm::new_from_slice(&hkey[..16])
                .unwrap()
                .decrypt(
                    Nonce::from_slice(&hiv[..12]),
                    aes_gcm::aead::Payload { msg: &enc_hdr, aad: &auth_id },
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
                        let _ = tokio::time::timeout(Duration::from_millis(100), tls.read(&mut drain)).await;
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
        let qsrv = QuinnServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(srv_tls).unwrap(),
        ));
        let std_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_addr = std_udp.local_addr().unwrap();
        let runtime = quinn::default_runtime().unwrap();
        let base_sock = runtime.wrap_udp_socket(std_udp).unwrap();
        let obf_sock = Arc::new(SalamanderUdpSocket::new(
            base_sock,
            b"sal-pw".to_vec(),
        ));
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
        let qsrv = QuinnServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(srv_tls).unwrap(),
        ));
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
    let dns = DnsResolver::new(
        &Default::default(),
        &Default::default(),
        geo,
        false,
    );

    // --- A) Hysteria2 8 concurrent UDP sessions on 1 shared QUIC connection ---
    {
        let (cert, key) = generate_self_signed_tls();
        let mut srv_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let qsrv = QuinnServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(srv_tls).unwrap(),
        ));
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
        let qsrv = QuinnServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(srv_tls).unwrap(),
        ));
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
            s.write_all(b"\x00\x00SSH-2.0-FletchVLESS\r\n").await.unwrap();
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
        tokio::time::timeout(Duration::from_secs(3), dialed.stream.read_exact(&mut banner))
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
        tokio::time::timeout(Duration::from_secs(3), dialed.stream.read_exact(&mut banner))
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
            let fixed = dec.decrypt(Nonce::from_slice(&dnonce), &enc_fixed[..]).unwrap();
            inc_nonce_le(&mut dnonce);
            let vlen = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
            let mut enc_var = vec![0u8; vlen + 16];
            s.read_exact(&mut enc_var).await.unwrap();
            let var = dec.decrypt(Nonce::from_slice(&dnonce), &enc_var[..]).unwrap();
            inc_nonce_le(&mut dnonce);
            let (_, off) = TargetAddr::parse_socks5_slice(&var).unwrap();
            let pad_len = u16::from_be_bytes([var[off], var[off + 1]]) as usize;
            let init_payload = &var[off + 2 + pad_len..];
            assert!(init_payload.is_empty(), "server-first should arrive with empty initial payload");

            let resp_salt = [0x99u8; 16];
            let mut rmat = Vec::with_capacity(32);
            rmat.extend_from_slice(&psk);
            rmat.extend_from_slice(&resp_salt);
            let rsub = blake3::derive_key("shadowsocks 2022 session subkey", &rmat);
            let enc = Aes128Gcm::new_from_slice(&rsub[..16]).unwrap();
            let mut enonce = [0u8; 12];

            let banner = b"SSH-2.0-FletchSS22\r\n";
            let mut rfixed = BytesMut::new();
            rfixed.put_u8(0x01);
            rfixed.put_u64(0);
            rfixed.put_slice(&salt);
            rfixed.put_u16(banner.len() as u16);
            let enc_rfixed = enc.encrypt(Nonce::from_slice(&enonce), rfixed.as_ref()).unwrap();
            inc_nonce_le(&mut enonce);
            let enc_banner = enc.encrypt(Nonce::from_slice(&enonce), &banner[..]).unwrap();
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
                let plain_len = dec.decrypt(Nonce::from_slice(&dnonce), &enc_len[..]).unwrap();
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
        tokio::time::timeout(Duration::from_secs(3), dialed.stream.read_exact(&mut banner))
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
            let lkey = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key_Length", &auth_id, &conn_nonce]);
            let liv = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Nonce_Length", &auth_id, &conn_nonce]);
            let lplain = Aes128Gcm::new_from_slice(&lkey[..16])
                .unwrap()
                .decrypt(
                    Nonce::from_slice(&liv[..12]),
                    aes_gcm::aead::Payload { msg: &enc_len, aad: &auth_id },
                )
                .unwrap();
            let hlen = u16::from_be_bytes([lplain[0], lplain[1]]) as usize;
            let mut enc_hdr = vec![0u8; hlen + 16];
            s.read_exact(&mut enc_hdr).await.unwrap();
            let hkey = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key", &auth_id, &conn_nonce]);
            let hiv = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Nonce", &auth_id, &conn_nonce]);
            let hplain = Aes128Gcm::new_from_slice(&hkey[..16])
                .unwrap()
                .decrypt(
                    Nonce::from_slice(&hiv[..12]),
                    aes_gcm::aead::Payload { msg: &enc_hdr, aad: &auth_id },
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
            loop {
                let Ok(clen) = s.read_u16().await else { break };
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
                .encrypt(Nonce::from_slice(&enonce), &(msg.len() as u16).to_be_bytes()[..])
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
    use fletch::proxy::group::smart::SmartGroup;
    use fletch::proxy::group::smart_engine::{Outcome, SmartEngine, SmartNetwork, SmartOptions};
    use fletch::proxy::group::MemberSource;
    use fletch::proxy::outbound::anytls::{read_uot_addr, write_uot_addr};
    use fletch::proxy::outbound::hysteria2::{
        check_h3_status_233, read_quic_varint_async, write_quic_varint,
    };
    use fletch::proxy::outbound::vmess::{vmess_kdf, VmessSecurity, VmessStream};
    use fletch::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler};
    use fletch::provider::proxy_provider::{parse_single_share_link, ProxyProviderEntry};
    use fletch::provider::rule_provider::RuleProviderEntry;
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
        assert_eq!(first_v4, Ipv4Addr::new(198, 18, 0, 4), "must skip 198.18.0.3 broadcast");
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
            reloaded.lookup(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 3))).is_none(),
            "stale 198.18.0.3 must be ignored on reload"
        );
        let second_v6 = reloaded.allocate_v6("second.audit.test").unwrap();
        assert_ne!(second_v6, first_v6, "IPv6 cursor must advance past persisted entries");
        assert_eq!(
            reloaded.lookup(IpAddr::V6(first_v6)).as_deref(),
            Some("first.audit.test")
        );

        assert!(wildcard_domain_match("host?.example.com", "host1.example.com"));
        assert!(!wildcard_domain_match("host?.example.com", "host12.example.com"));
        assert!(wildcard_domain_match("time*.com", "time123.com"));
        assert!(wildcard_domain_match("ad-*.example.com", "ad-banner.example.com"));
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
        assert!(res.is_err(), "direct IPv6 dial must fail fast when TUN IPv6 has no egress");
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

        let reg: Arc<parking_lot::RwLock<std::collections::HashMap<String, Arc<dyn OutboundHandler>>>> =
            Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new()));
        let slow_node: Arc<dyn OutboundHandler> = Arc::new(DelayedHandshakeOutbound {
            name: "Slow-Overseas".to_string(),
            dial_delay: Duration::from_millis(120),
        });
        reg.write().insert("Slow-Overseas".to_string(), slow_node.clone());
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
        assert_eq!(stats[0].consecutive_fails, 0, "second 120ms dial must NOT soft-fail");

        // SmartEngine penalty decay must not compound on repeated reads, and global failures must apply to unseen domains
        let eng = SmartEngine::new(
            &["Dead".to_string(), "Alive".to_string()],
            SmartOptions::for_mode("balanced"),
        );
        eng.set_url_test_prior("Dead", 30);
        eng.set_url_test_prior("Alive", 80);
        for _ in 0..3 {
            eng.record_for("site-a.com", SmartNetwork::Tcp, "Dead", Outcome::Failure, 0.0);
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
            tun.get_proxy("PROXY").unwrap().current_selected().as_deref(),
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
        assert!(parse_and_validate_yaml(cyclic_yaml).is_err(), "A->B->A cycle must be rejected");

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
            let fixed = dec.decrypt(Nonce::from_slice(&[0u8; 12]), &enc_fixed[..]).unwrap();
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
            let mut rfixed = BytesMut::new();
            rfixed.put_u8(0x01);
            rfixed.put_u64(0);
            rfixed.put_slice(&salt);
            rfixed.put_u16(0);
            let ef = enc.encrypt(Nonce::from_slice(&enonce), rfixed.as_ref()).unwrap();
            inc_nonce_le(&mut enonce);
            s.write_all(&resp_salt).await.unwrap();
            s.write_all(&ef).await.unwrap();

            for chunk in [&c1, &c2] {
                let el = enc
                    .encrypt(Nonce::from_slice(&enonce), &(chunk.len() as u16).to_be_bytes()[..])
                    .unwrap();
                inc_nonce_le(&mut enonce);
                let eb = enc.encrypt(Nonce::from_slice(&enonce), chunk.as_slice()).unwrap();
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
            0x00u8, 0x00, 0xc0 | 27, // indexed :status 404
            0x23, b'p', b'a', b'd', 0x03, b'2', b'3', b'3',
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
        let obf_sock = Arc::new(fletch::proxy::outbound::hysteria2::SalamanderUdpSocket::new(
            base_sock,
            b"audit-sal".to_vec(),
        ));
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
            let fin_check =
                tokio::time::timeout(Duration::from_millis(60), ctrl.read_u8()).await;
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
        let mut hostile = BytesMut::from(&[0x00, 0x00, 0x00, 0x00, 0x0c, 0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x00][..]);
        let mut decoded = BytesMut::new();
        assert!(decode_grpc_gun_frames(&mut hostile, &mut decoded).is_err());

        // Live H2 gRPC test: server waits for client's first DATA frame BEFORE sending HTTP/2 200 headers
        let (c_io, s_io) = tokio::io::duplex(32 * 1024);
        let upload_payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected_upload = upload_payload.clone();
        let srv_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(s_io).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            let driver = tokio::spawn(async move {
                while let Some(_) = conn.accept().await {}
            });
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

        let mut grpc = connect_grpc(Box::new(c_io), "grpc.local", "GunService", Duration::from_secs(5))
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
            let lkey = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key_Length", &auth_id, &conn_nonce]);
            let liv = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Nonce_Length", &auth_id, &conn_nonce]);
            let lplain = Aes128Gcm::new_from_slice(&lkey[..16])
                .unwrap()
                .decrypt(
                    Nonce::from_slice(&liv[..12]),
                    aes_gcm::aead::Payload { msg: &enc_len, aad: &auth_id },
                )
                .unwrap();
            let hlen = u16::from_be_bytes([lplain[0], lplain[1]]) as usize;
            let mut enc_hdr = vec![0u8; hlen + 16];
            s_io.read_exact(&mut enc_hdr).await.unwrap();
            let hkey = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key", &auth_id, &conn_nonce]);
            let hiv = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Nonce", &auth_id, &conn_nonce]);
            let hplain = Aes128Gcm::new_from_slice(&hkey[..16])
                .unwrap()
                .decrypt(
                    Nonce::from_slice(&hiv[..12]),
                    aes_gcm::aead::Payload { msg: &enc_hdr, aad: &auth_id },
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
        assert_eq!(&b[..n1], b"PKT-1", "UDP packet 1 must not coalesce with packet 2");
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
        q.add_query(Query::query(Name::from_str("pinned.local.").unwrap(), RecordType::A));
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
        assert_eq!(parsed_complex.proxies[0].password.as_deref(), Some("987654321"));
        assert_eq!(parsed_complex.proxies[0].port, 8388);
        assert_eq!(
            parsed_complex.proxy_groups[0].expected_status.as_deref(),
            Some("204")
        );

        // DOMAIN-REGEX with `{1,5}` comma quantifier
        let regex_rule = parse_rule_line(r"DOMAIN-REGEX,^api-[a-z]{1,5}\.example\.com$,PROXY").unwrap();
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
        let dns_local = DnsResolver::new(&Default::default(), &Default::default(), geo.clone(), false);
        let rp_cfg: fletch::config::RuleProviderConfig = serde_yaml::from_str(&format!(
            "type: http\nbehavior: domain\nformat: yaml\nurl: http://{html_addr}/bad.yaml\npath: atomic_rules.yaml"
        ))
        .unwrap();
        let rp = RuleProviderEntry::new("atomic-rp".to_string(), rp_cfg, tmp.path());
        let good_rules = b"payload:\n  - '+.keep-alive.test'\n";
        std::fs::write(&rp.cache_path, good_rules).unwrap();
        assert_eq!(rp.load_from_disk(&geo).unwrap(), 1);
        assert!(rp.refresh(&dns_local, &geo).await.is_err());
        assert_eq!(rp.data.read().count(), 1, "HTML error must NOT wipe live rule-provider");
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
        assert_eq!(pp.proxies.read().len(), 1, "HTML error must NOT wipe live proxy-provider");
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
