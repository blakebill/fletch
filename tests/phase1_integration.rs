use aes::cipher::{BlockDecrypt, KeyInit as AesKeyInit};
use aes::Aes128;
use aes_gcm::aead::Aead;
use aes_gcm::{Aes128Gcm, Nonce};
use base64::Engine;
use bytes::{BufMut, BytesMut};
use fletch::cli::{CliArgs, FLETCH_VERSION};
use fletch::log_store::LogFormat;
use fletch::common::{Metadata, Network, TargetAddr};
use fletch::config::parse_and_validate_yaml;
use fletch::dns::DnsResolver;
use fletch::feedback::DialFeedbackStore;
use fletch::geodata::GeoDatabase;
use fletch::hub::start_controller;
use fletch::inbound::mixed::start_mixed_listener;
use fletch::init_crypto_provider;
use fletch::proxy::group::smart_engine::{Outcome, SmartEngine, SmartNetwork, SmartOptions};
use fletch::proxy::outbound::hysteria2::{
    read_quic_varint_async, write_quic_varint, SalamanderUdpSocket,
};
use fletch::proxy::outbound::vmess::vmess_kdf;
use fletch::sniffer::{sniff_http_host, sniff_tls_sni};
use fletch::tunnel::Tunnel;
use futures_util::{SinkExt, StreamExt};
use hkdf::Hkdf;
use md5::{Digest, Md5};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, EndpointConfig, ServerConfig as QuinnServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha1::Sha1;
use sha2::{Sha224, Sha256};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

fn generate_self_signed_tls() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    init_crypto_provider();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    (cert_der, key_der)
}

async fn start_tcp_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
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
    addr
}

async fn start_udp_echo_server() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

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
