use aes::cipher::{BlockDecrypt, KeyInit as AesKeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, AeadInPlace};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce, Tag};
use base64::Engine;
use bytes::{BufMut, BytesMut};
use chacha20poly1305::ChaCha20Poly1305;
use fletch::common::stream::relay_bidirectional;
use fletch::common::{Metadata, Network, TargetAddr};
use fletch::config::parse_and_validate_yaml;
use fletch::dns::DnsResolver;
use fletch::geodata::fgd::{compile_fgd_bytes, FgdFile, FgdGeoIpInput, FgdGeoSiteInput};
use fletch::geodata::GeoDatabase;
use fletch::inbound::tun::stack::{build_udp_ip_packet, parse_ip_packet, run_tun_stack};
use fletch::init_crypto_provider;
use fletch::proxy::outbound::hysteria2::{
    read_quic_varint_async, read_quic_varint_slice, write_quic_varint, SalamanderUdpSocket,
};
use fletch::proxy::outbound::vmess::vmess_kdf;
use fletch::rules::RuleEngine;
use fletch::tunnel::Tunnel;
use hkdf::Hkdf;
use ipnet::IpNet;
use md5::{Digest, Md5};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, EndpointConfig, ServerConfig as QuinnServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha1::Sha1;
use sha2::{Sha224, Sha256};
use smoltcp::iface::{Config as SmolConfig, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use std::collections::{HashSet, VecDeque};
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

// ==================== Protobuf `.dat` Builder Helpers ====================

fn pb_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn pb_len_delim(field_num: u64, payload: &[u8], out: &mut Vec<u8>) {
    pb_varint((field_num << 3) | 2, out);
    pb_varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

fn pb_varint_field(field_num: u64, val: u64, out: &mut Vec<u8>) {
    pb_varint(field_num << 3, out);
    pb_varint(val, out);
}

fn build_geosite_dat(entries: &[(&str, &[(u64, &str, &[&str])])]) -> Vec<u8> {
    let mut root = Vec::new();
    for &(code, domains) in entries {
        let mut entry = Vec::new();
        pb_len_delim(1, code.as_bytes(), &mut entry);
        for &(dtype, val, attrs) in domains {
            let mut dom = Vec::new();
            pb_varint_field(1, dtype, &mut dom);
            pb_len_delim(2, val.as_bytes(), &mut dom);
            for &attr in attrs {
                let mut ab = Vec::new();
                pb_len_delim(1, attr.as_bytes(), &mut ab);
                pb_len_delim(3, &ab, &mut dom);
            }
            pb_len_delim(2, &dom, &mut entry);
        }
        pb_len_delim(1, &entry, &mut root);
    }
    root
}

fn build_geoip_dat(entries: &[(&str, &[IpNet], bool)]) -> Vec<u8> {
    let mut root = Vec::new();
    for &(code, cidrs, reverse) in entries {
        let mut entry = Vec::new();
        pb_len_delim(1, code.as_bytes(), &mut entry);
        for net in cidrs {
            let mut cb = Vec::new();
            match net {
                IpNet::V4(v4) => {
                    pb_len_delim(1, &v4.network().octets(), &mut cb);
                    pb_varint_field(2, v4.prefix_len() as u64, &mut cb);
                }
                IpNet::V6(v6) => {
                    pb_len_delim(1, &v6.network().octets(), &mut cb);
                    pb_varint_field(2, v6.prefix_len() as u64, &mut cb);
                }
            }
            pb_len_delim(2, &cb, &mut entry);
        }
        if reverse {
            pb_varint_field(3, 1, &mut entry);
        }
        pb_len_delim(1, &entry, &mut root);
    }
    root
}

fn generate_self_signed_tls() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    init_crypto_provider();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    (cert_der, key_der)
}

fn inc_nonce_le(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut() {
        let (next, ov) = b.overflowing_add(1);
        *b = next;
        if !ov {
            break;
        }
    }
}

#[cfg(windows)]
fn process_memory_bytes() -> (u64, u64) {
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    unsafe {
        let mut pmc: PROCESS_MEMORY_COUNTERS_EX = std::mem::zeroed();
        pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        let ok = K32GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut pmc as *mut _ as *mut _,
            pmc.cb,
        );
        if ok != 0 {
            (pmc.WorkingSetSize as u64, pmc.PrivateUsage as u64)
        } else {
            (0, 0)
        }
    }
}

#[cfg(not(windows))]
fn process_memory_bytes() -> (u64, u64) {
    (0, 0)
}

// ==================== 1. FGD Compile, Win32 Mmap, Hot-Reload & Integrity Guard ====================

#[test]
fn fgd_compile_mmap_roundtrip_and_corruption_guard() {
    let tmp = tempfile::tempdir().unwrap();
    let geosite_dat = build_geosite_dat(&[
        (
            "google",
            &[
                (2, "google.com", &[]),
                (2, "google.cn", &["cn"]),
                (3, "exact.google.dev", &["cn"]),
                (0, "gvt-keyword", &[]),
                (1, r"^play-\d+\.gstatic\.com$", &[]),
            ],
        ),
        (
            "cn",
            &[(2, "baidu.com", &[]), (3, "only.cn.local", &[])],
        ),
    ]);
    let geoip_dat = build_geoip_dat(&[
        (
            "CN",
            &[
                // Adjacent /24s that MUST coalesce into a single range [1.0.1.0, 1.0.3.255]
                "1.0.1.0/24".parse().unwrap(),
                "1.0.2.0/24".parse().unwrap(),
                "1.0.3.0/24".parse().unwrap(),
                // Overlapping CIDR
                "1.0.2.0/23".parse().unwrap(),
                // IPv6 block
                "2400:3200::/32".parse().unwrap(),
            ],
            false,
        ),
        ("US", &["8.8.8.0/24".parse().unwrap()], false),
    ]);

    let gs_path = tmp.path().join("geosite.dat");
    let gi_path = tmp.path().join("geoip.dat");
    let fgd_path = tmp.path().join("fletch.fgd");
    std::fs::write(&gs_path, &geosite_dat).unwrap();
    std::fs::write(&gi_path, &geoip_dat).unwrap();

    // 1. Open GeoDatabase in legacy `.dat` mode first and verify compact LOUDS fallback works
    let geo = GeoDatabase::open(tmp.path());
    assert_eq!(geo.backend_info().0, "dat-lazy");
    assert!(geo.match_geosite("google", "www.google.com"));
    assert!(geo.match_geosite("google@cn", "maps.google.cn"));
    assert!(!geo.match_geosite("google@cn", "www.google.com"));
    assert!(geo.match_geosite("google@!cn", "www.google.com"));
    assert!(!geo.match_geosite("google@!cn", "maps.google.cn"));

    // 2. Compile & hot-activate `fletch.fgd` (v2) via Win32 mmap
    // In v2, `@cn` and `@!cn` are merged into the single base `google` Trie via bitsets!
    let stats = geo.compile_and_activate_fgd(None).unwrap();
    assert!(fgd_path.exists());
    assert_eq!(stats.geosite_categories, 2); // google (with @cn bitset) + cn
    assert_eq!(stats.geoip_categories, 2);
    // 4 overlapping/adjacent IPv4 CIDRs merged into 1 + 1 IPv6 + 1 US IPv4 = 3 total ranges!
    assert_eq!(stats.total_ip_ranges, 3);
    assert!(!geo.has_country_mmdb_loaded());

    let (backend, gs_cnt, gi_cnt) = geo.backend_info();
    #[cfg(windows)]
    assert_eq!(backend, "fgd-mmap");
    assert_eq!(gs_cnt, stats.geosite_categories);
    assert_eq!(gi_cnt, 2);

    // 3. Exhaustive GeoSite matching via zero-copy mmap
    assert!(geo.match_geosite("google", "google.com"));
    assert!(geo.match_geosite("google", "WWW.GOOGLE.COM."));
    assert!(geo.match_geosite("google", "a.b.c.google.com"));
    assert!(!geo.match_geosite("google", "evilgoogle.com"));
    assert!(geo.match_geosite("google", "exact.google.dev"));
    assert!(!geo.match_geosite("google", "sub.exact.google.dev"));
    assert!(geo.match_geosite("google", "cdn-gvt-keyword-01.net"));
    assert!(geo.match_geosite("google", "play-42.gstatic.com"));
    assert!(!geo.match_geosite("google", "play-abc.gstatic.com"));
    assert!(geo.match_geosite("google@cn", "news.google.cn"));
    assert!(!geo.match_geosite("google@cn", "www.google.com"));
    assert!(geo.match_geosite("google@!cn", "www.google.com"));
    assert!(!geo.match_geosite("google@!cn", "news.google.cn"));
    assert!(geo.match_geosite("cn", "only.cn.local"));
    assert!(!geo.match_geosite("cn", "sub.only.cn.local"));

    // 4. Exhaustive GeoIP matching via zero-copy mmap (including IPv4-mapped IPv6!)
    assert!(geo.match_geoip("CN", IpAddr::V4(Ipv4Addr::new(1, 0, 1, 1))));
    assert!(geo.match_geoip("CN", IpAddr::V4(Ipv4Addr::new(1, 0, 3, 254))));
    assert!(!geo.match_geoip("CN", IpAddr::V4(Ipv4Addr::new(1, 0, 4, 1))));
    assert!(geo.match_geoip(
        "CN",
        IpAddr::V6(Ipv4Addr::new(1, 0, 2, 99).to_ipv6_mapped())
    ));
    assert!(geo.match_geoip(
        "CN",
        IpAddr::V6("2400:3200::1".parse::<Ipv6Addr>().unwrap())
    ));
    assert!(!geo.match_geoip(
        "CN",
        IpAddr::V6("2400:3201::1".parse::<Ipv6Addr>().unwrap())
    ));
    assert!(geo.match_geoip("US", IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    assert!(geo.match_geoip("PRIVATE", IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));

    // 5. Verify live hot-recompile over an ALREADY-MAPPED Windows `.fgd` file succeeds cleanly!
    let stats2 = geo.compile_and_activate_fgd(None).unwrap();
    assert_eq!(stats2.file_size, stats.file_size);
    assert!(geo.match_geosite("google", "api.google.com"));

    // 6. Inspect + Corruption CRC32 Guard
    let fgd_ro = FgdFile::open_mmap(&fgd_path).unwrap();
    let report = fgd_ro.inspect();
    assert!(report.crc32_ok);
    #[cfg(windows)]
    assert!(report.is_mmap);
    drop(fgd_ro);

    let mut corrupted = std::fs::read(&fgd_path).unwrap();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0x55;
    let corrupt_fgd = FgdFile::from_bytes(corrupted).unwrap();
    assert!(
        corrupt_fgd.verify_checksum().is_err(),
        "corrupted .fgd must fail CRC32 verification"
    );
}

// ==================== 2. Indexed RuleEngine 100% Priority Equivalence ====================

#[test]
fn indexed_rule_engine_priority_equivalence() {
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));

    let mut rules: Vec<String> = Vec::with_capacity(5100);
    // Interleave non-indexed and indexed rules at multiple priority boundaries
    rules.push("PROCESS-NAME,special.exe,SPECIAL_PROC".to_string());
    rules.push("DOMAIN,exact-first.example.com,EXACT_FIRST".to_string());
    rules.push("DOMAIN-SUFFIX,example.com,SUFFIX_EXAMPLE".to_string());
    rules.push("DOMAIN,shadowed.example.com,NEVER_REACHED".to_string());
    for i in 0..2400 {
        rules.push(format!("DOMAIN,host-{i}.corp.internal,PROXY_A"));
        rules.push(format!("DOMAIN-SUFFIX,svc-{i}.cloud.net,PROXY_B"));
    }
    rules.push("DOMAIN-KEYWORD,secret-kw,KEYWORD_HIT".to_string());
    rules.push("DOMAIN-SUFFIX,late-override.test,LATE_SUFFIX".to_string());
    rules.push("IP-CIDR,10.99.0.0/16,LAN_DIRECT,no-resolve".to_string());
    rules.push("DST-PORT,8443,PORT_RULE".to_string());
    rules.push("AND,((NETWORK,udp),(DST-PORT,443)),QUIC_BLOCK".to_string());
    rules.push("MATCH,FALLBACK_DIRECT".to_string());

    let engine = RuleEngine::compile(&rules, geo);
    assert!(engine.rule_count() > 4800);

    let mut cases: Vec<Metadata> = Vec::new();
    let mk = |host: &str, ip: Option<Ipv4Addr>, port: u16, net: Network, proc: Option<&str>| {
        let mut m = Metadata::from_target(
            net,
            "test",
            None,
            if host.is_empty() {
                TargetAddr::Ip(SocketAddr::new(
                    IpAddr::V4(ip.unwrap_or(Ipv4Addr::LOCALHOST)),
                    port,
                ))
            } else {
                TargetAddr::Domain(host.to_string(), port)
            },
        );
        if let Some(v4) = ip {
            m.dst_ip = Some(IpAddr::V4(v4));
        }
        m.process_name = proc.map(|s| s.to_string());
        m
    };

    // High-priority process override even when domain matches indexed rules
    cases.push(mk(
        "exact-first.example.com",
        None,
        443,
        Network::Tcp,
        Some("SPECIAL.EXE"),
    ));
    // Exact domain wins over later suffix
    cases.push(mk("EXACT-FIRST.EXAMPLE.COM.", None, 443, Network::Tcp, None));
    // Earlier suffix wins over shadowed later exact domain
    cases.push(mk("shadowed.example.com", None, 443, Network::Tcp, None));
    // Non-matching suffix prefix (`notexample.com` must NOT match `example.com`)
    cases.push(mk("notexample.com", None, 443, Network::Tcp, None));
    // Earlier indexed suffix beats later keyword
    cases.push(mk("secret-kw.svc-500.cloud.net", None, 443, Network::Tcp, None));
    // Earlier keyword beats later suffix
    cases.push(mk("secret-kw.late-override.test", None, 443, Network::Tcp, None));
    // Later suffix beats even later port/CIDR rules
    cases.push(mk(
        "api.late-override.test",
        Some(Ipv4Addr::new(10, 99, 1, 2)),
        8443,
        Network::Tcp,
        None,
    ));
    // Pure IP hits CIDR
    cases.push(mk("", Some(Ipv4Addr::new(10, 99, 5, 6)), 80, Network::Tcp, None));
    // Logical AND(UDP, 443)
    cases.push(mk("unmatched.org", None, 443, Network::Udp, None));
    // Port rule
    cases.push(mk("unmatched.org", None, 8443, Network::Tcp, None));
    // Sweep 200 indexed entries
    for i in (0..2400).step_by(12) {
        cases.push(mk(
            &format!("host-{i}.corp.internal"),
            None,
            443,
            Network::Tcp,
            None,
        ));
        cases.push(mk(
            &format!("a.b.svc-{i}.cloud.net"),
            None,
            443,
            Network::Tcp,
            None,
        ));
    }

    for meta in &cases {
        let fast = engine.match_rule_sync(meta, None);
        let linear = engine.match_rule_linear_reference(meta, None);
        assert_eq!(
            fast, linear,
            "Mismatch for host='{}' ip={:?} port={} proc={:?}",
            meta.dst_host, meta.dst_ip, meta.dst_port, meta.process_name
        );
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

// ==================== 4. TUN smoltcp Half-Close EOF & Concurrent TCP Stress ====================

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
    let mut sent_off = vec![0usize; STREAMS];
    let mut recv_bufs: Vec<Vec<u8>> = vec![Vec::with_capacity(BYTES_PER_STREAM); STREAMS];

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
                let clen = (u16::from_be_bytes([plain_len[0], plain_len[1]]) & 0x3fff) as usize;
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

// ==================== 6. Quantitative Performance & Memory Benchmark Suite ====================

#[tokio::test]
async fn quantitative_performance_and_memory_benchmark() {
    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();

    // ---- Benchmark A: Indexed RuleEngine (5,000 rules) vs Linear Reference ----
    let geo_empty = Arc::new(GeoDatabase::open(tmp.path()));
    let mut rules = Vec::with_capacity(5005);
    for i in 0..2500 {
        rules.push(format!("DOMAIN,node-{i}.edge.example.com,PROXY_A"));
        rules.push(format!("DOMAIN-SUFFIX,service-{i}.global.net,PROXY_B"));
    }
    rules.push("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_string());
    rules.push("MATCH,DIRECT".to_string());
    let engine = RuleEngine::compile(&rules, geo_empty);

    let probe_meta = Metadata::from_target(
        Network::Tcp,
        "bench",
        None,
        TargetAddr::Domain("api.v2.service-2499.global.net".to_string(), 443),
    );
    assert_eq!(
        engine.match_rule_sync(&probe_meta, None),
        engine.match_rule_linear_reference(&probe_meta, None)
    );

    const RULE_ITERS: usize = 50_000;
    let t_fast = Instant::now();
    for _ in 0..RULE_ITERS {
        let res = engine.match_rule_sync(black_box(&probe_meta), None);
        black_box(res);
    }
    let fast_ns = t_fast.elapsed().as_nanos() as f64 / RULE_ITERS as f64;

    const LINEAR_ITERS: usize = 2_000;
    let t_lin = Instant::now();
    for _ in 0..LINEAR_ITERS {
        let res = engine.match_rule_linear_reference(black_box(&probe_meta), None);
        black_box(res);
    }
    let lin_ns = t_lin.elapsed().as_nanos() as f64 / LINEAR_ITERS as f64;

    // ---- Benchmark B: Fletch `.fgd` Mmap vs Legacy `.dat` + `HashSet<String>` ----
    let mut domains_20k = Vec::with_capacity(20_000);
    for i in 0..20_000usize {
        domains_20k.push(format!("app-{i}.region-{}.example-cdn.com", i % 64));
    }
    let mut cidrs_10k: Vec<IpNet> = Vec::with_capacity(10_000);
    for i in 0..10_000u32 {
        let a = 11 + ((i >> 10) & 0x3f) as u8;
        let b = ((i >> 2) & 0xff) as u8;
        let c = ((i & 3) * 64) as u8;
        cidrs_10k.push(format!("{a}.{b}.{c}.0/26").parse().unwrap());
    }

    // Build equivalent legacy `.dat` bytes to compare on-disk size
    let dat_dom_refs: Vec<(u64, &str, &[&str])> =
        domains_20k.iter().map(|s| (2u64, s.as_str(), &[][..])).collect();
    let gs_dat = build_geosite_dat(&[("bench-cn", &dat_dom_refs)]);
    let gi_dat = build_geoip_dat(&[("CN", &cidrs_10k, false)]);
    let legacy_dat_total = gs_dat.len() + gi_dat.len();

    let t_compile = Instant::now();
    let (fgd_bytes, dom_cnt, ip_cnt) = compile_fgd_bytes(
        &[(
            "bench-cn".to_string(),
            FgdGeoSiteInput {
                suffixes: domains_20k.clone(),
                ..Default::default()
            },
        )],
        &[("cn".to_string(), FgdGeoIpInput::from_cidrs(&cidrs_10k, false))],
    );
    let compile_ms = t_compile.elapsed().as_secs_f64() * 1000.0;
    let fgd_path = tmp.path().join("bench.fgd");
    std::fs::write(&fgd_path, &fgd_bytes).unwrap();

    let (ws_before_mmap, priv_before_mmap) = process_memory_bytes();
    let t_open = Instant::now();
    let fgd = FgdFile::open_mmap(&fgd_path).unwrap();
    let open_us = t_open.elapsed().as_secs_f64() * 1_000_000.0;
    let (ws_after_mmap, priv_after_mmap) = process_memory_bytes();

    assert_eq!(
        fgd.match_geosite("bench-cn", "sub.app-19999.region-31.example-cdn.com"),
        Some(true)
    );
    assert_eq!(fgd.match_geosite("bench-cn", "miss.unrelated.org"), Some(false));
    assert_eq!(
        fgd.match_geoip("cn", IpAddr::V4(Ipv4Addr::new(11, 0, 0, 1))),
        Some(true)
    );

    const GEO_ITERS: usize = 50_000;
    let t_gs = Instant::now();
    for _ in 0..GEO_ITERS {
        black_box(fgd.match_geosite("bench-cn", "sub.app-12345.region-57.example-cdn.com"));
    }
    let fgd_gs_ns = t_gs.elapsed().as_nanos() as f64 / GEO_ITERS as f64;

    let t_gi = Instant::now();
    let test_ip = IpAddr::V4(Ipv4Addr::new(15, 120, 128, 42));
    for _ in 0..GEO_ITERS {
        black_box(fgd.match_geoip("cn", test_ip));
    }
    let fgd_gi_ns = t_gi.elapsed().as_nanos() as f64 / GEO_ITERS as f64;

    // Compare PrivateUsage heap delta of storing 50,000 domains in legacy HashSet<String> vs `.fgd` mmap
    let (ws_before_hs, priv_before_hs) = process_memory_bytes();
    let mut legacy_set: HashSet<String> = HashSet::with_capacity(50_000);
    for i in 0..50_000usize {
        legacy_set.insert(format!("service-{i}.cluster-{}.legacy-geo.example.com", i % 97));
    }
    black_box(&legacy_set);
    let (ws_after_hs, priv_after_hs) = process_memory_bytes();
    let legacy_hs_priv_kb = priv_after_hs.saturating_sub(priv_before_hs) / 1024;
    let fgd_mmap_priv_kb = priv_after_mmap.saturating_sub(priv_before_mmap) / 1024;
    drop(legacy_set);

    // ---- Benchmark C: Data-Plane Throughput (32 MiB Lock-Free Relay + In-Place Shadowsocks-2022) ----
    const XFER_BYTES: usize = 32 * 1024 * 1024;
    let psk = [0x5au8; 16];
    let psk_b64 = base64::engine::general_purpose::STANDARD.encode(psk);
    let ss_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ss_addr = ss_listener.local_addr().unwrap();

    // Sink server that decrypts 32 MiB of SS-2022 stream in-place and returns 1 byte ACK
    tokio::spawn(async move {
        let (mut s, _) = ss_listener.accept().await.unwrap();
        let _ = s.set_nodelay(true);
        let mut salt = [0u8; 16];
        s.read_exact(&mut salt).await.unwrap();
        let mut mat = Vec::with_capacity(32);
        mat.extend_from_slice(&psk);
        mat.extend_from_slice(&salt);
        let sub = blake3::derive_key("shadowsocks 2022 session subkey", &mat);
        let dec = Aes128Gcm::new_from_slice(&sub[..16]).unwrap();
        let mut dnonce = [0u8; 12];

        let mut enc_fixed = [0u8; 27];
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
        let mut recvd = var.len() - (off + 2 + pad_len);

        let mut enc_len = [0u8; 18];
        let mut body = vec![0u8; 16384 + 16];
        while recvd < XFER_BYTES {
            s.read_exact(&mut enc_len).await.unwrap();
            let pl = dec.decrypt(Nonce::from_slice(&dnonce), &enc_len[..]).unwrap();
            inc_nonce_le(&mut dnonce);
            let clen = (u16::from_be_bytes([pl[0], pl[1]]) & 0x3fff) as usize;
            s.read_exact(&mut body[..clen + 16]).await.unwrap();
            let (ct, tag) = body[..clen + 16].split_at_mut(clen);
            dec.decrypt_in_place_detached(
                Nonce::from_slice(&dnonce),
                b"",
                ct,
                Tag::from_slice(tag),
            )
            .unwrap();
            inc_nonce_le(&mut dnonce);
            recvd += clen;
        }
        assert_eq!(recvd, XFER_BYTES);

        // Reply 1 byte ACK
        let rsalt = [0x11u8; 16];
        let mut rmat = Vec::with_capacity(32);
        rmat.extend_from_slice(&psk);
        rmat.extend_from_slice(&rsalt);
        let rsub = blake3::derive_key("shadowsocks 2022 session subkey", &rmat);
        let enc = Aes128Gcm::new_from_slice(&rsub[..16]).unwrap();
        let mut rfixed = BytesMut::new();
        rfixed.put_u8(0x01);
        rfixed.put_u64(0);
        rfixed.put_slice(&salt);
        rfixed.put_u16(2);
        let ef = enc.encrypt(Nonce::from_slice(&[0u8; 12]), rfixed.as_ref()).unwrap();
        let mut n1 = [0u8; 12];
        n1[0] = 1;
        let eb = enc.encrypt(Nonce::from_slice(&n1), b"OK".as_ref()).unwrap();
        s.write_all(&rsalt).await.unwrap();
        s.write_all(&ef).await.unwrap();
        s.write_all(&eb).await.unwrap();
        let _ = s.flush().await;
        let _ = s.shutdown().await;
        let mut drain = [0u8; 16];
        let _ = tokio::time::timeout(Duration::from_millis(100), s.read(&mut drain)).await;
    });

    let dns = DnsResolver::new(
        &Default::default(),
        &Default::default(),
        Arc::new(GeoDatabase::open(tmp.path())),
        false,
    );
    let ss_cfg = serde_yaml::from_str(&format!(
        "name: ss-bench\ntype: ss\nserver: 127.0.0.1\nport: {}\ncipher: 2022-blake3-aes-128-gcm\npassword: {psk_b64}",
        ss_addr.port()
    ))
    .unwrap();
    let ss_ob = fletch::proxy::outbound::build_outbound(&ss_cfg, dns, true).unwrap();
    let meta = Metadata::from_target(
        Network::Tcp,
        "bench",
        None,
        TargetAddr::Domain("sink.local".to_string(), 443),
    );

    // Relay through `relay_bidirectional` using an in-memory duplex client pipe
    let (mut cli_end, relay_end) = tokio::io::duplex(256 * 1024);
    let dialed = ss_ob.dial_tcp(&meta).await.unwrap();
    let cancel = CancellationToken::new();
    let relay_task = tokio::spawn(relay_bidirectional(relay_end, dialed.stream, cancel));

    let chunk = vec![0xABu8; 64 * 1024];
    let t_xfer = Instant::now();
    let mut sent = 0usize;
    while sent < XFER_BYTES {
        let n = chunk.len().min(XFER_BYTES - sent);
        cli_end.write_all(&chunk[..n]).await.unwrap();
        sent += n;
    }
    cli_end.flush().await.unwrap();
    let mut ack = [0u8; 2];
    cli_end.read_exact(&mut ack).await.unwrap();
    assert_eq!(&ack, b"OK");
    let xfer_secs = t_xfer.elapsed().as_secs_f64();
    let throughput_mbs = (XFER_BYTES as f64 / (1024.0 * 1024.0)) / xfer_secs;
    drop(cli_end);
    let _ = relay_task.await;

    let (final_ws, final_priv) = process_memory_bytes();

    println!("================ FLETCH BENCHMARK RESULTS ================");
    println!(
        "[RuleEngine 5,002 rules] Indexed: {fast_ns:.1} ns/op ({:.2}M ops/s) | Linear: {lin_ns:.1} ns/op | Speedup: {:.1}x",
        1_000.0 / fast_ns,
        lin_ns / fast_ns.max(0.1)
    );
    println!(
        "[GeoData .fgd (20k domains + 10k CIDRs -> {ip_cnt} merged)] .dat: {} KB -> .fgd: {} KB ({:.2}x smaller) | Compile: {compile_ms:.1} ms | Mmap mount: {open_us:.1} us",
        legacy_dat_total / 1024,
        fgd_bytes.len() / 1024,
        legacy_dat_total as f64 / fgd_bytes.len().max(1) as f64
    );
    println!(
        "[GeoData .fgd Lookup] GeoSite LOUDS: {fgd_gs_ns:.1} ns/op ({:.2}M ops/s) | GeoIP Binary: {fgd_gi_ns:.1} ns/op ({:.2}M ops/s)",
        1_000.0 / fgd_gs_ns,
        1_000.0 / fgd_gi_ns
    );
    println!(
        "[Memory Win32 PrivateUsage] .fgd mmap mount delta: {fgd_mmap_priv_kb} KB (WS {}->{}) | Legacy 50k HashSet<String> delta: {legacy_hs_priv_kb} KB (WS {}->{}) | Test Proc Final: WS={:.2} MB, Private={:.2} MB",
        ws_before_mmap / 1024,
        ws_after_mmap / 1024,
        ws_before_hs / 1024,
        ws_after_hs / 1024,
        final_ws as f64 / (1024.0 * 1024.0),
        final_priv as f64 / (1024.0 * 1024.0),
    );
    println!(
        "[Data Plane SS-2022 AES-128-GCM + relay_bidirectional] 32 MiB in {:.3}s => {throughput_mbs:.1} MB/s ({:.2} Gbps)",
        xfer_secs,
        throughput_mbs * 8.0 / 1024.0
    );
    println!("==========================================================");

    // Sanity assertions (conservative so even debug builds pass; real numbers come from `--release`)
    assert!(dom_cnt == 20_000);
    assert!(fast_ns < lin_ns, "indexed RuleEngine must beat linear scan");
    assert!(fgd_bytes.len() < legacy_dat_total, ".fgd must be smaller than protobuf .dat");
}

// ==================== 7. .fgd v2 Merged Attrs, CategoryId Binding & Mmap Rule-Providers ====================

#[test]
fn fgd_v2_merged_attrs_category_id_binding_and_hot_reload() {
    use fletch::geodata::fgd::{
        compile_fgd_v2_bytes, FgdGeoSiteV2Entry, FgdGeoSiteV2Input,
    };

    let tmp = tempfile::tempdir().unwrap();
    // Build synthetic geosite.dat with overlapping attrs, multi-attr, and duplicate domain with different attrs
    let gs_v1 = build_geosite_dat(&[
        (
            "google",
            &[
                (2, "google.com", &[]),
                (2, "google.cn", &["cn"]),
                (2, "adservice.cn", &["cn", "ads"]),
                // Same domain listed twice: once unattributed, once with @cn (tests overflow exactness!)
                (3, "dual.google.test", &[]),
                (3, "dual.google.test", &["cn"]),
                (0, "gvt-cn-kw", &["cn"]),
                (1, r"^play-\d+\.gstatic\.cn$", &["cn"]),
            ],
        ),
        ("cn", &[(2, "qq.com", &[])]),
        ("zzz-cold", &[(2, "cold.example", &[])]),
    ]);
    let gi_v1 = build_geoip_dat(&[
        ("CN", &["1.0.1.0/24".parse().unwrap()], false),
        ("US", &["8.8.8.0/24".parse().unwrap()], false),
    ]);
    std::fs::write(tmp.path().join("geosite.dat"), &gs_v1).unwrap();
    std::fs::write(tmp.path().join("geoip.dat"), &gi_v1).unwrap();

    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let stats = geo.compile_and_activate_fgd(None).unwrap();
    assert_eq!(stats.geosite_categories, 3);
    assert_eq!(stats.geoip_categories, 2);
    let gen1 = geo.fgd_generation();
    assert!(gen1 > 0);

    let fgd_file = FgdFile::open_mmap(&tmp.path().join("fletch.fgd")).unwrap();
    let report = fgd_file.inspect();
    assert_eq!(report.format_version, 2);
    assert!(report.crc32_ok);

    // Verify merged @attr, @!attr, multi-attr, nonexistent attr, and duplicate-domain overflow
    assert!(geo.match_geosite("google", "www.google.com"));
    assert!(geo.match_geosite("google@cn", "maps.google.cn"));
    assert!(!geo.match_geosite("google@cn", "www.google.com"));
    assert!(geo.match_geosite("google@!cn", "www.google.com"));
    assert!(!geo.match_geosite("google@!cn", "maps.google.cn"));
    assert!(geo.match_geosite("google@cn@ads", "x.adservice.cn"));
    assert!(!geo.match_geosite("google@cn@!ads", "x.adservice.cn"));
    // Subdomain of google.cn matches google@cn@!ads (`google.cn` has @cn without @ads)
    assert!(geo.match_geosite("google@cn@!ads", "maps.google.cn"));
    // Duplicate domain `dual.google.test` has BOTH `[]` and `["cn"]` entries!
    assert!(geo.match_geosite("google@cn", "dual.google.test"));
    assert!(geo.match_geosite("google@!cn", "dual.google.test"));
    // Keywords & regexes respect @attr masks
    assert!(geo.match_geosite("google@cn", "cdn-gvt-cn-kw-01.net"));
    assert!(!geo.match_geosite("google@!cn", "cdn-gvt-cn-kw-01.net"));
    assert!(geo.match_geosite("google@cn", "play-99.gstatic.cn"));
    assert!(!geo.match_geosite("google@!cn", "play-99.gstatic.cn"));
    // Unknown attr positive fails; unknown attr negative passes
    assert!(!geo.match_geosite("google@doesnotexist", "www.google.com"));
    assert!(geo.match_geosite("google@!doesnotexist", "www.google.com"));
    assert!(!geo.match_geosite("google@cn@!cn", "maps.google.cn"));

    // Verify RuleEngine CategoryId pre-binding (including inside logical AND rules)
    let rules = vec![
        "GEOSITE,google@cn,DIRECT".to_string(),
        "AND,((GEOSITE,google@!cn),(DST-PORT,443)),PROXY-HTTPS".to_string(),
        "GEOIP,CN,DIRECT".to_string(),
        "MATCH,PROXY".to_string(),
    ];
    let engine = RuleEngine::compile(&rules, geo.clone());

    let m_cn = Metadata::from_target(
        Network::Tcp,
        "mixed",
        None,
        TargetAddr::Domain("maps.google.cn".to_string(), 443),
    );
    assert_eq!(engine.match_rule_sync(&m_cn, None).0, "DIRECT");

    let m_overseas = Metadata::from_target(
        Network::Tcp,
        "mixed",
        None,
        TargetAddr::Domain("www.google.com".to_string(), 443),
    );
    assert_eq!(engine.match_rule_sync(&m_overseas, None).0, "PROXY-HTTPS");

    let mut m_ip = Metadata::from_target(
        Network::Tcp,
        "tun",
        None,
        TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 0, 1, 9)), 80)),
    );
    m_ip.dst_ip = Some(IpAddr::V4(Ipv4Addr::new(1, 0, 1, 9)));
    assert_eq!(engine.match_rule_sync(&m_ip, None).0, "DIRECT");

    // Hot-reload geosite.dat with a brand new domain `fresh.google.cn` (@cn) and confirm CategoryId rebinds!
    let gs_v2 = build_geosite_dat(&[
        ("aaa-new-cat", &[(2, "aaa.test", &[])]),
        (
            "google",
            &[
                (2, "google.com", &[]),
                (2, "fresh.google.cn", &["cn"]),
            ],
        ),
        ("cn", &[(2, "qq.com", &[])]),
    ]);
    std::fs::write(tmp.path().join("geosite.dat"), &gs_v2).unwrap();
    geo.compile_and_activate_fgd(None).unwrap();
    assert!(geo.fgd_generation() > gen1);

    let m_fresh = Metadata::from_target(
        Network::Tcp,
        "mixed",
        None,
        TargetAddr::Domain("sub.fresh.google.cn".to_string(), 443),
    );
    assert_eq!(engine.match_rule_sync(&m_fresh, None).0, "DIRECT");
    // Old `maps.google.cn` is no longer in `google@cn` after reload
    assert_eq!(engine.match_rule_sync(&m_cn, None).0, "PROXY");

    // Verify subonly (`.example.com`) vs suffix (`+.example.com`) vs exact (`example.com`) in v2 trie
    let mut sub_in = FgdGeoSiteV2Input::default();
    sub_in.subonly.push("subonly.org".to_string());
    sub_in.suffixes.push(FgdGeoSiteV2Entry {
        value: "both.org".to_string(),
        attr_mask: 0,
    });
    sub_in.full.push(FgdGeoSiteV2Entry {
        value: "exact.org".to_string(),
        attr_mask: 0,
    });
    let (raw_fgd, _, _) = compile_fgd_v2_bytes(&[("test".to_string(), sub_in)], &[]);
    let f = FgdFile::from_bytes(raw_fgd).unwrap();
    assert_eq!(f.match_geosite("test", "subonly.org"), Some(false));
    assert_eq!(f.match_geosite("test", "a.subonly.org"), Some(true));
    assert_eq!(f.match_geosite("test", "a.b.subonly.org"), Some(true));
    assert_eq!(f.match_geosite("test", "both.org"), Some(true));
    assert_eq!(f.match_geosite("test", "a.both.org"), Some(true));
    assert_eq!(f.match_geosite("test", "exact.org"), Some(true));
    assert_eq!(f.match_geosite("test", "a.exact.org"), Some(false));
}

#[test]
fn rule_providers_unify_to_mmap_fgd_cache_and_hot_refresh() {
    use fletch::config::RuleProviderConfig;
    use fletch::provider::mrs::{encode_mrs_domain_set_zstd, encode_mrs_ipcidr_set_zstd};
    use fletch::provider::rule_provider::RuleProviderEntry;

    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));

    // 1. MRS Domain provider -> zero-copy mmap `<cache>.fgd` + instant cold reload + hot refresh
    let mrs_path = tmp.path().join("rules").join("ads.mrs");
    std::fs::create_dir_all(mrs_path.parent().unwrap()).unwrap();
    let mrs_bytes = encode_mrs_domain_set_zstd(&[
        "+.adtrack.example".to_string(),
        ".subonly-ad.example".to_string(),
        "exact-ad.example".to_string(),
    ]);
    std::fs::write(&mrs_path, &mrs_bytes).unwrap();

    let cfg_mrs_dom = RuleProviderConfig {
        provider_type: "file".to_string(),
        behavior: "domain".to_string(),
        format: Some("mrs".to_string()),
        path: Some(mrs_path.to_string_lossy().into_owned()),
        ..Default::default()
    };
    let entry = RuleProviderEntry::new("ads".to_string(), cfg_mrs_dom.clone(), tmp.path());
    assert_eq!(entry.load_from_disk(&geo).unwrap(), 3);
    assert!(entry.fgd_cache_path().exists());
    #[cfg(windows)]
    assert!(entry.is_fgd_mmap());

    let mk_dom = |h: &str| {
        Metadata::from_target(
            Network::Tcp,
            "mixed",
            None,
            TargetAddr::Domain(h.to_string(), 443),
        )
    };
    assert!(entry.data.read().matches(&mk_dom("adtrack.example"), &geo));
    assert!(entry.data.read().matches(&mk_dom("x.y.adtrack.example"), &geo));
    assert!(!entry.data.read().matches(&mk_dom("subonly-ad.example"), &geo));
    assert!(entry.data.read().matches(&mk_dom("a.subonly-ad.example"), &geo));
    assert!(entry.data.read().matches(&mk_dom("exact-ad.example"), &geo));
    assert!(!entry.data.read().matches(&mk_dom("a.exact-ad.example"), &geo));

    // Cold reload in a fresh entry mounts `.fgd` cache directly
    let entry2 = RuleProviderEntry::new("ads".to_string(), cfg_mrs_dom, tmp.path());
    assert_eq!(entry2.load_from_disk(&geo).unwrap(), 3);
    #[cfg(windows)]
    assert!(entry2.is_fgd_mmap());
    assert!(entry2.data.read().matches(&mk_dom("x.adtrack.example"), &geo));

    // Hot-refresh over an ALREADY-MAPPED Windows `.fgd` file succeeds cleanly!
    let mrs_bytes2 = encode_mrs_domain_set_zstd(&["+.brandnew.example".to_string()]);
    assert_eq!(entry2.apply_bytes(&mrs_bytes2, &geo).unwrap(), 1);
    assert!(entry2.data.read().matches(&mk_dom("a.brandnew.example"), &geo));
    assert!(!entry2.data.read().matches(&mk_dom("adtrack.example"), &geo));

    // 2. MRS IpCidr provider -> zero-copy mmap `.fgd`
    let mrs_ip_path = tmp.path().join("rules").join("cnip.mrs");
    let mrs_ip_bytes =
        encode_mrs_ipcidr_set_zstd(&["10.20.0.0/16".parse().unwrap(), "2001:db8::/32".parse().unwrap()]);
    std::fs::write(&mrs_ip_path, &mrs_ip_bytes).unwrap();
    let ip_entry = RuleProviderEntry::new(
        "cnip".to_string(),
        RuleProviderConfig {
            provider_type: "file".to_string(),
            behavior: "ipcidr".to_string(),
            format: Some("mrs".to_string()),
            path: Some(mrs_ip_path.to_string_lossy().into_owned()),
            ..Default::default()
        },
        tmp.path(),
    );
    assert_eq!(ip_entry.load_from_disk(&geo).unwrap(), 2);
    #[cfg(windows)]
    assert!(ip_entry.is_fgd_mmap());
    let mut m_ip = Metadata::from_target(
        Network::Tcp,
        "tun",
        None,
        TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 20, 3, 4)), 443)),
    );
    m_ip.dst_ip = Some(IpAddr::V4(Ipv4Addr::new(10, 20, 3, 4)));
    assert!(ip_entry.data.read().matches(&m_ip, &geo));

    // 3. Classical YAML provider -> DOMAIN/IP-CIDR offloaded to mmap `.fgd`, DST-PORT kept in tiny fallback
    let cls_path = tmp.path().join("rules").join("mixed.yaml");
    std::fs::write(
        &cls_path,
        "payload:\n  - DOMAIN-SUFFIX,classical.org\n  - IP-CIDR,203.0.113.0/24,no-resolve\n  - DST-PORT,8443\n",
    )
    .unwrap();
    let cls_entry = RuleProviderEntry::new(
        "mixed".to_string(),
        RuleProviderConfig {
            provider_type: "file".to_string(),
            behavior: "classical".to_string(),
            format: Some("yaml".to_string()),
            path: Some(cls_path.to_string_lossy().into_owned()),
            ..Default::default()
        },
        tmp.path(),
    );
    assert_eq!(cls_entry.load_from_disk(&geo).unwrap(), 3);
    #[cfg(windows)]
    assert!(cls_entry.is_fgd_mmap());
    assert!(!cls_entry.data.read().needs_ip()); // IP-CIDR had no-resolve!
    assert!(cls_entry.data.read().matches(&mk_dom("api.classical.org"), &geo));
    let m_port = Metadata::from_target(
        Network::Tcp,
        "mixed",
        None,
        TargetAddr::Domain("other.net".to_string(), 8443),
    );
    assert!(cls_entry.data.read().matches(&m_port, &geo));
    let mut m_cls_ip = Metadata::from_target(
        Network::Tcp,
        "tun",
        None,
        TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 80)),
    );
    m_cls_ip.dst_ip = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)));
    assert!(cls_entry.data.read().matches(&m_cls_ip, &geo));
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
        tunnel.dial_udp_for_meta(&mut self_meta, Some(b"loop")).await.is_err(),
        "loopback self-dial to own inbound port must be rejected"
    );

    // Unmapped stale Fake-IP (198.18.99.99) without sniffed domain must be dropped immediately
    let mut stale_fake = Metadata::from_target(
        Network::Udp,
        "tun",
        Some(src),
        TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 99, 99)), 443)),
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

// ==================== 8. Lazy On-Demand MMDB (`country.mmdb` & `ASN.mmdb`) ====================

fn mmdb_utf8(s: &str, out: &mut Vec<u8>) {
    assert!(s.len() < 29);
    out.push((2u8 << 5) | (s.len() as u8));
    out.extend_from_slice(s.as_bytes());
}

fn mmdb_u16(v: u16, out: &mut Vec<u8>) {
    let raw = v.to_be_bytes();
    let start = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
    let slice = &raw[start..];
    out.push((5u8 << 5) | (slice.len() as u8));
    out.extend_from_slice(slice);
}

fn mmdb_u32(v: u32, out: &mut Vec<u8>) {
    let raw = v.to_be_bytes();
    let start = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
    let slice = &raw[start..];
    out.push((6u8 << 5) | (slice.len() as u8));
    out.extend_from_slice(slice);
}

fn mmdb_u64(v: u64, out: &mut Vec<u8>) {
    let raw = v.to_be_bytes();
    let start = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
    let slice = &raw[start..];
    // Extended type 9 (uint64): control = (0 << 5) | len, ext_byte = 9 - 7 = 2
    out.push(slice.len() as u8);
    out.push(2u8);
    out.extend_from_slice(slice);
}

fn mmdb_empty_array(out: &mut Vec<u8>) {
    // Extended type 11 (array): control = (0 << 5) | 0, ext_byte = 11 - 7 = 4
    out.push(0u8);
    out.push(4u8);
}

fn mmdb_map_header(count: usize, out: &mut Vec<u8>) {
    assert!(count < 29);
    out.push((7u8 << 5) | (count as u8));
}

/// Synthesizes a valid minimal MaxMind DB v2.0 binary where `0.0.0.0/1` maps to `data_record`
/// and `128.0.0.0/1` is unmapped.
fn build_minimal_mmdb(db_type: &str, data_record: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    // 1-node 24-bit IPv4 search tree:
    // left record (bit 0 -> 0.0.0.0/1) = node_count(1) + 16 + 0 = 17 (0x000011)
    // right record (bit 1 -> 128.0.0.0/1) = node_count(1) = not found (0x000001)
    out.extend_from_slice(&[0x00, 0x00, 0x11, 0x00, 0x00, 0x01]);
    // 16-byte DATA_SECTION_SEPARATOR
    out.extend_from_slice(&[0u8; 16]);
    // Data section starting at offset 0
    out.extend_from_slice(data_record);
    // Metadata marker
    out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    // Metadata map (9 entries)
    mmdb_map_header(9, &mut out);
    mmdb_utf8("node_count", &mut out);
    mmdb_u32(1, &mut out);
    mmdb_utf8("record_size", &mut out);
    mmdb_u16(24, &mut out);
    mmdb_utf8("ip_version", &mut out);
    mmdb_u16(4, &mut out);
    mmdb_utf8("database_type", &mut out);
    mmdb_utf8(db_type, &mut out);
    mmdb_utf8("languages", &mut out);
    mmdb_empty_array(&mut out);
    mmdb_utf8("binary_format_major_version", &mut out);
    mmdb_u16(2, &mut out);
    mmdb_utf8("binary_format_minor_version", &mut out);
    mmdb_u16(0, &mut out);
    mmdb_utf8("build_epoch", &mut out);
    mmdb_u64(1_700_000_000, &mut out);
    mmdb_utf8("description", &mut out);
    mmdb_map_header(0, &mut out);
    out
}

#[test]
fn lazy_mmdb_zero_startup_and_dynamic_on_demand_load() {
    let tmp = tempfile::tempdir().unwrap();

    // Build valid minimal country.mmdb (`0.0.0.0/1` -> "JP") and ASN.mmdb (`0.0.0.0/1` -> AS13335)
    let mut country_rec = Vec::new();
    mmdb_map_header(1, &mut country_rec);
    mmdb_utf8("country", &mut country_rec);
    mmdb_map_header(1, &mut country_rec);
    mmdb_utf8("iso_code", &mut country_rec);
    mmdb_utf8("JP", &mut country_rec);
    std::fs::write(
        tmp.path().join("country.mmdb"),
        build_minimal_mmdb("GeoLite2-Country", &country_rec),
    )
    .unwrap();

    let mut asn_rec = Vec::new();
    mmdb_map_header(1, &mut asn_rec);
    mmdb_utf8("autonomous_system_number", &mut asn_rec);
    mmdb_u32(13335, &mut asn_rec);
    std::fs::write(
        tmp.path().join("ASN.mmdb"),
        build_minimal_mmdb("GeoLite2-ASN", &asn_rec),
    )
    .unwrap();

    // Also place geoip.dat (`CN` -> 1.0.1.0/24)
    let gi_dat = build_geoip_dat(&[("CN", &["1.0.1.0/24".parse().unwrap()], false)]);
    std::fs::write(tmp.path().join("geoip.dat"), &gi_dat).unwrap();

    // 1. Startup must NOT eagerly open or map either country.mmdb or ASN.mmdb
    let geo = GeoDatabase::open(tmp.path());
    assert!(!geo.has_country_mmdb_loaded());
    assert!(!geo.has_asn_mmdb_loaded());

    // 2. Queries served by geoip.dat must keep BOTH mmdb files completely unloaded
    assert!(geo.match_geoip("CN", IpAddr::V4(Ipv4Addr::new(1, 0, 1, 5))));
    assert!(!geo.match_geoip("CN", IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    assert!(!geo.has_country_mmdb_loaded());
    assert!(!geo.has_asn_mmdb_loaded());

    // 3. Querying an ISO country missing from geoip.dat dynamically mounts country.mmdb on demand
    assert!(geo.match_geoip("JP", IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    assert!(!geo.match_geoip("JP", IpAddr::V4(Ipv4Addr::new(200, 1, 1, 1))));
    assert!(geo.has_country_mmdb_loaded());
    assert!(!geo.has_asn_mmdb_loaded());

    // 4. Querying IP-ASN dynamically mounts ASN.mmdb on demand
    assert_eq!(
        geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        Some(13335)
    );
    assert_eq!(geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(200, 1, 1, 1))), None);
    assert!(geo.has_asn_mmdb_loaded());

    // 5. Compiling & activating fletch.fgd unmounts country.mmdb back to Unloaded
    geo.compile_and_activate_fgd(None).unwrap();
    assert!(!geo.has_country_mmdb_loaded());
    assert!(geo.match_geoip("CN", IpAddr::V4(Ipv4Addr::new(1, 0, 1, 5))));
    // Still unloaded when served by fletch.fgd!
    assert!(!geo.has_country_mmdb_loaded());
    // And if an unindexed country code is queried later, country.mmdb can still dynamically re-mount!
    assert!(geo.match_geoip("JP", IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    assert!(geo.has_country_mmdb_loaded());
}

// ==================== 9. v0.4.0 TUN Live MTU Hot-Switch, TLS Resumption, Zero-Alloc SS UDP & Lock-Free FirstByte ====================

#[tokio::test]
async fn v040_tun_mtu_hot_switch_tls_resumption_and_ss_udp_zero_alloc() {
    use aes::cipher::BlockEncrypt;
    use fletch::cli::FLETCH_VERSION;
    use fletch::common::stream::FirstByteObserveStream;
    use fletch::config::{normalize_tun_mtu, TunConfig, DEFAULT_TUN_MTU};
    use fletch::hub::start_controller;
    use fletch::transport::tls::{build_rustls_client_config, connect_tls, TlsOptions};
    use std::sync::atomic::{AtomicUsize, Ordering};

    init_crypto_provider();

    // 1. Version 0.4.0 & unified default TUN MTU = 9000 (including `mtu: 0` normalization)
    assert_eq!(FLETCH_VERSION, "0.4.0");
    assert_eq!(DEFAULT_TUN_MTU, 9000);
    assert_eq!(TunConfig::default().mtu, 9000);
    assert_eq!(normalize_tun_mtu(0), 9000);
    assert_eq!(normalize_tun_mtu(1500), 1500);
    assert_eq!(normalize_tun_mtu(9000), 9000);
    assert_eq!(normalize_tun_mtu(500), 1280);

    let cfg_default = parse_and_validate_yaml("tun:\n  enable: true\nrules:\n  - MATCH,DIRECT\n").unwrap();
    assert_eq!(cfg_default.tun.mtu, 9000);
    let cfg_zero = parse_and_validate_yaml("tun:\n  enable: true\n  mtu: 0\nrules:\n  - MATCH,DIRECT\n").unwrap();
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
            Ok(fletch::proxy::DialedTcp::simple(Box::new(client_side), "bulk-src"))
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
                    Err(e) => panic!("http_req failed: {e}"),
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
        tunnel
            .proxies
            .write()
            .insert("bulk-src".to_string(), Arc::new(BulkSourceOutbound(DOWNLOAD_BYTES)));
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
        assert_eq!(info_json["version"], "0.4.0");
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
        let patch1 = http_req(api_addr, "PATCH", "/configs", Some(r#"{"tun":{"mtu":1500}}"#)).await;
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
        assert!(Arc::ptr_eq(&c1, &c2), "same (skip_cert_verify, alpn) must share cached ClientConfig");
        assert!(!Arc::ptr_eq(&c1, &c3), "different ALPN must produce distinct cached ClientConfig");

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
        let mut tls1 = connect_tls(tcp1, &opts, Duration::from_secs(3)).await.unwrap();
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
        let mut tls2 = connect_tls(tcp2, &opts, Duration::from_secs(3)).await.unwrap();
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
                        let mut rbody = BytesMut::new();
                        rbody.put_u8(0x01);
                        rbody.put_u64(0);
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
