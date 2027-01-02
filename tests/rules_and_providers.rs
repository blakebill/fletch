mod common;

use base64::Engine;
use common::{build_geoip_dat, build_geosite_dat, http_get_json};
use fletch::common::{Metadata, Network, TargetAddr};
use fletch::config::parse_and_validate_yaml;
use fletch::geodata::fgd::{encode_geosite_v2_from_raw_louds, FgdFile, FgdGeoSiteViewV2};
use fletch::geodata::{compile_fgd_from_raw, verify_asn_mmdb, GeoDatabase, RawBuildOptions};
use fletch::hub::start_controller;
use fletch::init_crypto_provider;
use fletch::provider::mrs::{
    encode_mrs_domain_set_zstd, encode_mrs_ipcidr_set_zstd, parse_mrs_raw, MrsBehavior,
    ParsedMrsRaw,
};
use fletch::provider::proxy_provider::parse_proxy_provider_payload;
use fletch::provider::ProviderManager;
use fletch::rules::RuleEngine;
use fletch::tunnel::Tunnel;
use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

#[test]
fn mrs_v1_zstd_domain_and_ipcidr_roundtrip_and_share_link_parsing() {
    // 1. MRSv1 zstd DomainSet
    let dom_bytes = encode_mrs_domain_set_zstd(&[
        "+.google.com".to_string(),
        ".github.io".to_string(),
        "exact.only.dev".to_string(),
    ]);
    match parse_mrs_raw(&dom_bytes, MrsBehavior::Domain).unwrap() {
        ParsedMrsRaw::Domain {
            leaves,
            label_bitmap,
            labels,
            count,
        } => {
            assert_eq!(count, 3);
            assert!(!label_bitmap.is_empty());
            let fgd_payload = encode_geosite_v2_from_raw_louds(&leaves, &label_bitmap, &labels);
            let view = FgdGeoSiteViewV2::parse(&fgd_payload).unwrap();
            let matches_dom = |d: &str| view.matches_trie_and_keywords_filtered(d, 0, 0);
            assert!(matches_dom("google.com"));
            assert!(matches_dom("www.google.com"));
            assert!(matches_dom("docs.github.io"));
            assert!(!matches_dom("github.io"));
            assert!(matches_dom("exact.only.dev"));
            assert!(!matches_dom("sub.exact.only.dev"));
            assert!(!matches_dom("evilgoogle.com"));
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
    match parse_mrs_raw(&ip_bytes, MrsBehavior::IpCidr).unwrap() {
        ParsedMrsRaw::IpCidr { v4, v6, count } => {
            assert_eq!(count, 3);
            assert_eq!(
                v4,
                vec![
                    (
                        u32::from(Ipv4Addr::new(10, 20, 0, 0)),
                        u32::from(Ipv4Addr::new(10, 20, 255, 255)),
                    ),
                    (
                        u32::from(Ipv4Addr::new(203, 0, 113, 0)),
                        u32::from(Ipv4Addr::new(203, 0, 113, 255)),
                    ),
                ]
            );
            assert_eq!(
                v6,
                vec![(
                    u128::from("2001:db8::".parse::<Ipv6Addr>().unwrap()),
                    u128::from(
                        "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"
                            .parse::<Ipv6Addr>()
                            .unwrap()
                    ),
                )]
            );
            let in_v4 = |ip: Ipv4Addr| {
                let v = u32::from(ip);
                v4.iter().any(|&(s, e)| (s..=e).contains(&v))
            };
            let in_v6 = |ip: Ipv6Addr| {
                let v = u128::from(ip);
                v6.iter().any(|&(s, e)| (s..=e).contains(&v))
            };
            assert!(in_v4(Ipv4Addr::new(10, 20, 5, 9)));
            assert!(in_v4(Ipv4Addr::new(203, 0, 113, 42)));
            assert!(!in_v4(Ipv4Addr::new(8, 8, 8, 8)));
            assert!(in_v6("2001:db8::1".parse().unwrap()));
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
                let payload = if text.contains("GET /proxies") {
                    &pb
                } else {
                    &mb
                };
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
        TargetAddr::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
            443,
        )),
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
    assert_eq!(
        pp_json["providers"]["http-prov"]["proxies"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        pp_json["providers"]["file-prov"]["proxies"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let rp_json = http_get_json(api_addr, "/providers/rules").await;
    assert_eq!(rp_json["providers"]["mrs-remote"]["format"], "MrsRule");
    assert_eq!(rp_json["providers"]["mrs-remote"]["ruleCount"], 1);
    assert_eq!(rp_json["providers"]["mrs-ip"]["behavior"], "IPCIDR");

    shutdown.cancel();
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
        ("cn", &[(2, "baidu.com", &[]), (3, "only.cn.local", &[])]),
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
    #[cfg(any(windows, all(unix, target_pointer_width = "64")))]
    assert_eq!(backend, "fgd-mmap");
    #[cfg(not(any(windows, all(unix, target_pointer_width = "64"))))]
    let _ = backend;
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
    #[cfg(any(windows, all(unix, target_pointer_width = "64")))]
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
    cases.push(mk(
        "EXACT-FIRST.EXAMPLE.COM.",
        None,
        443,
        Network::Tcp,
        None,
    ));
    // Earlier suffix wins over shadowed later exact domain
    cases.push(mk("shadowed.example.com", None, 443, Network::Tcp, None));
    // Non-matching suffix prefix (`notexample.com` must NOT match `example.com`)
    cases.push(mk("notexample.com", None, 443, Network::Tcp, None));
    // Earlier indexed suffix beats later keyword
    cases.push(mk(
        "secret-kw.svc-500.cloud.net",
        None,
        443,
        Network::Tcp,
        None,
    ));
    // Earlier keyword beats later suffix
    cases.push(mk(
        "secret-kw.late-override.test",
        None,
        443,
        Network::Tcp,
        None,
    ));
    // Later suffix beats even later port/CIDR rules
    cases.push(mk(
        "api.late-override.test",
        Some(Ipv4Addr::new(10, 99, 1, 2)),
        8443,
        Network::Tcp,
        None,
    ));
    // Pure IP hits CIDR
    cases.push(mk(
        "",
        Some(Ipv4Addr::new(10, 99, 5, 6)),
        80,
        Network::Tcp,
        None,
    ));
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

// ==================== 7. .fgd v2 Merged Attrs, CategoryId Binding & Mmap Rule-Providers ====================

#[test]
fn fgd_v2_merged_attrs_category_id_binding_and_hot_reload() {
    use fletch::geodata::fgd::{compile_fgd_v2_bytes, FgdGeoSiteV2Entry, FgdGeoSiteV2Input};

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
            &[(2, "google.com", &[]), (2, "fresh.google.cn", &["cn"])],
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
    #[cfg(any(windows, all(unix, target_pointer_width = "64")))]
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
    assert!(entry
        .data
        .read()
        .matches(&mk_dom("x.y.adtrack.example"), &geo));
    assert!(!entry
        .data
        .read()
        .matches(&mk_dom("subonly-ad.example"), &geo));
    assert!(entry
        .data
        .read()
        .matches(&mk_dom("a.subonly-ad.example"), &geo));
    assert!(entry.data.read().matches(&mk_dom("exact-ad.example"), &geo));
    assert!(!entry
        .data
        .read()
        .matches(&mk_dom("a.exact-ad.example"), &geo));

    // Cold reload in a fresh entry mounts `.fgd` cache directly
    let entry2 = RuleProviderEntry::new("ads".to_string(), cfg_mrs_dom, tmp.path());
    assert_eq!(entry2.load_from_disk(&geo).unwrap(), 3);
    #[cfg(any(windows, all(unix, target_pointer_width = "64")))]
    assert!(entry2.is_fgd_mmap());
    assert!(entry2
        .data
        .read()
        .matches(&mk_dom("x.adtrack.example"), &geo));

    // Hot-refresh over an ALREADY-MAPPED Windows `.fgd` file succeeds cleanly!
    let mrs_bytes2 = encode_mrs_domain_set_zstd(&["+.brandnew.example".to_string()]);
    assert_eq!(entry2.apply_bytes(&mrs_bytes2, &geo).unwrap(), 1);
    assert!(entry2
        .data
        .read()
        .matches(&mk_dom("a.brandnew.example"), &geo));
    assert!(!entry2.data.read().matches(&mk_dom("adtrack.example"), &geo));

    // 2. MRS IpCidr provider -> zero-copy mmap `.fgd`
    let mrs_ip_path = tmp.path().join("rules").join("cnip.mrs");
    let mrs_ip_bytes = encode_mrs_ipcidr_set_zstd(&[
        "10.20.0.0/16".parse().unwrap(),
        "2001:db8::/32".parse().unwrap(),
    ]);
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
    #[cfg(any(windows, all(unix, target_pointer_width = "64")))]
    assert!(ip_entry.is_fgd_mmap());
    let mut m_ip = Metadata::from_target(
        Network::Tcp,
        "tun",
        None,
        TargetAddr::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 20, 3, 4)),
            443,
        )),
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
    #[cfg(any(windows, all(unix, target_pointer_width = "64")))]
    assert!(cls_entry.is_fgd_mmap());
    assert!(!cls_entry.data.read().needs_ip()); // IP-CIDR had no-resolve!
    assert!(cls_entry
        .data
        .read()
        .matches(&mk_dom("api.classical.org"), &geo));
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
        TargetAddr::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            80,
        )),
    );
    m_cls_ip.dst_ip = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)));
    assert!(cls_entry.data.read().matches(&m_cls_ip, &geo));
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

    // 1. Startup eagerly mounts country.mmdb and ASN.mmdb when fletch.fgd does not provide them
    let geo = GeoDatabase::open(tmp.path());
    assert!(geo.has_country_mmdb_loaded());
    assert!(geo.has_asn_mmdb_loaded());

    // 2. Queries served by geoip.dat match accurately without blocking on MMDB loads
    assert!(geo.match_geoip("CN", IpAddr::V4(Ipv4Addr::new(1, 0, 1, 5))));
    assert!(!geo.match_geoip("CN", IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));

    // 3. Querying an ISO country missing from geoip.dat uses preloaded country.mmdb
    assert!(geo.match_geoip("JP", IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    assert!(!geo.match_geoip("JP", IpAddr::V4(Ipv4Addr::new(200, 1, 1, 1))));
    assert!(geo.has_country_mmdb_loaded());

    // 4. Querying IP-ASN uses preloaded ASN.mmdb
    assert_eq!(
        geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        Some(13335)
    );
    assert_eq!(
        geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(200, 1, 1, 1))),
        None
    );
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

#[test]
fn raw_dlc_apnic_csv_compile_and_staged_hot_reload() {
    let tmp = tempfile::tempdir().unwrap();
    let dlc = tmp.path().join("dlc");
    let extra_gs = tmp.path().join("extra_gs");
    let geoip_dir = tmp.path().join("geoip_overrides");
    std::fs::create_dir_all(&dlc).unwrap();
    std::fs::create_dir_all(&extra_gs).unwrap();
    std::fs::create_dir_all(&geoip_dir).unwrap();

    // 1. Authoritative v2fly/domain-list-community syntax: @attr, &affiliation, include @attr / @-attr, full, keyword, regexp
    std::fs::write(
        dlc.join("google"),
        "# Google list\n\
         domain:google.com\n\
         google.cn @cn # inline comment\n\
         full:dl.google.com @cn\n\
         domain:doubleclick-ad.net @ads &category-ads-all\n\
         keyword:gstatic-test\n\
         regexp:^g[0-9]+\\.example\\.org$\n",
    )
    .unwrap();
    std::fs::write(
        dlc.join("geolocation-cn"),
        "include:google @cn\n\
         domain:baidu.com\n",
    )
    .unwrap();
    std::fs::write(
        dlc.join("geolocation-!cn"),
        "include:google @-cn @-ads\n\
         domain:openai.com\n",
    )
    .unwrap();
    std::fs::write(
        extra_gs.join("custom-cn.txt"),
        "+.my-corp.cn\nDOMAIN,exact.my-corp.cn\n",
    )
    .unwrap();

    // 2. Authoritative raw GeoIP: IPv4/IPv6 CSV + APNIC delegated + high-precision cn.txt & cloudflare.txt overrides
    let v4_csv = tmp.path().join("ipv4.csv");
    std::fs::write(
        &v4_csv,
        "1.0.0.0,1.0.0.255,AU\n\
         8.8.8.0,8.8.8.255,US\n\
         114.114.114.0,114.114.114.255,CN\n",
    )
    .unwrap();
    let v6_csv = tmp.path().join("ipv6.csv");
    std::fs::write(&v6_csv, "2606:4700::,2606:4700::ffff,US\n").unwrap();
    let apnic = tmp.path().join("delegated-apnic-latest");
    std::fs::write(
        &apnic,
        "# APNIC sample\n\
         apnic|JP|ipv4|133.1.0.0|256|20100101|allocated\n\
         apnic|CN|ipv6|2400:3200::|32|20120101|allocated\n",
    )
    .unwrap();
    // Override `cn` with exact BGP CIDRs + service `cloudflare`
    std::fs::write(geoip_dir.join("cn.txt"), "223.5.5.0/24\n2400:3200::/32\n").unwrap();
    std::fs::write(
        geoip_dir.join("cloudflare.txt"),
        "1.1.1.0/24\n2606:4700:4700::/48\n",
    )
    .unwrap();

    let workdir = tmp.path().join("runtime");
    std::fs::create_dir_all(&workdir).unwrap();
    let fgd_path = workdir.join("fletch.fgd");

    let stats = compile_fgd_from_raw(&RawBuildOptions {
        dlc_dir: Some(dlc.clone()),
        extra_geosite_dir: Some(extra_gs.clone()),
        country_ipv4_csv: Some(v4_csv.clone()),
        country_ipv6_csv: Some(v6_csv.clone()),
        apnic_file: Some(apnic.clone()),
        geoip_dir: Some(geoip_dir.clone()),
        output_path: fgd_path.clone(),
        ..Default::default()
    })
    .unwrap();

    assert!(stats.geosite_categories >= 5);
    assert!(stats.geoip_categories >= 5);

    // Write initial ASN.mmdb (`0.0.0.0/1` -> AS13335) and verify with `verify_asn_mmdb`
    let mut asn_v1 = Vec::new();
    mmdb_map_header(1, &mut asn_v1);
    mmdb_utf8("autonomous_system_number", &mut asn_v1);
    mmdb_u32(13335, &mut asn_v1);
    let asn_path = workdir.join("ASN.mmdb");
    std::fs::write(&asn_path, build_minimal_mmdb("GeoLite2-ASN", &asn_v1)).unwrap();
    let asn_report = verify_asn_mmdb(&asn_path).unwrap();
    assert_eq!(asn_report["valid"], true);
    assert_eq!(asn_report["cloudflare_asn"], 13335);

    // Mount live GeoDatabase (active mmap on fletch.fgd + demand-mounted ASN.mmdb)
    let geo = GeoDatabase::open(&workdir);
    #[cfg(any(windows, all(unix, target_pointer_width = "64")))]
    assert_eq!(geo.backend_info().0, "fgd-mmap");
    assert!(geo.match_geosite("google@cn", "maps.google.cn"));
    assert!(geo.match_geosite("google@cn", "dl.google.com"));
    assert!(!geo.match_geosite("google@cn", "www.google.com"));
    assert!(geo.match_geosite("geolocation-cn", "maps.google.cn"));
    assert!(geo.match_geosite("geolocation-cn", "www.baidu.com"));
    assert!(!geo.match_geosite("geolocation-cn", "www.google.com"));
    assert!(geo.match_geosite("geolocation-!cn", "www.google.com"));
    assert!(geo.match_geosite("geolocation-!cn", "api.openai.com"));
    assert!(!geo.match_geosite("geolocation-!cn", "maps.google.cn"));
    assert!(!geo.match_geosite("geolocation-!cn", "doubleclick-ad.net"));
    assert!(geo.match_geosite("category-ads-all", "sub.doubleclick-ad.net"));
    assert!(geo.match_geosite("google", "g42.example.org"));
    assert!(geo.match_geosite("custom-cn", "api.my-corp.cn"));
    // CN override replaced 114.114.114.0/24 with 223.5.5.0/24
    assert!(geo.match_geoip("CN", IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))));
    assert!(!geo.match_geoip("CN", IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))));
    assert!(geo.match_geoip("US", IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    assert!(geo.match_geoip("JP", IpAddr::V4(Ipv4Addr::new(133, 1, 0, 10))));
    assert!(geo.match_geoip("cloudflare", IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    assert_eq!(
        geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        Some(13335)
    );
    assert!(geo.has_asn_mmdb_loaded());

    // 3. Hot-reload staged `fletch.fgd.stage` + `ASN.mmdb.stage` while BOTH are actively memory-mapped on Windows!
    std::fs::write(dlc.join("github"), "domain:github.com\n").unwrap();
    let stage_fgd = workdir.join("fletch.fgd.stage");
    compile_fgd_from_raw(&RawBuildOptions {
        dlc_dir: Some(dlc),
        extra_geosite_dir: Some(extra_gs),
        country_ipv4_csv: Some(v4_csv),
        country_ipv6_csv: Some(v6_csv),
        apnic_file: Some(apnic),
        geoip_dir: Some(geoip_dir),
        output_path: stage_fgd.clone(),
        ..Default::default()
    })
    .unwrap();

    let mut asn_v2 = Vec::new();
    mmdb_map_header(1, &mut asn_v2);
    mmdb_utf8("autonomous_system_number", &mut asn_v2);
    mmdb_u32(15169, &mut asn_v2);
    std::fs::write(
        workdir.join("ASN.mmdb.stage"),
        build_minimal_mmdb("GeoLite2-ASN", &asn_v2),
    )
    .unwrap();

    let old_gen = geo.fgd_generation();
    let reload_report = geo.reload_staged_or_active_fgd().unwrap();
    assert!(reload_report.crc32_ok);
    assert!(geo.fgd_generation() > old_gen);
    assert!(!stage_fgd.exists());
    assert!(!workdir.join("ASN.mmdb.stage").exists());
    assert!(geo.match_geosite("github", "api.github.com"));
    // ASN.mmdb is eagerly refreshed off-thread during reload before returning
    assert!(geo.has_asn_mmdb_loaded());
    assert_eq!(
        geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
        Some(15169)
    );
    assert!(geo.has_asn_mmdb_loaded());
}

#[test]
fn four_in_one_fgd_embedded_asn_and_hot_reload() {
    let tmp = tempfile::tempdir().unwrap();
    let dlc = tmp.path().join("dlc");
    let geoip_dir = tmp.path().join("geoip");
    std::fs::create_dir_all(&dlc).unwrap();
    std::fs::create_dir_all(&geoip_dir).unwrap();

    std::fs::write(dlc.join("cn"), "domain:baidu.com\n").unwrap();
    std::fs::write(geoip_dir.join("cn.txt"), "223.5.5.0/24\n").unwrap();

    // Test overlapping narrow-over-wide override, /16 boundary straddling, /8 multi-bucket block,
    // adjacent coalescing, TSV format, CIDR format, and ASN=0 skipping.
    let asn_v4 = tmp.path().join("asn-ipv4.csv");
    std::fs::write(
        &asn_v4,
        "ip_range_start,ip_range_end,asn,org\n\
         1.1.0.0,1.1.255.255,9999,WideISP\n\
         1.1.1.0,1.1.1.255,AS13335,\"Cloudflare, Inc.\"\n\
         1.2.255.0\t1.3.0.255\t12345\tStraddleNet\n\
         8.8.8.0/24,15169,Google LLC\n\
         8.8.9.0/24,15169,Google LLC\n\
         17.0.0.0,17.255.255.255,714,Apple Inc.\n\
         192.0.2.0,192.0.2.255,0,Not routed\n",
    )
    .unwrap();
    let asn_v6 = tmp.path().join("asn-ipv6.csv");
    std::fs::write(
        &asn_v6,
        "2606:4700:4700::,2606:4700:4700::ffff,13335,Cloudflare\n\
         2001:4860:4860::/48,AS15169,Google\n",
    )
    .unwrap();

    let workdir = tmp.path().join("runtime");
    std::fs::create_dir_all(&workdir).unwrap();
    let fgd_path = workdir.join("fletch.fgd");

    let stats = compile_fgd_from_raw(&RawBuildOptions {
        dlc_dir: Some(dlc.clone()),
        geoip_dir: Some(geoip_dir.clone()),
        asn_ipv4_csv: Some(asn_v4.clone()),
        asn_ipv6_csv: Some(asn_v6.clone()),
        output_path: fgd_path.clone(),
        ..Default::default()
    })
    .unwrap();
    assert!(
        stats.asn_ranges >= 7,
        "expected normalized v4+v6 ASN ranges, got {}",
        stats.asn_ranges
    );

    // Verify `verify_asn_mmdb` works directly on 4-in-1 `fletch.fgd`
    let verify_json = verify_asn_mmdb(&fgd_path).unwrap();
    assert_eq!(verify_json["valid"], true);
    assert_eq!(verify_json["format"], "fgd");
    assert_eq!(verify_json["cloudflare_asn"], 13335);
    assert_eq!(verify_json["google_asn"], 15169);

    let fgd = FgdFile::open_mmap(&fgd_path).unwrap();
    let report = fgd.inspect();
    assert!(report.crc32_ok);
    assert!(report.has_asn);
    assert_eq!(report.asn_ranges, stats.asn_ranges);
    drop(fgd);

    // Mount GeoDatabase with ZERO ASN.mmdb on disk
    let geo = Arc::new(GeoDatabase::open(&workdir));
    #[cfg(any(windows, all(unix, target_pointer_width = "64")))]
    assert_eq!(geo.backend_info().0, "fgd-mmap");
    assert_eq!(geo.backend_asn_info(), (true, stats.asn_ranges));
    assert!(!geo.has_asn_mmdb_loaded());

    // Narrow /24 (AS13335) wins over enclosing /16 (AS9999), while sibling IPs stay AS9999
    assert_eq!(
        geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(1, 1, 0, 5))),
        Some(9999)
    );
    assert_eq!(
        geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        Some(13335)
    );
    assert_eq!(
        geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(1, 1, 2, 1))),
        Some(9999)
    );
    // /16 boundary straddling (`1.2.255.0 - 1.3.0.255`)
    assert_eq!(
        geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(1, 2, 254, 255))),
        None
    );
    assert_eq!(
        geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(1, 2, 255, 10))),
        Some(12345)
    );
    assert_eq!(
        geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(1, 3, 0, 200))),
        Some(12345)
    );
    assert_eq!(geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(1, 3, 1, 0))), None);
    // Coalesced adjacent /24s (8.8.8.0/24 + 8.8.9.0/24)
    assert_eq!(
        geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
        Some(15169)
    );
    assert_eq!(
        geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(8, 8, 9, 9))),
        Some(15169)
    );
    // Multi-bucket /8 block (17.0.0.0/8 across 256 /16 buckets)
    assert_eq!(
        geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(17, 0, 0, 1))),
        Some(714)
    );
    assert_eq!(
        geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(17, 128, 42, 7))),
        Some(714)
    );
    assert_eq!(
        geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(17, 255, 255, 254))),
        Some(714)
    );
    // ASN=0 skipped
    assert_eq!(
        geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        None
    );
    // IPv6 ASN
    assert_eq!(
        geo.lookup_asn(IpAddr::V6(
            "2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap()
        )),
        Some(13335)
    );
    assert_eq!(
        geo.lookup_asn(IpAddr::V6(
            "2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap()
        )),
        Some(15169)
    );
    assert!(!geo.has_asn_mmdb_loaded());

    // RuleEngine IP-ASN & SRC-IP-ASN matching powered exclusively by 4-in-1 fletch.fgd
    let engine = RuleEngine::compile(
        &[
            "IP-ASN,13335,CF_PROXY".to_string(),
            "SRC-IP-ASN,714,APPLE_SRC".to_string(),
            "MATCH,DIRECT".to_string(),
        ],
        geo.clone(),
    );
    let mut meta_cf = Metadata::from_target(
        Network::Tcp,
        "tun",
        None,
        TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443)),
    );
    meta_cf.dst_ip = Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    assert_eq!(engine.match_rule_sync(&meta_cf, None).0, "CF_PROXY");

    let mut meta_src = Metadata::from_target(
        Network::Tcp,
        "tun",
        Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(17, 42, 1, 2)),
            54321,
        )),
        TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443)),
    );
    meta_src.dst_ip = Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
    assert_eq!(engine.match_rule_sync(&meta_src, None).0, "APPLE_SRC");

    // Hot-reload staged 4-in-1 fletch.fgd.stage with updated ASN mapping
    std::fs::write(&asn_v4, "1.1.1.0,1.1.1.255,4134,ChinaNet\n").unwrap();
    let stage_fgd = workdir.join("fletch.fgd.stage");
    compile_fgd_from_raw(&RawBuildOptions {
        dlc_dir: Some(dlc),
        geoip_dir: Some(geoip_dir),
        asn_ipv4_csv: Some(asn_v4),
        output_path: stage_fgd.clone(),
        ..Default::default()
    })
    .unwrap();
    let reloaded = geo.reload_staged_or_active_fgd().unwrap();
    assert!(reloaded.has_asn);
    assert_eq!(reloaded.asn_ranges, 1);
    assert_eq!(
        geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        Some(4134)
    );
    assert!(!geo.has_asn_mmdb_loaded());
}

// ==================== 9. Comprehensive Audit Regression Tests ====================

#[test]
fn audit_regressions_mrs_providers_rules_geodata_and_fakeip() {
    use fletch::config::RuleProviderConfig;
    use fletch::dns::fakeip::{wildcard_domain_match, FakeIpPool};
    use fletch::geodata::fgd::{compile_fgd_v2_bytes, FgdGeoIpInput, FgdGeoSiteViewV2};
    use fletch::provider::mrs::{
        encode_mrs_domain_set_zstd, encode_mrs_ipcidr_set_zstd, parse_mrs_raw, wrap_zstd_raw_frame,
        MrsBehavior, ParsedMrsRaw,
    };
    use fletch::provider::proxy_provider::parse_proxy_provider_payload;
    use fletch::provider::rule_provider::RuleProviderEntry;
    use fletch::rules::RuleSetLookup;

    // 1. MRS v1: adjacent/overlapping CIDR coalescing + ::ffff: IPv4-mapped + 0-rule MRS + invalid UTF-8
    let coalesced_ip = encode_mrs_ipcidr_set_zstd(&[
        "10.0.0.0/24".parse().unwrap(),
        "10.0.1.0/24".parse().unwrap(),
        "10.0.0.128/25".parse().unwrap(),
        "::ffff:10.0.0.5/128".parse().unwrap(),
        "2001:db8::/33".parse().unwrap(),
        "2001:db8:8000::/33".parse().unwrap(),
    ]);
    match parse_mrs_raw(&coalesced_ip, MrsBehavior::IpCidr).unwrap() {
        ParsedMrsRaw::IpCidr { v4, v6, count } => {
            assert_eq!(count, 6);
            assert_eq!(
                v4,
                vec![(
                    u32::from(Ipv4Addr::new(10, 0, 0, 0)),
                    u32::from(Ipv4Addr::new(10, 0, 1, 255)),
                )]
            );
            assert_eq!(
                v6,
                vec![(
                    u128::from("2001:db8::".parse::<Ipv6Addr>().unwrap()),
                    u128::from(
                        "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"
                            .parse::<Ipv6Addr>()
                            .unwrap()
                    ),
                )]
            );
        }
        _ => panic!("expected IpCidr MRS"),
    }

    let empty_dom = encode_mrs_domain_set_zstd(&[]);
    let parsed_empty_dom = parse_mrs_raw(&empty_dom, MrsBehavior::Domain).unwrap();
    assert!(matches!(
        parsed_empty_dom,
        ParsedMrsRaw::Domain {
            ref leaves,
            ref label_bitmap,
            ref labels,
            count: 0,
        } if leaves.is_empty() && label_bitmap.is_empty() && labels.is_empty()
    ));

    let empty_ip = encode_mrs_ipcidr_set_zstd(&[]);
    let parsed_empty_ip = parse_mrs_raw(&empty_ip, MrsBehavior::IpCidr).unwrap();
    assert!(matches!(
        parsed_empty_ip,
        ParsedMrsRaw::IpCidr {
            ref v4,
            ref v6,
            count: 0,
        } if v4.is_empty() && v6.is_empty()
    ));

    // Craft an MRS v1 domain payload with invalid UTF-8 in domain bytes -> must error
    {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"MRS!");
        raw.push(0); // behavior = Domain
        raw.extend_from_slice(&1i64.to_be_bytes()); // count = 1
        raw.extend_from_slice(&0i64.to_be_bytes()); // extra len = 0
        raw.push(1); // version = 1
        raw.extend_from_slice(&1u64.to_le_bytes()); // 1 domain length entry
        raw.extend_from_slice(&4u64.to_le_bytes()); // length = 4
        raw.extend_from_slice(&[0xff, 0xfe, b'.', b'a']); // invalid UTF-8
        let compressed = wrap_zstd_raw_frame(&raw);
        assert!(parse_mrs_raw(&compressed, MrsBehavior::Domain).is_err());
    }

    // 2. RuleProvider: path confinement, Classical no-resolve & # comments, nested RULE-SET recursion guard
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let escaped = RuleProviderEntry::new(
        "escaped".to_string(),
        RuleProviderConfig {
            provider_type: "file".to_string(),
            behavior: "classical".to_string(),
            format: Some("yaml".to_string()),
            path: Some("../outside-workdir.yaml".to_string()),
            ..Default::default()
        },
        tmp.path(),
    );
    assert!(
        escaped.load_from_disk(&geo).is_err(),
        "path traversal outside workdir must be rejected"
    );

    let cls_comment_path = tmp.path().join("rules").join("comments.yaml");
    std::fs::create_dir_all(cls_comment_path.parent().unwrap()).unwrap();
    std::fs::write(
        &cls_comment_path,
        "payload:\n  - IP-CIDR,198.51.100.0/24,no-resolve # inline comment\n  - DOMAIN-SUFFIX,cmt.example # comment\n",
    )
    .unwrap();
    let cls_comment = RuleProviderEntry::new(
        "comments".to_string(),
        RuleProviderConfig {
            provider_type: "file".to_string(),
            behavior: "classical".to_string(),
            format: Some("yaml".to_string()),
            path: Some(cls_comment_path.to_string_lossy().into_owned()),
            ..Default::default()
        },
        tmp.path(),
    );
    assert_eq!(cls_comment.load_from_disk(&geo).unwrap(), 2);
    assert!(!cls_comment.data.read().needs_ip());
    let mk_dom = |h: &str, port: u16| {
        Metadata::from_target(
            Network::Tcp,
            "mixed",
            None,
            TargetAddr::Domain(h.to_string(), port),
        )
    };
    assert!(cls_comment
        .data
        .read()
        .matches(&mk_dom("x.cmt.example", 443), &geo));

    // Recursive RULE-SET cycle guard
    struct CyclicRuleSet(Arc<GeoDatabase>);
    impl RuleSetLookup for CyclicRuleSet {
        fn matches_rule_set(&self, name: &str, meta: &Metadata) -> bool {
            let eng = RuleEngine::compile(
                &[format!("RULE-SET,{name},PROXY"), "MATCH,DIRECT".to_string()],
                self.0.clone(),
            );
            eng.match_rule_sync(meta, Some(self)).0 == "PROXY"
        }
        fn needs_ip_resolution(&self, _name: &str) -> bool {
            false
        }
    }
    let cyclic_engine = RuleEngine::compile(
        &[
            "RULE-SET,loop_a,PROXY".to_string(),
            "MATCH,DIRECT".to_string(),
        ],
        geo.clone(),
    );
    let _ =
        cyclic_engine.match_rule_sync(&mk_dom("loop.test", 443), Some(&CyclicRuleSet(geo.clone())));

    // 3. ProxyProvider: SS %3D padded userinfo, ?plugin= skip, VLESS invalid reality pbk skip & valid reality parse
    let sub_lines = "\
        ss://YWVzLTEyOC1nY206cGFzc3dvcmQ%3D@10.0.0.1:8388#SS-Padded\n\
        ss://YWVzLTEyOC1nY206cGFzc3dvcmQ=@10.0.0.2:8388/?plugin=obfs-local%3Bobfs%3Dhttp#SS-Plugin\n\
        vless://11111111-1111-1111-1111-111111111111@10.0.0.3:443?security=reality&pbk=abc#VLESS-Reality\n\
        vless://11111111-1111-1111-1111-111111111111@10.0.0.5:443?security=reality&pbk=JIW9uxUzrvRXHKaPfzkSDrqrunIUelrajXlOSTk2EUU&sid=0123456789abcdef&sni=www.example.com&fp=firefox&flow=xtls-rprx-vision&packetEncoding=xudp#VLESS-Reality-OK\n\
        vless://22222222-2222-2222-2222-222222222222@10.0.0.4:443?security=tls&sni=ok.example#VLESS-OK\n";
    let parsed_proxies = parse_proxy_provider_payload(sub_lines).unwrap();
    let names: Vec<&str> = parsed_proxies.iter().map(|p| p.name.as_str()).collect();
    assert!(
        names.contains(&"SS-Padded"),
        "SS %3D padded base64 must parse: {names:?}"
    );
    assert!(
        !names.contains(&"SS-Plugin"),
        "SS ?plugin= must be skipped: {names:?}"
    );
    assert!(
        !names.contains(&"VLESS-Reality"),
        "invalid VLESS reality pbk must be skipped: {names:?}"
    );
    assert!(
        names.contains(&"VLESS-Reality-OK"),
        "valid VLESS reality must parse: {names:?}"
    );
    let vr = parsed_proxies
        .iter()
        .find(|p| p.name == "VLESS-Reality-OK")
        .unwrap();
    assert_eq!(vr.tls, Some(true));
    assert_eq!(vr.flow.as_deref(), Some("xtls-rprx-vision"));
    assert_eq!(vr.client_fingerprint.as_deref(), Some("firefox"));
    assert_eq!(vr.packet_encoding.as_deref(), Some("xudp"));
    let ro = vr.reality_opts.as_ref().expect("reality-opts parsed");
    assert_eq!(ro.public_key, "JIW9uxUzrvRXHKaPfzkSDrqrunIUelrajXlOSTk2EUU");
    assert_eq!(ro.short_id, "0123456789abcdef");
    assert!(
        names.contains(&"VLESS-OK"),
        "valid VLESS TLS must parse: {names:?}"
    );

    // 4. RuleEngine: nested parens AND/OR/NOT, multi-port, prefixless IP-CIDR, ::ffff:, empty rules -> DIRECT
    let eng = RuleEngine::compile(
        &[
            "AND,((OR,((DOMAIN-SUFFIX,alpha.test),(DOMAIN-SUFFIX,beta.test))),(NOT,((DST-PORT,80)))),LOGIC_PROXY".to_string(),
            "DST-PORT,80/443/8000-8010,PORT_PROXY".to_string(),
            "IP-CIDR,1.2.3.4,IP_PROXY,no-resolve".to_string(),
            "MATCH,DIRECT".to_string(),
        ],
        geo.clone(),
    );
    assert_eq!(
        eng.match_rule_sync(&mk_dom("x.alpha.test", 443), None).0,
        "LOGIC_PROXY"
    );
    assert_eq!(
        eng.match_rule_sync(&mk_dom("x.beta.test", 80), None).0,
        "PORT_PROXY"
    );
    assert_eq!(
        eng.match_rule_sync(&mk_dom("other.test", 8005), None).0,
        "PORT_PROXY"
    );

    let mut m_v4 = Metadata::from_target(
        Network::Tcp,
        "tun",
        None,
        TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 9999)),
    );
    m_v4.dst_ip = Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)));
    assert_eq!(eng.match_rule_sync(&m_v4, None).0, "IP_PROXY");

    let mapped_1234: IpAddr = "::ffff:1.2.3.4".parse().unwrap();
    let mut m_v6_mapped = Metadata::from_target(
        Network::Tcp,
        "tun",
        None,
        TargetAddr::Ip(SocketAddr::new(mapped_1234, 9999)),
    );
    m_v6_mapped.dst_ip = Some(mapped_1234);
    assert_eq!(eng.match_rule_sync(&m_v6_mapped, None).0, "IP_PROXY");

    let empty_eng = RuleEngine::compile(&[], geo.clone());
    assert_eq!(
        empty_eng.match_rule_sync(&mk_dom("any.test", 1234), None).0,
        "DIRECT"
    );

    // 5. raw_compile & fgd: @!cn vs @-ads, attributed SubOnly, cyclic include:, duplicate FGD tags, corrupted LOUDS select1
    let dlc2 = tmp.path().join("dlc_audit");
    std::fs::create_dir_all(&dlc2).unwrap();
    std::fs::write(
        dlc2.join("base"),
        "domain:cn-only.test @cn\n\
         domain:overseas.test @!cn\n\
         domain:overseas-ad.test @!cn @ads\n\
         domain:untagged.test\n\
         .subonly-cn.test @cn\n",
    )
    .unwrap();
    std::fs::write(dlc2.join("not-cn"), "include:base @!cn @-ads\n").unwrap();
    std::fs::write(dlc2.join("cyc-a"), "include:cyc-b\ndomain:cyca.test\n").unwrap();
    std::fs::write(dlc2.join("cyc-b"), "include:cyc-a\ndomain:cycb.test\n").unwrap();
    let audit_fgd = tmp.path().join("audit.fgd");
    compile_fgd_from_raw(&RawBuildOptions {
        dlc_dir: Some(dlc2),
        output_path: audit_fgd.clone(),
        ..Default::default()
    })
    .unwrap();
    let fgd_loaded = FgdFile::open_mmap(&audit_fgd).unwrap();
    // @!cn requires literal `!cn` attr (not negation of `cn`), while @-ads excludes `ads`
    assert_eq!(
        fgd_loaded.match_geosite("not-cn", "overseas.test"),
        Some(true)
    );
    assert_eq!(
        fgd_loaded.match_geosite("not-cn", "untagged.test"),
        Some(false)
    );
    assert_eq!(
        fgd_loaded.match_geosite("not-cn", "cn-only.test"),
        Some(false)
    );
    assert_eq!(
        fgd_loaded.match_geosite("not-cn", "overseas-ad.test"),
        Some(false)
    );
    // Attributed SubOnly (.subonly-cn.test @cn) must match subdomains, NOT apex
    assert_eq!(
        fgd_loaded.match_geosite("base@cn", "a.subonly-cn.test"),
        Some(true)
    );
    assert_eq!(
        fgd_loaded.match_geosite("base@cn", "subonly-cn.test"),
        Some(false)
    );
    // Cyclic include terminated and kept both lists' domains
    assert_eq!(fgd_loaded.match_geosite("cyc-a", "cyca.test"), Some(true));
    assert_eq!(fgd_loaded.match_geosite("cyc-a", "cycb.test"), Some(true));

    // Duplicate GeoIP tags merged during compile_fgd_v2_bytes
    let i1 = FgdGeoIpInput::from_cidrs(&["10.1.0.0/16".parse().unwrap()], false);
    let i2 = FgdGeoIpInput::from_cidrs(&["10.2.0.0/16".parse().unwrap()], false);
    let (merged_bytes, _, _) =
        compile_fgd_v2_bytes(&[], &[("dup".to_string(), i1), ("DUP".to_string(), i2)]);
    let merged_fgd = FgdFile::from_bytes(merged_bytes).unwrap();
    assert_eq!(
        merged_fgd.match_geoip("dup", IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
        Some(true)
    );
    assert_eq!(
        merged_fgd.match_geoip("dup", IpAddr::V4(Ipv4Addr::new(10, 2, 3, 4))),
        Some(true)
    );

    // Corrupted LOUDS payload triggering out-of-bounds select1 must NOT panic
    {
        let mut corrupt_v2 = Vec::new();
        // Header: attr_count(u16=0) + louds_bits(u32=64) + louds_words(1*u64=all 0s -> no 1-bits)
        // + edge_count(u32=1) + edge_labels + ...
        corrupt_v2.extend_from_slice(&0u16.to_le_bytes()); // attr_count
        corrupt_v2.extend_from_slice(&64u32.to_le_bytes()); // louds_bit_len
        corrupt_v2.extend_from_slice(&0u64.to_le_bytes()); // 0 set bits so select1(k) returns None
        if let Ok(view) = FgdGeoSiteViewV2::parse(&corrupt_v2) {
            assert!(!view.matches_trie_and_keywords_filtered("a.example.com", 0, 0));
        }
    }

    // 6. FakeIpPool: /30 & /32 safe bounds, LRU eviction & lookup promotion, cursor persistence & bijection,
    //    wildcard_domain_match, rule-set: filter
    let pool_32 = FakeIpPool::new(
        true,
        "198.18.0.5/32",
        None,
        "blacklist",
        Vec::new(),
        geo.clone(),
        None,
    );
    let ip32 = pool_32.allocate_v4("single.example");
    assert_eq!(ip32, Ipv4Addr::new(198, 18, 0, 5));
    assert_eq!(
        pool_32.lookup(IpAddr::V4(ip32)).as_deref(),
        Some("single.example")
    );

    let pool_30 = FakeIpPool::new(
        true,
        "198.18.0.1/30",
        None,
        "blacklist",
        Vec::new(),
        geo.clone(),
        None,
    );
    // /30 usable host range has 2 usable host IPs (.1, .2); allocating 3 domains triggers LRU eviction
    let ip_a = pool_30.allocate_v4("a.lru.test");
    let ip_b = pool_30.allocate_v4("b.lru.test");
    assert_ne!(ip_a, ip_b);
    // Lookup promotes `a.lru.test` so `b.lru.test` becomes LRU and is evicted first when `c` arrives
    assert_eq!(
        pool_30.lookup(IpAddr::V4(ip_a)).as_deref(),
        Some("a.lru.test")
    );
    let ip_c = pool_30.allocate_v4("c.lru.test");
    assert_eq!(
        ip_c, ip_b,
        "LRU eviction must evict least-recently-used b.lru.test"
    );
    assert_eq!(
        pool_30.lookup(IpAddr::V4(ip_a)).as_deref(),
        Some("a.lru.test")
    );
    assert_eq!(
        pool_30.lookup(IpAddr::V4(ip_c)).as_deref(),
        Some("c.lru.test")
    );

    // Persistence + cursor + bijection across reload
    let cache_path = tmp.path().join("fakeip.cache");
    {
        let p1 = FakeIpPool::new(
            true,
            "198.18.0.1/24",
            None,
            "blacklist",
            Vec::new(),
            geo.clone(),
            Some(cache_path.clone()),
        );
        let x = p1.allocate_v4("persist1.test");
        let y = p1.allocate_v4("persist2.test");
        assert_ne!(x, y);
        p1.persist();
    }
    {
        let p2 = FakeIpPool::new(
            true,
            "198.18.0.1/24",
            None,
            "blacklist",
            Vec::new(),
            geo.clone(),
            Some(cache_path.clone()),
        );
        let x2 = p2.allocate_v4("persist1.test");
        let y2 = p2.allocate_v4("persist2.test");
        let z2 = p2.allocate_v4("persist3.test");
        assert_ne!(x2, y2);
        assert_ne!(z2, x2);
        assert_ne!(z2, y2);
    }

    // wildcard_domain_match edge cases
    assert!(!wildcard_domain_match("+.", "example.com"));
    assert!(!wildcard_domain_match(".", "example.com"));
    assert!(wildcard_domain_match("+.example.com", "example.com"));
    assert!(wildcard_domain_match("+.example.com", "sub.example.com"));
    assert!(!wildcard_domain_match(".example.com", "example.com"));
    assert!(wildcard_domain_match(".example.com", "sub.example.com"));
    assert!(wildcard_domain_match(
        "+.a.*.example.com",
        "a.foo.example.com"
    ));
    assert!(wildcard_domain_match(
        "+.a.*.example.com",
        "deep.a.foo.example.com"
    ));
    assert!(!wildcard_domain_match(
        "+.a.*.example.com",
        "b.foo.example.com"
    ));

    // rule-set: filter in FakeIpPool
    struct StaticRuleSet(&'static str, &'static str);
    impl RuleSetLookup for StaticRuleSet {
        fn matches_rule_set(&self, name: &str, meta: &Metadata) -> bool {
            name == self.0 && meta.dst_host.eq_ignore_ascii_case(self.1)
        }
        fn needs_ip_resolution(&self, _name: &str) -> bool {
            false
        }
    }
    let pool_rs = FakeIpPool::new(
        true,
        "198.18.0.1/16",
        None,
        "blacklist",
        vec!["rule-set:direct-domains".to_string()],
        geo.clone(),
        None,
    );
    pool_rs.set_rule_sets(Some(Arc::new(StaticRuleSet("direct-domains", "skip.me"))));
    assert!(!pool_rs.should_fake("skip.me"));
    assert!(pool_rs.should_fake("proxy.me"));
}

#[tokio::test]
async fn regression_v0161_yaml_share_links_multiframe_mrs_and_dns_filters() {
    use fletch::dns::FakeIpPool;
    use fletch::provider::mrs::wrap_zstd_raw_frame;
    use fletch::provider::proxy_provider::parse_single_share_link;
    use fletch::rules::RuleSetLookup;
    use fletch::transport::reality::parse_reality_short_id;

    // 1. Unquoted YAML scalars (`0e...`, `0b...`, leading zeros, numeric name, scalar alpn, YAML 1.1 bools)
    let yaml = r#"
secret: 001234
allow-lan: yes
ipv6: no
proxies:
  - name: 2024
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 550e8400-e29b-41d4-a716-446655440000
    tls: "true"
    alpn: h2
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: 0e123456
  - { name: bin-sid, type: vless, server: 1.2.3.4, port: 443, uuid: 550e8400-e29b-41d4-a716-446655440000, tls: true, reality-opts: { public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA, short-id: 0b1010 } }
  - name: lead-zero
    type: trojan
    server: 1.2.3.4
    port: 443
    password: 007788
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: 00123456
proxy-groups:
  - name: 999
    type: select
    proxies: [2024, bin-sid, DIRECT]
"#;
    let cfg = parse_and_validate_yaml(yaml).unwrap();
    assert_eq!(cfg.secret, "001234");
    assert!(cfg.allow_lan);
    assert!(!cfg.ipv6);
    assert!(
        cfg.tcp_concurrent,
        "omitted default=true field must stay true"
    );
    assert_eq!(cfg.proxies[0].name, "2024");
    assert_eq!(cfg.proxies[0].alpn, Some(vec!["h2".to_string()]));
    assert_eq!(
        cfg.proxies[0].reality_opts.as_ref().unwrap().short_id,
        "0e123456"
    );
    assert_eq!(
        parse_reality_short_id(&cfg.proxies[0].reality_opts.as_ref().unwrap().short_id).unwrap(),
        [0x0e, 0x12, 0x34, 0x56, 0, 0, 0, 0]
    );
    assert_eq!(
        cfg.proxies[1].reality_opts.as_ref().unwrap().short_id,
        "0b1010"
    );
    assert_eq!(
        parse_reality_short_id(&cfg.proxies[1].reality_opts.as_ref().unwrap().short_id).unwrap(),
        [0x0b, 0x10, 0x10, 0, 0, 0, 0, 0]
    );
    assert_eq!(cfg.proxies[2].password.as_deref(), Some("007788"));
    assert_eq!(
        cfg.proxies[2].reality_opts.as_ref().unwrap().short_id,
        "00123456"
    );
    assert_eq!(
        parse_reality_short_id(&cfg.proxies[2].reality_opts.as_ref().unwrap().short_id).unwrap(),
        [0x00, 0x12, 0x34, 0x56, 0, 0, 0, 0]
    );
    assert_eq!(cfg.proxy_groups[0].name, "999");
    assert_eq!(
        cfg.proxy_groups[0].proxies,
        vec!["2024", "bin-sid", "DIRECT"]
    );

    // 2. Proxy-provider YAML `<<` merge anchor + single bad node skipped without dropping healthy nodes
    let prov_yaml = r#"
base: &base
  type: trojan
  server: edge.example.com
  port: 443
  tls: true
proxies:
  - <<: *base
    name: GoodMerged
    password: 009988
  - name: BrokenNode
    type: vless
    server: bad.example.com
    port: not-a-port
"#;
    let parsed_nodes = parse_proxy_provider_payload(prov_yaml).unwrap();
    assert_eq!(parsed_nodes.len(), 1);
    assert_eq!(parsed_nodes[0].name, "GoodMerged");
    assert_eq!(parsed_nodes[0].password.as_deref(), Some("009988"));

    // 3. Share-link colon credentials, REALITY `+` pbk, and httpupgrade/h2 transport options
    let hy2 = parse_single_share_link("hy2://user:p%40ss@example.com:443#h").unwrap();
    assert_eq!(hy2.password.as_deref(), Some("user:p@ss"));
    let tr = parse_single_share_link(
        "trojan://pw1:pw2@example.com:443?type=httpupgrade&host=cdn.example.com&path=%2Fup#t",
    )
    .unwrap();
    assert_eq!(tr.password.as_deref(), Some("pw1:pw2"));
    assert_eq!(tr.network.as_deref(), Some("httpupgrade"));
    assert_eq!(tr.ws_opts.as_ref().unwrap().path, "/up");
    assert_eq!(
        tr.ws_opts
            .as_ref()
            .unwrap()
            .headers
            .get("Host")
            .map(String::as_str),
        Some("cdn.example.com")
    );
    let tuic = parse_single_share_link(
        "tuic://550e8400-e29b-41d4-a716-446655440000%3Apass@example.com:443#tu",
    )
    .unwrap();
    assert_eq!(
        tuic.uuid.as_deref(),
        Some("550e8400-e29b-41d4-a716-446655440000")
    );
    assert_eq!(tuic.password.as_deref(), Some("pass"));
    let s5 = parse_single_share_link("socks5://u%3Ap@example.com:1080#s").unwrap();
    assert_eq!(s5.username.as_deref(), Some("u"));
    assert_eq!(s5.password.as_deref(), Some("p"));
    let vl_plus = parse_single_share_link(
        "vless://550e8400-e29b-41d4-a716-446655440000@example.com:443?security=reality&pbk=AAAA+BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA&sid=0e12&type=h2&host=h2.example.com&path=/h2p#vl"
    ).unwrap();
    assert_eq!(
        vl_plus.reality_opts.as_ref().unwrap().public_key,
        "AAAA+BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA"
    );
    assert_eq!(vl_plus.network.as_deref(), Some("h2"));
    assert_eq!(vl_plus.h2_opts.as_ref().unwrap().path, "/h2p");
    assert_eq!(
        vl_plus.h2_opts.as_ref().unwrap().host,
        vec!["h2.example.com".to_string()]
    );
    let halo_uri = parse_single_share_link(
        "halo://TIncnymQpGkqP-jE3Uqp32HpLFAVCTZ-sa1y9XoZk84@203.0.113.10:443?sni=www.bing.com&insecure=1&type=auto&flow=auto&udp-relay-mode=stream&congestion-controller=bbr&auto-policy=fixed#halo-hybrid",
    )
    .unwrap();
    assert_eq!(halo_uri.proto, "halo");
    assert_eq!(halo_uri.name, "halo-hybrid");
    assert_eq!(halo_uri.network.as_deref(), Some("auto"));
    assert_eq!(halo_uri.flow.as_deref(), Some("auto"));
    assert_eq!(halo_uri.udp_relay_mode.as_deref(), Some("stream"));
    assert_eq!(halo_uri.congestion_controller.as_deref(), Some("bbr"));
    assert_eq!(halo_uri.sni.as_deref(), Some("www.bing.com"));
    assert_eq!(halo_uri.skip_cert_verify, Some(true));
    assert_eq!(halo_uri.udp, Some(true));
    assert_eq!(
        halo_uri.extra.get("auto-policy").and_then(|v| v.as_str()),
        Some("fixed")
    );
    {
        init_crypto_provider();
        let htmp = tempfile::tempdir().unwrap();
        let hgeo = Arc::new(GeoDatabase::open(htmp.path()));
        let hdns = fletch::dns::DnsResolver::new(
            &Default::default(),
            &Default::default(),
            hgeo.clone(),
            false,
        );
        let hob = fletch::proxy::outbound::build_outbound(&halo_uri, hdns, true).unwrap();
        assert_eq!(hob.name(), "halo-hybrid");

        let halo_alias = parse_single_share_link(
            "halo://TIncnymQpGkqP-jE3Uqp32HpLFAVCTZ-sa1y9XoZk84@203.0.113.10:443?network=tcp&udp_mode=quic&obfs=salamander&obfs_password=obfsKey&port_hop_interval=30&path=/&allow_insecure=YES#halo-alias",
        )
        .unwrap();
        assert_eq!(halo_alias.network.as_deref(), Some("tcp"));
        assert_eq!(halo_alias.udp_relay_mode.as_deref(), Some("quic"));
        assert_eq!(halo_alias.obfs.as_deref(), Some("salamander"));
        assert_eq!(halo_alias.obfs_password.as_deref(), Some("obfsKey"));
        assert_eq!(halo_alias.skip_cert_verify, Some(true));
        assert!(halo_alias.h2_opts.is_none());
        assert_eq!(
            halo_alias
                .extra
                .get("port-hop-interval")
                .and_then(|v| v.as_str()),
            Some("30")
        );
        let hdns2 = fletch::dns::DnsResolver::new(
            &Default::default(),
            &Default::default(),
            hgeo.clone(),
            false,
        );
        let hob2 = fletch::proxy::outbound::build_outbound(&halo_alias, hdns2, true).unwrap();
        assert_eq!(hob2.name(), "halo-alias");

        let halo_h2 = parse_single_share_link(
            "halo://TIncnymQpGkqP-jE3Uqp32HpLFAVCTZ-sa1y9XoZk84@203.0.113.10:443?network=h2&flow=halo-cdn#halo-h2",
        )
        .unwrap();
        assert_eq!(halo_h2.network.as_deref(), Some("h2"));
        assert_eq!(halo_h2.flow.as_deref(), Some("halo-cdn"));
    }

    // 4. Multi-frame + RFC 8878 skippable-frame Zstd `.mrs` parsing
    {
        let mut raw_mrs = Vec::new();
        raw_mrs.extend_from_slice(b"MRS\x01");
        raw_mrs.push(1); // IpCidr
        raw_mrs.extend_from_slice(&1i64.to_be_bytes()); // count = 1
        raw_mrs.extend_from_slice(&0i64.to_be_bytes()); // extra = 0
        raw_mrs.push(1); // version = 1
        raw_mrs.extend_from_slice(&1i64.to_be_bytes()); // 1 range
        let s = Ipv4Addr::new(10, 77, 0, 0).to_ipv6_mapped().octets();
        let e = Ipv4Addr::new(10, 77, 0, 255).to_ipv6_mapped().octets();
        raw_mrs.extend_from_slice(&s);
        raw_mrs.extend_from_slice(&e);
        let split = raw_mrs.len() / 2;
        let mut multi = Vec::new();
        // Leading RFC 8878 skippable frame (magic 0x184D2A50 + 4-byte payload)
        multi.extend_from_slice(&[0x50, 0x2A, 0x4D, 0x18]);
        multi.extend_from_slice(&4u32.to_le_bytes());
        multi.extend_from_slice(b"META");
        multi.extend_from_slice(&wrap_zstd_raw_frame(&raw_mrs[..split]));
        // Mid-stream skippable frame (magic 0x184D2A5F + 2-byte payload)
        multi.extend_from_slice(&[0x5F, 0x2A, 0x4D, 0x18]);
        multi.extend_from_slice(&2u32.to_le_bytes());
        multi.extend_from_slice(b"OK");
        multi.extend_from_slice(&wrap_zstd_raw_frame(&raw_mrs[split..]));
        match parse_mrs_raw(&multi, MrsBehavior::IpCidr).unwrap() {
            ParsedMrsRaw::IpCidr { v4, v6, count } => {
                assert_eq!(count, 1);
                assert_eq!(
                    v4,
                    vec![(
                        u32::from(Ipv4Addr::new(10, 77, 0, 0)),
                        u32::from(Ipv4Addr::new(10, 77, 0, 255)),
                    )]
                );
                assert!(v6.is_empty());
            }
            _ => panic!("expected IpCidr MRS"),
        }
    }

    // 5. Mixed-case `rule-set:Direct` in `fake-ip-filter`
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    struct CaseSensitiveRs(&'static str, &'static str);
    impl RuleSetLookup for CaseSensitiveRs {
        fn matches_rule_set(&self, name: &str, meta: &Metadata) -> bool {
            name == self.0 && meta.dst_host.eq_ignore_ascii_case(self.1)
        }
        fn needs_ip_resolution(&self, _name: &str) -> bool {
            false
        }
    }
    let pool_cs = FakeIpPool::new(
        true,
        "198.18.0.1/16",
        None,
        "blacklist",
        vec!["rule-set:Direct".to_string()],
        geo.clone(),
        None,
    );
    pool_cs.set_rule_sets(Some(Arc::new(CaseSensitiveRs("Direct", "mixed.case.test"))));
    assert!(
        !pool_cs.should_fake("mixed.case.test"),
        "mixed-case rule-set:Direct must match case-sensitively"
    );
    assert!(pool_cs.should_fake("other.case.test"));

    // 6. Comma-separated `geosite:cn,private` in `nameserver-policy` inherits `geosite:` onto secondary token
    {
        use fletch::dns::DnsResolver;
        use fletch::geodata::fgd::{compile_fgd_bytes, FgdGeoSiteInput};
        let gs_cn = FgdGeoSiteInput {
            suffixes: vec!["cn-item.test".into()],
            ..Default::default()
        };
        let gs_priv = FgdGeoSiteInput {
            suffixes: vec!["priv-item.test".into()],
            ..Default::default()
        };
        let (fgd_bytes, _, _) =
            compile_fgd_bytes(&[("cn".into(), gs_cn), ("private".into(), gs_priv)], &[]);
        std::fs::write(tmp.path().join("fletch.fgd"), &fgd_bytes).unwrap();
        let geo_pol = Arc::new(GeoDatabase::open(tmp.path()));

        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_port = udp.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
                if let Ok(req) = hickory_proto::op::Message::from_vec(&buf[..n]) {
                    let mut resp = hickory_proto::op::Message::new();
                    resp.set_id(req.id());
                    resp.set_message_type(hickory_proto::op::MessageType::Response);
                    resp.set_recursion_desired(true);
                    resp.set_recursion_available(true);
                    if let Some(q) = req.queries().first() {
                        resp.add_query(q.clone());
                        resp.add_answer(hickory_proto::rr::Record::from_rdata(
                            q.name().clone(),
                            60,
                            hickory_proto::rr::RData::A(hickory_proto::rr::rdata::A(
                                Ipv4Addr::new(198, 51, 100, 77),
                            )),
                        ));
                    }
                    if let Ok(wire) = resp.to_vec() {
                        let _ = udp.send_to(&wire, peer).await;
                    }
                }
            }
        });
        let dns_yaml = format!(
            r#"
dns:
  enable: true
  nameserver:
    - 127.0.0.1:1
  nameserver-policy:
    "geosite:cn,private": "127.0.0.1:{dns_port}"
"#
        );
        let dcfg = parse_and_validate_yaml(&dns_yaml).unwrap();
        let resolver = DnsResolver::new(&dcfg.dns, &dcfg.hosts, geo_pol, false);
        let ips = resolver.resolve("sub.priv-item.test").await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);
    }
}

#[test]
fn provider_refresh_and_config_reload_do_not_stall_single_thread_tokio_runtime() {
    use fletch::config::{RawConfig, RuleProviderConfig};
    use fletch::dns::DnsResolver;
    use fletch::hub::{start_controller, ProviderControllerHook};
    use fletch::provider::rule_provider::RuleProviderEntry;
    use fletch::provider::ProviderManager;
    use fletch::tunnel::Tunnel;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio_util::sync::CancellationToken;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let tmp = tempfile::tempdir().unwrap();
        let rules_dir = tmp.path().join("rules");
        std::fs::create_dir_all(&rules_dir).unwrap();

        // Build a large YAML rule-provider (~15,000 domains) so synchronous YAML parsing +
        // FGD compilation + atomic disk writes + mmap takes tens/hundreds of ms.
        let mut yaml = String::with_capacity(600_000);
        yaml.push_str("payload:\n");
        for i in 0..15_000usize {
            yaml.push_str(&format!("  - '+.bench-rule-{i}.example.com'\n"));
        }
        let rule_path = rules_dir.join("large-domain.yaml");
        std::fs::write(&rule_path, &yaml).unwrap();

        let geo = Arc::new(GeoDatabase::open(tmp.path()));
        let base_cfg = RawConfig::default();
        let dns = Arc::new(DnsResolver::new(
            &base_cfg.dns,
            &base_cfg.hosts,
            geo.clone(),
            false,
        ));

        let entry = RuleProviderEntry::new(
            "large-domain".to_string(),
            RuleProviderConfig {
                provider_type: "file".to_string(),
                behavior: "domain".to_string(),
                format: Some("yaml".to_string()),
                path: Some(rule_path.to_string_lossy().into_owned()),
                ..Default::default()
            },
            tmp.path(),
        );

        let measure_max_lag = |fut: std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>| async move {
            let done = Arc::new(AtomicBool::new(false));
            let max_lag_us = Arc::new(AtomicU64::new(0));
            let ticks = Arc::new(AtomicU64::new(0));

            let done_c = done.clone();
            let max_lag_c = max_lag_us.clone();
            let ticks_c = ticks.clone();
            let tick_period = Duration::from_millis(2);
            let ticker = tokio::spawn(async move {
                let mut iv = tokio::time::interval(tick_period);
                iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                iv.tick().await;
                let mut last = Instant::now();
                while !done_c.load(Ordering::Relaxed) {
                    iv.tick().await;
                    let now = Instant::now();
                    let lag = now.duration_since(last).saturating_sub(tick_period);
                    let lag_us = lag.as_micros() as u64;
                    max_lag_c.fetch_max(lag_us, Ordering::Relaxed);
                    ticks_c.fetch_add(1, Ordering::Relaxed);
                    last = now;
                }
            });

            // Let ticker warm up one tick
            tokio::time::sleep(Duration::from_millis(5)).await;
            max_lag_us.store(0, Ordering::Relaxed);
            ticks.store(0, Ordering::Relaxed);

            let t0 = Instant::now();
            fut.await;
            let elapsed = t0.elapsed();

            done.store(true, Ordering::Relaxed);
            let _ = ticker.await;
            (
                Duration::from_micros(max_lag_us.load(Ordering::Relaxed)),
                elapsed,
                ticks.load(Ordering::Relaxed),
            )
        };

        // 1. Measure RuleProviderEntry::refresh lag on single-threaded runtime
        let (refresh_max_lag, refresh_elapsed, refresh_ticks) = measure_max_lag(Box::pin(async {
            let count = entry.refresh(&dns, &geo).await.unwrap();
            assert_eq!(count, 15_000);
        }))
        .await;
        #[cfg(any(windows, all(unix, target_pointer_width = "64")))]
        assert!(entry.is_fgd_mmap());

        // 2. Measure PUT /configs reload lag with a fresh large rule-provider on disk
        let reload_rule_path = rules_dir.join("reload-large-domain.yaml");
        std::fs::write(&reload_rule_path, &yaml).unwrap();
        let cfg_yaml = format!(
            "mode: rule\nrule-providers:\n  reload-large:\n    type: file\n    behavior: domain\n    format: yaml\n    path: \"{}\"\nrules:\n  - RULE-SET,reload-large,DIRECT\n  - MATCH,DIRECT\n",
            reload_rule_path.to_string_lossy().replace('\\', "/")
        );
        let cfg_path = tmp.path().join("reload_config.yaml");
        std::fs::write(&cfg_path, &cfg_yaml).unwrap();

        let tunnel = Tunnel::from_config(RawConfig::default(), tmp.path()).unwrap();
        let pm = ProviderManager::new(&RawConfig::default(), tmp.path(), tunnel.clone());
        let sd = CancellationToken::new();
        pm.start(sd.clone()).await;
        let ctl_addr = start_controller(
            "127.0.0.1:0",
            String::new(),
            None,
            tunnel.clone(),
            Some(pm.clone() as Arc<dyn ProviderControllerHook>),
            sd.clone(),
        )
        .await
        .unwrap();

        let body = serde_json::json!({ "path": cfg_path.to_string_lossy() }).to_string();
        let (reload_max_lag, reload_elapsed, reload_ticks) = measure_max_lag(Box::pin(async {
            let mut stream = TcpStream::connect(ctl_addr).await.unwrap();
            let req = format!(
                "PUT /configs HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            stream.read_to_end(&mut resp).await.unwrap();
            let resp_str = String::from_utf8_lossy(&resp);
            assert!(
                resp_str.starts_with("HTTP/1.1 204"),
                "expected 204 from PUT /configs, got: {resp_str}"
            );
        }))
        .await;

        sd.cancel();

        eprintln!(
            "[BENCH] refresh: elapsed={refresh_elapsed:?} max_lag={refresh_max_lag:?} ticks={refresh_ticks} | put_configs reload: elapsed={reload_elapsed:?} max_lag={reload_max_lag:?} ticks={reload_ticks}"
        );

        assert!(
            refresh_max_lag < Duration::from_millis(80),
            "Tokio event loop stalled during RuleProviderEntry::refresh: max_lag={refresh_max_lag:?} (elapsed={refresh_elapsed:?}, ticks={refresh_ticks})"
        );
        assert!(
            reload_max_lag < Duration::from_millis(80),
            "Tokio event loop stalled during PUT /configs reload: max_lag={reload_max_lag:?} (elapsed={reload_elapsed:?}, ticks={reload_ticks})"
        );
    });
}

#[test]
fn missing_dat_lookups_are_cached_until_reload_invalidation() {
    use fletch::geodata::fgd::{compile_fgd_v2_bytes, FgdGeoSiteV2Entry, FgdGeoSiteV2Input};

    // 1. Verify missing `.dat` lookups are cached as negative hits until `compile_and_activate_fgd`
    let tmp = tempfile::tempdir().unwrap();
    let geo = GeoDatabase::open(tmp.path());
    assert_eq!(geo.backend_info().0, "none");

    let cn_ip = IpAddr::V4(Ipv4Addr::new(1, 0, 1, 1));
    assert!(!geo.match_geosite("google", "www.google.com"));
    assert!(!geo.match_geoip("CN", cn_ip));
    assert!(geo.match_geoip("PRIVATE", IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));

    // Write valid geosite.dat and geoip.dat after the initial misses
    let geosite_dat = build_geosite_dat(&[("google", &[(2, "google.com", &[])])]);
    let geoip_dat = build_geoip_dat(&[("CN", &["1.0.1.0/24".parse().unwrap()], false)]);
    std::fs::write(tmp.path().join("geosite.dat"), &geosite_dat).unwrap();
    std::fs::write(tmp.path().join("geoip.dat"), &geoip_dat).unwrap();

    // Cached misses must still return false without re-probing the filesystem
    assert!(!geo.match_geosite("google", "www.google.com"));
    assert!(!geo.match_geosite("google@!cn", "www.google.com"));
    assert!(!geo.match_geoip("CN", cn_ip));
    assert!(!geo.match_geoip("cn", cn_ip));

    // Compiling and activating fletch.fgd clears cached misses and activates the new data
    let stats = geo.compile_and_activate_fgd(None).unwrap();
    assert_eq!(stats.geosite_categories, 1);
    assert_eq!(stats.geoip_categories, 1);
    assert!(geo.match_geosite("google", "www.google.com"));
    assert!(geo.match_geoip("CN", cn_ip));

    // 2. Verify `reload_staged_or_active_fgd` also clears cached `.dat` misses for fallback lookups
    let tmp2 = tempfile::tempdir().unwrap();
    let geo2 = GeoDatabase::open(tmp2.path());

    // Populate negative cache entries when `.dat` files are absent
    assert!(!geo2.match_geosite("google", "www.google.com"));
    assert!(!geo2.match_geoip("CN", cn_ip));

    // Write `.dat` files; cached misses remain until reload
    std::fs::write(tmp2.path().join("geosite.dat"), &geosite_dat).unwrap();
    std::fs::write(tmp2.path().join("geoip.dat"), &geoip_dat).unwrap();
    assert!(!geo2.match_geosite("google", "www.google.com"));
    assert!(!geo2.match_geoip("CN", cn_ip));

    // Stage a minimal `fletch.fgd.stage` containing only an unrelated category so `google` and `CN`
    // must still fall back to `.dat` after reload
    let mut other_site = FgdGeoSiteV2Input::default();
    other_site.suffixes.push(FgdGeoSiteV2Entry {
        value: "other.example".to_string(),
        attr_mask: 0,
    });
    let (staged_bytes, _, _) = compile_fgd_v2_bytes(&[("other".to_string(), other_site)], &[]);
    std::fs::write(tmp2.path().join("fletch.fgd.stage"), &staged_bytes).unwrap();

    let report = geo2.reload_staged_or_active_fgd().unwrap();
    assert!(report.crc32_ok);
    assert!(geo2.match_geosite("other", "sub.other.example"));
    // Both geosite_cache and geoip_cache were cleared, so legacy `.dat` lookups now succeed
    assert!(geo2.match_geosite("google", "www.google.com"));
    assert!(geo2.match_geoip("CN", cn_ip));
}

#[test]
fn missing_dat_repeated_lookups_and_cache_eviction_bound() {
    use std::time::Instant;

    let tmp = tempfile::tempdir().unwrap();
    let geo = GeoDatabase::open(tmp.path());
    let ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

    // Warm up the negative cache entries for "google" and "us"
    assert!(!geo.match_geosite("google", "www.google.com"));
    assert!(!geo.match_geoip("US", ip));

    // Benchmark 100k repeated lookups with absent `.dat` files
    let iters = 100_000u32;
    let t0 = Instant::now();
    for _ in 0..iters {
        assert!(!geo.match_geosite("google", "www.google.com"));
        assert!(!geo.match_geoip("US", ip));
    }
    let elapsed = t0.elapsed();
    let ns_per_pair = elapsed.as_nanos() as f64 / iters as f64;
    eprintln!(
        "[BENCH] {iters} missing .dat (geosite+geoip) lookup pairs: {elapsed:?} ({ns_per_pair:.1} ns/pair)"
    );

    // Exercise >512 distinct missing keys to confirm the 512-entry eviction path stays healthy
    for i in 0..600u32 {
        assert!(!geo.match_geosite(&format!("missing-site-{i}"), "example.com"));
        assert!(!geo.match_geoip(&format!("missing-ip-{i}"), ip));
    }
}

#[test]
fn geodata_dependency_audit_counts_rules_dns_and_capabilities() {
    use fletch::geodata::audit_config;

    let yaml = r#"
mode: rule
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - 119.29.29.29
  fallback:
    - 1.1.1.1
  fallback-filter:
    geoip: true
    geoip-code: CN
  nameserver-policy:
    "geosite:cn,google": 119.29.29.29
    "geosite:netflix": 8.8.8.8
    "rule-set:corp": 1.1.1.1
  proxy-server-nameserver-policy:
    "geosite:private": 223.5.5.5
  fake-ip-filter:
    - "*.lan"
    - "geosite:private,cn"
    - "geosite:connectivity-check"
rules:
  - DOMAIN,example.com,DIRECT
  - GEOIP,PRIVATE,DIRECT,no-resolve
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT
  - IP-ASN,13335,DIRECT
  - SRC-IP-ASN,15169,DIRECT
  - AND,((GEOSITE,google),(GEOIP,US)),DIRECT
  - MATCH,DIRECT
"#;
    let cfg = parse_and_validate_yaml(yaml).unwrap();

    // 1. Empty workdir ("none"): all non-private geodata dependencies are degraded
    let tmp = tempfile::tempdir().unwrap();
    let geo = GeoDatabase::open(tmp.path());
    let audit = audit_config(&cfg, &geo);
    assert_eq!(audit.backend, "none");
    assert!(!audit.capabilities.geosite);
    assert!(!audit.capabilities.geoip);
    assert!(!audit.capabilities.asn);
    assert_eq!(audit.dependencies.geosite_rules, 2);
    assert_eq!(audit.dependencies.geoip_rules, 2);
    assert_eq!(audit.dependencies.asn_rules, 2);
    assert_eq!(audit.dependencies.dns_nameserver_policy_geosite, 4);
    assert!(audit.dependencies.dns_fallback_filter_geoip);
    assert_eq!(audit.dependencies.dns_fake_ip_filter_geosite, 3);
    assert!(audit.is_degraded());
    assert_eq!(audit.degraded_rule_count(), 6);
    assert_eq!(audit.degraded_dns_policy_count(), 8);

    let warn = audit.format_warning().expect("expected warning");
    assert!(warn.contains("backend 'none'"), "warn={warn}");
    assert!(warn.contains("GeoSite, GeoIP, ASN"), "warn={warn}");
    assert!(
        warn.contains("6 rule(s) and 8 DNS policy/filter(s)"),
        "warn={warn}"
    );
    assert!(warn.contains("GEOSITE rules=2"), "warn={warn}");
    assert!(warn.contains("GEOIP rules=2"), "warn={warn}");
    assert!(warn.contains("IP-ASN/SRC-IP-ASN rules=2"), "warn={warn}");
    assert!(warn.contains("fletch.fgd"), "warn={warn}");
    assert!(
        warn.contains(&tmp.path().display().to_string()),
        "warn={warn}"
    );

    // 2. Config with no geodata rules (only DOMAIN, GEOIP,PRIVATE, fallback-filter PRIVATE, redir-host)
    let no_geo_yaml = r#"
mode: rule
dns:
  enable: true
  enhanced-mode: redir-host
  fallback-filter:
    geoip: true
    geoip-code: PRIVATE
  fake-ip-filter:
    - "geosite:cn"
rules:
  - DOMAIN,example.com,DIRECT
  - GEOIP,PRIVATE,DIRECT,no-resolve
  - MATCH,DIRECT
"#;
    let no_geo_cfg = parse_and_validate_yaml(no_geo_yaml).unwrap();
    let no_geo_audit = audit_config(&no_geo_cfg, &geo);
    assert!(!no_geo_audit.is_degraded());
    assert!(no_geo_audit.format_warning().is_none());

    // 3. Legacy geosite.dat satisfies GeoSite only; GeoIP and ASN remain degraded
    let geosite_dat = build_geosite_dat(&[("cn", &[(2, "cn.example", &[])])]);
    std::fs::write(tmp.path().join("geosite.dat"), &geosite_dat).unwrap();
    let geo_dat = GeoDatabase::open(tmp.path());
    let audit_dat = audit_config(&cfg, &geo_dat);
    assert_eq!(audit_dat.backend, "dat-lazy");
    assert!(audit_dat.capabilities.geosite);
    assert!(!audit_dat.capabilities.geoip);
    assert!(!audit_dat.capabilities.asn);
    assert_eq!(audit_dat.degraded_geosite_rules, 0);
    assert_eq!(audit_dat.degraded_dns_nameserver_policy_geosite, 0);
    assert_eq!(audit_dat.degraded_dns_fake_ip_filter_geosite, 0);
    assert_eq!(audit_dat.degraded_geoip_rules, 2);
    assert!(audit_dat.degraded_dns_fallback_filter_geoip);
    assert_eq!(audit_dat.degraded_asn_rules, 2);

    // 4. Compiled fletch.fgd (with GeoSite + GeoIP) + ASN.mmdb satisfies all capabilities
    let geoip_dat = build_geoip_dat(&[("CN", &["1.0.1.0/24".parse().unwrap()], false)]);
    std::fs::write(tmp.path().join("geoip.dat"), &geoip_dat).unwrap();
    geo_dat.compile_and_activate_fgd(None).unwrap();
    let audit_fgd = audit_config(&cfg, &geo_dat);
    assert_eq!(audit_fgd.backend, "fgd-mmap");
    assert!(audit_fgd.capabilities.geosite);
    assert!(audit_fgd.capabilities.geoip);
    assert!(!audit_fgd.capabilities.asn);
    assert_eq!(audit_fgd.degraded_rule_count(), 2);
    assert_eq!(audit_fgd.degraded_dns_policy_count(), 0);

    std::fs::write(tmp.path().join("ASN.mmdb"), b"stub").unwrap();
    let audit_full = audit_config(&cfg, &geo_dat);
    assert!(audit_full.capabilities.asn);
    assert!(!audit_full.is_degraded());
    assert!(audit_full.format_warning().is_none());
}

#[test]
fn geodata_missing_dependency_warns_on_startup_reload_and_fletch_info() {
    use fletch::log_store::{LogHub, LogLevel};

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        LogHub::global().set_level(LogLevel::Info);
        let mut rx = LogHub::global().subscribe();

        let drain_geodata_warnings = |rx: &mut tokio::sync::broadcast::Receiver<
            fletch::log_store::LogEvent,
        >|
         -> Vec<String> {
            let mut out = Vec::new();
            while let Ok(ev) = rx.try_recv() {
                if ev.level == "warning" && ev.payload.starts_with("[geodata]") {
                    out.push(ev.payload);
                }
            }
            out
        };

        let tmp = tempfile::tempdir().unwrap();
        let no_geo_cfg = parse_and_validate_yaml(
            r#"
mode: rule
rules:
  - DOMAIN,example.com,DIRECT
  - MATCH,DIRECT
"#,
        )
        .unwrap();

        // 1. Startup without geodata rules emits zero geodata warnings
        let _ = drain_geodata_warnings(&mut rx);
        let tunnel = Tunnel::from_config(no_geo_cfg, tmp.path()).unwrap();
        assert!(
            drain_geodata_warnings(&mut rx).is_empty(),
            "expected no geodata warning when no geodata rules are configured"
        );

        // 2. Reload adding geodata rules emits exactly one consolidated warning
        let with_geo_cfg = parse_and_validate_yaml(
            r#"
mode: rule
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - 119.29.29.29
  fallback:
    - 1.1.1.1
  fallback-filter:
    geoip: true
  fake-ip-filter:
    - "geosite:cn"
rules:
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT
  - IP-ASN,13335,DIRECT
  - MATCH,DIRECT
"#,
        )
        .unwrap();
        tunnel
            .reload_config_with_providers(with_geo_cfg.clone(), None)
            .await
            .unwrap();
        let reload_warns = drain_geodata_warnings(&mut rx);
        assert_eq!(
            reload_warns.len(),
            1,
            "expected 1 consolidated geodata warning on reload, got: {reload_warns:?}"
        );
        assert!(reload_warns[0].contains("backend 'none'"));
        assert!(reload_warns[0].contains("3 rule(s) and 2 DNS policy/filter(s)"));

        // 3. Startup with geodata rules emits exactly one consolidated warning
        let _tunnel2 = Tunnel::from_config(with_geo_cfg, tmp.path()).unwrap();
        let start_warns = drain_geodata_warnings(&mut rx);
        assert_eq!(
            start_warns.len(),
            1,
            "expected 1 consolidated geodata warning on startup, got: {start_warns:?}"
        );

        // 4. GET /fletch/info reports additive diagnostic fields without breaking existing keys
        let shutdown = CancellationToken::new();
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
        tokio::time::sleep(Duration::from_millis(40)).await;

        let info = http_get_json(api_addr, "/fletch/info").await;
        assert_eq!(info["engine"], "fletch");
        assert_eq!(info["geodataBackend"], "none");
        assert_eq!(info["fgdGeositeCategories"], 0);
        assert_eq!(info["fgdGeoipCategories"], 0);
        assert_eq!(info["geodataDegraded"], true);
        assert_eq!(info["geodataDegradedRules"], 3);
        assert_eq!(info["geodataDegradedDnsPolicies"], 2);
        assert_eq!(info["geodataDependencies"]["geositeRules"], 1);
        assert_eq!(info["geodataDependencies"]["geoipRules"], 1);
        assert_eq!(info["geodataDependencies"]["asnRules"], 1);
        assert_eq!(info["geodataDependencies"]["dnsFallbackFilterGeoip"], true);
        assert_eq!(info["geodataDependencies"]["dnsFakeIpFilterGeosite"], 1);

        shutdown.cancel();
    });
}

#[test]
fn fletch_test_config_cli_warns_on_missing_geodata_and_exits_zero() {
    let bin = env!("CARGO_BIN_EXE_fletch");
    let tmp = tempfile::tempdir().unwrap();

    // 1. Config with geodata rules in an empty workdir: exit 0, Config OK + [geodata] warning
    let cfg_with_geo = tmp.path().join("with_geo.yaml");
    std::fs::write(
        &cfg_with_geo,
        r#"
mode: rule
dns:
  enable: true
  fallback-filter:
    geoip: true
rules:
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT
  - IP-ASN,13335,DIRECT
  - MATCH,DIRECT
"#,
    )
    .unwrap();
    let out = std::process::Command::new(bin)
        .args(["-t", "-c"])
        .arg(&cfg_with_geo)
        .arg("-d")
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "fletch -t should exit 0 on valid YAML: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Config OK"), "stdout={stdout}");
    assert!(stdout.contains("[geodata]"), "stdout={stdout}");
    assert!(stdout.contains("GEOSITE rules=1"), "stdout={stdout}");
    assert!(stdout.contains("GEOIP rules=1"), "stdout={stdout}");
    assert!(
        stdout.contains("IP-ASN/SRC-IP-ASN rules=1"),
        "stdout={stdout}"
    );
    assert!(stdout.contains("fletch.fgd"), "stdout={stdout}");

    // 2. Config without geodata rules: exit 0, Config OK, and zero [geodata] warnings
    let cfg_no_geo = tmp.path().join("no_geo.yaml");
    std::fs::write(
        &cfg_no_geo,
        r#"
mode: rule
rules:
  - DOMAIN,example.com,DIRECT
  - MATCH,DIRECT
"#,
    )
    .unwrap();
    let out2 = std::process::Command::new(bin)
        .args(["-t", "-c"])
        .arg(&cfg_no_geo)
        .arg("-d")
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(out2.status.success());
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(stdout2.contains("Config OK"), "stdout={stdout2}");
    assert!(
        !stdout2.contains("[geodata]"),
        "expected no [geodata] warning, stdout={stdout2}"
    );
}

#[test]
fn dat_singleflight_deduplicates_16_concurrent_cold_misses() {
    use tokio::sync::Barrier;

    let tmp = tempfile::tempdir().unwrap();
    // Build a sizable geosite.dat and geoip.dat so concurrent tasks overlap inside scan/compile
    let mut gs_entries: Vec<(String, Vec<(u64, String)>)> = Vec::new();
    for i in 0..80usize {
        let domains: Vec<(u64, String)> = (0..120usize)
            .map(|j| (2u64, format!("h{j}.pad-{i}.example.net")))
            .collect();
        gs_entries.push((format!("pad-{i}"), domains));
    }
    let mut target_doms: Vec<(u64, String)> = (0..500usize)
        .map(|j| (2u64, format!("sub{j}.cold-site.example")))
        .collect();
    target_doms.push((2u64, "google.com".to_string()));
    gs_entries.push(("coldsite".to_string(), target_doms));
    type DomEntry<'a> = (u64, &'a str, &'a [&'a str]);
    let gs_refs: Vec<(&str, Vec<DomEntry<'_>>)> = gs_entries
        .iter()
        .map(|(cat, doms)| {
            (
                cat.as_str(),
                doms.iter()
                    .map(|(t, v)| (*t, v.as_str(), &[][..]))
                    .collect(),
            )
        })
        .collect();
    let gs_slice: Vec<(&str, &[DomEntry<'_>])> = gs_refs
        .iter()
        .map(|(cat, doms)| (*cat, doms.as_slice()))
        .collect();
    std::fs::write(tmp.path().join("geosite.dat"), build_geosite_dat(&gs_slice)).unwrap();

    let mut gi_entries: Vec<(String, Vec<IpNet>)> = Vec::new();
    for i in 0..60usize {
        let a = 11 + (i / 4) as u8;
        let b_base = ((i % 4) * 50) as u8;
        let cidrs: Vec<IpNet> = (0..40u8)
            .map(|j| {
                IpNet::V4(ipnet::Ipv4Net::new(Ipv4Addr::new(a, b_base + j, 0, 0), 24).unwrap())
            })
            .collect();
        gi_entries.push((format!("p{i:02}"), cidrs));
    }
    let mut cn_cidrs: Vec<IpNet> = (0..200u8)
        .map(|j| IpNet::V4(ipnet::Ipv4Net::new(Ipv4Addr::new(1, j, 0, 0), 24).unwrap()))
        .collect();
    cn_cidrs.push("223.5.5.0/24".parse().unwrap());
    gi_entries.push(("CN".to_string(), cn_cidrs));
    let gi_slice: Vec<(&str, &[IpNet], bool)> = gi_entries
        .iter()
        .map(|(cat, cidrs)| (cat.as_str(), cidrs.as_slice(), false))
        .collect();
    std::fs::write(tmp.path().join("geoip.dat"), build_geoip_dat(&gi_slice)).unwrap();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let geo = Arc::new(GeoDatabase::open(tmp.path()));
        assert_eq!(geo.dat_scan_count(), 0);
        assert_eq!(geo.dat_compile_count(), 0);

        // 16 parallel tasks hit the same cold legacy geosite category simultaneously
        let barrier = Arc::new(Barrier::new(16));
        let mut handles = Vec::with_capacity(16);
        for _ in 0..16 {
            let b = barrier.clone();
            let g = geo.clone();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let hit = g.match_geosite("coldsite", "www.google.com");
                let miss = g.match_geosite("coldsite", "not-matching.invalid");
                (hit, miss)
            }));
        }
        for h in handles {
            let (hit, miss) = h.await.unwrap();
            assert!(hit, "all 16 concurrent tasks must observe geosite match");
            assert!(!miss);
        }
        assert_eq!(
            geo.dat_scan_count(),
            1,
            "geosite.dat must be scanned exactly once across 16 concurrent misses"
        );
        assert_eq!(
            geo.dat_compile_count(),
            1,
            "geosite FGD compilation must execute exactly once across 16 concurrent misses"
        );

        // 16 parallel tasks hit the same cold legacy geoip category simultaneously
        let barrier_ip = Arc::new(Barrier::new(16));
        let mut ip_handles = Vec::with_capacity(16);
        for _ in 0..16 {
            let b = barrier_ip.clone();
            let g = geo.clone();
            ip_handles.push(tokio::spawn(async move {
                b.wait().await;
                let hit = g.match_geoip("CN", IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)));
                let miss = g.match_geoip("CN", IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)));
                (hit, miss)
            }));
        }
        for h in ip_handles {
            let (hit, miss) = h.await.unwrap();
            assert!(hit, "all 16 concurrent tasks must observe geoip match");
            assert!(!miss);
        }
        assert_eq!(
            geo.dat_scan_count(),
            2,
            "geoip.dat must be scanned exactly once across 16 concurrent misses"
        );
        assert_eq!(
            geo.dat_compile_count(),
            2,
            "geoip FGD compilation must execute exactly once across 16 concurrent misses"
        );
    });
}

#[test]
fn reload_concurrent_asn_and_geoip_do_not_stall() {
    use fletch::geodata::fgd::{compile_fgd_v2_bytes, FgdGeoIpInput};
    use fletch::geodata::CachedGeoIpBinding;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    let tmp = tempfile::tempdir().unwrap();
    let workdir = tmp.path();

    // Initial fletch.fgd (CN -> 1.0.1.0/24) + ASN.mmdb (0.0.0.0/1 -> AS13335)
    let gi_v1 = FgdGeoIpInput::from_cidrs(&["1.0.1.0/24".parse().unwrap()], false);
    let (fgd_v1, _, _) = compile_fgd_v2_bytes(&[], &[("cn".to_string(), gi_v1)]);
    std::fs::write(workdir.join("fletch.fgd"), &fgd_v1).unwrap();

    let mut asn_v1 = Vec::new();
    mmdb_map_header(1, &mut asn_v1);
    mmdb_utf8("autonomous_system_number", &mut asn_v1);
    mmdb_u32(13335, &mut asn_v1);
    std::fs::write(
        workdir.join("ASN.mmdb"),
        build_minimal_mmdb("GeoLite2-ASN", &asn_v1),
    )
    .unwrap();

    let geo = Arc::new(GeoDatabase::open(workdir));
    assert!(geo.has_asn_mmdb_loaded());
    let binding = Arc::new(CachedGeoIpBinding::default());
    geo.bind_geoip_into("CN", &binding);
    assert_eq!(
        geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        Some(13335)
    );
    assert!(geo.match_geoip_bound("CN", false, IpAddr::V4(Ipv4Addr::new(1, 0, 1, 5)), &binding));

    // Stage fletch.fgd.stage (CN -> 223.5.5.0/24) + ASN.mmdb.stage (0.0.0.0/1 -> AS15169)
    let gi_v2 = FgdGeoIpInput::from_cidrs(&["223.5.5.0/24".parse().unwrap()], false);
    let (fgd_v2, _, _) = compile_fgd_v2_bytes(&[], &[("cn".to_string(), gi_v2)]);
    let mut asn_v2 = Vec::new();
    mmdb_map_header(1, &mut asn_v2);
    mmdb_utf8("autonomous_system_number", &mut asn_v2);
    mmdb_u32(15169, &mut asn_v2);
    let asn_v2_bytes = build_minimal_mmdb("GeoLite2-ASN", &asn_v2);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let stop = Arc::new(AtomicBool::new(false));
        let mut readers = Vec::new();
        for _ in 0..8 {
            let g = geo.clone();
            let b = binding.clone();
            let s = stop.clone();
            readers.push(tokio::spawn(async move {
                let mut max_op = Duration::ZERO;
                let mut iters = 0u64;
                while !s.load(Ordering::Relaxed) {
                    let t0 = Instant::now();
                    let asn = g.lookup_asn(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
                    let _gi = g.match_geoip_bound(
                        "CN",
                        false,
                        IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
                        &b,
                    );
                    let dt = t0.elapsed();
                    if dt > max_op {
                        max_op = dt;
                    }
                    assert!(
                        matches!(asn, Some(13335) | Some(15169)),
                        "concurrent lookup_asn must never observe None gap during reload, got {asn:?}"
                    );
                    iters += 1;
                    tokio::task::yield_now().await;
                }
                (iters, max_op)
            }));
        }

        // Perform 5 back-to-back staged reloads off-thread via spawn_blocking while readers hammer lookups
        for round in 0..5u32 {
            let (fgd_bytes, asn_bytes) = if round % 2 == 0 {
                (fgd_v2.clone(), asn_v2_bytes.clone())
            } else {
                (
                    fgd_v1.clone(),
                    build_minimal_mmdb("GeoLite2-ASN", &asn_v1),
                )
            };
            std::fs::write(workdir.join("fletch.fgd.stage"), &fgd_bytes).unwrap();
            std::fs::write(workdir.join("ASN.mmdb.stage"), &asn_bytes).unwrap();
            let g = geo.clone();
            let rep = tokio::task::spawn_blocking(move || g.reload_staged_or_active_fgd())
                .await
                .unwrap()
                .unwrap();
            assert!(rep.crc32_ok);
        }

        stop.store(true, Ordering::Relaxed);
        for h in readers {
            let (iters, max_op) = h.await.unwrap();
            assert!(iters > 0);
            assert!(
                max_op < Duration::from_millis(50),
                "concurrent lookup_asn/match_geoip_bound stalled during reload: max_op={max_op:?}"
            );
        }

        // Final round (round=4, even) activated v2
        assert_eq!(
            geo.lookup_asn(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            Some(15169)
        );
        assert!(geo.match_geoip_bound(
            "CN",
            false,
            IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
            &binding
        ));
    });
}

#[test]
fn startup_and_reload_prewarm_bound_dat_single_pass() {
    use fletch::geodata::fgd::{compile_fgd_v2_bytes, FgdGeoSiteV2Entry, FgdGeoSiteV2Input};
    use fletch::geodata::{CachedGeoIpBinding, CachedGeoSiteBinding};

    let tmp = tempfile::tempdir().unwrap();
    let gs_dat = build_geosite_dat(&[
        ("google", &[(2, "google.com", &[])]),
        ("github", &[(2, "github.com", &[])]),
        ("cn", &[(2, "baidu.com", &[])]),
    ]);
    let gi_dat = build_geoip_dat(&[
        ("CN", &["223.5.5.0/24".parse().unwrap()], false),
        ("US", &["8.8.8.0/24".parse().unwrap()], false),
    ]);
    std::fs::write(tmp.path().join("geosite.dat"), &gs_dat).unwrap();
    std::fs::write(tmp.path().join("geoip.dat"), &gi_dat).unwrap();

    let geo = GeoDatabase::open(tmp.path());
    let b_google = CachedGeoSiteBinding::default();
    let b_github = CachedGeoSiteBinding::default();
    let b_cn_site = CachedGeoSiteBinding::default();
    let b_cn_ip = CachedGeoIpBinding::default();
    let b_us_ip = CachedGeoIpBinding::default();

    geo.bind_geosite_into("google@!cn", &b_google);
    geo.bind_geosite_into("github", &b_github);
    geo.bind_geosite_into("cn", &b_cn_site);
    geo.bind_geoip_into("CN", &b_cn_ip);
    geo.bind_geoip_into("US", &b_us_ip);

    // Single-pass batch prewarm scans geosite.dat once and geoip.dat once for all 5 bound categories
    geo.prewarm_bound_dat();
    assert_eq!(geo.dat_scan_count(), 2);
    assert_eq!(geo.dat_compile_count(), 5);

    // Hot-path lookups trigger ZERO additional .dat scans or compilations
    for _ in 0..100 {
        assert!(geo.match_geosite_bound("google@!cn", "www.google.com", &b_google));
        assert!(geo.match_geosite_bound("github", "api.github.com", &b_github));
        assert!(geo.match_geosite_bound("cn", "www.baidu.com", &b_cn_site));
        assert!(geo.match_geoip_bound(
            "CN",
            false,
            IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
            &b_cn_ip
        ));
        assert!(geo.match_geoip_bound(
            "US",
            false,
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            &b_us_ip
        ));
    }
    assert_eq!(geo.dat_scan_count(), 2);
    assert_eq!(geo.dat_compile_count(), 5);

    // Stage a partial fletch.fgd containing only "cn" geosite; reload must prewarm remaining bound .dat categories
    let mut cn_in = FgdGeoSiteV2Input::default();
    cn_in.suffixes.push(FgdGeoSiteV2Entry {
        value: "qq.com".to_string(),
        attr_mask: 0,
    });
    let (staged_fgd, _, _) = compile_fgd_v2_bytes(&[("cn".to_string(), cn_in)], &[]);
    std::fs::write(tmp.path().join("fletch.fgd.stage"), &staged_fgd).unwrap();

    let rep = geo.reload_staged_or_active_fgd().unwrap();
    assert!(rep.crc32_ok);
    let scans_after_reload = geo.dat_scan_count();
    let compiles_after_reload = geo.dat_compile_count();
    // Reload ran 1 geosite.dat pass (for google+github, skipping cn now in FGD) + 1 geoip.dat pass (for cn+us)
    assert_eq!(scans_after_reload, 4);
    assert_eq!(compiles_after_reload, 9);

    // Subsequent lookups hit FGD for "cn" and prewarmed .dat caches for others with ZERO extra scans
    assert!(geo.match_geosite_bound("cn", "www.qq.com", &b_cn_site));
    assert!(geo.match_geosite_bound("google@!cn", "www.google.com", &b_google));
    assert!(geo.match_geosite_bound("github", "api.github.com", &b_github));
    assert!(geo.match_geoip_bound(
        "CN",
        false,
        IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
        &b_cn_ip
    ));
    assert!(geo.match_geoip_bound("US", false, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), &b_us_ip));
    assert_eq!(geo.dat_scan_count(), scans_after_reload);
    assert_eq!(geo.dat_compile_count(), compiles_after_reload);
}

#[test]
fn block_in_place_guard_safe_across_runtime_flavors() {
    let tmp = tempfile::tempdir().unwrap();
    let gs_dat = build_geosite_dat(&[
        ("c1", &[(2, "c1.example", &[])]),
        ("c2", &[(2, "c2.example", &[])]),
        ("c3", &[(2, "c3.example", &[])]),
        ("c4", &[(2, "c4.example", &[])]),
    ]);
    std::fs::write(tmp.path().join("geosite.dat"), &gs_dat).unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));

    // 1. Non-Tokio thread
    let g1 = geo.clone();
    std::thread::spawn(move || {
        assert!(g1.match_geosite("c1", "a.c1.example"));
    })
    .join()
    .unwrap();

    // 2. current_thread Tokio runtime (must NOT call block_in_place, which would panic)
    let rt_cur = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt_cur.block_on(async {
        assert!(geo.match_geosite("c2", "a.c2.example"));
    });

    // 3. multi_thread Tokio worker and spawn_blocking
    let rt_mt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt_mt.block_on(async {
        let g3 = geo.clone();
        tokio::spawn(async move {
            assert!(g3.match_geosite("c3", "a.c3.example"));
        })
        .await
        .unwrap();

        let g4 = geo.clone();
        tokio::task::spawn_blocking(move || {
            assert!(g4.match_geosite("c4", "a.c4.example"));
        })
        .await
        .unwrap();
    });
}

#[test]
fn dat_scanner_framing_errors_and_empty_file() {
    use fletch::geodata::compile_fgd_from_dat;

    let tmp = tempfile::tempdir().unwrap();
    let gi_missing = tmp.path().join("missing_geoip.dat");
    let gs_path = tmp.path().join("geosite.dat");
    let out_fgd = tmp.path().join("out.fgd");

    // 1. Invalid top-level tag (0x0b instead of 0x0a)
    std::fs::write(&gs_path, [0x0b, 0x00]).unwrap();
    let err = compile_fgd_from_dat(&gi_missing, &gs_path, &out_fgd)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("invalid geodata tag 0x0b"),
        "unexpected error: {err}"
    );

    // 2. Entry length exceeding 64 MiB limit ((64 << 20) + 1 = 67_108_865)
    std::fs::write(&gs_path, [0x0a, 0x81, 0x80, 0x80, 0x20]).unwrap();
    let err = compile_fgd_from_dat(&gi_missing, &gs_path, &out_fgd)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("entry too large: 67108865"),
        "unexpected error: {err}"
    );

    // 3. Truncated varint (EOF reading varint)
    std::fs::write(&gs_path, [0x0a, 0x80]).unwrap();
    let err = compile_fgd_from_dat(&gi_missing, &gs_path, &out_fgd)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("EOF reading varint"),
        "unexpected error: {err}"
    );

    // 4. Truncated entry payload (pb EOF)
    std::fs::write(&gs_path, [0x0a, 0x10, 0x01, 0x02]).unwrap();
    let err = compile_fgd_from_dat(&gi_missing, &gs_path, &out_fgd)
        .unwrap_err()
        .to_string();
    assert!(err.contains("pb EOF"), "unexpected error: {err}");

    // 5. Empty .dat file succeeds cleanly when paired with a valid .dat file
    std::fs::write(&gs_path, []).unwrap();
    let gi_valid = tmp.path().join("geoip.dat");
    let gi_bytes = build_geoip_dat(&[("US", &["8.8.8.0/24".parse().unwrap()], false)]);
    std::fs::write(&gi_valid, &gi_bytes).unwrap();
    let stats = compile_fgd_from_dat(&gi_valid, &gs_path, &out_fgd).unwrap();
    assert_eq!(stats.geosite_categories, 0);
    assert_eq!(stats.geoip_categories, 1);
}

#[test]
fn dat_scanner_early_exit_and_matching_semantics() {
    use fletch::geodata::CachedGeoSiteBinding;

    let tmp = tempfile::tempdir().unwrap();

    // Valid entry followed immediately by a malformed 0xff tag to verify early exit stops before trailing garbage.
    let mut gs_dat = build_geosite_dat(&[
        ("CN", &[(2, "baidu.com", &[])]),
        ("  Google  ", &[(2, "google.com", &[])]),
    ]);
    gs_dat.push(0xff);
    std::fs::write(tmp.path().join("geosite.dat"), &gs_dat).unwrap();

    // 1. scan_dat exits early on match before reading trailing malformed byte, and uses untrimmed eq_ignore_ascii_case.
    let geo_single = GeoDatabase::open(tmp.path());
    assert!(geo_single.match_geosite("cn", "www.baidu.com"));
    assert_eq!(geo_single.dat_scan_count(), 1);
    assert_eq!(geo_single.dat_compile_count(), 1);
    // Untrimmed entry "  Google  " does NOT match trimmed key "google" in scan_dat.
    assert!(!geo_single.match_geosite("google", "www.google.com"));

    // 2. scan_dat_batch trims and lowercases codes, and exits early once all targets are satisfied before trailing 0xff.
    let geo_batch = GeoDatabase::open(tmp.path());
    let b_cn = CachedGeoSiteBinding::default();
    let b_google = CachedGeoSiteBinding::default();
    geo_batch.bind_geosite_into("cn", &b_cn);
    geo_batch.bind_geosite_into("google", &b_google);
    geo_batch.prewarm_bound_dat();
    assert_eq!(geo_batch.dat_scan_count(), 1);
    assert_eq!(geo_batch.dat_compile_count(), 2);
    assert!(geo_batch.match_geosite_bound("cn", "www.baidu.com", &b_cn));
    assert!(geo_batch.match_geosite_bound("google", "www.google.com", &b_google));
    assert_eq!(geo_batch.dat_scan_count(), 1);
    assert_eq!(geo_batch.dat_compile_count(), 2);
}
