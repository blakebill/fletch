use super::*;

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
    let dat_dom_refs: Vec<(u64, &str, &[&str])> = domains_20k
        .iter()
        .map(|s| (2u64, s.as_str(), &[][..]))
        .collect();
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
        &[(
            "cn".to_string(),
            FgdGeoIpInput::from_cidrs(&cidrs_10k, false),
        )],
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
    assert_eq!(
        fgd.match_geosite("bench-cn", "miss.unrelated.org"),
        Some(false)
    );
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
        legacy_set.insert(format!(
            "service-{i}.cluster-{}.legacy-geo.example.com",
            i % 97
        ));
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
        let mut recvd = var.len() - (off + 2 + pad_len);

        let mut enc_len = [0u8; 18];
        let mut body = vec![0u8; 65536 + 16];
        while recvd < XFER_BYTES {
            s.read_exact(&mut enc_len).await.unwrap();
            let pl = dec
                .decrypt(Nonce::from_slice(&dnonce), &enc_len[..])
                .unwrap();
            inc_nonce_le(&mut dnonce);
            let clen = u16::from_be_bytes([pl[0], pl[1]]) as usize;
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
        let now_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut rfixed = BytesMut::new();
        rfixed.put_u8(0x01);
        rfixed.put_u64(now_ts);
        rfixed.put_slice(&salt);
        rfixed.put_u16(2);
        let ef = enc
            .encrypt(Nonce::from_slice(&[0u8; 12]), rfixed.as_ref())
            .unwrap();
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
    assert!(
        fgd_bytes.len() < legacy_dat_total,
        ".fgd must be smaller than protobuf .dat"
    );
}

#[test]
fn rule_engine_50k_equivalence_and_speed_benchmark() {
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let mut rules = Vec::with_capacity(50_010);
    for i in 0..25_000 {
        rules.push(format!(
            "DOMAIN,exact-host-{i:05}.blocked-bench.example,REJECT"
        ));
    }
    for i in 0..15_000 {
        rules.push(format!(
            "DOMAIN-SUFFIX,suffix-{i:05}.blocked-bench.example,REJECT"
        ));
    }
    for i in 0..500 {
        rules.push(format!("DOMAIN-KEYWORD,kw-bench-nomatch-{i:04},REJECT"));
    }
    for i in 0..9_500 {
        rules.push(format!(
            "IP-CIDR,10.{}.{}.0/24,REJECT,no-resolve",
            (i / 250) + 1,
            i % 250
        ));
    }
    // Mixed-case & overlapping rules to verify strict priority equivalence
    rules.push("DOMAIN,MixedCase.Test.Example,PROXY-UPPER".to_string());
    rules.push("IP-CIDR,10.1.0.0/16,PROXY-WIDE,no-resolve".to_string());
    rules.push("DOMAIN-SUFFIX,ruletest.bench,dummy-socks".to_string());
    rules.push("MATCH,DIRECT".to_string());

    let t_compile = Instant::now();
    let engine = RuleEngine::compile(&rules, geo);
    let compile_ms = t_compile.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(engine.rule_count(), rules.len());
    assert_eq!(engine.summaries().len(), rules.len());

    // 1. Verify 100% priority equivalence across diverse domain, IPv4 hit/overlap/miss, and mixed-case probes
    let mut probes = Vec::new();
    for i in 0..100 {
        probes.push(Metadata::from_target(
            Network::Tcp,
            "Socks5",
            None,
            TargetAddr::Domain(
                format!("exact-host-{:05}.blocked-bench.example", i * 240),
                443,
            ),
        ));
        probes.push(Metadata::from_target(
            Network::Tcp,
            "Socks5",
            None,
            TargetAddr::Domain(
                format!("sub.suffix-{:05}.blocked-bench.example", i * 140),
                443,
            ),
        ));
        probes.push(Metadata::from_target(
            Network::Tcp,
            "Socks5",
            None,
            TargetAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(
                    10,
                    ((i * 90) / 250 + 1) as u8,
                    ((i * 90) % 250) as u8,
                    42,
                )),
                443,
            )),
        ));
        probes.push(Metadata::from_target(
            Network::Tcp,
            "Socks5",
            None,
            TargetAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, (i % 200) as u8, 10)),
                443,
            )),
        ));
    }
    probes.push(Metadata::from_target(
        Network::Tcp,
        "Socks5",
        None,
        TargetAddr::Domain("mixedcase.test.example".to_string(), 443),
    ));
    probes.push(Metadata::from_target(
        Network::Tcp,
        "Socks5",
        None,
        TargetAddr::Ip("10.1.252.9:443".parse().unwrap()),
    ));
    probes.push(Metadata::from_target(
        Network::Tcp,
        "Socks5",
        None,
        TargetAddr::Domain("miss-0001.ruletest.bench".to_string(), 80),
    ));

    for meta in &probes {
        let fast = engine.match_rule_sync(meta, None);
        let linear = engine.match_rule_linear_reference(meta, None);
        assert_eq!(fast, linear, "priority mismatch for {:?}", meta);
    }

    // 2. Benchmark O(1) indexed IPv4 CIDR & Domain speed vs Linear Reference on 50,000 rules
    let ip_hit = Metadata::from_target(
        Network::Tcp,
        "Socks5",
        None,
        TargetAddr::Ip("10.30.120.77:443".parse().unwrap()),
    );
    let ip_miss = Metadata::from_target(
        Network::Tcp,
        "Socks5",
        None,
        TargetAddr::Ip("1.1.1.1:443".parse().unwrap()),
    );
    let dom_hit = Metadata::from_target(
        Network::Tcp,
        "Socks5",
        None,
        TargetAddr::Domain("miss-0099.ruletest.bench".to_string(), 80),
    );

    const N_FAST: usize = 50_000;
    const N_LIN: usize = 200;

    let t0 = Instant::now();
    for _ in 0..N_FAST {
        black_box(engine.match_rule_sync(black_box(&ip_hit), None));
    }
    let ip_hit_ns = t0.elapsed().as_nanos() as f64 / N_FAST as f64;

    let t1 = Instant::now();
    for _ in 0..N_FAST {
        black_box(engine.match_rule_sync(black_box(&ip_miss), None));
    }
    let ip_miss_ns = t1.elapsed().as_nanos() as f64 / N_FAST as f64;

    let t2 = Instant::now();
    for _ in 0..N_FAST {
        black_box(engine.match_rule_sync(black_box(&dom_hit), None));
    }
    let dom_hit_ns = t2.elapsed().as_nanos() as f64 / N_FAST as f64;

    let t3 = Instant::now();
    for _ in 0..N_LIN {
        black_box(engine.match_rule_linear_reference(black_box(&ip_miss), None));
    }
    let lin_ns = t3.elapsed().as_nanos() as f64 / N_LIN as f64;

    println!(
        "[v0.6.1 RuleEngine 50k] compile={compile_ms:.2}ms | IPv4-hit={ip_hit_ns:.0}ns | IPv4-miss={ip_miss_ns:.0}ns | Domain-50k={dom_hit_ns:.0}ns | Linear={lin_ns:.0}ns ({:.0}x speedup)",
        lin_ns / ip_miss_ns.max(1.0)
    );
    assert!(
        ip_miss_ns < lin_ns / 10.0,
        "50k indexed IPv4 match should be >10x faster than linear"
    );
}

struct BenchUdpEcho {
    tx: mpsc::Sender<(Vec<u8>, TargetAddr)>,
    rx: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
}
#[async_trait::async_trait]
impl fletch::proxy::PacketRelay for BenchUdpEcho {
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
struct BenchLoopOutbound(usize);
#[async_trait::async_trait]
impl fletch::proxy::OutboundHandler for BenchLoopOutbound {
    fn name(&self) -> &str {
        "bench-loop"
    }
    fn proto_type(&self) -> &str {
        "Direct"
    }
    fn support_udp(&self) -> bool {
        true
    }
    async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<fletch::proxy::DialedTcp> {
        let (client_side, mut server_side) = tokio::io::duplex(256 * 1024);
        let mut rem = self.0;
        tokio::spawn(async move {
            let chunk = [0x5Au8; 64 * 1024];
            while rem > 0 {
                let w = rem.min(chunk.len());
                if server_side.write_all(&chunk[..w]).await.is_err() {
                    break;
                }
                rem -= w;
            }
            let _ = server_side.flush().await;
            let _ = server_side.shutdown().await;
        });
        Ok(fletch::proxy::DialedTcp::simple(
            Box::new(client_side),
            "bench-loop",
        ))
    }
    async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<fletch::proxy::DialedUdp> {
        let (tx, rx) = mpsc::channel(256);
        Ok(fletch::proxy::DialedUdp::simple(
            Arc::new(BenchUdpEcho {
                tx,
                rx: tokio::sync::Mutex::new(rx),
            }),
            "bench-loop",
        ))
    }
}

async fn bench_sharded_smoltcp_download(
    mtu: u16,
    streams: usize,
    bytes_per_stream: usize,
) -> (f64, Duration) {
    let tmp = tempfile::tempdir().unwrap();
    let yaml = format!(
        r#"
mixed-port: 0
mode: rule
log-level: silent
dns:
  enable: false
tun:
  enable: true
  stack: gvisor
  mtu: {mtu}
  inet4-address:
    - 198.18.0.1/30
rules:
  - MATCH,bench-loop
"#
    );
    let cfg = parse_and_validate_yaml(&yaml).unwrap();
    let tun_cfg = cfg.tun.clone();
    let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
    tunnel.proxies.write().insert(
        "bench-loop".to_string(),
        Arc::new(BenchLoopOutbound(bytes_per_stream)),
    );
    let shutdown = CancellationToken::new();
    let rx_pool = Arc::new(PacketPool::new(512));
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(4096);
    let tx_sink = TunTxSink::Channel(out_tx);

    const SHARDS: usize = 4;
    let mut tcp_txs = Vec::with_capacity(SHARDS);
    for _ in 0..SHARDS {
        let (tx, rx) = mpsc::channel::<Vec<u8>>(1024);
        tcp_txs.push(tx);
        tokio::spawn(run_tcp_shard(
            tun_cfg.clone(),
            tunnel.clone(),
            rx,
            tx_sink.clone(),
            rx_pool.clone(),
            shutdown.clone(),
        ));
    }

    let mut client_dev = MockTunDevice::new(mtu as usize);
    let mut c_cfg = SmolConfig::new(HardwareAddress::Ip);
    c_cfg.random_seed = 0x0610_0001 ^ (mtu as u64);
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
    let mut handles = Vec::with_capacity(streams);
    let mut recvd = vec![0usize; streams];
    for i in 0..streams {
        let mut s = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 512 * 1024]),
            TcpSocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        s.set_nagle_enabled(false);
        s.set_ack_delay(None);
        // Connect to 10.254.254.9:443 through TUN -> in-memory BenchLoopOutbound
        s.connect(
            client_iface.context(),
            (IpAddress::v4(10, 254, 254, 9), 443),
            44000 + (i as u16),
        )
        .unwrap();
        handles.push(client_sockets.add(s));
    }

    let t_xfer = Instant::now();
    let deadline = t_xfer + Duration::from_secs(20);
    while Instant::now() < deadline && recvd.iter().any(|&r| r < bytes_per_stream) {
        let _ = client_iface.poll(now_smol(), &mut client_dev, &mut client_sockets);
        for (i, &h) in handles.iter().enumerate() {
            let s = client_sockets.get_mut::<TcpSocket>(h);
            while s.can_recv() {
                let n = s.recv(|d| (d.len(), d.len())).unwrap_or(0);
                if n == 0 {
                    break;
                }
                recvd[i] += n;
            }
        }
        let _ = client_iface.poll(now_smol(), &mut client_dev, &mut client_sockets);
        while let Some(out_pkt) = client_dev.tx.pop_front() {
            if let TunPacketRoute::Tcp(idx) = classify_tun_packet(&out_pkt, SHARDS) {
                let _ = tcp_txs[idx].send(out_pkt).await;
            }
        }
        if recvd.iter().all(|&r| r >= bytes_per_stream) {
            break;
        }
        if let Ok(Some(in_pkt)) =
            tokio::time::timeout(Duration::from_millis(2), out_rx.recv()).await
        {
            client_dev.rx.push_back(in_pkt);
            while let Ok(more) = out_rx.try_recv() {
                client_dev.rx.push_back(more);
            }
        }
    }
    let elapsed = t_xfer.elapsed();
    let total_bytes: usize = recvd.iter().sum();
    for (i, &r) in recvd.iter().enumerate() {
        assert_eq!(
            r, bytes_per_stream,
            "sharded smoltcp stream {i} (MTU {mtu}) incomplete: {r}/{bytes_per_stream}"
        );
    }

    shutdown.cancel();
    let mbs = (total_bytes as f64) / (1024.0 * 1024.0) / elapsed.as_secs_f64();
    (mbs, elapsed)
}

#[tokio::test]
async fn tun_sharded_tcp_udp_and_system_nat_benchmark() {
    fletch::log_store::LogHub::global().set_level(fletch::log_store::LogLevel::Silent);
    println!("\n========== Fletch v0.6.1 TUN & UDP Quantitative Benchmark (5.5) ==========");

    // ---- 5.5A: Userspace TUN Sharded smoltcp TCP (MTU 1500 vs 9000, 1x & 4x) ----
    let (tcp_1x_1500, d1) = bench_sharded_smoltcp_download(1500, 1, 8 * 1024 * 1024).await;
    let (tcp_4x_1500, d2) = bench_sharded_smoltcp_download(1500, 4, 4 * 1024 * 1024).await;
    let (tcp_1x_9000, d3) = bench_sharded_smoltcp_download(9000, 1, 16 * 1024 * 1024).await;
    let (tcp_4x_9000, d4) = bench_sharded_smoltcp_download(9000, 4, 8 * 1024 * 1024).await;
    println!(
        "[5.5A Sharded smoltcp 4-Shard TCP]\n  MTU 1500 1-Stream : {:6.1} MB/s ({:6.0} Mbps, {:?})\n  MTU 1500 4-Stream : {:6.1} MB/s ({:6.0} Mbps, {:?})\n  MTU 9000 1-Stream : {:6.1} MB/s ({:6.0} Mbps, {:?})\n  MTU 9000 4-Stream : {:6.1} MB/s ({:6.0} Mbps, {:?})",
        tcp_1x_1500, tcp_1x_1500 * 8.0, d1,
        tcp_4x_1500, tcp_4x_1500 * 8.0, d2,
        tcp_1x_9000, tcp_1x_9000 * 8.0, d3,
        tcp_4x_9000, tcp_4x_9000 * 8.0, d4
    );

    // ---- 5.5B: Dedicated TUN UDP Worker (64B Game/DNS & 1,200B QUIC-sized Echo) ----
    let tmp = tempfile::tempdir().unwrap();
    let yaml = r#"
mixed-port: 0
mode: rule
log-level: silent
dns:
  enable: false
tun:
  enable: true
  stack: gvisor
  mtu: 9000
  inet4-address:
    - 198.18.0.1/30
rules:
  - IP-CIDR,10.254.254.10/32,bench-loop,no-resolve
  - IP-CIDR,10.254.254.11/32,sys-bulk,no-resolve
  - MATCH,DIRECT
"#;
    let cfg = parse_and_validate_yaml(yaml).unwrap();
    let tun_cfg = cfg.tun.clone();
    let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
    tunnel
        .proxies
        .write()
        .insert("bench-loop".to_string(), Arc::new(BenchLoopOutbound(0)));
    tunnel.proxies.write().insert(
        "sys-bulk".to_string(),
        Arc::new(BenchLoopOutbound(128 * 1024 * 1024)),
    );
    let shutdown = CancellationToken::new();
    let rx_pool = Arc::new(PacketPool::new(512));
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(4096);
    let tx_sink = TunTxSink::Channel(out_tx);
    let (udp_tx, udp_rx) = mpsc::channel::<Vec<u8>>(1024);
    tokio::spawn(run_udp_worker(
        tun_cfg.clone(),
        tunnel.clone(),
        udp_rx,
        tx_sink.clone(),
        rx_pool.clone(),
        shutdown.clone(),
    ));

    let client_udp = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 54001);
    let dst_udp = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 254, 254, 10)), 9053);
    for (label, pkt_size, count) in [
        ("64B Game/DNS", 64usize, 1000usize),
        ("1200B QUIC", 1200usize, 1000usize),
    ] {
        let mut payload = vec![0x42u8; pkt_size];
        let mut lats_us = Vec::with_capacity(count);
        let t_all = Instant::now();
        for seq in 0..count {
            payload[0..4].copy_from_slice(&(seq as u32).to_be_bytes());
            let pkt = build_udp_ip_packet(client_udp, dst_udp, &payload).unwrap();
            let t0 = Instant::now();
            udp_tx.send(pkt).await.unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let dt = t0.elapsed().as_micros() as u64;
            let parsed = parse_ip_packet(&reply).unwrap();
            assert_eq!(parsed.proto, 17);
            assert_eq!(parsed.payload.len() - 8, pkt_size);
            lats_us.push(dt);
        }
        let wall = t_all.elapsed().as_secs_f64();
        lats_us.sort_unstable();
        let p50 = percentile_us(&lats_us, 0.50);
        let p95 = percentile_us(&lats_us, 0.95);
        let p99 = percentile_us(&lats_us, 0.99);
        let pps = (count as f64) / wall;
        let mbs = ((count * pkt_size * 2) as f64) / (1024.0 * 1024.0) / wall;
        println!(
            "[5.5B Dedicated UDP Worker {label:<12}] ok={count}/{count} (0% loss) | {:.0} PPS | {:.1} MB/s bi-dir | P50={p50:.3}ms P95={p95:.3}ms P99={p99:.3}ms (jitter={:.3}ms)",
            pps, mbs, p99 - p50
        );
    }

    // ---- 5.5C: Dedicated UDP Worker Isolation Under 4x Sharded TCP Bulk Saturation ----
    let tcp_stop = Arc::new(AtomicBool::new(false));
    let tcp_stop_bg = tcp_stop.clone();
    let tcp_bg = tokio::spawn(async move {
        let mut runs = 0u32;
        while !tcp_stop_bg.load(Ordering::Relaxed) {
            let _ = bench_sharded_smoltcp_download(9000, 4, 4 * 1024 * 1024).await;
            runs += 1;
        }
        runs
    });
    // Give TCP shards a brief moment to ramp up
    tokio::time::sleep(Duration::from_millis(20)).await;
    let mut coex_lats_us = Vec::with_capacity(400);
    let mut payload64 = vec![0x77u8; 64];
    for seq in 0..400u32 {
        payload64[0..4].copy_from_slice(&seq.to_be_bytes());
        let pkt = build_udp_ip_packet(client_udp, dst_udp, &payload64).unwrap();
        let t0 = Instant::now();
        udp_tx.send(pkt).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let dt = t0.elapsed().as_micros() as u64;
        let parsed = parse_ip_packet(&reply).unwrap();
        assert_eq!(parsed.proto, 17);
        coex_lats_us.push(dt);
    }
    tcp_stop.store(true, Ordering::Relaxed);
    let tcp_bg_runs = tcp_bg.await.unwrap();
    coex_lats_us.sort_unstable();
    let c_p50 = percentile_us(&coex_lats_us, 0.50);
    let c_p95 = percentile_us(&coex_lats_us, 0.95);
    let c_p99 = percentile_us(&coex_lats_us, 0.99);
    println!(
        "[5.5C UDP Under 4x Sharded TCP Load] ok=400/400 (0% loss, bg_4x_tcp_rounds={tcp_bg_runs}) | P50={c_p50:.3}ms P95={c_p95:.3}ms P99={c_p99:.3}ms (jitter={:.3}ms)",
        c_p99 - c_p50
    );

    shutdown.cancel();

    // ---- 5.5D: Mixed-Stack SystemTcpNat L3 In-Place Rewrite Rate + OS TCP Relay Throughput ----
    let nat = SystemTcpNat::new(
        Ipv4Addr::new(198, 18, 0, 1),
        Ipv4Addr::new(198, 18, 0, 2),
        45000,
        None,
        DnsHijackMatcher::from_config(&[]),
    );
    // Construct a valid 1,500B IPv4 TCP data packet from 198.18.0.1:51234 -> 1.1.1.1:443
    let mut pkt1500 = vec![0u8; 1500];
    pkt1500[0] = 0x45;
    pkt1500[2..4].copy_from_slice(&(1500u16).to_be_bytes());
    pkt1500[8] = 64;
    pkt1500[9] = 6;
    pkt1500[12..16].copy_from_slice(&[198, 18, 0, 1]);
    pkt1500[16..20].copy_from_slice(&[1, 1, 1, 1]);
    pkt1500[20..22].copy_from_slice(&51234u16.to_be_bytes());
    pkt1500[22..24].copy_from_slice(&443u16.to_be_bytes());
    pkt1500[32] = 0x50; // data offset = 5 (20B)
    pkt1500[33] = 0x02; // SYN first to register session
    assert_eq!(nat.process_packet(&mut pkt1500), SystemTcpAction::Inject);
    let nat_port = u16::from_be_bytes([pkt1500[20], pkt1500[21]]);

    let mut p = vec![0u8; 1500];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(1500u16).to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[32] = 0x50;
    p[33] = 0x10; // ACK

    const NAT_ITERS: usize = 500_000;
    let t_nat = Instant::now();
    for _ in 0..NAT_ITERS {
        // Forward path: client 198.18.0.1:51234 -> 1.1.1.1:443
        p[12..16].copy_from_slice(&[198, 18, 0, 1]);
        p[16..20].copy_from_slice(&[1, 1, 1, 1]);
        p[20..22].copy_from_slice(&51234u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        black_box(nat.process_packet(&mut p));
        // Reverse path: local listener 198.18.0.1:45000 -> 198.18.0.2:nat_port
        p[12..16].copy_from_slice(&[198, 18, 0, 1]);
        p[16..20].copy_from_slice(&[198, 18, 0, 2]);
        p[20..22].copy_from_slice(&45000u16.to_be_bytes());
        p[22..24].copy_from_slice(&nat_port.to_be_bytes());
        black_box(nat.process_packet(&mut p));
    }
    let nat_sec = t_nat.elapsed().as_secs_f64();
    let total_pkts = (NAT_ITERS * 2) as f64;
    let mpps = total_pkts / nat_sec / 1_000_000.0;
    let gbps_1500 = (total_pkts * 1500.0 * 8.0) / nat_sec / 1_000_000_000.0;

    // Live OS TcpStream through SystemTcpHandle -> Tunnel -> in-memory bulk source (128 MiB)
    const SYS_BYTES: usize = 128 * 1024 * 1024;
    let sys_shutdown = CancellationToken::new();

    let lo = Ipv4Addr::LOCALHOST;
    let sys_handle = SystemTcpHandle::start(
        lo,
        lo,
        None,
        DnsHijackMatcher::from_config(&[]),
        tunnel.clone(),
        sys_shutdown.clone(),
    )
    .await
    .unwrap();
    let listen_addr = SocketAddr::V4(SocketAddrV4::new(lo, sys_handle.nat.listen_v4_port));
    let sock = common::bind_v4_via_system_tcp_nat(
        &sys_handle.nat,
        lo,
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 254, 254, 11), 443)),
    );
    let ts = tokio::net::TcpSocket::from_std_stream(sock.into());
    let mut sys_stream = ts.connect(listen_addr).await.unwrap();
    let _ = sys_stream.set_nodelay(true);
    let t_sys = Instant::now();
    let mut rbuf = vec![0u8; 64 * 1024];
    let mut got = 0usize;
    while got < SYS_BYTES {
        let n = sys_stream.read(&mut rbuf).await.unwrap();
        if n == 0 {
            break;
        }
        got += n;
    }
    let sys_sec = t_sys.elapsed().as_secs_f64();
    assert_eq!(got, SYS_BYTES);
    let sys_mbs = (got as f64) / (1024.0 * 1024.0) / sys_sec;
    sys_handle.disable_and_stop();
    sys_shutdown.cancel();

    println!(
        "[5.5D Mixed-Stack SystemTcpNat & OS Relay]\n  L3 NAT + Checksum Rewrite : {mpps:.2} Mpps (equiv {gbps_1500:.1} Gbps @ 1500B MTU)\n  OS SystemTcpHandle Relay  : {sys_mbs:.1} MB/s ({:.1} Gbps, 128 MiB verified)",
        sys_mbs * 8.0 / 1000.0
    );
    println!("==========================================================================\n");
}

#[tokio::test]
async fn bench_v0140_hundred_x_hotpaths() {
    use fletch::common::process_win::find_process_for_socket;
    use fletch::config::DnsConfig;
    use fletch::proxy::group::{DynamicProviderLookup, MemberSource};
    use fletch::proxy::outbound::direct::DirectOutbound;
    use fletch::proxy::outbound::vmess::vmess_kdf;
    use fletch::proxy::OutboundHandler;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RecordType};
    use parking_lot::RwLock;
    use regex::Regex;
    use std::collections::HashMap;
    use std::str::FromStr;

    init_crypto_provider();
    fletch::log_store::LogHub::global().set_level(fletch::log_store::LogLevel::Silent);
    println!("\n================== FLETCH 0.14.0 100x HOT-PATH BENCHMARKS ==================");

    // 1. TUN DNS Hijack & Fake-IP Wire Fast-Path (0-alloc inline vs full Hickory async path)
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let dns_cfg = DnsConfig {
        enable: true,
        enhanced_mode: "fake-ip".to_string(),
        fake_ip_filter: vec![
            "+.lan",
            "+.local",
            "*.msftconnecttest.com",
            "*.msftncsi.com",
            "time.*.com",
            "time.*.gov",
            "time.*.edu.cn",
            "time.*.apple.com",
            "ntp.*.com",
            "+.pool.ntp.org",
            "localhost.ptlogin2.qq.com",
            "+.srv.nintendo.net",
            "+.stun.playstation.net",
            "xbox.*.microsoft.com",
            "+.xboxlive.com",
            "+.battlenet.com.cn",
            "+.wotgame.cn",
            "+.wggames.cn",
            "+.wowsgame.cn",
            "+.wtpcontent.com",
            "*.mcdn.bilivideo.cn",
            "+.media.dssott.com",
            "shark007.net",
            "Mijia Cloud",
            "+.market.xiaomi.com",
            "+.push.apple.com",
            "+.qq.com",
            "+.tencent.com",
            "+.weixin.qq.com",
            "+.alipay.com",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        ..DnsConfig::default()
    };
    let dns = DnsResolver::new(&dns_cfg, &HashMap::new(), geo.clone(), false);

    let mut qmsg = Message::new();
    qmsg.set_id(0x4242);
    qmsg.set_message_type(MessageType::Query);
    qmsg.set_op_code(OpCode::Query);
    qmsg.set_recursion_desired(true);
    qmsg.add_query(Query::query(
        Name::from_str("api.openai.com.").unwrap(),
        RecordType::A,
    ));
    let wire_req = qmsg.to_vec().unwrap();

    let mut out = [0u8; 512];
    let n_fast = dns
        .try_handle_dns_wire_fast(&wire_req, &mut out)
        .expect("fast path must hit");
    assert!(n_fast >= wire_req.len() + 16);

    for _ in 0..256 {
        let _ = black_box(dns.try_handle_dns_wire_fast(black_box(&wire_req), black_box(&mut out)));
    }
    const DNS_FAST_ITERS: usize = 30_000;
    let mut fast_ns = f64::INFINITY;
    for _ in 0..3 {
        let t_fast = Instant::now();
        for _ in 0..DNS_FAST_ITERS {
            let n = dns.try_handle_dns_wire_fast(black_box(&wire_req), black_box(&mut out));
            black_box(n);
        }
        fast_ns = fast_ns.min(t_fast.elapsed().as_nanos() as f64 / DNS_FAST_ITERS as f64);
    }

    const DNS_FULL_ITERS: usize = 5_000;
    let t_full = Instant::now();
    for _ in 0..DNS_FULL_ITERS {
        let resp = dns.handle_dns_packet(black_box(&wire_req)).await;
        let _ = black_box(resp);
    }
    let full_ns = t_full.elapsed().as_nanos() as f64 / DNS_FULL_ITERS as f64;
    println!(
        "[1. TUN DNS Fake-IP Wire Fast-Path (30 filters)]\n  Inline zero-alloc fast-path : {fast_ns:.1} ns/op ({:.2} M qps)\n  Async handle_dns_packet     : {full_ns:.1} ns/op\n  Speedup vs async path       : {:.1}x",
        1000.0 / fast_ns,
        full_ns / fast_ns.max(1.0)
    );
    assert!(
        fast_ns < 2_500.0,
        "TUN DNS wire fast-path regressed: got {fast_ns:.1} ns"
    );

    // 1b. TUN DNS Wire Fast-Path under concurrent records_snapshot() polling
    let snap_stop = Arc::new(AtomicBool::new(false));
    let snap_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dns_snap = dns.clone();
    let snap_stop_bg = snap_stop.clone();
    let snap_count_bg = snap_count.clone();
    let snap_thread = std::thread::spawn(move || {
        while !snap_stop_bg.load(Ordering::Relaxed) {
            let s = dns_snap.records_snapshot();
            black_box(s.records.len());
            snap_count_bg.fetch_add(1, Ordering::Relaxed);
        }
    });
    while snap_count.load(Ordering::Relaxed) == 0 {
        std::thread::yield_now();
    }
    let t_contended = Instant::now();
    for _ in 0..DNS_FAST_ITERS {
        let n = dns.try_handle_dns_wire_fast(black_box(&wire_req), black_box(&mut out));
        black_box(n);
    }
    let contended_ns = t_contended.elapsed().as_nanos() as f64 / DNS_FAST_ITERS as f64;
    snap_stop.store(true, Ordering::Relaxed);
    snap_thread.join().unwrap();
    let snaps_taken = snap_count.load(Ordering::Relaxed);
    println!(
        "[1b. TUN DNS Wire Fast-Path under Concurrent records_snapshot()]\n  Contended fast-path         : {contended_ns:.1} ns/op ({:.2} M qps)\n  Concurrent snapshots taken  : {snaps_taken}",
        1000.0 / contended_ns
    );
    assert!(snaps_taken > 0);
    assert!(
        contended_ns < 5_000.0,
        "TUN DNS wire fast-path under snapshot contention regressed: got {contended_ns:.1} ns"
    );

    // 2. RuleEngine 50,000-rule Full Indexing (IP-CIDR resolving, IP-CIDR6, DST-PORT, PROCESS-NAME)
    let mut rules = Vec::with_capacity(50_005);
    for i in 0..20_000u32 {
        let a = 11 + ((i >> 16) & 0x3f);
        let b = (i >> 8) & 0xff;
        let c = i & 0xff;
        rules.push(format!("IP-CIDR,{a}.{b}.{c}.0/24,PROXY"));
    }
    for i in 0..10_000u32 {
        rules.push(format!("IP-CIDR6,2001:db8:{:x}::/48,PROXY", i + 1));
    }
    for i in 0..5_000u32 {
        rules.push(format!("DST-PORT,{},DIRECT", 10_000 + i));
    }
    for i in 0..5_000u32 {
        rules.push(format!("PROCESS-NAME,app{i}.exe,DIRECT"));
    }
    for i in 0..10_000u32 {
        rules.push(format!("DOMAIN-SUFFIX,s{i}.example.net,PROXY"));
    }
    rules.push("IP-CIDR,203.0.113.0/24,HIT_V4".to_string());
    rules.push("IP-CIDR6,2606:4700:4700::/48,HIT_V6".to_string());
    rules.push("DST-PORT,59999,HIT_PORT".to_string());
    rules.push("PROCESS-NAME,target.exe,HIT_PROC".to_string());
    rules.push("MATCH,DIRECT".to_string());

    let engine = RuleEngine::compile(&rules, geo.clone());
    let mut meta_v4 = Metadata::from_target(
        Network::Tcp,
        "tun",
        None,
        TargetAddr::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)),
            443,
        )),
    );
    meta_v4.process_name = Some("chrome.exe".to_string());

    let (idx_target, _, _) = engine.match_rule_sync(&meta_v4, None);
    let (lin_target, _, _) = engine.match_rule_linear_reference(&meta_v4, None);
    assert_eq!(idx_target, "HIT_V4");
    assert_eq!(idx_target, lin_target);

    const RULE_IDX_ITERS: usize = 50_000;
    let t_ridx = Instant::now();
    for _ in 0..RULE_IDX_ITERS {
        black_box(engine.match_rule_sync(black_box(&meta_v4), None));
    }
    let ridx_ns = t_ridx.elapsed().as_nanos() as f64 / RULE_IDX_ITERS as f64;

    const RULE_LIN_ITERS: usize = 500;
    let t_rlin = Instant::now();
    for _ in 0..RULE_LIN_ITERS {
        black_box(engine.match_rule_linear_reference(black_box(&meta_v4), None));
    }
    let rlin_ns = t_rlin.elapsed().as_nanos() as f64 / RULE_LIN_ITERS as f64;
    let rule_speedup = rlin_ns / ridx_ns.max(1.0);
    println!(
        "[2. RuleEngine 50,005 Mixed Rules (Resolving IPv4/IPv6/Port/Process/Domain)]\n  Full-Index O(1)/O(prefix)   : {ridx_ns:.1} ns/op\n  Linear O(N) reference scan  : {rlin_ns:.1} ns/op\n  Speedup                     : {rule_speedup:.1}x"
    );
    assert!(
        rule_speedup >= 50.0,
        "expected >=50x indexed rule speedup on 50k rules, got {rule_speedup:.1}x"
    );

    // 3. MemberSource Generation-Cached Resolution (100 provider proxies + regex filter/exclude)
    struct MockProv {
        proxies: Vec<Arc<dyn OutboundHandler>>,
    }
    impl DynamicProviderLookup for MockProv {
        fn provider_proxies(&self, _: &str) -> Vec<Arc<dyn OutboundHandler>> {
            self.proxies.clone()
        }
        fn all_provider_proxies(&self) -> Vec<Arc<dyn OutboundHandler>> {
            self.proxies.clone()
        }
        fn generation(&self) -> u64 {
            1
        }
    }
    let proxies: Vec<Arc<dyn OutboundHandler>> = (0..100)
        .map(|i| {
            DirectOutbound::new(&format!("HK-Node-{i:03}"), dns.clone(), false)
                as Arc<dyn OutboundHandler>
        })
        .collect();
    let prov: Arc<dyn DynamicProviderLookup> = Arc::new(MockProv { proxies });
    let src = MemberSource::new(
        vec![],
        vec!["sub".to_string()],
        false,
        false,
        vec![],
        Some(Regex::new("HK-Node-0[0-7]").unwrap()),
        Some(Regex::new("007|013").unwrap()),
        Some("reject"),
        Arc::new(RwLock::new(HashMap::new())),
        Arc::new(RwLock::new(Some(prov))),
    );
    assert_eq!(src.resolve().len(), 78);

    const MEM_CACHED_ITERS: usize = 50_000;
    let t_mc = Instant::now();
    for _ in 0..MEM_CACHED_ITERS {
        black_box(src.resolve());
    }
    let mc_ns = t_mc.elapsed().as_nanos() as f64 / MEM_CACHED_ITERS as f64;

    const MEM_UNCACHED_ITERS: usize = 1_000;
    let t_mu = Instant::now();
    for _ in 0..MEM_UNCACHED_ITERS {
        src.invalidate();
        black_box(src.resolve());
    }
    let mu_ns = t_mu.elapsed().as_nanos() as f64 / MEM_UNCACHED_ITERS as f64;
    println!(
        "[3. MemberSource / SmartGroup Candidate Resolution (100 proxies + 2 regexes)]\n  Generation-cached resolve   : {mc_ns:.1} ns/op\n  Uncached regex rebuild      : {mu_ns:.1} ns/op\n  Speedup                     : {:.1}x",
        mu_ns / mc_ns.max(1.0)
    );

    // 3b. Smart v2 derive_smart_bucket (Ecosystem / eTLD+1 / .fgd ASN)
    {
        use fletch::geodata::fgd::{compile_fgd_v2_with_asn_bytes, FgdAsnInput};
        use fletch::proxy::group::smart_engine::derive_smart_bucket;

        let asn_tmp = tempfile::tempdir().unwrap();
        let asn_in = FgdAsnInput {
            v4: vec![(
                u32::from(Ipv4Addr::new(142, 250, 0, 0)),
                u32::from(Ipv4Addr::new(142, 250, 255, 255)),
                15169,
            )],
            v6: vec![],
        };
        let (fgd_bytes, _, _, asn_cnt) = compile_fgd_v2_with_asn_bytes(&[], &[], Some(&asn_in));
        assert!(asn_cnt >= 1);
        std::fs::write(asn_tmp.path().join("fletch.fgd"), &fgd_bytes).unwrap();
        let geo_asn = GeoDatabase::open(asn_tmp.path());

        let meta_eco = Metadata::from_target(
            Network::Tcp,
            "bench",
            None,
            TargetAddr::Domain("rr3---sn-i3b7kn7d.googlevideo.com".to_string(), 443),
        );
        let meta_etld = Metadata::from_target(
            Network::Tcp,
            "bench",
            None,
            TargetAddr::Domain("cdn1.sub.example.co.jp".to_string(), 443),
        );
        let meta_asn = Metadata::from_target(
            Network::Tcp,
            "bench",
            None,
            TargetAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(142, 250, 10, 1)),
                443,
            )),
        );
        assert_eq!(derive_smart_bucket(&meta_eco, Some(&geo_asn)), "@google");
        assert_eq!(
            derive_smart_bucket(&meta_etld, Some(&geo_asn)),
            "example.co.jp"
        );
        assert_eq!(derive_smart_bucket(&meta_asn, Some(&geo_asn)), "asn:15169");

        const BUCKET_ITERS: usize = 100_000;
        let t_eco = Instant::now();
        for _ in 0..BUCKET_ITERS {
            black_box(derive_smart_bucket(
                black_box(&meta_eco),
                Some(black_box(&geo_asn)),
            ));
        }
        let eco_ns = t_eco.elapsed().as_nanos() as f64 / BUCKET_ITERS as f64;

        let t_etld = Instant::now();
        for _ in 0..BUCKET_ITERS {
            black_box(derive_smart_bucket(
                black_box(&meta_etld),
                Some(black_box(&geo_asn)),
            ));
        }
        let etld_ns = t_etld.elapsed().as_nanos() as f64 / BUCKET_ITERS as f64;

        let t_asn = Instant::now();
        for _ in 0..BUCKET_ITERS {
            black_box(derive_smart_bucket(
                black_box(&meta_asn),
                Some(black_box(&geo_asn)),
            ));
        }
        let asn_ns = t_asn.elapsed().as_nanos() as f64 / BUCKET_ITERS as f64;

        println!(
            "[3b. Smart v2 derive_smart_bucket (Ecosystem / eTLD+1 / .fgd ASN)]\n  Ecosystem (@google)         : {eco_ns:.1} ns/op ({:.2} M ops/s)\n  eTLD+1 (example.co.jp)      : {etld_ns:.1} ns/op ({:.2} M ops/s)\n  .fgd ASN (asn:15169)        : {asn_ns:.1} ns/op ({:.2} M ops/s)",
            1000.0 / eco_ns.max(0.01),
            1000.0 / etld_ns.max(0.01),
            1000.0 / asn_ns.max(0.01)
        );
        drop(geo_asn);
    }

    // 4. Windows find_process_for_socket Micro-TTL Snapshot Cache (burst lookup)
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ln_addr = ln.local_addr().unwrap();
    let cli = tokio::net::TcpStream::connect(ln_addr).await.unwrap();
    let _srv = ln.accept().await.unwrap();
    let cli_local = cli.local_addr().unwrap();
    let t_proc_cold = Instant::now();
    let pinfo = find_process_for_socket(Network::Tcp, cli_local);
    let cold_ns = t_proc_cold.elapsed().as_nanos() as f64;
    #[cfg(windows)]
    assert!(
        pinfo.is_some(),
        "process lookup should find current test binary"
    );
    #[cfg(not(windows))]
    assert!(pinfo.is_none());

    const PROC_ITERS: usize = 10_000;
    let t_proc_hot = Instant::now();
    for _ in 0..PROC_ITERS {
        black_box(find_process_for_socket(Network::Tcp, black_box(cli_local)));
    }
    let hot_ns = t_proc_hot.elapsed().as_nanos() as f64 / PROC_ITERS as f64;
    println!(
        "[4. Windows Socket-to-PID Lookup (50ms Snapshot + 2s PID_CACHE)]\n  Cold kernel table dump      : {cold_ns:.0} ns/op\n  Warm snapshot burst lookup  : {hot_ns:.1} ns/op\n  Burst speedup               : {:.1}x",
        cold_ns / hot_ns.max(1.0)
    );

    // 4b. Multi-Task Tokio Worker Timer Jitter & Single-Flight Burst Throughput
    //     Compares blocking lookup_sync on Tokio workers vs async single-flight lookup_async
    //     on spawn_blocking during repeated 2ms cache-miss bursts.
    {
        use fletch::common::process_win::{ProcessInfo, ProcessSnapshotCache, SnapTables};
        use std::sync::atomic::AtomicUsize;

        const SIM_SCAN_MS: u64 = 4;
        const BURST_ROUNDS: usize = 8;
        const CONCURRENCY: usize = 16;

        fn make_sim_cache(builds: Arc<AtomicUsize>) -> Arc<ProcessSnapshotCache> {
            let epoch = Instant::now();
            ProcessSnapshotCache::new(
                move || epoch.elapsed().as_millis() as u64 + 1,
                move |_buf, _now| {
                    builds.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(SIM_SCAN_MS));
                    let mut t = SnapTables::default();
                    for i in 0..CONCURRENCY as u16 {
                        t.insert_tcp4(
                            Ipv4Addr::new(127, 0, 0, 1),
                            60_000 + i,
                            Arc::new(ProcessInfo {
                                pid: 2000 + i as u32,
                                name: format!("burst{i}.exe"),
                                path: format!(r"C:\Apps\burst{i}.exe"),
                            }),
                        );
                    }
                    t
                },
            )
        }

        async fn run_jitter_bench(use_async: bool) -> (f64, f64, f64, usize, f64) {
            let builds = Arc::new(AtomicUsize::new(0));
            let cache = make_sim_cache(builds.clone());
            let stop = Arc::new(AtomicBool::new(false));
            let stop_c = stop.clone();

            // Concurrent 1ms timer task measuring Tokio worker wake-up jitter.
            let timer_task = tokio::spawn(async move {
                let mut jitter_us = Vec::with_capacity(256);
                let mut next = Instant::now() + Duration::from_millis(1);
                while !stop_c.load(Ordering::Relaxed) {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(next)).await;
                    let now = Instant::now();
                    let late = now.saturating_duration_since(next).as_micros() as u64;
                    jitter_us.push(late);
                    next = now + Duration::from_millis(1);
                }
                jitter_us
            });

            let t0 = Instant::now();
            let mut total_lookups = 0usize;
            for round in 0..BURST_ROUNDS {
                let mut handles = Vec::with_capacity(CONCURRENCY);
                for i in 0..CONCURRENCY as u16 {
                    let c = cache.clone();
                    // Alternate between uncached ephemeral ports (miss -> refresh after 2ms)
                    // and known ports so every round exercises fresh misses.
                    let port = 61_000 + (round as u16) * 32 + i;
                    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), port);
                    handles.push(tokio::spawn(async move {
                        if use_async {
                            black_box(c.lookup_async(Network::Tcp, addr).await);
                        } else {
                            black_box(c.lookup_sync(Network::Tcp, addr));
                        }
                    }));
                }
                for h in handles {
                    h.await.unwrap();
                }
                total_lookups += CONCURRENCY;
                tokio::time::sleep(Duration::from_millis(3)).await;
            }
            let burst_secs = t0.elapsed().as_secs_f64().max(1e-6);
            stop.store(true, Ordering::Relaxed);
            let mut jitter_us = timer_task.await.unwrap();
            jitter_us.sort_unstable();
            let p50_ms = percentile_us(&jitter_us, 0.50);
            let p99_ms = percentile_us(&jitter_us, 0.99);
            let ops_per_sec = total_lookups as f64 / burst_secs;

            // Warm cache hit speed on populated entry.
            let warm_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 60_000);
            let _ = cache.lookup_async(Network::Tcp, warm_addr).await;
            let tw = Instant::now();
            for _ in 0..10_000 {
                black_box(cache.try_lookup(Network::Tcp, black_box(warm_addr)));
            }
            let warm_ns = tw.elapsed().as_nanos() as f64 / 10_000.0;

            (
                p50_ms,
                p99_ms,
                ops_per_sec,
                builds.load(Ordering::SeqCst),
                warm_ns,
            )
        }

        let (
            (sync_p50, sync_p99, sync_ops, sync_builds, _),
            (async_p50, async_p99, async_ops, async_builds, warm_ns),
        ) = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            let sync_res = rt.block_on(run_jitter_bench(false));
            let async_res = rt.block_on(run_jitter_bench(true));
            (sync_res, async_res)
        })
        .join()
        .unwrap();

        println!(
            "[4b. Process Lookup Miss-Burst Jitter ({BURST_ROUNDS}x{CONCURRENCY} misses, {SIM_SCAN_MS}ms scan, 2 workers)]\n  Sync on worker (before)     : timer p50={sync_p50:.2}ms p99={sync_p99:.2}ms | {sync_ops:.0} lookups/s | {sync_builds} scans\n  Async single-flight (after) : timer p50={async_p50:.2}ms p99={async_p99:.2}ms | {async_ops:.0} lookups/s | {async_builds} scans | warm={warm_ns:.1} ns/op"
        );
        assert!(
            async_builds <= BURST_ROUNDS + 1,
            "single-flight should trigger at most ~1 scan per round, got {async_builds}"
        );
        assert!(
            warm_ns < 500.0,
            "warm try_lookup regressed: got {warm_ns:.1} ns/op"
        );
    }

    // 5. VMess KDF Precomputed Sha256 Midstate (0 heap allocs)
    let key = [0x42u8; 16];
    const KDF_ITERS: usize = 50_000;
    let t_kdf = Instant::now();
    for _ in 0..KDF_ITERS {
        black_box(vmess_kdf(black_box(&key), &[b"AES Auth ID Encryption"]));
    }
    let kdf_ns = t_kdf.elapsed().as_nanos() as f64 / KDF_ITERS as f64;
    println!(
        "[5. VMess AEAD KDF (Precomputed Midstate, 0 Heap Allocs)]\n  vmess_kdf                   : {kdf_ns:.1} ns/op ({:.2} M ops/s)",
        1000.0 / kdf_ns
    );

    // 6. Atomic Fake-IP Range Check & Non-Fake Lookup Fast-Path (0 ArcSwap, 0 Mutex)
    let fake_v4 = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 55));
    let real_v4 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    assert!(dns.fakeip.is_fake_ip(fake_v4));
    assert!(!dns.fakeip.is_fake_ip(real_v4));
    assert!(dns.fakeip.lookup(real_v4).is_none());
    const FIP_ITERS: usize = 500_000;
    let t_fip = Instant::now();
    for _ in 0..FIP_ITERS {
        black_box(dns.fakeip.is_fake_ip(black_box(real_v4)));
        black_box(dns.fakeip.is_fake_ip(black_box(fake_v4)));
    }
    let fip_ns = t_fip.elapsed().as_nanos() as f64 / (FIP_ITERS * 2) as f64;
    let t_lk = Instant::now();
    for _ in 0..FIP_ITERS {
        black_box(dns.fakeip.lookup(black_box(real_v4)));
    }
    let lk_ns = t_lk.elapsed().as_nanos() as f64 / FIP_ITERS as f64;
    println!(
        "[6. Atomic Fake-IP Range & Non-Fake Lookup (0 ArcSwap / 0 Mutex)]\n  is_fake_ip                  : {fip_ns:.2} ns/op ({:.1} M ops/s)\n  lookup(non-fake IP)         : {lk_ns:.2} ns/op ({:.1} M ops/s)",
        1000.0 / fip_ns.max(0.01),
        1000.0 / lk_ns.max(0.01)
    );
    println!("============================================================================\n");
}

#[cfg(target_os = "linux")]
fn process_cpu_us() -> u64 {
    unsafe {
        let mut ru: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut ru) == 0 {
            let u = (ru.ru_utime.tv_sec as u64) * 1_000_000 + (ru.ru_utime.tv_usec as u64);
            let s = (ru.ru_stime.tv_sec as u64) * 1_000_000 + (ru.ru_stime.tv_usec as u64);
            return u + s;
        }
    }
    0
}

#[cfg(not(target_os = "linux"))]
fn process_cpu_us() -> u64 {
    0
}

struct HighConcOutbound {
    bulk_bytes: usize,
    idle_sd: CancellationToken,
}

#[async_trait::async_trait]
impl fletch::proxy::OutboundHandler for HighConcOutbound {
    fn name(&self) -> &str {
        "high-conc"
    }
    fn proto_type(&self) -> &str {
        "Direct"
    }
    fn support_udp(&self) -> bool {
        false
    }
    async fn dial_tcp(&self, meta: &Metadata) -> anyhow::Result<fletch::proxy::DialedTcp> {
        let port = meta.dst_port;
        match port {
            // Idle keep-alive connection: stays open until idle_sd is cancelled
            8080 => {
                let (client_side, server_side) = tokio::io::duplex(4 * 1024);
                let sd = self.idle_sd.clone();
                tokio::spawn(async move {
                    let _keep = server_side;
                    sd.cancelled().await;
                });
                Ok(fletch::proxy::DialedTcp::simple(
                    Box::new(client_side),
                    "high-conc-idle",
                ))
            }
            // Bulk download stream
            443 => {
                let (client_side, mut server_side) = tokio::io::duplex(256 * 1024);
                let mut rem = self.bulk_bytes;
                tokio::spawn(async move {
                    let chunk = [0x5Au8; 64 * 1024];
                    while rem > 0 {
                        let w = rem.min(chunk.len());
                        if server_side.write_all(&chunk[..w]).await.is_err() {
                            break;
                        }
                        rem -= w;
                    }
                    let _ = server_side.flush().await;
                    let _ = server_side.shutdown().await;
                });
                Ok(fletch::proxy::DialedTcp::simple(
                    Box::new(client_side),
                    "high-conc-bulk",
                ))
            }
            // Echo stream for RTT / p99 latency probes
            444 => {
                let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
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
                });
                Ok(fletch::proxy::DialedTcp::simple(
                    Box::new(client_side),
                    "high-conc-echo",
                ))
            }
            // Short-lived SYN burst stream: replies 32 bytes and closes
            _ => {
                let (client_side, mut server_side) = tokio::io::duplex(4 * 1024);
                tokio::spawn(async move {
                    let _ = server_side.write_all(&[0x33u8; 32]).await;
                    let _ = server_side.shutdown().await;
                });
                Ok(fletch::proxy::DialedTcp::simple(
                    Box::new(client_side),
                    "high-conc-short",
                ))
            }
        }
    }
    async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<fletch::proxy::DialedUdp> {
        anyhow::bail!("no udp")
    }
}

#[tokio::test]
async fn tun_high_concurrency_and_syn_burst_benchmark() {
    use smoltcp::socket::tcp::State as TcpState;

    fletch::log_store::LogHub::global().set_level(fletch::log_store::LogLevel::Silent);
    println!("\n========== SmolShard High-Concurrency (512 Idle + 4 Active) & SYN Burst Benchmark ==========");

    const IDLE_CONNS: usize = 512;
    const ACTIVE_STREAMS: usize = 4;
    const BYTES_PER_STREAM: usize = 2 * 1024 * 1024;
    const ECHO_ROUNDS: usize = 200;
    const SYN_BURST_TOTAL: usize = 256;
    const SYN_BURST_CONC: usize = 16;
    const MTU: u16 = 1500;

    let tmp = tempfile::tempdir().unwrap();
    let yaml = format!(
        r#"
mixed-port: 0
mode: rule
log-level: silent
dns:
  enable: false
tun:
  enable: true
  stack: gvisor
  mtu: {MTU}
  inet4-address:
    - 198.18.0.1/30
rules:
  - MATCH,high-conc
"#
    );
    let cfg = parse_and_validate_yaml(&yaml).unwrap();
    let tun_cfg = cfg.tun.clone();
    let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
    let shutdown = CancellationToken::new();
    let idle_sd = shutdown.child_token();
    tunnel.proxies.write().insert(
        "high-conc".to_string(),
        Arc::new(HighConcOutbound {
            bulk_bytes: BYTES_PER_STREAM,
            idle_sd: idle_sd.clone(),
        }),
    );

    let rx_pool = Arc::new(PacketPool::new(1024));
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(4096);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(4096);
    let tx_sink = TunTxSink::Channel(out_tx);
    tokio::spawn(run_tcp_shard(
        tun_cfg,
        tunnel,
        in_rx,
        tx_sink,
        rx_pool,
        shutdown.clone(),
    ));

    let mut client_dev = MockTunDevice::new(MTU as usize);
    let mut c_cfg = SmolConfig::new(HardwareAddress::Ip);
    c_cfg.random_seed = 0x5120_0001;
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

    // 1. Open 512 idle connections on the single shard
    let mut idle_handles = Vec::with_capacity(IDLE_CONNS);
    for i in 0..IDLE_CONNS {
        let mut s = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 4 * 1024]),
            TcpSocketBuffer::new(vec![0u8; 4 * 1024]),
        );
        s.set_nagle_enabled(false);
        s.set_ack_delay(None);
        s.connect(
            client_iface.context(),
            (IpAddress::v4(10, 254, 254, 9), 8080),
            20000 + (i as u16),
        )
        .unwrap();
        idle_handles.push(client_sockets.add(s));
    }

    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        let _ = client_iface.poll(now_smol(), &mut client_dev, &mut client_sockets);
        while let Some(p) = client_dev.tx.pop_front() {
            let _ = in_tx.send(p).await;
        }
        let est = idle_handles
            .iter()
            .filter(|&&h| client_sockets.get::<TcpSocket>(h).state() == TcpState::Established)
            .count();
        if est == IDLE_CONNS {
            break;
        }
        if let Ok(Some(p)) = tokio::time::timeout(Duration::from_millis(2), out_rx.recv()).await {
            client_dev.rx.push_back(p);
            while let Ok(more) = out_rx.try_recv() {
                client_dev.rx.push_back(more);
            }
        }
    }
    let est_idle = idle_handles
        .iter()
        .filter(|&&h| client_sockets.get::<TcpSocket>(h).state() == TcpState::Established)
        .count();
    assert_eq!(
        est_idle, IDLE_CONNS,
        "all {IDLE_CONNS} idle sockets must be Established"
    );

    // 2. Active 4-stream bulk transfer while 512 idle sockets remain open
    let mut active_handles = Vec::with_capacity(ACTIVE_STREAMS);
    let mut recvd = [0usize; ACTIVE_STREAMS];
    for i in 0..ACTIVE_STREAMS {
        let mut s = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 256 * 1024]),
            TcpSocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        s.set_nagle_enabled(false);
        s.set_ack_delay(None);
        s.connect(
            client_iface.context(),
            (IpAddress::v4(10, 254, 254, 9), 443),
            44000 + (i as u16),
        )
        .unwrap();
        active_handles.push(client_sockets.add(s));
    }

    let cpu_before = process_cpu_us();
    let t_bulk = Instant::now();
    let mut bulk_pkts = 0usize;
    let deadline = t_bulk + Duration::from_secs(20);
    while Instant::now() < deadline && recvd.iter().any(|&r| r < BYTES_PER_STREAM) {
        let _ = client_iface.poll(now_smol(), &mut client_dev, &mut client_sockets);
        for (i, &h) in active_handles.iter().enumerate() {
            let s = client_sockets.get_mut::<TcpSocket>(h);
            while s.can_recv() {
                let n = s.recv(|d| (d.len(), d.len())).unwrap_or(0);
                if n == 0 {
                    break;
                }
                recvd[i] += n;
            }
        }
        let _ = client_iface.poll(now_smol(), &mut client_dev, &mut client_sockets);
        while let Some(p) = client_dev.tx.pop_front() {
            bulk_pkts += 1;
            let _ = in_tx.send(p).await;
        }
        if recvd.iter().all(|&r| r >= BYTES_PER_STREAM) {
            break;
        }
        if let Ok(Some(p)) = tokio::time::timeout(Duration::from_millis(2), out_rx.recv()).await {
            bulk_pkts += 1;
            client_dev.rx.push_back(p);
            while let Ok(more) = out_rx.try_recv() {
                bulk_pkts += 1;
                client_dev.rx.push_back(more);
            }
        }
    }
    let bulk_wall = t_bulk.elapsed();
    let bulk_cpu_us = process_cpu_us().saturating_sub(cpu_before);
    for (i, &r) in recvd.iter().enumerate() {
        assert_eq!(r, BYTES_PER_STREAM, "active stream {i} incomplete");
    }
    for h in active_handles {
        client_sockets.remove(h);
    }
    let total_bytes = ACTIVE_STREAMS * BYTES_PER_STREAM;
    let bulk_mbs = (total_bytes as f64) / (1024.0 * 1024.0) / bulk_wall.as_secs_f64();
    let cpu_us_per_pkt = (bulk_cpu_us as f64) / (bulk_pkts.max(1) as f64);
    println!(
        "[High-Conc 512 Idle + 4 Active Bulk] {:.1} MB/s ({:.0} Mbps) | wall={:?} | cpu={:.1}ms | pkts={} | cpu/pkt={:.2}us",
        bulk_mbs,
        bulk_mbs * 8.0,
        bulk_wall,
        bulk_cpu_us as f64 / 1000.0,
        bulk_pkts,
        cpu_us_per_pkt
    );

    // 3. Per-request RTT p99 latency on an active echo connection while 512 idle sockets stay open
    let mut echo_sock = TcpSocket::new(
        TcpSocketBuffer::new(vec![0u8; 64 * 1024]),
        TcpSocketBuffer::new(vec![0u8; 64 * 1024]),
    );
    echo_sock.set_nagle_enabled(false);
    echo_sock.set_ack_delay(None);
    echo_sock
        .connect(
            client_iface.context(),
            (IpAddress::v4(10, 254, 254, 9), 444),
            45000,
        )
        .unwrap();
    let echo_h = client_sockets.add(echo_sock);
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let _ = client_iface.poll(now_smol(), &mut client_dev, &mut client_sockets);
        while let Some(p) = client_dev.tx.pop_front() {
            let _ = in_tx.send(p).await;
        }
        if client_sockets.get::<TcpSocket>(echo_h).state() == TcpState::Established {
            break;
        }
        if let Ok(Some(p)) = tokio::time::timeout(Duration::from_millis(2), out_rx.recv()).await {
            client_dev.rx.push_back(p);
            while let Ok(more) = out_rx.try_recv() {
                client_dev.rx.push_back(more);
            }
        }
    }
    assert_eq!(
        client_sockets.get::<TcpSocket>(echo_h).state(),
        TcpState::Established
    );

    let mut echo_lats_us = Vec::with_capacity(ECHO_ROUNDS);
    let echo_payload = [0xABu8; 64];
    let cpu_echo_before = process_cpu_us();
    for _ in 0..ECHO_ROUNDS {
        let t0 = Instant::now();
        client_sockets
            .get_mut::<TcpSocket>(echo_h)
            .send_slice(&echo_payload)
            .unwrap();
        let mut got = 0usize;
        let round_dl = Instant::now() + Duration::from_secs(2);
        while got < echo_payload.len() && Instant::now() < round_dl {
            let _ = client_iface.poll(now_smol(), &mut client_dev, &mut client_sockets);
            while let Some(p) = client_dev.tx.pop_front() {
                let _ = in_tx.send(p).await;
            }
            let s = client_sockets.get_mut::<TcpSocket>(echo_h);
            while s.can_recv() {
                got += s.recv(|d| (d.len(), d.len())).unwrap_or(0);
            }
            if got >= echo_payload.len() {
                break;
            }
            if let Ok(Some(p)) = tokio::time::timeout(Duration::from_millis(2), out_rx.recv()).await
            {
                client_dev.rx.push_back(p);
                while let Ok(more) = out_rx.try_recv() {
                    client_dev.rx.push_back(more);
                }
            }
        }
        assert_eq!(got, echo_payload.len(), "echo probe incomplete");
        echo_lats_us.push(t0.elapsed().as_micros() as u64);
    }
    let echo_cpu_us = process_cpu_us().saturating_sub(cpu_echo_before);
    client_sockets.remove(echo_h);
    echo_lats_us.sort_unstable();
    let echo_p50 = percentile_us(&echo_lats_us, 0.50);
    let echo_p95 = percentile_us(&echo_lats_us, 0.95);
    let echo_p99 = percentile_us(&echo_lats_us, 0.99);
    println!(
        "[High-Conc 512 Idle + Echo RTT] rounds={ECHO_ROUNDS} | P50={echo_p50:.3}ms P95={echo_p95:.3}ms P99={echo_p99:.3}ms | cpu={:.1}ms",
        echo_cpu_us as f64 / 1000.0
    );

    // 4. Rapid SYN burst test (256 short-lived connections in waves of 16, with 512 idle sockets open)
    let mut syn_lats_us = Vec::with_capacity(SYN_BURST_TOTAL);
    let cpu_syn_before = process_cpu_us();
    let t_syn = Instant::now();
    let mut next_port = 50000u16;
    let waves = SYN_BURST_TOTAL / SYN_BURST_CONC;
    for _ in 0..waves {
        let mut wave_handles = Vec::with_capacity(SYN_BURST_CONC);
        let mut wave_starts = Vec::with_capacity(SYN_BURST_CONC);
        let mut wave_done = [false; SYN_BURST_CONC];
        let mut wave_bytes = [0usize; SYN_BURST_CONC];
        for _ in 0..SYN_BURST_CONC {
            let mut s = TcpSocket::new(
                TcpSocketBuffer::new(vec![0u8; 4 * 1024]),
                TcpSocketBuffer::new(vec![0u8; 4 * 1024]),
            );
            s.set_nagle_enabled(false);
            s.set_ack_delay(None);
            s.connect(
                client_iface.context(),
                (IpAddress::v4(10, 254, 254, 9), 445),
                next_port,
            )
            .unwrap();
            next_port = next_port.wrapping_add(1);
            wave_handles.push(client_sockets.add(s));
            wave_starts.push(Instant::now());
        }
        let wave_dl = Instant::now() + Duration::from_secs(10);
        while Instant::now() < wave_dl && wave_done.iter().any(|&d| !d) {
            let _ = client_iface.poll(now_smol(), &mut client_dev, &mut client_sockets);
            for (i, &h) in wave_handles.iter().enumerate() {
                if wave_done[i] {
                    continue;
                }
                let s = client_sockets.get_mut::<TcpSocket>(h);
                while s.can_recv() {
                    wave_bytes[i] += s.recv(|d| (d.len(), d.len())).unwrap_or(0);
                }
                if wave_bytes[i] >= 32 {
                    wave_done[i] = true;
                    syn_lats_us.push(wave_starts[i].elapsed().as_micros() as u64);
                    s.close();
                }
            }
            let _ = client_iface.poll(now_smol(), &mut client_dev, &mut client_sockets);
            while let Some(p) = client_dev.tx.pop_front() {
                let _ = in_tx.send(p).await;
            }
            if wave_done.iter().all(|&d| d) {
                break;
            }
            if let Ok(Some(p)) = tokio::time::timeout(Duration::from_millis(2), out_rx.recv()).await
            {
                client_dev.rx.push_back(p);
                while let Ok(more) = out_rx.try_recv() {
                    client_dev.rx.push_back(more);
                }
            }
        }
        assert!(
            wave_done.iter().all(|&d| d),
            "rapid SYN burst wave incomplete"
        );
        for h in wave_handles {
            client_sockets.remove(h);
        }
    }
    let syn_wall = t_syn.elapsed();
    let syn_cpu_us = process_cpu_us().saturating_sub(cpu_syn_before);
    syn_lats_us.sort_unstable();
    let syn_p50 = percentile_us(&syn_lats_us, 0.50);
    let syn_p95 = percentile_us(&syn_lats_us, 0.95);
    let syn_p99 = percentile_us(&syn_lats_us, 0.99);
    let syn_cps = (SYN_BURST_TOTAL as f64) / syn_wall.as_secs_f64();
    println!(
        "[High-Conc 512 Idle + Rapid SYN Burst] conns={SYN_BURST_TOTAL} | {:.0} conn/s | wall={:?} | cpu={:.1}ms | P50={syn_p50:.3}ms P95={syn_p95:.3}ms P99={syn_p99:.3}ms",
        syn_cps,
        syn_wall,
        syn_cpu_us as f64 / 1000.0
    );
    println!("============================================================================================\n");

    shutdown.cancel();
}

// ==================== 7. M2 Reproducible 4-Protocol + Impairment Benchmark Suite ====================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smart_engine_saturated_lru_and_prior_sync_benchmark() {
    use fletch::proxy::group::smart_engine::{Outcome, SmartEngine, SmartNetwork, SmartOptions};

    const MEMBERS: usize = 64;
    const TASKS: usize = 16;
    const OPS_PER_TASK: usize = 1_000;
    const PRIOR_ROUNDS: usize = 200;

    let tags: Vec<String> = (0..MEMBERS).map(|i| format!("node-{i:02}")).collect();
    let engine = Arc::new(SmartEngine::new(&tags, SmartOptions::for_mode("balanced")));

    // Saturate caches: 4,096 hosts, 1,024 targets, 4,096 last_selected across 64 members
    for i in 0..4_096usize {
        let host = format!("seed-{i:04}.example.com");
        let tag = &tags[i % MEMBERS];
        engine.remember_host_for(&host, SmartNetwork::Tcp, tag);
        engine.note_selection_decision(
            "SmartBench",
            &host,
            &host,
            SmartNetwork::Tcp,
            tag,
            None,
            Some(25.0),
        );
    }
    for i in 0..1_024usize {
        let tgt = format!("bucket-{i:04}.example.com");
        for (m, tag) in tags.iter().enumerate() {
            engine.record_for(
                &tgt,
                SmartNetwork::Tcp,
                tag,
                Outcome::Success,
                20.0 + (m as f64),
            );
        }
    }

    // 1. Saturated-cache concurrent write + selection under 16 tasks
    let wall_start = Instant::now();
    let mut joins = Vec::with_capacity(TASKS);
    for tid in 0..TASKS {
        let eng = engine.clone();
        let tags_c = tags.clone();
        joins.push(tokio::spawn(async move {
            let mut lats_us = Vec::with_capacity(OPS_PER_TASK);
            for op in 0..OPS_PER_TASK {
                let id = tid * OPS_PER_TASK + op;
                let bucket = format!("churn-{id:06}.example.com");
                let tag = &tags_c[id % MEMBERS];
                let t0 = Instant::now();
                let cands = eng.select_for(&bucket, SmartNetwork::Tcp);
                black_box(&cands);
                eng.record_for(&bucket, SmartNetwork::Tcp, tag, Outcome::Success, 18.5);
                eng.remember_host_for(&bucket, SmartNetwork::Tcp, tag);
                eng.note_selection_decision(
                    "SmartBench",
                    &bucket,
                    &bucket,
                    SmartNetwork::Tcp,
                    tag,
                    None,
                    Some(18.5),
                );
                lats_us.push(t0.elapsed().as_nanos() as u64);
            }
            lats_us
        }));
    }
    let mut all_ns = Vec::with_capacity(TASKS * OPS_PER_TASK);
    for j in joins {
        all_ns.extend(j.await.unwrap());
    }
    let wall_secs = wall_start.elapsed().as_secs_f64();
    all_ns.sort_unstable();
    let pct_us = |p: f64| -> f64 {
        let idx = ((all_ns.len() as f64) * p).min((all_ns.len() - 1) as f64) as usize;
        all_ns[idx] as f64 / 1_000.0
    };
    let ops_per_sec = (TASKS * OPS_PER_TASK) as f64 / wall_secs;

    // 2. Periodic 500ms prior sync bursts across 64 members & 1,024 target buckets
    let mut sync_ns = Vec::with_capacity(PRIOR_ROUNDS);
    let mut updates: Vec<(&str, u16, u64)> = Vec::with_capacity(MEMBERS);
    for round in 0..PRIOR_ROUNDS {
        let seq = (round + 1) as u64;
        updates.clear();
        for (idx, tag) in tags.iter().enumerate() {
            let ms = if (round + idx) % 16 == 0 {
                0
            } else {
                20 + ((idx * 3) as u16)
            };
            updates.push((tag.as_str(), ms, seq));
        }
        let t0 = Instant::now();
        engine.sync_url_test_priors(&updates);
        sync_ns.push(t0.elapsed().as_nanos() as u64);
    }
    sync_ns.sort_unstable();
    let sync_pct_us = |p: f64| -> f64 {
        let idx = ((sync_ns.len() as f64) * p).min((sync_ns.len() - 1) as f64) as usize;
        sync_ns[idx] as f64 / 1_000.0
    };

    println!("\n========== SMART ENGINE SATURATED LRU & PRIOR SYNC BENCHMARK ==========");
    println!(
        "[Saturated Write+Select (16 tasks x {OPS_PER_TASK} ops, 64 members, 4096 hosts, 1024 targets)]\n  Throughput : {ops_per_sec:.0} ops/s ({wall_secs:.3}s)\n  Latency    : P50={:.1}us P95={:.1}us P99={:.1}us",
        pct_us(0.50),
        pct_us(0.95),
        pct_us(0.99),
    );
    println!(
        "[500ms Prior Sync Burst ({PRIOR_ROUNDS} rounds x {MEMBERS} members, 1024 targets)]\n  Latency    : P50={:.1}us P95={:.1}us P99={:.1}us",
        sync_pct_us(0.50),
        sync_pct_us(0.95),
        sync_pct_us(0.99),
    );
    println!("=======================================================================\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smart_engine_concurrent_prepare_dial_plan_256_members_benchmark() {
    use fletch::proxy::group::smart_engine::{Outcome, SmartEngine, SmartNetwork, SmartOptions};

    const MEMBERS: usize = 256;
    const READER_TASKS: usize = 8;
    const READS_PER_TASK: usize = 2_000;

    let tags: Vec<String> = (0..MEMBERS).map(|i| format!("node-{i:03}")).collect();
    let engine = Arc::new(SmartEngine::new(&tags, SmartOptions::for_mode("balanced")));

    // Seed 256 members with varied latencies, sticky hosts, and target buckets
    for (m, tag) in tags.iter().enumerate() {
        engine.set_url_test_prior_seq(tag, 15 + (m as u16) * 2, 1);
    }
    for i in 0..256usize {
        let bucket = format!("hot-{i:03}.example.com");
        let primary = &tags[i % MEMBERS];
        let secondary = &tags[(i + 7) % MEMBERS];
        engine.record_for(
            &bucket,
            SmartNetwork::Tcp,
            primary,
            Outcome::Success,
            18.0 + (i % 15) as f64,
        );
        engine.record_for(
            &bucket,
            SmartNetwork::Tcp,
            secondary,
            Outcome::Success,
            35.0 + (i % 25) as f64,
        );
        engine.remember_host_for(&bucket, SmartNetwork::Tcp, primary);
    }

    // 1. Pure concurrent prepare_dial_plan across 8 tasks on 4 worker threads (256 members)
    let wall_start = Instant::now();
    let mut joins = Vec::with_capacity(READER_TASKS);
    for tid in 0..READER_TASKS {
        let eng = engine.clone();
        joins.push(tokio::spawn(async move {
            let mut lats_ns = Vec::with_capacity(READS_PER_TASK);
            for op in 0..READS_PER_TASK {
                let bucket = format!("hot-{:03}.example.com", (tid * 31 + op) % 256);
                let t0 = Instant::now();
                let plan = eng.prepare_dial_plan(&bucket, SmartNetwork::Tcp);
                black_box(&plan.order);
                lats_ns.push(t0.elapsed().as_nanos() as u64);
            }
            lats_ns
        }));
    }
    let mut all_ns = Vec::with_capacity(READER_TASKS * READS_PER_TASK);
    for j in joins {
        all_ns.extend(j.await.unwrap());
    }
    let wall_secs = wall_start.elapsed().as_secs_f64();
    all_ns.sort_unstable();
    let pct_us = |p: f64| -> f64 {
        let idx = ((all_ns.len() as f64) * p).min((all_ns.len() - 1) as f64) as usize;
        all_ns[idx] as f64 / 1_000.0
    };
    let ops_per_sec = (READER_TASKS * READS_PER_TASK) as f64 / wall_secs;

    println!("\n========== SMART ENGINE CONCURRENT PREPARE_DIAL_PLAN (256 MEMBERS) ==========");
    println!(
        "[Concurrent prepare_dial_plan ({READER_TASKS} tasks x {READS_PER_TASK} ops, {MEMBERS} members)]\n  Throughput : {ops_per_sec:.0} ops/s ({wall_secs:.3}s)\n  Latency    : P50={:.1}us P95={:.1}us P99={:.1}us",
        pct_us(0.50),
        pct_us(0.95),
        pct_us(0.99),
    );
    println!("=============================================================================\n");
}

#[test]
fn controller_polling_cache_and_connections_benchmark() {
    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();

    // Build config with 5,000 rules, 200 proxies, and fake-ip DNS enabled
    let mut yaml = String::with_capacity(512 * 1024);
    yaml.push_str(
        "mode: rule\nlog-level: silent\ndns:\n  enable: true\n  ipv6: false\n  enhanced-mode: fake-ip\nproxies:\n",
    );
    for i in 0..200 {
        yaml.push_str(&format!(
            "  - name: NODE_{i:03}\n    type: socks5\n    server: 127.0.0.1\n    port: {}\n",
            20000 + i
        ));
    }
    yaml.push_str("proxy-groups:\n  - name: PROXY_G\n    type: select\n    proxies:\n");
    for i in 0..200 {
        yaml.push_str(&format!("      - NODE_{i:03}\n"));
    }
    yaml.push_str("rules:\n");
    for i in 0..2500 {
        yaml.push_str(&format!("  - DOMAIN,node-{i}.edge.example.com,PROXY_G\n"));
        yaml.push_str(&format!(
            "  - DOMAIN-SUFFIX,service-{i}.global.net,DIRECT\n"
        ));
    }
    let cfg = parse_and_validate_yaml(&yaml).unwrap();
    let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();

    // Populate 500 DNS history records via wire fast-path
    {
        use hickory_proto::op::{Message, MessageType, OpCode, Query};
        use hickory_proto::rr::{Name, RecordType};
        use std::str::FromStr;

        let mut out = [0u8; 512];
        for i in 0..500usize {
            let mut qmsg = Message::new();
            qmsg.set_id(i as u16);
            qmsg.set_message_type(MessageType::Query);
            qmsg.set_op_code(OpCode::Query);
            qmsg.set_recursion_desired(true);
            qmsg.add_query(Query::query(
                Name::from_str(&format!("dns-{i:03}.service.example.com.")).unwrap(),
                RecordType::A,
            ));
            let wire = qmsg.to_vec().unwrap();
            assert!(tunnel
                .dns
                .try_handle_dns_wire_fast(&wire, &mut out)
                .is_some());
        }
    }

    // Register 500 active connections
    let mut conns = Vec::with_capacity(500);
    for i in 0..500u16 {
        let mut meta = Metadata::from_target(
            Network::Tcp,
            "Mixed",
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 30000 + i)),
            TargetAddr::Domain(format!("conn-{i}.api.example.com"), 443),
        );
        meta.dst_ip = Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, (i % 250) as u8)));
        meta.process_name = Some("browser".into());
        meta.process_path = Some("/usr/bin/browser".into());
        let c = tunnel.connections.register_with_gen(
            &meta,
            "DOMAIN-SUFFIX".into(),
            "example.com".into(),
            vec!["PROXY_G".into(), "NODE_001".into()],
            1,
        );
        c.stats.upload.fetch_add(1024, Ordering::Relaxed);
        c.stats.download.fetch_add(4096, Ordering::Relaxed);
        conns.push(c);
    }

    fn bench_loop<T>(iters: usize, mut f: impl FnMut() -> T) -> (f64, f64, f64) {
        let (a0, b0) = alloc_stats();
        let t0 = Instant::now();
        for _ in 0..iters {
            black_box(f());
        }
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0 / iters as f64;
        let (a1, b1) = alloc_stats();
        let allocs_per_iter = (a1.saturating_sub(a0)) as f64 / iters as f64;
        let bytes_per_iter = (b1.saturating_sub(b0)) as f64 / iters as f64;
        (elapsed_us, allocs_per_iter, bytes_per_iter)
    }

    // Warm up caches once
    let r_cached = tunnel.rules_json_bytes();
    let p_cached = tunnel.proxies_json_bytes();
    let c_cached = tunnel.connections.snapshot_json_bytes(false, 0, None);
    let d_cached = tunnel.dns.records_json_bytes();
    assert_eq!(r_cached.as_ptr(), tunnel.rules_json_bytes().as_ptr());
    assert_eq!(p_cached.as_ptr(), tunnel.proxies_json_bytes().as_ptr());
    assert_eq!(
        c_cached.as_ptr(),
        tunnel
            .connections
            .snapshot_json_bytes(false, 0, None)
            .as_ptr()
    );
    assert_eq!(d_cached.as_ptr(), tunnel.dns.records_json_bytes().as_ptr());

    // 1. /rules: Legacy uncached vs Cached Bytes
    let (rules_old_us, rules_old_allocs, rules_old_bytes) = bench_loop(50, || {
        serde_json::to_vec(&serde_json::json!({ "rules": tunnel.rules_summary() })).unwrap()
    });
    let (rules_new_us, rules_new_allocs, rules_new_bytes) =
        bench_loop(5_000, || tunnel.rules_json_bytes());

    // 2. /proxies: Legacy uncached vs Cached Bytes
    let (proxies_old_us, proxies_old_allocs, proxies_old_bytes) = bench_loop(100, || {
        serde_json::to_vec(&serde_json::json!({ "proxies": tunnel.all_proxies_json() })).unwrap()
    });
    let (proxies_new_us, proxies_new_allocs, proxies_new_bytes) =
        bench_loop(5_000, || tunnel.proxies_json_bytes());

    // 3. /connections: Legacy snapshot vs Cached full, Live-miss (pre-serialized fragments), Paginated (limit=50), and Summary (summary=1)
    let (conns_old_us, conns_old_allocs, conns_old_bytes) = bench_loop(100, || {
        serde_json::to_vec(&tunnel.connections.snapshot()).unwrap()
    });
    let (conns_new_us, conns_new_allocs, conns_new_bytes) = bench_loop(2_000, || {
        tunnel.connections.snapshot_json_bytes(false, 0, None)
    });
    let (conns_miss_us, conns_miss_allocs, conns_miss_bytes) = bench_loop(200, || {
        conns[0].stats.upload.fetch_add(1, Ordering::Relaxed);
        tunnel.connections.snapshot_json_bytes(false, 0, None)
    });
    let (conns_active_miss_us, conns_active_miss_allocs, conns_active_miss_bytes) =
        bench_loop(200, || {
            conns[0].stats.upload.fetch_add(1, Ordering::Relaxed);
            tunnel.connections.traffic.add_upload(1);
            tunnel.connections.snapshot_json_bytes(false, 0, None)
        });
    let (conns_page_us, conns_page_allocs, conns_page_bytes) = bench_loop(500, || {
        tunnel.connections.snapshot_json_bytes(false, 0, Some(50))
    });
    let (conns_sum_us, conns_sum_allocs, conns_sum_bytes) = bench_loop(5_000, || {
        tunnel.connections.snapshot_json_bytes(true, 0, None)
    });

    // 4. /fletch/dns/records: Legacy uncached vs Cached Bytes
    let (dns_old_us, dns_old_allocs, dns_old_bytes) = bench_loop(100, || {
        serde_json::to_vec(&tunnel.dns.records_snapshot()).unwrap()
    });
    let (dns_new_us, dns_new_allocs, dns_new_bytes) =
        bench_loop(5_000, || tunnel.dns.records_json_bytes());

    println!(
        "\n========== CONTROLLER POLLING BENCHMARK (5000 rules, 200 proxies, 500 conns, 500 dns) =========="
    );
    println!(
        "GET /rules             legacy : {rules_old_us:8.1} us/poll | {rules_old_allocs:8.1} allocs | {rules_old_bytes:10.0} B"
    );
    println!(
        "GET /rules             cached : {rules_new_us:8.3} us/poll | {rules_new_allocs:8.1} allocs | {rules_new_bytes:10.0} B  ({:.0}x faster)",
        rules_old_us / rules_new_us.max(0.001)
    );
    println!(
        "GET /proxies           legacy : {proxies_old_us:8.1} us/poll | {proxies_old_allocs:8.1} allocs | {proxies_old_bytes:10.0} B"
    );
    println!(
        "GET /proxies           cached : {proxies_new_us:8.3} us/poll | {proxies_new_allocs:8.1} allocs | {proxies_new_bytes:10.0} B  ({:.0}x faster)",
        proxies_old_us / proxies_new_us.max(0.001)
    );
    println!(
        "GET /connections       legacy : {conns_old_us:8.1} us/poll | {conns_old_allocs:8.1} allocs | {conns_old_bytes:10.0} B"
    );
    println!(
        "GET /connections       cached : {conns_new_us:8.3} us/poll | {conns_new_allocs:8.1} allocs | {conns_new_bytes:10.0} B  ({:.1}x faster)",
        conns_old_us / conns_new_us.max(0.001)
    );
    println!(
        "GET /connections       miss   : {conns_miss_us:8.1} us/poll | {conns_miss_allocs:8.1} allocs | {conns_miss_bytes:10.0} B  ({:.1}x faster)",
        conns_old_us / conns_miss_us.max(0.001)
    );
    println!(
        "GET /connections       active : {conns_active_miss_us:8.1} us/poll | {conns_active_miss_allocs:8.1} allocs | {conns_active_miss_bytes:10.0} B  ({:.1}x faster)",
        conns_old_us / conns_active_miss_us.max(0.001)
    );
    println!(
        "GET /connections       limit50: {conns_page_us:8.1} us/poll | {conns_page_allocs:8.1} allocs | {conns_page_bytes:10.0} B  ({:.1}x faster)",
        conns_old_us / conns_page_us.max(0.001)
    );
    println!(
        "GET /connections       summary: {conns_sum_us:8.3} us/poll | {conns_sum_allocs:8.1} allocs | {conns_sum_bytes:10.0} B  ({:.0}x faster)",
        conns_old_us / conns_sum_us.max(0.001)
    );
    println!(
        "GET /fletch/dns/records legacy: {dns_old_us:8.1} us/poll | {dns_old_allocs:8.1} allocs | {dns_old_bytes:10.0} B"
    );
    println!(
        "GET /fletch/dns/records cached: {dns_new_us:8.3} us/poll | {dns_new_allocs:8.1} allocs | {dns_new_bytes:10.0} B  ({:.0}x faster)",
        dns_old_us / dns_new_us.max(0.001)
    );
    println!(
        "=================================================================================================\n"
    );

    assert_eq!(
        rules_new_allocs, 0.0,
        "cached /rules poll must do 0 allocations"
    );
    assert_eq!(
        proxies_new_allocs, 0.0,
        "cached /proxies poll must do 0 allocations"
    );
    assert!(
        conns_new_allocs < conns_old_allocs * 0.02 && conns_new_bytes < conns_old_bytes * 0.01,
        "cached /connections poll must cut allocations by >98% and bytes by >99% (old={conns_old_allocs} allocs/{conns_old_bytes} B, cached={conns_new_allocs} allocs/{conns_new_bytes} B)"
    );
    assert_eq!(
        dns_new_allocs, 0.0,
        "cached /fletch/dns/records poll must do 0 allocations"
    );
    assert!(
        conns_miss_allocs < conns_old_allocs * 0.1,
        "uncached /connections miss with pre-serialized fragments must cut allocations by >90% (old={conns_old_allocs}, miss={conns_miss_allocs})"
    );
    assert!(
        conns_active_miss_allocs < conns_old_allocs * 0.1,
        "active-traffic /connections miss must cut allocations by >90% (old={conns_old_allocs}, active_miss={conns_active_miss_allocs})"
    );
    assert!(rules_new_us < rules_old_us);
    assert!(proxies_new_us < proxies_old_us);
    assert!(conns_new_us < conns_old_us);
    assert!(conns_miss_us < conns_old_us);
    assert!(conns_active_miss_us < conns_old_us);
    assert!(conns_sum_us < conns_new_us);
    assert!(dns_new_us < dns_old_us);
}

#[test]
fn bench_nameserver_policy_lookup() {
    use fletch::config::{DnsConfig, StringOrVec};
    use std::collections::HashMap;

    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));

    println!("\n========== DNS NAMESERVER-POLICY LOOKUP BENCHMARK ==========");
    println!(
        "{:>6} | {:>12} | {:>12} | {:>12} | {:>12}",
        "Rules", "Exact (ns)", "Suffix (ns)", "Glob (ns)", "Miss (ns)"
    );
    println!("{}", "-".repeat(66));

    for &n in &[10usize, 100, 1000] {
        let mut cfg = DnsConfig {
            enable: true,
            ..DnsConfig::default()
        };
        let n_glob = (n / 20).max(1);
        let n_rem = n - n_glob;
        let n_exact = n_rem / 2;
        let n_plus = n_rem / 4;
        let n_dot_star = n_rem - n_exact - n_plus;

        for i in 0..n_exact {
            cfg.nameserver_policy.insert(
                format!("exact-{i}.svc.example.com"),
                StringOrVec::One(format!("udp://10.0.{}.{}:53", i / 250, i % 250 + 1)),
            );
        }
        for i in 0..n_plus {
            cfg.nameserver_policy.insert(
                format!("+.suffix-{i}.example.net"),
                StringOrVec::One(format!("udp://10.1.{}.{}:53", i / 250, i % 250 + 1)),
            );
        }
        for i in 0..n_dot_star {
            let pat = if i % 2 == 0 {
                format!(".dot-{i}.example.org")
            } else {
                format!("*.star-{i}.example.io")
            };
            cfg.nameserver_policy.insert(
                pat,
                StringOrVec::One(format!("udp://10.2.{}.{}:53", i / 250, i % 250 + 1)),
            );
        }
        for i in 0..n_glob {
            cfg.nameserver_policy.insert(
                format!("api-*.glob-{i}.example.dev"),
                StringOrVec::One(format!("udp://10.3.{}.{}:53", i / 250, i % 250 + 1)),
            );
        }

        let resolver = DnsResolver::new(&cfg, &HashMap::new(), geo.clone(), false);

        let exact_dom = format!("exact-{}.svc.example.com", n_exact - 1);
        let suffix_dom = format!("a.b.suffix-{}.example.net", n_plus - 1);
        let glob_dom = format!("api-v2.glob-{}.example.dev", n_glob - 1);
        let miss_dom = "unmatched.deep.subdomain.nowhere.invalid";

        assert!(resolver
            .match_nameserver_policy_with(&exact_dom, true, |s| s.len())
            .is_some());
        assert!(resolver
            .match_nameserver_policy_with(&suffix_dom, true, |s| s.len())
            .is_some());
        assert!(resolver
            .match_nameserver_policy_with(&glob_dom, true, |s| s.len())
            .is_some());
        assert!(resolver
            .match_nameserver_policy_with(miss_dom, true, |s| s.len())
            .is_none());

        let measure = |dom: &str, iters: usize| -> f64 {
            for _ in 0..100 {
                let r = resolver.match_nameserver_policy_with(black_box(dom), true, |s| s.len());
                black_box(r);
            }
            let mut best = f64::INFINITY;
            for _ in 0..3 {
                let t0 = Instant::now();
                for _ in 0..iters {
                    let r =
                        resolver.match_nameserver_policy_with(black_box(dom), true, |s| s.len());
                    black_box(r);
                }
                best = best.min(t0.elapsed().as_nanos() as f64 / iters as f64);
            }
            best
        };

        let iters = if n >= 1000 { 5_000 } else { 20_000 };
        let exact_ns = measure(&exact_dom, iters);
        let suffix_ns = measure(&suffix_dom, iters);
        let glob_ns = measure(&glob_dom, iters);
        let miss_ns = measure(miss_dom, iters);

        println!(
            "{n:>6} | {exact_ns:>12.1} | {suffix_ns:>12.1} | {glob_ns:>12.1} | {miss_ns:>12.1}"
        );
    }
    println!("============================================================\n");
}

#[tokio::test]
async fn policy_group_selection_cache_benchmark() {
    use fletch::proxy::group::DynamicProviderLookup;
    use fletch::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
    use std::sync::atomic::AtomicU64;

    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();

    struct NoopRelay;
    #[async_trait::async_trait]
    impl PacketRelay for NoopRelay {
        async fn send_to(&self, data: &[u8], _target: &TargetAddr) -> anyhow::Result<usize> {
            Ok(data.len())
        }
        async fn recv_from(&self, _buf: &mut [u8]) -> anyhow::Result<(usize, TargetAddr)> {
            anyhow::bail!("noop")
        }
    }

    struct BenchProxy {
        name: String,
        udp: bool,
        history: DelayHistory,
        relay: Arc<dyn PacketRelay>,
    }
    impl BenchProxy {
        fn new(name: String, udp: bool, url: &str, delay: u16) -> Arc<Self> {
            let history = DelayHistory::default();
            history.record(url, delay);
            Arc::new(Self {
                name,
                udp,
                history,
                relay: Arc::new(NoopRelay),
            })
        }
    }
    #[async_trait::async_trait]
    impl OutboundHandler for BenchProxy {
        fn name(&self) -> &str {
            &self.name
        }
        fn proto_type(&self) -> &str {
            "Direct"
        }
        fn support_udp(&self) -> bool {
            self.udp
        }
        fn delay_history(&self) -> Option<&DelayHistory> {
            Some(&self.history)
        }
        async fn dial_tcp(&self, _meta: &Metadata) -> anyhow::Result<DialedTcp> {
            let (s, _peer) = tokio::io::duplex(64);
            Ok(DialedTcp::simple(Box::new(s), &self.name))
        }
        async fn dial_udp(&self, _meta: &Metadata) -> anyhow::Result<DialedUdp> {
            Ok(DialedUdp::simple(self.relay.clone(), &self.name))
        }
    }

    struct BenchProvider {
        groups: std::collections::HashMap<String, Vec<Arc<dyn OutboundHandler>>>,
        gen: AtomicU64,
    }
    impl DynamicProviderLookup for BenchProvider {
        fn provider_proxies(&self, name: &str) -> Vec<Arc<dyn OutboundHandler>> {
            self.groups.get(name).cloned().unwrap_or_default()
        }
        fn all_provider_proxies(&self) -> Vec<Arc<dyn OutboundHandler>> {
            self.groups.values().flatten().cloned().collect()
        }
        fn generation(&self) -> u64 {
            self.gen.load(Ordering::Acquire)
        }
    }

    let test_url = "http://www.gstatic.com/generate_204";
    let mut flat_members: Vec<Arc<dyn OutboundHandler>> = Vec::with_capacity(100);
    for i in 0..100usize {
        // Put the best delay near the end so linear scans always traverse the list.
        let delay = if i == 95 { 12 } else { 80 + (i as u16) };
        flat_members.push(BenchProxy::new(
            format!("FLAT_{i:03}"),
            i % 2 == 0,
            test_url,
            delay,
        ));
    }
    let mut groups_map: std::collections::HashMap<String, Vec<Arc<dyn OutboundHandler>>> =
        std::collections::HashMap::new();
    groups_map.insert("flat".to_string(), flat_members);
    for g in 0..10usize {
        let mut child_members: Vec<Arc<dyn OutboundHandler>> = Vec::with_capacity(10);
        for m in 0..10usize {
            let delay = if g == 8 && m == 7 {
                10
            } else {
                50 + (g * 10 + m) as u16
            };
            child_members.push(BenchProxy::new(format!("N_{g}_{m}"), true, test_url, delay));
        }
        groups_map.insert(format!("nest_{g}"), child_members);
    }

    let mut yaml = String::with_capacity(8192);
    yaml.push_str("mode: rule\nlog-level: silent\nproxy-providers:\n");
    yaml.push_str("  flat:\n    type: file\n    path: ./flat.yaml\n");
    for g in 0..10usize {
        yaml.push_str(&format!(
            "  nest_{g}:\n    type: file\n    path: ./nest_{g}.yaml\n"
        ));
    }
    yaml.push_str("proxy-groups:\n");
    yaml.push_str(&format!(
        "  - name: UT_100\n    type: url-test\n    url: {test_url}\n    tolerance: 50\n    use: [flat]\n"
    ));
    yaml.push_str(&format!(
        "  - name: FB_100\n    type: fallback\n    url: {test_url}\n    use: [flat]\n"
    ));
    yaml.push_str(
        "  - name: LB_100_RR\n    type: load-balance\n    strategy: round-robin\n    use: [flat]\n",
    );
    yaml.push_str(
        "  - name: LB_100_HASH\n    type: load-balance\n    strategy: consistent-hashing\n    use: [flat]\n",
    );
    for g in 0..10usize {
        yaml.push_str(&format!(
            "  - name: UT_CHILD_{g}\n    type: url-test\n    url: {test_url}\n    tolerance: 50\n    use: [nest_{g}]\n"
        ));
        yaml.push_str(&format!(
            "  - name: FB_CHILD_{g}\n    type: fallback\n    url: {test_url}\n    use: [nest_{g}]\n"
        ));
    }
    yaml.push_str(&format!(
        "  - name: UT_NESTED_10x10\n    type: url-test\n    url: {test_url}\n    tolerance: 50\n    proxies:\n"
    ));
    for g in 0..10usize {
        yaml.push_str(&format!("      - UT_CHILD_{g}\n"));
    }
    yaml.push_str(&format!(
        "  - name: FB_NESTED_10x10\n    type: fallback\n    url: {test_url}\n    proxies:\n"
    ));
    for g in 0..10usize {
        yaml.push_str(&format!("      - FB_CHILD_{g}\n"));
    }
    yaml.push_str("rules:\n  - MATCH,DIRECT\n");

    struct NoopRuleSet;
    impl fletch::rules::RuleSetLookup for NoopRuleSet {
        fn matches_rule_set(&self, _name: &str, _meta: &Metadata) -> bool {
            false
        }
        fn needs_ip_resolution(&self, _name: &str) -> bool {
            false
        }
    }

    let cfg = parse_and_validate_yaml(&yaml).unwrap();
    let tunnel = Tunnel::from_config(cfg, tmp.path()).unwrap();
    let prov: Arc<dyn DynamicProviderLookup> = Arc::new(BenchProvider {
        groups: groups_map,
        gen: AtomicU64::new(1),
    });
    tunnel.set_providers(prov, Arc::new(NoopRuleSet));

    let snap = tunnel.routing_snapshot();
    let ut_100 = snap.get_proxy("UT_100").unwrap();
    let fb_100 = snap.get_proxy("FB_100").unwrap();
    let lb_rr = snap.get_proxy("LB_100_RR").unwrap();
    let lb_hash = snap.get_proxy("LB_100_HASH").unwrap();
    let ut_nested = snap.get_proxy("UT_NESTED_10x10").unwrap();
    let fb_nested = snap.get_proxy("FB_NESTED_10x10").unwrap();

    let meta_tcp = Metadata::from_target(
        Network::Tcp,
        "Bench",
        None,
        TargetAddr::Domain("bench.example.com".into(), 443),
    );
    let meta_udp = Metadata::from_target(
        Network::Udp,
        "Bench",
        None,
        TargetAddr::Domain("bench.example.com".into(), 53),
    );

    // Warm up caches once
    assert_eq!(ut_100.current_selected().as_deref(), Some("FLAT_095"));
    assert_eq!(fb_100.current_selected().as_deref(), Some("FLAT_000"));
    assert_eq!(ut_nested.current_selected().as_deref(), Some("UT_CHILD_8"));
    assert_eq!(fb_nested.current_selected().as_deref(), Some("FB_CHILD_0"));
    let _ = lb_rr.dial_udp(&meta_udp).await.unwrap();
    let _ = lb_hash.dial_udp(&meta_udp).await.unwrap();
    let _ = fb_100.dial_tcp(&meta_tcp).await.unwrap();
    let _ = fb_nested.dial_tcp(&meta_tcp).await.unwrap();

    fn bench_sync<T>(iters: usize, mut f: impl FnMut() -> T) -> (f64, f64, f64) {
        let (a0, b0) = alloc_stats();
        let t0 = Instant::now();
        for _ in 0..iters {
            black_box(f());
        }
        let ns_op = t0.elapsed().as_nanos() as f64 / iters as f64;
        let (a1, b1) = alloc_stats();
        let allocs_op = a1.saturating_sub(a0) as f64 / iters as f64;
        let bytes_op = b1.saturating_sub(b0) as f64 / iters as f64;
        (ns_op, allocs_op, bytes_op)
    }

    const SYNC_ITERS: usize = 50_000;
    const ASYNC_ITERS: usize = 20_000;

    let (ut_pick_ns, ut_pick_allocs, _) =
        bench_sync(SYNC_ITERS, || ut_100.select_relay_member(&meta_tcp));
    let (ut_cur_ns, ut_cur_allocs, _) = bench_sync(SYNC_ITERS, || ut_100.current_selected());
    let (fb_pick_ns, fb_pick_allocs, _) =
        bench_sync(SYNC_ITERS, || fb_100.select_relay_member(&meta_tcp));
    let (fb_cur_ns, fb_cur_allocs, _) = bench_sync(SYNC_ITERS, || fb_100.current_selected());
    let (ut_nest_pick_ns, ut_nest_pick_allocs, _) =
        bench_sync(SYNC_ITERS, || ut_nested.select_relay_member(&meta_tcp));
    let (ut_nest_cur_ns, ut_nest_cur_allocs, _) =
        bench_sync(SYNC_ITERS, || ut_nested.current_selected());
    let (ut_nest_delay_ns, ut_nest_delay_allocs, _) =
        bench_sync(SYNC_ITERS, || ut_nested.last_delay(test_url));
    let (fb_nest_pick_ns, fb_nest_pick_allocs, _) =
        bench_sync(SYNC_ITERS, || fb_nested.select_relay_member(&meta_tcp));
    let (fb_nest_cur_ns, fb_nest_cur_allocs, _) =
        bench_sync(SYNC_ITERS, || fb_nested.current_selected());

    // Async dial benchmarks (LoadBalance UDP + Fallback TCP)
    let (a0, b0) = alloc_stats();
    let t0 = Instant::now();
    for _ in 0..ASYNC_ITERS {
        black_box(lb_rr.dial_udp(&meta_udp).await.unwrap());
    }
    let lb_rr_udp_ns = t0.elapsed().as_nanos() as f64 / ASYNC_ITERS as f64;
    let (a1, b1) = alloc_stats();
    let lb_rr_udp_allocs = a1.saturating_sub(a0) as f64 / ASYNC_ITERS as f64;
    let lb_rr_udp_bytes = b1.saturating_sub(b0) as f64 / ASYNC_ITERS as f64;

    let (a0, b0) = alloc_stats();
    let t0 = Instant::now();
    for _ in 0..ASYNC_ITERS {
        black_box(lb_hash.dial_udp(&meta_udp).await.unwrap());
    }
    let lb_hash_udp_ns = t0.elapsed().as_nanos() as f64 / ASYNC_ITERS as f64;
    let (a1, b1) = alloc_stats();
    let lb_hash_udp_allocs = a1.saturating_sub(a0) as f64 / ASYNC_ITERS as f64;
    let lb_hash_udp_bytes = b1.saturating_sub(b0) as f64 / ASYNC_ITERS as f64;

    let (a0, _b0) = alloc_stats();
    let t0 = Instant::now();
    for _ in 0..ASYNC_ITERS {
        black_box(fb_100.dial_tcp(&meta_tcp).await.unwrap());
    }
    let fb_dial_ns = t0.elapsed().as_nanos() as f64 / ASYNC_ITERS as f64;
    let (a1, _b1) = alloc_stats();
    let fb_dial_allocs = a1.saturating_sub(a0) as f64 / ASYNC_ITERS as f64;

    println!("\n========== POLICY GROUP SELECTION BENCHMARK ==========");
    println!("UT_100 pick                : {ut_pick_ns:8.1} ns/op | {ut_pick_allocs:5.2} allocs");
    println!("UT_100 current_selected    : {ut_cur_ns:8.1} ns/op | {ut_cur_allocs:5.2} allocs");
    println!("FB_100 pick                : {fb_pick_ns:8.1} ns/op | {fb_pick_allocs:5.2} allocs");
    println!("FB_100 current_selected    : {fb_cur_ns:8.1} ns/op | {fb_cur_allocs:5.2} allocs");
    println!("FB_100 dial_tcp            : {fb_dial_ns:8.1} ns/op | {fb_dial_allocs:5.2} allocs");
    println!(
        "LB_100_RR dial_udp         : {lb_rr_udp_ns:8.1} ns/op | {lb_rr_udp_allocs:5.2} allocs | {lb_rr_udp_bytes:7.1} B"
    );
    println!(
        "LB_100_HASH dial_udp       : {lb_hash_udp_ns:8.1} ns/op | {lb_hash_udp_allocs:5.2} allocs | {lb_hash_udp_bytes:7.1} B"
    );
    println!(
        "UT_NESTED_10x10 pick       : {ut_nest_pick_ns:8.1} ns/op | {ut_nest_pick_allocs:5.2} allocs"
    );
    println!(
        "UT_NESTED_10x10 current    : {ut_nest_cur_ns:8.1} ns/op | {ut_nest_cur_allocs:5.2} allocs"
    );
    println!(
        "UT_NESTED_10x10 last_delay : {ut_nest_delay_ns:8.1} ns/op | {ut_nest_delay_allocs:5.2} allocs"
    );
    println!(
        "FB_NESTED_10x10 pick       : {fb_nest_pick_ns:8.1} ns/op | {fb_nest_pick_allocs:5.2} allocs"
    );
    println!(
        "FB_NESTED_10x10 current    : {fb_nest_cur_ns:8.1} ns/op | {fb_nest_cur_allocs:5.2} allocs"
    );
    println!("======================================================\n");
}

#[test]
fn shadowsocks_classic_udp_cached_peer_key_benchmark() {
    use fletch::inbound::server::shadowsocks::ClassicSsUdpBenchHarness;

    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();
    let peer: SocketAddr = "127.0.0.1:41234".parse().unwrap();
    let target = TargetAddr::Ip("198.51.100.10:443".parse().unwrap());
    let payload = vec![0x5Au8; 1200];

    println!(
        "\n========== CLASSIC SHADOWSOCKS UDP DECRYPT BENCHMARK (1200B, LAST USER) =========="
    );
    println!(
        "{:>6} | {:>14} | {:>14} | {:>9} | {:>13} | {:>13}",
        "Users", "Uncached us/op", "Cached us/op", "Speedup", "Uncached alloc", "Cached alloc"
    );
    println!("{}", "-".repeat(82));

    for &n_users in &[1usize, 16, 64, 256] {
        let mut yaml = String::from(
            "mode: rule\nlog-level: silent\nlisteners:\n  - name: ss-bench\n    type: ss\n    listen: 127.0.0.1\n    port: 18388\n    cipher: aes-128-gcm\n    users:\n",
        );
        for i in 0..n_users {
            yaml.push_str(&format!(
                "      - username: user-{i:03}\n        password: bench-password-{i:03}\n"
            ));
        }
        let cfg = parse_and_validate_yaml(&yaml).unwrap();
        let lcfg = cfg.listeners[0].clone();
        let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();

        let last_user = n_users - 1;
        let expected_user = format!("user-{last_user:03}");
        let iters = if n_users >= 256 { 200 } else { 500 };

        let mut harness_uncached = ClassicSsUdpBenchHarness::new(&lcfg).unwrap();
        let mut harness_cached = ClassicSsUdpBenchHarness::new(&lcfg).unwrap();
        harness_cached
            .cache_peer(tun, &lcfg, peer, last_user)
            .unwrap();

        let mut pkts_uncached: Vec<Vec<u8>> = (0..iters)
            .map(|_| {
                harness_uncached
                    .encrypt_for_user(last_user, &target, &payload)
                    .unwrap()
            })
            .collect();
        let mut pkts_cached: Vec<Vec<u8>> = (0..iters)
            .map(|_| {
                harness_cached
                    .encrypt_for_user(last_user, &target, &payload)
                    .unwrap()
            })
            .collect();

        // Warm up loop-scoped scratch buffer once before timing cached path
        let mut warm = harness_cached
            .encrypt_for_user(last_user, &target, &payload)
            .unwrap();
        let (wu, _, _) = harness_cached
            .decrypt_cached_reused_scratch(peer, &mut warm)
            .unwrap();
        assert_eq!(wu.as_deref(), Some(expected_user.as_str()));

        let (a0, _) = alloc_stats();
        let t0 = Instant::now();
        for pkt in &mut pkts_uncached {
            let res = harness_uncached
                .decrypt_uncached_fresh_scratch(peer, black_box(pkt.as_mut_slice()))
                .unwrap();
            assert_eq!(res.0.as_deref(), Some(expected_user.as_str()));
            black_box(res);
        }
        let uncached_us = t0.elapsed().as_nanos() as f64 / (iters as f64 * 1_000.0);
        let (a1, _) = alloc_stats();
        let uncached_allocs = a1.saturating_sub(a0) as f64 / iters as f64;

        let (a2, _) = alloc_stats();
        let t1 = Instant::now();
        for pkt in &mut pkts_cached {
            let res = harness_cached
                .decrypt_cached_reused_scratch(peer, black_box(pkt.as_mut_slice()))
                .unwrap();
            assert_eq!(res.0.as_deref(), Some(expected_user.as_str()));
            black_box(res);
        }
        let cached_us = t1.elapsed().as_nanos() as f64 / (iters as f64 * 1_000.0);
        let (a3, _) = alloc_stats();
        let cached_allocs = a3.saturating_sub(a2) as f64 / iters as f64;

        let speedup = uncached_us / cached_us.max(0.001);
        println!(
            "{n_users:>6} | {uncached_us:>14.2} | {cached_us:>14.2} | {speedup:>8.2}x | {uncached_allocs:>13.2} | {cached_allocs:>13.2}"
        );
        if n_users >= 16 {
            assert!(
                cached_us < uncached_us,
                "cached fast path ({cached_us:.2}us) must beat uncached scan ({uncached_us:.2}us) for {n_users} users"
            );
        }
        // Keep harness_uncached mutability unused-free
        let _ = &mut harness_uncached;
    }
    println!(
        "==================================================================================\n"
    );
}

#[test]
fn shadowsocks_udp_buffer_reuse_benchmark() {
    use base64::{engine::general_purpose as b64, Engine as _};
    use fletch::inbound::server::shadowsocks::ClassicSsUdpBenchHarness;
    use fletch::proxy::outbound::shadowsocks::SsUdpOutboundBenchHarness;

    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();
    let peer: SocketAddr = "127.0.0.1:42345".parse().unwrap();
    let target = TargetAddr::Ip("198.51.100.10:443".parse().unwrap());
    let payload = vec![0x5Au8; 1200];
    let iters = 500usize;

    let psk16 = b64::STANDARD.encode([0x11u8; 16]);
    let psk32 = b64::STANDARD.encode([0x22u8; 32]);

    println!("\n========== SHADOWSOCKS UDP BUFFER REUSE BENCHMARK (1200B, 500 ITERS) ==========");
    println!(
        "{:<28} | {:<14} | {:>11} | {:>11} | {:>10} | {:>10}",
        "Cipher", "Operation", "Before us", "After us", "Before alc", "After alc"
    );
    println!("{}", "-".repeat(98));

    for (cipher, pw) in [
        ("aes-128-gcm", "bench-classic-password".to_string()),
        ("2022-blake3-chacha20-poly1305", psk32),
        ("2022-blake3-aes-128-gcm", psk16),
    ] {
        let yaml = format!(
            "mode: rule\nlog-level: silent\nlisteners:\n  - name: ss-reuse-bench\n    type: ss\n    listen: 127.0.0.1\n    port: 18389\n    cipher: {cipher}\n    password: \"{pw}\"\n"
        );
        let cfg = parse_and_validate_yaml(&yaml).unwrap();
        let lcfg = cfg.listeners[0].clone();
        let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();

        let mut outbound = SsUdpOutboundBenchHarness::new(cipher, &pw).unwrap();
        let csid = outbound.client_sid();

        let mut srv_before = ClassicSsUdpBenchHarness::new(&lcfg).unwrap();
        srv_before
            .cache_single_key_session(tun.clone(), &lcfg, peer, csid)
            .unwrap();
        srv_before.warm_udp_salt_cache();
        let mut srv_after = ClassicSsUdpBenchHarness::new(&lcfg).unwrap();
        srv_after
            .cache_single_key_session(tun, &lcfg, peer, csid)
            .unwrap();
        srv_after.warm_udp_salt_cache();

        // Warm up reusable buffers once before measuring steady-state allocations.
        let mut warm_req = outbound.encrypt_reused(&target, &payload).unwrap().to_vec();
        let (w_addr, w_pl) = srv_after.decrypt_borrowed(peer, &mut warm_req).unwrap();
        assert_eq!(w_addr, target);
        assert_eq!(w_pl, payload.as_slice());
        let w_resp = srv_after
            .encrypt_resp_reused(peer, csid, 0, &target, &payload)
            .unwrap();
        assert!(!w_resp.is_empty());

        // 1. Outbound encrypt: fresh BytesMut vs reused send_buf
        let (a0, _) = alloc_stats();
        let t0 = Instant::now();
        for _ in 0..iters {
            let pkt = outbound
                .encrypt_fresh(&target, black_box(&payload))
                .unwrap();
            black_box(&pkt[..]);
        }
        let out_before_us = t0.elapsed().as_nanos() as f64 / (iters as f64 * 1_000.0);
        let (a1, _) = alloc_stats();
        let out_before_allocs = a1.saturating_sub(a0) as f64 / iters as f64;

        let (a2, _) = alloc_stats();
        let t1 = Instant::now();
        for _ in 0..iters {
            let pkt = outbound
                .encrypt_reused(&target, black_box(&payload))
                .unwrap();
            black_box(pkt);
        }
        let out_after_us = t1.elapsed().as_nanos() as f64 / (iters as f64 * 1_000.0);
        let (a3, _) = alloc_stats();
        let out_after_allocs = a3.saturating_sub(a2) as f64 / iters as f64;

        println!(
            "{cipher:<28} | {:<14} | {out_before_us:>11.2} | {out_after_us:>11.2} | {out_before_allocs:>10.2} | {out_after_allocs:>10.2}",
            "outbound_enc"
        );
        assert_eq!(
            a3.saturating_sub(a2),
            0,
            "{cipher} outbound encrypt_reused must perform zero steady-state heap allocations"
        );

        // 2. Inbound decrypt: allocating Vec vs borrowed slice
        let mut reqs_before: Vec<Vec<u8>> = (0..iters)
            .map(|_| outbound.encrypt_fresh(&target, &payload).unwrap().to_vec())
            .collect();
        let mut reqs_after: Vec<Vec<u8>> = (0..iters)
            .map(|_| outbound.encrypt_fresh(&target, &payload).unwrap().to_vec())
            .collect();

        let (a0, _) = alloc_stats();
        let t0 = Instant::now();
        for pkt in &mut reqs_before {
            let (addr, pl) = srv_before
                .decrypt_allocating(peer, black_box(pkt.as_mut_slice()))
                .unwrap();
            assert_eq!(addr, target);
            assert_eq!(pl.len(), payload.len());
            black_box(pl);
        }
        let dec_before_us = t0.elapsed().as_nanos() as f64 / (iters as f64 * 1_000.0);
        let (a1, _) = alloc_stats();
        let dec_before_allocs = a1.saturating_sub(a0) as f64 / iters as f64;

        let (a2, _) = alloc_stats();
        let t1 = Instant::now();
        for pkt in &mut reqs_after {
            let (addr, pl) = srv_after
                .decrypt_borrowed(peer, black_box(pkt.as_mut_slice()))
                .unwrap();
            assert_eq!(addr, target);
            assert_eq!(pl.len(), payload.len());
            black_box(pl);
        }
        let dec_after_us = t1.elapsed().as_nanos() as f64 / (iters as f64 * 1_000.0);
        let (a3, _) = alloc_stats();
        let dec_after_allocs = a3.saturating_sub(a2) as f64 / iters as f64;

        println!(
            "{cipher:<28} | {:<14} | {dec_before_us:>11.2} | {dec_after_us:>11.2} | {dec_before_allocs:>10.2} | {dec_after_allocs:>10.2}",
            "inbound_dec"
        );
        assert_eq!(
            a3.saturating_sub(a2),
            0,
            "{cipher} inbound decrypt_borrowed must perform zero steady-state heap allocations"
        );

        // 3. Inbound response encrypt: fresh BytesMut vs reused enc_buf
        let (a0, _) = alloc_stats();
        let t0 = Instant::now();
        for pid in 1..=(iters as u64) {
            let pkt = srv_before
                .encrypt_resp_fresh(peer, csid, pid, &target, black_box(&payload))
                .unwrap();
            black_box(&pkt[..]);
        }
        let enc_before_us = t0.elapsed().as_nanos() as f64 / (iters as f64 * 1_000.0);
        let (a1, _) = alloc_stats();
        let enc_before_allocs = a1.saturating_sub(a0) as f64 / iters as f64;

        let (a2, _) = alloc_stats();
        let t1 = Instant::now();
        for pid in 1..=(iters as u64) {
            let pkt = srv_after
                .encrypt_resp_reused(peer, csid, pid, &target, black_box(&payload))
                .unwrap();
            black_box(pkt);
        }
        let enc_after_us = t1.elapsed().as_nanos() as f64 / (iters as f64 * 1_000.0);
        let (a3, _) = alloc_stats();
        let enc_after_allocs = a3.saturating_sub(a2) as f64 / iters as f64;

        println!(
            "{cipher:<28} | {:<14} | {enc_before_us:>11.2} | {enc_after_us:>11.2} | {enc_before_allocs:>10.2} | {enc_after_allocs:>10.2}",
            "inbound_enc"
        );
        assert_eq!(
            a3.saturating_sub(a2),
            0,
            "{cipher} inbound encrypt_resp_reused must perform zero steady-state heap allocations"
        );
        let _ = &mut srv_before;
    }
    println!(
        "==================================================================================================\n"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn log_hub_async_stdout_benchmark() {
    use fletch::log_store::{LogFormat, LogHub, LogLevel};
    use std::io::Write;

    struct CountingSlowSink {
        writes: Arc<AtomicUsize>,
        bytes: Arc<AtomicUsize>,
        per_write_delay: Duration,
        sink: Option<std::fs::File>,
    }

    impl Write for CountingSlowSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.writes.fetch_add(1, Ordering::Relaxed);
            self.bytes.fetch_add(buf.len(), Ordering::Relaxed);
            if !self.per_write_delay.is_zero() {
                std::thread::sleep(self.per_write_delay);
            }
            if let Some(f) = self.sink.as_mut() {
                f.write(buf)
            } else {
                Ok(buf.len())
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let open_null = || {
        #[cfg(unix)]
        {
            std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/null")
                .ok()
        }
        #[cfg(windows)]
        {
            std::fs::OpenOptions::new().write(true).open("NUL").ok()
        }
    };

    // ---- Part 1: Fast OS sink concurrent burst throughput & write() syscall count ----
    const WORKERS: usize = 4;
    const LINES_PER_WORKER: usize = 5_000;
    const TOTAL_FAST_LINES: usize = WORKERS * LINES_PER_WORKER;

    let base_writes = Arc::new(AtomicUsize::new(0));
    let base_bytes = Arc::new(AtomicUsize::new(0));
    let base_sink = Arc::new(std::sync::Mutex::new(CountingSlowSink {
        writes: base_writes.clone(),
        bytes: base_bytes.clone(),
        per_write_delay: Duration::ZERO,
        sink: open_null(),
    }));
    let t_base_fast = Instant::now();
    let mut handles = Vec::new();
    for w in 0..WORKERS {
        let s = Arc::clone(&base_sink);
        handles.push(tokio::spawn(async move {
            for i in 0..LINES_PER_WORKER {
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis();
                let line = format!(
                    "{ts} INFO  [TCP] 127.0.0.1:50000 --> example-{w}-{i}.com:443 match Rule --> DIRECT"
                );
                let _ = writeln!(s.lock().unwrap(), "{line}");
            }
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    let base_fast_dur = t_base_fast.elapsed();
    let base_fast_rate = TOTAL_FAST_LINES as f64 / base_fast_dur.as_secs_f64();
    let base_fast_writes = base_writes.load(Ordering::Relaxed);

    let async_writes = Arc::new(AtomicUsize::new(0));
    let async_bytes = Arc::new(AtomicUsize::new(0));
    let hub_fast = Arc::new(LogHub::with_writer(
        CountingSlowSink {
            writes: async_writes.clone(),
            bytes: async_bytes.clone(),
            per_write_delay: Duration::ZERO,
            sink: open_null(),
        },
        4096,
    ));
    hub_fast.set_level(LogLevel::Info);
    hub_fast.set_format(LogFormat::Text);

    let t_async_fast = Instant::now();
    let mut handles = Vec::new();
    for w in 0..WORKERS {
        let h = Arc::clone(&hub_fast);
        handles.push(tokio::spawn(async move {
            for i in 0..LINES_PER_WORKER {
                h.emit(
                    LogLevel::Info,
                    "TCP",
                    "dial",
                    format!("127.0.0.1:50000 --> example-{w}-{i}.com:443 match Rule --> DIRECT"),
                );
            }
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    let async_emit_dur = t_async_fast.elapsed();
    assert!(hub_fast.flush(Duration::from_secs(5)));
    let async_total_dur = t_async_fast.elapsed();
    let async_emit_rate = TOTAL_FAST_LINES as f64 / async_emit_dur.as_secs_f64();
    let async_fast_writes = async_writes.load(Ordering::Relaxed);

    // ---- Part 2: Slow sink backpressure (200us/write) -> Tokio p99 scheduling latency ----
    const SLOW_PRODUCERS: usize = 8;
    const SLOW_LINES_PER_PRODUCER: usize = 125;
    const TOTAL_SLOW_LINES: usize = SLOW_PRODUCERS * SLOW_LINES_PER_PRODUCER;
    const SLOW_DELAY: Duration = Duration::from_micros(200);

    async fn measure_sched_jitter<F, Fut>(work: F) -> (Duration, Vec<u64>)
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_p = Arc::clone(&stop);
        let probe = tokio::spawn(async move {
            let mut jitters_ns = Vec::with_capacity(512);
            let tick = Duration::from_millis(1);
            while !stop_p.load(Ordering::Relaxed) {
                let start = Instant::now();
                tokio::time::sleep(tick).await;
                let elapsed = start.elapsed();
                let jitter = elapsed.saturating_sub(tick).as_nanos() as u64;
                jitters_ns.push(jitter);
            }
            jitters_ns.sort_unstable();
            jitters_ns
        });
        tokio::time::sleep(Duration::from_millis(2)).await;
        let t0 = Instant::now();
        work().await;
        let dur = t0.elapsed();
        tokio::time::sleep(Duration::from_millis(5)).await;
        stop.store(true, Ordering::Relaxed);
        let jitters = probe.await.unwrap();
        (dur, jitters)
    }

    let base_slow_writes = Arc::new(AtomicUsize::new(0));
    let base_slow_sink = Arc::new(std::sync::Mutex::new(CountingSlowSink {
        writes: base_slow_writes.clone(),
        bytes: Arc::new(AtomicUsize::new(0)),
        per_write_delay: SLOW_DELAY,
        sink: None,
    }));
    let (base_slow_dur, base_jitters) = measure_sched_jitter(|| async {
        let mut hs = Vec::new();
        for w in 0..SLOW_PRODUCERS {
            let s = Arc::clone(&base_slow_sink);
            hs.push(tokio::spawn(async move {
                for i in 0..SLOW_LINES_PER_PRODUCER {
                    let line =
                        format!("2026-12-28 00:00:00.000 INFO  [TCP] slow-{w}-{i} --> DIRECT");
                    let _ = writeln!(s.lock().unwrap(), "{line}");
                }
            }));
        }
        for h in hs {
            h.await.unwrap();
        }
    })
    .await;

    let async_slow_writes = Arc::new(AtomicUsize::new(0));
    let hub_slow = Arc::new(LogHub::with_writer(
        CountingSlowSink {
            writes: async_slow_writes.clone(),
            bytes: Arc::new(AtomicUsize::new(0)),
            per_write_delay: SLOW_DELAY,
            sink: None,
        },
        4096,
    ));
    hub_slow.set_level(LogLevel::Info);
    hub_slow.set_format(LogFormat::Text);
    let (async_slow_dur, async_jitters) = measure_sched_jitter(|| async {
        let mut hs = Vec::new();
        for w in 0..SLOW_PRODUCERS {
            let h = Arc::clone(&hub_slow);
            hs.push(tokio::spawn(async move {
                for i in 0..SLOW_LINES_PER_PRODUCER {
                    h.emit(
                        LogLevel::Info,
                        "TCP",
                        "dial",
                        format!("slow-{w}-{i} --> DIRECT"),
                    );
                }
            }));
        }
        for h in hs {
            h.await.unwrap();
        }
    })
    .await;
    assert!(hub_slow.flush(Duration::from_secs(5)));

    let base_p50 = percentile_us(&base_jitters, 0.50);
    let base_p99 = percentile_us(&base_jitters, 0.99);
    let async_p50 = percentile_us(&async_jitters, 0.50);
    let async_p99 = percentile_us(&async_jitters, 0.99);

    println!("\n========== LOGHUB ASYNC STDOUT BENCHMARK ==========");
    println!("--- Fast Sink ({TOTAL_FAST_LINES} lines, {WORKERS} Tokio workers) ---");
    println!(
        "Baseline sync lock : {:7.2} ms | {:10.0} lines/s | {:6} write() calls",
        base_fast_dur.as_secs_f64() * 1000.0,
        base_fast_rate,
        base_fast_writes
    );
    println!(
        "Post-fix async     : {:7.2} ms (emit) / {:7.2} ms (+flush) | {:10.0} lines/s | {:6} write() calls | {} dropped",
        async_emit_dur.as_secs_f64() * 1000.0,
        async_total_dur.as_secs_f64() * 1000.0,
        async_emit_rate,
        async_fast_writes,
        hub_fast.dropped_stdout_lines()
    );
    println!("--- Slow Sink ({TOTAL_SLOW_LINES} lines, 200us/write, {WORKERS} Tokio workers) ---");
    println!(
        "Baseline sync lock : {:7.2} ms | {:10.0} lines/s | sched jitter p50={base_p50:7.1} us p99={base_p99:8.1} us | {} writes",
        base_slow_dur.as_secs_f64() * 1000.0,
        TOTAL_SLOW_LINES as f64 / base_slow_dur.as_secs_f64(),
        base_slow_writes.load(Ordering::Relaxed)
    );
    println!(
        "Post-fix async     : {:7.2} ms | {:10.0} lines/s | sched jitter p50={async_p50:7.1} us p99={async_p99:8.1} us | {} writes | {} dropped",
        async_slow_dur.as_secs_f64() * 1000.0,
        TOTAL_SLOW_LINES as f64 / async_slow_dur.as_secs_f64(),
        async_slow_writes.load(Ordering::Relaxed),
        hub_slow.dropped_stdout_lines()
    );
    println!("===================================================\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_pool_cold_dial_and_warm_contention_benchmark() {
    use fletch::inbound::{NoopUdpRxHandler, UdpRelayPool, UdpSlotKey};
    use fletch::log_store::{LogHub, LogLevel};
    use fletch::proxy::{DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
    use tokio::sync::Notify;

    init_crypto_provider();

    struct LogLevelGuard(LogLevel);
    impl Drop for LogLevelGuard {
        fn drop(&mut self) {
            LogHub::global().set_level(self.0);
        }
    }
    let _log_guard = LogLevelGuard(LogHub::global().level());
    LogHub::global().set_level(LogLevel::Silent);

    struct IdleRelay {
        gate: Arc<Notify>,
    }

    #[async_trait::async_trait]
    impl PacketRelay for IdleRelay {
        async fn send_to(&self, data: &[u8], _target: &TargetAddr) -> anyhow::Result<usize> {
            Ok(data.len())
        }
        async fn recv_from(&self, _buf: &mut [u8]) -> anyhow::Result<(usize, TargetAddr)> {
            self.gate.notified().await;
            anyhow::bail!("closed")
        }
    }

    struct BenchUdpOutbound {
        name: String,
        fail_dial: AtomicBool,
        gate: Arc<Notify>,
    }

    #[async_trait::async_trait]
    impl OutboundHandler for BenchUdpOutbound {
        fn name(&self) -> &str {
            &self.name
        }
        fn proto_type(&self) -> &str {
            "BenchUdp"
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<DialedTcp> {
            anyhow::bail!("tcp unused")
        }
        async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<DialedUdp> {
            if self.fail_dial.load(Ordering::Relaxed) {
                anyhow::bail!("cold probe")
            }
            Ok(DialedUdp::simple(
                Arc::new(IdleRelay {
                    gate: self.gate.clone(),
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
  - { name: BenchOb, type: direct }
rules:
  - MATCH,BenchOb
"#,
    )
    .unwrap();
    let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
    let route_gen = tun.config_generation();
    let cancel = CancellationToken::new();
    let pool = Arc::new(UdpRelayPool::new(tun.clone(), cancel.clone()));
    let handle = pool.handle();

    let gate = Arc::new(Notify::new());
    let ob_concrete = Arc::new(BenchUdpOutbound {
        name: "BenchOb".to_string(),
        fail_dial: AtomicBool::new(false),
        gate: gate.clone(),
    });
    let ob: Arc<dyn OutboundHandler> = ob_concrete.clone();
    let ob_arc: Arc<str> = Arc::from("BenchOb");

    let meta = Metadata::from_target(
        Network::Udp,
        "Bench",
        None,
        TargetAddr::Ip("198.18.0.1:443".parse().unwrap()),
    );

    // Pre-populate 60 active relays (below MAX_UDP_RELAYS = 64).
    const ACTIVE_RELAYS: u8 = 60;
    for i in 1..=ACTIVE_RELAYS {
        let key = UdpSlotKey::PinnedFake(ob_arc.clone(), IpAddr::V4(Ipv4Addr::new(198, 18, 0, i)));
        let res = handle
            .get_or_dial(
                key,
                ob.clone(),
                "MATCH".to_string(),
                String::new(),
                route_gen,
                &meta,
                None,
                NoopUdpRxHandler,
            )
            .await
            .unwrap();
        assert!(res.is_some());
    }
    assert_eq!(tun.udp_pool_stats().active_relays, ACTIVE_RELAYS as u64);

    // Switch outbound to fast-fail so cold get_or_dial exercises lookup + lock path without inserting.
    ob_concrete.fail_dial.store(true, Ordering::Release);
    let cold_key = UdpSlotKey::PinnedFake(ob_arc.clone(), IpAddr::V4(Ipv4Addr::new(198, 18, 1, 1)));
    let warm_key = UdpSlotKey::PinnedFake(ob_arc.clone(), IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)));

    // Warmup
    for _ in 0..500 {
        let _ = handle
            .get_or_dial(
                cold_key.clone(),
                ob.clone(),
                "MATCH".to_string(),
                String::new(),
                route_gen,
                &meta,
                None,
                NoopUdpRxHandler,
            )
            .await;
        black_box(pool.try_get_warm(&warm_key, route_gen, &ob));
    }

    // 1. Single-threaded cold-flow get_or_dial cost with 60 active relays.
    const COLD_ITERS: usize = 20_000;
    let (a0, b0) = alloc_stats();
    let t0 = Instant::now();
    for _ in 0..COLD_ITERS {
        let _ = black_box(
            handle
                .get_or_dial(
                    cold_key.clone(),
                    ob.clone(),
                    "MATCH".to_string(),
                    String::new(),
                    route_gen,
                    &meta,
                    None,
                    NoopUdpRxHandler,
                )
                .await,
        );
    }
    let cold_ns = t0.elapsed().as_nanos() as f64 / COLD_ITERS as f64;
    let (a1, b1) = alloc_stats();
    let cold_allocs = a1.saturating_sub(a0) as f64 / COLD_ITERS as f64;
    let cold_bytes = b1.saturating_sub(b0) as f64 / COLD_ITERS as f64;

    // 2. Concurrent warm-path try_get_warm latency under cold-flow get_or_dial churn (60 active relays).
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let h_c = handle.clone();
    let ob_c = ob.clone();
    let ck_c = cold_key.clone();
    let meta_c = meta.clone();
    let churn_task = tokio::spawn(async move {
        let mut ops = 0u64;
        while !stop_c.load(Ordering::Relaxed) {
            let _ = h_c
                .get_or_dial(
                    ck_c.clone(),
                    ob_c.clone(),
                    "MATCH".to_string(),
                    String::new(),
                    route_gen,
                    &meta_c,
                    None,
                    NoopUdpRxHandler,
                )
                .await;
            ops += 1;
        }
        ops
    });

    // Give churn task a moment to start contending on self.relays.
    tokio::time::sleep(Duration::from_millis(10)).await;

    const WARM_ITERS: usize = 50_000;
    let mut warm_samples_ns = Vec::with_capacity(WARM_ITERS);
    let tw_all = Instant::now();
    for _ in 0..WARM_ITERS {
        let ts = Instant::now();
        let hit = black_box(pool.try_get_warm(&warm_key, route_gen, &ob));
        let dt = ts.elapsed().as_nanos() as u64;
        debug_assert!(hit.is_some());
        warm_samples_ns.push(dt);
    }
    let warm_mean_ns = tw_all.elapsed().as_nanos() as f64 / WARM_ITERS as f64;

    stop.store(true, Ordering::Release);
    let churn_ops = churn_task.await.unwrap();

    warm_samples_ns.sort_unstable();
    let p50_ns = warm_samples_ns[(WARM_ITERS * 50) / 100];
    let p95_ns = warm_samples_ns[(WARM_ITERS * 95) / 100];
    let p99_ns = warm_samples_ns[(WARM_ITERS * 99) / 100];

    println!("\n========== UDP POOL COLD-DIAL & WARM CONTENTION BENCHMARK (60 relays) ==========");
    println!(
        "Cold get_or_dial (60 active)     : {cold_ns:8.1} ns/op | {cold_allocs:5.2} allocs | {cold_bytes:7.1} B"
    );
    println!(
        "Warm try_get_warm under churn    : mean={warm_mean_ns:7.1} ns | p50={p50_ns} ns | p95={p95_ns} ns | p99={p99_ns} ns | churn_ops={churn_ops}"
    );
    println!("================================================================================\n");

    cancel.cancel();
    gate.notify_waiters();
    pool.teardown();
}

#[tokio::test(flavor = "current_thread")]
async fn udp_pool_rx_loop_borrowed_slice_benchmark() {
    use fletch::inbound::{UdpRelayPool, UdpRxHandler, UdpSlotKey};
    use fletch::log_store::{LogHub, LogLevel};
    use fletch::proxy::{DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
    use std::future::Future;
    use std::pin::Pin;
    use tokio::sync::Notify;

    init_crypto_provider();

    struct LogLevelGuard(LogLevel);
    impl Drop for LogLevelGuard {
        fn drop(&mut self) {
            LogHub::global().set_level(self.0);
        }
    }
    let _log_guard = LogLevelGuard(LogHub::global().level());
    LogHub::global().set_level(LogLevel::Silent);

    const PAYLOAD_LEN: usize = 1200;
    const WARMUP_PKTS: usize = 1_000;
    const MEASURED_PKTS: usize = 50_000;

    struct BurstRelay {
        payload: [u8; PAYLOAD_LEN],
        src: TargetAddr,
        remaining: AtomicUsize,
        counting: AtomicBool,
        recv_box_allocs: AtomicUsize,
        recv_box_bytes: AtomicUsize,
        gate: Arc<Notify>,
        closed: AtomicBool,
    }

    impl BurstRelay {
        fn new() -> Self {
            let mut payload = [0u8; PAYLOAD_LEN];
            for (i, b) in payload.iter_mut().enumerate() {
                *b = (i & 0xff) as u8;
            }
            Self {
                payload,
                src: TargetAddr::Ip("1.1.1.1:443".parse().unwrap()),
                remaining: AtomicUsize::new(0),
                counting: AtomicBool::new(false),
                recv_box_allocs: AtomicUsize::new(0),
                recv_box_bytes: AtomicUsize::new(0),
                gate: Arc::new(Notify::new()),
                closed: AtomicBool::new(false),
            }
        }

        fn release(&self, count: usize, track_box: bool) {
            if track_box {
                self.recv_box_allocs.store(0, Ordering::Relaxed);
                self.recv_box_bytes.store(0, Ordering::Relaxed);
            }
            self.counting.store(track_box, Ordering::Release);
            self.remaining.store(count, Ordering::Release);
            self.gate.notify_one();
        }
    }

    impl PacketRelay for BurstRelay {
        fn send_to<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            data: &'life1 [u8],
            _target: &'life2 TargetAddr,
        ) -> Pin<Box<dyn Future<Output = anyhow::Result<usize>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(std::future::ready(Ok(data.len())))
        }

        fn recv_from<'life0, 'life1, 'async_trait>(
            &'life0 self,
            buf: &'life1 mut [u8],
        ) -> Pin<Box<dyn Future<Output = anyhow::Result<(usize, TargetAddr)>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let rem = self.remaining.load(Ordering::Acquire);
            if rem > 0 {
                self.remaining.store(rem - 1, Ordering::Relaxed);
                buf[..PAYLOAD_LEN].copy_from_slice(&self.payload);
                let track = self.counting.load(Ordering::Relaxed);
                let (a0, b0) = if track { alloc_stats() } else { (0, 0) };
                let fut = Box::pin(std::future::ready(Ok((PAYLOAD_LEN, self.src.clone()))));
                if track {
                    let (a1, b1) = alloc_stats();
                    self.recv_box_allocs
                        .fetch_add(a1.saturating_sub(a0), Ordering::Relaxed);
                    self.recv_box_bytes
                        .fetch_add(b1.saturating_sub(b0), Ordering::Relaxed);
                }
                return fut;
            }
            let track = self.counting.load(Ordering::Relaxed);
            let (a0, b0) = if track { alloc_stats() } else { (0, 0) };
            let fut = Box::pin(async move {
                loop {
                    let rem = self.remaining.load(Ordering::Acquire);
                    if rem > 0 {
                        self.remaining.store(rem - 1, Ordering::Relaxed);
                        buf[..PAYLOAD_LEN].copy_from_slice(&self.payload);
                        return Ok((PAYLOAD_LEN, self.src.clone()));
                    }
                    if self.closed.load(Ordering::Acquire) {
                        anyhow::bail!("closed");
                    }
                    self.gate.notified().await;
                }
            });
            if track {
                let (a1, b1) = alloc_stats();
                self.recv_box_allocs
                    .fetch_add(a1.saturating_sub(a0), Ordering::Relaxed);
                self.recv_box_bytes
                    .fetch_add(b1.saturating_sub(b0), Ordering::Relaxed);
            }
            fut
        }
    }

    struct BurstOutbound {
        relay: Arc<BurstRelay>,
    }

    #[async_trait::async_trait]
    impl OutboundHandler for BurstOutbound {
        fn name(&self) -> &str {
            "BurstOb"
        }
        fn proto_type(&self) -> &str {
            "BurstUdp"
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _: &Metadata) -> anyhow::Result<DialedTcp> {
            anyhow::bail!("tcp unused")
        }
        async fn dial_udp(&self, _: &Metadata) -> anyhow::Result<DialedUdp> {
            Ok(DialedUdp::simple(self.relay.clone(), self.name()))
        }
    }

    struct SliceOnlyRxHandler {
        seen: Arc<AtomicUsize>,
        target: Arc<AtomicUsize>,
        done: Arc<Notify>,
    }

    impl UdpRxHandler for SliceOnlyRxHandler {
        fn on_rx(&self, _src: TargetAddr, payload: &[u8]) -> impl Future<Output = bool> + Send {
            black_box(payload.len());
            black_box(payload[0]);
            let prev = self.seen.fetch_add(1, Ordering::Relaxed);
            if prev + 1 == self.target.load(Ordering::Acquire) {
                self.done.notify_one();
            }
            std::future::ready(true)
        }
    }

    struct AllocatingVecRxHandler {
        seen: Arc<AtomicUsize>,
        target: Arc<AtomicUsize>,
        done: Arc<Notify>,
    }

    impl UdpRxHandler for AllocatingVecRxHandler {
        fn on_rx(&self, _src: TargetAddr, payload: &[u8]) -> impl Future<Output = bool> + Send {
            // Simulates the pre-change `buf[..n].to_vec()` per-packet copy.
            let owned = black_box(payload.to_vec());
            black_box(owned.len());
            black_box(owned[0]);
            drop(owned);
            let prev = self.seen.fetch_add(1, Ordering::Relaxed);
            if prev + 1 == self.target.load(Ordering::Acquire) {
                self.done.notify_one();
            }
            std::future::ready(true)
        }
    }

    async fn run_rx_case<H: UdpRxHandler>(
        tun: &Arc<Tunnel>,
        handler: H,
        seen: &Arc<AtomicUsize>,
        target: &Arc<AtomicUsize>,
        done: &Arc<Notify>,
    ) -> (f64, usize, usize) {
        let route_gen = tun.config_generation();
        let cancel = CancellationToken::new();
        let pool = Arc::new(UdpRelayPool::new(tun.clone(), cancel.clone()));
        let handle = pool.handle();
        let relay = Arc::new(BurstRelay::new());
        let ob: Arc<dyn OutboundHandler> = Arc::new(BurstOutbound {
            relay: relay.clone(),
        });
        let meta = Metadata::from_target(
            Network::Udp,
            "Bench",
            None,
            TargetAddr::Ip("1.1.1.1:443".parse().unwrap()),
        );
        let key = UdpSlotKey::Shared(Arc::from("BurstOb"));

        let res = handle
            .get_or_dial(
                key,
                ob,
                "MATCH".to_string(),
                String::new(),
                route_gen,
                &meta,
                None,
                handler,
            )
            .await
            .unwrap();
        assert!(res.is_some());

        // Warmup so the spawned RX task and its 65,535-byte buffer are already allocated.
        seen.store(0, Ordering::Relaxed);
        target.store(WARMUP_PKTS, Ordering::Release);
        let wait_warmup = done.notified();
        tokio::pin!(wait_warmup);
        wait_warmup.as_mut().enable();
        relay.release(WARMUP_PKTS, false);
        wait_warmup.await;
        // Let the RX task park cleanly on `self.gate.notified()` before measuring.
        tokio::task::yield_now().await;

        seen.store(0, Ordering::Relaxed);
        target.store(MEASURED_PKTS, Ordering::Release);
        let wait_done = done.notified();
        tokio::pin!(wait_done);
        wait_done.as_mut().enable();

        let (a0, b0) = alloc_stats();
        let t0 = Instant::now();
        relay.release(MEASURED_PKTS, true);
        wait_done.await;
        let elapsed = t0.elapsed();
        let (a1, b1) = alloc_stats();

        let total_allocs = a1.saturating_sub(a0);
        let total_bytes = b1.saturating_sub(b0);
        let box_allocs = relay.recv_box_allocs.load(Ordering::Relaxed);
        let box_bytes = relay.recv_box_bytes.load(Ordering::Relaxed);
        let rx_loop_allocs = total_allocs.saturating_sub(box_allocs);
        let rx_loop_bytes = total_bytes.saturating_sub(box_bytes);
        let ns_per_pkt = elapsed.as_nanos() as f64 / MEASURED_PKTS as f64;

        relay.closed.store(true, Ordering::Release);
        cancel.cancel();
        relay.gate.notify_waiters();
        pool.teardown();

        (ns_per_pkt, rx_loop_allocs, rx_loop_bytes)
    }

    let tmp = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml(
        r#"
mode: rule
log-level: silent
proxies:
  - { name: BurstOb, type: direct }
rules:
  - MATCH,BurstOb
"#,
    )
    .unwrap();
    let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();

    // 1. Before (simulated `buf[..n].to_vec()` per reply packet).
    let seen_vec = Arc::new(AtomicUsize::new(0));
    let target_vec = Arc::new(AtomicUsize::new(0));
    let done_vec = Arc::new(Notify::new());
    let (before_ns, before_allocs, before_bytes) = run_rx_case(
        &tun,
        AllocatingVecRxHandler {
            seen: seen_vec.clone(),
            target: target_vec.clone(),
            done: done_vec.clone(),
        },
        &seen_vec,
        &target_vec,
        &done_vec,
    )
    .await;

    // 2. After (borrowed `&[u8]` slice via `UdpRxHandler`).
    let seen_slice = Arc::new(AtomicUsize::new(0));
    let target_slice = Arc::new(AtomicUsize::new(0));
    let done_slice = Arc::new(Notify::new());
    let (after_ns, after_allocs, after_bytes) = run_rx_case(
        &tun,
        SliceOnlyRxHandler {
            seen: seen_slice.clone(),
            target: target_slice.clone(),
            done: done_slice.clone(),
        },
        &seen_slice,
        &target_slice,
        &done_slice,
    )
    .await;

    println!(
        "\n========== UDP POOL RX LOOP BORROWED-SLICE BENCHMARK ({MEASURED_PKTS} pkts, {PAYLOAD_LEN}B) =========="
    );
    println!(
        "Before (owned Vec<u8> copy)      : {before_ns:8.1} ns/pkt | {:5.2} allocs/pkt | {:7.1} B/pkt",
        before_allocs as f64 / MEASURED_PKTS as f64,
        before_bytes as f64 / MEASURED_PKTS as f64,
    );
    println!(
        "After  (borrowed &[u8] slice)    : {after_ns:8.1} ns/pkt | {:5.2} allocs/pkt | {:7.1} B/pkt",
        after_allocs as f64 / MEASURED_PKTS as f64,
        after_bytes as f64 / MEASURED_PKTS as f64,
    );
    println!("===========================================================================================\n");

    // Verify zero per-packet heap allocations in the UdpRelayPool RX loop for slice-only handlers.
    assert_eq!(
        after_allocs, 0,
        "UdpRelayPool RX loop must perform 0 per-packet heap allocations for slice-only UdpRxHandler"
    );
    assert_eq!(
        after_bytes, 0,
        "UdpRelayPool RX loop must allocate 0 per-packet bytes for slice-only UdpRxHandler"
    );
    // Regression guard: reverting to per-packet Vec<u8> allocation must trigger the assertion.
    assert!(
        before_allocs >= MEASURED_PKTS,
        "allocating to_vec() handler should record >= 1 alloc/pkt (got {before_allocs} for {MEASURED_PKTS} pkts)"
    );
    assert!(
        before_bytes >= MEASURED_PKTS * PAYLOAD_LEN,
        "allocating to_vec() handler should record >= {PAYLOAD_LEN} B/pkt"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_tun_rx_uninit_and_tx_pool_benchmark() {
    use fletch::inbound::tun::read_fd_uninit;
    use fletch::inbound::tun::stack::VirtualIpDeviceProbe;
    use std::fs::File;
    use std::os::fd::{AsRawFd, FromRawFd};

    println!("\n========== LINUX TUN RX UNINIT & TX PACKETPOOL BENCHMARK ==========");
    for &mtu in &[1500usize, 9000usize] {
        let cap = (mtu + 64).clamp(2048, 65535);
        let payload: Vec<u8> = (0..mtu).map(|i| ((i * 29 + 5) & 0xFF) as u8).collect();

        // --- RX benchmark (socketpair write+read & EWOULDBLOCK) ---
        let mut sv = [-1 as libc::c_int; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                    sv.as_mut_ptr(),
                )
            },
            0
        );
        let tx_file = unsafe { File::from_raw_fd(sv[0]) };
        let rx_file = unsafe { File::from_raw_fd(sv[1]) };

        const RX_ITERS: usize = 20_000;
        let mut pkt = Vec::with_capacity(cap);

        // Baseline RX: resize(cap, 0) + libc::read + truncate(n)
        let t_rx_base = Instant::now();
        for _ in 0..RX_ITERS {
            let w =
                unsafe { libc::write(tx_file.as_raw_fd(), payload.as_ptr().cast(), payload.len()) };
            debug_assert_eq!(w as usize, payload.len());
            pkt.clear();
            pkt.resize(cap, 0);
            let n = unsafe { libc::read(rx_file.as_raw_fd(), pkt.as_mut_ptr().cast(), pkt.len()) };
            debug_assert_eq!(n as usize, payload.len());
            pkt.truncate(n as usize);
            black_box(pkt.as_slice());
        }
        let rx_base_ns = t_rx_base.elapsed().as_nanos() as f64 / RX_ITERS as f64;

        // Optimized RX: read_fd_uninit (spare_capacity_mut + set_len, zero zero-fill)
        let t_rx_opt = Instant::now();
        for _ in 0..RX_ITERS {
            let w =
                unsafe { libc::write(tx_file.as_raw_fd(), payload.as_ptr().cast(), payload.len()) };
            debug_assert_eq!(w as usize, payload.len());
            let n = read_fd_uninit(rx_file.as_raw_fd(), &mut pkt, cap).unwrap();
            debug_assert_eq!(n, payload.len());
            black_box(pkt.as_slice());
        }
        let rx_opt_ns = t_rx_opt.elapsed().as_nanos() as f64 / RX_ITERS as f64;
        assert_eq!(pkt, payload);

        // EWOULDBLOCK comparison (empty non-blocking fd)
        const WB_ITERS: usize = 50_000;
        let t_wb_base = Instant::now();
        for _ in 0..WB_ITERS {
            pkt.clear();
            pkt.resize(cap, 0);
            let rc = unsafe { libc::read(rx_file.as_raw_fd(), pkt.as_mut_ptr().cast(), pkt.len()) };
            debug_assert!(rc < 0);
            black_box(rc);
        }
        let wb_base_ns = t_wb_base.elapsed().as_nanos() as f64 / WB_ITERS as f64;

        let t_wb_opt = Instant::now();
        for _ in 0..WB_ITERS {
            let res = read_fd_uninit(rx_file.as_raw_fd(), &mut pkt, cap);
            debug_assert!(res.is_err());
            black_box(res.is_err());
        }
        let wb_opt_ns = t_wb_opt.elapsed().as_nanos() as f64 / WB_ITERS as f64;

        // --- TX benchmark (unpooled VTx::consume vs PacketPool-backed VTx::consume) ---
        const TX_ITERS: usize = 50_000;
        let (tx_ch1, _rx_ch1) = mpsc::channel(64);
        let mut dev_base = VirtualIpDeviceProbe::new(mtu as u32, TunTxSink::Channel(tx_ch1), None);
        let mut inflight_base = Vec::with_capacity(64);

        let (a0, b0) = alloc_stats();
        let t_tx_base = Instant::now();
        for i in 0..TX_ITERS {
            dev_base.transmit_packet(mtu, |buf| {
                buf[0] = (i & 0xFF) as u8;
                buf[mtu - 1] = 0x55;
            });
            let p = dev_base.pop_tx().unwrap();
            black_box(p.as_slice());
            inflight_base.push(p);
            if inflight_base.len() >= 32 {
                inflight_base.clear();
            }
        }
        inflight_base.clear();
        let tx_base_ns = t_tx_base.elapsed().as_nanos() as f64 / TX_ITERS as f64;
        let (a1, b1) = alloc_stats();
        let tx_base_allocs = a1.saturating_sub(a0);
        let tx_base_bytes = b1.saturating_sub(b0);

        let pool = Arc::new(PacketPool::new(2048));
        let mut seed = Vec::with_capacity(64);
        for _ in 0..64 {
            seed.push(Vec::with_capacity(cap));
        }
        pool.push_batch(&mut seed);
        let (tx_ch2, _rx_ch2) = mpsc::channel(64);
        let mut dev_opt =
            VirtualIpDeviceProbe::new(mtu as u32, TunTxSink::Channel(tx_ch2), Some(pool.clone()));
        let mut rec = Vec::with_capacity(64);

        // Warm-up local free list
        for _ in 0..32 {
            dev_opt.transmit_packet(mtu, |buf| buf[0] = 1);
            rec.push(dev_opt.pop_tx().unwrap());
        }
        pool.push_batch(&mut rec);

        let (a2, b2) = alloc_stats();
        let t_tx_opt = Instant::now();
        for i in 0..TX_ITERS {
            dev_opt.transmit_packet(mtu, |buf| {
                buf[0] = (i & 0xFF) as u8;
                buf[mtu - 1] = 0x55;
            });
            let p = dev_opt.pop_tx().unwrap();
            black_box(p.as_slice());
            rec.push(p);
            if rec.len() >= 32 {
                pool.push_batch(&mut rec);
            }
        }
        pool.push_batch(&mut rec);
        let tx_opt_ns = t_tx_opt.elapsed().as_nanos() as f64 / TX_ITERS as f64;
        let (a3, b3) = alloc_stats();
        let tx_opt_allocs = a3.saturating_sub(a2);
        let tx_opt_bytes = b3.saturating_sub(b2);

        println!(
            "MTU {mtu:4} (cap={cap:4}) | RX: {rx_base_ns:7.1} -> {rx_opt_ns:7.1} ns/pkt | EWOULDBLOCK: {wb_base_ns:6.1} -> {wb_opt_ns:6.1} ns"
        );
        println!(
            "MTU {mtu:4} (cap={cap:4}) | TX: {tx_base_ns:7.1} -> {tx_opt_ns:7.1} ns/pkt | allocs: {tx_base_allocs} ({tx_base_bytes} B) -> {tx_opt_allocs} ({tx_opt_bytes} B)"
        );

        assert!(
            tx_base_allocs >= TX_ITERS,
            "expected baseline TX to allocate at least once per packet"
        );
        assert_eq!(
            tx_opt_allocs, 0,
            "expected zero steady-state TX heap allocations at MTU {mtu}"
        );
        assert_eq!(
            tx_opt_bytes, 0,
            "expected zero steady-state TX heap allocation bytes at MTU {mtu}"
        );
    }
    println!("===================================================================\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_udp_multiplexed_pool_benchmark() {
    use fletch::common::stream::BoxedStream;
    use fletch::config::DnsConfig;
    use fletch::dns::resolver::DnsDetourDialer;
    use fletch::proxy::PacketRelay;
    use hickory_proto::op::{Message, MessageType, OpCode};
    use hickory_proto::rr::rdata::{A, AAAA};
    use hickory_proto::rr::{RData, Record, RecordType as RT};
    use std::collections::HashMap;
    use std::net::Ipv6Addr;
    use std::sync::Weak;
    use tokio::net::UdpSocket;

    init_crypto_provider();

    fn build_wire_reply(req_bytes: &[u8]) -> Vec<u8> {
        let req = Message::from_vec(req_bytes).unwrap();
        let q = req.queries()[0].clone();
        let mut resp = Message::new();
        resp.set_id(req.id());
        resp.set_message_type(MessageType::Response);
        resp.set_op_code(OpCode::Query);
        resp.set_recursion_desired(true);
        resp.set_recursion_available(true);
        resp.add_query(q.clone());
        match q.query_type() {
            RT::A => {
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(198, 51, 100, 10))),
                ));
            }
            RT::AAAA => {
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    60,
                    RData::AAAA(AAAA(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 10))),
                ));
            }
            _ => {}
        }
        resp.to_vec().unwrap()
    }

    const SEQ_DOMAINS: usize = 64;
    const BURST_DOMAINS: usize = 64; // 64 dual-stack = 128 UDP queries

    // ---- 1. Direct UDP: Unpooled (fresh socket per lookup) vs Pooled DnsResolver ----
    let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = udp_srv.local_addr().unwrap();
    let direct_ports = Arc::new(parking_lot::Mutex::new(HashSet::<u16>::new()));
    let direct_ports_srv = direct_ports.clone();
    let srv_stop = CancellationToken::new();
    let srv_stop_c = srv_stop.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let res = tokio::select! {
                biased;
                _ = srv_stop_c.cancelled() => break,
                r = udp_srv.recv_from(&mut buf) => r,
            };
            let Ok((n, peer)) = res else { break };
            direct_ports_srv.lock().insert(peer.port());
            let reply = build_wire_reply(&buf[..n]);
            let _ = udp_srv.send_to(&reply, peer).await;
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let dir_cfg_v4 = DnsConfig {
        enable: true,
        ipv6: false,
        nameserver: vec![format!("udp://{srv_addr}")],
        ..Default::default()
    };
    let dir_resolver_v4 = DnsResolver::new(&dir_cfg_v4, &HashMap::new(), geo.clone(), false);

    // Warm up one lookup before measuring to exclude one-time initialization noise.
    dir_resolver_v4
        .resolve("warmup.direct.bench.test")
        .await
        .unwrap();
    direct_ports.lock().clear();

    // Baseline (unpooled): bump egress generation before each lookup so every query opens a fresh socket.
    let (base_dir_a0, base_dir_b0) = alloc_stats();
    let t_base_dir = Instant::now();
    for i in 0..SEQ_DOMAINS {
        fletch::dns::bump_egress_generation();
        let ips = dir_resolver_v4
            .resolve(&format!("base-{i}.direct.bench.test"))
            .await
            .unwrap();
        black_box(ips);
    }
    let base_dir_dur = t_base_dir.elapsed();
    let (base_dir_a1, base_dir_b1) = alloc_stats();
    let base_dir_ports = direct_ports.lock().len();
    direct_ports.lock().clear();

    // Pooled: reuse one pooled UDP socket across all uncached sequential lookups.
    fletch::dns::bump_egress_generation();
    let (pool_dir_a0, pool_dir_b0) = alloc_stats();
    let t_pool_dir = Instant::now();
    for i in 0..SEQ_DOMAINS {
        let ips = dir_resolver_v4
            .resolve(&format!("pool-{i}.direct.bench.test"))
            .await
            .unwrap();
        black_box(ips);
    }
    let pool_dir_dur = t_pool_dir.elapsed();
    let (pool_dir_a1, pool_dir_b1) = alloc_stats();
    let pool_dir_ports = direct_ports.lock().len();
    direct_ports.lock().clear();

    // Concurrent dual-stack burst (64 domains = 128 A+AAAA queries) on 1 pooled socket.
    let dir_cfg_dual = DnsConfig {
        enable: true,
        ipv6: true,
        nameserver: vec![format!("udp://{srv_addr}")],
        ..Default::default()
    };
    let dir_resolver_dual = DnsResolver::new(&dir_cfg_dual, &HashMap::new(), geo.clone(), false);
    let t_burst_dir = Instant::now();
    {
        let mut hs = Vec::with_capacity(BURST_DOMAINS);
        for i in 0..BURST_DOMAINS {
            let r = dir_resolver_dual.clone();
            hs.push(tokio::spawn(async move {
                let ips = r
                    .resolve(&format!("burst-{i}.direct.bench.test"))
                    .await
                    .unwrap();
                assert_eq!(ips.len(), 2);
            }));
        }
        for h in hs {
            h.await.unwrap();
        }
    }
    let burst_dir_dur = t_burst_dir.elapsed();
    let burst_dir_ports = direct_ports.lock().len();
    srv_stop.cancel();

    // ---- 2. Detoured UDP: Unpooled (fresh relay dial per lookup) vs Pooled DnsResolver ----
    struct BenchDnsRelay {
        tx: mpsc::Sender<(Vec<u8>, TargetAddr)>,
        rx: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
    }
    #[async_trait::async_trait]
    impl PacketRelay for BenchDnsRelay {
        async fn send_to(&self, data: &[u8], target: &TargetAddr) -> anyhow::Result<usize> {
            let reply = build_wire_reply(data);
            self.tx
                .send((reply, target.clone()))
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
    struct BenchDetourDialer {
        dials: AtomicUsize,
        handshake_delay: Duration,
    }
    #[async_trait::async_trait]
    impl DnsDetourDialer for BenchDetourDialer {
        fn resolve_dns_detour(&self, _net: Network, _host: &str, _port: u16) -> Option<String> {
            Some("PROXY".to_string())
        }
        async fn dial_dns_tcp(
            &self,
            _proxy_name: &str,
            _host: &str,
            _port: u16,
        ) -> anyhow::Result<BoxedStream> {
            anyhow::bail!("tcp unused")
        }
        async fn dial_dns_udp(
            &self,
            _proxy: &str,
            _host: &str,
            _port: u16,
        ) -> anyhow::Result<Arc<dyn PacketRelay>> {
            self.dials.fetch_add(1, Ordering::SeqCst);
            if !self.handshake_delay.is_zero() {
                tokio::time::sleep(self.handshake_delay).await;
            }
            let (tx, rx) = mpsc::channel(256);
            Ok(Arc::new(BenchDnsRelay {
                tx,
                rx: tokio::sync::Mutex::new(rx),
            }))
        }
    }

    let det_cfg_v4 = DnsConfig {
        enable: true,
        ipv6: false,
        respect_rules: true,
        nameserver: vec!["udp://1.1.1.1:53".to_string()],
        ..Default::default()
    };
    let det_resolver_v4 = DnsResolver::new(&det_cfg_v4, &HashMap::new(), geo.clone(), false);
    let det_dialer = Arc::new(BenchDetourDialer {
        dials: AtomicUsize::new(0),
        handshake_delay: Duration::from_micros(300),
    });
    det_resolver_v4.set_detour_dialer(Arc::downgrade(&det_dialer) as Weak<dyn DnsDetourDialer>);

    det_resolver_v4
        .resolve("warmup.detour.bench.test")
        .await
        .unwrap();
    det_dialer.dials.store(0, Ordering::SeqCst);

    // Baseline (unpooled): bump egress generation before each lookup so every query dials a fresh relay.
    let (base_det_a0, base_det_b0) = alloc_stats();
    let t_base_det = Instant::now();
    for i in 0..SEQ_DOMAINS {
        fletch::dns::bump_egress_generation();
        let ips = det_resolver_v4
            .resolve(&format!("base-{i}.detour.bench.test"))
            .await
            .unwrap();
        black_box(ips);
    }
    let base_det_dur = t_base_det.elapsed();
    let (base_det_a1, base_det_b1) = alloc_stats();
    let base_det_dials = det_dialer.dials.load(Ordering::SeqCst);
    det_dialer.dials.store(0, Ordering::SeqCst);

    // Pooled: reuse one pooled relay across all uncached sequential lookups.
    fletch::dns::bump_egress_generation();
    let (pool_det_a0, pool_det_b0) = alloc_stats();
    let t_pool_det = Instant::now();
    for i in 0..SEQ_DOMAINS {
        let ips = det_resolver_v4
            .resolve(&format!("pool-{i}.detour.bench.test"))
            .await
            .unwrap();
        black_box(ips);
    }
    let pool_det_dur = t_pool_det.elapsed();
    let (pool_det_a1, pool_det_b1) = alloc_stats();
    let pool_det_dials = det_dialer.dials.load(Ordering::SeqCst);

    // Concurrent dual-stack burst (64 domains = 128 A+AAAA queries) on 1 pooled relay.
    let det_cfg_dual = DnsConfig {
        enable: true,
        ipv6: true,
        respect_rules: true,
        nameserver: vec!["udp://1.1.1.1:53".to_string()],
        ..Default::default()
    };
    let det_resolver_dual = DnsResolver::new(&det_cfg_dual, &HashMap::new(), geo, false);
    let burst_dialer = Arc::new(BenchDetourDialer {
        dials: AtomicUsize::new(0),
        handshake_delay: Duration::from_micros(300),
    });
    det_resolver_dual.set_detour_dialer(Arc::downgrade(&burst_dialer) as Weak<dyn DnsDetourDialer>);
    let t_burst_det = Instant::now();
    {
        let mut hs = Vec::with_capacity(BURST_DOMAINS);
        for i in 0..BURST_DOMAINS {
            let r = det_resolver_dual.clone();
            hs.push(tokio::spawn(async move {
                let ips = r
                    .resolve(&format!("burst-{i}.detour.bench.test"))
                    .await
                    .unwrap();
                assert_eq!(ips.len(), 2);
            }));
        }
        for h in hs {
            h.await.unwrap();
        }
    }
    let burst_det_dur = t_burst_det.elapsed();
    let burst_det_dials = burst_dialer.dials.load(Ordering::SeqCst);

    let base_dir_allocs = base_dir_a1.saturating_sub(base_dir_a0);
    let pool_dir_allocs = pool_dir_a1.saturating_sub(pool_dir_a0);
    let base_dir_bytes = base_dir_b1.saturating_sub(base_dir_b0);
    let pool_dir_bytes = pool_dir_b1.saturating_sub(pool_dir_b0);
    let base_det_allocs = base_det_a1.saturating_sub(base_det_a0);
    let pool_det_allocs = pool_det_a1.saturating_sub(pool_det_a0);
    let base_det_bytes = base_det_b1.saturating_sub(base_det_b0);
    let pool_det_bytes = pool_det_b1.saturating_sub(pool_det_b0);

    println!("\n========== DNS MULTIPLEXED UDP POOL BENCHMARK ({SEQ_DOMAINS} uncached lookups) ==========");
    println!(
        "Direct UDP  [Unpooled] : {:7.2} ms | sockets={base_dir_ports:3} | allocs={base_dir_allocs:5} ({} KiB)",
        base_dir_dur.as_secs_f64() * 1000.0,
        base_dir_bytes / 1024
    );
    println!(
        "Direct UDP  [Pooled]   : {:7.2} ms | sockets={pool_dir_ports:3} | allocs={pool_dir_allocs:5} ({} KiB)",
        pool_dir_dur.as_secs_f64() * 1000.0,
        pool_dir_bytes / 1024
    );
    println!(
        "Direct UDP  [64x Dual] : {:7.2} ms | sockets={burst_dir_ports:3} (128 A+AAAA queries)",
        burst_dir_dur.as_secs_f64() * 1000.0
    );
    println!(
        "Detour UDP  [Unpooled] : {:7.2} ms | dials  ={base_det_dials:3} | allocs={base_det_allocs:5} ({} KiB)",
        base_det_dur.as_secs_f64() * 1000.0,
        base_det_bytes / 1024
    );
    println!(
        "Detour UDP  [Pooled]   : {:7.2} ms | dials  ={pool_det_dials:3} | allocs={pool_det_allocs:5} ({} KiB)",
        pool_det_dur.as_secs_f64() * 1000.0,
        pool_det_bytes / 1024
    );
    println!(
        "Detour UDP  [64x Dual] : {:7.2} ms | dials  ={burst_det_dials:3} (128 A+AAAA queries)",
        burst_det_dur.as_secs_f64() * 1000.0
    );
    println!("=================================================================================\n");

    // Regression assertions: fail immediately if UDP pooling is removed.
    assert_eq!(base_dir_ports, SEQ_DOMAINS);
    assert_eq!(
        pool_dir_ports, 1,
        "direct UDP lookups must reuse exactly 1 pooled socket"
    );
    assert_eq!(
        burst_dir_ports, 1,
        "dual-stack direct UDP burst must reuse exactly 1 pooled socket"
    );
    assert_eq!(base_det_dials, SEQ_DOMAINS);
    assert_eq!(
        pool_det_dials, 1,
        "detoured UDP lookups must invoke dial_dns_udp exactly 1 time"
    );
    assert_eq!(
        burst_det_dials, 1,
        "dual-stack detoured UDP burst must invoke dial_dns_udp exactly 1 time"
    );
    assert!(
        pool_dir_bytes < base_dir_bytes,
        "pooled direct UDP must allocate fewer bytes ({pool_dir_bytes}) than unpooled ({base_dir_bytes})"
    );
    assert!(
        pool_det_bytes < base_det_bytes,
        "pooled detoured UDP must allocate fewer bytes ({pool_det_bytes}) than unpooled ({base_det_bytes})"
    );
    assert!(
        pool_det_dur < base_det_dur,
        "pooled detoured UDP ({pool_det_dur:?}) must be faster than unpooled ({base_det_dur:?})"
    );
}

#[tokio::test]
async fn dns_udp_and_doq_transport_allocation_benchmark() {
    use fletch::config::DnsConfig;
    use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record};
    use quinn::{
        crypto::rustls::QuicServerConfig, Endpoint, EndpointConfig,
        ServerConfig as QuinnServerConfig,
    };
    use std::collections::HashMap;
    use tokio::net::UdpSocket;

    init_crypto_provider();
    const QUERIES: usize = 64;

    fn make_a_reply(req_bytes: &[u8], ip: Ipv4Addr) -> Vec<u8> {
        let req = Message::from_vec(req_bytes).unwrap();
        let q = req.queries()[0].clone();
        let mut resp = Message::new();
        resp.set_id(req.id())
            .set_message_type(MessageType::Response)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true)
            .set_recursion_available(true)
            .set_response_code(ResponseCode::NoError);
        resp.add_query(q.clone());
        resp.add_answer(Record::from_rdata(q.name().clone(), 60, RData::A(A(ip))));
        resp.to_vec().unwrap()
    }

    let stop = CancellationToken::new();

    // 1. Direct UDP loopback server
    let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp_srv.local_addr().unwrap();
    let stop_u = stop.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let res = tokio::select! {
                biased;
                _ = stop_u.cancelled() => break,
                r = udp_srv.recv_from(&mut buf) => r,
            };
            let Ok((n, peer)) = res else { break };
            let reply = make_a_reply(&buf[..n], Ipv4Addr::new(198, 51, 100, 11));
            let _ = udp_srv.send_to(&reply, peer).await;
        }
    });

    // 2. In-process DoQ loopback server
    let (cert, key) = common::generate_self_signed_tls();
    let mut srv_tls = fletch::ring_server_config_builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    srv_tls.alpn_protocols = vec![b"doq".to_vec()];
    let qsrv =
        QuinnServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(srv_tls).unwrap()));
    let quic_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let doq_addr = quic_udp.local_addr().unwrap();
    let ep = Endpoint::new(
        EndpointConfig::default(),
        Some(qsrv),
        quic_udp,
        quinn::default_runtime().unwrap(),
    )
    .unwrap();
    let stop_q = stop.clone();
    tokio::spawn(async move {
        loop {
            let inc = tokio::select! {
                biased;
                _ = stop_q.cancelled() => break,
                opt = ep.accept() => match opt {
                    Some(v) => v,
                    None => break,
                }
            };
            tokio::spawn(async move {
                let Ok(conn) = inc.await else { return };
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
                        assert_eq!((q[0], q[1]), (0, 0));
                        let resp = make_a_reply(&q, Ipv4Addr::new(198, 51, 100, 12));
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

    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));

    let udp_cfg = DnsConfig {
        enable: true,
        ipv6: false,
        nameserver: vec![format!("udp://{udp_addr}")],
        ..Default::default()
    };
    let udp_resolver = DnsResolver::new(&udp_cfg, &HashMap::new(), geo.clone(), false);
    udp_resolver.resolve("warmup.udp.alloc.test").await.unwrap();

    let (udp_a0, udp_b0) = alloc_stats();
    let t_udp = Instant::now();
    for i in 0..QUERIES {
        let ips = udp_resolver
            .resolve(&format!("u-{i}.udp.alloc.test"))
            .await
            .unwrap();
        black_box(ips);
    }
    let udp_dur = t_udp.elapsed();
    let (udp_a1, udp_b1) = alloc_stats();

    let doq_cfg = DnsConfig {
        enable: true,
        ipv6: false,
        nameserver: vec![format!("quic://{doq_addr}#skip-cert-verify=true")],
        ..Default::default()
    };
    let doq_resolver = DnsResolver::new(&doq_cfg, &HashMap::new(), geo, false);
    doq_resolver.resolve("warmup.doq.alloc.test").await.unwrap();

    let (doq_a0, doq_b0) = alloc_stats();
    let t_doq = Instant::now();
    for i in 0..QUERIES {
        let ips = doq_resolver
            .resolve(&format!("q-{i}.doq.alloc.test"))
            .await
            .unwrap();
        black_box(ips);
    }
    let doq_dur = t_doq.elapsed();
    let (doq_a1, doq_b1) = alloc_stats();

    let udp_allocs = udp_a1 - udp_a0;
    let udp_bytes = udp_b1 - udp_b0;
    let doq_allocs = doq_a1 - doq_a0;
    let doq_bytes = doq_b1 - doq_b0;

    println!(
        "\n========== DNS UDP vs DoQ TRANSPORT ALLOCATION BENCHMARK ({QUERIES} uncached lookups) =========="
    );
    println!(
        "UDP Mux [Pooled] : {:7.2} ms | allocs={udp_allocs:5} ({} KiB, {:.1} allocs/query)",
        udp_dur.as_secs_f64() * 1000.0,
        udp_bytes / 1024,
        udp_allocs as f64 / QUERIES as f64
    );
    println!(
        "DoQ     [Pooled] : {:7.2} ms | allocs={doq_allocs:5} ({} KiB, {:.1} allocs/query)",
        doq_dur.as_secs_f64() * 1000.0,
        doq_bytes / 1024,
        doq_allocs as f64 / QUERIES as f64
    );
    println!(
        "========================================================================================\n"
    );

    assert!(udp_allocs > 0 && doq_allocs > 0);
    stop.cancel();
}

#[cfg(feature = "server")]
#[tokio::test]
#[ignore]
async fn benchmark_framed_udp_relays() {
    use fletch::common::stream::BoxedStream;
    use fletch::config::ListenerConfig;
    use fletch::inbound::server::{run_server_udp_stream, ServerUdpStreamMode};
    use fletch::proxy::outbound::{
        FramedStreamUdpRelay, PerTargetStreamUdpRelay, SubstreamDialer, UdpStreamCodec,
    };
    use fletch::proxy::PacketRelay;
    use tokio::net::{TcpStream, UdpSocket};

    init_crypto_provider();

    // Local UDP echo server
    let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_sock.local_addr().unwrap();
    let echo_cancel = CancellationToken::new();
    let echo_cancel_c = echo_cancel.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                biased;
                _ = echo_cancel_c.cancelled() => break,
                r = echo_sock.recv_from(&mut buf) => {
                    let Ok((n, peer)) = r else { break };
                    let _ = echo_sock.send_to(&buf[..n], peer).await;
                }
            }
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml(
        r#"
mode: rule
log-level: silent
rules:
  - MATCH,DIRECT
"#,
    )
    .unwrap();
    let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
    let target = TargetAddr::Ip(echo_addr);
    let lcfg: ListenerConfig = serde_yaml::from_str(
        r#"
name: bench-udp
type: trojan
port: 0
udp: true
block-private-egress: false
"#,
    )
    .unwrap();

    const WARMUP_BURSTS: usize = 20;
    const MEASURED_BURSTS: usize = 250;
    const BURST_SIZE: usize = 16;
    const TOTAL_PKTS: usize = MEASURED_BURSTS * BURST_SIZE;
    let payload = [0x5Au8; 256];

    async fn bench_case(
        name: &str,
        relay: Arc<dyn PacketRelay>,
        target: &TargetAddr,
        payload: &[u8],
        server_task: tokio::task::JoinHandle<()>,
        cancel: CancellationToken,
    ) {
        let mut rbuf = [0u8; 2048];

        // Prime the server-side UDP session before sending pipelined bursts
        relay.send_to(payload, target).await.unwrap();
        let (n, _) = relay.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(n, payload.len());

        // Warmup
        for _ in 0..WARMUP_BURSTS {
            for _ in 0..BURST_SIZE {
                relay.send_to(payload, target).await.unwrap();
            }
            for _ in 0..BURST_SIZE {
                let (n, _) = relay.recv_from(&mut rbuf).await.unwrap();
                debug_assert_eq!(n, payload.len());
            }
        }

        let (a0, b0) = alloc_stats();
        let t0 = Instant::now();
        for _ in 0..MEASURED_BURSTS {
            for _ in 0..BURST_SIZE {
                relay.send_to(payload, target).await.unwrap();
            }
            for _ in 0..BURST_SIZE {
                let (n, _) = relay.recv_from(&mut rbuf).await.unwrap();
                debug_assert_eq!(n, payload.len());
            }
        }
        let elapsed = t0.elapsed();
        let (a1, b1) = alloc_stats();
        let pps = TOTAL_PKTS as f64 / elapsed.as_secs_f64();
        let us_per_pkt = elapsed.as_secs_f64() * 1_000_000.0 / TOTAL_PKTS as f64;
        let allocs_per_pkt = a1.saturating_sub(a0) as f64 / TOTAL_PKTS as f64;
        let bytes_per_pkt = b1.saturating_sub(b0) as f64 / TOTAL_PKTS as f64;
        println!(
            "{name:<18} : {pps:9.0} pkt/s | {us_per_pkt:7.2} us/pkt | {allocs_per_pkt:5.2} allocs/pkt | {bytes_per_pkt:7.1} B/pkt"
        );

        drop(relay);
        cancel.cancel();
        let _ = server_task.await;
    }

    async fn loopback_pair() -> (BoxedStream, BoxedStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let _ = s.set_nodelay(true);
            s
        });
        let cli = TcpStream::connect(addr).await.unwrap();
        let _ = cli.set_nodelay(true);
        let srv = accept.await.unwrap();
        (Box::new(cli), Box::new(srv))
    }

    println!(
        "\n========== FRAMED UDP RELAY BENCHMARK ({TOTAL_PKTS} pkts, burst={BURST_SIZE}, payload={}B) ==========",
        payload.len()
    );

    // 1. Trojan UDP
    {
        let (cli, srv) = loopback_pair().await;
        let cancel = CancellationToken::new();
        let peer: SocketAddr = "127.0.0.1:50001".parse().unwrap();
        let tun_c = tun.clone();
        let lcfg_c = lcfg.clone();
        let cancel_c = cancel.clone();
        let srv_task = tokio::spawn(async move {
            let _ = run_server_udp_stream(
                srv,
                ServerUdpStreamMode::Trojan,
                "Trojan",
                peer,
                None,
                lcfg_c,
                tun_c,
                cancel_c,
            )
            .await;
        });
        let relay: Arc<dyn PacketRelay> =
            Arc::new(FramedStreamUdpRelay::spawn(cli, UdpStreamCodec::Trojan));
        bench_case("Trojan UDP", relay, &target, &payload, srv_task, cancel).await;
    }

    // 2. VLESS standard UDP
    {
        let (cli, srv) = loopback_pair().await;
        let cancel = CancellationToken::new();
        let peer: SocketAddr = "127.0.0.1:50002".parse().unwrap();
        let tun_c = tun.clone();
        let lcfg_c = lcfg.clone();
        let cancel_c = cancel.clone();
        let tgt_c = target.clone();
        let srv_task = tokio::spawn(async move {
            let _ = run_server_udp_stream(
                srv,
                ServerUdpStreamMode::VlessStd(tgt_c),
                "Vless",
                peer,
                None,
                lcfg_c,
                tun_c,
                cancel_c,
            )
            .await;
        });
        let dialer: SubstreamDialer<BoxedStream> =
            Box::new(|_| Box::pin(async { anyhow::bail!("unexpected extra dial") }));
        let relay: Arc<dyn PacketRelay> = Arc::new(PerTargetStreamUdpRelay::new_with_initial(
            dialer,
            target.clone(),
            cli,
            true,
            u16::MAX as usize,
            "VLESS",
        ));
        bench_case("VLESS std UDP", relay, &target, &payload, srv_task, cancel).await;
    }

    // 3. AnyTLS UoT
    {
        let (cli, srv) = loopback_pair().await;
        let cancel = CancellationToken::new();
        let peer: SocketAddr = "127.0.0.1:50003".parse().unwrap();
        let tun_c = tun.clone();
        let lcfg_c = lcfg.clone();
        let cancel_c = cancel.clone();
        let srv_task = tokio::spawn(async move {
            let _ = run_server_udp_stream(
                srv,
                ServerUdpStreamMode::AnyTlsUot(None),
                "AnyTLS",
                peer,
                None,
                lcfg_c,
                tun_c,
                cancel_c,
            )
            .await;
        });
        let relay: Arc<dyn PacketRelay> =
            Arc::new(FramedStreamUdpRelay::spawn(cli, UdpStreamCodec::AnyTlsUot));
        bench_case("AnyTLS UoT", relay, &target, &payload, srv_task, cancel).await;
    }

    println!("==========================================================================================\n");
    echo_cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn bench_vless_xudp_write_batching() {
    use fletch::common::stream::BoxedStream;
    use fletch::config::ListenerConfig;
    use fletch::inbound::server::vless::handle_vless_xudp;
    use fletch::proxy::outbound::XudpStreamRelay;
    use fletch::proxy::PacketRelay;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::{TcpStream, UdpSocket};

    #[derive(Clone, Default)]
    struct IoCounts {
        writes: Arc<AtomicUsize>,
        flushes: Arc<AtomicUsize>,
    }

    impl IoCounts {
        fn reset(&self) {
            self.writes.store(0, Ordering::SeqCst);
            self.flushes.store(0, Ordering::SeqCst);
        }
    }

    struct CountingTcp {
        inner: TcpStream,
        counts: IoCounts,
    }

    impl AsyncRead for CountingTcp {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for CountingTcp {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = poll {
                if n > 0 {
                    self.counts.writes.fetch_add(1, Ordering::SeqCst);
                }
            }
            poll
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let poll = Pin::new(&mut self.inner).poll_flush(cx);
            if matches!(poll, Poll::Ready(Ok(()))) {
                self.counts.flushes.fetch_add(1, Ordering::SeqCst);
            }
            poll
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    async fn counting_loopback_pair() -> (BoxedStream, IoCounts, BoxedStream, IoCounts) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let _ = s.set_nodelay(true);
            s
        });
        let cli = TcpStream::connect(addr).await.unwrap();
        let _ = cli.set_nodelay(true);
        let srv = accept.await.unwrap();
        let cli_counts = IoCounts::default();
        let srv_counts = IoCounts::default();
        (
            Box::new(CountingTcp {
                inner: cli,
                counts: cli_counts.clone(),
            }),
            cli_counts,
            Box::new(CountingTcp {
                inner: srv,
                counts: srv_counts.clone(),
            }),
            srv_counts,
        )
    }

    let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_sock.local_addr().unwrap();
    let echo_cancel = CancellationToken::new();
    let echo_cancel_c = echo_cancel.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                biased;
                _ = echo_cancel_c.cancelled() => break,
                r = echo_sock.recv_from(&mut buf) => {
                    let Ok((n, peer)) = r else { break };
                    let _ = echo_sock.send_to(&buf[..n], peer).await;
                }
            }
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml(
        r#"
mode: rule
log-level: silent
rules:
  - MATCH,DIRECT
"#,
    )
    .unwrap();
    let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
    let target = TargetAddr::Ip(echo_addr);
    let lcfg: ListenerConfig = serde_yaml::from_str(
        r#"
name: bench-xudp
type: vless
port: 0
udp: true
block-private-egress: false
"#,
    )
    .unwrap();

    const WARMUP_BURSTS: usize = 20;
    const MEASURED_BURSTS: usize = 625;
    const BURST_SIZE: usize = 16;
    const TOTAL_PKTS: usize = MEASURED_BURSTS * BURST_SIZE; // 10,000 datagrams
    let payload = [0x5Au8; 256];

    println!(
        "\n========== VLESS XUDP WRITE BATCHING BENCHMARK ({TOTAL_PKTS} pkts, burst={BURST_SIZE}, payload={}B) ==========",
        payload.len()
    );

    // 1. Single-sender end-to-end (client XudpStreamRelay + server handle_vless_xudp)
    {
        let (cli, cli_counts, srv, srv_counts) = counting_loopback_pair().await;
        let cancel = CancellationToken::new();
        let peer: SocketAddr = "127.0.0.1:50010".parse().unwrap();
        let srv_task = tokio::spawn(handle_vless_xudp(
            srv,
            peer,
            "bench".to_string(),
            false,
            lcfg.clone(),
            tun.clone(),
            cancel.clone(),
        ));
        let relay: Arc<dyn PacketRelay> =
            Arc::new(XudpStreamRelay::new(cli, target.clone(), false));

        let mut rbuf = [0u8; 2048];
        relay.send_to(&payload, &target).await.unwrap();
        let (n, _) = relay.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(n, payload.len());

        for _ in 0..WARMUP_BURSTS {
            for _ in 0..BURST_SIZE {
                relay.send_to(&payload, &target).await.unwrap();
            }
            for _ in 0..BURST_SIZE {
                let (n, _) = relay.recv_from(&mut rbuf).await.unwrap();
                debug_assert_eq!(n, payload.len());
            }
        }

        cli_counts.reset();
        srv_counts.reset();
        let (a0, b0) = alloc_stats();
        let t0 = Instant::now();
        for _ in 0..MEASURED_BURSTS {
            for _ in 0..BURST_SIZE {
                relay.send_to(&payload, &target).await.unwrap();
            }
            for _ in 0..BURST_SIZE {
                let (n, _) = relay.recv_from(&mut rbuf).await.unwrap();
                debug_assert_eq!(n, payload.len());
            }
        }
        let elapsed = t0.elapsed();
        let (a1, b1) = alloc_stats();
        let pps = TOTAL_PKTS as f64 / elapsed.as_secs_f64();
        let cli_w = cli_counts.writes.load(Ordering::SeqCst);
        let cli_f = cli_counts.flushes.load(Ordering::SeqCst);
        let srv_w = srv_counts.writes.load(Ordering::SeqCst);
        let srv_f = srv_counts.flushes.load(Ordering::SeqCst);
        let allocs_per_pkt = a1.saturating_sub(a0) as f64 / TOTAL_PKTS as f64;
        let bytes_per_pkt = b1.saturating_sub(b0) as f64 / TOTAL_PKTS as f64;
        println!(
            "XUDP 1-sender e2e  : {pps:9.0} pkt/s | cli_writes={cli_w} cli_flushes={cli_f} | srv_writes={srv_w} srv_flushes={srv_f} | {allocs_per_pkt:5.2} allocs/pkt | {bytes_per_pkt:7.1} B/pkt"
        );

        drop(relay);
        cancel.cancel();
        let _ = srv_task.await;
    }

    // 2. Multi-sender (4 concurrent tasks) client XUDP write burst (10,000 datagrams)
    {
        let (cli, cli_counts, mut srv, _srv_counts) = counting_loopback_pair().await;
        let relay = Arc::new(XudpStreamRelay::new(cli, target.clone(), false));

        // Drain server side and count decoded XUDP frames
        let drain_task = tokio::spawn(async move {
            use bytes::Buf;
            let mut buf = BytesMut::with_capacity(64 * 1024);
            let mut frames = 0usize;
            while frames < TOTAL_PKTS {
                loop {
                    if buf.len() < 2 {
                        break;
                    }
                    let ml = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                    if buf.len() < 4 + ml {
                        break;
                    }
                    let pl = u16::from_be_bytes([buf[2 + ml], buf[3 + ml]]) as usize;
                    if buf.len() < 4 + ml + pl {
                        break;
                    }
                    buf.advance(4 + ml + pl);
                    frames += 1;
                }
                if frames < TOTAL_PKTS {
                    buf.reserve(16 * 1024);
                    let n = srv.read_buf(&mut buf).await.unwrap();
                    assert!(n > 0, "unexpected EOF at frame {frames}");
                }
            }
            frames
        });

        cli_counts.reset();
        let t0 = Instant::now();
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let r = relay.clone();
            let t = target.clone();
            tasks.push(tokio::spawn(async move {
                for _ in 0..(TOTAL_PKTS / 4) {
                    r.send_to(&payload, &t).await.unwrap();
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let decoded = drain_task.await.unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(decoded, TOTAL_PKTS);
        let pps = TOTAL_PKTS as f64 / elapsed.as_secs_f64();
        let cli_w = cli_counts.writes.load(Ordering::SeqCst);
        let cli_f = cli_counts.flushes.load(Ordering::SeqCst);
        println!("XUDP 4-sender tx   : {pps:9.0} pkt/s | cli_writes={cli_w} cli_flushes={cli_f}");
    }

    println!("==========================================================================================\n");
    echo_cancel.cancel();
}

#[test]
#[ignore]
fn bench_geodata_cold_miss_singleflight_and_prewarm() {
    use tokio::sync::Barrier;

    let tmp = tempfile::tempdir().unwrap();

    // Build realistic multi-megabyte legacy geosite.dat and geoip.dat with target categories near EOF
    let mut gs_entries: Vec<(String, Vec<(u64, String)>)> = Vec::new();
    for i in 0..200usize {
        let domains: Vec<(u64, String)> = (0..300usize)
            .map(|j| (2u64, format!("d{j}.filler-cat-{i}.example.net")))
            .collect();
        gs_entries.push((format!("filler-{i}"), domains));
    }
    let target_domains: Vec<(u64, String)> = (0..3000usize)
        .map(|j| {
            if j == 0 {
                (2u64, "google.com".to_string())
            } else {
                (2u64, format!("svc{j}.google-bench.example"))
            }
        })
        .collect();
    gs_entries.push(("google".to_string(), target_domains));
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
    let gs_bytes = build_geosite_dat(&gs_slice);
    std::fs::write(tmp.path().join("geosite.dat"), &gs_bytes).unwrap();

    let mut gi_entries: Vec<(String, Vec<IpNet>)> = Vec::new();
    for i in 0..160usize {
        let a = 11 + (i / 4) as u8;
        let b_base = ((i % 4) * 60) as u8;
        let cidrs: Vec<IpNet> = (0..60u8)
            .map(|j| {
                IpNet::V4(ipnet::Ipv4Net::new(Ipv4Addr::new(a, b_base + j, 0, 0), 24).unwrap())
            })
            .collect();
        gi_entries.push((format!("f{i:03}"), cidrs));
    }
    let mut cn_cidrs: Vec<IpNet> = Vec::with_capacity(2049);
    for a in 0..8u8 {
        for b in 0..255u8 {
            cn_cidrs.push(IpNet::V4(
                ipnet::Ipv4Net::new(Ipv4Addr::new(1 + a, b, 0, 0), 24).unwrap(),
            ));
        }
    }
    cn_cidrs.push("223.5.5.0/24".parse().unwrap());
    gi_entries.push(("CN".to_string(), cn_cidrs));
    let gi_slice: Vec<(&str, &[IpNet], bool)> = gi_entries
        .iter()
        .map(|(cat, cidrs)| (cat.as_str(), cidrs.as_slice(), false))
        .collect();
    let gi_bytes = build_geoip_dat(&gi_slice);
    std::fs::write(tmp.path().join("geoip.dat"), &gi_bytes).unwrap();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();

    println!(
        "\n==================== Geodata 64-Task Cold-Miss & Startup Prewarm Benchmark ===================="
    );
    println!(
        "  Fixture sizes: geosite.dat = {} KB, geoip.dat = {} KB",
        gs_bytes.len() / 1024,
        gi_bytes.len() / 1024
    );

    // Scenario A: 64 concurrent ad-hoc cold-miss routing + DNS/FakeIP lookups on unprewarmed GeoDatabase
    rt.block_on(async {
        let geo = Arc::new(GeoDatabase::open(tmp.path()));
        let engine = Arc::new(RuleEngine::compile(
            &[
                "GEOSITE,google,PROXY".to_string(),
                "GEOIP,CN,DIRECT".to_string(),
                "MATCH,FINAL".to_string(),
            ],
            geo.clone(),
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_p = stop.clone();
        let probe = tokio::spawn(async move {
            let mut lags_us = Vec::with_capacity(2048);
            let mut iv = tokio::time::interval(Duration::from_millis(1));
            iv.tick().await;
            let mut last = Instant::now();
            while !stop_p.load(Ordering::Relaxed) {
                iv.tick().await;
                let now = Instant::now();
                let lag = now.duration_since(last).saturating_sub(Duration::from_millis(1));
                lags_us.push(lag.as_micros() as u64);
                last = now;
            }
            lags_us
        });

        let barrier = Arc::new(Barrier::new(64));
        let t_wall = Instant::now();
        let mut handles = Vec::with_capacity(64);
        for i in 0..64usize {
            let b = barrier.clone();
            let eng = engine.clone();
            let g = geo.clone();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let t0 = Instant::now();
                if i % 2 == 0 {
                    let meta = Metadata::from_target(
                        Network::Tcp,
                        "socks",
                        None,
                        TargetAddr::Domain("www.google.com".to_string(), 443),
                    );
                    let (act, _, _) = eng.match_rule_sync(&meta, None);
                    assert_eq!(act, "PROXY");
                } else {
                    let mut meta = Metadata::from_target(
                        Network::Tcp,
                        "socks",
                        None,
                        TargetAddr::Ip(SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
                            443,
                        )),
                    );
                    meta.dst_ip = Some(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)));
                    let (act, _, _) = eng.match_rule_sync(&meta, None);
                    assert_eq!(act, "DIRECT");
                    assert!(g.match_geosite("google", "mail.google.com"));
                }
                t0.elapsed().as_micros() as u64
            }));
        }
        let mut lats = Vec::with_capacity(64);
        for h in handles {
            lats.push(h.await.unwrap());
        }
        let wall_ms = t_wall.elapsed().as_secs_f64() * 1000.0;
        stop.store(true, Ordering::Relaxed);
        let mut lags = probe.await.unwrap();
        lats.sort_unstable();
        lags.sort_unstable();
        let p50 = percentile_us(&lats, 0.50);
        let p99 = percentile_us(&lats, 0.99);
        let max_lat_ms = lats.last().copied().unwrap_or(0) as f64 / 1000.0;
        let poll_p99 = percentile_us(&lags, 0.99);
        let poll_max_ms = lags.last().copied().unwrap_or(0) as f64 / 1000.0;
        let scans = geo.dat_scan_count();
        let compiles = geo.dat_compile_count();
        println!(
            "  [A] 64 concurrent ad-hoc cold misses: wall={wall_ms:.2}ms p50={p50:.3}ms p99={p99:.3}ms max={max_lat_ms:.3}ms | worker poll_delay p99={poll_p99:.3}ms max={poll_max_ms:.3}ms | scans={scans} compiles={compiles}"
        );
        assert_eq!(scans, 2, "singleflight must scan each .dat file exactly once");
        assert_eq!(
            compiles, 2,
            "singleflight must compile each category exactly once"
        );
    });

    // Scenario B: 64 concurrent lookups after Tunnel::from_config startup binding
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
    "geosite:google": 8.8.8.8
  fake-ip-filter:
    - "geosite:google"
rules:
  - GEOSITE,google,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,DIRECT
"#;
    let cfg = parse_and_validate_yaml(yaml).unwrap();
    let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
    rt.block_on(async {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_p = stop.clone();
        let probe = tokio::spawn(async move {
            let mut lags_us = Vec::with_capacity(2048);
            let mut iv = tokio::time::interval(Duration::from_millis(1));
            iv.tick().await;
            let mut last = Instant::now();
            while !stop_p.load(Ordering::Relaxed) {
                iv.tick().await;
                let now = Instant::now();
                let lag = now.duration_since(last).saturating_sub(Duration::from_millis(1));
                lags_us.push(lag.as_micros() as u64);
                last = now;
            }
            lags_us
        });

        let scans_before = tun.geo.dat_scan_count();
        let barrier = Arc::new(Barrier::new(64));
        let t_wall = Instant::now();
        let mut handles = Vec::with_capacity(64);
        for i in 0..64usize {
            let b = barrier.clone();
            let t = tun.clone();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let t0 = Instant::now();
                let snap = t.routing_snapshot();
                if i % 2 == 0 {
                    let meta = Metadata::from_target(
                        Network::Tcp,
                        "socks",
                        None,
                        TargetAddr::Domain("www.google.com".to_string(), 443),
                    );
                    let (act, _, _) = snap.rules.match_rule_sync(&meta, None);
                    assert_eq!(act, "DIRECT");
                } else {
                    let mut meta = Metadata::from_target(
                        Network::Tcp,
                        "socks",
                        None,
                        TargetAddr::Ip(SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
                            443,
                        )),
                    );
                    meta.dst_ip = Some(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)));
                    let (act, _, _) = snap.rules.match_rule_sync(&meta, None);
                    assert_eq!(act, "DIRECT");
                }
                t0.elapsed().as_micros() as u64
            }));
        }
        let mut lats = Vec::with_capacity(64);
        for h in handles {
            lats.push(h.await.unwrap());
        }
        let wall_ms = t_wall.elapsed().as_secs_f64() * 1000.0;
        stop.store(true, Ordering::Relaxed);
        let mut lags = probe.await.unwrap();
        lats.sort_unstable();
        lags.sort_unstable();
        let p50 = percentile_us(&lats, 0.50);
        let p99 = percentile_us(&lats, 0.99);
        let max_lat_ms = lats.last().copied().unwrap_or(0) as f64 / 1000.0;
        let poll_p99 = percentile_us(&lags, 0.99);
        let poll_max_ms = lags.last().copied().unwrap_or(0) as f64 / 1000.0;
        let extra_scans = tun.geo.dat_scan_count() - scans_before;
        println!(
            "  [B] 64 concurrent post-Tunnel::from_config lookups: wall={wall_ms:.2}ms p50={p50:.3}ms p99={p99:.3}ms max={max_lat_ms:.3}ms | worker poll_delay p99={poll_p99:.3}ms max={poll_max_ms:.3}ms | hot_path_scans={extra_scans}"
        );
        assert_eq!(
            extra_scans, 0,
            "prewarmed bound categories must perform zero hot-path .dat scans"
        );
    });
    println!("==========================================================================================\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn bench_tuic_quic_stream_udp_throughput_and_latency() {
    use fletch::config::{ListenerConfig, ProxyConfig};
    use fletch::inbound::server::tuic::start_tuic_listener;
    use fletch::proxy::outbound::tuic::TuicOutbound;
    use fletch::proxy::OutboundHandler;

    init_crypto_provider();

    // Local UDP echo responder
    let echo_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let echo_addr = echo_sock.local_addr().unwrap();
    let echo_cancel = CancellationToken::new();
    {
        let (sock, stop) = (echo_sock.clone(), echo_cancel.clone());
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                tokio::select! {
                    _ = stop.cancelled() => break,
                    res = sock.recv_from(&mut buf) => match res {
                        Ok((n, peer)) => {
                            let _ = sock.send_to(&buf[..n], peer).await;
                        }
                        Err(_) => break,
                    }
                }
            }
        });
    }

    // Reserve a free UDP port for the TUIC listener
    let tuic_port = {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap().port()
    };

    let tmp = tempfile::tempdir().unwrap();
    let tun_cfg = parse_and_validate_yaml(
        r#"
mode: rule
log-level: silent
rules:
  - MATCH,DIRECT
"#,
    )
    .unwrap();
    let tun = Tunnel::from_config(tun_cfg, tmp.path()).unwrap();

    let uid = uuid::Uuid::new_v4();
    let lcfg: ListenerConfig = serde_yaml::from_str(&format!(
        r#"
name: bench-tuic
type: tuic
listen: 127.0.0.1
port: {tuic_port}
self-signed: true
udp: true
block-private-egress: false
users:
  "{uid}": bench-tuic-secret
"#
    ))
    .unwrap();

    let srv_cancel = CancellationToken::new();
    start_tuic_listener(
        SocketAddr::from(([127, 0, 0, 1], tuic_port)),
        lcfg,
        tmp.path(),
        tun,
        srv_cancel.clone(),
    )
    .await
    .unwrap();

    let pcfg: ProxyConfig = serde_yaml::from_str(&format!(
        r#"
name: bench-tuic-client
type: tuic
server: 127.0.0.1
port: {tuic_port}
uuid: "{uid}"
password: bench-tuic-secret
skip-cert-verify: true
udp-relay-mode: quic
udp: true
"#
    ))
    .unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let dns = DnsResolver::new(&Default::default(), &Default::default(), geo, false);
    let ob = TuicOutbound::from_config(&pcfg, dns).unwrap();
    let target = TargetAddr::Ip(echo_addr);
    let dial_meta = Metadata::from_target(Network::Udp, "bench", None, target.clone());

    const ASSOCS: usize = 8;
    const WARMUP_BURSTS: usize = 10;
    const MEASURED_BURSTS: usize = 250;
    const BURST_SIZE: usize = 5;
    const TOTAL_PKTS: usize = ASSOCS * MEASURED_BURSTS * BURST_SIZE;
    const PAYLOAD_LEN: usize = 256;

    // Dial all associations and prime each one
    let mut relays = Vec::with_capacity(ASSOCS);
    for _ in 0..ASSOCS {
        let dialed = ob.dial_udp(&dial_meta).await.unwrap();
        let relay = dialed.conn;
        let mut rbuf = [0u8; 2048];
        relay
            .send_to(&[0x42u8; PAYLOAD_LEN], &target)
            .await
            .unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), relay.recv_from(&mut rbuf))
            .await
            .expect("TUIC prime recv timeout")
            .unwrap();
        assert_eq!(n, PAYLOAD_LEN);
        relays.push(relay);
    }

    // Warmup
    let mut warm_tasks = Vec::with_capacity(ASSOCS);
    for relay in &relays {
        let r = relay.clone();
        let tgt = target.clone();
        warm_tasks.push(tokio::spawn(async move {
            let pkt = [0x55u8; PAYLOAD_LEN];
            let mut rbuf = [0u8; 2048];
            for _ in 0..WARMUP_BURSTS {
                for _ in 0..BURST_SIZE {
                    r.send_to(&pkt, &tgt).await.unwrap();
                }
                for _ in 0..BURST_SIZE {
                    let (n, _) =
                        tokio::time::timeout(Duration::from_secs(5), r.recv_from(&mut rbuf))
                            .await
                            .expect("TUIC warmup recv timeout")
                            .unwrap();
                    debug_assert_eq!(n, PAYLOAD_LEN);
                }
            }
        }));
    }
    for t in warm_tasks {
        t.await.unwrap();
    }

    // Measured run: 10,000 packets across 8 associations
    let (a0, b0) = alloc_stats();
    let wall_t0 = Instant::now();
    let mut tasks = Vec::with_capacity(ASSOCS);
    for relay in &relays {
        let r = relay.clone();
        let tgt = target.clone();
        tasks.push(tokio::spawn(async move {
            let mut pkt = [0x77u8; PAYLOAD_LEN];
            let mut rbuf = [0u8; 2048];
            let mut lats = Vec::with_capacity(MEASURED_BURSTS * BURST_SIZE);
            let mut send_times = [Instant::now(); BURST_SIZE];
            for burst in 0..MEASURED_BURSTS {
                for (slot, st) in send_times.iter_mut().enumerate() {
                    let seq = ((burst * BURST_SIZE + slot) as u32).to_be_bytes();
                    pkt[..4].copy_from_slice(&seq);
                    pkt[4] = slot as u8;
                    *st = Instant::now();
                    r.send_to(&pkt, &tgt).await.unwrap();
                }
                for _ in 0..BURST_SIZE {
                    let (n, _) =
                        tokio::time::timeout(Duration::from_secs(5), r.recv_from(&mut rbuf))
                            .await
                            .expect("TUIC bench recv timeout")
                            .unwrap();
                    debug_assert_eq!(n, PAYLOAD_LEN);
                    let slot = (rbuf[4] as usize).min(BURST_SIZE - 1);
                    lats.push(send_times[slot].elapsed().as_micros() as u64);
                }
            }
            lats
        }));
    }

    let mut all_lats = Vec::with_capacity(TOTAL_PKTS);
    for t in tasks {
        all_lats.extend(t.await.unwrap());
    }
    let elapsed = wall_t0.elapsed();
    let (a1, b1) = alloc_stats();

    all_lats.sort_unstable();
    let p50_us = percentile_us(&all_lats, 0.50);
    let p95_us = percentile_us(&all_lats, 0.95);
    let p99_us = percentile_us(&all_lats, 0.99);
    let pps = TOTAL_PKTS as f64 / elapsed.as_secs_f64();
    let us_per_pkt = elapsed.as_secs_f64() * 1_000_000.0 / TOTAL_PKTS as f64;
    let allocs_per_pkt = a1.saturating_sub(a0) as f64 / TOTAL_PKTS as f64;
    let bytes_per_pkt = b1.saturating_sub(b0) as f64 / TOTAL_PKTS as f64;

    println!(
        "\n========== TUIC v5 QUIC-STREAM UDP BENCHMARK ({TOTAL_PKTS} pkts, {ASSOCS} assocs, burst={BURST_SIZE}, payload={PAYLOAD_LEN}B) =========="
    );
    println!(
        "elapsed={:.3}s | throughput={pps:.0} pkt/s | {us_per_pkt:.2} us/pkt | p50={p50_us:.3}ms p95={p95_us:.3}ms p99={p99_us:.3}ms | {allocs_per_pkt:.2} allocs/pkt | {bytes_per_pkt:.1} B/pkt",
        elapsed.as_secs_f64()
    );
    println!("==========================================================================================\n");

    drop(relays);
    srv_cancel.cancel();
    echo_cancel.cancel();
}

// ---- Salamander QUIC obfuscation: GSO batch send path (allocations + ns/op) ----
#[test]
fn salamander_gso_send_path_allocations_benchmark() {
    use fletch::proxy::outbound::SalamanderUdpSocket;
    use quinn::udp::{RecvMeta, Transmit};
    use quinn::{AsyncUdpSocket, UdpPoller};
    use std::io::IoSliceMut;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    #[derive(Debug)]
    struct ReadyPoller;
    impl UdpPoller for ReadyPoller {
        fn poll_writable(self: Pin<&mut Self>, _: &mut Context) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    #[derive(Debug)]
    struct NullUdp(AtomicUsize);
    impl AsyncUdpSocket for NullUdp {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(ReadyPoller)
        }
        fn try_send(&self, t: &Transmit) -> std::io::Result<()> {
            black_box(t.contents);
            self.0.fetch_add(t.contents.len(), Ordering::Relaxed);
            Ok(())
        }
        fn poll_recv(
            &self,
            _: &mut Context,
            _: &mut [IoSliceMut<'_>],
            _: &mut [RecvMeta],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Pending
        }
        fn local_addr(&self) -> std::io::Result<SocketAddr> {
            Ok("127.0.0.1:0".parse().unwrap())
        }
        fn max_transmit_segments(&self) -> usize {
            10
        }
    }

    let inner = Arc::new(NullUdp(AtomicUsize::new(0)));
    let sal = SalamanderUdpSocket::new(inner.clone(), b"bench-salamander".to_vec());
    let dst: SocketAddr = "127.0.0.1:443".parse().unwrap();
    // (label, payload bytes, GSO segment size)
    let cases = [
        ("1x1200B single", 1200usize, None),
        ("3x1200B GSO", 3 * 1200, Some(1200usize)),
        ("10x1452B GSO", 10 * 1452, Some(1452usize)),
    ];
    let mut report = String::from("[Salamander GSO send path]");
    let mut rows = Vec::with_capacity(cases.len());
    for (label, len, seg) in cases {
        let payload = vec![0xA5u8; len];
        let tx = Transmit {
            destination: dst,
            ecn: None,
            contents: &payload,
            segment_size: seg,
            src_ip: None,
        };
        for _ in 0..256 {
            sal.try_send(black_box(&tx)).unwrap();
        }
        const ITERS: usize = 20_000;
        let (c0, b0) = alloc_stats();
        let t0 = Instant::now();
        for _ in 0..ITERS {
            sal.try_send(black_box(&tx)).unwrap();
        }
        let ns = t0.elapsed().as_nanos() as f64 / ITERS as f64;
        let (c1, b1) = alloc_stats();
        let allocs = (c1 - c0) as f64 / ITERS as f64;
        let bytes = (b1 - b0) as f64 / ITERS as f64;
        report.push_str(&format!(
            "\n  {label:<16}: {ns:8.1} ns/op | {allocs:.2} allocs/op | {bytes:8.0} alloc B/op | {:.2} GB/s",
            len as f64 / ns
        ));
        rows.push((label, allocs, bytes));
    }
    println!("{report}");
    for (label, allocs, bytes) in rows {
        assert!(
            allocs < 0.01,
            "Salamander {label} send path allocates {allocs:.2}/op ({bytes:.0} B/op)"
        );
    }
    assert!(inner.0.load(Ordering::Relaxed) > 0);
}

// ---- DNS real-IP cache hit latency (resolve() and wire fast-path) ----
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_real_ip_cache_hit_latency_benchmark() {
    use fletch::config::DnsConfig;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{rdata::A, Name, RData, Record, RecordType};
    use std::collections::HashMap;
    use tokio::net::UdpSocket;

    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let up = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let Ok(req) = Message::from_vec(&buf[..n]) else {
                continue;
            };
            let q = req.queries()[0].clone();
            let mut resp = Message::new();
            resp.set_id(req.id())
                .set_message_type(MessageType::Response)
                .set_op_code(OpCode::Query)
                .set_recursion_desired(true)
                .set_recursion_available(true);
            resp.add_query(q.clone());
            resp.add_answer(Record::from_rdata(
                q.name().clone(),
                300,
                RData::A(A(Ipv4Addr::new(198, 51, 100, 9))),
            ));
            let _ = sock.send_to(&resp.to_vec().unwrap(), peer).await;
        }
    });
    let tmp = tempfile::tempdir().unwrap();
    let geo = Arc::new(GeoDatabase::open(tmp.path()));
    let cfg = DnsConfig {
        enable: true,
        nameserver: vec![format!("udp://{up}")],
        ..DnsConfig::default()
    };
    let dns = DnsResolver::new(&cfg, &HashMap::new(), geo, false);
    let t = Instant::now();
    dns.resolve("hit.example").await.unwrap();
    let miss_us = t.elapsed().as_secs_f64() * 1e6;

    const ITERS: usize = 50_000;
    let mut resolve_ns = f64::MAX;
    for _ in 0..3 {
        let t = Instant::now();
        for _ in 0..ITERS {
            black_box(dns.resolve(black_box("hit.example")).await.unwrap());
        }
        resolve_ns = resolve_ns.min(t.elapsed().as_nanos() as f64 / ITERS as f64);
    }
    let mut q = Message::new();
    q.set_id(1)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true);
    q.add_query(Query::query(
        Name::from_ascii("hit.example.").unwrap(),
        RecordType::A,
    ));
    let wire = q.to_vec().unwrap();
    let mut out = [0u8; 512];
    assert!(dns.try_handle_dns_wire_fast(&wire, &mut out).is_some());
    let mut wire_ns = f64::MAX;
    for _ in 0..3 {
        let t = Instant::now();
        for _ in 0..ITERS {
            black_box(dns.try_handle_dns_wire_fast(black_box(&wire), black_box(&mut out)));
        }
        wire_ns = wire_ns.min(t.elapsed().as_nanos() as f64 / ITERS as f64);
    }
    println!(
        "[DNS real-IP cache]\n  Cold upstream miss          : {miss_us:.1} us\n  resolve() fresh hit         : {resolve_ns:.1} ns/op\n  Wire fast-path cache hit    : {wire_ns:.1} ns/op ({:.2} M qps)",
        1e3 / wire_ns
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn bench_halo_stream_udp_write_batching() {
    use bytes::{Buf, BytesMut};
    use fletch::common::stream::BoxedStream;
    use fletch::common::TargetAddr;
    use fletch::proxy::outbound::halo::HaloStreamUdpRelay;
    use fletch::proxy::PacketRelay;
    use fletch::transport::halo::{
        decode_halo_stream_udp, encode_halo_stream_udp, FRAME_HDR_LEN, FRAME_OPEN_UDP,
        FRAME_UDP_DGRAM,
    };
    use fletch::transport::tls::{
        build_rustls_server_config, RustlsRecordStream, ServerTlsOptions, TlsOptions,
    };
    use std::collections::HashMap;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
    use tokio::net::TcpStream;

    #[derive(Clone, Default)]
    struct IoCounts {
        writes: Arc<AtomicUsize>,
        flushes: Arc<AtomicUsize>,
    }

    impl IoCounts {
        fn reset(&self) {
            self.writes.store(0, Ordering::SeqCst);
            self.flushes.store(0, Ordering::SeqCst);
        }
    }

    struct CountingTcp {
        inner: TcpStream,
        counts: IoCounts,
    }

    impl AsyncRead for CountingTcp {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for CountingTcp {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = poll {
                if n > 0 {
                    self.counts.writes.fetch_add(1, Ordering::SeqCst);
                }
            }
            poll
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let poll = Pin::new(&mut self.inner).poll_flush(cx);
            if matches!(poll, Poll::Ready(Ok(()))) {
                self.counts.flushes.fetch_add(1, Ordering::SeqCst);
            }
            poll
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    async fn counting_loopback_pair() -> (BoxedStream, IoCounts, BoxedStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let _ = s.set_nodelay(true);
            s
        });
        let cli = TcpStream::connect(addr).await.unwrap();
        let _ = cli.set_nodelay(true);
        let srv = accept.await.unwrap();
        let cli_counts = IoCounts::default();
        (
            Box::new(CountingTcp {
                inner: cli,
                counts: cli_counts.clone(),
            }),
            cli_counts,
            Box::new(srv),
        )
    }

    async fn run_halo_udp_echo_server(mut srv: BoxedStream, cancel: CancellationToken) {
        let mut rx_buf = BytesMut::with_capacity(64 * 1024);
        let mut tx_buf = BytesMut::with_capacity(64 * 1024);
        let mut assocs: HashMap<u16, TargetAddr> = HashMap::new();
        loop {
            tx_buf.clear();
            while rx_buf.len() >= FRAME_HDR_LEN {
                let flags = rx_buf[0];
                let ftype = rx_buf[1];
                let plen = u16::from_be_bytes([rx_buf[2], rx_buf[3]]) as usize;
                let sid = u32::from_be_bytes([rx_buf[4], rx_buf[5], rx_buf[6], rx_buf[7]]);
                let total = FRAME_HDR_LEN + plen;
                if rx_buf.len() < total {
                    break;
                }
                if ftype == FRAME_UDP_DGRAM {
                    let body = &rx_buf[FRAME_HDR_LEN..total];
                    if let Some((opt_addr, payload)) = decode_halo_stream_udp(flags, body) {
                        let aid = sid as u16;
                        if let Some(a) = opt_addr {
                            assocs.insert(aid, a);
                        }
                        if assocs.contains_key(&aid) || aid == 0 {
                            encode_halo_stream_udp(&mut tx_buf, aid, None, payload).unwrap();
                        }
                    }
                } else if ftype != FRAME_OPEN_UDP {
                    // ignore other control frames
                }
                rx_buf.advance(total);
            }
            if !tx_buf.is_empty()
                && (srv.write_all(&tx_buf).await.is_err() || srv.flush().await.is_err())
            {
                break;
            }
            if rx_buf.is_empty() {
                rx_buf.clear();
            }
            rx_buf.reserve(16 * 1024);
            let n = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                r = srv.read_buf(&mut rx_buf) => match r {
                    Ok(n) => n,
                    Err(_) => break,
                }
            };
            if n == 0 {
                break;
            }
        }
    }

    const WARMUP_BURSTS: usize = 20;
    const MEASURED_BURSTS: usize = 250;
    const BURST_SIZE: usize = 16;
    const TOTAL_PKTS: usize = MEASURED_BURSTS * BURST_SIZE;
    let payload = [0x5Au8; 256];
    let target = TargetAddr::Ip("127.0.0.1:9999".parse().unwrap());

    async fn bench_case(
        name: &str,
        relay: Arc<dyn PacketRelay>,
        cli_counts: &IoCounts,
        target: &TargetAddr,
        payload: &[u8],
        srv_task: tokio::task::JoinHandle<()>,
        cancel: CancellationToken,
    ) {
        let mut rbuf = [0u8; 2048];

        // Prime session and assoc_id mapping
        relay.send_to(payload, target).await.unwrap();
        let (n, _) = relay.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(n, payload.len());

        // Warmup
        for _ in 0..WARMUP_BURSTS {
            for _ in 0..BURST_SIZE {
                relay.send_to(payload, target).await.unwrap();
            }
            for _ in 0..BURST_SIZE {
                let (n, _) = relay.recv_from(&mut rbuf).await.unwrap();
                debug_assert_eq!(n, payload.len());
            }
        }

        cli_counts.reset();
        let mut burst_latencies_us = Vec::with_capacity(MEASURED_BURSTS);
        let t0 = Instant::now();
        for _ in 0..MEASURED_BURSTS {
            let bt0 = Instant::now();
            for _ in 0..BURST_SIZE {
                relay.send_to(payload, target).await.unwrap();
            }
            for _ in 0..BURST_SIZE {
                let (n, _) = relay.recv_from(&mut rbuf).await.unwrap();
                debug_assert_eq!(n, payload.len());
            }
            burst_latencies_us.push(bt0.elapsed().as_secs_f64() * 1_000_000.0);
        }
        let elapsed = t0.elapsed();
        burst_latencies_us.sort_by(|a, b| a.total_cmp(b));
        let p95_idx = ((burst_latencies_us.len() as f64 * 0.95).ceil() as usize)
            .saturating_sub(1)
            .min(burst_latencies_us.len() - 1);
        let p95_us = burst_latencies_us[p95_idx];
        let writes = cli_counts.writes.load(Ordering::SeqCst);
        let flushes = cli_counts.flushes.load(Ordering::SeqCst);
        let pps = TOTAL_PKTS as f64 / elapsed.as_secs_f64();
        println!(
            "{name:<24} : {pps:9.0} pkt/s | p95_burst={p95_us:7.1} us | writes={writes:5} ({:.2}/burst) | flushes={flushes:5} ({:.2}/burst)",
            writes as f64 / MEASURED_BURSTS as f64,
            flushes as f64 / MEASURED_BURSTS as f64,
        );

        drop(relay);
        cancel.cancel();
        let _ = srv_task.await;
    }

    println!(
        "\n========== HALO STREAM UDP WRITE BATCHING BENCHMARK ({TOTAL_PKTS} pkts, burst={BURST_SIZE}, payload={}B) ==========",
        payload.len()
    );

    // 1. HaloStreamUdpRelay over loopback TCP
    {
        let (cli, cli_counts, srv) = counting_loopback_pair().await;
        let cancel = CancellationToken::new();
        let srv_task = tokio::spawn(run_halo_udp_echo_server(srv, cancel.clone()));
        let relay = HaloStreamUdpRelay::into_relay(cli, 15_000);
        bench_case(
            "HaloStreamUdpRelay TCP",
            relay,
            &cli_counts,
            &target,
            &payload,
            srv_task,
            cancel,
        )
        .await;
    }

    // 2. HaloStreamUdpRelay over TCP-splice TLS (set_batch_records(true))
    {
        let (cli, cli_counts, srv) = counting_loopback_pair().await;
        let srv_cfg = build_rustls_server_config(&ServerTlsOptions {
            cert: None,
            key: None,
            self_signed: true,
            sni_hint: Some("localhost".to_string()),
            alpn: Vec::new(),
            workdir: std::env::temp_dir(),
            reload_interval_secs: 0,
        })
        .unwrap();
        let srv_hs = tokio::spawn(async move {
            let mut tls = RustlsRecordStream::accept(srv, srv_cfg, Duration::from_secs(5))
                .await
                .unwrap();
            tls.set_batch_records(true);
            Box::new(tls) as BoxedStream
        });
        let cli_opts = TlsOptions {
            sni: "localhost".to_string(),
            alpn: Vec::new(),
            skip_cert_verify: true,
        };
        let mut cli_tls = RustlsRecordStream::connect(cli, &cli_opts, Duration::from_secs(5))
            .await
            .unwrap();
        cli_tls.set_batch_records(true);
        let srv_tls = srv_hs.await.unwrap();

        let cancel = CancellationToken::new();
        let srv_task = tokio::spawn(run_halo_udp_echo_server(srv_tls, cancel.clone()));
        let relay = HaloStreamUdpRelay::into_relay(Box::new(cli_tls), 15_000);
        bench_case(
            "HaloStreamUdpRelay TLS",
            relay,
            &cli_counts,
            &target,
            &payload,
            srv_task,
            cancel,
        )
        .await;
    }

    println!("==========================================================================================\n");
}

#[tokio::test]
async fn socks5_udp_framing_buffer_reuse_benchmark() {
    use fletch::config::{DnsConfig, ProxyConfig};
    use fletch::inbound::mixed::start_mixed_listener;
    use fletch::proxy::outbound::socks5::Socks5Outbound;
    use fletch::proxy::OutboundHandler;
    use tokio::net::UdpSocket;

    const WARMUP: usize = 64;
    const OUTBOUND_ITERS: usize = 5_000;
    const INBOUND_ITERS: usize = 2_000;
    let payload = vec![0xABu8; 1024];

    println!(
        "\n========== SOCKS5 UDP FRAMING BUFFER REUSE BENCHMARK (payload={}B) ==========",
        payload.len()
    );

    // 1. Outbound Socks5UdpRelay::send_to steady-state allocation & throughput measurement
    {
        let ctrl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctrl_addr = ctrl_listener.local_addr().unwrap();
        let relay_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_udp.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut s, _) = ctrl_listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).await.unwrap();
            s.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            let mut resp = BytesMut::new();
            resp.put_slice(&[5, 0, 0]);
            TargetAddr::Ip(relay_addr).write_socks5(&mut resp).unwrap();
            s.write_all(&resp).await.unwrap();
            s.flush().await.unwrap();
            let mut drain = [0u8; 16];
            let _ = s.read(&mut drain).await;
        });

        let tmp = tempfile::tempdir().unwrap();
        let geo = Arc::new(GeoDatabase::open(tmp.path()));
        let dns = DnsResolver::new_with_doh_tls(
            &DnsConfig::default(),
            &std::collections::HashMap::new(),
            geo,
            false,
            None,
        );
        let cfg = ProxyConfig {
            name: "s5-bench".to_string(),
            proto: "socks5".to_string(),
            server: "127.0.0.1".to_string(),
            port: ctrl_addr.port(),
            udp: Some(true),
            ..Default::default()
        };

        let ob = Socks5Outbound::from_config_with_concurrency(&cfg, dns, false);
        let target = TargetAddr::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            443,
        ));
        let meta = Metadata::from_target(Network::Udp, "Bench", None, target.clone());
        let dialed = ob.dial_udp(&meta).await.unwrap();

        let mut sink_buf = [0u8; 2048];
        for _ in 0..WARMUP {
            dialed.conn.send_to(&payload, &target).await.unwrap();
            let _ = relay_udp.try_recv(&mut sink_buf);
        }
        while relay_udp.try_recv(&mut sink_buf).is_ok() {}

        let (allocs_before, bytes_before) = alloc_stats();
        let t0 = Instant::now();
        for _ in 0..OUTBOUND_ITERS {
            dialed.conn.send_to(&payload, &target).await.unwrap();
            let _ = relay_udp.try_recv(&mut sink_buf);
        }
        let elapsed = t0.elapsed();
        let (allocs_after, bytes_after) = alloc_stats();

        let delta_allocs = allocs_after.saturating_sub(allocs_before);
        let delta_bytes = bytes_after.saturating_sub(bytes_before);
        let pps = OUTBOUND_ITERS as f64 / elapsed.as_secs_f64();
        println!(
            "Socks5UdpRelay::send_to ({OUTBOUND_ITERS} pkts) : {pps:9.0} pkt/s | allocs={delta_allocs} ({:.2}/pkt) | alloc_bytes={delta_bytes} ({:.1} B/pkt)",
            delta_allocs as f64 / OUTBOUND_ITERS as f64,
            delta_bytes as f64 / OUTBOUND_ITERS as f64,
        );
        // PacketRelay::send_to uses #[async_trait] (1 boxed future per call); buffer reuse ensures
        // no second per-packet BytesMut allocation of (32 + payload.len()) bytes occurs.
        assert!(
            delta_allocs <= OUTBOUND_ITERS + 16,
            "expected at most 1 alloc/pkt (async_trait box) after warm-up, got {delta_allocs} for {OUTBOUND_ITERS} pkts"
        );
        assert!(
            delta_bytes < OUTBOUND_ITERS * payload.len(),
            "expected alloc_bytes ({delta_bytes}) < payload bytes ({}) proving BytesMut reuse",
            OUTBOUND_ITERS * payload.len()
        );

        drop(dialed);
        let _ = srv.await;
    }

    // 2. Inbound mixed SOCKS5 UDP ASSOCIATE reply path (socks5_dial_and_send_udp) throughput & allocs
    {
        let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_sock.local_addr().unwrap();
        let echo_cancel = CancellationToken::new();
        let echo_cancel_c = echo_cancel.clone();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                tokio::select! {
                    _ = echo_cancel_c.cancelled() => break,
                    r = echo_sock.recv_from(&mut buf) => {
                        let Ok((n, peer)) = r else { break };
                        let _ = echo_sock.send_to(&buf[..n], peer).await;
                    }
                }
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let cfg = parse_and_validate_yaml("mode: direct\n").unwrap();
        let tun = Tunnel::from_config(cfg, tmp.path()).unwrap();
        let sd = CancellationToken::new();
        let mixed_addr = start_mixed_listener(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tun,
            sd.clone(),
        )
        .await
        .unwrap();

        let mut ctrl = tokio::net::TcpStream::connect(mixed_addr).await.unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        ctrl.read_exact(&mut m).await.unwrap();
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut head = [0u8; 3];
        ctrl.read_exact(&mut head).await.unwrap();
        let relay = match TargetAddr::read_socks5(&mut ctrl).await.unwrap() {
            TargetAddr::Ip(sa) => sa,
            other => panic!("expected IP relay addr, got {other:?}"),
        };

        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut pkt = BytesMut::with_capacity(32 + payload.len());
        pkt.put_slice(&[0, 0, 0]);
        TargetAddr::Ip(echo_addr).write_socks5(&mut pkt).unwrap();
        pkt.put_slice(&payload);
        let mut rbuf = [0u8; 2048];

        for _ in 0..WARMUP {
            cli_udp.send_to(&pkt, relay).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), cli_udp.recv_from(&mut rbuf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&rbuf[..3], &[0, 0, 0]);
            let (_, consumed) = TargetAddr::parse_socks5_slice(&rbuf[3..n]).unwrap();
            assert_eq!(n - 3 - consumed, payload.len());
        }

        let (allocs_before, bytes_before) = alloc_stats();
        let t0 = Instant::now();
        for _ in 0..INBOUND_ITERS {
            cli_udp.send_to(&pkt, relay).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), cli_udp.recv_from(&mut rbuf))
                .await
                .unwrap()
                .unwrap();
            black_box(n);
        }
        let elapsed = t0.elapsed();
        let (allocs_after, bytes_after) = alloc_stats();

        let delta_allocs = allocs_after.saturating_sub(allocs_before);
        let delta_bytes = bytes_after.saturating_sub(bytes_before);
        let pps = INBOUND_ITERS as f64 / elapsed.as_secs_f64();
        println!(
            "Mixed SOCKS5 UDP echo ({INBOUND_ITERS} pkts)   : {pps:9.0} pkt/s | allocs={delta_allocs} ({:.2}/pkt) | alloc_bytes={delta_bytes} ({:.1} B/pkt)",
            delta_allocs as f64 / INBOUND_ITERS as f64,
            delta_bytes as f64 / INBOUND_ITERS as f64,
        );

        drop(ctrl);
        sd.cancel();
        echo_cancel.cancel();
        let _ = echo_task.await;
    }

    println!("==========================================================================================\n");
}
