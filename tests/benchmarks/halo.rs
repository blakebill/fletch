use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn bench_v0171_halo_four_protocol_and_impairment_matrix() {
    use base64::engine::general_purpose as b64;
    use common::{process_cpu_time_ms, start_udp_echo_server, xorshift64};
    use fletch::config::ProxyConfig;
    use fletch::inbound::LiveInboundRebinder;
    use fletch::proxy::outbound::{build_outbound, direct::DirectOutbound};
    use fletch::proxy::OutboundHandler;
    use fletch::transport::halo::{
        derive_master_key, encode_auth_token_at, encode_auth_token_v2_at, HaloServerAuth,
        HaloTelemetry, CARRIER_H2, CARRIER_QUIC, CARRIER_TCP, REPLAY_BUCKET_SECS,
    };
    use fletch::transport::reality::x25519_basepoint;
    use serde_json::{json, Value as JsonValue};
    use std::collections::HashMap;
    use std::net::{TcpListener as StdTcpListener, UdpSocket as StdUdpSocket};
    use std::path::Path;
    use std::sync::atomic::AtomicU64;
    use tokio::net::{TcpStream, UdpSocket};
    use tokio::sync::Mutex;

    init_crypto_provider();

    fn free_dual_port(used: &mut Vec<u16>) -> u16 {
        for _ in 0..256 {
            let tcp = StdTcpListener::bind("127.0.0.1:0").unwrap();
            let port = tcp.local_addr().unwrap().port();
            if !used.contains(&port) && StdUdpSocket::bind(("127.0.0.1", port)).is_ok() {
                used.push(port);
                return port;
            }
        }
        panic!("failed to allocate dual TCP/UDP port");
    }

    // Dual-mode local benchmark server:
    //   'E' (1B) + payload -> echo back
    //   'S' (1B) + len (4B BE) -> stream `len` bytes of deterministic payload back
    let bench_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bench_tcp_addr = bench_ln.local_addr().unwrap();
    let bench_sd = CancellationToken::new();
    let srv_sd = bench_sd.clone();
    tokio::spawn(async move {
        let block = Arc::new(vec![0x5Au8; 64 * 1024]);
        loop {
            let acc = tokio::select! {
                biased;
                _ = srv_sd.cancelled() => break,
                r = bench_ln.accept() => match r {
                    Ok(v) => v,
                    Err(_) => break,
                }
            };
            let (mut s, _) = acc;
            let _ = s.set_nodelay(true);
            let blk = block.clone();
            tokio::spawn(async move {
                let mut tag = [0u8; 1];
                if s.read_exact(&mut tag).await.is_err() {
                    return;
                }
                if tag[0] == b'S' {
                    let mut lb = [0u8; 4];
                    if s.read_exact(&mut lb).await.is_err() {
                        return;
                    }
                    let mut rem = u32::from_be_bytes(lb) as usize;
                    while rem > 0 {
                        let n = rem.min(blk.len());
                        if s.write_all(&blk[..n]).await.is_err() {
                            return;
                        }
                        rem -= n;
                    }
                    let _ = s.flush().await;
                    let _ = s.shutdown().await;
                } else {
                    let mut buf = [0u8; 4096];
                    if s.write_all(&tag).await.is_err() {
                        return;
                    }
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = s.shutdown().await;
                }
            });
        }
    });
    let udp_echo = start_udp_echo_server().await;

    // Decoy server for REALITY
    let decoy_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_addr = decoy_ln.local_addr().unwrap();
    let dec_sd = bench_sd.clone();
    tokio::spawn(async move {
        loop {
            let acc = tokio::select! {
                biased;
                _ = dec_sd.cancelled() => break,
                r = decoy_ln.accept() => match r {
                    Ok(v) => v,
                    Err(_) => break,
                }
            };
            let (mut s, _) = acc;
            tokio::spawn(async move {
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                    .await;
                let _ = s.shutdown().await;
            });
        }
    });

    // Allocate listener ports for all 4 protocols
    let mut used_ports = Vec::new();
    let p_vless = free_dual_port(&mut used_ports);
    let p_hy2_bbr = free_dual_port(&mut used_ports);
    let p_hy2_brutal = free_dual_port(&mut used_ports);
    let p_tuic = free_dual_port(&mut used_ports);
    let p_halo_bbr = free_dual_port(&mut used_ports);
    let p_halo_cubic = free_dual_port(&mut used_ports);
    let p_impair = free_dual_port(&mut used_ports);

    let uid = uuid::Uuid::new_v4();
    let mut priv_k = [0x66u8; 32];
    priv_k[0] &= 248;
    priv_k[31] = (priv_k[31] & 127) | 64;
    let priv_b64 = b64::URL_SAFE_NO_PAD.encode(priv_k);
    let pub_b64 = b64::URL_SAFE_NO_PAD.encode(x25519_basepoint(priv_k));
    let sid_hex = "0123456789abcdef";
    let halo_pw = "bench-halo-v0171-secret-key";

    let srv_yaml = format!(
        r#"mixed-port: 0
log-level: error
listeners:
  - name: bench-vless
    type: vless
    listen: 127.0.0.1
    port: {p_vless}
    users:
      - username: b1
        uuid: "{uid}"
        flow: xtls-rprx-vision-udp443
    reality-config:
      dest: "{decoy_addr}"
      private-key: "{priv_b64}"
      short-id:
        - "{sid_hex}"
      server-names:
        - "www.microsoft.com"
  - name: bench-hy2-bbr
    type: hysteria2
    listen: 127.0.0.1
    port: {p_hy2_bbr}
    self-signed: true
    password: hy2-bench-password
  - name: bench-hy2-brutal
    type: hysteria2
    listen: 127.0.0.1
    port: {p_hy2_brutal}
    self-signed: true
    password: hy2-bench-password
    up: 1000 Mbps
    down: 1000 Mbps
  - name: bench-tuic
    type: tuic
    listen: 127.0.0.1
    port: {p_tuic}
    self-signed: true
    users:
      "{uid}": tuic-bench-password
  - name: bench-halo-bbr
    type: halo
    listen: 127.0.0.1
    port: {p_halo_bbr}
    self-signed: true
    password: "{halo_pw}"
    congestion-controller: bbr
    sni: localhost
  - name: bench-halo-cubic
    type: halo
    listen: 127.0.0.1
    port: {p_halo_cubic}
    self-signed: true
    password: "{halo_pw}"
    congestion-controller: cubic
    sni: localhost
"#
    );

    let sdir = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml(&srv_yaml).unwrap();
    let tun = Tunnel::from_config(cfg.clone(), sdir.path()).unwrap();
    let rb = LiveInboundRebinder::new(&tun, sdir.path().to_path_buf(), bench_sd.clone(), false);
    tun.set_inbound_rebinder(rb.clone());
    rb.sync_listeners(&cfg.listeners, cfg.ipv6).await.unwrap();

    let cdir = tempfile::tempdir().unwrap();
    let dns = DnsResolver::new(
        &Default::default(),
        &Default::default(),
        Arc::new(GeoDatabase::open(cdir.path())),
        false,
    );

    let build_ob = |yaml: Option<&str>| -> Arc<dyn OutboundHandler> {
        match yaml {
            None => DirectOutbound::new("direct", dns.clone(), true),
            Some(y) => {
                let pc: ProxyConfig = serde_yaml::from_str(y).unwrap();
                build_outbound(&pc, dns.clone(), true).unwrap()
            }
        }
    };

    let proto_specs: Vec<(&str, Option<String>, Option<usize>)> = vec![
        ("direct", None, None),
        (
            "vless-reality-vision",
            Some(format!(
                "name: vl\ntype: vless\nserver: 127.0.0.1\nport: {p_vless}\nuuid: \"{uid}\"\nflow: xtls-rprx-vision-udp443\nservername: www.microsoft.com\nudp: true\nreality-opts:\n  public-key: \"{pub_b64}\"\n  short-id: \"{sid_hex}\"\n"
            )),
            None,
        ),
        (
            "hysteria2-bbr",
            Some(format!(
                "name: hy2-bbr\ntype: hysteria2\nserver: 127.0.0.1\nport: {p_hy2_bbr}\npassword: hy2-bench-password\nskip-cert-verify: true\nudp: true\n"
            )),
            None,
        ),
        (
            "hysteria2-brutal",
            Some(format!(
                "name: hy2-brutal\ntype: hysteria2\nserver: 127.0.0.1\nport: {p_hy2_brutal}\npassword: hy2-bench-password\nup: 1000 Mbps\ndown: 1000 Mbps\nskip-cert-verify: true\nudp: true\n"
            )),
            None,
        ),
        (
            "tuic-v5",
            Some(format!(
                "name: tuic5\ntype: tuic\nserver: 127.0.0.1\nport: {p_tuic}\nuuid: \"{uid}\"\npassword: tuic-bench-password\ncongestion-controller: bbr\nudp-relay-mode: native\nskip-cert-verify: true\nudp: true\n"
            )),
            None,
        ),
        (
            "halo-tcp-splice",
            Some(format!(
                "name: halo-tcp\ntype: halo\nserver: 127.0.0.1\nport: {p_halo_bbr}\npassword: \"{halo_pw}\"\nnetwork: tcp\nsni: localhost\nskip-cert-verify: true\n"
            )),
            Some(CARRIER_TCP),
        ),
        (
            "halo-h2",
            Some(format!(
                "name: halo-h2\ntype: halo\nserver: 127.0.0.1\nport: {p_halo_bbr}\npassword: \"{halo_pw}\"\nnetwork: h2\nsni: localhost\nskip-cert-verify: true\n"
            )),
            Some(CARRIER_H2),
        ),
        (
            "halo-quic-bbr",
            Some(format!(
                "name: halo-qb\ntype: halo\nserver: 127.0.0.1\nport: {p_halo_bbr}\npassword: \"{halo_pw}\"\nnetwork: quic\ncongestion-controller: bbr\nsni: localhost\nskip-cert-verify: true\n"
            )),
            Some(CARRIER_QUIC),
        ),
        (
            "halo-quic-cubic",
            Some(format!(
                "name: halo-qc\ntype: halo\nserver: 127.0.0.1\nport: {p_halo_cubic}\npassword: \"{halo_pw}\"\nnetwork: quic\ncongestion-controller: cubic\nsni: localhost\nskip-cert-verify: true\n"
            )),
            Some(CARRIER_QUIC),
        ),
        (
            "halo-auto-dynamic",
            Some(format!(
                "name: halo-ad\ntype: halo\nserver: 127.0.0.1\nport: {p_halo_bbr}\npassword: \"{halo_pw}\"\nnetwork: auto\nauto-policy: dynamic\nsni: localhost\nskip-cert-verify: true\n"
            )),
            Some(CARRIER_QUIC),
        ),
        (
            "halo-auto-fixed",
            Some(format!(
                "name: halo-af\ntype: halo\nserver: 127.0.0.1\nport: {p_halo_bbr}\npassword: \"{halo_pw}\"\nnetwork: auto\nauto-policy: fixed\nsni: localhost\nskip-cert-verify: true\n"
            )),
            Some(CARRIER_QUIC),
        ),
    ];

    // Deterministic seeded Fisher-Yates shuffle for fair randomized execution order
    let mut order: Vec<usize> = (0..proto_specs.len()).collect();
    let mut shuffle_seed = 0x0017_0100_2026_0001u64;
    for i in (1..order.len()).rev() {
        let j = (xorshift64(&mut shuffle_seed) as usize) % (i + 1);
        order.swap(i, j);
    }
    let exec_order: Vec<&str> = order.iter().map(|&i| proto_specs[i].0).collect();

    async fn measure_ttfb_us(ob: &Arc<dyn OutboundHandler>, dst: SocketAddr) -> u64 {
        let meta = Metadata::from_target(Network::Tcp, "Bench", None, TargetAddr::Ip(dst));
        let t0 = Instant::now();
        let mut s = ob.dial_tcp(&meta).await.expect("bench dial_tcp").stream;
        s.write_all(b"Eping").await.unwrap();
        s.flush().await.unwrap();
        let mut got = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, b"Eping");
        t0.elapsed().as_micros() as u64
    }

    async fn download_bytes(ob: &Arc<dyn OutboundHandler>, dst: SocketAddr, bytes: usize) {
        let meta = Metadata::from_target(Network::Tcp, "Bench", None, TargetAddr::Ip(dst));
        let mut s = ob.dial_tcp(&meta).await.expect("bench dl dial").stream;
        let mut req = [0u8; 5];
        req[0] = b'S';
        req[1..5].copy_from_slice(&(bytes as u32).to_be_bytes());
        s.write_all(&req).await.unwrap();
        s.flush().await.unwrap();
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0usize;
        while got < bytes {
            let n = tokio::time::timeout(Duration::from_secs(15), s.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "unexpected EOF at {got}/{bytes}");
            got += n;
        }
    }

    let r2 = |v: f64| (v * 100.0).round() / 100.0;
    let mut proto_results: Vec<JsonValue> = Vec::new();
    let tel = HaloTelemetry::global();

    for &idx in &order {
        let (name, ref yaml_opt, carrier_idx) = proto_specs[idx];

        // 1. Cold dial + TTFB (N = 8 fresh outbounds)
        let mut cold_us = Vec::with_capacity(8);
        for _ in 0..8 {
            let fresh = build_ob(yaml_opt.as_deref());
            cold_us.push(measure_ttfb_us(&fresh, bench_tcp_addr).await);
        }
        cold_us.sort_unstable();

        // 2. Warm dial + TTFB (N = 32 on single pooled outbound)
        let ob = build_ob(yaml_opt.as_deref());
        let _ = measure_ttfb_us(&ob, bench_tcp_addr).await; // warmup
        let (dials_b, hits_b) = carrier_idx.map_or((0, 0), |c| {
            (
                tel.carriers[c].dials.load(Ordering::Relaxed),
                tel.carriers[c].pool_hits.load(Ordering::Relaxed),
            )
        });
        let mut warm_us = Vec::with_capacity(32);
        for _ in 0..32 {
            warm_us.push(measure_ttfb_us(&ob, bench_tcp_addr).await);
        }
        warm_us.sort_unstable();
        let (dials_a, hits_a) = carrier_idx.map_or((0, 0), |c| {
            (
                tel.carriers[c].dials.load(Ordering::Relaxed),
                tel.carriers[c].pool_hits.load(Ordering::Relaxed),
            )
        });
        let pool_hit_rate = if dials_a > dials_b {
            (hits_a.saturating_sub(hits_b) as f64) / ((dials_a - dials_b) as f64)
        } else {
            0.0
        };

        // 3. 1x Single-stream throughput (8 MiB) + CPU ms/GiB
        const ONE_STREAM_BYTES: usize = 8 * 1024 * 1024;
        let cpu0 = process_cpu_time_ms();
        let t1 = Instant::now();
        download_bytes(&ob, bench_tcp_addr, ONE_STREAM_BYTES).await;
        let el1 = t1.elapsed().as_secs_f64().max(0.0001);
        let cpu1_ms = (process_cpu_time_ms() - cpu0).max(0.0);
        let thr_1x_mb_s = (ONE_STREAM_BYTES as f64 / (1024.0 * 1024.0)) / el1;
        let cpu_ms_per_gib_1x = cpu1_ms * (1024.0 / (ONE_STREAM_BYTES as f64 / (1024.0 * 1024.0)));

        // 4. 4x Concurrent throughput (4 x 4 MiB = 16 MiB)
        const CONC_BYTES: usize = 4 * 1024 * 1024;
        let cpu4_0 = process_cpu_time_ms();
        let t4 = Instant::now();
        let mut futs = Vec::with_capacity(4);
        for _ in 0..4 {
            let obc = ob.clone();
            futs.push(tokio::spawn(async move {
                download_bytes(&obc, bench_tcp_addr, CONC_BYTES).await;
            }));
        }
        for f in futs {
            f.await.unwrap();
        }
        let el4 = t4.elapsed().as_secs_f64().max(0.0001);
        let cpu4_ms = (process_cpu_time_ms() - cpu4_0).max(0.0);
        let total_4x = (CONC_BYTES * 4) as f64;
        let thr_4x_mb_s = (total_4x / (1024.0 * 1024.0)) / el4;
        let cpu_ms_per_gib_4x = cpu4_ms * (1024.0 / (total_4x / (1024.0 * 1024.0)));

        // 5. UDP echo RTT & jitter (N = 24 packets of 128B)
        let udp_meta = Metadata::from_target(Network::Udp, "Bench", None, TargetAddr::Ip(udp_echo));
        let udp_conn = ob.dial_udp(&udp_meta).await.expect("bench dial_udp").conn;
        let mut udp_rtts_us = Vec::with_capacity(24);
        let mut ubuf = [0u8; 2048];
        let mut upayload = vec![0x33u8; 128];
        for i in 0..24u8 {
            upayload[0] = i;
            let tu = Instant::now();
            udp_conn
                .send_to(&upayload, &TargetAddr::Ip(udp_echo))
                .await
                .unwrap();
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(3), udp_conn.recv_from(&mut ubuf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(n, upayload.len());
            udp_rtts_us.push(tu.elapsed().as_micros() as u64);
        }
        let udp_jitter_ms = if udp_rtts_us.len() > 1 {
            let sum_diff: f64 = udp_rtts_us
                .windows(2)
                .map(|w| (w[1] as f64 - w[0] as f64).abs() / 1000.0)
                .sum();
            sum_diff / ((udp_rtts_us.len() - 1) as f64)
        } else {
            0.0
        };
        udp_rtts_us.sort_unstable();

        let (ws_b, priv_b) = process_memory_bytes();
        proto_results.push(json!({
            "protocol": name,
            "coldTtfbMs": {
                "p50": r2(percentile_us(&cold_us, 0.50)),
                "p95": r2(percentile_us(&cold_us, 0.95)),
                "p99": r2(percentile_us(&cold_us, 0.99)),
                "p999": r2(percentile_us(&cold_us, 0.999)),
            },
            "warmTtfbMs": {
                "p50": r2(percentile_us(&warm_us, 0.50)),
                "p95": r2(percentile_us(&warm_us, 0.95)),
                "p99": r2(percentile_us(&warm_us, 0.99)),
                "p999": r2(percentile_us(&warm_us, 0.999)),
            },
            "throughput1xMbS": r2(thr_1x_mb_s),
            "throughput4xMbS": r2(thr_4x_mb_s),
            "cpuMsPerGib1x": r2(cpu_ms_per_gib_1x),
            "cpuMsPerGib4x": r2(cpu_ms_per_gib_4x),
            "udpRttMs": {
                "p50": r2(percentile_us(&udp_rtts_us, 0.50)),
                "p95": r2(percentile_us(&udp_rtts_us, 0.95)),
                "p99": r2(percentile_us(&udp_rtts_us, 0.99)),
                "jitter": r2(udp_jitter_ms),
            },
            "poolHitRate": r2(pool_hit_rate),
            "rssMb": r2(ws_b as f64 / (1024.0 * 1024.0)),
            "privateMb": r2(priv_b as f64 / (1024.0 * 1024.0)),
        }));
    }

    // ---- Sub-benchmark 2: Multi-User Auth Scale (1, 16, 128, 1024 users) ----
    let mut auth_scale = Vec::new();
    let ekm_bench = [0x44u8; 32];
    for &n_users in &[1usize, 16, 128, 1024] {
        let users: Vec<(String, String)> = (0..n_users)
            .map(|i| (format!("u{i}"), format!("bench-user-secret-{i:04}")))
            .collect();
        let last_mk = derive_master_key(&users[n_users - 1].1);
        let auth = HaloServerAuth::new(users, false).unwrap();
        let iters = if n_users >= 1024 { 400usize } else { 2000usize };
        let base_ts = 1_800_000_000u64;
        let tokens: Vec<(String, u64)> = (0..iters)
            .map(|i| {
                let ts = base_ts + ((i / 200) as u64) * REPLAY_BUCKET_SECS;
                let nonce = (i as u64 + 1).to_le_bytes();
                (
                    encode_auth_token_at(&last_mk, &ekm_bench, false, ts, nonce),
                    ts,
                )
            })
            .collect();
        let v2_iters = 2000usize;
        let v2_tokens: Vec<(String, u64)> = (0..v2_iters)
            .map(|i| {
                let ts = base_ts + ((i / 200) as u64) * REPLAY_BUCKET_SECS;
                let nonce = (i as u64 + 10_001).to_le_bytes();
                (
                    encode_auth_token_v2_at(&last_mk, &ekm_bench, false, ts, nonce),
                    ts,
                )
            })
            .collect();
        let t_a = Instant::now();
        for (tok, ts) in &tokens {
            let ok = auth.verify_at(tok, &ekm_bench, *ts);
            assert!(ok.is_some());
            black_box(ok);
        }
        let ns_per = t_a.elapsed().as_nanos() as f64 / iters as f64;
        let ops_s = 1_000_000_000.0 / ns_per.max(1.0);

        let t_v2 = Instant::now();
        for (tok, ts) in &v2_tokens {
            let ok = auth.verify_at(tok, &ekm_bench, *ts);
            assert!(ok.is_some());
            black_box(ok);
        }
        let v2_ns_per = t_v2.elapsed().as_nanos() as f64 / v2_iters as f64;
        let v2_ops_s = 1_000_000_000.0 / v2_ns_per.max(1.0);
        auth_scale.push(json!({
            "users": n_users,
            "iters": iters,
            "nsPerVerify": r2(ns_per),
            "opsPerSec": ops_s.round() as u64,
            "v2Iters": v2_iters,
            "v2NsPerVerify": r2(v2_ns_per),
            "v2OpsPerSec": v2_ops_s.round() as u64,
        }));
    }

    // ---- Sub-benchmark 3: Interactive P99 Idle vs Under 4x Concurrent Bulk ----
    let ob_inter = build_ob(Some(&format!(
        "name: qos-inter\ntype: halo\nserver: 127.0.0.1\nport: {p_halo_bbr}\npassword: \"{halo_pw}\"\nnetwork: quic\ncongestion-controller: bbr\ntraffic-class: interactive\nsni: localhost\nskip-cert-verify: true\n"
    )));
    let ob_bulk = build_ob(Some(&format!(
        "name: qos-bulk\ntype: halo\nserver: 127.0.0.1\nport: {p_halo_bbr}\npassword: \"{halo_pw}\"\nnetwork: quic\ncongestion-controller: bbr\ntraffic-class: bulk\nsni: localhost\nskip-cert-verify: true\n"
    )));
    let _ = measure_ttfb_us(&ob_inter, bench_tcp_addr).await;
    let mut idle_us = Vec::with_capacity(24);
    for _ in 0..24 {
        idle_us.push(measure_ttfb_us(&ob_inter, bench_tcp_addr).await);
    }
    idle_us.sort_unstable();

    let bulk_stop = Arc::new(AtomicBool::new(false));
    let bulk_bytes = Arc::new(AtomicU64::new(0));
    let mut bulk_tasks = Vec::new();
    let t_bulk0 = Instant::now();
    for _ in 0..4 {
        let obc = ob_bulk.clone();
        let stp = bulk_stop.clone();
        let bb = bulk_bytes.clone();
        bulk_tasks.push(tokio::spawn(async move {
            while !stp.load(Ordering::Relaxed) {
                download_bytes(&obc, bench_tcp_addr, 2 * 1024 * 1024).await;
                bb.fetch_add(2 * 1024 * 1024, Ordering::Relaxed);
            }
        }));
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    let mut loaded_us = Vec::with_capacity(24);
    for _ in 0..24 {
        loaded_us.push(measure_ttfb_us(&ob_inter, bench_tcp_addr).await);
    }
    bulk_stop.store(true, Ordering::Relaxed);
    for bt in bulk_tasks {
        let _ = bt.await;
    }
    let bulk_el = t_bulk0.elapsed().as_secs_f64().max(0.001);
    let bulk_agg_mb_s = (bulk_bytes.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0)) / bulk_el;
    loaded_us.sort_unstable();
    let qos_json = json!({
        "idleMs": {
            "p50": r2(percentile_us(&idle_us, 0.50)),
            "p95": r2(percentile_us(&idle_us, 0.95)),
            "p99": r2(percentile_us(&idle_us, 0.99)),
        },
        "under4xBulkMs": {
            "p50": r2(percentile_us(&loaded_us, 0.50)),
            "p95": r2(percentile_us(&loaded_us, 0.95)),
            "p99": r2(percentile_us(&loaded_us, 0.99)),
        },
        "bulkAggregateMbS": r2(bulk_agg_mb_s),
    });

    // ---- Sub-benchmark 4: In-Process L4 Impairment Matrix (Auto-Dynamic vs Auto-Fixed) ----
    struct ImpairCtrl {
        one_way_ms: AtomicU64,
        jitter_ms: AtomicU64,
        loss_bps: AtomicU64,
        udp_blackhole: AtomicBool,
    }
    let impair = Arc::new(ImpairCtrl {
        one_way_ms: AtomicU64::new(1),
        jitter_ms: AtomicU64::new(0),
        loss_bps: AtomicU64::new(0),
        udp_blackhole: AtomicBool::new(false),
    });
    let target_halo = SocketAddr::from(([127, 0, 0, 1], p_halo_bbr));
    let imp_tcp_ln = TcpListener::bind(("127.0.0.1", p_impair)).await.unwrap();
    let imp_udp_sock = Arc::new(UdpSocket::bind(("127.0.0.1", p_impair)).await.unwrap());

    // TCP impairment forwarder
    {
        let imp = impair.clone();
        let sd = bench_sd.clone();
        tokio::spawn(async move {
            let mut prng = 0xCAFE_BABE_0017_0100u64;
            loop {
                let acc = tokio::select! {
                    biased;
                    _ = sd.cancelled() => break,
                    r = imp_tcp_ln.accept() => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let (cli, _) = acc;
                let impc = imp.clone();
                let seed_c = xorshift64(&mut prng) | 1;
                tokio::spawn(async move {
                    let ow = impc.one_way_ms.load(Ordering::Relaxed);
                    if ow > 0 {
                        tokio::time::sleep(Duration::from_millis(ow)).await;
                    }
                    let Ok(srv) = TcpStream::connect(target_halo).await else {
                        return;
                    };
                    let _ = cli.set_nodelay(true);
                    let _ = srv.set_nodelay(true);
                    let (mut cr, mut cw) = cli.into_split();
                    let (mut sr, mut sw) = srv.into_split();
                    let i1 = impc.clone();
                    let i2 = impc.clone();
                    let t1 = tokio::spawn(async move {
                        let mut p = seed_c;
                        let mut b = [0u8; 16384];
                        while let Ok(n) = cr.read(&mut b).await {
                            if n == 0 {
                                break;
                            }
                            let ow = i1.one_way_ms.load(Ordering::Relaxed);
                            let jit = i1.jitter_ms.load(Ordering::Relaxed);
                            let lbps = i1.loss_bps.load(Ordering::Relaxed);
                            let mut d = ow;
                            if jit > 0 {
                                d += xorshift64(&mut p) % (jit + 1);
                            }
                            if lbps > 0 && (xorshift64(&mut p) % 10_000) < lbps {
                                d += (ow * 2).max(10);
                            }
                            if d > 0 {
                                tokio::time::sleep(Duration::from_millis(d)).await;
                            }
                            if sw.write_all(&b[..n]).await.is_err() {
                                break;
                            }
                        }
                        let _ = sw.shutdown().await;
                    });
                    let t2 = tokio::spawn(async move {
                        let mut p = seed_c ^ 0xA5A5_5A5A;
                        let mut b = [0u8; 16384];
                        while let Ok(n) = sr.read(&mut b).await {
                            if n == 0 {
                                break;
                            }
                            let ow = i2.one_way_ms.load(Ordering::Relaxed);
                            let jit = i2.jitter_ms.load(Ordering::Relaxed);
                            let lbps = i2.loss_bps.load(Ordering::Relaxed);
                            let mut d = ow;
                            if jit > 0 {
                                d += xorshift64(&mut p) % (jit + 1);
                            }
                            if lbps > 0 && (xorshift64(&mut p) % 10_000) < lbps {
                                d += (ow * 2).max(10);
                            }
                            if d > 0 {
                                tokio::time::sleep(Duration::from_millis(d)).await;
                            }
                            if cw.write_all(&b[..n]).await.is_err() {
                                break;
                            }
                        }
                        let _ = cw.shutdown().await;
                    });
                    let _ = tokio::join!(t1, t2);
                });
            }
        });
    }

    // UDP impairment forwarder
    {
        let imp = impair.clone();
        let sd = bench_sd.clone();
        let front = imp_udp_sock.clone();
        tokio::spawn(async move {
            let peers: Arc<Mutex<HashMap<SocketAddr, Arc<UdpSocket>>>> =
                Arc::new(Mutex::new(HashMap::new()));
            let mut buf = vec![0u8; 65535];
            let mut prng = 0x1234_5678_9ABC_DEF1u64;
            loop {
                let rec = tokio::select! {
                    biased;
                    _ = sd.cancelled() => break,
                    r = front.recv_from(&mut buf) => match r {
                        Ok(v) => v,
                        Err(_) => continue,
                    }
                };
                let (n, src) = rec;
                if imp.udp_blackhole.load(Ordering::Relaxed) {
                    continue;
                }
                let lbps = imp.loss_bps.load(Ordering::Relaxed);
                if lbps > 0 && (xorshift64(&mut prng) % 10_000) < lbps {
                    continue;
                }
                let up = {
                    let mut g = peers.lock().await;
                    if let Some(u) = g.get(&src) {
                        u.clone()
                    } else {
                        let Ok(u) = UdpSocket::bind("127.0.0.1:0").await else {
                            continue;
                        };
                        let ua = Arc::new(u);
                        g.insert(src, ua.clone());
                        let ur = ua.clone();
                        let fr = front.clone();
                        let ir = imp.clone();
                        let sdr = sd.clone();
                        tokio::spawn(async move {
                            let mut rb = vec![0u8; 65535];
                            let mut rp = 0xFEED_FACE_1357_2468u64;
                            loop {
                                let rr = tokio::select! {
                                    biased;
                                    _ = sdr.cancelled() => break,
                                    v = ur.recv_from(&mut rb) => match v {
                                        Ok(x) => x,
                                        Err(_) => break,
                                    }
                                };
                                if ir.udp_blackhole.load(Ordering::Relaxed) {
                                    continue;
                                }
                                let lb = ir.loss_bps.load(Ordering::Relaxed);
                                if lb > 0 && (xorshift64(&mut rp) % 10_000) < lb {
                                    continue;
                                }
                                let ow = ir.one_way_ms.load(Ordering::Relaxed);
                                let jit = ir.jitter_ms.load(Ordering::Relaxed);
                                let d = ow
                                    + if jit > 0 {
                                        xorshift64(&mut rp) % (jit + 1)
                                    } else {
                                        0
                                    };
                                let pkt = rb[..rr.0].to_vec();
                                let fr2 = fr.clone();
                                if d == 0 {
                                    let _ = fr2.send_to(&pkt, src).await;
                                } else {
                                    tokio::spawn(async move {
                                        tokio::time::sleep(Duration::from_millis(d)).await;
                                        let _ = fr2.send_to(&pkt, src).await;
                                    });
                                }
                            }
                        });
                        ua
                    }
                };
                let ow = imp.one_way_ms.load(Ordering::Relaxed);
                let jit = imp.jitter_ms.load(Ordering::Relaxed);
                let d = ow
                    + if jit > 0 {
                        xorshift64(&mut prng) % (jit + 1)
                    } else {
                        0
                    };
                let pkt = buf[..n].to_vec();
                if d == 0 {
                    let _ = up.send_to(&pkt, target_halo).await;
                } else {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(d)).await;
                        let _ = up.send_to(&pkt, target_halo).await;
                    });
                }
            }
        });
    }

    let profiles: [(&str, u64, u64, u64, bool); 8] = [
        ("LAN", 1, 0, 0, false),
        ("Good", 10, 2, 0, false),
        ("Normal", 30, 5, 10, false),
        ("CrossRegion", 75, 10, 50, false),
        ("HighRTT", 125, 15, 100, false),
        ("Weak", 90, 25, 300, false),
        ("Severe", 125, 40, 500, false),
        ("UdpUnreachable", 40, 5, 0, true),
    ];

    let mut matrix_results = Vec::new();
    for (pname, ow_ms, jit_ms, loss_bps, udp_bh) in profiles {
        impair.one_way_ms.store(ow_ms, Ordering::Relaxed);
        impair.jitter_ms.store(jit_ms, Ordering::Relaxed);
        impair.loss_bps.store(loss_bps, Ordering::Relaxed);
        impair.udp_blackhole.store(udp_bh, Ordering::Relaxed);

        let mut pol_map = serde_json::Map::new();
        for pol in ["dynamic", "fixed"] {
            let ob = build_ob(Some(&format!(
                "name: imp-{pname}-{pol}\ntype: halo\nserver: 127.0.0.1\nport: {p_impair}\npassword: \"{halo_pw}\"\nnetwork: auto\nauto-policy: {pol}\nsni: localhost\nskip-cert-verify: true\n"
            )));
            let mut ok_cnt = 0u32;
            let mut lats = Vec::with_capacity(4);
            for _ in 0..4 {
                let meta = Metadata::from_target(
                    Network::Tcp,
                    "Impair",
                    None,
                    TargetAddr::Ip(bench_tcp_addr),
                );
                let t0 = Instant::now();
                if let Ok(Ok(d)) =
                    tokio::time::timeout(Duration::from_secs(4), ob.dial_tcp(&meta)).await
                {
                    let mut s = d.stream;
                    if s.write_all(b"Eok").await.is_ok() && s.flush().await.is_ok() {
                        let mut g = [0u8; 3];
                        if matches!(
                            tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut g))
                                .await,
                            Ok(Ok(_))
                        ) && &g == b"Eok"
                        {
                            ok_cnt += 1;
                            lats.push(t0.elapsed().as_micros() as u64);
                        }
                    }
                }
            }
            lats.sort_unstable();
            pol_map.insert(
                pol.into(),
                json!({
                    "successRate": r2(ok_cnt as f64 / 4.0),
                    "ttfbP50Ms": r2(percentile_us(&lats, 0.50)),
                    "ttfbP99Ms": r2(percentile_us(&lats, 0.99)),
                }),
            );
        }
        matrix_results.push(json!({
            "profile": pname,
            "rttMs": ow_ms * 2,
            "jitterMs": jit_ms,
            "lossPct": r2(loss_bps as f64 / 100.0),
            "udpBlackhole": udp_bh,
            "policies": pol_map,
        }));
    }

    // DynamicSwitch recovery benchmark (UDP blackhole -> restore + egress_generation bump)
    impair.one_way_ms.store(20, Ordering::Relaxed);
    impair.jitter_ms.store(2, Ordering::Relaxed);
    impair.loss_bps.store(0, Ordering::Relaxed);
    impair.udp_blackhole.store(true, Ordering::Relaxed);
    let dyn_sw = build_ob(Some(&format!(
        "name: imp-switch-dyn\ntype: halo\nserver: 127.0.0.1\nport: {p_impair}\npassword: \"{halo_pw}\"\nnetwork: auto\nauto-policy: dynamic\nsni: localhost\nskip-cert-verify: true\n"
    )));
    let fix_sw = build_ob(Some(&format!(
        "name: imp-switch-fix\ntype: halo\nserver: 127.0.0.1\nport: {p_impair}\npassword: \"{halo_pw}\"\nnetwork: auto\nauto-policy: fixed\nsni: localhost\nskip-cert-verify: true\n"
    )));
    let _ = measure_ttfb_us(&dyn_sw, bench_tcp_addr).await;
    let _ = measure_ttfb_us(&fix_sw, bench_tcp_addr).await;
    impair.udp_blackhole.store(false, Ordering::Relaxed);
    fletch::dns::bump_egress_generation();
    let dyn_rec_ms = measure_ttfb_us(&dyn_sw, bench_tcp_addr).await as f64 / 1000.0;
    let fix_rec_ms = measure_ttfb_us(&fix_sw, bench_tcp_addr).await as f64 / 1000.0;
    matrix_results.push(json!({
        "profile": "DynamicSwitch",
        "rttMs": 40,
        "jitterMs": 2,
        "lossPct": 0.0,
        "udpBlackhole": false,
        "policies": {
            "dynamic": { "recoveryTtfbMs": r2(dyn_rec_ms), "egressGenReset": true },
            "fixed": { "recoveryTtfbMs": r2(fix_rec_ms), "egressGenReset": true },
        }
    }));

    let report = json!({
        "version": fletch::cli::FLETCH_VERSION,
        "environment": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "harness": "in-process-loopback-and-l4-impairment",
            "shuffleSeed": "0x0017010020260001",
            "executionOrder": exec_order,
        },
        "protocols": proto_results,
        "authScale": auth_scale,
        "qosIsolation": qos_json,
        "impairmentMatrix": matrix_results,
        "haloTelemetry": {
            "stats": tel.stats_json(),
            "carriers": tel.carriers_json(),
            "sessions": tel.sessions_json(),
            "performance": tel.performance_json(),
        }
    });

    let pretty = serde_json::to_string_pretty(&report).unwrap();
    if std::env::var_os("FLETCH_WRITE_BENCH_JSON")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        let ver_tag = format!("v{}", fletch::cli::FLETCH_VERSION.replace('.', ""));
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let docs_json = manifest_dir
            .join("docs")
            .join("benchmarks")
            .join(format!("benchmarks_{ver_tag}.json"));
        if let Some(parent) = docs_json.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&docs_json, &pretty).unwrap();
        if let Some(ws_root) = manifest_dir.parent() {
            let ws_json = ws_root.join(format!("results_halo_{ver_tag}.json"));
            std::fs::write(&ws_json, &pretty).unwrap();
        }
    }
    println!("=== V0171_HALO_BENCHMARK_SUMMARY ===\n{pretty}");

    bench_sd.cancel();
    rb.shutdown_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn bench_v0171_three_kernel_comparison() {
    use common::xorshift64;
    use serde_json::{json, Value as JsonValue};
    use std::net::{TcpListener as StdTcpListener, UdpSocket as StdUdpSocket};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use tokio::net::TcpStream;

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fletch_bin = std::env::var_os("FLETCH_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_fletch")));
    let mihomo_bin = std::env::var_os("MIHOMO_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest_dir.join("../mihomo/mihomo-windows-amd64-v3.exe"));
    let singbox_bin = std::env::var_os("SINGBOX_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest_dir.join("../sing-box/sing-box.exe"));

    if !mihomo_bin.exists() || !singbox_bin.exists() {
        eprintln!(
            "skipping 3-kernel benchmark: missing mihomo ({}) or sing-box ({})",
            mihomo_bin.display(),
            singbox_bin.display()
        );
        return;
    }

    fn spawn_hidden(cmd: &mut Command) -> Child {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        cmd.spawn().expect("spawn benchmark kernel process")
    }

    #[cfg(windows)]
    fn child_rss_mb(c: &Child) -> f64 {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::ProcessStatus::{
            K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX,
        };
        unsafe {
            let mut pmc: PROCESS_MEMORY_COUNTERS_EX = std::mem::zeroed();
            pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
            let ok = K32GetProcessMemoryInfo(
                c.as_raw_handle() as _,
                &mut pmc as *mut _ as *mut _,
                pmc.cb,
            );
            if ok != 0 {
                pmc.WorkingSetSize as f64 / (1024.0 * 1024.0)
            } else {
                0.0
            }
        }
    }

    #[cfg(not(windows))]
    fn child_rss_mb(_c: &Child) -> f64 {
        0.0
    }

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn free_tcp_port() -> u16 {
        StdTcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn free_dual_port() -> u16 {
        for _ in 0..256 {
            let tcp = StdTcpListener::bind("127.0.0.1:0").unwrap();
            let port = tcp.local_addr().unwrap().port();
            if StdUdpSocket::bind(("127.0.0.1", port)).is_ok() {
                return port;
            }
        }
        panic!("failed to allocate dual TCP/UDP port");
    }

    fn yaml_path(p: &Path) -> String {
        p.to_string_lossy().replace('\\', "/")
    }

    async fn wait_tcp_ready(port: u16) -> bool {
        for _ in 0..100 {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }

    async fn socks5_connect(socks_port: u16, dst: SocketAddr) -> anyhow::Result<TcpStream> {
        let mut s = tokio::time::timeout(
            Duration::from_secs(5),
            TcpStream::connect(("127.0.0.1", socks_port)),
        )
        .await??;
        let _ = s.set_nodelay(true);
        s.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut greeting = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut greeting)).await??;
        anyhow::ensure!(greeting == [0x05, 0x00], "bad socks5 greeting {greeting:?}");
        let IpAddr::V4(v4) = dst.ip() else {
            anyhow::bail!("IPv4 target expected");
        };
        let oct = v4.octets();
        let pb = dst.port().to_be_bytes();
        s.write_all(&[
            0x05, 0x01, 0x00, 0x01, oct[0], oct[1], oct[2], oct[3], pb[0], pb[1],
        ])
        .await?;
        let mut hdr = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut hdr)).await??;
        anyhow::ensure!(
            hdr[0] == 0x05 && hdr[1] == 0x00,
            "socks5 connect failed {hdr:?}"
        );
        let rem = match hdr[3] {
            0x01 => 6usize,
            0x04 => 18usize,
            0x03 => {
                let mut l = [0u8; 1];
                tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut l)).await??;
                l[0] as usize + 2
            }
            other => anyhow::bail!("unexpected socks5 atyp {other}"),
        };
        let mut discard = vec![0u8; rem];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut discard)).await??;
        Ok(s)
    }

    async fn socks5_echo(socks_port: u16, dst: SocketAddr, payload: &[u8]) -> anyhow::Result<u64> {
        let t0 = Instant::now();
        let mut s = socks5_connect(socks_port, dst).await?;
        s.write_all(payload).await?;
        s.flush().await?;
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut got)).await??;
        anyhow::ensure!(got == payload, "echo payload mismatch");
        let _ = s.shutdown().await;
        Ok(t0.elapsed().as_micros() as u64)
    }

    async fn socks5_download(socks_port: u16, dst: SocketAddr, bytes: usize) -> anyhow::Result<()> {
        let mut s = socks5_connect(socks_port, dst).await?;
        let mut req = [0u8; 5];
        req[0] = b'S';
        req[1..5].copy_from_slice(&(bytes as u32).to_be_bytes());
        s.write_all(&req).await?;
        s.flush().await?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0usize;
        while got < bytes {
            let n = tokio::time::timeout(Duration::from_secs(30), s.read(&mut buf)).await??;
            anyhow::ensure!(n > 0, "unexpected EOF at {got}/{bytes}");
            got += n;
        }
        Ok(())
    }

    // Shared dual-mode local TCP target server
    let bench_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bench_tcp_addr = bench_ln.local_addr().unwrap();
    let bench_sd = CancellationToken::new();
    let srv_sd = bench_sd.clone();
    tokio::spawn(async move {
        let block = Arc::new(vec![0x5Au8; 64 * 1024]);
        loop {
            let acc = tokio::select! {
                biased;
                _ = srv_sd.cancelled() => break,
                r = bench_ln.accept() => match r {
                    Ok(v) => v,
                    Err(_) => break,
                }
            };
            let (mut s, _) = acc;
            let _ = s.set_nodelay(true);
            let blk = block.clone();
            tokio::spawn(async move {
                let mut tag = [0u8; 1];
                if s.read_exact(&mut tag).await.is_err() {
                    return;
                }
                if tag[0] == b'S' {
                    let mut lb = [0u8; 4];
                    if s.read_exact(&mut lb).await.is_err() {
                        return;
                    }
                    let mut rem = u32::from_be_bytes(lb) as usize;
                    while rem > 0 {
                        let n = rem.min(blk.len());
                        if s.write_all(&blk[..n]).await.is_err() {
                            return;
                        }
                        rem -= n;
                    }
                    let _ = s.flush().await;
                    let _ = s.shutdown().await;
                } else {
                    let mut buf = [0u8; 4096];
                    if s.write_all(&tag).await.is_err() {
                        return;
                    }
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = s.shutdown().await;
                }
            });
        }
    });

    // Generate one shared self-signed TLS keypair for localhost (written inside each srv_dir for Mihomo SAFE_PATHS)
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_pem = ck.cert.pem();
    let key_pem = ck.key_pair.serialize_pem();

    let uuid = "11111111-2222-3333-4444-555555555555";
    let secret = "bench-secret-0123456789";
    let halo_pw = "bench-halo-master-secret-0123456789";

    let mut cases: Vec<(&str, &str)> = vec![
        ("fletch", "vless-tls-vision"),
        ("mihomo", "vless-tls-vision"),
        ("sing-box", "vless-tls-vision"),
        ("fletch", "anytls-v2"),
        ("mihomo", "anytls-v2"),
        ("sing-box", "anytls-v2"),
        ("fletch", "hysteria2"),
        ("mihomo", "hysteria2"),
        ("sing-box", "hysteria2"),
        ("fletch", "tuic-v5"),
        ("mihomo", "tuic-v5"),
        ("sing-box", "tuic-v5"),
        ("fletch", "halo-tcp-splice"),
        ("fletch", "halo-h2"),
        ("fletch", "halo-quic-bbr"),
    ];
    let mut seed = 0x0017_0100_3333_0001u64;
    for i in (1..cases.len()).rev() {
        let j = (xorshift64(&mut seed) as usize) % (i + 1);
        cases.swap(i, j);
    }

    let r2 = |v: f64| (v * 100.0).round() / 100.0;
    let mut results: Vec<JsonValue> = Vec::new();
    let mut echo_64 = [0x42u8; 64];
    echo_64[0] = b'E';

    for &(kernel, proto) in &cases {
        let srv_dir = tempfile::tempdir().unwrap();
        let cli_dir = tempfile::tempdir().unwrap();
        let crt_path = srv_dir.path().join("srv.crt");
        let key_path = srv_dir.path().join("srv.key");
        std::fs::write(&crt_path, &cert_pem).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();
        let crt_str = yaml_path(&crt_path);
        let key_str = yaml_path(&key_path);
        let srv_port = free_dual_port();
        let srv_health_port = free_tcp_port();
        let socks_port = free_tcp_port();

        let (srv_cfg_path, cli_cfg_path, bin_path, is_singbox, is_mihomo) = match kernel {
            "fletch" | "mihomo" => {
                let listener_yaml = match proto {
                    "vless-tls-vision" => format!(
                        "  - name: in-srv\n    type: vless\n    listen: 127.0.0.1\n    port: {srv_port}\n    users:\n      - username: alice\n        uuid: \"{uuid}\"\n        flow: xtls-rprx-vision\n    certificate: \"{crt_str}\"\n    private-key: \"{key_str}\"\n"
                    ),
                    "anytls-v2" => format!(
                        "  - name: in-srv\n    type: anytls\n    listen: 127.0.0.1\n    port: {srv_port}\n    users:\n      alice: \"{secret}\"\n    certificate: \"{crt_str}\"\n    private-key: \"{key_str}\"\n"
                    ),
                    "hysteria2" => format!(
                        "  - name: in-srv\n    type: hysteria2\n    listen: 127.0.0.1\n    port: {srv_port}\n    users:\n      alice: \"{secret}\"\n    certificate: \"{crt_str}\"\n    private-key: \"{key_str}\"\n"
                    ),
                    "tuic-v5" => format!(
                        "  - name: in-srv\n    type: tuic\n    listen: 127.0.0.1\n    port: {srv_port}\n    users:\n      \"{uuid}\": \"{secret}\"\n    congestion-controller: bbr\n    certificate: \"{crt_str}\"\n    private-key: \"{key_str}\"\n"
                    ),
                    "halo-tcp-splice" | "halo-h2" | "halo-quic-bbr" => format!(
                        "  - name: in-srv\n    type: halo\n    listen: 127.0.0.1\n    port: {srv_port}\n    password: \"{halo_pw}\"\n    certificate: \"{crt_str}\"\n    private-key: \"{key_str}\"\n"
                    ),
                    other => panic!("unexpected yaml proto {other}"),
                };
                let proxy_yaml = match proto {
                    "vless-tls-vision" => format!(
                        "  - name: p-out\n    type: vless\n    server: 127.0.0.1\n    port: {srv_port}\n    uuid: \"{uuid}\"\n    tls: true\n    servername: localhost\n    skip-cert-verify: true\n    flow: xtls-rprx-vision\n    udp: true\n"
                    ),
                    "anytls-v2" => format!(
                        "  - name: p-out\n    type: anytls\n    server: 127.0.0.1\n    port: {srv_port}\n    password: \"{secret}\"\n    sni: localhost\n    skip-cert-verify: true\n    udp: true\n"
                    ),
                    "hysteria2" => format!(
                        "  - name: p-out\n    type: hysteria2\n    server: 127.0.0.1\n    port: {srv_port}\n    password: \"{secret}\"\n    sni: localhost\n    skip-cert-verify: true\n    udp: true\n"
                    ),
                    "tuic-v5" => format!(
                        "  - name: p-out\n    type: tuic\n    server: 127.0.0.1\n    port: {srv_port}\n    uuid: \"{uuid}\"\n    password: \"{secret}\"\n    congestion-controller: bbr\n    sni: localhost\n    skip-cert-verify: true\n    udp-relay-mode: native\n    udp: true\n"
                    ),
                    "halo-tcp-splice" => format!(
                        "  - name: p-out\n    type: halo\n    server: 127.0.0.1\n    port: {srv_port}\n    password: \"{halo_pw}\"\n    network: tcp\n    flow: halo-splice\n    sni: localhost\n    skip-cert-verify: true\n"
                    ),
                    "halo-h2" => format!(
                        "  - name: p-out\n    type: halo\n    server: 127.0.0.1\n    port: {srv_port}\n    password: \"{halo_pw}\"\n    network: h2\n    sni: localhost\n    skip-cert-verify: true\n"
                    ),
                    "halo-quic-bbr" => format!(
                        "  - name: p-out\n    type: halo\n    server: 127.0.0.1\n    port: {srv_port}\n    password: \"{halo_pw}\"\n    network: quic\n    congestion-controller: bbr\n    sni: localhost\n    skip-cert-verify: true\n"
                    ),
                    other => panic!("unexpected yaml proxy proto {other}"),
                };
                let srv_yaml = format!(
                    "log-level: silent\nipv6: false\ndns:\n  enable: false\nmixed-port: {srv_health_port}\nlisteners:\n{listener_yaml}rules:\n  - MATCH,DIRECT\n"
                );
                let cli_yaml = format!(
                    "log-level: silent\nipv6: false\ndns:\n  enable: false\nmixed-port: {socks_port}\nproxies:\n{proxy_yaml}rules:\n  - MATCH,p-out\n"
                );
                let sc = srv_dir.path().join("srv.yaml");
                let cc = cli_dir.path().join("cli.yaml");
                std::fs::write(&sc, srv_yaml).unwrap();
                std::fs::write(&cc, cli_yaml).unwrap();
                let bin = if kernel == "fletch" {
                    &fletch_bin
                } else {
                    &mihomo_bin
                };
                (sc, cc, bin, false, kernel == "mihomo")
            }
            "sing-box" => {
                let inbound_json = match proto {
                    "vless-tls-vision" => json!({
                        "type": "vless",
                        "tag": "in-srv",
                        "listen": "127.0.0.1",
                        "listen_port": srv_port,
                        "users": [{"name": "alice", "uuid": uuid, "flow": "xtls-rprx-vision"}],
                        "tls": {"enabled": true, "server_name": "localhost", "certificate_path": crt_str, "key_path": key_str}
                    }),
                    "anytls-v2" => json!({
                        "type": "anytls",
                        "tag": "in-srv",
                        "listen": "127.0.0.1",
                        "listen_port": srv_port,
                        "users": [{"name": "alice", "password": secret}],
                        "tls": {"enabled": true, "server_name": "localhost", "certificate_path": crt_str, "key_path": key_str}
                    }),
                    "hysteria2" => json!({
                        "type": "hysteria2",
                        "tag": "in-srv",
                        "listen": "127.0.0.1",
                        "listen_port": srv_port,
                        "users": [{"name": "alice", "password": secret}],
                        "tls": {"enabled": true, "server_name": "localhost", "certificate_path": crt_str, "key_path": key_str}
                    }),
                    "tuic-v5" => json!({
                        "type": "tuic",
                        "tag": "in-srv",
                        "listen": "127.0.0.1",
                        "listen_port": srv_port,
                        "users": [{"name": "alice", "uuid": uuid, "password": secret}],
                        "congestion_control": "bbr",
                        "tls": {"enabled": true, "server_name": "localhost", "certificate_path": crt_str, "key_path": key_str}
                    }),
                    other => panic!("unexpected sing-box proto {other}"),
                };
                let outbound_json = match proto {
                    "vless-tls-vision" => json!({
                        "type": "vless",
                        "tag": "p-out",
                        "server": "127.0.0.1",
                        "server_port": srv_port,
                        "uuid": uuid,
                        "flow": "xtls-rprx-vision",
                        "tls": {"enabled": true, "server_name": "localhost", "insecure": true}
                    }),
                    "anytls-v2" => json!({
                        "type": "anytls",
                        "tag": "p-out",
                        "server": "127.0.0.1",
                        "server_port": srv_port,
                        "password": secret,
                        "tls": {"enabled": true, "server_name": "localhost", "insecure": true}
                    }),
                    "hysteria2" => json!({
                        "type": "hysteria2",
                        "tag": "p-out",
                        "server": "127.0.0.1",
                        "server_port": srv_port,
                        "password": secret,
                        "tls": {"enabled": true, "server_name": "localhost", "insecure": true}
                    }),
                    "tuic-v5" => json!({
                        "type": "tuic",
                        "tag": "p-out",
                        "server": "127.0.0.1",
                        "server_port": srv_port,
                        "uuid": uuid,
                        "password": secret,
                        "congestion_control": "bbr",
                        "udp_relay_mode": "native",
                        "tls": {"enabled": true, "server_name": "localhost", "insecure": true}
                    }),
                    other => panic!("unexpected sing-box outbound proto {other}"),
                };
                let srv_json = json!({
                    "log": {"level": "error"},
                    "inbounds": [
                        {"type": "mixed", "tag": "in-health", "listen": "127.0.0.1", "listen_port": srv_health_port},
                        inbound_json
                    ],
                    "outbounds": [{"type": "direct", "tag": "direct"}],
                    "route": {"final": "direct"}
                });
                let cli_json = json!({
                    "log": {"level": "error"},
                    "inbounds": [
                        {"type": "mixed", "tag": "in-mixed", "listen": "127.0.0.1", "listen_port": socks_port}
                    ],
                    "outbounds": [outbound_json, {"type": "direct", "tag": "direct"}],
                    "route": {
                        "rules": [{"inbound": ["in-mixed"], "outbound": "p-out"}],
                        "final": "p-out"
                    }
                });
                let sc = srv_dir.path().join("srv.json");
                let cc = cli_dir.path().join("cli.json");
                std::fs::write(&sc, serde_json::to_string_pretty(&srv_json).unwrap()).unwrap();
                std::fs::write(&cc, serde_json::to_string_pretty(&cli_json).unwrap()).unwrap();
                (sc, cc, &singbox_bin, true, false)
            }
            other => panic!("unknown kernel {other}"),
        };

        let srv_log = srv_dir.path().join("srv.log");
        let cli_log = cli_dir.path().join("cli.log");

        let mut srv_cmd = Command::new(bin_path);
        let mut cli_cmd = Command::new(bin_path);
        if is_singbox {
            if let Some(p) = bin_path.parent() {
                srv_cmd.current_dir(p);
                cli_cmd.current_dir(p);
            }
            srv_cmd
                .args(["run", "-c"])
                .arg(&srv_cfg_path)
                .arg("-D")
                .arg(srv_dir.path());
            cli_cmd
                .args(["run", "-c"])
                .arg(&cli_cfg_path)
                .arg("-D")
                .arg(cli_dir.path());
        } else if is_mihomo {
            srv_cmd
                .args(["-f"])
                .arg(&srv_cfg_path)
                .arg("-d")
                .arg(srv_dir.path());
            cli_cmd
                .args(["-f"])
                .arg(&cli_cfg_path)
                .arg("-d")
                .arg(cli_dir.path());
        } else {
            srv_cmd
                .args(["-c"])
                .arg(&srv_cfg_path)
                .arg("-d")
                .arg(srv_dir.path());
            cli_cmd
                .args(["-c"])
                .arg(&cli_cfg_path)
                .arg("-d")
                .arg(cli_dir.path());
        }
        srv_cmd
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&srv_log).unwrap()));
        cli_cmd
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&cli_log).unwrap()));

        let srv_guard = ChildGuard(spawn_hidden(&mut srv_cmd));
        let cli_guard = ChildGuard(spawn_hidden(&mut cli_cmd));

        let ready = wait_tcp_ready(srv_health_port).await && wait_tcp_ready(socks_port).await;
        if !ready {
            let sl = std::fs::read_to_string(&srv_log).unwrap_or_default();
            let cl = std::fs::read_to_string(&cli_log).unwrap_or_default();
            panic!("{kernel}/{proto} did not bind ports; srv_log={sl}\ncli_log={cl}");
        }

        // End-to-end warmup probe (also ensures QUIC UDP sockets are bound and session pools warmed)
        let mut warmed = false;
        let mut last_err = String::new();
        for _ in 0..20 {
            match socks5_echo(socks_port, bench_tcp_addr, b"Ewarmup").await {
                Ok(_) => {
                    warmed = true;
                    break;
                }
                Err(e) => {
                    last_err = format!("{e:#}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
        if !warmed {
            let sl = std::fs::read_to_string(&srv_log).unwrap_or_default();
            let cl = std::fs::read_to_string(&cli_log).unwrap_or_default();
            panic!("{kernel}/{proto} warmup failed: {last_err}\nsrv_log={sl}\ncli_log={cl}");
        }

        // 1. Warm TTFB P50 / P99 (32 sequential 64B SOCKS5 TCP echoes)
        let mut ttfb_us = Vec::with_capacity(32);
        for _ in 0..32 {
            ttfb_us.push(
                socks5_echo(socks_port, bench_tcp_addr, &echo_64)
                    .await
                    .unwrap_or_else(|e| panic!("{kernel}/{proto} ttfb failed: {e:#}")),
            );
        }
        ttfb_us.sort_unstable();

        // 2. 1x Single-Stream Throughput (32 MiB x 3 runs -> median MB/s)
        const ONE_BYTES: usize = 32 * 1024 * 1024;
        let mut thr1_runs = Vec::with_capacity(3);
        for _ in 0..3 {
            let t0 = Instant::now();
            socks5_download(socks_port, bench_tcp_addr, ONE_BYTES)
                .await
                .unwrap_or_else(|e| panic!("{kernel}/{proto} 1x dl failed: {e:#}"));
            let el = t0.elapsed().as_secs_f64().max(0.0001);
            thr1_runs.push((ONE_BYTES as f64 / (1024.0 * 1024.0)) / el);
        }
        thr1_runs.sort_by(|a, b| a.total_cmp(b));
        let thr_1x_mb_s = thr1_runs[1];

        // 3. 4x Concurrent Throughput (4 x 16 MiB = 64 MiB x 3 runs -> median MB/s)
        const CONC_BYTES: usize = 16 * 1024 * 1024;
        let mut thr4_runs = Vec::with_capacity(3);
        for _ in 0..3 {
            let t0 = Instant::now();
            let mut futs = Vec::with_capacity(4);
            for _ in 0..4 {
                futs.push(tokio::spawn(async move {
                    socks5_download(socks_port, bench_tcp_addr, CONC_BYTES).await
                }));
            }
            for f in futs {
                f.await
                    .unwrap()
                    .unwrap_or_else(|e| panic!("{kernel}/{proto} 4x dl failed: {e:#}"));
            }
            let el = t0.elapsed().as_secs_f64().max(0.0001);
            thr4_runs.push(((4 * CONC_BYTES) as f64 / (1024.0 * 1024.0)) / el);
        }
        thr4_runs.sort_by(|a, b| a.total_cmp(b));
        let thr_4x_mb_s = thr4_runs[1];

        // 4. 16-Concurrency Short-Request QPS (16 x 16 = 256 short SOCKS5 connections)
        let t_qps = Instant::now();
        let mut qfuts = Vec::with_capacity(16);
        for _ in 0..16 {
            qfuts.push(tokio::spawn(async move {
                for _ in 0..16 {
                    socks5_echo(socks_port, bench_tcp_addr, &echo_64).await?;
                }
                Ok::<(), anyhow::Error>(())
            }));
        }
        for f in qfuts {
            f.await
                .unwrap()
                .unwrap_or_else(|e| panic!("{kernel}/{proto} qps failed: {e:#}"));
        }
        let qps_el = t_qps.elapsed().as_secs_f64().max(0.0001);
        let short_qps = 256.0 / qps_el;

        let cli_rss_mb = child_rss_mb(&cli_guard.0);
        let srv_rss_mb = child_rss_mb(&srv_guard.0);

        println!(
            "{kernel:<9} | {proto:<18} | 1x={thr_1x_mb_s:7.2} MB/s | 4x={thr_4x_mb_s:7.2} MB/s | TTFB P50/P99={:5.2}/{:5.2} ms | QPS={short_qps:7.1} | RSS cli/srv={cli_rss_mb:5.1}/{srv_rss_mb:5.1} MiB",
            percentile_us(&ttfb_us, 0.50),
            percentile_us(&ttfb_us, 0.99),
        );

        results.push(json!({
            "kernel": kernel,
            "protocol": proto,
            "throughput1xMbS": r2(thr_1x_mb_s),
            "throughput4xMbS": r2(thr_4x_mb_s),
            "warmTtfbMs": {
                "p50": r2(percentile_us(&ttfb_us, 0.50)),
                "p95": r2(percentile_us(&ttfb_us, 0.95)),
                "p99": r2(percentile_us(&ttfb_us, 0.99)),
            },
            "shortConn16x16Qps": r2(short_qps),
            "clientRssMb": r2(cli_rss_mb),
            "serverRssMb": r2(srv_rss_mb),
        }));
    }

    let fletch_bytes = std::fs::metadata(&fletch_bin).map_or(0, |m| m.len());
    let mihomo_bytes = std::fs::metadata(&mihomo_bin).map_or(0, |m| m.len());
    let singbox_dll_bytes = singbox_bin
        .parent()
        .and_then(|d| std::fs::metadata(d.join("libcronet.dll")).ok())
        .map_or(0, |m| m.len());
    let singbox_bytes = std::fs::metadata(&singbox_bin).map_or(0, |m| m.len()) + singbox_dll_bytes;

    let report = json!({
        "version": fletch::cli::FLETCH_VERSION,
        "environment": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "topology": "socks5-driver -> standalone-client-process -> standalone-server-process -> local-tcp-target",
            "shuffleSeed": "0x0017010033330001",
            "executionOrder": cases.iter().map(|(k, p)| format!("{k}/{p}")).collect::<Vec<_>>(),
        },
        "binarySizes": {
            "fletchBytes": fletch_bytes,
            "mihomoBytes": mihomo_bytes,
            "singBoxTotalBytes": singbox_bytes,
        },
        "results": results,
    });
    let pretty = serde_json::to_string_pretty(&report).unwrap();
    if let Some(ws_root) = manifest_dir.parent() {
        let ver_tag = format!("v{}", fletch::cli::FLETCH_VERSION.replace('.', ""));
        let out_path = ws_root.join(format!("results_3kernel_{ver_tag}.json"));
        std::fs::write(&out_path, &pretty).unwrap();
    }
    println!("=== V0171_THREE_KERNEL_BENCHMARK ===\n{pretty}");
    bench_sd.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn bench_h4_fast_lane_bulk_recovery_and_shared_h2_validation() {
    use common::start_udp_echo_server;
    use fletch::config::ProxyConfig;
    use fletch::inbound::LiveInboundRebinder;
    use fletch::proxy::outbound::build_outbound;
    use fletch::proxy::OutboundHandler;
    use fletch::transport::h2::{H2_CLIENT_MAX_SEND_BUF, H2_SERVER_STREAM_WINDOW};
    use fletch::transport::halo::HaloTelemetry;
    use serde_json::Value as JsonValue;
    use std::collections::HashMap;
    use std::net::{TcpListener as StdTcpListener, UdpSocket as StdUdpSocket};
    use std::sync::atomic::AtomicU64;
    use tokio::net::{TcpStream, UdpSocket};
    use tokio::sync::Mutex;

    init_crypto_provider();
    assert_eq!(H2_CLIENT_MAX_SEND_BUF, 512 * 1024);
    assert_eq!(H2_SERVER_STREAM_WINDOW, 4 * 1024 * 1024);

    fn free_dual_port(used: &mut Vec<u16>) -> u16 {
        for _ in 0..256 {
            let tcp = StdTcpListener::bind("127.0.0.1:0").unwrap();
            let port = tcp.local_addr().unwrap().port();
            if !used.contains(&port) && StdUdpSocket::bind(("127.0.0.1", port)).is_ok() {
                used.push(port);
                return port;
            }
        }
        panic!("failed to allocate dual TCP/UDP port");
    }

    // Multi-mode benchmark target server:
    //   'E' + 4B -> echoes 5B ('E' + 4B) and closes
    //   'S' + 4B BE len -> streams `len` deterministic 0x5A bytes and shuts down
    //   'U' + 4B BE len + payload -> drains `len` bytes, replies 8B (len_be + wrapping sum_be)
    //   'P' -> persistent framed echo loop: [4B BE len][payload] -> echoes [payload] until EOF
    let bench_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bench_tcp_addr = bench_ln.local_addr().unwrap();
    let bench_sd = CancellationToken::new();
    {
        let srv_sd = bench_sd.clone();
        tokio::spawn(async move {
            let block = Arc::new(vec![0x5Au8; 64 * 1024]);
            loop {
                let acc = tokio::select! {
                    biased;
                    _ = srv_sd.cancelled() => break,
                    r = bench_ln.accept() => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let (mut s, _) = acc;
                let _ = s.set_nodelay(true);
                let blk = block.clone();
                tokio::spawn(async move {
                    let mut tag = [0u8; 1];
                    if s.read_exact(&mut tag).await.is_err() {
                        return;
                    }
                    match tag[0] {
                        b'S' => {
                            let mut lb = [0u8; 4];
                            if s.read_exact(&mut lb).await.is_err() {
                                return;
                            }
                            let mut rem = u32::from_be_bytes(lb) as usize;
                            while rem > 0 {
                                let n = rem.min(blk.len());
                                if s.write_all(&blk[..n]).await.is_err() {
                                    return;
                                }
                                rem -= n;
                            }
                            let _ = s.flush().await;
                            let _ = s.shutdown().await;
                        }
                        b'U' => {
                            let mut lb = [0u8; 4];
                            if s.read_exact(&mut lb).await.is_err() {
                                return;
                            }
                            let total = u32::from_be_bytes(lb) as usize;
                            let mut rem = total;
                            let mut csum = 0u32;
                            let mut buf = vec![0u8; 64 * 1024];
                            while rem > 0 {
                                let want = rem.min(buf.len());
                                let Ok(n) = s.read(&mut buf[..want]).await else {
                                    return;
                                };
                                if n == 0 {
                                    return;
                                }
                                for &b in &buf[..n] {
                                    csum = csum.wrapping_add(b as u32);
                                }
                                rem -= n;
                            }
                            let mut ack = [0u8; 8];
                            ack[0..4].copy_from_slice(&(total as u32).to_be_bytes());
                            ack[4..8].copy_from_slice(&csum.to_be_bytes());
                            let _ = s.write_all(&ack).await;
                            let _ = s.flush().await;
                            let _ = s.shutdown().await;
                        }
                        b'P' => {
                            let mut lb = [0u8; 4];
                            let mut buf = Vec::new();
                            while s.read_exact(&mut lb).await.is_ok() {
                                let len = u32::from_be_bytes(lb) as usize;
                                if len == 0 || len > 8 * 1024 * 1024 {
                                    break;
                                }
                                buf.resize(len, 0);
                                if s.read_exact(&mut buf).await.is_err() {
                                    break;
                                }
                                if s.write_all(&buf).await.is_err() || s.flush().await.is_err() {
                                    break;
                                }
                            }
                            let _ = s.shutdown().await;
                        }
                        _ => {
                            let mut rest = [0u8; 4];
                            if s.read_exact(&mut rest).await.is_err() {
                                return;
                            }
                            let mut resp = [0u8; 5];
                            resp[0] = tag[0];
                            resp[1..5].copy_from_slice(&rest);
                            let _ = s.write_all(&resp).await;
                            let _ = s.flush().await;
                            let _ = s.shutdown().await;
                        }
                    }
                });
            }
        });
    }
    let udp_echo = start_udp_echo_server().await;

    let mut used_ports = Vec::new();
    let p_halo = free_dual_port(&mut used_ports);
    let p_impair = free_dual_port(&mut used_ports);
    let p_tr_h2 = free_dual_port(&mut used_ports);
    let p_vm_h2 = free_dual_port(&mut used_ports);
    let halo_pw = "h4-validation-halo-secret-key";
    let tr_pw = "h4-trojan-h2-secret";
    let vm_uid = uuid::Uuid::new_v4();

    let srv_yaml = format!(
        r#"mixed-port: 0
log-level: error
listeners:
  - name: h4-halo
    type: halo
    listen: 127.0.0.1
    port: {p_halo}
    self-signed: true
    password: "{halo_pw}"
    congestion-controller: bbr
    sni: localhost
  - name: h4-trojan-h2
    type: trojan
    listen: 127.0.0.1
    port: {p_tr_h2}
    self-signed: true
    password: "{tr_pw}"
    network: h2
    h2-opts:
      path: /h4-trojan-h2
  - name: h4-vmess-h2
    type: vmess
    listen: 127.0.0.1
    port: {p_vm_h2}
    tls: true
    self-signed: true
    uuid: "{vm_uid}"
    network: h2
    h2-opts:
      path: /h4-vmess-h2
"#
    );
    let sdir = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml(&srv_yaml).unwrap();
    let tun = Tunnel::from_config(cfg.clone(), sdir.path()).unwrap();
    let rb = LiveInboundRebinder::new(&tun, sdir.path().to_path_buf(), bench_sd.clone(), false);
    tun.set_inbound_rebinder(rb.clone());
    rb.sync_listeners(&cfg.listeners, cfg.ipv6).await.unwrap();

    let cdir = tempfile::tempdir().unwrap();
    let dns = DnsResolver::new(
        &Default::default(),
        &Default::default(),
        Arc::new(GeoDatabase::open(cdir.path())),
        false,
    );
    let build_ob = |yaml: &str| -> Arc<dyn OutboundHandler> {
        let pc: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        build_outbound(&pc, dns.clone(), true).unwrap()
    };

    // Local pipelined TCP + UDP impairment proxy (true propagation delay + token-bucket caps)
    struct H4ImpairCtrl {
        one_way_ms: AtomicU64,
        tcp_dl_bps: AtomicU64,
        udp_bps: AtomicU64,
    }
    let impair = Arc::new(H4ImpairCtrl {
        one_way_ms: AtomicU64::new(0),
        tcp_dl_bps: AtomicU64::new(0),
        udp_bps: AtomicU64::new(0),
    });
    let target_halo = SocketAddr::from(([127, 0, 0, 1], p_halo));
    let imp_tcp_ln = TcpListener::bind(("127.0.0.1", p_impair)).await.unwrap();
    let imp_udp_front = Arc::new(UdpSocket::bind(("127.0.0.1", p_impair)).await.unwrap());

    {
        let imp = impair.clone();
        let sd = bench_sd.clone();
        tokio::spawn(async move {
            async fn pipe_tcp_dir(
                mut r: tokio::net::tcp::OwnedReadHalf,
                mut w: tokio::net::tcp::OwnedWriteHalf,
                imp: Arc<H4ImpairCtrl>,
                pace_dl: bool,
            ) {
                let (tx, mut rx) = mpsc::channel::<(tokio::time::Instant, Vec<u8>)>(128);
                let imp_r = imp.clone();
                let reader = tokio::spawn(async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    while let Ok(n) = r.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let ow = imp_r.one_way_ms.load(Ordering::Relaxed);
                        let rel = tokio::time::Instant::now() + Duration::from_millis(ow);
                        if tx.send((rel, buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                });
                let mut tokens = 32_768.0f64;
                let mut last_refill = Instant::now();
                while let Some((rel, data)) = rx.recv().await {
                    let now_t = tokio::time::Instant::now();
                    if rel > now_t {
                        tokio::time::sleep_until(rel).await;
                    }
                    let rate = if pace_dl {
                        imp.tcp_dl_bps.load(Ordering::Relaxed) as f64
                    } else {
                        0.0
                    };
                    if rate > 0.0 {
                        let mut off = 0usize;
                        while off < data.len() {
                            let end = (off + 8192).min(data.len());
                            let sz = (end - off) as f64;
                            let elapsed = last_refill.elapsed().as_secs_f64();
                            last_refill = Instant::now();
                            tokens = (tokens + elapsed * rate).min(48_000.0);
                            if tokens < sz {
                                let wait_s = (sz - tokens) / rate;
                                tokio::time::sleep(Duration::from_secs_f64(wait_s)).await;
                                let el2 = last_refill.elapsed().as_secs_f64();
                                last_refill = Instant::now();
                                tokens = (tokens + el2 * rate).min(48_000.0);
                            }
                            tokens = (tokens - sz).max(0.0);
                            if w.write_all(&data[off..end]).await.is_err() {
                                reader.abort();
                                return;
                            }
                            off = end;
                        }
                    } else if w.write_all(&data).await.is_err() {
                        break;
                    }
                }
                let _ = w.shutdown().await;
                let _ = reader.await;
            }
            loop {
                let acc = tokio::select! {
                    biased;
                    _ = sd.cancelled() => break,
                    r = imp_tcp_ln.accept() => match r {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                };
                let (cli, _) = acc;
                let impc = imp.clone();
                tokio::spawn(async move {
                    let Ok(srv) = TcpStream::connect(target_halo).await else {
                        return;
                    };
                    let _ = cli.set_nodelay(true);
                    let _ = srv.set_nodelay(true);
                    let (cr, cw) = cli.into_split();
                    let (sr, sw) = srv.into_split();
                    let t1 = pipe_tcp_dir(cr, sw, impc.clone(), false);
                    let t2 = pipe_tcp_dir(sr, cw, impc, true);
                    let _ = tokio::join!(t1, t2);
                });
            }
        });
    }
    {
        let imp = impair.clone();
        let sd = bench_sd.clone();
        let front = imp_udp_front.clone();
        let (tx_out, mut rx_out) =
            mpsc::channel::<(tokio::time::Instant, Arc<UdpSocket>, SocketAddr, Vec<u8>)>(1024);
        let sd_send = sd.clone();
        tokio::spawn(async move {
            loop {
                let item = tokio::select! {
                    biased;
                    _ = sd_send.cancelled() => break,
                    v = rx_out.recv() => match v {
                        Some(x) => x,
                        None => break,
                    }
                };
                let (rel, sock, dst, pkt) = item;
                let now_t = tokio::time::Instant::now();
                if rel > now_t {
                    tokio::time::sleep_until(rel).await;
                }
                let _ = sock.send_to(&pkt, dst).await;
            }
        });
        let bucket = Arc::new(Mutex::new((32_768.0f64, Instant::now())));
        let try_take_udp = |bucket: Arc<Mutex<(f64, Instant)>>, rate: u64, len: usize| async move {
            if rate == 0 {
                return true;
            }
            let r = rate as f64;
            let mut g = bucket.lock().await;
            let el = g.1.elapsed().as_secs_f64();
            g.1 = Instant::now();
            g.0 = (g.0 + el * r).min(32_768.0);
            if g.0 >= len as f64 {
                g.0 -= len as f64;
                true
            } else {
                false
            }
        };
        tokio::spawn(async move {
            let peers: Arc<Mutex<HashMap<SocketAddr, Arc<UdpSocket>>>> =
                Arc::new(Mutex::new(HashMap::new()));
            let mut buf = vec![0u8; 65535];
            loop {
                let rec = tokio::select! {
                    biased;
                    _ = sd.cancelled() => break,
                    r = front.recv_from(&mut buf) => match r {
                        Ok(v) => v,
                        Err(_) => continue,
                    }
                };
                let (n, src) = rec;
                let rate = imp.udp_bps.load(Ordering::Relaxed);
                if !try_take_udp(bucket.clone(), rate, n).await {
                    continue;
                }
                let up = {
                    let mut m = peers.lock().await;
                    if let Some(u) = m.get(&src) {
                        u.clone()
                    } else {
                        let u = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                        m.insert(src, u.clone());
                        let u_rx = u.clone();
                        let front_c = front.clone();
                        let imp_c = imp.clone();
                        let sd_c = sd.clone();
                        let tx_c = tx_out.clone();
                        let bkt_c = bucket.clone();
                        tokio::spawn(async move {
                            let mut rb = vec![0u8; 65535];
                            loop {
                                let rr = tokio::select! {
                                    biased;
                                    _ = sd_c.cancelled() => break,
                                    r = u_rx.recv_from(&mut rb) => match r {
                                        Ok(v) => v,
                                        Err(_) => break,
                                    }
                                };
                                let rn = rr.0;
                                let rrate = imp_c.udp_bps.load(Ordering::Relaxed);
                                if rrate > 0 {
                                    let mut g = bkt_c.lock().await;
                                    let el = g.1.elapsed().as_secs_f64();
                                    g.1 = Instant::now();
                                    g.0 = (g.0 + el * (rrate as f64)).min(32_768.0);
                                    if g.0 < rn as f64 {
                                        continue;
                                    }
                                    g.0 -= rn as f64;
                                }
                                let ow = imp_c.one_way_ms.load(Ordering::Relaxed);
                                let rel = tokio::time::Instant::now() + Duration::from_millis(ow);
                                let _ =
                                    tx_c.try_send((rel, front_c.clone(), src, rb[..rn].to_vec()));
                            }
                        });
                        u
                    }
                };
                let ow = imp.one_way_ms.load(Ordering::Relaxed);
                let rel = tokio::time::Instant::now() + Duration::from_millis(ow);
                let _ = tx_out.try_send((rel, up, target_halo, buf[..n].to_vec()));
            }
        });
    }

    async fn echo_ttfb_us(ob: &Arc<dyn OutboundHandler>, dst: SocketAddr) -> u64 {
        let meta = Metadata::from_target(Network::Tcp, "H4", None, TargetAddr::Ip(dst));
        let t0 = Instant::now();
        let mut s = ob.dial_tcp(&meta).await.expect("H4 dial_tcp").stream;
        s.write_all(b"Eping").await.unwrap();
        s.flush().await.unwrap();
        let mut got = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, b"Eping");
        t0.elapsed().as_micros() as u64
    }

    async fn dl_bytes_checked(
        ob: &Arc<dyn OutboundHandler>,
        dst: SocketAddr,
        bytes: usize,
        counter: Option<&AtomicU64>,
    ) {
        let meta = Metadata::from_target(Network::Tcp, "H4", None, TargetAddr::Ip(dst));
        let mut s = ob.dial_tcp(&meta).await.expect("H4 dl dial").stream;
        let mut req = [0u8; 5];
        req[0] = b'S';
        req[1..5].copy_from_slice(&(bytes as u32).to_be_bytes());
        s.write_all(&req).await.unwrap();
        s.flush().await.unwrap();
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0usize;
        while got < bytes {
            let n = tokio::time::timeout(Duration::from_secs(15), s.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "H4 unexpected DL EOF at {got}/{bytes}");
            assert!(buf[..n].iter().all(|&b| b == 0x5A), "H4 DL payload corrupt");
            got += n;
            if let Some(c) = counter {
                c.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
    }

    async fn ul_bytes_checked(ob: &Arc<dyn OutboundHandler>, dst: SocketAddr, bytes: usize) {
        let meta = Metadata::from_target(Network::Tcp, "H4", None, TargetAddr::Ip(dst));
        let mut s = ob.dial_tcp(&meta).await.expect("H4 ul dial").stream;
        let mut hdr = [0u8; 5];
        hdr[0] = b'U';
        hdr[1..5].copy_from_slice(&(bytes as u32).to_be_bytes());
        s.write_all(&hdr).await.unwrap();
        let chunk = vec![0x3Cu8; 64 * 1024];
        let mut rem = bytes;
        let mut exp_csum = 0u32;
        while rem > 0 {
            let n = rem.min(chunk.len());
            s.write_all(&chunk[..n]).await.unwrap();
            exp_csum = exp_csum.wrapping_add((n as u32).wrapping_mul(0x3Cu32));
            rem -= n;
        }
        s.flush().await.unwrap();
        let mut ack = [0u8; 8];
        tokio::time::timeout(Duration::from_secs(15), s.read_exact(&mut ack))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            u32::from_be_bytes(ack[0..4].try_into().unwrap()) as usize,
            bytes
        );
        assert_eq!(u32::from_be_bytes(ack[4..8].try_into().unwrap()), exp_csum);
    }

    async fn udp_burst_rtts(
        ob: &Arc<dyn OutboundHandler>,
        dst: SocketAddr,
        count: usize,
        payload_len: usize,
        pace_us: u64,
    ) -> (Vec<u64>, usize) {
        let meta = Metadata::from_target(Network::Udp, "H4", None, TargetAddr::Ip(dst));
        let relay = ob.dial_udp(&meta).await.expect("H4 dial_udp").conn;
        let target = TargetAddr::Ip(dst);
        let sent_at: Arc<Mutex<Vec<Option<Instant>>>> = Arc::new(Mutex::new(vec![None; count]));
        let rtts: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::with_capacity(count)));
        let rx_done = CancellationToken::new();

        let rx_relay = relay.clone();
        let rx_sent = sent_at.clone();
        let rx_rtts = rtts.clone();
        let rx_cancel = rx_done.clone();
        let rx_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut seen = vec![false; count];
            let mut got = 0usize;
            while got < count {
                let res = tokio::select! {
                    biased;
                    _ = rx_cancel.cancelled() => break,
                    r = tokio::time::timeout(Duration::from_millis(350), rx_relay.recv_from(&mut buf)) => r,
                };
                let Ok(Ok((n, _))) = res else {
                    break;
                };
                if n >= 4 {
                    let seq = u32::from_be_bytes(buf[0..4].try_into().unwrap()) as usize;
                    if seq < count && !seen[seq] {
                        seen[seq] = true;
                        got += 1;
                        if let Some(t0) = rx_sent.lock().await[seq] {
                            rx_rtts.lock().await.push(t0.elapsed().as_micros() as u64);
                        }
                    }
                }
            }
            got
        });

        let mut pkt = vec![0x42u8; payload_len.max(8)];
        for seq in 0..count {
            pkt[0..4].copy_from_slice(&(seq as u32).to_be_bytes());
            sent_at.lock().await[seq] = Some(Instant::now());
            let _ = relay.send_to(&pkt, &target).await;
            if pace_us > 0 {
                tokio::time::sleep(Duration::from_micros(pace_us)).await;
            }
        }
        let rcvd = tokio::time::timeout(Duration::from_secs(2), rx_task)
            .await
            .unwrap_or(Ok(0))
            .unwrap_or(0);
        rx_done.cancel();
        let out = rtts.lock().await.clone();
        (out, rcvd)
    }

    let find_pool = |name: &str| -> Option<JsonValue> {
        HaloTelemetry::global()
            .pools_json()
            .get("pools")?
            .as_array()?
            .iter()
            .find(|p| p.get("name").and_then(|v| v.as_str()) == Some(name))
            .cloned()
    };
    let pooled_count = |snap: Option<&JsonValue>| -> u64 {
        let Some(s) = snap else {
            return 0;
        };
        s["quicGeneralConns"].as_u64().unwrap_or(0)
            + u64::from(s["quicFastLane"].as_bool().unwrap_or(false))
            + s["h2Conns"].as_u64().unwrap_or(0)
            + u64::from(s["h2FastLane"].as_bool().unwrap_or(false))
            + s["tcpStandbyConns"].as_u64().unwrap_or(0)
    };

    struct H4Row {
        round: String,
        scenario: String,
        n: usize,
        p50_ms: f64,
        p95_ms: f64,
        p99: String,
        mbps: f64,
        udp_deliv: String,
        pooled: u64,
        rss_mb: f64,
    }
    let make_row = |round: &str,
                    scenario: &str,
                    mut samples: Vec<u64>,
                    mbps: f64,
                    udp: Option<(usize, usize)>,
                    pooled: u64|
     -> H4Row {
        samples.sort_unstable();
        let n = samples.len();
        let p50 = if n > 0 {
            percentile_us(&samples, 0.50)
        } else {
            0.0
        };
        let p95 = if n > 0 {
            percentile_us(&samples, 0.95)
        } else {
            0.0
        };
        let p99 = if n >= 100 {
            format!("{:.2}", percentile_us(&samples, 0.99))
        } else {
            "n/a(N<100)".to_string()
        };
        let udp_deliv = match udp {
            Some((r, s)) => format!(
                "{r}/{s} ({:.1}%)",
                if s > 0 {
                    (r as f64) * 100.0 / (s as f64)
                } else {
                    0.0
                }
            ),
            None => "-".to_string(),
        };
        let (ws_b, _) = process_memory_bytes();
        H4Row {
            round: round.to_string(),
            scenario: scenario.to_string(),
            n,
            p50_ms: p50,
            p95_ms: p95,
            p99,
            mbps,
            udp_deliv,
            pooled,
            rss_mb: ws_b as f64 / (1024.0 * 1024.0),
        }
    };

    let mut rows: Vec<H4Row> = Vec::new();
    let mut agg_cold = Vec::new();
    let mut agg_post_idle = Vec::new();
    let mut agg_fast_lane = Vec::new();
    let mut agg_fast_mbps = 0.0f64;
    let mut agg_bulk_shared = Vec::new();
    let mut agg_shared_mbps = 0.0f64;
    let mut agg_bidi = Vec::new();
    let mut agg_bidi_mbps = 0.0f64;
    let mut agg_udp_cap = Vec::new();
    let mut agg_udp_cap_mbps = 0.0f64;
    let mut agg_udp_cap_rcvd = 0usize;
    let mut agg_udp_cap_sent = 0usize;
    let mut agg_high_rtt = Vec::new();
    let mut agg_high_rtt_mbps = 0.0f64;
    let mut agg_high_rtt_rcvd = 0usize;
    let mut agg_high_rtt_sent = 0usize;

    // Warm outbounds reused across the 3 repeated rounds
    let ob_idle_name = "h4-post-idle";
    let ob_idle = build_ob(&format!(
        "name: {ob_idle_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: auto\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
    ));
    let _ = echo_ttfb_us(&ob_idle, bench_tcp_addr).await;
    let _ = echo_ttfb_us(&ob_idle, bench_tcp_addr).await;

    let ob_fast_name = "h4-fast-lane-h2";
    let ob_shared_name = "h4-bulk-shared-h2";
    let ob_fast = build_ob(&format!(
        "name: {ob_fast_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_impair}\npassword: \"{halo_pw}\"\nnetwork: h2\nsni: localhost\nskip-cert-verify: true\n"
    ));
    let ob_shared = build_ob(&format!(
        "name: {ob_shared_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_impair}\npassword: \"{halo_pw}\"\nnetwork: h2\ntraffic-class: bulk\nsni: localhost\nskip-cert-verify: true\n"
    ));
    impair.one_way_ms.store(15, Ordering::Relaxed);
    impair.tcp_dl_bps.store(1_500_000, Ordering::Relaxed); // 12 Mbps per TCP conn
    impair.udp_bps.store(0, Ordering::Relaxed);
    for _ in 0..2 {
        let _ = echo_ttfb_us(&ob_fast, bench_tcp_addr).await;
        let _ = echo_ttfb_us(&ob_shared, bench_tcp_addr).await;
    }
    for _ in 0..40 {
        let sf = find_pool(ob_fast_name);
        let ss = find_pool(ob_shared_name);
        let f_ok = sf.as_ref().is_some_and(|s| {
            s["h2FastLane"].as_bool() == Some(true) && s["h2Conns"].as_u64().unwrap_or(0) >= 4
        });
        let s_ok = ss
            .as_ref()
            .is_some_and(|s| s["h2Conns"].as_u64().unwrap_or(0) >= 4);
        if f_ok && s_ok {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let ob_bidi_name = "h4-bidi-auto";
    let ob_bidi = build_ob(&format!(
        "name: {ob_bidi_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: auto\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
    ));
    let _ = echo_ttfb_us(&ob_bidi, bench_tcp_addr).await;

    let ob_udpc_name = "h4-udp-cap-15m";
    let ob_udpc = build_ob(&format!(
        "name: {ob_udpc_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_impair}\npassword: \"{halo_pw}\"\nnetwork: auto\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
    ));

    let ob_hrtt_name = "h4-high-rtt-120m";
    let ob_hrtt = build_ob(&format!(
        "name: {ob_hrtt_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_impair}\npassword: \"{halo_pw}\"\nnetwork: auto\nsni: localhost\nskip-cert-verify: true\nudp: true\n"
    ));

    // ---- Part 1: 3 Repeated Rounds across all 6 H4 Scenarios ----
    for round in 1..=3usize {
        let rtag = format!("R{round}");

        // (1) Cold start (3 fresh auto outbounds per round)
        let mut cold_s = Vec::with_capacity(3);
        let mut cold_pooled = 0u64;
        for j in 0..3 {
            let cname = format!("h4-cold-r{round}-{j}");
            let ob_c = build_ob(&format!(
                "name: {cname}\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: auto\nsni: localhost\nskip-cert-verify: true\n"
            ));
            cold_s.push(echo_ttfb_us(&ob_c, bench_tcp_addr).await);
            cold_pooled = pooled_count(find_pool(&cname).as_ref());
        }
        agg_cold.extend_from_slice(&cold_s);
        rows.push(make_row(
            &rtag,
            "cold_start",
            cold_s,
            0.0,
            None,
            cold_pooled,
        ));

        // (2) Post-idle small requests (250 ms idle then 12 warm probes)
        tokio::time::sleep(Duration::from_millis(250)).await;
        let mut idle_s = Vec::with_capacity(12);
        for _ in 0..12 {
            idle_s.push(echo_ttfb_us(&ob_idle, bench_tcp_addr).await);
        }
        agg_post_idle.extend_from_slice(&idle_s);
        rows.push(make_row(
            &rtag,
            "post_idle_small",
            idle_s,
            0.0,
            None,
            pooled_count(find_pool(ob_idle_name).as_ref()),
        ));

        // (3) Sustained 4x bulk download + concurrent interactive probes: fast_lane vs bulk_shared
        impair.one_way_ms.store(15, Ordering::Relaxed);
        impair.tcp_dl_bps.store(1_500_000, Ordering::Relaxed);
        impair.udp_bps.store(0, Ordering::Relaxed);

        for (label, ob, pname, is_fast) in [
            ("4x_bulk_fast_lane", &ob_fast, ob_fast_name, true),
            ("4x_bulk_shared", &ob_shared, ob_shared_name, false),
        ] {
            let r_cancel = CancellationToken::new();
            let dl_bytes = Arc::new(AtomicU64::new(0));
            let t_b0 = Instant::now();
            let mut btasks = Vec::with_capacity(4);
            for _ in 0..4 {
                let obc = ob.clone();
                let cc = r_cancel.clone();
                let cnt = dl_bytes.clone();
                btasks.push(tokio::spawn(async move {
                    tokio::select! {
                        biased;
                        _ = cc.cancelled() => {}
                        _ = dl_bytes_checked(&obc, bench_tcp_addr, 8 * 1024 * 1024, Some(&cnt)) => {}
                    }
                }));
            }
            for _ in 0..40 {
                let bcnt = find_pool(pname)
                    .and_then(|s| s["h2BulkStreams"].as_u64())
                    .unwrap_or(0);
                if bcnt >= 4 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            let mut probes = Vec::with_capacity(12);
            for _ in 0..12 {
                probes.push(echo_ttfb_us(ob, bench_tcp_addr).await);
            }
            let pooled = pooled_count(find_pool(pname).as_ref());
            r_cancel.cancel();
            for t in btasks {
                let _ = t.await;
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
            let el = t_b0.elapsed().as_secs_f64().max(0.001);
            let mbps = (dl_bytes.load(Ordering::Relaxed) as f64 * 8.0) / (el * 1_000_000.0);
            if is_fast {
                agg_fast_lane.extend_from_slice(&probes);
                agg_fast_mbps += mbps;
            } else {
                agg_bulk_shared.extend_from_slice(&probes);
                agg_shared_mbps += mbps;
            }
            rows.push(make_row(&rtag, label, probes, mbps, None, pooled));
        }

        // (4) Bidirectional concurrent UL + DL (2 MiB DL + 2 MiB UL)
        let t_bi = Instant::now();
        let ((), (), p_bi) = tokio::join!(
            dl_bytes_checked(&ob_bidi, bench_tcp_addr, 2 * 1024 * 1024, None),
            ul_bytes_checked(&ob_bidi, bench_tcp_addr, 2 * 1024 * 1024),
            async {
                let mut v = Vec::with_capacity(4);
                for _ in 0..4 {
                    v.push(echo_ttfb_us(&ob_bidi, bench_tcp_addr).await);
                }
                v
            }
        );
        let bi_mbps =
            ((4 * 1024 * 1024) as f64 * 8.0) / (t_bi.elapsed().as_secs_f64().max(0.001) * 1e6);
        agg_bidi.extend_from_slice(&p_bi);
        agg_bidi_mbps += bi_mbps;
        rows.push(make_row(
            &rtag,
            "bidirectional_ul_dl",
            p_bi,
            bi_mbps,
            None,
            pooled_count(find_pool(ob_bidi_name).as_ref()),
        ));

        // (5) UDP Rate-Cap (15 Mbps) + 20ms RTT: 40 x 512B UDP burst (3 rounds => N=120 >= 100 for P99!)
        impair.one_way_ms.store(10, Ordering::Relaxed);
        impair.tcp_dl_bps.store(0, Ordering::Relaxed);
        impair.udp_bps.store(1_875_000, Ordering::Relaxed); // 15 Mbps
        let t_uc = Instant::now();
        let ((), (uc_rtts, uc_rcvd)) = tokio::join!(
            dl_bytes_checked(&ob_udpc, bench_tcp_addr, 512 * 1024, None),
            udp_burst_rtts(&ob_udpc, udp_echo, 40, 512, 2000),
        );
        let uc_mbps = ((512 * 1024) as f64 * 8.0) / (t_uc.elapsed().as_secs_f64().max(0.001) * 1e6);
        agg_udp_cap_rcvd += uc_rcvd;
        agg_udp_cap_sent += 40;
        agg_udp_cap.extend_from_slice(&uc_rtts);
        agg_udp_cap_mbps += uc_mbps;
        rows.push(make_row(
            &rtag,
            "udp_rate_cap_15mbps",
            uc_rtts,
            uc_mbps,
            Some((uc_rcvd, 40)),
            pooled_count(find_pool(ob_udpc_name).as_ref()),
        ));

        // (6) High-RTT (120 ms = 60 ms one-way): warm TTFB + 1 MiB DL + 512 KiB UL + 10 UDP
        impair.one_way_ms.store(60, Ordering::Relaxed);
        impair.tcp_dl_bps.store(0, Ordering::Relaxed);
        impair.udp_bps.store(0, Ordering::Relaxed);
        if round == 1 {
            let _ = echo_ttfb_us(&ob_hrtt, bench_tcp_addr).await;
        }
        let mut hr_s = Vec::with_capacity(4);
        for _ in 0..4 {
            hr_s.push(echo_ttfb_us(&ob_hrtt, bench_tcp_addr).await);
        }
        let t_hr = Instant::now();
        dl_bytes_checked(&ob_hrtt, bench_tcp_addr, 1024 * 1024, None).await;
        ul_bytes_checked(&ob_hrtt, bench_tcp_addr, 512 * 1024).await;
        let hr_mbps =
            ((1536 * 1024) as f64 * 8.0) / (t_hr.elapsed().as_secs_f64().max(0.001) * 1e6);
        let (_, hr_rcvd) = udp_burst_rtts(&ob_hrtt, udp_echo, 10, 128, 5000).await;
        agg_high_rtt_rcvd += hr_rcvd;
        agg_high_rtt_sent += 10;
        agg_high_rtt.extend_from_slice(&hr_s);
        agg_high_rtt_mbps += hr_mbps;
        rows.push(make_row(
            &rtag,
            "high_rtt_120ms",
            hr_s,
            hr_mbps,
            Some((hr_rcvd, 10)),
            pooled_count(find_pool(ob_hrtt_name).as_ref()),
        ));
    }

    // Aggregate summary rows across 3 rounds
    rows.push(make_row(
        "AGG(3R)",
        "cold_start",
        agg_cold.clone(),
        0.0,
        None,
        0,
    ));
    rows.push(make_row(
        "AGG(3R)",
        "post_idle_small",
        agg_post_idle.clone(),
        0.0,
        None,
        pooled_count(find_pool(ob_idle_name).as_ref()),
    ));
    let mut fast_sorted = agg_fast_lane.clone();
    fast_sorted.sort_unstable();
    let mut shared_sorted = agg_bulk_shared.clone();
    shared_sorted.sort_unstable();
    let fast_p95_ms = percentile_us(&fast_sorted, 0.95);
    let shared_p95_ms = percentile_us(&shared_sorted, 0.95);
    rows.push(make_row(
        "AGG(3R)",
        "4x_bulk_fast_lane",
        agg_fast_lane,
        agg_fast_mbps / 3.0,
        None,
        pooled_count(find_pool(ob_fast_name).as_ref()),
    ));
    rows.push(make_row(
        "AGG(3R)",
        "4x_bulk_shared",
        agg_bulk_shared,
        agg_shared_mbps / 3.0,
        None,
        pooled_count(find_pool(ob_shared_name).as_ref()),
    ));
    rows.push(make_row(
        "AGG(3R)",
        "bidirectional_ul_dl",
        agg_bidi,
        agg_bidi_mbps / 3.0,
        None,
        pooled_count(find_pool(ob_bidi_name).as_ref()),
    ));
    rows.push(make_row(
        "AGG(3R)",
        "udp_rate_cap_15mbps",
        agg_udp_cap,
        agg_udp_cap_mbps / 3.0,
        Some((agg_udp_cap_rcvd, agg_udp_cap_sent)),
        pooled_count(find_pool(ob_udpc_name).as_ref()),
    ));
    let mut hr_sorted = agg_high_rtt.clone();
    hr_sorted.sort_unstable();
    let hr_p50_ms = percentile_us(&hr_sorted, 0.50);
    rows.push(make_row(
        "AGG(3R)",
        "high_rtt_120ms",
        agg_high_rtt,
        agg_high_rtt_mbps / 3.0,
        Some((agg_high_rtt_rcvd, agg_high_rtt_sent)),
        pooled_count(find_pool(ob_hrtt_name).as_ref()),
    ));

    // ---- Part 2: Assertion (i) — fast_lane strictly lowers interactive P95 under 4x bulk ----
    assert!(
        fast_p95_ms < shared_p95_ms,
        "H4: fast_lane P95 ({fast_p95_ms:.2} ms) must be lower than bulk-shared P95 ({shared_p95_ms:.2} ms)"
    );
    assert!(
        hr_p50_ms >= 90.0,
        "H4: high_rtt_120ms P50 ({hr_p50_ms:.2} ms) must reflect injected 120ms RTT"
    );
    assert!(
        agg_udp_cap_rcvd > 0 && agg_high_rtt_rcvd > 0,
        "H4: UDP delivery must succeed under rate-cap ({agg_udp_cap_rcvd}/{agg_udp_cap_sent}) and 120ms RTT ({agg_high_rtt_rcvd}/{agg_high_rtt_sent})"
    );

    // ---- Part 3: Assertion (ii) — Sliding-window quicBulkStreams & h2BulkStreams recover to 0 after >=1s idle ----
    let q_rec_name = "h4-bulk-rec-quic";
    let h_rec_name = "h4-bulk-rec-h2";
    let ob_q_rec = build_ob(&format!(
        "name: {q_rec_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: quic\nsni: localhost\nskip-cert-verify: true\n"
    ));
    let ob_h_rec = build_ob(&format!(
        "name: {h_rec_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: h2\nsni: localhost\nskip-cert-verify: true\n"
    ));
    let meta_p = Metadata::from_target(Network::Tcp, "H4", None, TargetAddr::Ip(bench_tcp_addr));
    let mut sq = ob_q_rec.dial_tcp(&meta_p).await.unwrap().stream;
    let mut sh = ob_h_rec.dial_tcp(&meta_p).await.unwrap().stream;

    async fn persistent_echo_frame(
        s: &mut fletch::common::stream::BoxedStream,
        first: bool,
        payload: &[u8],
    ) {
        let mut hdr = Vec::with_capacity(5);
        if first {
            hdr.push(b'P');
        }
        hdr.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        s.write_all(&hdr).await.unwrap();
        s.write_all(payload).await.unwrap();
        s.flush().await.unwrap();
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, payload);
    }

    let big_512k = vec![0x6Bu8; 512 * 1024];
    let ((), ()) = tokio::join!(
        persistent_echo_frame(&mut sq, true, &big_512k),
        persistent_echo_frame(&mut sh, true, &big_512k),
    );
    let q_snap_busy = find_pool(q_rec_name).expect("quic bulk recovery pool");
    let h_snap_busy = find_pool(h_rec_name).expect("h2 bulk recovery pool");
    assert!(
        q_snap_busy["quicBulkStreams"].as_u64().unwrap_or(0) >= 1,
        "H4: expected quicBulkStreams >= 1 after 512 KiB burst, got {q_snap_busy}"
    );
    assert!(
        h_snap_busy["h2BulkStreams"].as_u64().unwrap_or(0) >= 1,
        "H4: expected h2BulkStreams >= 1 after 512 KiB burst, got {h_snap_busy}"
    );

    // Keep both persistent streams OPEN across >= 1s idle, then send a tiny 16B echo to trigger window demotion
    tokio::time::sleep(Duration::from_millis(1150)).await;
    let tiny = b"h4-idle-demote!!";
    let ((), ()) = tokio::join!(
        persistent_echo_frame(&mut sq, false, tiny),
        persistent_echo_frame(&mut sh, false, tiny),
    );
    let q_snap_rec = find_pool(q_rec_name).expect("quic recovered pool");
    let h_snap_rec = find_pool(h_rec_name).expect("h2 recovered pool");
    assert!(
        q_snap_rec["quicActiveStreams"].as_u64().unwrap_or(0) >= 1
            && q_snap_rec["quicBulkStreams"].as_u64() == Some(0),
        "H4: expected open QUIC persistent stream to demote quicBulkStreams -> 0 after >=1s idle, got {q_snap_rec}"
    );
    assert!(
        h_snap_rec["h2ActiveStreams"].as_u64().unwrap_or(0) >= 1
            && h_snap_rec["h2BulkStreams"].as_u64() == Some(0),
        "H4: expected open H2 persistent stream to demote h2BulkStreams -> 0 after >=1s idle, got {h_snap_rec}"
    );
    drop(sq);
    drop(sh);
    let q_snap_end = find_pool(q_rec_name).expect("quic closed pool");
    let h_snap_end = find_pool(h_rec_name).expect("h2 closed pool");
    assert_eq!(q_snap_end["quicBulkStreams"].as_u64(), Some(0));
    assert_eq!(h_snap_end["h2BulkStreams"].as_u64(), Some(0));

    // ---- Part 4: Assertion (iii) — Shared H2 non-regression on Trojan-over-H2 & VMess-over-H2 ----
    let ob_tr_h2 = build_ob(&format!(
        "name: h4-tr-h2-cli\ntype: trojan\nserver: 127.0.0.1\nport: {p_tr_h2}\npassword: \"{tr_pw}\"\nsni: localhost\nskip-cert-verify: true\nnetwork: h2\nh2-opts:\n  path: /h4-trojan-h2\n"
    ));
    let ob_vm_h2 = build_ob(&format!(
        "name: h4-vm-h2-cli\ntype: vmess\nserver: 127.0.0.1\nport: {p_vm_h2}\nuuid: \"{vm_uid}\"\nalterId: 0\ncipher: auto\ntls: true\nservername: localhost\nskip-cert-verify: true\nnetwork: h2\nh2-opts:\n  path: /h4-vmess-h2\n"
    ));
    const SHARED_H2_BYTES: usize = 4 * 1024 * 1024;
    for (label, ob) in [("trojan_over_h2", &ob_tr_h2), ("vmess_over_h2", &ob_vm_h2)] {
        let mut rtts = Vec::with_capacity(4);
        for _ in 0..4 {
            rtts.push(echo_ttfb_us(ob, bench_tcp_addr).await);
        }
        let t_dl = Instant::now();
        dl_bytes_checked(ob, bench_tcp_addr, SHARED_H2_BYTES, None).await;
        let dl_mbps =
            (SHARED_H2_BYTES as f64 * 8.0) / (t_dl.elapsed().as_secs_f64().max(0.001) * 1e6);
        let t_ul = Instant::now();
        ul_bytes_checked(ob, bench_tcp_addr, SHARED_H2_BYTES).await;
        let ul_mbps =
            (SHARED_H2_BYTES as f64 * 8.0) / (t_ul.elapsed().as_secs_f64().max(0.001) * 1e6);
        assert!(
            dl_mbps > 0.0 && ul_mbps > 0.0,
            "H4 {label}: expected >0 Mbps DL/UL, got dl={dl_mbps:.2}, ul={ul_mbps:.2}"
        );
        rows.push(make_row(
            "SHARED",
            &format!("{label}_dl_4m"),
            rtts.clone(),
            dl_mbps,
            None,
            0,
        ));
        rows.push(make_row(
            "SHARED",
            &format!("{label}_ul_4m"),
            rtts,
            ul_mbps,
            None,
            0,
        ));
    }

    println!("\n=== H4_VALIDATION_TABLE ===");
    println!(
        "| Round | Scenario | N | TTFB P50 (ms) | TTFB P95 (ms) | TTFB P99 (ms) | Throughput (Mbps) | UDP Delivery | Pooled Conns | RSS (MiB) |"
    );
    println!("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: |");
    for r in &rows {
        println!(
            "| {} | {} | {} | {:.2} | {:.2} | {} | {:.2} | {} | {} | {:.2} |",
            r.round,
            r.scenario,
            r.n,
            r.p50_ms,
            r.p95_ms,
            r.p99,
            r.mbps,
            r.udp_deliv,
            r.pooled,
            r.rss_mb
        );
    }
    println!(
        "H4 summary: fast_lane_p95={fast_p95_ms:.2}ms < bulk_shared_p95={shared_p95_ms:.2}ms; bulk_recovery(quic=0,h2=0); shared_h2(trojan+vmess 4MiB UL+DL ok)"
    );
    bench_sd.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn bench_v0211_halo_mechanism_ab_quantification() {
    use bytes::Buf;
    use fletch::common::stream::{tune_quic_udp_socket, PrefixedStream};
    use fletch::config::ProxyConfig;
    use fletch::inbound::LiveInboundRebinder;
    use fletch::proxy::outbound::build_outbound;
    use fletch::proxy::OutboundHandler;
    use fletch::transport::h2::{encode_h3_response_headers, read_h3_headers_map};
    use fletch::transport::halo::{
        decode_halo_stream_udp, encode_halo_stream_udp, encode_plain_frame, peek_frame_header,
        read_initial_frame, HaloTelemetry, CARRIER_H2, CARRIER_QUIC, FAST_STREAM_MAGIC, FLAG_FIN,
        FRAME_DATA, FRAME_FIN, FRAME_HDR_LEN, FRAME_OPEN_TCP, FRAME_OPEN_UDP, FRAME_UDP_DGRAM,
        HALO_BENCH_TCP_TARGET, HALO_ECHO_TARGET,
    };
    use fletch::transport::tls::{build_rustls_server_config, ServerTlsOptions};
    use serde_json::Value as JsonValue;
    use std::collections::hash_map::DefaultHasher;
    use std::collections::HashMap;
    use std::hash::{Hash, Hasher};
    use std::net::{TcpListener as StdTcpListener, UdpSocket as StdUdpSocket};
    use std::sync::atomic::{AtomicU64, AtomicUsize};
    use tokio::net::UdpSocket;
    use tokio::sync::oneshot;

    type DelayPktTx = mpsc::UnboundedSender<(tokio::time::Instant, Vec<u8>)>;
    type PreciseDelayPktTx = mpsc::UnboundedSender<(Instant, Vec<u8>)>;
    type ProbeWaiter = Option<(Instant, oneshot::Sender<u64>)>;
    type ProbeWaiterTable = Arc<std::sync::Mutex<Vec<ProbeWaiter>>>;

    struct LatencyStats {
        n: usize,
        p50_ms: f64,
        p95_ms: f64,
        p99_ms: f64,
    }

    struct UdpImpairCounters {
        c2s_total: Arc<AtomicU64>,
        c2s_dropped: Arc<AtomicU64>,
        s2c_total: Arc<AtomicU64>,
        s2c_dropped: Arc<AtomicU64>,
    }

    struct Ab1RunResult {
        stats: LatencyStats,
        rcvd: usize,
        sent: usize,
        opened_shards: usize,
        c2s_drop_pct: f64,
        s2c_drop_pct: f64,
    }

    struct AbReportRow {
        section: String,
        variant: String,
        n: usize,
        p50: String,
        p95: String,
        p99: String,
        delivery: String,
        notes: String,
    }

    fn summarize_us(mut samples: Vec<u64>) -> LatencyStats {
        samples.sort_unstable();
        LatencyStats {
            n: samples.len(),
            p50_ms: percentile_us(&samples, 0.50),
            p95_ms: percentile_us(&samples, 0.95),
            p99_ms: percentile_us(&samples, 0.99),
        }
    }

    fn is_udp_transient(e: &std::io::Error) -> bool {
        e.kind() == std::io::ErrorKind::ConnectionReset
            || matches!(e.raw_os_error(), Some(10040 | 10054))
    }

    fn bind_tuned_std_udp(addr: SocketAddr) -> StdUdpSocket {
        let sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        tune_quic_udp_socket(&sock);
        sock.set_nonblocking(true).unwrap();
        sock.bind(&addr.into()).unwrap();
        sock.into()
    }

    fn free_dual_port(used: &mut Vec<u16>) -> u16 {
        for _ in 0..256 {
            let tcp = StdTcpListener::bind("127.0.0.1:0").unwrap();
            let port = tcp.local_addr().unwrap().port();
            if !used.contains(&port) && StdUdpSocket::bind(("127.0.0.1", port)).is_ok() {
                used.push(port);
                return port;
            }
        }
        panic!("failed to allocate dual TCP/UDP port");
    }

    fn halo_udp_shard_bucket(target: &TargetAddr) -> usize {
        let mut h = DefaultHasher::new();
        target.hash(&mut h);
        (h.finish() as usize) % 4
    }

    fn find_pool(name: &str) -> Option<JsonValue> {
        HaloTelemetry::global()
            .pools_json()
            .get("pools")?
            .as_array()?
            .iter()
            .find(|p| p.get("name").and_then(|v| v.as_str()) == Some(name))
            .cloned()
    }

    async fn sleep_precise_until(deadline: Instant, sd: &CancellationToken) -> bool {
        loop {
            if sd.is_cancelled() {
                return false;
            }
            let now = Instant::now();
            if now >= deadline {
                return true;
            }
            let rem = deadline - now;
            if rem >= Duration::from_millis(18) {
                tokio::select! {
                    biased;
                    _ = sd.cancelled() => return false,
                    _ = tokio::time::sleep(rem - Duration::from_millis(15)) => {}
                }
            } else {
                tokio::task::yield_now().await;
            }
        }
    }

    // Custom mock Halo QUIC peer for A/B #1 supporting configurable max_concurrent_bidi_streams,
    // H3 auth ("200" + accept-ranges + x-content-type-options), TCP warmup echo, and FAST_STREAM_MAGIC + FRAME_OPEN_UDP echo.
    fn start_mock_halo_quic_peer(
        max_bidi_streams: u32,
        sni_hint: &str,
        sd: CancellationToken,
    ) -> (u16, Arc<AtomicUsize>) {
        let tls_cfg = build_rustls_server_config(&ServerTlsOptions {
            cert: None,
            key: None,
            self_signed: true,
            sni_hint: Some(sni_hint.to_string()),
            alpn: vec!["h3".into()],
            workdir: std::path::PathBuf::from("."),
            reload_interval_secs: 0,
        })
        .unwrap();
        let q_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg).unwrap();
        let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(q_tls));
        let mut tr = quinn::TransportConfig::default();
        tr.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        tr.max_concurrent_bidi_streams(max_bidi_streams.into());
        tr.max_concurrent_uni_streams(32u32.into());
        tr.stream_receive_window((4u32 << 20).into());
        tr.receive_window((16u32 << 20).into());
        tr.send_window(16 << 20);
        tr.datagram_receive_buffer_size(Some(1 << 20));
        tr.datagram_send_buffer_size(1 << 20);
        srv_cfg.transport_config(Arc::new(tr));

        let std_udp = bind_tuned_std_udp(SocketAddr::from(([127, 0, 0, 1], 0)));
        let port = std_udp.local_addr().unwrap().port();
        let ep = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(srv_cfg),
            std_udp,
            quinn::default_runtime().unwrap(),
        )
        .unwrap();
        let opened_udp_streams = Arc::new(AtomicUsize::new(0));
        let opened_bg = opened_udp_streams.clone();

        tokio::spawn(async move {
            loop {
                let inc = tokio::select! {
                    biased;
                    _ = sd.cancelled() => break,
                    r = ep.accept() => match r {
                        Some(i) => i,
                        None => break,
                    }
                };
                let (sd_conn, opened_conn) = (sd.clone(), opened_bg.clone());
                tokio::spawn(async move {
                    let Ok(conn) = inc.await else { return };
                    loop {
                        let (mut send, mut recv) = tokio::select! {
                            biased;
                            _ = sd_conn.cancelled() => break,
                            r = conn.accept_bi() => match r {
                                Ok(pair) => pair,
                                Err(_) => break,
                            }
                        };
                        let (sd_s, opened_s) = (sd_conn.clone(), opened_conn.clone());
                        tokio::spawn(async move {
                            let mut buf = BytesMut::with_capacity(4096);
                            let n = tokio::select! {
                                biased;
                                _ = sd_s.cancelled() => return,
                                r = recv.read_buf(&mut buf) => match r {
                                    Ok(v) => v,
                                    Err(_) => return,
                                }
                            };
                            if n == 0 {
                                return;
                            }
                            if buf[0] == FAST_STREAM_MAGIC {
                                while buf.len() < 2 {
                                    match recv.read_buf(&mut buf).await {
                                        Ok(0) | Err(_) => return,
                                        Ok(_) => {}
                                    }
                                }
                                let ftype = buf[1];
                                buf.advance(2);
                                if ftype == FRAME_OPEN_TCP {
                                    let mut pr = PrefixedStream::new(buf.to_vec(), recv);
                                    if pr.read_u8().await.is_err()
                                        || TargetAddr::read_socks5(&mut pr).await.is_err()
                                    {
                                        return;
                                    }
                                    let mut echo_buf = [0u8; 4096];
                                    while let Ok(rn) = pr.read(&mut echo_buf).await {
                                        if rn == 0 {
                                            break;
                                        }
                                        if send.write_all(&echo_buf[..rn]).await.is_err() {
                                            break;
                                        }
                                    }
                                    let _ = send.finish();
                                    return;
                                }
                                if ftype == FRAME_OPEN_UDP {
                                    opened_s.fetch_add(1, Ordering::Relaxed);
                                    let mut assocs: HashMap<u16, TargetAddr> = HashMap::new();
                                    let mut out = BytesMut::with_capacity(8192);
                                    loop {
                                        loop {
                                            match peek_frame_header(&buf) {
                                                Err(_) => return,
                                                Ok(None) => break,
                                                Ok(Some((flags, ft, sid, total))) => {
                                                    if ft == FRAME_FIN {
                                                        let _ = send.finish();
                                                        return;
                                                    }
                                                    if ft == FRAME_UDP_DGRAM {
                                                        if let Some((opt_addr, payload)) =
                                                            decode_halo_stream_udp(
                                                                flags,
                                                                &buf[FRAME_HDR_LEN..total],
                                                            )
                                                        {
                                                            let aid = sid as u16;
                                                            let resolved = if aid == 0 {
                                                                Some(opt_addr.unwrap_or(
                                                                    TargetAddr::Ip(
                                                                        HALO_ECHO_TARGET,
                                                                    ),
                                                                ))
                                                            } else if let Some(a) = opt_addr {
                                                                assocs.insert(aid, a.clone());
                                                                Some(a)
                                                            } else {
                                                                assocs.get(&aid).cloned()
                                                            };
                                                            if let Some(target) = resolved {
                                                                let _ = encode_halo_stream_udp(
                                                                    &mut out,
                                                                    aid,
                                                                    Some(&target),
                                                                    payload,
                                                                );
                                                            }
                                                        }
                                                    }
                                                    buf.advance(total);
                                                }
                                            }
                                        }
                                        if !out.is_empty() {
                                            if send.write_all(&out).await.is_err() {
                                                break;
                                            }
                                            out.clear();
                                        }
                                        if buf.is_empty() {
                                            buf.clear();
                                        }
                                        buf.reserve(16 * 1024);
                                        tokio::select! {
                                            biased;
                                            _ = sd_s.cancelled() => break,
                                            r = recv.read_buf(&mut buf) => match r {
                                                Ok(0) | Err(_) => break,
                                                Ok(_) => {}
                                            }
                                        }
                                    }
                                    let _ = send.finish();
                                }
                                return;
                            }

                            let mut pr = PrefixedStream::new(buf.to_vec(), recv);
                            if read_h3_headers_map(&mut pr, "mock-h3").await.is_err() {
                                return;
                            }
                            let resp = encode_h3_response_headers(
                                "200",
                                &[
                                    ("content-type", "application/octet-stream"),
                                    ("cache-control", "no-store"),
                                    ("accept-ranges", "bytes"),
                                    ("x-content-type-options", "nosniff"),
                                ],
                            );
                            if send.write_all(&resp).await.is_err() {
                                return;
                            }
                            let (rem, mut recv) = pr.into_parts();
                            let mut fbuf = BytesMut::from(&rem[..]);
                            if let Ok((_, ft, sid, payload)) =
                                read_initial_frame(&mut recv, &mut fbuf).await
                            {
                                if ft == FRAME_OPEN_TCP && payload.len() >= 2 {
                                    if let Ok((_, alen)) =
                                        TargetAddr::parse_socks5_slice(&payload[1..])
                                    {
                                        let init_plain = &payload[1 + alen..];
                                        let mut out = BytesMut::with_capacity(
                                            FRAME_HDR_LEN + init_plain.len(),
                                        );
                                        encode_plain_frame(
                                            &mut out, FLAG_FIN, FRAME_DATA, sid, init_plain,
                                        );
                                        let _ = send.write_all(&out).await;
                                    }
                                }
                            }
                            let _ = send.finish();
                            let mut drain = [0u8; 64];
                            while matches!(recv.read(&mut drain).await, Ok(Some(rn)) if rn > 0) {}
                        });
                    }
                    conn.close(0u32.into(), b"done");
                });
            }
            ep.close(0u32.into(), b"done");
        });

        (port, opened_udp_streams)
    }

    // Local UDP impairment forwarder for A/B #1: 30ms RTT (15ms one-way) + deterministic 1%
    // uniform uplink (below QuicHealthMonitor's 4% demotion threshold) & 3% 2-packet burst
    // downlink loss after the first 10 handshake packets.
    fn start_udp_impair_forwarder(
        up_port: u16,
        one_way_ms: u64,
        sd: CancellationToken,
    ) -> (u16, UdpImpairCounters) {
        let front = Arc::new(
            UdpSocket::from_std(bind_tuned_std_udp(SocketAddr::from(([127, 0, 0, 1], 0)))).unwrap(),
        );
        let port = front.local_addr().unwrap().port();
        let up_addr = SocketAddr::from(([127, 0, 0, 1], up_port));
        let counters = UdpImpairCounters {
            c2s_total: Arc::new(AtomicU64::new(0)),
            c2s_dropped: Arc::new(AtomicU64::new(0)),
            s2c_total: Arc::new(AtomicU64::new(0)),
            s2c_dropped: Arc::new(AtomicU64::new(0)),
        };

        let (c2s_tot_bg, c2s_drp_bg, s2c_tot_bg, s2c_drp_bg) = (
            counters.c2s_total.clone(),
            counters.c2s_dropped.clone(),
            counters.s2c_total.clone(),
            counters.s2c_dropped.clone(),
        );
        tokio::spawn(async move {
            let mut peers: HashMap<SocketAddr, (u64, DelayPktTx)> = HashMap::new();
            let mut buf = vec![0u8; 65535];
            loop {
                let (n, peer) = tokio::select! {
                    biased;
                    _ = sd.cancelled() => break,
                    r = front.recv_from(&mut buf) => match r {
                        Ok(v) => v,
                        Err(ref e) if is_udp_transient(e) => continue,
                        Err(_) => break,
                    }
                };
                let entry = peers.entry(peer).or_insert_with(|| {
                    let up_sock = Arc::new(
                        UdpSocket::from_std(bind_tuned_std_udp(SocketAddr::from((
                            [127, 0, 0, 1],
                            0,
                        ))))
                        .unwrap(),
                    );
                    let (c2s_tx, mut c2s_rx) =
                        mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
                    let (s2c_tx, mut s2c_rx) =
                        mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();

                    let (up_send, sd_c2s) = (up_sock.clone(), sd.clone());
                    tokio::spawn(async move {
                        loop {
                            let (rel, pkt) = tokio::select! {
                                biased;
                                _ = sd_c2s.cancelled() => break,
                                r = c2s_rx.recv() => match r {
                                    Some(v) => v,
                                    None => break,
                                }
                            };
                            let now = tokio::time::Instant::now();
                            if rel > now {
                                tokio::select! {
                                    biased;
                                    _ = sd_c2s.cancelled() => break,
                                    _ = tokio::time::sleep_until(rel) => {}
                                }
                            }
                            let _ = up_send.send_to(&pkt, up_addr).await;
                        }
                    });

                    let (cli_send, sd_s2c) = (front.clone(), sd.clone());
                    tokio::spawn(async move {
                        loop {
                            let (rel, pkt) = tokio::select! {
                                biased;
                                _ = sd_s2c.cancelled() => break,
                                r = s2c_rx.recv() => match r {
                                    Some(v) => v,
                                    None => break,
                                }
                            };
                            let now = tokio::time::Instant::now();
                            if rel > now {
                                tokio::select! {
                                    biased;
                                    _ = sd_s2c.cancelled() => break,
                                    _ = tokio::time::sleep_until(rel) => {}
                                }
                            }
                            let _ = cli_send.send_to(&pkt, peer).await;
                        }
                    });

                    let (up_rx, sd_rx, stot, sdrp) =
                        (up_sock, sd.clone(), s2c_tot_bg.clone(), s2c_drp_bg.clone());
                    tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65535];
                        let mut s2c_seq = 0u64;
                        loop {
                            let (rn, _) = tokio::select! {
                                biased;
                                _ = sd_rx.cancelled() => break,
                                r = up_rx.recv_from(&mut rbuf) => match r {
                                    Ok(v) => v,
                                    Err(ref e) if is_udp_transient(e) => continue,
                                    Err(_) => break,
                                }
                            };
                            let cur = s2c_seq;
                            s2c_seq += 1;
                            stot.fetch_add(1, Ordering::Relaxed);
                            if cur >= 10 {
                                let rem = (cur - 10) % 66;
                                if rem == 20 || rem == 21 {
                                    sdrp.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                            }
                            let rel =
                                tokio::time::Instant::now() + Duration::from_millis(one_way_ms);
                            if s2c_tx.send((rel, rbuf[..rn].to_vec())).is_err() {
                                break;
                            }
                        }
                    });

                    (0, c2s_tx)
                });
                let cur = entry.0;
                entry.0 += 1;
                c2s_tot_bg.fetch_add(1, Ordering::Relaxed);
                if cur >= 10 && (cur - 10) % 100 == 50 {
                    c2s_drp_bg.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let rel = tokio::time::Instant::now() + Duration::from_millis(one_way_ms);
                let _ = entry.1.send((rel, buf[..n].to_vec()));
            }
        });

        (port, counters)
    }

    // Per-5-tuple paced 30ms RTT UDP forwarder for A/B #2: models realistic per-flow bottleneck
    // queueing on congested bulk connections while leaving the dedicated fast_lane 5-tuple idle.
    fn start_udp_paced_forwarder(
        up_port: u16,
        one_way_ms: u64,
        s2c_rate_bps: u64,
        s2c_max_queue_bytes: usize,
        sd: CancellationToken,
    ) -> u16 {
        let front = Arc::new(
            UdpSocket::from_std(bind_tuned_std_udp(SocketAddr::from(([127, 0, 0, 1], 0)))).unwrap(),
        );
        let port = front.local_addr().unwrap().port();
        let up_addr = SocketAddr::from(([127, 0, 0, 1], up_port));

        tokio::spawn(async move {
            let mut peers: HashMap<SocketAddr, DelayPktTx> = HashMap::new();
            let mut buf = vec![0u8; 65535];
            loop {
                let (n, peer) = tokio::select! {
                    biased;
                    _ = sd.cancelled() => break,
                    r = front.recv_from(&mut buf) => match r {
                        Ok(v) => v,
                        Err(ref e) if is_udp_transient(e) => continue,
                        Err(_) => break,
                    }
                };
                let tx = peers.entry(peer).or_insert_with(|| {
                    let up_sock = Arc::new(
                        UdpSocket::from_std(bind_tuned_std_udp(SocketAddr::from((
                            [127, 0, 0, 1],
                            0,
                        ))))
                        .unwrap(),
                    );
                    let (c2s_tx, mut c2s_rx) =
                        mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
                    let (s2c_tx, mut s2c_rx) =
                        mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
                    let queued = Arc::new(AtomicUsize::new(0));

                    let (up_send, sd_c2s) = (up_sock.clone(), sd.clone());
                    tokio::spawn(async move {
                        loop {
                            let (rel, pkt) = tokio::select! {
                                biased;
                                _ = sd_c2s.cancelled() => break,
                                r = c2s_rx.recv() => match r {
                                    Some(v) => v,
                                    None => break,
                                }
                            };
                            let now = tokio::time::Instant::now();
                            if rel > now {
                                tokio::select! {
                                    biased;
                                    _ = sd_c2s.cancelled() => break,
                                    _ = tokio::time::sleep_until(rel) => {}
                                }
                            }
                            let _ = up_send.send_to(&pkt, up_addr).await;
                        }
                    });

                    let (cli_send, sd_s2c, q_tx) = (front.clone(), sd.clone(), queued.clone());
                    tokio::spawn(async move {
                        let mut next_tx = tokio::time::Instant::now();
                        loop {
                            let (rel, pkt) = tokio::select! {
                                biased;
                                _ = sd_s2c.cancelled() => break,
                                r = s2c_rx.recv() => match r {
                                    Some(v) => v,
                                    None => break,
                                }
                            };
                            q_tx.fetch_sub(pkt.len(), Ordering::Relaxed);
                            let start = rel.max(next_tx);
                            let now = tokio::time::Instant::now();
                            if start > now {
                                tokio::select! {
                                    biased;
                                    _ = sd_s2c.cancelled() => break,
                                    _ = tokio::time::sleep_until(start) => {}
                                }
                            }
                            let _ = cli_send.send_to(&pkt, peer).await;
                            if s2c_rate_bps > 0 {
                                let ser_ns = (pkt.len() as u128 * 1_000_000_000u128)
                                    / (s2c_rate_bps as u128);
                                next_tx = start + Duration::from_nanos(ser_ns as u64);
                            }
                        }
                    });

                    let (up_rx, sd_rx, q_rx) = (up_sock, sd.clone(), queued);
                    tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65535];
                        loop {
                            let (rn, _) = tokio::select! {
                                biased;
                                _ = sd_rx.cancelled() => break,
                                r = up_rx.recv_from(&mut rbuf) => match r {
                                    Ok(v) => v,
                                    Err(ref e) if is_udp_transient(e) => continue,
                                    Err(_) => break,
                                }
                            };
                            if s2c_max_queue_bytes > 0
                                && q_rx.load(Ordering::Relaxed) + rn > s2c_max_queue_bytes
                            {
                                continue;
                            }
                            q_rx.fetch_add(rn, Ordering::Relaxed);
                            let rel =
                                tokio::time::Instant::now() + Duration::from_millis(one_way_ms);
                            if s2c_tx.send((rel, rbuf[..rn].to_vec())).is_err() {
                                q_rx.fetch_sub(rn, Ordering::Relaxed);
                                break;
                            }
                        }
                    });

                    c2s_tx
                });
                let rel = tokio::time::Instant::now() + Duration::from_millis(one_way_ms);
                let _ = tx.send((rel, buf[..n].to_vec()));
            }
        });

        port
    }

    // Local ECMP UDP proxy for A/B #3: client source port #0 gets 25ms one-way (50ms RTT)
    // and subsequent source ports get 2ms one-way (4ms RTT), with an explicit gate to hold
    // fast-path handshakes until pre-swap baseline probes finish.
    fn start_ecmp_udp_proxy(
        up_port: u16,
        slow_one_way_ms: u64,
        fast_one_way_ms: u64,
        fast_gate: Arc<AtomicBool>,
        sd: CancellationToken,
    ) -> u16 {
        let front = Arc::new(
            UdpSocket::from_std(bind_tuned_std_udp(SocketAddr::from(([127, 0, 0, 1], 0)))).unwrap(),
        );
        let port = front.local_addr().unwrap().port();
        let up_addr = SocketAddr::from(([127, 0, 0, 1], up_port));

        tokio::spawn(async move {
            let mut peers: HashMap<SocketAddr, (usize, u64, PreciseDelayPktTx)> = HashMap::new();
            let mut next_idx = 0usize;
            let mut buf = vec![0u8; 65535];
            loop {
                let (n, peer) = tokio::select! {
                    biased;
                    _ = sd.cancelled() => break,
                    r = front.recv_from(&mut buf) => match r {
                        Ok(v) => v,
                        Err(ref e) if is_udp_transient(e) => continue,
                        Err(_) => break,
                    }
                };
                let entry = peers.entry(peer).or_insert_with(|| {
                    let i = next_idx;
                    next_idx += 1;
                    let ms = if i == 0 {
                        slow_one_way_ms
                    } else {
                        fast_one_way_ms
                    };
                    let up_sock = Arc::new(
                        UdpSocket::from_std(bind_tuned_std_udp(SocketAddr::from((
                            [127, 0, 0, 1],
                            0,
                        ))))
                        .unwrap(),
                    );
                    let (c2s_tx, mut c2s_rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
                    let (s2c_tx, mut s2c_rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();

                    let (up_send, sd_c2s) = (up_sock.clone(), sd.clone());
                    tokio::spawn(async move {
                        loop {
                            let (rel, pkt) = tokio::select! {
                                biased;
                                _ = sd_c2s.cancelled() => break,
                                r = c2s_rx.recv() => match r {
                                    Some(v) => v,
                                    None => break,
                                }
                            };
                            if !sleep_precise_until(rel, &sd_c2s).await {
                                break;
                            }
                            let _ = up_send.send_to(&pkt, up_addr).await;
                        }
                    });

                    let (cli_send, sd_s2c) = (front.clone(), sd.clone());
                    tokio::spawn(async move {
                        loop {
                            let (rel, pkt) = tokio::select! {
                                biased;
                                _ = sd_s2c.cancelled() => break,
                                r = s2c_rx.recv() => match r {
                                    Some(v) => v,
                                    None => break,
                                }
                            };
                            if !sleep_precise_until(rel, &sd_s2c).await {
                                break;
                            }
                            let _ = cli_send.send_to(&pkt, peer).await;
                        }
                    });

                    let (up_rx, sd_rx) = (up_sock, sd.clone());
                    tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65535];
                        loop {
                            let (rn, _) = tokio::select! {
                                biased;
                                _ = sd_rx.cancelled() => break,
                                r = up_rx.recv_from(&mut rbuf) => match r {
                                    Ok(v) => v,
                                    Err(ref e) if is_udp_transient(e) => continue,
                                    Err(_) => break,
                                }
                            };
                            let rel = Instant::now() + Duration::from_millis(ms);
                            if s2c_tx.send((rel, rbuf[..rn].to_vec())).is_err() {
                                break;
                            }
                        }
                    });

                    (i, ms, c2s_tx)
                });
                if entry.0 >= 1 && !fast_gate.load(Ordering::Acquire) {
                    continue;
                }
                let rel = Instant::now() + Duration::from_millis(entry.1);
                let _ = entry.2.send((rel, buf[..n].to_vec()));
            }
        });

        port
    }

    async fn bench_204_ttfb_us(ob: &Arc<dyn OutboundHandler>) -> u64 {
        let meta = Metadata::from_target(
            Network::Tcp,
            "AB204",
            None,
            TargetAddr::Ip(HALO_BENCH_TCP_TARGET),
        );
        let t0 = Instant::now();
        let mut s = ob
            .dial_tcp(&meta)
            .await
            .expect("AB /generate_204 dial")
            .stream;
        s.write_all(
            b"GET /generate_204 HTTP/1.1\r\nHost: 198.18.0.0:1\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("AB /generate_204 write");
        s.flush().await.expect("AB /generate_204 flush");
        let mut resp = Vec::with_capacity(128);
        tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut resp))
            .await
            .expect("AB /generate_204 timeout")
            .expect("AB /generate_204 read");
        let ttfb_us = t0.elapsed().as_micros() as u64;
        let end = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("AB /generate_204 header end");
        assert!(
            resp[..end].starts_with(b"HTTP/1.1 204"),
            "expected HTTP 204, got {:?}",
            String::from_utf8_lossy(&resp[..end])
        );
        ttfb_us
    }

    async fn bench_down_once(ob: &Arc<dyn OutboundHandler>, bytes: usize) {
        let meta = Metadata::from_target(
            Network::Tcp,
            "ABDown",
            None,
            TargetAddr::Ip(HALO_BENCH_TCP_TARGET),
        );
        let mut s = ob.dial_tcp(&meta).await.expect("AB /__down dial").stream;
        let req = format!(
            "GET /__down?bytes={bytes} HTTP/1.1\r\nHost: 198.18.0.0:1\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.expect("AB /__down write");
        s.flush().await.expect("AB /__down flush");
        let mut hdr = Vec::with_capacity(512);
        let mut tmp = vec![0u8; 64 * 1024];
        let mut body_len = 0usize;
        let mut hdr_done = false;
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let n = s.read(&mut tmp).await.expect("AB /__down read");
                if n == 0 {
                    break;
                }
                if !hdr_done {
                    hdr.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = hdr.windows(4).position(|w| w == b"\r\n\r\n") {
                        assert!(
                            hdr[..pos].starts_with(b"HTTP/1.1 200"),
                            "expected 200 for /__down, got {:?}",
                            String::from_utf8_lossy(&hdr[..pos])
                        );
                        body_len += hdr.len() - (pos + 4);
                        hdr_done = true;
                    }
                } else {
                    body_len += n;
                }
            }
        })
        .await
        .expect("AB /__down timeout");
        assert!(
            hdr_done && body_len == bytes,
            "AB /__down mismatch: {body_len}/{bytes}"
        );
    }

    init_crypto_provider();
    let tel = HaloTelemetry::global();
    let test_init_quic = tel.carriers[CARRIER_QUIC]
        .active_conns
        .load(Ordering::Relaxed);
    let test_init_h2 = tel.carriers[CARRIER_H2]
        .active_conns
        .load(Ordering::Relaxed);
    let test_init_udp_act = tel.udp_sessions_active.load(Ordering::Relaxed);
    let test_init_udp_q = tel.udp_queued_bytes.load(Ordering::Relaxed);

    let cdir = tempfile::tempdir().unwrap();
    let dns = DnsResolver::new(
        &Default::default(),
        &Default::default(),
        Arc::new(GeoDatabase::open(cdir.path())),
        false,
    );
    let build_ob = |yaml: &str| -> Arc<dyn OutboundHandler> {
        let pc: ProxyConfig = serde_yaml::from_str(yaml).unwrap();
        build_outbound(&pc, dns.clone(), true).unwrap()
    };

    let halo_pw = "v0211-halo-ab-quant-secret-key";
    let mut rows: Vec<AbReportRow> = Vec::new();

    // ==================== Section 1: A/B #1 — 4-Way Sharded vs 1-Stream Stream-UDP ====================
    let mut noisy_opt: Option<TargetAddr> = None;
    let mut inter_opts: [Option<TargetAddr>; 3] = [None, None, None];
    for port in 20_000u16..22_000u16 {
        let tgt = TargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], port)));
        match halo_udp_shard_bucket(&tgt) {
            0 if noisy_opt.is_none() => noisy_opt = Some(tgt),
            b @ 1..=3 if inter_opts[b - 1].is_none() => inter_opts[b - 1] = Some(tgt),
            _ => {}
        }
        if noisy_opt.is_some() && inter_opts.iter().all(Option::is_some) {
            break;
        }
    }
    let noisy_target = noisy_opt.expect("noisy bucket 0 target");
    let inter_targets: [TargetAddr; 3] = [
        inter_opts[0].clone().expect("interactive bucket 1 target"),
        inter_opts[1].clone().expect("interactive bucket 2 target"),
        inter_opts[2].clone().expect("interactive bucket 3 target"),
    ];
    assert_eq!(halo_udp_shard_bucket(&noisy_target), 0);
    for (i, t) in inter_targets.iter().enumerate() {
        assert_eq!(halo_udp_shard_bucket(t), i + 1);
    }

    let run_ab1_case = |max_bidi: u32, tag: &'static str| {
        let noisy_tgt = noisy_target.clone();
        let inter_tgts = inter_targets.clone();
        let dns_c = dns.clone();
        async move {
            let case_sd = CancellationToken::new();
            let sni = format!("ab1-{tag}.halo.test");
            let (mock_port, opened_shards) =
                start_mock_halo_quic_peer(max_bidi, &sni, case_sd.clone());
            let (fwd_port, imp_cnt) = start_udp_impair_forwarder(mock_port, 15, case_sd.clone());

            let ob_yaml = format!(
                "name: ab1-{tag}\ntype: halo\nserver: 127.0.0.1\nport: {fwd_port}\npassword: \"{halo_pw}\"\nnetwork: auto\nudp-relay-mode: stream\nauto-headstart-ms: 1500\nsni: {sni}\nskip-cert-verify: true\nudp: true\n"
            );
            let pc: ProxyConfig = serde_yaml::from_str(&ob_yaml).unwrap();
            let ob = build_outbound(&pc, dns_c, true).unwrap();

            // Warm QUIC connection via 1 short TCP echo so auth_gate==1 and bidi credit returns
            let warm_meta = Metadata::from_target(
                Network::Tcp,
                "AB1Warm",
                None,
                TargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], 9999))),
            );
            {
                let mut ws = ob.dial_tcp(&warm_meta).await.expect("AB1 warm dial").stream;
                ws.write_all(b"warm").await.unwrap();
                ws.flush().await.unwrap();
                let _ = ws.shutdown().await;
                let mut got = [0u8; 4];
                tokio::time::timeout(Duration::from_secs(5), ws.read_exact(&mut got))
                    .await
                    .expect("AB1 warm timeout")
                    .expect("AB1 warm read");
                assert_eq!(&got, b"warm");
            }
            tokio::time::sleep(Duration::from_millis(120)).await;

            let udp_meta = Metadata::from_target(Network::Udp, "AB1Udp", None, noisy_tgt.clone());
            let relay = ob.dial_udp(&udp_meta).await.expect("AB1 dial_udp").conn;

            const PROBES_PER_TARGET: usize = 30;
            const TOTAL_PROBES: usize = PROBES_PER_TARGET * 3;
            let mut waiter_slots: Vec<ProbeWaiter> = Vec::with_capacity(TOTAL_PROBES);
            waiter_slots.resize_with(TOTAL_PROBES, || None);
            let waiters: ProbeWaiterTable = Arc::new(std::sync::Mutex::new(waiter_slots));

            let rx_cancel = CancellationToken::new();
            let rx_task = {
                let r = relay.clone();
                let w = waiters.clone();
                let tgts = inter_tgts.clone();
                let cc = rx_cancel.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    loop {
                        let res = tokio::select! {
                            biased;
                            _ = cc.cancelled() => break,
                            v = r.recv_from(&mut buf) => v,
                        };
                        let Ok((n, from)) = res else {
                            break;
                        };
                        if n == 64 && buf[0] == 0xAA {
                            let tidx = buf[1] as usize;
                            let seq = u32::from_be_bytes(buf[2..6].try_into().unwrap()) as usize;
                            if tidx < 3 && seq < PROBES_PER_TARGET {
                                assert_eq!(
                                    from, tgts[tidx],
                                    "AB1({tag}) echo source mismatch for target {tidx}"
                                );
                                let slot = tidx * PROBES_PER_TARGET + seq;
                                let entry = w.lock().unwrap()[slot].take();
                                if let Some((t0, tx)) = entry {
                                    let _ = tx.send(t0.elapsed().as_micros() as u64);
                                }
                            }
                        }
                    }
                })
            };

            let noisy_stop = CancellationToken::new();
            let noisy_task = {
                let r = relay.clone();
                let tgt = noisy_tgt.clone();
                let cc = noisy_stop.clone();
                tokio::spawn(async move {
                    let mut pkt = vec![0xFFu8; 4096];
                    let mut seq = 0u32;
                    loop {
                        if cc.is_cancelled() {
                            break;
                        }
                        for _ in 0..2 {
                            pkt[1..5].copy_from_slice(&seq.to_be_bytes());
                            seq = seq.wrapping_add(1);
                            if r.send_to(&pkt, &tgt).await.is_err() {
                                return;
                            }
                        }
                        tokio::select! {
                            biased;
                            _ = cc.cancelled() => break,
                            _ = tokio::time::sleep(Duration::from_millis(12)) => {}
                        }
                    }
                })
            };

            // Let noisy 4 KiB burst establish active stream traffic + drops before probing
            tokio::time::sleep(Duration::from_millis(100)).await;

            let mut probe_handles = Vec::with_capacity(3);
            for (tidx, tgt_ref) in inter_tgts.iter().enumerate() {
                let r = relay.clone();
                let tgt = tgt_ref.clone();
                let w = waiters.clone();
                probe_handles.push(tokio::spawn(async move {
                    if tidx > 0 {
                        tokio::time::sleep(Duration::from_millis((tidx as u64) * 3)).await;
                    }
                    let mut rtts = Vec::with_capacity(PROBES_PER_TARGET);
                    let mut pkt = [0xAAu8; 64];
                    pkt[1] = tidx as u8;
                    for seq in 0..PROBES_PER_TARGET {
                        pkt[2..6].copy_from_slice(&(seq as u32).to_be_bytes());
                        let (tx, rx) = oneshot::channel::<u64>();
                        let slot = tidx * PROBES_PER_TARGET + seq;
                        {
                            w.lock().unwrap()[slot] = Some((Instant::now(), tx));
                        }
                        if let Err(e) = r.send_to(&pkt, &tgt).await {
                            panic!(
                                "AB1({tag}) interactive send failed: {e:#}; pool={:?}",
                                find_pool(&format!("ab1-{tag}"))
                            );
                        }
                        if let Ok(Ok(us)) = tokio::time::timeout(Duration::from_secs(5), rx).await {
                            rtts.push(us);
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    rtts
                }));
            }

            let mut all_rtts = Vec::with_capacity(TOTAL_PROBES);
            for h in probe_handles {
                all_rtts.extend(h.await.unwrap());
            }

            noisy_stop.cancel();
            let _ = noisy_task.await;
            rx_cancel.cancel();
            let _ = rx_task.await;

            let opened = opened_shards.load(Ordering::Relaxed);
            let ct = imp_cnt.c2s_total.load(Ordering::Relaxed).max(1) as f64;
            let cd = imp_cnt.c2s_dropped.load(Ordering::Relaxed) as f64;
            let st = imp_cnt.s2c_total.load(Ordering::Relaxed).max(1) as f64;
            let sd_c = imp_cnt.s2c_dropped.load(Ordering::Relaxed) as f64;

            drop(relay);
            drop(ob);
            case_sd.cancel();
            tokio::time::sleep(Duration::from_millis(60)).await;

            let rcvd = all_rtts.len();
            Ab1RunResult {
                stats: summarize_us(all_rtts),
                rcvd,
                sent: TOTAL_PROBES,
                opened_shards: opened,
                c2s_drop_pct: cd * 100.0 / ct,
                s2c_drop_pct: sd_c * 100.0 / st,
            }
        }
    };

    let ab1_single = run_ab1_case(1, "1stream").await;
    let ab1_sharded = run_ab1_case(16, "4shard").await;

    assert_eq!(
        ab1_single.opened_shards, 1,
        "A/B #1 baseline (max_bidi=1) must open exactly 1 UDP shard stream, got {}",
        ab1_single.opened_shards
    );
    assert_eq!(
        ab1_sharded.opened_shards, 4,
        "A/B #1 4-shard (max_bidi=16) must open exactly 4 UDP shard streams, got {}",
        ab1_sharded.opened_shards
    );
    assert_eq!(
        ab1_single.rcvd, ab1_single.sent,
        "A/B #1 1-stream must achieve 100% delivery ({}/{})",
        ab1_single.rcvd, ab1_single.sent
    );
    assert_eq!(
        ab1_sharded.rcvd, ab1_sharded.sent,
        "A/B #1 4-shard must achieve 100% delivery ({}/{})",
        ab1_sharded.rcvd, ab1_sharded.sent
    );
    assert!(
        ab1_sharded.stats.p95_ms <= ab1_single.stats.p95_ms,
        "A/B #1: 4-shard interactive P95 ({:.2}ms) must not regress behind 1-stream ({:.2}ms)",
        ab1_sharded.stats.p95_ms,
        ab1_single.stats.p95_ms
    );
    let ab1_p95_delta_ms = ab1_single.stats.p95_ms - ab1_sharded.stats.p95_ms;
    let ab1_p95_speedup = if ab1_sharded.stats.p95_ms > 0.0 {
        ab1_single.stats.p95_ms / ab1_sharded.stats.p95_ms
    } else {
        1.0
    };

    rows.push(AbReportRow {
        section: "A/B #1 Sharded UDP".into(),
        variant: "1-stream (max_bidi=1)".into(),
        n: ab1_single.stats.n,
        p50: format!("{:.2}", ab1_single.stats.p50_ms),
        p95: format!("{:.2}", ab1_single.stats.p95_ms),
        p99: format!("{:.2}", ab1_single.stats.p99_ms),
        delivery: format!("{}/{} (100.0%)", ab1_single.rcvd, ab1_single.sent),
        notes: format!(
            "shards={}, c2s_loss={:.1}%, s2c_loss={:.1}%",
            ab1_single.opened_shards, ab1_single.c2s_drop_pct, ab1_single.s2c_drop_pct
        ),
    });
    rows.push(AbReportRow {
        section: "A/B #1 Sharded UDP".into(),
        variant: "4-shard (max_bidi=16)".into(),
        n: ab1_sharded.stats.n,
        p50: format!("{:.2}", ab1_sharded.stats.p50_ms),
        p95: format!("{:.2}", ab1_sharded.stats.p95_ms),
        p99: format!("{:.2}", ab1_sharded.stats.p99_ms),
        delivery: format!("{}/{} (100.0%)", ab1_sharded.rcvd, ab1_sharded.sent),
        notes: format!(
            "shards={}, P95 delta=-{:.2}ms ({:.2}x), c2s_loss={:.1}%, s2c_loss={:.1}%",
            ab1_sharded.opened_shards,
            ab1_p95_delta_ms,
            ab1_p95_speedup,
            ab1_sharded.c2s_drop_pct,
            ab1_sharded.s2c_drop_pct
        ),
    });

    // ==================== Real Halo Server for Sections 2, 3, 4 ====================
    let srv_sd = CancellationToken::new();
    let mut used_ports = Vec::new();
    let p_halo = free_dual_port(&mut used_ports);
    let srv_yaml = format!(
        r#"mixed-port: 0
log-level: error
listeners:
  - name: v0211-ab-halo
    type: halo
    listen: 127.0.0.1
    port: {p_halo}
    self-signed: true
    password: "{halo_pw}"
    congestion-controller: bbr
    sni: localhost
    udp: true
"#
    );
    let sdir = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml(&srv_yaml).unwrap();
    let tun = Tunnel::from_config(cfg.clone(), sdir.path()).unwrap();
    let rb = LiveInboundRebinder::new(&tun, sdir.path().to_path_buf(), srv_sd.clone(), false);
    tun.set_inbound_rebinder(rb.clone());
    rb.sync_listeners(&cfg.listeners, cfg.ipv6).await.unwrap();

    // ==================== Section 2: A/B #2 — Fast Lane Short-Flow Isolation vs Bulk Contention ====================
    let s2_sd = CancellationToken::new();
    let p_ab2_fwd = start_udp_paced_forwarder(p_halo, 15, 300_000, 192 * 1024, s2_sd.clone());

    let run_ab2_variant = |ob: Arc<dyn OutboundHandler>, pool_name: String, expect_fast: bool| async move {
        // Warm up connection and prewarm quicFastLane
        let _ = bench_204_ttfb_us(&ob).await;
        let _ = bench_204_ttfb_us(&ob).await;
        if expect_fast {
            let dl = Instant::now() + Duration::from_secs(3);
            while Instant::now() < dl {
                if find_pool(&pool_name).is_some_and(|s| s["quicFastLane"] == true) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert_eq!(
                find_pool(&pool_name).and_then(|s| s["quicFastLane"].as_bool()),
                Some(true),
                "A/B #2: expected quicFastLane == true on {pool_name}"
            );
        }

        // Launch 4 concurrent 1.5 MiB /__down bulk downloads staggered across general[0..4]
        let bulk_done = CancellationToken::new();
        let mut bulk_tasks = Vec::with_capacity(4);
        for i in 0..4usize {
            if i > 0 {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            let obc = ob.clone();
            let cc = bulk_done.clone();
            bulk_tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = cc.cancelled() => break,
                        _ = bench_down_once(&obc, 1536 * 1024) => {}
                    }
                }
            }));
        }

        let dl_bulk = Instant::now() + Duration::from_secs(4);
        while Instant::now() < dl_bulk {
            let bcnt = find_pool(&pool_name)
                .and_then(|s| s["quicBulkStreams"].as_u64())
                .unwrap_or(0);
            if bcnt >= 4 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;

        let mut probes = Vec::with_capacity(20);
        for _ in 0..20 {
            probes.push(bench_204_ttfb_us(&ob).await);
        }

        bulk_done.cancel();
        for t in bulk_tasks {
            let _ = t.await;
        }
        summarize_us(probes)
    };

    let ob_ab2_fast_name = "ab2-quic-fastlane";
    let ob_ab2_fast = build_ob(&format!(
        "name: {ob_ab2_fast_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_ab2_fwd}\npassword: \"{halo_pw}\"\nnetwork: quic\nsni: ab2-fast.halo.test\nskip-cert-verify: true\n"
    ));
    let ab2_fast = run_ab2_variant(ob_ab2_fast, ob_ab2_fast_name.to_string(), true).await;

    let ob_ab2_bulk_name = "ab2-quic-bulk-contended";
    let ob_ab2_bulk = build_ob(&format!(
        "name: {ob_ab2_bulk_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_ab2_fwd}\npassword: \"{halo_pw}\"\nnetwork: quic\ntraffic-class: bulk\nsni: ab2-bulk.halo.test\nskip-cert-verify: true\n"
    ));
    let ab2_bulk = run_ab2_variant(ob_ab2_bulk, ob_ab2_bulk_name.to_string(), false).await;
    s2_sd.cancel();

    assert!(
        ab2_fast.p95_ms < ab2_bulk.p95_ms && ab2_fast.p95_ms < 120.0,
        "A/B #2: fast_lane P95 ({:.2}ms) must be strictly lower than bulk-contended P95 ({:.2}ms) and < 120ms",
        ab2_fast.p95_ms,
        ab2_bulk.p95_ms
    );
    let ab2_p95_delta_ms = ab2_bulk.p95_ms - ab2_fast.p95_ms;
    let ab2_p95_speedup = if ab2_fast.p95_ms > 0.0 {
        ab2_bulk.p95_ms / ab2_fast.p95_ms
    } else {
        1.0
    };

    rows.push(AbReportRow {
        section: "A/B #2 Fast Lane".into(),
        variant: "bulk-contended (traffic-class=bulk)".into(),
        n: ab2_bulk.n,
        p50: format!("{:.2}", ab2_bulk.p50_ms),
        p95: format!("{:.2}", ab2_bulk.p95_ms),
        p99: format!("{:.2}", ab2_bulk.p99_ms),
        delivery: format!("{}/20 (100.0%)", ab2_bulk.n),
        notes: "4x 1.5MiB /__down bulk @ 300KB/s, never_fast_lane=true".into(),
    });
    rows.push(AbReportRow {
        section: "A/B #2 Fast Lane".into(),
        variant: "quicFastLane (normal)".into(),
        n: ab2_fast.n,
        p50: format!("{:.2}", ab2_fast.p50_ms),
        p95: format!("{:.2}", ab2_fast.p95_ms),
        p99: format!("{:.2}", ab2_fast.p99_ms),
        delivery: format!("{}/20 (100.0%)", ab2_fast.n),
        notes: format!(
            "4x 1.5MiB /__down bulk @ 300KB/s, P95 delta=-{:.2}ms ({:.2}x)",
            ab2_p95_delta_ms, ab2_p95_speedup
        ),
    });

    // ==================== Section 3: A/B #3 — ECMP Slow-Tuple Pinning / Reroll ====================
    let s3_sd = CancellationToken::new();
    let fast_gate = Arc::new(AtomicBool::new(false));
    let p_ab3_ecmp = start_ecmp_udp_proxy(p_halo, 25, 2, fast_gate.clone(), s3_sd.clone());
    let ecmp_name = "ab3-ecmp-reroll";
    let ob_ecmp = build_ob(&format!(
        "name: {ecmp_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_ab3_ecmp}\npassword: \"{halo_pw}\"\nnetwork: quic\nsni: ab3-ecmp.halo.test\nskip-cert-verify: true\n"
    ));

    // Warm slow source port #0 (50ms RTT), then measure 10 warm /generate_204 probes BEFORE swap
    let _ = bench_204_ttfb_us(&ob_ecmp).await;
    let mut pre_swap_us = Vec::with_capacity(10);
    for _ in 0..10 {
        pre_swap_us.push(bench_204_ttfb_us(&ob_ecmp).await);
    }
    let pre_snap = find_pool(ecmp_name).expect("A/B #3 pre-swap pool snapshot");
    assert_eq!(
        pre_snap["quicFastLane"], false,
        "A/B #3: pre-swap probes must run before fast_lane connects: {pre_snap}"
    );
    assert_eq!(
        pre_snap["quicEcmpSwaps"].as_u64(),
        Some(0),
        "A/B #3: pre-swap probes must run before ECMP swap: {pre_snap}"
    );
    let ab3_pre = summarize_us(pre_swap_us);

    // Release subsequent fast source ports (4ms RTT) and allow fast_lane + ECMP reroll to complete
    fast_gate.store(true, Ordering::Release);
    let dl_fl = Instant::now() + Duration::from_secs(4);
    while Instant::now() < dl_fl {
        if find_pool(ecmp_name).is_some_and(|s| s["quicFastLane"] == true) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    tokio::time::sleep(Duration::from_millis(30)).await;

    let dl_sw = Instant::now() + Duration::from_secs(4);
    while Instant::now() < dl_sw {
        let _ = bench_204_ttfb_us(&ob_ecmp).await;
        if find_pool(ecmp_name).is_some_and(|s| s["quicEcmpSwaps"].as_u64().unwrap_or(0) >= 1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    tokio::time::sleep(Duration::from_millis(30)).await;

    let swap_snap = find_pool(ecmp_name).expect("A/B #3 post-swap pool snapshot");
    let ecmp_swaps = swap_snap["quicEcmpSwaps"].as_u64().unwrap_or(0);
    assert!(
        ecmp_swaps >= 1,
        "A/B #3: expected quicEcmpSwaps >= 1 after releasing fast ports, got {swap_snap}"
    );

    let mut post_swap_us = Vec::with_capacity(15);
    for _ in 0..15 {
        post_swap_us.push(bench_204_ttfb_us(&ob_ecmp).await);
    }
    let ab3_post = summarize_us(post_swap_us);
    let ab3_p95_drop_ms = ab3_pre.p95_ms - ab3_post.p95_ms;
    assert!(
        ab3_p95_drop_ms >= 25.0,
        "A/B #3: expected post-swap P95 to drop by >= 25ms, got pre={:.2}ms -> post={:.2}ms (drop={:.2}ms, swaps={ecmp_swaps})",
        ab3_pre.p95_ms,
        ab3_post.p95_ms,
        ab3_p95_drop_ms
    );
    drop(ob_ecmp);
    s3_sd.cancel();

    rows.push(AbReportRow {
        section: "A/B #3 ECMP Reroll".into(),
        variant: "pre-swap (port #0, 50ms RTT)".into(),
        n: ab3_pre.n,
        p50: format!("{:.2}", ab3_pre.p50_ms),
        p95: format!("{:.2}", ab3_pre.p95_ms),
        p99: format!("{:.2}", ab3_pre.p99_ms),
        delivery: format!("{}/10 (100.0%)", ab3_pre.n),
        notes: "quicEcmpSwaps=0, quicFastLane=false".into(),
    });
    rows.push(AbReportRow {
        section: "A/B #3 ECMP Reroll".into(),
        variant: "post-swap (fast port, 4ms RTT)".into(),
        n: ab3_post.n,
        p50: format!("{:.2}", ab3_post.p50_ms),
        p95: format!("{:.2}", ab3_post.p95_ms),
        p99: format!("{:.2}", ab3_post.p99_ms),
        delivery: format!("{}/15 (100.0%)", ab3_post.n),
        notes: format!("quicEcmpSwaps={ecmp_swaps}, P95 drop={ab3_p95_drop_ms:.2}ms"),
    });

    // ==================== Section 4: Session & Pool Reclamation Baseline ====================
    // Wait for prior sections' dropped outbounds to finish async teardown before recording baseline
    let dl_settle = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl_settle {
        if tel.carriers[CARRIER_QUIC]
            .active_conns
            .load(Ordering::Relaxed)
            == test_init_quic
            && tel.carriers[CARRIER_H2]
                .active_conns
                .load(Ordering::Relaxed)
                == test_init_h2
            && tel.udp_sessions_active.load(Ordering::Relaxed) == test_init_udp_act
            && tel.udp_queued_bytes.load(Ordering::Relaxed) == test_init_udp_q
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let base_quic = tel.carriers[CARRIER_QUIC]
        .active_conns
        .load(Ordering::Relaxed);
    let base_h2 = tel.carriers[CARRIER_H2]
        .active_conns
        .load(Ordering::Relaxed);
    let base_udp_act = tel.udp_sessions_active.load(Ordering::Relaxed);
    let base_udp_q = tel.udp_queued_bytes.load(Ordering::Relaxed);

    let s4_name = "ab4-sharded-reclaim";
    let ob_s4 = build_ob(&format!(
        "name: {s4_name}\ntype: halo\nserver: 127.0.0.1\nport: {p_halo}\npassword: \"{halo_pw}\"\nnetwork: auto\nudp-relay-mode: stream\nsni: ab4-reclaim.halo.test\nskip-cert-verify: true\nudp: true\n"
    ));
    let _ = bench_204_ttfb_us(&ob_s4).await;
    let _ = bench_204_ttfb_us(&ob_s4).await;
    let dl_s4_fl = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl_s4_fl {
        if find_pool(s4_name).is_some_and(|s| {
            s["quicGeneralConns"].as_u64().unwrap_or(0) >= 1 && s["quicFastLane"] == true
        }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let echo_tgt = TargetAddr::Ip(HALO_ECHO_TARGET);
    let s4_udp_meta = Metadata::from_target(Network::Udp, "AB4", None, echo_tgt.clone());
    let mut s4_relays = Vec::with_capacity(32);
    let mut s4_buf = [0u8; 256];
    let mut s4_echo_ok = 0usize;
    for i in 0usize..32 {
        let relay = ob_s4
            .dial_udp(&s4_udp_meta)
            .await
            .expect("AB4 dial_udp")
            .conn;
        for shard_probe in 0u8..4 {
            let msg = format!("AB4-S{i:02}-H{shard_probe}");
            relay.send_to(msg.as_bytes(), &echo_tgt).await.unwrap();
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(3), relay.recv_from(&mut s4_buf))
                    .await
                    .expect("AB4 echo timeout")
                    .unwrap();
            assert_eq!(from, echo_tgt);
            assert_eq!(&s4_buf[..n], msg.as_bytes());
            s4_echo_ok += 1;
        }
        s4_relays.push(relay);
    }

    let active_udp_delta = tel
        .udp_sessions_active
        .load(Ordering::Relaxed)
        .saturating_sub(base_udp_act);
    let active_quic_delta = tel.carriers[CARRIER_QUIC]
        .active_conns
        .load(Ordering::Relaxed)
        .saturating_sub(base_quic);
    let active_h2_delta = tel.carriers[CARRIER_H2]
        .active_conns
        .load(Ordering::Relaxed)
        .saturating_sub(base_h2);
    let active_q_delta = tel
        .udp_queued_bytes
        .load(Ordering::Relaxed)
        .saturating_sub(base_udp_q);

    assert_eq!(
        active_udp_delta, 32,
        "Section 4: 32 sharded HybridStreamUdpRelay sessions must increment udp_sessions_active by 32 (1 per session, not 4x=128), got {active_udp_delta}"
    );
    assert!(
        active_quic_delta >= 1,
        "Section 4: expected >= 1 active QUIC connection while 32 relays are open, got {active_quic_delta}"
    );
    assert_eq!(
        active_h2_delta, 0,
        "Section 4: warm QUIC sharded UDP must open 0 H2 connections, got {active_h2_delta}"
    );
    assert_eq!(
        active_q_delta, 0,
        "Section 4: drained sharded stream-UDP relays must have 0 queued bytes delta, got {active_q_delta}"
    );

    let t_reclaim = Instant::now();
    drop(s4_relays);
    drop(ob_s4);
    let dl_rec = Instant::now() + Duration::from_secs(2);
    let mut reclaimed = false;
    while Instant::now() < dl_rec {
        if tel.udp_sessions_active.load(Ordering::Relaxed) == base_udp_act
            && tel.udp_queued_bytes.load(Ordering::Relaxed) == base_udp_q
            && tel.carriers[CARRIER_QUIC]
                .active_conns
                .load(Ordering::Relaxed)
                == base_quic
            && tel.carriers[CARRIER_H2]
                .active_conns
                .load(Ordering::Relaxed)
                == base_h2
        {
            reclaimed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let reclaim_ms = t_reclaim.elapsed().as_secs_f64() * 1000.0;
    let end_udp_delta = tel
        .udp_sessions_active
        .load(Ordering::Relaxed)
        .saturating_sub(base_udp_act);
    let end_q_delta = tel
        .udp_queued_bytes
        .load(Ordering::Relaxed)
        .saturating_sub(base_udp_q);
    let end_quic_delta = tel.carriers[CARRIER_QUIC]
        .active_conns
        .load(Ordering::Relaxed)
        .saturating_sub(base_quic);
    let end_h2_delta = tel.carriers[CARRIER_H2]
        .active_conns
        .load(Ordering::Relaxed)
        .saturating_sub(base_h2);
    assert!(
        reclaimed,
        "Section 4: counters did not return to baseline within 2s (udp_delta={end_udp_delta}, queued_delta={end_q_delta}, quic_delta={end_quic_delta}, h2_delta={end_h2_delta})"
    );

    let (ws_b, _) = process_memory_bytes();
    let rss_mb = ws_b as f64 / (1024.0 * 1024.0);
    rows.push(AbReportRow {
        section: "Sec #4 Reclamation".into(),
        variant: "32x HybridStreamUdpRelay (4-shard)".into(),
        n: s4_echo_ok,
        p50: "-".into(),
        p95: "-".into(),
        p99: "-".into(),
        delivery: format!("{s4_echo_ok}/128 (100.0%)"),
        notes: format!(
            "active(udp=+{active_udp_delta},quic=+{active_quic_delta},h2=+{active_h2_delta},q=+{active_q_delta}) -> 0 delta in {reclaim_ms:.1}ms, RSS={rss_mb:.1} MiB"
        ),
    });

    println!("\n=== V0211_HALO_MECHANISM_AB_QUANTIFICATION ===");
    println!(
        "| Section | Variant | N | P50 (ms) | P95 (ms) | P99 (ms) | Delivery | Notes / Delta |"
    );
    println!("| :--- | :--- | ---: | ---: | ---: | ---: | :---: | :--- |");
    for r in &rows {
        println!(
            "| {} | {} | {} | {} | {} | {} | {} | {} |",
            r.section, r.variant, r.n, r.p50, r.p95, r.p99, r.delivery, r.notes
        );
    }
    println!(
        "v0.21.1 A/B summary: sharded_udp(p95 {:.2}ms vs {:.2}ms, delta=-{:.2}ms, {:.2}x); fast_lane(p95 {:.2}ms vs {:.2}ms, delta=-{:.2}ms, {:.2}x); ecmp_reroll(p95 {:.2}ms -> {:.2}ms, drop={:.2}ms, swaps={}); reclaim(32 sessions -> 0 delta in {:.1}ms)",
        ab1_sharded.stats.p95_ms,
        ab1_single.stats.p95_ms,
        ab1_p95_delta_ms,
        ab1_p95_speedup,
        ab2_fast.p95_ms,
        ab2_bulk.p95_ms,
        ab2_p95_delta_ms,
        ab2_p95_speedup,
        ab3_pre.p95_ms,
        ab3_post.p95_ms,
        ab3_p95_drop_ms,
        ecmp_swaps,
        reclaim_ms,
    );

    srv_sd.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn bench_halo_v2_auth_scale_and_h2_1024_users() {
    use fletch::transport::h2::h2_client_handshake;
    use fletch::transport::halo::{
        derive_master_key, encode_auth_token_at, encode_auth_token_v2_at, HaloServerAuth, EKM_CTX,
        EKM_LABEL, REPLAY_BUCKET_SECS,
    };
    use fletch::transport::tls::{connect_tls, TlsOptions};
    use serde_json::json;

    init_crypto_provider();
    let r2 = |v: f64| (v * 100.0).round() / 100.0;
    let mut rows = Vec::new();
    let ekm_bench = [0x44u8; 32];
    for &n_users in &[1usize, 16, 128, 1024] {
        let users: Vec<(String, String)> = (0..n_users)
            .map(|i| (format!("u{i}"), format!("bench-user-secret-{i:04}")))
            .collect();
        let last_mk = derive_master_key(&users[n_users - 1].1);
        let auth = HaloServerAuth::new(users, false).unwrap();
        let v1_iters = if n_users >= 1024 { 400usize } else { 2000usize };
        let v2_iters = 4000usize;
        let base_ts = 1_800_000_000u64;

        let v1_tokens: Vec<(String, u64)> = (0..v1_iters)
            .map(|i| {
                let ts = base_ts + ((i / 200) as u64) * REPLAY_BUCKET_SECS;
                let nonce = (i as u64 + 1).to_le_bytes();
                (
                    encode_auth_token_at(&last_mk, &ekm_bench, false, ts, nonce),
                    ts,
                )
            })
            .collect();
        let v2_tokens: Vec<(String, u64)> = (0..v2_iters)
            .map(|i| {
                let ts = base_ts + ((i / 200) as u64) * REPLAY_BUCKET_SECS;
                let nonce = (i as u64 + 100_001).to_le_bytes();
                (
                    encode_auth_token_v2_at(&last_mk, &ekm_bench, false, ts, nonce),
                    ts,
                )
            })
            .collect();

        let t_v1 = Instant::now();
        for (tok, ts) in &v1_tokens {
            let ok = auth.verify_at(tok, &ekm_bench, *ts);
            assert!(ok.is_some());
            black_box(ok);
        }
        let v1_ns = t_v1.elapsed().as_nanos() as f64 / v1_iters as f64;

        let t_v2 = Instant::now();
        for (tok, ts) in &v2_tokens {
            let ok = auth.verify_at(tok, &ekm_bench, *ts);
            assert!(ok.is_some());
            black_box(ok);
        }
        let v2_ns = t_v2.elapsed().as_nanos() as f64 / v2_iters as f64;

        rows.push(json!({
            "users": n_users,
            "v1NsPerVerify": r2(v1_ns),
            "v1OpsPerSec": (1_000_000_000.0 / v1_ns.max(1.0)).round() as u64,
            "v2NsPerVerify": r2(v2_ns),
            "v2OpsPerSec": (1_000_000_000.0 / v2_ns.max(1.0)).round() as u64,
            "speedup": r2(v1_ns / v2_ns.max(1.0)),
        }));
    }

    // 2. Direct HTTP/2 multi-stream latency: 1 user vs 1,024 users (v2 and legacy v1 cached)
    async fn bench_h2_streams(n_users: usize, use_v2: bool, n_streams: usize) -> f64 {
        use fletch::inbound::LiveInboundRebinder;
        use std::net::TcpListener as StdTcpListener;
        use tokio::net::TcpStream;

        let tcp_probe = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp_probe.local_addr().unwrap().port();
        drop(tcp_probe);

        let mut yaml = format!(
            "listeners:\n  - name: halo-h2-bench-{n_users}-{}\n    type: halo\n    listen: 127.0.0.1\n    port: {port}\n    self-signed: true\n    udp: false\n    users:\n",
            if use_v2 { "v2" } else { "v1" }
        );
        for i in 0..n_users {
            yaml.push_str(&format!(
                "      - username: u{i}\n        password: \"h2-bench-secret-{i:04}\"\n"
            ));
        }
        let last_pw = format!("h2-bench-secret-{:04}", n_users - 1);
        let sdir = tempfile::tempdir().unwrap();
        let cfg = parse_and_validate_yaml(&yaml).expect("valid bench YAML");
        let tun = Tunnel::from_config(cfg.clone(), sdir.path()).expect("init tunnel");
        let sd = CancellationToken::new();
        let rb = LiveInboundRebinder::new(&tun, sdir.path().to_path_buf(), sd.clone(), false);
        tun.set_inbound_rebinder(rb.clone());
        rb.sync_listeners(&cfg.listeners, cfg.ipv6)
            .await
            .expect("start halo bench listener");

        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let tls = connect_tls(
            tcp,
            &TlsOptions {
                sni: "localhost".into(),
                alpn: vec!["h2".into()],
                skip_cert_verify: true,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let mut ekm = [0u8; 32];
        tls.get_ref()
            .1
            .export_keying_material(&mut ekm, EKM_LABEL, Some(EKM_CTX))
            .unwrap();
        let (sender, h2_conn) = h2_client_handshake(tls, Duration::from_secs(5), "h2 bench")
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        let mk = derive_master_key(&last_pw);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Warmup stream (populates H2 EKM cached_user_idx for v1)
        {
            let tok = if use_v2 {
                encode_auth_token_v2_at(&mk, &ekm, false, now, 0u64.to_le_bytes())
            } else {
                encode_auth_token_at(&mk, &ekm, false, now, 0u64.to_le_bytes())
            };
            let mut cli = sender.clone().ready().await.unwrap();
            let req = http::Request::builder()
                .method(http::Method::POST)
                .uri("https://localhost/api/v1/sync")
                .header("authorization", format!("Bearer {tok}"))
                .body(())
                .unwrap();
            let (resp_fut, _send) = cli.send_request(req, true).unwrap();
            let resp = resp_fut.await.unwrap();
            assert_eq!(resp.status().as_u16(), 200);
        }

        let tokens: Vec<String> = (1..=n_streams)
            .map(|i| {
                let nonce = (i as u64).to_le_bytes();
                if use_v2 {
                    encode_auth_token_v2_at(&mk, &ekm, false, now, nonce)
                } else {
                    encode_auth_token_at(&mk, &ekm, false, now, nonce)
                }
            })
            .collect();

        let t0 = Instant::now();
        for tok in tokens {
            let mut cli = sender.clone().ready().await.unwrap();
            let req = http::Request::builder()
                .method(http::Method::POST)
                .uri("https://localhost/api/v1/sync")
                .header("authorization", format!("Bearer {tok}"))
                .body(())
                .unwrap();
            let (resp_fut, _send) = cli.send_request(req, true).unwrap();
            let resp = resp_fut.await.unwrap();
            assert_eq!(resp.status().as_u16(), 200);
        }
        let us_per_stream = t0.elapsed().as_micros() as f64 / n_streams as f64;
        sd.cancel();
        rb.shutdown_all().await;
        us_per_stream
    }

    let h2_1u_v2 = bench_h2_streams(1, true, 200).await;
    let h2_1024u_v2 = bench_h2_streams(1024, true, 200).await;
    let h2_1024u_v1_cached = bench_h2_streams(1024, false, 200).await;

    let summary = json!({
        "authScale": rows,
        "h2MultiStreamUsPerStream": {
            "users1_v2": r2(h2_1u_v2),
            "users1024_v2": r2(h2_1024u_v2),
            "users1024_v1_cached": r2(h2_1024u_v1_cached),
        }
    });
    println!(
        "=== HALO_V2_AUTH_SCALE_BENCHMARK ===\n{}",
        serde_json::to_string_pretty(&summary).unwrap()
    );
}
