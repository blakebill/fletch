use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bench_cli_smoke_custom_report_and_baseline_diff() {
    use fletch::bench::{
        compute_diff, expand_matrix_variants, load_target_proxies, run_bench_cmd, BenchDiffReport,
        BenchReport,
    };
    use fletch::cli::{BenchCommand, BenchLocalOpts, CliArgs};

    // 1. CLI parsing coverage (help, local, live explicit & shorthand, diff)
    assert_eq!(
        CliArgs::parse_from_iter(["fletch", "bench"])
            .unwrap()
            .bench_cmd,
        Some(BenchCommand::Help)
    );
    assert_eq!(
        CliArgs::parse_from_iter(["fletch", "bench", "help"])
            .unwrap()
            .bench_cmd,
        Some(BenchCommand::Help)
    );
    match CliArgs::parse_from_iter([
        "fletch",
        "bench",
        "local",
        "--quick",
        "-o",
        "out.json",
        "--md",
        "out.md",
        "--baseline",
        "base.json",
    ])
    .unwrap()
    .bench_cmd
    {
        Some(BenchCommand::Local(o)) => {
            assert!(o.quick);
            assert!(!o.heavy);
            assert_eq!(
                o.json_out.as_deref(),
                Some(std::path::Path::new("out.json"))
            );
            assert_eq!(o.md_out.as_deref(), Some(std::path::Path::new("out.md")));
            assert_eq!(
                o.baseline.as_deref(),
                Some(std::path::Path::new("base.json"))
            );
        }
        other => panic!("unexpected bench local parse: {other:?}"),
    }
    match CliArgs::parse_from_iter([
        "fletch",
        "bench",
        "local",
        "--heavy",
        "-s",
        "crossregion",
        "--matrix",
        "quic,hybrid,tcp",
        "--dl-bytes",
        "2097152",
        "--ul-bytes",
        "1048576",
        "--udp-count",
        "150",
        "--rounds",
        "16",
        "--rtt",
        "80",
        "--jitter",
        "6",
        "--udp-loss",
        "25.5",
        "--tcp-loss",
        "0.5",
        "--udp-rate-mbps",
        "15",
        "--udp-burst",
        "4",
    ])
    .unwrap()
    .bench_cmd
    {
        Some(BenchCommand::Local(o)) => {
            assert!(o.heavy);
            assert!(!o.quick);
            assert_eq!(o.scenario.as_deref(), Some("crossregion"));
            assert_eq!(o.matrix.as_deref(), Some("quic,hybrid,tcp"));
            assert_eq!(o.dl_bytes, Some(2_097_152));
            assert_eq!(o.ul_bytes, Some(1_048_576));
            assert_eq!(o.udp_count, Some(150));
            assert_eq!(o.rounds, Some(16));
            assert_eq!(o.custom_rtt_ms, Some(80));
            assert_eq!(o.custom_jitter_ms, Some(6));
            assert_eq!(o.custom_udp_loss_pct, Some(25.5));
            assert_eq!(o.custom_tcp_loss_pct, Some(0.5));
            assert_eq!(o.custom_udp_rate_mbps, Some(15));
            assert_eq!(o.custom_udp_burst, Some(4));
        }
        other => panic!("unexpected bench local heavy/custom parse: {other:?}"),
    }
    match CliArgs::parse_from_iter([
        "fletch",
        "bench",
        "halo://secretkey@1.2.3.4:443?sni=www.bing.com#TestHalo",
        "--quick",
        "--matrix",
        "auto,hybrid",
    ])
    .unwrap()
    .bench_cmd
    {
        Some(BenchCommand::Live(o)) => {
            assert!(o.quick);
            assert!(!o.heavy);
            assert_eq!(o.rounds, None);
            assert_eq!(o.matrix.as_deref(), Some("auto,hybrid"));
            assert!(o.url.as_deref().unwrap().starts_with("halo://"));
            assert!(o.dl_url.contains("bytes=2097152"));
            let proxies = load_target_proxies(None, o.url.as_deref(), None, false).unwrap();
            assert_eq!(proxies.len(), 1);
            let vars = expand_matrix_variants(&proxies[0], o.matrix.as_deref());
            assert_eq!(vars.len(), 2);
            assert_eq!(vars[0].0, "auto");
            assert_eq!(vars[1].0, "hybrid");
            assert_eq!(vars[1].1.udp_relay_mode.as_deref(), Some("stream"));
        }
        other => panic!("unexpected bench live parse: {other:?}"),
    }
    match CliArgs::parse_from_iter([
        "fletch",
        "bench",
        "live",
        "-u",
        "halo://secretkey@1.2.3.4:443?sni=www.bing.com#TestHalo",
        "--heavy",
        "--rounds",
        "24",
    ])
    .unwrap()
    .bench_cmd
    {
        Some(BenchCommand::Live(o)) => {
            assert!(o.heavy);
            assert!(!o.quick);
            assert_eq!(o.rounds, Some(24));
            assert!(
                o.dl_url.contains("bytes=33554432"),
                "heavy live dl_url should default to 32 MiB, got {}",
                o.dl_url
            );
        }
        other => panic!("unexpected bench live heavy parse: {other:?}"),
    }
    assert!(CliArgs::parse_from_iter(["fletch", "bench", "live"]).is_err());

    // 2. Fast CI end-to-end loopback + custom impairment + JSON/Markdown + Diff smoke check
    let tmp = tempfile::tempdir().unwrap();
    let base_json = tmp.path().join("base.json");
    let base_md = tmp.path().join("base.md");
    let rep = run_bench_cmd(BenchCommand::Local(BenchLocalOpts {
        quick: true,
        scenario: Some("loopback,custom".into()),
        matrix: Some("quic,hybrid".into()),
        dl_bytes: Some(524_288),
        ul_bytes: Some(262_144),
        udp_count: Some(40),
        rounds: Some(4),
        custom_rtt_ms: Some(20),
        custom_jitter_ms: Some(2),
        custom_udp_loss_pct: Some(25.0),
        custom_udp_burst: Some(3),
        json_out: Some(base_json.clone()),
        md_out: Some(base_md.clone()),
        ..Default::default()
    }))
    .await
    .unwrap()
    .expect("smoke bench should return report");

    assert_eq!(rep.suite, "local");
    assert_eq!(rep.rows.len(), 2);
    for tag in ["quic", "hybrid"] {
        let row = rep
            .rows
            .iter()
            .find(|r| r.mode_tag == tag)
            .unwrap_or_else(|| panic!("missing mode row '{tag}'"));
        assert_eq!(row.status, "ok", "mode '{tag}' errors: {:?}", row.errors);
        assert!(row.dl_1x_mbps > 0.0, "mode '{tag}' dl_1x_mbps == 0");
        assert!(row.dl_4x_mbps > 0.0, "mode '{tag}' dl_4x_mbps == 0");
        assert!(row.ul_1x_mbps > 0.0, "mode '{tag}' ul_1x_mbps == 0");
        assert!(row.udp_idle.supported && row.udp_idle.rcvd > 0);
        assert!(row.udp_idle.large_ok, "mode '{tag}' failed large UDP probe");
    }
    assert_eq!(rep.impairment.len(), 1);
    let custom_sc = &rep.impairment[0];
    assert_eq!(custom_sc.scenario, "CrossRegion-Custom");
    assert_eq!(custom_sc.modes.len(), 2);
    let custom_hyb = custom_sc
        .modes
        .iter()
        .find(|m| m.mode_tag == "hybrid")
        .expect("CrossRegion-Custom missing hybrid mode");
    assert_eq!(
        custom_hyb.udp_loss_pct, 0.0,
        "CrossRegion-Custom hybrid stream UDP should keep 0% loss"
    );

    let reloaded: BenchReport =
        serde_json::from_str(&std::fs::read_to_string(&base_json).unwrap()).unwrap();
    assert_eq!(reloaded.rows.len(), 2);
    assert_eq!(reloaded.impairment.len(), 1);
    let md_txt = std::fs::read_to_string(&base_md).unwrap();
    assert!(md_txt.contains("## Mode Comparison"));
    assert!(md_txt.contains("## L4 Impairment Matrix"));

    let mut regressed = reloaded.clone();
    regressed.rows[0].dl_4x_mbps *= 0.5;
    regressed.impairment[0]
        .modes
        .iter_mut()
        .find(|m| m.mode_tag == "hybrid")
        .unwrap()
        .dl_4x_mbps *= 0.5;
    let cand_json = tmp.path().join("cand.json");
    let diff_json = tmp.path().join("diff.json");
    let diff_md = tmp.path().join("diff.md");
    std::fs::write(&cand_json, serde_json::to_vec_pretty(&regressed).unwrap()).unwrap();
    let diff = compute_diff(&reloaded, &regressed);
    assert!(diff.regressions >= 2);
    run_bench_cmd(BenchCommand::Diff {
        baseline: base_json,
        candidate: cand_json,
        json_out: Some(diff_json.clone()),
        md_out: Some(diff_md.clone()),
    })
    .await
    .unwrap();
    let parsed_diff: BenchDiffReport =
        serde_json::from_str(&std::fs::read_to_string(&diff_json).unwrap()).unwrap();
    assert!(parsed_diff.regressions >= 2);
    assert!(std::fs::read_to_string(&diff_md)
        .unwrap()
        .contains("REGRESS"));

    // 3. Steady-state 4x overlapped window meter & read-only physical egress probe check
    {
        use fletch::bench::Dl4Meter;
        use fletch::dns::resolver::{EGRESS_IPV4_IF_INDEX, EGRESS_IPV6_IF_INDEX};
        use std::sync::atomic::Ordering;

        let t0 = std::time::Instant::now();
        let m = Dl4Meter::new(4);
        // Simulate 200ms dial/setup, all 4 streams start body at t0 + 200ms
        let t_first = t0 + Duration::from_millis(200);
        for _ in 0..4 {
            m.on_first_byte_at(0, t_first);
        }
        // Slow-start ramp over 120ms transfers 4 MB, latching steady-state start at t0 + 320ms
        let t_ramp_done = t_first + Duration::from_millis(120);
        m.on_chunk_at(4_000_000, t_ramp_done);
        // Steady-state overlapped transfer over 400ms delivers 40_000_000 B (= 800.0 Mbps)
        let t_steady_end = t_ramp_done + Duration::from_millis(400);
        m.on_chunk_at(40_000_000, t_steady_end);
        // First stream completes at t_steady_end -> latches steady-state window end
        m.on_done_at(t_steady_end, true);
        // Remaining straggler dribbles 2 MB over 800ms tail (must NOT penalize 4x steady Mbps)
        let t_tail = t_steady_end + Duration::from_millis(800);
        m.on_chunk_at(2_000_000, t_tail);
        for _ in 0..3 {
            m.on_done_at(t_tail, true);
        }
        let steady_mbps = m.mbps(11_500_000, 1.52);
        assert!(
            (steady_mbps - 800.0).abs() < 0.5,
            "Dl4Meter should compute exact steady-state overlapped 800.0 Mbps (excluding dial/ramp/tail), got {steady_mbps}"
        );

        // Save/restore egress indices so subsequent loopback tests stay unaffected
        let prev4 = EGRESS_IPV4_IF_INDEX.load(Ordering::Acquire);
        let prev6 = EGRESS_IPV6_IF_INDEX.load(Ordering::Acquire);
        let _ = fletch::inbound::tun::win_route::detect_physical_egress_for_bench();
        EGRESS_IPV4_IF_INDEX.store(prev4, Ordering::Release);
        EGRESS_IPV6_IF_INDEX.store(prev6, Ordering::Release);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn bench_cli_local_matrix_report_and_baseline_diff() {
    use fletch::bench::{
        compute_diff, expand_matrix_variants, load_target_proxies, run_bench_cmd, BenchDiffReport,
        BenchReport,
    };
    use fletch::cli::{BenchCommand, BenchLocalOpts, CliArgs};

    // 1. CLI parsing coverage (help, local, live explicit & shorthand, diff)
    assert_eq!(
        CliArgs::parse_from_iter(["fletch", "bench"])
            .unwrap()
            .bench_cmd,
        Some(BenchCommand::Help)
    );
    assert_eq!(
        CliArgs::parse_from_iter(["fletch", "bench", "help"])
            .unwrap()
            .bench_cmd,
        Some(BenchCommand::Help)
    );
    match CliArgs::parse_from_iter([
        "fletch",
        "bench",
        "local",
        "--quick",
        "-o",
        "out.json",
        "--md",
        "out.md",
        "--baseline",
        "base.json",
    ])
    .unwrap()
    .bench_cmd
    {
        Some(BenchCommand::Local(o)) => {
            assert!(o.quick);
            assert!(!o.heavy);
            assert_eq!(
                o.json_out.as_deref(),
                Some(std::path::Path::new("out.json"))
            );
            assert_eq!(o.md_out.as_deref(), Some(std::path::Path::new("out.md")));
            assert_eq!(
                o.baseline.as_deref(),
                Some(std::path::Path::new("base.json"))
            );
        }
        other => panic!("unexpected bench local parse: {other:?}"),
    }
    match CliArgs::parse_from_iter([
        "fletch",
        "bench",
        "local",
        "--heavy",
        "-s",
        "crossregion",
        "--matrix",
        "quic,hybrid,tcp",
        "--dl-bytes",
        "2097152",
        "--ul-bytes",
        "1048576",
        "--udp-count",
        "150",
        "--rounds",
        "16",
        "--rtt",
        "80",
        "--jitter",
        "6",
        "--udp-loss",
        "25.5",
        "--tcp-loss",
        "0.5",
        "--udp-rate-mbps",
        "15",
        "--udp-burst",
        "4",
    ])
    .unwrap()
    .bench_cmd
    {
        Some(BenchCommand::Local(o)) => {
            assert!(o.heavy);
            assert!(!o.quick);
            assert_eq!(o.scenario.as_deref(), Some("crossregion"));
            assert_eq!(o.matrix.as_deref(), Some("quic,hybrid,tcp"));
            assert_eq!(o.dl_bytes, Some(2_097_152));
            assert_eq!(o.ul_bytes, Some(1_048_576));
            assert_eq!(o.udp_count, Some(150));
            assert_eq!(o.rounds, Some(16));
            assert_eq!(o.custom_rtt_ms, Some(80));
            assert_eq!(o.custom_jitter_ms, Some(6));
            assert_eq!(o.custom_udp_loss_pct, Some(25.5));
            assert_eq!(o.custom_tcp_loss_pct, Some(0.5));
            assert_eq!(o.custom_udp_rate_mbps, Some(15));
            assert_eq!(o.custom_udp_burst, Some(4));
        }
        other => panic!("unexpected bench local heavy/custom parse: {other:?}"),
    }
    match CliArgs::parse_from_iter([
        "fletch",
        "bench",
        "halo://secretkey@1.2.3.4:443?sni=www.bing.com#TestHalo",
        "--quick",
        "--matrix",
        "auto,hybrid",
    ])
    .unwrap()
    .bench_cmd
    {
        Some(BenchCommand::Live(o)) => {
            assert!(o.quick);
            assert!(!o.heavy);
            assert_eq!(o.rounds, None);
            assert_eq!(o.matrix.as_deref(), Some("auto,hybrid"));
            assert!(o.url.as_deref().unwrap().starts_with("halo://"));
            assert!(o.dl_url.contains("bytes=2097152"));
            let proxies = load_target_proxies(None, o.url.as_deref(), None, false).unwrap();
            assert_eq!(proxies.len(), 1);
            let vars = expand_matrix_variants(&proxies[0], o.matrix.as_deref());
            assert_eq!(vars.len(), 2);
            assert_eq!(vars[0].0, "auto");
            assert_eq!(vars[1].0, "hybrid");
            assert_eq!(vars[1].1.udp_relay_mode.as_deref(), Some("stream"));
        }
        other => panic!("unexpected bench live parse: {other:?}"),
    }
    match CliArgs::parse_from_iter([
        "fletch",
        "bench",
        "live",
        "-u",
        "halo://secretkey@1.2.3.4:443?sni=www.bing.com#TestHalo",
        "--heavy",
        "--rounds",
        "24",
    ])
    .unwrap()
    .bench_cmd
    {
        Some(BenchCommand::Live(o)) => {
            assert!(o.heavy);
            assert!(!o.quick);
            assert_eq!(o.rounds, Some(24));
            assert!(
                o.dl_url.contains("bytes=33554432"),
                "heavy live dl_url should default to 32 MiB, got {}",
                o.dl_url
            );
        }
        other => panic!("unexpected bench live heavy parse: {other:?}"),
    }
    assert!(CliArgs::parse_from_iter(["fletch", "bench", "live"]).is_err());

    // 2. Execute local deterministic benchmark end-to-end and verify JSON + Markdown + impairment invariants
    let tmp = tempfile::tempdir().unwrap();
    let base_json = tmp.path().join("base.json");
    let base_md = tmp.path().join("base.md");
    let rep = run_bench_cmd(BenchCommand::Local(BenchLocalOpts {
        quick: true,
        json_out: Some(base_json.clone()),
        md_out: Some(base_md.clone()),
        ..Default::default()
    }))
    .await
    .unwrap()
    .expect("local bench should return report");

    assert_eq!(rep.suite, "local");
    assert_eq!(rep.rows.len(), 5);
    for tag in ["auto", "hybrid", "quic", "h2", "tcp"] {
        let row = rep
            .rows
            .iter()
            .find(|r| r.mode_tag == tag)
            .unwrap_or_else(|| panic!("missing mode row '{tag}'"));
        assert_eq!(row.status, "ok", "mode '{tag}' errors: {:?}", row.errors);
        assert!(row.dl_1x_mbps > 0.0, "mode '{tag}' dl_1x_mbps == 0");
        assert!(row.dl_4x_mbps > 0.0, "mode '{tag}' dl_4x_mbps == 0");
        assert!(row.ul_1x_mbps > 0.0, "mode '{tag}' ul_1x_mbps == 0");
        assert!(row.udp_idle.supported && row.udp_idle.rcvd > 0);
        assert!(
            row.udp_idle.large_ok,
            "mode '{tag}' failed 8KiB large UDP probe"
        );
    }

    // Verify all 7 impairment scenarios, full 5-mode CrossRegion coverage, QoS loss advantage, and UDP cap
    assert_eq!(rep.impairment.len(), 7);
    for sc_name in [
        "CrossRegion-UdpQoS",
        "CrossRegion-BurstQoS",
        "CrossRegion-UdpRateCap",
        "CrossRegion-LongHaul",
    ] {
        let sc = rep
            .impairment
            .iter()
            .find(|s| s.scenario == sc_name)
            .unwrap_or_else(|| panic!("missing impairment scenario '{sc_name}'"));
        assert_eq!(
            sc.modes.len(),
            5,
            "scenario '{sc_name}' should run all 5 modes, got {:?}",
            sc.modes.iter().map(|m| &m.mode_tag).collect::<Vec<_>>()
        );
        for mode_tag in ["quic", "auto", "hybrid", "h2", "tcp"] {
            let m = sc
                .modes
                .iter()
                .find(|m| m.mode_tag == mode_tag)
                .unwrap_or_else(|| panic!("scenario '{sc_name}' missing mode '{mode_tag}'"));
            assert!(
                m.dl_mbps > 0.0,
                "scenario '{sc_name}' mode '{mode_tag}' dl_mbps == 0"
            );
            assert!(
                m.dl_4x_mbps > 0.0,
                "scenario '{sc_name}' mode '{mode_tag}' dl_4x_mbps == 0"
            );
            assert!(
                m.ul_1x_mbps > 0.0,
                "scenario '{sc_name}' mode '{mode_tag}' ul_1x_mbps == 0"
            );
            assert!(
                m.ttfb_p95_ms >= m.ttfb_p50_ms,
                "scenario '{sc_name}' mode '{mode_tag}' ttfb_p95_ms ({:.2}) < ttfb_p50_ms ({:.2})",
                m.ttfb_p95_ms,
                m.ttfb_p50_ms
            );
        }
    }

    for qos_name in ["CrossRegion-UdpQoS", "CrossRegion-BurstQoS"] {
        let qos = rep
            .impairment
            .iter()
            .find(|s| s.scenario == qos_name)
            .unwrap();
        let qos_hyb = qos.modes.iter().find(|m| m.mode_tag == "hybrid").unwrap();
        let qos_quic = qos.modes.iter().find(|m| m.mode_tag == "quic").unwrap();
        assert_eq!(
            qos_hyb.udp_loss_pct, 0.0,
            "{qos_name}: hybrid stream UDP should have 0% loss under UDP QoS"
        );
        assert!(
            qos_quic.udp_loss_pct >= 5.0,
            "{qos_name}: pure QUIC UDP should observe injected UDP QoS loss, got {:.1}%",
            qos_quic.udp_loss_pct
        );
    }

    let cap = rep
        .impairment
        .iter()
        .find(|s| s.scenario == "CrossRegion-UdpRateCap")
        .unwrap();
    assert_eq!(cap.udp_rate_cap_mbps, Some(15.0));
    let cap_quic = cap.modes.iter().find(|m| m.mode_tag == "quic").unwrap();
    let cap_h2 = cap.modes.iter().find(|m| m.mode_tag == "h2").unwrap();
    let cap_tcp = cap.modes.iter().find(|m| m.mode_tag == "tcp").unwrap();
    assert!(
        cap_quic.dl_mbps < 28.0,
        "CrossRegion-UdpRateCap: quic dl_mbps ({:.2}) should stay capped below 28 Mbps",
        cap_quic.dl_mbps
    );
    assert!(
        cap_h2.dl_mbps > 0.0 && cap_h2.tcp_ok_rate > 0.0,
        "CrossRegion-UdpRateCap: h2 should remain healthy (dl={:.2}, ok={:.2})",
        cap_h2.dl_mbps,
        cap_h2.tcp_ok_rate
    );
    assert!(
        cap_tcp.dl_mbps > 0.0 && cap_tcp.tcp_ok_rate > 0.0,
        "CrossRegion-UdpRateCap: tcp should remain healthy (dl={:.2}, ok={:.2})",
        cap_tcp.dl_mbps,
        cap_tcp.tcp_ok_rate
    );

    let blk = rep
        .impairment
        .iter()
        .find(|s| s.scenario == "UdpBlocked")
        .unwrap();
    let blk_hyb = blk.modes.iter().find(|m| m.mode_tag == "hybrid").unwrap();
    let blk_auto = blk.modes.iter().find(|m| m.mode_tag == "auto").unwrap();
    assert_eq!(blk_hyb.tcp_ok_rate, 1.0);
    assert_eq!(blk_auto.tcp_ok_rate, 1.0);
    assert_eq!(blk_hyb.udp_loss_pct, 0.0);

    // 3. Focused filtered + custom CrossRegion scenario check
    let custom_rep = run_bench_cmd(BenchCommand::Local(BenchLocalOpts {
        quick: true,
        scenario: Some("custom".into()),
        matrix: Some("quic,hybrid".into()),
        custom_rtt_ms: Some(50),
        custom_jitter_ms: Some(4),
        custom_udp_loss_pct: Some(25.0),
        custom_udp_burst: Some(3),
        ..Default::default()
    }))
    .await
    .unwrap()
    .expect("custom bench should return report");
    assert!(
        custom_rep.rows.is_empty(),
        "filtered custom scenario should skip Part A clean loopback"
    );
    assert_eq!(custom_rep.impairment.len(), 1);
    let custom_sc = &custom_rep.impairment[0];
    assert_eq!(custom_sc.scenario, "CrossRegion-Custom");
    assert_eq!(custom_sc.modes.len(), 2);
    assert!(custom_sc.modes.iter().any(|m| m.mode_tag == "quic"));
    let custom_hyb = custom_sc
        .modes
        .iter()
        .find(|m| m.mode_tag == "hybrid")
        .expect("CrossRegion-Custom missing hybrid mode");
    assert_eq!(
        custom_hyb.udp_loss_pct, 0.0,
        "CrossRegion-Custom hybrid stream UDP should keep 0% loss"
    );

    // 4. Verify JSON deserialization, Markdown output, and BenchCommand::Diff regression detection
    let reloaded: BenchReport =
        serde_json::from_str(&std::fs::read_to_string(&base_json).unwrap()).unwrap();
    assert_eq!(reloaded.rows.len(), 5);
    assert_eq!(reloaded.impairment.len(), 7);
    let md_txt = std::fs::read_to_string(&base_md).unwrap();
    assert!(md_txt.contains("## Mode Comparison"));
    assert!(md_txt.contains("## L4 Impairment Matrix"));

    let mut regressed = reloaded.clone();
    regressed.rows[0].dl_4x_mbps *= 0.5;
    let reg_qos_hyb = regressed
        .impairment
        .iter_mut()
        .find(|s| s.scenario == "CrossRegion-UdpQoS")
        .unwrap()
        .modes
        .iter_mut()
        .find(|m| m.mode_tag == "hybrid")
        .unwrap();
    reg_qos_hyb.dl_4x_mbps *= 0.5;
    let cand_json = tmp.path().join("cand.json");
    let diff_json = tmp.path().join("diff.json");
    let diff_md = tmp.path().join("diff.md");
    std::fs::write(&cand_json, serde_json::to_vec_pretty(&regressed).unwrap()).unwrap();
    let diff = compute_diff(&reloaded, &regressed);
    assert!(diff.regressions >= 2);
    let qos_diff = diff
        .rows
        .iter()
        .find(|r| r.key == "CrossRegion-UdpQoS/hybrid")
        .expect("compute_diff should include impairment row 'CrossRegion-UdpQoS/hybrid'");
    assert!(
        qos_diff
            .deltas
            .iter()
            .any(|d| d.metric == "dl_4x_mbps" && d.verdict == "REGRESS"),
        "expected REGRESS on CrossRegion-UdpQoS/hybrid dl_4x_mbps, got {:?}",
        qos_diff.deltas
    );

    run_bench_cmd(BenchCommand::Diff {
        baseline: base_json,
        candidate: cand_json,
        json_out: Some(diff_json.clone()),
        md_out: Some(diff_md.clone()),
    })
    .await
    .unwrap();
    let parsed_diff: BenchDiffReport =
        serde_json::from_str(&std::fs::read_to_string(&diff_json).unwrap()).unwrap();
    assert!(parsed_diff.regressions >= 2);
    assert!(parsed_diff.rows.iter().any(|r| {
        r.key == "CrossRegion-UdpQoS/hybrid" && r.deltas.iter().any(|d| d.verdict == "REGRESS")
    }));
    assert!(std::fs::read_to_string(&diff_md)
        .unwrap()
        .contains("REGRESS"));
}
