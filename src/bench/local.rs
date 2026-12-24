use crate::{
    cli::{generate_keygen_output, BenchLocalOpts, KeygenCommand, FLETCH_VERSION},
    common::TargetAddr,
    config::{parse_and_validate_yaml, DnsConfig, ProxyConfig},
    dns::DnsResolver,
    geodata::GeoDatabase,
    inbound::LiveInboundRebinder,
    proxy::outbound::build_outbound,
    tunnel::Tunnel,
};
use anyhow::{bail, Result};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

use super::*;

pub(super) fn make_local_halo_proxy(
    name: &str,
    port: u16,
    pw: &str,
    mode_tag: &str,
) -> ProxyConfig {
    let base = ProxyConfig {
        name: name.into(),
        proto: "halo".into(),
        server: "127.0.0.1".into(),
        port,
        password: Some(pw.into()),
        sni: Some("localhost".into()),
        skip_cert_verify: Some(true),
        udp: Some(true),
        ..Default::default()
    };
    let mut cfg = expand_matrix_variants(&base, Some(mode_tag))
        .into_iter()
        .next()
        .map(|(_, c)| c)
        .unwrap_or(base);
    cfg.name = name.into();
    cfg
}

#[derive(Debug, Clone)]
pub(super) struct ImpairScenarioDef {
    pub(super) name: String,
    pub(super) one_way_ms: u64,
    pub(super) rtt_ms: u64,
    pub(super) jitter_ms: u64,
    pub(super) udp_dl_loss_bps: u64,
    pub(super) udp_ul_loss_bps: u64,
    pub(super) udp_burst_len: u64,
    pub(super) udp_rate_kbps: u64,
    pub(super) tcp_loss_bps: u64,
    pub(super) udp_blocked: bool,
}

impl ImpairScenarioDef {
    pub(super) fn is_crossregion(&self) -> bool {
        self.name.starts_with("CrossRegion-")
    }
}

pub(super) fn parse_local_matrix(matrix_opt: Option<&str>) -> Option<Vec<&'static str>> {
    let raw = matrix_opt.map(str::trim).filter(|s| !s.is_empty())?;
    let mut out = Vec::new();
    for tok in raw.split(',') {
        let canonical = match tok.trim().to_ascii_lowercase().as_str() {
            "auto" => Some("auto"),
            "hybrid" | "stream" | "auto+stream" => Some("hybrid"),
            "quic" | "h3" => Some("quic"),
            "h2" => Some("h2"),
            "tcp" | "splice" | "halo-splice" => Some("tcp"),
            _ => None,
        };
        if let Some(m) = canonical {
            if !out.contains(&m) {
                out.push(m);
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

pub(super) fn build_local_scenarios(
    opts: &BenchLocalOpts,
) -> Result<(bool, Vec<ImpairScenarioDef>)> {
    let mut all = vec![
        ImpairScenarioDef {
            name: "Clean-LAN".into(),
            one_way_ms: 1,
            rtt_ms: 2,
            jitter_ms: 0,
            udp_dl_loss_bps: 0,
            udp_ul_loss_bps: 0,
            udp_burst_len: 1,
            udp_rate_kbps: 0,
            tcp_loss_bps: 0,
            udp_blocked: false,
        },
        ImpairScenarioDef {
            name: "CrossRegion-UdpQoS".into(),
            one_way_ms: 25,
            rtt_ms: 50,
            jitter_ms: 5,
            udp_dl_loss_bps: 2000,
            udp_ul_loss_bps: 500,
            udp_burst_len: 2,
            udp_rate_kbps: 0,
            tcp_loss_bps: 20,
            udp_blocked: false,
        },
        ImpairScenarioDef {
            name: "CrossRegion-BurstQoS".into(),
            one_way_ms: 40,
            rtt_ms: 80,
            jitter_ms: 10,
            udp_dl_loss_bps: 3500,
            udp_ul_loss_bps: 1000,
            udp_burst_len: 4,
            udp_rate_kbps: 0,
            tcp_loss_bps: 80,
            udp_blocked: false,
        },
        ImpairScenarioDef {
            name: "CrossRegion-UdpRateCap".into(),
            one_way_ms: 50,
            rtt_ms: 100,
            jitter_ms: 6,
            udp_dl_loss_bps: 1500,
            udp_ul_loss_bps: 500,
            udp_burst_len: 3,
            udp_rate_kbps: 15_000,
            tcp_loss_bps: 30,
            udp_blocked: false,
        },
        ImpairScenarioDef {
            name: "CrossRegion-LongHaul".into(),
            one_way_ms: 90,
            rtt_ms: 180,
            jitter_ms: 8,
            udp_dl_loss_bps: 1500,
            udp_ul_loss_bps: 500,
            udp_burst_len: 2,
            udp_rate_kbps: 0,
            tcp_loss_bps: 50,
            udp_blocked: false,
        },
        ImpairScenarioDef {
            name: "HighLoss-Weak".into(),
            one_way_ms: 60,
            rtt_ms: 120,
            jitter_ms: 15,
            udp_dl_loss_bps: 800,
            udp_ul_loss_bps: 800,
            udp_burst_len: 2,
            udp_rate_kbps: 0,
            tcp_loss_bps: 300,
            udp_blocked: false,
        },
        ImpairScenarioDef {
            name: "UdpBlocked".into(),
            one_way_ms: 30,
            rtt_ms: 60,
            jitter_ms: 2,
            udp_dl_loss_bps: 0,
            udp_ul_loss_bps: 0,
            udp_burst_len: 1,
            udp_rate_kbps: 0,
            tcp_loss_bps: 0,
            udp_blocked: true,
        },
    ];

    let tokens: Vec<String> = opts
        .scenario
        .as_deref()
        .map(|s| {
            s.split(',')
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let has_custom = opts.custom_rtt_ms.is_some()
        || opts.custom_jitter_ms.is_some()
        || opts.custom_udp_loss_pct.is_some()
        || opts.custom_tcp_loss_pct.is_some()
        || opts.custom_udp_rate_mbps.is_some()
        || opts.custom_udp_burst.is_some()
        || tokens.iter().any(|t| t.contains("custom"));
    if has_custom {
        let rtt_ms = opts.custom_rtt_ms.unwrap_or(80);
        let dl_pct = opts.custom_udp_loss_pct.unwrap_or(20.0).clamp(0.0, 100.0);
        let dl_bps = (dl_pct * 100.0).round() as u64;
        let ul_bps = if dl_bps == 0 { 0 } else { 500.min(dl_bps) };
        let tcp_pct = opts.custom_tcp_loss_pct.unwrap_or(0.2).clamp(0.0, 100.0);
        all.push(ImpairScenarioDef {
            name: "CrossRegion-Custom".into(),
            one_way_ms: rtt_ms / 2,
            rtt_ms,
            jitter_ms: opts.custom_jitter_ms.unwrap_or(5),
            udp_dl_loss_bps: dl_bps,
            udp_ul_loss_bps: ul_bps,
            udp_burst_len: opts.custom_udp_burst.unwrap_or(2).max(1),
            udp_rate_kbps: opts.custom_udp_rate_mbps.unwrap_or(0).saturating_mul(1000),
            tcp_loss_bps: (tcp_pct * 100.0).round() as u64,
            udp_blocked: false,
        });
    }

    if tokens.is_empty() || tokens.iter().any(|t| t == "all") {
        return Ok((true, all));
    }

    let run_part_a = tokens
        .iter()
        .any(|t| matches!(t.as_str(), "all" | "clean" | "loopback"));
    let filtered: Vec<ImpairScenarioDef> = all
        .into_iter()
        .filter(|sc| {
            let nl = sc.name.to_ascii_lowercase();
            tokens.iter().any(|t| nl.contains(t.as_str()))
        })
        .collect();
    if !run_part_a && filtered.is_empty() {
        bail!(
            "no local benchmark scenarios matched '{}'",
            opts.scenario.as_deref().unwrap_or("")
        );
    }
    Ok((run_part_a, filtered))
}

#[derive(Debug, Clone, Copy)]
pub(super) struct LocalWorkload {
    pub(super) ttfb_rounds: usize,
    pub(super) dl_1x_bytes: usize,
    pub(super) dl_4x_streams: usize,
    pub(super) dl_4x_each: usize,
    pub(super) ul_bytes: usize,
    pub(super) udp_count: usize,
    pub(super) loaded_udp_count: usize,
    pub(super) loaded_tcp_count: usize,
}

impl LocalWorkload {
    pub(super) fn for_part_a(opts: &BenchLocalOpts) -> Self {
        let mut w = if opts.quick {
            Self {
                ttfb_rounds: 10,
                dl_1x_bytes: 4 * 1024 * 1024,
                dl_4x_streams: 4,
                dl_4x_each: 2 * 1024 * 1024,
                ul_bytes: 2 * 1024 * 1024,
                udp_count: 32,
                loaded_udp_count: 24,
                loaded_tcp_count: 8,
            }
        } else if opts.heavy {
            Self {
                ttfb_rounds: 64,
                dl_1x_bytes: 64 * 1024 * 1024,
                dl_4x_streams: 4,
                dl_4x_each: 32 * 1024 * 1024,
                ul_bytes: 32 * 1024 * 1024,
                udp_count: 300,
                loaded_udp_count: 120,
                loaded_tcp_count: 16,
            }
        } else {
            Self {
                ttfb_rounds: 32,
                dl_1x_bytes: 32 * 1024 * 1024,
                dl_4x_streams: 4,
                dl_4x_each: 16 * 1024 * 1024,
                ul_bytes: 16 * 1024 * 1024,
                udp_count: 120,
                loaded_udp_count: 64,
                loaded_tcp_count: 12,
            }
        };
        w.apply_overrides(opts);
        w
    }

    pub(super) fn for_part_b(opts: &BenchLocalOpts, is_crossregion: bool) -> Self {
        let mut w = if is_crossregion {
            if opts.quick {
                Self {
                    ttfb_rounds: 8,
                    dl_1x_bytes: 1024 * 1024,
                    dl_4x_streams: 4,
                    dl_4x_each: 384 * 1024,
                    ul_bytes: 512 * 1024,
                    udp_count: 160,
                    loaded_udp_count: 20,
                    loaded_tcp_count: 6,
                }
            } else if opts.heavy {
                Self {
                    ttfb_rounds: 40,
                    dl_1x_bytes: 12 * 1024 * 1024,
                    dl_4x_streams: 4,
                    dl_4x_each: 6 * 1024 * 1024,
                    ul_bytes: 6 * 1024 * 1024,
                    udp_count: 500,
                    loaded_udp_count: 120,
                    loaded_tcp_count: 16,
                }
            } else {
                Self {
                    ttfb_rounds: 20,
                    dl_1x_bytes: 4 * 1024 * 1024,
                    dl_4x_streams: 4,
                    dl_4x_each: 2 * 1024 * 1024,
                    ul_bytes: 2 * 1024 * 1024,
                    udp_count: 200,
                    loaded_udp_count: 60,
                    loaded_tcp_count: 12,
                }
            }
        } else if opts.quick {
            Self {
                ttfb_rounds: 4,
                dl_1x_bytes: 384 * 1024,
                dl_4x_streams: 2,
                dl_4x_each: 256 * 1024,
                ul_bytes: 256 * 1024,
                udp_count: 32,
                loaded_udp_count: 12,
                loaded_tcp_count: 4,
            }
        } else if opts.heavy {
            Self {
                ttfb_rounds: 24,
                dl_1x_bytes: 6 * 1024 * 1024,
                dl_4x_streams: 4,
                dl_4x_each: 3 * 1024 * 1024,
                ul_bytes: 3 * 1024 * 1024,
                udp_count: 240,
                loaded_udp_count: 64,
                loaded_tcp_count: 16,
            }
        } else {
            Self {
                ttfb_rounds: 12,
                dl_1x_bytes: 2 * 1024 * 1024,
                dl_4x_streams: 4,
                dl_4x_each: 1024 * 1024,
                ul_bytes: 1024 * 1024,
                udp_count: 100,
                loaded_udp_count: 32,
                loaded_tcp_count: 12,
            }
        };
        w.apply_overrides(opts);
        w
    }

    pub(super) fn apply_overrides(&mut self, opts: &BenchLocalOpts) {
        if let Some(b) = opts.dl_bytes {
            let b = b.max(1024);
            self.dl_1x_bytes = b;
            self.dl_4x_each = (b / 2).max((64 * 1024).min(b));
        }
        if let Some(b) = opts.ul_bytes {
            self.ul_bytes = b.max(1024);
        }
        if let Some(n) = opts.udp_count {
            self.udp_count = n.max(1);
        }
        if let Some(r) = opts.rounds {
            self.ttfb_rounds = r.max(1);
        }
    }
}

pub(super) async fn run_local_bench(opts: BenchLocalOpts) -> Result<BenchReport> {
    let (run_part_a, scenarios) = build_local_scenarios(&opts)?;
    let custom_modes = parse_local_matrix(opts.matrix.as_deref());

    let sd = CancellationToken::new();
    let (tcp_dst, udp_dst) = spawn_local_targets(sd.clone()).await?;
    let halo_port = free_dual_port()?;
    let impair_port = free_dual_port()?;
    let pw = generate_keygen_output(KeygenCommand::Halo)
        .trim()
        .to_string();

    let workdir = std::env::temp_dir().join(format!(
        "fletch-bench-local-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&workdir)?;

    let srv_yaml = format!(
        "log-level: error\nmode: direct\nipv6: false\nlisteners:\n  - name: bench-halo-srv\n    type: halo\n    listen: 127.0.0.1\n    port: {halo_port}\n    password: \"{pw}\"\n    network: auto\n    flow: auto\n    udp: true\n    self-signed: true\n    servername: localhost\n"
    );
    let srv_cfg = parse_and_validate_yaml(&srv_yaml)?;
    let tunnel = Tunnel::from_config(srv_cfg.clone(), &workdir)?;
    // manage_tun = false: strictly never touch system Wintun / Dart TUN!
    let rebinder = LiveInboundRebinder::new(&tunnel, workdir.clone(), sd.clone(), false);
    rebinder.sync_listeners(&srv_cfg.listeners, false).await?;

    let dns = DnsResolver::new(
        &DnsConfig::default(),
        &HashMap::new(),
        Arc::new(GeoDatabase::open(&workdir)),
        false,
    );

    let udp_tgt = TargetAddr::Ip(udp_dst);

    // Part A: Clean Loopback Mode Sweep
    let mut rows = Vec::new();
    if run_part_a {
        let wl = LocalWorkload::for_part_a(&opts);
        let part_a_modes = custom_modes
            .clone()
            .unwrap_or_else(|| vec!["auto", "hybrid", "quic", "h2", "tcp"]);
        for mode_tag in part_a_modes {
            let name = format!("local-halo [{mode_tag}]");
            let cfg = make_local_halo_proxy(&name, halo_port, &pw, mode_tag);
            eprintln!("[bench] local loopback mode '{mode_tag}'...");
            let ob = build_outbound(&cfg, dns.clone(), true)?;
            let mut row = ModeBenchRow {
                label: name.clone(),
                node_name: "local-halo".into(),
                proto: "halo".into(),
                mode_tag: mode_tag.into(),
                network: cfg.network.clone().unwrap_or_else(|| "auto".into()),
                udp_relay_mode: cfg.udp_relay_mode.clone().unwrap_or_else(|| "auto".into()),
                flow: cfg.flow.clone().unwrap_or_else(|| "auto".into()),
                status: "ok".into(),
                ..Default::default()
            };

            let probe_to = Duration::from_secs(4);
            match local_tcp_ttfb(&ob, tcp_dst, probe_to).await {
                Ok(us) => row.cold_ttfb_ms = Some(r2(us as f64 / 1000.0)),
                Err(e) => row.errors.push(format!("cold ttfb: {e}")),
            }
            let mut warm = Vec::with_capacity(wl.ttfb_rounds);
            for _ in 0..wl.ttfb_rounds {
                if let Ok(us) = local_tcp_ttfb(&ob, tcp_dst, probe_to).await {
                    warm.push(us);
                }
            }
            row.ttfb = summarize_latencies(warm, wl.ttfb_rounds);

            match run_udp_probe(
                &ob,
                &udp_tgt,
                UdpProbeCfg {
                    count: wl.udp_count,
                    pace_ms: 2,
                    is_dns_wire: false,
                    large_size: 8192,
                    micro_burst: false,
                },
            )
            .await
            {
                Ok(u) => row.udp_idle = u,
                Err(e) => row.errors.push(format!("udp idle: {e}")),
            }

            if let Ok((b, el)) = local_tcp_download(&ob, tcp_dst, wl.dl_1x_bytes).await {
                row.dl_1x_mbps = r2((b as f64 * 8.0) / (el * 1_000_000.0));
            }
            if let Ok((b, el)) = local_tcp_upload(&ob, tcp_dst, wl.ul_bytes).await {
                row.ul_1x_mbps = r2((b as f64 * 8.0) / (el * 1_000_000.0));
            }

            // 4x DL + concurrent under-load TCP & UDP probes
            let dl4_acc = Arc::new(AtomicU64::new(0));
            let stop_l = Arc::new(AtomicBool::new(false));
            let t_dl4 = Instant::now();
            let mut dls = Vec::with_capacity(wl.dl_4x_streams);
            for _ in 0..wl.dl_4x_streams {
                let obc = ob.clone();
                let ac = dl4_acc.clone();
                let each = wl.dl_4x_each;
                dls.push(tokio::spawn(async move {
                    if let Ok((b, _)) = local_tcp_download(&obc, tcp_dst, each).await {
                        ac.fetch_add(b as u64, Ordering::Relaxed);
                    }
                }));
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
            let ob_t = ob.clone();
            let st_t = stop_l.clone();
            let ltcp_n = wl.loaded_tcp_count;
            let tcp_l = tokio::spawn(async move {
                let mut v = Vec::with_capacity(ltcp_n);
                for _ in 0..ltcp_n {
                    if st_t.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Ok(us) = local_tcp_ttfb(&ob_t, tcp_dst, probe_to).await {
                        v.push(us);
                    }
                }
                v
            });
            let ob_u = ob.clone();
            let ut_l = udp_tgt.clone();
            let ludp_n = wl.loaded_udp_count;
            let udp_l = tokio::spawn(async move {
                run_udp_probe(
                    &ob_u,
                    &ut_l,
                    UdpProbeCfg {
                        count: ludp_n,
                        pace_ms: 3,
                        is_dns_wire: false,
                        large_size: 0,
                        micro_burst: false,
                    },
                )
                .await
            });

            for d in dls {
                let _ = d.await;
            }
            let dl4_el = t_dl4.elapsed().as_secs_f64().max(0.000_001);
            row.dl_4x_mbps =
                r2((dl4_acc.load(Ordering::Relaxed) as f64 * 8.0) / (dl4_el * 1_000_000.0));
            stop_l.store(true, Ordering::Relaxed);
            let mut ltcp = tcp_l.await.unwrap_or_default();
            ltcp.sort_unstable();
            let lt_p95 = pct_ms(&ltcp, 0.95);
            let lu = udp_l.await.ok().and_then(Result::ok);
            row.under_load = LoadedSummary {
                tcp_p95_ms: lt_p95,
                tcp_bloat_ms: if ltcp.is_empty() {
                    0.0
                } else {
                    r2((lt_p95 - row.ttfb.p50_ms).max(0.0))
                },
                udp_loss_pct: lu.as_ref().map_or(100.0, |x| x.loss_pct),
                udp_p95_ms: lu.as_ref().map_or(0.0, |x| x.p95_ms),
            };
            row.halo_pool = snapshot_halo_pool(&name);
            if row.ttfb.ok == 0 {
                row.status = "failed".into();
            } else if !row.errors.is_empty() {
                row.status = "partial".into();
            }
            rows.push(row);
            drop(ob);
        }
    }

    // Part B: L4 Impairment & CrossRegion Matrix
    let mut impairment = Vec::with_capacity(scenarios.len());
    if !scenarios.is_empty() {
        let impair_ctrl = Arc::new(LocalImpairCtrl::new());
        spawn_impairment_proxy(
            impair_port,
            SocketAddr::from(([127, 0, 0, 1], halo_port)),
            impair_ctrl.clone(),
            sd.clone(),
        )
        .await?;

        for sc in &scenarios {
            let is_cr = sc.is_crossregion();
            let wl = LocalWorkload::for_part_b(&opts, is_cr);
            let mode_list = custom_modes.clone().unwrap_or_else(|| {
                if is_cr {
                    vec!["quic", "auto", "hybrid", "h2", "tcp"]
                } else {
                    vec!["quic", "auto", "hybrid"]
                }
            });
            let cap_str = if sc.udp_rate_kbps > 0 {
                format!(", cap={}Mbps", sc.udp_rate_kbps / 1000)
            } else {
                String::new()
            };
            eprintln!(
                "[bench] impairment scenario '{}' (RTT={}ms±{}ms, udp_dl={:.1}%/ul={:.1}% burst={}{}, tcp_loss={:.1}%, blocked={})...",
                sc.name,
                sc.rtt_ms,
                sc.jitter_ms,
                sc.udp_dl_loss_bps as f64 / 100.0,
                sc.udp_ul_loss_bps as f64 / 100.0,
                sc.udp_burst_len,
                cap_str,
                sc.tcp_loss_bps as f64 / 100.0,
                sc.udp_blocked
            );
            impair_ctrl.apply_scenario(sc);

            let bw_trials = if opts.quick { 1 } else { 3 };
            let mut mode_rows = Vec::with_capacity(mode_list.len());
            for mode_tag in mode_list {
                impair_ctrl.reset_state();
                let name = format!("imp-{} [{mode_tag}]", sc.name);
                let cfg = make_local_halo_proxy(&name, impair_port, &pw, mode_tag);
                let ob = build_outbound(&cfg, dns.clone(), true)?;

                let probe_to = if sc.udp_blocked {
                    Duration::from_secs(3)
                } else {
                    Duration::from_secs(6)
                };
                // 1 uncounted warmup TTFB probe (Round 0) before recording warm TTFB P50/P95.
                let warmup_failed = local_tcp_ttfb(&ob, tcp_dst, probe_to).await.is_err();
                let mut lats = Vec::with_capacity(wl.ttfb_rounds);
                let mut consec_fail = usize::from(warmup_failed && sc.udp_blocked);
                for _ in 0..wl.ttfb_rounds {
                    match local_tcp_ttfb(&ob, tcp_dst, probe_to).await {
                        Ok(us) => {
                            lats.push(us);
                            consec_fail = 0;
                        }
                        Err(_) => {
                            consec_fail += 1;
                            if consec_fail >= 2 && lats.is_empty() {
                                break;
                            }
                        }
                    }
                }
                let ttfb_sum = summarize_latencies(lats, wl.ttfb_rounds);
                let tcp_ok_rate = if wl.ttfb_rounds == 0 {
                    0.0
                } else {
                    r2(ttfb_sum.ok as f64 / wl.ttfb_rounds as f64)
                };

                // Idle UDP probe (with 1200B MTU probe and CrossRegion micro-bursts)
                let udp_idle = if tcp_ok_rate == 0.0 && sc.udp_blocked && mode_tag == "quic" {
                    UdpSummary {
                        supported: true,
                        sent: wl.udp_count,
                        loss_pct: 100.0,
                        ..Default::default()
                    }
                } else {
                    match run_udp_probe(
                        &ob,
                        &udp_tgt,
                        UdpProbeCfg {
                            count: wl.udp_count,
                            pace_ms: if is_cr { 3 } else { 5 },
                            is_dns_wire: false,
                            large_size: 1200,
                            micro_burst: is_cr,
                        },
                    )
                    .await
                    {
                        Ok(u) => u,
                        Err(_) => UdpSummary {
                            supported: ob.support_udp(),
                            sent: wl.udp_count,
                            loss_pct: 100.0,
                            ..Default::default()
                        },
                    }
                };

                // Skip 1x DL, 1x UL, 4x DL, and under-load probes if carrier is dead (tcp_ok_rate == 0.0).
                let (dl_mbps, ul_1x_mbps, dl_4x_mbps, loaded_udp_loss_pct, loaded_tcp_bloat_ms) =
                    if tcp_ok_rate == 0.0 {
                        (0.0, 0.0, 0.0, 100.0, 0.0)
                    } else {
                        let mut dl1_samples = Vec::with_capacity(bw_trials);
                        for _ in 0..bw_trials {
                            let v = match local_tcp_download(&ob, tcp_dst, wl.dl_1x_bytes).await {
                                Ok((b, el)) => r2((b as f64 * 8.0) / (el * 1_000_000.0)),
                                Err(_) => local_tcp_download(&ob, tcp_dst, wl.dl_1x_bytes)
                                    .await
                                    .map_or(0.0, |(b, el)| {
                                        r2((b as f64 * 8.0) / (el * 1_000_000.0))
                                    }),
                            };
                            if v > 0.0 {
                                dl1_samples.push(v);
                            }
                        }
                        let dl1 = median_f64(dl1_samples);

                        let mut ul1_samples = Vec::with_capacity(bw_trials);
                        for _ in 0..bw_trials {
                            let v = match local_tcp_upload(&ob, tcp_dst, wl.ul_bytes).await {
                                Ok((b, el)) => r2((b as f64 * 8.0) / (el * 1_000_000.0)),
                                Err(_) => local_tcp_upload(&ob, tcp_dst, wl.ul_bytes)
                                    .await
                                    .map_or(0.0, |(b, el)| {
                                        r2((b as f64 * 8.0) / (el * 1_000_000.0))
                                    }),
                            };
                            if v > 0.0 {
                                ul1_samples.push(v);
                            }
                        }
                        let ul1 = median_f64(ul1_samples);

                        let mut dl4_samples = Vec::with_capacity(bw_trials);
                        for _ in 0..bw_trials {
                            let v = local_tcp_download_4x(
                                &ob,
                                tcp_dst,
                                wl.dl_4x_streams,
                                wl.dl_4x_each,
                            )
                            .await;
                            if v > 0.0 {
                                dl4_samples.push(v);
                            }
                        }
                        let dl4 = median_f64(dl4_samples);

                        // Continuous 4x bulk load held active until BOTH loaded TCP and UDP probes finish.
                        let load_cancel = CancellationToken::new();
                        let mut load_tasks = Vec::with_capacity(wl.dl_4x_streams);
                        for _ in 0..wl.dl_4x_streams {
                            let obc = ob.clone();
                            let each = wl.dl_4x_each;
                            let lc = load_cancel.clone();
                            load_tasks.push(tokio::spawn(async move {
                                while !lc.is_cancelled() {
                                    tokio::select! {
                                        biased;
                                        _ = lc.cancelled() => break,
                                        res = local_tcp_download(&obc, tcp_dst, each) => {
                                            if res.is_err() {
                                                tokio::select! {
                                                    biased;
                                                    _ = lc.cancelled() => break,
                                                    _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                                                }
                                            }
                                        }
                                    }
                                }
                            }));
                        }
                        tokio::time::sleep(Duration::from_millis(
                            sc.one_way_ms.saturating_mul(3).clamp(30, 300),
                        ))
                        .await;
                        let ob_t = ob.clone();
                        let ltcp_n = wl.loaded_tcp_count;
                        let tcp_l = tokio::spawn(async move {
                            let start = Instant::now();
                            let mut v = Vec::with_capacity(ltcp_n);
                            for _ in 0..ltcp_n {
                                if let Ok(us) = local_tcp_ttfb(&ob_t, tcp_dst, probe_to).await {
                                    v.push(us);
                                }
                                if v.len() >= 4 && start.elapsed() > Duration::from_secs(15) {
                                    break;
                                }
                            }
                            v
                        });
                        let ob_u = ob.clone();
                        let ut_l = udp_tgt.clone();
                        let ludp_n = wl.loaded_udp_count;
                        let udp_l = tokio::spawn(async move {
                            run_udp_probe(
                                &ob_u,
                                &ut_l,
                                UdpProbeCfg {
                                    count: ludp_n,
                                    pace_ms: 4,
                                    is_dns_wire: false,
                                    large_size: 0,
                                    micro_burst: false,
                                },
                            )
                            .await
                        });

                        let (tcp_l_res, udp_l_res) = tokio::join!(tcp_l, udp_l);
                        load_cancel.cancel();
                        for d in load_tasks {
                            let _ = d.await;
                        }
                        let mut ltcp = tcp_l_res.unwrap_or_default();
                        ltcp.sort_unstable();
                        let lt_p95 = pct_ms(&ltcp, 0.95);
                        let bloat = if ltcp.is_empty() {
                            r2((probe_to.as_secs_f64() * 1000.0 - ttfb_sum.p95_ms).max(0.0))
                        } else {
                            r2((lt_p95 - ttfb_sum.p95_ms).max(0.0))
                        };
                        let lu_loss = udp_l_res
                            .ok()
                            .and_then(Result::ok)
                            .map_or(100.0, |x| x.loss_pct);
                        (dl1, ul1, dl4, lu_loss, bloat)
                    };

                let pool = snapshot_halo_pool(&name);
                let carrier_used = carrier_from_pool(pool.as_ref(), mode_tag);
                mode_rows.push(ImpairModeMetrics {
                    mode_tag: mode_tag.into(),
                    tcp_ok_rate,
                    ttfb_p50_ms: ttfb_sum.p50_ms,
                    ttfb_p95_ms: ttfb_sum.p95_ms,
                    ttfb_jitter_ms: ttfb_sum.jitter_ms,
                    dl_mbps,
                    dl_4x_mbps,
                    ul_1x_mbps,
                    udp_loss_pct: udp_idle.loss_pct,
                    udp_p95_ms: udp_idle.p95_ms,
                    udp_jitter_ms: udp_idle.jitter_ms,
                    udp_ooo: udp_idle.ooo,
                    udp_large_ok: udp_idle.large_ok,
                    loaded_udp_loss_pct,
                    loaded_tcp_bloat_ms,
                    carrier_used,
                });
                drop(ob);
            }
            impairment.push(ImpairScenarioRow {
                scenario: sc.name.clone(),
                rtt_ms: sc.rtt_ms,
                jitter_ms: sc.jitter_ms,
                udp_loss_pct: r2(sc.udp_dl_loss_bps as f64 / 100.0),
                udp_ul_loss_pct: r2(sc.udp_ul_loss_bps as f64 / 100.0),
                udp_burst_len: sc.udp_burst_len,
                udp_rate_cap_mbps: if sc.udp_rate_kbps > 0 {
                    Some(r2(sc.udp_rate_kbps as f64 / 1000.0))
                } else {
                    None
                },
                tcp_loss_pct: r2(sc.tcp_loss_bps as f64 / 100.0),
                udp_blocked: sc.udp_blocked,
                modes: mode_rows,
            });
        }
    }

    sd.cancel();
    rebinder.shutdown_all().await;
    let _ = std::fs::remove_dir_all(&workdir);

    let (recommended_mode, diagnosis) = finalize_scores_and_diagnosis(&mut rows, &impairment);
    Ok(BenchReport {
        schema_version: 1,
        fletch_version: FLETCH_VERSION.to_string(),
        timestamp_utc: chrono::Utc::now().to_rfc3339(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        suite: "local".into(),
        rss_mb: process_rss_mb(),
        rows,
        impairment,
        recommended_mode,
        diagnosis,
    })
}

// ==================== Baseline Diff, Terminal & Markdown Renderers ====================
