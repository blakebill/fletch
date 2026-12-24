use crate::{
    cli::{BenchLiveOpts, FLETCH_VERSION},
    common::TargetAddr,
    config::DnsConfig,
    dns::DnsResolver,
    geodata::GeoDatabase,
    proxy::outbound::build_outbound,
    transport::halo::{HALO_BENCH_TCP_TARGET, HALO_ECHO_TARGET},
};
use anyhow::Result;
use std::{
    collections::HashMap,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use super::*;

pub(super) fn compute_row_score(row: &ModeBenchRow, max_dl4: f64, max_ul1: f64) -> f64 {
    if row.ttfb.ok == 0 && row.dl_4x_mbps <= 0.0 {
        return 0.0;
    }
    let ok_ratio = if row.ttfb.total > 0 {
        row.ttfb.ok as f64 / row.ttfb.total as f64
    } else {
        1.0
    };
    let dl_norm = if max_dl4 > 0.0 {
        (row.dl_4x_mbps / max_dl4).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let ul_norm = if max_ul1 > 0.0 {
        (row.ul_1x_mbps / max_ul1).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let lat_norm = if row.ttfb.p50_ms > 0.0 {
        (1.0 / (1.0 + row.ttfb.p50_ms / 150.0)).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let udp_rel = if row.udp_idle.supported && row.udp_idle.sent > 0 {
        let mtu = if row.udp_idle.large_ok { 1.0 } else { 0.75 };
        (1.0 - row.udp_idle.loss_pct / 100.0).clamp(0.0, 1.0)
            * (1.0 - row.under_load.udp_loss_pct / 200.0).clamp(0.0, 1.0)
            * mtu
    } else {
        0.8
    };
    let bloat_norm = (1.0 / (1.0 + row.under_load.tcp_bloat_ms / 120.0)).clamp(0.0, 1.0);
    r2(ok_ratio
        * (dl_norm * 30.0 + ul_norm * 10.0 + udp_rel * 25.0 + lat_norm * 20.0 + bloat_norm * 15.0))
}

pub(super) fn score_impair_scenario_mode(
    m: &ImpairModeMetrics,
    max_dl1: f64,
    max_dl4: f64,
    max_ul1: f64,
) -> f64 {
    let dl1_norm = if max_dl1 > 0.0 {
        (m.dl_mbps / max_dl1).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let dl4_norm = if max_dl4 > 0.0 {
        (m.dl_4x_mbps / max_dl4).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let scale_pen = if m.dl_mbps > 1.0 && m.dl_4x_mbps < m.dl_mbps {
        (m.dl_4x_mbps / m.dl_mbps).clamp(0.5, 1.0)
    } else {
        1.0
    };
    let dl_score = (0.35 * dl1_norm + 0.65 * dl4_norm) * scale_pen;
    let ul_norm = if max_ul1 > 0.0 {
        (m.ul_1x_mbps / max_ul1).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let lat_p50 = if m.ttfb_p50_ms > 0.0 {
        (1.0 / (1.0 + m.ttfb_p50_ms / 150.0)).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let lat_p95 = if m.ttfb_p95_ms > 0.0 {
        (1.0 / (1.0 + m.ttfb_p95_ms / 250.0)).clamp(0.0, 1.0)
    } else {
        lat_p50
    };
    let lat_norm = 0.55 * lat_p50 + 0.45 * lat_p95;
    let idle_rel = (1.0 - m.udp_loss_pct / 100.0).clamp(0.0, 1.0);
    let load_rel = (1.0 - m.loaded_udp_loss_pct / 100.0).clamp(0.0, 1.0);
    let mtu_factor = if m.udp_large_ok { 1.0 } else { 0.75 };
    let udp_rel = (0.55 * idle_rel + 0.45 * load_rel) * mtu_factor;
    let bloat_norm = (1.0 / (1.0 + m.loaded_tcp_bloat_ms / 100.0)).clamp(0.0, 1.0);
    m.tcp_ok_rate
        * (dl_score * 24.0 + ul_norm * 10.0 + lat_norm * 18.0 + udp_rel * 30.0 + bloat_norm * 18.0)
}

pub(super) fn compute_impairment_mode_scores(
    impairment: &[ImpairScenarioRow],
) -> HashMap<String, f64> {
    if impairment.is_empty() {
        return HashMap::new();
    }
    let max_modes = impairment.iter().map(|s| s.modes.len()).max().unwrap_or(0);
    let has_full_subset = max_modes > 0 && impairment.iter().any(|s| s.modes.len() == max_modes);
    let mut full_totals: HashMap<String, (f64, usize)> = HashMap::new();
    let mut all_totals: HashMap<String, (f64, usize)> = HashMap::new();
    let mut fail_penalties: HashMap<String, f64> = HashMap::new();
    for sc in impairment {
        let max_dl1 = sc.modes.iter().map(|m| m.dl_mbps).fold(0.0f64, f64::max);
        let max_dl4 = sc.modes.iter().map(|m| m.dl_4x_mbps).fold(0.0f64, f64::max);
        let max_ul1 = sc.modes.iter().map(|m| m.ul_1x_mbps).fold(0.0f64, f64::max);
        let is_full = !has_full_subset || sc.modes.len() == max_modes;
        for m in &sc.modes {
            let s = score_impair_scenario_mode(m, max_dl1, max_dl4, max_ul1);
            let e_all = all_totals.entry(m.mode_tag.clone()).or_insert((0.0, 0));
            e_all.0 += s;
            e_all.1 += 1;
            if is_full {
                let e_full = full_totals.entry(m.mode_tag.clone()).or_insert((0.0, 0));
                e_full.0 += s;
                e_full.1 += 1;
            } else if m.tcp_ok_rate < 0.99 {
                let p = fail_penalties.entry(m.mode_tag.clone()).or_insert(0.0);
                *p += (1.0 - m.tcp_ok_rate) * 20.0;
            }
        }
    }
    let source = if !full_totals.is_empty() {
        &full_totals
    } else {
        &all_totals
    };
    let mut out = HashMap::with_capacity(source.len());
    for (k, (sum, cnt)) in source {
        if *cnt > 0 {
            let pen = fail_penalties.get(k).copied().unwrap_or(0.0);
            out.insert(k.clone(), r2((sum / *cnt as f64 - pen).max(0.0)));
        }
    }
    for (k, (sum, cnt)) in &all_totals {
        if !out.contains_key(k) && *cnt > 0 {
            out.insert(k.clone(), r2(sum / *cnt as f64));
        }
    }
    out
}

pub(super) fn recommend_mode_from_impairment(impairment: &[ImpairScenarioRow]) -> Option<String> {
    let scores = compute_impairment_mode_scores(impairment);
    scores
        .into_iter()
        .max_by(|(ka, sa), (kb, sb)| sa.total_cmp(sb).then_with(|| kb.cmp(ka)))
        .map(|(k, _)| k)
}

pub(super) fn finalize_scores_and_diagnosis(
    rows: &mut [ModeBenchRow],
    impairment: &[ImpairScenarioRow],
) -> (Option<String>, Vec<String>) {
    let max_dl4 = rows.iter().map(|r| r.dl_4x_mbps).fold(0.0f64, f64::max);
    let max_ul1 = rows.iter().map(|r| r.ul_1x_mbps).fold(0.0f64, f64::max);
    for r in rows.iter_mut() {
        r.score = compute_row_score(r, max_dl4, max_ul1);
    }
    let mut diag = Vec::new();
    let imp_scores = compute_impairment_mode_scores(impairment);
    let recommended = if rows.is_empty() {
        recommend_mode_from_impairment(impairment)
    } else if imp_scores.is_empty() {
        rows.iter()
            .filter(|r| r.status != "failed")
            .max_by(|a, b| {
                a.score
                    .total_cmp(&b.score)
                    .then_with(|| b.mode_tag.cmp(&a.mode_tag))
            })
            .map(|r| r.mode_tag.clone())
    } else {
        rows.iter()
            .filter(|r| r.status != "failed")
            .map(|r| {
                let combined = match imp_scores.get(&r.mode_tag) {
                    Some(&is) => 0.35 * r.score + 0.65 * is,
                    None => r.score,
                };
                (r.mode_tag.as_str(), combined)
            })
            .max_by(|(ka, sa), (kb, sb)| sa.total_cmp(sb).then_with(|| kb.cmp(ka)))
            .map(|(k, _)| k.to_string())
            .or_else(|| recommend_mode_from_impairment(impairment))
    };

    let find = |tag: &str| rows.iter().find(|r| r.mode_tag == tag);
    if let Some(q) = find("quic") {
        if q.status == "failed" || q.ttfb.ok == 0 {
            diag.push("QUIC/UDP carrier timed out or is blocked on this path; prefer 'hybrid' or 'h2'/'tcp'.".into());
        } else if let Some(hyb) = find("hybrid") {
            let q_loss = q.udp_idle.loss_pct.max(q.under_load.udp_loss_pct);
            let h_loss = hyb.udp_idle.loss_pct.max(hyb.under_load.udp_loss_pct);
            if q_loss >= h_loss + 5.0 {
                diag.push(format!(
                    "ISP UDP QoS detected: QUIC UDP loss reached {:.1}% vs {:.1}% on hybrid (stream UDP); recommend network=auto + udp-relay-mode=stream.",
                    q_loss, h_loss
                ));
            }
        }
    }
    if let (Some(q), Some(h2)) = (find("quic"), find("h2")) {
        if q.dl_4x_mbps > h2.dl_4x_mbps * 1.25 && h2.dl_4x_mbps > 0.0 {
            diag.push(format!(
                "QUIC 4x download ({:.1} Mbps) beats H2 ({:.1} Mbps) by {:.0}%; keeping TCP on QUIC/auto maximizes throughput.",
                q.dl_4x_mbps,
                h2.dl_4x_mbps,
                (q.dl_4x_mbps - h2.dl_4x_mbps) * 100.0 / h2.dl_4x_mbps
            ));
        }
    }
    for r in rows.iter().filter(|r| r.status != "failed") {
        if r.dl_1x_mbps > 1.0 && r.dl_4x_mbps > r.dl_1x_mbps * 1.9 {
            diag.push(format!(
                "[{}] 4x DL ({:.1} Mbps) is {:.1}x single-stream ({:.1} Mbps): per-flow BDP/window or ISP single-flow policing limits 1x speed.",
                r.mode_tag,
                r.dl_4x_mbps,
                r.dl_4x_mbps / r.dl_1x_mbps,
                r.dl_1x_mbps
            ));
        }
        if r.under_load.tcp_bloat_ms > 100.0 {
            diag.push(format!(
                "[{}] Under-load TCP P95 jumped +{:.1} ms over idle P50 (bufferbloat under 4x bulk load).",
                r.mode_tag, r.under_load.tcp_bloat_ms
            ));
        }
        if r.udp_idle.supported && r.udp_idle.rcvd > 0 && !r.udp_idle.large_ok {
            diag.push(format!(
                "[{}] Small UDP succeeded ({}/{}) but large UDP probe failed (check MTU/fragmentation).",
                r.mode_tag, r.udp_idle.rcvd, r.udp_idle.sent
            ));
        }
        if r.udp_idle.supported
            && r.under_load.udp_loss_pct >= r.udp_idle.loss_pct + 5.0
            && r.under_load.udp_loss_pct >= 5.0
        {
            diag.push(format!(
                "[{}] Under-load UDP loss jumped to {:.1}% (vs {:.1}% idle) during 4x bulk download.",
                r.mode_tag, r.under_load.udp_loss_pct, r.udp_idle.loss_pct
            ));
        }
    }
    for r in rows.iter().filter(|r| !r.errors.is_empty()) {
        diag.push(format!(
            "[{}] status={} errors: {}",
            r.mode_tag,
            r.status,
            r.errors.join("; ")
        ));
    }
    for sc in impairment {
        let q = sc.modes.iter().find(|m| m.mode_tag == "quic");
        let h = sc.modes.iter().find(|m| m.mode_tag == "hybrid");
        let best_tcp = sc
            .modes
            .iter()
            .filter(|m| matches!(m.mode_tag.as_str(), "h2" | "tcp"))
            .max_by(|a, b| a.dl_4x_mbps.total_cmp(&b.dl_4x_mbps));
        if let (Some(q), Some(h)) = (q, h) {
            if sc.udp_blocked && q.tcp_ok_rate == 0.0 && h.tcp_ok_rate >= 0.99 {
                diag.push(format!(
                    "UDP Blackhole [{}]: pure QUIC failed (0% TCP OK), while hybrid fell back cleanly to {} with {:.0}% TCP OK and {:.1}% UDP loss.",
                    sc.scenario, h.carrier_used, h.tcp_ok_rate * 100.0, h.udp_loss_pct
                ));
            } else if q.udp_loss_pct >= h.udp_loss_pct + 5.0 {
                if sc.scenario == "CrossRegion-BurstQoS" || sc.udp_burst_len >= 4 {
                    diag.push(format!(
                        "CrossRegion Burst QoS [{}]: burst-{} UDP policing caused {:.1}% idle / {:.1}% loaded UDP loss on QUIC vs {:.1}% / {:.1}% on hybrid (stream UDP).",
                        sc.scenario,
                        sc.udp_burst_len.max(1),
                        q.udp_loss_pct,
                        q.loaded_udp_loss_pct,
                        h.udp_loss_pct,
                        h.loaded_udp_loss_pct
                    ));
                } else {
                    diag.push(format!(
                        "Impairment [{}]: hybrid kept UDP loss at {:.1}% vs {:.1}% on pure QUIC.",
                        sc.scenario, h.udp_loss_pct, q.udp_loss_pct
                    ));
                }
            }
        }
        if let Some(cap) = sc.udp_rate_cap_mbps {
            if let (Some(q), Some(t)) = (q, best_tcp) {
                if t.dl_mbps > q.dl_mbps * 1.25 || t.dl_4x_mbps > q.dl_4x_mbps * 1.25 {
                    diag.push(format!(
                        "CrossRegion UDP Rate Cap [{}]: {:.0} Mbps UDP policer capped QUIC to {:.1} Mbps (4x {:.1} Mbps), while uncapped {} reached {:.1} Mbps (4x {:.1} Mbps); prefer h2/tcp when ISP throttles UDP.",
                        sc.scenario,
                        cap,
                        q.dl_mbps,
                        q.dl_4x_mbps,
                        t.mode_tag,
                        t.dl_mbps,
                        t.dl_4x_mbps
                    ));
                }
            }
        }
        if (sc.scenario == "CrossRegion-LongHaul" || sc.rtt_ms >= 140) && !sc.udp_blocked {
            if let Some(top) = sc
                .modes
                .iter()
                .filter(|m| m.dl_mbps > 0.0 && m.dl_4x_mbps > 0.0)
                .max_by(|a, b| a.dl_4x_mbps.total_cmp(&b.dl_4x_mbps))
            {
                let ratio = top.dl_4x_mbps / top.dl_mbps.max(0.01);
                diag.push(format!(
                    "CrossRegion High-BDP [{}] (RTT {}ms): top mode '{}' achieved {:.1} Mbps (1x) -> {:.1} Mbps (4x, {:.2}x per-mode scaling).",
                    sc.scenario,
                    sc.rtt_ms,
                    top.mode_tag,
                    top.dl_mbps,
                    top.dl_4x_mbps,
                    ratio
                ));
            }
        }
        for m in &sc.modes {
            if m.tcp_ok_rate > 0.0 && m.loaded_tcp_bloat_ms > 100.0 {
                diag.push(format!(
                    "Impairment [{} / {}]: under-load TCP P95 jumped +{:.1} ms over idle P95 (bufferbloat under 4x bulk load).",
                    sc.scenario, m.mode_tag, m.loaded_tcp_bloat_ms
                ));
            }
            if m.udp_loss_pct < 100.0 && !m.udp_large_ok {
                diag.push(format!(
                    "Impairment [{} / {}]: small UDP succeeded ({:.1}% loss) but 1200B large UDP probe failed (check MTU/fragmentation).",
                    sc.scenario, m.mode_tag, m.udp_loss_pct
                ));
            }
            if matches!(m.mode_tag.as_str(), "auto" | "hybrid")
                && m.carrier_used.starts_with("quic")
            {
                if let Some(t) = best_tcp {
                    if t.dl_4x_mbps > 0.0
                        && (m.dl_4x_mbps < t.dl_4x_mbps * 0.5 || m.dl_mbps < t.dl_mbps * 0.5)
                    {
                        diag.push(format!(
                            "Degraded-QUIC Trap [{} / {}]: stayed on '{}' ({:.1}/{:.1} Mbps 1x/4x, {:+.1} ms bloat) while {} reached {:.1}/{:.1} Mbps.",
                            sc.scenario,
                            m.mode_tag,
                            m.carrier_used,
                            m.dl_mbps,
                            m.dl_4x_mbps,
                            m.loaded_tcp_bloat_ms,
                            t.mode_tag,
                            t.dl_mbps,
                            t.dl_4x_mbps
                        ));
                    }
                }
            }
            if m.dl_mbps > 5.0 && m.dl_4x_mbps > 0.0 && m.dl_4x_mbps < m.dl_mbps * 0.85 {
                diag.push(format!(
                    "Negative 4x Scaling [{} / {}]: 4x DL ({:.1} Mbps) dropped to {:.2}x of 1x DL ({:.1} Mbps).",
                    sc.scenario,
                    m.mode_tag,
                    m.dl_4x_mbps,
                    m.dl_4x_mbps / m.dl_mbps,
                    m.dl_mbps
                ));
            }
        }
    }
    if diag.is_empty() {
        diag.push("All tested modes performed within healthy loss and latency bounds.".into());
    }
    (recommended, diag)
}

pub(super) async fn run_live_bench(opts: BenchLiveOpts) -> Result<BenchReport> {
    let proxies = load_target_proxies(
        opts.config.as_deref(),
        opts.url.as_deref(),
        opts.node.as_deref(),
        opts.all_nodes,
    )?;
    let dl_url = parse_http_url(&opts.dl_url)?;
    let ul_url = parse_http_url(&opts.ul_url)?;
    let ping_url = parse_http_url(&opts.ping_url)?;
    let udp_target = parse_target_addr(&opts.udp_target)?;
    let dl_bytes = opts.dl_bytes.unwrap_or(if opts.quick {
        2_097_152
    } else if opts.heavy {
        33_554_432
    } else {
        8_388_608
    });
    let is_default_ping = opts.ping_url.trim() == "http://cp.cloudflare.com/generate_204";
    let is_default_dl = opts
        .dl_url
        .trim()
        .starts_with("https://speed.cloudflare.com/__down");
    let is_default_ul = opts.ul_url.trim() == "https://speed.cloudflare.com/__up";
    let halo_bench_ping = parse_http_url(&format!("http://{HALO_BENCH_TCP_TARGET}/generate_204"))?;
    let halo_bench_dl = parse_http_url(&format!(
        "http://{HALO_BENCH_TCP_TARGET}/__down?bytes={dl_bytes}"
    ))?;
    let halo_bench_ul = parse_http_url(&format!("http://{HALO_BENCH_TCP_TARGET}/__up"))?;
    let ul_bytes = opts.ul_bytes.unwrap_or(if opts.quick {
        524_288
    } else if opts.heavy {
        4 * 1024 * 1024
    } else {
        2_097_152
    });
    let udp_count = opts.udp_count.unwrap_or(if opts.quick {
        20
    } else if opts.heavy {
        100
    } else {
        40
    });
    let warm_rounds = opts.rounds.unwrap_or(if opts.quick {
        8
    } else if opts.heavy {
        32
    } else {
        16
    });

    let all_non_loopback = !proxies.is_empty()
        && proxies.iter().all(|p| {
            !matches!(
                p.server.trim().trim_matches(['[', ']']),
                "127.0.0.1" | "::1" | "localhost"
            )
        });
    if all_non_loopback {
        let (eg4, eg6) = crate::inbound::tun::win_route::detect_physical_egress_for_bench();
        if eg4 != 0 || eg6 != 0 {
            eprintln!(
                "[bench] active TUN detected; bound physical egress NIC (ipv4_if={eg4}, ipv6_if={eg6}) for direct live measurement"
            );
        }
    }

    let physical_ns: Vec<String> = ["223.5.5.5", "119.29.29.29", "1.1.1.1", "8.8.8.8"]
        .into_iter()
        .map(String::from)
        .collect();
    let dns_cfg = DnsConfig {
        default_nameserver: physical_ns.clone(),
        nameserver: physical_ns,
        ..DnsConfig::default()
    };
    let dns = DnsResolver::new(
        &dns_cfg,
        &HashMap::new(),
        Arc::new(GeoDatabase::open(Path::new("."))),
        false,
    );

    let mut rows = Vec::new();
    for base in &proxies {
        let variants = expand_matrix_variants(base, opts.matrix.as_deref());
        for (mode_tag, cfg) in variants {
            eprintln!(
                "[bench] live testing '{}' (proto={}, net={}, udp-mode={}, flow={})...",
                cfg.name,
                cfg.proto,
                cfg.network.as_deref().unwrap_or("default"),
                cfg.udp_relay_mode.as_deref().unwrap_or("auto"),
                cfg.flow.as_deref().unwrap_or("auto")
            );
            let mut row = ModeBenchRow {
                label: cfg.name.clone(),
                node_name: base.name.clone(),
                proto: cfg.proto.clone(),
                mode_tag: mode_tag.clone(),
                network: cfg.network.clone().unwrap_or_else(|| "default".into()),
                udp_relay_mode: cfg.udp_relay_mode.clone().unwrap_or_else(|| "auto".into()),
                flow: cfg.flow.clone().unwrap_or_else(|| "auto".into()),
                status: "ok".into(),
                ..Default::default()
            };
            let ob = match build_outbound(&cfg, dns.clone(), true) {
                Ok(o) => o,
                Err(e) => {
                    row.status = "failed".into();
                    row.errors.push(format!("build outbound: {e:#}"));
                    rows.push(row);
                    continue;
                }
            };

            // 1. Cold + Warm TTFB
            let probe_to = Duration::from_secs(6);
            let cold_res = http_ttfb_probe(&ob, &ping_url, probe_to).await;
            if cfg.proto.eq_ignore_ascii_case("halo") && !peer_has_v21(&cfg.name) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let v21_after_cold = peer_has_v21(&cfg.name);
            match cold_res {
                Ok(us) => row.cold_ttfb_ms = Some(r2(us as f64 / 1000.0)),
                Err(_) if v21_after_cold && is_default_ping => {
                    match http_ttfb_probe(&ob, &halo_bench_ping, probe_to).await {
                        Ok(us) => row.cold_ttfb_ms = Some(r2(us as f64 / 1000.0)),
                        Err(e) => row.errors.push(format!("cold ttfb: {e}")),
                    }
                }
                Err(e) => row.errors.push(format!("cold ttfb: {e}")),
            }
            let eff_ping = if peer_has_v21(&cfg.name) && is_default_ping {
                &halo_bench_ping
            } else {
                &ping_url
            };
            let mut warm_us = Vec::with_capacity(warm_rounds);
            let mut consec_fail = 0usize;
            for _ in 0..warm_rounds {
                match http_ttfb_probe(&ob, eff_ping, probe_to).await {
                    Ok(us) => {
                        warm_us.push(us);
                        consec_fail = 0;
                    }
                    Err(e) => {
                        consec_fail += 1;
                        if row.errors.len() < 4 {
                            row.errors.push(format!("ttfb: {e}"));
                        }
                        if consec_fail >= 3 && warm_us.is_empty() {
                            break;
                        }
                    }
                }
            }
            row.ttfb = summarize_latencies(warm_us, warm_rounds);

            // 2. Idle UDP loss / OOO / RTT / 1200B PMTU probe (native aid=0 echo on Halo 0.20+ servers)
            let use_halo_echo = opts.udp_target.trim() == "1.1.1.1:53"
                && snapshot_halo_pool(&cfg.name)
                    .and_then(|p| p.get("peerV20").and_then(|v| v.as_bool()))
                    == Some(true);
            let effective_udp_target = if use_halo_echo {
                TargetAddr::Ip(HALO_ECHO_TARGET)
            } else {
                udp_target.clone()
            };
            let use_dns_wire = !use_halo_echo;
            match run_udp_probe(
                &ob,
                &effective_udp_target,
                UdpProbeCfg {
                    count: udp_count,
                    pace_ms: 15,
                    is_dns_wire: use_dns_wire,
                    large_size: 1200,
                    micro_burst: false,
                },
            )
            .await
            {
                Ok(u) => row.udp_idle = u,
                Err(e) => {
                    row.udp_idle = UdpSummary {
                        supported: ob.support_udp(),
                        sent: udp_count,
                        loss_pct: 100.0,
                        ..Default::default()
                    };
                    row.errors.push(format!("udp idle: {e}"));
                }
            }

            // 3. Throughput (1x DL, 1x UL, 4x DL + concurrent under-load bufferbloat & UDP)
            if row.ttfb.ok > 0 || row.cold_ttfb_ms.is_some() {
                let v21 = peer_has_v21(&cfg.name);
                let eff_dl = if v21 && is_default_dl {
                    &halo_bench_dl
                } else {
                    &dl_url
                };
                let eff_ul = if v21 && is_default_ul {
                    &halo_bench_ul
                } else {
                    &ul_url
                };
                let eff_ping_load = if v21 && is_default_ping {
                    &halo_bench_ping
                } else {
                    &ping_url
                };
                let mut dl4_url = eff_dl.clone();
                let mut dl4_bytes = dl_bytes;
                match http_download_probe_with_meter(
                    &ob,
                    eff_dl,
                    dl_bytes,
                    Duration::from_secs(20),
                    None,
                )
                .await
                {
                    Ok(st) => {
                        row.dl_1x_mbps = st.mbps();
                        if v21 && is_default_dl && opts.dl_bytes.is_none() && !opts.quick {
                            let adaptive_bytes = if opts.heavy && st.body_elapsed_s < 0.85 {
                                100_663_296
                            } else if !opts.heavy && st.body_elapsed_s < 0.22 {
                                67_108_864
                            } else if !opts.heavy && st.body_elapsed_s < 0.85 {
                                33_554_432
                            } else {
                                dl_bytes
                            };
                            if adaptive_bytes > dl_bytes {
                                if let Ok(adapt_url) = parse_http_url(&format!(
                                    "http://{HALO_BENCH_TCP_TARGET}/__down?bytes={adaptive_bytes}"
                                )) {
                                    if let Ok(st2) = http_download_probe_with_meter(
                                        &ob,
                                        &adapt_url,
                                        adaptive_bytes,
                                        Duration::from_secs(25),
                                        None,
                                    )
                                    .await
                                    {
                                        row.dl_1x_mbps = st2.mbps();
                                        dl4_url = adapt_url;
                                        dl4_bytes = adaptive_bytes;
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => row.errors.push(format!("dl 1x: {e}")),
                }
                match http_upload_probe(&ob, eff_ul, ul_bytes, Duration::from_secs(20)).await {
                    Ok((b, el)) => row.ul_1x_mbps = r2((b as f64 * 8.0) / (el * 1_000_000.0)),
                    Err(e) => row.errors.push(format!("ul 1x: {e}")),
                }

                // 4x Download + concurrent TCP & UDP loaded probe
                let load_stop = Arc::new(AtomicBool::new(false));
                let dl4_meter = Arc::new(Dl4Meter::new(4));
                let t_dl4 = Instant::now();
                let mut dl_tasks = Vec::with_capacity(4);
                for _ in 0..4 {
                    let obc = ob.clone();
                    let u = dl4_url.clone();
                    let meter = dl4_meter.clone();
                    dl_tasks.push(tokio::spawn(async move {
                        let _ = http_download_probe_with_meter(
                            &obc,
                            &u,
                            dl4_bytes,
                            Duration::from_secs(25),
                            Some(&meter),
                        )
                        .await;
                    }));
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
                let load_tcp_n = if opts.quick {
                    4
                } else if opts.heavy {
                    12
                } else {
                    6
                };
                let load_udp_n = if opts.quick {
                    12
                } else if opts.heavy {
                    40
                } else {
                    20
                };
                let ob_t = ob.clone();
                let pu_l = eff_ping_load.clone();
                let st_t = load_stop.clone();
                let tcp_load_fut = tokio::spawn(async move {
                    let mut v = Vec::with_capacity(load_tcp_n);
                    for _ in 0..load_tcp_n {
                        if st_t.load(Ordering::Relaxed) {
                            break;
                        }
                        if let Ok(us) = http_ttfb_probe(&ob_t, &pu_l, Duration::from_secs(6)).await
                        {
                            v.push(us);
                        }
                    }
                    v
                });
                let ob_u = ob.clone();
                let ut_l = effective_udp_target.clone();
                let udp_load_fut = tokio::spawn(async move {
                    run_udp_probe(
                        &ob_u,
                        &ut_l,
                        UdpProbeCfg {
                            count: load_udp_n,
                            pace_ms: 20,
                            is_dns_wire: use_dns_wire,
                            large_size: 0,
                            micro_burst: false,
                        },
                    )
                    .await
                });

                for t in dl_tasks {
                    let _ = t.await;
                }
                let dl4_el = t_dl4.elapsed().as_secs_f64().max(0.001);
                row.dl_4x_mbps = dl4_meter.mbps(dl4_bytes, dl4_el);
                load_stop.store(true, Ordering::Relaxed);
                let mut loaded_tcp = tcp_load_fut.await.unwrap_or_default();
                loaded_tcp.sort_unstable();
                let lt_p95 = pct_ms(&loaded_tcp, 0.95);
                let lu = udp_load_fut.await.ok().and_then(Result::ok);
                row.under_load = LoadedSummary {
                    tcp_p95_ms: lt_p95,
                    tcp_bloat_ms: r2((lt_p95 - row.ttfb.p50_ms).max(0.0)),
                    udp_loss_pct: lu.as_ref().map_or(100.0, |x| x.loss_pct),
                    udp_p95_ms: lu.as_ref().map_or(0.0, |x| x.p95_ms),
                };
            }

            row.halo_pool = snapshot_halo_pool(&cfg.name);
            row.status = if row.ttfb.ok == 0 && row.dl_4x_mbps <= 0.0 {
                "failed".into()
            } else if !row.errors.is_empty() {
                "partial".into()
            } else {
                "ok".into()
            };
            rows.push(row);
            drop(ob);
        }
    }

    let (recommended_mode, diagnosis) = finalize_scores_and_diagnosis(&mut rows, &[]);
    Ok(BenchReport {
        schema_version: 1,
        fletch_version: FLETCH_VERSION.to_string(),
        timestamp_utc: chrono::Utc::now().to_rfc3339(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        suite: "live".into(),
        rss_mb: process_rss_mb(),
        rows,
        impairment: Vec::new(),
        recommended_mode,
        diagnosis,
    })
}

// ==================== Local Deterministic Loopback + L4 Impairment Suite ====================
