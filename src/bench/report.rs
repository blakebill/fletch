use crate::{
    cli::{bench_help_text, BenchCommand},
    common::write_bytes_atomic,
    log_store::{LogHub, LogLevel},
};
use anyhow::{Context, Result};
use serde_json::{json, Value as JsonValue};
use std::path::Path;

use super::*;

pub(super) fn metric_delta(
    name: &str,
    base: f64,
    cand: f64,
    higher_is_better: bool,
    regress_pct: f64,
    abs_min: f64,
) -> MetricDelta {
    let diff = cand - base;
    let delta_pct = if base.abs() < 1e-6 {
        if cand.abs() < 1e-6 {
            0.0
        } else if cand > 0.0 {
            100.0
        } else {
            -100.0
        }
    } else {
        r2((diff / base.abs()) * 100.0)
    };
    let verdict = if diff.abs() < abs_min {
        "STABLE"
    } else if higher_is_better {
        if delta_pct <= -regress_pct {
            "REGRESS"
        } else if delta_pct >= regress_pct {
            "IMPROVE"
        } else {
            "STABLE"
        }
    } else if delta_pct >= regress_pct {
        "REGRESS"
    } else if delta_pct <= -regress_pct {
        "IMPROVE"
    } else {
        "STABLE"
    };
    MetricDelta {
        metric: name.into(),
        baseline: r2(base),
        candidate: r2(cand),
        delta_pct,
        verdict: verdict.into(),
    }
}

pub fn compute_diff(base: &BenchReport, cand: &BenchReport) -> BenchDiffReport {
    let mut rows = Vec::new();
    let (mut regressions, mut improvements) = (0usize, 0usize);
    for cr in &cand.rows {
        let br = base
            .rows
            .iter()
            .find(|r| r.mode_tag == cr.mode_tag && r.node_name == cr.node_name)
            .or_else(|| base.rows.iter().find(|r| r.mode_tag == cr.mode_tag));
        let Some(br) = br else {
            continue;
        };
        let deltas = vec![
            metric_delta("dl_1x_mbps", br.dl_1x_mbps, cr.dl_1x_mbps, true, 10.0, 2.0),
            metric_delta("dl_4x_mbps", br.dl_4x_mbps, cr.dl_4x_mbps, true, 10.0, 2.0),
            metric_delta("ul_1x_mbps", br.ul_1x_mbps, cr.ul_1x_mbps, true, 10.0, 1.0),
            metric_delta(
                "ttfb_p50_ms",
                br.ttfb.p50_ms,
                cr.ttfb.p50_ms,
                false,
                15.0,
                2.0,
            ),
            metric_delta(
                "ttfb_p95_ms",
                br.ttfb.p95_ms,
                cr.ttfb.p95_ms,
                false,
                15.0,
                3.0,
            ),
            metric_delta(
                "udp_loss_pct",
                br.udp_idle.loss_pct,
                cr.udp_idle.loss_pct,
                false,
                10.0,
                1.0,
            ),
            metric_delta(
                "udp_p95_ms",
                br.udp_idle.p95_ms,
                cr.udp_idle.p95_ms,
                false,
                15.0,
                2.0,
            ),
            metric_delta(
                "loaded_tcp_p95_ms",
                br.under_load.tcp_p95_ms,
                cr.under_load.tcp_p95_ms,
                false,
                15.0,
                3.0,
            ),
            metric_delta(
                "loaded_udp_loss_pct",
                br.under_load.udp_loss_pct,
                cr.under_load.udp_loss_pct,
                false,
                10.0,
                1.0,
            ),
        ];
        for d in &deltas {
            if d.verdict == "REGRESS" {
                regressions += 1;
            } else if d.verdict == "IMPROVE" {
                improvements += 1;
            }
        }
        rows.push(RowDiff {
            key: cr.mode_tag.clone(),
            label: cr.label.clone(),
            deltas,
        });
    }
    for csc in &cand.impairment {
        let Some(bsc) = base.impairment.iter().find(|s| s.scenario == csc.scenario) else {
            continue;
        };
        for cm in &csc.modes {
            let Some(bm) = bsc.modes.iter().find(|m| m.mode_tag == cm.mode_tag) else {
                continue;
            };
            let deltas = vec![
                metric_delta("dl_mbps", bm.dl_mbps, cm.dl_mbps, true, 10.0, 1.0),
                metric_delta("dl_4x_mbps", bm.dl_4x_mbps, cm.dl_4x_mbps, true, 10.0, 1.0),
                metric_delta("ul_1x_mbps", bm.ul_1x_mbps, cm.ul_1x_mbps, true, 10.0, 0.5),
                metric_delta(
                    "ttfb_p50_ms",
                    bm.ttfb_p50_ms,
                    cm.ttfb_p50_ms,
                    false,
                    15.0,
                    2.0,
                ),
                metric_delta(
                    "ttfb_p95_ms",
                    bm.ttfb_p95_ms,
                    cm.ttfb_p95_ms,
                    false,
                    15.0,
                    3.0,
                ),
                metric_delta(
                    "udp_loss_pct",
                    bm.udp_loss_pct,
                    cm.udp_loss_pct,
                    false,
                    10.0,
                    1.0,
                ),
                metric_delta("udp_p95_ms", bm.udp_p95_ms, cm.udp_p95_ms, false, 15.0, 2.0),
                metric_delta(
                    "loaded_udp_loss_pct",
                    bm.loaded_udp_loss_pct,
                    cm.loaded_udp_loss_pct,
                    false,
                    10.0,
                    1.0,
                ),
                metric_delta(
                    "loaded_tcp_bloat_ms",
                    bm.loaded_tcp_bloat_ms,
                    cm.loaded_tcp_bloat_ms,
                    false,
                    15.0,
                    10.0,
                ),
            ];
            for d in &deltas {
                if d.verdict == "REGRESS" {
                    regressions += 1;
                } else if d.verdict == "IMPROVE" {
                    improvements += 1;
                }
            }
            let key = format!("{}/{}", csc.scenario, cm.mode_tag);
            rows.push(RowDiff {
                label: format!("{} [{}]", csc.scenario, cm.mode_tag),
                key,
                deltas,
            });
        }
    }
    BenchDiffReport {
        baseline_version: base.fletch_version.clone(),
        candidate_version: cand.fletch_version.clone(),
        baseline_suite: base.suite.clone(),
        candidate_suite: cand.suite.clone(),
        regressions,
        improvements,
        rows,
    }
}

pub(super) fn format_impair_condition(sc: &ImpairScenarioRow) -> String {
    if sc.udp_blocked {
        format!(
            "RTT {}ms±{}ms | UDP BLOCKED | TCP loss {:.1}%",
            sc.rtt_ms, sc.jitter_ms, sc.tcp_loss_pct
        )
    } else {
        let mut cond = format!(
            "RTT {}ms±{}ms | UDP DL {:.1}% / UL {:.1}% (burst {})",
            sc.rtt_ms,
            sc.jitter_ms,
            sc.udp_loss_pct,
            sc.udp_ul_loss_pct,
            sc.udp_burst_len.max(1)
        );
        if let Some(cap) = sc.udp_rate_cap_mbps {
            cond.push_str(&format!(" | UDP cap {:.0}Mbps", cap));
        }
        cond.push_str(&format!(" | TCP loss {:.1}%", sc.tcp_loss_pct));
        cond
    }
}

pub(super) fn render_terminal_report(report: &BenchReport) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "\n==================== FLETCH {} QUANTITATIVE BENCHMARK ({}) ====================\n",
        report.fletch_version,
        report.suite.to_ascii_uppercase()
    ));
    s.push_str(&format!(
        "Host: {}/{} | RSS: {:.1} MiB | UTC: {}\n",
        report.os, report.arch, report.rss_mb, report.timestamp_utc
    ));
    if !report.rows.is_empty() {
        s.push('\n');
        s.push_str(&format!(
            "{:<10} {:<7} {:>8} {:>9} {:>9} {:>9} {:>8} {:>9} {:>8} {:>8} {:>7} {:<11} {:>5}\n",
            "Mode",
            "Status",
            "Cold(ms)",
            "TTFB P50",
            "DL 1x",
            "DL 4x",
            "UL 1x",
            "UDP Loss",
            "UDP P95",
            "LoadLoss",
            "Bloat",
            "Carrier",
            "Score"
        ));
        s.push_str(&"-".repeat(118));
        s.push('\n');
        for r in &report.rows {
            let cold = r
                .cold_ttfb_ms
                .map_or_else(|| "-".into(), |v| format!("{v:.1}"));
            let carrier = carrier_from_pool(r.halo_pool.as_ref(), &r.network);
            let udp_loss = if r.udp_idle.supported {
                format!("{:.1}%", r.udp_idle.loss_pct)
            } else {
                "off".into()
            };
            let load_loss = if !r.udp_idle.supported {
                "off".into()
            } else if r.ttfb.ok > 0 || r.dl_4x_mbps > 0.0 {
                format!("{:.1}%", r.under_load.udp_loss_pct)
            } else {
                "-".into()
            };
            s.push_str(&format!(
                "{:<10} {:<7} {:>8} {:>7.1}ms {:>6.1}Mb {:>6.1}Mb {:>5.1}Mb {:>9} {:>6.1}ms {:>8} {:>+5.1}ms {:<11} {:>5.1}\n",
                r.mode_tag,
                r.status,
                cold,
                r.ttfb.p50_ms,
                r.dl_1x_mbps,
                r.dl_4x_mbps,
                r.ul_1x_mbps,
                udp_loss,
                r.udp_idle.p95_ms,
                load_loss,
                r.under_load.tcp_bloat_ms,
                carrier,
                r.score
            ));
        }
    }
    if !report.impairment.is_empty() {
        s.push_str("\n--- L4 Impairment & CrossRegion Matrix ---\n");
        for sc in &report.impairment {
            s.push_str(&format!(
                "\n[{}] {}\n",
                sc.scenario,
                format_impair_condition(sc)
            ));
            s.push_str(&format!(
                "{:<8} {:>6} {:>14} {:>9} {:>9} {:>9} {:>8} {:>8} {:>4} {:>5} {:>8} {:>8} {:<12}\n",
                "Mode",
                "TCP OK",
                "TTFB P50/P95",
                "DL 1x",
                "DL 4x",
                "UL 1x",
                "UDP Loss",
                "UDP P95",
                "OOO",
                "1200B",
                "LoadLoss",
                "Bloat",
                "Carrier"
            ));
            s.push_str(&"-".repeat(120));
            s.push('\n');
            for m in &sc.modes {
                let ttfb_pair = format!("{:.1}/{:.1}ms", m.ttfb_p50_ms, m.ttfb_p95_ms);
                let large = if m.udp_large_ok { "OK" } else { "FAIL" };
                s.push_str(&format!(
                    "{:<8} {:>5.0}% {:>14} {:>7.1}Mb {:>7.1}Mb {:>7.1}Mb {:>7.1}% {:>6.1}ms {:>4} {:>5} {:>7.1}% {:>+6.1}ms {:<12}\n",
                    m.mode_tag,
                    m.tcp_ok_rate * 100.0,
                    ttfb_pair,
                    m.dl_mbps,
                    m.dl_4x_mbps,
                    m.ul_1x_mbps,
                    m.udp_loss_pct,
                    m.udp_p95_ms,
                    m.udp_ooo,
                    large,
                    m.loaded_udp_loss_pct,
                    m.loaded_tcp_bloat_ms,
                    m.carrier_used
                ));
            }
        }
    }
    if let Some(ref rec) = report.recommended_mode {
        s.push_str(&format!("\nRecommended mode: {rec}\n"));
    }
    s.push_str("Diagnosis:\n");
    for d in &report.diagnosis {
        s.push_str(&format!("  - {d}\n"));
    }
    s
}

pub(super) fn render_markdown_report(
    report: &BenchReport,
    diff: Option<&BenchDiffReport>,
) -> String {
    let mut md = format!(
        "# Fletch {} Quantitative Benchmark ({})\n\n- **Host**: `{}/{}`\n- **RSS**: `{:.1} MiB`\n- **Timestamp (UTC)**: `{}`\n",
        report.fletch_version, report.suite, report.os, report.arch, report.rss_mb, report.timestamp_utc
    );
    if let Some(ref rec) = report.recommended_mode {
        md.push_str(&format!("- **Recommended Mode**: `{rec}`\n"));
    }
    if !report.rows.is_empty() {
        md.push_str("\n## Mode Comparison\n\n| Mode | Status | Cold TTFB | Warm P50 / P95 | DL 1x | DL 4x | UL 1x | UDP Loss / Large | Under-Load UDP Loss / Bloat | Carrier | Score |\n| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | ---: |\n");
        for r in &report.rows {
            let cold = r
                .cold_ttfb_ms
                .map_or_else(|| "-".into(), |v| format!("{v:.1} ms"));
            let carrier = carrier_from_pool(r.halo_pool.as_ref(), &r.network);
            let large = if r.udp_idle.large_ok { "OK" } else { "FAIL" };
            md.push_str(&format!(
                "| `{}` | `{}` | {} | {:.1} / {:.1} ms | {:.1} Mbps | {:.1} Mbps | {:.1} Mbps | {:.1}% / {} | {:.1}% / +{:.1} ms | `{}` | **{:.1}** |\n",
                r.mode_tag,
                r.status,
                cold,
                r.ttfb.p50_ms,
                r.ttfb.p95_ms,
                r.dl_1x_mbps,
                r.dl_4x_mbps,
                r.ul_1x_mbps,
                r.udp_idle.loss_pct,
                large,
                r.under_load.udp_loss_pct,
                r.under_load.tcp_bloat_ms,
                carrier,
                r.score
            ));
        }
    }
    if !report.impairment.is_empty() {
        md.push_str("\n## L4 Impairment Matrix\n");
        for sc in &report.impairment {
            md.push_str(&format!(
                "\n### `{}`\n\n- **Conditions**: {}\n\n| Mode | TCP OK | TTFB P50/P95 | DL 1x | DL 4x | UL 1x | UDP Loss | UDP P95 | OOO | 1200B | LoadLoss | Bloat | Carrier |\n| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | :--- |\n",
                sc.scenario,
                format_impair_condition(sc)
            ));
            for m in &sc.modes {
                let large = if m.udp_large_ok { "OK" } else { "FAIL" };
                md.push_str(&format!(
                    "| `{}` | {:.0}% | {:.1}/{:.1} ms | {:.1} Mbps | {:.1} Mbps | {:.1} Mbps | {:.1}% | {:.1} ms | {} | {} | {:.1}% | {:+.1} ms | `{}` |\n",
                    m.mode_tag,
                    m.tcp_ok_rate * 100.0,
                    m.ttfb_p50_ms,
                    m.ttfb_p95_ms,
                    m.dl_mbps,
                    m.dl_4x_mbps,
                    m.ul_1x_mbps,
                    m.udp_loss_pct,
                    m.udp_p95_ms,
                    m.udp_ooo,
                    large,
                    m.loaded_udp_loss_pct,
                    m.loaded_tcp_bloat_ms,
                    m.carrier_used
                ));
            }
        }
    }
    md.push_str("\n## Diagnosis\n\n");
    for d in &report.diagnosis {
        md.push_str(&format!("- {d}\n"));
    }
    if let Some(df) = diff {
        md.push('\n');
        md.push_str(&render_markdown_diff(df));
    }
    md
}

pub(super) fn render_terminal_diff(diff: &BenchDiffReport) -> String {
    let key_w = diff
        .rows
        .iter()
        .map(|r| r.key.len())
        .max()
        .unwrap_or(10)
        .max(10);
    let mut s = format!(
        "\n--- Baseline Diff ({} {} -> {} {} | +{} improved, !{} regressed) ---\n",
        diff.baseline_version,
        diff.baseline_suite,
        diff.candidate_version,
        diff.candidate_suite,
        diff.improvements,
        diff.regressions
    );
    s.push_str(&format!(
        "{:<key_w$} {:<20} {:>10} {:>10} {:>9} {:<9}\n",
        "Mode", "Metric", "Baseline", "Candidate", "Delta%", "Verdict"
    ));
    s.push_str(&"-".repeat(key_w + 64));
    s.push('\n');
    for r in &diff.rows {
        for d in &r.deltas {
            s.push_str(&format!(
                "{:<key_w$} {:<20} {:>10.2} {:>10.2} {:>+8.1}% {:<9}\n",
                r.key, d.metric, d.baseline, d.candidate, d.delta_pct, d.verdict
            ));
        }
    }
    s
}

pub(super) fn render_markdown_diff(diff: &BenchDiffReport) -> String {
    let mut md = format!(
        "## Baseline Diff (`{}` -> `{}` | Improved: `{}`, Regressed: `{}`)\n\n| Mode | Metric | Baseline | Candidate | Delta | Verdict |\n| :--- | :--- | ---: | ---: | ---: | :--- |\n",
        diff.baseline_version, diff.candidate_version, diff.improvements, diff.regressions
    );
    for r in &diff.rows {
        for d in &r.deltas {
            md.push_str(&format!(
                "| `{}` | `{}` | {:.2} | {:.2} | {:+.1}% | **{}** |\n",
                r.key, d.metric, d.baseline, d.candidate, d.delta_pct, d.verdict
            ));
        }
    }
    md
}

pub(super) fn write_outputs(
    report: &BenchReport,
    diff: Option<&BenchDiffReport>,
    json_out: Option<&Path>,
    md_out: Option<&Path>,
) -> Result<()> {
    if let Some(jp) = json_out {
        let payload = if let Some(df) = diff {
            serde_json::to_vec_pretty(&json!({ "report": report, "diff": df }))?
        } else {
            serde_json::to_vec_pretty(report)?
        };
        write_bytes_atomic(jp, &payload)?;
        eprintln!("[bench] wrote JSON report -> {}", jp.display());
    }
    if let Some(mp) = md_out {
        let md = render_markdown_report(report, diff);
        write_bytes_atomic(mp, md.as_bytes())?;
        eprintln!("[bench] wrote Markdown report -> {}", mp.display());
    }
    Ok(())
}

pub(super) fn load_bench_report(path: &Path) -> Result<BenchReport> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read benchmark JSON {}", path.display()))?;
    let val: JsonValue = serde_json::from_str(&raw)
        .with_context(|| format!("invalid JSON in {}", path.display()))?;
    if let Some(inner) = val.get("report") {
        Ok(serde_json::from_value(inner.clone())?)
    } else {
        Ok(serde_json::from_value(val)?)
    }
}

pub(super) struct LogLevelGuard(LogLevel);
impl LogLevelGuard {
    pub(super) fn set(level: LogLevel) -> Self {
        let prev = LogHub::global().level();
        LogHub::global().set_level(level);
        Self(prev)
    }
}
impl Drop for LogLevelGuard {
    fn drop(&mut self) {
        LogHub::global().set_level(self.0);
    }
}

pub async fn run_bench_cmd(cmd: BenchCommand) -> Result<Option<BenchReport>> {
    crate::init_crypto_provider();
    match cmd {
        BenchCommand::Help => {
            print!("{}", bench_help_text());
            Ok(None)
        }
        BenchCommand::Live(opts) => {
            let _log_guard = LogLevelGuard::set(if opts.verbose {
                LogLevel::Info
            } else {
                LogLevel::Error
            });
            let (json_out, md_out, baseline) = (
                opts.json_out.clone(),
                opts.md_out.clone(),
                opts.baseline.clone(),
            );
            let report = run_live_bench(opts).await?;
            let diff = match baseline.as_deref() {
                Some(bp) => Some(compute_diff(&load_bench_report(bp)?, &report)),
                None => None,
            };
            print!("{}", render_terminal_report(&report));
            if let Some(ref df) = diff {
                print!("{}", render_terminal_diff(df));
            }
            write_outputs(
                &report,
                diff.as_ref(),
                json_out.as_deref(),
                md_out.as_deref(),
            )?;
            Ok(Some(report))
        }
        BenchCommand::Local(opts) => {
            let _log_guard = LogLevelGuard::set(if opts.verbose {
                LogLevel::Info
            } else {
                LogLevel::Error
            });
            let (json_out, md_out, baseline) = (
                opts.json_out.clone(),
                opts.md_out.clone(),
                opts.baseline.clone(),
            );
            let report = run_local_bench(opts).await?;
            let diff = match baseline.as_deref() {
                Some(bp) => Some(compute_diff(&load_bench_report(bp)?, &report)),
                None => None,
            };
            print!("{}", render_terminal_report(&report));
            if let Some(ref df) = diff {
                print!("{}", render_terminal_diff(df));
            }
            write_outputs(
                &report,
                diff.as_ref(),
                json_out.as_deref(),
                md_out.as_deref(),
            )?;
            Ok(Some(report))
        }
        BenchCommand::Diff {
            baseline,
            candidate,
            json_out,
            md_out,
        } => {
            let b = load_bench_report(&baseline)?;
            let c = load_bench_report(&candidate)?;
            let diff = compute_diff(&b, &c);
            print!("{}", render_terminal_diff(&diff));
            if let Some(jp) = json_out.as_deref() {
                write_bytes_atomic(jp, &serde_json::to_vec_pretty(&diff)?)?;
                eprintln!("[bench] wrote JSON diff -> {}", jp.display());
            }
            if let Some(mp) = md_out.as_deref() {
                write_bytes_atomic(mp, render_markdown_diff(&diff).as_bytes())?;
                eprintln!("[bench] wrote Markdown diff -> {}", mp.display());
            }
            Ok(None)
        }
    }
}
