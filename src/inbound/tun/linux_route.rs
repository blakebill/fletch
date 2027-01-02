use anyhow::{bail, Context, Result};
use std::{collections::HashMap, process::Command};

pub const LINUX_AUTO_ROUTE_TABLE_BASE: u32 = 2022;
pub const LINUX_AUTO_ROUTE_TABLE_SCAN: u32 = 16;
pub const LINUX_AUTO_ROUTE_MAIN_PREF: &str = "8999";
pub const LINUX_AUTO_ROUTE_PREF: &str = "9000";

pub trait IpCmdRunner {
    fn query(&self, args: &[&str]) -> Result<Option<String>>;
    fn run(&self, args: &[&str]) -> Result<()>;
    fn run_ok(&self, args: &[&str]) -> bool;
}

pub struct SystemIpRunner;

impl IpCmdRunner for SystemIpRunner {
    fn query(&self, args: &[&str]) -> Result<Option<String>> {
        let out = Command::new("ip")
            .args(args)
            .output()
            .with_context(|| format!("failed to execute `ip {}`", args.join(" ")))?;
        if out.status.success() {
            return Ok(Some(String::from_utf8_lossy(&out.stdout).into_owned()));
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        let low = stderr.to_ascii_lowercase();
        if low.contains("does not exist")
            || low.contains("no such file")
            || low.contains("no such process")
        {
            return Ok(None);
        }
        bail!("`ip {}` failed: {}", args.join(" "), stderr.trim());
    }

    fn run(&self, args: &[&str]) -> Result<()> {
        let out = Command::new("ip")
            .args(args)
            .output()
            .with_context(|| format!("failed to execute `ip {}`", args.join(" ")))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!("`ip {}` failed: {}", args.join(" "), stderr.trim());
        }
        Ok(())
    }

    fn run_ok(&self, args: &[&str]) -> bool {
        Command::new("ip")
            .args(args)
            .output()
            .is_ok_and(|o| o.status.success())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteTableOwnership {
    Empty,
    OwnedByDev,
    Foreign,
}

#[inline]
fn parse_u32_auto(raw: &str) -> Option<u32> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

/// Parses an `ip rule` fwmark specification (`6666`, `0x1a0a`, `0x1a0a/0xffffffff`, `0x1a0a/0xff`)
/// into normalized `(value & mask, mask)`.
pub fn parse_fwmark_spec(tok: &str) -> Option<(u32, u32)> {
    let (val_s, mask) = match tok.split_once('/') {
        Some((v, m)) => (v, parse_u32_auto(m)?),
        None => (tok, u32::MAX),
    };
    let val = parse_u32_auto(val_s)?;
    Some((val & mask, mask))
}

fn merge_rt_table_aliases(text: &str, out: &mut HashMap<u32, Vec<String>>) {
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut it = line.split_whitespace();
        let (Some(id_tok), Some(name)) = (it.next(), it.next()) else {
            continue;
        };
        let Some(id) = parse_u32_auto(id_tok) else {
            continue;
        };
        let names = out.entry(id).or_default();
        if !names.iter().any(|existing| existing == name) {
            names.push(name.to_string());
        }
    }
}

/// Parses `/etc/iproute2/rt_tables` (and `rt_tables.d/*.conf`) text into `table_id -> [alias...]`.
pub fn parse_rt_table_aliases(text: &str) -> HashMap<u32, Vec<String>> {
    let mut out = HashMap::new();
    merge_rt_table_aliases(text, &mut out);
    out
}

/// Best-effort loader for Linux `/etc/iproute2/rt_tables` and `/etc/iproute2/rt_tables.d/*.conf`.
pub fn load_system_rt_table_aliases() -> HashMap<u32, Vec<String>> {
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut out = HashMap::new();
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string("/etc/iproute2/rt_tables") {
            merge_rt_table_aliases(&text, &mut out);
        }
        if let Ok(rd) = std::fs::read_dir("/etc/iproute2/rt_tables.d") {
            let mut paths: Vec<std::path::PathBuf> = rd
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "conf"))
                .collect();
            paths.sort();
            for p in paths {
                if let Ok(text) = std::fs::read_to_string(p) {
                    merge_rt_table_aliases(&text, &mut out);
                }
            }
        }
    }
    out
}

#[inline]
pub fn table_matches_token(tok: &str, table_id: u32, aliases: &HashMap<u32, Vec<String>>) -> bool {
    parse_u32_auto(tok) == Some(table_id)
        || aliases
            .get(&table_id)
            .is_some_and(|names| names.iter().any(|n| n == tok))
}

/// Classifies an `ip route show table <id>` listing.
///
/// Only tables whose non-empty lines are exclusively `default` route(s) targeting `dev`
/// (with every `dev <name>` token on the line matching `dev`, rejecting multi-nexthop
/// routes that mix devices and any non-default subnet/blackhole route) are `OwnedByDev`.
pub fn classify_route_table(route_show_stdout: Option<&str>, dev: &str) -> RouteTableOwnership {
    let Some(stdout) = route_show_stdout else {
        return RouteTableOwnership::Empty;
    };
    let mut saw_route = false;
    for raw in stdout.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        saw_route = true;
        let mut it = line.split_whitespace();
        if it.next() != Some("default") {
            return RouteTableOwnership::Foreign;
        }
        let mut dev_count = 0usize;
        while let Some(tok) = it.next() {
            if tok == "via" || tok == "nexthop" {
                return RouteTableOwnership::Foreign;
            }
            if tok == "dev" {
                match it.next() {
                    Some(d) if d == dev => dev_count += 1,
                    _ => return RouteTableOwnership::Foreign,
                }
            }
        }
        if dev_count == 0 {
            return RouteTableOwnership::Foreign;
        }
    }
    if saw_route {
        RouteTableOwnership::OwnedByDev
    } else {
        RouteTableOwnership::Empty
    }
}

fn line_references_table(raw: &str, table_id: u32, aliases: &HashMap<u32, Vec<String>>) -> bool {
    let toks: Vec<&str> = raw.split_whitespace().collect();
    toks.windows(2).any(|w| {
        (w[0] == "lookup" || w[0] == "table") && table_matches_token(w[1], table_id, aliases)
    })
}

pub fn table_referenced_by_rules_with_aliases(
    rule_show_stdout: &str,
    table_id: u32,
    aliases: &HashMap<u32, Vec<String>>,
) -> bool {
    rule_show_stdout
        .lines()
        .any(|raw| line_references_table(raw, table_id, aliases))
}

pub fn table_referenced_by_rules(rule_show_stdout: &str, table: &str) -> bool {
    let empty = HashMap::new();
    match parse_u32_auto(table) {
        Some(id) => table_referenced_by_rules_with_aliases(rule_show_stdout, id, &empty),
        None => rule_show_stdout.lines().any(|raw| {
            let toks: Vec<&str> = raw.split_whitespace().collect();
            toks.windows(2)
                .any(|w| (w[0] == "lookup" || w[0] == "table") && w[1] == table)
        }),
    }
}

pub fn stale_not_fwmarks_for_table_with_aliases(
    rule_show_stdout: &str,
    pref: &str,
    table_id: u32,
    aliases: &HashMap<u32, Vec<String>>,
) -> Vec<String> {
    let mut out = Vec::new();
    for raw in rule_show_stdout.lines() {
        let trimmed = raw.trim_start();
        let Some(rest) = trimmed.strip_prefix(pref).and_then(|s| s.strip_prefix(':')) else {
            continue;
        };
        let toks: Vec<&str> = rest.split_whitespace().collect();
        let has_not = toks.contains(&"not");
        let matches_table = toks.windows(2).any(|w| {
            (w[0] == "lookup" || w[0] == "table") && table_matches_token(w[1], table_id, aliases)
        });
        if !has_not || !matches_table {
            continue;
        }
        if let Some(mark_tok) = toks
            .windows(2)
            .find_map(|w| (w[0] == "fwmark").then_some(w[1]))
        {
            if !out.iter().any(|existing| existing == mark_tok) {
                out.push(mark_tok.to_string());
            }
        }
    }
    out
}

pub fn stale_not_fwmarks_for_table(rule_show_stdout: &str, pref: &str, table: &str) -> Vec<String> {
    let empty = HashMap::new();
    match parse_u32_auto(table) {
        Some(id) => stale_not_fwmarks_for_table_with_aliases(rule_show_stdout, pref, id, &empty),
        None => Vec::new(),
    }
}

/// Parses `<pref>: not from (all|0.0.0.0/0|::/0) fwmark <mark> (lookup|table) <table_id_or_alias>`
/// with strict positive token whitelisting, returning the normalized `(mark & mask, mask)`.
fn parse_unconditional_not_fwmark_rule(
    raw: &str,
    pref: &str,
    table_id: u32,
    aliases: &HashMap<u32, Vec<String>>,
) -> Option<(u32, u32)> {
    let trimmed = raw.trim_start();
    let rest = trimmed.strip_prefix(pref)?.strip_prefix(':')?;
    let toks: Vec<&str> = rest.split_whitespace().collect();
    let (mut saw_not, mut saw_from_all, mut saw_table) = (false, false, false);
    let mut mark_spec = None;
    let mut i = 0;
    while i < toks.len() {
        if toks[i] == "not" {
            if saw_not {
                return None;
            }
            saw_not = true;
            i += 1;
            continue;
        }
        if i + 1 >= toks.len() {
            return None;
        }
        match (toks[i], toks[i + 1]) {
            ("from", "all" | "0.0.0.0/0" | "::/0") => saw_from_all = true,
            ("fwmark", m) => {
                if mark_spec.is_some() {
                    return None;
                }
                mark_spec = Some(parse_fwmark_spec(m)?);
            }
            ("lookup" | "table", t) if table_matches_token(t, table_id, aliases) => {
                saw_table = true;
            }
            ("proto" | "protocol", p) if !p.is_empty() => {}
            _ => return None,
        }
        i += 2;
    }
    (saw_not && saw_from_all && saw_table)
        .then_some(mark_spec)
        .flatten()
}

/// Inspects all `ip rule show` lines referencing `table_id` (by numeric ID or alias).
/// Returns `(ref_count, all_pref_not_fwmark, all_match_want_mark)`.
fn inspect_table_rule_refs(
    rule_show_stdout: &str,
    pref: &str,
    table_id: u32,
    aliases: &HashMap<u32, Vec<String>>,
    want_mark: Option<(u32, u32)>,
) -> (usize, bool, bool) {
    let mut ref_count = 0usize;
    let mut all_pref_not_fwmark = true;
    let mut all_want_mark = want_mark.is_some();
    for raw in rule_show_stdout.lines() {
        if !line_references_table(raw, table_id, aliases) {
            continue;
        }
        ref_count += 1;
        match parse_unconditional_not_fwmark_rule(raw, pref, table_id, aliases) {
            Some(m) => {
                if want_mark != Some(m) {
                    all_want_mark = false;
                }
            }
            None => {
                all_pref_not_fwmark = false;
                all_want_mark = false;
            }
        }
    }
    (
        ref_count,
        ref_count > 0 && all_pref_not_fwmark,
        ref_count > 0 && all_want_mark,
    )
}

/// Strict positive whitelist check for an unconditional
/// `<pref>: from (all|0.0.0.0/0|::/0) (lookup|table) (main|254) suppress_prefixlength 0` rule.
/// Rejects any rule carrying extra selectors (`iif`, `oif`, `fwmark`, `l3mdev`, `to`, `uidrange`, etc.).
pub fn has_main_suppress_rule(rule_show_stdout: &str, pref: &str) -> bool {
    rule_show_stdout.lines().any(|raw| {
        let trimmed = raw.trim_start();
        let Some(rest) = trimmed.strip_prefix(pref).and_then(|s| s.strip_prefix(':')) else {
            return false;
        };
        let toks: Vec<&str> = rest.split_whitespace().collect();
        let (mut saw_from_all, mut saw_main, mut saw_suppress_zero) = (false, false, false);
        let mut i = 0;
        while i < toks.len() {
            if i + 1 >= toks.len() {
                return false;
            }
            match (toks[i], toks[i + 1]) {
                ("from", "all" | "0.0.0.0/0" | "::/0") => saw_from_all = true,
                ("lookup" | "table", "main" | "254") => saw_main = true,
                ("suppress_prefixlength", "0") => saw_suppress_zero = true,
                ("proto" | "protocol", p) if !p.is_empty() => {}
                _ => return false,
            }
            i += 2;
        }
        saw_from_all && saw_main && saw_suppress_zero
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedFamilyAutoRoute {
    pub family: &'static str,
    pub table_id: u32,
    pub table: String,
    pub mark_s: String,
    pub added_default_route: bool,
    pub added_main_suppress_rule: bool,
    pub added_fwmark_rule: bool,
}

pub struct LinuxAutoRouteGuard {
    dev: String,
    table_aliases: HashMap<u32, Vec<String>>,
    families: Vec<OwnedFamilyAutoRoute>,
    down_on_drop: bool,
}

impl LinuxAutoRouteGuard {
    pub fn new(dev: String) -> Self {
        Self::with_table_aliases(dev, load_system_rt_table_aliases())
    }

    pub fn with_table_aliases(dev: String, table_aliases: HashMap<u32, Vec<String>>) -> Self {
        Self {
            dev,
            table_aliases,
            families: Vec::new(),
            down_on_drop: true,
        }
    }

    pub fn families(&self) -> &[OwnedFamilyAutoRoute] {
        &self.families
    }

    pub fn install_family(
        &mut self,
        fam: &'static str,
        mark_s: &str,
        runner: &dyn IpCmdRunner,
    ) -> Result<()> {
        let rules_out = runner.query(&[fam, "rule", "show"])?.unwrap_or_default();
        let want_mark = parse_fwmark_spec(mark_s);
        let any_stale_candidate = (LINUX_AUTO_ROUTE_TABLE_BASE
            ..LINUX_AUTO_ROUTE_TABLE_BASE + LINUX_AUTO_ROUTE_TABLE_SCAN)
            .any(|id| {
                let (_, all_pref_not_fwmark, _) = inspect_table_rule_refs(
                    &rules_out,
                    LINUX_AUTO_ROUTE_PREF,
                    id,
                    &self.table_aliases,
                    want_mark,
                );
                all_pref_not_fwmark
            });

        let mut crash_owned: Option<(u32, String)> = None;
        let mut free_empty: Option<(u32, String)> = None;
        let mut unref_owned: Option<(u32, String)> = None;
        let mut self_stale_empty: Option<(u32, String)> = None;

        for id in
            LINUX_AUTO_ROUTE_TABLE_BASE..LINUX_AUTO_ROUTE_TABLE_BASE + LINUX_AUTO_ROUTE_TABLE_SCAN
        {
            let (ref_count, all_pref_not_fwmark, all_want_mark) = inspect_table_rule_refs(
                &rules_out,
                LINUX_AUTO_ROUTE_PREF,
                id,
                &self.table_aliases,
                want_mark,
            );
            // Any table referenced by a foreign (non-Fletch-pref-9000) rule is strictly off-limits.
            if ref_count > 0 && !all_pref_not_fwmark {
                continue;
            }
            let cand = id.to_string();
            let routes = runner.query(&[fam, "route", "show", "table", &cand])?;
            match classify_route_table(routes.as_deref(), &self.dev) {
                RouteTableOwnership::OwnedByDev => {
                    if all_pref_not_fwmark {
                        // Crashed Fletch leftover (`default dev <self.dev>` + stale pref-9000 rule):
                        // reclaim immediately so the stale `not fwmark` rule stops hijacking traffic.
                        crash_owned = Some((id, cand));
                        break;
                    }
                    if ref_count == 0 && unref_owned.is_none() {
                        unref_owned = Some((id, cand));
                    }
                }
                RouteTableOwnership::Empty => {
                    if ref_count == 0 {
                        if free_empty.is_none() {
                            free_empty = Some((id, cand));
                        }
                        if !any_stale_candidate {
                            break;
                        }
                    } else if all_want_mark && self_stale_empty.is_none() {
                        self_stale_empty = Some((id, cand));
                    }
                }
                RouteTableOwnership::Foreign => {}
            }
        }

        // Priority:
        // 1. Crashed Fletch table (`OwnedByDev` + sole pref-9000 `not fwmark` rule)
        // 2. Completely free (`Empty` + unreferenced) table
        // 3. Fallback when all 16 tables have no free slot: unreferenced `OwnedByDev` (preserving
        //    its pre-existing route) or empty table holding ONLY our own stale pref-9000 mark rule
        let chosen = crash_owned
            .map(|(id, c)| (id, c, true, false))
            .or_else(|| free_empty.map(|(id, c)| (id, c, false, false)))
            .or_else(|| unref_owned.map(|(id, c)| (id, c, false, true)))
            .or_else(|| self_stale_empty.map(|(id, c)| (id, c, true, false)));

        let Some((table_id, tbl_s, clean_stale_rules, preserve_existing_route)) = chosen else {
            bail!(
                "no available Linux routing table in {}..{} for {}",
                LINUX_AUTO_ROUTE_TABLE_BASE,
                LINUX_AUTO_ROUTE_TABLE_BASE + LINUX_AUTO_ROUTE_TABLE_SCAN,
                self.dev
            );
        };

        if clean_stale_rules {
            let stale = stale_not_fwmarks_for_table_with_aliases(
                &rules_out,
                LINUX_AUTO_ROUTE_PREF,
                table_id,
                &self.table_aliases,
            );
            for old_mark in &stale {
                while runner.run_ok(&[
                    fam,
                    "rule",
                    "del",
                    "not",
                    "fwmark",
                    old_mark,
                    "table",
                    &tbl_s,
                    "pref",
                    LINUX_AUTO_ROUTE_PREF,
                ]) {}
            }
            if !stale.iter().any(|m| m == mark_s) {
                while runner.run_ok(&[
                    fam,
                    "rule",
                    "del",
                    "not",
                    "fwmark",
                    mark_s,
                    "table",
                    &tbl_s,
                    "pref",
                    LINUX_AUTO_ROUTE_PREF,
                ]) {}
            }
        }

        self.families.push(OwnedFamilyAutoRoute {
            family: fam,
            table_id,
            table: tbl_s.clone(),
            mark_s: mark_s.to_string(),
            added_default_route: false,
            added_main_suppress_rule: false,
            added_fwmark_rule: false,
        });
        let idx = self.families.len() - 1;

        if !preserve_existing_route {
            runner.run(&[
                fam, "route", "replace", "default", "dev", &self.dev, "table", &tbl_s,
            ])?;
            self.families[idx].added_default_route = true;
        }

        if !has_main_suppress_rule(&rules_out, LINUX_AUTO_ROUTE_MAIN_PREF) {
            runner.run(&[
                fam,
                "rule",
                "add",
                "table",
                "main",
                "suppress_prefixlength",
                "0",
                "pref",
                LINUX_AUTO_ROUTE_MAIN_PREF,
            ])?;
            self.families[idx].added_main_suppress_rule = true;
        }

        runner.run(&[
            fam,
            "rule",
            "add",
            "not",
            "fwmark",
            mark_s,
            "table",
            &tbl_s,
            "pref",
            LINUX_AUTO_ROUTE_PREF,
        ])?;
        self.families[idx].added_fwmark_rule = true;
        Ok(())
    }

    pub fn cleanup_with(&mut self, runner: &dyn IpCmdRunner) {
        while let Some(f) = self.families.pop() {
            if f.added_fwmark_rule {
                while runner.run_ok(&[
                    f.family,
                    "rule",
                    "del",
                    "not",
                    "fwmark",
                    &f.mark_s,
                    "table",
                    &f.table,
                    "pref",
                    LINUX_AUTO_ROUTE_PREF,
                ]) {}
                if let (Ok(Some(rules_now)), Some(want_mark)) = (
                    runner.query(&[f.family, "rule", "show"]),
                    parse_fwmark_spec(&f.mark_s),
                ) {
                    for raw_mark in stale_not_fwmarks_for_table_with_aliases(
                        &rules_now,
                        LINUX_AUTO_ROUTE_PREF,
                        f.table_id,
                        &self.table_aliases,
                    ) {
                        if raw_mark != f.mark_s && parse_fwmark_spec(&raw_mark) == Some(want_mark) {
                            while runner.run_ok(&[
                                f.family,
                                "rule",
                                "del",
                                "not",
                                "fwmark",
                                &raw_mark,
                                "table",
                                &f.table,
                                "pref",
                                LINUX_AUTO_ROUTE_PREF,
                            ]) {}
                        }
                    }
                }
            }
            if f.added_main_suppress_rule {
                let _ = runner.run_ok(&[
                    f.family,
                    "rule",
                    "del",
                    "table",
                    "main",
                    "suppress_prefixlength",
                    "0",
                    "pref",
                    LINUX_AUTO_ROUTE_MAIN_PREF,
                ]);
            }
            if f.added_default_route {
                let _ = runner.run_ok(&[
                    f.family, "route", "del", "default", "dev", &self.dev, "table", &f.table,
                ]);
            }
        }
        if self.down_on_drop {
            self.down_on_drop = false;
            let _ = runner.run_ok(&["link", "set", "dev", &self.dev, "down"]);
        }
    }
}

impl Drop for LinuxAutoRouteGuard {
    fn drop(&mut self) {
        if !self.families.is_empty() || self.down_on_drop {
            self.cleanup_with(&SystemIpRunner);
        }
    }
}
