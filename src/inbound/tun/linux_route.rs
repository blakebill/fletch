use anyhow::{bail, Context, Result};
use std::process::Command;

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
        let mut line_dev = None;
        while let Some(tok) = it.next() {
            if tok == "dev" {
                line_dev = it.next();
                break;
            }
        }
        if line_dev != Some(dev) {
            return RouteTableOwnership::Foreign;
        }
    }
    if saw_route {
        RouteTableOwnership::OwnedByDev
    } else {
        RouteTableOwnership::Empty
    }
}

pub fn table_referenced_by_rules(rule_show_stdout: &str, table: &str) -> bool {
    rule_show_stdout.lines().any(|raw| {
        let toks: Vec<&str> = raw.split_whitespace().collect();
        toks.windows(2)
            .any(|w| (w[0] == "lookup" || w[0] == "table") && w[1] == table)
    })
}

pub fn stale_not_fwmarks_for_table(rule_show_stdout: &str, pref: &str, table: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in rule_show_stdout.lines() {
        let trimmed = raw.trim_start();
        let Some(rest) = trimmed.strip_prefix(pref).and_then(|s| s.strip_prefix(':')) else {
            continue;
        };
        let toks: Vec<&str> = rest.split_whitespace().collect();
        let has_not = toks.contains(&"not");
        let matches_table = toks
            .windows(2)
            .any(|w| (w[0] == "lookup" || w[0] == "table") && w[1] == table);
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

pub fn has_main_suppress_rule(rule_show_stdout: &str, pref: &str) -> bool {
    const DISQUALIFIERS: &[&str] = &[
        "not", "fwmark", "iif", "oif", "uidrange", "sport", "dport", "ipproto", "tos",
    ];
    rule_show_stdout.lines().any(|raw| {
        let trimmed = raw.trim_start();
        let Some(rest) = trimmed.strip_prefix(pref).and_then(|s| s.strip_prefix(':')) else {
            return false;
        };
        let toks: Vec<&str> = rest.split_whitespace().collect();
        if toks.iter().any(|t| DISQUALIFIERS.contains(t)) {
            return false;
        }
        let from_all = toks.windows(2).any(|w| w[0] == "from" && w[1] == "all");
        let main_tbl = toks
            .windows(2)
            .any(|w| (w[0] == "lookup" || w[0] == "table") && w[1] == "main");
        let suppress_zero = toks
            .windows(2)
            .any(|w| w[0] == "suppress_prefixlength" && w[1] == "0");
        from_all && main_tbl && suppress_zero
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedFamilyAutoRoute {
    pub family: &'static str,
    pub table: String,
    pub mark_s: String,
    pub added_default_route: bool,
    pub added_main_suppress_rule: bool,
    pub added_fwmark_rule: bool,
}

pub struct LinuxAutoRouteGuard {
    dev: String,
    families: Vec<OwnedFamilyAutoRoute>,
    down_on_drop: bool,
}

impl LinuxAutoRouteGuard {
    pub fn new(dev: String) -> Self {
        Self {
            dev,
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
        let mut chosen = None;
        for id in
            LINUX_AUTO_ROUTE_TABLE_BASE..LINUX_AUTO_ROUTE_TABLE_BASE + LINUX_AUTO_ROUTE_TABLE_SCAN
        {
            let cand = id.to_string();
            let routes = runner.query(&[fam, "route", "show", "table", &cand])?;
            match classify_route_table(routes.as_deref(), &self.dev) {
                RouteTableOwnership::OwnedByDev => {
                    chosen = Some((cand, true));
                    break;
                }
                RouteTableOwnership::Empty if !table_referenced_by_rules(&rules_out, &cand) => {
                    chosen = Some((cand, false));
                    break;
                }
                _ => {}
            }
        }
        let Some((tbl_s, was_owned_by_dev)) = chosen else {
            bail!(
                "no available Linux routing table in {}..{} for {}",
                LINUX_AUTO_ROUTE_TABLE_BASE,
                LINUX_AUTO_ROUTE_TABLE_BASE + LINUX_AUTO_ROUTE_TABLE_SCAN,
                self.dev
            );
        };

        if was_owned_by_dev {
            let stale = stale_not_fwmarks_for_table(&rules_out, LINUX_AUTO_ROUTE_PREF, &tbl_s);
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
            table: tbl_s.clone(),
            mark_s: mark_s.to_string(),
            added_default_route: false,
            added_main_suppress_rule: false,
            added_fwmark_rule: false,
        });
        let idx = self.families.len() - 1;

        runner.run(&[
            fam, "route", "replace", "default", "dev", &self.dev, "table", &tbl_s,
        ])?;
        self.families[idx].added_default_route = true;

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
