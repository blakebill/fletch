use fletch::cli::{CliArgs, GeodataCommand, FLETCH_VERSION};
use fletch::common::absolutize_path;
use fletch::config::load_config_from_file;
use fletch::dns::start_dns_listener;
use fletch::geodata::fgd::{unpack_fgd_zst, FgdFile};
use fletch::geodata::{compile_fgd_from_dat, compile_fgd_from_raw, verify_asn_mmdb, RawBuildOptions};
use fletch::hub::start_controller;
use fletch::inbound::mixed::{resolve_inbound_bind_ips, start_mixed_listener};
use fletch::inbound::tun::start_tun;
use fletch::init_crypto_provider;
use fletch::log_store::{LogHub, LogLevel};
use fletch::provider::ProviderManager;
use fletch::tunnel::{InboundRebinder, Tunnel};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

struct LiveInboundRebinder {
    tunnel: std::sync::Weak<Tunnel>,
    root_shutdown: CancellationToken,
    active_cancel: Mutex<CancellationToken>,
}

#[async_trait::async_trait]
impl InboundRebinder for LiveInboundRebinder {
    async fn rebind(
        &self,
        allow_lan: bool,
        bind_address: String,
        ipv6: bool,
        ports: Vec<u16>,
    ) -> anyhow::Result<()> {
        let Some(tunnel) = self.tunnel.upgrade() else {
            return Ok(());
        };
        let mut guard = self.active_cancel.lock().await;
        guard.cancel();
        let next_cancel = self.root_shutdown.child_token();
        *guard = next_cancel.clone();
        // Yield briefly so cancelled accept loops drop their sockets before rebinding on Windows.
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;

        let bind_ips = resolve_inbound_bind_ips(allow_lan, &bind_address, ipv6);
        for listen_port in ports {
            for &(bind_ip, required) in &bind_ips {
                if let Err(err) = start_mixed_listener(
                    SocketAddr::new(bind_ip, listen_port),
                    tunnel.clone(),
                    next_cancel.clone(),
                )
                .await
                {
                    if required {
                        return Err(err);
                    } else {
                        fletch::flog_event!(
                            LogLevel::Warning,
                            "inbound",
                            "ipv6_bind_skipped",
                            "Optional dual-stack listener rebind failed ({bind_ip}:{listen_port}): {err:#}"
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

#[tokio::main]
async fn main() {
    init_crypto_provider();
    let args = match CliArgs::parse_from_iter(std::env::args()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };

    LogHub::global().set_format(args.log_format);

    if args.show_help {
        print!("{}", CliArgs::help_text());
        return;
    }

    if args.show_version {
        println!("{}", CliArgs::version_banner());
        return;
    }

    if let Some(cmd) = args.geodata_cmd {
        match cmd {
            GeodataCommand::Help => {
                println!("Fletch GeoData (.fgd) CLI:");
                println!("  fletch geodata compile [-d <workdir>] [-o <output.fgd>]");
                println!("  fletch geodata build-raw [--dlc-dir <dir>] [--extra-geosite-dir <dir>] [--country-ipv4-csv <csv>] [--country-ipv6-csv <csv>] [--apnic-file <file>] [--geoip-dir <dir>] [--asn-ipv4-csv <csv>] [--asn-ipv6-csv <csv>] [-o <output.fgd>]");
                println!("  fletch geodata inspect <path.fgd>");
                println!("  fletch geodata unpack <path.fgd.zst> [-o <output.fgd>]");
                println!("  fletch geodata verify-asn <fletch.fgd | ASN.mmdb>");
            }
            GeodataCommand::BuildRaw {
                dlc_dir,
                extra_geosite_dir,
                country_ipv4_csv,
                country_ipv6_csv,
                apnic_file,
                geoip_dir,
                asn_ipv4_csv,
                asn_ipv6_csv,
                output,
            } => {
                let opts = RawBuildOptions {
                    dlc_dir,
                    extra_geosite_dir,
                    country_ipv4_csv,
                    country_ipv6_csv,
                    apnic_file,
                    geoip_dir,
                    asn_ipv4_csv,
                    asn_ipv6_csv,
                    output_path: output,
                };
                match compile_fgd_from_raw(&opts) {
                    Ok(stats) => {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&stats).unwrap_or_default()
                        );
                    }
                    Err(err) => {
                        eprintln!("geodata build-raw failed: {err:#}");
                        std::process::exit(1);
                    }
                }
            }
            GeodataCommand::VerifyAsn { path } => match verify_asn_mmdb(&path) {
                Ok(report) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_default()
                    );
                }
                Err(err) => {
                    eprintln!("geodata verify-asn failed: {err:#}");
                    std::process::exit(1);
                }
            },
            GeodataCommand::Compile { workdir, output } => {
                let geoip = workdir.join("geoip.dat");
                let geosite = workdir.join("geosite.dat");
                let out = output.unwrap_or_else(|| workdir.join("fletch.fgd"));
                match compile_fgd_from_dat(&geoip, &geosite, &out) {
                    Ok(stats) => {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&stats).unwrap_or_default()
                        );
                    }
                    Err(err) => {
                        eprintln!("geodata compile failed: {err:#}");
                        std::process::exit(1);
                    }
                }
            }
            GeodataCommand::Inspect { path } => match FgdFile::open_mmap(&path) {
                Ok(fgd) => {
                    let report = fgd.inspect();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_default()
                    );
                    if !report.crc32_ok {
                        std::process::exit(1);
                    }
                }
                Err(err) => {
                    eprintln!("geodata inspect failed: {err:#}");
                    std::process::exit(1);
                }
            },
            GeodataCommand::Unpack { input, output } => {
                let out = output.unwrap_or_else(|| {
                    let s = input.to_string_lossy();
                    if s.len() > 4 && s[s.len() - 4..].eq_ignore_ascii_case(".zst") {
                        PathBuf::from(&s[..s.len() - 4])
                    } else {
                        let candidate = input.with_extension("fgd");
                        if absolutize_path(&candidate) == absolutize_path(&input) {
                            let mut os = input.as_os_str().to_os_string();
                            os.push(".unpacked.fgd");
                            PathBuf::from(os)
                        } else {
                            candidate
                        }
                    }
                });
                if absolutize_path(&out) == absolutize_path(&input) {
                    eprintln!(
                        "geodata unpack failed: output path must differ from input path ({})",
                        out.display()
                    );
                    std::process::exit(1);
                }
                match unpack_fgd_zst(&input, &out) {
                    Ok(report) => {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report).unwrap_or_default()
                        );
                    }
                    Err(err) => {
                        eprintln!("geodata unpack failed: {err:#}");
                        std::process::exit(1);
                    }
                }
            }
        }
        return;
    }

    let resolved_config_arg = args.config_file.as_ref().map(|p| absolutize_path(p));
    let workdir = args
        .home_dir
        .as_ref()
        .map(|p| absolutize_path(p))
        .or_else(|| {
            resolved_config_arg
                .as_ref()
                .and_then(|p| p.parent().filter(|parent| !parent.as_os_str().is_empty()))
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| absolutize_path(Path::new(".")));

    let config_path = resolved_config_arg.unwrap_or_else(|| workdir.join("config.yaml"));

    let mut cfg = match load_config_from_file(&config_path) {
        Ok(c) => c,
        Err(err) => {
            fletch::flog_event!(
                LogLevel::Error,
                "config",
                "fatal",
                "Config validation failed ({}): {err:#}",
                config_path.display()
            );
            std::process::exit(1);
        }
    };

    if let Some(ctl) = args.external_controller {
        cfg.external_controller = ctl;
    }
    if let Some(ui) = args.external_ui {
        cfg.external_ui = ui;
    }
    if let Some(sec) = args.secret {
        cfg.secret = sec;
    }

    LogHub::global().set_level(LogLevel::parse(&cfg.log_level));

    if args.test_config {
        fletch::flog_event!(
            LogLevel::Info,
            "config",
            "check_ok",
            "Config validation succeeded: {}",
            config_path.display()
        );
        return;
    }

    let tunnel = match Tunnel::from_config(cfg, &workdir) {
        Ok(t) => t,
        Err(err) => {
            fletch::flog_event!(
                LogLevel::Error,
                "core",
                "fatal",
                "Failed to initialize tunnel: {err:#}"
            );
            std::process::exit(1);
        }
    };
    tunnel.set_config_path(config_path.clone());

    let shutdown = CancellationToken::new();
    let inbound_cancel = shutdown.child_token();
    tunnel.set_inbound_rebinder(Arc::new(LiveInboundRebinder {
        tunnel: Arc::downgrade(&tunnel),
        root_shutdown: shutdown.clone(),
        active_cancel: Mutex::new(inbound_cancel.clone()),
    }));

    let (
        provider_mgr,
        allow_lan,
        bind_address,
        mixed_port,
        port,
        socks_port,
        dns_enable,
        dns_listen,
        tun_cfg,
        ipv6,
        external_controller,
        external_ui,
        secret,
    ) = {
        let cfg = tunnel.config.read();
        let pm = ProviderManager::new(&cfg, &workdir, tunnel.clone());
        (
            pm,
            cfg.allow_lan,
            cfg.bind_address.clone(),
            cfg.mixed_port,
            cfg.port,
            cfg.socks_port,
            cfg.dns.enable,
            cfg.dns.listen.clone(),
            cfg.tun.clone(),
            cfg.ipv6,
            cfg.external_controller.clone(),
            cfg.external_ui.clone(),
            cfg.secret.clone(),
        )
    };
    provider_mgr.start(shutdown.clone()).await;

    let bind_ips = resolve_inbound_bind_ips(allow_lan, &bind_address, ipv6);
    let mut listen_ports = Vec::new();
    if mixed_port > 0 {
        listen_ports.push(mixed_port);
    }
    if port > 0 && !listen_ports.contains(&port) {
        listen_ports.push(port);
    }
    if socks_port > 0 && !listen_ports.contains(&socks_port) {
        listen_ports.push(socks_port);
    }
    for listen_port in listen_ports {
        for &(bind_ip, required) in &bind_ips {
            if let Err(err) = start_mixed_listener(
                SocketAddr::new(bind_ip, listen_port),
                tunnel.clone(),
                inbound_cancel.clone(),
            )
            .await
            {
                if required {
                    fletch::flog_event!(LogLevel::Error, "inbound", "fatal", "{err:#}");
                    std::process::exit(1);
                } else {
                    fletch::flog_event!(
                        LogLevel::Warning,
                        "inbound",
                        "ipv6_bind_skipped",
                        "Optional dual-stack listener bind failed ({bind_ip}:{listen_port}): {err:#}"
                    );
                }
            }
        }
    }

    if dns_enable && !dns_listen.trim().is_empty() {
        if let Err(err) =
            start_dns_listener(dns_listen.trim(), tunnel.dns.clone(), shutdown.clone()).await
        {
            fletch::flog_event!(LogLevel::Error, "dns", "fatal", "{err:#}");
            std::process::exit(1);
        }
    }

    let tun_handle = if tun_cfg.enable {
        match start_tun(
            tun_cfg,
            ipv6,
            &workdir,
            tunnel.clone(),
            shutdown.clone(),
        )
        .await
        {
            Ok(h) => Some(h),
            Err(err) => {
                fletch::flog_event!(LogLevel::Error, "tun", "fatal", "{err:#}");
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    if !external_controller.trim().is_empty() {
        let ui_dir = if external_ui.trim().is_empty() {
            None
        } else {
            let raw_ui = PathBuf::from(external_ui.trim());
            let resolved = if raw_ui.is_absolute() {
                raw_ui
            } else {
                workdir.join(raw_ui)
            };
            if !resolved.exists() {
                fletch::flog_event!(
                    LogLevel::Warning,
                    "api",
                    "ui_missing",
                    "external-ui directory does not exist: {}",
                    resolved.display()
                );
            }
            Some(resolved)
        };
        if let Err(err) = start_controller(
            external_controller.trim(),
            secret,
            ui_dir,
            tunnel.clone(),
            Some(provider_mgr.clone()),
            shutdown.clone(),
        )
        .await
        {
            fletch::flog_event!(LogLevel::Error, "api", "fatal", "{err:#}");
            if let Some(h) = tun_handle {
                shutdown.cancel();
                h.close().await;
            }
            std::process::exit(1);
        }
    }

    fletch::flog_event!(
        LogLevel::Info,
        "core",
        "started",
        "Fletch {FLETCH_VERSION} started"
    );

    if args.graceful_stdin {
        let (stdin_tx, mut stdin_rx) = tokio::sync::oneshot::channel::<()>();
        std::thread::Builder::new()
            .name("fletch-stdin-ctl".to_string())
            .spawn(move || {
                use std::io::BufRead;
                let stdin = std::io::stdin();
                let mut reader = stdin.lock();
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            let cmd = line.trim();
                            if cmd.eq_ignore_ascii_case("QUIT")
                                || cmd.eq_ignore_ascii_case("STOP")
                                || cmd.eq_ignore_ascii_case("EXIT")
                            {
                                break;
                            }
                        }
                    }
                }
                let _ = stdin_tx.send(());
            })
            .ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = &mut stdin_rx => {}
        }
    } else {
        let _ = tokio::signal::ctrl_c().await;
    }

    fletch::flog_event!(LogLevel::Info, "core", "stopping", "Shutting down Fletch...");
    shutdown.cancel();
    if let Some(h) = tun_handle {
        h.close().await;
    }
    tunnel.dns.fakeip.persist();
    fletch::flog_event!(LogLevel::Info, "core", "stopped", "Fletch stopped cleanly");
}
