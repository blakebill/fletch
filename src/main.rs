use fletch::cli::{CliArgs, GeodataCommand, FLETCH_VERSION};
use fletch::config::load_config_from_file;
use fletch::geodata::fgd::{unpack_fgd_zst, FgdFile};
use fletch::geodata::{compile_fgd_from_dat, compile_fgd_from_raw, verify_asn_mmdb, RawBuildOptions};
use fletch::hub::start_controller;
use fletch::inbound::mixed::start_mixed_listener;
use fletch::inbound::tun::start_tun;
use fletch::init_crypto_provider;
use fletch::log_store::{LogHub, LogLevel};
use fletch::provider::ProviderManager;
use fletch::tunnel::Tunnel;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use tokio_util::sync::CancellationToken;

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
                    if let Some(stripped) = s.strip_suffix(".zst") {
                        PathBuf::from(stripped)
                    } else {
                        input.with_extension("fgd")
                    }
                });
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

    let workdir = args
        .home_dir
        .clone()
        .or_else(|| {
            args.config_file
                .as_ref()
                .and_then(|p| p.parent().map(PathBuf::from))
        })
        .unwrap_or_else(|| PathBuf::from("."));

    let config_path = args
        .config_file
        .clone()
        .unwrap_or_else(|| workdir.join("config.yaml"));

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

    let shutdown = CancellationToken::new();

    let (
        provider_mgr,
        allow_lan,
        mixed_port,
        port,
        socks_port,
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
            cfg.mixed_port,
            cfg.port,
            cfg.socks_port,
            cfg.tun.clone(),
            cfg.ipv6,
            cfg.external_controller.clone(),
            cfg.external_ui.clone(),
            cfg.secret.clone(),
        )
    };
    provider_mgr.start(shutdown.clone()).await;

    let bind_ip: IpAddr = if allow_lan {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    };

    if mixed_port > 0 {
        if let Err(err) =
            start_mixed_listener(SocketAddr::new(bind_ip, mixed_port), tunnel.clone(), shutdown.clone())
                .await
        {
            fletch::flog_event!(LogLevel::Error, "inbound", "fatal", "{err:#}");
            std::process::exit(1);
        }
    }
    if port > 0 && port != mixed_port {
        if let Err(err) =
            start_mixed_listener(SocketAddr::new(bind_ip, port), tunnel.clone(), shutdown.clone())
                .await
        {
            fletch::flog_event!(LogLevel::Error, "inbound", "fatal", "{err:#}");
            std::process::exit(1);
        }
    }
    if socks_port > 0 && socks_port != mixed_port && socks_port != port {
        if let Err(err) =
            start_mixed_listener(SocketAddr::new(bind_ip, socks_port), tunnel.clone(), shutdown.clone())
                .await
        {
            fletch::flog_event!(LogLevel::Error, "inbound", "fatal", "{err:#}");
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
            Some(PathBuf::from(external_ui.trim()))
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
