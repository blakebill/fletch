use fletch::cli::{default_unpack_output_path, CliArgs, GeodataCommand, FLETCH_VERSION};
use fletch::common::absolutize_path;
use fletch::config::load_config_from_file;
use fletch::geodata::fgd::{unpack_fgd_zst, FgdFile};
use fletch::geodata::{compile_fgd_from_dat, compile_fgd_from_raw, verify_asn_mmdb, RawBuildOptions};
use fletch::hub::start_controller;
use fletch::inbound::LiveInboundRebinder;
use fletch::init_crypto_provider;
use fletch::log_store::{LogHub, LogLevel};
use fletch::provider::ProviderManager;
use fletch::tunnel::Tunnel;
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;

fn print_json_or_exit<T: serde::Serialize>(label: &str, res: anyhow::Result<T>) -> T {
    match res {
        Ok(val) => {
            println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
            val
        }
        Err(err) => {
            eprintln!("geodata {label} failed: {err:#}");
            std::process::exit(1);
        }
    }
}

fn run_geodata_cmd(cmd: GeodataCommand) {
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
            dlc_dir, extra_geosite_dir, country_ipv4_csv, country_ipv6_csv,
            apnic_file, geoip_dir, asn_ipv4_csv, asn_ipv6_csv, output,
        } => {
            let opts = RawBuildOptions {
                dlc_dir, extra_geosite_dir, country_ipv4_csv, country_ipv6_csv,
                apnic_file, geoip_dir, asn_ipv4_csv, asn_ipv6_csv, output_path: output,
            };
            print_json_or_exit("build-raw", compile_fgd_from_raw(&opts));
        }
        GeodataCommand::VerifyAsn { path } => { print_json_or_exit("verify-asn", verify_asn_mmdb(&path)); }
        GeodataCommand::Compile { workdir, output } => {
            let out = output.unwrap_or_else(|| workdir.join("fletch.fgd"));
            print_json_or_exit("compile", compile_fgd_from_dat(&workdir.join("geoip.dat"), &workdir.join("geosite.dat"), &out));
        }
        GeodataCommand::Inspect { path } => {
            let report = print_json_or_exit("inspect", FgdFile::open_mmap(&path).map(|f| f.inspect()));
            if !report.crc32_ok { std::process::exit(1); }
        }
        GeodataCommand::Unpack { input, output } => {
            let out = output.unwrap_or_else(|| default_unpack_output_path(&input));
            if absolutize_path(&out) == absolutize_path(&input) {
                eprintln!("geodata unpack failed: output path must differ from input path ({})", out.display());
                std::process::exit(1);
            }
            print_json_or_exit("unpack", unpack_fgd_zst(&input, &out));
        }
    }
}

#[tokio::main]
async fn main() {
    init_crypto_provider();
    let args = match CliArgs::parse_from_iter(std::env::args()) {
        Ok(a) => a,
        Err(e) => { eprintln!("error: {e}"); std::process::exit(2); }
    };
    LogHub::global().set_format(args.log_format);
    if args.show_help { print!("{}", CliArgs::help_text()); return; }
    if args.show_version { println!("{}", CliArgs::version_banner()); return; }
    if let Some(cmd) = args.geodata_cmd { run_geodata_cmd(cmd); return; }

    let resolved_cfg = args.config_file.as_ref().map(|p| absolutize_path(p));
    let workdir = args.home_dir.as_ref().map(|p| absolutize_path(p))
        .or_else(|| resolved_cfg.as_ref().and_then(|p| p.parent().filter(|d| !d.as_os_str().is_empty())).map(PathBuf::from))
        .unwrap_or_else(|| absolutize_path(Path::new(".")));
    let config_path = resolved_cfg.unwrap_or_else(|| workdir.join("config.yaml"));

    let mut cfg = match load_config_from_file(&config_path) {
        Ok(c) => c,
        Err(err) => {
            fletch::flog_event!(LogLevel::Error, "config", "fatal", "Config validation failed ({}): {err:#}", config_path.display());
            std::process::exit(1);
        }
    };
    if let Some(ctl) = args.external_controller { cfg.external_controller = ctl; }
    if let Some(ui) = args.external_ui { cfg.external_ui = ui; }
    if let Some(sec) = args.secret { cfg.secret = sec; }
    LogHub::global().set_level(LogLevel::parse(&cfg.log_level));

    if args.test_config {
        fletch::flog_event!(LogLevel::Info, "config", "check_ok", "Config validation succeeded: {}", config_path.display());
        return;
    }

    let tunnel = match Tunnel::from_config(cfg, &workdir) {
        Ok(t) => t,
        Err(err) => {
            fletch::flog_event!(LogLevel::Error, "core", "fatal", "Failed to initialize tunnel: {err:#}");
            std::process::exit(1);
        }
    };
    tunnel.set_config_path(config_path);

    let shutdown = CancellationToken::new();
    let rebinder = LiveInboundRebinder::new(&tunnel, workdir.clone(), shutdown.clone(), true);
    tunnel.set_inbound_rebinder(rebinder.clone());

    let (provider_mgr, init_cfg, ext_ctl, ext_ui, secret) = {
        let cfg = tunnel.config.read().clone();
        let pm = ProviderManager::new(&cfg, &workdir, tunnel.clone());
        let (ctl, ui, sec) = (cfg.external_controller.clone(), cfg.external_ui.clone(), cfg.secret.clone());
        (pm, cfg, ctl, ui, sec)
    };
    provider_mgr.start(shutdown.clone()).await;

    if let Err(err) = rebinder.bind_initial_mixed(&init_cfg).await {
        fletch::flog_event!(LogLevel::Error, "inbound", "fatal", "{err:#}");
        std::process::exit(1);
    }
    if let Err(err) = rebinder.sync_dns(init_cfg.dns.enable, &init_cfg.dns.listen).await {
        fletch::flog_event!(LogLevel::Error, "dns", "fatal", "{err:#}");
        std::process::exit(1);
    }
    if let Err(err) = rebinder.sync_tun(&init_cfg.tun, init_cfg.ipv6).await {
        fletch::flog_event!(LogLevel::Error, "tun", "fatal", "{err:#}");
        std::process::exit(1);
    }

    if !ext_ctl.trim().is_empty() {
        let ui_dir = (!ext_ui.trim().is_empty()).then(|| {
            let raw = PathBuf::from(ext_ui.trim());
            let resolved = if raw.is_absolute() { raw } else { workdir.join(raw) };
            if !resolved.exists() {
                fletch::flog_event!(LogLevel::Warning, "api", "ui_missing", "external-ui directory does not exist: {}", resolved.display());
            }
            resolved
        });
        if let Err(err) = start_controller(ext_ctl.trim(), secret, ui_dir, tunnel.clone(), Some(provider_mgr.clone()), shutdown.clone()).await {
            fletch::flog_event!(LogLevel::Error, "api", "fatal", "{err:#}");
            shutdown.cancel();
            rebinder.shutdown_all().await;
            std::process::exit(1);
        }
    }

    fletch::flog_event!(LogLevel::Info, "core", "started", "Fletch {FLETCH_VERSION} started");

    if args.graceful_stdin {
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
        let _ = std::thread::Builder::new().name("fletch-stdin-ctl".into()).spawn(move || {
            use std::io::BufRead;
            let (stdin, mut line) = (std::io::stdin(), String::new());
            let mut reader = stdin.lock();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let cmd = line.trim();
                        if cmd.eq_ignore_ascii_case("QUIT") || cmd.eq_ignore_ascii_case("STOP") || cmd.eq_ignore_ascii_case("EXIT") {
                            break;
                        }
                    }
                }
            }
            let _ = tx.send(());
        });
        tokio::select! { _ = tokio::signal::ctrl_c() => {} _ = &mut rx => {} }
    } else {
        let _ = tokio::signal::ctrl_c().await;
    }

    fletch::flog_event!(LogLevel::Info, "core", "stopping", "Shutting down Fletch...");
    shutdown.cancel();
    rebinder.shutdown_all().await;
    tunnel.dns.fakeip.persist();
    fletch::flog_event!(LogLevel::Info, "core", "stopped", "Fletch stopped cleanly");
}
