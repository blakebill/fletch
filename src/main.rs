use fletch::{
    cli::{
        default_unpack_output_path, generate_keygen_output, CliArgs, GeodataCommand, FLETCH_VERSION,
    },
    common::absolutize_path,
    config::{load_config_from_file_with_report, ValidationOptions},
    geodata::{
        compile_fgd_from_dat, compile_fgd_from_raw,
        fgd::{unpack_fgd_zst, FgdFile},
        verify_asn_mmdb, RawBuildOptions,
    },
    hub::start_controller_with_options,
    inbound::LiveInboundRebinder,
    init_crypto_provider,
    log_store::{LogHub, LogLevel},
    provider::ProviderManager,
    tunnel::Tunnel,
};
use {
    std::path::{Path, PathBuf},
    tokio_util::sync::CancellationToken,
};

const LOG_FLUSH_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(200);

fn fatal(comp: &str, msg: impl std::fmt::Display) -> ! {
    fletch::flog_event!(LogLevel::Error, comp, "fatal", "{msg}");
    LogHub::global().flush(LOG_FLUSH_TIMEOUT);
    std::process::exit(1);
}
fn print_json_or_exit<T: serde::Serialize>(label: &str, res: anyhow::Result<T>) -> T {
    match res {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            v
        }
        Err(e) => {
            eprintln!("geodata {label} failed: {e:#}");
            std::process::exit(1);
        }
    }
}
fn run_geodata_cmd(cmd: GeodataCommand) {
    match cmd {
        GeodataCommand::Help => print!(concat!(
            "Fletch GeoData (.fgd) CLI:\n",
            "  fletch geodata compile [-d <workdir>] [-o <output.fgd>]\n",
            "  fletch geodata build-raw [--dlc-dir <dir>] [--extra-geosite-dir <dir>] ",
            "[--country-ipv4-csv <csv>] [--country-ipv6-csv <csv>] [--apnic-file <file>] ",
            "[--geoip-dir <dir>] [--asn-ipv4-csv <csv>] [--asn-ipv6-csv <csv>] [-o <output.fgd>]\n",
            "  fletch geodata inspect <path.fgd>\n",
            "  fletch geodata unpack <path.fgd.zst> [-o <output.fgd>]\n",
            "  fletch geodata verify-asn <fletch.fgd | ASN.mmdb>\n"
        )),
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
            print_json_or_exit("build-raw", compile_fgd_from_raw(&opts));
        }
        GeodataCommand::VerifyAsn { path } => {
            print_json_or_exit("verify-asn", verify_asn_mmdb(&path));
        }
        GeodataCommand::Compile { workdir, output } => {
            let out = output.unwrap_or_else(|| workdir.join("fletch.fgd"));
            let r = compile_fgd_from_dat(
                &workdir.join("geoip.dat"),
                &workdir.join("geosite.dat"),
                &out,
            );
            print_json_or_exit("compile", r);
        }
        GeodataCommand::Inspect { path } => {
            if !print_json_or_exit("inspect", FgdFile::open_mmap(&path).map(|f| f.inspect()))
                .crc32_ok
            {
                std::process::exit(1);
            }
        }
        GeodataCommand::Unpack { input, output } => {
            let out = output.unwrap_or_else(|| default_unpack_output_path(&input));
            if absolutize_path(&out) == absolutize_path(&input) {
                eprintln!(
                    "geodata unpack failed: output path must differ from input ({})",
                    out.display()
                );
                std::process::exit(1);
            }
            print_json_or_exit("unpack", unpack_fgd_zst(&input, &out));
        }
    }
}

#[tokio::main]
async fn main() {
    init_crypto_provider();
    let args = CliArgs::parse_from_iter(std::env::args()).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });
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
        run_geodata_cmd(cmd);
        return;
    }
    if let Some(cmd) = args.keygen_cmd {
        print!("{}", generate_keygen_output(cmd));
        return;
    }
    let _timer_res = fletch::common::HighResTimerGuard::acquire();
    if let Some(cmd) = args.bench_cmd {
        #[cfg(feature = "bench")]
        {
            if let Err(e) = fletch::bench::run_bench_cmd(cmd).await {
                eprintln!("bench failed: {e:#}");
                LogHub::global().flush(LOG_FLUSH_TIMEOUT);
                std::process::exit(1);
            }
            LogHub::global().flush(LOG_FLUSH_TIMEOUT);
            return;
        }
        #[cfg(not(feature = "bench"))]
        {
            let _ = cmd;
            eprintln!(
                "error: `fletch bench` is disabled in this build (rebuild with `--features bench`)"
            );
            std::process::exit(2);
        }
    }

    let res_cfg = args.config_file.as_deref().map(absolutize_path);
    let workdir = args
        .home_dir
        .as_deref()
        .map(absolutize_path)
        .or_else(|| {
            res_cfg
                .as_deref()
                .and_then(Path::parent)
                .filter(|d| !d.as_os_str().is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| absolutize_path(Path::new(".")));
    let cfg_path = res_cfg.unwrap_or_else(|| workdir.join("config.yaml"));
    let val_opts = ValidationOptions::for_workdir(&workdir)
        .with_controller_override(args.external_controller.as_deref());
    let validated = match load_config_from_file_with_report(&cfg_path, &val_opts) {
        Ok(v) => v,
        Err(report) => {
            if args.test_config {
                eprintln!(
                    "Config validation failed ({}):\n{}",
                    cfg_path.display(),
                    report.format_human()
                );
                std::process::exit(1);
            }
            fatal(
                "config",
                format_args!(
                    "Config validation failed ({}):\n{}",
                    cfg_path.display(),
                    report.format_human()
                ),
            );
        }
    };
    let mut cfg = validated.config;
    if let Some(v) = args.external_controller {
        cfg.external_controller = v;
    }
    if let Some(v) = args.external_ui {
        cfg.external_ui = v;
    }
    if let Some(v) = args.secret {
        cfg.secret = v;
    }
    if args.test_config {
        for w in validated.report.warnings() {
            fletch::flog_event!(LogLevel::Warning, "config", "validation_warning", "{w}");
        }
        let geo = fletch::geodata::GeoDatabase::open(&workdir);
        if let Some(warn) = fletch::geodata::audit_config(&cfg, &geo).format_warning() {
            fletch::flog_event!(LogLevel::Warning, "geodata", "missing_dependency", "{warn}");
        }
        fletch::flog_event!(
            LogLevel::Info,
            "config",
            "check_ok",
            "Config OK: {}",
            cfg_path.display()
        );
        LogHub::global().flush(LOG_FLUSH_TIMEOUT);
        return;
    }
    LogHub::global().set_level(LogLevel::parse(&cfg.log_level));
    for w in validated.report.warnings() {
        fletch::flog_event!(LogLevel::Warning, "config", "validation_warning", "{w}");
    }

    let tunnel = Tunnel::from_config(cfg, &workdir)
        .unwrap_or_else(|e| fatal("core", format_args!("Failed to initialize tunnel: {e:#}")));
    tunnel.set_config_path(cfg_path);
    let shutdown = CancellationToken::new();
    let rebinder = LiveInboundRebinder::new(&tunnel, workdir.clone(), shutdown.clone(), true);
    tunnel.set_inbound_rebinder(rebinder.clone());
    let init_cfg = tunnel.config.read().clone();
    let provider_mgr = ProviderManager::new(&init_cfg, &workdir, tunnel.clone());
    provider_mgr.start(shutdown.clone()).await;

    rebinder
        .bind_initial_mixed(&init_cfg)
        .await
        .unwrap_or_else(|e| fatal("inbound", format_args!("{e:#}")));
    rebinder
        .bind_initial_transparent(&init_cfg)
        .await
        .unwrap_or_else(|e| fatal("inbound", format_args!("{e:#}")));
    rebinder
        .sync_listeners(&init_cfg.listeners, init_cfg.ipv6)
        .await
        .unwrap_or_else(|e| fatal("server", format_args!("{e:#}")));
    rebinder
        .sync_dns(init_cfg.dns.enable, &init_cfg.dns.listen)
        .await
        .unwrap_or_else(|e| fatal("dns", format_args!("{e:#}")));
    rebinder
        .sync_tun(&init_cfg.tun, init_cfg.ipv6)
        .await
        .unwrap_or_else(|e| fatal("tun", format_args!("{e:#}")));

    let ctl = init_cfg.external_controller.trim();
    if !ctl.is_empty() {
        let ui_dir = (!init_cfg.external_ui.trim().is_empty()).then(|| {
            let raw = PathBuf::from(init_cfg.external_ui.trim());
            let dir = if raw.is_absolute() {
                raw
            } else {
                workdir.join(raw)
            };
            if !dir.exists() {
                fletch::flog_event!(
                    LogLevel::Warning,
                    "api",
                    "ui_missing",
                    "UI dir missing: {}",
                    dir.display()
                );
            }
            dir
        });
        let r = start_controller_with_options(
            ctl,
            init_cfg.secret.clone(),
            ui_dir,
            tunnel.clone(),
            Some(provider_mgr.clone()),
            shutdown.clone(),
            args.disable_http_reload,
        )
        .await;
        if let Err(e) = r {
            shutdown.cancel();
            rebinder.shutdown_all().await;
            fatal("api", format_args!("{e:#}"));
        }
    }

    fletch::flog_event!(
        LogLevel::Info,
        "core",
        "started",
        "Fletch {FLETCH_VERSION} started"
    );
    wait_for_shutdown(args.graceful_stdin, &tunnel, &provider_mgr).await;

    fletch::flog_event!(
        LogLevel::Info,
        "core",
        "stopping",
        "Shutting down Fletch..."
    );
    shutdown.cancel();
    rebinder.shutdown_all().await;
    let persist_fakeip = {
        let c = tunnel.config.read();
        c.dns.enable || c.tun.enable
    };
    if persist_fakeip {
        tunnel.dns.fakeip.persist();
    }
    fletch::flog_event!(LogLevel::Info, "core", "stopped", "Fletch stopped cleanly");
    LogHub::global().flush(LOG_FLUSH_TIMEOUT);
}

enum StdinCmd {
    Shutdown,
    Reload,
}

fn spawn_stdin_control(enabled: bool) -> Option<tokio::sync::mpsc::UnboundedReceiver<StdinCmd>> {
    if !enabled {
        return None;
    }
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<StdinCmd>();
    let _ = std::thread::Builder::new()
        .name("fletch-stdin-ctl".into())
        .spawn(move || {
            for l in std::io::BufRead::lines(std::io::stdin().lock()).map_while(Result::ok) {
                let cmd = l.trim();
                if ["QUIT", "STOP", "EXIT"]
                    .iter()
                    .any(|c| cmd.eq_ignore_ascii_case(c))
                {
                    let _ = tx.send(StdinCmd::Shutdown);
                    return;
                }
                if cmd.eq_ignore_ascii_case("RELOAD") {
                    let _ = tx.send(StdinCmd::Reload);
                }
            }
            let _ = tx.send(StdinCmd::Shutdown);
        });
    Some(rx)
}

async fn reload_from_saved_config(
    source: &str,
    tunnel: &std::sync::Arc<Tunnel>,
    provider_mgr: &std::sync::Arc<ProviderManager>,
) {
    use fletch::hub::ProviderControllerHook;

    let Some(path) = tunnel.config_path() else {
        return;
    };
    let _op = tunnel.lock_config_op().await;
    let workdir = tunnel.workdir().to_path_buf();
    let parsed = fletch::provider::run_provider_blocking(move || {
        let opts = ValidationOptions::for_workdir(&workdir);
        load_config_from_file_with_report(&path, &opts)
            .map_err(|r| anyhow::anyhow!("{}", r.format_human()))
    })
    .await
    .and_then(|r| r);
    match parsed {
        Ok(validated) => {
            for w in validated.report.warnings() {
                fletch::flog_event!(LogLevel::Warning, "config", "reload_warning", "{w}");
            }
            let new_cfg = validated.config;
            let (staged_lookups, staged_state) = provider_mgr
                .prepare_reload_providers(&new_cfg)
                .await
                .unzip();
            match tunnel
                .reload_config_with_providers(new_cfg.clone(), staged_lookups)
                .await
            {
                Ok(()) => {
                    if let Some(state) = staged_state {
                        provider_mgr.commit_prepared_reload(state).await;
                    } else {
                        provider_mgr.reload_providers(&new_cfg).await;
                    }
                    fletch::flog_event!(
                        LogLevel::Info,
                        "config",
                        "reload_ok",
                        "Reloaded config via {source} (gen={})",
                        tunnel.config_generation()
                    );
                }
                Err(e) => fletch::flog_event!(
                    LogLevel::Warning,
                    "config",
                    "reload_failed",
                    "{source} config reload failed: {e:#}"
                ),
            }
        }
        Err(e) => fletch::flog_event!(
            LogLevel::Warning,
            "config",
            "reload_parse_failed",
            "{source} config validation failed: {e:#}"
        ),
    }
}

#[cfg(unix)]
async fn wait_for_shutdown(
    graceful_stdin: bool,
    tunnel: &std::sync::Arc<Tunnel>,
    provider_mgr: &std::sync::Arc<ProviderManager>,
) {
    use tokio::signal::unix::{signal, SignalKind};

    let mut stdin_rx = spawn_stdin_control(graceful_stdin);
    let mut sigterm = signal(SignalKind::terminate()).ok();
    let mut sighup = signal(SignalKind::hangup()).ok();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = async {
                match sigterm.as_mut() {
                    Some(s) => { s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => break,
            cmd = async {
                match stdin_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending::<Option<StdinCmd>>().await,
                }
            } => match cmd {
                Some(StdinCmd::Reload) => reload_from_saved_config("stdin", tunnel, provider_mgr).await,
                Some(StdinCmd::Shutdown) | None => break,
            },
            _ = async {
                match sighup.as_mut() {
                    Some(s) => { s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => reload_from_saved_config("SIGHUP", tunnel, provider_mgr).await,
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown(
    graceful_stdin: bool,
    tunnel: &std::sync::Arc<Tunnel>,
    provider_mgr: &std::sync::Arc<ProviderManager>,
) {
    let mut stdin_rx = spawn_stdin_control(graceful_stdin);
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            cmd = async {
                match stdin_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending::<Option<StdinCmd>>().await,
                }
            } => match cmd {
                Some(StdinCmd::Reload) => reload_from_saved_config("stdin", tunnel, provider_mgr).await,
                Some(StdinCmd::Shutdown) | None => break,
            },
        }
    }
}
