use {
    crate::log_store::LogFormat,
    std::path::{Path, PathBuf},
};
pub const FLETCH_VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn default_unpack_output_path(input: &Path) -> PathBuf {
    let s = input.to_string_lossy();
    if s.len() > 4 && s.as_bytes()[s.len() - 4..].eq_ignore_ascii_case(b".zst") {
        return PathBuf::from(&s[..s.len() - 4]);
    }
    let cand = input.with_extension("fgd");
    if crate::common::absolutize_path(&cand) == crate::common::absolutize_path(input) {
        let mut os = input.as_os_str().to_os_string();
        os.push(".unpacked.fgd");
        PathBuf::from(os)
    } else {
        cand
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum GeodataCommand {
    Compile {
        workdir: PathBuf,
        output: Option<PathBuf>,
    },
    BuildRaw {
        dlc_dir: Option<PathBuf>,
        extra_geosite_dir: Option<PathBuf>,
        country_ipv4_csv: Option<PathBuf>,
        country_ipv6_csv: Option<PathBuf>,
        apnic_file: Option<PathBuf>,
        geoip_dir: Option<PathBuf>,
        asn_ipv4_csv: Option<PathBuf>,
        asn_ipv6_csv: Option<PathBuf>,
        output: PathBuf,
    },
    Inspect {
        path: PathBuf,
    },
    Unpack {
        input: PathBuf,
        output: Option<PathBuf>,
    },
    VerifyAsn {
        path: PathBuf,
    },
    Help,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeygenCommand {
    Halo,
    Reality,
    Uuid,
    Ss2022_128,
    Ss2022_256,
    Help,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BenchLiveOpts {
    pub config: Option<PathBuf>,
    pub url: Option<String>,
    pub node: Option<String>,
    pub all_nodes: bool,
    pub matrix: Option<String>,
    pub quick: bool,
    pub heavy: bool,
    pub verbose: bool,
    pub dl_url: String,
    pub ul_url: String,
    pub ping_url: String,
    pub udp_target: String,
    pub dl_bytes: Option<usize>,
    pub ul_bytes: Option<usize>,
    pub udp_count: Option<usize>,
    pub rounds: Option<usize>,
    pub json_out: Option<PathBuf>,
    pub md_out: Option<PathBuf>,
    pub baseline: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct BenchLocalOpts {
    pub quick: bool,
    pub heavy: bool,
    pub verbose: bool,
    pub scenario: Option<String>,
    pub matrix: Option<String>,
    pub dl_bytes: Option<usize>,
    pub ul_bytes: Option<usize>,
    pub udp_count: Option<usize>,
    pub rounds: Option<usize>,
    pub custom_rtt_ms: Option<u64>,
    pub custom_jitter_ms: Option<u64>,
    pub custom_udp_loss_pct: Option<f64>,
    pub custom_tcp_loss_pct: Option<f64>,
    pub custom_udp_rate_mbps: Option<u64>,
    pub custom_udp_burst: Option<u64>,
    pub json_out: Option<PathBuf>,
    pub md_out: Option<PathBuf>,
    pub baseline: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum BenchCommand {
    Help,
    Live(BenchLiveOpts),
    Local(BenchLocalOpts),
    Diff {
        baseline: PathBuf,
        candidate: PathBuf,
        json_out: Option<PathBuf>,
        md_out: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Default)]
pub struct CliArgs {
    pub show_help: bool,
    pub show_version: bool,
    pub test_config: bool,
    pub config_file: Option<PathBuf>,
    pub home_dir: Option<PathBuf>,
    pub external_controller: Option<String>,
    pub external_ui: Option<String>,
    pub secret: Option<String>,
    pub log_format: LogFormat,
    pub graceful_stdin: bool,
    pub disable_http_reload: bool,
    pub geodata_cmd: Option<GeodataCommand>,
    pub keygen_cmd: Option<KeygenCommand>,
    pub bench_cmd: Option<BenchCommand>,
}

fn next_val<I: Iterator<Item = S>, S: AsRef<str>>(it: &mut I, arg: &str) -> Result<String, String> {
    it.next()
        .map(|v| v.as_ref().to_string())
        .ok_or_else(|| format!("missing value for {arg}"))
}
fn next_path<I: Iterator<Item = S>, S: AsRef<str>>(
    it: &mut I,
    arg: &str,
) -> Result<PathBuf, String> {
    next_val(it, arg).map(PathBuf::from)
}

impl CliArgs {
    pub fn parse_from_iter<I: IntoIterator<Item = S>, S: AsRef<str>>(
        iter: I,
    ) -> Result<Self, String> {
        let (mut args, mut it) = (CliArgs::default(), iter.into_iter().skip(1).peekable());
        if it
            .peek()
            .is_some_and(|f| f.as_ref().eq_ignore_ascii_case("geodata"))
        {
            it.next();
            args.geodata_cmd = Some(parse_geodata(it)?);
            return Ok(args);
        }
        if it
            .peek()
            .is_some_and(|f| f.as_ref().eq_ignore_ascii_case("keygen"))
        {
            it.next();
            args.keygen_cmd = Some(parse_keygen(it)?);
            return Ok(args);
        }
        if it
            .peek()
            .is_some_and(|f| f.as_ref().eq_ignore_ascii_case("bench"))
        {
            it.next();
            args.bench_cmd = Some(parse_bench(it)?);
            return Ok(args);
        }
        while let Some(raw) = it.next() {
            match raw.as_ref() {
                "-h" | "--help" => args.show_help = true,
                "-v" | "-V" | "--version" | "-version" => args.show_version = true,
                "-t" | "--check" | "--test" => args.test_config = true,
                a @ ("-c" | "--config" | "-f" | "--file") => {
                    args.config_file = Some(next_path(&mut it, a)?)
                }
                a @ ("-d" | "--workdir" | "--dir") => args.home_dir = Some(next_path(&mut it, a)?),
                a @ ("--controller" | "-ext-ctl" | "--ext-ctl") => {
                    args.external_controller = Some(next_val(&mut it, a)?)
                }
                a @ ("--ui" | "-ext-ui" | "--ext-ui") => {
                    args.external_ui = Some(next_val(&mut it, a)?)
                }
                a @ ("--secret" | "-secret") => args.secret = Some(next_val(&mut it, a)?),
                a @ "--log-format" => args.log_format = LogFormat::parse(&next_val(&mut it, a)?)?,
                s if s.starts_with("--log-format=") => {
                    args.log_format = LogFormat::parse(&s[13..])?
                }
                "--graceful-stdin" => args.graceful_stdin = true,
                "--disable-http-config-reload" => args.disable_http_reload = true,
                "-m" => {}
                s if s.starts_with('-') => return Err(format!("unknown flag: {s}")),
                pos if args.config_file.is_none() => args.config_file = Some(PathBuf::from(pos)),
                pos => return Err(format!("unexpected positional argument: {pos}")),
            }
        }
        Ok(args)
    }
    pub fn help_text() -> &'static str {
        concat!(
            "Usage: fletch [OPTIONS] [CONFIG_FILE]\n",
            "       fletch geodata <compile|build-raw|inspect|unpack|verify-asn> [OPTIONS]\n",
            "       fletch keygen <halo|reality|uuid|ss2022-128|ss2022-256>\n",
            "       fletch bench <live|local|diff> [OPTIONS]\n\nOptions:\n",
            "  -h, --help                     Show this help message\n",
            "  -v, -V, --version              Show version banner\n",
            "  -t, --test, --check            Validate configuration and exit\n",
            "  -c, -f, --config <FILE>        Path to YAML configuration file\n",
            "  -d, --workdir <DIR>            Working directory (geodata, cache, wintun.dll)\n",
            "  --controller <ADDR>            Override external-controller listen address\n",
            "  --ui <DIR>                     Override external-ui directory\n",
            "  --secret <TOKEN>               Override external-controller secret\n",
            "  --log-format <text|json>       Log output format\n",
            "  --graceful-stdin               Watch stdin for QUIT/STOP/EXIT/RELOAD commands\n",
            "  --disable-http-config-reload   Disable HTTP PUT /configs reload (service mode)\n"
        )
    }
    pub fn version_banner() -> String {
        let arch = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            x => x,
        };
        format!("Fletch {FLETCH_VERSION} ({}/{arch})", std::env::consts::OS)
    }
}

fn parse_sub<I: Iterator<Item = S>, S: AsRef<str>>(
    mut it: I,
    sub: &str,
    def_in: &str,
    mode: u8,
) -> Result<Option<(PathBuf, Option<PathBuf>)>, String> {
    let (mut input, mut output) = (None, None);
    while let Some(raw) = it.next() {
        match raw.as_ref() {
            "-h" | "--help" => return Ok(None),
            a @ ("-d" | "--workdir" | "--dir") if mode == 2 => input = Some(next_path(&mut it, a)?),
            a @ ("-f" | "--file") if mode < 2 => input = Some(next_path(&mut it, a)?),
            a @ ("-i" | "--input") if mode == 1 => input = Some(next_path(&mut it, a)?),
            a @ ("-o" | "--output") if mode > 0 => output = Some(next_path(&mut it, a)?),
            s if mode == 2 || s.starts_with('-') => {
                return Err(format!("unknown geodata {sub} flag: {s}"))
            }
            pos if input.is_none() => input = Some(PathBuf::from(pos)),
            pos if mode == 1 && output.is_none() => output = Some(PathBuf::from(pos)),
            pos => {
                return Err(format!(
                    "unexpected positional argument for geodata {sub}: {pos}"
                ))
            }
        }
    }
    Ok(Some((
        input.unwrap_or_else(|| PathBuf::from(def_in)),
        output,
    )))
}

fn parse_geodata<I: Iterator<Item = S>, S: AsRef<str>>(
    mut it: I,
) -> Result<GeodataCommand, String> {
    let Some(sub) = it.next() else {
        return Ok(GeodataCommand::Help);
    };
    match sub.as_ref().to_ascii_lowercase().as_str() {
        "-h" | "--help" | "help" => Ok(GeodataCommand::Help),
        "compile" => Ok(parse_sub(it, "compile", ".", 2)?
            .map_or(GeodataCommand::Help, |(workdir, output)| GeodataCommand::Compile { workdir, output })),
        "verify-asn" => Ok(parse_sub(it, "verify-asn", "ASN.mmdb", 0)?
            .map_or(GeodataCommand::Help, |(path, _)| GeodataCommand::VerifyAsn { path })),
        "inspect" => Ok(parse_sub(it, "inspect", "fletch.fgd", 0)?
            .map_or(GeodataCommand::Help, |(path, _)| GeodataCommand::Inspect { path })),
        "unpack" => Ok(parse_sub(it, "unpack", "fletch.fgd.zst", 1)?
            .map_or(GeodataCommand::Help, |(input, output)| GeodataCommand::Unpack { input, output })),
        "build-raw" => {
            const FLAGS: [&str; 8] = ["--dlc-dir", "--extra-geosite-dir", "--country-ipv4-csv",
                "--country-ipv6-csv", "--apnic-file", "--geoip-dir", "--asn-ipv4-csv", "--asn-ipv6-csv"];
            let (mut o, mut output) = (<[Option<PathBuf>; 8]>::default(), PathBuf::from("fletch.fgd"));
            while let Some(raw) = it.next() {
                let a = raw.as_ref();
                if let Some(i) = FLAGS.iter().position(|&f| f == a) { o[i] = Some(next_path(&mut it, a)?); }
                else if matches!(a, "-o" | "--output") { output = next_path(&mut it, a)?; }
                else if matches!(a, "-h" | "--help") { return Ok(GeodataCommand::Help); }
                else { return Err(format!("unknown geodata build-raw flag: {a}")); } }
            let [dlc_dir, extra_geosite_dir, country_ipv4_csv, country_ipv6_csv,
                 apnic_file, geoip_dir, asn_ipv4_csv, asn_ipv6_csv] = o;
            Ok(GeodataCommand::BuildRaw { dlc_dir, extra_geosite_dir, country_ipv4_csv, country_ipv6_csv,
                apnic_file, geoip_dir, asn_ipv4_csv, asn_ipv6_csv, output }) }
        o => Err(format!(
            "unknown geodata subcommand '{o}' (expected compile, build-raw, inspect, unpack, or verify-asn)")) }
}

fn parse_keygen<I: Iterator<Item = S>, S: AsRef<str>>(mut it: I) -> Result<KeygenCommand, String> {
    let Some(sub) = it.next() else {
        return Ok(KeygenCommand::Help);
    };
    let cmd = match sub.as_ref().to_ascii_lowercase().as_str() {
        "-h" | "--help" | "help" => KeygenCommand::Help,
        "halo" => KeygenCommand::Halo,
        "reality" | "x25519" => KeygenCommand::Reality,
        "uuid" => KeygenCommand::Uuid,
        "ss2022-128" | "ss2022-16" => KeygenCommand::Ss2022_128,
        "ss2022-256" | "ss2022-32" | "ss2022" => KeygenCommand::Ss2022_256,
        o => {
            return Err(format!(
            "unknown keygen subcommand '{o}' (expected halo, reality, uuid, ss2022-128, or ss2022-256)"
        ))
        }
    };
    if let Some(extra) = it.next() {
        return Err(format!(
            "unexpected argument for keygen: {}",
            extra.as_ref()
        ));
    }
    Ok(cmd)
}

pub fn generate_keygen_output(cmd: KeygenCommand) -> String {
    use base64::{engine::general_purpose as b64, Engine};
    use rand::RngCore;
    let mut rng = rand::thread_rng();
    match cmd {
        KeygenCommand::Help => concat!(
            "Fletch Keygen CLI:\n",
            "  fletch keygen halo         Generate a 32-byte URL-safe Base64 master key for HALO\n",
            "  fletch keygen reality      Generate X25519 PrivateKey, PublicKey, and ShortId\n",
            "  fletch keygen uuid         Generate a random UUID v4\n",
            "  fletch keygen ss2022-128   Generate a 16-byte Base64 PSK for 2022-blake3-aes-128-gcm\n",
            "  fletch keygen ss2022-256   Generate a 32-byte Base64 PSK for 2022-blake3-aes-256-gcm / chacha20\n"
        )
        .into(),
        KeygenCommand::Halo => {
            let mut k = [0u8; 32];
            rng.fill_bytes(&mut k);
            format!("{}\n", b64::URL_SAFE_NO_PAD.encode(k))
        }
        KeygenCommand::Reality => {
            let mut priv_k = [0u8; 32];
            rng.fill_bytes(&mut priv_k);
            priv_k[0] &= 248;
            priv_k[31] = (priv_k[31] & 127) | 64;
            let pub_k = crate::transport::reality::x25519_basepoint(priv_k);
            let mut sid = [0u8; 8];
            rng.fill_bytes(&mut sid);
            format!(
                "PrivateKey: {}\nPublicKey: {}\nShortId: {}\n",
                b64::URL_SAFE_NO_PAD.encode(priv_k),
                b64::URL_SAFE_NO_PAD.encode(pub_k),
                hex::encode(sid)
            )
        }
        KeygenCommand::Uuid => format!("{}\n", uuid::Uuid::new_v4()),
        KeygenCommand::Ss2022_128 => {
            let mut k = [0u8; 16];
            rng.fill_bytes(&mut k);
            format!("{}\n", b64::STANDARD.encode(k))
        }
        KeygenCommand::Ss2022_256 => {
            let mut k = [0u8; 32];
            rng.fill_bytes(&mut k);
            format!("{}\n", b64::STANDARD.encode(k))
        }
    }
}

pub fn bench_help_text() -> &'static str {
    concat!(
        "Fletch Quantitative Benchmark CLI:\n",
        "  fletch bench live <-c config.yaml | -u halo://... | FILE_OR_URI> [OPTIONS]\n",
        "  fletch bench local [OPTIONS]\n",
        "  fletch bench diff <baseline.json> <candidate.json> [-o diff.json] [--md diff.md]\n\n",
        "Live Options:\n",
        "  -c, --config <FILE>        YAML config, proxy list, or single-node snippet\n",
        "  -u, --url <URI>            Share link (halo://, vless://, hy2://, tuic://, ss://, ...)\n",
        "  -n, --node <NAME>          Target node name (default: first non-direct node)\n",
        "  --all-nodes                Benchmark every supported node in config/subscription\n",
        "  --matrix <MODES>           HALO A/B modes (default: auto,hybrid,quic,h2,tcp; 'none' = as-is)\n",
        "  --quick                    Fast sweep (smaller payload & fewer probe rounds)\n",
        "  --heavy                    Heavy sweep (32 MiB DL, 4 MiB UL, 100 UDP probes, 32 rounds)\n",
        "  --dl-url <URL>             Download URL (default: https://speed.cloudflare.com/__down?bytes=...)\n",
        "  --ul-url <URL>             Upload URL   (default: https://speed.cloudflare.com/__up)\n",
        "  --ping-url <URL>           TTFB URL     (default: http://cp.cloudflare.com/generate_204)\n",
        "  --udp-target <HOST:PORT>   UDP DNS probe target (default: 1.1.1.1:53)\n",
        "  --dl-bytes <BYTES>         Per-stream download bytes (default: 8388608; --quick: 2097152; --heavy: 33554432)\n",
        "  --ul-bytes <BYTES>         Upload bytes (default: 2097152; --quick: 524288; --heavy: 4194304)\n",
        "  --udp-count <N>            UDP probe packets (default: 40; --quick: 20; --heavy: 100)\n",
        "  --rounds <N>               Warm TTFB probe rounds (default: 16; --quick: 8; --heavy: 32)\n",
        "  -o, --output <FILE.json>   Write structured JSON report atomically\n",
        "  --md <FILE.md>             Write Markdown summary report atomically\n",
        "  --baseline <FILE.json>     Compare results against a baseline JSON report (Δ%)\n",
        "  -v, --verbose              Show info-level kernel logs during benchmark\n\n",
        "Local Options:\n",
        "  --quick                    Fast loopback & impairment sweep (smaller payloads & probes)\n",
        "  --heavy                    Heavy soak sweep (larger payloads & 500 CrossRegion UDP probes)\n",
        "  -s, --scenario <FILTER>    Comma-separated scenario filter (e.g. crossregion,qos,longhaul,custom,all)\n",
        "  --matrix <MODES>           HALO modes (default: quic,auto,hybrid,h2,tcp for CrossRegion)\n",
        "  --dl-bytes <BYTES>         Override per-stream 1x download payload bytes\n",
        "  --ul-bytes <BYTES>         Override 1x upload payload bytes\n",
        "  --udp-count <N>            Override idle UDP probe packet count\n",
        "  --rounds <N>               Override warm TTFB probe rounds\n",
        "  --rtt <MS>                 Custom CrossRegion round-trip delay in ms (enables CrossRegion-Custom)\n",
        "  --jitter <MS>              Custom CrossRegion one-way jitter in ms\n",
        "  --udp-loss <PCT>           Custom CrossRegion downlink UDP loss percentage (0..=100)\n",
        "  --tcp-loss <PCT>           Custom CrossRegion TCP HOL stall loss percentage (0..=100)\n",
        "  --udp-rate-mbps <MBPS>     Custom CrossRegion UDP token-bucket rate cap in Mbps (0 = uncapped)\n",
        "  --udp-burst <LEN>          Custom CrossRegion UDP burst drop length (>= 1)\n",
        "  -o, --output <FILE.json>   Write structured JSON report atomically\n",
        "  --md <FILE.md>             Write Markdown summary report atomically\n",
        "  --baseline <FILE.json>     Compare results against a baseline JSON report (Δ%)\n",
        "  -v, --verbose              Show info-level kernel logs during benchmark\n"
    )
}

fn next_usize<I: Iterator<Item = S>, S: AsRef<str>>(
    it: &mut I,
    arg: &str,
) -> Result<usize, String> {
    let raw = next_val(it, arg)?;
    raw.trim()
        .parse::<usize>()
        .map_err(|_| format!("invalid integer for {arg}: {raw}"))
}

fn next_u64<I: Iterator<Item = S>, S: AsRef<str>>(it: &mut I, arg: &str) -> Result<u64, String> {
    let raw = next_val(it, arg)?;
    raw.trim()
        .parse::<u64>()
        .map_err(|_| format!("invalid integer for {arg}: {raw}"))
}

fn next_pct<I: Iterator<Item = S>, S: AsRef<str>>(it: &mut I, arg: &str) -> Result<f64, String> {
    let raw = next_val(it, arg)?;
    let val = raw
        .trim()
        .parse::<f64>()
        .map_err(|_| format!("invalid percentage for {arg}: {raw}"))?;
    if !val.is_finite() || !(0.0..=100.0).contains(&val) {
        return Err(format!(
            "percentage for {arg} must be between 0 and 100: {raw}"
        ));
    }
    Ok(val)
}

fn parse_bench<I: Iterator<Item = S>, S: AsRef<str>>(
    mut it: std::iter::Peekable<I>,
) -> Result<BenchCommand, String> {
    let Some(first) = it.peek().map(|s| s.as_ref().to_string()) else {
        return Ok(BenchCommand::Help);
    };
    let lower = first.to_ascii_lowercase();
    if matches!(lower.as_str(), "-h" | "--help" | "help") {
        return Ok(BenchCommand::Help);
    }
    if lower == "local" {
        it.next();
        let mut opts = BenchLocalOpts::default();
        while let Some(raw) = it.next() {
            match raw.as_ref() {
                "-h" | "--help" => return Ok(BenchCommand::Help),
                "--quick" => {
                    opts.quick = true;
                    opts.heavy = false;
                }
                "--heavy" => {
                    opts.heavy = true;
                    opts.quick = false;
                }
                "-v" | "--verbose" => opts.verbose = true,
                a @ ("-s" | "--scenario") => opts.scenario = Some(next_val(&mut it, a)?),
                a @ "--matrix" => opts.matrix = Some(next_val(&mut it, a)?),
                a @ "--dl-bytes" => opts.dl_bytes = Some(next_usize(&mut it, a)?),
                a @ "--ul-bytes" => opts.ul_bytes = Some(next_usize(&mut it, a)?),
                a @ "--udp-count" => opts.udp_count = Some(next_usize(&mut it, a)?),
                a @ "--rounds" => opts.rounds = Some(next_usize(&mut it, a)?),
                a @ "--rtt" => opts.custom_rtt_ms = Some(next_u64(&mut it, a)?),
                a @ "--jitter" => opts.custom_jitter_ms = Some(next_u64(&mut it, a)?),
                a @ "--udp-loss" => opts.custom_udp_loss_pct = Some(next_pct(&mut it, a)?),
                a @ "--tcp-loss" => opts.custom_tcp_loss_pct = Some(next_pct(&mut it, a)?),
                a @ "--udp-rate-mbps" => opts.custom_udp_rate_mbps = Some(next_u64(&mut it, a)?),
                a @ "--udp-burst" => {
                    let n = next_u64(&mut it, a)?;
                    if n == 0 {
                        return Err(format!("{a} must be >= 1: {n}"));
                    }
                    opts.custom_udp_burst = Some(n);
                }
                a @ ("-o" | "--output") => opts.json_out = Some(next_path(&mut it, a)?),
                a @ "--md" => opts.md_out = Some(next_path(&mut it, a)?),
                a @ "--baseline" => opts.baseline = Some(next_path(&mut it, a)?),
                other => return Err(format!("unknown bench local argument: {other}")),
            }
        }
        return Ok(BenchCommand::Local(opts));
    }
    if lower == "diff" {
        it.next();
        let (mut base, mut cand, mut json_out, mut md_out) = (None, None, None, None);
        while let Some(raw) = it.next() {
            match raw.as_ref() {
                "-h" | "--help" => return Ok(BenchCommand::Help),
                a @ ("-o" | "--output") => json_out = Some(next_path(&mut it, a)?),
                a @ "--md" => md_out = Some(next_path(&mut it, a)?),
                s if s.starts_with('-') => return Err(format!("unknown bench diff flag: {s}")),
                pos if base.is_none() => base = Some(PathBuf::from(pos)),
                pos if cand.is_none() => cand = Some(PathBuf::from(pos)),
                pos => return Err(format!("unexpected bench diff argument: {pos}")),
            }
        }
        let baseline =
            base.ok_or_else(|| "bench diff requires <baseline.json> <candidate.json>".to_string())?;
        let candidate =
            cand.ok_or_else(|| "bench diff requires <baseline.json> <candidate.json>".to_string())?;
        return Ok(BenchCommand::Diff {
            baseline,
            candidate,
            json_out,
            md_out,
        });
    }
    if lower == "live" {
        it.next();
    }
    let mut dl_url_override = false;
    let mut opts = BenchLiveOpts {
        config: None,
        url: None,
        node: None,
        all_nodes: false,
        matrix: None,
        quick: false,
        heavy: false,
        verbose: false,
        dl_url: "https://speed.cloudflare.com/__down?bytes=8388608".into(),
        ul_url: "https://speed.cloudflare.com/__up".into(),
        ping_url: "http://cp.cloudflare.com/generate_204".into(),
        udp_target: "1.1.1.1:53".into(),
        dl_bytes: None,
        ul_bytes: None,
        udp_count: None,
        rounds: None,
        json_out: None,
        md_out: None,
        baseline: None,
    };
    while let Some(raw) = it.next() {
        match raw.as_ref() {
            "-h" | "--help" => return Ok(BenchCommand::Help),
            a @ ("-c" | "--config" | "-f" | "--file") => opts.config = Some(next_path(&mut it, a)?),
            a @ ("-u" | "--url" | "--link") => opts.url = Some(next_val(&mut it, a)?),
            a @ ("-n" | "--node") => opts.node = Some(next_val(&mut it, a)?),
            "--all-nodes" => opts.all_nodes = true,
            a @ "--matrix" => opts.matrix = Some(next_val(&mut it, a)?),
            "--quick" => {
                opts.quick = true;
                opts.heavy = false;
            }
            "--heavy" => {
                opts.heavy = true;
                opts.quick = false;
            }
            "-v" | "--verbose" => opts.verbose = true,
            a @ "--dl-url" => {
                opts.dl_url = next_val(&mut it, a)?;
                dl_url_override = true;
            }
            a @ "--ul-url" => opts.ul_url = next_val(&mut it, a)?,
            a @ "--ping-url" => opts.ping_url = next_val(&mut it, a)?,
            a @ "--udp-target" => opts.udp_target = next_val(&mut it, a)?,
            a @ "--dl-bytes" => opts.dl_bytes = Some(next_usize(&mut it, a)?),
            a @ "--ul-bytes" => opts.ul_bytes = Some(next_usize(&mut it, a)?),
            a @ "--udp-count" => opts.udp_count = Some(next_usize(&mut it, a)?),
            a @ "--rounds" => opts.rounds = Some(next_usize(&mut it, a)?),
            a @ ("-o" | "--output") => opts.json_out = Some(next_path(&mut it, a)?),
            a @ "--md" => opts.md_out = Some(next_path(&mut it, a)?),
            a @ "--baseline" => opts.baseline = Some(next_path(&mut it, a)?),
            s if s.starts_with('-') => return Err(format!("unknown bench live flag: {s}")),
            pos if pos.contains("://") && opts.url.is_none() => opts.url = Some(pos.to_string()),
            pos if opts.config.is_none() => opts.config = Some(PathBuf::from(pos)),
            pos => return Err(format!("unexpected bench live argument: {pos}")),
        }
    }
    if opts.config.is_none() && opts.url.is_none() {
        return Err(
            "bench live requires -c <config.yaml>, -u <share-link>, or a file/URI positional argument"
                .to_string(),
        );
    }
    if !dl_url_override {
        let bytes = opts.dl_bytes.unwrap_or(if opts.quick {
            2_097_152
        } else if opts.heavy {
            33_554_432
        } else {
            8_388_608
        });
        opts.dl_url = format!("https://speed.cloudflare.com/__down?bytes={bytes}");
    }
    Ok(BenchCommand::Live(opts))
}
