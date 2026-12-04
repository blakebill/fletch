use crate::log_store::LogFormat;
use std::path::{Path, PathBuf};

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
    } else { cand }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeodataCommand {
    Compile { workdir: PathBuf, output: Option<PathBuf> },
    BuildRaw {
        dlc_dir: Option<PathBuf>, extra_geosite_dir: Option<PathBuf>,
        country_ipv4_csv: Option<PathBuf>, country_ipv6_csv: Option<PathBuf>,
        apnic_file: Option<PathBuf>, geoip_dir: Option<PathBuf>,
        asn_ipv4_csv: Option<PathBuf>, asn_ipv6_csv: Option<PathBuf>, output: PathBuf,
    },
    Inspect { path: PathBuf }, Unpack { input: PathBuf, output: Option<PathBuf> },
    VerifyAsn { path: PathBuf }, Help,
}

#[derive(Debug, Clone, Default)]
pub struct CliArgs {
    pub show_help: bool, pub show_version: bool, pub test_config: bool,
    pub config_file: Option<PathBuf>, pub home_dir: Option<PathBuf>,
    pub external_controller: Option<String>, pub external_ui: Option<String>,
    pub secret: Option<String>, pub log_format: LogFormat,
    pub graceful_stdin: bool, pub geodata_cmd: Option<GeodataCommand>,
}

fn next_val<I: Iterator<Item = S>, S: AsRef<str>>(it: &mut I, arg: &str) -> Result<String, String> {
    it.next().map(|v| v.as_ref().to_string()).ok_or_else(|| format!("missing value for {arg}"))
}
fn next_path<I: Iterator<Item = S>, S: AsRef<str>>(it: &mut I, arg: &str) -> Result<PathBuf, String> {
    next_val(it, arg).map(PathBuf::from)
}

impl CliArgs {
    pub fn parse_from_iter<I: IntoIterator<Item = S>, S: AsRef<str>>(iter: I) -> Result<Self, String> {
        let mut args = CliArgs::default();
        let mut it = iter.into_iter().skip(1).peekable();
        if it.peek().is_some_and(|f| f.as_ref().eq_ignore_ascii_case("geodata")) {
            it.next();
            args.geodata_cmd = Some(parse_geodata(it)?);
            return Ok(args);
        }
        while let Some(raw) = it.next() {
            match raw.as_ref() {
                "-h" | "--help" => args.show_help = true,
                "-v" | "-V" | "--version" | "-version" => args.show_version = true,
                "-t" | "--check" | "--test" => args.test_config = true,
                a @ ("-c" | "--config" | "-f" | "--file") => args.config_file = Some(next_path(&mut it, a)?),
                a @ ("-d" | "--workdir" | "--dir") => args.home_dir = Some(next_path(&mut it, a)?),
                a @ ("--controller" | "-ext-ctl" | "--ext-ctl") => {
                    args.external_controller = Some(next_val(&mut it, a)?);
                }
                a @ ("--ui" | "-ext-ui" | "--ext-ui") => args.external_ui = Some(next_val(&mut it, a)?),
                a @ ("--secret" | "-secret") => args.secret = Some(next_val(&mut it, a)?),
                a @ "--log-format" => args.log_format = LogFormat::parse(&next_val(&mut it, a)?)?,
                s if s.starts_with("--log-format=") => {
                    args.log_format = LogFormat::parse(&s["--log-format=".len()..])?;
                }
                "--graceful-stdin" => args.graceful_stdin = true,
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
            "       fletch geodata <compile|build-raw|inspect|unpack|verify-asn> [OPTIONS]\n\n",
            "Options:\n",
            "  -h, --help                 Show this help message\n",
            "  -v, -V, --version          Show version banner\n",
            "  -t, --test, --check        Validate configuration and exit\n",
            "  -c, -f, --config <FILE>    Path to YAML configuration file\n",
            "  -d, --workdir <DIR>        Working directory (geodata, cache, wintun.dll)\n",
            "  --controller <ADDR>        Override external-controller listen address\n",
            "  --ui <DIR>                 Override external-ui directory\n",
            "  --secret <TOKEN>           Override external-controller secret\n",
            "  --log-format <text|json>   Log output format\n",
            "  --graceful-stdin           Watch stdin for QUIT/STOP/EXIT shutdown commands\n",
        )
    }

    pub fn version_banner() -> String {
        let arch = match std::env::consts::ARCH { "x86_64" => "amd64", "aarch64" => "arm64", x => x };
        format!("Fletch {FLETCH_VERSION} ({}/{arch})", std::env::consts::OS)
    }
}

fn parse_path_sub<I: Iterator<Item = S>, S: AsRef<str>>(
    mut it: I, sub: &str, def_in: &str, allow_out: bool,
) -> Result<Option<(PathBuf, Option<PathBuf>)>, String> {
    let (mut input, mut output) = (None, None);
    while let Some(raw) = it.next() {
        match raw.as_ref() {
            "-h" | "--help" => return Ok(None),
            a @ ("-f" | "--file") => input = Some(next_path(&mut it, a)?),
            a @ ("-i" | "--input") if allow_out => input = Some(next_path(&mut it, a)?),
            a @ ("-o" | "--output") if allow_out => output = Some(next_path(&mut it, a)?),
            s if s.starts_with('-') => return Err(format!("unknown geodata {sub} flag: {s}")),
            pos if input.is_none() => input = Some(PathBuf::from(pos)),
            pos if allow_out && output.is_none() => output = Some(PathBuf::from(pos)),
            pos => return Err(format!("unexpected positional argument for geodata {sub}: {pos}")),
        }
    }
    Ok(Some((input.unwrap_or_else(|| PathBuf::from(def_in)), output)))
}

fn parse_geodata<I: Iterator<Item = S>, S: AsRef<str>>(mut it: I) -> Result<GeodataCommand, String> {
    let Some(sub) = it.next() else { return Ok(GeodataCommand::Help) };
    match sub.as_ref().to_ascii_lowercase().as_str() {
        "-h" | "--help" | "help" => Ok(GeodataCommand::Help),
        "compile" => {
            let (mut workdir, mut output) = (PathBuf::from("."), None);
            while let Some(raw) = it.next() {
                match raw.as_ref() {
                    a @ ("-d" | "--workdir" | "--dir") => workdir = next_path(&mut it, a)?,
                    a @ ("-o" | "--output") => output = Some(next_path(&mut it, a)?),
                    "-h" | "--help" => return Ok(GeodataCommand::Help),
                    other => return Err(format!("unknown geodata compile flag: {other}")),
                }
            }
            Ok(GeodataCommand::Compile { workdir, output })
        }
        "build-raw" => {
            const FLAGS: [&str; 8] = [
                "--dlc-dir", "--extra-geosite-dir", "--country-ipv4-csv", "--country-ipv6-csv",
                "--apnic-file", "--geoip-dir", "--asn-ipv4-csv", "--asn-ipv6-csv",
            ];
            let (mut opts, mut output) = (<[Option<PathBuf>; 8]>::default(), PathBuf::from("fletch.fgd"));
            while let Some(raw) = it.next() {
                match raw.as_ref() {
                    a if FLAGS.contains(&a) => {
                        opts[FLAGS.iter().position(|&f| f == a).unwrap()] = Some(next_path(&mut it, a)?);
                    }
                    a @ ("-o" | "--output") => output = next_path(&mut it, a)?,
                    "-h" | "--help" => return Ok(GeodataCommand::Help),
                    a => return Err(format!("unknown geodata build-raw flag: {a}")),
                }
            }
            let [dlc_dir, extra_geosite_dir, country_ipv4_csv, country_ipv6_csv,
                 apnic_file, geoip_dir, asn_ipv4_csv, asn_ipv6_csv] = opts;
            Ok(GeodataCommand::BuildRaw {
                dlc_dir, extra_geosite_dir, country_ipv4_csv, country_ipv6_csv,
                apnic_file, geoip_dir, asn_ipv4_csv, asn_ipv6_csv, output,
            })
        }
        "verify-asn" => Ok(parse_path_sub(it, "verify-asn", "ASN.mmdb", false)?
            .map_or(GeodataCommand::Help, |(path, _)| GeodataCommand::VerifyAsn { path })),
        "inspect" => Ok(parse_path_sub(it, "inspect", "fletch.fgd", false)?
            .map_or(GeodataCommand::Help, |(path, _)| GeodataCommand::Inspect { path })),
        "unpack" => Ok(parse_path_sub(it, "unpack", "fletch.fgd.zst", true)?
            .map_or(GeodataCommand::Help, |(input, output)| GeodataCommand::Unpack { input, output })),
        other => Err(format!(
            "unknown geodata subcommand '{other}' \
             (expected 'compile', 'build-raw', 'inspect', 'unpack', or 'verify-asn')"
        )),
    }
}
