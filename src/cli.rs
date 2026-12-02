use crate::log_store::LogFormat;
use std::path::PathBuf;

pub const FLETCH_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, PartialEq, Eq)]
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
    pub geodata_cmd: Option<GeodataCommand>,
}

impl CliArgs {
    pub fn parse_from_iter<I, S>(iter: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut args = CliArgs::default();
        let mut it = iter.into_iter().skip(1).peekable();
        if let Some(first) = it.peek() {
            if first.as_ref().eq_ignore_ascii_case("geodata") {
                it.next();
                args.geodata_cmd = Some(parse_geodata_subcommand(it)?);
                return Ok(args);
            }
        }
        while let Some(raw) = it.next() {
            let arg = raw.as_ref();
            match arg {
                "-h" | "--help" => {
                    args.show_help = true;
                }
                "-v" | "-V" | "--version" | "-version" => {
                    args.show_version = true;
                }
                "-t" | "--check" | "--test" => {
                    args.test_config = true;
                }
                "-c" | "--config" | "-f" | "--file" => {
                    let val = it
                        .next()
                        .ok_or_else(|| format!("missing value for {arg}"))?;
                    args.config_file = Some(PathBuf::from(val.as_ref()));
                }
                "-d" | "--workdir" | "--dir" => {
                    let val = it
                        .next()
                        .ok_or_else(|| format!("missing value for {arg}"))?;
                    args.home_dir = Some(PathBuf::from(val.as_ref()));
                }
                "--controller" | "-ext-ctl" | "--ext-ctl" => {
                    let val = it
                        .next()
                        .ok_or_else(|| format!("missing value for {arg}"))?;
                    args.external_controller = Some(val.as_ref().to_string());
                }
                "--ui" | "-ext-ui" | "--ext-ui" => {
                    let val = it
                        .next()
                        .ok_or_else(|| format!("missing value for {arg}"))?;
                    args.external_ui = Some(val.as_ref().to_string());
                }
                "--secret" | "-secret" => {
                    let val = it
                        .next()
                        .ok_or_else(|| format!("missing value for {arg}"))?;
                    args.secret = Some(val.as_ref().to_string());
                }
                "--log-format" => {
                    let val = it
                        .next()
                        .ok_or_else(|| format!("missing value for {arg}"))?;
                    args.log_format = LogFormat::parse(val.as_ref())?;
                }
                other if other.starts_with("--log-format=") => {
                    args.log_format = LogFormat::parse(&other["--log-format=".len()..])?;
                }
                "--graceful-stdin" => {
                    args.graceful_stdin = true;
                }
                "-m" => {}
                other if other.starts_with('-') => {
                    return Err(format!("unknown flag: {other}"));
                }
                positional => {
                    if args.config_file.is_none() {
                        args.config_file = Some(PathBuf::from(positional));
                    } else {
                        return Err(format!("unexpected positional argument: {positional}"));
                    }
                }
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
        let os = std::env::consts::OS;
        let arch = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            other => other,
        };
        format!("Fletch {FLETCH_VERSION} ({os}/{arch})")
    }
}

fn parse_geodata_subcommand<I, S>(mut it: I) -> Result<GeodataCommand, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let Some(sub) = it.next() else {
        return Ok(GeodataCommand::Help);
    };
    match sub.as_ref().to_ascii_lowercase().as_str() {
        "-h" | "--help" | "help" => Ok(GeodataCommand::Help),
        "compile" => {
            let mut workdir = PathBuf::from(".");
            let mut output: Option<PathBuf> = None;
            while let Some(raw) = it.next() {
                let arg = raw.as_ref();
                match arg {
                    "-d" | "--workdir" | "--dir" => {
                        let v = it
                            .next()
                            .ok_or_else(|| format!("missing value for {arg}"))?;
                        workdir = PathBuf::from(v.as_ref());
                    }
                    "-o" | "--output" => {
                        let v = it
                            .next()
                            .ok_or_else(|| format!("missing value for {arg}"))?;
                        output = Some(PathBuf::from(v.as_ref()));
                    }
                    "-h" | "--help" => return Ok(GeodataCommand::Help),
                    other => return Err(format!("unknown geodata compile flag: {other}")),
                }
            }
            Ok(GeodataCommand::Compile { workdir, output })
        }
        "build-raw" => {
            let mut dlc_dir: Option<PathBuf> = None;
            let mut extra_geosite_dir: Option<PathBuf> = None;
            let mut country_ipv4_csv: Option<PathBuf> = None;
            let mut country_ipv6_csv: Option<PathBuf> = None;
            let mut apnic_file: Option<PathBuf> = None;
            let mut geoip_dir: Option<PathBuf> = None;
            let mut asn_ipv4_csv: Option<PathBuf> = None;
            let mut asn_ipv6_csv: Option<PathBuf> = None;
            let mut output = PathBuf::from("fletch.fgd");
            while let Some(raw) = it.next() {
                let arg = raw.as_ref();
                match arg {
                    "--dlc-dir" => {
                        let v = it
                            .next()
                            .ok_or_else(|| format!("missing value for {arg}"))?;
                        dlc_dir = Some(PathBuf::from(v.as_ref()));
                    }
                    "--extra-geosite-dir" => {
                        let v = it
                            .next()
                            .ok_or_else(|| format!("missing value for {arg}"))?;
                        extra_geosite_dir = Some(PathBuf::from(v.as_ref()));
                    }
                    "--country-ipv4-csv" => {
                        let v = it
                            .next()
                            .ok_or_else(|| format!("missing value for {arg}"))?;
                        country_ipv4_csv = Some(PathBuf::from(v.as_ref()));
                    }
                    "--country-ipv6-csv" => {
                        let v = it
                            .next()
                            .ok_or_else(|| format!("missing value for {arg}"))?;
                        country_ipv6_csv = Some(PathBuf::from(v.as_ref()));
                    }
                    "--apnic-file" => {
                        let v = it
                            .next()
                            .ok_or_else(|| format!("missing value for {arg}"))?;
                        apnic_file = Some(PathBuf::from(v.as_ref()));
                    }
                    "--geoip-dir" => {
                        let v = it
                            .next()
                            .ok_or_else(|| format!("missing value for {arg}"))?;
                        geoip_dir = Some(PathBuf::from(v.as_ref()));
                    }
                    "--asn-ipv4-csv" => {
                        let v = it
                            .next()
                            .ok_or_else(|| format!("missing value for {arg}"))?;
                        asn_ipv4_csv = Some(PathBuf::from(v.as_ref()));
                    }
                    "--asn-ipv6-csv" => {
                        let v = it
                            .next()
                            .ok_or_else(|| format!("missing value for {arg}"))?;
                        asn_ipv6_csv = Some(PathBuf::from(v.as_ref()));
                    }
                    "-o" | "--output" => {
                        let v = it
                            .next()
                            .ok_or_else(|| format!("missing value for {arg}"))?;
                        output = PathBuf::from(v.as_ref());
                    }
                    "-h" | "--help" => return Ok(GeodataCommand::Help),
                    other => return Err(format!("unknown geodata build-raw flag: {other}")),
                }
            }
            Ok(GeodataCommand::BuildRaw {
                dlc_dir,
                extra_geosite_dir,
                country_ipv4_csv,
                country_ipv6_csv,
                apnic_file,
                geoip_dir,
                asn_ipv4_csv,
                asn_ipv6_csv,
                output,
            })
        }
        "verify-asn" => {
            let mut path: Option<PathBuf> = None;
            while let Some(raw) = it.next() {
                let arg = raw.as_ref();
                match arg {
                    "-h" | "--help" => return Ok(GeodataCommand::Help),
                    "-f" | "--file" => {
                        let v = it
                            .next()
                            .ok_or_else(|| format!("missing value for {arg}"))?;
                        path = Some(PathBuf::from(v.as_ref()));
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unknown geodata verify-asn flag: {other}"));
                    }
                    positional => {
                        if path.is_none() {
                            path = Some(PathBuf::from(positional));
                        } else {
                            return Err(format!(
                                "unexpected positional argument for geodata verify-asn: {positional}"
                            ));
                        }
                    }
                }
            }
            let path = path.unwrap_or_else(|| PathBuf::from("ASN.mmdb"));
            Ok(GeodataCommand::VerifyAsn { path })
        }
        "inspect" => {
            let mut path: Option<PathBuf> = None;
            while let Some(raw) = it.next() {
                let arg = raw.as_ref();
                match arg {
                    "-h" | "--help" => return Ok(GeodataCommand::Help),
                    "-f" | "--file" => {
                        let v = it
                            .next()
                            .ok_or_else(|| format!("missing value for {arg}"))?;
                        path = Some(PathBuf::from(v.as_ref()));
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unknown geodata inspect flag: {other}"));
                    }
                    positional => {
                        if path.is_none() {
                            path = Some(PathBuf::from(positional));
                        } else {
                            return Err(format!(
                                "unexpected positional argument for geodata inspect: {positional}"
                            ));
                        }
                    }
                }
            }
            let path = path.unwrap_or_else(|| PathBuf::from("fletch.fgd"));
            Ok(GeodataCommand::Inspect { path })
        }
        "unpack" => {
            let mut input: Option<PathBuf> = None;
            let mut output: Option<PathBuf> = None;
            while let Some(raw) = it.next() {
                let arg = raw.as_ref();
                match arg {
                    "-h" | "--help" => return Ok(GeodataCommand::Help),
                    "-i" | "--input" | "-f" | "--file" => {
                        let v = it
                            .next()
                            .ok_or_else(|| format!("missing value for {arg}"))?;
                        input = Some(PathBuf::from(v.as_ref()));
                    }
                    "-o" | "--output" => {
                        let v = it
                            .next()
                            .ok_or_else(|| format!("missing value for {arg}"))?;
                        output = Some(PathBuf::from(v.as_ref()));
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unknown geodata unpack flag: {other}"));
                    }
                    positional => {
                        if input.is_none() {
                            input = Some(PathBuf::from(positional));
                        } else if output.is_none() {
                            output = Some(PathBuf::from(positional));
                        } else {
                            return Err(format!(
                                "unexpected positional argument for geodata unpack: {positional}"
                            ));
                        }
                    }
                }
            }
            let input = input.unwrap_or_else(|| PathBuf::from("fletch.fgd.zst"));
            Ok(GeodataCommand::Unpack { input, output })
        }
        other => Err(format!(
            "unknown geodata subcommand '{other}' (expected 'compile', 'build-raw', 'inspect', 'unpack', or 'verify-asn')"
        )),
    }
}
