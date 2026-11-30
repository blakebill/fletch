use crate::log_store::LogFormat;
use std::path::PathBuf;

pub const FLETCH_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeodataCommand {
    Compile {
        workdir: PathBuf,
        output: Option<PathBuf>,
    },
    Inspect {
        path: PathBuf,
    },
    Unpack {
        input: PathBuf,
        output: Option<PathBuf>,
    },
    Help,
}

#[derive(Debug, Clone, Default)]
pub struct CliArgs {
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
                    }
                }
            }
        }
        Ok(args)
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
                        path = Some(PathBuf::from(positional));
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
                        input = Some(PathBuf::from(positional));
                    }
                }
            }
            let input = input.unwrap_or_else(|| PathBuf::from("fletch.fgd.zst"));
            Ok(GeodataCommand::Unpack { input, output })
        }
        other => Err(format!(
            "unknown geodata subcommand '{other}' (expected 'compile', 'inspect', or 'unpack')"
        )),
    }
}
