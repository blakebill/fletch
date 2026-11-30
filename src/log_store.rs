use chrono::{Local, Utc};
use parking_lot::RwLock;
use serde::Serialize;
use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::OnceLock;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum LogFormat {
    #[default]
    Text = 0,
    Json = 1,
}

impl LogFormat {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "text" | "plain" => Ok(Self::Text),
            "json" | "ndjson" => Ok(Self::Json),
            other => Err(format!("invalid log format '{other}' (expected 'text' or 'json')")),
        }
    }

    pub fn from_u8(v: u8) -> Self {
        if v == 1 {
            Self::Json
        } else {
            Self::Text
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LogLevel {
    Silent = 0,
    Error = 1,
    Warning = 2,
    Info = 3,
    Debug = 4,
    Trace = 5,
}

impl LogLevel {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "silent" | "off" => Self::Silent,
            "error" | "fatal" => Self::Error,
            "warn" | "warning" => Self::Warning,
            "debug" => Self::Debug,
            "trace" => Self::Trace,
            _ => Self::Info,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Silent => "silent",
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }

    pub fn short_tag(&self) -> &'static str {
        match self {
            Self::Silent => "OFF  ",
            Self::Error => "ERROR",
            Self::Warning => "WARN ",
            Self::Info => "INFO ",
            Self::Debug => "DEBUG",
            Self::Trace => "TRACE",
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Silent,
            1 => Self::Error,
            2 => Self::Warning,
            3 => Self::Info,
            4 => Self::Debug,
            _ => Self::Trace,
        }
    }
}

/// Event streamed over `/logs` WebSocket/HTTP endpoint.
#[derive(Debug, Clone, Serialize)]
pub struct LogEvent {
    #[serde(rename = "type")]
    pub level: String,
    pub payload: String,
}

/// Structured NDJSON envelope written to stdout when `--log-format json` is active.
#[derive(Debug, Clone, Serialize)]
pub struct StructuredLogRecord<'a> {
    pub ts: i64,
    pub level: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub component: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub event: &'a str,
    pub msg: &'a str,
}

pub struct LogHub {
    level: AtomicU8,
    format: AtomicU8,
    tx: broadcast::Sender<LogEvent>,
    recent: RwLock<VecDeque<LogEvent>>,
}

impl LogHub {
    fn new() -> Self {
        let (tx, _) = broadcast::channel(512);
        Self {
            level: AtomicU8::new(LogLevel::Info as u8),
            format: AtomicU8::new(LogFormat::Text as u8),
            tx,
            recent: RwLock::new(VecDeque::with_capacity(256)),
        }
    }

    pub fn global() -> &'static Self {
        static HUB: OnceLock<LogHub> = OnceLock::new();
        HUB.get_or_init(Self::new)
    }

    pub fn set_level(&self, level: LogLevel) {
        self.level.store(level as u8, Ordering::Relaxed);
    }

    pub fn level(&self) -> LogLevel {
        LogLevel::from_u8(self.level.load(Ordering::Relaxed))
    }

    #[inline]
    pub fn enabled(&self, level: LogLevel) -> bool {
        let cur = self.level.load(Ordering::Relaxed);
        cur != LogLevel::Silent as u8 && (level as u8) <= cur
    }

    pub fn set_format(&self, format: LogFormat) {
        self.format.store(format as u8, Ordering::Relaxed);
    }

    pub fn format(&self) -> LogFormat {
        LogFormat::from_u8(self.format.load(Ordering::Relaxed))
    }

    pub fn subscribe(&self) -> broadcast::Receiver<LogEvent> {
        self.tx.subscribe()
    }

    pub fn emit(&self, level: LogLevel, component: &str, event: &str, msg: impl AsRef<str>) {
        let cur = self.level();
        // Always allow critical lifecycle/fatal events through even when log-level is silent
        let is_lifecycle = !event.is_empty();
        if !is_lifecycle && (cur == LogLevel::Silent || level > cur) {
            return;
        }
        let msg_str = msg.as_ref().trim();
        let (comp, clean_msg) = if component.is_empty() {
            extract_bracket_component(msg_str)
        } else {
            (component, msg_str)
        };

        let lvl_str = level.as_str();
        // Write safely ignoring BrokenPipe when GUI parent closes stdout during shutdown
        // (avoids panic=abort before Wintun route teardown and Fake-IP persistence run).
        let mut stdout = std::io::stdout().lock();
        match self.format() {
            LogFormat::Json => {
                let rec = StructuredLogRecord {
                    ts: Utc::now().timestamp_millis(),
                    level: lvl_str,
                    component: comp,
                    event,
                    msg: clean_msg,
                };
                if let Ok(line) = serde_json::to_string(&rec) {
                    let _ = writeln!(stdout, "{line}");
                }
            }
            LogFormat::Text => {
                let now = Local::now().format("%Y-%m-%d %H:%M:%S%.3f");
                if comp.is_empty() {
                    let _ = writeln!(stdout, "{now} {} {clean_msg}", level.short_tag());
                } else {
                    let _ = writeln!(stdout, "{now} {} [{comp}] {clean_msg}", level.short_tag());
                }
            }
        }
        drop(stdout);

        let payload = if comp.is_empty() {
            clean_msg.to_string()
        } else {
            format!("[{comp}] {clean_msg}")
        };
        let ev = LogEvent {
            level: lvl_str.to_string(),
            payload,
        };
        {
            let mut buf = self.recent.write();
            if buf.len() >= 256 {
                buf.pop_front();
            }
            buf.push_back(ev.clone());
        }
        let _ = self.tx.send(ev);
    }

    pub fn log(&self, level: LogLevel, msg: impl AsRef<str>) {
        self.emit(level, "", "", msg);
    }
}

fn extract_bracket_component(raw: &str) -> (&str, &str) {
    if let Some(rest) = raw.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let tag = rest[..end].trim();
            if !tag.is_empty() && tag.len() <= 24 && !tag.contains(' ') {
                let msg = rest[end + 1..].trim_start();
                return (tag, msg);
            }
        }
    }
    ("", raw)
}

#[macro_export]
macro_rules! flog_event {
    ($level:expr, $component:expr, $event:expr, $($arg:tt)*) => {
        $crate::log_store::LogHub::global().emit($level, $component, $event, format!($($arg)*))
    };
}

#[macro_export]
macro_rules! klog_error {
    ($($arg:tt)*) => {
        if $crate::log_store::LogHub::global().enabled($crate::log_store::LogLevel::Error) {
            $crate::log_store::LogHub::global().log($crate::log_store::LogLevel::Error, format!($($arg)*));
        }
    };
}

#[macro_export]
macro_rules! klog_warn {
    ($($arg:tt)*) => {
        if $crate::log_store::LogHub::global().enabled($crate::log_store::LogLevel::Warning) {
            $crate::log_store::LogHub::global().log($crate::log_store::LogLevel::Warning, format!($($arg)*));
        }
    };
}

#[macro_export]
macro_rules! klog_info {
    ($($arg:tt)*) => {
        if $crate::log_store::LogHub::global().enabled($crate::log_store::LogLevel::Info) {
            $crate::log_store::LogHub::global().log($crate::log_store::LogLevel::Info, format!($($arg)*));
        }
    };
}

#[macro_export]
macro_rules! klog_debug {
    ($($arg:tt)*) => {
        if $crate::log_store::LogHub::global().enabled($crate::log_store::LogLevel::Debug) {
            $crate::log_store::LogHub::global().log($crate::log_store::LogLevel::Debug, format!($($arg)*));
        }
    };
}

#[macro_export]
macro_rules! klog_trace {
    ($($arg:tt)*) => {
        if $crate::log_store::LogHub::global().enabled($crate::log_store::LogLevel::Trace) {
            $crate::log_store::LogHub::global().log($crate::log_store::LogLevel::Trace, format!($($arg)*));
        }
    };
}
