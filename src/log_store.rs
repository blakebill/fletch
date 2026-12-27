use std::{
    io::Write,
    sync::{
        atomic::{AtomicU8, Ordering::Relaxed},
        OnceLock,
    },
    time::{SystemTime, UNIX_EPOCH},
};
use {chrono::Local, parking_lot::RwLock, serde::Serialize, tokio::sync::broadcast};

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
            o => Err(format!(
                "invalid log format '{o}' (expected 'text' or 'json')"
            )),
        }
    }
    fn from_u8(v: u8) -> Self {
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
    pub fn try_parse(s: &str) -> Result<Self, String> {
        let t = s.trim();
        match t.to_ascii_lowercase().as_str() {
            "silent" | "off" => Ok(Self::Silent),
            "error" | "fatal" => Ok(Self::Error),
            "warn" | "warning" => Ok(Self::Warning),
            "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            "trace" => Ok(Self::Trace),
            _ => Err(format!(
                "invalid log-level '{t}' (expected one of: silent, off, error, fatal, warn, warning, info, debug, trace)"
            )),
        }
    }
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
        ["silent", "error", "warning", "info", "debug", "trace"][*self as usize]
    }
    pub fn short_tag(&self) -> &'static str {
        ["OFF  ", "ERROR", "WARN ", "INFO ", "DEBUG", "TRACE"][*self as usize]
    }
    fn from_u8(v: u8) -> Self {
        [
            Self::Silent,
            Self::Error,
            Self::Warning,
            Self::Info,
            Self::Debug,
            Self::Trace,
        ][v.min(5) as usize]
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LogEvent {
    #[serde(rename = "type")]
    pub level: String,
    pub payload: String,
}
#[derive(Debug, Clone, Serialize)]
pub struct StructuredLogRecord<'a> {
    pub ts: i64,
    pub level: &'a str,
    pub msg: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub component: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub event: &'a str,
}

fn local_ts(secs: i64, ms: u32) -> ([u8; 19], u32) {
    static TS: OnceLock<RwLock<(i64, [u8; 19])>> = OnceLock::new();
    let c = TS.get_or_init(|| RwLock::new((i64::MIN, [b'0'; 19])));
    if let Some(hit) = {
        let g = c.read();
        (g.0 == secs).then_some(g.1)
    } {
        return (hit, ms);
    }
    let (dt, mut buf) = (Local::now(), [b'0'; 19]);
    let _ = write!(&mut &mut buf[..], "{}", dt.format("%Y-%m-%d %H:%M:%S"));
    *c.write() = (dt.timestamp(), buf);
    (buf, dt.timestamp_subsec_millis().min(999))
}

pub struct LogHub {
    level: AtomicU8,
    format: AtomicU8,
    tx: broadcast::Sender<LogEvent>,
}
impl LogHub {
    pub fn global() -> &'static Self {
        static H: OnceLock<LogHub> = OnceLock::new();
        H.get_or_init(|| Self {
            level: AtomicU8::new(3),
            format: AtomicU8::new(0),
            tx: broadcast::channel(512).0,
        })
    }
    pub fn set_level(&self, l: LogLevel) {
        self.level.store(l as u8, Relaxed);
    }
    pub fn level(&self) -> LogLevel {
        LogLevel::from_u8(self.level.load(Relaxed))
    }
    pub fn set_format(&self, f: LogFormat) {
        self.format.store(f as u8, Relaxed);
    }
    pub fn format(&self) -> LogFormat {
        LogFormat::from_u8(self.format.load(Relaxed))
    }
    pub fn subscribe(&self) -> broadcast::Receiver<LogEvent> {
        self.tx.subscribe()
    }
    #[inline]
    pub fn enabled(&self, l: LogLevel) -> bool {
        let c = self.level.load(Relaxed);
        c != 0 && (l as u8) <= c
    }
    #[inline]
    pub fn enabled_event(&self, l: LogLevel, ev: &str) -> bool {
        (l == LogLevel::Error && ev == "fatal") || self.enabled(l)
    }
    pub fn emit(&self, level: LogLevel, component: &str, event: &str, msg: impl AsRef<str>) {
        if !self.enabled_event(level, event) {
            return;
        }
        let raw = msg.as_ref().trim();
        let (comp, clean) = if !component.is_empty() {
            (component, raw)
        } else {
            raw.strip_prefix('[')
                .and_then(|r| r.split_once(']'))
                .map(|(t, m)| (t.trim(), m.trim_start()))
                .filter(|(t, _)| !t.is_empty() && t.len() <= 24 && !t.contains(' '))
                .unwrap_or(("", raw))
        };
        let (lvl, dur) = (
            level.as_str(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default(),
        );
        let line = match self.format() {
            LogFormat::Json => serde_json::to_string(&StructuredLogRecord {
                ts: dur.as_millis() as i64,
                level: lvl,
                component: comp,
                event,
                msg: clean,
            })
            .ok(),
            LogFormat::Text => {
                let (tb, ms) = local_ts(dur.as_secs() as i64, dur.subsec_millis());
                let (ts, tag) = (std::str::from_utf8(&tb).unwrap_or(""), level.short_tag());
                Some(if comp.is_empty() {
                    format!("{ts}.{ms:03} {tag} {clean}")
                } else {
                    format!("{ts}.{ms:03} {tag} [{comp}] {clean}")
                })
            }
        };
        if let Some(l) = line {
            let _ = writeln!(std::io::stdout().lock(), "{l}");
        }
        if self.tx.receiver_count() > 0 {
            let payload = if comp.is_empty() {
                clean.into()
            } else {
                format!("[{comp}] {clean}")
            };
            let _ = self.tx.send(LogEvent {
                level: lvl.into(),
                payload,
            });
        }
    }
}

#[macro_export]
macro_rules! flog_event { ($l:expr, $c:expr, $e:expr, $($a:tt)*) => {{
    let (__l, __e, __h) = ($l, $e, $crate::log_store::LogHub::global());
    if __h.enabled_event(__l, __e) { __h.emit(__l, $c, __e, format!($($a)*)); } }}; }
#[macro_export]
macro_rules! klog_error { ($($a:tt)*) => { $crate::flog_event!($crate::log_store::LogLevel::Error, "", "", $($a)*) }; }
#[macro_export]
macro_rules! klog_warn { ($($a:tt)*) => { $crate::flog_event!($crate::log_store::LogLevel::Warning, "", "", $($a)*) }; }
#[macro_export]
macro_rules! klog_info { ($($a:tt)*) => { $crate::flog_event!($crate::log_store::LogLevel::Info, "", "", $($a)*) }; }
#[macro_export]
macro_rules! klog_debug { ($($a:tt)*) => { $crate::flog_event!($crate::log_store::LogLevel::Debug, "", "", $($a)*) }; }
#[macro_export]
macro_rules! klog_trace { ($($a:tt)*) => { $crate::flog_event!($crate::log_store::LogLevel::Trace, "", "", $($a)*) }; }
