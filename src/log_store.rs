use chrono::Local;
use parking_lot::RwLock;
use serde::Serialize;
use std::io::Write;
use std::sync::{atomic::{AtomicU8, Ordering}, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)] #[repr(u8)]
pub enum LogFormat { #[default] Text = 0, Json = 1 }
impl LogFormat {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "text" | "plain" => Ok(Self::Text), "json" | "ndjson" => Ok(Self::Json),
            other => Err(format!("invalid log format '{other}' (expected 'text' or 'json')")),
        }
    }
    pub fn from_u8(v: u8) -> Self { if v == 1 { Self::Json } else { Self::Text } }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] #[repr(u8)]
pub enum LogLevel { Silent = 0, Error = 1, Warning = 2, Info = 3, Debug = 4, Trace = 5 }
impl LogLevel {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "silent" | "off" => Self::Silent, "error" | "fatal" => Self::Error,
            "warn" | "warning" => Self::Warning, "debug" => Self::Debug,
            "trace" => Self::Trace, _ => Self::Info,
        }
    }
    pub fn as_str(&self) -> &'static str {
        ["silent", "error", "warning", "info", "debug", "trace"][*self as usize]
    }
    pub fn short_tag(&self) -> &'static str {
        ["OFF  ", "ERROR", "WARN ", "INFO ", "DEBUG", "TRACE"][*self as usize]
    }
    pub fn from_u8(v: u8) -> Self {
        [Self::Silent, Self::Error, Self::Warning, Self::Info, Self::Debug, Self::Trace][v.min(5) as usize]
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LogEvent { #[serde(rename = "type")] pub level: String, pub payload: String }

#[derive(Debug, Clone, Serialize)]
pub struct StructuredLogRecord<'a> {
    pub ts: i64, pub level: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")] pub component: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")] pub event: &'a str,
    pub msg: &'a str,
}

fn unix_now() -> Duration { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default() }

fn format_local_ts() -> ([u8; 19], u32) {
    static TS_CACHE: OnceLock<RwLock<(i64, [u8; 19])>> = OnceLock::new();
    let dur = unix_now();
    let secs = dur.as_secs() as i64;
    let cache = TS_CACHE.get_or_init(|| RwLock::new((i64::MIN, [b'0'; 19])));
    if let Some(hit) = { let g = cache.read(); (g.0 == secs).then_some(g.1) } {
        return (hit, dur.subsec_millis());
    }
    let dt = Local::now();
    let mut buf = [b'0'; 19];
    let _ = write!(&mut &mut buf[..], "{}", dt.format("%Y-%m-%d %H:%M:%S"));
    *cache.write() = (dt.timestamp(), buf);
    (buf, dt.timestamp_subsec_millis().min(999))
}

pub struct LogHub { level: AtomicU8, format: AtomicU8, tx: broadcast::Sender<LogEvent> }
impl LogHub {
    pub fn global() -> &'static Self {
        static HUB: OnceLock<LogHub> = OnceLock::new();
        HUB.get_or_init(|| Self {
            level: AtomicU8::new(LogLevel::Info as u8), format: AtomicU8::new(LogFormat::Text as u8),
            tx: broadcast::channel(512).0,
        })
    }
    pub fn set_level(&self, level: LogLevel) { self.level.store(level as u8, Ordering::Relaxed); }
    pub fn level(&self) -> LogLevel { LogLevel::from_u8(self.level.load(Ordering::Relaxed)) }
    pub fn set_format(&self, format: LogFormat) { self.format.store(format as u8, Ordering::Relaxed); }
    pub fn format(&self) -> LogFormat { LogFormat::from_u8(self.format.load(Ordering::Relaxed)) }
    pub fn subscribe(&self) -> broadcast::Receiver<LogEvent> { self.tx.subscribe() }
    pub fn log(&self, level: LogLevel, msg: impl AsRef<str>) { self.emit(level, "", "", msg); }
    #[inline] pub fn enabled(&self, level: LogLevel) -> bool {
        let cur = self.level.load(Ordering::Relaxed);
        cur != LogLevel::Silent as u8 && (level as u8) <= cur
    }
    #[inline] pub fn enabled_event(&self, level: LogLevel, event: &str) -> bool {
        (level == LogLevel::Error && event == "fatal") || self.enabled(level)
    }

    pub fn emit(&self, level: LogLevel, component: &str, event: &str, msg: impl AsRef<str>) {
        if !self.enabled_event(level, event) { return; }
        let raw = msg.as_ref().trim();
        let (comp, clean) = if component.is_empty() { extract_component(raw) } else { (component, raw) };
        let lvl = level.as_str();
        let mut out = std::io::stdout().lock();
        match self.format() {
            LogFormat::Json => {
                let rec = StructuredLogRecord {
                    ts: unix_now().as_millis() as i64, level: lvl, component: comp, event, msg: clean,
                };
                if let Ok(line) = serde_json::to_string(&rec) { let _ = writeln!(out, "{line}"); }
            }
            LogFormat::Text => {
                let (ts_b, ms) = format_local_ts();
                let (ts, tag) = (std::str::from_utf8(&ts_b).unwrap_or(""), level.short_tag());
                let _ = if comp.is_empty() { writeln!(out, "{ts}.{ms:03} {tag} {clean}") }
                    else { writeln!(out, "{ts}.{ms:03} {tag} [{comp}] {clean}") };
            }
        }
        drop(out);
        if self.tx.receiver_count() > 0 {
            let payload = if comp.is_empty() { clean.into() } else { format!("[{comp}] {clean}") };
            let _ = self.tx.send(LogEvent { level: lvl.into(), payload });
        }
    }
}

fn extract_component(raw: &str) -> (&str, &str) {
    if let Some((tag, msg)) = raw.strip_prefix('[').and_then(|r| r.split_once(']')) {
        let tag = tag.trim();
        if !tag.is_empty() && tag.len() <= 24 && !tag.contains(' ') { return (tag, msg.trim_start()); }
    }
    ("", raw)
}

#[macro_export] macro_rules! flog_event {
    ($level:expr, $component:expr, $event:expr, $($arg:tt)*) => {{
        let (__lvl, __ev) = ($level, $event);
        let __hub = $crate::log_store::LogHub::global();
        if __hub.enabled_event(__lvl, __ev) { __hub.emit(__lvl, $component, __ev, format!($($arg)*)); }
    }};
}
#[macro_export] macro_rules! klog_error {
    ($($a:tt)*) => { $crate::flog_event!($crate::log_store::LogLevel::Error, "", "", $($a)*) };
}
#[macro_export] macro_rules! klog_warn {
    ($($a:tt)*) => { $crate::flog_event!($crate::log_store::LogLevel::Warning, "", "", $($a)*) };
}
#[macro_export] macro_rules! klog_info {
    ($($a:tt)*) => { $crate::flog_event!($crate::log_store::LogLevel::Info, "", "", $($a)*) };
}
#[macro_export] macro_rules! klog_debug {
    ($($a:tt)*) => { $crate::flog_event!($crate::log_store::LogLevel::Debug, "", "", $($a)*) };
}
#[macro_export] macro_rules! klog_trace {
    ($($a:tt)*) => { $crate::flog_event!($crate::log_store::LogLevel::Trace, "", "", $($a)*) };
}
