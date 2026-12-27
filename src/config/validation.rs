use crate::config::{yaml_bool, yaml_scalar, yaml_u16, ListenerConfig, RawConfig};
use crate::rules::RuleMatcher;
use anyhow::{anyhow, bail, Result};
use serde::de::{
    self, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor,
};
use serde::Serialize;
use serde_yaml::Value;
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    fmt,
    net::{IpAddr, SocketAddr},
    path::{Component, Path},
};

/// Severity of a configuration validation diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DiagnosticSeverity {
    Error,
    Warning,
}

/// A single structured error or warning produced during config parsing or dry-run validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Diagnostic {
    pub severity: DiagnosticSeverity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    pub message: String,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sev = match self.severity {
            DiagnosticSeverity::Error => "error",
            DiagnosticSeverity::Warning => "warning",
        };
        match (&self.path, self.line, self.column) {
            (Some(p), Some(l), Some(c)) => {
                write!(f, "{sev}[{p} at line {l}, col {c}]: {}", self.message)
            }
            (Some(p), Some(l), None) => write!(f, "{sev}[{p} at line {l}]: {}", self.message),
            (Some(p), None, _) => write!(f, "{sev}[{p}]: {}", self.message),
            (None, Some(l), Some(c)) => write!(f, "{sev}[line {l}, col {c}]: {}", self.message),
            (None, Some(l), None) => write!(f, "{sev}[line {l}]: {}", self.message),
            (None, None, _) => write!(f, "{sev}: {}", self.message),
        }
    }
}

/// Aggregated errors and warnings from a single dry-run validation pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ValidationReport {
    pub diagnostics: Vec<Diagnostic>,
}

impl ValidationReport {
    pub fn push_error(&mut self, path: Option<String>, message: impl Into<String>) {
        self.diagnostics.push(Diagnostic {
            severity: DiagnosticSeverity::Error,
            path,
            line: None,
            column: None,
            message: message.into(),
        });
    }

    pub fn push_error_at(
        &mut self,
        path: Option<String>,
        line: Option<usize>,
        column: Option<usize>,
        message: impl Into<String>,
    ) {
        self.diagnostics.push(Diagnostic {
            severity: DiagnosticSeverity::Error,
            path,
            line,
            column,
            message: message.into(),
        });
    }

    pub fn push_warning(&mut self, path: Option<String>, message: impl Into<String>) {
        self.diagnostics.push(Diagnostic {
            severity: DiagnosticSeverity::Warning,
            path,
            line: None,
            column: None,
            message: message.into(),
        });
    }

    pub fn push_warning_at(
        &mut self,
        path: Option<String>,
        line: Option<usize>,
        column: Option<usize>,
        message: impl Into<String>,
    ) {
        self.diagnostics.push(Diagnostic {
            severity: DiagnosticSeverity::Warning,
            path,
            line,
            column,
            message: message.into(),
        });
    }

    pub fn errors(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
    }

    pub fn warnings(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Warning)
    }

    pub fn error_count(&self) -> usize {
        self.errors().count()
    }

    pub fn warning_count(&self) -> usize {
        self.warnings().count()
    }

    pub fn has_errors(&self) -> bool {
        self.errors().next().is_some()
    }

    pub fn is_ok(&self) -> bool {
        !self.has_errors()
    }

    pub fn format_human(&self) -> String {
        let mut lines = Vec::with_capacity(self.diagnostics.len());
        for d in &self.diagnostics {
            lines.push(d.to_string());
        }
        lines.join("\n")
    }

    pub fn format_errors(&self) -> String {
        let mut lines = Vec::new();
        for d in self.errors() {
            lines.push(d.to_string());
        }
        lines.join("\n")
    }
}

impl fmt::Display for ValidationReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_human())
    }
}

/// Options controlling dry-run validation context.
#[derive(Debug, Clone, Default)]
pub struct ValidationOptions<'a> {
    /// Working directory used to resolve relative listener TLS PEM file paths.
    pub workdir: Option<&'a Path>,
    /// Optional CLI `--controller` override applied before address validation.
    pub external_controller_override: Option<&'a str>,
    /// Whether to load and parse listener TLS PEM files on disk during validation.
    pub validate_tls_files: bool,
    /// Whether to require every rule target and `RULE-SET` provider to be declared in the config.
    pub validate_rule_references: bool,
}

impl<'a> ValidationOptions<'a> {
    pub fn strict() -> Self {
        Self {
            workdir: None,
            external_controller_override: None,
            validate_tls_files: false,
            validate_rule_references: true,
        }
    }

    pub fn for_workdir(workdir: &'a Path) -> Self {
        Self {
            workdir: Some(workdir),
            external_controller_override: None,
            validate_tls_files: true,
            validate_rule_references: true,
        }
    }

    pub fn with_controller_override(mut self, controller: Option<&'a str>) -> Self {
        self.external_controller_override = controller;
        self
    }
}

/// Result of a successful parse + dry-run validation pass, including any non-fatal warnings.
#[derive(Debug, Clone)]
pub struct ValidatedConfig {
    pub config: RawConfig,
    pub report: ValidationReport,
}

/// Shared socket address parser for `external-controller` and `dns.listen`.
/// Normalizes Clash-style `:port` shorthand to `0.0.0.0:port` consistently across
/// dry-run validation and runtime binders, and rejects invalid addresses without fallback.
pub fn parse_listen_socket_addr(raw: &str) -> Result<SocketAddr> {
    let t = raw.trim();
    if t.is_empty() {
        bail!("listen address must not be empty");
    }
    let normalized = if t.starts_with(':') {
        format!("0.0.0.0{t}")
    } else {
        t.to_string()
    };
    normalized
        .parse::<SocketAddr>()
        .map_err(|e| anyhow!("invalid listen address '{raw}': {e}"))
}

/// Shared bind IP address parser for `bind-address` and `listeners[].listen`.
/// Returns `Ok(None)` for wildcard (`""` or `"*"`), `Ok(Some(ip))` for a valid IPv4/IPv6
/// literal (with optional `[...]` brackets), and `Err(...)` for invalid values (no `0.0.0.0` fallback).
pub fn parse_bind_ip_address(raw: &str) -> Result<Option<IpAddr>> {
    let t = raw.trim();
    let bare = t
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(t);
    if bare.is_empty() || bare == "*" {
        return Ok(None);
    }
    bare.parse::<IpAddr>()
        .map(Some)
        .map_err(|e| anyhow!("invalid bind IP address '{raw}': {e}"))
}

// ============================================================================
// Thread-local deserialization path & lenient-warning tracker
// ============================================================================

#[derive(Debug, Clone)]
enum PathSeg {
    Key(String),
    Index(usize),
}

struct DeserContext {
    stack: Vec<PathSeg>,
    last_path: Option<String>,
    warnings: Vec<Diagnostic>,
}

impl DeserContext {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            last_path: None,
            warnings: Vec::new(),
        }
    }

    fn current_path(&self) -> Option<String> {
        if self.stack.is_empty() {
            return None;
        }
        let mut out = String::new();
        for seg in &self.stack {
            match seg {
                PathSeg::Key(k) => {
                    if !out.is_empty() {
                        out.push('.');
                    }
                    out.push_str(k);
                }
                PathSeg::Index(i) => {
                    out.push('[');
                    out.push_str(&i.to_string());
                    out.push(']');
                }
            }
        }
        Some(out)
    }

    fn in_proxy_entry(&self) -> bool {
        matches!(self.stack.len(), 2 | 3)
            && matches!(&self.stack[0], PathSeg::Key(k) if k == "proxies")
            && matches!(self.stack[1], PathSeg::Index(_))
    }

    fn push_seg(&mut self, seg: PathSeg) {
        self.stack.push(seg);
        self.last_path = self.current_path();
    }

    fn pop_seg(&mut self) {
        self.stack.pop();
    }
}

thread_local! {
    static DESER_CTX: RefCell<Option<DeserContext>> = const { RefCell::new(None) };
}

pub(crate) fn record_deser_warning(msg: impl Into<String>) {
    DESER_CTX.with(|cell| {
        if let Some(ctx) = cell.borrow_mut().as_mut() {
            if ctx.in_proxy_entry() {
                // ProxyConfig uses #[serde(flatten)] which buffers keys in FlatMapDeserializer;
                // proxy entry lenient warnings are emitted with exact field paths by pre-scan.
                return;
            }
            let path = ctx.current_path();
            ctx.warnings.push(Diagnostic {
                severity: DiagnosticSeverity::Warning,
                path,
                line: None,
                column: None,
                message: msg.into(),
            });
        }
    });
}

struct DeserGuard;
impl Drop for DeserGuard {
    fn drop(&mut self) {
        DESER_CTX.with(|cell| {
            *cell.borrow_mut() = None;
        });
    }
}

fn push_ctx_seg(seg: PathSeg) {
    DESER_CTX.with(|cell| {
        if let Some(ctx) = cell.borrow_mut().as_mut() {
            ctx.push_seg(seg);
        }
    });
}

fn pop_ctx_seg() {
    DESER_CTX.with(|cell| {
        if let Some(ctx) = cell.borrow_mut().as_mut() {
            ctx.pop_seg();
        }
    });
}

fn take_ctx_state() -> (Option<String>, Vec<Diagnostic>) {
    DESER_CTX.with(|cell| {
        if let Some(ctx) = cell.borrow_mut().take() {
            (ctx.last_path, ctx.warnings)
        } else {
            (None, Vec::new())
        }
    })
}

/// Lightweight serde `Deserializer` wrapper that records the active YAML field path
/// into `DESER_CTX` so deserialization errors and lenient-deserializer warnings
/// carry full field path context without requiring external crates.
struct PathTrackingDeserializer<D>(D);

impl<'de, D: Deserializer<'de>> Deserializer<'de> for PathTrackingDeserializer<D> {
    type Error = D::Error;

    fn deserialize_any<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_any(PathVisitor(visitor))
    }
    fn deserialize_bool<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_bool(PathVisitor(visitor))
    }
    fn deserialize_i8<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_i8(PathVisitor(visitor))
    }
    fn deserialize_i16<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_i16(PathVisitor(visitor))
    }
    fn deserialize_i32<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_i32(PathVisitor(visitor))
    }
    fn deserialize_i64<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_i64(PathVisitor(visitor))
    }
    fn deserialize_u8<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_u8(PathVisitor(visitor))
    }
    fn deserialize_u16<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_u16(PathVisitor(visitor))
    }
    fn deserialize_u32<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_u32(PathVisitor(visitor))
    }
    fn deserialize_u64<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_u64(PathVisitor(visitor))
    }
    fn deserialize_f32<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_f32(PathVisitor(visitor))
    }
    fn deserialize_f64<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_f64(PathVisitor(visitor))
    }
    fn deserialize_char<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_char(PathVisitor(visitor))
    }
    fn deserialize_str<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_str(PathVisitor(visitor))
    }
    fn deserialize_string<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_string(PathVisitor(visitor))
    }
    fn deserialize_bytes<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_bytes(PathVisitor(visitor))
    }
    fn deserialize_byte_buf<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_byte_buf(PathVisitor(visitor))
    }
    fn deserialize_option<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_option(PathVisitor(visitor))
    }
    fn deserialize_unit<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_unit(PathVisitor(visitor))
    }
    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_unit_struct(name, PathVisitor(visitor))
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0
            .deserialize_newtype_struct(name, PathVisitor(visitor))
    }
    fn deserialize_seq<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_seq(PathVisitor(visitor))
    }
    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_tuple(len, PathVisitor(visitor))
    }
    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0
            .deserialize_tuple_struct(name, len, PathVisitor(visitor))
    }
    fn deserialize_map<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_map(PathVisitor(visitor))
    }
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0
            .deserialize_struct(name, fields, PathVisitor(visitor))
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0
            .deserialize_enum(name, variants, PathVisitor(visitor))
    }
    fn deserialize_identifier<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_identifier(PathVisitor(visitor))
    }
    fn deserialize_ignored_any<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.deserialize_ignored_any(PathVisitor(visitor))
    }
}

struct PathSeed<T>(T);
impl<'de, T: DeserializeSeed<'de>> DeserializeSeed<'de> for PathSeed<T> {
    type Value = T::Value;
    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        self.0.deserialize(PathTrackingDeserializer(deserializer))
    }
}

struct KeyCaptureDeserializer<'a, D> {
    inner: D,
    captured: &'a mut Option<String>,
}

struct KeyCaptureVisitor<'a, V> {
    inner: V,
    captured: &'a mut Option<String>,
}

impl<'de, V: Visitor<'de>> Visitor<'de> for KeyCaptureVisitor<'_, V> {
    type Value = V::Value;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.expecting(formatter)
    }
    fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
        *self.captured = Some(v.to_string());
        self.inner.visit_str(v)
    }
    fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> std::result::Result<Self::Value, E> {
        *self.captured = Some(v.to_string());
        self.inner.visit_borrowed_str(v)
    }
    fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Self::Value, E> {
        *self.captured = Some(v.clone());
        self.inner.visit_string(v)
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
        *self.captured = Some(v.to_string());
        self.inner.visit_u64(v)
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
        *self.captured = Some(v.to_string());
        self.inner.visit_i64(v)
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
        *self.captured = Some(v.to_string());
        self.inner.visit_bool(v)
    }
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for KeyCaptureDeserializer<'_, D> {
    type Error = D::Error;
    fn deserialize_any<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.inner.deserialize_any(KeyCaptureVisitor {
            inner: visitor,
            captured: self.captured,
        })
    }
    fn deserialize_str<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.inner.deserialize_str(KeyCaptureVisitor {
            inner: visitor,
            captured: self.captured,
        })
    }
    fn deserialize_string<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.inner.deserialize_string(KeyCaptureVisitor {
            inner: visitor,
            captured: self.captured,
        })
    }
    fn deserialize_identifier<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.inner.deserialize_identifier(KeyCaptureVisitor {
            inner: visitor,
            captured: self.captured,
        })
    }
    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char bytes byte_buf option unit
        unit_struct newtype_struct seq tuple tuple_struct map struct enum ignored_any
    }
}

struct KeySeed<'a, T> {
    inner: T,
    captured: &'a mut Option<String>,
}

impl<'de, T: DeserializeSeed<'de>> DeserializeSeed<'de> for KeySeed<'_, T> {
    type Value = T::Value;
    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        self.inner.deserialize(KeyCaptureDeserializer {
            inner: deserializer,
            captured: self.captured,
        })
    }
}

struct PathVisitor<V>(V);

impl<'de, V: Visitor<'de>> Visitor<'de> for PathVisitor<V> {
    type Value = V::Value;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.expecting(formatter)
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
        self.0.visit_bool(v)
    }
    fn visit_i8<E: de::Error>(self, v: i8) -> std::result::Result<Self::Value, E> {
        self.0.visit_i8(v)
    }
    fn visit_i16<E: de::Error>(self, v: i16) -> std::result::Result<Self::Value, E> {
        self.0.visit_i16(v)
    }
    fn visit_i32<E: de::Error>(self, v: i32) -> std::result::Result<Self::Value, E> {
        self.0.visit_i32(v)
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
        self.0.visit_i64(v)
    }
    fn visit_u8<E: de::Error>(self, v: u8) -> std::result::Result<Self::Value, E> {
        self.0.visit_u8(v)
    }
    fn visit_u16<E: de::Error>(self, v: u16) -> std::result::Result<Self::Value, E> {
        self.0.visit_u16(v)
    }
    fn visit_u32<E: de::Error>(self, v: u32) -> std::result::Result<Self::Value, E> {
        self.0.visit_u32(v)
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
        self.0.visit_u64(v)
    }
    fn visit_f32<E: de::Error>(self, v: f32) -> std::result::Result<Self::Value, E> {
        self.0.visit_f32(v)
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
        self.0.visit_f64(v)
    }
    fn visit_char<E: de::Error>(self, v: char) -> std::result::Result<Self::Value, E> {
        self.0.visit_char(v)
    }
    fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
        self.0.visit_str(v)
    }
    fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> std::result::Result<Self::Value, E> {
        self.0.visit_borrowed_str(v)
    }
    fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Self::Value, E> {
        self.0.visit_string(v)
    }
    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> std::result::Result<Self::Value, E> {
        self.0.visit_bytes(v)
    }
    fn visit_borrowed_bytes<E: de::Error>(
        self,
        v: &'de [u8],
    ) -> std::result::Result<Self::Value, E> {
        self.0.visit_borrowed_bytes(v)
    }
    fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> std::result::Result<Self::Value, E> {
        self.0.visit_byte_buf(v)
    }
    fn visit_none<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
        self.0.visit_none()
    }
    fn visit_some<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        self.0.visit_some(PathTrackingDeserializer(deserializer))
    }
    fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
        self.0.visit_unit()
    }
    fn visit_newtype_struct<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        self.0
            .visit_newtype_struct(PathTrackingDeserializer(deserializer))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> std::result::Result<Self::Value, A::Error> {
        self.0.visit_seq(PathSeqAccess {
            inner: seq,
            index: 0,
        })
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> std::result::Result<Self::Value, A::Error> {
        self.0.visit_map(PathMapAccess {
            inner: map,
            pending_key: None,
        })
    }
    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> std::result::Result<Self::Value, A::Error> {
        self.0.visit_enum(PathEnumAccess(data))
    }
}

struct PathSeqAccess<A> {
    inner: A,
    index: usize,
}

impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for PathSeqAccess<A> {
    type Error = A::Error;
    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> std::result::Result<Option<T::Value>, Self::Error> {
        push_ctx_seg(PathSeg::Index(self.index));
        self.index += 1;
        let res = self.inner.next_element_seed(PathSeed(seed));
        pop_ctx_seg();
        res
    }
    fn size_hint(&self) -> Option<usize> {
        self.inner.size_hint()
    }
}

struct PathMapAccess<A> {
    inner: A,
    pending_key: Option<String>,
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for PathMapAccess<A> {
    type Error = A::Error;
    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> std::result::Result<Option<K::Value>, Self::Error> {
        let mut cap = None;
        let res = self.inner.next_key_seed(KeySeed {
            inner: seed,
            captured: &mut cap,
        });
        self.pending_key = cap;
        res
    }
    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        let pushed = if let Some(k) = self.pending_key.take() {
            push_ctx_seg(PathSeg::Key(k));
            true
        } else {
            false
        };
        let res = self.inner.next_value_seed(PathSeed(seed));
        if pushed {
            pop_ctx_seg();
        }
        res
    }
    fn size_hint(&self) -> Option<usize> {
        self.inner.size_hint()
    }
}

struct PathEnumAccess<A>(A);
impl<'de, A: EnumAccess<'de>> EnumAccess<'de> for PathEnumAccess<A> {
    type Error = A::Error;
    type Variant = PathVariantAccess<A::Variant>;
    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> std::result::Result<(V::Value, Self::Variant), Self::Error> {
        let (v, var) = self.0.variant_seed(PathSeed(seed))?;
        Ok((v, PathVariantAccess(var)))
    }
}

struct PathVariantAccess<A>(A);
impl<'de, A: VariantAccess<'de>> VariantAccess<'de> for PathVariantAccess<A> {
    type Error = A::Error;
    fn unit_variant(self) -> std::result::Result<(), Self::Error> {
        self.0.unit_variant()
    }
    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> std::result::Result<T::Value, Self::Error> {
        self.0.newtype_variant_seed(PathSeed(seed))
    }
    fn tuple_variant<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.tuple_variant(len, PathVisitor(visitor))
    }
    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> std::result::Result<V::Value, Self::Error> {
        self.0.struct_variant(fields, PathVisitor(visitor))
    }
}

/// Formats a `serde_yaml::Value` concisely for diagnostic messages.
pub(crate) fn format_yaml_value(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => format!("{s:?}"),
        Value::Sequence(_) => "<sequence>".into(),
        Value::Mapping(_) => "<mapping>".into(),
        Value::Tagged(_) => "<tagged>".into(),
    }
}

/// Pre-scans `proxies` mappings in the YAML `Value` tree to detect lenient optional
/// field drops with exact field paths (since `ProxyConfig` uses `#[serde(flatten)]`).
fn scan_proxy_lenient_fields(val: &Value, report: &mut ValidationReport) {
    let Some(proxies) = val
        .as_mapping()
        .and_then(|m| m.get(Value::String("proxies".into())))
        .and_then(Value::as_sequence)
    else {
        return;
    };
    const OPT_BOOL_KEYS: &[&str] = &["tls", "skip-cert-verify", "udp", "disable-reuse"];
    const OPT_U16_KEYS: &[&str] = &["alterId", "alter-id"];
    const OPT_STR_KEYS: &[&str] = &[
        "password",
        "username",
        "obfs-password",
        "up",
        "down",
        "dialer-proxy",
        "underlying-proxy",
    ];
    for (i, item) in proxies.iter().enumerate() {
        let Some(map) = item.as_mapping() else {
            continue;
        };
        for &k in OPT_BOOL_KEYS {
            if let Some(v) = map.get(Value::String(k.into())) {
                if !v.is_null() && yaml_bool(v.clone()).is_none() {
                    report.push_warning(
                        Some(format!("proxies[{i}].{k}")),
                        format!(
                            "ignoring invalid optional boolean value {}",
                            format_yaml_value(v)
                        ),
                    );
                }
            }
        }
        for &k in OPT_U16_KEYS {
            if let Some(v) = map.get(Value::String(k.into())) {
                if !v.is_null() && yaml_u16(v.clone()).is_none() {
                    report.push_warning(
                        Some(format!("proxies[{i}].{k}")),
                        format!(
                            "ignoring invalid optional u16 value {}",
                            format_yaml_value(v)
                        ),
                    );
                }
            }
        }
        for &k in OPT_STR_KEYS {
            if let Some(v) = map.get(Value::String(k.into())) {
                if !v.is_null() && yaml_scalar(v.clone()).is_none() {
                    report.push_warning(
                        Some(format!("proxies[{i}].{k}")),
                        format!(
                            "ignoring invalid optional string value {}",
                            format_yaml_value(v)
                        ),
                    );
                }
            }
        }
        if let Some(v) = map.get(Value::String("name".into())) {
            if !v.is_null() && yaml_scalar(v.clone()).is_none() {
                report.push_warning(
                    Some(format!("proxies[{i}].name")),
                    format!("ignoring invalid string value {}", format_yaml_value(v)),
                );
            }
        }
        if let Some(v) = map.get(Value::String("alpn".into())) {
            match v {
                Value::Null => {}
                Value::Sequence(vs) => {
                    for (j, elem) in vs.iter().enumerate() {
                        if !elem.is_null() && yaml_scalar(elem.clone()).is_none() {
                            report.push_warning(
                                Some(format!("proxies[{i}].alpn[{j}]")),
                                format!(
                                    "ignoring non-scalar ALPN entry {}",
                                    format_yaml_value(elem)
                                ),
                            );
                        }
                    }
                }
                other if yaml_scalar(other.clone()).is_none() => {
                    report.push_warning(
                        Some(format!("proxies[{i}].alpn")),
                        format!(
                            "ignoring invalid optional ALPN value {}",
                            format_yaml_value(other)
                        ),
                    );
                }
                _ => {}
            }
        }
    }
}

/// Refines a deserialization failure path for flattened `proxies[i]` entries
/// (for example, `proxies[0]` + `"invalid port"` -> `proxies[0].port`).
fn refine_flattened_error_path(val: &Value, path: Option<String>, msg: &str) -> Option<String> {
    let p = path?;
    if let Some(rest) = p.strip_prefix("proxies[") {
        if let Some(idx_str) = rest.strip_suffix(']') {
            if let Ok(idx) = idx_str.parse::<usize>() {
                if let Some(map) = val
                    .as_mapping()
                    .and_then(|m| m.get(Value::String("proxies".into())))
                    .and_then(Value::as_sequence)
                    .and_then(|s| s.get(idx))
                    .and_then(Value::as_mapping)
                {
                    if msg.contains("invalid port")
                        && map.contains_key(Value::String("port".into()))
                    {
                        return Some(format!("proxies[{idx}].port"));
                    }
                }
            }
        }
    }
    Some(p)
}

/// Deserializes `val` into `RawConfig` while preserving exact field paths, YAML line/column
/// locations (when available from `quoted`), and warnings for dropped optional lenient fields.
pub(crate) fn deserialize_raw_config_with_diagnostics(
    quoted: &str,
    val: Value,
    report: &mut ValidationReport,
) -> std::result::Result<RawConfig, ()> {
    scan_proxy_lenient_fields(&val, report);
    DESER_CTX.with(|cell| {
        *cell.borrow_mut() = Some(DeserContext::new());
    });
    let _guard = DeserGuard;
    let val_clone_for_refine = val.clone();
    let res = serde::Deserialize::deserialize(PathTrackingDeserializer(val));
    let (last_path, warnings) = take_ctx_state();
    report.diagnostics.extend(warnings);
    match res {
        Ok(cfg) => Ok(cfg),
        Err(err) => {
            let msg = err.to_string();
            let refined_path = refine_flattened_error_path(&val_clone_for_refine, last_path, &msg);
            // Probe direct YAML deserialization to recover line/column when available.
            let (line, col) = match serde_yaml::from_str::<RawConfig>(quoted) {
                Err(direct_err) => direct_err
                    .location()
                    .map(|loc| (Some(loc.line()), Some(loc.column())))
                    .unwrap_or((None, None)),
                Ok(_) => (None, None),
            };
            report.push_error_at(refined_path, line, col, msg);
            Err(())
        }
    }
}

// ============================================================================
// Full multi-diagnostic validation pipeline
// ============================================================================

fn check_re_diag(
    report: &mut ValidationReport,
    base_path: &str,
    who: &str,
    name: &str,
    f: &Option<String>,
    ef: &Option<String>,
) {
    for (k, pat) in [("filter", f), ("exclude-filter", ef)] {
        if let Some(p) = pat.as_deref().filter(|s| !s.is_empty()) {
            if let Err(e) = regex::Regex::new(p) {
                report.push_error(
                    Some(format!("{base_path}.{k}")),
                    format!("{who} '{name}' invalid {k} regex: {e}"),
                );
            }
        }
    }
}

fn check_prov_diag(
    report: &mut ValidationReport,
    base_path: &str,
    kind: &str,
    name: &str,
    ty: &str,
    url: Option<&str>,
    path: Option<&str>,
) {
    match ty.trim().to_ascii_lowercase().as_str() {
        "http" => {
            let u = url.map(str::trim).unwrap_or("");
            let ok = u
                .get(..7)
                .is_some_and(|s| s.eq_ignore_ascii_case("http://") && !u[7..].trim().is_empty())
                || u.get(..8).is_some_and(|s| {
                    s.eq_ignore_ascii_case("https://") && !u[8..].trim().is_empty()
                });
            if !ok {
                report.push_error(
                    Some(format!("{base_path}.url")),
                    format!("{kind}-provider '{name}' requires http:// or https:// url"),
                );
            }
        }
        "file" => {}
        o => report.push_error(
            Some(format!("{base_path}.type")),
            format!("{kind}-provider '{name}' unsupported type '{o}'"),
        ),
    }
    if let Some(p) = path.map(str::trim).filter(|s| !s.is_empty()) {
        let pb = Path::new(p);
        if matches!(p, "." | "./" | ".\\")
            || pb.components().all(|c| matches!(c, Component::CurDir))
            || pb.components().any(|c| matches!(c, Component::ParentDir))
        {
            report.push_error(
                Some(format!("{base_path}.path")),
                format!("{kind}-provider '{name}' unsafe path '{p}'"),
            );
        }
    }
}

fn collect_rule_set_names<'a>(m: &'a RuleMatcher, out: &mut Vec<&'a str>) {
    match m {
        RuleMatcher::RuleSet(name) => out.push(name.as_str()),
        RuleMatcher::And(xs) | RuleMatcher::Or(xs) => {
            for x in xs {
                collect_rule_set_names(x, out);
            }
        }
        RuleMatcher::Not(x) | RuleMatcher::NoResolve(x) => collect_rule_set_names(x, out),
        _ => {}
    }
}

fn is_known_target(target: &str, known: &HashSet<&str>) -> bool {
    known.contains(target) || crate::routing::canonical_builtin_proxy(target).is_some()
}

/// Runs all semantic, protocol, address, TLS PEM, and reference checks, collecting
/// every error and warning into `report` without stopping at the first failure.
pub fn validate_config_with_options(
    cfg: &RawConfig,
    opts: &ValidationOptions<'_>,
    report: &mut ValidationReport,
) {
    // 1. Mode
    if !matches!(
        cfg.mode.trim().to_ascii_lowercase().as_str(),
        "rule" | "global" | "direct" | ""
    ) {
        report.push_error(Some("mode".into()), format!("invalid mode: {}", cfg.mode));
    }

    // 2. Top-level addresses: bind-address, external-controller (including CLI override), dns.listen
    if let Err(e) = parse_bind_ip_address(&cfg.bind_address) {
        report.push_error(Some("bind-address".into()), format!("bind-address: {e}"));
    }

    let effective_ctl = opts
        .external_controller_override
        .unwrap_or(&cfg.external_controller);
    if !effective_ctl.trim().is_empty() {
        if let Err(e) = parse_listen_socket_addr(effective_ctl) {
            report.push_error(
                Some("external-controller".into()),
                format!("external-controller: {e}"),
            );
        }
    }

    if !cfg.dns.listen.trim().is_empty() {
        if let Err(e) = parse_listen_socket_addr(&cfg.dns.listen) {
            report.push_error(Some("dns.listen".into()), format!("dns.listen: {e}"));
        }
    }

    // 3. Proxies: names, uniqueness, and shared dry-run outbound protocol builder
    let mut known: HashSet<&str> = [
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "PASS",
        "COMPATIBLE",
        "GLOBAL",
    ]
    .into();
    let mut seen: HashSet<&str> = HashSet::new();
    for (i, p) in cfg.proxies.iter().enumerate() {
        let base = format!("proxies[{i}]");
        if p.name.trim().is_empty() {
            report.push_error(Some(format!("{base}.name")), "proxy entry missing name");
        } else if !seen.insert(&p.name) {
            report.push_error(
                Some(format!("{base}.name")),
                format!("duplicate proxy name '{}'", p.name),
            );
        } else {
            known.insert(&p.name);
        }
        if let Err(e) = crate::proxy::outbound::validate_outbound_dry_run(p, cfg.tcp_concurrent) {
            report.push_error(Some(base), format!("{e:#}"));
        }
    }

    // 4. Proxy groups: names, types, smart mode
    for (i, g) in cfg.proxy_groups.iter().enumerate() {
        let base = format!("proxy-groups[{i}]");
        if g.name.trim().is_empty() {
            report.push_error(Some(format!("{base}.name")), "proxy-group missing name");
        } else if !seen.insert(&g.name) {
            report.push_error(
                Some(format!("{base}.name")),
                format!("duplicate proxy/group name '{}'", g.name),
            );
        } else {
            known.insert(&g.name);
        }
        match g.group_type.trim().to_ascii_lowercase().as_str() {
            "select" | "url-test" | "fallback" | "load-balance" | "relay" => {}
            "smart" => {
                if let Some(m) = &g.mode {
                    if !matches!(
                        m.trim().to_ascii_lowercase().as_str(),
                        "" | "balanced" | "latency" | "stable"
                    ) {
                        report.push_error(
                            Some(format!("{base}.mode")),
                            format!("proxy-group '{}' unsupported smart mode '{m}'", g.name),
                        );
                    }
                }
            }
            o => report.push_error(
                Some(format!("{base}.type")),
                format!("proxy-group '{}' unsupported type '{o}'", g.name),
            ),
        }
    }

    // 5. Proxy group references and filters
    for (i, g) in cfg.proxy_groups.iter().enumerate() {
        let base = format!("proxy-groups[{i}]");
        let inc = [
            g.include_all,
            g.include_all_proxies,
            g.include_all_providers,
        ]
        .contains(&Some(true));
        if g.proxies.is_empty() && g.use_providers.is_empty() && !inc {
            report.push_error(
                Some(base.clone()),
                format!("proxy-group '{}' empty", g.name),
            );
        }
        for p in &g.use_providers {
            if !cfg.proxy_providers.contains_key(p) {
                report.push_error(
                    Some(format!("{base}.use")),
                    format!("group '{}' unknown proxy-provider '{p}'", g.name),
                );
            }
        }
        for m in &g.proxies {
            if !is_known_target(m.as_str(), &known) {
                report.push_error(
                    Some(format!("{base}.proxies")),
                    format!("group '{}' unknown proxy '{m}'", g.name),
                );
            }
        }
        if let Some(fb) = g
            .empty_fallback
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !is_known_target(fb, &known) {
                report.push_error(
                    Some(format!("{base}.empty-fallback")),
                    format!("group '{}' unknown empty-fallback '{fb}'", g.name),
                );
            }
        }
        check_re_diag(
            report,
            &base,
            "proxy-group",
            &g.name,
            &g.filter,
            &g.exclude_filter,
        );
    }

    // 6. Proxy providers & rule providers
    for (n, p) in &cfg.proxy_providers {
        let base = format!("proxy-providers.{n}");
        check_prov_diag(
            report,
            &base,
            "proxy",
            n,
            &p.provider_type,
            p.url.as_deref(),
            p.path.as_deref(),
        );
        check_re_diag(
            report,
            &base,
            "proxy-provider",
            n,
            &p.filter,
            &p.exclude_filter,
        );
    }
    for (n, r) in &cfg.rule_providers {
        let base = format!("rule-providers.{n}");
        check_prov_diag(
            report,
            &base,
            "rule",
            n,
            &r.provider_type,
            r.url.as_deref(),
            r.path.as_deref(),
        );
        let fmt = r
            .format
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let mrs = fmt == "mrs"
            || (fmt.is_empty()
                && r.path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        r.url
                            .as_deref()
                            .map(|u| u.split(['?', '#']).next().unwrap_or(u))
                    })
                    .is_some_and(|p| p.trim().to_ascii_lowercase().ends_with(".mrs")));
        if mrs
            && !matches!(
                r.behavior.trim().to_ascii_lowercase().as_str(),
                "domain" | "ipcidr" | "ip-cidr"
            )
        {
            report.push_error(
                Some(format!("{base}.format")),
                format!("rule-provider '{n}' cannot use format 'mrs' with behavior 'classical'"),
            );
        }
    }

    // 7. Rules: syntax, target existence, and RULE-SET provider existence
    for (i, l) in cfg.rules.iter().enumerate() {
        let t = l.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let rpath = Some(format!("rules[{i}]"));
        match crate::rules::parse_rule_line(t) {
            Err(e) => {
                report.push_error(rpath, format!("invalid rule {i}: '{l}': {e:#}"));
            }
            Ok(rule) => {
                if opts.validate_rule_references {
                    if !is_known_target(rule.target.as_str(), &known) {
                        report.push_error(
                            rpath.clone(),
                            format!(
                                "rule {i} ('{l}') references unknown target '{}'",
                                rule.target
                            ),
                        );
                    }
                    let mut rule_sets = Vec::new();
                    collect_rule_set_names(&rule.matcher, &mut rule_sets);
                    for rs_name in rule_sets {
                        if !cfg.rule_providers.contains_key(rs_name) {
                            report.push_error(
                                rpath.clone(),
                                format!(
                                    "rule {i} ('{l}') references unknown RULE-SET provider '{rs_name}'"
                                ),
                            );
                        }
                    }
                }
            }
        }
    }

    // 8. Listeners (including listen address & dry-run TLS PEM loading)
    validate_listeners_diag(&cfg.listeners, &known, opts, report);

    // 9. dialer-proxy existence & acyclicity
    validate_dialer_proxy_diag(cfg, &known, report);

    // 10. proxy-group acyclicity
    validate_proxy_group_acyclic_diag(cfg, report);
}

fn validate_listeners_diag(
    ls: &[ListenerConfig],
    known: &HashSet<&str>,
    opts: &ValidationOptions<'_>,
    report: &mut ValidationReport,
) {
    let mut seen: HashSet<&str> = HashSet::with_capacity(ls.len());
    for (i, l) in ls.iter().enumerate() {
        let base = format!("listeners[{i}]");
        if l.name.trim().is_empty() {
            report.push_error(Some(format!("{base}.name")), "listener entry missing name");
        } else if !seen.insert(&l.name) {
            report.push_error(
                Some(format!("{base}.name")),
                format!("duplicate listener name '{}'", l.name),
            );
        }
        if let Err(e) = parse_bind_ip_address(&l.listen) {
            report.push_error(
                Some(format!("{base}.listen")),
                format!("listener '{}' invalid listen address: {e}", l.name),
            );
        }
        if l.port == 0 {
            report.push_error(
                Some(format!("{base}.port")),
                format!("listener '{}' missing valid port", l.name),
            );
        }
        if let Some(p) = l.proxy.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if !is_known_target(p, known) {
                report.push_error(
                    Some(format!("{base}.proxy")),
                    format!("listener '{}' references unknown proxy '{p}'", l.name),
                );
            }
        }
        let has_cert = l
            .certificate
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let has_key = l
            .private_key
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        if has_cert != has_key {
            report.push_error(
                Some(base.clone()),
                format!(
                    "listener '{}' must provide both certificate and private-key",
                    l.name
                ),
            );
        } else if has_cert && has_key && opts.validate_tls_files {
            let workdir = opts.workdir.unwrap_or_else(|| Path::new("."));
            if let (Some(cert), Some(key)) = (l.certificate.as_deref(), l.private_key.as_deref()) {
                if let Err(e) = crate::transport::tls::validate_server_tls_pem(cert, key, workdir) {
                    report.push_error(
                        Some(format!("{base}.certificate")),
                        format!("listener '{}' TLS PEM validation failed: {e:#}", l.name),
                    );
                }
            }
        }
        let req_tls = |what: &str, rep: &mut ValidationReport| {
            if !l.tls_configured() {
                rep.push_error(
                    Some(base.clone()),
                    format!(
                        "listener '{}' ({what}) requires certificate+private-key or self-signed: true",
                        l.name
                    ),
                );
            }
        };
        let has_pw = l.password.as_deref().is_some_and(|s| !s.is_empty())
            || l.users.iter().any(|u| !u.password.is_empty());
        let check_net = |n: &str, rep: &mut ValidationReport| {
            let nl = n.trim().to_ascii_lowercase();
            if !matches!(
                nl.as_str(),
                "" | "tcp" | "ws" | "h2" | "grpc" | "http" | "httpupgrade"
            ) {
                rep.push_error(
                    Some(format!("{base}.network")),
                    format!("listener '{}' unsupported network '{nl}'", l.name),
                );
            }
        };
        let proto = l.proto.trim().to_ascii_lowercase();
        match proto.as_str() {
            "redir" | "tproxy" => {}
            "mixed" | "http" | "socks" | "socks5" => {
                if l.tls == Some(true) {
                    req_tls(&proto, report);
                }
            }
            "ss" | "shadowsocks" => {
                let cipher = l.cipher.as_deref().unwrap_or("aes-128-gcm");
                match crate::proxy::outbound::shadowsocks::SsCipherKind::parse(cipher) {
                    Err(e) => report.push_error(
                        Some(format!("{base}.cipher")),
                        format!("listener '{}': {e:#}", l.name),
                    ),
                    Ok(kind) => {
                        if kind.is_2022() {
                            let pw = l.password.as_deref().unwrap_or("");
                            if pw.is_empty() && l.users.is_empty() {
                                report.push_error(
                                    Some(format!("{base}.password")),
                                    format!("listener '{}' (SS-2022) requires password", l.name),
                                );
                            }
                            if !pw.is_empty() {
                                if let Err(e) =
                                    crate::proxy::outbound::shadowsocks::SsAeadKey::from_password(
                                        kind, pw,
                                    )
                                {
                                    report.push_error(
                                        Some(format!("{base}.password")),
                                        format!("listener '{}' password: {e:#}", l.name),
                                    );
                                }
                            }
                            for (ui, u) in l.users.iter().enumerate() {
                                if let Err(e) =
                                    crate::proxy::outbound::shadowsocks::SsAeadKey::from_password(
                                        kind,
                                        &u.password,
                                    )
                                {
                                    report.push_error(
                                        Some(format!("{base}.users[{ui}].password")),
                                        format!(
                                            "listener '{}' user '{}': {e:#}",
                                            l.name, u.username
                                        ),
                                    );
                                }
                            }
                        } else if !has_pw {
                            report.push_error(
                                Some(format!("{base}.password")),
                                format!("listener '{}' (Shadowsocks) requires password", l.name),
                            );
                        }
                    }
                }
            }
            "trojan" => {
                if !has_pw {
                    report.push_error(
                        Some(format!("{base}.password")),
                        format!("listener '{}' (Trojan) requires password or users", l.name),
                    );
                }
                check_net(l.effective_network(), report);
                if l.tls.unwrap_or(true) {
                    req_tls("Trojan", report);
                }
            }
            "vless" => {
                validate_listener_uuids_diag(l, &base, "VLESS", false, false, report);
                check_net(l.effective_network(), report);
                let mut any_vision = false;
                match crate::proxy::outbound::vless::parse_vless_flow(l.flow.as_deref()) {
                    Some(v) => any_vision |= v >= crate::proxy::outbound::vless::FLOW_VISION,
                    None => report.push_error(
                        Some(format!("{base}.flow")),
                        format!(
                            "listener '{}' unsupported VLESS flow '{}'",
                            l.name,
                            l.flow.as_deref().unwrap_or("")
                        ),
                    ),
                }
                for (ui, u) in l.users.iter().enumerate() {
                    match crate::proxy::outbound::vless::parse_vless_flow(u.flow.as_deref()) {
                        Some(v) => any_vision |= v >= crate::proxy::outbound::vless::FLOW_VISION,
                        None => report.push_error(
                            Some(format!("{base}.users[{ui}].flow")),
                            format!(
                                "listener '{}' unsupported VLESS flow '{}'",
                                l.name,
                                u.flow.as_deref().unwrap_or("")
                            ),
                        ),
                    }
                }
                if any_vision
                    && !matches!(
                        l.effective_network().trim().to_ascii_lowercase().as_str(),
                        "" | "tcp"
                    )
                {
                    report.push_error(
                        Some(format!("{base}.network")),
                        format!("listener '{}' VLESS Vision requires network: tcp", l.name),
                    );
                }
                if let Some(rc) = &l.reality_config {
                    if rc.dest.trim().is_empty() {
                        report.push_error(
                            Some(format!("{base}.reality-config.dest")),
                            format!("listener '{}' REALITY requires dest", l.name),
                        );
                    }
                    if let Err(e) =
                        crate::transport::reality::parse_reality_public_key(&rc.private_key)
                    {
                        report.push_error(
                            Some(format!("{base}.reality-config.private-key")),
                            format!("listener '{}' REALITY private-key: {e:#}", l.name),
                        );
                    }
                    for (si, sid) in rc.short_id.iter().enumerate() {
                        if let Err(e) = crate::transport::reality::parse_reality_short_id(sid) {
                            report.push_error(
                                Some(format!("{base}.reality-config.short-id[{si}]")),
                                format!("listener '{}' REALITY short-id: {e:#}", l.name),
                            );
                        }
                    }
                } else if l.tls == Some(true) || any_vision {
                    req_tls("VLESS", report);
                }
            }
            "vmess" => {
                validate_listener_uuids_diag(l, &base, "VMess", false, true, report);
                check_net(l.effective_network(), report);
                if l.tls == Some(true) {
                    req_tls("VMess", report);
                }
            }
            "anytls" => {
                if !has_pw {
                    report.push_error(
                        Some(format!("{base}.password")),
                        format!("listener '{}' (AnyTLS) requires password or users", l.name),
                    );
                }
                req_tls("AnyTLS", report);
            }
            "halo" => {
                if !has_pw {
                    report.push_error(
                        Some(format!("{base}.password")),
                        format!("listener '{}' (HALO) requires password or users", l.name),
                    );
                }
                req_tls("HALO", report);
                if let Some(n) = l.network.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
                    if !matches!(n.as_str(), "" | "auto" | "quic" | "h3" | "h2" | "tcp") {
                        report.push_error(
                            Some(format!("{base}.network")),
                            format!("listener '{}' unsupported HALO network '{n}'", l.name),
                        );
                    }
                }
                if let Some(f) = l.flow.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
                    if !matches!(
                        f.as_str(),
                        "" | "auto" | "halo-splice" | "splice" | "halo-cdn" | "cdn"
                    ) {
                        report.push_error(
                            Some(format!("{base}.flow")),
                            format!("listener '{}' unsupported HALO flow '{f}'", l.name),
                        );
                    }
                }
            }
            "hysteria2" | "hy2" => {
                if !has_pw {
                    report.push_error(
                        Some(format!("{base}.password")),
                        format!(
                            "listener '{}' (Hysteria2) requires password or users",
                            l.name
                        ),
                    );
                }
                req_tls("Hysteria2", report);
            }
            "tuic" => {
                validate_listener_uuids_diag(l, &base, "TUIC", true, false, report);
                req_tls("TUIC", report);
            }
            other => report.push_error(
                Some(format!("{base}.type")),
                format!("listener '{}' unsupported type '{other}'", l.name),
            ),
        }
    }
}

fn validate_listener_uuids_diag(
    l: &ListenerConfig,
    base: &str,
    proto: &str,
    fallback_username: bool,
    check_alter_id: bool,
    report: &mut ValidationReport,
) {
    let mut cnt = 0usize;
    if let Some(u) = l.uuid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Err(e) = uuid::Uuid::parse_str(u) {
            report.push_error(
                Some(format!("{base}.uuid")),
                format!("listener '{}' invalid uuid '{u}': {e}", l.name),
            );
        }
        cnt += 1;
    }
    for (ui, u) in l.users.iter().enumerate() {
        if check_alter_id && u.alter_id.unwrap_or(0) != 0 {
            report.push_error(
                Some(format!("{base}.users[{ui}].alterId")),
                format!(
                    "listener '{}' {proto} only supports AEAD (alterId: 0)",
                    l.name
                ),
            );
        }
        let raw = if !u.uuid.trim().is_empty() {
            u.uuid.trim()
        } else if fallback_username {
            u.username.trim()
        } else {
            u.password.trim()
        };
        if let Err(e) = uuid::Uuid::parse_str(raw) {
            report.push_error(
                Some(format!("{base}.users[{ui}].uuid")),
                format!(
                    "listener '{}' user '{}' invalid uuid '{raw}': {e}",
                    l.name, u.username
                ),
            );
        }
        cnt += 1;
    }
    if cnt == 0 {
        report.push_error(
            Some(base.into()),
            format!("listener '{}' ({proto}) requires uuid or users", l.name),
        );
    }
}

fn validate_dialer_proxy_diag(
    cfg: &RawConfig,
    known: &HashSet<&str>,
    report: &mut ValidationReport,
) {
    let mut next: HashMap<&str, &str> = HashMap::new();
    for (i, p) in cfg.proxies.iter().enumerate() {
        if let Some(dp) = p
            .dialer_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let path = Some(format!("proxies[{i}].dialer-proxy"));
            if dp == p.name {
                report.push_error(
                    path,
                    format!("proxy '{}' dialer-proxy cannot reference itself", p.name),
                );
                continue;
            }
            if !is_known_target(dp, known) {
                report.push_error(
                    path,
                    format!("proxy '{}' references unknown dialer-proxy '{dp}'", p.name),
                );
                continue;
            }
            next.insert(p.name.as_str(), dp);
        }
    }
    let mut state: HashMap<&str, u8> = HashMap::with_capacity(next.len());
    for &start in next.keys() {
        if state.get(start).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut path = Vec::new();
        let mut cur = start;
        loop {
            state.insert(cur, 1);
            path.push(cur);
            let Some(&nx) = next.get(cur) else {
                break;
            };
            match state.get(nx).copied().unwrap_or(0) {
                1 => {
                    let idx = path.iter().position(|&x| x == nx).unwrap_or(0);
                    let mut cycle = path[idx..].to_vec();
                    cycle.push(nx);
                    report.push_error(
                        Some("proxies".into()),
                        format!(
                            "cyclic dialer-proxy reference detected: {}",
                            cycle.join(" -> ")
                        ),
                    );
                    break;
                }
                2 => break,
                _ => cur = nx,
            }
        }
        for n in path {
            state.insert(n, 2);
        }
    }
}

fn validate_proxy_group_acyclic_diag(cfg: &RawConfig, report: &mut ValidationReport) {
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::with_capacity(cfg.proxy_groups.len() + 1);
    for g in &cfg.proxy_groups {
        let mut e: Vec<&str> = g.proxies.iter().map(String::as_str).collect();
        if let Some(fb) = g
            .empty_fallback
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            e.push(fb);
        }
        adj.insert(&g.name, e);
    }
    adj.entry("GLOBAL")
        .or_insert_with(|| cfg.proxy_groups.iter().map(|g| g.name.as_str()).collect());
    let (mut st, mut stk) = (HashMap::<&str, u8>::with_capacity(adj.len()), Vec::new());
    fn dfs<'a>(
        n: &'a str,
        a: &HashMap<&'a str, Vec<&'a str>>,
        st: &mut HashMap<&'a str, u8>,
        stk: &mut Vec<&'a str>,
        report: &mut ValidationReport,
    ) {
        st.insert(n, 1);
        stk.push(n);
        for &nx in a
            .get(n)
            .into_iter()
            .flatten()
            .filter(|&&x| a.contains_key(x))
        {
            match st.get(nx).copied().unwrap_or(0) {
                1 => {
                    let mut c = stk[stk.iter().position(|&x| x == nx).unwrap_or(0)..].to_vec();
                    c.push(nx);
                    report.push_error(
                        Some("proxy-groups".into()),
                        format!("cyclic proxy-group reference detected: {}", c.join(" -> ")),
                    );
                }
                0 => dfs(nx, a, st, stk, report),
                _ => {}
            }
        }
        stk.pop();
        st.insert(n, 2);
    }
    for &k in adj.keys() {
        if st.get(k).copied().unwrap_or(0) == 0 {
            dfs(k, &adj, &mut st, &mut stk, report);
        }
    }
}
