pub mod fs_util;
pub mod metadata;
pub mod process_win;
pub mod stream;
pub use fs_util::{absolutize_path, atomic_replace_file, normalize_path_lexical, write_bytes_atomic};
pub use metadata::{Metadata, Network, TargetAddr};
pub use stream::{
    relay_bidirectional, relay_bidirectional_managed, AbortOnDropTcpStream, AsyncStream,
    ConnCounters, FirstByteObserveStream, PrefixedStream, StreamObserveHooks, TrackedStream,
    TrafficCounters,
};

/// Trim a rule/DLC line and strip `#` / `//` comments, preserving `#` inside `DOMAIN-REGEX,...`.
pub(crate) fn strip_rule_comment(line: &str) -> &str {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') || t.starts_with("//") { return ""; }
    if t.split_once(',').is_some_and(|(r, _)| r.trim().eq_ignore_ascii_case("DOMAIN-REGEX")) { return t; }
    let b = t.as_bytes();
    for i in 1..b.len() {
        if b[i] == b'#' && b[i - 1].is_ascii_whitespace() { return t[..i].trim_end(); }
    }
    t
}
