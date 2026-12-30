pub mod group;
pub mod outbound;
use crate::common::{stream::BoxedStream, Metadata, TargetAddr};
use std::sync::Arc;
use {
    anyhow::{bail, Result},
    async_trait::async_trait,
    parking_lot::RwLock,
    serde::Serialize,
};

pub enum TrySendUdp {
    Sent(Result<usize>),
    NeedAsync,
}

#[async_trait]
pub trait PacketRelay: Send + Sync {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize>;
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)>;
    fn try_send_to(&self, _data: &[u8], _target: &TargetAddr) -> TrySendUdp {
        TrySendUdp::NeedAsync
    }
}
pub struct DialedTcp {
    pub stream: BoxedStream,
    pub chain: Vec<String>,
    pub needs_handshake_on_first_write: bool,
}
impl DialedTcp {
    pub fn simple(s: BoxedStream, name: &str) -> Self {
        Self {
            stream: s,
            chain: vec![name.into()],
            needs_handshake_on_first_write: false,
        }
    }
}
pub struct DialedUdp {
    pub conn: Arc<dyn PacketRelay>,
    pub chain: Vec<String>,
}
impl DialedUdp {
    pub fn simple(conn: Arc<dyn PacketRelay>, n: &str) -> Self {
        Self {
            conn,
            chain: vec![n.into()],
        }
    }
}

static PROXY_STATE_VERSION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[inline]
pub fn proxy_state_version() -> u64 {
    PROXY_STATE_VERSION.load(std::sync::atomic::Ordering::Acquire)
}

#[inline]
pub fn bump_proxy_state_version() -> u64 {
    PROXY_STATE_VERSION.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1
}

#[derive(Debug, Clone, Serialize)]
pub struct DelayHistoryEntry {
    pub time: String,
    pub delay: u16,
    #[serde(skip)]
    pub seq: u64,
}
#[derive(Debug, Default)]
pub struct DelayHistory {
    inner: RwLock<Vec<(String, Vec<DelayHistoryEntry>)>>,
    seq: std::sync::atomic::AtomicU64,
}
impl DelayHistory {
    pub fn record(&self, url: &str, delay: u16) {
        let seq = self.seq.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1;
        let mut st = self.inner.write();
        let mut e = st
            .iter()
            .position(|(u, _)| u == url)
            .map(|i| st.remove(i))
            .unwrap_or_else(|| {
                if st.len() >= 16 {
                    st.remove(0);
                }
                (url.into(), Vec::new())
            });
        e.1.push(DelayHistoryEntry {
            time: chrono::Utc::now().to_rfc3339(),
            delay,
            seq,
        });
        if e.1.len() > 10 {
            e.1.drain(0..e.1.len() - 10);
        }
        st.push(e);
        drop(st);
        bump_proxy_state_version();
    }
    pub fn last_delay(&self, url: &str) -> Option<u16> {
        self.last_delay_with_seq(url).map(|(d, _)| d)
    }
    pub fn last_delay_with_seq(&self, url: &str) -> Option<(u16, u64)> {
        let st = self.inner.read();
        let hit = (!url.is_empty())
            .then(|| st.iter().find(|(u, _)| u == url))
            .flatten();
        hit.or_else(|| st.last())
            .and_then(|(_, l)| l.last())
            .map(|e| (e.delay, e.seq))
    }
    pub fn history_snapshot(&self) -> Vec<DelayHistoryEntry> {
        self.inner
            .read()
            .last()
            .map(|(_, l)| l.clone())
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxyInfoJson {
    pub name: String,
    #[serde(rename = "type")]
    pub proto_type: String,
    pub udp: bool,
    pub alive: bool,
    pub history: Vec<DelayHistoryEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub now: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub all: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hidden: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
}

#[async_trait]
pub trait OutboundHandler: Send + Sync {
    fn name(&self) -> &str;
    fn proto_type(&self) -> &str;
    fn support_udp(&self) -> bool;
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp>;
    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp>;
    async fn dial_tcp_over(&self, _: BoxedStream, _: &Metadata) -> Result<DialedTcp> {
        bail!(
            "outbound '{}' ({}) cannot be relay-chained",
            self.name(),
            self.proto_type()
        )
    }
    fn relay_endpoint(&self, _: &Metadata) -> Option<(String, u16)> {
        None
    }
    fn select_relay_member(&self, _: &Metadata) -> Option<Arc<dyn OutboundHandler>> {
        None
    }
    fn expand_relay_group(&self) -> Option<Vec<Arc<dyn OutboundHandler>>> {
        None
    }
    fn relay_candidates(&self, _m: &Metadata) -> Option<Vec<Arc<dyn OutboundHandler>>> {
        None
    }
    fn record_relay_feedback(
        &self,
        _m: &Metadata,
        _tag: &str,
        _ok: bool,
        _el: std::time::Duration,
        _err: Option<&anyhow::Error>,
    ) {
    }
    fn smart_inspect_json(&self, _limit: usize) -> Option<serde_json::Value> {
        None
    }
    fn smart_decisions_json(&self, _limit: usize) -> Option<Vec<serde_json::Value>> {
        None
    }
    fn inherit_runtime_state(&self, _prev: &dyn OutboundHandler) {}
    fn export_smart_engine_any(&self) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        None
    }
    fn delay_history(&self) -> Option<&DelayHistory> {
        None
    }
    fn delay_history_arc(&self) -> Option<Arc<DelayHistory>> {
        None
    }
    fn is_registry_group(&self) -> bool {
        false
    }
    fn last_delay(&self, u: &str) -> Option<u16> {
        self.delay_history().and_then(|h| h.last_delay(u))
    }
    fn last_delay_with_seq(&self, u: &str) -> Option<(u16, u64)> {
        self.delay_history()
            .and_then(|h| h.last_delay_with_seq(u))
            .or_else(|| self.last_delay(u).map(|d| (d, 0)))
    }
    fn record_delay(&self, u: &str, d: u16) {
        if let Some(h) = self.delay_history() {
            h.record(u, d);
        }
    }
    fn info_json(&self) -> ProxyInfoJson {
        let history = self
            .delay_history()
            .map(DelayHistory::history_snapshot)
            .unwrap_or_default();
        ProxyInfoJson {
            name: self.name().into(),
            proto_type: self.proto_type().into(),
            udp: self.support_udp(),
            alive: history.last().is_none_or(|e| e.delay > 0),
            history,
            now: None,
            all: None,
            hidden: None,
            icon: None,
        }
    }
    fn select_member(&self, _: &str) -> Result<()> {
        bail!("outbound '{}' is not selectable", self.name())
    }
    fn current_selected(&self) -> Option<String> {
        None
    }
    fn members(&self) -> Option<Vec<String>> {
        None
    }
    fn sync_dynamic_members(&self) {}
    fn mark_group_touched(&self) {}
    fn take_group_touched(&self) -> bool {
        true
    }
    fn bind_routing_snapshot(
        &self,
        _dns_view: &Arc<crate::dns::DnsConfigView>,
        _local_ports: &Arc<RwLock<std::collections::HashSet<u16>>>,
        _rule_sets: &Option<Arc<dyn crate::rules::RuleSetLookup>>,
    ) -> Option<Arc<dyn OutboundHandler>> {
        None
    }
    #[allow(clippy::too_many_arguments)]
    fn fork_for_snapshot(
        &self,
        dns_view: &Arc<crate::dns::DnsConfigView>,
        local_ports: &Arc<RwLock<std::collections::HashSet<u16>>>,
        rule_sets: &Option<Arc<dyn crate::rules::RuleSetLookup>>,
        _registry: &Arc<RwLock<std::collections::HashMap<String, Arc<dyn OutboundHandler>>>>,
        _dyn_slot: &Arc<RwLock<Option<Arc<dyn crate::proxy::group::DynamicProviderLookup>>>>,
    ) -> Option<Arc<dyn OutboundHandler>> {
        self.bind_routing_snapshot(dns_view, local_ports, rule_sets)
    }
}

pub(crate) const MAX_RELAY_CANDIDATES: usize = 3;

pub(crate) async fn dial_relay_candidates_over<F, Fut, E>(
    hop: &dyn OutboundHandler,
    hop_meta: &Metadata,
    candidates: Vec<Arc<dyn OutboundHandler>>,
    mut dial_over: F,
    empty_err: E,
) -> Result<DialedTcp>
where
    F: FnMut(BoxedStream) -> Fut,
    Fut: std::future::Future<Output = Result<DialedTcp>>,
    E: FnOnce() -> anyhow::Error,
{
    let mut last_err = None;
    for cand in candidates.into_iter().take(MAX_RELAY_CANDIDATES) {
        let t0 = std::time::Instant::now();
        let d = match cand.dial_tcp(hop_meta).await {
            Ok(d) => d,
            Err(e) => {
                hop.record_relay_feedback(hop_meta, cand.name(), false, t0.elapsed(), Some(&e));
                last_err = Some(e);
                continue;
            }
        };
        match dial_over(d.stream).await {
            Ok(mut out) => {
                hop.record_relay_feedback(hop_meta, cand.name(), true, t0.elapsed(), None);
                out.chain.extend(d.chain);
                if out.chain.last().map(String::as_str) != Some(hop.name()) {
                    out.chain.push(hop.name().into());
                }
                return Ok(out);
            }
            Err(e) => {
                hop.record_relay_feedback(hop_meta, cand.name(), false, t0.elapsed(), Some(&e));
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(empty_err))
}
