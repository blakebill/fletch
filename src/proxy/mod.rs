pub mod group;
pub mod outbound;

use crate::common::{stream::BoxedStream, Metadata, TargetAddr};
use anyhow::Result;
use async_trait::async_trait;
use parking_lot::RwLock;
use serde::Serialize;
use std::{collections::{HashMap, VecDeque}, sync::Arc};

#[async_trait]
pub trait PacketRelay: Send + Sync {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize>;
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)>;
}

pub struct DialedTcp { pub stream: BoxedStream, pub chain: Vec<String>, pub needs_handshake_on_first_write: bool }
impl DialedTcp {
    pub fn simple(stream: BoxedStream, name: &str) -> Self {
        Self { stream, chain: vec![name.into()], needs_handshake_on_first_write: false }
    }
}

pub struct DialedUdp { pub conn: Arc<dyn PacketRelay>, pub chain: Vec<String> }
impl DialedUdp {
    pub fn simple(conn: Arc<dyn PacketRelay>, name: &str) -> Self { Self { conn, chain: vec![name.into()] } }
}

#[derive(Debug, Clone, Serialize)]
pub struct DelayHistoryEntry { pub time: String, pub delay: u16 }

#[derive(Debug, Default)]
struct DelayHistoryInner { entries: HashMap<String, Vec<DelayHistoryEntry>>, url_order: VecDeque<String>, last_url: String }

#[derive(Debug, Default)]
pub struct DelayHistory { inner: RwLock<DelayHistoryInner> }

impl DelayHistory {
    pub fn record(&self, test_url: &str, delay: u16) {
        let mut st = self.inner.write();
        let key = test_url.to_string();
        if !st.entries.contains_key(&key) {
            if st.entries.len() >= 16 {
                if let Some(ev) = st.url_order.pop_front() { st.entries.remove(&ev); }
            }
            st.url_order.push_back(key.clone());
        }
        let list = st.entries.entry(key.clone()).or_default();
        list.push(DelayHistoryEntry { time: chrono::Utc::now().to_rfc3339(), delay });
        if list.len() > 10 { list.drain(0..list.len() - 10); }
        st.last_url = key;
    }

    pub fn last_delay(&self, test_url: &str) -> Option<u16> {
        let st = self.inner.read();
        for u in [test_url, st.last_url.as_str()] {
            if !u.is_empty() {
                if let Some(e) = st.entries.get(u).and_then(|l| l.last()) { return Some(e.delay); }
            }
        }
        st.url_order.iter().rev().find_map(|u| st.entries.get(u)?.last().map(|e| e.delay))
    }

    pub fn history_snapshot(&self) -> Vec<DelayHistoryEntry> {
        let st = self.inner.read();
        if !st.last_url.is_empty() {
            if let Some(v) = st.entries.get(&st.last_url) { return v.clone(); }
        }
        st.url_order.iter().rev().find_map(|u| st.entries.get(u).cloned()).unwrap_or_default()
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
        anyhow::bail!("outbound '{}' ({}) does not support multi-hop relay chaining", self.name(), self.proto_type())
    }
    fn relay_endpoint(&self, _: &Metadata) -> Option<(String, u16)> { None }
    fn delay_history(&self) -> Option<&DelayHistory> { None }
    fn last_delay(&self, url: &str) -> Option<u16> { self.delay_history().and_then(|h| h.last_delay(url)) }
    fn record_delay(&self, url: &str, delay: u16) { if let Some(h) = self.delay_history() { h.record(url, delay); } }
    fn info_json(&self) -> ProxyInfoJson {
        let history = self.delay_history().map(DelayHistory::history_snapshot).unwrap_or_default();
        ProxyInfoJson {
            name: self.name().into(), proto_type: self.proto_type().into(), udp: self.support_udp(),
            alive: history.last().map_or(true, |e| e.delay > 0), history, now: None, all: None, hidden: None, icon: None,
        }
    }
    fn select_member(&self, _: &str) -> Result<()> { anyhow::bail!("outbound '{}' is not selectable", self.name()) }
    fn current_selected(&self) -> Option<String> { None }
    fn members(&self) -> Option<Vec<String>> { None }
    fn sync_dynamic_members(&self) {}
}
