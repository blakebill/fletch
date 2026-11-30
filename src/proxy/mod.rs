pub mod group;
pub mod outbound;

use crate::common::stream::BoxedStream;
use crate::common::{Metadata, TargetAddr};
use anyhow::Result;
use async_trait::async_trait;
use parking_lot::RwLock;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;

#[async_trait]
pub trait PacketRelay: Send + Sync {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize>;
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)>;
}

pub struct DialedTcp {
    pub stream: BoxedStream,
    pub chain: Vec<String>,
    pub needs_handshake_on_first_write: bool,
}

impl DialedTcp {
    pub fn simple(stream: BoxedStream, outbound_name: &str) -> Self {
        Self {
            stream,
            chain: vec![outbound_name.to_string()],
            needs_handshake_on_first_write: false,
        }
    }
}

pub struct DialedUdp {
    pub conn: Arc<dyn PacketRelay>,
    pub chain: Vec<String>,
}

impl DialedUdp {
    pub fn simple(conn: Arc<dyn PacketRelay>, outbound_name: &str) -> Self {
        Self {
            conn,
            chain: vec![outbound_name.to_string()],
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DelayHistoryEntry {
    pub time: String,
    pub delay: u16,
}

#[derive(Debug, Default)]
pub struct DelayHistory {
    entries: RwLock<HashMap<String, Vec<DelayHistoryEntry>>>,
}

impl DelayHistory {
    pub fn record(&self, test_url: &str, delay: u16) {
        let mut map = self.entries.write();
        let list = map.entry(test_url.to_string()).or_default();
        list.push(DelayHistoryEntry {
            time: chrono::Utc::now().to_rfc3339(),
            delay,
        });
        if list.len() > 10 {
            list.drain(0..list.len() - 10);
        }
    }

    pub fn last_delay(&self, test_url: &str) -> Option<u16> {
        let map = self.entries.read();
        if !test_url.is_empty() {
            if let Some(v) = map.get(test_url).and_then(|l| l.last()) {
                return Some(v.delay);
            }
        }
        map.values().filter_map(|l| l.last()).map(|e| e.delay).last()
    }

    pub fn history_snapshot(&self) -> Vec<DelayHistoryEntry> {
        let map = self.entries.read();
        map.values().next().cloned().unwrap_or_default()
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

    fn delay_history(&self) -> Option<&DelayHistory> {
        None
    }

    fn last_delay(&self, test_url: &str) -> Option<u16> {
        self.delay_history().and_then(|h| h.last_delay(test_url))
    }

    fn record_delay(&self, test_url: &str, delay: u16) {
        if let Some(h) = self.delay_history() {
            h.record(test_url, delay);
        }
    }

    fn info_json(&self) -> ProxyInfoJson {
        let history = self
            .delay_history()
            .map(DelayHistory::history_snapshot)
            .unwrap_or_default();
        let alive = history.last().map(|e| e.delay > 0).unwrap_or(true);
        ProxyInfoJson {
            name: self.name().to_string(),
            proto_type: self.proto_type().to_string(),
            udp: self.support_udp(),
            alive,
            history,
            now: None,
            all: None,
            hidden: None,
            icon: None,
        }
    }

    /// Selection mutation for Selector / Smart / GLOBAL groups.
    fn select_member(&self, _name: &str) -> Result<()> {
        anyhow::bail!("outbound '{}' is not selectable", self.name())
    }

    /// Returns the currently selected member name for group outbounds.
    fn current_selected(&self) -> Option<String> {
        None
    }

    /// Returns candidate member names for group outbounds.
    fn members(&self) -> Option<Vec<String>> {
        None
    }

    /// Re-syncs dynamic provider members when providers refresh.
    fn sync_dynamic_members(&self) {}
}
