use super::*;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionMetadataJson {
    pub host: String,
    #[serde(rename = "destinationIP")]
    pub destination_ip: String,
    pub destination_port: String,
    pub network: String,
    #[serde(rename = "type")]
    pub inbound_type: String,
    #[serde(rename = "sourceIP")]
    pub source_ip: String,
    pub source_port: String,
    pub process: String,
    pub process_path: String,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionItemJson {
    pub id: String,
    pub start: String,
    pub upload: u64,
    pub download: u64,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    pub config_generation: u64,
    pub metadata: ConnectionMetadataJson,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionsSnapshotJson {
    pub upload_total: u64,
    pub download_total: u64,
    pub active_connections: usize,
    pub connections: Vec<ConnectionItemJson>,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionsSummaryJson {
    pub upload_total: u64,
    pub download_total: u64,
    pub active_connections: usize,
}
static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);
type ConnSnapshotCacheKey = (u64, u64, u64, u64, u64);
type ConnJsonFragments = (Box<[u8]>, Box<[u8]>);

#[inline]
fn write_u64_decimal(buf: &mut Vec<u8>, mut val: u64) {
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    loop {
        i -= 1;
        tmp[i] = b'0' + (val % 10) as u8;
        val /= 10;
        if val == 0 {
            break;
        }
    }
    buf.extend_from_slice(&tmp[i..]);
}

pub struct ActiveConnection {
    pub id: u64,
    pub config_gen: u64,
    pub stats: Arc<ConnCounters>,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    id_str: String,
    start_rfc3339: String,
    metadata: ConnectionMetadataJson,
    json_fragments: OnceLock<ConnJsonFragments>,
}
impl ActiveConnection {
    pub fn to_json(&self) -> ConnectionItemJson {
        ConnectionItemJson {
            id: self.id_str.clone(),
            start: self.start_rfc3339.clone(),
            upload: self.stats.upload.load(Relaxed),
            download: self.stats.download.load(Relaxed),
            rule: self.rule.clone(),
            rule_payload: self.rule_payload.clone(),
            chains: self.chains.clone(),
            config_generation: self.config_gen,
            metadata: self.metadata.clone(),
        }
    }
    fn json_fragments(&self) -> &ConnJsonFragments {
        self.json_fragments.get_or_init(|| {
            #[derive(Serialize)]
            #[serde(rename_all = "camelCase")]
            struct Suffix<'a> {
                rule: &'a str,
                rule_payload: &'a str,
                chains: &'a [String],
                config_generation: u64,
                metadata: &'a ConnectionMetadataJson,
            }
            let mut prefix = Vec::with_capacity(64);
            prefix.extend_from_slice(b"{\"id\":");
            let _ = serde_json::to_writer(&mut prefix, &self.id_str);
            prefix.extend_from_slice(b",\"start\":");
            let _ = serde_json::to_writer(&mut prefix, &self.start_rfc3339);
            prefix.extend_from_slice(b",\"upload\":");

            let mut suffix = Vec::with_capacity(224);
            let _ = serde_json::to_writer(
                &mut suffix,
                &Suffix {
                    rule: &self.rule,
                    rule_payload: &self.rule_payload,
                    chains: &self.chains,
                    config_generation: self.config_gen,
                    metadata: &self.metadata,
                },
            );
            if let Some(first) = suffix.first_mut() {
                *first = b',';
            }
            (prefix.into_boxed_slice(), suffix.into_boxed_slice())
        })
    }
    fn write_json_into(&self, buf: &mut Vec<u8>, upload: u64, download: u64) {
        let (prefix, suffix) = self.json_fragments();
        buf.extend_from_slice(prefix);
        write_u64_decimal(buf, upload);
        buf.extend_from_slice(b",\"download\":");
        write_u64_decimal(buf, download);
        buf.extend_from_slice(suffix);
    }
}
pub struct ConnectionManager {
    pub traffic: Arc<TrafficCounters>,
    conns: DashMap<u64, Arc<ActiveConnection>>,
    conn_gen: AtomicU64,
    snapshot_json_cache: RwLock<Option<(ConnSnapshotCacheKey, Bytes)>>,
}
impl Default for ConnectionManager {
    fn default() -> Self {
        Self::new()
    }
}
impl ConnectionManager {
    pub fn new() -> Self {
        Self {
            traffic: Arc::new(TrafficCounters::default()),
            conns: DashMap::new(),
            conn_gen: AtomicU64::new(0),
            snapshot_json_cache: RwLock::new(None),
        }
    }
    pub fn register(
        &self,
        m: &Metadata,
        rule: String,
        rp: String,
        chains: Vec<String>,
    ) -> Arc<ActiveConnection> {
        self.register_with_gen(m, rule, rp, chains, 0)
    }
    pub fn register_with_gen(
        &self,
        m: &Metadata,
        rule: String,
        rp: String,
        chains: Vec<String>,
        config_gen: u64,
    ) -> Arc<ActiveConnection> {
        let id = NEXT_CONN_ID.fetch_add(1, Relaxed);
        let (source_ip, source_port) = m
            .src_addr
            .map(|s| (s.ip().to_string(), s.port().to_string()))
            .unwrap_or_default();
        let conn = Arc::new(ActiveConnection {
            id,
            config_gen,
            stats: Arc::new(ConnCounters::new()),
            rule,
            rule_payload: rp,
            chains,
            id_str: id.to_string(),
            start_rfc3339: chrono::DateTime::<chrono::Utc>::from(SystemTime::now()).to_rfc3339(),
            metadata: ConnectionMetadataJson {
                host: m.effective_host().into(),
                destination_ip: m.dst_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                destination_port: m.dst_port.to_string(),
                network: m.network.as_str().into(),
                inbound_type: m.inbound_type.clone(),
                source_ip,
                source_port,
                process: m.process_name.clone().unwrap_or_default(),
                process_path: m.process_path.clone().unwrap_or_default(),
            },
            json_fragments: OnceLock::new(),
        });
        self.conns.insert(id, conn.clone());
        self.conn_gen.fetch_add(1, AcqRel);
        conn
    }
    pub fn unregister(&self, id: u64) {
        if self.conns.remove(&id).is_some() {
            self.conn_gen.fetch_add(1, AcqRel);
        }
    }
    pub fn close_one(&self, id: &str) -> bool {
        let removed = id
            .parse::<u64>()
            .ok()
            .and_then(|n| self.conns.remove(&n))
            .map(|(_, c)| c.stats.cancel.cancel())
            .is_some();
        if removed {
            self.conn_gen.fetch_add(1, AcqRel);
        }
        removed
    }
    pub fn close_all(&self) {
        let mut removed = false;
        self.conns.retain(|_, c| {
            removed = true;
            c.stats.cancel.cancel();
            false
        });
        if removed {
            self.conn_gen.fetch_add(1, AcqRel);
        }
    }
    pub fn snapshot(&self) -> ConnectionsSnapshotJson {
        let sum = self.summary();
        ConnectionsSnapshotJson {
            upload_total: sum.upload_total,
            download_total: sum.download_total,
            active_connections: sum.active_connections,
            connections: self.conns.iter().map(|e| e.value().to_json()).collect(),
        }
    }
    pub fn summary(&self) -> ConnectionsSummaryJson {
        let (upload_total, download_total) = self.traffic.totals();
        ConnectionsSummaryJson {
            upload_total,
            download_total,
            active_connections: self.conns.len(),
        }
    }
    fn write_snapshot_header(
        buf: &mut Vec<u8>,
        upload_total: u64,
        download_total: u64,
        active_connections: usize,
    ) {
        buf.extend_from_slice(b"{\"uploadTotal\":");
        write_u64_decimal(buf, upload_total);
        buf.extend_from_slice(b",\"downloadTotal\":");
        write_u64_decimal(buf, download_total);
        buf.extend_from_slice(b",\"activeConnections\":");
        write_u64_decimal(buf, active_connections as u64);
        buf.extend_from_slice(b",\"connections\":[");
    }
    pub fn snapshot_json_bytes(
        &self,
        summary_only: bool,
        offset: usize,
        limit: Option<usize>,
    ) -> Bytes {
        if summary_only || limit == Some(0) {
            let sum = self.summary();
            let mut buf = Vec::with_capacity(96);
            Self::write_snapshot_header(
                &mut buf,
                sum.upload_total,
                sum.download_total,
                sum.active_connections,
            );
            buf.extend_from_slice(b"]}");
            return Bytes::from(buf);
        }

        if offset == 0 && limit.is_none() {
            let conn_gen_before = self.conn_gen.load(Acquire);
            let (upload_total, download_total) = self.traffic.totals();

            let mut prev_len_hint = 0usize;
            let cached_candidate = {
                let guard = self.snapshot_json_cache.read();
                if let Some((cached_key, cached_bytes)) = guard.as_ref() {
                    prev_len_hint = cached_bytes.len();
                    if cached_key.0 == conn_gen_before
                        && cached_key.1 == upload_total
                        && cached_key.2 == download_total
                    {
                        Some((*cached_key, cached_bytes.clone()))
                    } else {
                        None
                    }
                } else {
                    None
                }
            };

            let mut active_hint = 0usize;
            if let Some((cached_key, cached_bytes)) = cached_candidate {
                let mut conn_upload_sum = 0u64;
                let mut conn_download_sum = 0u64;
                for entry in self.conns.iter() {
                    let c = entry.value();
                    conn_upload_sum = conn_upload_sum.wrapping_add(c.stats.upload.load(Relaxed));
                    conn_download_sum =
                        conn_download_sum.wrapping_add(c.stats.download.load(Relaxed));
                    active_hint += 1;
                }
                if cached_key.3 == conn_upload_sum && cached_key.4 == conn_download_sum {
                    return cached_bytes;
                }
            }

            // Max header length is 69 static bytes + 3 * 20 decimal digits = 129 bytes <= 144.
            const HEADER_RESERVE: usize = 144;
            let body_cap = if prev_len_hint > 0 {
                prev_len_hint.saturating_add(HEADER_RESERVE)
            } else if active_hint > 0 {
                active_hint
                    .saturating_mul(256)
                    .saturating_add(HEADER_RESERVE)
            } else {
                256 + HEADER_RESERVE
            };
            let mut buf = Vec::with_capacity(HEADER_RESERVE + body_cap);
            buf.resize(HEADER_RESERVE, 0);

            let mut streamed_upload_sum = 0u64;
            let mut streamed_download_sum = 0u64;
            let mut streamed_count = 0usize;
            for entry in self.conns.iter() {
                if streamed_count > 0 {
                    buf.push(b',');
                }
                let c = entry.value();
                let up = c.stats.upload.load(Relaxed);
                let down = c.stats.download.load(Relaxed);
                streamed_upload_sum = streamed_upload_sum.wrapping_add(up);
                streamed_download_sum = streamed_download_sum.wrapping_add(down);
                c.write_json_into(&mut buf, up, down);
                streamed_count += 1;
            }
            buf.extend_from_slice(b"]}");

            let body_end = buf.len();
            Self::write_snapshot_header(&mut buf, upload_total, download_total, streamed_count);
            let header_len = buf.len() - body_end;
            let prefix_start = HEADER_RESERVE - header_len;
            buf.copy_within(body_end.., prefix_start);
            buf.truncate(body_end);
            let bytes = Bytes::from(buf).slice(prefix_start..);

            let key_built: ConnSnapshotCacheKey = (
                conn_gen_before,
                upload_total,
                download_total,
                streamed_upload_sum,
                streamed_download_sum,
            );
            let conn_gen_after = self.conn_gen.load(Acquire);
            let (up_after, down_after) = self.traffic.totals();
            if conn_gen_after == conn_gen_before
                && up_after == upload_total
                && down_after == download_total
            {
                let mut slot = self.snapshot_json_cache.write();
                if slot.as_ref().is_none_or(|(k, _)| *k < key_built) {
                    *slot = Some((key_built, bytes.clone()));
                }
            }
            return bytes;
        }

        let sum = self.summary();
        let est = limit
            .map(|l| l.min(sum.active_connections.saturating_sub(offset)))
            .unwrap_or_else(|| sum.active_connections.saturating_sub(offset));
        let mut buf = Vec::with_capacity(96 + est * 256);
        Self::write_snapshot_header(
            &mut buf,
            sum.upload_total,
            sum.download_total,
            sum.active_connections,
        );
        for (i, entry) in self
            .conns
            .iter()
            .skip(offset)
            .take(limit.unwrap_or(usize::MAX))
            .enumerate()
        {
            if i > 0 {
                buf.push(b',');
            }
            let c = entry.value();
            c.write_json_into(
                &mut buf,
                c.stats.upload.load(Relaxed),
                c.stats.download.load(Relaxed),
            );
        }
        buf.extend_from_slice(b"]}");
        Bytes::from(buf)
    }
}
pub struct ProxyRegistrySlot {
    op_lock: Mutex<()>,
    current: RwLock<Weak<RwLock<ProxyRegistry>>>,
}
impl ProxyRegistrySlot {
    pub(super) fn new(reg: &Arc<RwLock<ProxyRegistry>>) -> Self {
        Self {
            op_lock: Mutex::new(()),
            current: RwLock::new(Arc::downgrade(reg)),
        }
    }
    pub(super) fn set(&self, reg: &Arc<RwLock<ProxyRegistry>>) {
        *self.current.write() = Arc::downgrade(reg);
    }
    pub fn read(&self) -> ProxyRegistryReadGuard {
        let snapshot = self
            .current
            .read()
            .upgrade()
            .map(|r| r.read().clone())
            .unwrap_or_default();
        ProxyRegistryReadGuard { snapshot }
    }
    pub fn write(&self) -> ProxyRegistryWriteGuard<'_> {
        let _op = self.op_lock.lock();
        let target = self.current.read().upgrade();
        let staged = target
            .as_ref()
            .map(|r| r.read().clone())
            .unwrap_or_default();
        ProxyRegistryWriteGuard {
            _op,
            target,
            staged,
        }
    }
}
pub struct ProxyRegistryReadGuard {
    snapshot: ProxyRegistry,
}
impl std::ops::Deref for ProxyRegistryReadGuard {
    type Target = ProxyRegistry;
    fn deref(&self) -> &Self::Target {
        &self.snapshot
    }
}
pub struct ProxyRegistryWriteGuard<'a> {
    _op: MutexGuard<'a, ()>,
    target: Option<Arc<RwLock<ProxyRegistry>>>,
    staged: ProxyRegistry,
}
impl std::ops::Deref for ProxyRegistryWriteGuard<'_> {
    type Target = ProxyRegistry;
    fn deref(&self) -> &Self::Target {
        &self.staged
    }
}
impl std::ops::DerefMut for ProxyRegistryWriteGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.staged
    }
}
impl Drop for ProxyRegistryWriteGuard<'_> {
    fn drop(&mut self) {
        if let Some(ref t) = self.target {
            let handlers: Vec<Handler> = {
                let mut w = t.write();
                *w = std::mem::take(&mut self.staged);
                w.values().cloned().collect()
            };
            for h in handlers {
                h.sync_dynamic_members();
            }
            crate::proxy::bump_proxy_state_version();
        }
    }
}
