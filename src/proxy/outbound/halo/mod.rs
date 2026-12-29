pub(crate) mod priority_stream;
use super::{
    apply_quic_congestion, build_quic_client_config, dial_quic_connection_0rtt,
    halo_quic_transport, mono_ms, new_quic_client_udp, open_h3_ctrl_uni, parse_salamander_pw,
    prelude::*, FragAssembler, QuicConn, SalamanderUdpSocket,
};
use crate::transport::{
    clean_path, format_uri_host,
    h2::{h2_client_handshake, read_h3_headers_map, H2Stream},
    halo::{
        build_http1_upgrade_request, decode_halo_quic_dgram, derive_0rtt_bind_key,
        derive_master_key, encode_0rtt_auth_token_v2, encode_auth_token_v2,
        encode_bearer_token_v2_stack, encode_h3_halo_headers, encode_halo_stream_udp,
        encode_plain_frame, for_each_halo_quic_dgram, parse_halo_stream_udp_frame,
        peer_cap_from_http1_hdrs, CarrierMetrics, HaloFailKind, HaloOuter, HaloPoolInspect,
        HaloProfile, HaloStream, HaloTelemetry, RespStripMode, StreamUdpFrame, CARRIER_H2,
        CARRIER_QUIC, CARRIER_TCP, EKM_CTX, EKM_LABEL, FAST_STREAM_MAGIC, FLAG_FIN, FRAME_FIN,
        FRAME_OPEN_TCP, FRAME_OPEN_UDP, HALO_ECHO_TARGET, HINT_ENCRYPTED, HINT_LOW_LATENCY,
    },
    http_status,
    tls::{connect_tls, TlsOptions},
    vision::RustlsRecordStream,
};
use dashmap::DashMap;
use futures_util::{future::join_all, FutureExt};
use http::{HeaderValue, Method, Request, Uri};
use parking_lot::{Mutex as SyncMutex, RwLock as SyncRwLock};
use priority_stream::{PriorityQuicBiStream, QuicStreamHealthSink, PRIORITY_LOW_LAT};
use rand::Rng;
use serde_json::{json, Value as JsonValue};
use std::{
    cmp::Reverse,
    collections::{hash_map::DefaultHasher, HashMap, VecDeque},
    future::Future,
    hash::{Hash, Hasher},
    sync::{
        atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering::*},
        Weak,
    },
    time::Instant,
};
use tokio::sync::{mpsc, Mutex, Notify};
use tokio_util::sync::CancellationToken;

const H2_POOL_WIDTH: usize = 4;
const QUIC_POOL_WIDTH: usize = 4;
const QUIC_UDP_STREAM_SHARDS: usize = 4;
const QUIC_COOLDOWN_MS: u64 = 30_000;
const QUIC_DEMOTE_MAX_MS: u64 = 300_000;
const AUTO_QUIC_HEADSTART_MS: u64 = 90;
const POOL_IDLE_TIMEOUT_MS: u64 = 180_000;
const POOL_REAP_TICK_MS: u64 = 15_000;
const MAX_CLIENT_UDP_QUEUED_BYTES: usize = 4 << 20;

#[inline]
fn is_delay_probe(meta: &Metadata) -> bool {
    meta.inbound_type == "DelayProbe"
}
const UDP_FALLBACK_STREAM_AID: u16 = 1;
const UDP_PID_REORDER_MARGIN: u32 = 4;
const UDP_PID_EVAL_STEP: u32 = 16;
const UDP_FALLBACK_REPROBE_MS: u64 = 15_000;
const UDP_REPROBE_MAX_BACKOFF_MS: u64 = 60_000;
const UDP_REPROBE_MAX_PKTS: u8 = 24;
const UDP_REPROBE_WINDOW_MS: u64 = 2_000;
const UDP_HANDOFF_DRAIN_MS: u64 = 5_000;
const UDP_TARGET_ADDR_REFRESH_MS: u64 = 15_000;
const UDP_TRANSITION_LOG_CAP: usize = 32;
const QUIC_STATS_SAMPLE_MS: u64 = 250;
const QUIC_STRIKE_DECAY_MS: u64 = 10_000;
const TCP_STANDBY_MAX: usize = 6;
const TCP_STANDBY_LOW_WATERMARK: usize = 4;
const TCP_STANDBY_TTL_MS: u64 = 8_000;

static NEXT_HALO_QUIC_CONN_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_HALO_UDP_RELAY_ID: AtomicU64 = AtomicU64::new(1);

macro_rules! str_enum {
    ($name:ident { $($v:ident => $s:expr),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum $name {
            $($v),+
        }
        impl $name {
            fn as_str(self) -> &'static str {
                match self {
                    $(Self::$v => $s),+
                }
            }
        }
    };
}

str_enum!(HaloCarrier { Auto => "auto", Quic => "quic", H2 => "h2", TcpSplice => "tcp" });
str_enum!(HaloFlow { Auto => "auto", Splice => "halo-splice", Cdn => "halo-cdn" });
str_enum!(UdpRelayMode { Auto => "auto", Quic => "quic", Stream => "stream" });
str_enum!(TrafficClass { Auto => "auto", Interactive => "interactive", Standard => "standard", Bulk => "bulk" });
str_enum!(AutoPolicy { Dynamic => "dynamic", Fixed => "fixed" });

#[inline]
fn norm_opt(v: Option<&str>) -> Option<String> {
    v.map(|s| s.trim().to_ascii_lowercase())
}

#[inline]
fn record_carrier_ok(cm: &CarrierMetrics, ewma: Option<&AtomicU64>, pool_hit: bool, t0: Instant) {
    let us = t0.elapsed().as_micros() as u64;
    cm.successes.fetch_add(1, Relaxed);
    cm.latency.record_us(us);
    if !pool_hit {
        if let Some(slot) = ewma {
            update_ewma_ms(slot, (us / 1000).max(1));
        }
    }
}

fn classify_halo_err(e: &anyhow::Error) -> HaloFailKind {
    let m = e.to_string().to_ascii_lowercase();
    if m.contains("auth rejected")
        || m.contains("unauthorized")
        || m.contains("upgrade rejected")
        || m.contains("status '401'")
        || m.contains("status '403'")
        || m.contains("status '404'")
    {
        HaloFailKind::Auth
    } else if m.contains("timeout") || m.contains("timed out") {
        HaloFailKind::Timeout
    } else if m.contains("target") {
        HaloFailKind::Target
    } else if m.contains("reset") || m.contains("closed") || m.contains("broken pipe") {
        HaloFailKind::MidStream
    } else {
        HaloFailKind::UdpUnreachable
    }
}

#[inline]
fn update_ewma_ms(slot: &AtomicU64, sample_ms: u64) {
    let s = sample_ms.max(1);
    let old = slot.load(Relaxed);
    let next = if old == 0 { s } else { (old * 7 + s * 3) / 10 };
    slot.store(next.max(1), Relaxed);
}

struct OwnedDialSlotGuard(Arc<AtomicUsize>);

impl Drop for OwnedDialSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, AcqRel);
    }
}

struct OwnedFlagGuard(Arc<AtomicBool>);

impl Drop for OwnedFlagGuard {
    fn drop(&mut self) {
        self.0.store(false, Release);
    }
}

struct UdpSessionActiveGuard;

impl UdpSessionActiveGuard {
    #[inline]
    fn open() -> Self {
        let tel = HaloTelemetry::global();
        tel.udp_sessions_opened.fetch_add(1, Relaxed);
        tel.udp_sessions_active.fetch_add(1, Relaxed);
        Self
    }
}

impl Drop for UdpSessionActiveGuard {
    fn drop(&mut self) {
        HaloTelemetry::global()
            .udp_sessions_active
            .fetch_sub(1, Relaxed);
    }
}

fn wrap_fast_tcp_stream(raw: BoxS, hints: u8, target: &TargetAddr) -> Result<BoxS> {
    HaloTelemetry::global().fast_streams.fetch_add(1, Relaxed);
    let mut hdr = BytesMut::with_capacity(32);
    hdr.put_u8(FAST_STREAM_MAGIC);
    hdr.put_u8(FRAME_OPEN_TCP);
    hdr.put_u8(hints);
    target.write_socks5(&mut hdr)?;
    Ok(Box::new(LazyHeaderStream::new(
        raw,
        hdr,
        RespHeaderMode::None,
    )))
}

struct ActiveSlotGuard {
    active: Option<Arc<AtomicUsize>>,
}

impl ActiveSlotGuard {
    #[inline]
    fn claim(active: Arc<AtomicUsize>) -> Self {
        active.fetch_add(1, AcqRel);
        Self {
            active: Some(active),
        }
    }

    #[inline]
    fn disarm(mut self) -> Arc<AtomicUsize> {
        self.active
            .take()
            .expect("ActiveSlotGuard already disarmed")
    }
}

impl Drop for ActiveSlotGuard {
    fn drop(&mut self) {
        if let Some(a) = self.active.take() {
            a.fetch_sub(1, AcqRel);
        }
    }
}

fn try_claim_slot(
    dialing: &Arc<AtomicUsize>,
    live_len: usize,
    width: usize,
) -> Option<OwnedDialSlotGuard> {
    let mut cur = dialing.load(Acquire);
    loop {
        if live_len + cur >= width {
            return None;
        }
        match dialing.compare_exchange_weak(cur, cur + 1, AcqRel, Acquire) {
            Ok(_) => return Some(OwnedDialSlotGuard(dialing.clone())),
            Err(v) => cur = v,
        }
    }
}

mod dial;
mod h2_pool;
mod quic_pool;
mod tcp_pool;
mod udp_adaptive;
mod udp_quic;
mod udp_stream;

use dial::*;
use h2_pool::*;
use quic_pool::*;
use tcp_pool::*;
use udp_adaptive::*;
use udp_quic::*;
use udp_stream::*;

#[doc(hidden)]
pub use quic_pool::{
    verify_quic_pool_fast_lane_clean_hit_for_test, verify_quic_pool_fast_lane_dead_drop_for_test,
    verify_quic_pool_fast_lane_poisoned_rotation_for_test,
};

pub struct HaloOutbound {
    p: Arc<HaloDial>,
}

impl Drop for HaloOutbound {
    fn drop(&mut self) {
        self.p.shutdown.cancel();
        self.p.quic_pool.drain_all();
        self.p.h2_pool.drain_all();
        self.p.tcp_standby.clear();
    }
}

impl HaloOutbound {
    pub(crate) fn validate_config(cfg: &ProxyConfig) -> Result<()> {
        crate::init_crypto_provider();
        let _pw = cfg
            .password
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("HALO '{}' requires password", cfg.name))?;
        match norm_opt(cfg.flow.as_deref()).as_deref() {
            None | Some("") | Some("auto" | "halo-splice" | "splice" | "halo-cdn" | "cdn") => {}
            Some(o) => bail!("HALO '{}' unsupported flow '{o}'", cfg.name),
        }
        match norm_opt(cfg.network.as_deref()).as_deref() {
            None | Some("") | Some("auto" | "quic" | "h3" | "h2" | "tcp") => {}
            Some(o) => bail!("HALO '{}' unsupported network '{o}'", cfg.name),
        }
        let sni = cfg.effective_sni();
        let skip_cert_verify = cfg.skip_cert_verify.unwrap_or(false);
        let sal_pw = parse_salamander_pw(cfg);
        let quic_alpn = cfg
            .alpn
            .clone()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec!["h3".to_string()]);
        let cc_name = norm_opt(cfg.congestion_controller.as_deref())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "bbr".to_string());
        let mut quic_tr = halo_quic_transport(32, sal_pw.is_some());
        apply_quic_congestion(&mut quic_tr, Some(cc_name.as_str()));
        let _ = build_quic_client_config(&sni, &quic_alpn, skip_cert_verify, quic_tr)?;
        Ok(())
    }
    pub fn from_config_with_concurrency(
        cfg: &ProxyConfig,
        dns: Arc<DnsResolver>,
        conc: bool,
    ) -> Result<Arc<Self>> {
        let pw = cfg
            .password
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("HALO '{}' requires password", cfg.name))?;
        let master_key = derive_master_key(pw);
        let profile = HaloProfile::from_master_key(&master_key);
        let flow = match norm_opt(cfg.flow.as_deref()).as_deref() {
            None | Some("") | Some("auto") => HaloFlow::Auto,
            Some("halo-splice" | "splice") => HaloFlow::Splice,
            Some("halo-cdn" | "cdn") => HaloFlow::Cdn,
            Some(o) => bail!("HALO '{}' unsupported flow '{o}'", cfg.name),
        };
        let carrier = match norm_opt(cfg.network.as_deref()).as_deref() {
            None | Some("") | Some("auto") => {
                if flow == HaloFlow::Cdn {
                    HaloCarrier::H2
                } else {
                    HaloCarrier::Auto
                }
            }
            Some("quic" | "h3") => HaloCarrier::Quic,
            Some("h2") => HaloCarrier::H2,
            Some("tcp") => HaloCarrier::TcpSplice,
            Some(o) => bail!("HALO '{}' unsupported network '{o}'", cfg.name),
        };
        let custom_path = cfg
            .h2_opts
            .as_ref()
            .map(|h| h.path.as_str())
            .or_else(|| cfg.http_opts.as_ref()?.path.first().map(String::as_str))
            .or_else(|| cfg.ws_opts.as_ref().map(|w| w.path.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "/");
        let path = custom_path
            .map(clean_path)
            .unwrap_or_else(|| profile.default_path.to_string());
        let extra_u64 = |k: &str| -> Option<u64> {
            cfg.extra.get(k).and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
            })
        };
        let extra_str = |k: &str| norm_opt(cfg.extra.get(k).and_then(|v| v.as_str()));
        let port_hop_secs = extra_u64("port-hop-interval").unwrap_or(0);
        let udp_mode = match norm_opt(cfg.udp_relay_mode.as_deref()).as_deref() {
            Some("quic" | "native") => UdpRelayMode::Quic,
            Some("stream" | "h2" | "tcp") => UdpRelayMode::Stream,
            _ => UdpRelayMode::Auto,
        };
        let traffic_class = match extra_str("traffic-class").as_deref() {
            Some("interactive" | "low-latency") => TrafficClass::Interactive,
            Some("standard") => TrafficClass::Standard,
            Some("bulk") => TrafficClass::Bulk,
            _ => TrafficClass::Auto,
        };
        let auto_policy = match extra_str("auto-policy").as_deref() {
            Some("fixed") => AutoPolicy::Fixed,
            _ => AutoPolicy::Dynamic,
        };
        let headstart_override_ms = extra_u64("auto-headstart-ms");
        let cooldown_override_ms = extra_u64("auto-cooldown-ms");
        let udp_addr_refresh_ms = extra_u64("udp-addr-refresh-ms")
            .filter(|&v| v > 0)
            .unwrap_or(UDP_TARGET_ADDR_REFRESH_MS);
        let udp_handoff_drain_ms = extra_u64("udp-handoff-drain-ms")
            .filter(|&v| v > 0)
            .unwrap_or(UDP_HANDOFF_DRAIN_MS);
        let udp_reprobe_ms = extra_u64("udp-reprobe-ms")
            .filter(|&v| v > 0)
            .unwrap_or(UDP_FALLBACK_REPROBE_MS);
        let sni = cfg.effective_sni();
        let sni_bind = derive_0rtt_bind_key(&sni);
        let h2_uri = format!("https://{}{}", format_uri_host(&sni), clean_path(&path))
            .parse::<Uri>()
            .ok();
        let skip_cert_verify = cfg.skip_cert_verify.unwrap_or(false);
        let sal_pw = parse_salamander_pw(cfg);
        let quic_alpn = cfg
            .alpn
            .clone()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec!["h3".to_string()]);
        let cc_name = norm_opt(cfg.congestion_controller.as_deref())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "bbr".to_string());
        let mut quic_tr = halo_quic_transport(32, sal_pw.is_some());
        apply_quic_congestion(&mut quic_tr, Some(cc_name.as_str()));
        let quic_client_cfg =
            build_quic_client_config(&sni, &quic_alpn, skip_cert_verify, quic_tr)?;
        let pool_idle_timeout_ms = extra_u64("pool-idle-timeout-ms")
            .filter(|&v| v > 0)
            .unwrap_or(POOL_IDLE_TIMEOUT_MS);
        let pool_reap_tick_ms = extra_u64("pool-reap-tick-ms")
            .filter(|&v| v > 0)
            .map(|v| v.clamp(25, 60_000))
            .unwrap_or(POOL_REAP_TICK_MS);
        let quic_pool = Arc::new(HaloQuicPool::new(pool_idle_timeout_ms));
        let quic_health = Arc::new(QuicHealthMonitor::new(
            quic_pool.clone(),
            cooldown_override_ms,
            auto_policy == AutoPolicy::Fixed,
        ));
        let p = Arc::new(HaloDial {
            core: OutboundCore::from_config(cfg, true),
            master_key,
            sni_bind,
            profile,
            carrier,
            flow,
            udp_mode,
            traffic_class,
            auto_policy,
            cc_name,
            headstart_override_ms,
            udp_addr_refresh_ms,
            udp_handoff_drain_ms,
            udp_reprobe_ms,
            sni,
            path,
            h2_uri,
            quic_client_cfg,
            skip_cert_verify,
            sal_pw,
            port_hop_secs,
            tcp_concurrent: conc,
            dns,
            quic_pool,
            quic_health,
            h2_pool: HaloH2Pool::new(pool_idle_timeout_ms),
            tcp_standby: HaloTcpStandbyPool::new(),
            pool_reap_tick_ms,
            idle_reaper_running: Arc::new(AtomicBool::new(false)),
            shutdown: CancellationToken::new(),
            opened_reqs: AtomicU64::new(0),
            next_stream_id: AtomicU32::new(1),
            quic_ewma_ms: AtomicU64::new(0),
            h2_ewma_ms: AtomicU64::new(0),
            zero_rtt_conns: Arc::new(AtomicU64::new(0)),
            peer_v20: Arc::new(AtomicU8::new(0)),
            auth_rejected_gen: Arc::new(AtomicU64::new(u64::MAX)),
            last_reason: Arc::new(SyncMutex::new("init")),
            udp_relays: SyncMutex::new(Vec::new()),
            udp_phase_lock: SyncRwLock::new(()),
        });
        HaloTelemetry::global().register_pool(Arc::downgrade(&p) as Weak<dyn HaloPoolInspect>);
        Ok(Arc::new(Self { p }))
    }
}

#[async_trait]
impl OutboundHandler for HaloOutbound {
    impl_outbound_core!(relay p.core, "Halo");

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        if !is_delay_probe(meta) {
            self.p.opened_reqs.fetch_add(1, Relaxed);
        }
        let stream = match self.p.carrier {
            HaloCarrier::Quic => self.p.dial_quic_tcp(meta).await?,
            HaloCarrier::H2 => self.p.dial_h2_tcp(meta).await?,
            HaloCarrier::TcpSplice => self.p.dial_tcp_splice(meta).await?,
            HaloCarrier::Auto => {
                if self.p.should_bypass_quic_for_interactive_probe(meta) {
                    *self.p.last_reason.lock() = "quic-bulk-warm-h2-bypass";
                    self.p.dial_tcp_fallback(meta).await?
                } else {
                    self.p
                        .try_quic_or(self.p.dial_quic_tcp(meta), self.p.dial_tcp_fallback(meta))
                        .await?
                }
            }
        };
        self.p.ensure_idle_reaper();
        Ok(self.p.core.lazy_tcp(stream))
    }

    async fn dial_tcp_over(&self, stream: BoxS, meta: &Metadata) -> Result<DialedTcp> {
        let wrapped = if self.p.carrier == HaloCarrier::H2 || self.p.is_cdn() {
            self.p.wrap_h2_over(stream, meta).await?
        } else {
            self.p.wrap_tcp_splice(stream, meta).await?
        };
        Ok(self.p.core.lazy_tcp(wrapped))
    }

    async fn dial_udp(&self, _meta: &Metadata) -> Result<DialedUdp> {
        self.p.opened_reqs.fetch_add(1, Relaxed);
        self.p.core.require_udp("HALO")?;
        let relay: Arc<dyn PacketRelay> = match self.p.udp_mode {
            UdpRelayMode::Quic => self.p.dial_quic_udp().await? as Arc<dyn PacketRelay>,
            UdpRelayMode::Stream => {
                if self.p.carrier == HaloCarrier::TcpSplice || self.p.flow == HaloFlow::Splice {
                    self.p.dial_tcp_splice_udp().await?
                } else if self.p.carrier == HaloCarrier::Auto {
                    self.p.sample_quic_pool_health();
                    let live_quic = if self.p.quic_health.allows_new_quic() {
                        self.p.quic_pool.pick_fast_lane().or_else(|| {
                            self.p
                                .quic_pool
                                .pick_general()
                                .map(|(c, slot, ..)| (c, slot))
                        })
                    } else {
                        None
                    };
                    if let Some((qconn, qslot)) = live_quic {
                        self.p.spawn_prewarm_quic_fast_lane();
                        let res = self.p.dial_quic_stream_udp(qconn.clone()).await;
                        drop(qslot);
                        match res {
                            Ok(qr) => {
                                Arc::new(HybridStreamUdpRelay::new(self.p.clone(), qconn, qr))
                            }
                            Err(e)
                                if self.p.shutdown.is_cancelled() || self.p.is_auth_rejected() =>
                            {
                                return Err(e);
                            }
                            Err(_) => {
                                let r = self.p.dial_h2_udp().await?;
                                self.p.spawn_prewarm_h2_pool();
                                r
                            }
                        }
                    } else {
                        let r = self.p.dial_h2_udp().await?;
                        self.p.spawn_prewarm_h2_pool();
                        r
                    }
                } else {
                    self.p.dial_h2_udp().await?
                }
            }
            UdpRelayMode::Auto => match self.p.carrier {
                HaloCarrier::Quic => {
                    let primary = self.p.dial_quic_udp().await?;
                    let adaptive = AdaptiveHaloUdpRelay::new(
                        self.p.clone(),
                        primary,
                        UdpFallbackKind::QuicStream,
                    );
                    self.p.register_udp_relay(&adaptive);
                    adaptive
                }
                HaloCarrier::H2 => self.p.dial_h2_udp().await?,
                HaloCarrier::TcpSplice => self.p.dial_tcp_splice_udp().await?,
                HaloCarrier::Auto => {
                    self.p
                        .try_quic_or(
                            async {
                                let primary = self.p.dial_quic_udp().await?;
                                let adaptive = AdaptiveHaloUdpRelay::new(
                                    self.p.clone(),
                                    primary,
                                    UdpFallbackKind::H2Stream,
                                );
                                self.p.register_udp_relay(&adaptive);
                                Ok(adaptive as Arc<dyn PacketRelay>)
                            },
                            self.p.dial_h2_udp(),
                        )
                        .await?
                }
            },
        };
        self.p.ensure_idle_reaper();
        Ok(DialedUdp::simple(relay, &self.p.core.name))
    }
}
