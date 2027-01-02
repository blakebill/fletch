//! Fake-IP UDP reverse-mapping and slot-affinity planner (`FakeRev`).
//!
//! # Cross-Index Invariants (per-outbound `OutboundFakeRev`)
//!
//! Each outbound maintains 5 coordinated bounded maps (`MAX_FAKE_REV = 512`) so UDP return
//! packets restore the client's original Fake-IP source without breaking flow affinity when
//! DNS caches populate mid-session or multiple domains share a CDN IP:
//!
//! 1. **Pre-DNS vs. post-DNS slot stability (`shared_ports` + `needs_post_dns_seed`)**:
//!    A Fake-IP UDP flow allocated before the outbound's DNS cache holds its real IP claims
//!    `shared_ports[dst_port] -> fip` with `ips_seeded = false`, keeping `UdpSlotKey::Shared(ob)`
//!    across packets so FIFO ordering is preserved. Once real IP(s) are learned, `seed_cached_ips`
//!    populates `shared_ip_ports` and `shared_ips` without forcing an active flow to switch slots.
//! 2. **CDN shared-IP disambiguation (`shared_ip_ports[(ip, port)]`)**:
//!    Two Fake-IP domains resolving to the same CDN IP on *different* ports (`a:443` vs `b:8443`)
//!    coexist on `UdpSlotKey::Shared(ob)` because conflict checks key on `(canon_ip(rip), dst_port)`.
//!    Only same-`(ip, port)` collisions across distinct Fake-IPs isolate the newcomer onto
//!    `UdpSlotKey::PinnedFake(ob, fip)` with dedicated `UdpReturnMode::PinnedFake(fip)`.
//! 3. **Monotonic real-IP ambiguity latching (`real_endpoints` + `shared_ips`)**:
//!    Any direct real-IP UDP flow records `real_endpoints[(ip, port)]` and latches
//!    `shared_ips[ip] = AmbiguousOrReal` so subsequent Fake-IP flows targeting that IP never
//!    hijack real-IP replies (`UdpReturnMode::PassThrough`) and instead use `PinnedFake`.
//! 4. **Active-flow eviction protection (`collect_active_fips`)**:
//!    Capacity trimming (`evict_oldest_quarter_by`) never clears maps wholesale; it evicts only
//!    the oldest 25% of entries and tiers entries belonging to active `shared_ports` Fake-IPs
//!    last so live UDP sessions do not lose reverse mappings under churn.
//! 5. **Canonical IP normalization (`canon_ip`)**:
//!    Every `IpAddr` key is normalized via `canon_ip` (`::ffff:a.b.c.d` -> `a.b.c.d`) before
//!    indexing or lookup so dual-stack sockets produce identical keys.

use {
    crate::{
        common::{Metadata, TargetAddr},
        rules::HostLower,
    },
    parking_lot::RwLock as SyncRwLock,
    std::{
        collections::{HashMap, HashSet},
        net::{IpAddr, SocketAddr},
        sync::{
            atomic::{AtomicBool, AtomicU64, Ordering::*},
            Arc,
        },
    },
};

#[doc(hidden)]
pub const MAX_FAKE_REV: usize = 512;
const MAX_FAKE_REV_OUTBOUNDS: usize = 32;
pub(crate) use crate::common::mono_ms as inbound_mono_ms;
#[doc(hidden)]
pub use crate::common::normalize_ip as canon_ip;

#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum UdpSlotKey {
    Shared(Arc<str>),
    PinnedFake(Arc<str>, IpAddr),
    RealBypass(Arc<str>),
}

impl UdpSlotKey {
    #[inline]
    pub fn is_pinned_fake(&self) -> bool {
        matches!(self, Self::PinnedFake(_, _))
    }
}

#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UdpReturnMode {
    Shared(Arc<str>),
    PinnedFake(IpAddr),
    PassThrough,
}

#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct PlannedUdpSlot {
    pub slot_key: UdpSlotKey,
    pub ret_mode: UdpReturnMode,
    pub needs_post_dns_seed: bool,
}

struct SharedFakePortEntry {
    fip: IpAddr,
    ips_seeded: AtomicBool,
    last_seq: AtomicU64,
}

struct RealEndpointEntry {
    last_seq: AtomicU64,
}

struct SharedHostEntry {
    fip: IpAddr,
    last_seq: AtomicU64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SharedIpState {
    UniqueFake(IpAddr),
    AmbiguousOrReal,
}

struct SharedIpEntry {
    state: SharedIpState,
    last_seq: AtomicU64,
}

struct RealHostFbEntry {
    ip: IpAddr,
    last_seq: AtomicU64,
}

struct OutboundFakeRev {
    ob: Arc<str>,
    last_seq: AtomicU64,
    shared_ports: HashMap<u16, SharedFakePortEntry>,
    shared_ip_ports: HashMap<(IpAddr, u16), SharedHostEntry>,
    real_endpoints: HashMap<(IpAddr, u16), RealEndpointEntry>,
    shared_hosts: HashMap<Box<str>, SharedHostEntry>,
    shared_ips: HashMap<IpAddr, SharedIpEntry>,
}

impl OutboundFakeRev {
    fn new(ob: Arc<str>, seq: u64) -> Self {
        Self {
            ob,
            last_seq: AtomicU64::new(seq),
            shared_ports: HashMap::new(),
            shared_ip_ports: HashMap::new(),
            real_endpoints: HashMap::new(),
            shared_hosts: HashMap::new(),
            shared_ips: HashMap::new(),
        }
    }

    fn collect_active_fips(&self) -> HashSet<IpAddr> {
        self.shared_ports.values().map(|e| e.fip).collect()
    }

    fn record_shared_ip_port(&mut self, rip: IpAddr, dst_port: u16, fip: IpAddr, seq: u64) {
        let cip = canon_ip(rip);
        if let Some(e) = self.shared_ip_ports.get_mut(&(cip, dst_port)) {
            e.fip = fip;
            e.last_seq.store(seq, Relaxed);
            return;
        }
        if self.shared_ip_ports.len() >= MAX_FAKE_REV {
            let active = self.collect_active_fips();
            evict_oldest_quarter_by(&mut self.shared_ip_ports, MAX_FAKE_REV, |_, v| {
                (u8::from(active.contains(&v.fip)), v.last_seq.load(Relaxed))
            });
        }
        self.shared_ip_ports.insert(
            (cip, dst_port),
            SharedHostEntry {
                fip,
                last_seq: AtomicU64::new(seq),
            },
        );
    }

    fn record_real_endpoint(&mut self, rip: IpAddr, dst_port: u16, seq: u64) {
        let cip = canon_ip(rip);
        if let Some(e) = self.real_endpoints.get(&(cip, dst_port)) {
            e.last_seq.store(seq, Relaxed);
            return;
        }
        if self.real_endpoints.len() >= MAX_FAKE_REV {
            evict_oldest_quarter_by(&mut self.real_endpoints, MAX_FAKE_REV, |_, v| {
                v.last_seq.load(Relaxed)
            });
        }
        self.real_endpoints.insert(
            (cip, dst_port),
            RealEndpointEntry {
                last_seq: AtomicU64::new(seq),
            },
        );
    }

    fn ensure_shared_ips_capacity(&mut self) {
        if self.shared_ips.len() >= MAX_FAKE_REV {
            let active = self.collect_active_fips();
            evict_oldest_quarter_by(&mut self.shared_ips, MAX_FAKE_REV, |_, v| {
                let tier: u8 = match v.state {
                    SharedIpState::AmbiguousOrReal => 0,
                    SharedIpState::UniqueFake(ip) if active.contains(&ip) => 2,
                    SharedIpState::UniqueFake(_) => 1,
                };
                (tier, v.last_seq.load(Relaxed))
            });
        }
    }

    fn record_shared_ip(&mut self, rip: IpAddr, fip: IpAddr, seq: u64) {
        let cip = canon_ip(rip);
        if let Some(e) = self.shared_ips.get_mut(&cip) {
            e.last_seq.store(seq, Relaxed);
            if e.state != SharedIpState::UniqueFake(fip) {
                e.state = SharedIpState::AmbiguousOrReal;
            }
            return;
        }
        self.ensure_shared_ips_capacity();
        self.shared_ips.insert(
            cip,
            SharedIpEntry {
                state: SharedIpState::UniqueFake(fip),
                last_seq: AtomicU64::new(seq),
            },
        );
    }

    fn mark_real_ip(&mut self, rip: IpAddr, seq: u64) {
        let cip = canon_ip(rip);
        if let Some(e) = self.shared_ips.get_mut(&cip) {
            e.state = SharedIpState::AmbiguousOrReal;
            e.last_seq.store(seq, Relaxed);
            return;
        }
        self.ensure_shared_ips_capacity();
        self.shared_ips.insert(
            cip,
            SharedIpEntry {
                state: SharedIpState::AmbiguousOrReal,
                last_seq: AtomicU64::new(seq),
            },
        );
    }
}

fn evict_oldest_quarter_by<K, V, P>(map: &mut HashMap<K, V>, cap: usize, prio: impl Fn(&K, &V) -> P)
where
    K: Clone + Eq + std::hash::Hash,
    P: Ord,
{
    if map.is_empty() {
        return;
    }
    let remove_n = (cap / 4).max(1).min(map.len());
    let mut items: Vec<(P, K)> = map.iter().map(|(k, v)| (prio(k, v), k.clone())).collect();
    if remove_n < items.len() {
        items.select_nth_unstable_by(remove_n - 1, |a, b| a.0.cmp(&b.0));
    }
    for (_, k) in items.into_iter().take(remove_n) {
        map.remove(&k);
    }
}

/// Per-client-socket / per-SOCKS5-UDP-association reverse mapping and slot planner.
///
/// Invariants:
/// 1. **Scope**: Each `FakeRev` belongs to a single local UDP source port (TUN) or SOCKS5
///    `UDP ASSOCIATE` session, never shared globally across clients.
/// 2. **Per-outbound isolation & sticky slot affinity**: State is partitioned by outbound name
///    (`per_ob`) so independent outbounds never interfere. Once a Fake-IP claims `shared_ports[dst_port]`
///    on `Shared(ob)`, cold-to-warm DNS cache population never switches that flow to another slot,
///    preserving single-reader FIFO reply ordering.
/// 3. **Full-Cone NAT1 reuse & Real/Fake coexistence on `Shared(ob)`**:
///    - `shared_ports` tracks Fake-IP port ownership only: a Real-IP flow does not block an
///      unrelated or cold-DNS Fake-IP flow from reusing the Endpoint-Independent Full-Cone NAT1
///      `Shared(ob)` socket, while a known upfront same-`(ip, port)` collision with `real_endpoints`
///      routes the Fake-IP flow to `PinnedFake(ob, fip)` (`UdpReturnMode::PinnedFake`, lock-free).
///    - Colliding Fake-IPs on an already Fake-owned `(ob, dst_port)` use `PinnedFake(ob, fip)`.
///    - Colliding Real-IPs on an already Fake-owned `(ob, dst_port)` use `RealBypass(ob)`
///      (`UdpReturnMode::PassThrough`, never rewritten to a Fake-IP).
///    - IPv4-mapped IPv6 (`::ffff:a.b.c.d`) addresses are canonicalized via `canon_ip` everywhere.
/// 4. **Non-destructive LRU eviction**: When any map hits its bound (`MAX_FAKE_REV` or
///    `MAX_FAKE_REV_OUTBOUNDS`), only the oldest quarter is evicted while protecting active
///    `shared_ports` Fake-IP host/IP associations so in-flight flows stay intact.
#[doc(hidden)]
#[derive(Default)]
pub struct FakeRev {
    seq: AtomicU64,
    per_ob: HashMap<Box<str>, OutboundFakeRev>,
    real_host_fb: HashMap<Box<str>, RealHostFbEntry>,
}

impl FakeRev {
    #[inline]
    fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Relaxed) + 1
    }

    #[inline]
    pub fn try_plan_udp_slot_fast(
        &self,
        ob_name: &str,
        m: &Metadata,
        f_orig: Option<IpAddr>,
    ) -> Option<PlannedUdpSlot> {
        let ob_rev = self.per_ob.get(ob_name)?;
        match f_orig.map(canon_ip) {
            Some(fip) => {
                if let Some(pe) = ob_rev.shared_ports.get(&m.dst_port) {
                    if pe.fip == fip {
                        let host_entry = if !m.dst_host.is_empty() {
                            let hl = HostLower::from_exact(&m.dst_host);
                            Some(ob_rev.shared_hosts.get(hl.as_str())?)
                        } else {
                            None
                        };
                        let ip_port_entry = if let Some(rip) = m.dst_ip {
                            Some(ob_rev.shared_ip_ports.get(&(canon_ip(rip), m.dst_port))?)
                        } else {
                            None
                        };
                        let seq = self.next_seq();
                        ob_rev.last_seq.store(seq, Relaxed);
                        pe.last_seq.store(seq, Relaxed);
                        if let Some(he) = host_entry {
                            he.last_seq.store(seq, Relaxed);
                        }
                        if let Some(ipe) = ip_port_entry {
                            ipe.last_seq.store(seq, Relaxed);
                        }
                        let needs_post_dns_seed =
                            !m.dst_host.is_empty() && !pe.ips_seeded.load(Acquire);
                        Some(PlannedUdpSlot {
                            slot_key: UdpSlotKey::Shared(ob_rev.ob.clone()),
                            ret_mode: UdpReturnMode::Shared(ob_rev.ob.clone()),
                            needs_post_dns_seed,
                        })
                    } else {
                        let seq = self.next_seq();
                        ob_rev.last_seq.store(seq, Relaxed);
                        Some(PlannedUdpSlot {
                            slot_key: UdpSlotKey::PinnedFake(ob_rev.ob.clone(), fip),
                            ret_mode: UdpReturnMode::PinnedFake(fip),
                            needs_post_dns_seed: false,
                        })
                    }
                } else if let Some(rip) = m.dst_ip {
                    if ob_rev
                        .real_endpoints
                        .contains_key(&(canon_ip(rip), m.dst_port))
                    {
                        let seq = self.next_seq();
                        ob_rev.last_seq.store(seq, Relaxed);
                        Some(PlannedUdpSlot {
                            slot_key: UdpSlotKey::PinnedFake(ob_rev.ob.clone(), fip),
                            ret_mode: UdpReturnMode::PinnedFake(fip),
                            needs_post_dns_seed: false,
                        })
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            None => {
                let fb_entry = if m.dst_ip.is_some() && !m.dst_host.is_empty() {
                    let hl = HostLower::from_exact(&m.dst_host);
                    Some(self.real_host_fb.get(hl.as_str())?)
                } else {
                    None
                };
                if ob_rev.shared_ports.contains_key(&m.dst_port) {
                    let seq = self.next_seq();
                    ob_rev.last_seq.store(seq, Relaxed);
                    if let Some(fb) = fb_entry {
                        fb.last_seq.store(seq, Relaxed);
                    }
                    Some(PlannedUdpSlot {
                        slot_key: UdpSlotKey::RealBypass(ob_rev.ob.clone()),
                        ret_mode: UdpReturnMode::PassThrough,
                        needs_post_dns_seed: false,
                    })
                } else if let Some(rip) = m.dst_ip {
                    let cip = canon_ip(rip);
                    let re = ob_rev.real_endpoints.get(&(cip, m.dst_port))?;
                    let ie = ob_rev.shared_ips.get(&cip)?;
                    if ie.state != SharedIpState::AmbiguousOrReal {
                        return None;
                    }
                    let seq = self.next_seq();
                    ob_rev.last_seq.store(seq, Relaxed);
                    re.last_seq.store(seq, Relaxed);
                    ie.last_seq.store(seq, Relaxed);
                    if let Some(fb) = fb_entry {
                        fb.last_seq.store(seq, Relaxed);
                    }
                    Some(PlannedUdpSlot {
                        slot_key: UdpSlotKey::Shared(ob_rev.ob.clone()),
                        ret_mode: UdpReturnMode::Shared(ob_rev.ob.clone()),
                        needs_post_dns_seed: false,
                    })
                } else {
                    let seq = self.next_seq();
                    ob_rev.last_seq.store(seq, Relaxed);
                    if let Some(fb) = fb_entry {
                        fb.last_seq.store(seq, Relaxed);
                    }
                    Some(PlannedUdpSlot {
                        slot_key: UdpSlotKey::Shared(ob_rev.ob.clone()),
                        ret_mode: UdpReturnMode::Shared(ob_rev.ob.clone()),
                        needs_post_dns_seed: false,
                    })
                }
            }
        }
    }

    pub fn plan_udp_slot(
        &mut self,
        ob_name: &str,
        m: &Metadata,
        f_orig: Option<IpAddr>,
        cached_ips: &[IpAddr],
    ) -> PlannedUdpSlot {
        let seq = self.next_seq();
        if !self.per_ob.contains_key(ob_name) {
            if self.per_ob.len() >= MAX_FAKE_REV_OUTBOUNDS {
                evict_oldest_quarter_by(&mut self.per_ob, MAX_FAKE_REV_OUTBOUNDS, |_, v| {
                    v.last_seq.load(Relaxed)
                });
            }
            let ob: Arc<str> = Arc::from(ob_name);
            self.per_ob
                .insert(ob_name.into(), OutboundFakeRev::new(ob, seq));
        }

        if let Some(raw_fip) = f_orig {
            let fip = canon_ip(raw_fip);
            let ob_rev = self.per_ob.get_mut(ob_name).expect("outbound inserted");
            ob_rev.last_seq.store(seq, Relaxed);
            let can_share = if let Some(pe) = ob_rev.shared_ports.get(&m.dst_port) {
                pe.fip == fip
            } else {
                let conflict = m
                    .dst_ip
                    .into_iter()
                    .chain(cached_ips.iter().copied())
                    .any(|rip| {
                        ob_rev
                            .real_endpoints
                            .contains_key(&(canon_ip(rip), m.dst_port))
                    });
                if conflict {
                    false
                } else {
                    if ob_rev.shared_ports.len() >= MAX_FAKE_REV {
                        evict_oldest_quarter_by(&mut ob_rev.shared_ports, MAX_FAKE_REV, |_, v| {
                            v.last_seq.load(Relaxed)
                        });
                    }
                    ob_rev.shared_ports.insert(
                        m.dst_port,
                        SharedFakePortEntry {
                            fip,
                            ips_seeded: AtomicBool::new(false),
                            last_seq: AtomicU64::new(seq),
                        },
                    );
                    true
                }
            };
            if can_share {
                if let Some(pe) = ob_rev.shared_ports.get(&m.dst_port) {
                    pe.last_seq.store(seq, Relaxed);
                }
                if !m.dst_host.is_empty() {
                    let hl = HostLower::from_exact(&m.dst_host);
                    let hs = hl.as_str();
                    if let Some(he) = ob_rev.shared_hosts.get_mut(hs) {
                        he.fip = fip;
                        he.last_seq.store(seq, Relaxed);
                    } else {
                        if ob_rev.shared_hosts.len() >= MAX_FAKE_REV {
                            let active = ob_rev.collect_active_fips();
                            evict_oldest_quarter_by(
                                &mut ob_rev.shared_hosts,
                                MAX_FAKE_REV,
                                |_, v| {
                                    (u8::from(active.contains(&v.fip)), v.last_seq.load(Relaxed))
                                },
                            );
                        }
                        ob_rev.shared_hosts.insert(
                            hs.into(),
                            SharedHostEntry {
                                fip,
                                last_seq: AtomicU64::new(seq),
                            },
                        );
                    }
                }
                let mut seeded_any = false;
                for rip in m.dst_ip.into_iter().chain(cached_ips.iter().copied()) {
                    ob_rev.record_shared_ip_port(rip, m.dst_port, fip, seq);
                    ob_rev.record_shared_ip(rip, fip, seq);
                    seeded_any = true;
                }
                let pe = &ob_rev.shared_ports[&m.dst_port];
                if seeded_any {
                    pe.ips_seeded.store(true, Release);
                }
                let needs_post_dns_seed = !m.dst_host.is_empty() && !pe.ips_seeded.load(Acquire);
                PlannedUdpSlot {
                    slot_key: UdpSlotKey::Shared(ob_rev.ob.clone()),
                    ret_mode: UdpReturnMode::Shared(ob_rev.ob.clone()),
                    needs_post_dns_seed,
                }
            } else {
                PlannedUdpSlot {
                    slot_key: UdpSlotKey::PinnedFake(ob_rev.ob.clone(), fip),
                    ret_mode: UdpReturnMode::PinnedFake(fip),
                    needs_post_dns_seed: false,
                }
            }
        } else {
            if let Some(rip) = m.dst_ip {
                if !m.dst_host.is_empty() {
                    let cip = canon_ip(rip);
                    let hl = HostLower::from_exact(&m.dst_host);
                    let hs = hl.as_str();
                    if let Some(fb) = self.real_host_fb.get(hs) {
                        fb.last_seq.store(seq, Relaxed);
                    } else {
                        if self.real_host_fb.len() >= MAX_FAKE_REV {
                            evict_oldest_quarter_by(
                                &mut self.real_host_fb,
                                MAX_FAKE_REV,
                                |_, v| v.last_seq.load(Relaxed),
                            );
                        }
                        self.real_host_fb.insert(
                            hs.into(),
                            RealHostFbEntry {
                                ip: cip,
                                last_seq: AtomicU64::new(seq),
                            },
                        );
                    }
                }
            }
            let ob_rev = self.per_ob.get_mut(ob_name).expect("outbound inserted");
            ob_rev.last_seq.store(seq, Relaxed);
            if ob_rev.shared_ports.contains_key(&m.dst_port) {
                PlannedUdpSlot {
                    slot_key: UdpSlotKey::RealBypass(ob_rev.ob.clone()),
                    ret_mode: UdpReturnMode::PassThrough,
                    needs_post_dns_seed: false,
                }
            } else {
                if let Some(rip) = m.dst_ip {
                    ob_rev.record_real_endpoint(rip, m.dst_port, seq);
                    ob_rev.mark_real_ip(rip, seq);
                }
                PlannedUdpSlot {
                    slot_key: UdpSlotKey::Shared(ob_rev.ob.clone()),
                    ret_mode: UdpReturnMode::Shared(ob_rev.ob.clone()),
                    needs_post_dns_seed: false,
                }
            }
        }
    }

    pub fn record_cached_ips(&mut self, ob_name: &str, fip: IpAddr, dst_port: u16, ips: &[IpAddr]) {
        if ips.is_empty() {
            return;
        }
        let fip = canon_ip(fip);
        let seq = self.next_seq();
        let Some(ob_rev) = self.per_ob.get_mut(ob_name) else {
            return;
        };
        if !ob_rev
            .shared_ports
            .get(&dst_port)
            .is_some_and(|pe| pe.fip == fip)
        {
            return;
        }
        ob_rev.last_seq.store(seq, Relaxed);
        for &rip in ips {
            ob_rev.record_shared_ip_port(rip, dst_port, fip, seq);
            ob_rev.record_shared_ip(rip, fip, seq);
        }
        if let Some(pe) = ob_rev.shared_ports.get(&dst_port) {
            pe.last_seq.store(seq, Relaxed);
            pe.ips_seeded.store(true, Release);
        }
    }

    pub fn rewrite_reply(&self, src: TargetAddr, mode: &UdpReturnMode) -> TargetAddr {
        match mode {
            UdpReturnMode::PinnedFake(fip) => TargetAddr::Ip(SocketAddr::new(*fip, src.port())),
            UdpReturnMode::PassThrough => match src {
                TargetAddr::Domain(h, p) => TargetAddr::Domain(h, p),
                TargetAddr::Ip(sa) => TargetAddr::Ip(SocketAddr::new(canon_ip(sa.ip()), sa.port())),
            },
            UdpReturnMode::Shared(ob_name) => {
                let ob_rev = self.per_ob.get(ob_name.as_ref());
                match src {
                    TargetAddr::Domain(h, p) => {
                        let hl = HostLower::from_exact(&h);
                        if let Some(he) = ob_rev.and_then(|o| o.shared_hosts.get(hl.as_str())) {
                            TargetAddr::Ip(SocketAddr::new(he.fip, p))
                        } else {
                            TargetAddr::Domain(h, p)
                        }
                    }
                    TargetAddr::Ip(sa) => {
                        let cip = canon_ip(sa.ip());
                        let port = sa.port();
                        if let Some(o) = ob_rev {
                            if let Some(ipe) = o.shared_ip_ports.get(&(cip, port)) {
                                return TargetAddr::Ip(SocketAddr::new(ipe.fip, port));
                            } else if o.real_endpoints.contains_key(&(cip, port)) {
                                return TargetAddr::Ip(SocketAddr::new(cip, port));
                            } else if let Some(pe) = o.shared_ports.get(&port) {
                                return TargetAddr::Ip(SocketAddr::new(pe.fip, port));
                            } else if let Some(SharedIpState::UniqueFake(fip)) =
                                o.shared_ips.get(&cip).map(|e| e.state)
                            {
                                return TargetAddr::Ip(SocketAddr::new(fip, port));
                            }
                        }
                        TargetAddr::Ip(SocketAddr::new(cip, port))
                    }
                }
            }
        }
    }

    pub(crate) fn rewrite_reply_with_lock(
        fk: &SyncRwLock<Self>,
        src: TargetAddr,
        mode: &UdpReturnMode,
    ) -> TargetAddr {
        match mode {
            UdpReturnMode::PinnedFake(fip) => TargetAddr::Ip(SocketAddr::new(*fip, src.port())),
            UdpReturnMode::PassThrough => match src {
                TargetAddr::Domain(h, p) => TargetAddr::Domain(h, p),
                TargetAddr::Ip(sa) => TargetAddr::Ip(SocketAddr::new(canon_ip(sa.ip()), sa.port())),
            },
            UdpReturnMode::Shared(_) => fk.read().rewrite_reply(src, mode),
        }
    }

    #[allow(dead_code)]
    pub fn resolve_tun_src(
        &self,
        src: TargetAddr,
        mode: &UdpReturnMode,
        want_v6: bool,
        fallback_ip: IpAddr,
    ) -> Option<SocketAddr> {
        match self.rewrite_reply(src, mode) {
            TargetAddr::Ip(sa) => {
                let ip = canon_ip(sa.ip());
                (ip.is_ipv6() == want_v6).then(|| SocketAddr::new(ip, sa.port()))
            }
            TargetAddr::Domain(h, p) => {
                let hl = HostLower::from_exact(&h);
                let ip = self
                    .real_host_fb
                    .get(hl.as_str())
                    .map(|fb| fb.ip)
                    .or_else(|| match mode {
                        UdpReturnMode::Shared(ob_name) => self
                            .per_ob
                            .get(ob_name.as_ref())
                            .and_then(|o| o.shared_ports.get(&p))
                            .map(|pe| pe.fip),
                        UdpReturnMode::PinnedFake(fip) => Some(*fip),
                        UdpReturnMode::PassThrough => None,
                    })
                    .unwrap_or(fallback_ip);
                let cip = canon_ip(ip);
                (cip.is_ipv6() == want_v6).then(|| SocketAddr::new(cip, p))
            }
        }
    }

    #[allow(dead_code)]
    pub(crate) fn resolve_tun_src_with_lock(
        fk: &SyncRwLock<Self>,
        src: TargetAddr,
        mode: &UdpReturnMode,
        want_v6: bool,
        fallback_ip: IpAddr,
    ) -> Option<SocketAddr> {
        match mode {
            UdpReturnMode::PinnedFake(fip) => {
                let ip = canon_ip(*fip);
                (ip.is_ipv6() == want_v6).then(|| SocketAddr::new(ip, src.port()))
            }
            UdpReturnMode::PassThrough => match src {
                TargetAddr::Ip(sa) => {
                    let ip = canon_ip(sa.ip());
                    (ip.is_ipv6() == want_v6).then(|| SocketAddr::new(ip, sa.port()))
                }
                TargetAddr::Domain(_, _) => {
                    fk.read().resolve_tun_src(src, mode, want_v6, fallback_ip)
                }
            },
            UdpReturnMode::Shared(_) => fk.read().resolve_tun_src(src, mode, want_v6, fallback_ip),
        }
    }

    #[doc(hidden)]
    pub fn shared_port_count(&self, ob_name: &str) -> usize {
        self.per_ob.get(ob_name).map_or(0, |o| o.shared_ports.len())
    }

    #[doc(hidden)]
    pub fn shared_host_count(&self, ob_name: &str) -> usize {
        self.per_ob.get(ob_name).map_or(0, |o| o.shared_hosts.len())
    }

    #[doc(hidden)]
    pub fn shared_ip_count(&self, ob_name: &str) -> usize {
        self.per_ob.get(ob_name).map_or(0, |o| o.shared_ips.len())
    }

    #[doc(hidden)]
    pub fn real_host_fb_count(&self) -> usize {
        self.real_host_fb.len()
    }
}
