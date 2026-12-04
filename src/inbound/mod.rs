pub mod mixed;
pub mod tun;

use crate::config::{RawConfig, TunConfig};
use crate::dns::start_dns_listener;
use crate::inbound::mixed::{resolve_inbound_bind_ips, start_mixed_listener};
use crate::inbound::tun::{start_tun, TunHandle};
use crate::log_store::LogLevel;
use crate::tunnel::{InboundRebinder, Tunnel};
use anyhow::Result;
use std::{net::SocketAddr, path::PathBuf, sync::{Arc, Weak}, time::Duration};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

/// Binds every mixed port; a required bind failure cancels `cancel` so nothing stays half-bound.
pub async fn bind_mixed_listeners(
    tunnel: &Arc<Tunnel>, allow_lan: bool, bind_address: &str, ipv6: bool,
    ports: &[u16], cancel: &CancellationToken, phase: &str,
) -> Result<()> {
    let bind_ips = resolve_inbound_bind_ips(allow_lan, bind_address, ipv6);
    for &port in ports {
        for &(ip, required) in &bind_ips {
            if let Err(err) = start_mixed_listener(SocketAddr::new(ip, port), tunnel.clone(), cancel.clone()).await {
                if required { cancel.cancel(); return Err(err); }
                crate::flog_event!(
                    LogLevel::Warning, "inbound", "ipv6_bind_skipped",
                    "Optional dual-stack listener {phase} failed ({ip}:{port}): {err:#}"
                );
            }
        }
    }
    Ok(())
}

#[derive(Clone, PartialEq, Eq)]
struct MixedSpec { allow_lan: bool, bind_address: String, ipv6: bool, ports: Vec<u16> }
struct MixedSlot { cancel: CancellationToken, spec: Option<MixedSpec> }
struct DnsSlot { cancel: CancellationToken, listen: Option<String> }
struct TunSlot { cfg: TunConfig, ipv6: bool, cancel: CancellationToken, handle: TunHandle }

/// MTU is hot-applied in place, so it is ignored when deciding whether TUN needs restart.
fn tun_same_restart_cfg(a: &TunConfig, a_v6: bool, b: &TunConfig, b_v6: bool) -> bool {
    if a_v6 != b_v6 { return false; }
    let (mut x, mut y) = (a.clone(), b.clone());
    (x.mtu, y.mtu) = (0, 0);
    x == y
}

/// Owns Mixed / DNS / TUN listener lifetimes so `PUT /configs` can swap them atomically, rolling back on failure.
pub struct LiveInboundRebinder {
    tunnel: Weak<Tunnel>, workdir: PathBuf, root: CancellationToken, manage_tun: bool,
    mixed: Mutex<MixedSlot>,
    dns: Mutex<DnsSlot>,
    tun: Mutex<Option<TunSlot>>,
}

impl LiveInboundRebinder {
    pub fn new(tunnel: &Arc<Tunnel>, workdir: PathBuf, root: CancellationToken, manage_tun: bool) -> Arc<Self> {
        Arc::new(Self {
            tunnel: Arc::downgrade(tunnel), workdir, manage_tun, tun: Mutex::new(None),
            mixed: Mutex::new(MixedSlot { cancel: root.child_token(), spec: None }),
            dns: Mutex::new(DnsSlot { cancel: root.child_token(), listen: None }),
            root,
        })
    }

    pub async fn bind_initial_mixed(&self, cfg: &RawConfig) -> Result<()> {
        self.rebind(cfg.allow_lan, cfg.bind_address.clone(), cfg.ipv6, Tunnel::listen_ports_from_config(cfg)).await
    }

    async fn rollback_mixed(&self, prev: Option<MixedSpec>) {
        if let Some(pm) = prev {
            for delay in [25u64, 50] {
                tokio::time::sleep(Duration::from_millis(delay)).await;
                if self.rebind(pm.allow_lan, pm.bind_address.clone(), pm.ipv6, pm.ports.clone()).await.is_ok() {
                    return;
                }
            }
        } else {
            let mut st = self.mixed.lock().await;
            st.cancel.cancel();
            *st = MixedSlot { cancel: self.root.child_token(), spec: None };
        }
    }

    pub async fn sync_dns(&self, enable: bool, listen: &str) -> Result<()> {
        let Some(tunnel) = self.tunnel.upgrade() else { return Ok(()) };
        let want = enable.then(|| listen.trim()).filter(|s| !s.is_empty()).map(str::to_string);
        let mut st = self.dns.lock().await;
        if st.listen == want { return Ok(()); }
        st.cancel.cancel();
        if st.listen.is_some() { tokio::time::sleep(Duration::from_millis(20)).await; }
        let next = self.root.child_token();
        if let Some(addr) = &want {
            if let Err(err) = start_dns_listener(addr, tunnel.dns.clone(), next.clone()).await {
                if let Some(old) = &st.listen {
                    let rb = self.root.child_token();
                    if start_dns_listener(old, tunnel.dns.clone(), rb.clone()).await.is_ok() { st.cancel = rb; }
                }
                return Err(err);
            }
        }
        *st = DnsSlot { cancel: next, listen: want };
        Ok(())
    }

    pub async fn sync_tun(&self, cfg: &TunConfig, ipv6: bool) -> Result<()> {
        let Some(tunnel) = self.tunnel.upgrade().filter(|_| self.manage_tun) else { return Ok(()) };
        let mut st = self.tun.lock().await;
        if let Some(cur) = st.as_ref() {
            if cfg.enable && tun_same_restart_cfg(&cur.cfg, cur.ipv6, cfg, ipv6) { return Ok(()); }
        } else if !cfg.enable {
            return Ok(());
        }
        let prev_cfg = if let Some(old) = st.take() {
            old.cancel.cancel();
            old.handle.close().await;
            Some((old.cfg, old.ipv6))
        } else {
            None
        };
        if !cfg.enable { return Ok(()); }
        let next = self.root.child_token();
        match start_tun(cfg.clone(), ipv6, &self.workdir, tunnel.clone(), next.clone()).await {
            Ok(handle) => { *st = Some(TunSlot { cfg: cfg.clone(), ipv6, cancel: next, handle }); Ok(()) }
            Err(err) => {
                if let Some((old_cfg, old_v6)) = prev_cfg {
                    let rb = self.root.child_token();
                    if let Ok(handle) = start_tun(old_cfg.clone(), old_v6, &self.workdir, tunnel, rb.clone()).await {
                        *st = Some(TunSlot { cfg: old_cfg, ipv6: old_v6, cancel: rb, handle });
                    }
                }
                Err(err)
            }
        }
    }

    pub async fn shutdown_all(&self) {
        self.mixed.lock().await.cancel.cancel();
        self.dns.lock().await.cancel.cancel();
        if let Some(old) = self.tun.lock().await.take() { old.cancel.cancel(); old.handle.close().await; }
    }
}

#[async_trait::async_trait]
impl InboundRebinder for LiveInboundRebinder {
    /// Disjoint ports bind first (old keeps serving); overlapping ports release old first and restore it on failure.
    async fn rebind(&self, allow_lan: bool, bind_address: String, ipv6: bool, ports: Vec<u16>) -> Result<()> {
        let Some(tunnel) = self.tunnel.upgrade() else { return Ok(()) };
        let mut st = self.mixed.lock().await;
        let prev = st.spec.clone();
        let overlap = prev.as_ref().is_some_and(|p| p.ports.iter().any(|x| ports.contains(x)));
        if overlap { st.cancel.cancel(); tokio::time::sleep(Duration::from_millis(25)).await; }
        let next = self.root.child_token();
        let phase = if prev.is_some() { "rebind" } else { "bind" };
        if let Err(err) = bind_mixed_listeners(&tunnel, allow_lan, &bind_address, ipv6, &ports, &next, phase).await {
            if let Some(p) = prev.filter(|_| overlap) {
                tokio::time::sleep(Duration::from_millis(15)).await;
                let rb = self.root.child_token();
                if bind_mixed_listeners(&tunnel, p.allow_lan, &p.bind_address, p.ipv6, &p.ports, &rb, "rollback").await.is_ok() {
                    st.cancel = rb;
                }
            }
            return Err(err);
        }
        st.cancel.cancel();
        *st = MixedSlot { cancel: next, spec: Some(MixedSpec { allow_lan, bind_address, ipv6, ports }) };
        Ok(())
    }

    async fn sync_runtime_services(&self, cfg: &RawConfig) -> Result<()> {
        let prev_mixed = self.mixed.lock().await.spec.clone();
        let prev_dns = self.dns.lock().await.listen.clone();
        let want_mixed = MixedSpec {
            allow_lan: cfg.allow_lan, bind_address: cfg.bind_address.clone(),
            ipv6: cfg.ipv6, ports: Tunnel::listen_ports_from_config(cfg),
        };
        let mixed_changed = prev_mixed.as_ref() != Some(&want_mixed);
        if mixed_changed {
            self.rebind(want_mixed.allow_lan, want_mixed.bind_address, want_mixed.ipv6, want_mixed.ports).await?;
        }
        if let Err(err) = self.sync_dns(cfg.dns.enable, &cfg.dns.listen).await {
            if mixed_changed { self.rollback_mixed(prev_mixed).await; }
            return Err(err);
        }
        if let Err(err) = self.sync_tun(&cfg.tun, cfg.ipv6).await {
            let _ = self.sync_dns(prev_dns.is_some(), prev_dns.as_deref().unwrap_or("")).await;
            if mixed_changed { self.rollback_mixed(prev_mixed).await; }
            return Err(err);
        }
        Ok(())
    }
}
