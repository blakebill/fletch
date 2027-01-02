#[cfg(feature = "server")]
use super::server::start_configured_listeners;
#[cfg(feature = "client")]
use super::tun;
#[cfg(feature = "client")]
use std::{future::Future, sync::atomic::AtomicBool};
use {
    super::mixed::{start_mixed_listener, try_resolve_inbound_bind_ips},
    super::tproxy::bind_transparent_listeners,
    crate::{
        config::{ListenerConfig, RawConfig, TunConfig},
        dns::start_dns_listener,
        log_store::LogLevel::Warning,
        tunnel::{InboundRebinder, Tunnel},
    },
    anyhow::{anyhow, Result},
    std::{
        path::PathBuf,
        sync::{
            atomic::{AtomicU32, Ordering::*},
            Arc, Weak,
        },
        time::Duration,
    },
    tokio::{sync::Mutex, time::sleep},
    tokio_util::sync::CancellationToken,
};
type Slot<T> = (CancellationToken, Option<T>);
type MixedSlot = (bool, String, bool, Vec<u16>);
type TransparentSlot = (bool, String, bool, u16, u16);
#[cfg(feature = "client")]
type TunSlot = (TunConfig, bool, u32, CancellationToken, tun::TunHandle);
pub fn should_use_system_tcp(stack: &str) -> bool {
    #[cfg(feature = "client")]
    {
        tun::should_use_system_tcp(stack)
    }
    #[cfg(not(feature = "client"))]
    {
        let _ = stack;
        false
    }
}
async fn pause(ms: u64) {
    sleep(Duration::from_millis(ms)).await;
}
pub async fn bind_mixed_listeners(
    t: &Arc<Tunnel>,
    lan: bool,
    addr: &str,
    v6: bool,
    ports: &[u16],
    c: &CancellationToken,
    ph: &str,
) -> Result<()> {
    let ips = try_resolve_inbound_bind_ips(lan, addr, v6)?;
    for &p in ports {
        for &(ip, req) in &ips {
            let Err(e) = start_mixed_listener((ip, p).into(), t.clone(), c.clone()).await else {
                continue;
            };
            if req {
                c.cancel();
                return Err(e);
            }
            crate::flog_event!(
                Warning,
                "inbound",
                "ipv6_bind_skipped",
                "Optional {ph} ({ip}:{p}): {e:#}"
            );
        }
    }
    Ok(())
}
pub fn tun_same_cfg(a: &TunConfig, a6: bool, b: &TunConfig, b6: bool) -> bool {
    let (mut x, mut y) = (a.clone(), b.clone());
    (x.mtu, y.mtu, x.stack, y.stack) = (0, 0, String::new(), String::new());
    a6 == b6 && should_use_system_tcp(&a.stack) == should_use_system_tcp(&b.stack) && x == y
}
macro_rules! swap_slot {
    ($st:expr, $r:expr, $w:expr, $rel:expr, $rb:expr, |$v:ident, $tok:ident, $ph:ident| $go:expr) => {{
        let (prev, rel, want): (Option<_>, Option<u64>, Option<_>) = ($st.1.clone(), $rel, $w);
        if let Some(ms) = rel {
            $st.0.cancel();
            if ms > 0 {
                pause(ms).await;
            }
        }
        let (next, $ph) = (
            $r.child_token(),
            if prev.is_some() { "rebind" } else { "bind" },
        );
        let res = match &want {
            Some($v) => {
                let $tok = next.clone();
                $go.await.map(|_| ())
            }
            None => Ok(()),
        };
        let Err(e) = res else {
            $st.0.cancel();
            *$st = (next, want);
            return Ok(());
        };
        next.cancel();
        if let Some($v) = prev.as_ref().filter(|_| rel.is_some()) {
            if $rb > 0 {
                pause($rb).await;
            }
            let (rb, $ph) = ($r.child_token(), "rollback");
            let $tok = rb.clone();
            if $go.await.is_ok() {
                $st.0 = rb;
            } else {
                rb.cancel();
                *$st = (rb, None);
            }
        }
        Err(e)
    }};
}

pub struct LiveInboundRebinder {
    tunnel: Weak<Tunnel>,
    #[allow(dead_code)]
    workdir: PathBuf,
    root: CancellationToken,
    manage_tun: bool,
    #[cfg(feature = "client")]
    orphan_checked: AtomicBool,
    pending_tun_mtu: AtomicU32,
    op_lock: Mutex<()>,
    mixed: Mutex<Slot<MixedSlot>>,
    transparent: Mutex<Slot<TransparentSlot>>,
    listeners: Mutex<Slot<(bool, Vec<ListenerConfig>)>>,
    dns: Mutex<Slot<String>>,
    #[cfg(feature = "client")]
    tun: Mutex<Option<TunSlot>>,
}
impl LiveInboundRebinder {
    pub fn new(
        t: &Arc<Tunnel>,
        wd: PathBuf,
        root: CancellationToken,
        manage_tun: bool,
    ) -> Arc<Self> {
        let (m, tr, l, d) = (
            Mutex::new((root.child_token(), None)),
            Mutex::new((root.child_token(), None)),
            Mutex::new((root.child_token(), None)),
            Mutex::new((root.child_token(), None)),
        );
        Arc::new(Self {
            tunnel: Arc::downgrade(t),
            workdir: wd,
            root,
            manage_tun,
            #[cfg(feature = "client")]
            orphan_checked: AtomicBool::new(false),
            pending_tun_mtu: AtomicU32::new(0),
            op_lock: Mutex::new(()),
            mixed: m,
            transparent: tr,
            listeners: l,
            dns: d,
            #[cfg(feature = "client")]
            tun: Mutex::new(None),
        })
    }
    pub async fn bind_initial_mixed(&self, c: &RawConfig) -> Result<()> {
        let ps = Tunnel::listen_ports_from_config(c);
        self.rebind(c.allow_lan, c.bind_address.clone(), c.ipv6, ps)
            .await
    }
    pub async fn bind_initial_transparent(&self, c: &RawConfig) -> Result<()> {
        let _op = self.op_lock.lock().await;
        self.rebind_transparent_locked(
            c.allow_lan,
            c.bind_address.clone(),
            c.ipv6,
            c.redir_port,
            c.tproxy_port,
        )
        .await
    }
    async fn rebind_transparent_locked(
        &self,
        lan: bool,
        addr: String,
        v6: bool,
        redir_port: u16,
        tproxy_port: u16,
    ) -> Result<()> {
        let Some(t) = self.tunnel.upgrade() else {
            return Ok(());
        };
        let want =
            (redir_port > 0 || tproxy_port > 0).then_some((lan, addr, v6, redir_port, tproxy_port));
        let mut st = self.transparent.lock().await;
        if st.1 == want {
            return Ok(());
        }
        let ov = st.1.as_ref().is_some_and(|p| {
            (redir_port > 0 && (p.3 == redir_port || p.4 == redir_port))
                || (tproxy_port > 0 && (p.3 == tproxy_port || p.4 == tproxy_port))
        });
        swap_slot!(st, self.root, want, ov.then_some(25), 15, |s, tok, ph| {
            bind_transparent_listeners(&t, s.0, &s.1, s.2, (s.3, s.4), &tok, ph)
        })
    }
    async fn rebind_locked(
        &self,
        lan: bool,
        addr: String,
        v6: bool,
        ports: Vec<u16>,
    ) -> Result<()> {
        let Some(t) = self.tunnel.upgrade() else {
            return Ok(());
        };
        let mut st = self.mixed.lock().await;
        let ov =
            st.1.as_ref()
                .is_some_and(|p| p.3.iter().any(|x| ports.contains(x)));
        swap_slot!(
            st,
            self.root,
            Some((lan, addr, v6, ports)),
            ov.then_some(25),
            15,
            |s, tok, ph| { bind_mixed_listeners(&t, s.0, &s.1, s.2, &s.3, &tok, ph) }
        )
    }
    async fn sync_listeners_locked(&self, ls: &[ListenerConfig], v6: bool) -> Result<()> {
        #[cfg(not(feature = "server"))]
        {
            let _ = v6;
            if ls.is_empty() {
                return Ok(());
            }
            Err(anyhow!(
                "Server listeners are disabled in this client-only build (rebuild with `--features server`)"
            ))
        }
        #[cfg(feature = "server")]
        {
            let Some(t) = self.tunnel.upgrade() else {
                return Ok(());
            };
            let want = (!ls.is_empty()).then(|| (v6, ls.to_vec()));
            let mut st = self.listeners.lock().await;
            if st.1 == want {
                return Ok(());
            }
            let ov = st
                .1
                .as_ref()
                .is_some_and(|(_, prev)| ls.iter().any(|n| prev.iter().any(|p| p.port == n.port)));
            let wd = self.workdir.clone();
            swap_slot!(
                st,
                self.root,
                want,
                ov.then_some(35),
                20,
                |cfg_pair, tok, _p| {
                    start_configured_listeners(&t, &wd, &cfg_pair.1, cfg_pair.0, &tok)
                }
            )
        }
    }
    pub async fn sync_listeners(&self, ls: &[ListenerConfig], v6: bool) -> Result<()> {
        let _op = self.op_lock.lock().await;
        self.sync_listeners_locked(ls, v6).await
    }
    #[cfg(feature = "client")]
    async fn open_tun(
        &self,
        t: &Arc<Tunnel>,
        c: TunConfig,
        v6: bool,
        routing_mark: u32,
    ) -> Result<TunSlot> {
        let tok = self.root.child_token();
        let auto_mark = if c.auto_route { routing_mark } else { 0 };
        let h = tun::start_tun_with_mark(
            c.clone(),
            v6,
            routing_mark,
            &self.workdir,
            t.clone(),
            tok.clone(),
        )
        .await
        .inspect_err(|_| tok.cancel())?;
        let mut actual = c;
        actual.stack = h.effective_stack().to_string();
        actual.mtu = t.get_tun_mtu();
        Ok((actual, v6, auto_mark, tok, h))
    }
    async fn sync_dns_locked(&self, enable: bool, listen: &str) -> Result<()> {
        let Some(t) = self.tunnel.upgrade() else {
            return Ok(());
        };
        let want = enable
            .then(|| listen.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(a) = &want {
            crate::config::parse_listen_socket_addr(a)
                .map_err(|e| anyhow!("Invalid dns.listen '{a}': {e}"))?;
        }
        let mut st = self.dns.lock().await;
        if st.1 == want {
            return Ok(());
        }
        let rel = Some(if st.1.is_some() && want.is_some() {
            20
        } else {
            0
        });
        swap_slot!(
            st,
            self.root,
            want,
            rel,
            0,
            |a, tok, _p| start_dns_listener(a, t.dns.clone(), tok)
        )
    }
    pub async fn sync_dns(&self, enable: bool, listen: &str) -> Result<()> {
        let _op = self.op_lock.lock().await;
        self.sync_dns_locked(enable, listen).await
    }
    #[cfg(feature = "client")]
    async fn sync_tun_with_opener<F, Fut>(
        &self,
        c: &TunConfig,
        v6: bool,
        next_egress: Option<(u32, &str)>,
        mut opener: F,
    ) -> Result<()>
    where
        F: FnMut(Arc<Tunnel>, TunConfig, bool, u32) -> Fut,
        Fut: Future<Output = Result<TunSlot>>,
    {
        let Some(t) = self.tunnel.upgrade().filter(|_| self.manage_tun) else {
            if let Some((nm, ni)) = next_egress {
                if let Some(t) = self.tunnel.upgrade() {
                    t.egress.set_linux_options(nm, ni);
                } else {
                    crate::egress::set_linux_egress_options(nm, ni);
                }
            }
            return Ok(());
        };
        if self
            .orphan_checked
            .compare_exchange(false, true, AcqRel, Acquire)
            .is_ok()
        {
            tun::win_route::recover_stale_tun_ownership(&self.workdir);
        }
        let mut st = self.tun.lock().await;
        let pend = self.pending_tun_mtu.swap(0, AcqRel);
        if pend != 0 {
            if let Some(s) = st.as_mut() {
                s.0.mtu = pend;
            }
        }
        let prev_egress = t.egress.snapshot();
        let target_mark = next_egress.map_or(prev_egress.routing_mark, |(m, _)| m);
        let auto_mark = if c.auto_route { target_mark } else { 0 };
        if let Some(s) = st.as_mut() {
            if c.enable && s.2 == auto_mark && tun_same_cfg(&s.0, s.1, c, v6) {
                s.0.mtu = crate::config::normalize_tun_mtu(c.mtu);
                if let Some((nm, ni)) = next_egress {
                    t.egress.set_linux_options(nm, ni);
                }
                return Ok(());
            }
        } else if !c.enable {
            if let Some((nm, ni)) = next_egress {
                t.egress.set_linux_options(nm, ni);
            }
            return Ok(());
        }
        let prev_mtu = t.get_tun_mtu();
        let prev = match st.take() {
            Some((oc, o6, o_mark, tok, h)) => {
                tok.cancel();
                h.close().await;
                Some((oc, o6, o_mark))
            }
            None => None,
        };
        if !c.enable {
            if let Some((nm, ni)) = next_egress {
                t.egress.set_linux_options(nm, ni);
            }
            return Ok(());
        }
        if let Some((nm, ni)) = next_egress {
            t.egress.set_linux_options(nm, ni);
        }
        match opener(t.clone(), c.clone(), v6, target_mark).await {
            Ok(s) => {
                *st = Some(s);
                Ok(())
            }
            Err(e) => {
                if next_egress.is_some() {
                    t.egress
                        .set_linux_options(prev_egress.routing_mark, prev_egress.iface_str());
                }
                let restored = if let Some((o, o6, o_mark)) = prev {
                    let restore_mark = if o.auto_route {
                        o_mark
                    } else {
                        prev_egress.routing_mark
                    };
                    opener(t.clone(), o, o6, restore_mark).await.ok()
                } else {
                    None
                };
                if restored.is_none() {
                    t.tun_mtu.store(prev_mtu, Release);
                    t.config.write().tun.mtu = prev_mtu;
                }
                *st = restored;
                Err(e)
            }
        }
    }
    async fn sync_tun_locked(
        &self,
        c: &TunConfig,
        v6: bool,
        next_egress: Option<(u32, &str)>,
    ) -> Result<()> {
        #[cfg(not(feature = "client"))]
        {
            let _ = v6;
            if !c.enable || !self.manage_tun {
                if let Some((nm, ni)) = next_egress {
                    if let Some(t) = self.tunnel.upgrade() {
                        t.egress.set_linux_options(nm, ni);
                    } else {
                        crate::egress::set_linux_egress_options(nm, ni);
                    }
                }
                return Ok(());
            }
            Err(anyhow!(
                "TUN inbound is disabled in this server-only build (rebuild with `--features client`)"
            ))
        }
        #[cfg(feature = "client")]
        {
            self.sync_tun_with_opener(c, v6, next_egress, |t, cfg, v6, mark| async move {
                self.open_tun(&t, cfg, v6, mark).await
            })
            .await
        }
    }
    pub async fn sync_tun(&self, c: &TunConfig, v6: bool) -> Result<()> {
        let _op = self.op_lock.lock().await;
        self.sync_tun_locked(c, v6, None).await
    }
    #[cfg(feature = "client")]
    #[doc(hidden)]
    pub async fn sync_tun_mock_for_test<F>(
        &self,
        c: &TunConfig,
        v6: bool,
        next_egress: Option<(u32, &str)>,
        mut on_open: F,
    ) -> Result<()>
    where
        F: FnMut(&TunConfig, bool, u32) -> Result<()>,
    {
        let _op = self.op_lock.lock().await;
        let root = self.root.clone();
        self.sync_tun_with_opener(c, v6, next_egress, |t, cfg, ipv6, mark| {
            let res = on_open(&cfg, ipv6, mark);
            let root = root.clone();
            async move {
                res?;
                let tok = root.child_token();
                let auto_mark = if cfg.auto_route { mark } else { 0 };
                let h = tun::TunHandle::noop_for_test(t.clone());
                let mut actual = cfg;
                actual.stack = h.effective_stack().to_string();
                actual.mtu = t.get_tun_mtu();
                Ok((actual, ipv6, auto_mark, tok, h))
            }
        })
        .await
    }
    pub async fn shutdown_all(&self) {
        let _op = self.op_lock.lock().await;
        {
            let mut s = self.mixed.lock().await;
            s.0.cancel();
            s.1 = None;
        }
        {
            let mut s = self.transparent.lock().await;
            s.0.cancel();
            s.1 = None;
        }
        {
            let mut s = self.listeners.lock().await;
            s.0.cancel();
            s.1 = None;
        }
        {
            let mut s = self.dns.lock().await;
            s.0.cancel();
            s.1 = None;
        }
        #[cfg(feature = "client")]
        if let Some((_, _, _, tok, h)) = self.tun.lock().await.take() {
            tok.cancel();
            h.close().await;
        }
    }
}
#[async_trait::async_trait]
impl InboundRebinder for LiveInboundRebinder {
    fn manages_tun(&self) -> bool {
        self.manage_tun
    }
    fn sync_tun_mtu(&self, mtu: u32) {
        self.pending_tun_mtu.store(mtu, Release);
        #[cfg(feature = "client")]
        if let Ok(mut g) = self.tun.try_lock() {
            if let Some(s) = g.as_mut() {
                s.0.mtu = mtu;
                let _ = self
                    .pending_tun_mtu
                    .compare_exchange(mtu, 0, AcqRel, Acquire);
            }
        }
    }
    async fn rebind(&self, lan: bool, addr: String, v6: bool, ports: Vec<u16>) -> Result<()> {
        let _op = self.op_lock.lock().await;
        self.rebind_locked(lan, addr, v6, ports).await
    }
    async fn rebind_transparent(
        &self,
        lan: bool,
        addr: String,
        v6: bool,
        redir_port: u16,
        tproxy_port: u16,
    ) -> Result<()> {
        let _op = self.op_lock.lock().await;
        self.rebind_transparent_locked(lan, addr, v6, redir_port, tproxy_port)
            .await
    }
    async fn sync_runtime_services(&self, c: &RawConfig) -> Result<()> {
        let _op = self.op_lock.lock().await;
        let (pm, pt, pl, pd) = (
            self.mixed.lock().await.1.clone(),
            self.transparent.lock().await.1.clone(),
            self.listeners.lock().await.1.clone(),
            self.dns.lock().await.1.clone(),
        );
        let w = (
            c.allow_lan,
            c.bind_address.clone(),
            c.ipv6,
            Tunnel::listen_ports_from_config(c),
        );
        let chg = pm.as_ref() != Some(&w);
        if chg {
            self.rebind_locked(w.0, w.1, w.2, w.3).await?;
        }
        let mut res = self
            .rebind_transparent_locked(
                c.allow_lan,
                c.bind_address.clone(),
                c.ipv6,
                c.redir_port,
                c.tproxy_port,
            )
            .await;
        if res.is_ok() {
            res = self.sync_listeners_locked(&c.listeners, c.ipv6).await;
            if res.is_ok() {
                res = self.sync_dns_locked(c.dns.enable, &c.dns.listen).await;
                if res.is_ok() {
                    res = self
                        .sync_tun_locked(&c.tun, c.ipv6, Some((c.routing_mark, &c.interface_name)))
                        .await;
                    if res.is_err() {
                        let _ = self
                            .sync_dns_locked(pd.is_some(), pd.as_deref().unwrap_or(""))
                            .await;
                    }
                }
                if res.is_err() {
                    let (pv6, pls) = pl.clone().unwrap_or((false, Vec::new()));
                    let _ = self.sync_listeners_locked(&pls, pv6).await;
                }
            }
            if res.is_err() {
                if let Some((pl_lan, pl_addr, pl_v6, pl_r, pl_t)) = pt.clone() {
                    let _ = self
                        .rebind_transparent_locked(pl_lan, pl_addr, pl_v6, pl_r, pl_t)
                        .await;
                } else {
                    let _ = self
                        .rebind_transparent_locked(false, String::new(), false, 0, 0)
                        .await;
                }
            }
        }
        if res.is_err() && chg {
            for ms in [25, 50].into_iter().filter(|_| pm.is_some()) {
                pause(ms).await;
                let (l, a, v6, ps) = pm.as_ref().unwrap();
                if self
                    .rebind_locked(*l, a.clone(), *v6, ps.clone())
                    .await
                    .is_ok()
                {
                    return res;
                }
            }
            let mut s = self.mixed.lock().await;
            s.0.cancel();
            *s = (self.root.child_token(), None);
        }
        res
    }
}
