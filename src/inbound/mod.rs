pub mod mixed;
pub mod server;
pub mod tun;
use {
    crate::{
        common::{Metadata, TargetAddr},
        config::{ListenerConfig, RawConfig, TunConfig},
        dns::start_dns_listener,
        log_store::LogLevel::Warning,
        proxy::{OutboundHandler, PacketRelay},
        tunnel::{ActiveConnection, InboundRebinder, Tunnel},
    },
    anyhow::{anyhow, Result},
    mixed::{resolve_inbound_bind_ips, start_mixed_listener},
    server::start_configured_listeners,
    std::{
        collections::HashMap,
        future::Future,
        net::SocketAddr,
        path::PathBuf,
        sync::{
            atomic::{AtomicBool, Ordering::*},
            Arc, Weak,
        },
        time::Duration,
    },
    tokio::{
        sync::{Mutex, Notify},
        task::JoinHandle,
        time::sleep,
    },
    tokio_util::sync::CancellationToken,
};
const MAX_UDP_RELAYS: usize = 16;
type UdpRelaySlot = (Arc<dyn PacketRelay>, Arc<ActiveConnection>, Arc<AtomicBool>);

pub(crate) struct UdpRelayPool {
    pub(crate) tun: Arc<Tunnel>,
    pub(crate) cancel: CancellationToken,
    relays: HashMap<String, UdpRelaySlot>,
    tasks: Vec<JoinHandle<()>>,
}

impl UdpRelayPool {
    pub(crate) fn new(tun: Arc<Tunnel>, cancel: CancellationToken) -> Self {
        Self {
            tun,
            cancel,
            relays: HashMap::new(),
            tasks: Vec::new(),
        }
    }

    pub(crate) fn sweep_dead(&mut self) {
        let conns = &self.tun.connections;
        self.relays.retain(|_, (_, act, dead)| {
            let alive = !dead.load(Acquire) && !act.stats.cancel.is_cancelled();
            if !alive {
                conns.unregister(act.id);
            }
            alive
        });
        self.tasks.retain(|t| !t.is_finished());
    }

    pub(crate) async fn get_or_dial<F, Fut>(
        &mut self,
        ob: Arc<dyn OutboundHandler>,
        rt: String,
        rp: String,
        meta: &Metadata,
        on_dead: Option<Arc<Notify>>,
        on_rx: F,
    ) -> Result<Option<(String, Arc<dyn PacketRelay>, Arc<ActiveConnection>)>>
    where
        F: Fn(TargetAddr, Vec<u8>) -> Fut + Send + 'static,
        Fut: Future<Output = bool> + Send + 'static,
    {
        let name = ob.name().to_string();
        self.sweep_dead();
        if let Some((r, a, _)) = self.relays.get(&name) {
            return Ok(Some((name, r.clone(), a.clone())));
        }
        if self.relays.len() >= MAX_UDP_RELAYS {
            return Ok(None);
        }
        let dialed = ob.dial_udp(meta).await?;
        let act = self.tun.connections.register(meta, rt, rp, dialed.chain);
        let dead = Arc::new(AtomicBool::new(false));
        let relay = dialed.conn;
        self.relays
            .insert(name.clone(), (relay.clone(), act.clone(), dead.clone()));
        let (rr, ar, tun, ac, dflag) = (
            relay.clone(),
            act.clone(),
            self.tun.clone(),
            self.cancel.clone(),
            dead,
        );
        self.tasks.push(tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let res = tokio::select! {
                    biased;
                    _ = ac.cancelled() => break,
                    _ = ar.stats.cancel.cancelled() => break,
                    r = rr.recv_from(&mut buf) => r,
                };
                let Ok((n, src)) = res else { break };
                if !on_rx(src, buf[..n].to_vec()).await {
                    break;
                }
                ar.stats.download.fetch_add(n as u64, Relaxed);
                tun.connections.traffic.add_download(n as u64);
            }
            dflag.store(true, Release);
            if let Some(n) = on_dead {
                n.notify_one();
            }
        }));
        Ok(Some((name, relay, act)))
    }

    pub(crate) async fn send_payload(
        &mut self,
        name: &str,
        relay: &Arc<dyn PacketRelay>,
        act: &Arc<ActiveConnection>,
        target: &TargetAddr,
        data: &[u8],
    ) -> Result<()> {
        match relay.send_to(data, target).await {
            Ok(n) => {
                act.stats.upload.fetch_add(n as u64, Relaxed);
                self.tun.connections.traffic.add_upload(n as u64);
                Ok(())
            }
            Err(e) => {
                if let Some((_, a, d)) = self.relays.remove(name) {
                    d.store(true, Release);
                    a.stats.cancel.cancel();
                }
                self.tun.connections.unregister(act.id);
                Err(e)
            }
        }
    }

    pub(crate) fn teardown(&mut self) {
        self.cancel.cancel();
        for t in self.tasks.drain(..) {
            t.abort();
        }
        for (_, (_, a, _)) in self.relays.drain() {
            self.tun.connections.unregister(a.id);
        }
    }
}

impl Drop for UdpRelayPool {
    fn drop(&mut self) {
        self.teardown();
    }
}
type Slot<T> = (CancellationToken, Option<T>);
type TunSlot = (TunConfig, bool, CancellationToken, tun::TunHandle);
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
    let ips = resolve_inbound_bind_ips(lan, addr, v6);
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
fn tun_same_cfg(a: &TunConfig, a6: bool, b: &TunConfig, b6: bool) -> bool {
    let (mut x, mut y) = (a.clone(), b.clone());
    (x.mtu, y.mtu, x.stack, y.stack) = (0, 0, String::new(), String::new());
    a6 == b6
        && tun::should_use_system_tcp(&a.stack) == tun::should_use_system_tcp(&b.stack)
        && x == y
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
    workdir: PathBuf,
    root: CancellationToken,
    manage_tun: bool,
    op_lock: Mutex<()>,
    mixed: Mutex<Slot<(bool, String, bool, Vec<u16>)>>,
    listeners: Mutex<Slot<(bool, Vec<ListenerConfig>)>>,
    dns: Mutex<Slot<String>>,
    tun: Mutex<Option<TunSlot>>,
}
impl LiveInboundRebinder {
    pub fn new(
        t: &Arc<Tunnel>,
        wd: PathBuf,
        root: CancellationToken,
        manage_tun: bool,
    ) -> Arc<Self> {
        let (m, l, d) = (
            Mutex::new((root.child_token(), None)),
            Mutex::new((root.child_token(), None)),
            Mutex::new((root.child_token(), None)),
        );
        Arc::new(Self {
            tunnel: Arc::downgrade(t),
            workdir: wd,
            root,
            manage_tun,
            op_lock: Mutex::new(()),
            mixed: m,
            listeners: l,
            dns: d,
            tun: Mutex::new(None),
        })
    }
    pub async fn bind_initial_mixed(&self, c: &RawConfig) -> Result<()> {
        let ps = Tunnel::listen_ports_from_config(c);
        self.rebind(c.allow_lan, c.bind_address.clone(), c.ipv6, ps)
            .await
    }
    pub async fn sync_listeners(&self, ls: &[ListenerConfig], v6: bool) -> Result<()> {
        let Some(t) = self.tunnel.upgrade() else {
            return Ok(());
        };
        let want = (!ls.is_empty()).then(|| (v6, ls.to_vec()));
        let mut st = self.listeners.lock().await;
        if st.1 == want {
            return Ok(());
        }
        let ov =
            st.1.as_ref()
                .is_some_and(|(_, prev)| ls.iter().any(|n| prev.iter().any(|p| p.port == n.port)));
        let wd = self.workdir.clone();
        swap_slot!(
            st,
            self.root,
            want,
            Some(if ov { 35 } else { 0 }),
            20,
            |cfg_pair, tok, _p| {
                start_configured_listeners(&t, &wd, &cfg_pair.1, cfg_pair.0, &tok)
            }
        )
    }
    async fn open_tun(&self, t: &Arc<Tunnel>, c: TunConfig, v6: bool) -> Result<TunSlot> {
        let tok = self.root.child_token();
        let h = tun::start_tun(c.clone(), v6, &self.workdir, t.clone(), tok.clone())
            .await
            .inspect_err(|_| tok.cancel())?;
        Ok((c, v6, tok, h))
    }
    pub async fn sync_dns(&self, enable: bool, listen: &str) -> Result<()> {
        let Some(t) = self.tunnel.upgrade() else {
            return Ok(());
        };
        let want = enable
            .then(|| listen.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(a) = &want {
            let n = if a.starts_with(':') {
                format!("0.0.0.0{a}")
            } else {
                a.clone()
            };
            n.parse::<SocketAddr>()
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
    pub async fn sync_tun(&self, c: &TunConfig, v6: bool) -> Result<()> {
        let Some(t) = self.tunnel.upgrade().filter(|_| self.manage_tun) else {
            return Ok(());
        };
        let mut st = self.tun.lock().await;
        if st
            .as_ref()
            .map_or(!c.enable, |s| c.enable && tun_same_cfg(&s.0, s.1, c, v6))
        {
            return Ok(());
        }
        let prev = match st.take() {
            Some((oc, o6, tok, h)) => {
                tok.cancel();
                h.close().await;
                Some((oc, o6))
            }
            None => None,
        };
        if !c.enable {
            return Ok(());
        }
        match self.open_tun(&t, c.clone(), v6).await {
            Ok(s) => {
                *st = Some(s);
                Ok(())
            }
            Err(e) => {
                if let Some((o, o6)) = prev {
                    *st = self.open_tun(&t, o, o6).await.ok();
                }
                Err(e)
            }
        }
    }
    pub async fn shutdown_all(&self) {
        let _op = self.op_lock.lock().await;
        {
            let mut s = self.mixed.lock().await;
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
        if let Some((_, _, tok, h)) = self.tun.lock().await.take() {
            tok.cancel();
            h.close().await;
        }
    }
}
#[async_trait::async_trait]
impl InboundRebinder for LiveInboundRebinder {
    async fn rebind(&self, lan: bool, addr: String, v6: bool, ports: Vec<u16>) -> Result<()> {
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
    async fn sync_runtime_services(&self, c: &RawConfig) -> Result<()> {
        let _op = self.op_lock.lock().await;
        let (pm, pl, pd) = (
            self.mixed.lock().await.1.clone(),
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
            self.rebind(w.0, w.1, w.2, w.3).await?;
        }
        let mut res = self.sync_listeners(&c.listeners, c.ipv6).await;
        if res.is_ok() {
            res = self.sync_dns(c.dns.enable, &c.dns.listen).await;
            if res.is_ok() {
                res = self.sync_tun(&c.tun, c.ipv6).await;
                if res.is_err() {
                    let _ = self
                        .sync_dns(pd.is_some(), pd.as_deref().unwrap_or(""))
                        .await;
                }
            }
            if res.is_err() {
                let (pv6, pls) = pl.clone().unwrap_or((false, Vec::new()));
                let _ = self.sync_listeners(&pls, pv6).await;
            }
        }
        if res.is_err() && chg {
            for ms in [25, 50].into_iter().filter(|_| pm.is_some()) {
                pause(ms).await;
                let (l, a, v6, ps) = pm.as_ref().unwrap();
                if self.rebind(*l, a.clone(), *v6, ps.clone()).await.is_ok() {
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
