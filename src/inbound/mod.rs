pub mod mixed;
pub mod tun;
use {
    crate::{
        config::{RawConfig, TunConfig},
        dns::start_dns_listener,
        log_store::LogLevel::Warning,
        tunnel::{InboundRebinder, Tunnel},
    },
    anyhow::{anyhow, Result},
    mixed::{resolve_inbound_bind_ips, start_mixed_listener},
    std::{
        net::SocketAddr,
        path::PathBuf,
        sync::{Arc, Weak},
        time::Duration,
    },
    tokio::{sync::Mutex, time::sleep},
    tokio_util::sync::CancellationToken,
};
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
        let (m, d) = (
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
            dns: d,
            tun: Mutex::new(None),
        })
    }
    pub async fn bind_initial_mixed(&self, c: &RawConfig) -> Result<()> {
        let ps = Tunnel::listen_ports_from_config(c);
        self.rebind(c.allow_lan, c.bind_address.clone(), c.ipv6, ps)
            .await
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
        let (pm, pd) = (
            self.mixed.lock().await.1.clone(),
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
        let mut res = self.sync_dns(c.dns.enable, &c.dns.listen).await;
        if res.is_ok() {
            res = self.sync_tun(&c.tun, c.ipv6).await;
            if res.is_err() {
                let _ = self
                    .sync_dns(pd.is_some(), pd.as_deref().unwrap_or(""))
                    .await;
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
