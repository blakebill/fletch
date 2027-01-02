pub mod anytls;
pub mod halo;
pub mod hysteria2;
pub mod shadowsocks;
pub mod trojan;
pub mod tuic;
pub mod vless;
pub mod vmess;

use super::{
    inbound_mono_ms, FastDispatchOutcome, PreRoutedUdp, UdpRelayPool, UdpRelayPoolHandle,
    UdpRxHandler,
};
use crate::{
    common::{
        stream::{tune_quic_udp_socket, tune_tcp_stream, tune_udp_socket, BoxedStream},
        udp_frame::{
            encode_anytls_uot_frame, encode_trojan_udp_frame, encode_vless_udp_frame,
            parse_anytls_uot_frame, parse_trojan_udp_frame, parse_vless_udp_frame, FrameParse,
            UDP_STREAM_READ_CHUNK, UDP_STREAM_WRITE_BATCH_BYTES, UDP_STREAM_WRITE_BATCH_PKTS,
        },
        Metadata, Network, TargetAddr,
    },
    config::ListenerConfig,
    inbound::{
        mixed::{start_mixed_listener_with_opts, MixedListenerOptions},
        tproxy::{start_redir_listener, start_tproxy_listener, TproxyListenerOptions},
    },
    klog_debug, klog_warn,
    log_store::LogLevel::{Info, Warning},
    proxy::outbound::SalamanderUdpSocket,
    transport::{
        h2::{accept_h2_connection, accept_http_obfs, accept_http_upgrade},
        tls::{
            accept_tls, build_quic_rustls_server_config, build_rustls_server_config,
            ServerTlsOptions,
        },
        ws::accept_ws,
    },
    tunnel::Tunnel,
};
use anyhow::{anyhow, bail, Context, Result};
use bytes::{Buf, BytesMut};
use quinn::{crypto::rustls::QuicServerConfig, Endpoint, EndpointConfig, ServerConfig};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, Notify, Semaphore},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub(crate) const HS_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_SERVER_TCP_CONNS: usize = 4096;
const MAX_SERVER_QUIC_CONNS: usize = 2048;

pub(crate) fn resolve_listener_bind_ips(listen: &str, ipv6: bool) -> Result<Vec<(IpAddr, bool)>> {
    match crate::config::parse_bind_ip_address(listen)? {
        None => {
            if ipv6 {
                Ok(vec![
                    (IpAddr::V4(Ipv4Addr::UNSPECIFIED), true),
                    (IpAddr::V6(Ipv6Addr::UNSPECIFIED), false),
                ])
            } else {
                Ok(vec![(IpAddr::V4(Ipv4Addr::UNSPECIFIED), true)])
            }
        }
        Some(ip) => Ok(vec![(ip, true)]),
    }
}

pub(crate) fn bind_server_tcp(addr: SocketAddr) -> Result<TcpListener> {
    let dom = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(dom, Type::STREAM, Some(Protocol::TCP))
        .with_context(|| format!("tcp {addr}"))?;
    if addr.is_ipv6() {
        let _ = sock.set_only_v6(true);
    }
    #[cfg(not(windows))]
    let _ = sock.set_reuse_address(true);
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())
        .with_context(|| format!("bind tcp {addr}"))?;
    sock.listen(1024)
        .with_context(|| format!("listen tcp {addr}"))?;
    TcpListener::from_std(sock.into()).with_context(|| format!("adopt tcp {addr}"))
}

pub(crate) fn bind_server_udp(addr: SocketAddr, buf_4m: bool) -> Result<std::net::UdpSocket> {
    let dom = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(dom, Type::DGRAM, Some(Protocol::UDP))
        .with_context(|| format!("udp {addr}"))?;
    if addr.is_ipv6() {
        let _ = sock.set_only_v6(true);
    }
    #[cfg(not(windows))]
    let _ = sock.set_reuse_address(true);
    if buf_4m {
        tune_quic_udp_socket(&sock);
    } else {
        tune_udp_socket(&sock);
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        crate::dns::disable_udp_connreset_raw(sock.as_raw_socket() as usize);
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())
        .with_context(|| format!("bind udp {addr}"))?;
    Ok(sock.into())
}

fn listener_tls_options(
    cfg: &ListenerConfig,
    workdir: &Path,
    default_alpn: &[&str],
) -> ServerTlsOptions {
    let mut alpn = cfg.alpn.clone().unwrap_or_default();
    if alpn.is_empty() {
        alpn = default_alpn.iter().map(|s| (*s).to_string()).collect();
    }
    ServerTlsOptions {
        cert: cfg.certificate.clone(),
        key: cfg.private_key.clone(),
        self_signed: cfg.self_signed.unwrap_or(false),
        sni_hint: cfg.effective_sni(),
        alpn,
        workdir: workdir.to_path_buf(),
        reload_interval_secs: 5,
    }
}

pub(crate) fn build_listener_tls(
    cfg: &ListenerConfig,
    workdir: &Path,
    default_alpn: &[&str],
) -> Result<Arc<rustls::ServerConfig>> {
    build_rustls_server_config(&listener_tls_options(cfg, workdir, default_alpn))
}

pub(crate) fn build_quic_listener_tls(
    cfg: &ListenerConfig,
    workdir: &Path,
    default_alpn: &[&str],
) -> Result<Arc<rustls::ServerConfig>> {
    build_quic_rustls_server_config(&listener_tls_options(cfg, workdir, default_alpn))
}

pub(crate) fn make_server_meta(
    net: Network,
    proto: &str,
    l: &ListenerConfig,
    peer: SocketAddr,
    user: Option<String>,
    tgt: TargetAddr,
) -> Metadata {
    let mut m = Metadata::from_target(net, proto, Some(peer), tgt);
    m.inbound_name = l.name.clone();
    m.inbound_port = l.port;
    m.inbound_user = user;
    m.special_proxy = l.proxy.clone();
    m.block_private_egress = l.effective_block_private_egress();
    m
}

pub(crate) fn parse_listener_fallback(raw: Option<&str>) -> Result<Option<TargetAddr>> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if let Ok(port) = s.parse::<u16>() {
                Ok(TargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], port))))
            } else {
                TargetAddr::parse_host_port(s)
            }
        })
        .transpose()
}

pub(crate) fn collect_listener_passwords(
    cfg: &ListenerConfig,
    proto: &str,
) -> Result<Vec<(String, String, bool)>> {
    let mut out = Vec::new();
    if let Some(pw) = cfg.password.as_deref().filter(|s| !s.is_empty()) {
        out.push((
            cfg.username.clone().unwrap_or_else(|| "default".into()),
            pw.to_string(),
            false,
        ));
    }
    for u in &cfg.users {
        if u.password.is_empty() {
            continue;
        }
        let explicit = !u.username.is_empty();
        let label = if explicit {
            u.username.clone()
        } else {
            "user".into()
        };
        out.push((label, u.password.clone(), explicit));
    }
    if out.is_empty() {
        bail!("{proto} listener '{}' has no passwords", cfg.name);
    }
    Ok(out)
}

pub(crate) struct ListenerUuidEntry {
    pub name: String,
    pub uuid: [u8; 16],
    pub password: String,
    pub flow: Option<String>,
}

pub(crate) fn collect_listener_uuids(
    cfg: &ListenerConfig,
    proto: &str,
    allow_username_as_uuid: bool,
) -> Result<Vec<ListenerUuidEntry>> {
    let mut out = Vec::new();
    if let Some(u) = cfg.uuid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let id = Uuid::parse_str(u)?;
        out.push(ListenerUuidEntry {
            name: cfg.username.clone().unwrap_or_else(|| u.to_string()),
            uuid: *id.as_bytes(),
            password: cfg.password.clone().unwrap_or_default(),
            flow: cfg.flow.clone(),
        });
    }
    for u in &cfg.users {
        let raw = if !u.uuid.trim().is_empty() {
            u.uuid.trim()
        } else if allow_username_as_uuid {
            u.username.trim()
        } else {
            u.password.trim()
        };
        if raw.is_empty() {
            continue;
        }
        let id = Uuid::parse_str(raw)?;
        let name = if u.username.trim().is_empty() {
            raw.to_string()
        } else {
            u.username.clone()
        };
        out.push(ListenerUuidEntry {
            name,
            uuid: *id.as_bytes(),
            password: u.password.clone(),
            flow: u.flow.clone(),
        });
    }
    if out.is_empty() {
        bail!("{proto} listener '{}' has no UUIDs", cfg.name);
    }
    Ok(out)
}

fn effective_ws_path(cfg: &ListenerConfig) -> (String, String, usize) {
    if let Some(w) = &cfg.ws_opts {
        let p = if w.path.trim().is_empty() {
            cfg.ws_path.clone().unwrap_or_else(|| "/".into())
        } else {
            w.path.clone()
        };
        (p, w.early_data_header_name.clone(), w.max_early_data)
    } else {
        (
            cfg.ws_path.clone().unwrap_or_else(|| "/".into()),
            String::new(),
            0,
        )
    }
}

fn effective_h2_path(cfg: &ListenerConfig) -> String {
    cfg.h2_opts
        .as_ref()
        .map(|h| h.path.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("/")
        .to_string()
}

fn effective_grpc_service(cfg: &ListenerConfig) -> String {
    cfg.grpc_opts
        .as_ref()
        .map(|g| g.grpc_service_name.trim())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            cfg.grpc_service_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("GunService")
        .to_string()
}

fn effective_http_upgrade_path(cfg: &ListenerConfig) -> String {
    cfg.ws_opts
        .as_ref()
        .map(|w| w.path.trim())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            cfg.http_opts
                .as_ref()
                .and_then(|h| h.path.first())
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            cfg.ws_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("/")
        .to_string()
}

#[derive(Clone)]
pub(crate) struct StreamAcceptConfig {
    pub network: String,
    pub tls: Option<Arc<rustls::ServerConfig>>,
    pub ws_path: String,
    pub ws_ed_header: String,
    pub ws_max_ed: usize,
    pub h2_path: String,
    pub grpc_service: String,
    pub http_upgrade_path: String,
}

impl StreamAcceptConfig {
    pub(crate) fn without_tls(cfg: &ListenerConfig) -> Self {
        let (ws_path, ws_ed_header, ws_max_ed) = effective_ws_path(cfg);
        Self {
            network: cfg.effective_network().trim().to_ascii_lowercase(),
            tls: None,
            ws_path,
            ws_ed_header,
            ws_max_ed,
            h2_path: effective_h2_path(cfg),
            grpc_service: effective_grpc_service(cfg),
            http_upgrade_path: effective_http_upgrade_path(cfg),
        }
    }

    pub(crate) fn from_listener(
        cfg: &ListenerConfig,
        workdir: &Path,
        default_tls: bool,
    ) -> Result<Self> {
        let mut me = Self::without_tls(cfg);
        let use_tls = cfg.tls.unwrap_or(default_tls) || cfg.tls_configured();
        if use_tls {
            let def_alpn: &[&str] = match me.network.as_str() {
                "h2" | "grpc" => &["h2"],
                "ws" | "httpupgrade" => &["http/1.1"],
                _ => &["h2", "http/1.1"],
            };
            me.tls = Some(build_listener_tls(cfg, workdir, def_alpn)?);
        }
        Ok(me)
    }
}

pub(crate) async fn accept_post_tls_network<F, Fut>(
    base: BoxedStream,
    peer: SocketAddr,
    cfg: Arc<StreamAcceptConfig>,
    on_stream: Arc<F>,
) -> Result<()>
where
    F: Fn(BoxedStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    match cfg.network.as_str() {
        "" | "tcp" => {
            on_stream(base, peer).await;
            Ok(())
        }
        "ws" => {
            let s = accept_ws(
                base,
                &cfg.ws_path,
                &cfg.ws_ed_header,
                cfg.ws_max_ed,
                HS_TIMEOUT,
            )
            .await?;
            on_stream(s, peer).await;
            Ok(())
        }
        "http" => {
            let s = accept_http_obfs(base, HS_TIMEOUT).await?;
            on_stream(s, peer).await;
            Ok(())
        }
        "httpupgrade" => {
            let s = accept_http_upgrade(base, &cfg.http_upgrade_path, HS_TIMEOUT).await?;
            on_stream(s, peer).await;
            Ok(())
        }
        "h2" | "grpc" => {
            let grpc = cfg.network == "grpc";
            let path = if grpc {
                cfg.grpc_service.clone()
            } else {
                cfg.h2_path.clone()
            };
            accept_h2_connection(base, grpc, path, HS_TIMEOUT, move |h2s| {
                let cb = on_stream.clone();
                async move { cb(Box::new(h2s), peer).await }
            })
            .await
        }
        other => bail!("unsupported server transport '{other}'"),
    }
}

pub(crate) async fn accept_stream_transport<F, Fut>(
    tcp: TcpStream,
    peer: SocketAddr,
    cfg: Arc<StreamAcceptConfig>,
    on_stream: Arc<F>,
) -> Result<()>
where
    F: Fn(BoxedStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    tune_tcp_stream(&tcp);
    let base: BoxedStream = if let Some(tls_cfg) = &cfg.tls {
        Box::new(accept_tls(tcp, tls_cfg.clone(), HS_TIMEOUT).await?)
    } else {
        Box::new(tcp)
    };
    accept_post_tls_network(base, peer, cfg, on_stream).await
}

pub(crate) fn spawn_tcp_accept_loop<F, Fut>(
    tcp_ln: TcpListener,
    label: &'static str,
    cancel: CancellationToken,
    on_conn: F,
) where
    F: Fn(TcpStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    let on_conn = Arc::new(on_conn);
    let sem = Arc::new(Semaphore::new(MAX_SERVER_TCP_CONNS));
    tokio::spawn(async move {
        loop {
            let res = tokio::select! {
                _ = cancel.cancelled() => break,
                r = tcp_ln.accept() => r,
            };
            let Ok((s, peer)) = res else {
                klog_warn!("[{label}] accept error: {}", res.unwrap_err());
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                klog_debug!("[{label}] {peer} dropped: server connection limit reached");
                continue;
            };
            tune_tcp_stream(&s);
            let cb = on_conn.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(e) = cb(s, peer).await {
                    klog_debug!("[{label}] {peer} closed: {e:#}");
                }
            });
        }
    });
}

pub(crate) fn spawn_transport_listener<F, Fut>(
    bind: SocketAddr,
    cfg: &ListenerConfig,
    workdir: &Path,
    default_tls: bool,
    label: &'static str,
    cancel: CancellationToken,
    on_stream: F,
) -> Result<()>
where
    F: Fn(BoxedStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    let accept_cfg = Arc::new(StreamAcceptConfig::from_listener(
        cfg,
        workdir,
        default_tls,
    )?);
    let tcp_ln = bind_server_tcp(bind)?;
    let on_stream = Arc::new(on_stream);
    spawn_tcp_accept_loop(tcp_ln, label, cancel, move |s, peer| {
        let (ac, cb) = (accept_cfg.clone(), on_stream.clone());
        async move {
            let handler = Arc::new(move |stream: BoxedStream, p: SocketAddr| {
                let cb = cb.clone();
                async move {
                    if let Err(e) = cb(stream, p).await {
                        klog_debug!("[{label}] {p} closed: {e:#}");
                    }
                }
            });
            accept_stream_transport(s, peer, ac, handler).await
        }
    });
    Ok(())
}

#[doc(hidden)]
pub struct OnceAuthGate<T> {
    val: std::sync::OnceLock<T>,
    rejected: std::sync::atomic::AtomicBool,
    notify: Notify,
}

impl<T: Clone> Default for OnceAuthGate<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone> OnceAuthGate<T> {
    pub fn new() -> Self {
        Self {
            val: std::sync::OnceLock::new(),
            rejected: std::sync::atomic::AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    pub(crate) fn get(&self) -> Option<&T> {
        self.val.get()
    }

    pub fn set(&self, v: T) {
        let _ = self.val.set(v);
        self.notify.notify_waiters();
    }

    pub(crate) fn mark_rejected(&self) {
        self.rejected
            .store(true, std::sync::atomic::Ordering::Release);
        self.notify.notify_waiters();
    }

    pub(crate) fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }

    #[allow(clippy::result_unit_err)]
    pub async fn wait_timeout(&self, to: Duration) -> Result<Option<T>, ()> {
        if let Some(v) = self.val.get() {
            return Ok(Some(v.clone()));
        }
        let fut = self.notify.notified();
        tokio::pin!(fut);
        fut.as_mut().enable();
        if let Some(v) = self.val.get() {
            return Ok(Some(v.clone()));
        }
        tokio::time::timeout(to, fut).await.map_err(|_| ())?;
        Ok(self.val.get().cloned())
    }

    pub async fn wait_while<F: Fn() -> bool>(&self, abort: F, to: Duration) -> Option<T> {
        if let Some(v) = self.val.get() {
            return Some(v.clone());
        }
        if self.rejected.load(std::sync::atomic::Ordering::Acquire) || abort() {
            return None;
        }
        let fut = self.notify.notified();
        tokio::pin!(fut);
        fut.as_mut().enable();
        if let Some(v) = self.val.get() {
            return Some(v.clone());
        }
        if self.rejected.load(std::sync::atomic::Ordering::Acquire) || abort() {
            return None;
        }
        let _ = tokio::time::timeout(to, fut).await;
        self.val.get().cloned()
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_quic_server<F, Fut>(
    bind: SocketAddr,
    cfg: &ListenerConfig,
    workdir: &Path,
    tr: quinn::TransportConfig,
    label: &'static str,
    enable_0rtt: bool,
    cancel: CancellationToken,
    on_conn: F,
) -> Result<()>
where
    F: Fn(quinn::Incoming) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    let tls_cfg = if enable_0rtt {
        build_quic_listener_tls(cfg, workdir, &["h3"])?
    } else {
        build_listener_tls(cfg, workdir, &["h3"])?
    };
    let quic_tls =
        QuicServerConfig::try_from(tls_cfg).map_err(|e| anyhow!("{label} QUIC TLS config: {e}"))?;
    let mut srv_cfg = ServerConfig::with_crypto(Arc::new(quic_tls));
    srv_cfg.transport_config(Arc::new(tr));

    let udp = bind_server_udp(bind, true)?;
    let rt = quinn::default_runtime().ok_or_else(|| anyhow!("no quinn runtime"))?;
    let sal_pw = crate::proxy::outbound::parse_salamander_pw_opt(
        cfg.obfs.as_deref(),
        cfg.obfs_password.as_deref(),
    );
    let ep = if let Some(pw) = sal_pw {
        let obf = Arc::new(SalamanderUdpSocket::new(rt.wrap_udp_socket(udp)?, pw));
        Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(srv_cfg),
            obf,
            rt.clone(),
        )?
    } else {
        Endpoint::new(EndpointConfig::default(), Some(srv_cfg), udp, rt.clone())?
    };

    let on_conn = Arc::new(on_conn);
    let sem = Arc::new(Semaphore::new(MAX_SERVER_QUIC_CONNS));
    tokio::spawn(async move {
        loop {
            let incoming = tokio::select! {
                _ = cancel.cancelled() => break,
                inc = ep.accept() => match inc {
                    Some(i) => i,
                    None => break,
                }
            };
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                klog_debug!("[{label}] QUIC conn dropped: server connection limit reached");
                continue;
            };
            let cb = on_conn.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(e) = cb(incoming).await {
                    klog_debug!("[{label}] conn closed: {e:#}");
                }
            });
        }
        ep.close(0u32.into(), b"shutdown");
        tokio::task::yield_now().await;
        // `quinn::Endpoint::rebind_abstract` retains the previous socket in `prev_socket`
        // until a packet arrives on the new socket or another rebind occurs. Rebinding twice
        // to one ephemeral socket drops the listening UDP socket immediately and notifies
        // draining connections to swap out their socket Arc so same-port reloads don't EADDRINUSE.
        if let Ok(sock) = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) {
            let _ = sock.set_nonblocking(true);
            if let Ok(dummy) = rt.wrap_udp_socket(sock) {
                let _ = ep.rebind_abstract(dummy.clone());
                let _ = ep.rebind_abstract(dummy);
            }
        }
    });
    Ok(())
}

pub(crate) struct ServerUdpDispatcher<T: Copy + Send + 'static = ()> {
    pool: UdpRelayPool,
    listener: ListenerConfig,
    proto: &'static str,
    peer: SocketAddr,
    user: Option<String>,
    tag: T,
    resp_tx: mpsc::Sender<(T, Vec<u8>, TargetAddr)>,
    last_active_ms: Arc<AtomicU64>,
    sweep: Arc<Notify>,
}

impl ServerUdpDispatcher<()> {
    pub(crate) fn new(
        tun: Arc<Tunnel>,
        listener: ListenerConfig,
        proto: &'static str,
        peer: SocketAddr,
        user: Option<String>,
        cancel: CancellationToken,
    ) -> (Self, mpsc::Receiver<((), Vec<u8>, TargetAddr)>) {
        let (resp_tx, resp_rx) = mpsc::channel(256);
        (
            Self::with_tx(tun, listener, proto, peer, user, (), resp_tx, cancel),
            resp_rx,
        )
    }
}

struct ServerUdpRxHandler<T> {
    tag: T,
    rtx: mpsc::Sender<(T, Vec<u8>, TargetAddr)>,
    active_ts: Arc<AtomicU64>,
}

impl<T: Copy + Send + 'static> UdpRxHandler for ServerUdpRxHandler<T> {
    fn on_rx(&self, src: TargetAddr, payload: &[u8]) -> impl Future<Output = bool> + Send {
        let tag = self.tag;
        let rtx = self.rtx.clone();
        let active_ts = self.active_ts.clone();
        let pkt = payload.to_vec();
        async move {
            let ok = rtx.send((tag, pkt, src)).await.is_ok();
            if ok {
                active_ts.store(inbound_mono_ms(), Relaxed);
            }
            ok
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn server_dial_and_send_udp<T: Copy + Send + 'static>(
    ph: UdpRelayPoolHandle,
    rtx: mpsc::Sender<(T, Vec<u8>, TargetAddr)>,
    tag: T,
    active_ts: Arc<AtomicU64>,
    sweep: Arc<Notify>,
    listener: ListenerConfig,
    proto: &'static str,
    peer: SocketAddr,
    user: Option<String>,
    raw_target: TargetAddr,
    pre_routed: Option<Box<PreRoutedUdp>>,
    payload: Vec<u8>,
) {
    let Some(pre) = ph
        .resolve_pre_routed(pre_routed, &raw_target, &payload, None, true, || {
            make_server_meta(
                Network::Udp,
                proto,
                &listener,
                peer,
                user,
                raw_target.clone(),
            )
        })
        .await
    else {
        return;
    };
    let on_rx = ServerUdpRxHandler {
        tag,
        rtx,
        active_ts,
    };
    let Ok(Some((name, relay, act))) = ph
        .get_or_dial(
            pre.slot_key.clone(),
            pre.ob.clone(),
            pre.rt.clone(),
            pre.rp.clone(),
            pre.route_gen,
            &pre.meta,
            Some(sweep),
            on_rx,
        )
        .await
    else {
        return;
    };
    let _ = ph
        .send_payload(&name, &relay, &act, &pre.meta.target_addr(), &payload)
        .await;
}

impl<T: Copy + Send + 'static> ServerUdpDispatcher<T> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_tx(
        tun: Arc<Tunnel>,
        listener: ListenerConfig,
        proto: &'static str,
        peer: SocketAddr,
        user: Option<String>,
        tag: T,
        resp_tx: mpsc::Sender<(T, Vec<u8>, TargetAddr)>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            pool: UdpRelayPool::new(tun, cancel),
            listener,
            proto,
            peer,
            user,
            tag,
            resp_tx,
            last_active_ms: Arc::new(AtomicU64::new(inbound_mono_ms())),
            sweep: Arc::new(Notify::new()),
        }
    }

    #[inline]
    pub(crate) fn touch(&self) {
        self.last_active_ms.store(inbound_mono_ms(), Relaxed);
    }

    #[inline]
    pub(crate) fn idle_ms(&self) -> u64 {
        inbound_mono_ms().saturating_sub(self.last_active_ms.load(Relaxed))
    }

    #[inline]
    pub(crate) fn is_idle_expired(&self) -> bool {
        self.idle_ms() >= self.listener.udp_idle_timeout_ms()
    }

    #[inline]
    pub(crate) fn sweep_interval(&self) -> Duration {
        Duration::from_millis((self.listener.udp_idle_timeout_ms() / 4).clamp(250, 15_000))
    }

    #[inline]
    pub(crate) fn sweep_dead(&self) {
        self.pool.sweep_dead();
    }

    #[inline]
    pub(crate) fn dead_notify(&self) -> Arc<Notify> {
        self.sweep.clone()
    }

    pub(crate) async fn send(&self, target: TargetAddr, data: &[u8]) -> Result<()> {
        if target.port() == 0 {
            return Ok(());
        }
        self.touch();
        match self.pool.try_dispatch_fast(
            &target,
            data,
            None,
            true,
            || {
                make_server_meta(
                    Network::Udp,
                    self.proto,
                    &self.listener,
                    self.peer,
                    self.user.clone(),
                    target.clone(),
                )
            },
            || {},
        ) {
            FastDispatchOutcome::SentFast(res) => res,
            FastDispatchOutcome::EnqueuedWarm | FastDispatchOutcome::Rejected(_) => Ok(()),
            FastDispatchOutcome::PrepareErr(e) => {
                klog_debug!("[{}] UDP prepare_udp_meta failed: {e:#}", self.proto);
                Err(e)
            }
            FastDispatchOutcome::NeedDial(pre) => {
                let raw_target = target.clone();
                self.pool.run_or_enqueue_slow(
                    target,
                    data.len(),
                    server_dial_and_send_udp(
                        self.pool.handle(),
                        self.resp_tx.clone(),
                        self.tag,
                        self.last_active_ms.clone(),
                        self.sweep.clone(),
                        self.listener.clone(),
                        self.proto,
                        self.peer,
                        self.user.clone(),
                        raw_target,
                        pre,
                        data.to_vec(),
                    ),
                );
                Ok(())
            }
        }
    }

    pub(crate) fn teardown(&self) {
        self.pool.teardown();
    }
}

#[doc(hidden)]
#[derive(Clone)]
pub enum ServerUdpStreamMode {
    Trojan,
    VlessStd(TargetAddr),
    VmessRaw(TargetAddr, usize),
    AnyTlsUot(Option<TargetAddr>),
}

#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub async fn run_server_udp_stream(
    stream: BoxedStream,
    mode: ServerUdpStreamMode,
    proto: &'static str,
    peer: SocketAddr,
    user: Option<String>,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let (mut rd, mut wr) = tokio::io::split(stream);
    let child_cancel = cancel.child_token();
    let (disp, mut resp_rx) =
        ServerUdpDispatcher::new(tun, cfg, proto, peer, user, child_cancel.clone());
    let read_mode = mode.clone();
    let read_fut = async {
        if let ServerUdpStreamMode::VmessRaw(t, _) = &read_mode {
            let mut pbuf = vec![0u8; 65535];
            loop {
                match rd.read(&mut pbuf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let _ = disp.send(t.clone(), &pbuf[..n]).await;
                    }
                }
            }
            return;
        }
        let mut rx_buf = BytesMut::with_capacity(UDP_STREAM_READ_CHUNK);
        loop {
            loop {
                let parsed = match &read_mode {
                    ServerUdpStreamMode::Trojan => parse_trojan_udp_frame(&rx_buf),
                    ServerUdpStreamMode::VlessStd(_) => parse_vless_udp_frame(&rx_buf),
                    ServerUdpStreamMode::AnyTlsUot(fixed) => {
                        parse_anytls_uot_frame(&rx_buf, fixed.is_none())
                    }
                    ServerUdpStreamMode::VmessRaw(..) => unreachable!(),
                };
                match parsed {
                    FrameParse::Incomplete => break,
                    FrameParse::Malformed(_) => return,
                    FrameParse::Complete(frame) => {
                        let addr = match (&read_mode, frame.addr) {
                            (_, Some(a)) => a,
                            (ServerUdpStreamMode::VlessStd(t), None) => t.clone(),
                            (ServerUdpStreamMode::AnyTlsUot(Some(t)), None) => t.clone(),
                            _ => return,
                        };
                        let (po, pe) = frame.payload_range;
                        let _ = disp.send(addr, &rx_buf[po..pe]).await;
                        rx_buf.advance(frame.total);
                    }
                }
            }
            if rx_buf.is_empty() {
                if rx_buf.capacity() > 64 * 1024 {
                    rx_buf = BytesMut::with_capacity(UDP_STREAM_READ_CHUNK);
                } else {
                    rx_buf.clear();
                }
            }
            rx_buf.reserve(UDP_STREAM_READ_CHUNK);
            match rd.read_buf(&mut rx_buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    };
    let write_fut = async {
        let mut pkt = BytesMut::with_capacity(4096);
        while let Some(first) = resp_rx.recv().await {
            if let ServerUdpStreamMode::VmessRaw(_, max_p) = &mode {
                let mut batch_cnt = 0usize;
                let mut batch_bytes = 0usize;
                let mut wrote_any = false;
                let mut cur = Some(first);
                while let Some(((), data, _)) = cur.take() {
                    if data.len() > *max_p {
                        klog_debug!(
                            "[{proto}] dropping oversized VMess UDP reply ({}B > {}B)",
                            data.len(),
                            max_p
                        );
                    } else {
                        if wr.write_all(&data).await.is_err() {
                            return;
                        }
                        wrote_any = true;
                        batch_cnt += 1;
                        batch_bytes += data.len();
                    }
                    if batch_cnt < UDP_STREAM_WRITE_BATCH_PKTS
                        && batch_bytes < UDP_STREAM_WRITE_BATCH_BYTES
                    {
                        cur = resp_rx.try_recv().ok();
                    }
                }
                if wrote_any && wr.flush().await.is_err() {
                    break;
                }
                continue;
            }
            pkt.clear();
            let mut batch_cnt = 0usize;
            let mut cur = Some(first);
            while let Some(((), data, src)) = cur.take() {
                let encoded = match &mode {
                    ServerUdpStreamMode::Trojan => encode_trojan_udp_frame(&mut pkt, &src, &data),
                    ServerUdpStreamMode::VlessStd(_) => encode_vless_udp_frame(&mut pkt, &data),
                    ServerUdpStreamMode::AnyTlsUot(fixed) => {
                        encode_anytls_uot_frame(&mut pkt, fixed.is_none().then_some(&src), &data)
                    }
                    ServerUdpStreamMode::VmessRaw(..) => unreachable!(),
                };
                if encoded.is_ok() {
                    batch_cnt += 1;
                }
                if batch_cnt < UDP_STREAM_WRITE_BATCH_PKTS
                    && pkt.len() < UDP_STREAM_WRITE_BATCH_BYTES
                {
                    cur = resp_rx.try_recv().ok();
                }
            }
            if pkt.is_empty() {
                continue;
            }
            if wr.write_all(&pkt).await.is_err() || wr.flush().await.is_err() {
                break;
            }
            if pkt.capacity() > 64 * 1024 {
                pkt = BytesMut::with_capacity(4096);
            }
        }
    };
    let dead_notify = disp.dead_notify();
    let mut sweep = tokio::time::interval(disp.sweep_interval());
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut read_done = false;
    let half_close = tokio::time::sleep(Duration::from_secs(86400));
    tokio::pin!(read_fut);
    tokio::pin!(write_fut);
    tokio::pin!(half_close);
    loop {
        tokio::select! {
            biased;
            _ = child_cancel.cancelled() => break,
            _ = dead_notify.notified() => disp.sweep_dead(),
            _ = sweep.tick() => {
                disp.sweep_dead();
                if disp.is_idle_expired() {
                    break;
                }
            }
            _ = &mut read_fut, if !read_done => {
                read_done = true;
                half_close
                    .as_mut()
                    .reset(tokio::time::Instant::now() + Duration::from_millis(250));
            }
            _ = &mut write_fut => break,
            _ = &mut half_close, if read_done => break,
        }
    }
    child_cancel.cancel();
    disp.teardown();
    Ok(())
}

pub async fn start_configured_listeners(
    tun: &Arc<Tunnel>,
    workdir: &Path,
    listeners: &[ListenerConfig],
    ipv6: bool,
    cancel: &CancellationToken,
) -> Result<()> {
    for l in listeners {
        let ips = resolve_listener_bind_ips(&l.listen, ipv6)
            .with_context(|| format!("listener '{}'", l.name))?;
        let proto = l.proto.trim().to_ascii_lowercase();
        for &(ip, req) in &ips {
            let bind = SocketAddr::new(ip, l.port);
            let res: Result<()> = match proto.as_str() {
                "redir" | "tproxy" => {
                    let is_tproxy = proto == "tproxy";
                    let opts = TproxyListenerOptions {
                        inbound_name: l.name.clone(),
                        inbound_port: l.port,
                        special_proxy: l.proxy.clone(),
                        allow_udp: is_tproxy && l.udp.unwrap_or(true),
                    };
                    if is_tproxy {
                        start_tproxy_listener(bind, opts, tun.clone(), cancel.clone())
                            .await
                            .map(|_| ())
                    } else {
                        start_redir_listener(bind, opts, tun.clone(), cancel.clone())
                            .await
                            .map(|_| ())
                    }
                }
                "mixed" | "http" | "socks" | "socks5" => {
                    let mut users: Vec<(String, String)> = l
                        .users
                        .iter()
                        .filter(|u| !u.username.is_empty())
                        .map(|u| (u.username.clone(), u.password.clone()))
                        .collect();
                    if let Some(u) = l
                        .username
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        users.push((u.to_string(), l.password.clone().unwrap_or_default()));
                    }
                    let tls = if l.tls.unwrap_or(false) || l.tls_configured() {
                        Some(build_listener_tls(l, workdir, &["http/1.1"])?)
                    } else {
                        None
                    };
                    let opts = MixedListenerOptions {
                        inbound_name: l.name.clone(),
                        inbound_port: l.port,
                        special_proxy: l.proxy.clone(),
                        allow_http: matches!(proto.as_str(), "mixed" | "http"),
                        allow_socks: matches!(proto.as_str(), "mixed" | "socks" | "socks5"),
                        allow_udp: l.udp.unwrap_or(proto != "http"),
                        block_private_egress: l.effective_block_private_egress(),
                        users: Arc::new(users),
                        tls,
                    };
                    start_mixed_listener_with_opts(bind, opts, tun.clone(), cancel.clone())
                        .await
                        .map(|_| ())
                }
                "ss" | "shadowsocks" => {
                    shadowsocks::start_shadowsocks_listener(
                        bind,
                        l.clone(),
                        tun.clone(),
                        cancel.clone(),
                    )
                    .await
                }
                "trojan" => {
                    trojan::start_trojan_listener(
                        bind,
                        l.clone(),
                        workdir,
                        tun.clone(),
                        cancel.clone(),
                    )
                    .await
                }
                "vless" => {
                    vless::start_vless_listener(
                        bind,
                        l.clone(),
                        workdir,
                        tun.clone(),
                        cancel.clone(),
                    )
                    .await
                }
                "vmess" => {
                    vmess::start_vmess_listener(
                        bind,
                        l.clone(),
                        workdir,
                        tun.clone(),
                        cancel.clone(),
                    )
                    .await
                }
                "anytls" => {
                    anytls::start_anytls_listener(
                        bind,
                        l.clone(),
                        workdir,
                        tun.clone(),
                        cancel.clone(),
                    )
                    .await
                }
                "halo" => {
                    halo::start_halo_listener(bind, l.clone(), workdir, tun.clone(), cancel.clone())
                        .await
                }
                "hysteria2" | "hy2" => {
                    hysteria2::start_hysteria2_listener(
                        bind,
                        l.clone(),
                        workdir,
                        tun.clone(),
                        cancel.clone(),
                    )
                    .await
                }
                "tuic" => {
                    tuic::start_tuic_listener(bind, l.clone(), workdir, tun.clone(), cancel.clone())
                        .await
                }
                other => Err(anyhow!("unsupported listener type '{other}'")),
            };
            if let Err(e) = res {
                if req {
                    cancel.cancel();
                    return Err(e.context(format!("listener '{}' ({proto}) at {bind}", l.name)));
                }
                crate::flog_event!(
                    Warning,
                    "server",
                    "ipv6_bind_skipped",
                    "Optional listener '{}' ({bind}): {e:#}",
                    l.name
                );
            } else {
                crate::flog_event!(
                    Info,
                    "server",
                    "listener_ready",
                    "Listener '{}' ({proto}) listening at {bind}",
                    l.name
                );
            }
        }
    }
    Ok(())
}
