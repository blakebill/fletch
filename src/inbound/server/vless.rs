use super::{
    accept_post_tls_network, accept_stream_transport, bind_server_tcp, build_listener_tls,
    collect_listener_uuids, make_server_meta, run_server_udp_stream, spawn_tcp_accept_loop,
    ServerUdpDispatcher, ServerUdpStreamMode, StreamAcceptConfig, HS_TIMEOUT,
};
use crate::{
    common::{
        stream::BoxedStream as BoxS,
        udp_frame::{
            encode_vless_xudp_frame, UDP_STREAM_WRITE_BATCH_BYTES, UDP_STREAM_WRITE_BATCH_PKTS,
        },
        Network, TargetAddr,
    },
    config::ListenerConfig,
    klog_debug,
    proxy::outbound::vless::{parse_vless_flow, parse_xudp_frame, XudpParse, FLOW_VISION},
    transport::{
        reality::{
            accept_reality, parse_reality_key, parse_reality_short_id, RealityAcceptOutcome,
            RealityServerOptions, RealityServerState,
        },
        timed,
        vision::{RustlsRecordStream, VisionOuterStream, VisionStream},
        LazyHeaderStream, RespHeaderMode,
    },
    tunnel::Tunnel,
};
use anyhow::{anyhow, bail, Result};
use bytes::{Buf, BytesMut};
use std::{collections::HashMap, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
struct VlessUser {
    name: String,
    flow: u8,
}

fn parse_flow(raw: Option<&str>) -> Result<u8> {
    parse_vless_flow(raw).ok_or_else(|| anyhow!("unsupported VLESS flow '{}'", raw.unwrap_or("")))
}

struct VlessAuth {
    users: HashMap<[u8; 16], VlessUser>,
    udp: bool,
    any_vision: bool,
}

impl VlessAuth {
    fn from_listener(cfg: &ListenerConfig) -> Result<Self> {
        let def_flow = parse_flow(cfg.flow.as_deref())?;
        let mut users = HashMap::new();
        let mut any_vision = def_flow >= FLOW_VISION;
        for e in collect_listener_uuids(cfg, "VLESS", false)? {
            let flow = if e.flow.is_some() {
                parse_flow(e.flow.as_deref())?
            } else {
                def_flow
            };
            any_vision |= flow >= FLOW_VISION;
            users.insert(e.uuid, VlessUser { name: e.name, flow });
        }
        Ok(Self {
            users,
            udp: cfg.udp.unwrap_or(true),
            any_vision,
        })
    }
}

fn addons_request_vision(addons: &[u8]) -> bool {
    addons
        .windows(16)
        .any(|w| w.eq_ignore_ascii_case(b"xtls-rprx-vision"))
}

struct ParsedVlessReq {
    uuid: [u8; 16],
    user: VlessUser,
    want_vision: bool,
    cmd: u8,
    target: Option<TargetAddr>,
}

async fn read_vless_header<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
    auth: &VlessAuth,
) -> Result<ParsedVlessReq> {
    let mut head = [0u8; 18];
    r.read_exact(&mut head).await?;
    if head[0] != 0 {
        bail!("unsupported VLESS version {}", head[0]);
    }
    let uuid: [u8; 16] = head[1..17].try_into().unwrap();
    let user = auth
        .users
        .get(&uuid)
        .cloned()
        .ok_or_else(|| anyhow!("unknown VLESS UUID"))?;
    let addons_len = head[17] as usize;
    let mut addons = vec![0u8; addons_len];
    if addons_len > 0 {
        r.read_exact(&mut addons).await?;
    }
    let cmd = r.read_u8().await?;
    let target = match cmd {
        1 | 2 => Some(TargetAddr::read_vless(r).await?),
        3 => None,
        o => bail!("unsupported VLESS cmd 0x{o:02x}"),
    };
    let want_vision = user.flow >= FLOW_VISION || addons_request_vision(&addons);
    Ok(ParsedVlessReq {
        uuid,
        user,
        want_vision,
        cmd,
        target,
    })
}

async fn dispatch_vless_body(
    stream: BoxS,
    req: ParsedVlessReq,
    peer: SocketAddr,
    auth: Arc<VlessAuth>,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    match req.cmd {
        1 => {
            let target = req
                .target
                .ok_or_else(|| anyhow!("VLESS TCP missing target"))?;
            let meta = make_server_meta(
                Network::Tcp,
                "Vless",
                &cfg,
                peer,
                Some(req.user.name),
                target,
            );
            tun.handle_tcp_stream(stream, meta).await
        }
        2 => {
            if !auth.udp {
                bail!("VLESS UDP disabled on '{}'", cfg.name);
            }
            let target = req
                .target
                .ok_or_else(|| anyhow!("VLESS UDP missing target"))?;
            run_server_udp_stream(
                stream,
                ServerUdpStreamMode::VlessStd(target),
                "Vless",
                peer,
                Some(req.user.name),
                cfg,
                tun,
                cancel,
            )
            .await
        }
        3 => {
            if !auth.udp {
                bail!("VLESS XUDP disabled on '{}'", cfg.name);
            }
            let block_443 = req.user.flow == FLOW_VISION;
            handle_vless_xudp(stream, peer, req.user.name, block_443, cfg, tun, cancel).await
        }
        o => bail!("unsupported VLESS cmd 0x{o:02x}"),
    }
}

async fn handle_vless_outer(
    mut outer: VisionOuterStream,
    peer: SocketAddr,
    auth: Arc<VlessAuth>,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let req = timed(
        HS_TIMEOUT,
        read_vless_header(&mut outer, &auth),
        "VLESS hdr timeout",
    )
    .await?;
    let resp_hdr = BytesMut::from(&[0u8, 0u8][..]);
    let body: BoxS = if req.want_vision {
        Box::new(VisionStream::new_server(outer, req.uuid, resp_hdr))
    } else {
        Box::new(LazyHeaderStream::new(outer, resp_hdr, RespHeaderMode::None))
    };
    dispatch_vless_body(body, req, peer, auth, cfg, tun, cancel).await
}

async fn handle_vless_plain_stream(
    mut stream: BoxS,
    peer: SocketAddr,
    auth: Arc<VlessAuth>,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let req = timed(
        HS_TIMEOUT,
        read_vless_header(&mut stream, &auth),
        "VLESS hdr timeout",
    )
    .await?;
    let body: BoxS = Box::new(LazyHeaderStream::new(
        stream,
        BytesMut::from(&[0u8, 0u8][..]),
        RespHeaderMode::None,
    ));
    dispatch_vless_body(body, req, peer, auth, cfg, tun, cancel).await
}

#[doc(hidden)]
pub async fn handle_vless_xudp(
    stream: BoxS,
    peer: SocketAddr,
    user: String,
    block_443: bool,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let (mut rd, mut wr) = tokio::io::split(stream);
    let child_cancel = cancel.child_token();
    let (resp_tx, mut resp_rx) = mpsc::channel::<(u16, Vec<u8>, TargetAddr)>(256);

    let read_fut = async {
        const MAX_VLESS_XUDP_SUBS: usize = 256;
        const MAX_XUDP_BUF: usize = 256 * 1024;
        let mut subs: HashMap<u16, (ServerUdpDispatcher<u16>, Option<TargetAddr>)> = HashMap::new();
        let mut buf = BytesMut::with_capacity(16 * 1024);
        let mut sweep = tokio::time::interval(cfg.udp_sweep_interval());
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            loop {
                match parse_xudp_frame(&buf) {
                    XudpParse::Incomplete => break,
                    XudpParse::InvalidMeta(ml) => {
                        klog_debug!("[VLESS] {peer} invalid XUDP metadata length {ml} < 4");
                        child_cancel.cancel();
                        bail!("VLESS XUDP invalid metadata length {ml} < 4");
                    }
                    XudpParse::Ready(f) => {
                        match f.status {
                            3 => {
                                subs.remove(&f.sid);
                            }
                            1 | 2 => {
                                if !subs.contains_key(&f.sid) && subs.len() >= MAX_VLESS_XUDP_SUBS {
                                    subs.retain(|_, (d, _)| {
                                        d.sweep_dead();
                                        !d.is_idle_expired()
                                    });
                                    if subs.len() >= MAX_VLESS_XUDP_SUBS {
                                        if let Some(old) = subs
                                            .iter()
                                            .max_by_key(|(_, (d, _))| d.idle_ms())
                                            .map(|(k, _)| *k)
                                        {
                                            subs.remove(&old);
                                        }
                                    }
                                }
                                let (disp, last_target) = subs.entry(f.sid).or_insert_with(|| {
                                    (
                                        ServerUdpDispatcher::with_tx(
                                            tun.clone(),
                                            cfg.clone(),
                                            "Vless",
                                            peer,
                                            Some(user.clone()),
                                            f.sid,
                                            resp_tx.clone(),
                                            child_cancel.child_token(),
                                        ),
                                        None,
                                    )
                                });
                                if let Some(Ok(a)) = f.addr {
                                    *last_target = Some(a);
                                }
                                if let (Some(target), Some((po, pl))) =
                                    (last_target.clone(), f.payload_range)
                                {
                                    if !(block_443 && target.port() == 443) {
                                        let _ = disp.send(target, &buf[po..po + pl]).await;
                                    }
                                }
                            }
                            _ => {}
                        }
                        buf.advance(f.frame_end);
                    }
                }
            }
            if buf.is_empty() {
                if buf.capacity() > 64 * 1024 {
                    buf = BytesMut::with_capacity(16 * 1024);
                } else {
                    buf.clear();
                }
            }
            if buf.len() > MAX_XUDP_BUF {
                klog_debug!(
                    "[VLESS] {peer} XUDP read buffer {}B exceeded {MAX_XUDP_BUF}B",
                    buf.len()
                );
                child_cancel.cancel();
                bail!("VLESS XUDP read buffer exceeded {MAX_XUDP_BUF}B");
            }
            buf.reserve(8192);
            tokio::select! {
                biased;
                _ = sweep.tick() => {
                    subs.retain(|_, (d, _)| {
                        d.sweep_dead();
                        !d.is_idle_expired()
                    });
                }
                r = rd.read_buf(&mut buf) => {
                    if matches!(r, Ok(0) | Err(_)) {
                        break;
                    }
                }
            }
        }
        Ok::<(), anyhow::Error>(())
    };

    let write_fut = async {
        let mut frame = BytesMut::with_capacity(2048);
        while let Some(first) = resp_rx.recv().await {
            frame.clear();
            let mut batch_cnt = 0usize;
            let mut cur = Some(first);
            while let Some((sid, data, src)) = cur.take() {
                if encode_vless_xudp_frame(&mut frame, sid, 2, &src, None, &data).is_ok() {
                    batch_cnt += 1;
                }
                if batch_cnt < UDP_STREAM_WRITE_BATCH_PKTS
                    && frame.len() < UDP_STREAM_WRITE_BATCH_BYTES
                {
                    cur = resp_rx.try_recv().ok();
                }
            }
            if frame.is_empty() {
                continue;
            }
            if wr.write_all(&frame).await.is_err() || wr.flush().await.is_err() {
                break;
            }
            if frame.capacity() > 64 * 1024 {
                frame = BytesMut::with_capacity(2048);
            }
        }
    };

    let mut read_done = false;
    let mut read_err: Option<anyhow::Error> = None;
    let half_close = tokio::time::sleep(Duration::from_secs(86400));
    tokio::pin!(read_fut);
    tokio::pin!(write_fut);
    tokio::pin!(half_close);
    loop {
        tokio::select! {
            biased;
            _ = child_cancel.cancelled() => break,
            res = &mut read_fut, if !read_done => {
                read_done = true;
                if let Err(e) = res {
                    read_err = Some(e);
                    break;
                }
                half_close
                    .as_mut()
                    .reset(tokio::time::Instant::now() + Duration::from_millis(250));
            }
            _ = &mut write_fut => break,
            _ = &mut half_close, if read_done => break,
        }
    }
    child_cancel.cancel();
    if let Some(e) = read_err {
        return Err(e);
    }
    Ok(())
}

enum VlessAcceptMode {
    Reality(Arc<RealityServerState>, Arc<StreamAcceptConfig>),
    VisionTls(Arc<rustls::ServerConfig>),
    Standard(Arc<StreamAcceptConfig>),
}

pub async fn start_vless_listener(
    bind: SocketAddr,
    cfg: ListenerConfig,
    workdir: &Path,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let auth = Arc::new(VlessAuth::from_listener(&cfg)?);
    let mode = if let Some(rc) = &cfg.reality_config {
        let priv_key = parse_reality_key(&rc.private_key)?;
        let mut short_ids = Vec::with_capacity(rc.short_id.len().max(1));
        for s in &rc.short_id {
            short_ids.push(parse_reality_short_id(s)?);
        }
        let state = Arc::new(RealityServerState::new(RealityServerOptions {
            private_key: priv_key,
            short_ids,
            server_names: rc.server_names.clone(),
            dest: rc.dest.clone(),
            alpn: cfg.alpn.clone().unwrap_or_default(),
            max_time_diff: rc.max_time_diff.unwrap_or(120),
        }));
        VlessAcceptMode::Reality(state, Arc::new(StreamAcceptConfig::without_tls(&cfg)))
    } else if auth.any_vision {
        VlessAcceptMode::VisionTls(build_listener_tls(&cfg, workdir, &["h2", "http/1.1"])?)
    } else {
        VlessAcceptMode::Standard(Arc::new(StreamAcceptConfig::from_listener(
            &cfg, workdir, false,
        )?))
    };

    let mode = Arc::new(mode);
    let tcp_ln = bind_server_tcp(bind)?;
    let sd = cancel.clone();
    spawn_tcp_accept_loop(tcp_ln, "VLESS", cancel, move |s, peer| {
        let (mode, au, cf, tn, sd) = (
            mode.clone(),
            auth.clone(),
            cfg.clone(),
            tun.clone(),
            sd.clone(),
        );
        async move {
            let plain_handler = |au: Arc<VlessAuth>,
                                 cf: ListenerConfig,
                                 tn: Arc<Tunnel>,
                                 sd: CancellationToken| {
                Arc::new(move |stream: BoxS, p: SocketAddr| {
                    let (au, cf, tn, sd) = (au.clone(), cf.clone(), tn.clone(), sd.clone());
                    async move {
                        if let Err(e) = handle_vless_plain_stream(stream, p, au, cf, tn, sd).await {
                            klog_debug!("[VLESS] {p} closed: {e:#}");
                        }
                    }
                })
            };
            match mode.as_ref() {
                VlessAcceptMode::Reality(state, ac) => {
                    match accept_reality(s, state, &tn.dns, HS_TIMEOUT, sd.clone()).await? {
                        RealityAcceptOutcome::FallbackHandled => Ok(()),
                        RealityAcceptOutcome::Authenticated(rtls) => {
                            if matches!(ac.network.as_str(), "" | "tcp") {
                                handle_vless_outer(
                                    VisionOuterStream::Reality(rtls),
                                    peer,
                                    au,
                                    cf,
                                    tn,
                                    sd,
                                )
                                .await
                            } else {
                                accept_post_tls_network(
                                    Box::new(rtls),
                                    peer,
                                    ac.clone(),
                                    plain_handler(au, cf, tn, sd),
                                )
                                .await
                            }
                        }
                    }
                }
                VlessAcceptMode::VisionTls(tls_cfg) => {
                    let rs = RustlsRecordStream::accept(
                        Box::new(s) as BoxS,
                        tls_cfg.clone(),
                        HS_TIMEOUT,
                    )
                    .await?;
                    handle_vless_outer(VisionOuterStream::Rustls(rs), peer, au, cf, tn, sd).await
                }
                VlessAcceptMode::Standard(ac) => {
                    accept_stream_transport(s, peer, ac.clone(), plain_handler(au, cf, tn, sd))
                        .await
                }
            }
        }
    });
    Ok(())
}
