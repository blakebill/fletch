use super::{
    accept_post_tls_network, accept_stream_transport, bind_server_tcp, build_listener_tls,
    collect_listener_uuids, make_server_meta, run_server_udp_stream, spawn_tcp_accept_loop,
    ServerUdpDispatcher, ServerUdpStreamMode, StreamAcceptConfig, HS_TIMEOUT,
};
use crate::{
    common::{stream::BoxedStream as BoxS, Network, TargetAddr},
    config::ListenerConfig,
    klog_debug,
    transport::{
        be16,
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
use bytes::{Buf, BufMut, BytesMut};
use std::{collections::HashMap, net::SocketAddr, path::Path, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
};
use tokio_util::sync::CancellationToken;

const FLOW_NONE: u8 = 0;
const FLOW_VISION: u8 = 1;
const FLOW_VISION_443: u8 = 2;

#[derive(Clone)]
struct VlessUser {
    name: String,
    flow: u8,
}

fn parse_flow(raw: Option<&str>) -> Result<u8> {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") => Ok(FLOW_NONE),
        Some("xtls-rprx-vision") => Ok(FLOW_VISION),
        Some("xtls-rprx-vision-udp443") => Ok(FLOW_VISION_443),
        Some(o) => bail!("unsupported VLESS flow '{o}'"),
    }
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

async fn handle_vless_xudp(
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
        let mut subs: HashMap<u16, (ServerUdpDispatcher<u16>, Option<TargetAddr>)> = HashMap::new();
        let mut buf = BytesMut::with_capacity(16 * 1024);
        loop {
            while buf.len() >= 2 {
                let ml = be16(&buf) as usize;
                if ml < 4 || buf.len() < 2 + ml {
                    break;
                }
                let has_data = (buf[5] & 1) != 0;
                let total = if !has_data {
                    2 + ml
                } else if buf.len() >= 4 + ml {
                    let pl = be16(&buf[2 + ml..]) as usize;
                    if buf.len() >= 4 + ml + pl {
                        4 + ml + pl
                    } else {
                        break;
                    }
                } else {
                    break;
                };
                let sid = be16(&buf[2..4]);
                let status = buf[4];
                let parsed_addr = if matches!(status, 1 | 2) && ml > 5 && buf[6] == 2 {
                    TargetAddr::parse_vless_slice(&buf[7..2 + ml])
                        .ok()
                        .map(|(a, _)| a)
                } else {
                    None
                };
                let payload = has_data.then(|| {
                    let pl = be16(&buf[2 + ml..]) as usize;
                    buf[4 + ml..4 + ml + pl].to_vec()
                });
                buf.advance(total);

                match status {
                    3 => {
                        subs.remove(&sid);
                    }
                    1 | 2 => {
                        let (disp, last_target) = subs.entry(sid).or_insert_with(|| {
                            (
                                ServerUdpDispatcher::with_tx(
                                    tun.clone(),
                                    cfg.clone(),
                                    "Vless",
                                    peer,
                                    Some(user.clone()),
                                    sid,
                                    resp_tx.clone(),
                                    child_cancel.child_token(),
                                ),
                                None,
                            )
                        });
                        if let Some(a) = parsed_addr {
                            *last_target = Some(a);
                        }
                        if let (Some(target), Some(data)) = (last_target.clone(), payload) {
                            if !(block_443 && target.port() == 443) {
                                let _ = disp.send(target, &data).await;
                            }
                        }
                    }
                    _ => {}
                }
            }
            buf.reserve(8192);
            if matches!(rd.read_buf(&mut buf).await, Ok(0) | Err(_)) {
                break;
            }
        }
    };

    let write_fut = async {
        let mut frame = BytesMut::with_capacity(2048);
        while let Some((sid, data, src)) = resp_rx.recv().await {
            if data.len() > u16::MAX as usize {
                continue;
            }
            frame.clear();
            frame.put_u16(0);
            frame.put_u16(sid);
            frame.put_u8(2); // Keep
            frame.put_u8(1); // Opt Data
            frame.put_u8(2); // UDP
            if src.write_vless(&mut frame).is_err() {
                continue;
            }
            let ml = (frame.len() - 2) as u16;
            frame[0..2].copy_from_slice(&ml.to_be_bytes());
            frame.put_u16(data.len() as u16);
            frame.put_slice(&data);
            if wr.write_all(&frame).await.is_err() || wr.flush().await.is_err() {
                break;
            }
        }
    };

    tokio::select! {
        biased;
        _ = child_cancel.cancelled() => {}
        _ = read_fut => {}
        _ = write_fut => {}
    }
    child_cancel.cancel();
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
                    match accept_reality(s, state, &tn.dns, HS_TIMEOUT).await? {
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
