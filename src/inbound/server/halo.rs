use super::{
    bind_server_tcp, build_listener_tls, collect_listener_passwords, make_server_meta,
    parse_listener_fallback, spawn_quic_server, spawn_tcp_accept_loop, ServerUdpDispatcher,
    HS_TIMEOUT,
};
use crate::{
    common::{stream::BoxedStream, Network, TargetAddr},
    config::ListenerConfig,
    klog_debug,
    proxy::outbound::{base_quic_transport, open_h3_ctrl_uni, FragAssembler, QuicBiStream},
    transport::{
        arr, be16,
        h2::{encode_h3_response_headers, read_h3_headers_map, H2Stream},
        halo::{
            build_h3_decoy_response, build_http1_decoy_response, decode_halo_quic_dgram,
            decode_halo_stream_udp, decoy_status_and_body, encode_halo_quic_dgrams,
            encode_halo_stream_udp, extract_bearer_or_cookie_token, parse_http1_request_meta,
            read_initial_frame, HaloOuter, HaloProfile, HaloServerAuth, HaloStream, EKM_CTX,
            EKM_LABEL, FLAG_SPLICE_CAP, FRAME_FIN, FRAME_HDR_LEN, FRAME_OPEN_TCP, FRAME_OPEN_UDP,
            FRAME_UDP_DGRAM, MAX_FRAME_PAYLOAD,
        },
        relay_tcp_fallback, timed,
        vision::RustlsRecordStream,
    },
    tunnel::Tunnel,
};
use anyhow::{anyhow, bail, Result};
use bytes::{Buf, Bytes, BytesMut};
use dashmap::DashMap;
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{mpsc, Notify, OnceCell},
};
use tokio_util::sync::CancellationToken;

struct HaloServerCtx {
    auth: Arc<HaloServerAuth>,
    fallback: Option<TargetAddr>,
    alt_svc_port: Option<u16>,
    udp: bool,
}

impl HaloServerCtx {
    fn from_listener(cfg: &ListenerConfig, enable_quic: bool) -> Result<Self> {
        let allow_cdn = matches!(
            cfg.flow
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref(),
            Some("halo-cdn" | "cdn")
        );
        let raw_users: Vec<(String, String)> = collect_listener_passwords(cfg, "HALO")?
            .into_iter()
            .map(|(n, pw, _)| (n, pw))
            .collect();
        Ok(Self {
            auth: Arc::new(HaloServerAuth::new(raw_users, allow_cdn)?),
            fallback: parse_listener_fallback(cfg.fallback.as_deref())?,
            alt_svc_port: enable_quic.then_some(cfg.port),
            udp: cfg.udp.unwrap_or(true),
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_halo_udp_stream(
    outer: HaloOuter,
    mut rx_buf: BytesMut,
    peer: SocketAddr,
    user: String,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let (mut rd, mut wr) = tokio::io::split(outer);
    let child_cancel = cancel.child_token();
    let (resp_tx, mut resp_rx) = mpsc::channel::<(u16, Vec<u8>, TargetAddr)>(256);
    let assoc_targets: Arc<DashMap<u16, TargetAddr>> = Arc::new(DashMap::new());
    let assoc_w = assoc_targets.clone();
    let mut sessions: HashMap<u16, ServerUdpDispatcher<u16>> = HashMap::new();

    let read_fut = async {
        loop {
            while rx_buf.len() >= FRAME_HDR_LEN {
                let (flags, ftype) = (rx_buf[0], rx_buf[1]);
                let plen = be16(&rx_buf[2..4]) as usize;
                let aid = u32::from_be_bytes(arr(&rx_buf[4..8])) as u16;
                if plen > MAX_FRAME_PAYLOAD {
                    return;
                }
                let total = FRAME_HDR_LEN + plen;
                if rx_buf.len() < total {
                    break;
                }
                if ftype == FRAME_FIN {
                    return;
                }
                let parsed = if ftype == FRAME_UDP_DGRAM {
                    decode_halo_stream_udp(flags, &rx_buf[FRAME_HDR_LEN..total]).and_then(
                        |(opt_addr, payload)| {
                            let addr =
                                opt_addr.or_else(|| assoc_targets.get(&aid).map(|v| v.clone()))?;
                            Some((addr, payload.to_vec()))
                        },
                    )
                } else {
                    None
                };
                rx_buf.advance(total);
                if let Some((addr, payload)) = parsed {
                    assoc_targets.insert(aid, addr.clone());
                    if !sessions.contains_key(&aid) && sessions.len() >= 128 {
                        continue;
                    }
                    let disp = sessions.entry(aid).or_insert_with(|| {
                        ServerUdpDispatcher::with_tx(
                            tun.clone(),
                            cfg.clone(),
                            "Halo",
                            peer,
                            Some(user.clone()),
                            aid,
                            resp_tx.clone(),
                            child_cancel.child_token(),
                        )
                    });
                    let _ = disp.send(addr, &payload).await;
                }
            }
            if rx_buf.is_empty() {
                rx_buf.clear();
            }
            rx_buf.reserve(8192);
            match rd.read_buf(&mut rx_buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    };

    let write_fut = async {
        let mut pkt = BytesMut::with_capacity(2048);
        while let Some((aid, data, src)) = resp_rx.recv().await {
            pkt.clear();
            let same = assoc_w.get(&aid).is_some_and(|t| *t == src);
            if encode_halo_stream_udp(&mut pkt, aid, (!same).then_some(&src), &data).is_err() {
                continue;
            }
            if wr.write_all(&pkt).await.is_err() || wr.flush().await.is_err() {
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
    for (_, mut d) in sessions {
        d.teardown();
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_halo_stream(
    mut outer: HaloOuter,
    mut rx_buf: BytesMut,
    peer: SocketAddr,
    user: String,
    profile: HaloProfile,
    udp_allowed: bool,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let (flags, ftype, sid, payload) = timed(
        HS_TIMEOUT,
        read_initial_frame(&mut outer, &mut rx_buf),
        "HALO initial frame timeout",
    )
    .await?;
    match ftype {
        FRAME_FIN => Ok(()),
        FRAME_OPEN_TCP => {
            if payload.len() < 2 {
                bail!("truncated HALO OPEN_TCP payload");
            }
            let (target, alen) = TargetAddr::parse_socks5_slice(&payload[1..])?;
            let halo_stream = HaloStream::new_server(
                outer,
                sid,
                profile,
                rx_buf,
                payload[1 + alen..].to_vec(),
                (flags & FLAG_SPLICE_CAP) != 0,
            );
            let meta = make_server_meta(Network::Tcp, "Halo", &cfg, peer, Some(user), target);
            tun.handle_tcp_stream(Box::new(halo_stream), meta).await
        }
        FRAME_OPEN_UDP => {
            if !udp_allowed {
                bail!("HALO UDP disabled on '{}'", cfg.name);
            }
            run_halo_udp_stream(outer, rx_buf, peer, user, cfg, tun, cancel).await
        }
        other => bail!("HALO unexpected initial frame 0x{other:02x}"),
    }
}

async fn handle_halo_quic_conn(
    incoming: quinn::Incoming,
    ctx: Arc<HaloServerCtx>,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let conn = timed(
        HS_TIMEOUT,
        async { incoming.await },
        "HALO QUIC handshake timeout",
    )
    .await?;
    let peer = conn.remote_address();
    let mut ekm = [0u8; 32];
    conn.export_keying_material(&mut ekm, EKM_LABEL, EKM_CTX)
        .map_err(|_| anyhow!("HALO server QUIC export_keying_material failed"))?;

    let _srv_ctrl = open_h3_ctrl_uni(&conn).await;

    let conn_cancel = cancel.child_token();
    let authed_user: Arc<OnceCell<String>> = Arc::new(OnceCell::new());
    let auth_notify = Arc::new(Notify::new());

    if ctx.udp {
        let (dc, d_cfg, d_tun, d_cancel, d_authed, d_notify) = (
            conn.clone(),
            cfg.clone(),
            tun.clone(),
            conn_cancel.clone(),
            authed_user.clone(),
            auth_notify.clone(),
        );
        tokio::spawn(async move {
            let user = loop {
                if let Some(u) = d_authed.get() {
                    break u.clone();
                }
                tokio::select! {
                    biased;
                    _ = d_cancel.cancelled() => return,
                    _ = d_notify.notified() => {}
                }
            };
            let (resp_tx, mut resp_rx) = mpsc::channel::<(u16, Vec<u8>, TargetAddr)>(256);
            let mut sessions: HashMap<
                u16,
                (TargetAddr, ServerUdpDispatcher<u16>, FragAssembler, Instant),
            > = HashMap::new();
            let mut next_pid: u16 = 1;
            let mut sweep = tokio::time::interval(Duration::from_secs(30));
            sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    _ = d_cancel.cancelled() => break,
                    _ = sweep.tick() => {
                        let now = Instant::now();
                        sessions.retain(|_, (_, _, _, last)| {
                            now.saturating_duration_since(*last) < Duration::from_secs(60)
                        });
                    }
                    Some((aid, data, src)) = resp_rx.recv() => {
                        let same = sessions.get(&aid).is_some_and(|(t, _, _, _)| *t == src);
                        let pid = next_pid;
                        next_pid = next_pid.wrapping_add(1);
                        let max_d = dc.max_datagram_size().unwrap_or(1200);
                        if let Ok(pkts) =
                            encode_halo_quic_dgrams(&data, aid, pid, (!same).then_some(&src), max_d)
                        {
                            for pkt in pkts {
                                let _ = dc.send_datagram(pkt);
                            }
                        }
                    }
                    r = dc.read_datagram() => {
                        let Ok(raw) = r else { break };
                        let Some((aid, pid, fid, fc, opt_addr, payload)) =
                            decode_halo_quic_dgram(&raw)
                        else {
                            continue;
                        };
                        let has_addr = opt_addr.is_some();
                        let Some(addr) = opt_addr
                            .or_else(|| sessions.get(&aid).map(|(t, _, _, _)| t.clone()))
                        else {
                            continue;
                        };
                        if !sessions.contains_key(&aid) && sessions.len() >= 256 {
                            continue;
                        }
                        let (reg_addr, disp, reasm, last) =
                            sessions.entry(aid).or_insert_with(|| {
                                (
                                    addr.clone(),
                                    ServerUdpDispatcher::with_tx(
                                        d_tun.clone(),
                                        d_cfg.clone(),
                                        "Halo",
                                        peer,
                                        Some(user.clone()),
                                        aid,
                                        resp_tx.clone(),
                                        d_cancel.child_token(),
                                    ),
                                    FragAssembler::default(),
                                    Instant::now(),
                                )
                            });
                        if has_addr {
                            *reg_addr = addr.clone();
                        }
                        *last = Instant::now();
                        if fc <= 1 {
                            let _ = disp.send(addr, payload).await;
                        } else if let Some((full, ca)) =
                            reasm.insert(pid, fid, fc, Some(addr.clone()), payload)
                        {
                            let _ = disp.send(ca.unwrap_or(addr), &full).await;
                        }
                    }
                }
            }
            for (_, (_, mut d, _, _)) in sessions {
                d.teardown();
            }
        });
    }

    loop {
        let bi = tokio::select! {
            biased;
            _ = conn_cancel.cancelled() => break,
            r = conn.accept_bi() => match r {
                Ok(pair) => pair,
                Err(_) => break,
            }
        };
        let (c_ctx, c_cfg, c_tun, c_cancel, c_authed, c_notify) = (
            ctx.clone(),
            cfg.clone(),
            tun.clone(),
            conn_cancel.clone(),
            authed_user.clone(),
            auth_notify.clone(),
        );
        tokio::spawn(async move {
            let (mut send, mut recv) = bi;
            let Ok(hdrs) = timed(
                HS_TIMEOUT,
                read_h3_headers_map(&mut recv, "HALO H3"),
                "HALO H3 headers timeout",
            )
            .await
            else {
                return;
            };
            let token = extract_bearer_or_cookie_token(
                hdrs.get("authorization").map(String::as_str),
                hdrs.get("cookie").map(String::as_str),
            );
            let Some((user, profile)) = token.and_then(|t| c_ctx.auth.verify(t, &ekm)) else {
                let method = hdrs.get(":method").map(String::as_str).unwrap_or("GET");
                let path = hdrs.get(":path").map(String::as_str).unwrap_or("/");
                let _ = send.write_all(&build_h3_decoy_response(method, path)).await;
                let _ = send.finish();
                return;
            };
            let _ = c_authed.set(user.clone());
            c_notify.notify_waiters();
            let resp = encode_h3_response_headers(
                "200",
                &[
                    ("content-type", "application/octet-stream"),
                    ("cache-control", "no-store"),
                ],
            );
            if send.write_all(&resp).await.is_err() {
                return;
            }
            if let Err(e) = dispatch_halo_stream(
                HaloOuter::Boxed(Box::new(QuicBiStream { send, recv })),
                BytesMut::new(),
                peer,
                user,
                profile,
                c_ctx.udp,
                c_cfg,
                c_tun,
                c_cancel,
            )
            .await
            {
                klog_debug!("[HALO] QUIC stream {peer}: {e:#}");
            }
        });
    }
    conn_cancel.cancel();
    Ok(())
}

fn send_h2_decoy(
    req: &http::Request<h2::RecvStream>,
    respond: &mut h2::server::SendResponse<Bytes>,
    alt_svc_port: Option<u16>,
) {
    let method = req.method().as_str();
    let (status, _, body) = decoy_status_and_body(method, req.uri().path());
    let is_head = method == "HEAD";
    let mut rb = http::Response::builder()
        .status(status)
        .header("server", "nginx")
        .header("content-type", "text/html; charset=utf-8")
        .header("cache-control", "public, max-age=300")
        .header("content-length", body.len().to_string());
    if let Some(p) = alt_svc_port {
        rb = rb.header("alt-svc", format!("h3=\":{p}\"; ma=86400"));
    }
    if let Ok(resp) = rb.body(()) {
        if let Ok(mut send) = respond.send_response(resp, is_head) {
            if !is_head {
                let _ = send.send_data(Bytes::from_static(body), true);
            }
        }
    }
}

async fn handle_halo_tcp_conn(
    tcp: TcpStream,
    peer: SocketAddr,
    tls_cfg: Arc<rustls::ServerConfig>,
    ctx: Arc<HaloServerCtx>,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let mut tls =
        RustlsRecordStream::accept(Box::new(tcp) as BoxedStream, tls_cfg, HS_TIMEOUT).await?;
    let mut ekm = [0u8; 32];
    tls.engine()
        .export_keying_material(&mut ekm, EKM_LABEL, EKM_CTX)?;

    if tls.engine().alpn_protocol() == Some(b"h2") {
        let mut h2_conn = timed(
            HS_TIMEOUT,
            h2::server::handshake(tls),
            "HALO H2 handshake timeout",
        )
        .await?;
        let conn_cancel = cancel.child_token();
        while let Some(res) = tokio::select! {
            biased;
            _ = conn_cancel.cancelled() => None,
            r = h2_conn.accept() => r,
        } {
            let Ok((req, mut respond)) = res else {
                break;
            };
            let hdr_str = |k| req.headers().get(k).and_then(|v| v.to_str().ok());
            let token = extract_bearer_or_cookie_token(hdr_str("authorization"), hdr_str("cookie"));
            let Some((user, profile)) = token.and_then(|t| ctx.auth.verify(t, &ekm)) else {
                send_h2_decoy(&req, &mut respond, ctx.alt_svc_port);
                continue;
            };
            let Ok(resp) = http::Response::builder()
                .status(200)
                .header("content-type", "application/octet-stream")
                .header("cache-control", "no-store")
                .body(())
            else {
                continue;
            };
            let Ok(send) = respond.send_response(resp, false) else {
                continue;
            };
            let h2_stream = H2Stream::from_server_parts(send, req.into_body(), false);
            let (c_udp, c_cfg, c_tun, c_cancel) =
                (ctx.udp, cfg.clone(), tun.clone(), conn_cancel.clone());
            tokio::spawn(async move {
                if let Err(e) = dispatch_halo_stream(
                    HaloOuter::Boxed(Box::new(h2_stream)),
                    BytesMut::new(),
                    peer,
                    user,
                    profile,
                    c_udp,
                    c_cfg,
                    c_tun,
                    c_cancel,
                )
                .await
                {
                    klog_debug!("[HALO] H2 stream {peer}: {e:#}");
                }
            });
        }
        conn_cancel.cancel();
        return Ok(());
    }

    let (raw, end) = timed(
        HS_TIMEOUT,
        async {
            let (mut raw, mut tmp) = (Vec::with_capacity(512), [0u8; 1024]);
            loop {
                if raw.len() >= 8192 {
                    bail!("HALO HTTP/1.1 header > 8192B");
                }
                let prev = raw.len();
                let n = tls.read(&mut tmp).await?;
                if n == 0 {
                    bail!("EOF reading HALO HTTP/1.1 request");
                }
                raw.extend_from_slice(&tmp[..n]);
                let sc = prev.saturating_sub(3);
                if let Some(p) = raw[sc..].windows(4).position(|w| w == b"\r\n\r\n") {
                    break Ok::<_, anyhow::Error>((raw, sc + p + 4));
                }
            }
        },
        "HALO HTTP/1.1 header timeout",
    )
    .await?;

    let (method, path, auth_hdr, cookie_hdr) = parse_http1_request_meta(&raw[..end]);
    let token = extract_bearer_or_cookie_token(auth_hdr.as_deref(), cookie_hdr.as_deref());
    let Some((user, profile)) = token.and_then(|t| ctx.auth.verify(t, &ekm)) else {
        if let Some(fb) = &ctx.fallback {
            return relay_tcp_fallback(tls, &raw, fb, &tun.dns, cancel).await;
        }
        let decoy = build_http1_decoy_response(&method, &path, ctx.alt_svc_port);
        let _ = tls.write_all(&decoy).await;
        let _ = tls.flush().await;
        let _ = tls.shutdown().await;
        return Ok(());
    };

    tls.write_all(
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
    )
    .await?;
    tls.flush().await?;

    dispatch_halo_stream(
        HaloOuter::Splice(tls),
        BytesMut::from(&raw[end..]),
        peer,
        user,
        profile,
        ctx.udp,
        cfg,
        tun,
        cancel,
    )
    .await
}

pub async fn start_halo_listener(
    bind: SocketAddr,
    cfg: ListenerConfig,
    workdir: &Path,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let net = cfg
        .network
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let allow_cdn = matches!(
        cfg.flow
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref(),
        Some("halo-cdn" | "cdn")
    );
    let enable_quic = match net.as_str() {
        "" | "auto" => !allow_cdn,
        "quic" | "h3" => true,
        _ => false,
    };
    let enable_tcp = matches!(net.as_str(), "" | "auto" | "h2" | "tcp");
    let ctx = Arc::new(HaloServerCtx::from_listener(&cfg, enable_quic)?);

    if enable_quic {
        let mut tr = base_quic_transport(64);
        tr.datagram_send_buffer_size(2 << 20);
        let (c_ctx, c_cfg, c_tun, c_sd) = (ctx.clone(), cfg.clone(), tun.clone(), cancel.clone());
        spawn_quic_server(
            bind,
            &cfg,
            workdir,
            tr,
            "HALO",
            cancel.clone(),
            move |inc| {
                handle_halo_quic_conn(
                    inc,
                    c_ctx.clone(),
                    c_cfg.clone(),
                    c_tun.clone(),
                    c_sd.clone(),
                )
            },
        )?;
    }

    if enable_tcp {
        let tls_cfg = build_listener_tls(&cfg, workdir, &["h2", "http/1.1"])?;
        let tcp_ln = bind_server_tcp(bind)?;
        let (c_ctx, c_cfg, c_tun, c_sd) = (ctx.clone(), cfg.clone(), tun.clone(), cancel.clone());
        spawn_tcp_accept_loop(tcp_ln, "HALO", cancel, move |s, peer| {
            handle_halo_tcp_conn(
                s,
                peer,
                tls_cfg.clone(),
                c_ctx.clone(),
                c_cfg.clone(),
                c_tun.clone(),
                c_sd.clone(),
            )
        });
    }

    Ok(())
}
