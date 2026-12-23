use super::{
    bind_server_tcp, build_listener_tls, collect_listener_passwords, make_server_meta,
    parse_listener_fallback, spawn_quic_server, spawn_tcp_accept_loop, ServerUdpDispatcher,
    HS_TIMEOUT,
};
use crate::{
    common::{
        stream::{BoxedStream, PrefixedStream},
        FastMap, Network, TargetAddr,
    },
    config::ListenerConfig,
    dns::DnsResolver,
    klog_debug,
    proxy::outbound::{
        apply_quic_congestion, halo_quic_server_transport, open_h3_ctrl_uni,
        parse_salamander_pw_opt, FragAssembler, PriorityQuicBiStream, QuicBiStream,
    },
    transport::{
        clean_path, dial_direct_tcp,
        h2::{
            encode_h3_data_frame, encode_h3_response_headers, h2_server_handshake,
            read_h3_headers_map, H2Stream,
        },
        halo::{
            build_http1_decoy_response, decode_halo_quic_dgram, decoy_status_and_body,
            derive_0rtt_bind_key, encode_halo_stream_udp, extract_bearer_or_cookie_token,
            extract_h2_token, for_each_halo_quic_dgram, parse_halo_stream_udp_frame,
            parse_http1_request_meta, read_initial_frame_buf, sanitize_hdr_val, FastStreamAccount,
            HaloOuter, HaloProfile, HaloServerAuth, HaloStream, HaloTelemetry, StreamUdpFrame,
            AUTH_MODE_0RTT, AUTH_MODE_EKM, EKM_CTX, EKM_LABEL, FAST_STREAM_MAGIC, FLAG_SPLICE_CAP,
            FRAME_FIN, FRAME_OPEN_TCP, FRAME_OPEN_UDP, HALO_ECHO_TARGET, HINT_LOW_LATENCY,
        },
        http_status, read_http_raw, relay_tcp_fallback, timed,
        vision::RustlsRecordStream,
    },
    tunnel::Tunnel,
};
use anyhow::{bail, Result};
use bytes::{Buf, Bytes, BytesMut};
use dashmap::DashMap;
use std::{
    net::SocketAddr,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::*},
        Arc, OnceLock,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{mpsc, Notify, OwnedSemaphorePermit, Semaphore},
};
use tokio_util::sync::CancellationToken;

const MAX_UNAUTHED_DECOY_DIRECT: usize = 8;
const MAX_UNAUTHED_DECOY_CDN: usize = 64;
const MAX_CONCURRENT_HS: usize = 512;
const MAX_CONCURRENT_DECOY_FETCH: usize = 16;

fn is_cdn_flow(flow: Option<&str>) -> bool {
    matches!(
        flow.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("halo-cdn" | "cdn")
    )
}

struct HaloServerCtx {
    auth: Arc<HaloServerAuth>,
    fallback: Option<TargetAddr>,
    alt_svc_port: Option<u16>,
    allow_cdn: bool,
    udp: bool,
    hs_sem: Arc<Semaphore>,
    decoy_sem: Arc<Semaphore>,
}

impl HaloServerCtx {
    fn from_listener(cfg: &ListenerConfig, enable_quic: bool) -> Result<Self> {
        let allow_cdn = is_cdn_flow(cfg.flow.as_deref());
        let raw_users: Vec<(String, String)> = collect_listener_passwords(cfg, "HALO")?
            .into_iter()
            .map(|(n, pw, _)| (n, pw))
            .collect();
        let auth = Arc::new(HaloServerAuth::new(raw_users, allow_cdn)?);
        HaloTelemetry::global().register_auth(Arc::downgrade(&auth));
        Ok(Self {
            auth,
            fallback: parse_listener_fallback(cfg.fallback.as_deref())?,
            alt_svc_port: enable_quic.then_some(cfg.port),
            allow_cdn,
            udp: cfg.udp.unwrap_or(true),
            hs_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_HS)),
            decoy_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DECOY_FETCH)),
        })
    }

    fn try_acquire_hs(&self) -> Option<OwnedSemaphorePermit> {
        match self.hs_sem.clone().try_acquire_owned() {
            Ok(p) => Some(p),
            Err(_) => {
                HaloTelemetry::global()
                    .hs_overload_rejects
                    .fetch_add(1, Relaxed);
                None
            }
        }
    }
}

async fn fetch_fallback_decoy(
    fb: &TargetAddr,
    dns: &DnsResolver,
    method: &str,
    host: &str,
    path: &str,
) -> Option<(u16, String, Vec<u8>)> {
    if !matches!(method, "GET" | "HEAD") {
        return None;
    }
    let (fb_host, fb_ip, fb_port) = match fb {
        TargetAddr::Ip(sa) => (String::new(), Some(sa.ip()), sa.port()),
        TargetAddr::Domain(h, p) => (h.clone(), None, *p),
    };
    let req_host = if host.trim().is_empty() {
        fb.host_port_string()
    } else {
        sanitize_hdr_val(host)
    };
    let req_path = sanitize_hdr_val(&clean_path(path));
    let req = format!(
        "{method} {req_path} HTTP/1.1\r\nHost: {req_host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
    );
    let raw = timed(
        Duration::from_secs(3),
        async {
            let mut up =
                dial_direct_tcp(dns, &fb_host, fb_ip, fb_port, true, Duration::from_secs(2))
                    .await?;
            up.write_all(req.as_bytes()).await?;
            up.flush().await?;
            let mut out = Vec::with_capacity(4096);
            let mut tmp = [0u8; 4096];
            while out.len() < 256 * 1024 {
                let n = up.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                let take = n.min(256 * 1024 - out.len());
                out.extend_from_slice(&tmp[..take]);
            }
            Ok::<_, anyhow::Error>(out)
        },
        "HALO fallback fetch timeout",
    )
    .await
    .ok()?;
    let hdr_end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let (Some(code), _) = http_status(&raw[..hdr_end]) else {
        return None;
    };
    let hdr_str = std::str::from_utf8(&raw[..hdr_end]).ok()?;
    let mut content_type = "text/html; charset=utf-8".to_string();
    for line in hdr_str.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-type") && !v.trim().is_empty() {
                content_type = v.trim().to_string();
            }
        }
    }
    let body = if method == "HEAD" {
        Vec::new()
    } else {
        raw[hdr_end + 4..].to_vec()
    };
    Some((code, content_type, body))
}

async fn resolve_decoy_response(
    ctx: &HaloServerCtx,
    dns: &DnsResolver,
    method: &str,
    host: &str,
    path: &str,
) -> (u16, String, Vec<u8>, bool) {
    HaloTelemetry::global()
        .decoy_responses
        .fetch_add(1, Relaxed);
    if let Some(fb) = &ctx.fallback {
        if let Ok(_permit) = ctx.decoy_sem.try_acquire() {
            if let Some((code, ct, body)) = fetch_fallback_decoy(fb, dns, method, host, path).await
            {
                return (code, ct, body, false);
            }
        }
    }
    let (code, _, body) = decoy_status_and_body(method, path);
    (code, "text/html; charset=utf-8".into(), body.to_vec(), true)
}

#[inline]
fn same_assoc_target(map: &DashMap<u16, Option<TargetAddr>>, aid: u16, src: &TargetAddr) -> bool {
    map.get(&aid)
        .is_some_and(|t| t.as_ref().is_some_and(|a| *a == *src))
}

const HALO_STREAM_FALLBACK_AID: u16 = 1;

struct HaloUdpSessions {
    sessions: FastMap<u16, (ServerUdpDispatcher<u16>, FragAssembler, Option<TargetAddr>)>,
    echo_reasm: FragAssembler,
    assoc_targets: Arc<DashMap<u16, Option<TargetAddr>>>,
    never_compact_aid: Option<u16>,
    resp_tx: mpsc::Sender<(u16, Vec<u8>, TargetAddr)>,
    tun: Arc<Tunnel>,
    cfg: ListenerConfig,
    peer: SocketAddr,
    user: String,
    cancel: CancellationToken,
}

type HaloUdpRespRx = mpsc::Receiver<(u16, Vec<u8>, TargetAddr)>;
type HaloUdpInit = (
    HaloUdpSessions,
    Arc<DashMap<u16, Option<TargetAddr>>>,
    HaloUdpRespRx,
);

impl HaloUdpSessions {
    fn new(
        peer: SocketAddr,
        user: String,
        cfg: ListenerConfig,
        tun: Arc<Tunnel>,
        cancel: CancellationToken,
        never_compact_aid: Option<u16>,
    ) -> HaloUdpInit {
        let (resp_tx, resp_rx) = mpsc::channel(1024);
        let assoc_targets = Arc::new(DashMap::new());
        let me = Self {
            sessions: FastMap::default(),
            echo_reasm: FragAssembler::default(),
            assoc_targets: assoc_targets.clone(),
            never_compact_aid,
            resp_tx,
            tun,
            cfg,
            peer,
            user,
            cancel,
        };
        (me, assoc_targets, resp_rx)
    }

    async fn dispatch(
        &mut self,
        aid: u16,
        pid: u16,
        fid: usize,
        fc: u8,
        opt_addr: Option<TargetAddr>,
        payload: &[u8],
    ) {
        let tel = HaloTelemetry::global();
        tel.udp_dgrams_rx.fetch_add(1, Relaxed);
        if aid == 0 {
            if fc <= 1 {
                let _ =
                    self.resp_tx
                        .try_send((0, payload.to_vec(), TargetAddr::Ip(HALO_ECHO_TARGET)));
            } else {
                let assembled = self.echo_reasm.insert(pid, fid, fc, None, payload);
                let exp = self.echo_reasm.drain_expired();
                if exp > 0 {
                    tel.udp_frag_timeouts.fetch_add(exp, Relaxed);
                }
                if let Some((full, _)) = assembled {
                    tel.udp_frags_reassembled.fetch_add(1, Relaxed);
                    let _ = self
                        .resp_tx
                        .try_send((0, full, TargetAddr::Ip(HALO_ECHO_TARGET)));
                }
            }
            return;
        }
        let (disp, reasm, addr) = if let Some((disp, reasm, cached)) = self.sessions.get_mut(&aid) {
            let addr = match opt_addr {
                Some(a) => {
                    if cached.as_ref() != Some(&a) && cached.is_some() {
                        *cached = None;
                        self.assoc_targets.insert(aid, None);
                    }
                    a
                }
                None => match cached.clone() {
                    Some(a) => a,
                    None => {
                        tel.udp_queue_drops.fetch_add(1, Relaxed);
                        return;
                    }
                },
            };
            disp.touch();
            (disp, reasm, addr)
        } else {
            let Some(addr) = opt_addr else {
                tel.udp_queue_drops.fetch_add(1, Relaxed);
                return;
            };
            if self.sessions.len() >= 512 {
                tel.udp_queue_drops.fetch_add(1, Relaxed);
                return;
            }
            let cached_init = if self.never_compact_aid == Some(aid) {
                None
            } else {
                Some(addr.clone())
            };
            self.assoc_targets.insert(aid, cached_init.clone());
            tel.udp_sessions_opened.fetch_add(1, Relaxed);
            tel.udp_sessions_active.fetch_add(1, Relaxed);
            let (disp, reasm, _) = self.sessions.entry(aid).or_insert_with(|| {
                (
                    ServerUdpDispatcher::with_tx(
                        self.tun.clone(),
                        self.cfg.clone(),
                        "Halo",
                        self.peer,
                        Some(self.user.clone()),
                        aid,
                        self.resp_tx.clone(),
                        self.cancel.child_token(),
                    ),
                    FragAssembler::default(),
                    cached_init,
                )
            });
            (disp, reasm, addr)
        };
        if fc <= 1 {
            let _ = disp.send(addr, payload).await;
        } else {
            let assembled = reasm.insert(pid, fid, fc, Some(addr.clone()), payload);
            let exp = reasm.drain_expired();
            if exp > 0 {
                tel.udp_frag_timeouts.fetch_add(exp, Relaxed);
            }
            if let Some((full, ca)) = assembled {
                tel.udp_frags_reassembled.fetch_add(1, Relaxed);
                let _ = disp.send(ca.unwrap_or(addr), &full).await;
            }
        }
    }

    fn sweep_idle(&mut self) {
        let mut frag_exp = self.echo_reasm.drain_expired();
        let expired: Vec<u16> = self
            .sessions
            .iter_mut()
            .filter_map(|(&aid, (disp, reasm, _))| {
                frag_exp += reasm.drain_expired();
                disp.is_idle_expired().then_some(aid)
            })
            .collect();
        if frag_exp > 0 {
            HaloTelemetry::global()
                .udp_frag_timeouts
                .fetch_add(frag_exp, Relaxed);
        }
        for aid in expired {
            if let Some((d, _, _)) = self.sessions.remove(&aid) {
                d.teardown();
                HaloTelemetry::global()
                    .udp_sessions_active
                    .fetch_sub(1, Relaxed);
            }
            self.assoc_targets.remove(&aid);
        }
    }

    fn teardown_all(mut self) {
        let n = self.sessions.len() as u64;
        let mut frag_exp = self.echo_reasm.drain_expired();
        for (_, (d, mut reasm, _)) in self.sessions {
            frag_exp += reasm.drain_expired();
            d.teardown();
        }
        if frag_exp > 0 {
            HaloTelemetry::global()
                .udp_frag_timeouts
                .fetch_add(frag_exp, Relaxed);
        }
        if n > 0 {
            HaloTelemetry::global()
                .udp_sessions_active
                .fetch_sub(n, Relaxed);
        }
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
    let (mut table, assoc_w, mut resp_rx) = HaloUdpSessions::new(
        peer,
        user,
        cfg,
        tun,
        child_cancel.clone(),
        Some(HALO_STREAM_FALLBACK_AID),
    );

    let read_fut = async {
        let mut sweep = tokio::time::interval(table.cfg.udp_sweep_interval());
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            loop {
                match parse_halo_stream_udp_frame(&rx_buf) {
                    Err(_) => return,
                    Ok(None) => break,
                    Ok(Some(StreamUdpFrame::Fin { .. })) => return,
                    Ok(Some(StreamUdpFrame::Other { total })) => rx_buf.advance(total),
                    Ok(Some(StreamUdpFrame::Dgram {
                        aid,
                        addr,
                        payload_range: (po, pe),
                        total,
                    })) => {
                        table.dispatch(aid, 0, 0, 1, addr, &rx_buf[po..pe]).await;
                        rx_buf.advance(total);
                    }
                }
            }
            if rx_buf.is_empty() {
                rx_buf.clear();
            }
            rx_buf.reserve(16 * 1024);
            tokio::select! {
                biased;
                _ = sweep.tick() => table.sweep_idle(),
                r = rd.read_buf(&mut rx_buf) => match r {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    };

    let write_fut = async {
        let mut pkt = BytesMut::with_capacity(4096);
        while let Some(first) = resp_rx.recv().await {
            pkt.clear();
            let mut batch_cnt = 0u64;
            let mut cur = Some(first);
            while let Some((aid, data, src)) = cur.take() {
                let omit_addr = aid == 0 || same_assoc_target(&assoc_w, aid, &src);
                if encode_halo_stream_udp(&mut pkt, aid, (!omit_addr).then_some(&src), &data)
                    .is_err()
                {
                    HaloTelemetry::global()
                        .udp_oversize_drops
                        .fetch_add(1, Relaxed);
                } else {
                    batch_cnt += 1;
                }
                if batch_cnt < 16 && pkt.len() < 32 * 1024 {
                    cur = resp_rx.try_recv().ok();
                }
            }
            if pkt.is_empty() {
                continue;
            }
            if wr.write_all(&pkt).await.is_err() || wr.flush().await.is_err() {
                break;
            }
            HaloTelemetry::global()
                .udp_dgrams_tx
                .fetch_add(batch_cnt, Relaxed);
        }
    };

    tokio::select! {
        biased;
        _ = child_cancel.cancelled() => {}
        _ = read_fut => {}
        _ = write_fut => {}
    }
    child_cancel.cancel();
    table.teardown_all();
    Ok(())
}

#[cfg(feature = "bench")]
static BENCH_DOWN_BLOCK: [u8; 65536] = [0x42; 65536];
#[cfg(feature = "bench")]
const MAX_BENCH_BYTES: usize = 256 * 1024 * 1024;

#[cfg(feature = "bench")]
async fn serve_halo_bench_tcp_stream(mut s: BoxedStream) -> Result<()> {
    let mut buf = BytesMut::with_capacity(2048);
    let hdr_end = timed(
        Duration::from_secs(10),
        async {
            loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    return Ok::<_, anyhow::Error>(pos + 4);
                }
                if buf.len() >= 8192 {
                    bail!("HALO bench HTTP header > 8192B");
                }
                if buf.len() == buf.capacity() {
                    buf.reserve(2048);
                }
                if s.read_buf(&mut buf).await? == 0 {
                    bail!("EOF before HALO bench HTTP header");
                }
            }
        },
        "HALO bench HTTP header timeout",
    )
    .await?;
    let already_body = buf.len().saturating_sub(hdr_end);
    let hdr_str = std::str::from_utf8(&buf[..hdr_end - 4]).unwrap_or("");
    let mut lines = hdr_str.split("\r\n");
    let mut parts = lines.next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("");
    let path_query = parts.next().unwrap_or("/");
    let (path, query) = match path_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_query, None),
    };
    let mut content_len: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                if let Ok(n) = v.trim().parse::<usize>() {
                    content_len = n;
                }
            }
        }
    }
    match (method, path) {
        ("GET", "/generate_204" | "/ping") => {
            timed(
                Duration::from_secs(10),
                s.write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                ),
                "HALO bench 204 write timeout",
            )
            .await?;
            timed(
                Duration::from_secs(10),
                s.flush(),
                "HALO bench 204 flush timeout",
            )
            .await?;
            let _ = s.shutdown().await;
        }
        ("GET", "/__down") => {
            let n = query
                .and_then(|q| {
                    q.split('&').find_map(|kv| {
                        kv.strip_prefix("bytes=")
                            .and_then(|v| v.parse::<usize>().ok())
                    })
                })
                .unwrap_or(8_388_608)
                .min(MAX_BENCH_BYTES);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {n}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
            );
            timed(
                Duration::from_secs(15),
                s.write_all(hdr.as_bytes()),
                "HALO bench DL header write timeout",
            )
            .await?;
            let mut rem = n;
            while rem > 0 {
                let chunk = rem.min(BENCH_DOWN_BLOCK.len());
                timed(
                    Duration::from_secs(15),
                    s.write_all(&BENCH_DOWN_BLOCK[..chunk]),
                    "HALO bench DL body write timeout",
                )
                .await?;
                rem -= chunk;
            }
            timed(
                Duration::from_secs(15),
                s.flush(),
                "HALO bench DL flush timeout",
            )
            .await?;
            let _ = s.shutdown().await;
        }
        ("POST", "/__up") => {
            let mut rem = content_len
                .min(MAX_BENCH_BYTES)
                .saturating_sub(already_body);
            let mut drain_buf = vec![0u8; 32 * 1024];
            while rem > 0 {
                let want = rem.min(drain_buf.len());
                let got = timed(
                    Duration::from_secs(20),
                    s.read(&mut drain_buf[..want]),
                    "HALO bench UL body read timeout",
                )
                .await?;
                if got == 0 {
                    bail!("EOF draining HALO bench UL body ({rem}B remaining)");
                }
                rem -= got;
            }
            timed(
                Duration::from_secs(10),
                s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nCache-Control: no-store\r\nConnection: close\r\n\r\nok",
                ),
                "HALO bench UL response write timeout",
            )
            .await?;
            timed(
                Duration::from_secs(10),
                s.flush(),
                "HALO bench UL flush timeout",
            )
            .await?;
            let _ = s.shutdown().await;
        }
        _ => {
            timed(
                Duration::from_secs(10),
                s.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                ),
                "HALO bench 404 write timeout",
            )
            .await?;
            timed(
                Duration::from_secs(10),
                s.flush(),
                "HALO bench 404 flush timeout",
            )
            .await?;
            let _ = s.shutdown().await;
        }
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
    allow_splice: bool,
    udp_allowed: bool,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    if !allow_splice {
        if rx_buf.is_empty() {
            let n = timed(
                HS_TIMEOUT,
                outer.read_buf(&mut rx_buf),
                "HALO initial frame timeout",
            )
            .await?;
            if n == 0 {
                return Ok(());
            }
        }
        if rx_buf[0] == FAST_STREAM_MAGIC {
            let sync_parsed = (rx_buf.len() >= 2).then(|| match rx_buf[1] {
                FRAME_OPEN_TCP if rx_buf.len() >= 4 => TargetAddr::parse_socks5_slice(&rx_buf[3..])
                    .ok()
                    .map(|(target, alen)| (FRAME_OPEN_TCP, Some((rx_buf[2], target)), 3 + alen)),
                FRAME_OPEN_TCP => None,
                ft => Some((ft, None, 2)),
            });
            let (ftype, tcp_info, rx_buf, outer) = if let Some(Some((ft, info, off))) = sync_parsed
            {
                rx_buf.advance(off);
                (ft, info, rx_buf, outer)
            } else {
                let mut pr = PrefixedStream::new(rx_buf[1..].to_vec(), outer);
                let (ft, info) = timed(
                    HS_TIMEOUT,
                    async {
                        let ftype = pr.read_u8().await?;
                        let tcp_info = if ftype == FRAME_OPEN_TCP {
                            let hints = pr.read_u8().await?;
                            let target = TargetAddr::read_socks5(&mut pr).await?;
                            Some((hints, target))
                        } else {
                            None
                        };
                        Ok::<_, anyhow::Error>((ftype, tcp_info))
                    },
                    "HALO fast header timeout",
                )
                .await?;
                let (rem, outer) = pr.into_parts();
                (ft, info, BytesMut::from(&rem[..]), outer)
            };
            return match (ftype, tcp_info) {
                (FRAME_OPEN_TCP, Some((_hints, target))) => {
                    if target.port() == 0 {
                        bail!("HALO target port 0");
                    }
                    HaloTelemetry::global().fast_streams.fetch_add(1, Relaxed);
                    let accounted = FastStreamAccount(outer);
                    let fast_stream: BoxedStream = if rx_buf.is_empty() {
                        Box::new(accounted)
                    } else {
                        Box::new(PrefixedStream::new(rx_buf.to_vec(), accounted))
                    };
                    #[cfg(feature = "bench")]
                    if target == TargetAddr::Ip(crate::transport::halo::HALO_BENCH_TCP_TARGET) {
                        return serve_halo_bench_tcp_stream(fast_stream).await;
                    }
                    let meta =
                        make_server_meta(Network::Tcp, "Halo", &cfg, peer, Some(user), target);
                    tun.handle_tcp_stream(fast_stream, meta).await
                }
                (FRAME_OPEN_UDP, _) => {
                    if !udp_allowed {
                        bail!("HALO UDP disabled on '{}'", cfg.name);
                    }
                    run_halo_udp_stream(outer, rx_buf, peer, user, cfg, tun, cancel).await
                }
                (other, _) => bail!("HALO unexpected fast frame 0x{other:02x}"),
            };
        }
    }
    let (flags, ftype, sid, mut payload) = timed(
        HS_TIMEOUT,
        read_initial_frame_buf(&mut outer, &mut rx_buf),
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
            if target.port() == 0 {
                bail!("HALO target port 0");
            }
            let init_plain = payload.split_off(1 + alen);
            let halo_stream = HaloStream::new_server_buf(
                outer,
                sid,
                profile,
                rx_buf,
                init_plain,
                allow_splice && (flags & FLAG_SPLICE_CAP) != 0,
            );
            #[cfg(feature = "bench")]
            if target == TargetAddr::Ip(crate::transport::halo::HALO_BENCH_TCP_TARGET) {
                return serve_halo_bench_tcp_stream(Box::new(halo_stream)).await;
            }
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

fn spawn_halo_quic_udp(
    conn: quinn::Connection,
    peer: SocketAddr,
    user: String,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) {
    let (mut table, tx_assocs, mut resp_rx) =
        HaloUdpSessions::new(peer, user, cfg, tun, cancel.clone(), None);

    // Dedicated TX task: never blocked by cold DNS/dial inside RX loop.
    {
        let (dc, tx_cancel) = (conn.clone(), cancel.clone());
        tokio::spawn(async move {
            let mut next_pid: u16 = 1;
            loop {
                let (aid, data, src) = tokio::select! {
                    biased;
                    _ = tx_cancel.cancelled() => break,
                    r = resp_rx.recv() => match r {
                        Some(v) => v,
                        None => break,
                    }
                };
                let omit_addr = aid == 0 || same_assoc_target(&tx_assocs, aid, &src);
                let pid = next_pid;
                next_pid = next_pid.wrapping_add(1);
                let max_d = dc.max_datagram_size().unwrap_or(1200);
                let mut sent_ok = true;
                let res = for_each_halo_quic_dgram(
                    &data,
                    aid,
                    pid,
                    (!omit_addr).then_some(&src),
                    max_d,
                    |pkt| {
                        if sent_ok && dc.send_datagram(pkt).is_err() {
                            sent_ok = false;
                            HaloTelemetry::global()
                                .udp_queue_drops
                                .fetch_add(1, Relaxed);
                        }
                        Ok(())
                    },
                );
                if res.is_err() {
                    HaloTelemetry::global()
                        .udp_oversize_drops
                        .fetch_add(1, Relaxed);
                } else if sent_ok {
                    HaloTelemetry::global().udp_dgrams_tx.fetch_add(1, Relaxed);
                }
            }
        });
    }

    // Dedicated RX task with explicit idle session teardown.
    tokio::spawn(async move {
        let mut sweep = tokio::time::interval(table.cfg.udp_sweep_interval());
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = sweep.tick() => table.sweep_idle(),
                r = conn.read_datagram() => {
                    let Ok(raw) = r else { break };
                    if let Some((aid, pid, fid, fc, opt_addr, payload)) =
                        decode_halo_quic_dgram(&raw)
                    {
                        table.dispatch(aid, pid, fid, fc, opt_addr, payload).await;
                    }
                }
            }
        }
        table.teardown_all();
    });
}

struct HaloQuicConnAuth {
    authed: OnceLock<(String, HaloProfile)>,
    rejected: AtomicBool,
    notify: Notify,
}

impl HaloQuicConnAuth {
    fn new() -> Self {
        Self {
            authed: OnceLock::new(),
            rejected: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    fn get(&self) -> Option<&(String, HaloProfile)> {
        self.authed.get()
    }

    fn set_ok(&self, val: (String, HaloProfile)) {
        let _ = self.authed.set(val);
        self.notify.notify_waiters();
    }

    fn mark_rejected(&self) {
        self.rejected.store(true, Release);
        self.notify.notify_waiters();
    }

    async fn wait_authed(
        &self,
        unauth_cnt: &AtomicUsize,
        to: Duration,
    ) -> Option<(String, HaloProfile)> {
        if let Some(v) = self.authed.get() {
            return Some(v.clone());
        }
        if self.rejected.load(Acquire) || unauth_cnt.load(Acquire) > 0 {
            return None;
        }
        let fut = self.notify.notified();
        tokio::pin!(fut);
        fut.as_mut().enable();
        if let Some(v) = self.authed.get() {
            return Some(v.clone());
        }
        if self.rejected.load(Acquire) || unauth_cnt.load(Acquire) > 0 {
            return None;
        }
        let _ = tokio::time::timeout(to, fut).await;
        self.authed.get().cloned()
    }
}

fn note_unauth_reject(
    authed: &OnceLock<(String, HaloProfile)>,
    count: &AtomicUsize,
    conn: &quinn::Connection,
    cancel: &CancellationToken,
) {
    if authed.get().is_none() && count.fetch_add(1, AcqRel) + 1 >= MAX_UNAUTHED_DECOY_DIRECT {
        conn.close(0x100u32.into(), b"");
        cancel.cancel();
    }
}

async fn handle_halo_quic_conn(
    incoming: quinn::Incoming,
    ctx: Arc<HaloServerCtx>,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let Some(hs_permit) = ctx.try_acquire_hs() else {
        return Ok(());
    };
    let connecting = incoming.accept()?;
    let (conn, zr_opt) = match connecting.into_0rtt() {
        Ok((c, z)) => (c, Some(z)),
        Err(c) => (
            timed(HS_TIMEOUT, c, "HALO QUIC handshake timeout").await?,
            None,
        ),
    };
    let peer = conn.remote_address();

    let conn_cancel = cancel.child_token();
    let conn_auth = Arc::new(HaloQuicConnAuth::new());
    let udp_started = Arc::new(AtomicBool::new(false));
    let unauthed_count = Arc::new(AtomicUsize::new(0));

    // Single watchdog: hold hs_permit until 0-RTT confirmation finishes (if any), exit
    // immediately once confirmed AND authenticated, and close after HS_TIMEOUT otherwise.
    {
        let permit = zr_opt.is_some().then_some(hs_permit);
        let (wc, wa, wcan) = (conn.clone(), conn_auth.clone(), conn_cancel.clone());
        tokio::spawn(async move {
            let deadline = tokio::time::sleep(HS_TIMEOUT);
            tokio::pin!(deadline);
            if let Some(zr) = zr_opt {
                let _permit = permit;
                tokio::select! {
                    biased;
                    _ = wcan.cancelled() => return,
                    _ = zr => {}
                    _ = &mut deadline => {
                        wc.close(0x100u32.into(), b"");
                        wcan.cancel();
                        return;
                    }
                }
            }
            loop {
                if wa.get().is_some() {
                    return;
                }
                let notif = wa.notify.notified();
                tokio::pin!(notif);
                notif.as_mut().enable();
                if wa.get().is_some() {
                    return;
                }
                tokio::select! {
                    biased;
                    _ = wcan.cancelled() => return,
                    _ = &mut notif => {}
                    _ = &mut deadline => {
                        if wa.get().is_none() {
                            wc.close(0x100u32.into(), b"");
                            wcan.cancel();
                        }
                        return;
                    }
                }
            }
        });
    }

    let _srv_ctrl = open_h3_ctrl_uni(&conn).await;

    loop {
        let bi = tokio::select! {
            biased;
            _ = conn_cancel.cancelled() => break,
            r = conn.accept_bi() => match r {
                Ok(pair) => pair,
                Err(_) => break,
            }
        };
        let (c_conn, c_ctx, c_cfg, c_tun, c_cancel, c_auth, c_udp, c_unauth) = (
            conn.clone(),
            ctx.clone(),
            cfg.clone(),
            tun.clone(),
            conn_cancel.clone(),
            conn_auth.clone(),
            udp_started.clone(),
            unauthed_count.clone(),
        );
        tokio::spawn(async move {
            let (mut send, mut recv) = bi;
            let mut pre = BytesMut::with_capacity(512);
            let Ok(first_n) = timed(
                HS_TIMEOUT,
                recv.read_buf(&mut pre),
                "HALO QUIC initial read timeout",
            )
            .await
            else {
                return;
            };
            if first_n == 0 {
                return;
            }

            if pre[0] == FAST_STREAM_MAGIC {
                let Some((user, _)) = c_auth
                    .wait_authed(&c_unauth, HS_TIMEOUT.min(Duration::from_secs(2)))
                    .await
                else {
                    note_unauth_reject(&c_auth.authed, &c_unauth, &c_conn, &c_cancel);
                    return;
                };
                let sync_parsed = (pre.len() >= 2).then(|| match pre[1] {
                    FRAME_OPEN_TCP if pre.len() >= 4 => TargetAddr::parse_socks5_slice(&pre[3..])
                        .ok()
                        .map(|(target, alen)| (FRAME_OPEN_TCP, Some((pre[2], target)), 3 + alen)),
                    FRAME_OPEN_TCP => None,
                    ft => Some((ft, None, 2)),
                });
                let (ftype, tcp_info, rem, recv) = if let Some(Some((ft, info, off))) = sync_parsed
                {
                    pre.advance(off);
                    let rem = if pre.is_empty() {
                        Vec::new()
                    } else {
                        pre.to_vec()
                    };
                    (ft, info, rem, recv)
                } else {
                    let mut pr = PrefixedStream::new(pre[1..].to_vec(), recv);
                    let parsed = timed(
                        HS_TIMEOUT,
                        async {
                            let ftype = pr.read_u8().await?;
                            let tcp_info = if ftype == FRAME_OPEN_TCP {
                                let hints = pr.read_u8().await?;
                                let target = TargetAddr::read_socks5(&mut pr).await?;
                                Some((hints, target))
                            } else {
                                None
                            };
                            Ok::<_, anyhow::Error>((ftype, tcp_info))
                        },
                        "HALO fast header timeout",
                    )
                    .await;
                    let (ft, info) = match parsed {
                        Ok(v) => v,
                        Err(e) => {
                            klog_debug!("[HALO] QUIC fast stream {peer}: {e:#}");
                            return;
                        }
                    };
                    let (rem, recv) = pr.into_parts();
                    (ft, info, rem, recv)
                };
                match (ftype, tcp_info) {
                    (FRAME_OPEN_TCP, Some((hints, target))) if target.port() != 0 => {
                        HaloTelemetry::global().fast_streams.fetch_add(1, Relaxed);
                        let low_lat = (hints & HINT_LOW_LATENCY) != 0;
                        let prio = PriorityQuicBiStream::new(send, recv, low_lat, None)
                            .with_halo_fast_bytes();
                        let fast_stream: BoxedStream = if rem.is_empty() {
                            Box::new(prio)
                        } else {
                            Box::new(PrefixedStream::new(rem, prio))
                        };
                        #[cfg(feature = "bench")]
                        if target == TargetAddr::Ip(crate::transport::halo::HALO_BENCH_TCP_TARGET) {
                            if let Err(e) = serve_halo_bench_tcp_stream(fast_stream).await {
                                klog_debug!("[HALO] QUIC fast bench TCP {peer}: {e:#}");
                            }
                            return;
                        }
                        let meta = make_server_meta(
                            Network::Tcp,
                            "Halo",
                            &c_cfg,
                            peer,
                            Some(user),
                            target,
                        );
                        if let Err(e) = c_tun.handle_tcp_stream(fast_stream, meta).await {
                            klog_debug!("[HALO] QUIC fast TCP {peer}: {e:#}");
                        }
                    }
                    (FRAME_OPEN_UDP, _) if c_ctx.udp => {
                        let prio = PriorityQuicBiStream::new(send, recv, true, None);
                        let _ = run_halo_udp_stream(
                            HaloOuter::Boxed(Box::new(prio)),
                            BytesMut::from(&rem[..]),
                            peer,
                            user,
                            c_cfg,
                            c_tun,
                            c_cancel,
                        )
                        .await;
                    }
                    _ => {}
                }
                return;
            }

            let mut pr = PrefixedStream::new(pre.into(), recv);
            let Ok(hdrs) = timed(
                HS_TIMEOUT,
                read_h3_headers_map(&mut pr, "HALO H3"),
                "HALO H3 headers timeout",
            )
            .await
            else {
                return;
            };
            let (rem, recv) = pr.into_parts();
            let token = extract_bearer_or_cookie_token(
                hdrs.get("authorization").map(String::as_str),
                hdrs.get("cookie").map(String::as_str),
            );
            let host = hdrs.get(":authority").map(String::as_str).unwrap_or("");
            let mut ekm_buf = [0u8; 32];
            let ekm_opt = c_conn
                .export_keying_material(&mut ekm_buf, EKM_LABEL, EKM_CTX)
                .ok()
                .map(|()| ekm_buf);
            let sni_bind = derive_0rtt_bind_key(host);
            let authed =
                token.and_then(|t| c_ctx.auth.verify_quic_token(t, ekm_opt.as_ref(), &sni_bind));
            let Some((user, profile, mode)) = authed else {
                c_auth.mark_rejected();
                let method = hdrs.get(":method").map(String::as_str).unwrap_or("GET");
                let path = hdrs.get(":path").map(String::as_str).unwrap_or("/");
                let (code, ct, body, is_builtin) =
                    resolve_decoy_response(&c_ctx, &c_tun.dns, method, host, path).await;
                let (st, cl) = (code.to_string(), body.len().to_string());
                let mut hlist = Vec::with_capacity(4);
                if is_builtin {
                    hlist.push(("server", "nginx"));
                    hlist.push(("cache-control", "public, max-age=300"));
                }
                hlist.push(("content-type", ct.as_str()));
                hlist.push(("content-length", cl.as_str()));
                let mut decoy_bytes = encode_h3_response_headers(&st, &hlist);
                if method != "HEAD" && !body.is_empty() {
                    decoy_bytes.extend_from_slice(&encode_h3_data_frame(&body));
                }
                let _ = send.write_all(&decoy_bytes).await;
                let _ = send.finish();
                note_unauth_reject(&c_auth.authed, &c_unauth, &c_conn, &c_cancel);
                return;
            };
            if mode == AUTH_MODE_0RTT {
                HaloTelemetry::global()
                    .zero_rtt_accepted
                    .fetch_add(1, Relaxed);
            }

            c_auth.set_ok((user.clone(), profile.clone()));
            if c_ctx.udp && c_udp.compare_exchange(false, true, AcqRel, Relaxed).is_ok() {
                spawn_halo_quic_udp(
                    c_conn.clone(),
                    peer,
                    user.clone(),
                    c_cfg.clone(),
                    c_tun.clone(),
                    c_cancel.clone(),
                );
            }

            let resp = encode_h3_response_headers(
                "200",
                &[
                    ("content-type", "application/octet-stream"),
                    ("cache-control", "no-store"),
                    ("accept-ranges", "bytes"),
                    ("x-content-type-options", "nosniff"),
                ],
            );
            if send.write_all(&resp).await.is_err() {
                return;
            }
            if let Err(e) = dispatch_halo_stream(
                HaloOuter::Boxed(Box::new(QuicBiStream { send, recv })),
                BytesMut::from(&rem[..]),
                peer,
                user,
                profile,
                false,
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

async fn send_h2_decoy(
    req: &http::Request<h2::RecvStream>,
    respond: &mut h2::server::SendResponse<Bytes>,
    ctx: &HaloServerCtx,
    dns: &DnsResolver,
) {
    let method = req.method().as_str();
    let path = req.uri().path();
    let host = req
        .uri()
        .authority()
        .map(|a| a.as_str())
        .or_else(|| req.headers().get("host").and_then(|v| v.to_str().ok()))
        .unwrap_or("");
    let (code, ct, body, is_builtin) = resolve_decoy_response(ctx, dns, method, host, path).await;
    let is_head = method == "HEAD";
    let mut rb = http::Response::builder()
        .status(code)
        .header("content-type", ct)
        .header("content-length", body.len().to_string());
    if is_builtin {
        rb = rb
            .header("server", "nginx")
            .header("cache-control", "public, max-age=300");
    }
    if let Some(p) = ctx.alt_svc_port {
        rb = rb.header("alt-svc", format!("h3=\":{p}\"; ma=86400"));
    }
    if let Ok(resp) = rb.body(()) {
        if let Ok(mut send) = respond.send_response(resp, is_head || body.is_empty()) {
            if !is_head && !body.is_empty() {
                let _ = send.send_data(Bytes::from(body), true);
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
    let Some(hs_permit) = ctx.try_acquire_hs() else {
        return Ok(());
    };
    let mut tls =
        RustlsRecordStream::accept(Box::new(tcp) as BoxedStream, tls_cfg, HS_TIMEOUT).await?;
    drop(hs_permit);
    let mut ekm = [0u8; 32];
    tls.engine()
        .export_keying_material(&mut ekm, EKM_LABEL, EKM_CTX)?;

    if tls.engine().alpn_protocol() == Some(b"h2") {
        tls.set_batch_records(true);
        let mut h2_conn = h2_server_handshake(tls, HS_TIMEOUT, "HALO H2 handshake timeout").await?;
        let conn_cancel = cancel.child_token();
        let mut authed_once = false;
        let mut decoy_cnt = 0usize;
        let max_decoy = if ctx.allow_cdn {
            MAX_UNAUTHED_DECOY_CDN
        } else {
            MAX_UNAUTHED_DECOY_DIRECT
        };
        let idle_unauth = if ctx.allow_cdn {
            Duration::from_secs(60)
        } else {
            HS_TIMEOUT
        };
        loop {
            let next_req = if authed_once {
                tokio::select! {
                    biased;
                    _ = conn_cancel.cancelled() => None,
                    r = h2_conn.accept() => r,
                }
            } else {
                tokio::select! {
                    biased;
                    _ = conn_cancel.cancelled() => None,
                    _ = tokio::time::sleep(idle_unauth) => None,
                    r = h2_conn.accept() => r,
                }
            };
            let Some(res) = next_req else {
                break;
            };
            let Ok((req, mut respond)) = res else {
                break;
            };
            let token = extract_h2_token(req.headers());
            let Some((user, profile, _)) = token.and_then(|t| ctx.auth.verify_with_mode(t, &ekm))
            else {
                send_h2_decoy(&req, &mut respond, &ctx, &tun.dns).await;
                if !authed_once {
                    decoy_cnt += 1;
                    if decoy_cnt >= max_decoy {
                        break;
                    }
                }
                continue;
            };
            authed_once = true;
            let Ok(resp) = http::Response::builder()
                .status(200)
                .header("content-type", "application/octet-stream")
                .header("cache-control", "no-store")
                .header("accept-ranges", "bytes")
                .header("x-content-type-options", "nosniff")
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
                    false,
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
        read_http_raw(&mut tls, 8192, "EOF reading HALO HTTP/1.1 request"),
        "HALO HTTP/1.1 header timeout",
    )
    .await?;

    let (method, path, auth_hdr, cookie_hdr) = parse_http1_request_meta(&raw[..end]);
    let token = extract_bearer_or_cookie_token(auth_hdr.as_deref(), cookie_hdr.as_deref());
    let Some((user, profile, auth_mode)) = token.and_then(|t| ctx.auth.verify_with_mode(t, &ekm))
    else {
        if let Some(fb) = &ctx.fallback {
            return relay_tcp_fallback(tls, &raw, fb, &tun.dns, cancel).await;
        }
        HaloTelemetry::global()
            .decoy_responses
            .fetch_add(1, Relaxed);
        let decoy = build_http1_decoy_response(&method, &path, ctx.alt_svc_port);
        let _ = tls.write_all(&decoy).await;
        let _ = tls.flush().await;
        let _ = tls.shutdown().await;
        return Ok(());
    };

    tls.write_all(
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nAccept-Ranges: bytes\r\nX-Content-Type-Options: nosniff\r\n\r\n",
    )
    .await?;
    tls.flush().await?;

    let allow_splice = auth_mode == AUTH_MODE_EKM && !ctx.allow_cdn;
    dispatch_halo_stream(
        HaloOuter::Splice(tls),
        BytesMut::from(&raw[end..]),
        peer,
        user,
        profile,
        allow_splice,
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
    let allow_cdn = is_cdn_flow(cfg.flow.as_deref());
    let enable_quic = match net.as_str() {
        "" | "auto" => !allow_cdn,
        "quic" | "h3" => true,
        _ => false,
    };
    let enable_tcp = matches!(net.as_str(), "" | "auto" | "h2" | "tcp");
    let ctx = Arc::new(HaloServerCtx::from_listener(&cfg, enable_quic)?);

    let tcp_ready = if enable_tcp {
        let tls_cfg = build_listener_tls(&cfg, workdir, &["h2", "http/1.1"])?;
        let tcp_ln = bind_server_tcp(bind)?;
        Some((tls_cfg, tcp_ln))
    } else {
        None
    };

    if enable_quic {
        let sal_obfs =
            parse_salamander_pw_opt(cfg.obfs.as_deref(), cfg.obfs_password.as_deref()).is_some();
        let mut tr = halo_quic_server_transport(64, sal_obfs);
        apply_quic_congestion(&mut tr, cfg.congestion_controller.as_deref());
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

    if let Some((tls_cfg, tcp_ln)) = tcp_ready {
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
