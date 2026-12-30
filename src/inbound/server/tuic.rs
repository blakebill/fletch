use super::{
    collect_listener_uuids, make_server_meta, spawn_quic_server, OnceAuthGate, ServerUdpDispatcher,
    HS_TIMEOUT,
};
use crate::{
    common::{Network, TargetAddr},
    config::ListenerConfig,
    klog_debug,
    proxy::outbound::{
        apply_quic_congestion, base_quic_transport,
        hysteria2::QuicBiStream,
        tuic::{
            parse_tuic_udp_packet, read_tuic_uni_slow, send_tuic_udp_packet,
            try_read_tuic_uni_fast, UniFastRead, CMD_AUTH, CMD_CONNECT, CMD_DISSOCIATE,
            CMD_HEARTBEAT, CMD_PACKET, TUIC_UNI_MAX_INFLIGHT, TUIC_UNI_MAX_LEN, TUIC_V5,
        },
        FragAssembler,
    },
    transport::timed,
    tunnel::Tunnel,
};
use anyhow::{anyhow, bail, Result};
use bytes::Bytes;
use futures_util::{stream::FuturesUnordered, StreamExt};
use parking_lot::RwLock;
use std::{collections::HashMap, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::sync::{mpsc, Semaphore};
use tokio_util::sync::CancellationToken;

const TUIC_UNI_TX_MAX_INFLIGHT: usize = 64;
const TUIC_UNI_CTRL_RESERVE: usize = 16;
const TUIC_PREAUTH_PKT_CAP: usize = 64;

struct TuicAuth {
    users: HashMap<[u8; 16], (String, String)>,
    udp: bool,
}

impl TuicAuth {
    fn from_listener(cfg: &ListenerConfig) -> Result<Self> {
        let mut users = HashMap::new();
        for e in collect_listener_uuids(cfg, "TUIC", true)? {
            users.insert(e.uuid, (e.name, e.password));
        }
        Ok(Self {
            users,
            udp: cfg.udp.unwrap_or(true),
        })
    }
}

type TuicConnAuth = OnceAuthGate<String>;

async fn wait_tuic_auth(auth: &TuicConnAuth, to: Duration) -> Result<String> {
    auth.wait_timeout(to)
        .await
        .map_err(|_| anyhow!("TUIC auth wait timeout"))?
        .ok_or_else(|| anyhow!("TUIC not authenticated"))
}

struct TuicUdpSession {
    disp: ServerUdpDispatcher<u16>,
    reasm: FragAssembler,
}

fn sweep_tuic_sessions(
    sessions: &mut HashMap<u16, TuicUdpSession>,
    reply_modes: &RwLock<HashMap<u16, bool>>,
) {
    let mut expired = Vec::new();
    sessions.retain(|&id, s| {
        s.disp.sweep_dead();
        let keep = !s.disp.is_idle_expired();
        if !keep {
            expired.push(id);
        }
        keep
    });
    if !expired.is_empty() {
        let mut modes = reply_modes.write();
        for id in expired {
            modes.remove(&id);
        }
    }
}

async fn handle_tuic_connection(
    incoming: quinn::Incoming,
    auth: Arc<TuicAuth>,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let conn = timed(
        HS_TIMEOUT,
        async { incoming.await },
        "TUIC QUIC handshake timeout",
    )
    .await?;
    let peer = conn.remote_address();
    let conn_cancel = cancel.child_token();
    let conn_auth = Arc::new(TuicConnAuth::new());

    {
        let (ca, c, cc) = (conn_auth.clone(), conn.clone(), conn_cancel.clone());
        tokio::spawn(async move {
            tokio::select! {
                _ = cc.cancelled() => {}
                res = wait_tuic_auth(&ca, Duration::from_secs(8)) => {
                    if res.is_err() {
                        c.close(0x101u32.into(), b"auth timeout");
                        cc.cancel();
                    }
                }
            }
        });
    }

    let (udp_tx, dissoc_tx) = if auth.udp {
        let (tx, mut rx) = mpsc::channel::<(Bytes, bool)>(256);
        let (dtx, mut drx) = mpsc::channel::<u16>(256);
        let (dc, dca, dcfg, dtun, dcan) = (
            conn.clone(),
            conn_auth.clone(),
            cfg.clone(),
            tun.clone(),
            conn_cancel.clone(),
        );
        tokio::spawn(async move {
            let user = tokio::select! {
                biased;
                _ = dcan.cancelled() => return,
                r = wait_tuic_auth(&dca, Duration::from_secs(8)) => match r {
                    Ok(u) => u,
                    Err(_) => return,
                }
            };
            let (resp_tx, mut resp_rx) = mpsc::channel::<(u16, Vec<u8>, TargetAddr)>(256);
            let reply_modes: Arc<RwLock<HashMap<u16, bool>>> =
                Arc::new(RwLock::new(HashMap::new()));

            // Dedicated TX task: never blocked by RX dispatch or stalled QUIC uni-stream sends.
            {
                let (tx_conn, tx_modes, tx_cancel) =
                    (dc.clone(), reply_modes.clone(), dcan.clone());
                let uni_sem = Arc::new(Semaphore::new(TUIC_UNI_TX_MAX_INFLIGHT));
                tokio::spawn(async move {
                    let mut next_pid: u16 = 1;
                    loop {
                        let (assoc_id, data, src) = tokio::select! {
                            biased;
                            _ = tx_cancel.cancelled() => break,
                            r = resp_rx.recv() => match r {
                                Some(v) => v,
                                None => break,
                            }
                        };
                        let Some(reply_native) = tx_modes.read().get(&assoc_id).copied() else {
                            continue;
                        };
                        let pid = next_pid;
                        next_pid = next_pid.wrapping_add(1);
                        if reply_native {
                            let _ =
                                send_tuic_udp_packet(&tx_conn, true, assoc_id, pid, &src, &data)
                                    .await;
                        } else if let Ok(permit) = uni_sem.clone().try_acquire_owned() {
                            let (uconn, ucan) = (tx_conn.clone(), tx_cancel.clone());
                            tokio::spawn(async move {
                                let _permit = permit;
                                tokio::select! {
                                    biased;
                                    _ = ucan.cancelled() => {}
                                    _ = tokio::time::timeout(
                                        Duration::from_secs(2),
                                        send_tuic_udp_packet(
                                            &uconn, false, assoc_id, pid, &src, &data,
                                        ),
                                    ) => {}
                                }
                            });
                        }
                    }
                });
            }

            // Dedicated RX task: owns sessions, inbound UDP events, and idle sweep.
            let mut sessions: HashMap<u16, TuicUdpSession> = HashMap::new();
            let mut sweep = tokio::time::interval(dcfg.udp_sweep_interval());
            sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut dissoc_closed = false;
            loop {
                tokio::select! {
                    biased;
                    _ = dcan.cancelled() => break,
                    _ = sweep.tick() => sweep_tuic_sessions(&mut sessions, &reply_modes),
                    res = drx.recv(), if !dissoc_closed => match res {
                        Some(id) => {
                            sessions.remove(&id);
                            reply_modes.write().remove(&id);
                        }
                        None => dissoc_closed = true,
                    },
                    ev = rx.recv() => match ev {
                        None => break,
                        Some((pkt, is_nat)) => {
                            let Some(p) = parse_tuic_udp_packet(&pkt) else {
                                continue;
                            };
                            let assoc_id = p.assoc_id;
                            if !sessions.contains_key(&assoc_id) && sessions.len() >= 256 {
                                sweep_tuic_sessions(&mut sessions, &reply_modes);
                                if sessions.len() >= 256 {
                                    continue;
                                }
                            }
                            let s = sessions.entry(assoc_id).or_insert_with(|| TuicUdpSession {
                                disp: ServerUdpDispatcher::with_tx(
                                    dtun.clone(),
                                    dcfg.clone(),
                                    "Tuic",
                                    peer,
                                    Some(user.clone()),
                                    assoc_id,
                                    resp_tx.clone(),
                                    dcan.child_token(),
                                ),
                                reasm: FragAssembler::default(),
                            });
                            let cur_mode = reply_modes.read().get(&assoc_id).copied();
                            if cur_mode != Some(is_nat) {
                                reply_modes.write().insert(assoc_id, is_nat);
                            }
                            s.disp.touch();
                            if p.ft <= 1 {
                                if let Some(addr) = p.addr {
                                    let _ = s.disp.send(addr, p.payload).await;
                                }
                            } else if let Some((full, Some(addr))) =
                                s.reasm.insert(p.pid, p.fid, p.ft, p.addr, p.payload)
                            {
                                let _ = s.disp.send(addr, &full).await;
                            }
                        }
                    }
                }
            }
            sessions.clear();
            reply_modes.write().clear();
        });
        (Some(tx), Some(dtx))
    } else {
        (None, None)
    };

    // Uni-stream task: CMD_AUTH, CMD_PACKET (QUIC stream mode), CMD_DISSOCIATE, CMD_HEARTBEAT
    {
        let (uc, ua, uca, utx, udtx, ucan) = (
            conn.clone(),
            auth.clone(),
            conn_auth.clone(),
            udp_tx.clone(),
            dissoc_tx,
            conn_cancel.clone(),
        );
        tokio::spawn(async move {
            let mut pending = FuturesUnordered::new();
            let mut pre_auth_pkts: Vec<Bytes> = Vec::new();
            let handle_frame = |pkt: Bytes, pre_auth_pkts: &mut Vec<Bytes>| {
                if pkt.len() < 2 || pkt[0] != TUIC_V5 {
                    return;
                }
                match pkt[1] {
                    CMD_AUTH => {
                        if pkt.len() < 50 {
                            return;
                        }
                        let uuid: [u8; 16] = pkt[2..18].try_into().unwrap();
                        let tok = &pkt[18..50];
                        if let Some((uname, pw)) = ua.users.get(&uuid) {
                            let mut exp = [0u8; 32];
                            if uc
                                .export_keying_material(&mut exp, &uuid, pw.as_bytes())
                                .is_ok()
                                && exp
                                    .iter()
                                    .zip(tok.iter())
                                    .fold(0u8, |acc, (&x, &y)| acc | (x ^ y))
                                    == 0
                            {
                                uca.set(uname.clone());
                                if let Some(tx) = &utx {
                                    for queued in pre_auth_pkts.drain(..) {
                                        let _ = tx.try_send((queued, false));
                                    }
                                } else {
                                    pre_auth_pkts.clear();
                                }
                                return;
                            }
                        }
                        uc.close(0x102u32.into(), b"auth failed");
                        uca.mark_rejected();
                        ucan.cancel();
                    }
                    CMD_PACKET => {
                        if let Some(tx) = &utx {
                            if uca.get().is_some() {
                                let _ = tx.try_send((pkt, false));
                            } else if pre_auth_pkts.len() < TUIC_PREAUTH_PKT_CAP {
                                pre_auth_pkts.push(pkt);
                            }
                        }
                    }
                    CMD_DISSOCIATE => {
                        if pkt.len() >= 4 {
                            if let Some(dtx) = &udtx {
                                let _ = dtx.try_send(u16::from_be_bytes([pkt[2], pkt[3]]));
                            }
                        }
                    }
                    CMD_HEARTBEAT => {}
                    _ => {}
                }
            };
            loop {
                tokio::select! {
                    biased;
                    _ = ucan.cancelled() => break,
                    Some(res) = pending.next(), if !pending.is_empty() => {
                        if let Some(pkt) = res {
                            handle_frame(pkt, &mut pre_auth_pkts);
                        }
                    }
                    r = uc.accept_uni() => match r {
                        Ok(u) => {
                            match try_read_tuic_uni_fast(u, TUIC_UNI_MAX_LEN, true) {
                                UniFastRead::Complete(pkt) => {
                                    handle_frame(pkt, &mut pre_auth_pkts);
                                }
                                UniFastRead::Pending(buf, mut stream) => {
                                    let is_ctrl = uca.get().is_none()
                                        || (buf.len() >= 2
                                            && matches!(buf[1], CMD_AUTH | CMD_DISSOCIATE));
                                    let cap = if is_ctrl {
                                        TUIC_UNI_MAX_INFLIGHT + TUIC_UNI_CTRL_RESERVE
                                    } else {
                                        TUIC_UNI_MAX_INFLIGHT
                                    };
                                    if pending.len() >= cap {
                                        let _ = stream.stop(0u32.into());
                                    } else {
                                        let to = if buf.len() >= 2 && buf[1] == CMD_PACKET {
                                            Duration::from_secs(5)
                                        } else {
                                            Duration::from_secs(8)
                                        };
                                        pending.push(read_tuic_uni_slow(
                                            buf,
                                            stream,
                                            TUIC_UNI_MAX_LEN,
                                            true,
                                            to,
                                        ));
                                    }
                                }
                                UniFastRead::Failed => {}
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        });
    }

    // Native QUIC datagram UDP task
    if let Some(tx) = udp_tx {
        let (dc, dcan) = (conn.clone(), conn_cancel.clone());
        tokio::spawn(async move {
            loop {
                let d = tokio::select! {
                    biased;
                    _ = dcan.cancelled() => break,
                    r = dc.read_datagram() => match r {
                        Ok(d) => d,
                        Err(_) => break,
                    }
                };
                let _ = tx.try_send((d, true));
            }
        });
    }

    // Bidirectional TCP streams: CMD_CONNECT
    loop {
        let (send, mut recv) = tokio::select! {
            biased;
            _ = conn_cancel.cancelled() => break,
            r = conn.accept_bi() => match r {
                Ok(pair) => pair,
                Err(_) => break,
            }
        };
        let (ca, cf, tn) = (conn_auth.clone(), cfg.clone(), tun.clone());
        tokio::spawn(async move {
            let res: Result<()> = async {
                let target = timed(
                    HS_TIMEOUT,
                    async {
                        let mut hdr = [0u8; 2];
                        recv.read_exact(&mut hdr).await?;
                        if hdr[0] != TUIC_V5 || hdr[1] != CMD_CONNECT {
                            bail!("unexpected TUIC bi cmd {:02x?}", hdr);
                        }
                        TargetAddr::read_tuic(&mut recv)
                            .await?
                            .ok_or_else(|| anyhow!("TUIC CONNECT missing target"))
                    },
                    "TUIC CONNECT header timeout",
                )
                .await?;
                let user = wait_tuic_auth(&ca, Duration::from_secs(8)).await?;
                let meta = make_server_meta(Network::Tcp, "Tuic", &cf, peer, Some(user), target);
                tn.handle_tcp_stream(Box::new(QuicBiStream { send, recv }), meta)
                    .await
            }
            .await;
            if let Err(e) = res {
                klog_debug!("[TUIC] bi-stream {peer}: {e:#}");
            }
        });
    }

    conn_cancel.cancel();
    conn.close(0u32.into(), b"shutdown");
    Ok(())
}

pub async fn start_tuic_listener(
    bind: SocketAddr,
    cfg: ListenerConfig,
    workdir: &Path,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let auth = Arc::new(TuicAuth::from_listener(&cfg)?);
    let mut tr = base_quic_transport(512);
    apply_quic_congestion(&mut tr, cfg.congestion_controller.as_deref());
    let (cf, sd) = (cfg.clone(), cancel.clone());
    spawn_quic_server(bind, &cfg, workdir, tr, "TUIC", false, cancel, move |inc| {
        handle_tuic_connection(inc, auth.clone(), cf.clone(), tun.clone(), sd.clone())
    })
}
