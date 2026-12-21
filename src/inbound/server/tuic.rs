use super::{
    collect_listener_uuids, make_server_meta, spawn_quic_server, ServerUdpDispatcher, HS_TIMEOUT,
    SERVER_UDP_IDLE_TIMEOUT_MS,
};
use crate::{
    common::{Network, TargetAddr},
    config::ListenerConfig,
    klog_debug,
    proxy::outbound::{
        apply_quic_congestion, base_quic_transport,
        hysteria2::QuicBiStream,
        tuic::{
            parse_tuic_udp_packet, send_tuic_udp_packet, CMD_AUTH, CMD_CONNECT, CMD_DISSOCIATE,
            CMD_HEARTBEAT, CMD_PACKET, TUIC_V5,
        },
        FragAssembler,
    },
    transport::timed,
    tunnel::Tunnel,
};
use anyhow::{anyhow, bail, Result};
use bytes::{BufMut, Bytes, BytesMut};
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::Path,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::sync::{mpsc, Notify};
use tokio_util::sync::CancellationToken;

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

struct TuicConnAuth {
    user: OnceLock<String>,
    notify: Notify,
}

impl TuicConnAuth {
    fn new() -> Self {
        Self {
            user: OnceLock::new(),
            notify: Notify::new(),
        }
    }

    fn set(&self, u: String) {
        let _ = self.user.set(u);
        self.notify.notify_waiters();
    }

    async fn wait(&self, to: Duration) -> Result<String> {
        if let Some(u) = self.user.get() {
            return Ok(u.clone());
        }
        let notified = self.notify.notified();
        if let Some(u) = self.user.get() {
            return Ok(u.clone());
        }
        tokio::time::timeout(to, notified)
            .await
            .map_err(|_| anyhow!("TUIC auth wait timeout"))?;
        self.user
            .get()
            .cloned()
            .ok_or_else(|| anyhow!("TUIC not authenticated"))
    }
}

enum TuicUdpEvent {
    Packet(Bytes, bool),
    Dissociate(u16),
}

struct TuicUdpSession {
    disp: ServerUdpDispatcher<u16>,
    reasm: FragAssembler,
    reply_native: bool,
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
                res = ca.wait(Duration::from_secs(8)) => {
                    if res.is_err() {
                        c.close(0x101u32.into(), b"auth timeout");
                        cc.cancel();
                    }
                }
            }
        });
    }

    let udp_tx = if auth.udp {
        let (tx, mut rx) = mpsc::channel::<TuicUdpEvent>(256);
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
                r = dca.wait(Duration::from_secs(8)) => match r {
                    Ok(u) => u,
                    Err(_) => return,
                }
            };
            let (resp_tx, mut resp_rx) = mpsc::channel::<(u16, Vec<u8>, TargetAddr)>(256);
            let mut sessions: HashMap<u16, TuicUdpSession> = HashMap::new();
            let mut next_pid: u16 = 1;
            let mut sweep = tokio::time::interval(Duration::from_secs(30));
            sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    _ = dcan.cancelled() => break,
                    _ = sweep.tick() => {
                        sessions.retain(|_, s| {
                            s.disp.sweep_dead();
                            s.disp.idle_ms() < SERVER_UDP_IDLE_TIMEOUT_MS
                        });
                    }
                    Some((assoc_id, data, src)) = resp_rx.recv() => {
                        let Some(reply_native) = sessions.get(&assoc_id).map(|s| s.reply_native) else {
                            continue;
                        };
                        let pid = next_pid;
                        next_pid = next_pid.wrapping_add(1);
                        tokio::select! {
                            biased;
                            _ = dcan.cancelled() => break,
                            _ = tokio::time::timeout(
                                Duration::from_secs(2),
                                send_tuic_udp_packet(&dc, reply_native, assoc_id, pid, &src, &data),
                            ) => {}
                        }
                    }
                    ev = rx.recv() => match ev {
                        None => break,
                        Some(TuicUdpEvent::Dissociate(id)) => {
                            sessions.remove(&id);
                        }
                        Some(TuicUdpEvent::Packet(pkt, is_nat)) => {
                            let Some(p) = parse_tuic_udp_packet(&pkt) else {
                                continue;
                            };
                            let assoc_id = p.assoc_id;
                            if !sessions.contains_key(&assoc_id) && sessions.len() >= 256 {
                                continue;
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
                                reply_native: is_nat,
                            });
                            s.reply_native = is_nat;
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
        });
        Some(tx)
    } else {
        None
    };

    // Uni-stream task: CMD_AUTH, CMD_PACKET (QUIC stream mode), CMD_DISSOCIATE, CMD_HEARTBEAT
    {
        let (uc, ua, uca, utx, ucan) = (
            conn.clone(),
            auth.clone(),
            conn_auth.clone(),
            udp_tx.clone(),
            conn_cancel.clone(),
        );
        tokio::spawn(async move {
            loop {
                let mut u = tokio::select! {
                    biased;
                    _ = ucan.cancelled() => break,
                    r = uc.accept_uni() => match r {
                        Ok(s) => s,
                        Err(_) => break,
                    }
                };
                let (c, a, ca, tx, cc) = (
                    uc.clone(),
                    ua.clone(),
                    uca.clone(),
                    utx.clone(),
                    ucan.clone(),
                );
                tokio::spawn(async move {
                    let mut hdr = [0u8; 2];
                    if tokio::time::timeout(Duration::from_secs(8), u.read_exact(&mut hdr))
                        .await
                        .is_err()
                        || hdr[0] != TUIC_V5
                    {
                        return;
                    }
                    match hdr[1] {
                        CMD_AUTH => {
                            let mut body = [0u8; 48];
                            if !matches!(
                                tokio::time::timeout(HS_TIMEOUT, u.read_exact(&mut body)).await,
                                Ok(Ok(_))
                            ) {
                                return;
                            }
                            let uuid: [u8; 16] = body[..16].try_into().unwrap();
                            let tok = &body[16..48];
                            if let Some((uname, pw)) = a.users.get(&uuid) {
                                let mut exp = [0u8; 32];
                                if c.export_keying_material(&mut exp, &uuid, pw.as_bytes())
                                    .is_ok()
                                    && exp
                                        .iter()
                                        .zip(tok.iter())
                                        .fold(0u8, |acc, (&x, &y)| acc | (x ^ y))
                                        == 0
                                {
                                    ca.set(uname.clone());
                                    return;
                                }
                            }
                            c.close(0x102u32.into(), b"auth failed");
                            cc.cancel();
                        }
                        CMD_PACKET => {
                            if let Some(tx) = tx {
                                if ca.wait(Duration::from_secs(8)).await.is_err() {
                                    return;
                                }
                                if let Ok(Ok(rest)) = tokio::time::timeout(
                                    Duration::from_secs(5),
                                    u.read_to_end(66_048),
                                )
                                .await
                                {
                                    let mut full = BytesMut::with_capacity(2 + rest.len());
                                    full.put_slice(&hdr);
                                    full.put_slice(&rest);
                                    let _ =
                                        tx.send(TuicUdpEvent::Packet(full.freeze(), false)).await;
                                }
                            }
                        }
                        CMD_DISSOCIATE => {
                            let mut ab = [0u8; 2];
                            if tokio::time::timeout(HS_TIMEOUT, u.read_exact(&mut ab))
                                .await
                                .is_ok_and(|r| r.is_ok())
                            {
                                if let Some(tx) = tx {
                                    let _ = tx
                                        .send(TuicUdpEvent::Dissociate(u16::from_be_bytes(ab)))
                                        .await;
                                }
                            }
                        }
                        CMD_HEARTBEAT => {}
                        _ => {}
                    }
                });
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
                let _ = tx.try_send(TuicUdpEvent::Packet(d, true));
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
                let user = ca.wait(Duration::from_secs(8)).await?;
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
    spawn_quic_server(bind, &cfg, workdir, tr, "TUIC", cancel, move |inc| {
        handle_tuic_connection(inc, auth.clone(), cf.clone(), tun.clone(), sd.clone())
    })
}
