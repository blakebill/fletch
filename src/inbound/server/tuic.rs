use super::{
    collect_listener_uuids, make_server_meta, spawn_quic_server, ServerUdpDispatcher, HS_TIMEOUT,
};
use crate::{
    common::{Network, TargetAddr},
    config::ListenerConfig,
    klog_debug,
    proxy::outbound::{base_quic_transport, hysteria2::QuicBiStream, quic_chunks, FragAssembler},
    transport::{be16, timed},
    tunnel::Tunnel,
};
use anyhow::{anyhow, bail, Result};
use bytes::{BufMut, Bytes, BytesMut};
use quinn_proto::congestion::{CubicConfig, NewRenoConfig};
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::Path,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, Notify};
use tokio_util::sync::CancellationToken;

const TUIC_V5: u8 = 0x05;
const CMD_AUTH: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_PACKET: u8 = 0x02;
const CMD_DISSOCIATE: u8 = 0x03;
const CMD_HEARTBEAT: u8 = 0x04;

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
    last_active: Instant,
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
                        let now = Instant::now();
                        sessions.retain(|_, s| now.saturating_duration_since(s.last_active) < Duration::from_secs(60));
                    }
                    Some((assoc_id, data, src)) = resp_rx.recv() => {
                        let Some(reply_native) = sessions.get(&assoc_id).map(|s| s.reply_native) else {
                            continue;
                        };
                        let pid = next_pid;
                        next_pid = next_pid.wrapping_add(1);
                        let mut ab = BytesMut::with_capacity(64);
                        if src.write_tuic(&mut ab).is_err() {
                            continue;
                        }
                        let max_c = if reply_native {
                            dc.max_datagram_size()
                                .unwrap_or(1200)
                                .saturating_sub(10 + ab.len())
                                .max(64)
                        } else {
                            data.len().min(u16::MAX as usize).max(1)
                        };
                        let Ok(chunks) = quic_chunks(&data, max_c, "TUIC v5") else {
                            continue;
                        };
                        let ft = chunks.len() as u8;
                        for (fid, ch) in chunks.into_iter().enumerate() {
                            let mut pkt = BytesMut::with_capacity(10 + ab.len() + ch.len());
                            pkt.put_slice(&[TUIC_V5, CMD_PACKET]);
                            pkt.put_u16(assoc_id);
                            pkt.put_u16(pid);
                            pkt.put_u8(ft);
                            pkt.put_u8(fid as u8);
                            pkt.put_u16(ch.len() as u16);
                            if fid == 0 {
                                pkt.put_slice(&ab);
                            } else {
                                pkt.put_u8(0xff);
                            }
                            pkt.put_slice(ch);
                            if reply_native {
                                let _ = dc.send_datagram(pkt.freeze());
                            } else if let Ok(mut u) = dc.open_uni().await {
                                let _ = u.write_all(&pkt).await;
                                let _ = u.finish();
                            }
                        }
                    }
                    ev = rx.recv() => match ev {
                        None => break,
                        Some(TuicUdpEvent::Dissociate(id)) => {
                            sessions.remove(&id);
                        }
                        Some(TuicUdpEvent::Packet(pkt, is_nat)) => {
                            if pkt.len() < 11 || pkt[0] != TUIC_V5 || pkt[1] != CMD_PACKET {
                                continue;
                            }
                            let assoc_id = be16(&pkt[2..4]);
                            let (pid, ft, fid, sz) = (
                                be16(&pkt[4..]),
                                pkt[6],
                                pkt[7] as usize,
                                be16(&pkt[8..]) as usize,
                            );
                            let Ok((maddr, c)) = TargetAddr::parse_tuic_slice(&pkt[10..]) else {
                                continue;
                            };
                            let st = 10 + c;
                            if st + sz > pkt.len() {
                                continue;
                            }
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
                                last_active: Instant::now(),
                            });
                            s.reply_native = is_nat;
                            s.last_active = Instant::now();
                            let pl = &pkt[st..st + sz];
                            if ft <= 1 {
                                if let Some(addr) = maddr {
                                    let _ = s.disp.send(addr, pl).await;
                                }
                            } else if let Some((full, Some(addr))) =
                                s.reasm.insert(pid, fid, ft, maddr, pl)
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
                            if u.read_exact(&mut body).await.is_err() {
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
                            if u.read_exact(&mut ab).await.is_ok() {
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
    match cfg
        .congestion_controller
        .as_deref()
        .unwrap_or("bbr")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "cubic" => {
            tr.congestion_controller_factory(Arc::new(CubicConfig::default()));
        }
        "new_reno" | "newreno" => {
            tr.congestion_controller_factory(Arc::new(NewRenoConfig::default()));
        }
        _ => {}
    }
    let (cf, sd) = (cfg.clone(), cancel.clone());
    spawn_quic_server(bind, &cfg, workdir, tr, "TUIC", cancel, move |inc| {
        handle_tuic_connection(inc, auth.clone(), cf.clone(), tun.clone(), sd.clone())
    })
}
