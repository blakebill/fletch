use super::{
    collect_listener_passwords, make_server_meta, spawn_quic_server, ServerUdpDispatcher,
    HS_TIMEOUT,
};
use crate::{
    common::{Network, TargetAddr},
    config::ListenerConfig,
    klog_debug,
    proxy::outbound::{
        base_quic_transport,
        hysteria2::{
            parse_bandwidth_bps, read_quic_varint_async, read_quic_varint_slice, write_quic_varint,
            BrutalConfig, QuicBiStream,
        },
        open_h3_ctrl_uni, quic_chunks, FragAssembler,
    },
    transport::{
        arr, be16,
        h2::{encode_h3_response_headers, read_h3_headers_map},
        timed,
    },
    tunnel::Tunnel,
};
use anyhow::{bail, Result};
use bytes::{BufMut, BytesMut};
use rand::Rng;
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

struct Hy2Auth {
    passwords: HashMap<String, String>,
    udp: bool,
}

impl Hy2Auth {
    fn from_listener(cfg: &ListenerConfig) -> Result<Self> {
        let mut passwords = HashMap::new();
        for (name, pw, explicit) in collect_listener_passwords(cfg, "Hysteria2")? {
            passwords.insert(pw.clone(), name.clone());
            if explicit {
                passwords.insert(format!("{name}:{pw}"), name);
            }
        }
        Ok(Self {
            passwords,
            udp: cfg.udp.unwrap_or(true),
        })
    }

    fn verify(&self, token: &str) -> Option<String> {
        self.passwords.get(token).cloned()
    }
}

fn make_hy2_padding() -> String {
    const AL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..rng.gen_range(32usize..=96))
        .map(|_| AL[rng.gen_range(0..AL.len())] as char)
        .collect()
}

async fn handle_hy2_tcp_bi(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    peer: SocketAddr,
    user: String,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
) -> Result<()> {
    let target = timed(
        HS_TIMEOUT,
        async {
            let st_type = read_quic_varint_async(&mut recv).await?;
            if st_type != 0x401 {
                bail!("unexpected Hy2 bi-stream type 0x{st_type:x}");
            }
            let alen = read_quic_varint_async(&mut recv).await? as usize;
            if alen == 0 || alen > 2048 {
                bail!("Hy2 addr len {alen} out of bounds");
            }
            let mut ab = vec![0u8; alen];
            recv.read_exact(&mut ab).await?;
            let mut pad = read_quic_varint_async(&mut recv).await? as usize;
            if pad > 65536 {
                bail!("Hy2 req pad > 64KiB");
            }
            let mut sc = [0u8; 1024];
            while pad > 0 {
                let t = pad.min(1024);
                recv.read_exact(&mut sc[..t]).await?;
                pad -= t;
            }
            TargetAddr::parse_host_port(std::str::from_utf8(&ab)?)
        },
        "Hy2 TCP req timeout",
    )
    .await;

    let target = match target {
        Ok(t) => t,
        Err(e) => {
            let msg = format!("{e}");
            let mut resp = BytesMut::with_capacity(16 + msg.len());
            resp.put_u8(1);
            write_quic_varint(msg.len() as u64, &mut resp);
            resp.put_slice(msg.as_bytes());
            write_quic_varint(0, &mut resp);
            let _ = send.write_all(&resp).await;
            let _ = send.finish();
            return Err(e);
        }
    };

    send.write_all(&[0, 0, 0]).await?;
    let meta = make_server_meta(Network::Tcp, "Hysteria2", &cfg, peer, Some(user), target);
    tun.handle_tcp_stream(Box::new(QuicBiStream { send, recv }), meta)
        .await
}

async fn handle_hy2_connection(
    incoming: quinn::Incoming,
    auth: Arc<Hy2Auth>,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let conn = timed(
        HS_TIMEOUT,
        async { incoming.await },
        "Hy2 QUIC handshake timeout",
    )
    .await?;
    let peer = conn.remote_address();

    let _srv_ctrl = open_h3_ctrl_uni(&conn).await;

    let (user, _auth_send) = timed(
        HS_TIMEOUT,
        async {
            let (mut s, mut r) = conn.accept_bi().await?;
            let hdrs = read_h3_headers_map(&mut r, "Hy2 auth").await?;
            let path_ok = hdrs.get(":path").is_some_and(|p| p == "/auth");
            let authed = path_ok
                .then(|| hdrs.get("hysteria-auth").and_then(|pw| auth.verify(pw)))
                .flatten();
            if let Some(u) = authed {
                let pad = make_hy2_padding();
                let udp_str = if auth.udp { "true" } else { "false" };
                let resp = encode_h3_response_headers(
                    "233",
                    &[
                        ("hysteria-udp", udp_str),
                        ("hysteria-cc-rx", "auto"),
                        ("hysteria-padding", &pad),
                    ],
                );
                s.write_all(&resp).await?;
                s.finish()?;
                return Ok::<_, anyhow::Error>((u, s));
            }
            let decoy = encode_h3_response_headers("404", &[("content-type", "text/plain")]);
            let _ = s.write_all(&decoy).await;
            let _ = s.finish();
            bail!("Hy2 auth rejected")
        },
        "Hy2 auth timeout",
    )
    .await?;

    let conn_cancel = cancel.child_token();
    if auth.udp {
        let (dc, d_cfg, d_tun, d_user, d_cancel) = (
            conn.clone(),
            cfg.clone(),
            tun.clone(),
            user.clone(),
            conn_cancel.clone(),
        );
        tokio::spawn(async move {
            let (resp_tx, mut resp_rx) = mpsc::channel::<(u32, Vec<u8>, TargetAddr)>(256);
            let mut sessions: HashMap<u32, (ServerUdpDispatcher<u32>, FragAssembler, Instant)> =
                HashMap::new();
            let mut next_pid: u16 = 1;
            let mut sweep = tokio::time::interval(Duration::from_secs(30));
            sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    _ = d_cancel.cancelled() => break,
                    _ = sweep.tick() => {
                        let now = Instant::now();
                        sessions.retain(|_, (_, _, last)| now.saturating_duration_since(*last) < Duration::from_secs(60));
                    }
                    Some((sid, data, src)) = resp_rx.recv() => {
                        let addr_s = src.host_port_string();
                        let (ab, ov) = (addr_s.as_bytes(), 12 + addr_s.len());
                        let max_p = dc
                            .max_datagram_size()
                            .unwrap_or(1200)
                            .max(256)
                            .saturating_sub(ov)
                            .max(64);
                        let Ok(chs) = quic_chunks(&data, max_p, "Hy2") else {
                            continue;
                        };
                        let pid = next_pid;
                        next_pid = next_pid.wrapping_add(1);
                        let fc = chs.len() as u8;
                        for (i, ch) in chs.into_iter().enumerate() {
                            let mut pkt = BytesMut::with_capacity(ov + ch.len());
                            pkt.put_u32(sid);
                            pkt.put_u16(pid);
                            pkt.put_slice(&[i as u8, fc]);
                            write_quic_varint(ab.len() as u64, &mut pkt);
                            pkt.put_slice(ab);
                            pkt.put_slice(ch);
                            let _ = dc.send_datagram(pkt.freeze());
                        }
                    }
                    r = dc.read_datagram() => {
                        let Ok(raw) = r else { break };
                        if raw.len() < 9 {
                            continue;
                        }
                        let (sid, pid, fid, fc) = (
                            u32::from_be_bytes(arr(&raw[..4])),
                            be16(&raw[4..]),
                            raw[6] as usize,
                            raw[7],
                        );
                        let Some((al, vl)) = read_quic_varint_slice(&raw[8..]) else {
                            continue;
                        };
                        let off = 8 + vl;
                        let Some(end) = usize::try_from(al)
                            .ok()
                            .and_then(|a| off.checked_add(a))
                            .filter(|&e| e <= raw.len())
                        else {
                            continue;
                        };
                        let Ok(s) = std::str::from_utf8(&raw[off..end]) else {
                            continue;
                        };
                        let Ok(addr) = TargetAddr::parse_host_port(s) else {
                            continue;
                        };
                        if !sessions.contains_key(&sid) && sessions.len() >= 256 {
                            continue;
                        }
                        let (disp, reasm, last) = sessions.entry(sid).or_insert_with(|| {
                            (
                                ServerUdpDispatcher::with_tx(
                                    d_tun.clone(),
                                    d_cfg.clone(),
                                    "Hysteria2",
                                    peer,
                                    Some(d_user.clone()),
                                    sid,
                                    resp_tx.clone(),
                                    d_cancel.child_token(),
                                ),
                                FragAssembler::default(),
                                Instant::now(),
                            )
                        });
                        *last = Instant::now();
                        if fc <= 1 {
                            let _ = disp.send(addr, &raw[end..]).await;
                        } else if let Some((full, ca)) =
                            reasm.insert(pid, fid, fc, Some(addr.clone()), &raw[end..])
                        {
                            let _ = disp.send(ca.unwrap_or(addr), &full).await;
                        }
                    }
                }
            }
            sessions.clear();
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
        let (u, cf, tn) = (user.clone(), cfg.clone(), tun.clone());
        tokio::spawn(async move {
            if let Err(e) = handle_hy2_tcp_bi(bi.0, bi.1, peer, u, cf, tn).await {
                klog_debug!("[Hy2] TCP stream {peer}: {e:#}");
            }
        });
    }
    conn_cancel.cancel();
    Ok(())
}

pub async fn start_hysteria2_listener(
    bind: SocketAddr,
    cfg: ListenerConfig,
    workdir: &Path,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let auth = Arc::new(Hy2Auth::from_listener(&cfg)?);
    let mut tr = base_quic_transport(128);
    let down_bps = parse_bandwidth_bps(cfg.down.as_deref());
    let up_bps = parse_bandwidth_bps(cfg.up.as_deref());
    if down_bps > 0 {
        let sw = (down_bps / 2).clamp(2 << 20, 64 << 20) as u32;
        tr.stream_receive_window(sw.into());
        tr.receive_window(sw.saturating_mul(2).min(64 << 20).into());
    }
    if up_bps > 0 {
        tr.send_window(up_bps.clamp(8 << 20, 64 << 20));
        tr.congestion_controller_factory(Arc::new(BrutalConfig {
            bytes_per_sec: up_bps,
        }));
    }
    let (cf, sd) = (cfg.clone(), cancel.clone());
    spawn_quic_server(bind, &cfg, workdir, tr, "Hy2", cancel, move |inc| {
        handle_hy2_connection(inc, auth.clone(), cf.clone(), tun.clone(), sd.clone())
    })
}
