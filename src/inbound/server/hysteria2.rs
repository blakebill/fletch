use super::{
    collect_listener_passwords, make_server_meta, spawn_quic_server, ServerUdpDispatcher,
    HS_TIMEOUT,
};
use crate::{
    common::{Network, TargetAddr},
    config::ListenerConfig,
    klog_debug,
    proxy::outbound::{
        hysteria2::{
            build_hy2_transport, make_hy2_padding, parse_bandwidth_bps, parse_hy2_udp_packet,
            read_quic_varint_async, send_hy2_udp_packet, skip_hy2_padding, write_quic_varint,
            QuicBiStream,
        },
        open_h3_ctrl_uni, FragAssembler,
    },
    transport::{
        h2::{encode_h3_response_headers, read_h3_headers_map},
        timed,
    },
    tunnel::Tunnel,
};
use anyhow::{bail, Result};
use bytes::{BufMut, BytesMut};
use std::{collections::HashMap, net::SocketAddr, path::Path, sync::Arc};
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
            skip_hy2_padding(&mut recv).await?;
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
            let mut sessions: HashMap<u32, (ServerUdpDispatcher<u32>, FragAssembler)> =
                HashMap::new();
            let mut next_pid: u16 = 1;
            let mut sweep = tokio::time::interval(d_cfg.udp_sweep_interval());
            sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    _ = d_cancel.cancelled() => break,
                    _ = sweep.tick() => {
                        sessions.retain(|_, (disp, _)| {
                            disp.sweep_dead();
                            !disp.is_idle_expired()
                        });
                    }
                    Some((sid, data, src)) = resp_rx.recv() => {
                        let pid = next_pid;
                        next_pid = next_pid.wrapping_add(1);
                        let _ = send_hy2_udp_packet(&dc, sid, pid, &src, &data);
                    }
                    r = dc.read_datagram() => {
                        let Ok(raw) = r else { break };
                        let Some(p) = parse_hy2_udp_packet(&raw) else {
                            continue;
                        };
                        let sid = p.sid;
                        if !sessions.contains_key(&sid) && sessions.len() >= 256 {
                            sessions.retain(|_, (disp, _)| {
                                disp.sweep_dead();
                                !disp.is_idle_expired()
                            });
                            if sessions.len() >= 256 {
                                continue;
                            }
                        }
                        let (disp, reasm) = sessions.entry(sid).or_insert_with(|| {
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
                            )
                        });
                        disp.touch();
                        if p.fc <= 1 {
                            let _ = disp.send(p.addr, p.payload).await;
                        } else if let Some((full, ca)) =
                            reasm.insert(p.pid, p.fid, p.fc, Some(p.addr.clone()), p.payload)
                        {
                            let _ = disp.send(ca.unwrap_or(p.addr), &full).await;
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
    conn.close(0u32.into(), b"shutdown");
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
    let tr = build_hy2_transport(
        parse_bandwidth_bps(cfg.up.as_deref()),
        parse_bandwidth_bps(cfg.down.as_deref()),
    );
    let (cf, sd) = (cfg.clone(), cancel.clone());
    spawn_quic_server(bind, &cfg, workdir, tr, "Hy2", false, cancel, move |inc| {
        handle_hy2_connection(inc, auth.clone(), cf.clone(), tun.clone(), sd.clone())
    })
}
