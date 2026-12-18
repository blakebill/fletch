use super::{
    collect_listener_passwords, make_server_meta, parse_listener_fallback, run_server_udp_stream,
    spawn_transport_listener, ServerUdpStreamMode, HS_TIMEOUT,
};
use crate::{
    common::{
        stream::{BoxedStream as BoxS, PrefixedStream},
        Network, TargetAddr,
    },
    config::ListenerConfig,
    transport::{relay_tcp_fallback, timed},
    tunnel::Tunnel,
};
use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha224};
use std::{collections::HashMap, net::SocketAddr, path::Path, sync::Arc};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;

struct TrojanAuth {
    hashes: HashMap<[u8; 56], String>,
    fallback: Option<TargetAddr>,
    udp: bool,
}

impl TrojanAuth {
    fn from_listener(cfg: &ListenerConfig) -> Result<Self> {
        let mut hashes = HashMap::new();
        for (name, pw, _) in collect_listener_passwords(cfg, "Trojan")? {
            let h = hex::encode(Sha224::digest(pw.as_bytes()));
            let mut key = [0u8; 56];
            key.copy_from_slice(&h.as_bytes()[..56]);
            hashes.insert(key, name);
        }
        let fallback = parse_listener_fallback(cfg.fallback.as_deref())?;
        Ok(Self {
            hashes,
            fallback,
            udp: cfg.udp.unwrap_or(true),
        })
    }
}

async fn handle_trojan_stream(
    mut stream: BoxS,
    peer: SocketAddr,
    auth: Arc<TrojanAuth>,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    // Incremental read so short HTTP probes (e.g. GET / HTTP/1.1\r\n\r\n < 58B) trigger fallback immediately.
    let mut buf = Vec::with_capacity(128);
    let mut tmp = [0u8; 256];
    let matched_user: Option<(String, usize)> = timed(
        HS_TIMEOUT,
        async {
            loop {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Ok::<_, anyhow::Error>(None);
                }
                buf.extend_from_slice(&tmp[..n]);
                let check_hex = buf.len().min(56);
                if !buf[..check_hex].iter().all(|b| b.is_ascii_hexdigit()) {
                    return Ok(None);
                }
                if buf.len() >= 57 && buf[56] != b'\r' {
                    return Ok(None);
                }
                if buf.len() >= 58 {
                    if buf[57] != b'\n' {
                        return Ok(None);
                    }
                    let mut key = [0u8; 56];
                    for (d, &s) in key.iter_mut().zip(&buf[..56]) {
                        *d = s.to_ascii_lowercase();
                    }
                    return Ok(auth.hashes.get(&key).map(|u| (u.clone(), 58)));
                }
            }
        },
        "Trojan handshake timeout",
    )
    .await?;

    let Some((user, off)) = matched_user else {
        if let Some(fb) = &auth.fallback {
            return relay_tcp_fallback(stream, &buf, fb, &tun.dns, cancel).await;
        }
        bail!("Trojan auth failed");
    };

    let mut s: BoxS = if buf.len() > off {
        Box::new(PrefixedStream::new(buf[off..].to_vec(), stream))
    } else {
        stream
    };

    let (cmd, target) = timed(
        HS_TIMEOUT,
        async {
            let cmd = s.read_u8().await?;
            let target = TargetAddr::read_socks5(&mut s).await?;
            let mut crlf = [0u8; 2];
            s.read_exact(&mut crlf).await?;
            if crlf != *b"\r\n" {
                bail!("Trojan missing trailing CRLF");
            }
            Ok::<_, anyhow::Error>((cmd, target))
        },
        "Trojan request header timeout",
    )
    .await?;

    match cmd {
        1 => {
            let meta = make_server_meta(Network::Tcp, "Trojan", &cfg, peer, Some(user), target);
            tun.handle_tcp_stream(s, meta).await
        }
        3 => {
            if !auth.udp {
                bail!("Trojan UDP disabled on '{}'", cfg.name);
            }
            run_server_udp_stream(
                s,
                ServerUdpStreamMode::Trojan,
                "Trojan",
                peer,
                Some(user),
                cfg,
                tun,
                cancel,
            )
            .await
        }
        other => Err(anyhow!("unsupported Trojan cmd 0x{other:02x}")),
    }
}

pub async fn start_trojan_listener(
    bind: SocketAddr,
    cfg: ListenerConfig,
    workdir: &Path,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let auth = Arc::new(TrojanAuth::from_listener(&cfg)?);
    let (cf, sd) = (cfg.clone(), cancel.clone());
    spawn_transport_listener(bind, &cfg, workdir, true, "Trojan", cancel, move |s, p| {
        handle_trojan_stream(s, p, auth.clone(), cf.clone(), tun.clone(), sd.clone())
    })
}
