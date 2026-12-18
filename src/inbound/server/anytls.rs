use super::{
    bind_server_tcp, build_listener_tls, collect_listener_passwords, make_server_meta,
    run_server_udp_stream, spawn_tcp_accept_loop, ServerUdpStreamMode, HS_TIMEOUT,
};
use crate::{
    common::{Network, TargetAddr},
    config::ListenerConfig,
    proxy::outbound::anytls::{
        encode_frame, PaddingScheme, CMD_ALERT, CMD_FIN, CMD_HEART_REQ, CMD_HEART_RESP, CMD_PSH,
        CMD_SETTINGS, CMD_SYN, CMD_SYNACK, CMD_UPDATE_PAD, CMD_WASTE, DEFAULT_PAD, MAX_Q,
        READ_SLAB_CAP, SMALL_CAP,
    },
    transport::{arr, be16, copy_buf, io_err, put_or_spill, timed, tls::accept_tls},
    tunnel::Tunnel,
};
use anyhow::{anyhow, bail, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use md5::Md5;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{ErrorKind as K, Result as IoRes},
    net::SocketAddr,
    path::Path,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::*},
        Arc,
    },
    task::{
        ready, Context as Ctx,
        Poll::{self, Pending, Ready},
    },
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    sync::mpsc,
};
use tokio_util::sync::{CancellationToken, PollSender};

const CMD_SERVER_SETTINGS: u8 = 10;

struct AnyTlsAuth {
    users: HashMap<[u8; 32], String>,
    padding_spec: String,
    padding_md5: String,
    udp: bool,
}

impl AnyTlsAuth {
    fn from_listener(cfg: &ListenerConfig) -> Result<Self> {
        let mut users = HashMap::new();
        for (name, pw, _) in collect_listener_passwords(cfg, "AnyTLS")? {
            let hash: [u8; 32] = Sha256::digest(pw.as_bytes()).into();
            users.insert(hash, name);
        }
        let padding_spec = cfg
            .padding_scheme
            .as_ref()
            .map(|p| p.as_vec().join("\n"))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_PAD.to_string());
        let padding_md5 = hex::encode(Md5::digest(padding_spec.as_bytes()));
        Ok(Self {
            users,
            padding_spec,
            padding_md5,
            udp: cfg.udp.unwrap_or(true),
        })
    }
}

struct ServerStreamChan {
    tx: mpsc::UnboundedSender<Bytes>,
    queued: Arc<AtomicUsize>,
}

struct AnyTlsServerSession {
    write_tx: mpsc::Sender<Bytes>,
    ctrl_tx: mpsc::UnboundedSender<Bytes>,
    streams: DashMap<u32, ServerStreamChan>,
    is_v2: AtomicBool,
    cancel: CancellationToken,
}

struct AnyTlsServerStream {
    sid: u32,
    sess: Arc<AnyTlsServerSession>,
    wtx: PollSender<Bytes>,
    queued: Arc<AtomicUsize>,
    rx: mpsc::UnboundedReceiver<Bytes>,
    rbuf: BytesMut,
    eof: bool,
    fin: bool,
}

impl Drop for AnyTlsServerStream {
    fn drop(&mut self) {
        self.sess.streams.remove(&self.sid);
        if !self.fin {
            let f = encode_frame(CMD_FIN, self.sid, &[]);
            if self
                .wtx
                .get_ref()
                .is_none_or(|tx| tx.try_send(f.clone()).is_err())
            {
                let _ = self.sess.ctrl_tx.send(f);
            }
        }
    }
}

impl AsyncRead for AnyTlsServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Ctx<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<IoRes<()>> {
        if copy_buf(&mut self.rbuf, dst) || self.eof {
            return Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Ready(Some(d)) => {
                self.queued.fetch_sub(d.len(), AcqRel);
                put_or_spill(&d, &mut self.rbuf, dst);
                Ready(Ok(()))
            }
            Ready(None) => {
                self.eof = true;
                Ready(Ok(()))
            }
            Pending => Pending,
        }
    }
}

impl AsyncWrite for AnyTlsServerStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>, buf: &[u8]) -> Poll<IoRes<usize>> {
        if buf.is_empty() {
            return Ready(Ok(0));
        }
        ready!(self
            .wtx
            .poll_reserve(cx)
            .map_err(|_| io_err(K::BrokenPipe, "AnyTLS session closed")))?;
        let ch = &buf[..buf.len().min(65535)];
        let sid = self.sid;
        self.wtx
            .send_item(encode_frame(CMD_PSH, sid, ch))
            .map_err(|_| io_err(K::BrokenPipe, "AnyTLS session closed"))?;
        Ready(Ok(ch.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Ctx<'_>) -> Poll<IoRes<()>> {
        Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> Poll<IoRes<()>> {
        if !self.fin {
            match self.wtx.poll_reserve(cx) {
                Pending => return Pending,
                Ready(Ok(())) => {
                    let sid = self.sid;
                    let _ = self.wtx.send_item(encode_frame(CMD_FIN, sid, &[]));
                }
                Ready(Err(_)) => {}
            }
            self.fin = true;
        }
        Ready(Ok(()))
    }
}

// UoT v2 Request header uses standard SOCKS5 address family bytes (M.SocksaddrSerializer:
// 0x01=IPv4, 0x03=FQDN, 0x04=IPv6), while Fletch's client writes 0x00=IPv4 (0.0.0.0:0).
// Per-packet frames inside the UoT body use UoT AddrParser (0x00=IPv4, 0x01=IPv6, 0x02=FQDN).
async fn read_uot_req_addr<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<TargetAddr>> {
    match r.read_u8().await? {
        0x00 | 0x01 => Ok(Some(TargetAddr::Ip(
            (
                std::net::Ipv4Addr::from(r.read_u32().await?),
                r.read_u16().await?,
            )
                .into(),
        ))),
        0x02 | 0x03 => {
            let len = r.read_u8().await? as usize;
            let mut d = vec![0u8; len];
            if len > 0 {
                r.read_exact(&mut d).await?;
            }
            let port = r.read_u16().await?;
            if len == 0 {
                return Ok(None);
            }
            Ok(Some(TargetAddr::Domain(
                String::from_utf8(d).map_err(|_| anyhow!("bad UoT req UTF-8"))?,
                port,
            )))
        }
        0x04 => Ok(Some(TargetAddr::Ip(
            (
                std::net::Ipv6Addr::from(r.read_u128().await?),
                r.read_u16().await?,
            )
                .into(),
        ))),
        other => bail!("unsupported UoT request atyp 0x{other:02x}"),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_anytls_logical_stream(
    mut stream: AnyTlsServerStream,
    sid: u32,
    sess: Arc<AnyTlsServerSession>,
    peer: SocketAddr,
    user: String,
    udp_allowed: bool,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) {
    let target = match timed(
        HS_TIMEOUT,
        TargetAddr::read_socks5(&mut stream),
        "AnyTLS target timeout",
    )
    .await
    {
        Ok(t) => t,
        Err(e) => {
            if sess.is_v2.load(Acquire) {
                let _ = sess
                    .ctrl_tx
                    .send(encode_frame(CMD_SYNACK, sid, format!("{e}").as_bytes()));
            }
            return;
        }
    };
    if sess.is_v2.load(Acquire) {
        let _ = sess.ctrl_tx.send(encode_frame(CMD_SYNACK, sid, &[]));
    }

    if let TargetAddr::Domain(ref host, _) = target {
        let uot_v2 = host.eq_ignore_ascii_case("sp.v2.udp-over-tcp.arpa");
        let uot_v1 = host.eq_ignore_ascii_case("sp.udp-over-tcp.arpa")
            || host.eq_ignore_ascii_case("sp.v1.udp-over-tcp.arpa");
        if uot_v2 || uot_v1 {
            if !udp_allowed {
                return;
            }
            let fixed = if uot_v2 {
                let Ok((is_conn, addr)) = timed(
                    HS_TIMEOUT,
                    async {
                        let is_conn = stream.read_u8().await? != 0;
                        let addr = read_uot_req_addr(&mut stream).await?;
                        if is_conn && addr.is_none() {
                            bail!("AnyTLS UoT v2 isConnect=1 empty destination");
                        }
                        Ok::<_, anyhow::Error>((is_conn, addr))
                    },
                    "AnyTLS UoT header timeout",
                )
                .await
                else {
                    return;
                };
                is_conn.then_some(addr).flatten()
            } else {
                None
            };
            let _ = run_server_udp_stream(
                Box::new(stream),
                ServerUdpStreamMode::AnyTlsUot(fixed),
                "AnyTLS",
                peer,
                Some(user),
                cfg,
                tun,
                cancel,
            )
            .await;
            return;
        }
    }
    let meta = make_server_meta(Network::Tcp, "AnyTLS", &cfg, peer, Some(user), target);
    let _ = tun.handle_tcp_stream(Box::new(stream), meta).await;
}

async fn handle_anytls_conn(
    tcp: TcpStream,
    peer: SocketAddr,
    tls_cfg: Arc<rustls::ServerConfig>,
    auth: Arc<AnyTlsAuth>,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let mut tls = accept_tls(tcp, tls_cfg, HS_TIMEOUT).await?;
    let user = timed(
        HS_TIMEOUT,
        async {
            let mut pw_hash = [0u8; 32];
            tls.read_exact(&mut pw_hash).await?;
            let user = auth
                .users
                .get(&pw_hash)
                .cloned()
                .ok_or_else(|| anyhow!("AnyTLS auth failed"))?;
            let pad0_len = tls.read_u16().await? as usize;
            if pad0_len > 0 {
                let mut skip = vec![0u8; pad0_len];
                tls.read_exact(&mut skip).await?;
            }
            Ok::<_, anyhow::Error>(user)
        },
        "AnyTLS auth timeout",
    )
    .await?;

    let ((mut reader, mut writer), (write_tx, mut write_rx), (ctrl_tx, mut ctrl_rx)) = (
        tokio::io::split(tls),
        mpsc::channel::<Bytes>(512),
        mpsc::unbounded_channel::<Bytes>(),
    );
    let sess_cancel = cancel.child_token();
    let sess = Arc::new(AnyTlsServerSession {
        write_tx,
        ctrl_tx,
        streams: DashMap::new(),
        is_v2: AtomicBool::new(false),
        cancel: sess_cancel.clone(),
    });

    let pad_scheme = Arc::new(PaddingScheme::parse(&auth.padding_spec));
    let (sw, ps) = (sess.clone(), pad_scheme);
    let writer_task = tokio::spawn(async move {
        let (mut wbuf, mut pidx) = (BytesMut::new(), 1u32);
        loop {
            let (frame, ctrl) = tokio::select! {
                biased;
                _ = sw.cancel.cancelled() => break,
                c = ctrl_rx.recv() => match c { Some(f) => (f, true), None => break },
                d = write_rx.recv() => match d { Some(f) => (f, false), None => break },
            };
            let pad_t = (!ctrl)
                .then(|| {
                    let t = ps.target_len(pidx);
                    if pidx < ps.stop {
                        pidx = pidx.saturating_add(1);
                    }
                    t
                })
                .flatten();
            wbuf.clear();
            wbuf.extend_from_slice(&frame);
            while wbuf.len() < 64 * 1024 {
                if let Ok(m) = ctrl_rx.try_recv() {
                    wbuf.extend_from_slice(&m);
                } else if let Ok(m) = write_rx.try_recv() {
                    wbuf.extend_from_slice(&m);
                } else {
                    break;
                }
            }
            if let Some(tlen) = pad_t.filter(|&t| wbuf.len() < t) {
                let rem = tlen.saturating_sub(wbuf.len() + 7).min(65535);
                wbuf.reserve(7 + rem);
                wbuf.put_slice(&[CMD_WASTE, 0, 0, 0, 0]);
                wbuf.put_u16(rem as u16);
                wbuf.put_bytes(0, rem);
            }
            if writer.write_all(&wbuf).await.is_err() || writer.flush().await.is_err() {
                break;
            }
        }
        sw.cancel.cancel();
        sw.streams.clear();
        let _ = writer.shutdown().await;
    });

    let mut slab = BytesMut::with_capacity(READ_SLAB_CAP);
    'read: loop {
        while slab.len() >= 7 {
            let (cmd, sid, len) = (
                slab[0],
                u32::from_be_bytes(arr(&slab[1..])),
                be16(&slab[5..]) as usize,
            );
            if slab.len() < 7 + len {
                break;
            }
            slab.advance(7);
            // Invariant: detach frames < SMALL_CAP via copy so slow/idle streams never pin full 128 KiB slabs.
            let payload = if len == 0 {
                Bytes::new()
            } else if len < SMALL_CAP {
                let b = Bytes::copy_from_slice(&slab[..len]);
                slab.advance(len);
                b
            } else {
                slab.split_to(len).freeze()
            };

            match cmd {
                CMD_SYN => {
                    let (rx_tx, rx) = mpsc::unbounded_channel();
                    let queued = Arc::new(AtomicUsize::new(0));
                    sess.streams.insert(
                        sid,
                        ServerStreamChan {
                            tx: rx_tx,
                            queued: queued.clone(),
                        },
                    );
                    let st = AnyTlsServerStream {
                        sid,
                        sess: sess.clone(),
                        wtx: PollSender::new(sess.write_tx.clone()),
                        queued,
                        rx,
                        rbuf: BytesMut::new(),
                        eof: false,
                        fin: false,
                    };
                    let (ss, u, udp_ok, cf, tn, sc) = (
                        sess.clone(),
                        user.clone(),
                        auth.udp,
                        cfg.clone(),
                        tun.clone(),
                        sess_cancel.clone(),
                    );
                    tokio::spawn(async move {
                        handle_anytls_logical_stream(st, sid, ss, peer, u, udp_ok, cf, tn, sc)
                            .await;
                    });
                }
                CMD_PSH => {
                    let entry = sess
                        .streams
                        .get(&sid)
                        .map(|r| (r.tx.clone(), r.queued.clone()));
                    if let Some((tx, qb)) = entry {
                        let pl = payload.len();
                        if qb.fetch_add(pl, AcqRel) + pl > MAX_Q {
                            qb.fetch_sub(pl, AcqRel);
                            sess.streams.remove(&sid);
                            let _ = sess.ctrl_tx.send(encode_frame(CMD_FIN, sid, &[]));
                        } else if tx.send(payload).is_err() {
                            qb.fetch_sub(pl, AcqRel);
                            sess.streams.remove(&sid);
                        }
                    }
                }
                CMD_FIN => {
                    sess.streams.remove(&sid);
                }
                CMD_SETTINGS => {
                    if let Ok(text) = std::str::from_utf8(&payload) {
                        let mut client_md5 = None;
                        for line in text.lines() {
                            if let Some((k, v)) = line.split_once('=') {
                                let (k, v) = (k.trim(), v.trim());
                                if k == "v" && v.parse::<u32>().unwrap_or(1) >= 2 {
                                    sess.is_v2.store(true, Release);
                                    let _ = sess.ctrl_tx.send(encode_frame(
                                        CMD_SERVER_SETTINGS,
                                        0,
                                        b"v=2",
                                    ));
                                } else if k == "padding-md5" {
                                    client_md5 = Some(v.to_ascii_lowercase());
                                }
                            }
                        }
                        if client_md5.as_deref() != Some(auth.padding_md5.as_str()) {
                            let _ = sess.ctrl_tx.send(encode_frame(
                                CMD_UPDATE_PAD,
                                0,
                                auth.padding_spec.as_bytes(),
                            ));
                        }
                    }
                }
                CMD_HEART_REQ => {
                    let _ = sess.ctrl_tx.send(encode_frame(CMD_HEART_RESP, sid, &[]));
                }
                CMD_ALERT => break 'read,
                _ => {}
            }
        }
        if slab.capacity() - slab.len() < 65_544 {
            slab.reserve(READ_SLAB_CAP);
        }
        let r = tokio::select! {
            biased;
            _ = sess_cancel.cancelled() => break 'read,
            r = reader.read_buf(&mut slab) => r,
        };
        if matches!(r, Ok(0) | Err(_)) {
            break 'read;
        }
    }

    sess_cancel.cancel();
    sess.streams.clear();
    let _ = writer_task.await;
    Ok(())
}

pub async fn start_anytls_listener(
    bind: SocketAddr,
    cfg: ListenerConfig,
    workdir: &Path,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let auth = Arc::new(AnyTlsAuth::from_listener(&cfg)?);
    let tls_cfg = build_listener_tls(&cfg, workdir, &[])?;
    let tcp_ln = bind_server_tcp(bind)?;
    let sd = cancel.clone();
    spawn_tcp_accept_loop(tcp_ln, "AnyTLS", cancel, move |s, peer| {
        handle_anytls_conn(
            s,
            peer,
            tls_cfg.clone(),
            auth.clone(),
            cfg.clone(),
            tun.clone(),
            sd.clone(),
        )
    });
    Ok(())
}
