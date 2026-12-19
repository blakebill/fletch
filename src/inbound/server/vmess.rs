use super::{
    collect_listener_uuids, make_server_meta, run_server_udp_stream, spawn_transport_listener,
    ServerUdpStreamMode, HS_TIMEOUT,
};
use crate::{
    common::{stream::BoxedStream as BoxS, Network, TargetAddr},
    config::ListenerConfig,
    proxy::outbound::{
        vmess::{
            fnv1a_32, kdf_mid, sha256_soft, vmess_cmd_key_and_aes, vmess_kdf, VmessSecurity,
            VmessState, MIDS, SALTS, SHA256_IV,
        },
        AeadStream, RingAead, AEAD_TAG_LEN,
    },
    transport::{arr, be16, timed, unix_secs},
    tunnel::Tunnel,
};
use aes::{cipher::BlockDecrypt, Aes128};
use anyhow::{anyhow, bail, Result};
use bytes::{BufMut, BytesMut};
use lru::LruCache;
use parking_lot::Mutex;
use ring::aead::AES_128_GCM;
use std::{net::SocketAddr, num::NonZeroUsize, path::Path, sync::Arc};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;

struct VmessUser {
    name: String,
    cmd_key: [u8; 16],
    auth_dec: Aes128,
}

struct VmessAuth {
    users: Vec<VmessUser>,
    replay: Mutex<LruCache<[u8; 16], u64>>,
    udp: bool,
}

impl VmessAuth {
    fn from_listener(cfg: &ListenerConfig) -> Result<Self> {
        let mut users = Vec::new();
        for e in collect_listener_uuids(cfg, "VMess", false)? {
            let (cmd_key, auth_dec) = vmess_cmd_key_and_aes(&e.uuid);
            users.push(VmessUser {
                name: e.name,
                cmd_key,
                auth_dec,
            });
        }
        Ok(Self {
            users,
            replay: Mutex::new(LruCache::new(NonZeroUsize::new(8192).unwrap())),
            udp: cfg.udp.unwrap_or(true),
        })
    }

    fn match_aid(&self, aid: &[u8; 16]) -> Option<(String, [u8; 16])> {
        let now = unix_secs() as i64;
        for u in &self.users {
            let mut blk = aes::Block::from(*aid);
            u.auth_dec.decrypt_block(&mut blk);
            let pt: [u8; 16] = blk.into();
            if crc32fast::hash(&pt[..12]).to_be_bytes() != pt[12..16] {
                continue;
            }
            let ts = i64::from_be_bytes(arr(&pt[..8]));
            if (ts - now).abs() > 120 {
                continue;
            }
            let mut cache = self.replay.lock();
            if cache.contains(aid) {
                return None;
            }
            cache.put(*aid, now as u64);
            return Some((u.name.clone(), u.cmd_key));
        }
        None
    }
}

fn build_vmess_resp_header(
    skey: &[u8; 16],
    siv: &[u8; 16],
    rv: u8,
    resp_opt: u8,
) -> Result<Vec<u8>> {
    let body = [rv, resp_opt, 0u8, 0u8];
    let len_b = (body.len() as u16).to_be_bytes();
    let mut out = BytesMut::with_capacity(18 + 4 + AEAD_TAG_LEN);
    for (ki, ii, sl) in [(5, 6, &len_b[..]), (7, 8, &body[..])] {
        let (k, iv) = (
            kdf_mid(&MIDS[ki].0, &MIDS[ki].1, skey),
            kdf_mid(&MIDS[ii].0, &MIDS[ii].1, siv),
        );
        let o = out.len();
        out.put_slice(sl);
        RingAead::new(&AES_128_GCM, &k[..16])?.seal_in_place_append(arr(&iv), &[], &mut out, o)?;
    }
    Ok(out.to_vec())
}

async fn handle_vmess_stream(
    mut stream: BoxS,
    peer: SocketAddr,
    auth: Arc<VmessAuth>,
    cfg: ListenerConfig,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let (user, cmd, target, st) = timed(
        HS_TIMEOUT,
        async {
            let mut aid = [0u8; 16];
            stream.read_exact(&mut aid).await?;
            let (user, cmd_key) = auth
                .match_aid(&aid)
                .ok_or_else(|| anyhow!("VMess AuthID mismatch or replay"))?;
            let mut len_ct = [0u8; 18];
            stream.read_exact(&mut len_ct).await?;
            let mut nonce = [0u8; 8];
            stream.read_exact(&mut nonce).await?;
            let (lk, liv) = (
                vmess_kdf(&cmd_key, &[SALTS[1], &aid, &nonce]),
                vmess_kdf(&cmd_key, &[SALTS[2], &aid, &nonce]),
            );
            let len_pt = RingAead::new(&AES_128_GCM, &lk[..16])?.open_in_place(
                arr(&liv),
                &aid,
                &mut len_ct,
            )?;
            let hdr_len = be16(len_pt) as usize;
            if !(38..=2048).contains(&hdr_len) {
                bail!("VMess header len {hdr_len} out of bounds");
            }
            let mut hdr_ct = vec![0u8; hdr_len + AEAD_TAG_LEN];
            stream.read_exact(&mut hdr_ct).await?;
            let (hk, hiv) = (
                vmess_kdf(&cmd_key, &[SALTS[3], &aid, &nonce]),
                vmess_kdf(&cmd_key, &[SALTS[4], &aid, &nonce]),
            );
            let hdr = RingAead::new(&AES_128_GCM, &hk[..16])?.open_in_place(
                arr(&hiv),
                &aid,
                &mut hdr_ct,
            )?;
            if hdr.len() < 42 || hdr[0] != 1 {
                bail!("invalid VMess header version/len");
            }
            let expected_fnv = u32::from_be_bytes(arr(&hdr[hdr.len() - 4..]));
            if fnv1a_32(&hdr[..hdr.len() - 4]) != expected_fnv {
                bail!("VMess header FNV1a mismatch");
            }
            let riv: [u8; 16] = arr(&hdr[1..17]);
            let rkey: [u8; 16] = arr(&hdr[17..33]);
            let rv = hdr[33];
            let opt = hdr[34];
            let pad_len = (hdr[35] >> 4) as usize;
            let sec_raw = hdr[35] & 0x0f;
            let cmd = hdr[37];
            let (target, consumed) = TargetAddr::parse_vless_slice(&hdr[38..hdr.len() - 4])?;
            if 38 + consumed + pad_len + 4 != hdr.len() {
                bail!("VMess header trailing length mismatch");
            }
            let dgram = match cmd {
                1 => false,
                2 => true,
                o => bail!("unsupported VMess cmd 0x{o:02x}"),
            };
            let sec = match sec_raw {
                3 => VmessSecurity::Aes128Gcm,
                4 => VmessSecurity::ChaCha20Poly1305,
                5 if (opt & 0x01) == 0 && !dgram => VmessSecurity::Zero,
                5 => VmessSecurity::None,
                o => bail!("unsupported VMess security 0x{o:02x}"),
            };
            let zero = sec == VmessSecurity::Zero;
            let (skey, siv): ([u8; 16], [u8; 16]) = (
                arr(&sha256_soft(SHA256_IV, 0, &rkey)),
                arr(&sha256_soft(SHA256_IV, 0, &riv)),
            );
            let use_mask = !zero && (opt & 0x04) != 0;
            let global_pad = use_mask && (opt & 0x08) != 0;
            let resp_opt = if zero { 0 } else { opt & 0x0d };
            let resp_hdr = build_vmess_resp_header(&skey, &siv, rv, resp_opt)?;
            let st = VmessState::new_server(
                sec, &rkey, riv, skey, siv, resp_hdr, use_mask, global_pad, dgram, zero,
            )?;
            Ok::<_, anyhow::Error>((user, cmd, target, st))
        },
        "VMess server handshake timeout",
    )
    .await?;

    let max_udp = st.max_udp_payload();
    let vstream = AeadStream::new_stream(stream, st);
    if cmd == 1 {
        let meta = make_server_meta(Network::Tcp, "Vmess", &cfg, peer, Some(user), target);
        tun.handle_tcp_stream(Box::new(vstream), meta).await
    } else {
        if !auth.udp {
            bail!("VMess UDP disabled on '{}'", cfg.name);
        }
        run_server_udp_stream(
            Box::new(vstream),
            ServerUdpStreamMode::VmessRaw(target, max_udp),
            "Vmess",
            peer,
            Some(user),
            cfg,
            tun,
            cancel,
        )
        .await
    }
}

pub async fn start_vmess_listener(
    bind: SocketAddr,
    cfg: ListenerConfig,
    workdir: &Path,
    tun: Arc<Tunnel>,
    cancel: CancellationToken,
) -> Result<()> {
    let auth = Arc::new(VmessAuth::from_listener(&cfg)?);
    let (cf, sd) = (cfg.clone(), cancel.clone());
    spawn_transport_listener(bind, &cfg, workdir, false, "VMess", cancel, move |s, p| {
        handle_vmess_stream(s, p, auth.clone(), cf.clone(), tun.clone(), sd.clone())
    })
}
