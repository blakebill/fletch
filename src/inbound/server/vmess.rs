use super::{
    collect_listener_uuids, make_server_meta, run_server_udp_stream, spawn_transport_listener,
    ServerUdpStreamMode, HS_TIMEOUT,
};
use crate::{
    common::{stream::BoxedStream as BoxS, Network, TargetAddr},
    config::ListenerConfig,
    proxy::outbound::{
        vmess::{
            kdf_mid, make_aead, sha256_soft, vmess_kdf, vmess_nonce, VmessSecurity, CHUNK_SIZE,
            MIDS, SALTS, SHA256_IV, VMESS_MAGIC,
        },
        AeadChunkCore, AeadCodec, AeadStream, RingAead, AEAD_TAG_LEN, WRITE_BATCH_SIZE,
    },
    transport::{arr, be16, eof_err, inv_err, oth_err, put_or_spill, rand_bytes, timed, unix_secs},
    tunnel::Tunnel,
};
use aes::{
    cipher::{BlockDecrypt, KeyInit},
    Aes128,
};
use anyhow::{anyhow, bail, Result};
use bytes::{Buf, BufMut, BytesMut};
use lru::LruCache;
use md5::{Digest, Md5};
use parking_lot::Mutex;
use ring::aead::AES_128_GCM;
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake128, Shake128Reader,
};
use std::{
    collections::VecDeque, io::Result as IoRes, net::SocketAddr, num::NonZeroUsize, path::Path,
    sync::Arc,
};
use tokio::io::{AsyncReadExt, ReadBuf};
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
            let mut h = Md5::new();
            Digest::update(&mut h, &e.uuid);
            Digest::update(&mut h, VMESS_MAGIC);
            let cmd_key: [u8; 16] = h.finalize().into();
            let auth_dec = Aes128::new_from_slice(&kdf_mid(&MIDS[0].0, &MIDS[0].1, &cmd_key)[..16])
                .expect("16B");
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

fn fnv1a_32(data: &[u8]) -> u32 {
    data.iter().fold(0x811c_9dc5u32, |h, &b| {
        (h ^ b as u32).wrapping_mul(0x0100_0193)
    })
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

#[inline]
fn next_shake_u16(sh: &mut Shake128Reader) -> u16 {
    let mut b = [0u8; 2];
    sh.read(&mut b);
    u16::from_be_bytes(b)
}

struct VmessServerState {
    enc: Option<RingAead>,
    dec: Option<RingAead>,
    riv: [u8; 16],
    siv: [u8; 16],
    ec: u16,
    dc: u16,
    resp_hdr: Option<Vec<u8>>,
    rx_mask: Option<Shake128Reader>,
    tx_mask: Option<Shake128Reader>,
    global_pad: bool,
    pend_pad: usize,
    udp: VecDeque<Vec<u8>>,
    dgram: bool,
    zero: bool,
    eof: bool,
    es: bool,
}

impl VmessServerState {
    fn flush_resp_hdr(&mut self, wb: &mut BytesMut) {
        if let Some(h) = self.resp_hdr.take() {
            wb.extend_from_slice(&h);
        }
    }

    fn seal_server_chunk(&mut self, plain: &[u8], out: &mut BytesMut) -> IoRes<()> {
        let ov = self.enc.is_some() as usize * AEAD_TAG_LEN;
        let pad_len = if self.global_pad {
            self.tx_mask
                .as_mut()
                .map(|m| (next_shake_u16(m) % 64) as usize)
                .unwrap_or(0)
        } else {
            0
        };
        let wire_len = (plain.len() + ov + pad_len) as u16;
        let enc_len = match &mut self.tx_mask {
            Some(m) => wire_len ^ next_shake_u16(m),
            None => wire_len,
        };
        out.reserve(2 + plain.len() + ov + pad_len);
        out.put_u16(enc_len);
        let off = out.len();
        out.put_slice(plain);
        if let Some(k) = &self.enc {
            k.seal_in_place_append(vmess_nonce(self.ec, &self.siv), &[], out, off)
                .map_err(oth_err)?;
        }
        self.ec = self.ec.wrapping_add(1);
        if pad_len > 0 {
            let st = out.len();
            out.resize(st + pad_len, 0);
            rand_bytes(&mut out[st..]);
        }
        Ok(())
    }
}

impl AeadCodec for VmessServerState {
    const TAG_EXTRA: usize = 0;
    fn is_udp(&self) -> bool {
        self.dgram
    }
    fn is_eof(&self) -> bool {
        self.eof
    }
    fn pop_udp(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        let Some(p) = self.udp.pop_front() else {
            return false;
        };
        buf.put_slice(&p[..p.len().min(buf.remaining())]);
        true
    }
    fn process_incoming(
        &mut self,
        core: &mut AeadChunkCore,
        dst: &mut ReadBuf<'_>,
        init: usize,
    ) -> IoRes<()> {
        let ri = &mut core.raw_in;
        if self.zero {
            let n = ri.len().min(dst.remaining());
            if n > 0 {
                dst.put_slice(&ri[..n]);
                ri.advance(n);
            }
            return Ok(());
        }
        let ov = self.dec.is_some() as usize * AEAD_TAG_LEN;
        while self.dgram || dst.remaining() > 0 {
            if let Some(clen) = core.pend_len {
                let data_len = clen.saturating_sub(self.pend_pad);
                let rem = dst.remaining();
                if (!self.dgram && data_len.saturating_sub(ov) > rem && dst.filled().len() > init)
                    || ri.len() < clen
                {
                    break;
                }
                let plain = match &self.dec {
                    None => &ri[..data_len],
                    Some(k) => k
                        .open_in_place(vmess_nonce(self.dc, &self.riv), &[], &mut ri[..data_len])
                        .map_err(inv_err)?,
                };
                self.dc = self.dc.wrapping_add(1);
                core.pend_len = None;
                self.pend_pad = 0;
                let done = plain.is_empty() || self.dgram;
                if plain.is_empty() {
                    self.eof = true;
                } else if self.dgram {
                    self.udp.push_back(plain.to_vec());
                } else {
                    put_or_spill(plain, &mut core.plain_in, dst);
                }
                ri.advance(clen);
                if done {
                    break;
                }
            } else {
                if ri.len() < 2 {
                    break;
                }
                let mut raw = be16(ri);
                ri.advance(2);
                let pad_len = if self.global_pad {
                    self.rx_mask
                        .as_mut()
                        .map(|m| (next_shake_u16(m) % 64) as usize)
                        .unwrap_or(0)
                } else {
                    0
                };
                if let Some(ref mut m) = self.rx_mask {
                    raw ^= next_shake_u16(m);
                }
                let clen = raw as usize;
                if clen == pad_len && ov == 0 {
                    if pad_len > 0 {
                        core.pend_len = Some(clen);
                        self.pend_pad = pad_len;
                        continue;
                    }
                    self.eof = true;
                    break;
                }
                if clen < ov + pad_len {
                    return Err(inv_err(format!("VMess server short chunk: {clen}")));
                }
                core.pend_len = Some(clen);
                self.pend_pad = pad_len;
            }
        }
        Ok(())
    }

    fn on_raw_eof(&mut self, core: &AeadChunkCore) -> IoRes<()> {
        if !self.zero && (!core.raw_in.is_empty() || core.pend_len.is_some()) {
            return Err(eof_err("VMess server stream truncated"));
        }
        self.eof = true;
        Ok(())
    }

    fn encode_write(&mut self, buf: &[u8], wb: &mut BytesMut) -> IoRes<usize> {
        self.flush_resp_hdr(wb);
        if buf.is_empty() {
            return Ok(0);
        }
        if self.zero {
            let t = buf.len().min(WRITE_BATCH_SIZE);
            wb.put_slice(&buf[..t]);
            return Ok(t);
        }
        let ov = self.enc.is_some() as usize * AEAD_TAG_LEN;
        let max_p = CHUNK_SIZE - ov - if self.global_pad { 64 } else { 0 };
        let t = buf
            .len()
            .min(if self.dgram { max_p } else { WRITE_BATCH_SIZE });
        let (nc, tc) = AeadChunkCore::balanced_chunk_size(t, max_p);
        wb.reserve(t + nc * (2 + ov + 64));
        for c in buf[..t].chunks(tc) {
            self.seal_server_chunk(c, wb)?;
        }
        Ok(t)
    }

    fn on_before_flush(&mut self, wb: &mut BytesMut) -> IoRes<()> {
        self.flush_resp_hdr(wb);
        Ok(())
    }

    fn on_before_shutdown(&mut self, wb: &mut BytesMut) -> IoRes<()> {
        self.flush_resp_hdr(wb);
        if !self.es {
            self.es = true;
            if !self.zero {
                self.seal_server_chunk(&[], wb)?;
            }
        }
        Ok(())
    }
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
            let mk_shake = |iv: &[u8; 16]| {
                let mut sh = Shake128::default();
                Update::update(&mut sh, iv);
                sh.finalize_xof()
            };
            let st = VmessServerState {
                enc: make_aead(sec, &skey)?,
                dec: make_aead(sec, &rkey)?,
                riv,
                siv,
                ec: 0,
                dc: 0,
                resp_hdr: Some(resp_hdr),
                rx_mask: use_mask.then(|| mk_shake(&riv)),
                tx_mask: use_mask.then(|| mk_shake(&siv)),
                global_pad,
                pend_pad: 0,
                udp: VecDeque::new(),
                dgram,
                zero,
                eof: false,
                es: false,
            };
            Ok::<_, anyhow::Error>((user, cmd, target, st))
        },
        "VMess server handshake timeout",
    )
    .await?;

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
            ServerUdpStreamMode::VmessRaw(target),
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
