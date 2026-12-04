use super::{AeadChunkCore, AeadCodec, AeadStream, PerTargetStreamUdpRelay, RingAead, AEAD_TAG_LEN, WRITE_BATCH_SIZE};
use crate::common::{stream::BoxedStream, Metadata, TargetAddr};
use crate::config::ProxyConfig;
use crate::dns::DnsResolver;
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler};
use crate::transport::{dial_stream_transport, io_err, wrap_stream_transport, StreamTransportOptions};
use aes::{cipher::{BlockEncrypt, KeyInit as AesKeyInit}, Aes128};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use bytes::{Buf, BufMut, BytesMut};
use md5::{Digest, Md5};
use rand::RngCore;
use ring::aead::{AES_128_GCM, CHACHA20_POLY1305};
use sha2::Sha256;
use sha3::{digest::{ExtendableOutput, Update, XofReader}, Shake128, Shake128Reader};
use std::{collections::VecDeque, io, pin::Pin, sync::{Arc, OnceLock}, time::{Duration, SystemTime, UNIX_EPOCH}};
use tokio::io::{AsyncWriteExt, ReadBuf};
use uuid::Uuid;

const VMESS_MAGIC: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const KDF_SALT_VMESS_AEAD: &[u8] = b"VMess AEAD KDF";
const KDF_SALT_AUTH_ID: &[u8] = b"AES Auth ID Encryption";
const KDF_SALT_HDR_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const KDF_SALT_HDR_LEN_IV: &[u8] = b"VMess Header AEAD Nonce_Length";
const KDF_SALT_HDR_KEY: &[u8] = b"VMess Header AEAD Key";
const KDF_SALT_HDR_IV: &[u8] = b"VMess Header AEAD Nonce";
const KDF_SALT_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const KDF_SALT_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const KDF_SALT_RESP_KEY: &[u8] = b"AEAD Resp Header Key";
const KDF_SALT_RESP_IV: &[u8] = b"AEAD Resp Header IV";
const CHUNK_SIZE: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmessSecurity { Aes128Gcm = 3, ChaCha20Poly1305 = 4, None = 5, Zero = 6 }

impl VmessSecurity {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" | "" | "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "chacha20-poly1305" | "chacha20-ietf-poly1305" => Ok(Self::ChaCha20Poly1305),
            "none" => Ok(Self::None),
            "zero" => Ok(Self::Zero),
            other => bail!("unsupported VMess cipher '{other}'"),
        }
    }
}

fn base_hmac_states() -> &'static (Sha256, Sha256) {
    static STATES: OnceLock<(Sha256, Sha256)> = OnceLock::new();
    STATES.get_or_init(|| {
        let (mut ipad, mut opad) = ([0x36u8; 64], [0x5cu8; 64]);
        for (i, &b) in KDF_SALT_VMESS_AEAD.iter().enumerate() { ipad[i] ^= b; opad[i] ^= b; }
        let (mut ih, mut oh) = (Sha256::new(), Sha256::new());
        Digest::update(&mut ih, ipad);
        Digest::update(&mut oh, opad);
        (ih, oh)
    })
}

#[inline]
fn base_hmac(prefix: &[u8], data: &[u8]) -> [u8; 32] {
    let (i_base, o_base) = base_hmac_states();
    let (mut ih, mut oh) = (i_base.clone(), o_base.clone());
    Digest::update(&mut ih, prefix);
    Digest::update(&mut ih, data);
    let inner: [u8; 32] = ih.finalize().into();
    Digest::update(&mut oh, inner);
    oh.finalize().into()
}

fn kdf_rec(path: &[&[u8]], data: &[u8]) -> [u8; 32] {
    let Some((&k, rest)) = path.split_last() else { return base_hmac(&[], data); };
    let mut block = [0u8; 64];
    if k.len() > 64 { block[..32].copy_from_slice(&kdf_rec(rest, k)); } else { block[..k.len()].copy_from_slice(k); }
    let (mut ipad, mut opad) = ([0x36u8; 64], [0x5cu8; 64]);
    for i in 0..64 { ipad[i] ^= block[i]; opad[i] ^= block[i]; }
    if rest.is_empty() { return base_hmac(&opad, &base_hmac(&ipad, data)); }
    let inner = if 64 + data.len() <= 160 {
        let mut buf = [0u8; 160];
        buf[..64].copy_from_slice(&ipad);
        buf[64..64 + data.len()].copy_from_slice(data);
        kdf_rec(rest, &buf[..64 + data.len()])
    } else {
        let mut v = Vec::with_capacity(64 + data.len());
        v.extend_from_slice(&ipad);
        v.extend_from_slice(data);
        kdf_rec(rest, &v)
    };
    let mut outer = [0u8; 96];
    outer[..64].copy_from_slice(&opad);
    outer[64..].copy_from_slice(&inner);
    kdf_rec(rest, &outer)
}

pub fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] { kdf_rec(path, key) }

fn seal_vmess_header_with_cipher(cmd_key: &[u8; 16], auth_cipher: &Aes128, header_plain: &[u8], unix_ts: i64) -> Result<BytesMut> {
    let mut plain = [0u8; 16];
    plain[..8].copy_from_slice(&unix_ts.to_be_bytes());
    rand::thread_rng().fill_bytes(&mut plain[8..12]);
    let crc = crc32fast::hash(&plain[..12]).to_be_bytes();
    plain[12..16].copy_from_slice(&crc);
    let mut blk = aes::Block::from(plain);
    auth_cipher.encrypt_block(&mut blk);
    let auth_id: [u8; 16] = blk.into();
    let mut conn_nonce = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut conn_nonce);
    let len_key = vmess_kdf(cmd_key, &[KDF_SALT_HDR_LEN_KEY, &auth_id, &conn_nonce]);
    let len_iv = vmess_kdf(cmd_key, &[KDF_SALT_HDR_LEN_IV, &auth_id, &conn_nonce]);
    let hdr_key = vmess_kdf(cmd_key, &[KDF_SALT_HDR_KEY, &auth_id, &conn_nonce]);
    let hdr_iv = vmess_kdf(cmd_key, &[KDF_SALT_HDR_IV, &auth_id, &conn_nonce]);
    let mut out = BytesMut::with_capacity(42 + header_plain.len() + AEAD_TAG_LEN);
    out.put_slice(&auth_id);
    let loff = out.len();
    out.put_u16(header_plain.len() as u16);
    RingAead::new(&AES_128_GCM, &len_key[..16])?.seal_in_place_append(len_iv[..12].try_into().unwrap(), &auth_id, &mut out, loff)?;
    out.put_slice(&conn_nonce);
    let hoff = out.len();
    out.put_slice(header_plain);
    RingAead::new(&AES_128_GCM, &hdr_key[..16])?.seal_in_place_append(hdr_iv[..12].try_into().unwrap(), &auth_id, &mut out, hoff)?;
    Ok(out)
}

pub fn seal_vmess_aead_header(cmd_key: &[u8; 16], header_plain: &[u8], unix_ts: i64) -> Result<Vec<u8>> {
    let auth_cipher = Aes128::new_from_slice(&vmess_kdf(cmd_key, &[KDF_SALT_AUTH_ID])[..16]).expect("16B");
    Ok(seal_vmess_header_with_cipher(cmd_key, &auth_cipher, header_plain, unix_ts)?.to_vec())
}

enum DataAead { None, Key(RingAead) }
impl DataAead {
    fn new(sec: VmessSecurity, key16: &[u8; 16]) -> Result<Self> {
        match sec {
            VmessSecurity::None | VmessSecurity::Zero => Ok(Self::None),
            VmessSecurity::Aes128Gcm => Ok(Self::Key(RingAead::new(&AES_128_GCM, key16)?)),
            VmessSecurity::ChaCha20Poly1305 => {
                let mut k32 = [0u8; 32];
                k32[..16].copy_from_slice(&Md5::digest(key16));
                let t2: [u8; 16] = Md5::digest(&k32[..16]).into();
                k32[16..].copy_from_slice(&t2);
                Ok(Self::Key(RingAead::new(&CHACHA20_POLY1305, &k32)?))
            }
        }
    }
    #[inline] fn overhead(&self) -> usize { matches!(self, Self::Key(_)) as usize * AEAD_TAG_LEN }
    #[inline] fn nonce(c: u16, iv: &[u8; 16]) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..2].copy_from_slice(&c.to_be_bytes());
        n[2..12].copy_from_slice(&iv[2..12]);
        n
    }
    #[inline] fn seal_into(&self, count: u16, iv: &[u8; 16], plain: &[u8], out: &mut BytesMut) -> Result<()> {
        let ct_len = plain.len() + self.overhead();
        out.reserve(2 + ct_len);
        out.put_u16(ct_len as u16);
        let off = out.len();
        out.extend_from_slice(plain);
        match self { Self::None => Ok(()), Self::Key(k) => k.seal_in_place_append(Self::nonce(count, iv), &[], out, off) }
    }
    #[inline] fn open_in_place<'a>(&self, count: u16, iv: &[u8; 16], chunk: &'a mut [u8]) -> Result<&'a [u8]> {
        match self { Self::None => Ok(chunk), Self::Key(k) => k.open_in_place(Self::nonce(count, iv), &[], chunk) }
    }
}

pub struct VmessState {
    enc: DataAead, dec: DataAead,
    req_iv: [u8; 16], resp_iv: [u8; 16], resp_key: [u8; 16], resp_v: u8,
    enc_count: u16, dec_count: u16,
    resp_header_done: bool, resp_hdr_len: Option<usize>, resp_mask: Option<Shake128Reader>,
    udp_packets: VecDeque<Vec<u8>>,
    is_udp: bool, is_zero: bool, read_eof: bool, eof_sent: bool,
}

impl VmessState {
    fn decrypt_resp_header(&mut self, core: &mut AeadChunkCore) -> io::Result<bool> {
        let inv = |e: anyhow::Error| io_err(io::ErrorKind::InvalidData, e);
        if self.resp_hdr_len.is_none() {
            if core.raw_in.len() < 18 { return Ok(false); }
            let k = vmess_kdf(&self.resp_key, &[KDF_SALT_RESP_LEN_KEY]);
            let iv = vmess_kdf(&self.resp_iv, &[KDF_SALT_RESP_LEN_IV]);
            let plain = RingAead::new(&AES_128_GCM, &k[..16]).map_err(inv)?
                .open_in_place(iv[..12].try_into().unwrap(), &[], &mut core.raw_in[..18]).map_err(inv)?;
            if plain.len() < 2 { return Err(io_err(io::ErrorKind::InvalidData, "short VMess resp hdr len")); }
            let hlen = u16::from_be_bytes([plain[0], plain[1]]) as usize;
            core.raw_in.advance(18);
            self.resp_hdr_len = Some(hlen);
        }
        let need = self.resp_hdr_len.unwrap() + AEAD_TAG_LEN;
        if core.raw_in.len() < need { return Ok(false); }
        let k = vmess_kdf(&self.resp_key, &[KDF_SALT_RESP_KEY]);
        let iv = vmess_kdf(&self.resp_iv, &[KDF_SALT_RESP_IV]);
        let plain = RingAead::new(&AES_128_GCM, &k[..16]).map_err(inv)?
            .open_in_place(iv[..12].try_into().unwrap(), &[], &mut core.raw_in[..need]).map_err(inv)?;
        let valid = plain.len() >= 4 && plain[0] == self.resp_v;
        let resp_opt = if plain.len() >= 2 { plain[1] } else { 0 };
        core.raw_in.advance(need);
        if !valid { return Err(io_err(io::ErrorKind::InvalidData, "VMess resp auth byte mismatch")); }
        if !self.is_zero && (resp_opt & 0x04) != 0 {
            let mut shake = Shake128::default();
            Update::update(&mut shake, &self.resp_iv);
            self.resp_mask = Some(shake.finalize_xof());
        }
        self.resp_header_done = true;
        Ok(true)
    }
}

impl AeadCodec for VmessState {
    const TAG_EXTRA: usize = 0;
    fn is_udp(&self) -> bool { self.is_udp }
    fn is_eof(&self) -> bool { self.read_eof }
    fn pop_udp(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        let Some(pkt) = self.udp_packets.pop_front() else { return false };
        buf.put_slice(&pkt[..pkt.len().min(buf.remaining())]);
        true
    }
    fn process_incoming(&mut self, core: &mut AeadChunkCore, dst: &mut ReadBuf<'_>, init_filled: usize) -> io::Result<()> {
        if !self.resp_header_done && !self.decrypt_resp_header(core)? { return Ok(()); }
        if self.is_zero {
            let n = core.raw_in.len().min(dst.remaining());
            if n > 0 { dst.put_slice(&core.raw_in[..n]); core.raw_in.advance(n); }
            return Ok(());
        }
        loop {
            if !self.is_udp && dst.remaining() == 0 { break; }
            if let Some(clen) = core.pending_chunk_len {
                if clen == 0 { core.pending_chunk_len = None; self.read_eof = true; break; }
                let exp = clen.saturating_sub(self.dec.overhead());
                if !self.is_udp && exp > 0 && exp > dst.remaining() && dst.filled().len() > init_filled { break; }
                if core.raw_in.len() < clen { break; }
                let plain = self.dec.open_in_place(self.dec_count, &self.resp_iv, &mut core.raw_in[..clen])
                    .map_err(|e| io_err(io::ErrorKind::InvalidData, e))?;
                self.dec_count = self.dec_count.wrapping_add(1);
                core.pending_chunk_len = None;
                if plain.is_empty() { core.raw_in.advance(clen); self.read_eof = true; break; }
                if self.is_udp {
                    self.udp_packets.push_back(plain.to_vec());
                    core.raw_in.advance(clen);
                    break;
                }
                let direct = plain.len().min(dst.remaining());
                if direct > 0 { dst.put_slice(&plain[..direct]); }
                if plain.len() > direct { core.plain_in.extend_from_slice(&plain[direct..]); }
                core.raw_in.advance(clen);
            } else {
                if core.raw_in.len() < 2 { break; }
                let mut raw_len = u16::from_be_bytes([core.raw_in[0], core.raw_in[1]]);
                if let Some(ref mut mask) = self.resp_mask {
                    let mut m = [0u8; 2];
                    mask.read(&mut m);
                    raw_len ^= u16::from_be_bytes(m);
                }
                let clen = raw_len as usize;
                core.raw_in.advance(2);
                if clen == 0 { self.read_eof = true; break; }
                if clen < self.dec.overhead() { return Err(io_err(io::ErrorKind::InvalidData, format!("VMess short chunk: {clen}"))); }
                core.pending_chunk_len = Some(clen);
            }
        }
        Ok(())
    }
    fn on_raw_eof(&mut self, core: &AeadChunkCore) -> io::Result<()> {
        if !self.resp_header_done || (!self.is_zero && (!core.raw_in.is_empty() || core.pending_chunk_len.is_some())) {
            return Err(io_err(io::ErrorKind::UnexpectedEof, "VMess stream truncated before chunk boundary"));
        }
        self.read_eof = true;
        Ok(())
    }
    fn encode_write(&mut self, buf: &[u8], wb: &mut BytesMut) -> io::Result<usize> {
        if buf.is_empty() { return Ok(0); }
        if self.is_zero {
            let t = buf.len().min(WRITE_BATCH_SIZE);
            wb.extend_from_slice(&buf[..t]);
            return Ok(t);
        }
        let max_p = CHUNK_SIZE - self.enc.overhead();
        let t = buf.len().min(if self.is_udp { max_p } else { WRITE_BATCH_SIZE });
        let (n_chunks, target_chunk) = AeadChunkCore::balanced_chunk_size(t, max_p);
        wb.reserve(t + n_chunks * (2 + self.enc.overhead()));
        for chunk in buf[..t].chunks(target_chunk) {
            self.enc.seal_into(self.enc_count, &self.req_iv, chunk, wb).map_err(|e| io_err(io::ErrorKind::Other, e))?;
            self.enc_count = self.enc_count.wrapping_add(1);
        }
        Ok(t)
    }
    fn on_before_shutdown(&mut self, wb: &mut BytesMut) -> io::Result<()> {
        if !self.eof_sent {
            if !self.is_zero {
                self.enc.seal_into(self.enc_count, &self.req_iv, &[], wb).map_err(|e| io_err(io::ErrorKind::Other, e))?;
                self.enc_count = self.enc_count.wrapping_add(1);
            }
            self.eof_sent = true;
        }
        Ok(())
    }
}

pub type VmessStream = AeadStream<VmessState>;

impl VmessStream {
    pub async fn connect(inner: BoxedStream, cmd_key: &[u8; 16], sec: VmessSecurity, target: &TargetAddr, is_udp: bool) -> Result<Self> {
        let auth_cipher = Aes128::new_from_slice(&vmess_kdf(cmd_key, &[KDF_SALT_AUTH_ID])[..16]).expect("16B");
        Self::connect_with_cipher(inner, cmd_key, &auth_cipher, sec, target, is_udp).await
    }

    async fn connect_with_cipher(
        mut inner: BoxedStream, cmd_key: &[u8; 16], auth_cipher: &Aes128, sec: VmessSecurity, target: &TargetAddr, is_udp: bool,
    ) -> Result<Self> {
        let mut rb = [0u8; 33];
        rand::thread_rng().fill_bytes(&mut rb);
        let (req_iv, req_key, resp_v): ([u8; 16], [u8; 16], u8) = (rb[..16].try_into().unwrap(), rb[16..32].try_into().unwrap(), rb[32]);
        let resp_key: [u8; 16] = Sha256::digest(req_key)[..16].try_into().unwrap();
        let resp_iv: [u8; 16] = Sha256::digest(req_iv)[..16].try_into().unwrap();
        let is_zero = sec == VmessSecurity::Zero && !is_udp;
        let wire_sec = if sec == VmessSecurity::Zero { VmessSecurity::None as u8 } else { sec as u8 };
        let pad_len = (rand::random::<u8>() & 0x0f) as usize;
        let mut hdr = BytesMut::with_capacity(96);
        hdr.put_u8(1);
        hdr.put_slice(&req_iv);
        hdr.put_slice(&req_key);
        hdr.put_slice(&[resp_v, if is_zero { 0x00 } else { 0x01 }, ((pad_len as u8) << 4) | wire_sec, 0x00, if is_udp { 0x02 } else { 0x01 }]);
        target.write_vless(&mut hdr)?;
        if pad_len > 0 {
            let mut pad = [0u8; 15];
            rand::thread_rng().fill_bytes(&mut pad[..pad_len]);
            hdr.extend_from_slice(&pad[..pad_len]);
        }
        let fnv = hdr.iter().fold(0x811c_9dc5u32, |h, &b| (h ^ b as u32).wrapping_mul(0x0100_0193));
        hdr.put_u32(fnv);
        let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
        inner.write_all(&seal_vmess_header_with_cipher(cmd_key, auth_cipher, &hdr, ts)?).await?;
        inner.flush().await?;
        Ok(Self::new_stream(inner, VmessState {
            enc: DataAead::new(sec, &req_key)?, dec: DataAead::new(sec, &resp_key)?,
            req_iv, resp_iv, resp_key, resp_v, enc_count: 0, dec_count: 0,
            resp_header_done: false, resp_hdr_len: None, resp_mask: None,
            udp_packets: VecDeque::new(), is_udp, is_zero, read_eof: false, eof_sent: false,
        }))
    }
}

#[derive(Clone)]
struct VmessDialParams {
    server: String, port: u16, cmd_key: [u8; 16], auth_id_cipher: Aes128,
    security: VmessSecurity, transport: StreamTransportOptions, dns: Arc<DnsResolver>,
}
impl VmessDialParams {
    async fn open_udp(&self, target: &TargetAddr) -> Result<VmessStream> {
        let s = dial_stream_transport(&self.dns, &self.server, self.port, &self.transport, Duration::from_secs(10)).await?;
        VmessStream::connect_with_cipher(s, &self.cmd_key, &self.auth_id_cipher, self.security, target, true).await
    }
}

pub struct VmessOutbound { name: String, params: VmessDialParams, udp: bool, history: DelayHistory }

impl VmessOutbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Result<Arc<Self>> {
        Self::from_config_with_concurrency(cfg, dns, true)
    }
    pub fn from_config_with_concurrency(cfg: &ProxyConfig, dns: Arc<DnsResolver>, tcp_concurrent: bool) -> Result<Arc<Self>> {
        let uuid_str = cfg.uuid.as_deref().unwrap_or("");
        let parsed = Uuid::parse_str(uuid_str.trim()).map_err(|e| anyhow!("invalid VMess UUID '{uuid_str}': {e}"))?;
        let mut h = Md5::new();
        Digest::update(&mut h, parsed.as_bytes());
        Digest::update(&mut h, VMESS_MAGIC);
        let cmd_key: [u8; 16] = h.finalize().into();
        let auth_id_cipher = Aes128::new_from_slice(&vmess_kdf(&cmd_key, &[KDF_SALT_AUTH_ID])[..16]).expect("16B");
        let security = VmessSecurity::parse(cfg.cipher.as_deref().unwrap_or("auto"))?;
        let transport = StreamTransportOptions::from_proxy_with_concurrency(cfg, false, tcp_concurrent);
        transport.validate_network()?;
        Ok(Arc::new(Self {
            name: cfg.name.clone(),
            params: VmessDialParams { server: cfg.server.clone(), port: cfg.port, cmd_key, auth_id_cipher, security, transport, dns },
            udp: cfg.udp.unwrap_or(true),
            history: DelayHistory::default(),
        }))
    }
}

#[async_trait]
impl OutboundHandler for VmessOutbound {
    fn name(&self) -> &str { &self.name }
    fn proto_type(&self) -> &str { "Vmess" }
    fn support_udp(&self) -> bool { self.udp }
    fn delay_history(&self) -> Option<&DelayHistory> { Some(&self.history) }
    fn relay_endpoint(&self, _: &Metadata) -> Option<(String, u16)> { Some((self.params.server.clone(), self.params.port)) }
    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let p = &self.params;
        let s = dial_stream_transport(&p.dns, &p.server, p.port, &p.transport, Duration::from_secs(10)).await?;
        let v = VmessStream::connect_with_cipher(s, &p.cmd_key, &p.auth_id_cipher, p.security, &meta.target_addr(), false).await?;
        Ok(DialedTcp::simple(Box::new(v), &self.name))
    }
    async fn dial_tcp_over(&self, stream: BoxedStream, meta: &Metadata) -> Result<DialedTcp> {
        let p = &self.params;
        let s = wrap_stream_transport(stream, &p.server, p.port, &p.transport, Duration::from_secs(10)).await?;
        let v = VmessStream::connect_with_cipher(s, &p.cmd_key, &p.auth_id_cipher, p.security, &meta.target_addr(), false).await?;
        Ok(DialedTcp::simple(Box::new(v), &self.name))
    }
    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        if !self.udp { bail!("UDP disabled on VMess outbound '{}'", self.name); }
        let target = meta.target_addr();
        let init = self.params.open_udp(&target).await?;
        let max_p = CHUNK_SIZE - init.st.enc.overhead();
        let params = self.params.clone();
        let dialer = Box::new(move |t: TargetAddr| {
            let p = params.clone();
            Box::pin(async move { p.open_udp(&t).await })
                as Pin<Box<dyn std::future::Future<Output = Result<VmessStream>> + Send>>
        });
        Ok(DialedUdp::simple(Arc::new(PerTargetStreamUdpRelay::new_with_initial(dialer, target, init, false, max_p, "VMess")), &self.name))
    }
}
