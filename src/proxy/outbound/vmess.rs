use crate::common::stream::BoxedStream;
use crate::common::{Metadata, TargetAddr};
use crate::config::ProxyConfig;
use crate::dns::DnsResolver;
use crate::proxy::{DelayHistory, DialedTcp, DialedUdp, OutboundHandler, PacketRelay};
use crate::transport::{dial_stream_transport, StreamTransportOptions};
use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit};
use aes::Aes128;
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use bytes::{Buf, BufMut, BytesMut};
use md5::{Digest, Md5};
use rand::RngCore;
use ring::aead::{
    Aad, LessSafeKey, Nonce as RingNonce, UnboundKey, AES_128_GCM, CHACHA20_POLY1305,
};
use sha2::Sha256;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex;
use tokio_util::io::poll_read_buf;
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
const WRITE_BATCH_SIZE: usize = 64 * 1024 - 256;
const WRITE_HIGH_WATER: usize = 64 * 1024;
const MIN_READ_RESERVE_SIZE: usize = 16 * 1024;
const MAX_READ_RESERVE_SIZE: usize = 64 * 1024;
const BULK_READ_RESERVE_SIZE: usize = 128 * 1024;
const BULK_READ_THRESHOLD: u64 = 256 * 1024;
const TAG_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmessSecurity {
    Aes128Gcm = 3,
    ChaCha20Poly1305 = 4,
    None = 5,
}

impl VmessSecurity {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "zero" => Self::None,
            "chacha20-poly1305" => Self::ChaCha20Poly1305,
            _ => Self::Aes128Gcm,
        }
    }
}

/// Nested HMAC-SHA256 KDF matching `d:\WorkFiles\mihomo\transport\vmess\header.go`.
pub fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    fn nested_hmac(keys: &[&[u8]], data: &[u8]) -> [u8; 32] {
        let k = keys[keys.len() - 1];
        let mut block = [0u8; 64];
        if k.len() > 64 {
            let h = if keys.len() == 1 {
                let d: [u8; 32] = Sha256::digest(k).into();
                d
            } else {
                nested_hmac(&keys[..keys.len() - 1], k)
            };
            block[..32].copy_from_slice(&h);
        } else {
            block[..k.len()].copy_from_slice(k);
        }
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..64 {
            ipad[i] ^= block[i];
            opad[i] ^= block[i];
        }
        let mut inner_in = Vec::with_capacity(64 + data.len());
        inner_in.extend_from_slice(&ipad);
        inner_in.extend_from_slice(data);
        let inner_hash = if keys.len() == 1 {
            let d: [u8; 32] = Sha256::digest(&inner_in).into();
            d
        } else {
            nested_hmac(&keys[..keys.len() - 1], &inner_in)
        };
        let mut outer_in = [0u8; 96];
        outer_in[..64].copy_from_slice(&opad);
        outer_in[64..].copy_from_slice(&inner_hash);
        if keys.len() == 1 {
            Sha256::digest(outer_in).into()
        } else {
            nested_hmac(&keys[..keys.len() - 1], &outer_in)
        }
    }

    let mut stack: Vec<&[u8]> = Vec::with_capacity(1 + path.len());
    stack.push(KDF_SALT_VMESS_AEAD);
    stack.extend_from_slice(path);
    nested_hmac(&stack, key)
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in data {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn create_auth_id(cmd_key: &[u8; 16], unix_ts: i64) -> [u8; 16] {
    let mut plain = [0u8; 16];
    plain[..8].copy_from_slice(&unix_ts.to_be_bytes());
    rand::thread_rng().fill_bytes(&mut plain[8..12]);
    let crc = crc32fast::hash(&plain[..12]);
    plain[12..16].copy_from_slice(&crc.to_be_bytes());

    let aes_key = vmess_kdf(cmd_key, &[KDF_SALT_AUTH_ID]);
    let cipher = Aes128::new_from_slice(&aes_key[..16]).expect("16-byte key");
    let mut block = aes::Block::from(plain);
    cipher.encrypt_block(&mut block);
    block.into()
}

pub fn seal_vmess_aead_header(cmd_key: &[u8; 16], header_plain: &[u8], unix_ts: i64) -> Result<Vec<u8>> {
    let auth_id = create_auth_id(cmd_key, unix_ts);
    let mut conn_nonce = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut conn_nonce);

    let len_key = vmess_kdf(cmd_key, &[KDF_SALT_HDR_LEN_KEY, &auth_id, &conn_nonce]);
    let len_iv = vmess_kdf(cmd_key, &[KDF_SALT_HDR_LEN_IV, &auth_id, &conn_nonce]);
    let len_cipher = LessSafeKey::new(
        UnboundKey::new(&AES_128_GCM, &len_key[..16]).map_err(|_| anyhow!("invalid AES key"))?,
    );
    let mut len_nonce = [0u8; 12];
    len_nonce.copy_from_slice(&len_iv[..12]);
    let mut enc_len = (header_plain.len() as u16).to_be_bytes().to_vec();
    let len_tag = len_cipher
        .seal_in_place_separate_tag(
            RingNonce::assume_unique_for_key(len_nonce),
            Aad::from(&auth_id[..]),
            &mut enc_len,
        )
        .map_err(|_| anyhow!("VMess header length seal failed"))?;
    enc_len.extend_from_slice(len_tag.as_ref());

    let hdr_key = vmess_kdf(cmd_key, &[KDF_SALT_HDR_KEY, &auth_id, &conn_nonce]);
    let hdr_iv = vmess_kdf(cmd_key, &[KDF_SALT_HDR_IV, &auth_id, &conn_nonce]);
    let hdr_cipher = LessSafeKey::new(
        UnboundKey::new(&AES_128_GCM, &hdr_key[..16]).map_err(|_| anyhow!("invalid AES key"))?,
    );
    let mut hdr_nonce = [0u8; 12];
    hdr_nonce.copy_from_slice(&hdr_iv[..12]);
    let mut enc_hdr = Vec::with_capacity(header_plain.len() + TAG_LEN);
    enc_hdr.extend_from_slice(header_plain);
    let hdr_tag = hdr_cipher
        .seal_in_place_separate_tag(
            RingNonce::assume_unique_for_key(hdr_nonce),
            Aad::from(&auth_id[..]),
            &mut enc_hdr,
        )
        .map_err(|_| anyhow!("VMess header payload seal failed"))?;
    enc_hdr.extend_from_slice(hdr_tag.as_ref());

    let mut out = Vec::with_capacity(16 + enc_len.len() + 8 + enc_hdr.len());
    out.extend_from_slice(&auth_id);
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&conn_nonce);
    out.extend_from_slice(&enc_hdr);
    Ok(out)
}

enum DataAead {
    None,
    Key(LessSafeKey),
}

impl DataAead {
    fn new(sec: VmessSecurity, key16: &[u8; 16]) -> Result<Self> {
        match sec {
            VmessSecurity::None => Ok(Self::None),
            VmessSecurity::Aes128Gcm => {
                let unbound = UnboundKey::new(&AES_128_GCM, key16)
                    .map_err(|_| anyhow!("invalid VMess AES-128 key"))?;
                Ok(Self::Key(LessSafeKey::new(unbound)))
            }
            VmessSecurity::ChaCha20Poly1305 => {
                let mut key32 = [0u8; 32];
                let t1: [u8; 16] = Md5::digest(key16).into();
                key32[..16].copy_from_slice(&t1);
                let t2: [u8; 16] = Md5::digest(&key32[..16]).into();
                key32[16..].copy_from_slice(&t2);
                let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key32)
                    .map_err(|_| anyhow!("invalid VMess ChaCha20 key"))?;
                Ok(Self::Key(LessSafeKey::new(unbound)))
            }
        }
    }

    #[inline]
    fn overhead(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Key(_) => TAG_LEN,
        }
    }

    #[inline]
    fn seal_into(&self, count: u16, iv: &[u8; 16], plain: &[u8], out: &mut BytesMut) -> Result<()> {
        let total_ct_len = plain.len() + self.overhead();
        out.reserve(2 + total_ct_len);
        out.put_u16(total_ct_len as u16);
        let body_off = out.len();
        out.extend_from_slice(plain);
        match self {
            Self::None => Ok(()),
            Self::Key(key) => {
                let mut nonce = [0u8; 12];
                nonce[..2].copy_from_slice(&count.to_be_bytes());
                nonce[2..12].copy_from_slice(&iv[2..12]);
                let tag = key
                    .seal_in_place_separate_tag(
                        RingNonce::assume_unique_for_key(nonce),
                        Aad::empty(),
                        &mut out[body_off..],
                    )
                    .map_err(|_| anyhow!("VMess AEAD encrypt failed"))?;
                out.extend_from_slice(tag.as_ref());
                Ok(())
            }
        }
    }

    #[inline]
    fn open_in_place<'a>(&self, count: u16, iv: &[u8; 16], chunk: &'a mut [u8]) -> Result<&'a [u8]> {
        match self {
            Self::None => Ok(chunk),
            Self::Key(key) => {
                if chunk.len() < TAG_LEN {
                    bail!("VMess AEAD chunk shorter than tag");
                }
                let mut nonce = [0u8; 12];
                nonce[..2].copy_from_slice(&count.to_be_bytes());
                nonce[2..12].copy_from_slice(&iv[2..12]);
                let plain = key
                    .open_in_place(
                        RingNonce::assume_unique_for_key(nonce),
                        Aad::empty(),
                        chunk,
                    )
                    .map_err(|_| anyhow!("VMess AEAD decrypt failed"))?;
                Ok(plain)
            }
        }
    }
}

pub struct VmessStream {
    inner: BoxedStream,
    enc: DataAead,
    dec: DataAead,
    req_iv: [u8; 16],
    resp_iv: [u8; 16],
    resp_key: [u8; 16],
    resp_v: u8,
    enc_count: u16,
    dec_count: u16,
    write_buf: BytesMut,
    resp_header_done: bool,
    resp_hdr_len: Option<usize>,
    raw_in: BytesMut,
    plain_in: BytesMut,
    udp_packets: VecDeque<Vec<u8>>,
    is_udp: bool,
    read_eof: bool,
    eof_sent: bool,
    pending_chunk_len: Option<usize>,
    bytes_read_total: u64,
}

impl VmessStream {
    pub async fn connect(
        mut inner: BoxedStream,
        cmd_key: &[u8; 16],
        security: VmessSecurity,
        target: &TargetAddr,
        is_udp: bool,
    ) -> Result<Self> {
        let mut rand_bytes = [0u8; 33];
        rand::thread_rng().fill_bytes(&mut rand_bytes);
        let mut req_iv = [0u8; 16];
        let mut req_key = [0u8; 16];
        req_iv.copy_from_slice(&rand_bytes[..16]);
        req_key.copy_from_slice(&rand_bytes[16..32]);
        let resp_v = rand_bytes[32];

        let resp_key_full: [u8; 32] = Sha256::digest(req_key).into();
        let resp_iv_full: [u8; 32] = Sha256::digest(req_iv).into();
        let mut resp_key = [0u8; 16];
        let mut resp_iv = [0u8; 16];
        resp_key.copy_from_slice(&resp_key_full[..16]);
        resp_iv.copy_from_slice(&resp_iv_full[..16]);

        let mut hdr = BytesMut::with_capacity(96);
        hdr.put_u8(1); // Version 1
        hdr.put_slice(&req_iv);
        hdr.put_slice(&req_key);
        hdr.put_u8(resp_v);
        hdr.put_u8(0x01); // OptionChunkStream
        let pad_len = (rand::random::<u8>() & 0x0f) as usize;
        hdr.put_u8(((pad_len as u8) << 4) | (security as u8));
        hdr.put_u8(0x00); // Reserved
        hdr.put_u8(if is_udp { 0x02 } else { 0x01 });
        target.write_vless(&mut hdr)?;
        if pad_len > 0 {
            let mut pad = vec![0u8; pad_len];
            rand::thread_rng().fill_bytes(&mut pad);
            hdr.extend_from_slice(&pad);
        }
        let checksum = fnv1a_32(&hdr);
        hdr.put_u32(checksum);

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let sealed = seal_vmess_aead_header(cmd_key, &hdr, ts)?;
        inner.write_all(&sealed).await?;
        inner.flush().await?;

        Ok(Self {
            inner,
            enc: DataAead::new(security, &req_key)?,
            dec: DataAead::new(security, &resp_key)?,
            req_iv,
            resp_iv,
            resp_key,
            resp_v,
            enc_count: 0,
            dec_count: 0,
            write_buf: BytesMut::new(),
            resp_header_done: false,
            resp_hdr_len: None,
            raw_in: BytesMut::new(),
            plain_in: BytesMut::new(),
            udp_packets: VecDeque::new(),
            is_udp,
            read_eof: false,
            eof_sent: false,
            pending_chunk_len: None,
            bytes_read_total: 0,
        })
    }

    fn process_incoming_into(&mut self, dst: &mut ReadBuf<'_>, initial_filled: usize) -> io::Result<()> {
        if !self.resp_header_done {
            if self.resp_hdr_len.is_none() {
                if self.raw_in.len() < 18 {
                    return Ok(());
                }
                let len_key = vmess_kdf(&self.resp_key, &[KDF_SALT_RESP_LEN_KEY]);
                let len_iv = vmess_kdf(&self.resp_iv, &[KDF_SALT_RESP_LEN_IV]);
                let cipher = LessSafeKey::new(
                    UnboundKey::new(&AES_128_GCM, &len_key[..16])
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid AES key"))?,
                );
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&len_iv[..12]);
                let plain = cipher
                    .open_in_place(
                        RingNonce::assume_unique_for_key(nonce),
                        Aad::empty(),
                        &mut self.raw_in[..18],
                    )
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "VMess AEAD response header length decrypt failed",
                        )
                    })?;
                if plain.len() < 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "short VMess response header length",
                    ));
                }
                let hlen = u16::from_be_bytes([plain[0], plain[1]]) as usize;
                self.raw_in.advance(18);
                self.resp_hdr_len = Some(hlen);
            }
            let hlen = self.resp_hdr_len.unwrap();
            let need_hdr = hlen + TAG_LEN;
            if self.raw_in.len() < need_hdr {
                return Ok(());
            }
            let hdr_key = vmess_kdf(&self.resp_key, &[KDF_SALT_RESP_KEY]);
            let hdr_iv = vmess_kdf(&self.resp_iv, &[KDF_SALT_RESP_IV]);
            let cipher = LessSafeKey::new(
                UnboundKey::new(&AES_128_GCM, &hdr_key[..16])
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid AES key"))?,
            );
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&hdr_iv[..12]);
            let plain = cipher
                .open_in_place(
                    RingNonce::assume_unique_for_key(nonce),
                    Aad::empty(),
                    &mut self.raw_in[..need_hdr],
                )
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "VMess AEAD response header payload decrypt failed",
                    )
                })?;
            let valid = plain.len() >= 4 && plain[0] == self.resp_v;
            self.raw_in.advance(need_hdr);
            if !valid {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "VMess response auth byte mismatch",
                ));
            }
            self.resp_header_done = true;
        }

        loop {
            if !self.is_udp && dst.remaining() == 0 {
                break;
            }
            if let Some(clen) = self.pending_chunk_len {
                if clen == 0 {
                    self.pending_chunk_len = None;
                    self.read_eof = true;
                    break;
                }
                let expected_plain = clen.saturating_sub(self.dec.overhead());
                if !self.is_udp
                    && expected_plain > 0
                    && expected_plain > dst.remaining()
                    && dst.filled().len() > initial_filled
                {
                    break;
                }
                if self.raw_in.len() < clen {
                    break;
                }
                let plain = self
                    .dec
                    .open_in_place(self.dec_count, &self.resp_iv, &mut self.raw_in[..clen])
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                self.dec_count = self.dec_count.wrapping_add(1);
                self.pending_chunk_len = None;
                if plain.is_empty() {
                    self.raw_in.advance(clen);
                    // Empty AEAD chunk signals clean VMess stream EOF.
                    self.read_eof = true;
                    break;
                }
                if self.is_udp {
                    self.udp_packets.push_back(plain.to_vec());
                    self.raw_in.advance(clen);
                    // Stop after 1 packet if caller just wants the next UDP datagram
                    break;
                } else {
                    let direct = plain.len().min(dst.remaining());
                    if direct > 0 {
                        dst.put_slice(&plain[..direct]);
                    }
                    if plain.len() > direct {
                        self.plain_in.extend_from_slice(&plain[direct..]);
                    }
                    self.raw_in.advance(clen);
                }
            } else {
                if self.raw_in.len() < 2 {
                    break;
                }
                let clen = u16::from_be_bytes([self.raw_in[0], self.raw_in[1]]) as usize;
                self.raw_in.advance(2);
                if clen == 0 {
                    self.read_eof = true;
                    break;
                }
                if clen < self.dec.overhead() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("VMess chunk shorter than AEAD overhead: {clen}"),
                    ));
                }
                self.pending_chunk_len = Some(clen);
            }
        }
        Ok(())
    }
}

impl AsyncRead for VmessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let initial_filled = buf.filled().len();
        if this.is_udp {
            if let Some(pkt) = this.udp_packets.pop_front() {
                let n = pkt.len().min(buf.remaining());
                buf.put_slice(&pkt[..n]);
                return Poll::Ready(Ok(()));
            }
        } else if !this.plain_in.is_empty() {
            let n = this.plain_in.len().min(buf.remaining());
            buf.put_slice(&this.plain_in[..n]);
            this.plain_in.advance(n);
            if buf.remaining() > 0 && !this.raw_in.is_empty() {
                this.process_incoming_into(buf, initial_filled)?;
            }
            return Poll::Ready(Ok(()));
        }
        if this.read_eof {
            return Poll::Ready(Ok(()));
        }

        if !this.raw_in.is_empty() {
            this.process_incoming_into(buf, initial_filled)?;
            if this.is_udp {
                if let Some(pkt) = this.udp_packets.pop_front() {
                    let n = pkt.len().min(buf.remaining());
                    buf.put_slice(&pkt[..n]);
                    return Poll::Ready(Ok(()));
                }
            } else if buf.filled().len() > initial_filled {
                return Poll::Ready(Ok(()));
            }
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }
        }

        let target_reserve = if this.bytes_read_total >= BULK_READ_THRESHOLD && !this.is_udp {
            BULK_READ_RESERVE_SIZE
        } else {
            buf.remaining()
                .clamp(MIN_READ_RESERVE_SIZE, MAX_READ_RESERVE_SIZE)
        };
        loop {
            let need = this
                .pending_chunk_len
                .map(|l| l.saturating_sub(this.raw_in.len()))
                .unwrap_or(0)
                .max(target_reserve);
            this.raw_in.reserve(need);
            match poll_read_buf(Pin::new(&mut this.inner), cx, &mut this.raw_in) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    this.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(n)) => {
                    this.bytes_read_total += n as u64;
                    this.process_incoming_into(buf, initial_filled)?;
                    if this.is_udp {
                        if let Some(pkt) = this.udp_packets.pop_front() {
                            let n = pkt.len().min(buf.remaining());
                            buf.put_slice(&pkt[..n]);
                            return Poll::Ready(Ok(()));
                        }
                    } else if buf.filled().len() > initial_filled {
                        return Poll::Ready(Ok(()));
                    }
                    if this.read_eof {
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => {
                    if this.write_buf.len() >= WRITE_HIGH_WATER || this.is_udp {
                        return Poll::Pending;
                    }
                    break;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    this.write_buf.advance(n);
                }
            }
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let max_plain = CHUNK_SIZE - this.enc.overhead();
        let take = if this.is_udp {
            buf.len().min(max_plain)
        } else {
            buf.len().min(WRITE_BATCH_SIZE)
        };
        let n_chunks = (take + max_plain - 1) / max_plain;
        let target_chunk = (take + n_chunks - 1) / n_chunks;
        this.write_buf
            .reserve(take + n_chunks * (2 + this.enc.overhead()));
        for chunk in buf[..take].chunks(target_chunk) {
            this.enc
                .seal_into(this.enc_count, &this.req_iv, chunk, &mut this.write_buf)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            this.enc_count = this.enc_count.wrapping_add(1);
        }

        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => {
                    this.write_buf.advance(n);
                }
            }
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess flush zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    this.write_buf.advance(n);
                }
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        {
            let this = self.as_mut().get_mut();
            if !this.eof_sent {
                // Emit VMess protocol EOF chunk (empty payload) before closing the write half
                // so V2Ray/Xray/Mihomo servers recognize clean client half-close.
                this.enc
                    .seal_into(this.enc_count, &this.req_iv, &[], &mut this.write_buf)
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                this.enc_count = this.enc_count.wrapping_add(1);
                this.eof_sent = true;
            }
        }
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

struct VmessUdpRelay {
    reader: Mutex<tokio::io::ReadHalf<VmessStream>>,
    writer: Mutex<tokio::io::WriteHalf<VmessStream>>,
    target: TargetAddr,
    max_payload: usize,
}

#[async_trait]
impl PacketRelay for VmessUdpRelay {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> Result<usize> {
        if target != &self.target {
            bail!(
                "VMess UDP relay is bound to single target {}, cannot send to {}",
                self.target,
                target
            );
        }
        if data.len() > self.max_payload {
            bail!(
                "VMess UDP datagram too large ({} > {} bytes)",
                data.len(),
                self.max_payload
            );
        }
        let mut w = self.writer.lock().await;
        w.write_all(data).await?;
        w.flush().await?;
        Ok(data.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr)> {
        let mut r = self.reader.lock().await;
        let n = r.read(buf).await?;
        if n == 0 {
            bail!("VMess UDP stream EOF");
        }
        Ok((n, self.target.clone()))
    }
}

pub struct VmessOutbound {
    name: String,
    server: String,
    port: u16,
    cmd_key: [u8; 16],
    security: VmessSecurity,
    transport: StreamTransportOptions,
    udp: bool,
    dns: Arc<DnsResolver>,
    history: DelayHistory,
}

impl VmessOutbound {
    pub fn from_config(cfg: &ProxyConfig, dns: Arc<DnsResolver>) -> Result<Arc<Self>> {
        let uuid_str = cfg.uuid.as_deref().unwrap_or("");
        let parsed = Uuid::parse_str(uuid_str.trim())
            .map_err(|e| anyhow!("invalid VMess UUID '{}': {e}", uuid_str))?;
        let mut h = Md5::new();
        h.update(parsed.as_bytes());
        h.update(VMESS_MAGIC);
        let cmd_key: [u8; 16] = h.finalize().into();

        let security = VmessSecurity::parse(cfg.cipher.as_deref().unwrap_or("auto"));
        let transport = StreamTransportOptions::from_proxy(cfg, false);
        Ok(Arc::new(Self {
            name: cfg.name.clone(),
            server: cfg.server.clone(),
            port: cfg.port,
            cmd_key,
            security,
            transport,
            udp: cfg.udp.unwrap_or(true),
            dns,
            history: DelayHistory::default(),
        }))
    }
}

#[async_trait]
impl OutboundHandler for VmessOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn proto_type(&self) -> &str {
        "Vmess"
    }

    fn support_udp(&self) -> bool {
        self.udp
    }

    fn delay_history(&self) -> Option<&DelayHistory> {
        Some(&self.history)
    }

    async fn dial_tcp(&self, meta: &Metadata) -> Result<DialedTcp> {
        let stream = dial_stream_transport(
            &self.dns,
            &self.server,
            self.port,
            &self.transport,
            Duration::from_secs(10),
        )
        .await?;
        let vmess = VmessStream::connect(
            stream,
            &self.cmd_key,
            self.security,
            &meta.target_addr(),
            false,
        )
        .await?;
        Ok(DialedTcp::simple(Box::new(vmess), &self.name))
    }

    async fn dial_udp(&self, meta: &Metadata) -> Result<DialedUdp> {
        if !self.udp {
            bail!("UDP disabled on VMess outbound '{}'", self.name);
        }
        let target = meta.target_addr();
        let stream = dial_stream_transport(
            &self.dns,
            &self.server,
            self.port,
            &self.transport,
            Duration::from_secs(10),
        )
        .await?;
        let vmess = VmessStream::connect(stream, &self.cmd_key, self.security, &target, true).await?;
        let max_payload = CHUNK_SIZE - vmess.enc.overhead();
        let (r, w) = tokio::io::split(vmess);
        Ok(DialedUdp::simple(
            Arc::new(VmessUdpRelay {
                reader: Mutex::new(r),
                writer: Mutex::new(w),
                target,
                max_payload,
            }),
            &self.name,
        ))
    }
}
