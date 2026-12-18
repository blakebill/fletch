use super::{
    arr, be16, clean_path, copy_buf, eof_err, format_uri_host,
    h2::{
        decode_h3_headers, encode_h3_data_frame, encode_h3_headers_frame,
        encode_h3_response_headers, read_quic_varint_slice,
    },
    inv_err, io_err, poll_drain_tx, put_or_spill, rand_bytes, unix_secs,
    vision::{detect_tls13_server_hello, is_tls_client_hello, xorshift64, RustlsRecordStream},
    ReadFlushTimer,
};
use crate::common::{stream::BoxedStream, TargetAddr};
use anyhow::{bail, Result};
use base64::{engine::general_purpose as b64, Engine};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use parking_lot::Mutex;
use std::{
    collections::{HashSet, VecDeque},
    io::{ErrorKind as K, Result as IoRes},
    pin::Pin as Pn,
    task::{
        ready, Context as Ctx,
        Poll::{self, Ready},
    },
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio_util::io::poll_read_buf;

type P<T> = Poll<IoRes<T>>;

pub const EKM_LABEL: &[u8] = b"EXPORTER-halo-v1";
pub const EKM_CTX: &[u8] = b"halo-v1";
pub const AUTH_MODE_EKM: u8 = 0x01;
pub const AUTH_MODE_CDN: u8 = 0x02;
pub const MAX_AUTH_SKEW_SECS: u64 = 120;

pub const FRAME_HDR_LEN: usize = 8;
pub const MAX_FRAME_PAYLOAD: usize = 16_384;
pub const MAX_STREAM_UDP_PAYLOAD: usize = MAX_FRAME_PAYLOAD - 280;

pub const FLAG_PADDED: u8 = 0x01;
pub const FLAG_FIN: u8 = 0x02;
pub const FLAG_SPLICE_CAP: u8 = 0x04;
pub const FLAG_UDP_ADDR: u8 = 0x08;

pub const FRAME_OPEN_TCP: u8 = 0x01;
pub const FRAME_DATA: u8 = 0x02;
pub const FRAME_FIN: u8 = 0x03;
pub const FRAME_WINDOW_UPDATE: u8 = 0x04;
pub const FRAME_SWITCH_DIRECT: u8 = 0x05;
pub const FRAME_OPEN_UDP: u8 = 0x06;
pub const FRAME_UDP_DGRAM: u8 = 0x07;

pub const HINT_ENCRYPTED: u8 = 0x01;
pub const HINT_LOW_LATENCY: u8 = 0x02;

pub const DGRAM_COMPACT: u8 = 0x00;
pub const DGRAM_WITH_ADDR: u8 = 0x01;

const DECOY_INDEX_HTML: &[u8] = concat!(
    "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">",
    "<title>Welcome</title></head><body><h1>Welcome</h1>",
    "<p>Edge content service is operational.</p></body></html>"
)
.as_bytes();
const DECOY_404_HTML: &[u8] = concat!(
    "<!DOCTYPE html><html><head><title>404 Not Found</title></head>",
    "<body><center><h1>404 Not Found</h1></center>",
    "<hr><center>nginx</center></body></html>"
)
.as_bytes();

pub fn derive_master_key(secret: &str) -> [u8; 32] {
    let trimmed = secret.trim();
    let decoded = [
        &b64::URL_SAFE_NO_PAD,
        &b64::URL_SAFE,
        &b64::STANDARD_NO_PAD,
        &b64::STANDARD,
    ]
    .into_iter()
    .find_map(|eng| eng.decode(trimmed).ok().filter(|v| v.len() == 32));
    let ikm: &[u8] = decoded.as_deref().unwrap_or(trimmed.as_bytes());
    blake3::derive_key("halo-v1 master key 2026", ikm)
}

#[derive(Debug, Clone)]
pub struct HaloProfile {
    pub default_path: String,
    pub buckets: [u16; 4],
    pub morph_budget: usize,
    pub rot_max_age: Duration,
    pub rot_max_bytes: u64,
}

impl HaloProfile {
    pub fn from_master_key(master_key: &[u8; 32]) -> Self {
        const PREFIXES: [&str; 8] = [
            "/api/v1/sync",
            "/api/v2/events",
            "/cdn-cgi/rum",
            "/_next/data/chunk",
            "/v1/telemetry",
            "/assets/bundle",
            "/rpc/v1/stream",
            "/media/segment",
        ];
        let seed = *blake3::keyed_hash(master_key, b"halo-v1 polymorphic profile").as_bytes();
        let default_path = format!(
            "{}/{}",
            PREFIXES[(seed[0] as usize) & 7],
            hex::encode(&seed[1..5])
        );
        let b0 = 160 + (u16::from_le_bytes([seed[8], seed[9]]) % 96);
        let b1 = 528 + (u16::from_le_bytes([seed[10], seed[11]]) % 224);
        let b2 = 1280 + (u16::from_le_bytes([seed[12], seed[13]]) % 512);
        let b3 = 3584 + (u16::from_le_bytes([seed[14], seed[15]]) % 1280);
        Self {
            default_path,
            buckets: [b0, b1, b2, b3],
            morph_budget: (12 + ((seed[16] as usize) % 9)) * 1024,
            rot_max_age: Duration::from_secs(240 + (seed[17] as u64) * 3),
            rot_max_bytes: (64 + (seed[18] as u64)) * 1024 * 1024,
        }
    }

    #[inline]
    pub fn bucket_pad_len(&self, raw_len: usize, prng: &mut u64) -> usize {
        let base = raw_len.saturating_add(2);
        let max_pad = MAX_FRAME_PAYLOAD.saturating_sub(base);
        if max_pad == 0 {
            return 0;
        }
        for &b in &self.buckets {
            if (b as usize) >= base {
                return ((b as usize) - base).min(max_pad);
            }
        }
        (16 + (xorshift64(prng) as usize % 49)).min(max_pad)
    }
}

fn compute_auth_mac(
    master_key: &[u8; 32],
    mode: u8,
    bind_ekm: &[u8; 32],
    ts_be: &[u8; 8],
    nonce: &[u8; 8],
) -> blake3::Hash {
    let mut h = blake3::Hasher::new_keyed(master_key);
    h.update(b"halo-v1-auth");
    h.update(&[mode]);
    h.update(bind_ekm);
    h.update(ts_be);
    h.update(nonce);
    h.finalize()
}

pub fn encode_auth_token(master_key: &[u8; 32], conn_ekm: &[u8; 32], cdn_mode: bool) -> String {
    let (mode, bind_ekm) = if cdn_mode {
        (AUTH_MODE_CDN, &[0u8; 32])
    } else {
        (AUTH_MODE_EKM, conn_ekm)
    };
    let ts_be = unix_secs().to_be_bytes();
    let mut nonce = [0u8; 8];
    rand_bytes(&mut nonce);
    let mac = compute_auth_mac(master_key, mode, bind_ekm, &ts_be, &nonce);
    let mut raw = [0u8; 49];
    raw[0] = mode;
    raw[1..9].copy_from_slice(&ts_be);
    raw[9..17].copy_from_slice(&nonce);
    raw[17..49].copy_from_slice(mac.as_bytes());
    b64::URL_SAFE_NO_PAD.encode(raw)
}

pub fn extract_bearer_or_cookie_token<'a>(
    auth_hdr: Option<&'a str>,
    cookie_hdr: Option<&'a str>,
) -> Option<&'a str> {
    if let Some(a) = auth_hdr.map(str::trim) {
        if a.len() > 7 && a[..7].eq_ignore_ascii_case("bearer ") {
            let t = a[7..].trim();
            if !t.is_empty() {
                return Some(t);
            }
        }
    }
    cookie_hdr.and_then(|c| {
        c.split(';')
            .filter_map(|p| p.trim().strip_prefix("__Host-s="))
            .map(str::trim)
            .find(|t| !t.is_empty())
    })
}

const REPLAY_CAP: usize = 4096;

struct ReplayRing {
    order: VecDeque<(u64, [u8; 8])>,
    seen: HashSet<(u64, [u8; 8])>,
}

impl ReplayRing {
    fn new() -> Self {
        Self {
            order: VecDeque::with_capacity(REPLAY_CAP),
            seen: HashSet::with_capacity(REPLAY_CAP),
        }
    }

    fn check_and_insert(&mut self, key: (u64, [u8; 8])) -> bool {
        if !self.seen.insert(key) {
            return false;
        }
        if self.order.len() >= REPLAY_CAP {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        self.order.push_back(key);
        true
    }
}

pub struct HaloServerAuth {
    users: Vec<(String, [u8; 32], HaloProfile)>,
    allow_cdn: bool,
    replay: Mutex<ReplayRing>,
}

impl HaloServerAuth {
    pub fn new(raw_users: Vec<(String, String)>, allow_cdn: bool) -> Result<Self> {
        if raw_users.is_empty() {
            bail!("HALO server requires at least one user password");
        }
        let users = raw_users
            .into_iter()
            .map(|(name, pw)| {
                let k = derive_master_key(&pw);
                let p = HaloProfile::from_master_key(&k);
                (name, k, p)
            })
            .collect();
        Ok(Self {
            users,
            allow_cdn,
            replay: Mutex::new(ReplayRing::new()),
        })
    }

    pub fn verify(&self, token: &str, conn_ekm: &[u8; 32]) -> Option<(String, HaloProfile)> {
        let raw = b64::URL_SAFE_NO_PAD.decode(token.trim()).ok()?;
        if raw.len() != 49 {
            return None;
        }
        let mode = raw[0];
        let bind_ekm: &[u8; 32] = match mode {
            AUTH_MODE_EKM => conn_ekm,
            AUTH_MODE_CDN if self.allow_cdn => &[0u8; 32],
            _ => return None,
        };
        let ts_be: [u8; 8] = arr(&raw[1..9]);
        if unix_secs().abs_diff(u64::from_be_bytes(ts_be)) > MAX_AUTH_SKEW_SECS {
            return None;
        }
        let nonce: [u8; 8] = arr(&raw[9..17]);
        let got_mac = blake3::Hash::from_bytes(arr(&raw[17..49]));
        let matched = self.users.iter().find_map(|(name, key, prof)| {
            let exp = compute_auth_mac(key, mode, bind_ekm, &ts_be, &nonce);
            (exp == got_mac).then(|| (name.clone(), prof.clone()))
        })?;
        let ekm_tag = u64::from_ne_bytes(arr(&bind_ekm[..8]));
        let fresh = self.replay.lock().check_and_insert((ekm_tag, nonce));
        fresh.then_some(matched)
    }
}

pub fn decoy_status_and_body(method: &str, path: &str) -> (u16, &'static str, &'static [u8]) {
    if matches!(method, "GET" | "HEAD") && (path == "/" || path == "/index.html") {
        (200, "200 OK", DECOY_INDEX_HTML)
    } else {
        (404, "404 Not Found", DECOY_404_HTML)
    }
}

pub fn build_http1_upgrade_request(host: &str, path: &str, token: &str) -> BytesMut {
    let s = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nAuthorization: Bearer {}\r\n\r\n",
        clean_path(path),
        format_uri_host(host),
        token
    );
    BytesMut::from(s.as_bytes())
}

pub fn parse_http1_request_meta(raw: &[u8]) -> (String, String, Option<String>, Option<String>) {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let mut parts = lines.next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("GET").to_ascii_uppercase();
    let path = parts
        .next()
        .unwrap_or("/")
        .split('?')
        .next()
        .unwrap_or("/")
        .to_string();
    let (mut auth, mut cookie) = (None, None);
    for line in lines.take_while(|l| !l.is_empty()) {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            if kt.eq_ignore_ascii_case("authorization") {
                auth = Some(v.trim().to_string());
            } else if kt.eq_ignore_ascii_case("cookie") {
                cookie = Some(v.trim().to_string());
            }
        }
    }
    (method, path, auth, cookie)
}

pub fn build_http1_decoy_response(method: &str, path: &str, alt_svc_port: Option<u16>) -> Vec<u8> {
    let (_, status, body) = decoy_status_and_body(method, path);
    let mut hdr = format!(
        "HTTP/1.1 {status}\r\nServer: nginx\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: public, max-age=300\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(p) = alt_svc_port {
        hdr.push_str(&format!("Alt-Svc: h3=\":{p}\"; ma=86400\r\n"));
    }
    hdr.push_str("\r\n");
    let mut out = hdr.into_bytes();
    if method != "HEAD" {
        out.extend_from_slice(body);
    }
    out
}

pub fn encode_h3_request_headers(host: &str, path: &str, token: &str) -> BytesMut {
    let bearer = format!("Bearer {token}");
    let p = clean_path(path);
    let h = format_uri_host(host);
    encode_h3_headers_frame(
        &[0, 0],
        &[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", &h),
            (":path", &p),
            ("content-type", "application/octet-stream"),
            ("user-agent", "Mozilla/5.0"),
            ("authorization", &bearer),
        ],
    )
}

pub fn build_h3_decoy_response(method: &str, path: &str) -> BytesMut {
    let (code, _, body) = decoy_status_and_body(method, path);
    let st = if code == 200 { "200" } else { "404" };
    let cl = body.len().to_string();
    let mut out = encode_h3_response_headers(
        st,
        &[
            ("server", "nginx"),
            ("content-type", "text/html; charset=utf-8"),
            ("cache-control", "public, max-age=300"),
            ("content-length", &cl),
        ],
    );
    if method != "HEAD" {
        out.extend_from_slice(&encode_h3_data_frame(body));
    }
    out
}

#[inline]
pub fn write_frame_header(
    out: &mut BytesMut,
    flags: u8,
    frame_type: u8,
    payload_len: u16,
    stream_id: u32,
) {
    out.put_u8(flags);
    out.put_u8(frame_type);
    out.put_u16(payload_len);
    out.put_u32(stream_id);
}

pub fn encode_plain_frame(
    out: &mut BytesMut,
    flags: u8,
    frame_type: u8,
    stream_id: u32,
    payload: &[u8],
) {
    debug_assert!(payload.len() <= MAX_FRAME_PAYLOAD);
    out.reserve(FRAME_HDR_LEN + payload.len());
    write_frame_header(out, flags, frame_type, payload.len() as u16, stream_id);
    out.put_slice(payload);
}

pub fn encode_padded_frame(
    out: &mut BytesMut,
    flags: u8,
    frame_type: u8,
    stream_id: u32,
    payload: &[u8],
    pad_len: usize,
    prng: &mut u64,
) {
    let total = 2 + payload.len() + pad_len;
    debug_assert!(total <= MAX_FRAME_PAYLOAD);
    out.reserve(FRAME_HDR_LEN + total);
    write_frame_header(
        out,
        flags | FLAG_PADDED,
        frame_type,
        total as u16,
        stream_id,
    );
    out.put_u16(pad_len as u16);
    out.put_slice(payload);
    if pad_len > 0 {
        let start = out.len();
        out.resize(start + pad_len, 0);
        for chunk in out[start..].chunks_mut(8) {
            chunk.copy_from_slice(&xorshift64(prng).to_le_bytes()[..chunk.len()]);
        }
    }
}

#[inline]
pub fn unpad_payload(flags: u8, payload: &[u8]) -> IoRes<&[u8]> {
    if (flags & FLAG_PADDED) == 0 {
        return Ok(payload);
    }
    if payload.len() < 2 {
        return Err(inv_err("truncated HALO padded frame"));
    }
    let pad_len = be16(payload) as usize;
    if 2 + pad_len > payload.len() {
        return Err(inv_err("invalid HALO pad length"));
    }
    Ok(&payload[2..payload.len() - pad_len])
}

pub fn encode_halo_quic_dgrams(
    data: &[u8],
    assoc_id: u16,
    pid: u16,
    addr: Option<&TargetAddr>,
    max_dgram: usize,
) -> Result<Vec<Bytes>> {
    let mut addr_buf = BytesMut::new();
    if let Some(a) = addr {
        a.write_socks5(&mut addr_buf)?;
    }
    let ov = 7 + addr_buf.len();
    let max_p = max_dgram.max(256).saturating_sub(ov).max(64);
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(max_p).collect()
    };
    if chunks.len() > 255 {
        bail!("HALO UDP > 255 fragments");
    }
    let (fc, flags) = (
        chunks.len() as u8,
        if addr.is_some() {
            DGRAM_WITH_ADDR
        } else {
            DGRAM_COMPACT
        },
    );
    let mut out = Vec::with_capacity(chunks.len());
    for (i, ch) in chunks.into_iter().enumerate() {
        let mut pkt = BytesMut::with_capacity(ov + ch.len());
        pkt.put_u8(flags);
        pkt.put_u16(assoc_id);
        pkt.put_u16(pid);
        pkt.put_u8(i as u8);
        pkt.put_u8(fc);
        if !addr_buf.is_empty() {
            pkt.put_slice(&addr_buf);
        }
        pkt.put_slice(ch);
        out.push(pkt.freeze());
    }
    Ok(out)
}

pub fn decode_halo_quic_dgram(
    raw: &[u8],
) -> Option<(u16, u16, usize, u8, Option<TargetAddr>, &[u8])> {
    if raw.len() < 7 {
        return None;
    }
    let (flags, aid, pid, fid, fc) = (
        raw[0],
        be16(&raw[1..3]),
        be16(&raw[3..5]),
        raw[5] as usize,
        raw[6],
    );
    match flags {
        DGRAM_WITH_ADDR => {
            let (addr, alen) = TargetAddr::parse_socks5_slice(&raw[7..]).ok()?;
            Some((aid, pid, fid, fc, Some(addr), &raw[7 + alen..]))
        }
        DGRAM_COMPACT => Some((aid, pid, fid, fc, None, &raw[7..])),
        _ => None,
    }
}

pub fn encode_halo_stream_udp(
    out: &mut BytesMut,
    assoc_id: u16,
    addr: Option<&TargetAddr>,
    data: &[u8],
) -> Result<()> {
    if data.len() > MAX_STREAM_UDP_PAYLOAD {
        bail!("HALO stream UDP > {MAX_STREAM_UDP_PAYLOAD}B");
    }
    if let Some(a) = addr {
        let mut body = BytesMut::with_capacity(32 + data.len());
        a.write_socks5(&mut body)?;
        body.put_slice(data);
        encode_plain_frame(out, FLAG_UDP_ADDR, FRAME_UDP_DGRAM, assoc_id as u32, &body);
    } else {
        encode_plain_frame(out, 0, FRAME_UDP_DGRAM, assoc_id as u32, data);
    }
    Ok(())
}

pub fn decode_halo_stream_udp(flags: u8, body: &[u8]) -> Option<(Option<TargetAddr>, &[u8])> {
    if (flags & FLAG_UDP_ADDR) != 0 {
        let (addr, alen) = TargetAddr::parse_socks5_slice(body).ok()?;
        Some((Some(addr), &body[alen..]))
    } else {
        Some((None, body))
    }
}

pub async fn read_initial_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut BytesMut,
) -> Result<(u8, u8, u32, Vec<u8>)> {
    loop {
        if buf.len() >= FRAME_HDR_LEN {
            let (flags, ftype) = (buf[0], buf[1]);
            let plen = be16(&buf[2..4]) as usize;
            let sid = u32::from_be_bytes(arr(&buf[4..8]));
            if plen > MAX_FRAME_PAYLOAD {
                bail!("HALO frame > 16KiB ({plen})");
            }
            if buf.len() >= FRAME_HDR_LEN + plen {
                let unpadded =
                    unpad_payload(flags, &buf[FRAME_HDR_LEN..FRAME_HDR_LEN + plen])?.to_vec();
                buf.advance(FRAME_HDR_LEN + plen);
                return Ok((flags, ftype, sid, unpadded));
            }
        }
        buf.reserve(4096);
        if stream.read_buf(buf).await? == 0 {
            bail!("EOF before initial HALO frame");
        }
    }
}

pub enum HaloOuter {
    Boxed(BoxedStream),
    Splice(RustlsRecordStream<BoxedStream>),
}

macro_rules! fwd_halo_outer {
    ($s:expr, $m:ident $(,$a:expr)*) => {
        match $s {
            Self::Boxed(x) => Pn::new(x).$m($($a),*),
            Self::Splice(x) => Pn::new(x).$m($($a),*),
        }
    };
}

impl HaloOuter {
    #[inline]
    pub fn is_splice(&self) -> bool {
        matches!(self, Self::Splice(_))
    }

    #[inline]
    pub fn switch_rx_to_raw(&mut self) {
        if let Self::Splice(s) = self {
            s.switch_rx_to_raw();
        }
    }

    #[inline]
    pub fn switch_tx_to_raw(&mut self) {
        if let Self::Splice(s) = self {
            s.switch_tx_to_raw();
        }
    }
}

impl AsyncRead for HaloOuter {
    fn poll_read(self: Pn<&mut Self>, cx: &mut Ctx<'_>, buf: &mut ReadBuf<'_>) -> P<()> {
        fwd_halo_outer!(self.get_mut(), poll_read, cx, buf)
    }
}

impl AsyncWrite for HaloOuter {
    fn poll_write(self: Pn<&mut Self>, cx: &mut Ctx<'_>, buf: &[u8]) -> P<usize> {
        fwd_halo_outer!(self.get_mut(), poll_write, cx, buf)
    }

    fn poll_flush(self: Pn<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        fwd_halo_outer!(self.get_mut(), poll_flush, cx)
    }

    fn poll_shutdown(self: Pn<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        fwd_halo_outer!(self.get_mut(), poll_shutdown, cx)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RespStripMode {
    None,
    Http1Upgrade,
    H3Headers,
}

#[derive(Default)]
struct InnerTls13Detector {
    saw_ch: bool,
    is_tls13: bool,
    ch_buf: [u8; 6],
    ch_len: usize,
    sh_buf: Vec<u8>,
    sh_chunks: u8,
}

impl InnerTls13Detector {
    fn new() -> Self {
        Self {
            sh_chunks: 8,
            ..Default::default()
        }
    }

    fn on_client_tx(&mut self, data: &[u8]) {
        if self.saw_ch || data.is_empty() {
            return;
        }
        if self.ch_len < 6 {
            let take = data.len().min(6 - self.ch_len);
            self.ch_buf[self.ch_len..self.ch_len + take].copy_from_slice(&data[..take]);
            self.ch_len += take;
        }
        if is_tls_client_hello(&self.ch_buf[..self.ch_len]) {
            self.saw_ch = true;
        }
    }

    fn on_client_rx(&mut self, data: &[u8]) {
        if !self.saw_ch || self.is_tls13 || self.sh_chunks == 0 || data.is_empty() {
            return;
        }
        if self.sh_buf.is_empty() && data[0] != 0x16 {
            self.sh_chunks = 0;
            return;
        }
        self.sh_chunks = self.sh_chunks.saturating_sub(1);
        if self.sh_buf.len() < 4096 {
            let take = data.len().min(4096 - self.sh_buf.len());
            self.sh_buf.extend_from_slice(&data[..take]);
        }
        match detect_tls13_server_hello(&self.sh_buf) {
            Some(true) => {
                self.is_tls13 = true;
                self.sh_buf.clear();
            }
            Some(false) => self.sh_buf.clear(),
            None if self.sh_chunks == 0 => self.sh_buf.clear(),
            None => {}
        }
    }

    #[inline]
    fn tx_has_tls13_appdata(&self, data: &[u8]) -> bool {
        if !self.is_tls13 || data.len() < 5 {
            return false;
        }
        data[0..3] == [0x17, 0x03, 0x03]
            || (data.len() >= 11
                && data[0..6] == [0x14, 0x03, 0x03, 0x00, 0x01, 0x01]
                && data[6..9] == [0x17, 0x03, 0x03])
    }
}

pub struct HaloStream {
    outer: HaloOuter,
    is_client: bool,
    stream_id: u32,
    profile: HaloProfile,
    prng: u64,
    pre_wire_hdr: BytesMut,
    pending_open: Option<(u8, u8, TargetAddr)>,
    read_timer: ReadFlushTimer,
    need_flush: bool,
    resp_strip: RespStripMode,
    tx_buf: BytesMut,
    rx_buf: BytesMut,
    plain_out: BytesMut,
    tx_morph_rem: usize,
    splice_capable: bool,
    tls_det: InnerTls13Detector,
    tx_switch_pending: bool,
    server_arm_tx_splice: bool,
    tx_raw: bool,
    rx_raw: bool,
    rx_eof: bool,
    tx_fin_sent: bool,
}

impl HaloStream {
    #[allow(clippy::too_many_arguments)]
    fn new_inner(
        outer: HaloOuter,
        is_client: bool,
        stream_id: u32,
        profile: HaloProfile,
        pre_wire_hdr: BytesMut,
        pending_open: Option<(u8, u8, TargetAddr)>,
        resp_strip: RespStripMode,
        rx_buf: BytesMut,
        plain_out: BytesMut,
        splice_capable: bool,
    ) -> Self {
        let tx_morph_rem = profile.morph_budget;
        Self {
            splice_capable: splice_capable && outer.is_splice(),
            outer,
            is_client,
            stream_id,
            profile,
            prng: rand::random::<u64>() | 1,
            pre_wire_hdr,
            pending_open,
            read_timer: ReadFlushTimer::new(),
            need_flush: false,
            resp_strip,
            tx_buf: BytesMut::with_capacity(4096),
            rx_buf,
            plain_out,
            tx_morph_rem,
            tls_det: InnerTls13Detector::new(),
            tx_switch_pending: false,
            server_arm_tx_splice: false,
            tx_raw: false,
            rx_raw: false,
            rx_eof: false,
            tx_fin_sent: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_client(
        outer: HaloOuter,
        stream_id: u32,
        profile: HaloProfile,
        pre_wire_hdr: BytesMut,
        resp_strip: RespStripMode,
        hint_flags: u8,
        target: TargetAddr,
        splice_capable: bool,
    ) -> Self {
        let open_flags = if splice_capable && outer.is_splice() {
            FLAG_SPLICE_CAP
        } else {
            0
        };
        Self::new_inner(
            outer,
            true,
            stream_id,
            profile,
            pre_wire_hdr,
            Some((open_flags, hint_flags, target)),
            resp_strip,
            BytesMut::with_capacity(4096),
            BytesMut::new(),
            splice_capable,
        )
    }

    pub fn new_server(
        outer: HaloOuter,
        stream_id: u32,
        profile: HaloProfile,
        initial_rx_raw: BytesMut,
        initial_plain: Vec<u8>,
        splice_negotiated: bool,
    ) -> Self {
        let plain_out = if initial_plain.is_empty() {
            BytesMut::new()
        } else {
            BytesMut::from(&initial_plain[..])
        };
        Self::new_inner(
            outer,
            false,
            stream_id,
            profile,
            BytesMut::new(),
            None,
            RespStripMode::None,
            initial_rx_raw,
            plain_out,
            splice_negotiated,
        )
    }

    fn emit_morphed_frame(&mut self, flags: u8, ftype: u8, body: &[u8], morph_consume: usize) {
        if self.tx_morph_rem > 0 && body.len() + 2 <= MAX_FRAME_PAYLOAD {
            let pad = self.profile.bucket_pad_len(body.len(), &mut self.prng);
            encode_padded_frame(
                &mut self.tx_buf,
                flags,
                ftype,
                self.stream_id,
                body,
                pad,
                &mut self.prng,
            );
            self.tx_morph_rem = self.tx_morph_rem.saturating_sub(morph_consume);
        } else {
            encode_plain_frame(&mut self.tx_buf, flags, ftype, self.stream_id, body);
        }
    }

    fn emit_open_frame(&mut self, initial_data: &[u8]) -> IoRes<()> {
        if !self.pre_wire_hdr.is_empty() {
            self.tx_buf.extend_from_slice(&self.pre_wire_hdr.split());
        }
        let Some((open_flags, hint_flags, target)) = self.pending_open.take() else {
            return Ok(());
        };
        let mut body = BytesMut::with_capacity(32 + initial_data.len());
        body.put_u8(hint_flags);
        target.write_socks5(&mut body).map_err(inv_err)?;
        body.put_slice(initial_data);
        self.emit_morphed_frame(open_flags, FRAME_OPEN_TCP, &body, initial_data.len());
        Ok(())
    }

    fn drain_tx(&mut self, cx: &mut Ctx<'_>) -> P<()> {
        ready!(poll_drain_tx(&mut self.outer, &mut self.tx_buf, cx))?;
        if self.tx_switch_pending {
            ready!(Pn::new(&mut self.outer).poll_flush(cx))?;
            self.outer.switch_tx_to_raw();
            self.tx_raw = true;
            self.tx_switch_pending = false;
        }
        Ready(Ok(()))
    }

    fn try_strip_response(&mut self) -> IoRes<bool> {
        match self.resp_strip {
            RespStripMode::None => Ok(true),
            RespStripMode::Http1Upgrade => {
                if let Some(pos) = self.rx_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdr = self.rx_buf.split_to(pos + 4);
                    let line_end = hdr
                        .windows(2)
                        .position(|w| w == b"\r\n")
                        .unwrap_or(hdr.len());
                    let status_line = std::str::from_utf8(&hdr[..line_end]).unwrap_or("");
                    let code: Option<u16> = status_line
                        .strip_prefix("HTTP/")
                        .and_then(|_| status_line.split_whitespace().nth(1)?.parse().ok());
                    if code != Some(101) {
                        return Err(io_err(
                            K::ConnectionRefused,
                            format!("HALO upgrade rejected: {status_line}"),
                        ));
                    }
                    self.resp_strip = RespStripMode::None;
                    Ok(true)
                } else if self.rx_buf.len() >= 8192 {
                    Err(inv_err("HALO HTTP/1.1 response header > 8192B"))
                } else {
                    Ok(false)
                }
            }
            RespStripMode::H3Headers => loop {
                let Some((ft, tl)) = read_quic_varint_slice(&self.rx_buf) else {
                    return Ok(false);
                };
                let Some((fl, ll)) = read_quic_varint_slice(&self.rx_buf[tl..]) else {
                    return Ok(false);
                };
                let fl_usize = fl as usize;
                if fl_usize > 16_384 {
                    return Err(inv_err("HALO H3 response frame > 16KiB"));
                }
                let total = tl + ll + fl_usize;
                if self.rx_buf.len() < total {
                    return Ok(false);
                }
                if ft == 1 {
                    let map = decode_h3_headers(&self.rx_buf[tl + ll..total]);
                    let st = map.get(":status").map(String::as_str).unwrap_or("");
                    if st != "200" {
                        return Err(io_err(
                            K::ConnectionRefused,
                            format!("HALO H3 auth/stream rejected: status '{st}'"),
                        ));
                    }
                    self.rx_buf.advance(total);
                    self.resp_strip = RespStripMode::None;
                    return Ok(true);
                }
                self.rx_buf.advance(total);
            },
        }
    }

    fn process_rx_frames(&mut self, dst: &mut ReadBuf<'_>) -> IoRes<bool> {
        let mut switched_raw = false;
        while self.rx_buf.len() >= FRAME_HDR_LEN {
            let (flags, ftype) = (self.rx_buf[0], self.rx_buf[1]);
            let plen = be16(&self.rx_buf[2..4]) as usize;
            if plen > MAX_FRAME_PAYLOAD {
                return Err(inv_err("HALO frame > 16KiB"));
            }
            let total = FRAME_HDR_LEN + plen;
            if self.rx_buf.len() < total {
                break;
            }
            match ftype {
                FRAME_DATA => {
                    let data = unpad_payload(flags, &self.rx_buf[FRAME_HDR_LEN..total])?;
                    if self.is_client && self.splice_capable {
                        self.tls_det.on_client_rx(data);
                    }
                    if !data.is_empty() {
                        put_or_spill(data, &mut self.plain_out, dst);
                    }
                    self.rx_buf.advance(total);
                    if (flags & FLAG_FIN) != 0 {
                        self.rx_eof = true;
                        break;
                    }
                    if dst.remaining() == 0 {
                        break;
                    }
                }
                FRAME_FIN => {
                    self.rx_buf.advance(total);
                    self.rx_eof = true;
                    break;
                }
                FRAME_WINDOW_UPDATE => {
                    if plen != 4 {
                        return Err(inv_err("HALO WINDOW_UPDATE len != 4"));
                    }
                    self.rx_buf.advance(total);
                }
                FRAME_SWITCH_DIRECT => {
                    if !self.splice_capable {
                        return Err(inv_err("HALO unexpected SWITCH_DIRECT"));
                    }
                    self.rx_buf.advance(total);
                    self.outer.switch_rx_to_raw();
                    self.rx_raw = true;
                    if !self.is_client && !self.tx_raw && !self.tx_switch_pending {
                        self.server_arm_tx_splice = true;
                    }
                    switched_raw = true;
                    break;
                }
                other => return Err(inv_err(format!("HALO unexpected frame 0x{other:02x}"))),
            }
        }
        if self.rx_buf.is_empty() && self.rx_buf.capacity() > 64 * 1024 {
            self.rx_buf = BytesMut::new();
        }
        Ok(switched_raw)
    }
}

impl AsyncRead for HaloStream {
    fn poll_read(self: Pn<&mut Self>, cx: &mut Ctx<'_>, dst: &mut ReadBuf<'_>) -> P<()> {
        let t = self.get_mut();
        if t.rx_raw
            && t.plain_out.is_empty()
            && t.rx_buf.is_empty()
            && t.tx_buf.is_empty()
            && !t.tx_switch_pending
            && !t.need_flush
        {
            return Pn::new(&mut t.outer).poll_read(cx, dst);
        }
        if dst.remaining() == 0 {
            return Ready(Ok(()));
        }
        if t.pending_open.is_some() && t.read_timer.poll_ready(cx) {
            t.read_timer.disarm();
            t.emit_open_frame(&[])?;
            t.need_flush = true;
        }
        if (!t.tx_buf.is_empty() || t.tx_switch_pending || t.need_flush)
            && t.drain_tx(cx)?.is_ready()
            && t.need_flush
            && Pn::new(&mut t.outer).poll_flush(cx)?.is_ready()
        {
            t.need_flush = false;
        }
        if copy_buf(&mut t.plain_out, dst) {
            return Ready(Ok(()));
        }
        if t.rx_raw {
            return if copy_buf(&mut t.rx_buf, dst) {
                Ready(Ok(()))
            } else {
                Pn::new(&mut t.outer).poll_read(cx, dst)
            };
        }
        if t.rx_eof {
            return Ready(Ok(()));
        }
        let init = dst.filled().len();
        loop {
            if !t.rx_buf.is_empty() && t.try_strip_response()? {
                let switched = t.process_rx_frames(dst)?;
                if dst.filled().len() > init || t.rx_eof {
                    return Ready(Ok(()));
                }
                if switched {
                    return if copy_buf(&mut t.rx_buf, dst) {
                        Ready(Ok(()))
                    } else {
                        Pn::new(&mut t.outer).poll_read(cx, dst)
                    };
                }
            }
            if t.rx_buf.is_empty() {
                t.rx_buf.clear();
            }
            t.rx_buf.reserve(8192);
            if ready!(poll_read_buf(Pn::new(&mut t.outer), cx, &mut t.rx_buf))? == 0 {
                if t.resp_strip != RespStripMode::None {
                    return Ready(Err(eof_err("EOF before HALO response header")));
                }
                if !t.rx_buf.is_empty() {
                    return Ready(Err(eof_err("truncated HALO frame")));
                }
                t.rx_eof = true;
                return Ready(Ok(()));
            }
        }
    }
}

impl AsyncWrite for HaloStream {
    fn poll_write(self: Pn<&mut Self>, cx: &mut Ctx<'_>, buf: &[u8]) -> P<usize> {
        let t = self.get_mut();
        if t.tx_raw {
            return Pn::new(&mut t.outer).poll_write(cx, buf);
        }
        t.read_timer.disarm();
        t.need_flush = false;
        ready!(t.drain_tx(cx))?;
        if t.tx_raw {
            return Pn::new(&mut t.outer).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Ready(Ok(0));
        }
        if t.server_arm_tx_splice {
            t.server_arm_tx_splice = false;
            encode_plain_frame(&mut t.tx_buf, 0, FRAME_SWITCH_DIRECT, t.stream_id, &[]);
            t.tx_switch_pending = true;
            ready!(t.drain_tx(cx))?;
            return Pn::new(&mut t.outer).poll_write(cx, buf);
        }
        if t.pending_open.is_some() {
            let n = buf.len().min((MAX_FRAME_PAYLOAD - 320).min(8192));
            if t.is_client && t.splice_capable {
                t.tls_det.on_client_tx(&buf[..n]);
            }
            t.emit_open_frame(&buf[..n])?;
            let _ = t.drain_tx(cx)?;
            return Ready(Ok(n));
        }
        let max_chunk = if t.tx_morph_rem > 0 {
            MAX_FRAME_PAYLOAD - 66
        } else {
            MAX_FRAME_PAYLOAD
        };
        let n = buf.len().min(max_chunk);
        let slice = &buf[..n];
        t.emit_morphed_frame(0, FRAME_DATA, slice, n);
        if t.is_client && t.splice_capable {
            t.tls_det.on_client_tx(slice);
            if t.tls_det.tx_has_tls13_appdata(slice) {
                encode_plain_frame(&mut t.tx_buf, 0, FRAME_SWITCH_DIRECT, t.stream_id, &[]);
                t.tx_switch_pending = true;
            }
        }
        let _ = t.drain_tx(cx)?;
        Ready(Ok(n))
    }

    fn poll_flush(self: Pn<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        let t = self.get_mut();
        t.read_timer.disarm();
        t.need_flush = false;
        if t.pending_open.is_some() {
            t.emit_open_frame(&[])?;
        }
        ready!(t.drain_tx(cx))?;
        Pn::new(&mut t.outer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pn<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        let t = self.as_mut().get_mut();
        if !t.tx_raw && !t.tx_fin_sent {
            if t.pending_open.is_some() {
                t.emit_open_frame(&[])?;
            }
            if !t.tx_switch_pending {
                encode_plain_frame(&mut t.tx_buf, FLAG_FIN, FRAME_FIN, t.stream_id, &[]);
            }
            t.tx_fin_sent = true;
        }
        ready!(self.as_mut().poll_flush(cx))?;
        Pn::new(&mut self.get_mut().outer).poll_shutdown(cx)
    }
}
