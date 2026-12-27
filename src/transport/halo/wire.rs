use super::{
    super::{arr, be16, clean_path, format_uri_host, h2::encode_h3_headers_frame, inv_err},
    auth::{DECOY_404_HTML, DECOY_INDEX_HTML, DGRAM_COMPACT, DGRAM_WITH_ADDR},
};
use crate::{common::TargetAddr, proxy::outbound::quic_chunks};
use anyhow::{bail, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::{
    io::Result as IoRes,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};
use tokio::io::{AsyncRead, AsyncReadExt};
pub const EKM_LABEL: &[u8] = b"EXPORTER-halo-v1";
pub const EKM_CTX: &[u8] = b"halo-v1";
pub const AUTH_MODE_EKM: u8 = 0x01;
pub const AUTH_MODE_CDN: u8 = 0x02;
pub const AUTH_MODE_0RTT: u8 = 0x03;
pub const AUTH_MODE_EKM_V2: u8 = 0x11;
pub const AUTH_MODE_CDN_V2: u8 = 0x12;
pub const AUTH_MODE_0RTT_V2: u8 = 0x13;
pub const MAX_AUTH_SKEW_SECS: u64 = 120;

pub const FRAME_HDR_LEN: usize = 8;
pub const MAX_FRAME_PAYLOAD: usize = 16_384;
pub const MAX_STREAM_UDP_PAYLOAD: usize = MAX_FRAME_PAYLOAD - 280;

pub const FLAG_PADDED: u8 = 0x01;
pub const FLAG_FIN: u8 = 0x02;
pub const FLAG_SPLICE_CAP: u8 = 0x04;
pub const FLAG_UDP_COMPACT: u8 = 0x08;

pub const FRAME_OPEN_TCP: u8 = 0x01;
pub const FRAME_DATA: u8 = 0x02;
pub const FRAME_FIN: u8 = 0x03;
pub const FRAME_SWITCH_DIRECT: u8 = 0x05;
pub const FRAME_OPEN_UDP: u8 = 0x06;
pub const FRAME_UDP_DGRAM: u8 = 0x07;
pub const FRAME_SWITCH_PASSTHROUGH: u8 = 0x08;

pub const FAST_STREAM_MAGIC: u8 = 0xfe;

pub const HALO_ECHO_TARGET: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 0);
pub const HALO_BENCH_TCP_TARGET: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 1);
pub const PEER_CAP_LEGACY: u8 = 1;
pub const PEER_CAP_V20: u8 = 2;
pub const PEER_CAP_V21: u8 = 3;

pub(crate) fn peer_cap_from_http1_hdrs(raw: &[u8]) -> u8 {
    let (mut has_ar, mut has_nosniff) = (false, false);
    for line in raw.split(|&b| b == b'\n') {
        let t = line.strip_suffix(b"\r").unwrap_or(line);
        if t.len() >= 14 && t[..14].eq_ignore_ascii_case(b"accept-ranges:") {
            has_ar = true;
        } else if t.len() >= 23 && t[..23].eq_ignore_ascii_case(b"x-content-type-options:") {
            has_nosniff = true;
        }
    }
    if has_ar && has_nosniff {
        PEER_CAP_V21
    } else if has_ar {
        PEER_CAP_V20
    } else {
        PEER_CAP_LEGACY
    }
}

#[inline]
pub fn sanitize_hdr_val(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
        .collect()
}

pub fn decoy_status_and_body(method: &str, path: &str) -> (u16, &'static str, &'static [u8]) {
    if matches!(method, "GET" | "HEAD") && (path == "/" || path == "/index.html") {
        (200, "200 OK", DECOY_INDEX_HTML)
    } else {
        (404, "404 Not Found", DECOY_404_HTML)
    }
}

pub fn build_http1_upgrade_request(host: &str, path: &str, token: &str) -> BytesMut {
    let p = sanitize_hdr_val(&clean_path(path));
    let h = sanitize_hdr_val(&format_uri_host(host));
    let t = sanitize_hdr_val(token);
    let s = format!(
        "GET {p} HTTP/1.1\r\nHost: {h}\r\nUser-Agent: Mozilla/5.0\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nAuthorization: Bearer {t}\r\n\r\n"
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
    let (mut auth, mut cookie): (Option<String>, Option<String>) = (None, None);
    for line in lines.take_while(|l| !l.is_empty()) {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            if kt.eq_ignore_ascii_case("authorization") {
                auth = Some(v.trim().to_string());
            } else if kt.eq_ignore_ascii_case("cookie") {
                let piece = v.trim();
                if !piece.is_empty() {
                    if let Some(ref mut cur) = cookie {
                        cur.push_str("; ");
                        cur.push_str(piece);
                    } else {
                        cookie = Some(piece.to_string());
                    }
                }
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

pub fn encode_h3_halo_headers(host: &str, path: &str, token: &str) -> BytesMut {
    let bearer = format!("Bearer {}", sanitize_hdr_val(token));
    let p = sanitize_hdr_val(&clean_path(path));
    let h = sanitize_hdr_val(&format_uri_host(host));
    let hdrs = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", &h),
        (":path", &p),
        ("content-type", "application/octet-stream"),
        ("user-agent", "Mozilla/5.0"),
        ("authorization", &bearer),
    ];
    encode_h3_headers_frame(&[0, 0], &hdrs)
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
        out.put_bytes(0, pad_len);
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

pub(crate) fn write_socks5_stack(a: &TargetAddr, buf: &mut [u8]) -> Result<usize> {
    match a {
        TargetAddr::Ip(std::net::SocketAddr::V4(v4)) => {
            buf[0] = 1;
            buf[1..5].copy_from_slice(&v4.ip().octets());
            buf[5..7].copy_from_slice(&v4.port().to_be_bytes());
            Ok(7)
        }
        TargetAddr::Ip(std::net::SocketAddr::V6(v6)) => {
            buf[0] = 4;
            buf[1..17].copy_from_slice(&v6.ip().octets());
            buf[17..19].copy_from_slice(&v6.port().to_be_bytes());
            Ok(19)
        }
        TargetAddr::Domain(h, p) => {
            let hb = h.as_bytes();
            if hb.len() > 255 {
                bail!("domain > 255B");
            }
            buf[0] = 3;
            buf[1] = hb.len() as u8;
            buf[2..2 + hb.len()].copy_from_slice(hb);
            buf[2 + hb.len()..4 + hb.len()].copy_from_slice(&p.to_be_bytes());
            Ok(4 + hb.len())
        }
    }
}

pub(crate) fn for_each_halo_quic_dgram(
    data: &[u8],
    assoc_id: u16,
    pid: u16,
    addr: Option<&TargetAddr>,
    max_dgram: usize,
    mut emit: impl FnMut(Bytes) -> Result<()>,
) -> Result<()> {
    let mut addr_buf = [0u8; 262];
    let alen = match addr {
        Some(a) => write_socks5_stack(a, &mut addr_buf)?,
        None => 0,
    };
    let ov = 7 + alen;
    let max_p = max_dgram.max(256).saturating_sub(ov).max(64);
    let flags = if alen > 0 {
        DGRAM_WITH_ADDR
    } else {
        DGRAM_COMPACT
    };
    let build = |i: u8, fc: u8, ch: &[u8]| {
        let mut pkt = BytesMut::with_capacity(ov + ch.len());
        pkt.put_u8(flags);
        pkt.put_u16(assoc_id);
        pkt.put_u16(pid);
        pkt.put_u8(i);
        pkt.put_u8(fc);
        if alen > 0 {
            pkt.put_slice(&addr_buf[..alen]);
        }
        pkt.put_slice(ch);
        pkt.freeze()
    };
    if data.len() <= max_p {
        return emit(build(0, 1, data));
    }
    let chunks = quic_chunks(data, max_p, "HALO")?;
    let fc = chunks.len() as u8;
    for (i, ch) in chunks.into_iter().enumerate() {
        emit(build(i as u8, fc, ch))?;
    }
    Ok(())
}

pub fn encode_halo_quic_dgrams(
    data: &[u8],
    assoc_id: u16,
    pid: u16,
    addr: Option<&TargetAddr>,
    max_dgram: usize,
) -> Result<Vec<Bytes>> {
    let mut out = Vec::with_capacity(1);
    for_each_halo_quic_dgram(data, assoc_id, pid, addr, max_dgram, |pkt| {
        out.push(pkt);
        Ok(())
    })?;
    Ok(out)
}

pub type DecodedQuicDgram<'a> = (u16, u16, usize, u8, Option<TargetAddr>, &'a [u8]);

pub fn decode_halo_quic_dgram(raw: &[u8]) -> Option<DecodedQuicDgram<'_>> {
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
        let mut abuf = [0u8; 262];
        let alen = write_socks5_stack(a, &mut abuf)?;
        let plen = alen + data.len();
        debug_assert!(plen <= MAX_FRAME_PAYLOAD);
        out.reserve(FRAME_HDR_LEN + plen);
        write_frame_header(out, 0, FRAME_UDP_DGRAM, plen as u16, assoc_id as u32);
        out.put_slice(&abuf[..alen]);
        out.put_slice(data);
    } else {
        encode_plain_frame(
            out,
            FLAG_UDP_COMPACT,
            FRAME_UDP_DGRAM,
            assoc_id as u32,
            data,
        );
    }
    Ok(())
}

pub(crate) enum StreamUdpFrame {
    Fin {
        total: usize,
    },
    Other {
        total: usize,
    },
    Dgram {
        aid: u16,
        addr: Option<TargetAddr>,
        payload_range: (usize, usize),
        total: usize,
    },
}

pub(crate) fn parse_halo_stream_udp_frame(buf: &[u8]) -> IoRes<Option<StreamUdpFrame>> {
    let Some((flags, ftype, sid, total)) = peek_frame_header(buf)? else {
        return Ok(None);
    };
    if ftype == FRAME_FIN {
        return Ok(Some(StreamUdpFrame::Fin { total }));
    }
    if ftype == FRAME_UDP_DGRAM {
        let raw_body = &buf[FRAME_HDR_LEN..total];
        if let Ok(unpadded) = unpad_payload(flags, raw_body) {
            let base = FRAME_HDR_LEN + usize::from((flags & FLAG_PADDED) != 0) * 2;
            let parsed = if (flags & FLAG_UDP_COMPACT) == 0 {
                TargetAddr::parse_socks5_slice(unpadded)
                    .ok()
                    .map(|(a, alen)| (Some(a), (base + alen, base + unpadded.len())))
            } else {
                Some((None, (base, base + unpadded.len())))
            };
            if let Some((addr, payload_range)) = parsed {
                return Ok(Some(StreamUdpFrame::Dgram {
                    aid: sid as u16,
                    addr,
                    payload_range,
                    total,
                }));
            }
        }
    }
    Ok(Some(StreamUdpFrame::Other { total }))
}

pub fn decode_halo_stream_udp(flags: u8, body: &[u8]) -> Option<(Option<TargetAddr>, &[u8])> {
    let body = unpad_payload(flags, body).ok()?;
    if (flags & FLAG_UDP_COMPACT) == 0 {
        let (addr, alen) = TargetAddr::parse_socks5_slice(body).ok()?;
        Some((Some(addr), &body[alen..]))
    } else {
        Some((None, body))
    }
}

#[inline]
pub fn peek_frame_header(buf: &[u8]) -> IoRes<Option<(u8, u8, u32, usize)>> {
    if buf.len() < FRAME_HDR_LEN {
        return Ok(None);
    }
    let plen = be16(&buf[2..4]) as usize;
    if plen > MAX_FRAME_PAYLOAD {
        return Err(inv_err(format!("HALO frame > 16KiB ({plen})")));
    }
    let total = FRAME_HDR_LEN + plen;
    if buf.len() < total {
        return Ok(None);
    }
    Ok(Some((
        buf[0],
        buf[1],
        u32::from_be_bytes(arr(&buf[4..8])),
        total,
    )))
}

pub(crate) async fn read_initial_frame_buf<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut BytesMut,
) -> Result<(u8, u8, u32, BytesMut)> {
    loop {
        if let Some((flags, ftype, sid, total)) = peek_frame_header(buf)? {
            let mut frame = buf.split_to(total);
            frame.advance(FRAME_HDR_LEN);
            if (flags & FLAG_PADDED) != 0 {
                if frame.len() < 2 {
                    return Err(inv_err("truncated HALO padded frame").into());
                }
                let pad_len = be16(&frame) as usize;
                if 2 + pad_len > frame.len() {
                    return Err(inv_err("invalid HALO pad length").into());
                }
                frame.advance(2);
                frame.truncate(frame.len() - pad_len);
            }
            return Ok((flags, ftype, sid, frame));
        }
        buf.reserve(4096);
        if stream.read_buf(buf).await? == 0 {
            bail!("EOF before initial HALO frame");
        }
    }
}

pub async fn read_initial_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut BytesMut,
) -> Result<(u8, u8, u32, Vec<u8>)> {
    let (flags, ftype, sid, frame) = read_initial_frame_buf(stream, buf).await?;
    Ok((flags, ftype, sid, frame.to_vec()))
}
