use anyhow::{bail, Result};
use bytes::{BufMut, BytesMut};
use std::collections::HashMap;
use tokio::io::{AsyncRead, AsyncReadExt};

pub fn write_quic_varint(v: u64, out: &mut BytesMut) {
    if v < (1 << 6) {
        out.put_u8(v as u8);
    } else if v < (1 << 14) {
        out.put_u16((v as u16) | 0x4000);
    } else if v < (1 << 30) {
        out.put_u32((v as u32) | 0x8000_0000);
    } else {
        out.put_u64(v | 0xc000_0000_0000_0000);
    }
}

pub fn read_quic_varint_slice(buf: &[u8]) -> Option<(u64, usize)> {
    let f = *buf.first()?;
    let len = 1usize << (f >> 6);
    (buf.len() >= len).then(|| {
        (
            buf[1..len]
                .iter()
                .fold((f & 0x3f) as u64, |v, &b| (v << 8) | b as u64),
            len,
        )
    })
}

pub async fn read_quic_varint_async<R: AsyncRead + Unpin>(r: &mut R) -> Result<u64> {
    let f = r.read_u8().await?;
    let mut v = (f & 0x3f) as u64;
    for _ in 1..(1usize << (f >> 6)) {
        v = (v << 8) | r.read_u8().await? as u64;
    }
    Ok(v)
}

pub async fn read_quic_varint_opt_async<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<u64>> {
    let mut b0 = [0u8; 1];
    match r.read_exact(&mut b0).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let f = b0[0];
    let mut v = (f & 0x3f) as u64;
    for _ in 1..(1usize << (f >> 6)) {
        v = (v << 8) | r.read_u8().await? as u64;
    }
    Ok(Some(v))
}

pub fn put_qpack_int(bits: u8, mask: u8, mut v: usize, out: &mut BytesMut) {
    let mp = ((1u16 << bits) - 1) as usize;
    if v < mp {
        out.put_u8(mask | v as u8);
    } else {
        out.put_u8(mask | mp as u8);
        v -= mp;
        while v >= 128 {
            out.put_u8(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        out.put_u8(v as u8);
    }
}

fn read_qpack_int(buf: &[u8], pos: &mut usize, bits: u8) -> Option<usize> {
    let mp = ((1u16 << bits) - 1) as usize;
    let mut v = (*buf.get(*pos)? as usize) & mp;
    *pos += 1;
    if v < mp {
        return Some(v);
    }
    let mut sh = 0u32;
    loop {
        let b = *buf.get(*pos)?;
        *pos += 1;
        v = v.checked_add(((b & 0x7f) as usize).checked_shl(sh)?)?;
        if (b & 0x80) == 0 {
            return Some(v);
        }
        sh = sh.checked_add(7)?;
        if sh > 28 {
            return None;
        }
    }
}

// RFC 7541 Appendix B canonical HPACK/QPACK static Huffman codes for printable ASCII + NUL.
const HUFFMAN_CODES: &[(u8, u32, u8)] = &[
    (b'0', 0x00, 5),
    (b'1', 0x01, 5),
    (b'2', 0x02, 5),
    (b'a', 0x03, 5),
    (b'c', 0x04, 5),
    (b'e', 0x05, 5),
    (b'i', 0x06, 5),
    (b'o', 0x07, 5),
    (b's', 0x08, 5),
    (b't', 0x09, 5),
    (b' ', 0x14, 6),
    (b'%', 0x15, 6),
    (b'-', 0x16, 6),
    (b'.', 0x17, 6),
    (b'/', 0x18, 6),
    (b'3', 0x19, 6),
    (b'4', 0x1a, 6),
    (b'5', 0x1b, 6),
    (b'6', 0x1c, 6),
    (b'7', 0x1d, 6),
    (b'8', 0x1e, 6),
    (b'9', 0x1f, 6),
    (b'=', 0x20, 6),
    (b'A', 0x21, 6),
    (b'_', 0x22, 6),
    (b'b', 0x23, 6),
    (b'd', 0x24, 6),
    (b'f', 0x25, 6),
    (b'g', 0x26, 6),
    (b'h', 0x27, 6),
    (b'l', 0x28, 6),
    (b'm', 0x29, 6),
    (b'n', 0x2a, 6),
    (b'p', 0x2b, 6),
    (b'r', 0x2c, 6),
    (b'u', 0x2d, 6),
    (b':', 0x5c, 7),
    (b'B', 0x5d, 7),
    (b'C', 0x5e, 7),
    (b'D', 0x5f, 7),
    (b'E', 0x60, 7),
    (b'F', 0x61, 7),
    (b'G', 0x62, 7),
    (b'H', 0x63, 7),
    (b'I', 0x64, 7),
    (b'J', 0x65, 7),
    (b'K', 0x66, 7),
    (b'L', 0x67, 7),
    (b'M', 0x68, 7),
    (b'N', 0x69, 7),
    (b'O', 0x6a, 7),
    (b'P', 0x6b, 7),
    (b'Q', 0x6c, 7),
    (b'R', 0x6d, 7),
    (b'S', 0x6e, 7),
    (b'T', 0x6f, 7),
    (b'U', 0x70, 7),
    (b'V', 0x71, 7),
    (b'W', 0x72, 7),
    (b'Y', 0x73, 7),
    (b'j', 0x74, 7),
    (b'k', 0x75, 7),
    (b'q', 0x76, 7),
    (b'v', 0x77, 7),
    (b'w', 0x78, 7),
    (b'x', 0x79, 7),
    (b'y', 0x7a, 7),
    (b'z', 0x7b, 7),
    (b'&', 0xf8, 8),
    (b'*', 0xf9, 8),
    (b',', 0xfa, 8),
    (b';', 0xfb, 8),
    (b'X', 0xfc, 8),
    (b'Z', 0xfd, 8),
    (b'!', 0x3f8, 10),
    (b'"', 0x3f9, 10),
    (b'(', 0x3fa, 10),
    (b')', 0x3fb, 10),
    (b'?', 0x3fc, 10),
    (b'\'', 0x7fa, 11),
    (b'+', 0x7fb, 11),
    (b'|', 0x7fc, 11),
    (b'#', 0xffa, 12),
    (b'>', 0xffb, 12),
    (0, 0x1ff8, 13),
    (b'$', 0x1ff9, 13),
    (b'@', 0x1ffa, 13),
    (b'[', 0x1ffb, 13),
    (b']', 0x1ffc, 13),
    (b'~', 0x1ffd, 13),
    (b'^', 0x3ffc, 14),
    (b'}', 0x3ffd, 14),
    (b'<', 0x7ffc, 15),
    (b'`', 0x7ffd, 15),
    (b'{', 0x7ffe, 15),
    (b'\\', 0x7fff0, 19),
];

fn huffman_fast8_table() -> &'static [Option<(u8, u8)>; 256] {
    static TBL: std::sync::OnceLock<[Option<(u8, u8)>; 256]> = std::sync::OnceLock::new();
    TBL.get_or_init(|| {
        let mut t = [None; 256];
        for &(sym, code, len) in HUFFMAN_CODES {
            if len <= 8 {
                let shift = 8 - len;
                let base = (code << shift) as usize;
                let span = 1usize << shift;
                for slot in &mut t[base..base + span] {
                    *slot = Some((sym, len));
                }
            }
        }
        t
    })
}

pub(crate) fn decode_hpack_huffman(input: &[u8]) -> Option<Vec<u8>> {
    const MAX_HUFFMAN_OUT: usize = 8192;
    let fast8 = huffman_fast8_table();
    let (mut out, mut acc, mut bits) = (
        Vec::with_capacity((input.len() * 2).min(MAX_HUFFMAN_OUT)),
        0u64,
        0u8,
    );
    for &byte in input {
        acc = (acc << 8) | byte as u64;
        bits += 8;
        while bits >= 5 {
            let matched = if bits >= 8 {
                let idx = ((acc >> (bits - 8)) & 0xff) as usize;
                fast8[idx]
            } else {
                let idx = ((acc << (8 - bits)) & 0xff) as usize;
                fast8[idx].filter(|&(_, len)| len <= bits)
            }
            .or_else(|| {
                for &(sym, code, len) in HUFFMAN_CODES {
                    if len > 8 && bits >= len {
                        let top = ((acc >> (bits - len)) & ((1u64 << len) - 1)) as u32;
                        if top == code {
                            return Some((sym, len));
                        }
                    }
                }
                None
            });
            if let Some((sym, len)) = matched {
                if out.len() >= MAX_HUFFMAN_OUT {
                    return None;
                }
                out.push(sym);
                bits -= len;
                acc &= (1u64 << bits) - 1;
            } else {
                break;
            }
        }
    }
    if bits > 7 || (bits > 0 && acc != (1u64 << bits) - 1) {
        return None;
    }
    Some(out)
}

fn read_qpack_str(buf: &[u8], pos: &mut usize, bits: u8) -> Option<String> {
    let h = (*buf.get(*pos)? & (1u8 << bits)) != 0;
    let len = read_qpack_int(buf, pos, bits)?;
    let end = pos.checked_add(len)?;
    let raw = buf.get(*pos..end)?;
    *pos = end;
    let bytes = if h {
        decode_hpack_huffman(raw)?
    } else {
        raw.to_vec()
    };
    String::from_utf8(bytes).ok()
}

fn static_qpack_name(idx: usize) -> Option<&'static str> {
    match idx {
        0 => Some(":authority"),
        1 => Some(":path"),
        5 => Some("cookie"),
        15..=21 => Some(":method"),
        22 | 23 => Some(":scheme"),
        24..=28 | 63..=71 => Some(":status"),
        84 => Some("authorization"),
        95 => Some("user-agent"),
        _ => None,
    }
}

fn static_qpack_pair(idx: usize) -> Option<(&'static str, &'static str)> {
    match idx {
        1 => Some((":path", "/")),
        17 => Some((":method", "GET")),
        18 => Some((":method", "HEAD")),
        20 => Some((":method", "POST")),
        22 => Some((":scheme", "http")),
        23 => Some((":scheme", "https")),
        24 => Some((":status", "103")),
        25 => Some((":status", "200")),
        26 => Some((":status", "304")),
        27 => Some((":status", "404")),
        28 => Some((":status", "503")),
        63 => Some((":status", "100")),
        64 => Some((":status", "204")),
        65 => Some((":status", "206")),
        66 => Some((":status", "302")),
        67 => Some((":status", "400")),
        68 => Some((":status", "403")),
        69 => Some((":status", "421")),
        70 => Some((":status", "425")),
        71 => Some((":status", "500")),
        _ => None,
    }
}

pub fn encode_h3_headers_frame(prefix: &[u8], headers: &[(&str, &str)]) -> BytesMut {
    let mut qp = BytesMut::with_capacity(256);
    qp.put_slice(prefix);
    for &(k, v) in headers {
        put_qpack_int(3, 0x20, k.len(), &mut qp);
        qp.put_slice(k.as_bytes());
        put_qpack_int(7, 0, v.len(), &mut qp);
        qp.put_slice(v.as_bytes());
    }
    let mut frame = BytesMut::with_capacity(16 + qp.len());
    write_quic_varint(1, &mut frame);
    write_quic_varint(qp.len() as u64, &mut frame);
    frame.put_slice(&qp);
    frame
}

pub fn encode_h3_response_headers(status: &str, headers: &[(&str, &str)]) -> BytesMut {
    let mut all = Vec::with_capacity(1 + headers.len());
    all.push((":status", status));
    all.extend_from_slice(headers);
    encode_h3_headers_frame(&[0, 0], &all)
}

pub fn encode_h3_data_frame(body: &[u8]) -> BytesMut {
    let mut frame = BytesMut::with_capacity(16 + body.len());
    write_quic_varint(0, &mut frame);
    write_quic_varint(body.len() as u64, &mut frame);
    frame.put_slice(body);
    frame
}

fn insert_h3_hdr(map: &mut HashMap<String, String>, key: String, val: String) {
    if key == "cookie" {
        map.entry(key)
            .and_modify(|cur| {
                if !cur.is_empty() {
                    cur.push_str("; ");
                }
                cur.push_str(&val);
            })
            .or_insert(val);
    } else {
        map.insert(key, val);
    }
}

pub fn decode_h3_headers(qp: &[u8]) -> HashMap<String, String> {
    const MAX_H3_HEADERS: usize = 64;
    let mut map = HashMap::new();
    let mut pos = 0usize;
    if read_qpack_int(qp, &mut pos, 8).is_none() || read_qpack_int(qp, &mut pos, 7).is_none() {
        return map;
    }
    let mut count = 0usize;
    while pos < qp.len() && count < MAX_H3_HEADERS {
        count += 1;
        let b = qp[pos];
        if (b & 0x80) != 0 {
            let is_static = (b & 0x40) != 0;
            let Some(idx) = read_qpack_int(qp, &mut pos, 6) else {
                break;
            };
            if is_static {
                if let Some((k, v)) = static_qpack_pair(idx) {
                    insert_h3_hdr(&mut map, k.to_string(), v.to_string());
                }
            }
        } else if (b & 0xc0) == 0x40 {
            let is_static = (b & 0x10) != 0;
            let Some(idx) = read_qpack_int(qp, &mut pos, 4) else {
                break;
            };
            let Some(val) = read_qpack_str(qp, &mut pos, 7) else {
                break;
            };
            if is_static {
                if let Some(k) = static_qpack_name(idx) {
                    insert_h3_hdr(&mut map, k.to_string(), val);
                }
            }
        } else if (b & 0xe0) == 0x20 {
            let Some(name) = read_qpack_str(qp, &mut pos, 3) else {
                break;
            };
            let Some(val) = read_qpack_str(qp, &mut pos, 7) else {
                break;
            };
            insert_h3_hdr(&mut map, name.to_ascii_lowercase(), val);
        } else if (b & 0xf0) == 0x10 {
            if read_qpack_int(qp, &mut pos, 4).is_none() {
                break;
            }
        } else if read_qpack_int(qp, &mut pos, 3).is_none()
            || read_qpack_str(qp, &mut pos, 7).is_none()
        {
            break;
        }
    }
    map
}

pub async fn read_h3_headers_raw<R: AsyncRead + Unpin>(r: &mut R, lbl: &str) -> Result<Vec<u8>> {
    for _ in 0..8 {
        let ft = read_quic_varint_async(r).await?;
        let fl = read_quic_varint_async(r).await? as usize;
        if fl > 16_384 {
            bail!("{lbl} H3 frame > 16KiB");
        }
        let mut body = vec![0u8; fl];
        if fl > 0 {
            r.read_exact(&mut body).await?;
        }
        if ft == 1 {
            return Ok(body);
        }
    }
    bail!("{lbl} H3 missing HEADERS")
}

pub async fn read_h3_headers_map<R: AsyncRead + Unpin>(
    r: &mut R,
    lbl: &str,
) -> Result<HashMap<String, String>> {
    Ok(decode_h3_headers(&read_h3_headers_raw(r, lbl).await?))
}
