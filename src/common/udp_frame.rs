use crate::common::TargetAddr;
use anyhow::{bail, Result};
use bytes::{BufMut, BytesMut};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

pub const UDP_STREAM_READ_CHUNK: usize = 16 * 1024;
pub const UDP_STREAM_WRITE_BATCH_PKTS: usize = 16;
pub const UDP_STREAM_WRITE_BATCH_BYTES: usize = 32 * 1024;
pub const UDP_STREAM_WRITER_QUEUE_CAP: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUdpFrame {
    pub addr: Option<TargetAddr>,
    pub payload_range: (usize, usize),
    pub total: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FrameParse {
    Incomplete,
    Complete(ParsedUdpFrame),
    Malformed(&'static str),
}

pub fn parse_trojan_udp_frame(buf: &[u8]) -> FrameParse {
    if buf.is_empty() {
        return FrameParse::Incomplete;
    }
    let (addr, addr_len) = match buf[0] {
        1 => {
            if buf.len() < 7 {
                return FrameParse::Incomplete;
            }
            let ip = Ipv4Addr::from(<[u8; 4]>::try_from(&buf[1..5]).unwrap());
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            (TargetAddr::Ip(SocketAddr::from((ip, port))), 7)
        }
        4 => {
            if buf.len() < 19 {
                return FrameParse::Incomplete;
            }
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&buf[1..17]).unwrap());
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            (TargetAddr::Ip(SocketAddr::from((ip, port))), 19)
        }
        3 => {
            if buf.len() < 2 {
                return FrameParse::Incomplete;
            }
            let dlen = buf[1] as usize;
            if dlen == 0 {
                return FrameParse::Malformed("empty Trojan SOCKS5 domain");
            }
            let addr_len = 2 + dlen + 2;
            if buf.len() < addr_len {
                return FrameParse::Incomplete;
            }
            let Ok(host) = std::str::from_utf8(&buf[2..2 + dlen]) else {
                return FrameParse::Malformed("invalid UTF-8 Trojan SOCKS5 domain");
            };
            if host.trim().is_empty() {
                return FrameParse::Malformed("empty Trojan SOCKS5 domain");
            }
            let port = u16::from_be_bytes([buf[2 + dlen], buf[3 + dlen]]);
            (TargetAddr::Domain(host.to_string(), port), addr_len)
        }
        _ => return FrameParse::Malformed("invalid Trojan SOCKS5 address type"),
    };
    if buf.len() < addr_len + 4 {
        return FrameParse::Incomplete;
    }
    if buf[addr_len + 2] != 0x0d || buf[addr_len + 3] != 0x0a {
        return FrameParse::Malformed("invalid Trojan UDP CRLF");
    }
    let payload_len = u16::from_be_bytes([buf[addr_len], buf[addr_len + 1]]) as usize;
    let payload_start = addr_len + 4;
    let total = payload_start + payload_len;
    if buf.len() < total {
        return FrameParse::Incomplete;
    }
    FrameParse::Complete(ParsedUdpFrame {
        addr: Some(addr),
        payload_range: (payload_start, total),
        total,
    })
}

pub fn parse_vless_udp_frame(buf: &[u8]) -> FrameParse {
    if buf.len() < 2 {
        return FrameParse::Incomplete;
    }
    let payload_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    let total = 2 + payload_len;
    if buf.len() < total {
        return FrameParse::Incomplete;
    }
    FrameParse::Complete(ParsedUdpFrame {
        addr: None,
        payload_range: (2, total),
        total,
    })
}

pub fn parse_anytls_uot_frame(buf: &[u8], with_addr: bool) -> FrameParse {
    if !with_addr {
        return parse_vless_udp_frame(buf);
    }
    if buf.is_empty() {
        return FrameParse::Incomplete;
    }
    let (addr, addr_len) = match buf[0] {
        0 => {
            if buf.len() < 7 {
                return FrameParse::Incomplete;
            }
            let ip = Ipv4Addr::from(<[u8; 4]>::try_from(&buf[1..5]).unwrap());
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            (TargetAddr::Ip(SocketAddr::from((ip, port))), 7)
        }
        1 => {
            if buf.len() < 19 {
                return FrameParse::Incomplete;
            }
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&buf[1..17]).unwrap());
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            (TargetAddr::Ip(SocketAddr::from((ip, port))), 19)
        }
        2 => {
            if buf.len() < 2 {
                return FrameParse::Incomplete;
            }
            let dlen = buf[1] as usize;
            let addr_len = 2 + dlen + 2;
            if buf.len() < addr_len {
                return FrameParse::Incomplete;
            }
            let Ok(host) = std::str::from_utf8(&buf[2..2 + dlen]) else {
                return FrameParse::Malformed("invalid UTF-8 UoT domain");
            };
            let port = u16::from_be_bytes([buf[2 + dlen], buf[3 + dlen]]);
            (TargetAddr::Domain(host.to_string(), port), addr_len)
        }
        _ => return FrameParse::Malformed("unsupported UoT address type"),
    };
    if buf.len() < addr_len + 2 {
        return FrameParse::Incomplete;
    }
    let payload_len = u16::from_be_bytes([buf[addr_len], buf[addr_len + 1]]) as usize;
    let payload_start = addr_len + 2;
    let total = payload_start + payload_len;
    if buf.len() < total {
        return FrameParse::Incomplete;
    }
    FrameParse::Complete(ParsedUdpFrame {
        addr: Some(addr),
        payload_range: (payload_start, total),
        total,
    })
}

fn write_uot_addr_buf(target: &TargetAddr, out: &mut BytesMut) -> Result<()> {
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            out.put_u8(0);
            out.put_slice(&v4.ip().octets());
            out.put_u16(v4.port());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            out.put_u8(1);
            out.put_slice(&v6.ip().octets());
            out.put_u16(v6.port());
        }
        TargetAddr::Domain(h, p) => {
            if h.len() > 255 {
                bail!("UoT domain > 255B");
            }
            out.put_slice(&[2, h.len() as u8]);
            out.put_slice(h.as_bytes());
            out.put_u16(*p);
        }
    }
    Ok(())
}

pub fn encode_trojan_udp_frame(
    dst: &mut BytesMut,
    addr: &TargetAddr,
    payload: &[u8],
) -> Result<()> {
    if payload.len() > u16::MAX as usize {
        bail!("framed UDP > 65535B");
    }
    let prev = dst.len();
    dst.reserve(24 + payload.len());
    if let Err(e) = addr.write_socks5(dst) {
        dst.truncate(prev);
        return Err(e);
    }
    dst.put_u16(payload.len() as u16);
    dst.put_u16(0x0d0a);
    dst.put_slice(payload);
    Ok(())
}

pub fn encode_vless_udp_frame(dst: &mut BytesMut, payload: &[u8]) -> Result<()> {
    if payload.len() > u16::MAX as usize {
        bail!("framed UDP > 65535B");
    }
    dst.reserve(2 + payload.len());
    dst.put_u16(payload.len() as u16);
    dst.put_slice(payload);
    Ok(())
}

pub fn encode_anytls_uot_frame(
    dst: &mut BytesMut,
    addr: Option<&TargetAddr>,
    payload: &[u8],
) -> Result<()> {
    if payload.len() > u16::MAX as usize {
        bail!("framed UDP > 65535B");
    }
    let prev = dst.len();
    dst.reserve(if addr.is_some() { 22 } else { 2 } + payload.len());
    if let Some(a) = addr {
        if let Err(e) = write_uot_addr_buf(a, dst) {
            dst.truncate(prev);
            return Err(e);
        }
    }
    dst.put_u16(payload.len() as u16);
    dst.put_slice(payload);
    Ok(())
}
