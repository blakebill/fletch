use crate::dns::fakeip::{rhash_step, H_SEED};
use anyhow::{bail, Result};
use hickory_proto::op::{
    Message, MessageType, OpCode, Query,
    ResponseCode::{self as RC, *},
};
use hickory_proto::rr::{
    rdata::{A, AAAA},
    Name, RData, Record, RecordType as RT,
};
use std::mem::MaybeUninit;
use std::net::{
    IpAddr::{self, V4, V6},
    Ipv4Addr,
};
use std::str::FromStr;

use super::config_view::norm_dom;

#[inline]
pub(super) fn is_trunc(b: &[u8]) -> bool {
    b.len() >= 3 && (b[2] & 0x02) != 0
}
#[inline]
pub(super) fn min_ttl(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    a.into_iter().chain(b).min()
}
#[inline(always)]
pub(super) fn parse_wire_q1<'b>(
    req: &[u8],
    nb: &'b mut [MaybeUninit<u8>; 256],
) -> Option<(usize, u16, u16, &'b str, u64, bool)> {
    if req.len() < 17 {
        return None;
    }
    let be = |o: usize| u16::from_be_bytes([req[o], req[o + 1]]);
    let (fl, ar) = (be(2), be(10));
    if (fl & 0xFA0F) != 0 || be(4) != 1 || be(6) != 0 || be(8) != 0 || ar > 1 {
        return None;
    }
    let (mut nlen, mut pos, mut ascii_or, mut has_colon, mut h) =
        (0usize, 12usize, 0u8, false, H_SEED);
    loop {
        let len = *req.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || len > 63 || pos + len > req.len() {
            return None;
        }
        let add = (nlen > 0) as usize;
        if nlen + add + len > 253 {
            return None;
        }
        if add != 0 {
            nb[nlen].write(b'.');
            h = rhash_step(h, b'.');
            nlen += 1;
        }
        for (&b, slot) in req[pos..pos + len].iter().zip(&mut nb[nlen..nlen + len]) {
            if b == b'.' {
                return None;
            }
            let lo = b.to_ascii_lowercase();
            ascii_or |= lo;
            has_colon |= b == b':';
            h = rhash_step(h, lo);
            slot.write(lo);
        }
        nlen += len;
        pos += len;
    }
    if nlen == 0 || pos + 4 > req.len() {
        return None;
    }
    let (qt, qc) = (be(pos), be(pos + 2));
    if qc != 1 || !matches!(qt, 1 | 28 | 64 | 65) {
        return None;
    }
    let q_end = pos + 4;
    if ar == 0 {
        if req.len() != q_end {
            return None;
        }
    } else if req.len() < q_end + 11
        || req[q_end] != 0
        || be(q_end + 1) != 41
        || req[q_end + 6] != 0
        || q_end + 11 + (be(q_end + 9) as usize) != req.len()
    {
        return None;
    }
    let bs = unsafe { std::slice::from_raw_parts(nb.as_ptr().cast::<u8>(), nlen) };
    let qn = if ascii_or < 0x80 {
        unsafe { std::str::from_utf8_unchecked(bs) }
    } else {
        std::str::from_utf8(bs).ok()?
    };
    Some((q_end, fl & 0x0110, qt, qn, h ^ (h >> 32), has_colon))
}
#[inline(always)]
pub(super) fn write_fast_single_v4(
    req: &[u8],
    q_end: usize,
    rd: u16,
    ttl: u32,
    ip: Ipv4Addr,
    out: &mut [u8],
) -> Option<usize> {
    let total = q_end + 16;
    if out.len() < total {
        return None;
    }
    out[..q_end].copy_from_slice(&req[..q_end]);
    let fl = (0x8080u16 | rd).to_be_bytes();
    out[2..12].copy_from_slice(&[fl[0], fl[1], 0, 1, 0, 1, 0, 0, 0, 0]);
    let (t, a) = (ttl.to_be_bytes(), ip.octets());
    out[q_end..total].copy_from_slice(&[
        0xC0, 0x0C, 0, 1, 0, 1, t[0], t[1], t[2], t[3], 0, 4, a[0], a[1], a[2], a[3],
    ]);
    Some(total)
}
pub(super) fn write_fast_resp(
    req: &[u8],
    (qe, rd, rc, qt, ttl): (usize, u16, u8, u16, u32),
    ips: &[IpAddr],
    out: &mut [u8],
) -> Option<usize> {
    if out.len() < qe {
        return None;
    }
    out[..qe].copy_from_slice(&req[..qe]);
    let fl = (0x8080u16 | rd | (rc as u16 & 0xF)).to_be_bytes();
    out[2..12].copy_from_slice(&[fl[0], fl[1], 0, 1, 0, 0, 0, 0, 0, 0]);
    let (mut off, mut an, t, qb) = (qe, 0u16, ttl.to_be_bytes(), qt.to_be_bytes());
    for &ip in ips {
        let (v4, v6);
        let rd: &[u8] = match (qt, ip) {
            (1, V4(a)) => {
                v4 = a.octets();
                &v4
            }
            (28, V6(a)) => {
                v6 = a.octets();
                &v6
            }
            _ => continue,
        };
        if off + 12 + rd.len() > out.len() {
            return None;
        }
        an = an.checked_add(1)?;
        let h = [
            0xC0,
            0x0C,
            qb[0],
            qb[1],
            0,
            1,
            t[0],
            t[1],
            t[2],
            t[3],
            0,
            rd.len() as u8,
        ];
        out[off..off + 12].copy_from_slice(&h);
        out[off + 12..off + 12 + rd.len()].copy_from_slice(rd);
        off += 12 + rd.len();
    }
    out[6..8].copy_from_slice(&an.to_be_bytes());
    Some(off)
}
pub(super) fn reply_msg(
    req: &Message,
    q: Option<&Query>,
    rc: RC,
    ttl: u32,
    ips: &[IpAddr],
) -> Result<Vec<u8>> {
    let mut r = Message::new();
    r.set_id(req.id())
        .set_message_type(MessageType::Response)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(req.recursion_desired())
        .set_recursion_available(true)
        .set_response_code(rc);
    if let Some(q) = q {
        r.add_query(q.clone());
        for &ip in ips {
            let rd = match (q.query_type(), ip) {
                (RT::A, V4(a)) => RData::A(A(a)),
                (RT::AAAA, V6(a)) => RData::AAAA(AAAA(a)),
                _ => continue,
            };
            r.add_answer(Record::from_rdata(q.name().clone(), ttl, rd));
        }
    }
    Ok(r.to_vec()?)
}
pub(super) fn build_query(host: &str, rt: RT) -> Result<Vec<u8>> {
    let mut m = Message::new();
    m.set_id(rand::random::<u16>())
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true);
    let fqdn = if host.ends_with('.') {
        host.to_string()
    } else {
        format!("{host}.")
    };
    m.add_query(Query::query(Name::from_str(&fqdn)?, rt));
    Ok(m.to_vec()?)
}
pub(super) type WireReqHead<'a> = (u16, Option<(&'a [u8], RT)>);
pub(super) fn parse_wire_req_head(req_b: &[u8]) -> Option<WireReqHead<'_>> {
    if req_b.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([req_b[0], req_b[1]]);
    let qd = u16::from_be_bytes([req_b[4], req_b[5]]);
    if qd == 0 {
        return Some((id, None));
    }
    let mut pos = 12usize;
    loop {
        let len = *req_b.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || pos + len > req_b.len() {
            return None;
        }
        pos += len;
    }
    if pos + 4 > req_b.len() {
        return None;
    }
    let qt = RT::from(u16::from_be_bytes([req_b[pos], req_b[pos + 1]]));
    Some((id, Some((&req_b[12..pos], qt))))
}
pub(super) fn wire_qname_eq(mut wire: &[u8], name: &Name) -> bool {
    let mut it = name.iter();
    loop {
        let Some(&len_b) = wire.first() else {
            return false;
        };
        let len = len_b as usize;
        wire = &wire[1..];
        if len == 0 {
            return it.next().is_none();
        }
        if wire.len() < len {
            return false;
        }
        let Some(lbl) = it.next() else {
            return false;
        };
        if !wire[..len].eq_ignore_ascii_case(lbl) {
            return false;
        }
        wire = &wire[len..];
    }
}
pub(super) fn validate_resp_head(
    req_id: u16,
    q_opt: Option<(&[u8], RT)>,
    resp_b: &[u8],
) -> Result<Message> {
    let resp = Message::from_vec(resp_b)?;
    if resp.message_type() != MessageType::Response {
        bail!("DNS upstream QR=0");
    }
    if resp.id() != req_id {
        bail!("DNS ID mismatch");
    }
    let Some((wire_qname, req_qt)) = q_opt else {
        return Ok(resp);
    };
    let Some(aq) = resp.queries().first() else {
        if resp.response_code() == NoError && !resp.answers().is_empty() {
            bail!("DNS no question");
        }
        return Ok(resp);
    };
    if aq.query_type() != req_qt {
        bail!("DNS qtype mismatch");
    }
    if !wire_qname_eq(wire_qname, aq.name()) {
        bail!("DNS qname mismatch");
    }
    Ok(resp)
}
pub(super) fn validate_resp(req_b: &[u8], resp_b: &[u8]) -> Result<Message> {
    if let Some((req_id, q_opt)) = parse_wire_req_head(req_b) {
        return validate_resp_head(req_id, q_opt, resp_b);
    }
    let resp = Message::from_vec(resp_b)?;
    if resp.message_type() != MessageType::Response {
        bail!("DNS upstream QR=0");
    }
    let Ok(req) = Message::from_vec(req_b) else {
        return Ok(resp);
    };
    if resp.id() != req.id() {
        bail!("DNS ID mismatch");
    }
    let Some(rq) = req.queries().first() else {
        return Ok(resp);
    };
    let Some(aq) = resp.queries().first() else {
        if resp.response_code() == NoError && !resp.answers().is_empty() {
            bail!("DNS no question");
        }
        return Ok(resp);
    };
    if aq.query_type() != rq.query_type() {
        bail!("DNS qtype mismatch");
    }
    let (rn, an) = (rq.name().to_utf8(), aq.name().to_utf8());
    if !rn
        .trim_end_matches('.')
        .eq_ignore_ascii_case(an.trim_end_matches('.'))
    {
        bail!("DNS qname mismatch");
    }
    Ok(resp)
}
pub(super) fn extract_soa_ttl(msg: &Message) -> Option<u32> {
    let mut t = None;
    for rec in msg.name_servers() {
        if let Some(RData::SOA(soa)) = rec.data() {
            t = min_ttl(t, Some(rec.ttl().min(soa.minimum())));
        }
    }
    t
}
pub(super) fn extract_ips(msg: &Message, flt: Option<RT>, out: &mut Vec<IpAddr>) -> Option<u32> {
    let mut t = None;
    for rec in msg.answers() {
        let ip = match (flt, rec.data()) {
            (None | Some(RT::A), Some(RData::A(a))) => V4(a.0),
            (None | Some(RT::AAAA), Some(RData::AAAA(a))) => V6(a.0),
            _ => continue,
        };
        t = min_ttl(t, Some(rec.ttl()));
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    t
}
pub(super) fn extract_cname(msg: &Message, host: &str) -> Option<(String, Option<u32>)> {
    if !msg
        .answers()
        .iter()
        .any(|rec| matches!(rec.data(), Some(RData::CNAME(_))))
    {
        return None;
    }
    let (mut cur, mut seen, mut t, mut ok) = (norm_dom(host), vec![norm_dom(host)], None, false);
    for _ in 0..8 {
        let Some((tgt, ttl)) = msg.answers().iter().find_map(|rec| match rec.data() {
            Some(RData::CNAME(cn)) if norm_dom(&rec.name().to_utf8()) == cur => {
                let s = norm_dom(&cn.0.to_utf8());
                (!s.is_empty() && !seen.contains(&s)).then_some((s, rec.ttl()))
            }
            _ => None,
        }) else {
            break;
        };
        ok = true;
        t = min_ttl(t, Some(ttl));
        seen.push(tgt.clone());
        cur = tgt;
    }
    ok.then_some((cur, t))
}
