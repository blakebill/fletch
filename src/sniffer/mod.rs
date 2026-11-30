use crate::config::SnifferConfig;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use ipnet::IpNet;
use sha2::Sha256;
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn parse_list(specs: &[String]) -> Vec<Self> {
        let mut out = Vec::new();
        for s in specs {
            for part in s.split(&[',', '/'][..]) {
                let p = part.trim();
                if p.is_empty() {
                    continue;
                }
                if let Some((a, b)) = p.split_once('-') {
                    if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                        out.push(Self {
                            start: start.min(end),
                            end: start.max(end),
                        });
                    }
                } else if let Ok(v) = p.parse::<u16>() {
                    out.push(Self { start: v, end: v });
                }
            }
        }
        out
    }

    pub fn contains(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

pub struct Sniffer {
    pub enabled: bool,
    pub force_dns_mapping: bool,
    pub parse_pure_ip: bool,
    pub override_destination: bool,
    http_ports: Vec<PortRange>,
    http_override: bool,
    tls_ports: Vec<PortRange>,
    tls_override: bool,
    quic_ports: Vec<PortRange>,
    quic_override: bool,
    skip_domains: Vec<String>,
    skip_dst_cidrs: Vec<IpNet>,
}

impl Sniffer {
    pub fn from_config(cfg: &SnifferConfig) -> Self {
        let mut http_ports = Vec::new();
        let mut http_override = cfg.override_destination;
        let mut tls_ports = Vec::new();
        let mut tls_override = cfg.override_destination;
        let mut quic_ports = Vec::new();
        let mut quic_override = cfg.override_destination;

        for (k, v) in &cfg.sniff {
            match k.trim().to_ascii_uppercase().as_str() {
                "HTTP" => {
                    http_ports = PortRange::parse_list(&v.ports);
                    if let Some(ov) = v.override_destination {
                        http_override = ov;
                    }
                }
                "TLS" => {
                    tls_ports = PortRange::parse_list(&v.ports);
                    if let Some(ov) = v.override_destination {
                        tls_override = ov;
                    }
                }
                "QUIC" => {
                    quic_ports = PortRange::parse_list(&v.ports);
                    if let Some(ov) = v.override_destination {
                        quic_override = ov;
                    }
                }
                _ => {}
            }
        }

        let skip_dst_cidrs = cfg
            .skip_dst_address
            .iter()
            .filter_map(|s| s.trim().parse::<IpNet>().ok())
            .collect();

        Self {
            enabled: cfg.enable,
            force_dns_mapping: cfg.force_dns_mapping,
            parse_pure_ip: cfg.parse_pure_ip,
            override_destination: cfg.override_destination,
            http_ports,
            http_override,
            tls_ports,
            tls_override,
            quic_ports,
            quic_override,
            skip_domains: cfg.skip_domain.iter().map(|s| s.trim().to_ascii_lowercase()).collect(),
            skip_dst_cidrs,
        }
    }

    pub fn should_skip_ip(&self, ip: IpAddr) -> bool {
        self.skip_dst_cidrs.iter().any(|c| c.contains(&ip))
    }

    pub fn should_skip_domain(&self, domain: &str) -> bool {
        let d = domain.trim().to_ascii_lowercase();
        for pat in &self.skip_domains {
            if let Some(suffix) = pat.strip_prefix("+.") {
                if d == suffix || d.ends_with(&format!(".{suffix}")) {
                    return true;
                }
            } else if let Some(suffix) = pat.strip_prefix("*.") {
                if let Some(prefix) = d.strip_suffix(&format!(".{suffix}")) {
                    if !prefix.contains('.') {
                        return true;
                    }
                }
            } else if d == *pat {
                return true;
            }
        }
        false
    }

    pub fn should_sniff_tcp_port(&self, port: u16) -> bool {
        if !self.enabled {
            return false;
        }
        self.tls_ports.iter().any(|r| r.contains(port))
            || self.http_ports.iter().any(|r| r.contains(port))
    }

    pub fn should_sniff_quic_port(&self, port: u16) -> bool {
        self.enabled && self.quic_ports.iter().any(|r| r.contains(port))
    }

    pub fn sniff_tcp(&self, port: u16, data: &[u8]) -> Option<(String, bool)> {
        if !self.enabled || data.is_empty() {
            return None;
        }
        if self.tls_ports.iter().any(|r| r.contains(port)) {
            if let Some(sni) = sniff_tls_sni(data) {
                if !self.should_skip_domain(&sni) {
                    return Some((sni, self.tls_override));
                }
            }
        }
        if self.http_ports.iter().any(|r| r.contains(port)) {
            if let Some(host) = sniff_http_host(data) {
                if !self.should_skip_domain(&host) {
                    return Some((host, self.http_override));
                }
            }
        }
        None
    }

    pub fn sniff_quic(&self, port: u16, data: &[u8]) -> Option<(String, bool)> {
        if !self.should_sniff_quic_port(port) {
            return None;
        }
        if let Some(sni) = sniff_quic_sni(data) {
            if !self.should_skip_domain(&sni) {
                return Some((sni, self.quic_override));
            }
        }
        None
    }
}

pub fn sniff_http_host(data: &[u8]) -> Option<String> {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
        b"TRACE ",
    ];
    if !METHODS.iter().any(|m| data.starts_with(m)) {
        return None;
    }
    let text = std::str::from_utf8(data).ok()?;
    for line in text.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let raw = v.trim();
                let host = if let Some(rest) = raw.strip_prefix('[') {
                    rest.split(']').next().unwrap_or("")
                } else {
                    raw.split(':').next().unwrap_or("")
                };
                if !host.is_empty() && host.parse::<IpAddr>().is_err() {
                    return Some(host.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

pub fn sniff_tls_sni(data: &[u8]) -> Option<String> {
    if data.len() < 5 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let payload = &data[5..data.len().min(5 + rec_len)];
    sniff_tls_handshake_sni(payload)
}

pub fn sniff_tls_handshake_sni(handshake: &[u8]) -> Option<String> {
    if handshake.len() < 4 || handshake[0] != 0x01 {
        return None;
    }
    let hs_len =
        ((handshake[1] as usize) << 16) | ((handshake[2] as usize) << 8) | (handshake[3] as usize);
    let body = &handshake[4..handshake.len().min(4 + hs_len)];
    // ClientVersion(2) + Random(32)
    let mut pos = 34;
    if body.len() <= pos {
        return None;
    }
    // SessionID
    let sid_len = body[pos] as usize;
    pos += 1 + sid_len;
    if body.len() < pos + 2 {
        return None;
    }
    // CipherSuites
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if body.len() < pos + 1 {
        return None;
    }
    // CompressionMethods
    let comp_len = body[pos] as usize;
    pos += 1 + comp_len;
    if body.len() < pos + 2 {
        return None;
    }
    // Extensions
    let ext_total_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let ext_end = body.len().min(pos + ext_total_len);
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let ext_data = &body[pos..pos + ext_len];
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            let mut ep = 2;
            let end = ext_data.len().min(2 + list_len);
            while ep + 3 <= end {
                let name_type = ext_data[ep];
                let name_len = u16::from_be_bytes([ext_data[ep + 1], ext_data[ep + 2]]) as usize;
                ep += 3;
                if ep + name_len > end {
                    break;
                }
                if name_type == 0x00 {
                    if let Ok(s) = std::str::from_utf8(&ext_data[ep..ep + name_len]) {
                        if !s.is_empty() && s.parse::<IpAddr>().is_err() {
                            return Some(s.to_ascii_lowercase());
                        }
                    }
                }
                ep += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

fn read_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return None;
    }
    let mut val = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | (b as u64);
    }
    Some((val, len))
}

fn hkdf_expand_label(prk: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]) -> Option<()> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    prk.expand(&info, out).ok()
}

/// Sniff TLS SNI from an RFC 9001 QUIC v1 / RFC 9369 QUIC v2 Initial UDP packet.
pub fn sniff_quic_sni(packet: &[u8]) -> Option<String> {
    if packet.len() < 16 {
        return None;
    }
    let first = packet[0];
    // Long header bit (0x80) and Fixed bit (0x40)
    if (first & 0xC0) != 0xC0 {
        return None;
    }
    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    let (salt, is_v2) = match version {
        0x0000_0001 => (
            [
                0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4,
                0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
            ],
            false,
        ),
        0x6b33_43cf => (
            [
                0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e,
                0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
            ],
            true,
        ),
        _ => return None,
    };
    let pkt_type = (first & 0x30) >> 4;
    if (!is_v2 && pkt_type != 0x00) || (is_v2 && pkt_type != 0x01) {
        return None;
    }

    let mut pos = 5usize;
    let dcid_len = *packet.get(pos)? as usize;
    pos = pos.checked_add(1)?;
    let dcid_end = pos.checked_add(dcid_len)?;
    let dcid = packet.get(pos..dcid_end)?;
    pos = dcid_end;

    let scid_len = *packet.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(scid_len)?;
    if pos >= packet.len() {
        return None;
    }

    let (token_len, n) = read_quic_varint(&packet[pos..])?;
    let token_len_usize = usize::try_from(token_len).ok()?;
    pos = pos.checked_add(n)?.checked_add(token_len_usize)?;
    if pos >= packet.len() {
        return None;
    }

    let (payload_len, n) = read_quic_varint(&packet[pos..])?;
    let payload_len_usize = usize::try_from(payload_len).ok()?;
    pos = pos.checked_add(n)?;
    let pn_offset = pos;
    let pkt_end = match pn_offset.checked_add(payload_len_usize) {
        Some(end) => packet.len().min(end),
        None => packet.len(),
    };
    if pn_offset.checked_add(20).map(|e| e > pkt_end).unwrap_or(true) {
        return None;
    }

    // Derive client initial keys
    let initial_hkdf = Hkdf::<Sha256>::new(Some(&salt), dcid);
    let mut client_secret = [0u8; 32];
    hkdf_expand_label(&initial_hkdf, b"client in", &mut client_secret)?;
    let secret_hkdf = Hkdf::<Sha256>::from_prk(&client_secret).ok()?;

    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(
        &secret_hkdf,
        if is_v2 { b"quicv2 key" } else { b"quic key" },
        &mut key,
    )?;
    hkdf_expand_label(
        &secret_hkdf,
        if is_v2 { b"quicv2 iv" } else { b"quic iv" },
        &mut iv,
    )?;
    hkdf_expand_label(
        &secret_hkdf,
        if is_v2 { b"quicv2 hp" } else { b"quic hp" },
        &mut hp,
    )?;

    // Header protection mask
    let sample_offset = pn_offset + 4;
    if sample_offset + 16 > pkt_end {
        return None;
    }
    let mut mask = aes::Block::from_slice(&packet[sample_offset..sample_offset + 16]).clone();
    let aes_hp = Aes128::new_from_slice(&hp).ok()?;
    aes_hp.encrypt_block(&mut mask);

    let unmasked_first = first ^ (mask[0] & 0x0f);
    let pn_len = ((unmasked_first & 0x03) as usize) + 1;
    if pn_offset + pn_len + 16 > pkt_end {
        return None;
    }

    let mut aad = packet[..pn_offset + pn_len].to_vec();
    aad[0] = unmasked_first;
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        aad[pn_offset + i] ^= mask[1 + i];
        pn = (pn << 8) | (aad[pn_offset + i] as u64);
    }

    let mut nonce = iv;
    let pn_bytes = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_bytes[i];
    }

    let mut ciphertext = packet[pn_offset + pn_len..pkt_end].to_vec();
    let cipher = Aes128Gcm::new_from_slice(&key).ok()?;
    cipher
        .decrypt_in_place(Nonce::from_slice(&nonce), &aad, &mut ciphertext)
        .ok()?;

    // Extract CRYPTO frames (type 0x06) and reassemble contiguous stream starting at offset 0
    let mut fragments: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut fp = 0;
    while fp < ciphertext.len() {
        let frame_type = ciphertext[fp];
        fp += 1;
        match frame_type {
            0x00 | 0x01 => continue, // PADDING / PING
            0x06 => {
                let (off, n1) = read_quic_varint(&ciphertext[fp..])?;
                fp = fp.checked_add(n1)?;
                let (len, n2) = read_quic_varint(&ciphertext[fp..])?;
                fp = fp.checked_add(n2)?;
                let off_usize = usize::try_from(off).ok()?;
                let len_usize = usize::try_from(len).ok()?;
                let Some(end) = fp.checked_add(len_usize) else {
                    break;
                };
                if end > ciphertext.len() {
                    break;
                }
                fragments.push((off_usize, ciphertext[fp..end].to_vec()));
                fp = end;
            }
            _ => break,
        }
    }

    if fragments.is_empty() {
        return None;
    }
    fragments.sort_by_key(|(off, _)| *off);
    let mut assembled = Vec::new();
    for (off, data) in fragments {
        if off > assembled.len() {
            break;
        }
        let overlap = assembled.len() - off;
        if overlap < data.len() {
            assembled.extend_from_slice(&data[overlap..]);
        }
    }
    sniff_tls_handshake_sni(&assembled)
}
