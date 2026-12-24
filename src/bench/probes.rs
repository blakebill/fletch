use crate::{
    cli::FLETCH_VERSION,
    common::{stream::BoxedStream, Metadata, Network, TargetAddr},
    proxy::OutboundHandler,
    transport::tls::{connect_tls, TlsOptions},
};
use anyhow::{anyhow, bail, Context, Result};
use parking_lot::Mutex as SyncMutex;
use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Mutex,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use super::*;

#[derive(Clone)]
pub(super) struct ParsedHttpUrl {
    pub(super) https: bool,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) host_hdr: String,
    pub(super) path_query: String,
}

pub(super) fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl> {
    let u = url::Url::parse(raw.trim()).with_context(|| format!("invalid URL: {raw}"))?;
    let https = match u.scheme() {
        "https" => true,
        "http" => false,
        s => bail!("unsupported URL scheme '{s}' in {raw}"),
    };
    let host = u
        .host_str()
        .ok_or_else(|| anyhow!("missing host in URL: {raw}"))?
        .trim_matches(['[', ']'])
        .to_string();
    let default_port = if https { 443 } else { 80 };
    let port = u.port().unwrap_or(default_port);
    let host_hdr = if port == default_port {
        host.clone()
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let path_query = match u.query() {
        Some(q) => format!("{}?{q}", u.path()),
        None => u.path().to_string(),
    };
    Ok(ParsedHttpUrl {
        https,
        host,
        port,
        host_hdr,
        path_query,
    })
}

pub(super) async fn dial_http_stream(
    ob: &Arc<dyn OutboundHandler>,
    u: &ParsedHttpUrl,
    dial_timeout: Duration,
) -> Result<BoxedStream> {
    let target = match u.host.parse::<IpAddr>() {
        Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, u.port)),
        Err(_) => TargetAddr::Domain(u.host.clone(), u.port),
    };
    let meta = Metadata::from_target(Network::Tcp, "Bench", None, target);
    let dialed = timeout(dial_timeout, ob.dial_tcp(&meta))
        .await
        .map_err(|_| anyhow!("TCP dial timeout ({}s)", dial_timeout.as_secs()))??;
    if u.https {
        let opts = TlsOptions {
            sni: u.host.clone(),
            alpn: vec!["http/1.1".into()],
            skip_cert_verify: false,
        };
        let tls = connect_tls(dialed.stream, &opts, dial_timeout).await?;
        Ok(Box::new(tls))
    } else {
        Ok(dialed.stream)
    }
}

pub(super) struct HttpRespHead {
    pub(super) status: u16,
    pub(super) content_length: Option<usize>,
    pub(super) chunked: bool,
    pub(super) leftover: Vec<u8>,
}

pub(super) async fn read_http_head(
    s: &mut BoxedStream,
    io_timeout: Duration,
) -> Result<HttpRespHead> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if buf.len() > 32 * 1024 {
            bail!("HTTP response header exceeded 32 KiB");
        }
        let n = timeout(io_timeout, s.read(&mut tmp))
            .await
            .map_err(|_| anyhow!("HTTP header read timeout"))??;
        if n == 0 {
            bail!("unexpected EOF before HTTP response header");
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head_str = std::str::from_utf8(&buf[..header_end]).context("non-UTF8 HTTP header")?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| anyhow!("malformed HTTP status line: {status_line}"))?;
    let (mut content_length, mut chunked) = (None, false);
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("content-length") {
                content_length = vt.parse::<usize>().ok();
            } else if kt.eq_ignore_ascii_case("transfer-encoding")
                && vt.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    let leftover = buf[header_end + 4..].to_vec();
    Ok(HttpRespHead {
        status,
        content_length,
        chunked,
        leftover,
    })
}

pub(super) async fn http_ttfb_probe(
    ob: &Arc<dyn OutboundHandler>,
    u: &ParsedHttpUrl,
    probe_timeout: Duration,
) -> Result<u64> {
    let t0 = Instant::now();
    let mut s = dial_http_stream(ob, u, probe_timeout).await?;
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: fletch-bench/{FLETCH_VERSION}\r\nConnection: close\r\n\r\n",
        u.path_query, u.host_hdr
    );
    timeout(probe_timeout, s.write_all(req.as_bytes()))
        .await
        .map_err(|_| anyhow!("HTTP write timeout"))??;
    let _ = timeout(probe_timeout, s.flush()).await;
    let head = read_http_head(&mut s, probe_timeout).await?;
    let elapsed_us = t0.elapsed().as_micros() as u64;
    let _ = s.shutdown().await;
    if !(200..400).contains(&head.status) {
        bail!("unexpected HTTP status {}", head.status);
    }
    Ok(elapsed_us)
}

#[derive(Default)]
pub(super) struct Dl4Win {
    pub(super) first_active: Option<Instant>,
    pub(super) peak_active_at: Option<Instant>,
    pub(super) start: Option<(Instant, u64)>,
    pub(super) end: Option<(Instant, u64)>,
    pub(super) last_end: Option<Instant>,
}

#[doc(hidden)]
pub struct Dl4Meter {
    pub(super) expected: usize,
    pub(super) active: AtomicUsize,
    pub(super) total_bytes: AtomicU64,
    pub(super) start_latched: AtomicBool,
    pub(super) win: SyncMutex<Dl4Win>,
}

impl Dl4Meter {
    pub fn new(expected: usize) -> Self {
        Self {
            expected: expected.max(1),
            active: AtomicUsize::new(0),
            total_bytes: AtomicU64::new(0),
            start_latched: AtomicBool::new(false),
            win: SyncMutex::new(Dl4Win::default()),
        }
    }

    pub fn on_first_byte_at(&self, leftover: usize, now: Instant) {
        if leftover > 0 {
            self.total_bytes
                .fetch_add(leftover as u64, Ordering::Relaxed);
        }
        let a = self.active.fetch_add(1, Ordering::AcqRel) + 1;
        let mut w = self.win.lock();
        w.first_active.get_or_insert(now);
        if a >= self.expected {
            w.peak_active_at.get_or_insert(now);
        }
    }

    pub fn on_chunk_at(&self, n: usize, now: Instant) {
        let cur = self.total_bytes.fetch_add(n as u64, Ordering::Relaxed) + n as u64;
        if !self.start_latched.load(Ordering::Acquire) {
            let mut w = self.win.lock();
            if w.start.is_none() {
                let peak_ready = w.peak_active_at.is_some_and(|t| {
                    now.saturating_duration_since(t) >= Duration::from_millis(120)
                });
                let fallback_ready = w.first_active.is_some_and(|t| {
                    now.saturating_duration_since(t) >= Duration::from_millis(250)
                });
                if peak_ready || fallback_ready {
                    w.start = Some((now, cur));
                    self.start_latched.store(true, Ordering::Release);
                }
            }
        }
    }

    pub fn on_done_at(&self, now: Instant, completed: bool) {
        let cur = self.total_bytes.load(Ordering::Relaxed);
        let _ = self.active.fetch_sub(1, Ordering::AcqRel);
        let mut w = self.win.lock();
        w.last_end = Some(w.last_end.map_or(now, |prev| prev.max(now)));
        if completed && w.start.is_some() && w.end.is_none() {
            w.end = Some((now, cur));
        }
    }

    pub fn mbps(&self, per_stream_target: usize, wall_elapsed_s: f64) -> f64 {
        let total = self.total_bytes.load(Ordering::Relaxed);
        if total == 0 {
            return 0.0;
        }
        let w = self.win.lock();
        if let (Some((ts, bs)), Some((te, be))) = (w.start, w.end) {
            let dur = te.saturating_duration_since(ts);
            let delta = be.saturating_sub(bs);
            if dur >= Duration::from_millis(120) && delta >= (per_stream_target as u64 / 2).max(1) {
                return r2((delta as f64 * 8.0) / (dur.as_secs_f64() * 1_000_000.0));
            }
        }
        if let (Some(t0), Some(t1)) = (w.first_active, w.last_end) {
            let dur = t1.saturating_duration_since(t0).as_secs_f64();
            if dur > 0.0 {
                return r2((total as f64 * 8.0) / (dur.max(0.001) * 1_000_000.0));
            }
        }
        r2((total as f64 * 8.0) / (wall_elapsed_s.max(0.001) * 1_000_000.0))
    }
}

pub(super) struct Dl4ActiveGuard<'a> {
    pub(super) meter: &'a Dl4Meter,
    pub(super) finished: bool,
}

impl<'a> Dl4ActiveGuard<'a> {
    pub(super) fn enter(meter: &'a Dl4Meter, leftover: usize, now: Instant) -> Self {
        meter.on_first_byte_at(leftover, now);
        Self {
            meter,
            finished: false,
        }
    }

    pub(super) fn complete(mut self, now: Instant) {
        self.finished = true;
        self.meter.on_done_at(now, true);
    }
}

impl Drop for Dl4ActiveGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.meter.on_done_at(Instant::now(), false);
        }
    }
}

pub(super) struct DlProbeStats {
    pub(super) body_elapsed_s: f64,
    pub(super) steady_bytes: usize,
    pub(super) steady_elapsed_s: f64,
}

impl DlProbeStats {
    #[inline]
    pub(super) fn mbps(&self) -> f64 {
        r2((self.steady_bytes as f64 * 8.0) / (self.steady_elapsed_s.max(0.001) * 1_000_000.0))
    }
}

pub(super) async fn drain_chunked_body(
    s: &mut BoxedStream,
    initial: Vec<u8>,
    max_bytes: usize,
    io_timeout: Duration,
    mut on_bytes: impl FnMut(usize, usize),
) -> Result<usize> {
    let mut buf = initial;
    let mut total = 0usize;
    let mut tmp = vec![0u8; 32 * 1024];
    loop {
        while !buf.windows(2).any(|w| w == b"\r\n") {
            let n = timeout(io_timeout, s.read(&mut tmp))
                .await
                .map_err(|_| anyhow!("chunk header timeout"))??;
            if n == 0 {
                return Ok(total);
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let crlf = buf.windows(2).position(|w| w == b"\r\n").unwrap();
        let line = std::str::from_utf8(&buf[..crlf]).unwrap_or("").trim();
        let hex_part = line.split(';').next().unwrap_or("").trim();
        let sz = usize::from_str_radix(hex_part, 16).unwrap_or(0);
        buf.drain(..crlf + 2);
        if sz == 0 {
            return Ok(total);
        }
        let mut need = sz + 2;
        if !buf.is_empty() {
            let take = buf.len().min(need);
            let add = take.min(sz).min(max_bytes.saturating_sub(total));
            if add > 0 {
                total += add;
                on_bytes(add, total);
            }
            buf.drain(..take);
            need -= take;
        }
        while need > 0 {
            let want = need.min(tmp.len());
            let n = timeout(io_timeout, s.read(&mut tmp[..want]))
                .await
                .map_err(|_| anyhow!("chunk body timeout"))??;
            if n == 0 {
                return Ok(total);
            }
            let payload_add = n
                .min(need.saturating_sub(2))
                .min(max_bytes.saturating_sub(total));
            if payload_add > 0 {
                total += payload_add;
                on_bytes(payload_add, total);
            }
            need -= n;
        }
        if total >= max_bytes {
            return Ok(total);
        }
    }
}

pub(super) async fn http_download_probe_with_meter(
    ob: &Arc<dyn OutboundHandler>,
    u: &ParsedHttpUrl,
    max_bytes: usize,
    stage_timeout: Duration,
    meter: Option<&Dl4Meter>,
) -> Result<DlProbeStats> {
    let mut s = dial_http_stream(ob, u, Duration::from_secs(8)).await?;
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: fletch-bench/{FLETCH_VERSION}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        u.path_query, u.host_hdr
    );
    timeout(Duration::from_secs(6), s.write_all(req.as_bytes()))
        .await
        .map_err(|_| anyhow!("DL request write timeout"))??;
    let _ = timeout(Duration::from_secs(6), s.flush()).await;
    let head = read_http_head(&mut s, Duration::from_secs(10)).await?;
    if !(200..300).contains(&head.status) {
        bail!("DL HTTP status {}", head.status);
    }
    let t_first = Instant::now();
    let expected = if head.chunked {
        max_bytes
    } else {
        head.content_length.unwrap_or(max_bytes).min(max_bytes)
    };
    let ramp_enabled = expected >= 4 * 1024 * 1024;
    let ramp_min_bytes = (expected / 4).clamp(512 * 1024, 8 * 1024 * 1024);
    let ramp_force_bytes = (expected / 3).max(ramp_min_bytes);
    let mut ramp: Option<(Instant, usize)> = None;
    let mut record_progress = |add: usize, got: usize| {
        let now = Instant::now();
        if let Some(m) = meter {
            if add > 0 {
                m.on_chunk_at(add, now);
            }
        }
        if ramp_enabled && ramp.is_none() {
            let passed_time = now.saturating_duration_since(t_first) >= Duration::from_millis(80);
            if (got >= ramp_min_bytes && passed_time) || got >= ramp_force_bytes {
                ramp = Some((now, got));
            }
        }
    };
    let (bytes, active_guard) = if head.chunked {
        let g = meter.map(|m| Dl4ActiveGuard::enter(m, 0, t_first));
        let b = drain_chunked_body(
            &mut s,
            head.leftover,
            max_bytes,
            stage_timeout,
            record_progress,
        )
        .await?;
        (b, g)
    } else {
        let target = expected;
        let mut got = head.leftover.len().min(target);
        let g = meter.map(|m| Dl4ActiveGuard::enter(m, got, t_first));
        if ramp_enabled && got >= ramp_force_bytes {
            record_progress(0, got);
        }
        let mut buf = vec![0u8; 64 * 1024];
        while got < target {
            let n = timeout(stage_timeout, s.read(&mut buf))
                .await
                .map_err(|_| anyhow!("DL read timeout at {got}/{target}"))??;
            if n == 0 {
                break;
            }
            let add = n.min(target.saturating_sub(got));
            got += add;
            record_progress(add, got);
        }
        (got, g)
    };
    let t_end = Instant::now();
    if let Some(g) = active_guard {
        g.complete(t_end);
    }
    let body_elapsed_s = t_end
        .saturating_duration_since(t_first)
        .as_secs_f64()
        .max(0.001);
    let _ = s.shutdown().await;
    if bytes == 0 {
        bail!("DL returned 0 bytes");
    }
    let (steady_bytes, steady_elapsed_s) = match ramp {
        Some((rt, rb))
            if t_end.saturating_duration_since(rt) >= Duration::from_millis(120)
                && bytes.saturating_sub(rb) >= bytes / 2 =>
        {
            (
                bytes - rb,
                t_end.saturating_duration_since(rt).as_secs_f64(),
            )
        }
        _ => (bytes, body_elapsed_s),
    };
    Ok(DlProbeStats {
        body_elapsed_s,
        steady_bytes,
        steady_elapsed_s,
    })
}

pub(super) async fn http_upload_probe(
    ob: &Arc<dyn OutboundHandler>,
    u: &ParsedHttpUrl,
    ul_bytes: usize,
    stage_timeout: Duration,
) -> Result<(usize, f64)> {
    let mut s = dial_http_stream(ob, u, Duration::from_secs(8)).await?;
    let hdr = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: fletch-bench/{FLETCH_VERSION}\r\nContent-Type: application/octet-stream\r\nContent-Length: {ul_bytes}\r\nConnection: close\r\n\r\n",
        u.path_query, u.host_hdr
    );
    let t0 = Instant::now();
    timeout(Duration::from_secs(6), s.write_all(hdr.as_bytes()))
        .await
        .map_err(|_| anyhow!("UL header write timeout"))??;
    let chunk = vec![0x5Au8; 32 * 1024];
    let mut rem = ul_bytes;
    while rem > 0 {
        let n = rem.min(chunk.len());
        timeout(stage_timeout, s.write_all(&chunk[..n]))
            .await
            .map_err(|_| anyhow!("UL body write timeout"))??;
        rem -= n;
    }
    timeout(stage_timeout, s.flush())
        .await
        .map_err(|_| anyhow!("UL flush timeout"))??;
    // Wait for server response header so local kernel send buffers do not inflate UL Mbps.
    let head = read_http_head(&mut s, Duration::from_secs(12)).await?;
    let elapsed = t0.elapsed().as_secs_f64().max(0.001);
    let _ = s.shutdown().await;
    if !(200..400).contains(&head.status) {
        bail!("UL HTTP status {}", head.status);
    }
    Ok((ul_bytes, elapsed))
}

pub(super) fn build_dns_query(tx_id: u16, large_probe: Option<usize>) -> Vec<u8> {
    if large_probe.is_some() {
        // Standard RFC 6891 EDNS0 (bufsize=1400, DO=1) root DNSKEY query without RFC 7830
        // option-12 padding (which public resolvers drop on unencrypted UDP/53).
        return vec![
            (tx_id >> 8) as u8,
            tx_id as u8,
            0x01,
            0x00, // RD=1
            0x00,
            0x01, // QDCOUNT=1
            0x00,
            0x00, // ANCOUNT=0
            0x00,
            0x00, // NSCOUNT=0
            0x00,
            0x01, // ARCOUNT=1 (EDNS0 OPT)
            0x00, // QNAME = "." (root)
            0x00,
            0x30, // QTYPE = DNSKEY (48)
            0x00,
            0x01, // QCLASS = IN (1)
            0x00, // OPT root name
            0x00,
            0x29, // TYPE = OPT (41)
            0x05,
            0x78, // UDP payload size = 1400
            0x00, // Extended RCODE
            0x00, // EDNS version
            0x80,
            0x00, // DO=1 (DNSSEC OK)
            0x00,
            0x00, // RDLEN = 0
        ];
    }
    let mut pkt = Vec::with_capacity(48);
    pkt.extend_from_slice(&[
        (tx_id >> 8) as u8,
        tx_id as u8,
        0x01,
        0x00,
        0x00,
        0x01,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
    ]);
    // cloudflare.com A IN
    pkt.push(10);
    pkt.extend_from_slice(b"cloudflare");
    pkt.push(3);
    pkt.extend_from_slice(b"com");
    pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
    pkt
}

pub(super) fn parse_target_addr(raw: &str) -> Result<TargetAddr> {
    if let Ok(sa) = raw.trim().parse::<SocketAddr>() {
        return Ok(TargetAddr::Ip(sa));
    }
    let (h, p_str) = raw
        .trim()
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("expected HOST:PORT, got '{raw}'"))?;
    let port: u16 = p_str
        .parse()
        .with_context(|| format!("invalid port in '{raw}'"))?;
    let host = h.trim_matches(['[', ']']);
    if let Ok(ip) = host.parse::<IpAddr>() {
        Ok(TargetAddr::Ip(SocketAddr::new(ip, port)))
    } else {
        Ok(TargetAddr::Domain(host.to_string(), port))
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct UdpProbeCfg {
    pub(super) count: usize,
    pub(super) pace_ms: u64,
    pub(super) is_dns_wire: bool,
    pub(super) large_size: usize,
    pub(super) micro_burst: bool,
}

pub(super) async fn run_udp_probe(
    ob: &Arc<dyn OutboundHandler>,
    target: &TargetAddr,
    cfg: UdpProbeCfg,
) -> Result<UdpSummary> {
    let UdpProbeCfg {
        count,
        pace_ms,
        is_dns_wire,
        large_size,
        micro_burst,
    } = cfg;
    if !ob.support_udp() {
        return Ok(UdpSummary {
            supported: false,
            ..Default::default()
        });
    }
    let meta = Metadata::from_target(Network::Udp, "Bench", None, target.clone());
    let relay = timeout(Duration::from_secs(6), ob.dial_udp(&meta))
        .await
        .map_err(|_| anyhow!("UDP dial timeout"))??
        .conn;
    let base_id: u16 = 0x4100;
    let large_id: u16 = base_id.wrapping_sub(1);
    let sent_at = Arc::new(Mutex::new(vec![None::<Instant>; count]));
    let seen = Arc::new(Mutex::new(vec![false; count]));
    let rtts = Arc::new(Mutex::new(Vec::<u64>::with_capacity(count)));
    let ooo = Arc::new(AtomicU64::new(0));
    let large_ok = Arc::new(AtomicBool::new(false));
    let rx_done = CancellationToken::new();

    let rx_relay = relay.clone();
    let rx_sent = sent_at.clone();
    let rx_seen = seen.clone();
    let rx_rtts = rtts.clone();
    let rx_ooo = ooo.clone();
    let rx_large = large_ok.clone();
    let rx_tok = rx_done.clone();
    let rx_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        let mut max_seq: isize = -1;
        loop {
            let rec = tokio::select! {
                biased;
                _ = rx_tok.cancelled() => break,
                r = rx_relay.recv_from(&mut buf) => match r {
                    Ok(v) => v,
                    Err(_) => break,
                }
            };
            let n = rec.0;
            if n < 4 {
                continue;
            }
            let id = u16::from_be_bytes([buf[0], buf[1]]);
            if id == large_id {
                if (is_dns_wire && n >= 512) || (!is_dns_wire && n == large_size) {
                    rx_large.store(true, Ordering::Relaxed);
                }
                continue;
            }
            let seq = id.wrapping_sub(base_id) as usize;
            if seq < count {
                let mut sg = rx_seen.lock().await;
                if !sg[seq] {
                    sg[seq] = true;
                    if (seq as isize) < max_seq {
                        rx_ooo.fetch_add(1, Ordering::Relaxed);
                    } else {
                        max_seq = seq as isize;
                    }
                    let ts = rx_sent.lock().await[seq];
                    if let Some(t0) = ts {
                        rx_rtts.lock().await.push(t0.elapsed().as_micros() as u64);
                    }
                }
            }
        }
    });

    // Send up to 3 large MTU/fragmentation probes (early-exit on first echo) so random
    // packet loss does not falsely flag MTU failure, then run sequenced RTT/loss probes.
    if large_size > 0 {
        let lpkt = if is_dns_wire {
            build_dns_query(large_id, Some(large_size))
        } else {
            let mut b = vec![0xA5u8; large_size];
            b[0..2].copy_from_slice(&large_id.to_be_bytes());
            b[2..4].copy_from_slice(&[0xFE, 0xED]);
            b
        };
        for _ in 0..3 {
            let _ = timeout(Duration::from_secs(2), relay.send_to(&lpkt, target)).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
            if large_ok.load(Ordering::Relaxed) {
                break;
            }
        }
    }

    for seq in 0..count {
        let tx_id = base_id.wrapping_add(seq as u16);
        let pkt = if is_dns_wire {
            build_dns_query(tx_id, None)
        } else {
            let mut b = vec![0x5Au8; 64];
            b[0..2].copy_from_slice(&tx_id.to_be_bytes());
            b[2..4].copy_from_slice(&[0xFE, 0xED]);
            b
        };
        sent_at.lock().await[seq] = Some(Instant::now());
        if timeout(Duration::from_secs(2), relay.send_to(&pkt, target))
            .await
            .is_err()
        {
            break;
        }
        // Micro-burst mode: emit 4 zero-sleep packets back-to-back every 8th probe
        // (seq % 8 in 0..3 => zero sleep; seq % 8 == 3 finishes the 4-packet burst).
        let in_zero_sleep_burst = micro_burst && (seq % 8) < 3;
        if pace_ms > 0 && !in_zero_sleep_burst {
            tokio::time::sleep(Duration::from_millis(pace_ms)).await;
        }
    }

    // Drain trailing echoes: exit immediately once complete, extend up to 2.4s while packets
    // are still arriving (absorbs TCP/H2 RTO retransmits on busy CI VMs), or stop after 900ms quiet.
    let hard_deadline = Instant::now() + Duration::from_millis(2400);
    let mut prev_got = rtts.lock().await.len();
    let mut last_progress = Instant::now();
    while Instant::now() < hard_deadline {
        let got = rtts.lock().await.len();
        if got >= count && (large_size == 0 || large_ok.load(Ordering::Relaxed)) {
            break;
        }
        if got > prev_got {
            prev_got = got;
            last_progress = Instant::now();
        } else if last_progress.elapsed() >= Duration::from_millis(900) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    rx_done.cancel();
    let _ = timeout(Duration::from_millis(200), rx_task).await;

    let mut samples = rtts.lock().await.clone();
    samples.sort_unstable();
    let rcvd = samples.len();
    let loss_pct = if count == 0 {
        0.0
    } else {
        r2((count.saturating_sub(rcvd) as f64) * 100.0 / count as f64)
    };
    let p50 = pct_ms(&samples, 0.50);
    let p95 = pct_ms(&samples, 0.95);
    let p99 = pct_ms(&samples, 0.99);
    Ok(UdpSummary {
        supported: true,
        sent: count,
        rcvd,
        loss_pct,
        ooo: ooo.load(Ordering::Relaxed) as usize,
        large_ok: large_ok.load(Ordering::Relaxed),
        p50_ms: p50,
        p95_ms: p95,
        p99_ms: p99,
        jitter_ms: r2((p95 - p50).max(0.0)),
    })
}
