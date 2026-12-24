use super::{
    super::{
        be16, copy_buf, eof_err,
        h2::{decode_h3_headers, read_quic_varint_slice},
        http_status, inv_err, io_err, poll_drain_tx, put_or_spill,
        vision::{detect_tls13_server_hello, is_tls_client_hello, RustlsRecordStream},
        ReadFlushTimer,
    },
    auth::HaloProfile,
    telemetry::{HaloFailKind, HaloTelemetry, CARRIER_QUIC},
    wire::{
        encode_plain_frame, peek_frame_header, peer_cap_from_http1_hdrs, unpad_payload,
        write_frame_header, write_socks5_stack, FLAG_FIN, FLAG_PADDED, FLAG_SPLICE_CAP, FRAME_DATA,
        FRAME_FIN, FRAME_HDR_LEN, FRAME_OPEN_TCP, FRAME_SWITCH_DIRECT, FRAME_SWITCH_PASSTHROUGH,
        MAX_FRAME_PAYLOAD, PEER_CAP_LEGACY, PEER_CAP_V20, PEER_CAP_V21,
    },
};
use crate::common::{stream::BoxedStream, TargetAddr};
use bytes::{Buf, BufMut, BytesMut};
use std::{
    io::{ErrorKind as K, Result as IoRes},
    pin::Pin as Pn,
    sync::{
        atomic::{AtomicU64, AtomicU8, Ordering::*},
        Arc,
    },
    task::{
        ready, Context as Ctx,
        Poll::{self, Ready},
    },
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::io::poll_read_buf;

type P<T> = Poll<IoRes<T>>;
#[allow(clippy::large_enum_variant)]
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

    #[inline]
    pub fn set_batch_records(&mut self, enable: bool) {
        if let Self::Splice(s) = self {
            s.set_batch_records(enable);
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

#[cfg_attr(not(feature = "server"), allow(dead_code))]
pub(crate) struct FastStreamAccount<S>(pub(crate) S);

impl<S: AsyncRead + Unpin> AsyncRead for FastStreamAccount<S> {
    fn poll_read(self: Pn<&mut Self>, cx: &mut Ctx<'_>, buf: &mut ReadBuf<'_>) -> P<()> {
        let before = buf.filled().len();
        let res = Pn::new(&mut self.get_mut().0).poll_read(cx, buf);
        if matches!(res, Ready(Ok(()))) {
            let n = buf.filled().len() - before;
            if n > 0 {
                HaloTelemetry::global()
                    .bytes_fast_stream
                    .fetch_add(n as u64, Relaxed);
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FastStreamAccount<S> {
    fn poll_write(self: Pn<&mut Self>, cx: &mut Ctx<'_>, buf: &[u8]) -> P<usize> {
        let res = Pn::new(&mut self.get_mut().0).poll_write(cx, buf);
        if let Ready(Ok(n)) = res {
            if n > 0 {
                HaloTelemetry::global()
                    .bytes_fast_stream
                    .fetch_add(n as u64, Relaxed);
            }
        }
        res
    }

    fn poll_flush(self: Pn<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        Pn::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pn<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        Pn::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RespStripMode {
    None,
    Http1Upgrade,
    H3Headers(u8),
}

const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Default)]
struct TlsRecordTracker {
    th: [u8; 5],
    thl: u8,
    rem: usize,
    is_app: bool,
    desync: bool,
}

impl TlsRecordTracker {
    #[inline]
    fn is_at_boundary(&self) -> bool {
        self.desync || (self.rem == 0 && self.thl == 0)
    }

    fn step_record(&mut self, buf: &[u8], pos: &mut usize) -> Option<bool> {
        let n = buf.len();
        if self.desync || *pos >= n {
            return None;
        }
        if self.rem == 0 {
            let hl = self.thl as usize;
            let cp = (5 - hl).min(n - *pos);
            self.th[hl..hl + cp].copy_from_slice(&buf[*pos..*pos + cp]);
            self.thl += cp as u8;
            *pos += cp;
            if self.thl < 5 {
                return None;
            }
            self.thl = 0;
            let rl = be16(&self.th[3..]) as usize;
            if !matches!(self.th[0], 0x14..=0x17) || self.th[1] != 0x03 || rl > 16_640 {
                self.desync = true;
                return None;
            }
            self.is_app = self.th[0] == 0x17 && self.th[2] == 0x03;
            self.rem = rl;
        }
        let avail = n - *pos;
        if avail < self.rem {
            self.rem -= avail;
            *pos = n;
            return None;
        }
        *pos += self.rem;
        self.rem = 0;
        Some(std::mem::replace(&mut self.is_app, false))
    }

    fn feed_all(&mut self, buf: &[u8]) {
        let mut pos = 0;
        while self.step_record(buf, &mut pos).is_some() {}
    }

    fn scan_client_app_end(&mut self, buf: &[u8]) -> Option<usize> {
        let (mut pos, n) = (0, buf.len());
        while let Some(was_app) = self.step_record(buf, &mut pos) {
            if was_app {
                while pos + 5 <= n && buf[pos..pos + 3] == [0x17, 0x03, 0x03] {
                    let rl = be16(&buf[pos + 3..]) as usize;
                    if rl > 16_640 || pos + 5 + rl > n {
                        break;
                    }
                    pos += 5 + rl;
                }
                return Some(pos);
            }
        }
        None
    }

    fn advance_to_boundary(&mut self, buf: &[u8]) -> Option<usize> {
        if self.is_at_boundary() {
            return Some(0);
        }
        let mut pos = 0;
        (self.step_record(buf, &mut pos).is_some() || self.desync).then_some(pos)
    }
}

#[derive(Default)]
struct InnerTlsScanner {
    saw_ch: bool,
    is_tls13: bool,
    not_tls13: bool,
    ch_buf: [u8; 6],
    ch_len: usize,
    sh_buf: Vec<u8>,
    sh_chunks: u8,
    tx_rec: TlsRecordTracker,
}

impl InnerTlsScanner {
    fn new() -> Self {
        Self {
            sh_chunks: 12,
            ..Default::default()
        }
    }

    fn on_client_tx_chunk(&mut self, data: &[u8]) {
        if self.not_tls13 || data.is_empty() {
            return;
        }
        if !self.saw_ch {
            if self.ch_len == 0 && data[0] != 0x16 {
                self.not_tls13 = true;
                return;
            }
            if self.ch_len < 6 {
                let take = data.len().min(6 - self.ch_len);
                self.ch_buf[self.ch_len..self.ch_len + take].copy_from_slice(&data[..take]);
                self.ch_len += take;
            }
            if self.ch_len >= 6 {
                if is_tls_client_hello(&self.ch_buf[..self.ch_len]) {
                    self.saw_ch = true;
                } else {
                    self.not_tls13 = true;
                    return;
                }
            }
        }
        self.tx_rec.feed_all(data);
        if self.tx_rec.desync {
            self.not_tls13 = true;
        }
    }

    fn on_client_rx(&mut self, data: &[u8]) {
        if !self.saw_ch || self.is_tls13 || self.not_tls13 || self.sh_chunks == 0 || data.is_empty()
        {
            return;
        }
        if self.sh_buf.is_empty() && data[0] != 0x16 && data[0] != 0x14 {
            self.not_tls13 = true;
            self.sh_chunks = 0;
            return;
        }
        self.sh_chunks = self.sh_chunks.saturating_sub(1);
        if self.sh_buf.len() < 8192 {
            let take = data.len().min(8192 - self.sh_buf.len());
            self.sh_buf.extend_from_slice(&data[..take]);
        }
        loop {
            if self.sh_buf.len() < 5 {
                break;
            }
            let rtype = self.sh_buf[0];
            let rl = be16(&self.sh_buf[3..5]) as usize;
            if rtype == 0x14 {
                if self.sh_buf.len() < 5 + rl {
                    break;
                }
                self.sh_buf.drain(..5 + rl);
                continue;
            }
            if rtype != 0x16 || self.sh_buf[1] != 0x03 {
                self.not_tls13 = true;
                self.sh_buf = Vec::new();
                break;
            }
            if self.sh_buf.len() >= 43
                && self.sh_buf[5] == 0x02
                && self.sh_buf[11..43] == HRR_RANDOM
            {
                if self.sh_buf.len() < 5 + rl {
                    break;
                }
                self.sh_buf.drain(..5 + rl);
                continue;
            }
            match detect_tls13_server_hello(&self.sh_buf) {
                Some(true) => {
                    self.is_tls13 = true;
                    self.sh_buf = Vec::new();
                    break;
                }
                Some(false) => {
                    self.not_tls13 = true;
                    self.sh_buf = Vec::new();
                    break;
                }
                None => {
                    if self.sh_chunks == 0 {
                        self.not_tls13 = true;
                        self.sh_buf = Vec::new();
                    }
                    break;
                }
            }
        }
    }

    fn scan_client_tx_splice(&mut self, buf: &[u8]) -> Option<usize> {
        if !self.is_tls13 || self.not_tls13 {
            return None;
        }
        let end = self.tx_rec.scan_client_app_end(buf);
        if self.tx_rec.desync {
            self.not_tls13 = true;
        }
        end
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamMode {
    Framed,
    Passthrough,
    RawSplice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingSwitch {
    Passthrough,
    RawSplice,
}

const MAX_MORPH_FRAMES: u8 = 4;
const HALO_RX_RESERVE: usize = 64 * 1024;
const HALO_TX_BATCH: usize = 128 * 1024;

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
    peer_cap: Option<Arc<AtomicU8>>,
    auth_reject_on_h3: Option<(Arc<AtomicU64>, u64)>,
    tx_buf: BytesMut,
    rx_buf: BytesMut,
    plain_out: BytesMut,
    tx_morph_rem: usize,
    tx_morph_frames: u8,
    splice_capable: bool,
    server_saw_client_byte: bool,
    tls_scan: InnerTlsScanner,
    srv_tx_rec: TlsRecordTracker,
    tx_switch_pending: Option<PendingSwitch>,
    server_arm_tx_splice: bool,
    tx_mode: StreamMode,
    rx_mode: StreamMode,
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
        let mut tls_scan = InnerTlsScanner::new();
        let server_saw_client_byte = !is_client && !plain_out.is_empty();
        if server_saw_client_byte && plain_out[0] != 0x16 {
            tls_scan.not_tls13 = true;
        }
        HaloTelemetry::global().framed_streams.fetch_add(1, Relaxed);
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
            peer_cap: None,
            auth_reject_on_h3: None,
            tx_buf: BytesMut::with_capacity(4096),
            rx_buf,
            plain_out,
            tx_morph_rem,
            tx_morph_frames: MAX_MORPH_FRAMES,
            server_saw_client_byte,
            tls_scan,
            srv_tx_rec: TlsRecordTracker::default(),
            tx_switch_pending: None,
            server_arm_tx_splice: false,
            tx_mode: StreamMode::Framed,
            rx_mode: StreamMode::Framed,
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

    pub fn with_peer_cap_probe(mut self, slot: Arc<AtomicU8>) -> Self {
        self.peer_cap = Some(slot);
        self
    }

    pub(crate) fn with_h3_auth_reject(
        mut self,
        rejected_gen: Arc<AtomicU64>,
        egress_gen: u64,
    ) -> Self {
        self.auth_reject_on_h3 = Some((rejected_gen, egress_gen));
        self
    }

    pub(crate) fn new_server_buf(
        outer: HaloOuter,
        stream_id: u32,
        profile: HaloProfile,
        initial_rx_raw: BytesMut,
        plain_out: BytesMut,
        splice_negotiated: bool,
    ) -> Self {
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
        Self::new_server_buf(
            outer,
            stream_id,
            profile,
            initial_rx_raw,
            plain_out,
            splice_negotiated,
        )
    }

    fn emit_morphed_parts(&mut self, flags: u8, ftype: u8, head: &[u8], tail: &[u8]) {
        let tel = HaloTelemetry::global();
        let body_len = head.len() + tail.len();
        if self.tx_morph_frames > 0 && self.tx_morph_rem > 0 && body_len + 2 <= MAX_FRAME_PAYLOAD {
            let pad = self.profile.bucket_pad_len(body_len, &mut self.prng);
            let total = 2 + body_len + pad;
            self.tx_buf.reserve(FRAME_HDR_LEN + total);
            write_frame_header(
                &mut self.tx_buf,
                flags | FLAG_PADDED,
                ftype,
                total as u16,
                self.stream_id,
            );
            self.tx_buf.put_u16(pad as u16);
            self.tx_buf.put_slice(head);
            self.tx_buf.put_slice(tail);
            if pad > 0 {
                self.tx_buf.put_bytes(0, pad);
            }
            tel.wire_overhead_bytes
                .fetch_add((FRAME_HDR_LEN + 2 + pad) as u64, Relaxed);
            self.tx_morph_frames = self.tx_morph_frames.saturating_sub(1);
            self.tx_morph_rem = self.tx_morph_rem.saturating_sub(total);
            if self.tx_morph_frames == 0 {
                self.tx_morph_rem = 0;
            }
        } else {
            self.tx_buf.reserve(FRAME_HDR_LEN + body_len);
            write_frame_header(
                &mut self.tx_buf,
                flags,
                ftype,
                body_len as u16,
                self.stream_id,
            );
            self.tx_buf.put_slice(head);
            self.tx_buf.put_slice(tail);
            tel.wire_overhead_bytes
                .fetch_add(FRAME_HDR_LEN as u64, Relaxed);
        }
        tel.bytes_framed.fetch_add(body_len as u64, Relaxed);
    }

    fn emit_data_slice(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.tx_morph_frames > 0 && self.tx_morph_rem > 0 && data.len() + 2 <= MAX_FRAME_PAYLOAD
        {
            self.emit_morphed_parts(0, FRAME_DATA, data, &[]);
        } else {
            let chunks = data.len().div_ceil(MAX_FRAME_PAYLOAD);
            self.tx_buf.reserve(data.len() + chunks * FRAME_HDR_LEN);
            for ch in data.chunks(MAX_FRAME_PAYLOAD) {
                encode_plain_frame(&mut self.tx_buf, 0, FRAME_DATA, self.stream_id, ch);
            }
            let tel = HaloTelemetry::global();
            tel.bytes_framed.fetch_add(data.len() as u64, Relaxed);
            tel.wire_overhead_bytes
                .fetch_add((chunks * FRAME_HDR_LEN) as u64, Relaxed);
            if self.tx_morph_frames > 0 {
                self.tx_morph_frames = 0;
                self.tx_morph_rem = 0;
            }
        }
    }

    fn emit_open_frame(&mut self, initial_data: &[u8]) -> IoRes<()> {
        if !self.pre_wire_hdr.is_empty() {
            self.tx_buf.extend_from_slice(&self.pre_wire_hdr.split());
        }
        let Some((open_flags, hint_flags, target)) = self.pending_open.take() else {
            return Ok(());
        };
        let mut head = [0u8; 263];
        head[0] = hint_flags;
        let alen = write_socks5_stack(&target, &mut head[1..]).map_err(inv_err)?;
        self.emit_morphed_parts(open_flags, FRAME_OPEN_TCP, &head[..1 + alen], initial_data);
        Ok(())
    }

    #[inline]
    fn maybe_enable_batch_records(&mut self) {
        if !self.splice_capable
            && self.tx_mode == StreamMode::Passthrough
            && self.rx_mode == StreamMode::Passthrough
        {
            self.outer.set_batch_records(true);
        }
    }

    #[inline]
    fn queue_switch(&mut self, ftype: u8, sw: PendingSwitch) {
        encode_plain_frame(&mut self.tx_buf, 0, ftype, self.stream_id, &[]);
        HaloTelemetry::global()
            .wire_overhead_bytes
            .fetch_add(FRAME_HDR_LEN as u64, Relaxed);
        self.tx_switch_pending = Some(sw);
    }

    #[inline]
    fn maybe_queue_passthrough(&mut self) {
        if self.tx_mode == StreamMode::Framed
            && self.tx_switch_pending.is_none()
            && self.tx_morph_rem == 0
            && (!self.splice_capable || self.tls_scan.not_tls13)
        {
            self.queue_switch(FRAME_SWITCH_PASSTHROUGH, PendingSwitch::Passthrough);
        }
    }

    #[inline]
    fn poll_unframed_rx(&mut self, cx: &mut Ctx<'_>, dst: &mut ReadBuf<'_>) -> P<()> {
        if copy_buf(&mut self.rx_buf, dst) {
            if self.rx_buf.is_empty() {
                self.rx_buf = BytesMut::new();
            }
            Ready(Ok(()))
        } else {
            Pn::new(&mut self.outer).poll_read(cx, dst)
        }
    }

    #[inline]
    fn reject_illegal(msg: impl Into<String>) -> std::io::Error {
        HaloTelemetry::global()
            .illegal_frame_rejects
            .fetch_add(1, Relaxed);
        inv_err(msg.into())
    }

    #[inline]
    fn record_unframed_bytes(mode: StreamMode, n: u64) {
        if n > 0 {
            let tel = HaloTelemetry::global();
            if mode == StreamMode::RawSplice {
                tel.bytes_raw_splice.fetch_add(n, Relaxed);
            } else {
                tel.bytes_passthrough.fetch_add(n, Relaxed);
            }
        }
    }

    #[inline]
    fn poll_write_unframed(&mut self, cx: &mut Ctx<'_>, buf: &[u8]) -> P<usize> {
        let res = Pn::new(&mut self.outer).poll_write(cx, buf);
        if let Ready(Ok(n)) = res {
            Self::record_unframed_bytes(self.tx_mode, n as u64);
        }
        res
    }

    fn emit_and_drain(
        &mut self,
        cx: &mut Ctx<'_>,
        data: &[u8],
        switch: Option<(u8, PendingSwitch)>,
        maybe_pt: bool,
    ) -> P<usize> {
        self.emit_data_slice(data);
        if let Some((ft, sw)) = switch {
            self.queue_switch(ft, sw);
        } else if maybe_pt {
            self.maybe_queue_passthrough();
        }
        let _ = self.drain_tx(cx)?;
        Ready(Ok(data.len()))
    }

    fn drain_tx(&mut self, cx: &mut Ctx<'_>) -> P<()> {
        ready!(poll_drain_tx(&mut self.outer, &mut self.tx_buf, cx))?;
        if let Some(kind) = self.tx_switch_pending {
            match kind {
                PendingSwitch::RawSplice => {
                    ready!(Pn::new(&mut self.outer).poll_flush(cx))?;
                    self.outer.switch_tx_to_raw();
                    self.tx_mode = StreamMode::RawSplice;
                    self.tx_switch_pending = None;
                    self.tx_buf = BytesMut::new();
                    self.tls_scan.sh_buf = Vec::new();
                    HaloTelemetry::global()
                        .raw_splice_switches
                        .fetch_add(1, Relaxed);
                    crate::klog_debug!("[HALO] sid={} TX -> RawSplice", self.stream_id);
                }
                PendingSwitch::Passthrough => {
                    self.tx_mode = StreamMode::Passthrough;
                    self.tx_switch_pending = None;
                    self.tx_buf = BytesMut::new();
                    self.tls_scan.sh_buf = Vec::new();
                    HaloTelemetry::global()
                        .passthrough_switches
                        .fetch_add(1, Relaxed);
                    crate::klog_debug!("[HALO] sid={} TX -> Passthrough", self.stream_id);
                    self.maybe_enable_batch_records();
                }
            }
        }
        Ready(Ok(()))
    }

    fn try_strip_response(&mut self) -> IoRes<bool> {
        match self.resp_strip {
            RespStripMode::None => Ok(true),
            RespStripMode::Http1Upgrade => {
                if let Some(pos) = self.rx_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdr = self.rx_buf.split_to(pos + 4);
                    let (code, status_line) = http_status(&hdr);
                    if code != Some(101) {
                        return Err(io_err(
                            K::ConnectionRefused,
                            format!("HALO upgrade rejected: {status_line}"),
                        ));
                    }
                    if let Some(slot) = self.peer_cap.take() {
                        slot.store(peer_cap_from_http1_hdrs(&hdr), Release);
                    }
                    self.resp_strip = RespStripMode::None;
                    Ok(true)
                } else if self.rx_buf.len() >= 8192 {
                    Err(inv_err("HALO HTTP/1.1 response header > 8192B"))
                } else {
                    Ok(false)
                }
            }
            RespStripMode::H3Headers(mut skipped) => loop {
                let Some((ft, tl)) = read_quic_varint_slice(&self.rx_buf) else {
                    if self.rx_buf.len() >= 16 {
                        return Err(inv_err("HALO H3 malformed frame type varint"));
                    }
                    self.resp_strip = RespStripMode::H3Headers(skipped);
                    return Ok(false);
                };
                let Some((fl, ll)) = read_quic_varint_slice(&self.rx_buf[tl..]) else {
                    if self.rx_buf.len() >= tl + 16 {
                        return Err(inv_err("HALO H3 malformed frame len varint"));
                    }
                    self.resp_strip = RespStripMode::H3Headers(skipped);
                    return Ok(false);
                };
                if fl > 16_384 {
                    return Err(inv_err("HALO H3 response frame > 16KiB"));
                }
                let hdr_off = tl + ll;
                let total = hdr_off + fl as usize;
                if self.rx_buf.len() < total {
                    self.resp_strip = RespStripMode::H3Headers(skipped);
                    return Ok(false);
                }
                let frame = self.rx_buf.split_to(total);
                if ft != 1 {
                    skipped = skipped.saturating_add(1);
                    if skipped >= 8 {
                        return Err(inv_err("HALO H3 missing HEADERS"));
                    }
                    continue;
                }
                let hdrs = decode_h3_headers(&frame[hdr_off..]);
                let st = hdrs.get(":status").map(String::as_str).unwrap_or("");
                if st != "200" {
                    if let Some((rej_gen, eg)) = self.auth_reject_on_h3.take() {
                        if rej_gen.swap(eg, AcqRel) != eg {
                            HaloTelemetry::global().carriers[CARRIER_QUIC]
                                .record_fail(HaloFailKind::Auth);
                        }
                    }
                    return Err(io_err(
                        K::PermissionDenied,
                        format!("HALO QUIC auth rejected (status '{st}')"),
                    ));
                }
                if let Some(slot) = self.peer_cap.take() {
                    let v = if hdrs.contains_key("accept-ranges") {
                        if hdrs.contains_key("x-content-type-options") {
                            PEER_CAP_V21
                        } else {
                            PEER_CAP_V20
                        }
                    } else {
                        PEER_CAP_LEGACY
                    };
                    slot.store(v, Release);
                }
                self.resp_strip = RespStripMode::None;
                return Ok(true);
            },
        }
    }

    fn process_rx_frames(&mut self, dst: &mut ReadBuf<'_>) -> IoRes<bool> {
        let (mut switched, mut bytes_acc, mut ov_acc) = (false, 0u64, 0u64);
        while let Some((flags, ftype, _, total)) = peek_frame_header(&self.rx_buf)? {
            let plen = total - FRAME_HDR_LEN;
            match ftype {
                FRAME_DATA => {
                    let data = unpad_payload(flags, &self.rx_buf[FRAME_HDR_LEN..total])?;
                    if self.splice_capable && !data.is_empty() {
                        if self.is_client {
                            self.tls_scan.on_client_rx(data);
                        } else if !self.server_saw_client_byte {
                            self.server_saw_client_byte = true;
                            if data[0] != 0x16 {
                                self.tls_scan.not_tls13 = true;
                            }
                        }
                    }
                    if !data.is_empty() {
                        put_or_spill(data, &mut self.plain_out, dst);
                    }
                    bytes_acc += data.len() as u64;
                    ov_acc += total.saturating_sub(data.len()) as u64;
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
                    let body = unpad_payload(flags, &self.rx_buf[FRAME_HDR_LEN..total])?;
                    if !body.is_empty() {
                        return Err(Self::reject_illegal("HALO FIN payload != 0"));
                    }
                    self.rx_buf.advance(total);
                    self.rx_eof = true;
                    break;
                }
                FRAME_SWITCH_DIRECT => {
                    if plen != 0
                        || (flags & FLAG_PADDED) != 0
                        || !self.splice_capable
                        || self.rx_mode != StreamMode::Framed
                    {
                        return Err(Self::reject_illegal("HALO unexpected SWITCH_DIRECT"));
                    }
                    self.rx_buf.advance(total);
                    self.outer.switch_rx_to_raw();
                    self.rx_mode = StreamMode::RawSplice;
                    HaloTelemetry::global()
                        .raw_splice_switches
                        .fetch_add(1, Relaxed);
                    crate::klog_debug!("[HALO] sid={} RX -> RawSplice", self.stream_id);
                    if !self.is_client
                        && self.tx_mode == StreamMode::Framed
                        && self.tx_switch_pending.is_none()
                    {
                        self.server_arm_tx_splice = true;
                    }
                    switched = true;
                    break;
                }
                FRAME_SWITCH_PASSTHROUGH => {
                    if plen != 0 || (flags & FLAG_PADDED) != 0 || self.rx_mode != StreamMode::Framed
                    {
                        return Err(Self::reject_illegal("HALO illegal SWITCH_PASSTHROUGH"));
                    }
                    self.rx_buf.advance(total);
                    self.rx_mode = StreamMode::Passthrough;
                    self.tls_scan.not_tls13 = true;
                    HaloTelemetry::global()
                        .passthrough_switches
                        .fetch_add(1, Relaxed);
                    crate::klog_debug!("[HALO] sid={} RX -> Passthrough", self.stream_id);
                    self.maybe_enable_batch_records();
                    if self.plain_out.is_empty() && !self.rx_buf.is_empty() && dst.remaining() > 0 {
                        copy_buf(&mut self.rx_buf, dst);
                    }
                    switched = true;
                    break;
                }
                other => {
                    return Err(Self::reject_illegal(format!(
                        "HALO unexpected frame 0x{other:02x}"
                    )));
                }
            }
        }
        if bytes_acc > 0 || ov_acc > 0 {
            let tel = HaloTelemetry::global();
            if bytes_acc > 0 {
                tel.bytes_framed.fetch_add(bytes_acc, Relaxed);
            }
            if ov_acc > 0 {
                tel.wire_overhead_bytes.fetch_add(ov_acc, Relaxed);
            }
        }
        if self.rx_buf.is_empty()
            && (self.rx_mode != StreamMode::Framed || self.rx_buf.capacity() > 128 * 1024)
        {
            self.rx_buf = BytesMut::new();
        }
        Ok(switched)
    }
}

impl AsyncRead for HaloStream {
    fn poll_read(self: Pn<&mut Self>, cx: &mut Ctx<'_>, dst: &mut ReadBuf<'_>) -> P<()> {
        let t = self.get_mut();
        if t.rx_mode != StreamMode::Framed
            && t.plain_out.is_empty()
            && t.rx_buf.is_empty()
            && t.tx_buf.is_empty()
            && t.tx_switch_pending.is_none()
            && !t.need_flush
        {
            let before = dst.filled().len();
            let res = Pn::new(&mut t.outer).poll_read(cx, dst);
            if matches!(res, Ready(Ok(()))) {
                Self::record_unframed_bytes(t.rx_mode, (dst.filled().len() - before) as u64);
            }
            return res;
        }
        if dst.remaining() == 0 {
            return Ready(Ok(()));
        }
        if t.pending_open.is_some() && t.read_timer.poll_ready(cx) {
            t.read_timer.disarm();
            t.emit_open_frame(&[])?;
            t.need_flush = true;
        }
        if t.need_flush
            && t.drain_tx(cx)?.is_ready()
            && Pn::new(&mut t.outer).poll_flush(cx)?.is_ready()
        {
            t.need_flush = false;
        }
        if copy_buf(&mut t.plain_out, dst) {
            if t.plain_out.is_empty()
                && (t.rx_mode != StreamMode::Framed || t.plain_out.capacity() > 16 * 1024)
            {
                t.plain_out = BytesMut::new();
            }
            return Ready(Ok(()));
        }
        if t.rx_mode != StreamMode::Framed {
            return t.poll_unframed_rx(cx, dst);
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
                    return t.poll_unframed_rx(cx, dst);
                }
            }
            if t.rx_buf.is_empty() {
                t.rx_buf.clear();
            }
            let want = dst.remaining().clamp(HALO_RX_RESERVE, 128 * 1024);
            if t.rx_buf.capacity() - t.rx_buf.len() < 16 * 1024 {
                t.rx_buf.reserve(want);
            }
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
        if t.tx_mode != StreamMode::Framed {
            return t.poll_write_unframed(cx, buf);
        }
        t.read_timer.disarm();
        t.need_flush = false;
        ready!(t.drain_tx(cx))?;
        if t.tx_mode != StreamMode::Framed {
            return t.poll_write_unframed(cx, buf);
        }
        if buf.is_empty() {
            return Ready(Ok(0));
        }
        if t.server_arm_tx_splice {
            let max_w = buf.len().min(HALO_TX_BATCH);
            if let Some(end) = t.srv_tx_rec.advance_to_boundary(&buf[..max_w]) {
                t.server_arm_tx_splice = false;
                if end == 0 {
                    t.queue_switch(FRAME_SWITCH_DIRECT, PendingSwitch::RawSplice);
                    ready!(t.drain_tx(cx))?;
                    return t.poll_write_unframed(cx, buf);
                }
                return t.emit_and_drain(
                    cx,
                    &buf[..end],
                    Some((FRAME_SWITCH_DIRECT, PendingSwitch::RawSplice)),
                    false,
                );
            }
            return t.emit_and_drain(cx, &buf[..max_w], None, false);
        }
        if t.pending_open.is_some() {
            let n = buf.len().min((MAX_FRAME_PAYLOAD - 320).min(8192));
            if t.is_client && t.splice_capable {
                t.tls_scan.on_client_tx_chunk(&buf[..n]);
            }
            t.emit_open_frame(&buf[..n])?;
            let _ = t.drain_tx(cx)?;
            return Ready(Ok(n));
        }
        if t.is_client && t.splice_capable && t.tls_scan.is_tls13 && !t.tls_scan.not_tls13 {
            let max_w = buf.len().min(HALO_TX_BATCH);
            if let Some(dend) = t.tls_scan.scan_client_tx_splice(&buf[..max_w]) {
                return t.emit_and_drain(
                    cx,
                    &buf[..dend],
                    Some((FRAME_SWITCH_DIRECT, PendingSwitch::RawSplice)),
                    false,
                );
            }
            return t.emit_and_drain(cx, &buf[..max_w], None, true);
        }
        let max_chunk = if t.tx_morph_frames > 0 && t.tx_morph_rem > 0 {
            MAX_FRAME_PAYLOAD - 66
        } else {
            HALO_TX_BATCH
        };
        let n = buf.len().min(max_chunk);
        let slice = &buf[..n];
        if t.splice_capable && !t.tls_scan.not_tls13 {
            if t.is_client {
                t.tls_scan.on_client_tx_chunk(slice);
            } else {
                t.srv_tx_rec.feed_all(slice);
                if t.srv_tx_rec.desync {
                    t.tls_scan.not_tls13 = true;
                }
            }
        }
        t.emit_and_drain(cx, slice, None, true)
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
        if t.tx_mode == StreamMode::Framed && !t.tx_fin_sent {
            if t.pending_open.is_some() {
                t.emit_open_frame(&[])?;
            }
            if t.tx_switch_pending.is_none() {
                encode_plain_frame(&mut t.tx_buf, FLAG_FIN, FRAME_FIN, t.stream_id, &[]);
            }
            t.tx_fin_sent = true;
        }
        ready!(self.as_mut().poll_flush(cx))?;
        Pn::new(&mut self.get_mut().outer).poll_shutdown(cx)
    }
}
