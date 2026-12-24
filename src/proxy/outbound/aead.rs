use super::prelude::ext::*;
use ring::aead::{Aad, Algorithm, LessSafeKey, Nonce as RingNonce, UnboundKey};
pub(crate) const AEAD_TAG_LEN: usize = 16;
pub(crate) const WRITE_BATCH_SIZE: usize = 128 * 1024;
#[inline]
pub(crate) fn inc_nonce_le(n: &mut [u8; 12]) {
    let lo = u64::from_le_bytes(arr(n)).wrapping_add(1);
    n[..8].copy_from_slice(&lo.to_le_bytes());
    if lo == 0 {
        let hi = u32::from_le_bytes(arr(&n[8..])).wrapping_add(1);
        n[8..12].copy_from_slice(&hi.to_le_bytes());
    }
}
pub(crate) struct RingAead(LessSafeKey);
impl RingAead {
    pub(crate) fn new(alg: &'static Algorithm, key: &[u8]) -> Result<Self> {
        Ok(Self(LessSafeKey::new(
            UnboundKey::new(alg, key).map_err(|_| anyhow!("invalid AEAD key"))?,
        )))
    }
    #[inline]
    pub(crate) fn seal_in_place_append(
        &self,
        n: [u8; 12],
        aad: &[u8],
        b: &mut BytesMut,
        off: usize,
    ) -> Result<()> {
        let t = self
            .0
            .seal_in_place_separate_tag(
                RingNonce::assume_unique_for_key(n),
                Aad::from(aad),
                &mut b[off..],
            )
            .map_err(|_| anyhow!("AEAD encrypt failed"))?;
        b.put_slice(t.as_ref());
        Ok(())
    }
    #[inline]
    pub(crate) fn open_in_place<'a>(
        &self,
        n: [u8; 12],
        aad: &[u8],
        c: &'a mut [u8],
    ) -> Result<&'a [u8]> {
        self.0
            .open_in_place(RingNonce::assume_unique_for_key(n), Aad::from(aad), c)
            .map_err(|_| anyhow!("AEAD decrypt failed"))
            .map(|p| &*p)
    }
}
#[derive(Default)]
pub(crate) struct AeadChunkCore {
    pub(crate) write_buf: BytesMut,
    pub(crate) raw_in: BytesMut,
    pub(crate) plain_in: BytesMut,
    pub(crate) pend_len: Option<usize>,
    pub(crate) pend_err: Option<std::io::Error>,
    pub(crate) rx_bytes: u64,
}
impl AeadChunkCore {
    #[inline]
    pub(crate) fn balanced_chunk_size(total: usize, max_c: usize) -> (usize, usize) {
        if total <= max_c {
            return (1, total);
        }
        let n = total.div_ceil(max_c);
        (n, total.div_ceil(n))
    }
}
pub(crate) trait AeadCodec: Unpin + Send {
    const TAG_EXTRA: usize;
    fn is_udp(&self) -> bool {
        false
    }
    fn is_eof(&self) -> bool {
        false
    }
    fn pop_udp(&mut self, _: &mut ReadBuf<'_>) -> bool {
        false
    }
    fn poll_pre_read<S: AsyncWrite + Unpin>(
        &mut self,
        _: &mut AeadChunkCore,
        _: &mut S,
        _: &mut Ctx<'_>,
    ) -> IoRes<()> {
        Ok(())
    }
    fn process_incoming(
        &mut self,
        core: &mut AeadChunkCore,
        dst: &mut ReadBuf<'_>,
        init: usize,
    ) -> IoRes<()>;
    fn on_raw_eof(&mut self, core: &AeadChunkCore) -> IoRes<()>;
    fn encode_write(&mut self, buf: &[u8], wb: &mut BytesMut) -> IoRes<usize>;
    fn on_before_write(&mut self) {}
    fn on_before_flush(&mut self, _: &mut BytesMut) -> IoRes<()> {
        Ok(())
    }
    fn on_before_shutdown(&mut self, _: &mut BytesMut) -> IoRes<()> {
        Ok(())
    }
}
pub struct AeadStream<C> {
    inner: BoxS,
    core: AeadChunkCore,
    pub(crate) st: C,
}
impl<C> AeadStream<C> {
    pub(crate) fn new_stream(inner: BoxS, st: C) -> Self {
        Self {
            inner,
            core: Default::default(),
            st,
        }
    }
}
impl<C: AeadCodec> AsyncRead for AeadStream<C> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Ctx<'_>, buf: &mut ReadBuf<'_>) -> P<()> {
        let t = self.get_mut();
        let (c, st, io) = (&mut t.core, &mut t.st, &mut t.inner);
        if buf.remaining() == 0 {
            return Ready(Ok(()));
        }
        let (init, udp) = (buf.filled().len(), st.is_udp());
        if udp {
            if st.pop_udp(buf) {
                return Ready(Ok(()));
            }
        } else if copy_buf(&mut c.plain_in, buf) {
            if buf.remaining() > 0 && !c.raw_in.is_empty() && c.pend_err.is_none() {
                if let Err(e) = st.process_incoming(c, buf, init) {
                    c.pend_err = Some(e);
                }
            }
            return Ready(Ok(()));
        }
        if let Some(e) = c.pend_err.take() {
            return Ready(Err(e));
        } else if st.is_eof() {
            return Ready(Ok(()));
        }
        st.poll_pre_read(c, io, cx)?;
        let resv = if c.rx_bytes >= 256 * 1024 && !udp {
            128 * 1024
        } else {
            buf.remaining().clamp(16 * 1024, 64 * 1024)
        };
        let mut first = !c.raw_in.is_empty();
        loop {
            if !std::mem::take(&mut first) {
                if c.raw_in.is_empty() {
                    c.raw_in.clear();
                }
                let need = c
                    .pend_len
                    .map_or(0, |l| (l + C::TAG_EXTRA).saturating_sub(c.raw_in.len()))
                    .max(resv);
                c.raw_in.reserve(need);
                match ready!(tokio_util::io::poll_read_buf(
                    Pin::new(&mut *io),
                    cx,
                    &mut c.raw_in
                ))? {
                    0 => return Ready(st.on_raw_eof(c)),
                    n => c.rx_bytes += n as u64,
                }
            }
            let r = st.process_incoming(c, buf, init);
            let deliv = if udp {
                st.pop_udp(buf)
            } else {
                buf.filled().len() > init
            };
            match r {
                Ok(()) if deliv || st.is_eof() => return Ready(Ok(())),
                Ok(()) => {}
                Err(e) if deliv => {
                    c.pend_err = Some(e);
                    return Ready(Ok(()));
                }
                Err(e) => return Ready(Err(e)),
            }
        }
    }
}
impl<C: AeadCodec> AsyncWrite for AeadStream<C> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Ctx<'_>, buf: &[u8]) -> P<usize> {
        let t = self.get_mut();
        t.st.on_before_write();
        ready!(poll_drain_tx(&mut t.inner, &mut t.core.write_buf, cx))?;
        let n = t.st.encode_write(buf, &mut t.core.write_buf)?;
        let _ = poll_drain_tx(&mut t.inner, &mut t.core.write_buf, cx)?;
        Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        let t = self.get_mut();
        t.st.on_before_flush(&mut t.core.write_buf)?;
        ready!(poll_drain_tx(&mut t.inner, &mut t.core.write_buf, cx))?;
        Pin::new(&mut t.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Ctx<'_>) -> P<()> {
        let t = self.as_mut().get_mut();
        t.st.on_before_shutdown(&mut t.core.write_buf)?;
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
