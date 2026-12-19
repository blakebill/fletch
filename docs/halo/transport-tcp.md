# Halo v1 TCP Transport (`network: tcp`) & TLS 1.3 Raw Splice

The Halo TCP carrier wraps a single proxy stream inside a TLS 1.3 connection (`ALPN: ["http/1.1"]`) using a standard RFC 6455-shaped HTTP/1.1 WebSocket Upgrade request, with automatic zero-double-encryption **TLS 1.3 Raw Splice** when tunneling inner TLS 1.3 traffic.

## 1. Handshake Wire Format

### Client Request (`build_http1_upgrade_request`)
```http
GET <path> HTTP/1.1\r\n
Host: <sni-or-host>\r\n
Upgrade: websocket\r\n
Connection: Upgrade\r\n
Sec-WebSocket-Key: <16-byte random Base64>\r\n
Sec-WebSocket-Version: 13\r\n
Authorization: Bearer <66-char Halo token>\r\n
User-Agent: Mozilla/5.0 ...\r\n
\r\n
```
- The client exports the 32-byte outer TLS EKM (`EXPORTER-halo-v1` / `halo-v1`) immediately after TLS handshake completion and signs the token with `AUTH_MODE_EKM` (`0x01`), or `AUTH_MODE_CDN` (`0x02`) if `flow: halo-cdn`.
- The HTTP/1.1 upgrade request and the first `FRAME_OPEN_TCP` (with 0-RTT coalesced payload) are written back-to-back into `HaloStream` (`pre_wire_hdr`) so the client saves an entire round trip.

### Server Response
On valid authentication:
```http
HTTP/1.1 101 Switching Protocols\r\n
Upgrade: websocket\r\n
Connection: Upgrade\r\n
X-Halo-Cap: fast1\r\n
\r\n
```
- Client strips the response header via `RespStripMode::Http1Upgrade` (capped at `8,192` bytes) and verifies HTTP status `101`.
- If `X-Halo-Cap: fast1` is present (`http1_has_fast1_cap`), client enables `passthrough_capable = true` for non-TLS inner streams.
- On invalid or missing authentication, the server serves an HTTP/1.1 decoy response (or forwards to the configured `fallback` upstream) and supports up to `MAX_UNAUTHED_DECOY_DIRECT = 8` keep-alive decoy requests before closing.

## 2. TLS 1.3 Raw Record Splice (`RawSplice`)

When `network: tcp` runs in direct EKM mode (`!allow_cdn`), both client and server wrap the outer TLS stream in `RustlsRecordStream<BoxedStream>` (`HaloOuter::Splice`), enabling elimination of double encryption for inner TLS 1.3 connections (HTTPS, DoT, TLS-in-TLS):

1. **Negotiation**: Client sets `FLAG_SPLICE_CAP` (`0x04`) in `FRAME_OPEN_TCP`. Server enables `allow_splice = auth_mode == AUTH_MODE_EKM && !ctx.allow_cdn && (flags & FLAG_SPLICE_CAP != 0)`.
2. **Detection (`InnerTlsScanner`)**:
   - Client inspects outbound bytes for a valid TLS `ClientHello` (`0x16 0x03 ...`). Non-TLS streams (`data[0] != 0x16`) immediately mark `not_tls13 = true` and fall back to `Passthrough` once morphing completes.
   - Client inspects inbound server bytes (skipping TLS 1.3 `ChangeCipherSpec` `0x14` and `HelloRetryRequest` records) for a TLS 1.3 `ServerHello` carrying `supported_versions = 0x0304`.
3. **Record-Boundary Alignment (`TlsRecordTracker`)**:
   - Once `is_tls13 == true`, client waits for the first complete inner TLS 1.3 ApplicationData (`0x17 0x03 0x03`) record boundary on TX.
   - Client emits `FRAME_SWITCH_DIRECT` (`0x05`), flushes `tx_buf`, switches `tx_mode = RawSplice`, and invokes `outer.switch_tx_to_raw()`.
   - Server receives `FRAME_SWITCH_DIRECT`, switches `rx_mode = RawSplice` + `outer.switch_rx_to_raw()`, and sets `server_arm_tx_splice = true`.
   - At the next clean outbound TLS record boundary on server TX, server emits `FRAME_SWITCH_DIRECT`, flushes `tx_buf`, and switches `tx_mode = RawSplice` + `outer.switch_tx_to_raw()`.
4. **Steady-State Result**: Both endpoints copy raw inner TLS 1.3 ciphertext directly over the TCP socket with **zero outer AEAD encryption/decryption** and **zero Halo framing overhead**.

## 3. Measured `v0.17.1` Performance
- Single-stream loopback throughput: **1,347.75 MB/s**
- 4x concurrent loopback throughput: **2,485.13 MB/s**
- Cold TTFB P50: **1.90 ms**
