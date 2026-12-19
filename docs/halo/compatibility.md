# Halo v1 Compatibility Matrix & Extension Policy

## 1. Bidirectional Version Compatibility (`0.17.0 <-> 0.17.1`)

Fletch `0.17.1` preserves 100% bidirectional wire compatibility with legacy `0.17.0` Halo clients and servers across all three carriers (`quic`, `h2`, `tcp`) and both UDP relay modes (QUIC DATAGRAM and Stream-UDP):

| Client | Server | TCP Mode Negotiated | Stream-UDP Mode Negotiated | Automated Verification |
| --- | --- | --- | --- | --- |
| `0.17.1` | `0.17.1` | `FastStream` (`0xfe`) on pooled H2/QUIC (`x-halo-cap: fast1`); `Passthrough` / `RawSplice` on TCP/first stream | `FLAG_UDP_COMPACT` (`0x08`) enabled | `halo_tun_smoltcp_multi_segment_and_0170_0171_interop` |
| `0.17.1` | `0.17.0` (Legacy) | No `x-halo-cap: fast1` -> client marks `PEER_CAP_LEGACY`; stays in `Framed` mode (never sends `0xfe` or `0x08`) | Full `TargetAddr` on every `FRAME_UDP_DGRAM` (`FLAG_UDP_COMPACT = 0`) | `halo_tun_smoltcp_multi_segment_and_0170_0171_interop` |
| `0.17.0` (Legacy) | `0.17.1` | Client sends `FLAG_PASSTHROUGH_CAP = 0` -> server stays in `Framed` mode (never sends `FRAME_SWITCH_PASSTHROUGH`) | Server sees `FLAG_PASSTHROUGH_CAP = 0` on `FRAME_OPEN_UDP` -> always includes full `TargetAddr` | `halo_tun_smoltcp_multi_segment_and_0170_0171_interop` |

## 2. Why Capability Gating Exists (Root Cause Fixed in `0.17.1`)

In early `0.17.1` development, two unnegotiated optimizations caused `ERR_CONNECTION_RESET` against legacy `0.17.0` peers (especially noticeable in TUN mode where every TCP connection sends multi-segment HTTP/TLS payloads):
1. Emitting `FRAME_SWITCH_PASSTHROUGH` (`0x08`) to a `0.17.0` server that did not recognize frame type `0x08` caused the server to reject the stream as an unexpected frame.
2. Inverting `FLAG_UDP_ADDR` -> `FLAG_UDP_COMPACT` (`0x08`) without negotiating capability caused `0.17.0` peers to misparse Stream-UDP headers.

Both issues were permanently resolved by introducing:
- Server advertisement header `x-halo-cap: fast1` on HTTP/1.1 `101`, HTTP/2 `200`, and HTTP/3 `200`.
- Client capability bit `FLAG_PASSTHROUGH_CAP` (`0x10`) on `FRAME_OPEN_TCP` and `FRAME_OPEN_UDP`.
- Full automated TUN `smoltcp` multi-segment bidirectional interop tests covering `0.17.1 -> 0.17.0`, `0.17.0 -> 0.17.1`, and `0.17.1 -> 0.17.1` across `quic`, `h2`, `tcp`, and `auto`.

## 3. Forward Extension Rules (Halo v1.x)

To prevent future regressions when adding new Halo v1.x capabilities:
1. **Never send an unrecognized frame type or redefined flag bit without mutual capability negotiation.**
2. **Header Capability Tokens**: Future capabilities **MAY** be appended as comma-separated tokens in `x-halo-cap` (e.g., `x-halo-cap: fast1,ext2`); receivers **MUST** match individual tokens case-insensitively.
3. **Reserved Flag Bits (`0x20`, `0x40`, `0x80`)**: Senders **MUST** leave unused reserved bits as `0`.
4. **Breaking Wire Changes**: Any change that alters the 8-byte frame header, token length (`49 B`), or master key KDF domain string (`"halo-v1 master key 2026"`) **MUST** bump the protocol identifier to `halo-v2` rather than overloading `halo-v1`.
