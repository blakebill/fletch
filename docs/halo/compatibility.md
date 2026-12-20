# Halo v1 Compatibility Policy (`0.19.0+` Baseline)

## 1. Breaking Wire Cleanup in `0.19.0`

Starting in **Fletch `0.19.0`**, legacy `0.17.0` / `0.17.x` / `0.18.x` capability-probing compatibility is intentionally dropped in favor of a cleaner, lower-fingerprint baseline wire profile. **Both client and server must run `0.19.0+`.**

| Item | Pre-`0.19.0` (`0.17.x` / `0.18.x`) | `0.19.0+` Baseline |
| --- | --- | --- |
| Server response header `x-halo-cap: fast1` | Emitted on HTTP/1.1 `101`, H2 `200`, H3 `200` and probed by `H2Stream::cap_probe` / `http1_has_fast1_cap` | **Removed** (zero custom `X-Halo-*` response headers) |
| Client open flag `FLAG_PASSTHROUGH_CAP` (`0x10`) | Sent on `FRAME_OPEN_TCP` / `FRAME_OPEN_UDP` to gate `Passthrough` and `FLAG_UDP_COMPACT` | **Removed** (`0x10` returned to reserved bits `0x10..0x80`) |
| `PEER_CAP_*` runtime fallback state machine | Per-connection `AtomicU8` probing (`UNKNOWN`/`LEGACY`/`FAST1`) and QUIC non-`FastStream` fallback | **Removed** (all peers unconditionally support `FastStream`, `Passthrough`, and `FLAG_UDP_COMPACT`) |
| Unused frame `FRAME_WINDOW_UPDATE` (`0x04`) | Accepted as a 4-byte no-op | **Removed** (receivers reject `0x04` as `InvalidData`) |

### Automated Verification (`0.19.0+`)
- `halo_tun_smoltcp_multi_segment_all_carriers` (`tests/server_listeners.rs`): real `smoltcp` TUN Fake-IP + Sniffer + multi-segment TCP + UDP NAT across all 5 modes (`quic`, `h2`, `tcp`, `auto`, `hybrid`).
- `halo_m1_to_m7_state_auth_qos_smart_api_and_1000x_reload`, `halo_v0182_*`, `halo_h1_*`..`halo_j1_*`: deterministic wire vectors, illegal control frame rejection (including removed `0x04`), adaptive UDP handoff/recovery, and N6 periodic `TargetAddr` refresh.

## 2. Forward Extension Rules

1. **Reserved Flag Bits (`0x10`, `0x20`, `0x40`, `0x80`)**: Senders **MUST** leave unused reserved bits as `0` (`flags & 0xf0 == 0`, keeping `FAST_STREAM_MAGIC = 0xfe` strictly disjoint).
2. **Strict Rejection**: Unknown or unassigned frame types (including `0x04`) **MUST** terminate the stream immediately with `InvalidData`.
3. **Future Breaking Changes**: Any future change that alters the 8-byte frame header, 49-byte token layout, or master key KDF domain string (`"halo-v1 master key 2026"`) **MUST** bump the protocol identifier to `halo-v2`.
