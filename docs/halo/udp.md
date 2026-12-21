# Halo v1 UDP Relay (QUIC DATAGRAM & Stream-UDP)

Halo v1 provides two complementary UDP relay mechanisms selectable via `udp-relay-mode`: `auto` (default: QUIC DATAGRAM with automatic Stream-UDP fallback), `quic` (forced native QUIC DATAGRAM only), and `stream` (forced Stream-UDP over H2/TCP/QUIC stream).

## 1. Native QUIC DATAGRAM Mode (RFC 9221)

Used whenever the active carrier is QUIC (`udp-relay-mode: auto` or `quic`) and the server has `udp: true` (default).

### Datagram Wire Format
```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   flags (1)   |          assoc_id (2)         |  pkt_id (2)   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  pkt_id cont  |  frag_id (1)  | frag_cnt (1)  | TargetAddr?   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     UDP payload slice ...                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **`flags`** (1 byte):
  - `0x01` (`DGRAM_WITH_ADDR`): `TargetAddr` (SOCKS5 encoding) immediately follows byte `6`.
  - `0x00` (`DGRAM_COMPACT`): `TargetAddr` is omitted; receiver reuses the sticky `TargetAddr` previously associated with `assoc_id`.
- **`assoc_id`** (2 bytes BE): Client-allocated UDP association identifier (multiplexes independent client UDP sockets over one QUIC connection).
- **`pkt_id`** (2 bytes BE): Monotonically increasing packet ID per association for fragment reassembly and delivered-PID loss accounting.
- **`frag_id`** (`0..frag_cnt-1`) & **`frag_cnt`** (`1..=255`): Fragment index and total fragment count.

### Fragmentation, Deduplication & Memory Bounds
- Senders split UDP payloads exceeding `max_dgram.max(256) - header_len` (`quic_chunks`) into up to `255` fragments.
- Receivers reassemble fragments via shared `FragAssembler` (`src/proxy/outbound/mod.rs`) with hard DoS and dedup bounds:
  - Maximum `64` concurrent incomplete fragmented packets per peer.
  - Incomplete fragments expire after `5 seconds` (incrementing `fragTimeouts`). Both the client `dial_quic` `1s` tick and server `HaloUdpSessions::{dispatch, sweep_idle, teardown_all}` actively drain expired fragments so active sessions never retain stale partial packets.
  - A `64`-slot completed-PID ring (`5 second` TTL) discards late or duplicate fragments of already-reassembled `pkt_id`s (`0` duplicate deliveries).
  - Oversize or malformed datagrams increment `udp_oversize_drops` and are discarded.
- **Post-Reassembly Loss Accounting**: `UdpPidLossTracker` consumes **actually delivered complete datagrams** (unfragmented `frag_cnt <= 1` or reassembled `FragAssembler::insert -> Some`), rather than raw partial fragments, so losing 1 fragment of a multi-fragment datagram is accurately detected as packet loss instead of falsely treated as received.
- **Client Demux Byte Budget**: `HaloQuicUdpRelay` enforces `MAX_CLIENT_UDP_QUEUED_BYTES = 4 MiB` across queued incoming datagrams (`udp_queued_bytes`), dropping excess packets (`udp_queue_drops`), releasing queued bytes immediately via `drain_queued_on_close` if `primary` closes while H2 fallback continues, and draining remaining counts accurately on `Drop`.
- **Multi-Target `fallback_aid` Non-Compact Fidelity**: When concurrent distinct targets exceed the per-association sticky table (`>128` QUIC targets or `>255` Stream-UDP targets sharing `fallback_aid` / `UDP_FALLBACK_STREAM_AID = 1`), the server never compacts return datagrams for `fallback_aid` (`never_compact_aid: Some(1)` / always emits full `TargetAddr` via existing `DGRAM_WITH_ADDR` / `FLAG_UDP_COMPACT = 0`), and clients avoid overwriting active `fallback_aid` target mappings — preventing cross-target source misattribution with **zero Halo v1 wire-format changes**.

## 2. Stream-UDP Mode (`FRAME_OPEN_UDP` / `FRAME_UDP_DGRAM`)

Used when:
- `network` is `h2` or `tcp`,
- `network: auto` has fallen back to H2 (e.g., UDP blocked/blackholed or degraded),
- `network: quic` with `udp-relay-mode: auto` falls back to a QUIC `FastStream` (`0xfe`) bi-stream, or
- Client explicitly configures `udp-relay-mode: stream`.

### Handshake & Framing
1. Client opens an authenticated Halo stream and sends `FRAME_OPEN_UDP` (`0x06`, `flags = 0x00`, empty payload — or `0xfe 0x06` directly over an authenticated QUIC stream).
2. Each UDP datagram is sent as a `FRAME_UDP_DGRAM` (`0x07`) frame with `stream_id = assoc_id as u32`:
   - Maximum payload size: `MAX_STREAM_UDP_PAYLOAD = MAX_FRAME_PAYLOAD - 280 = 16,104` bytes.
   - **Full address (`flags & FLAG_UDP_COMPACT == 0`)**: Payload begins with SOCKS5-encoded `TargetAddr` followed by raw UDP bytes.
   - **Compact address (`flags & FLAG_UDP_COMPACT != 0`)**: Payload contains raw UDP bytes only; receiver uses the sticky address cached for `assoc_id`.
3. **Baseline Compact Mode (`0.19.0+`)**:
   - Both endpoints unconditionally support `FLAG_UDP_COMPACT` (`0x08`) without header or open-flag negotiation, refreshing the full `TargetAddr` every `15s` or after `>= 30s` send idle.

## 3. `network` x `udp-relay-mode` Matrix & Forced-Mode Guarantees

Explicit user configuration is **never silently overridden**:

| `network` | `udp-relay-mode` | Active UDP Relay Implementation | Automatic Switching / Fallback Behavior |
| --- | --- | --- | --- |
| `auto` | `auto` (default) | `AdaptiveHaloUdpRelay` (primary: QUIC DATAGRAM; fallback: H2 Stream-UDP) | Switches `Primary -> Fallback` on sustained UDP loss/blackhole or QUIC cooldown; traffic-driven `ProbingPrimary` recovery back to QUIC. |
| `quic` | `auto` | `AdaptiveHaloUdpRelay` (primary: QUIC DATAGRAM; fallback: QUIC `FastStream` Stream-UDP) | Switches `Primary -> Fallback` on UDP datagram loss; on underlying `QuicConn` close, triggers shared-fate QUIC connection rebuild. |
| `auto` or `quic` | `quic` (forced) | Raw `HaloQuicUdpRelay` (native QUIC DATAGRAM only) | **Never** switches to Stream-UDP, even under sustained UDP packet loss. |
| `auto`, `quic`, `h2`, or `tcp` | `stream` (forced) | `HaloStreamUdpRelay` (`H2` stream, or `TCP` stream when `network: tcp` / `flow: halo-splice`) | **Never** promotes to native QUIC DATAGRAM. |
| `h2` or `tcp` | `auto` | `HaloStreamUdpRelay` over `H2` / `TCP` | Fixed Stream-UDP matching the configured TCP carrier. |

## 4. Three-Layer State Ownership, RAII Split & Traffic-Driven Recovery

Adaptive UDP separates health detection, carrier gating, and per-session routing into three strict layers with **zero Halo v1 wire-format changes**:

1. **Node Layer (`QuicHealthMonitor` — Unified Cooldown & Canary Owner)**:
   - Single node-level owner for QUIC health (`Healthy` / `Suspect` / `Demoted`), dial cooldown (`cooldown_until_ms`, `consec_fails`, `SlowRace` / dynamic-or-fixed backoff), `canary_in_flight` coordination, connection TX loss, confirmed UDP PID loss, and corroborated bulk-stall samples (merged out of `HaloDial` in `0.19.0`).
   - Gates new TCP/UDP stream carrier selection and blocks session reprobes while `quic_health.is_demoted()` or `quic_health.in_dial_cooldown()` is true.
   - The `dial_quic` UDP demux task holds only `Weak<QuicHealthMonitor>` (breaking the `demux -> QuicHealthMonitor -> HaloQuicPool -> QuicConn` reference cycle), and `HaloOutbound::drop` calls `quic_pool.drain_all()` so idle QUIC connections close promptly while active streams finish.
2. **Connection Layer (`HaloQuicExtra` + `UdpPidLossTracker`)**:
   - Tracks per-connection delivered-PID loss with reorder margin `UDP_PID_REORDER_MARGIN = 4` and evaluation cadence `UDP_PID_EVAL_STEP = 16` (`matured_span <= 60` once `span >= 20`).
   - Ignores duplicate `pkt_id`s, preserves modular `u16` wraparound (`65535 -> 0`), and handles `>= 5s` silence without falsely clearing active degradation.
   - Requires **2-window confirmation** (`bad_windows >= 2` at `>= 800 bps` / `8%` loss, or immediate severe `>= 2500 bps` / `25%` loss over `span >= 24`) to set `udp_loss_degraded = true` and increment `udp_loss_epoch`.
   - **Connection-Owned Recovery Rule**: Session timer expiry **never** blindly clears `udp_loss_degraded`; only observing a real new matured clean window (`loss_bps < 300`, `matured_span >= 16`) clears `udp_loss_degraded = false`.
   - **Connection-Owned Token-Fenced Probe Lease (`0.19.0+`, `UDP_REPROBE_WINDOW_MS = 2,000 ms`)**: Shared `QuicConn` (`HaloQuicExtra`) maintains a single `udp_probe_lease` (`owner_id`, monotonic `token`, `deadline_ms`, `owner: Weak<UdpRelayCore>`, `alive: Arc<AtomicBool>`, and optional `canary_guard: Option<OwnedFlagGuard>`), enforcing **`<= 1` active `ProbingPrimary` session per `QuicConn`** and unified TCP/UDP single-canary exclusivity while sibling relays remain safely on `Fallback`:
     - If the probing owner goes idle past `deadline_ms`, the expired lease is evicted on sibling takeover (or TCP canary check via `HaloDial::reclaim_expired_udp_probe_leases`), transferring any `canary_guard` atomically or releasing it cleanly and transitioning the idle owner `ProbingPrimary -> Fallback` (`"probe-lease-expired"`) **without** stamping connection failure cooldown (`udp_last_reprobe_ms`), so an active sibling session can take over immediately and recover `Primary`.
     - If the probing owner drops or closes (`Drop for AdaptiveHaloUdpRelay`), it immediately marks `alive = false`, releases the token-fenced lease (`release_probe_lease(owner_id, token)`), and drops any held `canary_guard` without stamping failure cooldown for immediate sibling handover.
     - Every exit from `ProbingPrimary` is **token-fenced** (`(owner_id, token)` lease verification + atomic `UdpRelayPhase` transition), so a late wakeup on an evicted owner can never release a new owner's active lease.
3. **Session Layer (`AdaptiveHaloUdpRelay` RAII Wrapper + Drop-Free `UdpRelayCore`)**:
   - Split into a thin RAII handle `AdaptiveHaloUdpRelay` (owning lifecycle teardown on `Drop`) and a drop-free `Arc<UdpRelayCore>` (referenced via `Weak<UdpRelayCore>` from `UdpProbeLease` and `HaloDial.udp_relays` — acquiring **zero locks** on `Drop`, making destructor re-entrancy structurally impossible).
   - Consolidates all per-session phase and probe bookkeeping (`state`, `switched_at_ms`, `probe_token`, `probe_rem_pkts`, `probe_start_epoch`, `probe_reset_seq`, `probe_started_ms`, `reprobe_backoff_ms`, `probe_attempts`) under a single `SyncMutex<UdpRelayPhase>` (never held across `.await`), alongside replaceable `primary`, `active_fb`, and `retired_fb` slots (deriving primary liveness directly from `is_quic_conn_dead(&primary.conn)` instead of mirroring a separate `primary_dead` flag).
   - Timing parameters (`refresh_ms = 15s`, `handoff_drain_ms = 5s`, `reprobe_ms = 15s` base -> `60s` cap) are immutable per-instance `HaloDial` configuration fields (zero global mutable timing statics).
   - **Traffic-Driven Recovery (Zero Idle Probe Spam)**: No background timer transmits synthetic UDP packets when the session is idle. Reprobing starts only on real application `send_to` traffic after backoff expires (`!quic_health.is_demoted() && !quic_health.in_dial_cooldown() && !is_quic_conn_dead(&primary.conn)`) and the connection's token-fenced `udp_probe_lease` is acquired.
   - During `ProbingPrimary`, up to `24` business datagrams (within the `2,000 ms` lease window) are submitted **at-most-once** on `Primary`:
     - **Recovery confirmed (`!udp_loss_degraded`)**: promote node health (`promote_healthy()`) before releasing the probe lease, transition to `Primary`, reset backoff to `15s`, move `active_fb -> retired_fb`, and release the token-fenced lease (`release_probe_lease`).
     - **Genuine wire failure (`udp_loss_epoch` advances, `24`-packet budget exhausted still degraded, or `primary` dies)**: revert to `Fallback`, stamp connection failure cooldown (`udp_last_reprobe_ms`), double backoff (`<= 60s`), refresh `switched_at_ms`, and release the token-fenced lease without clearing `udp_loss_degraded` for sibling relays.
     - **Idle lease expiry (`"probe-lease-expired"`) or owner drop/close**: evict/release the token-fenced lease and transition `ProbingPrimary -> Fallback` **without** stamping `udp_last_reprobe_ms`, enabling immediate active sibling takeover; when a formerly idle session wakes after the connection has recovered, it promotes directly via `"conn-recovered"`.

## 5. Independent Path Close, Bounded Handoff Drain & Shared-Fate Rebuild

- **Independent Path Lifecycle (`UDP_HANDOFF_DRAIN_MS = 5s`)**:
  - Switching `Primary -> Fallback` (`H2Stream`) keeps draining `primary` during the `5s` handoff window; if `primary` closes (`primary_dead = true`), healthy `active_fb` continues uninterrupted.
  - Switching `Fallback -> Primary` moves `active_fb` into `retired_fb` for bounded `5s` reception alongside `primary`. Once `retired_fb.recv_from` returns `Err` (EOF/reset) or `5s` elapses, `retired_fb` is marked `dead = true` and cleared (`None`), releasing the closed stream with zero error propagation or busy-spinning. Subsequent degradation always dials a fresh fallback stream (dead slots are never reused).
- **Shared-Fate `QuicStream` Rebuild (`network: quic` + `udp-relay-mode: auto`)**:
  - Because a `QuicStream` fallback rides the same `QuicConn` as `primary`, closing that `QuicConn` is treated as shared fate rather than an independent fallback failure. The relay evicts the dead `QuicConn`, dials a fresh `HaloQuicUdpRelay` on a new `QuicConn` to replace `primary` (clearing dead `active_fb`), or returns a diagnostic error if redial fails.
- **At-Most-Once Submission**: Every business datagram is submitted to exactly one path (never duplicated across `Primary` and `Fallback`).

## 6. Periodic `TargetAddr` Refresh (Recovery Under Sustained Uplink Loss)

To recover cleanly if a server-side idle sweep or prolonged uplink loss evicts an association's sticky address while the client continues sending without pausing:
- Both `HaloQuicUdpRelay` (`DGRAM_WITH_ADDR = 0x01`) and `HaloStreamUdpRelay` (`FLAG_UDP_COMPACT = 0`) periodically include full `TargetAddr` every `UDP_TARGET_ADDR_REFRESH_MS = 15s` (`last_addr_ms` updated only when the address is actually emitted).
- `HaloQuicUdpRelay` additionally includes `TargetAddr` on the initial `4` packets (`cnt < 4`), after `>= 30s` send idle (`idle_resumed`), or whenever downlink feedback is absent/stale (`last_rx_ms == 0 || now - last_rx_ms >= 15s`, i.e., `rx_stale`).
- Periodic refresh reuses the standard full-address header flags (`DGRAM_WITH_ADDR` / uncompacted `FRAME_UDP_DGRAM`), requiring zero extra wire extensions.

## 7. Session Continuity Boundary

Across carrier switches (`Primary <-> Fallback <-> Primary`), Halo guarantees continuity at the client/TUN boundary while explicitly scoping remote source-port behavior:
- **Preserved (App & TUN Layer)**: Client application 4-tuple `(src_ip, src_port, dst_ip, dst_port)` and Fake-IP reverse mapping remain 100% continuous across carrier transitions, and late pre-switch responses arriving within the `5s` retired handoff drain window are delivered back to the same local socket without drop or Fake-IP cross-talk.
- **Remote Egress Source-Port Boundary**: Switching across distinct carriers (`QUIC <-> H2`) transitions to a different server-side UDP session/socket, which changes the remote-observed server egress `(src_ip, src_port)`.
  - Reachability stays continuous for **any-source** and **migration-capable** UDP services (e.g., DNS, QUIC/HTTP3 with Connection ID migration, STUN/ICE/WebRTC).
  - **Strict-source-pinned UDP services** (services that discard packets whose source port changes mid-session) should pin a single carrier via `udp-relay-mode: quic` or `udp-relay-mode: stream`.
  - Cross-carrier server egress UDP socket reuse is explicitly out of Halo v1 scope unless separately specified.

## 8. Pure Read-Only Observability Counters

All UDP metrics are exposed strictly read-only via `GET /halo/sessions` (`udp` object), `GET /halo/pools`, and `GET /halo/health`:
- `opened`, `active`, `dgramsTx`, `dgramsRx`, `pidsSeen`, `fragsReassembled`, `fragTimeouts`, `dgramsDelivered`, `queueDrops`, `oversizeDrops`, `queuedBytes`.
- **Read-Only Telemetry Boundary**: `HaloTelemetry::{replay_summary, pool_active_streams, pools_json}`, `HaloDial::pool_snapshot`, and `UdpRelayCore::snapshot_json` never mutate pool vectors, health state, retired fallback slots, or active probe leases (and release global telemetry locks before invoking inspection methods or dropping upgraded `Arc` handles). Normal traffic recovery never depends on monitoring polls.
