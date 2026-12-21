# Halo v1 Stream, Carrier & Adaptive UDP State Machine

Each TCP proxy stream in Halo v1 follows a deterministic, bidirectional state machine with independent `tx_mode` and `rx_mode` transitions (`Framed`, `Passthrough`, `RawSplice`), or enters `FastStream` immediately at stream open. Above individual streams, Halo v1 runs explicit carrier health, adaptive UDP, and sliding-window bulk/fast-lane scheduling state machines.

## 1. High-Level Stream Lifecycle

```text
                      +-----------------------------------+
                      | Stream Open (H3 / H2 / HTTP 1.1)  |
                      +-----------------+-----------------+
                                        |
              +-------------------------+-------------------------+
              | Authenticated QUIC      | H2 / TCP HTTP/1.1       |
              | proxy stream            | (framed + morphing)     |
              v                                                   v
  +-----------------------+                           +-----------------------+
  |      FastStream       |                           |        Framed         |
  | (0xfe + TargetAddr +  |                           | (FRAME_OPEN_TCP +     |
  |  raw carrier bytes)   |                           |  morphed FRAME_DATA)  |
  +-----------------------+                           +-----------+-----------+
                                                                  |
                                        +-------------------------+-------------------------+
                                        | morph exhausted &&                                | inner TLS 1.3 detected &&
                                        | (!splice || !tls13)                               | splice_capable && EKM
                                        v                                                   v
                            +-----------------------+                           +-----------------------+
                            |      Passthrough      |                           |       RawSplice       |
                            | (FRAME_SWITCH_PASS-   |                           | (FRAME_SWITCH_DIRECT  |
                            |  THROUGH -> raw bytes)|                           |  -> outer TLS bypass) |
                            +-----------------------+                           +-----------------------+
```

## 2. Mode Transitions (`tx_mode` and `rx_mode`)

`tx_mode` and `rx_mode` transition **independently** per direction to avoid round-trip stalls:

| Transition | Trigger (Sender TX) | Wire Marker | Receiver Action (RX) |
| --- | --- | --- | --- |
| `Framed -> Passthrough` | `tx_morph_rem == 0` and not waiting for TLS 1.3 splice | `FRAME_SWITCH_PASSTHROUGH` (`0x08`, `len = 0`, `flags = 0`) | Switches `rx_mode = Passthrough`; enables `set_batch_records(true)` on TCP splice wrapper; flushes remaining `rx_buf` as raw bytes. |
| `Framed -> RawSplice` (Client TX) | `InnerTlsScanner` confirmed inner TLS 1.3 (`ClientHello` + `ServerHello` with `supported_versions = 0x0304`) and first inner ApplicationData (`0x17 0x03 0x03`) record ends cleanly | `FRAME_SWITCH_DIRECT` (`0x05`, `len = 0`, `flags = 0`) | Server switches `rx_mode = RawSplice`, calls `outer.switch_rx_to_raw()`, and sets `server_arm_tx_splice = true`. |
| `Framed -> RawSplice` (Server TX) | `server_arm_tx_splice == true` and outbound TLS record tracker reaches a clean record boundary | `FRAME_SWITCH_DIRECT` (`0x05`, `len = 0`, `flags = 0`) | Client switches `rx_mode = RawSplice` and calls `outer.switch_rx_to_raw()`. |

### Pending Switch Drain Rule
When a sender queues `FRAME_SWITCH_PASSTHROUGH` or `FRAME_SWITCH_DIRECT`:
1. The switch control frame is appended to `tx_buf` after any preceding `FRAME_DATA` bytes.
2. `tx_switch_pending` is set to `Some(PendingSwitch::{Passthrough | RawSplice})`.
3. `tx_mode` **MUST NOT** change until `tx_buf` is completely flushed to the outer stream (`drain_tx` completes).
4. Only after the last byte of the switch frame leaves `tx_buf` does `drain_tx` promote `tx_mode` (and call `outer.switch_tx_to_raw()` for `RawSplice`).

## 3. Half-Close & Read-Flush Semantics

- **Server-Speaks-First Protocols (SSH / SMTP / MySQL)**:
  - On client open, `FRAME_OPEN_TCP` is deferred briefly so the first application write can coalesce 0-RTT payload into `FRAME_OPEN_TCP`.
  - If the caller invokes `poll_read` without writing, `ReadFlushTimer` (`5 ms`) fires and `poll_read` emits an empty `FRAME_OPEN_TCP`, setting `need_flush = true`.
  - **Concurrency Invariant**: `poll_read` **ONLY** drives `drain_tx` / `poll_flush` when `need_flush == true`. Once `poll_write` or `poll_flush` takes ownership of TX (`need_flush = false`), `poll_read` **MUST NOT** poll `outer.poll_write`, preventing cross-task waker stealing when `HaloStream` is split via `tokio::io::split`.
- **Half-Close (`poll_shutdown`)**:
  - In `Framed` mode (when no switch is pending and `tx_fin_sent == false`), `poll_shutdown` emits `FRAME_FIN` (`flags = FLAG_FIN`, `len = 0`), flushes `tx_buf`, and then shuts down the outer write half.
  - In `Passthrough`, `RawSplice`, or `FastStream` mode, `poll_shutdown` flushes and delegates directly to `outer.poll_shutdown`.
  - On receiving `FRAME_FIN` or `FRAME_DATA` with `FLAG_FIN`, the receiver sets `rx_eof = true` and returns `0` bytes (clean EOF) after draining buffered `plain_out`.

## 4. Strict Rejection Matrix (Illegal Inputs)

Every illegal transition increments `HaloTelemetry::global().illegal_frame_rejects` and returns `io::ErrorKind::InvalidData`:

| Condition | Result |
| --- | --- |
| `payload_len > 16,384` | Reject (`InvalidData`) |
| `FLAG_PADDED` with `payload_len < 2` or `2 + pad_len > payload_len` | Reject (`InvalidData`) |
| `FRAME_FIN` with non-empty unpadded payload | Reject (`InvalidData`) |
| `FRAME_SWITCH_DIRECT` with `payload_len != 0`, `FLAG_PADDED`, `!splice_capable`, or `rx_mode != Framed` | Reject (`InvalidData`) |
| `FRAME_SWITCH_PASSTHROUGH` with `payload_len != 0`, `FLAG_PADDED`, or `rx_mode != Framed` | Reject (`InvalidData`) |
| Unknown or unassigned `frame_type` (including removed `0x04`) | Reject (`InvalidData`) |
| EOF on outer stream while `resp_strip != None` or `rx_buf` holds an incomplete frame | Reject (`UnexpectedEof`) |

## 5. Carrier Health & Adaptive UDP State Machine

### Node-Level Carrier Health (`QuicHealthMonitor` — Unified Cooldown & Canary Owner)

```text
  +-----------+   sustained TX/UDP loss or corroborated   +-----------+
  |  Healthy  | ---------------- bulk stall ------------> |  Demoted  |
  | (QUIC ok) | <------ single canary passes gate ------- | (H2/TCP)  |
  +-----------+                                           +-----------+
        |                                                       ^
        +--- transient dial/loss anomaly ---> [ Suspect ] ------+
              (warm H2 preferred while suspect)
```

- **Unified Node-Level Ownership (`0.19.0+`)**: `QuicHealthMonitor` is the single node-level owner for health state (`Healthy` / `Suspect` / `Demoted`), dial failure cooldown (`cooldown_until_ms`, `consec_fails`, `SlowRace` / dynamic-or-fixed backoff), and `canary_in_flight` exclusivity across both TCP and UDP recovery paths (`HaloDial` holds no duplicate cooldown/fail counters). Before TCP claims a canary, `HaloDial::reclaim_expired_udp_probe_leases` evicts any expired UDP probe leases so an idle UDP prober can never wedge TCP recovery.
- **TCP Carrier Selection Scope (New Streams Only)**: In `network: auto`, carrier selection (`QUIC` vs `H2`/`TCP`) and `QuicHealthMonitor` demotion/recovery apply **exclusively to newly opened TCP streams**. Already-established TCP streams stay pinned to their opening carrier connection (draining gracefully until EOF/close) and **never migrate mid-connection**.
- **Cold-Start Headstart & Prewarm Guard**: On cold `network: auto`, `AUTO_QUIC_HEADSTART_MS = 90 ms` starts the H2 fallback race promptly if initial UDP packets stall. Background pool prewarming (`spawn_prewarm_quic_fast_lane` and `spawn_prewarm_h2_pool`) is deferred until `opened_reqs >= 2` so a single cold latency/delay probe does not trigger simultaneous multi-connection handshake bursts.
- **Persistent Tunnel Health Hygiene**: `PriorityQuicBiStream` requires `HEALTH_MIN_BULK_BYTES = 256 KiB` before emitting bulk-stall health samples, resets the RX health window on new outbound writes after `>= 80 ms` idle or `< 256 KiB` RX, and excludes long think-time idle pauses (`>= 1500 ms` / trailing `>= 500 ms` EOF gaps). `QuicHealthMonitor::record_bulk_sample` requires `3` consecutive `< 20 Mbps` windows (`gap <= 2000 ms`) when TX/UDP loss is clean (`tx_loss < 1%`, `udp_loss < 2%`), while retaining fast `2`-strike demotion under active loss.
- **Pure Read-Only Telemetry Boundary**: Monitoring endpoints (`GET /halo/pools`, `GET /halo/sessions`, `GET /halo/health`, `HaloDial::pool_snapshot`, `QuicHealthMonitor::*_ro`, `UdpRelayCore::snapshot_json`) perform strictly read-only inspection with zero `retain`/expiry/state mutations and release the global `HaloTelemetry` mutex before calling `pool_snapshot` or dropping upgraded `Arc`s. Normal recovery never relies on telemetry polling.

### Session-Level Adaptive UDP (`AdaptiveHaloUdpRelay` RAII Wrapper + `UdpRelayCore`)

```text
                conn udp_loss_degraded /
                quic_health demoted or cooldown / primary conn closed
  +-----------+ ------------------------------------> +------------+
  |  Primary  |                                       |  Fallback  |
  |  (QUIC)   | <------- recovery confirmed --------- | (H2/Stream)|
  +-----------+   (active_fb -> RetiredDrain 5s)      +-----+------+
        ^                                                   |
        |                            backoff (15s->60s) expired
        |                            && active send_to traffic
        |                            && acquire token-fenced udp_probe_lease
        |                                                   v
        |                                           +----------------+
        +---------- !udp_loss_degraded -------------| ProbingPrimary |
                    (promote_healthy(),             | (<=24 pkts /   |
                     reset backoff = 15s,           |  2,000ms lease)|
                     release fenced lease)          +-------+--------+
                                                            |
                                  +-------------------------+-------------------------+
                                  | wire failure (loss epoch /                        | idle past deadline_ms
                                  | budget exhausted / primary dead):                 | ("probe-lease-expired")
                                  | stamp udp_last_reprobe_ms,                        | or owner Drop:
                                  | backoff *= 2 (max 60s),                           | evict/release lease,
                                  | release fenced lease                              | NO failure cooldown stamp
                                  v                                                   v
                          [ back to Fallback ]                                [ back to Fallback ]
                                                                          (active sibling takes over)
```

- **Drop-Free `UdpRelayCore` & Consolidated `SyncMutex<UdpRelayPhase>` (`0.19.0+`)**:
  - `AdaptiveHaloUdpRelay` is an RAII wrapper owning `Arc<UdpRelayCore>`; `UdpProbeLease` and `HaloDial.udp_relays` hold only `Weak<UdpRelayCore>` (whose `Drop` acquires zero locks), eliminating destructor lock re-entrancy structurally without global test hooks.
  - All per-session state (`Primary` / `Fallback` / `ProbingPrimary`), `probe_token`, probe counters, and backoff live inside a single `SyncMutex<UdpRelayPhase>` (never held across `.await`), preventing concurrent `ensure_fallback` / `try_enter_probing` races from clobbering `ProbingPrimary` without releasing its lease. Primary liveness is derived directly from `is_quic_conn_dead(&primary.conn)` (no duplicated `primary_dead` mirror).
- **Connection-Owned Token-Fenced Probe Lease (`UDP_REPROBE_WINDOW_MS = 2,000 ms`)**:
  - `HaloQuicExtra::udp_probe_lease` stores `(owner_id, monotonic token, deadline_ms, owner: Weak<UdpRelayCore>, alive: Arc<AtomicBool>, canary_guard: Option<OwnedFlagGuard>)` on the shared `QuicConn`, enforcing `<= 1` probing session per `QuicConn` and unified single-canary exclusivity across TCP/UDP.
  - When a probing owner goes idle past `deadline_ms` or drops/closes, its lease is evicted/released (`ProbingPrimary -> Fallback`, reason `"probe-lease-expired"`, transferring or dropping `canary_guard`) **without** stamping `udp_last_reprobe_ms`, so active sibling sessions immediately take over probing and recover `Primary` (and a later wakeup on the idle session promotes via `"conn-recovered"`).
  - Every `ProbingPrimary` exit is gated by `(owner_id, token)` lease verification (`release_probe_lease`) and atomic `UdpRelayPhase` transition, ensuring late wakeups on an evicted owner can never release a subsequent owner's lease.
- **`RetiredDrain` (`UDP_HANDOFF_DRAIN_MS = 5s`)**: When transitioning `Fallback -> Primary`, the previous fallback slot moves into `retired_fb` and continues draining in `recv_from` alongside `primary` for up to `5s` (or until EOF/error), after which it is marked `dead = true` and dropped. Dead fallback slots are never reused.
- **Shared-Fate Rebuild & Zero Wire Changes**: When `udp-relay-mode: auto` runs on `network: quic` (where fallback is a `QuicStream` on the same `QuicConn`), closing the underlying `QuicConn` evicts the dead connection and rebuilds `primary` on a fresh `QuicConn`. All internal `0.19.0+` state consolidations preserve **zero Halo v1 wire-format changes** and maintain the cross-carrier source-continuity boundary documented in `docs/halo/udp.md`.

## 6. Sliding-Window Bulk Classification, `fast_lane` Rotation & Upload Bounds

### 500 ms Sliding-Window Byte-Rate Classification
Both QUIC (`PriorityQuicBiStream`) and H2 (`H2Stream` / `H2BulkState`) classify non-interactive streams dynamically using a `500 ms` tumbling window rather than monotonic lifetime byte counters:
- **Promote**: `win_bytes >= 128 KiB` within `500 ms` -> marks stream as bulk (`PRIORITY_BULK` on QUIC, `bulk_streams += 1`).
- **Demote**: once `elapsed >= 500 ms`, if `promoted && (win_bytes < 32 KiB || elapsed >= 1000 ms)` -> restores normal/interactive priority (`PRIORITY_INIT` on QUIC, `bulk_streams -= 1`) and resets the window.
- **Pinned Bulk & Balance**: Explicit `traffic-class: bulk` pins `bulk` for the stream's lifetime (`pinned = true`). `Drop` decrements `bulk_streams` strictly iff the stream is currently promoted.

### `fast_lane` Isolation, Rotation & Warm-CWND Reuse
- Pooled carriers maintain `H2_POOL_WIDTH = 4` / `QUIC_POOL_WIDTH = 4` general connections plus a dedicated `fast_lane` connection for interactive/low-latency streams (and overflow small `Standard` streams on H2 when all general connections have `bulk_streams > 0`).
- **Anti-Poisoning Rotation (`HaloH2Pool::pick_fast_lane`)**: If a stream routed onto `h2_pool.fast_lane` crosses into bulk (`bulk_streams > 0`), `pick_fast_lane` moves that connection into general `entries` (when capacity permits) and clears `fast_lane = None` so a fresh clean `fast_lane` is prewarmed instead of permanently stranding probes on bulk connections.
- **Warm-CWND Tie-Breaking (`HaloH2Pool::pick_best`)**: Ties on `(bulk_streams, active)` prefer the most recently used connection (`Reverse(last_used_ms)`) so sequential small requests reuse warm TCP CWND rather than rotating onto cold-IW10 idle prewarmed sockets.

### Asymmetric Upload Backpressure & BBR Bloat Clamping
- **H2 (`src/transport/h2.rs`)**: Client `H2_CLIENT_MAX_SEND_BUF = 256 KiB` and server `H2_SERVER_STREAM_WINDOW = 2 MiB` bound client-to-server upload queueing on asymmetric uplinks while keeping downlink `H2_STREAM_WINDOW = 8 MiB`, `H2_CONN_WINDOW = 32 MiB`, and server `H2_MAX_SEND_BUF = 1 MiB` for `400+ Mbps` downloads.
- **QUIC (`src/proxy/outbound/mod.rs`)**: `256 KiB` initial window, `initial_rtt = 65 ms`, `ack_eliciting_threshold = 1`, server RX windows `2 MiB / 16 MiB` vs client RX windows `8 MiB / 32 MiB`, and `QuicBbrController` downward `bloat_cap` clamp (`min(b.window(), bloat_cap)`) once `srtt > 1.6 * min_rtt` with `>= 20 ms` queue guard.
