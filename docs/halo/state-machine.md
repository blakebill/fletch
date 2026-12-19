# Halo v1 Stream State Machine

Each TCP proxy stream in Halo v1 follows a deterministic, bidirectional state machine with independent `tx_mode` and `rx_mode` transitions (`Framed`, `Passthrough`, `RawSplice`), or enters `FastStream` immediately at stream open.

## 1. High-Level Stream Lifecycle

```text
                      +-----------------------------------+
                      | Stream Open (H3 / H2 / HTTP 1.1)  |
                      +-----------------+-----------------+
                                        |
              +-------------------------+-------------------------+
              | peer_cap == fast1 &&                              | default / legacy /
              | carrier in {H2, QUIC}                             | TCP splice-capable
              v                                                   v
  +-----------------------+                           +-----------------------+
  |      FastStream       |                           |        Framed         |
  | (0xfe + TargetAddr +  |                           | (FRAME_OPEN_TCP +     |
  |  raw carrier bytes)   |                           |  morphed FRAME_DATA)  |
  +-----------------------+                           +-----------+-----------+
                                                                  |
                                        +-------------------------+-------------------------+
                                        | morph exhausted &&                                | inner TLS 1.3 detected &&
                                        | passthrough_capable                               | splice_capable && EKM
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
| `Framed -> Passthrough` | `tx_morph_frames == 0 \|\| tx_morph_rem == 0`, `passthrough_capable == true`, and not waiting for TLS 1.3 splice | `FRAME_SWITCH_PASSTHROUGH` (`0x08`, `len = 0`, `flags = 0`) | Switches `rx_mode = Passthrough`; enables `set_batch_records(true)` on TCP splice wrapper; flushes remaining `rx_buf` as raw bytes. |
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
  - If the caller invokes `poll_read` without writing, `ReadFlushTimer` fires and `poll_read` emits an empty `FRAME_OPEN_TCP`, setting `need_flush = true`.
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
| `FRAME_WINDOW_UPDATE` with `FLAG_PADDED` or `payload_len != 4` | Reject (`InvalidData`) |
| `FRAME_SWITCH_DIRECT` with `payload_len != 0`, `FLAG_PADDED`, `!splice_capable`, or `rx_mode != Framed` | Reject (`InvalidData`) |
| `FRAME_SWITCH_PASSTHROUGH` with `payload_len != 0`, `FLAG_PADDED`, `rx_mode != Framed`, or server receiving it when `!passthrough_capable` | Reject (`InvalidData`) |
| Unknown `frame_type` | Reject (`InvalidData`) |
| EOF on outer stream while `resp_strip != None` or `rx_buf` holds an incomplete frame | Reject (`UnexpectedEof`) |
