# Halo v1 Protocol Overview

**Halo v1** (`halo-v1`) is Fletch's native multi-carrier encrypted proxy protocol designed for high throughput, low tail latency, active-probe resistance, and graceful degradation across hostile or lossy networks.

## 1. Design Goals

1. **Multi-Carrier Continuity**: A single Halo server endpoint natively serves three TLS/QUIC-wrapped carriers on the same host/port:
   - **QUIC / HTTP/3** (UDP, RFC 9000 + HTTP/3 Extended CONNECT `:protocol = webtransport`, optional Salamander obfuscation and port hopping).
   - **HTTP/2** (TCP + TLS 1.3 ALPN `h2`, multiplexed `POST` streams, CDN-compatible when `flow: halo-cdn` is enabled).
   - **TCP + HTTP/1.1 Upgrade** (TCP + TLS 1.3 ALPN `http/1.1` `Upgrade: websocket` with zero-double-encryption TLS 1.3 raw record splicing).
2. **Low Overhead Data Plane**:
   - After initial connection authentication and brief polymorphic traffic morphing, streams transition to **FastStream** (`0xfe` header on authenticated QUIC and HTTP/2 carriers), **Passthrough** (`FRAME_SWITCH_PASSTHROUGH`), or **RawSplice** (`FRAME_SWITCH_DIRECT` for inner TLS 1.3 over TCP).
   - Measured steady-state wire-to-payload ratio in `v0.22.0` is **1.0002x** (`0.02%` framing overhead).
3. **Active-Probe & Replay Resistance**:
   - Unauthenticated requests on TCP/H2/H3 receive realistic HTTP decoy responses (or bounded upstream reverse-proxy fallback) with zero protocol-specific error strings.
   - Default **EKM mode** (`0x01`) binds every authentication token to the outer TLS/QUIC connection via RFC 5705 / RFC 8446 Exported Keying Material (`EXPORTER-halo-v1`), defeating cross-connection relay and replay.
   - A 16-shard rolling-epoch replay cache (`16 x 8,192 = 131,072` entries per epoch) rejects duplicate tokens fail-closed.
4. **Tail-Latency Isolation (QoS)**:
   - On QUIC, Halo separates latency-sensitive interactive streams from bulk transfers via a dedicated `fast_lane` QUIC connection and 3-tier `PriorityQuicBiStream` stream priority (`interactive` / `standard` / `bulk`).
   - Dynamic `auto` carrier racing adapts QUIC headstart (`90..600 ms`) and failure cooldowns (`10..120 s`, reset immediately on network `egress_generation` changes) without falling back on authentication errors.

## 2. Document Map

| Document | Scope |
| --- | --- |
| [specification-v1.md](specification-v1.md) | Normative protocol rules, MUST/SHOULD/MAY requirements, capability negotiation |
| [authentication.md](authentication.md) | Master key KDF, polymorphic profile derivation, token format, EKM/CDN verification, replay cache, rotation |
| [wire-format.md](wire-format.md) | Frame header layout, frame types `0x01..0x08`, flags, padding, `0xfe` FastStream header |
| [state-machine.md](state-machine.md) | Stream lifecycle (`Framed` -> `Passthrough` / `RawSplice` / `FastStream`), half-close, illegal transitions |
| [transport-tcp.md](transport-tcp.md) | HTTP/1.1 WebSocket upgrade, `InnerTlsScanner`, and TLS 1.3 raw record splice |
| [transport-h2.md](transport-h2.md) | HTTP/2 carrier, pooling (`4` conns x `64` streams), server `MAX_CONCURRENT_STREAMS = 256`, rotation |
| [transport-quic.md](transport-quic.md) | QUIC/HTTP3 carrier, `4 MiB` UDP buffers, configurable CC (`bbr`/`cubic`/`new_reno`), `fast_lane`, Auto policy |
| [udp.md](udp.md) | Native QUIC DATAGRAM fragmentation (`FragAssembler`) and Stream-UDP fallback (`FLAG_UDP_COMPACT`) |
| [security.md](security.md) | Threat model, handshake/decoy DoS bounds, EKM vs CDN tradeoffs, morphing limits |
| [compatibility.md](compatibility.md) | Halo `0.19.0+` wire baseline, breaking cleanup notes, and forward extension rules |
| [test-vectors.md](test-vectors.md) | Deterministic byte-exact cryptographic and wire test vectors |
| [benchmarks.md](benchmarks.md) | Reproducible 4-protocol, auth scaling, QoS, and L4 impairment benchmark methodology & `v0.22.0` results |

## 3. Source Code Mapping (Fletch `0.22.0`)

- Core wire codec, auth, replay cache, telemetry, and `HaloStream` state machine: `fletch/src/transport/halo.rs`
- Client outbound, carrier pools, dynamic/fixed `Auto` racing, QoS, UDP relays: `fletch/src/proxy/outbound/halo.rs`
- Server multi-carrier listener (QUIC/H3 + H2 + HTTP/1.1), DoS semaphores, decoy fallback: `fletch/src/inbound/server/halo.rs`
- Controller read-only observability API (`/halo/{stats,carriers,pools,sessions,performance,health}`): `fletch/src/hub/mod.rs`
