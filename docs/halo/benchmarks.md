# Halo v1 Reproducible Benchmark Methodology & `v0.22.0` Baseline

Raw machine-readable results for Fletch `0.22.0` are stored in [`benchmarks_v0220.json`](../benchmarks/benchmarks_v0220.json) (historical baselines preserved in [`benchmarks_v0190.json`](../benchmarks/benchmarks_v0190.json) and [`benchmarks_v0171.json`](../benchmarks/benchmarks_v0171.json)).

## 1. Reproducible Command

```powershell
cargo test --release --manifest-path fletch/Cargo.toml --test benchmarks bench_v0171_halo -- --ignored --nocapture --test-threads=1
```

- **Environment**: Windows `x86_64`, Fletch `0.22.0` release LTO binary (`fletch.exe` `15,529,472` bytes / `14.81 MiB`, SHA-256 `77767BD6B7F9A7800C298FF26344CB353F928AE8D9C5C9C0BAB1E42AA7534395`), single-process multi-threaded Tokio runtime (`4` workers), loopback + in-process L4 TCP/UDP impairment proxy.
- **Fairness**: All 11 protocol configurations execute in a deterministic Fisher-Yates randomized order (`shuffleSeed = 0x0017010020260001`) against the exact same local dual-mode TCP/UDP benchmark server.

## 2. Same-Environment 4-Protocol Comparison (`v0.22.0`)

| Protocol | Cold TTFB P50 / P99 (ms) | Warm TTFB P50 / P99 (ms) | 1x Throughput (MB/s) | 4x Throughput (MB/s) | UDP RTT P50 / Jitter (ms) | Pool Hit Rate | Private RAM |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `direct` (baseline) | 0.27 / 0.35 | 0.17 / 0.27 | 4,369.67 | 9,238.94 | 0.02 / 0.01 | — | 10.23 MiB |
| `vless-reality-vision` | 0.79 / 1.00 | 0.74 / 0.88 | **1,896.81** | **3,368.42** | **0.05 / 0.02** | 0% (per-conn) | **6.18 MiB** |
| `halo-tcp-splice` | 2.16 / 3.01 | 0.31 / 2.19 | 1,783.64 | **2,433.65** | 0.05 / 0.03 | 88% (standby) | 9.98 MiB |
| `halo-h2` | 1.52 / 2.25 | 0.34 / 12.52 | 552.00 | 1,729.71 | 0.07 / 0.03 | **100%** | 10.37 MiB |
| `halo-auto-dynamic` | 1.64 / 1.75 | 0.32 / **0.42** | 556.97 | **907.52** | 0.06 / 0.02 | **100%** | 10.08 MiB |
| `halo-quic-bbr` | 1.78 / 2.13 | 0.35 / 0.47 | 579.37 | 872.73 | 0.06 / 0.03 | **100%** | 11.84 MiB |
| `halo-auto-fixed` | 1.83 / 2.49 | 0.30 / 0.59 | 547.23 | 827.23 | 0.07 / 0.04 | **100%** | 9.37 MiB |
| `halo-quic-cubic` | 1.66 / 1.85 | 0.32 / 0.79 | 542.14 | 796.86 | **0.05 / 0.02** | **100%** | 10.94 MiB |
| `tuic-v5` | 1.62 / 1.84 | **0.26** / 11.51 | 595.38 | 582.91 | **0.05 / 0.02** | — | 9.29 MiB |
| `hysteria2-bbr` | 1.87 / 2.01 | 0.30 / 11.10 | 482.81 | 557.92 | **0.05 / 0.02** | — | 8.08 MiB |
| `hysteria2-brutal` | 1.75 / 1.79 | 0.31 / 13.37 | 570.12 | 537.56 | 0.06 / 0.02 | — | 8.75 MiB |

Key telemetry from the same run:
- **Steady-state wire-to-payload ratio**: `1.0002x` (`101,924 B` overhead across `410,859,596 B` payload = **`0.02%`**, with `602` `FastStream`s and `34` passthrough switches; down `6x` from `0.12%` in `0.19.0` via `0xfe` FastStream over H2 + QUIC).
- **Interactive QoS Isolation under 4x Bulk Load**: Idle interactive P50/P99 = `0.32 / 0.59 ms`; under **`897.68 MB/s`** of 4x concurrent `bulk` streams, interactive P50/P99 = **`0.92 / 1.49 ms`**.
- **TCP Standby Pool & QUIC 0-RTT**: `halo-tcp-splice` standby pool hit rate reached **`88%`** (`63%` in `0.19.0`, `0%` in `0.17.1`), and QUIC accepted **`84`** 0-RTT handshakes with `0` auth/replay/skew/overload failures across `6,573` EKM verifications (`serverAuth` avg `0.01 ms`, max `0.09 ms`).
- **Sequential Memory Reclamation**: Private memory stayed flat at **`6.18 – 11.84 MiB`** across all 11 sequential protocol runs (matching `0.19.0`'s `5.45 – 11.79 MiB` and well below `0.17.1`'s `6.91 – 21.02 MiB`).

## 3. Multi-User Authentication Scaling

| Users | Latency (`ns/verify`) | Throughput (`ops/s`) |
| ---: | ---: | ---: |
| 1 | `241.65 ns` | `4,138,216` |
| 16 | `1,362.30 ns` | `734,053` |
| 128 | `9,735.10 ns` | `102,721` |
| 1,024 | `76,953.50 ns` | `12,995` |

## 4. In-Process L4 Impairment Matrix (`Auto-Dynamic` vs `Auto-Fixed`)

| Profile | RTT / Jitter / Loss | Auto-Dynamic P50 / P99 (ms) | Auto-Fixed P50 / P99 (ms) | Success Rate |
| --- | --- | ---: | ---: | ---: |
| `LAN` | 2 ms / 0 ms / 0% | 31.00 / **31.06** | **30.92** / 31.56 | 100% / 100% |
| `Good` | 20 ms / 2 ms / 0% | 31.03 / 31.09 | **30.96 / 30.98** | 100% / 100% |
| `Normal` | 60 ms / 5 ms / 0.1% | 93.05 / 93.09 | **92.87 / 93.00** | 100% / 100% |
| `CrossRegion` | 150 ms / 10 ms / 0.5% | 185.52 / 618.15 | **170.16 / 186.59** | 100% / 100% |
| `HighRTT` | 250 ms / 15 ms / 1.0% | **278.45 / 278.60** | 278.59 / 278.86 | 100% / 100% |
| `Weak` | 180 ms / 25 ms / 3.0% | **231.54 / 231.64** | 232.59 / 247.61 | 100% / 100% |
| `Severe` | 250 ms / 40 ms / 5.0% | 526.14 / 958.40 | **309.12 / 309.98** | 100% / 100% |
| `UdpUnreachable` | 80 ms / 5 ms / 100% UDP drop | 371.47 / 386.90 | **232.61 / 294.00** | 100% / 100% |
| `DynamicSwitch` | Blackhole -> 40 ms + egress bump | **124.02 ms** (recovery) | 247.70 ms (recovery) | 100% / 100% |

> **Scope Note**: The impairment matrix runs through an in-process userspace L4 TCP/UDP delay/jitter/loss harness on Windows loopback (not physical kernel `tc netem` or real transoceanic links). Numbers should be read as controlled relative comparisons between policies and protocols under identical impairment parameters.
