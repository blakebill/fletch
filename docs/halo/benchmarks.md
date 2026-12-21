# Halo v1 Reproducible Benchmark Methodology & `v0.19.0` Baseline

Raw machine-readable results for Fletch `0.19.0` are stored in [`benchmarks_v0190.json`](../benchmarks/benchmarks_v0190.json) (historical `0.17.1` baseline preserved in [`benchmarks_v0171.json`](../benchmarks/benchmarks_v0171.json)).

## 1. Reproducible Command

```powershell
cargo test --release --manifest-path fletch/Cargo.toml --test benchmarks bench_v0171_halo -- --ignored --nocapture --test-threads=1
```

- **Environment**: Windows `x86_64`, Fletch `0.19.0` release LTO binary (`fletch.exe` `15,059,456` bytes / `14.36 MiB`), single-process multi-threaded Tokio runtime (`4` workers), loopback + in-process L4 TCP/UDP impairment proxy.
- **Fairness**: All 11 protocol configurations execute in a deterministic Fisher-Yates randomized order (`shuffleSeed = 0x0017010020260001`) against the exact same local dual-mode TCP/UDP benchmark server.

## 2. Same-Environment 4-Protocol Comparison (`v0.19.0`)

| Protocol | Cold TTFB P50 / P99 (ms) | Warm TTFB P50 / P99 (ms) | 1x Throughput (MB/s) | 4x Throughput (MB/s) | UDP RTT P50 / Jitter (ms) | Pool Hit Rate | Private RAM |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `direct` (baseline) | 0.27 / 0.29 | 0.25 / 0.31 | 1,223.71 | 9,485.42 | 0.02 / 0.01 | — | 11.79 MiB |
| `vless-reality-vision` | 0.87 / 0.89 | 0.84 / 0.94 | 1,665.94 | **3,894.74** | 0.05 / 0.02 | 0% (per-conn) | **5.45 MiB** |
| `halo-tcp-splice` | 1.68 / 1.91 | 0.38 / 1.78 | **2,016.59** | **2,650.15** | 0.05 / 0.03 | 63% (standby) | 9.61 MiB |
| `halo-h2` | 1.63 / 1.77 | 0.39 / 0.44 | 1,317.05 | **1,957.93** | 0.09 / 0.06 | **100%** | 9.11 MiB |
| `halo-quic-cubic` | 1.81 / 1.98 | 0.35 / **0.42** | **745.09** | **1,092.43** | **0.05 / 0.03** | **100%** | 10.18 MiB |
| `halo-quic-bbr` | 1.83 / 2.08 | **0.33** / 0.44 | 715.10 | 1,003.58 | 0.06 / 0.03 | **100%** | 11.16 MiB |
| `halo-auto-fixed` | 1.86 / 1.99 | 0.35 / 0.57 | 706.10 | 1,003.34 | 0.10 / 0.04 | **100%** | 9.21 MiB |
| `halo-auto-dynamic` | 2.04 / 2.45 | 0.36 / 0.49 | 632.57 | 867.41 | 0.10 / 0.04 | **100%** | 11.25 MiB |
| `hysteria2-bbr` | 1.77 / 1.88 | 0.35 / 0.43 | 656.24 | 715.67 | **0.05 / 0.02** | — | 10.73 MiB |
| `tuic-v5` | 1.68 / 1.88 | 0.36 / 0.46 | 730.71 | 704.09 | 0.05 / 0.03 | — | 9.85 MiB |
| `hysteria2-brutal` | 1.79 / 2.02 | 0.35 / 11.89 | 575.09 | 607.35 | 0.11 / 0.03 | — | 8.63 MiB |

Key telemetry from the same run:
- **Steady-state wire-to-payload ratio**: `1.0012x` (`121,852 B` overhead across `100,666,084 B` payload = **`0.12%`**, with `574` unconditional `FastStream`s).
- **Interactive QoS Isolation under 4x Bulk Load**: Idle interactive P50/P99 = `0.33 / 0.42 ms`; under **`1,088.20 MB/s`** of 4x concurrent `bulk` streams, interactive P50/P99 = **`0.69 / 1.26 ms`**.
- **Sequential Memory Reclamation**: Private memory stayed flat at **`5.45 – 11.79 MiB`** across all 11 sequential protocol runs (down `40%–55%` vs `0.17.1`'s `6.91 – 21.02 MiB`).

## 3. Multi-User Authentication Scaling

| Users | Latency (`ns/verify`) | Throughput (`ops/s`) |
| ---: | ---: | ---: |
| 1 | `236.3 ns` | `4,232,804` |
| 16 | `1,329.5 ns` | `752,191` |
| 128 | `9,669.2 ns` | `103,421` |
| 1,024 | `76,161.8 ns` | `13,130` |

## 4. In-Process L4 Impairment Matrix (`Auto-Dynamic` vs `Auto-Fixed`)

| Profile | RTT / Jitter / Loss | Auto-Dynamic P50 / P99 (ms) | Auto-Fixed P50 / P99 (ms) | Success Rate |
| --- | --- | ---: | ---: | ---: |
| `LAN` | 2 ms / 0 ms / 0% | 31.07 / **31.12** | 30.99 / 46.59 | 100% / 100% |
| `Good` | 20 ms / 2 ms / 0% | 30.92 / 31.11 | 30.89 / 31.04 | 100% / 100% |
| `Normal` | 60 ms / 5 ms / 0.1% | **92.47 / 92.93** | 153.92 / 186.19 | 100% / 100% |
| `CrossRegion` | 150 ms / 10 ms / 0.5% | 355.86 / 369.77 | **294.53 / 340.57** | 100% / 100% |
| `HighRTT` | 250 ms / 15 ms / 1.0% | **463.56 / 557.57** | 556.02 / 588.16 | 100% / 100% |
| `Weak` | 180 ms / 25 ms / 3.0% | 433.41 / 448.36 | **232.42 / 232.45** | 100% / 100% |
| `Severe` | 250 ms / 40 ms / 5.0% | 601.77 / 602.52 | **462.90 / 479.30** | 100% / 100% |
| `UdpUnreachable` | 80 ms / 5 ms / 100% UDP drop | 185.24 / 185.61 | 170.19 / 185.29 | 100% / 100% |
| `DynamicSwitch` | Blackhole -> 40 ms + egress bump | 310.16 ms (recovery) | 309.89 ms (recovery) | 100% / 100% |

> **Scope Note**: The impairment matrix runs through an in-process userspace L4 TCP/UDP delay/jitter/loss harness on Windows loopback (not physical kernel `tc netem` or real transoceanic links). Numbers should be read as controlled relative comparisons between policies and protocols under identical impairment parameters.
