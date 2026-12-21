# Halo v1 Reproducible Benchmark Methodology & `v0.17.1` Baseline

Raw machine-readable results for Fletch `0.17.1` are stored in [`benchmarks_v0171.json`](../benchmarks/benchmarks_v0171.json).

## 1. Reproducible Command

```powershell
cargo test --release --manifest-path fletch/Cargo.toml --test benchmarks bench_v0171_halo -- --nocapture --test-threads=1
```

- **Environment**: Windows `x86_64`, Fletch `0.17.1` release LTO binary (`fletch.exe` `14,136,832` bytes / `13.48 MiB`), single-process multi-threaded Tokio runtime (`4` workers), loopback + in-process L4 TCP/UDP impairment proxy.
- **Fairness**: All 11 protocol configurations execute in a deterministic Fisher-Yates randomized order (`shuffleSeed = 0x0017010020260001`) against the exact same local dual-mode TCP/UDP benchmark server.

## 2. Same-Environment 4-Protocol Comparison (`v0.17.1`)

| Protocol | Cold TTFB P50 / P99 (ms) | Warm TTFB P50 / P99 (ms) | 1x Throughput (MB/s) | 4x Throughput (MB/s) | UDP RTT P50 / Jitter (ms) | Pool Hit Rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `direct` (baseline) | 0.21 / 0.34 | 0.20 / 0.29 | 4,763.04 | 10,018.79 | 0.04 / 0.01 | — |
| `halo-tcp-splice` | 1.90 / 1.99 | 1.65 / 1.99 | **1,347.75** | **2,485.13** | 0.06 / 0.03 | 0% (per-conn) |
| `vless-reality-vision` | 0.82 / 1.01 | 0.75 / 0.91 | 1,355.27 | 2,324.67 | 0.05 / 0.02 | 0% (per-conn) |
| `halo-h2` | 1.82 / 2.45 | **0.36 / 0.41** | 1,214.44 | **1,703.43** | 0.06 / 0.03 | **100%** |
| `halo-auto-dynamic` | 2.34 / 2.69 | 0.41 / 0.45 | **547.23** | **812.06** | 0.12 / 0.03 | **100%** |
| `halo-quic-cubic` | 2.02 / 2.20 | 0.37 / 0.43 | 455.07 | **802.99** | 0.10 / 0.03 | **100%** |
| `halo-auto-fixed` | 1.83 / 2.08 | **0.33 / 0.40** | 544.12 | 779.26 | 0.11 / 0.03 | **100%** |
| `halo-quic-bbr` | 1.94 / 2.28 | 0.38 / 0.45 | 524.68 | 767.35 | **0.06 / 0.03** | **100%** |
| `tuic-v5` | 2.03 / 2.18 | 0.35 / 0.42 | 534.56 | 572.32 | 0.11 / 0.04 | — |
| `hysteria2-bbr` | 2.17 / 2.33 | 0.38 / 0.70 | 517.40 | 551.76 | 0.09 / 0.04 | — |
| `hysteria2-brutal` | 1.92 / 2.23 | 0.33 / 0.42 | 478.18 | 524.52 | 0.10 / 0.03 | — |

Key telemetry from the same run:
- **Steady-state wire-to-payload ratio**: `1.0011x` (`112,018 B` overhead across `100,665,857 B` payload = **`0.11%`**).
- **Interactive QoS Isolation under 4x Bulk Load**: Idle interactive P50/P99 = `0.33 / 0.55 ms`; under `786.79 MB/s` of 4x concurrent `bulk` streams, interactive P50/P99 = **`1.09 / 1.46 ms`**.

## 3. Multi-User Authentication Scaling

| Users | Latency (`ns/verify`) | Throughput (`ops/s`) |
| ---: | ---: | ---: |
| 1 | `319.4 ns` | `3,130,870` |
| 16 | `1,942.0 ns` | `514,933` |
| 128 | `14,137.7 ns` | `70,733` |
| 1,024 | `111,349.0 ns` | `8,981` |

## 4. In-Process L4 Impairment Matrix (`Auto-Dynamic` vs `Auto-Fixed`)

| Profile | RTT / Jitter / Loss | Auto-Dynamic P50 / P99 (ms) | Auto-Fixed P50 / P99 (ms) | Success Rate |
| --- | --- | ---: | ---: | ---: |
| `LAN` | 2 ms / 0 ms / 0% | 30.96 / 31.01 | 30.98 / 31.01 | 100% / 100% |
| `Good` | 20 ms / 2 ms / 0% | 30.83 / 30.92 | 30.98 / 31.05 | 100% / 100% |
| `Normal` | 60 ms / 5 ms / 0.1% | 92.48 / 93.00 | 92.22 / 92.73 | 100% / 100% |
| `CrossRegion` | 150 ms / 10 ms / 0.5% | **293.38 / 354.95** | 371.29 / 371.29 | 100% / 100% |
| `HighRTT` | 250 ms / 15 ms / 1.0% | **278.54 / 293.93** | 293.99 / 294.19 | 100% / 100% |
| `Weak` | 180 ms / 25 ms / 3.0% | 463.87 / **618.40** | 447.65 / 650.24 | 100% / 100% |
| `Severe` | 250 ms / 40 ms / 5.0% | **308.99 / 324.19** | 586.43 / 727.03 | 100% / 100% |
| `UdpUnreachable` | 80 ms / 5 ms / 100% UDP drop | 185.89 / 186.13 | 185.73 / 186.06 | 100% / 100% |
| `DynamicSwitch` | Blackhole -> 40 ms + egress bump | **186.09 ms** (recovery) | 525.86 ms (recovery) | 100% / 100% |

> **Scope Note**: The impairment matrix runs through an in-process userspace L4 TCP/UDP delay/jitter/loss harness on Windows loopback (not physical kernel `tc netem` or real transoceanic links). Numbers should be read as controlled relative comparisons between policies and protocols under identical impairment parameters.
