# Halo v1 Reproducible Benchmark Methodology & `v0.23.0` Baseline

Raw machine-readable results for Fletch `0.23.0` are stored in [`benchmarks_v0230.json`](../benchmarks/benchmarks_v0230.json) (historical baselines preserved in [`benchmarks_v0220.json`](../benchmarks/benchmarks_v0220.json), [`benchmarks_v0190.json`](../benchmarks/benchmarks_v0190.json), and [`benchmarks_v0171.json`](../benchmarks/benchmarks_v0171.json)).

## 1. Reproducible Command

```powershell
cargo test --release --manifest-path fletch/Cargo.toml --features bench --test benchmarks -- --ignored --exact halo::bench_v0171_halo_four_protocol_and_impairment_matrix --nocapture --test-threads=1
```

- **Environment**: Windows `x86_64`, Fletch `0.23.0` release LTO binary (`fletch.exe` `16,468,992` bytes / `15.71 MiB`, SHA-256 `88B3EE8D569C073BB2011A0ECD62E39471A7F5535187CCC7ABAB129085D681F0`), single-process multi-threaded Tokio runtime (`4` workers, `1 ms` Windows timer guard mirroring `main.rs`), loopback + in-process L4 TCP/UDP impairment proxy.
- **Fairness**: All 11 protocol configurations execute in a deterministic Fisher-Yates randomized order (`shuffleSeed = 0x0017010020260001`) against the exact same local dual-mode TCP/UDP benchmark server.

## 2. Same-Environment 4-Protocol Comparison (`v0.23.0`)

| Protocol | Cold TTFB P50 / P99 (ms) | Warm TTFB P50 / P99 (ms) | 1x Throughput (MB/s) | 4x Throughput (MB/s) | UDP RTT P50 / Jitter (ms) | Pool Hit Rate | Private RAM |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `direct` (baseline) | 0.28 / 0.30 | 0.27 / 0.34 | 2,957.38 | 1,450.05 | 0.03 / 0.01 | — | 10.23 MiB |
| `vless-reality-vision` | 0.89 / 0.95 | 0.89 / 0.97 | **1,598.43** | **3,239.13** | **0.05 / 0.02** | 0% (per-conn) | **6.68 MiB** |
| `halo-tcp-splice` | 0.96 / 1.14 | 0.36 / 0.55 | 1,455.07 | **2,924.35** | 0.06 / 0.02 | **100%** (standby) | 9.74 MiB |
| `halo-h2` | 0.90 / 0.96 | 0.39 / 0.51 | **1,189.34** | 1,671.49 | 0.09 / 0.04 | **100%** | 11.02 MiB |
| `halo-auto-dynamic` | 0.99 / 1.31 | 0.39 / 0.46 | 262.41 | 614.28 | 0.08 / 0.04 | **100%** | 10.77 MiB |
| `halo-quic-bbr` | 1.07 / 1.16 | 0.38 / 0.64 | 255.12 | 604.06 | 0.07 / 0.02 | **100%** | 11.66 MiB |
| `halo-auto-fixed` | 1.11 / 1.20 | 0.38 / 0.61 | 258.84 | **616.49** | 0.07 / 0.02 | **100%** | 10.39 MiB |
| `halo-quic-cubic` | 0.98 / 1.11 | 0.37 / 0.47 | 261.21 | 566.00 | 0.09 / 0.04 | **100%** | 10.29 MiB |
| `tuic-v5` | 0.98 / 1.11 | 0.36 / **0.41** | 257.17 | 255.90 | 0.08 / 0.03 | — | 8.77 MiB |
| `hysteria2-bbr` | 1.20 / 1.40 | 0.36 / 0.43 | 262.05 | 256.99 | 0.06 / 0.02 | — | 9.66 MiB |
| `hysteria2-brutal` | 1.19 / 1.35 | **0.35** / 0.46 | 253.86 | 262.90 | 0.06 / 0.02 | — | 11.05 MiB |

Key telemetry from the same run:
- **Sub-Millisecond Warm Tail Latency**: All 11 protocols stayed below `1.0 ms` Warm TTFB P99 (`0.34 – 0.97 ms`), eliminating the `11–13 ms` Windows default-tick spikes seen in `0.22.0` on `halo-h2` (`12.52 -> 0.51 ms`), `tuic-v5` (`11.51 -> 0.41 ms`), and `hysteria2` (`11.10–13.37 -> 0.43–0.46 ms`).
- **Steady-state wire-to-payload ratio**: `1.0003x` (`113,868 B` overhead across `402,390,761 B` payload = **`0.03%`**, with `582` `FastStream`s and `40` passthrough switches).
- **Interactive QoS Isolation under 4x Bulk Load**: Idle interactive P50/P99 = `0.37 / 0.43 ms`; under `582.41 MB/s` of 4x concurrent `bulk` streams, interactive P50/P99 = **`1.48 / 2.23 ms`**.
- **TCP Standby Pool & QUIC 0-RTT**: `halo-tcp-splice` standby pool hit rate reached **`100%`** in steady state (`80.9%` across all `47` carrier dials), and QUIC accepted **`84`** 0-RTT handshakes with `0` auth/replay/skew/overload failures across `14,585` EKM verifications (`serverAuth` avg `0.00 ms`, P99/max `0.09 ms`).
- **Sequential Memory Reclamation**: Private memory stayed flat at **`6.68 – 11.66 MiB`** across all 11 sequential protocol runs (`0` leak drift).

## 3. Multi-User Authentication Scaling (Legacy v1 vs Halo v2 `key_hint` O(1))

| Users | Legacy v1 (`ns/verify` / `ops/s`) | Halo v2 `key_hint` O(1) (`ns/verify` / `ops/s`) | v2 Speedup |
| ---: | ---: | ---: | ---: |
| 1 | `249.85 ns` / `4,002,401` | `317.95 ns` / `3,145,149` | `0.8x` |
| 16 | `1,358.90 ns` / `735,889` | **`306.30 ns`** / **`3,264,773`** | **`4.4x`** |
| 128 | `9,693.15 ns` / `103,166` | **`302.20 ns`** / **`3,309,067`** | **`32.1x`** |
| 1,024 | `76,514.25 ns` / `13,069` | **`302.70 ns`** / **`3,303,601`** | **`252.8x`** |

## 4. In-Process L4 Impairment Matrix (`Auto-Dynamic` vs `Auto-Fixed`)

| Profile | RTT / Jitter / Loss | Auto-Dynamic P50 / P99 (ms) | Auto-Fixed P50 / P99 (ms) | Success Rate |
| --- | --- | ---: | ---: | ---: |
| `LAN` | 2 ms / 0 ms / 0% | **5.95 / 9.40** | 5.99 / 14.06 | 100% / 100% |
| `Good` | 20 ms / 2 ms / 0% | **25.50** / 28.16 | 25.56 / **26.25** | 100% / 100% |
| `Normal` | 60 ms / 5 ms / 0.1% | 72.52 / 76.95 | **69.46 / 71.55** | 100% / 100% |
| `CrossRegion` | 150 ms / 10 ms / 0.5% | 168.25 / 566.51 | **163.67 / 565.22** | 100% / 100% |
| `HighRTT` | 250 ms / 15 ms / 1.0% | **265.13 / 280.29** | 270.27 / 284.20 | 100% / 100% |
| `Weak` | 180 ms / 25 ms / 3.0% | 598.98 / 656.98 | **204.06 / 230.47** | 100% / 100% |
| `Severe` | 250 ms / 40 ms / 5.0% | 560.97 / 1,146.17 | **296.44 / 311.33** | 100% / 100% |
| `UdpUnreachable` | 80 ms / 5 ms / 100% UDP drop | 393.74 / 397.03 | **224.06 / 228.27** | 100% / 100% |
| `DynamicSwitch` | Blackhole -> 40 ms + egress bump | 98.80 ms (recovery) | **90.01 ms** (recovery) | 100% / 100% |

> **Scope Note**: The impairment matrix runs through an in-process userspace L4 TCP/UDP delay/jitter/loss harness on Windows loopback (not physical kernel `tc netem` or real transoceanic links). Numbers should be read as controlled relative comparisons between policies and protocols under identical impairment parameters.
