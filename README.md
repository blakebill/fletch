# Fletch

[![CI](https://github.com/blakebill/fletch/actions/workflows/ci.yml/badge.svg)](https://github.com/blakebill/fletch/actions/workflows/ci.yml)
[![Release](https://github.com/blakebill/fletch/actions/workflows/release.yml/badge.svg)](https://github.com/blakebill/fletch/actions/workflows/release.yml)
[![GitHub Release](https://img.shields.io/github/v/release/blakebill/fletch)](https://github.com/blakebill/fletch/releases)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

Independent, lightweight, clean-room Rust proxy kernel (**client + server in a single pure-Rust `ring` binary**, zero OpenSSL dependency) featuring the native **Halo v1** multi-carrier protocol, Smart adaptive routing, zero-copy `fletch.fgd` GeoData, and Windows Wintun TUN.

---

## Highlights

- **Single Binary, Client & Server**: Ships full client + server in one LTO binary (`~13 MiB` on Windows; fully static musl binaries on Linux), or compile slim single-role binaries with `--no-default-features --features client` / `--features server`.
- **Native Halo v1 Protocol**: Multi-carrier encrypted proxy protocol serving **QUIC / HTTP/3** (Extended CONNECT), **HTTP/2** (high-BDP `4 MiB` / `16 MiB` pooled), and **TCP + HTTP/1.1 Upgrade** (zero-double-encryption TLS 1.3 raw record splice) on the same endpoint — with **`0.11%`** steady-state wire overhead, EKM connection-bound anti-replay auth, CDN mode (`halo-cdn`), Salamander UDP obfuscation, live port hopping, `fast_lane` interactive QoS isolation, and dynamic `auto` carrier racing. See [docs/halo/overview.md](docs/halo/overview.md).
- **Full Modern Protocol Interoperability**: Native client outbounds and server `listeners:` across 9 protocol families (Halo v1, VLESS REALITY / XTLS-Vision / XUDP, Hysteria2, TUIC v5, AnyTLS v2, Shadowsocks Classic + 2022 EIH, Trojan, VMess AEAD, HTTP / SOCKS5 / Mixed).
- **Sub-100 ns Core Engines**:
  - **RuleEngine**: Zero-alloc stack `HostLower`, flat reverse-label suffix radix-trie, and 64-bit bitsets (`~57 ns` 50k domain match, `~11 ns` IPv4).
  - **4-in-1 `fletch.fgd` v2 GeoData**: Zero-copy `mmap` on Windows & 64-bit Unix (`0 KB` mount RAM delta, `~23 ns` GeoIP, `~50 ns` GeoSite) with lazy `.mmdb` fallback and built-in offline compiler.
  - **DNS & Fake-IP**: Singleflight staggered racing over DoH (HTTP/2 pooled), DoT, TCP, and UDP, plus a 16-slot epoch-guarded `thread_local!` Fake-IP wire fast-path (`~28 ns` / `35.5M qps`).
  - **Windows Wintun TUN**: External `wintun.dll` lookup (`<workdir>` / executable directory / system `PATH`) with automatic SHA-256-verified on-demand download from `wintun.net` (`amd64` & `arm64`), pure-Rust sharded `smoltcp` userspace stack by default (`MTU 9000`, crash-safe on Windows 11 24H2) and opt-in `system` TCP NAT stack.
- **Zero-Downtime Operations**: Atomic config hot-reload (`PUT /configs`), live `listeners:` rebinding with rollback, TLS certificate `mtime` hot-reload, Clash/Mihomo-compatible REST & WebSocket API, and dedicated `/halo/*` observability endpoints.

---

## Supported Protocols & Transports

| Protocol | Client (`proxies:`) | Server (`listeners:`) | Transports & Key Capabilities | UDP Relay |
| :--- | :---: | :---: | :--- | :--- |
| **Halo v1** (`halo`) | Yes | Yes | `auto` / `quic` (H3 Extended CONNECT + BBR/Cubic/NewReno + Salamander + port hopping + `fast_lane`) / `h2` (`4 MiB`/`16 MiB` pooled, `halo-cdn`) / `tcp` (`halo-splice` TLS 1.3 raw splice); EKM auth + active-probe decoy/fallback | Native QUIC DATAGRAM (`FragAssembler`) + Stream-UDP |
| **VLESS** (`vless`) | Yes | Yes | TCP, TLS, WS, H2, gRPC, HTTPUpgrade, **XTLS-Vision**, pure-Rust **REALITY** (client uTLS `517B` padding + server decoy fallback) | Standard UDP + **XUDP** (zero-spawn mux) |
| **Hysteria2** (`hysteria2` / `hy2`) | Yes | Yes | QUIC (BBR / Brutal), optional **Salamander** UDP obfuscation, QPACK Huffman auth, `4 MiB` UDP buffers | Native QUIC DATAGRAM (fragmented) |
| **TUIC v5** (`tuic`) | Yes | Yes | QUIC (BBR / Cubic / NewReno), EKM token auth, `4 MiB` UDP buffers | Native QUIC DATAGRAM + Stream (`quic`) |
| **AnyTLS v2** (`anytls`) | Yes | Yes | Multiplexed TLS sessions, custom padding schemes, rolling slab reclamation | **UoT v1 & v2** |
| **Shadowsocks** (`ss` / `shadowsocks`) | Yes | Yes | Classic AEAD (`aes-128/256-gcm`, `chacha20-ietf-poly1305`) + **Shadowsocks 2022** (`2022-blake3-*`) with EIH multi-user | Native AEAD UDP (classic & 2022) |
| **Trojan** (`trojan`) | Yes | Yes | TLS, WS, H2, gRPC, HTTPUpgrade, active-probe TCP fallback | Framed UDP-over-stream |
| **VMess** (`vmess`) | Yes | Yes | AEAD (`auto` / `aes-128-gcm` / `chacha20-poly1305` / `zero`), ChunkMasking + GlobalPadding, x86 SHA-NI KDF, TCP/TLS/WS/H2/gRPC/HTTPUpgrade | Framed UDP-over-stream |
| **Mixed / HTTP / SOCKS5** | Yes | Yes | Plain or TLS, HTTP Basic & SOCKS5 RFC 1929 authentication | SOCKS5 UDP Associate |

---

## Performance Benchmarks (`v0.17.1`)

Same-environment Windows `x86_64` loopback comparison (`Fletch 0.17.1` release LTO binary, randomized execution order against an identical local dual-mode TCP/UDP server — full methodology, impairment matrix, and raw JSON in [docs/halo/benchmarks.md](docs/halo/benchmarks.md)):

| Protocol | Cold TTFB P50 / P99 | Warm TTFB P50 / P99 | 1x Throughput | 4x Throughput | UDP RTT P50 / Jitter |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `direct` (baseline) | 0.21 / 0.34 ms | 0.20 / 0.29 ms | 4,763.04 MB/s | 10,018.79 MB/s | 0.04 / 0.01 ms |
| `halo-tcp-splice` | 1.90 / 1.99 ms | 1.65 / 1.99 ms | **1,347.75 MB/s** | **2,485.13 MB/s** | 0.06 / 0.03 ms |
| `vless-reality-vision` | 0.82 / 1.01 ms | 0.75 / 0.91 ms | 1,355.27 MB/s | 2,324.67 MB/s | 0.05 / 0.02 ms |
| `halo-h2` | 1.82 / 2.45 ms | **0.36 / 0.41 ms** | 1,214.44 MB/s | **1,703.43 MB/s** | 0.06 / 0.03 ms |
| `halo-auto-dynamic` | 2.34 / 2.69 ms | 0.41 / 0.45 ms | 547.23 MB/s | **812.06 MB/s** | 0.12 / 0.03 ms |
| `halo-quic-bbr` | 1.94 / 2.28 ms | 0.38 / 0.45 ms | 524.68 MB/s | 767.35 MB/s | **0.06 / 0.03 ms** |
| `tuic-v5` | 2.03 / 2.18 ms | 0.35 / 0.42 ms | 534.56 MB/s | 572.32 MB/s | 0.11 / 0.04 ms |
| `hysteria2-bbr` | 2.17 / 2.33 ms | 0.38 / 0.70 ms | 517.40 MB/s | 551.76 MB/s | 0.09 / 0.04 ms |

- **Halo steady-state wire overhead**: `1.0011x` (`0.11%` across 100 MB payload).
- **Halo interactive QoS isolation**: `1.09 / 1.46 ms` interactive P50/P99 under `786.79 MB/s` of 4x concurrent bulk traffic.
- **Core engine microbenchmarks**: RuleEngine 50k domain `57 ns` / IPv4 `11 ns`; `fletch.fgd` zero-copy `mmap` GeoIP `22.6 ns` / GeoSite `49.9–73.8 ns`; Fake-IP wire fast-path `28.1 ns` (`35.5M qps`); VMess x86 SHA-NI KDF `102.2 ns`.

Reproduce locally:
```bash
cargo test --release --test benchmarks bench_v0171_halo -- --nocapture --test-threads=1
```

---

## Installation

### 1. Debian / Ubuntu Online One-Click Install (Server & Client)

Automatically detects `amd64` / `arm64`, downloads the matching `.deb` (or static `.tar.gz`), verifies `SHA256SUMS.txt`, configures `99-fletch.conf` (`8 MiB` UDP socket buffers for QUIC), and registers `fletch.service` (`systemd`):

```bash
curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo bash
```

Additional installer options (see [scripts/install.sh](scripts/install.sh)):

```bash
# Pin a specific release tag
curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo bash -s -- --version v0.17.1

# Private repository (with GitHub PAT)
curl -fsSL -H "Authorization: Bearer <TOKEN>" https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo GITHUB_TOKEN=<TOKEN> bash

# Build & install directly from main branch source (before a tag is published)
curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo bash -s -- --from-source

# Uninstall (keeps /etc/fletch/config.yaml) or full purge
curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo bash -s -- --uninstall
curl -fsSL https://raw.githubusercontent.com/blakebill/fletch/main/scripts/install.sh | sudo bash -s -- --purge
```

### 2. Prebuilt Release Binaries

Download directly from [GitHub Releases](https://github.com/blakebill/fletch/releases) and verify against `SHA256SUMS.txt`:

| Platform | Architecture | Release Asset |
| :--- | :--- | :--- |
| Windows | `amd64` / `arm64` | `fletch-windows-amd64-v<ver>.zip`, `fletch-windows-arm64-v<ver>.zip` |
| Debian / Ubuntu | `amd64` / `arm64` | `fletch_<ver>_amd64.deb`, `fletch_<ver>_arm64.deb` |
| Generic Linux (static musl) | `amd64` / `arm64` | `fletch-linux-amd64-v<ver>.tar.gz`, `fletch-linux-arm64-v<ver>.tar.gz` |

### 3. Build from Source (Windows / Linux / macOS)

Requires Rust stable (`edition = "2021"`) and a C compiler for `ring` / `blake3`:

```bash
# Full binary (client + server)
cargo build --release --locked

# Client-only or server-only binary
cargo build --release --locked --no-default-features --features client
cargo build --release --locked --no-default-features --features server
```

---

## Quick Start

### Server Quick Start (Halo v1 on Debian / Linux)

1. **Generate credentials**:
   ```bash
   fletch keygen halo        # 32-byte URL-safe Base64 master key for Halo v1
   fletch keygen reality     # X25519 PrivateKey, PublicKey, and ShortId for VLESS REALITY
   fletch keygen uuid        # Random UUID v4
   fletch keygen ss2022-128  # 16-byte Base64 PSK for 2022-blake3-aes-128-gcm
   fletch keygen ss2022-256  # 32-byte Base64 PSK for 2022-blake3-aes-256-gcm / chacha20
   ```

2. **Configure `/etc/fletch/config.yaml`**:
   ```yaml
   log-level: info
   ipv6: true

   listeners:
     - name: halo-in
       type: halo
       listen: "*"                # Dual-stack IPv4 + IPv6 when top-level ipv6: true
       port: 443
       password: "<OUTPUT_FROM_FLETCH_KEYGEN_HALO>"
       network: auto              # auto (QUIC/H3 + H2 + TCP Splice) | quic | h2 | tcp
       flow: auto                 # auto | halo-splice | halo-cdn
       udp: true
       # Option A: Real certificate (auto hot-reloads on file mtime change)
       certificate: /etc/fletch/fullchain.pem
       private-key: /etc/fletch/privkey.pem
       # Option B: Quick self-signed test (comment out certificate/private-key above)
       # self-signed: true
       # servername: www.example.com
       # Optional hardening:
       # fallback: 127.0.0.1:8080 # Reverse-proxy active probes to a local web server
       # obfs: salamander         # Obfuscate UDP QUIC packets against DPI
       # obfs-password: "<OBFS_SECRET>"

   rules:
     # Block loopback/private egress from server listeners (SSRF protection)
     - IP-CIDR,127.0.0.0/8,REJECT,no-resolve
     - IP-CIDR,10.0.0.0/8,REJECT,no-resolve
     - IP-CIDR,172.16.0.0/12,REJECT,no-resolve
     - IP-CIDR,192.168.0.0/16,REJECT,no-resolve
     - MATCH,DIRECT
   ```

   > **Firewall note**: `network: auto` serves **UDP (QUIC/H3)** and **TCP (H2 / Splice)** on the same port. Open both `443/tcp` and `443/udp` in your host firewall and cloud security group.

3. **Validate and start `systemd` service**:
   ```bash
   sudo fletch -t -c /etc/fletch/config.yaml -d /var/lib/fletch
   sudo systemctl enable --now fletch
   sudo journalctl -u fletch -f
   ```

### Client Quick Start

Create `config.yaml`:

```yaml
mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: true
tcp-concurrent: true
unified-delay: true
external-controller: 127.0.0.1:9090

dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  nameserver:
    - https://dns.alidns.com/dns-query
    - https://doh.pub/dns-query

tun:
  enable: false                  # Set true (Admin on Windows) for system-wide TUN capture
  stack: gvisor                  # Pure-Rust userspace smoltcp default (opt-in: system)
  auto-route: true
  strict-route: true
  auto-detect-interface: true
  dns-hijack:
    - any:53
    - tcp://any:53

proxies:
  - name: halo-node
    type: halo
    server: your.domain.com
    port: 443
    password: "<MATCHING_HALO_MASTER_KEY>"
    sni: your.domain.com
    network: auto                # auto | quic | h2 | tcp
    flow: auto                   # auto | halo-splice | halo-cdn
    udp: true
    # skip-cert-verify: true     # Only when server uses self-signed: true

proxy-groups:
  - name: PROXY
    type: smart                  # select | url-test | fallback | load-balance | relay | smart
    proxies:
      - halo-node
      - DIRECT

rules:
  - GEOIP,LAN,DIRECT,no-resolve
  - GEOIP,CN,DIRECT
  - MATCH,PROXY
```

Validate and start:
```bash
fletch -t -c config.yaml
fletch -c config.yaml
```

---

## Core Subsystems & Controller API

- **Routing Rules**: `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN-WILDCARD`, `DOMAIN-REGEX`, `IP-CIDR`, `SRC-IP-CIDR`, `IP-ASN`, `SRC-IP-ASN`, `GEOIP`, `GEOSITE`, `DST-PORT`, `SRC-PORT`, `NETWORK`, `IN-TYPE`, `IN-NAME`, `IN-PORT`, `IN-USER`, `PROCESS-NAME`, `PROCESS-PATH`, `RULE-SET`, composite `AND` / `OR` / `NOT`, and `MATCH`.
- **Policy Groups & Providers**: `select`, `url-test`, `fallback`, `load-balance`, `relay`, and `smart` (EWMA latency/failover ranking with feedback persistence & preferred pin); HTTP/file `proxy-providers` and `rule-providers` (YAML / text / zstd MRS v1).
- **DNS & GeoData**: Upstream DoH (`https://`, HTTP/2 pooled), DoT (`tls://`), TCP (`tcp://`), and UDP (`udp://`); Fake-IP pool; `hosts`; scoped `proxy-server-nameserver`; zero-copy `mmap` 4-in-1 `fletch.fgd` v2 with lazy `.mmdb` fallback.
- **Controller REST & WebSocket API** (`external-controller`, optional `secret` Bearer auth, static `external-ui` at `/ui`):

| Category | Endpoints |
| :--- | :--- |
| **Core & Config** | `GET /`, `GET /version`, `GET /configs`, `PATCH /configs`, `PUT /configs` (atomic hot-reload) |
| **Proxies & Rules** | `GET /proxies`, `GET/PUT /proxies/{name}`, `GET /proxies/{name}/delay`, `GET /group/{name}/delay`, `GET /rules` |
| **Providers** | `GET /providers/proxies`, `PUT /providers/proxies/{name}`, `GET /providers/rules`, `PUT /providers/rules/{name}` |
| **Connections & Streams** | `GET/DELETE /connections`, `DELETE /connections/{id}`, `GET /traffic` (WS/NDJSON), `GET /logs` (WS/NDJSON) |
| **Fletch Extensions** | `GET /fletch/info`, `GET/DELETE /fletch/dns/records`, `POST /cache/dns/flush`, `POST /cache/fakeip/flush`, `POST /fletch/geodata/{compile,reload}`, `GET /fletch/dial-feedback` |
| **Halo Observability** | `GET /halo/stats`, `GET /halo/carriers`, `GET /halo/pools`, `GET /halo/sessions`, `GET /halo/performance`, `GET /halo/health` |

---

## CLI Reference

```text
Usage: fletch [OPTIONS] [CONFIG_FILE]
       fletch geodata <compile|build-raw|inspect|unpack|verify-asn> [OPTIONS]
       fletch keygen <halo|reality|uuid|ss2022-128|ss2022-256>

Options:
  -h, --help                 Show help message
  -v, -V, --version          Show version banner
  -t, --test, --check        Validate configuration and exit
  -c, -f, --config <FILE>    Path to YAML configuration file
  -d, --workdir <DIR>        Working directory (geodata, cache, wintun.dll)
  --controller <ADDR>        Override external-controller listen address
  --ui <DIR>                 Override external-ui directory
  --secret <TOKEN>           Override external-controller secret
  --log-format <text|json>   Log output format
  --graceful-stdin           Watch stdin for QUIT/STOP/EXIT shutdown commands
```

---

## Halo v1 Documentation

Complete protocol specification, security analysis, test vectors, and benchmarks live under [`docs/halo/`](docs/halo/overview.md):

| Document | Description |
| :--- | :--- |
| [overview.md](docs/halo/overview.md) | Protocol design goals, carrier overview, and source mapping |
| [specification-v1.md](docs/halo/specification-v1.md) | Normative Halo v1 protocol requirements and capability negotiation |
| [authentication.md](docs/halo/authentication.md) | Master key KDF, polymorphic profile, EKM/CDN tokens, 16-shard replay cache |
| [wire-format.md](docs/halo/wire-format.md) | Frame layout (`0x01..0x08`), flags, padding, and `0xfe` FastStream framing |
| [state-machine.md](docs/halo/state-machine.md) | Stream lifecycle (`Framed` -> `Passthrough` / `RawSplice` / `FastStream`) |
| [transport-tcp.md](docs/halo/transport-tcp.md) | HTTP/1.1 Upgrade carrier and TLS 1.3 raw record splice |
| [transport-h2.md](docs/halo/transport-h2.md) | HTTP/2 carrier pooling (`4 MiB`/`16 MiB` windows, `64 KiB` frames, CDN mode) |
| [transport-quic.md](docs/halo/transport-quic.md) | QUIC / HTTP/3 carrier, CC selection, `fast_lane` QoS, and dynamic `auto` racing |
| [udp.md](docs/halo/udp.md) | Native QUIC DATAGRAM fragmentation and Stream-UDP fallback |
| [security.md](docs/halo/security.md) | Threat model, DoS bounds, decoy responses, and EKM vs CDN tradeoffs |
| [compatibility.md](docs/halo/compatibility.md) | Bidirectional `0.17.0 <-> 0.17.1` interoperability matrix |
| [test-vectors.md](docs/halo/test-vectors.md) | Deterministic byte-exact cryptographic and wire test vectors |
| [benchmarks.md](docs/halo/benchmarks.md) | Reproducible multi-protocol, auth scaling, QoS, and L4 impairment benchmarks |

---

## Development & Testing

```bash
# Format with pure LF line endings
cargo fmt -- --config newline_style=Unix

# Static analysis
cargo clippy --locked --all-targets -- -D clippy::correctness -D clippy::suspicious

# Feature gate checks
cargo check --locked --no-default-features --features client
cargo check --locked --no-default-features --features server

# Full sequential release test suite
cargo test --release --locked -- --test-threads=1
```

---

## License

Fletch is licensed under the [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`).

Wintun (`wintun.dll`, GPL-2.0 by WireGuard LLC) is **not** embedded or redistributed with Fletch; on Windows TUN startup, Fletch loads an external `wintun.dll` or downloads the official Wintun `0.14.1` archive on demand with SHA-256 verification.
