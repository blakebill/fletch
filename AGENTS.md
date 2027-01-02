# AGENTS.md — Local CI Parity Guide for Fletch

This guide mirrors `.github/workflows/ci.yml` so developers and coding agents can run every check locally before committing, pushing, or tagging a release.

## Guardrails

- Run every command in strict mode and never mask non-zero exit codes (do not append `|| true` to verification commands unless explicitly shown below for optional host tuning).
- Do not weaken, skip, or remove existing checks in `.github/workflows/ci.yml`.
- Do not suppress warnings with crate-wide `#![allow(...)]` attributes.
- Do not bypass hooks with `--no-verify`.
- Never commit `assets/wintun_amd64.dll` or `assets/wintun_arm64.dll` into the repository.

## Pre-commit Setup

Install the `pre-commit` framework (`pip install pre-commit` or `pipx install pre-commit`), then install both commit and push hooks:

```bash
pre-commit install --hook-type pre-commit --hook-type pre-push
```

Run hooks manually at any time:

```bash
# Validate hook configuration
pre-commit validate-config

# Run commit-stage hooks across all tracked files
pre-commit run --all-files

# Run pre-push stage hooks (feature gates + full test suite)
pre-commit run --hook-stage pre-push --all-files
```

- **Commit stage (`pre-commit`)**: `trailing-whitespace`, `end-of-file-fixer`, `check-yaml`, `check-merge-conflict`, `actionlint` (GitHub Actions workflow static checks), `bash scripts/lint-shell.sh` (`bash -n` + `shellcheck`), `LICENSE` / Wintun DLL policy guard, `cargo fmt --check`, and `cargo clippy -- -D warnings`.
- **Push stage (`pre-push`)**: `client` / `server` feature-gate `cargo check` commands, `bench` all-target `cargo clippy -- -D warnings`, and `cargo test --profile ci-test --locked -- --test-threads=1`.
- **CI parity**: The `lint-linux` job in `.github/workflows/ci.yml` runs `pre-commit/action` with `SKIP=lint-shell,license-and-asset-guard,cargo-fmt,cargo-clippy` so the four file-hygiene hooks and `actionlint` are enforced in CI alongside the native shell, policy, and Rust steps.

## Dependency Security & License Audit

Mirrors the `cargo-deny` step in `lint-linux` (`.github/workflows/ci.yml`) and the standalone `audit` job in `.github/workflows/security-audit.yml`. Validates RustSec advisories, `GPL-3.0-only` license compatibility, the `ring`-only cryptography ban (`aws-lc-rs` / `aws-lc-sys`), and crate sources against `deny.toml`:

```bash
# Install cargo-deny once if not already installed
cargo install --locked cargo-deny

# Run all cargo-deny checks (advisories, bans, licenses, sources)
cargo deny check
```

## Static Checks & Lints

Mirrors `lint-linux` (`Validate shell scripts`, `Run pre-commit hygiene and workflow lints`, and `Format and Clippy static checks`) and `lint-windows` (`Clippy static checks (Windows amd64)`) in `.github/workflows/ci.yml`. All warnings are denied (`-D warnings`) on both Linux `amd64` and Windows `amd64` in CI:

```bash
# 1. Validate shell script syntax and ShellCheck rules
bash scripts/lint-shell.sh

# 2. Run pre-commit file-hygiene hooks and actionlint workflow checks
SKIP=lint-shell,license-and-asset-guard,cargo-fmt,cargo-clippy pre-commit run --all-files

# 3. Verify GPLv3 LICENSE header and absence of bundled Wintun DLLs
test -f LICENSE
grep -q "GNU GENERAL PUBLIC LICENSE" < <(head -n 1 LICENSE)
test ! -e assets/wintun_amd64.dll
test ! -e assets/wintun_arm64.dll

# 4. Check Rust formatting (enforces Unix LF line endings)
cargo fmt --check -- --config newline_style=Unix

# 5. Run strict Clippy static checks on Linux (omit --target to check host target)
cargo clippy --profile ci-test --locked --target x86_64-unknown-linux-gnu --all-targets -- -D warnings
```

Windows (`x86_64-pc-windows-msvc`):

```powershell
cargo clippy --profile ci-test --locked --target x86_64-pc-windows-msvc --all-targets -- -D warnings
```

Cross-platform host-target equivalent (Linux or Windows):

```bash
cargo clippy --profile ci-test --locked --all-targets -- -D warnings
```

## Feature-Gate Checks

Mirrors `lint-linux` (`Check client, server, and bench feature gates`) and `lint-windows` (`Check client, server, and bench feature gates (Windows amd64)`) in `.github/workflows/ci.yml`:

Linux (`x86_64-unknown-linux-gnu`):

```bash
# With explicit CI target (replace x86_64-unknown-linux-gnu with your target triple or omit --target for host)
cargo check --profile ci-test --locked --target x86_64-unknown-linux-gnu --no-default-features --features client
cargo check --profile ci-test --locked --target x86_64-unknown-linux-gnu --no-default-features --features server
cargo clippy --profile ci-test --locked --target x86_64-unknown-linux-gnu --features bench --all-targets -- -D warnings
```

Windows (`x86_64-pc-windows-msvc`, `pwsh`):

```powershell
cargo check --profile ci-test --locked --target x86_64-pc-windows-msvc --no-default-features --features client
if ($LASTEXITCODE -ne 0) { throw "cargo check (client) failed with exit code $LASTEXITCODE" }
cargo check --profile ci-test --locked --target x86_64-pc-windows-msvc --no-default-features --features server
if ($LASTEXITCODE -ne 0) { throw "cargo check (server) failed with exit code $LASTEXITCODE" }
cargo clippy --profile ci-test --locked --target x86_64-pc-windows-msvc --features bench --all-targets -- -D warnings
if ($LASTEXITCODE -ne 0) { throw "cargo clippy (bench) failed with exit code $LASTEXITCODE" }
```

Host-target equivalents (used in the `pre-push` hook on Linux and Windows):

```bash
cargo check --profile ci-test --locked --no-default-features --features client
cargo check --profile ci-test --locked --no-default-features --features server
cargo clippy --profile ci-test --locked --features bench --all-targets -- -D warnings
```

## Full Test Suite

`Cargo.toml` sets `test = false` on the library and binary targets; all tests live in the five integration test targets and are run sequentially (`test-threads = 1` in `.config/nextest.toml`, or `--test-threads=1` with `cargo test`).

CI runs the five integration test binaries with `cargo-nextest` (`0.9.155`) using `--profile ci`, which isolates each test in its own process, enforces `retries = 0` on deterministic tests, applies bounded exponential retries (`count = 2`) exclusively to audited wall-clock timing tests, and emits JUnit XML to `target/nextest/ci/junit.xml`.

### Installing `cargo-nextest` locally

Install the pinned `cargo-nextest` binary (Linux/macOS/Windows) via `cargo-binstall`, the prebuilt release archive, or `cargo install`:

```bash
# Prebuilt binary (Linux x86_64 example; see https://nexte.st/docs/installation/pre-built-binaries/ for other targets)
curl -LsSf https://get.nexte.st/0.9.155/linux | tar zxf - -C "${CARGO_HOME:-$HOME/.cargo}/bin"

# Or build from crates.io
cargo install cargo-nextest --version 0.9.155 --locked
```

### Linux (`x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu`)

Mirrors `Run full test suite (Linux)` in `.github/workflows/ci.yml`:

```bash
# Optional: raise socket buffer limits for QUIC tests (best-effort on Linux)
sudo sysctl -w net.core.rmem_max=8388608 net.core.wmem_max=8388608 || true

# Exact CI command (cargo-nextest with ci profile and JUnit output)
GNU_TARGET="x86_64-unknown-linux-gnu" # or aarch64-unknown-linux-gnu
cargo nextest run --profile ci --cargo-profile ci-test --locked --target "$GNU_TARGET" --test protocols_and_api --test rules_and_providers --test server_listeners --test tun_stack --test unit_relocated
```

Host-target shorthand (`cargo-nextest`) and `cargo test` fallback (used in the `pre-push` hook for contributors without `cargo-nextest`):

```bash
# Host-target cargo-nextest CI parity
cargo nextest run --profile ci --cargo-profile ci-test --locked

# Fallback (matches .pre-commit-config.yaml pre-push hook)
cargo test --profile ci-test --locked -- --test-threads=1
```

### Windows (`x86_64-pc-windows-msvc` / `aarch64-pc-windows-msvc`)

Mirrors `Build fletch.exe and test binaries` and `Run full test suite (Windows)` in `.github/workflows/ci.yml` (`pwsh`):

```powershell
# Set TARGET to x86_64-pc-windows-msvc (amd64, PE_MACHINE=34404) or aarch64-pc-windows-msvc (arm64, PE_MACHINE=43620)
$env:TARGET = "x86_64-pc-windows-msvc"

# Build binary and test binaries without running
cargo test --profile ci-test --locked --target $env:TARGET --bin fletch --test protocols_and_api --test rules_and_providers --test server_listeners --test tun_stack --test unit_relocated --no-run

# Smoke-check built CLI
$exe = "target/$($env:TARGET)/ci-test/fletch.exe"
& $exe --version
& $exe geodata --help
& $exe keygen --help

# Run full sequential test suite (CI parity via cargo-nextest)
cargo nextest run --profile ci --cargo-profile ci-test --locked --target $env:TARGET --test protocols_and_api --test rules_and_providers --test server_listeners --test tun_stack --test unit_relocated

# Fallback without cargo-nextest
cargo test --profile ci-test --locked --target $env:TARGET --test protocols_and_api --test rules_and_providers --test server_listeners --test tun_stack --test unit_relocated -- --test-threads=1
```

### Inspecting Flaky Retries and Nextest Config

- Validate `.config/nextest.toml` syntax and groups: `cargo nextest show-config test-groups --profile ci`
- Terminal output: `[profile.ci]` sets `status-level = "pass"` and `final-status-level = "flaky"`, so every retried timing test prints `TRY 1 FAIL` / `FLAKY 2/3` inline and is summarized at the end of the run.
- JUnit XML report: Each `--profile ci` run writes `target/nextest/ci/junit.xml` (uploaded in CI as `nextest-junit-linux-{amd64,arm64}` and `nextest-junit-windows-{amd64,arm64}`) containing `<flakyFailure>` elements for every retried timing test alongside pass/fail counts.

## Linux Binary Smoke Checks & Debian Packaging Verification

Mirrors `Build binary, tests, and verify Debian package` in `.github/workflows/ci.yml`:

```bash
GNU_TARGET="x86_64-unknown-linux-gnu" # or aarch64-unknown-linux-gnu
DEB_ARCH="amd64"                      # or arm64

# 1. Build binary and integration test executables
cargo test --profile ci-test --locked --target "$GNU_TARGET" --bin fletch --test protocols_and_api --test rules_and_providers --test server_listeners --test tun_stack --test unit_relocated --no-run

# 2. Smoke-check CLI commands
BIN="target/${GNU_TARGET}/ci-test/fletch"
"$BIN" --version
"$BIN" geodata --help
"$BIN" keygen reality
"$BIN" keygen halo

# 3. Package and inspect .deb artifact
VER="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)"/\1/p' Cargo.toml | head -n 1)"
bash scripts/package-deb.sh "$VER" "$DEB_ARCH" "$BIN" dist/ci
sha256sum "$BIN" "dist/ci/fletch_${VER}_${DEB_ARCH}.deb"
dpkg-deb --info "dist/ci/fletch_${VER}_${DEB_ARCH}.deb"

# 4. Verify install, license files, config check, conffile preservation, and purge (requires root/sudo on Debian/Ubuntu)
sudo DEBIAN_FRONTEND=noninteractive dpkg -i "dist/ci/fletch_${VER}_${DEB_ARCH}.deb" </dev/null
test -f /usr/share/doc/fletch/LICENSE
test -f /usr/share/doc/fletch/copyright
fletch --version
sudo -u fletch fletch -t -c /etc/fletch/config.yaml -d /var/lib/fletch
echo "# user-customized" | sudo tee -a /etc/fletch/config.yaml >/dev/null
sudo DEBIAN_FRONTEND=noninteractive dpkg --force-confdef --force-confold -i "dist/ci/fletch_${VER}_${DEB_ARCH}.deb" </dev/null
sudo grep -q "# user-customized" /etc/fletch/config.yaml
sudo DEBIAN_FRONTEND=noninteractive dpkg -P fletch </dev/null
```

## Linux Musl Static Build & Smoke Checks

Mirrors `build-linux-musl` in `.github/workflows/ci.yml` for catching static Linux musl build, C/assembly linking (`ring`/`blake3`), `libc` ABI, and CLI startup regressions locally:

```bash
# 1. Install musl-tools (Debian/Ubuntu) and the Rust musl target
MUSL_TARGET="x86_64-unknown-linux-musl" # or aarch64-unknown-linux-musl
sudo apt-get update
sudo apt-get install -y --no-install-recommends musl-tools
rustup target add "$MUSL_TARGET"

# 2. Build static Linux binary with musl-gcc
CC_x86_64_unknown_linux_musl=musl-gcc \
CC_aarch64_unknown_linux_musl=musl-gcc \
cargo build --profile ci-test --locked --target "$MUSL_TARGET"

# 3. Verify static linkage and smoke-check CLI commands
BIN="target/${MUSL_TARGET}/ci-test/fletch"
ls -lh "$BIN"
FILE_INFO="$(file "$BIN")"
echo "$FILE_INFO"
printf '%s\n' "$FILE_INFO" | grep -Eq 'statically linked|static-pie linked'
"$BIN" --version
"$BIN" geodata --help
"$BIN" keygen reality
"$BIN" keygen halo
```

## Release Gating

- The release workflow (`.github/workflows/release.yml`) checks in the `meta` job that `.github/workflows/ci.yml` has at least one completed run with `conclusion == "success"` for the commit SHA being released before starting build or publish jobs.
- Tag pushes (`v*`) always enforce this CI check.
- For emergency hotfixes, a maintainer may trigger `.github/workflows/release.yml` via `workflow_dispatch` with `skip_ci_check: true` (logged as a workflow warning, which automatically forces the full test suite inline in `build-windows` and `build-linux`), or set `run_tests: true` to run the full test suite inline during a normal release build.
