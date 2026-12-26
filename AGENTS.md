# AGENTS.md

Guidelines and local verification commands for contributors and coding agents working on **Fletch**.

## Local Verification Commands (Aligned with `.github/workflows/ci.yml`)

Run these checks locally before pushing commits or tagging a release.

### 1. Repository Hygiene & Shell Scripts

```bash
bash -n scripts/install.sh scripts/package-deb.sh
shellcheck scripts/install.sh scripts/package-deb.sh
test -f LICENSE && head -n 1 LICENSE | grep -q "GNU GENERAL PUBLIC LICENSE"
test ! -e assets/wintun_amd64.dll && test ! -e assets/wintun_arm64.dll
```

### 2. Formatting (`rustfmt`)

```bash
cargo fmt --check -- --config newline_style=Unix
```

### 3. Strict Static Analysis (`clippy`)

All warnings are denied (`-D warnings`) on both Linux `amd64` and Windows `amd64` in CI. Do not suppress warnings with crate-wide `#![allow(...)]` attributes.

```bash
# Linux (x86_64-unknown-linux-gnu)
cargo clippy --profile ci-test --locked --target x86_64-unknown-linux-gnu --all-targets -- -D warnings
```

```powershell
# Windows (x86_64-pc-windows-msvc)
cargo clippy --profile ci-test --locked --target x86_64-pc-windows-msvc --all-targets -- -D warnings
```

### 4. Feature-Gate Checks (`cargo check`)

Verify that `client`, `server`, and `bench` feature combinations compile cleanly:

```bash
cargo check --profile ci-test --locked --no-default-features --features client
cargo check --profile ci-test --locked --no-default-features --features server
cargo check --profile ci-test --locked --features bench
```

### 5. Build & Run Full Test Suite (`ci-test` profile)

`Cargo.toml` sets `test = false` on the library and binary targets; all tests live in the five integration test targets and are run sequentially (`--test-threads=1`):

```bash
# Build binary and test targets without running
cargo test --profile ci-test --locked --bin fletch \
  --test protocols_and_api \
  --test rules_and_providers \
  --test server_listeners \
  --test tun_stack \
  --test unit_relocated \
  --no-run

# Optional on Linux: raise UDP socket buffer limits as CI does
sudo sysctl -w net.core.rmem_max=8388608 net.core.wmem_max=8388608 || true

# Run the full test suite
cargo test --profile ci-test --locked \
  --test protocols_and_api \
  --test rules_and_providers \
  --test server_listeners \
  --test tun_stack \
  --test unit_relocated \
  -- --test-threads=1
```

## Release Gating

- The release workflow (`.github/workflows/release.yml`) checks in the `meta` job that `.github/workflows/ci.yml` has at least one completed run with `conclusion == "success"` for the commit SHA being released before starting build or publish jobs.
- Tag pushes (`v*`) always enforce this CI check.
- For emergency hotfixes, a maintainer may trigger `.github/workflows/release.yml` via `workflow_dispatch` with `skip_ci_check: true` (logged as a workflow warning) and/or `run_tests: true` to run the full test suite inline during the release build.
