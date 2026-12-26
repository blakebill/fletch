# Fletch Developer & Agent Guide

Run these local checks before pushing changes to match `.github/workflows/ci.yml`.

## Formatting

```bash
cargo fmt --check -- --config newline_style=Unix
```

## Strict Clippy

All warnings are denied (`-D warnings`) on both Linux `amd64` and Windows `amd64` in CI. Do not suppress warnings with crate-wide `#![allow(...)]` attributes.

### Linux (`x86_64-unknown-linux-gnu`)

```bash
cargo clippy --profile ci-test --locked --target x86_64-unknown-linux-gnu --all-targets -- -D warnings
```

### Windows (`x86_64-pc-windows-msvc`)

```powershell
cargo clippy --profile ci-test --locked --target x86_64-pc-windows-msvc --all-targets -- -D warnings
```

## Feature-Gate Checks

```bash
cargo check --profile ci-test --locked --target x86_64-unknown-linux-gnu --no-default-features --features client
cargo check --profile ci-test --locked --target x86_64-unknown-linux-gnu --no-default-features --features server
cargo check --profile ci-test --locked --target x86_64-unknown-linux-gnu --features bench
```

## Shell Script Validation

```bash
bash -n scripts/install.sh scripts/package-deb.sh
shellcheck scripts/install.sh scripts/package-deb.sh
```

## Test Suite

```bash
cargo test --profile ci-test --locked --target x86_64-unknown-linux-gnu --test protocols_and_api --test rules_and_providers --test server_listeners --test tun_stack --test unit_relocated -- --test-threads=1
```
