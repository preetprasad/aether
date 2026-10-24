# Aether MVP 3.1 — Build-Recovery Candidate

**Status: source checks verified; native compilation and real P2P operation blocked by this authoring environment.** This archive is **not** a tested executable or a production-secure messaging release. The container has no `cargo`/`rustc`, and DNS lookups for `static.rust-lang.org` and `index.crates.io` fail. Never infer Rust type correctness, end-to-end message delivery, cryptographic security or performance numbers from passing source checks.

**Core rule:** No central server, hosted mailbox, third-party key directory, message archive or analytics/telemetry service. Identities, contacts, offline ciphertext queues and ratchet sessions stay on participating devices; direct P2P remains the intended communication model.

## New in 3.1

- **Environment doctor:** `scripts/environment_doctor.py` reports the actual host OS, Rust and Cargo availability, lockfile state, and optionally DNS resolution. It does not install anything, and DNS is opt-in.
- **macOS bootstrap:** `scripts/bootstrap_macos.sh` diagnoses prerequisites. It only downloads/installs official Rust tooling with the explicit `--install-rust` flag. `--verify` formats existing sources, generates two real dependency lockfiles, and runs native builds, tests and live two-peer smoke scenarios.
- **Corrected release gate:** `scripts/release_gate.py` now attempts *compilation before formatting*, records dependency lockfile status again **after** compilation, and fails closed if the native toolchain is absent. Five regression tests exercise those rules and the environment report.
- **GitHub CI:** `.github/workflows/mvp31-build.yml` provides an Ubuntu/macOS build pipeline using hosted runners with Rust and dependency access. To execute it, the workspace must be placed in a GitHub repository with Actions enabled; creating this ZIP did **not** execute CI.
- **Version consistency:** Workspace, desktop Cargo package, and Tauri app metadata use `3.1.0`. Core messaging/cryptography source is carried over unchanged from 3.0 pending an actual compile-and-test pass.

## What was actually executed here

The existing six executable non-Rust checks passed: workspace source audit, desktop privacy audit, offline preview check, Python trace summary tests, Node desktop interaction tests, and Node preview tests. The full Python unit-test discovery has **19 passing tests**, including the five new build-gate and environment tests. Shell syntax and TOML/JSON/YAML checks passed. The native command fails with a **blocked** status because Cargo and Rustc are missing; it did not run the Rust application. See `docs/VERIFICATION_3_1.md`, `docs/VERIFICATION_3_1.json`, and `docs/ENVIRONMENT_3_1.json`.

## Run on your MacBook

Requirements: macOS with Xcode Command Line Tools, Rust/Cargo via [rustup.rs](https://rustup.rs), Python 3.11+, Node.js (22 recommended), and the official [Tauri 2 prerequisites](https://tauri.app/start/prerequisites/). Dependencies require an internet connection for the first Cargo build.

```bash
cd aether-mvp-3.1

# Readiness check (no installation):
bash scripts/bootstrap_macos.sh

# Only if Rust is missing, opt in to installing it:
bash scripts/bootstrap_macos.sh --install-rust

# Real compiling, tests and two-peer loopback scenarios:
bash scripts/bootstrap_macos.sh --verify

# Review local evidence:
cat target/release-report.json
```

For manual inspection and troubleshooting, run:

```bash
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo check --manifest-path apps/desktop/src-tauri/Cargo.toml
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
```

When Cargo resolves the complete dependency graph, **commit both real Cargo.lock files** (root and separate Tauri workspace) to the eventual project repository; do not fabricate them. If compilation fails, resolve the reported Rust compiler errors before enabling further features.

The Tauri desktop frontend has not been successfully launched in the current environment. The `aether-cli` integration and Noise/Olm/SQLCipher implementations have not received an independent cryptographic audit. Do not use Aether to transmit sensitive information until compilation, integration tests, and a security review have been completed.

## Directory map

- `crates/`: shared Rust protocol, vault, storage, ratchet, sessions, P2P transports, discovery, peer engine, metrics and CLI.
- `apps/desktop/`: separate Tauri 2 Rust workspace and native frontend.
- `examples/`: existing two-peer and security smoke scenarios.
- `scripts/environment_doctor.py`: inspect this machine's build capabilities.
- `scripts/release_gate.py`: fail-closed source/native release verification.
- `.github/workflows/mvp31-build.yml`: CI intended to surface real compiler and runtime failures.
- `docs/`: evidence, security notes and historical release reports.
