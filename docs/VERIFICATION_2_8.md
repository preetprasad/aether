# MVP 2.8 — Verification record

## What this package contains

- Full MVP 2.7 Rust + Tauri workspace carried forward, without central relays.
- New `aether-metrics` Rust crate (nearest-rank percentiles, failure reporting, numeric boundary checks and unit tests).
- Rust authenticated direct-peer benchmarking function, new CLI `bench-peer` command, and a Tauri desktop benchmarking command.
- Measured manual delivery-batch wall time, labelled separately from signed-challenge RTT and offline message queue time.
- Frontend controls for 1–20 opt-in samples, with profile-lock cancellation and stale-result protection.
- A real two-profile loopback benchmark script for a Rust-capable environment, plus GitHub Actions smoke step.

## Executed during creation

The following are checkable without Cargo or any network connection:

- `python3 scripts/audit_source.py`
- `python3 scripts/audit_desktop.py`
- `node --check apps/desktop/web/app.js`
- `node scripts/test_desktop_ui.cjs`
- `node --test apps/desktop-preview/tests/*.test.mjs`
- `python3 scripts/check_desktop_preview.py`
- `bash -n examples/mvp-2.8-local-benchmark-smoke.sh` and shell syntax checks
- TOML / JSON / CI YAML parsing and resulting archive integrity check

The source/JS tests simulate the Tauri boundary and **do not** execute native Rust, SQLCipher or the peer cryptography. They establish only interface consistency and frontend behaviour.

## Outstanding real build gate

The authoring environment **does not have `cargo` or `rustc`**. Attempts to use package repositories/toolchain installation did not produce a usable compiler. Therefore the following **have not been executed here**:

```bash
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo check --manifest-path apps/desktop/src-tauri/Cargo.toml
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
bash examples/mvp-2.8-local-benchmark-smoke.sh
```

Do not construe the presence of tests or CI configuration as proof they passed. GitHub Actions may run on repository pushes only when the files are actually committed to a configured repository. No CI outcome is claimed in this release. The archive does not include compiled executables or benchmark measurements. Prior historical Rust releases are likewise not certified by this source-only work.

## Go / no-go

**No-go for production or sensitive messaging.** MVP 2.8 is a source implementation ready for the first real Rust compiler pass. Next engineering priority: fix compiler errors, establish green tests on macOS/Linux/Windows (including SQLCipher and Tauri on macOS) and obtain measured loopback delivery results before adding new radio transports.
