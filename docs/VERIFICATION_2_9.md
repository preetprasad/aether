# Verification report — Aether MVP 2.9

## Scope

Version 2.9 adds opt-in, state-mutating real-message timing of Olm encryption/local SQLCipher queueing and a single direct Noise TCP delivery ending in a recipient-signed receipt. It also adds a pure-Python local latency summarizer, Rust unit tests and a two-profile integration smoke scenario. **No central storage or telemetry services were added.**

## What has been executed in this authoring environment

The `README.md` and `docs/MVP_2_9_DELIVERY_PROFILING.md` describe the measurement semantics. The checklist below must be refreshed with actual command results before distributing a claimed working binary.

- Python `tomllib` validation for workspace manifests.
- `python3 scripts/audit_source.py` to check for broken local dependencies, forbidden server crates, bundled keys and Bash syntax.
- `python3 -m unittest discover -s scripts/tests -v` to exercise percentile semantics and successful/failure handling of **synthetic test-only JSON**, not Rust network performance.
- Existing JavaScript/desktop model and source static checks (where run).
- `bash -n` against every demonstration script.
- YAML/JSON parsing and ZIP integrity checks.

## Not executed here (release blockers)

1. **Cargo/Rustc compilation** of the engine and the Tauri desktop bridge. The toolchain is absent and external registries/install endpoints aren't available here.
2. **Rust unit tests**, including the new delivery-report tests.
3. **Real delivery smoke test**, which needs the compiled CLI and two locally running peers. Existing source-level tests are not substitutes for this.
4. **Authenticated delivery timing on macOS**, LAN, lossy networks or mobile/radio platforms.
5. **Independent cryptographic assessment**; this remains an experimental prototype.

## Release gate on a machine with Rust/Cargo

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
bash examples/mvp-2.9-delivery-trace-smoke.sh
```

The smoke script should show one device-local queue commit, one verified message receipt, one empty queue, then one disconnected-peer delivery failure **without deleting pending ciphertext**. Inspect the JSON schemas: `aether.bench.queue.v1`, `aether.bench.delivery.v1`, and optionally `aether.bench.delivery-summary.v1`.

The benchmark produces no telemetry. A successful trace measures *sender-observed active completion time*, not delivery from original composition while offline. Local queue delay must be treated separately and cannot be derived from `Instant` across process restarts.

## Actual source-only checks completed on 24 October 2026

- `python3 scripts/audit_source.py`: **PASS** (10 engine crates; no bundled private profile database, identity keys or central relay crate).
- `python3 scripts/audit_desktop.py`: **PASS** (existing Tauri/source bridge checks).
- `node scripts/test_desktop_ui.cjs`: **PASS** (existing frontend interaction simulation; **not** native Tauri execution).
- `python3 scripts/check_desktop_preview.py`: **PASS** (existing offline-preview checks).
- `python3 -m unittest discover -s scripts/tests -v`: **5/5 PASS**, including failure-excluded P99, invalid schema rejection, and output privacy.
- `bash -n` on all shell scripts: **PASS**.
- Python standard TOML/JSON and installed YAML parsers: **PASS** (12 Cargo manifests and desktop/CI configuration).
- `command -v cargo` and `command -v rustc`: **neither found**. No Rust compilation or real network timing numbers are claimed.
