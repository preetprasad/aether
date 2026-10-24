# Aether MVP 3.1 — Verification and Build-Environment Report

**Release verdict: NOT BUILD-VERIFIED.** This report records what actually ran, not expected behaviour.

## Environment inspected

- Runtime: isolated Linux x86_64 container; not the user's macOS machine.
- `cargo`, `rustc`, `rustfmt`: not present; a filesystem search found no usable toolchain.
- External dependency acquisition: DNS lookups failed for `static.rust-lang.org` and `index.crates.io`, preventing a normal rustup/Cargo bootstrap.
- Node.js and Python are available, and the complete previous Rust source archive was recovered.
- No existing Cargo.lock files; generating them requires dependency resolution.
- The connected GitHub account had other projects but no dedicated Aether repository; unrelated repositories were **not** modified to run CI.

See `ENVIRONMENT_3_1.json` for the host diagnostic. Neither GitHub Actions nor a remote macOS machine was run during this release.

## Executed tests

- **PASS:** `python3 scripts/release_gate.py --source-only --json docs/VERIFICATION_3_1.json` — six source/frontend test stages passed.
- **PASS:** `python3 -m unittest discover -s scripts/tests -v` — 19 Python unit tests passed, including five new preflight/gate regression tests.
- **PASS:** `bash -n scripts/bootstrap_macos.sh` — bootstrap shell syntax valid.
- **PASS:** TOML/JSON/YAML parsing and existing desktop static audits.
- **BLOCKED:** `python3 scripts/release_gate.py --native --smoke --json docs/VERIFICATION_3_1_NATIVE.json` — returns code 2 with missing Cargo/Rustc blockers; no Rust tests or peer communication were executed.

## Release-gate corrections

1. Native mode now surfaces actual Rust `cargo check` failures before formatting drift when Cargo exists.
2. Cargo lockfile presence is rechecked after dependency resolution, instead of relying only on initial state.
3. A missing compiler produces `native_status=blocked_missing_cargo_or_rustc`, `release_ready=false`, and exit code 2.
4. CI can build on hosted Ubuntu/macOS runners if this source is placed into a repository with Actions enabled.

## What must pass before declaring Aether operational

- Cargo resolves dependencies and both core and desktop workspaces compile.
- All Rust unit tests, transport integration tests and SQLCipher/Olm persistence tests pass.
- A real loopback Alice/Bob encrypted delivery test succeeds, including offline queuing, signed receipt and restart/retry.
- The Tauri desktop starts successfully on macOS, and two desktop instances exchange messages without central services.
- Actual P50/P95/P99 latency is measured, not projected.
- Cryptographic design, metadata leakage, replay safety and key lifecycle are reviewed independently.

There is no proof of any of the above native acceptance criteria in the current execution environment.
