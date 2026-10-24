# Aether MVP 3.0 — Verification Candidate

**Status: NOT BUILD-VERIFIED.** This is a Rust source release candidate, not an operationally verified or security-audited messenger. Neither `cargo` nor `rustc` is installed in the current release-authoring container and external dependency hosts cannot be resolved. All claims about authenticated delivery, ratchet security or native Tauri startup remain conditional on running the native tests successfully.

**Hard architectural invariant:** P2P communication only. No central server, message mailbox, hosted directory, account service, telemetry endpoint, or central persistent message storage. Contacts, identities, message queues, ratchet state, and local encrypted history belong to participating devices.

## What changed since 2.9

1. **Strict executable release gate:** `scripts/release_gate.py` runs the complete available source/UI suite and (when requested) real Cargo format, compile, test, Clippy, macOS Tauri checks and device-to-device integration scripts. It produces a *local*, machine-readable JSON report; missing tools and failed tests are never reported as passed.
2. **Measurement correctness:** Rust `aether-metrics::DeliveryTiming::validate()` and the Python trace summarizer reject contradictory outcomes, timings assigned to skipped/failed deliveries, missing measurement phases, and successful delivery totals shorter than their constituent phases. Additional Rust/Python tests protect these invariants.
3. **CI release gate:** a macOS GitHub Actions job runs the native 3.0 gate (including real loopback two-peer delivery and failover) and exports only its validation status. The existing Linux/Windows/macOS build matrix and demos remain.
4. **Dependency reproducibility:** real generated, committed core and desktop `Cargo.lock` files are release requirements. We do **not** fabricate a lockfile without resolving dependencies. Thus the current archive is blocked from a verified 3.0 release even if source-only tests pass.

The 10 Rust crates, direct Noise IK transport, Olm-based ratcheted messaging, SQLCipher storage, Tauri desktop source, and latency probes are carried forward from 2.9; **this milestone does not replace or re-audit those cryptographic implementations.**

## Run on macOS

Install Xcode Command Line Tools (`xcode-select --install`), a current Rust toolchain from [rustup](https://rustup.rs/), Python 3.11+, Node.js 22, and [Tauri 2 prerequisites](https://tauri.app/start/prerequisites/).

```bash
cd aether-mvp-3.0

# Available without any Rust toolchain; does NOT prove a native release:
python3 scripts/release_gate.py --source-only --json target/source-report.json

# On your Mac, use the real toolchain to format and resolve dependencies:
cargo fmt --all
cargo fmt --manifest-path apps/desktop/src-tauri/Cargo.toml
cargo generate-lockfile
cargo generate-lockfile --manifest-path apps/desktop/src-tauri/Cargo.toml

# Actual release verification, including two real loopback device profiles:
python3 scripts/release_gate.py --native --smoke --json target/release-report.json

# Launch the desktop app only after the gate succeeds:
cd apps/desktop
cargo tauri dev
```

**Commit both `Cargo.lock` files after generating them successfully (root workspace and separate Tauri workspace).** The gate checks whether a lockfile is present; it does not certify the absence of dependency risk or all vulnerabilities. Work from a clean checkout and inspect build outputs before handling any real secrets.

If native verification fails, fix the reported compiler or integration error and rerun the gate; do not treat source audits as substitutes for executable tests. The Tauri shell and engine intentionally reside in separate Cargo workspaces and both are checked on macOS.

## Release acceptance criteria

- All workspace crates compile and all Rust tests pass (macOS, Linux and Windows CI).
- Rust Clippy passes with warnings treated as errors, and committed code passes `cargo fmt --check`.
- Native macOS Tauri code compiles and its tests run.
- Real Alice/Bob loopback tests pass for signed-contact pinning, direct Noise-authenticated first-contact prekey exchange, offline outbox, verified receipt, restart/retry, and TCP/UDP legacy failover without a central relay.
- The signed-receipt delivery benchmark reports no fabricated successful times after a disconnect. No long-term message/identity state is stored in a centralized service.
- Both Rust `Cargo.lock` files are committed and threat-model/security limitations remain accurately documented. **Passing these criteria still is not a formal cryptographic audit.**

See [verification report](docs/VERIFICATION_3_0.md), [machine-readable evidence](docs/VERIFICATION_3_0.json), and `docs/` for previous milestones.
