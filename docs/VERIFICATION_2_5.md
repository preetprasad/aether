# Aether 2.5 — Verification report

**Release classification:** source milestone; **not a verified native executable or security-audited product**.

## Implemented in source

- Opt-in desktop-owned direct TCP listener with pinned Noise identity authentication.
- Opt-in local ratcheted-v2 delivery retry worker using existing SQLCipher durable queue, per-peer leases, prekey handling, retransmitted ciphertext and signed delivery acknowledgements.
- Cancellable listener and tracked connection tasks, explicit stop, and stop-on-lock/profile-switch with bounded shutdown.
- Desktop UI control of P2P startup and shutdown, and locally polled conversation/status updates with epoch/sequence guards against stale plaintext after lock.
- No central relay, directory, hosted account or message storage. Peer TCP sockets are hosted on each participant's own device.

## Checks actually executed here

Run from workspace root:

```bash
python3 scripts/audit_source.py
python3 scripts/audit_desktop.py
node --check apps/desktop/web/app.js
node scripts/test_desktop_ui.cjs
node --test apps/desktop-preview/tests/*.test.mjs
python3 scripts/check_desktop_preview.py
# syntax checks: bash -n examples/*.sh scripts/*.sh
```

These include mocked Tauri IPC interactions rather than an actual Rust binary. The updated desktop simulation checks that local status polling reflects automatically delivered messages without a manual flush, and that a delayed inbox read cannot restore decrypted plaintext after Lock. Cargo TOML, JSON config, CI YAML parsing, and archive integrity are checked when packaging.

## What is **not** verified

No `cargo` or `rustc` executable is installed in the execution container. The Rust download host cannot be resolved, and the environment does not have pre-cached Rust dependencies. Therefore the Rust compilation, Tauri linkage, Noise IK, Olm, SQLCipher, TCP listener cancellation integration tests, actual P2P delivery, and portability across macOS/Windows/Linux **have not run in this environment**. Do not interpret green static or JavaScript tests as validation of the security protocol.

On a correctly configured macOS development machine with Rust and Tauri 2 prerequisites:

```bash
cargo fmt --all --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo check --manifest-path apps/desktop/src-tauri/Cargo.toml
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
cd apps/desktop && cargo tauri dev
```

If the code fails any of these steps, the release is **not verified**. Fix the compiler and integration errors before conducting a real two-client LAN test. Then run tests on the target operating systems and independently review the full cryptographic and key-management lifecycle before sensitive use.

## Residual concerns

- No native keychain integration or comprehensive rollback protection.
- Incoming TCP bindings can expose a socket on LAN; bind loopback by default and use firewall controls on real networks.
- No NAT traversal or internet-wide discovery; both devices need a reachable direct path.
- UI polls local diagnostics periodically, not push events. Sent plaintext is not restored in the conversation timeline, by design.
- The prototype can still be interrupted between device lock and cancellation of already-running I/O; cancellation prevents long-lived application-owned listeners, but cannot wipe OS-level memory or undo already transmitted ciphertext.
- Older/legacy source and demos are retained for history; 2.5 GUI automatic delivery uses only the v2 ratcheted TCP path.
