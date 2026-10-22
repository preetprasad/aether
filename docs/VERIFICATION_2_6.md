# Aether 2.6 — Verification record

**Status: source complete, not verified as a running native messenger.**

## Executable checks conducted in the assembly environment

- `scripts/audit_source.py`: nine-crate workspace structural checks, version, restricted contact imports, no user key/database files, Bash syntax.
- `scripts/audit_desktop.py`: Tauri local-command/privacy/static wiring and an independent SQLite query-bound check (standard SQLite, **not** SQLCipher).
- `node --check apps/desktop/web/app.js`: JavaScript parsing.
- `node scripts/test_desktop_ui.cjs`: mocked Tauri IPC test for chronological mixed inbox/outbox ordering, contact activity, local route labels, queued vs signed-delivered states, UTF-8 limits, identity pinning validation, injection-safe text rendering and stale reads after Lock.
- `python3 scripts/check_desktop_preview.py` and `node --test apps/desktop-preview/tests/model.test.mjs`: seven existing offline-preview model tests.
- All Rust manifests parsed as TOML; JSON and CI YAML parsed, and archive integrity verified during packaging.

## Not executed

`cargo`, `rustc` and downloaded Rust crates are unavailable in this environment. None of the Rust changes, the native Tauri application, SQLCipher integration, ratchet encryption, Noise sessions, or end-to-end P2P tests have been compiled or executed. The added Rust `desktop_timeline_exposes_packet_time_but_not_outgoing_plaintext` test remains **written, not run**. This release cannot be described as a proven working binary or independently reviewed secure protocol.

## Reproduce on your MacBook

```bash
python3 scripts/audit_source.py
python3 scripts/audit_desktop.py
node scripts/test_desktop_ui.cjs
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo check --manifest-path apps/desktop/src-tauri/Cargo.toml
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
cd apps/desktop && cargo tauri dev
```

Formatting may require an initial `cargo fmt --all` on an isolated working copy because historical source predates full rustfmt normalization. Real functional acceptance requires **two separate encrypted profiles**, independent fingerprint verification, direct route configuration, a successful authenticated Noise connection, offline outbox retry, signed delivery receipt and close/reopen recovery.
