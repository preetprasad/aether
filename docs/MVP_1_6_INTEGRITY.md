# Aether MVP 1.6 — Prekey import safety and local integrity diagnostics

**Scope:** Hardening-only release based on MVP 1.5. This remains an **uncompiled, unaudited source prototype** in this environment. Do not use it for sensitive communications. **No central server, hosted directory, remote backups, message mailbox or telemetry** is added.

## What changed

1. **Race-safe signed prekey import.** The old import read the cached prekey in one database operation, then replaced it in another. Concurrent local processes could race and replace a newer signed prekey with an older one. The updated `RatchetStore::import_prekey` acquires a SQLCipher `BEGIN IMMEDIATE` transaction before reading, validates the issued-at monotonicity, and writes the replacement in that same transaction. Identical same-timestamp bundles are idempotent; different same-timestamp bundles and old bundles are rejected.
2. **`aether-cli doctor --dir <profile>`** is a purely local command. It unlocks the encrypted identity vault, checks SQLCipher readability, executes SQLite `PRAGMA quick_check`, checks the serialized shape and row identity binding of all v2 outbox and inbox packets, and verifies stored account/session pickles are parseable. The output contains counts only, never message plaintext or key material.
3. **Regression coverage.** New tests race two independent SQLCipher handles to import older/newer signed bundles; they also corrupt an outbox peer ID and require `audit()` to reject the inconsistency.
4. **No protocol/schema migration.** Existing identities, sessions, encrypted ratchet packets, routes, retry state and per-peer leases remain compatible with 1.5. Stop prior binaries before testing or updating.

## Manual verification

```bash
cargo fmt --all --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo test -p aether-ratchet concurrent_import_never_rolls_back_a_newer_signed_prekey
cargo test -p aether-ratchet doctor_detects_mismatched_outbox_metadata_without_leaking_plaintext
bash examples/mvp-1.6-doctor-smoke.sh
```

For an existing local profile:

```bash
cargo run -p aether-cli -- doctor --dir ./alice
```

The command will prompt for the local vault passphrase. Automated demos can pass `--passphrase-file` **before** `doctor` and must protect that file with mode `0600`.

## Boundaries and risks

- **Not rollback-proof.** A fully consistent older SQLCipher database restored from backup can pass `doctor`. Without a trusted external anti-rollback anchor, a local-only client cannot reliably detect such restoration. No false claims of rollback protection are made.
- **Not full E2EE verification.** `doctor` parses packets and stored pickle formats and checks row references; it cannot prove historical ratchet sequencing, authenticate human contact identities, guarantee a secret was erased, or replace peer-to-peer cryptographic verification.
- **No prekey replenishment protocol.** Signed bundles remain manually exchanged and potentially expire; multi-device setup and asynchronous rekeying require a separate design.
- **Existing safety limitations persist.** The legacy v1 `send` command is not ratcheted, and Olm v2 has not been audited or verified end-to-end on a compiler here. The `Noise IK` TCP session is distinct from application-layer forward secrecy.
- **Full local-only operation:** all persistent data stays in profile-local identity vault and SQLCipher DB. No central storage, relay, or discovery API.
