# Aether 1.4 — Verification record

Date: 2026-10-23 (Australia/Perth)

## Checks performed in the authoring environment

- PASS — Parse all **10 Cargo.toml manifests** using Python's `tomllib`.
- PASS — Parse `.github/workflows/ci.yml` as YAML; contains the new v1.4 end-to-end demo.
- PASS — `bash -n` on all **11 example shell scripts**.
- PASS — Validate the additive database migration and scheduler SQL against an isolated **standard SQLite** in-memory database, with previously queued ciphertext intact.
- PASS — Simulate queued packets for Bob (two) and Carol (one). The SQL query produces the oldest queued packet for each recipient, suppresses Bob's second message while his first is in retry backoff, and exposes it after the first is delivered.
- PASS — Source-level checks for daemon v2 polling, the TCP-only adapter restriction, persistent backoff and contact pinning.
- PASS — ZIP archive listing and CRC verification (see package generation check).

## NOT verified

- **Cargo/rustc not installed** in the source authoring runtime. `cargo check`, `cargo test`, integration tests, and Clippy were not run. No assertion of compiling code or successful end-to-end runtime behavior is made.
- Python SQLite does **not** verify the bundled SQLCipher C/OpenSSL build or real encrypted DB migration; that requires Cargo and native dependencies.
- Runtime interoperability of `snow` and `vodozemac`, actual MAC/X25519 handshakes, recovery, message latency/energy, and OS-specific portability all remain unverified.

## First commands on developer machine

```bash
cd aether-mvp-1.4
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
bash examples/mvp-1.4-automatic-ratchet-demo.sh
```

Do not use real secrets or sensitive traffic until this gate passes, security protocols have been independently reviewed, and recovery/multi-device cases are addressed.
