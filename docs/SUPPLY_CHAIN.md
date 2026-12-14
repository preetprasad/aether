# Supply chain audit

Tool: `cargo audit` (RustSec advisory DB; `cargo install cargo-audit --locked`).
Run from the repo root so `.cargo/audit.toml` applies:

    cargo audit
    cargo audit --file apps/desktop/src-tauri/Cargo.lock

`python3 scripts/release_gate.py --native` runs both as the `supply_chain_audit`
stage. Any unignored vulnerability fails the gate, and so does a missing
`cargo-audit`.

## Ignores (`.cargo/audit.toml`)

- RUSTSEC-2026-0620 (curve25519-dalek 4.1.3, AVX-512 backend bug). In 4.x the
  AVX-512 backend is compiled only when `rustc` is a nightly (build.rs sets
  `cfg(nightly)`) with the simd backend. Aether builds on stable, so the code is
  not present. Never build release binaries with a nightly toolchain. 5.x would
  break x25519/ed25519/snow; vodozemac already uses the patched 5.1.0 internally.

## Warnings (not failing)

- RUSTSEC-2026-0173 proc-macro-error2 unmaintained (build-time macro dependency).
- RUSTSEC-2026-0543 chrono unmaintained (desktop lockfile only).

## Dependency notes

- rusqlite 0.42 (libsqlite3-sys 0.40, SQLCipher 4.20 on SQLite 3.54.1) fixes
  RUSTSEC-2026-0459 and RUSTSEC-2026-0502. rusqlite 0.41 and earlier bundle a
  SQLCipher still affected by 0502. SQLCipher databases written by the old
  4.5.7 build open unchanged (raw-key mode, verified).
- vodozemac 0.11.2 fixes RUSTSEC-2026-0451 and -0510. Olm account/session JSON
  pickles from 0.10.0 still load and decrypt (fixture test in aether-ratchet).
