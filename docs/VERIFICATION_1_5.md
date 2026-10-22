# Aether MVP 1.5 — Verification record

2026-10-23 — source development environment

The available environment does not provide `cargo`, `rustc` or access to the Rust dependency registry. It is **not possible to claim this milestone compiles or passes Rust tests** until verified on a developer machine or CI. No timing, throughput or cryptographic security guarantees are established.

Static checks and a Python `sqlite3` executable SQL simulation can verify the proposed lease SQL semantics, but neither substitutes for real SQLCipher/Olm/Noise runtime tests. See `MVP_1_5_OUTBOUND_SAFETY.md` and README for exact Rust commands and test coverage.

## Checks actually executed

- **PASS** — all 10 Cargo.toml files parse with Python `tomllib`.
- **PASS** — GitHub Actions YAML parses; new simultaneous manual/automatic sender demo is in CI.
- **PASS** — `bash -n` for all 12 example scripts.
- **PASS** — the precise lease `INSERT ... ON CONFLICT DO UPDATE` and token-restricted `DELETE` executed successfully with two independent standard SQLite connections. This confirmed initial acquisition, contention, expiry takeover, stale-owner release rejection and independent-peer concurrency.
- **PASS** — the precise head-of-line eligibility SQL executed on standard SQLite; an old undelivered packet in backoff blocks newer ciphertext, while a different peer remains eligible.
- **PASS** — immediate SQLite transaction statements and SQL schema migration shape, standard SQLite only.
- **PASS** — basic Rust source delimiter balance, project structure and no `services/` directory. This is *not* a Rust parser or type checker.

## NOT verified

- Rust compilation (`cargo check`), unit tests, integration tests, the new multi-process smoke scenario, cross-platform behaviour and actual SQLCipher encryption.
- True cryptographic correctness, Rust lint/type checks, independent audit, fault injection, timing or performance. No compiled executable is supplied.
