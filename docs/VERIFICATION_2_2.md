# Aether MVP 2.2 — Verification Record

## Environment

- Date: 2026-10-23 (release-workspace generation)
- `rustc`: unavailable (`command -v rustc` returned no executable)
- `cargo`: unavailable (`command -v cargo` returned no executable)
- Rust toolchain downloads: unavailable (`static.rust-lang.org` DNS resolution failed)

## Executed checks

- Python 3 `tomllib` parsed all ten Cargo manifest files.
- `python3 scripts/audit_source.py` passed on the complete 2.2 tree.
- `bash -n` passed on all example and verification scripts.
- PyYAML parsed the GitHub Actions CI file.
- `zipfile.testzip()` passed on the generated release archive.
- The new CLI matches and source API markers were checked.

## Written but NOT executed

- `cargo fmt --all -- --check`
- `cargo check --workspace --all-targets`
- `cargo test --workspace --all-targets`
- `cargo clippy --workspace --all-targets`
- `examples/mvp-2.2-diagnostics-smoke.sh` (requires a compiled CLI)
- End-to-end Alice/Bob messaging and direct prekey tests

No pass/fail result should be inferred for the unexecuted items.

## Remaining release gate

Run `bash scripts/verify.sh --full` on a Mac/Linux machine with working
Cargo and network access to the dependency registry. Capture compiler output,
fix errors, commit the generated `Cargo.lock`, and rerun in CI.

**This remains an experimental source release, not a tested, audited or
production-secure application.**
