# Aether MVP 3.2 — Build Evidence and CI Consolidation

**Release status: NOT BUILD-VERIFIED.** This package contains the existing Rust direct-peer messaging engine and Tauri desktop source, plus improvements to its verification tooling. We **did not** compile Rust or launch Aether in this container. Local Python/JavaScript tests pass, but this does not establish that Aether works.

**Architecture:** Direct P2P only. No central server, hosted mailbox, central key directory, server-side message database, or analytics backend. Participating devices own encrypted local storage, identities and message queues. Messages cannot reach an offline recipient unless a direct path eventually becomes available. The code remains experimental and unaudited.

## Changes in 3.2

- **Honest release readiness.** `scripts/build_evidence.py` checks whether both exact Cargo lockfiles exist **in the current Git HEAD**. Generating temporary lockfiles on a CI runner no longer counts as a reproducible release.
- **Separate native validation from release approval.** `--validation-only` allows a hosted CI job to exit successfully if its actual Rust compilation, tests and direct-peer smoke scenarios pass, while keeping `release_ready=false` until the lockfiles are committed and a macOS desktop build passes.
- **Recorded compiler output.** When build tools are available, the native gate saves per-stage local logs to `target/native-logs/` to help diagnose `cargo check`, `cargo test`, Clippy, and desktop failures. No logs are sent to a service by the application.
- **One GitHub Actions workflow:** `.github/workflows/mvp32-verify.yml` replaces three overlapping older workflows. It runs source checks, tests the Rust engine and P2P scenarios on Ubuntu and macOS, tests Tauri on macOS, and uploads build logs and lockfiles as CI artifacts. **This workflow has NOT been executed for the current ZIP.** A dedicated GitHub repository with Actions enabled is needed.
- **New regression tests:** Real temporary Git repositories exercise staged, committed, missing and changed lockfiles; mocked build-gate tests verify blocked/validation/reporting semantics and a failing subprocess's captured log.
- **No cryptographic or wire-protocol changes.** Avoid changing the message protocol before a passing Cargo build.

## Verify source checks now

Requires Python 3.11+ and Node.js 22.

```bash
cd aether-mvp-3.2
python3 scripts/release_gate.py --source-only --json target/source-report.json
python3 -m unittest discover -s scripts/tests -v
python3 scripts/environment_doctor.py --check-dns --json target/environment-report.json
```

The source gate returns exit 0 for *source-only success*, **not** application readiness. When Cargo/Rustc are missing, native mode returns **exit 2** and `release_ready=false`.

## Compile on macOS

Requires Xcode Command Line Tools, Rust (rustup), Tauri prerequisites and an internet connection to resolve Cargo packages. This process only installs Rust if you explicitly choose `--install-rust`.

```bash
bash scripts/bootstrap_macos.sh
bash scripts/bootstrap_macos.sh --install-rust  # only if Rust is missing
bash scripts/bootstrap_macos.sh --verify
```

The verification command resolves Cargo dependencies, compiles the engine and native Tauri bridge, runs Rust tests and genuine local P2P smoke scenarios, and writes `target/release-report.json` and `target/native-logs/*.log`. The script uses `--validation-only` so it can report a passing native *validation* even before both lockfiles are committed. **Do not confuse that with a verified release.**

After Cargo successfully resolves dependencies, create a **private dedicated Aether repository** if you want hosted CI. Commit **both** `Cargo.lock` files, then run:

```bash
python3 scripts/release_gate.py --native --smoke --json target/release-report.json
```

That stricter command requires successful Rust engine tests, macOS desktop tests, real two-peer P2P delivery, and committed lockfiles. An Ubuntu native test can validate the Rust engine but does not alone establish macOS desktop release readiness.

## Evidence included

- `docs/VERIFICATION_3_2.md`: executed checks, environment findings, blockers and required acceptance tests.
- `docs/VERIFICATION_3_2_SOURCE.json`: executed source gate report.
- `docs/VERIFICATION_3_2_NATIVE.json`: native attempt, **blocked**, not a test result.
- `docs/ENVIRONMENT_3_2.json`: local execution environment and failed DNS checks.

The existing `crates/`, `apps/desktop/`, `examples/`, and historical architecture/security documents are preserved. **Do not use this code for sensitive messaging until the native tests pass and its security design has been reviewed.**
