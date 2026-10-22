# MVP 2.2 — Local Diagnostics and Real Build Gate

## Scope

MVP 2.2 retains the MVP 2.1 direct peer-to-peer architecture. There is **no central
relay or server-side storage**. Aether continues to keep private identity keys,
message history, queues, retry schedules and Olm sessions exclusively on
participating devices. This milestone adds no network request code.

The new `doctor --json` and `status-ratchet --json` output is intended as a
**small stable integration interface for a future desktop UI**, not remote
telemetry. The two commands unlock an explicitly selected local profile and
only return aggregate local counts plus the database integrity result.

### Diagnostics contract

- `aether.local-diagnostics.v1`: `schema`, `app_version`, `status`, `database`,
  `ratchet`, `limitations`.
- `aether.local-ratchet-status.v1`: `schema`, `queued`, `delivered`, `received`.
- No names, keys, messages, addresses, routes, profile paths, fingerprints or
  metadata timestamps are output by these new JSON modes.
- JSON is printed to **stdout** only when requested. Errors use nonzero exit
  status; do not interpret missing output as a clean report.
- Legacy human-readable output remains unchanged apart from its version label.
- Database diagnostics are best-effort, cannot detect an internally consistent
  rollback, and are not evidence of protocol security.

## Build and acceptance gate (Mac, Linux)

1. Install an official Rust stable toolchain from <https://rustup.rs/> and run
   `rustc --version` and `cargo --version`.
2. On macOS, install Command Line Tools: `xcode-select --install` if needed.
   On Linux, ensure `cc`, `make`, `perl`, and C build tools are available for
   SQLCipher with vendored OpenSSL.
3. From project root, run `python3 scripts/audit_source.py`.
4. Run `cargo fmt --all -- --check`, `cargo check --workspace --all-targets`,
   `cargo test --workspace --all-targets`, `cargo clippy --workspace --all-targets`.
5. Run `bash examples/mvp-2.2-diagnostics-smoke.sh`, then
   `bash scripts/verify.sh --full`.
6. Save the first **actual** compiler/test output. Fix compiler failures and
   rerun the suite before calling a release verified.

**Mac note:** this is not a bundled precompiled `.app`. The CLI is the current
frontend; a native desktop GUI follows the passing build gate.

### Reproducibility and dependencies

The workspace currently has no committed `Cargo.lock` because the toolchain
and registry cannot be accessed in the generation environment. This means
normal semver dependencies are not yet resolved and the build isn't fully
reproducible. On the first successful development machine, run `cargo generate-lockfile`
then commit and retain `Cargo.lock` for future CI and deployment builds. Do not
claim dependency reproducibility until it exists.

## Verification performed in the packaging environment

- Cargo/Rustc **missing**; Rust download hostname **not resolvable**.
- Python `tomllib` checked Cargo manifests; shell scripts passed `bash -n`;
  Python source auditor passed; CI YAML syntax checked; archive integrity
  checked. These tests are not equivalent to compilation.
- Rust tests and the JSON smoke script are **written but not executed** here.

## Security boundary

All network peer connections must still authenticate pinned identities.
Remote prekeys cannot establish trust on their own. Both diagnostic commands
operate offline, and no message contents are exported. The code is experimental
and has not undergone an independent security review.
