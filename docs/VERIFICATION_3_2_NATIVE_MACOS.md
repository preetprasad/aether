# Aether 3.2 — First native build on macOS

**Date:** 2026-12-10. **Toolchain:** rustup stable, cargo 1.100.1, Apple Silicon macOS.

## Result

`python3 scripts/release_gate.py --native --smoke --validation-only`: **all 16 checks PASS**
(source audits, `cargo check`, `cargo test`, Clippy `-D warnings`, rustfmt, Tauri check/tests/format,
and three real two-peer P2P scenarios: queued delivery with signed ACK, automatic prekey first
contact, TCP->UDP failover). `release_ready` stays false only because the two `Cargo.lock` files are
not yet committed in a Git repository.

- Rust engine: 103 tests pass. Tauri desktop bridge: 3 tests pass, debug build succeeds.
- `examples/*.sh`: 22/22 pass, with no orphaned listener processes left behind.
- `scripts/tests`: 27 Python tests pass.

## Fixes needed to reach this state

Compile errors (source had never been compiled):
- `aether-session`, `aether-peer`: ambiguous `.into()` for `Framed::send`; use `tokio_util::bytes::Bytes`.
- `aether-peer`: `profile` moved while borrowed in the daemon `select!`; clone it. Test dropped `registry`
  while a pinned future still borrowed it; removed the early `drop`.

Test failures:
- tempfile 3.27 creates temp dirs as 0755; the profile check (correctly) requires 0700. Test helpers now
  create 0700 temp dirs. The production check is unchanged.
- Stale hard-coded version `"2.3.0"` in CLI unit test and the 2.2/2.3 smoke scripts; they now read the crate version.
- Ratchet timeline test passed the recipient's own bundle as the sender's bundle.
- Desktop tests used an 11-byte passphrase below the 12-byte minimum.

Behaviour bug:
- `RatchetStore::audit` counted the device's own advertised prekey as a cached *remote* prekey. It now
  excludes rows whose `peer_id` is a local account owner. `mvp-1.6-doctor-smoke.sh` updated to match the
  documented semantics in `mvp-2.2-diagnostics-smoke.sh`.

Script bugs:
- `alice|bob <cmd> ... &` backgrounded a subshell running a shell function, so `$!` was the subshell and
  `kill` left the real listener running. The "peer offline" checks therefore never saw Bob go offline.
  Backgrounded calls now invoke `"$CLI"` directly.
- `cli ... | grep -q` closed the pipe early; under `pipefail` the CLI's SIGPIPE failed the script.

Other: `cargo fmt` + `clippy --fix` across both workspaces; two `#[allow(clippy::too_many_arguments)]`;
placeholder `apps/desktop/src-tauri/icons/icon.png` (Tauri refuses to compile without one).

## Still not verified

- GUI acceptance: two native desktop apps exchanging live messages.
- Lockfiles committed in Git and the CI workflow actually executed.
- Independent security review of crypto state recovery, metadata and replay protection.
