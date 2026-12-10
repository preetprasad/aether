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

## Two-machine test (2026-12-10)

`examples/cross-vm-parallels.sh` drives Alice on the macOS host and Bob in a Parallels VM. Each side has
its own identity, encrypted vault and SQLCipher database. Messages travel over the Parallels virtual
switch (IPv6 `fdb2:2c26:f4e4::/64`), with no relay. Steps: exchange contact cards and pin them by
fingerprint, exchange signed prekeys, queue a message while Bob is offline (it must stay queued), bring
Bob online and retry (delivered, signed receipt verified), then send the other way, Bob to Alice.

| Peer | Result |
|---|---|
| macOS 27 arm64 (Alice) <-> Ubuntu 24.04 aarch64 VM (Bob) | **PASS**, both directions |
| macOS 27 arm64 (Alice) <-> Windows 11 23H2 ARM64 VM (Bob) | **PASS**, both directions |

### Three-way mesh

`examples/three-way-parallels.sh` runs macOS, Ubuntu and Windows at once. Each device pins the other
two by fingerprint, receives its own signed prekey bundle from each, listens, and sends one message to
each of the other two. Result: **PASS**, all 6 messages delivered with signed receipts; every device
reports `0 queued, 2 delivered, 2 received`.

Finding: `prekey-export` returns the same bundle until its one-time key is consumed. If one exported
bundle is given to two contacts, the first contact's message consumes the one-time key and the second
contact's pre-key message is rejected (`The pre-key message contained an unknown one-time key`). The
message stays queued; nothing is lost or accepted wrongly. Give each contact its own bundle with
`prekey-export --rotate`, which issues a new one-time key without revoking earlier ones.

Windows build: Visual Studio 2022 Build Tools (VC ARM64 tools, Windows 11 SDK), Strawberry Perl
(for vendored OpenSSL) and stable Rust; `cargo build --release -p aether-cli` took 8 min in the VM.
Inbound TCP needed a Windows Firewall rule scoped to `aether-cli.exe` (removed after the test).

Network note: a VPN that routes 10.0.0.0/8 hides the Parallels IPv4 subnet (10.211.55.0/24) from the
host. On this host the Parallels bridge also had no 10.211.55.x address, so the test uses the shared
network's IPv6 addresses.
