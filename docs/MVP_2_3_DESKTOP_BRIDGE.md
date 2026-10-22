# MVP 2.3 — Read-only Tauri desktop shell

## Scope

This milestone adds a **desktop native window** under `apps/desktop` and a
**bounded local inbox read API** in the shared Rust ratchet crate. It is a
source milestone: its Rust code has not yet compiled on this machine.

- Tauri v2 shell uses locally bundled HTML/CSS/JS; no CDN, login, telemetry,
  remote URLs, HTTP server, or cloud storage.
- `unlock_profile` invokes the existing encrypted identity vault and SQLCipher
  readers in native Rust. Passphrase is used once, not persisted, and its Rust
  copy is wiped on drop as best effort; a brief JS/webview copy exists during
  invocation. The profile identity remains in native memory until Lock or exit.
- `get_overview` returns local-only device fingerprint, queued/delivered/received
  totals, and SQLCipher quick-check status.
- `get_recent_inbox` returns the newest **at most 50** decrypted Olm inbox
  messages to the local webview. Any message, sender identity or passphrase
  appearing inside the webview is sensitive, even without any network service.
- Lock immediately clears displayed plaintext and the Rust in-memory profile;
  late asynchronous requests are discarded via state epochs and UI generation.
- The shell is **read-only**. It does not send, register, pair contacts, start
  LAN discovery, or manage the background delivery daemon. Continue using CLI
  for those operations. No central service was introduced.

## Run (macOS, after Rust and Xcode CLI tools are installed)

```sh
# Check the established Rust engine first:
cargo check --workspace --all-targets
cargo test --workspace --all-targets
# Tauri native dependencies and CLI (requires internet access):
cargo install tauri-cli --version '^2' --locked
cd apps/desktop
cargo tauri dev
```

Tauri can require platform system libraries; consult
https://tauri.app/start/prerequisites/. The desktop app is kept as a nested,
**separate Cargo workspace** so Tauri's platform-specific dependencies do not
block the existing headless messaging workspace.

## Threat model / limitations

The read-only frontend is part of the trusted device UI, not an untrusted web
page. There is no filesystem, shell or network plugin, external asset, CDN, or
remote origin. The webview does see plaintext message data and a brief copy of
passphrase material; therefore this is not a hardened key-isolation boundary.
The profile path is entered by the local user, not obtained from untrusted
network packets. Rust reuses `Profile::load` path/permissions checks.

The frontend renders `textContent` rather than `innerHTML` for any decrypted
message to avoid arbitrary HTML execution. An explicit CSP is configured; verify
Tauri IPC CSP compatibility in a real Tauri build before treating this as safe.

The v2 protocol itself is not audited; previous v1 downgrade and non-ratcheting
UDP limitations remain. This UI does **not** imply production E2EE certification.

## Verification gap

Static tests: `python3 scripts/audit_desktop.py`, `node --check
apps/desktop/web/app.js`, `node scripts/test_desktop_ui.cjs`.
**Full Rust builds and UI tests require a toolchain and macOS/Windows/Linux
Tauri dependencies**; they were not available in the artifact execution
container, so no compilation or native app was verified here.
