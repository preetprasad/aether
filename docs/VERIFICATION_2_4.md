# Aether MVP 2.4 verification record

## Completed in this environment

- Parsed the ten workspace/native Cargo manifests with Python `tomllib`.
- Executed a dependency-free Node JS frontend interaction harness, simulating the named Tauri IPC commands, including start/stop for a direct local listener. Verified passphrase input is cleared, contact import requires a correctly shaped fingerprint, messages are rendered with inert `textContent`, UTF-8 payload limits reject oversized input before IPC, sending and delivery produce the expected command invocations, and lock clears visible state.
- Executed the static desktop privacy/IPC audit (`scripts/audit_desktop.py`). It also validates the *SQL query semantics* of the bounded inbox and outbox queries in **standard SQLite**, not the compiled SQLCipher provider.
- Verified shell script syntax, TOML/JSON/CI YAML parse, and final ZIP integrity.

## Not completed / blocked

- No Rust compiler (`rustc`) or Cargo executable in the environment: unable to build the nine-core-crate workspace or Tauri application.
- No execution of real SQLCipher database I/O, Tauri IPC/Rust FFI, identity-vault unlock, Olm Double Ratchet, Noise IK authentication, actual delivery, or desktop GUI inside a compiled application.
- No independent cryptographic audit or macOS/Windows/Linux compatibility certification.

## Risk and operational notes

1. A pending message may still be committed by a native operation that started just before a Lock command. UI epoch checks prevent stale data from being displayed, not already initiated operations from rolling back.
2. Incoming messages require the desktop listener to be running (or the existing CLI listener). Desktop listening is user-controlled, not automatically resumed after application restart; locking cancels the listener and its owned active connection tasks.
3. The sender-side outbox exposes only message metadata/status because plaintext is not duplicated for UI history.
4. Contact fingerprints must come from an independent trusted channel; public-card self-signature alone is not proof of another person's identity.
5. The application stores no messages on a central service. A successful P2P delivery requires a network path to the peer; `Deliver now` cannot work if the recipient is unreachable.
6. Compiled build, end-to-end integration, and an external review remain hard release gates before recommending real-world sensitive use.

Run `bash scripts/verify.sh --full` on a machine with the toolchain to exercise the Rust implementation and the earlier demos. For Tauri compile verification separately run `cargo check --manifest-path apps/desktop/src-tauri/Cargo.toml`.
