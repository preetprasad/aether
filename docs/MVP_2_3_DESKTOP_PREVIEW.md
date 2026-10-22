# Aether MVP 2.3 — Private local desktop preview

**Status: UI preview tested separately; Rust integration source is UNCOMPILED here.**
No sensitive chat should be carried through this build without full integration testing and security review.

## Architecture / strict privacy boundary

```
On-device Aether SQLCipher DB
          |
          | CLI process, unlocked by user's passphrase
          v
    aether-cli snapshot --dir DEVICE_DIR
          |
          | small aggregate JSON written in a local file
          v
  apps/desktop-preview/index.html
          |
          | explicit user file selection; no network access
          v
  local-only read-only dashboard
```

The viewer deliberately cannot read the user's database, decryption keys, conversations, contact identifiers, IP addresses, or routes. JSON schema `aether.local-ui-snapshot.v1` includes only version, database integrity, aggregate ratchet state, aggregate delivery state and caveats. The viewer rejects unknown keys or invalid numbers instead of displaying them. It does not auto-synchronize. It stores no data and runs without a server. This is a secure *boundary design intention*, not an independent security audit.

## How to inspect a real device (requires a working Rust build)

1. Run `cargo build -p aether-cli`.
2. In a private directory, run `cargo run -q -p aether-cli -- snapshot --dir ./alice > snapshot.json`. The device prompts for its passphrase. This writes only aggregate counters. Avoid sharing the JSON unnecessarily.
3. Open `apps/desktop-preview/index.html` locally in a modern browser.
4. Select the generated `snapshot.json` with the file picker. The browser reads the file locally. Do not use a web-hosted copy of this page.
5. Click **Clear** to remove displayed state. The page does not save it.

Use **View demo** to inspect the interface without a Rust build; sample data is explicitly labelled. There is no real-time messaging UI yet, and no actual desktop binary from Tauri at this milestone.

## Test commands

- `python3 scripts/audit_source.py` (dependency-free source boundary and shell checks)
- `node --test apps/desktop-preview/tests/*.test.mjs` (schema validation and privacy-focused negative tests)
- `bash examples/mvp-2.3-snapshot-smoke.sh` (requires Cargo; creates a temporary encrypted local profile and checks CLI JSON against browser model)
- `bash scripts/verify.sh --full` (requires Cargo; full prior suite)

The official release gate remains **a successful Cargo check/test run and actual P2P smoke tests**. It is not met until Rust toolchain and dependencies are available and the tests pass. This build cannot be claimed secure or runnable from the Rust CLI based on JavaScript and static checks alone.

## Next meaningful engineering work

Get `cargo check --workspace --all-targets` green and test the complete direct P2P flow. Then introduce a narrowly permissioned desktop IPC layer (Tauri commands or native bindings) so the UI can manage trusted contacts, list locally decrypted chats after unlock and send messages. Keep private keys and ratchet state entirely in Rust.
