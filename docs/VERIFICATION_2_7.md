# Aether MVP 2.7 verification and security boundary

## Intent
- Add on-demand **signed peer challenge** to the Tauri UI. Reuses `aether_peer::authenticate_discovered_peer`, which verifies the pinned contact's Ed25519 identity and request challenge before displaying a positive result.
- Enforce a **5-second total timeout**, including silent or stuck endpoints; a TCP connection alone is never a positive response. Report RTT only after successful authentication. That duration includes TCP connect, signed challenge and proof; it is NOT message delivery latency.
- Do not silently persist a health result; reset on peer selection, route refresh and locking.
- No central relay, directory, hosted mailbox, telemetry or server-side storage.

## Tests
- Rust/Tauri `desktop_service_tests::probe_requires_verified_contact_and_saved_route` exercises trust prerequisite and unconfigured route.
- Rust/Tauri `desktop_service_tests::probe_rejects_an_unproven_endpoint_and_authenticates_real_peer` exercises an impostor socket and a real, pinned, local recipient.
- `node scripts/test_desktop_ui.cjs` mocks the Tauri boundary and checks successful/failed probe labels and clearing state on lock.
- `python3 scripts/audit_source.py` and `python3 scripts/audit_desktop.py` check versioning, privacy markers, cross-component wiring and shell syntax.

## Known limitations
- A successful live challenge is an identity proof at one instant, not continuing reachability, human identity proof, or evidence the peer is physically nearby. A real-time forwarding adversary could proxy the challenge.
- A failed challenge cannot distinguish offline, filtered TCP, firewall, or attempted impersonation. It reveals no private keys but an authenticated probe may disclose network metadata to the contacted endpoint.
- Rust/Tauri build and genuine loopback integration **must be executed on an environment with Cargo and dependencies** before calling this a working release; the provided source checks are not substitutes.
- Aether is an experimental unaudited messenger and is unsuitable for sensitive communications.

## Run on macOS
```bash
python3 scripts/audit_source.py
python3 scripts/audit_desktop.py
node scripts/test_desktop_ui.cjs
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
cd apps/desktop && cargo tauri dev
```
