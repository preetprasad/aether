# Aether MVP 2.5 — Desktop-owned Direct P2P Engine

## Scope

Embed the direct Noise TCP recipient listener and opt-in v2 outgoing retry daemon inside the local Tauri 2 Rust process. Aether is **not** a central server: the receiver device listens on its own interface; no hosted mailbox, remote database, relay or directory service is used. No change to message format, keys or SQLCipher schema.

## Ownership and cancellation

`apps/desktop/src-tauri/src/lib.rs` owns `SessionState`, containing the unlocked `Profile` and an optional `PeerService` (a cancellation `watch::Sender` and owned Tokio `JoinHandle`). `start_p2p` validates the numeric bind address and 100–60,000 ms interval, prebinds a `TcpListener` so socket errors are returned immediately, then launches the listener and retry worker. An existing live engine cannot be started twice. `stop_p2p` signals cancellation and awaits task completion with a bounded fallback abort. `lock_profile` / profile switching invalidate the UI epoch **before** cancelling the engine, so stale IPC results cannot repopulate the window. `p2p_status` reports whether the worker task is actually active.

`aether-peer::serve_tcp_until` accepts a prebound TCP listener, limits incoming connections through 32 semaphore permits, tracks every handler in a Tokio `JoinSet`, and aborts / joins handlers when its cancellation receiver changes. Unlike the legacy `listen` function, it cannot leave detached peer handlers after it returns. `aether-peer::ratchet_outbound_until` polls only v2 ratchet packets. It reuses existing durable SQLCipher retry metadata, leases and idempotent signed receipts. No legacy-v1 or unauthenticated UDP fallback.

**Lifecycle trade-off:** explicit Start/Stop avoids unexpected LAN exposure. Loopback-only `127.0.0.1` is the default. Binding to `0.0.0.0` exposes a socket on all reachable IPv4 interfaces; choose this only with trusted network settings and suitable firewall restrictions. The protocol still requires pinned public identities and live Noise authentication. Lock cancels application-owned tasks; it cannot erase OS snapshots or revoke separate user-launched CLI processes.

## UI

The new engine card shows the TCP listen address, auto-retry status, Start/Stop actions and clear LAN exposure guidance. Every four seconds the UI loads local contacts, bounded inbox/outbox and engine state through Rust IPC. It never caches plaintext in browser storage. A monotonically increasing view epoch and request sequence prevent late async results from restoring stale messages after lock or newer refreshes.

## Tests and release gate

- Rust: `desktop_owned_listener_releases_socket_and_peer_handlers`, `desktop_owned_retry_delivers_queued_v2_without_cli_flush`, `desktop_retry_worker_rejects_unbounded_intervals` (aether-peer); `locking_invalidates_epoch_and_drops_profile` (native Tauri crate).
- JavaScript DOM/IPC simulation: `node scripts/test_desktop_ui.cjs`, including Start/Stop, disable repeated starts, contacts, queue, delivery, and lock clearing.
- Source verification: `python3 scripts/audit_source.py`, `python3 scripts/audit_desktop.py`.
- Actual build gate: `cargo test --workspace --all-targets` and `cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml` on macOS with Tauri prerequisites installed.

As of packaging here, **native Rust compilation, library linkage, and an actual desktop P2P exchange are not verified**. Frontend tests cannot establish Noise / Olm / SQLCipher correctness or end-to-end security. This project remains unaudited.
