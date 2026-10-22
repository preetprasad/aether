# Aether 2.6 — Desktop timeline and P2P route model

## Data boundaries

- `RatchetStore::recent_inbox_timeline(50)` and `recent_outbox_timeline(50)` run against **only the unlocked local SQLCipher database**. They read a maximum of 50 rows each, validate that packet IDs and peer IDs match their associated database records, and extract original `sent_at_ms` from the versioned ratchet packet.
- The inbound UI receives only message ID, sender fingerprint, plaintext and sender-reported timestamp. The outbound UI receives only message ID, recipient fingerprint, queued/delivered status and timestamp. It does **not** receive outgoing plaintext or private identity keys.
- `get_peer_route_status` checks an existing locally pinned contact before reading route configuration from that device's local store. Its reply explicitly uses `reachability: "not_checked"`. A saved `IP:port` does not prove presence, a working route, ownership of the address, or a completed Noise handshake.
- No telemetry, API server, hosted database, mailbox or central identity directory is introduced. Routing and connection attempts remain direct P2P.

## Timeline semantics

The UI merges recent inbound and outbound records by `sent_at_ms` and then sorts using the message ID (and direction for final ties). This is **message-time ordering only**, not a trustworthy cross-device timeline. Device clocks can be skewed or manipulated; an authenticated packet does not make its timestamp accurate. Database `rowid` is used only to bound each per-direction query. Cross-table row IDs cannot establish global message order.

Contacts are ordered by their latest available local packet timestamp. The per-contact queued count considers the recently loaded 50 outgoing messages, and may undercount a larger backlog. Aggregate queued/delivered totals continue to come from local SQLCipher counts.

## Lock and asynchronous reads

UI `viewEpoch`, `loadSequence`, and `routeSequence` discard stale responses after locking or changing selected contacts. Native commands also check profile epochs after local database reads. Lock wipes rendered plaintext and contact data immediately, then stops local P2P service through the Rust bridge.

## Security and release caveats

This is not a security audit. The cryptographic engine remains experimental and uncompiled here. Original message timestamps are from senders, not an independent clock. The interface uses local polling rather than real-time push notifications. It deliberately does not claim live remote connectivity or implement centralized transport infrastructure. Actual SQLCipher and Noise runtime tests are required on a Rust-enabled machine before relying on this application.
