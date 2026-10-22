# Aether MVP 1.3 — Direct Olm v2 over Noise TCP

**This is an unaudited, explicit opt-in prototype, not production-secure messaging.**

## Implemented

- `aether-cli prekey-export`: creates the device's Olm account if missing, issues a fresh 24-hour signed one-time prekey, persists private material only in the local SQLCipher DB, writes only the *public* signed bundle to a file.
- `aether-cli prekey-import`: requires an independently verified existing pinned contact card; validates the signed public Olm identity and prekey, expiry, and rejects an older bundle. No public directory or remote key service.
- `aether-cli send-ratchet --to ID`: reads plaintext from stdin, queues a single v2 Olm packet. Olm account/session advancement and immutable outbound ciphertext commit in one SQLCipher transaction; zero central storage.
- `aether-cli flush-ratchet --to ID [--peer IP:PORT]`: transmits previously queued ciphertext over **authenticated Noise TCP only**. No fallback to legacy v1, UDP, or a centralized service. TCP connection uses the existing pinned X25519 contact key; the peer has already pinned the sender.
- The recipient's ordinary `listen`/`run` command accepts a v2 `RatchetMessage` frame only *inside the Noise channel*. Sender identity must equal the authenticated Noise peer. Its embedded signed prekey identity must match the pinned contact. A ratchet message advances state and commits to the encrypted local inbox transactionally. Duplicate ciphertext is idempotent.
- The recipient signs `RatchetReceipt` v2 only after local acceptance; the signature is domain-separated from v1 and binds message UUID, sender, recipient, and SHA-256 of the exact v2 packet. The sender verifies the signature and ciphertext hash before updating the local outbox status.
- Sender transport reconnects per attempted v2 packet (no pooling or automatic background retry in 1.3). Existing v1 connection pooling and retry worker are unchanged.

## Wire separation and downgrade resistance

`PeerFrame::Envelope` is legacy v1. `PeerFrame::RatchetMessage` includes `packet_json` and `sender_bundle_json`, and `PeerFrame::RatchetReceipt` is v2-only. A v2 sender never treats a v1 receipt as confirmation, and never falls back to a v1 message or UDP transport. **However, the *separate legacy `send` command is still available by user choice*.** This is not automatic capability negotiation or a systemwide legacy-disable policy.

## Offline delivery model

With no central server and no forwarding node, encrypted messages wait on the sender's device. The user manually runs `flush-ratchet` when the recipient is reachable. The normal `run` daemon accepts v2 messages but only auto-retries **legacy v1** outbox entries. Adding durable v2 retry deadlines and concurrent v2 scheduling belongs to the next milestone.

## Important limitations and adversarial cases

1. One Olm session is stored per `(local_device, peer)` pair. Simultaneous independent initial sends can create **crossed sessions** that this MVP does not reconcile; avoid initiating both directions before exchanging the first ratchet message. Proper multi-session indexing and simultaneous-initialization policy are required.
2. New Olm sessions require a **fresh recipient prekey**; currently bundles expire after 24 hours. The sender does not automatically replenish or exchange them. Established sessions can continue using the pinned, signed Olm identity after a bundle expires. Restart from restored backups risks ratchet state rollback and should be handled by explicit session recovery, not a silent new session.
3. A signed public prekey bundle authenticates its association with a pinned device, not the human holding the device; independently verify contact fingerprints.
4. Ratchet state and plaintext inbox are persisted in device-local SQLCipher. An unlocked device or compromised OS can read messages; vault password alone does not protect a running process. Filesystem backups and deleted database pages may retain old state.
5. New v2 receipts prove **durable device receipt**, not that the human read it. TCP Noise traffic still reveals IP/timing metadata to observers; multicast LAN discovery has its own metadata considerations.
6. Olm is not PQXDH, Signal Double Ratchet plus post-quantum handshake, nor formally a secure protocol for all Aether use cases. Application integration and dependencies have not undergone independent security audit.
7. Some messages may become undecryptable if the sender skips ratchet states, discards the session database, restores an old backup, or if too many messages arrive out of order. These need recovery and adversarial testing.
8. Full `cargo check`, `cargo test`, and the new end-to-end demo **must pass** before calling it functioning. The authoring environment does not contain Rust/Cargo, so source implementation is currently unverified.

## Validation commands

```bash
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets
bash examples/mvp-1.3-ratchet-tcp-demo.sh
```

## Future steps

- v1.4: persistent automatic v2 delivery scheduler with backoff + multiple peer sessions and safe concurrent initialization.
- v1.5: signed/capability-pinned v2-only contact policy, no accidental legacy operation, robust rollback/session recovery UX.
- Later: secure mobile key storage, transport-agnostic ratchet packet carriage, Bluetooth mesh plus opportunistic on-device store-and-forward (never central storage), full profiling and security review.
