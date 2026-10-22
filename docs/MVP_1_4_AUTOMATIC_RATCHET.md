# Aether 1.4: Automatic ratcheted v2 delivery

> **Uncompiled security research prototype.** All persistent content and cryptographic state remain exclusively on participating devices; no central server, mailbox, hosted key service, or relay is added. This is not production-secure software.

## Scope and invariants

1. Run the existing direct TCP listener, the previous v1 outbox worker, and an additional v2 outbound pass on the same **local device** using `aether-cli run`. v2 packets **never** fall back to the legacy v1 format or to the unprotected experimental UDP adapter.
2. The v2 outbox stores encrypted Olm packets unchanged, and sender ratchet advancement and packet storage are already committed together in SQLCipher (from 1.3). A network retry reads the identical `ratchet_outbox.packet_json` and **does not** re-encrypt/advance Olm state.
3. For each peer, the **oldest queued** packet is the only eligible v2 packet. Later packets cannot bypass an earlier message that has lost its acknowledgement. Up to 4 different peers may progress simultaneously; the pass reads at most 8 eligible peers per poll.
4. After a failed TCP connection, Noise handshake, message send, malformed or invalid signature on receipt, the encrypted v2 outbox stores an incremented `attempt_count` and `next_attempt_ms`. Delay = 1s, 2s, 4s... capped at 60s plus deterministic 0–20% jitter. On restart, those fields remain in SQLCipher. No route → no attempted network operation and no artificial backoff.
5. The v2 receiver persists the decrypted result and advanced session locally **before** issuing a recipient-signed acknowledgement bound to the ciphertext hash. Repeated messages are deduplicated using their immutable ID and exact packet content.
6. Delivery becomes `delivered` only after a valid receipt from the pinned recipient, over an authenticated Noise TCP connection. Duplicate valid receipts can be safely verified again without changing already-delivered state.
7. Reconfigured manual TCP routes and *changed live-authenticated* private LAN discovery routes may wake queued v2 packets. Repeated unchanged discovery announcements must not reset backoff.

## Schema migration (1.3 → 1.4)

When a 1.3 profile is opened in 1.4, the app conditionally adds two columns to the already SQLCipher-encrypted `ratchet_outbox` table:

```sql
ALTER TABLE ratchet_outbox ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ratchet_outbox ADD COLUMN next_attempt_ms INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS due_ratchet_v2
  ON ratchet_outbox(status, next_attempt_ms, peer_id);
```

The columns and index are added only when absent. No identities, encrypted packet JSON, session pickle values, prekey records, plaintext, or delivery receipts are rewritten. Existing queued packets have a zero retry deadline and become eligible immediately. **Back up the complete profile directory and stop all Aether processes before upgrading.** Older versions are not guaranteed to read the updated schema, and rollback of a Double Ratchet database backup can compromise correctness or secrecy.

## Commands

```bash
# Build and run tests first. Run on your own machine; this source package
# has not yet been successfully compiled in its creation environment.
cargo check --workspace --all-targets
cargo test --workspace --all-targets

# First-run setup and pinned contact + signed prekey exchange remain 1.3.
# Set a direct TCP address for a *pinned* contact:
aether-cli set-peer --dir ./alice --to '<BOB_ID>' --address 192.168.1.40:7878

# Start local listener and BOTH v1 and v2 outbound retry passes:
aether-cli run --dir ./alice --bind 0.0.0.0:7879 --poll-ms 500

# In a second terminal, queue a v2-only ratchet message without exposing it
# in shell arguments. No manual flush command is required.
printf 'Hello Bob\n' | aether-cli send-ratchet --dir ./alice --to '<BOB_ID>'

# View only locally held status and decrypted inbox:
aether-cli status-ratchet --dir ./alice
aether-cli inbox-ratchet --dir ./bob

# Fully automated two-device loopback smoke test:
bash examples/mvp-1.4-automatic-ratchet-demo.sh
```

`aether-cli flush-ratchet` remains for manual recovery. This command respects in-order queued packets by stopping at the first failure. The existing `send` and v1 automatic outbox continue to use the **legacy non-ratcheting** encryption format, deliberately without silent conversion.

## Tests added

- Open a **real 1.3-style encrypted local database schema** and verify conditional retry-column migration preserves an existing immutable packet record.
- Verify oldest-queued-per-peer scheduling, two peer fairness, backoff persistence through process restart, and unchanged outgoing ciphertext.
- Verify route wake-up releases the oldest packet, followed by a valid **idempotent** receipt that permits the next packet.
- Use actual loopback Noise TCP between pinned Alice and Bob. Fail first because Bob is offline; restart Alice; bring Bob online; prove automatic delivery of two packets and a duplicate-safe replay.
- Verify v2 messages **cannot** be transmitted automatically through a UDP-only route.
- Bash end-to-end demo (both devices run as local processes, no hosted service).

## Known limitations / threats to resolve

- **Compilation and runtime remain unverified** until Cargo and the actual Rust dependencies execute successfully in CI or on the MacBook. The source was checked statically only.
- A simultaneous manual `flush-ratchet` and daemon may transmit the same ciphertext twice; the receiver's content-addressed deduplication and signed-ACK idempotence are intended to tolerate this. A proper atomic per-peer outbound lease/lock is still needed across separate processes.
- Head-of-line blocking is intentional for v2 safety, but a permanently undeliverable first packet prevents later packets to the same recipient. Add user-visible stuck-message management and explicit cancellation in a later release.
- The system still needs multi-session reconciliation, out-of-order inbound handling across different devices, one-time prekey management, account reset/recovery policy, key compromise response and independent cryptographic review.
- There is no NAT traversal service; a direct route or reachable LAN is required. Discovery still reveals network metadata (source IP, timing), even with rotating tokens.
- The selected Matrix Olm protocol is **not** Signal PQXDH, post-quantum, or equivalent to a fully audited Signal Messenger client. Aether is not appropriate for sensitive communications.
