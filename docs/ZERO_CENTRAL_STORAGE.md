**Historical document:** This note describes MVP 0.5. Since MVP 0.6, Aether uses device-local SQLCipher encryption for its SQLite database; the plaintext-database limitation described below is no longer intended to apply to new encrypted profiles. See docs/SECURITY.md and docs/MVP_2_0_RELEASE_GATE.md for current security boundaries. Runtime verification remains outstanding.

# Zero-central-storage contract (unchanged in MVP 0.5)

**Non-negotiable invariant:** Aether runs without a central server. No cloud
mailbox, relay database, central directory, account service, telemetry, message
backup, key escrow or server-side message handling is implemented.

- **Alice's device** holds her password-encrypted identity vault, contact
  cards, local SQLite ciphertext outbox and persistent retry state.
- **Bob's device** holds his encrypted identity vault and ciphertext inbox.
- A direct IP connection exchanges immutable signed encrypted envelopes and
  signed delivery receipts; no intermediary is required on a reachable LAN.
- Unavailable peer: the sender queues locally, and must eventually reconnect.
  Aether cannot deliver worldwide/offline without a physical route, peer-owned
  forwarding or another explicitly designed mechanism.
- Future peer-owned devices may forward ciphertext only under explicit user
  consent and separately documented policies. **Not in this MVP.**

**Important local confidentiality limitation:** While the identity vault is
passphrase-encrypted, the SQLite database is **not fully encrypted**. IDs,
message timestamps, route IP addresses and status are readable to anyone who
can access the database, even though message bodies are ciphertext. Local
backups must be protected and future database encryption needs design review.
