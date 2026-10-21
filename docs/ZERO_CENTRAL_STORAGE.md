# Zero-central-storage contract

**Invariant:** Aether does not upload or store a user's private keys, contact
list, message plaintext, encrypted envelopes, message queue or receipts on a
central server. MVP 0.4 does not include a central service at all.

## Allowed

- Persist ciphertext and retry metadata in SQLite **on Alice's own device**.
- Persist ciphertext and incoming delivery state in SQLite **on Bob's own device**.
- Exchange public contact cards outside the protocol; users verify fingerprints.
- Direct TCP and UDP over a reachable endpoint-to-endpoint connection.
- Future optional forwarding only on explicitly participating peer-owned nodes
  under separately documented consent and retention policy; **not in MVP 0.4**.

## Forbidden in this MVP

- Relay server or cloud message queue, even if ciphertext-only.
- Central contact directory, analytics, telemetry or hidden cloud sync.
- External decryption key escrow or server-side identity recovery.
- Claims of cross-continent offline delivery without any intermediary or path.

All routes are user-configured on the sending device and are not uploaded.
An internet route needs the recipient to be directly reachable across the
internet and the appropriate ports/firewalls configured. This is often not
possible on consumer mobile connections. No NAT traversal is implemented.

## Local risks

`identity.json` currently holds private keys in plaintext, and SQLite routes,
message IDs and metadata remain unencrypted. Protect both device profiles;
these are unacceptable for production release until key storage and local
confidentiality are hardened. A disk snapshot or OS backup may copy them.
