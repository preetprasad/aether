# Security analysis — Aether MVP 0.2

**DO NOT USE FOR REAL SECRETS.** This is an unaudited educational implementation, NOT Signal, MLS or a production-safe messenger.

## Intended properties

- Encryption: ephemeral X25519 DH to recipient's static key, HKDF-SHA256 key derivation and ChaCha20-Poly1305 authenticated encryption. Envelope metadata is bound as AEAD additional authenticated data.
- Sender authentication: Ed25519 signature over header + ciphertext, checked against the recipient's *locally pinned contact card*.
- Delivery receipt: Bob signs message ID + both endpoint identifiers using Ed25519, after inserting ciphertext into his local SQLite inbox. Alice verifies receipt against Bob's pinned public key.
- Durability: Alice stores encrypted envelope locally before network send. Bob persists before signing ACK. Duplicate message IDs deduplicate incoming retries.
- Passive relay independence: no relay or central message storage exists in this MVP.

## Risks and limitations

1. **No forward secrecy on recipient key compromise:** Recording ciphertext now and stealing Bob's static X25519 secret later enables decryption of previously recorded messages. Move to an audited ratcheting E2EE protocol in a later milestone.
2. **Private keys are unencrypted at rest** in `identity.json`. OS disk permissions are not equivalent to hardware-backed keys. Don't sync or back up prototype identities to untrusted locations.
3. SQLite stores encrypted envelopes but **metadata such as sender, recipient and times are visible** to anyone with local filesystem access. SQLite isn't an encrypted database.
4. **Contact-card self-signatures do not prove human identity.** Verify fingerprints through an independent authenticated channel before import.
5. Network-layer traffic is **not protected by TLS/Noise**; ciphertext is authenticated, but IP addresses, packet timings and unencrypted metadata remain visible. A MITM can block, replay or delay traffic; they should not be able to forge valid receipt or encrypted plaintext without keys.
6. No payload padding, cover traffic, sealed sender, plausible deniability or metadata-hiding.
7. No message expiry, abuse-rate accounting, replay timestamp limits, address discovery, secure backup, group encryption or automatic retry scheduler. The listener is deliberately simple.
8. Remote TCP listener should remain local/LAN-only for development; do not expose to arbitrary internet traffic.
9. The `recipient` signs an ACK after DB insert; a forged ACK should be rejected, but an attacker can suppress an ACK and cause harmless retransmissions. ACK is **delivery to device**, not **read confirmation**.
10. Audit all native/FFI boundaries before mobile release. A vulnerability in Rust logic or unsafe crypto dependencies can still undermine security.

## What doesn't leave a device

- Identity private keys
- Decrypted message plaintext
- Local SQLite history / queued envelopes, except ciphertext sent directly to its designated peer

No central server stores even encrypted envelopes.
