# Aether v0.3 Security — prototype boundary

**Experimental learning project. Do not use for sensitive personal communication.** Code has not received an independent audit, and the authoring environment had no Rust compiler to confirm tests.

## Implemented protection in source

- Cryptographically self-signed contact cards bind Ed25519 identity keys to a static X25519 public encryption key. Correct identity **must be independently verified**: self-signing alone does not establish real-world trust.
- Sender encrypts a message using per-message ephemeral X25519 key agreement, HKDF-SHA256, and ChaCha20-Poly1305; ciphertext is signed by the sender's Ed25519 identity. The recipient verifies the pinned sender before persisting the encrypted envelope.
- Receipt signature is checked against the pinned intended recipient's public key before the sender marks a message delivered.
- Length-delimited TCP frames have a max size. Invalid frame, signature and AEAD failures are rejected.
- Encrypted message envelopes are persisted locally, and exact duplicate retransmissions are not inserted twice. The sender always retransmits the same envelope.
- Offline-delivery retry metadata (attempt counts and deadlines) is durable and local.

## Limitations and threat considerations

| Risk | v0.3 status |
|---|---|
| Endpoint key at rest | **Not protected by encryption.** `identity.json` holds raw private keys; OS filesystem permissions are best-effort. |
| Message local DB encryption | **Not encrypted as a database.** Envelope bodies are AEAD ciphertext, but metadata/routes remain plaintext. |
| Forward secrecy | **Absent against compromise of a recipient static X25519 private key.** Recorded envelopes can be decrypted after that key is stolen. |
| Post-compromise security | Absent: no secure ratchet or rotating session. |
| Trust-on-first-use / key verification | Importing a self-signed card does not prove its owner's identity. Verify out of band. |
| Endpoint authenticity | Message/ACK signatures authenticate pinned identities but the TCP connection itself is not mutually authenticated or transport encrypted. Network metadata remains visible. |
| Metadata minimization | Source/destination identifiers and timestamps in each envelope are visible in transit and in local SQLite. |
| Flooding and denial of service | Basic frame limits, per-connection timeout and concurrency cap only. Not hardened for public internet exposure. |
| Replay | Exact stored ciphertext dedup is implemented, but there is no global replay-window policy or message expiration. |
| Backups | Device/cloud backup policies may copy profile files; no automatic backup/recovery protection provided. |
| Remote/global reachability | Requires direct TCP reachability, typically LAN. No NAT traversal or mobile radio adapters. |
| Peer address changes | Explicit local `set-peer` required; no LAN discovery yet. |
| Transport abstraction | Only TCP in this milestone. Cross-transport switching is future work. |
| Compiler/test verification | Not executed in authoring environment. Run `cargo test --workspace` yourself or use included CI. |

## Engineering hardening requirements before real-world deployment

1. Adopt independently reviewed, established ratcheting E2EE sessions with strong key lifecycle and platform-backed private-key protection.
2. Secure local plaintext storage and metadata, with suitable encryption at rest and OS keychain integration.
3. Authenticate device enrollment and contact key changes; add explicit fingerprint verification in the UI.
4. Address DoS, malicious frame parsing, rate limiting, replay windows, expiration and message-size quotas.
5. Use fuzzing, property tests, security review, CI on all target OSes, and eventually independent cryptographic audit.
6. Evaluate NAT traversal and local discovery privacy before any external publication or internet deployment.

There is **no central database, message relay or telemetry service** in the source workspace.
