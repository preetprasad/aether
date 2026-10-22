# Aether 0.9 — Authenticated direct TCP sessions

## Scope and security goals

Aether 0.9 upgrades the **direct TCP message transport** to a Noise IK
handshake (`Noise_IK_25519_ChaChaPoly_BLAKE2s`) using the Rust `snow` crate.
The two peers independently pin each other's signed public contact cards.
Their static X25519 keys come from their respective password-encrypted local
identity vaults. No certificate authority, broker, rendezvous server, remote
account database, or central key service is involved.

The Noise protocol is a framework for handshakes and authenticated ciphers:
https://noiseprotocol.org/noise.html

Rust crate: https://docs.rs/snow/latest/snow/

`snow` itself warns that it has not received a formal audit. This application
has not been audited either.

## Handshake

1. Alice reads Bob's **pinned** contact card, verifies its Ed25519 signature,
   and extracts Bob's static X25519 public key.
2. Alice initiates Noise IK with Alice's private X25519 static key and Bob's
   public X25519 key, domain-separated with the static prologue
   `AETHER_DIRECT_TCP_SESSION_0_9_V1`.
3. Bob processes the first Noise IK handshake record and obtains the
   authenticated Alice X25519 static public key. **Before completing the
   handshake**, Bob matches that public key against his local pinned contacts.
   Unknown initiators are rejected.
4. Bob transmits the Noise IK response. Alice validates the response and they
   both transition to Noise transport mode.
5. Encrypted application frames carry the existing `PeerFrame::Envelope` and
   `PeerFrame::Receipt` JSON structures inside the authenticated channel.
   Bob separately validates sender identity, envelope signature, ciphertext,
   recipient, and local durable acceptance before returning a signed receipt.

No plaintext application `Envelope` is accepted on the TCP port. The same port
accepts the preexisting **signed** discovery challenge/proof control exchange
from v0.8. That exchange does not transfer messages. A future version should
merge the discovery authentication into the Noise session and remove the
separate control protocol.

## Message persistence, retries, and failover

- TCP retries re-establish fresh Noise sessions without changing an encrypted
  envelope's message ID, ciphertext, or original delivery receipt semantics.
- The `EncryptedSession` type can send/receive multiple envelopes on one
  connection, and the recipient's listener processes them in a loop.
- The current CLI and queue worker still dial once **per envelope** for TCP.
  Connection pooling / batching is **not yet implemented**.
- UDP retains the previous signed, application-encrypted envelope and receipt
  protocol, **without a Noise session**. This is the next channel-security
  target. UDP datagrams have a strict size cap.
- SQLite and the private-key vault remain **device-local**. No server persists
  anything and no central service is used in direct operation.

## Security properties and limitations

- **Mutual authentication of direct TCP sessions:** Noise IK authenticates
  possession of the X25519 static keys already bound to Ed25519 public keys in
  locally pinned contact cards. No trust-on-first-use auto-import occurs.
- **In-transit confidentiality/integrity:** TCP application frames are AEAD
  protected with Noise's session keys; tampering causes decryption failure.
- **Transport forward secrecy:** Noise IK involves ephemeral DH, protecting
  transport session records against later static-key compromise under the
  protocol's assumptions.
- **No end-to-end history forward secrecy:** Aether envelope encryption remains
  the older, experimental single-message construction. Compromise of the
  recipient's long-term X25519 secret may expose archived envelopes. Noise
  cannot fix this because envelope ciphertext is retained in device databases.
  Replace the envelope scheme with a reviewed asynchronous ratchet protocol
  (e.g., Signal Double Ratchet/PQXDH), after separate threat modeling.
- **Static key reuse:** This milestone reuses the signed contact-card X25519
  static key for both Noise IK and envelope key agreement to remain compatible
  with existing contacts. Future releases should add separately certified
  transport keys and a safe contact-card migration. Key reuse merits formal
  review.
- **Traffic analysis remains possible:** IP addresses, TCP session timings,
  frame lengths, and optional UDP and discovery traffic remain observable.
- **No location-proof:** A live network proxy may forward traffic between real
  peers; authenticated identity is not physical proximity.
- **No multi-device, post-compromise recovery, or OS keychain:** These are
  future milestones. The existing vault unlocks long-lived keys in process
  memory; local contact JSON is not encrypted by SQLCipher.

This is an **experimental prototype**, not appropriate for sensitive messages.

## How to verify

```
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
bash examples/noise-session-smoke.sh
bash examples/transport-failover-demo.sh
bash examples/lan-discovery-demo.sh
```

Tests cover legitimate and unpinned Noise peers, wrong responder keys, session
reuse, plaintext-TCP downgrade refusal, envelope/authenticated-session identity
mismatch, signed receipts, and TCP ACK loss followed by UDP duplicate-safe
retry. These are source tests until `cargo test` runs successfully.

## Upgrade and compatibility

- No local SQLite database or identity-card schema migration is needed.
- **TCP is a breaking wire-protocol change:** v0.8 senders/receivers using
  plaintext TCP Envelope frames cannot communicate with 0.9 TCP listeners.
  Upgrade both devices together.
- Reusing the existing route scheme `tcp` ensures old route addresses remain
  valid, but communication fails closed until both sides support Noise IK.
- UDP messages retain the older protocol for this milestone.
