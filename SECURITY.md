# Security status — Aether Rust MVP 0.1

This is a **research prototype, not audited secure communication software**. Do not use it for sensitive, high-risk, anonymous or emergency communication.

## What is authenticated

- A self-certified contact card binds a SHA-256 identifier and an X25519 encryption key to the Ed25519 signing public key. This detects alteration but **does not prove whose card it is**. A human/operator must compare the 64-hex-character card ID out of band before importing or trusting it.
- The relay sends 32 random challenge bytes for every connection. Clients sign a version/domain-separated encoding of that nonce with their Ed25519 identity key. The relay restricts polling and deletion to the authenticated identity's own mailbox. A sender cannot claim a different `from` than its authenticated ID.
- Each application envelope is signed with the sender's Ed25519 signing key. Recipients require a previously imported matching trusted contact card.
- Message plaintext is encrypted using a new ephemeral X25519 key per message and the recipient's **static** X25519 public key. A key derived via HKDF-SHA256 is used with ChaCha20-Poly1305; version, IDs, time, ephemeral public key, nonce and message ID are authenticated as AAD and signed as part of the envelope.

## Known limitations

1. **No forward secrecy against later compromise of the recipient's long-term private key**. Archived ciphertext and visible ephemeral public keys allow an attacker who acquires that static secret to compute past shared secrets. Ephemeral sender keys are not a substitute for the Double Ratchet.
2. **No post-compromise security** or group messaging. No PQXDH, MLS or audited Signal protocol.
3. **No authenticated TLS to the relay**. A network attacker could observe metadata, disrupt service, spoof relay responses, block or replay envelopes, or capture public cards. Application ciphertext signatures protect integrity and message-body confidentiality but not availability, relay authenticity or all network metadata.
4. **Raw private keys on disk**. Unix file creation requests `0600` and newly created directories `0700`, but keys are not encrypted, not memory-locked and not securely erased. Existing parent folders may have different permissions. Protect backups and devices.
5. **The relay is untrusted for confidentiality but trusted for availability**. Mailboxes are in RAM; a restart loses queued messages. No server-enforced TTL, access throttling, account limits or abuse controls.
6. **No independent delivery proof**. The relay may falsely claim queue acceptance; an ACK represents local receipt handling only, not a read receipt. No signed peer-to-peer receipts.
7. **Metadata exposed**: sender ID, recipient ID, timestamps, packet sizes, IP addresses and connectivity time; no sender-hiding encryption or padding.
8. **A malicious authorized sender can fill their own or a recipient's mailbox**. Basic size and queue caps protect only against trivial exhaustion.
9. **Local seen IDs are not a cryptographic replay-prevention system**. They reduce duplicate display for one instance; replacing state or resending old packets is still possible. The first ten mailbox messages are polled per invocation; unprocessable packets can block later messages.
10. **No protocol negotiation / downgrade resistance** beyond hard-coded version 1. No key revocation, multi-device sync or verified key change workflow.
11. **CLI arguments leak text locally** through terminal history or process inspection; use only non-sensitive demo messages.
12. **Operating-system-specific storage behavior**: the atomic update of `seen.json` uses rename semantics suitable for Unix and may need adjustment for Windows.

## MVP threat model

Protect the message body from a passive relay administrator and on-path observer **provided** the recipient private key is safe and sender/recipient cards are independently authenticated. Detect envelope modification and ordinary sender impersonation from identities without the trusted sender private key. The prototype does not promise anonymity, deniability, delivery, censorship resistance, future secrecy, protection from malware on endpoints or resistance to a well-resourced active attacker.

## Immediate hardening priorities

Persist queues with encrypted storage, add a genuinely authenticated relay channel (TLS plus correct server-name validation) or a suitable Noise handshake, secure private-key custody, transport-independent retry and tamper-resistant message lifecycle state, stronger authorization and denial-of-service controls, comprehensive negative network tests, and migrate to a reviewed forward-secret messaging session protocol.
