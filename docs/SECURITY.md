# Aether MVP 0.4 security statement

**Prototype / not audited / not appropriate for sensitive information.**

## Implemented security properties in source (not execution-certified)

- Locally generated Ed25519 signature identity and static X25519 encryption
  public key, bound by a signed contact card. **Out-of-band fingerprint
  verification is required** for actual trust.
- Per-message ephemeral X25519 and HKDF-SHA256, ChaCha20-Poly1305 authenticated
  encryption, and Ed25519 envelope signature. The recipient verifies the
  sender's pinned contact before accepting ciphertext.
- Recipient-signed acknowledgement bound to message ID and the intended sender,
  validated using the recipient's pinned Ed25519 public key. This verification
  happens independent of TCP or UDP transport.
- Length-limited TCP frames and experimental size-limited UDP datagrams.
- Persistent on-device ciphertext outbox with retry/backoff and no new
  encryption event on retransmission, plus idempotent ciphertext-only inbox.
- No central service or central message storage. All endpoints are configured
  locally; the host address itself conveys no identity assurance.

## Missing security properties / threats

| Issue | v0.4 status |
|---|---|
| Private keys at rest | **Unencrypted** `identity.json`. File permissions are best-effort. |
| Local database confidentiality | SQLite not encrypted; only envelope body is AEAD ciphertext. Peer IDs, routing addresses and timestamps are plaintext. |
| Forward secrecy | **NOT provided** when recipient's static X25519 secret is compromised; previously captured ciphertext may decrypt. |
| Post-compromise security | None. No Double Ratchet, PQXDH, MLS or session rotation. |
| User identity assurance | Self-signed cards alone do not prove a real person's identity. Verify fingerprint independently. |
| Transport privacy | IP addresses and envelope metadata are visible. TCP and UDP not encrypted as channels, but envelope is E2EE. |
| UDP abuse | No replay expiry, rate limiting, per-source quota, anti-amplification or congestion control. Not for untrusted public networks. |
| Network reachability | No NAT traversal, device discovery or Internet-wide relay. |
| Message-size constraints | UDP max 1200 bytes; TCP up to configured length-delimited frame ceiling. No adaptive fragmentation. |
| Lifecycle | No secure deletion, key rotation, credential revocation, backup protection, or migration to hardware keystore. |
| Concurrency and latency | TCP per-connection semaphore. UDP is single-threaded and can be CPU/DB blocked by malicious messages. |
| Test status | Source tests authored; Cargo compilation/execution not possible in this environment. |

## Before a production release

1. Replace experimental one-off crypto construction with an independently
   reviewed secure-messaging protocol implementation, with cryptographic
   security review and an explicit threat model.
2. Integrate OS keychain/secure enclave or platform keystore for private keys;
   encrypt local history, routes and metadata at rest.
3. Enforce expiry/replay protection, parsing quotas, rate limits, network
   protections and fuzz tests of every external packet boundary.
4. Perform real integration and chaos tests across supported desktop systems;
   use measured latency percentiles and simulated packet loss.
5. Audit third-party dependency versions and licenses and run security review.
