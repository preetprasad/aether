# Implementation milestones and acceptance tests

## MVP 0.1 — encrypted local TCP vertical slice (this workspace)

**Definition of done, to run on a machine with cargo:**

- [ ] `cargo fmt --all -- --check` passes.
- [ ] `cargo check --workspace --all-targets` passes.
- [ ] `cargo test --workspace --all-targets` passes.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes.
- [ ] `bash examples/two-client-demo.sh` shows Alice's message on Bob's CLI and reports no pending messages on second poll.
- [ ] `bob/identity.json` contains no Alice private key, only Bob's.
- [ ] Sending to a recipient whose card is not imported fails locally.
- [ ] Bob declines to acknowledge an unknown or invalid sender envelope.
- [ ] If Bob is offline **when Alice sends**, the relay queues the encrypted message and delivers it when Bob polls before relay restart.

Code is written; boxes remain unchecked until executed locally or in CI. The source-generating environment has no Rust compiler or Cargo registry access.

### Protocol decisions

| Concern | MVP 0.1 choice | Reason |
|---|---|---|
| Long-term identity | Ed25519 ID = SHA-256(signing public key) | Stable address and explicit contact verification |
| Recipient encryption key | Signed X25519 static public key | Offline, asynchronous sender-to-recipient encryption |
| Per-message secret | Ephemeral X25519 with recipient static key | Independent message-level nonces and public keys |
| Symmetric encryption | ChaCha20-Poly1305 with 96-bit random nonce | Widely used authenticated encryption primitive |
| Key derivation | HKDF-SHA256, domain-separated | Binds agreement secret to full packet header |
| Packet integrity | Ed25519 over authenticated header and ciphertext | Explicit sender authentication after trust bootstrap |
| TCP wire framing | 4-byte length prefix, max 65536 bytes; serde JSON | Easy to inspect during bring-up; bounded frames |
| Mailbox authentication | Signed relay challenge per TCP connection | Prevents arbitrary remote mailbox polling/ACKs |
| Relay queue | In-memory, 100 packets/mailbox, 10000 globally | Simple first vertical slice; durability follows |
| Client display dedup | Persistent `seen.json` IDs | Makes a lost ACK retry safe to re-poll |

### Future transport-neutral architecture target

```text
                   Native UI / CLI (Kotlin, Swift, terminal)
                                    |
                                 Rust FFI
                                    |
                      Application delivery engine
                 contact trust, queues, receipts, retry
                                    |
                           Ciphertext packets
                                    |
                       TransportMux / scheduler
                ____________|____________|___________
               |            |            |           |
            TCP/TLS      BLE GATT     LoRa gateway  Internet relay
          (current)      (future)       (future)      (future)
```

A transport adapter must never receive application private keys or plaintext. The delivery engine passes already encrypted, validated packet bytes to the adapter. Adapter availability cannot alter identity or application-level ciphertext semantics.

## MVP 0.2 — persistent intermittent delivery

**Acceptance:** kill and restart relay with a queued message; it survives. Disconnect sender before a send can complete; encrypted packet is preserved locally and retransmitted after reconnection. Duplicate retries result in a single user-visible message. Add SQLite storage, schema migrations, outbox retry counters, expiry policy and integrity tests.

## MVP 0.3 — simulated failover, measurements

**Acceptance:** inject transport outages and compare single-TCP against simulated transport switching. Instrument p50/p95 delivery latency, eventual delivery ratio, retry overhead, ciphertext bytes per payload byte and battery estimates (where measurable). Do not assert that a link is available when hardware cannot establish it.

## MVP 0.4 — forward-secret secure session

**Acceptance:** independently reviewed protocol integration and test vectors, replay/key-rotation rules, backward compatibility policy, threat model revision and third-party cryptographic review before any security claims.

## MVP 0.5 — Android-native BLE

**Acceptance:** Android A sends ciphertext to Android B over BLE without local cellular/Wi-Fi, with appropriate Android permissions, reconnection and background restrictions explicitly tested. The shared Rust core stays free of Android-specific APIs.
