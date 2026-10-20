# Aether — portable engine roadmap and milestone architecture

The permanent design boundary is **device-local durable state**: protocol, cryptography, routing, retry scheduling and local storage are independent of any central server.

## Component ownership

```text
         Desktop UI (later Tauri) | Android UI (later) | iOS UI (later)
                                  |
                            aether CLI
                                  |
                      aether-peer (MVP 0.3)
                     /          |            \
               aether-core   aether-storage   Tokio TCP adapter
              signed cards    local SQLite     recipient listener
              encrypted msgs  retry deadlines  outbound worker
              receipts        pinned endpoints
```

Future extraction targets: `aether-transport` trait, TCP/QUIC/BLE/radio gateway adapters, `aether-routing` policy and `aether-ffi` for Kotlin/Swift. These are **not implemented** in MVP 0.3.

## Local SQLite model

`envelopes`:
- `message_id` (UUID, PK), `direction` (`in` / `out`), `peer_id` (fingerprint)
- `envelope_json` (encrypted payload plus visible metadata and signatures)
- `status` (`queued` / `delivered` / `received`), `sent_at_ms`
- `attempt_count`, `next_attempt_ms` (outbound only, durable across restarts)

`peer_endpoints`:
- `peer_id` (PK) + `address` (explicit `IP:port`; user-provided, never fetched from a central directory)

The v0.3 schema migrates v0.2 message tables by adding the missing retry columns. Contact cards and private identity data remain in separate device-local files.

## State machine

```text
[plaintext in memory]
       │ encrypt once, sign, durable local write
       ▼
     QUEUED ── due + endpoint configured ──► DIRECT ATTEMPT
       ▲                                      │
       │ TCP failure / bad receipt            │ recipient authenticates,
       │ persisted next_attempt_ms            │ decrypts and commits
       └──────────────────────────────────────┤
                                              ▼
                                        VERIFIED RECEIPT
                                              │
                                              ▼
                                          DELIVERED
```

If an ACK is lost, the original envelope remains queued. Retrying may cause repeated wire transmission, but Bob accepts an identical message ID only once and can return an ACK again.

## Explicit invariants

1. **No central message or account storage**, including ciphertext queues.
2. No relay/service process is distributed with this workspace.
3. The recipient's TCP listener is on the recipient-controlled device, not a central server.
4. A network failure never deletes an encrypted outbox entry.
5. Only a signed ACK from the intended pinned recipient changes `queued` to `delivered`.
6. Retries reuse the exact persisted message ID, header, ciphertext, nonce and signature.
7. Route updates never alter identity/encryption keys or require re-encryption.
8. All inbound envelopes must pass cryptographic verification before local persistence.
9. Exposing decrypted plaintext is limited to application memory and console display.

## Next development targets

- **0.4:** `Transport` trait, transport registry and direct TCP + simulated/unreliable transport; test failover while retaining identity and ciphertext; privacy-preserving local discovery (explicit opt-in).
- **0.5:** replace experimental static-recipient-key encryption with mature, reviewed authenticated session initialization and Double Ratchet/PQXDH or an appropriately assessed equivalent. Secure private key lifecycle, backups and recovery.
- **0.6:** desktop GUI, application lifecycle, attachment envelope design, database encryption, OS keychain integration, privacy-sensitive notifications.
- **0.7+:** mobile lifecycle, BLE adapters, radio gateway, mobile energy tests and jurisdiction-specific radio compliance.

## Network limitations

Direct TCP typically works across a trusted LAN. It may not work across CGNAT, symmetric NAT, captive portals or firewalls. Future optional NAT traversal, rendezvous or peer-operated gateways may be considered without any central **message** storage; privacy implications of even ephemeral signaling must be separately reviewed.
