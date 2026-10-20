# Aether architecture roadmap — explicit zero-central-storage constraint

## Non-negotiable privacy and locality rules

- No central service stores messages, queues, contacts, keys, message history or plaintext.
- No central server is necessary for basic direct peer delivery.
- When offline, a sender keeps its ciphertext locally until it can reach the intended recipient (or a specifically authorized *user-controlled* peer relay in a future version).
- A node forwarding traffic must never have endpoint decryption keys.
- Metadata leakage, compromised endpoints and trust establishment require separate security work.

## Seams built in MVP 0.2

```text
Applications (CLI today; Tauri desktop / Android Kotlin / iOS SwiftUI later)
          │
          ▼
aether-peer     - Local profile + recipient-hosted TCP + signed receipt
    │        ├─ aether-core    - identity, envelope schema, encryption, signatures
    │        └─ aether-storage - local-only SQLite durable ciphertext envelopes
    └─ Future: transport selection and peer-discovery service
          │
          ▼
Transport plug-ins: LAN TCP (today), QUIC, BLE, Wi-Fi Direct, LoRa gateway
```

### MVP milestones

| Milestone | Target | Status |
|---|---|---|
| 0.1 | Encrypted identity and envelope prototype | Included / adapted |
| 0.2 | Direct TCP + device-local SQLite + signed delivery receipt | Implemented in source; compile/test pending |
| 0.3 | Background sender with retry/backoff; keep local outbox | Planned |
| 0.4 | Multiple transports + policy-controlled failover | Planned |
| 0.5 | Audited modern E2EE session ratchet / key rotation | Planned |
| 0.6 | Desktop GUI, secure local keystore, database encryption | Planned |
| 0.7 | BLE on Android; mobile background delivery restrictions | Planned |
| 0.8 | Opportunistic user-owned mesh / store-and-forward | Planned |
| 0.9 | Battery, energy, P50/P99 latency and adversarial fuzz testing | Planned |

### Mobile portability

`aether-core` should remain OS-independent Rust code. `aether-storage` uses SQLite across platforms, but local storage paths, key storage and power management require native adapters. `aether-peer` should evolve to use an injected `Transport` trait rather than invoking TCP directly. UniFFI can provide Kotlin and Swift language bindings. BLE/Wi-Fi Direct use OS-specific APIs, and unsupported mobile background modes can prevent continuous listening.

### Future delivery semantics

Offline means "recipient offline, sender retains encrypted envelope". It does NOT imply delivery if Alice's device goes offline permanently before the peers reconnect. A future optional, user-owned mesh node may retain opaque ciphertext subject to explicit TTL, storage and privacy policy; central servers remain storage-free.
