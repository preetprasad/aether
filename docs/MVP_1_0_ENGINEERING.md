# MVP 1.0 — session reuse, bounded concurrency, discovery responsiveness

## Architecture and requirements

**Immutable, recipient-encrypted message envelopes** are saved in the sending device's SQLCipher database before network I/O. Transport adapters do not decrypt application messages or change their message IDs. Only a valid recipient-signed receipt marks an outgoing message as delivered. Incoming messages are validated and stored idempotently before receipts are signed. There is **no central service**, including no central encrypted mailbox.

### New runtime flows

1. `outbound_loop()` creates **one `TransportRegistry` for its lifetime** rather than recreating transports on every tick.
2. `deliver_due_once_with_registry()` selects up to 16 due ciphertext envelopes and attempts at most four simultaneously using `buffer_unordered`. Because each attempt opens its own short-lived SQLCipher connection only after network I/O, other peers can progress while a slow peer times out.
3. The TCP adapter checks sender/recipient IDs and signed pinned contacts and looks up an authenticated session using a tuple of `(sender fingerprint, recipient fingerprint, remote address)`.
4. New sessions perform pinned-key Noise IK. An `Arc<tokio::sync::Mutex<Option<EncryptedSession>>>` serializes frames and signed ACKs for each session; other peers are not serialized. The cache has at most 64 indexed sessions.
5. Errors **evict the cached Noise session**, not the local outbox entry. The retry worker can dial again next pass or switch to the next enabled direct route. An ACK lost after recipient storage is safe: the recipient's local idempotent insert prevents duplicate history entries.
6. The LAN discovery loop prevalidates contact-specific signed beacons, permits at most eight concurrent live TCP identity proofs, and maintains an in-flight set. Verified routes are written only after a successful proof. The discovery loop still handles incoming beacons and periodic outbound announcements while a slow proof is pending.

**Scope:** automatic TCP session reuse is enabled in the persistent `run` daemon. A one-shot CLI `send --peer` or `flush` still opens a new connection/registry for that invocation. Sessions are process-local and disappear at restart.

## Acceptance tests / checks

| Scenario | Expected behavior | Automated coverage |
| --- | --- | --- |
| Two encrypted envelopes to one pinned contact | One authenticated TCP socket transports both; two signed ACKs; inbox count two | `v1_background_batch_reuses_one_authenticated_tcp_connection` |
| Server drops cached authenticated socket after first ACK | Next attempt fails closed; subsequent retry establishes new authenticated Noise IK session | `v1_broken_pooled_connection_is_evicted_and_can_reconnect` |
| Up to 16 due messages | At most four attempts in flight | Bounded by `buffer_unordered(MAX_PARALLEL_DELIVERIES)`; performance tests still required |
| Concurrent discovery | At most eight identity proofs; announcements keep working during timeouts | Source-level design; full multi-host stress testing still required |
| Lost receipt or multi-route failover | Original ciphertext and ID reused; recipient saves once | Existing `tcp_ack_lost_then_udp_failover_is_idempotent` test |
| No central persistence | SQLite and vault live within a local profile; no relay crate | Codebase/architecture check |
| macOS, Windows, Linux builds | All targets compile/test | CI workflow; **not yet executed in this environment** |

## Known engineering limitations

- **No production-grade ratchet** for archived messages. Noise IK encrypts the TCP channel; it is not a replacement for asynchronous Double Ratchet.
- No guaranteed ordering across messages to different peers; messages **to the same peer** are serialized at the Noise session layer, but concurrently queued messages could be sent in an order different from their original insertion order. A conversation-sequence layer is a later design task.
- The 64-entry session map evicts an arbitrary entry by key ordering when full. It is bounded, not LRU. Idle sockets remain cached until process exit, eviction or I/O failure.
- Discovery still verifies multiple pinned contacts per received packet and can be subjected to local-network denial of service. Bounded concurrency is not full DDoS resistance.
- No reliable off-LAN NAT traversal, phone background execution, BLE transport, LoRa driver, offline mesh, or peer-to-peer route relay is included.
- SQLCipher protects device-local database pages, but contact card files remain unencrypted. Endpoint/network metadata and local compromised processes remain in scope for later hardening.
- Rust compilation, Clippy, dynamic tests, fuzzing, instrumentation, benchmarks and third-party cryptographic review are pending.

## Go/no-go before the next milestone

1. Run `cargo fmt`, `cargo check`, `cargo test` and `cargo clippy` on macOS and Linux; fix all errors, then commit `Cargo.lock` for reproducible builds.
2. Run all CLI end-to-end demonstrations on two actual LAN devices.
3. Measure P50/P95/P99 end-to-end delivery, peak memory and handshakes per message with a repeatable network impairment harness.
4. Review threat model and pin down a maintained audited E2EE ratchet implementation. Do not ship original crypto designs in a production messenger.
5. Confirm device-local storage and no central metadata/message retention through instrumentation.
