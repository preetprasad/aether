# Aether MVP 1.5 — Peer delivery coordination and ratchet transaction safety

**Status:** Source implementation. Rust compilation, runtime tests, binary compatibility and cryptographic security have **not been verified** in this environment. Do not use for sensitive communication.

## The concurrency problem

MVP 1.4 can have a long-running `aether-cli run` daemon and one or more simultaneous `flush-ratchet` CLI invocations using the same **device-local** SQLCipher profile. The receiver tolerates duplicate identical ciphertext, but independent senders can race to access the same peer queue. In addition, `BEGIN DEFERRED` transactions could read and advance an Olm session concurrently before obtaining the database write reservation.

## Changes

1. **Per-peer outbound lease:** A new SQLCipher table `ratchet_peer_leases(peer_id PRIMARY KEY, lease_token, expires_at_ms)` coordinates local processes. Acquisition is **one atomic SQLite UPSERT**. Another process holding the peer's lease makes additional outbound attempts skip; leases for different pinned peers are independent.
2. **Owner fencing:** Tokens are random UUIDv4. Release requires both peer ID and original token. If a crashed process's lease expires and another process acquires the peer, the stale process cannot delete the replacement lease.
3. **Recovery:** A lease lasts **120 seconds**; actual TCP network attempts have a **60-second** hard timeout and consider at most **four** configured routes. A lease is released when a normal or canceled operation exits. After a process crash, expiry permits further attempts. A sufficiently long operating-system pause, clock adjustment or unrecoverable file/database problem can still lead to duplicate transmission or delayed retry; the receiver's exact-packet deduplication remains mandatory.
4. **Re-read queue after claiming:** The automatic worker re-checks the current oldest due packet *after* acquiring the peer lease, rather than trusting a snapshot selected before a manual flush completed. Manual flush reads a fresh first-in-queue packet under a new lease for every message. Successful verified receipts and failure backoff still update device-local data.
5. **Serialize ratchet state:** Account/prekey generation, initial encryption plus outgoing ciphertext commit, and inbound decrypt plus inbox commit now use `BEGIN IMMEDIATE` through `rusqlite::TransactionBehavior::Immediate`. This reserves a writer before loading or advancing the ratchet. The additive schema migration also introspects and alters columns under an immediate transaction to prevent concurrent migrations racing.
6. **Retry timing:** On failed or timed-out automatic delivery, schedule the next attempt relative to **failure time**, not the time at which the network attempt began. Queued Olm ciphertext is never re-encrypted for retry.

## Security and correctness invariants

- No central server, hosted lock service, directory, or stored mailbox. Durable message data, ratchet state, leases, and routing tables are local to participating devices.
- One active outbound v2 operation per peer under normal bounded execution, while messages for independent peers may progress in parallel.
- The oldest queued v2 message remains the only eligible packet for its peer; retransmission uses the identical stored ciphertext.
- A signed acknowledgement is verified against the pinned recipient **and** exact immutable packet hash before marking delivery; no legacy protocol downgrade or UDP-only delivery for v2.
- Expiring leases are a **best-effort coordination primitive, not a formally complete distributed lock**. A paused worker resuming after expiry may still transmit an old packet. Device-local database rollback remains dangerous to ratchet correctness and confidentiality.

## Migration from 1.4

The only additional schema object is `ratchet_peer_leases`; a fresh device-local SQLCipher handle creates it if absent. Neither Olm state nor packets, contacts, identity vaults, or historical messages are rewritten. As always, **back up the whole profile, stop running Aether processes, then upgrade**. Do not restore old ratchet database snapshots over a newer ratchet state. Previous binaries are not guaranteed to coexist safely with 1.5 because they do not participate in the lease protocol.

## How to verify on a machine with Rust

```sh
cargo fmt --all --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo test -p aether-ratchet peer_lease_is_atomic_between_database_handles_and_token_fenced
cargo test -p aether-peer manual_and_daemon_ratchet_delivery_honor_cross_process_lease
bash examples/mvp-1.5-concurrent-sender-demo.sh
```

Other required verification before any real deployment: successful end-to-end Rust CI on all targets, fault injection after local commit but before receipt, simultaneous multi-process key generation, crash/restore testing, prekey replenishment, multi-device/session reconciliation, independent cryptographic review and mobile integration testing. **Olm is not Signal PQXDH or post-quantum encryption.**
