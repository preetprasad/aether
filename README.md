# Aether — Rust MVP 1.1 (peer-session hardening)

**Direct peer-to-peer encrypted messaging, device-local durable queues, reusable authenticated TCP sessions, concurrent delivery, private LAN discovery. Zero central server.**

> **Experimental, unaudited security prototype.** MVP 1.1 is a project milestone, **not a production security rating**. There is no central server, hosted mailbox, account directory, or centrally retained message history. Data is stored on the participating devices only.

## What changed from MVP 1.0

- **Pooled Noise sessions remain usable after eight seconds idle.** The inbound
  authenticated read now has a 120-second idle deadline; outbound receipt reads
  keep the shorter eight-second timeout. Regression test waits nine seconds on
  the **same authenticated connection**.
- **Bounded Noise session lifetime.** Client rotates cached connections after
  1,024 confirmed deliveries or 10 minutes; the server enforces 2,048 accepted
  envelopes or 30 minutes per session, in addition to an idle timeout.
- **Backpressure on inbound TCP connections.** A 32-slot semaphore is acquired
  **before** the server accepts another socket.
- **UDP admission control.** At most 16 packets/second per source IP and 128
  packets/second globally reach expensive parsing/crypto/database operations.
- **Contact import limit.** Public contact JSON exceeding 16 KiB is rejected
  before deserialization.
- **No key or database migration.** Same identity format, SQLite/SQLCipher
  schema, signed receipts, and direct TCP/UDP network wire format as v1.0.

See [`docs/MVP_1_1_HARDENING.md`](docs/MVP_1_1_HARDENING.md) for failure modes,
security boundaries and detailed acceptance criteria.

## What changed from MVP 0.9

- **Outbound Noise IK session pooling:** the daemon reuses an authenticated TCP connection for multiple envelopes and receipts instead of making a handshake for every message. The cache is limited to 64 `(local device, pinned peer, numeric address)` entries; per-session access is serialized to preserve Noise record ordering. A failed exchange invalidates that session and leaves the original envelope available for retry/failover.
- **Concurrent delivery:** each pass processes at most 16 queued messages, with at most **four concurrent delivery operations**. The encrypted SQLite handle is not held across awaited network I/O. Messages to different peers can progress independently.
- **Concurrent discovery authentication:** private signed LAN beacons are filtered against pinned contacts before starting bounded live TCP identity proofs. At most **eight proofs** can run concurrently; an unreachable device cannot pause all other discovery traffic.
- **Tests:** one Noise connection transports two outbox messages; dropping a cached session forces a clean authenticated reconnection. Existing tests cover signatures, database migration, tampering, duplicate deliveries, and TCP → UDP failover.
- **No protocol or storage migration:** v1.0 reuses v0.9 wire format and the same locally encrypted database schema and identity vault.

## Structure

```text
aether-mvp-1.1/
├── Cargo.toml                  # 8-crate Rust workspace
├── crates/
│   ├── aether-core/           # Signed identity cards, encrypted message envelopes
│   ├── aether-vault/          # Argon2id passphrase-encrypted identity vault
│   ├── aether-storage/        # SQLCipher per-device inbox, outbox, routes, retry state
│   ├── aether-session/        # Noise IK authenticated encrypted TCP sessions
│   ├── aether-transport/      # Bounded TCP session cache, experimental UDP transport
│   ├── aether-discovery/      # Contact-specific private LAN discovery beacons
│   ├── aether-peer/           # Direct listeners, retry worker, bounded concurrency
│   └── aether-cli/            # init/card/add-contact/send/run/inbox/etc.
├── examples/
│   ├── mvp-1.0-smoke.sh       # NEW: focused tests for session pooling/reconnect
│   ├── two-peer-demo.sh       # Offline → online local direct delivery
│   ├── transport-failover-demo.sh
│   └── lan-discovery-demo.sh
├── docs/
│   ├── MVP_1_0_ENGINEERING.md # NEW: behaviour, acceptance criteria, tradeoffs
│   ├── SECURITY.md
│   └── ZERO_CENTRAL_STORAGE.md
└── .github/workflows/ci.yml
```

## Build and run on your MacBook

Install a current stable Rust toolchain via <https://rustup.rs>. The SQLCipher feature bundles its native build, requiring a C compiler and OpenSSL build dependencies; on macOS install Xcode Command Line Tools (`xcode-select --install`). Then:

```bash
cd aether-mvp-1.0
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets
bash examples/mvp-1.1-smoke.sh
bash examples/mvp-1.0-smoke.sh
bash examples/two-peer-demo.sh
bash examples/transport-failover-demo.sh
bash examples/lan-discovery-demo.sh
```

The demo scripts create **temporary profiles**, exchange public contact cards, and communicate directly over loopback. To create a persistent real device profile:

```bash
cargo run -p aether-cli -- init --dir ./alice
cargo run -p aether-cli -- card --dir ./alice --output alice-card.json
# Import only a card whose identity fingerprint you have checked independently.
cargo run -p aether-cli -- add-contact --dir ./alice --file bob-card.json
cargo run -p aether-cli -- run --dir ./alice --bind 0.0.0.0:7878 --lan-discovery
# In another terminal, queue plaintext securely through stdin (not argv):
printf 'hello Bob\n' | cargo run -p aether-cli -- send --dir ./alice --to '<BOB_ID>' --stdin
```

Both peers must pin each other's public contact card for Noise IK authentication. LAN discovery is opt-in; real devices need reachable direct IP connectivity, firewall permissions and matching discovery settings. A disconnected peer does not receive messages until devices reconnect; the sender retains ciphertext locally.

## Compatibility and security boundary

MVP 1.0 does **not** add a Double Ratchet, PQXDH, MLS or post-compromise recovery. The application-level message envelopes still use the **experimental non-ratcheting scheme** from earlier milestones, even though TCP *transport sessions* use Noise. UDP remains an unaudited datagram adapter carrying encrypted application envelopes without a Noise session. An attacker who compromises long-term device keys may be able to decrypt previously recorded envelopes. Do **not** use this prototype for sensitive communications.

The next cryptography milestone requires adopting a reviewed ratcheting E2EE protocol, per-device session state, protected prekey exchange, replay windows, multi-device handling and migration tests. It should **not** be approximated with an improvised ratchet just to call this “v1.0.” See `docs/MVP_1_0_ENGINEERING.md` and `docs/SECURITY.md`.

## Verification status

This archive contains Rust source and tests, but the authoring environment
lacks `cargo`, `rustc`, and registry connectivity. **No Rust compilation,
execution, or performance measurement has been verified here.** Run the commands
above before using the program. A successful CI run and a security review are
necessary before treating it as a functional security build.
