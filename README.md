# Aether v0.2 — Direct peer-to-peer messaging with device-local SQLite

**Research prototype, not production-secure.** This version removes the relay and its offline mailbox entirely. Messages are persisted **only on Alice's or Bob's own device**, never on a central server.

## What is working in source (awaiting local compile/test verification)

- Portable Rust cryptographic envelope and signed public identity cards (`aether-core`).
- SQLite-only-on-device encrypted-envelope outbox and inbox (`aether-storage`).
- Direct TCP sender / recipient-hosted TCP listener; signed delivery receipt (`aether-peer`).
- CLI for creating identities, adding contacts, queueing, retrying, and reading (`aether-cli`).
- Rust unit tests for encryption, tampering, persistence, signed receipts, and peer delivery/dedup.

**Known limitations:** Rust toolchain was unavailable in the authoring environment; compilation and tests have not been confirmed. Identity private keys in `identity.json` are unencrypted; the SQLite database stores only encrypted message envelopes, but metadata and unencrypted identities remain sensitive. This is not Signal Protocol, has no ratchet or post-compromise security, no automated IP discovery, no NAT traversal, no background retry, no local DB encryption and no multi-device synchronization. No independent security audit has been conducted.

## Why no relay?

```
Alice's Mac/PC                                      Bob's Mac/PC
┌───────────────────────┐                          ┌─────────────────────┐
│ encrypted outbox      │                          │ direct TCP listener │
│ messages.sqlite3      │ -- encrypted envelope -> │ decrypt + validate  │
│ identity.json         │ <- signed receipt ------ │ messages.sqlite3    │
└───────────────────────┘                          └─────────────────────┘

No central server exists. Bob must be reachable for transfer. If offline,
Alice keeps the message locally until another connection attempt succeeds.
```

The recipient listener is a server process on **Bob's own device**, not a centrally hosted relay or cloud service. Later, encrypted store-and-forward via *user-owned* nearby devices or gateways may be considered, but never via mandatory central message storage.

## Project layout

```
aether-direct-mvp/
├── Cargo.toml
├── crates/
│   ├── aether-core/     # identity, encryption, signed receipts, protocol formats
│   ├── aether-storage/  # local SQLite outbox/inbox (ciphertext only)
│   ├── aether-peer/     # direct TCP transport, pinned contacts, listener
│   └── aether-cli/      # terminal application
├── examples/
│   └── two-peer-demo.sh
├── docs/
│   ├── BLUEPRINT.md
│   └── SECURITY.md
└── .github/workflows/ci.yml
```

## macOS / Windows / Linux installation

Install Rust stable from <https://rustup.rs/>. Cargo will require internet access once to fetch dependencies. On macOS/Linux, install a C compiler if needed for bundled SQLite (`xcode-select --install` on macOS).

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo run -p aether-cli -- --help
```

### Run the local demo (macOS/Linux)

```bash
bash examples/two-peer-demo.sh
```

The demo creates disposable Alice/Bob identities, exchanges public cards, has Alice queue a message **while Bob isn't listening**, starts Bob's listener, then flushes Alice's outbox directly to Bob. No relay is used. The demo automatically trusts cards for convenience; never do this with real peers without independent fingerprint verification.

### Manual usage (two separate computers on the same LAN)

Replace paths and addresses with each device's actual values; exchange public contact cards *out of band*.

On Alice's computer:

```bash
cargo run -p aether-cli -- init --dir ./alice
cargo run -p aether-cli -- card --dir ./alice --output ./alice-card.json
```

On Bob's computer:

```bash
cargo run -p aether-cli -- init --dir ./bob
cargo run -p aether-cli -- card --dir ./bob --output ./bob-card.json
```

Exchange `alice-card.json` and `bob-card.json` securely and **verify the correct identity fingerprints independently**. Then:

```bash
# Alice's device, with Bob's public card copied onto it:
cargo run -p aether-cli -- add-contact --dir ./alice --file ./bob-card.json

# Bob's device, with Alice's public card copied onto it:
cargo run -p aether-cli -- add-contact --dir ./bob --file ./alice-card.json
```

Bob runs a listener on his computer (this is NOT a cloud server):

```bash
cargo run -p aether-cli -- listen --dir ./bob --bind 0.0.0.0:7878
```

Alice queues a message for Bob using the `id` in `bob-card.json`:

```bash
cargo run -p aether-cli -- send --dir ./alice \
  --to <BOB_ID> --text 'Hello directly, Bob.'
```

Alice attempts a direct connection over the LAN (replace `192.168.1.40` with Bob's actual IP):

```bash
cargo run -p aether-cli -- flush --dir ./alice \
  --to <BOB_ID> --peer 192.168.1.40:7878
```

Bob checks his own local inbox:

```bash
cargo run -p aether-cli -- inbox --dir ./bob
```

Both can inspect local counts:

```bash
cargo run -p aether-cli -- status --dir ./alice
```

You can also use `send ... --peer 192.168.1.40:7878` to queue and immediately attempt delivery. If the peer is unavailable or the receipt cannot be verified, the encrypted message stays on **Alice's** device until `flush` succeeds.

For two machines, allow inbound TCP on Bob's firewall and ensure the chosen host address is reachable. TCP across the public internet may require NAT traversal or explicit port forwarding; this MVP does not provide either. **Do not expose this experimental unaudited listener directly to the public internet.**

## Deliverability guarantees

- `queued`: encrypted envelope committed on sender device; *not delivered*.
- `delivered`: recipient authenticated/decrypted, committed encrypted envelope locally, and returned a verifiable signed receipt. Does **not** mean read by a person.
- ACK loss: sender may retry identical ciphertext; recipient deduplicates by message ID, while returning another valid receipt.
- No central offline queue means both peers need a communication opportunity for eventual delivery.

## Key design invariants

1. Zero central message storage, even ciphertext. No central relay binary in this workspace.
2. All persisted messages are encrypted envelopes stored on users' devices.
3. Identity and E2EE logic never depend on TCP or the CLI UI.
4. Envelopes are encrypted **once**, before queueing; retries reuse the *same envelope and message ID*.
5. Only an ACK signed by the intended recipient can move the sender's queued status to delivered.
6. Recipients persist before acknowledging and reject unknown/unpinned senders.

See `docs/BLUEPRINT.md` for the future transport-agnostic design and `docs/SECURITY.md` for security limitations.
