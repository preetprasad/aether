# Aether MVP 0.3 — automatic, local-first, direct-P2P messaging in Rust

> **Prototype, not production secure.** No central relay, central message server, central accounts, or cloud database exists in this project. Message history and durable retry state live solely in each user's **own SQLite database**.
>
> **Build verification:** This source was created in an environment without `rustc` / Cargo or online crate downloads. The included tests and demo have **not** been executed here. Run the commands below on a machine with a Rust toolchain.

## New in v0.3

- `aether-cli set-peer`: save the recipient's explicit `IP:port` locally, only after pinning their contact card.
- `aether-cli run`: on-device TCP listener **and** background local-outbox sender in the same process.
- A periodic worker automatically retries queued ciphertext whenever a recipient becomes reachable. No manual `flush` is required.
- SQLite persists routes, retry attempts, and next-attempt deadlines across process restarts. Migrates existing MVP 0.2 SQLite data without deleting messages.
- Capped exponential backoff (1s, 2s, 4s … up to 60s plus deterministic jitter), bounded delivery batches, and network timeouts.
- Changing the saved route immediately wakes a pending message. Every retransmission reuses the **original ciphertext and message ID**, preventing unnecessary encryption/nonce churn.
- A recipient durably stores authenticated ciphertext **before** returning a signed delivery acknowledgement. Duplicate ciphertext is idempotent.

## Current message path

```text
 Alice's device                                       Bob's device
 ┌───────────────────────────────┐                   ┌─────────────────────────┐
 │ CLI / future desktop UI       │                   │ Direct TCP listener     │
 │  encrypt once                  │                   │  decrypt/authenticate   │
 │  SQLite encrypted outbox       │--- ciphertext --> │  SQLite encrypted inbox │
 │  retry worker + route table    │<-- signed ACK --- │  sign delivery receipt  │
 └───────────────────────────────┘                   └─────────────────────────┘
          ▲                                                     ▲
          └──────── both user-controlled devices ───────────────┘
             No central message store; no central relay.
```

If Alice is offline, messages stay in her local outbox. If Bob is offline, Alice retries with backoff. **Alice and Bob must have a communication opportunity** for delivery; this release does not magically deliver messages worldwide without a reachable network path.

## Requirements

- Rust stable, Cargo (`https://rustup.rs/`)
- macOS/Linux/Windows with a C toolchain for bundled SQLite (`xcode-select --install` on macOS)
- For the demo script, Bash and Python 3. Windows users can run equivalent commands manually.
- For LAN messaging, each device must be reachable by TCP with a deliberately chosen open port. **Do not expose this experimental listener directly to the public internet.**

## Build / test

```sh
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets
cargo run -p aether-cli -- --help
```

## One-command demonstration — automatic retry

```sh
bash examples/two-peer-demo.sh
```

This creates two disposable profiles, pins contact cards, queues Alice's message while Bob is offline, runs Alice's background worker, starts Bob later, then checks that **Alice delivers automatically without executing `flush`**. No cloud services, central message storage or central accounts are used. The demo auto-imports self-signed cards for convenience; in real life, always verify fingerprints over an independent trusted channel.

## Two computers on the same LAN (manual setup)

Each user runs the CLI **on their own device**. Example paths below are placeholders.

**Bob**, on his PC:

```sh
cargo run -p aether-cli -- init --dir ./bob
cargo run -p aether-cli -- card --dir ./bob --output ./bob-card.json
```

**Alice**, on her PC:

```sh
cargo run -p aether-cli -- init --dir ./alice
cargo run -p aether-cli -- card --dir ./alice --output ./alice-card.json
```

Exchange only the two **public** `*-card.json` files and verify each contact's fingerprint through an independent channel. Never exchange `identity.json` or the SQLite database.

```sh
# Alice's PC, with Bob's public card copied over:
cargo run -p aether-cli -- add-contact --dir ./alice --file ./bob-card.json

# Bob's PC, with Alice's public card copied over:
cargo run -p aether-cli -- add-contact --dir ./bob --file ./alice-card.json
```

Bob enables the listener (replace `0.0.0.0` with a specific LAN interface if possible):

```sh
cargo run -p aether-cli -- run --dir ./bob --bind 0.0.0.0:7878 --poll-ms 500
```

Alice uses the **ID from Bob's public card** and his **real LAN IP**:

```sh
cargo run -p aether-cli -- set-peer --dir ./alice \
  --to <BOB_CARD_ID> --address 192.168.1.40:7878
```

Alice starts the device daemon in a second terminal:

```sh
cargo run -p aether-cli -- run --dir ./alice --bind 127.0.0.1:7879
```

Alice queues messages in the first terminal. The already-running daemon detects new SQLite rows automatically:

```sh
cargo run -p aether-cli -- send --dir ./alice \
  --to <BOB_CARD_ID> --text 'Hello Bob, directly!'
cargo run -p aether-cli -- status --dir ./alice
```

Bob inspects his own local inbox:

```sh
cargo run -p aether-cli -- inbox --dir ./bob
```

A failed send stays `queued` until the recipient device returns a verified signed ACK. `delivered` means accepted durably by the recipient device, **not** that the person has read it.

### All CLI commands

```text
init        Create a private local identity + SQLite database
card        Export public signed contact card
add-contact Import and pin a verified public contact card
set-peer    Save a direct IP:port route locally for a pinned contact
peer        Display a saved local route
send        Encrypt once and persist to the local outbox
run         On-device listener + periodic automatic outgoing retries
listen      Recipient listener only (original MVP 0.2 command)
flush       Manual outbox delivery (optional --peer override)
inbox       Decrypt locally for console display
status      Count local queued / delivered / received envelopes
```

## Architecture and release sequence

```text
aether-autodelivery-mvp/
├── crates/
│   ├── aether-core/     # versioned protocol, identity cards, envelope E2EE, signed ACKs
│   ├── aether-storage/  # on-device SQLite, schema migration, routes, retries, dedup
│   ├── aether-peer/     # direct TCP listener, sender, retry worker, full-duplex daemon
│   └── aether-cli/      # portable command-line frontend
├── docs/
│   ├── BLUEPRINT.md
│   ├── SECURITY.md
│   └── ZERO_CENTRAL_STORAGE.md
├── examples/
│   └── two-peer-demo.sh
└── .github/workflows/ci.yml
```

| Milestone | Description | State |
|---|---|---|
| MVP 0.2 | Direct authenticated/encrypted TCP + local SQLite + signed ACK | Source included |
| **MVP 0.3** | **Automatic retry, persisted routes/backoff, integrated device daemon** | **Source implemented; compile/test pending** |
| MVP 0.4 | Transport interface, multiple local transport adapters and failover tests | Planned |
| MVP 0.5 | Secure key storage, reviewed E2EE session ratchet, key rotation | Planned |
| MVP 0.6 | Desktop GUI, richer discovery and usability | Planned |
| MVP 0.7 | Android and iOS adapters, local radios where platform permits | Planned |

## Known security and functionality limitations

**Do not rely on this for sensitive communication yet.** Raw private keys are saved **unencrypted** in device-local `identity.json`. The local SQLite database contains plaintext **metadata** (sender/recipient fingerprints, timestamps, status, configured addresses) and encrypted message envelopes; it does not contain the message body as plaintext. It is **not a database-encrypted implementation**. There is no Double Ratchet, PQXDH, forward secrecy against later compromise of the recipient's static key, NAT traversal, mobile background execution, automatic IP discovery, multi-device sync, DoS-resistant authentication handshake, or independent audit.

See [SECURITY.md](docs/SECURITY.md), [BLUEPRINT.md](docs/BLUEPRINT.md), and [ZERO_CENTRAL_STORAGE.md](docs/ZERO_CENTRAL_STORAGE.md).
