# Aether — Rust MVP 0.8

**Private LAN discovery · live peer authentication · direct P2P encrypted messaging · no central server**

Aether is an experimental, desktop-first Rust messaging engine. Each participating
device owns its encrypted identity vault and SQLCipher local database. No service
stores or forwards Aether messages, contacts, private keys, or delivery queues.
Without a direct route between participants, an encrypted message remains in the
sender's local outbox until a direct path becomes available.

## What's new in 0.8?

- **Pairwise discovery tokens:** a signed LAN beacon is broadcast separately for
  each already-pinned contact; its 128-bit pseudonym changes every 30 seconds.
  The wire beacon carries no permanent identity fingerprint, contact card, or
  public signing key. Observers can still see IP addresses and traffic patterns.
- **Mutually authenticated discovery probe:** before a discovered route is saved,
  Alice sends a fresh, signed TCP challenge to the claimed recipient. Only a
  device recognizing Alice's pinned contact key may respond; Alice verifies
  Bob's Ed25519 signature over the exact challenge. Both directions use their
  existing pinned keys rather than a server-issued certificate.
- **Bounded replay defense:** the receiver keeps a 4,096-entry in-memory cache
  of recently accepted beacons, and checks signed timestamps. After restart,
  replays still require passing the live identity proof.
- **Route management:** successful discovery saves short-lived TCP and optional
  UDP endpoints locally, waking pending outbox retries without changing their
  ciphertext or cryptographic message identifiers.
- **Compatibility:** message envelopes and existing SQLCipher databases remain
  compatible with MVP 0.7. LAN discovery control packets use a new v2 schema:
  old v0.7 public-fingerprint beacons are not accepted by the new daemon.

Previous features remain: Ed25519 contact cards and delivery receipts, locally
queued encrypted envelopes, TCP/UDP direct adapters with failover, identity
vault encryption, automatic retry, duplicate suppression and SQLCipher data at
rest. There is **no relay, account service, server-side mailbox or cloud sync**.

## Project structure

```text
aether-mvp-0.8/
├── Cargo.toml                    # Workspace; protocol and discovery versioned independently
├── crates/
│   ├── aether-core/             # Identities, envelopes, signed discovery v2, proof signatures
│   ├── aether-vault/            # Passphrase-sealed device identity
│   ├── aether-storage/          # SQLCipher local inbox/outbox, expiring routes
│   ├── aether-transport/        # Transport trait + direct TCP and UDP
│   ├── aether-discovery/        # Private UDP multicast / local test channel
│   ├── aether-peer/             # Peer listeners, delivery worker, live challenge and routing
│   └── aether-cli/              # CLI commands
├── examples/
│   ├── lan-discovery-demo.sh    # Offline outbox -> automatic private discovery -> delivery
│   ├── two-peer-demo.sh
│   ├── transport-failover-demo.sh
│   ├── storage-encryption-smoke.sh
│   └── vault-security-smoke.sh
├── docs/
│   ├── PRIVATE_DISCOVERY_0_8.md # Protocol, threat model, limitations
│   ├── ZERO_CENTRAL_STORAGE.md
│   └── SECURITY.md
└── .github/workflows/ci.yml
```

## Setup and test

Install [Rust](https://rustup.rs) and a local C toolchain capable of building
bundled SQLCipher and vendored OpenSSL (on macOS, Xcode Command Line Tools are
recommended). Cargo dependencies must be downloaded once, but the app itself
sends no messages or contact data to the internet during LAN delivery.

```bash
cd aether-mvp-0.8
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets

# Two distinct local profiles, unicast discovery for a one-PC demonstration.
bash examples/lan-discovery-demo.sh

# Regression demos from earlier milestones:
bash examples/two-peer-demo.sh
bash examples/transport-failover-demo.sh
bash examples/vault-security-smoke.sh
bash examples/storage-encryption-smoke.sh
```

**Run on separate PCs connected to the same LAN:** exchange and independently
verify public contact cards, import each other's cards using `add-contact`, and
start the daemon on each machine:

```bash
cargo run -p aether-cli -- init --dir ./alice
cargo run -p aether-cli -- card --dir ./alice --output ./alice-public.json
cargo run -p aether-cli -- add-contact --dir ./alice --file ./bob-public.json
cargo run -p aether-cli -- run --dir ./alice \
  --bind 0.0.0.0:7878 --udp-bind 0.0.0.0:7879 --lan-discovery
```

Then, in another terminal on Alice's machine, queue a message addressed to the
`id` in Bob's public contact card:

```bash
printf 'Hello from Aether' | cargo run -p aether-cli -- \
  send --dir ./alice --to <BOB_ID> --stdin
cargo run -p aether-cli -- status --dir ./alice
```

Bob uses the equivalent commands with his own profile path and Alice's contact
card; use different local ports when running multiple instances on one computer.
The `--lan-discovery` option uses IPv4 multicast `239.255.77.77:49577` by default.
Your firewall/router must permit direct TCP and multicast UDP; some campus,
hotel and guest networks block peer-to-peer traffic. Discovery is opt-in and
has no central fallback. The CLI normally prompts for the local vault passphrase
rather than putting it on the command line.

Existing v0.7 vaults and databases do **not** require a schema migration for
this version. Back up local profiles before upgrading, and stop older daemons;
older v0.7 discovery beacons are incompatible with the new private discovery.

## Security boundaries

This is **unaudited experimental code**, not a production-secure messenger.
The message cryptography is a custom prototype based on established primitives,
**not** a Signal Double Ratchet or a formally reviewed E2EE protocol. There is
no ratchet-based forward secrecy or post-compromise recovery. Device-local
contact cards are currently plaintext JSON files; IP/port metadata and packet
timing remain observable to network participants. Private discovery relies on
long-lived static X25519 keys and is not retroactively unlinkable after key
compromise. A live proxy could forward the discovery challenge to the real peer.
The handshake **does not create an authenticated encrypted transport channel**.

**Do not use Aether MVP 0.8 for sensitive personal conversations.** Review
`docs/PRIVATE_DISCOVERY_0_8.md` and `docs/SECURITY.md` for details.

## Verification status

This project contains Rust tests for pairwise tag rotation, signature tampering,
challenge binding, endpoint spoofing, replay, and end-to-end delivery after
private discovery, in addition to older storage and transport tests. If the
package was generated in an environment without Cargo, those tests are supplied
but **have not been compiled or executed**; run the commands above locally or in
CI and resolve any compiler/runtime errors before relying on the build.
