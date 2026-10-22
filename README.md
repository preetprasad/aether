# Aether — MVP 0.7: Authenticated LAN Peer Discovery

**Serverless and device-local by design.** The source includes all of MVP 0.6
(identity vault, SQLCipher local database, offline outbox, signed receipts, TCP
and UDP failover) and adds opt-in, **signed IPv4 LAN discovery**.

## Run this milestone

```bash
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets
bash examples/lan-discovery-demo.sh
```

To advertise yourself on an actual LAN, each device must first exchange public
contact cards and verify fingerprints over an independent trusted channel. Then
start both daemons with listeners reachable on the LAN:

```bash
cargo run -p aether-cli -- run --dir ./alice --bind 0.0.0.0:7878 \
    --udp-bind 0.0.0.0:7879 --lan-discovery
```

The daemon uses IPv4 multicast `239.255.77.77:49577` with TTL 1 and broadcasts
signed beacons every 5 seconds. Allow inbound TCP/UDP through device firewalls;
LAN multicast may be blocked on hotel, campus, or guest Wi-Fi. Only contacts
**already imported** with `add-contact` can create discovered routes. New routes
live for 45 seconds after the latest verified beacon, then expire. Manual
routes remain persistent. Repeated identical beacons refresh expiry without
resetting the message retry backoff.

The included demo uses two unicast discovery ports on one computer so that it
doesn't depend on the operating system's multicast loopback behavior. That is a
wire-level discovery demonstration, not a benchmark of real Wi-Fi discovery.

**Privacy trade-off:** `--lan-discovery` is opt-in because every nearby network
observer can see a stable public fingerprint, timestamp and ports. Messages and
private keys are never advertised. A signed beacon proves control of a pinned
identity key at signing time, but replay within the 120-second clock-skew window
can still interfere with routing. A route is *not* proof of reachability; a
recipient-signed message receipt remains mandatory for delivered status.

**Security status:** experimental. The current encryption is **not**
Signal/Double Ratchet; no ratchet-based forward secrecy or post-compromise
security. Do not send sensitive personal information using this MVP.

**No central storage** means there is no intermediary that can retain messages
when both endpoints are unreachable. Only participant devices store the
ciphertext, and delivery requires a direct reachable path.

See [MVP 0.7 design and threat model](docs/LAN_DISCOVERY_0_7.md).

---

# MVP 0.6 foundation retained in MVP 0.7

**Rust desktop-first, direct peer-to-peer encrypted-envelope messenger.** Each device owns its own identity, outbox, inbox and direct TCP/UDP routes. **There is no relay, account service, central mailbox, cloud sync, message server, or central message database.**

> **Prototype security notice:** Aether has not received an independent security audit. Message encryption still uses a custom prototype design rather than an established ratcheting E2EE protocol. Do not use it for sensitive conversations. Full-page database encryption is an at-rest protection, **not** proof of secure end-to-end communication.

## MVP status

| Capability | Implemented in source |
|---|---|
| Device identity and signed public contact cards | 0.1 onward |
| Direct TCP + UDP peers with priority-based failover | 0.4 |
| Device-local SQLite encrypted-envelope inbox/outbox | 0.2 onward |
| Automatic retry, signed ACK, deduplication | 0.3/0.4 |
| Passphrase-protected Argon2id/XChaCha20 identity vault | 0.5 |
| **Whole-file encrypted local SQLite/SQLCipher database** | **New in 0.6** |
| Deterministic, separate HKDF-derived DB key from unlocked identity | **New** |
| Refuse old plaintext databases until explicit local migration | **New** |
| Migration retaining existing outbox, routes and retry data | **New** |
| **Opt-in signed LAN peer discovery + expiring routes** | **New in 0.7** |
| Mobile apps, Keychain / Keystore, forward-secret ratchet | Not yet |

## Requirements

- Stable Rust toolchain: <https://rustup.rs> (Cargo, rustc)
- For the bundled SQLCipher build: working C build toolchain, Perl and Make/OpenSSL compilation prerequisites. Builds compile bundled SQLCipher and vendored OpenSSL and can take longer the first time.
- macOS, Linux, or Windows desktop. Included Bash demos require Bash and Python 3.
- Local IP connectivity for network demos. No internet connection is needed to send messages once dependencies are installed.

## Build and run tests

```bash
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets

bash examples/storage-encryption-smoke.sh
bash examples/vault-security-smoke.sh
bash examples/two-peer-demo.sh
bash examples/transport-failover-demo.sh
bash examples/lan-discovery-demo.sh
```

CI runs platform checks and tests on GitHub Actions. Runtime verification still needs to happen on a machine with Rust/Cargo; this authoring environment did not have the Rust compiler or registry access.

## New profile — encrypted database from the beginning

```bash
cargo build -p aether-cli
CLI=./target/debug/aether-cli
$CLI init --dir ./alice
$CLI init --dir ./bob
$CLI card --dir ./alice --output ./alice-public.json
$CLI card --dir ./bob --output ./bob-public.json
$CLI add-contact --dir ./alice --file ./bob-public.json
$CLI add-contact --dir ./bob --file ./alice-public.json
```

Each `init` prompts for a passphrase locally and creates a protected `identity.vault` and encrypted `messages.sqlite3`. Exported contact cards contain **public keys only** and must be verified out of band; self-signed cards do not establish real-world identity.

Replace `<BOB_ID>` below with the `id` in Bob's exported card. On two different PCs, use Bob's reachable LAN address rather than localhost:

```bash
$CLI add-route --dir ./alice --to <BOB_ID> --name tcp \
  --transport tcp --address 192.168.1.40:7878 --priority 10
$CLI add-route --dir ./alice --to <BOB_ID> --name udp \
  --transport udp --address 192.168.1.40:7879 --priority 20

# Bob's PC (terminal 1)
$CLI run --dir ./bob --bind 0.0.0.0:7878 --udp-bind 0.0.0.0:7879

# Alice's PC (terminal 2)
$CLI run --dir ./alice --bind 127.0.0.1:7888

# Alice's PC (terminal 3, input through stdin, not argv)
printf '%s' 'Hello Bob!' | $CLI send --dir ./alice --to <BOB_ID> --stdin
```

Incoming messages and routes are accessible only to the appropriate device's unlocked process; received content is decrypted for CLI display. `identity.vault` and the encrypted database must stay together for access. See `docs/ENCRYPTED_STORAGE_0_6.md`.

## Upgrading an existing MVP 0.5 profile

**Make a securely protected backup and stop all Aether daemons before upgrading.** On each profile/device:

```bash
cargo build -p aether-cli
./target/debug/aether-cli migrate-storage --dir ./alice
./target/debug/aether-cli status --dir ./alice
```

The command verifies an encrypted export before replacing the plaintext local database. Normal operation refuses plaintext DBs rather than silently using them. It does not create or use a server. If you are migrating a pre-0.5 profile with a plaintext `identity.json`, first run `migrate-identity --dir ./alice`, then `migrate-storage`.

**Important:** Deleting an old plaintext file does not securely purge APFS/Time Machine or other backups, disk snapshots, swap or SSD remnants. Database encryption also does not protect the separately stored public contact JSON files.

## Architecture

```text
aether-mvp-0.7/
├── crates/
│   ├── aether-core/            # Identities, envelopes, receipts, domain-separated DB KDF
│   ├── aether-vault/           # Local passphrase-encrypted private keys
│   ├── aether-storage/         # SQLCipher device-local queue and explicit migration
│   │   └── src/cipher.rs       # SQLCipher keying, refusal policy, migration/recovery
│   ├── aether-transport/       # Direct TCP/UDP adapters
│   ├── aether-discovery/       # Signed IPv4 LAN beacons, UDP multicast
│   ├── aether-peer/            # Local profile, listeners, delivery worker
│   └── aether-cli/             # Client commands, migration UX
├── docs/LAN_DISCOVERY_0_7.md
├── docs/ENCRYPTED_STORAGE_0_6.md
├── examples/storage-encryption-smoke.sh
└── .github/workflows/ci.yml
```

See `docs/SECURITY.md`, `docs/ENCRYPTED_STORAGE_0_6.md`, and `docs/ZERO_CENTRAL_STORAGE.md` for limitations and threat boundaries.
