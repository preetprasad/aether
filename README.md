# Aether — Rust MVP 0.1

**Status:** first runnable implementation candidate; source code is provided but has **not** been compiled in the generation environment because `cargo`/`rustc` and registry network access were unavailable. The included tests and GitHub Actions workflow are ready to execute on a development machine with Rust installed.

Aether is a research-driven, transport-agnostic encrypted messaging project. This **first vertical slice** demonstrates that two independently created Rust client identities can exchange authenticated ciphertext through a relay even when the receiving client is offline **at the moment of sending**.

This is **not** production-grade secure messaging and does **not** yet work over BLE, LoRa, satellite, or mobile devices.

## Architecture

```text
Alice CLI                           Relay                            Bob CLI
Ed25519 / X25519                    TCP                             Ed25519 / X25519
       |                              |                                      |
       |<-- random challenge ---------|                                      |
       |--- signed authentication --->|                                      |
       |--- signed E2EE envelope ---->|                                      |
       |<-- queued/accepted ----------|                                      |
       |                              | (Bob is offline: in-memory queue)   |
       |                              |<---- signed authentication ---------|
       |                              |<---- poll mailbox ------------------|
       |                              |----- opaque envelope -------------->|
       |                              |                        verify + decrypt
       |                              |<---- ACK packet IDs ----------------|
       |                              | (delete from relay queue)           |
```

**Source layout**

```text
crates/
  aether-core/
    src/crypto.rs       # identities, self-signed contact cards, envelope encryption
    src/protocol.rs     # versioned packet schema, framing, bounded packet sizes
  aether-relay/
    src/main.rs         # challenge-response auth and offline mailbox queues
  aether-cli/
    src/main.rs         # init, card, add-contact, send, inbox
examples/
  two-client-demo.sh    # Alice -> relay -> Bob demo
.github/workflows/ci.yml
SECURITY.md
```

## Prerequisites

- macOS, Linux or Windows with **Rust stable**: <https://rustup.rs/>
- Internet access to download Cargo dependencies **on the first build**.
- A terminal; the demo shell script additionally requires Bash and Python 3.

From the project root:

```bash
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo run -p aether-relay -- --help
cargo run -p aether-cli -- --help
```

## Quickest full demo (macOS / Linux)

```bash
bash examples/two-client-demo.sh
```

The script starts a local relay, creates two identities, exchanges their public contact cards, sends ciphertext while Bob has no live connection, then retrieves, authenticates, decrypts and acknowledges the message. Demo identity files are temporary and deleted afterward. **The script imports cards automatically for ease of demonstration; a real contact exchange must verify fingerprints over an independent trusted channel.**

## Manual walkthrough (two terminals)

### 1. Start a local relay

```bash
cargo run -p aether-relay -- --listen 127.0.0.1:7878
```

Keep this process running. The relay only stores ciphertext, but it sees sender and recipient identifiers and is **not** secured with TLS. Do not expose it to the public internet.

### 2. Generate Alice and Bob

In the second terminal:

```bash
cargo run -p aether-cli -- init --dir ./demo-alice
cargo run -p aether-cli -- init --dir ./demo-bob

cargo run -p aether-cli -- card --dir ./demo-alice --output ./alice-card.json
cargo run -p aether-cli -- card --dir ./demo-bob --output ./bob-card.json
```

`demo-alice/identity.json` and `demo-bob/identity.json` contain **unencrypted private keys**. Never commit or share them. On Unix, the tool creates files with mode `0600` and directories with mode `0700` when newly created.

### 3. Import and verify each other's public card

```bash
cargo run -p aether-cli -- add-contact --dir ./demo-alice --file ./bob-card.json
cargo run -p aether-cli -- add-contact --dir ./demo-bob --file ./alice-card.json
```

The public `id` printed by the import is 64 hexadecimal characters. **Before relying on an imported contact, independently compare its fingerprint with the intended person's identity.** A contact card is self-signed; an attacker can generate their own valid self-signed card.

### 4. Send from Alice

Copy Bob's `id` from `bob-card.json` and replace `<BOB_ID>` below:

```bash
cargo run -p aether-cli -- send \
  --dir ./demo-alice \
  --to <BOB_ID> \
  --text "Hello Bob; this is encrypted on Alice's device" \
  --relay 127.0.0.1:7878
```

The success response means **relay accepted/queued**, not that Bob received or read it. Bob does not need a running client while Alice sends, but the relay must be reachable at send time.

### 5. Later, Bob receives it

```bash
cargo run -p aether-cli -- inbox --dir ./demo-bob --relay 127.0.0.1:7878
```

The client verifies the known sender's signature, decrypts, stores the message ID in `seen.json` and acknowledges it. Poll again and the mailbox should be empty. If the sender's card is unknown, the packet is **not** acknowledged/deleted.

## Current functionality and constraints

| Capability | In this version? | Notes |
|---|---|---|
| Separate persistent identities | Yes | Ed25519 signing and X25519 encryption keys |
| Signed public contact cards | Yes | Requires independent fingerprint verification |
| End-to-end encrypted message body | Yes | X25519 ephemeral-static agreement + HKDF-SHA256 + ChaCha20-Poly1305 |
| Signed application messages | Yes | Ed25519 over header and ciphertext |
| Length-bounded TCP frames | Yes | Up to 64 KiB per frame |
| Authenticated relay mailbox access | Yes | Ed25519 signed per-connection challenge |
| Receiver temporarily offline | Yes | Relay holds bounded ciphertext queues **in RAM only** |
| Delivery ACK and retry deduplication | Basic | Explicit ACK from receiver, persistent local seen IDs |
| Message sender offline before relay is reachable | No | No persistent local outbox yet |
| Delivery survives relay process restart | **No** | RAM queues are lost on process exit |
| Secure local private key storage | **No** | Private keys are plaintext files with filesystem permissions on Unix |
| Forward secrecy / post-compromise security | **No** | Not PQXDH/Double Ratchet; stored ciphertext is at risk if recipient private key leaks |
| Metadata hiding / traffic obfuscation | No | Relay sees stable IDs and packet timing |
| Relay authentication / transport TLS | No | Clients don't authenticate the relay server |
| BLE, LoRa, IP switching | No | TCP is only the initial reference transport |
| Native Android/iOS | No | Portable core intended for later FFI integration |

**Important:** packet ACK is a **client-to-relay deletion request**, not a cryptographically signed end-to-end delivery/read receipt. The relay can drop packets at any point. No availability guarantee is made.

## Next concrete milestones

1. **MVP 0.2 — durability**: SQLite-backed relay mailbox, SQLite client encrypted outbox, bounded retries, crashes/restarts tests, message expiry and tombstones.
2. **MVP 0.3 — transport boundary**: stable `Transport` API between delivery engine and adapters; implement TCP and an in-process simulated intermittent link; instrument latencies, drop rates and reconnects.
3. **MVP 0.4 — modern messaging sessions**: peer authentication onboarding and audited forward-secret ratcheting; evaluate `libsignal`, Noise patterns and licensing rather than writing production ratchets from scratch.
4. **MVP 0.5 — Android/BLE prototype**: expose shared Rust engine via JNI/UniFFI and build native Android BLE transport; store secrets in Android Keystore, enforce permissions and OS background restrictions.
5. **Later — DTN & gateways**: bounded store-and-forward routing, receipt-based queue management, hop limits, BLE/LoRa gateways, satellite Internet backhaul only through real supporting hardware/services.

## Engineering guardrails

- Never infer secure identity from a self-signed card alone; compare fingerprints out of band.
- `--text` is visible in process arguments and potentially shell history. It's appropriate for demos only.
- Message encryption protects message bodies, **not sender/recipient metadata**, timestamps or network metadata.
- No rate limiting, spam controls, relay disk persistence, key rotation or secure backup exists yet.
- The first prototype assumes a single trusted local workstation and developer-controlled relay.
- The code and tests have **not been executed in this environment**. Your local `cargo test` and CI should be treated as the build verification gate.

See [SECURITY.md](SECURITY.md) for the more explicit threat model and [MVP_PLAN.md](MVP_PLAN.md) for acceptance criteria.
