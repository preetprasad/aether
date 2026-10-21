# Aether — direct P2P messaging MVP 0.4 (Rust)

**No central server. No central message storage. No relay. No cloud mailbox.**

A desktop-first, mobile-conscious learning prototype: each device owns its identity,
local SQLite inbox/outbox, transport routes and retransmission state. Messages are
ciphertext end-to-end; direct TCP and experimental UDP adapters deliver the same
immutable signed envelope. The receiving device commits locally before issuing a
recipient-signed delivery receipt.

> **SECURITY NOTICE:** This implementation has not been audited, still stores its
> private keys unencrypted, and does not implement Signal's Double Ratchet,
> forward secrecy or post-compromise security. Do not use it for sensitive data.
> See [docs/SECURITY.md](docs/SECURITY.md).

## Requirements

- Rust stable toolchain (Cargo) from [rustup.rs](https://rustup.rs/)
- macOS, Linux or Windows; CI attempts to test all three
- Python 3 for the example scripts; Bash shell for examples
- An IP connection (localhost or reachable LAN). Direct global communication across
  NAT/firewalls, BLE, LoRa and satellite are **not implemented**.

## Quick start

```sh
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets
bash examples/two-peer-demo.sh
bash examples/transport-failover-demo.sh
```

The second demo shows Bob offline, then directly reachable by UDP. Alice first
tries a deliberately unavailable TCP endpoint and automatically switches to UDP.
The message remains encrypted and addressed to the same cryptographic identity.

## Components

```text
aether/
├── crates/
│   ├── aether-core/          # Contact cards, wire envelope, sign/verify, E2EE prototype
│   ├── aether-storage/       # Device-local SQLite; routes, pending messages, receipts state
│   ├── aether-transport/     # Dynamic Transport trait, TCP + UDP adapters, signed ACK checks
│   ├── aether-peer/          # Device profile, inbound listeners, route fallback, retry worker
│   └── aether-cli/           # Command line UX
├── examples/
│   ├── two-peer-demo.sh
│   └── transport-failover-demo.sh
├── docs/
│   ├── ARCHITECTURE_0_4.md
│   ├── BLUEPRINT.md
│   ├── SECURITY.md
│   └── ZERO_CENTRAL_STORAGE.md
└── .github/workflows/ci.yml
```

## Manual usage (two terminals or two PCs)

Build and create each device identity, then export and exchange **public** cards:

```sh
cargo build --workspace
CLI=./target/debug/aether-cli
$CLI init --dir ./alice
$CLI init --dir ./bob
$CLI card --dir ./alice --output ./alice-public.json
$CLI card --dir ./bob --output ./bob-public.json
$CLI add-contact --dir ./alice --file ./bob-public.json
$CLI add-contact --dir ./bob --file ./alice-public.json
```

On Windows, use `target\\debug\\aether-cli.exe` instead of the Unix `$CLI` alias.
On separate PCs, send only the public contact card to the other device; verify the
peer's fingerprint using an independent trusted channel.

Read `id` from `bob-public.json`; below replace `<BOB_ID>` with its 64-character
fingerprint. Configure Alice's direct network paths. Lower priority is tried first:

```sh
$CLI add-route --dir ./alice --to <BOB_ID> --name wifi-tcp \
  --transport tcp --address 192.168.1.40:7878 --priority 10
$CLI add-route --dir ./alice --to <BOB_ID> --name lan-udp \
  --transport udp --address 192.168.1.40:7879 --priority 20
$CLI routes --dir ./alice --to <BOB_ID>
```

Run Bob on **Bob's machine** (bind explicitly to the appropriate LAN interface):

```sh
$CLI run --dir ./bob --bind 0.0.0.0:7878 --udp-bind 0.0.0.0:7879
```

Run Alice on **Alice's machine**:

```sh
$CLI run --dir ./alice --bind 127.0.0.1:7888 --poll-ms 250
```

While the daemon runs, another terminal can queue a message:

```sh
$CLI send --dir ./alice --to <BOB_ID> --text 'Hello from Aether!'
$CLI status --dir ./alice
$CLI inbox --dir ./bob
```

`send` **persists** before attempting delivery; `run` polls the on-device outbox.
You can instead run `$CLI flush --dir ./alice --to <BOB_ID>` for a single manual
attempt across all saved routes. `--peer IP:port` on `send` or `flush` is a legacy
TCP-only override, not multi-path routing.

If both transport paths fail, Alice's ciphertext stays queued with persisted retry
deadlines and deterministic jitter. Bob receives at most one inbox entry even if
Alice retransmits due to an acknowledgement lost on a previous path.

## Transport behavior and limitations

- Both TCP and UDP adapters implement the same object-safe `Transport` interface.
- For each due message, the outbound worker tries priority-ordered routes in turn
  and stops after one **verified recipient-signed acknowledgement**.
- UDP is limited to a **1,200-byte serialized datagram**; longer messages must use
  TCP until fragmentation/reassembly is implemented. UDP is experimental and
  has no discovery, congestion control, retries inside the adapter or DoS hardening.
- The sender is authenticated by a pinned contact card. The wire address is **not**
  treated as proof of identity. The original envelope and crypto identity are
  unchanged by fallback.
- `set-peer` and `peer` still work for old v0.3 profiles; on-device SQLite opens
  migrate existing endpoints to a named `legacy-tcp` route non-destructively.
- A second copy of this app can run on another platform with the same protocol
  (assuming the package builds there). BLE/LoRa/satellite need new adapters,
  transport-specific MTU/framing and hardware-specific capabilities.

## Build and verification

This code bundle was produced in an environment **without `cargo` or `rustc`**.
Compilation, Rust test execution and real network behavior were therefore **not
verified here**. Run the commands above on your machine and review GitHub Actions
results before claiming a working release. Bash syntax, file-level checks and ZIP
integrity are independently checked during packaging.

## Roadmap

1. **MVP 0.4 (this source):** swappable TCP/UDP transport, prioritized paths,
   signed ACK, local retry and dedup tests, upgrade from MVP 0.3.
2. **MVP 0.5:** platform-secured identity keys and encrypted device storage;
   key agreement redesign and formal security review.
3. **MVP 0.6:** peer discovery for local LAN and explicit contact-verification UI.
4. **MVP 0.7:** network handover under live mobility; robust congestion control,
   message expiry and end-to-end session ratchets.
5. **MVP 1.0:** desktop app UI, independently reviewed security, packet fuzzing,
   performance measurements and a measured, documented mobile port.

See [docs/ARCHITECTURE_0_4.md](docs/ARCHITECTURE_0_4.md).
