# Aether — portable blueprint (updated for v0.5)

## Architectural north star

Direct peer-to-peer, local-first communication. End-to-end ciphertext is created
and authenticated by the participating devices. **No central server stores
anything; the MVP has no central server at all.**

The product separates five concerns:

1. Presentation/UI (CLI now, desktop application later).
2. Shared protocol/identity and E2EE engine (`aether-core`).
3. Durable local inbox/outbox and routing configuration (`aether-storage`).
4. Delivery state machine, acknowledgements and retry policy (`aether-peer`).
5. Swappable medium-specific network adapters (`aether-transport`).

## Phases

- **0.2:** direct TCP, ciphertext local persistence, signed receipts.
- **0.3:** background retry with durable backoff and local address book.
- **0.4:** `Transport` trait, TCP + UDP, multiple named prioritized routes,
  failover with stable ciphertext and signed acknowledgement.
- **0.5:** encrypt private identity keys at rest; explicitly migrate legacy
  plaintext profiles. Local database metadata encryption and reviewed ratcheted
  sessions are future work.
- **0.7:** opt-in signed LAN discovery of previously trusted contacts, short-lived routes and local retry wakeup.
- **0.7:** network mobility, secure reliable framing, perf/fuzz testing.
- **1.0:** desktop frontend and staged Android/iOS integration; hardware adapters.

Target Rust crate code should run on supported desktops. Platform-specific
Bluetooth, secure key store, process lifecycle and OS background constraints
are separate adapters. A BLE, LoRa or satellite path must implement its own
framing and MTU/capability strategy rather than assume UDP-like datagrams.

## Detailed module and threat notes

See [ARCHITECTURE_0_4.md](ARCHITECTURE_0_4.md), [SECURITY.md](SECURITY.md) and
[ZERO_CENTRAL_STORAGE.md](ZERO_CENTRAL_STORAGE.md).

- **0.5:** `aether-vault` with Argon2id/XChaCha20-Poly1305, explicit v0.4 identity migration, hidden passphrase prompt, local-only unlock. See [IDENTITY_VAULT_0_5.md](IDENTITY_VAULT_0_5.md).
