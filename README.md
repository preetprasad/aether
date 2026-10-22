# Aether — Rust MVP 0.9

**Authenticated encrypted TCP sessions (Noise IK) · Local-first storage · Direct P2P · No central server**

Aether is a desktop-first Rust messaging prototype. Each participating device
retains its own passphrase-encrypted identity vault and encrypted SQLCipher
message database. Aether does **not** operate an internet relay, central
account directory, shared mailbox, or central message database. Peers must have
a direct reachable IP address or a permitted local communications path; when
unreachable, the sender's own device retains the queued ciphertext.

## New in 0.9

- New `aether-session` Rust crate provides **Noise IK** over direct TCP using
  `snow` and `Noise_IK_25519_ChaChaPoly_BLAKE2s`.
- **Mutual pinned-key authentication**: Alice configures Bob's verified public
  X25519 key, while Bob checks Alice's static key against his locally pinned
  contacts **before processing any application message**.
- **Encrypted TCP application frames**: existing envelopes and signed receipts
  travel inside the Noise channel; plaintext TCP envelopes are rejected.
- **Session reuse**: the API and receiving listener can carry multiple messages
  and receipts in one session. **The background sender currently connects per
  message**, so pooling/batching is not yet built.
- **Failover retained**: a missed or invalid TCP receipt leads to a retry of the
  exact same ciphertext over the next configured direct route, including UDP;
  duplicate envelopes still store once.
- **Discovery retained**: pairwise rotating LAN beacons and signed discovery
  challenges; neither needs a central server.

### Repository

```text
aether-mvp-0.9/
├── Cargo.toml
├── crates/
│   ├── aether-core/          # Identities, signed cards, application E2EE envelopes
│   ├── aether-vault/         # Passphrase-encrypted local identity vault
│   ├── aether-storage/       # SQLCipher local inbox/outbox and route state
│   ├── aether-session/       # NEW: authenticated Noise IK TCP session
│   ├── aether-transport/     # TCP Noise transport and experimental UDP adapter
│   ├── aether-discovery/     # Opt-in contact-specific LAN discovery
│   ├── aether-peer/          # TCP/UDP listeners, auth and retry worker
│   └── aether-cli/           # CLI entry point
├── examples/
│   ├── noise-session-smoke.sh # NEW: authentication and downgrade checks
│   ├── two-peer-demo.sh
│   ├── transport-failover-demo.sh
│   └── lan-discovery-demo.sh
├── docs/
│   ├── NOISE_SESSIONS_0_9.md  # NEW: threat model and wire compatibility
│   └── ZERO_CENTRAL_STORAGE.md
└── .github/workflows/ci.yml
```

## Build and try it

Install a current stable Rust/Cargo toolchain using https://rustup.rs and a C
compiler (SQLCipher bundles native dependencies; on macOS, install the Xcode
Command Line Tools). Extract the archive, then:

```bash
cd aether-mvp-0.9
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets
bash examples/noise-session-smoke.sh
bash examples/lan-discovery-demo.sh
bash examples/transport-failover-demo.sh
```

A one-machine demo creates local profiles Alice and Bob, exchanges their
**public** contact cards, sends a message while Bob is offline, then delivers
it directly after Bob starts listening:

```bash
bash examples/two-peer-demo.sh
```

On different LAN-connected PCs, each peer must exchange and independently
verify its counterpart's contact card before importing it. Start the CLI
listener with `run --dir ./alice --bind 0.0.0.0:7878 --lan-discovery` and send
with `send --stdin`; see `examples/lan-discovery-demo.sh` for a scripted demo.
Firewall and router rules must permit direct TCP; some networks isolate peers.

## Security boundaries

Noise IK strengthens **transport session** authentication and confidentiality.
It does **not** upgrade the persistent Aether encrypted message envelopes to a
ratcheting E2EE scheme. Thus **archived messages do not have Signal-style
forward secrecy or post-compromise recovery**. UDP retains the older signed,
application-encrypted envelope/receipt transport without Noise. Identity keys
are reused across the transport and envelope cryptosystems in this
compatibility milestone. Metadata, network activity and contact files also
have residual exposure. Do not use this unaudited prototype for sensitive data.

Read `docs/NOISE_SESSIONS_0_9.md` and `docs/SECURITY.md` before extending the
protocol. Both peers must use 0.9 for TCP: **the TCP wire format intentionally
breaks backward compatibility with the plaintext v0.8 transport**. Existing
local databases, vaults, and contact cards need no schema conversion.

## Verification status

The workspace includes Rust unit and integration tests, but successful
compilation/runtime verification must be confirmed on a machine with Cargo
and its dependencies. If the archive was produced in a container without
Rust tooling or registry access, tests are *supplied*, not verified.
