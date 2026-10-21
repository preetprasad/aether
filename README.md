# Aether MVP 0.5 — encrypted local identities and direct P2P transport (Rust)

**No central server, relay, cloud mailbox, central database or telemetry.**

Aether's first PC-focused prototype runs independently on each device. Each device owns
an **Argon2id + XChaCha20-Poly1305 encrypted identity vault**, a local SQLite
outbox/inbox of encrypted envelopes, pinned public contact cards and locally configured
TCP/UDP routes. There is no third-party storage, registration or network service.

> **SECURITY NOTICE:** Experimental, not audited, **not** suitable for sensitive
> personal messages. While identity keys are now encrypted at rest, local SQLite
> still exposes message metadata and there is no secure ratcheting, forward
> secrecy, hardware-backed key protection, user verification UI or network
> abuse resistance. See [docs/SECURITY.md](docs/SECURITY.md).

## Requirements

- Stable Rust toolchain from https://rustup.rs/ (Cargo)
- macOS, Linux or Windows (native target; cross-platform CI matrix)
- For the included Unix demos: Bash and Python 3
- Reachable local IP path (loopback/LAN). No NAT traversal, BLE or radio adapters yet.

## Build & tests

```sh
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets
bash examples/two-peer-demo.sh
bash examples/transport-failover-demo.sh
bash examples/vault-security-smoke.sh
```

The peer demos generate temporary **0600-protected test passphrase files** for unattended
CLI runs; they are deleted when the demos finish.
The third script checks the encrypted identity vault and rejected wrong passwords. Production users should **not** leave
plaintext passphrase files lying around. Use the interactive prompt instead.

## Project structure

```text
aether-mvp-0.5/
├── crates/
│   ├── aether-core/       # Contact cards, signing, prototype E2EE
│   ├── aether-vault/      # Argon2id + XChaCha20-Poly1305 local identity vault [NEW]
│   ├── aether-storage/    # SQLite encrypted-envelope inbox/outbox and retry metadata
│   ├── aether-transport/  # TCP/UDP interchangeable direct transports
│   ├── aether-peer/       # Encrypted profile unlock, P2P listeners, routing, retries
│   └── aether-cli/        # Desktop-first CLI and password prompts
├── docs/
├── examples/
└── .github/workflows/ci.yml
```

## First use — interactive, no passphrase in shell history

```sh
cargo build --workspace
CLI=./target/debug/aether-cli

# Two profiles, each protected by its OWN device passphrase.
$CLI init --dir ./alice
$CLI init --dir ./bob

# Public contact cards are NOT secret; fingerprint verification is required.
$CLI card --dir ./alice --output ./alice-public.json
$CLI card --dir ./bob --output ./bob-public.json
$CLI add-contact --dir ./alice --file ./bob-public.json
$CLI add-contact --dir ./bob --file ./alice-public.json
```

On Windows, run `target\\debug\\aether-cli.exe`. On different PCs, run `init` on
**each own device**; exchange only the public contact card with each other and
verify the full fingerprint through an independent trustworthy channel.

In Bob's `bob-public.json`, find the `id` value and substitute it for `<BOB_ID>`.
Configure addresses directly **on Alice's device** (nothing is uploaded anywhere):

```sh
$CLI add-route --dir ./alice --to <BOB_ID> --name primary-tcp \
  --transport tcp --address 192.168.1.40:7878 --priority 10
$CLI add-route --dir ./alice --to <BOB_ID> --name fallback-udp \
  --transport udp --address 192.168.1.40:7879 --priority 20

# On Bob's PC: listen on reachable LAN interfaces (trusted networks only).
$CLI run --dir ./bob --bind 0.0.0.0:7878 --udp-bind 0.0.0.0:7879

# On Alice's PC, in another terminal:
$CLI run --dir ./alice --bind 127.0.0.1:7888 --poll-ms 250

# Queue a private message on Alice's PC without exposing text in argv/history:
printf '%s' 'Hello Bob via Aether!' | $CLI send --dir ./alice --to <BOB_ID> --stdin
$CLI status --dir ./alice

# On Bob's PC:
$CLI inbox --dir ./bob
```

**Important:** The CLI requests the device passphrase on each invocation. Use
`--passphrase-file /private/path` only for automated tests and local demo tooling;
on Unix the file must have mode `0600`. This option deliberately does NOT allow a
literal `--passphrase` CLI argument or an environment-variable passphrase.

The daemon holds the unlocked identity in process memory for the duration of the
session. A passphrase isn't sent to peers. Encrypt-then-queue occurs **before**
attempting I/O; retries send the **same** envelope and require the recipient's
verified signature before marking local delivery. Paths are not trusted identities.

## Upgrade from v0.4 — explicit identity migration

Old profiles may have `identity.json` containing **unencrypted** private keys.
The new CLI will refuse to unlock this format implicitly. Back up the device
securely first, then on each device separately:

```sh
$CLI migrate-identity --dir ./alice
$CLI migrate-identity --dir ./bob
```

This creates `identity.vault` using a new passphrase and attempts to delete the
legacy file **only after successfully writing the encrypted vault**. It retains
the same identity/fingerprint and existing SQLite messages and routes. It will
never overwrite an existing vault. It cannot scrub filesystem snapshots,
previous backups, journaled writes, crash dumps or copies of the old unencrypted
file; remove obsolete backups using operating-system security controls.

No automatic migration or cloud recovery exists. **Lose the passphrase = lose
access to the identity**, unless you have your own securely protected backup.

## Cryptographic key storage implemented here

- `identity.vault` encrypted with a key derived using **Argon2id**, fixed 64 MiB
  memory, 3 passes, 1 lane, a fresh 16-byte random salt. Format version 1.
- Authenticated local encryption using **XChaCha20-Poly1305**, a fresh 24-byte
  random nonce and domain-separated associated data. Private key fields are
  absent in plaintext from the vault file.
- Vault format, KDF and ciphertext sizes are bounded before key derivation.
  Unsupported parameter sets are rejected rather than obeyed.
- On Unix, new private files use mode `0600`. Loading refuses symlinked vaults
  and vault permissions readable by other users.
- In-process keys and sensitive plaintext buffers use best-effort zeroization;
  this does not guarantee secrets are absent in memory copies, swap or backups.

## Known limitations and roadmap

1. **0.5 (this source):** encrypted on-device identity vault, hidden prompts,
   explicit v0.4 migration, safe `send --stdin`, vault integrity tests.
2. **0.6:** keychain / Secure Enclave / Android Keystore integration; encrypted
   local SQLite metadata and history; secure unlock UX.
3. **0.7:** discovery, session establishment, authenticated peer mobility,
   rate limiting and bounded replay/expiry rules.
4. **0.8:** reviewed Signal-style E2EE integration; real forward secrecy and
   post-compromise security, with compatibility and threat-model review.
5. **1.0:** desktop GUI, cross-platform field testing, packet fuzzing,
   latency/energy benchmarks and documented mobile APIs.

**Build status:** Rust/Cargo were not available in the authoring environment.
The source, manifest files and integration tests are provided but full
compilation/test results **cannot** be claimed until they run on your Mac/CI.

Read [docs/ARCHITECTURE_0_4.md](docs/ARCHITECTURE_0_4.md),
[docs/IDENTITY_VAULT_0_5.md](docs/IDENTITY_VAULT_0_5.md), and
[docs/ZERO_CENTRAL_STORAGE.md](docs/ZERO_CENTRAL_STORAGE.md).
