# Aether MVP 2.9 — Measured encrypted message delivery (source milestone)

> **Release verification:** Source, JavaScript/desktop preview and Python timing-summary checks can run locally. **Rust/Cargo and registry access are unavailable in this environment**, so the new native code and real two-device benchmark are **not yet build- or runtime-verified**. Aether is experimental and must not be used for sensitive communications.

**Architecture invariant:** direct peer-to-peer communication between participating devices. No central message server, mailbox, directory, account database, analytics or telemetry service. Persistent messages, queues, ratchet state and identity vaults remain on devices.

## New in 2.9

- **`aether-cli bench-queue`**: reads one real message from stdin, encrypts it with the existing Olm session, and atomically persists its ciphertext and advanced session state in the local SQLCipher database. Reports `preparation_us`, `olm_encrypt_us`, `local_commit_us`, and `total_us`. No network I/O. **This command creates a real queued message**, not a synthetic mock measurement.
- **`aether-cli bench-delivery`**: attempts **one already queued ratchet packet** to a previously pinned contact via authenticated Noise TCP. Records TCP connect, Noise handshake, transmission + verified receipt wait, sender-side receipt verification and local delivered-status commit. Reuses original ciphertext and does not downgrade to UDP or contact a relay. Failures preserve the queued message and have **no invented success latency fields**.
- **`aether-metrics` delivery report schema**: versioned, privacy-minimized JSON with explicit `delivered`, `failed`, `busy`, `no_pending`, and `no_route` outcomes. Neither private identities nor message text are included.
- **Opt-in local report summaries**: `scripts/summarize_delivery_traces.py` produces min/P50/P95/P99/max from successfully acknowledged delivery reports, *with all failures counted separately*. Source-only Python unit tests can run even without Cargo.
- **Two-real-profile loopback demonstration**: `examples/mvp-2.9-delivery-trace-smoke.sh` exercises queueing, signed-acknowledged delivery, empty outbox, disconnected peer and preserved queued ciphertext on failure.

### Run on a Mac with Rust installed

```bash
cd aether-mvp-2.9
python3 scripts/audit_source.py
python3 -m unittest discover -s scripts/tests -v
python3 scripts/audit_desktop.py
node scripts/test_desktop_ui.cjs
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
bash examples/mvp-2.9-delivery-trace-smoke.sh
```

### Manual profiling with already verified contacts and prekeys

In one terminal, Bob's device listens:

```bash
cargo run -p aether-cli -- listen --dir ./bob --bind 127.0.0.1:7878
```

On Alice's device, after independently verifying Bob's contact card and obtaining a usable prekey:

```bash
printf 'An actual encrypted message' | cargo run -p aether-cli -- \
  bench-queue --dir ./alice --to <PINNED_BOB_FINGERPRINT>

cargo run -p aether-cli -- bench-delivery \
  --dir ./alice --to <PINNED_BOB_FINGERPRINT> --peer 127.0.0.1:7878
```

The commands produce **locally visible JSON only**; they do not upload results. `bench-queue` creates an actual pending message, and `bench-delivery` can deliver it. Both operations have real side effects. Full setup and cleanup are automated by the dedicated loopback smoke script.

Read `docs/MVP_2_9_DELIVERY_PROFILING.md` and `docs/VERIFICATION_2_9.md` for precise metric boundaries, privacy guarantees, test status and limitations. `total_active_us` deliberately **excludes the time a queued message spent offline**, and the receipt-wait segment includes recipient processing, recipient local persistence and network latency together; it is not a separate remote-side measurement. Samples must not be presented as validated production or radio-network performance until the executable passes real-world tests.

---

# Aether MVP 2.8 — Local P2P performance lab

> **Release status:** Rust and native Tauri compilation have **not** been executed in the authoring environment (no Cargo/Rustc and no working Rust registry/toolchain download). Unit/integration tests are included for execution on a Rust-capable machine. **This is experimental source, not a verified binary or security-audited messenger.**

**Architecture invariant:** no centralized servers, message mailboxes, key directories, telemetry, external analytics, or message storage. All durable messages, cryptographic state, queues and contacts are device-local; direct TCP connects to another participant.

## New in 2.8

- **`aether-metrics` shared Rust crate** calculates local-only percentiles from real `std::time::Instant` durations (monotonic process-local time). Bounded to 1–20 observations, nearest-rank method, nearest-rank P50/P95/P99, microsecond precision. Failed authentication/timeout samples are reported separately and excluded from the percentile distribution; 0 successful samples produce `null` latencies.
- **`aether-cli bench-peer`** contacts an **already pinned contact** over a numeric, direct TCP address and performs 1–20 new signed challenge/proof handshakes, measuring *TCP connect + challenge round-trip*. Prints human-readable output or `--json` with schema `aether.bench.authenticated-probe.v1`. Nothing is uploaded, persisted or written to a server.
- **Desktop "Benchmark authenticated RTT"** gives an on-demand, local-only profile-specific benchmark (up to 20 samples) with P50/P95/P99 and failure counts. Network address, permanent identity and plaintext are absent from its statistics report. Locking the profile, changing contacts or updating the route invalidates stale results. The single quick probe from 2.7 remains available.
- **Actual direct batch-attempt timer** measures the wall time of the **manual** Deliver now operation using `Instant`, including per-batch network handshakes and verified receipts. It is *not* per-message end-to-end latency, not offline queue wait, and not benchmark throughput. These distinctions are explicit in the UI.
- **New tests:** percentile edge cases; live local challenge benchmark; offline samples; UI input validation; stale benchmark result after contact switching/lock; CLI loopback benchmark smoke test.

## Run on macOS (working Rust toolchain required)

```bash
cd aether-mvp-2.8
python3 scripts/audit_source.py
python3 scripts/audit_desktop.py
node scripts/test_desktop_ui.cjs
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo check --manifest-path apps/desktop/src-tauri/Cargo.toml
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
bash examples/mvp-2.8-local-benchmark-smoke.sh
```

### Benchmark an actual pinned peer

Start the other device's TCP listener (previously enrolled and verified contact):

```bash
cargo run -p aether-cli -- listen --dir ./bob --bind 127.0.0.1:7878
```

From the sender's computer/profile (in a separate terminal):

```bash
cargo run -p aether-cli -- bench-peer \
  --dir ./alice --to <PINNED_BOB_FINGERPRINT> \
  --peer 127.0.0.1:7878 --samples 10 --json
```

If `--peer` is omitted, the CLI selects the first locally configured TCP route for the pinned recipient. `--json` is optional. A local passphrase prompt unlocks the identity, or for unattended testing use the existing permission-checked `--passphrase-file` option. Results can be redirected into a **local** file; Aether never sends them elsewhere.

**Interpretation:** this measures fresh TCP connection establishment + signed Ed25519 challenge/proof exchange with an already trusted key. It does **not** benchmark Olm encryption, SQLCipher commit, UDP/BLE/LoRa, NAT traversal, offline queue delay or full message-delivery latency. A local `127.0.0.1` RTT must not be presented as realistic LAN/Internet/mesh performance. With only 10 samples, P95/P99 are very unstable; use larger independently repeated experiments for conclusions. Failed probes are a distinct reliability metric and **must not be silently dropped**.

## Verification, limitations and next gate

See `docs/VERIFICATION_2_8.md` and `docs/MVP_2_8_METRICS.md`. The 2.7 protocol, message formats, SQLCipher schema and peer identity model are unchanged. No migration is necessary. For claims of actual application behaviour, first get `cargo check` and the Tauri/native integration tests passing on macOS or the GitHub Actions workflow. Before comparing with C/C++, run identical payloads, crypto implementations, retry conditions and environmental controls, and collect message-level latency distributions, not just handshake RTT.

---

# Aether MVP 2.7 — On-demand authenticated peer reachability

> **Status:** Rust/Tauri source extension; native build and networking tests **not yet verified** in this environment.

MVP 2.7 adds **Check peer identity now** to the desktop peer route panel. It reuses the existing signed discovery challenge protocol for an on-demand authenticated TCP probe of a previously verified contact. A configured address alone is never labelled online. An accepted challenge proves the peer identity responded **at probe time**, but not a permanent live connection or physical proximity. The UI optionally shows **challenge RTT** after successful authentication; this is not message-delivery latency. Results are memory-only; no central server or message persistence. Peer selection, route refresh and locking invalidate any displayed previous probe status.

Run: `node scripts/test_desktop_ui.cjs && python3 scripts/audit_desktop.py` for simulated frontend/static tests; `cargo test --workspace --all-targets && cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml` for the real Rust tests on a machine with Cargo. See `docs/VERIFICATION_2_7.md`.

---

# Aether MVP 2.6 — Local Conversation Timeline and Peer Route Clarity

**Release classification: source milestone, not a verified native binary.** This version builds on the complete MVP 2.5 Rust/Tauri repository. The architecture continues to require **zero centralized message or key storage**. Messages, queues, contacts, and cryptographic state reside exclusively on participating devices. The configured network routes are direct TCP connections, not hosted relay mailboxes.

## What's new in 2.6

- **One chronological desktop conversation view.** Rust reads the bounded, already-encrypted device-local ratchet inbox/outbox and exposes original `sent_at_ms` for the most recent 50 entries **per direction**. The GUI merges incoming and outgoing records and displays them in message-time order, with a stable ID tie-breaker. The timestamp is supplied by the sender; it is **not** proof of receipt time or a trusted clock.
- **Trusted contacts sorted by recent local activity.** The UI shows how many of the *recently returned* outgoing messages are still queued, without trying to estimate network delivery progress or claiming complete historical counts per peer.
- **Honest peer status.** A new Rust `get_peer_route_status` command reads only device-local TCP route configuration for an independently pinned contact. The desktop distinguishes a configured address from an actually reachable or authenticated peer. The background P2P listener's running state is also explicitly only a local status.
- **Delivery clarity.** Outgoing records show `queued · on this device` or `delivered · signed receipt`; the UI deliberately does not decrypt historical outgoing ciphertext as a preview.
- **Lock-time privacy tests.** Late inbox reads and late peer-route checks cannot re-populate the UI after locking. Incoming plaintext is always rendered via `textContent` rather than HTML.

**Not included:** no central server, relay, analytics, key directory, messaging daemon outside the participating devices, new cryptography, network probe, NAT traversal, or schema migration. The 2.5 CLI and direct Noise TCP engine remain in the workspace unchanged except for the version bump and new bounded read helpers.

## Check the source and desktop interface

```bash
cd aether-mvp-2.6
python3 scripts/audit_source.py
python3 scripts/audit_desktop.py
node --check apps/desktop/web/app.js
node scripts/test_desktop_ui.cjs
node --test apps/desktop-preview/tests/*.test.mjs
```

## Native build / two-device validation (requires a working Rust toolchain)

```bash
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
cd apps/desktop
cargo tauri dev
```

Create device-local profiles and exchange signed public contact cards with independently verified fingerprints, as described in the earlier 2.5 steps below. Select a trusted contact in the desktop app to see its recent conversation and locally saved TCP endpoint. Running a local listener is **not** proof that the other device is online. Native Tauri and crypto integration **have not run here**: `cargo`/`rustc` are absent from this environment. Do not use Aether for sensitive communication without independently validating the build and security design.

For the exact test record, see [MVP 2.6 verification](docs/VERIFICATION_2_6.md) and [timeline architecture](docs/MVP_2_6_CONVERSATION.md).

---

# Aether MVP 2.5 — Embedded Desktop P2P Engine (source milestone)

**Architecture remains:** direct device-to-device Noise IK TCP, pinned contacts, Olm ratcheted envelopes, device-local SQLCipher/vault and **zero central servers or central message storage**. The desktop now controls incoming peer connections and v2 outgoing retries, so users do **not** need a separate CLI `listen` or `run` process.

> **Verification:** Frontend JavaScript interaction tests and local source audits passed in this environment. **Cargo, rustc and native Tauri execution are unavailable** here: the new Rust code has not been compiled or run. This is experimental source code, **not a production-secure messenger**.

## New in 2.5

- **Start P2P / Stop P2P** buttons in the desktop window. Native Rust binds the requested local numeric TCP socket first; a failed bind is shown to the user without launching a worker. Default `127.0.0.1:7878` is loopback-only. For access from another device, explicitly select a reachable LAN interface address or `0.0.0.0` and configure firewalls; this exposes an authenticated listener to the network.
- The desktop owns a **cancellable direct TCP accept loop** with at most 32 concurrent handlers. Locking/swapping the profile cancels and awaits the listener, aborts in-flight handlers and releases the socket. The encrypted message database and queued ciphertext are not deleted when the listener stops.
- While running, an **on-device v2-only retry worker** checks the SQLCipher outbox (100–60,000 ms selectable interval). It never downgrades ratcheted v2 messages to legacy v1 or UDP and uses existing signed delivery receipts, per-recipient leases and backoff mechanisms.
- The UI periodically refreshes its **device-local** status/inbox; it never uses hosted APIs, browser storage or unsafe HTML rendering. Late responses after Lock cannot repaint the former profile's inbox.
- Existing manual **Deliver now** is retained. The CLI continues to be useful for profile creation, diagnostics and troubleshooting, but is no longer needed for background inbound messaging while the desktop is unlocked and its P2P engine is running.

### Build on macOS

Install Rust plus the [Tauri 2 prerequisites](https://v2.tauri.app/start/prerequisites/) and use a development build:

```bash
cd aether-mvp-2.5
python3 scripts/audit_source.py
python3 scripts/audit_desktop.py
node scripts/test_desktop_ui.cjs
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
cargo install tauri-cli --version '^2' --locked
cd apps/desktop
cargo tauri dev
```

### First desktop-to-desktop conversation

1. Create each device profile once with the CLI `aether-cli init --dir ./alice` / `./bob`; protect each profile with a separate passphrase and retain backups safely. Extract only public contact cards using `aether-cli card`. Verify the fingerprints through a **separate trusted channel** before importing either card.
2. Open Aether desktop on both computers and unlock each profile. Import and pin each other's verified public contact card under **Trusted contacts**.
3. On Bob's desktop select **Start P2P** and bind to Bob's reachable LAN address, e.g. `192.168.1.40:7878`. On Alice's desktop start P2P on Alice's own reachable address with a distinct address/port. If both peers are on one computer, use two desktop instances with different profile directories and different ports.
4. In Alice's desktop select Bob, save Bob's LAN `IP:port` under **Direct peer route** and send a message. With Bob online, Aether can fetch his signed prekey over Noise TCP if needed. The queued ciphertext is retried automatically by Alice's desktop daemon.
5. Bob's inbox updates through local polling while unlocked. Stop P2P or lock either profile to stop its own inbound listener/worker. Alice's ciphertext remains queued until Bob becomes reachable again; without an intermediary there is no delivery while both endpoints are unreachable.

Never run `aether-cli run` and the desktop's P2P listener on the **same port** at the same time. On LAN, some firewalls or network isolation settings may prevent direct connectivity. Public-internet reachability may require NAT traversal or port-forwarding, which 2.5 does not implement.

## Security / deployment boundaries

The prototype still depends on manual authenticated contact exchange, does not conceal IP addresses or traffic timing, lacks hardened OS keychain integration and comprehensive rollback protection, and has not received a cryptographic audit. A successful transport handshake does not imply human identity verification. A logged-in local user or operating-system compromise can access memory and device storage. Do not use this version for sensitive communications.

Full details: [MVP 2.5 architecture](docs/MVP_2_5_DESKTOP_ENGINE.md) and [verification report](docs/VERIFICATION_2_5.md).

---

## Historical MVP 2.4 documentation (preserved)

# Aether MVP 2.4 — Interactive Desktop Messaging (source milestone)

**Architecture:** Direct P2P · Rust · pinned contacts · vodozemac Olm ratchet · Noise IK TCP · device-local SQLCipher · **no central server or hosted message storage**.

> **Release status:** The 2.4 Tauri/Rust source is written but has **not** been compiled or run in this environment. Node frontend tests, source audits, manifests, and SQL query simulations can run; they are not evidence of a working encrypted messaging app or a cryptographic security audit. Do not use it for sensitive communication yet.

## 2.4 additions

The Tauri desktop window is no longer read-only:

- View locally pinned contacts (only fingerprints are surfaced to the UI).
- Import a signed public contact card **only** after entering an independently verified 64-hex fingerprint. The Rust backend validates the self-signature, pin, and self-import restriction.
- Save a numeric direct TCP endpoint (such as `127.0.0.1:7878`) in this device's encrypted route database.
- Compose 1–2,048 UTF-8 bytes; encrypt with the existing Olm session, storing ciphertext and advanced ratchet state in one SQLCipher transaction. If no session/key exists, an authenticated direct prekey fetch can occur when the peer is reachable. No legacy-message downgrade.
- Queue while offline using a previously usable cryptographic session/prekey, manually attempt `Deliver now` over direct Noise IK TCP, and display signed-receipt delivery status.
- Read up to 50 locally decrypted incoming entries and 50 outgoing ciphertext statuses. Sent message **plaintext is not saved again** just to display it in the UI. The outgoing list shows message IDs and statuses instead.
- Clear visible plaintext and contact data immediately on lock. The Rust backend clears its unlocked profile for new operations; *already-started native I/O may finish after lock* and OS memory remnants are not guaranteed erased.

The desktop app does not launch a background listener. Receive messages by running the existing **Rust CLI `listen` or `run` process** for that same profile on a separate terminal. The CLI and desktop application share the device's encrypted local database. Do not use multiple daemons on the same listener socket.

## Build and try on macOS

Install Rust and the [Tauri 2 prerequisites](https://v2.tauri.app/start/prerequisites/). Native compilation requires network access to download the Rust crates unless they are already cached.

```bash
cd aether-mvp-2.4
python3 scripts/audit_source.py
python3 scripts/audit_desktop.py
node scripts/test_desktop_ui.cjs
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo check --manifest-path apps/desktop/src-tauri/Cargo.toml
cargo install tauri-cli --version '^2' --locked
cd apps/desktop
cargo tauri dev
```

### First direct conversation

1. Create two profiles with the **CLI** (`aether-cli init --dir ./alice`, `aether-cli init --dir ./bob`), using a strong, distinct passphrase for each. For an already-created profile, skip initialization.
2. Export a **public** contact card for each profile with `aether-cli card --dir ./bob --output bob-card.json` and share it outside Aether. Independently confirm fingerprints via a trusted second channel (for instance, by reading them aloud in person). The demo fixture's use of the same card file to obtain its expected fingerprint is **not** safe for real contact enrolment.
3. Unlock Alice in the Tauri window. Under **Add a verified contact**, paste Bob's contact-card JSON and enter the independently confirmed fingerprint.
4. Start Bob's incoming process from a separate terminal: `cargo run -p aether-cli -- listen --dir ./bob --bind 127.0.0.1:7878` (from the project root). Also pin Alice's verified card in Bob's contact list so Bob authenticates Alice. On two computers use Bob's reachable LAN address and configure firewalls accordingly.
5. In Alice's desktop UI select Bob, save `127.0.0.1:7878` as a direct route, type a message, and select **Encrypt & queue**, then **Deliver now**. The send path can fetch Bob's signed prekey directly over Noise if this is their first contact.
6. View Bob's ratcheted inbox with `aether-cli inbox-ratchet --dir ./bob`, or unlock Bob's profile in a second desktop instance and use Refresh.

`aether-cli` may be invoked with `cargo run -p aether-cli -- <command>` from the repo root. Commands prompt for the passphrase through a hidden input. Never paste the passphrase into terminal arguments or command history. Some commands need explicit contact-card fingerprint checks before use.

**Limitations:** This is a Tauri UI source integration, not an independently verified native build. The desktop has manual direct delivery, not an embedded receiving daemon or OS-backed credential manager. A newly initialized pair still needs to exchange their signed **identity contact cards** through an independently authenticated channel; encryption does not prove the human identity behind a public key. Ratchet session handling, OS key storage, rollback detection, and protocol security need additional review.

## Verification

See `docs/VERIFICATION_2_4.md` for exactly which tests ran and which could not. The 2.3 standalone offline diagnostics preview remains under `apps/desktop-preview/`.

---

## Historical MVP 2.3 documentation (preserved)

# Aether MVP 2.3 — First Native Desktop Shell (Source Milestone)

**What is new:** A read-only desktop window at `apps/desktop/` using Tauri 2
and the existing Rust engine. Unlock a device-local encrypted profile, inspect
SQLCipher/ratchet status, and display up to 50 recent messages from the local
ratcheted inbox. No new network service, hosted key directory, relay, or
centralized message storage has been added. The CLI remains the mechanism for
sending messages, contact verification, and background delivery.

**Build status:** This environment has **no Rust/Cargo toolchain and no network
access to install it**. Tauri and the nine existing crates were not compiled.
This archive is a source implementation, not a proven running release. Do not
use it for sensitive communications until the full suite passes and the protocol
receives a security review.

## Verify / build

```bash
python3 scripts/audit_source.py
python3 scripts/audit_desktop.py
node --check apps/desktop/web/app.js
node scripts/test_desktop_ui.cjs

# Requires Rust/Cargo:
cargo check --workspace --all-targets
cargo test --workspace --all-targets

# Requires Rust, Tauri CLI and platform dependencies:
cd apps/desktop
cargo tauri dev
```

More detail: [desktop bridge and security notes](docs/MVP_2_3_DESKTOP_BRIDGE.md).

---

# Aether MVP 2.3 — Offline Desktop Preview + Single Local Snapshot

**Status:** The local HTML/JavaScript desktop-preview and schema tests are executable; **the Rust integration remains an uncompiled source change** in this environment because Cargo/Rustc and Rust registry access are unavailable. Aether is not yet certified for sensitive messaging.

The separate browser-based diagnostic viewer is intentionally **read-only**, with a strict privacy boundary. New Rust CLI command `snapshot` reads device-local SQLCipher health and message status after device unlock, returning a single versioned JSON object containing only aggregate counters. The offline desktop UI accepts a JSON file explicitly selected by the user, validates it against a strict schema and presents a device-status dashboard. It cannot access plaintext, identities, contacts, routes or key material. It does not call a server, expose an HTTP endpoint or make network requests.

## Quick start — working offline UI preview

```bash
# No Cargo, npm or Tauri installation needed for the preview.
# Open this file in Chromium/Chrome/Firefox/Safari:
apps/desktop-preview/index.html

# Schema and offline-boundary checks (require Node 22 and Python 3.11+)
node --test apps/desktop-preview/tests/*.test.mjs
python3 scripts/audit_source.py
```

Click **View demo** to load a clearly labelled fake snapshot. The fake counts are NOT device data.

## Real local diagnostic snapshot (Rust compilation required)

```bash
cargo build -p aether-cli
cargo run -q -p aether-cli -- snapshot --dir ./alice > snapshot.json
# Then open apps/desktop-preview/index.html and explicitly choose snapshot.json.

# CLI + JSON contract smoke test:
bash examples/mvp-2.3-snapshot-smoke.sh
# Full Rust gate (if Cargo is installed):
bash scripts/verify.sh --full
```

Your profile passphrase is prompted for on the device. Keep `snapshot.json` in a private local directory and do not publish it, even though it contains only aggregate counts. The standalone preview is **not** a chat application, live network monitor or a native Tauri executable; a separate, uncompiled Tauri native-shell source project is also included at `apps/desktop/`.

**No central servers, mailboxes, remote message storage, account services or telemetry** were added. All durable messages, ratchets and identity keys stay on participating devices. Read [MVP 2.3 architecture and verification](docs/MVP_2_3_DESKTOP_PREVIEW.md). Previous milestone history follows.

---

# Aether MVP 2.2 — Local Diagnostics & Release Gate

This is a **source milestone, not a verified binary release**. The cryptographic
and network stack from MVP 2.1 is retained. This version introduces stable,
machine-readable local health reports to support a future desktop UI without
introducing any central telemetry or storage.

**There are no hosted accounts, relays, databases, message queues or diagnostic
upload endpoints.** All profiles, traffic state and report values remain on
participating devices.

## New commands

```bash
cargo run -p aether-cli -- doctor --dir ./alice --json
cargo run -p aether-cli -- status-ratchet --dir ./alice --json
bash examples/mvp-2.2-diagnostics-smoke.sh
```

`doctor --json` outputs one JSON object containing SQLCipher health and a small
number of aggregate ratchet record counts. Its schema is
`aether.local-diagnostics.v1`. `status-ratchet --json` exposes queued, delivered
and received counts through `aether.local-ratchet-status.v1`. Neither command
contacts the network or outputs contacts, routing addresses, keys, ciphertext or
message plaintext. Unlocking a profile still requires its device passphrase.

For the release checks and build prerequisites, read
[`docs/MVP_2_2_RELEASE_GATE.md`](docs/MVP_2_2_RELEASE_GATE.md).

## Verification transparency

- Confirmed in this environment: source audit, shell syntax, manifest/YAML
  parsing, diagnostic source-shape checks and archive integrity.
- **Not confirmed:** any Rust compilation, linking, integration test, actual
  SQLCipher or `vodozemac` runtime call, or UI interaction. Cargo and rustc
  are missing and the Rust download host is not reachable here.
- Run `bash scripts/verify.sh --full` **on a machine with Rust installed** and
  save its output before treating this as a working release.

The older README is preserved below for background and commands.

---

# Aether MVP 2.1 — Explicit identity fingerprint verification (source release)

**Security-critical change:** `aether-cli add-contact` now **requires** `--expect-fingerprint` and will not pin an unfamiliar contact until the supplied, independently confirmed fingerprint matches the card's verified Ed25519 identity. It also refuses self-import and malformed fingerprints. **Do not copy the expected value from the same untrusted card**: verify via an independent trusted channel, such as face-to-face QR comparison or a previously authenticated conversation. The demo scripts read local fixture cards because they generate and control both identities; that is **not a safe production enrollment process**.

```bash
# Display/contact ID obtained independently from Bob, not from bob-card.json:
aether-cli add-contact --dir ./alice --file ./bob-card.json \
  --expect-fingerprint <BOBS_INDEPENDENTLY_VERIFIED_64_CHARACTER_ID>

# Dependency-free static checks (NOT a Rust build):
python3 scripts/audit_source.py

# Full Rust build/integration gate requires rustc and Cargo:
bash scripts/verify.sh --full
```

**Upgrade:** No wire format or database changes from 2.0. Existing imported contacts are not retroactively authenticated by this change; independently reverify their fingerprints before relying on them. This update does not address a compromised endpoint, stolen passphrase or unaudited cryptographic code. No centralized server or message storage has been introduced. See [MVP 2.1 release notes](docs/MVP_2_1_VERIFIED_CONTACTS.md).

**Build status:** Rust compilation and tests are unverified until run under a working Cargo toolchain; this is not a production-secure messenger.

---

# Aether MVP 2.0 — Desktop Release Candidate (source only)

**Status:** New v2.0 engineering/source package; Rust compilation and runtime behaviour have **not** been verified in this environment. **Do not use for sensitive communication.** The project is intended to compile into a local-first, direct peer-to-peer CLI messenger; it does not run central servers or store messages centrally.

**What's new:** Hardened device-profile and contact-file path checks, targeted filesystem regression tests, reproducible Cargo verification script and a complete first-contact/offline delivery smoke scenario. See [MVP 2.0 release gate](docs/MVP_2_0_RELEASE_GATE.md) and [verification evidence](docs/VERIFICATION_2_0.md).

```bash
# 1. Inspect workspace without Rust
python3 scripts/audit_source.py

# 2. On macOS/Linux with Rust installed (requires online crate downloads)
bash scripts/verify.sh --full
```

**Upgrade from 1.9:** The protocol and SQLCipher database remain unchanged. Existing profile directories on Unix must be private (`chmod 700`), and stored contact JSON must not be symlinked. Back up the encrypted profile before trying a new build.

---

# Aether MVP 1.9 — automatic authenticated prekeys on first send

> **Experimental source milestone; not Cargo-build verified or security audited.** No central server or message/key storage. Messages, ratchets, private keys and delivery state remain device-local. Only signed *public* prekeys are fetched, directly from an authenticated pinned peer.

MVP 1.9 extends the v1.8 Noise TCP signed-prekey fetching into the default **`send-ratchet`** workflow. Users who have already pinned each other's contact cards can send their first v2 message without manually running `prekey-export` or `prekey-fetch`: Aether reuses cached keys or attempts a bounded authenticated direct prekey fetch over `--peer` or locally configured TCP routes. The new `--no-auto-prekey` flag opts out. After first contact, cached keys support fully offline ratcheted queueing. No fallback to legacy v1 encryption is permitted.

```bash
cargo fmt --all --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
bash examples/mvp-1.9-auto-prekey-demo.sh
```

See [`docs/MVP_1_9_AUTO_PREKEY.md`](docs/MVP_1_9_AUTO_PREKEY.md) for failure behaviour, security boundaries, upgrade notes, and tests. Build verification status is recorded in `docs/VERIFICATION_1_9.md`. Previous milestone documentation follows.

---

# Aether MVP 1.8 — Authenticated direct prekey refresh and parallel Olm sessions

> **Source-only release; Rust build and runtime integration not certified.** Aether does not host a key server, mailbox, relay, central account system, or central message storage. All message envelopes, contact state, ratchets, keys and retry schedules remain on participating devices.

MVP 1.8 adds `prekey-fetch`: retrieve and verify a pinned contact's fresh public Olm prekey directly inside an authenticated Noise TCP session, with no manual JSON file transfer and no central key directory. It also preserves bounded parallel Olm sessions when both peers independently initiate ratchets at the same time, rather than overwriting active sender state.

```bash
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets
bash examples/mvp-1.8-direct-prekey-demo.sh
```

New CLI: `aether-cli prekey-fetch --dir ./alice --to <PINNED_PEER_ID> [--peer 192.168.1.40:7878]`. Both devices must already have exchanged and independently verified public contact cards. The recipient must be listening on a directly reachable address. The newer key is verified and saved only in the sender's local SQLCipher database. Do not use this prototype for sensitive information.

Read [`docs/MVP_1_8_P2P_PREKEY_AND_SESSIONS.md`](docs/MVP_1_8_P2P_PREKEY_AND_SESSIONS.md) for the wire protocol, session limits, security caveats, upgrade steps and tests.

---

# Aether MVP 1.7 — Serverless prekey lifecycle

> **Source milestone / unverified Rust build.** This is not a certified or production-secure messenger. **No central message storage, relay, mailbox or key server.** Stop older client processes and back up each device-local encrypted profile before upgrading.

MVP 1.7 makes prekey export **idempotent by default**, issues a fresh signed bundle when a local key is near expiry or likely consumed, protects unconsumed one-time private keys from account capacity eviction, and detects independent simultaneous initial Olm sessions without overwriting saved ratchets. Public prekeys remain manually exchanged with verified contacts; all durable state stays in device-local SQLCipher. There is no database-file migration command: the new encrypted lifecycle metadata table is created on open.

### Run locally

```bash
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets
bash examples/mvp-1.7-prekey-lifecycle-smoke.sh
```

### New and updated CLI

```bash
aether-cli prekey-status --dir ./alice
aether-cli prekey-export --dir ./alice --output alice-prekey.json
aether-cli prekey-export --dir ./alice --output alice-rotated.json --rotate
```

Each export file must be a new path; prekey files are public, but only independently verified pinned contacts should be trusted. Rotation **does not revoke** old bundles. Previously published private keys are retained for delayed offline messages until they are consumed; if key capacity is exhausted, exports fail safely. **Simultaneous first-session collision recovery remains manual and unsupported**; the new error path does not make that case interoperable.

See [prekey design and limitations](docs/MVP_1_7_PREKEY_LIFECYCLE.md) and [verification](docs/VERIFICATION_1_7.md). Prior milestone documentation follows.

---

# Aether MVP 1.6 — Local integrity and atomic prekey import

> **Source-only milestone:** The Rust workspace has **not** been compiled or run here. This is not a security-certified messenger. No central server stores messages, metadata, or keys.

MVP 1.6 makes signed prekey imports atomic across competing local processes and adds a **fully offline** `aether-cli doctor --dir ./alice` command for checking the local SQLCipher database, ratchet outbox/inbox metadata, and session/account record readability. The CLI prints counts only and never message text or private keys. It cannot detect a consistent restored database snapshot. All existing 1.5 features are retained, with **no database migration required**.

```bash
cargo fmt --all --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
bash examples/mvp-1.6-doctor-smoke.sh
```

See [MVP 1.6 integrity design](docs/MVP_1_6_INTEGRITY.md) and [verification limitations](docs/VERIFICATION_1_6.md). Previous milestone history follows.

---

# Aether MVP 1.5 — Atomic direct-peer delivery coordination

> **Experimental source milestone; Rust build remains UNVERIFIED here.** No central server, relay mailbox, hosted lock service, or central message storage. Do not use for sensitive communications.

## New in 1.5

- **One local sender per peer:** automatic ratcheted retries and manual `flush-ratchet` share an atomic **SQLCipher per-peer outbound lease**, coordinated across processes using the same device profile. Different peers can still send concurrently. Only pinned Noise TCP sessions carry v2 messages.
- **Crash/ownership handling:** each lease has a UUID token and a 120-second expiry; stale owners cannot release a successor's lease. Each network delivery is bounded to 60 seconds and four TCP addresses. Lease recovery and deduplication are intentionally distinct.
- **Safer ratchet state:** outbound encryption, inbound decryption, prekey publication, and retry update transactions now reserve SQLite's writer before reading/changing ratchet state (`BEGIN IMMEDIATE`). Concurrent schema migrations are serialized as well.
- **Ordering and scheduling:** workers refresh the oldest eligible message after claiming a peer, and backoff after a network failure is measured from failure time. Retry sends the **same encrypted Olm packet**, not a new ratchet message.
- **Tests:** owner contention and expiry tests, stale-token fencing, immutable ciphertext, deterministic daemon/manual-lock competition, and a CLI smoke script that runs **two manual senders alongside the background worker**. These are written tests, **not yet executed Rust tests**.

### Run on your MacBook

```bash
cd aether-mvp-1.5
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets
bash examples/mvp-1.5-concurrent-sender-demo.sh
```

**Upgrading an existing profile:** back up the profile directory and **stop all v1.4 processes** first. v1.5 adds only a device-local SQLCipher lease table; existing keys, encrypted message packets, prekeys, sessions and retry metadata are preserved. Mixed v1.4/v1.5 writers are **unsupported**, since 1.4 does not respect the new lease. Read [`docs/MVP_1_5_OUTBOUND_SAFETY.md`](docs/MVP_1_5_OUTBOUND_SAFETY.md) and [`docs/VERIFICATION_1_5.md`](docs/VERIFICATION_1_5.md).

---

## Previous milestone — MVP 1.4

# Aether MVP 1.4 — Automatic, serverless ratcheted delivery

> **Source release; no successful Rust compilation or end-to-end execution has been verified in this environment.** Experimental cryptographic software, not recommended for sensitive communications. **Absolutely no central-server message storage or hosted mailbox.**

## New in 1.4

- **Automatic v2 retries in `aether-cli run`:** a local background delivery pass checks the encrypted ratchet outbox, uses direct pinned Noise TCP routes, and verifies recipient-signed receipts. **No manual `flush-ratchet` needed.** Legacy v1 traffic remains logically separate with no protocol downgrade.
- **Crash-persistent retry deadlines:** `ratchet_outbox` gains two additive SQLCipher columns, `attempt_count` and `next_attempt_ms`. Existing 1.3 encrypted profiles are upgraded in place without rewriting keys, ratchet state or already-encrypted packets. Back up and stop old processes first.
- **Strict per-peer ordering:** a newer queued message cannot overtake an undelivered older v2 message; up to four **different** peers can progress in parallel. TCP-only for v2 (UDP-only routes are ignored).
- **Lost-ACK safety:** retries transmit exactly the same previously committed Olm ciphertext. Signed receipt verification is idempotent; receiver deduplicates retransmissions.
- **Route wake-ups:** a newly configured TCP address or changed authenticated LAN route can make queued packets eligible immediately, without permitting repeated beacons to defeat backoff.
- **Tests and CI:** Rust tests for database migration, restart recovery, scheduling, signed receipts, delivery and UDP non-fallback; a new offline-to-online CLI demo is part of CI.

### Build and try

```bash
cd aether-mvp-1.4
cargo fmt --all --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
bash examples/mvp-1.4-automatic-ratchet-demo.sh
```

A real setup requires separate encrypted Alice/Bob profile directories, independently **verified pinned public contact cards**, and directly exchanged signed Olm prekeys (see 1.3 setup below). Start `aether-cli run` for Alice and `aether-cli listen` for Bob. Alice can queue ciphertext offline using `send-ratchet`; when a direct TCP route becomes reachable, Alice's daemon will retry automatically. Messages and ratchet state are persisted only in device-local SQLCipher. No hosted relay, mailboxes or directory services are used.

**Known limits:** Cargo/Rustc and registry dependencies are unavailable for execution in this environment; only static checks are possible. Concurrent daemon + manual flush still needs an atomic per-peer sending lease to avoid redundant wire sends. This Olm experiment remains unaudited, lacks proper multi-device ratchet recovery, and does not imply post-quantum security. See [MVP 1.4 design and threat notes](docs/MVP_1_4_AUTOMATIC_RATCHET.md).

---

## Previous milestone — MVP 1.3

# Aether MVP 1.3 — Explicit ratcheted messaging over direct Noise TCP

> **Rust source implementation; compilation and runtime remain UNVERIFIED here.** Aether is an experimental, unaudited security prototype, not suitable for sensitive communications. **No central server, centralized directory, hosted mailbox, message history service, or central message storage.**

## What is new in 1.3

- **Actual v2 network delivery**, not only the offline ratchet lab: signed Olm prekeys tied to pinned contact cards; v2 ratchet ciphertext travels inside authenticated Noise IK TCP; sender identity is checked against the Noise peer and signed Olm prekey.
- **Device-local, crash-consistent persistence**: account/session pickle advancement and immutable outgoing ciphertext are committed atomically in local SQLCipher. Recipient stores before signing a receipt; duplicate ciphertext is stored once.
- **Receipt validation bound to ciphertext**: a separate v2 signed acknowledgement binds message UUID, sender, recipient and SHA-256 of the immutable ratchet packet. A recipient-signed receipt must verify before sender marks delivered.
- **Explicit CLI**: `prekey-export`, `prekey-import`, `send-ratchet`, `flush-ratchet`, `inbox-ratchet`, and `status-ratchet`. Legacy `send` remains v1; **v2 commands never auto-downgrade to v1**.
- **Verified-contact requirement**: both devices must independently pin each other's contact cards. They exchange their signed public prekey bundles directly or out of band, not through a hosted service. First-time sessions require a fresh, not-expired prekey bundle.
- **Offline constraint**: ratchet ciphertext queues **only on the sender's device**. v2 delivery is **manual `flush-ratchet` for this milestone**, not automatic; normal `run` accepts incoming v2 packets while its background worker continues to retry legacy v1 only. No relay is used.

### Build and run

```bash
cd aether-mvp-1.3
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets
bash examples/mvp-1.3-ratchet-tcp-demo.sh
```

The v2 demo creates two temporary device profiles, exchanges independently pinned contact cards and signed prekeys, queues ciphertext with Bob offline, then starts his listener, flushes it over direct Noise TCP, verifies his signed receipt, and checks Bob's local ratchet inbox. For a durable profile (assuming both contacts are already pinned):

```bash
# On each device, use YOUR OWN profile path and export its PUBLIC prekey.
aether-cli prekey-export --dir ./device --output ./my-public-prekey.json
# Receive the other user's bundle out of band after verifying their contact card.
aether-cli prekey-import --dir ./device --file ./peer-public-prekey.json
# Bob starts a direct listener on his device.
aether-cli listen --dir ./bob --bind 0.0.0.0:7878
# On Alice's device (pipe plaintext on stdin rather than in process arguments):
printf 'Hello over Olm\n' | aether-cli send-ratchet --dir ./alice --to '<BOB_ID>'
aether-cli flush-ratchet --dir ./alice --to '<BOB_ID>' --peer 192.168.1.40:7878
# On Bob's device:
aether-cli inbox-ratchet --dir ./bob
```

See [MVP 1.3 implementation and security limitations](docs/MVP_1_3_RATCHET_WIRE.md). **Important limitations**: v2 has manual delivery retry rather than background scheduling, a single Olm session per peer (simultaneous sessions not handled), no automatic prekey exchange/replenishment, no robust recovery from restored ratchet backups, and no independent security audit. Olm is not Signal/PQXDH nor post-quantum.

### Verification status

Static checks cover file layout, manifests, YAML, shell scripts and ZIP package integrity. **Cargo and Rustc are not installed in the available environment; no successful build or end-to-end runtime test is claimed.** The GitHub Actions workflow includes the new v2 end-to-end smoke script, but it has not been executed here.

---

## MVP 1.2 and earlier historical details

# Aether MVP 1.2 — Experimental ratcheting E2EE integration

> **Source implementation; build not verified in this environment.** Aether remains a non-production, unaudited prototype. **No central server, no hosted mailbox, no centrally stored data.**
>
> **Critical:** The existing `aether-cli send` / `run` commands still use the **legacy, non-ratcheting message envelope**. Do not treat them as forward-secret. MVP 1.2 introduces an *isolated* ratcheting engine for verification, not a silent in-place protocol migration.

## New in 1.2

- `crates/aether-ratchet`: experimental integration of **Matrix Olm Double Ratchet**, implemented by the externally maintained, Apache-2.0 licensed [`vodozemac` Rust crate](https://docs.rs/vodozemac/0.10.0/vodozemac/olm/index.html). Aether does not implement its own ratchet algorithm.
- **Signed prekey bundles**: an Olm identity key and fresh one-time key are signed by the existing pinned Aether Ed25519 contact key; importing a bundle requires the previously verified `ContactCard`.
- **Separate wire version (v2)**: authenticated routing metadata (`from`, `to`, message UUID, timestamp) is included inside the ratchet ciphertext and checked after decrypting. No dangerous re-interpretation of legacy v1 fields.
- **SQLCipher-only state**: device-local account pickles, session pickles, ratchet outbox and inbox reside in the same locally encrypted `messages.sqlite3` database. No new centralized data storage.
- **Crash consistency**: session advancement and the immutable outgoing packet commit atomically in a SQLite transaction. Retransmission re-reads stored ciphertext; duplicate receives do not advance the receiver ratchet.
- **Tests and demo**: key substitution and expiration refusal, first-message handshakes, response ratcheting, restart recovery, tampered metadata rollback, duplicate retry.

### Try the isolated ratchet laboratory

```bash
cd aether-mvp-2.1
cargo fmt --all --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo run -p aether-ratchet --example two-device-olm
```

The example uses two temporary device profiles and SQLCipher databases. It does not communicate over TCP yet. Existing `aether-cli` direct-P2P behavior is otherwise unchanged. For the older demo: `bash examples/two-peer-demo.sh`.

### What remains before enabling Olm as the default messaging format

1. **Wire integration and migration:** negotiate the v2 packet with supported peers, preserve existing v1 outbox packets, reject downgrade attempts, and implement explicit user-acknowledged migration; never silently change the format.
2. **Contact/key lifecycle:** prekey inventory tracking and replenishment, account/device replacement policy, expiry/replay protection, and a robust single-session-per-pair or multi-session policy for simultaneous initiations.
3. **Delivery semantics:** signed recipient receipts over ratchet packets, interoperable persistent packet retries, out-of-order handling, portable backups, recovery when state is lost or database restore rolls back a ratchet, concurrency locks and transactional inbox presentation.
4. **Security verification:** full Cargo CI, cross-device integration, fuzzing, independent review and privacy/metadata tests.

Important cryptographic qualifiers: Olm Double Ratchet is **not** Signal PQXDH and is **not post-quantum**. Protocol forward secrecy does not imply previously decrypted plaintext or local DB backups are protected after device/OS compromise. Bundle exchange still requires an out-of-band trusted contact fingerprint. See [`docs/MVP_1_2_RATCHET.md`](docs/MVP_1_2_RATCHET.md).

---

## Previous MVP 1.1 features (retained)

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
cd aether-mvp-1.2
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
cargo run -p aether-cli -- add-contact --dir ./alice --file bob-card.json \
  --expect-fingerprint <BOBS_INDEPENDENTLY_VERIFIED_FULL_FINGERPRINT>
cargo run -p aether-cli -- run --dir ./alice --bind 0.0.0.0:7878 --lan-discovery
# In another terminal, queue plaintext securely through stdin (not argv):
printf 'hello Bob\n' | cargo run -p aether-cli -- send --dir ./alice --to '<BOB_ID>' --stdin
```

Both peers must pin each other's public contact card for Noise IK authentication. LAN discovery is opt-in; real devices need reachable direct IP connectivity, firewall permissions and matching discovery settings. A disconnected peer does not receive messages until devices reconnect; the sender retains ciphertext locally.

## Compatibility and security boundary

Legacy messaging still does **not** add a Double Ratchet, PQXDH, MLS or post-compromise recovery. The application-level message envelopes still use the **experimental non-ratcheting scheme** from earlier milestones, even though TCP *transport sessions* use Noise. UDP remains an unaudited datagram adapter carrying encrypted application envelopes without a Noise session. An attacker who compromises long-term device keys may be able to decrypt previously recorded envelopes. Do **not** use this prototype for sensitive communications.

The next cryptography milestone requires adopting a reviewed ratcheting E2EE protocol, per-device session state, protected prekey exchange, replay windows, multi-device handling and migration tests. It should **not** be approximated with an improvised ratchet just to call this “v1.0.” See `docs/MVP_1_0_ENGINEERING.md` and `docs/SECURITY.md`.

## Verification status

This archive contains Rust source and tests, but the authoring environment
lacks `cargo`, `rustc`, and registry connectivity. **No Rust compilation,
execution, or performance measurement has been verified here.** Run the commands
above before using the program. A successful CI run and a security review are
necessary before treating it as a functional security build.
