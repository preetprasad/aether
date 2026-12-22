# Aether

**Private, end-to-end encrypted messaging that runs directly between your own devices. No server, account, phone number or cloud.**

Aether is a research messenger. Your identity is a key pair made on your device, not a phone number or an account. Messages are encrypted on your device and decrypted only on your contact's device. Between the two there is nothing that belongs to anyone else. No relay, mailbox, key directory, analytics service or company database exists in this design. If Aether's authors vanished tomorrow, two people who already have the app could keep talking.

> **Status: experimental and unaudited.** The Rust engine compiles and passes its own tests on macOS (see [Verification](#13-verification-status)). Nothing here has had an independent security review. **Do not use it for anything sensitive yet.**

This README covers the whole project: the problem, the research behind it, every concept the design depends on, how the code works today, what it protects and what it does not, and where it is going. The full research dossier is in [`docs/research/AETHER_RESEARCH_2026.md`](docs/research/AETHER_RESEARCH_2026.md).

---

## Contents

1. [The idea in one paragraph](#1-the-idea-in-one-paragraph)
2. [What "not dependent on anything" means, and its limits](#2-what-not-dependent-on-anything-means-and-its-limits)
3. [Concepts, explained from scratch](#3-concepts-explained-from-scratch)
4. [How a message travels today](#4-how-a-message-travels-today)
5. [Why Aether is pro-privacy](#5-why-aether-is-pro-privacy)
6. [What Aether does NOT protect](#6-what-aether-does-not-protect)
7. [Architecture and code map](#7-architecture-and-code-map)
8. [The research behind Aether](#8-the-research-behind-aether)
9. [Threat model](#9-threat-model)
10. [What is built, simulated, and planned](#10-what-is-built-simulated-and-planned)
11. [Build and try it](#11-build-and-try-it)
12. [How Aether was built](#12-how-aether-was-built)
13. [Verification status](#13-verification-status)
14. [Further reading](#14-further-reading)
15. [License](#15-license)

---

## 1. The idea in one paragraph

Most messengers tie three things together: **who you are** (a phone number or account), **how your words are protected** (encryption), and **how bytes move** (the company's servers over the internet). If the servers go down, are blocked, or are compelled to hand over data, all three are affected. Aether pulls them apart. **Identity** is a key pair that lives only on your device. **Protection** is end-to-end encryption that happens before any network is touched. **Delivery** is a replaceable plug-in that carries opaque encrypted bytes and learns nothing about their content. Today the plug-in is a direct TCP or UDP connection between the two devices. The research plan adds Bluetooth, local Wi-Fi, LoRa radio and satellite-backed gateways later. Changing the delivery path must never change who you are or re-encrypt your conversation.

The research dossier puts the thesis like this: *by separating conversation cryptography from the delivery substrate, identity and end-to-end encryption survive network changes. The hard engineering is safe asynchronous state, discovering who is reachable, bounded forwarding, mobile operating-system limits, and honest delivery semantics in networks that are often disconnected.*

---

## 2. What "not dependent on anything" means, and its limits

### What Aether does not need

| Thing other messengers rely on | Aether |
|---|---|
| A company server that stores or forwards messages | **None.** Devices connect to each other directly. |
| An account, username/password login, or sign-up service | **None.** Identity is a key pair created locally by `aether-cli init`. |
| A phone number or SIM card | **None.** Your ID is the SHA-256 fingerprint of your public signing key. |
| A central key directory ("trust us, this is Bob's key") | **None.** You verify Bob's fingerprint yourself, then pin his key. |
| Prekey/key-exchange server | **None.** Prekeys move only between already-pinned contacts, over the authenticated direct channel or by hand. |
| Certificate authority / TLS PKI | **None.** Connections are authenticated with the contacts' own pinned keys (Noise IK). |
| DNS | **Not required.** Routes are plain IP addresses and ports you pin, or are found on the LAN. |
| Cloud backup, analytics, telemetry, crash reporting, push notifications | **None.** Nothing phones home. |
| The internet as such | **Not required.** Two laptops on the same Wi-Fi network or cable, with no internet uplink, can talk. |

Because there is no central component, there is also no central point to shut down, subpoena, breach, or use to build a picture of who talks to whom.

### What Aether still needs: a physical path

Independence from infrastructure is not magic. The dossier is explicit: **no radio and no reachable path means no communication.** The two devices need *some* way to reach each other:

- **Today:** an IP path. That can be a home LAN, an office network, a direct cable, a Wi-Fi hotspot one device creates, a VPN you control, or the public internet where one side is reachable.
- **Planned:** Bluetooth Low Energy between nearby devices, local Wi-Fi Direct, external LoRa radios, and gateways with satellite backhaul. These are **not built yet** (see [section 10](#10-what-is-built-simulated-and-planned)).

When no path exists, Aether does what it can do honestly. It encrypts the message once, stores the ciphertext durably on the sender's device, and retries with back-off until the contact becomes reachable. It then shows "delivered" only after the recipient's device returns a **signed receipt**. A message is never reported as delivered merely because bytes left your machine.

There is a cost to having no servers. A server-based messenger can hold a message while the recipient is offline. Aether cannot, unless both devices are online at the same time, or a future **peer-owned, opt-in** forwarding device holds the ciphertext. That trade-off is deliberate: the dossier calls it the *zero-central-storage contract* ([`docs/ZERO_CENTRAL_STORAGE.md`](docs/ZERO_CENTRAL_STORAGE.md)).

### The three meanings of "without Wi-Fi"

The research separates these because they are often confused:

1. **Without internet:** radios still work. Local Wi-Fi or Bluetooth links between nearby devices are possible. *Aether works here today over LAN.*
2. **With the Wi-Fi radio switched off:** Bluetooth can still work, and an external LoRa radio can attach over Bluetooth or USB. *Planned.* (Google Nearby Connections is not proof of this case, because it may use Wi-Fi under the hood.)
3. **With every radio and gateway unavailable:** nothing can leave the device. Queuing still helps, because the message goes out when a path returns. *Aether queues today.*

### Connectivity matrix from the research

| Path | SIM needed? | Wi-Fi radio needed? | Internet needed somewhere? | Realistic use | Aether status |
|---|---|---|---|---|---|
| Device ↔ device over LAN / direct IP | No | Yes (or cable) | No | Same building or network | **Built** |
| Device ↔ device over BLE | No | No | No | Nearby devices | Planned |
| Device ↔ device over local Wi-Fi Direct | No | Yes | No | Faster local link | Planned |
| Device ↔ internet path (Wi-Fi or mobile data) | Mobile data only | Optional | Yes | Worldwide where IP exists | Works if one side is reachable; no NAT traversal yet |
| Device ↔ external LoRa node over BLE | No | No | No for local radio | Longer-range local mesh | Planned |
| LoRa → gateway → distant gateway | No | No | Often, at gateways | Cross-region | Research |
| Satellite-backed gateway | No on phone | No on phone | Licensed satellite service | Cross-region backhaul | Research |
| No radio or rendezvous at all | – | – | – | **Local queueing only** | Built (queue) |

Encrypting a payload does not exempt anyone from radio law. LoRa or satellite work must use compliant equipment, frequencies and power. For Western Australia, the dossier points to the ACMA LIPD Class Licence 2025.

---

## 3. Concepts, explained from scratch

This section explains every idea the rest of the README uses. Skip anything you already know.

### 3.1 Public-key cryptography

Each device makes a **key pair**: a *private key* that never leaves the device, and a *public key* it can hand to anyone. Data encrypted to the public key can be decrypted only with the private key. A **signature** made with a private key can be checked by anyone holding the public key, which proves who made it and that nothing was changed. Aether uses two key pairs per identity:

- **Ed25519** (signing): signs contact cards, messages, receipts and discovery beacons.
- **X25519** (key agreement): two parties combine their keys to compute the same shared secret without sending it.

### 3.2 Identity without accounts: fingerprints and contact cards

Your Aether ID is `SHA-256(your Ed25519 public key)`, written as 64 hex characters. This is your **fingerprint**. A **contact card** is a small JSON file holding your fingerprint, both public keys, and your own signature over them. It contains **no** name, phone number, email or address. Anyone can make a card; the signature only proves the card's creator holds the matching private key. It does **not** prove the card belongs to the person you think it does.

### 3.3 Verification and pinning (why Aether forces you to check)

The classic attack on encrypted messaging is the **man-in-the-middle**. Someone hands you *their* key while claiming it is Bob's. Aether blocks the easy version of this:

- `add-contact` **refuses** to import a card unless you also pass `--expect-fingerprint`: the full 64-character fingerprint you got from Bob through a **separate** trusted channel. Examples are reading it aloud in person, scanning it face to face, or a call where you recognise his voice.
- Once imported, the key is **pinned**. A later card that claims the same fingerprint with a different key is rejected. Your own card cannot be imported as a contact.

This is the step servers usually do for you ("the server says this is Bob's key"). Aether puts that trust decision in your hands, where nobody else can quietly change it.

### 3.4 End-to-end encryption (E2EE)

"End-to-end" means plaintext exists only at the two ends: the sender's and recipient's devices. Every hop in between, whether a router, ISP, Wi-Fi owner or future relay, sees only ciphertext. Aether encrypts **before** handing anything to a transport. Transports are treated as untrusted pipes, and no plaintext, session key or identity secret may enter them (research requirement `SEC-01`).

### 3.5 AEAD

**Authenticated Encryption with Associated Data** (Aether uses ChaCha20-Poly1305 and XChaCha20-Poly1305) encrypts data and attaches a tag. Any change to the ciphertext, or to the unencrypted "associated data" bound to it (like sender, recipient and message ID), makes decryption fail. You cannot silently flip bits or re-address a message.

### 3.6 Forward secrecy and post-compromise security

- **Forward secrecy (FS):** if your keys are stolen tomorrow, yesterday's messages stay secret, because each message used a short-lived key that has since been deleted.
- **Post-compromise security (PCS):** after a compromise, security *heals* once fresh key material is exchanged.

A scheme that encrypts every message to the recipient's single long-term key has **neither** property. That is why Aether has two message formats (3.8).

### 3.7 The Double Ratchet, Olm and prekeys

The **Double Ratchet** (from Signal) derives a new key for every message and mixes in fresh Diffie-Hellman exchanges as the conversation goes back and forth. Old keys are deleted (FS), and new exchanges lock out an attacker who once had access (PCS). **Olm** is the Matrix project's implementation of this ratchet. Aether uses the Rust library **vodozemac** (version 0.10.0, Apache-2.0) and does **not** implement its own ratchet.

To start a ratchet while the other person is **offline**, you need one of their **prekeys**: a one-time public key they published in advance. Signal and WhatsApp fetch prekeys from their servers. Aether has no server, so prekeys are:

- signed by the owner's identity key and **expiring**,
- accepted only from an **already pinned** contact,
- exchanged either by hand (`prekey-export` / `prekey-import`) or fetched over the authenticated direct connection (`prekey-fetch`). They are never fetched from a directory.

### 3.8 Aether's two message formats

| | **v1 envelope** (`send`) | **v2 ratchet packet** (`send-ratchet`) |
|---|---|---|
| Crypto | Fresh ephemeral X25519 key per message → HKDF-SHA256 → ChaCha20-Poly1305, plus Ed25519 signature | Olm Double Ratchet (vodozemac) inside an authenticated Noise session |
| Forward secrecy | **No.** Theft of the recipient's long-term X25519 key exposes past v1 messages. | Yes, per Olm's design |
| Transports | TCP (inside Noise) or experimental UDP (signed, not inside Noise) | TCP inside Noise only; never downgrades |
| Use | Legacy and compatibility | **Recommended** |

v2 is never silently downgraded to v1, and the two formats are never mixed.

### 3.9 Noise IK: authenticating the connection itself

Before any message is sent over TCP, the two devices run a **Noise IK** handshake (`Noise_IK_25519_ChaChaPoly_BLAKE2s`, via the `snow` crate). It uses only the keys they have already pinned for each other. There is no certificate authority. The receiver checks the initiator's key against its pinned contacts **before** completing the handshake, so unknown devices are rejected. When both sides hold v3 contact cards the handshake is hybrid post-quantum (`Noise_IKpsk0+psk2` with ML-KEM-768, see `docs/PQ_TRANSPORT.md`) and a downgrade to classical IK is refused. New Olm sessions are also hybrid (3DH plus an ML-KEM-768 secret, "PQXDH-style"; see `docs/PQXDH.md` for what it does and does not give you). Everything after the handshake is encrypted and authenticated again at the transport level. Message envelopes, ratchet packets and receipts all travel inside it. Sessions have idle timeouts and are rotated periodically.

### 3.10 Immutable envelopes and "encrypt once"

When you send, Aether encrypts the message **exactly once**, then saves the ciphertext and the advanced ratchet state **in the same database transaction**. Every retry, on any route, sends **the same bytes**. This matters because re-encrypting on every retry would burn ratchet keys, multiply out-of-order cases, and could leave the sender's and receiver's states out of step after a crash. This is hypothesis **H3** in the research.

### 3.11 At-least-once delivery, deduplication and signed receipts

Networks can lose an acknowledgement after the message actually arrived, so the sender may retry something already delivered. Aether therefore aims for **at-least-once delivery with deduplication**: the receiver stores each message ID durably and renders it once, however many copies arrive. When it has safely stored a message, it returns a **receipt signed with its identity key** for that exact message ID. The sender marks a message "delivered" only after verifying that signature. A receipt cannot be forged by the network, and "the socket accepted my bytes" is never mistaken for delivery.

The research lists the different meanings of "delivered": composed → encrypted and saved → queued → accepted by a local link → held by a relay → **authenticated as received by the target device** → read by the human. Aether currently reports *queued* and *delivered* (signed receipt).

### 3.12 Durable outbox, retry and failover

Outgoing ciphertext waits in a local **outbox** with retry metadata: attempt count, next retry time, and the last error. A background worker (`run`) retries with back-off and leases each item so two workers cannot send the same thing at once. A contact can have several **named routes** with priorities, for example "LAN TCP first, then UDP". Aether tries them in order with the same ciphertext. That is *transport failover*.

### 3.13 Encryption at rest: the identity vault and SQLCipher

- **Identity vault** (`identity.vault`): your private keys, encrypted with **XChaCha20-Poly1305**. The key comes from your passphrase via **Argon2id** (64 MiB memory, 3 passes), a slow, memory-hard function that makes guessing costly. Passphrases must be at least 12 bytes. There is no reset service: lose the passphrase and the identity is gone, by design.
- **Database**: messages, routes, retry state and ratchet sessions are stored in **SQLCipher**, which encrypts every database page. Its key is derived on the device from your unlocked identity (HKDF, domain-separated) and is never written to disk.

### 3.14 Private LAN discovery

Optionally (`run --lan-discovery`), devices can find already-pinned contacts on the same LAN without broadcasting who they are. Each beacon carries a **rotating pairwise token** instead of your fingerprint. The token is derived from the X25519 secret you share with that one contact, plus a 30-second time window. A passive observer sees random-looking tokens that change every 30 seconds and cannot link them to you. Only your existing contacts can recognise them. Beacons are signed and replay-checked. Before a discovered address is used, the two devices complete a **signed challenge-response** over TCP. Discovery never adds new contacts and never carries messages.

### 3.15 Delay-tolerant networking (DTN) and store-and-forward

**DTN** is networking for when no end-to-end path exists right now. Data is carried hop by hop and held until the next contact. Examples are space links, rural areas, disasters and phones that meet only occasionally. Classic strategies include **epidemic routing** (copy to everyone you meet: high reach, high cost, poor privacy), **Spray-and-Wait** (a bounded number of copies), and **PRoPHET** (route by encounter history, which leaks social graphs). Aether today does *direct delivery only*, with no forwarding. The research recommends adding only **opt-in, bounded** forwarding later, so users never unknowingly donate battery, airtime or data to strangers.

### 3.16 Metadata

Encryption hides *what* you say, not necessarily *that* you talked, *when*, *how much*, or *from where*. That information is **metadata**. Aether reduces metadata by having no server, so there is no central log of who messaged whom, and by using rotating discovery tokens. It still cannot hide IP addresses or timing from the network the devices use. See [section 6](#6-what-aether-does-not-protect).

---

## 4. How a message travels today

```mermaid
sequenceDiagram
    participant A as Alice's device
    participant B as Bob's device
    Note over A,B: One-time setup (no server involved)
    A->>B: Swap contact cards (file, QR, USB...)
    Note over A,B: Both compare 64-char fingerprints by another channel, then pin
    A->>B: Exchange signed, expiring prekeys (by hand or prekey-fetch over Noise)
    Note over A: Sending
    A->>A: Olm-encrypt ONCE; save ciphertext + ratchet state in one SQLCipher transaction
    A->>B: Noise IK handshake using pinned keys (unknown keys rejected)
    A->>B: Ratchet packet inside the Noise channel
    B->>B: Verify sender, decrypt, dedupe by message ID, store
    B-->>A: Receipt signed with Bob's identity key
    A->>A: Verify receipt, then mark "delivered"
    Note over A,B: If Bob is offline: ciphertext stays queued on Alice's device; same bytes retried later
```

Nothing in this diagram touches a third party. The only things on the wire are a Noise handshake between two pinned keys and encrypted frames inside it.

---

## 5. Why Aether is pro-privacy

**No data at rest anywhere except your own devices.** There is no server-side message store, contact list, key directory, account database, log or backup. A server breach cannot leak your messages, because the server does not exist.

**No identifiers tied to your real life.** No phone number, email, name or SIM. A fingerprint is a random-looking hash of a key you generated. You can make as many identities as you like.

**You decide who to trust.** Keys are pinned only after you check the fingerprint yourself (`--expect-fingerprint`). No server can quietly swap in a new key for a contact.

**Content is end-to-end encrypted twice on the wire.** A v2 message is an Olm ciphertext inside a Noise-encrypted channel authenticated with both parties' pinned keys.

**Forward secrecy for v2 messages.** The Olm ratchet deletes old message keys, so stealing a device later does not reveal earlier v2 messages.

**Encrypted at rest.** Private keys sit in an Argon2id + XChaCha20-Poly1305 vault. The database is fully SQLCipher-encrypted, and its key is never stored.

**Unknown devices are refused early.** A Noise initiator whose static key is not pinned is rejected before the handshake completes. Inbound connections, message sizes (2,048-byte plaintext, 64 KiB frames) and UDP rates are bounded before any expensive cryptography runs.

**Discovery that doesn't announce you.** LAN beacons use rotating pairwise tokens. Your fingerprint is never broadcast.

**Pairing that resists a swapped card.** Besides the 64-character fingerprint, you can pin a contact with the 60-digit safety number (`safety-number`, `add-contact --expect-safety-number`) or, face to face, the 12-digit pairing code (`safety-number --short`, `add-contact --expect-pairing-code`). `card --qr` prints your public card as a terminal QR code. The 12-digit code is about 40 bits and is only for in-person use; see [`docs/PRIVACY_DEVICE_3_3.md`](docs/PRIVACY_DEVICE_3_3.md).

**An onion address you can verify.** `card --onion <name>.onion:PORT` signs a v3 onion hint into the card (card version 2). A swapped, stripped or added hint fails the signature check. After pinning, the hint becomes a route only if `--tor-proxy` is set.

**Separate identities for separate contacts.** `persona new` and the global `--persona NAME` give each contact its own keys, prekeys and database inside one profile directory. This separates identities. It is not a hidden profile: the persona count is visible on disk and one passphrase opens all of them ([`docs/HIDDEN_PROFILE.md`](docs/HIDDEN_PROFILE.md)).

**No telemetry.** The benchmark commands (`bench-peer`, `bench-queue`, `bench-delivery`) are opt-in, local only, and print results to your own terminal. The desktop preview never caches plaintext in browser storage.

**Fail-closed by default.** Unknown vault formats, unencrypted legacy databases, unsupported protocol versions, tampered cards and stale prekeys are rejected rather than handled loosely. There is no silent fallback to weaker encryption.

**Open source, MIT-licensed.** Anyone can read the code and check these claims.

---

## 6. What Aether does NOT protect

Honesty about limits is part of the design. From [`docs/SECURITY.md`](docs/SECURITY.md) and the research threat model:

| Exposure | Status |
|---|---|
| Your IP address | **Hidden from the contact over Tor:** with `--tor-proxy` every outbound connection goes through Tor and contacts are reached at `.onion` addresses. Without a proxy, internet (public/DNS) dials are refused unless `--allow-direct-internet`; LAN paths stay direct and show your LAN address. ([`docs/PRIVACY_NETWORK_3_3.md`](docs/PRIVACY_NETWORK_3_3.md)) |
| Timing and size of traffic | **Partly hidden.** Sizes are padded to 512/2048/8192/32768-byte buckets; opt-in send jitter, opt-in batching (`--batch-ms`) and sparse cover traffic (by default only on AC power, `--cover-when`). A global observer can still correlate timing. |
| That two people are talking (traffic analysis) | **Reduced, not eliminated.** Tor hides who connects to whom from local observers, but Tor is not a mixnet: an adversary watching both ends can correlate. |
| Linking two delivery attempts of the same message | Each attempt runs in a fresh Noise session, so retries share no wire bytes (tested). Per-route inner re-wrapping (TISM) is not built. |
| Linking your personas or profiles | Separate keys and databases, but a shared IP, listening port or onion address links them. Use one onion per persona. The CLI does not warn about reuse. ([`docs/HIDDEN_PROFILE.md`](docs/HIDDEN_PROFILE.md)) |
| That you use a second persona | **Not hidden.** The count, sizes and timestamps of `personas/<hash>/` are visible on disk, and one passphrase opens all personas. |
| Your device's Wi-Fi MAC address | Outside Aether. Turn on per-network MAC randomization in the OS ([`docs/MAC_RANDOMIZATION.md`](docs/MAC_RANDOMIZATION.md)). |
| v1 envelope headers (`from`, `to`, timestamp) on experimental **UDP** | Signed and AEAD-bound, but **not encrypted** on the wire. Use v2/TCP. |
| v1 messages if the recipient's long-term key is later stolen | **No forward secrecy** for v1 |
| Contacts on disk | Stored inside the encrypted SQLCipher database (legacy card files are migrated in). |
| A device that is unlocked, or malware running on it | **Not protected.** Plaintext is visible on screen and in memory. |
| An attacker with both your database files and your passphrase | Can read your stored history |
| Old OS snapshots and backups made before encryption | Not retroactively protected |
| Post-quantum attackers | Olm and X25519 are **not post-quantum** |
| Rollback of the device's state to an old backup | Not fully solved; may reuse ratchet state |
| Recovery after losing a device or passphrase | **None.** The identity is gone, by design. |
| Hardware key storage (Secure Enclave, Keystore, HSM) | Not implemented |
| Independent audit, fuzzing campaign | **Not done** |
| Pairing code strength | The 12-digit code is about 40 bits; a live double card swap needs about 2^20 work. Use the 60-digit safety number for anything but in-person pairing. |
| Human verification in the GUI | CLI enforces the fingerprint check; the desktop UI still lacks a full verification screen |

Attack by attack, with the test that checks each defence and the risk that remains: [`docs/ATTACKS.md`](docs/ATTACKS.md).

---

## 7. Architecture and code map

### 7.1 Layers

```mermaid
flowchart TB
    UI["Presentation<br/>aether-cli, Tauri desktop app"] --> CORE["Identity, contact cards, v1 crypto<br/>aether-core"]
    UI --> RAT["Olm ratchet, prekeys, v2 packets<br/>aether-ratchet"]
    CORE --> VAULT["Passphrase vault<br/>aether-vault"]
    CORE --> STORE["SQLCipher outbox/inbox, routes, retries<br/>aether-storage"]
    RAT --> STORE
    STORE --> PEER["Delivery engine: listener, retry worker,<br/>receipts, failover - aether-peer"]
    PEER --> SESS["Noise IK sessions<br/>aether-session"]
    PEER --> TX["Transport adapters<br/>aether-transport"]
    PEER --> DISC["Private LAN discovery<br/>aether-discovery"]
    TX --> TCP[TCP]
    TX --> UDP["UDP (experimental)"]
    TX -.-> BLE["BLE (planned)"]
    TX -.-> LORA["LoRa / satellite gateway (planned)"]
```

**Design invariant:** the identity and encryption layers never know which transport carries a message. A transport receives an opaque byte frame plus non-secret routing hints and returns only what it actually knows. "Accepted by the socket" is never reported as "delivered".

### 7.2 Repository layout

| Path | What it is |
|---|---|
| `crates/aether-core` | Identities, contact cards, fingerprints, v1 envelope crypto, signed receipts, discovery token derivation, wire types and size limits |
| `crates/aether-vault` | Argon2id + XChaCha20-Poly1305 identity vault |
| `crates/aether-storage` | SQLCipher database: outbox, inbox, routes, retry and lease state, migrations |
| `crates/aether-ratchet` | vodozemac/Olm integration: signed prekey bundles, sessions (max 8 per peer), v2 packets, transactional ratchet store |
| `crates/aether-session` | Noise IK handshake and framed encrypted transport |
| `crates/aether-transport` | `Transport` trait with TCP and UDP adapters |
| `crates/aether-peer` | Listener, automatic retry worker, failover, receipt verification, prekey fetch, cancellable desktop engine |
| `crates/aether-discovery` | Opt-in private LAN discovery with rotating pairwise tokens |
| `crates/aether-metrics` | Local-only timing and delivery profiling (no telemetry) |
| `crates/aether-cli` | The `aether-cli` command-line app |
| `apps/desktop` | Tauri 2 desktop app that embeds the engine in-process |
| `apps/desktop-preview` | Offline HTML preview fed by a privacy-minimised `snapshot` |
| `examples/` | Runnable end-to-end scripts (two-peer, failover, ratchet, discovery, prekeys, verification) |
| `scripts/` | Release gate, source audits, environment doctor, bootstrap |
| `docs/` | Per-version design decisions, security notes, verification records, [research dossier](docs/research/AETHER_RESEARCH_2026.md) |

### 7.3 Delivery state

```mermaid
stateDiagram-v2
    [*] --> Queued: encrypt once + persist atomically
    Queued --> Sending: retry worker leases item
    Sending --> Queued: no route / link error / no valid receipt (back-off)
    Sending --> Delivered: recipient-signed receipt verified
    Delivered --> [*]
```

---

## 8. The research behind Aether

Two long research studies came before the code:

1. **The Aether research dossier** (October 2026), included in full at [`docs/research/AETHER_RESEARCH_2026.md`](docs/research/AETHER_RESEARCH_2026.md). Sections 8.1–8.9 summarise it.
2. **"Transport-Independent End-to-End Encrypted Messaging Across BLE, Wi-Fi, LoRa, Satellite and Internet"**, which names its design *TISM*. It goes deeper on identity rotation, metadata protection, radio hardware and battery use. Section 8.10 summarises it.

Both were written during the earlier prototyping phase in Codex. The history of that phase is in [section 12](#12-how-aether-was-built).

### 8.1 Executive conclusions

1. A permanent cryptographic identity can be independent of SIM, phone number, IP address and radio address.
2. An encrypted conversation can survive transport changes if the sender builds and stores an immutable envelope once and hands the *same* bytes to any transport.
3. End-to-end encryption does not provide routing or delivery. You still need discovery, queues, retries, key distribution and authenticated receipts.
4. No radio or infrastructure means no communication. Queuing is all that is left.
5. Worldwide delivery cannot be guaranteed. Even a satellite gateway needs a reachable endpoint at the other end.

### 8.2 Primary research question

> Can a messaging architecture preserve **authenticated identity and cryptographic conversation state** across heterogeneous, intermittent transports while improving delivery probability and tail latency, under bounded bandwidth, storage, energy and metadata-exposure budgets?

| ID | Sub-question | How it is evaluated |
|---|---|---|
| RQ1 | Can a conversation stay cryptographically continuous during IP↔BLE handover? | Same fingerprints, same session, same ciphertext IDs, replay handling |
| RQ2 | Does persistence plus store-and-forward improve delivery during outages? | Deadline delivery ratio over matched failure traces |
| RQ3 | Does adaptive path selection beat fixed priority? | P50/P95 delay, delivery ratio, bytes, energy, variance |
| RQ4 | How do radio MTU and packet loss affect encrypted framing? | Reassembly success, retransmission overhead, queue occupancy |
| RQ5 | How much does multi-copy forwarding help versus cost? | Direct vs bounded Spray-and-Wait vs opportunistic |
| RQ6 | What metadata can observers and relays still infer? | Identifiers, timing, sizes, contact graphs |
| RQ7 | Are phone-only background relays practically reliable? | Foreground/screen-off/background tests per OS and device |
| RQ8 | How robust is identity/prekey bootstrapping without a live server? | Air-gapped first contact, stale prekeys, malicious directory simulation |

### 8.3 Hypotheses (untested, not results)

- **H1:** With several partly available transports, multi-transport retries improve the deadline delivery ratio over internet-only.
- **H2:** An adaptive scheduler lowers airtime and cost per successful delivery compared with blind replication, at a target delivery ratio.
- **H3:** Persisting the *same* encrypted envelope across retries reduces crypto-state divergence and duplicate rendering compared with re-encrypting per path. *(Aether's design is built on this.)*
- **H4:** Mobile OS background limits, more than routing quality, decide whether phone-to-phone mesh is available.

These need measured outcomes, repeated runs and confidence intervals before anyone calls them proven.

### 8.4 Literature and standards that shaped the design

- **Asynchronous E2EE:** Signal's [PQXDH](https://signal.org/docs/specifications/pqxdh/) and [Double Ratchet](https://signal.org/docs/specifications/doubleratchet/) specifications. These motivate prekeys, skipped-key limits and "the ratchet belongs to the conversation, not the link". Group messaging via [MLS, RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html), with the delivery-service separation from [RFC 9750](https://www.rfc-editor.org/rfc/rfc9750.html), is deferred. Libraries considered: [libsignal](https://github.com/signalapp/libsignal) (AGPLv3, external use unsupported), [OpenMLS](https://github.com/openmls/openmls), [libsodium](https://doc.libsodium.org/) (primitives, not a protocol), and vodozemac (chosen).
- **Delay-tolerant networking:** [Bundle Protocol v7, RFC 9171](https://www.rfc-editor.org/rfc/rfc9171.html) and [BPSec, RFC 9172](https://www.rfc-editor.org/rfc/rfc9172.html). Aether borrows the principles (lifetimes, custody, persistent storage) without claiming wire compatibility. Routing baselines: [Epidemic Routing](https://www.csl.mtu.edu/cs5461/www/Reading/Vahdat-TR99-epidemic.pdf), [Spray and Wait](https://doi.org/10.1145/1080139.1080143), [MaxProp](https://doi.org/10.1109/INFOCOM.2006.228), [PRoPHET, RFC 6693](https://www.rfc-editor.org/rfc/rfc6693.html).
- **Transport-modular systems:** [Briar](https://briarproject.org/) (offline sync over Bluetooth/Wi-Fi/Tor, the closest conceptual relative), [Reticulum](https://reticulum.network/manual/) (addressing across IP, LoRa and packet radio), [Meshtastic](https://meshtastic.org/) (LoRa mesh, to be treated as untrusted transport), and [rust-libp2p](https://github.com/libp2p/rust-libp2p) / [Iroh](https://github.com/n0-computer/iroh) (IP peer-to-peer and NAT traversal ideas).
- **What the literature does not solve together:** mobile background operation, asynchronous ratcheting with verified contacts, no-internet bootstrap, BLE↔IP handover, constrained LoRa gateways, metadata minimisation, reproducible energy and delivery benchmarks, and a credible native UX. Integrating and evaluating across these boundaries is Aether's contribution. It is **not** a new encryption algorithm.

### 8.5 Design rules taken from the research

- **Encrypt once per logical message.** Retries reuse the committed ciphertext.
- **At-least-once attempts, with deduplication at the recipient.** Rendering is idempotent.
- **Authenticated receipts only.** A local link write or relay "200 OK" is never "delivered".
- **No silent plaintext fallback** and no crypto downgrade to fit a small radio packet.
- **Separate the immutable application envelope from a mutable forwarding wrapper** (next hop, hop limit, expiry hint, fragmentation). Forwarding fields can never change sender, recipient, conversation or payload.
- **Transport selection** in three stages:
  1. A hard eligibility filter: consent, route, MTU, TTL, airtime and cost.
  2. A soft ranking that minimises a weighted cost over the eligible paths: delay $\hat{D}$, energy $\hat{E}$, monetary cost $\hat{C}$, bytes/airtime $\hat{B}$ and metadata exposure $\hat{M}$. Weights must come from measurement and user consent, not guesses.
  3. Handover with hysteresis, so links don't flap. Path changes never re-encrypt.

$$J(p)=w_d\hat{D}(p)+w_e\hat{E}(p)+w_c\hat{C}(p)+w_b\hat{B}(p)+w_m\hat{M}(p)$$

- **Fragmentation for small radio frames** must bound reassembly (counts, timeouts, quotas) and verify the reassembled envelope end to end. A fragment CRC is not authentication.
- **Gateways never hold chat keys.** Radio-link ACKs, gateway-queue ACKs and recipient ACKs stay distinct. Any relay must be replaceable, or the "decentralised" claim is false.
- **Five separate identity concepts:** human label (untrusted), long-lived account identity, device identity, conversation/session identity, and rotating routing endpoint. A routing address should never reveal the stable user identity.

### 8.6 Mobile platform findings

- **Android first** for BLE work. That means explicit runtime permissions, scoped scans, foreground-service limits, and testing on physical devices because behaviour varies by manufacturer and power mode.
- **iOS** is a separate research target. Background Bluetooth is constrained. Since iOS 26, a Live Activity can keep some Core Bluetooth operations running, but that does not guarantee an always-on mesh.
- **UX rules:** show "Queued on this device", "Accepted by relay", "Received by contact device" and "Read" as distinct states. Show which path (Internet, Nearby Bluetooth, Gateway) is in use. Warn loudly on key changes. Never claim "delivered worldwide" from a local radio write.

### 8.7 Experiments the research requires

| Exp. | Setup | Baseline | Candidate | Required result |
|---|---|---|---|---|
| E1 | Two phones, controlled IP loss | IP only | IP→BLE fallback | Deadline delivery ratio, switch delay |
| E2 | Both transports vanish, then return | No persistence | Persistent encrypted queue | Replay-safe eventual rendering |
| E3 | Same message arrives on two links | Naive acceptance | Durable dedup + ACK | Exactly one rendered item |
| E4 | Fake relay swaps the recipient's key | Blind directory | Fingerprint-verified binding | No silent trust switch |
| E5 | Simulated variable loss and cost | Fixed priority | Adaptive scheduler | Delay/cost/energy trade-off |
| E6 | BLE background lifecycle | Foreground | Background modes | Actual availability by OS/device |
| E7 | Optional LoRa nodes | Unfragmented short message | Bounded fragmentation | Payload budget, loss |
| E8 | Gateway partitions | Direct only | Store-and-forward | Delivery, storage, congestion cost |

Metrics: deadline delivery ratio, creation-to-receipt latency (median, P95), transport-switch time, bytes and airtime per delivered message, battery and CPU, duplicates (packet copies vs decrypt attempts vs UI renders, counted separately), queue backlog, and security outcomes (rejected malformed frames, replays, key substitutions, fuzz findings).

### 8.8 Roadmap from the research

| Stage | Goal |
|---|---|
| 0 | Reconcile the starter code; reproducible build, CI, threat model |
| 1 | Real IP and persistent state; offline-recipient demo |
| 2 | Native BLE and real failover (internet → BLE in the same chat) |
| 3 | Reviewed E2EE library, prekeys, transactional ratchet state, signed receipts, key-change warnings |
| 4 | Seeded simulator and an empirical networking report or paper |
| 5 | Raspberry Pi + LoRa/Meshtastic gateway with measured airtime |
| 6 | iOS and satellite-backhaul feasibility |

**Definition of success (first credible release):** two physically separate devices keep an authenticated identity and conversation while exchanging opaque E2EE messages over real paths. Interrupted delivery is durably queued, retries are idempotent, receipts are authenticated, and failover is measured and reproducible.

### 8.9 Where the code differs from the dossier

The dossier recommends **Android first, with an optional internet relay plus BLE**. The code took a stricter path on the server question and a different one on platform. It is a **Rust engine with a desktop app**, and it has **zero central storage by design**, so there is no relay at all, not even an optional one (see [`docs/BLUEPRINT.md`](docs/BLUEPRINT.md)). Stages 1 and 3 above are largely implemented in that form: persistent state, Olm ratchet, signed prekeys, transactional state, signed receipts and verified contacts. Stage 2 (BLE) and later stages are not started. The engine is portable Rust so it can be wrapped for Android and iOS later.

### 8.10 The second study: TISM

The second study proposes a layered design it calls **TISM (Transport-Independent Secure Messaging)**. It is a design proposal, not a standard.

```text
Human identity / root key
        │
Device credentials and verification
        │
Session establishment + ratchet
        │
End-to-end encrypted message (encrypted ONCE)
        │
Per-route privacy/delivery wrapper (fresh for each attempt)
        │
Store-and-forward bundle manager
        │
Path scheduler / handoff manager
        │
BLE · Wi-Fi / Wi-Fi Aware · LoRa · Satellite · IP
```

**Its central rule:** a user's identity, conversation session and encryption state must never come from a SIM, phone number, IP address, MAC address, Bluetooth address, LoRa node ID or satellite terminal ID. It splits the questions cleanly:

- **Identity** answers "who is this?"
- **The ratchet** answers "is this message really part of our conversation?"
- **Routing** answers only "where can I send these opaque bytes next?"

**Identity and rotation.** The study recommends three layers:

- an **account root key**, where `AccountID = hash(root public key)`;
- **per-device credentials** signed by the root, so each device can be revoked on its own;
- short-lived **reachability records** that hold transport hints.

These rotate on three schedules:

- **Transport addresses** rotate aggressively and carry no identity.
- **Device keys** rotate periodically, or after a compromise.
- **Root keys** rotate rarely. If a root key is stolen, no cryptography alone can prove the new key is genuine, so contacts must re-verify in person or by another trusted channel.

*Aether today has one identity per device, with no root/device split.*

**Session crypto.** The study recommends Signal's **PQXDH** handshake, then the **Triple Ratchet**, which adds post-quantum protection, rather than a new home-made handshake. Aether instead uses **Olm** through vodozemac. Olm is a reviewed, Rust-native Double Ratchet with a licence Aether can use, but it is not post-quantum. Aether patches a vendored copy of vodozemac so that new Olm sessions mix an ML-KEM-768 secret into the 3DH root key ("PQXDH-style", see `docs/PQXDH.md`). The ratchet steps after that stay classical; the Triple Ratchet (SPQR) is future work.

**Never reuse the same visible packet on two paths.** Encrypt a message once, then wrap that ciphertext in a **fresh, randomly re-encrypted delivery wrapper** for every attempt. Each wrapper gets a new attempt ID and a new fragmentation layout. That way a radio observer on BLE and another on LoRa cannot link the two attempts by matching bytes. *Aether does not do this yet: retries currently resend identical bytes, inside a fresh Noise session on TCP.*

**A normative rule for transport adapters.** Adapters must not:

- see plaintext;
- hold ratchet keys;
- create or rotate identities;
- advance ratchets;
- change authenticated message contents.

Aether's `Transport` trait follows this rule.

**Metadata protection, beyond content encryption:**

- *Sealed sender.* The sender's identity goes inside the recipient-encrypted envelope. A hop sees only the version, a next-hop or rendezvous token, an expiry, a padded length class and a hop count.
- *Onion routing* on internet paths, so no single relay sees both ends. LoRa meshes get only short onion segments, because every byte of airtime costs.
- *Mixing, padding and cover traffic* (as in the Loopix design), applied according to the link:

| Technique | Internet / charging | BLE | LoRa | Satellite |
|---|---|---|---|---|
| Size padding | Strong | Moderate | Small buckets only | Small buckets only |
| Batch delay | Yes | Yes | Within latency budget | Sometimes |
| Dummy/cover packets | Optional | Limited | Normally off | Normally off |
| Multi-hop onion routing | Strong candidate | Possible | Short paths only | Gateway-side |

- *Relays that are untrusted by construction.* A relay stores only an opaque blob, a next-hop token, an expiry, a priority and its custody state. It can still drop, delay or correlate traffic. Using several paths improves availability, but nothing can force a relay to forward.

**Radio and hardware realities:**

- **Wi-Fi without an access point is possible.** Android **Wi-Fi Aware** gives direct nearby networking with no internet. If the Wi-Fi radio is switched off, the scheduler just drops that adapter from its options. Nothing about identity or the session changes.
- **LoRa is not LoRaWAN.** A peer-to-peer mesh needs its own LoRa adapter. A prototype radio is an **SX1262**-class module that the phone reaches over BLE or USB. Radio settings must come from signed, region-specific profiles.
- **Satellite** is a gateway, not a phone feature. An **Iridium Short Burst Data**-class modem carries only a few hundred bytes per transaction. That makes it a good stress test: an envelope that fits there fits anywhere.
- **Example gateway:** phone → BLE/USB → outdoor box with an SX1262 radio, a satellite modem and Ethernet/Wi-Fi. The gateway never holds conversation keys.

**Battery policy.** Treat radios as event sources, not things to scan constantly:

- **Screen on, chat open:** aggressive BLE and Wi-Fi discovery.
- **Screen off:** OS-supported, event-driven BLE and sparse LoRa check-ins.
- **Critical message:** briefly widen discovery and allow the expensive satellite path.
- **Charging:** act as a relay and allow larger mix batches and cover traffic.

**Recommended stack.** The study recommends:

- a shared **Rust core** for identity, sessions, the queue, a compact deterministic **CBOR** wire codec, fragmentation, replay protection, the scheduler, DTN custody and the privacy envelope;
- thin native layers in **Kotlin** (BLE, Wi-Fi Aware, accessories) and **Swift** (CoreBluetooth, Network framework);
- **Rust gateway firmware** where the hardware allows.

Aether's code follows the Rust-core part. It uses JSON on the wire for now, not CBOR.

**Honest limits the study states.** A low-power radio messenger cannot stop RF jamming. Fully permissionless meshes are open to Sybil and resource abuse. Strong traffic-analysis resistance costs energy, bandwidth and latency. Maximum anonymity, maximum battery life and minimum latency cannot all be had at once.

---

## 9. Threat model

**Assets:** identity private keys, ratchet secrets, message content, contact verification state, the local database, metadata (who, when, where) and pending messages.

**Adversaries considered:** honest-but-curious or malicious networks and relays, neighbouring radio observers, active packet injectors, a contact whose device was stolen, and someone with physical or malware access to your device.

| Threat | Control in Aether | Residual risk |
|---|---|---|
| Network reads messages | E2EE (Olm) inside Noise | Timing, size and IP addresses visible |
| Someone substitutes a contact's key | Mandatory out-of-band fingerprint check, pinning, re-import rejected | A careless first verification is still vulnerable |
| Unknown device connects | Noise IK rejects unpinned initiators before handshake completion | Port scanning reveals a listener exists |
| Replayed or duplicate packets | Message-ID dedup, exact-match duplicate check that does not advance the ratchet, discovery replay cache | Storage pressure under attack |
| Crash between encrypting and queueing | Ciphertext and ratchet state committed in one transaction | OS-level rollback of storage |
| Oversized or flooding input | Frame and plaintext caps, connection permits, UDP rate limits, idle deadlines | DoS remains possible |
| Stale or forged prekeys | Signed, expiring bundles accepted only from pinned contacts | Async trust bootstrap is inherently hard |
| Stolen powered-off device | Argon2id vault + SQLCipher | Weak passphrases can be guessed |
| Compromised running device | Out of scope | Plaintext visible to malware |
| Tracking your IP address | `--tor-proxy` sends every outbound dial through Tor; `.onion` routes fail closed; onion hints are signed into the card | Tor is not a mixnet; a global observer can correlate timing |
| Swapped contact card at first contact | Safety number, 12-digit pairing code or fingerprint, one of which is required | The pairing code is about 40 bits; compare the 60 digits when not in person |
| Linking your identities to each other | Personas and separate profiles have independent keys | Shared IP, port or onion links them; count of personas visible on disk |
| Tracking across LAN discovery | Rotating pairwise tokens, no fingerprint in beacons | Contacts can recognise you; IPs visible |

**Explicit non-goals for now:** anonymity against a global passive adversary, guaranteed delivery or real-time latency, emergency-service reliability, bypassing radio physics or spectrum law, multi-device sync and backup recovery, groups, and guaranteed background operation on phones.

**Security requirements carried over from the research:** `SEC-01` no plaintext or secrets enter transports. `SEC-02` identity changes are visible. `SEC-03` content is bound to sender, recipient, conversation and protocol version. `SEC-04` metadata is minimised but never called anonymous. `SEC-05` malformed, duplicate and expired input fails closed with bounded resources. `SEC-06` key and message state survive crashes. `SEC-07` no Signal-like claims without reviewed tests. `SEC-08` no sensitive logging or telemetry.

---

## 10. What is built, simulated, and planned

| Capability | Status |
|---|---|
| Local key-pair identity, no account or phone number | **Built** |
| Passphrase vault (Argon2id + XChaCha20-Poly1305) | **Built** |
| SQLCipher whole-database encryption | **Built** |
| Mandatory out-of-band fingerprint verification and pinning | **Built** (CLI) |
| v1 envelopes (ephemeral X25519 + ChaCha20-Poly1305 + Ed25519) | **Built** (legacy, no FS) |
| Olm Double Ratchet v2 messages via vodozemac | **Built** |
| Signed, expiring prekeys; direct prekey fetch over Noise; automatic refresh | **Built** |
| Noise IK authenticated TCP sessions | **Built** |
| Durable outbox, automatic retry with back-off, leases | **Built** |
| Recipient-signed delivery receipts, deduplication | **Built** |
| Multiple prioritised routes, TCP→UDP failover | **Built** |
| Private LAN discovery (rotating tokens, IPv4 multicast) | **Built** |
| Local-only metrics and delivery profiling | **Built** |
| Tor transport through an external SOCKS5 proxy; fail-closed `.onion` routes | **Built**; live Tor test 18/18 |
| Signed onion hint in the contact card (`card --onion`) | **Built** |
| Terminal QR for the fingerprint, 12-digit pairing code, safety numbers | **Built** (CLI) |
| Personas: several identities in one profile directory | **Built**; not a hidden profile |
| Size padding, opt-in send jitter and cover traffic, minute-rounded timestamps | **Built** |
| Batch 3: ephemeral listen port by default, `--batch-ms` batching, `--cover-when`, legacy contact files overwritten before removal, desktop app dials through `AETHER_TOR_PROXY` | **Built** ([details](docs/PRIVACY_BATCH3_CODE.md)) |
| Panic wipe, retention purge, Keychain pepper (macOS) | **Built** |
| Embedded Tor (arti) | Not built; see [`docs/ARTI_EVALUATION.md`](docs/ARTI_EVALUATION.md) |
| Tauri desktop app with embedded engine | **Built**; GUI acceptance on two machines pending |
| Cross-machine test driver (Mac ↔ Linux VM over IPv6) | Script written (`examples/cross-vm-parallels.sh`), **not yet run** |
| NAT traversal / reaching peers behind home routers | Not built |
| BLE transport | Planned |
| Wi-Fi Direct | Planned |
| Opt-in, bounded peer-owned store-and-forward | Planned |
| Fragmentation for small radio frames | Planned |
| LoRa / Meshtastic gateway | Research |
| Satellite-backed gateway | Research |
| Android / iOS apps | Planned |
| Seeded DTN simulator, experiments E1–E8 | Planned (only E2/E3-style behaviour is exercised, on loopback) |
| Per-route privacy re-wrapping, sealed sender, padding, onion routing | Research (TISM) |
| Root key + per-device credentials, device revocation | Research (TISM) |
| PQXDH / Triple Ratchet | PQXDH-style hybrid session setup built (vendored vodozemac + ML-KEM-768, `docs/PQXDH.md`); Triple Ratchet / SPQR not built |
| Groups (MLS) | Deferred |
| Post-quantum key agreement | Built: hybrid transport handshake and hybrid Olm session setup; ratchet steps and peer authentication stay classical |
| Independent security audit | **Not done** |

---

## 11. Build and try it

### Requirements

- Rust (stable, via [rustup](https://rustup.rs)) and a C toolchain. SQLCipher and OpenSSL are vendored and compiled from source.
- Python 3.11+ for the scripts. Optional: Node.js 22 for the desktop UI tests.
- macOS desktop app: Xcode Command Line Tools and Tauri prerequisites.

### Build and test

```bash
cargo build --release -p aether-cli
cargo test --workspace --all-targets
python3 scripts/release_gate.py --native --smoke --validation-only --json target/release-report.json
```

### Two identities on one machine (loopback)

The fastest way to see the full flow is the bundled demo, which creates Alice and Bob in a temporary folder:

```bash
bash examples/two-peer-demo.sh                       # v1: queue while offline, deliver, signed receipt
bash examples/mvp-1.4-automatic-ratchet-demo.sh      # v2 Olm ratchet with automatic retry
bash examples/mvp-1.9-auto-prekey-demo.sh            # prekeys fetched over Noise, no key server
bash examples/transport-failover-demo.sh             # same ciphertext across routes
bash examples/lan-discovery-demo.sh                  # private rotating-token discovery
```

### Two real devices

Do this on each device, with its own profile folder (`alice` on one, `bob` on the other).

1. Create the identity. You will be asked for a passphrase of at least 12 characters.

   ```bash
   aether-cli init --dir ./alice
   ```

2. Export your public card, give the file to your contact, and read your fingerprint (`id`) to them over a separate channel: in person, or on a call where you recognise each other.

   ```bash
   aether-cli card --dir ./alice --output alice.json
   ```

3. Import their card only with the fingerprint *they* told you.

   ```bash
   aether-cli add-contact --dir ./alice --file bob.json --expect-fingerprint <bob's 64-hex fingerprint>
   ```

   In person you have two shorter options. Run `aether-cli card --dir ./alice --qr` to show your fingerprint as a QR code (the card itself, with its post-quantum key, is too large for a QR; send the card file separately and pin it with `--expect-fingerprint`). Then run `aether-cli safety-number --dir ./alice --file bob.json --short` on both devices and read the 12-digit code to each other; pin with `add-contact ... --expect-pairing-code "NNNN NNNN NNNN"`. The code is about 40 bits, so use it only face to face. Over any other channel, compare the full 60-digit safety number (`safety-number` without `--short`, then `--expect-safety-number`).

   To be reachable over Tor, create the card with your onion address: `aether-cli card --dir ./alice --onion <name>.onion:7878 --output alice.json`. Your contact imports it with `--tor-proxy` set and no `add-route`. To use a different identity per contact, run `aether-cli persona new --dir ./alice --name bob-only` and add `--persona bob-only` to later commands. See [`docs/HIDDEN_PROFILE.md`](docs/HIDDEN_PROFILE.md) for what personas do not hide.

4. Pin their address, a plain IP and port, with no DNS or directory.

   ```bash
   aether-cli set-peer --dir ./alice --to <bob's fingerprint> --address 192.168.1.20:7878
   ```

5. Exchange prekeys. Either use the export/import pair, or once both listeners are up, use `prekey-fetch`, which runs over authenticated Noise.

   ```bash
   aether-cli prekey-export --dir ./alice --output alice-prekey.json
   aether-cli prekey-import --dir ./alice --file bob-prekey.json
   ```

6. Run the listener and automatic retry worker. Binding to `0.0.0.0` exposes the port on your network, so allow it through your firewall only on networks you trust.

   ```bash
   aether-cli run --dir ./alice --bind 0.0.0.0:7878
   ```

7. Send a v2 ratchet message from another terminal, then check its state and read replies.

   ```bash
   echo "hello" | aether-cli send-ratchet --dir ./alice --to <bob's fingerprint>
   aether-cli status-ratchet --dir ./alice
   aether-cli inbox-ratchet --dir ./alice
   ```

`aether-cli --help` lists every command. `aether-cli doctor` checks local integrity without touching the network.

### Desktop app

```bash
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
```

Release-gate details, CI and macOS bootstrap scripts are described in [`docs/MVP_3_2_RELEASE_NOTES.md`](docs/MVP_3_2_RELEASE_NOTES.md).

---

## 12. How Aether was built

### 12.1 The non-negotiable requirement

The project owner set one rule early: **"we store nothing on a central server."** Later versions hardened it into the zero-central-storage contract. Plaintext history, ciphertext, identity vaults, contacts, ratchet state, retries and queues are stored **only on the participating devices**. Both research studies discuss optional internet relays and gateways. Those were proposals made before this rule was set, or alternatives to it. They are not the design.

### 12.2 Prototyping in Codex

Aether was first prototyped in Codex, in this order:

1. **Research.** The two studies summarised in section 8, plus a comparison of implementation languages: C, C++, Rust, Zig, Ada/SPARK, Go, Python, Kotlin Multiplatform and Swift. **Rust** was chosen for the shared core. It offers memory safety without a garbage collector, async networking through Tokio, and one library reusable on desktop and, through a C ABI or UniFFI, on Kotlin and Swift. Go was quicker to prototype in but harder to reuse on mobile. C and C++ suit vendor radio SDKs but carry a heavier memory-safety burden. The study notes that Rust is **not proven faster** than C or C++; only equivalent benchmarks could show that.
2. **A Kotlin/JVM starter with an Android Jetpack Compose demo.** It used simulated "Internet" and "Bluetooth" transports, Ed25519 signing, X25519 + HKDF + AES-GCM encryption, tamper checks, queueing, fallback, duplicate rejection, expiry and MTU rejection. It was a feasibility simulation only. It had no real radio, no persistent queue and no ratchet, and the Android APK was never built.
3. **Rust 0.1.** A Rust core and CLI with a temporary authenticated TCP **relay holding an in-memory offline mailbox**. The relay broke the no-central-storage rule, so **0.2 removed it**, and every later version is direct peer-to-peer.
4. **Rust 0.2 → 3.2.** About thirty further source releases, listed below.

### 12.3 Releases and what each one tested

| Version | Main change | Experiment or limitation recorded at the time |
|---|---|---|
| 0.1 | Rust core, CLI, temporary TCP relay with in-memory mailbox | Relay-based queue. **Rejected**: breaks zero central storage. |
| 0.2 | Relay removed; direct TCP; SQLite outbox/inbox; signed receipts | Sender keeps messages while the peer is offline; receipt verification; idempotent dedup |
| 0.3 | Background retry worker, persisted retry deadlines, restart recovery | Back-off with jitter; auto flush; retry after an address change |
| 0.4 | `Transport` trait, TCP + UDP adapters, prioritised multi-route failover | Same ciphertext goes over UDP after a lost TCP ACK; receiver stores it once |
| 0.5 | `aether-vault`: Argon2id + XChaCha20-Poly1305 identity vault; explicit migration | Wrong passphrase and tamper tests. Before this, private keys sat raw in `identity.json`. |
| 0.6 | SQLCipher database, key derived per device, explicit migration | Plaintext DB and wrong key rejected; no `SQLite format 3` header on disk |
| 0.7 | Signed IPv4 multicast LAN discovery | Pinned contacts only; LAN routes expire after 45 s. Beacons still carried the fingerprint. |
| 0.8 | Rotating 30-second pairwise discovery tokens, replay cache, signed TCP challenge | Stopped broadcasting the fingerprint; route saved only after the peer proves its key |
| 0.9 | `aether-session`: Noise IK over TCP with pinned keys | Plaintext TCP rejected; UDP still outside Noise; no ratchet yet |
| 1.0 | Pooled outbound Noise sessions (cache 64, 4 concurrent deliveries, 8 discovery probes) | Idle reuse and broken-session recovery tests |
| 1.1 | Resource limits and admission control | Sender rotates sessions after 1,024 deliveries or 10 min; inbound cap of 2,048 messages per 30 min; 32 concurrent TCP connections; UDP budgets; 16 KiB contact-import cap; 120 s idle timeout |
| 1.2 | `aether-ratchet` with vodozemac Olm; signed prekeys; SQLCipher session store | Ratchet advance and outgoing packet committed atomically |
| 1.3 | v2 ratchet wire protocol over Noise TCP; `send-ratchet` / `flush-ratchet` | Receipt bound to the ciphertext hash; no silent fallback to v1 |
| 1.4 | Automatic v2 delivery in the daemon; ordered retry | One pending packet per peer, oldest first; back-off of about 1–60 s; never re-encrypts |
| 1.5 | Cross-process per-peer leases; stale-owner tokens | Fixes races between the daemon and a manual flush |
| 1.6 | Atomic prekey replacement; offline `doctor` | Stops stale prekey overwrites. Cannot detect a consistent database rollback. |
| 1.7 | Idempotent expiring prekey export, rotation, `prekey-status` | Avoids uncontrolled one-time-key eviction; colliding first contacts rejected, not overwritten |
| 1.8 | `prekey-fetch` over Noise; parallel Olm sessions (max 8 per contact) | Spoofed or stale keys rejected; queued ciphertext never discarded |
| 1.9 | Automatic prekey fetch on `send-ratchet` to a reachable pinned contact | Fails closed if there is no usable key and no connection |
| 2.0 | Profile permission and symlink checks; stricter gates | Filesystem-hardening tests |
| 2.1 | Mandatory `--expect-fingerprint` on `add-contact` | Wrong, missing or self fingerprints and tampered cards rejected |
| 2.2 | Local `doctor --json`, `status-ratchet --json` | Diagnostics carry no user ID, secret or address |
| 2.3 | Tauri 2 desktop shell, native bridge, unlock/lock, browser-only preview | Package not recovered; its documents survive in later versions |
| 2.4 | Desktop contacts, compose, send, start/stop listener | No raw keys in the frontend; listener stops on lock |
| 2.5 | Desktop-owned listener + retry worker; 4 s refresh | Decrypted text cannot reappear after lock |
| 2.6 | Unified conversation timeline | Queued vs delivered vs route-configured shown apart; sender timestamps not trusted |
| 2.7 | Authenticated peer health check (fresh signed challenge) | A saved route is not the same as "online" |
| 2.8 | `aether-metrics`, `bench-peer`, local P50/P95/P99 challenge round-trip time | Failed samples excluded; no invented numbers |
| 2.9 | `bench-queue`, `bench-delivery`, per-phase timing | Separates offline queue time from active delivery time |
| 3.0–3.2 | Release gate, environment doctor, macOS bootstrap, lockfile evidence, CI | Feature work paused to prove the build |

**Decisions reversed along the way:**

- relay mailbox → direct peer-to-peer (0.2);
- plaintext key file → vault (0.5);
- plain SQLite → SQLCipher (0.6);
- fingerprint beacons → rotating tokens (0.8);
- static-key messages → opt-in Olm ratchet with no downgrade (1.2–1.4);
- one session per contact → up to eight bounded parallel sessions (1.8);
- manual key exchange → direct and automatic prekey fetch (1.8–1.9);
- CLI only → desktop app (2.3–2.5).

### 12.4 Thirty versions without a compiler

The Codex environment had no `rustc` or `cargo`, and its network could not reach the Rust download and crate servers. From 0.1 to 3.2, source code, tests and CI were written **without the code ever being compiled**. The only checks that ran were Python audits, Node UI tests and isolated SQLite experiments. The Codex record grades every claim on this evidence ladder:

| Class | Meaning |
|---|---|
| **R** researched | Literature or design only |
| **S** source written | Code exists |
| **V** non-native check run | Python/Node/SQL checks pass, but Rust is not compiled |
| **H** historically reported | An earlier report says a check ran |
| **B** native build verified | Cargo compiles and the tests pass |
| **E** end-to-end validated | Real Alice-to-Bob traffic exchanged, authenticated, persisted and measured |
| **A** audited | Independent security review |

When the record was compiled on 10 December 2026, **nothing had reached B**. The 3.0–3.2 releases were spent making that gap visible: a release gate with explicit `blocked` results, an environment doctor, and checks on committed lockfiles.

### 12.5 First real build (this repository)

This repository replays every package, 0.1 to 3.2, as ordered Git history with tags. It then took the project to class **B**, and to **E on loopback**, on macOS:

- **Compile errors fixed.** Ambiguous `Bytes` conversions in `aether-session` and `aether-peer`, and a use-after-move in the peer worker.
- **Test fixes.** Temp-dir permissions (profiles require `0700`), stale version asserts, the wrong prekey bundle in one ratchet test, and a short test passphrase.
- **Lint and tooling.** Clippy and rustfmt clean-ups, and committed lockfiles for both workspaces.
- **Demo script fixes.** One kind of bug left an orphaned listener running, so an "offline" peer still received messages. Another was a SIGPIPE false failure under `pipefail`.

The commits after the `v3.2` tag hold these fixes, and [section 13](#13-verification-status) lists the results. Class E was then reached across virtual machines (macOS host, Ubuntu VM, Windows VM); still open: class E across physically separate machines on a real network, and class A.

After that, a privacy batch added Tor transport tests, the signed onion hint, the QR and pairing code, and personas. The attack list with the check for each is in [`docs/ATTACKS.md`](docs/ATTACKS.md).

---

## 13. Verification status

Checked on macOS (Apple silicon) in December 2026, on one machine over loopback:

- All 16 release-gate checks pass: build, Clippy, format, source audits.
- 103 Rust tests and 3 Tauri tests pass.
- All 22 end-to-end demo scripts pass. They run two separate identities and processes talking over real TCP and UDP sockets.
- 27 Python tooling tests pass.

Checked across machines on 10 December 2026: a macOS host, an Ubuntu 24.04 aarch64 VM and a Windows 11 ARM64 VM (Parallels), each with its own identity and encrypted storage, talking over the Parallels virtual network (IPv6) with no relay:

- `aether-cli` builds in release mode on Ubuntu and on Windows (MSVC).
- macOS to Ubuntu and macOS to Windows pass both ways: a message sent while the other device is offline stays queued, then is delivered with a signed receipt once it comes online ([`examples/cross-vm-parallels.sh`](examples/cross-vm-parallels.sh)).
- A three-device mesh passes: each device sends to the other two, 6 of 6 messages delivered with signed receipts ([`examples/three-way-parallels.sh`](examples/three-way-parallels.sh)).
- Finding: a prekey bundle handed to two contacts works for only the first, because its one-time key is single-use. Each contact needs its own bundle (`prekey-export --rotate`).

Details: [`docs/VERIFICATION_3_2_NATIVE_MACOS.md`](docs/VERIFICATION_3_2_NATIVE_MACOS.md).

Checked over the live Tor network on 14 December 2026 (Ubuntu 24.04 VM, Tor 0.4.9.11, Alice and Bob each behind their own v3 onion service): [`scripts/vm/tor-onion-real-test.sh`](scripts/vm/tor-onion-real-test.sh) passes 18 of 18, also on the hybrid post-quantum build (v3 cards, so every connection used the ML-KEM-768 + X25519 handshake). Messages and replies are delivered onion to onion with signed receipts, an offline message is queued and later flushed, `strace` shows the sender connects only to the local Tor SOCKS port, cover traffic goes only through Tor, and an onion address carried in a signed contact card is used without any manual route (a card with a tampered onion is refused). The runs found and fixed three real bugs (dial and outer timeouts too short for Tor circuits; stored `.onion` routes rejected). Both peers share one Tor daemon, so this tests the Tor path, not anonymity. Details: [`docs/PRIVACY_NETWORK_3_3.md`](docs/PRIVACY_NETWORK_3_3.md).

Batch 3 changes (ephemeral port, batching, cover policy, contact-file overwrite, desktop Tor proxy) pass the unit tests and the release gate, and the live Tor test passes 18 of 18 on that build. The batching test checks the release-time arithmetic only; no test yet sends two real messages and checks they leave together.

Batch 2 features (signed onion hint, QR and 12-digit pairing code, `safety-number --short`, personas) are covered by unit tests in `aether-core` and `aether-peer` and by `examples/onion-hint-smoke.sh`, `examples/pairing-qr-smoke.sh` and `examples/personas.sh`. [`docs/ATTACKS.md`](docs/ATTACKS.md) maps each attack to its test.

**Not yet verified:** messaging between physically separate machines over a real network (the VMs share one host and a virtual switch); NAT traversal; the full test suite, release gate and desktop app on Linux and Windows (only the CLI was built and run there); the desktop GUI used by a person end to end; fuzzing; any external security review.

---

## 14. Further reading

- [Full research dossier](docs/research/AETHER_RESEARCH_2026.md): every section summarised above, plus the reading programme and annotated bibliography
- [Blueprint](docs/BLUEPRINT.md) and [zero-central-storage contract](docs/ZERO_CENTRAL_STORAGE.md)
- [Security status](docs/SECURITY.md)
- [Attacks and what is left](docs/ATTACKS.md) · [arti (embedded Tor) evaluation](docs/ARTI_EVALUATION.md) · [Personas as a hidden profile](docs/HIDDEN_PROFILE.md) · [MAC randomization](docs/MAC_RANDOMIZATION.md)
- [Network privacy](docs/PRIVACY_NETWORK_3_3.md) · [Device privacy](docs/PRIVACY_DEVICE_3_3.md)
- [Identity vault](docs/IDENTITY_VAULT_0_5.md) · [Encrypted storage](docs/ENCRYPTED_STORAGE_0_6.md) · [Private discovery](docs/PRIVATE_DISCOVERY_0_8.md) · [Noise sessions](docs/NOISE_SESSIONS_0_9.md)
- [Ratchet integration](docs/MVP_1_2_RATCHET.md) · [Verified contacts](docs/MVP_2_1_VERIFIED_CONTACTS.md) · [Desktop engine](docs/MVP_2_5_DESKTOP_ENGINE.md)

---

## 15. License

MIT. See [`LICENSE`](LICENSE). Third-party crates keep their own licences (for example, vodozemac is Apache-2.0). *Aether* is a working codename, not a registered product name.
