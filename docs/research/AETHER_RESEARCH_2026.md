---
title: "Aether — Secure Transport-Agnostic Messaging: Research and Engineering Design"
author: "Independent technical research and proposed portfolio design"
date: 2026-10-21
status: "Research proposal / experimental prototype; not a production security assessment"
version: "1.0"
---

# Aether: Secure Messaging Across Heterogeneous and Intermittent Networks

> **Research dossier, architecture proposal, and implementation roadmap**  
> **Date:** 21 October 2026  
> **Intended use:** A native-mobile, technically defensible computer-science portfolio project, potentially extensible into an experimental academic paper.  
> **Working name:** *Aether* is a development codename, not a cleared product name or trademark.

**Security notice.** Nothing described here should be represented as a production-grade secure messenger until a mature cryptographic implementation, identity-verification UX, secure persistence, robust transport implementations, adversarial testing, and independent review are in place. This document distinguishes **verified third-party capabilities**, **proposed Aether design**, and **untested hypotheses**. Links are to primary standards, official documentation, project repositories, and identifiable academic papers where possible.

---

## Abstract

A mobile messaging system normally assumes one primary communication fabric: cellular data, IP-based Wi-Fi, or a proprietary internet-backed service. Aether studies a different design: **keep long-lived user identity, authentication, and end-to-end encryption independent of the transport used to deliver ciphertext**. A message might travel directly over Bluetooth Low Energy (BLE), through an IP relay, through nearby store-and-forward devices, or through a gateway that has a LoRa or satellite backhaul. Outages should change delivery options, **not who the user is**.

The core technical question is not simply whether two devices can exchange encrypted bytes; that is already feasible. The interesting work is how to preserve end-to-end security, handle intermittent rendezvous and offline prekeys, recover reliably from transport changes, bound radio bandwidth and duplication, minimize exposed metadata, and communicate the uncertain delivery state honestly to the user.

The recommended development strategy is **Android first**, starting with real IP and BLE adapters, an immutable encrypted envelope, a persistent outbox, and replay-safe acknowledgements. LoRa and satellite are later gateway integrations. The project should produce a reproducible benchmark suite alongside the app, comparing fixed-priority transport selection against delay-/energy-/cost-aware switching.

**Proposed contribution:** an experimentally evaluated transport-independent message-delivery layer, not a new encryption algorithm or a claim to have solved worldwide offline connectivity.

## Contents

1. [Executive conclusions](#1-executive-conclusions)
2. [Feasibility and terminology](#2-feasibility-and-terminology)
3. [Research questions and hypotheses](#3-research-questions-and-hypotheses)
4. [Literature review and standards](#4-literature-review-and-standards)
5. [Open-source landscape](#5-open-source-landscape)
6. [Threat model and requirements](#6-threat-model-and-requirements)
7. [Proposed system architecture](#7-proposed-system-architecture)
8. [Identity, authentication, and E2EE](#8-identity-authentication-and-e2ee)
9. [Messaging protocol and delivery semantics](#9-messaging-protocol-and-delivery-semantics)
10. [Transport interfaces and handover](#10-transport-interfaces-and-handover)
11. [Delay-tolerant routing, radios, and gateways](#11-delay-tolerant-routing-radios-and-gateways)
12. [Mobile-platform engineering](#12-mobile-platform-engineering)
13. [Backend, persistence, and key management](#13-backend-persistence-and-key-management)
14. [Experimental methodology](#14-experimental-methodology)
15. [Portfolio development roadmap](#15-portfolio-development-roadmap)
16. [Risk register and open problems](#16-risk-register-and-open-problems)
17. [Reading program](#17-reading-program)
18. [Annotated bibliography and repositories](#18-annotated-bibliography-and-repositories)
19. [Definition of success](#19-definition-of-success)

---

## 1. Executive conclusions

1. **A permanent cryptographic identity can be independent of SIM, phone number, IP address, and radio address.** Application-level public keys identify devices; authenticated bindings identify a user across a set of devices. A person might choose a nickname, but a nickname alone must never be treated as an authentication credential.
2. **An encrypted conversation can survive transport changes** because a sender can construct and persist an authenticated, encrypted envelope once, then hand the same immutable bytes to different transport adapters. Handover does not inherently require a new encryption session. See the separation between MLS messaging and its delivery service in [RFC 9750](https://www.rfc-editor.org/rfc/rfc9750.html).
3. **End-to-end encryption does not provide routing or delivery.** You still need peer discovery, contact opportunities, queues, relays, retry rules, identity/prekey distribution, and authenticated receipts.
4. **No radio/infrastructure means no communications.** A phone with cellular and Wi-Fi unavailable may still use Bluetooth with a reachable peer or external radio. A global path requires some combination of relay infrastructure, satellite access, and/or conventional backhaul at other nodes.
5. **Worldwide delivery cannot be guaranteed.** Even if a gateway provides satellite backhaul, another gateway or a reachable endpoint path is required at the other end.
6. **Multi-hop reliability is a resource allocation problem.** Flooding raises transmission opportunities but increases bandwidth use and metadata exposure. Constrained radio systems force explicit priorities and message-size budgets.
7. **For a credible portfolio, aim first for a falsifiable demonstration:** two Android phones maintain one verified contact identity across IP → BLE → IP, with the same ciphertext preserved, queued offline messages, authenticated device-level acknowledgements, and test logs showing no silent plaintext exposure.

### Recommendation and what *not* to do

| Decision | Recommendation | Reason |
|---|---|---|
| Initial app | Android, Kotlin, Jetpack Compose | Fast path to native BLE APIs and physical-device experiments |
| Protocol core | Kotlin first; consider Rust for portable audited library integration later | Current starter already has a Kotlin JVM core; avoiding premature JNI complexity improves delivery |
| 1-to-1 crypto | Established audited asynchronous E2EE protocol/library | Do not invent a custom Signal substitute |
| Group crypto | Consider MLS only after 1-to-1 is reliable | RFC 9420 adds group state/order complexity |
| IP transport | Simple HTTPS/WebSocket relay initially | Easier fault injection and observability than full P2P |
| Local transport | Real BLE GATT/advertise/scan adapter | Direct test of SIM-less / IP-less communication |
| Radio transport | External LoRa radio or Meshtastic gateway | Ordinary phones do not provide a general-purpose LoRa radio |
| Space connectivity | Satellite-connected *gateway*, not phone-native custom satellite uplink | Hardware access, contracts, regulatory constraints |
| Identity | Cryptographic identity and explicit contact verification | Avoid trusting mutable names or relay-supplied keys |
| Offline delivery | Persistent store-and-forward and bounded retries | Tolerates network partitions without claiming impossible guarantees |

## 2. Feasibility and terminology

### 2.1 “Without Wi-Fi” has three different meanings

- **Without internet connectivity:** the phone may still have working Wi-Fi or Bluetooth radios, and local connectivity can work.
- **With Wi-Fi radio disabled:** Bluetooth can still work on many devices; an external LoRa radio may connect by BLE or USB. Google's [Nearby Connections](https://developers.google.com/nearby/connections/overview) can use *Bluetooth, BLE, and Wi-Fi under the hood*; therefore it is **not** proof of operation with the Wi-Fi radio forcibly disabled.
- **With all radios and gateways unavailable:** no packets can leave the device. Queuing is still useful, but cannot communicate until a contact returns.

### 2.2 Different meanings of “delivered”

A robust design distinguishes: **composed**, **durably encrypted**, **queued**, **accepted by local transport**, **held by a relay**, **authenticated as received by the target device**, and **read by the human**. A local BLE write completing or a server returning HTTP 200 is **not** evidence that the intended human received a message.

### 2.3 Connectivity and hardware matrix

| Path | Sending phone needs SIM? | Wi-Fi radio required on phone? | Need internet somewhere? | Realistic use |
|---|---|---|---|---|
| Phone ↔ phone BLE | No | No | No | Nearby devices, foreground-first |
| Phone ↔ phone local Wi-Fi | No | Yes | No | Higher throughput on a local network |
| Phone ↔ IP relay (Wi-Fi) | No | Yes | Yes | Worldwide where IP exists |
| Phone ↔ IP relay (cellular) | Possibly eSIM/SIM/service | No | Yes | Conventional internet mobile data |
| Phone ↔ external LoRa node over BLE | No | No | No for local radio | Larger-distance local/mesh messaging |
| LoRa → backhauled gateway → distant gateway | No on phone | No on phone | Often yes, at gateways | Cross-region reach subject to infrastructure |
| Satellite-connected radio gateway | No on phone | No on phone | Licensed satellite service | Cross-region backhaul; bandwidth/cost limits |
| No viable radio or rendezvous | No | No | No | **Only local queueing; no transmission** |

**Technical reality:** a satellite-enabled gateway needs an actual terminal/modem, airtime/data subscription and a supported coverage footprint. Encrypted payloads do not evade the obligations of operating transmitting radio equipment.

## 3. Research questions and hypotheses

### 3.1 Primary question

> Can a smartphone messaging architecture preserve **authenticated identity and cryptographic conversation state** across heterogeneous, intermittent transports while improving delivery probability and tail latency under bounded bandwidth, storage, energy, and metadata-exposure budgets?

### 3.2 Subquestions

| ID | Question | How to evaluate |
|---|---|---|
| RQ1 | Can a conversation remain cryptographically continuous during IP↔BLE handover? | Verify key fingerprints, session continuity, ciphertext/message IDs, replay handling |
| RQ2 | Does persistence + store-and-forward improve delivery during outages? | Deadline delivery ratio over matched failure traces |
| RQ3 | Does adaptive path selection beat fixed priority? | P50/P95 delay, delivery ratio, bytes sent, energy proxy, variance |
| RQ4 | How do radio MTU and packet loss affect encrypted framing? | Reassembly success, retransmission overhead, queue occupancy |
| RQ5 | How much does multi-copy forwarding help versus cost? | Compare direct, bounded Spray-and-Wait, and opportunistic policies |
| RQ6 | What metadata can observers/relays still infer? | Analyze observable identifiers, timing, sizes, contact graphs |
| RQ7 | Are phone-only background relays practically reliable? | Foreground/screen-off/background tests by OS/model/version |
| RQ8 | How robust is identity/prekey bootstrapping without a live central server? | Air-gapped first-contact, stale prekeys, malicious directory simulation |

### 3.3 Hypotheses — **not results**

- **H1:** On traces containing multiple partially available transports, multi-transport retries improve deadline delivery ratio over an internet-only baseline.
- **H2:** An adaptive scheduling policy reduces weighted airtime/cost per successful delivery relative to blind replication while maintaining a target delivery ratio.
- **H3:** Persisting the *same* encrypted envelope across retries reduces crypto-state divergence and duplicate rendering compared with independent re-encryption per path.
- **H4:** Mobile OS background policy is a dominant constraint on phone-to-phone mesh availability, independent of routing-algorithm quality.

All claims require measured outcomes, repeated runs and confidence intervals; do not present the hypotheses as proven.

## 4. Literature review and standards

### 4.1 Asynchronous end-to-end cryptography

**PQXDH — Signal protocol specification.** [Kret and Schmidt, “The PQXDH Key Agreement Protocol”](https://signal.org/docs/specifications/pqxdh/) describes a hybrid post-quantum/classical asynchronous key agreement. Prekey distribution means a sender can establish a session while the recipient is offline, **provided** an authenticated prekey bundle has been obtained from a directory, a previous exchange, or another acceptable channel. Aether must not assume an always-online prekey server when advertising disconnected operation. Research task: compare online directory, QR exchange, cached prekeys, signed offline bundles and replay/expiration handling.

**Double Ratchet — Signal specification.** [Perrin et al., “The Double Ratchet Algorithm,” revision 4, 4 Nov 2025](https://signal.org/docs/specifications/doubleratchet/) explains message-key chains, DH ratcheting, out-of-order receive keys and header protection alternatives. Reliable transport switching is not a reason to reset the ratchet: the ratchet belongs to the conversation between authenticated endpoints, not the link. Aether needs skipped-message-key limits and bounded offline queues. The current specification also describes post-quantum developments; a real deployment must choose a maintained compatible library rather than assembling primitives from a paper.

**MLS and MLS Architecture.** [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html) defines group E2EE, while [RFC 9750](https://www.rfc-editor.org/rfc/rfc9750.html) describes operational service architecture and makes clear that a delivery service can transport messages without learning the group key. MLS *does not* automatically provide peer discovery, identity trust, recipient availability, or metadata anonymity. MLS group state ordering introduces additional offline conflict scenarios; defer until the transport experiment works.

**Useful cryptographic engineering resources.** [libsignal](https://github.com/signalapp/libsignal) is the most directly relevant implementation but explicitly describes external use as unsupported and is AGPLv3. [OpenMLS](https://github.com/openmls/openmls) is an open Rust MLS implementation, valuable for group messaging research. [libsodium](https://doc.libsodium.org/) is useful for specific high-quality primitives but is **not by itself an asynchronous secure messaging protocol**. A proposed design using bare X25519 + AEAD must never be described as equivalent to Signal's forward secrecy or post-compromise security.

### 4.2 Delay-tolerant and opportunistic networking

**Bundle Protocol Version 7 (BPv7).** [RFC 9171](https://www.rfc-editor.org/rfc/rfc9171.html) defines a DTN bundle protocol intended for networks where contemporaneous end-to-end paths cannot be assumed. Lessons: endpoint identifiers, lifespan, custody/forwarding models, administrative records, convergence layers and persistent storage. Aether can adopt the *principles* without claiming wire compatibility. It should either implement BPv7 faithfully or clearly call its design a purpose-built message envelope inspired by BPv7.

**Bundle Protocol Security (BPSec).** [RFC 9172](https://www.rfc-editor.org/rfc/rfc9172.html) defines bundle integrity/confidentiality mechanisms. It operates at bundle/security-block scope and **does not replace application-layer E2EE between human contacts**; different intermediaries may legitimately process transport-layer metadata.

**Epidemic Routing — Vahdat and Becker (2000).** [“Epidemic Routing for Partially-Connected Ad Hoc Networks” (technical report)](https://www.csl.mtu.edu/cs5461/www/Reading/Vahdat-TR99-epidemic.pdf). The baseline concept is to exchange unseen messages between opportunistically meeting nodes. It can improve reach in partitions but creates heavy traffic, storage pressure and opportunities for traffic analysis. Appropriate as a simulated upper-overhead baseline; a privacy-sensitive production system should not naively replicate unlimited messages.

**Spray and Wait — Spyropoulos, Psounis and Raghavendra (2005).** [ACM DOI](https://doi.org/10.1145/1080139.1080143). Limits the number of replicas before waiting for direct delivery. This provides a strong low-resource comparison against epidemic flooding in simulations with finite queues and radio airtime.

**MaxProp — Burgess, Gallagher, Jensen and Levine (2006).** [IEEE DOI](https://doi.org/10.1109/INFOCOM.2006.228). Prioritizes transmission/retention under constrained, intermittent contacts, initially in vehicle-based networking. Good reading for queue-scheduling heuristics.

**PRoPHET.** [RFC 6693](https://www.rfc-editor.org/rfc/rfc6693.html) describes a probabilistic routing protocol for intermittently connected networks that leverages encounter history. An experimental option, but contacts and routing history can leak social/proximity relationships and overfit to mobility patterns.

### 4.3 Transport modularity and system engineering

**Briar.** [Project repository](https://github.com/briar/briar) / [Briar website](https://briarproject.org/) demonstrates secure data synchronization over Bluetooth or Wi-Fi when offline, and over Tor when online. It is the most important product to reverse-engineer *conceptually*: distinct communication transports, durable asynchronous state, contact introduction and synchronization. It does **not** establish that an arbitrary phone mesh will work worldwide.

**Reticulum.** [Project manual](https://reticulum.network/manual/) and [reference repository](https://github.com/markqvist/Reticulum) are instructive for addressing and routing across IP, LoRa, and packet radio with low bandwidth. Reticulum is a **network stack**, not simply a BLE chat plugin. Do not assume protocol compatibility or conflate Reticulum-level encryption with Aether's conversation-level security; check current authoritative upstream links and licences.

**Meshtastic.** [Firmware](https://github.com/meshtastic/firmware), [mesh algorithm](https://meshtastic.org/docs/overview/mesh-algo/), and [security model](https://meshtastic.org/docs/overview/encryption/) show practical LoRa systems. The design is constrained by radio airtime, payload budgets, local regulations, mesh congestion and firmware-specific addressing/security decisions. An Aether-on-Meshtastic adapter must treat the existing mesh as **untrusted transport**, not silently rely on a shared channel encryption key as user-to-user E2EE.

**libp2p and Iroh.** [rust-libp2p](https://github.com/libp2p/rust-libp2p) illustrates modular peer discovery/transports. [Iroh](https://github.com/n0-computer/iroh) provides useful Rust QUIC, public-key addressing and NAT traversal ideas for the **IP networking part**; neither library gives seamless arbitrary BLE/LoRa/DTN support for free.

### 4.4 What the literature has *not* solved for Aether

The standards address adjacent layers. Few provide the complete combination of (1) phone OS background operation, (2) asynchronous ratcheting and verified contacts, (3) no-internet bootstrap, (4) BLE-to-IP handover, (5) constrained LoRa gateways, (6) metadata minimization, (7) reproducible energy/delivery benchmarks, and (8) credible native UX. Integration and evaluation across these boundaries is the portfolio-worthy work; avoid overstating novelty until completing a systematic literature search.

## 5. Open-source landscape

| Project | Reference | Why read it | Integration warning |
|---|---|---|---|
| Briar | https://github.com/briar/briar | Offline secure synchronization; Android architecture | Project-wide design differs from Aether; check license and module boundaries |
| Briar Mailbox | https://github.com/briar/briar-mailbox | Offline message storage through another device | Needs an available, powered mailbox; not anonymous by default |
| Reticulum | https://github.com/markqvist/Reticulum | Addressing over dissimilar transports and low-throughput paths | Reference implementation and its ecosystem must be understood first |
| Sideband | https://github.com/markqvist/Sideband | Messaging application built on Reticulum | Useful UX and constrained-network reference; upstream location may change |
| Meshtastic firmware | https://github.com/meshtastic/firmware | LoRa mesh and external node model | Radio hardware and regional settings necessary |
| Meshtastic Python API | https://github.com/meshtastic/python | Host-device integration and testing | Gateway interface, not phone-native LoRa |
| libsignal | https://github.com/signalapp/libsignal | Modern asynchronous E2EE primitives | AGPLv3; external use explicitly unsupported; mobile build complexity |
| OpenMLS | https://github.com/openmls/openmls | Standards-based E2EE groups | Group epoch/order handling must be designed |
| rust-libp2p | https://github.com/libp2p/rust-libp2p | Modular IP P2P | Discovery/transport does not equal messaging security |
| Iroh | https://github.com/n0-computer/iroh | QUIC and peer connectivity | Designed for IP; not an opportunistic radio fabric |
| Briar official research | https://briarproject.org/ | Product/security model and design choices | Independently verify which features are currently shipping |
| libsodium | https://github.com/jedisct1/libsodium | Vetted cryptographic primitive APIs | Not a ratcheting messaging protocol |

**Licensing diligence:** before copying or embedding any code, inventory its current LICENSE and dependency licenses, including firmware libraries, server components and Android/iOS app distribution obligations. Linking a repository is not permission to reuse arbitrary components without conditions.

## 6. Threat model and requirements

### 6.1 Assets and trust boundaries

**Assets:** identity private keys, signed device keys, chat session/ratchet secrets, conversation content, contact verification state, local database, metadata (who, when, where), pending messages, and encrypted backups if implemented.

**Actors:** legitimate sender/recipient; honest but curious gateways; malicious relays; neighboring radio observers; active packet injectors; compromised directory or mailbox service; a contact whose device was stolen; local adversaries with physical or malware access.

**Trust boundaries:** app UI ↔ core; core ↔ OS key store; core ↔ local database; ciphertext envelope ↔ transport plugin; phone ↔ radio node; mesh ↔ internet gateway; untrusted prekey directory ↔ verified user identity.

### 6.2 Explicit non-goals for MVP

- Strong anonymity against a global passive adversary; E2EE leaves traffic analysis and radio localization open.
- Guaranteed delivery, guaranteed real-time latency or emergency-service reliability.
- The ability to bypass radio physics, satellite service availability or lawful spectrum restrictions.
- Post-compromise security with a prototype static-key construction.
- Secure multi-device backup/recovery and multi-recipient groups in release 0.1.
- Guaranteed background operation on arbitrary Android or iOS devices.

### 6.3 Threat / mitigation matrix

| Threat | Impact | Required or investigated control | Residual risk |
|---|---|---|---|
| Malicious relay reads data | Confidentiality loss | Authenticated E2EE before transport | Timing/size/destination still visible |
| Relay substitutes contact key | MITM | Contact key verification, signed identity-device binding, key-change alert | Unverified first contact remains vulnerable |
| Replay / duplicate packets | Duplicate rendering, resource use | Authenticated message IDs, durable dedup cache and replay windows | Storage exhaustion under attack |
| Delayed/out-of-order packets | Session failures | Ratchet skipped-key management and bounded retry | Expiry can defeat eventual delivery |
| Crash between key advancement and queue write | Undecryptable or lost message | Atomic session/outbox transaction or secure transactional send protocol | Platform crashes/storage rollback |
| Malicious gateway floods oversized frames | OOM / battery exhaustion | Size caps, admission control, per-peer quotas, reassembly limits | DoS remains possible on radio |
| Device compromise | Keys and plaintext exposed | Device encryption, keystore where suitable, screen locking, key rotation | Running malware may still read UI/plaintext |
| Stale/forged prekey bundles | Impersonation or session failure | Signed prekeys, freshness policy, authentication, reuse limits | Asynchronous trust bootstrap is hard |
| Traffic correlation across transports | Privacy erosion | Short-lived routing tokens, minimal envelope metadata, padding selectively | Radio location/timing remains observable |
| Key loss/device replacement | Identity confusion/data loss | Explicit lost-device + re-verification policy | Recovery security vs usability tradeoff |
| Malicious transport/plugin | Exfiltration or corruption | Treat transport as untrusted; minimal interface; AEAD verification | OS process-level access could break isolation |
| Rollback/snapshot of client state | Reused keys and replays | Monotonic state design where possible, sealed storage, revalidation | Full rollback resistance is difficult offline |

### 6.4 Security requirements

`SEC-01` No plaintext, session keys, long-lived identity secrets, or unencrypted contact graph may enter transport adapters.  
`SEC-02` Identity changes must be visible and independently verifiable.  
`SEC-03` Authentication must bind content to the intended recipient, sender identity, conversation and protocol version.  
`SEC-04` Routing metadata shall be minimized but not described as perfectly anonymous.  
`SEC-05` Duplicate/expired/malformed messages must fail closed with bounded resource usage.  
`SEC-06` Cryptographic key/session updates and durable message state must survive process crashes.  
`SEC-07` No claim of Signal-like FS/PCS without reviewed protocol behavior and explicit tests.  
`SEC-08` No sensitive logging, debug key printing or plaintext telemetry in release builds.

## 7. Proposed system architecture

### 7.1 Layer separation

```mermaid
flowchart TB
    UI[Native mobile UI\nChats / contacts / verification] --> API[Application use cases]
    API --> ID[Identity & contact verification]
    API --> CRYPTO[Audited conversation E2EE\nSession / prekey / ratchet manager]
    CRYPTO --> OUTBOX[Durable encrypted outbox + inbox]
    OUTBOX --> ROUTER[Delivery policy & scheduling]
    ROUTER --> TX[Opaque transport adapter interface]
    TX --> IP[IP relay adapter]
    TX --> BLE[Bluetooth LE adapter]
    TX --> WIFI[Local Wi-Fi adapter - later]
    TX --> RADIO[External LoRa gateway adapter - later]
    TX --> SAT[Satellite-backed gateway - later]
    IP --> DEST[Destination or intermediary]
    BLE --> DEST
    WIFI --> DEST
    RADIO --> DEST
    SAT --> DEST
```

**Design invariant:** the UI and E2EE layers never depend on whether a packet is routed over BLE, QUIC, HTTP or a satellite gateway. The transport sees an **opaque byte envelope and non-secret routing hints**, not the application plaintext.

### 7.2 Logical modules

```text
aether/
  android-app/             # Jetpack Compose, Android permissions, foreground UX
  core/
    identity/              # Device identities, verified contacts, key changes
    crypto/                # Wrapped established E2EE implementation
    protocol/              # Envelope encoding, version negotiation, acks
    store/                 # Atomic outbox/inbox and seen-ID store
    scheduler/             # Availability, constraints, transport selection
    discovery/             # Contact advertisement + peer rendezvous
    metrics/               # Privacy-safe timings and test counters
  transports/
    relay-http/            # HTTPS/WebSocket relay
    ble-android/           # BLE scanner/advertiser/GATT
    local-ip/              # Later: Wi-Fi/LAN
    meshtastic-gateway/    # Later: BLE/USB serial/host bridge
  gateway/
    relay-service/         # Store-and-forward, prekey exchange, quotas
    radio-bridge/          # Raspberry Pi forwarding application
  experiments/
    simulator/             # Seeded mobility and link failures
    scenarios/             # Traces and reproducibility manifest
    analysis/              # Metrics and statistics
  docs/
    SECURITY.md
    PROTOCOL.md
    THREAT_MODEL.md
    ARCHITECTURE.md
    EVALUATION.md
```

These are **proposed** folders; they do not imply they already exist in the attached starter.

## 8. Identity, authentication, and E2EE

### 8.1 Separate five identity concepts

1. **Human account label:** optional display name or handle; convenient, **not inherently trusted**.
2. **Long-lived account identity:** one authenticated root binding, ideally with a documented cross-device policy.
3. **Device identity:** independent key pair(s) bound to the account identity; can be revoked after device loss.
4. **Conversation/session identity:** ratchet/MLS state and conversation-scoped identifiers; **not** a network address.
5. **Routing endpoint:** transient BLE service address, mailbox capability, relay token or gateway target; should be rotatable and not necessarily reveal the public user identifier.

A QR code can encode a contact card with public identity key, relevant device binding, protocol capabilities, a signature and optional expiry. Scanning QR does not automatically authenticate an unknown person unless the channel used to verify the code is trusted. A fingerprint comparison through an independent channel is an explicit trust event.

### 8.2 Proposed first-contact flow

```mermaid
sequenceDiagram
    participant A as Alice's phone
    participant X as Directory / QR / prior contact
    participant B as Bob's phone
    A->>X: Fetch Bob's public identity/device/prekey bundle
    X-->>A: Signed bundle (not automatically trusted)
    Note over A: Verify signature, recipient binding and trust state
    A->>A: Use established asynchronous E2EE session initiation
    A->>A: Persist new session state + encrypted outbound envelope atomically
    A-->>B: Send same ciphertext by an eligible transport
    B->>B: Authenticate, decrypt, deduplicate, persist
    B-->>A: Encrypted/authenticated delivery receipt (when path exists)
```

**Bootstrapping caveat:** if Alice never exchanged keys with Bob and cannot reach a trusted directory or authenticated rendezvous, she cannot securely know which key belongs to Bob. Offline capability cannot bypass the authenticated key-distribution problem.

### 8.3 Ratchet continuity and crash safety

Suppose Alice encrypts message `M1` once. The E2EE library updates the sending chain, producing ciphertext `C1`, message metadata and the next ratchet state. Aether must persist **both `C1` and the next state as a crash-consistent unit**. It must **not** run the encryption function again just because BLE dropped and an internet relay became reachable; retries should normally retransmit `C1` byte-for-byte. Otherwise, it may consume extra message keys and amplify out-of-order cases. If the storage/crypto APIs make atomicity impossible, design a transactional outbox state machine around the library's guarantees and explicitly test crash recovery.

At the receiver, a validated ciphertext can arrive twice through different paths. Authentication/decryption and a durable seen-message record should be coordinated; the UI renders it once while preserving safe retransmission behavior. Genuine ratcheting algorithms may handle out-of-order ciphertext, but skipped-key caches must be bounded.

### 8.4 Forward secrecy, post-compromise security and offline tradeoffs

- **Forward secrecy (FS):** compromise of long-term secrets should not automatically reveal all previous sessions/messages. A static recipient ECDH key reused for every message generally lacks the desired historical confidentiality protection.
- **Post-compromise security (PCS):** after certain compromises and subsequent safe ratchet progression, future confidentiality can recover. No protocol can prevent compromise of plaintext currently visible on an infected endpoint.
- **Asynchronous delivery:** long offline gaps and scarce prekeys can complicate key distribution and security recovery.
- **Offline radio constraints:** PQ components, signatures and ratchet headers can consume a substantial fraction of small link MTUs. Negotiate supported protocols securely, and do not silently downgrade to weak crypto to fit a radio packet.

## 9. Messaging protocol and delivery semantics

### 9.1 Suggested two-envelope design

Do **not** treat this proposal as a finished cryptographic wire format. A defensible design separates the long-lived authenticated **application envelope** from a short-lived **transport/forwarding wrapper**.

```text
APPLICATION ENVELOPE (immutable once committed)
  protocol_major / minor
  envelope_id: cryptographically random unique value
  encrypted_or_pseudonymous_conversation_binding
  cryptographic_session_header: as required by E2EE library
  ciphertext_and_auth_tag
  optional ciphertext_commitment / content digest

FORWARDING WRAPPER (may change by hop; not trusted as content)
  transport_version
  next_hop_or_mailbox_token
  local hop_limit / forward budget
  expiry_hint
  fragmentation fields where needed
  transport-specific checks / MAC where useful
```

**Security boundary:** recipient-side validation must bind all security-relevant application fields cryptographically (e.g. via E2EE library AEAD associated data and session binding). Mutable forwarding fields are *not* allowed to change sender, recipient, conversation, payload or effective authenticated expiry. Header privacy requires careful placement: a clear stable identity, even if signed, invites cross-network tracking. Opaque IDs do not automatically deliver anonymity if used repeatedly.

### 9.2 Core behavioral rules

- **Encryption happens once per logical message.** Delivery retries reuse the same committed application envelope.
- **At-least-once attempt with recipient deduplication.** Network delivery is not exactly-once; user-visible rendering can be idempotent.
- **Authenticated receipts:** the destination sends an E2EE-authenticated receipt referencing the target message ID. It may itself be delayed or lost.
- **Expire carefully:** compare expiry using a conservative clock policy, bound message age locally, and accept that offline clocks can be wrong. Expiry is not a guarantee of remote deletion.
- **Retry cap:** exponential backoff/jitter plus contact-aware scheduling, queue-size limits and message-priority policies.
- **No silent plaintext fallback:** an unsupported transport cannot disable E2EE.
- **Version negotiation:** reject unsupported major versions, bind negotiated capabilities to authenticated identity where relevant, and prevent downgrade attacks.

### 9.3 Status state machine

```mermaid
stateDiagram-v2
    [*] --> Created
    Created --> CommittedCiphertext: successful atomic encryption+persist
    CommittedCiphertext --> Queued
    Queued --> LinkAccepted: transport accepted ciphertext
    Queued --> Expired: TTL exhausted
    LinkAccepted --> Queued: no final ACK / retry timeout
    LinkAccepted --> RelayStored: optional relay confirmation
    RelayStored --> Queued: no final ACK / timeout
    LinkAccepted --> DestinationReceived: authenticated recipient ACK
    RelayStored --> DestinationReceived: authenticated recipient ACK
    DestinationReceived --> Read: optional authenticated read receipt
    Queued --> Failed: permanent policy/key error
    DestinationReceived --> [*]
    Read --> [*]
    Expired --> [*]
    Failed --> [*]
```

`LinkAccepted` means bytes were accepted by a local interface, **not** that the receiver saw them. `RelayStored` can improve routing confidence but is not equivalent to `DestinationReceived`. A lost ACK can lead to retries after actual delivery; deduplication is mandatory.

### 9.4 Pseudocode for safe sending

```python
# Pseudocode: illustrative boundaries, NOT a secure protocol implementation.
async def send_message(recipient, plaintext):
    require_verified_or_explicitly_unverified_contact_policy(recipient)
    with persistent_transaction() as tx:
        session = tx.load_session(recipient)
        envelope, next_session = audited_e2ee_encrypt(session, plaintext)
        tx.persist_session(next_session)
        tx.enqueue_immutable_ciphertext(envelope, status="QUEUED")
    wake_delivery_scheduler()
    return envelope.message_id

async def delivery_loop():
    for item in persistent_outbox.ready_items():
        transports = eligible_transports(item)  # availability, MTU, cost, trust
        for transport in choose_paths(transports):
            await transport.send(item.immutable_envelope)
            # A transport send is not a destination receipt.
        reschedule_until_authenticated_receipt_or_expiry(item)
```

The pseudocode omits concurrency locking, crash recovery, replay state, fragmentation, cryptographic details and abuse controls on purpose; it conveys the separation of concerns only.

### 9.5 Message example under failover

1. At `t0`, Alice commits encrypted envelope `E42` in local storage using the existing conversation session.
2. At `t1`, internet transport reports available. A local relay accepts `E42`, but an authentic destination ACK is not received.
3. At `t2`, IP disappears; Aether moves `E42` back to a retry-eligible state without re-encrypting.
4. At `t3`, BLE discovers Bob and sends **the same `E42`**. Bob validates it and renders it once.
5. At `t4`, the internet relay forwards its buffered copy. Bob checks its durable seen-ID store and does not render a duplicate.
6. At `t5`, Bob's authenticated ACK eventually reaches Alice, which marks `E42` received and stops retries.

This is the experiment to film for the project README; it is compelling because it makes the architecture observable.

## 10. Transport interfaces and handover

### 10.1 A practical transport contract

```kotlin
// Design sketch only. Implementations are NOT included in this document.
interface CiphertextTransport {
    val id: String
    suspend fun observeAvailability(): TransportAvailability
    suspend fun peerReachability(target: RoutingHint): Reachability
    fun capabilities(): TransportCapabilities
    suspend fun send(frame: ByteArray, target: RoutingHint): LinkAcceptance
    fun incomingFrames(): Flow<IncomingFrame>
}

data class TransportCapabilities(
    val maxFrameBytes: Int,
    val supportsUnicast: Boolean,
    val estimatedCostClass: CostClass,
    val energyClass: EnergyClass,
    val supportsBackgroundTransfers: Boolean,
    val requiresRendezvous: Boolean,
)
```

`LinkAcceptance` must report exactly what the adapter knows, without fabricating destination delivery. An adapter might be reachable but too constrained for the message, too expensive, not authorized, or lacking a recipient route. Some paths support only broadcast or delayed relay pickup.

### 10.2 Transport selection policy

Stage A: **eligibility filter** (hard constraints): user consent and plan; authenticated destination route; link readiness; effective MTU/fragmentation; TTL; radio airtime quotas; payload class; background availability; cellular/satellite data price; policy blocking.

Stage B: **ranking** (soft constraints). Example *design objective*, not measured formula:

\[
J(p)=w_d\hat{D}(p)+w_e\hat{E}(p)+w_c\hat{C}(p)+w_b\hat{B}(p)+w_m\hat{M}(p)
\]

where estimated deadline delay `D`, energy `E`, monetary cost `C`, expected bytes/airtime `B`, and metadata exposure `M` are normalized over eligible paths. A path whose existence is uncertain can be modeled with an availability probability and an uncertainty penalty. Weights depend on user goals (low latency vs low power vs privacy), but **must** be supported by measurement and user consent rather than arbitrary security claims.

Stage C: **handover mechanics**: use short hysteresis windows to avoid oscillation; send one path initially when cheap/reliable; consider racing or small bounded replication only for urgent messages; never trigger new E2EE encryption merely due to path changes; keep a transport-independent retry timeline and receipt correlation.

### 10.3 Transport comparison

| Transport | Advantage | Failure/limitation | MVP priority |
|---|---|---|---|
| HTTPS/WebSocket relay | Familiar server, reachable IP, easy testing | Requires backhaul, exposes metadata to operator | **P0** |
| BLE GATT | No SIM or Wi-Fi radio; low-power nearby | Discovery and throughput/MTU/background constraints | **P0** |
| BLE via Nearby Connections | Faster Android proof of concept | May use Wi-Fi and Google Play services; backend is abstracted | Optional quick prototype |
| Wi-Fi Direct / local IP | Higher bandwidth local link | Wi-Fi radio required; platform variance | P2 |
| LoRa via Meshtastic | Long-range low bit-rate mesh | External hardware, tiny payloads, airtime constraints | P3 |
| Reticulum adapter | Heterogeneous network concepts | Additional network stack and implementation burden | Research/P3 |
| Satellite-backed gateway | Cross-region reach where service exists | Terminal, provider, regulations, cost and coverage | P4 |

## 11. Delay-tolerant routing, radios, and gateways

### 11.1 Forwarding modes to compare

- **Direct-delivery:** sender retains until recipient is discovered. Minimal radio duplication, low reach with sparse encounters.
- **Store-and-forward via gateway/mailbox:** ciphertext can wait at an intermediary, with configured TTL and quotas; the user must consent to what metadata the intermediary gets.
- **Epidemic forwarding:** forward unseen ciphertext to encountered peers. Good theoretical reach baseline, terrible default for congested constrained meshes.
- **Spray-and-Wait:** assign a limited replica budget; useful research baseline.
- **Contact-aware heuristics (PRoPHET-like):** route based on prior meetings; could improve delivery but create a sensitive contact-history database.

**Recommendation:** launch with *direct plus trusted or explicitly opted-in relay store-and-forward*. Keep peer-to-peer replication opt-in and bounded. Users should never unknowingly donate battery, airtime or mobile data to strangers.

### 11.2 Fragmentation and radio link budget

Constrained packets require an application-message-to-transport-frame boundary:

```text
Encrypted envelope E (may be > 1 radio frame)
         |
   split into bounded fragments
         |
  frame_id | fragment_number | fragment_count | payload_chunk | integrity check
         |
  low-rate radio or gateway
         |
  bounded reassembly (quotas + timeouts)
         |
  compare commitment of reconstructed E
         |
  verify/decrypt original E at intended endpoint
```

A fragment-level CRC detects accidental corruption but is not a substitute for end-to-end authenticated encryption. If gateway hop authentication is desired, derive or provision **separate transport-layer keys** and never give relays chat decryption keys. Defend against fragments that claim huge counts, conflicting chunk bytes, replayed frame IDs, partial reassembly exhaustion and malicious unbounded retries.

**Airtime matters more than headline range.** At low data rates, increasing ciphertext overhead, sending copies through multiple mesh hops or transmitting prekey bundles can consume a substantial airtime budget. The experiment should estimate or measure airtime and power using the selected hardware's actual PHY/radio settings. Do not insert an invented “LoRa works X km” figure: terrain, antennas, spreading factor, local regulations and network contention dominate.

### 11.3 Gateway trust and deployment

A Raspberry Pi gateway might accept BLE/USB frames from an external LoRa node, queue ciphertext, and forward to an IP service. That Pi can be compromised, offline, or censor messages. Therefore:

- End-to-end identity/content authentication must occur at the phones.
- The gateway must not possess chat session keys.
- Apply quotas, queue encryption at rest where appropriate, expiry, abuse controls, local operator transparency and update strategy.
- Clearly separate radio link ACKs, gateway queue ACKs and recipient ACKs.
- The public internet relay must be replaceable; otherwise the “decentralized” claim would be misleading.

### 11.4 Satellite scope

**Feasible scope:** replace a gateway's terrestrial internet backhaul with a legitimate commercial satellite data service, then send an already encrypted message through the gateway and remote path. **Not feasible as a generic app feature:** making an arbitrary stock phone transmit satellite messages merely by installing software. Direct-to-device services and native satellite APIs, where available, are subject to supported hardware, operating systems, carriers/providers, geography and product restrictions. Costs, bandwidth and access conditions must be checked for the selected service at implementation time.

### 11.5 Australian radio law

For experiments in Western Australia, use the [ACMA Low Interference Potential Devices (LIPD) class-licence guidance](https://www.acma.gov.au/licences/low-interference-potential-devices-lipd-class-licence) and the **[Radiocommunications (Low Interference Potential Devices) Class Licence 2025](https://www.legislation.gov.au/F2025L01047/asmade/text)**. The 2025 instrument replaced the previous 2015 class licence from October 2025. Check the **specific permitted operating frequencies, equipment class, emission, power, location and supply standards** for your hardware/firmware combination. A class licence does not mean arbitrary transmit frequencies or powers are legal. This document deliberately makes **no unsupported band/power entitlement claim**.

## 12. Mobile-platform engineering

### 12.1 Android — recommended first target

Official references: [Android BLE background communication](https://developer.android.com/develop/connectivity/bluetooth/ble/background) and [Bluetooth permissions](https://developer.android.com/develop/connectivity/bluetooth/bt-permissions).

- Implement explicit runtime permission flows for scanning/advertising/connect actions and display radio state clearly.
- On recent Android, use appropriately scoped scans and `PendingIntent` scan delivery or companion-device facilities for supported cases; do not assume the process can remain alive indefinitely.
- Foreground services are subject to launch and service-type restrictions; users need visible battery and background-operation choices.
- Android's documented BLE behavior varies with API version, device manufacturer, energy saver and app lifecycle. Test physical devices, not just an emulator.
- Begin with text-only payloads and foreground-first user journeys; expand to background reliability only when measurements justify the complexity.
- Google Nearby Connections can be helpful for a rapid **no-internet** demo, but its documented use of Wi-Fi means it does not meet the stricter promise of operating when a phone's **Wi-Fi radio is disabled**.

### 12.2 iOS — separate compatibility research

Official references: [Apple Core Bluetooth](https://developer.apple.com/documentation/corebluetooth) and [Core Bluetooth background processing](https://developer.apple.com/library/archive/documentation/NetworkingInternetWeb/Conceptual/CoreBluetooth_concepts/CoreBluetoothBackgroundProcessingForIOSApps/PerformingTasksWhileYourAppIsInTheBackground.html).

Historically, iOS background BLE scanning/advertising was constrained, and apps could be suspended or terminated. **Important 2026 nuance:** Apple's current Core Bluetooth overview says that on **iOS 26 and later**, an app with an instantiated `CBManager` that begins a Live Activity before backgrounding can continue certain Bluetooth operations with foreground-like privileges. This is *not* equivalent to guaranteeing an indefinite background mesh: Live Activity lifecycle, user experience, system resource controls, platform compatibility and App Store requirements still need device testing. Older documentation remains useful for classic background-mode behavior. Plan an iOS experiment rather than asserting categorical impossibility or guaranteed success.

### 12.3 Product UX principles

- Show **“Queued on this device”**, **“Accepted by relay”**, **“Received by contact device”**, and **“Read”** distinctly.
- Show whether the user is operating **Internet**, **Nearby Bluetooth**, or **Gateway**, without exposing implementation details unnecessarily.
- Provide a contact verification screen with QR/fingerprint and warn on key changes.
- Let users restrict use of expensive relays and third-party forwarding.
- Offer an explicit *airplane-mode laboratory test* to demonstrate an actual Bluetooth-only path.
- Never display “delivered worldwide” based merely on a local radio write or gateway ACK.

## 13. Backend, persistence, and key management

### 13.1 Minimal relay service

A simple relay may maintain a table of encrypted messages keyed by recipient mailbox capabilities, with per-mailbox quotas and TTL. It should also offer *authenticated* prekey lookup/publication for online onboarding. The server cannot verify a recipient's plaintext, and should not have session keys. Prekeys must be associated with verified device identities; merely using HTTPS does not prevent a malicious or compromised directory from substituting an account's keys.

**Suggested lab endpoints** (not final standardized API):

```text
POST /v1/prekeys               # authenticated publish / rotate
GET  /v1/prekeys/{identifier}  # signed device/prekey bundle
POST /v1/mailboxes/{token}     # deposit ciphertext; quota-controlled
GET  /v1/mailboxes/{token}     # retrieve ciphertext, authenticated capability
POST /v1/relay/receipt         # optional relay-level receipt; not end-to-end ACK
WS   /v1/events               # optional online hint and live delivery
```

Rate limiting, authorization, token rotation, anti-enumeration, authenticated publishing, duplicate suppression and abuse response are security requirements, not afterthoughts. The endpoint paths are examples rather than a vetted wire protocol.

### 13.2 Local database proposal

| Table / record | Key content | Privacy requirement |
|---|---|---|
| Identity | Device key handles, verification metadata | Private keys in secure storage; never store plaintext raw secrets in logs |
| Contacts | Verified identity keys, change history | Encrypted-at-rest data and controlled export |
| Sessions | Ratchet state / library serialization | Atomic updates, restricted access, backup policy |
| Outbox | Immutable ciphertext, message ID, retry metadata | Durable, encrypted-at-rest where practical |
| Inbox | Envelopes, processing state | Persist seen IDs before user-visible duplicate rendering |
| Mailboxes/routes | Rotating routing capabilities | Minimize retention and avoid social-graph leakage |
| Metrics | Coarse duration/error counters | Opt-in; redact IDs, payloads and location |

For Android, consider Room/SQLite and Android Keystore-backed wrapping, while recognizing that a hardware-backed keystore alone does not solve runtime plaintext compromise or secure ratchet persistence.

### 13.3 Recovery and multi-device are research questions

A single device's private identity key can live only there, simplifying security but making replacement difficult. Recovery via plaintext cloud backup defeats the threat model. Sharing one long-lived private key across every device raises compromise impact. A more mature model binds independent signed device keys to a recoverable/revocable account root; this requires sophisticated revocation, trust-change propagation and potentially a transparency mechanism. **Exclude transparent cross-device migration from MVP**, and document its absence in the UI.

## 14. Experimental methodology

### 14.1 Required baseline experiments

| Exp. | Setup | Baseline | Candidate | Required result |
|---|---|---|---|---|
| E1 | Two Android phones, controlled IP loss | IP only | IP→BLE fallback | Deadline delivery ratio; switch delay |
| E2 | Both transports disappear, then recover | No persistence | Persistent encrypted queue | Replay-safe eventual rendering |
| E3 | Same message arrives via both links | Naive acceptance | Durable dedup+ACK | Exactly one rendered UI item |
| E4 | Fake relay substitutes recipient key | Blind directory | Fingerprint-verified binding | No silent trust switch |
| E5 | Simulated variable loss/cost | Fixed priority | Adaptive scheduler | Delay/cost/energy tradeoff |
| E6 | BLE background lifecycle | Foreground | Background modes | Actual availability by OS/device |
| E7 | Optional LoRa nodes | Unfragmented short message | Bounded fragment/reassembly | Payload budget and loss measurements |
| E8 | Gateway partitions | Direct only | Store-and-forward | Delivery, storage and congestion cost |

### 14.2 Metrics

- **Deadline delivery ratio:** distinct messages authenticated by the target device by deadline ÷ distinct generated messages. Report a separate no-deadline eventual-delivery metric if meaningful.
- **Latency:** creation-to-authenticated-recipient-receipt latency; report median, P95 and distribution, and give delivery failures separately rather than dropping them silently.
- **Transport-switch completion:** interruption until next viable successful destination-level delivery; cannot always be measured when no path exists.
- **Airtime / transmitted bytes:** total per logical message and per successful delivery, including retries and fragments.
- **Battery and CPU:** measured or calibrated device energy consumption; label simulator-only energy proxies clearly.
- **Duplicates:** physical packet copies, repeated decrypt attempts and duplicate UI renderings as *different* metrics.
- **Storage and retry pressure:** queue backlog bytes, oldest queued message age and expirations.
- **Security outcomes:** rejected malformed frames, replay attacks, MITM key substitutions, parser fuzz findings and leaked metadata categories.

### 14.3 Experimental controls

Use identical device pairs and message traces for each policy, pin source code and dependency versions, record Android/iOS build number, battery state, radio conditions, distance/orientation, payload size, packet loss injection and random seed. Run repeated independent trials (e.g., at least 20 seeded simulator runs as an **initial methodological choice**, not a universal sufficiency standard), then report confidence intervals or bootstrap intervals, and explain sample size/assumptions. Real BLE distances and gateway airtime must be measured independently of simulation.

### 14.4 Simulation model

An event-based trace can contain `(time, peer_A, peer_B, transport, usable_bytes, contact_duration, error_rate, energy_proxy, monetary_cost)`. Candidate schedulers receive **only observations available at that time**, not future events. Evaluate with matched traces and intentional partitions. Include adversarial traces: bursts, duplicated packets, changing peer IDs, clock skew, tiny contact windows, exhausted batteries and queue pressure.

### 14.5 Acceptance checklist for a demo

- [ ] Two *physical* Android devices run the native app.
- [ ] No SIM or phone number is needed for account identity.
- [ ] Verified contacts see the same fingerprints before and after link switch.
- [ ] BLE works with **Wi-Fi radio disabled** on the sender and receiver where supported, verified by device settings/logs.
- [ ] The same committed encrypted envelope retries across links; no plaintext enters the adapter.
- [ ] Message rendering is idempotent when both links deliver duplicates.
- [ ] Recipient-level ACK is cryptographically authenticated.
- [ ] A 1–5 minute disconnected interval is handled by durable storage, not assumed live network.
- [ ] Restart/crash tests preserve session and outbox consistency.
- [ ] Fuzz/negative tests reject malformed, oversized and replayed envelopes.
- [ ] README distinguishes features implemented, simulated and future planned.

## 15. Portfolio development roadmap

### Stage 0 — Reconcile the existing starter (1–3 focused sessions)

The previously prepared starter bundle contains Kotlin/JVM protocol files and Android Compose scaffolding. Its own README describes **simulated Internet and Bluetooth transports**, transient keys and in-memory queues; it explicitly does **not** implement BLE GATT, real IP relay, persistent queues, asynchronous ratcheting or satellite integration. Preserve it as an educational simulator, not as a real production security foundation.

Deliverables: build reproducibility, CI script, dependency inventory, `ARCHITECTURE.md`, `SECURITY.md`, threat model and a failing-test-first real-transport boundary. Review its current demo cryptographic construction; do not advertise Signal-equivalent protection.

### Stage 1 — Real IP and persistent state

Build a minimal internet relay with authenticated prekey/device distribution and ciphertext mailboxes, implement local persistent outbox/inbox, and add transport-independent message/receipt handling. This creates reliable observability before Bluetooth enters the picture. Test offline recipients, relay restarts, duplicate responses and encrypted storage behavior.

**Demo:** Alice sends while Bob is offline; Bob connects later and authenticates/decrypts after queue pickup.

### Stage 2 — Native BLE and actual failover

Implement Android BLE discovery, secure pairing UX and GATT framing. Add link reachability and retry rules. First test two unlocked phones with both apps open; then screen-locked/background conditions. Record precise device-level results.

**Demo:** Alice sends via internet, internet disappears, then the same chat continues via BLE. Both still show the same verified contact fingerprint.

### Stage 3 — Security upgrade and verification

Use a maintained reviewed E2EE library/protocol after licensing/compatibility assessment, implement robust prekey management, transactionally persistent ratchet state, sender/recipient binding, contact key-change warnings, signed device keys and authenticated delivery receipts. Review with external mentors if possible; include public threat model and security limitations.

**Demo:** replay, tampering, malicious relay, stale key, crash recovery and duplicate-delivery test cases pass.

### Stage 4 — Empirical networking paper/report

Build a seeded simulator and datasets; compare internet-only, fixed priority, opportunistic forwarding and bounded adaptive scheduling. Write reproducible experiment scripts, report graphs with uncertainty, log adverse cases, and explain why the observed benefit does or does not generalize to hardware.

**Academic output:** a short systems-style paper with Introduction, Related Work, Design, Threat Model, Experimental Setup, Results, Limitations and Reproducibility appendix.

### Stage 5 — Raspberry Pi + LoRa extension

Integrate an external LoRa/Meshtastic device through BLE/USB to a Pi gateway. Benchmark short texts, fragmentation, loss, queue backlog and actual airtime with compliant local radio settings. Use LoRa as a data bearer, keeping application-level E2EE intact.

**Demo:** radio node → Pi gateway → distant internet endpoint (plus return ACK if feasible), with measured packet overhead.

### Stage 6 — iOS and satellite feasibility

Port only mature protocol/persistence components, investigate iOS 26 Live Activity-related Core Bluetooth behavior, and evaluate one legitimate satellite backhaul provider or an accurately labeled link emulator. Only claim hardware satellite support after an end-to-end physical demonstration.

### Suggested portfolio presentation

An interviewer-ready GitHub repository should have: a **90-second demo video**, one architecture diagram, a security scope/limitations page, threat-model table, test instructions that work on two real devices, CI checks, metrics figures, hardware inventory, and an honest “what breaks” section. The primary job-market signal is engineering rigor: isolation of concerns, reliable persistence, OS-level debugging, reproducible experiments and responsible security claims.

## 16. Risk register and open problems

| Risk | Likelihood | Impact | Reduction strategy |
|---|---|---|---|
| Cryptography implemented incorrectly | High for custom protocol | Critical | Use audited established E2EE implementation; constrain prototype claims |
| BLE scan/advertise fails in background | High on some platforms | High | Physical matrix, foreground-first launch, state restoration where available |
| Keys and outbox become inconsistent after crash | Medium | Critical | Atomic persistence and fault injection |
| Link selection thrashes / wastes battery | Medium | Medium | Hysteresis, quotas, measured costs |
| App reveals stable IDs over radio | Medium | High privacy impact | Rotating routing identifiers, minimize clear header, metadata review |
| LoRa payload/airtime makes ratchet headers expensive | High | Medium | Measure framing, gateway aggregation, bound payload types |
| No safe offline first-contact key channel | Medium | High | QR/out-of-band verification and cached signed bundles |
| iOS behaves differently from Android | High | Medium | Treat iOS as distinct research target |
| Loss of phone implies permanent identity loss | High without recovery | High | Explicit MVP non-goal; later signed device/root recovery design |
| Server becomes single central dependency | Medium | Medium | Local BLE independence and future swappable gateways |
| Third-party license incompatible with distribution | Medium | High | License audit and legal review before embedding |
| Regulatory/hardware errors | Medium | High | Consult ACMA 2025 instrument; choose compliant equipment/settings |
| Feature creep (iOS + LoRa + satellite too early) | High | High | Freeze P0 to two Android phones and one failover demo |

**Hardest unsolved design questions for an independent portfolio:** identity/private key recovery without a central trusted identity authority; metadata-private recipient routing while disconnected; spam/DoS control without correlatable identifiers; consistency of ratchet state after device rollback; reliable iOS mesh relay behavior; fairness and resource consent in opportunistic radio meshes; interaction of modern post-quantum headers with sub-kilobyte transports.

## 17. Reading program

Read in this order; each entry has a concrete artifact to produce.

| Sequence | Material | What to extract | Deliverable |
|---|---|---|---|
| 1 | Briar README / architecture | How transports and synchronization are separated | One-page architectural comparison |
| 2 | Signal PQXDH | Offline initial key exchange and authentication assumptions | Contact/bootstrap threat diagram |
| 3 | Double Ratchet spec | Send/receive state, skipped keys, FS/PCS | Crypto-state persistence test plan |
| 4 | RFC 9171 + RFC 9172 | Store-and-forward + bundle security | Envelope/queue design decisions |
| 5 | RFC 9420 + RFC 9750 | Group crypto and service trust split | Decision memo: defer groups vs implement later |
| 6 | Epidemic / Spray-and-Wait / MaxProp | Replication vs cost; scheduling under contacts | Three runnable simulator policies |
| 7 | Reticulum manual | Low-bandwidth heterogeneous addressing | Transport abstraction comparison |
| 8 | Meshtastic mesh/encryption docs | Actual constrained packet format and threat assumptions | Radio overhead spreadsheet |
| 9 | Android BLE background docs | OS-supported discovery and connection lifecycle | Device test matrix |
| 10 | Apple Core Bluetooth docs | iOS background constraints and 2026 options | iOS feasibility matrix |
| 11 | ACMA 2025 class licence | Band/equipment/operating constraints | Documented legal hardware plan |
| 12 | libsignal/OpenMLS implementations | Maintained APIs, licenses, platform builds | Adoption memo; do not copy ad-hoc crypto |

## 18. Annotated bibliography and repositories

### A. Primary cryptography standards and specifications

**[S1]** Kret, E., & Schmidt, R. **The PQXDH Key Agreement Protocol**, Signal specification, revision 3 (2023), updated 2024. https://signal.org/docs/specifications/pqxdh/  
*Relevance:* asynchronous authenticated session initiation and offline prekeys; implementation design should follow audited library behavior.

**[S2]** Perrin, T., Marlinspike, M., and Schmidt, R. **The Double Ratchet Algorithm**, Signal specification, revision 4 (4 Nov 2025). https://signal.org/docs/specifications/doubleratchet/  
*Relevance:* ratchet state and out-of-order handling, FS/PCS discussion; critical for transport-independent retries.

**[S3]** Barnes, R., et al. **RFC 9420: The Messaging Layer Security (MLS) Protocol**, IETF, July 2023. https://www.rfc-editor.org/rfc/rfc9420.html  
*Relevance:* standardized asynchronous group E2EE, for a future group-chat milestone.

**[S4]** Beurdouche, B., et al. **RFC 9750: The Messaging Layer Security (MLS) Architecture**, IETF, April 2025. https://www.rfc-editor.org/rfc/rfc9750.html  
*Relevance:* authentication-service / delivery-service separation, metadata and trust considerations.

**[S5]** Signal Messenger. **libsignal**, GitHub. https://github.com/signalapp/libsignal  
*Relevance:* major production implementation reference. **Caution:** AGPLv3 and the upstream README says use outside Signal is unsupported.

**[S6]** OpenMLS. **OpenMLS**, GitHub. https://github.com/openmls/openmls  
*Relevance:* MLS implementation and Rust interoperability research.

### B. Delay-tolerant networking, forwarding and network security

**[N1]** Burleigh, S., et al. **RFC 9171: Bundle Protocol Version 7**, IETF, January 2022. https://www.rfc-editor.org/rfc/rfc9171.html  
*Relevance:* a standards-based model for store-carry-forward systems and bundles.

**[N2]** Birrane, E., & McKeever, K. **RFC 9172: Bundle Protocol Security (BPSec)**, IETF, January 2022. https://www.rfc-editor.org/rfc/rfc9172.html  
*Relevance:* security processing in a DTN; distinguish bundle integrity from application E2EE.

**[N3]** Lindgren, A., et al. **RFC 6693: Probabilistic Routing Protocol for Intermittently Connected Networks**, IRTF, August 2012. https://www.rfc-editor.org/rfc/rfc6693.html  
*Relevance:* probability-based routing and risks of encounter-history dependence.

**[N4]** Vahdat, A., & Becker, D. **Epidemic Routing for Partially-Connected Ad Hoc Networks**, technical report, 2000. https://www.csl.mtu.edu/cs5461/www/Reading/Vahdat-TR99-epidemic.pdf  
*Relevance:* forwarding baseline in sparse contact networks; high overhead under unconstrained replication.

**[N5]** Spyropoulos, T., Psounis, K., & Raghavendra, C. S. **Spray and Wait: An Efficient Routing Scheme for Intermittently Connected Mobile Networks**, 2005. https://doi.org/10.1145/1080139.1080143  
*Relevance:* finite-copy forwarding, suitable for experimental comparison.

**[N6]** Burgess, J., Gallagher, B., Jensen, D., & Levine, B. **MaxProp: Routing for Vehicle-Based Disruption-Tolerant Networks**, IEEE INFOCOM, 2006. https://doi.org/10.1109/INFOCOM.2006.228  
*Relevance:* prioritization under limited message-transfer opportunities.

### C. Real-world systems and source code

**[P1]** Briar Project. **Briar**, source repository/mirror. https://github.com/briar/briar  
*Relevance:* Android secure messaging using Bluetooth/Wi-Fi/Tor across different connectivity conditions.

**[P2]** Briar Project. **Briar Mailbox**. https://github.com/briar/briar-mailbox  
*Relevance:* persistence/offline mailbox idea and deployment tradeoffs.

**[P3]** Reticulum Project. **Reticulum Network Stack Manual**. https://reticulum.network/manual/  
*Relevance:* heterogeneous packet networking including low-bandwidth carrier types.

**[P4]** Meshtastic Project. **Mesh Broadcast Algorithm**. https://meshtastic.org/docs/overview/mesh-algo/  
*Relevance:* real constrained radio forwarding and contention.

**[P5]** Meshtastic Project. **Encryption**. https://meshtastic.org/docs/overview/encryption/  
*Relevance:* understand the current channel/DM crypto model and why Aether's E2EE layer should not assume trusted radio transport.

**[P6]** Meshtastic Project. **Firmware**. https://github.com/meshtastic/firmware  
*Relevance:* radio firmware and gateway integration possibilities.

**[P7]** libp2p. **rust-libp2p**. https://github.com/libp2p/rust-libp2p  
*Relevance:* pluggable networking and peer identity on IP transports.

**[P8]** n0-computer. **Iroh**. https://github.com/n0-computer/iroh  
*Relevance:* public-key peer discovery / QUIC / NAT traversal over IP.

### D. Mobile APIs and regulation

**[M1]** Android Developers. **Communicate in the background (Bluetooth LE)**. https://developer.android.com/develop/connectivity/bluetooth/ble/background  
*Relevance:* actual Android background BLE behavior and strategies.

**[M2]** Android Developers. **Bluetooth permissions**. https://developer.android.com/develop/connectivity/bluetooth/bt-permissions  
*Relevance:* API-version-specific discovery/connection permission requirements.

**[M3]** Google for Developers. **Nearby Connections Overview**. https://developers.google.com/nearby/connections/overview  
*Relevance:* fast offline P2P alternative with a Bluetooth/BLE/**Wi-Fi** hybrid stack; important distinction from strict Wi-Fi-disabled operation.

**[M4]** Apple Developer. **Core Bluetooth**. https://developer.apple.com/documentation/corebluetooth  
*Relevance:* BLE on Apple systems, including iOS 26-specific Live Activity-related background allowances documented as of October 2026.

**[M5]** Apple Developer Archive. **Core Bluetooth Background Processing for iOS Apps**. https://developer.apple.com/library/archive/documentation/NetworkingInternetWeb/Conceptual/CoreBluetooth_concepts/CoreBluetoothBackgroundProcessingForIOSApps/PerformingTasksWhileYourAppIsInTheBackground.html  
*Relevance:* traditional background mode, scanning and advertising limitations. Read with newer M4 documentation.

**[M6]** ACMA. **Low interference potential devices class licence**. https://www.acma.gov.au/licences/low-interference-potential-devices-lipd-class-licence  
*Relevance:* Australian regulator overview, conditions and permitted device types.

**[M7]** Federal Register of Legislation. **Radiocommunications (Low Interference Potential Devices) Class Licence 2025**. https://www.legislation.gov.au/F2025L01047/asmade/text  
*Relevance:* current Australian primary legislative instrument for eligible short-range radio equipment.

### Source-verification notes

- Standards and official platform pages above were checked against live public references on **21 October 2026**. Other links are canonical repository/project locations or bibliographic identifiers; check current README, licence and API versions before implementation.
- Existing open-source projects demonstrate parts of the architecture, but their presence is **not** evidence that all proposed integrations work together without custom engineering.
- This is a technical research document, **not** a systematic literature review claiming exhaustive coverage, a security audit, a patent novelty assessment or legal advice.

## 19. Definition of success

The first credible release is **not** “secure worldwide messaging on any phone without internet.” It is:

> **A native Android research app in which two physically distinct devices retain an authenticated cryptographic identity and conversation while exchanging opaque end-to-end encrypted messages over real IP and Bluetooth paths; interrupted delivery is durably queued, retries are idempotent, recipient receipts are authenticated, and the failover behavior is measured and reproducible.**

The second release can add opt-in store-and-forward relays and a Raspberry Pi/LoRa gateway. Only after both are working should a satellite-backed gateway be investigated.

**Interview-ready thesis:** *By separating conversation cryptography from the delivery substrate, we can preserve identity and E2EE across network changes. The engineering challenge is not encryption in isolation, but safe asynchronous state, connectivity discovery, bounded forwarding, mobile OS constraints and correct delivery semantics in disconnected networks.*

---

**End of research dossier.**
