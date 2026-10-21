# Aether architecture decision — MVP 0.4

## Hard privacy constraint

**No central server** — and therefore no central message DB, encrypted relay
mailbox, central identity directory or message telemetry. Messages, retry
metadata, routes and identities live on the participating endpoint devices.
The codebase has no relay service crate and does not initiate communication
with any global service. This has a fundamental availability tradeoff: there
must be a direct reachable path for the sender to deliver while online.

## Data flow

```text
                   Alice's device                       Bob's device
             ┌──────────────────────────┐         ┌───────────────────────────┐
UI / CLI ───▶│ aether-core: encrypt()   │         │ aether-core: verify+dec   │
             │ LocalStore::queue_outgoing│         │ LocalStore::accept_incoming│
             │ Local SQLite OUTBOX       │         │ Local SQLite INBOX       │
             │        │                 │         │            │             │
             │ route selector           │         │  signed delivery receipt │
             │  ├─ TCPTransport ────────┼────────▶│  TCP direct listener      │
             │  └─ UDPTransport ────────┼────────▶│  UDP direct listener      │
             │  ◀── signed receipt ─────┼─────────┤                         │
             │ LocalStore::mark_delivered│         └───────────────────────────┘
             └──────────────────────────┘
                        NO CENTRAL NODE
```

The receiver verifies the sender's pinned key, decrypts, and stores the
ciphertext durably before signing the ACK. A malicious or wrong recipient
cannot fabricate a valid ACK for the expected pinned identity.

## Module boundaries

- `aether-core`: wire format, demo identity, message sealing/opening, receipts.
  No socket, SQLite or UI dependencies.
- `aether-storage`: local-only DB and route table, migrations, retry deadlines,
  idempotent insert. No network code or private key access.
- `aether-transport`: `Transport` trait and adapter registry. A transport gets
  a public envelope, public pinned recipient card and address. It is never given
  the local private key, plaintext, profile directory or DB handle.
- `aether-peer`: orchestrates trust validation, dispatch, local commits and retry.
- `aether-cli`: thin shell-facing commands. Native mobile platforms will need
  OS BLE discovery, background-task and keychain bindings outside this crate.

## Transport contract

A transport succeeds only if a receipt signature verifies against the *intended
recipient's pinned contact key* and the *exact envelope ID*. Transports may
fail spuriously. No transport retries with a newly encrypted envelope. The
orchestrator iterates routes of ascending numeric priority, with stable ties.
A previous route can deliver and lose its ACK; a later route must repeat the
same encrypted bytes to make receiver-side dedup work.

UDP frames are limited to 1,200 bytes. Larger messages cannot use UDP yet,
but can fall through to TCP if configured. IPv4 and IPv6 numeric addresses
are supported; addresses are configured out of band. UDP lacks congestion and
fragmentation machinery at this stage.

## Database & upgrades

`messages.sqlite3` is within each peer's private profile directory. It stores
AEAD-protected envelope bodies, message IDs, visible sender/recipient metadata,
queue statuses and retry timestamps. It is NOT an encrypted database.

MVP 0.2 -> 0.3 added `attempt_count`, `next_attempt_ms` and `peer_endpoints`.
MVP 0.3 -> 0.4 adds `peer_routes(peer_id,name,scheme,address,priority)` and
copies old single-route mappings to `legacy-tcp`; migrations don't discard the
outbox. Routes can change while a message is queued. A change resets backoff.

## Failure / acceptance criteria

1. Bob offline: Alice's outbox retains ciphertext, never sent to an intermediary.
2. Bob UDP online but TCP primary offline: the same queued envelope succeeds
   on UDP, and Alice verifies Bob's signed receipt.
3. Bob accepts via TCP, ACK lost: Alice resends identical envelope via UDP,
   Bob deduplicates, and Alice marks it delivered only after verified ACK.
4. Both paths unavailable: message stays queued; failure count and next retry
   persist after profile reload.
5. Existing v0.3 profile: open creates `legacy-tcp`, retains ciphertext and ID.

These criteria have source tests and two demo scripts, but executable validation
requires Cargo (unavailable in the authoring environment).

## Explicit future design choices

- Replace demo crypto with a reviewed ratcheting protocol, avoid inventing one.
- Keep transport I/O independent of identity, session and crypto state.
- Model asynchronous, probabilistic mesh store-and-forward only if the user
  explicitly permits ciphertext to reside temporarily on *peer-operated*
  devices. This MVP does NOT transfer messages to such intermediaries.
- Design for mobile bindings and platform-owned secure key stores; neither
  the current CLI nor UDP listener is a production mobile messaging service.
