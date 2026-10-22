# Aether MVP 1.1 — direct-peer session lifecycle and resource hardening

## Scope

This is an **incremental hardening** release. It preserves MVP 1.0's identity
format, encrypted SQLite storage, direct TCP/UDP delivery, Noise IK transport,
private LAN discovery and retry semantics. There is **no relay, account service,
server mailbox, hosted database or central storage**. The database and key vault
remain on the participating endpoint device.

**The source has NOT been Cargo-compiled in the authoring environment.** Rust
and dependency registry access were unavailable. A green CI run and a review of
runtime behaviour are prerequisites for relying on this release.

## Changes and reasoning

### 1. Idle timeouts match pooled sessions

Previously both the outbound receipt read and the server's next-message read
used eight seconds. The server therefore closed an authenticated idle session
after eight seconds, silently undermining client-side Noise connection reuse.

- The **outbound receipt** retains its eight-second deadline, so a lost receipt
  cannot block queue delivery indefinitely.
- The **inbound authenticated session** can wait up to 120 seconds for its next
  message before releasing the socket.
- The session protocol and signed receipt format are unchanged.

Test: `noise_session_carries_two_envelopes_with_signed_receipts` pauses for
nine seconds between messages and requires the same Noise session to deliver
both, including duplicate-safe replay of an original envelope.

### 2. Bound session age and record count

The sender rotates cached Noise sessions after **1,024 acknowledged deliveries**
or **10 minutes** of age, whichever comes first. Its cache remains limited to
64 identities/peers/addresses. The recipient closes sessions after **2,048
accepted messages** or **30 minutes**, with a maximum **120 seconds of idle
waiting** between frames. Rotation is a new Noise handshake and does **not**
rotate application-level E2EE keys or provide a Double Ratchet.

Unexpected closure causes the sender to discard its cached transport session;
the original ciphertext remains in the local outbox for retry/failover. A later
attempt may reconnect. No acknowledgement is fabricated.

### 3. Limit inbound TCP admission before accepting sockets

The server acquires one of 32 semaphore permits **before** calling `accept()`;
each accepted socket holds a permit until its handling task exits. The kernel's
listen backlog remains OS-managed. This prevents accumulating many accepted
sockets in the Rust process while waiting for user-space permits.

This is a per-process resource limit, **not** an internet-grade DDoS defence.

### 4. Bound UDP workload before decrypting

The datagram listener enforces a simple process-local, fixed, one-second window:
- No more than 16 accepted datagrams per source IP per second.
- No more than 128 accepted datagrams total per second.
- Oversized datagrams (over 1,200 bytes) are still rejected.

Only admitted datagrams reach frame deserialization, public-key verification,
decryption and SQLCipher writes. Both counters and peer IPs live only in RAM.
This is intentionally simple and can temporarily drop legitimate bursts; UDP
retries remain idempotent. IP-based throttling is not robust against spoofing;
the global limit bounds the total work from source-IP rotation.

Test: `udp_admission_limits_individual_sources_and_global_load` uses a
simulated clock to exercise all limit conditions and window reset.

### 5. Bound public contact-card imports

The JSON reader now rejects contact-card files exceeding 16 KiB before reading
them into memory. This limit applies to existing pinned contact files as well.
The card content is still independently signature-validated. There is no
network contact directory or server lookup.

Test: `contact_import_rejects_oversized_json_before_deserializing`.

## Compatibility

No database migrations, identity changes, message re-encryption or network
format changes are required between MVP 1.0 and MVP 1.1. Stop all running v1.0
processes before replacing the binaries. Back up your local profiles, and
verify both identity unlock and message-delivery workflows after upgrading.

## Security limitations and release gate

- Persistent application message envelopes still use the **experimental
  non-ratcheting encryption design**. This release is **not** Signal/PQXDH/MLS,
  does not provide application-layer post-compromise recovery, and must not be
  trusted with high-risk communications.
- UDP delivery is application-envelope authenticated but does not have a Noise
  transport session. Its rate limiting does not hide traffic metadata.
- The TCP discovery challenge is separate from the Noise message transport.
- No automatic internet traversal (NAT hole punching, TURN, gateways) is
  implemented. Direct reachability is required; offline messages remain on
  sender devices.
- Rate limits and concurrent connection caps reduce some local resource abuse,
  but they do not prove resilience to DoS or side-channel attacks.
- This release is not confirmed to compile. Run `cargo fmt --all`,
  `cargo check --workspace --all-targets`, `cargo test --workspace --all-targets`,
  and the smoke scripts. Run CI on macOS, Linux and Windows and review failures.

## Tests and acceptance criteria

1. Valid Alice and Bob identities use the unchanged pinned-card trust model.
2. After an authenticated sender idles more than eight seconds, the receiver
   accepts the next ciphertext envelope on **the same** Noise session.
3. A UDP source exhausts its 16-datagram/s budget without triggering crypto or
   SQLCipher work; 128 total datagrams/s cap is enforced across multiple IPs.
4. An oversized local contact JSON is rejected before deserialization.
5. TCP/UDP failover, signed receipts, deduplication, vault unlock and SQLCipher
   persistence still pass all existing tests and demos.
6. Search the workspace for a relay executable or server mailbox: none exists.

## Following milestone

Resolve all build/CI failures if found. For MVP 1.2, plan an integration of a
reviewed, forward-secret asynchronous messaging protocol, including prekey
handling without a central key directory, encrypted local ratchet state,
message-order/replay tests, and versioned migration. Do not roll our own ratchet.
