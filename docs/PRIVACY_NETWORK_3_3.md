# Aether 3.3 network privacy prototypes

Five opt-in or default-on changes that reduce what a network observer learns.
There is still no relay, directory or telemetry. These are prototypes, not an
anonymity guarantee.

## 1. Tor transport (hide your IP)

Aether does not bundle or install Tor. It speaks plain SOCKS5 (RFC 1928,
CONNECT, domain-name address type, no authentication) to a proxy you run.

```
aether-cli --tor-proxy 127.0.0.1:9050 run --dir alice --bind 127.0.0.1:7878
AETHER_TOR_PROXY=127.0.0.1:9050 aether-cli add-route --dir alice --to <id> \
  --name onion --transport tcp --address abcdefghijklmnop.onion:7878
```

- `--tor-proxy IP:PORT` (or env `AETHER_TOR_PROXY`) is global. The proxy must be
  a numeric address so the proxy itself is never resolved through DNS.
- When set, every outbound TCP connection (v2 delivery, prekey fetch, v1 TCP,
  cover frames, discovery probes) goes through the proxy. There is no direct
  fallback. Outbound UDP is refused. `run --lan-discovery` is refused (it sends
  local multicast).
- Hostnames, including `.onion`, are sent to the proxy and never resolved
  locally.
- `.onion` routes fail closed: `set-peer` / `add-route` reject them when no
  proxy is configured, and dialing one without a proxy errors before any
  network I/O.
- Inbound stays bound to loopback. To receive over Tor, point a hidden service
  at the listener in `torrc`:

```
HiddenServiceDir /var/lib/tor/aether/
HiddenServicePort 7878 127.0.0.1:7878
```

  Read `hostname` from that directory, share `<name>.onion:7878` with your
  contact over a trusted channel, and have them `add-route` it. The Noise IK
  handshake still authenticates both sides by pinned key; Tor adds IP hiding,
  not identity.

Test: `crates/aether-peer/tests/tor_socks.rs` runs a fake SOCKS5 server on
127.0.0.1 in front of a real Aether listener. A v2 ratchet message to a
`.onion` name (prekey fetch plus message) is delivered and the signed receipt
verified; the proxy sees only the hostname, and even a loopback address is
dialed through the proxy. Unit tests cover the handshake bytes and fail-closed
behaviour. Tor itself was not run.

## 2. Legacy v1/UDP is opt-in

v1 envelopes carry `from`, `to` and a timestamp in plaintext, and UDP has no
session. These now require the global flag `--allow-legacy-v1`:
`send`, `flush`, `listen-udp`, `run --udp-bind`, and `add-route --transport udp`.
Without it they exit with an explanatory error; outbound UDP is also refused at
the transport layer, so an old stored `udp` route is never used. v2
(`send-ratchet`, `flush-ratchet`, ...) is unaffected, as is the desktop app
(v2 only). The demos `two-peer-demo.sh`, `transport-failover-demo.sh` and
`lan-discovery-demo.sh` pass the flag.

A plain `run` still retries any v1 envelopes already queued over TCP (those
travel inside Noise).

## 3. Size padding

Every Noise transport plaintext is `u16 big-endian length || payload || zeros`,
padded to 512, 2048, 8192 or 32768 bytes; larger payloads (up to the 32768-byte
frame limit) use 32770 bytes. All sizes plus the 16-byte tag stay below Noise's
65535-byte limit. The receiver rejects a record whose length is not exactly the
bucket its declared payload needs, whose padding is non-zero, or that is
truncated. Tests: payloads of different size in one bucket give identical
ciphertext lengths on the wire, and each inconsistency is rejected.

Cost: a short message costs 512 bytes plus framing instead of tens of bytes.
Wire format change: 3.3 peers do not interoperate with older peers.

## 4. Timing obfuscation and cover traffic (both off by default)

- `PeerFrame::Cover` has no payload. Inside an authenticated Noise session the
  receiver drops it: nothing stored, no receipt. It still counts toward the
  existing per-session frame limit. Outside Noise it is rejected like any
  other frame.
- `run --cover-ms N`: about every N ms (uniform from N/2 to 3N/2) send one
  Cover frame, in a fresh Noise session, to a random pinned contact that has a
  TCP route. Failures are ignored. N is 100 to 3,600,000.
- `run --send-jitter-ms N`: a random 0..N ms delay before each outbound
  delivery attempt (v2 delivery, v1 route attempt, cover). N is 1 to 60,000.

Tests: the receiver ignores Cover frames (the first reply on the session is the
receipt for the real envelope that follows; storage unchanged), `send_cover`
reaches a pinned listener and stores nothing, and delay bounds hold for both
jitter and the cover interval.

## 5. Coarse timestamps

`sent_at_ms` in new v2 packets, and the copy inside the encrypted message, is
rounded down to the minute. Audit of every use: the only checks are that the
inner and outer values are equal; freshness checks apply to prekey bundles
(unchanged, they use the real clock); message order uses queue rowids and
message ids; the desktop timeline passes the value through and the UI only
uses it to sort contacts by recent activity (minute granularity is fine).
Old packets with exact timestamps still verify.

## Residual risks

- Tor is third-party volunteer infrastructure. Exit/guard compromise and
  traffic confirmation by an observer of both ends are not prevented.
  The SOCKS5 client has no stream isolation or authentication.
- A global passive observer can still correlate timing and volume. Padding
  hides size only within a bucket; cover traffic here is sparse, one small frame
  to one contact, and does not mimic real traffic patterns. Hiding presence
  would need constant-rate cover to every contact.
- Padding and cover cost bandwidth, battery and, on Tor, load on the network.
- Without `--tor-proxy`, peers still see your IP, and `--lan-discovery` still
  leaks presence on the local network.
- A listener on a hidden service accepts connections from anyone; only pinned
  Noise keys get further.
- The proxy setting is per process. A desktop build does not read it and
  connects directly.
- Minute-rounded times still reveal the minute a message was sent to its
  recipient (and to anyone who can read the packet, which only the recipient
  and the sender's device can).

## Test results

- `cargo fmt --all -- --check`: clean. `cargo clippy --workspace --all-targets -- -D warnings`: clean.
- `cargo test --workspace --all-targets`: 113 passed, 0 failed (includes the SOCKS5 integration test, padding, cover and jitter tests).
- `cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml`: 3 passed.
- `scripts/release_gate.py --native --smoke --validation-only`: every stage passed except one run in which `real_prekey_first_contact` hit its 900 s timeout because file reads on the build machine stalled; the same script (`mvp-1.9-auto-prekey-demo.sh`) passes when run directly. See the final report for the re-run.
- `examples/*.sh` (no parallels scripts exist): all 22 pass.
