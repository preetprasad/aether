# Aether 3.3 network privacy prototypes

Five opt-in or default-on changes that reduce what a network observer learns.
There is still no relay, directory or telemetry. These are prototypes, not an
anonymity guarantee.

## 1. Tor transport (hide your IP)

Aether does not bundle or install Tor. It speaks plain SOCKS5 (RFC 1928,
CONNECT, domain-name address type) to a proxy you run. It offers only method 0x02
(RFC 1929 username/password) and fails closed if the proxy refuses it. The pair is a
stream-isolation token, not a secret: username `aether`, password = hex of the first 16 bytes
of SHA256("AETHER_SOCKS_ISOLATION_V1" || per-process random 32 bytes || `host:port`). Tor's
default `IsolateSOCKSAuth` then gives each destination its own circuit, and a restarted
process gets fresh circuits. A proxy that only accepts no-auth SOCKS5 will not work.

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
behaviour.

### Real Tor test (Ubuntu 24.04 VM, Tor 0.4.9.11, two v3 onion services)

`scripts/vm/tor-onion-real-test.sh` runs as root in a VM where `torrc` has
`HiddenServiceDir /var/lib/tor/aether-alice/` (port 7878 to 127.0.0.1:17878)
and `aether-bob/` (7878 to 127.0.0.1:27878). Alice and Bob each listen only on
loopback; every message crosses the live Tor network to the other's onion.
Both peers share one VM and one Tor daemon, so this is a functional test of
the Tor path, not an anonymity measurement; the IP-hiding evidence is the
`strace` check. Final result on 2026-12-14: 18 passed, 0 failed.

- `.onion` without `--tor-proxy` is refused before any network I/O.
- Alice to Bob's onion: delivered with a verified signed receipt (5-14 s on a
  fresh circuit); Bob decrypts it.
- `strace -e trace=connect` on Alice's process: the only IPv4 connects are to
  `127.0.0.1:9050` (the Tor SOCKS port); no direct and no IPv6 connections.
- Bob replies to Alice's onion: delivered.
- Bob offline: Alice's message is queued; Bob back: `flush-ratchet` delivers it.
- `add-route` stores a `.onion` route with a proxy and refuses it without one;
  `flush-ratchet --to` (no `--peer`) delivers over the stored onion route.
- Bob under `run --cover-ms 1500`: about 8 connects to the Tor SOCKS port in
  20 s and no other connects; Alice's inbox is unchanged by cover frames.
- v1 `send` is refused without `--allow-legacy-v1`.
- Dave's v2 card advertises his onion with `card --onion`; Alice imports it
  and `send-ratchet` plus `flush-ratchet` reach Dave over that onion with no
  `add-route`. A copy of the card with one onion character changed fails the
  signature check and is refused.

The live runs found three real bugs, all fixed with tests:

1. Callers passed 2-3 s dial deadlines (fine on a LAN), so the first contact
   with any onion timed out while Tor built the circuit. `proxy::connect` now
   gives every proxied dial at least `PROXY_DIAL_TIMEOUT` (45 s).
2. The 8 s prekey-fetch timeout and the 60 s per-attempt cap wrapped that dial
   and would still cancel a slow circuit; `proxy::with_proxy_allowance` adds a
   full proxied dial to both (a fresh-boot run took 14 s).
3. `add-route` rejected every non-numeric address, so stored `.onion` routes
   (the setup documented above) never worked; tcp routes now accept host:port.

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

## Replay of purged messages (v1 and v2)

A v1 message id used to be forgotten on purge, so replaying the identical envelope stored
it again. Purge now writes a tombstone per purged received id: SHA-256 over a key derived
from the device key plus the id (the raw id is not stored), kept 400 days, then removed at
the next purge. The receive path checks tombstones first. The protocol has no envelope
acceptance window, so after 400 days a replay would be stored again. v2 was not affected:
a test shows Olm rejects a replayed prekey message and a later message after the inbox row
is purged.

## Retries are not linkable by bytes

A queued v2 packet is stored once and re-sent unchanged, but each delivery attempt opens a
fresh Noise IK session (new ephemeral keys), so two attempts share no wire bytes (test:
`crates/aether-peer/tests/retry_wire.rs`). Limits: the retry timing, the sender IP and the
approximate size bucket are still visible to an observer, and the receiver sees the same
message id, so retries are linkable by the recipient.

## Fail-closed internet dialing

Without `--tor-proxy`, `aether_transport::proxy::connect` now dials directly only to
loopback, private/LAN (10/8, 172.16/12, 192.168/16, 169.254/16, fc00::/7, fe80::/10) and
CGNAT (100.64/10) IP literals. Any public IP and any DNS name is refused with an error that
names `--tor-proxy` and `--allow-direct-internet` (env `AETHER_ALLOW_DIRECT_INTERNET=1`).
`.onion` stays refused without a proxy. `add-route`/`set-peer` apply the same rule when a
route is saved, so a bad route fails at save time, not at the first retry. The flag is per
process. With the flag your IP is visible to the peer and the network path, as before.
The desktop app does not set the flag: it cannot dial public addresses or names.
Limits: a DNS name that resolves to a LAN address is still refused (names are never
resolved to classify them); a private IP literal may still be a VPN or hostile LAN host.

## Hostname routes (`.onion`)

`add-route --transport tcp` now accepts `host:port` (not only `IP:port`); storage only checks
the syntax and `check_tcp_route` applies the proxy policy above. Stored hostname routes are
used by `send-ratchet --to`, the `run` retry loop, prekey bootstrap and cover traffic, all
through `proxy::connect`, so they go via the SOCKS5 proxy and the name is never resolved
locally. UDP routes remain numeric.

## Onion address inside the signed contact card

`card --onion <56chars>.onion:PORT` (repeatable, max 4) signs reachability hints into the card.

- **Format.** Cards without hints are unchanged: version 1, no `hints` field in the JSON,
  signature domain `AETHER_CONTACT_V1`. Cards with hints are version 2 and are signed under
  the separate domain `AETHER_CONTACT_V2`, which also covers the hint count and each hint
  (length-prefixed). A hint swapped after signing, a hint stripped (with or without
  lowering the version) and a hint added to a v1 card all fail `ContactCard::verify`.
  Old clients refuse v2 cards ("unsupported contact version"): only create one when you
  want it; a hint-free card is accepted by every version.
- **Validation.** Only `<56 base32 chars>.onion:<port>` with the v3 version byte (0x03) is
  accepted, on both creation and verification. The 2-byte checksum is not recomputed here.
- **Import.** `add-contact` still needs `--expect-fingerprint`/`--expect-safety-number`.
  After pinning, a verified hint is stored as the tcp route `onion-hint` (priority 50)
  only if `--tor-proxy`/`AETHER_TOR_PROXY` is set. Otherwise nothing is stored and it prints
  that the hint was ignored (no failure; re-run `add-contact` with the proxy later, re-pinning
  the identical card is a no-op).
- **One onion per identity.** The onion address is a stable identifier. Putting the same
  onion in the cards of two pairwise identities lets those contacts link them by comparing
  addresses. Run a separate onion service per identity. The CLI does not track onions you
  already issued and so does not warn about reuse.
- A signed hint proves the card owner chose the address, not that it is reachable or
  not run by someone else. A later card with a different hint for the same identity is
  refused as a different card ("different keys"); remove the contact to re-pin.

## Listener bind with Tor

With `--tor-proxy`, `listen` and `run` refuse any `--bind` that is not loopback (127.0.0.0/8
or `::1`) unless `--allow-direct-internet` is given. The onion service should forward to a
loopback port; a public or LAN listener would tie your identity to that IP address. Test:
`aether-cli` `bind_tests::tor_proxy_refuses_non_loopback_bind_without_allow_direct_internet`.

## Residual risks

- Tor is third-party volunteer infrastructure. Exit/guard compromise and
  traffic confirmation by an observer of both ends are not prevented.
  Streams are isolated per destination (see section 1), but a custom proxy that ignores
  SOCKS credentials gives no isolation.
- A global passive observer can still correlate timing and volume. Padding
  hides size only within a bucket; cover traffic here is sparse, one small frame
  to one contact, and does not mimic real traffic patterns. Hiding presence
  would need constant-rate cover to every contact.
- Padding and cover cost bandwidth, battery and, on Tor, load on the network.
- Without `--tor-proxy` (and with `--allow-direct-internet`), peers still see your IP, and `--lan-discovery` still
  leaks presence on the local network.
- A listener on a hidden service accepts connections from anyone; only pinned
  Noise keys get further.
- The proxy setting is per process. A desktop build does not read it; it now
  refuses public/DNS dials instead of connecting directly.
- Minute-rounded times still reveal the minute a message was sent to its
  recipient (and to anyone who can read the packet, which only the recipient
  and the sender's device can).

## Test results (HEAD after the batch-1 fixes)

- `cargo fmt --all -- --check`: clean. `cargo clippy --workspace --all-targets -- -D warnings`: clean.
- `cargo test --workspace --all-targets`: 135 passed, 0 failed.
- `examples/*.sh` (Parallels scripts skipped): 24 passed.
- Real Tor test above: 18 passed, 0 failed.
