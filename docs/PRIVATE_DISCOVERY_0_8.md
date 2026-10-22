# MVP 0.8 — Private discovery and live identity checks

## Threat model and privacy model

A passive LAN observer must not see permanent device fingerprints in discovery
beacons. A peer must already be explicitly pinned; discovery never auto-adds a
new contact. An active LAN attacker must not be able to introduce an arbitrary
route merely by replaying or modifying a recorded beacon. The endpoint's TCP
listener must prove knowledge of the expected Ed25519 private signing key.

**Not provided:** complete network anonymity, traffic-analysis resistance,
secure device pairing, resistance to live relaying, NAT traversal, Bluetooth,
or a transport-encrypted session. All applications and network hosts see IP
addresses and ports; a known contact can recognize your rotating tokens.

## Protocol (experimental version 2)

1. Users exchange self-signed contact cards out-of-band and independently verify
   the fingerprints before importing them on each device.
2. For each pinned contact, the sender computes X25519(shared static key) and
   HKDF-SHA256 with domain-separated label, sender fingerprint as context, and
   30-second epoch. The result is a 128-bit rotating, pairwise pseudonym.
3. Every announcement includes protocol version, token, timestamp, random
   128-bit nonce, direct TCP/UDP ports, and Ed25519 signature. No stable public
   key or identity fingerprint is serialized in the beacon. Receivers use the
   source IP from the datagram (rather than attacker-controlled JSON).
4. The receiver tests locally pinned cards, rejects stale/tampered announcements,
   and checks a bounded in-memory replay cache.
5. Before storing the candidate endpoint, the receiver initiates a TCP challenge
   to the advertised port. Both sides sign domain-separated fields and fresh
   random challenges. The contacted device must recognize the requester's
   pairwise token and verify the pinned requester's signature before responding.
6. The initiator verifies the response against its pinned contact's Ed25519 key
   AND its just-issued random challenge. Only then may local SQLCipher store a
   45-second expiring TCP route and optional UDP route. No message is sent as
   part of discovery.
7. Normal transport adapters deliver the existing immutable encrypted envelope
   and verify recipient-signed acceptance receipts as before.

The message protocol version (`PROTOCOL_VERSION=1`) is unchanged; only the
optional LAN discovery control protocol is v2. That keeps existing queued
message envelopes intact. Old discovery packets with a `peer_id` field are
rejected by the v2 packet parser; old CLI clients can still exchange messages
through manually configured routes.

## Operational constraints and limitations

- Explicit `--lan-discovery` opt-in; defaults off.
- Requires prior pinned contacts. Each additional contact causes one additional
  discovery beacon per period. Network observers may count these packets.
- Discovered UDP routes are accepted only after a TCP identity proof succeeds.
  UDP-only discovery is not yet supported.
- Discovery is IPv4 only; UDP multicast can be blocked by firewalls/AP isolation.
- Live TCP probing can block discovery until timeout; bounded concurrent probing,
  DoS/rate-limit defenses, and property-based fuzzing are follow-on work.
- The replay cache is in-memory and resets on restart. A repeated recorded
  beacon still requires a fresh live authenticated challenge response.
- Pairwise tokens derive from long-lived static X25519 keys. Compromise of a
  device reveals tags for its pinned relationships and may enable retroactive
  matching when an adversary recorded prior token-bearing beacons. Discovery
  therefore provides modest network observer privacy, not forward secrecy.
- TCP path identity can be authenticated but is not bound to a mutually encrypted
  channel. A proxy can relay challenges to the real peer. Message signatures
  and encrypted envelopes still provide their existing prototype protections.
- No server or database outside the participating devices is created.

## Test coverage

- Rotating token symmetry for intended contact pair, different tokens for
  different pinned relationships and epochs.
- Packet wire does not contain any fingerprint or `peer_id` fields.
- Wrong contacts, modified ports, obsolete timestamp and invalid signatures fail.
- Replayed packet does not repeatedly mutate routes.
- Forged discovery packet does not create a route without a live private-key proof.
- Authenticated local challenge succeeds; queued ciphertext delivers over the
  resulting discovered route with a signed recipient receipt.

See `docs/SECURITY.md` for the broader unaudited E2EE threat model.
