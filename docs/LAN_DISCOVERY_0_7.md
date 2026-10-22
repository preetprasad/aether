# MVP 0.7 — Authenticated, opt-in LAN discovery

## Purpose and topology

- `aether-core`: immutable signed beacon schema and signature verification.
- `aether-discovery`: UDP/multicast socket and bounded decoding, no persistence.
- `aether-peer`: accepts beacons **only after** local contact-card pinning,
  then records time-limited direct TCP/UDP routes in device-local SQLCipher.
- `aether-storage`: dynamic route expiry; unchanged routes do not reset backoff.
- `aether-cli`: `run --lan-discovery`, off by default.

There is NO server, directory, relay, account provider, or central database.

## Receive validation

1. Reject oversized beacons, malformed JSON, and nonlocal source IPs.
2. Ignore own beacon, and ignore unpinned identities without route creation.
3. Verify contact card fingerprint/key binding and Ed25519 signature.
4. Verify the beacon fields and at-most-120s clock skew.
5. Construct routes from the **observed source IP**, not a remote-provided IP.
6. Save the route as expiring after 45 seconds; the message remains encrypted
   and retries reuse the same envelope and require a signed recipient receipt.

## Known limitations (not production ready)

- Beacon exposes stable identity and reachable TCP/UDP ports on shared Wi-Fi.
- Within freshness window, signed beacons can be replayed from another local
  source IP to cause a temporary routing denial of service. This does not
  authenticate the network path or verify the source IP cryptographically.
- IPv4 multicast is not reliable across subnets, isolated access points,
  networks with multicast suppression, or mobile background restrictions.
- No multicast interface picker or IPv6 support. A device with multiple NICs
  may advertise over only the default interface. This is not internet NAT
  traversal, Wi-Fi Direct, Bluetooth or a disconnected store-and-forward mesh.
- Listener must bind to a LAN-reachable address (`0.0.0.0:PORT` or interface IP)
  and local firewall policy must permit incoming connections.
- This milestone has no OS Keychain integration and no Double Ratchet/PQXDH.

## Acceptance tests

- Signed beacon from existing contact creates only short-lived routes.
- Unknown peer cannot be added automatically.
- Tampered port and expired beacon rejected.
- Identical repeat does not reset retry schedule.
- Endpoint change wakes pending delivery.
- Queued ciphertext delivers with verified signed ACK via discovered route.
- Two CLI profiles discover one another and deliver without `set-peer`.

## Future direction

For greater privacy, replace broadcasts of persistent identity with per-contact
rotating discovery tags; prove live possession of the private identity key via
an authenticated challenge-response handshake before updating routes. Evaluate
mDNS only after identifying viable mobile foreground/background discovery APIs.
