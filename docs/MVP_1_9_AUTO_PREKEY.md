# Aether MVP 1.9 — automatic direct prekey bootstrap

**Release class:** experimental source implementation, not security certified and not Rust-build verified in this environment.

**Invariant:** there is no central service or database. Ratchet state, messages, retry metadata and prekey cache are stored in the device-local SQLCipher database. Prekeys travel only between verified peers through their existing direct Noise IK TCP transport, not through a hosted key directory.

## User-visible change

Once two devices have independently verified and pinned each other's public contact cards, the first `send-ratchet` can fetch the recipient's Olm prekey automatically from a directly reachable peer. `prekey-fetch`, `prekey-export` and `prekey-import` remain available for debugging and off-network exchange, but the initial send no longer requires them when a Noise TCP route works.

```bash
# Bob starts a listener on his own device:
aether-cli listen --dir ./bob --bind 0.0.0.0:7878
# Alice already has Bob's verified public contact card:
printf 'Hello directly encrypted' | aether-cli send-ratchet \
  --dir ./alice --to '<PINNED_BOB_ID>' --peer 192.168.1.40:7878
```

`send-ratchet --no-auto-prekey` retains the manually prepared v1.8 behavior. For automatic use without `--peer`, save a direct TCP route locally with `add-route` or use authenticated LAN discovery to learn one.

## Protocol and failure rules

- The sender creates/reuses a signed local Olm prekey under the existing capacity and expiry rules. No new identity is generated.
- A fresh verified recipient bundle is used without attempting a connection; messages can be encrypted into the local outbox even while the peer is offline.
- A nearly expired but still valid bundle can be refreshed opportunistically. If the peer is unreachable, it remains usable for an already-valid new-session attempt until its expiry.
- If no key is cached or it has expired, try a maximum of four direct Noise-authenticated TCP addresses, with an eight-second cap per address. Refuse an unpinned identity or a wrong authenticated endpoint. A missing/expired prekey cannot be fetched from a central service.
- If an old bundle has expired *but a local outbound Olm session is already established*, continuing that session without contacting the peer is allowed. Expired one-time keys are **not** accepted for initiating new sessions.
- On an unresolvable missing prekey, the command exits before queueing the message. It does not write plaintext drafts as a fallback or downgrade to legacy encryption.
- After bootstrap, the sender commits the exact ratcheted ciphertext and ratchet-state advance locally, then attempts delivery over direct Noise TCP if `--peer` is present; retries reuse that exact ciphertext.
- Cached bundle tampering, unsupported versions, identity substitution and unreasonable key lifetimes cause errors rather than silent cache replacement. Clock skew can still prevent bootstrap.

## Security limits

This is not PQXDH, Signal's implementation, a security audit or a production-grade account-recovery system. Contact-card fingerprint verification remains explicitly out-of-band. IP addresses and timing are observable on the local network. One-time key publication and out-of-order sessions remain constrained by vodozemac's semantics and Aether's maximum of eight Olm sessions per peer. No session pickles are automatically discarded because future offline messages may still depend on them. SQLCipher protects the local database but not all contact-card files and operating-system metadata.

Direct TCP requires an actual reachable route: this release does not add NAT traversal, global discovery, carrier-relay services, BLE or radio gateways.

## Verification and acceptance

On a host with Rust and working crates.io access:

```bash
cargo fmt --all --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo test -p aether-peer automatic_first_contact_prekey_bootstrap_and_delivery
cargo test -p aether-peer cached_prekey_keeps_offline_v2_queue_usable
cargo test -p aether-peer missing_prekey_offline_fails_without_queuing_plaintext
bash examples/mvp-1.9-auto-prekey-demo.sh
```

The demo runs two isolated device profiles on loopback, verifies one first-contact send with no manual key-exchange commands, stops the recipient, queues a second ciphertext locally, starts the recipient again and verifies signed delivery. The scripts and tests have been written; passing Rust compilation and runtime execution must still be confirmed on a working toolchain.

## Upgrade

No SQLCipher migration and no new frame type are required. **Back up your device-local profile and stop older Aether writers before upgrading**. Other v1.8 CLI workflows and direct TCP/UDP adapters are retained. The legacy non-ratcheted `send` command remains separate and is not silently selected when v2 fails.
