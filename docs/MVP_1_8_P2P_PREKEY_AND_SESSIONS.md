# Aether MVP 1.8 — Authenticated direct prekeys and parallel Olm sessions

> Experimental source milestone. Rust compilation and integration behaviour have not been verified in this runtime. Do not use for sensitive communications. No central server or centrally stored data.

## What changed

1. **Noise-only prekey request/response:** A pinned peer sends `PeerFrame::PrekeyRequest {version: 2}` inside an authenticated Noise IK TCP connection. The listener checks the pinned caller through the existing Noise session before returning a bounded signed prekey bundle. The response never contains a private key. Requests on plaintext TCP are rejected. A malicious or incorrectly routed endpoint cannot substitute its identity for the pinned contact.
2. **Recipient-side replenishment:** The listener atomically initializes its device-local Olm account if required, then reuses a valid advertised one-time key or issues a fresh one only when necessary. Issuance is capacity bounded, preserving keys required to decrypt delayed messages.
3. **Sender-side rollback prevention:** `prekey-fetch` connects only to a numeric direct TCP route (explicit `--peer` or saved routes for a pinned contact), checks Noise responder identity, checks the signed key against the pinned contact and time window, and imports it into local SQLCipher with an IMMEDIATE transaction. Older advertised keys cannot replace newer ones.
4. **Parallel Olm sessions for collisions:** Instead of overwriting an active sender ratchet on an independent incoming PreKey, the receiver tries its primary session, then a maximum of seven alternate sessions, then creates a new inbound session only for a pinned, signed, valid prekey. The new session is stored in the additional SQLCipher `ratchet_session_alternates` table. The primary outbound ratchet remains unchanged, so its queued ciphertext remains usable. Retry still sends the same previously committed ciphertext.
5. **Bounded resource use:** At most eight saved Olm sessions per contact (one primary + seven alternates), no automatic deletion/eviction, and the existing 16 KiB ratchet packet limit still applies. The responder is subject to the inbound connection/session limits already introduced.

## CLI

```bash
# On Bob's device, after both cards have been pinned:
aether-cli listen --dir ./bob --bind 0.0.0.0:7878

# On Alice's device, using a known direct address:
aether-cli prekey-fetch --dir ./alice --to <PINNED_BOB_ID> --peer 192.168.1.40:7878

# Or first save a verified local TCP route, then omit --peer:
aether-cli add-route --dir ./alice --to <PINNED_BOB_ID> --name home --transport tcp --address 192.168.1.40:7878 --priority 10
aether-cli prekey-fetch --dir ./alice --to <PINNED_BOB_ID>
```

No key directory is operated; there is no TURN/STUN infrastructure here, so the peer needs a reachable direct IP route. An unpinned contact still cannot request or import a key. **Prekey refresh is explicit in v1.8**, not a background network polling service; offline senders may reuse an already cached valid prekey where applicable.

## Collision behaviour and remaining limitations

- Existing sessions are **preserved**, not overwritten, when an independently initiated prekey arrives. The receiver can decrypt follow-up messages on either session by trying a bounded set of ratchets; it does not force both devices into a single canonical shared session. No silent re-encryption or loss of queued ciphertext.
- When eight sessions are already stored for a contact, a ninth initial PreKey is rejected rather than discarding cryptographic state. Automatic safe pruning needs explicit message-liveness accounting; not yet implemented.
- The v2 design remains unaudited, does not protect against a rolled-back but internally consistent database snapshot, does not provide multi-device synchronization, and does not support generic internet traversal.
- Local contact JSON may still reveal relationships to anyone who can read the user's filesystem. SQLCipher protects ratchet database pages but not external contact-card files.
- Refresh requests reveal the caller's identity to the recipient by design; they do not broadcast identity information on LAN. Network observers still see endpoints, traffic timing, and sizes.
- Parallel sessions are a bounded recovery strategy, not a comprehensive Olm/Signal protocol negotiation algorithm. Its interoperability with independently implemented clients is unverified.

## Acceptance tests (run with Rust installed)

```bash
cargo fmt --all --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo test -p aether-ratchet simultaneous_initial_sessions_preserve_both_outbound_chains
cargo test -p aether-peer authenticated_direct_prekey_fetch_reuses_then_rotates_and_imports
cargo test -p aether-peer untrusted_direct_prekey_endpoint_cannot_supply_a_pinned_peers_key
bash examples/mvp-1.8-direct-prekey-demo.sh
```

Back up both local profile directories and stop older Aether writers before upgrading. `ratchet_session_alternates` is additive and created automatically in the existing device-local SQLCipher database. Rolling back to 1.7 after creating alternate sessions is **unsupported**: 1.7 cannot decrypt ciphertext associated with those alternate sessions.
