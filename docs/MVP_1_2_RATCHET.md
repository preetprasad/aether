# MVP 1.2: Cryptography integration and compatibility boundary

## Decision

Evaluate a documented external Double Ratchet: Matrix Olm via `vodozemac = 0.10.0` (Apache-2.0). Aether does **not** implement a home-made ratchet. Version 0.10.0 is pinned while the team validates API, Rust MSRV, dependencies, and test vectors; review upgrades deliberately. Signal `libsignal` has different licensing and integration constraints and should be evaluated for a subsequent production architecture.

## Data ownership

Only devices hold plaintext, identity secrets, message history, ratchet state, and retry queues. Public contact cards/prekey bundles are exchanged between already pinned peers. No external servers, accounts, hosted mailboxes, cloud key services or centralized database.

## Separation and local persistence

Version 1 envelopes remain unchanged and are NOT forward-secret. New version 2 ratchet packets contain Olm ciphertext plus visible routing metadata. The inner plaintext includes a domain separator, message id, sender, recipient and timestamp. The receiver authenticates all such fields *after* Olm decrypt. A message is accepted only from a verified signed prekey bundle bound to an independently pinned contact.

New device-local SQLCipher tables `ratchet_accounts`, `ratchet_sessions`, `ratchet_outbox`, `ratchet_inbox` are additive; no destructive database migration and no edits of existing user messages. All write-path transitions happen in `BEGIN..COMMIT` transactions. Outgoing `Session::encrypt` must never be called again for the same queued message. Incoming duplicate JSON must exactly match the stored packet and does not advance the receiving ratchet. Application receipt signatures must still be integrated before messages are marked delivered.

## Explicit exclusions

The main CLI has NOT switched crypto. No ratchet key negotiation over the TCP/UDP transport yet; the Rust example exchanges bundles and packets in process. Peer-initiated session collision resolution is not solved. Neither account rollback protection nor network/OS metadata hiding is provided. Unknown/new contacts are NOT accepted automatically. Concurrent accesses must be serialized at the DB/session level, and ratchet snapshot rollback still requires handling (e.g. restore/disaster recovery policy).

## Acceptance criteria

`cargo test --workspace --all-targets` should compile and pass on macOS/Linux/Windows. The new crate's tests check successful verified key exchange, send/reply/send, restart recovery, tampered key or packet rejection, duplicate retry, and offline ciphertext persistence. `cargo run -p aether-ratchet --example two-device-olm` demonstrates isolated local state. Before enabling as default: signed prekey lifecycle, live transport version negotiation, signed acknowledgements, automated full-stack retry tests and independent security review.

## References

- https://docs.rs/vodozemac/0.10.0/vodozemac/olm/index.html
- https://matrix.org/docs/matrix-concepts/end-to-end-encryption/
- https://signal.org/docs/specifications/doubleratchet/
- https://github.com/signalapp/libsignal
