## MVP 1.8 security boundary

- Prekey refresh operates only inside pinned-identity Noise TCP connections. It never invokes a public/central key server.
- Concurrent independent Olm sessions are retained in device-local SQLCipher with a maximum of eight sessions per peer, preventing overwrite of in-flight ratchet state. This is still an unaudited experimental design.
- Full Rust build, runtime tests, adversarial fuzzing and external security review remain outstanding. Do not use for sensitive communications.

## MVP 1.2 ratchet experiment boundary

The new `aether-ratchet` crate wraps `vodozemac` Olm with signed prekey bindings and transactional SQLCipher state. It is a **separate, unverified integration laboratory**. It does **not** transparently upgrade `aether-cli send`, the old v1 message envelope, or UDP. Forward-secret messaging is not yet available in the standard Aether CLI. Mixing ratchet v2 payloads into legacy v1 envelope fields is explicitly prohibited.

Olm is not post-quantum. Attacker control of both local storage and the passphrase/long-term keys may expose stored plaintext or session snapshots. Device clock skew, replayed unexpired prekey bundles, session rollback via old backups, concurrency and simultaneous session initiations must be addressed before release. Persisting ratchet state alongside a queued ciphertext atomically reduces, but does not eliminate, crash/state rollback hazards.

---

# Aether MVP 0.6 — security status

**Experimental software. Not audited. Do not use for sensitive/high-risk communication.**

The main change from MVP 0.5 is whole-database **SQLCipher** encryption with a device-local, domain-separated HKDF key derived from the unlocked identity. It protects local message/route database pages and refuses the old plaintext DB by default. Existing identities remain passphrase-sealed in `identity.vault` (Argon2id + XChaCha20-Poly1305), and messages remain signed/recipient-encrypted with a prototype E2EE design.

## What the database encryption does and does not protect

| Asset or threat | MVP 0.6 status |
|---|---|
| Raw DB page contents (envelopes, IDs, routes, retry data, indexes) | SQLCipher-encrypted at rest |
| Database key persistence | Derivation from private identity; no separately persisted key |
| Migration from older plaintext SQLite | Explicit, verified export, fail-closed normal startup |
| Local identity private keys | Passphrase vault at rest |
| Public contact cards and contact filenames | **Not encrypted; stored separately on device** |
| Sender/recipient, IP addresses, timings on the network | **Not hidden** |
| Compromised unlocked device / process memory | **Not protected** |
| Previous plaintext filesystem backups/snapshots | **Not retroactively protected** |
| Forward secrecy and post-compromise recovery | **Not implemented** |
| Strong out-of-band peer identity verification UI | **Not implemented** |
| Remote denial-of-service / traffic analysis | **Not solved** |
| HSM / Keychain / Secure Enclave / Android Keystore | **Not implemented** |
| Third-party cryptographic review / fuzzing | **Not completed** |

The database key depends on identity secrets. If those secrets are stolen, an attacker can derive the same key and decrypt old database copies. Encrypting the DB does not fix the custom message protocol's lack of forward secrecy. A user changing only their vault passphrase will not rotate the DB key.

No component communicates with a central identity provider, relay, or storage server. As a consequence, messages cannot be delivered while both endpoints are unreachable unless future **peer-controlled** forwarding infrastructure is explicitly introduced.

The migration can leave traces in OS snapshots, SSD wear leveling, page caches, crash dumps or separately created backups. Do not mistake deletion of the legacy file for secure erasure.

See `ENCRYPTED_STORAGE_0_6.md` for implementation and migration failure recovery details.


## MVP 1.1 resource-lifetime hardening

See [MVP_1_1_HARDENING.md](MVP_1_1_HARDENING.md). Authenticated inbound TCP
connections now have a 120-second idle deadline and bounded lifetime/message
counts; outbound pools periodically rotate Noise sessions. TCP admission
requires a permit before accepting a socket; UDP datagrams are rate-limited
before cryptography and storage. These are availability safeguards **not**
proof of cryptographic forward secrecy or DoS immunity.

## MVP 1.4 note — automatic ratchet retries

Automatic v2 message delivery is opt-in by using `send-ratchet` and `run`; the
legacy `send` format is **not** automatically upgraded. The v2 retry metadata is
stored in encrypted device-local SQLCipher, not on a server. A signed receipt
must still be verified before acknowledging delivery, even after a retry or
reconnect. See `docs/MVP_1_4_AUTOMATIC_RATCHET.md`. Security review, formal
wire compatibility and successful Rust execution are outstanding.
