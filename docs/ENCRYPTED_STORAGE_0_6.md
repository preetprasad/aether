# Aether MVP 0.6 — Full-page encrypted SQLite, device-local only

## No central storage

All message persistence remains on endpoints. Aether has no relay, account server, central mailbox, centralized contact registry, or cloud database. A direct TCP/UDP peer accepts encrypted messages into *its own* SQLCipher DB and returns signed delivery receipts. The sender retains the same encrypted envelope in its local outbox until verified acknowledgement; intermediate centralized storage is absent.

## Security boundary

- The existing private `identity.vault` remains protected by Argon2id and XChaCha20-Poly1305. The user's passphrase unlocks the identity **locally**.
- After unlocking, the core derives a **different** 256-bit SQLCipher key from the identity's 32-byte signing secret and 32-byte encryption secret via HKDF-SHA256 using protocol-version-specific domain labels.
- The raw derived key is supplied only to the process-local SQLCipher connection (`PRAGMA key` using SQLCipher's raw 32-byte key syntax), never to the network or disk by this application.
- SQLCipher encrypts database pages, covering contact fingerprints in SQL tables, message IDs, sender/recipient IDs, route addresses, scheduling timestamps, queue state, and ciphertext envelopes. Journal files are protected by SQLCipher's encryption; `journal_mode=DELETE` and `temp_store=MEMORY` minimize temporary plaintext exposure.
- Open refuses databases bearing the ordinary `SQLite format 3` header. A separate `PRAGMA cipher_version` validation fails closed if an unencrypted SQLite build was linked by mistake. Wrong keys cannot read `sqlite_master` and do not create schema.
- File permissions for new databases are 0600 on Unix; symlinked DB paths and overly broad file permissions are rejected.
- No database key is serialized; access depends on the same device identity. Change of device identity means a different derived DB key. Password change alone doesn't rotate SQLCipher key because the underlying identity is stable.

### Limitations

- This protection concerns the **SQLite database**, not all profile files. Public contact cards remain pinned as JSON on the endpoint filesystem and can reveal a device's contact graph. The contact cards are public signing/encryption keys but not private social metadata. A future profile storage redesign should migrate these into the encrypted DB or protect filenames/paths.
- An unlocked process can read the database. Malware, a compromised OS, or a compromised private identity can expose data. Process memory, screen output, terminal scrollback, swap, filesystem backups/snapshots and crash reports are outside this mechanism.
- Full-file encryption cannot hide IP addresses, packet timing or source/destination metadata observed **on the network**. The cryptographic messaging layer remains experimental and lacks Signal-grade ratcheting or post-compromise security.
- SQLCipher is an additional dependency and includes native crypto code. The cross-platform *source* design remains viable for Android/iOS, but actual mobile keystore and packaging work hasn't been implemented.

## Explicit v0.5 migration

**Back up the old profile to a secure offline location and shut down every running Aether process using it.** Then:

```bash
cargo build -p aether-cli
./target/debug/aether-cli migrate-storage --dir ./alice
```

The command unlocks `identity.vault`, derives the key, examines the old DB, exports tables/indexes with `ATTACH ... KEY ...; SELECT sqlcipher_export('secured')`, verifies row counts and `PRAGMA integrity_check` against the new encrypted copy, then replaces the active database. A migration guard file prevents two cooperative migration commands from running at once. The command refuses active SQLite sidecars, stale migration artifacts or invalid file permissions. If interrupted after the first rename, a repeated `migrate-storage` can finish the known recovery state.

The old plaintext file is removed after verification, but **secure erasure is not guaranteed** on SSDs, APFS snapshots, Time Machine/backup media or other filesystem copies. Ensure you have protected or retired old backups; do not assume deleting a file eliminates prior data.

The normal `status`, `routes`, `send`, `run`, `inbox` commands **never** downgrade to plaintext. Migration is explicit and local. Repeated `migrate-storage` is idempotent if the DB is already encrypted with the same identity.

## Acceptance checks

1. A new profile creates an encrypted SQLite file without the standard SQLite header.
2. Local transport routes and peer IDs cannot be read in raw database bytes.
3. A wrong identity cannot decrypt/reopen another identity's database.
4. An old plaintext database is rejected by ordinary commands.
5. Migration preserves queued encrypted envelopes, routes, and retry metadata (SQLCipher export copies whole schema, not just selected columns).
6. Direct TCP and UDP P2P behavior and signed receipts remain intact.
7. No central relay or message store is introduced.

## Known risks awaiting review

Add real hardware-backed key storage (macOS Keychain/Secure Enclave, Windows DPAPI, Linux Secret Service, Android Keystore, iOS Keychain), secure encrypted contact storage, OS-specific permissions, transaction/network concurrency testing, secure crash recovery and proper modern messaging session encryption. Treat this as a prototype, not a secure communications product.
