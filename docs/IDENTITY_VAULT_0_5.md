# Identity Vault ADR — MVP 0.5

## Decision

Introduce a new portable `aether-vault` Rust crate that seals the two on-device
secret keys while preserving the existing wire protocol, contact fingerprint,
message identity, SQLite schema and transport adapters.

**Threat addressed:** copying a powered-off device's profile no longer provides
raw Ed25519/X25519 private-key bytes without also guessing the passphrase.

**Threats NOT addressed:** malware or a privileged attacker while the device is
unlocked, an attacker who captures a weak passphrase, unencrypted SQLite metadata,
traffic analysis, compromised firmware/OS, insecure old backups, lack of
forward secrecy and the absence of recipient-to-sender authentication until
message-level signed receipts are verified.

## Format

The vault is a bounded JSON container (`identity.vault`):

- `version=1`
- `kdf=argon2id-m65536-t3-p1`: 64 MiB memory, 3 iterations, 1 lane.
- `cipher=xchacha20poly1305`
- `salt`: 16 random bytes, hex encoded, unique per encryption.
- `nonce`: 24 random bytes, hex encoded, unique per encryption.
- `ciphertext`: AEAD-encrypted former identity JSON, hex encoded, with a
  128-bit authentication tag.
- AEAD associated data is `AETHER_LOCAL_IDENTITY_VAULT_V1`.

KDF parameters are **not** accepted from untrusted disk input. A vault claiming
an unfamiliar suite must fail closed; a future format change requires an explicit
versioned migration, not silent fallback.

Minimum accepted passphrase length is 12 UTF-8 bytes, not an entropy guarantee.
Prefer a generated secret or a long random-word passphrase. There is no remote
password or reset service. A passphrase-encrypted file is not equivalent to
non-exportable, hardware-backed secret storage.

## On-device lifecycle

1. `init` creates the random identity in memory, encrypts and saves it with
   private file permissions, and creates on-device SQLite.
2. `run`/`send`/`inbox` unlock only in process memory; no network service ever
   receives the vault, passphrase, or its derived key.
3. `migrate-identity` explicitly reads the old JSON once, commits a new sealed
   vault with `create_new`, and removes the old file. It never changes contact ID.
4. Every retry resends existing encrypted envelopes; no re-encryption is
   introduced on transport fallback.

## Validation plan

- Seal/unseal and verify identical signed public card.
- Reject wrong password, altered ciphertext, unrecognized cipher/KDF labels,
  undersized passwords and overly large or malformed vault files.
- Verify random salts and nonces produce different vaults for one identity.
- Migrate a legacy identity without changing its fingerprint, outbox or routes.
- Run prior TCP and TCP-to-UDP demos with independently encrypted Alice and Bob.

## Future

For Mac/Windows/Linux deployment, replace password-per-CLI-command ergonomics
with a session agent using platform keystore/keychain where appropriate. Require
an explicit user decision about auto-unlock and profile recovery. Explore
SQLCipher or a carefully reviewed field-encryption scheme for **local**
conversation metadata and indexes. Do not add a central service to do this.
