# Aether 3.3: identity- and device-level privacy

Six small prototypes. None adds a server, relay, directory, telemetry or any network call.
Every check fails closed. Secrets (passphrases, peppers, keys) are never logged.

## 1. Safety numbers (safer first contact)

A safety number is a 60-digit value (12 groups of 5) derived from BOTH parties'
fingerprints, so two people compare one short value instead of 64 hex characters.

- Derivation (`aether_core::safety`): for each fingerprint, iterated SHA-512
  (5200 rounds, domain `AETHER_SAFETY_NUMBER_V1`, Signal-style) gives 30 digits;
  the two 30-digit halves are sorted and concatenated. Order-independent: Alice
  and Bob compute the identical number.
- `aether-cli safety-number --dir D --to <fp>` (pinned contact) or
  `--file card.json` (unimported card; the card must pass `ContactCard::verify`).
- `aether-cli add-contact --dir D --file card.json --expect-safety-number "12345 67890 ..."`
  as an alternative to `--expect-fingerprint`. Exactly one of the two is required;
  spaces/dashes are ignored; a wrong number, a tampered card, or your own card is rejected
  and nothing is pinned.

Workflow: exchange cards over any channel, run `safety-number --file` on both devices,
read the digits to each other over a DIFFERENT, trusted channel (in person, a call you
recognise), then `add-contact --expect-safety-number`.

### 1b. In-person pairing: terminal QR and a short pairing code

- `aether-cli card --dir D --qr` prints a terminal QR code that carries ONLY the fingerprint
  (`aether-fp:<64 hex>`) after the usual card JSON. Since contact cards v3 carry a
  1184-byte ML-KEM-768 key (about 2.8 KB compact JSON), a card QR would be a 177x177 version-40
  code that is impractical to scan and overflows with 3 or more onion hints, so the QR no
  longer holds the card. Scan or read the fingerprint, exchange the self-signed card file over
  any channel, and pin with `add-contact --expect-fingerprint`. Rendering uses the `qrcode`
  crate (pure Rust, no network, default features off so no image decoder is pulled in).
  Nothing secret is in it.
- `aether-cli safety-number --dir D --file card.json --short` (or `--to <fp>`) prints a
  12-digit pairing code `NNNN NNNN NNNN` for both parties, and
  `add-contact --expect-pairing-code "NNNN NNNN NNNN"` pins only on a match (exactly one of
  `--expect-fingerprint`, `--expect-safety-number`, `--expect-pairing-code`).
- Derivation: SHA-256(`AETHER_PAIRING_CODE_V1` || the 60 safety-number digits), first 8 bytes
  mod 10^12. It is symmetric.
- Security level, honestly: 12 digits is about 39.9 bits. A passive observer learns
  nothing useful, but an attacker who can swap BOTH cards in real time only needs the two codes
  to collide: roughly 2^20 candidate identities (birthday bound, not 2^40), each costing a few
  ms of safety-number stretching, i.e. minutes to hours of CPU, not infeasible. Use the code
  only face to face, where such an attacker is hard to be. For any remote channel, or against
  a capable adversary, compare the full 60-digit safety number, which stays the strong check.

## 2. Unlinkable per-contact identities

No engine change: every profile directory is an independent identity (own keys, own
encrypted DB, own vault passphrase). To be a different "person" to each contact, keep one
profile per contact:

```
aether-cli init --dir ~/aether/alice-for-bob     # fingerprint A1
aether-cli init --dir ~/aether/alice-for-carol   # fingerprint A2 (unrelated to A1)
aether-cli run --dir ~/aether/alice-for-bob   --bind 127.0.0.1:7801 ...
aether-cli run --dir ~/aether/alice-for-carol --bind 127.0.0.1:7802 ...
```

Use a separate `--dir`, a separate listening port, and (when using Tor/onion routes) a
separate onion address per profile; reusing a port, IP route or onion links the profiles at
the network level. `examples/pairwise-identities.sh` demonstrates two Alice profiles,
v2 messages to Bob and Carol, differing fingerprints, and that neither contact's profile
contains the other Alice fingerprint.

### 2b. Personas: several identities in ONE profile directory

```
aether-cli init --dir D                              # default persona, unchanged
aether-cli persona new --dir D --name bob-only       # extra independent identity
aether-cli --persona bob-only card --dir D           # any command, any persona
aether-cli --persona bob-only run --dir D --bind 127.0.0.1:7801
aether-cli persona list --dir D                      # count only; names are not stored
```

- **Design.** A persona is a normal profile (`Profile::init`/`load`: own Ed25519/X25519
  keys, own prekeys and ratchet sessions, own SQLCipher database, own sealed vault) living in
  `D/personas/<32 hex>/`. The global `--persona NAME` flag only rewrites `--dir` to that
  sub-profile before the command runs, so every command works unchanged. No key material or
  database row is shared with the default or with another persona; each vault has its own
  random salt and nonce even though the same device passphrase is used.
- **Name.** The directory name is `SHA-256("AETHER_PERSONA_DIR_V1" || default identity's local
  key || name)[..16]`. The name is not written anywhere, not in the card, not in any
  database, and the directory name does not confirm a guess without the passphrase. There is
  no index: you must remember names. A wrong or unknown name fails with "no such persona".
- **Requirements.** `D` must already hold a default identity (the persona key is derived from
  it, so `--persona` and `persona new` unlock the default vault first; the passphrase is read
  once). Personas always use passphrase-only vaults (no Keychain pepper). `init` and
  `migrate-*` refuse `--persona`.
- **Wipe.** `wipe --dir D` overwrites every persona vault as well as the default one before
  deleting the tree. `--persona NAME wipe` removes only that persona.
- **What the disk still reveals** to someone who seizes the device (even without the
  passphrase): that this is an Aether profile, and the number of personas, which equals
  the number of subdirectories of `personas/`, plus file sizes and timestamps. This is not a
  hidden or deniable profile and does not try to be; with the passphrase, all personas and
  their contacts are readable, so one compelled passphrase exposes all of them. If personas
  must be separable under coercion, keep them in separate `--dir`s with different passphrases.
- **Network layer.** Same as separate profiles: give each persona its own listen port and,
  with Tor, its own onion address; a shared IP, port or onion links personas to each other.
- `examples/personas.sh` runs two personas (bob-only, carol-only) from one directory against
  two contacts and asserts neither contact's profile contains any other Alice fingerprint.

## 3. Contact cards inside encrypted storage

Pinned cards used to be `contacts/<fingerprint>.json` plaintext files (a readable contact
graph). They now live in a SQLCipher `contacts` table in `messages.sqlite3` (additive
schema; `ContactCard::verify` and an id match on every read; 128-contact cap kept).

Migration happens automatically when the profile is unlocked (`Profile::store`):
each legacy file is read (size/symlink checked), fully verified, filename-matched, and all
cards are imported in ONE transaction; files are deleted only after the commit. Idempotent.
A tampered file (bad signature, name mismatch, conflicting keys for a pinned id) aborts the
import with an error, leaves every file in place, and imports nothing. All readers (CLI,
aether-peer, ratchet bootstrap, discovery, desktop) already go through `Profile`, so they
use the store.

Caveat: deleting the old files is an ordinary unlink; the bytes may persist on disk until
overwritten (cards are public keys, but the list of them is metadata).

## 4. Disappearing messages / retention

`aether-cli purge --dir D --older-than-secs N` deletes received messages and DELIVERED
outgoing ciphertext older than N seconds, for v1 (`envelopes`) and v2 (`ratchet_inbox`
plaintext, delivered `ratchet_outbox`). It never deletes queued/undelivered items or Olm
account/session state. Age is the local storage time (`stored_at_ms` / `created_at_ms`,
added additively; rows from before the upgrade have unknown age and are stamped "now" on
first purge, never deleted early). `PRAGMA secure_delete=ON` is set on every SQLCipher
connection so freed pages are zeroed. `run --retention-secs N` (opt-in, off by default)
runs the same purge periodically (every min(max(N,5),300) s).

Limits: the peer's copy is not touched. Purging a received v1 envelope leaves a tombstone
(SHA-256 of a per-profile secret and the id, not the raw id) so a replayed copy is not stored
again; tombstones expire after 400 days (bounded, not forever). v2 replays fail in the ratchet.

## 5. Panic wipe (crypto-shredding)

`aether-cli wipe --dir D --yes` refuses without `--yes`, refuses a symlink, a non-directory,
or anything without a sealed `identity.vault`. It needs no passphrase. It overwrites
`identity.vault` (and any legacy `identity.json`) in place with random bytes and `fsync`s,
then removes the profile directory. The database key is derived from the identity secrets
inside the vault, so destroying the vault makes the SQLCipher DB unreadable even if its
blocks remain. For a Keychain-bound vault the Keychain item is deleted too (best effort).

An overwrite is NOT a guarantee on SSDs (wear levelling, over-provisioning), APFS
snapshots/clones, Time Machine or other backups. Crypto-shredding the key is the real
protection; a copy of the vault in a backup plus the passphrase still unlocks.

## 6. macOS Keychain pepper (opt-in)

`aether-cli init --dir D --keychain` (macOS only; other OSes return a clear error) generates
a random 32-byte pepper, stores it in the login Keychain (generic password, service
`aether-vault`, account = SHA-256 of the canonical profile path), and seals the vault as
version 2: `key = HKDF-SHA256(salt = pepper, ikm = Argon2id(passphrase), info = ...)` with a
distinct AAD and KDF label. The account is recorded in the vault header so the profile
directory can be moved. v1 vaults open unchanged; unknown versions and any v2/v1 relabeling
fail closed; a v2 vault without its pepper does not unlock. Copying the profile to another
machine or user without the Keychain item cannot unlock it.

Residual: anything running as you on the unlocked Mac can ask the Keychain (the item is
not per-use biometric gated); losing the Keychain item (new Mac, keychain reset) loses the
identity, and there is no recovery service. Rebuilt/unsigned binaries may trigger Keychain
prompts.

## Residual risks (all six)

- Malware or a hostile process on an unlocked device sees everything the app sees.
- Coercion: a passphrase can be compelled; `wipe` must be run before, not after.
- SSD/APFS/backup remanence (see 3 and 5); purge and wipe cannot reach copies elsewhere.
- The 12-digit pairing code is a convenience check (about 40 bits, ~2^20 work for a live
  double-substitution attacker); the 60-digit safety number is the strong one.
- Safety numbers only help if the comparison channel is trusted and independent of the
  card channel; 60 digits still need to be compared in full, not "the first few".
- Separate profiles do not hide the network layer: same IP/port/onion links them.
- Personas in one directory are visible as a count on disk and fall together under one
  compelled passphrase (see 2b).
- Retention removes local copies only; the other party keeps theirs.

## Verification

Unit tests: `aether_core::safety` (symmetry, mismatch), `aether-peer` (safety-number import,
tampered card, contacts migration + tamper + conflict, wipe in-place overwrite and
refusals, pepper-bound profile), `aether-vault` (v2 round trip, wrong/missing pepper,
version and downgrade edits, key derivation; one `#[ignore]` real-Keychain test:
`cargo test -p aether-vault -- --ignored`), `aether-storage` and `aether-ratchet` (purge
scope, secure_delete). Scripts: `examples/pairwise-identities.sh`,
`examples/privacy-device-3.3-smoke.sh`.

Verified on macOS with `scripts/release_gate.py --native --smoke --validation-only` (exit 0; source audit, desktop checks, rust compile, tests, clippy, format, Tauri check and tests, and the real two-peer, prekey and failover smokes all PASS; the report prints "NOT RELEASE READY" because validation-only skips release-only steps).

- `cargo fmt --all -- --check`: clean. `cargo clippy -D warnings`: clean.
- Workspace tests: 117 passed, 0 failed, 1 ignored (real Keychain test, run by hand with `--ignored`). Desktop tests: 3 passed.
- Every `examples/*.sh` except the two Parallels scripts exits 0, including `privacy-device-3.3-smoke.sh` and `pairwise-identities.sh`.
