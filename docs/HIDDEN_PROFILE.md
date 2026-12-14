# Personas as a "hidden second profile": what it is and is not

Short answer: personas separate identities. They do not hide anything from someone who
has the disk, and they do not give deniability. Do not rely on them as a hidden volume.

This page is based on the code in `crates/aether-peer/src/lib.rs`
(`persona_dir`, `create_persona`, `open_persona`, `persona_count`, `wipe`) and
`crates/aether-cli/src/main.rs` (`--persona`, `persona new`, `persona list`).

## What a persona is

- A normal profile: own Ed25519 and X25519 keys, own prekeys and ratchet sessions, own
  SQLCipher database, own sealed vault.
- It lives in `D/personas/<32 hex>/`. The hex is the first 16 bytes of
  `SHA-256("AETHER_PERSONA_DIR_V1" || default identity's local database key || name length || name)`.
- The name is not stored anywhere. There is no index.
- The default identity in `D` must exist. `--persona NAME` and `persona new` unlock the
  default vault first and use its key to compute the directory.
- Personas use the same passphrase as the default identity, entered once.
  (`persona new` seals the new vault with the passphrase it read.)

## What an examiner sees with the disk but not the passphrase

Everything below is readable without breaking any encryption.

| Visible | Why |
|---------|-----|
| `D` is an Aether profile | `identity.vault`, `messages.sqlite3` and the layout are fixed names |
| A `personas/` directory exists | Plain directory name |
| **How many** personas there are | One subdirectory per persona. `persona_count` counts them, and so can anyone with `ls` |
| Each persona's `identity.vault` and `messages.sqlite3` file sizes | Filesystem metadata |
| Created, modified and accessed times of each persona directory and file | Filesystem metadata. The database file's modification time moves when messages arrive or send, so it shows when each persona was last active |
| A rough activity ranking | A persona whose database is larger or recently touched is used more |
| Which persona was created after which | Directory creation times |

An examiner cannot tell from the hex which name maps to which directory. The hex does
not confirm a guessed name unless they also hold the default identity's database key,
which needs the passphrase.

The default identity's own `identity.vault` and database are visible in the same way.
If someone is told "this person has one Aether identity" and finds a `personas/`
directory with three entries, the claim is false and obviously so.

## What an examiner sees with the unlocked device or the passphrase

- All of it. Every persona vault is sealed with the same passphrase, so one passphrase
  opens the default identity and every persona.
- They do not need the persona names. Each persona directory is an ordinary profile, so
  running the CLI with `--dir D/personas/<hex>` should open it directly with the
  passphrase. I have not tested this exact invocation. The code path is the same
  `Profile::load` that `open_persona` uses.
- On an unlocked running device, the app already holds decrypted state in memory and
  the user's shell history may hold `--persona bob-only` and the persona names.
  Terminal scrollback, shell history, the process list and screenshots are outside
  Aether's control.
- The contacts, messages and onion hints in each persona are in plaintext to the app,
  so they are plaintext to anyone using the app.
- The network layer can link personas if they share an IP, a listening port or an
  onion address. This does not need disk access.

## What deniability is not provided

- **No plausible deniability.** The persona count is visible. The directories cannot be
  disguised as something else. A hidden-volume scheme (VeraCrypt-style) requires that
  the free space look random and that the outer volume be a convincing decoy. Aether
  does neither.
- **No separate passphrase per persona.** One compelled passphrase exposes all.
- **No decoy persona.** There is no "give them this passphrase to open a harmless
  profile" mode.
- **No duress passphrase** that wipes or opens a decoy.
- **No protection from a rubber-hose or legal order.** Cryptography cannot fix that.

## What personas do provide

- Separate cryptographic identities. Contact A and contact B cannot link your two
  personas by fingerprint, card key or database (tests:
  `personas_are_independent_identities_in_one_directory` in `aether-peer/src/lib.rs`,
  `examples/personas.sh`).
- The persona name is on no disk (the same script asserts no name appears anywhere
  under the profile).
- `--persona NAME wipe` removes one persona. `wipe --dir D` shreds every persona vault
  and the default (`wipe_also_shreds_persona_vaults`).

## Concrete next steps

Ordered by value. None is built.

1. **Say it in the product.** `persona list` and the README already state the count is
   visible. Keep that wording. Do not call it a "hidden profile" anywhere.
2. **Separate passphrase per persona.** Seal each persona vault with its own passphrase,
   so a compelled passphrase for one does not open the others. Today `create_persona`
   reuses the default one. This needs a key-derivation change, because the persona
   directory name is derived from the default identity's key. Derive the directory from
   the persona's own passphrase instead, so the default vault is not needed to find it.
3. **Do not require the default identity.** Remove the need to unlock the default
   profile to open a persona. This also removes the "default exists and must look
   normal" tell.
4. **Hide the count.** Options, from cheapest to hardest:
   - Fixed-size decoy directories so the count is always the same (for example always
     4). Disk cost, and files that never change look like decoys.
   - Store all personas as slots in one container file of fixed size, filled with random
     bytes. Each slot is found by trying the passphrase. A reader sees one file, not a
     count. Size reveals only the maximum.
   - Both need careful design to avoid new tells (file times, size growth, free space).
5. **Normalise timestamps.** Touching one persona's database moves its mtime. A single
   container file would reduce this. Otherwise, set all personas' mtimes to the same
   value on exit (a cosmetic change, easily seen through at the filesystem journal level).
6. **Wipe a single persona with confirmation** and an option to wipe on a trigger the
   user sets. Keep the SSD and snapshot caveats from `PRIVACY_DEVICE_3_3.md`.
7. **Run the real test.** Write a test that makes personas, lists the profile directory
   as an examiner would, and records what leaks. Keep it as a regression guard so the
   description in this file stays true.
8. **Threat-model it.** Decide who the examiner is (customs, a partner, a thief, a
   court) before spending effort on 2 to 5. Each has a different answer, and for some
   (a court that can compel the passphrase) software cannot help.

## If you need separation under coercion today

Use separate profile directories with different passphrases, on separate storage, and
keep the second one off the device. A directory you do not carry cannot be seized with
the device. Wipe it from the device before travel if needed (and remember wipe is not
guaranteed on SSDs).
