# Aether MVP 2.0 — Desktop Release Candidate

**Status: SOURCE CANDIDATE. NOT BUILD-VERIFIED AND NOT SECURITY-AUDITED.**

## Engineering objective

Stop adding unaudited protocol features until the 9-crate Rust workspace actually builds and all direct-P2P/Noise/Olm/SQLCipher integration tests pass on macOS and Linux. This is a gate, not an assertion that the product is safe for sensitive use. The legacy v1 `send` path still exists and is NOT forward-secret.

## New in 2.0

1. Device profile directory and contact directory must be real (non-symlink) directories. On Unix, they must not be accessible to group/other users (mode `0700` or more restrictive). A preexisting insecure directory is rejected before creating the identity vault.
2. Contact-card JSON input cannot be a symlink or special file, even if its target would pass the JSON signature check. Files remain limited to 16 KiB. Note that importing from a world-writable folder still has possible time-of-check/time-of-use races; exchange contact cards from trusted file locations and verify the fingerprint through another channel.
3. Explicit Rust regression tests for insecure profile permissions, symlink profiles/contact-card imports, and permissive local contact directories.
4. Dependency-free source audit (`python3 scripts/audit_source.py`) and a real toolchain gate (`bash scripts/verify.sh --full`). The source audit is not a substitute for Cargo execution.
5. An end-to-end desktop acceptance scenario (`examples/mvp-2.0-desktop-gate.sh`) using *only* Alice and Bob's processes: failed first-contact send without a prekey, authenticated prekey fetch, ratcheted direct delivery, encrypted offline outbox, signed receipt, and local DB diagnostics.
6. CI runs a source audit and attempts Rust compilation/integration testing. Publishing, downloading or reporting a ZIP does not establish correctness; only successful Cargo CI logs do.

## Upgrade note

The wire format and device-local SQLCipher schema are unchanged from 1.9. **Back up your encrypted profile before trying this version.** On Unix, directories must have private permissions. If a previously working profile is rejected, inspect its path for symlinks and fix permissions (never disable checks to work around this):

```bash
chmod 700 /path/to/alice /path/to/alice/contacts
chmod 600 /path/to/alice/identity.vault
```

Do not `chmod -R` an unrelated parent directory. On Windows, filesystem ACL hardening still requires a separate audit; Unix permission enforcement does not imply equivalent Windows security.

## Reproducible verification commands

```bash
cd aether-mvp-2.0
python3 scripts/audit_source.py
bash scripts/verify.sh --full
```

The full gate requires Cargo, Rustc, rustfmt and network access to download dependencies on a clean machine. `verify.sh` runs `cargo fmt`, `cargo check --workspace --all-targets`, `cargo test --workspace --all-targets`, `cargo clippy --workspace --all-targets` and three P2P demos. GitHub Actions runs these in CI if the project is pushed to a repository.

## Acceptance criteria before labeling a build functional

- [ ] `cargo check --workspace --all-targets` passes
- [ ] `cargo test --workspace --all-targets` passes
- [ ] macOS and Linux build results checked; Windows is best-effort pending SQLCipher toolchain validation
- [ ] Direct Alice/Bob ratcheted exchange passes, without any server
- [ ] Wrong keys / wrong passphrase / tampered packets and receipts rejected
- [ ] Offline ciphertext retains and retries without extra ratchet advancement
- [ ] Profile-path permission and symlink regressions pass
- [ ] Concurrency and ratchet persistence tests pass across restarts
- [ ] Dependencies and cryptographic properties reviewed before real-world sensitive use

## Non-negotiable architecture

No relay process, central account directory, hosted key server, telemetry collection, server-side mailbox, or centralized message storage. Encrypted message history, queues, session pickles, contacts and identity vault live on participating devices. For asynchronous global messaging there must eventually be a direct path; both devices offline without a forwarding node is not supported.

## Known limitations

- The packaging host does not have `cargo` or `rustc`, and cannot resolve Cargo/Rust download hosts. No Rust code was compiled here.
- Olm/vodozemac, Noise and SQLCipher integration have not been audited. Source checks do not validate cryptographic security.
- Receiver may retain old alternate ratchet sessions to support delayed packets; there is no secure automatic garbage collection.
- Contact fingerprint must be verified out-of-band. Network metadata and IP addresses are not anonymous.
- There is no defense against a fully rolled-back but internally consistent local encrypted DB.
- UDP legacy transport is *not* upgraded to ratcheting Olm; `send-ratchet` remains v2-only Noise TCP.
- There is no GUI in this release; desktop CLI is the initial PC surface.
