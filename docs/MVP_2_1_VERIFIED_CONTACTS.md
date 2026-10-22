# MVP 2.1 — Verified contact enrollment and release gate

## Security objective

A signed Aether contact card proves possession of its embedded Ed25519 key, **not** that the key belongs to the intended person. Previous `add-contact` imported and pinned the file before telling the operator to verify the fingerprint: a trust-on-first-use vulnerability against malicious card distribution. MVP 2.1 changes the external API to require a fingerprint obtained independently of the card.

## Changes

- The `aether-cli add-contact` command now requires `--expect-fingerprint`, a lowercase SHA-256 fingerprint (64 ASCII hexadecimal characters) received independently from the intended peer. The full public `ContactCard::verify` signature validation still runs, and the supplied fingerprint must match `card.id` before any persistence. Self-import is rejected.
- Rust library `Profile::add_verified_contact` is the publicly available enrollment API. The unverified persistence helper is crate-private for trusted in-crate test fixtures; external callers cannot invoke it.
- Existing contacts cannot be replaced with a differently signed identity under the same fingerprint.
- All loopback demos use fixture-generated fingerprints because they create both profiles under one trusted test process. This **does not demonstrate out-of-band human verification**.
- New `mvp-2.1-contact-verification-smoke.sh` verifies missing/incorrect/self fingerprints fail without pinning and valid re-import is idempotent.
- New Rust unit tests cover mismatch, malformed case, idempotency and tampered card.

## Example for real users

1. Receive Bob's contact-card JSON as a file. It is **untrusted** until verified.
2. Contact Bob through an independent trusted channel and obtain his **full 64-character fingerprint**. Do not derive the expected value from the supplied file or the same unverified website/chat.
3. Run `aether-cli add-contact --dir ./alice --file bob.json --expect-fingerprint <verified-full-fingerprint>`.
4. Only then attempt prekey fetching or direct encrypted messaging. Contact bootstrap and prekey exchange still require independently verified identity; Noise IK alone authenticates the key, not the human.

## Compatibility / limits

- Breaking CLI change: all older `add-contact` commands must supply the new flag.
- Existing imported contacts remain stored and may still be unverified. A future UI needs a contact-verification state and re-verification workflow; the command does not retroactively repair prior trust decisions.
- No database migration, message format change, new network call, relay, key directory or centralized storage.
- This is not a formal proof of secure messaging. Actual Rust build, integration tests, crypto security audit and recovery from rolled-back device DBs remain outstanding.

## Acceptance

```bash
python3 scripts/audit_source.py
bash scripts/verify.sh --full
bash examples/mvp-2.1-contact-verification-smoke.sh
```

Compiler and runtime results must be reported separately from syntax/static audit results.
