# MVP 1.7 — Offline prekey lifecycle and collision safety

**Status:** Source milestone. The Rust compiler, dependency registry, and full integration suite were unavailable in the authoring environment. The changes described here **have not passed a Cargo build**. Do not use for sensitive communications. No central message storage, server, hosted directory or mailbox is introduced.

## Motivation

Before 1.7, each `prekey-export` produced a fresh Olm one-time key. Exporting repeatedly while peers were offline could eventually cause the Olm account to discard an older private one-time key that another device had already used to encrypt its first queued message. The Olm account supports one-time key consumption when accepting the first inbound pre-key message; it does not provide a guarantee that keys can be regenerated or replaced without consequences.

## Changes

1. **Reuse valid bundles.** `prekey-export` now calls an atomic `export_prekey_bundle` method. If a locally issued bundle has over one hour of validity remaining and is not flagged likely consumed, the identical signed public bundle is reused. `--rotate` explicitly requests a new bundle. A rotation is *not* revocation of previously shared bundles.
2. **Retain previously published private keys.** The account retains old, unconsumed private keys for delayed first messages. When retained keys reach `max_number_of_one_time_keys()`, generation fails closed instead of risking automatic eviction. Note that this threshold is deliberately more conservative than the library's full private-key storage capacity.
3. **Prekey replenishment.** A new bundle is issued if the existing bundle is absent, expired, within its one-hour refresh window, or marked as potentially consumed by a fresh inbound initial session. The recipient must still directly share the newly signed bundle with its contacts; there is no central prekey distribution.
4. **Consumption tracking.** The encrypted local SQLCipher database gains `ratchet_local_prekey_state(owner_id, one_time_public, issued_at_ms, likely_consumed)`. Successful initial Olm sessions consume a one-time key in the account. A fresh inbound session **conservatively** marks the current advertisement likely consumed even when a previous advertisement's key was used. This might cause an unnecessary new public bundle, but prevents knowingly redistributing a consumed key.
5. **Concurrent exporters.** Key reuse/rotation and the account pickle update are protected by a SQLite `IMMEDIATE` transaction. Concurrent processes using the same device profile should reuse one current key rather than create competing exports.
6. **Explicit simultaneous-init failure.** If Alice and Bob independently establish two incompatible initial Olm sessions, the receiver refuses to overwrite its existing session. The original encrypted queue and session remain saved, but **automated session reconciliation is not implemented**. Users must not delete/recreate sessions casually: doing so can strand queued messages.
7. **Prekey-status diagnostics.** A new offline `prekey-status` CLI command displays readiness, issue/expiry timestamps, conservative consumption status and retained private-key count. It does not print private key material.

## CLI

```bash
# Existing encrypted profile; interactive passphrase unlock
cargo run -p aether-cli -- prekey-status --dir ./alice
cargo run -p aether-cli -- prekey-export --dir ./alice --output alice-prekey.json
cargo run -p aether-cli -- prekey-export --dir ./alice --output alice-new-prekey.json --rotate

# Local tests and demo
cargo test --workspace --all-targets
bash examples/mvp-1.7-prekey-lifecycle-smoke.sh
```

Exports are explicitly `create_new`; never overwrite a public bundle file when the recipient might still be relying on it. Existing profiles get the additional SQLCipher table automatically. Stop all pre-1.7 processes before upgrading; back up the encrypted profile first. Older profiles lacking lifecycle metadata issue one new key on first 1.7 export, retaining previously issued private keys **as long as capacity permits**.

## Security limitations

- Local *expiry* of an advertisement does not guarantee all copies have been deleted from contacts or that the published private key can be safely destroyed. There is no revocation broadcast or transparency mechanism.
- Consumed-key detection is conservative, not an exact identifier of which previously published key was used. A recipient may need to share another public prekey despite having recently exported one.
- One advertised key can be used by more than one remote initiator before it is consumed. This first-come-first-served mechanism is not a scalable prekey distribution protocol; it is designed only for a manually exchanged, explicitly pinned-contact MVP.
- The 1.6 design supports only **one active Olm session per peer**. Simultaneous first initiation fails explicitly; no automatic reconciliation, sender-key arbitration, skipped-message storage protocol or multi-device synchronization exists.
- The existing v1 `send` command is **not ratcheted**; ratcheting remains opt-in through `send-ratchet` and requires a verified prekey exchange.
- SQLCipher at rest does not protect against a compromised running device or rolled-back database. Aether's protocol and implementation have not been independently security audited or successfully compiled in this environment.

## Required build gate

`cargo fmt --all --check`, `cargo check --workspace --all-targets`, `cargo test --workspace --all-targets`, and the new smoke test must pass using the pinned Rust dependencies **before this is treated as an operational release**.
