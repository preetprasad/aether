# Aether MVP 1.9 — verification report

**Release status: source implementation, Rust build NOT verified.**

## Executed successfully in the packaging environment

- Parsed ten Cargo TOML manifests using Python's `tomllib`.
- Parsed `.github/workflows/ci.yml` using PyYAML.
- Validated sixteen demo scripts with `bash -n`.
- Compared the Rust source tree against v1.8 and confirmed that the changes are limited to the existing ratchet, peer and CLI crates plus documentation and a new demo. There is no relay crate or hosted storage service.
- Checked archive integrity and unpacked-file paths (see package creation results).

## Blocked, not executed

- `cargo fmt --all --check`
- `cargo check --workspace --all-targets`
- `cargo test --workspace --all-targets`
- `cargo clippy --workspace --all-targets`
- `bash examples/mvp-1.9-auto-prekey-demo.sh`

`cargo` and `rustc` are absent. The container cannot resolve `static.rust-lang.org`, so fetching Rust and external crates is unavailable. File syntax and manifest checks do **not** prove Rust type-checking, runtime behaviour, or cryptographic security.

## New tests written (must be run with Cargo)

- `automatic_first_contact_prekey_bootstrap_and_delivery`
- `cached_prekey_keeps_offline_v2_queue_usable`
- `expired_advertisement_does_not_break_established_offline_ratchet`
- `missing_prekey_offline_fails_without_queuing_plaintext`
- `unpinned_peer_cannot_trigger_automatic_prekey_discovery`
- `signed_remote_prekey_freshness_preserves_expired_but_authenticated_state`

## Required acceptance gate

Install Rust on macOS/Windows/Linux; compile, fix any compiler or test failures and run the new end-to-end demo. Repeat tests on at least two separate devices over a LAN (not merely loopback) before calling this release operational. Run a separate security review before use for sensitive communication. Do not claim forward secrecy for the legacy `send` mode.
