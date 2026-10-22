# MVP 1.8 verification record

## What was actually run in this environment

- Parsed all Cargo TOML manifests with Python `tomllib`.
- Parsed GitHub Actions CI YAML with Python `yaml`.
- Ran `bash -n` on all example shell scripts.
- Lexed all Rust sources and checked balanced delimiters using Pygments's Rust lexer (NOT a Rust parser or type checker).
- Exercised equivalent SQLite schema operations with Python's sqlite3 to confirm the new alternate-session table, primary-session preservation, and bounded cardinality query behave as expected (SQLite only, not SQLCipher runtime).
- Verified ZIP integrity and file inventory after packaging.

## What could NOT be verified

- `cargo fmt`, `cargo check`, `cargo test`, Clippy, or integration demos. This environment has neither `rustc`/`cargo` nor working DNS access to Rust toolchain/dependency registries. Source, interface typing, runtime behaviour, OS portability, and security properties remain **unverified**.
- Changes to vodozemac session-state handling must pass the Rust regression suite and receive a security review before being trusted for sensitive messaging.

## Mac/CI acceptance commands

```bash
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo test -p aether-peer authenticated_direct_prekey_fetch_reuses_then_rotates_and_imports
cargo test -p aether-peer untrusted_direct_prekey_endpoint_cannot_supply_a_pinned_peers_key
cargo test -p aether-ratchet simultaneous_initial_sessions_preserve_both_outbound_chains
cargo test -p aether-ratchet v18_upgrade_keeps_existing_outbox_bytes_and_primary_session
bash examples/mvp-1.8-direct-prekey-demo.sh
```

## Security and deployment verdict

**Source milestone, not a verified or production-secure build.** Do not use for sensitive conversations. No central server, relay, public key directory, or central message storage was introduced. Use an independently verified peer address or signed LAN discovery; without that direct path, live prekey refresh cannot complete. Back up all encrypted device profiles and stop old writers before upgrading.
