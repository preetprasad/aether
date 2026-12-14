# Privacy batch 3: code changes

| # | Change | Flag / variable | Tests |
|---|--------|-----------------|-------|
| 1 | `listen` and `run` default to `127.0.0.1:0` (OS-chosen ephemeral port); the listener prints the chosen address. `--bind` still works. `--lan-discovery` needs an explicit non-zero `--bind`. | `--bind` | `aether-cli` `bind_tests::listen_and_run_default_to_ephemeral_port_and_explicit_bind_wins` |
| 2 | Cover frames only on AC power. `unmetered` (default) means AC power, not an unmetered network (macOS `pmset -g batt` has "AC Power"; Linux Mains supply `online` = 1; a Linux machine with no battery, such as a desktop, server or VM, counts as mains). Unknown counts as metered: no cover, logged once. | `run --cover-when <always\|unmetered>` | `aether-peer` `tests::power_parsers` |
| 3 | Queued v2 messages are held and released together on an N ms grid (on top of jitter). | `run --batch-ms N`, `flush-ratchet --batch-ms N` | `aether-transport` `tests::messages_queued_in_one_window_share_one_release_instant` (release-time arithmetic only; no live two-message send test yet) |
| 4 | Legacy plaintext `contacts/*.json` are overwritten with random bytes (same length), fsynced, then removed after migration into SQLCipher. Best effort: SSD wear levelling and APFS copy-on-write/snapshots can keep old blocks. | none | `aether-peer` `tests::shred_file_overwrites_same_length_with_random_bytes`, `tests::contacts_live_in_encrypted_store_and_legacy_files_migrate_idempotently` (files gone) |
| 5 | Desktop app reads `AETHER_TOR_PROXY` (`IP:PORT`, same as the CLI) at startup and calls `aether_transport::proxy::set_tor_proxy`. A malformed value aborts startup. | `AETHER_TOR_PROXY` | `aether-desktop` `desktop_service_tests::tor_proxy_env_parses_or_fails` |
