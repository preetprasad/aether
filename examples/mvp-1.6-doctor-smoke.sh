#!/usr/bin/env bash
# Local-only profile health check; no relay, account API or hosted mailbox.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT
printf 'local smoke-test passphrase\n' > "$ROOT/pass.txt"
chmod 600 "$ROOT/pass.txt"
cargo build -p aether-cli
CLI="$(pwd)/target/debug/aether-cli"
cli() { "$CLI" --passphrase-file "$ROOT/pass.txt" "$@"; }
cli init --dir "$ROOT/alice"
cli doctor --dir "$ROOT/alice" | tee "$ROOT/doctor-output.txt"
grep -q 'local diagnostics: PASS' "$ROOT/doctor-output.txt"
grep -q 'SQLite quick_check: ok' "$ROOT/doctor-output.txt"
cli prekey-export --dir "$ROOT/alice" --output "$ROOT/alice-prekey.json"
cli doctor --dir "$ROOT/alice" | grep 'accounts: 1, sessions: 0, cached prekeys: 0' > /dev/null
# Corrupting an SQLCipher row must cause doctor to fail; the Rust unit test
# exercises this deliberately, not the CLI smoke (which uses private storage).
cargo test -p aether-ratchet concurrent_import_never_rolls_back_a_newer_signed_prekey
cargo test -p aether-ratchet doctor_detects_mismatched_outbox_metadata_without_leaking_plaintext
echo 'Aether MVP 1.6: offline local integrity smoke completed.'
