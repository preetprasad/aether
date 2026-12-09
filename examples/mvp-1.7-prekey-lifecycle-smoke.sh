#!/usr/bin/env bash
# Device-local cryptographic prekey lifecycle demonstration, no relay or API.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT
printf 'locally encrypted demonstration passphrase\n' > "$ROOT/pass.txt"
chmod 600 "$ROOT/pass.txt"
cargo build -p aether-cli
CLI="$(pwd)/target/debug/aether-cli"
cli() { "$CLI" --passphrase-file "$ROOT/pass.txt" "$@"; }
cli init --dir "$ROOT/alice"
cli prekey-status --dir "$ROOT/alice" | grep 'ready for re-export: false' > /dev/null
cli prekey-export --dir "$ROOT/alice" --output "$ROOT/one.json" | grep 'new key' > /dev/null
cli prekey-export --dir "$ROOT/alice" --output "$ROOT/reuse.json" | grep 'reused key' > /dev/null
python3 - "$ROOT/one.json" "$ROOT/reuse.json" <<'PY'
import json,sys
one,two=(json.load(open(p,encoding='utf-8')) for p in sys.argv[1:])
assert one == two, 'normal export unexpectedly rotated an unexpired key'
PY
cli prekey-status --dir "$ROOT/alice" | grep 'ready for re-export: true' > /dev/null
cli prekey-export --dir "$ROOT/alice" --output "$ROOT/rotated.json" --rotate | grep 'new key' > /dev/null
python3 - "$ROOT/one.json" "$ROOT/rotated.json" <<'PY'
import json,sys
one,two=(json.load(open(p,encoding='utf-8')) for p in sys.argv[1:])
assert one['peer_id'] == two['peer_id']
assert one['one_time_public'] != two['one_time_public']
PY
cli prekey-status --dir "$ROOT/alice" | grep 'Retained one-time keys: 2 /' > /dev/null
cargo test -p aether-ratchet prekey_export_is_idempotent_until_refresh_and_preserves_older_key
cargo test -p aether-ratchet accepted_inbound_retires_advertisement_but_preserves_identity
cargo test -p aether-ratchet concurrent_public_key_exports_reuse_one_local_key
cargo test -p aether-ratchet simultaneous_initial_sessions_preserve_both_outbound_chains
printf 'Aether 1.7 device-local prekey lifecycle smoke completed.\n'
