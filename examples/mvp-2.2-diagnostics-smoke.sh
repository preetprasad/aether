#!/usr/bin/env bash
# MVP 2.2: all operations are on disposable device-local profiles.
# This is an executable smoke test when Cargo is installed, not a build substitute.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT
printf 'aether local diagnostics example passphrase\n' > "$ROOT/pass.txt"
chmod 600 "$ROOT/pass.txt"
cargo build -p aether-cli
CLI="$(pwd)/target/debug/aether-cli"
cli() { "$CLI" --passphrase-file "$ROOT/pass.txt" "$@"; }
cli init --dir "$ROOT/alice"
cli doctor --dir "$ROOT/alice" --json > "$ROOT/doctor.json"
cli status-ratchet --dir "$ROOT/alice" --json > "$ROOT/status.json"
python3 - "$ROOT/doctor.json" "$ROOT/status.json" <<'PY'
import json, pathlib, sys
health = json.loads(pathlib.Path(sys.argv[1]).read_text())
status = json.loads(pathlib.Path(sys.argv[2]).read_text())
assert set(health) == {"schema", "app_version", "status", "database", "ratchet", "limitations"}
assert health["schema"] == "aether.local-diagnostics.v1"
import tomllib; assert health["app_version"] == tomllib.load(open("Cargo.toml","rb"))["workspace"]["package"]["version"]
assert health["status"] == "ok"
assert health["database"] == {"engine": "sqlcipher", "quick_check": "ok"}
assert set(health["ratchet"]) == {"outbox_packets", "inbox_packets", "accounts", "sessions", "cached_prekeys"}
assert status == {"schema": "aether.local-ratchet-status.v1", "queued": 0, "delivered": 0, "received": 0}
for obj in (health, status):
    serialized = json.dumps(obj).lower()
    for forbidden in ("passphrase", "private", "plaintext", "contact", "message_id", "fingerprint", "address", "peer_id", "identity.vault", "messages.sqlite3"):
        assert forbidden not in serialized, f"unexpected sensitive diagnostic marker: {forbidden}"
print("MVP 2.2 local diagnostics JSON schema and privacy smoke: PASS")
PY
# Public prekey generation only changes the local device; diagnostic counts
# should not disclose the key itself or its fingerprint.
cli prekey-export --dir "$ROOT/alice" --output "$ROOT/public-prekey.json" > /dev/null
cli doctor --dir "$ROOT/alice" --json > "$ROOT/doctor-after.json"
python3 - "$ROOT/doctor-after.json" <<'PY'
import json, pathlib, sys
health=json.loads(pathlib.Path(sys.argv[1]).read_text())
# The exported key is THIS DEVICE's advertised key; cached_prekeys counts
# REMOTE peer bundles, so it must stay zero. The local Olm account was added.
assert health['ratchet']['cached_prekeys'] == 0
assert health['ratchet']['accounts'] == 1
assert health['database']['quick_check'] == 'ok'
print('MVP 2.2 diagnostic after local prekey initialization: PASS')
PY
