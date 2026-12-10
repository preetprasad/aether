#!/usr/bin/env bash
# Executable smoke test for whole-database SQLCipher storage and v0.5 migration.
# No network connections or centralized resources are used.
set -euo pipefail
# TEST FIXTURES ONLY: generated local card IDs used below as expected fingerprints.
# In real use, obtain the expected fingerprint independently (e.g. QR or voice).
cd "$(dirname "$0")/.."
ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT
cargo build -p aether-cli
CLI="$(pwd)/target/debug/aether-cli"
if [[ "${OS:-}" == "Windows_NT" ]]; then CLI="${CLI}.exe"; fi
printf '%s\n' 'a long throwaway local-only test passphrase' >"$ROOT/test.pass"
chmod 600 "$ROOT/test.pass"
"$CLI" --passphrase-file "$ROOT/test.pass" init --dir "$ROOT/alice"
"$CLI" --passphrase-file "$ROOT/test.pass" init --dir "$ROOT/bob"
"$CLI" --passphrase-file "$ROOT/test.pass" card --dir "$ROOT/bob" --output "$ROOT/bob.json"
"$CLI" --passphrase-file "$ROOT/test.pass" add-contact --dir "$ROOT/alice" --file "$ROOT/bob.json" --expect-fingerprint "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$ROOT/bob.json")"
ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$ROOT/bob.json")"
"$CLI" --passphrase-file "$ROOT/test.pass" add-route --dir "$ROOT/alice" --to "$ID" --name initial --transport tcp --address 127.0.0.1:7890
python3 - "$ROOT/alice/messages.sqlite3" "$ID" <<'PY'
from pathlib import Path
import sys
path=Path(sys.argv[1]); recipient=sys.argv[2]
raw=path.read_bytes()
assert not raw.startswith(b'SQLite format 3\0'), 'SQLCipher DB should not expose SQLite header'
assert recipient.encode() not in raw, 'peer ID should not be visible in raw DB'
assert b'127.0.0.1:7890' not in raw, 'route address should not be visible in raw DB'
print('PASS: newly created database is encrypted, including stored route metadata')
PY
# Mimic a v0.5 database with old plaintext message + routes: only on this device.
rm "$ROOT/alice/messages.sqlite3"
python3 - "$ROOT/alice/messages.sqlite3" "$ID" <<'PY'
import sqlite3,sys
path,peer=sys.argv[1:3]
db=sqlite3.connect(path)
db.executescript('''CREATE TABLE envelopes (message_id TEXT PRIMARY KEY, direction TEXT, peer_id TEXT,
 envelope_json TEXT, status TEXT, sent_at_ms INTEGER, attempt_count INTEGER DEFAULT 0, next_attempt_ms INTEGER DEFAULT 0);
 CREATE TABLE peer_endpoints (peer_id TEXT PRIMARY KEY,address TEXT NOT NULL);
 CREATE TABLE peer_routes (peer_id TEXT, name TEXT, scheme TEXT, address TEXT, priority INTEGER);
 ''')
db.execute('INSERT INTO peer_routes VALUES (?, ?, ?, ?, ?)',(peer,'legacy', 'tcp','127.0.0.1:7891',8))
db.commit(); db.close()
PY
chmod 600 "$ROOT/alice/messages.sqlite3"
# Contacts now live inside the database; a v0.5 profile kept them as plaintext files.
mkdir -p "$ROOT/alice/contacts"; chmod 700 "$ROOT/alice/contacts"
cp "$ROOT/bob.json" "$ROOT/alice/contacts/$ID.json"; chmod 600 "$ROOT/alice/contacts/$ID.json"
if "$CLI" --passphrase-file "$ROOT/test.pass" routes --dir "$ROOT/alice" --to "$ID" > "$ROOT/unsafe.log" 2>&1; then
  echo 'FAIL: older plaintext database accepted by normal CLI' >&2; exit 1
fi
"$CLI" --passphrase-file "$ROOT/test.pass" migrate-storage --dir "$ROOT/alice"
"$CLI" --passphrase-file "$ROOT/test.pass" routes --dir "$ROOT/alice" --to "$ID" | grep '127.0.0.1:7891' > /dev/null
"$CLI" --passphrase-file "$ROOT/test.pass" migrate-storage --dir "$ROOT/alice"
python3 - "$ROOT/alice/messages.sqlite3" <<'PY'
from pathlib import Path
import sys,sqlite3
p=Path(sys.argv[1]); raw=p.read_bytes()
assert not raw.startswith(b'SQLite format 3\0'), 'migration left plaintext SQLite'
try:
    sqlite3.connect(p).execute('SELECT count(*) FROM sqlite_master').fetchone()
except sqlite3.DatabaseError:
    pass
else: raise AssertionError('Python plaintext SQLite unexpectedly opened an encrypted database')
assert not p.with_name('messages.sqlite3.legacy-plaintext').exists(), 'plaintext migration backup left in active profile'
print('PASS: explicit migration preserved routes and normal SQLite cannot decode protected pages')
PY
