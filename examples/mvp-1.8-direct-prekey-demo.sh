#!/usr/bin/env bash
# No hosted key directory: two verified peers fetch public Olm prekeys from
# one another via mutually authenticated direct Noise IK TCP sessions.
set -euo pipefail
# TEST FIXTURES ONLY: generated local card IDs used below as expected fingerprints.
# In real use, obtain the expected fingerprint independently (e.g. QR or voice).
cd "$(dirname "$0")/.."
ROOT="$(mktemp -d)"
ALICE_PID=""; BOB_PID=""
cleanup() {
  [[ -z "$ALICE_PID" ]] || kill "$ALICE_PID" 2>/dev/null || true
  [[ -z "$BOB_PID" ]] || kill "$BOB_PID" 2>/dev/null || true
  rm -rf "$ROOT"
}
trap cleanup EXIT
cargo build -p aether-cli
CLI="$(pwd)/target/debug/aether-cli"
printf 'example password for Alice\n' > "$ROOT/alice.pass"
printf 'example password for Bob\n' > "$ROOT/bob.pass"
chmod 600 "$ROOT/alice.pass" "$ROOT/bob.pass"
alice() { "$CLI" --passphrase-file "$ROOT/alice.pass" "$@"; }
bob() { "$CLI" --passphrase-file "$ROOT/bob.pass" "$@"; }
alice init --dir "$ROOT/alice"
bob init --dir "$ROOT/bob"
alice card --dir "$ROOT/alice" --output "$ROOT/alice-card.json"
bob card --dir "$ROOT/bob" --output "$ROOT/bob-card.json"
alice add-contact --dir "$ROOT/alice" --file "$ROOT/bob-card.json" --expect-fingerprint "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$ROOT/bob-card.json")"
bob add-contact --dir "$ROOT/bob" --file "$ROOT/alice-card.json" --expect-fingerprint "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$ROOT/alice-card.json")"
ALICE_ID="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$ROOT/alice-card.json")"
BOB_ID="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$ROOT/bob-card.json")"
# The demo uses two direct loopback ports; no relay, API, or shared message DB.
ALICE_PORT="${AETHER_18_ALICE_PORT:-19881}"
BOB_PORT="${AETHER_18_BOB_PORT:-19882}"
"$CLI" --passphrase-file "$ROOT/alice.pass" listen --dir "$ROOT/alice" --bind "127.0.0.1:$ALICE_PORT" >"$ROOT/alice.log" 2>&1 & ALICE_PID="$!"
"$CLI" --passphrase-file "$ROOT/bob.pass" listen --dir "$ROOT/bob" --bind "127.0.0.1:$BOB_PORT" >"$ROOT/bob.log" 2>&1 & BOB_PID="$!"
sleep 1
kill -0 "$ALICE_PID"; kill -0 "$BOB_PID"
alice prekey-fetch --dir "$ROOT/alice" --to "$BOB_ID" --peer "127.0.0.1:$BOB_PORT"
bob prekey-fetch --dir "$ROOT/bob" --to "$ALICE_ID" --peer "127.0.0.1:$ALICE_PORT"
# Messages are encrypted and queued on Alice, then delivered direct.
printf 'Hello via the serverless prekey protocol.' |
  alice send-ratchet --dir "$ROOT/alice" --to "$BOB_ID"
alice flush-ratchet --dir "$ROOT/alice" --to "$BOB_ID" --peer "127.0.0.1:$BOB_PORT"
bob inbox-ratchet --dir "$ROOT/bob" | grep 'Hello via the serverless prekey protocol.' > /dev/null
alice status-ratchet --dir "$ROOT/alice" | grep '0 queued, 1 delivered' > /dev/null
echo 'MVP 1.8: serverless authenticated direct prekey fetch and ratcheted message delivery succeeded.'
