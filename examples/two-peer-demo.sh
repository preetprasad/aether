#!/usr/bin/env bash
# Alice and Bob each run on their OWN device profile. No central relay.
# An actual P2P delivery occurs over TCP loopback as two independent processes.
set -euo pipefail
# TEST FIXTURES ONLY: generated local card IDs used below as expected fingerprints.
# In real use, obtain the expected fingerprint independently (e.g. QR or voice).
cd "$(dirname "$0")/.."
BOB_PORT="${AETHER_DEMO_BOB_PORT:-17878}"
ALICE_PORT="${AETHER_DEMO_ALICE_PORT:-17879}"
ROOT="$(mktemp -d)"
ALICE_PID=""
BOB_PID=""
cleanup() {
  [[ -z "$ALICE_PID" ]] || kill "$ALICE_PID" 2>/dev/null || true
  [[ -z "$BOB_PID" ]] || kill "$BOB_PID" 2>/dev/null || true
  rm -rf "$ROOT"
}
trap cleanup EXIT

cargo build --workspace
CLI="$(pwd)/target/debug/aether-cli"
printf 'aether demo passphrase for Alice only\n' >"$ROOT/alice.pass"
printf 'aether demo passphrase for Bob only\n' >"$ROOT/bob.pass"
chmod 600 "$ROOT/alice.pass" "$ROOT/bob.pass"
alice() { "$CLI" --passphrase-file "$ROOT/alice.pass" --allow-legacy-v1 "$@"; }
bob() { "$CLI" --passphrase-file "$ROOT/bob.pass" --allow-legacy-v1 "$@"; }
alice init --dir "$ROOT/alice"
bob init --dir "$ROOT/bob"
alice card --dir "$ROOT/alice" --output "$ROOT/alice.json"
bob card --dir "$ROOT/bob" --output "$ROOT/bob.json"
alice add-contact --dir "$ROOT/alice" --file "$ROOT/bob.json" --expect-fingerprint "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$ROOT/bob.json")"
bob add-contact --dir "$ROOT/bob" --file "$ROOT/alice.json" --expect-fingerprint "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$ROOT/alice.json")"
BOB_ID="$(python3 -c 'import sys,json;print(json.load(open(sys.argv[1]))["id"])' "$ROOT/bob.json")"
alice set-peer --dir "$ROOT/alice" --to "$BOB_ID" --address "127.0.0.1:$BOB_PORT"

printf '\n[1] Alice runs in the background; Bob is offline.\n'
"$CLI" --passphrase-file "$ROOT/alice.pass" --allow-legacy-v1 run --dir "$ROOT/alice" --bind "127.0.0.1:$ALICE_PORT" --poll-ms 200 >"$ROOT/alice.log" 2>&1 &
ALICE_PID="$!"
sleep 0.5
kill -0 "$ALICE_PID"
printf '%s' 'Automatic direct delivery, no central server.' | alice send --dir "$ROOT/alice" --to "$BOB_ID" --stdin
sleep 1
printf 'Alice's\''s local status while Bob is offline:\n'
alice status --dir "$ROOT/alice"

printf '\n[2] Bob comes online; Alice must automatically retry WITHOUT a flush command.\n'
"$CLI" --passphrase-file "$ROOT/bob.pass" --allow-legacy-v1 run --dir "$ROOT/bob" --bind "127.0.0.1:$BOB_PORT" --poll-ms 200 >"$ROOT/bob.log" 2>&1 &
BOB_PID="$!"
kill -0 "$BOB_PID"

# Poll for the recipient-signed delivery ACK (upper bound 25 seconds).
SUCCESS=0
for i in $(seq 1 100); do
  if alice status --dir "$ROOT/alice" | grep '0 queued, 1 delivered' > /dev/null; then
    SUCCESS=1
    break
  fi
  sleep 0.25
done
if [[ "$SUCCESS" -ne 1 ]]; then
  printf 'Automatic delivery failed.\nAlice log:\n'; cat "$ROOT/alice.log"
  printf 'Bob log:\n'; cat "$ROOT/bob.log"
  exit 1
fi
printf '\n[3] Alice delivered automatically, with signed ACK.\n'
alice status --dir "$ROOT/alice"
bob inbox --dir "$ROOT/bob"
bob status --dir "$ROOT/bob"
printf '\nSuccess: no central relay, no central database, no manual flush.\n'
