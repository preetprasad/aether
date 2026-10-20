#!/usr/bin/env bash
# Zero central server: Bob hosts the recipient-side TCP listener on this PC.
set -euo pipefail
cd "$(dirname "$0")/.."
PORT="${AETHER_DEMO_PORT:-17878}"
ROOT="$(mktemp -d)"
BOB_PID=""
cleanup() {
  if [[ -n "$BOB_PID" ]]; then kill "$BOB_PID" 2>/dev/null || true; fi
  rm -rf "$ROOT"
}
trap cleanup EXIT

cargo build --workspace
CLI="$(pwd)/target/debug/aether-cli"
"$CLI" init --dir "$ROOT/alice"
"$CLI" init --dir "$ROOT/bob"
"$CLI" card --dir "$ROOT/alice" --output "$ROOT/alice.json"
"$CLI" card --dir "$ROOT/bob" --output "$ROOT/bob.json"
"$CLI" add-contact --dir "$ROOT/alice" --file "$ROOT/bob.json"
"$CLI" add-contact --dir "$ROOT/bob" --file "$ROOT/alice.json"
BOB_ID="$(python3 -c 'import sys,json; print(json.load(open(sys.argv[1]))["id"])' "$ROOT/bob.json")"

printf '\n[1] Bob is offline. Alice queues ciphertext LOCALLY.\n'
"$CLI" send --dir "$ROOT/alice" --to "$BOB_ID" --text 'Hello Bob, no central server!' 
"$CLI" status --dir "$ROOT/alice"
"$CLI" status --dir "$ROOT/bob"

printf '\n[2] Bob starts his own direct TCP listener.\n'
"$CLI" listen --dir "$ROOT/bob" --bind "127.0.0.1:$PORT" >"$ROOT/listener.log" 2>&1 &
BOB_PID="$!"
sleep 1
kill -0 "$BOB_PID"

printf '\n[3] Alice flushes the encrypted local outbox DIRECTLY to Bob.\n'
"$CLI" flush --dir "$ROOT/alice" --to "$BOB_ID" --peer "127.0.0.1:$PORT"

printf '\n[4] Bob decrypts only for display.\n'
"$CLI" inbox --dir "$ROOT/bob"
printf '\n[5] Confirm a signed receipt transitioned Alice from queued to delivered.\n'
"$CLI" status --dir "$ROOT/alice"
"$CLI" status --dir "$ROOT/bob"
printf '\nNo relay process, relay database, or central account was used.\n'
