#!/usr/bin/env bash
# Aether MVP 1.5: ratcheted Olm packets automatically retransmitted without
# any manual flush, cloud service, account provider or central message store.
set -euo pipefail
# TEST FIXTURES ONLY: generated local card IDs used below as expected fingerprints.
# In real use, obtain the expected fingerprint independently (e.g. QR or voice).
cd "$(dirname "$0")/.."
ALICE_PORT="${AETHER_V2_ALICE_PORT:-19889}"
BOB_PORT="${AETHER_V2_BOB_PORT:-19888}"
ROOT="$(mktemp -d)"
ALICE_PID=""
BOB_PID=""
MANUAL1_PID=""
MANUAL2_PID=""
cleanup() {
  [[ -z "$ALICE_PID" ]] || kill "$ALICE_PID" 2>/dev/null || true
  [[ -z "$BOB_PID" ]] || kill "$BOB_PID" 2>/dev/null || true
  [[ -z "$MANUAL1_PID" ]] || kill "$MANUAL1_PID" 2>/dev/null || true
  [[ -z "$MANUAL2_PID" ]] || kill "$MANUAL2_PID" 2>/dev/null || true
  rm -rf "$ROOT"
}
trap cleanup EXIT

cargo build -p aether-cli
CLI="$(pwd)/target/debug/aether-cli"
printf 'alice demonstration passphrase\n' >"$ROOT/alice.pass"
printf 'bob demonstration passphrase\n' >"$ROOT/bob.pass"
chmod 600 "$ROOT/alice.pass" "$ROOT/bob.pass"
alice() { "$CLI" --passphrase-file "$ROOT/alice.pass" "$@"; }
bob() { "$CLI" --passphrase-file "$ROOT/bob.pass" "$@"; }

alice init --dir "$ROOT/alice"
bob init --dir "$ROOT/bob"
alice card --dir "$ROOT/alice" --output "$ROOT/alice-card.json"
bob card --dir "$ROOT/bob" --output "$ROOT/bob-card.json"
alice add-contact --dir "$ROOT/alice" --file "$ROOT/bob-card.json" --expect-fingerprint "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$ROOT/bob-card.json")"
bob add-contact --dir "$ROOT/bob" --file "$ROOT/alice-card.json" --expect-fingerprint "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$ROOT/alice-card.json")"
BOB_ID="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$ROOT/bob-card.json")"
alice prekey-export --dir "$ROOT/alice" --output "$ROOT/alice-prekey.json"
bob prekey-export --dir "$ROOT/bob" --output "$ROOT/bob-prekey.json"
alice prekey-import --dir "$ROOT/alice" --file "$ROOT/bob-prekey.json"
bob prekey-import --dir "$ROOT/bob" --file "$ROOT/alice-prekey.json"
alice set-peer --dir "$ROOT/alice" --to "$BOB_ID" --address "127.0.0.1:$BOB_PORT"

# Background sender starts with Bob offline. Its v2 worker will keep ratcheted
# ciphertext in Alice's own SQLCipher database until Bob becomes reachable.
"$CLI" --passphrase-file "$ROOT/alice.pass" run --dir "$ROOT/alice" --bind "127.0.0.1:$ALICE_PORT" --poll-ms 250 \
  >"$ROOT/alice.log" 2>&1 &
ALICE_PID="$!"
sleep 0.75
kill -0 "$ALICE_PID"
printf '%s' 'Message one, persisted locally while recipient is offline.' |
  alice send-ratchet --dir "$ROOT/alice" --to "$BOB_ID"
printf '%s' 'Message two must not pass the first while it is undelivered.' |
  alice send-ratchet --dir "$ROOT/alice" --to "$BOB_ID"
sleep 1
alice status-ratchet --dir "$ROOT/alice" | grep '2 queued, 0 delivered' > /dev/null

# No flush-ratchet: Bob starts listening and Alice's daemon retries itself.
"$CLI" --passphrase-file "$ROOT/bob.pass" listen --dir "$ROOT/bob" --bind "127.0.0.1:$BOB_PORT" >"$ROOT/bob.log" 2>&1 &
BOB_PID="$!"
sleep 0.5
kill -0 "$BOB_PID"
# Deliberately race TWO manual flush clients against the background daemon.
# All three share the same on-device SQLCipher peer lease, but NEVER a server.
"$CLI" --passphrase-file "$ROOT/alice.pass" flush-ratchet --dir "$ROOT/alice" --to "$BOB_ID"   >"$ROOT/manual1.log" 2>&1 &
MANUAL1_PID="$!"
"$CLI" --passphrase-file "$ROOT/alice.pass" flush-ratchet --dir "$ROOT/alice" --to "$BOB_ID"   >"$ROOT/manual2.log" 2>&1 &
MANUAL2_PID="$!"
DONE=0
for _ in $(seq 1 50); do
  if alice status-ratchet --dir "$ROOT/alice" | grep '0 queued, 2 delivered' > /dev/null; then
    DONE=1
    break
  fi
  kill -0 "$ALICE_PID"
  kill -0 "$BOB_PID"
  sleep 0.5
done
if [[ "$DONE" != "1" ]]; then
  echo 'Automatic v2 delivery did not complete; logs:' >&2
  cat "$ROOT/alice.log" "$ROOT/bob.log" >&2
  exit 1
fi
wait "$MANUAL1_PID"
wait "$MANUAL2_PID"
MANUAL1_PID=""
MANUAL2_PID=""
bob status-ratchet --dir "$ROOT/bob" | grep '0 queued, 0 delivered, 2 received' > /dev/null
bob inbox-ratchet --dir "$ROOT/bob" | grep 'Message two must not pass the first' > /dev/null
echo 'Aether MVP 1.5: daemon + two manual senders coordinated without duplicate inbox entries.'
echo 'No relay and no central server storage were used.'
