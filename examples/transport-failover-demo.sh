#!/usr/bin/env bash
# No central server. Two independent local profiles, one misconfigured TCP
# path and one reachable UDP backup. Alice's durable outbox survives Bob offline.
set -euo pipefail
# TEST FIXTURES ONLY: generated local card IDs used below as expected fingerprints.
# In real use, obtain the expected fingerprint independently (e.g. QR or voice).
cd "$(dirname "$0")/.."
BOB_TCP_PORT="${AETHER_DEMO_BOB_TCP_PORT:-18987}"
BOB_UDP_PORT="${AETHER_DEMO_BOB_UDP_PORT:-18988}"
DEAD_TCP_PORT="${AETHER_DEMO_DEAD_TCP_PORT:-18989}"
ALICE_PORT="${AETHER_DEMO_ALICE_PORT:-18990}"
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
BOB_ID="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$ROOT/bob.json")"

alice add-route --dir "$ROOT/alice" --to "$BOB_ID" --name primary-tcp \
  --transport tcp --address "127.0.0.1:$DEAD_TCP_PORT" --priority 10
alice add-route --dir "$ROOT/alice" --to "$BOB_ID" --name backup-udp \
  --transport udp --address "127.0.0.1:$BOB_UDP_PORT" --priority 20
alice routes --dir "$ROOT/alice" --to "$BOB_ID"

printf '\n[1] Alice starts and queues a message while Bob is offline.\n'
"$CLI" --passphrase-file "$ROOT/alice.pass" --allow-legacy-v1 run --dir "$ROOT/alice" --bind "127.0.0.1:$ALICE_PORT" --poll-ms 200 >"$ROOT/alice.log" 2>&1 &
ALICE_PID="$!"
sleep 0.5
kill -0 "$ALICE_PID"
printf '%s' 'Aether TCP to UDP failover - local storage only.' | alice send --dir "$ROOT/alice" --to "$BOB_ID" --stdin
sleep 0.7
alice status --dir "$ROOT/alice"

printf '\n[2] Bob starts a direct UDP listener while the TCP primary stays offline.\n'
"$CLI" --passphrase-file "$ROOT/bob.pass" --allow-legacy-v1 run --dir "$ROOT/bob" --bind "127.0.0.1:$BOB_TCP_PORT" \
  --udp-bind "127.0.0.1:$BOB_UDP_PORT" --poll-ms 200 >"$ROOT/bob.log" 2>&1 &
BOB_PID="$!"
kill -0 "$BOB_PID"

SUCCESS=0
for i in $(seq 1 100); do
  if alice status --dir "$ROOT/alice" | grep '0 queued, 1 delivered' > /dev/null; then
    SUCCESS=1
    break
  fi
  sleep 0.25
done
if [[ "$SUCCESS" -ne 1 ]]; then
  printf 'Transport failover demo failed.\nAlice log:\n'; cat "$ROOT/alice.log"
  printf 'Bob log:\n'; cat "$ROOT/bob.log"
  exit 1
fi
if ! grep -q 'udp:backup-udp' "$ROOT/alice.log"; then
  printf 'Message delivered but selected transport was not UDP.\n'; cat "$ROOT/alice.log"; exit 1
fi
alice status --dir "$ROOT/alice"
bob inbox --dir "$ROOT/bob"
bob status --dir "$ROOT/bob"
printf '\nSuccess: authenticated TCP->UDP fallback; no relay or central storage.\n'
