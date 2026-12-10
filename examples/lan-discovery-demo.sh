#!/usr/bin/env bash
# Deterministic localhost UDP discovery: zero hard-coded *peer* routes,
# no central server, rotating pairwise beacons, live authentication, and local SQLCipher.
# Uses distinct unicast discovery ports to avoid OS-specific multicast behavior
# when running two Aether daemons on the same laptop.
set -euo pipefail
# TEST FIXTURES ONLY: generated local card IDs used below as expected fingerprints.
# In real use, obtain the expected fingerprint independently (e.g. QR or voice).
cd "$(dirname "$0")/.."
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
# Explicit ports may be overridden for a shared CI runner.
ATCP="${AETHER_ALICE_TCP_PORT:-18178}"
BTCP="${AETHER_BOB_TCP_PORT:-18179}"
ADISC="${AETHER_ALICE_DISC_PORT:-19571}"
BDISC="${AETHER_BOB_DISC_PORT:-19572}"
printf 'local demo passphrase alice\n' > "$ROOT/alice.pass"
printf 'local demo passphrase bob\n' > "$ROOT/bob.pass"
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

# Alice is offline in the routing sense: no address for Bob has been set.
printf 'Discovered delivery, no route configured manually' | alice send --dir "$ROOT/alice" --to "$BOB_ID" --stdin
alice routes --dir "$ROOT/alice" --to "$BOB_ID"

# Both peer daemons broadcast per-contact rotating signed beacons to the opposite discovery
# listener via loopback UDP. The ordinary LAN mode uses IPv4 multicast instead.
"$CLI" --passphrase-file "$ROOT/bob.pass" --allow-legacy-v1 run --dir "$ROOT/bob" --bind "127.0.0.1:$BTCP" --poll-ms 200 \
  --lan-discovery --discovery-port "$BDISC" \
  --discovery-target "127.0.0.1:$ADISC" --announce-ms 2000 \
  > "$ROOT/bob.log" 2>&1 &
BOB_PID="$!"
"$CLI" --passphrase-file "$ROOT/alice.pass" --allow-legacy-v1 run --dir "$ROOT/alice" --bind "127.0.0.1:$ATCP" --poll-ms 200 \
  --lan-discovery --discovery-port "$ADISC" \
  --discovery-target "127.0.0.1:$BDISC" --announce-ms 2000 \
  > "$ROOT/alice.log" 2>&1 &
ALICE_PID="$!"

SUCCESS=0
for _ in $(seq 1 100); do
  if ! kill -0 "$ALICE_PID" 2>/dev/null || ! kill -0 "$BOB_PID" 2>/dev/null; then
    echo 'Aether daemon exited prematurely'; cat "$ROOT/alice.log" "$ROOT/bob.log"
    exit 1
  fi
  if alice status --dir "$ROOT/alice" | grep '0 queued, 1 delivered' > /dev/null; then
    SUCCESS=1
    break
  fi
  sleep 0.25
done
if [[ "$SUCCESS" -ne 1 ]]; then
  echo 'LAN discovery or delivery timed out'
  cat "$ROOT/alice.log" "$ROOT/bob.log"
  exit 1
fi
alice routes --dir "$ROOT/alice" --to "$BOB_ID"
bob inbox --dir "$ROOT/bob"
if ! bob status --dir "$ROOT/bob" | grep '1 received' > /dev/null; then
  echo 'Recipient must store exactly one copy'; exit 1
fi
printf '\nPASS: private LAN discovery -> live signed identity proof -> local route -> direct delivery.\n'
