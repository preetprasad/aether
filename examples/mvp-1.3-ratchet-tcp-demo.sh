#!/usr/bin/env bash
# Two independent local profiles exchange v2 Olm ciphertext over pinned-key
# Noise TCP. Offline ciphertext stays on the sender's device until manual flush.
set -euo pipefail
# TEST FIXTURES ONLY: generated local card IDs used below as expected fingerprints.
# In real use, obtain the expected fingerprint independently (e.g. QR or voice).
cd "$(dirname "$0")/.."
PORT="${AETHER_V2_DEMO_PORT:-19878}"
ROOT="$(mktemp -d)"
BOB_PID=""
cleanup() {
  [[ -z "$BOB_PID" ]] || kill "$BOB_PID" 2>/dev/null || true
  rm -rf "$ROOT"
}
trap cleanup EXIT

cargo build -p aether-cli
CLI="$(pwd)/target/debug/aether-cli"
printf 'demonstration password for Alice\n' >"$ROOT/alice.pass"
printf 'demonstration password for Bob\n' >"$ROOT/bob.pass"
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

printf '%s' 'Hello via the ratchet, stored on my device only.' |
  alice send-ratchet --dir "$ROOT/alice" --to "$BOB_ID"
alice status-ratchet --dir "$ROOT/alice" | grep '1 queued, 0 delivered' > /dev/null

"$CLI" --passphrase-file "$ROOT/bob.pass" listen --dir "$ROOT/bob" --bind "127.0.0.1:$PORT" >"$ROOT/bob.log" 2>&1 &
BOB_PID="$!"
sleep 0.75
kill -0 "$BOB_PID"
alice flush-ratchet --dir "$ROOT/alice" --to "$BOB_ID" --peer "127.0.0.1:$PORT"
alice status-ratchet --dir "$ROOT/alice" | grep '0 queued, 1 delivered' > /dev/null
bob status-ratchet --dir "$ROOT/bob" | grep '0 queued, 0 delivered, 1 received' > /dev/null
bob inbox-ratchet --dir "$ROOT/bob" | grep 'Hello via the ratchet' > /dev/null

printf '\nAether MVP 1.3: Olm v2 direct TCP ciphertext delivered and signed receipt verified.\n'
printf 'All persistence is device-local SQLCipher; no server or relay.\n'
