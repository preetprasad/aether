#!/usr/bin/env bash
# MVP 1.9: one-time verified contact-card pinning, then automatic serverless
# Olm prekey bootstrap on send. No relay, key directory, hosted mailbox, or
# shared database. Demonstrates sending again while the peer is disconnected.
set -euo pipefail
# TEST FIXTURES ONLY: generated local card IDs used below as expected fingerprints.
# In real use, obtain the expected fingerprint independently (e.g. QR or voice).
cd "$(dirname "$0")/.."
ROOT="$(mktemp -d)"
BOB_PID=""
cleanup() {
  [[ -z "$BOB_PID" ]] || kill "$BOB_PID" 2>/dev/null || true
  rm -rf "$ROOT"
}
trap cleanup EXIT

cargo build -p aether-cli
CLI="$(pwd)/target/debug/aether-cli"
printf 'test passphrase for Alice\n' > "$ROOT/alice.pass"
printf 'test passphrase for Bob\n' > "$ROOT/bob.pass"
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
# Pick a loopback port; all traffic is local to this machine.
BOB_PORT="${AETHER_19_BOB_PORT:-19893}"
BOB_ADDR="127.0.0.1:$BOB_PORT"
"$CLI" --passphrase-file "$ROOT/bob.pass" listen --dir "$ROOT/bob" --bind "$BOB_ADDR" > "$ROOT/bob.log" 2>&1 &
BOB_PID="$!"
sleep 1
kill -0 "$BOB_PID"

# Neither prekey-export nor prekey-fetch is used. Sending automatically
# prepares Alice's public prekey, fetches Bob's through Noise IK, and sends.
printf 'First message with automatic authenticated key bootstrap.' |
  alice send-ratchet --dir "$ROOT/alice" --to "$BOB_ID" --peer "$BOB_ADDR"
alice status-ratchet --dir "$ROOT/alice" | grep '0 queued, 1 delivered' > /dev/null
bob inbox-ratchet --dir "$ROOT/bob" | grep 'First message with automatic authenticated key bootstrap.' > /dev/null

kill "$BOB_PID" 2>/dev/null || true
wait "$BOB_PID" 2>/dev/null || true
BOB_PID=""

# Cached public prekeys allow encrypting and queueing without any TCP route.
printf 'Second message encrypted while Bob is offline.' |
  alice send-ratchet --dir "$ROOT/alice" --to "$BOB_ID"
alice status-ratchet --dir "$ROOT/alice" | grep '1 queued, 1 delivered' > /dev/null

"$CLI" --passphrase-file "$ROOT/bob.pass" listen --dir "$ROOT/bob" --bind "$BOB_ADDR" > "$ROOT/bob.log" 2>&1 &
BOB_PID="$!"
sleep 1
kill -0 "$BOB_PID"
alice flush-ratchet --dir "$ROOT/alice" --to "$BOB_ID" --peer "$BOB_ADDR"
alice status-ratchet --dir "$ROOT/alice" | grep '0 queued, 2 delivered' > /dev/null
bob inbox-ratchet --dir "$ROOT/bob" | grep 'Second message encrypted while Bob is offline.' > /dev/null
echo 'Aether 1.9: automatic direct prekeys, offline encrypted outbox and direct delivery succeeded.'
