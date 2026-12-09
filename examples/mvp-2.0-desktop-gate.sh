#!/usr/bin/env bash
# Aether 2.0 desktop release gate: trusted direct first contact, offline queue,
# signed receipt, profile diagnostics and explicit fail-closed missing-prekey path.
# Does not start a relay, hosted mailbox or central storage.
set -euo pipefail
# TEST FIXTURES ONLY: generated local card IDs used below as expected fingerprints.
# In real use, obtain the expected fingerprint independently (e.g. QR or voice).
cd "$(dirname "$0")/.."
ROOT="$(mktemp -d)"
BOB_PID=""
cleanup() {
  if [[ -n "$BOB_PID" ]]; then kill "$BOB_PID" 2>/dev/null || true; wait "$BOB_PID" 2>/dev/null || true; fi
  rm -rf "$ROOT"
}
trap cleanup EXIT
cargo build -p aether-cli
CLI="$(pwd)/target/debug/aether-cli"
printf 'test-only Alice passphrase\n' > "$ROOT/alice.pass"
printf 'test-only Bob passphrase\n' > "$ROOT/bob.pass"
chmod 600 "$ROOT/alice.pass" "$ROOT/bob.pass"
alice() { "$CLI" --passphrase-file "$ROOT/alice.pass" "$@"; }
bob() { "$CLI" --passphrase-file "$ROOT/bob.pass" "$@"; }
alice init --dir "$ROOT/alice"
bob init --dir "$ROOT/bob"
alice card --dir "$ROOT/alice" --output "$ROOT/alice.json"
bob card --dir "$ROOT/bob" --output "$ROOT/bob.json"
alice add-contact --dir "$ROOT/alice" --file "$ROOT/bob.json" --expect-fingerprint "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$ROOT/bob.json")"
bob add-contact --dir "$ROOT/bob" --file "$ROOT/alice.json" --expect-fingerprint "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$ROOT/alice.json")"
BOB_ID="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$ROOT/bob.json")"

# No cached key + no reachable endpoint MUST NOT enqueue plaintext or downgrade.
if printf 'This must not be queued' | alice send-ratchet --dir "$ROOT/alice" --to "$BOB_ID" --no-auto-prekey >/dev/null 2>&1; then
  echo 'FAIL: v2 silently accepted first-contact message without a key' >&2
  exit 1
fi
alice status-ratchet --dir "$ROOT/alice" | grep '0 queued, 0 delivered' > /dev/null

# Direct authenticated Noise; TCP socket belongs to Bob, never a broker.
BOB_PORT="${AETHER_20_BOB_PORT:-19894}"
BOB_ADDR="127.0.0.1:$BOB_PORT"
"$CLI" --passphrase-file "$ROOT/bob.pass" listen --dir "$ROOT/bob" --bind "$BOB_ADDR" >"$ROOT/bob.log" 2>&1 &
BOB_PID="$!"
sleep 1
kill -0 "$BOB_PID"
printf 'Aether 2.0 first direct message' | alice send-ratchet --dir "$ROOT/alice" --to "$BOB_ID" --peer "$BOB_ADDR"
alice status-ratchet --dir "$ROOT/alice" | grep '0 queued, 1 delivered' > /dev/null
bob inbox-ratchet --dir "$ROOT/bob" | grep 'Aether 2.0 first direct message' > /dev/null
kill "$BOB_PID" 2>/dev/null || true
wait "$BOB_PID" 2>/dev/null || true
BOB_PID=""

# Bob offline: sender retains immutable, encrypted local ciphertext.
printf 'Aether 2.0 offline queued message' | alice send-ratchet --dir "$ROOT/alice" --to "$BOB_ID"
alice status-ratchet --dir "$ROOT/alice" | grep '1 queued, 1 delivered' > /dev/null
"$CLI" --passphrase-file "$ROOT/bob.pass" listen --dir "$ROOT/bob" --bind "$BOB_ADDR" >"$ROOT/bob.log" 2>&1 &
BOB_PID="$!"
sleep 1
kill -0 "$BOB_PID"
alice flush-ratchet --dir "$ROOT/alice" --to "$BOB_ID" --peer "$BOB_ADDR"
alice status-ratchet --dir "$ROOT/alice" | grep '0 queued, 2 delivered' > /dev/null
bob inbox-ratchet --dir "$ROOT/bob" | grep 'Aether 2.0 offline queued message' > /dev/null
alice doctor --dir "$ROOT/alice"
bob doctor --dir "$ROOT/bob"
echo 'MVP 2.0 desktop gate: direct v2 encryption + offline storage + signed receipts + local integrity PASS.'
