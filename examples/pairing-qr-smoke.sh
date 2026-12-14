#!/usr/bin/env bash
# In-person first contact: terminal QR of the fingerprint plus a short pairing code
# both people read aloud (about 40 bits; the 60-digit safety number is stronger).
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT
cargo build -q -p aether-cli
CLI="$(pwd)/target/debug/aether-cli"
for n in alice bob; do
  printf 'pairing demo passphrase %s\n' "$n" >"$ROOT/$n.pass"; chmod 600 "$ROOT/$n.pass"
  "$CLI" --passphrase-file "$ROOT/$n.pass" init --dir "$ROOT/$n" >/dev/null
done
cli() { local who="$1"; shift; "$CLI" --passphrase-file "$ROOT/$who.pass" "$@"; }
cli bob card --dir "$ROOT/bob" --output "$ROOT/bob.json" >/dev/null
cli alice card --dir "$ROOT/alice" --output "$ROOT/alice.json" >/dev/null
BOB="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$ROOT/bob.json")"

# QR is printed with block characters and carries only the fingerprint (the v3
# card with its ML-KEM key is too large for a scannable QR).
QROUT="$(cli bob card --dir "$ROOT/bob" --qr)"
grep -q '[▀▄█]' <<<"$QROUT" || { echo "FAIL: no QR printed"; exit 1; }
grep -q "aether-fp:$BOB" <<<"$QROUT" || { echo "FAIL: QR note lacks fingerprint"; exit 1; }

A_SEES="$(cli alice safety-number --dir "$ROOT/alice" --file "$ROOT/bob.json" --short)"
B_SEES="$(cli bob safety-number --dir "$ROOT/bob" --file "$ROOT/alice.json" --short)"
[[ "$A_SEES" == "$B_SEES" ]] || { echo "FAIL: codes differ: $A_SEES vs $B_SEES"; exit 1; }
[[ "$A_SEES" =~ ^[0-9]{4}\ [0-9]{4}\ [0-9]{4}$ ]] || { echo "FAIL: code format: $A_SEES"; exit 1; }

WRONG="0000 0000 0000"; [[ "$A_SEES" != "$WRONG" ]] || WRONG="1111 1111 1111"
if cli alice add-contact --dir "$ROOT/alice" --file "$ROOT/bob.json" --expect-pairing-code "$WRONG" >/dev/null 2>&1; then
  echo "FAIL: wrong pairing code accepted"; exit 1
fi
cli alice add-contact --dir "$ROOT/alice" --file "$ROOT/bob.json" --expect-pairing-code "$A_SEES"
cli alice safety-number --dir "$ROOT/alice" --to "$BOB" >/dev/null
echo "PASS: QR printed, pairing code symmetric, wrong code rejected, right code pins"
