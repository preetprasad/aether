#!/usr/bin/env bash
# 3.3 device-privacy gate: safety numbers, contacts-in-DB, purge and panic wipe.
# Loopback only; fixtures and passphrases live in a temp dir deleted on exit.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(mktemp -d)"
BOB_PID=""
cleanup() {
  [[ -z "$BOB_PID" ]] || { kill "$BOB_PID" 2>/dev/null || true; wait "$BOB_PID" 2>/dev/null || true; }
  rm -rf "$ROOT"
}
trap cleanup EXIT
cargo build -p aether-cli
CLI="$(pwd)/target/debug/aether-cli"
printf 'privacy smoke passphrase for Alice\n' >"$ROOT/alice.pass"
printf 'privacy smoke passphrase for Bob\n' >"$ROOT/bob.pass"
chmod 600 "$ROOT/alice.pass" "$ROOT/bob.pass"
alice() { "$CLI" --passphrase-file "$ROOT/alice.pass" "$@"; }
bob() { "$CLI" --passphrase-file "$ROOT/bob.pass" "$@"; }
id_of() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$1"; }
alice init --dir "$ROOT/alice" >/dev/null
bob init --dir "$ROOT/bob" >/dev/null
alice card --dir "$ROOT/alice" --output "$ROOT/alice.json" >/dev/null
bob card --dir "$ROOT/bob" --output "$ROOT/bob.json" >/dev/null
ALICE_ID="$(id_of "$ROOT/alice.json")"
BOB_ID="$(id_of "$ROOT/bob.json")"

echo "[1] safety numbers"
SN_A="$(alice safety-number --dir "$ROOT/alice" --file "$ROOT/bob.json")"
SN_B="$(bob safety-number --dir "$ROOT/bob" --file "$ROOT/alice.json")"
[[ "$SN_A" == "$SN_B" ]] || { echo "FAIL: safety numbers differ"; exit 1; }
[[ "$(printf '%s' "$SN_A" | tr -d ' ' | wc -c | tr -d ' ')" == 60 ]] || { echo "FAIL: not 60 digits"; exit 1; }
WRONG="${SN_A%?}$(( (${SN_A: -1} + 1) % 10 ))"
if alice add-contact --dir "$ROOT/alice" --file "$ROOT/bob.json" --expect-safety-number "$WRONG" >/dev/null 2>&1; then
  echo "FAIL: accepted wrong safety number"; exit 1
fi
if alice add-contact --dir "$ROOT/alice" --file "$ROOT/bob.json" --expect-safety-number "$SN_A" --expect-fingerprint "$BOB_ID" >/dev/null 2>&1; then
  echo "FAIL: accepted both verification flags"; exit 1
fi
if alice safety-number --dir "$ROOT/alice" --to "$BOB_ID" >/dev/null 2>&1; then
  echo "FAIL: failed verification persisted the contact"; exit 1
fi
alice add-contact --dir "$ROOT/alice" --file "$ROOT/bob.json" --expect-safety-number "$SN_A"
bob add-contact --dir "$ROOT/bob" --file "$ROOT/alice.json" --expect-safety-number "$(printf '%s' "$SN_B" | tr -d ' ')"
[[ "$(alice safety-number --dir "$ROOT/alice" --to "$BOB_ID")" == "$SN_A" ]]
[[ ! -e "$ROOT/alice/contacts" ]] || { echo "FAIL: plaintext contacts dir exists"; exit 1; }

echo "[2] purge keeps queued items, removes old delivered/received"
BOB_ADDR="127.0.0.1:${AETHER_PRIV_BOB_PORT:-19931}"
"$CLI" --passphrase-file "$ROOT/bob.pass" listen --dir "$ROOT/bob" --bind "$BOB_ADDR" >"$ROOT/bob.log" 2>&1 &
BOB_PID="$!"
sleep 1
kill -0 "$BOB_PID"
printf 'disappearing hello' | alice send-ratchet --dir "$ROOT/alice" --to "$BOB_ID" --peer "$BOB_ADDR" >/dev/null
alice status-ratchet --dir "$ROOT/alice" | grep '0 queued, 1 delivered' >/dev/null
bob inbox-ratchet --dir "$ROOT/bob" | grep 'disappearing hello' >/dev/null
kill "$BOB_PID"; wait "$BOB_PID" 2>/dev/null || true; BOB_PID=""
printf 'still queued' | alice send-ratchet --dir "$ROOT/alice" --to "$BOB_ID" >/dev/null
alice purge --dir "$ROOT/alice" --older-than-secs 3600 >/dev/null
alice status-ratchet --dir "$ROOT/alice" | grep '1 queued, 1 delivered' >/dev/null
sleep 2
alice purge --dir "$ROOT/alice" --older-than-secs 1
alice status-ratchet --dir "$ROOT/alice" | grep '1 queued, 0 delivered' >/dev/null
bob purge --dir "$ROOT/bob" --older-than-secs 1
if bob inbox-ratchet --dir "$ROOT/bob" | grep 'disappearing hello' >/dev/null; then
  echo "FAIL: purged plaintext still present"; exit 1
fi

echo "[3] panic wipe"
if alice wipe --dir "$ROOT/alice" >/dev/null 2>&1; then echo "FAIL: wipe ran without --yes"; exit 1; fi
[[ -f "$ROOT/alice/identity.vault" ]]
mkdir "$ROOT/not-a-profile"; touch "$ROOT/not-a-profile/keep"
if alice wipe --dir "$ROOT/not-a-profile" --yes >/dev/null 2>&1; then echo "FAIL: wiped a non-profile"; exit 1; fi
[[ -f "$ROOT/not-a-profile/keep" ]]
alice wipe --dir "$ROOT/alice" --yes
[[ ! -e "$ROOT/alice" ]] || { echo "FAIL: profile still present after wipe"; exit 1; }
echo "PASS: safety numbers, contacts-in-DB, purge and wipe behave as specified (alice was $ALICE_ID)"
