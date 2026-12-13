#!/usr/bin/env bash
# Built-in pairwise identities: ONE Alice profile directory holds two personas
# (bob-only, carol-only), each an independent identity with its own keys and
# database. Bob and Carol cannot correlate "Alice" by fingerprint or card key.
# All traffic is loopback. Fixtures are deleted on exit.
set -euo pipefail
# TEST FIXTURES ONLY: card IDs below are freshly generated local values.
cd "$(dirname "$0")/.."
ROOT="$(mktemp -d)"
BOB_PID=""
CAROL_PID=""
cleanup() {
  for p in "$BOB_PID" "$CAROL_PID"; do
    [[ -z "$p" ]] || { kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; }
  done
  rm -rf "$ROOT"
}
trap cleanup EXIT
cargo build -q -p aether-cli
CLI="$(pwd)/target/debug/aether-cli"
for n in alice bob carol; do
  printf 'personas demo passphrase for %s\n' "$n" >"$ROOT/$n.pass"
  chmod 600 "$ROOT/$n.pass"
done
cli() { local who="$1"; shift; "$CLI" --passphrase-file "$ROOT/$who.pass" "$@"; }
id_of() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$1"; }
A="$ROOT/alice"

cli alice init --dir "$A" >/dev/null
cli alice persona new --dir "$A" --name bob-only >/dev/null
cli alice persona new --dir "$A" --name carol-only >/dev/null
cli alice persona list --dir "$A" | grep '^2 persona' >/dev/null
for n in bob carol; do cli "$n" init --dir "$ROOT/$n" >/dev/null; cli "$n" card --dir "$ROOT/$n" --output "$ROOT/$n.json" >/dev/null; done
cli alice --persona bob-only card --dir "$A" --output "$ROOT/alice-bob.json" >/dev/null
cli alice --persona carol-only card --dir "$A" --output "$ROOT/alice-carol.json" >/dev/null
cli alice card --dir "$A" --output "$ROOT/alice-default.json" >/dev/null
AB="$(id_of "$ROOT/alice-bob.json")"; AC="$(id_of "$ROOT/alice-carol.json")"; AD="$(id_of "$ROOT/alice-default.json")"
BOB="$(id_of "$ROOT/bob.json")"; CAROL="$(id_of "$ROOT/carol.json")"
[[ "$AB" != "$AC" && "$AB" != "$AD" && "$AC" != "$AD" ]] || { echo "FAIL: personas share an identity"; exit 1; }
# Unknown persona name fails closed; the name is not on disk.
if cli alice --persona nobody card --dir "$A" >/dev/null 2>&1; then echo "FAIL: unknown persona opened"; exit 1; fi
if find "$A" -print | grep -q -e bob-only -e carol-only; then echo "FAIL: persona name on disk"; exit 1; fi

cli alice --persona bob-only add-contact --dir "$A" --file "$ROOT/bob.json" --expect-fingerprint "$BOB"
cli bob add-contact --dir "$ROOT/bob" --file "$ROOT/alice-bob.json" --expect-fingerprint "$AB"
cli alice --persona carol-only add-contact --dir "$A" --file "$ROOT/carol.json" --expect-fingerprint "$CAROL"
cli carol add-contact --dir "$ROOT/carol" --file "$ROOT/alice-carol.json" --expect-fingerprint "$AC"

BOB_ADDR="127.0.0.1:${AETHER_PS_BOB_PORT:-19931}"
CAROL_ADDR="127.0.0.1:${AETHER_PS_CAROL_PORT:-19932}"
"$CLI" --passphrase-file "$ROOT/bob.pass" listen --dir "$ROOT/bob" --bind "$BOB_ADDR" >"$ROOT/bob.log" 2>&1 &
BOB_PID="$!"
"$CLI" --passphrase-file "$ROOT/carol.pass" listen --dir "$ROOT/carol" --bind "$CAROL_ADDR" >"$ROOT/carol.log" 2>&1 &
CAROL_PID="$!"
sleep 1
kill -0 "$BOB_PID" "$CAROL_PID"

printf 'hello Bob, from my Bob-only persona' |
  cli alice --persona bob-only send-ratchet --dir "$A" --to "$BOB" --peer "$BOB_ADDR"
printf 'hello Carol, from my Carol-only persona' |
  cli alice --persona carol-only send-ratchet --dir "$A" --to "$CAROL" --peer "$CAROL_ADDR"
cli alice --persona bob-only status-ratchet --dir "$A" | grep '0 queued, 1 delivered' >/dev/null
cli alice --persona carol-only status-ratchet --dir "$A" | grep '0 queued, 1 delivered' >/dev/null
cli bob inbox-ratchet --dir "$ROOT/bob" | grep 'Bob-only persona' >/dev/null
cli carol inbox-ratchet --dir "$ROOT/carol" | grep 'Carol-only persona' >/dev/null
# Alice's personas and default do not see each other's contacts.
if cli alice safety-number --dir "$A" --to "$BOB" >/dev/null 2>&1; then echo "FAIL: default persona knows Bob"; exit 1; fi
if cli alice --persona carol-only safety-number --dir "$A" --to "$BOB" >/dev/null 2>&1; then echo "FAIL: carol-only knows Bob"; exit 1; fi

# Neither contact's (decrypted) store knows the other persona ...
if cli bob safety-number --dir "$ROOT/bob" --to "$AC" >/dev/null 2>&1; then echo "FAIL: Bob knows carol-only"; exit 1; fi
if cli carol safety-number --dir "$ROOT/carol" --to "$AB" >/dev/null 2>&1; then echo "FAIL: Carol knows bob-only"; exit 1; fi
cli bob safety-number --dir "$ROOT/bob" --to "$AB" >/dev/null
cli carol safety-number --dir "$ROOT/carol" --to "$AC" >/dev/null
# ... and no other Alice fingerprint is anywhere in their profile files.
for fp in "$AC" "$AD"; do
  if grep -rqF "$fp" "$ROOT/bob" "$ROOT/bob.json"; then echo "FAIL: Bob's profile contains another Alice identity"; exit 1; fi
done
for fp in "$AB" "$AD"; do
  if grep -rqF "$fp" "$ROOT/carol" "$ROOT/carol.json"; then echo "FAIL: Carol's profile contains another Alice identity"; exit 1; fi
done
echo "PASS: two personas in one dir ($AB != $AC) talk to two contacts and are unlinkable by stored keys"
