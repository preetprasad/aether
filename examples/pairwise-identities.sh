#!/usr/bin/env bash
# Unlinkable per-contact identities: Alice keeps ONE profile PER contact.
# Each profile is an independent identity (own keys, own DB, own port), so
# Bob and Carol cannot correlate "Alice" by fingerprint or contact-card key.
# No central server; all traffic is loopback. Fixtures are deleted on exit.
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
cargo build -p aether-cli
CLI="$(pwd)/target/debug/aether-cli"
for n in alice-bob alice-carol bob carol; do
  printf 'pairwise demo passphrase for %s\n' "$n" >"$ROOT/$n.pass"
  chmod 600 "$ROOT/$n.pass"
done
cli() { local who="$1"; shift; "$CLI" --passphrase-file "$ROOT/$who.pass" "$@"; }
id_of() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$1"; }

for n in alice-bob alice-carol bob carol; do
  cli "$n" init --dir "$ROOT/$n" >/dev/null
  cli "$n" card --dir "$ROOT/$n" --output "$ROOT/$n.json" >/dev/null
done
AB="$(id_of "$ROOT/alice-bob.json")"
AC="$(id_of "$ROOT/alice-carol.json")"
BOB="$(id_of "$ROOT/bob.json")"
CAROL="$(id_of "$ROOT/carol.json")"
[[ "$AB" != "$AC" ]] || { echo "FAIL: Alice's two identities are identical"; exit 1; }

cli alice-bob add-contact --dir "$ROOT/alice-bob" --file "$ROOT/bob.json" --expect-fingerprint "$BOB"
cli bob add-contact --dir "$ROOT/bob" --file "$ROOT/alice-bob.json" --expect-fingerprint "$AB"
cli alice-carol add-contact --dir "$ROOT/alice-carol" --file "$ROOT/carol.json" --expect-fingerprint "$CAROL"
cli carol add-contact --dir "$ROOT/carol" --file "$ROOT/alice-carol.json" --expect-fingerprint "$AC"

BOB_ADDR="127.0.0.1:${AETHER_PW_BOB_PORT:-19921}"
CAROL_ADDR="127.0.0.1:${AETHER_PW_CAROL_PORT:-19922}"
"$CLI" --passphrase-file "$ROOT/bob.pass" listen --dir "$ROOT/bob" --bind "$BOB_ADDR" >"$ROOT/bob.log" 2>&1 &
BOB_PID="$!"
"$CLI" --passphrase-file "$ROOT/carol.pass" listen --dir "$ROOT/carol" --bind "$CAROL_ADDR" >"$ROOT/carol.log" 2>&1 &
CAROL_PID="$!"
sleep 1
kill -0 "$BOB_PID" "$CAROL_PID"

printf 'hello Bob, from my Bob-only identity' |
  cli alice-bob send-ratchet --dir "$ROOT/alice-bob" --to "$BOB" --peer "$BOB_ADDR"
printf 'hello Carol, from my Carol-only identity' |
  cli alice-carol send-ratchet --dir "$ROOT/alice-carol" --to "$CAROL" --peer "$CAROL_ADDR"
cli alice-bob status-ratchet --dir "$ROOT/alice-bob" | grep '0 queued, 1 delivered' >/dev/null
cli alice-carol status-ratchet --dir "$ROOT/alice-carol" | grep '0 queued, 1 delivered' >/dev/null
cli bob inbox-ratchet --dir "$ROOT/bob" | grep 'Bob-only identity' >/dev/null
cli carol inbox-ratchet --dir "$ROOT/carol" | grep 'Carol-only identity' >/dev/null

# Neither contact's (decrypted) store knows the other Alice identity ...
if cli bob safety-number --dir "$ROOT/bob" --to "$AC" >/dev/null 2>&1; then
  echo "FAIL: Bob knows Alice-for-Carol"; exit 1
fi
if cli carol safety-number --dir "$ROOT/carol" --to "$AB" >/dev/null 2>&1; then
  echo "FAIL: Carol knows Alice-for-Bob"; exit 1
fi
cli bob safety-number --dir "$ROOT/bob" --to "$AB" >/dev/null
cli carol safety-number --dir "$ROOT/carol" --to "$AC" >/dev/null
# ... and the other Alice fingerprint is nowhere in their profile files either.
if grep -rqF "$AC" "$ROOT/bob" "$ROOT/bob.json"; then
  echo "FAIL: Bob's profile contains Alice-for-Carol"; exit 1
fi
if grep -rqF "$AB" "$ROOT/carol" "$ROOT/carol.json"; then
  echo "FAIL: Carol's profile contains Alice-for-Bob"; exit 1
fi
echo "PASS: pairwise identities differ ($AB != $AC) and are unlinkable by stored keys"
