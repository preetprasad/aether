#!/usr/bin/env bash
# Signed onion hint in the contact card: stored as a tcp route only with
# --tor-proxy, ignored otherwise, and a tampered hint fails verification.
# Loopback only; nothing is dialed (the proxy address is never contacted).
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT
cargo build -q -p aether-cli
CLI="$(pwd)/target/debug/aether-cli"
for n in alice bob; do
  printf 'onion hint demo passphrase %s\n' "$n" >"$ROOT/$n.pass"; chmod 600 "$ROOT/$n.pass"
done
cli() { local who="$1"; shift; "$CLI" --passphrase-file "$ROOT/$who.pass" "$@"; }
# TEST FIXTURE: syntactically valid v3 onion (not a real service).
ONION="$(python3 -c 'print("a"*55+"d")').onion:7878"
OTHER="$(python3 -c 'print("b"+"a"*54+"d")').onion:7878"
PROXY=127.0.0.1:9

cli alice init --dir "$ROOT/alice" >/dev/null
cli bob init --dir "$ROOT/bob" >/dev/null
BOB="$(cli bob card --dir "$ROOT/bob" | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])')"
cli bob card --dir "$ROOT/bob" --onion "$ONION" --output "$ROOT/bob-onion.json" >/dev/null
cli bob card --dir "$ROOT/bob" --output "$ROOT/bob-plain.json" >/dev/null
if cli bob card --dir "$ROOT/bob" --onion example.com:80 >/dev/null 2>&1; then
  echo "FAIL: non-onion hint accepted"; exit 1
fi

# Tampered hint: signature must fail.
python3 - "$ROOT/bob-onion.json" "$ROOT/bob-tampered.json" "$OTHER" <<'PY'
import json,sys
c=json.load(open(sys.argv[1])); c["hints"]=[sys.argv[3]]
json.dump(c,open(sys.argv[2],"w"))
PY
if cli alice add-contact --dir "$ROOT/alice" --file "$ROOT/bob-tampered.json" --expect-fingerprint "$BOB" >/dev/null 2>&1; then
  echo "FAIL: tampered onion hint verified"; exit 1
fi

# No Tor proxy: contact pinned, hint ignored, no route.
cli alice add-contact --dir "$ROOT/alice" --file "$ROOT/bob-onion.json" --expect-fingerprint "$BOB" | grep 'Ignored signed onion hint' >/dev/null
if cli alice routes --dir "$ROOT/alice" --to "$BOB" | grep -q onion; then
  echo "FAIL: onion route stored without --tor-proxy"; exit 1
fi
# Tor proxy configured: hint becomes a tcp route (same card, idempotent re-pin).
cli alice --tor-proxy "$PROXY" add-contact --dir "$ROOT/alice" --file "$ROOT/bob-onion.json" --expect-fingerprint "$BOB" | grep 'Stored signed onion hint' >/dev/null
cli alice routes --dir "$ROOT/alice" --to "$BOB" | grep -F "$ONION" >/dev/null
# Old-format (hint-free) card still imports.
cli alice init --dir "$ROOT/alice2" >/dev/null
cli alice add-contact --dir "$ROOT/alice2" --file "$ROOT/bob-plain.json" --expect-fingerprint "$BOB"
echo "PASS: onion hint signed, tamper rejected, route stored only with --tor-proxy, old cards unchanged"
