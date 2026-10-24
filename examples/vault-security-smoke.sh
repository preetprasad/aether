#!/usr/bin/env bash
# Validate command-line encrypted identity lifecycle on this device.
# Uses test-only passphrase files, not a cloud service.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT

cargo build -p aether-cli
CLI="$(pwd)/target/debug/aether-cli"
printf '%s\n' 'a long random demo passphrase for the vault' >"$ROOT/correct.pass"
printf '%s\n' 'completely different wrong test passphrase' >"$ROOT/wrong.pass"
chmod 600 "$ROOT/correct.pass" "$ROOT/wrong.pass"

"$CLI" --passphrase-file "$ROOT/correct.pass" init --dir "$ROOT/alice"
[[ -f "$ROOT/alice/identity.vault" ]]
[[ ! -e "$ROOT/alice/identity.json" ]]

"$CLI" --passphrase-file "$ROOT/correct.pass" card --dir "$ROOT/alice" \
  --output "$ROOT/card-before.json"
"$CLI" --passphrase-file "$ROOT/correct.pass" card --dir "$ROOT/alice" \
  --output "$ROOT/card-after.json"
cmp "$ROOT/card-before.json" "$ROOT/card-after.json"

if "$CLI" --passphrase-file "$ROOT/wrong.pass" status --dir "$ROOT/alice" >"$ROOT/should-fail.log" 2>&1; then
  printf 'ERROR: incorrect passphrase unexpectedly unlocked the device\n' >&2
  exit 1
fi

if grep -q 'signing_secret\|encryption_secret' "$ROOT/alice/identity.vault"; then
  printf 'ERROR: plaintext private key field name leaked into identity vault\n' >&2
  exit 1
fi

printf 'PASS: encrypted identity vault, stable public card, rejected incorrect passphrase, no plaintext keys.\n'
