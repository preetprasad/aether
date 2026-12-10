#!/usr/bin/env bash
# Expected fingerprint must be supplied independently. This test controls
# both local identities, so it reads fixture IDs directly, unlike real usage.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT
cargo build -p aether-cli
CLI="$(pwd)/target/debug/aether-cli"
printf 'contact verify alice local test passphrase\n' > "$ROOT/alice.pass"
printf 'contact verify bob local test passphrase\n' > "$ROOT/bob.pass"
chmod 600 "$ROOT/alice.pass" "$ROOT/bob.pass"
alice() { "$CLI" --passphrase-file "$ROOT/alice.pass" "$@"; }
bob() { "$CLI" --passphrase-file "$ROOT/bob.pass" "$@"; }
alice init --dir "$ROOT/alice"
bob init --dir "$ROOT/bob"
alice card --dir "$ROOT/alice" --output "$ROOT/alice.json"
bob card --dir "$ROOT/bob" --output "$ROOT/bob.json"
BOB_ID="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$ROOT/bob.json")"
ALICE_ID="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$ROOT/alice.json")"
# A missing confirmation must be rejected by CLI argument parsing.
if alice add-contact --dir "$ROOT/alice" --file "$ROOT/bob.json" >/dev/null 2>&1; then
  echo 'FAIL: accepted contact without an expected fingerprint' >&2; exit 1
fi
if alice add-contact --dir "$ROOT/alice" --file "$ROOT/bob.json" --expect-fingerprint "$(printf '%064d' 0)" >/dev/null 2>&1; then
  echo 'FAIL: accepted incorrect fingerprint' >&2; exit 1
fi
# Contacts live in the encrypted database (3.3), so ask the CLI, not the filesystem.
if alice safety-number --dir "$ROOT/alice" --to "$BOB_ID" >/dev/null 2>&1; then
  echo 'FAIL: failed verification still persisted the contact' >&2; exit 1
fi
# Self-import must fail, even with correctly supplied fingerprint.
if alice add-contact --dir "$ROOT/alice" --file "$ROOT/alice.json" --expect-fingerprint "$ALICE_ID" >/dev/null 2>&1; then
  echo 'FAIL: accepted own identity as a contact' >&2; exit 1
fi
alice add-contact --dir "$ROOT/alice" --file "$ROOT/bob.json" --expect-fingerprint "$BOB_ID"
alice add-contact --dir "$ROOT/alice" --file "$ROOT/bob.json" --expect-fingerprint "$BOB_ID"
alice safety-number --dir "$ROOT/alice" --to "$BOB_ID" >/dev/null
test ! -e "$ROOT/alice/contacts"
echo 'MVP 2.1 fingerprint pinning gate: missing, mismatched, self -> rejected; matching -> accepted.'
