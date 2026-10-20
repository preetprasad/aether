#!/usr/bin/env bash
# Runs a local end-to-end Alice/Bob exchange; needs cargo on PATH.
set -euo pipefail
cd "$(dirname "$0")/.."
PORT="${AETHER_DEMO_PORT:-17878}"
ROOT="$(mktemp -d)"
RELAY_PID=""
cleanup() {
  if [[ -n "$RELAY_PID" ]]; then kill "$RELAY_PID" 2>/dev/null || true; fi
  rm -rf "$ROOT"
}
trap cleanup EXIT

cargo build --workspace
cargo run --quiet -p aether-relay -- --listen "127.0.0.1:$PORT" >"$ROOT/relay.log" 2>&1 &
RELAY_PID="$!"
sleep 1

ALICE="$ROOT/alice"
BOB="$ROOT/bob"
cargo run --quiet -p aether-cli -- init --dir "$ALICE"
cargo run --quiet -p aether-cli -- init --dir "$BOB"
cargo run --quiet -p aether-cli -- card --dir "$ALICE" --output "$ROOT/alice-card.json"
cargo run --quiet -p aether-cli -- card --dir "$BOB" --output "$ROOT/bob-card.json"
cargo run --quiet -p aether-cli -- add-contact --dir "$ALICE" --file "$ROOT/bob-card.json"
cargo run --quiet -p aether-cli -- add-contact --dir "$BOB" --file "$ROOT/alice-card.json"
BOB_ID="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$ROOT/bob-card.json")"

printf '\n[1] Alice sends an encrypted message; Bob is not connected.\n'
cargo run --quiet -p aether-cli -- send --dir "$ALICE" --to "$BOB_ID" --text "Hello from the Aether Rust MVP" --relay "127.0.0.1:$PORT"
printf '\n[2] Bob connects to retrieve and decrypt it.\n'
cargo run --quiet -p aether-cli -- inbox --dir "$BOB" --relay "127.0.0.1:$PORT"
printf '\n[3] Polling again should report no pending messages.\n'
cargo run --quiet -p aether-cli -- inbox --dir "$BOB" --relay "127.0.0.1:$PORT"
