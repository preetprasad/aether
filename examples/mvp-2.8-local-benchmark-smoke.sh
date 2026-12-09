#!/usr/bin/env bash
# Opt-in real authenticated peer RTT benchmark over localhost. No hosted service.
# Requires a working Cargo/Rust installation; source checks alone cannot execute this.
set -euo pipefail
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
printf 'benchmark Alice local fixture password\n' > "$ROOT/alice.pass"
printf 'benchmark Bob local fixture password\n' > "$ROOT/bob.pass"
chmod 600 "$ROOT/alice.pass" "$ROOT/bob.pass"
alice() { "$CLI" --passphrase-file "$ROOT/alice.pass" "$@"; }
bob() { "$CLI" --passphrase-file "$ROOT/bob.pass" "$@"; }
alice init --dir "$ROOT/alice"
bob init --dir "$ROOT/bob"
alice card --dir "$ROOT/alice" --output "$ROOT/alice.json"
bob card --dir "$ROOT/bob" --output "$ROOT/bob.json"
BOB_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$ROOT/bob.json")"
ALICE_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$ROOT/alice.json")"
# Locally generated fixture IDs are trusted by this test only. Human contact
# enrolment MUST verify fingerprints using a separate trusted channel.
alice add-contact --dir "$ROOT/alice" --file "$ROOT/bob.json" --expect-fingerprint "$BOB_ID"
bob add-contact --dir "$ROOT/bob" --file "$ROOT/alice.json" --expect-fingerprint "$ALICE_ID"
BOB_ADDR="127.0.0.1:${AETHER_28_BOB_PORT:-19898}"
"$CLI" --passphrase-file "$ROOT/bob.pass" listen --dir "$ROOT/bob" --bind "$BOB_ADDR" > "$ROOT/bob.log" 2>&1 &
BOB_PID="$!"
sleep 1
kill -0 "$BOB_PID"
alice bench-peer --dir "$ROOT/alice" --to "$BOB_ID" --peer "$BOB_ADDR" --samples 5 --json > "$ROOT/live.json"
python3 - "$ROOT/live.json" "$BOB_ID" "$BOB_ADDR" <<'PY'
import json, pathlib, sys
raw=pathlib.Path(sys.argv[1]).read_text()
data=json.loads(raw)
assert data['schema']=='aether.bench.authenticated-probe.v1'
assert data['metric']=='tcp_connect_and_signed_challenge_rtt'
assert (data['requested'],data['succeeded'],data['failed'])==(5,5,0),data
assert all(isinstance(data[k],int) and data[k]>=0 for k in ('min_us','p50_us','p95_us','p99_us','max_us'))
assert data['min_us']<=data['p50_us']<=data['p95_us']<=data['p99_us']<=data['max_us']
assert sys.argv[2] not in raw and sys.argv[3] not in raw, 'benchmark leaked peer identity/endpoint'
print('PASS: 5 authenticated local probes with valid monotonic percentile ordering; no peer identity or address in report')
PY
kill "$BOB_PID" 2>/dev/null || true
wait "$BOB_PID" 2>/dev/null || true
BOB_PID=""
alice bench-peer --dir "$ROOT/alice" --to "$BOB_ID" --peer "$BOB_ADDR" --samples 2 --json > "$ROOT/offline.json"
python3 - "$ROOT/offline.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert (r['requested'],r['succeeded'],r['failed'])==(2,0,2),r
assert r['p50_us'] is None and r['p99_us'] is None
print('PASS: offline peer failures counted; no fabricated latency percentile')
PY
