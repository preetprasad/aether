#!/usr/bin/env bash
# Real local-only benchmark: one message atomically queued, then exactly one
# Noise TCP delivery with signed receipt; tests failure and no-pending paths.
# Fixture credentials and generated key material are deleted on exit.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(mktemp -d)"
BOB_PID=""
cleanup() {
  if [[ -n "$BOB_PID" ]]; then
    kill "$BOB_PID" 2>/dev/null || true
    wait "$BOB_PID" 2>/dev/null || true
  fi
  rm -rf "$ROOT"
}
trap cleanup EXIT
cargo build -p aether-cli
CLI="$(pwd)/target/debug/aether-cli"
printf 'Alice disposable benchmark profile\n' > "$ROOT/alice.pass"
printf 'Bob disposable benchmark profile\n' > "$ROOT/bob.pass"
chmod 600 "$ROOT/alice.pass" "$ROOT/bob.pass"
alice() { "$CLI" --passphrase-file "$ROOT/alice.pass" "$@"; }
bob() { "$CLI" --passphrase-file "$ROOT/bob.pass" "$@"; }
alice init --dir "$ROOT/alice"
bob init --dir "$ROOT/bob"
alice card --dir "$ROOT/alice" --output "$ROOT/alice-card.json"
bob card --dir "$ROOT/bob" --output "$ROOT/bob-card.json"
read -r ALICE_ID BOB_ID < <(python3 - "$ROOT/alice-card.json" "$ROOT/bob-card.json" <<'PY'
import sys,json
print(*(json.load(open(x))['id'] for x in sys.argv[1:]))
PY
)
# These are freshly generated local fixture IDs. Real contact pinning must
# independently confirm the remote person's fingerprint.
alice add-contact --dir "$ROOT/alice" --file "$ROOT/bob-card.json" --expect-fingerprint "$BOB_ID"
bob add-contact --dir "$ROOT/bob" --file "$ROOT/alice-card.json" --expect-fingerprint "$ALICE_ID"
alice prekey-export --dir "$ROOT/alice" --output "$ROOT/alice-prekey.json"
bob prekey-export --dir "$ROOT/bob" --output "$ROOT/bob-prekey.json"
alice prekey-import --dir "$ROOT/alice" --file "$ROOT/bob-prekey.json"
bob prekey-import --dir "$ROOT/bob" --file "$ROOT/alice-prekey.json"

printf '2.9 queue trace fixture - only saved on two participating devices\n' |
  alice bench-queue --dir "$ROOT/alice" --to "$BOB_ID" > "$ROOT/queue.json"
python3 - "$ROOT/queue.json" "$ALICE_ID" "$BOB_ID" <<'PY'
import json,sys,pathlib
raw=pathlib.Path(sys.argv[1]).read_text(); r=json.loads(raw)
assert (r['schema'],r['metric'])==('aether.bench.queue.v1','olm_encrypt_and_local_sqlcipher_queue')
for key in ('preparation_us','olm_encrypt_us','local_commit_us','total_us'):
    assert isinstance(r[key],int) and r[key]>=0, (key,r)
assert r['total_us']>=r['olm_encrypt_us']+r['local_commit_us']
assert all(secret not in raw for secret in sys.argv[2:]), 'queue trace leaks identity'
assert 'queue trace fixture' not in raw and '127.0.0.1' not in raw
print('PASS: real local queue report contains only phase durations')
PY
alice status-ratchet --dir "$ROOT/alice" | grep '1 queued, 0 delivered' > /dev/null

BOB_ADDR="127.0.0.1:${AETHER_29_BOB_PORT:-19899}"
"$CLI" --passphrase-file "$ROOT/bob.pass" listen --dir "$ROOT/bob" --bind "$BOB_ADDR" > "$ROOT/bob.log" 2>&1 &
BOB_PID="$!"
sleep 1
kill -0 "$BOB_PID"
alice bench-delivery --dir "$ROOT/alice" --to "$BOB_ID" --peer "$BOB_ADDR" > "$ROOT/delivery.json"
python3 - "$ROOT/delivery.json" "$ALICE_ID" "$BOB_ID" "$BOB_ADDR" <<'PY'
import json,sys,pathlib
raw=pathlib.Path(sys.argv[1]).read_text(); r=json.loads(raw)
assert (r['schema'],r['outcome']) == ('aether.bench.delivery.v1','delivered'),r
fields=('tcp_connect_us','noise_handshake_us','send_and_receipt_wait_us',
        'receipt_verification_us','local_receipt_commit_us')
for field in fields:
    assert isinstance(r[field],int) and r[field]>=0, (field,r)
assert isinstance(r['total_active_us'],int) and r['total_active_us']>=sum(r[x] for x in fields)
assert all(secret not in raw for secret in sys.argv[2:]),'delivery trace leaks peer identity/address'
assert 'queue trace fixture' not in raw
print('PASS: real Noise TCP delivery and signed ACK produced a phase trace')
PY
alice status-ratchet --dir "$ROOT/alice" | grep '0 queued, 1 delivered' > /dev/null
bob status-ratchet --dir "$ROOT/bob" | grep '0 queued, 0 delivered, 1 received' > /dev/null
bob inbox-ratchet --dir "$ROOT/bob" | grep '2.9 queue trace fixture' > /dev/null

alice bench-delivery --dir "$ROOT/alice" --to "$BOB_ID" --peer "$BOB_ADDR" > "$ROOT/empty.json"
python3 - "$ROOT/empty.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1])); assert r['outcome']=='no_pending',r
assert r['total_active_us'] is None and r['noise_handshake_us'] is None,r
print('PASS: empty queue is not misreported as zero-latency successful delivery')
PY

printf 'Second message is retained if the peer goes offline\n' |
  alice bench-queue --dir "$ROOT/alice" --to "$BOB_ID" > /dev/null
kill "$BOB_PID" 2>/dev/null || true
wait "$BOB_PID" 2>/dev/null || true
BOB_PID=""
alice bench-delivery --dir "$ROOT/alice" --to "$BOB_ID" --peer "$BOB_ADDR" > "$ROOT/failure.json"
python3 - "$ROOT/failure.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1])); assert r['outcome']=='failed',r
assert isinstance(r['total_active_us'],int),r
assert all(r[k] is None for k in ('tcp_connect_us','noise_handshake_us',
  'send_and_receipt_wait_us','receipt_verification_us','local_receipt_commit_us')),r
print('PASS: disconnected peer counts as failure, no fabricated successful phases')
PY
alice status-ratchet --dir "$ROOT/alice" | grep '1 queued, 1 delivered' > /dev/null
echo 'MVP 2.9 local-only queue/encryption/delivery trace smoke PASS'
