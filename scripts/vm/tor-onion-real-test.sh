#!/usr/bin/env bash
# Real Tor test: Alice and Bob each behind their own v3 onion service.
set -uo pipefail
cd /opt/aether
B="$(pwd)/target/release/aether-cli"
T=127.0.0.1:9050
ROOT="$(mktemp -d)"; PIDS=()
# strace detaches on kill, so also kill by binary path (leftovers would hold the ports)
pkill -f "$B" 2>/dev/null; sleep 1
trap 'for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; pkill -f "$B" 2>/dev/null; rm -rf "$ROOT"' EXIT
AON="$(cat /var/lib/tor/aether-alice/hostname):7878"
BON="$(cat /var/lib/tor/aether-bob/hostname):7878"
pass=0; fail=0
ok(){ echo "PASS: $*"; pass=$((pass+1)); }
no(){ echo "FAIL: $*"; fail=$((fail+1)); }
for n in alice bob; do printf 'tor test %s\n' "$n" >"$ROOT/$n.pass"; chmod 600 "$ROOT/$n.pass"; done
c(){ local w="$1"; shift; "$B" --passphrase-file "$ROOT/$w.pass" "$@"; }
id_of(){ python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$1"; }
for n in alice bob; do c $n init --dir "$ROOT/$n" >/dev/null; c $n card --dir "$ROOT/$n" --output "$ROOT/$n.json" >/dev/null; done
A="$(id_of "$ROOT/alice.json")"; BO="$(id_of "$ROOT/bob.json")"
c alice add-contact --dir "$ROOT/alice" --file "$ROOT/bob.json" --expect-fingerprint "$BO" >/dev/null
c bob add-contact --dir "$ROOT/bob" --file "$ROOT/alice.json" --expect-fingerprint "$A" >/dev/null
listen(){ "$B" --passphrase-file "$ROOT/$1.pass" listen --dir "$ROOT/$1" --bind "127.0.0.1:$2" >>"$ROOT/$1.log" 2>&1 & LPID=$!; PIDS+=($LPID); }

echo "== Tor status: $(systemctl is-active tor); onions ${AON%%.*}..., ${BON%%.*}..."

# 1. fail closed: .onion without proxy must error before any network I/O
if printf x | c alice send-ratchet --dir "$ROOT/alice" --to "$BO" --peer "$BON" >"$ROOT/fc.log" 2>&1; then no "onion without proxy was accepted"; else grep -q "without a SOCKS5 proxy" "$ROOT/fc.log" && ok "onion without --tor-proxy refused before any I/O" || no "onion refused for wrong reason: $(tail -1 "$ROOT/fc.log")"; fi

# 2. Alice -> Bob over Tor, connect() syscalls traced
listen bob 27878; BPID=$LPID; sleep 1
t0=$(date +%s)
printf 'hello Bob over Tor' | strace -f -qq -e trace=connect -o "$ROOT/strace.txt" \
  "$B" --passphrase-file "$ROOT/alice.pass" --tor-proxy $T send-ratchet --dir "$ROOT/alice" --to "$BO" --peer "$BON" >"$ROOT/s1.log" 2>&1
echo "   send took $(( $(date +%s)-t0 ))s: $(tail -1 "$ROOT/s1.log")"
c alice status-ratchet --dir "$ROOT/alice" | grep -q '0 queued, 1 delivered' && ok "Alice->Bob delivered with signed receipt via onion" || no "Alice->Bob not delivered: $(c alice status-ratchet --dir "$ROOT/alice")"
c bob inbox-ratchet --dir "$ROOT/bob" | grep -q 'hello Bob over Tor' && ok "Bob decrypted message" || no "Bob inbox missing message"
echo "   raw connects:"; grep connect "$ROOT/strace.txt" | sed "s/^/     /" | head -6
INET=$(grep -E 'sa_family=AF_INET' "$ROOT/strace.txt" | grep -oE 'sin_port=htons\([0-9]+\), sin_addr=inet_addr\("[0-9.]+"\)' | sort -u)
echo "   Alice process inet connects: ${INET:-none}"
if [ -n "$INET" ] && ! echo "$INET" | grep -vq 'htons(9050), sin_addr=inet_addr("127.0.0.1")'; then ok "Alice made NO direct connection, only 127.0.0.1:9050 (Tor)"; else no "Alice connected somewhere other than Tor"; fi
grep -q AF_INET6 "$ROOT/strace.txt" && no "IPv6 connect seen" || ok "no IPv6 connects"

# 3. Bob -> Alice reply over Alice's onion
listen alice 17878; sleep 1
printf 'hi Alice, reply via your onion' | c bob --tor-proxy $T send-ratchet --dir "$ROOT/bob" --to "$A" --peer "$AON" >"$ROOT/s2.log" 2>&1
c alice inbox-ratchet --dir "$ROOT/alice" | grep -q 'reply via your onion' && ok "Bob->Alice reply delivered via Alice's onion" || no "reply failed: $(tail -1 "$ROOT/s2.log")"

# 4. offline queue: Bob down, Alice queues; Bob up, flush delivers
kill "$BPID"; wait "$BPID" 2>/dev/null; sleep 1; pgrep -f "listen --dir $ROOT/bob" >/dev/null && no "Bob still running" || echo "   Bob stopped"
printf 'sent while Bob offline' | c alice --tor-proxy $T send-ratchet --dir "$ROOT/alice" --to "$BO" --peer "$BON" >"$ROOT/s3.log" 2>&1
c alice status-ratchet --dir "$ROOT/alice" | grep -q '1 queued' && ok "offline: message queued ($(c alice status-ratchet --dir "$ROOT/alice"))" || no "offline queue: $(c alice status-ratchet --dir "$ROOT/alice") / $(tail -1 "$ROOT/s3.log")"
listen bob 27878; BPID=$LPID; sleep 2
c alice --tor-proxy $T flush-ratchet --dir "$ROOT/alice" --to "$BO" --peer "$BON" >"$ROOT/s4.log" 2>&1
c alice status-ratchet --dir "$ROOT/alice" | grep -q '0 queued, 2 delivered' && ok "flush after Bob returned: delivered" || no "flush: $(c alice status-ratchet --dir "$ROOT/alice") / $(tail -1 "$ROOT/s4.log")"
c bob inbox-ratchet --dir "$ROOT/bob" | grep -q 'sent while Bob offline' && ok "Bob received queued message" || no "Bob missing queued message"

# 5. documented path: add-route .onion + `run` with cover traffic over Tor
kill "$BPID"; wait "$BPID" 2>/dev/null
c alice --tor-proxy $T add-route --dir "$ROOT/alice" --to "$BO" --name onion --transport tcp --address "$BON" >"$ROOT/ar.log" 2>&1 && ok "add-route accepted .onion with proxy" || no "add-route .onion failed: $(tr '\n' ' ' < "$ROOT/ar.log")"
c bob --tor-proxy $T add-route --dir "$ROOT/bob" --to "$A" --name onion --transport tcp --address "$AON" >"$ROOT/ar2.log" 2>&1 || echo "   bob add-route: $(tr '\n' ' ' < "$ROOT/ar2.log")"
if c alice add-route --dir "$ROOT/alice" --to "$BO" --name bad --transport tcp --address "$BON" >/dev/null 2>&1; then no "add-route .onion accepted WITHOUT proxy"; else ok "add-route .onion refused without proxy"; fi
strace -f -qq -e trace=connect -o "$ROOT/bobrun.strace" "$B" --passphrase-file "$ROOT/bob.pass" --tor-proxy $T run --dir "$ROOT/bob" --bind 127.0.0.1:27878 --cover-ms 1500 >"$ROOT/bobrun.log" 2>&1 & BPID=$!; PIDS+=($BPID); sleep 2
printf 'via stored onion route' | c alice --tor-proxy $T send-ratchet --dir "$ROOT/alice" --to "$BO" >"$ROOT/s5.log" 2>&1
# send-ratchet without --peer only queues; flush uses the stored .onion route
c alice --tor-proxy $T flush-ratchet --dir "$ROOT/alice" --to "$BO" >>"$ROOT/s5.log" 2>&1
c bob inbox-ratchet --dir "$ROOT/bob" | grep -q 'via stored onion route' && ok "send via stored add-route onion (Bob under run)" || no "stored-route send: $(tail -1 "$ROOT/s5.log")"
before=$(c alice inbox-ratchet --dir "$ROOT/alice" | wc -l); sleep 20
after=$(c alice inbox-ratchet --dir "$ROOT/alice" | wc -l)
NTOR=$(grep -c 'htons(9050)' "$ROOT/bobrun.strace"); NOTHER=$(grep 'sa_family=AF_INET' "$ROOT/bobrun.strace" | grep -vc 'htons(9050), sin_addr=inet_addr("127.0.0.1")')
echo "   Bob (run --cover-ms 1500) in ~20 s: $NTOR connects to Tor, $NOTHER other inet connects"
[ "$NTOR" -ge 5 ] && [ "$NOTHER" -eq 0 ] && ok "cover traffic flows only through Tor ($NTOR streams in ~20 s)" || no "cover: tor=$NTOR other=$NOTHER"
[ "$before" = "$after" ] && ok "cover frames over Tor stored nothing in Alice's inbox" || no "Alice inbox changed under cover traffic"
# NOTE: both peers share one VM and one Tor daemon: this is a functional test of
# the Tor path, not an anonymity measurement. IP hiding evidence = the strace check.

# 6. legacy v1 refused without --allow-legacy-v1
if printf x | c alice send --dir "$ROOT/alice" --to "$BO" --peer 127.0.0.1:27878 >"$ROOT/v1.log" 2>&1; then no "v1 send accepted without flag"; else ok "v1 refused: $(tail -1 "$ROOT/v1.log" | cut -c1-100)"; fi

echo "== RESULT: $pass passed, $fail failed"
