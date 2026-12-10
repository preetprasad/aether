#!/usr/bin/env bash
# Three-machine mesh test: macOS host + Linux VM + Windows VM (Parallels).
# Every device pins the other two by fingerprint, exchanges signed prekeys,
# listens, and sends one ratcheted message to each other device over direct
# Noise TCP (IPv6 on the Parallels switch). No relay, no server.
# Usage:
#   LINUX_VM=<uuid> LINUX_CLI=/opt/aether/target/release/aether-cli \
#   WIN_VM=<uuid> WIN_CLI='C:\aether\src\target\release\aether-cli.exe' \
#   MAC_ADDR='[fdb2:2c26:f4e4::1]:19801' LINUX_ADDR='[<v6>]:19802' WIN_ADDR='[<v6>]:19803' \
#   bash examples/three-way-parallels.sh
set -euo pipefail
cd "$(dirname "$0")/.."
PEERS=(${PEERS:-mac linux win})
N=$(( ${#PEERS[@]} - 1 ))
: "${LINUX_VM:?}" "${LINUX_CLI:?}" "${MAC_ADDR:?}" "${LINUX_ADDR:?}"
MAC_CLI="$(pwd)/target/release/aether-cli"
[[ -x "$MAC_CLI" ]] || cargo build --release -p aether-cli
LOCAL="$(mktemp -d)"
LR=/root/aether-3way
WR='C:\aether\3way'
MAC_PID=""

lx() { prlctl exec "$LINUX_VM" "$1"; }
wx() { prlctl exec "$WIN_VM" --current-user powershell -NoProfile -EncodedCommand \
        "$(printf '$ErrorActionPreference="Continue"; %s' "$1" | iconv -t UTF-16LE | base64)" | tr -d '\r'; }

# path <peer> <file>: the file's path on that peer
path() { case $1 in mac) echo "$LOCAL/$2";; linux) echo "$LR/$2";; win) echo "$WR\\$2";; esac; }
addr() { case $1 in mac) echo "$MAC_ADDR";; linux) echo "$LINUX_ADDR";; win) echo "$WIN_ADDR";; esac; }
# cli <peer> args...: run aether-cli as that peer's device
cli() {
  local p=$1; shift
  case $p in
    mac) "$MAC_CLI" --passphrase-file "$LOCAL/pass" "$@";;
    linux) lx "$LINUX_CLI --passphrase-file $LR/pass $(printf "'%s' " "$@")";;
    win) wx "& '$WIN_CLI' --passphrase-file '$WR\\pass' $(printf "'%s' " "$@")";;
  esac
}
# copy <from> <file> <to>: move a PUBLIC file (card/prekey) between devices
copy() {
  local b64
  case $1 in
    mac) b64=$(base64 < "$LOCAL/$2" | tr -d '\n');;
    linux) b64=$(lx "base64 -w0 $LR/$2");;
    win) b64=$(wx "[Convert]::ToBase64String([IO.File]::ReadAllBytes('$WR\\$2'))");;
  esac
  case $3 in
    mac) printf '%s' "$b64" | base64 -d > "$LOCAL/$2";;
    linux) lx "echo $b64 | base64 -d > $LR/$2";;
    win) wx "[IO.File]::WriteAllBytes('$WR\\$2', [Convert]::FromBase64String('$b64'))";;
  esac
}
send() { # send <from> <to-id> <text>
  case $1 in
    mac) printf '%s' "$3" | cli mac send-ratchet --dir "$(path mac dev)" --to "$2";;
    linux) lx "printf '%s' '$3' | $LINUX_CLI --passphrase-file $LR/pass send-ratchet --dir $LR/dev --to $2";;
    win) wx "'$3' | & '$WIN_CLI' --passphrase-file '$WR\\pass' send-ratchet --dir '$WR\\dev' --to $2";;
  esac
}
listen() {
  local port="${2##*:}"
  case $1 in
    mac) "$MAC_CLI" --passphrase-file "$LOCAL/pass" listen --dir "$LOCAL/dev" --bind "[::]:$port" > "$LOCAL/listen.log" 2>&1 & MAC_PID=$!;;
    linux) lx "(setsid nohup $LINUX_CLI --passphrase-file $LR/pass listen --dir $LR/dev --bind '[::]:$port' > $LR/listen.log 2>&1 < /dev/null &)";;
    win) wx "\$c='cmd.exe /c \"\"$WIN_CLI\" --passphrase-file \"$WR\\pass\" listen --dir \"$WR\\dev\" --bind [::]:$port > \"$WR\\listen.log\" 2>&1\"'; Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine=\$c} | Select -Expand ReturnValue";;
  esac
}
stop_all() {
  [[ -z "$MAC_PID" ]] || { kill "$MAC_PID" 2>/dev/null; wait "$MAC_PID" 2>/dev/null; MAC_PID=""; } || true
  lx "pkill -f '[a]ether-cli .*$LR'; true" > /dev/null 2>&1 || true
  [[ -z "${WIN_VM:-}" ]] || wx "Get-Process aether-cli -EA SilentlyContinue | Stop-Process -Force" > /dev/null 2>&1 || true
}
cleanup() {
  stop_all
  lx "rm -rf $LR" > /dev/null 2>&1 || true
  [[ -z "${WIN_VM:-}" ]] || wx "Remove-Item -Recurse -Force '$WR' -EA SilentlyContinue" > /dev/null 2>&1 || true
  rm -rf "$LOCAL"
}
trap cleanup EXIT
id_of() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$1"; }

echo "== fresh random fixture passphrases, identities"
head -c 24 /dev/urandom | base64 > "$LOCAL/pass"; chmod 600 "$LOCAL/pass"
lx "rm -rf $LR; mkdir -p $LR && chmod 700 $LR && head -c 24 /dev/urandom | base64 > $LR/pass && chmod 600 $LR/pass"
[[ " ${PEERS[*]} " != *" win "* ]] || wx "Remove-Item -Recurse -Force '$WR' -EA SilentlyContinue; New-Item -ItemType Directory '$WR' | Out-Null; [Convert]::ToBase64String((1..24|%{Get-Random -Max 256})) | Set-Content -NoNewline '$WR\\pass'"
idof() { eval echo "\$ID_$1"; }
for p in "${PEERS[@]}"; do
  cli $p init --dir "$(path $p dev)" > /dev/null
  cli $p card --dir "$(path $p dev)" --output "$(path $p $p-card.json)" > /dev/null
  [[ $p == mac ]] || copy $p $p-card.json mac
  eval "ID_$p=$(id_of "$LOCAL/$p-card.json")"
  echo "$p $(idof $p)"
done

echo "== pin every other device by fingerprint; give each a fresh signed prekey bundle; set routes"
for p in "${PEERS[@]}"; do
  for q in "${PEERS[@]}"; do
    [[ $p == "$q" ]] && continue
    # One-time keys are single-use. prekey-export reuses the current bundle until
    # it is consumed, so --rotate gives each recipient its own one-time key.
    cli $q prekey-export --rotate --dir "$(path $q dev)" --output "$(path $q $q-prekey-for-$p.json)" > /dev/null
    copy $q $q-card.json $p; copy $q $q-prekey-for-$p.json $p
    cli $p add-contact --dir "$(path $p dev)" --file "$(path $p $q-card.json)" --expect-fingerprint "$(idof $q)" > /dev/null
    cli $p prekey-import --dir "$(path $p dev)" --file "$(path $p $q-prekey-for-$p.json)" > /dev/null
    cli $p set-peer --dir "$(path $p dev)" --to "$(idof $q)" --address "$(addr $q)" > /dev/null
  done
done

echo "== everyone listens; each device sends to the other two"
for p in "${PEERS[@]}"; do listen $p "$(addr $p)"; done
sleep 3
for p in "${PEERS[@]}"; do
  for q in "${PEERS[@]}"; do
    [[ $p == "$q" ]] && continue
    send $p "$(idof $q)" "three-way: $p to $q" > /dev/null
    cli $p flush-ratchet --dir "$(path $p dev)" --to "$(idof $q)"
  done
done
sleep 1
stop_all

echo "== verify: $N delivered with signed receipts and $N received per device"
fail=0
for p in "${PEERS[@]}"; do
  s=$(cli $p status-ratchet --dir "$(path $p dev)"); echo "$p: $s"
  [[ "$s" == *"0 queued, $N delivered, $N received"* ]] || fail=1
  inbox=$(cli $p inbox-ratchet --dir "$(path $p dev)")
  for q in "${PEERS[@]}"; do
    [[ $p == "$q" ]] && continue
    grep -q "three-way: $q to $p" <<< "$inbox" || { echo "MISSING $q -> $p"; fail=1; }
  done
done
if [[ $fail != 0 ]]; then
  echo "-- listener logs"; cat "$LOCAL/listen.log" 2>/dev/null | tail -5 | sed 's/^/mac: /'
  lx "tail -5 $LR/listen.log" 2>/dev/null | sed 's/^/linux: /'
  [[ -z "${WIN_VM:-}" ]] || wx "Get-Content '$WR\\listen.log' -Tail 5" 2>/dev/null | sed 's/^/win: /'
fi
[[ $fail == 0 ]] && echo "PASS: ${PEERS[*]} exchanged all $(( ${#PEERS[@]} * N )) messages directly." || { echo FAIL; exit 1; }
