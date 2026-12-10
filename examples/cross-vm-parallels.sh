#!/usr/bin/env bash
# Two-machine test: Alice on this Mac, Bob in a Parallels VM (Linux or Windows).
# Real network path over the Parallels virtual switch; no relay, no server.
# Usage:
#   VM=<uuid> REMOTE_OS=linux|windows REMOTE_CLI=<path to aether-cli in VM> \
#   BOB_ADDR='[<vm ipv6>]:19899' ALICE_ADDR='[<mac ipv6>]:19898' \
#   bash examples/cross-vm-parallels.sh
# Fixture passphrases are random and deleted on exit on both machines.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${VM:?Parallels VM uuid}" "${BOB_ADDR:?}" "${ALICE_ADDR:?}" "${REMOTE_CLI:?}"
REMOTE_OS="${REMOTE_OS:-linux}"
CLI="$(pwd)/target/release/aether-cli"
[[ -x "$CLI" ]] || cargo build --release -p aether-cli
ROOT="$(mktemp -d)"
ALICE_PID=""
BOB_PORT="${BOB_ADDR##*:}"

if [[ "$REMOTE_OS" == windows ]]; then
  R='C:\aether\xvm'
  # PowerShell via -EncodedCommand avoids cmd.exe quoting.
  rx() { prlctl exec "$VM" --current-user powershell -NoProfile -EncodedCommand \
           "$(printf '$ErrorActionPreference="Continue"; %s' "$1" | iconv -t UTF-16LE | base64)" | tr -d '\r'; }
  rcli() { rx "& '$REMOTE_CLI' --passphrase-file '$R\\bob.pass' $*"; }
  r_reset() { rx "Remove-Item -Recurse -Force '$R' -EA SilentlyContinue; New-Item -ItemType Directory '$R' | Out-Null; [Convert]::ToBase64String((1..24|%{Get-Random -Max 256})) | Set-Content -NoNewline '$R\\bob.pass'"; }
  put() { rx "[IO.File]::WriteAllBytes('$R\\$2', [Convert]::FromBase64String('$(base64 < "$1" | tr -d '\n')'))"; }
  get() { rx "Get-Content -Raw '$R\\$1'" > "$ROOT/$2"; }
  r_stdin_send() { rx "Get-Content -Raw '$R\\$1' | & '$REMOTE_CLI' --passphrase-file '$R\\bob.pass' send-ratchet --dir '$R\\bob' --to $2"; }
  r_listen() { rx "\$c='cmd.exe /c \"\"$REMOTE_CLI\" --passphrase-file \"$R\\bob.pass\" listen --dir \"$R\\bob\" --bind [::]:$BOB_PORT > \"$R\\bob.log\" 2>&1\"'; Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine=\$c} | Out-Null"; }
  r_stop() { rx "Get-Process aether-cli -EA SilentlyContinue | Stop-Process -Force"; }
  r_cleanup() { r_stop; rx "Remove-Item -Recurse -Force '$R' -EA SilentlyContinue"; }
  r_name() { rx '[Environment]::OSVersion.VersionString + " " + $env:PROCESSOR_ARCHITECTURE'; }
  P() { printf '%s\\%s' "$R" "$1"; }
else
  R=/root/aether-xvm
  rx() { prlctl exec "$VM" "$1"; }
  rcli() { rx "$REMOTE_CLI --passphrase-file $R/bob.pass $*"; }
  r_reset() { rx "rm -rf $R; mkdir -p $R && chmod 700 $R && head -c 24 /dev/urandom | base64 > $R/bob.pass && chmod 600 $R/bob.pass"; }
  put() { rx "echo $(base64 < "$1" | tr -d '\n') | base64 -d > $R/$2"; }
  get() { rx "cat $R/$1" > "$ROOT/$2"; }
  r_stdin_send() { rx "$REMOTE_CLI --passphrase-file $R/bob.pass send-ratchet --dir $R/bob --to $2 < $R/$1"; }
  r_listen() { rx "(setsid nohup $REMOTE_CLI --passphrase-file $R/bob.pass listen --dir $R/bob --bind '[::]:$BOB_PORT' > $R/bob.log 2>&1 < /dev/null &)"; }
  r_stop() { rx "pkill -f '[a]ether-cli .*listen --dir $R/bob'; true"; }
  r_cleanup() { r_stop; rx "rm -rf $R"; }
  r_name() { rx 'uname -sm'; }
  P() { printf '%s/%s' "$R" "$1"; }
fi

cleanup() {
  [[ -z "$ALICE_PID" ]] || kill "$ALICE_PID" 2>/dev/null || true
  r_cleanup > /dev/null 2>&1 || true
  rm -rf "$ROOT"
}
trap cleanup EXIT
id_of() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$1"; }

head -c 24 /dev/urandom | base64 > "$ROOT/alice.pass"; chmod 600 "$ROOT/alice.pass"
alice() { "$CLI" --passphrase-file "$ROOT/alice.pass" "$@"; }
r_reset

echo "== identities"
alice init --dir "$ROOT/alice" > /dev/null
rcli init --dir "$(P bob)" > /dev/null
alice card --dir "$ROOT/alice" --output "$ROOT/alice-card.json" > /dev/null
rcli card --dir "$(P bob)" --output "$(P bob-card.json)" > /dev/null
get bob-card.json bob-card.json; put "$ROOT/alice-card.json" alice-card.json
ALICE_ID=$(id_of "$ROOT/alice-card.json"); BOB_ID=$(id_of "$ROOT/bob-card.json")
echo "Alice (Mac $(uname -sm)) $ALICE_ID"; echo "Bob   ($(r_name)) $BOB_ID"

echo "== pin contacts with fingerprints, exchange signed prekeys"
alice add-contact --dir "$ROOT/alice" --file "$ROOT/bob-card.json" --expect-fingerprint "$BOB_ID"
rcli add-contact --dir "$(P bob)" --file "$(P alice-card.json)" --expect-fingerprint "$ALICE_ID"
alice prekey-export --dir "$ROOT/alice" --output "$ROOT/alice-prekey.json" > /dev/null
rcli prekey-export --dir "$(P bob)" --output "$(P bob-prekey.json)" > /dev/null
get bob-prekey.json bob-prekey.json; put "$ROOT/alice-prekey.json" alice-prekey.json
alice prekey-import --dir "$ROOT/alice" --file "$ROOT/bob-prekey.json"
rcli prekey-import --dir "$(P bob)" --file "$(P alice-prekey.json)"
alice set-peer --dir "$ROOT/alice" --to "$BOB_ID" --address "$BOB_ADDR"
rcli set-peer --dir "$(P bob)" --to "$ALICE_ID" --address "'$ALICE_ADDR'"

echo "== Mac -> VM while VM is offline: message must stay queued"
printf 'Hello Bob from macOS, queued while you were offline.' | alice send-ratchet --dir "$ROOT/alice" --to "$BOB_ID"
alice flush-ratchet --dir "$ROOT/alice" --to "$BOB_ID" || true
alice status-ratchet --dir "$ROOT/alice" | tee /dev/stderr | grep '1 queued, 0 delivered' > /dev/null

echo "== VM comes online; Mac retries and gets a signed receipt"
r_listen
sleep 3
alice flush-ratchet --dir "$ROOT/alice" --to "$BOB_ID"
alice status-ratchet --dir "$ROOT/alice" | tee /dev/stderr | grep '0 queued, 1 delivered' > /dev/null
r_stop; sleep 1
rcli inbox-ratchet --dir "$(P bob)" | tee /dev/stderr | grep 'Hello Bob from macOS' > /dev/null

echo "== VM -> Mac"
"$CLI" --passphrase-file "$ROOT/alice.pass" listen --dir "$ROOT/alice" --bind "[::]:${ALICE_ADDR##*:}" > "$ROOT/alice.log" 2>&1 &
ALICE_PID="$!"
sleep 2
printf 'Hello Alice from the VM, over direct Noise TCP.' > "$ROOT/reply.txt"; put "$ROOT/reply.txt" reply.txt
r_stdin_send reply.txt "$ALICE_ID"
rcli flush-ratchet --dir "$(P bob)" --to "$ALICE_ID"
rcli status-ratchet --dir "$(P bob)" | tee /dev/stderr | grep '0 queued, 1 delivered' > /dev/null
kill "$ALICE_PID"; wait "$ALICE_PID" 2>/dev/null || true; ALICE_PID=""
alice inbox-ratchet --dir "$ROOT/alice" | tee /dev/stderr | grep 'Hello Alice from the VM' > /dev/null

echo "PASS: two machines, both directions, offline queue then delivery, signed receipts."
