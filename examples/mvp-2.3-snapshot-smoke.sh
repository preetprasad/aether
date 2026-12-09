#!/usr/bin/env bash
# Tests one local-only read-only desktop UI snapshot when Rust/Cargo is available.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT
printf 'aether temporary example only password\n' > "$ROOT/demo.pass"
chmod 600 "$ROOT/demo.pass"
cargo build -p aether-cli
CLI="$(pwd)/target/debug/aether-cli"
runcli() { "$CLI" --passphrase-file "$ROOT/demo.pass" "$@"; }
runcli init --dir "$ROOT/alice"
runcli snapshot --dir "$ROOT/alice" > "$ROOT/snapshot.json"
node --input-type=module - "$ROOT/snapshot.json" "$(cargo pkgid -p aether-cli | sed "s/.*[@#]//")" <<'JS'
import fs from 'node:fs';
import { parseSnapshot } from './apps/desktop-preview/model.mjs';
const snapshot = parseSnapshot(fs.readFileSync(process.argv[2], 'utf8'));
if (snapshot.app_version !== process.argv[3] || snapshot.delivery.queued !== 0 ||
    snapshot.delivery.delivered !== 0 || snapshot.delivery.received !== 0) {
  throw new Error('Unexpected empty-profile counters');
}
console.log('Aether 2.3 private snapshot matches offline UI contract.');
JS
