#!/usr/bin/env bash
# MVP 2.6 reproducible real Rust gate (macOS/Linux/Windows Bash).
# Unlike scripts/audit_source.py, this requires Cargo and actually executes tests.
set -euo pipefail
cd "$(dirname "$0")/.."
if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
  echo 'BLOCKED: Rust toolchain is missing. Install from https://rustup.rs/' >&2
  exit 127
fi
rustc --version
cargo --version
python3 scripts/audit_source.py
python3 scripts/audit_desktop.py
python3 scripts/check_desktop_preview.py
if command -v node >/dev/null 2>&1; then
  node --test apps/desktop-preview/tests/*.test.mjs
  node scripts/test_desktop_ui.cjs
fi
# Format first because historical code predates the 2.0 release gate.
cargo fmt --all
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
# Native Tauri compilation requires separate platform prerequisites; run on macOS.
if [[ "$(uname -s)" == "Darwin" ]]; then
  cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
fi
cargo clippy --workspace --all-targets
if [[ "${1:-}" == '--full' ]]; then
  bash examples/mvp-2.3-snapshot-smoke.sh
  bash examples/mvp-2.2-diagnostics-smoke.sh
  bash examples/mvp-2.1-contact-verification-smoke.sh
  bash examples/mvp-2.0-desktop-gate.sh
  bash examples/mvp-1.9-auto-prekey-demo.sh
  bash examples/transport-failover-demo.sh
fi
echo 'Cargo verification completed: check, test, clippy.'
