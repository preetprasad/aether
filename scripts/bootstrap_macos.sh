#!/usr/bin/env bash
# Aether 3.2 development setup: macOS only. No installation happens by default.
#   bash scripts/bootstrap_macos.sh                  # inspect prerequisites
#   bash scripts/bootstrap_macos.sh --install-rust   # explicitly opt in to rustup
#   bash scripts/bootstrap_macos.sh --verify         # compile, test, real P2P smoke
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ "$(uname -s)" != Darwin ]]; then
  echo 'This installer is for macOS. On Linux, install Rust from https://rustup.rs/ and run the Python release gate.' >&2
  exit 2
fi
install_rust=0
verify=0
for arg in "$@"; do
  case "$arg" in
    --install-rust) install_rust=1 ;;
    --verify) verify=1 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done
if ! xcode-select -p >/dev/null 2>&1; then
  echo 'Missing Xcode Command Line Tools. Run: xcode-select --install' >&2
  echo 'Complete Apple installation, then rerun this script.' >&2
  exit 2
fi
if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
  if [[ "$install_rust" -eq 0 ]]; then
    echo 'Rust toolchain is missing. Official installation: https://rustup.rs/' >&2
    echo 'To opt into an automated rustup installation: bash scripts/bootstrap_macos.sh --install-rust' >&2
    exit 2
  fi
  echo 'Installing the official Rust toolchain (rustup) after your explicit --install-rust request.'
  tmp="$(mktemp "${TMPDIR:-/tmp}/aether-rustup.XXXXXX")"
  trap 'rm -f "$tmp"' EXIT
  curl --fail --location --silent --show-error --proto '=https' --tlsv1.2 \
    https://sh.rustup.rs -o "$tmp"
  sh "$tmp" -y --profile default
  # rustup changes PATH for future shells, not this process.
  if [[ -f "$HOME/.cargo/env" ]]; then source "$HOME/.cargo/env"; fi
fi
cargo --version
rustc --version
python3 "$ROOT/scripts/environment_doctor.py" --json "$ROOT/target/environment-report.json"
if [[ "$verify" -eq 1 ]]; then
  cd "$ROOT"
  # The historical 2.x source was not rustfmt-clean. Format BEFORE gate checks.
  cargo fmt --all
  cargo fmt --manifest-path apps/desktop/src-tauri/Cargo.toml
  cargo generate-lockfile
  cargo generate-lockfile --manifest-path apps/desktop/src-tauri/Cargo.toml
  python3 scripts/release_gate.py --native --smoke --validation-only --json target/release-report.json
  echo "Successful validation does NOT imply release readiness. Commit generated Cargo.lock files and rerun without --validation-only."
else
  echo 'Prerequisites available. To compile and run two-peer tests:'
  echo '  bash scripts/bootstrap_macos.sh --verify'
fi
