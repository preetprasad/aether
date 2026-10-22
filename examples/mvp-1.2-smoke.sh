#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo check --workspace --all-targets
cargo test -p aether-ratchet --all-targets
cargo run -p aether-ratchet --example two-device-olm
cargo test --workspace --all-targets
