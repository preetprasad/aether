#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

echo 'Building and running Noise IK unit/integration coverage...'
cargo test -p aether-session -- --nocapture
cargo test -p aether-peer -- noise_session_carries_two_envelopes_with_signed_receipts --nocapture
cargo test -p aether-peer -- plaintext_tcp_envelope_is_rejected_without_persistence --nocapture
cargo test -p aether-peer -- noise_sender_must_match_envelope_sender --nocapture

echo 'Running end-to-end local encrypted TCP demonstration...'
bash examples/two-peer-demo.sh
