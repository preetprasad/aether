#!/usr/bin/env bash
# Direct-peer hardening tests; requires Rust/Cargo and dependencies.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo test -p aether-peer udp_admission_limits_individual_sources_and_global_load -- --nocapture
cargo test -p aether-transport rotation_is_bounded_by_time_and_acknowledged_message_count -- --nocapture
cargo test -p aether-peer contact_import_rejects_oversized_json_before_deserializing -- --nocapture
# The test waits >8 seconds to ensure the receiver no longer rejects a pooled session.
cargo test -p aether-peer noise_session_carries_two_envelopes_with_signed_receipts -- --nocapture
# MVP 1.0 regression gate: pooled reconnect, delivery and failover.
bash examples/mvp-1.0-smoke.sh
