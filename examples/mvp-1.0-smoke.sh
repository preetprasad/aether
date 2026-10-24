#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

printf '\n== Aether MVP 1.0: workspace checks ==\n'
cargo check --workspace --all-targets
printf '\n== Reusable TCP Noise session (one connection, two ACKs) ==\n'
cargo test -p aether-peer --lib v1_background_batch_reuses_one_authenticated_tcp_connection -- --nocapture
printf '\n== Independent peers are not serialized ==\n'
cargo test -p aether-peer --lib v1_second_peer_progresses_while_first_peer_withholds_receipt -- --nocapture
printf '\n== Stale session invalidation and authenticated reconnect ==\n'
cargo test -p aether-peer --lib v1_broken_pooled_connection_is_evicted_and_can_reconnect -- --nocapture
printf '\n== Existing transport failover/idempotency regression ==\n'
cargo test -p aether-peer --lib tcp_ack_lost_then_udp_failover_is_idempotent -- --nocapture
printf '\n== Noise IK authentication regression ==\n'
cargo test -p aether-session --lib
printf '\nMVP 1.0 targeted smoke checks passed.\n'
