# Aether MVP 2.9 — Real message delivery latency profiling

## Status and release gate

This is a source milestone. Python local report summarizer tests and source audits may be run without Rust. Rust compilation, Tauri startup, SQLCipher integration, and the new two-device benchmark remain unverified until run on an accessible Rust toolchain and actual devices. **Do not use for sensitive communications.**

No central server, hosted message store, telemetry collector, cloud directory, or background data upload is introduced. Both the database and profiling files live on the operator's device. Only a previously pinned peer can receive the encrypted envelope.

## Two opt-in, state-mutating CLI operations

`bench-queue --dir <ALICE> --to <BOB_ID>` reads one real plaintext message from stdin and creates exactly one persistent Olm packet. It requires a pinned recipient and a usable cached signed prekey or established session. It does **not** connect to Bob. The new packet stays in the sender's local encrypted SQLCipher outbox.

`bench-delivery --dir <ALICE> --to <BOB_ID> [--peer IP:PORT]` selects **only the oldest locally queued v2 packet** for that pinned recipient. It acquires the device-local per-peer sending lease, transmits its **previously persisted ciphertext** through direct Noise IK over TCP and marks it delivered only after validating the recipient-signed receipt. With no `--peer`, it tries up to four locally saved TCP routes. The benchmark **does not re-encrypt, does not alter ratchet state, and does not fall back to unratcheted UDP**. If all paths fail, the same pending packet remains queued. This is not a read-only probe: a successful test delivers a real message.

Both commands write only locally to stdout; opt in to saving JSON by redirecting the output. Avoid sharing logs containing details about performance on your private network if that is sensitive.

## Timing schema definitions

**`aether.bench.queue.v1`** (microseconds, monotonic `Instant`):

- `preparation_us`: SQLCipher immediate transaction acquisition, session lookup/bootstrap, input serialization and checks up to the Olm encryption call.
- `olm_encrypt_us`: measured duration of `Session::encrypt` only; not the complete total cryptographic cost of session bootstrap.
- `local_commit_us`: session pickle update, insertion of ratcheted ciphertext and COMMIT in the same SQLCipher transaction.
- `total_us`: entire queue operation from validation to commit. Some serialization/checking overhead lies outside those individual spans.

**`aether.bench.delivery.v1`** (microseconds):

- `tcp_connect_us`: direct TCP socket establishment for the **successful** route.
- `noise_handshake_us`: establishing the authenticated encrypted Noise session for the **successful** route.
- `send_and_receipt_wait_us`: transmitting the stored encrypted envelope, waiting for Bob's decrypt/SQLCipher commit and receiving his signed receipt. **Bob's CPU, persistence and network transit cannot be separated using Alice's clock alone.**
- `receipt_verification_us`: signature and message-hash verification on the sender.
- `local_receipt_commit_us`: opening encrypted storage and atomically marking delivered after receipt acceptance.
- `total_active_us`: monotonic total measured on Alice from lease/start through local delivered commit (or failed network attempt); includes additional local lookups and failed route attempts. It does not include time Alice spent offline in the outbox **before** running the benchmark.
- `outcome`: `delivered`, `failed`, `no_route`, `no_pending`, or `busy` (a concurrent local sender currently owns the peer lease).

Partial network phase fields are intentionally **null on failure**, not fabricated. A `failed` report has a measured `total_active_us` but contributes **no observation** to successful-message latency percentiles. A no-route, busy, or empty-queue report does not claim a measured active delivery latency. For delivery results involving multiple attempted routes, the individual stages characterize only the final successful route; `total_active_us` includes earlier failed routes.

## Reproduction

```bash
cargo check --workspace --all-targets
cargo test --workspace --all-targets
python3 -m unittest discover -s scripts/tests -v
bash examples/mvp-2.9-delivery-trace-smoke.sh
```

Run the script only in a controlled loopback environment: it creates and destroys **two real profiles**, exchanges locally generated test identities and public prekeys, encrypts and queues a message, starts Bob's Noise listener, measures a successfully acknowledged delivery, checks no-pending results, stops Bob, then verifies disconnected-peer failure without losing the pending ciphertext. It never launches a relay.

To aggregate many success and failure reports produced on your own devices:

```bash
python3 scripts/summarize_delivery_traces.py trace1.json trace2.json trace3.json
```

The summarizer validates the versioned schema and computes nearest-rank P50/P95/P99 **only from successfully delivered packets**, while showing all failure/no-route/busy outcomes. It does not export any telemetry. A reliable P99 needs many samples and carefully documented environment conditions; a handful of loopback samples cannot establish real-world mobile, Bluetooth or LoRa latency.

## Security and measurement limitations

Profile key protection, SQLCipher, authenticated session setup, signed receipt verification and message deduplication are inherited from earlier uncompiled source milestones; they still require actual build and runtime verification and independent cryptographic review. The trace captures no message payloads, private keys, contact IDs, IP addresses, or packet hashes, but an observer on the network still sees connection timing and traffic. This instrumentation does not solve replay, clock rollback, or offline-delivery semantics. Local timestamps cannot reliably measure sender-to-recipient absolute propagation time without authenticated clock synchronization and careful methodology.
