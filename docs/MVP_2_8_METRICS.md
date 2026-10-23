# Aether MVP 2.8 — Measurement model and experiment protocol

## Purpose and scope

Aether must distinguish a fast authenticated *reachability probe* from a completed *message delivery*. MVP 2.8 adds a narrow, reproducible instrument using the **existing direct peer connection and pinned-key challenge**, without changing encryption, routing, message framing, message persistence or cryptographic identities. Measurements remain in process memory unless the user explicitly redirects the CLI output to a local file.

### What is measured in this milestone

| Measurement | Start | Stop | Includes | Excludes |
|---|---|---|---|---|
| Authenticated probe RTT | `Instant::now()` just before TCP connect | Completion of verified Ed25519 proof | TCP connection setup, framed signed challenge exchange, signature verification, scheduling | Olm, SQLCipher, actual message receipt, offline wait |
| Manual delivery-batch attempt | Immediately before `flush_ratchet_for` | Return after local receipt acceptance / no progress | One or more message attempts; TCP/Noise, processing, verification and DB commits | Time already spent in offline queue; messages delivered later by automatic worker |

Only successful signed challenges enter percentiles. Each timeout or failed authentication counts separately as a **failure**. An unreachable peer cannot return an apparently good P99 through selective reporting. The report includes `requested`, `succeeded` and `failed`. If all attempts fail, `min_us`, `p50_us`, `p95_us`, `p99_us`, `max_us` are `null`.

Timestamps are monotonic `std::time::Instant` elapsed durations. Percentiles use **nearest rank**: for N sorted successes, the Pth percentile is element `ceil(P*N/100)` (1-indexed), with microsecond values rounded down by `Duration::as_micros`. Small samples (default 10) are useful for troubleshooting but **not sufficient to estimate tail percentiles reliably**. At 20 samples, P99 often equals the maximum; the report is not a statistically stable P99 estimate.

The CLI uses the same Rust benchmark function as the desktop. It accepts 1–20 samples, one at a time, to avoid hiding per-connection resource and timeouts in concurrent load. Each sample has a five-second total timeout. The desktop actively cancels an in-progress benchmark on lock; the frontend additionally ignores results returned after changing the contact or saved route. In the CLI, the user can interrupt the process.

### Reproduction on a capable computer

Build the entire workspace and run the Rust unit/integration tests, not only source audits:

```bash
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
bash examples/mvp-2.8-local-benchmark-smoke.sh
```

The smoke script creates two independent ephemeral profile directories, generates identities, pins public cards using only **test-fixture IDs**, starts Bob's actual direct listener on localhost and invokes the real CLI `bench-peer --samples 5 --json`. It asserts five authenticated proofs, ordered percentiles and no public identity or endpoint in the generated report. After Bob exits, it invokes two more samples and asserts two recorded failures and `null` latency values. No relay is launched. Test fixture passwords exist only in private temporary files and are deleted by the cleanup trap.

For real data, test on each representative scenario separately: localhost, two PCs on a LAN, a congested LAN, and eventually BLE or a real modem adapter. Record OS version, CPU, network interface, RTT to known peers, power mode, link conditions, radio parameters, sample count, failed samples and exact Aether Git revision. Do not compare a loopback handshake with a real wide-area hop or extrapolate from it. For the future full-messaging benchmark, add separate monotonic spans around prekey bootstrap, Olm encryption, SQLCipher commit, retry waiting, Noise transport and recipient-signed receipt; when measuring queued/offline elapsed time, state whether wall-clock reconciliation is involved.

### Privacy and security boundaries

`aether-metrics` contains **no network or storage APIs**. The peer benchmark function may contact only a manually selected numeric TCP address for an **already pinned identity**; it does not publish a peer directory or any plaintext message. Statistics contain no fingerprints, addresses, message text, network access tokens, or cryptographic secrets. The remote peer and the local network can nevertheless observe that Alice connected and when. A malicious endpoint can cause benchmark failures or affect scheduling; it cannot satisfy a correct pinned-key challenge without obtaining/relaying the authentic signature. A live forwarding adversary can relay these probes, so successful authentication does not prove physical proximity.

This implementation and the rest of the Aether codebase are unaudited. A successful Cargo build is necessary but insufficient to claim protocol security. Do not use this prototype for sensitive communications.
