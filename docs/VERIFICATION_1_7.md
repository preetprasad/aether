# Verification — MVP 1.7

- Rust compiler (`rustc`) installed: **No**.
- Cargo tool (`cargo`) installed: **No**.
- Crates.io / Rust distribution network resolution: **Unavailable**.
- Rust build success: **NOT VERIFIED**.
- Rust integration/unit tests: **NOT EXECUTED**.
- Automated CI on GitHub: **Not executed by this environment**.
- Static checks performed: see `docs/STATIC_CHECKS_1_7.json` for script/manifests/archives/isolated-SQL checks. Static parsing is **not** equivalent to compiling or testing.
- Security audit: **Not performed**.

Run on a trusted Mac/CI toolchain:

```bash
cargo fmt --all
cargo check --workspace --all-targets
cargo test --workspace --all-targets
bash examples/mvp-1.7-prekey-lifecycle-smoke.sh
bash examples/mvp-1.4-automatic-ratchet-demo.sh
```

All communication remains direct P2P; no server-side storage code was added.
