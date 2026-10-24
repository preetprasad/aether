# Aether MVP 3.2 — Verification report

**Final verdict: Source checks PASS; native compilation BLOCKED; application NOT VERIFIED.**

## What was executed in this container

- `python3 scripts/release_gate.py --source-only`: **PASS**, all six checks (source audit, desktop privacy audit, preview check, trace summary tests, desktop frontend tests, desktop preview tests).
- `python3 -m unittest discover -s scripts/tests -q`: **PASS, 27 Python tests**. This includes eight new tests in `test_build_evidence_32.py`. These test the Python release gate and Git semantics; mocked successes do **not** represent Rust compilation.
- `bash -n scripts/bootstrap_macos.sh`: **PASS**.
- CI YAML parsing and workspace TOML configuration parsing: **PASS**.
- `python3 scripts/release_gate.py --native --smoke`: **BLOCKED, exit code 2**, with `cargo_missing` and `rustc_missing`; no Rust binary was built or run.
- `python3 scripts/environment_doctor.py --check-dns`: reported DNS failures for `static.rust-lang.org` and `index.crates.io`.
- Attempt to update Debian APT package indexes: DNS failures for `deb.debian.org`. Attempt to download rustup installer: failed. There was no usable cached Rust toolchain or crate registry.

## Why native verification was impossible here

The isolated Linux container has Python, Node, Git and C toolchains but **does not include Cargo/Rustc**. Official Rust binaries and crates cannot be fetched because of network/DNS restrictions. Source-level tests cannot resolve Rust types, link SQLCipher/OpenSSL, launch Tauri, or verify the Olm/Noise P2P implementation. Do not interpret passing source checks as cryptographic correctness.

## Changes introduced in 3.2

- `scripts/build_evidence.py`: source reproducibility requires **identical Cargo.lock files committed in HEAD**, not merely present or staged.
- `scripts/release_gate.py`: new `--validation-only` mode; saves local native-build logs; tracks `desktop_compilation_verified` separately. A Linux-only build cannot certify the native macOS desktop release.
- `.github/workflows/mvp32-verify.yml`: the sole workflow in the new package; compiles/tests on hosted Ubuntu and macOS and preserves diagnostic artifacts. **Configured, never executed here.**
- Version metadata updated to `3.2.0`, including Tauri configuration.
- The networking, ratchet, crypto, and encrypted storage Rust source is unchanged from 3.1.

## Required native acceptance gates

1. Resolve dependencies, generate and commit both actual `Cargo.lock` files.
2. Compile the ten-crate Rust workspace and run its unit/integration test suite.
3. Compile the separate Tauri workspace on macOS and run its tests.
4. Execute the real two-peer first-contact, offline queue and signed-receipt scenarios, plus direct transport failover tests.
5. Start two native desktop apps and verify live end-to-end messaging. The existing CLI smoke tests do **not** substitute for this GUI acceptance test.
6. Audit crypto state recovery, metadata and replay protection. This remains a separate security assessment even if tests pass.
7. Collect actual delivery timing samples before making performance claims.

No source artifacts or test results are transmitted by the Aether application to a central server. The optional GitHub Actions workflow runs development builds on GitHub's hosted infrastructure; that does not add any central message storage to Aether.
