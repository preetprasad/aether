# Aether patch of vodozemac

Upstream: vodozemac 0.11.2 (crate sha256 `cafdb6875115a436251b280d741286a9cec7fc4daab0588ea26481dd8e2bab2f`),
imported unmodified in commit 9043d24. License (Apache-2.0) unchanged.

Changed (each file has a `// Modified for Aether (PQXDH hybrid)` header):
- `src/olm/shared_secret.rs`: `new_pq` constructors take an extra 32-byte secret. IKM = 96-byte 3DH secret || pq_secret,
  HKDF-SHA256 salt `[0]`, info `AETHER_PQXDH_OLM_ROOT_V1`. Classic path (info `OLM_ROOT`) is byte-identical.
- `src/olm/account/mod.rs`: `Account::create_outbound_session_pq` / `create_inbound_session_pq`, sharing code with the
  classic functions. The one-time key is still removed only after the first message decrypts.

Why: Aether derives the 32-byte secret from an ML-KEM-768 encapsulation (PQXDH-style hybrid). No wire or pickle format change.

## Advisories
`cargo audit` does not scan path dependencies. `scripts/check_vendored_advisories.py`
(run by the release gate) fails on any RustSec vodozemac advisory not yet reviewed
against this fork. `Cargo.toml` also gained an empty `[workspace]` table so the crate
is its own workspace root.
