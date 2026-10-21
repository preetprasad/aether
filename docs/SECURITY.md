# Aether MVP 0.5 — security assessment

**Prototype only. Not audited. Not appropriate for confidential or high-risk communication.**

## Implemented, subject to compilation and test execution

- Locally generated, signed Ed25519/X25519 contact cards; users must
  independently verify fingerprints to prevent impersonation.
- Device-local `identity.vault` authenticated encryption (Argon2id-derived key,
  XChaCha20-Poly1305). Fresh random KDF salt and AEAD nonce; private file modes
  and symlink rejection for key material on Unix.
- Per-message experimental ephemeral X25519 + HKDF-SHA256 + ChaCha20-Poly1305
  ciphertext and Ed25519 signature, verified against pinned contacts.
- Recipient-signed durable-delivery ACK, unchanged ciphertext across transports,
  offline on-device outbox and duplicate suppression.
- TCP framing and constrained UDP payload sizes. No central server/relay/queue.
- Passwords prompted without terminal echo; `send --stdin` avoids exposing
  plaintext in command-line arguments.

## Unresolved threats

| Threat or property | Current status |
|---|---|
| Compromised unlocked computer | Private keys are in process memory; not protected. |
| Database confidentiality | **Not encrypted**: metadata, route addresses, IDs, timing visible locally. Envelopes contain authenticated ciphertext. |
| True forward secrecy | **Not present.** Compromising recipient's static X25519 private key may decrypt captured historical messages. |
| Post-compromise recovery | Not present. No Double Ratchet / PQXDH / MLS session evolution. |
| Out-of-band identity verification | Manual. Self-signed public cards do not prove real-world identity. |
| Transport metadata | Visible. TCP and UDP are not tunnel-encrypted; payload encryption does not hide IPs, timing or peer IDs. |
| Public-network exposure | No rate limits, replay expiry, DoS throttling, congestion/fragmentation or abuse hardening. |
| Secure erasure | Old keys may remain in backups, APFS snapshots, SSD wear-leveling, swap, logs or crash dumps. |
| Passphrase attacks | No remote attack surface on password guessing; stolen vaults permit offline guessing. Strength depends on passphrase and KDF parameters. |
| Hardware storage | No Secure Enclave, OS Keychain or Android Keystore yet. |
| Wire/crypto review | No independent security audit, threat-model signoff or fuzzing. |

`identity.vault` encryption is independent of the *message* E2EE. Protecting
storage at rest does not retrofit forward secrecy or anonymous routing.

## Required before real-world use

Integrate a publicly reviewed, maintained secure messaging protocol and key
lifecycle, add local database protection, reduce metadata leakage, rate-limit
untrusted connections, fuzz parsers, and conduct third-party security review.
