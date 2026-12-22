# PQXDH-style hybrid session setup (3DH + ML-KEM-768)

Status: implemented, **not independently audited**. This is "PQXDH-style": it follows the shape of Signal's PQXDH
but is not Signal PQXDH and must not be described as such.

## What it does
Every new Olm session (ratchet wire version 3) mixes an ML-KEM-768 secret into the initial root key.

1. Bob's prekey bundle carries a fresh one-time ML-KEM-768 encapsulation key `kem_public` (1184 bytes, hex), next to his
   Olm identity key and one-time key. The pinned Ed25519 identity signs all of them under the domain
   `AETHER_PINNED_OLM_PREKEY_V3` (every field length-prefixed). Bob keeps the decapsulation key in the local SQLCipher
   table `ratchet_kem_prekeys`, keyed by the Olm one-time key.
2. Alice encapsulates to `kem_public` -> `(ct, ss)`, then
   `pq_secret = HKDF-SHA256(ikm = ss, salt = "AETHER_PQXDH_KEM_V1", info = SHA256(kem_public) || ct)`.
3. Olm's 3DH root derivation becomes `HKDF-SHA256(salt = [0], ikm = 3DH(96 bytes) || pq_secret,
   info = "AETHER_PQXDH_OLM_ROOT_V1")` (patched vodozemac, see `vendor/vodozemac/AETHER_PATCH.md`).
4. Every packet carrying an Olm PreKey message also carries `kem_ciphertext` (hex, 1088 bytes). Normal messages carry none.
   The field is part of the packet bytes that receipts hash.
5. Bob looks up the KEM secret by the message's one-time key, decapsulates, derives the same `pq_secret`, and creates the
   session. The KEM row is deleted in the same transaction that saves the session, and only if the first message
   decrypts. A tampered ciphertext (ML-KEM implicit rejection) gives a wrong secret, decryption fails and the prekey is not burned.

## How it differs from Signal PQXDH
- No signed prekey in Olm: the Olm one-time key plays that role, so there is no medium-term DH key.
- ML-KEM-768, not ML-KEM-1024 (matches the transport handshake in `docs/PQ_TRANSPORT.md`).
- The KEM key is one-time per bundle. There is no last-resort KEM key: when the one-time keys are used up, no new session can start.
- The Double Ratchet steps stay classical (Curve25519). Post-compromise recovery is therefore **not** post-quantum:
  an attacker who records traffic and later breaks X25519 still cannot read the session's start (the root key includes
  the KEM secret), but ratchet steps taken after a state compromise heal only against classical attackers.
- Peer authentication is classical (Ed25519 pinned identity signs the bundle). A quantum attacker who can forge
  Ed25519 signatures could impersonate in a future attack on a new session; this protects confidentiality of recorded
  traffic ("harvest now, decrypt later"), not authentication.
- SPQR / Triple Ratchet is not implemented.

## Compatibility
- `RATCHET_VERSION` is 3. v2 bundles and packets are rejected; old cached v2 bundles are replaced on the next import
  and the local bundle is rotated on the next export. Already-pickled Olm sessions still load and decrypt.
- Packet limit `MAX_RATCHET_PACKET_JSON` (16 KiB) still holds: a maximum-size PreKey packet is about 6 KiB. The
  4096-byte bundle limits in aether-peer and the CLI still hold (a bundle is about 3 KiB).
