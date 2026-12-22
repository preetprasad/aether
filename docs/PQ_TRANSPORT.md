# Hybrid post-quantum transport (X25519 + ML-KEM-768)

Status: implemented in `aether-core` (card v3, KEM key derivation) and `aether-session`
(handshake). Library: `libcrux-ml-kem` 0.0.13 (formally verified ML-KEM, ML-KEM-768 only,
`default-features = false, features = ["mlkem768"]`).

## 1. Threat model

There is no server or relay. Every ciphertext crosses only a direct Noise TCP connection
(possibly over Tor) between two pinned contacts. A "record now, decrypt later" attacker
therefore records those TCP streams today and, one day, owns a quantum computer that breaks
X25519 (Shor). Before this change that attacker could recover the Noise session keys and read
everything inside, including the Olm packets and the `from`/`to` identifiers of each
`PeerFrame`. The goal: the Noise session key stays secret unless **both** X25519 **and**
ML-KEM-768 are broken, with post-quantum forward secrecy, and without a downgrade path.

Out of scope for this layer: an attacker who can already break X25519 *online* and
impersonate a peer (see section 7, "authentication is not post-quantum").

## 2. Static KEM key

`Identity::kem_keypair()` / `kem_public()` (aether-core):

```
ikm    = signing_secret(32) || encryption_secret(32)          (the identity's existing seed)
seed64 = HKDF-SHA256(ikm, salt = "AETHER_MLKEM768_SEED_V1", info = "")  -> 64 bytes
(dk, ek) = ML-KEM-768.KeyGen(seed64)                          (libcrux generate_key_pair)
```

Deterministic, nothing new is stored. Buffers holding `ikm` and `seed64` are `Zeroizing`;
libcrux zeroizes its seed copy and the private key on drop.

## 3. Contact card v3

`card` now emits version 3: the v2 fields plus `kem_public` (lowercase hex of the 1184-byte
key, canonical form only). Signature (Ed25519, domain `AETHER_CONTACT_V3`) covers:

```
"AETHER_CONTACT_V3" || signing_public(32) || encryption_public(32)
  || u16_be(1184) || kem_public(1184)
  || u8(n_hints) || for each hint: u16_be(len) || hint
```

`verify()` also checks that `kem_public` is exactly 1184 bytes, lowercase hex, and passes the
FIPS 203 encapsulation-key check. v1 and v2 cards still verify and import (their signing
domains are unchanged and a card of one version cannot be re-labelled as another).

A contact whose stored card is v3 is **PQ-pinned**. In `LocalStore::import_contacts` (used by
every import path, including `add_verified_contact`, safety-number and pairing-code import):

* v1/v2 card over a PQ-pinned contact with the same id: refused ("refusing to downgrade").
* v1/v2 pin + v3 card with the same id, signing key and X25519 key: allowed, replaces the
  card (this is the upgrade). The card is still signed by the pinned Ed25519 identity.
* Any other difference (different keys, different v3 card): refused as before.

Card size: 2808 bytes pretty JSON, 2783 bytes compact (v1 was about 0.5 KB).
`card --qr`: a card QR would be a 177x177 version-40 code (barely fits with no hints,
overflows with 3 or more onion hints, impractical to scan). The QR now encodes only
`aether-fp:<64 hex fingerprint>`; the card file travels separately and is pinned with
`--expect-fingerprint` (or safety number / pairing code, which depend only on the ids and are
unchanged).

## 4. Handshake

Pattern `Noise_IKpsk0+psk2_25519_ChaChaPoly_BLAKE2s`, prologue
`AETHER_DIRECT_TCP_SESSION_PQ_V1`. In snow the PSK index equals the modifier number:
`psk(0, ..)` before msg1, `set_psk(2, ..)` before msg2. The initiator uses it whenever the
peer's card is v3; never the classical pattern.

```
kdf(salt, ss, ek, ct) = HKDF-SHA256(ikm = ss, salt, info = SHA256(ek) || ct) -> 32 bytes

Initiator                                           Responder
 (ct_s, ss_s) = Encaps(R.kem_public)
 psk0 = kdf("AETHER_PQ_PSK0_V1", ss_s, R.kem_public, ct_s)
 (ek_e, dk_e) = KeyGen(64 bytes OS randomness)
 msg1 = Noise(psk0, e, es, s, ss ; payload = ek_e)
 frame1 = 0xA3 || ct_s || msg1          ------------>
                                                     ss_s = Decaps(dk_static, ct_s)
                                                     psk0 as above; read msg1
                                                     authenticate initiator static against
                                                       pinned contacts (before anything else)
                                                     ek_e must be exactly 1184 bytes, valid key
                                                     (ct_e, ss_e) = Encaps(ek_e)
                                                     psk2 = kdf("AETHER_PQ_PSK2_V1", ss_e, ek_e, ct_e)
                                                     msg2 = Noise(e, ee, se, psk2 ; empty payload)
                        <------------        frame2 = ct_e || msg2
 ss_e = Decaps(dk_e, ct_e); drop dk_e
 psk2 as above; read msg2
```

Noise's chaining key mixes DH outputs and both PSKs, so the transport keys are secret if
at least one of {X25519 secrets, ML-KEM secrets} remains unbroken. `ek_e` travels encrypted
under keys that already include psk0 and the DH results. ML-KEM decapsulation never fails
(implicit rejection), so a tampered `ct_s` shows up as a Noise authentication failure when
msg1 is read; a tampered `ct_e` or msg2 fails when the initiator reads msg2.

### Sizes (measured from the constants asserted in tests)

| item | bytes |
|---|---|
| ML-KEM-768 public key / ciphertext | 1184 / 1088 |
| PQ msg1 = e 32 + enc(s) 48 + enc(ek_e) 1184 + tag 16 | 1280 |
| **PQ frame 1** = magic 1 + ct_s 1088 + msg1 1280 | **2369** |
| PQ msg2 = e 32 + tag 16 | 48 |
| **PQ frame 2** = ct_e 1088 + msg2 48 | **1136** |
| classical IK msg1 (= first frame) | 96 |
| classical IK msg2 | 48 |

The length-delimited codec adds 4 bytes per frame on the wire. `MAX_FRAME_BYTES` (65536) is
unchanged. `MAX_HANDSHAKE_BYTES` (1024) still bounds the classical path; the PQ path uses
exact lengths (frame 1 exactly 2369, frame 2 exactly 1136, `ek_e` exactly 1184); anything
else is rejected.

## 5. Demultiplexing and downgrade rules

The TCP listener (`aether_peer::receive_connection`) reads the first frame. It is JSON for a
discovery challenge (starts with `{`; 0xA3 is not valid JSON) and otherwise goes to
`EncryptedSession::respond_to_first`, which routes **by exact length**: 2369 bytes means PQ
(and then the first byte must be 0xA3, else "malformed"); everything else is the classical
path, whose first frame is exactly 96 bytes. A classical first frame starts with a random
ephemeral key and can begin with 0xA3 (1/256), which is why the magic byte alone is not used
to route; a test covers a 96-byte frame starting with 0xA3.

* The classical path is **off by default**. The global flag `--allow-classic-transport`
  (env `AETHER_ALLOW_CLASSIC_TRANSPORT=1`; the desktop app reads only the env variable) turns it
  on. Without it the initiator refuses a v1/v2 card before dialing out of the handshake, and the
  responder refuses a 96-byte classical first frame before parsing it. Both errors name the
  flag and say to re-import the contact's v3 card.
* Initiator: v3 card, PQ handshake always. v1/v2 card: classical, only with the flag.
* Responder: with the flag it accepts classical IK, but after authenticating the initiator's static key
  it **rejects** the connection (before sending any reply) when that contact's stored card
  is v3. Accepts the PQ handshake from a contact stored as v1/v2 (the connection is
  still hybrid, so nothing is weakened).
* All outbound connections, prekey fetch included, go through `EncryptedSession::initiate`,
  so every Noise connection to a v3 contact is PQ. The existing peer tests (prekey fetch,
  delivery, ratchet) run over v3 cards and so exercise this path.
* An on-path observer can tell PQ from classical handshakes by size (2369 vs 96 bytes). This
  reveals only that both sides are upgraded.

## 6. Padding

Handshake frames are separate from transport frames and are not padded by the bucket logic
(`pad`/`unpad`: 512/2048/8192/32768-byte plaintext buckets), which applies only to
post-handshake `PeerFrame` records. Handshake lengths are fixed and independent of content.
Transport record sizes, including the 512 + 16 byte minimum, are unchanged.

## 7. What it protects, and the honest limits

Protected against record-now-decrypt-later (assuming ML-KEM-768 holds): everything inside the
Noise session, i.e. the Olm/v1 envelope ciphertexts, receipts, prekey bundles, discovery
inside Noise, and the `from`/`to` contact ids inside each frame; and the initiator's static key
in msg1 (encrypted under a key that includes psk0). Not hidden: IP / onion addresses, timing,
record-size buckets, connection counts, ephemeral X25519 keys and `ct_s`/`ct_e`, and the
fact that a PQ handshake is in use.

Limits:

1. **Olm content layer is still classical.** Message content is Olm (Curve25519/Ed25519).
   Transport PQ protects it on the wire only. A device compromise combined with a quantum
   computer reveals stored-session content. Accepted because stored data sits under SQLCipher.
2. **Static KEM key derived from the identity seed.** If an attacker steals the identity
   secrets and also has recorded traffic, they can derive the static KEM key, decapsulate
   `ct_s`, and so recompute psk0 (and the static DH terms). That breaks the psk0 part only.
   psk2 comes from an ephemeral ML-KEM key whose decapsulation key was erased and whose
   public half was only ever sent encrypted, so it is **not** recoverable from the seed; the
   session key still depends on it (and on ephemeral X25519 against classical attackers).
   Seed theft therefore does not decrypt past sessions unless ML-KEM-768 itself is broken.
   Seed theft does reveal, from recorded traffic, which pinned contact initiated (their static
   key in msg1), exactly as plain Noise IK.
3. **Authentication is not post-quantum.** The initiator is authenticated by its X25519
   static key (and card signatures are Ed25519). A future attacker with a quantum computer
   could derive the X25519 secret of a peer from its public card key and impersonate that
   peer as an *initiator* (psk0 only needs the responder's public KEM key). Impersonating a
   *responder* still needs its static ML-KEM private key. Closing this needs a KEM to the
   initiator's static key as well; not done here. Pins are local, so a forged card cannot
   replace an existing pin, but a quantum attacker who can forge Ed25519 could attack first
   contact.
4. **Tor's own circuit crypto is classical.** This layer protects content inside the circuit
   only.
5. This transport layer is **not PQXDH** and **not Signal's Triple Ratchet**: it is a
   per-connection hybrid handshake. The separate PQXDH-style Olm session setup is described in
   `docs/PQXDH.md`; there is still no PQ ratchet.
6. `libcrux-ml-kem` is formally verified by its authors and used by Signal, but is version
   0.0.13 and has **not been independently audited by us**. The Noise PSK construction is our
   own composition (standard Noise PSK modifiers with HKDF-derived PSKs); it has not been
   formally analysed.
7. Old peers (v1/v2 cards) still use classical Noise IK. A contact is only PQ once both sides
   re-exchange v3 cards; after the first v3 import the downgrade is refused.

## 8. Tests

`aether-session`: PQ round trip with measured frame sizes and magic byte; the initiator never
sends a classical frame to a v3 peer; tampered `ct_s` (several offsets) fails on both sides;
tampered `ct_e` / msg2 fails the initiator; stripped, truncated, oversized and invalid `ek_e`
fail; an initiator that does not hold `dk_e` fails; a classical handshake from a PQ-pinned
contact is rejected while one from a classically pinned contact still works (with the
switch on); `tests/classic_gate.rs`: classical refused on both sides without the switch,
accepted with it; responder with the
correct X25519 secret but wrong KEM key fails; demux cases. `aether-core`: KEM key determinism
and per-identity difference; v3 signature covers `kem_public` and hints. `aether-storage` and
`aether-peer`: v1/v2 import over a PQ pin refused, v1 to v3 upgrade allowed.

## Live check

On 2026-12-14 `scripts/vm/tor-onion-real-test.sh` passed 18 of 18 over the live Tor network on this build (commit `6ec8b7b`). The test creates fresh cards, which are version 3, so every connection in it used the hybrid handshake.
