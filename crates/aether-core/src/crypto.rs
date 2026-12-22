use crate::protocol::{
    decode_array, header_bytes, lan_beacon_bytes, receipt_bytes, DeliveryReceipt, Envelope,
    LanBeacon, CONTACT_CARD_V2, CONTACT_CARD_V3, KEM_PUBLIC_BYTES, MAX_CARD_HINTS,
    MAX_PLAINTEXT_BYTES, PROTOCOL_VERSION,
};
use anyhow::{bail, Context, Result};
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, Key, KeyInit, Nonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
pub use libcrux_ml_kem::mlkem768::MlKem768KeyPair as KemKeypair;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use crate::protocol::ContactCard;

/// Private keys are held in memory only while a local profile is unlocked.
/// Serialize ONLY inside the authenticated, passphrase-encrypted identity vault.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Identity {
    pub version: u8,
    pub signing_secret: String,
    pub encryption_secret: String,
}

impl Identity {
    pub fn generate() -> Self {
        let mut signing_bytes = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut signing_bytes[..]);
        let mut encryption_bytes = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut encryption_bytes[..]);
        Self {
            version: PROTOCOL_VERSION,
            signing_secret: hex::encode(&signing_bytes[..]),
            encryption_secret: hex::encode(&encryption_bytes[..]),
        }
    }

    fn signing_key(&self) -> Result<SigningKey> {
        if self.version != PROTOCOL_VERSION {
            bail!("unsupported identity version");
        }
        let secret = Zeroizing::new(decode_array::<32>(&self.signing_secret)?);
        Ok(SigningKey::from_bytes(&secret))
    }

    /// Reuse the signed contact-card X25519 key in Noise IK until Aether can
    /// migrate to separately signed transport keys. Kept only in process memory.
    pub fn noise_static_secret(&self) -> Result<Zeroizing<[u8; 32]>> {
        if self.version != PROTOCOL_VERSION {
            bail!("unsupported identity version");
        }
        Ok(Zeroizing::new(decode_array::<32>(&self.encryption_secret)?))
    }

    fn encryption_key(&self) -> Result<StaticSecret> {
        if self.version != PROTOCOL_VERSION {
            bail!("unsupported identity version");
        }
        let secret = Zeroizing::new(decode_array::<32>(&self.encryption_secret)?);
        Ok(StaticSecret::from(*secret))
    }

    /// A separate, domain-separated key for SQLCipher's on-device database.
    /// Never put this key in a CLI argument, log, network frame, or filesystem.
    /// The encrypted identity vault is the only durable home of its inputs.
    /// Rotating this identity changes the database key: export/re-encrypt first.
    pub fn local_database_key(&self) -> Result<zeroize::Zeroizing<[u8; 32]>> {
        if self.version != PROTOCOL_VERSION {
            bail!("unsupported identity version");
        }
        let signing = Zeroizing::new(decode_array::<32>(&self.signing_secret)?);
        let encryption = Zeroizing::new(decode_array::<32>(&self.encryption_secret)?);
        let mut seed = Zeroizing::new([0u8; 64]);
        seed[..32].copy_from_slice(&signing[..]);
        seed[32..].copy_from_slice(&encryption[..]);
        let hkdf = Hkdf::<Sha256>::new(Some(b"AETHER_LOCAL_STORAGE_KEY_V1"), &seed[..]);
        let mut key = Zeroizing::new([0u8; 32]);
        hkdf.expand(b"SQLCipher 4 / aether device database / 0.6", &mut key[..])
            .map_err(|_| anyhow::anyhow!("could not derive local database key"))?;
        Ok(key)
    }

    /// Deterministic ML-KEM-768 static keypair for this identity:
    /// seed64 = HKDF-SHA256(ikm = signing_secret || encryption_secret,
    /// salt = "AETHER_MLKEM768_SEED_V1", info = "") expanded to 64 bytes, then
    /// ML-KEM-768 KeyGen(seed64). Nothing new is stored.
    pub fn kem_keypair(&self) -> Result<KemKeypair> {
        if self.version != PROTOCOL_VERSION {
            bail!("unsupported identity version");
        }
        let signing = Zeroizing::new(decode_array::<32>(&self.signing_secret)?);
        let encryption = Zeroizing::new(decode_array::<32>(&self.encryption_secret)?);
        let mut ikm = Zeroizing::new([0u8; 64]);
        ikm[..32].copy_from_slice(&signing[..]);
        ikm[32..].copy_from_slice(&encryption[..]);
        let mut seed = Zeroizing::new([0u8; 64]);
        Hkdf::<Sha256>::new(Some(b"AETHER_MLKEM768_SEED_V1"), &ikm[..])
            .expand(b"", &mut seed[..])
            .map_err(|_| anyhow::anyhow!("could not derive ML-KEM seed"))?;
        // libcrux zeroizes its own copy of the seed; ours drops zeroized.
        Ok(libcrux_ml_kem::mlkem768::generate_key_pair(*seed))
    }

    pub fn kem_public(&self) -> Result<[u8; KEM_PUBLIC_BYTES]> {
        Ok(*self.kem_keypair()?.pk())
    }

    /// Version-3 card (signed ML-KEM key). Without hints it has none.
    pub fn contact_card(&self) -> Result<ContactCard> {
        self.contact_card_with_hints(&[])
    }

    /// Like `contact_card`, but also signs reachability hints (v3 `.onion`
    /// `host:port` only). Always emits a version-3 card.
    pub fn contact_card_with_hints(&self, hints: &[String]) -> Result<ContactCard> {
        self.build_card(hints, true)
    }

    /// Pre-PQ v1 (no hints) or v2 (hints) card, kept only for interop with old
    /// peers and for downgrade tests. Never use for new pairings.
    #[doc(hidden)]
    pub fn contact_card_classic(&self, hints: &[String]) -> Result<ContactCard> {
        self.build_card(hints, false)
    }

    fn build_card(&self, hints: &[String], pq: bool) -> Result<ContactCard> {
        if hints.len() > MAX_CARD_HINTS {
            bail!("at most {MAX_CARD_HINTS} hints per card");
        }
        for hint in hints {
            validate_onion_hint(hint)?;
        }
        let signing = self.signing_key()?;
        let signing_public = signing.verifying_key().to_bytes();
        let encryption_public = X25519PublicKey::from(&self.encryption_key()?).to_bytes();
        let mut card = ContactCard {
            version: if pq {
                CONTACT_CARD_V3
            } else if hints.is_empty() {
                PROTOCOL_VERSION
            } else {
                CONTACT_CARD_V2
            },
            id: hex::encode(Sha256::digest(signing_public)),
            signing_public: hex::encode(signing_public),
            encryption_public: hex::encode(encryption_public),
            signature: String::new(),
            hints: hints.to_vec(),
            kem_public: if pq {
                hex::encode(self.kem_public()?)
            } else {
                String::new()
            },
        };
        card.signature = hex::encode(signing.sign(&card_binding_bytes(&card)?).to_bytes());
        Ok(card)
    }
}

fn card_binding_bytes(card: &ContactCard) -> Result<Vec<u8>> {
    let signing_public: [u8; 32] = decode_array(&card.signing_public)?;
    let encryption_public: [u8; 32] = decode_array(&card.encryption_public)?;
    // Distinct domains: a v2 signature can never pass as v1 (hint stripping)
    // and a v1 card cannot gain hints.
    let mut bytes = match card.version {
        CONTACT_CARD_V3 => b"AETHER_CONTACT_V3".to_vec(),
        CONTACT_CARD_V2 => b"AETHER_CONTACT_V2".to_vec(),
        _ => b"AETHER_CONTACT_V1".to_vec(),
    };
    bytes.extend_from_slice(&signing_public);
    bytes.extend_from_slice(&encryption_public);
    if card.version == CONTACT_CARD_V3 {
        let kem = card_kem_public(card)?;
        bytes.extend_from_slice(&u16::try_from(kem.len())?.to_be_bytes());
        bytes.extend_from_slice(&kem);
    }
    if card.version >= CONTACT_CARD_V2 {
        bytes.push(u8::try_from(card.hints.len())?);
        for hint in &card.hints {
            bytes.extend_from_slice(&u16::try_from(hint.len())?.to_be_bytes());
            bytes.extend_from_slice(hint.as_bytes());
        }
    }
    Ok(bytes)
}

/// Canonical (lowercase hex), exactly 1184-byte ML-KEM-768 public key that also
/// passes the FIPS 203 encapsulation-key check.
fn card_kem_public(card: &ContactCard) -> Result<[u8; KEM_PUBLIC_BYTES]> {
    let raw: [u8; KEM_PUBLIC_BYTES] = decode_array(&card.kem_public)?;
    if hex::encode(raw) != card.kem_public {
        bail!("kem_public must be lowercase hex");
    }
    if !libcrux_ml_kem::mlkem768::validate_public_key(&raw.into()) {
        bail!("kem_public is not a valid ML-KEM-768 key");
    }
    Ok(raw)
}

impl ContactCard {
    /// The card's ML-KEM-768 public key, validated. Errors on pre-v3 cards.
    pub fn kem_public_bytes(&self) -> Result<[u8; KEM_PUBLIC_BYTES]> {
        if !self.is_pq() {
            bail!("contact card has no ML-KEM key (version {})", self.version);
        }
        card_kem_public(self)
    }
}

/// Accept only `<56 base32 chars>.onion:<port>` whose decoded address ends in
/// the v3 version byte 0x03. (The 2-byte checksum is not recomputed: Tor does.)
pub fn validate_onion_hint(hint: &str) -> Result<()> {
    let bad = || anyhow::anyhow!("hint must be <56-char v3 onion>.onion:<port>");
    let (host, port) = hint.rsplit_once(':').ok_or_else(bad)?;
    let label = host.strip_suffix(".onion").ok_or_else(bad)?;
    if label.len() != 56
        || !label
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
    {
        return Err(bad());
    }
    if port.is_empty()
        || !port.bytes().all(|b| b.is_ascii_digit())
        || port.starts_with('0')
        || port.parse::<u16>().is_err()
    {
        return Err(bad());
    }
    // Last base32 char holds the low 5 bits of the final byte, the one before
    // it the top 3 bits: 0x03 = 000 00011.
    let val = |b: u8| if b >= b'a' { b - b'a' } else { b - b'2' + 26 };
    let bytes = label.as_bytes();
    if val(bytes[55]) | ((val(bytes[54]) & 7) << 5) != 3 {
        bail!("not a v3 onion address (version byte)");
    }
    Ok(())
}

impl ContactCard {
    /// Checks integrity and the signing-to-encryption-key binding, but NOT
    /// whether this card actually belongs to the person you intend to talk to.
    pub fn verify(&self) -> Result<()> {
        match self.version {
            PROTOCOL_VERSION if self.hints.is_empty() && self.kem_public.is_empty() => {}
            CONTACT_CARD_V2
                if !self.hints.is_empty()
                    && self.hints.len() <= MAX_CARD_HINTS
                    && self.kem_public.is_empty() =>
            {
                self.hints.iter().try_for_each(|h| validate_onion_hint(h))?;
            }
            CONTACT_CARD_V3 if self.hints.len() <= MAX_CARD_HINTS => {
                self.hints.iter().try_for_each(|h| validate_onion_hint(h))?;
            }
            _ => bail!("unsupported contact version"),
        }
        let signing_bytes: [u8; 32] = decode_array(&self.signing_public)?;
        let expected_id = hex::encode(Sha256::digest(signing_bytes));
        if self.id != expected_id {
            bail!("contact ID does not match signing key");
        }
        let signature_bytes: [u8; 64] = decode_array(&self.signature)?;
        let verifier = VerifyingKey::from_bytes(&signing_bytes)?;
        verifier
            .verify_strict(
                &card_binding_bytes(self)?,
                &Signature::from_bytes(&signature_bytes),
            )
            .context("contact signature invalid")
    }
}

/// Sign only after the recipient has durably recorded the envelope locally.
/// A valid receipt attests acceptance, NOT that a human read the message.
pub fn sign_receipt(recipient: &Identity, envelope: &Envelope) -> Result<DeliveryReceipt> {
    let recipient_id = recipient.contact_card()?.id;
    if envelope.to != recipient_id {
        bail!("cannot acknowledge a different recipient");
    }
    let mut receipt = DeliveryReceipt {
        version: PROTOCOL_VERSION,
        message_id: envelope.message_id.clone(),
        from: recipient_id,
        to: envelope.from.clone(),
        signature: String::new(),
    };
    receipt.signature = hex::encode(
        recipient
            .signing_key()?
            .sign(&receipt_bytes(&receipt)?)
            .to_bytes(),
    );
    Ok(receipt)
}

/// Authentication prevents a network attacker from forging successful delivery.
pub fn verify_receipt(
    receipt: &DeliveryReceipt,
    envelope: &Envelope,
    trusted_recipient: &ContactCard,
) -> Result<()> {
    trusted_recipient.verify()?;
    if receipt.message_id != envelope.message_id
        || receipt.from != envelope.to
        || receipt.to != envelope.from
        || receipt.from != trusted_recipient.id
    {
        bail!("receipt does not match sent envelope and trusted recipient");
    }
    let sig: [u8; 64] = decode_array(&receipt.signature)?;
    let verifying_bytes: [u8; 32] = decode_array(&trusted_recipient.signing_public)?;
    VerifyingKey::from_bytes(&verifying_bytes)?
        .verify_strict(&receipt_bytes(receipt)?, &Signature::from_bytes(&sig))
        .context("invalid delivery receipt signature")
}

/// Signature is domain separated from the original v1 delivery receipt.
pub fn sign_ratchet_receipt(
    recipient: &Identity,
    message_id: &str,
    sender_id: &str,
    packet_sha256: &str,
) -> Result<crate::protocol::RatchetReceipt> {
    let mut receipt = crate::protocol::RatchetReceipt {
        version: 2,
        message_id: message_id.to_owned(),
        from: recipient.contact_card()?.id,
        to: sender_id.to_owned(),
        packet_sha256: packet_sha256.to_owned(),
        signature: String::new(),
    };
    let bytes = crate::protocol::ratchet_receipt_bytes(&receipt)?;
    receipt.signature = hex::encode(recipient.signing_key()?.sign(&bytes).to_bytes());
    Ok(receipt)
}

pub fn verify_ratchet_receipt(
    receipt: &crate::protocol::RatchetReceipt,
    message_id: &str,
    sender_id: &str,
    trusted_recipient: &ContactCard,
    packet_sha256: &str,
) -> Result<()> {
    trusted_recipient.verify()?;
    if receipt.version != 2
        || receipt.message_id != message_id
        || receipt.to != sender_id
        || receipt.from != trusted_recipient.id
        || receipt.packet_sha256 != packet_sha256
    {
        bail!("ratchet delivery receipt does not bind the intended recipient and ciphertext");
    }
    let payload = crate::protocol::ratchet_receipt_bytes(receipt)?;
    let signature: [u8; 64] = decode_array(&receipt.signature)?;
    let public: [u8; 32] = decode_array(&trusted_recipient.signing_public)?;
    VerifyingKey::from_bytes(&public)?
        .verify_strict(&payload, &Signature::from_bytes(&signature))
        .context("invalid signed ratchet delivery receipt")
}

/// Only the owner's unlocked identity may sign advertisements for its ports.
/// The IP address is deliberately NOT advertised: receivers use the packet's
/// observed source address to avoid arbitrary attacker-supplied addresses.
pub fn sign_lan_beacon(
    identity: &Identity,
    tcp_port: u16,
    udp_port: Option<u16>,
    now_ms: u64,
) -> Result<LanBeacon> {
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let mut beacon = LanBeacon {
        version: PROTOCOL_VERSION,
        peer_id: identity.contact_card()?.id,
        tcp_port,
        udp_port,
        issued_at_ms: now_ms,
        nonce: hex::encode(nonce),
        signature: String::new(),
    };
    beacon.signature = hex::encode(
        identity
            .signing_key()?
            .sign(&lan_beacon_bytes(&beacon)?)
            .to_bytes(),
    );
    Ok(beacon)
}

/// Verify only against a contact card that the local user ALREADY pinned.
/// 120s clock skew tolerance. A captured valid beacon can still be replayed
/// during this interval to deny service; it cannot forge a delivery receipt.
pub fn verify_lan_beacon(beacon: &LanBeacon, pinned: &ContactCard, now_ms: u64) -> Result<()> {
    pinned.verify()?;
    if beacon.peer_id != pinned.id {
        bail!("LAN sender is not the pinned contact");
    }
    if beacon.issued_at_ms.abs_diff(now_ms) > 120_000 {
        bail!("stale or future LAN announcement");
    }
    let bytes = lan_beacon_bytes(beacon)?;
    let sig: [u8; 64] = decode_array(&beacon.signature)?;
    let pubkey: [u8; 32] = decode_array(&pinned.signing_public)?;
    VerifyingKey::from_bytes(&pubkey)?
        .verify_strict(&bytes, &Signature::from_bytes(&sig))
        .context("invalid LAN discovery signature")
}

fn derive_message_key(shared_secret: &[u8; 32], header: &[u8]) -> Result<[u8; 32]> {
    if shared_secret.iter().all(|b| *b == 0) {
        bail!("invalid X25519 shared secret");
    }
    let hkdf = Hkdf::<Sha256>::new(Some(b"AETHER_MESSAGE_KDF_V1"), shared_secret);
    let mut key = [0u8; 32];
    hkdf.expand(header, &mut key)
        .map_err(|_| anyhow::anyhow!("HKDF expansion failed"))?;
    Ok(key)
}

/// One-way asynchronous encryption for a recipient's static X25519 public key.
/// IMPORTANT: this does not offer post-compromise security or Signal-ratchet
/// forward secrecy if the recipient's static private key is later disclosed.
pub fn encrypt_message(
    sender: &Identity,
    recipient: &ContactCard,
    plaintext: &str,
) -> Result<Envelope> {
    recipient.verify()?;
    if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT_BYTES {
        bail!("message must be 1..={MAX_PLAINTEXT_BYTES} UTF-8 bytes");
    }
    let sender_card = sender.contact_card()?;
    let recipient_public: [u8; 32] = decode_array(&recipient.encryption_public)?;

    let ephemeral_secret = StaticSecret::random_from_rng(OsRng);
    let ephemeral_public = X25519PublicKey::from(&ephemeral_secret);
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;

    let mut envelope = Envelope {
        version: PROTOCOL_VERSION,
        message_id: Uuid::new_v4().to_string(),
        from: sender_card.id,
        to: recipient.id.clone(),
        sent_at_ms: timestamp,
        ephemeral_public: hex::encode(ephemeral_public.to_bytes()),
        nonce: hex::encode(nonce_bytes),
        ciphertext: String::new(),
        signature: String::new(),
    };
    let header = header_bytes(&envelope)?;
    let shared = ephemeral_secret.diffie_hellman(&X25519PublicKey::from(recipient_public));
    let message_key = derive_message_key(shared.as_bytes(), &header)?;
    let ciphertext = ChaCha20Poly1305::new(Key::from_slice(&message_key))
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext.as_bytes(),
                aad: &header,
            },
        )
        .map_err(|_| anyhow::anyhow!("message encryption failed"))?;
    envelope.ciphertext = hex::encode(&ciphertext);

    let mut signed_bytes = header;
    signed_bytes.extend_from_slice(&ciphertext);
    envelope.signature = hex::encode(sender.signing_key()?.sign(&signed_bytes).to_bytes());
    Ok(envelope)
}

pub fn decrypt_message(
    recipient: &Identity,
    trusted_sender: &ContactCard,
    envelope: &Envelope,
) -> Result<String> {
    trusted_sender.verify()?;
    crate::protocol::validate_envelope(envelope)?;
    if envelope.from != trusted_sender.id {
        bail!("sender does not match trusted contact");
    }
    if envelope.to != recipient.contact_card()?.id {
        bail!("recipient identity mismatch");
    }

    let header = header_bytes(envelope)?;
    let ciphertext = hex::decode(&envelope.ciphertext)?;
    let sender_public: [u8; 32] = decode_array(&trusted_sender.signing_public)?;
    let signature_bytes: [u8; 64] = decode_array(&envelope.signature)?;
    let mut signed_bytes = header.clone();
    signed_bytes.extend_from_slice(&ciphertext);
    VerifyingKey::from_bytes(&sender_public)?
        .verify_strict(&signed_bytes, &Signature::from_bytes(&signature_bytes))
        .context("message signature invalid")?;

    let ephemeral_bytes: [u8; 32] = decode_array(&envelope.ephemeral_public)?;
    let nonce_bytes: [u8; 12] = decode_array(&envelope.nonce)?;
    let shared = recipient
        .encryption_key()?
        .diffie_hellman(&X25519PublicKey::from(ephemeral_bytes));
    let key = derive_message_key(shared.as_bytes(), &header)?;
    let plain = ChaCha20Poly1305::new(Key::from_slice(&key))
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ciphertext,
                aad: &header,
            },
        )
        .map_err(|_| anyhow::anyhow!("authentication or decryption failed"))?;
    Ok(String::from_utf8(plain)?)
}

/// Pairwise epoch-specific discovery tag. The shared X25519 secret is never
/// transmitted. The sender's public fingerprint is an HKDF context, NOT a
/// network field. This hides stable fingerprints from passive LAN observers,
/// but does not hide IP addresses, traffic timing, or peer counts.
pub fn discovery_tag(
    self_identity: &Identity,
    counterpart: &ContactCard,
    sender_id: &str,
    now_ms: u64,
) -> Result<String> {
    counterpart.verify()?;
    let sender: [u8; 32] = decode_array(sender_id)?;
    let expected_self = self_identity.contact_card()?.id;
    if sender_id != expected_self && sender_id != counterpart.id {
        bail!("discovery tag requires a member of this pinned pair");
    }
    let peer_key: [u8; 32] = decode_array(&counterpart.encryption_public)?;
    let shared = self_identity
        .encryption_key()?
        .diffie_hellman(&X25519PublicKey::from(peer_key));
    if shared.as_bytes().iter().all(|byte| *byte == 0) {
        bail!("invalid peer discovery key");
    }
    let kdf = Hkdf::<Sha256>::new(Some(b"AETHER_PAIRWISE_DISCOVERY_V2"), shared.as_bytes());
    let mut info = b"LAN_TOKEN_SENDER_EPOCH_V2".to_vec();
    info.extend_from_slice(&sender);
    info.extend_from_slice(&(now_ms / crate::protocol::DISCOVERY_EPOCH_MS).to_be_bytes());
    let mut token = [0u8; 16];
    kdf.expand(&info, &mut token)
        .map_err(|_| anyhow::anyhow!("cannot derive discovery tag"))?;
    Ok(hex::encode(token))
}

fn check_discovery_time(issued_ms: u64, now_ms: u64) -> Result<()> {
    if issued_ms.abs_diff(now_ms) > 60_000 {
        bail!("stale or future private discovery frame");
    }
    Ok(())
}

/// Exactly one packet per pinned contact (a larger contact list produces more
/// visible packet traffic). `recipient` never appears in the packet.
pub fn sign_private_lan_beacon(
    identity: &Identity,
    recipient: &ContactCard,
    tcp_port: u16,
    udp_port: Option<u16>,
    now_ms: u64,
) -> Result<crate::protocol::PrivateLanBeacon> {
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let mut beacon = crate::protocol::PrivateLanBeacon {
        version: crate::protocol::PRIVATE_DISCOVERY_VERSION,
        tag: discovery_tag(identity, recipient, &identity.contact_card()?.id, now_ms)?,
        tcp_port,
        udp_port,
        issued_at_ms: now_ms,
        nonce: hex::encode(nonce),
        signature: String::new(),
    };
    beacon.signature = hex::encode(
        identity
            .signing_key()?
            .sign(&crate::protocol::private_beacon_bytes(&beacon)?)
            .to_bytes(),
    );
    Ok(beacon)
}

pub fn verify_private_lan_beacon(
    beacon: &crate::protocol::PrivateLanBeacon,
    receiver: &Identity,
    pinned_sender: &ContactCard,
    now_ms: u64,
) -> Result<()> {
    pinned_sender.verify()?;
    check_discovery_time(beacon.issued_at_ms, now_ms)?;
    let expected = discovery_tag(
        receiver,
        pinned_sender,
        &pinned_sender.id,
        beacon.issued_at_ms,
    )?;
    if beacon.tag != expected {
        bail!("private discovery token does not match this contact");
    }
    let signature: [u8; 64] = decode_array(&beacon.signature)?;
    let public_key: [u8; 32] = decode_array(&pinned_sender.signing_public)?;
    VerifyingKey::from_bytes(&public_key)?
        .verify_strict(
            &crate::protocol::private_beacon_bytes(beacon)?,
            &Signature::from_bytes(&signature),
        )
        .context("invalid private discovery signature")
}

/// A fresh signed request gives the contacted device proof of a pinned caller.
pub fn sign_discovery_challenge(
    identity: &Identity,
    recipient: &ContactCard,
    now_ms: u64,
) -> Result<crate::protocol::DiscoveryChallenge> {
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    let mut request = crate::protocol::DiscoveryChallenge {
        version: crate::protocol::PRIVATE_DISCOVERY_VERSION,
        tag: discovery_tag(identity, recipient, &identity.contact_card()?.id, now_ms)?,
        issued_at_ms: now_ms,
        challenge: hex::encode(nonce),
        signature: String::new(),
    };
    request.signature = hex::encode(
        identity
            .signing_key()?
            .sign(&crate::protocol::discovery_challenge_bytes(&request)?)
            .to_bytes(),
    );
    Ok(request)
}

pub fn verify_discovery_challenge(
    request: &crate::protocol::DiscoveryChallenge,
    receiver: &Identity,
    pinned_caller: &ContactCard,
    now_ms: u64,
) -> Result<()> {
    pinned_caller.verify()?;
    check_discovery_time(request.issued_at_ms, now_ms)?;
    if request.tag
        != discovery_tag(
            receiver,
            pinned_caller,
            &pinned_caller.id,
            request.issued_at_ms,
        )?
    {
        bail!("challenge token does not match pinned caller");
    }
    let signature: [u8; 64] = decode_array(&request.signature)?;
    let public_key: [u8; 32] = decode_array(&pinned_caller.signing_public)?;
    VerifyingKey::from_bytes(&public_key)?
        .verify_strict(
            &crate::protocol::discovery_challenge_bytes(request)?,
            &Signature::from_bytes(&signature),
        )
        .context("invalid discovery challenge signature")
}

pub fn sign_discovery_proof(
    identity: &Identity,
    requester: &ContactCard,
    request: &crate::protocol::DiscoveryChallenge,
    now_ms: u64,
) -> Result<crate::protocol::DiscoveryProof> {
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let mut proof = crate::protocol::DiscoveryProof {
        version: crate::protocol::PRIVATE_DISCOVERY_VERSION,
        tag: discovery_tag(identity, requester, &identity.contact_card()?.id, now_ms)?,
        issued_at_ms: now_ms,
        challenge: request.challenge.clone(),
        responder_nonce: hex::encode(nonce),
        signature: String::new(),
    };
    proof.signature = hex::encode(
        identity
            .signing_key()?
            .sign(&crate::protocol::discovery_proof_bytes(&proof)?)
            .to_bytes(),
    );
    Ok(proof)
}

pub fn verify_discovery_proof(
    proof: &crate::protocol::DiscoveryProof,
    request: &crate::protocol::DiscoveryChallenge,
    verifier: &Identity,
    expected_responder: &ContactCard,
    now_ms: u64,
) -> Result<()> {
    expected_responder.verify()?;
    check_discovery_time(proof.issued_at_ms, now_ms)?;
    if proof.challenge != request.challenge {
        bail!("discovery proof was for a different challenge");
    }
    if proof.tag
        != discovery_tag(
            verifier,
            expected_responder,
            &expected_responder.id,
            proof.issued_at_ms,
        )?
    {
        bail!("discovery proof token does not match pinned peer");
    }
    let signature: [u8; 64] = decode_array(&proof.signature)?;
    let public_key: [u8; 32] = decode_array(&expected_responder.signing_public)?;
    VerifyingKey::from_bytes(&public_key)?
        .verify_strict(
            &crate::protocol::discovery_proof_bytes(proof)?,
            &Signature::from_bytes(&signature),
        )
        .context("invalid live discovery proof signature")
}

/// Dedicated binding of an Olm identity and one-time key to the *existing*
/// independently verified Aether Ed25519 contact identity. Not a general
/// arbitrary-message signing API.
fn olm_binding_bytes(
    ratchet_identity: &[u8; 32],
    one_time_key: &[u8; 32],
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut data = b"AETHER_PINNED_OLM_PREKEY_V1".to_vec();
    data.extend_from_slice(ratchet_identity);
    data.extend_from_slice(one_time_key);
    data.extend_from_slice(&issued_at_ms.to_be_bytes());
    data.extend_from_slice(&expires_at_ms.to_be_bytes());
    data
}

impl Identity {
    pub fn sign_olm_prekey(
        &self,
        ratchet_identity: &[u8; 32],
        one_time_key: &[u8; 32],
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<String> {
        if expires_at_ms <= issued_at_ms {
            bail!("invalid prekey expiry");
        }
        let payload =
            olm_binding_bytes(ratchet_identity, one_time_key, issued_at_ms, expires_at_ms);
        Ok(hex::encode(self.signing_key()?.sign(&payload).to_bytes()))
    }
}

pub fn verify_olm_prekey(
    pinned: &ContactCard,
    ratchet_identity: &[u8; 32],
    one_time_key: &[u8; 32],
    issued_at_ms: u64,
    expires_at_ms: u64,
    signature: &str,
) -> Result<()> {
    pinned.verify()?;
    if expires_at_ms <= issued_at_ms {
        bail!("invalid prekey expiry");
    }
    let sign_key: [u8; 32] = decode_array(&pinned.signing_public)?;
    let signature: [u8; 64] = decode_array(signature)?;
    let bytes = olm_binding_bytes(ratchet_identity, one_time_key, issued_at_ms, expires_at_ms);
    VerifyingKey::from_bytes(&sign_key)?
        .verify_strict(&bytes, &Signature::from_bytes(&signature))
        .context("ratchet prekey was not signed by the pinned contact")
}

/// V3 binding (PQXDH-style hybrid): additionally covers the one-time ML-KEM-768
/// encapsulation key. Every variable field is length-prefixed (u32 BE).
fn olm_binding_bytes_v3(
    ratchet_identity: &[u8; 32],
    one_time_key: &[u8; 32],
    kem_public: &[u8],
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut data = Vec::new();
    for field in [
        b"AETHER_PINNED_OLM_PREKEY_V3".as_slice(),
        ratchet_identity,
        one_time_key,
        kem_public,
        &issued_at_ms.to_be_bytes(),
        &expires_at_ms.to_be_bytes(),
    ] {
        data.extend_from_slice(&(field.len() as u32).to_be_bytes());
        data.extend_from_slice(field);
    }
    data
}

impl Identity {
    pub fn sign_olm_prekey_v3(
        &self,
        ratchet_identity: &[u8; 32],
        one_time_key: &[u8; 32],
        kem_public: &[u8],
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<String> {
        if expires_at_ms <= issued_at_ms {
            bail!("invalid prekey expiry");
        }
        let payload = olm_binding_bytes_v3(
            ratchet_identity,
            one_time_key,
            kem_public,
            issued_at_ms,
            expires_at_ms,
        );
        Ok(hex::encode(self.signing_key()?.sign(&payload).to_bytes()))
    }
}

pub fn verify_olm_prekey_v3(
    pinned: &ContactCard,
    ratchet_identity: &[u8; 32],
    one_time_key: &[u8; 32],
    kem_public: &[u8],
    issued_at_ms: u64,
    expires_at_ms: u64,
    signature: &str,
) -> Result<()> {
    pinned.verify()?;
    if expires_at_ms <= issued_at_ms {
        bail!("invalid prekey expiry");
    }
    let sign_key: [u8; 32] = decode_array(&pinned.signing_public)?;
    let signature: [u8; 64] = decode_array(signature)?;
    let bytes = olm_binding_bytes_v3(
        ratchet_identity,
        one_time_key,
        kem_public,
        issued_at_ms,
        expires_at_ms,
    );
    VerifyingKey::from_bytes(&sign_key)?
        .verify_strict(&bytes, &Signature::from_bytes(&signature))
        .context("ratchet prekey was not signed by the pinned contact")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn onion(first: char) -> String {
        format!("{first}{}d.onion:7878", "a".repeat(54))
    }

    #[test]
    fn classic_card_without_hints_is_unchanged_v1() {
        let card = Identity::generate().contact_card_classic(&[]).unwrap();
        assert_eq!(card.version, 1);
        let json = serde_json::to_string(&card).unwrap();
        assert!(!json.contains("hints"));
        let back: ContactCard = serde_json::from_str(&json).unwrap();
        back.verify().unwrap();
    }

    #[test]
    fn signed_onion_hint_cannot_be_swapped_stripped_or_added() {
        let id = Identity::generate();
        let card = id.contact_card_classic(&[onion('a')]).unwrap();
        assert_eq!(card.version, 2);
        card.verify().unwrap();
        let back: ContactCard =
            serde_json::from_str(&serde_json::to_string(&card).unwrap()).unwrap();
        back.verify().unwrap();
        let mut swapped = card.clone();
        swapped.hints = vec![onion('b')];
        assert!(swapped.verify().is_err());
        let mut stripped = card.clone();
        stripped.hints.clear();
        assert!(stripped.verify().is_err());
        stripped.version = 1;
        assert!(stripped.verify().is_err());
        let mut added = id.contact_card_classic(&[]).unwrap();
        added.hints = vec![onion('a')];
        assert!(added.verify().is_err());
        added.version = 2;
        assert!(added.verify().is_err());
    }

    #[test]
    fn default_card_is_v3_and_signature_covers_kem_public_and_hints() {
        let id = Identity::generate();
        let card = id.contact_card_with_hints(&[onion('a')]).unwrap();
        assert_eq!((card.version, card.is_pq()), (3, true));
        assert_eq!(card.kem_public.len(), 2 * KEM_PUBLIC_BYTES);
        card.verify().unwrap();
        assert_eq!(card.kem_public_bytes().unwrap(), id.kem_public().unwrap());
        let back: ContactCard =
            serde_json::from_str(&serde_json::to_string(&card).unwrap()).unwrap();
        assert_eq!(back, card);
        back.verify().unwrap();
        // Flip one hex nibble of kem_public: signature must fail.
        let mut flipped = card.clone();
        let mut chars: Vec<char> = flipped.kem_public.chars().collect();
        chars[10] = if chars[10] == '0' { '1' } else { '0' };
        flipped.kem_public = chars.into_iter().collect();
        assert!(flipped.verify().is_err());
        // Swapping in another identity's valid KEM key fails too.
        let mut swapped = card.clone();
        swapped.kem_public = hex::encode(Identity::generate().kem_public().unwrap());
        assert!(swapped.verify().is_err());
        // Stripping the KEM key / downgrading the version fails.
        let mut stripped = card.clone();
        stripped.kem_public.clear();
        assert!(stripped.verify().is_err());
        stripped.version = 2;
        assert!(stripped.verify().is_err());
        let mut as_v2 = card.clone();
        as_v2.version = 2;
        assert!(as_v2.verify().is_err());
        // Hints are still signed under v3.
        let mut hint = card.clone();
        hint.hints = vec![onion('b')];
        assert!(hint.verify().is_err());
        // Uppercase hex of the same key is rejected (canonical form only).
        let mut upper = card.clone();
        upper.kem_public = upper.kem_public.to_uppercase();
        assert!(upper.verify().is_err());
        // Classic cards cannot smuggle a KEM key.
        let mut v1 = id.contact_card_classic(&[]).unwrap();
        v1.kem_public = card.kem_public.clone();
        assert!(v1.verify().is_err());
        // V1/V2/V3 signatures are domain separated.
        id.contact_card_classic(&[]).unwrap().verify().unwrap();
        assert!(!id.contact_card_classic(&[]).unwrap().is_pq());
    }

    #[test]
    fn kem_keypair_is_deterministic_per_identity_and_differs_across() {
        let (a, b) = (Identity::generate(), Identity::generate());
        let (pk1, pk2) = (a.kem_public().unwrap(), a.kem_public().unwrap());
        assert_eq!(pk1, pk2);
        assert_eq!(a.kem_keypair().unwrap().sk(), a.kem_keypair().unwrap().sk());
        assert_ne!(pk1, b.kem_public().unwrap());
        // Works end to end: encaps to pk, decaps with the derived private key.
        let kp = a.kem_keypair().unwrap();
        let (ct, ss) = libcrux_ml_kem::mlkem768::encapsulate(kp.public_key(), [7u8; 32]);
        assert_eq!(
            libcrux_ml_kem::mlkem768::decapsulate(kp.private_key(), &ct),
            ss
        );
        // Changing either secret changes the KEM key (both feed the seed).
        let mut c = Identity::generate();
        c.signing_secret = a.signing_secret.clone();
        assert_ne!(c.kem_public().unwrap(), pk1);
        c.encryption_secret = a.encryption_secret.clone();
        assert_eq!(c.kem_public().unwrap(), pk1);
    }

    #[test]
    fn onion_hint_validation() {
        assert!(validate_onion_hint(&onion('a')).is_ok());
        for bad in [
            "example.com:80".to_string(),
            "abc.onion:80".to_string(),
            format!("{}.onion", "a".repeat(55) + "d"),
            format!("{}.onion:0", "a".repeat(55) + "d"),
            format!("{}.onion:65536", "a".repeat(55) + "d"),
            format!("{}.onion:80", "a".repeat(56)),
            format!("{}.onion:80", "A".repeat(55) + "d"),
            format!("{}.onion:80", "1".repeat(55) + "d"),
        ] {
            assert!(validate_onion_hint(&bad).is_err(), "{bad}");
        }
        assert!(Identity::generate()
            .contact_card_with_hints(&["evil.com:1".into()])
            .is_err());
    }

    #[test]
    fn signed_lan_beacon_requires_existing_identity_and_fresh_fields() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let now = 1_800_000_000_000u64;
        let good = sign_lan_beacon(&alice, 7878, Some(7879), now).unwrap();
        verify_lan_beacon(&good, &alice.contact_card().unwrap(), now).unwrap();
        assert!(verify_lan_beacon(&good, &bob.contact_card().unwrap(), now).is_err());
        assert!(verify_lan_beacon(&good, &alice.contact_card().unwrap(), now + 120_001).is_err());
        let mut changed = good.clone();
        changed.tcp_port = 9000;
        assert!(verify_lan_beacon(&changed, &alice.contact_card().unwrap(), now).is_err());
        let mut changed = good.clone();
        changed.nonce = "00".repeat(16);
        assert!(verify_lan_beacon(&changed, &alice.contact_card().unwrap(), now).is_err());
        let mut changed = good.clone();
        changed.udp_port = Some(0);
        assert!(verify_lan_beacon(&changed, &alice.contact_card().unwrap(), now).is_err());
    }

    #[test]
    fn private_discovery_tags_rotate_and_never_broadcast_fingerprints() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let charlie = Identity::generate();
        let now = 1_800_000_005_000u64;
        let alice_card = alice.contact_card().unwrap();
        let bob_card = bob.contact_card().unwrap();
        let charlie_card = charlie.contact_card().unwrap();
        let beacon = sign_private_lan_beacon(&alice, &bob_card, 7878, Some(7879), now).unwrap();
        verify_private_lan_beacon(&beacon, &bob, &alice_card, now).unwrap();
        assert_eq!(
            beacon.tag,
            discovery_tag(&bob, &alice_card, &alice_card.id, now).unwrap()
        );
        assert_ne!(
            beacon.tag,
            sign_private_lan_beacon(&alice, &charlie_card, 7878, None, now)
                .unwrap()
                .tag
        );
        assert_ne!(
            beacon.tag,
            sign_private_lan_beacon(&alice, &bob_card, 7878, None, now + 31_000)
                .unwrap()
                .tag
        );
        assert!(verify_private_lan_beacon(&beacon, &charlie, &alice_card, now).is_err());
        let wire = serde_json::to_string(&beacon).unwrap();
        assert!(!wire.contains("peer_id"));
        assert!(!wire.contains(&alice_card.id));
        assert!(!wire.contains(&bob_card.id));
        assert!(!wire.contains(&alice_card.signing_public));
        assert!(!wire.contains(&bob_card.signing_public));
        let mut altered = beacon.clone();
        altered.tcp_port += 1;
        assert!(verify_private_lan_beacon(&altered, &bob, &alice_card, now).is_err());
        assert!(verify_private_lan_beacon(&beacon, &bob, &alice_card, now + 61_000).is_err());
    }

    #[test]
    fn challenge_and_proof_bind_both_pinned_identities_and_a_fresh_nonce() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let charlie = Identity::generate();
        let now = 1_800_000_005_000u64;
        let request = sign_discovery_challenge(&alice, &bob.contact_card().unwrap(), now).unwrap();
        verify_discovery_challenge(&request, &bob, &alice.contact_card().unwrap(), now).unwrap();
        assert!(verify_discovery_challenge(
            &request,
            &charlie,
            &alice.contact_card().unwrap(),
            now
        )
        .is_err());
        let proof =
            sign_discovery_proof(&bob, &alice.contact_card().unwrap(), &request, now).unwrap();
        verify_discovery_proof(&proof, &request, &alice, &bob.contact_card().unwrap(), now)
            .unwrap();
        assert!(verify_discovery_proof(
            &proof,
            &request,
            &alice,
            &charlie.contact_card().unwrap(),
            now
        )
        .is_err());
        let changed_request =
            sign_discovery_challenge(&alice, &bob.contact_card().unwrap(), now).unwrap();
        assert!(verify_discovery_proof(
            &proof,
            &changed_request,
            &alice,
            &bob.contact_card().unwrap(),
            now
        )
        .is_err());
        let mut changed_proof = proof.clone();
        changed_proof.responder_nonce = "00".repeat(16);
        assert!(verify_discovery_proof(
            &changed_proof,
            &request,
            &alice,
            &bob.contact_card().unwrap(),
            now
        )
        .is_err());
    }

    #[test]
    fn database_key_is_stable_local_and_distinct_between_identities() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let first = alice.local_database_key().unwrap();
        let repeated = alice.local_database_key().unwrap();
        assert_eq!(&first[..], &repeated[..]);
        assert_ne!(&first[..], &bob.local_database_key().unwrap()[..]);
        assert!(first.iter().any(|x| *x != 0));
    }

    #[test]
    fn encryption_roundtrip_with_offline_recipient() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let envelope =
            encrypt_message(&alice, &bob.contact_card().unwrap(), "hello from Rust 🦀").unwrap();
        assert_eq!(
            decrypt_message(&bob, &alice.contact_card().unwrap(), &envelope).unwrap(),
            "hello from Rust 🦀"
        );
    }

    #[test]
    fn ciphertext_tampering_fails_authentication() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let mut envelope = encrypt_message(&alice, &bob.contact_card().unwrap(), "hello").unwrap();
        envelope.ciphertext.replace_range(0..2, "ff");
        assert!(decrypt_message(&bob, &alice.contact_card().unwrap(), &envelope).is_err());
    }

    #[test]
    fn changing_signed_metadata_is_rejected() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let mut envelope = encrypt_message(&alice, &bob.contact_card().unwrap(), "hello").unwrap();
        envelope.sent_at_ms += 1;
        assert!(decrypt_message(&bob, &alice.contact_card().unwrap(), &envelope).is_err());
    }

    #[test]
    fn wrong_recipient_and_sender_are_rejected() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let charlie = Identity::generate();
        let e = encrypt_message(&alice, &bob.contact_card().unwrap(), "hello").unwrap();
        assert!(decrypt_message(&charlie, &alice.contact_card().unwrap(), &e).is_err());
        assert!(decrypt_message(&bob, &charlie.contact_card().unwrap(), &e).is_err());
    }

    #[test]
    fn tampered_contact_card_is_rejected() {
        let alice = Identity::generate();
        let mut card = alice.contact_card().unwrap();
        card.encryption_public = "ff".repeat(32);
        assert!(card.verify().is_err());
    }

    #[test]
    fn only_recipient_can_sign_matching_delivery_receipt() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let charlie = Identity::generate();
        let e = encrypt_message(&alice, &bob.contact_card().unwrap(), "hello").unwrap();
        let receipt = sign_receipt(&bob, &e).unwrap();
        verify_receipt(&receipt, &e, &bob.contact_card().unwrap()).unwrap();
        assert!(verify_receipt(&receipt, &e, &charlie.contact_card().unwrap()).is_err());
        let mut fake = receipt.clone();
        fake.message_id = Uuid::new_v4().to_string();
        assert!(verify_receipt(&fake, &e, &bob.contact_card().unwrap()).is_err());
        assert!(sign_receipt(&charlie, &e).is_err());
    }
}
