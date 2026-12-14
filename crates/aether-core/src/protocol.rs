use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use tokio_util::codec::LengthDelimitedCodec;
use uuid::Uuid;

pub const PROTOCOL_VERSION: u8 = 1;
/// Contact-card format that also signs reachability hints (`.onion` addresses).
/// Cards without hints stay version 1 and are byte-for-byte unchanged.
pub const CONTACT_CARD_V2: u8 = 2;
/// Contact-card format that additionally signs an ML-KEM-768 public key
/// (`kem_public`), making the contact "PQ-pinned". Emitted by default.
pub const CONTACT_CARD_V3: u8 = 3;
/// ML-KEM-768 encapsulation key and ciphertext sizes (FIPS 203).
pub const KEM_PUBLIC_BYTES: usize = 1184;
pub const KEM_CIPHERTEXT_BYTES: usize = 1088;
pub const MAX_CARD_HINTS: usize = 4;
pub const MAX_FRAME_BYTES: usize = 65_536;
pub const MAX_PLAINTEXT_BYTES: usize = 2_048;
pub const MAX_CIPHERTEXT_BYTES: usize = MAX_PLAINTEXT_BYTES + 16;

/// Self-signed, portable identity. Verify its fingerprint independently.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContactCard {
    pub version: u8,
    pub id: String,
    pub signing_public: String,
    pub encryption_public: String,
    pub signature: String,
    /// Optional signed reachability hints, e.g. `<56 chars>.onion:7878`.
    /// Empty (and omitted from JSON) for version-1 cards.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hints: Vec<String>,
    /// Hex of the 1184-byte ML-KEM-768 static public key. Present (and signed)
    /// only on version-3 cards; empty and omitted from JSON otherwise.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kem_public: String,
}

impl ContactCard {
    /// True for a card that carries a signed ML-KEM key (version 3).
    pub fn is_pq(&self) -> bool {
        self.version >= CONTACT_CARD_V3
    }
}

/// Only ciphertext and visible routing metadata are transmitted or persisted.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Envelope {
    pub version: u8,
    pub message_id: String,
    pub from: String,
    pub to: String,
    pub sent_at_ms: u64,
    pub ephemeral_public: String,
    pub nonce: String,
    pub ciphertext: String,
    pub signature: String,
}

/// Recipient-generated proof of local acceptance of a specific message ID.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeliveryReceipt {
    pub version: u8,
    pub message_id: String,
    pub from: String, // acknowledging recipient
    pub to: String,   // original sender
    pub signature: String,
}

/// v2 ratcheted delivery acknowledgement; signed after durable inbox commit.
/// Includes the SHA-256 of the entire v2 packet so no other packet can reuse it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RatchetReceipt {
    pub version: u8,
    pub message_id: String,
    pub from: String,
    pub to: String,
    pub packet_sha256: String,
    pub signature: String,
}

pub(crate) fn ratchet_receipt_bytes(r: &RatchetReceipt) -> Result<Vec<u8>> {
    if r.version != 2 {
        bail!("unsupported v2 receipt version");
    }
    let id = Uuid::parse_str(&r.message_id)?;
    let from: [u8; 32] = decode_array(&r.from)?;
    let to: [u8; 32] = decode_array(&r.to)?;
    let hash: [u8; 32] = decode_array(&r.packet_sha256)?;
    let mut result = b"AETHER_RATCHET_DELIVERY_RECEIPT_V2".to_vec();
    result.extend_from_slice(id.as_bytes());
    result.extend_from_slice(&from);
    result.extend_from_slice(&to);
    result.extend_from_slice(&hash);
    Ok(result)
}

/// Opt-in LAN advertisements reveal a stable public device fingerprint to the
/// local network. They do NOT establish contacts or carry chat messages.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LanBeacon {
    pub version: u8,
    pub peer_id: String,
    pub tcp_port: u16,
    pub udp_port: Option<u16>,
    pub issued_at_ms: u64,
    /// 128-bit unpredictable value; prevents identical wire packets on each send.
    pub nonce: String,
    pub signature: String,
}

/// MVP 0.8: contact-specific, epoch-rotated LAN advertisements. No stable
/// fingerprint or raw public key appears in these packets. Presence, network
/// addresses, and number of contacts can still leak to local observers.
pub const PRIVATE_DISCOVERY_VERSION: u8 = 2;
pub const DISCOVERY_EPOCH_MS: u64 = 30_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrivateLanBeacon {
    pub version: u8,
    /// 128-bit contact-specific pseudonym, rotating every 30 seconds.
    pub tag: String,
    pub tcp_port: u16,
    pub udp_port: Option<u16>,
    pub issued_at_ms: u64,
    pub nonce: String,
    pub signature: String,
}

/// The challenge is signed by a pinned contact, without publishing their ID.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryChallenge {
    pub version: u8,
    pub tag: String,
    pub issued_at_ms: u64,
    pub challenge: String,
    pub signature: String,
}

/// Live proof that a responding TCP endpoint has the expected identity key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryProof {
    pub version: u8,
    pub tag: String,
    pub issued_at_ms: u64,
    pub challenge: String,
    pub responder_nonce: String,
    pub signature: String,
}

fn private_header(prefix: &[u8], version: u8, tag: &str, issued_at_ms: u64) -> Result<Vec<u8>> {
    if version != PRIVATE_DISCOVERY_VERSION {
        bail!("unsupported private discovery version");
    }
    let tag: [u8; 16] = decode_array(tag)?;
    let mut bytes = prefix.to_vec();
    bytes.push(version);
    bytes.extend_from_slice(&tag);
    bytes.extend_from_slice(&issued_at_ms.to_be_bytes());
    Ok(bytes)
}

pub(crate) fn private_beacon_bytes(beacon: &PrivateLanBeacon) -> Result<Vec<u8>> {
    if beacon.tcp_port == 0 || beacon.udp_port == Some(0) {
        bail!("invalid private discovery ports");
    }
    let mut bytes = private_header(
        b"AETHER_PRIVATE_LAN_BEACON_V2",
        beacon.version,
        &beacon.tag,
        beacon.issued_at_ms,
    )?;
    bytes.extend_from_slice(&beacon.tcp_port.to_be_bytes());
    bytes.extend_from_slice(&beacon.udp_port.unwrap_or(0).to_be_bytes());
    bytes.extend_from_slice(&decode_array::<16>(&beacon.nonce)?);
    Ok(bytes)
}

pub(crate) fn discovery_challenge_bytes(challenge: &DiscoveryChallenge) -> Result<Vec<u8>> {
    let mut bytes = private_header(
        b"AETHER_DISCOVERY_CHALLENGE_V2",
        challenge.version,
        &challenge.tag,
        challenge.issued_at_ms,
    )?;
    bytes.extend_from_slice(&decode_array::<32>(&challenge.challenge)?);
    Ok(bytes)
}

pub(crate) fn discovery_proof_bytes(proof: &DiscoveryProof) -> Result<Vec<u8>> {
    let mut bytes = private_header(
        b"AETHER_DISCOVERY_PROOF_V2",
        proof.version,
        &proof.tag,
        proof.issued_at_ms,
    )?;
    bytes.extend_from_slice(&decode_array::<32>(&proof.challenge)?);
    bytes.extend_from_slice(&decode_array::<16>(&proof.responder_nonce)?);
    Ok(bytes)
}

/// Canonical domain-separated encoding prevents ambiguous signed JSON formats.
pub(crate) fn lan_beacon_bytes(b: &LanBeacon) -> Result<Vec<u8>> {
    if b.version != PROTOCOL_VERSION {
        bail!("unsupported LAN beacon version");
    }
    if b.tcp_port == 0 || b.udp_port == Some(0) {
        bail!("LAN beacon ports must be non-zero");
    }
    let peer: [u8; 32] = decode_array(&b.peer_id)?;
    let nonce: [u8; 16] = decode_array(&b.nonce)?;
    let mut bytes = b"AETHER_SIGNED_LAN_BEACON_V1".to_vec();
    bytes.push(b.version);
    bytes.extend_from_slice(&peer);
    bytes.extend_from_slice(&b.tcp_port.to_be_bytes());
    bytes.extend_from_slice(&b.udp_port.unwrap_or(0).to_be_bytes());
    bytes.extend_from_slice(&b.issued_at_ms.to_be_bytes());
    bytes.extend_from_slice(&nonce);
    Ok(bytes)
}

/// Stateless direct peer session: exactly one message and its signed receipt.
/// No central broker exists in this protocol.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum PeerFrame {
    Envelope {
        envelope: Envelope,
    },
    Receipt {
        receipt: DeliveryReceipt,
    },
    /// Experimental v2 packet: only valid INSIDE a pinned-key Noise TCP session.
    RatchetMessage {
        packet_json: String,
        sender_bundle_json: String,
    },
    RatchetReceipt {
        receipt: RatchetReceipt,
    },
    /// Contact-pinned public prekey refresh, ONLY inside a mutually authenticated
    /// Noise IK session. Unauthenticated plaintext use is rejected by the listener.
    PrekeyRequest {
        version: u8,
    },
    PrekeyResponse {
        version: u8,
        bundle_json: String,
    },
    DiscoveryChallenge {
        challenge: DiscoveryChallenge,
    },
    DiscoveryProof {
        proof: DiscoveryProof,
    },
    /// Traffic-analysis cover: no payload. Only meaningful INSIDE an
    /// authenticated Noise session, where receivers silently drop it.
    Cover,
}

pub fn codec() -> LengthDelimitedCodec {
    LengthDelimitedCodec::builder()
        .max_frame_length(MAX_FRAME_BYTES)
        .new_codec()
}

pub(crate) fn decode_array<const N: usize>(hex_string: &str) -> Result<[u8; N]> {
    let decoded = hex::decode(hex_string)?;
    decoded
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected exactly {N} bytes"))
}

pub fn validate_envelope(e: &Envelope) -> Result<()> {
    let _ = header_bytes(e)?;
    let ciphertext = hex::decode(&e.ciphertext)?;
    if !(16..=MAX_CIPHERTEXT_BYTES).contains(&ciphertext.len()) {
        bail!("ciphertext size outside accepted range");
    }
    let _: [u8; 64] = decode_array(&e.signature)?;
    Ok(())
}

/// Binary representation shared by AEAD associated-data and signatures.
pub(crate) fn header_bytes(e: &Envelope) -> Result<Vec<u8>> {
    if e.version != PROTOCOL_VERSION {
        bail!("unsupported envelope protocol version");
    }
    let message_id = Uuid::parse_str(&e.message_id)?;
    let from: [u8; 32] = decode_array(&e.from)?;
    let to: [u8; 32] = decode_array(&e.to)?;
    let ephemeral: [u8; 32] = decode_array(&e.ephemeral_public)?;
    let nonce: [u8; 12] = decode_array(&e.nonce)?;

    let mut bytes = Vec::with_capacity(160);
    bytes.extend_from_slice(b"AETHER_ENVELOPE_V1");
    bytes.extend_from_slice(message_id.as_bytes());
    bytes.extend_from_slice(&from);
    bytes.extend_from_slice(&to);
    bytes.extend_from_slice(&e.sent_at_ms.to_be_bytes());
    bytes.extend_from_slice(&ephemeral);
    bytes.extend_from_slice(&nonce);
    Ok(bytes)
}

pub(crate) fn receipt_bytes(r: &DeliveryReceipt) -> Result<Vec<u8>> {
    if r.version != PROTOCOL_VERSION {
        bail!("unsupported receipt version");
    }
    let id = Uuid::parse_str(&r.message_id)?;
    let from: [u8; 32] = decode_array(&r.from)?;
    let to: [u8; 32] = decode_array(&r.to)?;
    let mut bytes = b"AETHER_DELIVERY_RECEIPT_V1".to_vec();
    bytes.extend_from_slice(id.as_bytes());
    bytes.extend_from_slice(&from);
    bytes.extend_from_slice(&to);
    Ok(bytes)
}
