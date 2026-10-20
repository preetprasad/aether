use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use tokio_util::codec::LengthDelimitedCodec;
use uuid::Uuid;

pub const PROTOCOL_VERSION: u8 = 1;
pub const MAX_FRAME_BYTES: usize = 65_536;
pub const MAX_PLAINTEXT_BYTES: usize = 2_048;
pub const MAX_CIPHERTEXT_BYTES: usize = MAX_PLAINTEXT_BYTES + 16;
pub const MAX_POLL_BATCH: usize = 10;

/// A self-certified contact card. Its identity MUST be checked out of band.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContactCard {
    pub version: u8,
    pub id: String,
    pub signing_public: String,
    pub encryption_public: String,
    pub signature: String,
}

/// Encrypted, signed application packet. Sender, recipient and timestamp are
/// visible to the relay; the plaintext is not.
#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum ClientFrame {
    Authenticate { card: ContactCard, signature: String },
    Send { envelope: Envelope },
    Poll,
    Ack { message_ids: Vec<String> },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum ServerFrame {
    Challenge { nonce: String },
    Authenticated { id: String },
    Stored { message_id: String },
    Inbox { messages: Vec<Envelope> },
    Acknowledged { count: usize },
    Error { message: String },
}

pub fn codec() -> LengthDelimitedCodec {
    LengthDelimitedCodec::builder()
        .max_frame_length(MAX_FRAME_BYTES)
        .new_codec()
}

pub(crate) fn decode_array<const N: usize>(hex_string: &str) -> Result<[u8; N]> {
    let decoded = hex::decode(hex_string)?;
    decoded.try_into().map_err(|_| anyhow::anyhow!("expected exactly {N} bytes"))
}

/// Validate packet structure before relay storage. This is NOT signature
/// verification; only clients possessing trusted contact cards can do that.
pub fn validate_envelope(e: &Envelope) -> Result<()> {
    let _ = header_bytes(e)?;
    let ciphertext = hex::decode(&e.ciphertext)?;
    if ciphertext.len() < 16 || ciphertext.len() > MAX_CIPHERTEXT_BYTES {
        bail!("ciphertext size outside accepted range");
    }
    let _signature: [u8; 64] = decode_array(&e.signature)?;
    Ok(())
}

/// Fixed-length unambiguous header encoding is used both as AEAD additional
/// authenticated data and as part of the signed envelope.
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_fields_are_rejected() {
        let e = Envelope {
            version: 1,
            message_id: Uuid::new_v4().to_string(),
            from: "not-a-key".into(),
            to: "ab".repeat(32),
            sent_at_ms: 0,
            ephemeral_public: "cd".repeat(32),
            nonce: "00".repeat(12),
            ciphertext: "ff".repeat(16),
            signature: "00".repeat(64),
        };
        assert!(validate_envelope(&e).is_err());
    }
}
