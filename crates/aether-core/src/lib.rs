//! Portable message formats and experimental authenticated encryption.
//!
//! This MVP is not Signal, does not offer ratchet-based forward secrecy, and
//! is not suitable for exchanging sensitive personal information.
pub mod crypto;
pub mod protocol;

pub use crypto::{decrypt_message, encrypt_message, sign_receipt, verify_receipt, sign_lan_beacon, verify_lan_beacon, Identity};
pub use protocol::{ContactCard, DeliveryReceipt, Envelope, PeerFrame, LanBeacon};

pub use crypto::{sign_private_lan_beacon, verify_private_lan_beacon, discovery_tag,
    sign_discovery_challenge, verify_discovery_challenge,
    sign_discovery_proof, verify_discovery_proof};
pub use protocol::{PrivateLanBeacon, DiscoveryChallenge, DiscoveryProof};

pub use crypto::{verify_olm_prekey, sign_ratchet_receipt, verify_ratchet_receipt};
pub use protocol::RatchetReceipt;
