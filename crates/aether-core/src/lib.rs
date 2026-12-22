//! Portable message formats and experimental authenticated encryption.
//!
//! This MVP is not Signal, does not offer ratchet-based forward secrecy, and
//! is not suitable for exchanging sensitive personal information.
pub mod crypto;
pub mod protocol;
pub mod safety;

pub use crypto::{
    decrypt_message, encrypt_message, sign_lan_beacon, sign_receipt, verify_lan_beacon,
    verify_receipt, Identity,
};
pub use protocol::{ContactCard, DeliveryReceipt, Envelope, LanBeacon, PeerFrame};

pub use crypto::{
    discovery_tag, sign_discovery_challenge, sign_discovery_proof, sign_private_lan_beacon,
    verify_discovery_challenge, verify_discovery_proof, verify_private_lan_beacon,
};
pub use protocol::{DiscoveryChallenge, DiscoveryProof, PrivateLanBeacon};

pub use crypto::{
    sign_ratchet_receipt, verify_olm_prekey, verify_olm_prekey_v3, verify_ratchet_receipt,
};
pub use protocol::RatchetReceipt;
