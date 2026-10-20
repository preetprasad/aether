//! Portable message formats and experimental authenticated encryption.
//!
//! This MVP is not Signal, does not offer ratchet-based forward secrecy, and
//! is not suitable for exchanging sensitive personal information.
pub mod crypto;
pub mod protocol;

pub use crypto::{decrypt_message, encrypt_message, sign_receipt, verify_receipt, Identity};
pub use protocol::{ContactCard, DeliveryReceipt, Envelope, PeerFrame};
