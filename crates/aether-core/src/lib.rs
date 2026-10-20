//! Aether MVP shared protocol and cryptography.
//!
//! EXPERIMENTAL: not a Signal implementation or a production-secure messenger.
pub mod crypto;
pub mod protocol;

pub use crypto::{decrypt_message, encrypt_message, sign_auth, verify_auth, ContactCard, Identity};
pub use protocol::{ClientFrame, Envelope, ServerFrame};
