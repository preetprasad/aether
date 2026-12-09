//! Device-local, password-encrypted identity file.
//!
//! This is NOT a messaging protocol and does not establish forward secrecy.
//! Never store passphrases, derived keys, or cleartext identity JSON on disk.
use aether_core::Identity;
use anyhow::{bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const VAULT_FILENAME: &str = "identity.vault";
pub const LEGACY_IDENTITY_FILENAME: &str = "identity.json";
const VERSION: u8 = 1;
const AAD: &[u8] = b"AETHER_LOCAL_IDENTITY_VAULT_V1";
const SALT_LENGTH: usize = 16;
const NONCE_LENGTH: usize = 24;
const MEMORY_KIB: u32 = 64 * 1024; // 64 MiB, appropriate for PC-first deployment.
const ITERATIONS: u32 = 3;
const LANES: u32 = 1;
const MIN_PASSWORD_BYTES: usize = 12;
const MAX_PASSWORD_BYTES: usize = 1024;
pub const MAX_VAULT_BYTES: usize = 32 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedIdentity {
    version: u8,
    kdf: String,
    cipher: String,
    salt: String,
    nonce: String,
    ciphertext: String,
}

fn passphrase_is_valid_for_creation(password: &str) -> Result<()> {
    if !(MIN_PASSWORD_BYTES..=MAX_PASSWORD_BYTES).contains(&password.len()) {
        bail!("passphrase must contain 12..=1024 UTF-8 bytes; prefer several random words");
    }
    Ok(())
}

fn derive_key(password: &str, salt: &[u8; SALT_LENGTH]) -> Result<Zeroizing<[u8; 32]>> {
    if password.len() > MAX_PASSWORD_BYTES {
        bail!("passphrase exceeds maximum length");
    }
    let params = Params::new(MEMORY_KIB, ITERATIONS, LANES, Some(32))
        .map_err(|err| anyhow::anyhow!("invalid Argon2 parameters: {err}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0_u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|err| anyhow::anyhow!("Argon2id failed: {err}"))?;
    Ok(key)
}

/// Serialize and seal a freshly generated (or migrated) identity.
/// Every call uses a new random KDF salt and 192-bit AEAD nonce.
pub fn seal_identity(identity: &Identity, password: &str) -> Result<Vec<u8>> {
    passphrase_is_valid_for_creation(password)?;
    let mut salt = [0u8; SALT_LENGTH];
    let mut nonce = [0u8; NONCE_LENGTH];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let key = derive_key(password, &salt)?;
    let plaintext = Zeroizing::new(serde_json::to_vec(identity)?);
    let ciphertext = XChaCha20Poly1305::new(Key::from_slice(&key[..]))
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plaintext[..],
                aad: AAD,
            },
        )
        .map_err(|_| anyhow::anyhow!("failed to encrypt identity vault"))?;
    let container = SealedIdentity {
        version: VERSION,
        kdf: "argon2id-m65536-t3-p1".to_string(),
        cipher: "xchacha20poly1305".to_string(),
        salt: hex::encode(salt),
        nonce: hex::encode(nonce),
        ciphertext: hex::encode(ciphertext),
    };
    let bytes = serde_json::to_vec_pretty(&container)?;
    if bytes.len() > MAX_VAULT_BYTES {
        bail!("sealed identity vault exceeds allowed size");
    }
    Ok(bytes)
}

/// Load the vault; incorrect passwords and tampering have the same error.
/// Parsing/parameter bounds are checked before allocating Argon2 memory.
pub fn open_identity(blob: &[u8], password: &str) -> Result<Identity> {
    if blob.len() > MAX_VAULT_BYTES {
        bail!("identity vault exceeds maximum size");
    }
    let container: SealedIdentity =
        serde_json::from_slice(blob).context("invalid encrypted identity vault format")?;
    if container.version != VERSION
        || container.kdf != "argon2id-m65536-t3-p1"
        || container.cipher != "xchacha20poly1305"
    {
        bail!("unsupported identity vault format or key derivation settings");
    }
    let salt: [u8; SALT_LENGTH] = hex::decode(&container.salt)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid vault salt length"))?;
    let nonce: [u8; NONCE_LENGTH] = hex::decode(&container.nonce)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid vault nonce length"))?;
    let ciphertext =
        hex::decode(&container.ciphertext).context("invalid encrypted identity encoding")?;
    if ciphertext.len() < 16 || ciphertext.len() > 4096 {
        bail!("invalid encrypted identity payload size");
    }
    let key = derive_key(password, &salt)?;
    let plaintext = Zeroizing::new(
        XChaCha20Poly1305::new(Key::from_slice(&key[..]))
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: AAD,
                },
            )
            .map_err(|_| anyhow::anyhow!("incorrect passphrase or corrupted identity vault"))?,
    );
    let identity: Identity =
        serde_json::from_slice(&plaintext[..]).context("invalid identity payload inside vault")?;
    // Validate format and private/public key computation before returning.
    identity.contact_card()?;
    Ok(identity)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "several test words for Aether vault";

    #[test]
    fn vault_roundtrip_and_wrong_password() {
        let identity = Identity::generate();
        let old_card = identity.contact_card().unwrap();
        let bytes = seal_identity(&identity, PW).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains(&identity.signing_secret));
        assert!(!String::from_utf8_lossy(&bytes).contains(&identity.encryption_secret));
        assert_eq!(
            open_identity(&bytes, PW).unwrap().contact_card().unwrap(),
            old_card
        );
        assert!(open_identity(&bytes, "not the passphrase").is_err());
    }

    #[test]
    fn different_salts_and_nonce_for_same_identity() {
        let identity = Identity::generate();
        let left = seal_identity(&identity, PW).unwrap();
        let right = seal_identity(&identity, PW).unwrap();
        assert_ne!(left, right);
        assert_eq!(
            open_identity(&right, PW).unwrap().contact_card().unwrap(),
            identity.contact_card().unwrap()
        );
    }

    #[test]
    fn altered_ciphertext_and_unsafe_parameters_rejected() {
        let identity = Identity::generate();
        let bytes = seal_identity(&identity, PW).unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        value["ciphertext"] = serde_json::Value::String("00".repeat(80));
        assert!(open_identity(&serde_json::to_vec(&value).unwrap(), PW).is_err());
        value["kdf"] = serde_json::Value::String("argon2id-m1048576-t3-p1".into());
        assert!(open_identity(&serde_json::to_vec(&value).unwrap(), PW).is_err());
    }

    #[test]
    fn weak_passphrases_rejected_during_creation() {
        let identity = Identity::generate();
        assert!(seal_identity(&identity, "short").is_err());
    }
}
