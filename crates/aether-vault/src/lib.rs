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
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

pub const VAULT_FILENAME: &str = "identity.vault";
pub const LEGACY_IDENTITY_FILENAME: &str = "identity.json";
const VERSION: u8 = 1;
/// Version 2 additionally mixes a 32-byte device-bound pepper (macOS Keychain)
/// into the key. Copying the vault file without that pepper cannot unlock it.
const VERSION_PEPPERED: u8 = 2;
const KDF_V1: &str = "argon2id-m65536-t3-p1";
const KDF_V2: &str = "argon2id-m65536-t3-p1+hkdf-sha256-pepper-v1";
const AAD: &[u8] = b"AETHER_LOCAL_IDENTITY_VAULT_V1";
const AAD_V2: &[u8] = b"AETHER_LOCAL_IDENTITY_VAULT_V2";
const PEPPER_INFO: &[u8] = b"AETHER_VAULT_DEVICE_PEPPER_V1";
pub const PEPPER_LENGTH: usize = 32;
#[cfg(target_os = "macos")]
pub mod keychain;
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
    /// Version 2 only: Keychain account that holds the pepper. A locator, not a secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pepper_account: Option<String>,
}

/// What a vault file needs before it can be opened (cheap; no KDF work).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultInfo {
    pub version: u8,
    pub pepper_account: Option<String>,
}

/// Parse only the header. Unknown versions are rejected (fail closed).
pub fn vault_info(blob: &[u8]) -> Result<VaultInfo> {
    if blob.len() > MAX_VAULT_BYTES {
        bail!("identity vault exceeds maximum size");
    }
    let c: SealedIdentity =
        serde_json::from_slice(blob).context("invalid encrypted identity vault format")?;
    match (c.version, &c.pepper_account) {
        (VERSION, None) => {}
        (VERSION_PEPPERED, Some(a)) if !a.is_empty() && a.len() <= 128 => {}
        _ => bail!("unsupported identity vault version"),
    }
    Ok(VaultInfo {
        version: c.version,
        pepper_account: c.pepper_account,
    })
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

/// Argon2id output, then HKDF-SHA256 keyed by the pepper (as salt) so the final
/// key depends on both the passphrase and the device-bound secret.
fn derive_key_peppered(
    password: &str,
    salt: &[u8; SALT_LENGTH],
    pepper: &[u8; PEPPER_LENGTH],
) -> Result<Zeroizing<[u8; 32]>> {
    let base = derive_key(password, salt)?;
    let hkdf = Hkdf::<Sha256>::new(Some(pepper), &base[..]);
    let mut key = Zeroizing::new([0_u8; 32]);
    hkdf.expand(PEPPER_INFO, &mut *key)
        .map_err(|_| anyhow::anyhow!("pepper key derivation failed"))?;
    Ok(key)
}

/// Serialize and seal a freshly generated (or migrated) identity.
/// Every call uses a new random KDF salt and 192-bit AEAD nonce.
pub fn seal_identity(identity: &Identity, password: &str) -> Result<Vec<u8>> {
    seal(identity, password, None)
}

/// Seal as a version-2 vault bound to `pepper`; `pepper_account` records where
/// the caller keeps it (e.g. the Keychain account) so it can be found again.
pub fn seal_identity_with_pepper(
    identity: &Identity,
    password: &str,
    pepper: &[u8; PEPPER_LENGTH],
    pepper_account: &str,
) -> Result<Vec<u8>> {
    if pepper_account.is_empty() || pepper_account.len() > 128 {
        bail!("invalid pepper account locator");
    }
    seal(identity, password, Some((pepper, pepper_account)))
}

fn seal(
    identity: &Identity,
    password: &str,
    pepper: Option<(&[u8; PEPPER_LENGTH], &str)>,
) -> Result<Vec<u8>> {
    passphrase_is_valid_for_creation(password)?;
    let mut salt = [0u8; SALT_LENGTH];
    let mut nonce = [0u8; NONCE_LENGTH];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let key = match pepper {
        None => derive_key(password, &salt)?,
        Some((pepper, _)) => derive_key_peppered(password, &salt, pepper)?,
    };
    let plaintext = Zeroizing::new(serde_json::to_vec(identity)?);
    let ciphertext = XChaCha20Poly1305::new(Key::from_slice(&key[..]))
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plaintext[..],
                aad: if pepper.is_some() { AAD_V2 } else { AAD },
            },
        )
        .map_err(|_| anyhow::anyhow!("failed to encrypt identity vault"))?;
    let container = SealedIdentity {
        version: if pepper.is_some() {
            VERSION_PEPPERED
        } else {
            VERSION
        },
        kdf: if pepper.is_some() { KDF_V2 } else { KDF_V1 }.to_string(),
        cipher: "xchacha20poly1305".to_string(),
        salt: hex::encode(salt),
        nonce: hex::encode(nonce),
        ciphertext: hex::encode(ciphertext),
        pepper_account: pepper.map(|(_, a)| a.to_string()),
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
    open_identity_with_pepper(blob, password, None)
}

/// Like `open_identity`, supplying the device pepper for version-2 vaults.
/// A v2 vault without its pepper, or any unknown version, fails closed. A pepper
/// passed for a v1 vault is ignored (v1 vaults open unchanged).
pub fn open_identity_with_pepper(
    blob: &[u8],
    password: &str,
    pepper: Option<&[u8; PEPPER_LENGTH]>,
) -> Result<Identity> {
    if blob.len() > MAX_VAULT_BYTES {
        bail!("identity vault exceeds maximum size");
    }
    let container: SealedIdentity =
        serde_json::from_slice(blob).context("invalid encrypted identity vault format")?;
    let (expected_kdf, aad) = match container.version {
        VERSION if container.pepper_account.is_none() => (KDF_V1, AAD),
        VERSION_PEPPERED if container.pepper_account.is_some() => (KDF_V2, AAD_V2),
        _ => bail!("unsupported identity vault format or key derivation settings"),
    };
    if container.kdf != expected_kdf || container.cipher != "xchacha20poly1305" {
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
    let key = if container.version == VERSION_PEPPERED {
        let pepper = pepper
            .context("this vault is bound to a device secret (Keychain) that was not provided")?;
        derive_key_peppered(password, &salt, pepper)?
    } else {
        derive_key(password, &salt)?
    };
    let plaintext = Zeroizing::new(
        XChaCha20Poly1305::new(Key::from_slice(&key[..]))
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad,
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

    #[test]
    fn peppered_vault_needs_pepper_and_v1_still_opens() {
        let identity = Identity::generate();
        let card = identity.contact_card().unwrap();
        let pepper = [7u8; PEPPER_LENGTH];
        let v2 = seal_identity_with_pepper(&identity, PW, &pepper, "acct").unwrap();
        let info = vault_info(&v2).unwrap();
        assert_eq!(
            (info.version, info.pepper_account.as_deref()),
            (2, Some("acct"))
        );
        assert_eq!(
            open_identity_with_pepper(&v2, PW, Some(&pepper))
                .unwrap()
                .contact_card()
                .unwrap(),
            card
        );
        // Copying the file without the pepper (or with a different one) fails.
        assert!(open_identity(&v2, PW).is_err());
        assert!(open_identity_with_pepper(&v2, PW, Some(&[8u8; PEPPER_LENGTH])).is_err());
        assert!(open_identity_with_pepper(&v2, "wrong passphrase here", Some(&pepper)).is_err());
        // v1 vaults are unchanged: open without a pepper, and ignore a stray one.
        let v1 = seal_identity(&identity, PW).unwrap();
        assert_eq!(vault_info(&v1).unwrap().version, 1);
        assert_eq!(
            open_identity(&v1, PW).unwrap().contact_card().unwrap(),
            card
        );
        assert!(open_identity_with_pepper(&v1, PW, Some(&pepper)).is_ok());
    }

    #[test]
    fn unknown_versions_and_downgrade_edits_fail_closed() {
        let identity = Identity::generate();
        let pepper = [9u8; PEPPER_LENGTH];
        let v2 = seal_identity_with_pepper(&identity, PW, &pepper, "acct").unwrap();
        let edit = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut v: serde_json::Value = serde_json::from_slice(&v2).unwrap();
            f(&mut v);
            serde_json::to_vec(&v).unwrap()
        };
        let v3 = edit(&|v| v["version"] = 3.into());
        let v0 = edit(&|v| v["version"] = 0.into());
        assert!(open_identity_with_pepper(&v3, PW, Some(&pepper)).is_err());
        assert!(open_identity_with_pepper(&v0, PW, Some(&pepper)).is_err());
        assert!(vault_info(&v3).is_err() && vault_info(&v0).is_err());
        // Relabel v2 as v1 (no pepper): wrong key and wrong AAD.
        let as_v1 = edit(&|v| {
            v["version"] = 1.into();
            v["kdf"] = KDF_V1.into();
            v.as_object_mut().unwrap().remove("pepper_account");
        });
        assert!(open_identity(&as_v1, PW).is_err());
        // v2 with a v1 KDF label, or without an account, is refused.
        let bad_kdf = edit(&|v| v["kdf"] = KDF_V1.into());
        assert!(open_identity_with_pepper(&bad_kdf, PW, Some(&pepper)).is_err());
        let no_acct = edit(&|v| {
            v.as_object_mut().unwrap().remove("pepper_account");
        });
        assert!(open_identity_with_pepper(&no_acct, PW, Some(&pepper)).is_err());
    }

    #[test]
    fn pepper_changes_derived_key() {
        let salt = [1u8; SALT_LENGTH];
        let a = derive_key_peppered(PW, &salt, &[1u8; PEPPER_LENGTH]).unwrap();
        let b = derive_key_peppered(PW, &salt, &[2u8; PEPPER_LENGTH]).unwrap();
        assert_ne!(&a[..], &b[..]);
        assert_ne!(&a[..], &derive_key(PW, &salt).unwrap()[..]);
    }
}
