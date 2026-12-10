//! Opt-in macOS login-Keychain storage for the vault pepper (generic password,
//! service "aether-vault"). The pepper never leaves this device; no network I/O.
use crate::PEPPER_LENGTH;
use anyhow::{bail, Context, Result};
use rand_core::{OsRng, RngCore};
use security_framework::passwords::{
    delete_generic_password, get_generic_password, set_generic_password,
};
use sha2::{Digest, Sha256};
use std::path::Path;
use zeroize::Zeroizing;

pub const SERVICE: &str = "aether-vault";

/// Keychain account = SHA-256 of the canonical profile path (hex). The directory
/// must already exist so the path can be canonicalized.
pub fn account_for(profile_dir: &Path) -> Result<String> {
    let canonical = std::fs::canonicalize(profile_dir)
        .with_context(|| format!("cannot canonicalize {}", profile_dir.display()))?;
    let mut h = Sha256::new();
    h.update(b"AETHER_KEYCHAIN_ACCOUNT_V1");
    h.update(canonical.as_os_str().as_encoded_bytes());
    Ok(hex::encode(h.finalize()))
}

/// Generate a random pepper and store it. Refuses to overwrite an existing item.
pub fn create_pepper(account: &str) -> Result<Zeroizing<[u8; PEPPER_LENGTH]>> {
    if get_generic_password(SERVICE, account).is_ok() {
        bail!("a Keychain item for this profile already exists; refusing to overwrite");
    }
    let mut pepper = Zeroizing::new([0u8; PEPPER_LENGTH]);
    OsRng.fill_bytes(&mut *pepper);
    set_generic_password(SERVICE, account, &*pepper)
        .map_err(|e| anyhow::anyhow!("cannot store pepper in the Keychain: {e}"))?;
    Ok(pepper)
}

pub fn fetch_pepper(account: &str) -> Result<Zeroizing<[u8; PEPPER_LENGTH]>> {
    let bytes = Zeroizing::new(
        get_generic_password(SERVICE, account)
            .map_err(|e| anyhow::anyhow!("Keychain item for this profile unavailable: {e}"))?,
    );
    let arr: [u8; PEPPER_LENGTH] = bytes[..]
        .try_into()
        .map_err(|_| anyhow::anyhow!("Keychain pepper has the wrong length"))?;
    Ok(Zeroizing::new(arr))
}

pub fn delete_pepper(account: &str) -> Result<()> {
    delete_generic_password(SERVICE, account)
        .map_err(|e| anyhow::anyhow!("cannot delete Keychain item: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_is_stable_per_path_and_differs_between_paths() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        assert_eq!(
            account_for(a.path()).unwrap(),
            account_for(a.path()).unwrap()
        );
        assert_ne!(
            account_for(a.path()).unwrap(),
            account_for(b.path()).unwrap()
        );
        assert_eq!(account_for(a.path()).unwrap().len(), 64);
    }

    /// Touches the real login Keychain (may prompt).
    /// Run: cargo test -p aether-vault -- --ignored
    #[test]
    #[ignore]
    fn real_keychain_roundtrip() {
        let mut tag = [0u8; 8];
        OsRng.fill_bytes(&mut tag);
        let account = format!("aether-test-{}", hex::encode(tag));
        let created = create_pepper(&account).unwrap();
        assert_eq!(&created[..], &fetch_pepper(&account).unwrap()[..]);
        assert!(create_pepper(&account).is_err());
        delete_pepper(&account).unwrap();
        assert!(fetch_pepper(&account).is_err());
    }
}
