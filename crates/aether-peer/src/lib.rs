//! Direct peer networking and per-device profiles. No relay or central server.
//! Wire v0.4 retained; v0.6 encrypts each device's entire SQLite database.
use aether_core::protocol::codec;
use aether_core::{
    decrypt_message, sign_discovery_challenge, sign_discovery_proof, sign_private_lan_beacon,
    sign_receipt, verify_discovery_challenge, verify_discovery_proof, verify_lan_beacon,
    verify_private_lan_beacon, ContactCard, DeliveryReceipt, Envelope, Identity, LanBeacon,
    PeerFrame, PrivateLanBeacon,
};
use aether_core::{sign_ratchet_receipt, RatchetReceipt};
use aether_discovery::{decode_private_beacon, is_local_source, LanSocket, MAX_BEACON_BYTES};
use aether_metrics::{as_microseconds, DeliveryTiming};
use aether_ratchet::{
    RatchetPacket, RatchetStore, RemotePrekeyFreshness, SignedPrekeyBundle, MAX_RATCHET_PACKET_JSON,
};
use aether_session::EncryptedSession;
use aether_storage::LocalStore;
use aether_storage::PeerRoute;
use aether_transport::{send_tcp, TransportRegistry, MAX_UDP_DATAGRAM};
use aether_vault::{
    open_identity_with_pepper, seal_identity, seal_identity_with_pepper, vault_info,
    LEGACY_IDENTITY_FILENAME, MAX_VAULT_BYTES, PEPPER_LENGTH, VAULT_FILENAME,
};
use anyhow::{bail, Context, Result};
use futures_util::{stream, SinkExt, StreamExt};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    fs::OpenOptions,
    io::Write,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{watch, Semaphore},
    task::JoinSet,
    time::timeout,
};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use uuid::Uuid;

const IO_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_DELIVERIES_PER_PASS: usize = 16;
const MAX_PARALLEL_DELIVERIES: usize = 4;
const MAX_RATCHET_PEERS_PER_PASS: usize = 4;
const MAX_RATCHET_DUE_PER_PASS: usize = 8;
/// Deliberately less than the 120-second local SQLCipher per-peer lease.
const MAX_RATCHET_NETWORK_ATTEMPT: Duration = Duration::from_secs(60);
const MAX_RATCHET_ROUTES_PER_ATTEMPT: usize = 4;
const MAX_CONNECTIONS: usize = 32;
const MAX_PENDING_DISCOVERY_PROBES: usize = 8;
const MAX_SESSION_ENVELOPES: usize = 2048;
const MAX_INBOUND_SESSION_AGE: Duration = Duration::from_secs(30 * 60);
const MAX_CONTACT_JSON_BYTES: u64 = 16 * 1024;
/// Bounded UDP packet admission before JSON parsing, ECDSA/Ed25519 verification,
/// decrypting or opening an encrypted database. No IP address is saved to disk.
const MAX_UDP_PER_IP_PER_SECOND: u32 = 16;
const MAX_UDP_TOTAL_PER_SECOND: u32 = 128;
type FramedTcp = Framed<TcpStream, LengthDelimitedCodec>;

#[derive(Clone)]
pub struct Profile {
    dir: PathBuf,
    identity: Arc<Identity>,
}

impl Profile {
    /// Initialize a new profile with an encrypted vault, never a raw identity.json.
    /// The passphrase is used only to derive a device-local key and is not retained.
    pub fn init(dir: &Path, passphrase: &str) -> Result<Self> {
        Self::init_inner(dir, passphrase, None)
    }

    /// Opt-in (macOS only): like `init`, but also binds the vault to a random
    /// 32-byte pepper stored in the login Keychain (service "aether-vault").
    /// Copying the profile files to another machine/user cannot unlock them.
    pub fn init_with_keychain(dir: &Path, passphrase: &str) -> Result<Self> {
        #[cfg(target_os = "macos")]
        {
            use aether_vault::keychain;
            if dir.join(VAULT_FILENAME).exists() || dir.join(LEGACY_IDENTITY_FILENAME).exists() {
                bail!("identity already exists: refusing to overwrite keys");
            }
            private_directory(dir)?;
            let account = keychain::account_for(dir)?;
            let pepper = keychain::create_pepper(&account)?;
            let result = Self::init_inner(dir, passphrase, Some((&pepper, &account)));
            if result.is_err() {
                let _ = keychain::delete_pepper(&account);
            }
            result
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (dir, passphrase);
            bail!("--keychain is only supported on macOS; this build has no Keychain")
        }
    }

    fn init_inner(
        dir: &Path,
        passphrase: &str,
        pepper: Option<(&[u8; PEPPER_LENGTH], &str)>,
    ) -> Result<Self> {
        if dir.join(VAULT_FILENAME).exists() || dir.join(LEGACY_IDENTITY_FILENAME).exists() {
            bail!("identity already exists: refusing to overwrite keys; use migrate-identity for v0.4");
        }
        private_directory(dir)?;
        let identity = Identity::generate();
        let sealed = match pepper {
            None => seal_identity(&identity, passphrase)?,
            Some((pepper, account)) => {
                seal_identity_with_pepper(&identity, passphrase, pepper, account)?
            }
        };
        write_new(&dir.join(VAULT_FILENAME), &sealed)?;
        let profile = Self {
            dir: dir.to_path_buf(),
            identity: Arc::new(identity),
        };
        profile.store()?;
        Ok(profile)
    }

    /// Explicitly unlock the encrypted identity on this device. No plaintext fallback.
    pub fn load(dir: &Path, passphrase: &str) -> Result<Self> {
        let sealed = read_sealed_vault(dir)?;
        // Version-2 vaults need the Keychain pepper; anything unknown fails closed.
        let pepper = match vault_info(&sealed)?.pepper_account {
            None => None,
            Some(account) => Some(keychain_pepper(&account)?),
        };
        Self::finish_load(dir, &sealed, passphrase, pepper.as_deref())
    }

    /// Unlock with an explicitly supplied pepper (tests and embedders that keep
    /// the device secret elsewhere). v1 vaults ignore it.
    pub fn load_with_pepper(
        dir: &Path,
        passphrase: &str,
        pepper: Option<&[u8; PEPPER_LENGTH]>,
    ) -> Result<Self> {
        let sealed = read_sealed_vault(dir)?;
        Self::finish_load(dir, &sealed, passphrase, pepper)
    }

    fn finish_load(
        dir: &Path,
        sealed: &[u8],
        passphrase: &str,
        pepper: Option<&[u8; PEPPER_LENGTH]>,
    ) -> Result<Self> {
        let identity = open_identity_with_pepper(sealed, passphrase, pepper)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            identity: Arc::new(identity),
        })
    }

    /// One-time migration from v0.4 plaintext key file. Creates a sealed vault
    /// BEFORE deleting legacy material. Filesystem snapshots and backups may
    /// still contain the old plaintext file and cannot be erased by this action.
    pub fn migrate_legacy_identity(dir: &Path, passphrase: &str) -> Result<Self> {
        check_private_directory(dir)?;
        let legacy = dir.join(LEGACY_IDENTITY_FILENAME);
        let vault = dir.join(VAULT_FILENAME);
        if vault.exists() {
            bail!("encrypted vault already exists: refusing to overwrite");
        }
        check_private_file(&legacy)?;
        let legacy_bytes = fs::read(&legacy)?;
        if legacy_bytes.len() > MAX_VAULT_BYTES {
            bail!("legacy identity file too large");
        }
        let identity: Identity = serde_json::from_slice(&legacy_bytes)?;
        identity.contact_card()?;
        let sealed = seal_identity(&identity, passphrase)?;
        write_new(&vault, &sealed)?;
        fs::remove_file(&legacy).with_context(|| format!(
            "sealed vault created at {}, but could not remove legacy plaintext file {}; remove it manually",
            vault.display(), legacy.display()
        ))?;
        Self::load(dir, passphrase)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Sub-profile directory for persona `name`: `<dir>/personas/<32 hex>`,
    /// a keyed hash of the name under this (default) identity's local key. The
    /// name is stored nowhere; without the passphrase the directory name does
    /// not reveal or confirm it.
    pub fn persona_dir(&self, name: &str) -> Result<PathBuf> {
        if name.is_empty() || name.len() > 128 {
            bail!("persona name must be 1..=128 bytes");
        }
        let key = self.identity.local_database_key()?;
        let mut h = Sha256::new();
        h.update(b"AETHER_PERSONA_DIR_V1");
        h.update(&key[..]);
        h.update((name.len() as u32).to_be_bytes());
        h.update(name.as_bytes());
        Ok(self
            .dir
            .join("personas")
            .join(hex::encode(&h.finalize()[..16])))
    }

    /// New independent identity (own keys, vault and database) under this
    /// profile directory, sealed with `passphrase` via the normal `init`.
    pub fn create_persona(&self, name: &str, passphrase: &str) -> Result<Profile> {
        let path = self.persona_dir(name)?;
        if let Some(parent) = path.parent() {
            private_directory(parent)?;
        }
        Self::init(&path, passphrase)
    }

    /// Unlock an existing persona; it shares nothing with `self` but the
    /// directory it lives in.
    pub fn open_persona(&self, name: &str, passphrase: &str) -> Result<Profile> {
        let path = self.persona_dir(name)?;
        Self::load(&path, passphrase).with_context(|| "no such persona or wrong passphrase")
    }

    /// Number of persona sub-profiles on disk (names are not stored).
    pub fn persona_count(&self) -> Result<usize> {
        let dir = self.dir.join("personas");
        if fs::symlink_metadata(&dir).is_err() {
            return Ok(0);
        }
        Ok(fs::read_dir(dir)?
            .filter_map(|e| e.ok())
            .filter(|e| e.path().join(VAULT_FILENAME).exists())
            .count())
    }
    pub fn identity(&self) -> &Identity {
        &self.identity
    }
    pub fn card(&self) -> Result<ContactCard> {
        self.identity.contact_card()
    }
    /// Open the encrypted store. Legacy plaintext `contacts/*.json` files are
    /// imported into it first (see `migrate_contact_files`); a tampered file
    /// makes this fail closed instead of being skipped.
    pub fn store(&self) -> Result<LocalStore> {
        let store = LocalStore::open(&self.dir, self.identity.as_ref())?;
        self.migrate_contact_files(&store)?;
        Ok(store)
    }

    /// One-way, idempotent move of pre-3.3 plaintext contact cards into the
    /// SQLCipher `contacts` table. Every file passes `ContactCard::verify` and a
    /// filename/ID match; all cards are committed in ONE transaction and the
    /// files are deleted only after that commit. Any bad file aborts the whole
    /// import and is left in place. Each file is overwritten with random bytes
    /// and fsynced before removal (best effort, see `shred_file`).
    fn migrate_contact_files(&self, store: &LocalStore) -> Result<()> {
        let dir = self.dir.join("contacts");
        if fs::symlink_metadata(&dir).is_err() {
            return Ok(());
        }
        check_private_directory(&dir)?;
        let mut files = Vec::new();
        let mut cards = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if name.len() != 69 || !name.ends_with(".json") {
                continue;
            }
            if cards.len() >= 128 {
                bail!("maximum 128 contacts supported by local discovery");
            }
            let path = dir.join(&name);
            let card: ContactCard = read_json(&path)?;
            card.verify()?;
            if card.id != name[..64] {
                bail!("contact card filename and fingerprint mismatch: {name}");
            }
            cards.push(card);
            files.push(path);
        }
        store.import_contacts(&cards)?;
        for path in files {
            // Best effort: SSD wear levelling and APFS copy-on-write/snapshots
            // may keep the old blocks, so this only limits casual recovery.
            let _ = shred_file(&path);
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("remove {}", path.display())),
            }
        }
        // Only succeeds when no unrelated file remains.
        let _ = fs::remove_dir(&dir);
        Ok(())
    }

    /// Explicit conversion of device-local v0.5 plaintext SQLite storage.
    /// Stop other processes and back up the profile before running.
    pub fn migrate_local_storage(&self) -> Result<()> {
        aether_storage::migrate_storage(&self.dir, self.identity.as_ref())
    }

    /// Require a fingerprint obtained independently of the contact-card file.
    /// A self-signature proves key consistency, not the human's identity.
    /// Do NOT take `expected_fingerprint` from the same untrusted file or link.
    pub fn add_verified_contact(
        &self,
        card: &ContactCard,
        expected_fingerprint: &str,
    ) -> Result<()> {
        // Canonical lowercase hex prevents confusing alternate textual IDs.
        if expected_fingerprint.len() != 64
            || !expected_fingerprint
                .bytes()
                .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
        {
            bail!("expected fingerprint must be exactly 64 lowercase hexadecimal characters");
        }
        card.verify()?;
        if card.id != expected_fingerprint {
            bail!("contact fingerprint does not match the independently verified fingerprint");
        }
        if card.id == self.card()?.id {
            bail!("cannot import own identity as a contact");
        }
        self.add_contact(card)
    }

    /// Safety number shown for this device and `card` (60 digits, 12 groups).
    /// The card must be internally consistent; a tampered card is rejected.
    pub fn safety_number_for(&self, card: &ContactCard) -> Result<String> {
        card.verify()?;
        aether_core::safety::safety_number(&self.card()?.id, &card.id)
    }

    /// Like `add_verified_contact`, but the independently obtained value is the
    /// two-party safety number (spaces ignored) instead of the 64-hex fingerprint.
    pub fn add_contact_with_safety_number(
        &self,
        card: &ContactCard,
        expected_safety_number: &str,
    ) -> Result<()> {
        card.verify()?;
        let own = self.card()?.id;
        if card.id == own {
            bail!("cannot import own identity as a contact");
        }
        if !aether_core::safety::safety_number_matches(&own, &card.id, expected_safety_number)? {
            bail!("safety number does not match this contact card");
        }
        self.add_contact(card)
    }

    /// Pairing code (12 digits) for this device and `card`; see
    /// `aether_core::safety::pairing_code` for its (weaker) security level.
    pub fn pairing_code_for(&self, card: &ContactCard) -> Result<String> {
        card.verify()?;
        aether_core::safety::pairing_code(&self.card()?.id, &card.id)
    }

    /// Like `add_contact_with_safety_number`, but with the short in-person
    /// pairing code. Weaker than the 60-digit safety number: face to face only.
    pub fn add_contact_with_pairing_code(
        &self,
        card: &ContactCard,
        expected_pairing_code: &str,
    ) -> Result<()> {
        card.verify()?;
        let own = self.card()?.id;
        if card.id == own {
            bail!("cannot import own identity as a contact");
        }
        if !aether_core::safety::pairing_code_matches(&own, &card.id, expected_pairing_code)? {
            bail!("pairing code does not match this contact card");
        }
        self.add_contact(card)
    }

    /// Internal persistence method used after an explicit trust decision, and
    /// by crate-local trusted fixture tests. Not available to external callers.
    pub(crate) fn add_contact(&self, card: &ContactCard) -> Result<()> {
        self.store()?.pin_contact(card)
    }

    /// Inspect only locally pinned cards. Contacts live in the encrypted local
    /// database and are never uploaded or queried from a service.
    pub fn pinned_contacts(&self) -> Result<Vec<ContactCard>> {
        self.store()?.contacts()
    }

    /// Disappearing messages: delete received messages and DELIVERED outgoing
    /// ciphertext (v1 envelopes and v2 packets/plaintext) stored more than
    /// `older_than` ago. Queued, undelivered items and ratchet session state
    /// are never removed. Returns rows deleted.
    pub fn purge_older_than(&self, older_than: Duration) -> Result<u64> {
        let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        let cutoff = now.saturating_sub(u64::try_from(older_than.as_millis())?);
        let v1 = self.store()?.purge_older_than(cutoff)?;
        let v2 = RatchetStore::open(&self.dir, self.identity.as_ref())?.purge_older_than(cutoff)?;
        Ok(v1 + v2)
    }

    pub fn contact(&self, id: &str) -> Result<ContactCard> {
        if id.len() != 64 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
            bail!("contact fingerprint must be exactly 64 hexadecimal characters");
        }
        self.store()?
            .contact(id)?
            .with_context(|| format!("no pinned contact {id}"))
    }
}

/// Overwrite `path` in place with random bytes (same length, no truncation) and
/// fsync. Best effort only on SSDs/APFS/snapshots; see docs/PRIVACY_DEVICE_3_3.md.
fn shred_file(path: &Path) -> Result<()> {
    use rand_core::{OsRng, RngCore};
    let len = fs::symlink_metadata(path)?.len();
    let mut file = OpenOptions::new().write(true).open(path)?;
    let mut buf = vec![0u8; 8192];
    let mut left = len;
    while left > 0 {
        let n = left.min(buf.len() as u64) as usize;
        OsRng.fill_bytes(&mut buf[..n]);
        file.write_all(&buf[..n])?;
        left -= n as u64;
    }
    file.sync_all()?;
    Ok(())
}

/// Panic wipe by crypto-shredding. The SQLCipher key is derived from the secrets
/// sealed in `identity.vault`, so destroying the vault makes the database
/// unreadable even if its blocks survive on flash. Order: overwrite + fsync the
/// vault (and any legacy identity.json), then delete the whole profile.
/// Refuses anything that does not look like an Aether profile. Needs no passphrase.
pub fn wipe_profile(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir)
        .with_context(|| format!("cannot inspect profile {}", dir.display()))?;
    if !meta.file_type().is_dir() {
        bail!("wipe target must be a real directory, not a symlink or file");
    }
    let vault = dir.join(VAULT_FILENAME);
    let vault_meta = fs::symlink_metadata(&vault)
        .context("not an Aether profile (no identity.vault); refusing to wipe")?;
    if !vault_meta.file_type().is_file() || vault_meta.len() > MAX_VAULT_BYTES as u64 {
        bail!("not an Aether profile (identity.vault is not a plain vault file); refusing to wipe");
    }
    let sealed: serde_json::Value = serde_json::from_slice(&fs::read(&vault)?).context(
        "not an Aether profile (identity.vault is not a sealed vault); refusing to wipe",
    )?;
    if sealed.get("kdf").is_none() || sealed.get("ciphertext").is_none() {
        bail!("not an Aether profile (identity.vault is not a sealed vault); refusing to wipe");
    }
    // Bound to the Keychain? Delete that item too (best effort); it is half the key.
    #[cfg(target_os = "macos")]
    if let Some(account) = fs::read(&vault)
        .ok()
        .and_then(|b| vault_info(&b).ok())
        .and_then(|i| i.pepper_account)
    {
        let _ = aether_vault::keychain::delete_pepper(&account);
    }
    let mut shredded = shred_file(&vault);
    // Persona sub-profiles hold their own vaults: shred those too.
    if let Ok(entries) = fs::read_dir(dir.join("personas")) {
        for entry in entries.flatten() {
            let persona_vault = entry.path().join(VAULT_FILENAME);
            if fs::symlink_metadata(&persona_vault).is_ok_and(|m| m.file_type().is_file()) {
                shredded = shredded.and(shred_file(&persona_vault));
            }
        }
    }
    let legacy = dir.join(LEGACY_IDENTITY_FILENAME);
    if fs::symlink_metadata(&legacy).is_ok_and(|m| m.file_type().is_file()) {
        shredded = shredded.and(shred_file(&legacy));
    }
    // Remove even if shredding failed: leaving a profile behind is worse.
    let removed = fs::remove_dir_all(dir).context("could not remove profile directory");
    shredded.context("could not overwrite identity.vault")?;
    removed
}

/// Profile-directory safety checks, then the raw vault bytes.
fn read_sealed_vault(dir: &Path) -> Result<Vec<u8>> {
    // Protect the directory containing the encrypted vault and contact pins.
    // A secure vault file inside a world-readable/symlinked profile is NOT
    // a secure profile: contacts and database metadata are sensitive too.
    check_private_directory(dir)?;
    if dir.join("contacts").exists() {
        check_private_directory(&dir.join("contacts"))?;
    }
    if dir.join(LEGACY_IDENTITY_FILENAME).exists() {
        bail!("unencrypted identity.json is still present: migrate or securely remove it before unlocking this profile");
    }
    check_private_file(&dir.join(VAULT_FILENAME))?;
    let sealed = fs::read(dir.join(VAULT_FILENAME))?;
    if sealed.len() > MAX_VAULT_BYTES {
        bail!("encrypted identity vault too large");
    }
    Ok(sealed)
}

fn keychain_pepper(account: &str) -> Result<zeroize::Zeroizing<[u8; PEPPER_LENGTH]>> {
    #[cfg(target_os = "macos")]
    {
        aether_vault::keychain::fetch_pepper(account)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = account;
        bail!("this profile is bound to the macOS Keychain and cannot be unlocked on this OS")
    }
}

fn check_private_directory(path: &Path) -> Result<()> {
    // symlink_metadata does not follow a symlink: never place secrets or
    // contact pins under a directory redirected by another local user.
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("cannot inspect private directory {}", path.display()))?;
    if !meta.file_type().is_dir() {
        bail!(
            "private profile directory must be a real directory, not a symlink: {}",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            bail!(
                "private directory permissions too broad; run chmod 700 {}",
                path.display()
            );
        }
    }
    Ok(())
}

fn private_directory(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    // The target might have existed already. Creation mode does NOT protect
    // an existing world-readable directory or a symlink.
    check_private_directory(path)
}

/// Refuse insecure permissions and symlinks for private identity files.
fn check_private_file(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("cannot inspect private file {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("private identity file must be a regular file, not a symlink");
    }
    if meta.len() > MAX_VAULT_BYTES as u64 {
        bail!("private identity file too large");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            bail!(
                "identity vault permissions too broad; run chmod 600 {}",
                path.display()
            );
        }
    }
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    // This helper handles PUBLIC contact-card JSON, not message bodies. Reject
    // oversized files before allocating memory for an untrusted card import.
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("cannot inspect {}", path.display()))?;
    if !metadata.file_type().is_file() {
        bail!(
            "contact card must be a regular file, not a symlink: {}",
            path.display()
        );
    }
    if metadata.len() > MAX_CONTACT_JSON_BYTES {
        bail!("contact card exceeds {} bytes", MAX_CONTACT_JSON_BYTES);
    }
    Ok(serde_json::from_slice(&fs::read(path).with_context(
        || format!("cannot read {}", path.display()),
    )?)?)
}

async fn send_frame(stream: &mut FramedTcp, frame: &PeerFrame) -> Result<()> {
    timeout(
        IO_TIMEOUT,
        stream.send(tokio_util::bytes::Bytes::from(serde_json::to_vec(frame)?)),
    )
    .await
    .context("peer write timeout")??;
    Ok(())
}

async fn receive_frame(stream: &mut FramedTcp) -> Result<PeerFrame> {
    let bytes = timeout(IO_TIMEOUT, stream.next())
        .await
        .context("peer read timeout")?
        .context("peer disconnected without responding")??;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Legacy TCP-only API used by MVP 0.3 callers.
pub async fn send_direct(
    address: &str,
    sender: &Identity,
    envelope: &Envelope,
    recipient: &ContactCard,
) -> Result<()> {
    send_tcp(address, sender, envelope, recipient).await
}

/// Try configured routes in priority order. Every adapter sends the EXACT SAME
/// envelope and must verify Bob's signed receipt before returning success.
/// Errors never modify the message, the recipient's pinned key, or SQLite.
pub async fn send_over_routes(
    sender: &Identity,
    envelope: &Envelope,
    recipient: &ContactCard,
    routes: &[PeerRoute],
    registry: &TransportRegistry,
) -> Result<String> {
    if envelope.to != recipient.id {
        bail!("route points at a different pinned recipient");
    }
    if routes.is_empty() {
        bail!("no route configured for peer");
    }
    let mut errors = Vec::new();
    for route in routes {
        aether_transport::send_jitter().await;
        let result = match registry.get(&route.scheme) {
            Some(adapter) => {
                adapter
                    .send(&route.address, sender, envelope, recipient)
                    .await
            }
            None => Err(anyhow::anyhow!("no registered {} transport", route.scheme)),
        };
        match result {
            Ok(()) => return Ok(format!("{}:{}", route.scheme, route.name)),
            Err(err) => errors.push(format!("{}:{} => {err:#}", route.scheme, route.name)),
        }
    }
    bail!(
        "all {} direct routes failed: {}",
        routes.len(),
        errors.join("; ")
    )
}

/// Authenticate, decrypt and durably store ciphertext before signing a receipt.
/// This shared acceptance path works identically for TCP and UDP retransmits.
fn accept_envelope(profile: &Profile, envelope: &Envelope) -> Result<DeliveryReceipt> {
    if envelope.to != profile.card()?.id {
        bail!("envelope addressed to another device");
    }
    let trusted_sender = profile.contact(&envelope.from)?;
    let _plaintext = decrypt_message(profile.identity(), &trusted_sender, envelope)?;
    profile.store()?.accept_incoming(envelope)?;
    sign_receipt(profile.identity(), envelope)
}

/// Accept only authenticated, Noise-encrypted TCP envelopes. A short-lived,
/// signed *discovery challenge* is still supported in plaintext on the same
/// listener; legacy plaintext Envelope frames are explicitly forbidden.
/// Noise IK proves the initiator owns its pinned X25519 static key before
/// any message processing and the sender ID must match that key's contact.
pub async fn receive_connection(tcp: TcpStream, profile: &Profile) -> Result<()> {
    let mut stream = Framed::new(tcp, codec());
    let first = timeout(IO_TIMEOUT, stream.next())
        .await
        .context("first TCP frame timed out")?
        .context("peer closed before sending a frame")??;
    if let Ok(frame) = serde_json::from_slice::<PeerFrame>(&first) {
        match frame {
            PeerFrame::DiscoveryChallenge { challenge } => {
                let now_ms = unix_time_ms()?;
                for contact in profile.pinned_contacts()? {
                    if verify_discovery_challenge(&challenge, profile.identity(), &contact, now_ms)
                        .is_ok()
                    {
                        let proof =
                            sign_discovery_proof(profile.identity(), &contact, &challenge, now_ms)?;
                        return send_frame(&mut stream, &PeerFrame::DiscoveryProof { proof }).await;
                    }
                }
                bail!("discovery challenger is not a pinned authenticated contact");
            }
            _ => bail!("unencrypted application frames rejected: Noise IK is required"),
        }
    }
    let pinned = profile.pinned_contacts()?;
    let (mut session, authenticated) =
        EncryptedSession::respond_to_first(stream, &first, profile.identity(), &pinned).await?;
    let started = Instant::now();
    let mut accepted = 0usize;
    while accepted < MAX_SESSION_ENVELOPES && started.elapsed() < MAX_INBOUND_SESSION_AGE {
        let Some(frame) = session.recv_inbound().await? else {
            break;
        };
        match frame {
            PeerFrame::Envelope { envelope } => {
                if envelope.from != authenticated.id {
                    bail!("Noise peer identity does not match signed envelope sender");
                }
                let receipt = accept_envelope(profile, &envelope)?;
                session.send(&PeerFrame::Receipt { receipt }).await?;
            }
            PeerFrame::PrekeyRequest { version } => {
                if version != aether_ratchet::RATCHET_VERSION {
                    bail!("unsupported authenticated prekey request version");
                }
                // Only an already-pinned, Noise-authenticated peer can ask for
                // our signed public bundle. This is NOT a public key server.
                // The SQLCipher transaction completes before network I/O.
                let bundle = {
                    let mut store = RatchetStore::open(profile.dir(), profile.identity())?;
                    store.init_account(profile.identity())?;
                    store
                        .export_prekey_bundle(profile.identity(), unix_time_ms()?, false)?
                        .0
                };
                session
                    .send(&PeerFrame::PrekeyResponse {
                        version: aether_ratchet::RATCHET_VERSION,
                        bundle_json: serde_json::to_string(&bundle)?,
                    })
                    .await?;
            }
            PeerFrame::RatchetMessage {
                packet_json,
                sender_bundle_json,
            } => {
                if packet_json.len() > MAX_RATCHET_PACKET_JSON || sender_bundle_json.len() > 4096 {
                    bail!("ratchet frame exceeded its length limit");
                }
                let packet: RatchetPacket = serde_json::from_str(&packet_json)?;
                if packet.from != authenticated.id {
                    bail!("ratchet sender not bound to authenticated Noise identity");
                }
                let bundle: SignedPrekeyBundle = serde_json::from_str(&sender_bundle_json)?;
                // Keep rusqlite's non-Send Connection entirely OUTSIDE the
                // subsequent network await; the listener is a Tokio Send task.
                {
                    let mut store = RatchetStore::open(profile.dir(), profile.identity())?;
                    store.accept_incoming(
                        profile.identity(),
                        &authenticated,
                        &bundle,
                        &packet,
                        unix_time_ms()?,
                    )?;
                }
                // Signed ACK only AFTER ratchet, ciphertext and inbox are committed.
                let receipt = sign_ratchet_receipt(
                    profile.identity(),
                    &packet.message_id,
                    &packet.from,
                    &packet.sha256()?,
                )?;
                session.send(&PeerFrame::RatchetReceipt { receipt }).await?;
            }
            // Cover traffic: authenticated, then dropped. Nothing is stored or
            // acknowledged, but it still counts toward the session limits.
            PeerFrame::Cover => {}
            _ => bail!("unexpected control frame inside Noise session"),
        }
        accepted += 1;
    }
    Ok(())
}

/// A direct-key bootstrap is never a trust-on-first-use operation: both
/// devices must already have independently verified and pinned contact cards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrekeyBootstrap {
    Cached,
    RefreshedDirect,
    KeptValidCachedOffline,
    KeptExistingSessionOffline,
}

/// Prepare signed Olm public prekeys before queuing a v2 message.
/// - Automatically creates or reuses this device's bounded, signed prekey.
/// - Uses the pinned contact's existing valid bundle when possible (offline).
/// - If missing/expired, fetches directly through a pinned Noise TCP route.
/// - Near expiry, opportunistically refreshes, but never prevents offline
///   encryption using a still-valid cached bundle.
/// - No hosted directory, central mailbox, plaintext buffering on servers,
///   or downgrade to legacy wire v1.
///
/// It does NOT enqueue user plaintext: the caller must queue only after
/// successful bootstrap, committing ciphertext and Olm state atomically.
pub async fn prepare_ratchet_prekeys(
    profile: &Profile,
    pinned: &ContactCard,
    override_tcp: Option<&str>,
) -> Result<PrekeyBootstrap> {
    let verified = profile.contact(&pinned.id)?;
    if verified != *pinned {
        bail!("ratchet prekey bootstrap requires an unchanged pinned contact");
    }
    let now = unix_time_ms()?;
    {
        let mut store = RatchetStore::open(profile.dir(), profile.identity())?;
        store.init_account(profile.identity())?;
        // Reuse the current public one-time key; generation is capacity-guarded
        // and only happens if local lifecycle policy demands it.
        store.export_prekey_bundle(profile.identity(), now, false)?;
    }
    let freshness = RatchetStore::open(profile.dir(), profile.identity())?
        .remote_prekey_freshness(pinned, now)?;
    if freshness == RemotePrekeyFreshness::Fresh {
        return Ok(PrekeyBootstrap::Cached);
    }
    let addresses: Vec<String> = match override_tcp {
        Some(address) => vec![address.to_owned()],
        None => profile
            .store()?
            .routes_for(&pinned.id)?
            .into_iter()
            .filter(|route| route.scheme == "tcp")
            .take(MAX_RATCHET_ROUTES_PER_ATTEMPT)
            .map(|route| route.address)
            .collect(),
    };
    let mut errors = Vec::new();
    for address in addresses.into_iter().take(MAX_RATCHET_ROUTES_PER_ATTEMPT) {
        // A malicious or unreachable peer must not block a CLI indefinitely.
        match timeout(
            aether_transport::proxy::with_proxy_allowance(Duration::from_secs(8)),
            fetch_prekey_direct(profile, pinned, &address),
        )
        .await
        {
            Ok(Ok(_)) => return Ok(PrekeyBootstrap::RefreshedDirect),
            Ok(Err(error)) => errors.push(format!("{address}: {error:#}")),
            Err(_) => errors.push(format!("{address}: direct prekey request timed out")),
        }
    }
    // A near-expiry cached bundle remains cryptographically valid NOW.
    // Keep offline sending available; never downgrade or fake a new bundle.
    if freshness == RemotePrekeyFreshness::ExpiringSoon {
        return Ok(PrekeyBootstrap::KeptValidCachedOffline);
    }
    if freshness == RemotePrekeyFreshness::Expired
        && RatchetStore::open(profile.dir(), profile.identity())?
            .has_primary_session(profile.identity(), pinned)?
    {
        // Reusing an established Olm session is safe from prekey expiry: the
        // cached signed bundle authenticates the old pinned identity while
        // the persisted session encrypts the message, without new 3DH.
        return Ok(PrekeyBootstrap::KeptExistingSessionOffline);
    }
    bail!(
        "no valid cached peer prekey and no authenticated direct refresh succeeded; \
         connect to a pinned peer or use prekey-import ({}); no message was queued",
        errors.join("; ")
    )
}

/// Refresh a pinned contact's signed public Olm prekey directly over a Noise
/// authenticated TCP session. The endpoint must already be reachable via a
/// manual, device-local or verified-discovery route. No hosted directory.
/// Fail-closed on a wrong identity, unsupported protocol or malformed bundle.
pub async fn fetch_prekey_direct(
    profile: &Profile,
    pinned: &ContactCard,
    address: &str,
) -> Result<SignedPrekeyBundle> {
    // Require an explicitly pinned identity before doing any network I/O.
    let expected = profile.contact(&pinned.id)?;
    if expected != *pinned {
        bail!("prekey refresh contact not pinned on this device");
    }
    let tcp = aether_transport::proxy::connect(address, Duration::from_secs(3))
        .await
        .context("direct peer prekey TCP connection failed")?;
    let mut session = EncryptedSession::initiate(tcp, profile.identity(), pinned).await?;
    session
        .send(&PeerFrame::PrekeyRequest {
            version: aether_ratchet::RATCHET_VERSION,
        })
        .await?;
    let frame = session
        .recv()
        .await?
        .context("peer closed before authenticated prekey response")?;
    let bundle_json = match frame {
        PeerFrame::PrekeyResponse {
            version,
            bundle_json,
        } if version == aether_ratchet::RATCHET_VERSION => bundle_json,
        _ => bail!("peer did not return a matching authenticated prekey response"),
    };
    if bundle_json.len() > 4096 {
        bail!("peer prekey response too large");
    }
    let bundle: SignedPrekeyBundle = serde_json::from_str(&bundle_json)?;
    let now = unix_time_ms()?;
    bundle.verify(pinned, now)?;
    // A newer legitimate prekey cannot be overwritten by a delayed response.
    // Import itself uses one atomic device-local SQLCipher transaction.
    RatchetStore::open(profile.dir(), profile.identity())?.import_prekey(pinned, &bundle, now)?;
    Ok(bundle)
}

/// Transmit exactly one stored Olm packet through authenticated direct TCP.
/// Every call (so every retry of the same queued packet) opens a fresh Noise IK
/// session with new ephemeral keys, so the wire bytes of two attempts share
/// nothing even though the stored packet is identical
/// (see `tests/retry_wire.rs`).
/// Only v2 works here. There is deliberately no v1/UDP fallback.
/// Returns a *verified* v2 receipt; the caller commits delivery locally.
pub async fn send_ratchet_direct(
    address: &str,
    sender: &Identity,
    packet: &RatchetPacket,
    sender_bundle: &SignedPrekeyBundle,
    pinned_recipient: &ContactCard,
) -> Result<RatchetReceipt> {
    send_ratchet_direct_timed(address, sender, packet, sender_bundle, pinned_recipient)
        .await
        .map(|(receipt, _)| receipt)
}

/// Only successful, recipient-verified delivery attempts yield complete phase
/// timings. A failed connection is never counted as a successful latency sample.
/// This is sender-observed elapsed time; recipient SQLCipher commit happens
/// INSIDE `send_and_receipt_wait_us` and is not individually distinguishable.
#[derive(Debug, Clone, Copy)]
struct NetworkTiming {
    tcp_connect_us: u64,
    noise_handshake_us: u64,
    send_and_receipt_wait_us: u64,
    receipt_verification_us: u64,
}

async fn send_ratchet_direct_timed(
    address: &str,
    sender: &Identity,
    packet: &RatchetPacket,
    sender_bundle: &SignedPrekeyBundle,
    pinned_recipient: &ContactCard,
) -> Result<(RatchetReceipt, NetworkTiming)> {
    if packet.from != sender.contact_card()?.id
        || packet.to != pinned_recipient.id
        || sender_bundle.peer_id != packet.from
    {
        bail!("ratchet route, sender bundle and pinned identities disagree");
    }
    sender_bundle.verify(&sender.contact_card()?, sender_bundle.issued_at_ms)?;
    aether_transport::send_jitter().await;
    let connected_at = Instant::now();
    let tcp = aether_transport::proxy::connect(address, Duration::from_secs(3))
        .await
        .context("direct v2 TCP connection failed")?;
    let tcp_connect_us = as_microseconds(connected_at.elapsed());
    let handshake_started = Instant::now();
    let mut session = EncryptedSession::initiate(tcp, sender, pinned_recipient).await?;
    let noise_handshake_us = as_microseconds(handshake_started.elapsed());
    let exchange_started = Instant::now();
    session
        .send(&PeerFrame::RatchetMessage {
            packet_json: serde_json::to_string(packet)?,
            sender_bundle_json: serde_json::to_string(sender_bundle)?,
        })
        .await?;
    let response = session
        .recv()
        .await?
        .context("recipient closed without v2 receipt")?;
    let send_and_receipt_wait_us = as_microseconds(exchange_started.elapsed());
    let verification_started = Instant::now();
    let receipt = match response {
        PeerFrame::RatchetReceipt { receipt } => receipt,
        _ => bail!("recipient did not acknowledge v2 (no legacy downgrade)"),
    };
    aether_core::verify_ratchet_receipt(
        &receipt,
        &packet.message_id,
        &packet.from,
        pinned_recipient,
        &packet.sha256()?,
    )?;
    Ok((
        receipt,
        NetworkTiming {
            tcp_connect_us,
            noise_handshake_us,
            send_and_receipt_wait_us,
            receipt_verification_us: as_microseconds(verification_started.elapsed()),
        },
    ))
}

/// Send one payload-free Cover frame inside a fresh authenticated Noise
/// session and hang up. No reply is expected or stored.
pub async fn send_cover(
    address: &str,
    sender: &Identity,
    pinned_recipient: &ContactCard,
) -> Result<()> {
    aether_transport::send_jitter().await;
    let tcp = aether_transport::proxy::connect(address, Duration::from_secs(3)).await?;
    let mut session = EncryptedSession::initiate(tcp, sender, pinned_recipient).await?;
    session.send(&PeerFrame::Cover).await
}

/// Next cover delay: uniformly within +-50% of `base_ms` (mean `base_ms`).
pub fn cover_delay(base_ms: u64, random: u64) -> Duration {
    let low = base_ms / 2;
    Duration::from_millis(low + random % (base_ms + 1))
}

/// macOS: `pmset -g batt` says "Now drawing from 'AC Power'" on mains.
pub fn pmset_on_ac(output: &str) -> bool {
    output.contains("AC Power")
}

/// Linux: `(type, online)` file contents of each /sys/class/power_supply entry.
/// No battery at all (desktop, server, VM) counts as mains power. `None` when a
/// battery exists but no Mains supply reports its state (cannot tell).
pub fn sysfs_mains_online(entries: &[(String, String)]) -> Option<bool> {
    let mains: Vec<bool> = entries
        .iter()
        .filter(|(kind, _)| kind.trim() == "Mains")
        .map(|(_, online)| online.trim() == "1")
        .collect();
    if !mains.is_empty() {
        return Some(mains.contains(&true));
    }
    let has_battery = entries.iter().any(|(kind, _)| kind.trim() == "Battery");
    (!has_battery).then_some(true)
}

/// Best-effort "unmetered" check: on AC power. `None` means unknown, which the
/// caller treats as metered.
fn on_ac_power() -> Option<bool> {
    if cfg!(target_os = "macos") {
        let out = std::process::Command::new("pmset")
            .args(["-g", "batt"])
            .output()
            .ok()?;
        return Some(pmset_on_ac(&String::from_utf8_lossy(&out.stdout)));
    }
    if cfg!(target_os = "linux") {
        let entries: Vec<(String, String)> = fs::read_dir("/sys/class/power_supply")
            .ok()?
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                Some((
                    fs::read_to_string(p.join("type")).ok()?,
                    fs::read_to_string(p.join("online")).unwrap_or_default(),
                ))
            })
            .collect();
        return sysfs_mains_online(&entries);
    }
    None
}

/// Opt-in cover traffic: about every `base_ms`, send one Cover frame to a random
/// pinned contact that has a TCP route. Failures are ignored by design.
/// With `unmetered_only`, frames are sent only while on AC power; if that cannot
/// be determined the device is treated as metered (no cover, logged once).
pub async fn cover_loop(profile: Profile, base_ms: u64, unmetered_only: bool) -> Result<()> {
    if base_ms == 0 {
        bail!("cover interval must be positive");
    }
    let mut warned = false;
    loop {
        tokio::time::sleep(cover_delay(base_ms, aether_transport::random_u64())).await;
        if unmetered_only {
            match tokio::task::spawn_blocking(on_ac_power)
                .await
                .ok()
                .flatten()
            {
                Some(true) => {}
                Some(false) => continue,
                None => {
                    if !warned {
                        warned = true;
                        eprintln!("cover traffic paused: cannot tell if power is unmetered (use --cover-when always to override)");
                    }
                    continue;
                }
            }
        }
        let targets: Vec<(ContactCard, String)> = profile
            .pinned_contacts()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|card| {
                let route = profile
                    .store()
                    .ok()?
                    .routes_for(&card.id)
                    .ok()?
                    .into_iter()
                    .find(|r| r.scheme == "tcp")?;
                Some((card, route.address))
            })
            .collect();
        if targets.is_empty() {
            continue;
        }
        let (card, address) = &targets[aether_transport::random_u64() as usize % targets.len()];
        let _ = send_cover(address, profile.identity(), card).await;
    }
}

/// Cross-process, device-local v2 outbound lease. Drop releases after both
/// success and cancellation; a crashed process is recovered by expiry. The
/// token prevents a delayed owner releasing a later worker's lease.
struct RatchetOutboundLease<'a> {
    profile: &'a Profile,
    peer_id: String,
    token: String,
}

impl<'a> RatchetOutboundLease<'a> {
    fn acquire(profile: &'a Profile, peer_id: &str, now_ms: u64) -> Result<Option<Self>> {
        let token = Uuid::new_v4().to_string();
        let acquired = RatchetStore::open(profile.dir(), profile.identity())?
            .try_acquire_peer_lease(peer_id, &token, now_ms)?;
        Ok(acquired.then(|| Self {
            profile,
            peer_id: peer_id.to_owned(),
            token,
        }))
    }
}

impl Drop for RatchetOutboundLease<'_> {
    fn drop(&mut self) {
        // Best-effort release; on I/O failure the short lease will expire.
        if let Ok(store) = RatchetStore::open(self.profile.dir(), self.profile.identity()) {
            let _ = store.release_peer_lease(&self.peer_id, &self.token);
        }
    }
}

/// Retry only on explicitly configured direct TCP routes; ciphertext is never
/// re-encrypted or silently downgraded. No intermediate storage is contacted.
pub async fn flush_ratchet_for(
    profile: &Profile,
    recipient: &ContactCard,
    override_tcp: Option<&str>,
) -> Result<(usize, usize)> {
    aether_transport::batch_wait().await;
    let mut delivered = 0usize;
    let own = profile.card()?;
    let bundle =
        RatchetStore::open(profile.dir(), profile.identity())?.cached_signed_prekey(&own)?;
    let addresses: Vec<String> = if let Some(override_tcp) = override_tcp {
        vec![override_tcp.to_owned()]
    } else {
        profile
            .store()?
            .routes_for(&recipient.id)?
            .into_iter()
            .filter(|route| route.scheme == "tcp")
            .take(MAX_RATCHET_ROUTES_PER_ATTEMPT)
            .map(|route| route.address)
            .collect()
    };
    for _ in 0..16 {
        // Lease one packet at a time, allowing a daemon and a manual flush to
        // coordinate without a permanent device-wide outbound lock.
        let Some(_lease) = RatchetOutboundLease::acquire(profile, &recipient.id, unix_time_ms()?)?
        else {
            break;
        };
        let packet = RatchetStore::open(profile.dir(), profile.identity())?
            .pending_packets(&recipient.id, 1)?
            .into_iter()
            .next();
        let Some(packet) = packet else {
            break;
        };
        let receipt = tokio::time::timeout(
            aether_transport::proxy::with_proxy_allowance(MAX_RATCHET_NETWORK_ATTEMPT),
            async {
                for address in &addresses {
                    if let Ok(proof) = send_ratchet_direct(
                        address,
                        profile.identity(),
                        &packet,
                        &bundle,
                        recipient,
                    )
                    .await
                    {
                        return Some(proof);
                    }
                }
                None
            },
        )
        .await
        .ok()
        .flatten();
        match receipt {
            Some(proof) => {
                RatchetStore::open(profile.dir(), profile.identity())?.accept_delivery_receipt(
                    &packet.message_id,
                    recipient,
                    &proof,
                )?;
                delivered += 1;
            }
            None => break, // no bypassing the oldest failed packet
        }
    }
    let (remaining, _, _) = RatchetStore::open(profile.dir(), profile.identity())?.counts()?;
    Ok((delivered, remaining as usize))
}

/// Opt-in ONE-message direct delivery benchmark; like manual flush, this
/// actually attempts delivery and verifies/commits the signed receipt. It does
/// not encrypt again, does not contact a relay and does not auto-downgrade.
/// Only the earliest queued packet for the pinned peer is eligible.
/// A concurrent worker may own the local lease; that is reported as "busy".
pub async fn benchmark_one_ratchet_delivery(
    profile: &Profile,
    recipient: &ContactCard,
    override_tcp: Option<&str>,
) -> Result<DeliveryTiming> {
    // Fail before I/O if the requested identity is not the exact pinned card.
    let pinned = profile.contact(&recipient.id)?;
    if pinned != *recipient {
        bail!("recipient does not match locally pinned contact");
    }
    let started = Instant::now();
    let Some(_lease) = RatchetOutboundLease::acquire(profile, &recipient.id, unix_time_ms()?)?
    else {
        return Ok(DeliveryTiming::empty("busy"));
    };
    let Some(packet) = RatchetStore::open(profile.dir(), profile.identity())?
        .pending_packets(&recipient.id, 1)?
        .into_iter()
        .next()
    else {
        return Ok(DeliveryTiming::empty("no_pending"));
    };
    let addresses: Vec<String> = match override_tcp {
        Some(ip) => vec![ip.to_owned()],
        None => profile
            .store()?
            .routes_for(&recipient.id)?
            .into_iter()
            .filter(|r| r.scheme == "tcp")
            .take(MAX_RATCHET_ROUTES_PER_ATTEMPT)
            .map(|r| r.address)
            .collect(),
    };
    if addresses.is_empty() {
        return Ok(DeliveryTiming::empty("no_route"));
    }
    let own_card = profile.card()?;
    let sender_bundle =
        RatchetStore::open(profile.dir(), profile.identity())?.cached_signed_prekey(&own_card)?;
    let network = tokio::time::timeout(
        aether_transport::proxy::with_proxy_allowance(MAX_RATCHET_NETWORK_ATTEMPT),
        async {
            for address in addresses {
                if let Ok(outcome) = send_ratchet_direct_timed(
                    &address,
                    profile.identity(),
                    &packet,
                    &sender_bundle,
                    recipient,
                )
                .await
                {
                    return Some(outcome);
                }
            }
            None
        },
    )
    .await
    .ok()
    .flatten();
    let Some((receipt, timing)) = network else {
        // Unlike background retry, the benchmark does not alter retry
        // deadlines. Existing queued ciphertext remains available to the
        // ordinary delivery worker. Never report success-only percentiles.
        let mut report = DeliveryTiming::empty("failed");
        report.total_active_us = Some(as_microseconds(started.elapsed()));
        return Ok(report);
    };
    let commit_started = Instant::now();
    RatchetStore::open(profile.dir(), profile.identity())?.accept_delivery_receipt(
        &packet.message_id,
        recipient,
        &receipt,
    )?;
    let local_receipt_commit_us = as_microseconds(commit_started.elapsed());
    let report = DeliveryTiming {
        schema: "aether.bench.delivery.v1",
        metric: "one_stored_ratchet_packet_direct_noise_tcp",
        outcome: "delivered",
        tcp_connect_us: Some(timing.tcp_connect_us),
        noise_handshake_us: Some(timing.noise_handshake_us),
        send_and_receipt_wait_us: Some(timing.send_and_receipt_wait_us),
        receipt_verification_us: Some(timing.receipt_verification_us),
        local_receipt_commit_us: Some(local_receipt_commit_us),
        total_active_us: Some(as_microseconds(started.elapsed())),
    };
    report
        .validate()
        .map_err(|reason| anyhow::anyhow!("invalid local latency report: {reason}"))?;
    Ok(report)
}

/// Result of one automatic v2 delivery pass. A v2 NoRoute is not an
/// attempted network delivery, so it does not increment backoff.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RatchetDeliveryPass {
    pub attempted: usize,
    pub delivered: usize,
    pub deferred: usize,
    pub no_route: usize,
    pub skipped: usize, // local competing sender won the peer lease
}

#[derive(Debug, Clone, Copy)]
enum RatchetAttempt {
    Delivered,
    Deferred,
    NoRoute,
    Skipped,
}

async fn attempt_due_ratchet_packet(
    profile: &Profile,
    packet: &RatchetPacket,
    now_ms: u64,
) -> Result<RatchetAttempt> {
    let Some(_lease) = RatchetOutboundLease::acquire(profile, &packet.to, now_ms)? else {
        return Ok(RatchetAttempt::Skipped);
    };
    // The selected packet may already have been delivered by a manual sender
    // while this worker was waiting to acquire the lease. Refresh the head.
    let current = RatchetStore::open(profile.dir(), profile.identity())?
        .due_head_for(&packet.to, unix_time_ms()?)?;
    if current.as_ref().map(|head| head.message_id.as_str()) != Some(packet.message_id.as_str()) {
        return Ok(RatchetAttempt::Skipped);
    }
    // Resolve the recipient from the user-pinned card before considering any
    // address. Route discovery never silently establishes identity trust.
    let pinned = profile.contact(&packet.to)?;
    let routes: Vec<_> = profile
        .store()?
        .routes_for(&pinned.id)?
        .into_iter()
        .filter(|route| route.scheme == "tcp")
        .collect();
    if routes.is_empty() {
        return Ok(RatchetAttempt::NoRoute);
    }

    let attempt = tokio::time::timeout(
        aether_transport::proxy::with_proxy_allowance(MAX_RATCHET_NETWORK_ATTEMPT),
        async {
            let sender_bundle = RatchetStore::open(profile.dir(), profile.identity())?
                .cached_signed_prekey(&profile.card()?)?;
            let mut last_error = None;
            for route in routes.into_iter().take(MAX_RATCHET_ROUTES_PER_ATTEMPT) {
                match send_ratchet_direct(
                    &route.address,
                    profile.identity(),
                    packet,
                    &sender_bundle,
                    &pinned,
                )
                .await
                {
                    Ok(proof) => {
                        // The reply was already cryptographically verified in the
                        // transport operation, and is verified AGAIN against the
                        // immutable locally queued packet before the DB update.
                        RatchetStore::open(profile.dir(), profile.identity())?
                            .accept_delivery_receipt(&packet.message_id, &pinned, &proof)?;
                        return Ok::<(), anyhow::Error>(());
                    }
                    Err(error) => {
                        last_error = Some(error);
                    }
                }
            }
            Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no usable v2 TCP route")))
        },
    )
    .await;

    match attempt {
        Ok(Ok(())) => {
            println!(
                "Aether v2 delivered {} (recipient-signed ratchet receipt)",
                packet.message_id
            );
            Ok(RatchetAttempt::Delivered)
        }
        other => {
            let error = match other {
                Ok(Err(error)) => error,
                Err(_) => anyhow::anyhow!("v2 peer delivery exceeded its network deadline"),
                Ok(Ok(())) => unreachable!(),
            };
            // Use failure time, not the start time: a network timeout must not
            // schedule the next attempt in the past, triggering a tight retry.
            // Opening a fresh SQLCipher handle also ensures no database handle
            // is ever held across an await. A failed receipt does NOT mark the
            // packet delivered, and never invokes the ratchet's encrypt().
            let next = RatchetStore::open(profile.dir(), profile.identity())?
                .defer_packet(&packet.message_id, unix_time_ms()?)?;
            eprintln!(
                "Aether v2 deferred {} until {:?}: {error:#}",
                packet.message_id, next
            );
            Ok(RatchetAttempt::Deferred)
        }
    }
}

/// Automatic delivery of locally queued v2 ciphertext. Due selection yields
/// at most ONE packet per recipient, in persistent queue order, so later
/// messages cannot overtake a failed earlier ratchet packet. Different peers
/// may progress in parallel. No UDP or legacy-v1 fallback is allowed here.
///
/// With `--batch-ms` this first waits for the next batch boundary, then keeps
/// passing while packets are delivered, so several messages to one peer also
/// leave in the same window instead of one per window.
pub async fn deliver_ratchet_due_once(
    profile: &Profile,
    now_ms: u64,
) -> Result<RatchetDeliveryPass> {
    if aether_transport::batch_ms() == 0 {
        return deliver_ratchet_pass(profile, now_ms).await;
    }
    aether_transport::batch_wait().await;
    let mut total = RatchetDeliveryPass::default();
    for _ in 0..16 {
        let pass = deliver_ratchet_pass(profile, unix_time_ms()?).await?;
        total.attempted += pass.attempted;
        total.delivered += pass.delivered;
        total.deferred += pass.deferred;
        total.no_route += pass.no_route;
        total.skipped += pass.skipped;
        if pass.delivered == 0 {
            break;
        }
    }
    Ok(total)
}

async fn deliver_ratchet_pass(profile: &Profile, now_ms: u64) -> Result<RatchetDeliveryPass> {
    let pending = RatchetStore::open(profile.dir(), profile.identity())?
        .due_packets(now_ms, MAX_RATCHET_DUE_PER_PASS)?;
    let operations = stream::iter(pending.into_iter().map(|packet| async move {
        attempt_due_ratchet_packet(profile, &packet, unix_time_ms()?).await
    }))
    .buffer_unordered(MAX_RATCHET_PEERS_PER_PASS);
    tokio::pin!(operations);
    let mut report = RatchetDeliveryPass::default();
    while let Some(result) = operations.next().await {
        match result? {
            RatchetAttempt::Delivered => {
                report.attempted += 1;
                report.delivered += 1;
            }
            RatchetAttempt::Deferred => {
                report.attempted += 1;
                report.deferred += 1;
            }
            RatchetAttempt::NoRoute => {
                report.no_route += 1;
            }
            RatchetAttempt::Skipped => {
                report.skipped += 1;
            }
        }
    }
    Ok(report)
}

/// Fixed-window UDP admission protects expensive authentication, cryptography
/// and SQLCipher writes from trivial datagram floods. Both per-IP and global
/// budgets apply; there is no per-IP tracking across process restarts.
struct UdpAdmission {
    window_started: Instant,
    accepted: u32,
    peers: HashMap<IpAddr, u32>,
}
impl UdpAdmission {
    fn new(now: Instant) -> Self {
        Self {
            window_started: now,
            accepted: 0,
            peers: HashMap::new(),
        }
    }
    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        if now.saturating_duration_since(self.window_started) >= Duration::from_secs(1) {
            self.window_started = now;
            self.accepted = 0;
            self.peers.clear();
        }
        if self.accepted >= MAX_UDP_TOTAL_PER_SECOND {
            return false;
        }
        let peer_count = self.peers.entry(ip).or_insert(0);
        if *peer_count >= MAX_UDP_PER_IP_PER_SECOND {
            return false;
        }
        *peer_count += 1;
        self.accepted += 1;
        true
    }
}

/// UDP datagrams are bounded; there is no intermediate relay or mailbox.
/// A lost ACK leads to a retransmission of the same idempotent ciphertext.
pub async fn listen_udp(profile: Profile, bind: &str) -> Result<()> {
    let socket = UdpSocket::bind(bind)
        .await
        .with_context(|| format!("cannot bind direct UDP listener to {bind}"))?;
    serve_udp(profile, socket).await
}

/// Accept a prebound socket so tests avoid racing over released ephemeral ports.
pub async fn serve_udp(profile: Profile, socket: UdpSocket) -> Result<()> {
    println!(
        "Aether UDP direct peer listening at {}",
        socket.local_addr()?
    );
    let mut buf = [0u8; MAX_UDP_DATAGRAM + 1];
    let mut admission = UdpAdmission::new(Instant::now());
    loop {
        let (size, remote) = socket.recv_from(&mut buf).await?;
        if size > MAX_UDP_DATAGRAM || !admission.allow(remote.ip(), Instant::now()) {
            continue;
        }
        let response = (|| -> Result<Vec<u8>> {
            let frame: PeerFrame = serde_json::from_slice(&buf[..size])?;
            let envelope = match frame {
                PeerFrame::Envelope { envelope } => envelope,
                _ => bail!("unsolicited UDP control frame"),
            };
            let receipt = accept_envelope(&profile, &envelope)?;
            let response = serde_json::to_vec(&PeerFrame::Receipt { receipt })?;
            if response.len() > MAX_UDP_DATAGRAM {
                bail!("receipt too large");
            }
            Ok(response)
        })();
        match response {
            Ok(reply) => {
                if let Err(err) = socket.send_to(&reply, remote).await {
                    eprintln!("UDP receipt send failed: {err}");
                }
            }
            Err(err) => eprintln!("Rejected UDP datagram from {remote}: {err:#}"),
        }
    }
}

/// A listener is hosted ON THE RECIPIENT DEVICE, not a central service.
pub async fn listen(profile: Profile, bind: &str) -> Result<()> {
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("cannot bind direct listener to {bind}"))?;
    println!("Aether direct peer listening at {}", listener.local_addr()?);
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        // Acquire capacity BEFORE accepting a socket. Otherwise a flood could
        // leave an unbounded number of already-accepted sockets waiting here.
        let permit = permits.clone().acquire_owned().await?;
        let (tcp, remote) = listener.accept().await?;
        let profile = profile.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(error) = receive_connection(tcp, &profile).await {
                eprintln!("Dropped connection from {remote}: {error:#}");
            }
        });
    }
}

/// MVP 2.5: desktop-owned direct TCP listener. It accepts a *prebound* socket
/// so startup failures are returned to the UI synchronously. Every accepted
/// connection is tracked; on profile lock we cancel the listener AND abort / join
/// in-flight per-peer handlers. No detached listener can retain a cloned Profile.
/// This method has no central relay, broker, or server-side durable state.
pub async fn serve_tcp_until(
    profile: Profile,
    listener: TcpListener,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut connections: JoinSet<()> = JoinSet::new();
    let result: Result<()> = loop {
        if *stop.borrow() {
            break Ok(());
        }
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() { break Ok(()); }
            }
            done = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(err)) = done {
                    eprintln!("Direct TCP handler stopped: {err}");
                }
            }
            accepted = async {
                let permit = permits.clone().acquire_owned().await?;
                let (stream, remote) = listener.accept().await?;
                Ok::<_, anyhow::Error>((stream, remote, permit))
            } => {
                let (stream, remote, permit) = match accepted {
                    Ok(value) => value,
                    Err(err) => break Err(err),
                };
                let peer = profile.clone();
                connections.spawn(async move {
                    let _permit = permit;
                    if let Err(err) = receive_connection(stream, &peer).await {
                        eprintln!("Direct TCP peer {remote} disconnected: {err:#}");
                    }
                });
            }
        }
    };
    connections.abort_all();
    while connections.join_next().await.is_some() {}
    result
}

/// Desktop-owned v2-only retry loop. The old experimental v1/UDP outbox is not
/// touched by this GUI daemon. Every attempt reuses the locally stored ratchet
/// ciphertext and requires the recipient's signed receipt.
pub async fn ratchet_outbound_until(
    profile: Profile,
    interval: Duration,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    if interval < Duration::from_millis(100) || interval > Duration::from_secs(60) {
        bail!("outbound interval must be between 100ms and 60s");
    }
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if *stop.borrow() {
            return Ok(());
        }
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() { return Ok(()); }
            }
            _ = ticker.tick() => {
                deliver_ratchet_due_once(&profile, unix_time_ms()?).await?;
            }
        }
    }
}

/// Local wall clock for durable retry deadlines (not a cryptographic input).
pub fn unix_time_ms() -> Result<u64> {
    Ok(u64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
    )?)
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryPass {
    pub attempted: usize,
    pub delivered: usize,
    pub deferred: usize,
}

/// Try only messages due now and with a user-configured local peer endpoint.
/// A valid signed recipient receipt is required to mark a message delivered.
/// Any failed connection/verification leaves the same ciphertext in SQLite.
pub async fn deliver_due_once(profile: &Profile, now_ms: u64) -> Result<DeliveryPass> {
    let transports = TransportRegistry::defaults();
    deliver_due_once_with_registry(profile, now_ms, &transports).await
}

/// A single bounded delivery pass. Distinct peers can progress independently,
/// while each pooled TCP Noise session serializes its own message/receipt pairs.
/// Retaining the registry between passes avoids unnecessary Noise handshakes.
/// SQLite is always opened and closed locally, never held across network I/O.
pub async fn deliver_due_once_with_registry(
    profile: &Profile,
    now_ms: u64,
    transports: &TransportRegistry,
) -> Result<DeliveryPass> {
    let pending = profile
        .store()?
        .due_outgoing(now_ms, MAX_DELIVERIES_PER_PASS)?;
    let mut report = DeliveryPass::default();
    let attempts = stream::iter(pending.into_iter().map(|item| async move {
        let result = match profile.contact(&item.envelope.to) {
            Ok(contact) => {
                send_over_routes(
                    profile.identity(),
                    &item.envelope,
                    &contact,
                    &item.routes,
                    transports,
                )
                .await
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(route) => {
                profile.store()?.mark_delivered(&item.envelope)?;
                println!(
                    "Aether delivered {} on {route} (recipient-signed ACK)",
                    item.envelope.message_id
                );
                Ok::<bool, anyhow::Error>(true)
            }
            Err(error) => {
                // Timeout or a bad receipt never deletes the encrypted outbox.
                // Use the time at failure to avoid immediate retry loops.
                let next = profile
                    .store()?
                    .record_failed_attempt(&item.envelope, unix_time_ms()?)?;
                if let Some(deadline) = next {
                    eprintln!(
                        "Aether delivery deferred {} until {deadline} ms: {error:#}",
                        item.envelope.message_id
                    );
                }
                Ok(false)
            }
        }
    }))
    .buffer_unordered(MAX_PARALLEL_DELIVERIES);
    tokio::pin!(attempts);
    while let Some(result) = attempts.next().await {
        report.attempted += 1;
        if result? {
            report.delivered += 1;
        } else {
            report.deferred += 1;
        }
    }
    Ok(report)
}

/// Outbound-only worker: allows a sender to queue messages in a separate CLI
/// invocation while this device's daemon watches the local SQLite outbox.
/// No centralized service, account, discovery provider or mailbox is contacted.
pub async fn outbound_loop(profile: Profile, interval: Duration) -> Result<()> {
    if interval < Duration::from_millis(100) || interval > Duration::from_secs(60) {
        bail!("outbound interval must be between 100ms and 60s");
    }
    // Keep the same TCP session cache for the whole lifetime of this daemon.
    let transports = TransportRegistry::defaults();
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        deliver_due_once_with_registry(&profile, unix_time_ms()?, &transports).await?;
        // Opt-in v2 packets are retried through the ratchet-only path, never
        // silently converted to v1 or the experimental UDP datagram adapter.
        deliver_ratchet_due_once(&profile, unix_time_ms()?).await?;
    }
}

/// Private, authenticated TCP probe. A beacon is never enough to create a
/// route: the endpoint must respond to an unpredictable signed challenge.
/// WARNING: this is not TLS and does not prove radio proximity; a malicious
/// proxy may forward the challenge to the genuine peer in real time.
pub async fn authenticate_discovered_peer(
    profile: &Profile,
    recipient: &ContactCard,
    address: SocketAddr,
) -> Result<()> {
    let tcp = aether_transport::proxy::connect(&address.to_string(), Duration::from_secs(2))
        .await
        .context("discovery proof connection failed")?;
    let mut stream = Framed::new(tcp, codec());
    let request = sign_discovery_challenge(profile.identity(), recipient, unix_time_ms()?)?;
    send_frame(
        &mut stream,
        &PeerFrame::DiscoveryChallenge {
            challenge: request.clone(),
        },
    )
    .await?;
    let proof = match receive_frame(&mut stream).await? {
        PeerFrame::DiscoveryProof { proof } => proof,
        _ => bail!("discovery endpoint did not return an identity proof"),
    };
    verify_discovery_proof(
        &proof,
        &request,
        profile.identity(),
        recipient,
        unix_time_ms()?,
    )
}

/// Run a bounded, opt-in benchmark against an *already pinned* direct peer.
/// Every sample creates a fresh TCP connection and a fresh signed challenge;
/// no message is transmitted. A failed authentication counts as a failed
/// sample, never as a successful RTT. No results are uploaded or persisted.
pub async fn benchmark_authenticated_peer(
    profile: &Profile,
    recipient: &ContactCard,
    address: SocketAddr,
    samples: u8,
) -> Result<aether_metrics::ProbeBenchmarkReport> {
    if samples == 0 || usize::from(samples) > aether_metrics::MAX_PROBE_SAMPLES {
        bail!("benchmark sample count must be 1..=20");
    }
    if profile.contact(&recipient.id)? != *recipient {
        bail!("benchmark peer must be independently pinned");
    }
    let mut observations = Vec::with_capacity(usize::from(samples));
    for _ in 0..samples {
        let started = std::time::Instant::now();
        let success = matches!(
            timeout(
                Duration::from_secs(5),
                authenticate_discovered_peer(profile, recipient, address)
            )
            .await,
            Ok(Ok(()))
        );
        observations.push(if success {
            Some(started.elapsed())
        } else {
            None
        });
    }
    aether_metrics::summarize_probes(&observations).map_err(|e| anyhow::anyhow!(e))
}

/// Replay cache for recently accepted discovery packets, bounded to 4096.
/// A daemon restart discards this in-memory cache, but a recorded packet still
/// cannot create a route unless the remote endpoint passes the live challenge.
#[derive(Default)]
pub struct DiscoveryReplayCache {
    seen: std::collections::HashMap<String, u64>,
}
impl DiscoveryReplayCache {
    pub fn contains(&mut self, beacon: &PrivateLanBeacon, now_ms: u64) -> bool {
        self.seen
            .retain(|_, when| now_ms.saturating_sub(*when) <= 60_000);
        self.seen
            .contains_key(&format!("{}:{}", beacon.tag, beacon.nonce))
    }
    pub fn record(&mut self, beacon: &PrivateLanBeacon, now_ms: u64) {
        if self.seen.len() >= 4096 {
            self.seen.clear();
        }
        self.seen
            .insert(format!("{}:{}", beacon.tag, beacon.nonce), now_ms);
    }
}

/// Accept a short-lived, contact-specific announcement only after a LIVE
/// pinned-key challenge response at the advertised IP:TCP port. The UDP route
/// is created only when the peer's TCP identity was verified first.
pub async fn accept_private_lan_beacon(
    profile: &Profile,
    beacon: &PrivateLanBeacon,
    source: SocketAddr,
    now_ms: u64,
    replay: &mut DiscoveryReplayCache,
) -> Result<bool> {
    if !is_local_source(source) {
        bail!("discovery source is not a local IPv4 address");
    }
    if replay.contains(beacon, now_ms) {
        return Ok(false);
    }
    let mut matched = None;
    for card in profile.pinned_contacts()? {
        if verify_private_lan_beacon(beacon, profile.identity(), &card, now_ms).is_ok() {
            matched = Some(card);
            break;
        }
    }
    let Some(pinned) = matched else {
        return Ok(false);
    };
    let tcp_address = SocketAddr::new(source.ip(), beacon.tcp_port);
    // A valid signature alone does not establish route ownership. Connect
    // before updating the local database. An attacker cannot inject their IP
    // by rebroadcasting Bob's old beacon without forwarding to Bob live.
    authenticate_discovered_peer(profile, &pinned, tcp_address).await?;
    replay.record(beacon, now_ms);
    let store = profile.store()?;
    let mut changed = store.upsert_discovered_route(
        &pinned.id,
        "lan-tcp",
        "tcp",
        &tcp_address.to_string(),
        30,
        unix_time_ms()?,
        45_000,
    )?;
    if let Some(udp_port) = beacon.udp_port {
        let udp_address = SocketAddr::new(source.ip(), udp_port);
        changed |= store.upsert_discovered_route(
            &pinned.id,
            "lan-udp",
            "udp",
            &udp_address.to_string(),
            40,
            unix_time_ms()?,
            45_000,
        )?;
    } else {
        store.remove_route(&pinned.id, "lan-udp")?;
    }
    if changed {
        RatchetStore::open(profile.dir(), profile.identity())?.wake_peer(&pinned.id, now_ms)?;
    }
    Ok(changed)
}

/// A signed discovery beacon only updates ephemeral direct routes for a card
/// that the receiving user previously imported and verified independently.
/// The destination host is the observed source IP, never an address in JSON.
/// Returns whether a route was changed or newly rediscovered after expiry.
pub fn accept_lan_beacon(
    profile: &Profile,
    beacon: &LanBeacon,
    source: SocketAddr,
    now_ms: u64,
) -> Result<bool> {
    if !is_local_source(source) {
        bail!("discovery packet is not from a local IPv4 network");
    }
    if beacon.peer_id == profile.card()?.id {
        return Ok(false);
    }
    let trusted = match profile.contact(&beacon.peer_id) {
        Ok(card) => card,
        Err(_) => return Ok(false), // unpinned identities must NEVER create routes
    };
    verify_lan_beacon(beacon, &trusted, now_ms)?;
    let store = profile.store()?;
    let tcp_address = SocketAddr::new(source.ip(), beacon.tcp_port).to_string();
    let mut changed = store.upsert_discovered_route(
        &beacon.peer_id,
        "lan-tcp",
        "tcp",
        &tcp_address,
        30,
        now_ms,
        45_000,
    )?;
    if let Some(udp_port) = beacon.udp_port {
        let udp_address = SocketAddr::new(source.ip(), udp_port).to_string();
        changed |= store.upsert_discovered_route(
            &beacon.peer_id,
            "lan-udp",
            "udp",
            &udp_address,
            40,
            now_ms,
            45_000,
        )?;
    } else {
        // A previously discovered UDP route should no longer be used.
        store.remove_route(&beacon.peer_id, "lan-udp")?;
    }
    if changed {
        RatchetStore::open(profile.dir(), profile.identity())?
            .wake_peer(&beacon.peer_id, now_ms)?;
    }
    Ok(changed)
}

#[derive(Debug, Clone, Copy)]
pub struct LanConfig {
    pub listen_port: u16,
    pub target: SocketAddr,
    pub announce_every: Duration,
}

/// Opt-in private pairwise LAN discovery. No central directory or mailbox.
/// Every pinned contact gets a different rotating token; unknown observers
/// cannot directly recover identity fingerprints from wire announcements.
pub async fn lan_discovery_loop(
    profile: Profile,
    tcp_bind: &str,
    udp_bind: Option<&str>,
    config: LanConfig,
) -> Result<()> {
    if config.announce_every < Duration::from_secs(2)
        || config.announce_every > Duration::from_secs(60)
    {
        bail!("discovery interval must be between 2 and 60 seconds");
    }
    let tcp_bind: SocketAddr = tcp_bind
        .parse()
        .context("discovery needs a numeric TCP bind address")?;
    if tcp_bind.port() == 0 {
        bail!("discovery cannot advertise TCP port 0");
    }
    if tcp_bind.ip() == IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        && !config.target.ip().is_loopback()
    {
        bail!("LAN discovery requires a reachable TCP bind, not localhost");
    }
    let udp_port = match udp_bind {
        Some(bind) => {
            let address: SocketAddr = bind.parse().context("invalid local UDP bind address")?;
            if address.port() == 0 {
                bail!("discovery cannot advertise UDP port 0");
            }
            Some(address.port())
        }
        None => None,
    };
    let channel = LanSocket::bind(config.listen_port, config.target).await?;
    println!(
        "Aether private LAN discovery: rotating pairwise tokens, live TCP challenge, no server"
    );
    let mut ticker = tokio::time::interval(config.announce_every);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut frame = [0u8; MAX_BEACON_BYTES + 1];
    let mut replay = DiscoveryReplayCache::default();
    let mut in_flight = std::collections::HashSet::<String>::new();
    let mut proofs = JoinSet::<(String, PrivateLanBeacon, Result<bool>)>::new();
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                for contact in profile.pinned_contacts()? {
                    let beacon = sign_private_lan_beacon(profile.identity(), &contact,
                        tcp_bind.port(), udp_port, unix_time_ms()?)?;
                    channel.announce_private(&beacon).await?;
                }
            }
            result = channel.receive(&mut frame) => {
                let (length, remote) = result?;
                if let Ok(beacon) = decode_private_beacon(&frame[..length]) {
                    let now = unix_time_ms()?;
                    if !is_local_source(remote) { continue; }
                    let key = format!("{}:{}", beacon.tag, beacon.nonce);
                    if replay.contains(&beacon, now) || in_flight.contains(&key) { continue; }
                    if proofs.len() >= MAX_PENDING_DISCOVERY_PROBES { continue; }
                    // Verify against pinned contacts before allocating network
                    // probe resources. Unknown multicast traffic never creates a route.
                    let trusted = profile.pinned_contacts()?.iter().any(|card| {
                        verify_private_lan_beacon(&beacon, profile.identity(), card, now).is_ok()
                    });
                    if !trusted { continue; }
                    in_flight.insert(key.clone());
                    let device = profile.clone();
                    proofs.spawn(async move {
                        let mut task_cache = DiscoveryReplayCache::default();
                        let result = accept_private_lan_beacon(
                            &device, &beacon, remote, now, &mut task_cache,
                        ).await;
                        (key, beacon, result)
                    });
                }
            }
            result = proofs.join_next(), if !proofs.is_empty() => {
                match result {
                    Some(Ok((key, beacon, result))) => {
                        in_flight.remove(&key);
                        match result {
                            Ok(changed) => {
                                replay.record(&beacon, unix_time_ms()?);
                                if changed { println!("Authenticated private LAN route refreshed"); }
                            }
                            Err(error) => eprintln!("Ignored private LAN packet: {error:#}"),
                        }
                    }
                    Some(Err(error)) => {
                        // A crashed probe must not permanently block all further probes.
                        in_flight.clear();
                        eprintln!("LAN discovery probe task failed: {error}");
                    }
                    None => {}
                }
            }
        }
    }
}

/// Full-duplex device daemon: incoming direct TCP listener plus outgoing local
/// queue retry worker. The recipient's device hosts its own listener.
pub async fn run_device(profile: Profile, bind: &str, interval: Duration) -> Result<()> {
    run_device_with_udp(profile, bind, None, interval).await
}

/// Run inbound TCP, optional inbound UDP, and the outbound retry worker on the
/// same endpoint device. UDP is opt-in because it is experimental and unaudited.
pub async fn run_device_with_udp(
    profile: Profile,
    tcp_bind: &str,
    udp_bind: Option<&str>,
    interval: Duration,
) -> Result<()> {
    run_device_with_discovery(profile, tcp_bind, udp_bind, interval, None).await
}

/// Local TCP/UDP servers, durable outbound retries, and optional LAN discovery.
/// Discovery is strictly local, never contacts a directory, and persists no
/// message or mailbox outside the participant devices.
pub async fn run_device_with_discovery(
    profile: Profile,
    tcp_bind: &str,
    udp_bind: Option<&str>,
    interval: Duration,
    discovery: Option<LanConfig>,
) -> Result<()> {
    let incoming_tcp = listen(profile.clone(), tcp_bind);
    let incoming_udp = async {
        match udp_bind {
            Some(addr) => listen_udp(profile.clone(), addr).await,
            None => std::future::pending::<Result<()>>().await,
        }
    };
    let discovery_worker = async {
        match discovery {
            Some(config) => lan_discovery_loop(profile.clone(), tcp_bind, udp_bind, config).await,
            None => std::future::pending::<Result<()>>().await,
        }
    };
    let outgoing = outbound_loop(profile.clone(), interval);
    tokio::select! {
        result = incoming_tcp => result,
        result = incoming_udp => result,
        result = discovery_worker => result,
        result = outgoing => result,
        result = tokio::signal::ctrl_c() => {
            result.context("cannot register Ctrl+C signal handler")?;
            println!("Aether device daemon stopped. Queued envelopes remain on-device.");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_core::{encrypt_message, sign_lan_beacon, sign_receipt, verify_receipt};
    // tempfile >= 3.2x creates 0755 dirs; profiles require 0700.
    fn tempdir() -> std::io::Result<tempfile::TempDir> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
        }
        #[cfg(not(unix))]
        tempfile::tempdir()
    }
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn benchmark_uses_real_pinned_signed_challenges_and_counts_failures() -> Result<()> {
        let alice_dir = tempdir()?;
        let bob_dir = tempdir()?;
        let alice = Profile::init(alice_dir.path(), "bench alice passphrase")?;
        let bob = Profile::init(bob_dir.path(), "bench bob passphrase")?;
        let alice_card = alice.card()?;
        let bob_card = bob.card()?;
        alice.add_contact(&bob_card)?;
        bob.add_contact(&alice_card)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let server = tokio::spawn(serve_tcp_until(bob, listener, stopped));
        let report = benchmark_authenticated_peer(&alice, &bob_card, address, 3).await?;
        assert_eq!(report.schema, "aether.bench.authenticated-probe.v1");
        assert_eq!(
            (report.requested, report.succeeded, report.failed),
            (3, 3, 0)
        );
        assert!(report.min_us.is_some() && report.p95_us.is_some());
        assert!(benchmark_authenticated_peer(&alice, &bob_card, address, 0)
            .await
            .is_err());
        assert!(benchmark_authenticated_peer(&alice, &bob_card, address, 21)
            .await
            .is_err());
        // The genuine listener is stopped; failed connections cannot appear
        // as successful low-latency probes.
        stop.send(true)?;
        tokio::time::timeout(Duration::from_secs(3), server).await???;
        let missing = benchmark_authenticated_peer(&alice, &bob_card, address, 1).await?;
        assert_eq!((missing.succeeded, missing.failed), (0, 1));
        Ok(())
    }

    /// The desktop listener must stop accepting AND terminate active peer
    /// handlers when the local profile locks; the port must be reusable.
    #[tokio::test]
    async fn desktop_owned_listener_releases_socket_and_peer_handlers() -> Result<()> {
        let dir = tempdir()?;
        let profile = Profile::init(dir.path(), "listener-test-passphrase")?;
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = tcp_listener.local_addr()?;
        let (tx, rx) = tokio::sync::watch::channel(false);
        let daemon = tokio::spawn(serve_tcp_until(profile, tcp_listener, rx));
        let mut untrusted = TcpStream::connect(address).await?;
        // Keep a connection pending while stopping the profile. No handler
        // or port reservation may survive a successful shutdown.
        use tokio::io::AsyncWriteExt;
        untrusted.write_all(&[0, 0, 0, 1]).await?;
        tx.send(true)?;
        tokio::time::timeout(Duration::from_secs(3), daemon).await???;
        let rebound = TcpListener::bind(address).await?;
        assert_eq!(rebound.local_addr()?, address);
        Ok(())
    }

    #[tokio::test]
    async fn desktop_owned_retry_delivers_queued_v2_without_cli_flush() -> Result<()> {
        let alice_dir = tempdir()?;
        let bob_dir = tempdir()?;
        let alice = Profile::init(alice_dir.path(), "alice-test-passphrase")?;
        let bob = Profile::init(bob_dir.path(), "bob-test-passphrase")?;
        let alice_card = alice.card()?;
        let bob_card = bob.card()?;
        alice.add_contact(&bob_card)?;
        bob.add_contact(&alice_card)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?.to_string();
        let (bob_tx, bob_rx) = tokio::sync::watch::channel(false);
        let bob_server = tokio::spawn(serve_tcp_until(bob.clone(), listener, bob_rx));

        assert_eq!(
            prepare_ratchet_prekeys(&alice, &bob_card, Some(&address)).await?,
            PrekeyBootstrap::RefreshedDirect
        );
        alice
            .store()?
            .upsert_route(&bob_card.id, "desktop-direct", "tcp", &address, 10)?;
        RatchetStore::open(alice.dir(), alice.identity())?.queue_with_cached_prekey(
            alice.identity(),
            &bob_card,
            "Aether 2.5 automatic v2 delivery",
            unix_time_ms()?,
        )?;
        let (alice_tx, alice_rx) = tokio::sync::watch::channel(false);
        let worker = tokio::spawn(ratchet_outbound_until(
            alice.clone(),
            Duration::from_millis(100),
            alice_rx,
        ));
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if RatchetStore::open(alice.dir(), alice.identity())?
                    .counts()?
                    .1
                    == 1
                {
                    break Ok::<(), anyhow::Error>(());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await??;
        assert_eq!(
            RatchetStore::open(bob.dir(), bob.identity())?.inbox_count()?,
            1
        );
        let _ = alice_tx.send(true);
        let _ = bob_tx.send(true);
        tokio::time::timeout(Duration::from_secs(3), worker).await???;
        tokio::time::timeout(Duration::from_secs(3), bob_server).await???;
        Ok(())
    }

    #[tokio::test]
    async fn desktop_retry_worker_rejects_unbounded_intervals() -> Result<()> {
        let dir = tempdir()?;
        let profile = Profile::init(dir.path(), "retry-test-passphrase")?;
        let (_tx, rx) = tokio::sync::watch::channel(false);
        assert!(
            ratchet_outbound_until(profile, Duration::from_millis(1), rx)
                .await
                .is_err()
        );
        Ok(())
    }

    /// First-contact message: no manual prekey-export/import/fetch commands.
    /// The trusted peer's direct Noise session supplies the signed bundle.
    #[tokio::test]
    async fn automatic_first_contact_prekey_bootstrap_and_delivery() -> Result<()> {
        let alice_dir = tempdir()?;
        let bob_dir = tempdir()?;
        let alice = Profile::init(alice_dir.path(), "demo-alice-passphrase")?;
        let bob = Profile::init(bob_dir.path(), "demo-bob-passphrase")?;
        let alice_card = alice.card()?;
        let bob_card = bob.card()?;
        alice.add_contact(&bob_card)?;
        bob.add_contact(&alice_card)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?.to_string();
        let bob_worker = bob.clone();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (tcp, _) = listener.accept().await?;
                receive_connection(tcp, &bob_worker).await?;
            }
            Ok::<(), anyhow::Error>(())
        });
        assert_eq!(
            prepare_ratchet_prekeys(&alice, &bob_card, Some(&addr)).await?,
            PrekeyBootstrap::RefreshedDirect
        );
        let now = unix_time_ms()?;
        let packet = RatchetStore::open(alice.dir(), alice.identity())?.queue_with_cached_prekey(
            alice.identity(),
            &bob_card,
            "direct auto-prekey v2",
            now,
        )?;
        let own_bundle =
            RatchetStore::open(alice.dir(), alice.identity())?.cached_signed_prekey(&alice_card)?;
        let receipt =
            send_ratchet_direct(&addr, alice.identity(), &packet, &own_bundle, &bob_card).await?;
        RatchetStore::open(alice.dir(), alice.identity())?.accept_delivery_receipt(
            &packet.message_id,
            &bob_card,
            &receipt,
        )?;
        server.await??;
        assert_eq!(
            RatchetStore::open(alice.dir(), alice.identity())?.counts()?,
            (0, 1, 0)
        );
        assert_eq!(
            RatchetStore::open(bob.dir(), bob.identity())?.inbox_count()?,
            1
        );
        Ok(())
    }

    #[tokio::test]
    async fn cached_prekey_keeps_offline_v2_queue_usable() -> Result<()> {
        let alice_dir = tempdir()?;
        let bob_dir = tempdir()?;
        let alice = Profile::init(alice_dir.path(), "example-password")?;
        let bob = Identity::generate();
        let bob_card = bob.contact_card()?;
        alice.add_contact(&bob_card)?;
        let now = unix_time_ms()?;
        let bundle = {
            let mut store = RatchetStore::open(bob_dir.path(), &bob)?;
            store.init_account(&bob)?;
            store.create_prekey_bundle(&bob, now)?
        };
        RatchetStore::open(alice.dir(), alice.identity())?
            .import_prekey(&bob_card, &bundle, now)?;
        // Even an unreachable address must not be contacted for a fresh key.
        assert_eq!(
            prepare_ratchet_prekeys(&alice, &bob_card, Some("127.0.0.1:1"),).await?,
            PrekeyBootstrap::Cached
        );
        RatchetStore::open(alice.dir(), alice.identity())?.queue_with_cached_prekey(
            alice.identity(),
            &bob_card,
            "offline encrypted envelope",
            unix_time_ms()?,
        )?;
        assert_eq!(
            RatchetStore::open(alice.dir(), alice.identity())?.counts()?,
            (1, 0, 0)
        );
        Ok(())
    }

    #[tokio::test]
    async fn expired_advertisement_does_not_break_established_offline_ratchet() -> Result<()> {
        let alice_dir = tempdir()?;
        let bob_dir = tempdir()?;
        let alice = Profile::init(alice_dir.path(), "example-password")?;
        let bob = Identity::generate();
        let bob_card = bob.contact_card()?;
        alice.add_contact(&bob_card)?;
        let now = unix_time_ms()?;
        let old = now - aether_ratchet::BUNDLE_LIFETIME_MS - 60_000;
        let bundle = {
            let mut store = RatchetStore::open(bob_dir.path(), &bob)?;
            store.init_account(&bob)?;
            store.create_prekey_bundle(&bob, old)?
        };
        {
            let mut store = RatchetStore::open(alice.dir(), alice.identity())?;
            store.init_account(alice.identity())?;
            store.create_prekey_bundle(alice.identity(), old)?;
            store.import_prekey(&bob_card, &bundle, old)?;
            // Establish an outbound Olm ratchet before the advertisement expires.
            store.queue_with_cached_prekey(
                alice.identity(),
                &bob_card,
                "early ciphertext",
                old + 1,
            )?;
        }
        assert_eq!(
            prepare_ratchet_prekeys(&alice, &bob_card, None).await?,
            PrekeyBootstrap::KeptExistingSessionOffline
        );
        RatchetStore::open(alice.dir(), alice.identity())?.queue_with_cached_prekey(
            alice.identity(),
            &bob_card,
            "continuing established ratchet",
            unix_time_ms()?,
        )?;
        assert_eq!(
            RatchetStore::open(alice.dir(), alice.identity())?.counts()?,
            (2, 0, 0)
        );
        Ok(())
    }

    #[tokio::test]
    async fn missing_prekey_offline_fails_without_queuing_plaintext() -> Result<()> {
        let alice_dir = tempdir()?;
        let alice = Profile::init(alice_dir.path(), "example-password")?;
        let bob_card = Identity::generate().contact_card()?;
        alice.add_contact(&bob_card)?;
        assert!(prepare_ratchet_prekeys(&alice, &bob_card, None)
            .await
            .is_err());
        assert_eq!(
            RatchetStore::open(alice.dir(), alice.identity())?.counts()?,
            (0, 0, 0)
        );
        Ok(())
    }

    #[tokio::test]
    async fn unpinned_peer_cannot_trigger_automatic_prekey_discovery() -> Result<()> {
        let dir = tempdir()?;
        let alice = Profile::init(dir.path(), "example-password")?;
        let unknown = Identity::generate().contact_card()?;
        assert!(
            prepare_ratchet_prekeys(&alice, &unknown, Some("127.0.0.1:1"))
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn authenticated_direct_prekey_fetch_reuses_then_rotates_and_imports() -> Result<()> {
        let alice_dir = tempdir()?;
        let bob_dir = tempdir()?;
        let alice = Profile::init(alice_dir.path(), "example-test-passphrase")?;
        let bob = Profile::init(bob_dir.path(), "example-test-passphrase")?;
        let alice_card = alice.card()?;
        let bob_card = bob.card()?;
        alice.add_contact(&bob_card)?;
        bob.add_contact(&alice_card)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = listener.local_addr()?.to_string();
        let bob_listening = bob.clone();
        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (tcp, _) = listener.accept().await?;
                receive_connection(tcp, &bob_listening).await?;
            }
            Ok::<(), anyhow::Error>(())
        });
        let first = fetch_prekey_direct(&alice, &bob_card, &endpoint).await?;
        let second = fetch_prekey_direct(&alice, &bob_card, &endpoint).await?;
        assert_eq!(first.one_time_public, second.one_time_public);
        let third = {
            let mut store = RatchetStore::open(bob.dir(), bob.identity())?;
            store
                .export_prekey_bundle(bob.identity(), unix_time_ms()?.saturating_add(1), true)?
                .0
        };
        assert_ne!(first.one_time_public, third.one_time_public);
        let refreshed = fetch_prekey_direct(&alice, &bob_card, &endpoint).await?;
        assert_eq!(third.one_time_public, refreshed.one_time_public);
        assert_eq!(
            RatchetStore::open(alice.dir(), alice.identity())?
                .cached_prekey(&bob_card, unix_time_ms()?)?
                .one_time_public,
            refreshed.one_time_public
        );
        assert!(RatchetStore::open(alice.dir(), alice.identity())?
            .import_prekey(&bob_card, &first, unix_time_ms()?)
            .is_err());
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn untrusted_direct_prekey_endpoint_cannot_supply_a_pinned_peers_key() -> Result<()> {
        let alice_dir = tempdir()?;
        let bob_dir = tempdir()?;
        let adversary_dir = tempdir()?;
        let alice = Profile::init(alice_dir.path(), "example-test-passphrase")?;
        let bob = Profile::init(bob_dir.path(), "example-test-passphrase")?;
        let adversary = Profile::init(adversary_dir.path(), "example-test-passphrase")?;
        let bob_card = bob.card()?;
        alice.add_contact(&bob_card)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = listener.local_addr()?.to_string();
        let actor = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await?;
            let _ = receive_connection(tcp, &adversary).await;
            Ok::<(), anyhow::Error>(())
        });
        assert!(fetch_prekey_direct(&alice, &bob_card, &endpoint)
            .await
            .is_err());
        assert!(RatchetStore::open(alice.dir(), alice.identity())?
            .cached_prekey(&bob_card, unix_time_ms()?)
            .is_err());
        actor.await??;
        Ok(())
    }

    /// A user manually triggering `flush-ratchet` must not compete with the
    /// daemon for the same recipient. This is deterministic even without a
    /// network connection: a pre-held local lease suppresses both paths.
    #[tokio::test]
    async fn manual_and_daemon_ratchet_delivery_honor_cross_process_lease() -> Result<()> {
        let alice_dir = tempdir()?;
        let bob_dir = tempdir()?;
        let alice = Profile::init(alice_dir.path(), "example-test-passphrase")?;
        let bob = Identity::generate();
        let bob_card = bob.contact_card()?;
        alice.add_contact(&bob_card)?;
        let now = unix_time_ms()?;
        let remote_bundle = {
            let mut store = RatchetStore::open(bob_dir.path(), &bob)?;
            store.init_account(&bob)?;
            store.create_prekey_bundle(&bob, now)?
        };
        let mut store = RatchetStore::open(alice.dir(), alice.identity())?;
        store.init_account(alice.identity())?;
        store.create_prekey_bundle(alice.identity(), now)?;
        store.import_prekey(&bob_card, &remote_bundle, now)?;
        let packet = store.queue_with_cached_prekey(
            alice.identity(),
            &bob_card,
            "queued while offline",
            now,
        )?;
        let original = serde_json::to_string(&store.queued_packet(&packet.message_id)?)?;
        let token = Uuid::new_v4().to_string();
        assert!(store.try_acquire_peer_lease(&bob_card.id, &token, now)?);
        drop(store);
        let reserved = TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = reserved.local_addr()?.to_string();
        drop(reserved);
        alice.store()?.set_peer_endpoint(&bob_card.id, &endpoint)?;
        let report = deliver_ratchet_due_once(&alice, unix_time_ms()?).await?;
        assert_eq!((report.skipped, report.attempted), (1, 0));
        let (sent, remaining) = flush_ratchet_for(&alice, &bob_card, Some(&endpoint)).await?;
        assert_eq!((sent, remaining), (0, 1));
        let unlocked = RatchetStore::open(alice.dir(), alice.identity())?;
        assert_eq!(unlocked.retry_metadata(&packet.message_id)?, Some((0, 0)));
        assert_eq!(
            serde_json::to_string(&unlocked.queued_packet(&packet.message_id)?)?,
            original
        );
        assert!(unlocked.release_peer_lease(&bob_card.id, &token)?);
        // The packet becomes eligible again; no route is reachable, so it is
        // deferred normally and the immutable ciphertext stays unchanged.
        let retry = deliver_ratchet_due_once(&alice, unix_time_ms()?).await?;
        assert_eq!((retry.attempted, retry.deferred), (1, 1));
        assert_eq!(
            serde_json::to_string(
                &RatchetStore::open(alice.dir(), alice.identity())?
                    .queued_packet(&packet.message_id)?
            )?,
            original
        );
        Ok(())
    }

    /// End-to-end automatic retry: no central server, no manual flush.
    /// First attempt fails because Bob is offline, the sender restarts, and
    /// newly reachable Bob receives two ratcheted packets in original order.
    /// Finally a duplicate packet is re-sent after its ACK was already
    /// verified; Bob's inbox must still contain only two messages.
    #[tokio::test]
    async fn automatic_v2_retry_survives_restart_and_preserves_order() -> Result<()> {
        let da = tempdir()?;
        let db = tempdir()?;
        let alice = Profile::init(da.path(), "example-test-passphrase")?;
        let bob = Profile::init(db.path(), "example-test-passphrase")?;
        let alice_card = alice.card()?;
        let bob_card = bob.card()?;
        alice.add_contact(&bob_card)?;
        bob.add_contact(&alice_card)?;
        let now = unix_time_ms()?;
        let alice_bundle = {
            let mut a = RatchetStore::open(alice.dir(), alice.identity())?;
            a.init_account(alice.identity())?;
            a.create_prekey_bundle(alice.identity(), now)?
        };
        let bob_bundle = {
            let mut b = RatchetStore::open(bob.dir(), bob.identity())?;
            b.init_account(bob.identity())?;
            b.create_prekey_bundle(bob.identity(), now)?
        };
        RatchetStore::open(alice.dir(), alice.identity())?.import_prekey(
            &bob_card,
            &bob_bundle,
            now,
        )?;
        RatchetStore::open(bob.dir(), bob.identity())?.import_prekey(
            &alice_card,
            &alice_bundle,
            now,
        )?;
        let first = RatchetStore::open(alice.dir(), alice.identity())?.queue_with_cached_prekey(
            alice.identity(),
            &bob_card,
            "offline packet",
            now,
        )?;
        let second = RatchetStore::open(alice.dir(), alice.identity())?.queue_with_cached_prekey(
            alice.identity(),
            &bob_card,
            "second packet",
            now + 1,
        )?;

        // Reserve and release an ephemeral TCP port: Bob does not listen yet.
        let reserved = TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = reserved.local_addr()?.to_string();
        drop(reserved);
        alice.store()?.set_peer_endpoint(&bob_card.id, &endpoint)?;
        let report = deliver_ratchet_due_once(&alice, unix_time_ms()?).await?;
        assert_eq!((report.attempted, report.deferred), (1, 1));
        assert_eq!(
            RatchetStore::open(alice.dir(), alice.identity())?
                .retry_metadata(&first.message_id)?
                .unwrap()
                .0,
            1
        );
        // A second packet must not overtake the earlier failed packet.
        assert_eq!(
            RatchetStore::open(alice.dir(), alice.identity())?
                .retry_metadata(&second.message_id)?
                .unwrap()
                .0,
            0
        );
        drop(alice);

        // Bob comes online after Alice's process has restarted.
        let alice = Profile::load(da.path(), "example-test-passphrase")?;
        let receiver_socket = TcpListener::bind(&endpoint).await?;
        let receiver = tokio::spawn(async move {
            for _ in 0..3 {
                let (tcp, _) = receiver_socket.accept().await?;
                receive_connection(tcp, &bob).await?;
            }
            Ok::<(), anyhow::Error>(())
        });
        let now = unix_time_ms()?;
        // This models a changed/authenticated discovered direct route.
        RatchetStore::open(alice.dir(), alice.identity())?.wake_peer(&bob_card.id, now)?;
        let first_pass = deliver_ratchet_due_once(&alice, unix_time_ms()?).await?;
        assert_eq!(first_pass.delivered, 1);
        let second_pass = deliver_ratchet_due_once(&alice, unix_time_ms()?).await?;
        assert_eq!(second_pass.delivered, 1);
        let sender_bundle = RatchetStore::open(alice.dir(), alice.identity())?
            .cached_signed_prekey(&alice.card()?)?;
        let duplicate_receipt = send_ratchet_direct(
            &endpoint,
            alice.identity(),
            &first,
            &sender_bundle,
            &bob_card,
        )
        .await?;
        RatchetStore::open(alice.dir(), alice.identity())?.accept_delivery_receipt(
            &first.message_id,
            &bob_card,
            &duplicate_receipt,
        )?;
        receiver.await??;
        let bob = Profile::load(db.path(), "example-test-passphrase")?;
        assert_eq!(
            RatchetStore::open(bob.dir(), bob.identity())?.inbox_count()?,
            2
        );
        let counts = RatchetStore::open(alice.dir(), alice.identity())?.counts()?;
        assert_eq!((counts.0, counts.1), (0, 2));
        Ok(())
    }

    #[tokio::test]
    async fn v2_does_not_fall_back_to_udp_or_untrusted_routes() -> Result<()> {
        let alice_dir = tempdir()?;
        let alice = Profile::init(alice_dir.path(), "example-test-passphrase")?;
        let bob = Identity::generate();
        let now = unix_time_ms()?;
        let bob_dir = tempdir()?;
        let bob_bundle = {
            let mut b = RatchetStore::open(bob_dir.path(), &bob)?;
            b.init_account(&bob)?;
            b.create_prekey_bundle(&bob, now)?
        };
        let alice_bundle = {
            let mut a = RatchetStore::open(alice.dir(), alice.identity())?;
            a.init_account(alice.identity())?;
            a.create_prekey_bundle(alice.identity(), now)?
        };
        let bob_card = bob.contact_card()?;
        alice.add_contact(&bob_card)?;
        let mut a = RatchetStore::open(alice.dir(), alice.identity())?;
        a.import_prekey(&bob_card, &bob_bundle, now)?;
        a.import_prekey(&alice.card()?, &alice_bundle, now)?;
        a.queue_with_cached_prekey(alice.identity(), &bob_card, "not over UDP", now)?;
        drop(a);
        alice
            .store()?
            .upsert_route(&bob_card.id, "udp-only", "udp", "127.0.0.1:17899", 10)?;
        let report = deliver_ratchet_due_once(&alice, unix_time_ms()?).await?;
        assert_eq!((report.attempted, report.no_route), (0, 1));
        assert_eq!(
            RatchetStore::open(alice.dir(), alice.identity())?
                .counts()?
                .0,
            1
        );
        Ok(())
    }

    /// End-to-end v2 *actual network* integration, not just an isolated Olm
    /// exercise: Noise TCP, pinned contacts, SQLCipher, signed v2 receipt,
    /// duplicate retransmission and independent message ratchet advancement.
    #[tokio::test]
    async fn ratcheted_noise_tcp_delivery_is_signed_and_deduplicated() -> Result<()> {
        let alice_dir = tempdir()?;
        let bob_dir = tempdir()?;
        let alice = Profile::init(alice_dir.path(), "example-test-passphrase")?;
        let bob = Profile::init(bob_dir.path(), "example-test-passphrase")?;
        let alice_card = alice.card()?;
        let bob_card = bob.card()?;
        alice.add_contact(&bob_card)?;
        bob.add_contact(&alice_card)?;
        let now = unix_time_ms()?;
        let alice_bundle = {
            let mut store = RatchetStore::open(alice.dir(), alice.identity())?;
            store.init_account(alice.identity())?;
            store.create_prekey_bundle(alice.identity(), now)?
        };
        let bob_bundle = {
            let mut store = RatchetStore::open(bob.dir(), bob.identity())?;
            store.init_account(bob.identity())?;
            store.create_prekey_bundle(bob.identity(), now)?
        };
        RatchetStore::open(alice.dir(), alice.identity())?.import_prekey(
            &bob_card,
            &bob_bundle,
            now,
        )?;
        RatchetStore::open(bob.dir(), bob.identity())?.import_prekey(
            &alice_card,
            &alice_bundle,
            now,
        )?;
        let first = RatchetStore::open(alice.dir(), alice.identity())?.queue_with_cached_prekey(
            alice.identity(),
            &bob_card,
            "ratcheted one",
            now + 1,
        )?;
        let second = RatchetStore::open(alice.dir(), alice.identity())?.queue_with_cached_prekey(
            alice.identity(),
            &bob_card,
            "ratcheted two",
            now + 2,
        )?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = listener.local_addr()?.to_string();
        let receiver = tokio::spawn(async move {
            // Three connections: first message, retransmission, next message.
            for _ in 0..3 {
                let (tcp, _) = listener.accept().await?;
                receive_connection(tcp, &bob).await?;
            }
            Ok::<(), anyhow::Error>(())
        });
        let ack1 = send_ratchet_direct(
            &endpoint,
            alice.identity(),
            &first,
            &alice_bundle,
            &bob_card,
        )
        .await?;
        let mut corrupt = ack1.clone();
        corrupt.packet_sha256 = "00".repeat(32);
        assert!(RatchetStore::open(alice.dir(), alice.identity())?
            .accept_delivery_receipt(&first.message_id, &bob_card, &corrupt)
            .is_err());
        RatchetStore::open(alice.dir(), alice.identity())?.accept_delivery_receipt(
            &first.message_id,
            &bob_card,
            &ack1,
        )?;
        let ack_again = send_ratchet_direct(
            &endpoint,
            alice.identity(),
            &first,
            &alice_bundle,
            &bob_card,
        )
        .await?;
        aether_core::verify_ratchet_receipt(
            &ack_again,
            &first.message_id,
            &first.from,
            &bob_card,
            &first.sha256()?,
        )?;
        let ack2 = send_ratchet_direct(
            &endpoint,
            alice.identity(),
            &second,
            &alice_bundle,
            &bob_card,
        )
        .await?;
        RatchetStore::open(alice.dir(), alice.identity())?.accept_delivery_receipt(
            &second.message_id,
            &bob_card,
            &ack2,
        )?;
        receiver.await??;
        let bob = Profile::load(bob_dir.path(), "example-test-passphrase")?;
        let local_messages = RatchetStore::open(bob.dir(), bob.identity())?.inbox_messages()?;
        assert_eq!(
            local_messages.len(),
            2,
            "first ciphertext must be idempotent"
        );
        assert!(local_messages
            .iter()
            .any(|(_, _, text)| text == "ratcheted one"));
        assert!(local_messages
            .iter()
            .any(|(_, _, text)| text == "ratcheted two"));
        let (pending, delivered, _) =
            RatchetStore::open(alice.dir(), alice.identity())?.counts()?;
        assert_eq!((pending, delivered), (0, 2));
        Ok(())
    }

    #[test]
    fn udp_admission_limits_individual_sources_and_global_load() {
        let start = Instant::now();
        let mut gate = UdpAdmission::new(start);
        let first: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..MAX_UDP_PER_IP_PER_SECOND {
            assert!(gate.allow(first, start));
        }
        assert!(!gate.allow(first, start));
        for octet in 2..=8u8 {
            let ip: IpAddr = format!("192.0.2.{octet}").parse().unwrap();
            for _ in 0..MAX_UDP_PER_IP_PER_SECOND {
                assert!(gate.allow(ip, start));
            }
        }
        let ninth: IpAddr = "192.0.2.9".parse().unwrap();
        assert!(!gate.allow(ninth, start)); // global budget reached
                                            // A new one-second window restores both budgets, without persistence.
        assert!(gate.allow(first, start + Duration::from_secs(1)));
        assert!(gate.allow(ninth, start + Duration::from_secs(1)));
    }

    #[test]
    fn verified_contact_import_requires_independent_matching_fingerprint() {
        let a = tempdir().unwrap();
        let b = tempdir().unwrap();
        let alice = Profile::init(a.path(), "alice test passphrase 1234").unwrap();
        let bob = Profile::init(b.path(), "bob test passphrase 12345").unwrap();
        let bob_card = bob.card().unwrap();
        let wrong_fingerprint = "0".repeat(64);
        assert!(alice
            .add_verified_contact(&bob_card, &wrong_fingerprint)
            .is_err());
        assert!(alice.contact(&bob_card.id).is_err());
        assert!(alice
            .add_verified_contact(&bob_card, &bob_card.id.to_ascii_uppercase())
            .is_err());
        assert!(alice.contact(&bob_card.id).is_err());
        alice.add_verified_contact(&bob_card, &bob_card.id).unwrap();
        // Re-import of the identical verified identity remains idempotent.
        alice.add_verified_contact(&bob_card, &bob_card.id).unwrap();
        assert_eq!(alice.contact(&bob_card.id).unwrap(), bob_card);
        assert!(alice
            .add_verified_contact(&alice.card().unwrap(), &alice.card().unwrap().id)
            .is_err());
    }

    #[test]
    fn pq_pinned_contact_refuses_v1_v2_card_import_and_classic_pin_upgrades() {
        let (a, b) = (tempdir().unwrap(), tempdir().unwrap());
        let alice = Profile::init(a.path(), "alice test passphrase 1234").unwrap();
        let bob = Profile::init(b.path(), "bob test passphrase 12345").unwrap();
        let v3 = bob.card().unwrap();
        assert!(v3.is_pq());
        let v1 = bob.identity().contact_card_classic(&[]).unwrap();
        let onion = format!("a{}d.onion:7878", "a".repeat(54));
        let v2 = bob.identity().contact_card_classic(&[onion]).unwrap();
        assert_eq!((v1.version, v2.version), (1, 2));
        // Old pin first, then upgrade to the v3 card (same keys, same ID).
        alice.add_verified_contact(&v1, &v1.id).unwrap();
        alice.add_verified_contact(&v3, &v3.id).unwrap();
        assert_eq!(alice.contact(&v3.id).unwrap(), v3);
        // Now PQ-pinned: v1 and v2 cards, by any import path, are refused.
        for old in [&v1, &v2] {
            assert!(alice.add_verified_contact(old, &old.id).is_err());
            let sn = alice.safety_number_for(old).unwrap();
            assert!(alice.add_contact_with_safety_number(old, &sn).is_err());
            let pc = alice.pairing_code_for(old).unwrap();
            assert!(alice.add_contact_with_pairing_code(old, &pc).is_err());
        }
        assert_eq!(alice.contact(&v3.id).unwrap(), v3);
        // Safety number / pairing code depend only on IDs: identical for all card versions.
        assert_eq!(
            alice.safety_number_for(&v3).unwrap(),
            alice.safety_number_for(&v1).unwrap()
        );
    }

    #[test]
    fn verified_contact_import_rejects_forged_card_even_with_matching_id() {
        let a = tempdir().unwrap();
        let b = tempdir().unwrap();
        let alice = Profile::init(a.path(), "alice test passphrase 1234").unwrap();
        let bob = Profile::init(b.path(), "bob test passphrase 12345").unwrap();
        let mut forged = bob.card().unwrap();
        forged.encryption_public = "00".repeat(32);
        assert!(alice.add_verified_contact(&forged, &forged.id).is_err());
        assert!(alice.contact(&forged.id).is_err());
    }

    #[test]
    fn safety_number_is_symmetric_and_gates_contact_import() {
        let (a, b) = (tempdir().unwrap(), tempdir().unwrap());
        let alice = Profile::init(a.path(), "alice test passphrase 1234").unwrap();
        let bob = Profile::init(b.path(), "bob test passphrase 12345").unwrap();
        let (acard, bcard) = (alice.card().unwrap(), bob.card().unwrap());
        let seen_by_alice = alice.safety_number_for(&bcard).unwrap();
        assert_eq!(seen_by_alice, bob.safety_number_for(&acard).unwrap());
        // Mismatch rejected, nothing pinned.
        let mut wrong = seen_by_alice.replace(' ', "").into_bytes();
        wrong[59] = if wrong[59] == b'0' { b'1' } else { b'0' };
        let wrong = String::from_utf8(wrong).unwrap();
        assert!(alice
            .add_contact_with_safety_number(&bcard, &wrong)
            .is_err());
        assert!(alice
            .add_contact_with_safety_number(&bcard, "12345")
            .is_err());
        assert!(alice.contact(&bcard.id).is_err());
        // Tampered card rejected even with the right number for its claimed id.
        let mut forged = bcard.clone();
        forged.encryption_public = "00".repeat(32);
        assert!(alice
            .add_contact_with_safety_number(&forged, &seen_by_alice)
            .is_err());
        assert!(alice.safety_number_for(&forged).is_err());
        // Correct number (spaces or not) pins; own card refused.
        alice
            .add_contact_with_safety_number(&bcard, &seen_by_alice)
            .unwrap();
        assert_eq!(alice.contact(&bcard.id).unwrap(), bcard);
        assert!(alice
            .add_contact_with_safety_number(&acard, &seen_by_alice)
            .is_err());
    }

    #[test]
    fn personas_are_independent_identities_in_one_directory() {
        let d = tempdir().unwrap();
        let pass = "device passphrase for personas";
        let default = Profile::init(d.path(), pass).unwrap();
        let bob_only = default.create_persona("bob-only", pass).unwrap();
        let carol_only = default.create_persona("carol-only", pass).unwrap();
        let ids = [
            default.card().unwrap().id,
            bob_only.card().unwrap().id,
            carol_only.card().unwrap().id,
        ];
        assert!(ids[0] != ids[1] && ids[1] != ids[2] && ids[0] != ids[2]);
        assert_eq!(default.persona_count().unwrap(), 2);
        // Name is deterministic under the default key, stored nowhere on disk.
        assert_eq!(bob_only.dir(), default.persona_dir("bob-only").unwrap());
        assert!(!bob_only.dir().to_string_lossy().contains("bob-only"));
        let reopened = default.open_persona("bob-only", pass).unwrap();
        assert_eq!(reopened.card().unwrap().id, ids[1]);
        assert!(default.open_persona("nobody", pass).is_err());
        assert!(default.create_persona("bob-only", pass).is_err());
        assert!(default.persona_dir("").is_err());
        // No shared rows: a contact pinned by the default is unknown to personas.
        let other = tempdir().unwrap();
        let friend = Profile::init(other.path(), "friend passphrase 123456").unwrap();
        default.add_contact(&friend.card().unwrap()).unwrap();
        assert!(bob_only.contact(&friend.card().unwrap().id).is_err());
        assert!(bob_only.pinned_contacts().unwrap().is_empty());
        // Vaults are distinct sealed files (fresh salt/nonce even with one passphrase).
        let v = |p: &Profile| std::fs::read(p.dir().join(VAULT_FILENAME)).unwrap();
        assert!(v(&default) != v(&bob_only) && v(&bob_only) != v(&carol_only));
    }

    #[test]
    fn wipe_also_shreds_persona_vaults() {
        let d = tempdir().unwrap();
        let keep = tempdir().unwrap();
        let pass = "device passphrase for personas";
        let default = Profile::init(d.path(), pass).unwrap();
        let persona = default.create_persona("p", pass).unwrap();
        // A hard link outlives remove_dir_all and shows what the inode holds.
        let link = keep.path().join("vault-copy");
        std::fs::hard_link(persona.dir().join(VAULT_FILENAME), &link).unwrap();
        wipe_profile(d.path()).unwrap();
        assert!(
            serde_json::from_slice::<serde_json::Value>(&std::fs::read(&link).unwrap()).is_err()
        );
    }

    #[test]
    fn pairing_code_is_symmetric_and_gates_contact_import() {
        let (a, b) = (tempdir().unwrap(), tempdir().unwrap());
        let alice = Profile::init(a.path(), "alice test passphrase 1234").unwrap();
        let bob = Profile::init(b.path(), "bob test passphrase 12345").unwrap();
        let (acard, bcard) = (alice.card().unwrap(), bob.card().unwrap());
        let code = alice.pairing_code_for(&bcard).unwrap();
        assert_eq!(code, bob.pairing_code_for(&acard).unwrap());
        let wrong = if code.starts_with('0') { "1" } else { "0" }.to_string() + &code[1..];
        assert!(alice.add_contact_with_pairing_code(&bcard, &wrong).is_err());
        assert!(alice.add_contact_with_pairing_code(&bcard, "1234").is_err());
        assert!(alice.contact(&bcard.id).is_err());
        let mut forged = bcard.clone();
        forged.encryption_public = "00".repeat(32);
        assert!(alice.add_contact_with_pairing_code(&forged, &code).is_err());
        assert!(alice.add_contact_with_pairing_code(&acard, &code).is_err());
        alice.add_contact_with_pairing_code(&bcard, &code).unwrap();
        assert_eq!(alice.contact(&bcard.id).unwrap(), bcard);
    }

    #[test]
    fn contact_import_rejects_oversized_json_before_deserializing() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("oversized.json");
        std::fs::write(&file, vec![b'X'; MAX_CONTACT_JSON_BYTES as usize + 1]).unwrap();
        let error = read_json::<ContactCard>(&file).unwrap_err().to_string();
        assert!(error.contains("exceeds"), "{error}");
    }

    #[tokio::test]
    async fn noise_session_carries_two_envelopes_with_signed_receipts() {
        let alice_dir = tempdir().unwrap();
        let bob_dir = tempdir().unwrap();
        let alice = Profile::init(alice_dir.path(), "alice strong test passphrase").unwrap();
        let bob = Profile::init(bob_dir.path(), "bob strong test passphrase").unwrap();
        alice.add_contact(&bob.card().unwrap()).unwrap();
        bob.add_contact(&alice.card().unwrap()).unwrap();
        let first = encrypt_message(alice.identity(), &bob.card().unwrap(), "one").unwrap();
        let second = encrypt_message(alice.identity(), &bob.card().unwrap(), "two").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bob_server = bob.clone();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            receive_connection(tcp, &bob_server).await.unwrap();
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut session = EncryptedSession::initiate(tcp, alice.identity(), &bob.card().unwrap())
            .await
            .unwrap();
        for (index, envelope) in [&first, &second, &first].iter().enumerate() {
            if index == 1 {
                // MVP 1.0 closed an otherwise healthy inbound session after 8s;
                // MVP 1.1 keeps it open for an authenticated pooled sender.
                tokio::time::sleep(Duration::from_secs(9)).await;
            }
            session
                .send(&PeerFrame::Envelope {
                    envelope: (**envelope).clone(),
                })
                .await
                .unwrap();
            let receipt = match session.recv().await.unwrap().unwrap() {
                PeerFrame::Receipt { receipt } => receipt,
                _ => panic!("expected signed ACK inside Noise"),
            };
            verify_receipt(&receipt, envelope, &bob.card().unwrap()).unwrap();
        }
        drop(session);
        server.await.unwrap();
        let inbox = bob.store().unwrap().inbox().unwrap();
        assert_eq!(inbox.len(), 2);
        assert!(inbox.contains(&first));
        assert!(inbox.contains(&second));
    }

    #[tokio::test]
    async fn plaintext_tcp_envelope_is_rejected_without_persistence() {
        let alice_dir = tempdir().unwrap();
        let bob_dir = tempdir().unwrap();
        let alice = Profile::init(alice_dir.path(), "alice strong test passphrase").unwrap();
        let bob = Profile::init(bob_dir.path(), "bob strong test passphrase").unwrap();
        alice.add_contact(&bob.card().unwrap()).unwrap();
        bob.add_contact(&alice.card().unwrap()).unwrap();
        let envelope =
            encrypt_message(alice.identity(), &bob.card().unwrap(), "unsafe transport").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_profile = bob.clone();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            assert!(receive_connection(tcp, &server_profile).await.is_err());
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut frames = Framed::new(tcp, codec());
        send_frame(&mut frames, &PeerFrame::Envelope { envelope })
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(bob.store().unwrap().counts().unwrap().received, 0);
    }

    #[tokio::test]
    async fn noise_sender_must_match_envelope_sender() {
        let alice_dir = tempdir().unwrap();
        let bob_dir = tempdir().unwrap();
        let alice = Profile::init(alice_dir.path(), "alice strong test passphrase").unwrap();
        let bob = Profile::init(bob_dir.path(), "bob strong test passphrase").unwrap();
        let mallory = Identity::generate();
        alice.add_contact(&bob.card().unwrap()).unwrap();
        bob.add_contact(&alice.card().unwrap()).unwrap();
        let forged = encrypt_message(&mallory, &bob.card().unwrap(), "not from alice").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_profile = bob.clone();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            assert!(receive_connection(tcp, &server_profile).await.is_err());
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut session = EncryptedSession::initiate(tcp, alice.identity(), &bob.card().unwrap())
            .await
            .unwrap();
        session
            .send(&PeerFrame::Envelope { envelope: forged })
            .await
            .unwrap();
        assert!(session.recv().await.unwrap().is_none());
        server.await.unwrap();
        assert_eq!(bob.store().unwrap().counts().unwrap().received, 0);
    }

    #[tokio::test]
    async fn private_discovery_probes_live_key_holder_before_persisting_route() {
        let alice_dir = tempdir().unwrap();
        let bob_dir = tempdir().unwrap();
        let alice = Profile::init(alice_dir.path(), "private discovery passphrase alice").unwrap();
        let bob = Profile::init(bob_dir.path(), "private discovery passphrase bob").unwrap();
        alice.add_contact(&bob.card().unwrap()).unwrap();
        bob.add_contact(&alice.card().unwrap()).unwrap();
        let message = encrypt_message(
            alice.identity(),
            &bob.card().unwrap(),
            "private discovery works",
        )
        .unwrap();
        alice.store().unwrap().queue_outgoing(&message).unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        let now = unix_time_ms().unwrap();
        let beacon =
            sign_private_lan_beacon(bob.identity(), &alice.card().unwrap(), port, None, now)
                .unwrap();
        let socket_source: SocketAddr = "127.0.0.1:49000".parse().unwrap();
        let peer_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = tcp.accept().await.unwrap();
                receive_connection(stream, &bob).await.unwrap();
            }
        });
        let mut cache = DiscoveryReplayCache::default();
        assert!(
            accept_private_lan_beacon(&alice, &beacon, socket_source, now, &mut cache)
                .await
                .unwrap()
        );
        assert!(
            !accept_private_lan_beacon(&alice, &beacon, socket_source, now, &mut cache)
                .await
                .unwrap()
        );
        let routes = alice.store().unwrap().routes_for(&message.to).unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].address, format!("127.0.0.1:{port}"));
        let report = deliver_due_once(&alice, unix_time_ms().unwrap())
            .await
            .unwrap();
        assert_eq!(report.delivered, 1);
        peer_task.await.unwrap();
        assert_eq!(
            Profile::load(bob_dir.path(), "private discovery passphrase bob")
                .unwrap()
                .store()
                .unwrap()
                .inbox()
                .unwrap(),
            vec![message]
        );
    }

    #[tokio::test]
    async fn spoofed_source_or_unknown_key_cannot_install_private_route() {
        let alice_dir = tempdir().unwrap();
        let bob_dir = tempdir().unwrap();
        let alice = Profile::init(alice_dir.path(), "private discovery passphrase alice").unwrap();
        let bob = Profile::init(bob_dir.path(), "private discovery passphrase bob").unwrap();
        let now = unix_time_ms().unwrap();
        let reserve = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = reserve.local_addr().unwrap().port();
        drop(reserve); // there is NO authenticated peer behind this port
        let beacon =
            sign_private_lan_beacon(bob.identity(), &alice.card().unwrap(), port, None, now)
                .unwrap();
        let source: SocketAddr = "127.0.0.1:49000".parse().unwrap();
        let mut cache = DiscoveryReplayCache::default();
        assert!(
            !accept_private_lan_beacon(&alice, &beacon, source, now, &mut cache)
                .await
                .unwrap()
        );
        alice.add_contact(&bob.card().unwrap()).unwrap();
        assert!(
            accept_private_lan_beacon(&alice, &beacon, source, now, &mut cache)
                .await
                .is_err()
        );
        assert!(alice
            .store()
            .unwrap()
            .routes_for(&bob.card().unwrap().id)
            .unwrap()
            .is_empty());
        let mut modified = beacon.clone();
        modified.udp_port = Some(9999); // breaks Ed25519 signature
        assert!(
            !accept_private_lan_beacon(&alice, &modified, source, now, &mut cache)
                .await
                .unwrap()
        );
        assert!(alice
            .store()
            .unwrap()
            .routes_for(&bob.card().unwrap().id)
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn discovered_peer_route_delivers_outbox_without_manually_pinning_ip() {
        let a_dir = tempdir().unwrap();
        let b_dir = tempdir().unwrap();
        let alice = Profile::init(a_dir.path(), "secure test passphrase alice").unwrap();
        let bob = Profile::init(b_dir.path(), "secure test passphrase bob").unwrap();
        alice.add_contact(&bob.card().unwrap()).unwrap();
        bob.add_contact(&alice.card().unwrap()).unwrap();
        let envelope =
            encrypt_message(alice.identity(), &bob.card().unwrap(), "discovery delivery").unwrap();
        alice.store().unwrap().queue_outgoing(&envelope).unwrap();
        assert!(alice
            .store()
            .unwrap()
            .routes_for(&bob.card().unwrap().id)
            .unwrap()
            .is_empty());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let now = unix_time_ms().unwrap();
        let beacon = sign_lan_beacon(bob.identity(), port, None, now).unwrap();
        let forged_source: SocketAddr = "127.0.0.1:49999".parse().unwrap();
        assert!(accept_lan_beacon(&alice, &beacon, forged_source, now).unwrap());
        assert!(!accept_lan_beacon(&alice, &beacon, forged_source, now).unwrap());
        let bob_server = tokio::spawn(async move {
            let (conn, _) = listener.accept().await.unwrap();
            receive_connection(conn, &bob).await.unwrap();
        });
        let report = deliver_due_once(&alice, unix_time_ms().unwrap())
            .await
            .unwrap();
        assert_eq!(report.delivered, 1);
        bob_server.await.unwrap();
        let bob_loaded = Profile::load(b_dir.path(), "secure test passphrase bob").unwrap();
        assert_eq!(bob_loaded.store().unwrap().counts().unwrap().received, 1);
        assert_eq!(alice.store().unwrap().counts().unwrap().queued, 0);
    }

    #[test]
    fn unpinned_and_tampered_discovery_never_creates_routes() {
        let root = tempdir().unwrap();
        let alice = Profile::init(root.path(), "secure alice passphrase").unwrap();
        let bob = Profile::init(tempdir().unwrap().path(), "secure bob passphrase").unwrap();
        let now = unix_time_ms().unwrap();
        let beacon = sign_lan_beacon(bob.identity(), 7878, None, now).unwrap();
        let source: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        assert!(!accept_lan_beacon(&alice, &beacon, source, now).unwrap());
        alice.add_contact(&bob.card().unwrap()).unwrap();
        let mut tampered = beacon.clone();
        tampered.tcp_port = 7879;
        assert!(accept_lan_beacon(&alice, &tampered, source, now).is_err());
        assert!(accept_lan_beacon(&alice, &beacon, source, now + 120_001).is_err());
        assert!(alice
            .store()
            .unwrap()
            .routes_for(&beacon.peer_id)
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn offline_local_outbox_then_direct_delivery_with_signed_ack_and_dedup() {
        let a_dir = tempdir().unwrap();
        let b_dir = tempdir().unwrap();
        let alice = Profile::init(a_dir.path(), "test passphrase for alice device").unwrap();
        let bob = Profile::init(b_dir.path(), "test passphrase for bob device").unwrap();
        alice.add_contact(&bob.card().unwrap()).unwrap();
        bob.add_contact(&alice.card().unwrap()).unwrap();
        let envelope = encrypt_message(
            alice.identity(),
            &bob.card().unwrap(),
            "offline and local 🦀",
        )
        .unwrap();

        // Bob is not connected: only Alice has the queued ciphertext.
        alice.store().unwrap().queue_outgoing(&envelope).unwrap();
        assert_eq!(alice.store().unwrap().counts().unwrap().queued, 1);
        assert_eq!(bob.store().unwrap().counts().unwrap().received, 0);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let bob_task = tokio::spawn(async move {
            for _ in 0..2 {
                // initial transfer and duplicate retransmission
                let (tcp, _) = listener.accept().await.unwrap();
                receive_connection(tcp, &bob).await.unwrap();
            }
        });

        send_direct(
            &address,
            alice.identity(),
            &envelope,
            &alice.contact(&envelope.to).unwrap(),
        )
        .await
        .unwrap();
        // If acknowledgement were lost, the same envelope can be replayed safely.
        send_direct(
            &address,
            alice.identity(),
            &envelope,
            &alice.contact(&envelope.to).unwrap(),
        )
        .await
        .unwrap();
        alice.store().unwrap().mark_delivered(&envelope).unwrap();
        bob_task.await.unwrap();
        assert_eq!(alice.store().unwrap().counts().unwrap().queued, 0);
        assert_eq!(alice.store().unwrap().counts().unwrap().delivered, 1);
        let stored = Profile::load(b_dir.path(), "test passphrase for bob device")
            .unwrap()
            .store()
            .unwrap()
            .inbox()
            .unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0], envelope);
    }

    #[tokio::test]
    async fn automatic_retry_delivers_when_bob_comes_online() {
        let a_dir = tempdir().unwrap();
        let b_dir = tempdir().unwrap();
        let alice = Profile::init(a_dir.path(), "test passphrase for alice device").unwrap();
        let bob = Profile::init(b_dir.path(), "test passphrase for bob device").unwrap();
        alice.add_contact(&bob.card().unwrap()).unwrap();
        bob.add_contact(&alice.card().unwrap()).unwrap();
        let envelope =
            encrypt_message(alice.identity(), &bob.card().unwrap(), "auto retry 🦀").unwrap();
        alice.store().unwrap().queue_outgoing(&envelope).unwrap();

        // Allocate a transient port, release it, and leave Bob OFFLINE.
        let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = reservation.local_addr().unwrap();
        drop(reservation);
        alice
            .store()
            .unwrap()
            .set_peer_endpoint(&envelope.to, &address.to_string())
            .unwrap();

        let report = deliver_due_once(&alice, unix_time_ms().unwrap())
            .await
            .unwrap();
        assert_eq!(report.attempted, 1);
        assert_eq!(report.delivered, 0);
        assert_eq!(report.deferred, 1);
        assert_eq!(alice.store().unwrap().counts().unwrap().queued, 1);
        assert_eq!(bob.store().unwrap().counts().unwrap().received, 0);

        // Now Bob comes online. Start the sender worker without calling flush.
        let listener = TcpListener::bind(address).await.unwrap();
        let bob_server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            receive_connection(tcp, &bob).await.unwrap();
        });
        let sender = tokio::spawn(outbound_loop(alice.clone(), Duration::from_millis(100)));
        let result = tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                if alice.store().unwrap().counts().unwrap().delivered == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        sender.abort();
        result.expect("automatic delivery did not occur");
        bob_server.await.unwrap();
        assert_eq!(alice.store().unwrap().counts().unwrap().queued, 0);
        assert_eq!(
            Profile::load(b_dir.path(), "test passphrase for bob device")
                .unwrap()
                .store()
                .unwrap()
                .inbox()
                .unwrap(),
            vec![envelope]
        );
    }

    #[tokio::test]
    async fn tcp_ack_lost_then_udp_failover_is_idempotent() {
        let a_dir = tempdir().unwrap();
        let b_dir = tempdir().unwrap();
        let alice = Profile::init(a_dir.path(), "test passphrase for alice device").unwrap();
        let bob = Profile::init(b_dir.path(), "test passphrase for bob device").unwrap();
        alice.add_contact(&bob.card().unwrap()).unwrap();
        bob.add_contact(&alice.card().unwrap()).unwrap();
        let envelope = encrypt_message(
            alice.identity(),
            &bob.card().unwrap(),
            "same envelope over two networks",
        )
        .unwrap();
        alice.store().unwrap().queue_outgoing(&envelope).unwrap();

        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp.local_addr().unwrap().to_string();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp.local_addr().unwrap().to_string();
        alice
            .store()
            .unwrap()
            .upsert_route(&envelope.to, "primary", "tcp", &tcp_addr, 5)
            .unwrap();
        alice
            .store()
            .unwrap()
            .upsert_route(&envelope.to, "backup", "udp", &udp_addr, 10)
            .unwrap();

        let bob_tcp = bob.clone();
        let dropped_ack = tokio::spawn(async move {
            let (socket, _) = tcp.accept().await.unwrap();
            let mut framed = Framed::new(socket, codec());
            let first = timeout(IO_TIMEOUT, framed.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let pinned = bob_tcp.pinned_contacts().unwrap();
            let (mut session, authenticated) =
                EncryptedSession::respond_to_first(framed, &first, bob_tcp.identity(), &pinned)
                    .await
                    .unwrap();
            if let Some(PeerFrame::Envelope { envelope }) = session.recv().await.unwrap() {
                assert_eq!(envelope.from, authenticated.id);
                // Commit to local SQLite but intentionally drop Noise session
                // before sending the signed acknowledgement.
                let _receipt = accept_envelope(&bob_tcp, &envelope).unwrap();
            } else {
                panic!("expected an encrypted envelope");
            }
        });
        let bob_udp = tokio::spawn(serve_udp(bob.clone(), udp));
        let routes = alice.store().unwrap().routes_for(&envelope.to).unwrap();
        let chosen = send_over_routes(
            alice.identity(),
            &envelope,
            &alice.contact(&envelope.to).unwrap(),
            &routes,
            &TransportRegistry::defaults(),
        )
        .await
        .unwrap();
        assert_eq!(chosen, "udp:backup");
        alice.store().unwrap().mark_delivered(&envelope).unwrap();
        dropped_ack.await.unwrap();
        assert_eq!(alice.store().unwrap().counts().unwrap().delivered, 1);
        assert_eq!(
            bob.store().unwrap().inbox().unwrap(),
            vec![envelope.clone()]
        );

        // Retransmitting the same ciphertext is harmless, even via UDP.
        let chosen_again = send_over_routes(
            alice.identity(),
            &envelope,
            &alice.contact(&envelope.to).unwrap(),
            &routes[1..],
            &TransportRegistry::defaults(),
        )
        .await
        .unwrap();
        assert_eq!(chosen_again, "udp:backup");
        assert_eq!(bob.store().unwrap().inbox().unwrap(), vec![envelope]);
        bob_udp.abort();
    }

    #[tokio::test]
    async fn all_routes_unavailable_keeps_ciphertext_queued() {
        let a_dir = tempdir().unwrap();
        let b_dir = tempdir().unwrap();
        let alice = Profile::init(a_dir.path(), "test passphrase for alice device").unwrap();
        let bob = Profile::init(b_dir.path(), "test passphrase for bob device").unwrap();
        alice.add_contact(&bob.card().unwrap()).unwrap();
        bob.add_contact(&alice.card().unwrap()).unwrap();
        let envelope =
            encrypt_message(alice.identity(), &bob.card().unwrap(), "must survive").unwrap();
        alice.store().unwrap().queue_outgoing(&envelope).unwrap();
        // Both routes point at an unbound localhost port; the TCP attempt
        // fails to connect and UDP cannot obtain a signed receipt.
        let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unavailable = reserved.local_addr().unwrap().to_string();
        drop(reserved);
        alice
            .store()
            .unwrap()
            .upsert_route(&envelope.to, "offline-tcp", "tcp", &unavailable, 10)
            .unwrap();
        alice
            .store()
            .unwrap()
            .upsert_route(&envelope.to, "offline-udp", "udp", &unavailable, 20)
            .unwrap();
        let report = deliver_due_once(&alice, unix_time_ms().unwrap())
            .await
            .unwrap();
        assert_eq!(report.attempted, 1);
        assert_eq!(report.delivered, 0);
        assert_eq!(report.deferred, 1);
        assert_eq!(alice.store().unwrap().counts().unwrap().queued, 1);
        assert_eq!(bob.store().unwrap().counts().unwrap().received, 0);
        let reopened = Profile::load(a_dir.path(), "test passphrase for alice device").unwrap();
        assert_eq!(
            reopened.store().unwrap().queued_for(&envelope.to).unwrap(),
            vec![envelope]
        );
    }

    #[test]
    fn signature_from_another_person_does_not_ack() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let charlie = Identity::generate();
        let e = encrypt_message(&alice, &bob.contact_card().unwrap(), "hello").unwrap();
        let mut ack = sign_receipt(&bob, &e).unwrap();
        ack.signature = sign_receipt(
            &charlie,
            &encrypt_message(&alice, &charlie.contact_card().unwrap(), "hi").unwrap(),
        )
        .unwrap()
        .signature;
        assert!(verify_receipt(&ack, &e, &bob.contact_card().unwrap()).is_err());
    }

    #[test]
    fn profile_vault_survives_restart_and_refuses_wrong_passphrase() {
        let dir = tempdir().unwrap();
        let alice = Profile::init(dir.path(), "this is a long test passphrase").unwrap();
        let expected = alice.card().unwrap();
        assert!(!dir.path().join("identity.json").exists());
        assert!(dir.path().join("identity.vault").exists());
        assert!(Profile::load(dir.path(), "wrong password").is_err());
        assert_eq!(
            Profile::load(dir.path(), "this is a long test passphrase")
                .unwrap()
                .card()
                .unwrap(),
            expected
        );
    }

    #[test]
    fn plaintext_legacy_migration_requires_explicit_action() {
        let dir = tempdir().unwrap();
        let identity = Identity::generate();
        let expected = identity.contact_card().unwrap();
        write_new(
            &dir.path().join("identity.json"),
            &serde_json::to_vec(&identity).unwrap(),
        )
        .unwrap();
        assert!(Profile::load(dir.path(), "this is a long test passphrase").is_err());
        let migrated =
            Profile::migrate_legacy_identity(dir.path(), "this is a long test passphrase").unwrap();
        assert_eq!(migrated.card().unwrap(), expected);
        assert!(!dir.path().join("identity.json").exists());
        assert!(dir.path().join("identity.vault").exists());
        assert!(
            Profile::migrate_legacy_identity(dir.path(), "new passphrase for migration").is_err()
        );
    }

    #[test]
    fn migrating_legacy_keys_preserves_existing_local_outbox() {
        let dir = tempdir().unwrap();
        let old_identity = Identity::generate();
        let destination = Identity::generate().contact_card().unwrap();
        write_new(
            &dir.path().join("identity.json"),
            &serde_json::to_vec(&old_identity).unwrap(),
        )
        .unwrap();
        let envelope =
            encrypt_message(&old_identity, &destination, "queued before migration").unwrap();
        {
            let db = rusqlite::Connection::open(dir.path().join("messages.sqlite3")).unwrap();
            db.execute_batch("CREATE TABLE envelopes (message_id TEXT PRIMARY KEY, direction TEXT NOT NULL,
                peer_id TEXT NOT NULL, envelope_json TEXT NOT NULL, status TEXT NOT NULL,
                sent_at_ms INTEGER NOT NULL); 
                CREATE TABLE peer_endpoints (peer_id TEXT PRIMARY KEY, address TEXT NOT NULL);
                CREATE TABLE peer_routes (peer_id TEXT, name TEXT, scheme TEXT, address TEXT, priority INTEGER);").unwrap();
            db.execute(
                "INSERT INTO envelopes VALUES (?1,'out',?2,?3,'queued',?4)",
                rusqlite::params![
                    envelope.message_id,
                    envelope.to,
                    serde_json::to_string(&envelope).unwrap(),
                    i64::try_from(envelope.sent_at_ms).unwrap()
                ],
            )
            .unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                dir.path().join("messages.sqlite3"),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
        let unlocked =
            Profile::migrate_legacy_identity(dir.path(), "new passphrase for this device").unwrap();
        assert_eq!(
            unlocked.card().unwrap(),
            old_identity.contact_card().unwrap()
        );
        assert!(unlocked.store().is_err()); // plaintext DB must never be silently opened
        unlocked.migrate_local_storage().unwrap();
        assert_eq!(
            unlocked
                .store()
                .unwrap()
                .queued_for(&destination.id)
                .unwrap(),
            vec![envelope]
        );
    }

    #[tokio::test]
    async fn v1_background_batch_reuses_one_authenticated_tcp_connection() {
        let alice_dir = tempdir().unwrap();
        let bob_dir = tempdir().unwrap();
        let alice = Profile::init(alice_dir.path(), "alice secure test passphrase").unwrap();
        let bob = Profile::init(bob_dir.path(), "bob secure test passphrase").unwrap();
        alice.add_contact(&bob.card().unwrap()).unwrap();
        bob.add_contact(&alice.card().unwrap()).unwrap();
        let first =
            encrypt_message(alice.identity(), &bob.card().unwrap(), "pooled first").unwrap();
        let second =
            encrypt_message(alice.identity(), &bob.card().unwrap(), "pooled second").unwrap();
        alice.store().unwrap().queue_outgoing(&first).unwrap();
        alice.store().unwrap().queue_outgoing(&second).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        alice
            .store()
            .unwrap()
            .upsert_route(
                &bob.card().unwrap().id,
                "primary",
                "tcp",
                &listener.local_addr().unwrap().to_string(),
                1,
            )
            .unwrap();
        let bob_server = bob.clone();
        // Only ONE accepted connection: a per-message dial would deadlock the test.
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            receive_connection(tcp, &bob_server).await.unwrap();
        });
        let registry = TransportRegistry::defaults();
        let report = tokio::time::timeout(
            Duration::from_secs(15),
            deliver_due_once_with_registry(&alice, unix_time_ms().unwrap(), &registry),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(report.attempted, 2);
        assert_eq!(report.delivered, 2);
        assert_eq!(alice.store().unwrap().counts().unwrap().queued, 0);
        drop(registry); // close the cached session so the receiver can exit
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bob.store().unwrap().inbox().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn v1_broken_pooled_connection_is_evicted_and_can_reconnect() {
        let alice_dir = tempdir().unwrap();
        let bob_dir = tempdir().unwrap();
        let alice = Profile::init(alice_dir.path(), "alice secure test passphrase").unwrap();
        let bob = Profile::init(bob_dir.path(), "bob secure test passphrase").unwrap();
        alice.add_contact(&bob.card().unwrap()).unwrap();
        bob.add_contact(&alice.card().unwrap()).unwrap();
        let first =
            encrypt_message(alice.identity(), &bob.card().unwrap(), "before disconnect").unwrap();
        let second =
            encrypt_message(alice.identity(), &bob.card().unwrap(), "after disconnect").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        let bob_server = bob.clone();
        let server = tokio::spawn(async move {
            // The receiving device closes this Noise session after one ACK.
            let (tcp, _) = listener.accept().await.unwrap();
            let mut frames = Framed::new(tcp, codec());
            let first_packet = frames.next().await.unwrap().unwrap();
            let contacts = bob_server.pinned_contacts().unwrap();
            let (mut session, _) = EncryptedSession::respond_to_first(
                frames,
                &first_packet,
                bob_server.identity(),
                &contacts,
            )
            .await
            .unwrap();
            if let Some(PeerFrame::Envelope { envelope }) = session.recv().await.unwrap() {
                let receipt = accept_envelope(&bob_server, &envelope).unwrap();
                session.send(&PeerFrame::Receipt { receipt }).await.unwrap();
            } else {
                panic!("expected encrypted frame");
            }
            drop(session);
            closed_tx.send(()).unwrap();
            // Aether must not reuse the old Noise state for this new socket.
            let (tcp, _) = listener.accept().await.unwrap();
            receive_connection(tcp, &bob_server).await.unwrap();
        });
        let registry = TransportRegistry::defaults();
        let card = bob.card().unwrap();
        let routes = [PeerRoute {
            name: "primary".into(),
            scheme: "tcp".into(),
            address,
            priority: 1,
        }];
        send_over_routes(alice.identity(), &first, &card, &routes, &registry)
            .await
            .unwrap();
        closed_rx.await.unwrap();
        // The first attempt discovers the stale connection and invalidates it.
        assert!(
            send_over_routes(alice.identity(), &second, &card, &routes, &registry)
                .await
                .is_err()
        );
        // Exactly the same immutable ciphertext can be retried over a fresh IK session.
        send_over_routes(alice.identity(), &second, &card, &routes, &registry)
            .await
            .unwrap();
        drop(registry);
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bob.store().unwrap().inbox().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn v1_second_peer_progresses_while_first_peer_withholds_receipt() {
        let alice_dir = tempdir().unwrap();
        let bob_dir = tempdir().unwrap();
        let carol_dir = tempdir().unwrap();
        let alice = Profile::init(alice_dir.path(), "alice concurrency test passphrase").unwrap();
        let bob = Profile::init(bob_dir.path(), "bob concurrency test passphrase").unwrap();
        let carol = Profile::init(carol_dir.path(), "carol concurrency test passphrase").unwrap();
        alice.add_contact(&bob.card().unwrap()).unwrap();
        alice.add_contact(&carol.card().unwrap()).unwrap();
        bob.add_contact(&alice.card().unwrap()).unwrap();
        carol.add_contact(&alice.card().unwrap()).unwrap();
        let to_bob = encrypt_message(alice.identity(), &bob.card().unwrap(), "Bob first").unwrap();
        let to_carol = encrypt_message(
            alice.identity(),
            &carol.card().unwrap(),
            "Carol concurrently",
        )
        .unwrap();
        alice.store().unwrap().queue_outgoing(&to_bob).unwrap();
        alice.store().unwrap().queue_outgoing(&to_carol).unwrap();
        let bob_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let carol_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        alice
            .store()
            .unwrap()
            .upsert_route(
                &bob.card().unwrap().id,
                "bob",
                "tcp",
                &bob_listener.local_addr().unwrap().to_string(),
                1,
            )
            .unwrap();
        alice
            .store()
            .unwrap()
            .upsert_route(
                &carol.card().unwrap().id,
                "carol",
                "tcp",
                &carol_listener.local_addr().unwrap().to_string(),
                1,
            )
            .unwrap();

        let (release_bob_tx, release_bob_rx) = tokio::sync::oneshot::channel::<()>();
        let (carol_acked_tx, carol_acked_rx) = tokio::sync::oneshot::channel::<()>();
        let bob_task = tokio::spawn(async move {
            let (socket, _) = bob_listener.accept().await.unwrap();
            let mut frames = Framed::new(socket, codec());
            let first_packet = frames.next().await.unwrap().unwrap();
            let (mut session, _) = EncryptedSession::respond_to_first(
                frames,
                &first_packet,
                bob.identity(),
                &bob.pinned_contacts().unwrap(),
            )
            .await
            .unwrap();
            let envelope = match session.recv().await.unwrap().unwrap() {
                PeerFrame::Envelope { envelope } => envelope,
                _ => panic!("expected Bob envelope"),
            };
            let receipt = accept_envelope(&bob, &envelope).unwrap();
            // Keep Bob pending while Carol must complete independently.
            release_bob_rx.await.unwrap();
            session.send(&PeerFrame::Receipt { receipt }).await.unwrap();
        });
        let carol_task = tokio::spawn(async move {
            let (socket, _) = carol_listener.accept().await.unwrap();
            let mut frames = Framed::new(socket, codec());
            let first_packet = frames.next().await.unwrap().unwrap();
            let (mut session, _) = EncryptedSession::respond_to_first(
                frames,
                &first_packet,
                carol.identity(),
                &carol.pinned_contacts().unwrap(),
            )
            .await
            .unwrap();
            let envelope = match session.recv().await.unwrap().unwrap() {
                PeerFrame::Envelope { envelope } => envelope,
                _ => panic!("expected Carol envelope"),
            };
            let receipt = accept_envelope(&carol, &envelope).unwrap();
            session.send(&PeerFrame::Receipt { receipt }).await.unwrap();
            carol_acked_tx.send(()).unwrap();
        });
        let registry = TransportRegistry::defaults();
        let operation = deliver_due_once_with_registry(&alice, unix_time_ms().unwrap(), &registry);
        tokio::pin!(operation);
        tokio::time::timeout(Duration::from_secs(8), async {
            tokio::select! {
                _ = &mut operation => panic!("delivery pass ended before Bob's ACK was released"),
                seen = carol_acked_rx => { seen.unwrap(); }
            }
        })
        .await
        .unwrap();
        release_bob_tx.send(()).unwrap();
        let report = tokio::time::timeout(Duration::from_secs(8), operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(report.delivered, 2);
        bob_task.await.unwrap();
        carol_task.await.unwrap();
    }

    // MVP 2.0: profile directories must not expose contact pins or metadata
    // through permissive permissions, even when identity.vault is mode 0600.
    #[cfg(unix)]
    #[test]
    fn rejects_world_readable_profile_before_creating_identity() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempdir().unwrap();
        let target = root.path().join("aether-profile");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let rejected = Profile::init(&target, "a sufficiently long test passphrase");
        assert!(
            rejected.is_err(),
            "insecure profile permissions must fail closed"
        );
        assert!(!target.join(VAULT_FILENAME).exists());
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        Profile::init(&target, "a sufficiently long test passphrase").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Profile::load(&target, "a sufficiently long test passphrase").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_profile_directories_and_contact_files() {
        use std::os::unix::fs::symlink;
        let root = tempdir().unwrap();
        let real = root.path().join("real");
        let redirected = root.path().join("redirected");
        Profile::init(&real, "a sufficiently long test passphrase").unwrap();
        symlink(&real, &redirected).unwrap();
        assert!(Profile::load(&redirected, "a sufficiently long test passphrase").is_err());
        // Reject even if the symlink target is a new empty directory: otherwise
        // init could create private key material in an attacker-selected path.
        let empty = root.path().join("empty");
        let redirect_empty = root.path().join("redirect-empty");
        std::fs::create_dir(&empty).unwrap();
        symlink(&empty, &redirect_empty).unwrap();
        assert!(Profile::init(&redirect_empty, "a sufficiently long test passphrase").is_err());
        assert!(!empty.join(VAULT_FILENAME).exists());

        let card = Profile::load(&real, "a sufficiently long test passphrase")
            .unwrap()
            .card()
            .unwrap();
        let source = root.path().join("card.json");
        std::fs::write(&source, serde_json::to_vec(&card).unwrap()).unwrap();
        let linked = root.path().join("linked-card.json");
        symlink(&source, &linked).unwrap();
        assert!(read_json::<ContactCard>(&linked).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_world_readable_legacy_contact_directory() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempdir().unwrap();
        let alice = Profile::init(root.path(), "a sufficiently long test passphrase").unwrap();
        let contacts = root.path().join("contacts");
        private_directory(&contacts).unwrap();
        std::fs::set_permissions(&contacts, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(alice.pinned_contacts().is_err());
        assert!(Profile::load(root.path(), "a sufficiently long test passphrase").is_err());
    }

    fn legacy_card_file(dir: &Path, name: &str, card: &ContactCard) -> PathBuf {
        let contacts = dir.join("contacts");
        private_directory(&contacts).unwrap();
        let path = contacts.join(format!("{name}.json"));
        write_new(&path, &serde_json::to_vec_pretty(card).unwrap()).unwrap();
        path
    }

    #[test]
    fn contacts_live_in_encrypted_store_and_legacy_files_migrate_idempotently() {
        let (a, b, c) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
        let pass = "a sufficiently long test passphrase";
        let alice = Profile::init(a.path(), pass).unwrap();
        let bob = Profile::init(b.path(), pass).unwrap().card().unwrap();
        let carol = Profile::init(c.path(), pass).unwrap().card().unwrap();
        // New contacts never touch the filesystem outside the SQLCipher DB.
        alice.add_contact(&bob).unwrap();
        assert!(!a.path().join("contacts").exists());
        // Pre-3.3 plaintext card files are imported on unlock, then removed.
        let carol_file = legacy_card_file(a.path(), &carol.id, &carol);
        let bob_file = legacy_card_file(a.path(), &bob.id, &bob);
        let alice = Profile::load(a.path(), pass).unwrap();
        let mut ids: Vec<_> = alice
            .pinned_contacts()
            .unwrap()
            .into_iter()
            .map(|c| c.id)
            .collect();
        ids.sort();
        let mut want = vec![bob.id.clone(), carol.id.clone()];
        want.sort();
        assert_eq!(ids, want);
        assert!(!carol_file.exists() && !bob_file.exists());
        assert!(!a.path().join("contacts").exists());
        // Idempotent: re-running changes nothing and still works after reload.
        assert_eq!(alice.pinned_contacts().unwrap().len(), 2);
        assert_eq!(alice.contact(&carol.id).unwrap(), carol);
        // The card JSON is not readable from any file in the profile.
        for entry in std::fs::read_dir(a.path()).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            assert!(!bytes.windows(64).any(|w| w == carol.id.as_bytes()));
        }
    }

    #[test]
    fn power_parsers() {
        assert!(pmset_on_ac(
            "Now drawing from 'AC Power'\n -InternalBattery-0 100%"
        ));
        assert!(!pmset_on_ac("Now drawing from 'Battery Power'\n"));
        let e = |k: &str, o: &str| (k.to_string(), o.to_string());
        assert_eq!(
            sysfs_mains_online(&[e("Battery\n", "1\n"), e("Mains\n", "1\n")]),
            Some(true)
        );
        assert_eq!(sysfs_mains_online(&[e("Mains\n", "0\n")]), Some(false));
        assert_eq!(sysfs_mains_online(&[e("Battery\n", "")]), None);
        assert_eq!(sysfs_mains_online(&[]), Some(true));
    }

    #[test]
    fn shred_file_overwrites_same_length_with_random_bytes() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("card.json");
        let plain = vec![b'x'; 20_000];
        std::fs::write(&path, &plain).unwrap();
        shred_file(&path).unwrap();
        let after = std::fs::read(&path).unwrap();
        assert_eq!(after.len(), plain.len());
        assert_ne!(after, plain);
    }

    #[test]
    fn tampered_legacy_contact_file_fails_closed_and_is_left_in_place() {
        let (a, b, c) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
        let pass = "a sufficiently long test passphrase";
        let alice = Profile::init(a.path(), pass).unwrap();
        let bob = Profile::init(b.path(), pass).unwrap().card().unwrap();
        let carol = Profile::init(c.path(), pass).unwrap().card().unwrap();
        let good = legacy_card_file(a.path(), &bob.id, &bob);
        let mut forged = carol.clone();
        forged.encryption_public = "00".repeat(32);
        let bad = legacy_card_file(a.path(), &carol.id, &forged);
        assert!(alice.pinned_contacts().is_err());
        assert!(alice.add_contact(&bob).is_err());
        // Nothing was imported and no file was deleted.
        assert!(good.exists() && bad.exists());
        assert!(LocalStore::open(a.path(), alice.identity())
            .unwrap()
            .contacts()
            .unwrap()
            .is_empty());
        // A valid card stored under another contact's filename is also refused.
        std::fs::remove_file(&bad).unwrap();
        let swapped = legacy_card_file(a.path(), &"ab".repeat(32), &carol);
        assert!(alice.pinned_contacts().is_err());
        assert!(swapped.exists() && good.exists());
        // A conflicting card for an already pinned ID is refused as well.
        std::fs::remove_file(&swapped).unwrap();
        std::fs::remove_file(&good).unwrap();
        alice.add_contact(&bob).unwrap();
        let mut other = bob.clone();
        other.encryption_public = carol.encryption_public.clone();
        let conflict = legacy_card_file(a.path(), &bob.id, &other);
        assert!(alice.pinned_contacts().is_err());
        assert!(conflict.exists());
    }

    #[test]
    fn wipe_overwrites_vault_in_place_then_removes_profile() {
        let root = tempdir().unwrap();
        let dir = root.path().join("profile");
        let pass = "a sufficiently long test passphrase";
        let profile = Profile::init(&dir, pass).unwrap();
        let id = profile.card().unwrap().id;
        // A hard link observes the SAME inode: proves in-place overwrite.
        let alias = root.path().join("vault-alias");
        std::fs::hard_link(dir.join(VAULT_FILENAME), &alias).unwrap();
        let before = std::fs::read(&alias).unwrap();
        wipe_profile(&dir).unwrap();
        assert!(!dir.exists());
        let after = std::fs::read(&alias).unwrap();
        assert_eq!(before.len(), after.len());
        assert_ne!(before, after);
        assert!(aether_vault::open_identity(&after, pass).is_err());
        assert!(!String::from_utf8_lossy(&after).contains(&id));
    }

    #[test]
    fn wipe_refuses_non_profiles_and_symlinks() {
        let root = tempdir().unwrap();
        let plain = root.path().join("not-a-profile");
        std::fs::create_dir(&plain).unwrap();
        std::fs::write(plain.join("keep.txt"), b"precious").unwrap();
        assert!(wipe_profile(&plain).is_err());
        assert!(plain.join("keep.txt").exists());
        // A vault-named file that is not a sealed vault is refused too.
        std::fs::write(plain.join(VAULT_FILENAME), b"nope").unwrap();
        assert!(wipe_profile(&plain).is_err());
        assert_eq!(std::fs::read(plain.join(VAULT_FILENAME)).unwrap(), b"nope");
        assert!(wipe_profile(&root.path().join("missing")).is_err());
        #[cfg(unix)]
        {
            let real = root.path().join("real");
            Profile::init(&real, "a sufficiently long test passphrase").unwrap();
            let link = root.path().join("link");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(wipe_profile(&link).is_err());
            assert!(real.join(VAULT_FILENAME).exists());
        }
    }

    #[test]
    fn pepper_bound_profile_does_not_unlock_without_pepper() {
        let root = tempdir().unwrap();
        let dir = root.path().join("p");
        let pass = "a sufficiently long test passphrase";
        let pepper = [5u8; PEPPER_LENGTH];
        let created = Profile::init_inner(&dir, pass, Some((&pepper, "test-account"))).unwrap();
        let id = created.card().unwrap().id;
        let again = Profile::load_with_pepper(&dir, pass, Some(&pepper)).unwrap();
        assert_eq!(again.card().unwrap().id, id);
        // "Copied profile without the Keychain item": no pepper / wrong pepper.
        assert!(Profile::load_with_pepper(&dir, pass, None).is_err());
        assert!(Profile::load_with_pepper(&dir, pass, Some(&[6u8; PEPPER_LENGTH])).is_err());
        // The public load path needs the (absent) Keychain item for this account.
        assert!(Profile::load(&dir, pass).is_err());
        // Plain v1 profiles still load through both paths.
        let plain = root.path().join("v1");
        let v1 = Profile::init(&plain, pass).unwrap().card().unwrap().id;
        assert_eq!(Profile::load(&plain, pass).unwrap().card().unwrap().id, v1);
        assert_eq!(
            Profile::load_with_pepper(&plain, pass, Some(&pepper))
                .unwrap()
                .card()
                .unwrap()
                .id,
            v1
        );
        #[cfg(not(target_os = "macos"))]
        assert!(Profile::init_with_keychain(&root.path().join("k"), pass).is_err());
    }

    #[test]
    fn cover_delay_stays_within_fifty_percent_of_base() {
        for r in [0, 1, 777, u64::MAX] {
            let d = cover_delay(1000, r);
            assert!(d >= Duration::from_millis(500) && d <= Duration::from_millis(1500));
        }
    }

    #[tokio::test]
    async fn authenticated_cover_frames_are_dropped_without_receipt_or_storage() {
        let alice_dir = tempdir().unwrap();
        let bob_dir = tempdir().unwrap();
        let alice = Profile::init(alice_dir.path(), "cover alice test passphrase").unwrap();
        let bob = Profile::init(bob_dir.path(), "cover bob test passphrase").unwrap();
        alice.add_contact(&bob.card().unwrap()).unwrap();
        bob.add_contact(&alice.card().unwrap()).unwrap();
        let envelope =
            encrypt_message(alice.identity(), &bob.card().unwrap(), "after cover").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_profile = bob.clone();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            receive_connection(tcp, &server_profile).await.unwrap();
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut session = EncryptedSession::initiate(tcp, alice.identity(), &bob.card().unwrap())
            .await
            .unwrap();
        session.send(&PeerFrame::Cover).await.unwrap();
        session.send(&PeerFrame::Cover).await.unwrap();
        // Nothing came back for the cover frames: the FIRST reply is the
        // receipt for the real envelope sent afterwards.
        session
            .send(&PeerFrame::Envelope {
                envelope: envelope.clone(),
            })
            .await
            .unwrap();
        match session.recv().await.unwrap() {
            Some(PeerFrame::Receipt { receipt }) => {
                assert_eq!(receipt.message_id, envelope.message_id)
            }
            other => panic!("expected the envelope receipt, got {other:?}"),
        }
        drop(session);
        server.await.unwrap();
        assert_eq!(bob.store().unwrap().counts().unwrap().received, 1);
    }

    #[tokio::test]
    async fn send_cover_reaches_a_pinned_listener_and_stores_nothing() {
        let alice_dir = tempdir().unwrap();
        let bob_dir = tempdir().unwrap();
        let alice = Profile::init(alice_dir.path(), "cover2 alice test passphrase").unwrap();
        let bob = Profile::init(bob_dir.path(), "cover2 bob test passphrase").unwrap();
        alice.add_contact(&bob.card().unwrap()).unwrap();
        bob.add_contact(&alice.card().unwrap()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server_profile = bob.clone();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            receive_connection(tcp, &server_profile).await
        });
        send_cover(&addr, alice.identity(), &bob.card().unwrap())
            .await
            .unwrap();
        server.await.unwrap().unwrap();
        assert_eq!(bob.store().unwrap().counts().unwrap().received, 0);
    }
}
