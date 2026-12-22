//! MVP 1.3 explicit ratcheted v2 transport integration.
//!
//! Uses vodozemac's Olm (asynchronous 3DH + Double Ratchet); does not invent
//! crypto. Separate packet format from legacy Envelope v1 intentionally.
//! Every account/session mutation and its outgoing/received packet is committed
//! atomically to the *device-local SQLCipher* database. No server or mailbox.
//!
//! Explicit `send-ratchet` is v2-only; legacy `send` remains distinct.
//! No automatic downgrade and no claim of a production security review.
use aether_core::{
    verify_olm_prekey_v3, verify_ratchet_receipt, ContactCard, Identity, RatchetReceipt,
};
use aether_metrics::{as_microseconds, QueueTiming};
use aether_storage::{open_ratchet_connection, retry_delay_ms};
use anyhow::{anyhow, bail, Context, Result};
use hkdf::Hkdf;
use libcrux_ml_kem::mlkem768::{
    decapsulate, encapsulate, generate_key_pair, validate_public_key, MlKem768Ciphertext,
    MlKem768PrivateKey, MlKem768PublicKey,
};
use rand_core::{OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Instant;
use uuid::Uuid;
use vodozemac::{
    olm::{Account, AccountPickle, OlmMessage, Session, SessionConfig, SessionPickle},
    Curve25519PublicKey,
};
use zeroize::Zeroizing;

/// v3: every new Olm session is a PQXDH-style hybrid (3DH + ML-KEM-768).
pub const RATCHET_VERSION: u8 = 3;
pub const KEM_PUBLIC_BYTES: usize = 1184;
pub const KEM_SECRET_BYTES: usize = 2400;
pub const KEM_CIPHERTEXT_BYTES: usize = 1088;
pub const MAX_RATCHET_PLAINTEXT: usize = 2_048;
pub const MAX_RATCHET_PACKET_JSON: usize = 16_384;
pub const BUNDLE_LIFETIME_MS: u64 = 24 * 60 * 60 * 1000;
/// A current bundle is reused until its last hour, unless it has likely been consumed.
/// Avoid generating a new key for every file export; old keys may still be used
/// by messages already queued on other devices.
pub const PREKEY_REFRESH_WINDOW_MS: u64 = 60 * 60 * 1000;
/// Maximum outbound attempt is 60 seconds; expired leases recover after a crash.
/// This bounds ordinary simultaneous sends but does not fence a process paused
/// by the OS beyond the lease duration (receiver remains idempotent).
pub const PEER_DELIVERY_LEASE_MS: u64 = 120_000;
/// A bounded number of concurrent Olm sessions per contact prevents a malicious
/// pinned peer exhausting device storage with new pre-key sessions. No sessions
/// are pruned automatically: doing so could strand offline ciphertext.
pub const MAX_SESSIONS_PER_PEER: usize = 8;

/// Published directly between trusted contacts, never uploaded to a service.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPrekeyBundle {
    pub version: u8,
    pub peer_id: String,
    pub olm_identity_public: String,
    pub one_time_public: String,
    /// Lowercase hex of the one-time ML-KEM-768 encapsulation key (1184 bytes).
    pub kem_public: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub pinned_identity_signature: String,
}

fn random32() -> Zeroizing<[u8; 32]> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut bytes[..]);
    bytes
}

/// Decode and validate an ML-KEM-768 encapsulation key.
fn ek_from_hex(text: &str) -> Result<([u8; KEM_PUBLIC_BYTES], MlKem768PublicKey)> {
    let raw: [u8; KEM_PUBLIC_BYTES] = hex::decode(text)
        .map_err(|_| anyhow!("kem_public is not valid hex"))?
        .try_into()
        .map_err(|_| anyhow!("ML-KEM public key must be exactly {KEM_PUBLIC_BYTES} bytes"))?;
    let key = MlKem768PublicKey::from(raw);
    if !validate_public_key(&key) {
        bail!("invalid ML-KEM-768 public key");
    }
    Ok((raw, key))
}

fn ct_from_hex(text: &str) -> Result<[u8; KEM_CIPHERTEXT_BYTES]> {
    hex::decode(text)
        .map_err(|_| anyhow!("kem_ciphertext is not valid hex"))?
        .try_into()
        .map_err(|_| anyhow!("ML-KEM ciphertext must be exactly {KEM_CIPHERTEXT_BYTES} bytes"))
}

/// pq_secret = HKDF-SHA256(ikm = KEM shared secret, salt, info = SHA256(ek) || ct).
fn kem_pq_secret(
    shared: &[u8; 32],
    ek: &[u8; KEM_PUBLIC_BYTES],
    ct: &[u8; KEM_CIPHERTEXT_BYTES],
) -> Result<Zeroizing<[u8; 32]>> {
    let mut info = Vec::with_capacity(32 + KEM_CIPHERTEXT_BYTES);
    info.extend_from_slice(&Sha256::digest(ek));
    info.extend_from_slice(ct);
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(b"AETHER_PQXDH_KEM_V1"), shared)
        .expand(&info, &mut out[..])
        .map_err(|_| anyhow!("PQXDH secret derivation failed"))?;
    Ok(out)
}

/// True for a pre-v3 cached bundle (no `kem_public`): intended to be replaced.
fn is_legacy_bundle_json(json: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(json)
        .map(|v| v.get("kem_public").is_none())
        .unwrap_or(false)
}

impl SignedPrekeyBundle {
    /// Integrity is not contact authentication: `pinned` must already have been
    /// independently verified by the user, never inferred from the bundle.
    pub fn verify(&self, pinned: &ContactCard, now_ms: u64) -> Result<()> {
        if self.version != RATCHET_VERSION || self.peer_id != pinned.id {
            bail!("prekey bundle is not for the pinned identity/version");
        }
        if self.issued_at_ms > now_ms.saturating_add(120_000)
            || self.expires_at_ms < now_ms
            || self.expires_at_ms <= self.issued_at_ms
            || self.expires_at_ms - self.issued_at_ms > BUNDLE_LIFETIME_MS
        {
            bail!("prekey bundle expired, premature or unreasonably long-lived");
        }
        let identity_key: [u8; 32] = hex::decode(&self.olm_identity_public)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid Olm identity public key size"))?;
        let one_time_key: [u8; 32] = hex::decode(&self.one_time_public)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid Olm one-time public key size"))?;
        ek_from_hex(&self.kem_public)?;
        verify_olm_prekey_v3(
            pinned,
            &identity_key,
            &one_time_key,
            &hex::decode(&self.kem_public)?,
            self.issued_at_ms,
            self.expires_at_ms,
            &self.pinned_identity_signature,
        )
    }

    fn identity_key(&self) -> Result<Curve25519PublicKey> {
        Ok(Curve25519PublicKey::from_bytes(
            hex::decode(&self.olm_identity_public)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("bad identity key"))?,
        ))
    }
    fn one_time_key(&self) -> Result<Curve25519PublicKey> {
        Ok(Curve25519PublicKey::from_bytes(
            hex::decode(&self.one_time_public)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("bad one-time key"))?,
        ))
    }
}

/// Local-only key lifecycle metadata. No identities or private key material
/// are uploaded to any key server. `likely_consumed` is intentionally
/// conservative: any successful fresh Olm inbound session invalidates the
/// current advertisement, even if it consumed an older published key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalPrekeyStatus {
    pub issued_at_ms: Option<u64>,
    pub expires_at_ms: Option<u64>,
    pub likely_consumed: bool,
    pub suitable_for_export: bool,
    pub stored_one_time_keys: usize,
    pub key_capacity: usize,
}

/// Freshness of a verified, device-local public prekey for a pinned peer.
/// Stale bundles can remain necessary for existing Olm sessions, so this
/// assessment never deletes or overwrites them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemotePrekeyFreshness {
    Missing,
    Expired,
    ExpiringSoon,
    Fresh,
}

/// A new wire version: do not reinterpret legacy X25519 envelopes as ratchets.
/// The routing fields are also authenticated *inside* the Olm ciphertext.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RatchetPacket {
    pub version: u8,
    pub message_id: String,
    pub from: String,
    pub to: String,
    pub sent_at_ms: u64,
    pub olm_message: OlmMessage,
    /// Hex ML-KEM-768 ciphertext; present on (and only on) every PreKey message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_ciphertext: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InnerMessage {
    domain: String,
    message_id: String,
    from: String,
    to: String,
    sent_at_ms: u64,
    text: String,
}

/// Timestamps in newly created packets are rounded down to this granularity.
pub const TIMESTAMP_GRANULARITY_MS: u64 = 60_000;

/// Round a send time down to the minute.
pub fn coarse_timestamp_ms(ms: u64) -> u64 {
    ms - ms % TIMESTAMP_GRANULARITY_MS
}

impl RatchetPacket {
    pub fn sha256(&self) -> Result<String> {
        self.check()?;
        Ok(hex::encode(Sha256::digest(serde_json::to_vec(self)?)))
    }

    fn check(&self) -> Result<()> {
        if self.version != RATCHET_VERSION {
            bail!("invalid ratchet wire version");
        }
        Uuid::parse_str(&self.message_id)?;
        match (&self.olm_message, &self.kem_ciphertext) {
            (OlmMessage::PreKey(_), Some(ct)) => {
                ct_from_hex(ct)?;
            }
            (OlmMessage::PreKey(_), None) => bail!("pre-key message without kem_ciphertext"),
            (OlmMessage::Normal(_), None) => {}
            (OlmMessage::Normal(_), Some(_)) => bail!("kem_ciphertext on a non-pre-key message"),
        }
        let encoded = serde_json::to_vec(self)?;
        if encoded.len() > MAX_RATCHET_PACKET_JSON {
            bail!("ratchet packet too large");
        }
        Ok(())
    }
    fn authenticate_inner(&self, bytes: &[u8]) -> Result<String> {
        let body: InnerMessage =
            serde_json::from_slice(bytes).context("bad ratchet inner message")?;
        if body.domain != "AETHER_RATCHET_MESSAGE_V2"
            || body.message_id != self.message_id
            || body.from != self.from
            || body.to != self.to
            || body.sent_at_ms != self.sent_at_ms
        {
            bail!("ratchet ciphertext and routing fields disagree");
        }
        if body.text.is_empty() || body.text.len() > MAX_RATCHET_PLAINTEXT {
            bail!("invalid plaintext length");
        }
        Ok(body.text)
    }
}

/// Offline, local-only diagnostic counts. No plaintext or cryptographic key
/// material is included in this report. This is an integrity/readability check,
/// NOT a security audit or protection against a restored database snapshot.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RatchetAudit {
    pub outbox_packets: u64,
    pub inbox_packets: u64,
    pub accounts: u64,
    pub sessions: u64,
    pub cached_prekeys: u64,
}

/// All tables live in `messages.sqlite3` protected by the local identity key.
/// The outbox stores EXACT serialized ciphertext to reuse after a lost ACK;
/// retries MUST NOT call Olm::encrypt again.
pub struct RatchetStore {
    db: Connection,
}

impl RatchetStore {
    pub fn open(dir: &Path, identity: &Identity) -> Result<Self> {
        let mut db = open_ratchet_connection(dir, identity)?;
        db.execute_batch(
            "PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS ratchet_accounts (
                owner_id TEXT PRIMARY KEY, pickle_json TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS ratchet_sessions (
                owner_id TEXT NOT NULL, peer_id TEXT NOT NULL,
                pickle_json TEXT NOT NULL, PRIMARY KEY(owner_id,peer_id));
             CREATE TABLE IF NOT EXISTS ratchet_session_alternates (
                owner_id TEXT NOT NULL, peer_id TEXT NOT NULL,
                session_id TEXT NOT NULL, pickle_json TEXT NOT NULL,
                PRIMARY KEY(owner_id,peer_id,session_id));
             CREATE TABLE IF NOT EXISTS ratchet_outbox (
                message_id TEXT PRIMARY KEY, peer_id TEXT NOT NULL,
                packet_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued'
                CHECK(status IN ('queued','delivered')));
             CREATE TABLE IF NOT EXISTS ratchet_inbox (
                message_id TEXT PRIMARY KEY, peer_id TEXT NOT NULL,
                packet_json TEXT NOT NULL, plaintext TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS ratchet_prekeys (
                peer_id TEXT PRIMARY KEY, bundle_json TEXT NOT NULL,
                issued_at_ms INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS ratchet_peer_leases (
                peer_id TEXT PRIMARY KEY,
                lease_token TEXT NOT NULL,
                expires_at_ms INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS ratchet_kem_prekeys (
                owner_id TEXT NOT NULL, one_time_public TEXT PRIMARY KEY,
                kem_public TEXT NOT NULL, kem_secret BLOB NOT NULL,
                created_at_ms INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS ratchet_session_kem (
                owner_id TEXT NOT NULL, session_id TEXT NOT NULL,
                kem_ciphertext TEXT NOT NULL, PRIMARY KEY(owner_id,session_id));
             CREATE TABLE IF NOT EXISTS ratchet_local_prekey_state (
                owner_id TEXT PRIMARY KEY,
                one_time_public TEXT NOT NULL,
                issued_at_ms INTEGER NOT NULL,
                likely_consumed INTEGER NOT NULL DEFAULT 0
                CHECK(likely_consumed IN (0,1)));",
        )?;
        // In-place migration of existing device-local v1.3 SQLCipher databases.
        // ALTER TABLE adds metadata only; it never changes stored packets or
        // serialized Olm account/session pickles. Existing queued packets are
        // eligible immediately, and delivery remains proof-gated.
        // Schema introspection and ALTER must share one IMMEDIATE transaction:
        // two processes starting at the same time must not both observe the
        // old schema and race to add the same column.
        {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut names = std::collections::HashSet::new();
            {
                let mut stmt = tx.prepare("PRAGMA table_info(ratchet_outbox)")?;
                let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
                for name in rows {
                    names.insert(name?);
                }
            }
            if !names.contains("attempt_count") {
                tx.execute_batch("ALTER TABLE ratchet_outbox ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0")?;
            }
            if !names.contains("next_attempt_ms") {
                tx.execute_batch("ALTER TABLE ratchet_outbox ADD COLUMN next_attempt_ms INTEGER NOT NULL DEFAULT 0")?;
            }
            // Local wall-clock storage time for retention purges (0 = unknown).
            if !names.contains("created_at_ms") {
                tx.execute_batch("ALTER TABLE ratchet_outbox ADD COLUMN created_at_ms INTEGER NOT NULL DEFAULT 0")?;
            }
            let inbox_has_created = {
                let mut stmt = tx.prepare("PRAGMA table_info(ratchet_inbox)")?;
                let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
                let mut found = false;
                for name in rows {
                    found |= name? == "created_at_ms";
                }
                found
            };
            if !inbox_has_created {
                tx.execute_batch(
                    "ALTER TABLE ratchet_inbox ADD COLUMN created_at_ms INTEGER NOT NULL DEFAULT 0",
                )?;
            }
            tx.execute_batch("CREATE INDEX IF NOT EXISTS due_ratchet_v2 ON ratchet_outbox(status, next_attempt_ms, peer_id)")?;
            tx.commit()?;
        }
        Ok(Self { db })
    }

    /// Check local SQLCipher consistency and parse every stored ratchet row.
    /// Does not send network traffic, access a server or expose message text.
    /// It detects malformed rows but cannot prove historical state freshness,
    /// detect a consistent database rollback, or replace cryptographic review.
    pub fn audit(&self) -> Result<RatchetAudit> {
        let check: String = self.db.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
        if check != "ok" {
            bail!("local encrypted database failed SQLite quick_check");
        }
        let mut result = RatchetAudit::default();
        {
            let mut stmt = self
                .db
                .prepare("SELECT message_id,peer_id,packet_json FROM ratchet_outbox")?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            for row in rows {
                let (id, peer, json) = row?;
                let packet: RatchetPacket =
                    serde_json::from_str(&json).context("cannot deserialize queued v2 message")?;
                packet.check()?;
                if packet.message_id != id || packet.to != peer {
                    bail!("outbox row identity disagrees with stored ciphertext metadata");
                }
                result.outbox_packets += 1;
            }
        }
        {
            let mut stmt = self
                .db
                .prepare("SELECT message_id,peer_id,packet_json FROM ratchet_inbox")?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            for row in rows {
                let (id, peer, json) = row?;
                let packet: RatchetPacket = serde_json::from_str(&json)
                    .context("cannot deserialize received v2 message")?;
                packet.check()?;
                if packet.message_id != id || packet.from != peer {
                    bail!("inbox row identity disagrees with stored ciphertext metadata");
                }
                result.inbox_packets += 1;
            }
        }
        {
            let mut stmt = self
                .db
                .prepare("SELECT pickle_json FROM ratchet_accounts")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            for row in rows {
                let _: AccountPickle =
                    serde_json::from_str(&row?).context("unreadable local Olm account pickle")?;
                result.accounts += 1;
            }
        }
        {
            let mut stmt = self
                .db
                .prepare("SELECT pickle_json FROM ratchet_sessions")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            for row in rows {
                let _ = session_from_json(&row?).context("unreadable local Olm session pickle")?;
                result.sessions += 1;
            }
        }
        {
            let mut stmt = self
                .db
                .prepare("SELECT session_id,pickle_json FROM ratchet_session_alternates")?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (expected_id, pickle) = row?;
                let session = session_from_json(&pickle)
                    .context("unreadable alternate Olm session pickle")?;
                if session.session_id() != expected_id {
                    bail!("alternate Olm session id disagrees with persisted pickle");
                }
                result.sessions += 1;
            }
        }
        {
            // The device's own advertised bundle shares this table; count only
            // REMOTE peers' cached bundles.
            let mut stmt = self.db.prepare(
                "SELECT bundle_json FROM ratchet_prekeys
                 WHERE peer_id NOT IN (SELECT owner_id FROM ratchet_accounts)",
            )?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            for row in rows {
                let json = row?;
                if is_legacy_bundle_json(&json) {
                    continue; // pre-v3 cache entry: replaced on next import
                }
                let _: SignedPrekeyBundle = serde_json::from_str(&json)
                    .context("unreadable cached public prekey bundle")?;
                result.cached_prekeys += 1;
            }
        }
        Ok(result)
    }

    pub fn init_account(&mut self, identity: &Identity) -> Result<()> {
        let owner = identity.contact_card()?.id;
        self.db.execute(
            "INSERT OR IGNORE INTO ratchet_accounts(owner_id,pickle_json) VALUES (?1,?2)",
            params![owner, serde_json::to_string(&Account::new().pickle())?],
        )?;
        Ok(())
    }

    /// Issue a NEW public bundle, retaining the older published private key
    /// inside the Olm account so offline initial messages can still arrive.
    /// Refuses key generation if it would evict any retained one-time key.
    /// Normal CLI exports should use `export_prekey_bundle` instead.
    pub fn create_prekey_bundle(
        &mut self,
        owner: &Identity,
        now_ms: u64,
    ) -> Result<SignedPrekeyBundle> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let bundle = issue_prekey_in_tx(&tx, owner, now_ms)?;
        tx.commit()?;
        Ok(bundle)
    }

    /// Atomically return the current signed bundle when it is still usable,
    /// or replenish with a new one when consumed / near expiry. Multiple CLI
    /// processes cannot race to create extra one-time keys.
    /// `force_rotate` is an explicit override for a lost/compromised public
    /// advertisement, NOT a revocation of a previously delivered key.
    pub fn export_prekey_bundle(
        &mut self,
        owner: &Identity,
        now_ms: u64,
        force_rotate: bool,
    ) -> Result<(SignedPrekeyBundle, bool)> {
        let id = owner.contact_card()?.id;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !force_rotate {
            let current: Option<(String, String, i64, i64)> = tx
                .query_row(
                    "SELECT p.bundle_json, s.one_time_public, s.issued_at_ms, s.likely_consumed
                 FROM ratchet_prekeys p JOIN ratchet_local_prekey_state s
                 ON p.peer_id=s.owner_id WHERE p.peer_id=?1",
                    params![id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            if let Some((json, public, issued, consumed)) = current {
                // A legacy (pre-v3) bundle fails to parse: rotate instead of erroring.
                let kem_row: bool = tx
                    .query_row(
                        "SELECT 1 FROM ratchet_kem_prekeys WHERE owner_id=?1 AND one_time_public=?2",
                        params![id, public],
                        |_| Ok(true),
                    )
                    .optional()?
                    .unwrap_or(false);
                let bundle = serde_json::from_str::<SignedPrekeyBundle>(&json).ok();
                if let (true, Some(bundle)) = (kem_row, bundle) {
                    let reusable = consumed == 0
                        && issued >= 0
                        && bundle.issued_at_ms == issued as u64
                        && bundle.one_time_public == public
                        && bundle.expires_at_ms > now_ms.saturating_add(PREKEY_REFRESH_WINDOW_MS)
                        && bundle.issued_at_ms <= now_ms.saturating_add(120_000);
                    if reusable {
                        bundle.verify(&owner.contact_card()?, now_ms)?;
                        tx.commit()?;
                        return Ok((bundle, false));
                    }
                }
            }
        }
        let bundle = issue_prekey_in_tx(&tx, owner, now_ms)?;
        tx.commit()?;
        Ok((bundle, true))
    }

    /// Offline, local diagnostic. This is not a remote prekey-availability
    /// oracle and it cannot revoke previously shared public bundles.
    pub fn local_prekey_status(&self, owner: &Identity, now_ms: u64) -> Result<LocalPrekeyStatus> {
        let id = owner.contact_card()?.id;
        let account_json: String = self
            .db
            .query_row(
                "SELECT pickle_json FROM ratchet_accounts WHERE owner_id=?1",
                params![id],
                |r| r.get(0),
            )
            .context("ratchet account not initialized; export a prekey first")?;
        let account = Account::from_pickle(serde_json::from_str::<AccountPickle>(&account_json)?);
        let current: Option<(String, i64)> = self
            .db
            .query_row(
                "SELECT p.bundle_json,s.likely_consumed FROM ratchet_prekeys p
             JOIN ratchet_local_prekey_state s ON p.peer_id=s.owner_id
             WHERE p.peer_id=?1 AND p.bundle_json IS NOT NULL",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (issued_at_ms, expires_at_ms, likely_consumed, suitable_for_export) = match current {
            Some((json, _)) if is_legacy_bundle_json(&json) => (None, None, true, false),
            Some((json, consumed)) => {
                let bundle: SignedPrekeyBundle = serde_json::from_str(&json)?;
                let has_kem: bool = self
                    .db
                    .query_row(
                        "SELECT 1 FROM ratchet_kem_prekeys WHERE owner_id=?1 AND one_time_public=?2",
                        params![id, bundle.one_time_public],
                        |_| Ok(true),
                    )
                    .optional()?
                    .unwrap_or(false);
                let ready = has_kem
                    && consumed == 0
                    && bundle.expires_at_ms > now_ms.saturating_add(PREKEY_REFRESH_WINDOW_MS)
                    && bundle.issued_at_ms <= now_ms.saturating_add(120_000)
                    && bundle.verify(&owner.contact_card()?, now_ms).is_ok();
                (
                    Some(bundle.issued_at_ms),
                    Some(bundle.expires_at_ms),
                    consumed != 0,
                    ready,
                )
            }
            None => (None, None, true, false),
        };
        Ok(LocalPrekeyStatus {
            issued_at_ms,
            expires_at_ms,
            likely_consumed,
            suitable_for_export,
            stored_one_time_keys: account.stored_one_time_key_count(),
            key_capacity: account.max_number_of_one_time_keys(),
        })
    }

    /// Import only a signed bundle from a previously pinned contact.
    /// Declines older key advertisements rather than rolling back to stale keys.
    pub fn import_prekey(
        &mut self,
        pinned: &ContactCard,
        bundle: &SignedPrekeyBundle,
        now_ms: u64,
    ) -> Result<()> {
        bundle.verify(pinned, now_ms)?;
        // MVP 1.6: reserve the SQLCipher writer BEFORE comparing the current
        // signed prekey and replacing it. A read-then-write across separate
        // transactions allowed two local import processes to race, causing a
        // rollback to an older (but otherwise valid) peer prekey.
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prior: Option<String> = tx
            .query_row(
                "SELECT bundle_json FROM ratchet_prekeys WHERE peer_id=?1",
                params![pinned.id],
                |r| r.get(0),
            )
            .optional()?;
        // A legacy (pre-v3) cached bundle is simply replaced.
        let prior = prior.filter(|json| !is_legacy_bundle_json(json));
        if let Some(json) = prior {
            let previous: SignedPrekeyBundle = serde_json::from_str(&json)?;
            if previous.issued_at_ms > bundle.issued_at_ms {
                bail!("refusing an older signed prekey bundle");
            }
            if previous.issued_at_ms == bundle.issued_at_ms {
                // Equal timestamp is idempotent ONLY for the very same signed
                // bundle; even a signed replacement needs a newer issued_at_ms.
                if previous.pinned_identity_signature != bundle.pinned_identity_signature
                    || previous.olm_identity_public != bundle.olm_identity_public
                    || previous.one_time_public != bundle.one_time_public
                    || previous.kem_public != bundle.kem_public
                    || previous.expires_at_ms != bundle.expires_at_ms
                {
                    bail!("different signed prekey advertised at same timestamp");
                }
                tx.commit()?;
                return Ok(());
            }
        }
        tx.execute(
            "INSERT INTO ratchet_prekeys(peer_id,bundle_json,issued_at_ms) VALUES (?1,?2,?3)
             ON CONFLICT(peer_id) DO UPDATE SET bundle_json=excluded.bundle_json,
             issued_at_ms=excluded.issued_at_ms",
            params![
                pinned.id,
                serde_json::to_string(bundle)?,
                i64::try_from(bundle.issued_at_ms)?
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Determine if direct peer-to-peer prekey synchronization is needed.
    /// Rejects corrupt or substituted cached bundles rather than treating them
    /// as a cache miss and silently replacing trusted state. Only a previously
    /// pinned contact can be checked by the caller.
    pub fn remote_prekey_freshness(
        &self,
        pinned: &ContactCard,
        now_ms: u64,
    ) -> Result<RemotePrekeyFreshness> {
        let encoded: Option<String> = self
            .db
            .query_row(
                "SELECT bundle_json FROM ratchet_prekeys WHERE peer_id=?1",
                params![pinned.id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(encoded) = encoded else {
            return Ok(RemotePrekeyFreshness::Missing);
        };
        if is_legacy_bundle_json(&encoded) {
            return Ok(RemotePrekeyFreshness::Missing);
        }
        let bundle: SignedPrekeyBundle = serde_json::from_str(&encoded)
            .context("malformed cached signed prekey: refuse automatic replacement")?;
        if bundle.issued_at_ms > now_ms.saturating_add(120_000) {
            bail!("cached prekey is issued in the future; check local time");
        }
        // Verify its signature, identity, version and lifetime at issuance.
        // This distinguishes genuine expiry from a tampered cache entry.
        bundle
            .verify(pinned, bundle.issued_at_ms)
            .context("invalid cached signed prekey: refuse automatic replacement")?;
        Ok(if bundle.expires_at_ms <= now_ms {
            RemotePrekeyFreshness::Expired
        } else if bundle.expires_at_ms <= now_ms.saturating_add(PREKEY_REFRESH_WINDOW_MS) {
            RemotePrekeyFreshness::ExpiringSoon
        } else {
            RemotePrekeyFreshness::Fresh
        })
    }

    /// A primary outbound session permits ongoing offline encryption even if
    /// the old public prekey advertisement has since expired. This never
    /// permits creating a NEW session from an expired prekey.
    pub fn has_primary_session(&self, owner: &Identity, pinned: &ContactCard) -> Result<bool> {
        let owner_id = owner.contact_card()?.id;
        let text: Option<String> = self
            .db
            .query_row(
                "SELECT pickle_json FROM ratchet_sessions WHERE owner_id=?1 AND peer_id=?2",
                params![owner_id, pinned.id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(text) = text {
            session_from_json(&text).context("corrupt local outbound Olm session")?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn cached_prekey(&self, pinned: &ContactCard, now_ms: u64) -> Result<SignedPrekeyBundle> {
        let encoded: String = self
            .db
            .query_row(
                "SELECT bundle_json FROM ratchet_prekeys WHERE peer_id=?1",
                params![pinned.id],
                |r| r.get(0),
            )
            .context("missing peer prekey: import a verified signed prekey bundle")?;
        let bundle: SignedPrekeyBundle = serde_json::from_str(&encoded)?;
        bundle.verify(pinned, now_ms)?;
        Ok(bundle)
    }

    /// Verify signature and pinned identity without checking expiry. This is
    /// allowed ONLY for packets in an already-established local Olm session;
    /// a brand-new session still requires an unexpired prekey.
    pub fn cached_signed_prekey(&self, pinned: &ContactCard) -> Result<SignedPrekeyBundle> {
        let encoded: String = self
            .db
            .query_row(
                "SELECT bundle_json FROM ratchet_prekeys WHERE peer_id=?1",
                params![pinned.id],
                |r| r.get(0),
            )
            .context("missing signed prekey; exchange and import a peer bundle")?;
        let bundle: SignedPrekeyBundle = serde_json::from_str(&encoded)?;
        bundle.verify(pinned, bundle.issued_at_ms)?;
        Ok(bundle)
    }

    /// Queue one v2 packet using a previously imported, authenticated bundle.
    /// The local account must already have published its own prekey bundle.
    pub fn queue_with_cached_prekey(
        &mut self,
        sender: &Identity,
        pinned_recipient: &ContactCard,
        plaintext: &str,
        now_ms: u64,
    ) -> Result<RatchetPacket> {
        self.queue_with_cached_prekey_timed(sender, pinned_recipient, plaintext, now_ms)
            .map(|(packet, _)| packet)
    }

    /// Opt-in timings; creates a REAL queued message and advances the sender
    /// ratchet once, inside the same SQLCipher transaction as the ciphertext.
    pub fn queue_with_cached_prekey_timed(
        &mut self,
        sender: &Identity,
        pinned_recipient: &ContactCard,
        plaintext: &str,
        now_ms: u64,
    ) -> Result<(RatchetPacket, QueueTiming)> {
        let own = sender.contact_card()?;
        self.cached_signed_prekey(&own)?;
        let recipient_bundle = self.cached_signed_prekey(pinned_recipient)?;
        self.queue_outgoing_timed(
            sender,
            pinned_recipient,
            &recipient_bundle,
            plaintext,
            now_ms,
        )
    }

    /// Encrypt ONCE and persist both advanced ratchet state and ciphertext in
    /// the same transaction. If the process crashes before commit, neither is
    /// visible. Never re-encrypt a queued packet during retransmission.
    pub fn queue_outgoing(
        &mut self,
        sender: &Identity,
        pinned_recipient: &ContactCard,
        recipient_bundle: &SignedPrekeyBundle,
        plaintext: &str,
        now_ms: u64,
    ) -> Result<RatchetPacket> {
        self.queue_outgoing_timed(
            sender,
            pinned_recipient,
            recipient_bundle,
            plaintext,
            now_ms,
        )
        .map(|(packet, _)| packet)
    }

    /// Same atomic operation as `queue_outgoing`, with opt-in phase timings.
    /// The preparation span includes profile checks, SQLCipher transaction
    /// acquisition, reading the old ratchet and any first-session bootstrap.
    /// Timings never include or export keys, peer IDs, ciphertext, or plaintext.
    pub fn queue_outgoing_timed(
        &mut self,
        sender: &Identity,
        pinned_recipient: &ContactCard,
        recipient_bundle: &SignedPrekeyBundle,
        plaintext: &str,
        now_ms: u64,
    ) -> Result<(RatchetPacket, QueueTiming)> {
        let started = Instant::now();
        if plaintext.is_empty() || plaintext.len() > MAX_RATCHET_PLAINTEXT {
            bail!("message must be 1..=2048 UTF-8 bytes");
        }
        let from = sender.contact_card()?.id;
        let to = pinned_recipient.id.clone();
        if from == to {
            bail!("self-message not supported in lab");
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT pickle_json FROM ratchet_sessions WHERE owner_id=?1 AND peer_id=?2",
                params![from, to],
                |r| r.get(0),
            )
            .optional()?;
        let mut new_kem_ct: Option<String> = None;
        let mut session = match existing {
            Some(text) => {
                recipient_bundle.verify(pinned_recipient, recipient_bundle.issued_at_ms)?;
                session_from_json(&text)?
            }
            None => {
                recipient_bundle.verify(pinned_recipient, now_ms)?;
                let (ek_raw, ek) = ek_from_hex(&recipient_bundle.kem_public)?;
                let (ct, ss) = encapsulate(&ek, *random32());
                let ss = Zeroizing::new(ss);
                let pq = kem_pq_secret(&ss, &ek_raw, ct.as_slice())?;
                new_kem_ct = Some(hex::encode(ct.as_slice()));
                load_account(&tx, &from)?.create_outbound_session_pq(
                    SessionConfig::version_1(),
                    recipient_bundle.identity_key()?,
                    recipient_bundle.one_time_key()?,
                    &pq,
                )?
            }
        };
        // Coarse send time (one minute) limits fine-grained timing metadata;
        // ordering relies on queue rowids and message ids, never this field.
        let sent_at_ms = coarse_timestamp_ms(now_ms);
        let inner = InnerMessage {
            domain: "AETHER_RATCHET_MESSAGE_V2".to_owned(),
            message_id: Uuid::new_v4().to_string(),
            from: from.clone(),
            to: to.clone(),
            sent_at_ms,
            text: plaintext.into(),
        };
        let encoded_inner = serde_json::to_vec(&inner)?;
        let prepared_at = Instant::now();
        let olm_message = session.encrypt(encoded_inner)?;
        let encrypted_at = Instant::now();
        // Every PreKey message of this session (also retries/requeues) carries the KEM ciphertext.
        let kem_ciphertext = if matches!(olm_message, OlmMessage::PreKey(_)) {
            let sid = session.session_id();
            if let Some(ct) = &new_kem_ct {
                tx.execute(
                    "INSERT OR REPLACE INTO ratchet_session_kem(owner_id,session_id,kem_ciphertext)
                     VALUES (?1,?2,?3)",
                    params![from, sid, ct],
                )?;
                Some(ct.clone())
            } else {
                Some(
                    tx.query_row(
                        "SELECT kem_ciphertext FROM ratchet_session_kem WHERE owner_id=?1 AND session_id=?2",
                        params![from, sid],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()?
                    .context("pre-key session has no stored KEM ciphertext (pre-v3 session)")?,
                )
            }
        } else {
            None
        };
        let packet = RatchetPacket {
            version: RATCHET_VERSION,
            message_id: inner.message_id,
            from: from.clone(),
            to: to.clone(),
            sent_at_ms,
            olm_message,
            kem_ciphertext,
        };
        packet.check()?;
        let commit_started = Instant::now();
        save_session(&tx, &from, &to, &session)?;
        tx.execute(
            "INSERT INTO ratchet_outbox(message_id,peer_id,packet_json,created_at_ms) VALUES (?1,?2,?3,?4)",
            params![
                packet.message_id,
                to,
                serde_json::to_string(&packet)?,
                wall_clock_ms()?
            ],
        )?;
        tx.commit()?;
        let finished = Instant::now();
        Ok((
            packet,
            QueueTiming {
                schema: "aether.bench.queue.v1",
                metric: "olm_encrypt_and_local_sqlcipher_queue",
                preparation_us: as_microseconds(prepared_at.duration_since(started)),
                olm_encrypt_us: as_microseconds(encrypted_at.duration_since(prepared_at)),
                local_commit_us: as_microseconds(finished.duration_since(commit_started)),
                total_us: as_microseconds(finished.duration_since(started)),
            },
        ))
    }

    /// Repeated receipt/lost-ACK deliveries are idempotent and do not advance
    /// the ratchet. The *pinned* sender bundle is verified, never TOFU.
    pub fn accept_incoming(
        &mut self,
        recipient: &Identity,
        pinned_sender: &ContactCard,
        sender_bundle: &SignedPrekeyBundle,
        packet: &RatchetPacket,
        now_ms: u64,
    ) -> Result<(String, bool)> {
        packet.check()?;
        let recipient_id = recipient.contact_card()?.id;
        if packet.from != pinned_sender.id || packet.to != recipient_id {
            bail!("unexpected ratchet sender or recipient");
        }
        let serialized = serde_json::to_string(packet)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let previous: Option<(String, String)> = tx
            .query_row(
                "SELECT packet_json,plaintext FROM ratchet_inbox WHERE message_id=?1",
                params![packet.message_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((old_packet, old_plaintext)) = previous {
            if old_packet != serialized {
                bail!("altered duplicate ratchet packet");
            }
            return Ok((old_plaintext, false));
        }
        let existing: Option<String> = tx
            .query_row(
                "SELECT pickle_json FROM ratchet_sessions WHERE owner_id=?1 AND peer_id=?2",
                params![recipient_id, packet.from],
                |r| r.get(0),
            )
            .optional()?;
        // A peer can independently initiate another Olm session while this
        // device has a locally queued outbound session. Never overwrite that
        // session: its in-flight ciphertext must remain decryptable. Instead,
        // try the primary and each bounded alternate; commit only the successful
        // session advance. New, authenticated PreKey messages establish an
        // additional session if all saved sessions fail to decrypt them.
        let mut matched_primary = false;
        let mut matched_alternate: Option<String> = None;
        let mut decrypted: Option<(Session, Vec<u8>)> = None;
        if let Some(ref json) = existing {
            sender_bundle.verify(pinned_sender, sender_bundle.issued_at_ms)?;
            let mut candidate = session_from_json(json)?;
            if let Ok(bytes) = candidate.decrypt(&packet.olm_message) {
                matched_primary = true;
                decrypted = Some((candidate, bytes));
            }
        }
        if decrypted.is_none() {
            let mut stmt = tx.prepare(
                "SELECT session_id,pickle_json FROM ratchet_session_alternates
                 WHERE owner_id=?1 AND peer_id=?2 ORDER BY session_id LIMIT ?3",
            )?;
            let rows = stmt.query_map(
                params![recipient_id, packet.from, MAX_SESSIONS_PER_PEER as i64],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )?;
            for row in rows {
                let (sid, json) = row?;
                let mut candidate = session_from_json(&json)?;
                if let Ok(bytes) = candidate.decrypt(&packet.olm_message) {
                    matched_alternate = Some(sid);
                    decrypted = Some((candidate, bytes));
                    break;
                }
            }
        }
        let (session, bytes) = if let Some(matched) = decrypted {
            matched
        } else {
            // No existing session could decrypt the packet. Only a signed
            // pinned prekey, an unexpired advertisement, and a true pre-key
            // message may create an independent inbound session.
            sender_bundle.verify(pinned_sender, now_ms)?;
            let OlmMessage::PreKey(prekey) = &packet.olm_message else {
                bail!("ratchet ciphertext did not match any existing session");
            };
            let alternates: i64 = tx.query_row(
                "SELECT COUNT(*) FROM ratchet_session_alternates
                 WHERE owner_id=?1 AND peer_id=?2",
                params![recipient_id, packet.from],
                |r| r.get(0),
            )?;
            if alternates as usize + usize::from(existing.is_some()) >= MAX_SESSIONS_PER_PEER {
                bail!("per-contact Olm session capacity exhausted; no state discarded");
            }
            let otk_hex = hex::encode(prekey.one_time_key().to_bytes());
            let kem_row: Option<(String, Vec<u8>)> = tx
                .query_row(
                    "SELECT kem_public,kem_secret FROM ratchet_kem_prekeys
                     WHERE owner_id=?1 AND one_time_public=?2",
                    params![recipient_id, otk_hex],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((kem_public_hex, kem_secret)) = kem_row else {
                bail!("no ML-KEM prekey for this one-time key; rejecting pre-key message");
            };
            let kem_secret = Zeroizing::new(kem_secret);
            let (ek_raw, _) = ek_from_hex(&kem_public_hex)?;
            let sk_raw: [u8; KEM_SECRET_BYTES] = kem_secret[..]
                .try_into()
                .map_err(|_| anyhow!("stored ML-KEM secret has wrong size"))?;
            let ct_raw = ct_from_hex(
                packet
                    .kem_ciphertext
                    .as_deref()
                    .context("pre-key message without kem_ciphertext")?,
            )?;
            // ML-KEM decapsulation never fails on a bad ciphertext (implicit rejection):
            // a tampered ct yields a wrong secret and the session fails to decrypt below.
            let ss = Zeroizing::new(decapsulate(
                &MlKem768PrivateKey::from(sk_raw),
                &MlKem768Ciphertext::from(ct_raw),
            ));
            let pq = kem_pq_secret(&ss, &ek_raw, &ct_raw)?;
            let mut account = load_account(&tx, &recipient_id)?;
            let key_count_before = account.stored_one_time_key_count();
            let result = account.create_inbound_session_pq(
                SessionConfig::version_1(),
                sender_bundle.identity_key()?,
                prekey,
                &pq,
            )?;
            // Same transaction as the account/session save below: a failure
            // anywhere earlier rolls back and the KEM prekey survives.
            tx.execute(
                "DELETE FROM ratchet_kem_prekeys WHERE owner_id=?1 AND one_time_public=?2",
                params![recipient_id, otk_hex],
            )?;
            if account.stored_one_time_key_count() < key_count_before {
                tx.execute(
                    "UPDATE ratchet_local_prekey_state SET likely_consumed=1 WHERE owner_id=?1",
                    params![recipient_id],
                )?;
            }
            save_account(&tx, &recipient_id, &account)?;
            if existing.is_some() {
                matched_alternate = Some(result.session.session_id());
            } else {
                matched_primary = true;
            }
            (result.session, result.plaintext)
        };
        let text = packet.authenticate_inner(&bytes)?;
        if matched_primary {
            save_session(&tx, &recipient_id, &packet.from, &session)?;
        } else if let Some(sid) = matched_alternate {
            tx.execute(
                "INSERT INTO ratchet_session_alternates(owner_id,peer_id,session_id,pickle_json)
                 VALUES (?1,?2,?3,?4)
                 ON CONFLICT(owner_id,peer_id,session_id) DO UPDATE SET
                    pickle_json=excluded.pickle_json",
                params![
                    recipient_id,
                    packet.from,
                    sid,
                    serde_json::to_string(&session.pickle())?
                ],
            )?;
        } else {
            bail!("internal error: decrypted message without recorded Olm session");
        }
        tx.execute(
            "INSERT INTO ratchet_inbox(message_id,peer_id,packet_json,plaintext,created_at_ms) VALUES (?1,?2,?3,?4,?5)",
            params![
                packet.message_id,
                packet.from,
                serialized,
                text,
                wall_clock_ms()?
            ],
        )?;
        tx.commit()?;
        Ok((text, true))
    }

    /// Delete received v2 plaintext and DELIVERED v2 ciphertext stored before
    /// `cutoff_ms`. Queued (undelivered) packets and all Olm account/session
    /// state are never touched. Rows of unknown age (0) are stamped "now" and
    /// kept. Returns the number of rows deleted.
    pub fn purge_older_than(&self, cutoff_ms: u64) -> Result<u64> {
        let tx = self.db.unchecked_transaction()?;
        for table in ["ratchet_inbox", "ratchet_outbox"] {
            tx.execute(
                &format!("UPDATE {table} SET created_at_ms=?1 WHERE created_at_ms=0"),
                params![wall_clock_ms()?],
            )?;
        }
        let cutoff = i64::try_from(cutoff_ms)?;
        let mut deleted = tx.execute(
            "DELETE FROM ratchet_inbox WHERE created_at_ms<?1",
            params![cutoff],
        )?;
        deleted += tx.execute(
            "DELETE FROM ratchet_outbox WHERE status='delivered' AND created_at_ms<?1",
            params![cutoff],
        )?;
        tx.commit()?;
        Ok(deleted as u64)
    }

    pub fn queued_packet(&self, message_id: &str) -> Result<RatchetPacket> {
        let encoded: String = self.db.query_row(
            "SELECT packet_json FROM ratchet_outbox WHERE message_id=?1 AND status='queued'",
            params![message_id],
            |r| r.get(0),
        )?;
        let packet: RatchetPacket = serde_json::from_str(&encoded)?;
        packet.check()?;
        Ok(packet)
    }

    /// Only return packets previously committed to the local encrypted outbox.
    pub fn pending_packets(&self, to: &str, limit: usize) -> Result<Vec<RatchetPacket>> {
        let mut statement = self.db.prepare(
            "SELECT packet_json FROM ratchet_outbox WHERE peer_id=?1 AND status='queued'
             ORDER BY rowid LIMIT ?2",
        )?;
        let rows =
            statement.query_map(params![to, limit.min(32) as i64], |r| r.get::<_, String>(0))?;
        let mut packets = Vec::new();
        for row in rows {
            let packet: RatchetPacket = serde_json::from_str(&row?)?;
            packet.check()?;
            packets.push(packet);
        }
        Ok(packets)
    }

    /// Atomically reserve *one peer* for a bounded outbound operation across
    /// multiple local Aether processes. The encrypted SQLCipher database is the
    /// only coordinator; no relay, hosted lock service or account provider.
    ///
    /// The token is a unique UUID controlled by the caller. Expired leases may
    /// be stolen after a crashed process; stale owners cannot release the new
    /// owner's lease. A delivery attempt must have a shorter hard deadline.
    pub fn try_acquire_peer_lease(&self, peer_id: &str, token: &str, now_ms: u64) -> Result<bool> {
        if peer_id.is_empty() || Uuid::parse_str(token).is_err() {
            bail!("invalid peer or ratchet delivery lease token");
        }
        let expires_at_ms = now_ms
            .checked_add(PEER_DELIVERY_LEASE_MS)
            .context("lease timestamp overflow")?;
        if expires_at_ms > i64::MAX as u64 {
            bail!("lease timestamp out of range");
        }
        let changed = self.db.execute(
            "INSERT INTO ratchet_peer_leases (peer_id,lease_token,expires_at_ms)
             VALUES (?1,?2,?3)
             ON CONFLICT(peer_id) DO UPDATE SET
                 lease_token=excluded.lease_token,
                 expires_at_ms=excluded.expires_at_ms
             WHERE ratchet_peer_leases.expires_at_ms <= ?4",
            params![
                peer_id,
                token,
                expires_at_ms as i64,
                now_ms.min(i64::MAX as u64) as i64
            ],
        )?;
        Ok(changed == 1)
    }

    /// Only the owning token may release. A stale process must not unlock the
    /// currently active sender after crash recovery/lease expiration.
    pub fn release_peer_lease(&self, peer_id: &str, token: &str) -> Result<bool> {
        Ok(self.db.execute(
            "DELETE FROM ratchet_peer_leases WHERE peer_id=?1 AND lease_token=?2",
            params![peer_id, token],
        )? == 1)
    }

    /// Re-read the *current* oldest queued message after acquiring a peer
    /// lease; a stale in-memory snapshot must never bypass queue ordering.
    pub fn due_head_for(&self, peer_id: &str, now_ms: u64) -> Result<Option<RatchetPacket>> {
        let encoded: Option<String> = self
            .db
            .query_row(
                "SELECT packet_json FROM ratchet_outbox
             WHERE peer_id=?1 AND status='queued' AND next_attempt_ms <= ?2
               AND NOT EXISTS (
                   SELECT 1 FROM ratchet_outbox AS older
                   WHERE older.peer_id=?1 AND older.status='queued'
                     AND older.rowid < ratchet_outbox.rowid
               )
             ORDER BY rowid LIMIT 1",
                params![peer_id, now_ms.min(i64::MAX as u64) as i64],
                |row| row.get(0),
            )
            .optional()?;
        encoded
            .map(|json| {
                let packet: RatchetPacket = serde_json::from_str(&json)?;
                packet.check()?;
                Ok(packet)
            })
            .transpose()
    }

    /// The oldest queued v2 packet per recipient is the only eligible packet.
    /// Head-of-line scheduling intentionally prevents a later ratchet message
    /// overtaking an earlier one after transient network failure. A different
    /// recipient can still make progress independently. Never decrypts or
    /// re-encrypts ciphertext to construct a delivery attempt.
    pub fn due_packets(&self, now_ms: u64, limit: usize) -> Result<Vec<RatchetPacket>> {
        let mut stmt = self.db.prepare(
            "SELECT ro.packet_json FROM ratchet_outbox AS ro
             WHERE ro.status='queued' AND ro.next_attempt_ms <= ?1
             AND NOT EXISTS (
                 SELECT 1 FROM ratchet_outbox AS older
                 WHERE older.peer_id=ro.peer_id AND older.status='queued'
                   AND older.rowid < ro.rowid
             )
             ORDER BY ro.next_attempt_ms ASC, ro.rowid ASC LIMIT ?2",
        )?;
        let rows = stmt.query_map(
            params![now_ms.min(i64::MAX as u64) as i64, limit.min(16) as i64],
            |r| r.get::<_, String>(0),
        )?;
        let mut packets = Vec::new();
        for row in rows {
            let packet: RatchetPacket = serde_json::from_str(&row?)?;
            packet.check()?;
            packets.push(packet);
        }
        Ok(packets)
    }

    /// Record a failed network attempt in the local encrypted database.
    /// Failure never modifies packet_json or Olm state. Retries are bounded,
    /// exponentially backed off, and jittered per message ID.
    pub fn defer_packet(&mut self, message_id: &str, now_ms: u64) -> Result<Option<u64>> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old: Option<i64> = tx
            .query_row(
                "SELECT attempt_count FROM ratchet_outbox
             WHERE message_id=?1 AND status='queued'",
                params![message_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(old) = old else {
            return Ok(None);
        };
        let attempts = old.saturating_add(1).min(30);
        let next = now_ms.saturating_add(retry_delay_ms(attempts as u32, message_id));
        tx.execute(
            "UPDATE ratchet_outbox SET attempt_count=?2, next_attempt_ms=?3
             WHERE message_id=?1 AND status='queued'",
            params![message_id, attempts, next.min(i64::MAX as u64) as i64],
        )?;
        tx.commit()?;
        Ok(Some(next))
    }

    /// When a newly verified direct route appears, retry immediately. A
    /// duplicate discovery beacon MUST NOT call this method: otherwise an
    /// attacker could defeat retry backoff simply by replaying announcements.
    pub fn wake_peer(&self, peer_id: &str, now_ms: u64) -> Result<usize> {
        let changed = self.db.execute(
            "UPDATE ratchet_outbox SET next_attempt_ms=?2
             WHERE peer_id=?1 AND status='queued' AND next_attempt_ms>?2",
            params![peer_id, now_ms.min(i64::MAX as u64) as i64],
        )?;
        Ok(changed)
    }

    /// Returns the stored ciphertext bytes used for retry. Useful for
    /// assertions that the ratchet state never advances on network failure.
    pub fn retry_metadata(&self, message_id: &str) -> Result<Option<(u32, u64)>> {
        self.db
            .query_row(
                "SELECT attempt_count,next_attempt_ms FROM ratchet_outbox WHERE message_id=?1",
                params![message_id],
                |r| Ok((r.get::<_, u32>(0)?, r.get::<_, i64>(1)? as u64)),
            )
            .optional()
            .map_err(Into::into)
    }

    /// Signed acknowledgements are verified against the pinned recipient and
    /// immutable packet bytes BEFORE changing any delivery state.
    pub fn accept_delivery_receipt(
        &mut self,
        message_id: &str,
        recipient: &ContactCard,
        receipt: &RatchetReceipt,
    ) -> Result<()> {
        // Multiple local processes may receive the same valid signed ACK.
        // Verify against the persisted ciphertext even if another process
        // already committed 'delivered', then update only a queued row.
        let encoded: String = self.db.query_row(
            "SELECT packet_json FROM ratchet_outbox WHERE message_id=?1",
            params![message_id],
            |r| r.get(0),
        )?;
        let packet: RatchetPacket = serde_json::from_str(&encoded)?;
        packet.check()?;
        verify_ratchet_receipt(
            receipt,
            &packet.message_id,
            &packet.from,
            recipient,
            &packet.sha256()?,
        )?;
        self.db.execute(
            "UPDATE ratchet_outbox SET status='delivered'
             WHERE message_id=?1 AND peer_id=?2 AND status='queued'",
            params![message_id, recipient.id],
        )?;
        Ok(())
    }

    /// Local display only; plaintext never leaves the encrypted SQLCipher DB.
    pub fn inbox_messages(&self) -> Result<Vec<(String, String, String)>> {
        let mut stmt = self
            .db
            .prepare("SELECT message_id,peer_id,plaintext FROM ratchet_inbox ORDER BY rowid")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    /// Read no more than 100 recent plaintext entries after explicitly unlocking
    /// this DEVICE's SQLCipher database. Never called from the network layer.
    /// Query limits are enforced before allocating the result vector, rather
    /// than reading the entire message history into a webview process.
    pub fn recent_inbox_messages(
        &self,
        requested_limit: u32,
    ) -> Result<Vec<(String, String, String)>> {
        let bounded = requested_limit.clamp(1, 100);
        let mut stmt = self.db.prepare(
            "SELECT message_id,peer_id,plaintext FROM ratchet_inbox \
             ORDER BY rowid DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![bounded], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    /// Bounded sender-side delivery metadata. No plaintext is exposed from the
    /// ratchet outbox: it contains only persisted ciphertext and its status.
    /// A desktop app may label outgoing messages without decrypting/re-ratcheting.
    pub fn recent_outbox_status(
        &self,
        requested_limit: u32,
    ) -> Result<Vec<(String, String, String)>> {
        let bounded = requested_limit.clamp(1, 100);
        let mut stmt = self.db.prepare(
            "SELECT message_id,peer_id,status FROM ratchet_outbox \
             ORDER BY rowid DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![bounded], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    /// MVP 2.6: bounded, authenticated packet timestamps for a single desktop
    /// conversation timeline. The time belongs to the SENDER, not a trusted
    /// receipt or server clock. No new plaintext or timestamps are persisted.
    pub fn recent_inbox_timeline(
        &self,
        requested_limit: u32,
    ) -> Result<Vec<(String, String, String, u64)>> {
        let bounded = requested_limit.clamp(1, 100);
        let mut stmt = self.db.prepare(
            "SELECT message_id,peer_id,plaintext,packet_json FROM ratchet_inbox \
             ORDER BY rowid DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![bounded], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        let mut timeline = Vec::new();
        for row in rows {
            let (message_id, peer_id, plaintext, json) = row?;
            if json.len() > MAX_RATCHET_PACKET_JSON {
                bail!("oversized stored packet");
            }
            let packet: RatchetPacket = serde_json::from_str(&json)?;
            packet.check()?;
            if packet.message_id != message_id || packet.from != peer_id {
                bail!("stored inbox packet metadata disagrees with row");
            }
            timeline.push((message_id, peer_id, plaintext, packet.sent_at_ms));
        }
        Ok(timeline)
    }

    /// Outgoing previews never decrypt the sent text. The stored ciphertext
    /// header contains the original send timestamp; retry does not change it.
    pub fn recent_outbox_timeline(
        &self,
        requested_limit: u32,
    ) -> Result<Vec<(String, String, String, u64)>> {
        let bounded = requested_limit.clamp(1, 100);
        let mut stmt = self.db.prepare(
            "SELECT message_id,peer_id,status,packet_json FROM ratchet_outbox \
             ORDER BY rowid DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![bounded], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        let mut timeline = Vec::new();
        for row in rows {
            let (message_id, peer_id, status, json) = row?;
            if json.len() > MAX_RATCHET_PACKET_JSON {
                bail!("oversized stored packet");
            }
            let packet: RatchetPacket = serde_json::from_str(&json)?;
            packet.check()?;
            if packet.message_id != message_id || packet.to != peer_id {
                bail!("stored outbox packet metadata disagrees with row");
            }
            if status != "queued" && status != "delivered" {
                bail!("invalid stored delivery status");
            }
            timeline.push((message_id, peer_id, status, packet.sent_at_ms));
        }
        Ok(timeline)
    }

    pub fn counts(&self) -> Result<(i64, i64, i64)> {
        let queued = self.db.query_row(
            "SELECT COUNT(*) FROM ratchet_outbox WHERE status='queued'",
            [],
            |r| r.get(0),
        )?;
        let delivered = self.db.query_row(
            "SELECT COUNT(*) FROM ratchet_outbox WHERE status='delivered'",
            [],
            |r| r.get(0),
        )?;
        Ok((queued, delivered, self.inbox_count()?))
    }

    /// A higher layer MUST verify a signed recipient receipt before calling.
    /// This lab API deliberately has no unauthenticated mark-delivered method.
    pub fn inbox_count(&self) -> Result<i64> {
        Ok(self
            .db
            .query_row("SELECT COUNT(*) FROM ratchet_inbox", [], |r| r.get(0))?)
    }
}

/// One-time-key issuance and its public bundle commit must be atomic.
/// The account can evict *oldest* keys when it is full; refusing new keys is
/// necessary for in-flight offline pre-key messages to remain decryptable.
fn issue_prekey_in_tx(
    tx: &Transaction<'_>,
    owner: &Identity,
    now_ms: u64,
) -> Result<SignedPrekeyBundle> {
    let id = owner.contact_card()?.id;
    let expires_at_ms = now_ms
        .checked_add(BUNDLE_LIFETIME_MS)
        .context("timestamp overflow")?;
    let mut account = load_account(tx, &id)?;
    if account.stored_one_time_key_count() >= account.max_number_of_one_time_keys() {
        bail!("Olm one-time-key store is full; refusing to evict keys that may be in flight");
    }
    let before: std::collections::HashSet<_> = account.one_time_keys().values().copied().collect();
    account.generate_one_time_keys(1);
    let one_time = account
        .one_time_keys()
        .values()
        .copied()
        .find(|key| !before.contains(key))
        .context("Olm failed to generate a fresh one-time key")?;
    let identity_public = account.curve25519_key();
    let mut seed = Zeroizing::new([0u8; 64]);
    OsRng.fill_bytes(&mut seed[..]);
    let kem = generate_key_pair(*seed);
    let kem_public = kem.public_key().as_slice().to_vec();
    let bundle = SignedPrekeyBundle {
        version: RATCHET_VERSION,
        peer_id: id.clone(),
        olm_identity_public: hex::encode(identity_public.to_bytes()),
        one_time_public: hex::encode(one_time.to_bytes()),
        kem_public: hex::encode(&kem_public),
        issued_at_ms: now_ms,
        expires_at_ms,
        pinned_identity_signature: owner.sign_olm_prekey_v3(
            &identity_public.to_bytes(),
            &one_time.to_bytes(),
            &kem_public,
            now_ms,
            expires_at_ms,
        )?,
    };
    tx.execute(
        "INSERT INTO ratchet_kem_prekeys(owner_id,one_time_public,kem_public,kem_secret,created_at_ms)
         VALUES (?1,?2,?3,?4,?5)",
        params![
            id,
            bundle.one_time_public,
            bundle.kem_public,
            kem.private_key().as_slice(),
            i64::try_from(now_ms)?
        ],
    )?;
    account.mark_keys_as_published();
    save_account(tx, &id, &account)?;
    tx.execute(
        "INSERT INTO ratchet_prekeys(peer_id,bundle_json,issued_at_ms) VALUES (?1,?2,?3)
         ON CONFLICT(peer_id) DO UPDATE SET bundle_json=excluded.bundle_json,
         issued_at_ms=excluded.issued_at_ms",
        params![id, serde_json::to_string(&bundle)?, i64::try_from(now_ms)?],
    )?;
    tx.execute(
        "INSERT INTO ratchet_local_prekey_state
             (owner_id,one_time_public,issued_at_ms,likely_consumed)
         VALUES (?1,?2,?3,0)
         ON CONFLICT(owner_id) DO UPDATE SET
           one_time_public=excluded.one_time_public,
           issued_at_ms=excluded.issued_at_ms, likely_consumed=0",
        params![id, bundle.one_time_public, i64::try_from(now_ms)?],
    )?;
    Ok(bundle)
}

/// Local wall-clock milliseconds, used only for retention bookkeeping.
fn wall_clock_ms() -> Result<i64> {
    Ok(i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis(),
    )?)
}

fn load_account(tx: &Transaction<'_>, id: &str) -> Result<Account> {
    let text: String = tx
        .query_row(
            "SELECT pickle_json FROM ratchet_accounts WHERE owner_id=?1",
            params![id],
            |r| r.get(0),
        )
        .context("ratchet account not initialized")?;
    Ok(Account::from_pickle(serde_json::from_str::<AccountPickle>(
        &text,
    )?))
}
fn save_account(tx: &Transaction<'_>, id: &str, account: &Account) -> Result<()> {
    tx.execute(
        "INSERT INTO ratchet_accounts(owner_id,pickle_json) VALUES (?1,?2)
         ON CONFLICT(owner_id) DO UPDATE SET pickle_json=excluded.pickle_json",
        params![id, serde_json::to_string(&account.pickle())?],
    )?;
    Ok(())
}
fn session_from_json(text: &str) -> Result<Session> {
    Ok(Session::from_pickle(serde_json::from_str::<SessionPickle>(
        text,
    )?))
}
fn save_session(tx: &Transaction<'_>, owner: &str, peer: &str, session: &Session) -> Result<()> {
    tx.execute(
        "INSERT INTO ratchet_sessions(owner_id,peer_id,pickle_json) VALUES (?1,?2,?3)
         ON CONFLICT(owner_id,peer_id) DO UPDATE SET pickle_json=excluded.pickle_json",
        params![owner, peer, serde_json::to_string(&session.pickle())?],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pickles written by vodozemac 0.10.0 (generated with that exact version,
    /// kept as a fixture) must still load and keep working after the 0.11.x upgrade.
    #[test]
    fn vodozemac_0_10_0_pickles_still_load_and_decrypt() {
        let f: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/vodozemac_0_10_0_pickles.json"
        ))
        .unwrap();
        let get = |k: &str| f[k].as_str().unwrap().to_owned();
        let _alice = Account::from_pickle(
            serde_json::from_str::<AccountPickle>(&get("alice_account")).unwrap(),
        );
        let bob = Account::from_pickle(
            serde_json::from_str::<AccountPickle>(&get("bob_account")).unwrap(),
        );
        let _ = bob.curve25519_key();
        let mut session = session_from_json(&get("bob_session")).unwrap();
        let body = vodozemac::base64_decode(get("msg_body_b64")).unwrap();
        let msg = OlmMessage::from_parts(f["msg_type"].as_u64().unwrap() as usize, &body).unwrap();
        assert_eq!(session.decrypt(&msg).unwrap(), b"third-after-fixture");
        // Re-pickling under the new version round-trips.
        session_from_json(&serde_json::to_string(&session.pickle()).unwrap()).unwrap();
        session_from_json(&get("alice_session")).unwrap();
    }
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

    #[test]
    fn purge_deletes_old_plaintext_and_delivered_only() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let alice = Identity::generate();
        let store = RatchetStore::open(dir.path(), &alice)?;
        let now = wall_clock_ms()?;
        let old = now - 10_000;
        for (id, ts) in [("in-old", old), ("in-new", now)] {
            store.db.execute(
                "INSERT INTO ratchet_inbox(message_id,peer_id,packet_json,plaintext,created_at_ms) VALUES (?1,'p','{}','secret',?2)",
                params![id, ts],
            )?;
        }
        for (id, status, ts) in [
            ("out-del-old", "delivered", old),
            ("out-del-new", "delivered", now),
            ("out-queued-old", "queued", old),
            ("out-unknown-age", "delivered", 0),
        ] {
            store.db.execute(
                "INSERT INTO ratchet_outbox(message_id,peer_id,packet_json,status,created_at_ms) VALUES (?1,'p','{}',?2,?3)",
                params![id, status, ts],
            )?;
        }
        store.db.execute(
            "INSERT INTO ratchet_sessions(owner_id,peer_id,pickle_json) VALUES ('o','p','pickle')",
            [],
        )?;
        assert_eq!(store.purge_older_than((now - 5_000) as u64)?, 2);
        let ids = |sql: &str| -> Result<Vec<String>> {
            let mut stmt = store.db.prepare(sql)?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        };
        assert_eq!(ids("SELECT message_id FROM ratchet_inbox")?, ["in-new"]);
        let mut left = ids("SELECT message_id FROM ratchet_outbox")?;
        left.sort();
        assert_eq!(left, ["out-del-new", "out-queued-old", "out-unknown-age"]);
        assert_eq!(ids("SELECT peer_id FROM ratchet_sessions")?, ["p"]);
        Ok(())
    }

    #[test]
    fn signed_remote_prekey_freshness_preserves_expired_but_authenticated_state() -> Result<()> {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let bob_dir = tempdir()?;
        let alice_dir = tempdir()?;
        let bob_card = bob.contact_card()?;
        let now = 1_800_000_000_000_u64;
        let old = now - BUNDLE_LIFETIME_MS + 30 * 60 * 1000;
        let mut alice_store = RatchetStore::open(alice_dir.path(), &alice)?;
        assert_eq!(
            alice_store.remote_prekey_freshness(&bob_card, now)?,
            RemotePrekeyFreshness::Missing
        );
        let bundle = {
            let mut remote = RatchetStore::open(bob_dir.path(), &bob)?;
            remote.init_account(&bob)?;
            remote.create_prekey_bundle(&bob, old)?
        };
        alice_store.import_prekey(&bob_card, &bundle, old)?;
        assert_eq!(
            alice_store.remote_prekey_freshness(&bob_card, now)?,
            RemotePrekeyFreshness::ExpiringSoon
        );
        assert_eq!(
            alice_store.remote_prekey_freshness(&bob_card, bundle.expires_at_ms + 1)?,
            RemotePrekeyFreshness::Expired
        );
        // Changing a signed field inside local SQLCipher is not a cache miss.
        // The tampered key must not be silently trusted or replaced.
        let mut modified = bundle;
        modified.one_time_public = "00".repeat(32);
        alice_store.db.execute(
            "UPDATE ratchet_prekeys SET bundle_json=?1 WHERE peer_id=?2",
            params![serde_json::to_string(&modified)?, bob_card.id],
        )?;
        assert!(alice_store.remote_prekey_freshness(&bob_card, now).is_err());
        Ok(())
    }

    #[test]
    fn opening_legacy_v13_database_adds_retry_fields_without_losing_ciphertext() -> Result<()> {
        let owner = Identity::generate();
        let dir = tempdir()?;
        {
            let old = open_ratchet_connection(dir.path(), &owner)?;
            old.execute_batch(
                "CREATE TABLE ratchet_outbox (
                message_id TEXT PRIMARY KEY, peer_id TEXT NOT NULL,
                packet_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued'
                CHECK(status IN ('queued','delivered')))",
            )?;
            old.execute(
                "INSERT INTO ratchet_outbox(message_id,peer_id,packet_json)
                VALUES ('old-packet','old-contact','immutable-ciphertext')",
                [],
            )?;
        }
        let upgraded = RatchetStore::open(dir.path(), &owner)?;
        let (attempts, next) = upgraded.retry_metadata("old-packet")?.unwrap();
        assert_eq!((attempts, next), (0, 0));
        let original: String = upgraded.db.query_row(
            "SELECT packet_json FROM ratchet_outbox WHERE message_id='old-packet'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(original, "immutable-ciphertext");
        // Idempotent migration; reopening must not reset retry metadata.
        drop(upgraded);
        let twice = RatchetStore::open(dir.path(), &owner)?;
        assert_eq!(twice.retry_metadata("old-packet")?, Some((0, 0)));
        Ok(())
    }

    #[test]
    fn peer_lease_is_atomic_between_database_handles_and_token_fenced() -> Result<()> {
        let profile = tempdir()?;
        let alice = Identity::generate();
        let store_a = RatchetStore::open(profile.path(), &alice)?;
        let store_b = RatchetStore::open(profile.path(), &alice)?;
        let owner_a = Uuid::new_v4().to_string();
        let owner_b = Uuid::new_v4().to_string();
        let peer = "pinned-bob";
        let start = 12_000;
        assert!(store_a.try_acquire_peer_lease(peer, &owner_a, start)?);
        assert!(!store_b.try_acquire_peer_lease(peer, &owner_b, start + 1)?);
        assert!(!store_b.release_peer_lease(peer, &owner_b)?);
        assert!(!store_b.try_acquire_peer_lease(
            peer,
            &owner_b,
            start + PEER_DELIVERY_LEASE_MS - 1
        )?);
        // Recovery after a process crashes. Token fencing prevents the stale
        // process from deleting the newer owner's lease.
        assert!(store_b.try_acquire_peer_lease(peer, &owner_b, start + PEER_DELIVERY_LEASE_MS)?);
        assert!(!store_a.release_peer_lease(peer, &owner_a)?);
        assert!(!store_a.try_acquire_peer_lease(
            peer,
            &owner_a,
            start + PEER_DELIVERY_LEASE_MS + 1
        )?);
        assert!(store_b.release_peer_lease(peer, &owner_b)?);
        assert!(store_a.try_acquire_peer_lease(
            peer,
            &owner_a,
            start + PEER_DELIVERY_LEASE_MS + 1
        )?);
        assert!(store_a.release_peer_lease(peer, &owner_a)?);
        assert!(!store_a.release_peer_lease(peer, &owner_a)?);
        assert!(store_a.try_acquire_peer_lease(
            peer,
            &owner_a,
            start + PEER_DELIVERY_LEASE_MS + 2
        )?);
        assert!(store_a.release_peer_lease(peer, &owner_a)?);
        assert!(store_a.try_acquire_peer_lease(
            "another-peer",
            &owner_a,
            start + PEER_DELIVERY_LEASE_MS + 2
        )?);
        Ok(())
    }

    #[test]
    fn locked_peer_does_not_change_queued_ciphertext_or_retry_clock() -> Result<()> {
        let dir = tempdir()?;
        let alice = Identity::generate();
        let bob = Identity::generate();
        let bob_dir = tempdir()?;
        let mut source = RatchetStore::open(dir.path(), &alice)?;
        source.init_account(&alice)?;
        let bundle = {
            let mut remote = RatchetStore::open(bob_dir.path(), &bob)?;
            remote.init_account(&bob)?;
            remote.create_prekey_bundle(&bob, 1_000)?
        };
        let card = bob.contact_card()?;
        let message = source.queue_outgoing(&alice, &card, &bundle, "queued", 1_100)?;
        let original = serde_json::to_string(&source.queued_packet(&message.message_id)?)?;
        let token = Uuid::new_v4().to_string();
        assert!(source.try_acquire_peer_lease(&card.id, &token, 1_200)?);
        let other = RatchetStore::open(dir.path(), &alice)?;
        assert!(!other.try_acquire_peer_lease(&card.id, &Uuid::new_v4().to_string(), 1_201)?);
        assert_eq!(other.retry_metadata(&message.message_id)?, Some((0, 0)));
        assert_eq!(
            serde_json::to_string(&other.queued_packet(&message.message_id)?)?,
            original
        );
        assert!(source.release_peer_lease(&card.id, &token)?);
        Ok(())
    }

    #[test]
    fn retry_scheduling_is_durable_and_enforces_per_peer_order() -> Result<()> {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let carol = Identity::generate();
        let alice_dir = tempdir()?;
        let bob_dir = tempdir()?;
        let carol_dir = tempdir()?;
        let mut a = RatchetStore::open(alice_dir.path(), &alice)?;
        a.init_account(&alice)?;
        let bob_bundle = {
            let mut b = RatchetStore::open(bob_dir.path(), &bob)?;
            b.init_account(&bob)?;
            b.create_prekey_bundle(&bob, 1_000)?
        };
        let carol_bundle = {
            let mut c = RatchetStore::open(carol_dir.path(), &carol)?;
            c.init_account(&carol)?;
            c.create_prekey_bundle(&carol, 1_000)?
        };
        let one = a.queue_outgoing(&alice, &bob.contact_card()?, &bob_bundle, "first", 1_001)?;
        let two = a.queue_outgoing(&alice, &bob.contact_card()?, &bob_bundle, "second", 1_002)?;
        let three = a.queue_outgoing(
            &alice,
            &carol.contact_card()?,
            &carol_bundle,
            "third",
            1_003,
        )?;
        let initially = a.due_packets(2_000, 16)?;
        assert_eq!(initially.len(), 2); // oldest Bob + oldest Carol
        assert!(initially.iter().any(|p| p.message_id == one.message_id));
        assert!(initially.iter().any(|p| p.message_id == three.message_id));
        assert!(!initially.iter().any(|p| p.message_id == two.message_id));
        let original = serde_json::to_string(&a.queued_packet(&one.message_id)?)?;
        let deadline = a.defer_packet(&one.message_id, 2_000)?.unwrap();
        assert!(deadline > 2_000);
        assert!(!a
            .due_packets(2_001, 16)?
            .iter()
            .any(|p| p.to == bob.contact_card().unwrap().id));
        assert!(a.due_head_for(&bob.contact_card()?.id, 2_001)?.is_none());
        drop(a);
        let mut reopened = RatchetStore::open(alice_dir.path(), &alice)?;
        assert_eq!(
            reopened.retry_metadata(&one.message_id)?,
            Some((1, deadline))
        );
        assert_eq!(
            serde_json::to_string(&reopened.queued_packet(&one.message_id)?)?,
            original
        );
        // An authenticated, changed route may explicitly wake this peer.
        assert_eq!(reopened.wake_peer(&bob.contact_card()?.id, 2_005)?, 1);
        assert_eq!(reopened.retry_metadata(&one.message_id)?, Some((1, 2_005)));
        let due = reopened.due_packets(2_005, 16)?;
        assert!(due.iter().any(|p| p.message_id == one.message_id));
        assert!(!due.iter().any(|p| p.message_id == two.message_id));
        let receipt =
            aether_core::sign_ratchet_receipt(&bob, &one.message_id, &one.from, &one.sha256()?)?;
        reopened.accept_delivery_receipt(&one.message_id, &bob.contact_card()?, &receipt)?;
        reopened.accept_delivery_receipt(&one.message_id, &bob.contact_card()?, &receipt)?;
        let due = reopened.due_packets(2_005, 16)?;
        assert!(due.iter().any(|p| p.message_id == two.message_id));
        Ok(())
    }

    #[test]
    fn pinning_rejects_tampered_and_substituted_prekeys() -> Result<()> {
        let identity = Identity::generate();
        let other = Identity::generate();
        let dir = tempdir()?;
        let mut store = RatchetStore::open(dir.path(), &identity)?;
        store.init_account(&identity)?;
        let bundle = store.create_prekey_bundle(&identity, 1000)?;
        bundle.verify(&identity.contact_card()?, 1000)?;
        assert!(bundle.verify(&other.contact_card()?, 1000).is_err());
        assert!(bundle
            .verify(&identity.contact_card()?, 1000 + BUNDLE_LIFETIME_MS + 1)
            .is_err());
        let mut mutated = bundle.clone();
        mutated.one_time_public = "00".repeat(32);
        assert!(mutated.verify(&identity.contact_card()?, 1000).is_err());
        Ok(())
    }

    #[test]
    fn ratchet_persists_and_retries_identical_ciphertext() -> Result<()> {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let da = tempdir()?;
        let db = tempdir()?;
        let mut a = RatchetStore::open(da.path(), &alice)?;
        let mut b = RatchetStore::open(db.path(), &bob)?;
        a.init_account(&alice)?;
        b.init_account(&bob)?;
        let alice_bundle = a.create_prekey_bundle(&alice, 100)?;
        let bob_bundle = b.create_prekey_bundle(&bob, 100)?;
        let alice_card = alice.contact_card()?;
        let bob_card = bob.contact_card()?;
        let msg = a.queue_outgoing(&alice, &bob_card, &bob_bundle, "one", 200)?;
        let saved = a.queued_packet(&msg.message_id)?;
        assert_eq!(serde_json::to_string(&saved)?, serde_json::to_string(&msg)?);
        let (plain, inserted) = b.accept_incoming(&bob, &alice_card, &alice_bundle, &msg, 200)?;
        assert_eq!(plain, "one");
        assert!(inserted);
        drop(a);
        drop(b);
        let mut a = RatchetStore::open(da.path(), &alice)?;
        let mut b = RatchetStore::open(db.path(), &bob)?;
        let (again, inserted) = b.accept_incoming(&bob, &alice_card, &alice_bundle, &saved, 201)?;
        assert_eq!(again, "one");
        assert!(!inserted);
        assert_eq!(b.inbox_count()?, 1);
        let reply = b.queue_outgoing(&bob, &alice_card, &alice_bundle, "reply", 300)?;
        let (plain, inserted) = a.accept_incoming(&alice, &bob_card, &bob_bundle, &reply, 300)?;
        assert_eq!(plain, "reply");
        assert!(inserted);
        let next = a.queue_outgoing(&alice, &bob_card, &bob_bundle, "two", 400)?;
        let (plain, inserted) = b.accept_incoming(&bob, &alice_card, &alice_bundle, &next, 400)?;
        assert_eq!(plain, "two");
        assert!(inserted);
        assert_eq!(b.inbox_count()?, 2);
        Ok(())
    }

    /// After a purge forgets the message id, a replayed packet must not be
    /// stored again (Olm rejects the already-consumed message key / one-time key).
    #[test]
    fn replay_after_purge_is_rejected() -> Result<()> {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let (da, db) = (tempdir()?, tempdir()?);
        let mut a = RatchetStore::open(da.path(), &alice)?;
        let mut b = RatchetStore::open(db.path(), &bob)?;
        a.init_account(&alice)?;
        b.init_account(&bob)?;
        let alice_bundle = a.create_prekey_bundle(&alice, 100)?;
        let bob_bundle = b.create_prekey_bundle(&bob, 100)?;
        let (alice_card, bob_card) = (alice.contact_card()?, bob.contact_card()?);
        let msg = a.queue_outgoing(&alice, &bob_card, &bob_bundle, "one", 200)?;
        b.accept_incoming(&bob, &alice_card, &alice_bundle, &msg, 200)?;
        let far_future = (wall_clock_ms()? + 60_000) as u64;
        assert_eq!(b.purge_older_than(far_future)?, 1);
        assert_eq!(b.inbox_count()?, 0);
        assert!(b
            .accept_incoming(&bob, &alice_card, &alice_bundle, &msg, 300)
            .is_err());
        assert_eq!(b.inbox_count()?, 0);
        // Same for a later (non-prekey) message in the established session.
        let reply = b.queue_outgoing(&bob, &alice_card, &alice_bundle, "r", 400)?;
        a.accept_incoming(&alice, &bob_card, &bob_bundle, &reply, 400)?;
        let next = a.queue_outgoing(&alice, &bob_card, &bob_bundle, "two", 500)?;
        b.accept_incoming(&bob, &alice_card, &alice_bundle, &next, 500)?;
        assert_eq!(b.purge_older_than(far_future)?, 1);
        assert!(b
            .accept_incoming(&bob, &alice_card, &alice_bundle, &next, 600)
            .is_err());
        assert_eq!(b.inbox_count()?, 0);
        Ok(())
    }

    #[test]
    fn ciphertext_metadata_substitution_fails() -> Result<()> {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let da = tempdir()?;
        let db = tempdir()?;
        let mut a = RatchetStore::open(da.path(), &alice)?;
        let mut b = RatchetStore::open(db.path(), &bob)?;
        a.init_account(&alice)?;
        b.init_account(&bob)?;
        let alice_bundle = a.create_prekey_bundle(&alice, 100)?;
        let bob_bundle = b.create_prekey_bundle(&bob, 100)?;
        let mut packet =
            a.queue_outgoing(&alice, &bob.contact_card()?, &bob_bundle, "secret", 200)?;
        packet.message_id = Uuid::new_v4().to_string();
        assert!(b
            .accept_incoming(&bob, &alice.contact_card()?, &alice_bundle, &packet, 200)
            .is_err());
        assert_eq!(b.inbox_count()?, 0);
        Ok(())
    }

    #[test]
    fn wrong_device_key_cannot_open_local_ratchet_database() -> Result<()> {
        let identity = Identity::generate();
        let wrong = Identity::generate();
        let dir = tempdir()?;
        let mut store = RatchetStore::open(dir.path(), &identity)?;
        store.init_account(&identity)?;
        store.create_prekey_bundle(&identity, 100)?;
        drop(store);
        let ciphertext_file = std::fs::read(dir.path().join("messages.sqlite3"))?;
        assert!(!ciphertext_file.starts_with(b"SQLite format 3\0"));
        assert!(RatchetStore::open(dir.path(), &wrong).is_err());
        assert!(RatchetStore::open(dir.path(), &identity).is_ok());
        Ok(())
    }

    #[test]
    fn concurrent_import_never_rolls_back_a_newer_signed_prekey() -> Result<()> {
        use std::sync::{Arc, Barrier};
        let alice = Arc::new(Identity::generate());
        let bob = Identity::generate();
        let alice_dir = tempdir()?;
        let bob_dir = tempdir()?;
        let (older, newer) = {
            let mut sender = RatchetStore::open(bob_dir.path(), &bob)?;
            sender.init_account(&bob)?;
            (
                sender.create_prekey_bundle(&bob, 1_000)?,
                sender.create_prekey_bundle(&bob, 2_000)?,
            )
        };
        let card = bob.contact_card()?;
        let start = Arc::new(Barrier::new(3));
        let path_a = alice_dir.path().to_path_buf();
        let path_b = path_a.clone();
        let a1 = Arc::clone(&alice);
        let a2 = Arc::clone(&alice);
        let c1 = card.clone();
        let c2 = card.clone();
        let barrier1 = Arc::clone(&start);
        let barrier2 = Arc::clone(&start);
        let older_copy = older.clone();
        let newer_copy = newer.clone();
        let t1 = std::thread::spawn(move || -> Result<()> {
            barrier1.wait();
            let mut store = RatchetStore::open(&path_a, a1.as_ref())?;
            // An older import may lose to a newer one and legitimately fail.
            let _ = store.import_prekey(&c1, &older_copy, 2_001);
            Ok(())
        });
        let t2 = std::thread::spawn(move || -> Result<()> {
            barrier2.wait();
            let mut store = RatchetStore::open(&path_b, a2.as_ref())?;
            store.import_prekey(&c2, &newer_copy, 2_001)
        });
        start.wait();
        t1.join().expect("older import thread panicked")?;
        t2.join().expect("newer import thread panicked")?;
        let mut store = RatchetStore::open(alice_dir.path(), alice.as_ref())?;
        let latest = store.cached_prekey(&card, 2_002)?;
        assert_eq!(latest.one_time_public, newer.one_time_public);
        assert_eq!(latest.issued_at_ms, newer.issued_at_ms);
        assert!(store.import_prekey(&card, &older, 2_003).is_err());
        // Re-import of the exact same signed packet is safe and idempotent.
        store.import_prekey(&card, &newer, 2_003)?;
        Ok(())
    }

    #[test]
    fn prekey_export_is_idempotent_until_refresh_and_preserves_older_key() -> Result<()> {
        let alice = Identity::generate();
        let dir = tempdir()?;
        let mut store = RatchetStore::open(dir.path(), &alice)?;
        store.init_account(&alice)?;
        let (one, generated) = store.export_prekey_bundle(&alice, 10_000, false)?;
        assert!(generated);
        assert_eq!(
            store
                .local_prekey_status(&alice, 10_000)?
                .stored_one_time_keys,
            1
        );
        let (same, generated) = store.export_prekey_bundle(&alice, 20_000, false)?;
        assert!(!generated);
        assert_eq!(serde_json::to_string(&one)?, serde_json::to_string(&same)?);
        assert_eq!(
            store
                .local_prekey_status(&alice, 20_000)?
                .stored_one_time_keys,
            1
        );
        // At the refresh boundary a different signed key is advertised, but
        // the former private key is retained for already queued messages.
        let near_expiry = one.expires_at_ms - PREKEY_REFRESH_WINDOW_MS;
        let (two, generated) = store.export_prekey_bundle(&alice, near_expiry, false)?;
        assert!(generated);
        assert_ne!(two.one_time_public, one.one_time_public);
        assert_eq!(
            store
                .local_prekey_status(&alice, near_expiry)?
                .stored_one_time_keys,
            2
        );
        one.verify(&alice.contact_card()?, near_expiry)?;
        two.verify(&alice.contact_card()?, near_expiry)?;
        let (forced, generated) = store.export_prekey_bundle(&alice, near_expiry + 1, true)?;
        assert!(generated);
        assert_ne!(forced.one_time_public, two.one_time_public);
        Ok(())
    }

    #[test]
    fn accepted_inbound_retires_advertisement_but_preserves_identity() -> Result<()> {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let alice_dir = tempdir()?;
        let bob_dir = tempdir()?;
        let mut a = RatchetStore::open(alice_dir.path(), &alice)?;
        let mut b = RatchetStore::open(bob_dir.path(), &bob)?;
        a.init_account(&alice)?;
        b.init_account(&bob)?;
        let (alice_bundle, _) = a.export_prekey_bundle(&alice, 10_000, false)?;
        let (bob_bundle, _) = b.export_prekey_bundle(&bob, 10_000, false)?;
        let alice_id = alice.contact_card()?.id;
        let bob_id = bob.contact_card()?.id;
        assert!(!b.local_prekey_status(&bob, 11_000)?.likely_consumed);
        let packet =
            a.queue_outgoing(&alice, &bob.contact_card()?, &bob_bundle, "first", 11_000)?;
        let (text, fresh) =
            b.accept_incoming(&bob, &alice.contact_card()?, &alice_bundle, &packet, 11_100)?;
        assert_eq!(text, "first");
        assert!(fresh);
        let status = b.local_prekey_status(&bob, 11_100)?;
        assert!(status.likely_consumed);
        assert!(!status.suitable_for_export);
        let (new_bundle, generated) = b.export_prekey_bundle(&bob, 11_200, false)?;
        assert!(generated);
        assert_ne!(new_bundle.one_time_public, bob_bundle.one_time_public);
        assert_eq!(bob.contact_card()?.id, bob_id);
        assert_eq!(alice.contact_card()?.id, alice_id);
        // Lost ACK: duplicate ciphertext returns original plaintext and MUST
        // NOT re-retire the newly replenished bundle.
        let (again, fresh) =
            b.accept_incoming(&bob, &alice.contact_card()?, &alice_bundle, &packet, 11_300)?;
        assert_eq!(again, "first");
        assert!(!fresh);
        assert!(!b.local_prekey_status(&bob, 11_300)?.likely_consumed);
        Ok(())
    }

    #[test]
    fn concurrent_public_key_exports_reuse_one_local_key() -> Result<()> {
        use std::sync::{Arc, Barrier};
        let identity = Arc::new(Identity::generate());
        let dir = tempdir()?;
        RatchetStore::open(dir.path(), identity.as_ref())?.init_account(identity.as_ref())?;
        let barrier = Arc::new(Barrier::new(3));
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let who = Arc::clone(&identity);
            let gate = Arc::clone(&barrier);
            let path = dir.path().to_path_buf();
            tasks.push(std::thread::spawn(move || -> Result<String> {
                let mut store = RatchetStore::open(&path, who.as_ref())?;
                gate.wait();
                let (bundle, _) = store.export_prekey_bundle(who.as_ref(), 10_000, false)?;
                Ok(bundle.one_time_public)
            }));
        }
        barrier.wait();
        let one = tasks.remove(0).join().expect("worker panicked")?;
        let two = tasks.remove(0).join().expect("worker panicked")?;
        assert_eq!(one, two);
        let store = RatchetStore::open(dir.path(), identity.as_ref())?;
        assert_eq!(
            store
                .local_prekey_status(identity.as_ref(), 10_001)?
                .stored_one_time_keys,
            1
        );
        Ok(())
    }

    #[test]
    fn v18_upgrade_keeps_existing_outbox_bytes_and_primary_session() -> Result<()> {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let da = tempdir()?;
        let db = tempdir()?;
        let recipient_bundle = {
            let mut remote = RatchetStore::open(db.path(), &bob)?;
            remote.init_account(&bob)?;
            remote.create_prekey_bundle(&bob, 1_000)?
        };
        let first = {
            let mut old = RatchetStore::open(da.path(), &alice)?;
            old.init_account(&alice)?;
            old.queue_outgoing(
                &alice,
                &bob.contact_card()?,
                &recipient_bundle,
                "offline ciphertext must not be re-encrypted",
                1_100,
            )?
        };
        let packet_json = serde_json::to_string(&first)?;
        let stored_session: String = RatchetStore::open(da.path(), &alice)?.db.query_row(
            "SELECT pickle_json FROM ratchet_sessions WHERE owner_id=?1 AND peer_id=?2",
            params![alice.contact_card()?.id, bob.contact_card()?.id],
            |r| r.get(0),
        )?;
        let reopened = RatchetStore::open(da.path(), &alice)?;
        assert_eq!(
            serde_json::to_string(&reopened.queued_packet(&first.message_id)?)?,
            packet_json
        );
        let retained: String = reopened.db.query_row(
            "SELECT pickle_json FROM ratchet_sessions WHERE owner_id=?1 AND peer_id=?2",
            params![alice.contact_card()?.id, bob.contact_card()?.id],
            |r| r.get(0),
        )?;
        assert_eq!(stored_session, retained);
        let count: i64 =
            reopened
                .db
                .query_row("SELECT COUNT(*) FROM ratchet_session_alternates", [], |r| {
                    r.get(0)
                })?;
        assert_eq!(count, 0);
        Ok(())
    }

    #[test]
    fn simultaneous_initial_sessions_preserve_both_outbound_chains() -> Result<()> {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let da = tempdir()?;
        let db = tempdir()?;
        let mut a = RatchetStore::open(da.path(), &alice)?;
        let mut b = RatchetStore::open(db.path(), &bob)?;
        a.init_account(&alice)?;
        b.init_account(&bob)?;
        let alice_bundle = a.create_prekey_bundle(&alice, 1_000)?;
        let bob_bundle = b.create_prekey_bundle(&bob, 1_000)?;
        let first_a = a.queue_outgoing(&alice, &bob.contact_card()?, &bob_bundle, "one", 1_100)?;
        let first_b =
            b.queue_outgoing(&bob, &alice.contact_card()?, &alice_bundle, "two", 1_100)?;
        let saved_a: String = a.db.query_row(
            "SELECT pickle_json FROM ratchet_sessions WHERE owner_id=?1 AND peer_id=?2",
            params![alice.contact_card()?.id, bob.contact_card()?.id],
            |r| r.get(0),
        )?;
        let saved_b: String = b.db.query_row(
            "SELECT pickle_json FROM ratchet_sessions WHERE owner_id=?1 AND peer_id=?2",
            params![bob.contact_card()?.id, alice.contact_card()?.id],
            |r| r.get(0),
        )?;
        // Each device receives an independent PreKey session while keeping its
        // own already-used outbound chain intact.
        assert_eq!(
            a.accept_incoming(&alice, &bob.contact_card()?, &bob_bundle, &first_b, 1_200)?
                .0,
            "two"
        );
        assert_eq!(
            b.accept_incoming(&bob, &alice.contact_card()?, &alice_bundle, &first_a, 1_200)?
                .0,
            "one"
        );
        assert_eq!(a.inbox_count()?, 1);
        assert_eq!(b.inbox_count()?, 1);
        for (owner, peer, store, before) in
            [(&alice, &bob, &a, &saved_a), (&bob, &alice, &b, &saved_b)]
        {
            let retained: String = store.db.query_row(
                "SELECT pickle_json FROM ratchet_sessions WHERE owner_id=?1 AND peer_id=?2",
                params![owner.contact_card()?.id, peer.contact_card()?.id],
                |r| r.get(0),
            )?;
            assert_eq!(&retained, before);
            let n: i64 = store.db.query_row(
                "SELECT COUNT(*) FROM ratchet_session_alternates WHERE owner_id=?1 AND peer_id=?2",
                params![owner.contact_card()?.id, peer.contact_card()?.id],
                |r| r.get(0),
            )?;
            assert_eq!(n, 1);
        }
        // Ratchet advances on each original outbound chain are still usable.
        let second_a =
            a.queue_outgoing(&alice, &bob.contact_card()?, &bob_bundle, "three", 1_300)?;
        let second_b =
            b.queue_outgoing(&bob, &alice.contact_card()?, &alice_bundle, "four", 1_300)?;
        assert_eq!(
            b.accept_incoming(
                &bob,
                &alice.contact_card()?,
                &alice_bundle,
                &second_a,
                1_400
            )?
            .0,
            "three"
        );
        assert_eq!(
            a.accept_incoming(&alice, &bob.contact_card()?, &bob_bundle, &second_b, 1_400)?
                .0,
            "four"
        );
        assert_eq!(a.inbox_count()?, 2);
        assert_eq!(b.inbox_count()?, 2);
        // Deduplication must not re-run a session decrypt.
        assert!(
            !a.accept_incoming(&alice, &bob.contact_card()?, &bob_bundle, &first_b, 1_500)?
                .1
        );
        assert_eq!(a.inbox_count()?, 2);
        Ok(())
    }

    #[test]
    fn recent_inbox_is_newest_first_and_bounded_to_one_hundred() -> Result<()> {
        let dir = tempdir()?;
        let alice = Identity::generate();
        let store = RatchetStore::open(dir.path(), &alice)?;
        for n in 0..150 {
            store.db.execute(
                "INSERT INTO ratchet_inbox(message_id,peer_id,packet_json,plaintext) \
                 VALUES (?1,'test-peer','{}',?2)",
                params![format!("msg-{n}"), format!("body-{n}")],
            )?;
        }
        let fifty = store.recent_inbox_messages(50)?;
        assert_eq!(fifty.len(), 50);
        assert_eq!(fifty[0].0, "msg-149");
        assert_eq!(fifty[49].0, "msg-100");
        assert_eq!(store.recent_inbox_messages(0)?.len(), 1);
        assert_eq!(store.recent_inbox_messages(u32::MAX)?.len(), 100);
        Ok(())
    }

    #[test]
    fn doctor_detects_mismatched_outbox_metadata_without_leaking_plaintext() -> Result<()> {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let dir = tempdir()?;
        let remote_dir = tempdir()?;
        let mut store = RatchetStore::open(dir.path(), &alice)?;
        store.init_account(&alice)?;
        let bundle = {
            let mut remote = RatchetStore::open(remote_dir.path(), &bob)?;
            remote.init_account(&bob)?;
            remote.create_prekey_bundle(&bob, 1_000)?
        };
        let packet = store.queue_outgoing(
            &alice,
            &bob.contact_card()?,
            &bundle,
            "offline secret",
            1_050,
        )?;
        let report = store.audit()?;
        assert_eq!(report.outbox_packets, 1);
        assert_eq!(report.accounts, 1);
        assert_eq!(report.inbox_packets, 0);
        // Local corruption: a mismatched row ID must never appear healthy.
        store.db.execute(
            "UPDATE ratchet_outbox SET peer_id='not-bob' WHERE message_id=?1",
            params![packet.message_id],
        )?;
        assert!(store.audit().is_err());
        Ok(())
    }

    #[test]
    fn desktop_timeline_exposes_packet_time_but_not_outgoing_plaintext() -> Result<()> {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let da = tempdir()?;
        let db = tempdir()?;
        let mut sender = RatchetStore::open(da.path(), &alice)?;
        let mut receiver = RatchetStore::open(db.path(), &bob)?;
        sender.init_account(&alice)?;
        receiver.init_account(&bob)?;
        let bundle = receiver.create_prekey_bundle(&bob, 1_000)?;
        let packet =
            sender.queue_outgoing(&alice, &bob.contact_card()?, &bundle, "secret body", 61_234)?;
        let outgoing = sender.recent_outbox_timeline(50)?;
        assert_eq!(outgoing.len(), 1);
        assert_eq!(outgoing[0].0, packet.message_id);
        assert_eq!(outgoing[0].1, bob.contact_card()?.id);
        assert_eq!(outgoing[0].2, "queued");
        // Newly created packets carry a minute-granularity time.
        assert_eq!(outgoing[0].3, 60_000);
        assert_eq!(coarse_timestamp_ms(119_999), 60_000);
        assert_eq!(coarse_timestamp_ms(120_000), 120_000);
        let alice_bundle = sender.create_prekey_bundle(&alice, 1_000)?;
        receiver.accept_incoming(&bob, &alice.contact_card()?, &alice_bundle, &packet, 1_300)?;
        let incoming = receiver.recent_inbox_timeline(50)?;
        assert_eq!(incoming.len(), 1);
        assert_eq!(incoming[0].1, alice.contact_card()?.id);
        assert_eq!(incoming[0].2, "secret body");
        assert_eq!(incoming[0].3, 60_000);
        // Corrupted row metadata must fail closed rather than mix conversations.
        receiver.db.execute(
            "UPDATE ratchet_inbox SET peer_id='incorrect' WHERE message_id=?1",
            params![packet.message_id],
        )?;
        assert!(receiver.recent_inbox_timeline(50).is_err());
        Ok(())
    }

    // ---- PQXDH-style hybrid (3DH + ML-KEM-768) -------------------------------

    struct Pair {
        alice: Identity,
        bob: Identity,
        a: RatchetStore,
        b: RatchetStore,
        _da: tempfile::TempDir,
        _db: tempfile::TempDir,
    }

    fn pair() -> Result<Pair> {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let da = tempdir()?;
        let db = tempdir()?;
        let mut a = RatchetStore::open(da.path(), &alice)?;
        let mut b = RatchetStore::open(db.path(), &bob)?;
        a.init_account(&alice)?;
        b.init_account(&bob)?;
        Ok(Pair {
            alice,
            bob,
            a,
            b,
            _da: da,
            _db: db,
        })
    }

    fn kem_rows(store: &RatchetStore) -> Result<i64> {
        Ok(store
            .db
            .query_row("SELECT COUNT(*) FROM ratchet_kem_prekeys", [], |r| r.get(0))?)
    }

    #[test]
    fn pq_round_trip_alice_bob_alice() -> Result<()> {
        let mut p = pair()?;
        let bob_bundle = p.b.create_prekey_bundle(&p.bob, 1_000)?;
        let alice_bundle = p.a.create_prekey_bundle(&p.alice, 1_000)?;
        assert_eq!(bob_bundle.version, 3);
        assert_eq!(bob_bundle.kem_public.len(), 2 * KEM_PUBLIC_BYTES);
        assert_eq!(kem_rows(&p.b)?, 1);
        let (ac, bc) = (p.alice.contact_card()?, p.bob.contact_card()?);
        let first =
            p.a.queue_outgoing(&p.alice, &bc, &bob_bundle, "hello bob", 1_100)?;
        assert!(matches!(first.olm_message, OlmMessage::PreKey(_)));
        assert_eq!(
            first.kem_ciphertext.as_ref().unwrap().len(),
            2 * KEM_CIPHERTEXT_BYTES
        );
        let (text, fresh) =
            p.b.accept_incoming(&p.bob, &ac, &alice_bundle, &first, 1_200)?;
        assert_eq!((text.as_str(), fresh), ("hello bob", true));
        assert_eq!(kem_rows(&p.b)?, 0, "consumed KEM prekey is deleted");
        let reply =
            p.b.queue_outgoing(&p.bob, &ac, &alice_bundle, "hello alice", 1_300)?;
        assert!(matches!(reply.olm_message, OlmMessage::Normal(_)));
        assert!(reply.kem_ciphertext.is_none());
        let (text, _) =
            p.a.accept_incoming(&p.alice, &bc, &bob_bundle, &reply, 1_400)?;
        assert_eq!(text, "hello alice");
        let again =
            p.a.queue_outgoing(&p.alice, &bc, &bob_bundle, "second", 1_500)?;
        assert!(matches!(again.olm_message, OlmMessage::Normal(_)));
        assert!(again.kem_ciphertext.is_none());
        // The KEM ciphertext is bound into the packet hash used by receipts.
        let mut other = first.clone();
        let mut ct = other.kem_ciphertext.take().unwrap();
        ct.replace_range(0..2, if &ct[0..2] == "00" { "01" } else { "00" });
        other.kem_ciphertext = Some(ct);
        assert_ne!(first.sha256()?, other.sha256()?);
        Ok(())
    }

    #[test]
    fn tampered_kem_ciphertext_fails_and_does_not_burn_the_prekey() -> Result<()> {
        let mut p = pair()?;
        let bob_bundle = p.b.create_prekey_bundle(&p.bob, 1_000)?;
        let alice_bundle = p.a.create_prekey_bundle(&p.alice, 1_000)?;
        let (ac, bc) = (p.alice.contact_card()?, p.bob.contact_card()?);
        let genuine =
            p.a.queue_outgoing(&p.alice, &bc, &bob_bundle, "hi", 1_100)?;
        let mut tampered = genuine.clone();
        let mut ct = tampered.kem_ciphertext.take().unwrap();
        ct.replace_range(100..102, if &ct[100..102] == "00" { "01" } else { "00" });
        tampered.kem_ciphertext = Some(ct);
        assert!(p
            .b
            .accept_incoming(&p.bob, &ac, &alice_bundle, &tampered, 1_200)
            .is_err());
        assert_eq!(kem_rows(&p.b)?, 1, "KEM row survives a tampered ciphertext");
        let (text, _) =
            p.b.accept_incoming(&p.bob, &ac, &alice_bundle, &genuine, 1_300)?;
        assert_eq!(text, "hi");
        assert_eq!(kem_rows(&p.b)?, 0);
        Ok(())
    }

    #[test]
    fn bundle_with_swapped_kem_public_fails_signature() -> Result<()> {
        let mut p = pair()?;
        let one = p.b.create_prekey_bundle(&p.bob, 1_000)?;
        let two = p.b.create_prekey_bundle(&p.bob, 1_001)?;
        let bc = p.bob.contact_card()?;
        one.verify(&bc, 1_100)?;
        let mut swapped = one.clone();
        swapped.kem_public = two.kem_public.clone();
        assert!(swapped.verify(&bc, 1_100).is_err());
        let mut bad_len = one.clone();
        bad_len.kem_public.truncate(100);
        assert!(bad_len.verify(&bc, 1_100).is_err());
        Ok(())
    }

    #[test]
    fn v2_bundle_or_bundle_without_kem_public_is_rejected() -> Result<()> {
        let mut p = pair()?;
        let bundle = p.b.create_prekey_bundle(&p.bob, 1_000)?;
        let bc = p.bob.contact_card()?;
        let mut v: serde_json::Value = serde_json::to_value(&bundle)?;
        v.as_object_mut().unwrap().remove("kem_public");
        assert!(serde_json::from_value::<SignedPrekeyBundle>(v.clone()).is_err());
        v["version"] = 2.into();
        assert!(serde_json::from_value::<SignedPrekeyBundle>(v).is_err());
        let mut v2 = bundle.clone();
        v2.version = 2;
        assert!(v2.verify(&bc, 1_100).is_err());
        // A cached pre-v3 bundle must not wedge import of a new one.
        let legacy = r#"{"version":2,"peer_id":"x"}"#;
        assert!(is_legacy_bundle_json(legacy));
        Ok(())
    }

    #[test]
    fn export_rotates_when_current_bundle_has_no_kem_row() -> Result<()> {
        let mut p = pair()?;
        let (first, rotated) = p.b.export_prekey_bundle(&p.bob, 1_000, false)?;
        assert!(rotated);
        let (same, rotated) = p.b.export_prekey_bundle(&p.bob, 1_001, false)?;
        assert!(!rotated);
        assert_eq!(same.kem_public, first.kem_public);
        p.b.db.execute("DELETE FROM ratchet_kem_prekeys", [])?;
        let (next, rotated) = p.b.export_prekey_bundle(&p.bob, 1_002, false)?;
        assert!(rotated);
        assert_ne!(next.kem_public, first.kem_public);
        Ok(())
    }

    #[test]
    fn kem_ciphertext_presence_must_match_message_type() -> Result<()> {
        let mut p = pair()?;
        let bob_bundle = p.b.create_prekey_bundle(&p.bob, 1_000)?;
        let alice_bundle = p.a.create_prekey_bundle(&p.alice, 1_000)?;
        let (ac, bc) = (p.alice.contact_card()?, p.bob.contact_card()?);
        let first =
            p.a.queue_outgoing(&p.alice, &bc, &bob_bundle, "hi", 1_100)?;
        let mut none = first.clone();
        none.kem_ciphertext = None;
        assert!(none.sha256().is_err());
        assert!(p
            .b
            .accept_incoming(&p.bob, &ac, &alice_bundle, &none, 1_200)
            .is_err());
        let mut short = first.clone();
        short.kem_ciphertext = Some("00".repeat(10));
        assert!(short.sha256().is_err());
        p.b.accept_incoming(&p.bob, &ac, &alice_bundle, &first, 1_300)?;
        let reply =
            p.b.queue_outgoing(&p.bob, &ac, &alice_bundle, "yo", 1_400)?;
        let mut with_ct = reply.clone();
        with_ct.kem_ciphertext = first.kem_ciphertext.clone();
        assert!(with_ct.sha256().is_err());
        assert!(p
            .a
            .accept_incoming(&p.alice, &bc, &bob_bundle, &with_ct, 1_500)
            .is_err());
        reply.sha256()?;
        Ok(())
    }

    #[test]
    fn two_prekey_messages_before_any_reply_both_decrypt() -> Result<()> {
        let mut p = pair()?;
        let bob_bundle = p.b.create_prekey_bundle(&p.bob, 1_000)?;
        let alice_bundle = p.a.create_prekey_bundle(&p.alice, 1_000)?;
        let (ac, bc) = (p.alice.contact_card()?, p.bob.contact_card()?);
        let m1 =
            p.a.queue_outgoing(&p.alice, &bc, &bob_bundle, "one", 1_100)?;
        let m2 =
            p.a.queue_outgoing(&p.alice, &bc, &bob_bundle, "two", 1_101)?;
        assert!(matches!(m2.olm_message, OlmMessage::PreKey(_)));
        assert_eq!(m1.kem_ciphertext, m2.kem_ciphertext);
        // Delivered out of order: the second arrives first.
        assert_eq!(
            p.b.accept_incoming(&p.bob, &ac, &alice_bundle, &m2, 1_200)?
                .0,
            "two"
        );
        assert_eq!(
            p.b.accept_incoming(&p.bob, &ac, &alice_bundle, &m1, 1_201)?
                .0,
            "one"
        );
        Ok(())
    }

    #[test]
    fn older_retained_prekey_still_works() -> Result<()> {
        let mut p = pair()?;
        let first = p.b.create_prekey_bundle(&p.bob, 1_000)?;
        let _second = p.b.create_prekey_bundle(&p.bob, 2_000)?;
        assert_eq!(kem_rows(&p.b)?, 2);
        let alice_bundle = p.a.create_prekey_bundle(&p.alice, 1_000)?;
        let (ac, bc) = (p.alice.contact_card()?, p.bob.contact_card()?);
        let packet =
            p.a.queue_outgoing(&p.alice, &bc, &first, "via older key", 2_100)?;
        let (text, _) =
            p.b.accept_incoming(&p.bob, &ac, &alice_bundle, &packet, 2_200)?;
        assert_eq!(text, "via older key");
        assert_eq!(
            kem_rows(&p.b)?,
            1,
            "only the consumed key's KEM row is gone"
        );
        Ok(())
    }
}
