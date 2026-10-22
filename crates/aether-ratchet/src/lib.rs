//! MVP 1.3 explicit ratcheted v2 transport integration.
//!
//! Uses vodozemac's Olm (asynchronous 3DH + Double Ratchet); does not invent
//! crypto. Separate packet format from legacy Envelope v1 intentionally.
//! Every account/session mutation and its outgoing/received packet is committed
//! atomically to the *device-local SQLCipher* database. No server or mailbox.
//!
//! Explicit `send-ratchet` is v2-only; legacy `send` remains distinct.
//! No automatic downgrade and no claim of a production security review.
use aether_core::{verify_olm_prekey, verify_ratchet_receipt, ContactCard, Identity, RatchetReceipt};
use aether_storage::{open_ratchet_connection, retry_delay_ms};
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::path::Path;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use vodozemac::{Curve25519PublicKey, olm::{Account, AccountPickle, OlmMessage, Session, SessionConfig, SessionPickle}};

pub const RATCHET_VERSION: u8 = 2;
pub const MAX_RATCHET_PLAINTEXT: usize = 2_048;
pub const MAX_RATCHET_PACKET_JSON: usize = 16_384;
pub const BUNDLE_LIFETIME_MS: u64 = 24 * 60 * 60 * 1000;
/// Maximum outbound attempt is 60 seconds; expired leases recover after a crash.
/// This bounds ordinary simultaneous sends but does not fence a process paused
/// by the OS beyond the lease duration (receiver remains idempotent).
pub const PEER_DELIVERY_LEASE_MS: u64 = 120_000;

/// Published directly between trusted contacts, never uploaded to a service.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPrekeyBundle {
    pub version: u8,
    pub peer_id: String,
    pub olm_identity_public: String,
    pub one_time_public: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub pinned_identity_signature: String,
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
        { bail!("prekey bundle expired, premature or unreasonably long-lived"); }
        let identity_key: [u8; 32] = hex::decode(&self.olm_identity_public)?
            .try_into().map_err(|_| anyhow::anyhow!("invalid Olm identity public key size"))?;
        let one_time_key: [u8; 32] = hex::decode(&self.one_time_public)?
            .try_into().map_err(|_| anyhow::anyhow!("invalid Olm one-time public key size"))?;
        verify_olm_prekey(pinned, &identity_key, &one_time_key,
            self.issued_at_ms, self.expires_at_ms, &self.pinned_identity_signature)
    }

    fn identity_key(&self) -> Result<Curve25519PublicKey> {
        Ok(Curve25519PublicKey::from_bytes(hex::decode(&self.olm_identity_public)?
            .try_into().map_err(|_| anyhow::anyhow!("bad identity key"))?))
    }
    fn one_time_key(&self) -> Result<Curve25519PublicKey> {
        Ok(Curve25519PublicKey::from_bytes(hex::decode(&self.one_time_public)?
            .try_into().map_err(|_| anyhow::anyhow!("bad one-time key"))?))
    }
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

impl RatchetPacket {
    pub fn sha256(&self) -> Result<String> {
        self.check()?;
        Ok(hex::encode(Sha256::digest(serde_json::to_vec(self)?)))
    }

    fn check(&self) -> Result<()> {
        if self.version != RATCHET_VERSION { bail!("invalid ratchet wire version"); }
        Uuid::parse_str(&self.message_id)?;
        let encoded = serde_json::to_vec(self)?;
        if encoded.len() > MAX_RATCHET_PACKET_JSON { bail!("ratchet packet too large"); }
        Ok(())
    }
    fn authenticate_inner(&self, bytes: &[u8]) -> Result<String> {
        let body: InnerMessage = serde_json::from_slice(bytes).context("bad ratchet inner message")?;
        if body.domain != "AETHER_RATCHET_MESSAGE_V2" || body.message_id != self.message_id
            || body.from != self.from || body.to != self.to
            || body.sent_at_ms != self.sent_at_ms {
            bail!("ratchet ciphertext and routing fields disagree");
        }
        if body.text.is_empty() || body.text.len() > MAX_RATCHET_PLAINTEXT { bail!("invalid plaintext length"); }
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
pub struct RatchetStore { db: Connection }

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
                expires_at_ms INTEGER NOT NULL);"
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
                for name in rows { names.insert(name?); }
            }
            if !names.contains("attempt_count") {
                tx.execute_batch("ALTER TABLE ratchet_outbox ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0")?;
            }
            if !names.contains("next_attempt_ms") {
                tx.execute_batch("ALTER TABLE ratchet_outbox ADD COLUMN next_attempt_ms INTEGER NOT NULL DEFAULT 0")?;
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
        if check != "ok" { bail!("local encrypted database failed SQLite quick_check"); }
        let mut result = RatchetAudit::default();
        {
            let mut stmt = self.db.prepare(
                "SELECT message_id,peer_id,packet_json FROM ratchet_outbox"
            )?;
            let rows = stmt.query_map([], |row| Ok((
                row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?
            )))?;
            for row in rows {
                let (id, peer, json) = row?;
                let packet: RatchetPacket = serde_json::from_str(&json)
                    .context("cannot deserialize queued v2 message")?;
                packet.check()?;
                if packet.message_id != id || packet.to != peer {
                    bail!("outbox row identity disagrees with stored ciphertext metadata");
                }
                result.outbox_packets += 1;
            }
        }
        {
            let mut stmt = self.db.prepare(
                "SELECT message_id,peer_id,packet_json FROM ratchet_inbox"
            )?;
            let rows = stmt.query_map([], |row| Ok((
                row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?
            )))?;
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
            let mut stmt = self.db.prepare("SELECT pickle_json FROM ratchet_accounts")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            for row in rows {
                let _: AccountPickle = serde_json::from_str(&row?)
                    .context("unreadable local Olm account pickle")?;
                result.accounts += 1;
            }
        }
        {
            let mut stmt = self.db.prepare("SELECT pickle_json FROM ratchet_sessions")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            for row in rows {
                let _ = session_from_json(&row?)
                    .context("unreadable local Olm session pickle")?;
                result.sessions += 1;
            }
        }
        {
            let mut stmt = self.db.prepare("SELECT bundle_json FROM ratchet_prekeys")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            for row in rows {
                let _: SignedPrekeyBundle = serde_json::from_str(&row?)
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
            params![owner, serde_json::to_string(&Account::new().pickle())?]
        )?;
        Ok(())
    }

    /// Publish a fresh one-time prekey signed by the existing pinned identity.
    /// Updating the account and issuing the bundle are one transaction.
    pub fn create_prekey_bundle(&mut self, owner: &Identity, now_ms: u64) -> Result<SignedPrekeyBundle> {
        let id = owner.contact_card()?.id;
        let expires_at_ms = now_ms.checked_add(BUNDLE_LIFETIME_MS).context("timestamp overflow")?;
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut account = load_account(&tx, &id)?;
        let previously_published: std::collections::HashSet<_> =
            account.one_time_keys().values().copied().collect();
        account.generate_one_time_keys(1);
        let one_time = account.one_time_keys().values().copied()
            .find(|key| !previously_published.contains(key))
            .context("Olm failed to generate a fresh one-time key")?;
        let identity_public = account.curve25519_key();
        let bundle = SignedPrekeyBundle {
            version: RATCHET_VERSION,
            peer_id: id.clone(),
            olm_identity_public: hex::encode(identity_public.to_bytes()),
            one_time_public: hex::encode(one_time.to_bytes()),
            issued_at_ms: now_ms,
            expires_at_ms,
            pinned_identity_signature: owner.sign_olm_prekey(
                &identity_public.to_bytes(), &one_time.to_bytes(), now_ms, expires_at_ms)?,
        };
        account.mark_keys_as_published();
        save_account(&tx, &id, &account)?;
        tx.execute(
            "INSERT INTO ratchet_prekeys(peer_id,bundle_json,issued_at_ms) VALUES (?1,?2,?3)
             ON CONFLICT(peer_id) DO UPDATE SET bundle_json=excluded.bundle_json,
             issued_at_ms=excluded.issued_at_ms",
            params![id, serde_json::to_string(&bundle)?, now_ms],
        )?;
        tx.commit()?;
        Ok(bundle)
    }

    /// Import only a signed bundle from a previously pinned contact.
    /// Declines older key advertisements rather than rolling back to stale keys.
    pub fn import_prekey(
        &mut self, pinned: &ContactCard, bundle: &SignedPrekeyBundle, now_ms: u64,
    ) -> Result<()> {
        bundle.verify(pinned, now_ms)?;
        // MVP 1.6: reserve the SQLCipher writer BEFORE comparing the current
        // signed prekey and replacing it. A read-then-write across separate
        // transactions allowed two local import processes to race, causing a
        // rollback to an older (but otherwise valid) peer prekey.
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prior: Option<String> = tx.query_row(
            "SELECT bundle_json FROM ratchet_prekeys WHERE peer_id=?1",
            params![pinned.id], |r| r.get(0),
        ).optional()?;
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
            params![pinned.id, serde_json::to_string(bundle)?, bundle.issued_at_ms],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn cached_prekey(&self, pinned: &ContactCard, now_ms: u64) -> Result<SignedPrekeyBundle> {
        let encoded: String = self.db.query_row(
            "SELECT bundle_json FROM ratchet_prekeys WHERE peer_id=?1",
            params![pinned.id], |r| r.get(0),
        ).context("missing peer prekey: import a verified signed prekey bundle")?;
        let bundle: SignedPrekeyBundle = serde_json::from_str(&encoded)?;
        bundle.verify(pinned, now_ms)?;
        Ok(bundle)
    }

    /// Verify signature and pinned identity without checking expiry. This is
    /// allowed ONLY for packets in an already-established local Olm session;
    /// a brand-new session still requires an unexpired prekey.
    pub fn cached_signed_prekey(&self, pinned: &ContactCard) -> Result<SignedPrekeyBundle> {
        let encoded: String = self.db.query_row(
            "SELECT bundle_json FROM ratchet_prekeys WHERE peer_id=?1",
            params![pinned.id], |r| r.get(0),
        ).context("missing signed prekey; exchange and import a peer bundle")?;
        let bundle: SignedPrekeyBundle = serde_json::from_str(&encoded)?;
        bundle.verify(pinned, bundle.issued_at_ms)?;
        Ok(bundle)
    }

    /// Queue one v2 packet using a previously imported, authenticated bundle.
    /// The local account must already have published its own prekey bundle.
    pub fn queue_with_cached_prekey(
        &mut self, sender: &Identity, pinned_recipient: &ContactCard,
        plaintext: &str, now_ms: u64,
    ) -> Result<RatchetPacket> {
        let own = sender.contact_card()?;
        self.cached_signed_prekey(&own)?;
        let recipient_bundle = self.cached_signed_prekey(pinned_recipient)?;
        self.queue_outgoing(sender, pinned_recipient, &recipient_bundle, plaintext, now_ms)
    }

    /// Encrypt ONCE and persist both advanced ratchet state and ciphertext in
    /// the same transaction. If the process crashes before commit, neither is
    /// visible. Never re-encrypt a queued packet during retransmission.
    pub fn queue_outgoing(
        &mut self, sender: &Identity, pinned_recipient: &ContactCard,
        recipient_bundle: &SignedPrekeyBundle, plaintext: &str, now_ms: u64,
    ) -> Result<RatchetPacket> {
        if plaintext.is_empty() || plaintext.len() > MAX_RATCHET_PLAINTEXT {
            bail!("message must be 1..=2048 UTF-8 bytes");
        }
        let from = sender.contact_card()?.id;
        let to = pinned_recipient.id.clone();
        if from == to { bail!("self-message not supported in lab"); }
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<String> = tx.query_row(
            "SELECT pickle_json FROM ratchet_sessions WHERE owner_id=?1 AND peer_id=?2",
            params![from, to], |r| r.get(0),
        ).optional()?;
        let mut session = match existing {
            Some(text) => {
                recipient_bundle.verify(pinned_recipient, recipient_bundle.issued_at_ms)?;
                session_from_json(&text)?
            }
            None => {
                recipient_bundle.verify(pinned_recipient, now_ms)?;
                load_account(&tx, &from)?.create_outbound_session(
                SessionConfig::version_1(), recipient_bundle.identity_key()?,
                recipient_bundle.one_time_key()?)?
            }
        };
        let inner = InnerMessage {
            domain: "AETHER_RATCHET_MESSAGE_V2".to_owned(),
            message_id: Uuid::new_v4().to_string(), from: from.clone(), to: to.clone(),
            sent_at_ms: now_ms, text: plaintext.into(),
        };
        let olm_message = session.encrypt(serde_json::to_vec(&inner)?)?;
        let packet = RatchetPacket {
            version: RATCHET_VERSION, message_id: inner.message_id,
            from: from.clone(), to: to.clone(), sent_at_ms: now_ms, olm_message,
        };
        packet.check()?;
        save_session(&tx, &from, &to, &session)?;
        tx.execute(
            "INSERT INTO ratchet_outbox(message_id,peer_id,packet_json) VALUES (?1,?2,?3)",
            params![packet.message_id, to, serde_json::to_string(&packet)?],
        )?;
        tx.commit()?;
        Ok(packet)
    }

    /// Repeated receipt/lost-ACK deliveries are idempotent and do not advance
    /// the ratchet. The *pinned* sender bundle is verified, never TOFU.
    pub fn accept_incoming(
        &mut self, recipient: &Identity, pinned_sender: &ContactCard,
        sender_bundle: &SignedPrekeyBundle, packet: &RatchetPacket,
        now_ms: u64,
    ) -> Result<(String, bool)> {
        packet.check()?;
        let recipient_id = recipient.contact_card()?.id;
        if packet.from != pinned_sender.id || packet.to != recipient_id {
            bail!("unexpected ratchet sender or recipient");
        }
        let serialized = serde_json::to_string(packet)?;
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let previous: Option<(String, String)> = tx.query_row(
            "SELECT packet_json,plaintext FROM ratchet_inbox WHERE message_id=?1",
            params![packet.message_id], |r| Ok((r.get(0)?, r.get(1)?)),
        ).optional()?;
        if let Some((old_packet, old_plaintext)) = previous {
            if old_packet != serialized { bail!("altered duplicate ratchet packet"); }
            return Ok((old_plaintext, false));
        }
        let existing: Option<String> = tx.query_row(
            "SELECT pickle_json FROM ratchet_sessions WHERE owner_id=?1 AND peer_id=?2",
            params![recipient_id, packet.from], |r| r.get(0),
        ).optional()?;
        let (session, bytes) = if let Some(json) = existing {
            sender_bundle.verify(pinned_sender, sender_bundle.issued_at_ms)?;
            let mut session = session_from_json(&json)?;
            let plaintext = session.decrypt(&packet.olm_message)?;
            (session, plaintext)
        } else {
            sender_bundle.verify(pinned_sender, now_ms)?;
            let mut account = load_account(&tx, &recipient_id)?;
            let OlmMessage::PreKey(prekey) = &packet.olm_message else {
                bail!("first packet must be an Olm pre-key message");
            };
            let result = account.create_inbound_session(
                SessionConfig::version_1(), sender_bundle.identity_key()?, prekey)?;
            save_account(&tx, &recipient_id, &account)?;
            (result.session, result.plaintext)
        };
        let text = packet.authenticate_inner(&bytes)?;
        save_session(&tx, &recipient_id, &packet.from, &session)?;
        tx.execute(
            "INSERT INTO ratchet_inbox(message_id,peer_id,packet_json,plaintext) VALUES (?1,?2,?3,?4)",
            params![packet.message_id, packet.from, serialized, text],
        )?;
        tx.commit()?;
        Ok((text, true))
    }

    pub fn queued_packet(&self, message_id: &str) -> Result<RatchetPacket> {
        let encoded: String = self.db.query_row(
            "SELECT packet_json FROM ratchet_outbox WHERE message_id=?1 AND status='queued'",
            params![message_id], |r| r.get(0),
        )?;
        let packet: RatchetPacket = serde_json::from_str(&encoded)?;
        packet.check()?;
        Ok(packet)
    }

    /// Only return packets previously committed to the local encrypted outbox.
    pub fn pending_packets(&self, to: &str, limit: usize) -> Result<Vec<RatchetPacket>> {
        let mut statement = self.db.prepare(
            "SELECT packet_json FROM ratchet_outbox WHERE peer_id=?1 AND status='queued'
             ORDER BY rowid LIMIT ?2"
        )?;
        let rows = statement.query_map(params![to, limit.min(32) as i64], |r| r.get::<_, String>(0))?;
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
    pub fn try_acquire_peer_lease(
        &self, peer_id: &str, token: &str, now_ms: u64,
    ) -> Result<bool> {
        if peer_id.is_empty() || Uuid::parse_str(token).is_err() {
            bail!("invalid peer or ratchet delivery lease token");
        }
        let expires_at_ms = now_ms
            .checked_add(PEER_DELIVERY_LEASE_MS)
            .context("lease timestamp overflow")?;
        if expires_at_ms > i64::MAX as u64 { bail!("lease timestamp out of range"); }
        let changed = self.db.execute(
            "INSERT INTO ratchet_peer_leases (peer_id,lease_token,expires_at_ms)
             VALUES (?1,?2,?3)
             ON CONFLICT(peer_id) DO UPDATE SET
                 lease_token=excluded.lease_token,
                 expires_at_ms=excluded.expires_at_ms
             WHERE ratchet_peer_leases.expires_at_ms <= ?4",
            params![peer_id, token, expires_at_ms as i64,
                    now_ms.min(i64::MAX as u64) as i64],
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
        let encoded: Option<String> = self.db.query_row(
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
        ).optional()?;
        encoded.map(|json| {
            let packet: RatchetPacket = serde_json::from_str(&json)?;
            packet.check()?;
            Ok(packet)
        }).transpose()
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
             ORDER BY ro.next_attempt_ms ASC, ro.rowid ASC LIMIT ?2"
        )?;
        let rows = stmt.query_map(params![now_ms.min(i64::MAX as u64) as i64,
            limit.min(16) as i64], |r| r.get::<_, String>(0))?;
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
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old: Option<i64> = tx.query_row(
            "SELECT attempt_count FROM ratchet_outbox
             WHERE message_id=?1 AND status='queued'",
            params![message_id], |r| r.get(0),
        ).optional()?;
        let Some(old) = old else { return Ok(None); };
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
        self.db.query_row(
            "SELECT attempt_count,next_attempt_ms FROM ratchet_outbox WHERE message_id=?1",
            params![message_id], |r| Ok((r.get::<_, u32>(0)?, r.get::<_, u64>(1)?)),
        ).optional().map_err(Into::into)
    }

    /// Signed acknowledgements are verified against the pinned recipient and
    /// immutable packet bytes BEFORE changing any delivery state.
    pub fn accept_delivery_receipt(
        &mut self, message_id: &str, recipient: &ContactCard,
        receipt: &RatchetReceipt,
    ) -> Result<()> {
        // Multiple local processes may receive the same valid signed ACK.
        // Verify against the persisted ciphertext even if another process
        // already committed 'delivered', then update only a queued row.
        let encoded: String = self.db.query_row(
            "SELECT packet_json FROM ratchet_outbox WHERE message_id=?1",
            params![message_id], |r| r.get(0),
        )?;
        let packet: RatchetPacket = serde_json::from_str(&encoded)?;
        packet.check()?;
        verify_ratchet_receipt(
            receipt, &packet.message_id, &packet.from, recipient, &packet.sha256()?,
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
        let mut stmt = self.db.prepare(
            "SELECT message_id,peer_id,plaintext FROM ratchet_inbox ORDER BY rowid"
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect::<rusqlite::Result<Vec<_>>>().map_err(Into::into)
    }

    pub fn counts(&self) -> Result<(i64, i64, i64)> {
        let queued = self.db.query_row(
            "SELECT COUNT(*) FROM ratchet_outbox WHERE status='queued'", [], |r| r.get(0))?;
        let delivered = self.db.query_row(
            "SELECT COUNT(*) FROM ratchet_outbox WHERE status='delivered'", [], |r| r.get(0))?;
        Ok((queued, delivered, self.inbox_count()?))
    }

    /// A higher layer MUST verify a signed recipient receipt before calling.
    /// This lab API deliberately has no unauthenticated mark-delivered method.
    pub fn inbox_count(&self) -> Result<i64> {
        Ok(self.db.query_row("SELECT COUNT(*) FROM ratchet_inbox", [], |r| r.get(0))?)
    }
}

fn load_account(tx: &Transaction<'_>, id: &str) -> Result<Account> {
    let text: String = tx.query_row(
        "SELECT pickle_json FROM ratchet_accounts WHERE owner_id=?1",
        params![id], |r| r.get(0),
    ).context("ratchet account not initialized")?;
    Ok(Account::from_pickle(serde_json::from_str::<AccountPickle>(&text)?))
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
    Ok(Session::from_pickle(serde_json::from_str::<SessionPickle>(text)?))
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
    use tempfile::tempdir;

    #[test]
    fn opening_legacy_v13_database_adds_retry_fields_without_losing_ciphertext() -> Result<()> {
        let owner = Identity::generate();
        let dir = tempdir()?;
        {
            let old = open_ratchet_connection(dir.path(), &owner)?;
            old.execute_batch("CREATE TABLE ratchet_outbox (
                message_id TEXT PRIMARY KEY, peer_id TEXT NOT NULL,
                packet_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued'
                CHECK(status IN ('queued','delivered')))")?;
            old.execute("INSERT INTO ratchet_outbox(message_id,peer_id,packet_json)
                VALUES ('old-packet','old-contact','immutable-ciphertext')", [])?;
        }
        let upgraded = RatchetStore::open(dir.path(), &owner)?;
        let (attempts, next) = upgraded.retry_metadata("old-packet")?.unwrap();
        assert_eq!((attempts, next), (0, 0));
        let original: String = upgraded.db.query_row(
            "SELECT packet_json FROM ratchet_outbox WHERE message_id='old-packet'",
            [], |r| r.get(0),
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
            peer, &owner_b, start + PEER_DELIVERY_LEASE_MS - 1
        )?);
        // Recovery after a process crashes. Token fencing prevents the stale
        // process from deleting the newer owner's lease.
        assert!(store_b.try_acquire_peer_lease(
            peer, &owner_b, start + PEER_DELIVERY_LEASE_MS
        )?);
        assert!(!store_a.release_peer_lease(peer, &owner_a)?);
        assert!(!store_a.try_acquire_peer_lease(
            peer, &owner_a, start + PEER_DELIVERY_LEASE_MS + 1
        )?);
        assert!(store_b.release_peer_lease(peer, &owner_b)?);
        assert!(store_a.try_acquire_peer_lease(
            peer, &owner_a, start + PEER_DELIVERY_LEASE_MS + 1
        )?);
        assert!(store_a.release_peer_lease(peer, &owner_a)?);
        assert!(!store_a.release_peer_lease(peer, &owner_a)?);
        assert!(store_a.try_acquire_peer_lease(peer, &owner_a, start + PEER_DELIVERY_LEASE_MS + 2)?);
        assert!(store_a.release_peer_lease(peer, &owner_a)?);
        assert!(store_a.try_acquire_peer_lease("another-peer", &owner_a, start + PEER_DELIVERY_LEASE_MS + 2)?);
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
        assert_eq!(serde_json::to_string(&other.queued_packet(&message.message_id)?)?, original);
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
        let three = a.queue_outgoing(&alice, &carol.contact_card()?, &carol_bundle, "third", 1_003)?;
        let initially = a.due_packets(2_000, 16)?;
        assert_eq!(initially.len(), 2); // oldest Bob + oldest Carol
        assert!(initially.iter().any(|p| p.message_id == one.message_id));
        assert!(initially.iter().any(|p| p.message_id == three.message_id));
        assert!(!initially.iter().any(|p| p.message_id == two.message_id));
        let original = serde_json::to_string(&a.queued_packet(&one.message_id)?)?;
        let deadline = a.defer_packet(&one.message_id, 2_000)?.unwrap();
        assert!(deadline > 2_000);
        assert!(!a.due_packets(2_001, 16)?.iter().any(|p| p.to == bob.contact_card().unwrap().id));
        assert!(a.due_head_for(&bob.contact_card()?.id, 2_001)?.is_none());
        drop(a);
        let mut reopened = RatchetStore::open(alice_dir.path(), &alice)?;
        assert_eq!(reopened.retry_metadata(&one.message_id)?, Some((1, deadline)));
        assert_eq!(serde_json::to_string(&reopened.queued_packet(&one.message_id)?)?, original);
        // An authenticated, changed route may explicitly wake this peer.
        assert_eq!(reopened.wake_peer(&bob.contact_card()?.id, 2_005)?, 1);
        assert_eq!(reopened.retry_metadata(&one.message_id)?, Some((1, 2_005)));
        let due = reopened.due_packets(2_005, 16)?;
        assert!(due.iter().any(|p| p.message_id == one.message_id));
        assert!(!due.iter().any(|p| p.message_id == two.message_id));
        let receipt = aether_core::sign_ratchet_receipt(
            &bob, &one.message_id, &one.from, &one.sha256()?,
        )?;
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
        assert!(bundle.verify(&identity.contact_card()?, 1000 + BUNDLE_LIFETIME_MS + 1).is_err());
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
        let mut packet = a.queue_outgoing(&alice, &bob.contact_card()?, &bob_bundle, "secret", 200)?;
        packet.message_id = Uuid::new_v4().to_string();
        assert!(b.accept_incoming(&bob, &alice.contact_card()?, &alice_bundle, &packet, 200).is_err());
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
            (sender.create_prekey_bundle(&bob, 1_000)?,
             sender.create_prekey_bundle(&bob, 2_000)?)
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
        let packet = store.queue_outgoing(&alice, &bob.contact_card()?,
            &bundle, "offline secret", 1_050)?;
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

}
