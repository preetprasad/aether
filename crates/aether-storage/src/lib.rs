//! Per-device SQLite persistence. NO central service or server database.
//! Only encrypted envelopes enter message rows; keys remain in the local profile.
mod cipher;
use aether_core::{ContactCard, Envelope, Identity};
use anyhow::{bail, Context, Result};
pub use cipher::migrate_storage;
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::{
    net::SocketAddr,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub struct LocalStore {
    db: Connection,
    /// Per-profile secret for purge tombstones (derived from the device key).
    tombstone_key: zeroize::Zeroizing<[u8; 32]>,
}

/// A purged message id stays rejected this long. The protocol has no envelope
/// acceptance window, so this is a bound, not a proof: a replay after expiry
/// would be stored again.
const TOMBSTONE_TTL_MS: u64 = 400 * 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub queued: u64,
    pub delivered: u64,
    pub received: u64,
}

#[derive(Debug, Clone)]
pub struct DueDelivery {
    pub envelope: Envelope,
    /// Backwards-compatible first selected address; use `routes` for failover.
    pub address: String,
    pub routes: Vec<PeerRoute>,
    pub previous_attempts: u32,
}

/// Routes are addresses, not identities. The pinned contact key remains the
/// sole authority for authenticating the recipient's delivery receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRoute {
    pub name: String,
    pub scheme: String,
    pub address: String,
    /// Smaller priorities are attempted first. Ties use a stable name ordering.
    pub priority: u32,
}

/// Same cap the file-based contact folder used for local discovery.
const MAX_CONTACTS: i64 = 128;
const MAX_BACKOFF_MS: u64 = 60_000;
const INITIAL_BACKOFF_MS: u64 = 1_000;

fn current_time_ms() -> Result<u64> {
    Ok(u64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
    )?)
}

/// 1s, 2s, 4s, ..., capped at 60s with up to 20% deterministic jitter.
/// The same message gets consistent jitter across device restarts.
pub fn retry_delay_ms(failed_attempts: u32, message_id: &str) -> u64 {
    let exponent = failed_attempts.saturating_sub(1).min(16);
    let base = INITIAL_BACKOFF_MS
        .saturating_mul(1u64 << exponent)
        .min(MAX_BACKOFF_MS);
    // Deterministic, non-cryptographic desynchronization; not used in security decisions.
    let hash = message_id.bytes().fold(0xcbf29ce484222325u64, |n, b| {
        (n ^ u64::from(b)).wrapping_mul(0x100000001b3)
    });
    base.saturating_add(hash % (base / 5 + 1))
}

impl LocalStore {
    /// Only use a profile directory controlled by this device's user.
    pub fn open(profile_dir: &Path, identity: &Identity) -> Result<Self> {
        let db = cipher::open_encrypted(profile_dir, identity)?;
        db.execute_batch(
            "PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS envelopes (
                 message_id TEXT PRIMARY KEY,
                 direction TEXT NOT NULL CHECK(direction IN ('in', 'out')),
                 peer_id TEXT NOT NULL,
                 envelope_json TEXT NOT NULL,
                 status TEXT NOT NULL CHECK(status IN ('queued', 'delivered', 'received')),
                 sent_at_ms INTEGER NOT NULL,
                 attempt_count INTEGER NOT NULL DEFAULT 0,
                 next_attempt_ms INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS contacts (
                 id TEXT PRIMARY KEY,
                 card_json TEXT NOT NULL,
                 pinned_at_ms INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS peer_endpoints (
                 peer_id TEXT PRIMARY KEY,
                 address TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS peer_routes (
                 peer_id TEXT NOT NULL,
                 name TEXT NOT NULL,
                 scheme TEXT NOT NULL CHECK(scheme IN ('tcp','udp')),
                 address TEXT NOT NULL,
                 priority INTEGER NOT NULL CHECK(priority BETWEEN 0 AND 100000),
                 expires_at_ms INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY(peer_id,name)
             );
             CREATE INDEX IF NOT EXISTS peer_route_order
                ON peer_routes(peer_id, priority, name);
             CREATE TABLE IF NOT EXISTS purged_ids (
                 tag BLOB PRIMARY KEY,
                 expires_at_ms INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS outgoing_queue
               ON envelopes(direction, status, peer_id, sent_at_ms);",
        )?;
        // Idempotent migrations for existing MVP 0.2 device databases.
        // Never delete/rewrite previous messages during migration.
        for (column, definition) in [
            ("attempt_count", "INTEGER NOT NULL DEFAULT 0"),
            ("next_attempt_ms", "INTEGER NOT NULL DEFAULT 0"),
            // Local wall-clock time the row was stored (0 = unknown, stamped on first purge).
            ("stored_at_ms", "INTEGER NOT NULL DEFAULT 0"),
        ] {
            let names = {
                let mut stmt = db.prepare("PRAGMA table_info(envelopes)")?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            if !names.iter().any(|name| name == column) {
                db.execute_batch(&format!(
                    "ALTER TABLE envelopes ADD COLUMN {column} {definition}"
                ))?;
            }
        }
        // v0.7: manually pinned routes never expire; discovered routes expire.
        // Adding this column is an in-place local SQLCipher schema upgrade.
        let route_columns = {
            let mut stmt = db.prepare("PRAGMA table_info(peer_routes)")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        if !route_columns.iter().any(|column| column == "expires_at_ms") {
            db.execute_batch(
                "ALTER TABLE peer_routes ADD COLUMN expires_at_ms INTEGER NOT NULL DEFAULT 0",
            )?;
        }
        // v0.3 stored one TCP endpoint per peer. Retain the original table
        // for older CLI callers and migrate that address without deletion.
        db.execute_batch(
            "INSERT OR IGNORE INTO peer_routes(peer_id,name,scheme,address,priority)
             SELECT peer_id,'legacy-tcp','tcp',address,100 FROM peer_endpoints;
             CREATE INDEX IF NOT EXISTS due_outgoing
              ON envelopes(direction, status, next_attempt_ms, sent_at_ms);",
        )?;
        // Domain-separated from the SQLCipher key so the tag key is not the DB key.
        let mut h = Sha256::new();
        h.update(b"AETHER_PURGE_TOMBSTONE_V1");
        h.update(&identity.local_database_key()?[..]);
        let tombstone_key = zeroize::Zeroizing::new(<[u8; 32]>::from(h.finalize()));
        Ok(Self { db, tombstone_key })
    }

    /// Pin a verified contact card inside the encrypted database. Re-pinning an
    /// identical card is a no-op; a different card under the same ID is refused.
    pub fn pin_contact(&self, card: &ContactCard) -> Result<()> {
        self.import_contacts(std::slice::from_ref(card)).map(|_| ())
    }

    /// Atomically pin many cards (all or nothing). Every card must pass
    /// `ContactCard::verify`. Returns how many were newly inserted.
    pub fn import_contacts(&self, cards: &[ContactCard]) -> Result<usize> {
        let now = i64::try_from(current_time_ms()?)?;
        let tx = self.db.unchecked_transaction()?;
        let mut inserted = 0;
        for card in cards {
            card.verify()?;
            validate_peer_id(&card.id)?;
            let json = serde_json::to_string(card)?;
            match self.stored_contact_json(&card.id)? {
                Some(existing) => {
                    let existing: ContactCard = serde_json::from_str(&existing)?;
                    if existing.is_pq() && !card.is_pq() {
                        bail!(
                            "refusing to downgrade a PQ-pinned contact to a classical (v1/v2) card"
                        );
                    }
                    if existing != *card {
                        // The only allowed change: the same identity and X25519
                        // key gaining a signed ML-KEM key (v1/v2 -> v3 upgrade).
                        if existing.is_pq()
                            || !card.is_pq()
                            || existing.signing_public != card.signing_public
                            || existing.encryption_public != card.encryption_public
                        {
                            bail!("pinned identity already exists with different keys");
                        }
                        self.db.execute(
                            "UPDATE contacts SET card_json=?2 WHERE id=?1",
                            params![card.id, json],
                        )?;
                    }
                }
                None => {
                    let count: i64 =
                        self.db
                            .query_row("SELECT COUNT(*) FROM contacts", [], |r| r.get(0))?;
                    if count >= MAX_CONTACTS {
                        bail!("maximum {MAX_CONTACTS} contacts supported by local discovery");
                    }
                    self.db.execute(
                        "INSERT INTO contacts(id,card_json,pinned_at_ms) VALUES (?1,?2,?3)",
                        params![card.id, json, now],
                    )?;
                    inserted += 1;
                }
            }
        }
        tx.commit()?;
        Ok(inserted)
    }

    fn stored_contact_json(&self, id: &str) -> Result<Option<String>> {
        Ok(self
            .db
            .query_row(
                "SELECT card_json FROM contacts WHERE id=?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// A stored card is re-verified on every read; a corrupted row fails closed.
    pub fn contact(&self, id: &str) -> Result<Option<ContactCard>> {
        validate_peer_id(id)?;
        let Some(json) = self.stored_contact_json(id)? else {
            return Ok(None);
        };
        let card: ContactCard = serde_json::from_str(&json)?;
        card.verify()?;
        if card.id != id {
            bail!("stored contact card and fingerprint mismatch");
        }
        Ok(Some(card))
    }

    pub fn contacts(&self) -> Result<Vec<ContactCard>> {
        let mut stmt = self
            .db
            .prepare("SELECT id FROM contacts ORDER BY pinned_at_ms, id LIMIT ?1")?;
        let ids = stmt
            .query_map(params![MAX_CONTACTS], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        ids.iter()
            .map(|id| self.contact(id)?.context("contact vanished while listing"))
            .collect()
    }

    /// Save ciphertext BEFORE attempting network I/O.
    pub fn queue_outgoing(&self, envelope: &Envelope) -> Result<()> {
        aether_core::protocol::validate_envelope(envelope)?;
        self.db.execute(
            "INSERT INTO envelopes(message_id,direction,peer_id,envelope_json,status,sent_at_ms,stored_at_ms)
             VALUES (?1,'out',?2,?3,'queued',?4,?5)",
            params![
                envelope.message_id,
                envelope.to,
                serde_json::to_string(envelope)?,
                i64::try_from(envelope.sent_at_ms)?,
                i64::try_from(current_time_ms()?)?
            ],
        )?;
        Ok(())
    }

    /// Called only AFTER decrypting and authenticating using a pinned contact.
    /// Duplicate deliveries are acknowledged without storing a second copy.
    pub fn accept_incoming(&self, envelope: &Envelope) -> Result<bool> {
        if self.is_tombstoned(&envelope.message_id)? {
            return Ok(false); // purged earlier: a replay, not a new message
        }
        let serialized = serde_json::to_string(envelope)?;
        let inserted = self.db.execute(
            "INSERT OR IGNORE INTO envelopes(message_id,direction,peer_id,envelope_json,status,sent_at_ms,stored_at_ms)
             VALUES (?1,'in',?2,?3,'received',?4,?5)",
            params![
                envelope.message_id,
                envelope.from,
                serialized,
                i64::try_from(envelope.sent_at_ms)?,
                i64::try_from(current_time_ms()?)?
            ],
        )?;
        if inserted == 1 {
            return Ok(true);
        }
        let existing: Option<String> = self
            .db
            .query_row(
                "SELECT envelope_json FROM envelopes WHERE message_id=?1",
                params![envelope.message_id],
                |row| row.get(0),
            )
            .optional()?;
        match existing {
            Some(previous) if previous == serialized => Ok(false),
            _ => bail!("message ID collision or altered retransmission"),
        }
    }

    pub fn queued_for(&self, recipient_id: &str) -> Result<Vec<Envelope>> {
        let mut stmt = self.db.prepare(
            "SELECT envelope_json FROM envelopes
             WHERE direction='out' AND status='queued' AND peer_id=?1
             ORDER BY sent_at_ms, message_id",
        )?;
        let rows = stmt.query_map(params![recipient_id], |r| r.get::<_, String>(0))?;
        let mut result = Vec::new();
        for row in rows {
            result.push(serde_json::from_str(&row?)?);
        }
        Ok(result)
    }

    /// A caller names each route so priorities/addresses can be changed
    /// without touching identity keys or any queued encrypted envelopes.
    pub fn upsert_route(
        &self,
        peer_id: &str,
        name: &str,
        scheme: &str,
        address: &str,
        priority: u32,
    ) -> Result<()> {
        self.store_route(
            peer_id,
            name,
            scheme,
            address,
            priority,
            0,
            current_time_ms()?,
        )?;
        Ok(())
    }

    /// Short-lived addresses learned from signed announcements by pinned peers.
    /// No peer identity, ciphertext or key is written to a central service.
    /// Returns true only if a route is new, different or previously expired.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_discovered_route(
        &self,
        peer_id: &str,
        name: &str,
        scheme: &str,
        address: &str,
        priority: u32,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<bool> {
        if !(5_000..=120_000).contains(&ttl_ms) {
            bail!("invalid discovered-route TTL");
        }
        let expiry = now_ms
            .checked_add(ttl_ms)
            .context("route expiry overflow")?;
        self.store_route(
            peer_id,
            name,
            scheme,
            address,
            priority,
            i64::try_from(expiry)?,
            now_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn store_route(
        &self,
        peer_id: &str,
        name: &str,
        scheme: &str,
        address: &str,
        priority: u32,
        expiry: i64,
        now_ms: u64,
    ) -> Result<bool> {
        validate_peer_id(peer_id)?;
        validate_route_name(name)?;
        if !matches!(scheme, "tcp" | "udp") {
            bail!("unsupported transport: {scheme}");
        }
        if priority > 100_000 {
            bail!("priority must be 0..=100000");
        }
        let address = if scheme == "tcp" {
            normalize_tcp_address(address)?
        } else {
            let socket: SocketAddr = address
                .parse()
                .context("route must be numeric IP:port (or [IPv6]:port)")?;
            if socket.port() == 0 {
                bail!("route port cannot be zero");
            }
            socket.to_string()
        };
        let address = address.as_str();
        let previous: Option<(String, String, u32, i64)> = self.db.query_row(
            "SELECT scheme,address,priority,expires_at_ms FROM peer_routes WHERE peer_id=?1 AND name=?2",
            params![peer_id,name], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
        ).optional()?;
        let updated_path = match previous {
            None => true,
            Some((old_scheme, old_address, old_priority, old_expiry)) => {
                old_scheme != scheme
                    || old_address != address
                    || old_priority != priority
                    || (old_expiry != 0 && old_expiry <= i64::try_from(now_ms)?)
            }
        };
        self.db.execute(
            "INSERT INTO peer_routes(peer_id,name,scheme,address,priority,expires_at_ms)
             VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(peer_id,name) DO UPDATE SET
               scheme=excluded.scheme,address=excluded.address,
               priority=excluded.priority,expires_at_ms=excluded.expires_at_ms",
            params![peer_id, name, scheme, address, priority, expiry],
        )?;
        // Identical periodic advertisements must not defeat retry backoff.
        if updated_path {
            self.db.execute(
                "UPDATE envelopes SET next_attempt_ms=0 WHERE peer_id=?1 AND direction='out' AND status='queued'",
                params![peer_id],
            )?;
        }
        Ok(updated_path)
    }

    pub fn remove_route(&self, peer_id: &str, name: &str) -> Result<()> {
        validate_peer_id(peer_id)?;
        validate_route_name(name)?;
        self.db.execute(
            "DELETE FROM peer_routes WHERE peer_id=?1 AND name=?2",
            params![peer_id, name],
        )?;
        // Old endpoint table is legacy only; don't resurrect deleted routes after restart.
        if name == "legacy-tcp" {
            self.db.execute(
                "DELETE FROM peer_endpoints WHERE peer_id=?1",
                params![peer_id],
            )?;
        }
        Ok(())
    }

    pub fn routes_for(&self, peer_id: &str) -> Result<Vec<PeerRoute>> {
        validate_peer_id(peer_id)?;
        let mut stmt = self.db.prepare(
            "SELECT name,scheme,address,priority FROM peer_routes
             WHERE peer_id=?1 AND (expires_at_ms=0 OR expires_at_ms>?2)
             ORDER BY priority,name",
        )?;
        let rows = stmt.query_map(
            params![peer_id, i64::try_from(current_time_ms()?)?],
            |row| {
                Ok(PeerRoute {
                    name: row.get(0)?,
                    scheme: row.get(1)?,
                    address: row.get(2)?,
                    priority: row.get(3)?,
                })
            },
        )?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Legacy v0.3 CLI API: saves one named TCP route without deleting others.
    pub fn set_peer_endpoint(&self, peer_id: &str, address: &str) -> Result<()> {
        self.upsert_route(peer_id, "legacy-tcp", "tcp", address, 100)?;
        self.db.execute(
            "INSERT INTO peer_endpoints(peer_id,address) VALUES (?1,?2)
             ON CONFLICT(peer_id) DO UPDATE SET address=excluded.address",
            params![peer_id, address],
        )?;
        Ok(())
    }

    pub fn peer_endpoint(&self, peer_id: &str) -> Result<Option<String>> {
        validate_peer_id(peer_id)?;
        self.db
            .query_row(
                "SELECT address FROM peer_routes WHERE peer_id=?1 AND name='legacy-tcp'",
                params![peer_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    /// List up to `limit` queued envelopes with a configured address whose
    /// persisted retry deadlines have elapsed.
    pub fn due_outgoing(&self, now_ms: u64, limit: usize) -> Result<Vec<DueDelivery>> {
        let mut stmt = self.db.prepare(
            "SELECT e.envelope_json, e.attempt_count
             FROM envelopes e
             WHERE e.direction='out' AND e.status='queued' AND e.next_attempt_ms <= ?1
               AND EXISTS (SELECT 1 FROM peer_routes p WHERE p.peer_id=e.peer_id
                           AND (p.expires_at_ms=0 OR p.expires_at_ms>?1))
             ORDER BY e.next_attempt_ms, e.sent_at_ms, e.message_id LIMIT ?2",
        )?;
        let limit = i64::try_from(limit.min(256))?;
        let now = i64::try_from(now_ms)?;
        let rows = stmt.query_map(params![now, limit], |row| {
            let json: String = row.get(0)?;
            let attempts: i64 = row.get(1)?;
            Ok((json, attempts))
        })?;
        let mut items = Vec::new();
        for row in rows {
            let (json, attempts) = row?;
            let envelope: Envelope = serde_json::from_str(&json)?;
            let routes = self.routes_for(&envelope.to)?;
            let Some(first) = routes.first() else {
                continue;
            };
            items.push(DueDelivery {
                address: first.address.clone(),
                envelope,
                routes,
                previous_attempts: u32::try_from(attempts)?,
            });
        }
        Ok(items)
    }

    /// Schedule a retry using device-local, durable metadata. If the envelope
    /// was already delivered, don't bring it back into the retry queue.
    /// Compare-and-swap attempt count avoids clobbering a concurrent worker.
    pub fn record_failed_attempt(&self, e: &Envelope, now_ms: u64) -> Result<Option<u64>> {
        let previous: Option<i64> = self
            .db
            .query_row(
                "SELECT attempt_count FROM envelopes
             WHERE message_id=?1 AND peer_id=?2 AND direction='out' AND status='queued'",
                params![e.message_id, e.to],
                |row| row.get(0),
            )
            .optional()?;
        let Some(previous) = previous else {
            return Ok(None);
        };
        let attempts = previous.saturating_add(1).min(1_000_000);
        let next = now_ms.saturating_add(retry_delay_ms(u32::try_from(attempts)?, &e.message_id));
        let changed = self.db.execute(
            "UPDATE envelopes SET attempt_count=?1, next_attempt_ms=?2
             WHERE message_id=?3 AND peer_id=?4 AND direction='out'
               AND status='queued' AND attempt_count=?5",
            params![attempts, i64::try_from(next)?, e.message_id, e.to, previous],
        )?;
        Ok(if changed == 1 { Some(next) } else { None })
    }

    /// Must be invoked only AFTER the caller verifies the recipient-signed ACK.
    pub fn mark_delivered(&self, e: &Envelope) -> Result<()> {
        let n = self.db.execute(
            "UPDATE envelopes SET status='delivered'
             WHERE message_id=?1 AND peer_id=?2 AND direction='out'
               AND status='queued' AND envelope_json=?3",
            params![e.message_id, e.to, serde_json::to_string(e)?],
        )?;
        if n == 1 {
            return Ok(());
        }
        // Multiple concurrent authenticated retries may receive valid receipts.
        let state: Option<String> = self
            .db
            .query_row(
                "SELECT status FROM envelopes
             WHERE message_id=?1 AND peer_id=?2 AND direction='out' AND envelope_json=?3",
                params![e.message_id, e.to, serde_json::to_string(e)?],
                |row| row.get(0),
            )
            .optional()?;
        if state.as_deref() != Some("delivered") {
            bail!("outgoing message missing or not queued; cannot mark delivered");
        }
        Ok(())
    }

    pub fn inbox(&self) -> Result<Vec<Envelope>> {
        let mut stmt = self.db.prepare(
            "SELECT envelope_json FROM envelopes WHERE direction='in'
             ORDER BY sent_at_ms, message_id",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut result = Vec::new();
        for row in rows {
            result.push(serde_json::from_str(&row?)?);
        }
        Ok(result)
    }

    /// Delete received and DELIVERED outgoing envelopes stored before `cutoff_ms`
    /// (local wall clock). Queued, undelivered envelopes are never touched.
    /// Rows from before the `stored_at_ms` column existed are stamped "now" and
    /// kept, so an upgrade can never purge history early. Returns rows deleted.
    pub fn purge_older_than(&self, cutoff_ms: u64) -> Result<u64> {
        let tx = self.db.unchecked_transaction()?;
        tx.execute(
            "UPDATE envelopes SET stored_at_ms=?1 WHERE stored_at_ms=0",
            params![i64::try_from(current_time_ms()?)?],
        )?;
        // Keep a keyed-hash tombstone per purged received id so replays stay rejected.
        let now = current_time_ms()?;
        let ids = {
            let mut stmt = tx.prepare(
                "SELECT message_id FROM envelopes WHERE stored_at_ms<?1 AND direction='in'",
            )?;
            let rows = stmt.query_map(params![i64::try_from(cutoff_ms)?], |r| {
                r.get::<_, String>(0)
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        for id in ids {
            tx.execute(
                "INSERT OR REPLACE INTO purged_ids(tag,expires_at_ms) VALUES (?1,?2)",
                params![
                    self.tombstone_tag(&id),
                    i64::try_from(now + TOMBSTONE_TTL_MS)?
                ],
            )?;
        }
        tx.execute(
            "DELETE FROM purged_ids WHERE expires_at_ms<?1",
            params![i64::try_from(now)?],
        )?;
        let deleted = tx.execute(
            "DELETE FROM envelopes WHERE stored_at_ms<?1
               AND (direction='in' OR (direction='out' AND status='delivered'))",
            params![i64::try_from(cutoff_ms)?],
        )?;
        tx.commit()?;
        Ok(deleted as u64)
    }

    fn tombstone_tag(&self, message_id: &str) -> Vec<u8> {
        let mut h = Sha256::new();
        h.update(&self.tombstone_key[..]);
        h.update(message_id.as_bytes());
        h.finalize().to_vec()
    }

    fn is_tombstoned(&self, message_id: &str) -> Result<bool> {
        Ok(self
            .db
            .query_row(
                "SELECT 1 FROM purged_ids WHERE tag=?1 AND expires_at_ms>=?2",
                params![
                    self.tombstone_tag(message_id),
                    i64::try_from(current_time_ms()?)?
                ],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    pub fn counts(&self) -> Result<Counts> {
        let count = |direction: &str, status: &str| -> Result<u64> {
            Ok(self
                .db
                .query_row(
                    "SELECT COUNT(*) FROM envelopes WHERE direction=?1 AND status=?2",
                    params![direction, status],
                    |r| r.get::<_, i64>(0),
                )
                .map(|n| n as u64)?)
        };
        Ok(Counts {
            queued: count("out", "queued")?,
            delivered: count("out", "delivered")?,
            received: count("in", "received")?,
        })
    }
}

/// TCP routes may be a numeric `IP:port` or `hostname:port` (e.g. `.onion`).
/// Whether a host may be dialed is decided by the transport's proxy policy.
fn normalize_tcp_address(address: &str) -> Result<String> {
    if let Ok(socket) = address.parse::<SocketAddr>() {
        if socket.port() == 0 {
            bail!("route port cannot be zero");
        }
        return Ok(socket.to_string());
    }
    let (host, port) = address
        .rsplit_once(':')
        .context("route must be IP:port or hostname:port")?;
    let port: u16 = port.parse().context("invalid route port")?;
    if port == 0 {
        bail!("route port cannot be zero");
    }
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.')
    {
        bail!("route host must be an IP or a DNS name (letters, digits, - and .)");
    }
    Ok(format!("{}:{port}", host.to_ascii_lowercase()))
}

fn validate_route_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 40
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        bail!("route name must have 1..=40 ASCII letters, digits, - or _");
    }
    Ok(())
}

fn validate_peer_id(id: &str) -> Result<()> {
    if id.len() != 64 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
        bail!("peer ID must be exactly 64 hexadecimal characters");
    }
    Ok(())
}

/// Open the SAME device-local SQLCipher database for the separately versioned
/// ratchet experiment. This intentionally does not allow an unencrypted fallback.
/// The caller must implement crash-safe transactions for ratchet state changes.
pub fn open_ratchet_connection(profile_dir: &Path, identity: &Identity) -> Result<Connection> {
    cipher::open_encrypted(profile_dir, identity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_core::{encrypt_message, Identity};
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn local_outbox_survives_reopen_and_only_stores_ciphertext() {
        let temp = tempdir().unwrap();
        let alice = Identity::generate();
        let bob = Identity::generate();
        let e = encrypt_message(&alice, &bob.contact_card().unwrap(), "private hello").unwrap();
        {
            let store = LocalStore::open(temp.path(), &alice).unwrap();
            store.queue_outgoing(&e).unwrap();
            assert_eq!(store.counts().unwrap().queued, 1);
        }
        let store = LocalStore::open(temp.path(), &alice).unwrap();
        assert_eq!(
            store.queued_for(&bob.contact_card().unwrap().id).unwrap(),
            vec![e.clone()]
        );
        let bytes = fs::read(temp.path().join("messages.sqlite3")).unwrap();
        assert!(!bytes
            .windows(b"private hello".len())
            .any(|slice| slice == b"private hello"));
        store.mark_delivered(&e).unwrap();
        assert_eq!(store.counts().unwrap().delivered, 1);
        assert_eq!(store.counts().unwrap().queued, 0);
    }

    #[test]
    fn purge_removes_only_old_read_and_delivered_rows() {
        let temp = tempdir().unwrap();
        let alice = Identity::generate();
        let bob = Identity::generate();
        let bcard = bob.contact_card().unwrap();
        let store = LocalStore::open(temp.path(), &alice).unwrap();
        let delivered = encrypt_message(&alice, &bcard, "d").unwrap();
        let queued = encrypt_message(&alice, &bcard, "q").unwrap();
        store.queue_outgoing(&delivered).unwrap();
        store.queue_outgoing(&queued).unwrap();
        store.mark_delivered(&delivered).unwrap();
        let from_bob = encrypt_message(&bob, &alice.contact_card().unwrap(), "in").unwrap();
        store.accept_incoming(&from_bob).unwrap();
        // secure_delete is on so freed pages are zeroed.
        let sd: i64 = store
            .db
            .query_row("PRAGMA secure_delete", [], |r| r.get(0))
            .unwrap();
        assert_eq!(sd, 1);
        // Nothing is older than a cutoff in the past.
        assert_eq!(store.purge_older_than(1).unwrap(), 0);
        let future = current_time_ms().unwrap() + 60_000;
        assert_eq!(store.purge_older_than(future).unwrap(), 2);
        let c = store.counts().unwrap();
        assert_eq!((c.queued, c.delivered, c.received), (1, 0, 0));
        assert_eq!(store.queued_for(&bcard.id).unwrap(), vec![queued]);
        // Legacy rows with unknown age (0) are stamped, not purged.
        let fresh = encrypt_message(&bob, &alice.contact_card().unwrap(), "in2").unwrap();
        store.accept_incoming(&fresh).unwrap();
        store
            .db
            .execute(
                "UPDATE envelopes SET stored_at_ms=0 WHERE direction='in'",
                [],
            )
            .unwrap();
        let cutoff = current_time_ms().unwrap();
        assert_eq!(store.purge_older_than(cutoff).unwrap(), 0);
        assert_eq!(store.counts().unwrap().received, 1);
    }

    #[test]
    fn pq_pin_cannot_be_downgraded_but_classic_pin_can_upgrade() {
        let temp = tempdir().unwrap();
        let me = Identity::generate();
        let bob = Identity::generate();
        let store = LocalStore::open(temp.path(), &me).unwrap();
        let onion = format!("a{}d.onion:7878", "a".repeat(54));
        let v2 = bob.contact_card_classic(&[onion]).unwrap();
        assert_eq!(v2.version, 2);
        let v1 = bob.contact_card_classic(&[]).unwrap();
        let v3 = bob.contact_card().unwrap();
        // Classic pin upgrades to the PQ card for the same keys.
        store.pin_contact(&v1).unwrap();
        store.pin_contact(&v3).unwrap();
        assert_eq!(store.contact(&v3.id).unwrap().unwrap(), v3);
        // Re-pinning the same v3 is a no-op; v1/v2 over the PQ pin is refused.
        store.pin_contact(&v3).unwrap();
        for old in [&v1, &v2] {
            let err = store.pin_contact(old).unwrap_err().to_string();
            assert!(err.contains("downgrade"), "{err}");
        }
        assert_eq!(store.contact(&v3.id).unwrap().unwrap(), v3);
        // A v3 card with other keys never replaces anything.
        let mut other = v3.clone();
        other.kem_public = bob.contact_card().unwrap().kem_public.replace('0', "1");
        assert!(store.pin_contact(&other).is_err());
    }

    #[test]
    fn tcp_routes_accept_hostnames_but_udp_stays_numeric() {
        let temp = tempdir().unwrap();
        let alice = Identity::generate();
        let bob = Identity::generate().contact_card().unwrap();
        let store = LocalStore::open(temp.path(), &alice).unwrap();
        let onion = "abcdefghijklmnop.onion:7878";
        store
            .upsert_route(&bob.id, "onion", "tcp", onion, 10)
            .unwrap();
        assert_eq!(store.routes_for(&bob.id).unwrap()[0].address, onion);
        assert!(store
            .upsert_route(&bob.id, "x", "tcp", "bad host:1", 10)
            .is_err());
        assert!(store
            .upsert_route(&bob.id, "x", "tcp", "a.onion:0", 10)
            .is_err());
        assert!(store.upsert_route(&bob.id, "u", "udp", onion, 10).is_err());
    }

    #[test]
    fn replay_after_purge_is_not_stored_again() {
        let temp = tempdir().unwrap();
        let alice = Identity::generate();
        let bob = Identity::generate();
        let store = LocalStore::open(temp.path(), &bob).unwrap();
        let e = encrypt_message(&alice, &bob.contact_card().unwrap(), "hello").unwrap();
        assert!(store.accept_incoming(&e).unwrap());
        let future = current_time_ms().unwrap() + 60_000;
        assert_eq!(store.purge_older_than(future).unwrap(), 1);
        assert!(store.inbox().unwrap().is_empty());
        assert!(!store.accept_incoming(&e).unwrap());
        assert!(store.inbox().unwrap().is_empty());
        // Raw id is not stored in the tombstone table.
        let raw: i64 = store
            .db
            .query_row(
                "SELECT COUNT(*) FROM purged_ids WHERE CAST(tag AS TEXT)=?1",
                params![e.message_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(raw, 0);
    }

    #[test]
    fn incoming_retransmission_is_idempotent_and_rejects_collisions() {
        let temp = tempdir().unwrap();
        let alice = Identity::generate();
        let bob = Identity::generate();
        let store = LocalStore::open(temp.path(), &bob).unwrap();
        let e = encrypt_message(&alice, &bob.contact_card().unwrap(), "hello").unwrap();
        assert!(store.accept_incoming(&e).unwrap());
        assert!(!store.accept_incoming(&e).unwrap());
        let mut conflict = e.clone();
        conflict.ciphertext.push_str("00");
        assert!(store.accept_incoming(&conflict).is_err());
        assert_eq!(store.inbox().unwrap().len(), 1);
    }

    #[test]
    fn due_time_and_route_persist_after_restart() {
        let temp = tempdir().unwrap();
        let alice = Identity::generate();
        let bob = Identity::generate();
        let e = encrypt_message(&alice, &bob.contact_card().unwrap(), "offline").unwrap();
        let peer_id = bob.contact_card().unwrap().id;
        {
            let store = LocalStore::open(temp.path(), &alice).unwrap();
            store.queue_outgoing(&e).unwrap();
            assert!(store.due_outgoing(10_000, 16).unwrap().is_empty()); // no route
            assert!(store.set_peer_endpoint(&peer_id, "not-a-host").is_err());
            store.set_peer_endpoint(&peer_id, "127.0.0.1:7878").unwrap();
            assert_eq!(store.due_outgoing(10_000, 16).unwrap().len(), 1);
            let next = store.record_failed_attempt(&e, 10_000).unwrap().unwrap();
            assert!((11_000..=11_200).contains(&next));
            assert!(store.due_outgoing(10_000, 16).unwrap().is_empty());
        }
        let store = LocalStore::open(temp.path(), &alice).unwrap();
        assert_eq!(
            store.peer_endpoint(&peer_id).unwrap(),
            Some("127.0.0.1:7878".into())
        );
        assert!(store.due_outgoing(10_999, 16).unwrap().is_empty());
        assert_eq!(store.due_outgoing(11_201, 16).unwrap().len(), 1);
        store.mark_delivered(&e).unwrap();
        assert!(store.record_failed_attempt(&e, 20_000).unwrap().is_none());
        assert!(store.due_outgoing(100_000, 16).unwrap().is_empty());
    }

    #[test]
    fn route_change_wakes_waiting_messages_without_changing_identity() {
        let temp = tempdir().unwrap();
        let alice = Identity::generate();
        let bob = Identity::generate();
        let peer = bob.contact_card().unwrap().id;
        let e = encrypt_message(&alice, &bob.contact_card().unwrap(), "hello").unwrap();
        let store = LocalStore::open(temp.path(), &alice).unwrap();
        store.queue_outgoing(&e).unwrap();
        store.set_peer_endpoint(&peer, "127.0.0.1:9998").unwrap();
        store.record_failed_attempt(&e, 1_000_000).unwrap();
        assert!(store.due_outgoing(1_000_000, 4).unwrap().is_empty());
        store.set_peer_endpoint(&peer, "127.0.0.1:9999").unwrap();
        let now_due = store.due_outgoing(1_000_000, 4).unwrap();
        assert_eq!(now_due.len(), 1);
        assert_eq!(now_due[0].address, "127.0.0.1:9999");
    }

    #[test]
    fn multi_route_order_and_migration_survive_restart() {
        let temp = tempdir().unwrap();
        let alice = Identity::generate();
        let bob = Identity::generate();
        let e = encrypt_message(&alice, &bob.contact_card().unwrap(), "routing").unwrap();
        let peer = bob.contact_card().unwrap().id;
        {
            let store = LocalStore::open(temp.path(), &alice).unwrap();
            store.queue_outgoing(&e).unwrap();
            store.set_peer_endpoint(&peer, "127.0.0.1:4441").unwrap();
            store
                .upsert_route(&peer, "fast-udp", "udp", "127.0.0.1:4442", 10)
                .unwrap();
            let routes = store.routes_for(&peer).unwrap();
            assert_eq!(
                routes.iter().map(|r| r.scheme.as_str()).collect::<Vec<_>>(),
                vec!["udp", "tcp"]
            );
        }
        let store = LocalStore::open(temp.path(), &alice).unwrap();
        let pending = store.due_outgoing(1_000_000, 10).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].routes.len(), 2);
        store.remove_route(&peer, "fast-udp").unwrap();
        assert_eq!(store.routes_for(&peer).unwrap().len(), 1);
        assert_eq!(store.queued_for(&peer).unwrap(), vec![e]);
    }

    #[test]
    fn repeated_discovery_refresh_does_not_reset_retry_deadlines() {
        let root = tempfile::tempdir().unwrap();
        let alice = Identity::generate();
        let bob = Identity::generate();
        let peer = bob.contact_card().unwrap().id;
        let store = LocalStore::open(root.path(), &alice).unwrap();
        let envelope =
            aether_core::encrypt_message(&alice, &bob.contact_card().unwrap(), "later").unwrap();
        store.queue_outgoing(&envelope).unwrap();
        let now = current_time_ms().unwrap();
        assert!(store
            .upsert_discovered_route(&peer, "lan-tcp", "tcp", "127.0.0.1:17878", 30, now, 45_000)
            .unwrap());
        assert!(store
            .record_failed_attempt(&envelope, now)
            .unwrap()
            .is_some());
        assert!(!store
            .upsert_discovered_route(
                &peer,
                "lan-tcp",
                "tcp",
                "127.0.0.1:17878",
                30,
                now + 1000,
                45_000
            )
            .unwrap());
        assert!(store.due_outgoing(now + 100, 5).unwrap().is_empty());
        assert!(store
            .upsert_discovered_route(
                &peer,
                "lan-tcp",
                "tcp",
                "127.0.0.1:17879",
                30,
                now + 1001,
                45_000
            )
            .unwrap());
        assert_eq!(store.due_outgoing(now + 1001, 5).unwrap().len(), 1);
    }

    #[test]
    fn stale_discovered_route_is_unusable_but_manual_route_survives() {
        let root = tempfile::tempdir().unwrap();
        let alice = Identity::generate();
        let bob = Identity::generate();
        let peer = bob.contact_card().unwrap().id;
        let store = LocalStore::open(root.path(), &alice).unwrap();
        let prior = current_time_ms().unwrap() - 60_000;
        assert!(store
            .upsert_discovered_route(&peer, "lan-tcp", "tcp", "127.0.0.1:7878", 30, prior, 5_000,)
            .unwrap());
        assert!(store.routes_for(&peer).unwrap().is_empty());
        store
            .upsert_route(&peer, "manual", "tcp", "127.0.0.1:7878", 100)
            .unwrap();
        let routes = store.routes_for(&peer).unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].name, "manual");
    }

    #[test]
    fn whole_database_encryption_hides_routes_and_rejects_foreign_identity() {
        let dir = tempdir().unwrap();
        let alice = Identity::generate();
        let bob = Identity::generate();
        let peer = bob.contact_card().unwrap().id;
        let message = encrypt_message(&alice, &bob.contact_card().unwrap(), "payload").unwrap();
        {
            let store = LocalStore::open(dir.path(), &alice).unwrap();
            store.queue_outgoing(&message).unwrap();
            store
                .upsert_route(&peer, "backup", "tcp", "127.0.0.1:7788", 10)
                .unwrap();
        }
        let contents = fs::read(dir.path().join("messages.sqlite3")).unwrap();
        assert!(!contents.starts_with(b"SQLite format 3\0"));
        assert!(!contents
            .windows(peer.len())
            .any(|part| part == peer.as_bytes()));
        assert!(!contents.windows(14).any(|part| part == b"127.0.0.1:7788"));
        assert!(LocalStore::open(dir.path(), &bob).is_err());
        let reopened = LocalStore::open(dir.path(), &alice).unwrap();
        assert_eq!(reopened.queued_for(&peer).unwrap(), vec![message]);
        assert_eq!(
            reopened.routes_for(&peer).unwrap()[0].address,
            "127.0.0.1:7788"
        );
    }

    #[test]
    fn refuses_plaintext_database_until_explicit_migration() {
        let dir = tempdir().unwrap();
        let alice = Identity::generate();
        let legacy = Connection::open(dir.path().join("messages.sqlite3")).unwrap();
        legacy
            .execute_batch(
                "CREATE TABLE envelopes (
            message_id TEXT PRIMARY KEY, direction TEXT, peer_id TEXT,
            envelope_json TEXT, status TEXT, sent_at_ms INTEGER
        );",
            )
            .unwrap();
        drop(legacy);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                dir.path().join("messages.sqlite3"),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
        assert!(LocalStore::open(dir.path(), &alice).is_err());
        migrate_storage(dir.path(), &alice).unwrap();
        assert!(!fs::read(dir.path().join("messages.sqlite3"))
            .unwrap()
            .starts_with(b"SQLite format 3\0"));
        assert!(!dir
            .path()
            .join("messages.sqlite3.legacy-plaintext")
            .exists());
        assert!(LocalStore::open(dir.path(), &alice).is_ok());
        // Idempotent command is safe when the database is already encrypted.
        migrate_storage(dir.path(), &alice).unwrap();
    }

    #[test]
    fn migrates_v02_without_losing_encrypted_outbox() {
        let temp = tempdir().unwrap();
        let alice = Identity::generate();
        let bob = Identity::generate();
        let e = encrypt_message(&alice, &bob.contact_card().unwrap(), "keep me").unwrap();
        {
            let db = Connection::open(temp.path().join("messages.sqlite3")).unwrap();
            db.execute_batch(
                "CREATE TABLE envelopes (
                message_id TEXT PRIMARY KEY, direction TEXT NOT NULL, peer_id TEXT NOT NULL,
                envelope_json TEXT NOT NULL, status TEXT NOT NULL, sent_at_ms INTEGER NOT NULL
            );",
            )
            .unwrap();
            db.execute(
                "INSERT INTO envelopes VALUES (?1, 'out', ?2, ?3, 'queued', ?4)",
                params![
                    e.message_id,
                    e.to,
                    serde_json::to_string(&e).unwrap(),
                    i64::try_from(e.sent_at_ms).unwrap()
                ],
            )
            .unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                temp.path().join("messages.sqlite3"),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
        assert!(LocalStore::open(temp.path(), &alice).is_err());
        migrate_storage(temp.path(), &alice).unwrap();
        let store = LocalStore::open(temp.path(), &alice).unwrap();
        assert_eq!(store.queued_for(&e.to).unwrap(), vec![e.clone()]);
        store.set_peer_endpoint(&e.to, "127.0.0.1:1234").unwrap();
        assert_eq!(store.due_outgoing(u64::MAX / 4, 3).unwrap().len(), 1);
    }
}
