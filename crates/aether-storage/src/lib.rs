//! SQLite persistence on each end-user device. There is NO central database.
//! Only encrypted envelopes are stored, never message plaintext.
use aether_core::Envelope;
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::{fs, fs::OpenOptions, path::Path, time::Duration};

pub struct LocalStore {
    db: Connection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub queued: u64,
    pub delivered: u64,
    pub received: u64,
}

impl LocalStore {
    /// `profile_dir` must be a private, user-controlled local directory.
    pub fn open(profile_dir: &Path) -> Result<Self> {
        fs::create_dir_all(profile_dir)?;
        let db_path = profile_dir.join("messages.sqlite3");
        if !db_path.exists() {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)] {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            // A zero-length SQLite file is a valid initial database.
            // Another process creating it between exists() and open() is fine.
            match opts.open(&db_path) {
                Ok(_) => (),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(e) => return Err(e.into()),
            }
        }
        let db = Connection::open(&db_path)
            .with_context(|| format!("cannot open local SQLite database at {}", db_path.display()))?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.execute_batch(
            "PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS envelopes (
                 message_id TEXT PRIMARY KEY,
                 direction TEXT NOT NULL CHECK(direction IN ('in', 'out')),
                 peer_id TEXT NOT NULL,
                 envelope_json TEXT NOT NULL,
                 status TEXT NOT NULL CHECK(status IN ('queued', 'delivered', 'received')),
                 sent_at_ms INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS outgoing_queue
               ON envelopes(direction, status, peer_id, sent_at_ms);"
        )?;
        Ok(Self { db })
    }

    /// Save ciphertext BEFORE a delivery attempt, so crashes cannot silently lose it.
    pub fn queue_outgoing(&self, envelope: &Envelope) -> Result<()> {
        aether_core::protocol::validate_envelope(envelope)?;
        self.db.execute(
            "INSERT INTO envelopes(message_id,direction,peer_id,envelope_json,status,sent_at_ms)
             VALUES (?1,'out',?2,?3,'queued',?4)",
            params![envelope.message_id, envelope.to, serde_json::to_string(envelope)?, envelope.sent_at_ms],
        )?;
        Ok(())
    }

    /// Called ONLY after authenticating and decrypting with a pinned sender key.
    /// Idempotent retries do not create duplicate incoming messages.
    /// Conflicting bytes with an existing message ID are rejected.
    pub fn accept_incoming(&self, envelope: &Envelope) -> Result<bool> {
        let serialized = serde_json::to_string(envelope)?;
        // Atomic INSERT OR IGNORE avoids a race when two connections retry
        // the same message concurrently. Check the stored bytes on conflicts.
        let inserted = self.db.execute(
            "INSERT OR IGNORE INTO envelopes(message_id,direction,peer_id,envelope_json,status,sent_at_ms)
             VALUES (?1,'in',?2,?3,'received',?4)",
            params![envelope.message_id, envelope.from, serialized, envelope.sent_at_ms],
        )?;
        if inserted == 1 { return Ok(true); }
        let existing: Option<String> = self.db.query_row(
            "SELECT envelope_json FROM envelopes WHERE message_id=?1",
            params![envelope.message_id], |row| row.get(0),
        ).optional()?;
        match existing {
            Some(previous) if previous == serialized => Ok(false),
            _ => bail!("message ID collision or altered retransmission"),
        }
    }

    pub fn queued_for(&self, recipient_id: &str) -> Result<Vec<Envelope>> {
        let mut stmt = self.db.prepare(
            "SELECT envelope_json FROM envelopes
             WHERE direction='out' AND status='queued' AND peer_id=?1
             ORDER BY sent_at_ms, message_id"
        )?;
        let rows = stmt.query_map(params![recipient_id], |r| r.get::<_, String>(0))?;
        let mut result = Vec::new();
        for row in rows { result.push(serde_json::from_str(&row?)?); }
        Ok(result)
    }

    /// Must be invoked only after verifying the signed recipient receipt.
    pub fn mark_delivered(&self, envelope: &Envelope) -> Result<()> {
        let n = self.db.execute(
            "UPDATE envelopes SET status='delivered'
             WHERE message_id=?1 AND peer_id=?2 AND direction='out' AND status='queued'",
            params![envelope.message_id, envelope.to],
        )?;
        if n != 1 { bail!("outgoing message was not queued; cannot mark delivered"); }
        Ok(())
    }

    pub fn inbox(&self) -> Result<Vec<Envelope>> {
        let mut stmt = self.db.prepare(
            "SELECT envelope_json FROM envelopes WHERE direction='in'
             ORDER BY sent_at_ms, message_id"
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut result = Vec::new();
        for row in rows { result.push(serde_json::from_str(&row?)?); }
        Ok(result)
    }

    pub fn counts(&self) -> Result<Counts> {
        let count = |direction: &str, status: &str| -> Result<u64> {
            Ok(self.db.query_row(
                "SELECT COUNT(*) FROM envelopes WHERE direction=?1 AND status=?2",
                params![direction, status], |r| r.get(0),
            )?)
        };
        Ok(Counts {
            queued: count("out", "queued")?,
            delivered: count("out", "delivered")?,
            received: count("in", "received")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_core::{encrypt_message, Identity};
    use tempfile::tempdir;

    #[test]
    fn local_outbox_survives_reopen_and_only_stores_ciphertext() {
        let temp = tempdir().unwrap();
        let alice = Identity::generate();
        let bob = Identity::generate();
        let e = encrypt_message(&alice, &bob.contact_card().unwrap(), "private hello").unwrap();
        {
            let store = LocalStore::open(temp.path()).unwrap();
            store.queue_outgoing(&e).unwrap();
            assert_eq!(store.counts().unwrap().queued, 1);
        }
        let store = LocalStore::open(temp.path()).unwrap();
        assert_eq!(store.queued_for(&bob.contact_card().unwrap().id).unwrap(), vec![e.clone()]);
        let bytes = fs::read(temp.path().join("messages.sqlite3")).unwrap();
        assert!(!bytes.windows(b"private hello".len()).any(|slice| slice == b"private hello"));
        store.mark_delivered(&e).unwrap();
        assert_eq!(store.counts().unwrap().delivered, 1);
        assert_eq!(store.counts().unwrap().queued, 0);
    }

    #[test]
    fn incoming_retransmission_is_idempotent_and_rejects_collisions() {
        let temp = tempdir().unwrap();
        let store = LocalStore::open(temp.path()).unwrap();
        let alice = Identity::generate();
        let bob = Identity::generate();
        let e = encrypt_message(&alice, &bob.contact_card().unwrap(), "hello").unwrap();
        assert!(store.accept_incoming(&e).unwrap());
        assert!(!store.accept_incoming(&e).unwrap());
        let mut conflict = e.clone();
        conflict.ciphertext.push_str("00");
        assert!(store.accept_incoming(&conflict).is_err());
        assert_eq!(store.inbox().unwrap().len(), 1);
    }
}
