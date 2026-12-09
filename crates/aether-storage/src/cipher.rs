//! Whole-database encryption and explicit legacy SQLite -> SQLCipher migration.
//! No remote key server, relay, or remote persistence. No plaintext fallback.
use aether_core::Identity;
use anyhow::{bail, Context, Result};
use rusqlite::{Connection, OptionalExtension};
use std::{
    fs,
    fs::OpenOptions,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

const DATABASE: &str = "messages.sqlite3";
const CANDIDATE: &str = "messages.sqlite3.sqlcipher-migrating";
const OLD_BACKUP: &str = "messages.sqlite3.legacy-plaintext";
const MIGRATION_LOCK: &str = "storage-migration.lock";
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

fn database_key(identity: &Identity) -> Result<Zeroizing<[u8; 32]>> {
    identity.local_database_key()
}

fn is_plaintext_file(path: &Path) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    let mut bytes = [0u8; 16];
    let mut file = fs::File::open(path)?;
    let read = file.read(&mut bytes)?;
    Ok(read == 16 && &bytes == SQLITE_MAGIC)
}

fn check_private_db(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        bail!("database must be a regular file, not a symlink");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!(
                "database permissions too broad; chmod 600 {}",
                path.display()
            );
        }
    }
    Ok(())
}

fn make_private_file(path: &Path) -> Result<()> {
    let mut builder = OpenOptions::new();
    builder.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        builder.mode(0o600);
    }
    match builder.open(path) {
        Ok(mut f) => {
            f.flush()?;
            f.sync_all()?;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => check_private_db(path),
        Err(e) => Err(e.into()),
    }
}

fn verify_cipher_provider(db: &Connection) -> Result<()> {
    let version: Option<String> = db
        .query_row("PRAGMA cipher_version", [], |r| r.get(0))
        .optional()?;
    if version.as_deref().map_or(true, str::is_empty) {
        bail!("SQLite linked without SQLCipher; refusing to store private metadata unencrypted");
    }
    Ok(())
}

fn unlock(db: &Connection, key: &[u8; 32]) -> Result<()> {
    verify_cipher_provider(db)?;
    // Only local machine-generated 32-byte key material is inserted into this SQL
    // literal. It is never interpolated from user-controlled text.
    let pragma = Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", hex::encode(key)));
    db.execute_batch(pragma.as_str())?;
    // Wrong keys fail here before ANY schema creation or writes.
    db.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    })
    .context("cannot unlock encrypted local database (wrong identity/key or corrupt file)")?;
    Ok(())
}

/// Encrypted SQLite, with journal and temp storage policies set on each handle.
/// Loading an old plaintext file never silently opens it.
pub(crate) fn open_encrypted(profile_dir: &Path, identity: &Identity) -> Result<Connection> {
    fs::create_dir_all(profile_dir)?;
    if profile_dir.join(OLD_BACKUP).exists() || profile_dir.join(CANDIDATE).exists() {
        bail!("interrupted storage migration detected; stop all Aether instances and run migrate-storage");
    }
    let path = profile_dir.join(DATABASE);
    if path.exists() {
        check_private_db(&path)?;
        if is_plaintext_file(&path)? {
            bail!("unencrypted v0.5 local database detected; run `aether-cli migrate-storage --dir ...` before proceeding");
        }
    } else {
        make_private_file(&path)?;
    }
    let db = Connection::open(&path)
        .with_context(|| format!("cannot open local encrypted database {}", path.display()))?;
    db.busy_timeout(Duration::from_secs(5))?;
    let key = database_key(identity)?;
    unlock(&db, &key)?;
    db.execute_batch("PRAGMA temp_store=MEMORY; PRAGMA journal_mode=DELETE; PRAGMA secure_delete=ON; PRAGMA synchronous=FULL;")?;
    Ok(db)
}

fn old_connection(path: &Path) -> Result<Connection> {
    check_private_db(path)?;
    if !is_plaintext_file(path)? {
        bail!("legacy database is not a plaintext SQLite file");
    }
    let db = Connection::open(path)?;
    db.busy_timeout(Duration::from_secs(5))?;
    verify_cipher_provider(&db)?;
    db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
        .and_then(|status| {
            if status == "ok" {
                Ok(status)
            } else {
                Err(rusqlite::Error::InvalidQuery)
            }
        })
        .context("legacy SQLite database failed integrity check")?;
    Ok(db)
}

fn count_rows(db: &Connection, table: &str) -> Result<i64> {
    let sql = match table {
        "envelopes" => "SELECT COUNT(*) FROM envelopes",
        "peer_endpoints" => "SELECT COUNT(*) FROM peer_endpoints",
        "peer_routes" => "SELECT COUNT(*) FROM peer_routes",
        _ => bail!("invalid migration table"),
    };
    let exists: i64 = db.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
        [table],
        |r| r.get(0),
    )?;
    if exists == 0 {
        return Ok(0);
    }
    Ok(db.query_row(sql, [], |r| r.get(0))?)
}

fn check_export(plaintext: &Connection, encrypted: &Connection) -> Result<()> {
    for table in ["envelopes", "peer_endpoints", "peer_routes"] {
        if count_rows(plaintext, table)? != count_rows(encrypted, table)? {
            bail!("encrypted migration mismatch for table {table}");
        }
    }
    let integrity: String = encrypted.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if integrity != "ok" {
        bail!("exported database failed integrity check");
    }
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

struct MigrationGuard {
    path: PathBuf,
}
impl Drop for MigrationGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
fn lock_migration(dir: &Path) -> Result<MigrationGuard> {
    let path = dir.join(MIGRATION_LOCK);
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&path).context("another migration lock exists; stop other Aether processes and investigate before removing it")?;
    file.write_all(b"Aether migration in progress; do not run previous versions.\n")?;
    file.sync_all()?;
    Ok(MigrationGuard { path })
}

/// One-time local, explicit conversion from plaintext SQLite to full-page
/// SQLCipher. Caller MUST have stopped all other processes using this profile.
/// A successfully verified encrypted copy is committed using renames.
/// We cannot guarantee erasure from APFS snapshots, SSD wear-leveling or backups.
pub fn migrate_storage(profile_dir: &Path, identity: &Identity) -> Result<()> {
    if !profile_dir.is_dir() {
        bail!("profile directory does not exist");
    }
    let _guard = lock_migration(profile_dir)?;
    let main = profile_dir.join(DATABASE);
    let candidate = profile_dir.join(CANDIDATE);
    let backup = profile_dir.join(OLD_BACKUP);
    let key = database_key(identity)?;

    // Recovery when the previous process crashed after renaming the old DB.
    if backup.exists() {
        if !candidate.exists() && main.exists() {
            // Already finished replacement, but plaintext deletion failed/crashed.
            check_private_db(&main)?;
            if is_plaintext_file(&main)? {
                bail!("cannot recover: main database is still plaintext");
            }
            let verified = Connection::open(&main)?;
            unlock(&verified, &key)?;
            drop(verified);
            fs::remove_file(&backup)
                .context("encrypted DB works, but cannot remove plaintext legacy backup")?;
            sync_dir(profile_dir)?;
            return Ok(());
        }
        if !main.exists() && candidate.exists() {
            let old = old_connection(&backup)?;
            let new = Connection::open(&candidate)?;
            unlock(&new, &key)?;
            check_export(&old, &new)?;
            drop(new);
            drop(old);
            fs::rename(&candidate, &main)?;
            sync_dir(profile_dir)?;
            fs::remove_file(&backup)?;
            sync_dir(profile_dir)?;
            return Ok(());
        }
        bail!("unrecognized interrupted migration state; preserve files and restore from a trusted backup");
    }
    if !main.exists() {
        bail!("database does not exist; initialize a new profile instead");
    }
    if !is_plaintext_file(&main)? {
        // Idempotent: correctly encrypted database is already migrated.
        check_private_db(&main)?;
        let existing = Connection::open(&main)?;
        unlock(&existing, &key)?;
        return Ok(());
    }
    if candidate.exists() {
        bail!("stale migration candidate exists; do not overwrite it; investigate first");
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        if profile_dir.join(format!("{DATABASE}{suffix}")).exists() {
            bail!("legacy SQLite sidecar exists ({suffix}); close all Aether processes and checkpoint/backup before migration");
        }
    }
    let old = old_connection(&main)?;
    make_private_file(&candidate)?;
    // SQLCipher's documented ATTACH/export migrates tables and indexes without
    // exposing rows in an intermediary plaintext DB. quote only the local path.
    let quoted_path = candidate.to_string_lossy().replace('\'', "''");
    let export_sql = Zeroizing::new(format!(
        "ATTACH DATABASE '{quoted_path}' AS secured KEY \"x'{}'\";\n\
         SELECT sqlcipher_export('secured');\n\
         DETACH DATABASE secured;",
        hex::encode(&key[..])
    ));
    let export = old.execute_batch(export_sql.as_str());
    if let Err(err) = export {
        drop(old);
        let _ = fs::remove_file(&candidate);
        return Err(err).context("SQLCipher export failed; original plaintext database unchanged");
    }
    let new = Connection::open(&candidate)?;
    unlock(&new, &key)?;
    check_export(&old, &new)?;
    drop(new);
    drop(old);
    // Move original aside briefly to allow a rollback when the second rename
    // fails. The recovery branch above handles a crash between these renames.
    fs::rename(&main, &backup)?;
    sync_dir(profile_dir)?;
    if let Err(err) = fs::rename(&candidate, &main) {
        let _ = fs::rename(&backup, &main);
        return Err(err)
            .context("could not activate encrypted DB; tried to restore original database");
    }
    sync_dir(profile_dir)?;
    // This cannot securely erase snapshots/backups; see docs/SECURITY.md.
    fs::remove_file(&backup).context("encrypted DB activated, but plaintext backup deletion failed; please remove after verifying encrypted DB")?;
    sync_dir(profile_dir)?;
    Ok(())
}
