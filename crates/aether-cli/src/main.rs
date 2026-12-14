use aether_core::{decrypt_message, encrypt_message};
use aether_discovery::{DEFAULT_DISCOVERY_PORT, GROUP};
use aether_peer::{
    benchmark_authenticated_peer, benchmark_one_ratchet_delivery, fetch_prekey_direct,
    flush_ratchet_for, listen, listen_udp, read_json, run_device_with_discovery, send_direct,
    send_over_routes, LanConfig, Profile,
};
use aether_ratchet::{RatchetStore, SignedPrekeyBundle};
use aether_storage::PeerRoute;
use aether_transport::TransportRegistry;
use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use std::{
    fs,
    io::Read,
    net::{SocketAddr, SocketAddrV4},
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

/// No fixed listening port: port 0 asks the OS for an ephemeral one.
const DEFAULT_BIND: &str = "127.0.0.1:0";

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum CoverWhen {
    Always,
    Unmetered,
}

#[derive(Parser)]
#[command(
    name = "aether-cli",
    about = "Aether: local-first encrypted direct-peer messenger MVP"
)]
struct Args {
    /// Read the device passphrase from a private file (mode 0600).
    /// For unattended demos/tests only; prefer a hidden interactive prompt.
    #[arg(long, global = true, value_name = "PATH")]
    passphrase_file: Option<PathBuf>,
    /// Send ALL outbound TCP through this SOCKS5 proxy (e.g. Tor at 127.0.0.1:9050),
    /// never directly; enables `.onion` routes. Env: AETHER_TOR_PROXY.
    #[arg(long, global = true, value_name = "IP:PORT")]
    tor_proxy: Option<SocketAddr>,
    /// Allow direct (non-Tor) TCP to public IPs and DNS names, exposing your IP.
    /// Without this or --tor-proxy only loopback/LAN/CGNAT IPs are dialed.
    /// Env: AETHER_ALLOW_DIRECT_INTERNET=1.
    #[arg(long, global = true)]
    allow_direct_internet: bool,
    /// Allow the classical (non-post-quantum) Noise IK transport, needed only for
    /// contacts whose card is v1/v2. Off by default: re-import their v3 card.
    /// Env: AETHER_ALLOW_CLASSIC_TRANSPORT=1.
    #[arg(long, global = true)]
    allow_classic_transport: bool,
    /// Allow the legacy v1 path (UDP datagrams and v1 `send`/`flush`), whose
    /// envelopes carry plaintext from/to/timestamp headers. Off by default.
    #[arg(long, global = true)]
    allow_legacy_v1: bool,
    /// Act as the named persona of the profile in --dir (see `persona new`)
    /// instead of its default identity. Same device passphrase; the name is
    /// never stored on disk or put in a card.
    #[arg(long, global = true, value_name = "NAME")]
    persona: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum PersonaCommand {
    /// Create an extra, fully independent identity inside an existing profile
    /// directory (own keys, prekeys and database in `<dir>/personas/<hash>`).
    New {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        name: String,
    },
    /// Count persona sub-profiles on disk. Names are not stored, so none are listed.
    List {
        #[arg(long)]
        dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum Command {
    /// Create an encrypted identity and a SQLCipher-protected local database.
    Init {
        #[arg(long)]
        dir: PathBuf,
        /// macOS only: also bind the vault to a random pepper kept in the login
        /// Keychain, so copied profile files cannot be unlocked elsewhere.
        #[arg(long)]
        keychain: bool,
    },
    /// Explicit, one-time conversion of an old unencrypted v0.4 identity.json.
    MigrateIdentity {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Upgrade a plaintext v0.5 SQLite database to whole-file encrypted SQLCipher.
    /// All other processes using the profile must be stopped first.
    MigrateStorage {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Manage personas: separate identities sharing one profile directory.
    Persona {
        #[command(subcommand)]
        action: PersonaCommand,
    },
    /// Display a shareable PUBLIC contact card, or write a JSON file.
    Card {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        /// Sign a v3 onion address (`<56 chars>.onion:PORT`) into the card so
        /// contacts can reach you over Tor. Repeatable (max 4). Use ONE onion
        /// per identity: sharing it across identities lets contacts link them.
        #[arg(long, value_name = "HOST.onion:PORT")]
        onion: Vec<String>,
        /// Also print a terminal QR code of the fingerprint (`aether-fp:<id>`) for
        /// in-person pairing; the full v3 card is too large for a QR.
        #[arg(long)]
        qr: bool,
    },
    /// Import contact only after verifying its fingerprint through a separate trusted channel.
    AddContact {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        file: PathBuf,
        /// Independently verified 64-character lowercase hex fingerprint.
        #[arg(
            long,
            value_name = "FINGERPRINT",
            conflicts_with_all = ["expect_safety_number", "expect_pairing_code"]
        )]
        expect_fingerprint: Option<String>,
        /// Independently verified 60-digit safety number (spaces ignored); alternative
        /// to --expect-fingerprint. Exactly one of the three is required.
        #[arg(long, value_name = "DIGITS", conflicts_with = "expect_pairing_code")]
        expect_safety_number: Option<String>,
        /// Short 12-digit pairing code read aloud face to face (`safety-number
        /// --short`). About 40 bits: weaker than the safety number; in person only.
        #[arg(long, value_name = "DIGITS")]
        expect_pairing_code: Option<String>,
    },
    /// Print the 60-digit safety number for a pinned contact (--to) or an
    /// unimported card file (--file). Compare it over a trusted channel.
    SafetyNumber {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long, conflicts_with = "file", required_unless_present = "file")]
        to: Option<String>,
        #[arg(long)]
        file: Option<PathBuf>,
        /// Print the short 12-digit pairing code instead (about 40 bits; for
        /// confirming out loud next to each other, never over a remote channel).
        #[arg(long)]
        short: bool,
    },
    /// Encrypt and persist locally. Optional --peer attempts immediate P2P delivery.
    Send {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long, conflicts_with = "stdin")]
        text: Option<String>,
        /// Read the message from stdin instead of leaking plaintext into process arguments.
        #[arg(long)]
        stdin: bool,
        #[arg(long)]
        peer: Option<String>,
    },
    /// Generate and export a signed, expiring Olm prekey (PUBLIC). Share only
    /// with already pinned peers using a direct or trusted out-of-band channel.
    PrekeyExport {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        output: PathBuf,
        /// Force a new signed one-time key even when a valid key exists.
        /// Does not revoke any already-shared bundle.
        #[arg(long)]
        rotate: bool,
    },
    /// Inspect only this device's Olm one-time-key status and capacity.
    PrekeyStatus {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Import a peer's signed prekey; its contact card must already be pinned.
    PrekeyImport {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        file: PathBuf,
    },
    /// Fetch and validate a pinned peer's public prekey over authenticated
    /// direct Noise TCP. Never contacts a hosted directory or key service.
    PrekeyFetch {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        to: String,
        /// Optional numeric direct TCP address; otherwise use local TCP routes.
        #[arg(long)]
        peer: Option<String>,
    },
    /// Explicit v2-only message. Read plaintext from stdin, queue ciphertext
    /// in local SQLCipher, optionally attempt immediate direct Noise TCP.
    SendRatchet {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long)]
        peer: Option<String>,
        /// Require already-cached prekeys; never try a direct prekey refresh.
        #[arg(long)]
        no_auto_prekey: bool,
    },
    /// Manually retry previously encrypted v2 packets over pinned TCP routes.
    /// Never downgrades to v1 or switches to experimental UDP.
    FlushRatchet {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long)]
        peer: Option<String>,
        /// Opt-in batching: hold queued v2 messages and release them together
        /// every N ms (on top of any jitter) so send times do not track typing.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..=3_600_000))]
        batch_ms: Option<u64>,
    },
    /// Show locally decrypted ratcheted history from encrypted storage.
    InboxRatchet {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Show ratchet v2 queued/delivered/received counts on this device.
    StatusRatchet {
        #[arg(long)]
        dir: PathBuf,
        /// Machine-readable queued/delivered/received totals; no plaintext.
        #[arg(long)]
        json: bool,
    },
    /// Offline integrity diagnostics: local encrypted DB and ratchet records.
    Doctor {
        #[arg(long)]
        dir: PathBuf,
        /// Machine-readable local diagnostics; exposes only aggregate counts.
        #[arg(long)]
        json: bool,
    },
    /// Read-only privacy-minimized snapshot for the separate offline HTML preview.
    /// No network communication or sensitive contact/message data is exported.
    Snapshot {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Pin an explicit direct IP:port route on THIS device (no directory server).
    SetPeer {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long)]
        address: String,
    },
    /// Upsert a named direct route. Lower priority is tried first.
    AddRoute {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        transport: String,
        #[arg(long)]
        address: String,
        #[arg(long, default_value_t = 100)]
        priority: u32,
    },
    /// Remove one named route without deleting queued messages.
    RemoveRoute {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long)]
        name: String,
    },
    /// Measure real direct TCP + signed-challenge RTT (NOT message delivery).
    /// Opt-in only, no telemetry, no message payload or hosted server.
    BenchPeer {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        to: String,
        /// Numeric IP:port override; otherwise use the first pinned TCP route.
        #[arg(long)]
        peer: Option<String>,
        #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u8).range(1..=20))]
        samples: u8,
        #[arg(long)]
        json: bool,
    },
    /// Encrypt one REAL message from stdin and atomically queue it locally;
    /// report Olm encryption and SQLCipher persistence times (no network).
    BenchQueue {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        to: String,
    },
    /// Deliver at most one ALREADY QUEUED ratcheted message and measure the
    /// actual Noise TCP + verified receipt path. This changes delivery state.
    BenchDelivery {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long)]
        peer: Option<String>,
    },
    /// Show ordered routes pinned locally for a contact.
    Routes {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        to: String,
    },
    /// Show the original named TCP route (legacy v0.3 command).
    Peer {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        to: String,
    },
    /// Manually retry queued ciphertext; uses saved route unless --peer overrides.
    Flush {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long)]
        peer: Option<String>,
    },
    /// Start both the recipient listener and automatic outgoing retry worker.
    Run {
        #[arg(long)]
        dir: PathBuf,
        /// TCP listen address. Default: loopback with an OS-chosen ephemeral port
        /// (no fixed port to fingerprint); the chosen address is printed.
        #[arg(long, default_value = DEFAULT_BIND)]
        bind: String,
        #[arg(long, default_value_t = 500)]
        poll_ms: u64,
        /// Also listen for UDP datagrams at this direct address.
        #[arg(long)]
        udp_bind: Option<String>,
        /// Enable private, rotating pairwise LAN discovery for existing pinned contacts.
        #[arg(long)]
        lan_discovery: bool,
        /// Local discovery UDP listening port (default 49577).
        #[arg(long, default_value_t = DEFAULT_DISCOVERY_PORT)]
        discovery_port: u16,
        /// Override multicast target (IPv4:port) for unicast demos or testing.
        #[arg(long)]
        discovery_target: Option<SocketAddr>,
        /// Announce this device's signed endpoint periodically (milliseconds).
        #[arg(long, default_value_t = 5000)]
        announce_ms: u64,
        /// Opt-in cover traffic: about every N ms (+-50%) send one payload-free
        /// frame to a random pinned contact that has a TCP route.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(100..=3_600_000))]
        cover_ms: Option<u64>,
        /// When cover frames may be sent: `unmetered` (default) only on AC power
        /// (unknown counts as metered); `always` ignores power state.
        #[arg(long, value_enum, default_value = "unmetered", requires = "cover_ms")]
        cover_when: CoverWhen,
        /// Opt-in timing obfuscation: wait a random 0..N ms before each outbound
        /// delivery attempt.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..=60_000))]
        send_jitter_ms: Option<u64>,
        /// Opt-in batching: hold queued v2 messages and release them together
        /// every N ms (on top of any jitter) so send times do not track typing.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..=3_600_000))]
        batch_ms: Option<u64>,
        /// Opt-in retention: periodically purge received/delivered messages older
        /// than this many seconds (see `purge`). Off by default.
        #[arg(long, value_name = "SECONDS")]
        retention_secs: Option<u64>,
    },
    /// Disappearing messages: delete received and DELIVERED messages older than
    /// N seconds (v1 and v2). Queued/undelivered items and ratchet sessions stay.
    Purge {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long, value_name = "SECONDS")]
        older_than_secs: u64,
    },
    /// PANIC WIPE: overwrite identity.vault with random bytes (crypto-shredding,
    /// which also makes the SQLCipher DB unreadable), then delete the profile
    /// directory. Needs no passphrase. IRREVERSIBLE; requires --yes.
    Wipe {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        yes: bool,
    },
    /// Accept and persist direct P2P messages, without a centralized relay.
    Listen {
        #[arg(long)]
        dir: PathBuf,
        /// TCP listen address. Default: loopback with an OS-chosen ephemeral port
        /// (no fixed port to fingerprint); the chosen address is printed.
        #[arg(long, default_value = DEFAULT_BIND)]
        bind: String,
    },
    /// Accept direct UDP datagrams as an alternative to TCP.
    ListenUdp {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:7879")]
        bind: String,
    },
    /// Decrypt only for display; SQLCipher encrypts entire local database pages.
    Inbox {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Count messages persisted on THIS device.
    Status {
        #[arg(long)]
        dir: PathBuf,
    },
}

impl Command {
    /// The profile directory every command works on (`None` for `persona`).
    fn dir_mut(&mut self) -> Option<&mut PathBuf> {
        use Command::*;
        match self {
            Init { dir, .. }
            | MigrateIdentity { dir }
            | MigrateStorage { dir }
            | Card { dir, .. }
            | AddContact { dir, .. }
            | SafetyNumber { dir, .. }
            | Send { dir, .. }
            | PrekeyExport { dir, .. }
            | PrekeyStatus { dir }
            | PrekeyImport { dir, .. }
            | PrekeyFetch { dir, .. }
            | SendRatchet { dir, .. }
            | FlushRatchet { dir, .. }
            | InboxRatchet { dir }
            | StatusRatchet { dir, .. }
            | Doctor { dir, .. }
            | Snapshot { dir }
            | SetPeer { dir, .. }
            | AddRoute { dir, .. }
            | RemoveRoute { dir, .. }
            | BenchPeer { dir, .. }
            | BenchQueue { dir, .. }
            | BenchDelivery { dir, .. }
            | Routes { dir, .. }
            | Peer { dir, .. }
            | Flush { dir, .. }
            | Run { dir, .. }
            | Purge { dir, .. }
            | Wipe { dir, .. }
            | Listen { dir, .. }
            | ListenUdp { dir, .. }
            | Inbox { dir }
            | Status { dir } => Some(dir),
            Persona { .. } => None,
        }
    }
}

/// Passphrase already read to resolve --persona, so there is one prompt.
// ponytail: process-lifetime static, not zeroized on exit; thread it through if that matters.
static CACHED_PASSPHRASE: std::sync::OnceLock<Zeroizing<String>> = std::sync::OnceLock::new();

/// Avoid leaking a private key-unlock passphrase through argv or shell history.
fn ask_passphrase(path: Option<&Path>, new_identity: bool) -> Result<Zeroizing<String>> {
    if let Some(path) = path {
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("cannot read passphrase file {}", path.display()))?;
        if !meta.file_type().is_file() {
            bail!("passphrase file must be a regular file");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                bail!(
                    "passphrase file is accessible to others; run chmod 600 {}",
                    path.display()
                );
            }
        }
        if meta.len() > 1026 {
            bail!("passphrase file too large");
        }
        let mut text = Zeroizing::new(fs::read_to_string(path)?);
        // A trailing line break is a file convention, not part of the passphrase.
        while text.ends_with('\n') || text.ends_with('\r') {
            text.pop();
        }
        return Ok(text);
    }
    if !new_identity {
        if let Some(pass) = CACHED_PASSPHRASE.get() {
            return Ok(pass.clone());
        }
    }
    let pass = Zeroizing::new(rpassword::prompt_password(if new_identity {
        "Create device passphrase: "
    } else {
        "Unlock device passphrase: "
    })?);
    if new_identity {
        let confirmation =
            Zeroizing::new(rpassword::prompt_password("Confirm device passphrase: ")?);
        if *pass != *confirmation {
            bail!("passphrases did not match");
        }
    }
    Ok(pass)
}

/// A deliberately narrow data contract for a future desktop frontend.
/// No contact IDs, keys, routes, timestamps, paths, or plaintext are exported.
fn doctor_json(report: &aether_ratchet::RatchetAudit) -> serde_json::Value {
    serde_json::json!({
        "schema": "aether.local-diagnostics.v1",
        "app_version": env!("CARGO_PKG_VERSION"),
        "status": "ok",
        "database": {"engine": "sqlcipher", "quick_check": "ok"},
        "ratchet": {
            "outbox_packets": report.outbox_packets,
            "inbox_packets": report.inbox_packets,
            "accounts": report.accounts,
            "sessions": report.sessions,
            "cached_prekeys": report.cached_prekeys
        },
        "limitations": ["no_rollback_detection", "not_a_security_audit"]
    })
}

/// Strict aggregate-only bridge for a user-selected local JSON file.
fn ui_snapshot_json(
    report: &aether_ratchet::RatchetAudit,
    (queued, delivered, received): (i64, i64, i64),
) -> serde_json::Value {
    serde_json::json!({
        "schema": "aether.local-ui-snapshot.v1",
        "app_version": env!("CARGO_PKG_VERSION"),
        "status": "ok",
        "storage": {"engine": "sqlcipher", "integrity": "ok"},
        "delivery": {"queued": queued, "delivered": delivered, "received": received},
        "ratchet": {
            "outbox_packets": report.outbox_packets,
            "inbox_packets": report.inbox_packets,
            "accounts": report.accounts,
            "sessions": report.sessions,
            "cached_prekeys": report.cached_prekeys,
        },
        "limitations": ["not_live", "not_a_security_audit", "no_rollback_detection"],
    })
}

/// v1 envelopes over UDP expose from/to/timestamp in plaintext: opt-in only.
fn require_legacy_v1(allowed: bool, what: &str) -> Result<()> {
    if !allowed {
        bail!(
            "{what} uses the legacy v1/UDP path, whose envelopes carry plaintext \
             from/to/timestamp headers; use the v2 commands (send-ratchet, flush-ratchet) \
             or pass --allow-legacy-v1 to accept the metadata exposure"
        );
    }
    Ok(())
}

/// With a Tor proxy, an onion service must forward to loopback: a listener on
/// a public or LAN address ties the identity to that IP. Refuse it unless the
/// user opted in with --allow-direct-internet. Hostnames are refused too (an
/// IP literal is required to check them).
fn require_loopback_bind(bind: &str, tor: bool, allow_direct: bool) -> Result<()> {
    if !tor || allow_direct {
        return Ok(());
    }
    let loopback = bind
        .parse::<SocketAddr>()
        .is_ok_and(|a| a.ip().to_canonical().is_loopback());
    if !loopback {
        bail!(
            "refusing --bind {bind} with a Tor proxy: a non-loopback listener links your identity \
             to this machine's IP address. Bind 127.0.0.1 (or ::1) and point the onion service at \
             it, or pass --allow-direct-internet (AETHER_ALLOW_DIRECT_INTERNET=1) to accept that"
        );
    }
    Ok(())
}

fn load_profile(dir: &Path, passphrase_file: Option<&Path>) -> Result<Profile> {
    let pass = ask_passphrase(passphrase_file, false)?;
    Profile::load(dir, pass.as_str())
}

#[tokio::main]
async fn main() -> Result<()> {
    let Args {
        passphrase_file,
        tor_proxy,
        allow_direct_internet,
        allow_classic_transport,
        allow_legacy_v1,
        persona,
        mut command,
    } = Args::parse();
    aether_transport::proxy::set_allow_direct_internet(
        allow_direct_internet
            || std::env::var("AETHER_ALLOW_DIRECT_INTERNET").is_ok_and(|v| v == "1"),
    );
    aether_session::set_allow_classic_transport(
        allow_classic_transport
            || std::env::var("AETHER_ALLOW_CLASSIC_TRANSPORT").is_ok_and(|v| v == "1"),
    );
    let tor_proxy = match tor_proxy {
        Some(addr) => Some(addr),
        None => std::env::var("AETHER_TOR_PROXY")
            .ok()
            .filter(|v| !v.is_empty())
            .map(|v| v.parse().context("AETHER_TOR_PROXY must be IP:PORT"))
            .transpose()?,
    };
    if let Some(proxy) = tor_proxy {
        aether_transport::proxy::set_tor_proxy(proxy)?;
    }
    if !allow_legacy_v1 {
        aether_transport::forbid_legacy_udp();
    }
    let password_file = passphrase_file.as_deref();
    if let Some(name) = persona {
        if matches!(
            command,
            Command::Init { .. } | Command::MigrateIdentity { .. } | Command::MigrateStorage { .. }
        ) {
            bail!("--persona cannot be used with init/migrate; use `persona new`");
        }
        let Some(dir) = command.dir_mut() else {
            bail!("--persona cannot be combined with the persona command");
        };
        let pass = ask_passphrase(password_file, false)?;
        *dir = Profile::load(dir, pass.as_str())?.persona_dir(&name)?;
        let _ = CACHED_PASSPHRASE.set(pass);
    }
    match command {
        Command::Persona { action } => match action {
            PersonaCommand::New { dir, name } => {
                let pass = ask_passphrase(password_file, false)?;
                let persona =
                    Profile::load(&dir, pass.as_str())?.create_persona(&name, pass.as_str())?;
                println!("Created persona identity {}", persona.card()?.id);
                println!("Use it with --persona <name>; the name is stored nowhere on disk.");
            }
            PersonaCommand::List { dir } => {
                let pass = ask_passphrase(password_file, false)?;
                let n = Profile::load(&dir, pass.as_str())?.persona_count()?;
                println!("{n} persona sub-profile(s) on disk (names are not stored).");
            }
        },
        Command::Init { dir, keychain } => {
            let pass = ask_passphrase(password_file, true)?;
            let profile = if keychain {
                Profile::init_with_keychain(&dir, pass.as_str())?
            } else {
                Profile::init(&dir, pass.as_str())?
            };
            println!("Created identity {}", profile.card()?.id);
            println!(
                "Encrypted local database: {}",
                dir.join("messages.sqlite3").display()
            );
            println!(
                "Private identity sealed in {}",
                dir.join("identity.vault").display()
            );
            println!("Keep your passphrase safe: this MVP has no account recovery service.");
        }
        Command::MigrateIdentity { dir } => {
            let pass = ask_passphrase(password_file, true)?;
            let profile = Profile::migrate_legacy_identity(&dir, pass.as_str())?;
            println!(
                "Migrated identity {} to encrypted local vault",
                profile.card()?.id
            );
            println!(
                "IMPORTANT: Remove older copies/backups of unencrypted identity.json yourself."
            );
        }
        Command::MigrateStorage { dir } => {
            let profile = load_profile(&dir, password_file)?;
            profile.migrate_local_storage()?;
            println!("Device-local SQLite migrated and verified with SQLCipher encryption.");
            println!("NOTE: Pre-migration copies may remain in OS backups/snapshots; handle them separately.");
        }
        Command::BenchPeer {
            dir,
            to,
            peer,
            samples,
            json,
        } => {
            let profile = load_profile(&dir, password_file)?;
            let pinned = profile.contact(&to)?;
            let endpoint = match peer {
                Some(address) => address,
                None => profile
                    .store()?
                    .routes_for(&to)?
                    .into_iter()
                    .find(|r| r.scheme == "tcp")
                    .map(|r| r.address)
                    .context("no pinned TCP route; supply --peer IP:port")?,
            };
            let address: SocketAddr = endpoint
                .parse()
                .context("bench-peer requires a numeric direct TCP IP:port")?;
            let result = benchmark_authenticated_peer(&profile, &pinned, address, samples).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                println!(
                    "Authenticated peer benchmark: {} success / {} attempts; {} failures",
                    result.succeeded, result.requested, result.failed
                );
                println!("TCP connect + signed challenge RTT (microseconds):");
                println!(
                    "min={:?} p50={:?} p95={:?} p99={:?} max={:?}",
                    result.min_us, result.p50_us, result.p95_us, result.p99_us, result.max_us
                );
                println!("NOT full message-delivery latency; 1-20 sequential fresh connections; no telemetry.");
            }
        }
        Command::BenchQueue { dir, to } => {
            let mut plaintext = String::new();
            std::io::stdin().take(2049).read_to_string(&mut plaintext)?;
            let plaintext = Zeroizing::new(plaintext);
            if plaintext.is_empty() || plaintext.len() > 2048 {
                bail!("benchmark input must be 1..=2048 UTF-8 bytes");
            }
            let profile = load_profile(&dir, password_file)?;
            let pinned = profile.contact(&to)?;
            // No network prekey bootstrap inside the queue measurement. The
            // public prekey must already be cached, or an Olm session exists.
            let (_, timings) = RatchetStore::open(&dir, profile.identity())?
                .queue_with_cached_prekey_timed(
                    profile.identity(),
                    &pinned,
                    &plaintext,
                    aether_peer::unix_time_ms()?,
                )?;
            println!("{}", serde_json::to_string_pretty(&timings)?);
        }
        Command::BenchDelivery { dir, to, peer } => {
            let profile = load_profile(&dir, password_file)?;
            let pinned = profile.contact(&to)?;
            let timings =
                benchmark_one_ratchet_delivery(&profile, &pinned, peer.as_deref()).await?;
            println!("{}", serde_json::to_string_pretty(&timings)?);
        }
        Command::Card {
            dir,
            output,
            onion,
            qr,
        } => {
            let card = load_profile(&dir, password_file)?
                .identity()
                .contact_card_with_hints(&onion)?;
            let json = serde_json::to_string_pretty(&card)?;
            if let Some(path) = output {
                use std::{fs::OpenOptions, io::Write};
                let mut opts = OpenOptions::new();
                opts.write(true).create_new(true);
                let mut file = opts.open(&path)?;
                file.write_all(json.as_bytes())?;
                println!("Exported public card to {}", path.display());
            } else {
                println!("{json}");
            }
            if qr {
                // A v3 card carries a 1184-byte ML-KEM key (about 2.8 KB as compact
                // JSON): a QR holding it would be version 40 (177x177 modules), too
                // dense to scan, and overflows with 3+ onion hints. The QR therefore
                // carries only the fingerprint, which is what in-person pairing
                // needs: scan it, use it as `add-contact --expect-fingerprint`, and
                // fetch the (self-signed) card file over any channel.
                let payload = format!("aether-fp:{}", card.id);
                let code = qrcode::QrCode::with_error_correction_level(
                    payload.as_bytes(),
                    qrcode::EcLevel::M,
                )
                .context("fingerprint too large for a QR code")?;
                println!(
                    "{}",
                    code.render::<qrcode::render::unicode::Dense1x2>()
                        .quiet_zone(true)
                        .build()
                );
                println!(
                    "QR holds only the fingerprint ({payload}); the card is too large for a QR. \
                     Exchange the card file separately, then pin it with --expect-fingerprint, \
                     or compare the safety number / pairing code."
                );
            }
        }
        Command::AddContact {
            dir,
            file,
            expect_fingerprint,
            expect_safety_number,
            expect_pairing_code,
        } => {
            let profile = load_profile(&dir, password_file)?;
            let card: aether_core::ContactCard = read_json(&file)?;
            // Fail closed: never store a newly encountered identity without an
            // explicit expected value from an independently trusted channel.
            match (expect_fingerprint, expect_safety_number, expect_pairing_code) {
                (Some(fp), None, None) => profile.add_verified_contact(&card, &fp)?,
                (None, Some(sn), None) => profile.add_contact_with_safety_number(&card, &sn)?,
                (None, None, Some(pc)) => profile.add_contact_with_pairing_code(&card, &pc)?,
                _ => bail!(
                    "provide exactly one of --expect-fingerprint, --expect-safety-number or --expect-pairing-code"
                ),
            }
            println!("Verified and pinned contact {}", card.id);
            for hint in &card.hints {
                if tor_proxy.is_none() {
                    println!("Ignored signed onion hint {hint}: no --tor-proxy was given.");
                    continue;
                }
                aether_transport::proxy::check_tcp_route(hint)?;
                profile
                    .store()?
                    .upsert_route(&card.id, "onion-hint", "tcp", hint, 50)?;
                RatchetStore::open(&dir, profile.identity())?
                    .wake_peer(&card.id, aether_peer::unix_time_ms()?)?;
                println!("Stored signed onion hint as tcp route onion-hint: {hint}");
            }
        }
        Command::SafetyNumber {
            dir,
            to,
            file,
            short,
        } => {
            let profile = load_profile(&dir, password_file)?;
            let card = match (to, file) {
                (Some(id), None) => profile.contact(&id)?,
                (None, Some(path)) => read_json(&path)?,
                _ => bail!("provide exactly one of --to or --file"),
            };
            if short {
                println!("{}", profile.pairing_code_for(&card)?);
            } else {
                println!("{}", profile.safety_number_for(&card)?);
            }
        }
        Command::Send {
            dir,
            to,
            text,
            stdin,
            peer,
        } => {
            require_legacy_v1(allow_legacy_v1, "send")?;
            let plaintext = if stdin {
                let mut input = String::new();
                std::io::stdin().take(2049).read_to_string(&mut input)?;
                input
            } else {
                text.context("send requires --stdin or --text (prefer --stdin for privacy)")?
            };
            let plaintext = Zeroizing::new(plaintext);
            if plaintext.len() > 2048 {
                bail!("message is too long (maximum 2048 UTF-8 bytes)");
            }
            if !stdin {
                eprintln!("WARNING: --text exposes plaintext to shell history/process arguments; use --stdin.");
            }
            let profile = load_profile(&dir, password_file)?;
            let card = profile.contact(&to)?;
            let encrypted = encrypt_message(profile.identity(), &card, &plaintext)?;
            // Commit BEFORE attempting network I/O.
            profile.store()?.queue_outgoing(&encrypted)?;
            println!("Queued locally (encrypted): {}", encrypted.message_id);
            if let Some(address) = peer {
                match send_direct(&address, profile.identity(), &encrypted, &card).await {
                    Ok(()) => {
                        profile.store()?.mark_delivered(&encrypted)?;
                        println!("Delivered to recipient device (signed ACK verified).");
                    }
                    Err(error) => {
                        eprintln!("Direct delivery unavailable: {error:#}");
                        eprintln!("Ciphertext remains in your local outbox; use `flush` to retry.");
                    }
                }
            }
        }
        Command::PrekeyExport {
            dir,
            output,
            rotate,
        } => {
            // Open output first: a mistaken existing pathname must not rotate
            // the cryptographic account before failing with AlreadyExists.
            use std::{fs::OpenOptions, io::Write};
            let profile = load_profile(&dir, password_file)?;
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&output)?;
            let mut ratchet = RatchetStore::open(&dir, profile.identity())?;
            ratchet.init_account(profile.identity())?;
            let (bundle, generated) = ratchet.export_prekey_bundle(
                profile.identity(),
                aether_peer::unix_time_ms()?,
                rotate,
            )?;
            file.write_all(&serde_json::to_vec_pretty(&bundle)?)?;
            println!(
                "Exported public v2 signed prekey to {} ({}; expires at {} ms UTC)",
                output.display(),
                if generated { "new key" } else { "reused key" },
                bundle.expires_at_ms
            );
            println!(
                "Directly share with a pinned contact; previous published keys are not revoked."
            );
        }
        Command::PrekeyStatus { dir } => {
            let profile = load_profile(&dir, password_file)?;
            let mut store = RatchetStore::open(&dir, profile.identity())?;
            store.init_account(profile.identity())?;
            let state =
                store.local_prekey_status(profile.identity(), aether_peer::unix_time_ms()?)?;
            println!(
                "Local Olm prekey ready for re-export: {}",
                state.suitable_for_export
            );
            println!(
                "Current bundle issued: {:?}; expires: {:?} (Unix ms)",
                state.issued_at_ms, state.expires_at_ms
            );
            println!(
                "Current bundle possibly consumed: {}",
                state.likely_consumed
            );
            println!(
                "Retained one-time keys: {} / {}",
                state.stored_one_time_keys, state.key_capacity
            );
            println!("Device-local diagnostics only; no remote key service queried.");
        }
        Command::PrekeyImport { dir, file } => {
            let metadata = fs::metadata(&file)?;
            if metadata.len() > 4096 {
                bail!("prekey file exceeds 4096-byte limit");
            }
            let bundle: SignedPrekeyBundle = serde_json::from_slice(&fs::read(&file)?)?;
            let profile = load_profile(&dir, password_file)?;
            let pinned = profile.contact(&bundle.peer_id)?;
            RatchetStore::open(&dir, profile.identity())?.import_prekey(
                &pinned,
                &bundle,
                aether_peer::unix_time_ms()?,
            )?;
            println!(
                "Imported signed prekey for previously pinned contact {}",
                pinned.id
            );
        }
        Command::PrekeyFetch { dir, to, peer } => {
            let profile = load_profile(&dir, password_file)?;
            let pinned = profile.contact(&to)?;
            let addresses: Vec<String> = match peer {
                Some(address) => vec![address],
                None => profile
                    .store()?
                    .routes_for(&to)?
                    .into_iter()
                    .filter(|r| r.scheme == "tcp")
                    .take(4)
                    .map(|r| r.address)
                    .collect(),
            };
            if addresses.is_empty() {
                bail!("no direct TCP route for pinned peer; add-route or supply --peer");
            }
            let mut failures = Vec::new();
            let mut refreshed = None;
            for address in addresses {
                match fetch_prekey_direct(&profile, &pinned, &address).await {
                    Ok(bundle) => {
                        refreshed = Some(bundle);
                        break;
                    }
                    Err(error) => failures.push(format!("{address}: {error:#}")),
                }
            }
            let bundle = refreshed.ok_or_else(|| {
                anyhow::anyhow!(
                    "all authenticated direct prekey fetches failed: {}",
                    failures.join("; ")
                )
            })?;
            println!(
                "Directly refreshed authenticated prekey for pinned peer {}",
                pinned.id
            );
            println!(
                "Signed prekey expires at {} Unix ms; persisted on this device only",
                bundle.expires_at_ms
            );
        }
        Command::SendRatchet {
            dir,
            to,
            peer,
            no_auto_prekey,
        } => {
            let mut plaintext = String::new();
            std::io::stdin().take(2049).read_to_string(&mut plaintext)?;
            let plaintext = Zeroizing::new(plaintext);
            if plaintext.is_empty() || plaintext.len() > 2048 {
                bail!("ratcheted message must be 1..=2048 UTF-8 bytes");
            }
            let profile = load_profile(&dir, password_file)?;
            let pinned = profile.contact(&to)?;
            if !no_auto_prekey {
                let outcome =
                    aether_peer::prepare_ratchet_prekeys(&profile, &pinned, peer.as_deref())
                        .await?;
                eprintln!("Aether v2 prekey bootstrap: {outcome:?}");
            }
            let packet = RatchetStore::open(&dir, profile.identity())?.queue_with_cached_prekey(
                profile.identity(),
                &pinned,
                &plaintext,
                aether_peer::unix_time_ms()?,
            )?;
            println!(
                "Queued v2 ratchet ciphertext locally: {}",
                packet.message_id
            );
            if let Some(address) = peer {
                let (sent, remaining) =
                    flush_ratchet_for(&profile, &pinned, Some(&address)).await?;
                println!("v2 TCP: {sent} delivered; {remaining} queued after failed attempt(s)");
            }
        }
        Command::FlushRatchet {
            dir,
            to,
            peer,
            batch_ms,
        } => {
            if let Some(ms) = batch_ms {
                aether_transport::set_batch_ms(ms);
            }
            let profile = load_profile(&dir, password_file)?;
            let pinned = profile.contact(&to)?;
            let (sent, remaining) = flush_ratchet_for(&profile, &pinned, peer.as_deref()).await?;
            println!("v2 TCP: {sent} delivered; {remaining} queued after failed attempt(s)");
        }
        Command::InboxRatchet { dir } => {
            let profile = load_profile(&dir, password_file)?;
            let messages = RatchetStore::open(&dir, profile.identity())?.inbox_messages()?;
            if messages.is_empty() {
                println!("No ratcheted v2 messages on this device");
            }
            for (id, from, text) in messages {
                println!("v2 FROM {from} [{id}]\n{text}\n");
            }
        }
        Command::Doctor { dir, json } => {
            let profile = load_profile(&dir, password_file)?;
            // Profile unlock authenticates the device vault; these checks then
            // access only device-local SQLCipher files. Do not print secrets.
            profile.store()?;
            let report = RatchetStore::open(&dir, profile.identity())?.audit()?;
            if json {
                println!("{}", serde_json::to_string(&doctor_json(&report))?);
            } else {
                println!("Aether 2.2 local diagnostics: PASS");
                println!("SQLCipher: unlocked; SQLite quick_check: ok");
                println!(
                    "v2 outbox: {}, inbox: {}, accounts: {}, sessions: {}, cached prekeys: {}",
                    report.outbox_packets,
                    report.inbox_packets,
                    report.accounts,
                    report.sessions,
                    report.cached_prekeys
                );
                println!(
                    "This does not detect restored database snapshots or certify E2EE security."
                );
            }
        }
        Command::StatusRatchet { dir, json } => {
            let profile = load_profile(&dir, password_file)?;
            let (queued, delivered, received) =
                RatchetStore::open(&dir, profile.identity())?.counts()?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "schema": "aether.local-ratchet-status.v1",
                        "queued": queued,
                        "delivered": delivered,
                        "received": received,
                    })
                );
            } else {
                println!("Device-local ratchet v2: {queued} queued, {delivered} delivered, {received} received");
            }
        }
        Command::Snapshot { dir } => {
            let profile = load_profile(&dir, password_file)?;
            let store = RatchetStore::open(&dir, profile.identity())?;
            let audit = store.audit()?;
            let counts = store.counts()?;
            println!(
                "{}",
                serde_json::to_string(&ui_snapshot_json(&audit, counts))?
            );
        }
        Command::SetPeer { dir, to, address } => {
            aether_transport::proxy::check_tcp_route(&address)?;
            let profile = load_profile(&dir, password_file)?;
            profile.contact(&to)?; // only persist routes for a pinned identity
            profile.store()?.set_peer_endpoint(&to, &address)?;
            RatchetStore::open(&dir, profile.identity())?
                .wake_peer(&to, aether_peer::unix_time_ms()?)?;
            println!("Saved direct route to {to}: {address} on this device only.");
            println!("Note: the route is not cryptographic identity verification.");
        }
        Command::AddRoute {
            dir,
            to,
            name,
            transport,
            address,
            priority,
        } => {
            match transport.as_str() {
                "udp" => require_legacy_v1(allow_legacy_v1, "a udp:// route")?,
                "tcp" => aether_transport::proxy::check_tcp_route(&address)?,
                _ => {}
            }
            let profile = load_profile(&dir, password_file)?;
            profile.contact(&to)?;
            profile
                .store()?
                .upsert_route(&to, &name, &transport, &address, priority)?;
            if transport == "tcp" {
                RatchetStore::open(&dir, profile.identity())?
                    .wake_peer(&to, aether_peer::unix_time_ms()?)?;
            }
            println!("Local route {name}: {transport}://{address} (priority {priority}) for {to}");
        }
        Command::RemoveRoute { dir, to, name } => {
            let profile = load_profile(&dir, password_file)?;
            profile.contact(&to)?;
            profile.store()?.remove_route(&to, &name)?;
            println!("Removed local route {name} (queued ciphertext retained)");
        }
        Command::Routes { dir, to } => {
            let profile = load_profile(&dir, password_file)?;
            profile.contact(&to)?;
            let routes = profile.store()?.routes_for(&to)?;
            if routes.is_empty() {
                println!("No direct routes configured for {to}");
            }
            for route in routes {
                println!(
                    "{}: {}://{} [priority {}]",
                    route.name, route.scheme, route.address, route.priority
                );
            }
        }
        Command::Peer { dir, to } => {
            let profile = load_profile(&dir, password_file)?;
            profile.contact(&to)?;
            match profile.store()?.peer_endpoint(&to)? {
                Some(address) => println!("Saved direct route for {to}: {address}"),
                None => println!("No direct route stored for {to}. Use set-peer."),
            }
        }
        Command::Run {
            dir,
            bind,
            poll_ms,
            udp_bind,
            lan_discovery,
            discovery_port,
            discovery_target,
            announce_ms,
            cover_ms,
            cover_when,
            send_jitter_ms,
            batch_ms,
            retention_secs,
        } => {
            require_loopback_bind(
                &bind,
                tor_proxy.is_some(),
                aether_transport::proxy::allow_direct_internet(),
            )?;
            if !lan_discovery && discovery_target.is_some() {
                bail!("--discovery-target requires --lan-discovery");
            }
            if udp_bind.is_some() {
                require_legacy_v1(allow_legacy_v1, "run --udp-bind")?;
            }
            if lan_discovery && tor_proxy.is_some() {
                bail!(
                    "--lan-discovery sends local multicast and cannot be combined with --tor-proxy"
                );
            }
            let profile = load_profile(&dir, password_file)?;
            let discovery = if lan_discovery {
                let default_target = SocketAddr::V4(SocketAddrV4::new(GROUP, discovery_port));
                let target = discovery_target.unwrap_or(default_target);
                if !target.is_ipv4() {
                    bail!("MVP 0.8 supports IPv4 discovery only");
                }
                println!("Private LAN discovery enabled: fingerprints are not broadcast; source IP and traffic remain visible.");
                Some(LanConfig {
                    listen_port: discovery_port,
                    target,
                    announce_every: Duration::from_millis(announce_ms),
                })
            } else {
                None
            };
            if let Some(secs) = retention_secs {
                let worker = profile.clone();
                let every = Duration::from_secs(secs.clamp(5, 300));
                println!(
                    "Retention enabled: purging received/delivered messages older than {secs}s."
                );
                tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(every).await;
                        let p = worker.clone();
                        let outcome = tokio::task::spawn_blocking(move || {
                            p.purge_older_than(Duration::from_secs(secs))
                        })
                        .await;
                        match outcome {
                            Ok(Ok(0)) => {}
                            Ok(Ok(n)) => println!("Retention purge removed {n} row(s)."),
                            Ok(Err(e)) => eprintln!("retention purge failed: {e:#}"),
                            Err(e) => eprintln!("retention purge task failed: {e}"),
                        }
                    }
                });
            }
            println!("Local-first daemon: no central connection or central message storage.");
            println!("Polling both local v1 and ratcheted v2 outboxes every {poll_ms} ms. Press Ctrl+C to stop.");
            if let Some(ms) = batch_ms {
                aether_transport::set_batch_ms(ms);
            }
            if let Some(max) = send_jitter_ms {
                aether_transport::set_send_jitter_ms(max);
            }
            let cover = async {
                match cover_ms {
                    Some(ms) => {
                        aether_peer::cover_loop(
                            profile.clone(),
                            ms,
                            cover_when == CoverWhen::Unmetered,
                        )
                        .await
                    }
                    None => std::future::pending().await,
                }
            };
            let device = run_device_with_discovery(
                profile.clone(),
                &bind,
                udp_bind.as_deref(),
                Duration::from_millis(poll_ms),
                discovery,
            );
            tokio::select! {
                result = device => result?,
                result = cover => result?,
            }
        }
        Command::Purge {
            dir,
            older_than_secs,
        } => {
            let profile = load_profile(&dir, password_file)?;
            let n = profile.purge_older_than(Duration::from_secs(older_than_secs))?;
            println!("Purged {n} message row(s) older than {older_than_secs}s; queued and session state kept.");
        }
        Command::Wipe { dir, yes } => {
            if !yes {
                bail!("wipe is irreversible and destroys this profile: re-run with --yes");
            }
            aether_peer::wipe_profile(&dir)?;
            println!("Profile wiped: identity.vault overwritten, directory removed.");
            println!("NOTE: SSD wear-levelling, APFS snapshots and backups may keep old blocks; the destroyed identity key is the real protection.");
        }
        Command::Flush { dir, to, peer } => {
            require_legacy_v1(allow_legacy_v1, "flush")?;
            let profile = load_profile(&dir, password_file)?;
            let recipient = profile.contact(&to)?;
            let routes = match peer {
                Some(address) => vec![PeerRoute {
                    name: "manual-tcp".into(),
                    scheme: "tcp".into(),
                    address,
                    priority: 0,
                }],
                None => profile.store()?.routes_for(&to)?,
            };
            if routes.is_empty() {
                anyhow::bail!("no direct routes; use add-route");
            }
            let pending = profile.store()?.queued_for(&to)?;
            if pending.is_empty() {
                println!("No locally queued messages for this peer.");
                return Ok(());
            }
            let transports = TransportRegistry::defaults();
            let mut delivered = 0;
            for envelope in &pending {
                match send_over_routes(
                    profile.identity(),
                    envelope,
                    &recipient,
                    &routes,
                    &transports,
                )
                .await
                {
                    Ok(route) => {
                        profile.store()?.mark_delivered(envelope)?;
                        delivered += 1;
                        println!("Delivered {} using {route}", envelope.message_id);
                    }
                    Err(error) => eprintln!("Could not deliver {}: {error:#}", envelope.message_id),
                }
            }
            println!(
                "Delivered {delivered}/{}; remaining ciphertext stays local.",
                pending.len()
            );
        }
        Command::Listen { dir, bind } => {
            require_loopback_bind(
                &bind,
                tor_proxy.is_some(),
                aether_transport::proxy::allow_direct_internet(),
            )?;
            let profile = load_profile(&dir, password_file)?;
            listen(profile, &bind).await?;
        }
        Command::ListenUdp { dir, bind } => {
            require_legacy_v1(allow_legacy_v1, "listen-udp")?;
            let profile = load_profile(&dir, password_file)?;
            listen_udp(profile, &bind).await?;
        }
        Command::Inbox { dir } => {
            let profile = load_profile(&dir, password_file)?;
            let messages = profile.store()?.inbox()?;
            if messages.is_empty() {
                println!("No received messages on this device.");
            }
            for message in messages {
                let contact = match profile.contact(&message.from) {
                    Ok(c) => c,
                    Err(_) => {
                        eprintln!("Skipped message from missing contact {}", message.from);
                        continue;
                    }
                };
                match decrypt_message(profile.identity(), &contact, &message) {
                    Ok(plaintext) => println!(
                        "FROM {} [{}]\n{}\n",
                        message.from, message.message_id, plaintext
                    ),
                    Err(error) => {
                        eprintln!("Rejected local packet {}: {error:#}", message.message_id)
                    }
                }
            }
        }
        Command::Status { dir } => {
            let count = load_profile(&dir, password_file)?.store()?.counts()?;
            println!(
                "On this device: {} queued, {} delivered, {} received",
                count.queued, count.delivered, count.received
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod diagnostics_tests {
    use super::*;

    #[test]
    fn ui_snapshot_exports_aggregates_only() {
        let audit = aether_ratchet::RatchetAudit {
            outbox_packets: 7,
            inbox_packets: 3,
            accounts: 1,
            sessions: 2,
            cached_prekeys: 4,
        };
        let obj = ui_snapshot_json(&audit, (2, 5, 3));
        assert_eq!(obj["schema"], "aether.local-ui-snapshot.v1");
        assert_eq!(obj["app_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(obj["delivery"]["queued"], 2);
        assert_eq!(obj["ratchet"]["sessions"], 2);
        assert_eq!(obj.as_object().unwrap().len(), 7);
        let encoded = obj.to_string();
        for forbidden in [
            "private_key",
            "identity",
            "message_id",
            "plaintext",
            "contact",
            "peer_id",
            "profile_dir",
            "ip_address",
            "route",
        ] {
            assert!(
                !encoded.contains(forbidden),
                "unexpected field: {forbidden}"
            );
        }
    }

    #[test]
    fn json_diagnostics_emit_only_known_aggregate_fields() {
        let audit = aether_ratchet::RatchetAudit {
            outbox_packets: 4,
            inbox_packets: 2,
            accounts: 1,
            sessions: 3,
            cached_prekeys: 5,
        };
        let value = doctor_json(&audit);
        assert_eq!(value["schema"], "aether.local-diagnostics.v1");
        assert_eq!(value["ratchet"]["outbox_packets"], 4);
        assert_eq!(value["database"]["quick_check"], "ok");
        assert_eq!(value["status"], "ok");
        let encoded = serde_json::to_string(&value).unwrap();
        for forbidden in [
            "private_key",
            "message_plaintext",
            "contacts",
            "peer_ids",
            "profile_dir",
            "ip_address",
        ] {
            assert!(
                !encoded.contains(forbidden),
                "unexpected diagnostic field: {forbidden}"
            );
        }
        assert_eq!(value.as_object().unwrap().len(), 6);
    }
}

#[cfg(test)]
mod bind_tests {
    use super::*;

    #[test]
    fn listen_and_run_default_to_ephemeral_port_and_explicit_bind_wins() {
        let bind = |argv: &[&str]| match Args::try_parse_from(argv).unwrap().command {
            Command::Listen { bind, .. } | Command::Run { bind, .. } => bind,
            _ => unreachable!(),
        };
        assert_eq!(bind(&["a", "listen", "--dir", "d"]), "127.0.0.1:0");
        assert_eq!(bind(&["a", "run", "--dir", "d"]), "127.0.0.1:0");
        assert_eq!(
            bind(&["a", "run", "--dir", "d", "--bind", "127.0.0.1:7878"]),
            "127.0.0.1:7878"
        );
    }

    #[test]
    fn tor_proxy_refuses_non_loopback_bind_without_allow_direct_internet() {
        for ok in [
            "127.0.0.1:0",
            "127.5.5.5:80",
            "[::1]:7878",
            "[::ffff:127.0.0.1]:1",
        ] {
            assert!(require_loopback_bind(ok, true, false).is_ok(), "{ok}");
        }
        for bad in [
            "0.0.0.0:7878",
            "[::]:7878",
            "192.168.1.5:1",
            "8.8.8.8:1",
            "localhost:80",
            "garbage",
        ] {
            let e = require_loopback_bind(bad, true, false)
                .unwrap_err()
                .to_string();
            assert!(e.contains("--allow-direct-internet"), "{e}");
            // No Tor proxy, or the explicit opt-in: allowed as before.
            assert!(require_loopback_bind(bad, false, false).is_ok(), "{bad}");
            assert!(require_loopback_bind(bad, true, true).is_ok(), "{bad}");
        }
    }
}
