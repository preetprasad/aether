use aether_core::{decrypt_message, encrypt_message};
use aether_peer::{listen, read_json, send_direct, Profile};
use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "aether-cli", about = "Aether: local-first encrypted direct-peer messenger MVP")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a local identity and a private device-side SQLite database.
    Init { #[arg(long)] dir: PathBuf },
    /// Display a shareable PUBLIC contact card, or write a JSON file.
    Card { #[arg(long)] dir: PathBuf, #[arg(long)] output: Option<PathBuf> },
    /// Import a pinned contact; verify its fingerprint out of band first!
    AddContact { #[arg(long)] dir: PathBuf, #[arg(long)] file: PathBuf },
    /// Encrypt and persist locally. Optional --peer attempts immediate P2P delivery.
    Send {
        #[arg(long)] dir: PathBuf,
        #[arg(long)] to: String,
        #[arg(long)] text: String,
        #[arg(long)] peer: Option<String>,
    },
    /// Retry all queued ciphertext directly to the recipient's listening device.
    Flush {
        #[arg(long)] dir: PathBuf,
        #[arg(long)] to: String,
        #[arg(long)] peer: String,
    },
    /// Accept and persist direct P2P messages, without a centralized relay.
    Listen {
        #[arg(long)] dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:7878")] bind: String,
    },
    /// Decrypt only for display; SQLite itself contains encrypted envelopes.
    Inbox { #[arg(long)] dir: PathBuf },
    /// Count messages persisted on THIS device.
    Status { #[arg(long)] dir: PathBuf },
}

#[tokio::main]
async fn main() -> Result<()> {
    match Args::parse().command {
        Command::Init { dir } => {
            let profile = Profile::init(&dir)?;
            println!("Created identity {}", profile.card()?.id);
            println!("Local database: {}", dir.join("messages.sqlite3").display());
            println!("WARNING: private keys are stored unencrypted in identity.json in this prototype.");
        }
        Command::Card { dir, output } => {
            let card = Profile::load(&dir)?.card()?;
            let json = serde_json::to_string_pretty(&card)?;
            if let Some(path) = output {
                use std::{fs::OpenOptions, io::Write};
                let mut opts = OpenOptions::new();
                opts.write(true).create_new(true);
                let mut file = opts.open(&path)?;
                file.write_all(json.as_bytes())?;
                println!("Exported public card to {}", path.display());
            } else { println!("{json}"); }
        }
        Command::AddContact { dir, file } => {
            let profile = Profile::load(&dir)?;
            let card = read_json(&file)?;
            profile.add_contact(&card)?;
            println!("Pinned contact {}", card.id);
            println!("Verify the fingerprint over an independent trusted channel.");
        }
        Command::Send { dir, to, text, peer } => {
            let profile = Profile::load(&dir)?;
            let card = profile.contact(&to)?;
            let encrypted = encrypt_message(profile.identity(), &card, &text)?;
            // Commit BEFORE attempting network I/O.
            profile.store()?.queue_outgoing(&encrypted)?;
            println!("Queued locally (encrypted): {}", encrypted.message_id);
            if let Some(address) = peer {
                match send_direct(&address, &encrypted, &card).await {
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
        Command::Flush { dir, to, peer } => {
            let profile = Profile::load(&dir)?;
            let recipient = profile.contact(&to)?;
            let pending = profile.store()?.queued_for(&to)?;
            if pending.is_empty() { println!("No locally queued messages for this peer."); return Ok(()); }
            let mut delivered = 0;
            for envelope in &pending {
                match send_direct(&peer, envelope, &recipient).await {
                    Ok(()) => {
                        profile.store()?.mark_delivered(envelope)?;
                        delivered += 1;
                        println!("Delivered {}", envelope.message_id);
                    }
                    Err(error) => {
                        eprintln!("Could not deliver {}: {error:#}", envelope.message_id);
                        // Do not mark as delivered and do not delete.
                    }
                }
            }
            println!("Delivered {delivered}/{}; remaining ciphertext stays local.", pending.len());
        }
        Command::Listen { dir, bind } => {
            let profile = Profile::load(&dir)?;
            listen(profile, &bind).await?;
        }
        Command::Inbox { dir } => {
            let profile = Profile::load(&dir)?;
            let messages = profile.store()?.inbox()?;
            if messages.is_empty() { println!("No received messages on this device."); }
            for message in messages {
                let contact = match profile.contact(&message.from) {
                    Ok(c) => c,
                    Err(_) => { eprintln!("Skipped message from missing contact {}", message.from); continue; }
                };
                match decrypt_message(profile.identity(), &contact, &message) {
                    Ok(plaintext) => println!("FROM {} [{}]\n{}\n", message.from, message.message_id, plaintext),
                    Err(error) => eprintln!("Rejected local packet {}: {error:#}", message.message_id),
                }
            }
        }
        Command::Status { dir } => {
            let count = Profile::load(&dir)?.store()?.counts()?;
            println!("On this device: {} queued, {} delivered, {} received", count.queued, count.delivered, count.received);
        }
    }
    Ok(())
}
