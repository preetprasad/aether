use aether_core::{decrypt_message, encrypt_message};
use aether_peer::{listen, listen_udp, read_json, run_device_with_udp, send_direct, send_over_routes, Profile};
use aether_storage::PeerRoute;
use aether_transport::TransportRegistry;
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::{path::PathBuf, time::Duration};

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
    /// Pin an explicit direct IP:port route on THIS device (no directory server).
    SetPeer {
        #[arg(long)] dir: PathBuf,
        #[arg(long)] to: String,
        #[arg(long)] address: String,
    },
    /// Upsert a named direct route. Lower priority is tried first.
    AddRoute {
        #[arg(long)] dir: PathBuf,
        #[arg(long)] to: String,
        #[arg(long)] name: String,
        #[arg(long)] transport: String,
        #[arg(long)] address: String,
        #[arg(long, default_value_t = 100)] priority: u32,
    },
    /// Remove one named route without deleting queued messages.
    RemoveRoute { #[arg(long)] dir: PathBuf, #[arg(long)] to: String, #[arg(long)] name: String },
    /// Show ordered routes pinned locally for a contact.
    Routes { #[arg(long)] dir: PathBuf, #[arg(long)] to: String },
    /// Show the original named TCP route (legacy v0.3 command).
    Peer {
        #[arg(long)] dir: PathBuf,
        #[arg(long)] to: String,
    },
    /// Manually retry queued ciphertext; uses saved route unless --peer overrides.
    Flush {
        #[arg(long)] dir: PathBuf,
        #[arg(long)] to: String,
        #[arg(long)] peer: Option<String>,
    },
    /// Start both the recipient listener and automatic outgoing retry worker.
    Run {
        #[arg(long)] dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:7878")] bind: String,
        #[arg(long, default_value_t = 500)] poll_ms: u64,
        /// Also listen for UDP datagrams at this direct address.
        #[arg(long)] udp_bind: Option<String>,
    },
    /// Accept and persist direct P2P messages, without a centralized relay.
    Listen {
        #[arg(long)] dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:7878")] bind: String,
    },
    /// Accept direct UDP datagrams as an alternative to TCP.
    ListenUdp {
        #[arg(long)] dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:7879")] bind: String,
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
        Command::SetPeer { dir, to, address } => {
            let profile = Profile::load(&dir)?;
            profile.contact(&to)?; // only persist routes for a pinned identity
            profile.store()?.set_peer_endpoint(&to, &address)?;
            println!("Saved direct route to {to}: {address} on this device only.");
            println!("Note: the route is not cryptographic identity verification.");
        }
        Command::AddRoute { dir, to, name, transport, address, priority } => {
            let profile = Profile::load(&dir)?;
            profile.contact(&to)?;
            profile.store()?.upsert_route(&to, &name, &transport, &address, priority)?;
            println!("Local route {name}: {transport}://{address} (priority {priority}) for {to}");
        }
        Command::RemoveRoute { dir, to, name } => {
            let profile = Profile::load(&dir)?;
            profile.contact(&to)?;
            profile.store()?.remove_route(&to, &name)?;
            println!("Removed local route {name} (queued ciphertext retained)");
        }
        Command::Routes { dir, to } => {
            let profile = Profile::load(&dir)?;
            profile.contact(&to)?;
            let routes = profile.store()?.routes_for(&to)?;
            if routes.is_empty() { println!("No direct routes configured for {to}"); }
            for route in routes {
                println!("{}: {}://{} [priority {}]", route.name, route.scheme, route.address, route.priority);
            }
        }
        Command::Peer { dir, to } => {
            let profile = Profile::load(&dir)?;
            profile.contact(&to)?;
            match profile.store()?.peer_endpoint(&to)? {
                Some(address) => println!("Saved direct route for {to}: {address}"),
                None => println!("No direct route stored for {to}. Use set-peer."),
            }
        }
        Command::Run { dir, bind, poll_ms, udp_bind } => {
            let profile = Profile::load(&dir)?;
            println!("Local-first daemon: no central connection or central message storage.");
            println!("Polling local outbox every {poll_ms} ms. Press Ctrl+C to stop.");
            run_device_with_udp(profile, &bind, udp_bind.as_deref(), Duration::from_millis(poll_ms)).await?;
        }
        Command::Flush { dir, to, peer } => {
            let profile = Profile::load(&dir)?;
            let recipient = profile.contact(&to)?;
            let routes = match peer {
                Some(address) => vec![PeerRoute {
                    name: "manual-tcp".into(), scheme: "tcp".into(), address, priority: 0,
                }],
                None => profile.store()?.routes_for(&to)?,
            };
            if routes.is_empty() { anyhow::bail!("no direct routes; use add-route"); }
            let pending = profile.store()?.queued_for(&to)?;
            if pending.is_empty() { println!("No locally queued messages for this peer."); return Ok(()); }
            let transports = TransportRegistry::defaults();
            let mut delivered = 0;
            for envelope in &pending {
                match send_over_routes(envelope, &recipient, &routes, &transports).await {
                    Ok(route) => {
                        profile.store()?.mark_delivered(envelope)?;
                        delivered += 1;
                        println!("Delivered {} using {route}", envelope.message_id);
                    }
                    Err(error) => eprintln!("Could not deliver {}: {error:#}", envelope.message_id),
                }
            }
            println!("Delivered {delivered}/{}; remaining ciphertext stays local.", pending.len());
        }
        Command::Listen { dir, bind } => {
            let profile = Profile::load(&dir)?;
            listen(profile, &bind).await?;
        }
        Command::ListenUdp { dir, bind } => {
            let profile = Profile::load(&dir)?;
            listen_udp(profile, &bind).await?;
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
