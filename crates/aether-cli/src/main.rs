use aether_core::{
    crypto::{sign_auth, ContactCard, Identity},
    decrypt_message, encrypt_message,
    protocol::codec,
    ClientFrame, ServerFrame,
};
use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use futures_util::{SinkExt, StreamExt};
use serde::de::DeserializeOwned;
use std::{collections::HashSet, fs::{self, OpenOptions}, io::Write, path::{Path, PathBuf}};
use tokio::net::TcpStream;
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "aether", about = "Experimental authenticated encrypted Rust messenger")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a local signing and encryption identity.
    Init { #[arg(long)] dir: PathBuf },
    /// Print or export a public contact card (NEVER contains private keys).
    Card { #[arg(long)] dir: PathBuf, #[arg(long)] output: Option<PathBuf> },
    /// Import an out-of-band contact card after fingerprint verification.
    AddContact { #[arg(long)] dir: PathBuf, #[arg(long)] file: PathBuf },
    /// Encrypt a message and queue it on the relay.
    Send {
        #[arg(long)] dir: PathBuf,
        #[arg(long)] to: String,
        #[arg(long)] text: String,
        #[arg(long, default_value = "127.0.0.1:7878")] relay: String,
    },
    /// Poll a mailbox and decrypt messages from imported contacts.
    Inbox {
        #[arg(long)] dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:7878")] relay: String,
    },
}

type Connection = Framed<TcpStream, LengthDelimitedCodec>;

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    match args.command {
        Command::Init { dir } => init_identity(&dir)?,
        Command::Card { dir, output } => {
            let card = load_identity(&dir)?.contact_card()?;
            let json = serde_json::to_string_pretty(&card)?;
            if let Some(path) = output {
                // Contact cards are public, but avoid overwriting existing files.
                create_file(&path, json.as_bytes())?;
                println!("Public contact card exported to {}", path.display());
            } else {
                println!("{json}");
            }
        }
        Command::AddContact { dir, file } => {
            let card: ContactCard = read_json(&file)?;
            card.verify()?;
            let contacts = dir.join("contacts");
            fs::create_dir_all(&contacts)?;
            let destination = contacts.join(format!("{}.json", card.id));
            if destination.exists() {
                let existing: ContactCard = read_json(&destination)?;
                if existing != card {
                    bail!("a contact with this identity already exists; refusing to replace its pinned key");
                }
                println!("Already trusted: {}", card.id);
            } else {
                create_file(&destination, &serde_json::to_vec_pretty(&card)?)?;
                println!("Imported contact: {}", card.id);
                println!("Check this fingerprint against an independent channel before trusting it.");
            }
        }
        Command::Send { dir, to, text, relay } => {
            let identity = load_identity(&dir)?;
            let recipient = load_contact(&dir, &to)?;
            let packet = encrypt_message(&identity, &recipient, &text)?;
            let message_id = packet.message_id.clone();
            let mut connection = connect_and_auth(&relay, &identity).await?;
            send_frame(&mut connection, &ClientFrame::Send { envelope: packet }).await?;
            match receive_frame(&mut connection).await? {
                ServerFrame::Stored { message_id: stored } if stored == message_id => {
                    println!("Relay accepted encrypted message {message_id} for {to}");
                    println!("Status: queued on relay, NOT confirmed delivered to recipient.");
                }
                ServerFrame::Error { message } => bail!("relay rejected message: {message}"),
                other => bail!("unexpected response: {other:?}"),
            }
        }
        Command::Inbox { dir, relay } => {
            let identity = load_identity(&dir)?;
            let mut connection = connect_and_auth(&relay, &identity).await?;
            send_frame(&mut connection, &ClientFrame::Poll).await?;
            let messages = match receive_frame(&mut connection).await? {
                ServerFrame::Inbox { messages } => messages,
                ServerFrame::Error { message } => bail!("relay denied polling: {message}"),
                other => bail!("unexpected response: {other:?}"),
            };
            if messages.is_empty() {
                println!("No pending messages.");
                return Ok(());
            }

            let mut seen = load_seen(&dir)?;
            let mut ack_ids = Vec::new();
            for message in messages {
                if seen.contains(&message.message_id) {
                    // Previously saved locally but the ACK may have been lost.
                    ack_ids.push(message.message_id);
                    continue;
                }
                let sender = match load_contact(&dir, &message.from) {
                    Ok(card) => card,
                    Err(_) => {
                        eprintln!("Message {} from unknown contact {}; import their card first (not ACKed)", message.message_id, message.from);
                        continue;
                    }
                };
                match decrypt_message(&identity, &sender, &message) {
                    Ok(text) => {
                        // Record the ID before acknowledging remote removal.
                        seen.insert(message.message_id.clone());
                        save_seen(&dir, &seen)?;
                        println!("FROM {}  [{}]", message.from, message.message_id);
                        println!("{text}\n");
                        ack_ids.push(message.message_id);
                    }
                    Err(error) => eprintln!("Rejected packet {}: {error:#} (not ACKed)", message.message_id),
                }
            }
            if !ack_ids.is_empty() {
                send_frame(&mut connection, &ClientFrame::Ack { message_ids: ack_ids }).await?;
                match receive_frame(&mut connection).await? {
                    ServerFrame::Acknowledged { count } => println!("Acknowledged {count} packet(s)."),
                    ServerFrame::Error { message } => bail!("relay ACK failure: {message}"),
                    other => bail!("unexpected ACK response: {other:?}"),
                }
            }
        }
    }
    Ok(())
}

fn init_identity(dir: &Path) -> Result<()> {
    if dir.join("identity.json").exists() { bail!("identity already exists; refusing to overwrite private keys"); }
    create_private_dir(dir)?;
    create_private_dir(&dir.join("contacts"))?;
    let identity = Identity::generate();
    let id = identity.contact_card()?.id;
    create_file(&dir.join("identity.json"), &serde_json::to_vec_pretty(&identity)?)?;
    println!("Created local identity: {id}");
    println!("Private keys stored UNENCRYPTED at {} (file access restricted on Unix).", dir.join("identity.json").display());
    println!("To share your public card: aether-cli card --dir {}", dir.display());
    Ok(())
}

fn create_private_dir(dir: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)] {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    Ok(())
}

fn create_file(path: &Path, data: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)] {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&fs::read(path).with_context(|| format!("cannot read {}", path.display()))?)?)
}

fn load_identity(dir: &Path) -> Result<Identity> {
    read_json(&dir.join("identity.json"))
}

fn load_contact(dir: &Path, id: &str) -> Result<ContactCard> {
    // Reject traversal / malformed identifiers before constructing a path.
    if id.len() != 64 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
        bail!("contact ID must be 64 hexadecimal characters");
    }
    let card: ContactCard = read_json(&dir.join("contacts").join(format!("{id}.json")))?;
    card.verify()?;
    if card.id != id { bail!("contact ID mismatch on disk"); }
    Ok(card)
}

fn load_seen(dir: &Path) -> Result<HashSet<String>> {
    let path = dir.join("seen.json");
    if !path.exists() { return Ok(HashSet::new()); }
    read_json(&path)
}

fn save_seen(dir: &Path, seen: &HashSet<String>) -> Result<()> {
    let temp = dir.join(format!(".seen-{}.tmp", Uuid::new_v4()));
    create_file(&temp, &serde_json::to_vec_pretty(seen)?)?;
    // Atomic replace on Unix. Other platforms may require a different storage backend.
    fs::rename(&temp, dir.join("seen.json"))?;
    Ok(())
}

async fn send_frame(connection: &mut Connection, packet: &ClientFrame) -> Result<()> {
    connection.send(serde_json::to_vec(packet)?.into()).await?;
    Ok(())
}

async fn receive_frame(connection: &mut Connection) -> Result<ServerFrame> {
    let bytes = connection.next().await.context("relay closed the connection")??;
    Ok(serde_json::from_slice(&bytes)?)
}

async fn connect_and_auth(relay: &str, identity: &Identity) -> Result<Connection> {
    let stream = TcpStream::connect(relay).await
        .with_context(|| format!("cannot connect to relay {relay}"))?;
    let mut connection = Framed::new(stream, codec());
    let nonce = match receive_frame(&mut connection).await? {
        ServerFrame::Challenge { nonce } => nonce,
        other => bail!("expected relay challenge, got {other:?}"),
    };
    let card = identity.contact_card()?;
    let signature = sign_auth(identity, &nonce)?;
    send_frame(&mut connection, &ClientFrame::Authenticate { card: card.clone(), signature }).await?;
    match receive_frame(&mut connection).await? {
        ServerFrame::Authenticated { id } if id == card.id => Ok(connection),
        ServerFrame::Error { message } => bail!("relay authentication rejected: {message}"),
        other => bail!("unexpected authentication result: {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn contact_identifier_rejects_traversal() {
        let dir = Path::new("/tmp/not-used");
        assert!(load_contact(dir, "../identity.json").is_err());
    }
    #[test]
    fn identity_ids_are_stable_after_serialization() {
        let original = Identity::generate();
        let id = original.contact_card().unwrap().id;
        let restored: Identity = serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();
        assert_eq!(id, restored.contact_card().unwrap().id);
    }
}
