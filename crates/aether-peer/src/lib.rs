//! Direct peer networking and per-device profiles. No relay or central server.
//! Wire v0.2: one authenticated encrypted envelope + signed durable receipt.
use aether_core::{
    decrypt_message, sign_receipt, verify_receipt, ContactCard, Envelope, Identity, PeerFrame,
};
use aether_core::protocol::codec;
use aether_storage::LocalStore;
use anyhow::{bail, Context, Result};
use futures_util::{SinkExt, StreamExt};
use serde::de::DeserializeOwned;
use std::{fs, fs::OpenOptions, io::Write, path::{Path, PathBuf}, sync::Arc, time::Duration};
use tokio::{net::{TcpListener, TcpStream}, sync::Semaphore, time::timeout};
use tokio_util::codec::{Framed, LengthDelimitedCodec};

const IO_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_CONNECTIONS: usize = 32;
type FramedTcp = Framed<TcpStream, LengthDelimitedCodec>;

#[derive(Clone)]
pub struct Profile {
    dir: PathBuf,
    identity: Arc<Identity>,
}

impl Profile {
    pub fn init(dir: &Path) -> Result<Self> {
        if dir.join("identity.json").exists() {
            bail!("identity already exists: refusing to overwrite private keys");
        }
        private_directory(dir)?;
        private_directory(&dir.join("contacts"))?;
        let identity = Identity::generate();
        write_new(&dir.join("identity.json"), &serde_json::to_vec_pretty(&identity)?)?;
        let profile = Self { dir: dir.to_path_buf(), identity: Arc::new(identity) };
        // Initialise SQLite on each user's own device.
        LocalStore::open(dir)?;
        Ok(profile)
    }

    pub fn load(dir: &Path) -> Result<Self> {
        let identity: Identity = read_json(&dir.join("identity.json"))?;
        // Validate key material, including identity version.
        identity.contact_card()?;
        Ok(Self { dir: dir.to_path_buf(), identity: Arc::new(identity) })
    }

    pub fn dir(&self) -> &Path { &self.dir }
    pub fn identity(&self) -> &Identity { &self.identity }
    pub fn card(&self) -> Result<ContactCard> { self.identity.contact_card() }
    pub fn store(&self) -> Result<LocalStore> { LocalStore::open(&self.dir) }

    pub fn add_contact(&self, card: &ContactCard) -> Result<()> {
        card.verify()?;
        let dir = self.dir.join("contacts");
        private_directory(&dir)?;
        let target = dir.join(format!("{}.json", card.id));
        if target.exists() {
            let existing: ContactCard = read_json(&target)?;
            if existing != *card {
                bail!("pinned identity already exists with different keys");
            }
            return Ok(());
        }
        write_new(&target, &serde_json::to_vec_pretty(card)?)?;
        Ok(())
    }

    pub fn contact(&self, id: &str) -> Result<ContactCard> {
        if id.len() != 64 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
            bail!("contact fingerprint must be exactly 64 hexadecimal characters");
        }
        let card: ContactCard = read_json(&self.dir.join("contacts").join(format!("{id}.json")))?;
        card.verify()?;
        if card.id != id { bail!("contact card filename and fingerprint mismatch"); }
        Ok(card)
    }
}

fn private_directory(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)] {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)] {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&fs::read(path)
        .with_context(|| format!("cannot read {}", path.display()))?)?)
}

async fn send_frame(stream: &mut FramedTcp, frame: &PeerFrame) -> Result<()> {
    timeout(IO_TIMEOUT, stream.send(serde_json::to_vec(frame)?.into())).await
        .context("peer write timeout")??;
    Ok(())
}

async fn receive_frame(stream: &mut FramedTcp) -> Result<PeerFrame> {
    let bytes = timeout(IO_TIMEOUT, stream.next()).await
        .context("peer read timeout")?
        .context("peer disconnected without responding")??;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Connect directly to an endpoint; verify a signature from its pinned key.
/// On error the caller MUST leave the message in the local outbox.
pub async fn send_direct(address: &str, envelope: &Envelope, recipient: &ContactCard) -> Result<()> {
    if envelope.to != recipient.id { bail!("wrong pinned recipient for packet"); }
    let tcp = timeout(IO_TIMEOUT, TcpStream::connect(address)).await
        .context("TCP connection timed out")?
        .with_context(|| format!("cannot connect directly to peer {address}"))?;
    let mut stream = Framed::new(tcp, codec());
    send_frame(&mut stream, &PeerFrame::Envelope { envelope: envelope.clone() }).await?;
    match receive_frame(&mut stream).await? {
        PeerFrame::Receipt { receipt } => verify_receipt(&receipt, envelope, recipient),
        PeerFrame::Envelope { .. } => bail!("expected signed receipt, got an envelope"),
    }
}

/// A recipient can only acknowledge an envelope AFTER local SQLite commit.
pub async fn receive_connection(tcp: TcpStream, profile: &Profile) -> Result<()> {
    let mut stream = Framed::new(tcp, codec());
    let envelope = match receive_frame(&mut stream).await? {
        PeerFrame::Envelope { envelope } => envelope,
        PeerFrame::Receipt { .. } => bail!("unexpected delivery receipt"),
    };
    let trusted_sender = profile.contact(&envelope.from)?;
    let _plaintext = decrypt_message(profile.identity(), &trusted_sender, &envelope)?;
    // Store only the authenticated ciphertext. No plaintext enters SQLite.
    profile.store()?.accept_incoming(&envelope)?;
    let receipt = sign_receipt(profile.identity(), &envelope)?;
    send_frame(&mut stream, &PeerFrame::Receipt { receipt }).await?;
    Ok(())
}

/// A listener is hosted ON THE RECIPIENT DEVICE, not a central service.
pub async fn listen(profile: Profile, bind: &str) -> Result<()> {
    let listener = TcpListener::bind(bind).await
        .with_context(|| format!("cannot bind direct listener to {bind}"))?;
    println!("Aether direct peer listening at {}", listener.local_addr()?);
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (tcp, remote) = listener.accept().await?;
        let permit = permits.clone().acquire_owned().await?;
        let profile = profile.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(error) = receive_connection(tcp, &profile).await {
                eprintln!("Dropped connection from {remote}: {error:#}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_core::{encrypt_message, sign_receipt};
    use tempfile::tempdir;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn offline_local_outbox_then_direct_delivery_with_signed_ack_and_dedup() {
        let a_dir = tempdir().unwrap();
        let b_dir = tempdir().unwrap();
        let alice = Profile::init(a_dir.path()).unwrap();
        let bob = Profile::init(b_dir.path()).unwrap();
        alice.add_contact(&bob.card().unwrap()).unwrap();
        bob.add_contact(&alice.card().unwrap()).unwrap();
        let envelope = encrypt_message(alice.identity(), &bob.card().unwrap(), "offline and local 🦀").unwrap();

        // Bob is not connected: only Alice has the queued ciphertext.
        alice.store().unwrap().queue_outgoing(&envelope).unwrap();
        assert_eq!(alice.store().unwrap().counts().unwrap().queued, 1);
        assert_eq!(bob.store().unwrap().counts().unwrap().received, 0);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let bob_task = tokio::spawn(async move {
            for _ in 0..2 { // initial transfer and duplicate retransmission
                let (tcp, _) = listener.accept().await.unwrap();
                receive_connection(tcp, &bob).await.unwrap();
            }
        });

        send_direct(&address, &envelope, &alice.contact(&envelope.to).unwrap()).await.unwrap();
        // If acknowledgement were lost, the same envelope can be replayed safely.
        send_direct(&address, &envelope, &alice.contact(&envelope.to).unwrap()).await.unwrap();
        alice.store().unwrap().mark_delivered(&envelope).unwrap();
        bob_task.await.unwrap();
        assert_eq!(alice.store().unwrap().counts().unwrap().queued, 0);
        assert_eq!(alice.store().unwrap().counts().unwrap().delivered, 1);
        let stored = Profile::load(b_dir.path()).unwrap().store().unwrap().inbox().unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0], envelope);
    }

    #[test]
    fn signature_from_another_person_does_not_ack() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let charlie = Identity::generate();
        let e = encrypt_message(&alice, &bob.contact_card().unwrap(), "hello").unwrap();
        let mut ack = sign_receipt(&bob, &e).unwrap();
        ack.signature = sign_receipt(&charlie, &encrypt_message(&alice, &charlie.contact_card().unwrap(), "hi").unwrap()).unwrap().signature;
        assert!(verify_receipt(&ack, &e, &bob.contact_card().unwrap()).is_err());
    }
}
