use aether_core::{protocol::{codec, validate_envelope, MAX_POLL_BATCH}, verify_auth, ClientFrame, Envelope, ServerFrame};
use anyhow::{bail, Context, Result};
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use rand_core::{OsRng, RngCore};
use std::{collections::{HashMap, VecDeque}, sync::Arc};
use tokio::{net::{TcpListener, TcpStream}, sync::Mutex};
use tokio_util::codec::Framed;

const MAX_MAILBOX_MESSAGES: usize = 100;
const MAX_GLOBAL_MESSAGES: usize = 10_000;
const MAX_ACK_IDS: usize = 100;

#[derive(Parser, Debug)]
#[command(about = "Aether experimental in-memory ciphertext relay (local testing only)")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:7878")]
    listen: String,
}

#[derive(Default)]
struct RelayState {
    mailboxes: HashMap<String, VecDeque<Envelope>>,
    total_messages: usize,
}

impl RelayState {
    fn store(&mut self, envelope: Envelope) -> Result<()> {
        validate_envelope(&envelope)?;
        let mailbox = self.mailboxes.entry(envelope.to.clone()).or_default();
        // Retried sends must not duplicate an already pending message.
        if mailbox.iter().any(|e| e.message_id == envelope.message_id) {
            return Ok(());
        }
        if mailbox.len() >= MAX_MAILBOX_MESSAGES {
            bail!("recipient mailbox is full");
        }
        if self.total_messages >= MAX_GLOBAL_MESSAGES {
            bail!("relay is full");
        }
        mailbox.push_back(envelope);
        self.total_messages += 1;
        Ok(())
    }

    fn poll(&self, recipient: &str) -> Vec<Envelope> {
        self.mailboxes.get(recipient).map(|q| q.iter().take(MAX_POLL_BATCH).cloned().collect())
            .unwrap_or_default()
    }

    fn acknowledge(&mut self, recipient: &str, message_ids: &[String]) -> Result<usize> {
        if message_ids.len() > MAX_ACK_IDS { bail!("too many acknowledgements"); }
        let Some(mailbox) = self.mailboxes.get_mut(recipient) else { return Ok(0); };
        let before = mailbox.len();
        mailbox.retain(|packet| !message_ids.contains(&packet.message_id));
        let removed = before - mailbox.len();
        self.total_messages -= removed;
        Ok(removed)
    }
}

type State = Arc<Mutex<RelayState>>;

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    if args.listen.starts_with("0.0.0.0:") || args.listen.starts_with("[::]:") {
        eprintln!("WARNING: this MVP relay has no TLS, persistence, rate limits or production hardening.");
    }
    let listener = TcpListener::bind(&args.listen).await
        .with_context(|| format!("could not bind {}", args.listen))?;
    println!("Aether experimental relay listening on {}", listener.local_addr()?);
    run(listener).await
}

async fn run(listener: TcpListener) -> Result<()> {
    let state: State = Arc::new(Mutex::new(RelayState::default()));
    loop {
        let (socket, addr) = listener.accept().await?;
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(error) = handle_client(socket, state).await {
                eprintln!("client {addr}: {error:#}");
            }
        });
    }
}

async fn send_frame(framed: &mut Framed<TcpStream, tokio_util::codec::LengthDelimitedCodec>, msg: &ServerFrame) -> Result<()> {
    framed.send(serde_json::to_vec(msg)?.into()).await?;
    Ok(())
}

async fn next_client_frame(framed: &mut Framed<TcpStream, tokio_util::codec::LengthDelimitedCodec>) -> Result<Option<ClientFrame>> {
    match framed.next().await {
        None => Ok(None),
        Some(Err(e)) => Err(e.into()),
        Some(Ok(bytes)) => Ok(Some(serde_json::from_slice(&bytes).context("malformed client frame")?)),
    }
}

async fn handle_client(socket: TcpStream, state: State) -> Result<()> {
    let mut framed = Framed::new(socket, codec());
    let mut challenge_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut challenge_bytes);
    let nonce = hex::encode(challenge_bytes);
    send_frame(&mut framed, &ServerFrame::Challenge { nonce: nonce.clone() }).await?;

    // The session must prove possession of the Ed25519 identity private key.
    let authenticated_id = match next_client_frame(&mut framed).await? {
        Some(ClientFrame::Authenticate { card, signature }) => {
            if let Err(error) = verify_auth(&card, &nonce, &signature) {
                send_frame(&mut framed, &ServerFrame::Error { message: "authentication failed".into() }).await?;
                return Err(error);
            }
            card.id
        }
        _ => {
            send_frame(&mut framed, &ServerFrame::Error { message: "authentication required".into() }).await?;
            bail!("expected Authenticate as first frame");
        }
    };
    send_frame(&mut framed, &ServerFrame::Authenticated { id: authenticated_id.clone() }).await?;

    while let Some(request) = next_client_frame(&mut framed).await? {
        let response = match request {
            ClientFrame::Authenticate { .. } => ServerFrame::Error { message: "already authenticated".into() },
            ClientFrame::Send { envelope } => {
                if envelope.from != authenticated_id {
                    ServerFrame::Error { message: "sender does not match session identity".into() }
                } else {
                    let message_id = envelope.message_id.clone();
                    let result = state.lock().await.store(envelope);
                    match result {
                        Ok(()) => ServerFrame::Stored { message_id },
                        Err(e) => ServerFrame::Error { message: e.to_string() },
                    }
                }
            }
            ClientFrame::Poll => {
                let messages = state.lock().await.poll(&authenticated_id);
                ServerFrame::Inbox { messages }
            }
            ClientFrame::Ack { message_ids } => {
                let result = state.lock().await.acknowledge(&authenticated_id, &message_ids);
                match result {
                    Ok(count) => ServerFrame::Acknowledged { count },
                    Err(e) => ServerFrame::Error { message: e.to_string() },
                }
            }
        };
        send_frame(&mut framed, &response).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_core::{encrypt_message, Identity};

    async fn authenticate_test_client(addr: &str, identity: &Identity) -> Framed<TcpStream, tokio_util::codec::LengthDelimitedCodec> {
        let socket = TcpStream::connect(addr).await.unwrap();
        let mut stream = Framed::new(socket, codec());
        let challenge = stream.next().await.unwrap().unwrap();
        let nonce = match serde_json::from_slice::<ServerFrame>(&challenge).unwrap() {
            ServerFrame::Challenge { nonce } => nonce,
            _ => panic!("expected challenge"),
        };
        let auth = ClientFrame::Authenticate {
            card: identity.contact_card().unwrap(),
            signature: aether_core::sign_auth(identity, &nonce).unwrap(),
        };
        stream.send(serde_json::to_vec(&auth).unwrap().into()).await.unwrap();
        let response = stream.next().await.unwrap().unwrap();
        assert!(matches!(serde_json::from_slice::<ServerFrame>(&response).unwrap(), ServerFrame::Authenticated { .. }));
        stream
    }

    #[tokio::test]
    async fn tcp_relay_encrypt_store_poll_decrypt_ack() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let relay = tokio::spawn(run(listener));
        let alice = Identity::generate();
        let bob = Identity::generate();

        // Alice sends while Bob has no active connection.
        let envelope = encrypt_message(&alice, &bob.contact_card().unwrap(), "queued while offline").unwrap();
        let mut alice_conn = authenticate_test_client(&addr, &alice).await;
        alice_conn.send(serde_json::to_vec(&ClientFrame::Send { envelope }).unwrap().into()).await.unwrap();
        let stored = alice_conn.next().await.unwrap().unwrap();
        assert!(matches!(serde_json::from_slice::<ServerFrame>(&stored).unwrap(), ServerFrame::Stored { .. }));
        drop(alice_conn);

        // Bob returns later, decrypts, and acknowledges successful handling.
        let mut bob_conn = authenticate_test_client(&addr, &bob).await;
        bob_conn.send(serde_json::to_vec(&ClientFrame::Poll).unwrap().into()).await.unwrap();
        let inbox = bob_conn.next().await.unwrap().unwrap();
        let packets = match serde_json::from_slice::<ServerFrame>(&inbox).unwrap() {
            ServerFrame::Inbox { messages } => messages,
            _ => panic!("expected inbox"),
        };
        assert_eq!(packets.len(), 1);
        assert_eq!(aether_core::decrypt_message(&bob, &alice.contact_card().unwrap(), &packets[0]).unwrap(), "queued while offline");
        let id = packets[0].message_id.clone();
        bob_conn.send(serde_json::to_vec(&ClientFrame::Ack { message_ids: vec![id] }).unwrap().into()).await.unwrap();
        let ack = bob_conn.next().await.unwrap().unwrap();
        assert!(matches!(serde_json::from_slice::<ServerFrame>(&ack).unwrap(), ServerFrame::Acknowledged { count: 1 }));
        bob_conn.send(serde_json::to_vec(&ClientFrame::Poll).unwrap().into()).await.unwrap();
        let empty = bob_conn.next().await.unwrap().unwrap();
        assert!(matches!(serde_json::from_slice::<ServerFrame>(&empty).unwrap(), ServerFrame::Inbox { messages } if messages.is_empty()));
        relay.abort();
    }

    #[test]
    fn relay_queues_for_offline_recipient_and_acks_only_their_mailbox() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let bob_id = bob.contact_card().unwrap().id;
        let envelope = encrypt_message(&alice, &bob.contact_card().unwrap(), "offline delivery").unwrap();
        let msgid = envelope.message_id.clone();
        let mut state = RelayState::default();
        state.store(envelope.clone()).unwrap();
        state.store(envelope).unwrap();
        assert_eq!(state.total_messages, 1, "duplicate retry must not enqueue twice");
        assert!(state.poll(&alice.contact_card().unwrap().id).is_empty());
        assert_eq!(state.acknowledge(&alice.contact_card().unwrap().id, &[msgid.clone()]).unwrap(), 0);
        assert_eq!(state.poll(&bob_id).len(), 1);
        assert_eq!(state.acknowledge(&bob_id, &[msgid]).unwrap(), 1);
        assert!(state.poll(&bob_id).is_empty());
    }
}
