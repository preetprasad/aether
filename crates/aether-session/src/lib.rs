//! Aether MVP 0.9: pinned-key Noise IK sessions over direct TCP.
//!
//! Uses existing signed contact-card X25519 keys. The responder authenticates
//! the initiator's static key against its LOCAL pinned contacts before sending
//! its handshake response. The initiator authenticates the responder through
//! Noise IK's preconfigured remote static key.
//!
//! The Noise transport provides forward secrecy for *in-flight channel data*;
//! it does NOT add forward secrecy to the separately encrypted, persistently
//! stored Aether envelope. This distinction is intentional and documented.
use aether_core::{protocol::codec, ContactCard, Identity, PeerFrame};
use anyhow::{anyhow, bail, Context, Result};
use futures_util::{SinkExt, StreamExt};
use snow::{Builder, HandshakeState, TransportState};
use std::time::Duration;
use tokio::{net::TcpStream, time::timeout};
use tokio_util::codec::{Framed, LengthDelimitedCodec};

pub const PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE: &[u8] = b"AETHER_DIRECT_TCP_SESSION_0_9_V1";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(6);
const FRAME_TIMEOUT: Duration = Duration::from_secs(8);
/// A receiver allows a pooled authenticated connection to remain idle. Outbound
/// receipt reads continue to use the short FRAME_TIMEOUT so failed deliveries
/// do not stall the retry worker.
pub const INBOUND_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_HANDSHAKE_BYTES: usize = 1024;
const MAX_PLAINTEXT_BYTES: usize = 32 * 1024;
/// Noise transport plaintexts are padded to one of these sizes (including the
/// 2-byte length prefix) so ciphertext length reveals only a coarse size class.
const PAD_BUCKETS: [usize; 4] = [512, 2048, 8192, 32768];
const LEN_PREFIX: usize = 2;
/// Fallback for payloads that do not fit the largest bucket; still far below
/// Noise's 65535-byte message limit even with the 16-byte tag.
const PAD_MAX: usize = MAX_PLAINTEXT_BYTES + LEN_PREFIX;

fn padded_len(payload: usize) -> usize {
    PAD_BUCKETS
        .into_iter()
        .find(|bucket| payload + LEN_PREFIX <= *bucket)
        .unwrap_or(PAD_MAX)
}

/// `u16` big-endian length || payload || zero padding up to the bucket size.
fn pad(payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_PLAINTEXT_BYTES {
        bail!("Noise application frame too large");
    }
    let mut out = vec![0u8; padded_len(payload.len())];
    out[..LEN_PREFIX].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    out[LEN_PREFIX..LEN_PREFIX + payload.len()].copy_from_slice(payload);
    Ok(out)
}

/// Reject any record whose length is not exactly the bucket its declared
/// payload requires, or whose padding is not all zero.
fn unpad(padded: &[u8]) -> Result<&[u8]> {
    if padded.len() < LEN_PREFIX {
        bail!("Noise plaintext shorter than its length prefix");
    }
    let declared = u16::from_be_bytes([padded[0], padded[1]]) as usize;
    if declared > MAX_PLAINTEXT_BYTES
        || padded.len() != padded_len(declared)
        || LEN_PREFIX + declared > padded.len()
    {
        bail!("Noise plaintext length/padding inconsistent");
    }
    let (payload, padding) = padded[LEN_PREFIX..].split_at(declared);
    if padding.iter().any(|b| *b != 0) {
        bail!("Noise plaintext padding is not zero");
    }
    Ok(payload)
}
type Frames = Framed<TcpStream, LengthDelimitedCodec>;

fn peer_static(card: &ContactCard) -> Result<[u8; 32]> {
    card.verify()?;
    hex::decode(&card.encryption_public)?
        .try_into()
        .map_err(|_| anyhow!("invalid contact X25519 key length"))
}

async fn put(frames: &mut Frames, bytes: &[u8]) -> Result<()> {
    timeout(
        FRAME_TIMEOUT,
        frames.send(tokio_util::bytes::Bytes::copy_from_slice(bytes)),
    )
    .await
    .context("encrypted frame write timed out")??;
    Ok(())
}

async fn take_with_timeout(frames: &mut Frames, wait: Duration) -> Result<Option<Vec<u8>>> {
    let packet = timeout(wait, frames.next())
        .await
        .context("encrypted frame read timed out")?;
    match packet {
        None => Ok(None),
        Some(frame) => Ok(Some(frame?.to_vec())),
    }
}

async fn take(frames: &mut Frames) -> Result<Option<Vec<u8>>> {
    take_with_timeout(frames, FRAME_TIMEOUT).await
}

fn to_transport(handshake: HandshakeState) -> Result<TransportState> {
    if !handshake.is_handshake_finished() {
        bail!("incomplete Noise IK handshake");
    }
    Ok(handshake.into_transport_mode()?)
}

/// An authenticated, session-encrypted direct TCP channel. A session can carry
/// multiple envelopes and acknowledgements without repeating the handshake.
/// Access is sequential: the Noise transport state manages per-direction nonces.
pub struct EncryptedSession {
    frames: Frames,
    cipher: TransportState,
}

impl EncryptedSession {
    /// Complete Noise IK as the initiating peer. The signed/pinned contact card
    /// binds the expected X25519 static key to the recipient's Ed25519 identity.
    pub async fn initiate(tcp: TcpStream, identity: &Identity, peer: &ContactCard) -> Result<Self> {
        let remote = peer_static(peer)?;
        let private = identity.noise_static_secret()?;
        let params = PATTERN.parse()?;
        let mut noise = Builder::new(params)
            .prologue(PROLOGUE)?
            .local_private_key(&private[..])?
            .remote_public_key(&remote)?
            .build_initiator()?;
        let mut frames = Framed::new(tcp, codec());
        let mut buf = [0u8; MAX_HANDSHAKE_BYTES];
        let length = noise.write_message(&[], &mut buf)?;
        timeout(HANDSHAKE_TIMEOUT, put(&mut frames, &buf[..length]))
            .await
            .context("Noise IK handshake write timeout")??;
        let answer = timeout(HANDSHAKE_TIMEOUT, take(&mut frames))
            .await
            .context("Noise IK handshake response timeout")??
            .context("peer disconnected during Noise IK handshake")?;
        if answer.len() > MAX_HANDSHAKE_BYTES {
            bail!("Noise IK handshake response too long");
        }
        noise.read_message(&answer, &mut buf)?;
        Ok(Self {
            frames,
            cipher: to_transport(noise)?,
        })
    }

    /// Complete Noise IK as the recipient. `first` is the first frame already
    /// read by the TCP server's discovery/Noise demultiplexer.
    ///
    /// Only identities previously pinned locally can establish a session.
    /// Authentication happens BEFORE processing any application envelope.
    pub async fn respond_to_first(
        frames: Frames,
        first: &[u8],
        identity: &Identity,
        contacts: &[ContactCard],
    ) -> Result<(Self, ContactCard)> {
        if first.len() > MAX_HANDSHAKE_BYTES {
            bail!("Noise IK handshake too long");
        }
        let private = identity.noise_static_secret()?;
        let mut noise = Builder::new(PATTERN.parse()?)
            .prologue(PROLOGUE)?
            .local_private_key(&private[..])?
            .build_responder()?;
        let mut buf = [0u8; MAX_HANDSHAKE_BYTES];
        noise.read_message(first, &mut buf)?;
        let static_key = noise
            .get_remote_static()
            .context("Noise IK initiator provided no authenticated static key")?;
        let peer = contacts
            .iter()
            .find(|card| {
                peer_static(card)
                    .map(|pubkey| pubkey.as_slice() == static_key)
                    .unwrap_or(false)
            })
            .context("unknown or unpinned Noise IK initiator")?
            .clone();
        let mut frames = frames;
        let length = noise.write_message(&[], &mut buf)?;
        timeout(HANDSHAKE_TIMEOUT, put(&mut frames, &buf[..length]))
            .await
            .context("Noise IK response write timeout")??;
        Ok((
            Self {
                frames,
                cipher: to_transport(noise)?,
            },
            peer,
        ))
    }

    pub async fn send(&mut self, frame: &PeerFrame) -> Result<()> {
        let payload = pad(&serde_json::to_vec(frame)?)?;
        // Worst case is padded payload + a 16-byte authentication tag.
        let mut encrypted = vec![0u8; payload.len() + 16];
        let len = self.cipher.write_message(&payload, &mut encrypted)?;
        put(&mut self.frames, &encrypted[..len]).await
    }

    /// Read a recipient acknowledgement with a short bounded deadline.
    pub async fn recv(&mut self) -> Result<Option<PeerFrame>> {
        self.recv_with_timeout(FRAME_TIMEOUT).await
    }

    /// Read the next incoming message with the longer idle deadline appropriate
    /// for an authenticated peer-to-peer connection reused between messages.
    /// This is intentionally *not* used by the sender waiting for an ACK.
    pub async fn recv_inbound(&mut self) -> Result<Option<PeerFrame>> {
        self.recv_with_timeout(INBOUND_IDLE_TIMEOUT).await
    }

    async fn recv_with_timeout(&mut self, deadline: Duration) -> Result<Option<PeerFrame>> {
        let Some(encrypted) = take_with_timeout(&mut self.frames, deadline).await? else {
            return Ok(None);
        };
        if encrypted.len() < 16 || encrypted.len() > PAD_MAX + 16 {
            bail!("Noise ciphertext length outside accepted range");
        }
        let mut plaintext = vec![0u8; encrypted.len()];
        let n = self.cipher.read_message(&encrypted, &mut plaintext)?;
        Ok(Some(serde_json::from_slice(unpad(&plaintext[..n])?)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_core::Identity;
    use tokio::net::TcpListener;

    #[test]
    fn noise_transport_rejects_modified_ciphertext_and_replay() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let alice_private = alice.noise_static_secret().unwrap();
        let bob_private = bob.noise_static_secret().unwrap();
        let bob_public = peer_static(&bob.contact_card().unwrap()).unwrap();
        let mut initiator = Builder::new(PATTERN.parse().unwrap())
            .prologue(PROLOGUE)
            .unwrap()
            .local_private_key(&alice_private[..])
            .unwrap()
            .remote_public_key(&bob_public)
            .unwrap()
            .build_initiator()
            .unwrap();
        let mut responder = Builder::new(PATTERN.parse().unwrap())
            .prologue(PROLOGUE)
            .unwrap()
            .local_private_key(&bob_private[..])
            .unwrap()
            .build_responder()
            .unwrap();
        let mut outgoing = [0u8; 1024];
        let mut received = [0u8; 1024];
        let n = initiator.write_message(&[], &mut outgoing).unwrap();
        responder
            .read_message(&outgoing[..n], &mut received)
            .unwrap();
        let n = responder.write_message(&[], &mut outgoing).unwrap();
        initiator
            .read_message(&outgoing[..n], &mut received)
            .unwrap();
        let mut sender = initiator.into_transport_mode().unwrap();
        let mut receiver = responder.into_transport_mode().unwrap();
        let n = sender.write_message(b"hello", &mut outgoing).unwrap();
        let original = outgoing[..n].to_vec();
        assert_eq!(receiver.read_message(&original, &mut received).unwrap(), 5);
        assert_eq!(&received[..5], b"hello");
        assert!(
            receiver.read_message(&original, &mut received).is_err(),
            "old Noise record must not replay"
        );
        let n = sender.write_message(b"another", &mut outgoing).unwrap();
        outgoing[1] ^= 0x40;
        assert!(
            receiver
                .read_message(&outgoing[..n], &mut received)
                .is_err(),
            "bit flips must not authenticate"
        );
    }

    #[test]
    fn padding_hides_size_within_a_bucket_and_rejects_inconsistent_lengths() {
        // Different sizes in one bucket pad to identical lengths.
        for (a, b, bucket) in [(1, 400, 512), (510, 100, 512), (600, 2000, 2048)] {
            let (pa, pb) = (pad(&vec![7; a]).unwrap(), pad(&vec![9; b]).unwrap());
            assert_eq!((pa.len(), pb.len()), (bucket, bucket));
            assert_eq!(unpad(&pa).unwrap(), &vec![7; a][..]);
        }
        assert_eq!(pad(&vec![1; 3000]).unwrap().len(), 8192);
        assert_eq!(pad(&vec![1; 9000]).unwrap().len(), 32768);
        assert_eq!(pad(&vec![1; MAX_PLAINTEXT_BYTES]).unwrap().len(), PAD_MAX);
        const { assert!(PAD_MAX + 16 <= 65535) };
        assert!(pad(&vec![1; MAX_PLAINTEXT_BYTES + 1]).is_err());
        // Wrong bucket, truncated, non-zero padding, oversized declaration.
        let good = pad(b"hello").unwrap();
        assert!(unpad(&good[..511]).is_err());
        assert!(unpad(&[0u8]).is_err());
        let mut dirty = good.clone();
        *dirty.last_mut().unwrap() = 1;
        assert!(unpad(&dirty).is_err());
        let mut lying = good.clone();
        lying[..2].copy_from_slice(&600u16.to_be_bytes());
        assert!(unpad(&lying).is_err());
        let mut grown = good;
        grown.resize(2048, 0);
        assert!(unpad(&grown).is_err());
    }

    #[tokio::test]
    async fn ciphertext_length_is_identical_for_payloads_in_one_bucket() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let alice_card = alice.contact_card().unwrap();
        let bob_card = bob.contact_card().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut frames = Framed::new(tcp, codec());
            let first = take(&mut frames).await.unwrap().unwrap();
            let (mut session, _) =
                EncryptedSession::respond_to_first(frames, &first, &bob, &[alice_card])
                    .await
                    .unwrap();
            let mut lens = Vec::new();
            for _ in 0..3 {
                let encrypted = take(&mut session.frames).await.unwrap().unwrap();
                lens.push(encrypted.len());
                let mut out = vec![0u8; encrypted.len()];
                let n = session.cipher.read_message(&encrypted, &mut out).unwrap();
                unpad(&out[..n]).unwrap();
            }
            lens
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut sender = EncryptedSession::initiate(tcp, &alice, &bob_card)
            .await
            .unwrap();
        for id in ["a", &"b".repeat(300), &"c".repeat(100)] {
            let receipt = aether_core::DeliveryReceipt {
                version: 1,
                message_id: id.into(),
                from: "a".into(),
                to: "b".into(),
                signature: "c".into(),
            };
            sender.send(&PeerFrame::Receipt { receipt }).await.unwrap();
        }
        assert_eq!(accept.await.unwrap(), vec![512 + 16; 3]);
    }

    #[tokio::test]
    async fn authenticated_session_is_bidirectional_and_reusable() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let alice_card = alice.contact_card().unwrap();
        let bob_card = bob.contact_card().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let frames = Framed::new(tcp, codec());
            let (mut frames, peer) = {
                let mut frames = frames;
                let first = take(&mut frames).await.unwrap().unwrap();
                EncryptedSession::respond_to_first(frames, &first, &bob, &[alice_card])
                    .await
                    .unwrap()
            };
            assert_eq!(peer.id.len(), 64);
            for _ in 0..2 {
                match frames.recv().await.unwrap().unwrap() {
                    PeerFrame::Receipt { receipt } => {
                        frames.send(&PeerFrame::Receipt { receipt }).await.unwrap()
                    }
                    _ => panic!("unexpected test frame"),
                }
            }
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut sender = EncryptedSession::initiate(tcp, &alice, &bob_card)
            .await
            .unwrap();
        for i in 0..2 {
            let receipt = aether_core::DeliveryReceipt {
                version: 1,
                message_id: i.to_string(),
                from: "a".into(),
                to: "b".into(),
                signature: "c".into(),
            };
            sender.send(&PeerFrame::Receipt { receipt }).await.unwrap();
            assert!(matches!(
                sender.recv().await.unwrap(),
                Some(PeerFrame::Receipt { .. })
            ));
        }
        accept.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_unpinned_initiator() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bob_card = bob.contact_card().unwrap();
        let accept = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut frames = Framed::new(tcp, codec());
            let first = take(&mut frames).await.unwrap().unwrap();
            assert!(
                EncryptedSession::respond_to_first(frames, &first, &bob, &[])
                    .await
                    .is_err()
            );
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        assert!(EncryptedSession::initiate(tcp, &alice, &bob_card)
            .await
            .is_err());
        accept.await.unwrap();
    }

    #[tokio::test]
    async fn wrong_pinned_responder_fails_handshake() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let mallory = Identity::generate();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bob_card = bob.contact_card().unwrap();
        let alice_card = alice.contact_card().unwrap();
        let accept = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut frames = Framed::new(tcp, codec());
            let first = take(&mut frames).await.unwrap().unwrap();
            assert!(
                EncryptedSession::respond_to_first(frames, &first, &mallory, &[alice_card])
                    .await
                    .is_err()
            );
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        assert!(EncryptedSession::initiate(tcp, &alice, &bob_card)
            .await
            .is_err());
        accept.await.unwrap();
    }
}
