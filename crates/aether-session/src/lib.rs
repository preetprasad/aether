//! Aether MVP 0.9: pinned-key Noise IK sessions over direct TCP, hybrid
//! post-quantum (X25519 + ML-KEM-768) whenever the peer's card is version 3.
//! See docs/PQ_TRANSPORT.md.
//!
//! Uses existing signed contact-card X25519 keys. The responder authenticates
//! the initiator's static key against its LOCAL pinned contacts before sending
//! its handshake response. The initiator authenticates the responder through
//! Noise IK's preconfigured remote static key.
//!
//! The Noise transport provides forward secrecy for *in-flight channel data*;
//! it does NOT add forward secrecy to the separately encrypted, persistently
//! stored Aether envelope. This distinction is intentional and documented.
use aether_core::{
    protocol::{codec, KEM_CIPHERTEXT_BYTES, KEM_PUBLIC_BYTES},
    ContactCard, Identity, PeerFrame,
};
use anyhow::{anyhow, bail, Context, Result};
use futures_util::{SinkExt, StreamExt};
use hkdf::Hkdf;
use libcrux_ml_kem::mlkem768::{
    decapsulate, encapsulate, generate_key_pair, validate_public_key, MlKem768Ciphertext,
    MlKem768PublicKey,
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use snow::{Builder, HandshakeState, TransportState};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::{net::TcpStream, time::timeout};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use zeroize::Zeroizing;

pub const PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE: &[u8] = b"AETHER_DIRECT_TCP_SESSION_0_9_V1";

/// Hybrid post-quantum handshake: Noise IK plus two ML-KEM-768 secrets mixed in
/// as PSKs. psk0 comes from a KEM to the responder's static (card v3) key,
/// psk2 from a KEM to a fresh ephemeral key the initiator sends in msg1.
pub const PATTERN_PQ: &str = "Noise_IKpsk0+psk2_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE_PQ: &[u8] = b"AETHER_DIRECT_TCP_SESSION_PQ_V1";
/// First byte of a PQ first frame. Classical IK first frames are exactly
/// `CLASSIC_MSG1_LEN` bytes, so length (not this byte alone) separates them.
pub const PQ_MAGIC: u8 = 0xA3;
const NOISE_DH_LEN: usize = 32;
const NOISE_TAG_LEN: usize = 16;
/// Classical IK msg1 = e || enc(s) || tag(empty payload).
pub const CLASSIC_MSG1_LEN: usize = NOISE_DH_LEN + (NOISE_DH_LEN + NOISE_TAG_LEN) + NOISE_TAG_LEN;
/// PQ msg1 = e || enc(s) || enc(ek_e) = 32 + 48 + 1184 + 16 = 1280.
pub const PQ_NOISE_MSG1_LEN: usize =
    NOISE_DH_LEN + (NOISE_DH_LEN + NOISE_TAG_LEN) + KEM_PUBLIC_BYTES + NOISE_TAG_LEN;
/// PQ msg2 = e || tag(empty payload) = 48.
pub const PQ_NOISE_MSG2_LEN: usize = NOISE_DH_LEN + NOISE_TAG_LEN;
/// Frame 1 (initiator): magic || ct_s || noise_msg1 = 1 + 1088 + 1280 = 2369.
pub const PQ_FIRST_FRAME_LEN: usize = 1 + KEM_CIPHERTEXT_BYTES + PQ_NOISE_MSG1_LEN;
/// Frame 2 (responder): ct_e || noise_msg2 = 1088 + 48 = 1136.
pub const PQ_SECOND_FRAME_LEN: usize = KEM_CIPHERTEXT_BYTES + PQ_NOISE_MSG2_LEN;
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

/// psk = HKDF-SHA256(ikm = KEM shared secret, salt, info = SHA256(ek) || ct).
fn kem_psk(
    salt: &[u8],
    shared: &[u8; 32],
    ek: &[u8; KEM_PUBLIC_BYTES],
    ct: &[u8; KEM_CIPHERTEXT_BYTES],
) -> Result<Zeroizing<[u8; 32]>> {
    let mut info = Vec::with_capacity(32 + KEM_CIPHERTEXT_BYTES);
    info.extend_from_slice(&Sha256::digest(ek));
    info.extend_from_slice(ct);
    let mut psk = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), shared)
        .expand(&info, &mut psk[..])
        .map_err(|_| anyhow!("PSK derivation failed"))?;
    Ok(psk)
}

fn random32() -> Zeroizing<[u8; 32]> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut bytes[..]);
    bytes
}

fn ek_from_slice(bytes: &[u8]) -> Result<([u8; KEM_PUBLIC_BYTES], MlKem768PublicKey)> {
    let raw: [u8; KEM_PUBLIC_BYTES] = bytes
        .try_into()
        .map_err(|_| anyhow!("ML-KEM public key must be exactly {KEM_PUBLIC_BYTES} bytes"))?;
    let key = MlKem768PublicKey::from(raw);
    if !validate_public_key(&key) {
        bail!("invalid ML-KEM-768 public key");
    }
    Ok((raw, key))
}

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

static ALLOW_CLASSIC: AtomicBool = AtomicBool::new(false);

/// Opt in to the classical (non-post-quantum) Noise IK handshake. Process-wide.
/// Off by default: v1/v2 contact cards then cannot open or accept sessions.
pub fn set_allow_classic_transport(allow: bool) {
    ALLOW_CLASSIC.store(allow, Ordering::Relaxed);
}

pub fn allow_classic_transport() -> bool {
    ALLOW_CLASSIC.load(Ordering::Relaxed)
}

fn require_classic(why: &str) -> Result<()> {
    if !allow_classic_transport() {
        bail!(
            "{why}; classical (non-post-quantum) transport is off by default: \
             pass --allow-classic-transport (or AETHER_ALLOW_CLASSIC_TRANSPORT=1) to accept it"
        );
    }
    Ok(())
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
    ///
    /// A version-3 (PQ) card ALWAYS selects the hybrid handshake; a classical
    /// first message is never sent to a peer that advertises an ML-KEM key.
    pub async fn initiate(tcp: TcpStream, identity: &Identity, peer: &ContactCard) -> Result<Self> {
        if peer.is_pq() {
            Self::initiate_pq(tcp, identity, peer).await
        } else {
            require_classic(
                "this contact's card is v1/v2 (no post-quantum key): re-import their v3 card",
            )?;
            Self::initiate_classic(tcp, identity, peer).await
        }
    }

    async fn initiate_pq(tcp: TcpStream, identity: &Identity, peer: &ContactCard) -> Result<Self> {
        let remote = peer_static(peer)?;
        let peer_kem_raw = peer.kem_public_bytes()?;
        let peer_kem = MlKem768PublicKey::from(peer_kem_raw);
        let private = identity.noise_static_secret()?;
        // (ct_s, ss_s) = Encaps(responder static ML-KEM key) -> psk0.
        let (ct_s, ss_s) = encapsulate(&peer_kem, *random32());
        let ss_s = Zeroizing::new(ss_s);
        let psk0 = kem_psk(b"AETHER_PQ_PSK0_V1", &ss_s, &peer_kem_raw, ct_s.as_slice())?;
        // Fresh ephemeral ML-KEM key; its public half rides (encrypted) in msg1.
        let mut seed = Zeroizing::new([0u8; 64]);
        OsRng.fill_bytes(&mut seed[..]);
        let ephemeral = generate_key_pair(*seed);
        let mut noise = Builder::new(PATTERN_PQ.parse()?)
            .prologue(PROLOGUE_PQ)?
            .local_private_key(&private[..])?
            .remote_public_key(&remote)?
            .psk(0, &psk0)?
            .build_initiator()?;
        let mut buf = Zeroizing::new([0u8; PQ_FIRST_FRAME_LEN]);
        let mut first = Vec::with_capacity(PQ_FIRST_FRAME_LEN);
        first.push(PQ_MAGIC);
        first.extend_from_slice(ct_s.as_slice());
        let n = noise.write_message(ephemeral.pk(), &mut buf[..])?;
        if n != PQ_NOISE_MSG1_LEN {
            bail!("unexpected PQ Noise msg1 length");
        }
        first.extend_from_slice(&buf[..n]);
        let mut frames = Framed::new(tcp, codec());
        timeout(HANDSHAKE_TIMEOUT, put(&mut frames, &first))
            .await
            .context("Noise PQ handshake write timeout")??;
        let answer = timeout(HANDSHAKE_TIMEOUT, take(&mut frames))
            .await
            .context("Noise PQ handshake response timeout")??
            .context("peer disconnected during Noise PQ handshake")?;
        if answer.len() != PQ_SECOND_FRAME_LEN {
            bail!("Noise PQ handshake response has wrong length");
        }
        let (ct_e, msg2) = answer.split_at(KEM_CIPHERTEXT_BYTES);
        let ct_e: [u8; KEM_CIPHERTEXT_BYTES] = ct_e.try_into()?;
        let ss_e = Zeroizing::new(decapsulate(
            ephemeral.private_key(),
            &MlKem768Ciphertext::from(ct_e),
        ));
        let psk2 = kem_psk(b"AETHER_PQ_PSK2_V1", &ss_e, ephemeral.pk(), &ct_e)?;
        drop(ephemeral); // ephemeral decapsulation key is gone before msg2 is processed
        noise.set_psk(2, &psk2[..])?;
        let n = noise.read_message(msg2, &mut buf[..])?;
        if n != 0 {
            bail!("Noise PQ handshake response carries unexpected payload");
        }
        Ok(Self {
            frames,
            cipher: to_transport(noise)?,
        })
    }

    async fn initiate_classic(
        tcp: TcpStream,
        identity: &Identity,
        peer: &ContactCard,
    ) -> Result<Self> {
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
        // Classical IK first frames are exactly CLASSIC_MSG1_LEN bytes, so the
        // PQ frame (fixed, much longer, magic-prefixed) is unambiguous.
        if first.len() == PQ_FIRST_FRAME_LEN {
            return Self::respond_pq(frames, first, identity, contacts).await;
        }
        if first.len() > MAX_HANDSHAKE_BYTES {
            bail!("Noise IK handshake too long");
        }
        require_classic(
            "refusing a classical first frame: the initiator uses a v1/v2 card, ask for their v3 card",
        )?;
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
        if peer.is_pq() {
            bail!("classical Noise IK refused: initiator is PQ-pinned (downgrade)");
        }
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

    async fn respond_pq(
        mut frames: Frames,
        first: &[u8],
        identity: &Identity,
        contacts: &[ContactCard],
    ) -> Result<(Self, ContactCard)> {
        if first.len() != PQ_FIRST_FRAME_LEN || first[0] != PQ_MAGIC {
            bail!("malformed Noise PQ first frame");
        }
        let (ct_s, msg1) = first[1..].split_at(KEM_CIPHERTEXT_BYTES);
        let ct_s: [u8; KEM_CIPHERTEXT_BYTES] = ct_s.try_into()?;
        let kem = identity.kem_keypair()?;
        // ML-KEM decapsulation never fails: a tampered ct_s yields an unrelated
        // secret, so msg1 simply fails to decrypt below.
        let ss_s = Zeroizing::new(decapsulate(
            kem.private_key(),
            &MlKem768Ciphertext::from(ct_s),
        ));
        let psk0 = kem_psk(b"AETHER_PQ_PSK0_V1", &ss_s, kem.pk(), &ct_s)?;
        drop(kem);
        let private = identity.noise_static_secret()?;
        let mut noise = Builder::new(PATTERN_PQ.parse()?)
            .prologue(PROLOGUE_PQ)?
            .local_private_key(&private[..])?
            .psk(0, &psk0)?
            .build_responder()?;
        let mut buf = Zeroizing::new([0u8; PQ_FIRST_FRAME_LEN]);
        let n = noise.read_message(msg1, &mut buf[..])?;
        // Authenticate the initiator against pinned contacts before anything else.
        let static_key = noise
            .get_remote_static()
            .context("Noise PQ initiator provided no authenticated static key")?;
        let peer = contacts
            .iter()
            .find(|card| {
                peer_static(card)
                    .map(|pubkey| pubkey.as_slice() == static_key)
                    .unwrap_or(false)
            })
            .context("unknown or unpinned Noise PQ initiator")?
            .clone();
        let (ek_raw, ek) = ek_from_slice(&buf[..n])?;
        let (ct_e, ss_e) = encapsulate(&ek, *random32());
        let ss_e = Zeroizing::new(ss_e);
        let psk2 = kem_psk(b"AETHER_PQ_PSK2_V1", &ss_e, &ek_raw, ct_e.as_slice())?;
        noise.set_psk(2, &psk2[..])?;
        let mut reply = Vec::with_capacity(PQ_SECOND_FRAME_LEN);
        reply.extend_from_slice(ct_e.as_slice());
        let n = noise.write_message(&[], &mut buf[..])?;
        if n != PQ_NOISE_MSG2_LEN {
            bail!("unexpected PQ Noise msg2 length");
        }
        reply.extend_from_slice(&buf[..n]);
        timeout(HANDSHAKE_TIMEOUT, put(&mut frames, &reply))
            .await
            .context("Noise PQ response write timeout")??;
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
    use libcrux_ml_kem::mlkem768::generate_key_pair;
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

    // ---- Hybrid post-quantum handshake tests -------------------------------

    type Mutator = Box<dyn Fn(&mut Vec<u8>) + Send>;
    type RespOut = Result<(EncryptedSession, ContactCard)>;

    /// Alice initiates to Bob through a proxy that may mutate each handshake
    /// frame. Returns (initiator result, responder result).
    async fn through_proxy(
        alice: &Identity,
        bob: &Identity,
        alice_view_of_bob: &ContactCard,
        bob_contacts: Vec<ContactCard>,
        c2s: Mutator,
        s2c: Mutator,
    ) -> (Result<EncryptedSession>, RespOut) {
        let bob_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (bob_addr, proxy_addr) = (bob_l.local_addr().unwrap(), proxy_l.local_addr().unwrap());
        let bob = Identity {
            version: bob.version,
            signing_secret: bob.signing_secret.clone(),
            encryption_secret: bob.encryption_secret.clone(),
        };
        let responder = tokio::spawn(async move {
            let (tcp, _) = bob_l.accept().await.unwrap();
            let mut frames = Framed::new(tcp, codec());
            let first = take(&mut frames).await.unwrap().unwrap();
            EncryptedSession::respond_to_first(frames, &first, &bob, &bob_contacts).await
        });
        tokio::spawn(async move {
            let (client, _) = proxy_l.accept().await.unwrap();
            let mut client = Framed::new(client, codec());
            let mut server = Framed::new(TcpStream::connect(bob_addr).await.unwrap(), codec());
            let mut first = take(&mut client).await.unwrap().unwrap();
            c2s(&mut first);
            put(&mut server, &first).await.unwrap();
            if let Ok(Some(mut reply)) = take(&mut server).await {
                s2c(&mut reply);
                let _ = put(&mut client, &reply).await;
                // Handshake done: relay the encrypted transport untouched.
                let _ = tokio::io::copy_bidirectional(
                    &mut client.into_inner(),
                    &mut server.into_inner(),
                )
                .await;
            }
        });
        let tcp = TcpStream::connect(proxy_addr).await.unwrap();
        let init = EncryptedSession::initiate(tcp, alice, alice_view_of_bob).await;
        (init, responder.await.unwrap())
    }

    fn keep() -> Mutator {
        Box::new(|_| {})
    }

    #[tokio::test]
    async fn pq_roundtrip_uses_exact_frame_sizes_and_never_sends_classical_to_v3() {
        assert_eq!(PQ_FIRST_FRAME_LEN, 2369);
        assert_eq!(PQ_SECOND_FRAME_LEN, 1136);
        assert_eq!(CLASSIC_MSG1_LEN, 96);
        let alice = Identity::generate();
        let bob = Identity::generate();
        let (alice_card, bob_card) = (alice.contact_card().unwrap(), bob.contact_card().unwrap());
        assert!(bob_card.is_pq());
        let seen = std::sync::Arc::new(std::sync::Mutex::new((0usize, 0usize, 0u8)));
        let (seen_a, seen_b) = (seen.clone(), seen.clone());
        let (init, resp) = through_proxy(
            &alice,
            &bob,
            &bob_card,
            vec![alice_card],
            Box::new(move |f| *seen_a.lock().unwrap() = (f.len(), 0, f[0])),
            Box::new(move |f| seen_b.lock().unwrap().1 = f.len()),
        )
        .await;
        let (mut a, mut b) = (init.unwrap(), resp.unwrap().0);
        assert_eq!(*seen.lock().unwrap(), (2369, 1136, PQ_MAGIC));
        let receipt = aether_core::DeliveryReceipt {
            version: 1,
            message_id: "m".into(),
            from: "a".into(),
            to: "b".into(),
            signature: "c".into(),
        };
        a.send(&PeerFrame::Receipt { receipt }).await.unwrap();
        assert!(matches!(
            b.recv().await.unwrap(),
            Some(PeerFrame::Receipt { .. })
        ));
        b.send(&PeerFrame::Cover).await.unwrap();
        assert!(matches!(a.recv().await.unwrap(), Some(PeerFrame::Cover)));
    }

    #[tokio::test]
    async fn tampered_kem_ciphertext_to_responder_fails() {
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let (alice_card, bob_card) = (alice.contact_card().unwrap(), bob.contact_card().unwrap());
        for pos in [1usize, 700, 1088] {
            let (init, resp) = through_proxy(
                &alice,
                &bob,
                &bob_card,
                vec![alice_card.clone()],
                Box::new(move |f| f[pos] ^= 0x01),
                keep(),
            )
            .await;
            assert!(init.is_err(), "initiator must not complete (pos {pos})");
            assert!(
                resp.is_err(),
                "responder must reject tampered ct_s (pos {pos})"
            );
        }
    }

    #[tokio::test]
    async fn tampered_ct_e_or_msg2_makes_initiator_fail() {
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let (alice_card, bob_card) = (alice.contact_card().unwrap(), bob.contact_card().unwrap());
        for pos in [0usize, 500, 1087, 1100] {
            let (init, _resp) = through_proxy(
                &alice,
                &bob,
                &bob_card,
                vec![alice_card.clone()],
                keep(),
                Box::new(move |f| f[pos] ^= 0x01),
            )
            .await;
            assert!(
                init.is_err(),
                "initiator accepted tampered reply (pos {pos})"
            );
        }
    }

    /// Hand-built PQ initiator whose msg1 payload and decapsulation key are
    /// chosen by the test. Returns whether the initiator completed, plus the
    /// responder outcome.
    async fn crafted_initiator(
        alice: &Identity,
        bob: &Identity,
        bob_card: &ContactCard,
        alice_card: ContactCard,
        payload: &[u8],
        dk: libcrux_ml_kem::mlkem768::MlKem768KeyPair,
    ) -> (bool, RespOut) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bob = Identity {
            version: bob.version,
            signing_secret: bob.signing_secret.clone(),
            encryption_secret: bob.encryption_secret.clone(),
        };
        let responder = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut frames = Framed::new(tcp, codec());
            let first = take(&mut frames).await.unwrap().unwrap();
            EncryptedSession::respond_to_first(frames, &first, &bob, &[alice_card]).await
        });
        let kem_raw = bob_card.kem_public_bytes().unwrap();
        let (ct_s, ss_s) = encapsulate(&MlKem768PublicKey::from(kem_raw), [3u8; 32]);
        let psk0 = kem_psk(b"AETHER_PQ_PSK0_V1", &ss_s, &kem_raw, ct_s.as_slice()).unwrap();
        let private = alice.noise_static_secret().unwrap();
        let mut noise = Builder::new(PATTERN_PQ.parse().unwrap())
            .prologue(PROLOGUE_PQ)
            .unwrap()
            .local_private_key(&private[..])
            .unwrap()
            .remote_public_key(&peer_static(bob_card).unwrap())
            .unwrap()
            .psk(0, &psk0)
            .unwrap()
            .build_initiator()
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let n = noise.write_message(payload, &mut buf).unwrap();
        let mut first = vec![PQ_MAGIC];
        first.extend_from_slice(ct_s.as_slice());
        first.extend_from_slice(&buf[..n]);
        let mut frames = Framed::new(TcpStream::connect(addr).await.unwrap(), codec());
        put(&mut frames, &first).await.unwrap();
        let ok = match take(&mut frames).await {
            Ok(Some(answer)) if answer.len() == PQ_SECOND_FRAME_LEN => {
                let (ct_e, msg2) = answer.split_at(KEM_CIPHERTEXT_BYTES);
                let ct_e: [u8; KEM_CIPHERTEXT_BYTES] = ct_e.try_into().unwrap();
                let ss_e = decapsulate(dk.private_key(), &MlKem768Ciphertext::from(ct_e));
                let psk2 = kem_psk(b"AETHER_PQ_PSK2_V1", &ss_e, dk.pk(), &ct_e).unwrap();
                noise.set_psk(2, &psk2[..]).unwrap();
                noise.read_message(msg2, &mut buf).is_ok()
            }
            _ => false,
        };
        (ok, responder.await.unwrap())
    }

    #[tokio::test]
    async fn wrong_stripped_or_foreign_ek_e_fails() {
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let (alice_card, bob_card) = (alice.contact_card().unwrap(), bob.contact_card().unwrap());
        let mine = generate_key_pair([5u8; 64]);
        // Control: an honest hand-built initiator completes.
        let (ok, resp) = crafted_initiator(
            &alice,
            &bob,
            &bob_card,
            alice_card.clone(),
            mine.pk(),
            generate_key_pair([5u8; 64]),
        )
        .await;
        assert!(ok && resp.is_ok(), "control handshake must succeed");
        // Stripped / truncated / empty / oversized ek_e: responder refuses.
        for bad in [&mine.pk()[..0], &mine.pk()[..1183], &[0u8; 1185][..]] {
            let (ok, resp) = crafted_initiator(
                &alice,
                &bob,
                &bob_card,
                alice_card.clone(),
                bad,
                generate_key_pair([5u8; 64]),
            )
            .await;
            assert!(!ok && resp.is_err(), "len {} accepted", bad.len());
        }
        // Right length but not a valid ML-KEM encapsulation key.
        let (ok, resp) = crafted_initiator(
            &alice,
            &bob,
            &bob_card,
            alice_card.clone(),
            &[0xFFu8; KEM_PUBLIC_BYTES],
            generate_key_pair([5u8; 64]),
        )
        .await;
        assert!(!ok && resp.is_err());
        // Valid ek_e, but the initiator does not hold its decapsulation key:
        // the responder's psk2 is unusable to it, so the initiator fails.
        let (ok, _) = crafted_initiator(
            &alice,
            &bob,
            &bob_card,
            alice_card,
            mine.pk(),
            generate_key_pair([6u8; 64]),
        )
        .await;
        assert!(!ok, "initiator without dk_e must not finish the handshake");
    }

    #[tokio::test]
    async fn classical_handshake_from_pq_pinned_contact_is_rejected() {
        set_allow_classic_transport(true);
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let (alice_v3, bob_v3) = (alice.contact_card().unwrap(), bob.contact_card().unwrap());
        let alice_classic = alice.contact_card_classic(&[]).unwrap();
        let run = |bob_contacts: Vec<ContactCard>| {
            let (alice, bob, bob_v3) = (&alice, &bob, &bob_v3);
            async move {
                let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = l.local_addr().unwrap();
                let bob = Identity {
                    version: bob.version,
                    signing_secret: bob.signing_secret.clone(),
                    encryption_secret: bob.encryption_secret.clone(),
                };
                let r = tokio::spawn(async move {
                    let (tcp, _) = l.accept().await.unwrap();
                    let mut frames = Framed::new(tcp, codec());
                    let first = take(&mut frames).await.unwrap().unwrap();
                    assert_eq!(first.len(), CLASSIC_MSG1_LEN);
                    EncryptedSession::respond_to_first(frames, &first, &bob, &bob_contacts).await
                });
                let tcp = TcpStream::connect(addr).await.unwrap();
                // Forced classical initiation (what a downgrading attacker or
                // an old client would send), even with a v3 peer card.
                let init = EncryptedSession::initiate_classic(tcp, alice, bob_v3).await;
                (init, r.await.unwrap())
            }
        };
        // Bob has Alice pinned as PQ (v3): classical is refused, nothing answers.
        let (init, resp) = run(vec![alice_v3]).await;
        assert!(resp.err().unwrap().to_string().contains("PQ-pinned"));
        assert!(init.is_err());
        // Bob has Alice pinned classically (old contact): classical still works.
        let (init, resp) = run(vec![alice_classic]).await;
        assert!(init.is_ok() && resp.is_ok());
    }

    #[tokio::test]
    async fn classic_peers_and_mixed_pinning_interoperate() {
        set_allow_classic_transport(true);
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let bob_classic = bob.contact_card_classic(&[]).unwrap();
        let (alice_classic, alice_v3) = (
            alice.contact_card_classic(&[]).unwrap(),
            alice.contact_card().unwrap(),
        );
        // Old pins on both sides: classical frame of exactly 96 bytes.
        let seen = std::sync::Arc::new(std::sync::Mutex::new(0usize));
        let s2 = seen.clone();
        let (init, resp) = through_proxy(
            &alice,
            &bob,
            &bob_classic,
            vec![alice_classic.clone()],
            Box::new(move |f| *s2.lock().unwrap() = f.len()),
            keep(),
        )
        .await;
        assert!(init.is_ok() && resp.is_ok());
        assert_eq!(*seen.lock().unwrap(), CLASSIC_MSG1_LEN);
        // Alice knows Bob as v3, Bob only has Alice's old card: PQ is used and accepted.
        let (init, resp) = through_proxy(
            &alice,
            &bob,
            &bob.contact_card().unwrap(),
            vec![alice_classic],
            keep(),
            keep(),
        )
        .await;
        assert!(init.is_ok() && resp.is_ok());
        // Bob pins Alice as v3 but Alice only has Bob's classic card -> she
        // sends classical and Bob refuses (PQ-pinned peer must use PQ).
        let (init, resp) =
            through_proxy(&alice, &bob, &bob_classic, vec![alice_v3], keep(), keep()).await;
        assert!(init.is_err() && resp.is_err());
    }

    #[tokio::test]
    async fn knowing_x25519_secrets_without_the_kem_key_cannot_finish_pq_handshake() {
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let (alice_card, bob_card) = (alice.contact_card().unwrap(), bob.contact_card().unwrap());
        // Impostor holds Bob's exact X25519 static secret but not his ML-KEM key
        // (the KEM seed also depends on the signing secret).
        let impostor = Identity {
            version: bob.version,
            signing_secret: Identity::generate().signing_secret.clone(),
            encryption_secret: bob.encryption_secret.clone(),
        };
        assert_eq!(
            impostor.noise_static_secret().unwrap()[..],
            bob.noise_static_secret().unwrap()[..]
        );
        assert_ne!(impostor.kem_public().unwrap(), bob.kem_public().unwrap());
        let (init, resp) = through_proxy(
            &alice,
            &impostor,
            &bob_card,
            vec![alice_card.clone()],
            keep(),
            keep(),
        )
        .await;
        assert!(init.is_err() && resp.is_err());
        // Sanity: the real Bob works.
        let (init, resp) =
            through_proxy(&alice, &bob, &bob_card, vec![alice_card], keep(), keep()).await;
        assert!(init.is_ok() && resp.is_ok());
    }

    #[tokio::test]
    async fn demux_never_confuses_pq_and_classical_first_frames() {
        set_allow_classic_transport(true);
        let bob = Identity::generate();
        let alice = Identity::generate();
        let contacts = [alice.contact_card().unwrap()];
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let _c = TcpStream::connect(addr).await.unwrap();
        let (tcp, _) = l.accept().await.unwrap();
        let frames = Framed::new(tcp, codec());
        // A 96-byte frame starting with the PQ magic is still classical.
        let mut classic_like = vec![0x55u8; CLASSIC_MSG1_LEN];
        classic_like[0] = PQ_MAGIC;
        assert!(
            EncryptedSession::respond_to_first(frames, &classic_like, &bob, &contacts)
                .await
                .is_err()
        );
        // A PQ-length frame without the magic byte is rejected as malformed.
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let _c = TcpStream::connect(addr).await.unwrap();
        let (tcp, _) = l.accept().await.unwrap();
        let frames = Framed::new(tcp, codec());
        let no_magic = vec![0x11u8; PQ_FIRST_FRAME_LEN];
        let err = EncryptedSession::respond_to_first(frames, &no_magic, &bob, &contacts)
            .await
            .err()
            .unwrap();
        assert!(err.to_string().contains("malformed"));
    }
}
