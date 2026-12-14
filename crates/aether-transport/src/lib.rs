//! Interchangeable, direct device-to-device transports.
//!
//! Transports receive the *same* immutable ciphertext envelope. They cannot
//! decrypt it, advance key material or decide whether a message was delivered:
//! success means only that a recipient-signed acknowledgement was verified.
//! TCP and UDP are examples, not a claim of internet-wide connectivity.
pub mod proxy;

use aether_core::{verify_receipt, ContactCard, Envelope, Identity, PeerFrame};
use aether_session::EncryptedSession;
use anyhow::{bail, Context, Result};
use std::{
    collections::BTreeMap,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, sync::Mutex, time::timeout};

pub const IO_TIMEOUT: Duration = Duration::from_secs(4);
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Conserve headroom for ordinary IPv6/IPv4 MTUs. Bigger packets need framing,
/// segmentation/reassembly and congestion control before using datagram radios.
pub const MAX_UDP_DATAGRAM: usize = 1_200;

static UDP_FORBIDDEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Refuse every outbound v1/UDP datagram in this process (plaintext headers).
/// The CLI calls this unless `--allow-legacy-v1` is given.
pub fn forbid_legacy_udp() {
    UDP_FORBIDDEN.store(true, std::sync::atomic::Ordering::Relaxed);
}

static SEND_JITTER_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// OS randomness for jitter and cover-traffic choices (not key material).
pub fn random_u64() -> u64 {
    use rand_core::{OsRng, RngCore};
    OsRng.next_u64()
}

/// Opt-in: wait a random 0..=`max_ms` before every outbound delivery attempt.
pub fn set_send_jitter_ms(max_ms: u64) {
    SEND_JITTER_MS.store(max_ms, std::sync::atomic::Ordering::Relaxed);
}

/// Pure so the bound is testable: result is always `<= max_ms`.
pub fn jitter_delay(max_ms: u64, random: u64) -> Duration {
    Duration::from_millis(random % max_ms.saturating_add(1))
}

/// Sleep for the configured send jitter (no-op while it is 0, the default).
pub async fn send_jitter() {
    let max = SEND_JITTER_MS.load(std::sync::atomic::Ordering::Relaxed);
    if max > 0 {
        tokio::time::sleep(jitter_delay(max, random_u64())).await;
    }
}

static BATCH_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Opt-in: hold queued v2 messages and release them together on a fixed
/// `ms` grid, so send times do not track typing times. 0 (default) = off.
pub fn set_batch_ms(ms: u64) {
    BATCH_MS.store(ms, std::sync::atomic::Ordering::Relaxed);
}

/// Configured batch window in ms (0 = off).
pub fn batch_ms() -> u64 {
    BATCH_MS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Pure: ms from `now_ms` until the next window boundary (always 1..=batch_ms),
/// so everything queued inside one window shares one release instant.
pub fn batch_wait_ms(now_ms: u64, batch_ms: u64) -> u64 {
    batch_ms - now_ms % batch_ms.max(1)
}

/// Sleep until the next batch boundary (no-op while batching is off).
pub async fn batch_wait() {
    let ms = batch_ms();
    if ms > 0 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        tokio::time::sleep(Duration::from_millis(batch_wait_ms(now, ms))).await;
    }
}

pub type TransportFuture<'a> = Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;

/// Object-safe transport boundary: BLE, local Wi-Fi, serial gateways and other
/// media can implement it without importing SQLite or cryptographic secrets.
pub trait Transport: Send + Sync {
    fn scheme(&self) -> &'static str;
    fn send<'a>(
        &'a self,
        address: &'a str,
        sender: &'a Identity,
        envelope: &'a Envelope,
        recipient: &'a ContactCard,
    ) -> TransportFuture<'a>;
}

#[derive(Default, Clone)]
pub struct TransportRegistry {
    adapters: BTreeMap<String, Arc<dyn Transport>>,
}

impl TransportRegistry {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn defaults() -> Self {
        let mut registry = Self::new();
        registry.register(TcpTransport::default());
        registry.register(UdpTransport);
        registry
    }
    pub fn register<T: Transport + 'static>(&mut self, adapter: T) {
        self.adapters
            .insert(adapter.scheme().to_string(), Arc::new(adapter));
    }
    pub fn get(&self, scheme: &str) -> Option<&Arc<dyn Transport>> {
        self.adapters.get(scheme)
    }
}

/// A bounded cache of authenticated TCP Noise sessions. It is LOCAL to this
/// process: no discovery server, transport broker or message persistence.
///
/// The connection key includes the device identity, pinned recipient and
/// socket address. A different device/account must never reuse an old session.
/// Each session has its own async mutex, so messages to the same peer remain
/// sequential while distinct peers can send concurrently.
const MAX_POOLED_SESSIONS: usize = 64;
/// Bound exposure to long-running sessions, even when peers exchange messages
/// frequently. These limits are below the receiver's own session limits.
const MAX_SESSION_DELIVERIES: u32 = 1024;
const MAX_SESSION_AGE: Duration = Duration::from_secs(10 * 60);
type SessionKey = (String, String, String);
struct CachedSession {
    channel: EncryptedSession,
    opened: Instant,
    completed: u32,
}
fn rotation_required(completed: u32, opened: Instant, now: Instant) -> bool {
    completed >= MAX_SESSION_DELIVERIES || now.saturating_duration_since(opened) >= MAX_SESSION_AGE
}
impl CachedSession {
    fn needs_rotation(&self, now: Instant) -> bool {
        rotation_required(self.completed, self.opened, now)
    }
}
type SessionSlot = Arc<Mutex<Option<CachedSession>>>;

#[derive(Default)]
pub struct TcpTransport {
    sessions: Mutex<BTreeMap<SessionKey, SessionSlot>>,
}

impl TcpTransport {
    pub fn new() -> Self {
        Self::default()
    }

    async fn send_pooled(
        &self,
        address: &str,
        sender: &Identity,
        envelope: &Envelope,
        recipient: &ContactCard,
    ) -> Result<()> {
        if envelope.to != recipient.id {
            bail!("TCP: recipient fingerprint mismatch");
        }
        let from = sender.contact_card()?.id;
        if envelope.from != from {
            bail!("TCP: sender identity mismatch");
        }
        recipient.verify()?;

        let key = (from, recipient.id.clone(), address.to_owned());
        let slot = {
            let mut pool = self.sessions.lock().await;
            if let Some(existing) = pool.get(&key) {
                Arc::clone(existing)
            } else {
                // Evict a cached reference when capacity is reached. Existing
                // senders retain their own Arc until the operation completes.
                // Do not close an in-progress session under another sender.
                if pool.len() >= MAX_POOLED_SESSIONS {
                    if let Some(evict) = pool.keys().next().cloned() {
                        pool.remove(&evict);
                    }
                }
                let new = Arc::new(Mutex::new(None));
                pool.insert(key, Arc::clone(&new));
                new
            }
        };
        let mut session = slot.lock().await;
        if session
            .as_ref()
            .is_some_and(|cached| cached.needs_rotation(Instant::now()))
        {
            // Close before creating a new authenticated Noise session.
            session.take();
        }
        if session.is_none() {
            let tcp = proxy::connect(address, CONNECT_TIMEOUT).await?;
            *session = Some(CachedSession {
                channel: EncryptedSession::initiate(tcp, sender, recipient).await?,
                opened: Instant::now(),
                completed: 0,
            });
        }

        let result = async {
            let channel = session
                .as_mut()
                .expect("session initialized before sending");
            channel
                .channel
                .send(&PeerFrame::Envelope {
                    envelope: envelope.clone(),
                })
                .await?;
            match channel.channel.recv().await? {
                Some(PeerFrame::Receipt { receipt }) => {
                    verify_receipt(&receipt, envelope, recipient)
                }
                _ => bail!("TCP: no authenticated signed recipient receipt"),
            }
        }
        .await;
        // A failed read, handshake, or receipt makes session reuse unsafe.
        // Keep the original ciphertext queued; the caller can retry or fail over.
        if result.is_err() {
            session.take();
        } else if let Some(cached) = session.as_mut() {
            cached.completed += 1;
        }
        result
    }
}

impl Transport for TcpTransport {
    fn scheme(&self) -> &'static str {
        "tcp"
    }
    fn send<'a>(
        &'a self,
        address: &'a str,
        sender: &'a Identity,
        envelope: &'a Envelope,
        recipient: &'a ContactCard,
    ) -> TransportFuture<'a> {
        Box::pin(async move { self.send_pooled(address, sender, envelope, recipient).await })
    }
}

pub struct UdpTransport;

impl Transport for UdpTransport {
    fn scheme(&self) -> &'static str {
        "udp"
    }
    fn send<'a>(
        &'a self,
        address: &'a str,
        _sender: &'a Identity,
        envelope: &'a Envelope,
        recipient: &'a ContactCard,
    ) -> TransportFuture<'a> {
        Box::pin(async move { send_udp(address, envelope, recipient).await })
    }
}

/// Direct TCP uses Noise IK, not plaintext frame delivery. Pinned X25519 keys
/// are verified by the handshake BEFORE any envelope is transmitted.
pub async fn send_tcp(
    address: &str,
    sender: &Identity,
    envelope: &Envelope,
    recipient: &ContactCard,
) -> Result<()> {
    if envelope.to != recipient.id {
        bail!("TCP: recipient fingerprint mismatch");
    }
    if envelope.from != sender.contact_card()?.id {
        bail!("TCP: sender identity mismatch");
    }
    let tcp = proxy::connect(address, CONNECT_TIMEOUT).await?;
    let mut session = EncryptedSession::initiate(tcp, sender, recipient).await?;
    session
        .send(&PeerFrame::Envelope {
            envelope: envelope.clone(),
        })
        .await?;
    match session.recv().await? {
        Some(PeerFrame::Receipt { receipt }) => verify_receipt(&receipt, envelope, recipient),
        _ => bail!("TCP: no authenticated signed recipient receipt"),
    }
}

pub async fn send_udp(address: &str, envelope: &Envelope, recipient: &ContactCard) -> Result<()> {
    if envelope.to != recipient.id {
        bail!("UDP: recipient fingerprint mismatch");
    }
    if UDP_FORBIDDEN.load(std::sync::atomic::Ordering::Relaxed) {
        bail!("legacy v1/UDP is disabled (plaintext from/to/time headers); pass --allow-legacy-v1");
    }
    if proxy::tor_proxy().is_some() {
        bail!("UDP would bypass the SOCKS5 proxy and expose your IP; refused");
    }
    let remote: SocketAddr = address.parse().context("UDP requires a numeric IP:port")?;
    if remote.port() == 0 {
        bail!("UDP destination port cannot be zero");
    }
    let packet = serde_json::to_vec(&PeerFrame::Envelope {
        envelope: envelope.clone(),
    })?;
    if packet.len() > MAX_UDP_DATAGRAM {
        bail!(
            "UDP envelope is {} bytes, exceeding the {MAX_UDP_DATAGRAM}-byte limit; use TCP",
            packet.len()
        );
    }
    let local = if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(local)
        .await
        .context("UDP local bind failed")?;
    socket.connect(remote).await.context("UDP connect failed")?;
    timeout(IO_TIMEOUT, socket.send(&packet))
        .await
        .context("UDP send timeout")??;
    // UDP is lossy: a timeout is NOT a negative delivery acknowledgement.
    // The caller may retry the identical envelope on another transport.
    let mut buf = [0u8; MAX_UDP_DATAGRAM + 1];
    let n = timeout(IO_TIMEOUT, socket.recv(&mut buf))
        .await
        .context("UDP receipt timeout")??;
    if n > MAX_UDP_DATAGRAM {
        bail!("oversized UDP receipt");
    }
    match serde_json::from_slice::<PeerFrame>(&buf[..n])? {
        PeerFrame::Receipt { receipt } => verify_receipt(&receipt, envelope, recipient),
        _ => bail!("UDP: expected signed recipient receipt"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rotation_is_bounded_by_time_and_acknowledged_message_count() {
        let start = Instant::now();
        assert!(!rotation_required(0, start, start));
        assert!(!rotation_required(
            1023,
            start,
            start + Duration::from_secs(599)
        ));
        assert!(rotation_required(1024, start, start));
        assert!(rotation_required(
            0,
            start,
            start + Duration::from_secs(600)
        ));
    }

    #[test]
    fn messages_queued_in_one_window_share_one_release_instant() {
        let release = |now: u64| now + batch_wait_ms(now, 1000);
        // Two messages typed 800 ms apart inside the same window leave together.
        assert_eq!(release(1_000_100), 1_001_000);
        assert_eq!(release(1_000_900), 1_001_000);
        // The next window releases separately; on-boundary waits a full window.
        assert_eq!(release(1_001_000), 1_002_000);
        assert_eq!(batch_wait_ms(5, 0), 0);
    }

    #[test]
    fn jitter_never_exceeds_its_bound() {
        assert_eq!(jitter_delay(0, 12345), Duration::ZERO);
        for r in [0, 1, 999, 1000, 1001, u64::MAX] {
            assert!(jitter_delay(1000, r) <= Duration::from_millis(1000));
        }
        assert_eq!(jitter_delay(1000, 1000), Duration::from_millis(1000));
        assert!(jitter_delay(u64::MAX, u64::MAX) <= Duration::from_millis(u64::MAX));
        let max = (0..200)
            .map(|_| jitter_delay(50, random_u64()))
            .max()
            .unwrap();
        assert!(max <= Duration::from_millis(50));
    }

    #[test]
    fn default_registry_has_independent_adapters() {
        let registry = TransportRegistry::defaults();
        assert_eq!(registry.get("tcp").unwrap().scheme(), "tcp");
        assert_eq!(registry.get("udp").unwrap().scheme(), "udp");
        assert!(registry.get("bluetooth").is_none());
    }
}
