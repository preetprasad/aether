//! Interchangeable, direct device-to-device transports.
//!
//! Transports receive the *same* immutable ciphertext envelope. They cannot
//! decrypt it, advance key material or decide whether a message was delivered:
//! success means only that a recipient-signed acknowledgement was verified.
//! TCP and UDP are examples, not a claim of internet-wide connectivity.
use aether_core::{verify_receipt, ContactCard, Envelope, PeerFrame};
use aether_core::protocol::codec;
use anyhow::{bail, Context, Result};
use futures_util::{SinkExt, StreamExt};
use std::{collections::BTreeMap, future::Future, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};
use tokio::{net::{TcpStream, UdpSocket}, time::timeout};
use tokio_util::codec::Framed;

pub const IO_TIMEOUT: Duration = Duration::from_secs(4);
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Conserve headroom for ordinary IPv6/IPv4 MTUs. Bigger packets need framing,
/// segmentation/reassembly and congestion control before using datagram radios.
pub const MAX_UDP_DATAGRAM: usize = 1_200;

pub type TransportFuture<'a> = Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;

/// Object-safe transport boundary: BLE, local Wi-Fi, serial gateways and other
/// media can implement it without importing SQLite or cryptographic secrets.
pub trait Transport: Send + Sync {
    fn scheme(&self) -> &'static str;
    fn send<'a>(
        &'a self,
        address: &'a str,
        envelope: &'a Envelope,
        recipient: &'a ContactCard,
    ) -> TransportFuture<'a>;
}

#[derive(Default, Clone)]
pub struct TransportRegistry {
    adapters: BTreeMap<String, Arc<dyn Transport>>,
}

impl TransportRegistry {
    pub fn new() -> Self { Self::default() }
    pub fn defaults() -> Self {
        let mut registry = Self::new();
        registry.register(TcpTransport);
        registry.register(UdpTransport);
        registry
    }
    pub fn register<T: Transport + 'static>(&mut self, adapter: T) {
        self.adapters.insert(adapter.scheme().to_string(), Arc::new(adapter));
    }
    pub fn get(&self, scheme: &str) -> Option<&Arc<dyn Transport>> {
        self.adapters.get(scheme)
    }
}

pub struct TcpTransport;

impl Transport for TcpTransport {
    fn scheme(&self) -> &'static str { "tcp" }
    fn send<'a>(&'a self, address: &'a str, envelope: &'a Envelope, recipient: &'a ContactCard) -> TransportFuture<'a> {
        Box::pin(async move { send_tcp(address, envelope, recipient).await })
    }
}

pub struct UdpTransport;

impl Transport for UdpTransport {
    fn scheme(&self) -> &'static str { "udp" }
    fn send<'a>(&'a self, address: &'a str, envelope: &'a Envelope, recipient: &'a ContactCard) -> TransportFuture<'a> {
        Box::pin(async move { send_udp(address, envelope, recipient).await })
    }
}

pub async fn send_tcp(address: &str, envelope: &Envelope, recipient: &ContactCard) -> Result<()> {
    if envelope.to != recipient.id { bail!("TCP: recipient fingerprint mismatch"); }
    let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await
        .context("TCP dial timed out")?
        .with_context(|| format!("TCP dial failed: {address}"))?;
    let mut frames = Framed::new(tcp, codec());
    let packet = serde_json::to_vec(&PeerFrame::Envelope { envelope: envelope.clone() })?;
    timeout(IO_TIMEOUT, frames.send(packet.into())).await.context("TCP send timeout")??;
    let bytes = timeout(IO_TIMEOUT, frames.next()).await
        .context("TCP receipt timeout")?
        .context("TCP peer closed without signed receipt")??;
    match serde_json::from_slice::<PeerFrame>(&bytes)? {
        PeerFrame::Receipt { receipt } => verify_receipt(&receipt, envelope, recipient),
        _ => bail!("TCP: expected a signed recipient receipt"),
    }
}

pub async fn send_udp(address: &str, envelope: &Envelope, recipient: &ContactCard) -> Result<()> {
    if envelope.to != recipient.id { bail!("UDP: recipient fingerprint mismatch"); }
    let remote: SocketAddr = address.parse().context("UDP requires a numeric IP:port")?;
    if remote.port() == 0 { bail!("UDP destination port cannot be zero"); }
    let packet = serde_json::to_vec(&PeerFrame::Envelope { envelope: envelope.clone() })?;
    if packet.len() > MAX_UDP_DATAGRAM {
        bail!("UDP envelope is {} bytes, exceeding the {MAX_UDP_DATAGRAM}-byte limit; use TCP", packet.len());
    }
    let local = if remote.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = UdpSocket::bind(local).await.context("UDP local bind failed")?;
    socket.connect(remote).await.context("UDP connect failed")?;
    timeout(IO_TIMEOUT, socket.send(&packet)).await.context("UDP send timeout")??;
    // UDP is lossy: a timeout is NOT a negative delivery acknowledgement.
    // The caller may retry the identical envelope on another transport.
    let mut buf = [0u8; MAX_UDP_DATAGRAM + 1];
    let n = timeout(IO_TIMEOUT, socket.recv(&mut buf)).await.context("UDP receipt timeout")??;
    if n > MAX_UDP_DATAGRAM { bail!("oversized UDP receipt"); }
    match serde_json::from_slice::<PeerFrame>(&buf[..n])? {
        PeerFrame::Receipt { receipt } => verify_receipt(&receipt, envelope, recipient),
        _ => bail!("UDP: expected signed recipient receipt"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_registry_has_independent_adapters() {
        let registry = TransportRegistry::defaults();
        assert_eq!(registry.get("tcp").unwrap().scheme(), "tcp");
        assert_eq!(registry.get("udp").unwrap().scheme(), "udp");
        assert!(registry.get("bluetooth").is_none());
    }
}
