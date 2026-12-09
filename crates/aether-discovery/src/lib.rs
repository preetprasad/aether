//! Opt-in pairwise private LAN discovery. MVP 0.8 announcements use a
//! rotating, contact-specific token rather than a stable public fingerprint.
//! Legacy public beacon helpers remain only for v0.7 test/backward compatibility.
//! No account server, relay, cloud store, or message plaintext enters this module.
use aether_core::{LanBeacon, PrivateLanBeacon};
use anyhow::{bail, Context, Result};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use tokio::net::UdpSocket;

pub const DEFAULT_DISCOVERY_PORT: u16 = 49577;
pub const GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 77);
pub const MAX_BEACON_BYTES: usize = 768;

/// Receives link-local IPv4 multicast discovery packets. Receivers on the same
/// host may bind the same group/port with SO_REUSEADDR where the OS permits it.
/// Unicast targets are accepted for reproducible cross-platform smoke tests.
pub struct LanSocket {
    receiver: UdpSocket,
    sender: UdpSocket,
    target: SocketAddr,
}

impl LanSocket {
    pub async fn bind(listen_port: u16, target: SocketAddr) -> Result<Self> {
        if listen_port == 0 || target.port() == 0 {
            bail!("discovery port must be nonzero");
        }
        if !target.is_ipv4() {
            bail!("LAN discovery currently supports IPv4 only");
        }
        let raw = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        raw.set_reuse_address(true)?;
        raw.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, listen_port).into())
            .with_context(|| format!("could not bind UDP discovery port {listen_port}"))?;
        if target.ip().is_multicast() {
            raw.join_multicast_v4(&GROUP, &Ipv4Addr::UNSPECIFIED)
                .context("could not join LAN multicast group")?;
        }
        raw.set_nonblocking(true)?;
        let receiver = UdpSocket::from_std(raw.into())?;
        let sender = UdpSocket::bind("0.0.0.0:0").await?;
        sender.set_multicast_ttl_v4(1)?;
        sender.set_multicast_loop_v4(true)?;
        Ok(Self {
            receiver,
            sender,
            target,
        })
    }

    pub async fn announce(&self, beacon: &LanBeacon) -> Result<()> {
        let bytes = serde_json::to_vec(beacon)?;
        if bytes.len() > MAX_BEACON_BYTES {
            bail!("LAN beacon exceeds packet size limit");
        }
        self.sender.send_to(&bytes, self.target).await?;
        Ok(())
    }

    pub async fn announce_private(&self, beacon: &PrivateLanBeacon) -> Result<()> {
        let bytes = serde_json::to_vec(beacon)?;
        if bytes.len() > MAX_BEACON_BYTES {
            bail!("private LAN beacon exceeds packet size limit");
        }
        self.sender.send_to(&bytes, self.target).await?;
        Ok(())
    }

    pub async fn receive(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr)> {
        self.receiver.recv_from(buffer).await.map_err(Into::into)
    }
}

/// Only strictly bounded wire packets are deserialized; invalid frames are
/// dropped without crashing the daemon.
pub fn decode_beacon(wire: &[u8]) -> Result<LanBeacon> {
    if wire.is_empty() || wire.len() > MAX_BEACON_BYTES {
        bail!("invalid discovery packet size");
    }
    Ok(serde_json::from_slice(wire)?)
}

/// Reject legacy v0.7 public-identity advertisements in private discovery mode.
/// A bounded, versioned packet MUST carry a pairwise token, not `peer_id`.
pub fn decode_private_beacon(wire: &[u8]) -> Result<PrivateLanBeacon> {
    if wire.is_empty() || wire.len() > MAX_BEACON_BYTES {
        bail!("invalid private discovery packet size");
    }
    let beacon: PrivateLanBeacon = serde_json::from_slice(wire)?;
    if beacon.version != aether_core::protocol::PRIVATE_DISCOVERY_VERSION {
        bail!("unsupported private discovery version");
    }
    Ok(beacon)
}

/// MVP only advertises *to* and accepts *from* local IPv4 networks. Some
/// enterprise/public-address LANs are excluded intentionally at this stage.
pub fn is_local_source(addr: SocketAddr) -> bool {
    match addr.ip() {
        std::net::IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        std::net::IpAddr::V6(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_core::{sign_lan_beacon, Identity};

    #[test]
    fn bounded_packet_roundtrip() {
        let id = Identity::generate();
        let beacon = sign_lan_beacon(&id, 7878, None, 1234).unwrap();
        let encoded = serde_json::to_vec(&beacon).unwrap();
        assert_eq!(decode_beacon(&encoded).unwrap(), beacon);
        assert!(decode_beacon(&vec![0u8; MAX_BEACON_BYTES + 1]).is_err());
        assert!(decode_beacon(b"{\"unexpected\":true}").is_err());
    }

    #[test]
    fn private_decoder_rejects_legacy_public_identity_packets() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let now = 1_800_000_005_000u64;
        let v2 = aether_core::sign_private_lan_beacon(
            &alice,
            &bob.contact_card().unwrap(),
            7878,
            None,
            now,
        )
        .unwrap();
        let wire = serde_json::to_vec(&v2).unwrap();
        assert_eq!(decode_private_beacon(&wire).unwrap(), v2);
        let old = sign_lan_beacon(&alice, 7878, None, now).unwrap();
        assert!(decode_private_beacon(&serde_json::to_vec(&old).unwrap()).is_err());
        assert!(decode_private_beacon(&vec![0u8; MAX_BEACON_BYTES + 1]).is_err());
    }

    #[test]
    fn source_addresses_are_restricted() {
        assert!(is_local_source("192.168.1.20:30000".parse().unwrap()));
        assert!(is_local_source("127.0.0.1:30000".parse().unwrap()));
        assert!(!is_local_source("8.8.8.8:30000".parse().unwrap()));
    }
}
