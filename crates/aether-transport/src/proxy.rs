//! Outbound TCP dialing, optionally through a local SOCKS5 proxy such as Tor.
//!
//! Every outbound TCP connection in Aether goes through [`connect`]. Once a
//! proxy is configured there is no direct fallback, and `.onion` names are
//! never resolved locally: without a proxy they fail closed.
use anyhow::{bail, Context, Result};
use std::{net::SocketAddr, sync::OnceLock, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

static PROXY: OnceLock<SocketAddr> = OnceLock::new();

/// Route all outbound TCP through this SOCKS5 proxy (no authentication).
/// May be set once per process; a conflicting second value is an error.
pub fn set_tor_proxy(proxy: SocketAddr) -> Result<()> {
    if *PROXY.get_or_init(|| proxy) != proxy {
        bail!("a different SOCKS5 proxy is already configured");
    }
    Ok(())
}

pub fn tor_proxy() -> Option<SocketAddr> {
    PROXY.get().copied()
}

fn split_host_port(address: &str) -> Result<(&str, u16)> {
    let (host, port) = address
        .rsplit_once(':')
        .context("address must be host:port")?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port.parse().context("invalid port")?;
    if host.is_empty() || port == 0 {
        bail!("address needs a host and a non-zero port");
    }
    Ok((host, port))
}

pub fn is_onion(address: &str) -> bool {
    split_host_port(address).is_ok_and(|(host, _)| host.to_ascii_lowercase().ends_with(".onion"))
}

/// Validate a TCP route address when it is saved. `.onion` needs a proxy.
pub fn check_tcp_route(address: &str) -> Result<()> {
    split_host_port(address)?;
    if is_onion(address) && tor_proxy().is_none() {
        bail!(
            ".onion routes need a SOCKS5 proxy: pass --tor-proxy IP:PORT or set AETHER_TOR_PROXY \
             (refusing to resolve .onion names through DNS)"
        );
    }
    Ok(())
}

/// Minimum dial deadline through a proxy. Building a fresh Tor circuit to an
/// onion service routinely takes 5-30 s; the 2-3 s LAN deadlines callers pass
/// made every first onion contact fail (seen in the real-Tor VM test).
pub const PROXY_DIAL_TIMEOUT: Duration = Duration::from_secs(45);

/// Stretch an outer budget that wraps a dial (prekey fetch, whole delivery
/// attempt) so a slow Tor circuit is not cancelled by the outer timer.
pub fn with_proxy_allowance(budget: Duration) -> Duration {
    allowance(budget, tor_proxy().is_some())
}

fn allowance(budget: Duration, proxied: bool) -> Duration {
    if proxied {
        budget + PROXY_DIAL_TIMEOUT
    } else {
        budget
    }
}

fn dial_deadline(requested: Duration, proxied: bool) -> Duration {
    if proxied {
        requested.max(PROXY_DIAL_TIMEOUT)
    } else {
        requested
    }
}

/// Dial `address` (host:port) within `deadline` (at least
/// [`PROXY_DIAL_TIMEOUT`] through a proxy): through the configured proxy,
/// else directly. `.onion` without a proxy is refused.
pub async fn connect(address: &str, deadline: Duration) -> Result<TcpStream> {
    let (host, port) = split_host_port(address)?;
    let deadline = dial_deadline(deadline, tor_proxy().is_some());
    let dial = async {
        match tor_proxy() {
            Some(proxy) => socks5_connect(proxy, host, port).await,
            None if is_onion(address) => {
                bail!("refusing to dial .onion address without a SOCKS5 proxy (--tor-proxy)")
            }
            None => Ok(TcpStream::connect(address)
                .await
                .with_context(|| format!("TCP dial failed: {address}"))?),
        }
    };
    timeout(deadline, dial)
        .await
        .context("TCP dial timed out")?
}

/// RFC 1928 CONNECT with the domain-name address type, no-auth method only.
/// The hostname is resolved by the proxy, never locally.
pub async fn socks5_connect(proxy: SocketAddr, host: &str, port: u16) -> Result<TcpStream> {
    let name = host.as_bytes();
    if name.is_empty() || name.len() > 255 {
        bail!("SOCKS5 hostname must be 1..=255 bytes");
    }
    let mut tcp = TcpStream::connect(proxy)
        .await
        .with_context(|| format!("cannot reach SOCKS5 proxy {proxy}"))?;
    tcp.write_all(&[5, 1, 0]).await?;
    let mut reply = [0u8; 2];
    tcp.read_exact(&mut reply).await?;
    if reply != [5, 0] {
        bail!("SOCKS5 proxy refused the no-authentication method");
    }
    let mut request = vec![5, 1, 0, 3, name.len() as u8];
    request.extend_from_slice(name);
    request.extend_from_slice(&port.to_be_bytes());
    tcp.write_all(&request).await?;
    let mut head = [0u8; 4];
    tcp.read_exact(&mut head).await?;
    if head[0] != 5 || head[1] != 0 {
        bail!("SOCKS5 connect failed (reply code {})", head[1]);
    }
    let bound = match head[3] {
        1 => 4,
        4 => 16,
        3 => usize::from(tcp.read_u8().await?),
        _ => bail!("SOCKS5 reply has unknown address type"),
    };
    let mut skip = vec![0u8; bound + 2];
    tcp.read_exact(&mut skip).await?;
    Ok(tcp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxied_dials_get_a_tor_sized_deadline() {
        let lan = Duration::from_secs(3);
        assert_eq!(dial_deadline(lan, false), lan);
        assert_eq!(dial_deadline(lan, true), PROXY_DIAL_TIMEOUT);
        let long = Duration::from_secs(90);
        assert_eq!(dial_deadline(long, true), long);
        // Outer budgets grow by a full proxied dial so they never cancel it.
        assert_eq!(allowance(lan, false), lan);
        assert!(allowance(Duration::from_secs(8), true) > PROXY_DIAL_TIMEOUT);
    }

    #[test]
    fn onion_detection_and_fail_closed_without_proxy() {
        assert!(is_onion("abcdefghijklmnop.onion:7878"));
        assert!(is_onion("ABC.ONION:1"));
        assert!(!is_onion("127.0.0.1:7878"));
        assert!(!is_onion("onion.example.com:80"));
        assert!(split_host_port("noport").is_err());
        assert!(split_host_port("host:0").is_err());
        // Unit tests never set the global proxy, so this must refuse.
        assert!(tor_proxy().is_none());
        assert!(check_tcp_route("abcdefghijklmnop.onion:7878").is_err());
        assert!(check_tcp_route("127.0.0.1:7878").is_ok());
    }

    #[tokio::test]
    async fn onion_dial_without_proxy_never_touches_the_network() {
        let err = connect("abcdefghijklmnop.onion:7878", Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("SOCKS5"));
    }

    #[tokio::test]
    async fn socks5_handshake_sends_domain_name_and_port() {
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = proxy.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = proxy.accept().await.unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [5, 1, 0]);
            s.write_all(&[5, 0]).await.unwrap();
            let mut head = [0u8; 5];
            s.read_exact(&mut head).await.unwrap();
            assert_eq!(&head[..4], &[5, 1, 0, 3]);
            let mut rest = vec![0u8; usize::from(head[4]) + 2];
            s.read_exact(&mut rest).await.unwrap();
            assert_eq!(&rest[..rest.len() - 2], b"example.onion");
            assert_eq!(&rest[rest.len() - 2..], &7878u16.to_be_bytes());
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        });
        socks5_connect(addr, "example.onion", 7878).await.unwrap();
        server.await.unwrap();
    }
}
