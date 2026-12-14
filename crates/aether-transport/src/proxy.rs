//! Outbound TCP dialing, optionally through a local SOCKS5 proxy such as Tor.
//!
//! Every outbound TCP connection in Aether goes through [`connect`]. Once a
//! proxy is configured there is no direct fallback, and `.onion` names are
//! never resolved locally: without a proxy they fail closed.
//!
//! Without a proxy, direct dials are fail-closed too: only loopback, private/LAN
//! and CGNAT IP literals are allowed. Public IPs and DNS names are refused
//! unless the user opted in with `--allow-direct-internet`.
use anyhow::{bail, Context, Result};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        OnceLock,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

static PROXY: OnceLock<SocketAddr> = OnceLock::new();
static ALLOW_DIRECT_INTERNET: AtomicBool = AtomicBool::new(false);

/// Opt in to direct (non-Tor) dials to public IPs and DNS names. Process-wide.
pub fn set_allow_direct_internet(allow: bool) {
    ALLOW_DIRECT_INTERNET.store(allow, Ordering::Relaxed);
}

pub fn allow_direct_internet() -> bool {
    ALLOW_DIRECT_INTERNET.load(Ordering::Relaxed)
}

/// Loopback, RFC1918, link-local, ULA (fc00::/7), fe80::/10 and CGNAT 100.64.0.0/10.
pub fn is_local_or_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_local_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_local_v4(v4),
            None => is_local_v6(v6),
        },
    }
}

fn is_local_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || (o[0] == 100 && (64..128).contains(&o[1]))
}

fn is_local_v6(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    ip.is_loopback() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80
}

/// Policy for dialing without a proxy: IP literals on this machine or LAN are
/// fine; anything that would reach the internet directly needs the opt-in.
fn check_direct(host: &str) -> Result<()> {
    let local = host.parse::<IpAddr>().is_ok_and(is_local_or_private_ip);
    if local || allow_direct_internet() {
        return Ok(());
    }
    bail!(
        "refusing direct internet connection to {host}: it would expose your IP address. \
         Use --tor-proxy IP:PORT (or AETHER_TOR_PROXY), or pass --allow-direct-internet \
         (AETHER_ALLOW_DIRECT_INTERNET=1) to accept that"
    )
}

/// Route all outbound TCP through this SOCKS5 proxy (RFC 1929 isolation token).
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

/// Validate a TCP route address when it is saved. `.onion` needs a proxy;
/// without a proxy the same direct-dial policy as [`connect`] applies.
pub fn check_tcp_route(address: &str) -> Result<()> {
    let (host, _) = split_host_port(address)?;
    if tor_proxy().is_some() {
        return Ok(());
    }
    if is_onion(address) {
        bail!(
            ".onion routes need a SOCKS5 proxy: pass --tor-proxy IP:PORT or set AETHER_TOR_PROXY \
             (refusing to resolve .onion names through DNS)"
        );
    }
    check_direct(host)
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
            None => {
                check_direct(host)?;
                Ok(TcpStream::connect(address)
                    .await
                    .with_context(|| format!("TCP dial failed: {address}"))?)
            }
        }
    };
    timeout(deadline, dial)
        .await
        .context("TCP dial timed out")?
}

/// Per-process random mixed into every isolation password, so a restarted
/// process never shares a Tor circuit with its previous run.
static ISOLATION_SALT: OnceLock<[u8; 32]> = OnceLock::new();

/// RFC 1929 credentials used purely as a Tor stream-isolation token (Tor's
/// default `IsolateSOCKSAuth` gives each distinct pair its own circuit); they
/// are not secrets. Same destination in one process gives the same pair.
fn isolation_credentials(host: &str, port: u16) -> (&'static str, String) {
    let salt = ISOLATION_SALT.get_or_init(|| {
        let mut salt = [0u8; 32];
        OsRng.fill_bytes(&mut salt);
        salt
    });
    let mut hash = Sha256::new();
    hash.update(b"AETHER_SOCKS_ISOLATION_V1");
    hash.update(salt);
    hash.update(format!("{host}:{port}"));
    ("aether", hex::encode(&hash.finalize()[..16]))
}

/// RFC 1928 CONNECT with the domain-name address type. Offers only method
/// 0x02 (RFC 1929 username/password, an isolation token: see
/// [`isolation_credentials`]) and fails closed if the proxy refuses it.
/// The hostname is resolved by the proxy, never locally.
pub async fn socks5_connect(proxy: SocketAddr, host: &str, port: u16) -> Result<TcpStream> {
    let name = host.as_bytes();
    if name.is_empty() || name.len() > 255 {
        bail!("SOCKS5 hostname must be 1..=255 bytes");
    }
    let mut tcp = TcpStream::connect(proxy)
        .await
        .with_context(|| format!("cannot reach SOCKS5 proxy {proxy}"))?;
    tcp.write_all(&[5, 1, 2]).await?;
    let mut reply = [0u8; 2];
    tcp.read_exact(&mut reply).await?;
    if reply != [5, 2] {
        bail!("SOCKS5 proxy refused username/password authentication (needed for Tor stream isolation)");
    }
    let (user, pass) = isolation_credentials(host, port);
    let mut auth = vec![1, user.len() as u8];
    auth.extend_from_slice(user.as_bytes());
    auth.push(pass.len() as u8);
    auth.extend_from_slice(pass.as_bytes());
    tcp.write_all(&auth).await?;
    tcp.read_exact(&mut reply).await?;
    if reply != [1, 0] {
        bail!("SOCKS5 proxy rejected the isolation credentials");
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

    #[test]
    fn ip_classifier_allows_only_local_private_and_cgnat() {
        for ok in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.255",
            "::1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "febf::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(is_local_or_private_ip(ok.parse().unwrap()), "{ok}");
        }
        for bad in [
            "8.8.8.8",
            "1.1.1.1",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "11.0.0.1",
            "2001:4860:4860::8888",
            "fec0::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_local_or_private_ip(bad.parse().unwrap()), "{bad}");
        }
    }

    #[test]
    fn direct_policy_refuses_public_ips_and_names_without_opt_in() {
        assert!(tor_proxy().is_none());
        for bad in [
            "8.8.8.8:80",
            "example.com:443",
            "localhost:80",
            "[2001:db8::1]:80",
        ] {
            let e = check_tcp_route(bad).unwrap_err().to_string();
            assert!(
                e.contains("--tor-proxy") && e.contains("--allow-direct-internet"),
                "{e}"
            );
        }
        for ok in ["192.168.0.5:1", "[::1]:9", "[fe80::1]:9", "100.64.1.1:5"] {
            assert!(check_tcp_route(ok).is_ok(), "{ok}");
        }
    }

    #[tokio::test]
    async fn connect_refuses_public_ip_and_hostname_before_dialing() {
        let d = Duration::from_millis(200);
        for bad in ["8.8.8.8:80", "example.com:80"] {
            let e = connect(bad, d).await.unwrap_err().to_string();
            assert!(e.contains("--allow-direct-internet"), "{e}");
        }
    }

    #[tokio::test]
    async fn onion_dial_without_proxy_never_touches_the_network() {
        let err = connect("abcdefghijklmnop.onion:7878", Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("SOCKS5"));
    }

    /// Fake-server side of the method negotiation and RFC 1929 sub-negotiation;
    /// returns (username, password) after accepting them.
    async fn read_auth(s: &mut TcpStream) -> (Vec<u8>, Vec<u8>) {
        let mut greet = [0u8; 3];
        s.read_exact(&mut greet).await.unwrap();
        assert_eq!(greet, [5, 1, 2], "only method 0x02 is offered");
        s.write_all(&[5, 2]).await.unwrap();
        let mut ver = [0u8; 2];
        s.read_exact(&mut ver).await.unwrap();
        assert_eq!(ver[0], 1, "RFC 1929 sub-negotiation version");
        let mut user = vec![0u8; usize::from(ver[1])];
        s.read_exact(&mut user).await.unwrap();
        let plen = s.read_u8().await.unwrap();
        let mut pass = vec![0u8; usize::from(plen)];
        s.read_exact(&mut pass).await.unwrap();
        s.write_all(&[1, 0]).await.unwrap();
        (user, pass)
    }

    /// One fake proxy connection per dial; returns the credentials it saw.
    async fn dial_and_capture(host: &'static str, port: u16) -> (Vec<u8>, Vec<u8>) {
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = proxy.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = proxy.accept().await.unwrap();
            let creds = read_auth(&mut s).await;
            let mut head = [0u8; 5];
            s.read_exact(&mut head).await.unwrap();
            let mut rest = vec![0u8; usize::from(head[4]) + 2];
            s.read_exact(&mut rest).await.unwrap();
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
            creds
        });
        socks5_connect(addr, host, port).await.unwrap();
        server.await.unwrap()
    }

    #[tokio::test]
    async fn socks5_auth_token_isolates_destinations_not_repeats() {
        let (u1, p1) = dial_and_capture("a.onion", 7878).await;
        let (u2, p2) = dial_and_capture("a.onion", 7878).await;
        let (_, p3) = dial_and_capture("b.onion", 7878).await;
        let (_, p4) = dial_and_capture("a.onion", 7879).await;
        assert_eq!(u1, b"aether");
        assert_eq!(
            (&u1, &p1),
            (&u2, &p2),
            "same destination, same circuit token"
        );
        assert!(p1 != p3 && p1 != p4 && p3 != p4, "each destination differs");
        assert_eq!(p1.len(), 32);
        // Matches the documented formula, including the per-process salt.
        let mut h = Sha256::new();
        h.update(b"AETHER_SOCKS_ISOLATION_V1");
        h.update(ISOLATION_SALT.get().unwrap());
        h.update(b"a.onion:7878");
        assert_eq!(p1, hex::encode(&h.finalize()[..16]).into_bytes());
    }

    #[tokio::test]
    async fn socks5_fails_closed_when_proxy_refuses_password_auth() {
        for chosen in [0u8, 0xFF] {
            let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = proxy.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut s, _) = proxy.accept().await.unwrap();
                let mut greet = [0u8; 3];
                s.read_exact(&mut greet).await.unwrap();
                s.write_all(&[5, chosen]).await.unwrap();
                // Nothing further (no CONNECT) may arrive.
                let mut rest = Vec::new();
                s.read_to_end(&mut rest).await.unwrap();
                rest
            });
            let e = socks5_connect(addr, "a.onion", 1).await.unwrap_err();
            assert!(e.to_string().contains("username/password"), "{e}");
            assert!(server.await.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn socks5_handshake_sends_domain_name_and_port() {
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = proxy.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = proxy.accept().await.unwrap();
            read_auth(&mut s).await;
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
