//! A v2 ratchet message is delivered through a fake SOCKS5 proxy to a `.onion`
//! style name. Own test binary: the proxy setting is process-global.
use aether_peer::{prepare_ratchet_prekeys, receive_connection, send_ratchet_direct, Profile};
use aether_ratchet::RatchetStore;
use aether_transport::proxy;
use anyhow::Result;
use std::sync::{Arc, Mutex};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

fn tempdir() -> std::io::Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
}

type Tokens = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// Minimal SOCKS5 server (RFC 1929 only, like Tor with isolation): records each requested hostname and forwards
/// every connection to `target`, whatever name was asked for.
async fn fake_socks5(
    listener: TcpListener,
    target: String,
    seen: Arc<Mutex<Vec<String>>>,
    tokens: Tokens,
) {
    loop {
        let (mut client, _) = listener.accept().await.unwrap();
        let (target, seen, tokens) = (target.clone(), seen.clone(), tokens.clone());
        tokio::spawn(async move {
            let mut greet = [0u8; 3];
            client.read_exact(&mut greet).await?;
            assert_eq!(greet, [5, 1, 2], "RFC 1929 method only");
            client.write_all(&[5, 2]).await?;
            let mut auth = [0u8; 2];
            client.read_exact(&mut auth).await?;
            assert_eq!(auth[0], 1);
            let mut user = vec![0u8; usize::from(auth[1])];
            client.read_exact(&mut user).await?;
            assert_eq!(user, b"aether");
            let plen = client.read_u8().await?;
            let mut pass = vec![0u8; usize::from(plen)];
            client.read_exact(&mut pass).await?;
            client.write_all(&[1, 0]).await?;
            let mut head = [0u8; 5];
            client.read_exact(&mut head).await?;
            assert_eq!(&head[..4], &[5, 1, 0, 3], "CONNECT with domain-name type");
            let mut rest = vec![0u8; usize::from(head[4]) + 2];
            client.read_exact(&mut rest).await?;
            let name = String::from_utf8(rest[..rest.len() - 2].to_vec()).unwrap();
            seen.lock().unwrap().push(name.clone());
            tokens.lock().unwrap().push((name, pass));
            let mut upstream = TcpStream::connect(&target).await?;
            client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
            Ok::<_, std::io::Error>(())
        });
    }
}

#[tokio::test]
async fn v2_message_with_signed_receipt_is_delivered_through_socks5_proxy() -> Result<()> {
    let (alice_dir, bob_dir) = (tempdir()?, tempdir()?);
    let alice = Profile::init(alice_dir.path(), "tor alice passphrase")?;
    let bob = Profile::init(bob_dir.path(), "tor bob passphrase")?;
    let (alice_card, bob_card) = (alice.card()?, bob.card()?);
    alice.add_verified_contact(&bob_card, &bob_card.id)?;
    bob.add_verified_contact(&alice_card, &alice_card.id)?;

    let bob_listener = TcpListener::bind("127.0.0.1:0").await?;
    let bob_addr = bob_listener.local_addr()?.to_string();
    let bob_worker = bob.clone();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (tcp, _) = bob_listener.accept().await?;
            receive_connection(tcp, &bob_worker).await?;
        }
        Ok::<(), anyhow::Error>(())
    });

    let socks = TcpListener::bind("127.0.0.1:0").await?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    proxy::set_tor_proxy(socks.local_addr()?)?;
    let tokens = Arc::new(Mutex::new(Vec::new()));
    tokio::spawn(fake_socks5(
        socks,
        bob_addr.clone(),
        seen.clone(),
        tokens.clone(),
    ));

    // The .onion name is only ever given to the proxy, never resolved locally.
    let onion = "bobhiddenserviceexample.onion:7878";
    assert!(proxy::check_tcp_route(onion).is_ok());
    prepare_ratchet_prekeys(&alice, &bob_card, Some(onion)).await?;
    let packet = RatchetStore::open(alice.dir(), alice.identity())?.queue_with_cached_prekey(
        alice.identity(),
        &bob_card,
        "through the proxy",
        aether_peer::unix_time_ms()?,
    )?;
    let own =
        RatchetStore::open(alice.dir(), alice.identity())?.cached_signed_prekey(&alice_card)?;
    let receipt = send_ratchet_direct(onion, alice.identity(), &packet, &own, &bob_card).await?;
    RatchetStore::open(alice.dir(), alice.identity())?.accept_delivery_receipt(
        &packet.message_id,
        &bob_card,
        &receipt,
    )?;
    let _ = server.await?;
    assert_eq!(
        RatchetStore::open(alice.dir(), alice.identity())?.counts()?,
        (0, 1, 0)
    );
    assert_eq!(
        RatchetStore::open(bob.dir(), bob.identity())?.inbox_count()?,
        1
    );
    assert!(seen
        .lock()
        .unwrap()
        .iter()
        .all(|n| n == onion.split(':').next().unwrap()));
    assert_eq!(
        seen.lock().unwrap().len(),
        2,
        "prekey fetch + message both proxied"
    );

    // Both dials went to one destination: one isolation token, 16 bytes hex.
    {
        let t = tokens.lock().unwrap();
        assert!(t.len() == 2 && t[0] == t[1] && t[0].1.len() == 32);
    }

    // A stored hostname tcp route (no override) is dialled through the proxy:
    // the route table accepts host:port and prekey bootstrap reads it from there.
    // Carol has no cached prekey, so alice must dial; the fake proxy forwards to
    // bob, so the handshake fails - only the requested name matters here.
    let carol_dir = tempdir()?;
    let carol_card = Profile::init(carol_dir.path(), "tor carol passphrase")?.card()?;
    alice.add_verified_contact(&carol_card, &carol_card.id)?;
    let stored = "storedhiddenservice.onion:7878";
    proxy::check_tcp_route(stored)?;
    alice
        .store()?
        .upsert_route(&carol_card.id, "onion", "tcp", stored, 10)?;
    let before = seen.lock().unwrap().len();
    let _ = prepare_ratchet_prekeys(&alice, &carol_card, None).await;
    assert!(seen.lock().unwrap()[before..]
        .iter()
        .any(|n| n == "storedhiddenservice.onion"));

    // With a proxy configured there is no direct path: even a loopback address
    // is dialled through the proxy (the recorded count grows) - never directly.
    let n = seen.lock().unwrap().len();
    let _ = connect_numeric(&bob_addr).await;
    assert_eq!(seen.lock().unwrap().len(), n + 1);
    // A different destination never shares the first destination's token.
    {
        let t = tokens.lock().unwrap();
        assert_ne!(t[0].1, t.last().unwrap().1);
    }
    assert!(
        aether_transport::send_udp("127.0.0.1:9", &packet_env(&bob_card)?, &bob_card)
            .await
            .unwrap_err()
            .to_string()
            .contains("SOCKS5")
    );
    Ok(())
}

async fn connect_numeric(addr: &str) -> Result<TcpStream> {
    proxy::connect(addr, std::time::Duration::from_millis(300)).await
}

fn packet_env(to: &aether_core::ContactCard) -> Result<aether_core::Envelope> {
    let sender = aether_core::Identity::generate();
    aether_core::encrypt_message(&sender, to, "x")
}
