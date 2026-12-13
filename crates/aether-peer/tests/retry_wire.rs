//! Two delivery attempts of the same queued v2 packet must not be linkable by
//! identical bytes on the wire. Each attempt opens a fresh Noise IK session
//! (fresh ephemeral keys, new transport keys), so even though the stored packet
//! bytes are identical the whole attempt is re-encrypted from the handshake up.
use aether_peer::{prepare_ratchet_prekeys, receive_connection, send_ratchet_direct, Profile};
use aether_ratchet::RatchetStore;
use anyhow::Result;
use std::sync::{Arc, Mutex};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
};

fn tempdir() -> std::io::Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
}

/// Forward each connection to `target`, recording client->server bytes per connection.
async fn recording_forwarder(listener: TcpListener, target: String, log: Arc<Mutex<Vec<Vec<u8>>>>) {
    loop {
        let (client, _) = listener.accept().await.unwrap();
        let (target, log) = (target.clone(), log.clone());
        tokio::spawn(async move {
            let upstream = TcpStream::connect(&target).await?;
            let idx = {
                let mut l = log.lock().unwrap();
                l.push(Vec::new());
                l.len() - 1
            };
            let (mut cr, mut cw) = client.into_split();
            let (mut ur, mut uw) = upstream.into_split();
            let up = async {
                let mut buf = [0u8; 4096];
                loop {
                    let n = cr.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    log.lock().unwrap()[idx].extend_from_slice(&buf[..n]);
                    tokio::io::AsyncWriteExt::write_all(&mut uw, &buf[..n]).await?;
                }
                tokio::io::AsyncWriteExt::shutdown(&mut uw).await?;
                Ok::<_, std::io::Error>(())
            };
            let down = tokio::io::copy(&mut ur, &mut cw);
            let _ = tokio::join!(up, down);
            Ok::<_, std::io::Error>(())
        });
    }
}

#[tokio::test]
async fn retries_of_the_same_queued_packet_share_no_wire_bytes() -> Result<()> {
    let (alice_dir, bob_dir) = (tempdir()?, tempdir()?);
    let alice = Profile::init(alice_dir.path(), "wire alice passphrase")?;
    let bob = Profile::init(bob_dir.path(), "wire bob passphrase")?;
    let (alice_card, bob_card) = (alice.card()?, bob.card()?);
    alice.add_verified_contact(&bob_card, &bob_card.id)?;
    bob.add_verified_contact(&alice_card, &alice_card.id)?;

    let bob_listener = TcpListener::bind("127.0.0.1:0").await?;
    let bob_addr = bob_listener.local_addr()?.to_string();
    let bob_worker = bob.clone();
    tokio::spawn(async move {
        // prekey fetch + two delivery attempts
        for _ in 0..3 {
            let (tcp, _) = bob_listener.accept().await?;
            let _ = receive_connection(tcp, &bob_worker).await;
        }
        Ok::<(), anyhow::Error>(())
    });
    let fwd = TcpListener::bind("127.0.0.1:0").await?;
    let route = fwd.local_addr()?.to_string();
    let log = Arc::new(Mutex::new(Vec::new()));
    tokio::spawn(recording_forwarder(fwd, bob_addr, log.clone()));

    prepare_ratchet_prekeys(&alice, &bob_card, Some(&route)).await?;
    let packet = RatchetStore::open(alice.dir(), alice.identity())?.queue_with_cached_prekey(
        alice.identity(),
        &bob_card,
        "same queued packet",
        aether_peer::unix_time_ms()?,
    )?;
    let own =
        RatchetStore::open(alice.dir(), alice.identity())?.cached_signed_prekey(&alice_card)?;
    let before = log.lock().unwrap().len();
    for _ in 0..2 {
        send_ratchet_direct(&route, alice.identity(), &packet, &own, &bob_card).await?;
    }
    let attempts: Vec<Vec<u8>> = log.lock().unwrap()[before..].to_vec();
    assert_eq!(attempts.len(), 2);
    let (a, b) = (&attempts[0], &attempts[1]);
    assert!(a.len() > 64 && b.len() > 64);
    assert_ne!(a, b);
    // No 32-byte window of one attempt appears in the other.
    for w in a.windows(32) {
        assert!(!b.windows(32).any(|x| x == w), "shared wire bytes");
    }
    Ok(())
}
