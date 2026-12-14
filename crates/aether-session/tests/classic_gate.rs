//! The classical Noise IK path is opt-in. Own test binary: the switch is
//! process-global, so this single test flips it sequentially.
use aether_core::{protocol::codec, Identity};
use aether_session::{set_allow_classic_transport, EncryptedSession};
use futures_util::StreamExt;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::Framed;

#[tokio::test]
async fn classical_handshake_needs_the_opt_in_on_both_sides() {
    let (alice, bob) = (Identity::generate(), Identity::generate());
    let alice_classic = alice.contact_card_classic(&[]).unwrap();
    let bob_classic = bob.contact_card_classic(&[]).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Switch off: the initiator refuses before any byte is sent.
    set_allow_classic_transport(false);
    let tcp = TcpStream::connect(addr).await.unwrap();
    let err = EncryptedSession::initiate(tcp, &alice, &bob_classic)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.contains("--allow-classic-transport") && err.contains("v3"),
        "{err}"
    );

    // Switch off: the responder refuses a classical-length first frame.
    let err = EncryptedSession::respond_to_first(
        Framed::new(TcpStream::connect(addr).await.unwrap(), codec()),
        &[0x55; 96],
        &bob,
        std::slice::from_ref(&alice_classic),
    )
    .await
    .err()
    .unwrap()
    .to_string();
    assert!(
        err.contains("--allow-classic-transport") && err.contains("v3"),
        "{err}"
    );

    // Switch on: a classical session completes.
    set_allow_classic_transport(true);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let bob_pins = [alice_classic];
    let responder = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut frames = Framed::new(tcp, codec());
        let first = frames.next().await.unwrap().unwrap();
        EncryptedSession::respond_to_first(frames, &first, &bob, &bob_pins)
            .await
            .map(|_| ())
    });
    let tcp = TcpStream::connect(addr).await.unwrap();
    EncryptedSession::initiate(tcp, &alice, &bob_classic)
        .await
        .unwrap();
    responder.await.unwrap().unwrap();
}
