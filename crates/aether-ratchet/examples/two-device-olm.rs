use aether_core::Identity;
use aether_ratchet::RatchetStore;
use anyhow::Result;

fn main() -> Result<()> {
    let alice_identity = Identity::generate();
    let bob_identity = Identity::generate();
    let alice_dir = {
        use std::os::unix::fs::PermissionsExt;
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?
    };
    let bob_dir = {
        use std::os::unix::fs::PermissionsExt;
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?
    };

    let mut alice = RatchetStore::open(alice_dir.path(), &alice_identity)?;
    let mut bob = RatchetStore::open(bob_dir.path(), &bob_identity)?;
    alice.init_account(&alice_identity)?;
    bob.init_account(&bob_identity)?;
    let alice_bundle = alice.create_prekey_bundle(&alice_identity, 1_000)?;
    let bob_bundle = bob.create_prekey_bundle(&bob_identity, 1_000)?;
    let packet = alice.queue_outgoing(
        &alice_identity,
        &bob_identity.contact_card()?,
        &bob_bundle,
        "Hello with an Olm ratchet",
        2_000,
    )?;
    let (body, fresh) = bob.accept_incoming(
        &bob_identity,
        &alice_identity.contact_card()?,
        &alice_bundle,
        &packet,
        2_000,
    )?;
    assert!(fresh);
    println!("Bob decrypted the ratcheted message: {body}");
    let (_, fresh_again) = bob.accept_incoming(
        &bob_identity,
        &alice_identity.contact_card()?,
        &alice_bundle,
        &packet,
        2_001,
    )?;
    assert!(!fresh_again);
    println!("Retransmission deduplicated; nothing was stored centrally.");
    println!("This is an isolated integration example, NOT the main CLI transport.");
    Ok(())
}
