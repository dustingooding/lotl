//! Tests for Signal Protocol sessions carried over Nostr
#![cfg(feature = "nostr")]

use lotl::{Config, Lotl, NostrConfig};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Peer {
    lotl: Lotl,
    nostr: NostrConfig,
    pubkey: String,
    _temp_dir: TempDir,
}

impl Peer {
    async fn new() -> Self {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("test.db").to_str().unwrap().to_string();
        let lotl = Lotl::new(Config { db_path, ..Default::default() }).await.unwrap();
        let nostr = NostrConfig::default();
        let pubkey = lotl.derive_nostr_keypair(&nostr).unwrap().public_key.to_hex();
        Self { lotl, nostr, pubkey, _temp_dir: temp_dir }
    }

    async fn bundle(&mut self) -> Vec<u8> {
        self.lotl.generate_nostr_bundle(&self.nostr).await.unwrap().bytes
    }

    async fn connect_to(&mut self, peer: &mut Peer) -> String {
        let bundle = peer.bundle().await;
        self.lotl.process_nostr_bundle(&bundle, None, &self.nostr).await.unwrap()
    }

    async fn encrypt(&mut self, fingerprint: &str, plaintext: &[u8]) -> Vec<u8> {
        self.lotl.encrypt_for_nostr(fingerprint, plaintext, &self.nostr).await.unwrap()
    }

    async fn decrypt(
        &mut self,
        author: &str,
        payload: &[u8],
    ) -> lotl::error::Result<lotl::NostrDecryptResult> {
        self.lotl.decrypt_from_nostr(author, payload, &self.nostr).await
    }
}

#[tokio::test]
async fn processing_a_bundle_records_the_owners_nostr_key() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);

    let fingerprint = alice.connect_to(&mut bob).await;

    assert_eq!(fingerprint, bob.lotl.get_fingerprint()?);
    assert_eq!(alice.lotl.get_peer_nostr_pubkey(&fingerprint)?, Some(bob.pubkey));
    Ok(())
}

#[tokio::test]
async fn strangers_can_hold_a_conversation() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;

    let opening = alice.encrypt(&bob_fingerprint, b"hello").await;
    let received = bob.decrypt(&alice.pubkey, &opening).await?;
    assert_eq!(received.plaintext, b"hello");
    assert!(received.is_new_contact);
    assert!(received.pre_key_consumed);
    assert_eq!(received.fingerprint, alice.lotl.get_fingerprint()?);

    let reply = bob.encrypt(&received.fingerprint, b"hi").await;
    let received = alice.decrypt(&bob.pubkey, &reply).await?;
    assert_eq!(received.plaintext, b"hi");
    assert!(!received.is_new_contact);

    let followup = alice.encrypt(&bob_fingerprint, b"how are you?").await;
    let received = bob.decrypt(&alice.pubkey, &followup).await?;
    assert_eq!(received.plaintext, b"how are you?");
    assert!(!received.pre_key_consumed);
    Ok(())
}

#[tokio::test]
async fn message_republished_by_another_author_is_rejected() -> TestResult {
    let (mut alice, mut bob, mallory) = (Peer::new().await, Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let opening = alice.encrypt(&bob_fingerprint, b"hello").await;

    assert!(bob.decrypt(&mallory.pubkey, &opening).await.is_err());

    assert!(bob.lotl.list_contacts()?.is_empty());
    assert_eq!(bob.decrypt(&alice.pubkey, &opening).await?.plaintext, b"hello");
    Ok(())
}

#[tokio::test]
async fn undecryptable_message_does_not_create_a_contact() -> TestResult {
    let (mut alice, mut bob, mut carol) = (Peer::new().await, Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let for_bob = alice.encrypt(&bob_fingerprint, b"hello").await;

    assert!(carol.decrypt(&alice.pubkey, &for_bob).await.is_err());

    assert!(carol.lotl.list_contacts()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn bundle_without_a_binding_is_rejected() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let unbound = bob.lotl.generate_prekey_bundle().await?;

    let result = alice.lotl.process_nostr_bundle(&unbound, None, &alice.nostr).await;

    assert!(result.is_err());
    assert!(alice.lotl.list_contacts()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn malformed_payloads_are_rejected() -> TestResult {
    let mut alice = Peer::new().await;

    for payload in [&b""[..], &[1], &[2, 0, 0], &[1, 255, 255, 255]] {
        assert!(alice.decrypt("author", payload).await.is_err());
        assert!(alice.lotl.fingerprint_from_nostr_bundle(payload, &alice.nostr).is_err());
    }
    Ok(())
}
