//! Tests for Signal Protocol sessions carried over Nostr
#![cfg(feature = "nostr")]

use base64::{engine::general_purpose::STANDARD, Engine};
use hkdf::{
    hmac::{Hmac, Mac},
    Hkdf,
};
use libsignal_protocol::{
    GenericSignedPreKey, KyberPreKeyRecord, KyberPreKeyStore, SignedPreKeyRecord,
    SignedPreKeyStore, Timestamp as KeyTimestamp,
};
use lotl::storage_trait::SignalStorageContainer;
use lotl::{Config, Lotl, NostrConfig, NostrDecryptResult, NostrUnwrapResult};
use nostr::{nips::nip44, Event, EventBuilder, JsonUtil, Keys, Kind, PublicKey, Tag, Timestamp};
use sha2::Sha256;
use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};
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

    async fn wrap(&mut self, fingerprint: &str, plaintext: &[u8]) -> String {
        self.lotl.wrap_for_nostr(fingerprint, plaintext, &self.nostr).await.unwrap()
    }

    async fn unwrap(&mut self, event_json: &str) -> lotl::error::Result<NostrUnwrapResult> {
        self.lotl.unwrap_from_nostr(event_json, &self.nostr).await
    }

    async fn receive(&mut self, event_json: &str) -> NostrDecryptResult {
        match self.unwrap(event_json).await.unwrap() {
            NostrUnwrapResult::Message(message) => message,
            _ => panic!("expected a message"),
        }
    }
}

/// Completes a round trip, so that later messages from `alice` no longer open a session
async fn establish_session(alice: &mut Peer, bob: &mut Peer) -> String {
    let bob_fingerprint = alice.connect_to(bob).await;
    let opening = alice.wrap(&bob_fingerprint, b"hello").await;
    let alice_fingerprint = bob.receive(&opening).await.fingerprint;
    let reply = bob.wrap(&alice_fingerprint, b"hi").await;
    alice.receive(&reply).await;
    bob_fingerprint
}

fn gift_wrap(recipient: &str, content: &[u8]) -> String {
    let keys = Keys::generate();
    let recipient = PublicKey::from_hex(recipient).unwrap();
    let content =
        nip44::encrypt(keys.secret_key(), &recipient, content, nip44::Version::V2).unwrap();
    signed_gift_wrap(&keys, recipient, content)
}

fn signed_gift_wrap(keys: &Keys, recipient: PublicKey, content: String) -> String {
    EventBuilder::new(Kind::GiftWrap, content, [Tag::public_key(recipient)])
        .to_event(keys)
        .unwrap()
        .as_json()
}

/// NIP-44 payload with a valid MAC but no room for the mandatory length prefix
fn authenticated_empty_nip44(keys: &Keys, recipient: &PublicKey) -> String {
    let conversation_key = nip44::v2::ConversationKey::derive(keys.secret_key(), recipient);
    let nonce = [7u8; 32];
    let mut message_keys = [0u8; 76];
    Hkdf::<Sha256>::from_prk(conversation_key.as_bytes())
        .unwrap()
        .expand(&nonce, &mut message_keys)
        .unwrap();
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&message_keys[44..]).unwrap();
    mac.update(&nonce);

    STANDARD.encode([&[2u8][..], &nonce, &mac.finalize().into_bytes()].concat())
}

/// Backdates the prekeys that a new `peer` starts with
async fn age_first_prekeys(peer: &mut Peer, days: u64) -> TestResult {
    let created = KeyTimestamp::from_epoch_millis(now_ms() - days * 24 * 60 * 60 * 1000);
    let storage = peer.lotl.storage_mut().unwrap();

    let signed = storage.signed_pre_key_store().get_signed_pre_key(1.into()).await?;
    let aged =
        SignedPreKeyRecord::new(1.into(), created, &signed.key_pair()?, &signed.signature()?);
    storage.signed_pre_key_store().save_signed_pre_key(1.into(), &aged).await?;

    let kyber = storage.kyber_pre_key_store().get_kyber_pre_key(1.into()).await?;
    let aged = KyberPreKeyRecord::new(1.into(), created, &kyber.key_pair()?, &kyber.signature()?);
    storage.kyber_pre_key_store().save_kyber_pre_key(1.into(), &aged).await?;
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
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

    let opening = alice.wrap(&bob_fingerprint, b"hello").await;
    let received = bob.receive(&opening).await;
    assert_eq!(received.plaintext, b"hello");
    assert!(received.is_new_contact);
    assert!(!received.pre_key_consumed);
    assert_eq!(received.fingerprint, alice.lotl.get_fingerprint()?);
    assert_eq!(bob.lotl.get_peer_nostr_pubkey(&received.fingerprint)?, Some(alice.pubkey.clone()));

    let reply = bob.wrap(&received.fingerprint, b"hi").await;
    let received = alice.receive(&reply).await;
    assert_eq!(received.plaintext, b"hi");
    assert_eq!(received.fingerprint, bob_fingerprint);
    assert!(!received.is_new_contact);

    let followup = alice.wrap(&bob_fingerprint, b"how are you?").await;
    let received = bob.receive(&followup).await;
    assert_eq!(received.plaintext, b"how are you?");
    assert!(!received.pre_key_consumed);
    Ok(())
}

#[tokio::test]
async fn several_people_can_open_sessions_from_one_bundle() -> TestResult {
    for alice_arrives_first in [true, false] {
        let (mut alice, mut bob, mut carol) =
            (Peer::new().await, Peer::new().await, Peer::new().await);
        let bundle = bob.bundle().await;

        let mut inbox = Vec::new();
        for sender in [&mut alice, &mut carol] {
            let bob_fingerprint =
                sender.lotl.process_nostr_bundle(&bundle, None, &sender.nostr).await?;
            let first = sender.wrap(&bob_fingerprint, b"first").await;
            let second = sender.wrap(&bob_fingerprint, b"second").await;
            inbox.push([first, second]);
        }
        if !alice_arrives_first {
            inbox.reverse();
        }

        for [first, second] in &inbox {
            assert_eq!(bob.receive(first).await.plaintext, b"first");
            assert_eq!(bob.receive(second).await.plaintext, b"second");
        }

        for sender in [&mut alice, &mut carol] {
            let reply = bob.wrap(&sender.lotl.get_fingerprint()?, b"reply").await;
            assert_eq!(sender.receive(&reply).await.plaintext, b"reply");
        }
    }
    Ok(())
}

#[tokio::test]
async fn messages_waiting_during_a_long_absence_survive_key_rotation() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    age_first_prekeys(&mut bob, 20).await?;
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let event = alice.wrap(&bob_fingerprint, b"hello").await;

    let maintenance = bob.lotl.perform_key_maintenance().await?;

    assert!(maintenance.signed_pre_key_rotated && maintenance.kyber_pre_key_rotated);
    assert_eq!(bob.receive(&event).await.plaintext, b"hello");
    Ok(())
}

#[tokio::test]
async fn deleting_a_session_does_not_let_its_opening_message_replay() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let event = alice.wrap(&bob_fingerprint, b"hello").await;
    let alice_fingerprint = bob.receive(&event).await.fingerprint;

    bob.lotl.delete_session(alice_fingerprint).await?;

    assert!(matches!(bob.unwrap(&event).await?, NostrUnwrapResult::AlreadyProcessed));
    Ok(())
}

#[tokio::test]
async fn event_reveals_only_the_recipient() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let mut authors = HashSet::new();

    for _ in 0..3 {
        let json = alice.wrap(&bob_fingerprint, b"hello").await;
        let event = Event::from_json(&json)?;
        event.verify()?;

        assert!(!json.contains(&alice.pubkey));
        assert_eq!(event.kind, Kind::GiftWrap);
        assert_eq!(event.tags.len(), 1);
        assert_eq!(event.tags[0].as_slice(), ["p", bob.pubkey.as_str()]);
        assert!(authors.insert(event.pubkey), "throwaway key was reused");
    }
    Ok(())
}

#[tokio::test]
async fn recipients_nostr_key_alone_does_not_reveal_the_message() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let plaintext = b"meet at the bridge";
    let event = Event::from_json(alice.wrap(&bob_fingerprint, plaintext).await)?;

    let bob_secret = bob.lotl.derive_nostr_keypair(&bob.nostr)?.secret_key;
    let inside = nip44::decrypt_to_bytes(&bob_secret, &event.pubkey, &event.content)?;

    assert!(!inside.windows(plaintext.len()).any(|window| window == plaintext));
    Ok(())
}

#[tokio::test]
async fn real_send_time_is_visible_only_to_the_recipient() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let mut public_times = HashSet::new();

    for _ in 0..5 {
        let before = now_ms();
        let json = alice.wrap(&bob_fingerprint, b"hello").await;
        let after = now_ms();

        let created_at = Event::from_json(&json)?.created_at.as_u64();
        assert!(created_at <= after / 1000);
        assert!(created_at + lotl::NOSTR_TIMESTAMP_JITTER.as_secs() >= before / 1000);
        public_times.insert(created_at);

        let sent_at_ms = bob.receive(&json).await.sent_at_ms;
        assert!((before..=after).contains(&sent_at_ms));
    }

    assert!(public_times.len() > 1, "public timestamps were not randomized");
    Ok(())
}

#[tokio::test]
async fn redelivered_event_is_reported_as_already_processed() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let event = alice.wrap(&bob_fingerprint, b"hello").await;
    bob.receive(&event).await;

    assert!(matches!(bob.unwrap(&event).await?, NostrUnwrapResult::AlreadyProcessed));
    Ok(())
}

#[tokio::test]
async fn processed_events_are_remembered_after_a_restart() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let event = alice.wrap(&bob_fingerprint, b"hello").await;
    bob.receive(&event).await;

    let config = bob.lotl.config().clone();
    bob.lotl = Lotl::new(config).await?;

    assert!(matches!(bob.unwrap(&event).await?, NostrUnwrapResult::AlreadyProcessed));
    Ok(())
}

#[tokio::test]
async fn event_that_failed_can_be_processed_later() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bob_fingerprint = establish_session(&mut alice, &mut bob).await;
    let event = alice.wrap(&bob_fingerprint, b"are you there?").await;
    bob.lotl.connection().lock().unwrap().execute("DELETE FROM nostr_identities", [])?;
    assert!(bob.unwrap(&event).await.is_err());

    let alice_bundle = alice.bundle().await;
    bob.lotl.add_contact_from_nostr_bundle(&alice_bundle, None, &bob.nostr)?;

    assert_eq!(bob.receive(&event).await.plaintext, b"are you there?");
    Ok(())
}

#[tokio::test]
async fn contact_cannot_claim_to_be_another_contact() -> TestResult {
    let (mut alice, mut bob, mut mallory) =
        (Peer::new().await, Peer::new().await, Peer::new().await);
    establish_session(&mut alice, &mut bob).await;
    let bob_fingerprint = establish_session(&mut mallory, &mut bob).await;
    let event = Event::from_json(mallory.wrap(&bob_fingerprint, b"it's alice").await)?;
    let bob_secret = bob.lotl.derive_nostr_keypair(&bob.nostr)?.secret_key;
    let mut payload = nip44::decrypt_to_bytes(&bob_secret, &event.pubkey, &event.content)?;

    let mallory_key = PublicKey::from_hex(&mallory.pubkey)?.to_bytes();
    let position = payload.windows(32).position(|window| window == mallory_key).unwrap();
    payload[position..position + 32]
        .copy_from_slice(&PublicKey::from_hex(&alice.pubkey)?.to_bytes());

    assert!(bob.unwrap(&gift_wrap(&bob.pubkey.clone(), &payload)).await.is_err());
    Ok(())
}

#[tokio::test]
async fn events_can_arrive_out_of_order() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let first = alice.wrap(&bob_fingerprint, b"first").await;
    let second = alice.wrap(&bob_fingerprint, b"second").await;

    assert_eq!(bob.receive(&second).await.plaintext, b"second");
    assert_eq!(bob.receive(&first).await.plaintext, b"first");
    Ok(())
}

#[tokio::test]
async fn gift_wraps_from_other_protocols_are_not_errors() -> TestResult {
    let mut alice = Peer::new().await;
    let keys = Keys::generate();
    let undecryptable = EventBuilder::new(Kind::GiftWrap, "v2:not-nip44", []).to_event(&keys)?;

    for event in [gift_wrap(&alice.pubkey, br#"{"kind":13}"#), undecryptable.as_json()] {
        assert!(matches!(alice.unwrap(&event).await?, NostrUnwrapResult::NotLotl));
    }
    Ok(())
}

#[tokio::test]
async fn truncated_nip44_with_a_valid_mac_does_not_panic() -> TestResult {
    let mut alice = Peer::new().await;
    let keys = Keys::generate();
    let recipient = PublicKey::from_hex(&alice.pubkey)?;
    let content = authenticated_empty_nip44(&keys, &recipient);

    let event = signed_gift_wrap(&keys, recipient, content);

    assert!(matches!(alice.unwrap(&event).await?, NostrUnwrapResult::NotLotl));
    Ok(())
}

#[tokio::test]
async fn message_for_someone_else_is_not_ours() -> TestResult {
    let (mut alice, mut bob, mut carol) = (Peer::new().await, Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let for_bob = alice.wrap(&bob_fingerprint, b"hello").await;

    assert!(matches!(carol.unwrap(&for_bob).await?, NostrUnwrapResult::NotLotl));

    assert!(carol.lotl.list_contacts()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn tampered_event_is_rejected_and_the_original_still_decrypts() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    let bob_fingerprint = alice.connect_to(&mut bob).await;
    let json = alice.wrap(&bob_fingerprint, b"hello").await;
    let mut tampered = Event::from_json(&json)?;
    tampered.created_at = Timestamp::from(tampered.created_at.as_u64() - 1);

    assert!(bob.unwrap(&tampered.as_json()).await.is_err());

    assert_eq!(bob.receive(&json).await.plaintext, b"hello");
    Ok(())
}

#[tokio::test]
async fn events_of_other_kinds_are_rejected() -> TestResult {
    let mut alice = Peer::new().await;
    let event = EventBuilder::new(Kind::TextNote, "hello", []).to_event(&Keys::generate())?;

    assert!(alice.unwrap(&event.as_json()).await.is_err());
    assert!(alice.unwrap("not json").await.is_err());
    Ok(())
}

#[tokio::test]
async fn wrapping_without_a_known_nostr_key_fails() -> TestResult {
    let (mut alice, mut bob) = (Peer::new().await, Peer::new().await);
    assert!(alice.lotl.wrap_for_nostr("stranger", b"hello", &alice.nostr).await.is_err());

    let bundle = bob.lotl.generate_prekey_bundle().await?;
    let bob_fingerprint = bob.lotl.get_fingerprint()?;
    alice.lotl.process_prekey_bundle(bob_fingerprint.clone(), &bundle).await?;

    assert!(alice.lotl.wrap_for_nostr(&bob_fingerprint, b"hello", &alice.nostr).await.is_err());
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
        let event = gift_wrap(&alice.pubkey, &[&b"lotl"[..], payload].concat());
        assert!(alice.unwrap(&event).await.is_err());
        assert!(alice.lotl.fingerprint_from_nostr_bundle(payload, &alice.nostr).is_err());
    }
    Ok(())
}
