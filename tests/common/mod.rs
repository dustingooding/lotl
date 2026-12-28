//! Peers that talk to each other over Nostr, without a relay
#![cfg(feature = "nostr")]
// Every test crate compiles this module, and none uses all of it
#![allow(dead_code)]

use libsignal_protocol::{
    GenericSignedPreKey, KyberPreKeyRecord, KyberPreKeyStore, SignedPreKeyRecord,
    SignedPreKeyStore, Timestamp as KeyTimestamp,
};
use lotl::storage_trait::SignalStorageContainer;
use lotl::{Config, Lotl, NostrConfig, NostrDecryptResult, NostrUnwrapResult};
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

pub type TestResult = Result<(), Box<dyn std::error::Error>>;

pub struct Peer {
    pub lotl: Lotl,
    pub nostr: NostrConfig,
    pub pubkey: String,
    _temp_dir: TempDir,
}

impl Peer {
    pub async fn new() -> Self {
        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("test.db").to_str().unwrap().to_string();
        let lotl = Lotl::new(Config { db_path, ..Default::default() }).await.unwrap();
        let nostr = NostrConfig::default();
        let pubkey = lotl.derive_nostr_keypair(&nostr).unwrap().public_key.to_hex();
        Self { lotl, nostr, pubkey, _temp_dir: temp_dir }
    }

    /// Closes the database and opens it again, as an app does when it restarts
    pub async fn restart(&mut self) {
        self.lotl = Lotl::new(self.lotl.config().clone()).await.unwrap();
    }

    pub fn execute(&self, sql: &str) {
        self.lotl.connection().lock().unwrap().execute_batch(sql).unwrap();
    }

    pub async fn bundle(&mut self) -> Vec<u8> {
        self.lotl.generate_nostr_bundle(&self.nostr).await.unwrap().bytes
    }

    pub async fn connect_to(&mut self, peer: &mut Peer) -> String {
        let bundle = peer.bundle().await;
        self.lotl.process_nostr_bundle(&bundle, None, &self.nostr).await.unwrap()
    }

    pub async fn wrap(&mut self, fingerprint: &str, plaintext: &[u8]) -> String {
        self.lotl.wrap_for_nostr(fingerprint, plaintext, &self.nostr).await.unwrap()
    }

    pub async fn unwrap(&mut self, event_json: &str) -> lotl::error::Result<NostrUnwrapResult> {
        self.lotl.unwrap_from_nostr(event_json, &self.nostr).await
    }

    pub async fn receive(&mut self, event_json: &str) -> NostrDecryptResult {
        match self.unwrap(event_json).await.unwrap() {
            NostrUnwrapResult::Message(message) => message,
            _ => panic!("expected a message"),
        }
    }
}

/// Completes a round trip, so that later messages from `alice` no longer open a session
pub async fn establish_session(alice: &mut Peer, bob: &mut Peer) -> String {
    let bob_fingerprint = alice.connect_to(bob).await;
    let opening = alice.wrap(&bob_fingerprint, b"hello").await;
    let alice_fingerprint = bob.receive(&opening).await.fingerprint;
    let reply = bob.wrap(&alice_fingerprint, b"hi").await;
    alice.receive(&reply).await;
    bob_fingerprint
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

/// Backdates the prekeys that a new `peer` starts with
pub async fn age_first_prekeys(peer: &mut Peer, days: u64) -> TestResult {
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
