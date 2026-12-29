//! Signal Protocol sessions between peers that communicate over Nostr

use crate::contact_manager::generate_fingerprint;
use crate::error::{LotlError, Result};
use crate::integrations::nostr::{
    envelope,
    identity::{self, NostrIdentityBinding},
    savepoint::Savepoint,
    storage,
    types::{
        NostrBundleInfo, NostrConfig, NostrDecryptResult, NostrKeys, NostrReceiveResult,
        NostrUnwrapResult,
    },
    wire::{self, NostrBundle, NostrContent, NostrMessage, NostrSender},
};
use crate::message_history;
use crate::Lotl;
use libsignal_protocol::{IdentityKey, IdentityKeyPair, PreKeySignalMessage, SignalProtocolError};
use nostr::{JsonUtil, PublicKey};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

impl Lotl {
    /// Derives the local Nostr keypair from the Signal private identity key
    pub fn derive_nostr_keypair(&self, config: &NostrConfig) -> Result<NostrKeys> {
        identity::derive_nostr_keypair(self.local_identity()?.private_key(), config)
    }

    /// Gets a peer's proven Nostr public key (hex) by fingerprint
    pub fn get_peer_nostr_pubkey(&self, fingerprint: &str) -> Result<Option<String>> {
        let conn = self.connection();
        let conn = conn.lock().unwrap();
        storage::get_nostr_pubkey(&conn, fingerprint)
    }

    /// Generates a prekey bundle that also proves ownership of the local Nostr key
    ///
    /// Any number of people can open a session from it. See
    /// [`generate_shared_prekey_bundle`](Self::generate_shared_prekey_bundle) for the security
    /// trade-off and for when to publish a new one.
    pub async fn generate_nostr_bundle(&mut self, config: &NostrConfig) -> Result<NostrBundleInfo> {
        let binding = NostrIdentityBinding::create(&self.local_identity()?, config)?;
        let (prekey_bundle, signed_pre_key_id, kyber_pre_key_id) =
            self.generate_shared_prekey_bundle().await?;
        let bytes = wire::encode(&NostrBundle { binding, prekey_bundle })?;

        Ok(NostrBundleInfo { bytes, signed_pre_key_id, kyber_pre_key_id })
    }

    /// Verifies a bundle and returns the fingerprint of the identity that published it
    ///
    /// # Errors
    /// Returns an error if the bundle does not prove ownership of its Nostr key
    pub fn fingerprint_from_nostr_bundle(
        &self,
        bundle: &[u8],
        config: &NostrConfig,
    ) -> Result<String> {
        let bundle = VerifiedBundle::decode(bundle, config)?;
        Ok(self.fingerprint_of(&bundle.identity_key))
    }

    /// Verifies a bundle and records its owner as a contact, without opening a session
    ///
    /// # Returns
    /// The contact's fingerprint
    pub fn add_contact_from_nostr_bundle(
        &self,
        bundle: &[u8],
        alias: Option<String>,
        config: &NostrConfig,
    ) -> Result<String> {
        let bundle = VerifiedBundle::decode(bundle, config)?;
        self.store_proven_contact(&bundle.identity_key, &bundle.nostr_public_key, alias, config)
    }

    /// Verifies a bundle, records its owner as a contact, and opens a session with them
    ///
    /// # Returns
    /// The contact's fingerprint, which addresses the new session
    pub async fn process_nostr_bundle(
        &mut self,
        bundle: &[u8],
        alias: Option<String>,
        config: &NostrConfig,
    ) -> Result<String> {
        let bundle = VerifiedBundle::decode(bundle, config)?;
        let fingerprint = self.fingerprint_of(&bundle.identity_key);

        self.process_prekey_bundle(fingerprint, &bundle.prekey_bundle).await?;
        self.store_proven_contact(&bundle.identity_key, &bundle.nostr_public_key, alias, config)
    }

    /// Encrypts a message and wraps it in an event that hides who sent it
    ///
    /// Relays see only the recipient, a throwaway author key, and a timestamp moved up to
    /// 46 hours into the past.
    ///
    /// The event is lost if no relay accepts it. To keep the message until then, use
    /// [`queue_nostr_message`](Self::queue_nostr_message).
    ///
    /// The envelope is not forward secret: a leaked recipient Nostr key reveals who sent past
    /// messages. It does not reveal their contents, which the Signal session protects.
    ///
    /// # Returns
    /// Event JSON, ready to publish
    ///
    /// # Errors
    /// Returns an error if the contact's Nostr key is unknown, if there is no session with them,
    /// or if the message is too long for NIP-44 (about 64 KB)
    pub async fn wrap_for_nostr(
        &mut self,
        fingerprint: &str,
        plaintext: &[u8],
        config: &NostrConfig,
    ) -> Result<String> {
        let recipient = self.recipient_nostr_key(fingerprint)?;
        let payload = self.encrypt_for_nostr(fingerprint, plaintext, config).await?;
        Ok(envelope::seal(&payload, recipient)?.as_json())
    }

    /// Unwraps a gift-wrap event and stores its message as unread in the message history
    ///
    /// An event can be decrypted only once. Everything therefore happens together or not at all:
    /// after an error or a crash, the event counts as not received, and can be received again when
    /// a relay delivers it again.
    ///
    /// The message stays in the [`message_history`] until the app deletes it. Apps that do not keep
    /// a history can find messages they have not handled yet with
    /// [`get_received_messages`](message_history::get_received_messages).
    ///
    /// May be called inside a transaction that the app has started on [`connection`](Self::connection).
    /// Other threads must not use that connection meanwhile, because an error would undo their
    /// changes too.
    ///
    /// # Errors
    /// Returns an error for the same reasons as [`unwrap_from_nostr`](Self::unwrap_from_nostr), or
    /// if the message cannot be stored
    pub async fn receive_from_nostr(
        &mut self,
        event_json: &str,
        config: &NostrConfig,
    ) -> Result<NostrReceiveResult> {
        let savepoint = Savepoint::begin(self.connection())?;
        let message = match self.unwrap_from_nostr(event_json, config).await? {
            NostrUnwrapResult::Message(message) => message,
            NostrUnwrapResult::AlreadyProcessed => return Ok(NostrReceiveResult::AlreadyProcessed),
            NostrUnwrapResult::NotLotl => return Ok(NostrReceiveResult::NotLotl),
        };
        let history_id = self.store_in_history(&message)?;
        savepoint.commit()?;
        Ok(NostrReceiveResult::Message { history_id, message })
    }

    /// Unwraps a gift-wrap event and decrypts the message inside, without storing it
    ///
    /// The event counts as processed afterwards, so the message is lost if the app stops before it
    /// has handled it. [`receive_from_nostr`](Self::receive_from_nostr) avoids that.
    ///
    /// The sender is recorded as a contact only after their message decrypts successfully.
    /// Gift wraps that hold something other than a lotl message for us are not errors, because
    /// other protocols use the same event kind.
    ///
    /// # Errors
    /// Returns an error if the event is not an authentic gift wrap, if the sender is unknown or
    /// not who they claim to be, or if decryption fails. A failed event may be tried again.
    pub async fn unwrap_from_nostr(
        &mut self,
        event_json: &str,
        config: &NostrConfig,
    ) -> Result<NostrUnwrapResult> {
        let event = envelope::parse(event_json)?;
        if self.is_processed(&event.id.to_hex())? {
            return Ok(NostrUnwrapResult::AlreadyProcessed);
        }

        let nostr_keys = self.derive_nostr_keypair(config)?;
        let Some(payload) = envelope::open(&event, &nostr_keys.secret_key) else {
            return Ok(NostrUnwrapResult::NotLotl);
        };

        // The sender may put the same message into a new event, which has another ID
        let payload_hash = hex::encode(Sha256::digest(&payload));
        if self.is_processed(&payload_hash)? {
            return Ok(NostrUnwrapResult::AlreadyProcessed);
        }

        let savepoint = Savepoint::begin(self.connection())?;
        let message = match self.decrypt_from_nostr(&payload, config).await {
            // Releases before 0.5.1 did not record the hash
            Err(LotlError::SignalProtocol(SignalProtocolError::DuplicatedMessage(..))) => {
                return Ok(NostrUnwrapResult::AlreadyProcessed);
            }
            result => result?,
        };
        self.record_processed(&event.id.to_hex())?;
        self.record_processed(&payload_hash)?;
        if message.pre_key_consumed {
            let conn = self.connection();
            storage::mark_one_time_pre_key_used(&conn.lock().unwrap())?;
        }
        savepoint.commit()?;
        Ok(NostrUnwrapResult::Message(message))
    }

    /// Messages that open a session carry proof of the local Nostr key, because the recipient
    /// may never have seen our bundle.
    pub(super) async fn encrypt_for_nostr(
        &mut self,
        fingerprint: &str,
        plaintext: &[u8],
        config: &NostrConfig,
    ) -> Result<Vec<u8>> {
        let content = wire::encode(&NostrContent {
            sent_at_ms: unix_time()?.as_millis() as u64,
            plaintext: plaintext.to_vec(),
        })?;
        let ciphertext = self.encrypt(fingerprint.to_string(), &content).await?;

        let opens_session = PreKeySignalMessage::try_from(ciphertext.as_slice()).is_ok();
        let sender = if opens_session {
            NostrSender::Introduced(NostrIdentityBinding::create(&self.local_identity()?, config)?)
        } else {
            NostrSender::Known(self.derive_nostr_keypair(config)?.public_key.to_bytes())
        };

        wire::encode(&NostrMessage { sender, ciphertext })
    }

    async fn decrypt_from_nostr(
        &mut self,
        payload: &[u8],
        config: &NostrConfig,
    ) -> Result<NostrDecryptResult> {
        let NostrMessage { sender, ciphertext } = wire::decode(payload)?;

        match (sender, PreKeySignalMessage::try_from(ciphertext.as_slice())) {
            (NostrSender::Introduced(binding), Ok(prekey_message)) => {
                self.decrypt_session_opening(&binding, &prekey_message, &ciphertext, config).await
            }
            (NostrSender::Known(nostr_public_key), Err(_)) => {
                self.decrypt_established(&nostr_public_key, &ciphertext).await
            }
            // Without a binding, anyone could open a session in a contact's name
            (NostrSender::Known(_), Ok(_)) => {
                Err(LotlError::Crypto("Message is missing its Nostr identity binding".to_string()))
            }
            (NostrSender::Introduced(_), Err(_)) => Err(LotlError::Crypto(
                "Nostr identity binding on a message that does not open a session".to_string(),
            )),
        }
    }

    async fn decrypt_session_opening(
        &mut self,
        binding: &NostrIdentityBinding,
        prekey_message: &PreKeySignalMessage,
        ciphertext: &[u8],
        config: &NostrConfig,
    ) -> Result<NostrDecryptResult> {
        let sender_identity = prekey_message.identity_key();
        let nostr_public_key = binding.verify(sender_identity, config)?;

        let fingerprint = self.fingerprint_of(sender_identity);
        let session_established = !self.has_session(fingerprint.clone());
        let content = self.decrypt_content(&fingerprint, ciphertext).await?;

        let is_new_contact = self.lookup_contact(&fingerprint)?.is_none();
        self.store_proven_contact(sender_identity, &nostr_public_key, None, config)?;

        Ok(NostrDecryptResult {
            fingerprint,
            plaintext: content.plaintext,
            pre_key_consumed: prekey_message.pre_key_id().is_some(),
            is_new_contact,
            was_prekey_message: true,
            session_established,
            sent_at_ms: content.sent_at_ms,
        })
    }

    /// The claimed key only selects a session. Decryption fails unless that contact sent the
    /// message, so a false claim is rejected.
    async fn decrypt_established(
        &mut self,
        claimed_nostr_key: &[u8; 32],
        ciphertext: &[u8],
    ) -> Result<NostrDecryptResult> {
        let claimed_nostr_key = hex::encode(claimed_nostr_key);
        let fingerprint = {
            let conn = self.connection();
            let conn = conn.lock().unwrap();
            storage::get_fingerprint_by_nostr_pubkey(&conn, &claimed_nostr_key)?
        }
        .ok_or(LotlError::ContactNotFound(claimed_nostr_key))?;
        let content = self.decrypt_content(&fingerprint, ciphertext).await?;

        Ok(NostrDecryptResult {
            fingerprint,
            plaintext: content.plaintext,
            pre_key_consumed: false,
            is_new_contact: false,
            was_prekey_message: false,
            session_established: false,
            sent_at_ms: content.sent_at_ms,
        })
    }

    async fn decrypt_content(
        &mut self,
        fingerprint: &str,
        ciphertext: &[u8],
    ) -> Result<NostrContent> {
        let content: NostrContent =
            wire::decode(&self.decrypt(fingerprint.to_string(), ciphertext).await?)?;
        let now_ms = unix_time()?.as_millis() as u64;
        Ok(NostrContent { sent_at_ms: content.sent_at_ms.min(now_ms), ..content })
    }

    fn store_in_history(&self, message: &NostrDecryptResult) -> Result<i64> {
        let conn = self.connection();
        let conn = conn.lock().unwrap();
        message_history::store_incoming_message(
            &conn,
            &message.fingerprint,
            message.sent_at_ms as i64,
            &message.plaintext,
            message.was_prekey_message,
            message.session_established,
        )
    }

    fn recipient_nostr_key(&self, fingerprint: &str) -> Result<PublicKey> {
        let nostr_pubkey = self.get_peer_nostr_pubkey(fingerprint)?.ok_or_else(|| {
            LotlError::KeyNotFound(format!("No Nostr key known for contact {}", fingerprint))
        })?;
        PublicKey::from_hex(nostr_pubkey)
            .map_err(|e| LotlError::Crypto(format!("Invalid stored Nostr key: {}", e)))
    }

    fn is_processed(&self, id: &str) -> Result<bool> {
        let conn = self.connection();
        let conn = conn.lock().unwrap();
        storage::is_event_processed(&conn, id)
    }

    fn record_processed(&self, id: &str) -> Result<()> {
        let conn = self.connection();
        let conn = conn.lock().unwrap();
        storage::record_processed_event(&conn, id, unix_time()?.as_secs())
    }

    fn store_proven_contact(
        &self,
        identity_key: &IdentityKey,
        nostr_public_key: &PublicKey,
        alias: Option<String>,
        config: &NostrConfig,
    ) -> Result<String> {
        let fingerprint = self.add_contact(&identity_key.serialize(), alias)?;
        let conn = self.connection();
        let conn = conn.lock().unwrap();
        storage::store_nostr_identity(
            &conn,
            &fingerprint,
            &nostr_public_key.to_hex(),
            &config.derivation_context,
        )?;
        Ok(fingerprint)
    }

    pub(super) fn fingerprint_of(&self, identity_key: &IdentityKey) -> String {
        generate_fingerprint(
            &identity_key.serialize(),
            &self.config().fingerprint_salt,
            &self.config().fingerprint_prefix,
        )
    }

    fn local_identity(&self) -> Result<IdentityKeyPair> {
        let conn = self.connection();
        let conn = conn.lock().unwrap();
        // Despite its name, this column holds the whole serialized key pair
        let key_pair: Vec<u8> =
            conn.query_row("SELECT private_key FROM local_identity WHERE id = 1", [], |row| {
                row.get(0)
            })?;

        Ok(IdentityKeyPair::try_from(key_pair.as_slice())?)
    }
}

pub(super) fn unix_time() -> Result<Duration> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| LotlError::Crypto(format!("System time error: {}", e)))
}

pub(super) struct VerifiedBundle {
    pub identity_key: IdentityKey,
    pub nostr_public_key: PublicKey,
    prekey_bundle: Vec<u8>,
}

impl VerifiedBundle {
    pub fn decode(bytes: &[u8], config: &NostrConfig) -> Result<Self> {
        let NostrBundle { binding, prekey_bundle } = wire::decode(bytes)?;
        let identity_key = IdentityKey::decode(&Lotl::identity_key_from_bundle(&prekey_bundle)?)?;
        let nostr_public_key = binding.verify(&identity_key, config)?;

        Ok(Self { identity_key, nostr_public_key, prekey_bundle })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, NostrBundleState};

    #[tokio::test]
    async fn sender_cannot_open_a_session_in_a_contacts_name() {
        let config = NostrConfig::default();
        let in_memory = || Config { db_path: ":memory:".to_string(), ..Default::default() };
        let mut alice = Lotl::new(in_memory()).await.unwrap();
        let mut bob = Lotl::new(in_memory()).await.unwrap();
        let mut mallory = Lotl::new(in_memory()).await.unwrap();
        let alice_bundle = alice.generate_nostr_bundle(&config).await.unwrap().bytes;
        bob.add_contact_from_nostr_bundle(&alice_bundle, None, &config).unwrap();
        let bob_bundle = bob.generate_nostr_bundle(&config).await.unwrap().bytes;
        let bob_fingerprint =
            mallory.process_nostr_bundle(&bob_bundle, None, &config).await.unwrap();

        let alice_key = alice.derive_nostr_keypair(&config).unwrap().public_key;
        let forged = wire::encode(&NostrMessage {
            sender: NostrSender::Known(alice_key.to_bytes()),
            ciphertext: mallory.encrypt(bob_fingerprint, b"it's alice").await.unwrap(),
        })
        .unwrap();

        let error = bob.decrypt_from_nostr(&forged, &config).await.err().unwrap();
        assert!(error.to_string().contains("missing its Nostr identity binding"));
    }

    #[tokio::test]
    async fn sender_cannot_date_a_message_in_the_future() {
        let config = NostrConfig::default();
        let in_memory = || Config { db_path: ":memory:".to_string(), ..Default::default() };
        let mut alice = Lotl::new(in_memory()).await.unwrap();
        let mut bob = Lotl::new(in_memory()).await.unwrap();
        let bob_bundle = bob.generate_nostr_bundle(&config).await.unwrap().bytes;
        let bob_fingerprint = alice.process_nostr_bundle(&bob_bundle, None, &config).await.unwrap();

        for (claimed, is_kept) in [(u64::MAX, false), (1_000, true)] {
            let content =
                wire::encode(&NostrContent { sent_at_ms: claimed, plaintext: b"hi".to_vec() });
            let payload = wire::encode(&NostrMessage {
                sender: NostrSender::Introduced(
                    NostrIdentityBinding::create(&alice.local_identity().unwrap(), &config)
                        .unwrap(),
                ),
                ciphertext: alice
                    .encrypt(bob_fingerprint.clone(), &content.unwrap())
                    .await
                    .unwrap(),
            });

            let message = bob.decrypt_from_nostr(&payload.unwrap(), &config).await.unwrap();

            assert!(message.sent_at_ms <= unix_time().unwrap().as_millis() as u64);
            assert_eq!(message.sent_at_ms == claimed, is_kept);
        }
    }

    #[tokio::test]
    async fn used_one_time_prekey_makes_a_new_bundle_necessary_unless_it_was_withdrawn() {
        for is_withdrawn in [false, true] {
            let config = NostrConfig::default();
            let in_memory = || Config { db_path: ":memory:".to_string(), ..Default::default() };
            let mut alice = Lotl::new(in_memory()).await.unwrap();
            let mut bob = Lotl::new(in_memory()).await.unwrap();
            let bundle = wire::encode(&NostrBundle {
                binding: NostrIdentityBinding::create(&bob.local_identity().unwrap(), &config)
                    .unwrap(),
                prekey_bundle: bob.generate_prekey_bundle().await.unwrap(),
            });
            let fingerprint =
                alice.process_nostr_bundle(&bundle.unwrap(), None, &config).await.unwrap();
            let event = alice.wrap_for_nostr(&fingerprint, b"hello", &config).await.unwrap();
            bob.announce_nostr_bundle(&[], &config).await.unwrap();
            if is_withdrawn {
                bob.withdraw_nostr_bundle(&[], &config).unwrap();
            }

            bob.receive_from_nostr(&event, &config).await.unwrap();

            let state = bob.nostr_bundle_state(&config).unwrap();
            if is_withdrawn {
                assert_eq!(state, NostrBundleState::Withdrawn);
            } else {
                assert_eq!(state, NostrBundleState::NeedsReplacing);
                bob.announce_nostr_bundle(&[], &config).await.unwrap();
                assert_eq!(bob.nostr_bundle_state(&config).unwrap(), NostrBundleState::Current);
            }
        }
    }

    #[tokio::test]
    async fn bundle_with_a_one_time_prekey_still_works_and_is_reported_as_stale() {
        let config = NostrConfig::default();
        let in_memory = || Config { db_path: ":memory:".to_string(), ..Default::default() };
        let mut alice = Lotl::new(in_memory()).await.unwrap();
        let mut bob = Lotl::new(in_memory()).await.unwrap();
        let bundle_from_0_3_0 = wire::encode(&NostrBundle {
            binding: NostrIdentityBinding::create(&bob.local_identity().unwrap(), &config).unwrap(),
            prekey_bundle: bob.generate_prekey_bundle().await.unwrap(),
        })
        .unwrap();

        let bob_fingerprint =
            alice.process_nostr_bundle(&bundle_from_0_3_0, None, &config).await.unwrap();
        let event = alice.wrap_for_nostr(&bob_fingerprint, b"hello", &config).await.unwrap();

        match bob.unwrap_from_nostr(&event, &config).await.unwrap() {
            NostrUnwrapResult::Message(message) => assert!(message.pre_key_consumed),
            _ => panic!("expected a message"),
        }
    }
}
