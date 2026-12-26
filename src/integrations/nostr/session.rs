//! Signal Protocol sessions between peers that communicate over Nostr

use crate::contact_manager::generate_fingerprint;
use crate::error::{LotlError, Result};
use crate::integrations::nostr::{
    identity::{self, NostrIdentityBinding},
    storage,
    types::{NostrBundleInfo, NostrConfig, NostrDecryptResult, NostrKeys},
    wire::{self, NostrBundle, NostrMessage},
};
use crate::Lotl;
use libsignal_protocol::{IdentityKey, IdentityKeyPair, PreKeySignalMessage};
use nostr::PublicKey;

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
    pub async fn generate_nostr_bundle(&mut self, config: &NostrConfig) -> Result<NostrBundleInfo> {
        let binding = NostrIdentityBinding::create(&self.local_identity()?, config)?;
        let (prekey_bundle, pre_key_id, signed_pre_key_id, kyber_pre_key_id) =
            self.generate_prekey_bundle_with_metadata().await?;
        let bytes = wire::encode(&NostrBundle { binding, prekey_bundle })?;

        Ok(NostrBundleInfo { bytes, pre_key_id, signed_pre_key_id, kyber_pre_key_id })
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

    /// Encrypts a message for delivery in a Nostr event
    ///
    /// Messages that open a session carry proof of the local Nostr key, because the recipient
    /// may never have seen our bundle.
    pub async fn encrypt_for_nostr(
        &mut self,
        fingerprint: &str,
        plaintext: &[u8],
        config: &NostrConfig,
    ) -> Result<Vec<u8>> {
        let ciphertext = self.encrypt(fingerprint.to_string(), plaintext).await?;
        let opens_session = PreKeySignalMessage::try_from(ciphertext.as_slice()).is_ok();
        let binding = opens_session
            .then(|| NostrIdentityBinding::create(&self.local_identity()?, config))
            .transpose()?;

        wire::encode(&NostrMessage { binding, ciphertext })
    }

    /// Decrypts a message received in a Nostr event
    ///
    /// The sender is recorded as a contact only after their message decrypts successfully.
    ///
    /// # Arguments
    /// * `sender_nostr_pubkey` - Public key (hex) that authored the event
    ///
    /// # Errors
    /// Returns an error if the event author is unknown or not the proven sender, or if
    /// decryption fails
    pub async fn decrypt_from_nostr(
        &mut self,
        sender_nostr_pubkey: &str,
        payload: &[u8],
        config: &NostrConfig,
    ) -> Result<NostrDecryptResult> {
        let message: NostrMessage = wire::decode(payload)?;

        match PreKeySignalMessage::try_from(message.ciphertext.as_slice()) {
            Ok(prekey_message) => {
                self.decrypt_session_opening(sender_nostr_pubkey, &message, &prekey_message, config)
                    .await
            }
            Err(_) => self.decrypt_established(sender_nostr_pubkey, &message.ciphertext).await,
        }
    }

    async fn decrypt_session_opening(
        &mut self,
        sender_nostr_pubkey: &str,
        message: &NostrMessage,
        prekey_message: &PreKeySignalMessage,
        config: &NostrConfig,
    ) -> Result<NostrDecryptResult> {
        let sender_identity = prekey_message.identity_key();
        let nostr_public_key = message
            .binding
            .as_ref()
            .ok_or_else(|| {
                LotlError::Crypto("Message is missing its Nostr identity binding".to_string())
            })?
            .verify(sender_identity, config)?;
        if nostr_public_key.to_hex() != sender_nostr_pubkey {
            return Err(LotlError::Crypto(
                "Event author does not match the sender's Nostr identity".to_string(),
            ));
        }

        let fingerprint = self.fingerprint_of(sender_identity);
        let plaintext = self.decrypt(fingerprint.clone(), &message.ciphertext).await?;

        let is_new_contact = self.lookup_contact(&fingerprint)?.is_none();
        self.store_proven_contact(sender_identity, &nostr_public_key, None, config)?;

        Ok(NostrDecryptResult {
            fingerprint,
            plaintext,
            pre_key_consumed: prekey_message.pre_key_id().is_some(),
            is_new_contact,
        })
    }

    async fn decrypt_established(
        &mut self,
        sender_nostr_pubkey: &str,
        ciphertext: &[u8],
    ) -> Result<NostrDecryptResult> {
        let fingerprint = {
            let conn = self.connection();
            let conn = conn.lock().unwrap();
            storage::get_fingerprint_by_nostr_pubkey(&conn, sender_nostr_pubkey)?
        }
        .ok_or_else(|| LotlError::ContactNotFound(sender_nostr_pubkey.to_string()))?;
        let plaintext = self.decrypt(fingerprint.clone(), ciphertext).await?;

        Ok(NostrDecryptResult {
            fingerprint,
            plaintext,
            pre_key_consumed: false,
            is_new_contact: false,
        })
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

    fn fingerprint_of(&self, identity_key: &IdentityKey) -> String {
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

struct VerifiedBundle {
    identity_key: IdentityKey,
    nostr_public_key: PublicKey,
    prekey_bundle: Vec<u8>,
}

impl VerifiedBundle {
    fn decode(bytes: &[u8], config: &NostrConfig) -> Result<Self> {
        let NostrBundle { binding, prekey_bundle } = wire::decode(bytes)?;
        let identity_key = IdentityKey::decode(&Lotl::identity_key_from_bundle(&prekey_bundle)?)?;
        let nostr_public_key = binding.verify(&identity_key, config)?;

        Ok(Self { identity_key, nostr_public_key, prekey_bundle })
    }
}
