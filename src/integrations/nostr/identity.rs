//! Nostr identity derivation and proof of ownership
//!
//! The Nostr secret key is derived from the Signal *private* identity key, so peers cannot
//! compute each other's Nostr keys. Instead, each party publishes a [`NostrIdentityBinding`]
//! that proves which Nostr key belongs to which Signal identity.

use crate::error::{LotlError, Result};
use crate::integrations::nostr::types::{NostrConfig, NostrKeys};
use hkdf::Hkdf;
use libsignal_protocol::{IdentityKey, IdentityKeyPair, PrivateKey};
use nostr::{
    secp256k1::{schnorr::Signature, Message},
    Keys, PublicKey, SecretKey, SECP256K1,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const BINDING_DOMAIN: &[u8] = b"lotl/nostr-identity-binding/v1";

/// Derives a Nostr keypair from a Signal Protocol private identity key
///
/// Uses HKDF-SHA256 with the configured derivation context, so the same identity always
/// yields the same Nostr keypair.
///
/// # Errors
/// Returns an error if HKDF expansion fails or the derived key is invalid
pub fn derive_nostr_keypair(
    signal_private_key: &PrivateKey,
    config: &NostrConfig,
) -> Result<NostrKeys> {
    let hk = Hkdf::<Sha256>::new(None, &signal_private_key.serialize());
    let mut derived_key = [0u8; 32];

    hk.expand(config.derivation_context.as_bytes(), &mut derived_key)
        .map_err(|_| LotlError::Crypto("HKDF expansion failed".to_string()))?;

    let secret_key = SecretKey::from_slice(&derived_key)
        .map_err(|e| LotlError::Crypto(format!("Invalid secret key: {}", e)))?;
    let public_key = Keys::new(secret_key.clone()).public_key();

    Ok(NostrKeys { secret_key, public_key })
}

/// Mutual proof that a Signal identity and a Nostr key belong to the same party
///
/// Both keys sign the same statement. The Signal signature stops others from attaching their
/// Nostr key to a victim's identity; the Nostr signature stops others from claiming a victim's
/// Nostr key for their own identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NostrIdentityBinding {
    nostr_public_key: [u8; 32],
    signal_signature: Vec<u8>,
    nostr_signature: Vec<u8>,
}

impl NostrIdentityBinding {
    /// Creates a binding between a Signal identity and its derived Nostr key
    pub fn create(identity: &IdentityKeyPair, config: &NostrConfig) -> Result<Self> {
        let nostr_keys = derive_nostr_keypair(identity.private_key(), config)?;
        let nostr_public_key = nostr_keys.public_key.to_bytes();
        let statement = binding_statement(identity.identity_key(), &nostr_public_key, config);

        let signal_signature = identity
            .private_key()
            .calculate_signature(&statement, &mut rand::rng())
            .map_err(|e| LotlError::Crypto(format!("Failed to sign Nostr binding: {}", e)))?
            .to_vec();
        let nostr_signature = Keys::new(nostr_keys.secret_key)
            .sign_schnorr(&schnorr_message(&statement))
            .serialize()
            .to_vec();

        Ok(Self { nostr_public_key, signal_signature, nostr_signature })
    }

    /// Checks both signatures and returns the proven Nostr public key
    ///
    /// # Errors
    /// Returns an error if either signature does not cover this identity, key, and context
    pub fn verify(&self, identity_key: &IdentityKey, config: &NostrConfig) -> Result<PublicKey> {
        let statement = binding_statement(identity_key, &self.nostr_public_key, config);

        if !identity_key.public_key().verify_signature(&statement, &self.signal_signature) {
            return Err(invalid_binding("Signal signature does not match"));
        }

        let nostr_public_key = PublicKey::from_slice(&self.nostr_public_key)
            .map_err(|_| invalid_binding("malformed Nostr public key"))?;
        let nostr_signature = Signature::from_slice(&self.nostr_signature)
            .map_err(|_| invalid_binding("malformed Nostr signature"))?;
        SECP256K1
            .verify_schnorr(&nostr_signature, &schnorr_message(&statement), &nostr_public_key)
            .map_err(|_| invalid_binding("Nostr signature does not match"))?;

        Ok(nostr_public_key)
    }
}

fn binding_statement(
    identity_key: &IdentityKey,
    nostr_public_key: &[u8; 32],
    config: &NostrConfig,
) -> Vec<u8> {
    let context = config.derivation_context.as_bytes();
    [
        BINDING_DOMAIN,
        &(context.len() as u64).to_be_bytes(),
        context,
        &identity_key.serialize(),
        nostr_public_key,
    ]
    .concat()
}

fn schnorr_message(statement: &[u8]) -> Message {
    Message::from_digest(Sha256::digest(statement).into())
}

fn invalid_binding(reason: &str) -> LotlError {
    LotlError::Crypto(format!("Invalid Nostr identity binding: {}", reason))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_identity() -> IdentityKeyPair {
        IdentityKeyPair::generate(&mut rand::rng())
    }

    fn config_with_context(context: &str) -> NostrConfig {
        NostrConfig { derivation_context: context.to_string(), ..Default::default() }
    }

    #[test]
    fn derivation_is_deterministic() {
        let identity = new_identity();
        let config = NostrConfig::default();

        let first = derive_nostr_keypair(identity.private_key(), &config).unwrap();
        let second = derive_nostr_keypair(identity.private_key(), &config).unwrap();

        assert_eq!(first.secret_key, second.secret_key);
        assert_eq!(first.public_key, second.public_key);
    }

    #[test]
    fn derivation_depends_on_context_and_identity() {
        let identity = new_identity();
        let derive = |identity: &IdentityKeyPair, context| {
            derive_nostr_keypair(identity.private_key(), &config_with_context(context))
                .unwrap()
                .public_key
        };

        assert_ne!(derive(&identity, "one"), derive(&identity, "two"));
        assert_ne!(derive(&identity, "one"), derive(&new_identity(), "one"));
    }

    #[test]
    fn valid_binding_proves_the_nostr_key() {
        let identity = new_identity();
        let config = NostrConfig::default();
        let expected = derive_nostr_keypair(identity.private_key(), &config).unwrap().public_key;

        let binding = NostrIdentityBinding::create(&identity, &config).unwrap();

        assert_eq!(binding.verify(identity.identity_key(), &config).unwrap(), expected);
    }

    #[test]
    fn binding_is_rejected_for_another_identity_or_context() {
        let identity = new_identity();
        let config = NostrConfig::default();
        let binding = NostrIdentityBinding::create(&identity, &config).unwrap();

        assert!(binding.verify(new_identity().identity_key(), &config).is_err());
        assert!(binding.verify(identity.identity_key(), &config_with_context("other")).is_err());
    }

    #[test]
    fn attacker_cannot_claim_a_victims_nostr_key() {
        let (victim, attacker) = (new_identity(), new_identity());
        let config = NostrConfig::default();
        let victim_binding = NostrIdentityBinding::create(&victim, &config).unwrap();
        let statement =
            binding_statement(attacker.identity_key(), &victim_binding.nostr_public_key, &config);
        let forged = NostrIdentityBinding {
            signal_signature: attacker
                .private_key()
                .calculate_signature(&statement, &mut rand::rng())
                .unwrap()
                .to_vec(),
            ..victim_binding
        };

        assert!(forged.verify(attacker.identity_key(), &config).is_err());
    }

    #[test]
    fn attacker_cannot_attach_their_nostr_key_to_a_victim() {
        let (victim, attacker) = (new_identity(), new_identity());
        let config = NostrConfig::default();
        let attacker_binding = NostrIdentityBinding::create(&attacker, &config).unwrap();
        let attacker_keys = derive_nostr_keypair(attacker.private_key(), &config).unwrap();
        let statement =
            binding_statement(victim.identity_key(), &attacker_binding.nostr_public_key, &config);
        let forged = NostrIdentityBinding {
            nostr_signature: Keys::new(attacker_keys.secret_key)
                .sign_schnorr(&schnorr_message(&statement))
                .serialize()
                .to_vec(),
            ..attacker_binding
        };

        assert!(forged.verify(victim.identity_key(), &config).is_err());
    }
}
