//! Nostr integration types

#[cfg(feature = "nostr")]
use nostr::{PublicKey, SecretKey};

/// Configuration for Nostr integration
#[cfg(feature = "nostr")]
#[derive(Debug, Clone)]
pub struct NostrConfig {
    /// Application-specific HKDF context for key derivation
    pub derivation_context: String,
    /// Nostr event d-tag for bundle announcements
    pub bundle_tag: String,
}

#[cfg(feature = "nostr")]
impl Default for NostrConfig {
    fn default() -> Self {
        Self {
            derivation_context: "lotl_nostr_derivation".to_string(),
            bundle_tag: "lotl_prekey_bundle_v1".to_string(),
        }
    }
}

/// Prekey bundle ready to publish, with the IDs of the keys it contains
///
/// It has no one-time prekey, so it stays usable until the signed or Kyber prekey is rotated.
#[cfg(feature = "nostr")]
#[derive(Debug, Clone)]
pub struct NostrBundleInfo {
    pub bytes: Vec<u8>,
    pub signed_pre_key_id: u32,
    pub kyber_pre_key_id: u32,
}

/// Outcome of decrypting a message received over Nostr
#[cfg(feature = "nostr")]
pub struct NostrDecryptResult {
    /// Sender's fingerprint
    pub fingerprint: String,
    pub plaintext: Vec<u8>,
    /// Whether the sender used a bundle that holds a one-time prekey, which works only once
    ///
    /// Only lotl 0.3.0 and older publish such bundles. If this is `true`, publish a new bundle to
    /// replace it.
    pub pre_key_consumed: bool,
    pub is_new_contact: bool,
    /// When the sender says they sent the message, in milliseconds since the Unix epoch
    ///
    /// The timestamp on the event itself is randomized, so use this one to order messages.
    pub sent_at_ms: u64,
}

/// Outcome of unwrapping a gift-wrap event
#[cfg(feature = "nostr")]
pub enum NostrUnwrapResult {
    Message(NostrDecryptResult),
    /// Relay delivered an event again whose message was already returned
    AlreadyProcessed,
    /// Gift wrap that belongs to another protocol or recipient
    NotLotl,
}

/// Nostr keypair derived from Signal Protocol identity
#[cfg(feature = "nostr")]
#[derive(Debug)]
pub struct NostrKeys {
    /// Nostr secret key
    pub secret_key: SecretKey,
    /// Nostr public key
    pub public_key: PublicKey,
}

#[cfg(all(test, feature = "nostr"))]
mod tests {
    use super::*;

    #[test]
    fn test_nostr_config_default() {
        let config = NostrConfig::default();
        assert_eq!(config.derivation_context, "lotl_nostr_derivation");
        assert_eq!(config.bundle_tag, "lotl_prekey_bundle_v1");
    }

    #[test]
    fn test_nostr_config_custom() {
        let config = NostrConfig {
            derivation_context: "custom_context".to_string(),
            bundle_tag: "custom_tag".to_string(),
        };
        assert_eq!(config.derivation_context, "custom_context");
        assert_eq!(config.bundle_tag, "custom_tag");
    }
}
