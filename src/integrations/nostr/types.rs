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

/// Event that publishes a prekey bundle
#[cfg(feature = "nostr")]
#[derive(Debug, Clone)]
pub struct NostrBundleAnnouncement {
    /// Signed event, ready to publish
    pub event_json: String,
    /// The bundle inside the event
    pub bundle: NostrBundleInfo,
}

/// Oldest app version whose bundles the app can use
#[cfg(feature = "nostr")]
#[derive(Debug, Clone)]
pub struct NostrVersionRequirement {
    /// Name of the event tag that holds the version of the author's app
    pub tag: String,
    /// Semantic version, such as "1.2.0"
    pub minimum: String,
}

/// Content of a bundle announcement that a relay delivered
///
/// `Published`, `Withdrawn` and `Incompatible` replace any bundle that the app holds from the same
/// author.
#[cfg(feature = "nostr")]
#[derive(Debug, Clone)]
pub enum NostrAnnouncement {
    Published(NostrPublishedBundle),
    /// The author no longer wants others to open sessions
    Withdrawn {
        author: String,
    },
    /// The author's app is too old, or did not state its version
    Incompatible {
        author: String,
        version: Option<String>,
    },
    /// The author has replaced this announcement with one that was read before
    Outdated,
    /// We published it ourselves
    Ours,
    /// Event that does not announce a bundle for [`NostrConfig::bundle_tag`]
    NotLotl,
}

/// Bundle that was published by its owner
#[cfg(feature = "nostr")]
#[derive(Debug, Clone)]
pub struct NostrPublishedBundle {
    /// Owner's Nostr public key (hex)
    pub author: String,
    /// Owner's fingerprint
    pub fingerprint: String,
    /// ID of the event that holds the bundle (hex)
    pub event_id: String,
    /// Bundle to pass to [`process_nostr_bundle`](crate::Lotl::process_nostr_bundle)
    pub bytes: Vec<u8>,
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
    /// Whether the message could have opened a session, because the sender had no reply from us yet
    pub was_prekey_message: bool,
    /// Whether there was no session with the sender before this message
    pub session_established: bool,
    /// When the sender says they sent the message, in milliseconds since the Unix epoch
    ///
    /// Never later than now, so that a sender whose clock runs ahead cannot pin their message to
    /// the end of a conversation. The timestamp on the event itself is randomized, so use this one
    /// to order messages.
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

/// Outcome of receiving a gift-wrap event and storing its message
#[cfg(feature = "nostr")]
pub enum NostrReceiveResult {
    Message {
        /// ID of the stored message in [`message_history`](crate::message_history)
        history_id: i64,
        message: NostrDecryptResult,
    },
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
