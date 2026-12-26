use crate::db_encryption::DbKey;
use std::fmt;

/// Configuration for lotl session manager
#[derive(Clone)]
pub struct LotlConfig {
    /// SQLite database path
    pub db_path: String,

    /// Database encryption key, for apps that protect it themselves (e.g. Android Keystore)
    ///
    /// When `None`, a key is generated and stored in a file beside the database.
    pub db_key: Option<DbKey>,

    /// Fingerprint generation salt (default: "signal-identity-fingerprint")
    pub fingerprint_salt: String,

    /// Optional prefix for generated fingerprints (default: "" for no prefix)
    pub fingerprint_prefix: String,
}

impl Default for LotlConfig {
    fn default() -> Self {
        Self {
            db_path: String::new(),
            db_key: None,
            fingerprint_salt: "signal-identity-fingerprint".to_string(),
            fingerprint_prefix: String::new(),
        }
    }
}

impl fmt::Debug for LotlConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LotlConfig")
            .field("db_path", &self.db_path)
            .field("db_key", &self.db_key.map(|_| "<redacted>"))
            .field("fingerprint_salt", &self.fingerprint_salt)
            .field("fingerprint_prefix", &self.fingerprint_prefix)
            .finish()
    }
}

/// Contact information
#[derive(Clone, Debug)]
pub struct ContactInfo {
    pub fingerprint: String,
    pub signal_identity_key: Vec<u8>,
    pub user_alias: Option<String>,
    pub first_seen: i64,
    pub last_updated: i64,
}

/// Message direction
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MessageDirection {
    Sent,
    Received,
}

/// Message record
#[derive(Clone, Debug)]
pub struct MessageRecord {
    pub id: i64,
    pub fingerprint: String,
    pub direction: MessageDirection,
    pub plaintext: Vec<u8>,
    pub timestamp: i64,
}

/// Conversation record
#[derive(Clone, Debug)]
pub struct ConversationRecord {
    pub id: i64,
    pub fingerprint: String,
    pub last_message_timestamp: i64,
}

/// Key maintenance result
#[derive(Clone, Debug)]
pub struct MaintenanceResult {
    pub pre_keys_generated: u32,
    pub signed_pre_key_rotated: bool,
    pub kyber_pre_key_rotated: bool,
}
