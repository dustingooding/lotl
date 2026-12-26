//! Wire formats for Signal Protocol payloads carried in Nostr events

use crate::error::{LotlError, Result};
use crate::integrations::nostr::identity::NostrIdentityBinding;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

const WIRE_VERSION: u8 = 1;

/// Prekey bundle together with proof of its owner's Nostr key
#[derive(Serialize, Deserialize)]
pub(crate) struct NostrBundle {
    pub binding: NostrIdentityBinding,
    pub prekey_bundle: Vec<u8>,
}

/// Signal ciphertext, with the sender's claimed identity
#[derive(Serialize, Deserialize)]
pub(crate) struct NostrMessage {
    pub sender: NostrSender,
    pub ciphertext: Vec<u8>,
}

/// Tells the recipient which session decrypts a message
#[derive(Serialize, Deserialize)]
pub(crate) enum NostrSender {
    /// Opens a session, so the recipient may not know the sender's Nostr key yet
    Introduced(NostrIdentityBinding),
    /// Nostr public key that the recipient already knows
    Known([u8; 32]),
}

/// What the Signal ciphertext protects
#[derive(Serialize, Deserialize)]
pub(crate) struct NostrContent {
    pub sent_at_ms: u64,
    pub plaintext: Vec<u8>,
}

pub(crate) fn encode<T: Serialize>(payload: &T) -> Result<Vec<u8>> {
    let mut bytes = vec![WIRE_VERSION];
    bincode::serialize_into(&mut bytes, payload)?;
    Ok(bytes)
}

pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    match bytes.split_first() {
        Some((&WIRE_VERSION, payload)) => Ok(bincode::deserialize(payload)?),
        Some((version, _)) => {
            Err(LotlError::Crypto(format!("Unsupported Nostr payload version: {}", version)))
        }
        None => Err(LotlError::Crypto("Empty Nostr payload".to_string())),
    }
}
