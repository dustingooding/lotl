//! Gift-wrap events that hide who sent a message
//!
//! An envelope is a kind 1059 event signed by a throwaway key, so relays see only its recipient.
//! It protects the relationship between the peers, not the message: contents are protected by
//! the Signal session inside.
//!
//! Envelopes are not forward secret. Anyone who obtains the recipient's Nostr secret key can open
//! recorded envelopes and learn who sent them, but still cannot read the messages.

use crate::error::{LotlError, Result};
use nostr::{
    nips::nip44, Event, EventBuilder, JsonUtil, Keys, Kind, PublicKey, SecretKey, Tag, Timestamp,
};
use std::{fmt::Display, time::Duration};

/// How far into the past an envelope's public timestamp may be moved
///
/// Relays filter on the public timestamp, so subscriptions must reach back at least this far
/// before the last time the app was connected.
pub const NOSTR_TIMESTAMP_JITTER: Duration = Duration::from_secs(2 * 24 * 60 * 60);

/// Distinguishes our payloads from other protocols that use gift wraps, such as NIP-17
const MAGIC: &[u8] = b"lotl";

/// Shortest valid payload according to NIP-44
///
/// `nostr` 0.35 does not check this, and panics on shorter payloads that have a valid MAC.
const MIN_NIP44_BASE64_LENGTH: usize = 132;

/// Seals a payload in an event that reveals only its recipient
pub(crate) fn seal(payload: &[u8], recipient: PublicKey) -> Result<Event> {
    let throwaway_keys = Keys::generate();
    let content = nip44::encrypt(
        throwaway_keys.secret_key(),
        &recipient,
        [MAGIC, payload].concat(),
        nip44::Version::V2,
    )
    .map_err(|e| LotlError::Crypto(format!("Failed to encrypt Nostr envelope: {}", e)))?;

    EventBuilder::new(Kind::GiftWrap, content, [Tag::public_key(recipient)])
        .custom_created_at(Timestamp::tweaked(0..NOSTR_TIMESTAMP_JITTER.as_secs()))
        .to_event(&throwaway_keys)
        .map_err(|e| LotlError::Crypto(format!("Failed to sign Nostr envelope: {}", e)))
}

/// Parses an event and checks that it is an authentic gift wrap
pub(crate) fn parse(event_json: &str) -> Result<Event> {
    let event = Event::from_json(event_json).map_err(invalid_event)?;
    if event.kind != Kind::GiftWrap {
        return Err(invalid_event(format!("expected a gift wrap, got kind {}", event.kind)));
    }
    event.verify().map_err(invalid_event)?;
    Ok(event)
}

/// Opens an envelope, returning `None` if it does not hold a lotl payload for this recipient
pub(crate) fn open(envelope: &Event, recipient: &SecretKey) -> Option<Vec<u8>> {
    if envelope.content.len() < MIN_NIP44_BASE64_LENGTH {
        return None;
    }
    let content = nip44::decrypt_to_bytes(recipient, &envelope.pubkey, &envelope.content).ok()?;
    content.strip_prefix(MAGIC).map(<[u8]>::to_vec)
}

fn invalid_event(reason: impl Display) -> LotlError {
    LotlError::Crypto(format!("Invalid Nostr event: {}", reason))
}
