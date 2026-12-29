//! Messages that wait until a relay accepts them
//!
//! The app connects, publishes and decides when to try again. This module keeps the messages and
//! encrypts them as late as possible, because the date of an event decides whether recipients
//! still ask relays for it.

use crate::error::{LotlError, Result};
use crate::integrations::nostr::{
    envelope,
    queue_storage::{self, Envelope, QueueEntry, QueuedContent},
    savepoint::Savepoint,
    session::unix_time,
    storage,
    types::{
        NostrConfig, NostrFailedMessage, NostrOutgoingEvent, NostrQueueUpdate, NostrQueuedMessage,
    },
};
use crate::Lotl;
use libsignal_protocol::SignalProtocolError;
use nostr::{JsonUtil, PublicKey};
use std::time::Duration;

/// Longest message in bytes that can be queued
///
/// NIP-44 allows 65,408 bytes. The rest is reserved for what the Signal session adds.
pub const NOSTR_MAX_QUEUED_LENGTH: usize = 60_000;

/// How old an event may get before its message is put into a new one
///
/// Together with [`MAX_BACKDATING`](envelope::MAX_BACKDATING), this ensures that recipients ask
/// for an event that a relay accepts late.
const MAX_ENVELOPE_AGE: Duration = Duration::from_secs(60 * 60);

impl Lotl {
    /// Stores a message until a relay accepts it, and returns its queue ID
    ///
    /// Works without a connection and without a session. May be called inside a transaction that
    /// the app has started on [`connection`](Self::connection).
    ///
    /// # Arguments
    /// * `recipient` - Nostr public key (hex), which may be known before the fingerprint
    /// * `reference` - ID that the app uses for the message, returned with it later
    ///
    /// # Errors
    /// Returns an error if the key is malformed, or if the message is longer than
    /// [`NOSTR_MAX_QUEUED_LENGTH`](super::NOSTR_MAX_QUEUED_LENGTH)
    pub fn queue_nostr_message(
        &self,
        recipient: &str,
        plaintext: &[u8],
        reference: Option<&str>,
    ) -> Result<i64> {
        let recipient = parse_key(recipient)?.to_hex();
        if plaintext.len() > NOSTR_MAX_QUEUED_LENGTH {
            return Err(LotlError::Crypto(format!(
                "Message has {} bytes, but the limit is {}",
                plaintext.len(),
                NOSTR_MAX_QUEUED_LENGTH
            )));
        }
        let now_ms = unix_time_ms()?;
        let conn = self.connection();
        let conn = conn.lock().unwrap();
        queue_storage::insert(&conn, &recipient, reference, plaintext, now_ms)
    }

    /// Encrypts queued messages where possible, and returns every event that must be published
    ///
    /// Call this when a relay is connected, and again before each attempt to resend. It returns
    /// the same event until a relay accepts it. If the event gets older than an hour, its message
    /// moves to a new event, because recipients may no longer find the old one. Recipients that
    /// get both see the message once.
    ///
    /// A message stays queued without being returned while
    /// - there is no session with its recipient,
    /// - its recipient is in `on_hold` and it is not encrypted yet, or
    /// - the database cannot store the result.
    ///
    /// # Arguments
    /// * `on_hold` - Nostr public keys (hex) for which nothing may be encrypted now
    ///
    /// # Errors
    /// Returns an error if a key is malformed or if the queue cannot be read
    pub async fn prepare_queued_nostr_messages(
        &mut self,
        on_hold: &[String],
        config: &NostrConfig,
    ) -> Result<NostrQueueUpdate> {
        let on_hold = on_hold
            .iter()
            .map(|key| Ok(parse_key(key)?.to_hex()))
            .collect::<Result<Vec<String>>>()?;
        let now_ms = unix_time_ms()?;

        let mut update = NostrQueueUpdate::default();
        for entry in self.read_queue()? {
            let (queue_id, reference) = (entry.id, entry.reference.clone());
            match self.prepare_message(entry, &on_hold, now_ms, config).await {
                Ok(event) => update.ready.extend(event),
                Err(error) if is_storage_error(&error) => {}
                Err(error) => {
                    // If this fails too, the next call reports the message
                    if self.remove_queued_nostr_message(queue_id).is_ok() {
                        let reason = error.to_string();
                        update.failed.push(NostrFailedMessage { queue_id, reference, reason });
                    }
                }
            }
        }
        Ok(update)
    }

    /// Records that a relay has accepted an event, and removes its message from the queue
    ///
    /// One relay is enough, also if the recipient does not read from it. The app must make sure
    /// that sender and recipient share a relay.
    ///
    /// # Returns
    /// The message, or `None` if no queued message is in this event. This includes an event that
    /// was replaced: its recipient may have missed it, so the new one must still be published.
    pub fn record_nostr_message_accepted(
        &self,
        event_id: &str,
    ) -> Result<Option<NostrQueuedMessage>> {
        let conn = self.connection();
        let conn = conn.lock().unwrap();
        Ok(queue_storage::take_by_event(&conn, event_id)?.map(Into::into))
    }

    /// Returns every message that no relay has accepted, oldest first
    pub fn queued_nostr_messages(&self) -> Result<Vec<NostrQueuedMessage>> {
        Ok(self.read_queue()?.into_iter().map(Into::into).collect())
    }

    /// Moves messages that are not encrypted yet to another key of the same contact
    ///
    /// # Returns
    /// The number of moved messages
    pub fn redirect_queued_nostr_messages(&self, from: &str, to: &str) -> Result<usize> {
        let (from, to) = (parse_key(from)?.to_hex(), parse_key(to)?.to_hex());
        let conn = self.connection();
        let conn = conn.lock().unwrap();
        queue_storage::redirect(&conn, &from, &to)
    }

    /// Removes a message from the queue. Does nothing if it is not there.
    pub fn remove_queued_nostr_message(&self, queue_id: i64) -> Result<()> {
        let conn = self.connection();
        let conn = conn.lock().unwrap();
        queue_storage::delete(&conn, queue_id)
    }

    /// Removes and returns every queued message for a recipient, oldest first
    ///
    /// The app should stop publishing their events. What a relay already holds cannot be recalled.
    pub fn remove_queued_nostr_messages_for(
        &self,
        recipient: &str,
    ) -> Result<Vec<NostrQueuedMessage>> {
        let recipient = parse_key(recipient)?.to_hex();
        let conn = self.connection();
        let conn = conn.lock().unwrap();
        let removed = queue_storage::take_by_recipient(&conn, &recipient)?;
        Ok(removed.into_iter().map(Into::into).collect())
    }

    fn read_queue(&self) -> Result<Vec<QueueEntry>> {
        let conn = self.connection();
        let conn = conn.lock().unwrap();
        queue_storage::get_all(&conn)
    }

    /// Returns the event to publish, or `None` if the message has to wait
    async fn prepare_message(
        &mut self,
        entry: QueueEntry,
        on_hold: &[String],
        now_ms: u64,
        config: &NostrConfig,
    ) -> Result<Option<NostrOutgoingEvent>> {
        // The session must not advance unless its ciphertext is stored
        let savepoint = Savepoint::begin(self.connection())?;
        let (payload, replaces_event_id) = match entry.content {
            QueuedContent::Plaintext(plaintext) => {
                if on_hold.contains(&entry.recipient) {
                    return Ok(None);
                }
                let Some(fingerprint) = self.find_session(&entry.recipient)? else {
                    return Ok(None);
                };
                (self.encrypt_for_nostr(&fingerprint, &plaintext, config).await?, None)
            }
            QueuedContent::Encrypted(envelope) if is_fresh(&envelope, now_ms) => {
                return Ok(Some(NostrOutgoingEvent {
                    queue_id: entry.id,
                    event_id: envelope.event_id,
                    event_json: envelope.event_json,
                    replaces_event_id: None,
                }));
            }
            QueuedContent::Encrypted(envelope) => (envelope.payload, Some(envelope.event_id)),
        };

        let event = envelope::seal(&payload, parse_key(&entry.recipient)?)?;
        let envelope = Envelope {
            payload,
            event_id: event.id.to_hex(),
            event_json: event.as_json(),
            enveloped_at_ms: now_ms,
        };
        {
            let conn = self.connection();
            let conn = conn.lock().unwrap();
            queue_storage::store_envelope(&conn, entry.id, &envelope)?;
        }
        savepoint.commit()?;

        Ok(Some(NostrOutgoingEvent {
            queue_id: entry.id,
            event_id: envelope.event_id,
            event_json: envelope.event_json,
            replaces_event_id,
        }))
    }

    /// Returns the fingerprint of a contact if there is a session with them
    fn find_session(&self, nostr_pubkey: &str) -> Result<Option<String>> {
        let fingerprint = {
            let conn = self.connection();
            let conn = conn.lock().unwrap();
            storage::get_fingerprint_by_nostr_pubkey(&conn, nostr_pubkey)?
        };
        Ok(fingerprint.filter(|fingerprint| self.has_session(fingerprint.clone())))
    }
}

/// An event from the future was created before the clock was corrected
fn is_fresh(envelope: &Envelope, now_ms: u64) -> bool {
    now_ms
        .checked_sub(envelope.enveloped_at_ms)
        .is_some_and(|age| age <= MAX_ENVELOPE_AGE.as_millis() as u64)
}

/// Whether the same call may succeed later. libsignal passes on errors of our own storage, which
/// [`signal_storage`](crate::signal_storage) marks as "storage".
fn is_storage_error(error: &LotlError) -> bool {
    matches!(
        error,
        LotlError::Database(_)
            | LotlError::Storage(_)
            | LotlError::SignalProtocol(SignalProtocolError::InvalidState("storage", _))
    )
}

fn parse_key(nostr_pubkey: &str) -> Result<PublicKey> {
    PublicKey::from_hex(nostr_pubkey)
        .map_err(|e| LotlError::Crypto(format!("Invalid Nostr public key: {}", e)))
}

fn unix_time_ms() -> Result<u64> {
    Ok(unix_time()?.as_millis() as u64)
}
