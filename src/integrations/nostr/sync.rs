//! Where the next message subscription on each relay must start

use crate::error::Result;
use crate::integrations::nostr::{
    envelope::NOSTR_TIMESTAMP_JITTER, relay::normalize_url, session::unix_time, storage,
};
use crate::Lotl;
use nostr::{Event, EventId, JsonUtil};
use std::collections::HashSet;

/// Finds out whether a relay has more stored messages than it delivered
///
/// Most relays deliver only the newest events that match a request. To get the others, repeat the
/// request with the same `since` and the `until` from [`next_until`](Self::next_until):
///
/// 1. Remember the time, and request the messages since
///    [`nostr_subscription_start`](Lotl::nostr_subscription_start) without `until`.
/// 2. When the relay has delivered its stored events, pass them to `next_until`.
/// 3. If it returns a time, request the events until then, and continue with step 2.
/// 4. If it returns `None`, pass the time from step 1 to
///    [`record_nostr_sync`](Lotl::record_nostr_sync).
///
/// Use a new pager for each relay and each sync.
#[derive(Debug)]
pub struct NostrHistoryPager {
    since: u64,
    until: u64,
    seen: HashSet<EventId>,
}

impl NostrHistoryPager {
    /// # Arguments
    /// * `since` - The `since` value of the requests, if they have one
    pub fn new(since: Option<u64>) -> Self {
        Self { since: since.unwrap_or(0), until: u64::MAX, seen: HashSet::new() }
    }

    /// Returns the `until` value for the next request, or `None` if the relay has delivered
    /// everything
    ///
    /// Several events can have the same second as the oldest one, so that second is requested again
    /// until it brings nothing new. If a relay stores more events from one second than it delivers
    /// per request, the others cannot be requested.
    ///
    /// # Arguments
    /// * `events` - JSON of every event that the relay delivered for the last request, also of
    ///   those that were received before. Malformed events are ignored.
    pub fn next_until(&mut self, events: &[String]) -> Option<u64> {
        let events: Vec<Event> = events
            .iter()
            .filter_map(|event| Event::from_json(event).ok())
            .filter(|event| event.created_at.as_u64() <= self.until)
            .collect();
        let oldest = events.iter().map(|event| event.created_at.as_u64()).min()?;
        let seen_before = self.seen.len();
        self.seen.extend(events.iter().map(|event| event.id));

        let has_new_events = self.seen.len() > seen_before;
        self.until = if has_new_events { oldest } else { oldest.checked_sub(1)? };
        (self.until >= self.since).then_some(self.until)
    }
}

impl Lotl {
    /// Records that a relay has delivered every message it had stored for us
    ///
    /// Call this only when the app has processed them all, because older ones are not requested
    /// again. The end of stored events (`EOSE`) is not enough: most relays deliver only the newest
    /// events per request, so the app must ask for older ones with `until`. Two traps:
    ///
    /// - Several events can have the same second as the oldest one received, so `until` must include
    ///   that second.
    /// - `subscribed_at` belongs to the first of these requests, not to the last.
    ///
    /// [`NostrHistoryPager`] decides when to ask again.
    ///
    /// # Arguments
    /// * `relay` - The relay's URL. Different spellings of the same URL are recognized.
    /// * `subscribed_at` - When the first request was opened, in seconds since the Unix epoch
    pub fn record_nostr_sync(&self, relay: &str, subscribed_at: u64) -> Result<()> {
        let relay = normalize_url(relay)?;
        let conn = self.connection();
        let conn = conn.lock().unwrap();
        storage::store_sync_time(&conn, &relay, subscribed_at)
    }

    /// Returns the `since` value for a message subscription on a relay, in seconds since the Unix
    /// epoch
    ///
    /// It lies [`NOSTR_TIMESTAMP_JITTER`] before the last sync with this relay, because senders
    /// move the public timestamps of their events into the past. Returns `None` before the first
    /// sync, when the app must ask for everything.
    pub fn nostr_subscription_start(&self, relay: &str) -> Result<Option<u64>> {
        let relay = normalize_url(relay)?;
        let synced_at = {
            let conn = self.connection();
            let conn = conn.lock().unwrap();
            storage::get_sync_time(&conn, &relay)?
        };
        // The clock may have run ahead when the time was recorded
        let now = unix_time()?.as_secs();
        Ok(synced_at.map(|at| at.min(now).saturating_sub(NOSTR_TIMESTAMP_JITTER.as_secs())))
    }
}
