//! Where the next message subscription must start

use crate::error::Result;
use crate::integrations::nostr::{envelope::NOSTR_TIMESTAMP_JITTER, session::unix_time, storage};
use crate::Lotl;

impl Lotl {
    /// Records that a relay has delivered every message it had stored for us
    ///
    /// # Arguments
    /// * `subscribed_at` - When the completed subscription was opened, in seconds since the Unix
    ///   epoch. Not when it completed, because another relay may have received messages meanwhile.
    pub fn record_nostr_sync(&self, subscribed_at: u64) -> Result<()> {
        let conn = self.connection();
        let conn = conn.lock().unwrap();
        storage::store_sync_time(&conn, subscribed_at)
    }

    /// Returns the `since` value for a message subscription, in seconds since the Unix epoch
    ///
    /// It lies [`NOSTR_TIMESTAMP_JITTER`] before the last sync, because senders move the public
    /// timestamps of their events into the past. Returns `None` before the first sync, when the
    /// app must ask for everything.
    pub fn nostr_subscription_start(&self) -> Result<Option<u64>> {
        let synced_at = {
            let conn = self.connection();
            let conn = conn.lock().unwrap();
            storage::get_sync_time(&conn)?
        };
        // The clock may have run ahead when the time was recorded
        let now = unix_time()?.as_secs();
        Ok(synced_at.map(|at| at.min(now).saturating_sub(NOSTR_TIMESTAMP_JITTER.as_secs())))
    }
}
