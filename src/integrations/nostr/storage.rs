//! Nostr identity storage
//!
//! This module provides database storage for Nostr identity mappings,
//! linking Signal Protocol fingerprints to Nostr public keys.

#[cfg(feature = "nostr")]
use crate::error::Result;
#[cfg(feature = "nostr")]
use crate::integrations::nostr::{queue_storage, types::NostrBundleInfo};
#[cfg(feature = "nostr")]
use rusqlite::{Connection, OptionalExtension};
#[cfg(feature = "nostr")]
use std::time::Duration;

/// How long processed event IDs are remembered
///
/// Must exceed [`NOSTR_TIMESTAMP_JITTER`](super::NOSTR_TIMESTAMP_JITTER). A relay may deliver an
/// event again later than that, but its message no longer decrypts: the session has used up the
/// key. If the session was deleted, a message that opened it would decrypt again as long as its
/// signed prekey exists, so [`record_processed_event`] keeps events that are newer than that key.
#[cfg(feature = "nostr")]
const PROCESSED_EVENT_RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// How many announcements are remembered, not counting those from contacts
///
/// Anyone can publish announcements under any number of keys, so there must be a limit.
#[cfg(feature = "nostr")]
const MAX_REMEMBERED_ANNOUNCEMENTS: i64 = 10_000;

/// Identifies an announcement and its place in the order of its author's announcements
#[cfg(feature = "nostr")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AnnouncementRecord {
    pub author: String,
    pub event_id: String,
    pub created_at: u64,
}

/// Initializes Nostr-specific database tables
///
/// Creates the nostr_identities table with a foreign key relationship
/// to the contacts table. This ensures Nostr identities are automatically
/// cleaned up when contacts are deleted. Also creates these tables:
/// - nostr_processed_events detects redelivered events
/// - nostr_bundle_announcements holds the latest announcement from each author
/// - nostr_own_announcements holds our latest announcement and which keys it contains
/// - nostr_relay_announcements holds which of our announcements each relay accepted last
/// - nostr_accepted_announcements holds the date of our last announcement that a relay accepted
/// - nostr_relay_syncs holds the time of the last sync with each relay
///
/// # Arguments
/// * `conn` - SQLite database connection
///
/// # Returns
/// Ok(()) on success
#[cfg(feature = "nostr")]
pub fn init_nostr_tables(conn: &Connection) -> Result<()> {
    conn.execute(
        "CREATE TABLE IF NOT EXISTS nostr_identities (
            fingerprint TEXT PRIMARY KEY,
            nostr_pubkey TEXT UNIQUE NOT NULL,
            derivation_context TEXT NOT NULL,
            FOREIGN KEY (fingerprint) REFERENCES contacts(fingerprint) ON DELETE CASCADE
        )",
        [],
    )?;

    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_nostr_identities_pubkey
         ON nostr_identities(nostr_pubkey)",
        [],
    )?;

    conn.execute(
        "CREATE TABLE IF NOT EXISTS nostr_processed_events (
            event_id TEXT PRIMARY KEY,
            processed_at INTEGER NOT NULL
        )",
        [],
    )?;

    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_nostr_processed_events_processed_at
         ON nostr_processed_events(processed_at)",
        [],
    )?;

    conn.execute(
        "CREATE TABLE IF NOT EXISTS nostr_bundle_announcements (
            position INTEGER PRIMARY KEY AUTOINCREMENT,
            bundle_tag TEXT NOT NULL,
            author TEXT NOT NULL,
            event_id TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            UNIQUE (bundle_tag, author)
        )",
        [],
    )?;

    conn.execute(
        "CREATE TABLE IF NOT EXISTS nostr_own_announcements (
            bundle_tag TEXT PRIMARY KEY,
            author TEXT NOT NULL,
            event_id TEXT NOT NULL,
            event_json TEXT,
            signed_pre_key_id INTEGER,
            kyber_pre_key_id INTEGER,
            one_time_pre_key_used INTEGER NOT NULL DEFAULT 0
        )",
        [],
    )?;

    conn.execute(
        "CREATE TABLE IF NOT EXISTS nostr_relay_announcements (
            bundle_tag TEXT NOT NULL,
            relay TEXT NOT NULL,
            event_id TEXT NOT NULL,
            PRIMARY KEY (bundle_tag, relay)
        )",
        [],
    )?;

    conn.execute(
        "CREATE TABLE IF NOT EXISTS nostr_accepted_announcements (
            bundle_tag TEXT NOT NULL,
            author TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            PRIMARY KEY (bundle_tag, author)
        )",
        [],
    )?;

    conn.execute(
        "CREATE TABLE IF NOT EXISTS nostr_relay_syncs (
            relay TEXT PRIMARY KEY,
            synced_at INTEGER NOT NULL
        )",
        [],
    )?;

    migrate_from_single_relay(conn)?;
    queue_storage::init_queue_table(conn)
}

/// Replaces the tables from 0.5, which did not distinguish relays
///
/// The old sync time is dropped, because nobody knows which relay it belongs to. Announced bundles
/// are kept without their event, which was not stored, so they have to be announced again.
#[cfg(feature = "nostr")]
fn migrate_from_single_relay(conn: &Connection) -> Result<()> {
    let has_old_bundles = conn
        .prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'nostr_own_bundles'")?
        .exists([])?;
    if has_old_bundles {
        conn.execute(
            "INSERT OR IGNORE INTO nostr_own_announcements
             (bundle_tag, author, event_id, signed_pre_key_id, kyber_pre_key_id)
             SELECT bundle_tag, author, event_id, signed_pre_key_id, kyber_pre_key_id
             FROM nostr_own_bundles",
            [],
        )?;
    }
    conn.execute_batch(
        "DROP TABLE IF EXISTS nostr_own_bundles; DROP TABLE IF EXISTS nostr_message_sync",
    )?;
    Ok(())
}

/// Stores a Nostr identity mapping
///
/// Associates a Signal Protocol fingerprint with its derived Nostr public key
/// and the derivation context used. Uses INSERT OR REPLACE on the primary key
/// (fingerprint), but enforces the UNIQUE constraint on nostr_pubkey, so attempting
/// to store a different fingerprint with the same nostr_pubkey will fail.
///
/// # Arguments
/// * `conn` - SQLite database connection
/// * `fingerprint` - Signal Protocol identity fingerprint
/// * `nostr_pubkey` - Derived Nostr public key (hex encoded)
/// * `derivation_context` - HKDF context used for derivation
///
/// # Returns
/// Ok(()) on success, Error if the nostr_pubkey is already associated with a different fingerprint
#[cfg(feature = "nostr")]
pub fn store_nostr_identity(
    conn: &Connection,
    fingerprint: &str,
    nostr_pubkey: &str,
    derivation_context: &str,
) -> Result<()> {
    if let Some(existing_fingerprint) = get_fingerprint_by_nostr_pubkey(conn, nostr_pubkey)? {
        if existing_fingerprint != fingerprint {
            return Err(crate::error::LotlError::Storage(format!(
                "Nostr pubkey {} is already associated with fingerprint {}",
                nostr_pubkey, existing_fingerprint
            )));
        }
    }

    conn.execute(
        "INSERT OR REPLACE INTO nostr_identities (fingerprint, nostr_pubkey, derivation_context)
         VALUES (?1, ?2, ?3)",
        [fingerprint, nostr_pubkey, derivation_context],
    )?;
    Ok(())
}

/// Retrieves the Nostr public key for a given fingerprint
///
/// # Arguments
/// * `conn` - SQLite database connection
/// * `fingerprint` - Signal Protocol identity fingerprint
///
/// # Returns
/// Some(nostr_pubkey) if found, None otherwise
#[cfg(feature = "nostr")]
pub fn get_nostr_pubkey(conn: &Connection, fingerprint: &str) -> Result<Option<String>> {
    let mut stmt =
        conn.prepare("SELECT nostr_pubkey FROM nostr_identities WHERE fingerprint = ?1")?;

    let result = stmt.query_row([fingerprint], |row| row.get(0));

    match result {
        Ok(pubkey) => Ok(Some(pubkey)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Retrieves the fingerprint for a given Nostr public key
///
/// Performs reverse lookup from Nostr public key to Signal Protocol fingerprint.
///
/// # Arguments
/// * `conn` - SQLite database connection
/// * `nostr_pubkey` - Nostr public key (hex encoded)
///
/// # Returns
/// Some(fingerprint) if found, None otherwise
#[cfg(feature = "nostr")]
pub fn get_fingerprint_by_nostr_pubkey(
    conn: &Connection,
    nostr_pubkey: &str,
) -> Result<Option<String>> {
    let mut stmt =
        conn.prepare("SELECT fingerprint FROM nostr_identities WHERE nostr_pubkey = ?1")?;

    let result = stmt.query_row([nostr_pubkey], |row| row.get(0));

    match result {
        Ok(fingerprint) => Ok(Some(fingerprint)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Checks whether an event or payload was recorded by [`record_processed_event`]
#[cfg(feature = "nostr")]
pub(crate) fn is_event_processed(conn: &Connection, event_id: &str) -> Result<bool> {
    let mut stmt = conn.prepare("SELECT 1 FROM nostr_processed_events WHERE event_id = ?1")?;
    Ok(stmt.exists([event_id])?)
}

/// Remembers a processed event or payload, and forgets those older than the retention period
///
/// # Arguments
/// * `conn` - SQLite database connection
/// * `event_id` - Nostr event ID, or SHA-256 hash of a payload (hex encoded)
/// * `now` - Current Unix time in seconds
#[cfg(feature = "nostr")]
pub(crate) fn record_processed_event(conn: &Connection, event_id: &str, now: u64) -> Result<()> {
    let oldest_kept = now.saturating_sub(PROCESSED_EVENT_RETENTION.as_secs());
    conn.execute(
        "DELETE FROM nostr_processed_events WHERE processed_at < MIN(
             ?1, COALESCE((SELECT MIN(created_at) FROM signed_pre_keys), ?1)
         )",
        [oldest_kept as i64],
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO nostr_processed_events (event_id, processed_at) VALUES (?1, ?2)",
        rusqlite::params![event_id, now as i64],
    )?;
    Ok(())
}

/// Retrieves the announcement that [`record_announcement`] stored last for an author
#[cfg(feature = "nostr")]
pub(crate) fn get_latest_announcement(
    conn: &Connection,
    bundle_tag: &str,
    author: &str,
) -> Result<Option<AnnouncementRecord>> {
    let record = conn
        .query_row(
            "SELECT author, event_id, created_at FROM nostr_bundle_announcements
             WHERE bundle_tag = ?1 AND author = ?2",
            [bundle_tag, author],
            |row| {
                Ok(AnnouncementRecord {
                    author: row.get(0)?,
                    event_id: row.get(1)?,
                    created_at: row.get(2)?,
                })
            },
        )
        .optional()?;
    Ok(record)
}

/// Remembers an announcement as the latest from its author, and forgets the oldest from strangers
#[cfg(feature = "nostr")]
pub(crate) fn record_announcement(
    conn: &Connection,
    bundle_tag: &str,
    announcement: &AnnouncementRecord,
) -> Result<()> {
    let AnnouncementRecord { author, event_id, created_at } = announcement;
    if get_latest_announcement(conn, bundle_tag, author)?.as_ref() == Some(announcement) {
        return Ok(());
    }
    conn.execute(
        "INSERT OR REPLACE INTO nostr_bundle_announcements
         (bundle_tag, author, event_id, created_at) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![bundle_tag, author, event_id, created_at],
    )?;
    conn.execute(
        "DELETE FROM nostr_bundle_announcements
         WHERE position <= ?1 AND author NOT IN (SELECT nostr_pubkey FROM nostr_identities)",
        [conn.last_insert_rowid() - MAX_REMEMBERED_ANNOUNCEMENTS],
    )?;
    Ok(())
}

/// Our latest announcement, which every relay needs
#[cfg(feature = "nostr")]
pub(crate) struct OwnAnnouncement {
    pub event_id: String,
    /// Missing if the bundle was announced with 0.5
    pub event_json: Option<String>,
    pub keys: AnnouncedKeys,
}

#[cfg(feature = "nostr")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AnnouncedKeys {
    Newest,
    Outdated,
    /// The announcement withdraws the bundle
    None,
}

/// Remembers our latest announcement
///
/// # Arguments
/// * `bundle` - The announced bundle, or `None` if the announcement withdraws it
#[cfg(feature = "nostr")]
pub(crate) fn store_own_announcement(
    conn: &Connection,
    bundle_tag: &str,
    announcement: &AnnouncementRecord,
    event_json: &str,
    bundle: Option<&NostrBundleInfo>,
) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO nostr_own_announcements
         (bundle_tag, author, event_id, event_json, signed_pre_key_id, kyber_pre_key_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![
            bundle_tag,
            announcement.author,
            announcement.event_id,
            event_json,
            bundle.map(|bundle| bundle.signed_pre_key_id),
            bundle.map(|bundle| bundle.kyber_pre_key_id)
        ],
    )?;
    Ok(())
}

/// Replaces the event of our latest announcement by one that says the same
#[cfg(feature = "nostr")]
pub(crate) fn replace_own_event(
    conn: &Connection,
    bundle_tag: &str,
    event_id: &str,
    event_json: &str,
) -> Result<()> {
    conn.execute(
        "UPDATE nostr_own_announcements SET event_id = ?2, event_json = ?3 WHERE bundle_tag = ?1",
        [bundle_tag, event_id, event_json],
    )?;
    Ok(())
}

/// Retrieves our latest announcement, unless it belongs to an earlier identity
#[cfg(feature = "nostr")]
pub(crate) fn get_own_announcement(
    conn: &Connection,
    bundle_tag: &str,
    author: &str,
) -> Result<Option<OwnAnnouncement>> {
    let announcement = conn
        .query_row(
            "SELECT event_id, event_json, signed_pre_key_id IS NULL,
                    signed_pre_key_id = (SELECT MAX(id) FROM signed_pre_keys)
                    AND kyber_pre_key_id = (SELECT MAX(id) FROM kyber_pre_keys)
                    AND NOT one_time_pre_key_used
             FROM nostr_own_announcements WHERE bundle_tag = ?1 AND author = ?2",
            [bundle_tag, author],
            |row| {
                let keys = if row.get(2)? {
                    AnnouncedKeys::None
                } else if row.get::<_, Option<bool>>(3)?.unwrap_or(false) {
                    AnnouncedKeys::Newest
                } else {
                    AnnouncedKeys::Outdated
                };
                Ok(OwnAnnouncement { event_id: row.get(0)?, event_json: row.get(1)?, keys })
            },
        )
        .optional()?;
    Ok(announcement)
}

/// Remembers that a contact used up a one-time prekey, so the bundle must be replaced
#[cfg(feature = "nostr")]
pub(crate) fn mark_one_time_pre_key_used(conn: &Connection) -> Result<()> {
    conn.execute("UPDATE nostr_own_announcements SET one_time_pre_key_used = 1", [])?;
    Ok(())
}

/// Records that a relay holds an announcement. Does nothing if it is not our latest one.
#[cfg(feature = "nostr")]
pub(crate) fn record_announcement_accepted(
    conn: &Connection,
    relay: &str,
    event_id: &str,
) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO nostr_accepted_announcements (bundle_tag, author, created_at)
         SELECT bundle_tag, author, created_at FROM nostr_bundle_announcements
         WHERE event_id = ?1",
        [event_id],
    )?;
    conn.execute(
        "INSERT OR REPLACE INTO nostr_relay_announcements (bundle_tag, relay, event_id)
         SELECT bundle_tag, ?1, event_id FROM nostr_own_announcements WHERE event_id = ?2",
        [relay, event_id],
    )?;
    Ok(())
}

/// Checks whether [`record_announcement_accepted`] was called for an event and a relay
#[cfg(feature = "nostr")]
pub(crate) fn has_relay_accepted(conn: &Connection, relay: &str, event_id: &str) -> Result<bool> {
    let mut stmt =
        conn.prepare("SELECT 1 FROM nostr_relay_announcements WHERE relay = ?1 AND event_id = ?2")?;
    Ok(stmt.exists([relay, event_id])?)
}

/// Retrieves the date of the last announcement passed to [`record_announcement_accepted`]
#[cfg(feature = "nostr")]
pub(crate) fn get_accepted_announcement_time(
    conn: &Connection,
    bundle_tag: &str,
    author: &str,
) -> Result<Option<u64>> {
    let created_at = conn
        .query_row(
            "SELECT created_at FROM nostr_accepted_announcements
             WHERE bundle_tag = ?1 AND author = ?2",
            [bundle_tag, author],
            |row| row.get(0),
        )
        .optional()?;
    Ok(created_at)
}

/// Stores the time of the last sync with a relay, in seconds since the Unix epoch
#[cfg(feature = "nostr")]
pub(crate) fn store_sync_time(conn: &Connection, relay: &str, synced_at: u64) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO nostr_relay_syncs (relay, synced_at) VALUES (?1, ?2)",
        rusqlite::params![relay, synced_at],
    )?;
    Ok(())
}

/// Retrieves the time stored by [`store_sync_time`]
#[cfg(feature = "nostr")]
pub(crate) fn get_sync_time(conn: &Connection, relay: &str) -> Result<Option<u64>> {
    let synced_at = conn
        .query_row("SELECT synced_at FROM nostr_relay_syncs WHERE relay = ?1", [relay], |row| {
            row.get(0)
        })
        .optional()?;
    Ok(synced_at)
}

#[cfg(all(test, feature = "nostr"))]
mod tests {
    use super::*;
    use crate::signal_storage::SqliteSignedPreKeyStore;

    fn setup_test_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();

        conn.execute(
            "CREATE TABLE contacts (
                fingerprint TEXT PRIMARY KEY,
                signal_identity_key BLOB NOT NULL,
                user_alias TEXT,
                first_seen INTEGER NOT NULL,
                last_updated INTEGER NOT NULL
            )",
            [],
        )
        .unwrap();

        SqliteSignedPreKeyStore::create_tables(&conn).unwrap();
        init_nostr_tables(&conn).unwrap();
        conn
    }

    fn insert_test_contact(conn: &Connection, fingerprint: &str) {
        let identity_key = vec![0x42u8; 32];
        let now = 1234567890i64;

        conn.execute(
            "INSERT INTO contacts (fingerprint, signal_identity_key, first_seen, last_updated)
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![fingerprint, identity_key, now, now],
        )
        .unwrap();
    }

    #[test]
    fn test_init_nostr_tables() {
        let conn = Connection::open_in_memory().unwrap();

        conn.execute(
            "CREATE TABLE contacts (
                fingerprint TEXT PRIMARY KEY,
                signal_identity_key BLOB NOT NULL,
                user_alias TEXT,
                first_seen INTEGER NOT NULL,
                last_updated INTEGER NOT NULL
            )",
            [],
        )
        .unwrap();

        let result = init_nostr_tables(&conn);
        assert!(result.is_ok());

        let table_exists: bool = conn
            .query_row(
                "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='table' AND name='nostr_identities'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(table_exists);
    }

    #[test]
    fn test_store_and_get_nostr_identity() {
        let conn = setup_test_db();
        let fingerprint = "test_fingerprint";
        let nostr_pubkey = "npub1test123";
        let context = "test_context";

        insert_test_contact(&conn, fingerprint);

        let store_result = store_nostr_identity(&conn, fingerprint, nostr_pubkey, context);
        assert!(store_result.is_ok());

        let retrieved_pubkey = get_nostr_pubkey(&conn, fingerprint).unwrap();
        assert_eq!(retrieved_pubkey, Some(nostr_pubkey.to_string()));
    }

    #[test]
    fn test_get_nostr_pubkey_not_found() {
        let conn = setup_test_db();
        let result = get_nostr_pubkey(&conn, "nonexistent").unwrap();
        assert_eq!(result, None);
    }

    #[test]
    fn test_get_fingerprint_by_nostr_pubkey() {
        let conn = setup_test_db();
        let fingerprint = "test_fingerprint";
        let nostr_pubkey = "npub1test123";
        let context = "test_context";

        insert_test_contact(&conn, fingerprint);
        store_nostr_identity(&conn, fingerprint, nostr_pubkey, context).unwrap();

        let retrieved_fingerprint = get_fingerprint_by_nostr_pubkey(&conn, nostr_pubkey).unwrap();
        assert_eq!(retrieved_fingerprint, Some(fingerprint.to_string()));
    }

    #[test]
    fn test_get_fingerprint_by_nostr_pubkey_not_found() {
        let conn = setup_test_db();
        let result = get_fingerprint_by_nostr_pubkey(&conn, "nonexistent").unwrap();
        assert_eq!(result, None);
    }

    #[test]
    fn test_store_nostr_identity_replace() {
        let conn = setup_test_db();
        let fingerprint = "test_fingerprint";
        let nostr_pubkey1 = "npub1test123";
        let nostr_pubkey2 = "npub1test456";
        let context = "test_context";

        insert_test_contact(&conn, fingerprint);

        store_nostr_identity(&conn, fingerprint, nostr_pubkey1, context).unwrap();
        let retrieved1 = get_nostr_pubkey(&conn, fingerprint).unwrap();
        assert_eq!(retrieved1, Some(nostr_pubkey1.to_string()));

        store_nostr_identity(&conn, fingerprint, nostr_pubkey2, context).unwrap();
        let retrieved2 = get_nostr_pubkey(&conn, fingerprint).unwrap();
        assert_eq!(retrieved2, Some(nostr_pubkey2.to_string()));
    }

    #[test]
    fn test_cascade_delete() {
        let conn = setup_test_db();
        let fingerprint = "test_fingerprint";
        let nostr_pubkey = "npub1test123";
        let context = "test_context";

        insert_test_contact(&conn, fingerprint);
        store_nostr_identity(&conn, fingerprint, nostr_pubkey, context).unwrap();

        let retrieved = get_nostr_pubkey(&conn, fingerprint).unwrap();
        assert!(retrieved.is_some());

        conn.execute("DELETE FROM contacts WHERE fingerprint = ?1", [fingerprint]).unwrap();

        let after_delete = get_nostr_pubkey(&conn, fingerprint).unwrap();
        assert_eq!(after_delete, None);
    }

    #[test]
    fn test_unique_nostr_pubkey_constraint() {
        let conn = setup_test_db();
        let fingerprint1 = "fingerprint1";
        let fingerprint2 = "fingerprint2";
        let nostr_pubkey = "npub1test123";
        let context = "test_context";

        insert_test_contact(&conn, fingerprint1);
        insert_test_contact(&conn, fingerprint2);

        store_nostr_identity(&conn, fingerprint1, nostr_pubkey, context).unwrap();

        let result = store_nostr_identity(&conn, fingerprint2, nostr_pubkey, context);
        assert!(result.is_err());
    }

    #[test]
    fn processed_event_is_remembered() {
        let conn = setup_test_db();

        record_processed_event(&conn, "event", 1_000).unwrap();
        record_processed_event(&conn, "event", 1_001).unwrap();

        assert!(is_event_processed(&conn, "event").unwrap());
        assert!(!is_event_processed(&conn, "other").unwrap());
    }

    #[test]
    fn processed_events_are_forgotten_after_the_retention_period() {
        let conn = setup_test_db();
        let retention = PROCESSED_EVENT_RETENTION.as_secs();
        record_processed_event(&conn, "expired", 1_000).unwrap();
        record_processed_event(&conn, "recent", 1_001).unwrap();

        record_processed_event(&conn, "new", 1_001 + retention).unwrap();

        assert!(!is_event_processed(&conn, "expired").unwrap());
        assert!(is_event_processed(&conn, "recent").unwrap());
        assert!(is_event_processed(&conn, "new").unwrap());
    }

    #[test]
    fn announcements_from_strangers_are_forgotten_when_there_are_too_many() {
        let conn = setup_test_db();
        insert_test_contact(&conn, "fingerprint");
        store_nostr_identity(&conn, "fingerprint", "contact", "test_context").unwrap();
        let record = |author: &str| {
            let announcement = AnnouncementRecord {
                author: author.to_string(),
                event_id: "event".to_string(),
                created_at: 1_000,
            };
            record_announcement(&conn, "tag", &announcement).unwrap();
        };
        let is_remembered =
            |author| get_latest_announcement(&conn, "tag", author).unwrap().is_some();
        record("contact");
        record("first");
        record("second");
        conn.execute(
            "UPDATE sqlite_sequence SET seq = ?1 WHERE name = 'nostr_bundle_announcements'",
            [MAX_REMEMBERED_ANNOUNCEMENTS + 1],
        )
        .unwrap();

        record("newest");

        assert!(is_remembered("contact"));
        assert!(!is_remembered("first"));
        assert!(is_remembered("second"));
        assert!(is_remembered("newest"));
    }
}
