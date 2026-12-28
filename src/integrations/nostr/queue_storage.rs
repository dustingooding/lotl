//! Storage for messages that wait until a relay accepts them

use crate::error::Result;
use crate::integrations::nostr::types::NostrQueuedMessage;
use rusqlite::{Connection, OptionalExtension, Row};

const COLUMNS: &str = "id, recipient, reference, queued_at_ms, plaintext, payload, event_id,
                       event_json, enveloped_at_ms";

/// Message together with what is needed to send it
pub(crate) struct QueueEntry {
    pub id: i64,
    pub recipient: String,
    pub reference: Option<String>,
    pub queued_at_ms: u64,
    pub content: QueuedContent,
}

pub(crate) enum QueuedContent {
    Plaintext(Vec<u8>),
    Encrypted(Envelope),
}

/// Encrypted message in the event that carries it
pub(crate) struct Envelope {
    /// Goes unchanged into a new event if this one gets too old
    pub payload: Vec<u8>,
    pub event_id: String,
    pub event_json: String,
    /// When the event was really created. Its public date is randomized.
    pub enveloped_at_ms: u64,
}

impl From<QueueEntry> for NostrQueuedMessage {
    fn from(entry: QueueEntry) -> Self {
        let (plaintext, event_id) = match entry.content {
            QueuedContent::Plaintext(plaintext) => (Some(plaintext), None),
            QueuedContent::Encrypted(envelope) => (None, Some(envelope.event_id)),
        };
        Self {
            queue_id: entry.id,
            recipient: entry.recipient,
            reference: entry.reference,
            queued_at_ms: entry.queued_at_ms,
            plaintext,
            event_id,
        }
    }
}

pub(crate) fn init_queue_table(conn: &Connection) -> Result<()> {
    conn.execute(
        "CREATE TABLE IF NOT EXISTS nostr_outgoing_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recipient TEXT NOT NULL,
            reference TEXT,
            queued_at_ms INTEGER NOT NULL,
            plaintext BLOB,
            payload BLOB,
            event_id TEXT,
            event_json TEXT,
            enveloped_at_ms INTEGER,
            CHECK ((plaintext IS NULL) <> (payload IS NULL))
        )",
        [],
    )?;
    Ok(())
}

pub(crate) fn insert(
    conn: &Connection,
    recipient: &str,
    reference: Option<&str>,
    plaintext: &[u8],
    now_ms: u64,
) -> Result<i64> {
    conn.execute(
        "INSERT INTO nostr_outgoing_messages (recipient, reference, queued_at_ms, plaintext)
         VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![recipient, reference, now_ms, plaintext],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Returns every message, oldest first
pub(crate) fn get_all(conn: &Connection) -> Result<Vec<QueueEntry>> {
    let mut stmt =
        conn.prepare(&format!("SELECT {COLUMNS} FROM nostr_outgoing_messages ORDER BY id"))?;
    let entries = stmt.query_map([], read_entry)?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(entries)
}

/// Stores the event that carries a message, and deletes the plaintext
pub(crate) fn store_envelope(conn: &Connection, id: i64, envelope: &Envelope) -> Result<()> {
    conn.execute(
        "UPDATE nostr_outgoing_messages
         SET plaintext = NULL, payload = ?1, event_id = ?2, event_json = ?3, enveloped_at_ms = ?4
         WHERE id = ?5",
        rusqlite::params![
            envelope.payload,
            envelope.event_id,
            envelope.event_json,
            envelope.enveloped_at_ms,
            id
        ],
    )?;
    Ok(())
}

/// Changes the recipient of messages that are not encrypted yet, and returns their number
pub(crate) fn redirect(conn: &Connection, from: &str, to: &str) -> Result<usize> {
    let count = conn.execute(
        "UPDATE nostr_outgoing_messages SET recipient = ?2
         WHERE recipient = ?1 AND payload IS NULL",
        [from, to],
    )?;
    Ok(count)
}

pub(crate) fn delete(conn: &Connection, id: i64) -> Result<()> {
    conn.execute("DELETE FROM nostr_outgoing_messages WHERE id = ?1", [id])?;
    Ok(())
}

/// Removes and returns the message that an event carries, if it is still that event
pub(crate) fn take_by_event(conn: &Connection, event_id: &str) -> Result<Option<QueueEntry>> {
    let entry = conn
        .query_row(
            &format!("SELECT {COLUMNS} FROM nostr_outgoing_messages WHERE event_id = ?1"),
            [event_id],
            read_entry,
        )
        .optional()?;
    if let Some(entry) = &entry {
        delete(conn, entry.id)?;
    }
    Ok(entry)
}

/// Removes and returns every message for a recipient, oldest first
pub(crate) fn take_by_recipient(conn: &Connection, recipient: &str) -> Result<Vec<QueueEntry>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {COLUMNS} FROM nostr_outgoing_messages WHERE recipient = ?1 ORDER BY id"
    ))?;
    let entries = stmt.query_map([recipient], read_entry)?.collect::<rusqlite::Result<Vec<_>>>()?;
    conn.execute("DELETE FROM nostr_outgoing_messages WHERE recipient = ?1", [recipient])?;
    Ok(entries)
}

fn read_entry(row: &Row) -> rusqlite::Result<QueueEntry> {
    let content = match row.get("plaintext")? {
        Some(plaintext) => QueuedContent::Plaintext(plaintext),
        None => QueuedContent::Encrypted(Envelope {
            payload: row.get("payload")?,
            event_id: row.get("event_id")?,
            event_json: row.get("event_json")?,
            enveloped_at_ms: row.get("enveloped_at_ms")?,
        }),
    };
    Ok(QueueEntry {
        id: row.get("id")?,
        recipient: row.get("recipient")?,
        reference: row.get("reference")?,
        queued_at_ms: row.get("queued_at_ms")?,
        content,
    })
}
