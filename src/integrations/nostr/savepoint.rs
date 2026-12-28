//! Database changes that happen together or not at all

use crate::error::Result;
use rusqlite::Connection;
use std::sync::{Arc, Mutex, PoisonError};

/// Undoes all database changes since it was created, unless [`commit`](Self::commit) is called
///
/// Unlike a transaction, a savepoint also works inside a transaction that the app has started.
pub(crate) struct Savepoint {
    connection: Arc<Mutex<Connection>>,
    is_committed: bool,
}

impl Savepoint {
    pub fn begin(connection: Arc<Mutex<Connection>>) -> Result<Self> {
        connection.lock().unwrap().execute_batch("SAVEPOINT lotl")?;
        Ok(Self { connection, is_committed: false })
    }

    pub fn commit(mut self) -> Result<()> {
        self.connection.lock().unwrap().execute_batch("RELEASE lotl")?;
        self.is_committed = true;
        Ok(())
    }
}

impl Drop for Savepoint {
    fn drop(&mut self) {
        if self.is_committed {
            return;
        }
        // A panic elsewhere must not keep the unfinished changes
        let connection = self.connection.lock().unwrap_or_else(PoisonError::into_inner);
        // After some errors, SQLite has already undone the whole transaction by itself
        if !connection.is_autocommit() {
            // Failing to undo leaves the transaction open, and SQLite undoes it at the next start
            let _ = connection.execute_batch("ROLLBACK TO lotl; RELEASE lotl");
        }
    }
}
