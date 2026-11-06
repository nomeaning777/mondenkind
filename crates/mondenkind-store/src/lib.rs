//! Mondenkind Store
//!
//! Durable state of a ProxyBox: the definitions (permission sets, users, groups,
//! environments) that the policy is built from, and the permission requests with their
//! history. The store is the source of truth; the policy in memory is rebuilt from it.
//!
//! SQLite today, in one file. Nothing of SQLite shows in the API, so that another database
//! can take its place behind the same methods.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OpenFlags};

mod definitions;
mod requests;
mod schema;

pub use definitions::{Contacts, Definitions};
pub use requests::{ChannelMessage, RecordedEvent};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),
    /// A row holds something the model cannot represent, for example a permission kind
    /// written by a newer version.
    #[error("{table}: {problem}")]
    Corrupt {
        table: &'static str,
        problem: String,
    },
    #[error(
        "the store was written by a newer version (schema {found}, this version knows {known})"
    )]
    TooNew { found: i32, known: i32 },
}

/// A handle to the store. Cheap to share by reference; one connection, used in turn.
pub struct Store {
    connection: Mutex<Connection>,
}

impl Store {
    /// Opens the store at `path`, creating and upgrading it as needed.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;
        Self::prepare(connection)
    }

    /// A store that lives only as long as the process; for tests.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::prepare(Connection::open_in_memory()?)
    }

    fn prepare(connection: Connection) -> Result<Self, StoreError> {
        // Durability over speed: approvals must survive a crash right after they were made.
        connection.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;",
        )?;
        schema::migrate(&connection)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    fn with<T>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut connection = self
            .connection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f(&mut connection)
    }

    /// Everything the policy is built from.
    pub fn definitions(&self) -> Result<Definitions, StoreError> {
        self.with(definitions::read)
    }

    /// Replaces every definition with `definitions`, in one transaction.
    pub fn replace_definitions(&self, definitions: &Definitions) -> Result<(), StoreError> {
        self.with(|connection| {
            let transaction = connection.transaction()?;
            definitions::replace(&transaction, definitions)?;
            transaction.commit()?;
            Ok(())
        })
    }

    /// Every request ever recorded, oldest first.
    pub fn requests(&self) -> Result<Vec<mondenkind_core::PermissionRequest>, StoreError> {
        self.with(requests::read_all)
    }

    /// Writes `request` as it now stands and appends its current state to the history.
    /// Call it after every transition; `now` is when the transition was recorded.
    pub fn record_request(
        &self,
        request: &mondenkind_core::PermissionRequest,
        now: jiff::Timestamp,
    ) -> Result<(), StoreError> {
        self.with(|connection| {
            let transaction = connection.transaction()?;
            requests::record(&transaction, request, now)?;
            transaction.commit()?;
            Ok(())
        })
    }

    /// The history of one request, oldest first.
    pub fn events(
        &self,
        request: &mondenkind_core::RequestId,
    ) -> Result<Vec<RecordedEvent>, StoreError> {
        self.with(|connection| requests::events(connection, request))
    }

    /// Every message posted about a request, by request.
    pub fn channel_messages(
        &self,
    ) -> Result<std::collections::BTreeMap<mondenkind_core::RequestId, ChannelMessage>, StoreError>
    {
        self.with(requests::read_messages)
    }

    /// Remembers that `message` was posted about `request` on `channel`.
    pub fn set_channel_message(
        &self,
        request: &mondenkind_core::RequestId,
        message: &ChannelMessage,
    ) -> Result<(), StoreError> {
        self.with(|connection| requests::set_message(connection, request, message))
    }

    /// Runs raw SQL; for tests that want to plant rows the API would not write.
    #[cfg(test)]
    pub(crate) fn execute(&self, sql: &str) -> Result<(), StoreError> {
        self.with(|connection| {
            connection.execute_batch(sql)?;
            Ok(())
        })
    }
}

/// A corrupt-row error for `table`.
fn corrupt(table: &'static str, problem: impl ToString) -> StoreError {
    StoreError::Corrupt {
        table,
        problem: problem.to_string(),
    }
}
