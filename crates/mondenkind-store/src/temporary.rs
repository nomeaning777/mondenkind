//! The values of temporary secrets: what a request that declares one was given, sealed with
//! ProxyBox's key (this crate never sees a value in the clear), kept while the request is in
//! force. The rest of such a secret (whose it is, its name, where it goes) is the request's,
//! and is kept with it.

use jiff::Timestamp;
use mondenkind_core::{RequestId, UserId};
use rusqlite::{Connection, params};

use crate::{StoreError, corrupt};

/// A temporary secret's value, as given for the request that declares it.
#[derive(Clone, PartialEq, Eq)]
pub struct TemporarySecret {
    pub request: RequestId,
    pub nonce: Vec<u8>,
    /// The value, sealed for the secret it is: the request's owner's, under the name the
    /// request declares.
    pub sealed: Vec<u8>,
    pub filled_at: Timestamp,
    /// Who gave it.
    pub filled_by: UserId,
}

/// Says which request's it is, never what is sealed.
impl std::fmt::Debug for TemporarySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TemporarySecret")
            .field("request", &self.request)
            .field("filled_at", &self.filled_at)
            .field("filled_by", &self.filled_by)
            .finish_non_exhaustive()
    }
}

/// Keeps `secret`. A request is given one value: another for the same request is an error.
pub(crate) fn put(connection: &Connection, secret: &TemporarySecret) -> Result<(), StoreError> {
    connection.execute(
        "INSERT INTO temporary_secrets (request_id, nonce, sealed, filled_at, filled_by)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            secret.request.as_str(),
            secret.nonce,
            secret.sealed,
            secret.filled_at.to_string(),
            secret.filled_by.as_str(),
        ],
    )?;
    Ok(())
}

pub(crate) fn all(connection: &Connection) -> Result<Vec<TemporarySecret>, StoreError> {
    let mut statement = connection.prepare(
        "SELECT request_id, nonce, sealed, filled_at, filled_by
         FROM temporary_secrets ORDER BY request_id",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            row.get::<_, Vec<u8>>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
        ))
    })?;
    let mut secrets = Vec::new();
    for row in rows {
        let (request, nonce, sealed, at, by) = row?;
        let bad = |problem: String| corrupt("temporary_secrets", problem);
        secrets.push(TemporarySecret {
            request: RequestId::new(request.as_str())
                .map_err(|e| bad(format!("request {request:?}: {e}")))?,
            nonce,
            sealed,
            filled_at: at
                .parse()
                .map_err(|e| bad(format!("filled_at {at:?}: {e}")))?,
            filled_by: UserId::new(by.as_str()).map_err(|e| bad(format!("{by:?}: {e}")))?,
        });
    }
    Ok(secrets)
}

/// Forgets the value of `request`'s secret; whether there was one.
pub(crate) fn delete(connection: &Connection, request: &RequestId) -> Result<bool, StoreError> {
    let gone = connection.execute(
        "DELETE FROM temporary_secrets WHERE request_id = ?1",
        params![request.as_str()],
    )?;
    Ok(gone > 0)
}
