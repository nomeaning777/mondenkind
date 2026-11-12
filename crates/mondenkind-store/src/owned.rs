//! Secrets their owners store through ProxyBox: the kind and its configuration as the owner
//! said, and the value sealed with ProxyBox's key (`SecretSource::Stored`); this crate never
//! sees a value in the clear. A definitions file declares the other secrets, which stay in
//! `secrets`.

use jiff::Timestamp;
use mondenkind_core::{Principal, SecretName, UserId};
use rusqlite::{Connection, params};

use crate::definitions::{principal_from_row, principal_row};
use crate::{SecretKind, SecretSource, SecretSpec, StoreError, corrupt};

/// A secret its owner stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedSecret {
    pub owner: Principal,
    pub name: SecretName,
    /// Its source is `SecretSource::Stored`.
    pub spec: SecretSpec,
    pub updated_at: Timestamp,
    /// The person who stored it last.
    pub updated_by: UserId,
}

pub(crate) fn put(connection: &Connection, secret: &OwnedSecret) -> Result<(), StoreError> {
    let SecretSource::Stored { nonce, sealed } = &secret.spec.source else {
        return Err(corrupt("owned_secrets", "only sealed values are stored"));
    };
    let (owner_kind, owner_id) = principal_row(&secret.owner);
    let (kind, config) = secret.spec.kind.to_parts();
    connection.execute(
        "INSERT INTO owned_secrets (owner_kind, owner_id, name, kind, config, description, nonce, sealed, updated_at, updated_by, readable)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT (owner_kind, owner_id, name) DO UPDATE SET
             kind = excluded.kind, config = excluded.config, description = excluded.description,
             nonce = excluded.nonce, sealed = excluded.sealed, readable = excluded.readable,
             updated_at = excluded.updated_at, updated_by = excluded.updated_by",
        params![
            owner_kind,
            owner_id,
            secret.name.as_str(),
            kind,
            config,
            secret.spec.description,
            nonce,
            sealed,
            secret.updated_at.to_string(),
            secret.updated_by.as_str(),
            secret.spec.readable,
        ],
    )?;
    Ok(())
}

pub(crate) fn all(connection: &Connection) -> Result<Vec<OwnedSecret>, StoreError> {
    let mut statement = connection.prepare(
        "SELECT owner_kind, owner_id, name, kind, config, description, nonce, sealed, updated_at, updated_by, readable
         FROM owned_secrets ORDER BY owner_kind, owner_id, name",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, String>(5)?,
            row.get::<_, Vec<u8>>(6)?,
            row.get::<_, Vec<u8>>(7)?,
            row.get::<_, String>(8)?,
            row.get::<_, String>(9)?,
            row.get::<_, bool>(10)?,
        ))
    })?;
    let mut secrets = Vec::new();
    for row in rows {
        let (
            owner_kind,
            owner_id,
            name,
            kind,
            config,
            description,
            nonce,
            sealed,
            at,
            by,
            readable,
        ) = row?;
        let bad = |problem: String| corrupt("owned_secrets", problem);
        secrets.push(OwnedSecret {
            owner: principal_from_row("owned_secrets", &owner_kind, &owner_id)?,
            name: SecretName::new(name.as_str()).map_err(|e| bad(format!("{name:?}: {e}")))?,
            spec: SecretSpec {
                kind: SecretKind::from_parts(&kind, &config).map_err(|e| bad(e.to_string()))?,
                source: SecretSource::Stored { nonce, sealed },
                description,
                readable,
            },
            updated_at: at
                .parse()
                .map_err(|e| bad(format!("updated_at {at:?}: {e}")))?,
            updated_by: UserId::new(by.as_str()).map_err(|e| bad(format!("{by:?}: {e}")))?,
        });
    }
    Ok(secrets)
}

/// Replaces `owner`'s `name`'s sealed value while its nonce is still `old_nonce`.
pub(crate) fn renew(
    connection: &Connection,
    owner: &Principal,
    name: &SecretName,
    old_nonce: &[u8],
    nonce: &[u8],
    sealed: &[u8],
) -> Result<bool, StoreError> {
    let (owner_kind, owner_id) = principal_row(owner);
    let renewed = connection.execute(
        "UPDATE owned_secrets SET nonce = ?5, sealed = ?6
         WHERE owner_kind = ?1 AND owner_id = ?2 AND name = ?3 AND nonce = ?4",
        params![
            owner_kind,
            owner_id,
            name.as_str(),
            old_nonce,
            nonce,
            sealed
        ],
    )?;
    Ok(renewed > 0)
}

/// Makes `owner`'s `name` one that is never handed out again; whether it was readable. There
/// is no way back but storing a new value.
pub(crate) fn conceal(
    connection: &Connection,
    owner: &Principal,
    name: &SecretName,
) -> Result<bool, StoreError> {
    let (owner_kind, owner_id) = principal_row(owner);
    let changed = connection.execute(
        "UPDATE owned_secrets SET readable = 0
         WHERE owner_kind = ?1 AND owner_id = ?2 AND name = ?3 AND readable <> 0",
        params![owner_kind, owner_id, name.as_str()],
    )?;
    Ok(changed > 0)
}

pub(crate) fn delete(
    connection: &Connection,
    owner: &Principal,
    name: &SecretName,
) -> Result<bool, StoreError> {
    let (owner_kind, owner_id) = principal_row(owner);
    let gone = connection.execute(
        "DELETE FROM owned_secrets WHERE owner_kind = ?1 AND owner_id = ?2 AND name = ?3",
        params![owner_kind, owner_id, name.as_str()],
    )?;
    Ok(gone > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    fn secret(owner: &str, name: &str, sealed: &[u8]) -> OwnedSecret {
        OwnedSecret {
            owner: owner.parse().unwrap(),
            name: SecretName::new(name).unwrap(),
            spec: SecretSpec {
                kind: SecretKind::GithubToken,
                source: SecretSource::Stored {
                    nonce: vec![7; 12],
                    sealed: sealed.to_vec(),
                },
                description: "my token".into(),
                readable: false,
            },
            updated_at: "2026-11-10T12:00:00Z".parse().unwrap(),
            updated_by: UserId::new("alice").unwrap(),
        }
    }

    #[test]
    fn owned_secrets_round_trip_are_replaced_and_go() {
        let store = Store::open_in_memory().unwrap();
        let first = secret("user:alice", "github", b"sealed-1");
        store.put_owned_secret(&first).unwrap();
        store
            .put_owned_secret(&secret("group:infra", "github", b"sealed-x"))
            .unwrap();
        assert_eq!(store.owned_secrets().unwrap().len(), 2);
        // Stored again: replaced, not added.
        let mut second = secret("user:alice", "github", b"sealed-2");
        second.spec.kind = SecretKind::Opaque;
        store.put_owned_secret(&second).unwrap();
        let all = store.owned_secrets().unwrap();
        assert_eq!(all.len(), 2);
        let alice = all
            .iter()
            .find(|s| s.owner.to_string() == "user:alice")
            .unwrap();
        assert_eq!(alice, &second);
        // Gone, once.
        let owner: Principal = "user:alice".parse().unwrap();
        let name = SecretName::new("github").unwrap();
        assert!(store.delete_owned_secret(&owner, &name).unwrap());
        assert!(!store.delete_owned_secret(&owner, &name).unwrap());
        assert_eq!(store.owned_secrets().unwrap().len(), 1);
        // A file-backed spec is no owned secret.
        let mut file = secret("user:alice", "x", b"");
        file.spec.source = SecretSource::File("/x".into());
        assert!(store.put_owned_secret(&file).is_err());
    }

    #[test]
    fn a_readable_secret_can_only_stop_being_one() {
        let store = Store::open_in_memory().unwrap();
        let mut stored = secret("user:alice", "github", b"sealed-1");
        stored.spec.readable = true;
        store.put_owned_secret(&stored).unwrap();
        assert!(store.owned_secrets().unwrap()[0].spec.readable);
        let owner: Principal = "user:alice".parse().unwrap();
        let name = SecretName::new("github").unwrap();
        assert!(store.conceal_owned_secret(&owner, &name).unwrap());
        assert!(!store.owned_secrets().unwrap()[0].spec.readable);
        // Once, and only for a secret there is.
        assert!(!store.conceal_owned_secret(&owner, &name).unwrap());
        let other = SecretName::new("other").unwrap();
        assert!(!store.conceal_owned_secret(&owner, &other).unwrap());
        // A renewal leaves it as it is.
        store
            .renew_owned_secret(&owner, &name, &[7; 12], &[8; 12], b"sealed-2")
            .unwrap();
        assert!(!store.owned_secrets().unwrap()[0].spec.readable);
    }

    #[test]
    fn a_renewal_replaces_only_the_value_it_was_made_from() {
        let store = Store::open_in_memory().unwrap();
        let stored = secret("user:alice", "github", b"sealed-1");
        store.put_owned_secret(&stored).unwrap();
        let owner: Principal = "user:alice".parse().unwrap();
        let name = SecretName::new("github").unwrap();
        let old = vec![7; 12];
        assert!(
            store
                .renew_owned_secret(&owner, &name, &old, &[8; 12], b"sealed-2")
                .unwrap()
        );
        let renewed = &store.owned_secrets().unwrap()[0];
        assert_eq!(
            renewed.spec.source,
            SecretSource::Stored {
                nonce: vec![8; 12],
                sealed: b"sealed-2".to_vec()
            }
        );
        // Who stored it, and when, stay: ProxyBox renewed it, nobody stored anything.
        assert_eq!(renewed.updated_at, stored.updated_at);
        assert_eq!(renewed.updated_by, stored.updated_by);
        // Made from a value replaced since: nothing happens.
        assert!(
            !store
                .renew_owned_secret(&owner, &name, &old, &[9; 12], b"sealed-3")
                .unwrap()
        );
        assert_eq!(
            store.owned_secrets().unwrap()[0].spec.source,
            renewed.spec.source
        );
    }
}
