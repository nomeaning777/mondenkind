//! The users at Warpgate that are ProxyBox's own: it made each of them, for one environment.
//!
//! A user of the same name is found at Warpgate by asking for the name. What is kept here is
//! what asking cannot tell: whether the user found is one ProxyBox made. A name may be taken
//! by somebody's user, who knows a password for it, and whoever gave that user a role would
//! give it to them. So ProxyBox keeps the users it made, with the id Warpgate knows each by,
//! and treats no other as its own.
//!
//! A user is noted before Warpgate is asked to make it, and its id when Warpgate has said
//! it. Between the two, a ProxyBox that stops leaves a row without an id, which says that
//! the user may be there already and that ProxyBox set out to make it.
//!
//! Whether a user found under the name then is that one, its mark tells
//! ([`WarpgateMark`]): a random value that is made here when the name is noted, and that
//! Warpgate is told with the user and nobody before. A user that bears it was made by
//! ProxyBox; one that does not was made by somebody else, under the same name. Where
//! Warpgate keeps a mark is for whoever makes the user to say.
//!
//! The rows are not tied to the definitions. A user outlives the environment it was made
//! for, and is then one to remove at Warpgate, which nothing could do for a user nobody
//! remembers.
//!
//! No key is kept: the key such a user logs in with is made anew whenever ProxyBox starts
//! and lives in its memory alone.

use jiff::Timestamp;
use mondenkind_core::{EnvironmentId, Principal};
use rusqlite::{Connection, params};

use crate::definitions::{principal_from_row, principal_row};
use crate::{StoreError, corrupt};

const TABLE: &str = "warpgate_users";

/// What ProxyBox knows a user it set out to make again by, where it could not note what
/// Warpgate knows the user by: a random value, one to a user. Nobody who was not told it
/// can say it, so a user at Warpgate that bears it was made by the one who noted it.
///
/// A mark is made when a user is noted and in no other way
/// ([`Store::begin_warpgate_user`](crate::Store::begin_warpgate_user)). It is written as
/// text, the same letters every time, which is what Warpgate is told and what is looked
/// for there; one that was written is read again with `parse`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WarpgateMark(uuid::Uuid);

impl WarpgateMark {
    /// A mark nobody has had, and nobody can guess.
    fn random() -> Self {
        Self(uuid::Uuid::new_v4())
    }
}

impl std::fmt::Display for WarpgateMark {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // In small letters with hyphens, whatever it was read from.
        write!(f, "{}", self.0.as_hyphenated())
    }
}

impl std::str::FromStr for WarpgateMark {
    type Err = uuid::Error;

    fn from_str(text: &str) -> Result<Self, uuid::Error> {
        text.parse().map(Self)
    }
}

/// A user at Warpgate that ProxyBox made, or has set out to make.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WarpgateUser {
    /// Its name at Warpgate, which no other row has: in small letters, since Warpgate takes
    /// names without regard to case. What else a name may be is for whoever makes the user
    /// to say.
    pub username: String,
    /// Whom it was made for: the environment, by its name, and whose that environment was.
    pub environment: EnvironmentId,
    pub owner: Principal,
    /// The mark it was noted with, which no other row has. While there is no id, a user
    /// found under the name is this one if it bears the mark, and somebody else's if it
    /// does not.
    pub mark: WarpgateMark,
    /// What Warpgate knows it by. None while ProxyBox has set out to make it and has not
    /// noted that Warpgate did.
    pub id: Option<uuid::Uuid>,
    /// When ProxyBox set out to make it.
    pub begun_at: Timestamp,
}

pub(crate) fn all(connection: &Connection) -> Result<Vec<WarpgateUser>, StoreError> {
    let mut statement = connection.prepare(
        "SELECT username, environment_id, owner_kind, owner_id, mark, user_id, begun_at
         FROM warpgate_users ORDER BY username",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, Option<String>>(5)?,
            row.get::<_, String>(6)?,
        ))
    })?;
    let mut users = Vec::new();
    for row in rows {
        let (username, environment, owner_kind, owner_id, mark, id, begun_at) = row?;
        let bad = |problem: String| corrupt(TABLE, format!("{username:?}: {problem}"));
        users.push(WarpgateUser {
            environment: EnvironmentId::new(environment.as_str())
                .map_err(|e| bad(format!("environment_id {environment:?}: {e}")))?,
            owner: principal_from_row(TABLE, &owner_kind, &owner_id)?,
            mark: mark
                .parse()
                .map_err(|e| bad(format!("mark {mark:?}: {e}")))?,
            id: id
                .map(|id| id.parse().map_err(|e| bad(format!("user_id {id:?}: {e}"))))
                .transpose()?,
            begun_at: begun_at
                .parse()
                .map_err(|e| bad(format!("begun_at {begun_at:?}: {e}")))?,
            username,
        });
    }
    Ok(users)
}

/// Notes that ProxyBox sets out to make a user of that name, with a mark made for it, and
/// gives the mark; none when the name is noted already, and the row there stays as it is,
/// with the mark it has.
pub(crate) fn begin(
    connection: &Connection,
    username: &str,
    environment: &EnvironmentId,
    owner: &Principal,
    at: Timestamp,
) -> Result<Option<WarpgateMark>, StoreError> {
    let (owner_kind, owner_id) = principal_row(owner);
    let mark = WarpgateMark::random();
    let noted = connection.execute(
        "INSERT INTO warpgate_users
             (username, environment_id, owner_kind, owner_id, mark, begun_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT (username) DO NOTHING",
        params![
            username,
            environment.as_str(),
            owner_kind,
            owner_id,
            mark.to_string(),
            at.to_string()
        ],
    )?;
    // A mark that was not noted is nobody's, and is not given out.
    Ok((noted > 0).then_some(mark))
}

/// Notes what Warpgate knows the user of that name by; false when the name is not noted, or
/// has an id already. An id is noted once: another one under the name would be another
/// user, and not the one ProxyBox made.
pub(crate) fn finish(
    connection: &Connection,
    username: &str,
    id: uuid::Uuid,
) -> Result<bool, StoreError> {
    let noted = connection.execute(
        "UPDATE warpgate_users SET user_id = ?2 WHERE username = ?1 AND user_id IS NULL",
        params![username, id.to_string()],
    )?;
    Ok(noted > 0)
}

/// Forgets the user of that name; whether it was noted.
pub(crate) fn forget(connection: &Connection, username: &str) -> Result<bool, StoreError> {
    let forgotten = connection.execute(
        "DELETE FROM warpgate_users WHERE username = ?1",
        params![username],
    )?;
    Ok(forgotten > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Definitions, Store};

    const DEV: &str = "mk.user.alice.dev";
    const BUILDER: &str = "mk.group.infra.builder-1";

    fn at(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    fn id(last: u8) -> uuid::Uuid {
        uuid::Uuid::from_u128(0x0193_0000_0000_7000_8000_0000_0000_0000 + u128::from(last))
    }

    /// A mark as one is written, for rows that are written by hand.
    const A_MARK: &str = "6d61726b-0000-4000-8000-000000000001";

    fn begin(
        store: &Store,
        username: &str,
        environment: &str,
        owner: &str,
    ) -> Option<WarpgateMark> {
        store
            .begin_warpgate_user(
                username,
                &EnvironmentId::new(environment).unwrap(),
                &owner.parse().unwrap(),
                at("2026-11-18T09:00:00Z"),
            )
            .unwrap()
    }

    #[test]
    fn a_user_is_noted_before_it_is_made_and_its_id_once_it_is() {
        let store = Store::open_in_memory().unwrap();
        assert_eq!(store.warpgate_users().unwrap(), []);

        // Set out to make: noted without an id, with a mark that is made for it and given.
        let dev = begin(&store, DEV, "dev", "user:alice").unwrap();
        let builder = begin(&store, BUILDER, "builder-1", "group:infra").unwrap();
        assert_ne!(dev, builder);
        let users = store.warpgate_users().unwrap();
        assert_eq!(
            users,
            [
                WarpgateUser {
                    username: BUILDER.to_owned(),
                    environment: EnvironmentId::new("builder-1").unwrap(),
                    owner: "group:infra".parse().unwrap(),
                    mark: builder,
                    id: None,
                    begun_at: at("2026-11-18T09:00:00Z"),
                },
                WarpgateUser {
                    username: DEV.to_owned(),
                    environment: EnvironmentId::new("dev").unwrap(),
                    owner: "user:alice".parse().unwrap(),
                    mark: dev,
                    id: None,
                    begun_at: at("2026-11-18T09:00:00Z"),
                },
            ]
        );

        // Made: the id Warpgate said, noted once. Another id under the name is not taken,
        // and neither is one for a name nobody noted.
        assert!(store.finish_warpgate_user(DEV, id(1)).unwrap());
        assert!(!store.finish_warpgate_user(DEV, id(2)).unwrap());
        assert!(!store.finish_warpgate_user(DEV, id(1)).unwrap());
        assert!(
            !store
                .finish_warpgate_user("mk.user.bob.dev", id(3))
                .unwrap()
        );
        let ids: Vec<_> = store
            .warpgate_users()
            .unwrap()
            .into_iter()
            .map(|user| (user.username, user.id))
            .collect();
        assert_eq!(
            ids,
            [(BUILDER.to_owned(), None), (DEV.to_owned(), Some(id(1)))]
        );

        // A name noted already stays as it is, whoever it is said to be for now, and no
        // mark is given for it: the user at Warpgate bears the one noted first.
        assert_eq!(begin(&store, DEV, "other", "group:infra"), None);
        let row = &store.warpgate_users().unwrap()[1];
        assert_eq!(row.environment.as_str(), "dev");
        assert_eq!(row.owner, "user:alice".parse().unwrap());
        assert_eq!(row.mark, dev);
        assert_eq!(row.id, Some(id(1)));

        // Forgotten: gone, and the name can be noted afresh, without the id it had and with
        // a mark of its own. A user that bears the old one is not this row's.
        assert!(store.forget_warpgate_user(DEV).unwrap());
        assert!(!store.forget_warpgate_user(DEV).unwrap());
        assert_eq!(store.warpgate_users().unwrap().len(), 1);
        let again = begin(&store, DEV, "dev", "user:alice").unwrap();
        assert_ne!(again, dev);
        let row = &store.warpgate_users().unwrap()[1];
        assert_eq!((row.mark, row.id), (again, None));
    }

    #[test]
    fn a_mark_is_made_for_each_user_and_read_again_as_it_was_written() {
        // Made as the user is noted: no two alike, in one store or in two.
        let store = Store::open_in_memory().unwrap();
        let mut marks: Vec<WarpgateMark> = (0..20)
            .map(|n| {
                let environment = format!("e{n}");
                let username = format!("mk.user.alice.{environment}");
                begin(&store, &username, &environment, "user:alice").unwrap()
            })
            .collect();
        let elsewhere = Store::open_in_memory().unwrap();
        marks.push(begin(&elsewhere, "mk.user.alice.e0", "e0", "user:alice").unwrap());
        let distinct: std::collections::HashSet<WarpgateMark> = marks.iter().copied().collect();
        assert_eq!(distinct.len(), 21);

        // Written as text one way: small letters and hyphens, a random one as these go.
        let written = marks[0].to_string();
        assert_eq!(written.len(), 36);
        assert!(
            written
                .chars()
                .all(|ch| matches!(ch, '0'..='9' | 'a'..='f' | '-')),
            "{written}"
        );
        assert_eq!(written.as_bytes()[14], b'4', "{written}");
        // Read again it is the same mark, from the text and from the store.
        assert_eq!(written.parse::<WarpgateMark>().unwrap(), marks[0]);
        assert_eq!(store.warpgate_users().unwrap()[0].mark, marks[0]);
        // However it was written, it is written in the one way from then on.
        let capitals: WarpgateMark = A_MARK.to_uppercase().parse().unwrap();
        assert_eq!(capitals.to_string(), A_MARK);
        for text in ["", "no-mark", "6d61726b-0000-4000-8000"] {
            assert!(text.parse::<WarpgateMark>().is_err(), "{text:?}");
        }
    }

    #[test]
    fn one_user_at_warpgate_is_one_row() {
        let store = Store::open_in_memory().unwrap();
        assert!(begin(&store, DEV, "dev", "user:alice").is_some());
        assert!(begin(&store, BUILDER, "builder-1", "group:infra").is_some());
        assert!(store.finish_warpgate_user(DEV, id(1)).unwrap());
        // The id of one user is not noted under another name: that would be Warpgate's
        // user under a new name, which is nothing ProxyBox did.
        assert!(matches!(
            store.finish_warpgate_user(BUILDER, id(1)),
            Err(StoreError::Database(_))
        ));
        assert_eq!(store.warpgate_users().unwrap()[0].id, None);

        // Nor is a name noted that Warpgate would take for one noted already, or no name.
        for name in ["MK.User.Alice.Dev", "mk.user.alice.Dev", ""] {
            let noted = store.begin_warpgate_user(
                name,
                &EnvironmentId::new("dev").unwrap(),
                &"user:alice".parse().unwrap(),
                at("2026-11-18T09:00:00Z"),
            );
            assert!(matches!(noted, Err(StoreError::Database(_))), "{name:?}");
        }
        assert_eq!(store.warpgate_users().unwrap().len(), 2);
    }

    #[test]
    fn a_user_outlives_the_definitions_it_was_made_under() {
        let store = Store::open_in_memory().unwrap();
        assert!(begin(&store, DEV, "dev", "user:alice").is_some());
        assert!(store.finish_warpgate_user(DEV, id(1)).unwrap());
        // Neither alice nor her environment is defined, now or after the definitions are
        // replaced: the user is still one to take roles away from.
        store.replace_definitions(&Definitions::default()).unwrap();
        let users = store.warpgate_users().unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].id, Some(id(1)));
    }

    #[test]
    fn rows_that_were_not_written_here_are_said_to_be_unreadable() {
        let mark = A_MARK;
        for (row, problem) in [
            (
                format!(
                    "('x', 'dev', 'user', 'alice', '{mark}', 'not-an-id', '2026-11-18T09:00:00Z')"
                ),
                "user_id \"not-an-id\"",
            ),
            (
                format!(
                    "('x', 'Dev Box', 'user', 'alice', '{mark}', NULL, '2026-11-18T09:00:00Z')"
                ),
                "environment_id \"Dev Box\"",
            ),
            (
                format!("('x', 'dev', 'user', 'alice', '{mark}', NULL, 'yesterday')"),
                "begun_at \"yesterday\"",
            ),
            (
                "('x', 'dev', 'user', 'alice', 'no-mark', NULL, '2026-11-18T09:00:00Z')".to_owned(),
                "mark \"no-mark\"",
            ),
        ] {
            let store = Store::open_in_memory().unwrap();
            store
                .execute(&format!(
                    "INSERT INTO warpgate_users
                         (username, environment_id, owner_kind, owner_id, mark, user_id, begun_at)
                     VALUES {row};"
                ))
                .unwrap();
            let error = store.warpgate_users().unwrap_err();
            assert!(
                matches!(&error, StoreError::Corrupt { table: "warpgate_users", problem: said } if said.contains(problem)),
                "{row}: {error}"
            );
        }
        // An owner that is neither a user nor a group is not even kept, and neither is a
        // row without a mark.
        let store = Store::open_in_memory().unwrap();
        for (columns, row) in [
            (
                "username, environment_id, owner_kind, owner_id, mark, begun_at",
                format!("('x', 'dev', 'robot', 'alice', '{mark}', '2026-11-18T09:00:00Z')"),
            ),
            (
                "username, environment_id, owner_kind, owner_id, begun_at",
                "('x', 'dev', 'user', 'alice', '2026-11-18T09:00:00Z')".to_owned(),
            ),
        ] {
            assert!(
                store
                    .execute(&format!(
                        "INSERT INTO warpgate_users ({columns}) VALUES {row};"
                    ))
                    .is_err(),
                "{row}"
            );
        }
        // The same rows with what they lacked are kept: it was that, and not their form.
        store
            .execute(&format!(
                "INSERT INTO warpgate_users
                     (username, environment_id, owner_kind, owner_id, mark, begun_at)
                 VALUES ('x', 'dev', 'user', 'alice', '{mark}', '2026-11-18T09:00:00Z');"
            ))
            .unwrap();
        assert_eq!(
            store.warpgate_users().unwrap()[0].mark,
            mark.parse().unwrap()
        );
    }
}
