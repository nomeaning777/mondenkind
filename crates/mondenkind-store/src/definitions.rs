//! The definitions: what the policy is built from, and their rows.

use std::collections::BTreeMap;

use ipnet::IpNet;
use jiff::SignedDuration;
use mondenkind_core::{
    Attachment, DomainMatcher, EnvironmentId, GroupId, IsolatedEnvironment, Permission,
    PermissionSet, PermissionSetId, Policy, PolicyError, Principal, UserId,
};
use rusqlite::{Connection, Transaction, params};

use crate::{StoreError, corrupt};

/// Where a user can be reached, per channel: `slack` → `U0…`.
pub type Contacts = BTreeMap<String, String>;

/// Everything an administrator defines. The policy is built from it; the contacts are for
/// the approval channels.
#[derive(Clone, Debug, Default)]
pub struct Definitions {
    pub permission_sets: Vec<PermissionSet>,
    /// Every user and group, with what they attach. A principal with nothing attached is
    /// still listed, with an empty attachment.
    pub attachments: BTreeMap<Principal, Attachment>,
    pub environments: Vec<IsolatedEnvironment>,
    pub contacts: BTreeMap<UserId, Contacts>,
}

impl Definitions {
    /// The policy these definitions describe, or why they are inconsistent.
    pub fn policy(&self) -> Result<Policy, PolicyError> {
        Policy::new(
            self.permission_sets.clone(),
            self.attachments.clone(),
            self.environments.clone(),
        )
    }

    /// Lists `user` as a principal, so that it exists even with nothing attached.
    pub fn ensure_user(&mut self, user: UserId) {
        self.attachments.entry(Principal::User(user)).or_default();
    }
}

// ---- rows ----

const KIND_DOMAIN: &str = "domain";
const MODE_GRANTED: &str = "granted";
const MODE_REQUESTABLE: &str = "requestable";
const PRINCIPAL_USER: &str = "user";
const PRINCIPAL_GROUP: &str = "group";

fn principal_row(principal: &Principal) -> (&'static str, &str) {
    match principal {
        Principal::User(id) => (PRINCIPAL_USER, id.as_str()),
        Principal::Group(id) => (PRINCIPAL_GROUP, id.as_str()),
    }
}

fn principal_from_row(table: &'static str, kind: &str, id: &str) -> Result<Principal, StoreError> {
    match kind {
        PRINCIPAL_USER => UserId::new(id)
            .map(Principal::User)
            .map_err(|e| corrupt(table, format!("user id {id:?}: {e}"))),
        PRINCIPAL_GROUP => GroupId::new(id)
            .map(Principal::Group)
            .map_err(|e| corrupt(table, format!("group id {id:?}: {e}"))),
        other => Err(corrupt(table, format!("unknown principal kind {other:?}"))),
    }
}

fn permission_row(permission: &Permission) -> (&'static str, String) {
    match permission {
        Permission::Domain(matcher) => (KIND_DOMAIN, matcher.to_string()),
    }
}

fn permission_from_row(kind: &str, value: &str) -> Result<Permission, StoreError> {
    match kind {
        KIND_DOMAIN => value
            .parse::<DomainMatcher>()
            .map(Permission::Domain)
            .map_err(|e| corrupt("permissions", format!("domain {value:?}: {e}"))),
        other => Err(corrupt(
            "permissions",
            format!("unknown permission kind {other:?}"),
        )),
    }
}

/// Parses an identifier column, naming the table when it is not one.
fn id<T: std::str::FromStr>(table: &'static str, value: &str) -> Result<T, StoreError>
where
    T::Err: std::fmt::Display,
{
    value
        .parse()
        .map_err(|e| corrupt(table, format!("id {value:?}: {e}")))
}

// ---- writing ----

/// Deletes every definition and writes `definitions` instead. Children before parents on the
/// way out, parents before children on the way in, so that foreign keys hold throughout.
pub(crate) fn replace(
    transaction: &Transaction<'_>,
    definitions: &Definitions,
) -> Result<(), StoreError> {
    transaction.execute_batch(
        "DELETE FROM environment_groups;
         DELETE FROM environment_addresses;
         DELETE FROM environments;
         DELETE FROM attachments;
         DELETE FROM user_contacts;
         DELETE FROM users;
         DELETE FROM groups;
         DELETE FROM permissions;
         DELETE FROM permission_sets;",
    )?;

    for set in &definitions.permission_sets {
        transaction.execute(
            "INSERT INTO permission_sets (id, description, max_request_duration_secs)
             VALUES (?1, ?2, ?3)",
            params![
                set.id.as_str(),
                set.description,
                set.max_request_duration.map(|d| d.as_secs()),
            ],
        )?;
        for (position, permission) in set.permissions.iter().enumerate() {
            let (kind, value) = permission_row(permission);
            transaction.execute(
                "INSERT INTO permissions (set_id, position, kind, value) VALUES (?1, ?2, ?3, ?4)",
                params![set.id.as_str(), position as i64, kind, value],
            )?;
        }
    }

    for (principal, attachment) in &definitions.attachments {
        let (kind, id) = principal_row(principal);
        let table = match principal {
            Principal::User(_) => "users",
            Principal::Group(_) => "groups",
        };
        transaction.execute(
            &format!("INSERT INTO {table} (id) VALUES (?1)"),
            params![id],
        )?;
        for (mode, sets) in [
            (MODE_GRANTED, &attachment.granted),
            (MODE_REQUESTABLE, &attachment.requestable),
        ] {
            for (position, set) in sets.iter().enumerate() {
                transaction.execute(
                    "INSERT INTO attachments (principal_kind, principal_id, mode, position, set_id)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![kind, id, mode, position as i64, set.as_str()],
                )?;
            }
        }
    }

    for (user, contacts) in &definitions.contacts {
        // A contact for a user not listed as a principal would be an orphan; insert the user.
        transaction.execute(
            "INSERT OR IGNORE INTO users (id) VALUES (?1)",
            params![user.as_str()],
        )?;
        for (channel, external_id) in contacts {
            transaction.execute(
                "INSERT INTO user_contacts (user_id, channel, external_id) VALUES (?1, ?2, ?3)",
                params![user.as_str(), channel, external_id],
            )?;
        }
    }

    for environment in &definitions.environments {
        let (owner_kind, owner_id) = principal_row(&environment.owner);
        transaction.execute(
            "INSERT INTO environments (id, owner_kind, owner_id) VALUES (?1, ?2, ?3)",
            params![environment.id.as_str(), owner_kind, owner_id],
        )?;
        for address in &environment.addresses {
            transaction.execute(
                "INSERT INTO environment_addresses (environment_id, cidr) VALUES (?1, ?2)",
                params![environment.id.as_str(), address.to_string()],
            )?;
        }
        for group in &environment.additional_groups {
            transaction.execute(
                "INSERT INTO environment_groups (environment_id, group_id) VALUES (?1, ?2)",
                params![environment.id.as_str(), group.as_str()],
            )?;
        }
    }
    Ok(())
}

// ---- reading ----

pub(crate) fn read(connection: &mut Connection) -> Result<Definitions, StoreError> {
    let transaction = connection.transaction()?;
    let mut definitions = Definitions::default();

    let mut sets: BTreeMap<String, PermissionSet> = BTreeMap::new();
    {
        let mut statement = transaction.prepare(
            "SELECT id, description, max_request_duration_secs FROM permission_sets ORDER BY id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<i64>>(2)?,
            ))
        })?;
        for row in rows {
            let (set_id, description, max_secs) = row?;
            let mut set = PermissionSet::new(
                id::<PermissionSetId>("permission_sets", &set_id)?,
                Vec::new(),
            );
            set.description = description;
            set.max_request_duration = max_secs.map(SignedDuration::from_secs);
            sets.insert(set_id, set);
        }
        let mut statement = transaction
            .prepare("SELECT set_id, kind, value FROM permissions ORDER BY set_id, position")?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (set_id, kind, value) = row?;
            let set = sets
                .get_mut(&set_id)
                .ok_or_else(|| corrupt("permissions", format!("orphan row for set {set_id:?}")))?;
            set.permissions.push(permission_from_row(&kind, &value)?);
        }
    }
    definitions.permission_sets = sets.into_values().collect();

    {
        let mut statement = transaction.prepare("SELECT id FROM users ORDER BY id")?;
        for row in statement.query_map([], |row| row.get::<_, String>(0))? {
            let user = id::<UserId>("users", &row?)?;
            definitions
                .attachments
                .insert(Principal::User(user), Attachment::default());
        }
        let mut statement = transaction.prepare("SELECT id FROM groups ORDER BY id")?;
        for row in statement.query_map([], |row| row.get::<_, String>(0))? {
            let group = id::<GroupId>("groups", &row?)?;
            definitions
                .attachments
                .insert(Principal::Group(group), Attachment::default());
        }
        let mut statement = transaction.prepare(
            "SELECT principal_kind, principal_id, mode, set_id FROM attachments
             ORDER BY principal_kind, principal_id, mode, position",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (kind, principal_id, mode, set_id) = row?;
            let principal = principal_from_row("attachments", &kind, &principal_id)?;
            let attachment = definitions
                .attachments
                .get_mut(&principal)
                .ok_or_else(|| corrupt("attachments", format!("orphan row for {principal}")))?;
            let set = id::<PermissionSetId>("attachments", &set_id)?;
            match mode.as_str() {
                MODE_GRANTED => attachment.granted.push(set),
                MODE_REQUESTABLE => attachment.requestable.push(set),
                other => return Err(corrupt("attachments", format!("unknown mode {other:?}"))),
            }
        }
        let mut statement = transaction.prepare(
            "SELECT user_id, channel, external_id FROM user_contacts ORDER BY user_id, channel",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (user_id, channel, external_id) = row?;
            let user = id::<UserId>("user_contacts", &user_id)?;
            definitions
                .contacts
                .entry(user)
                .or_default()
                .insert(channel, external_id);
        }
    }

    {
        let mut environments: BTreeMap<String, IsolatedEnvironment> = BTreeMap::new();
        let mut statement =
            transaction.prepare("SELECT id, owner_kind, owner_id FROM environments ORDER BY id")?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (env_id, owner_kind, owner_id) = row?;
            let owner = principal_from_row("environments", &owner_kind, &owner_id)?;
            environments.insert(
                env_id.clone(),
                IsolatedEnvironment::new(id::<EnvironmentId>("environments", &env_id)?, owner),
            );
        }
        let mut statement = transaction.prepare(
            "SELECT environment_id, cidr FROM environment_addresses ORDER BY environment_id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (env_id, cidr) = row?;
            let environment = environments.get_mut(&env_id).ok_or_else(|| {
                corrupt(
                    "environment_addresses",
                    format!("orphan row for {env_id:?}"),
                )
            })?;
            let address: IpNet = cidr
                .parse()
                .map_err(|e| corrupt("environment_addresses", format!("{cidr:?}: {e}")))?;
            environment.addresses.insert(address);
        }
        let mut statement = transaction.prepare(
            "SELECT environment_id, group_id FROM environment_groups ORDER BY environment_id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (env_id, group_id) = row?;
            let environment = environments.get_mut(&env_id).ok_or_else(|| {
                corrupt("environment_groups", format!("orphan row for {env_id:?}"))
            })?;
            environment
                .additional_groups
                .insert(id::<GroupId>("environment_groups", &group_id)?);
        }
        definitions.environments = environments.into_values().collect();
    }

    transaction.commit()?;
    Ok(definitions)
}

#[cfg(test)]
mod tests {
    use mondenkind_core::DomainName;

    use super::*;
    use crate::Store;

    fn user(name: &str) -> UserId {
        UserId::new(name).unwrap()
    }

    fn set_id(name: &str) -> PermissionSetId {
        PermissionSetId::new(name).unwrap()
    }

    /// Two sets, a user with contacts and attachments, a group, an environment using all.
    fn sample() -> Definitions {
        let mut web = PermissionSet::new(
            set_id("web"),
            vec![
                Permission::Domain(DomainMatcher::Suffix(
                    DomainName::parse("example.com").unwrap(),
                )),
                Permission::Domain(DomainMatcher::Exact(
                    DomainName::parse("cdn.example.net").unwrap(),
                )),
                Permission::Domain("regex:cdn[0-9]+\\.example\\.org".parse().unwrap()),
            ],
        );
        web.description = "the web".into();
        let mut prod = PermissionSet::new(set_id("prod"), Vec::new());
        prod.max_request_duration = Some(SignedDuration::from_hours(8));

        let mut attachments = BTreeMap::new();
        attachments.insert(
            Principal::User(user("alice")),
            Attachment {
                granted: vec![set_id("web")],
                requestable: vec![set_id("prod"), set_id("web")],
            },
        );
        attachments.insert(
            Principal::Group(GroupId::new("infra").unwrap()),
            Attachment::default(),
        );

        let mut dev = IsolatedEnvironment::new(
            EnvironmentId::new("dev").unwrap(),
            Principal::User(user("alice")),
        );
        dev.addresses.insert("10.0.0.5/32".parse().unwrap());
        dev.addresses.insert("fd00::/64".parse().unwrap());
        dev.additional_groups.insert(GroupId::new("infra").unwrap());

        let mut definitions = Definitions {
            permission_sets: vec![prod, web],
            attachments,
            environments: vec![dev],
            contacts: BTreeMap::from([(
                user("alice"),
                Contacts::from([("slack".to_owned(), "U0ALICE".to_owned())]),
            )]),
        };
        definitions.ensure_user(user("bob"));
        definitions
    }

    #[test]
    fn definitions_round_trip() {
        let store = Store::open_in_memory().unwrap();
        let written = sample();
        store.replace_definitions(&written).unwrap();
        let read = store.definitions().unwrap();

        assert_eq!(read.permission_sets, written.permission_sets);
        assert_eq!(read.attachments, written.attachments);
        assert_eq!(read.environments, written.environments);
        assert_eq!(read.contacts, written.contacts);
        read.policy().unwrap();
    }

    #[test]
    fn an_empty_store_has_empty_definitions() {
        let store = Store::open_in_memory().unwrap();
        let definitions = store.definitions().unwrap();
        assert!(definitions.permission_sets.is_empty());
        assert!(definitions.attachments.is_empty());
        assert!(definitions.environments.is_empty());
        assert!(definitions.contacts.is_empty());
    }

    #[test]
    fn replacing_forgets_what_is_gone() {
        let store = Store::open_in_memory().unwrap();
        store.replace_definitions(&sample()).unwrap();
        let mut smaller = Definitions::default();
        smaller.ensure_user(user("carol"));
        store.replace_definitions(&smaller).unwrap();

        let read = store.definitions().unwrap();
        assert!(read.permission_sets.is_empty());
        assert!(read.environments.is_empty());
        assert!(read.contacts.is_empty());
        assert_eq!(
            read.attachments.keys().collect::<Vec<_>>(),
            vec![&Principal::User(user("carol"))]
        );
    }

    #[test]
    fn a_contact_for_an_unlisted_user_lists_the_user() {
        let store = Store::open_in_memory().unwrap();
        let definitions = Definitions {
            contacts: BTreeMap::from([(
                user("dave"),
                Contacts::from([("slack".to_owned(), "U0DAVE".to_owned())]),
            )]),
            ..Default::default()
        };
        store.replace_definitions(&definitions).unwrap();
        let read = store.definitions().unwrap();
        assert!(
            read.attachments
                .contains_key(&Principal::User(user("dave")))
        );
    }

    #[test]
    fn references_to_missing_sets_are_refused_by_the_store() {
        let store = Store::open_in_memory().unwrap();
        let mut definitions = Definitions::default();
        definitions.attachments.insert(
            Principal::User(user("alice")),
            Attachment {
                granted: vec![set_id("missing")],
                requestable: Vec::new(),
            },
        );
        let error = store.replace_definitions(&definitions).unwrap_err();
        assert!(matches!(error, StoreError::Database(_)), "{error}");
        // The failed transaction left nothing behind.
        assert!(store.definitions().unwrap().attachments.is_empty());
    }

    #[test]
    fn unknown_kinds_are_reported_as_corruption() {
        let store = Store::open_in_memory().unwrap();
        store
            .execute(
                "INSERT INTO permission_sets (id, description) VALUES ('s', '');
                 INSERT INTO permissions (set_id, position, kind, value) VALUES ('s', 0, 'secret', 'x');",
            )
            .unwrap();
        let error = store.definitions().unwrap_err();
        assert_eq!(
            error.to_string(),
            "permissions: unknown permission kind \"secret\""
        );
    }
}
