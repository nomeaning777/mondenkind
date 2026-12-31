//! The tables, and how an older store is brought up to date.
//!
//! The schema version lives in SQLite's `user_version`. Each entry of [`MIGRATIONS`] takes the
//! store from one version to the next and is applied in a transaction.

use rusqlite::Connection;
use tracing::info;

use crate::StoreError;

/// Upgrades, in order; the store's version is the number applied.
const MIGRATIONS: &[&str] = &[
    // 1: definitions
    "CREATE TABLE permission_sets (
         id TEXT PRIMARY KEY,
         description TEXT NOT NULL,
         max_request_duration_secs INTEGER
     );
     CREATE TABLE permissions (
         set_id TEXT NOT NULL REFERENCES permission_sets(id) ON DELETE CASCADE,
         position INTEGER NOT NULL,
         kind TEXT NOT NULL,
         value TEXT NOT NULL,
         PRIMARY KEY (set_id, position)
     );
     CREATE TABLE users (
         id TEXT PRIMARY KEY
     );
     CREATE TABLE user_contacts (
         user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
         channel TEXT NOT NULL,
         external_id TEXT NOT NULL,
         PRIMARY KEY (user_id, channel),
         UNIQUE (channel, external_id)
     );
     CREATE TABLE groups (
         id TEXT PRIMARY KEY
     );
     CREATE TABLE attachments (
         principal_kind TEXT NOT NULL CHECK (principal_kind IN ('user', 'group')),
         principal_id TEXT NOT NULL,
         mode TEXT NOT NULL CHECK (mode IN ('granted', 'requestable')),
         position INTEGER NOT NULL,
         set_id TEXT NOT NULL REFERENCES permission_sets(id),
         PRIMARY KEY (principal_kind, principal_id, mode, position)
     );
     CREATE TABLE environments (
         id TEXT PRIMARY KEY,
         owner_kind TEXT NOT NULL CHECK (owner_kind IN ('user', 'group')),
         owner_id TEXT NOT NULL
     );
     CREATE TABLE environment_addresses (
         environment_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
         cidr TEXT NOT NULL,
         PRIMARY KEY (environment_id, cidr)
     );
     CREATE TABLE environment_groups (
         environment_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
         group_id TEXT NOT NULL REFERENCES groups(id),
         PRIMARY KEY (environment_id, group_id)
     );",
    // 2: requests, their history, and the messages posted about them
    "CREATE TABLE requests (
         id TEXT PRIMARY KEY,
         environment_id TEXT NOT NULL,
         reason TEXT NOT NULL,
         requested_for_secs INTEGER,
         requested_at TEXT NOT NULL,
         state TEXT NOT NULL CHECK (state IN ('pending', 'approved', 'denied', 'expired', 'revoked')),
         decided_by TEXT,
         decided_at TEXT,
         expires_at TEXT,
         denial_reason TEXT
     );
     CREATE INDEX requests_by_environment ON requests (environment_id);
     CREATE TABLE request_items (
         request_id TEXT NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
         position INTEGER NOT NULL,
         kind TEXT NOT NULL,
         value TEXT NOT NULL,
         PRIMARY KEY (request_id, position)
     );
     CREATE TABLE request_events (
         seq INTEGER PRIMARY KEY AUTOINCREMENT,
         request_id TEXT NOT NULL,
         kind TEXT NOT NULL,
         recorded_at TEXT NOT NULL,
         actor TEXT,
         detail TEXT
     );
     CREATE INDEX request_events_by_request ON request_events (request_id, seq);
     CREATE TABLE channel_messages (
         request_id TEXT PRIMARY KEY,
         channel TEXT NOT NULL,
         message TEXT NOT NULL
     );",
    // 3: the secrets a permission set asks its principal for
    "CREATE TABLE permission_set_secrets (
         set_id TEXT NOT NULL REFERENCES permission_sets(id) ON DELETE CASCADE,
         position INTEGER NOT NULL,
         name TEXT NOT NULL,
         scope TEXT NOT NULL,
         PRIMARY KEY (set_id, position)
     );",
    // 4: the secrets principals declare (never their values)
    "CREATE TABLE secrets (
         owner_kind TEXT NOT NULL CHECK (owner_kind IN ('user', 'group')),
         owner_id TEXT NOT NULL,
         name TEXT NOT NULL,
         kind TEXT NOT NULL,
         source_kind TEXT NOT NULL,
         source TEXT NOT NULL,
         env TEXT,
         description TEXT NOT NULL,
         PRIMARY KEY (owner_kind, owner_id, name)
     );",
    // 5: who read which secret when
    "CREATE TABLE secret_events (
         seq INTEGER PRIMARY KEY AUTOINCREMENT,
         environment_id TEXT NOT NULL,
         secret TEXT NOT NULL,
         recorded_at TEXT NOT NULL
     );
     CREATE INDEX secret_events_by_secret ON secret_events (secret, seq);",
    // 6: where a set puts each of its secrets into requests
    "ALTER TABLE permission_set_secrets ADD COLUMN inject TEXT NOT NULL DEFAULT '[]';",
    // 7: the users in each group
    "CREATE TABLE group_members (
         group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
         user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
         PRIMARY KEY (group_id, user_id)
     );",
    // 8: one post per approver, where a request used to have one message
    "CREATE TABLE channel_posts (
         request_id TEXT NOT NULL,
         channel TEXT NOT NULL,
         recipient TEXT NOT NULL,
         message TEXT NOT NULL,
         PRIMARY KEY (request_id, recipient)
     );
     INSERT INTO channel_posts (request_id, channel, recipient, message)
         SELECT request_id, channel, '', message FROM channel_messages;
     DROP TABLE channel_messages;",
    // 9: what a kind needs beyond its name (a GitHub App's installations), as JSON
    "ALTER TABLE secrets ADD COLUMN config TEXT NOT NULL DEFAULT '{}';",
    // 10: the MCP servers ProxyBox relays
    "CREATE TABLE mcp_servers (
         id TEXT PRIMARY KEY,
         url TEXT NOT NULL,
         description TEXT NOT NULL
     );",
    // 11: the tailnet node each environment gets
    "CREATE TABLE environment_nodes (
         environment_id TEXT PRIMARY KEY REFERENCES environments(id) ON DELETE CASCADE,
         hostname TEXT NOT NULL UNIQUE
     );",
    // 12: ports on an environment's node that lead into the environment
    "CREATE TABLE environment_forwards (
         environment_id TEXT NOT NULL REFERENCES environment_nodes(environment_id) ON DELETE CASCADE,
         port INTEGER NOT NULL,
         target TEXT NOT NULL,
         PRIMARY KEY (environment_id, port)
     );",
    // 13: Kubernetes namespaces whose labelled workloads are a principal's environments
    "CREATE TABLE kubernetes_namespaces (
         namespace TEXT PRIMARY KEY,
         principal_kind TEXT NOT NULL CHECK (principal_kind IN ('user', 'group')),
         principal_id TEXT NOT NULL
     );",
    // 14: the address each name granted over raw TCP is answered with; stable across restarts
    "CREATE TABLE tcp_addresses (
         address TEXT PRIMARY KEY,
         name TEXT NOT NULL UNIQUE
     );",
    // 15: what a set declares beyond permissions: environment variables and git
    // configuration for the environments holding it; the variable a secret was handed over
    // in moves there
    "ALTER TABLE permission_sets ADD COLUMN env TEXT NOT NULL DEFAULT '{}';
     ALTER TABLE permission_sets ADD COLUMN gitconfig TEXT NOT NULL DEFAULT '{}';
     ALTER TABLE secrets DROP COLUMN env;",
    // 16: a kubernetes namespace may be claimed by several principals; a workload there
    // names its owner among them
    "CREATE TABLE kubernetes_principals (
         namespace TEXT NOT NULL,
         principal_kind TEXT NOT NULL CHECK (principal_kind IN ('user', 'group')),
         principal_id TEXT NOT NULL,
         PRIMARY KEY (namespace, principal_kind, principal_id)
     );
     INSERT INTO kubernetes_principals SELECT namespace, principal_kind, principal_id FROM kubernetes_namespaces;
     DROP TABLE kubernetes_namespaces;",
    // 17: the audit trail: events of its own (definitions applied, secrets injected, tokens
    // issued), frequent ones counted per hour (`bucket`) and per detail (the host a secret went
    // to); and through what a request's step came
    "CREATE TABLE audit_events (
         seq INTEGER PRIMARY KEY AUTOINCREMENT,
         at_ms INTEGER NOT NULL,
         kind TEXT NOT NULL,
         environment_id TEXT,
         actor TEXT,
         via TEXT,
         subject TEXT,
         detail TEXT NOT NULL DEFAULT 'null',
         count INTEGER NOT NULL DEFAULT 1,
         last_ms INTEGER,
         bucket INTEGER
     );
     CREATE INDEX audit_events_by_time ON audit_events (at_ms);
     CREATE UNIQUE INDEX audit_events_counted
         ON audit_events (kind, environment_id, subject, detail, bucket)
         WHERE bucket IS NOT NULL;
     ALTER TABLE request_events ADD COLUMN via TEXT;",
    // 18: secrets their owners store through ProxyBox, sealed with ProxyBox's key
    "CREATE TABLE owned_secrets (
         owner_kind TEXT NOT NULL CHECK (owner_kind IN ('user', 'group')),
         owner_id TEXT NOT NULL,
         name TEXT NOT NULL,
         kind TEXT NOT NULL,
         config TEXT NOT NULL DEFAULT '{}',
         description TEXT NOT NULL DEFAULT '',
         nonce BLOB NOT NULL,
         sealed BLOB NOT NULL,
         updated_at TEXT NOT NULL,
         updated_by TEXT NOT NULL,
         PRIMARY KEY (owner_kind, owner_id, name)
     );",
    // 19: sets a principal's environments may each be given on their own, and the ones
    // chosen for each environment
    "CREATE TABLE attachments_new (
         principal_kind TEXT NOT NULL CHECK (principal_kind IN ('user', 'group')),
         principal_id TEXT NOT NULL,
         mode TEXT NOT NULL CHECK (mode IN ('granted', 'requestable', 'selectable')),
         position INTEGER NOT NULL,
         set_id TEXT NOT NULL REFERENCES permission_sets(id),
         PRIMARY KEY (principal_kind, principal_id, mode, position)
     );
     INSERT INTO attachments_new (principal_kind, principal_id, mode, position, set_id)
         SELECT principal_kind, principal_id, mode, position, set_id FROM attachments;
     DROP TABLE attachments;
     ALTER TABLE attachments_new RENAME TO attachments;
     CREATE TABLE environment_sets (
         environment_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
         position INTEGER NOT NULL,
         set_id TEXT NOT NULL REFERENCES permission_sets(id),
         PRIMARY KEY (environment_id, position)
     );",
    // 20: variables a set gives only to a command run with `mondenkind secret exec`
    "ALTER TABLE permission_sets ADD COLUMN exec_env TEXT NOT NULL DEFAULT '{}';",
    // 21: whether a secret's value is handed out; the ones there were are not
    "ALTER TABLE secrets ADD COLUMN readable INTEGER NOT NULL DEFAULT 0;
     ALTER TABLE owned_secrets ADD COLUMN readable INTEGER NOT NULL DEFAULT 0;",
    // 22: where a set lets an SSH key ProxyBox holds log in
    "ALTER TABLE permission_set_secrets ADD COLUMN ssh TEXT NOT NULL DEFAULT '[]';",
    // 23: the groups a user or a group draws on, for every environment it is a principal of
    "CREATE TABLE principal_groups (
         principal_kind TEXT NOT NULL CHECK (principal_kind IN ('user', 'group')),
         principal_id TEXT NOT NULL,
         group_id TEXT NOT NULL REFERENCES groups(id),
         PRIMARY KEY (principal_kind, principal_id, group_id)
     );",
    // 24: whose the environment was when a request was made; the ones there were do not say
    "ALTER TABLE requests ADD COLUMN owner_kind TEXT CHECK (owner_kind IN ('user', 'group'));
     ALTER TABLE requests ADD COLUMN owner_id TEXT;",
    // 25: ports an environment opens to other environments, and where inside each leads
    "CREATE TABLE environment_serves (
         environment_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
         port INTEGER NOT NULL,
         target TEXT NOT NULL,
         PRIMARY KEY (environment_id, port)
     );",
    // 26: an injection may be limited to methods, and may answer to a named placeholder.
    // Nothing changes in the tables (both are in the JSON of `inject`); the version rises so
    // that a build from before, which would read past them and put the secret into requests
    // of every method and for every placeholder, does not open the store.
    "",
    // 27: where a group's requests are posted, per channel. A place and not a person: several
    // groups may name the same one, which no two users do
    "CREATE TABLE group_contacts (
         group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
         channel TEXT NOT NULL,
         external_id TEXT NOT NULL,
         PRIMARY KEY (group_id, channel)
     );",
    // 28: the users at Warpgate that ProxyBox made, each for one environment of one owner,
    // with what Warpgate knows it by once Warpgate has said so. A name is kept in small
    // letters: Warpgate takes names without regard to case, and two rows that differ in that
    // alone would be one user there. Tied to nothing in the definitions: a user outlives the
    // environment it was made for, and is then one to take roles away from. The mark is
    // ProxyBox's own, noted before Warpgate is asked and made known to it with the user:
    // where the id could not be noted, the user is known again by it, so no two rows have one
    "CREATE TABLE warpgate_users (
         username TEXT NOT NULL PRIMARY KEY
             CHECK (username <> '' AND username = lower(username)),
         environment_id TEXT NOT NULL,
         owner_kind TEXT NOT NULL CHECK (owner_kind IN ('user', 'group')),
         owner_id TEXT NOT NULL,
         mark TEXT NOT NULL UNIQUE CHECK (mark <> ''),
         user_id TEXT UNIQUE,
         begun_at TEXT NOT NULL
     );",
    // 29: temporary secrets. The value a request that declares one is given, sealed with
    // ProxyBox's key, kept while the request is in force and not after. Such a request may be
    // given back by its environment (`released`), which a request's state can now say: the
    // table of requests is made again to allow it, and with it the one of their items, whose
    // rows would otherwise go with the requests they belong to
    "CREATE TABLE request_items_kept AS SELECT request_id, position, kind, value FROM request_items;
     DROP TABLE request_items;
     CREATE TABLE requests_new (
         id TEXT PRIMARY KEY,
         environment_id TEXT NOT NULL,
         reason TEXT NOT NULL,
         requested_for_secs INTEGER,
         requested_at TEXT NOT NULL,
         state TEXT NOT NULL
             CHECK (state IN ('pending', 'approved', 'denied', 'expired', 'revoked', 'released')),
         decided_by TEXT,
         decided_at TEXT,
         expires_at TEXT,
         denial_reason TEXT,
         owner_kind TEXT CHECK (owner_kind IN ('user', 'group')),
         owner_id TEXT
     );
     INSERT INTO requests_new
         (id, environment_id, reason, requested_for_secs, requested_at, state, decided_by,
          decided_at, expires_at, denial_reason, owner_kind, owner_id)
         SELECT id, environment_id, reason, requested_for_secs, requested_at, state, decided_by,
                decided_at, expires_at, denial_reason, owner_kind, owner_id
         FROM requests;
     DROP TABLE requests;
     ALTER TABLE requests_new RENAME TO requests;
     CREATE INDEX requests_by_environment ON requests (environment_id);
     CREATE TABLE request_items (
         request_id TEXT NOT NULL REFERENCES requests(id) ON DELETE CASCADE,
         position INTEGER NOT NULL,
         kind TEXT NOT NULL,
         value TEXT NOT NULL,
         PRIMARY KEY (request_id, position)
     );
     INSERT INTO request_items (request_id, position, kind, value)
         SELECT request_id, position, kind, value FROM request_items_kept;
     DROP TABLE request_items_kept;
     CREATE TABLE temporary_secrets (
         request_id TEXT PRIMARY KEY REFERENCES requests(id),
         nonce BLOB NOT NULL,
         sealed BLOB NOT NULL,
         filled_at TEXT NOT NULL,
         filled_by TEXT NOT NULL
     );",
    // 30: the egress each environment goes out through, for the ones that name one
    "CREATE TABLE environment_egress (
         environment_id TEXT PRIMARY KEY REFERENCES environments(id) ON DELETE CASCADE,
         egress TEXT NOT NULL
     );",
    // 31: the tags an environment's node carries besides the common one, as a JSON array
    "ALTER TABLE environment_nodes ADD COLUMN tags TEXT NOT NULL DEFAULT '[]';",
    // 32: request rules, in the order the definitions write them: the hosts, as a JSON array
    // of the matchers as written; the owners, as a JSON array of principals, or NULL for every
    // environment
    "CREATE TABLE request_rules (
         name TEXT PRIMARY KEY,
         position INTEGER NOT NULL UNIQUE,
         hosts TEXT NOT NULL,
         inspector TEXT NOT NULL,
         mode TEXT NOT NULL CHECK (mode IN ('off', 'observe', 'enforce')),
         owners TEXT,
         max_body INTEGER NOT NULL
     );",
];

/// The schema version this build writes.
pub const CURRENT_VERSION: i32 = MIGRATIONS.len() as i32;

/// The version from which names beginning with `temporary-` are temporary secrets'.
const TEMPORARY_SECRETS: i32 = 29;

pub fn migrate(connection: &Connection) -> Result<(), StoreError> {
    let found: i32 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if found > CURRENT_VERSION {
        return Err(StoreError::TooNew {
            found,
            known: CURRENT_VERSION,
        });
    }
    for (index, migration) in MIGRATIONS.iter().enumerate().skip(found as usize) {
        let version = index as i32 + 1;
        if version == TEMPORARY_SECRETS {
            let used = temporary_names_in_use(connection, jiff::Timestamp::now())?;
            if !used.is_empty() {
                return Err(StoreError::TemporaryNames(used));
            }
        }
        connection.execute_batch(&format!(
            "BEGIN; {migration} PRAGMA user_version = {version}; COMMIT;"
        ))?;
        info!(version, "store schema upgraded");
    }
    Ok(())
}

/// Where a store from before temporary secrets uses a name beginning with `temporary-`, as
/// things stand at `now`: a secret the definitions declare, a secret a set names (by name,
/// or in full among its permissions), a secret an owner stored, and a request for such a
/// secret pending or in force. Each would otherwise
/// be taken for a temporary secret, or lend one to an environment that did not declare it:
/// the store is not to be upgraded while there is one. Nothing is changed.
fn temporary_names_in_use(
    connection: &Connection,
    now: jiff::Timestamp,
) -> Result<Vec<String>, StoreError> {
    let prefix = format!("{}%", mondenkind_core::TEMPORARY_SECRET_PREFIX);
    let mut used = Vec::new();
    let rows = |sql: &str| -> Result<Vec<(String, String, String)>, StoreError> {
        let mut statement = connection.prepare(sql)?;
        let rows = statement
            .query_map([&prefix], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    };
    for (kind, owner, name) in rows(
        "SELECT owner_kind, owner_id, name FROM secrets WHERE name LIKE ?1
         ORDER BY owner_kind, owner_id, name",
    )? {
        used.push(format!(
            "secret {kind}:{owner}/{name}, which the definitions declare"
        ));
    }
    for (set, _, name) in rows(
        "SELECT set_id, '', name FROM permission_set_secrets WHERE name LIKE ?1
         ORDER BY set_id, position",
    )? {
        used.push(format!("permission set {set}, which names secret {name}"));
    }
    // A set may also hold a secret of a principal's named in full, among its permissions.
    let mut statement = connection.prepare(
        "SELECT set_id, value FROM permissions WHERE kind = 'secret' ORDER BY set_id, position",
    )?;
    let named = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (set, value) in named {
        if let Ok(mondenkind_core::Permission::Secret { secret, .. }) =
            crate::secret_from_value("permissions", &value)
            && secret.name.is_temporary()
        {
            used.push(format!("permission set {set}, which names secret {secret}"));
        }
    }
    for (kind, owner, name) in rows(
        "SELECT owner_kind, owner_id, name FROM owned_secrets WHERE name LIKE ?1
         ORDER BY owner_kind, owner_id, name",
    )? {
        used.push(format!(
            "secret {kind}:{owner}/{name}, which its owner stored"
        ));
    }
    let mut statement = connection.prepare(
        "SELECT r.id, r.environment_id, r.state, r.expires_at, i.value
         FROM requests r JOIN request_items i ON i.request_id = r.id
         WHERE i.kind = 'secret' AND r.state IN ('pending', 'approved')
         ORDER BY r.requested_at, r.id, i.position",
    )?;
    let requests = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, String>(4)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (id, environment, state, expires_at, value) in requests {
        let Ok(mondenkind_core::Permission::Secret { secret, .. }) =
            crate::secret_from_value("request_items", &value)
        else {
            continue;
        };
        if !secret.name.is_temporary() {
            continue;
        }
        let ended = match expires_at {
            Some(end) => crate::requests::timestamp("requests", &end)? <= now,
            None => false,
        };
        if state == "approved" && ended {
            continue;
        }
        let how = if state == "pending" {
            "waiting for a decision on"
        } else {
            "approved for"
        };
        used.push(format!(
            "request {id} of environment {environment}, {how} secret {secret}"
        ));
    }
    Ok(used)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_store_is_at_the_current_version_and_reopening_changes_nothing() {
        let connection = Connection::open_in_memory().unwrap();
        migrate(&connection).unwrap();
        let version: i32 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, CURRENT_VERSION);
        migrate(&connection).unwrap();
    }

    #[test]
    fn attachments_survive_the_move_to_a_table_that_takes_selectable_sets() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch("PRAGMA foreign_keys = ON")
            .unwrap();
        for (index, migration) in MIGRATIONS[..18].iter().enumerate() {
            let version = index + 1;
            connection
                .execute_batch(&format!(
                    "BEGIN; {migration} PRAGMA user_version = {version}; COMMIT;"
                ))
                .unwrap();
        }
        connection
            .execute_batch(
                "INSERT INTO permission_sets (id, description) VALUES ('web', '');
                 INSERT INTO users (id) VALUES ('alice');
                 INSERT INTO attachments (principal_kind, principal_id, mode, position, set_id)
                     VALUES ('user', 'alice', 'granted', 0, 'web');",
            )
            .unwrap();
        migrate(&connection).unwrap();
        let mode: String = connection
            .query_row(
                "SELECT mode FROM attachments WHERE principal_id = 'alice'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(mode, "granted");
        connection
            .execute_batch(
                "INSERT INTO attachments (principal_kind, principal_id, mode, position, set_id)
                     VALUES ('user', 'alice', 'selectable', 0, 'web');",
            )
            .unwrap();
    }

    #[test]
    fn a_store_from_before_principals_drew_on_groups_is_brought_up() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch("PRAGMA foreign_keys = ON")
            .unwrap();
        for (index, migration) in MIGRATIONS[..22].iter().enumerate() {
            let version = index + 1;
            connection
                .execute_batch(&format!(
                    "BEGIN; {migration} PRAGMA user_version = {version}; COMMIT;"
                ))
                .unwrap();
        }
        connection
            .execute_batch(
                "INSERT INTO users (id) VALUES ('alice');
                 INSERT INTO groups (id) VALUES ('agent-a'), ('notes');",
            )
            .unwrap();
        migrate(&connection).unwrap();
        connection
            .execute_batch(
                "INSERT INTO principal_groups (principal_kind, principal_id, group_id)
                     VALUES ('user', 'alice', 'notes'), ('group', 'agent-a', 'notes');",
            )
            .unwrap();
        // Only a group there is can be drawn on, and each once.
        for row in ["('user', 'alice', 'ghosts')", "('user', 'alice', 'notes')"] {
            assert!(
                connection
                    .execute_batch(&format!(
                        "INSERT INTO principal_groups (principal_kind, principal_id, group_id)
                             VALUES {row};"
                    ))
                    .is_err(),
                "{row}"
            );
        }
    }

    #[test]
    fn requests_from_before_owners_were_kept_say_none() {
        let connection = Connection::open_in_memory().unwrap();
        for (index, migration) in MIGRATIONS[..23].iter().enumerate() {
            let version = index + 1;
            connection
                .execute_batch(&format!(
                    "BEGIN; {migration} PRAGMA user_version = {version}; COMMIT;"
                ))
                .unwrap();
        }
        connection
            .execute_batch(
                "INSERT INTO requests (id, environment_id, reason, requested_at, state, decided_by, decided_at)
                     VALUES ('r1', 'dev', '', '2026-11-06T10:00:00Z', 'approved', 'alice', '2026-11-06T10:05:00Z');",
            )
            .unwrap();
        migrate(&connection).unwrap();
        let owner: (Option<String>, Option<String>) = connection
            .query_row(
                "SELECT owner_kind, owner_id FROM requests WHERE id = 'r1'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(owner, (None, None));
        // An owner is a user or a group.
        assert!(
            connection
                .execute_batch("UPDATE requests SET owner_kind = 'team', owner_id = 'x'")
                .is_err()
        );
        connection
            .execute_batch("UPDATE requests SET owner_kind = 'group', owner_id = 'infra'")
            .unwrap();
    }

    #[test]
    fn a_store_from_before_groups_named_a_place_is_brought_up() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch("PRAGMA foreign_keys = ON")
            .unwrap();
        for (index, migration) in MIGRATIONS[..26].iter().enumerate() {
            let version = index + 1;
            connection
                .execute_batch(&format!(
                    "BEGIN; {migration} PRAGMA user_version = {version}; COMMIT;"
                ))
                .unwrap();
        }
        connection
            .execute_batch(
                "INSERT INTO users (id) VALUES ('alice');
                 INSERT INTO user_contacts (user_id, channel, external_id)
                     VALUES ('alice', 'slack', 'U0ALICE');
                 INSERT INTO groups (id) VALUES ('infra'), ('ops');",
            )
            .unwrap();
        migrate(&connection).unwrap();
        // What was there stays, and no group has a place yet.
        let contacts: i64 = connection
            .query_row("SELECT count(*) FROM user_contacts", [], |row| row.get(0))
            .unwrap();
        assert_eq!(contacts, 1);
        let places = |connection: &Connection| -> i64 {
            connection
                .query_row("SELECT count(*) FROM group_contacts", [], |row| row.get(0))
                .unwrap()
        };
        assert_eq!(places(&connection), 0);
        // Two groups may name one place, which two users may not.
        connection
            .execute_batch(
                "INSERT INTO group_contacts (group_id, channel, external_id)
                     VALUES ('infra', 'slack', 'C0OPS'), ('ops', 'slack', 'C0OPS');",
            )
            .unwrap();
        // A group has one place per channel, and only a group there is has one.
        for row in [
            "('infra', 'slack', 'C0OTHER')",
            "('ghosts', 'slack', 'C0OPS')",
        ] {
            assert!(
                connection
                    .execute_batch(&format!(
                        "INSERT INTO group_contacts (group_id, channel, external_id) VALUES {row};"
                    ))
                    .is_err(),
                "{row}"
            );
        }
        // A group that goes takes its place with it.
        connection
            .execute_batch("DELETE FROM groups WHERE id = 'ops'")
            .unwrap();
        assert_eq!(places(&connection), 1);
    }

    #[test]
    fn a_store_from_before_warpgate_gets_a_table_for_its_users_and_keeps_the_rest() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch("PRAGMA foreign_keys = ON")
            .unwrap();
        for (index, migration) in MIGRATIONS[..27].iter().enumerate() {
            let version = index + 1;
            connection
                .execute_batch(&format!(
                    "BEGIN; {migration} PRAGMA user_version = {version}; COMMIT;"
                ))
                .unwrap();
        }
        connection
            .execute_batch(
                "INSERT INTO users (id) VALUES ('alice');
                 INSERT INTO environments (id, owner_kind, owner_id) VALUES ('dev', 'user', 'alice');",
            )
            .unwrap();
        migrate(&connection).unwrap();
        let count = |connection: &Connection, table: &str| -> i64 {
            connection
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap()
        };
        assert_eq!(count(&connection, "environments"), 1);
        assert_eq!(count(&connection, "warpgate_users"), 0);

        // A user is one row by its name, one by its mark and one by Warpgate's id, which it
        // may not have yet: any number of them are without one.
        let insert = |row: &str| {
            connection.execute_batch(&format!(
                "INSERT INTO warpgate_users
                     (username, environment_id, owner_kind, owner_id, mark, user_id, begun_at)
                 VALUES {row};"
            ))
        };
        let time = "'2026-11-18T09:00:00Z'";
        insert(&format!(
            "('mk.user.alice.dev', 'dev', 'user', 'alice', 'mark-1', 'id-1', {time})"
        ))
        .unwrap();
        insert(&format!(
            "('mk.user.alice.a', 'a', 'user', 'alice', 'mark-2', NULL, {time})"
        ))
        .unwrap();
        insert(&format!(
            "('mk.user.alice.b', 'b', 'user', 'alice', 'mark-3', NULL, {time})"
        ))
        .unwrap();
        for row in [
            format!("('mk.user.alice.dev', 'dev', 'user', 'alice', 'mark-4', 'id-2', {time})"),
            format!("('mk.user.alice.c', 'c', 'user', 'alice', 'mark-4', 'id-1', {time})"),
            format!("('mk.robot.alice.c', 'c', 'robot', 'alice', 'mark-4', NULL, {time})"),
            // The same user to Warpgate as one above, and no name at all.
            format!("('MK.User.Alice.A', 'a', 'user', 'alice', 'mark-4', NULL, {time})"),
            format!("('', 'c', 'user', 'alice', 'mark-4', NULL, {time})"),
            format!("(NULL, 'c', 'user', 'alice', 'mark-4', NULL, {time})"),
            // The mark of another user, and none.
            format!("('mk.user.alice.c', 'c', 'user', 'alice', 'mark-2', NULL, {time})"),
            format!("('mk.user.alice.c', 'c', 'user', 'alice', '', NULL, {time})"),
            format!("('mk.user.alice.c', 'c', 'user', 'alice', NULL, NULL, {time})"),
        ] {
            assert!(insert(&row).is_err(), "{row}");
        }
        // With a mark of its own, that last one is kept.
        insert(&format!(
            "('mk.user.alice.c', 'c', 'user', 'alice', 'mark-4', NULL, {time})"
        ))
        .unwrap();
        // The environment and its owner go, and the users stay.
        connection
            .execute_batch("DELETE FROM environments; DELETE FROM users;")
            .unwrap();
        assert_eq!(count(&connection, "warpgate_users"), 4);
    }

    #[test]
    fn requests_and_their_items_survive_the_move_to_a_table_that_takes_released_ones() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch("PRAGMA foreign_keys = ON")
            .unwrap();
        for (index, migration) in MIGRATIONS[..28].iter().enumerate() {
            let version = index + 1;
            connection
                .execute_batch(&format!(
                    "BEGIN; {migration} PRAGMA user_version = {version}; COMMIT;"
                ))
                .unwrap();
        }
        connection
            .execute_batch(
                "INSERT INTO requests (id, environment_id, reason, requested_for_secs, requested_at,
                     state, decided_by, decided_at, expires_at, denial_reason, owner_kind, owner_id)
                     VALUES ('r1', 'dev', 'deploy', 3600, '2026-11-06T10:00:00Z', 'approved',
                         'alice', '2026-11-06T10:05:00Z', '2026-11-06T11:05:00Z', NULL, 'user', 'alice'),
                     ('r2', 'dev', 'look', NULL, '2026-11-06T10:01:00Z', 'denied',
                         'alice', '2026-11-06T10:06:00Z', NULL, 'not now', NULL, NULL);
                 INSERT INTO request_items (request_id, position, kind, value)
                     VALUES ('r1', 0, 'set', 'prod'), ('r1', 1, 'domain', 'example.com'),
                         ('r2', 0, 'domain', 'example.net');",
            )
            .unwrap();
        migrate(&connection).unwrap();
        // Id, state, expiry, denial reason, owner.
        type Row = (
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
        );
        let rows: Vec<Row> = {
            let mut statement = connection
                .prepare(
                    "SELECT id, state, expires_at, denial_reason, owner_id FROM requests ORDER BY id",
                )
                .unwrap();
            statement
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        assert_eq!(
            rows,
            vec![
                (
                    "r1".to_owned(),
                    "approved".to_owned(),
                    Some("2026-11-06T11:05:00Z".to_owned()),
                    None,
                    Some("alice".to_owned())
                ),
                (
                    "r2".to_owned(),
                    "denied".to_owned(),
                    None,
                    Some("not now".to_owned()),
                    None
                ),
            ]
        );
        let items: i64 = connection
            .query_row("SELECT COUNT(*) FROM request_items", [], |row| row.get(0))
            .unwrap();
        assert_eq!(items, 3);
        // The state a request given back is in is taken, and still no other.
        connection
            .execute_batch("UPDATE requests SET state = 'released' WHERE id = 'r1'")
            .unwrap();
        assert!(
            connection
                .execute_batch("UPDATE requests SET state = 'lost' WHERE id = 'r1'")
                .is_err()
        );
        // Items still go with nothing but a request there is.
        assert!(
            connection
                .execute_batch(
                    "INSERT INTO request_items (request_id, position, kind, value)
                         VALUES ('r9', 0, 'set', 'prod')"
                )
                .is_err()
        );
        // A value is kept for a request there is, and once.
        connection
            .execute_batch(
                "INSERT INTO temporary_secrets (request_id, nonce, sealed, filled_at, filled_by)
                     VALUES ('r1', x'00', x'01', '2026-11-06T10:05:00Z', 'alice')",
            )
            .unwrap();
        for request in ["r1", "r9"] {
            assert!(
                connection
                    .execute_batch(&format!(
                        "INSERT INTO temporary_secrets (request_id, nonce, sealed, filled_at, filled_by)
                             VALUES ('{request}', x'00', x'01', '2026-11-06T10:05:00Z', 'alice')"
                    ))
                    .is_err(),
                "{request}"
            );
        }
    }

    /// A store at schema 28, as a version from before temporary secrets left it.
    fn at_28(connection: &Connection) {
        connection
            .execute_batch("PRAGMA foreign_keys = ON")
            .unwrap();
        for (index, migration) in MIGRATIONS[..28].iter().enumerate() {
            let version = index + 1;
            connection
                .execute_batch(&format!(
                    "BEGIN; {migration} PRAGMA user_version = {version}; COMMIT;"
                ))
                .unwrap();
        }
    }

    /// What a store at schema 28 may hold under a name beginning with `temporary-`, each with
    /// what the migration says of it.
    const IN_USE: [(&str, &str); 6] = [
        (
            "INSERT INTO secrets (owner_kind, owner_id, name, kind, source_kind, source, description)
                 VALUES ('user', 'alice', 'temporary-a', 'opaque', 'file', '/x', '');",
            "secret user:alice/temporary-a, which the definitions declare",
        ),
        (
            "INSERT INTO permission_sets (id, description) VALUES ('web', '');
             INSERT INTO permission_set_secrets (set_id, position, name, scope)
                 VALUES ('web', 0, 'temporary-b', '{}');",
            "permission set web, which names secret temporary-b",
        ),
        (
            "INSERT INTO permission_sets (id, description) VALUES ('vault', '');
             INSERT INTO permissions (set_id, position, kind, value)
                 VALUES ('vault', 0, 'domain', 'vault.example.com'),
                        ('vault', 1, 'secret', '{\"secret\":\"group:infra/temporary-h\"}');",
            "permission set vault, which names secret group:infra/temporary-h",
        ),
        (
            "INSERT INTO owned_secrets (owner_kind, owner_id, name, kind, nonce, sealed, updated_at, updated_by)
                 VALUES ('group', 'infra', 'temporary-c', 'opaque', x'00', x'00', '2026-11-06T10:00:00Z', 'alice');",
            "secret group:infra/temporary-c, which its owner stored",
        ),
        (
            "INSERT INTO requests (id, environment_id, reason, requested_at, state, decided_by, decided_at)
                 VALUES ('r1', 'dev', '', '2026-11-06T10:00:00Z', 'approved', 'alice', '2026-11-06T10:05:00Z');
             INSERT INTO request_items (request_id, position, kind, value)
                 VALUES ('r1', 0, 'secret', '{\"secret\":\"user:alice/temporary-d\"}');",
            "request r1 of environment dev, approved for secret user:alice/temporary-d",
        ),
        (
            "INSERT INTO requests (id, environment_id, reason, requested_at, state)
                 VALUES ('r2', 'dev', '', '2026-11-06T10:01:00Z', 'pending');
             INSERT INTO request_items (request_id, position, kind, value)
                 VALUES ('r2', 0, 'secret', '{\"secret\":\"group:infra/temporary-e\"}');",
            "request r2 of environment dev, waiting for a decision on secret group:infra/temporary-e",
        ),
    ];

    /// What may stay: a name that only has the word in it, and requests for a temporary
    /// name that are over.
    const NOT_IN_USE: &str = "
        INSERT INTO secrets (owner_kind, owner_id, name, kind, source_kind, source, description)
            VALUES ('user', 'alice', 'my-temporary-token', 'opaque', 'file', '/x', '');
        INSERT INTO permission_sets (id, description) VALUES ('deploy', '');
        INSERT INTO permissions (set_id, position, kind, value)
            VALUES ('deploy', 0, 'secret', '{\"secret\":\"group:infra/deploy-key\"}');
        INSERT INTO requests (id, environment_id, reason, requested_at, state, decided_by, decided_at, expires_at)
            VALUES ('r3', 'dev', '', '2000-01-01T00:00:00Z', 'approved', 'alice', '2000-01-01T00:00:00Z', '2000-01-01T01:00:00Z'),
                   ('r4', 'dev', '', '2000-01-01T00:00:00Z', 'revoked', 'alice', '2000-01-01T00:30:00Z', NULL);
        INSERT INTO request_items (request_id, position, kind, value)
            VALUES ('r3', 0, 'secret', '{\"secret\":\"user:alice/temporary-f\"}'),
                   ('r4', 0, 'secret', '{\"secret\":\"user:alice/temporary-g\"}');";

    fn version(connection: &Connection) -> i32 {
        connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn a_store_that_uses_temporary_names_is_not_brought_up_and_says_where() {
        // Every one of them, together.
        let connection = Connection::open_in_memory().unwrap();
        at_28(&connection);
        connection.execute_batch(NOT_IN_USE).unwrap();
        for (rows, _) in IN_USE {
            connection.execute_batch(rows).unwrap();
        }
        let error = migrate(&connection).unwrap_err();
        let StoreError::TemporaryNames(used) = &error else {
            panic!("not a refusal for temporary names: {error}");
        };
        assert_eq!(used, &IN_USE.map(|(_, said)| said.to_owned()).to_vec());
        assert!(
            error
                .to_string()
                .contains("Rename the secrets, and revoke or deny the requests, with a version that uses schema 28"),
            "{error}"
        );
        // Left as it was.
        assert_eq!(version(&connection), 28);
        assert!(
            connection
                .execute_batch("SELECT 1 FROM temporary_secrets")
                .is_err()
        );

        // Each by itself.
        for (rows, said) in IN_USE {
            let connection = Connection::open_in_memory().unwrap();
            at_28(&connection);
            connection.execute_batch(rows).unwrap();
            match migrate(&connection) {
                Err(StoreError::TemporaryNames(used)) => assert_eq!(used, vec![said.to_owned()]),
                other => panic!("{said}: {other:?}"),
            }
            assert_eq!(version(&connection), 28);
        }

        // Renamed, revoked and denied with the version before, the store is brought up.
        connection
            .execute_batch(
                "UPDATE secrets SET name = 'pulumi-a' WHERE name = 'temporary-a';
                 UPDATE permission_set_secrets SET name = 'pulumi-b' WHERE name = 'temporary-b';
                 UPDATE permissions SET value = '{\"secret\":\"group:infra/pulumi-h\"}' WHERE set_id = 'vault' AND kind = 'secret';
                 UPDATE owned_secrets SET name = 'pulumi-c' WHERE name = 'temporary-c';
                 UPDATE requests SET state = 'revoked', decided_at = '2026-11-06T10:10:00Z' WHERE id = 'r1';
                 UPDATE requests SET state = 'denied', decided_by = 'alice', decided_at = '2026-11-06T10:10:00Z' WHERE id = 'r2';",
            )
            .unwrap();
        migrate(&connection).unwrap();
        assert_eq!(version(&connection), CURRENT_VERSION);
    }

    #[test]
    fn a_store_from_before_schema_28_that_uses_temporary_names_is_left_at_28() {
        // What a version that uses schema 28 opens, and the error says to use one.
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch("PRAGMA foreign_keys = ON")
            .unwrap();
        for (index, migration) in MIGRATIONS[..27].iter().enumerate() {
            let version = index + 1;
            connection
                .execute_batch(&format!(
                    "BEGIN; {migration} PRAGMA user_version = {version}; COMMIT;"
                ))
                .unwrap();
        }
        connection.execute_batch(IN_USE[0].0).unwrap();
        assert!(matches!(
            migrate(&connection),
            Err(StoreError::TemporaryNames(_))
        ));
        assert_eq!(version(&connection), 28);
    }

    #[test]
    fn a_store_file_that_uses_temporary_names_is_refused_when_opened() {
        let dir = std::env::temp_dir().join(format!("mondenkind-schema-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v28.db");
        let _ = std::fs::remove_file(&path);
        {
            let connection = Connection::open(&path).unwrap();
            at_28(&connection);
            connection.execute_batch(IN_USE[2].0).unwrap();
        }
        let error = match crate::Store::open(&path) {
            Ok(_) => panic!("the store was opened"),
            Err(error) => error,
        };
        assert!(
            matches!(error, StoreError::TemporaryNames(ref used) if used.len() == 1),
            "{error}"
        );
        assert_eq!(version(&Connection::open(&path).unwrap()), 28);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn nodes_from_before_tags_carry_none_of_their_own() {
        let connection = Connection::open_in_memory().unwrap();
        for (index, migration) in MIGRATIONS[..30].iter().enumerate() {
            let version = index + 1;
            connection
                .execute_batch(&format!(
                    "BEGIN; {migration} PRAGMA user_version = {version}; COMMIT;"
                ))
                .unwrap();
        }
        connection
            .execute_batch(
                "INSERT INTO environments (id, owner_kind, owner_id) VALUES ('dev', 'user', 'alice');
                 INSERT INTO environment_nodes (environment_id, hostname) VALUES ('dev', 'dev');",
            )
            .unwrap();
        migrate(&connection).unwrap();
        let tags: String = connection
            .query_row(
                "SELECT tags FROM environment_nodes WHERE environment_id = 'dev'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tags, "[]");
    }

    #[test]
    fn a_newer_store_is_refused() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(&format!("PRAGMA user_version = {}", CURRENT_VERSION + 1))
            .unwrap();
        assert!(matches!(
            migrate(&connection),
            Err(StoreError::TooNew { found, .. }) if found == CURRENT_VERSION + 1
        ));
    }
}
