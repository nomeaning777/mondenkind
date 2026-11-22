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
];

/// The schema version this build writes.
pub const CURRENT_VERSION: i32 = MIGRATIONS.len() as i32;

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
        connection.execute_batch(&format!(
            "BEGIN; {migration} PRAGMA user_version = {version}; COMMIT;"
        ))?;
        info!(version, "store schema upgraded");
    }
    Ok(())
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
