//! Mondenkind Store
//!
//! Durable state of a ProxyBox: the definitions (permission sets, users, groups,
//! environments) that the policy is built from, and the permission requests with their
//! history. The store is the source of truth; the policy in memory is rebuilt from it.
//!
//! SQLite today, in one file. Nothing of SQLite shows in the API, so that another database
//! can take its place behind the same methods.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OpenFlags};

pub mod audit;
mod definitions;
pub mod github;
pub mod google;
mod owned;
pub mod pagerduty;
mod requests;
mod schema;
mod secrets;
pub mod slack;
mod temporary;
mod warpgate;

pub use audit::{AuditEvent, CountKey, Via};
pub use definitions::{
    Contacts, Definitions, Forward, McpServerSpec, NodeSpec, ScopeProblem, Secrets,
    UnknownMcpServer, UnreadableVariable,
};
pub use owned::OwnedSecret;
pub use requests::{ChannelPost, RecordedEvent};
pub use secrets::{
    KIND_NAMES, KindError, KubernetesServiceAccount, KubernetesServiceAccountError, SecretKind,
    SecretSource, SecretSpec, SshKey, SshKeyError, UnknownSecretKind,
};
pub use temporary::TemporarySecret;
pub use warpgate::{WarpgateMark, WarpgateUser};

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
    /// A store from before temporary secrets uses names beginning with `temporary-`, which
    /// are theirs from schema 29 on: each place, with the name. The store is left at schema
    /// 28, whatever version wrote it: the upgrades before that one are made.
    #[error(
        "the store cannot be brought up to schema 29, which keeps names beginning with `temporary-` for temporary secrets, and these use such names: {}. The store is left at schema 28, whatever version wrote it. Rename the secrets, and revoke or deny the requests, with a version that uses schema 28, the last before temporary secrets (an older one no longer opens the store); then start this one (docs/secrets.md)",
        .0.join("; ")
    )]
    TemporaryNames(Vec<String>),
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
        // What is deleted is overwritten, not left in free pages: a temporary secret's sealed
        // value is gone when its row is.
        connection.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA secure_delete = ON;",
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

    /// The addresses handed out for names granted over raw TCP, with their names.
    pub fn tcp_addresses(
        &self,
    ) -> Result<Vec<(std::net::Ipv4Addr, mondenkind_core::DomainName)>, StoreError> {
        self.with(|connection| {
            let mut statement = connection.prepare("SELECT address, name FROM tcp_addresses")?;
            let rows = statement.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            let mut addresses = Vec::new();
            for row in rows {
                let (address, name) = row?;
                let address = address
                    .parse()
                    .map_err(|e| corrupt("tcp_addresses", format!("address {address:?}: {e}")))?;
                let name = mondenkind_core::DomainName::parse(&name)
                    .map_err(|e| corrupt("tcp_addresses", format!("name {name:?}: {e}")))?;
                addresses.push((address, name));
            }
            Ok(addresses)
        })
    }

    /// Records that `name` is answered with `address` from now on.
    pub fn record_tcp_address(
        &self,
        address: std::net::Ipv4Addr,
        name: &mondenkind_core::DomainName,
    ) -> Result<(), StoreError> {
        self.with(|connection| {
            connection.execute(
                "INSERT INTO tcp_addresses (address, name) VALUES (?1, ?2)",
                rusqlite::params![address.to_string(), name.to_string()],
            )?;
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
        self.record_request_via(request, now, None)
    }

    /// Like [`record_request`](Self::record_request), saying through what the step came.
    pub fn record_request_via(
        &self,
        request: &mondenkind_core::PermissionRequest,
        now: jiff::Timestamp,
        via: Option<Via>,
    ) -> Result<(), StoreError> {
        self.with(|connection| {
            let transaction = connection.transaction()?;
            requests::record(&transaction, request, now, via)?;
            transaction.commit()?;
            Ok(())
        })
    }

    /// The values of temporary secrets, one for each request that was given one and is
    /// kept: the requests in force, and those whose end the store has not been told of yet.
    pub fn temporary_secrets(&self) -> Result<Vec<TemporarySecret>, StoreError> {
        self.with(|connection| temporary::all(connection))
    }

    /// Records `request`, approved as `secret` was given for it, and keeps `secret`, in one
    /// transaction: neither is kept without the other.
    pub fn fill_temporary_secret(
        &self,
        request: &mondenkind_core::PermissionRequest,
        now: jiff::Timestamp,
        via: Option<Via>,
        secret: &TemporarySecret,
    ) -> Result<(), StoreError> {
        self.with(|connection| {
            let transaction = connection.transaction()?;
            requests::record(&transaction, request, now, via)?;
            temporary::put(&transaction, secret)?;
            transaction.commit()?;
            Ok(())
        })
    }

    /// Records `request` as it now stands, out of force (revoked, given back), and forgets
    /// the value of its temporary secret, in one transaction; whether there was one.
    pub fn record_request_forgetting_secret(
        &self,
        request: &mondenkind_core::PermissionRequest,
        now: jiff::Timestamp,
        via: Option<Via>,
    ) -> Result<bool, StoreError> {
        self.with(|connection| {
            let transaction = connection.transaction()?;
            requests::record(&transaction, request, now, via)?;
            let gone = temporary::delete(&transaction, &request.id)?;
            transaction.commit()?;
            Ok(gone)
        })
    }

    /// Forgets the value of the temporary secret of `request`; whether there was one.
    pub fn delete_temporary_secret(
        &self,
        request: &mondenkind_core::RequestId,
    ) -> Result<bool, StoreError> {
        self.with(|connection| temporary::delete(connection, request))
    }

    /// Stores (or replaces) a secret its owner stored, its value already sealed.
    pub fn put_owned_secret(&self, secret: &OwnedSecret) -> Result<(), StoreError> {
        self.with(|connection| owned::put(connection, secret))
    }

    /// Makes an owner's secret one that is not handed out; whether it was readable.
    pub fn conceal_owned_secret(
        &self,
        owner: &mondenkind_core::Principal,
        name: &mondenkind_core::SecretName,
    ) -> Result<bool, StoreError> {
        self.with(|connection| owned::conceal(connection, owner, name))
    }

    /// Every secret owners stored.
    pub fn owned_secrets(&self) -> Result<Vec<OwnedSecret>, StoreError> {
        self.with(|connection| owned::all(connection))
    }

    /// Replaces the sealed value of an owner's secret while it is still `old_nonce`'s, and
    /// nothing else of it; whether it was. For values ProxyBox replaces itself, such as a
    /// sign-in's refresh token at every refresh.
    pub fn renew_owned_secret(
        &self,
        owner: &mondenkind_core::Principal,
        name: &mondenkind_core::SecretName,
        old_nonce: &[u8],
        nonce: &[u8],
        sealed: &[u8],
    ) -> Result<bool, StoreError> {
        self.with(|connection| owned::renew(connection, owner, name, old_nonce, nonce, sealed))
    }

    /// Forgets an owner's secret; whether there was one.
    pub fn delete_owned_secret(
        &self,
        owner: &mondenkind_core::Principal,
        name: &mondenkind_core::SecretName,
    ) -> Result<bool, StoreError> {
        self.with(|connection| owned::delete(connection, owner, name))
    }

    /// The users at Warpgate that are ProxyBox's own, by name: the ones it made, and the
    /// ones it has set out to make, which have no id yet.
    pub fn warpgate_users(&self) -> Result<Vec<WarpgateUser>, StoreError> {
        self.with(|connection| warpgate::all(connection))
    }

    /// Notes that ProxyBox sets out to make a user of that name at Warpgate, for that
    /// environment of that owner. To be called before Warpgate is asked, so that a user
    /// made there is never one nothing here remembers. The name is one in small letters,
    /// as Warpgate takes names: any other is an error, and so is none.
    ///
    /// What comes back is the mark the user is noted with, made here for it alone: what
    /// Warpgate is to be told with the user, so that the user is known again should its id
    /// never be noted. None when the name is noted already: the row there stays as it is,
    /// with the mark it has, which [`warpgate_users`](Self::warpgate_users) says.
    pub fn begin_warpgate_user(
        &self,
        username: &str,
        environment: &mondenkind_core::EnvironmentId,
        owner: &mondenkind_core::Principal,
        at: jiff::Timestamp,
    ) -> Result<Option<WarpgateMark>, StoreError> {
        self.with(|connection| warpgate::begin(connection, username, environment, owner, at))
    }

    /// Notes what Warpgate knows the user of that name by, once it has made it. False when
    /// the name is not noted or has an id already: an id is noted once. An id that another
    /// name has is an error: one user at Warpgate is one row here.
    pub fn finish_warpgate_user(&self, username: &str, id: uuid::Uuid) -> Result<bool, StoreError> {
        self.with(|connection| warpgate::finish(connection, username, id))
    }

    /// Forgets the user of that name; whether it was noted. For a user that is gone at
    /// Warpgate, and for a name under which ProxyBox made no user and is to have none.
    pub fn forget_warpgate_user(&self, username: &str) -> Result<bool, StoreError> {
        self.with(|connection| warpgate::forget(connection, username))
    }

    /// Adds an event to the audit trail.
    pub fn record_audit(&self, event: &AuditEvent) -> Result<(), StoreError> {
        self.with(|connection| audit::record(connection, event))
    }

    /// Adds counted sightings to the audit trail, each to its hour's row.
    pub fn add_audit_counts(
        &self,
        counts: &[(CountKey, u64, jiff::Timestamp, jiff::Timestamp)],
    ) -> Result<(), StoreError> {
        self.with(|connection| {
            let transaction = connection.transaction()?;
            for (key, count, first, last) in counts {
                audit::add_count(&transaction, key, *count, *first, *last)?;
            }
            transaction.commit()?;
            Ok(())
        })
    }

    /// The audit trail since `since`, oldest first, for one environment or all.
    pub fn audit_since(
        &self,
        since: jiff::Timestamp,
        environment: Option<&mondenkind_core::EnvironmentId>,
    ) -> Result<Vec<AuditEvent>, StoreError> {
        self.with(|connection| audit::since(connection, since, environment.map(|e| e.as_str())))
    }

    /// Forgets the audit trail last seen before `before`; how many events went.
    pub fn prune_audit(&self, before: jiff::Timestamp) -> Result<usize, StoreError> {
        self.with(|connection| audit::prune(connection, before))
    }

    /// The history of one request, oldest first.
    pub fn events(
        &self,
        request: &mondenkind_core::RequestId,
    ) -> Result<Vec<RecordedEvent>, StoreError> {
        self.with(|connection| requests::events(connection, request))
    }

    /// Every post made about a request, by request, in recipient order.
    pub fn channel_posts(
        &self,
    ) -> Result<std::collections::BTreeMap<mondenkind_core::RequestId, Vec<ChannelPost>>, StoreError>
    {
        self.with(requests::read_posts)
    }

    /// Remembers that `post` was made about `request`; a post to the same recipient replaces
    /// the earlier one.
    pub fn add_channel_post(
        &self,
        request: &mondenkind_core::RequestId,
        post: &ChannelPost,
    ) -> Result<(), StoreError> {
        self.with(|connection| requests::add_post(connection, request, post))
    }

    /// Records that `environment` read `secret` at `now`.
    pub fn record_secret_read(
        &self,
        environment: &mondenkind_core::EnvironmentId,
        secret: &mondenkind_core::SecretRef,
        now: jiff::Timestamp,
    ) -> Result<(), StoreError> {
        self.with(|connection| {
            connection.execute(
                "INSERT INTO secret_events (environment_id, secret, recorded_at) VALUES (?1, ?2, ?3)",
                rusqlite::params![environment.as_str(), secret.to_string(), now.to_string()],
            )?;
            Ok(())
        })
    }

    /// Every read of `secret`, oldest first: the environment and the time.
    pub fn secret_reads(
        &self,
        secret: &mondenkind_core::SecretRef,
    ) -> Result<Vec<(mondenkind_core::EnvironmentId, jiff::Timestamp)>, StoreError> {
        self.with(|connection| {
            let mut statement = connection.prepare(
                "SELECT environment_id, recorded_at FROM secret_events WHERE secret = ?1 ORDER BY seq",
            )?;
            let rows = statement.query_map(rusqlite::params![secret.to_string()], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            rows.map(|row| {
                let (environment, at) = row?;
                Ok((
                    environment
                        .parse()
                        .map_err(|e| corrupt("secret_events", format!("environment {environment:?}: {e}")))?,
                    at.parse()
                        .map_err(|e| corrupt("secret_events", format!("timestamp {at:?}: {e}")))?,
                ))
            })
            .collect()
        })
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

/// How a secret permission is written in a `value` column.
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct SecretValue {
    pub(crate) secret: String,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub(crate) scope: mondenkind_core::Scope,
}

pub(crate) fn secret_value(
    secret: &mondenkind_core::SecretRef,
    scope: &mondenkind_core::Scope,
) -> String {
    serde_json::to_string(&SecretValue {
        secret: secret.to_string(),
        scope: scope.clone(),
    })
    .expect("plain data")
}

/// One injection as stored: `{"domain": "api.github.com", "header": "Authorization",
/// "format": "Bearer {value}"}`, with `"paths"`, `"methods"`, `"when"` and `"placeholder"`
/// where it is limited or answers to a name.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct InjectionValue {
    pub(crate) domain: String,
    pub(crate) header: String,
    pub(crate) format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) paths: Option<Vec<String>>,
    /// The methods the injection is limited to; absent for every method. A build from
    /// before there were any would read past this and inject on every method, which is why
    /// the schema's version rose with it (26).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) methods: Option<Vec<String>>,
    /// `"always"` when the injection applies to every request; absent for the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) when: Option<String>,
    /// The placeholder the injection answers to, written whole (`mondenkind-injected:user`);
    /// absent for the plain one. Came with the same version as `methods`, and for the same
    /// reason: a build from before would let it answer every request that asks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) placeholder: Option<String>,
}

/// One SSH target as stored: `{"host": "bastion.example.com", "port": 2222, "host_keys":
/// ["ssh-ed25519 AAAA..."], "users": ["alice:*"]}`.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct SshTargetValue {
    host: String,
    port: u16,
    host_keys: Vec<String>,
    users: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    any_client: bool,
}

pub(crate) fn ssh_targets_value(targets: &[mondenkind_core::SshTarget]) -> String {
    let values: Vec<SshTargetValue> = targets
        .iter()
        .map(|target| {
            let parts = target.parts();
            SshTargetValue {
                host: parts.host,
                port: parts.port,
                host_keys: parts.host_keys,
                users: parts.users,
                any_client: parts.any_client,
            }
        })
        .collect();
    serde_json::to_string(&values).expect("plain data")
}

pub(crate) fn ssh_targets_from_value(
    table: &'static str,
    value: &str,
) -> Result<Vec<mondenkind_core::SshTarget>, StoreError> {
    let bad = |e: &dyn std::fmt::Display| corrupt(table, format!("ssh {value:?}: {e}"));
    let parsed: Vec<SshTargetValue> = serde_json::from_str(value).map_err(|e| bad(&e))?;
    parsed
        .into_iter()
        .map(|target| {
            mondenkind_core::SshTarget::from_parts(&mondenkind_core::SshTargetParts {
                host: target.host,
                port: target.port,
                host_keys: target.host_keys,
                users: target.users,
                any_client: target.any_client,
            })
            .map_err(|e| bad(&e))
        })
        .collect()
}

/// A set's environment variables as stored: `{"GH_TOKEN": "mondenkind-injected",
/// "AWS_SECRET_ACCESS_KEY": {"secret": "aws-key"}}`.
pub(crate) fn env_value(
    env: &std::collections::BTreeMap<String, mondenkind_core::EnvValue>,
) -> String {
    let object: serde_json::Map<String, serde_json::Value> = env
        .iter()
        .map(|(name, value)| {
            let value = match value {
                mondenkind_core::EnvValue::Literal(text) => serde_json::Value::String(text.clone()),
                mondenkind_core::EnvValue::Secret(secret) => {
                    serde_json::json!({ "secret": secret.as_str() })
                }
            };
            (name.clone(), value)
        })
        .collect();
    serde_json::Value::Object(object).to_string()
}

pub(crate) fn env_from_value(
    table: &'static str,
    value: &str,
) -> Result<std::collections::BTreeMap<String, mondenkind_core::EnvValue>, StoreError> {
    let parsed: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(value).map_err(|e| corrupt(table, format!("env {value:?}: {e}")))?;
    parsed
        .into_iter()
        .map(|(name, value)| {
            let value = match value {
                serde_json::Value::String(text) => mondenkind_core::EnvValue::Literal(text),
                serde_json::Value::Object(object) => match object.get("secret") {
                    Some(serde_json::Value::String(secret)) => mondenkind_core::EnvValue::Secret(
                        mondenkind_core::SecretName::new(secret)
                            .map_err(|e| corrupt(table, format!("env {name}: secret: {e}")))?,
                    ),
                    _ => {
                        return Err(corrupt(
                            table,
                            format!("env {name}: not a secret reference"),
                        ));
                    }
                },
                _ => {
                    return Err(corrupt(
                        table,
                        format!("env {name}: neither text nor a secret"),
                    ));
                }
            };
            Ok((name, value))
        })
        .collect()
}

/// A set's git configuration as stored: a JSON object of `key: value`.
pub(crate) fn gitconfig_value(entries: &std::collections::BTreeMap<String, String>) -> String {
    serde_json::to_string(entries).expect("plain data")
}

pub(crate) fn gitconfig_from_value(
    table: &'static str,
    value: &str,
) -> Result<std::collections::BTreeMap<String, String>, StoreError> {
    serde_json::from_str(value).map_err(|e| corrupt(table, format!("gitconfig {value:?}: {e}")))
}

pub(crate) fn injections_value(injections: &[mondenkind_core::Injection]) -> String {
    serde_json::to_string(&injection_values(injections)).expect("plain data")
}

fn injection_values(injections: &[mondenkind_core::Injection]) -> Vec<InjectionValue> {
    injections
        .iter()
        .map(|injection| InjectionValue {
            domain: injection.domain.to_string(),
            header: injection.header().to_owned(),
            format: injection.format(),
            paths: injection.paths(),
            methods: injection.methods(),
            when: (injection.when() == mondenkind_core::InjectWhen::Always)
                .then(|| injection.when().as_str().to_owned()),
            placeholder: injection.placeholder(),
        })
        .collect()
}

/// How a temporary secret a request declares is written in a `value` column:
/// `{"secret": "temporary-pulumi", "readable": false, "inject": [...]}`, the injections as a
/// set's are.
#[derive(serde::Serialize, serde::Deserialize)]
struct TemporarySecretValue {
    secret: String,
    #[serde(default)]
    readable: bool,
    #[serde(default)]
    inject: Vec<InjectionValue>,
}

pub(crate) fn temporary_secret_value(
    secret: &mondenkind_core::SecretName,
    readable: bool,
    inject: &[mondenkind_core::Injection],
) -> String {
    serde_json::to_string(&TemporarySecretValue {
        secret: secret.to_string(),
        readable,
        inject: injection_values(inject),
    })
    .expect("plain data")
}

pub(crate) fn temporary_secret_from_value(
    table: &'static str,
    value: &str,
) -> Result<mondenkind_core::RequestedItem, StoreError> {
    let parsed: TemporarySecretValue = serde_json::from_str(value)
        .map_err(|e| corrupt(table, format!("temporary secret {value:?}: {e}")))?;
    let secret = mondenkind_core::SecretName::new(parsed.secret.as_str())
        .map_err(|e| corrupt(table, format!("temporary secret {:?}: {e}", parsed.secret)))?;
    Ok(mondenkind_core::RequestedItem::TemporarySecret {
        secret,
        readable: parsed.readable,
        inject: injections_from_values(table, value, &parsed.inject)?,
    })
}

pub(crate) fn injections_from_value(
    table: &'static str,
    value: &str,
) -> Result<Vec<mondenkind_core::Injection>, StoreError> {
    let parsed: Vec<InjectionValue> = serde_json::from_str(value)
        .map_err(|e| corrupt(table, format!("inject {value:?}: {e}")))?;
    injections_from_values(table, value, &parsed)
}

fn injections_from_values(
    table: &'static str,
    value: &str,
    parsed: &[InjectionValue],
) -> Result<Vec<mondenkind_core::Injection>, StoreError> {
    parsed
        .iter()
        .map(|injection| {
            mondenkind_core::Injection::from_written(&mondenkind_core::InjectionParts {
                domain: &injection.domain,
                header: &injection.header,
                format: Some(&injection.format),
                paths: injection.paths.as_deref(),
                methods: injection.methods.as_deref(),
                when: injection.when.as_deref(),
                placeholder: injection.placeholder.as_deref(),
            })
            .map_err(|e| corrupt(table, format!("inject {value:?}: {e}")))
        })
        .collect()
}

pub(crate) fn secret_from_value(
    table: &'static str,
    value: &str,
) -> Result<mondenkind_core::Permission, StoreError> {
    let parsed: SecretValue = serde_json::from_str(value)
        .map_err(|e| corrupt(table, format!("secret {value:?}: {e}")))?;
    let secret = parsed
        .secret
        .parse()
        .map_err(|e| corrupt(table, format!("secret {:?}: {e}", parsed.secret)))?;
    Ok(mondenkind_core::Permission::Secret {
        secret,
        scope: parsed.scope,
        inject: Vec::new(),
        ssh: Vec::new(),
    })
}

/// How a limited HTTP permission is written in a `value` column.
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct HttpValue {
    pub(crate) domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) methods: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) paths: Option<Vec<String>>,
}

pub(crate) fn http_value(access: &mondenkind_core::HttpAccess) -> String {
    let (domain, methods, paths) = access.parts();
    serde_json::to_string(&HttpValue {
        domain,
        methods,
        paths,
    })
    .expect("plain data")
}

pub(crate) fn http_from_value(
    table: &'static str,
    value: &str,
) -> Result<mondenkind_core::Permission, StoreError> {
    let parsed: HttpValue =
        serde_json::from_str(value).map_err(|e| corrupt(table, format!("http {value:?}: {e}")))?;
    mondenkind_core::HttpAccess::from_parts(
        &parsed.domain,
        parsed.methods.as_deref(),
        parsed.paths.as_deref(),
    )
    .map(mondenkind_core::Permission::Http)
    .map_err(|e| corrupt(table, format!("http {value:?}: {e}")))
}

/// An MCP access as stored: `{"server": "context7", "tools": ["get-library-docs"]}`, `tools`
/// absent for every tool.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct McpValue {
    pub(crate) server: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tools: Option<Vec<String>>,
}

/// A `jwt` permission as stored: `{"audience": "notes-mcp", "claims": {"role": "reader",
/// "scopes": ["read", "list"]}, "inject": [...]}`.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct JwtValue {
    audience: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    claims: BTreeMap<String, ClaimJson>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    inject: Vec<InjectionValue>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
enum ClaimJson {
    Text(String),
    List(std::collections::BTreeSet<String>),
}

pub(crate) fn jwt_value(access: &mondenkind_core::JwtAccess) -> String {
    use mondenkind_core::ClaimValue;
    let claims = access
        .claims()
        .iter()
        .map(|(name, value)| {
            let value = match value {
                ClaimValue::Text(text) => ClaimJson::Text(text.clone()),
                ClaimValue::List(items) => ClaimJson::List(items.clone()),
            };
            (name.clone(), value)
        })
        .collect();
    serde_json::to_string(&JwtValue {
        audience: access.audience.to_string(),
        claims,
        inject: injection_values(&access.inject),
    })
    .expect("plain data")
}

pub(crate) fn jwt_from_value(
    table: &'static str,
    value: &str,
) -> Result<mondenkind_core::Permission, StoreError> {
    use mondenkind_core::ClaimValue;
    let bad = |e: &dyn std::fmt::Display| corrupt(table, format!("jwt {value:?}: {e}"));
    let parsed: JwtValue = serde_json::from_str(value).map_err(|e| bad(&e))?;
    let audience = mondenkind_core::JwtAudience::new(parsed.audience).map_err(|e| bad(&e))?;
    let claims = parsed
        .claims
        .into_iter()
        .map(|(name, value)| {
            let value = match value {
                ClaimJson::Text(text) => ClaimValue::Text(text),
                ClaimJson::List(items) => ClaimValue::List(items),
            };
            (name, value)
        })
        .collect();
    let inject = injections_from_values(table, value, &parsed.inject)?;
    mondenkind_core::JwtAccess::new(audience, claims, inject)
        .map(mondenkind_core::Permission::Jwt)
        .map_err(|e| bad(&e))
}

pub(crate) fn mcp_value(access: &mondenkind_core::McpAccess) -> String {
    let (server, tools) = access.parts();
    serde_json::to_string(&McpValue { server, tools }).expect("plain data")
}

pub(crate) fn mcp_from_value(
    table: &'static str,
    value: &str,
) -> Result<mondenkind_core::Permission, StoreError> {
    let parsed: McpValue =
        serde_json::from_str(value).map_err(|e| corrupt(table, format!("mcp {value:?}: {e}")))?;
    mondenkind_core::McpAccess::from_parts(&parsed.server, parsed.tools.as_deref())
        .map(mondenkind_core::Permission::Mcp)
        .map_err(|e| corrupt(table, format!("mcp {value:?}: {e}")))
}

/// A raw TCP access as stored: `{"domain": "db.example.com", "ports": ["5432", "6000-6010"]}`.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct TcpValue {
    pub(crate) domain: String,
    pub(crate) ports: Vec<String>,
}

pub(crate) fn tcp_value(access: &mondenkind_core::TcpAccess) -> String {
    let (domain, ports) = access.parts();
    serde_json::to_string(&TcpValue { domain, ports }).expect("plain data")
}

pub(crate) fn tcp_from_value(
    table: &'static str,
    value: &str,
) -> Result<mondenkind_core::Permission, StoreError> {
    let parsed: TcpValue =
        serde_json::from_str(value).map_err(|e| corrupt(table, format!("tcp {value:?}: {e}")))?;
    mondenkind_core::TcpAccess::from_parts(&parsed.domain, &parsed.ports)
        .map(mondenkind_core::Permission::Tcp)
        .map_err(|e| corrupt(table, format!("tcp {value:?}: {e}")))
}

/// An access to other environments as stored:
/// `{"owner": "group:research", "environment": "researcher-agent", "ports": ["9900"]}`,
/// without `environment` when every environment of the owner's is meant.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct EnvironmentValue {
    pub(crate) owner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) environment: Option<String>,
    pub(crate) ports: Vec<String>,
}

pub(crate) fn environment_value(access: &mondenkind_core::EnvironmentAccess) -> String {
    let (owner, environment, ports) = access.parts();
    serde_json::to_string(&EnvironmentValue {
        owner,
        environment,
        ports,
    })
    .expect("plain data")
}

pub(crate) fn environment_from_value(
    table: &'static str,
    value: &str,
) -> Result<mondenkind_core::Permission, StoreError> {
    let bad =
        |error: &dyn std::fmt::Display| corrupt(table, format!("environment {value:?}: {error}"));
    let parsed: EnvironmentValue = serde_json::from_str(value).map_err(|e| bad(&e))?;
    mondenkind_core::EnvironmentAccess::from_parts(
        &parsed.owner,
        parsed.environment.as_deref(),
        &parsed.ports,
    )
    .map(mondenkind_core::Permission::Environment)
    .map_err(|e| bad(&e))
}

/// A corrupt-row error for `table`.
fn corrupt(table: &'static str, problem: impl ToString) -> StoreError {
    StoreError::Corrupt {
        table,
        problem: problem.to_string(),
    }
}
