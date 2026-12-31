//! The definitions: what the policy is built from, and their rows.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;

use ipnet::IpNet;
use jiff::SignedDuration;
use mondenkind_core::{
    Attachment, DomainMatcher, EgressName, EnvironmentId, GroupId, IsolatedEnvironment,
    McpServerId, Permission, PermissionSet, PermissionSetId, Policy, PolicyError, Principal,
    RequestRule, RequestRuleName, SecretName, UserId,
};
use rusqlite::{Connection, Transaction, params};

use crate::{
    SecretKind, SecretSource, SecretSpec, StoreError, corrupt, env_from_value, env_value,
    environment_from_value, environment_value, gitconfig_from_value, gitconfig_value,
    http_from_value, http_value, injections_from_value, injections_value, jwt_from_value,
    jwt_value, mcp_from_value, mcp_value, secret_from_value, secret_value, ssh_targets_from_value,
    ssh_targets_value, tcp_from_value, tcp_value,
};

/// Where a user can be reached, per channel: `slack` → `U0…`. For a group, where its
/// requests are posted: `slack` → `C0…`.
pub type Contacts = BTreeMap<String, String>;

/// The secrets one principal declares, by name.
pub type Secrets = BTreeMap<SecretName, SecretSpec>;

/// Whether `set` gives `secret` as a variable (`env`, `exec_env`).
fn names_as_variable(set: &PermissionSet, secret: &SecretName) -> bool {
    set.env
        .values()
        .chain(set.exec_env.values())
        .any(|value| matches!(value, mondenkind_core::EnvValue::Secret(name) if name == secret))
}

/// A permission set narrows a secret in a way its kind, for this principal, does not allow.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{principal}: permission set {permission_set}: secret {secret}: {error}")]
pub struct ScopeProblem {
    pub principal: Principal,
    pub permission_set: mondenkind_core::PermissionSetId,
    pub secret: SecretName,
    pub error: crate::github::ScopeError,
}

/// Everything an administrator defines. The policy is built from it; the contacts are for
/// the approval channels, the secrets' sources for whoever hands values out.
#[derive(Clone, Debug, Default)]
pub struct Definitions {
    pub permission_sets: Vec<PermissionSet>,
    /// Every user and group, with what they attach. A principal with nothing attached is
    /// still listed, with an empty attachment.
    pub attachments: BTreeMap<Principal, Attachment>,
    pub environments: Vec<IsolatedEnvironment>,
    pub contacts: BTreeMap<UserId, Contacts>,
    /// Where requests from each group's environments are posted, for the groups that name
    /// a place. A place and not a person: who a member is, is said by the member's own
    /// contact, and several groups may name the same place.
    pub group_contacts: BTreeMap<GroupId, Contacts>,
    pub secrets: BTreeMap<Principal, Secrets>,
    /// The users in each group; any of them approves requests from the group's environments.
    pub members: BTreeMap<GroupId, BTreeSet<UserId>>,
    /// The groups each user and group draws on, as written: every environment the principal
    /// is one of uses them too, and the ones they draw on in turn.
    pub additional_groups: BTreeMap<Principal, BTreeSet<GroupId>>,
    /// The MCP servers ProxyBox relays, by name.
    pub mcp_servers: BTreeMap<McpServerId, McpServerSpec>,
    /// The tailnet node each environment gets, if it gets one.
    pub nodes: BTreeMap<EnvironmentId, NodeSpec>,
    /// The egress each environment goes out through, for the environments that name one:
    /// every connection of theirs to the internet goes out there, or nowhere, unless it
    /// asks for another. What makes it so is that the environment holds the egress.
    pub egress: BTreeMap<EnvironmentId, EgressName>,
    /// Kubernetes namespaces whose workloads labelled as environments belong to a principal;
    /// the `kubernetes` subcommand makes environments of them.
    pub kubernetes_namespaces: BTreeMap<String, BTreeSet<Principal>>,
    /// The request rules, in the order the definitions write them.
    pub request_rules: Vec<RequestRule>,
}

/// An environment's node on the tailnet: how the environment is reached from there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeSpec {
    /// The device name; `<hostname>.<tailnet>` on MagicDNS.
    pub hostname: String,
    /// Ports on the node that lead into the environment, for the people who approve for it.
    pub forwards: Vec<Forward>,
    /// Tailscale tags the node carries besides the one every environment's node carries
    /// (`[tailscale] environment_tag`), such as `tag:team-a`: what the tailnet's ACL lets
    /// this environment reach beyond the others. A set, so that writing them in another
    /// order changes nothing.
    pub tags: BTreeSet<String>,
}

/// A port on an environment's node that leads to an address inside the environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forward {
    pub port: u16,
    pub to: SocketAddr,
}

/// A remote MCP server ProxyBox relays: where it is. How ProxyBox authenticates to it is a
/// matter of injection on its host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpServerSpec {
    /// The server's Streamable HTTP endpoint, `https://...`.
    pub url: String,
    pub description: String,
}

/// A permission set names an MCP server the definitions do not declare.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("permission set {permission_set}: MCP server {server} is not declared")]
pub struct UnknownMcpServer {
    pub permission_set: mondenkind_core::PermissionSetId,
    pub server: McpServerId,
}

/// A permission set gives a principal's environments a secret as a variable, and the
/// definitions declare that secret as one that is not handed out.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "permission set {permission_set}, used by {principal}: {table} {variable} takes the value of secret {secret}, which is not handed out; declare the secret with `readable = true`, or let ProxyBox put it into requests (`inject`) and give the variable a placeholder"
)]
pub struct UnreadableVariable {
    pub principal: Principal,
    pub permission_set: mondenkind_core::PermissionSetId,
    /// `env` or `exec_env`.
    pub table: &'static str,
    pub variable: String,
    pub secret: SecretName,
}

impl Definitions {
    /// The policy these definitions describe, or why they are inconsistent.
    pub fn policy(&self) -> Result<Policy, PolicyError> {
        Policy::build(
            self.permission_sets.clone(),
            self.attachments.clone(),
            self.environments.clone(),
            self.secrets
                .iter()
                .map(|(owner, secrets)| (owner.clone(), secrets.keys().cloned().collect()))
                .collect(),
            self.members.clone(),
            self.additional_groups.clone(),
        )
    }

    /// The definition of `owner`'s secret `name`, if declared.
    pub fn secret(&self, owner: &Principal, name: &SecretName) -> Option<&SecretSpec> {
        self.secrets.get(owner)?.get(name)
    }

    /// Checks that every MCP server the permission sets name is declared.
    pub fn check_mcp_servers(&self) -> Result<(), UnknownMcpServer> {
        for set in &self.permission_sets {
            for permission in &set.permissions {
                if let Some(access) = permission.mcp()
                    && !self.mcp_servers.contains_key(&access.server)
                {
                    return Err(UnknownMcpServer {
                        permission_set: set.id.clone(),
                        server: access.server.clone(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Checks that every scope a permission set puts on a secret fits the secret of each
    /// principal that uses the set. The policy's own checks (declared secrets, known sets)
    /// are assumed to have passed.
    pub fn check_scopes(&self) -> Result<(), Box<ScopeProblem>> {
        for (principal, attachment) in &self.attachments {
            for set_id in attachment
                .granted
                .iter()
                .chain(&attachment.requestable)
                .chain(&attachment.selectable)
            {
                let Some(set) = self.permission_sets.iter().find(|s| s.id == *set_id) else {
                    continue;
                };
                for parameter in &set.secrets {
                    let Some(spec) = self.secret(principal, &parameter.name) else {
                        continue;
                    };
                    spec.kind
                        .check_scope(&parameter.scope)
                        .and_then(|()| {
                            spec.kind.check_use(
                                !parameter.inject.is_empty()
                                    || names_as_variable(set, &parameter.name),
                                !parameter.ssh.is_empty(),
                            )
                        })
                        .map_err(|error| {
                            Box::new(ScopeProblem {
                                principal: principal.clone(),
                                permission_set: set_id.clone(),
                                secret: parameter.name.clone(),
                                error,
                            })
                        })?;
                }
            }
        }
        Ok(())
    }

    /// Checks that every secret a permission set gives as a variable (`env`, `exec_env`) is
    /// readable, for each principal that uses the set. Secrets their owners stored are left
    /// out: owners change those on their own, and ProxyBox refuses them when they are read.
    pub fn check_variables(&self) -> Result<(), Box<UnreadableVariable>> {
        for (principal, attachment) in &self.attachments {
            for set_id in attachment
                .granted
                .iter()
                .chain(&attachment.requestable)
                .chain(&attachment.selectable)
            {
                let Some(set) = self.permission_sets.iter().find(|s| s.id == *set_id) else {
                    continue;
                };
                let tables = [("env", &set.env), ("exec_env", &set.exec_env)];
                for (table, variables) in tables {
                    for (variable, value) in variables {
                        let mondenkind_core::EnvValue::Secret(name) = value else {
                            continue;
                        };
                        let unreadable = self.secret(principal, name).is_some_and(|spec| {
                            !spec.readable
                                && matches!(
                                    spec.source,
                                    SecretSource::File(_)
                                        | SecretSource::Issued
                                        | SecretSource::Supplied
                                )
                        });
                        if unreadable {
                            return Err(Box::new(UnreadableVariable {
                                principal: principal.clone(),
                                permission_set: set_id.clone(),
                                table,
                                variable: variable.clone(),
                                secret: name.clone(),
                            }));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Lists `user` as a principal, so that it exists even with nothing attached.
    pub fn ensure_user(&mut self, user: UserId) {
        self.attachments.entry(Principal::User(user)).or_default();
    }
}

// ---- rows ----

const KIND_DOMAIN: &str = "domain";
const KIND_HTTP: &str = "http";
const KIND_SECRET: &str = "secret";
const KIND_MCP: &str = "mcp";
const KIND_TCP: &str = "tcp";
const KIND_GCP: &str = "gcp";
const KIND_GCP_HOST: &str = "gcp-host";
const KIND_JWT: &str = "jwt";
const KIND_ENVIRONMENT: &str = "environment";
const KIND_WARPGATE: &str = "warpgate";
const KIND_EGRESS: &str = "egress";
const KIND_CLOUDSQL: &str = "cloudsql";
const SOURCE_FILE: &str = "file";
const SOURCE_ISSUED: &str = "issued";
const SOURCE_SUPPLIED: &str = "supplied";
const MODE_GRANTED: &str = "granted";
const MODE_REQUESTABLE: &str = "requestable";
const MODE_SELECTABLE: &str = "selectable";
const PRINCIPAL_USER: &str = "user";
const PRINCIPAL_GROUP: &str = "group";

pub(crate) fn principal_row(principal: &Principal) -> (&'static str, &str) {
    match principal {
        Principal::User(id) => (PRINCIPAL_USER, id.as_str()),
        Principal::Group(id) => (PRINCIPAL_GROUP, id.as_str()),
    }
}

pub(crate) fn principal_from_row(
    table: &'static str,
    kind: &str,
    id: &str,
) -> Result<Principal, StoreError> {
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
        Permission::Http(access) if access.is_unrestricted() => {
            (KIND_DOMAIN, access.domain.to_string())
        }
        Permission::Http(access) => (KIND_HTTP, http_value(access)),
        Permission::Secret { secret, scope, .. } => (KIND_SECRET, secret_value(secret, scope)),
        Permission::Mcp(access) => (KIND_MCP, mcp_value(access)),
        Permission::Tcp(access) => (KIND_TCP, tcp_value(access)),
        Permission::Gcp(role) => (KIND_GCP, role.to_string()),
        Permission::GcpHost(domain) => (KIND_GCP_HOST, domain.to_string()),
        Permission::Jwt(access) => (KIND_JWT, jwt_value(access)),
        Permission::Environment(access) => (KIND_ENVIRONMENT, environment_value(access)),
        Permission::Warpgate(role) => (KIND_WARPGATE, role.to_string()),
        Permission::Egress(name) => (KIND_EGRESS, name.to_string()),
        Permission::CloudSql(instance) => (KIND_CLOUDSQL, instance.to_string()),
    }
}

fn permission_from_row(kind: &str, value: &str) -> Result<Permission, StoreError> {
    match kind {
        KIND_DOMAIN => value
            .parse::<DomainMatcher>()
            .map(Permission::domain)
            .map_err(|e| corrupt("permissions", format!("domain {value:?}: {e}"))),
        KIND_HTTP => http_from_value("permissions", value),
        KIND_SECRET => secret_from_value("permissions", value),
        KIND_MCP => mcp_from_value("permissions", value),
        KIND_TCP => tcp_from_value("permissions", value),
        KIND_GCP => value
            .parse::<mondenkind_core::GcpRole>()
            .map(Permission::Gcp)
            .map_err(|e| corrupt("permissions", format!("gcp role {value:?}: {e}"))),
        KIND_GCP_HOST => value
            .parse::<DomainMatcher>()
            .map(Permission::GcpHost)
            .map_err(|e| corrupt("permissions", format!("gcp host {value:?}: {e}"))),
        KIND_JWT => jwt_from_value("permissions", value),
        KIND_ENVIRONMENT => environment_from_value("permissions", value),
        KIND_WARPGATE => value
            .parse::<mondenkind_core::WarpgateRole>()
            .map(Permission::Warpgate)
            .map_err(|e| corrupt("permissions", format!("warpgate role {value:?}: {e}"))),
        KIND_EGRESS => value
            .parse::<mondenkind_core::EgressName>()
            .map(Permission::Egress)
            .map_err(|e| corrupt("permissions", format!("egress {value:?}: {e}"))),
        KIND_CLOUDSQL => value
            .parse::<mondenkind_core::CloudSqlInstance>()
            .map(Permission::CloudSql)
            .map_err(|e| corrupt("permissions", format!("cloudsql instance {value:?}: {e}"))),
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
        "DELETE FROM request_rules;
         DELETE FROM kubernetes_principals;
         DELETE FROM mcp_servers;
         DELETE FROM environment_forwards;
         DELETE FROM environment_nodes;
         DELETE FROM environment_egress;
         DELETE FROM group_members;
         DELETE FROM principal_groups;
         DELETE FROM environment_sets;
         DELETE FROM environment_groups;
         DELETE FROM environment_addresses;
         DELETE FROM environment_serves;
         DELETE FROM environments;
         DELETE FROM attachments;
         DELETE FROM secrets;
         DELETE FROM user_contacts;
         DELETE FROM group_contacts;
         DELETE FROM users;
         DELETE FROM groups;
         DELETE FROM permissions;
         DELETE FROM permission_set_secrets;
         DELETE FROM permission_sets;",
    )?;

    for (id, server) in &definitions.mcp_servers {
        transaction.execute(
            "INSERT INTO mcp_servers (id, url, description) VALUES (?1, ?2, ?3)",
            params![id.as_str(), server.url, server.description],
        )?;
    }

    for set in &definitions.permission_sets {
        transaction.execute(
            "INSERT INTO permission_sets (id, description, max_request_duration_secs, env, gitconfig, exec_env)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                set.id.as_str(),
                set.description,
                set.max_request_duration.map(|d| d.as_secs()),
                env_value(&set.env),
                gitconfig_value(&set.gitconfig),
                env_value(&set.exec_env),
            ],
        )?;
        for (position, permission) in set.permissions.iter().enumerate() {
            let (kind, value) = permission_row(permission);
            transaction.execute(
                "INSERT INTO permissions (set_id, position, kind, value) VALUES (?1, ?2, ?3, ?4)",
                params![set.id.as_str(), position as i64, kind, value],
            )?;
        }
        for (position, parameter) in set.secrets.iter().enumerate() {
            transaction.execute(
                "INSERT INTO permission_set_secrets (set_id, position, name, scope, inject, ssh)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    set.id.as_str(),
                    position as i64,
                    parameter.name.as_str(),
                    serde_json::to_string(&parameter.scope).expect("plain data"),
                    injections_value(&parameter.inject),
                    ssh_targets_value(&parameter.ssh),
                ],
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
            (MODE_SELECTABLE, &attachment.selectable),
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

    for (group, users) in &definitions.members {
        for user in users {
            transaction.execute(
                "INSERT INTO group_members (group_id, user_id) VALUES (?1, ?2)",
                params![group.as_str(), user.as_str()],
            )?;
        }
    }

    for (principal, groups) in &definitions.additional_groups {
        let (kind, id) = principal_row(principal);
        for group in groups {
            transaction.execute(
                "INSERT INTO principal_groups (principal_kind, principal_id, group_id)
                 VALUES (?1, ?2, ?3)",
                params![kind, id, group.as_str()],
            )?;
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

    for (group, contacts) in &definitions.group_contacts {
        // As for a user: a group not listed as a principal is listed, so the row has one.
        transaction.execute(
            "INSERT OR IGNORE INTO groups (id) VALUES (?1)",
            params![group.as_str()],
        )?;
        for (channel, external_id) in contacts {
            transaction.execute(
                "INSERT INTO group_contacts (group_id, channel, external_id) VALUES (?1, ?2, ?3)",
                params![group.as_str(), channel, external_id],
            )?;
        }
    }

    for (owner, secrets) in &definitions.secrets {
        let (owner_kind, owner_id) = principal_row(owner);
        for (name, spec) in secrets {
            let (source_kind, source) = match &spec.source {
                SecretSource::File(path) => (SOURCE_FILE, path.to_string_lossy().into_owned()),
                SecretSource::Issued => (SOURCE_ISSUED, String::new()),
                SecretSource::Supplied => (SOURCE_SUPPLIED, String::new()),
                // Owners' own secrets live in their own table, not among the definitions.
                SecretSource::Stored { .. } => continue,
            };
            let (kind, config) = spec.kind.to_parts();
            transaction.execute(
                "INSERT INTO secrets (owner_kind, owner_id, name, kind, config, source_kind, source, description, readable)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    owner_kind,
                    owner_id,
                    name.as_str(),
                    kind,
                    config,
                    source_kind,
                    source,
                    spec.description,
                    spec.readable,
                ],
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
        for (position, set) in environment.permission_sets.iter().enumerate() {
            transaction.execute(
                "INSERT INTO environment_sets (environment_id, position, set_id) VALUES (?1, ?2, ?3)",
                params![environment.id.as_str(), position as i64, set.as_str()],
            )?;
        }
        for (port, to) in &environment.serve {
            transaction.execute(
                "INSERT INTO environment_serves (environment_id, port, target) VALUES (?1, ?2, ?3)",
                params![environment.id.as_str(), port, to.to_string()],
            )?;
        }
    }
    for (environment, node) in &definitions.nodes {
        transaction.execute(
            "INSERT INTO environment_nodes (environment_id, hostname, tags) VALUES (?1, ?2, ?3)",
            params![
                environment.as_str(),
                node.hostname,
                serde_json::to_string(&node.tags).expect("plain data")
            ],
        )?;
        for forward in &node.forwards {
            transaction.execute(
                "INSERT INTO environment_forwards (environment_id, port, target) VALUES (?1, ?2, ?3)",
                params![environment.as_str(), forward.port, forward.to.to_string()],
            )?;
        }
    }
    for (environment, egress) in &definitions.egress {
        transaction.execute(
            "INSERT INTO environment_egress (environment_id, egress) VALUES (?1, ?2)",
            params![environment.as_str(), egress.as_str()],
        )?;
    }
    for (namespace, principals) in &definitions.kubernetes_namespaces {
        for principal in principals {
            let (kind, id) = principal_row(principal);
            transaction.execute(
                "INSERT INTO kubernetes_principals (namespace, principal_kind, principal_id)
                 VALUES (?1, ?2, ?3)",
                params![namespace, kind, id],
            )?;
        }
    }
    for (position, rule) in definitions.request_rules.iter().enumerate() {
        let hosts: Vec<String> = rule.hosts.iter().map(ToString::to_string).collect();
        let owners: Option<Vec<String>> = rule
            .owners
            .as_ref()
            .map(|owners| owners.iter().map(ToString::to_string).collect());
        transaction.execute(
            "INSERT INTO request_rules (name, position, hosts, inspector, mode, owners, max_body)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rule.name.as_str(),
                position as i64,
                serde_json::to_string(&hosts).expect("plain data"),
                rule.inspector.as_str(),
                rule.mode.as_str(),
                owners.map(|owners| serde_json::to_string(&owners).expect("plain data")),
                rule.max_body as i64,
            ],
        )?;
    }
    Ok(())
}

/// A request rule from its row.
fn request_rule_from_row(
    name: &str,
    hosts: &str,
    inspector: &str,
    mode: &str,
    owners: Option<&str>,
    max_body: i64,
) -> Result<RequestRule, StoreError> {
    const TABLE: &str = "request_rules";
    let bad = |what: String| corrupt(TABLE, format!("rule {name:?}: {what}"));
    let hosts: Vec<String> =
        serde_json::from_str(hosts).map_err(|e| bad(format!("hosts {hosts:?}: {e}")))?;
    let hosts = hosts
        .iter()
        .map(|host| {
            host.parse::<DomainMatcher>()
                .map_err(|e| bad(format!("host {host:?}: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let owners = match owners {
        None => None,
        Some(text) => {
            let owners: Vec<String> =
                serde_json::from_str(text).map_err(|e| bad(format!("owners {text:?}: {e}")))?;
            Some(
                owners
                    .iter()
                    .map(|owner| {
                        owner
                            .parse::<Principal>()
                            .map_err(|e| bad(format!("owner {owner:?}: {e}")))
                    })
                    .collect::<Result<BTreeSet<_>, _>>()?,
            )
        }
    };
    RequestRule::new(
        id::<RequestRuleName>(TABLE, name)?,
        hosts,
        inspector.parse().map_err(|e| bad(format!("{e}")))?,
        mode.parse().map_err(|e| bad(format!("{e}")))?,
        owners,
        u64::try_from(max_body).map_err(|_| bad(format!("max_body {max_body}")))?,
    )
    .map_err(|e| bad(e.to_string()))
}

// ---- reading ----

pub(crate) fn read(connection: &mut Connection) -> Result<Definitions, StoreError> {
    let transaction = connection.transaction()?;
    let mut definitions = Definitions::default();

    {
        let mut statement =
            transaction.prepare("SELECT id, url, description FROM mcp_servers ORDER BY id")?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (server, url, description) = row?;
            definitions.mcp_servers.insert(
                id::<McpServerId>("mcp_servers", &server)?,
                McpServerSpec { url, description },
            );
        }
    }

    let mut sets: BTreeMap<String, PermissionSet> = BTreeMap::new();
    {
        let mut statement = transaction.prepare(
            "SELECT id, description, max_request_duration_secs, env, gitconfig, exec_env
             FROM permission_sets ORDER BY id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?;
        for row in rows {
            let (set_id, description, max_secs, env, gitconfig, exec_env) = row?;
            let mut set = PermissionSet::new(
                id::<PermissionSetId>("permission_sets", &set_id)?,
                Vec::new(),
            );
            set.description = description;
            set.max_request_duration = max_secs.map(SignedDuration::from_secs);
            set.env = env_from_value("permission_sets", &env)?;
            set.exec_env = env_from_value("permission_sets", &exec_env)?;
            set.gitconfig = gitconfig_from_value("permission_sets", &gitconfig)?;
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
        let mut statement = transaction.prepare(
            "SELECT set_id, name, scope, inject, ssh FROM permission_set_secrets
             ORDER BY set_id, position",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })?;
        for row in rows {
            let (set_id, name, scope, inject, ssh) = row?;
            let set = sets.get_mut(&set_id).ok_or_else(|| {
                corrupt(
                    "permission_set_secrets",
                    format!("orphan row for set {set_id:?}"),
                )
            })?;
            set.secrets.push(mondenkind_core::SecretParameter {
                name: id::<mondenkind_core::SecretName>("permission_set_secrets", &name)?,
                scope: serde_json::from_str(&scope).map_err(|e| {
                    corrupt("permission_set_secrets", format!("scope {scope:?}: {e}"))
                })?,
                inject: injections_from_value("permission_set_secrets", &inject)?,
                ssh: ssh_targets_from_value("permission_set_secrets", &ssh)?,
            });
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
        let mut statement = transaction
            .prepare("SELECT group_id, user_id FROM group_members ORDER BY group_id, user_id")?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (group, user) = row?;
            definitions
                .members
                .entry(id::<GroupId>("group_members", &group)?)
                .or_default()
                .insert(id::<UserId>("group_members", &user)?);
        }
        let mut statement = transaction.prepare(
            "SELECT principal_kind, principal_id, group_id FROM principal_groups
             ORDER BY principal_kind, principal_id, group_id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (kind, principal_id, group) = row?;
            definitions
                .additional_groups
                .entry(principal_from_row(
                    "principal_groups",
                    &kind,
                    &principal_id,
                )?)
                .or_default()
                .insert(id::<GroupId>("principal_groups", &group)?);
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
                MODE_SELECTABLE => attachment.selectable.push(set),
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
        let mut statement = transaction.prepare(
            "SELECT group_id, channel, external_id FROM group_contacts ORDER BY group_id, channel",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (group_id, channel, external_id) = row?;
            let group = id::<GroupId>("group_contacts", &group_id)?;
            definitions
                .group_contacts
                .entry(group)
                .or_default()
                .insert(channel, external_id);
        }
        let mut statement = transaction.prepare(
            "SELECT owner_kind, owner_id, name, kind, config, source_kind, source, description, readable
             FROM secrets ORDER BY owner_kind, owner_id, name",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, bool>(8)?,
            ))
        })?;
        for row in rows {
            let (
                owner_kind,
                owner_id,
                name,
                kind,
                config,
                source_kind,
                source,
                description,
                readable,
            ) = row?;
            let owner = principal_from_row("secrets", &owner_kind, &owner_id)?;
            let kind = SecretKind::from_parts(&kind, &config)
                .map_err(|e| corrupt("secrets", format!("{e}")))?;
            let source = match source_kind.as_str() {
                SOURCE_FILE => SecretSource::File(PathBuf::from(source)),
                SOURCE_ISSUED => SecretSource::Issued,
                SOURCE_SUPPLIED => SecretSource::Supplied,
                other => {
                    return Err(corrupt("secrets", format!("unknown source kind {other:?}")));
                }
            };
            definitions.secrets.entry(owner).or_default().insert(
                id::<SecretName>("secrets", &name)?,
                SecretSpec {
                    kind,
                    source,
                    description,
                    readable,
                },
            );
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
        let mut statement = transaction.prepare(
            "SELECT environment_id, set_id FROM environment_sets ORDER BY environment_id, position",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (env_id, set_id) = row?;
            let environment = environments
                .get_mut(&env_id)
                .ok_or_else(|| corrupt("environment_sets", format!("orphan row for {env_id:?}")))?;
            environment
                .permission_sets
                .push(id::<PermissionSetId>("environment_sets", &set_id)?);
        }
        let mut statement = transaction.prepare(
            "SELECT environment_id, port, target FROM environment_serves ORDER BY environment_id, port",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, u16>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (env_id, port, target) = row?;
            let environment = environments.get_mut(&env_id).ok_or_else(|| {
                corrupt("environment_serves", format!("orphan row for {env_id:?}"))
            })?;
            let to: SocketAddr = target
                .parse()
                .map_err(|e| corrupt("environment_serves", format!("{target:?}: {e}")))?;
            environment.serve.insert(port, to);
        }
        definitions.environments = environments.into_values().collect();
    }

    {
        let mut statement = transaction.prepare(
            "SELECT environment_id, hostname, tags FROM environment_nodes ORDER BY environment_id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (env_id, hostname, tags) = row?;
            let tags = serde_json::from_str(&tags)
                .map_err(|e| corrupt("environment_nodes", format!("tags {tags:?}: {e}")))?;
            definitions.nodes.insert(
                id::<EnvironmentId>("environment_nodes", &env_id)?,
                NodeSpec {
                    hostname,
                    forwards: Vec::new(),
                    tags,
                },
            );
        }
        let mut statement = transaction.prepare(
            "SELECT environment_id, port, target FROM environment_forwards ORDER BY environment_id, port",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, u16>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (env_id, port, target) = row?;
            let node = definitions
                .nodes
                .get_mut(&id::<EnvironmentId>("environment_forwards", &env_id)?)
                .ok_or_else(|| {
                    corrupt("environment_forwards", format!("orphan row for {env_id:?}"))
                })?;
            let to: SocketAddr = target
                .parse()
                .map_err(|e| corrupt("environment_forwards", format!("{target:?}: {e}")))?;
            node.forwards.push(Forward { port, to });
        }
    }

    {
        let mut statement = transaction.prepare(
            "SELECT environment_id, egress FROM environment_egress ORDER BY environment_id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (env_id, egress) = row?;
            definitions.egress.insert(
                id::<EnvironmentId>("environment_egress", &env_id)?,
                id::<EgressName>("environment_egress", &egress)?,
            );
        }
    }

    {
        let mut statement = transaction.prepare(
            "SELECT namespace, principal_kind, principal_id FROM kubernetes_principals
             ORDER BY namespace, principal_kind, principal_id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (namespace, kind, id) = row?;
            definitions
                .kubernetes_namespaces
                .entry(namespace)
                .or_default()
                .insert(principal_from_row("kubernetes_principals", &kind, &id)?);
        }
    }

    {
        let mut statement = transaction.prepare(
            "SELECT name, hosts, inspector, mode, owners, max_body FROM request_rules
             ORDER BY position",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, i64>(5)?,
            ))
        })?;
        for row in rows {
            let (name, hosts, inspector, mode, owners, max_body) = row?;
            definitions.request_rules.push(request_rule_from_row(
                &name,
                &hosts,
                &inspector,
                &mode,
                owners.as_deref(),
                max_body,
            )?);
        }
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
                Permission::domain(DomainMatcher::Suffix(
                    DomainName::parse("example.com").unwrap(),
                )),
                Permission::domain(DomainMatcher::Exact(
                    DomainName::parse("cdn.example.net").unwrap(),
                )),
                Permission::domain("regex:cdn[0-9]+\\.example\\.org".parse().unwrap()),
                Permission::Http(
                    mondenkind_core::HttpAccess::from_parts(
                        "api.github.com",
                        Some(&["GET".to_owned(), "HEAD".to_owned()]),
                        Some(&["/repos/nomeaning777/**".to_owned()]),
                    )
                    .unwrap(),
                ),
            ],
        );
        web.description = "the web".into();
        let mut prod = PermissionSet::new(set_id("prod"), Vec::new());
        prod.max_request_duration = Some(SignedDuration::from_hours(8));
        // A set with secret parameters, usable by the group that declares them.
        let mut vault = PermissionSet::new(
            set_id("vault"),
            vec![Permission::Secret {
                secret: "group:infra/deploy-key".parse().unwrap(),
                scope: mondenkind_core::Scope::new(),
                inject: Vec::new(),
                ssh: Vec::new(),
            }],
        );
        vault.secrets.push(mondenkind_core::SecretParameter::new(
            mondenkind_core::SecretName::new("github-token").unwrap(),
        ));
        vault.env.insert(
            "GH_TOKEN".into(),
            mondenkind_core::EnvValue::Literal("mondenkind-injected".into()),
        );
        vault.exec_env.insert(
            "DEPLOY_TOKEN".into(),
            mondenkind_core::EnvValue::Secret(
                mondenkind_core::SecretName::new("github-token").unwrap(),
            ),
        );
        let mut bastion = mondenkind_core::SecretParameter::new(
            mondenkind_core::SecretName::new("bastion-key").unwrap(),
        );
        bastion.ssh.push(
            mondenkind_core::SshTarget::from_parts(&mondenkind_core::SshTargetParts {
                host: "bastion.example.com".into(),
                port: 2222,
                host_keys: vec![
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"
                        .into(),
                ],
                users: vec!["alice:*".into(), "deploy".into()],
                any_client: true,
            })
            .unwrap(),
        );
        vault.secrets.push(bastion);
        vault.secrets.push(mondenkind_core::SecretParameter {
            name: mondenkind_core::SecretName::new("github-app").unwrap(),
            scope: mondenkind_core::Scope::from([(
                "repositories".to_owned(),
                "nomeaning777/*".to_owned(),
            )]),
            inject: vec![
                mondenkind_core::Injection::from_parts(
                    "api.github.com",
                    "Authorization",
                    Some("Bearer {value}"),
                )
                .unwrap(),
                mondenkind_core::Injection::from_parts(
                    "github.com",
                    "Authorization",
                    Some("Basic {basic:x-access-token}"),
                )
                .unwrap(),
                mondenkind_core::Injection::from_parts_on(
                    "api.github.com",
                    "Authorization",
                    Some("Bearer {value}"),
                    None,
                    Some(&["POST".to_owned(), "put".to_owned()]),
                )
                .unwrap(),
                mondenkind_core::Injection::from_parts(
                    "api.github.com",
                    "Authorization",
                    Some("Bearer {value}"),
                )
                .unwrap()
                .on_placeholder("mondenkind-injected:bot")
                .unwrap(),
            ],
            ssh: Vec::new(),
        });

        let mut attachments = BTreeMap::new();
        attachments.insert(
            Principal::User(user("alice")),
            Attachment {
                granted: vec![set_id("web")],
                requestable: vec![set_id("prod"), set_id("web")],
                selectable: vec![set_id("vault"), set_id("prod")],
            },
        );
        attachments.insert(
            Principal::Group(GroupId::new("infra").unwrap()),
            Attachment {
                granted: vec![set_id("vault")],
                requestable: Vec::new(),
                selectable: Vec::new(),
            },
        );
        attachments.insert(
            Principal::Group(GroupId::new("shared").unwrap()),
            Attachment::default(),
        );

        let mut dev = IsolatedEnvironment::new(
            EnvironmentId::new("dev").unwrap(),
            Principal::User(user("alice")),
        );
        dev.addresses.insert("10.0.0.5/32".parse().unwrap());
        dev.addresses.insert("fd00::/64".parse().unwrap());
        dev.additional_groups.insert(GroupId::new("infra").unwrap());
        dev.permission_sets = vec![set_id("prod"), set_id("vault")];
        // What it opens to other environments, on either of its addresses.
        dev.serve.insert(9900, "10.0.0.5:9900".parse().unwrap());
        dev.serve.insert(80, "[fd00::5]:8080".parse().unwrap());

        let mut docs = PermissionSet::new(
            set_id("docs"),
            vec![Permission::Mcp(
                mondenkind_core::McpAccess::from_parts(
                    "context7",
                    Some(&["get-library-docs".to_owned()]),
                )
                .unwrap(),
            )],
        );
        docs.description = "library docs".into();
        web.permissions.push(mondenkind_core::Permission::Tcp(
            mondenkind_core::TcpAccess::from_parts(
                "db.example.com",
                &["5432".into(), "6000-6010".into()],
            )
            .unwrap(),
        ));
        web.permissions.push(mondenkind_core::Permission::Tcp(
            mondenkind_core::TcpAccess::from_parts("93.184.216.34", &["1337".into()]).unwrap(),
        ));
        web.permissions.push(mondenkind_core::Permission::Gcp(
            mondenkind_core::GcpRole::new("deploy").unwrap(),
        ));
        web.permissions.push(mondenkind_core::Permission::Egress(
            EgressName::new("vultr-sgp").unwrap(),
        ));
        web.permissions.push(mondenkind_core::Permission::Warpgate(
            mondenkind_core::WarpgateRole::new("DB Admins").unwrap(),
        ));
        web.permissions.push(mondenkind_core::Permission::CloudSql(
            "proj:asia-northeast1:main".parse().unwrap(),
        ));
        web.permissions.push(mondenkind_core::Permission::GcpHost(
            "*.googleapis.com".parse().unwrap(),
        ));
        web.permissions.push(mondenkind_core::Permission::Jwt(
            mondenkind_core::JwtAccess::new(
                mondenkind_core::JwtAudience::new("notes-mcp").unwrap(),
                BTreeMap::from([
                    (
                        "team".to_owned(),
                        mondenkind_core::ClaimValue::Text("docs".to_owned()),
                    ),
                    (
                        "roles".to_owned(),
                        mondenkind_core::ClaimValue::List(
                            ["reader".to_owned(), "lister".to_owned()].into(),
                        ),
                    ),
                ]),
                vec![
                    mondenkind_core::Injection::from_parts_on(
                        "notes.internal.example",
                        "Authorization",
                        Some("Bearer {value}"),
                        Some(&["/mcp/**".to_owned()]),
                        Some(&["POST".to_owned()]),
                    )
                    .unwrap()
                    .with_when(mondenkind_core::InjectWhen::Always),
                ],
            )
            .unwrap(),
        ));
        // Other environments: every one of a group's, and one of a user's by name.
        for (owner, environment, ports) in [
            ("group:infra", None, vec!["9900".to_owned()]),
            (
                "user:alice",
                Some("dev"),
                vec!["80".to_owned(), "9900-9910".to_owned()],
            ),
        ] {
            web.permissions
                .push(mondenkind_core::Permission::Environment(
                    mondenkind_core::EnvironmentAccess::from_parts(owner, environment, &ports)
                        .unwrap(),
                ));
        }
        let mut definitions = Definitions {
            mcp_servers: BTreeMap::from([(
                McpServerId::new("context7").unwrap(),
                McpServerSpec {
                    url: "https://mcp.context7.com/mcp".into(),
                    description: "docs".into(),
                },
            )]),
            permission_sets: vec![docs, prod, vault, web],
            attachments,
            environments: vec![dev],
            nodes: BTreeMap::from([(
                EnvironmentId::new("dev").unwrap(),
                NodeSpec {
                    hostname: "dev".into(),
                    forwards: vec![
                        Forward {
                            port: 22,
                            to: "10.0.0.5:22".parse().unwrap(),
                        },
                        Forward {
                            port: 3000,
                            to: "10.0.0.5:3000".parse().unwrap(),
                        },
                    ],
                    tags: BTreeSet::from(["tag:db-reader".into(), "tag:team-a".into()]),
                },
            )]),
            egress: BTreeMap::from([(
                EnvironmentId::new("dev").unwrap(),
                EgressName::new("jp").unwrap(),
            )]),
            kubernetes_namespaces: BTreeMap::from([
                (
                    "dev-env".to_owned(),
                    BTreeSet::from([
                        Principal::User(user("alice")),
                        Principal::Group(mondenkind_core::GroupId::new("infra").unwrap()),
                    ]),
                ),
                (
                    "infra-env".to_owned(),
                    BTreeSet::from([Principal::Group(
                        mondenkind_core::GroupId::new("infra").unwrap(),
                    )]),
                ),
            ]),
            // Out of the order of their names, which the order they are read in must not be.
            request_rules: vec![
                RequestRule::new(
                    RequestRuleName::new("openai").unwrap(),
                    vec![
                        "api.openai.com".parse().unwrap(),
                        "*.chatgpt.com".parse().unwrap(),
                        "regex:chat(gpt)?\\.com".parse().unwrap(),
                    ],
                    mondenkind_core::Inspector::OpenAi,
                    mondenkind_core::RuleMode::Observe,
                    Some(BTreeSet::from([
                        Principal::User(user("alice")),
                        Principal::Group(mondenkind_core::GroupId::new("infra").unwrap()),
                    ])),
                    1024 * 1024,
                )
                .unwrap(),
                RequestRule::new(
                    RequestRuleName::new("anthropic").unwrap(),
                    vec!["api.anthropic.com".parse().unwrap()],
                    mondenkind_core::Inspector::Anthropic,
                    mondenkind_core::RuleMode::Enforce,
                    None,
                    mondenkind_core::DEFAULT_MAX_BODY,
                )
                .unwrap(),
            ],
            contacts: BTreeMap::from([(
                user("alice"),
                Contacts::from([("slack".to_owned(), "U0ALICE".to_owned())]),
            )]),
            // Two groups, one place.
            group_contacts: BTreeMap::from([
                (
                    GroupId::new("infra").unwrap(),
                    Contacts::from([("slack".to_owned(), "C0OPS".to_owned())]),
                ),
                (
                    GroupId::new("shared").unwrap(),
                    Contacts::from([("slack".to_owned(), "C0OPS".to_owned())]),
                ),
            ]),
            members: BTreeMap::from([(
                GroupId::new("infra").unwrap(),
                BTreeSet::from([user("alice"), user("bob")]),
            )]),
            additional_groups: BTreeMap::from([
                (
                    Principal::User(user("alice")),
                    BTreeSet::from([
                        GroupId::new("infra").unwrap(),
                        GroupId::new("shared").unwrap(),
                    ]),
                ),
                (
                    Principal::Group(GroupId::new("infra").unwrap()),
                    BTreeSet::from([GroupId::new("shared").unwrap()]),
                ),
            ]),
            secrets: BTreeMap::from([(
                Principal::Group(GroupId::new("infra").unwrap()),
                Secrets::from([
                    (
                        SecretName::new("github-token").unwrap(),
                        SecretSpec {
                            kind: SecretKind::GithubToken,
                            source: SecretSource::File("/run/secrets/infra-github".into()),
                            description: "deploy bot".into(), readable: true, },
                    ),
                    (
                        SecretName::new("github-app").unwrap(),
                        SecretSpec {
                            kind: SecretKind::from_parts(
                                "github-app",
                                r#"{"app_id":7,"installations":[{"id":8,"repositories":["nomeaning777/*"],"permissions":{"contents":"write"}}],"default":"nomeaning777"}"#,
                            )
                            .unwrap(),
                            source: SecretSource::File("/run/secrets/infra-app.pem".into()),
                            description: String::new(), readable: false, },
                    ),
                    (
                        SecretName::new("kube").unwrap(),
                        SecretSpec {
                            kind: SecretKind::from_parts(
                                "kubernetes-service-account",
                                r#"{"namespace":"agents","service_account":"infra"}"#,
                            )
                            .unwrap(),
                            source: SecretSource::Issued,
                            description: String::new(), readable: false, },
                    ),
                    (
                        SecretName::new("cloud-token").unwrap(),
                        SecretSpec {
                            kind: SecretKind::Opaque,
                            source: SecretSource::Supplied,
                            description: String::new(), readable: false, },
                    ),
                ]),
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
        assert_eq!(read.group_contacts, written.group_contacts);
        assert_eq!(read.group_contacts.len(), 2);
        assert_eq!(read.secrets, written.secrets);
        assert_eq!(read.members, written.members);
        assert_eq!(read.additional_groups, written.additional_groups);
        assert_eq!(read.mcp_servers, written.mcp_servers);
        assert_eq!(read.nodes, written.nodes);
        assert_eq!(read.egress, written.egress);
        assert_eq!(read.kubernetes_namespaces, written.kubernetes_namespaces);
        assert_eq!(read.request_rules, written.request_rules);
        assert_eq!(
            read.permission_sets[0].permissions[0].to_string(),
            "mcp context7 get-library-docs"
        );
        let web = read
            .permission_sets
            .iter()
            .find(|set| set.id.as_str() == "web")
            .unwrap();
        let reached: Vec<String> = web
            .permissions
            .iter()
            .filter(|permission| permission.environment().is_some())
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            reached,
            [
                "environment group:infra/*:9900",
                "environment user:alice/dev:80,9900-9910"
            ]
        );
        assert_eq!(
            read.environments[0]
                .serve
                .iter()
                .map(|(port, to)| format!("{port} -> {to}"))
                .collect::<Vec<_>>(),
            ["80 -> [fd00::5]:8080", "9900 -> 10.0.0.5:9900"]
        );
        read.check_mcp_servers().unwrap();
        let mut orphan = read.clone();
        orphan.mcp_servers.clear();
        assert!(matches!(
            orphan.check_mcp_servers(),
            Err(UnknownMcpServer { ref server, .. }) if server.as_str() == "context7"
        ));
        assert_eq!(
            read.policy()
                .unwrap()
                .members(&GroupId::new("infra").unwrap())
                .count(),
            2
        );
        let policy = read.policy().unwrap();
        assert_eq!(
            policy
                .declared_secrets(&Principal::Group(GroupId::new("infra").unwrap()))
                .count(),
            4
        );
        // `dev` names infra; alice, its owner, draws on infra and on shared.
        let dev = policy
            .environment(&EnvironmentId::new("dev").unwrap())
            .unwrap();
        assert_eq!(
            policy
                .principals(dev)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["user:alice", "group:infra", "group:shared"]
        );
    }

    #[test]
    fn an_injection_kept_before_there_were_methods_is_for_every_method() {
        let read = |json: &str| injections_from_value("permission_set_secrets", json);
        let old = read(
            r#"[{"domain":"api.example.org","header":"Authorization","format":"Bearer {value}"}]"#,
        )
        .unwrap();
        assert_eq!(old[0].methods(), None);
        assert!(old[0].covers("DELETE", "/anything"));
        // Kept without a word about methods, as before.
        assert!(!injections_value(&old).contains("methods"));

        // A limit is kept in upper case and in order, whatever was written, and read back.
        let limited = mondenkind_core::Injection::from_parts_on(
            "api.example.org",
            "Authorization",
            Some("Bearer {value}"),
            None,
            Some(&["post".to_owned(), "GET".to_owned()]),
        )
        .unwrap();
        let kept = injections_value(std::slice::from_ref(&limited));
        assert!(kept.contains(r#""methods":["GET","POST"]"#), "{kept}");
        assert_eq!(read(&kept).unwrap(), [limited]);

        // The name an injection answers to is kept as it is written, and read back; an
        // injection without one is kept without a word about it.
        let named = mondenkind_core::Injection::from_parts(
            "slack.com",
            "Authorization",
            Some("Bearer {value}"),
        )
        .unwrap()
        .on_placeholder("mondenkind-injected:user")
        .unwrap();
        let kept = injections_value(std::slice::from_ref(&named));
        assert!(
            kept.contains(r#""placeholder":"mondenkind-injected:user""#),
            "{kept}"
        );
        assert_eq!(read(&kept).unwrap(), [named]);
        assert!(!injections_value(&old).contains("placeholder"));
        // What could not have been written is not read: a name on an injection for every
        // request, or something that is no placeholder.
        for row in [
            r#"[{"domain":"slack.com","header":"Authorization","format":"{value}","when":"always","placeholder":"mondenkind-injected:user"}]"#,
            r#"[{"domain":"slack.com","header":"Authorization","format":"{value}","placeholder":"user"}]"#,
        ] {
            let read = read(row);
            assert!(matches!(read, Err(StoreError::Corrupt { .. })), "{read:?}");
        }

        // A row that names no method is no injection.
        let none = read(
            r#"[{"domain":"api.example.org","header":"Authorization","format":"{value}","methods":[]}]"#,
        );
        assert!(matches!(none, Err(StoreError::Corrupt { .. })), "{none:?}");
    }

    #[test]
    fn sets_needing_secrets_not_declared_yet_still_make_a_policy() {
        // Their owners store them later.
        let mut definitions = sample();
        definitions.secrets.clear();
        definitions.policy().unwrap();
    }

    #[test]
    fn unknown_secret_kinds_and_sources_are_reported() {
        let store = Store::open_in_memory().unwrap();
        store
            .execute(
                "INSERT INTO users (id) VALUES ('alice');
                 INSERT INTO secrets (owner_kind, owner_id, name, kind, source_kind, source, description)
                 VALUES ('user', 'alice', 'k', 'aws', 'file', '/x', '');",
            )
            .unwrap();
        let error = store.definitions().unwrap_err();
        assert!(error.to_string().contains("unknown secret kind"), "{error}");
        store
            .execute("UPDATE secrets SET kind = 'opaque', source_kind = 'vault'")
            .unwrap();
        let error = store.definitions().unwrap_err();
        assert_eq!(error.to_string(), "secrets: unknown source kind \"vault\"");
    }

    #[test]
    fn an_empty_store_has_empty_definitions() {
        let store = Store::open_in_memory().unwrap();
        let definitions = store.definitions().unwrap();
        assert!(definitions.permission_sets.is_empty());
        assert!(definitions.attachments.is_empty());
        assert!(definitions.environments.is_empty());
        assert!(definitions.contacts.is_empty());
        assert!(definitions.group_contacts.is_empty());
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
        assert!(read.group_contacts.is_empty());
        assert!(read.secrets.is_empty());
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
    fn a_place_for_an_unlisted_group_lists_the_group() {
        let store = Store::open_in_memory().unwrap();
        let infra = GroupId::new("infra").unwrap();
        let definitions = Definitions {
            group_contacts: BTreeMap::from([(
                infra.clone(),
                Contacts::from([("slack".to_owned(), "C0INFRA".to_owned())]),
            )]),
            ..Default::default()
        };
        store.replace_definitions(&definitions).unwrap();
        let read = store.definitions().unwrap();
        assert!(read.attachments.contains_key(&Principal::Group(infra)));
        assert_eq!(read.group_contacts, definitions.group_contacts);
        // A place is not a person: it is among no user's contacts.
        assert!(read.contacts.is_empty());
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
                selectable: Vec::new(),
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
                 INSERT INTO permissions (set_id, position, kind, value) VALUES ('s', 0, 'teleport', 'x');",
            )
            .unwrap();
        let error = store.definitions().unwrap_err();
        assert_eq!(
            error.to_string(),
            "permissions: unknown permission kind \"teleport\""
        );
    }
}
