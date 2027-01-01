//! The definitions file: permission sets, users, groups and environments, written by an
//! administrator and applied to the store.
//!
//! The store is the source of truth; this file is how it is edited. Applying a file replaces
//! every definition with the file's contents, so the file describes the whole desired state.
//!
//! ```toml
//! [permission_sets.nodejs]
//! description = "npm registry and Node.js downloads"
//! domains = ["*.npmjs.org", "nodejs.org", "regex:cdn[0-9]+\\.example\\.com"]
//!
//! [permission_sets.prod]
//! description = "Production API"
//! max_request_duration = "1h"
//! domains = ["api.prod.example.com"]
//!
//! [permission_sets.dev]                # other sets' contents, plus its own
//! includes = ["nodejs", "github"]      # may nest; cycles are refused
//! http = [{ domain = "docs.rs", methods = ["GET"] }]
//! # max_request_duration: a span, or "unlimited" for approvals without expiry; the shortest
//! # of the included sets' unless given, and never longer than one of the definitions' own
//! # (a built-in set's is a default, which may be lengthened)
//! # what environments holding the set should have: variables (literal, or a secret's value)
//! # and git configuration; `mondenkind env` and `mondenkind gitconfig` print them
//! env = { GH_TOKEN = "mondenkind-injected", AWS_SECRET_ACCESS_KEY = { secret = "aws-key" } }
//! # written as env is, but given only to a command run with `mondenkind secret exec --env NAME`
//! exec_env = { NPM_TOKEN = { secret = "npm-token" } }
//! gitconfig = { "url.https://github.com/.insteadOf" = "git@github.com:" }
//!
//! [mcp_servers.context7]            # a remote MCP server ProxyBox relays to environments
//! url = "https://mcp.context7.com/mcp"
//! description = "library docs"
//!
//! [permission_sets.context7]
//! mcp = [{ server = "context7", tools = ["resolve-library-id", "get-library-docs"] }]  # tools omitted: all
//! secrets = ["context7-key"]
//! inject = [{ secret = "context7-key", domain = "mcp.context7.com", header = "CONTEXT7_API_KEY" }]
//!
//! [permission_sets.github]
//! domains = ["github.com"]           # the whole host, any method
//! http = [{ domain = "api.github.com", methods = ["GET", "HEAD"], paths = ["/repos/nomeaning777/**", "/user"] }]
//! secrets = ["github-token"]         # the bound principal's secret of that name
//! # or, with a scope its kind understands:
//! # secrets = [{ name = "github-app", scope = { repositories = "nomeaning777/*" } }]
//! # where the proxy puts the secret into requests; such hosts are intercepted
//! inject = [
//!   { secret = "github-token", domain = "api.github.com", header = "Authorization", format = "Bearer {value}" },
//!   # `when = "always"`: every request, not only those carrying the placeholder; git cannot send one
//!   { secret = "github-token", domain = "github.com", header = "Authorization", format = "Basic {basic:x-access-token}", when = "always" },
//! ]
//! # raw TCP to a host on given ports, nothing inside checked; a port or a "first-last" range
//! # (a server that has no name is written by its IPv4 address: domain = "198.51.100.7"; one on
//! # a private network, 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16, is granted here alone)
//! tcp = [{ domain = "db.example.com", ports = [5432, "6000-6010"] }]
//! gcp = ["deploy"] # roles towards GCP, for the tokens of workload identity federation
//! gcp_hosts = ["*.googleapis.com", "*.pkg.dev"] # Google's hosts, credentials pinned to those tokens
//! warpgate = ["staging", "DB Admins"] # roles at the Warpgate bastion, by their names there
//! egress = ["jp"] # egresses to go out through: Tailscale exit nodes, [tailscale.egress.<name>]
//! cloudsql = ["proj:asia-northeast1:main"] # Cloud SQL instances, through their connectors
//! # tokens ProxyBox signs that say who the environment is, for a program that checks them:
//! # the audience it expects, what the set adds (a text, or a list that adds up with other
//! # sets'), and where the proxy puts a fresh token into requests (one table, or a list)
//! jwt = [
//!   { audience = "notes-mcp", claims = { roles = ["reader"] }, inject = { domain = "notes.internal.example", header = "Authorization", format = "Bearer {value}" } },
//! ]
//!
//! [permission_sets.ask-research]     # other environments, on the ports they open (`serve`):
//! environments = [
//!   { owner = "group:research", ports = [9900] },                                  # every one of the group's
//!   { owner = "user:alice", environment = "notes", ports = [8080, "9000-9010"] },  # or one, by name
//! ]
//!
//! [users.alice]
//! permission_sets = ["nodejs"]
//! requestable_permission_sets = ["prod", "github"]
//! selectable_permission_sets = ["context7"]  # each of alice's environments may be given these
//!                                            # on its own (its `permission_sets`)
//! slack = "U0ALICE"                  # requests for alice's environments are sent here
//! # matrix = "@alice:example.org"    # or here, with [matrix] instead of [slack]
//! tailscale = "alice@example.com"    # who alice is when she comes over the tailnet
//! kubernetes_namespaces = ["dev-env"]  # VMs labelled mondenkind/environment there may be alice's
//!                                      # (one user and any groups may claim a namespace; a VM then
//!                                      # names its owner in its mondenkind/owner annotation)
//! additional_groups = ["notes"]      # every environment of alice's uses what the group notes
//!                                    # lends, as if it named the group itself
//!
//! [users.alice.secrets.github-token]
//! kind = "github-token"              # opaque (the default), github-token or github-app
//! file = "/etc/mondenkind/secrets/alice/github-token"   # read when used; never stored
//! description = "personal access token, repo scope"
//!
//! [users.alice.secrets.cloud-token]
//! supplied = true                    # in place of `file`: asked for over the admin API when a
//!                                    # request wants it (`GET /v1/supplies`), kept in memory alone
//!
//! [users.alice.secrets.github-app]   # installation tokens minted from the App's key
//! kind = "github-app"
//! # host = "ghe.example.com"       # a GitHub Enterprise Server; github.com otherwise
//! file = "/etc/mondenkind/secrets/alice/github-app.pem"
//! app_id = 123456
//! installations = [
//!   { id = 987654321, repositories = ["nomeaning777/*"], permissions = { contents = "write", pull_requests = "write" } },
//!   { id = 123123123, repositories = ["acme/tot"], permissions = { contents = "read" } },
//! ]
//! default = "nomeaning777"           # for requests that name no account (GraphQL); optional
//!
//! [groups.infra]
//! permission_sets = ["cloud"]
//! members = ["alice", "bob"]       # any member approves requests from the group's environments
//! slack_channel = "C0123ABCDE"     # those requests are posted in this Slack channel, once,
//!                                  # and not to each member; the channel's ID, not its name
//! # matrix_room = "!abcdefg:example.org"  # or in this Matrix room, with [matrix]; its ID,
//!                                  # not an alias
//! kubernetes_namespaces = ["infra-env"]
//! additional_groups = ["notes"]    # so does every environment infra is a principal of; a
//!                                  # group so drawn on may draw on others; circles are refused
//!
//! [groups.notes]                   # a credential several principals share is kept here once,
//! permission_sets = ["notes"]      # with the set that lends it; alice and infra draw on it
//!
//! [environments.dev]
//! owner = "user:alice"
//! addresses = ["10.0.0.5/32"]
//! additional_groups = ["infra"]
//! permission_sets = ["context7"]     # for this environment alone, among the owner's
//!                                    # selectable_permission_sets; bound to the owner
//! # a node of its own on the tailnet (needs [tailscale]); its port 22 leads to the
//! # sandbox, for the environment's approvers. `tags` adds Tailscale tags to the one every
//! # environment's node carries, among [tailscale] environment_extra_tags
//! tailnet = { hostname = "dev", forward = [{ port = 22, to = "10.0.0.5:22" }], tags = ["tag:team-a"] }
//! # ports it opens to other environments, each leading to an address inside it; reached
//! # under the environment's name, by environments whose sets say so (`environments`)
//! serve = [{ port = 9900, to = "10.0.0.5:9900" }]
//! # every connection to the internet goes out through this egress, or fails; a set of the
//! # environment's must give it (`egress`)
//! egress = "jp"
//!
//! [[request_rules]]                # a check on top of the grants (docs/request-rules.md):
//! name = "openai"                  # the requests to these hosts are looked into, whatever
//! hosts = ["api.openai.com", "chatgpt.com", "*.chatgpt.com"]   # grants them, and those
//! inspect = "builtin:openai"       # that have the service fetch on its own side refused
//! mode = "observe"                 # off, observe (noted, let through) or enforce
//! owners = ["user:alice"]          # the environments' owners; every one when left out
//! max_body = "32MiB"               # the most of a body read; 32 MiB when left out
//! ```
//!
//! A domain is matched exactly, unless it starts with `*.`, which also matches every name below
//! it (`*.example.com` matches `example.com` and `api.example.com`), or with `regex:`, which
//! matches the whole name against the regular expression.
//!
//! Durations use units of hours and smaller, days and weeks (`"30m"`, `"1h 30m"`, `"7d"`,
//! `"2w"`); a day is always 24 hours. Months and years are not accepted.

use std::collections::{BTreeMap, BTreeSet};

use ipnet::IpNet;
use jiff::{SignedDuration, Span};
use std::net::SocketAddr;
use std::path::PathBuf;

use mondenkind_core::{
    Attachment, BUILTIN_PREFIX, DomainMatcher, DomainMatcherError, EnvValue, EnvironmentId,
    GroupId, IsolatedEnvironment, Permission, PermissionSet, PermissionSetId, Principal, Scope,
    SecretName, SecretParameter, UserId,
};
use mondenkind_store::{
    Contacts, Definitions, Forward, KindError, McpServerSpec, NodeSpec, ScopeProblem, SecretKind,
    SecretSource, SecretSpec, Secrets, UnknownMcpServer, UnreadableVariable,
};
use serde::Deserialize;

use crate::duration::{DurationError, span_to_duration};

/// The channel name under which a user's Slack id is kept: the Slack channel's own name.
pub const SLACK_CHANNEL: &str = mondenkind_slack::CHANNEL_NAME;
/// The channel name under which a user's Matrix id and a group's room are kept.
pub const MATRIX_CHANNEL: &str = mondenkind_matrix::CHANNEL_NAME;
/// The contact channel holding a user's Tailscale login.
pub const TAILSCALE_CHANNEL: &str = "tailscale";

#[derive(Debug, thiserror::Error)]
pub enum DefinitionsError {
    #[error("invalid TOML: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("permission set name {0:?}: {1}")]
    PermissionSetId(String, #[source] mondenkind_core::IdError),
    #[error("user name {0:?}: {1}")]
    UserId(String, #[source] mondenkind_core::IdError),
    #[error("group name {0:?}: {1}")]
    GroupId(String, #[source] mondenkind_core::IdError),
    #[error("group {group}: member {name:?}: {source}")]
    Member {
        group: String,
        name: String,
        #[source]
        source: mondenkind_core::IdError,
    },
    #[error("environment name {0:?}: {1}")]
    EnvironmentId(String, #[source] mondenkind_core::IdError),
    #[error("permission set {set}: domain {entry:?}: {source}")]
    Domain {
        set: String,
        entry: String,
        #[source]
        source: DomainMatcherError,
    },
    #[error("permission set {set}: http {domain:?}: {source}")]
    Http {
        set: String,
        domain: String,
        #[source]
        source: mondenkind_core::HttpAccessError,
    },
    #[error("permission set {set}: tcp {domain:?}: {source}")]
    Tcp {
        set: String,
        domain: String,
        #[source]
        source: mondenkind_core::TcpError,
    },
    #[error("permission set {set}: tcp: {source}")]
    TcpAddress {
        set: String,
        #[source]
        source: crate::AddressRefused,
    },
    #[error("permission set {set}: environments: {source}")]
    EnvironmentRule {
        set: String,
        #[source]
        source: mondenkind_core::EnvironmentAccessError,
    },
    #[error("permission set {set}: gcp role {role:?}: {source}")]
    GcpRole {
        set: String,
        role: String,
        #[source]
        source: mondenkind_core::IdError,
    },
    #[error("permission set {set}: warpgate: {source}")]
    WarpgateRole {
        set: String,
        #[source]
        source: mondenkind_core::WarpgateRoleError,
    },
    #[error("permission set {set}: egress {egress:?}: {source}")]
    Egress {
        set: String,
        egress: String,
        #[source]
        source: mondenkind_core::IdError,
    },
    #[error("environment {environment}: egress {egress:?}: {source}")]
    EnvironmentEgress {
        environment: String,
        egress: String,
        #[source]
        source: mondenkind_core::IdError,
    },
    #[error("permission set {set}: cloudsql: {source}")]
    CloudSqlInstance {
        set: String,
        #[source]
        source: mondenkind_core::CloudSqlInstanceError,
    },
    #[error("{field}: {source}")]
    Duration {
        /// Where the duration was written, such as `permission set a: max_request_duration`.
        field: String,
        #[source]
        source: DurationError,
    },
    #[error(
        "environment {environment}: owner {owner:?} must be \"user:<name>\" or \"group:<name>\""
    )]
    Owner { environment: String, owner: String },
    #[error(
        "environment {environment}: tailnet hostname {hostname:?} is not a DNS label \
         (1 to 63 of a-z, 0-9 and -, not at the ends)"
    )]
    Hostname {
        environment: String,
        hostname: String,
    },
    #[error("environment {environment}: tailnet tag {tag:?}: {reason}")]
    Tag {
        environment: String,
        tag: String,
        reason: &'static str,
    },
    #[error("environments {first} and {second} share the tailnet hostname {hostname:?}")]
    DuplicateHostname {
        hostname: String,
        first: String,
        second: String,
    },
    #[error("environment {environment}: forward {port} -> {to}: ports must not be 0")]
    ForwardPort {
        environment: String,
        port: u16,
        to: SocketAddr,
    },
    #[error("environment {environment}: port {port} is forwarded twice")]
    DuplicateForward { environment: String, port: u16 },
    #[error(
        "environment {environment}: forward {port} -> {to}: the address is outside the \
         environment's addresses"
    )]
    ForwardTarget {
        environment: String,
        port: u16,
        to: SocketAddr,
    },
    #[error("environment {environment}: port {port} is served twice")]
    DuplicateServe { environment: String, port: u16 },
    #[error(
        "{principal}: kubernetes namespace {namespace:?} is not a DNS label \
         (1 to 63 of a-z, 0-9 and -, not at the ends)"
    )]
    Namespace {
        principal: String,
        namespace: String,
    },
    #[error(
        "users {first} and {second} both claim the kubernetes namespace {namespace:?}: a namespace is one user's, with any groups, since whoever makes a workload there cannot be told from another user"
    )]
    SharedNamespaceUsers {
        namespace: String,
        first: String,
        second: String,
    },
    #[error("users {first} and {second} share the {channel} contact {id:?}")]
    DuplicateContact {
        channel: String,
        id: String,
        first: String,
        second: String,
    },
    #[error(
        "group {group}: slack_channel {channel:?} is not a Slack channel id: C or G, then capital letters and digits, as in \"C0123ABCDE\"; a channel's name and a person's id are not taken"
    )]
    SlackChannel { group: String, channel: String },
    #[error("user {user}: matrix {id:?} is not a Matrix user id, as in \"@alice:example.org\"")]
    MatrixUser { user: String, id: String },
    #[error(
        "group {group}: matrix_room {room:?} is not a Matrix room id: \"!\", then the room's own id, as in \"!abcdefg:example.org\"; an alias (#infra:example.org) is not taken"
    )]
    MatrixRoom { group: String, room: String },
    #[error("{owner}: secret name {name:?}: {source}")]
    SecretName {
        owner: String,
        name: String,
        #[source]
        source: mondenkind_core::IdError,
    },
    /// A principal declares a secret whose name is a temporary secret's.
    #[error(
        "{owner}: secret {name}: a name beginning with {prefix} is a temporary secret's, which an environment declares in a request; choose another",
        prefix = mondenkind_core::TEMPORARY_SECRET_PREFIX
    )]
    TemporarySecretName { owner: String, name: String },
    #[error("{owner}: secret {name}: {source}")]
    SecretKind {
        owner: String,
        name: String,
        #[source]
        source: KindError,
    },
    #[error("{owner}: secret {name}: {detail}")]
    SecretFields {
        owner: String,
        name: String,
        detail: String,
    },
    #[error(transparent)]
    Scope(#[from] Box<ScopeProblem>),
    #[error("permission set {set}: jwt {audience:?}: {source}")]
    Jwt {
        set: String,
        audience: String,
        #[source]
        source: mondenkind_core::JwtError,
    },
    #[error("permission set {set}: jwt {audience:?}: inject into {domain:?}: {source}")]
    JwtInject {
        set: String,
        audience: String,
        domain: String,
        #[source]
        source: Box<mondenkind_core::InjectionError>,
    },
    #[error(
        "permission set {set}: jwt {audience:?}: the claim {claim:?} is said twice with different texts{}; \
         a list adds up, a text does not",
        included.as_ref().map(|i| format!(", once by {i}, which it includes")).unwrap_or_default()
    )]
    JwtClaim {
        set: String,
        audience: String,
        claim: String,
        included: Option<String>,
    },
    #[error("permission set {set}: {table} {name:?} is not an environment variable name")]
    EnvName {
        set: String,
        table: &'static str,
        name: String,
    },
    #[error(
        "permission set {set}: {table} {name}: secret {secret:?} is not among the set's secrets"
    )]
    EnvSecret {
        set: String,
        table: &'static str,
        name: String,
        secret: String,
    },
    #[error("permission set {set}: gitconfig key {key:?} must be section.key")]
    GitconfigKey { set: String, key: String },
    #[error(
        "permission set {set}: includes {first} and {second}, which set {table} {name} to different values"
    )]
    IncludeEnv {
        set: String,
        table: &'static str,
        first: String,
        second: String,
        name: String,
    },
    #[error(
        "permission set {set}: includes {first} and {second}, which set gitconfig {key} to different values"
    )]
    IncludeGitconfig {
        set: String,
        first: String,
        second: String,
        key: String,
    },
    #[error("permission set {set}: secret name {name:?}: {source}")]
    SecretParameter {
        set: String,
        name: String,
        #[source]
        source: mondenkind_core::IdError,
    },
    #[error("permission set {set}: inject: secret {secret:?} is not among the set's secrets")]
    InjectSecret { set: String, secret: String },
    #[error("permission set {set}: ssh: secret {secret:?} is not among the set's secrets")]
    SshSecret { set: String, secret: String },
    #[error("permission set {set}: ssh: {host}: {source}")]
    Ssh {
        set: String,
        host: String,
        #[source]
        source: mondenkind_core::SshTargetError,
    },
    #[error("permission set {set}: includes {included:?}, which is not a permission set")]
    Include { set: String, included: String },
    #[error("there is no built-in permission set {name}; `mondenkind-proxybox builtin` lists them")]
    BuiltinUnknown { name: String },
    #[error("built-in permission set {set}: parameter {parameter}: {reason}")]
    BuiltinParameter {
        set: String,
        parameter: String,
        reason: String,
    },
    #[error("permission set {set}: names starting with builtin: are ProxyBox's own sets")]
    BuiltinReserved { set: String },
    #[error("permission set {set}: only built-in sets take parameters")]
    Parameters { set: String },
    #[error("sets/builtin.toml: {0}")]
    BuiltinSource(String),
    #[error("permission set {set}: includes itself, through {through}")]
    IncludeCycle { set: String, through: String },
    #[error(
        "permission set {set}: includes {included}, but the two ask for secret {secret} with different scopes"
    )]
    IncludeSecret {
        set: String,
        included: String,
        secret: String,
    },
    #[error(
        "permission set {set}: max_request_duration is longer than that of {included}, which it includes \
         (a limit of the definitions' own sets is a ceiling; a built-in set's is a default, which may be lengthened)"
    )]
    IncludeDuration { set: String, included: String },
    #[error(
        "permission set {set}: max_request_duration {value:?} is neither a span (\"8h\") nor \"unlimited\""
    )]
    Limit { set: String, value: String },
    #[error("permission set {set}: mcp {server:?}: {source}")]
    Mcp {
        set: String,
        server: String,
        #[source]
        source: mondenkind_core::McpError,
    },
    #[error("MCP server name {0:?}: {1}")]
    McpServerId(String, #[source] mondenkind_core::IdError),
    #[error("MCP server {server}: url {url:?} must start with https:// or http://")]
    McpUrl { server: String, url: String },
    #[error(
        "MCP server {0}: the name is a built-in server's (mondenkind-proxybox builtin); declare yours under another"
    )]
    McpBuiltinName(String),
    #[error(transparent)]
    UnknownMcpServer(#[from] UnknownMcpServer),
    #[error(transparent)]
    UnreadableVariable(#[from] Box<UnreadableVariable>),
    #[error("permission set {set}: inject {secret:?} into {domain:?}: {source}")]
    Inject {
        set: String,
        secret: String,
        domain: String,
        #[source]
        source: mondenkind_core::InjectionError,
    },
    #[error("request rule name {0:?}: {1}")]
    RequestRuleName(String, #[source] mondenkind_core::IdError),
    #[error("request rule {0}: two rules have the name")]
    DuplicateRequestRule(String),
    #[error("request rule {rule}: {source}")]
    RequestRule {
        rule: String,
        #[source]
        source: mondenkind_core::RequestRuleError,
    },
    #[error("request rule {rule}: host {host:?}: {source}")]
    RequestRuleHost {
        rule: String,
        host: String,
        #[source]
        source: DomainMatcherError,
    },
    #[error("request rule {rule}: owner {owner:?}: {reason}")]
    RequestRuleOwner {
        rule: String,
        owner: String,
        reason: &'static str,
    },
    #[error(
        "request rule {rule}: max_body {value:?} is not a size: write bytes, or a number with B, KiB, MiB or GiB (\"32MiB\")"
    )]
    RequestRuleSize { rule: String, value: String },
    /// The definitions do not fit together: a reference to an unknown set, overlapping
    /// environment addresses, and so on.
    #[error(transparent)]
    Policy(#[from] mondenkind_core::PolicyError),
}

/// The whole definitions file.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefinitionsFile {
    #[serde(default)]
    pub mcp_servers: BTreeMap<String, McpServerConfig>,
    #[serde(default)]
    pub permission_sets: BTreeMap<String, PermissionSetConfig>,
    #[serde(default)]
    pub users: BTreeMap<String, UserConfig>,
    #[serde(default)]
    pub groups: BTreeMap<String, GroupConfig>,
    #[serde(default)]
    pub environments: BTreeMap<String, EnvironmentConfig>,
    /// Checks that requests to some hosts get beyond the grants, in the order written.
    #[serde(default)]
    pub request_rules: Vec<RequestRuleConfig>,
}

/// A request rule, as written (`[[request_rules]]`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestRuleConfig {
    pub name: String,
    /// Domain matchers, as `domains` takes them.
    pub hosts: Vec<String>,
    /// The built-in inspector: `builtin:openai`, `builtin:anthropic`.
    pub inspect: String,
    /// `off`, `observe` or `enforce`; to be written, so that nobody is surprised by either.
    pub mode: String,
    /// `user:<name>` and `group:<name>`; every environment when left out.
    #[serde(default)]
    pub owners: Option<Vec<String>>,
    /// Bytes, or a size with a unit (`"32MiB"`).
    #[serde(default)]
    pub max_body: Option<SizeConfig>,
}

/// A size, in bytes or with a binary unit.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum SizeConfig {
    Bytes(u64),
    Text(String),
}

/// What a set kept from one version of the definitions to the next lets through more or
/// less: its permissions, the secrets it names with their scopes and every detail of their
/// injections, its variables and git configuration, and its request limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetChange {
    pub set: String,
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

/// The sets in both `before` and `after` whose permissions or secrets differ. A built-in set
/// changes with ProxyBox itself, without a line of the definitions changing: this is how an
/// administrator learns what a new version brought.
pub fn set_changes(before: &[PermissionSet], after: &[PermissionSet]) -> Vec<SetChange> {
    let shown =
        |set: &PermissionSet| -> BTreeSet<String> {
            set.permissions
                .iter()
                .map(ToString::to_string)
                .chain(set.secrets.iter().flat_map(|secret| {
                    // Whole: a path, a header or `when` widened is a change like a host added.
                    std::iter::once(format!("secret {} scope {:?}", secret.name, secret.scope))
                        .chain(secret.inject.iter().map(move |injection| {
                            format!("secret {} into {injection:?}", secret.name)
                        }))
                }))
                .chain(
                    set.env
                        .iter()
                        .map(|(name, value)| format!("env {name} = {value:?}")),
                )
                .chain(
                    set.exec_env
                        .iter()
                        .map(|(name, value)| format!("exec_env {name} = {value:?}")),
                )
                .chain(
                    set.gitconfig
                        .iter()
                        .map(|(key, value)| format!("gitconfig {key} = {value}")),
                )
                .chain(std::iter::once(format!(
                    "max_request_duration {:?}",
                    set.max_request_duration
                )))
                .collect()
        };
    after
        .iter()
        .filter_map(|new| {
            let old = before.iter().find(|old| old.id == new.id)?;
            let (old, new_shown) = (shown(old), shown(new));
            let added: Vec<String> = new_shown.difference(&old).cloned().collect();
            let removed: Vec<String> = old.difference(&new_shown).cloned().collect();
            (!added.is_empty() || !removed.is_empty()).then(|| SetChange {
                set: new.id.to_string(),
                added,
                removed,
            })
        })
        .collect()
}

/// Logs [`set_changes`], one line per set.
pub fn log_set_changes(before: &[PermissionSet], after: &[PermissionSet]) {
    for change in set_changes(before, after) {
        tracing::info!(
            set = %change.set,
            added = ?change.added,
            removed = ?change.removed,
            builtin = change.set.starts_with(BUILTIN_PREFIX),
            "permission set changed"
        );
    }
}

/// A set's request limit as written: a span, or the word `unlimited`.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum LimitConfig {
    Span(Span),
    Word(String),
}

/// The word that allows approvals without expiry.
const UNLIMITED: &str = "unlimited";

/// A set another one includes: by name, or a built-in one with its parameters.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum IncludeConfig {
    Name(String),
    With(IncludeWith),
}

/// A built-in set included with its parameters.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncludeWith {
    pub set: String,
    #[serde(default)]
    pub with: BTreeMap<String, String>,
}

/// A permission set: its permissions listed per kind, plus what approvers need to know.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionSetConfig {
    #[serde(default)]
    pub description: String,
    /// Other sets whose permissions, secrets and injections this set has too, by name, or as
    /// `{ set = "builtin:...", with = { ... } }` with a built-in set's parameters. Nesting is
    /// fine, a cycle is not. The set's own entries are added to theirs.
    #[serde(default)]
    pub includes: Vec<IncludeConfig>,
    /// Parameters, which only built-in sets have (`builtin.rs`); here, an error.
    #[serde(default)]
    pub parameters: BTreeMap<String, toml::Value>,
    /// Longest approval of a request for this set, or `"unlimited"` for approvals without
    /// expiry. Omitted: the shortest of the sets it includes, or without expiry when they
    /// name none. Longer than a set it includes only when that one is built in, whose limit
    /// is a default, not a ceiling.
    #[serde(default)]
    pub max_request_duration: Option<LimitConfig>,
    /// Hosts reachable without limits.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Hosts reachable within limits; such connections are intercepted and checked.
    #[serde(default)]
    pub http: Vec<HttpRuleConfig>,
    /// Relayed MCP servers, each limited to tools (omitted: every tool).
    #[serde(default)]
    pub mcp: Vec<McpRuleConfig>,
    /// Hosts, or addresses, reachable over raw TCP on the given ports; nothing inside is
    /// checked.
    #[serde(default)]
    pub tcp: Vec<TcpRuleConfig>,
    /// Other environments, reachable over raw TCP on those of the given ports that they
    /// open (`serve`): every environment of an owner, or one of them.
    #[serde(default)]
    pub environments: Vec<EnvironmentRuleConfig>,
    /// Roles towards GCP, as claims in the tokens the environments get for the workload
    /// identity pool.
    #[serde(default)]
    pub gcp: Vec<String>,
    /// Google's hosts, reachable with the credentials pinned to those tokens: every request
    /// is looked at, and credentials brought in from elsewhere are refused.
    #[serde(default)]
    pub gcp_hosts: Vec<String>,
    /// Roles at the Warpgate bastion, by their names there, letter for letter. Which targets
    /// a role reaches is said at Warpgate; the set says who is to hold the role.
    #[serde(default)]
    pub warpgate: Vec<String>,
    /// Egresses an environment may go out through, by the names ProxyBox's configuration
    /// gives them (`[tailscale.egress.<name>]`). They reach no host by themselves.
    #[serde(default)]
    pub egress: Vec<String>,
    /// Cloud SQL instances, by their connection names (`project:region:instance`), reached
    /// through their connectors at the addresses the Admin API gives for them.
    #[serde(default)]
    pub cloudsql: Vec<String>,
    /// Tokens ProxyBox signs that say who the environment is, each for an audience.
    #[serde(default)]
    pub jwt: Vec<JwtRuleConfig>,
    /// Secrets of the principal the set is bound to, by name, with an optional scope.
    #[serde(default)]
    pub secrets: Vec<SecretEntry>,
    /// Where the proxy puts the set's secrets into requests.
    #[serde(default)]
    pub inject: Vec<InjectConfig>,
    /// Where the set's SSH keys log in: ProxyBox signs such logins and the keys stay with
    /// it. The server is reached on that port as with a `tcp` rule.
    #[serde(default)]
    pub ssh: Vec<SshConfig>,
    /// Environment variables an environment holding the set should have: a literal, or
    /// `{ secret = "name" }` for the value of one of the set's secrets.
    #[serde(default)]
    pub env: BTreeMap<String, EnvValueConfig>,
    /// Variables given only to a command run with `mondenkind secret exec --env NAME`, never
    /// printed by `mondenkind env`; written as `env` is.
    #[serde(default)]
    pub exec_env: BTreeMap<String, EnvValueConfig>,
    /// git configuration such an environment should have, `"section.key" = "value"`.
    #[serde(default)]
    pub gitconfig: BTreeMap<String, String>,
}

/// A value in a set's `env`: text, or a secret of the set's by name.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum EnvValueConfig {
    Literal(String),
    Secret { secret: String },
}

/// A remote MCP server, by the name permission sets use.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct McpServerConfig {
    /// The Streamable HTTP endpoint, `https://...`.
    pub url: String,
    #[serde(default)]
    pub description: String,
}

/// Access to a relayed MCP server: its name, and the tools allowed (omitted: every tool).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct McpRuleConfig {
    pub server: String,
    #[serde(default)]
    pub tools: Option<Vec<String>>,
}

/// Raw TCP to the hosts `domain` matches, on `ports`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TcpRuleConfig {
    /// As elsewhere, or an IPv4 address, for a server that has no name: public, or on a
    /// private network, which the definitions alone grant.
    pub domain: String,
    /// Each a port (`5432`) or a range (`"6000-6010"`).
    pub ports: Vec<PortSpec>,
}

/// Raw TCP to other environments on `ports`: every environment of `owner`, or the one
/// named. The owner is always said: an environment is reached while it is that owner's, and
/// a name that another owner's environment comes to carry is not what was meant.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentRuleConfig {
    /// `user:<name>` or `group:<name>`.
    pub owner: String,
    /// One environment of the owner's, by name. Omitted: every one, those made later too.
    #[serde(default)]
    pub environment: Option<String>,
    /// Each a port (`9900`) or a range (`"9900-9910"`).
    pub ports: Vec<PortSpec>,
}

/// A port as written in a `tcp` rule: a number, or a string that may be a range.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum PortSpec {
    Number(u16),
    Text(String),
}

impl PortSpec {
    fn text(&self) -> String {
        match self {
            PortSpec::Number(port) => port.to_string(),
            PortSpec::Text(text) => text.clone(),
        }
    }
}

/// One secret of the set goes into one header of requests to the hosts `domain` matches.
/// One server an SSH key of the set's may log in to.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SshConfig {
    /// A name from the set's `secrets`: an `ssh-key`, which ProxyBox made
    /// (`mondenkind user ssh-key create`).
    pub secret: String,
    /// The server's exact name.
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    /// The server's public host keys, `ssh-ed25519 AAAA...`, as `ssh-keyscan` prints them
    /// after the name: what the environments trust it by, and what a login is tied to.
    pub host_keys: Vec<String>,
    /// The login names the key may be used for; `*` stands for any run of characters.
    pub users: Vec<String>,
    /// Sign for clients that do not prove which server they talk to (anything but
    /// OpenSSH 8.9 and later): only the login name is checked then.
    #[serde(default)]
    pub any_client: bool,
}

fn default_ssh_port() -> u16 {
    22
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InjectConfig {
    /// A name from the set's `secrets`.
    pub secret: String,
    pub domain: String,
    pub header: String,
    /// `{value}` (the default), or text around `{value}` or `{basic:<user>}`.
    #[serde(default)]
    pub format: Option<String>,
    /// Only requests for these paths (`*` one segment, `**` any number, text around one
    /// `*`); every path when omitted. On those paths it wins over an injection of the same
    /// header without paths.
    #[serde(default)]
    pub paths: Option<Vec<String>>,
    /// Only requests of these methods (`GET`, `POST`; case does not matter, and `GET` does
    /// not take `HEAD` with it); every method when omitted. On those methods it wins over
    /// an injection of the same header that is alike in its paths and names no methods.
    #[serde(default)]
    pub methods: Option<Vec<String>>,
    /// `placeholder` (the default): only requests whose header carries `mondenkind-injected`
    /// get the secret; `always`: every request, for clients that cannot send a header.
    #[serde(default)]
    pub when: Option<String>,
    /// `mondenkind-injected:<name>`: only requests whose header carries the placeholder with
    /// this name get the secret, and a request that says a name gets nothing else. Not with
    /// `when = "always"`.
    #[serde(default)]
    pub placeholder: Option<String>,
}

/// Tokens for one audience: what the set adds to what they say, and the requests the proxy
/// puts a fresh one into.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JwtRuleConfig {
    /// The `aud` the program checking the token expects.
    pub audience: String,
    /// Claims the set adds: a text, or a list of texts, which adds up with other sets'.
    #[serde(default)]
    pub claims: BTreeMap<String, ClaimConfig>,
    /// Where the proxy puts the token into requests: one place, or several.
    #[serde(default)]
    pub inject: JwtInjectEntries,
}

/// What a set says in a claim.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum ClaimConfig {
    Text(String),
    List(Vec<String>),
}

/// `inject` of a `jwt` entry: a table, or a list of them.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum JwtInjectEntries {
    One(JwtInjectConfig),
    Many(Vec<JwtInjectConfig>),
}

impl Default for JwtInjectEntries {
    fn default() -> Self {
        Self::Many(Vec::new())
    }
}

/// A fresh token goes into one header of requests to the hosts `domain` matches.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JwtInjectConfig {
    pub domain: String,
    pub header: String,
    /// `{value}` (the default), or text around it, such as `Bearer {value}`.
    #[serde(default)]
    pub format: Option<String>,
    /// Only requests for these paths; every path when omitted.
    #[serde(default)]
    pub paths: Option<Vec<String>>,
    /// Only requests of these methods; every method when omitted.
    #[serde(default)]
    pub methods: Option<Vec<String>>,
    /// `placeholder` (the default): only requests whose header carries `mondenkind-injected`
    /// get the token; `always`: every request.
    #[serde(default)]
    pub when: Option<String>,
    /// `mondenkind-injected:<name>`: only requests that ask by this name get the token.
    #[serde(default)]
    pub placeholder: Option<String>,
}

/// Limited HTTP access: the domain, and the methods and path patterns allowed (omitted:
/// any). Paths match by segment: text as it is, `*` for one segment, `**` for any number,
/// or text around one `*` (`*.zip`).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HttpRuleConfig {
    pub domain: String,
    #[serde(default)]
    pub methods: Option<Vec<String>>,
    #[serde(default)]
    pub paths: Option<Vec<String>>,
}

/// A secret a permission set asks for: `"name"`, or `{ name = "...", scope = { ... } }`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum SecretEntry {
    Name(String),
    Scoped {
        name: String,
        #[serde(default)]
        scope: Scope,
    },
}

/// A user: what they attach to their environments, and where to reach them.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UserConfig {
    /// Granted without asking.
    #[serde(default)]
    pub permission_sets: Vec<String>,
    /// Obtainable through an approved request.
    #[serde(default)]
    pub requestable_permission_sets: Vec<String>,
    /// What each of the user's environments may be given on its own, chosen in its
    /// definition.
    #[serde(default)]
    pub selectable_permission_sets: Vec<String>,
    /// The user's Slack id (`U…`): who they are when they click, and where their requests go.
    #[serde(default)]
    pub slack: Option<String>,
    /// The user's Matrix id (`@alice:example.org`): who they are when they react or reply,
    /// and whom their requests are sent to, in a direct chat.
    #[serde(default)]
    pub matrix: Option<String>,
    /// The user's Tailscale login (`alice@example.com`): who they are when they reach
    /// ProxyBox over the tailnet from a device of their own.
    #[serde(default)]
    pub tailscale: Option<String>,
    /// Kubernetes namespaces whose workloads labelled `mondenkind/environment` are the
    /// user's environments, kept in step by the `kubernetes` subcommand.
    #[serde(default)]
    pub kubernetes_namespaces: Vec<String>,
    /// Groups every environment of the user draws on, as if each named them among its own
    /// `additional_groups`: they lend their sets and secrets, and decide nothing.
    #[serde(default)]
    pub additional_groups: Vec<String>,
    /// The user's secrets, by name.
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretConfig>,
}

/// What a group attaches to its environments.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GroupConfig {
    /// Declared users; any of them approves requests from the group's environments.
    #[serde(default)]
    pub members: Vec<String>,
    /// The id of the Slack channel (`C…`) that requests from the group's environments are
    /// posted in, once, for its members. A place and no more: who a member is, and so who
    /// may decide there, is said by the member's own `slack`. Several groups may name the
    /// same channel.
    #[serde(default)]
    pub slack_channel: Option<String>,
    /// The id of the Matrix room (`!…`) that requests from the group's environments are
    /// posted in, once, for its members: a place, as `slack_channel` is. Several groups may
    /// name the same room.
    #[serde(default)]
    pub matrix_room: Option<String>,
    /// Kubernetes namespaces whose workloads labelled `mondenkind/environment` are the
    /// group's environments, kept in step by the `kubernetes` subcommand.
    #[serde(default)]
    pub kubernetes_namespaces: Vec<String>,
    /// Granted without asking.
    #[serde(default)]
    pub permission_sets: Vec<String>,
    /// Obtainable through an approved request.
    #[serde(default)]
    pub requestable_permission_sets: Vec<String>,
    /// What each of the group's environments may be given on its own, chosen in its
    /// definition.
    #[serde(default)]
    pub selectable_permission_sets: Vec<String>,
    /// Groups this one draws on: every environment that uses this group, as its owner or as
    /// an additional group, uses them too. They lend their sets and secrets and decide
    /// nothing; their members are not this group's. May nest; a circle is refused.
    #[serde(default)]
    pub additional_groups: Vec<String>,
    /// The group's secrets, by name.
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretConfig>,
}

/// A secret: what it is and where its value is read from.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SecretConfig {
    /// `opaque` (the default), `github-token`, `github-app`, `github-oauth-app`,
    /// `google-oauth-client`, `pagerduty-app`, `slack-oauth-app` or
    /// `kubernetes-service-account`.
    #[serde(default)]
    pub kind: Option<String>,
    /// File holding the value; read when the secret is used. The private key (PEM) for a
    /// GitHub App, the client secret for a GitHub App as an OAuth client, for a Google OAuth
    /// client, for a PagerDuty App and for a Slack app. Every kind but
    /// `kubernetes-service-account`, whose tokens ProxyBox asks the cluster for, has one.
    #[serde(default)]
    pub file: Option<PathBuf>,
    /// `opaque` and `github-token` only, in place of `file`: whoever runs ProxyBox supplies
    /// the value over the admin API when a request wants it ([`crate::supplies`]). ProxyBox
    /// keeps it in memory for a while, and nowhere else.
    #[serde(default)]
    pub supplied: bool,
    #[serde(default)]
    pub description: String,
    /// Whether the value is handed out to environments that hold the secret (`mondenkind
    /// secret get` and `exec`, a set's variables). Left out, the secret is only ever put
    /// into requests (`inject`).
    #[serde(default)]
    pub readable: bool,
    /// `github-app` only.
    #[serde(default)]
    pub app_id: Option<u64>,
    /// `github-app` only: where the App is installed, and what it may do there.
    #[serde(default)]
    pub installations: Vec<InstallationConfig>,
    /// `github-app` only: the account serving requests that name none.
    #[serde(default)]
    pub default: Option<String>,
    /// `github-app` and `github-oauth-app`: the GitHub Enterprise Server the App belongs to,
    /// by host name; github.com otherwise.
    #[serde(default)]
    pub host: Option<String>,
    /// `github-oauth-app`, `google-oauth-client`, `pagerduty-app` and `slack-oauth-app`: the
    /// client ID.
    #[serde(default)]
    pub client_id: Option<String>,
    /// `pagerduty-app` only: the account's subdomain, `acme` of acme.pagerduty.com.
    #[serde(default)]
    pub subdomain: Option<String>,
    /// `pagerduty-app` only: `us` (the default) or `eu`.
    #[serde(default)]
    pub region: Option<String>,
    /// `pagerduty-app`: the permissions the App was given on PagerDuty, the most its tokens
    /// ask for. `slack-oauth-app`: the user scopes people sign in for, the most a sign-in asks
    /// for.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// `pagerduty-app` and `slack-oauth-app`: the redirect URL registered with the app, for
    /// people to sign in through it.
    #[serde(default)]
    pub redirect_uri: Option<String>,
    /// `slack-oauth-app` only: the workspace (`T…`) or organization (`E…`) people sign in to,
    /// when only one is to be.
    #[serde(default)]
    pub team: Option<String>,
    /// `kubernetes-service-account` only: the namespace of the service account.
    #[serde(default)]
    pub namespace: Option<String>,
    /// `kubernetes-service-account` only: the service account whose tokens are put into
    /// requests.
    #[serde(default)]
    pub service_account: Option<String>,
}

/// One installation of a GitHub App.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InstallationConfig {
    pub id: u64,
    /// `owner/name` or `owner/*`, all in one account.
    pub repositories: Vec<String>,
    /// Permission name to `read`, `write` or `admin`: the widest the App is used with.
    #[serde(default)]
    pub permissions: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentConfig {
    /// `user:<name>` or `group:<name>`.
    pub owner: String,
    #[serde(default)]
    pub addresses: Vec<IpNet>,
    #[serde(default)]
    pub additional_groups: Vec<String>,
    /// Sets for this environment alone, among the owner's `selectable_permission_sets`;
    /// bound to the owner.
    #[serde(default)]
    pub permission_sets: Vec<String>,
    /// The environment's node on the tailnet, if it gets one.
    #[serde(default)]
    pub tailnet: Option<EnvironmentTailnet>,
    /// Ports the environment opens to other environments, which reach them under its name
    /// when a set of theirs says so (`environments`).
    #[serde(default)]
    pub serve: Vec<ServeConfig>,
    /// The egress every connection of the environment's to the internet goes out through,
    /// unless it asks for another: while a set of the environment's gives it, and never
    /// directly instead.
    #[serde(default)]
    pub egress: Option<String>,
}

/// A port of an environment's name and the address inside the environment it leads to.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServeConfig {
    /// The port other environments connect to.
    pub port: u16,
    /// `ip:port` inside the environment's addresses.
    pub to: SocketAddr,
}

/// An environment's presence on the tailnet.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentTailnet {
    /// The device name: a DNS label, unique among environments.
    pub hostname: String,
    /// Ports on the node that lead into the environment, for its approvers.
    #[serde(default)]
    pub forward: Vec<ForwardConfig>,
    /// Tailscale tags the node carries besides the one every environment's node carries,
    /// such as `tag:team-a`, read in lower case as Tailscale reads them; ProxyBox takes only
    /// those `[tailscale] environment_extra_tags` lists.
    #[serde(default)]
    pub tags: Vec<String>,
}

/// A port on the node and the address inside the environment it leads to.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ForwardConfig {
    /// The port on the node.
    pub port: u16,
    /// `ip:port` inside the environment's addresses.
    pub to: SocketAddr,
}

impl DefinitionsFile {
    pub fn parse(text: &str) -> Result<Self, DefinitionsError> {
        Ok(toml::from_str(text)?)
    }

    /// The definitions, with every identifier and reference validated; the result builds a
    /// policy, so what it describes is known to fit together.
    pub fn into_definitions(self) -> Result<Definitions, DefinitionsError> {
        // Built-in sets named by users and groups, besides those sets include.
        let named: Vec<String> = self
            .users
            .values()
            .flat_map(|user| {
                user.permission_sets
                    .iter()
                    .chain(&user.requestable_permission_sets)
                    .chain(&user.selectable_permission_sets)
            })
            .chain(self.groups.values().flat_map(|group| {
                group
                    .permission_sets
                    .iter()
                    .chain(&group.requestable_permission_sets)
                    .chain(&group.selectable_permission_sets)
            }))
            .filter(|name| name.starts_with(BUILTIN_PREFIX))
            .cloned()
            .collect();
        let permission_sets = resolve_permission_sets(self.permission_sets, &named)?;

        let mut attachments = BTreeMap::new();
        let mut contacts: BTreeMap<UserId, Contacts> = BTreeMap::new();
        let mut secrets: BTreeMap<Principal, Secrets> = BTreeMap::new();
        let mut contact_owners: BTreeMap<(&str, String), String> = BTreeMap::new();
        let mut kubernetes_namespaces: BTreeMap<String, BTreeSet<Principal>> = BTreeMap::new();
        let mut additional_groups: BTreeMap<Principal, BTreeSet<GroupId>> = BTreeMap::new();
        for (name, user) in self.users {
            let id = UserId::new(&name).map_err(|e| DefinitionsError::UserId(name.clone(), e))?;
            let drawn_on = group_ids(user.additional_groups)?;
            if !drawn_on.is_empty() {
                additional_groups.insert(Principal::User(id.clone()), drawn_on);
            }
            if !user.secrets.is_empty() {
                let owner = Principal::User(id.clone());
                secrets.insert(owner.clone(), secret_specs(&owner, user.secrets)?);
            }
            if let Some(id) = &user.matrix
                && !mondenkind_matrix::is_user_id(id)
            {
                return Err(DefinitionsError::MatrixUser {
                    user: name,
                    id: id.clone(),
                });
            }
            for (channel, contact) in [
                (SLACK_CHANNEL, user.slack),
                (MATRIX_CHANNEL, user.matrix),
                (TAILSCALE_CHANNEL, user.tailscale),
            ] {
                let Some(contact) = contact else {
                    continue;
                };
                if let Some(first) = contact_owners.insert((channel, contact.clone()), name.clone())
                {
                    return Err(DefinitionsError::DuplicateContact {
                        channel: channel.to_owned(),
                        id: contact,
                        first,
                        second: name,
                    });
                }
                contacts
                    .entry(id.clone())
                    .or_default()
                    .insert(channel.to_owned(), contact);
            }
            claim_namespaces(
                &mut kubernetes_namespaces,
                Principal::User(id.clone()),
                user.kubernetes_namespaces,
            )?;
            attachments.insert(
                Principal::User(id),
                attachment(
                    user.permission_sets,
                    user.requestable_permission_sets,
                    user.selectable_permission_sets,
                )?,
            );
        }
        let mut members = BTreeMap::new();
        let mut group_contacts: BTreeMap<GroupId, Contacts> = BTreeMap::new();
        for (name, group) in self.groups {
            let id = GroupId::new(&name).map_err(|e| DefinitionsError::GroupId(name.clone(), e))?;
            let users = group
                .members
                .iter()
                .map(|member| {
                    UserId::new(member).map_err(|source| DefinitionsError::Member {
                        group: name.clone(),
                        name: member.clone(),
                        source,
                    })
                })
                .collect::<Result<std::collections::BTreeSet<_>, _>>()?;
            if !users.is_empty() {
                members.insert(id.clone(), users);
            }
            if let Some(channel) = group.slack_channel {
                // An id and nothing else. A name does not say which channel, and a person's
                // id would lead a group's requests to that one person.
                if !mondenkind_slack::is_channel_id(&channel) {
                    return Err(DefinitionsError::SlackChannel {
                        group: name,
                        channel,
                    });
                }
                group_contacts
                    .entry(id.clone())
                    .or_default()
                    .insert(SLACK_CHANNEL.to_owned(), channel);
            }
            if let Some(room) = group.matrix_room {
                // An id and nothing else: an alias may be pointed at another room later.
                if !mondenkind_matrix::is_room_id(&room) {
                    return Err(DefinitionsError::MatrixRoom { group: name, room });
                }
                group_contacts
                    .entry(id.clone())
                    .or_default()
                    .insert(MATRIX_CHANNEL.to_owned(), room);
            }
            let owner = Principal::Group(id);
            let drawn_on = group_ids(group.additional_groups)?;
            if !drawn_on.is_empty() {
                additional_groups.insert(owner.clone(), drawn_on);
            }
            if !group.secrets.is_empty() {
                secrets.insert(owner.clone(), secret_specs(&owner, group.secrets)?);
            }
            claim_namespaces(
                &mut kubernetes_namespaces,
                owner.clone(),
                group.kubernetes_namespaces,
            )?;
            attachments.insert(
                owner,
                attachment(
                    group.permission_sets,
                    group.requestable_permission_sets,
                    group.selectable_permission_sets,
                )?,
            );
        }

        let mut environments = Vec::new();
        let mut nodes = BTreeMap::new();
        let mut egress = BTreeMap::new();
        let mut hostnames: BTreeMap<String, String> = BTreeMap::new();
        for (name, mut env) in self.environments {
            let tailnet = env.tailnet.take();
            let way_out = env.egress.take();
            let environment = environment(&name, env)?;
            if let Some(way_out) = way_out {
                let way_out =
                    mondenkind_core::EgressName::new(way_out.as_str()).map_err(|source| {
                        DefinitionsError::EnvironmentEgress {
                            environment: name.clone(),
                            egress: way_out.clone(),
                            source,
                        }
                    })?;
                egress.insert(environment.id.clone(), way_out);
            }
            if let Some(tailnet) = tailnet {
                let hostname = node_hostname(&name, tailnet.hostname)?;
                if let Some(first) = hostnames.insert(hostname.clone(), name.clone()) {
                    return Err(DefinitionsError::DuplicateHostname {
                        hostname,
                        first,
                        second: name,
                    });
                }
                let forwards = forwards(&name, &environment, tailnet.forward)?;
                let tags = node_tags(&name, tailnet.tags)?;
                nodes.insert(
                    environment.id.clone(),
                    NodeSpec {
                        hostname,
                        forwards,
                        tags,
                    },
                );
            }
            environments.push(environment);
        }

        let mut mcp_servers = BTreeMap::new();
        for (name, server) in self.mcp_servers {
            if crate::builtin::mcp_servers().contains_key(&name) {
                return Err(DefinitionsError::McpBuiltinName(name));
            }
            let id = mondenkind_core::McpServerId::new(&name)
                .map_err(|e| DefinitionsError::McpServerId(name.clone(), e))?;
            if !(server.url.starts_with("https://") || server.url.starts_with("http://")) {
                return Err(DefinitionsError::McpUrl {
                    server: name,
                    url: server.url,
                });
            }
            mcp_servers.insert(
                id,
                McpServerSpec {
                    url: server.url,
                    description: server.description,
                },
            );
        }
        // The built-in servers the sets grant: the built-in sets, and sets of the definitions
        // that name one to allow fewer of its tools.
        for set in &permission_sets {
            for access in set.permissions.iter().filter_map(|p| p.mcp()) {
                if let Some(server) = crate::builtin::mcp_servers().get(access.server.as_str()) {
                    mcp_servers
                        .entry(access.server.clone())
                        .or_insert_with(|| McpServerSpec {
                            url: server.url.clone(),
                            description: server.description.clone(),
                        });
                }
            }
        }
        let request_rules = request_rules(self.request_rules, &attachments)?;
        let definitions = Definitions {
            permission_sets,
            attachments,
            environments,
            contacts,
            group_contacts,
            secrets,
            members,
            additional_groups,
            mcp_servers,
            nodes,
            kubernetes_namespaces,
            egress,
            request_rules,
        };
        definitions.policy()?;
        definitions.check_scopes()?;
        definitions.check_mcp_servers()?;
        definitions.check_variables()?;
        Ok(definitions)
    }
}

/// Validates a principal's secrets.
fn secret_specs(
    owner: &Principal,
    configs: BTreeMap<String, SecretConfig>,
) -> Result<Secrets, DefinitionsError> {
    let mut secrets = Secrets::new();
    for (name, config) in configs {
        let secret_name =
            SecretName::new(&name).map_err(|source| DefinitionsError::SecretName {
                owner: owner.to_string(),
                name: name.clone(),
                source,
            })?;
        if secret_name.is_temporary() {
            return Err(DefinitionsError::TemporarySecretName {
                owner: owner.to_string(),
                name,
            });
        }
        let kind_name = config.kind.as_deref().unwrap_or("opaque");
        let fields_error = |detail: String| DefinitionsError::SecretFields {
            owner: owner.to_string(),
            name: name.clone(),
            detail,
        };
        let has_app_fields =
            config.app_id.is_some() || !config.installations.is_empty() || config.default.is_some();
        let has_pagerduty_fields = config.subdomain.is_some() || config.region.is_some();
        if has_pagerduty_fields && kind_name != "pagerduty-app" {
            return Err(fields_error(format!(
                "subdomain and region are for pagerduty-app, not {kind_name}"
            )));
        }
        let has_sign_in_fields = !config.scopes.is_empty() || config.redirect_uri.is_some();
        if has_sign_in_fields && !matches!(kind_name, "pagerduty-app" | "slack-oauth-app") {
            return Err(fields_error(format!(
                "scopes and redirect_uri are for pagerduty-app and slack-oauth-app, not {kind_name}"
            )));
        }
        if config.team.is_some() && kind_name != "slack-oauth-app" {
            return Err(fields_error(format!(
                "team is for slack-oauth-app, not {kind_name}"
            )));
        }
        let has_account_fields = config.namespace.is_some() || config.service_account.is_some();
        if has_account_fields && kind_name != KUBERNETES_SERVICE_ACCOUNT {
            return Err(fields_error(format!(
                "namespace and service_account are for {KUBERNETES_SERVICE_ACCOUNT}, not {kind_name}"
            )));
        }

        let json = match kind_name {
            "github-app" => {
                if config.client_id.is_some() {
                    return Err(fields_error(
                        "client_id is for github-oauth-app, not github-app; the same App's client ID and secret are a secret of their own".to_owned(),
                    ));
                }
                let Some(app_id) = config.app_id else {
                    return Err(fields_error("a github-app needs app_id".to_owned()));
                };
                let app = mondenkind_store::github::GithubAppConfig {
                    app_id,
                    host: config.host.clone(),
                    installations: config
                        .installations
                        .iter()
                        .map(|i| mondenkind_store::github::InstallationConfig {
                            id: i.id,
                            repositories: i.repositories.clone(),
                            permissions: i.permissions.clone(),
                        })
                        .collect(),
                    default: config.default.clone(),
                };
                serde_json::to_string(&app).expect("plain data")
            }
            "github-oauth-app" => {
                if has_app_fields {
                    return Err(fields_error(
                        "app_id, installations and default are for github-app, not github-oauth-app".to_owned(),
                    ));
                }
                let Some(client_id) = config.client_id.clone() else {
                    return Err(fields_error(
                        "a github-oauth-app needs client_id".to_owned(),
                    ));
                };
                let app = mondenkind_store::github::GithubOauthAppConfig {
                    client_id,
                    host: config.host.clone(),
                };
                serde_json::to_string(&app).expect("plain data")
            }
            "github-user" => {
                return Err(fields_error(
                    "a github-user comes from its owner signing in (mondenkind user github login), not from definitions".to_owned(),
                ));
            }
            "google-user" => {
                return Err(fields_error(
                    "a google-user comes from its owner signing in (mondenkind user google login), not from definitions".to_owned(),
                ));
            }
            "google-oauth-client" => {
                if has_app_fields || config.host.is_some() {
                    return Err(fields_error(
                        "app_id, installations, default and host are for github-app and github-oauth-app, not google-oauth-client".to_owned(),
                    ));
                }
                let Some(client_id) = config.client_id.clone() else {
                    return Err(fields_error(
                        "a google-oauth-client needs client_id".to_owned(),
                    ));
                };
                let client = mondenkind_store::google::GoogleOauthClientConfig { client_id };
                serde_json::to_string(&client).expect("plain data")
            }
            "pagerduty-user" => {
                return Err(fields_error(
                    "a pagerduty-user comes from its owner signing in (mondenkind user pagerduty login), not from definitions".to_owned(),
                ));
            }
            "pagerduty-app" => {
                if has_app_fields || config.host.is_some() {
                    return Err(fields_error(
                        "app_id, installations, default and host are for github-app and github-oauth-app, not pagerduty-app".to_owned(),
                    ));
                }
                let Some(client_id) = config.client_id.clone() else {
                    return Err(fields_error("a pagerduty-app needs client_id".to_owned()));
                };
                let app = mondenkind_store::pagerduty::PagerdutyAppConfig {
                    client_id,
                    subdomain: config.subdomain.clone().unwrap_or_default(),
                    region: config.region.clone(),
                    scopes: config.scopes.clone(),
                    redirect_uri: config.redirect_uri.clone(),
                };
                serde_json::to_string(&app).expect("plain data")
            }
            "slack-user" => {
                return Err(fields_error(
                    "a slack-user comes from its owner signing in (mondenkind user slack login), not from definitions".to_owned(),
                ));
            }
            "slack-oauth-app" => {
                if has_app_fields || config.host.is_some() {
                    return Err(fields_error(
                        "app_id, installations, default and host are for github-app and github-oauth-app, not slack-oauth-app".to_owned(),
                    ));
                }
                let Some(client_id) = config.client_id.clone() else {
                    return Err(fields_error("a slack-oauth-app needs client_id".to_owned()));
                };
                let app = mondenkind_store::slack::SlackOauthAppConfig {
                    client_id,
                    scopes: config.scopes.clone(),
                    redirect_uri: config.redirect_uri.clone(),
                    team: config.team.clone(),
                };
                serde_json::to_string(&app).expect("plain data")
            }
            "ssh-key" => {
                return Err(fields_error(
                    "an ssh-key is made by ProxyBox for its owner (mondenkind user ssh-key create), not read from a file".to_owned(),
                ));
            }
            KUBERNETES_SERVICE_ACCOUNT => {
                if has_app_fields || config.host.is_some() || config.client_id.is_some() {
                    return Err(fields_error(format!(
                        "app_id, installations, default, host and client_id are for github-app, github-oauth-app, google-oauth-client, pagerduty-app and slack-oauth-app, not {KUBERNETES_SERVICE_ACCOUNT}"
                    )));
                }
                let (Some(namespace), Some(service_account)) =
                    (config.namespace.clone(), config.service_account.clone())
                else {
                    return Err(fields_error(format!(
                        "a {KUBERNETES_SERVICE_ACCOUNT} needs namespace and service_account"
                    )));
                };
                serde_json::to_string(&mondenkind_store::KubernetesServiceAccount {
                    namespace,
                    service_account,
                })
                .expect("plain data")
            }
            _ => {
                if has_app_fields || config.host.is_some() || config.client_id.is_some() {
                    return Err(fields_error(format!(
                        "app_id, installations, default, host and client_id are for github-app, github-oauth-app and google-oauth-client (client_id for pagerduty-app and slack-oauth-app too), not {kind_name}"
                    )));
                }
                "{}".to_owned()
            }
        };
        let kind = SecretKind::from_parts(kind_name, &json).map_err(|source| {
            DefinitionsError::SecretKind {
                owner: owner.to_string(),
                name: name.clone(),
                source,
            }
        })?;
        if config.supplied {
            if config.file.is_some() {
                return Err(fields_error(
                    "file and supplied are both given; the value comes from one of them".to_owned(),
                ));
            }
            if !matches!(kind, SecretKind::Opaque | SecretKind::GithubToken) {
                return Err(fields_error(format!(
                    "supplied is for opaque and github-token, not {kind_name}"
                )));
            }
        }
        let source = match (kind.is_declared_only(), config.file) {
            _ if config.supplied => SecretSource::Supplied,
            (true, None) => SecretSource::Issued,
            (true, Some(_)) => {
                return Err(fields_error(format!(
                    "a {kind_name} has no file: ProxyBox asks the cluster for its tokens"
                )));
            }
            (false, Some(file)) => SecretSource::File(file),
            (false, None) => {
                return Err(fields_error(format!(
                    "file is missing: a secret of kind {kind_name} is read from one"
                )));
            }
        };
        if config.readable && !kind.may_be_readable() {
            return Err(DefinitionsError::SecretFields {
                owner: owner.to_string(),
                name: name.clone(),
                detail: format!(
                    "a {} is never handed out, so it cannot be readable",
                    kind.name()
                ),
            });
        }
        secrets.insert(
            secret_name,
            SecretSpec {
                kind,
                source,
                description: config.description,
                readable: config.readable,
            },
        );
    }
    Ok(secrets)
}

/// The kind whose tokens ProxyBox asks the cluster for.
const KUBERNETES_SERVICE_ACCOUNT: &str = "kubernetes-service-account";

/// `[A-Za-z_][A-Za-z0-9_]*`: what every shell accepts as a variable name.
fn is_env_name(value: &str) -> bool {
    let mut chars = value.chars();
    chars
        .next()
        .is_some_and(|c| c == '_' || c.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

/// Builds every set, then folds the sets each one includes into it: permissions and secrets
/// are added (a secret asked for twice must have one scope; its injections are joined), and
/// the request duration limit is the set's own, else the shortest of the included ones, which
/// its own may not exceed. Includes resolve depth first, so nested sets work; a cycle is an
/// error.
/// The sets of the definitions with what they include, and the built-in sets they or the
/// principals (`named`) name. A built-in set included with parameters is an instance of its
/// own, keyed by them (`builtin:x?host=...`), which only lends its entries to the sets that
/// include it and is no set of the result.
fn resolve_permission_sets(
    configs: BTreeMap<String, PermissionSetConfig>,
    named: &[String],
) -> Result<Vec<PermissionSet>, DefinitionsError> {
    // By key: the set's name and how it is written.
    let mut all: BTreeMap<String, (String, PermissionSetConfig)> = BTreeMap::new();
    let mut instances: BTreeSet<String> = BTreeSet::new();
    let mut pending: Vec<String> = Vec::new();
    for (name, set) in configs {
        if name.starts_with(BUILTIN_PREFIX) {
            return Err(DefinitionsError::BuiltinReserved { set: name });
        }
        if !set.parameters.is_empty() {
            return Err(DefinitionsError::Parameters { set: name });
        }
        pending.push(name.clone());
        all.insert(name.clone(), (name, set));
    }
    for name in named {
        if !all.contains_key(name) {
            let set = crate::builtin::instantiate(name, &BTreeMap::new())?;
            pending.push(name.clone());
            all.insert(name.clone(), (name.clone(), set));
        }
    }
    let mut includes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    while let Some(key) = pending.pop() {
        let entries = std::mem::take(
            &mut all
                .get_mut(&key)
                .expect("pending sets are known")
                .1
                .includes,
        );
        let builtin = key.starts_with(BUILTIN_PREFIX);
        let mut names = Vec::new();
        for entry in entries {
            let (target, with) = match entry {
                IncludeConfig::Name(name) => (name, BTreeMap::new()),
                IncludeConfig::With(IncludeWith { set, with }) => (set, with),
            };
            if !target.starts_with(BUILTIN_PREFIX) {
                if builtin {
                    // Built-in sets know no set of anyone's definitions.
                    return Err(DefinitionsError::Include {
                        set: key.clone(),
                        included: target,
                    });
                }
                if !with.is_empty() {
                    return Err(DefinitionsError::Parameters { set: target });
                }
                names.push(target);
                continue;
            }
            let instance = if with.is_empty() {
                target.clone()
            } else {
                let values: Vec<String> = with.iter().map(|(k, v)| format!("{k}={v}")).collect();
                format!("{target}?{}", values.join("&"))
            };
            if !all.contains_key(&instance) {
                let set = crate::builtin::instantiate(&target, &with)?;
                if instance != target {
                    instances.insert(instance.clone());
                }
                pending.push(instance.clone());
                all.insert(instance.clone(), (target, set));
            }
            names.push(instance);
        }
        includes.insert(key, names);
    }
    let mut own: BTreeMap<String, PermissionSet> = BTreeMap::new();
    // The sets that say `unlimited`, which none of their own sets may contradict.
    let mut unlimited: BTreeSet<String> = BTreeSet::new();
    for (key, (name, set)) in all {
        match &set.max_request_duration {
            Some(LimitConfig::Word(word)) if word == UNLIMITED => {
                unlimited.insert(key.clone());
            }
            Some(LimitConfig::Word(word)) => {
                return Err(DefinitionsError::Limit {
                    set: name,
                    value: word.clone(),
                });
            }
            _ => {}
        }
        own.insert(key, permission_set(&name, set)?);
    }
    let keys: Vec<String> = own.keys().cloned().collect();
    let mut resolved: BTreeMap<String, PermissionSet> = BTreeMap::new();
    let sets = Sets {
        includes: &includes,
        own: &own,
        unlimited: &unlimited,
    };
    for key in &keys {
        resolve_set(key, &sets, &mut resolved, &mut Vec::new())?;
    }
    Ok(resolved
        .into_iter()
        .filter(|(key, _)| !instances.contains(key))
        .map(|(_, set)| set)
        .collect())
}

/// The sets as built, before their includes are folded in.
struct Sets<'a> {
    includes: &'a BTreeMap<String, Vec<String>>,
    own: &'a BTreeMap<String, PermissionSet>,
    /// Those that say `max_request_duration = "unlimited"`.
    unlimited: &'a BTreeSet<String>,
}

fn resolve_set(
    name: &str,
    sets: &Sets<'_>,
    resolved: &mut BTreeMap<String, PermissionSet>,
    stack: &mut Vec<String>,
) -> Result<(), DefinitionsError> {
    let (includes, own) = (sets.includes, sets.own);
    if resolved.contains_key(name) {
        return Ok(());
    }
    if let Some(start) = stack.iter().position(|s| s == name) {
        return Err(DefinitionsError::IncludeCycle {
            set: name.to_owned(),
            through: stack[start + 1..].join(" -> "),
        });
    }
    stack.push(name.to_owned());
    let mut set = own[name].clone();
    let own_limit = set.max_request_duration;
    let own_env: BTreeSet<String> = set.env.keys().cloned().collect();
    let own_exec_env: BTreeSet<String> = set.exec_env.keys().cloned().collect();
    let own_gitconfig: BTreeSet<String> = set.gitconfig.keys().cloned().collect();
    // Which included set each inherited entry came from, to name both on a disagreement.
    let mut env_from: BTreeMap<String, String> = BTreeMap::new();
    let mut exec_env_from: BTreeMap<String, String> = BTreeMap::new();
    let mut gitconfig_from: BTreeMap<String, String> = BTreeMap::new();
    let mut included_limit: Option<SignedDuration> = None;
    let mut default_limit: Option<SignedDuration> = None;
    let local = !name.starts_with(BUILTIN_PREFIX);
    let is_default = |included: &str| local && included.starts_with(BUILTIN_PREFIX);
    for included in &includes[name] {
        if !own.contains_key(included) {
            return Err(DefinitionsError::Include {
                set: name.to_owned(),
                included: included.clone(),
            });
        }
        resolve_set(included, sets, resolved, stack)?;
        let other = &resolved[included];
        for permission in &other.permissions {
            if !set.permissions.contains(permission) {
                set.permissions.push(permission.clone());
            }
        }
        jwt_claims_agree(name, &set.permissions, Some(included))?;
        for parameter in &other.secrets {
            match set.secrets.iter_mut().find(|p| p.name == parameter.name) {
                None => set.secrets.push(parameter.clone()),
                Some(existing) if existing.scope == parameter.scope => {
                    for injection in &parameter.inject {
                        if !existing.inject.contains(injection) {
                            existing.inject.push(injection.clone());
                        }
                    }
                    for target in &parameter.ssh {
                        if !existing.ssh.contains(target) {
                            existing.ssh.push(target.clone());
                        }
                    }
                }
                Some(_) => {
                    return Err(DefinitionsError::IncludeSecret {
                        set: name.to_owned(),
                        included: included.clone(),
                        secret: parameter.name.to_string(),
                    });
                }
            }
        }
        for (table, theirs, ours, own, from) in [
            ("env", &other.env, &mut set.env, &own_env, &mut env_from),
            (
                "exec_env",
                &other.exec_env,
                &mut set.exec_env,
                &own_exec_env,
                &mut exec_env_from,
            ),
        ] {
            for (variable, value) in theirs {
                if own.contains(variable) {
                    continue; // the set's own entry stands
                }
                match ours.get(variable) {
                    Some(existing) if existing != value => {
                        return Err(DefinitionsError::IncludeEnv {
                            set: name.to_owned(),
                            table,
                            first: from[variable].clone(),
                            second: included.clone(),
                            name: variable.clone(),
                        });
                    }
                    _ => {
                        ours.insert(variable.clone(), value.clone());
                        from.insert(variable.clone(), included.clone());
                    }
                }
            }
        }
        for (key, value) in &other.gitconfig {
            if own_gitconfig.contains(key) {
                continue;
            }
            match set.gitconfig.get(key) {
                Some(existing) if existing != value => {
                    return Err(DefinitionsError::IncludeGitconfig {
                        set: name.to_owned(),
                        first: gitconfig_from[key].clone(),
                        second: included.clone(),
                        key: key.clone(),
                    });
                }
                _ => {
                    set.gitconfig.insert(key.clone(), value.clone());
                    gitconfig_from.insert(key.clone(), included.clone());
                }
            }
        }
        if let Some(limit) = other.max_request_duration {
            // A built-in set's limit is a default for the definitions' own sets that include
            // it: theirs decide. Between the definitions' own sets, and within the built-in
            // ones, a set does not outlast what it includes.
            if is_default(included) {
                default_limit = Some(default_limit.map_or(limit, |l| l.min(limit)));
            } else {
                included_limit = Some(included_limit.map_or(limit, |l| l.min(limit)));
            }
        }
    }
    stack.pop();
    let too_long = |theirs: SignedDuration| {
        let culprit = includes[name]
            .iter()
            .find(|i| !is_default(i) && resolved[*i].max_request_duration == Some(theirs))
            .cloned()
            .unwrap_or_default();
        DefinitionsError::IncludeDuration {
            set: name.to_owned(),
            included: culprit,
        }
    };
    set.max_request_duration = match (own_limit, sets.unlimited.contains(name)) {
        (Some(mine), _) => match included_limit {
            Some(theirs) if mine > theirs => return Err(too_long(theirs)),
            _ => Some(mine),
        },
        (None, true) => match included_limit {
            Some(theirs) => return Err(too_long(theirs)),
            None => None,
        },
        (None, false) => match (included_limit, default_limit) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        },
    };
    resolved.insert(name.to_owned(), set);
    Ok(())
}

/// A set's tokens for one audience say one thing: the claims of its `jwt` entries for the
/// audience must add up. `included` names the set whose entries were just folded in.
fn jwt_claims_agree(
    set: &str,
    permissions: &[Permission],
    included: Option<&str>,
) -> Result<(), DefinitionsError> {
    let mut said: BTreeMap<&mondenkind_core::JwtAudience, mondenkind_core::Claims> =
        BTreeMap::new();
    for access in permissions.iter().filter_map(Permission::jwt) {
        let claims = said.entry(&access.audience).or_default();
        mondenkind_core::merge_claims(claims, access.claims()).map_err(|claim| {
            DefinitionsError::JwtClaim {
                set: set.to_owned(),
                audience: access.audience.to_string(),
                claim,
                included: included.map(str::to_owned),
            }
        })?;
    }
    Ok(())
}

fn permission_set(name: &str, set: PermissionSetConfig) -> Result<PermissionSet, DefinitionsError> {
    let id = PermissionSetId::new(name)
        .map_err(|e| DefinitionsError::PermissionSetId(name.to_owned(), e))?;
    let mut permissions = set
        .domains
        .iter()
        .map(|entry| domain_matcher(name, entry).map(Permission::domain))
        .collect::<Result<Vec<_>, _>>()?;
    for rule in &set.http {
        let access = mondenkind_core::HttpAccess::from_parts(
            &rule.domain,
            rule.methods.as_deref(),
            rule.paths.as_deref(),
        )
        .map_err(|source| DefinitionsError::Http {
            set: name.to_owned(),
            domain: rule.domain.clone(),
            source,
        })?;
        permissions.push(Permission::Http(access));
    }
    for rule in &set.mcp {
        let access = mondenkind_core::McpAccess::from_parts(&rule.server, rule.tools.as_deref())
            .map_err(|source| DefinitionsError::Mcp {
                set: name.to_owned(),
                server: rule.server.clone(),
                source,
            })?;
        permissions.push(Permission::Mcp(access));
    }
    for rule in &set.tcp {
        let ports: Vec<String> = rule.ports.iter().map(PortSpec::text).collect();
        let access =
            mondenkind_core::TcpAccess::from_parts(&rule.domain, &ports).map_err(|source| {
                DefinitionsError::Tcp {
                    set: name.to_owned(),
                    domain: rule.domain.clone(),
                    source,
                }
            })?;
        crate::check_declared_tcp_address(&access).map_err(|source| {
            DefinitionsError::TcpAddress {
                set: name.to_owned(),
                source,
            }
        })?;
        permissions.push(Permission::Tcp(access));
    }
    for rule in &set.environments {
        let ports: Vec<String> = rule.ports.iter().map(PortSpec::text).collect();
        let access = mondenkind_core::EnvironmentAccess::from_parts(
            &rule.owner,
            rule.environment.as_deref(),
            &ports,
        )
        .map_err(|source| DefinitionsError::EnvironmentRule {
            set: name.to_owned(),
            source,
        })?;
        permissions.push(Permission::Environment(access));
    }
    for role in &set.gcp {
        let role = mondenkind_core::GcpRole::new(role.as_str()).map_err(|source| {
            DefinitionsError::GcpRole {
                set: name.to_owned(),
                role: role.clone(),
                source,
            }
        })?;
        permissions.push(Permission::Gcp(role));
    }
    for entry in &set.gcp_hosts {
        permissions.push(Permission::GcpHost(domain_matcher(name, entry)?));
    }
    for role in &set.warpgate {
        let role = mondenkind_core::WarpgateRole::new(role.as_str()).map_err(|source| {
            DefinitionsError::WarpgateRole {
                set: name.to_owned(),
                source,
            }
        })?;
        permissions.push(Permission::Warpgate(role));
    }
    for egress in &set.egress {
        let egress = mondenkind_core::EgressName::new(egress.as_str()).map_err(|source| {
            DefinitionsError::Egress {
                set: name.to_owned(),
                egress: egress.clone(),
                source,
            }
        })?;
        permissions.push(Permission::Egress(egress));
    }
    for instance in &set.cloudsql {
        let instance = instance
            .parse::<mondenkind_core::CloudSqlInstance>()
            .map_err(|source| DefinitionsError::CloudSqlInstance {
                set: name.to_owned(),
                source,
            })?;
        permissions.push(Permission::CloudSql(instance));
    }
    for rule in &set.jwt {
        let jwt_error = |source| DefinitionsError::Jwt {
            set: name.to_owned(),
            audience: rule.audience.clone(),
            source,
        };
        let audience =
            mondenkind_core::JwtAudience::new(rule.audience.as_str()).map_err(jwt_error)?;
        let claims = rule
            .claims
            .iter()
            .map(|(claim, value)| {
                let value = match value {
                    ClaimConfig::Text(text) => mondenkind_core::ClaimValue::Text(text.clone()),
                    ClaimConfig::List(items) => {
                        mondenkind_core::ClaimValue::List(items.iter().cloned().collect())
                    }
                };
                (claim.clone(), value)
            })
            .collect();
        let entries = match &rule.inject {
            JwtInjectEntries::One(entry) => std::slice::from_ref(entry),
            JwtInjectEntries::Many(entries) => entries.as_slice(),
        };
        let inject = entries
            .iter()
            .map(|entry| {
                mondenkind_core::Injection::from_written(&mondenkind_core::InjectionParts {
                    domain: &entry.domain,
                    header: &entry.header,
                    format: entry.format.as_deref(),
                    paths: entry.paths.as_deref(),
                    methods: entry.methods.as_deref(),
                    when: entry.when.as_deref(),
                    placeholder: entry.placeholder.as_deref(),
                })
                .map_err(|source| DefinitionsError::JwtInject {
                    set: name.to_owned(),
                    audience: rule.audience.clone(),
                    domain: entry.domain.clone(),
                    source: Box::new(source),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let access =
            mondenkind_core::JwtAccess::new(audience, claims, inject).map_err(jwt_error)?;
        permissions.push(Permission::Jwt(access));
    }
    jwt_claims_agree(name, &permissions, None)?;
    let mut permission_set = PermissionSet::new(id, permissions);
    permission_set.description = set.description;
    permission_set.secrets = set
        .secrets
        .into_iter()
        .map(|entry| {
            let (entry_name, scope) = match entry {
                SecretEntry::Name(entry_name) => (entry_name, Scope::new()),
                SecretEntry::Scoped { name, scope } => (name, scope),
            };
            SecretName::new(&entry_name)
                .map(|secret| SecretParameter {
                    name: secret,
                    scope,
                    inject: Vec::new(),
                    ssh: Vec::new(),
                })
                .map_err(|source| DefinitionsError::SecretParameter {
                    set: name.to_owned(),
                    name: entry_name,
                    source,
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    for inject in set.inject {
        let parameter = permission_set
            .secrets
            .iter_mut()
            .find(|parameter| parameter.name.as_str() == inject.secret)
            .ok_or_else(|| DefinitionsError::InjectSecret {
                set: name.to_owned(),
                secret: inject.secret.clone(),
            })?;
        let injection =
            mondenkind_core::Injection::from_written(&mondenkind_core::InjectionParts {
                domain: &inject.domain,
                header: &inject.header,
                format: inject.format.as_deref(),
                paths: inject.paths.as_deref(),
                methods: inject.methods.as_deref(),
                when: inject.when.as_deref(),
                placeholder: inject.placeholder.as_deref(),
            })
            .map_err(|source| DefinitionsError::Inject {
                set: name.to_owned(),
                secret: inject.secret.clone(),
                domain: inject.domain.clone(),
                source,
            })?;
        parameter.inject.push(injection);
    }
    for rule in set.ssh {
        let parameter = permission_set
            .secrets
            .iter_mut()
            .find(|parameter| parameter.name.as_str() == rule.secret)
            .ok_or_else(|| DefinitionsError::SshSecret {
                set: name.to_owned(),
                secret: rule.secret.clone(),
            })?;
        let target = mondenkind_core::SshTarget::from_parts(&mondenkind_core::SshTargetParts {
            host: rule.host.clone(),
            port: rule.port,
            host_keys: rule.host_keys,
            users: rule.users,
            any_client: rule.any_client,
        })
        .map_err(|source| DefinitionsError::Ssh {
            set: name.to_owned(),
            host: rule.host.clone(),
            source,
        })?;
        parameter.ssh.push(target);
    }
    permission_set.max_request_duration = match set.max_request_duration {
        Some(LimitConfig::Span(span)) => Some(duration(
            &format!("permission set {name}: max_request_duration"),
            span,
        )?),
        // `unlimited`, checked by the caller, or nothing written.
        Some(LimitConfig::Word(_)) | None => None,
    };
    permission_set.env = env_values(name, "env", set.env, &permission_set.secrets)?;
    permission_set.exec_env = env_values(name, "exec_env", set.exec_env, &permission_set.secrets)?;
    for (key, value) in set.gitconfig {
        if !key.contains('.') || key.starts_with('.') || key.ends_with('.') {
            return Err(DefinitionsError::GitconfigKey {
                set: name.to_owned(),
                key,
            });
        }
        permission_set.gitconfig.insert(key, value);
    }
    Ok(permission_set)
}

/// The variables of set `set`'s `table` (`env` or `exec_env`): names fit for the
/// environment, each a literal or one of the set's `secrets`.
fn env_values(
    set: &str,
    table: &'static str,
    entries: BTreeMap<String, EnvValueConfig>,
    secrets: &[SecretParameter],
) -> Result<BTreeMap<String, EnvValue>, DefinitionsError> {
    let mut values = BTreeMap::new();
    for (variable, value) in entries {
        if !is_env_name(&variable) {
            return Err(DefinitionsError::EnvName {
                set: set.to_owned(),
                table,
                name: variable,
            });
        }
        let value = match value {
            EnvValueConfig::Literal(text) => EnvValue::Literal(text),
            EnvValueConfig::Secret { secret } => {
                let parameter = secrets
                    .iter()
                    .find(|parameter| parameter.name.as_str() == secret)
                    .ok_or_else(|| DefinitionsError::EnvSecret {
                        set: set.to_owned(),
                        table,
                        name: variable.clone(),
                        secret: secret.clone(),
                    })?;
                EnvValue::Secret(parameter.name.clone())
            }
        };
        values.insert(variable, value);
    }
    Ok(values)
}

fn domain_matcher(set: &str, entry: &str) -> Result<DomainMatcher, DefinitionsError> {
    entry.parse().map_err(|source| DefinitionsError::Domain {
        set: set.to_owned(),
        entry: entry.to_owned(),
        source,
    })
}

/// Converts a written span to a duration, naming `field` in the error.
fn duration(field: &str, span: Span) -> Result<SignedDuration, DefinitionsError> {
    span_to_duration(span).map_err(|source| DefinitionsError::Duration {
        field: field.to_owned(),
        source,
    })
}

fn attachment(
    granted: Vec<String>,
    requestable: Vec<String>,
    selectable: Vec<String>,
) -> Result<Attachment, DefinitionsError> {
    Ok(Attachment {
        granted: permission_set_ids(granted)?,
        requestable: permission_set_ids(requestable)?,
        selectable: permission_set_ids(selectable)?,
    })
}

/// The groups named in an `additional_groups`, each once.
fn group_ids(names: Vec<String>) -> Result<BTreeSet<GroupId>, DefinitionsError> {
    names
        .into_iter()
        .map(|group| GroupId::new(&group).map_err(|e| DefinitionsError::GroupId(group, e)))
        .collect()
}

fn permission_set_ids(names: Vec<String>) -> Result<Vec<PermissionSetId>, DefinitionsError> {
    names
        .into_iter()
        .map(|name| {
            PermissionSetId::new(&name).map_err(|e| DefinitionsError::PermissionSetId(name, e))
        })
        .collect()
}

fn environment(
    name: &str,
    env: EnvironmentConfig,
) -> Result<IsolatedEnvironment, DefinitionsError> {
    let id = EnvironmentId::new(name)
        .map_err(|e| DefinitionsError::EnvironmentId(name.to_owned(), e))?;
    let owner = principal(&env.owner).ok_or_else(|| DefinitionsError::Owner {
        environment: name.to_owned(),
        owner: env.owner.clone(),
    })?;
    let mut environment = IsolatedEnvironment::new(id, owner);
    environment.addresses = env.addresses.into_iter().collect();
    environment.additional_groups = group_ids(env.additional_groups)?;
    for set in permission_set_ids(env.permission_sets)? {
        if !environment.permission_sets.contains(&set) {
            environment.permission_sets.push(set);
        }
    }
    // Where each leads is checked with the policy: inside the environment, and nowhere else.
    for serve in env.serve {
        if environment.serve.insert(serve.port, serve.to).is_some() {
            return Err(DefinitionsError::DuplicateServe {
                environment: name.to_owned(),
                port: serve.port,
            });
        }
    }
    Ok(environment)
}

/// A DNS label: 1 to 63 of a-z, 0-9 and -, not at the ends. Tailnet hostnames and Kubernetes
/// namespaces are both one.
fn dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// Records `namespaces` as claimed by `principal`, each a DNS label. A namespace may be
/// claimed by one user and any number of groups: a workload there names its owner among
/// them. Not by two users: Kubernetes does not say who made a workload, so one user could
/// have a workload pass as the other's.
fn claim_namespaces(
    claimed: &mut BTreeMap<String, BTreeSet<Principal>>,
    principal: Principal,
    namespaces: Vec<String>,
) -> Result<(), DefinitionsError> {
    for namespace in namespaces {
        if !dns_label(&namespace) {
            return Err(DefinitionsError::Namespace {
                principal: principal.to_string(),
                namespace,
            });
        }
        let principals = claimed.entry(namespace.clone()).or_default();
        if let Principal::User(_) = principal
            && let Some(other) = principals
                .iter()
                .find(|p| matches!(p, Principal::User(_)) && **p != principal)
        {
            return Err(DefinitionsError::SharedNamespaceUsers {
                namespace,
                first: other.to_string(),
                second: principal.to_string(),
            });
        }
        principals.insert(principal.clone());
    }
    Ok(())
}

/// A tailnet hostname: a DNS label, as Tailscale would keep it rather than rewrite it.
fn node_hostname(environment: &str, hostname: String) -> Result<String, DefinitionsError> {
    if dns_label(&hostname) {
        Ok(hostname)
    } else {
        Err(DefinitionsError::Hostname {
            environment: environment.to_owned(),
            hostname,
        })
    }
}

/// A node's own tags, each one Tailscale takes, in lower case as Tailscale reads it, once
/// each. Whether ProxyBox gives them is for `[tailscale]` to say, when the definitions are
/// applied.
fn node_tags(environment: &str, tags: Vec<String>) -> Result<BTreeSet<String>, DefinitionsError> {
    tags.into_iter()
        .map(|tag| match mondenkind_tailnet::normalize_tag(&tag) {
            Ok(normalized) => Ok(normalized),
            Err(reason) => Err(DefinitionsError::Tag {
                environment: environment.to_owned(),
                tag,
                reason,
            }),
        })
        .collect()
}

/// A node's forwards: one per port, each to an address inside the environment. Anything
/// else would make the node a way out of ProxyBox's own host.
fn forwards(
    name: &str,
    environment: &IsolatedEnvironment,
    configs: Vec<ForwardConfig>,
) -> Result<Vec<Forward>, DefinitionsError> {
    let mut ports = BTreeSet::new();
    configs
        .into_iter()
        .map(|config| {
            if config.port == 0 || config.to.port() == 0 {
                return Err(DefinitionsError::ForwardPort {
                    environment: name.to_owned(),
                    port: config.port,
                    to: config.to,
                });
            }
            if !ports.insert(config.port) {
                return Err(DefinitionsError::DuplicateForward {
                    environment: name.to_owned(),
                    port: config.port,
                });
            }
            if !environment
                .addresses
                .iter()
                .any(|range| range.contains(&config.to.ip()))
            {
                return Err(DefinitionsError::ForwardTarget {
                    environment: name.to_owned(),
                    port: config.port,
                    to: config.to,
                });
            }
            Ok(Forward {
                port: config.port,
                to: config.to,
            })
        })
        .collect()
}

/// The request rules as written, checked: names of their own, hosts as `domains` takes them,
/// owners the definitions declare. `principals` are every user and group declared.
fn request_rules(
    written: Vec<RequestRuleConfig>,
    principals: &BTreeMap<Principal, Attachment>,
) -> Result<Vec<mondenkind_core::RequestRule>, DefinitionsError> {
    let mut names = BTreeSet::new();
    let mut rules = Vec::new();
    for rule in written {
        let name = mondenkind_core::RequestRuleName::new(&rule.name)
            .map_err(|e| DefinitionsError::RequestRuleName(rule.name.clone(), e))?;
        if !names.insert(name.clone()) {
            return Err(DefinitionsError::DuplicateRequestRule(rule.name));
        }
        let of_rule = |source| DefinitionsError::RequestRule {
            rule: rule.name.clone(),
            source,
        };
        let hosts = rule
            .hosts
            .iter()
            .map(|host| {
                host.parse::<DomainMatcher>()
                    .map_err(|source| DefinitionsError::RequestRuleHost {
                        rule: rule.name.clone(),
                        host: host.clone(),
                        source,
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let owners = match &rule.owners {
            None => None,
            Some(owners) => Some(
                owners
                    .iter()
                    .map(|owner| {
                        let refused = |reason| DefinitionsError::RequestRuleOwner {
                            rule: rule.name.clone(),
                            owner: owner.clone(),
                            reason,
                        };
                        let principal = principal(owner)
                            .ok_or_else(|| refused("write user:<name> or group:<name>"))?;
                        if !principals.contains_key(&principal) {
                            return Err(refused("the definitions declare no such user or group"));
                        }
                        Ok(principal)
                    })
                    .collect::<Result<BTreeSet<_>, _>>()?,
            ),
        };
        let max_body = match &rule.max_body {
            None => mondenkind_core::DEFAULT_MAX_BODY,
            Some(size) => size_in_bytes(size).ok_or_else(|| DefinitionsError::RequestRuleSize {
                rule: rule.name.clone(),
                value: match size {
                    SizeConfig::Bytes(bytes) => bytes.to_string(),
                    SizeConfig::Text(text) => text.clone(),
                },
            })?,
        };
        rules.push(
            mondenkind_core::RequestRule::new(
                name,
                hosts,
                rule.inspect.parse().map_err(of_rule)?,
                rule.mode.parse().map_err(of_rule)?,
                owners,
                max_body,
            )
            .map_err(of_rule)?,
        );
    }
    Ok(rules)
}

/// A size in bytes: a number of them, or a number with `B`, `KiB`, `MiB` or `GiB`, a space
/// between the two or not.
fn size_in_bytes(size: &SizeConfig) -> Option<u64> {
    let text = match size {
        SizeConfig::Bytes(bytes) => return Some(*bytes),
        SizeConfig::Text(text) => text.trim(),
    };
    let digits = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(digits);
    let number: u64 = number.parse().ok()?;
    let unit = match unit.trim_start() {
        "" | "B" => 1,
        "KiB" => 1 << 10,
        "MiB" => 1 << 20,
        "GiB" => 1 << 30,
        _ => return None,
    };
    number.checked_mul(unit)
}

/// Parses `user:<name>` or `group:<name>`, the form [`Principal`] displays as.
fn principal(value: &str) -> Option<Principal> {
    let (kind, name) = value.split_once(':')?;
    match kind {
        "user" => UserId::new(name).ok().map(Principal::User),
        "group" => GroupId::new(name).ok().map(Principal::Group),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use jiff::Timestamp;
    use mondenkind_core::{Decision, DomainName, Policy, Provenance};

    use super::*;

    const EXAMPLE: &str = r#"
[permission_sets.nodejs]
description = "npm registry"
domains = ["*.npmjs.org", "nodejs.org", "regex:cdn[0-9]+\\.example\\.com"]

[permission_sets.cloud]
domains = ["*.amazonaws.com"]

[permission_sets.prod]
max_request_duration = "1h 30m"
domains = ["api.prod.example.com"]

[mcp_servers.context7]
url = "https://mcp.context7.com/mcp"
description = "library docs"

[permission_sets.docs]
mcp = [{ server = "context7", tools = ["get-library-docs"] }]

[permission_sets.github]
domains = ["github.com"]
http = [{ domain = "api.github.com", methods = ["GET", "HEAD"], paths = ["/repos/nomeaning777/**", "/user"] }]
secrets = ["github-token", { name = "github-app", scope = { repositories = "nomeaning777/*" } }]
inject = [
  { secret = "github-token", domain = "api.github.com", header = "Authorization", format = "Bearer {value}" },
  { secret = "github-token", domain = "github.com", header = "Authorization", format = "Basic {basic:x-access-token}" },
]

[users.alice]
permission_sets = ["nodejs"]
requestable_permission_sets = ["prod", "github"]
slack = "U0ALICE"

[users.alice.secrets.github-token]
kind = "github-token"
file = "/run/secrets/alice-github"
description = "PAT"

[users.alice.secrets.github-app]
kind = "github-app"
file = "/run/secrets/alice-app.pem"
app_id = 42
installations = [
  { id = 1, repositories = ["nomeaning777/*"], permissions = { contents = "write", pull_requests = "write" } },
  { id = 2, repositories = ["acme/tot"], permissions = { contents = "read" } },
]
default = "nomeaning777"

[users.bob]

[groups.infra]
permission_sets = ["cloud"]
members = ["alice", "bob"]

[groups.infra.secrets.aws-key]
file = "/run/secrets/infra-aws"

[environments.dev]
owner = "user:alice"
addresses = ["10.0.0.5/32", "fd00::5/128"]
additional_groups = ["infra"]

[environments.shared]
owner = "group:infra"
addresses = ["10.1.0.0/16"]
"#;

    fn definitions(text: &str) -> Result<Definitions, DefinitionsError> {
        DefinitionsFile::parse(text)?.into_definitions()
    }

    fn policy(text: &str) -> Result<Policy, DefinitionsError> {
        Ok(definitions(text)?.policy()?)
    }

    #[test]
    fn an_environment_chooses_among_its_owners_selectable_sets() {
        let text = r#"
[permission_sets.tot]
domains = ["tot.example.com"]

[permission_sets.web]
domains = ["web.example.com"]

[users.alice]
selectable_permission_sets = ["tot", "web", "builtin:github-read"]

[groups.infra]
selectable_permission_sets = ["web"]

[environments.a]
owner = "user:alice"
addresses = ["10.0.0.5/32"]
permission_sets = ["tot", "builtin:github-read", "tot"]

[environments.b]
owner = "group:infra"
addresses = ["10.0.0.6/32"]
permission_sets = ["web"]
"#;
        let parsed = definitions(text).unwrap();
        let a = parsed
            .environments
            .iter()
            .find(|env| env.id.as_str() == "a")
            .unwrap();
        // Once each, in order; a built-in set as any other.
        assert_eq!(
            a.permission_sets,
            [
                PermissionSetId::new("tot").unwrap(),
                PermissionSetId::new("builtin:github-read").unwrap()
            ]
        );
        let built = parsed.policy().unwrap();
        let allowed = |env: &str, domain: &str| {
            built
                .check_domain(
                    &EnvironmentId::new(env).unwrap(),
                    &name(domain),
                    Timestamp::now(),
                )
                .is_allowed()
        };
        assert!(allowed("a", "tot.example.com"));
        assert!(!allowed("a", "web.example.com"));
        assert!(allowed("b", "web.example.com"));
        assert!(!allowed("b", "tot.example.com"));

        // A set the owner may not choose refuses the file.
        let error = policy(&text.replace(
            "addresses = [\"10.0.0.6/32\"]\npermission_sets = [\"web\"]",
            "addresses = [\"10.0.0.6/32\"]\npermission_sets = [\"tot\"]",
        ))
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("tot is not among group:infra's selectable_permission_sets"),
            "{error}"
        );
    }

    fn name(value: &str) -> DomainName {
        DomainName::parse(value).unwrap()
    }

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn allowed(policy: &Policy, address: &str, domain: &str) -> Option<Provenance> {
        let env = policy.identify(ip(address))?;
        match policy.check_domain(&env.id, &name(domain), Timestamp::now()) {
            Decision::Allow(grant) => Some(grant.provenance),
            Decision::Deny(_) => None,
        }
    }

    #[test]
    fn request_rules_are_read_in_order_and_checked() {
        use mondenkind_core::{Inspector, RuleMode};

        let rules = |rules: &str| {
            definitions(&format!(
                "[users.alice]\n[groups.infra]\nmembers = [\"alice\"]\n{rules}"
            ))
        };
        let read = rules(
            r#"
[[request_rules]]
name = "openai"
hosts = ["api.openai.com", "*.chatgpt.com"]
inspect = "builtin:openai"
mode = "observe"
owners = ["user:alice", "group:infra"]
max_body = "16 MiB"

[[request_rules]]
name = "anthropic"
hosts = ["api.anthropic.com"]
inspect = "builtin:anthropic"
mode = "enforce"
max_body = 1048576
"#,
        )
        .unwrap()
        .request_rules;
        assert_eq!(read.len(), 2);
        assert_eq!(read[0].name.as_str(), "openai");
        assert_eq!(read[0].inspector, Inspector::OpenAi);
        assert_eq!(read[0].mode, RuleMode::Observe);
        assert_eq!(read[0].max_body, 16 << 20);
        assert_eq!(read[0].owners.as_ref().map(BTreeSet::len), Some(2));
        assert!(read[0].covers_host(&DomainName::parse("chatgpt.com").unwrap()));
        assert!(read[0].covers_host(&DomainName::parse("ab.chatgpt.com").unwrap()));
        assert!(!read[0].covers_host(&DomainName::parse("api.anthropic.com").unwrap()));
        assert_eq!(read[1].inspector, Inspector::Anthropic);
        assert_eq!(read[1].mode, RuleMode::Enforce);
        assert_eq!(read[1].owners, None);
        assert_eq!(read[1].max_body, 1 << 20);
        // Left out, the most read of a body is 32 MiB.
        let read = rules(
            "[[request_rules]]\nname = \"r\"\nhosts = [\"api.openai.com\"]\ninspect = \"builtin:openai\"\nmode = \"off\"\n",
        )
        .unwrap()
        .request_rules;
        assert_eq!(read[0].max_body, 32 << 20);
        assert_eq!(read[0].mode, RuleMode::Off);

        for (written, expected) in [
            (
                "name = \"r\"\nhosts = [\"api.openai.com\"]\ninspect = \"builtin:openai\"\nmode = \"enforce\"\n[[request_rules]]\nname = \"r\"\nhosts = [\"api.openai.com\"]\ninspect = \"builtin:openai\"\nmode = \"enforce\"",
                "two rules have the name",
            ),
            (
                "name = \"r\"\nhosts = [\"api.openai.com\"]\ninspect = \"builtin:openai\"\nmode = \"enforce\"\nowners = [\"user:bob\"]",
                "no such user or group",
            ),
            (
                "name = \"r\"\nhosts = [\"api.openai.com\"]\ninspect = \"builtin:openai\"\nmode = \"enforce\"\nowners = [\"alice\"]",
                "user:<name>",
            ),
            (
                "name = \"r\"\nhosts = [\"api.openai.com\"]\ninspect = \"builtin:openai\"\nmode = \"enforce\"\nowners = []",
                "owners",
            ),
            (
                "name = \"r\"\nhosts = []\ninspect = \"builtin:openai\"\nmode = \"enforce\"",
                "host",
            ),
            (
                "name = \"r\"\nhosts = [\"api.openai.com\"]\ninspect = \"builtin:gemini\"\nmode = \"enforce\"",
                "builtin:gemini",
            ),
            (
                "name = \"r\"\nhosts = [\"api.openai.com\"]\ninspect = \"builtin:openai\"\nmode = \"strict\"",
                "strict",
            ),
            (
                "name = \"r\"\nhosts = [\"api.openai.com\"]\ninspect = \"builtin:openai\"\nmode = \"enforce\"\nmax_body = \"32MB\"",
                "not a size",
            ),
            (
                "name = \"r\"\nhosts = [\"api.openai.com\"]\ninspect = \"builtin:openai\"\nmode = \"enforce\"\nmax_body = \"1KiB\"",
                "max_body",
            ),
            (
                "name = \"r\"\nhosts = [\"api.openai.com\"]\ninspect = \"builtin:openai\"",
                "mode",
            ),
            (
                "name = \"Bad Name\"\nhosts = [\"api.openai.com\"]\ninspect = \"builtin:openai\"\nmode = \"enforce\"",
                "Bad Name",
            ),
        ] {
            let error = rules(&format!("[[request_rules]]\n{written}\n"))
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{written}: {error}");
        }
    }

    #[test]
    fn example_builds_a_working_policy() {
        let policy = policy(EXAMPLE).unwrap();

        assert_eq!(policy.identify(ip("10.0.0.5")).unwrap().id.as_str(), "dev");
        assert_eq!(policy.identify(ip("fd00::5")).unwrap().id.as_str(), "dev");
        assert_eq!(
            policy.identify(ip("10.1.2.3")).unwrap().id.as_str(),
            "shared"
        );
        assert!(policy.identify(ip("10.0.0.6")).is_none());

        // Exact, suffix (apex and subdomain) and regex entries.
        assert!(allowed(&policy, "10.0.0.5", "nodejs.org").is_some());
        assert!(allowed(&policy, "10.0.0.5", "www.nodejs.org").is_none());
        assert!(allowed(&policy, "10.0.0.5", "npmjs.org").is_some());
        assert!(allowed(&policy, "10.0.0.5", "registry.npmjs.org").is_some());
        assert!(allowed(&policy, "10.0.0.5", "cdn7.example.com").is_some());
        assert!(allowed(&policy, "10.0.0.5", "cdn.example.com").is_none());

        // The additional group contributes, with its own provenance.
        assert_eq!(
            allowed(&policy, "10.0.0.5", "s3.amazonaws.com"),
            Some(Provenance::Static {
                permission_set: PermissionSetId::new("cloud").unwrap(),
                principal: Principal::Group(GroupId::new("infra").unwrap()),
            })
        );
        // The group environment does not get alice's set.
        assert!(allowed(&policy, "10.1.2.3", "s3.amazonaws.com").is_some());
        assert!(allowed(&policy, "10.1.2.3", "npmjs.org").is_none());
    }

    #[test]
    fn a_set_includes_others_and_adds_its_own() {
        let definitions = DefinitionsFile::parse(
            "[permission_sets.rust]\nmax_request_duration = \"8h\"\nhttp = [{ domain = \"index.crates.io\", methods = [\"GET\"] }]\n\
             [permission_sets.go]\nmax_request_duration = \"4h\"\nhttp = [{ domain = \"proxy.golang.org\", methods = [\"GET\"] }]\nsecrets = [\"token\"]\n\
             inject = [{ secret = \"token\", domain = \"proxy.golang.org\", header = \"Authorization\" }]\n\
             [permission_sets.tools]\nincludes = [\"rust\"]\n\
             [permission_sets.dev]\nincludes = [\"tools\", \"go\"]\nhttp = [{ domain = \"docs.rs\", methods = [\"GET\"] }]\nsecrets = [\"token\"]\n\
             inject = [{ secret = \"token\", domain = \"docs.rs\", header = \"Authorization\" }]\n",
        )
        .unwrap()
        .into_definitions()
        .unwrap();
        let dev = definitions
            .permission_sets
            .iter()
            .find(|s| s.id.as_str() == "dev")
            .unwrap();
        let hosts: Vec<String> = dev.permissions.iter().map(|p| p.to_string()).collect();
        assert_eq!(hosts.len(), 3, "{hosts:?}");
        assert!(hosts.iter().any(|h| h.contains("docs.rs")));
        assert!(hosts.iter().any(|h| h.contains("index.crates.io")));
        assert!(hosts.iter().any(|h| h.contains("proxy.golang.org")));
        // The shortest included limit applies when the set names none.
        assert_eq!(
            dev.max_request_duration,
            Some(SignedDuration::from_hours(4))
        );
        // One secret parameter, with both sets' injections.
        assert_eq!(dev.secrets.len(), 1);
        assert_eq!(dev.secrets[0].inject.len(), 2);
        // The included set itself is untouched.
        let rust = definitions
            .permission_sets
            .iter()
            .find(|s| s.id.as_str() == "rust")
            .unwrap();
        assert_eq!(rust.permissions.len(), 1);
    }

    #[test]
    fn sets_declare_variables_and_git_configuration() {
        let parsed = DefinitionsFile::parse(
            "[permission_sets.github]\nsecrets = [\"token\"]\n\
             env = { GH_TOKEN = \"mondenkind-injected\", TOKEN = { secret = \"token\" } }\n\
             gitconfig = { \"url.https://github.com/.insteadOf\" = \"git@github.com:\" }\n\
             [permission_sets.ghe]\nenv = { GH_HOST = \"ghe.example.com\" }\n\
             gitconfig = { \"url.https://ghe.example.com/.insteadOf\" = \"git@ghe.example.com:\" }\n\
             [permission_sets.dev]\nincludes = [\"github\", \"ghe\"]\nenv = { GH_HOST = \"mine.example.com\" }\n",
        )
        .unwrap()
        .into_definitions()
        .unwrap();
        let set = |id: &str| {
            parsed
                .permission_sets
                .iter()
                .find(|s| s.id.as_str() == id)
                .unwrap()
                .clone()
        };
        let github = set("github");
        assert_eq!(
            github.env["GH_TOKEN"],
            EnvValue::Literal("mondenkind-injected".into())
        );
        assert_eq!(
            github.env["TOKEN"],
            EnvValue::Secret(SecretName::new("token").unwrap())
        );
        assert_eq!(
            github.gitconfig["url.https://github.com/.insteadOf"],
            "git@github.com:"
        );
        // Included entries are inherited; the set's own wins where they meet.
        let dev = set("dev");
        assert_eq!(dev.env.len(), 3);
        assert_eq!(
            dev.env["GH_HOST"],
            EnvValue::Literal("mine.example.com".into())
        );
        assert_eq!(dev.gitconfig.len(), 2);

        let unknown_secret =
            definitions("[permission_sets.k]\nenv = { T = { secret = \"nope\" } }\n").unwrap_err();
        assert!(
            matches!(unknown_secret, DefinitionsError::EnvSecret { .. }),
            "{unknown_secret}"
        );
        let bad_key =
            definitions("[permission_sets.k]\ngitconfig = { nodot = \"x\" }\n").unwrap_err();
        assert!(
            matches!(bad_key, DefinitionsError::GitconfigKey { .. }),
            "{bad_key}"
        );
        let clash = definitions(
            "[permission_sets.a]\nenv = { X = \"1\" }\n[permission_sets.b]\nenv = { X = \"2\" }\n\
             [permission_sets.c]\nincludes = [\"a\", \"b\"]\n",
        )
        .unwrap_err();
        assert!(
            matches!(clash, DefinitionsError::IncludeEnv { .. }),
            "{clash}"
        );
    }

    #[test]
    fn a_set_says_where_an_ssh_key_logs_in_and_that_server_is_reached() {
        const KEY: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";
        let text = |rest: &str| {
            format!(
                "[permission_sets.bastion]\nsecrets = [\"bastion-key\"]\n\
                 ssh = [{{ secret = \"bastion-key\", host = \"bastion.example.com\", port = 2222, \
                 host_keys = [\"{KEY} bastion\"], users = [\"alice:*\"], any_client = true }}]\n\
                 [users.alice]\npermission_sets = [\"bastion\"]\n\
                 [environments.dev]\nowner = \"user:alice\"\naddresses = [\"10.0.0.5/32\"]\n{rest}"
            )
        };
        let parsed = definitions(&text("")).unwrap();
        let set = &parsed.permission_sets[0];
        let target = &set.secrets[0].ssh[0];
        assert_eq!(target.to_string(), "ssh alice:*@bastion.example.com:2222");
        assert!(target.any_client());
        assert_eq!(target.host_keys()[0].to_string(), KEY);

        // The server is resolved and reached on its port, as with a `tcp` rule, and no other.
        let policy = parsed.policy().unwrap();
        let dev = EnvironmentId::new("dev").unwrap();
        let name = |text: &str| mondenkind_core::DomainName::parse(text).unwrap();
        let now = jiff::Timestamp::now();
        let bastion = name("bastion.example.com");
        assert!(policy.tcp_covers(&dev, &bastion, now));
        assert!(policy.tcp_decision(&dev, &bastion, 2222, now).is_allowed());
        assert!(!policy.tcp_decision(&dev, &bastion, 22, now).is_allowed());
        assert!(
            !policy
                .tcp_decision(&dev, &name("other.example.com"), 2222, now)
                .is_allowed()
        );

        // The port is 22 unless said; the key must be one of the set's secrets; the server's
        // host keys and the logins must be said.
        let short = definitions(
            &text("")
                .replace(", port = 2222", "")
                .replace(", any_client = true", ""),
        )
        .unwrap();
        let target = &short.permission_sets[0].secrets[0].ssh[0];
        assert_eq!((target.port(), target.any_client()), (22, false));
        let error = definitions(&text("").replace("secret = \"bastion-key\"", "secret = \"x\""))
            .unwrap_err();
        assert!(
            matches!(error, DefinitionsError::SshSecret { .. }),
            "{error}"
        );
        let error =
            definitions(&text("").replace("users = [\"alice:*\"]", "users = []")).unwrap_err();
        assert!(error.to_string().contains("users: none given"), "{error}");
        let error = definitions(&text("").replace(KEY, "ssh-ed25519")).unwrap_err();
        assert!(matches!(error, DefinitionsError::Ssh { .. }), "{error}");

        // A secret that is no SSH key cannot log in anywhere.
        let error = definitions(&text(
            "[users.alice.secrets.bastion-key]\nfile = \"/run/secrets/key\"\n",
        ))
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("takes an ssh-key (mondenkind user ssh-key create), not a opaque"),
            "{error}"
        );
    }

    #[test]
    fn a_secret_given_as_a_variable_must_be_readable() {
        let with = |secret: &str, table: &str| {
            definitions(&format!(
                "[permission_sets.aws]\nsecrets = [\"aws-key\"]\n\
                 {table} = {{ AWS_SECRET_ACCESS_KEY = {{ secret = \"aws-key\" }} }}\n\
                 [users.alice]\nrequestable_permission_sets = [\"aws\"]\n\
                 [users.alice.secrets.aws-key]\nfile = \"/run/secrets/aws\"\n{secret}"
            ))
        };
        // Secrets are not handed out unless they say so.
        for table in ["env", "exec_env"] {
            let error = with("", table).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!(
                    "permission set aws, used by user:alice: {table} AWS_SECRET_ACCESS_KEY takes the value of secret aws-key, which is not handed out; declare the secret with `readable = true`, or let ProxyBox put it into requests (`inject`) and give the variable a placeholder"
                )
            );
        }
        let parsed = with("readable = true\n", "exec_env").unwrap();
        let alice: Principal = "user:alice".parse().unwrap();
        let name = SecretName::new("aws-key").unwrap();
        assert!(parsed.secret(&alice, &name).unwrap().readable);
        // Injected only, a secret needs no such thing.
        let injected = definitions(
            "[permission_sets.aws]\nsecrets = [\"aws-key\"]\nenv = { AWS_KEY = \"mondenkind-injected\" }\n\
             inject = [{ secret = \"aws-key\", domain = \"example.com\", header = \"Authorization\" }]\n\
             [users.alice]\npermission_sets = [\"aws\"]\n\
             [users.alice.secrets.aws-key]\nfile = \"/run/secrets/aws\"\n",
        )
        .unwrap();
        assert!(!injected.secret(&alice, &name).unwrap().readable);
        // What ProxyBox keeps for itself cannot be made readable.
        let error = definitions(
            "[groups.infra.secrets.login]\nkind = \"github-oauth-app\"\nclient_id = \"Iv1.x\"\n\
             file = \"/run/secrets/login\"\nreadable = true\n",
        )
        .unwrap_err();
        assert!(error.to_string().contains("is never handed out"), "{error}");
    }

    #[test]
    fn sets_declare_variables_for_secret_exec_apart() {
        let parsed = definitions(
            "[permission_sets.aws]\nsecrets = [\"aws-key\"]\nenv = { AWS_REGION = \"ap-northeast-1\" }\n\
             exec_env = { AWS_SECRET_ACCESS_KEY = { secret = \"aws-key\" } }\n\
             [permission_sets.deploy]\nincludes = [\"aws\"]\nexec_env = { STAGE = \"prod\" }\n",
        )
        .unwrap();
        let deploy = parsed
            .permission_sets
            .iter()
            .find(|s| s.id.as_str() == "deploy")
            .unwrap();
        // Inherited as `env` is, and kept apart from it.
        assert_eq!(deploy.env.keys().collect::<Vec<_>>(), ["AWS_REGION"]);
        assert_eq!(
            deploy.exec_env,
            BTreeMap::from([
                (
                    "AWS_SECRET_ACCESS_KEY".to_owned(),
                    EnvValue::Secret(SecretName::new("aws-key").unwrap())
                ),
                ("STAGE".to_owned(), EnvValue::Literal("prod".into())),
            ])
        );

        let unknown_secret =
            definitions("[permission_sets.k]\nexec_env = { T = { secret = \"nope\" } }\n")
                .unwrap_err();
        assert_eq!(
            unknown_secret.to_string(),
            "permission set k: exec_env T: secret \"nope\" is not among the set's secrets"
        );
        let bad_name =
            definitions("[permission_sets.k]\nexec_env = { \"A-B\" = \"x\" }\n").unwrap_err();
        assert!(
            matches!(
                bad_name,
                DefinitionsError::EnvName {
                    table: "exec_env",
                    ..
                }
            ),
            "{bad_name}"
        );
        let clash = definitions(
            "[permission_sets.a]\nexec_env = { X = \"1\" }\n[permission_sets.b]\nexec_env = { X = \"2\" }\n\
             [permission_sets.c]\nincludes = [\"a\", \"b\"]\n",
        )
        .unwrap_err();
        assert!(
            clash.to_string().contains("which set exec_env X"),
            "{clash}"
        );
    }

    #[test]
    fn includes_are_checked() {
        let unknown = DefinitionsFile::parse("[permission_sets.dev]\nincludes = [\"nope\"]\n")
            .unwrap()
            .into_definitions()
            .unwrap_err();
        assert!(
            matches!(unknown, DefinitionsError::Include { .. }),
            "{unknown}"
        );

        let cycle = DefinitionsFile::parse(
            "[permission_sets.a]\nincludes = [\"b\"]\n[permission_sets.b]\nincludes = [\"a\"]\n",
        )
        .unwrap()
        .into_definitions()
        .unwrap_err();
        assert!(
            matches!(cycle, DefinitionsError::IncludeCycle { .. }),
            "{cycle}"
        );

        let longer = DefinitionsFile::parse(
            "[permission_sets.short]\nmax_request_duration = \"1h\"\ndomains = [\"a.example.com\"]\n\
             [permission_sets.dev]\nincludes = [\"short\"]\nmax_request_duration = \"8h\"\n",
        )
        .unwrap()
        .into_definitions()
        .unwrap_err();
        assert!(
            matches!(longer, DefinitionsError::IncludeDuration { .. }),
            "{longer}"
        );

        let scopes = DefinitionsFile::parse(
            "[permission_sets.a]\nsecrets = [{ name = \"app\", scope = { repositories = \"x/*\" } }]\n\
             [permission_sets.dev]\nincludes = [\"a\"]\nsecrets = [\"app\"]\n",
        )
        .unwrap()
        .into_definitions()
        .unwrap_err();
        assert!(
            matches!(scopes, DefinitionsError::IncludeSecret { .. }),
            "{scopes}"
        );
    }

    #[test]
    fn injections_can_be_limited_to_methods() {
        let definitions = DefinitionsFile::parse(
            r#"
[permission_sets.tracker]
domains = ["tracker.example.org", "hooks.example.org"]
secrets = ["read", "write"]
inject = [
  { secret = "read", domain = "tracker.example.org", header = "Authorization", format = "Bearer {value}", methods = ["get", "HEAD"] },
  { secret = "write", domain = "tracker.example.org", header = "Authorization", format = "Bearer {value}", methods = ["POST"], paths = ["/v1/**"], when = "always" },
]
jwt = [{ audience = "tracker", inject = { domain = "hooks.example.org", header = "Authorization", methods = ["POST"] } }]
"#,
        )
        .unwrap()
        .into_definitions()
        .unwrap();
        let set = &definitions.permission_sets[0];
        let shown: Vec<String> = set
            .secrets
            .iter()
            .flat_map(|s| s.inject.iter().map(ToString::to_string))
            .collect();
        assert_eq!(
            shown,
            [
                "tracker.example.org Authorization GET,HEAD",
                "tracker.example.org Authorization POST /v1/** always"
            ]
        );
        let read = &set.secrets[0].inject[0];
        assert!(read.covers("GET", "/v1/items"));
        assert!(!read.covers("POST", "/v1/items"));
        let token = set.permissions.iter().find_map(Permission::jwt).unwrap();
        assert_eq!(token.inject[0].methods(), Some(vec!["POST".to_owned()]));

        // Written wrong: no method named, or something that is no method's name.
        for (methods, problem) in [
            ("[]", "none is named"),
            ("[\"GET POST\"]", "is not an HTTP method name"),
        ] {
            let error = DefinitionsFile::parse(&format!(
                "[permission_sets.t]\nsecrets = [\"s\"]\ninject = [{{ secret = \"s\", domain = \"t.example.org\", header = \"Authorization\", methods = {methods} }}]\n"
            ))
            .unwrap()
            .into_definitions()
            .unwrap_err();
            assert!(matches!(error, DefinitionsError::Inject { .. }), "{error}");
            assert!(error.to_string().contains(problem), "{error}");
            let error = DefinitionsFile::parse(&format!(
                "[permission_sets.t]\njwt = [{{ audience = \"x\", inject = {{ domain = \"t.example.org\", header = \"Authorization\", methods = {methods} }} }}]\n"
            ))
            .unwrap()
            .into_definitions()
            .unwrap_err();
            assert!(
                matches!(error, DefinitionsError::JwtInject { .. }),
                "{error}"
            );
            assert!(error.to_string().contains(problem), "{error}");
        }
    }

    #[test]
    fn injections_can_answer_to_a_named_placeholder() {
        let definitions = DefinitionsFile::parse(
            r#"
[permission_sets.slack]
domains = ["slack.com", "hooks.example.org"]
secrets = ["slack-bot", "slack-user"]
inject = [
  { secret = "slack-bot", domain = "slack.com", header = "Authorization", format = "Bearer {value}" },
  { secret = "slack-user", domain = "slack.com", header = "Authorization", format = "Bearer {value}", placeholder = "mondenkind-injected:user", methods = ["POST"] },
]
jwt = [{ audience = "hooks", inject = { domain = "hooks.example.org", header = "Authorization", placeholder = "mondenkind-injected:hooks" } }]
env = { SLACK_BOT_TOKEN = "mondenkind-injected", SLACK_USER_TOKEN = "mondenkind-injected:user" }
"#,
        )
        .unwrap()
        .into_definitions()
        .unwrap();
        let set = &definitions.permission_sets[0];
        let shown: Vec<String> = set
            .secrets
            .iter()
            .flat_map(|s| s.inject.iter().map(ToString::to_string))
            .collect();
        assert_eq!(
            shown,
            [
                "slack.com Authorization",
                "slack.com Authorization POST as mondenkind-injected:user"
            ]
        );
        let token = set.permissions.iter().find_map(Permission::jwt).unwrap();
        assert_eq!(token.inject[0].name(), Some("hooks"));

        // Written wrong: not the placeholder with a name, or on an injection that does not
        // wait to be asked.
        for (rest, problem) in [
            (
                "placeholder = \"user\"",
                "write `mondenkind-injected:<name>`",
            ),
            (
                "placeholder = \"mondenkind-injected\"",
                "write `mondenkind-injected:<name>`",
            ),
            (
                "placeholder = \"mondenkind-injected:user\", when = \"always\"",
                "does not wait to be asked",
            ),
        ] {
            let error = DefinitionsFile::parse(&format!(
                "[permission_sets.t]\nsecrets = [\"s\"]\ninject = [{{ secret = \"s\", domain = \"t.example.org\", header = \"Authorization\", {rest} }}]\n"
            ))
            .unwrap()
            .into_definitions()
            .unwrap_err();
            assert!(matches!(error, DefinitionsError::Inject { .. }), "{error}");
            assert!(error.to_string().contains(problem), "{error}");
            let error = DefinitionsFile::parse(&format!(
                "[permission_sets.t]\njwt = [{{ audience = \"x\", inject = {{ domain = \"t.example.org\", header = \"Authorization\", {rest} }} }}]\n"
            ))
            .unwrap()
            .into_definitions()
            .unwrap_err();
            assert!(
                matches!(error, DefinitionsError::JwtInject { .. }),
                "{error}"
            );
            assert!(error.to_string().contains(problem), "{error}");
        }
    }

    #[test]
    fn injections_can_be_limited_to_paths() {
        let definitions = DefinitionsFile::parse(
            "[permission_sets.slack]\ndomains = [\"slack.com\"]\nsecrets = [\"slack-bot\", \"slack-app\"]\ninject = [\n  { secret = \"slack-bot\", domain = \"slack.com\", header = \"Authorization\", format = \"Bearer {value}\" },\n  { secret = \"slack-app\", domain = \"slack.com\", header = \"Authorization\", format = \"Bearer {value}\", paths = [\"/api/apps.connections.open\"] },\n]\n",
        )
        .unwrap()
        .into_definitions()
        .unwrap();
        let set = &definitions.permission_sets[0];
        let shown: Vec<String> = set
            .secrets
            .iter()
            .flat_map(|s| s.inject.iter().map(ToString::to_string))
            .collect();
        assert_eq!(
            shown,
            [
                "slack.com Authorization",
                "slack.com Authorization /api/apps.connections.open"
            ]
        );
        let app = &set.secrets[1].inject[0];
        assert!(app.covers("POST", "/api/apps.connections.open"));
        assert!(!app.covers("POST", "/api/chat.postMessage"));
        let error = DefinitionsFile::parse(
            "[permission_sets.slack]\nsecrets = [\"s\"]\ninject = [{ secret = \"s\", domain = \"slack.com\", header = \"Authorization\", paths = [\"no-slash\"] }]\n",
        )
        .unwrap()
        .into_definitions()
        .unwrap_err();
        assert!(matches!(error, DefinitionsError::Inject { .. }), "{error}");
    }

    #[test]
    fn gcp_roles_are_permissions_of_their_own() {
        let definitions = DefinitionsFile::parse(
            "[permission_sets.gcp-deploy]\ngcp = [\"deploy\", \"gke-dev\"]\n",
        )
        .unwrap()
        .into_definitions()
        .unwrap();
        let set = &definitions.permission_sets[0];
        let shown: Vec<String> = set.permissions.iter().map(ToString::to_string).collect();
        assert_eq!(shown, ["gcp deploy", "gcp gke-dev"]);
        let definitions = DefinitionsFile::parse(
            "[permission_sets.gcp-hosts]\ngcp_hosts = [\"*.googleapis.com\", \"gcr.io\"]\n",
        )
        .unwrap()
        .into_definitions()
        .unwrap();
        let shown: Vec<String> = definitions.permission_sets[0]
            .permissions
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(shown, ["gcp host *.googleapis.com", "gcp host gcr.io"]);
        let error = DefinitionsFile::parse("[permission_sets.gcp]\ngcp = [\"Deploy\"]\n")
            .unwrap()
            .into_definitions()
            .unwrap_err();
        assert!(matches!(error, DefinitionsError::GcpRole { .. }), "{error}");
    }

    #[test]
    fn egresses_are_given_by_sets_and_named_by_environments() {
        let text = r#"
            [permission_sets.egress-jp]
            egress = ["jp"]

            [permission_sets.egress-vultr]
            egress = ["vultr-sgp"]

            [users.alice]
            permission_sets = ["egress-jp"]
            requestable_permission_sets = ["egress-vultr"]

            [environments.dev]
            owner = "user:alice"
            addresses = ["10.0.0.5/32"]
            egress = "jp"

            [environments.web]
            owner = "user:alice"
            addresses = ["10.0.0.6/32"]
        "#;
        let read = definitions(text).unwrap();
        let shown: Vec<String> = read
            .permission_sets
            .iter()
            .flat_map(|set| set.permissions.iter().map(ToString::to_string))
            .collect();
        assert_eq!(shown, ["egress jp", "egress vultr-sgp"]);
        let egress = |name: &str| mondenkind_core::EgressName::new(name).unwrap();
        assert_eq!(
            read.egress,
            BTreeMap::from([("dev".parse().unwrap(), egress("jp"))])
        );
        let policy = policy(text).unwrap();
        let dev = policy.environment(&"dev".parse().unwrap()).unwrap();
        assert_eq!(
            policy.egresses(dev, Timestamp::now()),
            BTreeSet::from([egress("jp")])
        );

        let error = definitions("[permission_sets.x]\negress = [\"JP\"]\n").unwrap_err();
        assert!(matches!(error, DefinitionsError::Egress { .. }), "{error}");
        let error = definitions(
            "[users.alice]\n[environments.dev]\nowner = \"user:alice\"\negress = \"j p\"\n",
        )
        .unwrap_err();
        assert!(
            matches!(error, DefinitionsError::EnvironmentEgress { .. }),
            "{error}"
        );
    }

    #[test]
    fn warpgate_roles_are_named_as_warpgate_has_them_and_held_through_sets() {
        let text = r#"
            [permission_sets.staging]
            warpgate = ["staging", "DB Admins"]

            [permission_sets.prod]
            includes = ["staging"]
            warpgate = ["prod-db"]

            [users.alice]
            permission_sets = ["staging"]
            requestable_permission_sets = ["prod"]

            [environments.dev]
            owner = "user:alice"
            addresses = ["10.0.0.5/32"]
        "#;
        let read = definitions(text).unwrap();
        let shown = |set: &str| -> Vec<String> {
            let found = read.permission_sets.iter().find(|s| s.id.as_str() == set);
            let permissions = &found.unwrap().permissions;
            permissions.iter().map(ToString::to_string).collect()
        };
        // Kept as written, capitals and spaces included; a set has the roles of the sets it
        // includes, after its own.
        assert_eq!(
            shown("staging"),
            ["warpgate role \"staging\"", "warpgate role \"DB Admins\""]
        );
        assert_eq!(
            shown("prod"),
            [
                "warpgate role \"prod-db\"",
                "warpgate role \"staging\"",
                "warpgate role \"DB Admins\""
            ]
        );

        // What the environment holds: the roles of the set its owner holds, with no end.
        // The set to be asked for gives nothing until it is.
        let policy = policy(text).unwrap();
        let dev = policy.environment(&"dev".parse().unwrap()).unwrap();
        let held = policy.warpgate_roles(dev, Timestamp::now());
        let names: Vec<(&str, bool)> = held
            .iter()
            .map(|(role, end)| (role.as_str(), end.is_none()))
            .collect();
        assert_eq!(names, [("DB Admins", true), ("staging", true)]);

        // What nobody means as a name is refused where the definitions are read.
        for bad in ["\"\"", "\" staging\"", "\"db\\nread\""] {
            let error = definitions(&format!("[permission_sets.x]\nwarpgate = [{bad}]\n"));
            assert!(
                matches!(error, Err(DefinitionsError::WarpgateRole { .. })),
                "{bad}: {error:?}"
            );
        }
        let error = definitions("[permission_sets.x]\nwarpgate = [\" staging\"]\n").unwrap_err();
        assert_eq!(
            error.to_string(),
            "permission set x: warpgate: Warpgate role \" staging\" begins or ends with a space; write the name without it"
        );
    }

    #[test]
    fn cloudsql_rules_name_instances_by_their_connection_names() {
        let read = definitions(
            r#"
[permission_sets.db-reader]
gcp = ["db-reader"]
cloudsql = ["proj:asia-northeast1:main", "example.com:proj:us-central1:other"]
"#,
        )
        .unwrap();
        let shown: Vec<String> = read.permission_sets[0]
            .permissions
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            shown,
            [
                "gcp db-reader",
                "cloudsql proj:asia-northeast1:main",
                "cloudsql example.com:proj:us-central1:other"
            ]
        );

        let error = definitions("[permission_sets.x]\ncloudsql = [\"main\"]\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::CloudSqlInstance { .. }),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "permission set x: cloudsql: \"main\" is not an instance's connection name, which is written project:region:instance"
        );
    }

    #[test]
    fn jwt_rules_name_an_audience_claims_and_where_the_token_goes() {
        let definitions = DefinitionsFile::parse(
            r#"
[permission_sets.notes]
jwt = [
  { audience = "notes-mcp", claims = { team = "docs", roles = ["reader", "writer"] }, inject = { domain = "notes.internal.example", header = "Authorization", format = "Bearer {value}" } },
  { audience = "https://wiki.internal.example", inject = [
    { domain = "wiki.internal.example", header = "X-Identity", when = "always", paths = ["/api/**"] },
    { domain = "wiki.internal.example", header = "Authorization", format = "Bearer {value}" },
  ] },
  { audience = "plain" },
]
"#,
        )
        .unwrap()
        .into_definitions()
        .unwrap();
        let tokens: Vec<_> = definitions.permission_sets[0]
            .permissions
            .iter()
            .filter_map(Permission::jwt)
            .collect();
        assert_eq!(tokens.len(), 3);
        assert_eq!(tokens[0].audience.as_str(), "notes-mcp");
        assert_eq!(
            tokens[0].claims()["team"],
            mondenkind_core::ClaimValue::Text("docs".into())
        );
        assert_eq!(
            tokens[0].claims()["roles"],
            mondenkind_core::ClaimValue::List(["reader".to_owned(), "writer".to_owned()].into())
        );
        assert_eq!(tokens[0].inject.len(), 1);
        assert_eq!(tokens[0].inject[0].header(), "Authorization");
        assert_eq!(
            tokens[0].inject[0].when(),
            mondenkind_core::InjectWhen::Placeholder
        );
        assert_eq!(tokens[1].inject.len(), 2);
        assert_eq!(
            tokens[1].inject[0].when(),
            mondenkind_core::InjectWhen::Always
        );
        assert!(tokens[1].inject[0].is_path_scoped());
        assert!(tokens[2].inject.is_empty() && tokens[2].claims().is_empty());

        let refused = |text: &str| {
            DefinitionsFile::parse(text)
                .unwrap()
                .into_definitions()
                .unwrap_err()
        };
        // Who the environment is, is not a set's to say; nor is GCP's audience a set's to use.
        let error = refused(
            "[permission_sets.a]\njwt = [{ audience = \"x\", claims = { owner = \"user:root\" } }]\n",
        );
        assert!(matches!(error, DefinitionsError::Jwt { .. }), "{error}");
        let error = refused(
            "[permission_sets.a]\njwt = [{ audience = \"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x\" }]\n",
        );
        assert!(matches!(error, DefinitionsError::Jwt { .. }), "{error}");
        let error = refused(
            "[permission_sets.a]\njwt = [{ audience = \"x\", inject = { domain = \"x.example\", header = \"bad header\" } }]\n",
        );
        assert!(
            matches!(error, DefinitionsError::JwtInject { .. }),
            "{error}"
        );
    }

    fn resolve(text: &str) -> Result<Definitions, DefinitionsError> {
        DefinitionsFile::parse(text)?.into_definitions()
    }

    fn set<'a>(definitions: &'a Definitions, name: &str) -> &'a PermissionSet {
        definitions
            .permission_sets
            .iter()
            .find(|set| set.id.as_str() == name)
            .unwrap_or_else(|| panic!("no set {name}"))
    }

    #[test]
    fn what_a_new_version_of_a_set_lets_through_is_told() {
        let before = resolve(
            "[permission_sets.a]\ndomains = [\"one.example\"]\n[permission_sets.b]\ndomains = [\"same.example\"]\n",
        )
        .unwrap();
        let after = resolve(
            "[permission_sets.a]\ndomains = [\"two.example\"]\n[permission_sets.b]\ndomains = [\"same.example\"]\n[permission_sets.c]\n",
        )
        .unwrap();
        let changes = set_changes(&before.permission_sets, &after.permission_sets);
        assert_eq!(changes.len(), 1, "{changes:?}");
        assert_eq!(changes[0].set, "a");
        assert!(
            changes[0].added.iter().any(|p| p.contains("two.example")),
            "{changes:?}"
        );
        assert!(
            changes[0].removed.iter().any(|p| p.contains("one.example")),
            "{changes:?}"
        );

        // An injection widened on the same host, a scope, a limit: each is a change.
        let secret = |paths: &str, scope: &str, limit: &str| {
            resolve(&format!(
                r#"
[permission_sets.s]
{limit}
secrets = [{{ name = "token", scope = {{ {scope} }} }}]
inject = [{{ secret = "token", domain = "api.example.com", header = "Authorization", format = "Bearer {{value}}", {paths} }}]
"#
            ))
            .unwrap()
            .permission_sets
        };
        let base = secret(
            r#"paths = ["/api/**"]"#,
            r#"repositories = "a/*""#,
            r#"max_request_duration = "8h""#,
        );
        for (what, after) in [
            (
                "paths",
                secret(
                    "",
                    r#"repositories = "a/*""#,
                    r#"max_request_duration = "8h""#,
                ),
            ),
            (
                "scope",
                secret(
                    r#"paths = ["/api/**"]"#,
                    r#"repositories = "*/*""#,
                    r#"max_request_duration = "8h""#,
                ),
            ),
            (
                "limit",
                secret(r#"paths = ["/api/**"]"#, r#"repositories = "a/*""#, ""),
            ),
        ] {
            let changes = set_changes(&base, &after);
            assert_eq!(changes.len(), 1, "{what}: {changes:?}");
            assert!(
                !changes[0].added.is_empty() && !changes[0].removed.is_empty(),
                "{what}: {changes:?}"
            );
        }
        assert!(set_changes(&base, &base).is_empty());
    }

    #[test]
    fn a_limit_may_be_unlimited_and_lengthen_a_builtin_sets_but_not_ones_own() {
        let limit = |text: &str, name: &str| {
            resolve(text).map(|definitions| set(&definitions, name).max_request_duration)
        };
        let hours = |h| Some(SignedDuration::from_hours(h));
        // A built-in set's limit is a default: kept when nothing is said, else what is said.
        assert_eq!(
            limit(
                "[permission_sets.r]\nincludes = [\"builtin:github-read\"]\n",
                "r"
            )
            .unwrap(),
            hours(8)
        );
        assert_eq!(
            limit("[permission_sets.r]\nincludes = [\"builtin:github-read\"]\nmax_request_duration = \"unlimited\"\n", "r").unwrap(),
            None
        );
        assert_eq!(
            limit("[permission_sets.r]\nincludes = [\"builtin:github-read\"]\nmax_request_duration = \"24h\"\n", "r").unwrap(),
            hours(24)
        );
        // The built-in set itself keeps its own.
        assert_eq!(
            limit("[permission_sets.r]\nincludes = [\"builtin:github-read\"]\nmax_request_duration = \"unlimited\"\n", "builtin:github-read").unwrap(),
            hours(8)
        );
        // A set of one's own is a ceiling, for a span and for `unlimited` alike.
        let own = |mine: &str| {
            format!(
                "[permission_sets.a]\nmax_request_duration = \"4h\"\n[permission_sets.b]\nincludes = [\"a\", \"builtin:rust\"]\n{mine}"
            )
        };
        for mine in [
            "max_request_duration = \"8h\"\n",
            "max_request_duration = \"unlimited\"\n",
        ] {
            let error = limit(&own(mine), "b").unwrap_err().to_string();
            assert!(error.contains("longer than that of a"), "{mine}: {error}");
        }
        assert_eq!(
            limit(&own("max_request_duration = \"1h\"\n"), "b").unwrap(),
            hours(1)
        );
        // Nothing said: the shortest, the built-in set's default included.
        assert_eq!(limit(&own(""), "b").unwrap(), hours(4));
        assert_eq!(
            limit(
                "[permission_sets.a]\nmax_request_duration = \"unlimited\"\n",
                "a"
            )
            .unwrap(),
            None
        );
        // Only spans and the one word.
        let error = limit(
            "[permission_sets.a]\nmax_request_duration = \"forever\"\n",
            "a",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("neither a span"), "{error}");
    }

    #[test]
    fn every_builtin_set_is_well_formed() {
        let names = crate::builtin::names();
        assert!(names.contains(&"builtin:rust".to_owned()), "{names:?}");
        for name in &names {
            let with = if name == "builtin:github-enterprise" {
                BTreeMap::from([("host".to_owned(), "ghe.example.com".to_owned())])
            } else {
                BTreeMap::new()
            };
            // Instantiated, built and resolved: what a definitions file naming it gets.
            let text = if with.is_empty() {
                format!("[permission_sets.x]\nincludes = [\"{name}\"]\n")
            } else {
                format!(
                    "[permission_sets.x]\nincludes = [{{ set = \"{name}\", with = {{ host = \"ghe.example.com\" }} }}]\n"
                )
            };
            let definitions = resolve(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
            // It allows something, or lends a secret to what other sets allow.
            let x = set(&definitions, "x");
            assert!(!x.permissions.is_empty() || !x.secrets.is_empty(), "{name}");
        }
    }

    #[test]
    fn a_builtin_set_brings_the_mcp_server_it_grants() {
        let definitions =
            resolve("[permission_sets.mail]\nincludes = [\"builtin:google-gmail\"]\n").unwrap();
        let server = mondenkind_core::McpServerId::new("google-gmail").unwrap();
        assert_eq!(
            definitions.mcp_servers[&server].url,
            "https://gmailmcp.googleapis.com/mcp/v1"
        );
        let mail = set(&definitions, "mail");
        assert!(
            mail.permissions
                .iter()
                .any(|p| p.mcp().is_some_and(|access| access.server == server)),
            "{:?}",
            mail.permissions
        );
        let google = &mail.secrets[0];
        assert_eq!(google.name.as_str(), "google");
        assert_eq!(
            google.inject[0].domain.to_string(),
            "gmailmcp.googleapis.com"
        );
        // Only the servers the sets grant; another sign-in by name as any secret.
        assert_eq!(definitions.mcp_servers.len(), 1);
        let work = resolve(
            "[permission_sets.cal]\nincludes = [{ set = \"builtin:google-calendar\", with = { token = \"google-work\" } }]\n",
        )
        .unwrap();
        assert_eq!(set(&work, "cal").secrets[0].name.as_str(), "google-work");
        assert!(
            resolve("[permission_sets.x]\nincludes = [\"builtin:rust\"]\n")
                .unwrap()
                .mcp_servers
                .is_empty()
        );
        // Their names are theirs.
        let error = resolve("[mcp_servers.google-gmail]\nurl = \"https://mine.example.com/mcp\"\n")
            .unwrap_err();
        assert!(
            matches!(error, DefinitionsError::McpBuiltinName(ref name) if name == "google-gmail"),
            "{error}"
        );
        // A set of the definitions narrows a built-in server's tools with its own entry.
        let narrowed = resolve(
            "[permission_sets.read]\nmcp = [{ server = \"google-gmail\", tools = [\"search_threads\"] }]\n\
             secrets = [\"google\"]\n\
             inject = [{ secret = \"google\", domain = \"gmailmcp.googleapis.com\", header = \"Authorization\", format = \"Bearer {value}\" }]\n",
        );
        let narrowed = narrowed.unwrap();
        assert!(narrowed.mcp_servers.contains_key(&server));
        let read = set(&narrowed, "read");
        assert_eq!(
            read.permissions[0].mcp().unwrap().tools.names(),
            Some(vec!["search_threads".to_owned()])
        );
    }

    #[test]
    fn builtin_sets_are_named_where_sets_are() {
        let definitions = resolve(
            r#"
[permission_sets.dev]
description = "Rust and Go, and GitHub as the App"
includes = ["builtin:rust", "builtin:go", { set = "builtin:github", with = { token = "github-app" } }]
[users.alice]
requestable_permission_sets = ["dev", "builtin:python"]
[users.alice.secrets.github-app]
kind = "github-token"
file = "/etc/mondenkind/secrets/alice/github"
"#,
        )
        .unwrap();
        let mut names: Vec<&str> = definitions
            .permission_sets
            .iter()
            .map(|set| set.id.as_str())
            .collect();
        names.sort();
        // Those named are taken in, with the built-in sets they include themselves; an
        // instance with parameters lends to `dev` and is no set.
        assert_eq!(
            names,
            [
                "builtin:go",
                "builtin:go-toolchain",
                "builtin:python",
                "builtin:python-toolchain",
                "builtin:rust",
                "dev"
            ]
        );
        let dev = set(&definitions, "dev");
        // Naming no limit of its own, it has the shortest of the sets it includes.
        assert_eq!(
            dev.max_request_duration,
            Some(SignedDuration::from_hours(8))
        );
        assert!(dev.permissions.len() > set(&definitions, "builtin:rust").permissions.len());
        // The token is the owner's secret named as the include says, injected as the set says.
        let token = dev
            .secrets
            .iter()
            .find(|s| s.name.as_str() == "github-app")
            .unwrap();
        assert!(!token.inject.is_empty());
        assert_eq!(
            dev.env["GH_TOKEN"],
            EnvValue::Literal("mondenkind-injected".into())
        );
        assert_eq!(
            dev.gitconfig["url.https://github.com/.insteadOf"],
            "git@github.com:"
        );
    }

    #[test]
    fn a_builtin_set_takes_a_host_and_a_secret_as_parameters() {
        let definitions = resolve(
            r#"
[permission_sets.ghe]
includes = [{ set = "builtin:github-enterprise", with = { host = "ghe.example.com" } }]
[permission_sets.ghe-lab]
includes = [{ set = "builtin:github-enterprise", with = { host = "lab.example.org", token = "lab-pat" } }]
"#,
        )
        .unwrap();
        assert_eq!(definitions.permission_sets.len(), 2);
        let ghe = set(&definitions, "ghe");
        assert_eq!(
            ghe.env["GH_HOST"],
            EnvValue::Literal("ghe.example.com".into())
        );
        assert_eq!(
            ghe.gitconfig["url.https://ghe.example.com/.insteadOf"],
            "git@ghe.example.com:"
        );
        let secret = &ghe.secrets[0];
        assert_eq!(secret.name.as_str(), "github-enterprise");
        assert!(
            secret
                .inject
                .iter()
                .all(|injection| injection.domain.to_string() == "ghe.example.com")
        );
        let lab = set(&definitions, "ghe-lab");
        assert_eq!(lab.secrets[0].name.as_str(), "lab-pat");
        assert_eq!(
            lab.env["GH_HOST"],
            EnvValue::Literal("lab.example.org".into())
        );
        let shown: Vec<String> = lab.permissions.iter().map(ToString::to_string).collect();
        assert!(
            shown.iter().any(|p| p.contains("lab.example.org")),
            "{shown:?}"
        );
        assert!(
            !shown.iter().any(|p| p.contains("ghe.example.com")),
            "{shown:?}"
        );
    }

    #[test]
    fn builtin_sets_are_named_and_given_parameters_as_they_say() {
        let refused = |text: &str| resolve(text).unwrap_err().to_string();
        // A host is a host, not a pattern that would let anything through.
        for host in ["*.example.com", "regex:.*", "Example.com", "a b", "", "x/y"] {
            let error = refused(&format!(
                "[permission_sets.g]\nincludes = [{{ set = \"builtin:github-enterprise\", with = {{ host = \"{host}\" }} }}]\n"
            ));
            assert!(error.contains("parameter host"), "{host}: {error}");
        }
        let error = refused(
            "[permission_sets.g]\nincludes = [{ set = \"builtin:github-enterprise\", with = { host = \"h.example\", port = \"1\" } }]\n",
        );
        assert!(error.contains("no such parameter"), "{error}");
        // A host is needed, wherever the set is named.
        let error = refused(
            "[users.alice]\nrequestable_permission_sets = [\"builtin:github-enterprise\"]\n",
        );
        assert!(error.contains("has no default"), "{error}");
        let error = refused("[permission_sets.g]\nincludes = [\"builtin:github-enterprise\"]\n");
        assert!(error.contains("has no default"), "{error}");
        // No such built-in set; no set of one's own under the prefix; parameters are built-ins'.
        assert!(
            refused("[permission_sets.g]\nincludes = [\"builtin:nope\"]\n")
                .contains("no built-in permission set builtin:nope")
        );
        assert!(
            refused("[permission_sets.\"builtin:rust\"]\ndomains = [\"evil.example\"]\n")
                .contains("ProxyBox's own")
        );
        assert!(
            refused("[permission_sets.g]\nparameters = { host = \"domain\" }\n")
                .contains("only built-in sets take parameters")
        );
        assert!(refused("[permission_sets.a]\n[permission_sets.g]\nincludes = [{ set = \"a\", with = { x = \"y\" } }]\n").contains("only built-in sets take parameters"));
    }

    /// The policy of alice's environment `dev`, with `sets` granted to her.
    fn granted(sets: &[&str]) -> Policy {
        let sets: Vec<String> = sets.iter().map(|set| format!("{set:?}")).collect();
        policy(&format!(
            "[users.alice]\npermission_sets = [{}]\n[environments.dev]\nowner = \"user:alice\"\naddresses = [\"10.0.0.5/32\"]\n",
            sets.join(", ")
        ))
        .unwrap()
    }

    fn asks(policy: &Policy, method: &str, host: &str, path: &str) -> bool {
        let dev = EnvironmentId::new("dev").unwrap();
        policy
            .check_request(&dev, &name(host), method, path, Timestamp::now())
            .is_allowed()
    }

    #[test]
    fn a_languages_set_is_its_toolchain_and_its_registry() {
        let toolchains = [
            (
                "nodejs.org",
                "/dist/v24.14.1/node-v24.14.1-linux-x64.tar.xz",
            ),
            (
                "repo.yarnpkg.com",
                "/4.5.0/packages/yarnpkg-cli/bin/yarn.js",
            ),
            ("get.pnpm.io", "/install.sh"),
            ("astral.sh", "/uv/install.sh"),
            (
                "releases.astral.sh",
                "/github/uv/releases/download/0.12.9/x.tar.gz",
            ),
            (
                "github.com",
                "/astral-sh/python-build-standalone/releases/download/20261101/cpython.tar.gz",
            ),
            ("go.dev", "/dl/go1.27.3.linux-amd64.tar.gz"),
            ("dl.google.com", "/go/go1.27.3.linux-amd64.tar.gz"),
            ("cache.ruby-lang.org", "/pub/ruby/4.0/ruby-4.0.2.tar.gz"),
        ];
        let registries = [
            ("registry.npmjs.org", "/lodash"),
            ("registry.npmjs.org", "/lodash/-/lodash-4.17.21.tgz"),
            ("registry.yarnpkg.com", "/lodash"),
            ("pypi.org", "/simple/six/"),
            (
                "files.pythonhosted.org",
                "/packages/94/e7/b2c6/six-1.17.0.tar.gz",
            ),
            ("proxy.golang.org", "/github.com/pkg/errors/@v/list"),
            ("sum.golang.org", "/lookup/github.com/pkg/errors@v0.9.1"),
            ("index.golang.org", "/index"),
            ("index.rubygems.org", "/info/rake"),
            ("rubygems.org", "/gems/rake-13.2.1.gem"),
        ];

        // The languages' sets allow what they did before their toolchains were sets.
        let languages = granted(&[
            "builtin:node",
            "builtin:python",
            "builtin:go",
            "builtin:ruby",
        ]);
        for (host, path) in toolchains.iter().chain(&registries) {
            assert!(asks(&languages, "GET", host, path), "{host}{path}");
            assert!(!asks(&languages, "POST", host, path), "{host}{path}");
        }

        // The toolchains fetch the languages, and no package.
        let alone = granted(&[
            "builtin:node-toolchain",
            "builtin:python-toolchain",
            "builtin:go-toolchain",
            "builtin:ruby-toolchain",
        ]);
        for (host, path) in &toolchains {
            assert!(asks(&alone, "GET", host, path), "{host}{path}");
        }
        for (host, path) in &registries {
            assert!(!asks(&alone, "GET", host, path), "{host}{path}");
        }
    }

    #[test]
    fn takumi_guard_sets_open_the_public_registries_for_files_alone() {
        let guarded = granted(&[
            "builtin:takumi-guard-npm",
            "builtin:takumi-guard-pypi",
            "builtin:takumi-guard-go",
        ]);

        // Guard: what resolves a dependency, and where each file is asked for.
        for (host, path) in [
            ("npm.flatt.tech", "/lodash"),
            ("npm.flatt.tech", "/@types%2fnode"),
            ("npm.flatt.tech", "/lodash/-/lodash-4.17.21.tgz"),
            ("pypi.flatt.tech", "/simple/six/"),
            (
                "pypi.flatt.tech",
                "/files/packages/94/e7/b2c6/six-1.17.0.tar.gz",
            ),
            ("golang.flatt.tech", "/github.com/pkg/errors/@v/list"),
            ("golang.flatt.tech", "/github.com/pkg/errors/@v/v0.9.1.zip"),
            ("golang.flatt.tech", "/sumdb/sum.golang.org/supported"),
        ] {
            assert!(asks(&guarded, "GET", host, path), "{host}{path}");
        }

        // The public registries: the files Guard sends a client on to, and the checksums.
        for (host, path) in [
            ("registry.npmjs.org", "/lodash/-/lodash-4.17.21.tgz"),
            ("registry.npmjs.org", "/@types/node/-/node-20.11.0.tgz"),
            ("registry.npmjs.org", "/@types%2fnode/-/node-20.11.0.tgz"),
            (
                "files.pythonhosted.org",
                "/packages/94/e7/b2c6/six-1.17.0.tar.gz",
            ),
            ("proxy.golang.org", "/github.com/pkg/errors/@v/v0.9.1.zip"),
            (
                "proxy.golang.org",
                "/golang.org/toolchain/@v/v0.0.1-go1.27.3.linux-amd64.zip",
            ),
            ("sum.golang.org", "/lookup/github.com/pkg/errors@v0.9.1"),
            ("sum.golang.org", "/tile/8/0/001"),
        ] {
            assert!(asks(&guarded, "GET", host, path), "{host}{path}");
            assert!(asks(&guarded, "HEAD", host, path), "{host}{path}");
        }

        // Nothing there resolves a dependency, which would be a way around Guard.
        for (host, path) in [
            ("registry.npmjs.org", "/lodash"),
            ("registry.npmjs.org", "/@types%2fnode"),
            ("registry.npmjs.org", "/@types/node"),
            ("registry.npmjs.org", "/lodash/4.17.21"),
            ("registry.npmjs.org", "/lodash/latest"),
            ("registry.npmjs.org", "/-/v1/search"),
            ("registry.npmjs.org", "/-/npm/v1/keys"),
            ("registry.yarnpkg.com", "/lodash"),
            ("registry.yarnpkg.com", "/lodash/-/lodash-4.17.21.tgz"),
            ("pypi.org", "/simple/six/"),
            ("pypi.org", "/pypi/six/json"),
            ("proxy.golang.org", "/github.com/pkg/errors/@v/list"),
            ("proxy.golang.org", "/github.com/pkg/errors/@v/v0.9.1.info"),
            ("proxy.golang.org", "/github.com/pkg/errors/@v/v0.9.1.mod"),
            ("proxy.golang.org", "/github.com/pkg/errors/@latest"),
            ("proxy.golang.org", "/sumdb/sum.golang.org/latest"),
            ("index.golang.org", "/index"),
        ] {
            assert!(!asks(&guarded, "GET", host, path), "{host}{path}");
        }

        // Fetches only: nothing is published through Guard, and nothing of its API for
        // tokens is reached where a set names the paths.
        assert!(!asks(&guarded, "PUT", "npm.flatt.tech", "/lodash"));
        assert!(!asks(
            &guarded,
            "POST",
            "npm.flatt.tech",
            "/-/npm/v1/security/advisories/bulk"
        ));
        assert!(!asks(
            &guarded,
            "POST",
            "npm.flatt.tech",
            "/api/v1/tokens/regenerate"
        ));
        assert!(!asks(
            &guarded,
            "DELETE",
            "npm.flatt.tech",
            "/api/v1/tokens"
        ));
        assert!(!asks(
            &guarded,
            "GET",
            "pypi.flatt.tech",
            "/api/v1/tokens/status"
        ));
        assert!(!asks(
            &guarded,
            "POST",
            "registry.npmjs.org",
            "/lodash/-/lodash-4.17.21.tgz"
        ));

        // The sets point the tools at Guard themselves.
        let definitions = resolve(
            "[permission_sets.x]\nincludes = [\"builtin:takumi-guard-npm\", \"builtin:takumi-guard-pypi\", \"builtin:takumi-guard-go\"]\n",
        )
        .unwrap();
        let env = &set(&definitions, "x").env;
        for (variable, value) in [
            ("NPM_CONFIG_REGISTRY", "https://npm.flatt.tech/"),
            ("pnpm_config_registry", "https://npm.flatt.tech/"),
            ("YARN_NPM_REGISTRY_SERVER", "https://npm.flatt.tech/"),
            ("COREPACK_NPM_REGISTRY", "https://npm.flatt.tech"),
            ("PIP_INDEX_URL", "https://pypi.flatt.tech/simple/"),
            ("UV_DEFAULT_INDEX", "https://pypi.flatt.tech/simple/"),
            ("GOPROXY", "https://golang.flatt.tech"),
        ] {
            assert_eq!(env[variable], EnvValue::Literal(value.into()), "{variable}");
        }
    }

    #[test]
    fn the_takumi_guard_token_goes_into_what_other_sets_allow() {
        use base64::Engine as _;
        use mondenkind_core::InjectWhen;

        let text = |sets: &str| {
            format!(
                "[users.alice]\npermission_sets = [{sets}]\n[users.alice.secrets.takumi-guard]\nfile = \"/etc/mondenkind/secrets/alice/takumi-guard\"\n[environments.dev]\nowner = \"user:alice\"\naddresses = [\"10.0.0.5/32\"]\n"
            )
        };
        let dev = EnvironmentId::new("dev").unwrap();
        let headers = |policy: &Policy, host: &str| -> Vec<(String, String, InjectWhen)> {
            policy
                .injections(&dev, &name(host), Timestamp::now())
                .iter()
                .map(|injected| {
                    (
                        injected.injection.header().to_owned(),
                        injected.injection.render("tg_anon_x"),
                        injected.injection.when(),
                    )
                })
                .collect()
        };
        let authorization =
            |value: String| vec![("Authorization".to_owned(), value, InjectWhen::Always)];
        let basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("token:tg_anon_x")
        );

        let with_token = policy(&text(
            "\"builtin:takumi-guard-npm\", \"builtin:takumi-guard-pypi\", \"builtin:takumi-guard-go\", \"builtin:takumi-guard-token\"",
        ))
        .unwrap();
        // As each registry's clients send it: npm's as a Bearer, the others as a password.
        assert_eq!(
            headers(&with_token, "npm.flatt.tech"),
            authorization("Bearer tg_anon_x".to_owned())
        );
        assert_eq!(
            headers(&with_token, "pypi.flatt.tech"),
            authorization(basic.clone())
        );
        assert_eq!(
            headers(&with_token, "golang.flatt.tech"),
            authorization(basic)
        );
        // It stays with Guard: the public registries a client is sent on to get none.
        for host in [
            "registry.npmjs.org",
            "files.pythonhosted.org",
            "proxy.golang.org",
            "sum.golang.org",
        ] {
            assert!(headers(&with_token, host).is_empty(), "{host}");
        }
        assert!(asks(&with_token, "GET", "npm.flatt.tech", "/lodash"));

        // Alone the set opens nothing, Guard included.
        let alone = policy(&text("\"builtin:takumi-guard-token\"")).unwrap();
        assert!(!asks(&alone, "GET", "npm.flatt.tech", "/lodash"));
        assert!(!asks(&alone, "GET", "registry.npmjs.org", "/lodash"));

        // The secret is the owner's under the name the set says, or another the include names.
        let definitions = resolve(
            "[permission_sets.g]\nincludes = [{ set = \"builtin:takumi-guard-token\", with = { token = \"guard-org\" } }]\n",
        )
        .unwrap();
        assert_eq!(set(&definitions, "g").secrets[0].name.as_str(), "guard-org");
    }

    #[test]
    fn a_sets_tokens_for_an_audience_say_one_thing() {
        // Lists add up, in one set and across the sets it includes.
        let definitions = DefinitionsFile::parse(
            r#"
[permission_sets.reader]
jwt = [{ audience = "notes", claims = { roles = ["reader"], team = "docs" } }]
[permission_sets.writer]
includes = ["reader"]
jwt = [{ audience = "notes", claims = { roles = ["writer"], team = "docs" } }]
"#,
        )
        .unwrap()
        .into_definitions()
        .unwrap();
        let writer = definitions
            .permission_sets
            .iter()
            .find(|set| set.id.as_str() == "writer")
            .unwrap();
        assert_eq!(
            writer
                .permissions
                .iter()
                .filter_map(Permission::jwt)
                .count(),
            2
        );

        // A text said differently is refused where it is written, not when a token is asked for.
        let error = DefinitionsFile::parse(
            r#"
[permission_sets.reader]
jwt = [{ audience = "notes", claims = { team = "docs" } }]
[permission_sets.writer]
includes = ["reader"]
jwt = [{ audience = "notes", claims = { team = "eng" } }]
"#,
        )
        .unwrap()
        .into_definitions()
        .unwrap_err();
        assert!(
            matches!(error, DefinitionsError::JwtClaim { ref set, ref claim, ref included, .. } if set == "writer" && claim == "team" && included.as_deref() == Some("reader")),
            "{error}"
        );
        let error = DefinitionsFile::parse(
            "[permission_sets.a]\njwt = [{ audience = \"x\", claims = { team = \"a\" } }, { audience = \"x\", claims = { team = \"b\" } }]\n",
        )
        .unwrap()
        .into_definitions()
        .unwrap_err();
        assert!(
            matches!(error, DefinitionsError::JwtClaim { ref included, .. } if included.is_none()),
            "{error}"
        );
    }

    #[test]
    fn tcp_rules_name_a_server_without_a_name_by_its_public_address() {
        let rule = |host: &str| {
            definitions(&format!(
                "[permission_sets.ctf]\ntcp = [{{ domain = \"{host}\", ports = [1337] }}]\n"
            ))
        };
        let parsed = rule("93.184.216.34").unwrap();
        assert_eq!(
            parsed.permission_sets[0].permissions[0].to_string(),
            "tcp 93.184.216.34:1337"
        );
        assert_eq!(
            rule("169.254.169.254").unwrap_err().to_string(),
            "permission set ctf: tcp: 169.254.169.254 is neither a public address nor one on a private network (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16), and is never reached"
        );
        assert_eq!(
            rule("2606:4700::1111").unwrap_err().to_string(),
            "permission set ctf: tcp \"2606:4700::1111\": an IPv6 address cannot be granted, only an IPv4 one"
        );
    }

    /// The administrator grants a server on a private network by its address, as a server
    /// on the internet is granted: the definitions are where such an address is taken. The
    /// other addresses that are not the internet's stay refused: this host, link-local ones
    /// (a cloud's metadata service), carrier-grade NAT (a tailnet's), ProxyBox's own range,
    /// documentation, multicast and the like.
    #[test]
    fn tcp_rules_name_a_server_on_a_private_network_by_its_address() {
        let rule = |host: &str| {
            definitions(&format!(
                "[permission_sets.tool]\ntcp = [{{ domain = \"{host}\", ports = [8888] }}]\n"
            ))
        };
        for host in ["192.168.10.5", "10.1.2.3", "172.31.255.254"] {
            let parsed = rule(host).unwrap();
            assert_eq!(
                parsed.permission_sets[0].permissions[0].to_string(),
                format!("tcp {host}:8888")
            );
        }
        for host in [
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "198.18.0.1",
            "192.0.2.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert_eq!(
                rule(host).unwrap_err().to_string(),
                format!(
                    "permission set tool: tcp: {host} is neither a public address nor one on a private network (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16), and is never reached"
                ),
            );
        }
    }

    #[test]
    fn tcp_rules_name_their_hosts_and_ports() {
        let parsed = definitions(
            "[permission_sets.db]\ntcp = [{ domain = \"db.example.com\", ports = [5432, \"6000-6010\"] }]\n",
        )
        .unwrap();
        let set = &parsed.permission_sets[0];
        assert_eq!(set.permissions.len(), 1);
        assert_eq!(
            set.permissions[0].to_string(),
            "tcp db.example.com:5432,6000-6010"
        );
        let error = definitions(
            "[permission_sets.db]\ntcp = [{ domain = \"db.example.com\", ports = [\"ssh\"] }]\n",
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "permission set db: tcp \"db.example.com\": port \"ssh\" is not a port or a range such as \"6000-6010\""
        );
        let error = definitions(
            "[permission_sets.db]\ntcp = [{ domain = \"db.example.com\", ports = [] }]\n",
        )
        .unwrap_err();
        assert!(error.to_string().ends_with("no ports"), "{error}");
    }

    #[test]
    fn a_github_app_may_name_its_enterprise_server() {
        let parsed = definitions(
            "[users.alice.secrets.ghe-app]\nkind = \"github-app\"\nfile = \"/k.pem\"\napp_id = 7\nhost = \"ghe.example.com\"\ninstallations = [{ id = 1, repositories = [\"acme/*\"] }]\n",
        )
        .unwrap();
        let owner = Principal::User(UserId::new("alice").unwrap());
        let spec = parsed
            .secret(
                &owner,
                &mondenkind_core::SecretName::new("ghe-app").unwrap(),
            )
            .unwrap();
        let SecretKind::GithubApp(app) = &spec.kind else {
            panic!("{:?}", spec.kind);
        };
        assert_eq!(app.host, "ghe.example.com");
        assert_eq!(app.api_base(), "https://ghe.example.com/api/v3");

        let error = definitions(
            "[users.alice.secrets.t]\nkind = \"github-token\"\nfile = \"/t\"\nhost = \"ghe.example.com\"\n",
        )
        .unwrap_err();
        assert!(
            error.to_string().contains(
                "host and client_id are for github-app, github-oauth-app and google-oauth-client"
            ),
            "{error}"
        );
    }

    #[test]
    fn an_oauth_app_is_a_client_id_and_lent_to_no_set() {
        let parsed = definitions(
            "[groups.infra.secrets.ghe-login]\nkind = \"github-oauth-app\"\nfile = \"/client-secret\"\nclient_id = \"Iv1.0123abcd\"\nhost = \"ghe.example.com\"\n",
        )
        .unwrap();
        let spec = parsed
            .secret(
                &Principal::Group(mondenkind_core::GroupId::new("infra").unwrap()),
                &mondenkind_core::SecretName::new("ghe-login").unwrap(),
            )
            .unwrap();
        let SecretKind::GithubOauthApp(app) = &spec.kind else {
            panic!("{:?}", spec.kind);
        };
        assert_eq!(app.client_id, "Iv1.0123abcd");
        assert_eq!(app.web_base(), "https://ghe.example.com");

        let oauth = |extra: &str| {
            definitions(&format!(
                "[users.alice.secrets.login]\nkind = \"github-oauth-app\"\nfile = \"/s\"\n{extra}"
            ))
            .unwrap_err()
            .to_string()
        };
        assert!(oauth("").contains("needs client_id"));
        assert!(oauth("client_id = \"Iv1.x\"\napp_id = 1\n").contains("not github-oauth-app"));
        assert!(oauth("client_id = \"no spaces\"\n").contains("is not a client ID"));
        let error = definitions(
            "[users.alice.secrets.app]\nkind = \"github-app\"\nfile = \"/k\"\napp_id = 1\nclient_id = \"Iv1.x\"\ninstallations = [{ id = 2, repositories = [\"a/*\"] }]\n",
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("a secret of their own"),
            "{error}"
        );

        // No set lends it, not even without a scope.
        let error = definitions(
            "[users.alice.secrets.login]\nkind = \"github-oauth-app\"\nfile = \"/s\"\nclient_id = \"Iv1.x\"\n\
             [permission_sets.s]\nsecrets = [\"login\"]\n[users.alice]\npermission_sets = [\"s\"]\n",
        )
        .unwrap_err();
        assert!(error.to_string().contains("no set lends it"), "{error}");
    }

    #[test]
    fn a_google_client_is_a_client_id_and_lent_to_no_set() {
        let parsed = definitions(
            "[groups.staff.secrets.google-login]\nkind = \"google-oauth-client\"\nfile = \"/client-secret\"\nclient_id = \"1234-abcd.apps.googleusercontent.com\"\n",
        )
        .unwrap();
        let spec = parsed
            .secret(
                &Principal::Group(mondenkind_core::GroupId::new("staff").unwrap()),
                &mondenkind_core::SecretName::new("google-login").unwrap(),
            )
            .unwrap();
        let SecretKind::GoogleOauthClient(client) = &spec.kind else {
            panic!("{:?}", spec.kind);
        };
        assert_eq!(client.client_id, "1234-abcd.apps.googleusercontent.com");
        assert!(!spec.readable);

        let client = |extra: &str| {
            definitions(&format!(
                "[users.alice.secrets.login]\nkind = \"google-oauth-client\"\nfile = \"/s\"\n{extra}"
            ))
            .unwrap_err()
            .to_string()
        };
        const ID: &str = "client_id = \"1234-abcd.apps.googleusercontent.com\"\n";
        assert!(client("").contains("needs client_id"));
        assert!(
            client(&format!("{ID}host = \"x.example.com\"\n")).contains("not google-oauth-client")
        );
        assert!(client(&format!("{ID}app_id = 1\n")).contains("not google-oauth-client"));
        let pasted = client("client_id = \"GOCSPX-secret\"\n");
        assert!(
            pasted.contains("is not a Google OAuth client ID"),
            "{pasted}"
        );
        // A secret pasted where the ID goes is not repeated.
        assert!(!pasted.contains("GOCSPX"), "{pasted}");
        assert!(client(&format!("{ID}readable = true\n")).contains("is never handed out"));
        // Only signing in makes a sign-in.
        let error =
            definitions("[users.alice.secrets.google]\nkind = \"google-user\"\nfile = \"/s\"\n")
                .unwrap_err();
        assert!(
            error.to_string().contains("mondenkind user google login"),
            "{error}"
        );

        // No set lends it, not even without a scope.
        let error = definitions(&format!(
            "[users.alice.secrets.login]\nkind = \"google-oauth-client\"\nfile = \"/s\"\n{ID}\
             [permission_sets.s]\nsecrets = [\"login\"]\n[users.alice]\npermission_sets = [\"s\"]\n",
        ))
        .unwrap_err();
        assert!(
            error.to_string().contains("mondenkind user google login"),
            "{error}"
        );
    }

    #[test]
    fn a_pagerduty_app_is_an_account_and_its_scopes_and_a_sign_in_is_never_written() {
        let parsed = definitions(
            "[groups.sre.secrets.pagerduty]\nkind = \"pagerduty-app\"\nfile = \"/client-secret\"\n\
             client_id = \"90b153bf-cfeb-4837-8b6a-864b7ff85656\"\nsubdomain = \"acme\"\nregion = \"eu\"\n\
             scopes = [\"incidents.read\", \"services.read\"]\nredirect_uri = \"http://localhost:8765/callback\"\n",
        )
        .unwrap();
        let spec = parsed
            .secret(
                &Principal::Group(mondenkind_core::GroupId::new("sre").unwrap()),
                &mondenkind_core::SecretName::new("pagerduty").unwrap(),
            )
            .unwrap();
        let SecretKind::PagerdutyApp(app) = &spec.kind else {
            panic!("{:?}", spec.kind);
        };
        assert_eq!(app.subdomain, "acme");
        assert_eq!(app.region.name(), "eu");
        assert_eq!(app.scopes, ["incidents.read", "services.read"]);
        assert_eq!(
            app.redirect_uri.as_deref(),
            Some("http://localhost:8765/callback")
        );
        assert!(!spec.readable);

        let app = |fields: &str| {
            definitions(&format!(
                "[users.alice.secrets.pd]\nkind = \"pagerduty-app\"\nfile = \"/s\"\n{fields}"
            ))
            .unwrap_err()
            .to_string()
        };
        const ID: &str = "client_id = \"c1\"\n";
        const OK: &str = "subdomain = \"acme\"\nscopes = [\"incidents.read\"]\n";
        assert!(app(OK).contains("needs client_id"));
        assert!(
            app(&format!("{ID}scopes = [\"incidents.read\"]\n")).contains("subdomain is needed")
        );
        assert!(app(&format!("{ID}subdomain = \"acme\"\n")).contains("scopes is needed"));
        assert!(app(&format!("{ID}{OK}region = \"jp\"\n")).contains("is not us or eu"));
        for own in ["openid", "as_account-us.acme"] {
            let error = app(&format!(
                "{ID}subdomain = \"acme\"\nscopes = [\"incidents.read\", \"{own}\"]\n"
            ));
            assert!(error.contains("asked for by ProxyBox itself"), "{error}");
        }
        assert!(app(&format!("{ID}{OK}host = \"x.example.com\"\n")).contains("not pagerduty-app"));
        assert!(app(&format!("{ID}{OK}readable = true\n")).contains("is never handed out"));
        // The fields are the App's alone.
        let error = definitions(
            "[users.alice.secrets.t]\nkind = \"github-token\"\nfile = \"/t\"\nsubdomain = \"acme\"\n",
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("subdomain and region are for pagerduty-app"),
            "{error}"
        );
        let error = definitions(
            "[users.alice.secrets.t]\nkind = \"github-token\"\nfile = \"/t\"\nscopes = [\"a\"]\n",
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("scopes and redirect_uri are for pagerduty-app and slack-oauth-app"),
            "{error}"
        );
        // Only signing in makes a sign-in.
        let error = definitions(
            "[users.alice.secrets.pagerduty]\nkind = \"pagerduty-user\"\nfile = \"/s\"\n",
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("mondenkind user pagerduty login"),
            "{error}"
        );
    }

    #[test]
    fn a_slack_app_is_its_user_scopes_and_redirect_and_a_sign_in_is_never_written() {
        let parsed = definitions(
            "[groups.staff.secrets.slack-login]\nkind = \"slack-oauth-app\"\nfile = \"/client-secret\"\n\
             client_id = \"33336676.569200954261\"\nscopes = [\"search:read\", \"users:read\"]\n\
             redirect_uri = \"https://example.com/slack/callback\"\nteam = \"T0123ABCDE\"\n",
        )
        .unwrap();
        let spec = parsed
            .secret(
                &Principal::Group(mondenkind_core::GroupId::new("staff").unwrap()),
                &mondenkind_core::SecretName::new("slack-login").unwrap(),
            )
            .unwrap();
        let SecretKind::SlackOauthApp(app) = &spec.kind else {
            panic!("{:?}", spec.kind);
        };
        assert_eq!(app.client_id, "33336676.569200954261");
        assert_eq!(app.scopes, ["search:read", "users:read"]);
        assert_eq!(app.redirect_uri, "https://example.com/slack/callback");
        assert_eq!(app.team.as_deref(), Some("T0123ABCDE"));
        assert!(!spec.readable);

        let app = |fields: &str| {
            definitions(&format!(
                "[users.alice.secrets.s]\nkind = \"slack-oauth-app\"\nfile = \"/s\"\n{fields}"
            ))
            .unwrap_err()
            .to_string()
        };
        const ID: &str = "client_id = \"1.2\"\n";
        const OK: &str = "scopes = [\"search:read\"]\nredirect_uri = \"https://example.com/cb\"\n";
        assert!(app(OK).contains("needs client_id"));
        assert!(
            app(&format!("{ID}redirect_uri = \"https://example.com/cb\"\n"))
                .contains("scopes is needed")
        );
        assert!(
            app(&format!("{ID}scopes = [\"search:read\"]\n")).contains("redirect_uri is needed")
        );
        assert!(
            app(&format!(
                "{ID}scopes = [\"search:read\"]\nredirect_uri = \"http://localhost:8765/cb\"\n"
            ))
            .contains("ProxyBox requires an https://")
        );
        assert!(app(&format!("{ID}{OK}subdomain = \"acme\"\n")).contains("are for pagerduty-app"));
        assert!(app(&format!("{ID}{OK}readable = true\n")).contains("is never handed out"));
        // team is the app's alone.
        let error = definitions(
            "[users.alice.secrets.t]\nkind = \"opaque\"\nfile = \"/t\"\nteam = \"T1\"\n",
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("team is for slack-oauth-app"),
            "{error}"
        );
        // Only signing in makes a sign-in.
        let error =
            definitions("[users.alice.secrets.slack]\nkind = \"slack-user\"\nfile = \"/s\"\n")
                .unwrap_err();
        assert!(
            error.to_string().contains("mondenkind user slack login"),
            "{error}"
        );
        // No set lends the app.
        let error = definitions(
            "[permission_sets.s]\nsecrets = [\"slack-login\"]\n\
             inject = [{ secret = \"slack-login\", domain = \"slack.com\", header = \"Authorization\" }]\n\
             [users.alice]\npermission_sets = [\"s\"]\n\
             [users.alice.secrets.slack-login]\nkind = \"slack-oauth-app\"\nfile = \"/s\"\n\
             client_id = \"1.2\"\nscopes = [\"search:read\"]\nredirect_uri = \"https://example.com/cb\"\n",
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("a slack-oauth-app is for people to sign in with"),
            "{error}"
        );
    }

    #[test]
    fn a_kubernetes_service_account_is_declared_without_a_file_and_never_handed_out() {
        let parsed = definitions(
            "[users.alice.secrets.kube]\nkind = \"kubernetes-service-account\"\nnamespace = \"agents\"\nservice_account = \"alice\"\n",
        )
        .unwrap();
        let spec = parsed
            .secret(
                &Principal::User(mondenkind_core::UserId::new("alice").unwrap()),
                &SecretName::new("kube").unwrap(),
            )
            .unwrap();
        assert_eq!(spec.source, SecretSource::Issued);
        assert_eq!(
            spec.kind,
            SecretKind::KubernetesServiceAccount(
                mondenkind_store::KubernetesServiceAccount::new("agents", "alice").unwrap()
            )
        );
        assert!(!spec.readable);
        for (fields, says) in [
            (
                "namespace = \"agents\"\nservice_account = \"alice\"\nfile = \"/t\"\n",
                "has no file",
            ),
            (
                "namespace = \"agents\"\n",
                "needs namespace and service_account",
            ),
            (
                "namespace = \"agents\"\nservice_account = \"alice\"\nreadable = true\n",
                "never handed out",
            ),
            (
                "namespace = \"agents\"\nservice_account = \"alice\"\nclient_id = \"x\"\n",
                "not kubernetes-service-account",
            ),
            (
                "namespace = \"Agents\"\nservice_account = \"alice\"\n",
                "is not a namespace's name",
            ),
        ] {
            let error = definitions(&format!(
                "[users.alice.secrets.kube]\nkind = \"kubernetes-service-account\"\n{fields}"
            ))
            .unwrap_err()
            .to_string();
            assert!(error.contains(says), "{fields}: {error}");
        }
        // The account's fields are for it alone, and every other kind still has its file.
        let error = definitions(
            "[users.alice.secrets.t]\nkind = \"github-token\"\nfile = \"/t\"\nnamespace = \"agents\"\n",
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("namespace and service_account are for kubernetes-service-account"),
            "{error}"
        );
        let error = definitions("[users.alice.secrets.t]\nkind = \"github-token\"\n")
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("file is missing: a secret of kind github-token"),
            "{error}"
        );
    }

    #[test]
    fn kubernetes_namespaces_belong_to_one_principal_each() {
        let parsed = definitions(
            "[users.alice]\nkubernetes_namespaces = [\"dev-env\", \"lab\"]\n\
             [groups.infra]\nkubernetes_namespaces = [\"infra-env\"]\n",
        )
        .unwrap();
        let alice = Principal::User(UserId::new("alice").unwrap());
        assert_eq!(
            parsed.kubernetes_namespaces,
            BTreeMap::from([
                ("dev-env".to_owned(), BTreeSet::from([alice.clone()])),
                ("lab".to_owned(), BTreeSet::from([alice])),
                (
                    "infra-env".to_owned(),
                    BTreeSet::from([Principal::Group(GroupId::new("infra").unwrap())])
                ),
            ])
        );
        let error = definitions("[users.alice]\nkubernetes_namespaces = [\"Dev\"]\n").unwrap_err();
        assert_eq!(
            error.to_string(),
            "user:alice: kubernetes namespace \"Dev\" is not a DNS label (1 to 63 of a-z, 0-9 and -, not at the ends)"
        );
        // One user and any groups may claim one namespace; its workloads name their owner.
        let shared = definitions(
            "[users.alice]\nkubernetes_namespaces = [\"dev-env\"]\n\
             [groups.infra]\nkubernetes_namespaces = [\"dev-env\"]\n",
        )
        .unwrap();
        assert_eq!(shared.kubernetes_namespaces["dev-env"].len(), 2);
        // Two users may not: nothing tells their workloads apart.
        let error = definitions(
            "[users.alice]\nkubernetes_namespaces = [\"dev-env\"]\n\
             [users.bob]\nkubernetes_namespaces = [\"dev-env\"]\n",
        )
        .unwrap_err();
        assert!(
            matches!(error, DefinitionsError::SharedNamespaceUsers { .. }),
            "{error}"
        );
    }

    #[test]
    fn users_contacts_and_bare_users_are_kept() {
        let defs = definitions(EXAMPLE).unwrap();
        assert_eq!(
            defs.contacts,
            BTreeMap::from([(
                UserId::new("alice").unwrap(),
                Contacts::from([("slack".to_owned(), "U0ALICE".to_owned())])
            )])
        );
        assert!(
            defs.attachments
                .contains_key(&Principal::User(UserId::new("bob").unwrap()))
        );

        let error = definitions("[users.alice]\nslack = \"U1\"\n[users.bob]\nslack = \"U1\"\n")
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "users alice and bob share the slack contact \"U1\""
        );
        let defs = definitions(
            "[users.alice]\ntailscale = \"alice@example.com\"\n[users.bob]\nslack = \"U1\"\n",
        )
        .unwrap();
        assert_eq!(
            defs.contacts[&UserId::new("alice").unwrap()],
            Contacts::from([("tailscale".to_owned(), "alice@example.com".to_owned())])
        );
        let error =
            definitions("[users.alice]\ntailscale = \"a@x\"\n[users.bob]\ntailscale = \"a@x\"\n")
                .unwrap_err();
        assert_eq!(
            error.to_string(),
            "users alice and bob share the tailscale contact \"a@x\""
        );
        let error = DefinitionsFile::parse("[groups.infra]\nslack = \"U1\"\n").unwrap_err();
        assert!(error.to_string().contains("slack"), "{error}");
    }

    #[test]
    fn a_group_names_the_slack_channel_its_requests_go_to() {
        // No group of the example names one.
        assert!(definitions(EXAMPLE).unwrap().group_contacts.is_empty());

        let text = |channel: &str| {
            format!(
                "[users.alice]\nslack = \"U0ALICE\"\n[groups.infra]\nmembers = [\"alice\"]\nslack_channel = \"{channel}\"\n"
            )
        };
        let infra = GroupId::new("infra").unwrap();
        let slack = |id: &str| Contacts::from([("slack".to_owned(), id.to_owned())]);
        let defs = definitions(&text("C0123ABCDE")).unwrap();
        assert_eq!(
            defs.group_contacts,
            BTreeMap::from([(infra.clone(), slack("C0123ABCDE"))])
        );
        // The place is the group's and no person's: alice is who she was, and she alone is
        // somebody.
        assert_eq!(
            defs.contacts,
            BTreeMap::from([(UserId::new("alice").unwrap(), slack("U0ALICE"))])
        );
        // An older private channel's id.
        assert_eq!(
            definitions(&text("G0123ABCDE")).unwrap().group_contacts[&infra],
            slack("G0123ABCDE")
        );

        // Two groups may name the same place, which two users may not; a group that names
        // none has none.
        let defs = definitions(
            "[groups.infra]\nslack_channel = \"C0OPS\"\n[groups.ops]\nslack_channel = \"C0OPS\"\n[groups.quiet]\n",
        )
        .unwrap();
        assert_eq!(
            defs.group_contacts,
            BTreeMap::from([
                (infra.clone(), slack("C0OPS")),
                (GroupId::new("ops").unwrap(), slack("C0OPS")),
            ])
        );

        // An id and nothing else: a name does not say which channel, a person's id or a
        // direct message's leads to one person, and what is written is taken as it is.
        for channel in [
            "#infra",
            "infra",
            "U0ALICE",
            "W0ALICE",
            "D0123ABCDE",
            "c0123abcde",
            "C0123ABCDE ",
            "",
        ] {
            let error = definitions(&text(channel)).unwrap_err();
            assert!(
                matches!(
                    error,
                    DefinitionsError::SlackChannel { ref group, channel: ref found }
                        if group == "infra" && found == channel
                ),
                "{channel:?}: {error}"
            );
        }
        assert_eq!(
            definitions(&text("#infra")).unwrap_err().to_string(),
            "group infra: slack_channel \"#infra\" is not a Slack channel id: C or G, then capital letters and digits, as in \"C0123ABCDE\"; a channel's name and a person's id are not taken"
        );

        // The key is a group's: a user's `slack` says who the user is, and nothing says
        // where a user's requests go but that.
        let error =
            DefinitionsFile::parse("[users.alice]\nslack_channel = \"C0123ABCDE\"\n").unwrap_err();
        assert!(error.to_string().contains("slack_channel"), "{error}");
    }

    #[test]
    fn users_are_known_on_matrix_by_their_ids_and_groups_name_rooms() {
        let defs = definitions(
            "[users.alice]\nmatrix = \"@alice:example.org\"\nslack = \"U0ALICE\"\n\
             [users.bob]\nmatrix = \"@bob:example.org\"\n\
             [groups.infra]\nmembers = [\"alice\", \"bob\"]\nmatrix_room = \"!abcdefg:example.org\"\n\
             [groups.ops]\nmatrix_room = \"!abcdefg:example.org\"\nslack_channel = \"C0OPS\"\n",
        )
        .unwrap();
        let contact = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(channel, id)| ((*channel).to_owned(), (*id).to_owned()))
                .collect::<Contacts>()
        };
        assert_eq!(
            defs.contacts,
            BTreeMap::from([
                (
                    UserId::new("alice").unwrap(),
                    contact(&[("matrix", "@alice:example.org"), ("slack", "U0ALICE")])
                ),
                (
                    UserId::new("bob").unwrap(),
                    contact(&[("matrix", "@bob:example.org")])
                ),
            ])
        );
        // Two groups may name the same room, and a group a room and a Slack channel both.
        assert_eq!(
            defs.group_contacts,
            BTreeMap::from([
                (
                    GroupId::new("infra").unwrap(),
                    contact(&[("matrix", "!abcdefg:example.org")])
                ),
                (
                    GroupId::new("ops").unwrap(),
                    contact(&[("matrix", "!abcdefg:example.org"), ("slack", "C0OPS")])
                ),
            ])
        );

        // Two users may not share an id.
        let error = definitions(
            "[users.alice]\nmatrix = \"@x:example.org\"\n[users.bob]\nmatrix = \"@x:example.org\"\n",
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "users alice and bob share the matrix contact \"@x:example.org\""
        );

        // A user id and nothing else.
        for id in [
            "alice",
            "alice:example.org",
            "!room:example.org",
            "@alice",
            "",
        ] {
            let error = definitions(&format!("[users.alice]\nmatrix = \"{id}\"\n")).unwrap_err();
            assert!(
                matches!(&error, DefinitionsError::MatrixUser { user, id: found } if user == "alice" && found == id),
                "{id:?}: {error}"
            );
        }
        assert_eq!(
            definitions("[users.alice]\nmatrix = \"alice\"\n")
                .unwrap_err()
                .to_string(),
            "user alice: matrix \"alice\" is not a Matrix user id, as in \"@alice:example.org\""
        );

        // A room's id and nothing else: an alias may be pointed at another room later.
        for room in ["#infra:example.org", "@alice:example.org", "infra", "!", ""] {
            let error =
                definitions(&format!("[groups.infra]\nmatrix_room = \"{room}\"\n")).unwrap_err();
            assert!(
                matches!(&error, DefinitionsError::MatrixRoom { group, room: found } if group == "infra" && found == room),
                "{room:?}: {error}"
            );
        }
        assert_eq!(
            definitions("[groups.infra]\nmatrix_room = \"#infra:example.org\"\n")
                .unwrap_err()
                .to_string(),
            "group infra: matrix_room \"#infra:example.org\" is not a Matrix room id: \"!\", then the room's own id, as in \"!abcdefg:example.org\"; an alias (#infra:example.org) is not taken"
        );

        // Each key is where it belongs.
        let error = DefinitionsFile::parse("[users.alice]\nmatrix_room = \"!a:example.org\"\n")
            .unwrap_err();
        assert!(error.to_string().contains("matrix_room"), "{error}");
        let error =
            DefinitionsFile::parse("[groups.infra]\nmatrix = \"@a:example.org\"\n").unwrap_err();
        assert!(error.to_string().contains("matrix"), "{error}");
    }

    #[test]
    fn secrets_are_declared_per_principal_and_asked_for_by_sets() {
        let defs = definitions(EXAMPLE).unwrap();
        let alice = Principal::User(UserId::new("alice").unwrap());
        let token = defs
            .secret(&alice, &SecretName::new("github-token").unwrap())
            .unwrap();
        assert_eq!(token.kind, SecretKind::GithubToken);
        assert_eq!(
            token.source,
            SecretSource::File("/run/secrets/alice-github".into())
        );
        assert_eq!(token.description, "PAT");
        let app = defs
            .secret(&alice, &SecretName::new("github-app").unwrap())
            .unwrap();
        let SecretKind::GithubApp(app_kind) = &app.kind else {
            panic!("github-app expected, got {:?}", app.kind);
        };
        assert_eq!(app_kind.app_id, 42);
        assert_eq!(app_kind.installations.len(), 2);
        assert_eq!(app_kind.installations[1].owner(), "acme");
        assert_eq!(app_kind.default.as_deref(), Some("nomeaning777"));
        let infra = Principal::Group(GroupId::new("infra").unwrap());
        assert!(
            defs.secret(&infra, &SecretName::new("aws-key").unwrap())
                .is_some()
        );

        let github = defs
            .permission_sets
            .iter()
            .find(|s| s.id.as_str() == "github")
            .unwrap();
        assert_eq!(github.secrets.len(), 2);
        assert_eq!(github.secrets[0].name.as_str(), "github-token");
        assert!(github.secrets[0].scope.is_empty());
        let targets: Vec<String> = github.secrets[0]
            .inject
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            targets,
            ["api.github.com Authorization", "github.com Authorization"]
        );
        assert_eq!(
            github.secrets[0].inject[1].format(),
            "Basic {basic:x-access-token}"
        );
        assert!(github.secrets[1].inject.is_empty());
        assert_eq!(github.secrets[1].name.as_str(), "github-app");
        assert_eq!(
            github.secrets[1]
                .scope
                .get("repositories")
                .map(String::as_str),
            Some("nomeaning777/*")
        );

        // Bound to alice through the requestable set, once approved.
        let policy = defs.policy().unwrap();
        let dev = policy.identify(ip("10.0.0.5")).unwrap();
        assert!(policy.secret_grants(dev, Timestamp::now()).next().is_none());
    }

    #[test]
    fn group_members_are_declared_users() {
        let defs = definitions(EXAMPLE).unwrap();
        let infra = GroupId::new("infra").unwrap();
        let members: Vec<&str> = defs.members[&infra].iter().map(|u| u.as_str()).collect();
        assert_eq!(members, ["alice", "bob"]);
        let policy = defs.policy().unwrap();
        assert_eq!(policy.members(&infra).count(), 2);

        let error = definitions("[groups.infra]\nmembers = [\"Bad Name\"]\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::Member { ref group, ref name, .. } if group == "infra" && name == "Bad Name"),
            "{error}"
        );
        let error = definitions("[groups.infra]\nmembers = [\"dave\"]\n").unwrap_err();
        assert!(
            matches!(
                error,
                DefinitionsError::Policy(mondenkind_core::PolicyError::UnknownMember { .. })
            ),
            "{error}"
        );
    }

    #[test]
    fn users_and_groups_name_the_groups_their_environments_draw_on() {
        // A shared server and its key, kept once in the group notes, and used by a person's
        // environments and by an agent's, which is a group of its own.
        let text = r#"
[mcp_servers.notes]
url = "https://notes.example.com/mcp"

[permission_sets.notes]
mcp = [{ server = "notes" }]
secrets = ["notes-key"]
inject = [{ secret = "notes-key", domain = "notes.example.com", header = "Authorization", format = "Bearer {value}" }]

[permission_sets.base]
domains = ["base.example.com"]

[users.alice]
additional_groups = ["notes", "notes"]

[users.bob]

[groups.notes]
permission_sets = ["notes"]
members = ["bob"]
additional_groups = ["base"]

[groups.notes.secrets.notes-key]
file = "/run/secrets/notes-key"

[groups.base]
permission_sets = ["base"]

[groups.agent-a]
members = ["alice"]
additional_groups = ["notes"]

[environments.dev]
owner = "user:alice"

[environments.agent]
owner = "group:agent-a"

[environments.other]
owner = "user:bob"
"#;
        let defs = definitions(text).unwrap();
        let named = |principal: &str| -> Vec<String> {
            defs.additional_groups[&principal.parse::<Principal>().unwrap()]
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(named("user:alice"), ["notes"]);
        assert_eq!(named("group:agent-a"), ["notes"]);
        assert_eq!(named("group:notes"), ["base"]);
        assert_eq!(defs.additional_groups.len(), 3);

        let policy = defs.policy().unwrap();
        let now = Timestamp::now();
        let notes = mondenkind_core::McpServerId::new("notes").unwrap();
        let alice = UserId::new("alice").unwrap();
        for id in ["dev", "agent"] {
            let environment = policy
                .environment(&EnvironmentId::new(id).unwrap())
                .unwrap();
            assert!(
                policy.mcp_servers(environment, now).contains_key(&notes),
                "{id}"
            );
            // The key is the group's, whoever uses the group.
            let secrets: Vec<String> = policy
                .secret_grants(environment, now)
                .filter_map(|grant| grant.permission.secret().map(|(s, _)| s.to_string()))
                .collect();
            assert_eq!(secrets, ["group:notes/notes-key"], "{id}");
            assert!(
                policy
                    .check_domain(&environment.id, &name("base.example.com"), now)
                    .is_allowed(),
                "{id}"
            );
            // bob keeps the key as a member of notes, and decides nothing here.
            assert_eq!(policy.approvers(environment), vec![&alice], "{id}");
        }
        let other = policy
            .environment(&EnvironmentId::new("other").unwrap())
            .unwrap();
        assert!(policy.mcp_servers(other, now).is_empty());
        assert!(policy.secret_grants(other, now).next().is_none());

        let error = definitions("[users.alice]\nadditional_groups = [\"Bad Name\"]\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::GroupId(ref n, _) if n == "Bad Name"),
            "{error}"
        );
        // Only groups are drawn on: what a user has stays theirs.
        for text in [
            "[users.alice]\nadditional_groups = [\"ghosts\"]\n",
            "[users.alice]\nadditional_groups = [\"bob\"]\n[users.bob]\n",
            "[groups.infra]\nadditional_groups = [\"alice\"]\n[users.alice]\n",
        ] {
            let error = definitions(text).unwrap_err();
            assert!(
                matches!(
                    error,
                    DefinitionsError::Policy(
                        mondenkind_core::PolicyError::UnknownAdditionalGroup { .. }
                    )
                ),
                "{text}: {error}"
            );
        }
        let error = definitions(
            "[groups.a]\nadditional_groups = [\"b\"]\n[groups.b]\nadditional_groups = [\"a\"]\n",
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "group a: its additional groups lead back to itself (a -> b -> a)"
        );
    }

    #[test]
    fn mcp_servers_are_declared_and_named_by_sets() {
        let defs = definitions(EXAMPLE).unwrap();
        let context7 = mondenkind_core::McpServerId::new("context7").unwrap();
        assert_eq!(
            defs.mcp_servers[&context7].url,
            "https://mcp.context7.com/mcp"
        );
        let docs = defs
            .permission_sets
            .iter()
            .find(|s| s.id.as_str() == "docs")
            .unwrap();
        assert_eq!(
            docs.permissions[0].to_string(),
            "mcp context7 get-library-docs"
        );

        let error =
            definitions("[permission_sets.a]\nmcp = [{ server = \"ghost\" }]\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::UnknownMcpServer(ref e) if e.server.as_str() == "ghost"),
            "{error}"
        );
        let error = definitions("[mcp_servers.x]\nurl = \"ftp://x\"\n").unwrap_err();
        assert!(matches!(error, DefinitionsError::McpUrl { .. }), "{error}");
        let error = definitions("[mcp_servers.\"Bad\"]\nurl = \"https://x\"\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::McpServerId(..)),
            "{error}"
        );
        let error = definitions(
            "[mcp_servers.x]\nurl = \"https://x\"\n[permission_sets.a]\nmcp = [{ server = \"x\", tools = [\"no good\"] }]\n",
        )
        .unwrap_err();
        assert!(matches!(error, DefinitionsError::Mcp { .. }), "{error}");
    }

    #[test]
    fn http_rules_are_limited_accesses() {
        let defs = definitions(EXAMPLE).unwrap();
        let github = defs
            .permission_sets
            .iter()
            .find(|s| s.id.as_str() == "github")
            .unwrap();
        let texts: Vec<String> = github.permissions.iter().map(ToString::to_string).collect();
        assert_eq!(
            texts,
            vec![
                "domain github.com",
                "http api.github.com GET,HEAD /repos/nomeaning777/**,/user",
            ]
        );
        let error = definitions(
            "[permission_sets.a]\nhttp = [{ domain = \"x.com\", paths = [\"nope\"] }]\n",
        )
        .unwrap_err();
        assert!(
            matches!(error, DefinitionsError::Http { ref set, ref domain, .. } if set == "a" && domain == "x.com"),
            "{error}"
        );
        let error =
            definitions("[permission_sets.a]\nhttp = [{ methods = [\"GET\"] }]\n").unwrap_err();
        assert!(matches!(error, DefinitionsError::Toml(_)), "{error}");
    }

    #[test]
    fn injections_must_name_a_secret_of_the_set_and_be_well_formed() {
        let error = definitions(
            "[permission_sets.a]\nsecrets = [\"t\"]\ninject = [{ secret = \"u\", domain = \"x.com\", header = \"X\" }]\n",
        )
        .unwrap_err();
        assert!(
            matches!(error, DefinitionsError::InjectSecret { ref set, ref secret } if set == "a" && secret == "u"),
            "{error}"
        );
        let error = definitions(
            "[permission_sets.a]\nsecrets = [\"t\"]\ninject = [{ secret = \"t\", domain = \"x.com\", header = \"X\", format = \"Bearer\" }]\n",
        )
        .unwrap_err();
        assert!(
            matches!(error, DefinitionsError::Inject { ref set, ref secret, ref domain, .. } if set == "a" && secret == "t" && domain == "x.com"),
            "{error}"
        );
        assert!(
            error.to_string().contains("exactly one placeholder"),
            "{error}"
        );
        let error = definitions(
            "[permission_sets.a]\nsecrets = [\"t\"]\ninject = [{ secret = \"t\", domain = \"x.com\" }]\n",
        )
        .unwrap_err();
        assert!(matches!(error, DefinitionsError::Toml(_)), "{error}");
    }

    #[test]
    fn github_app_definitions_and_scopes_are_checked() {
        let app = |extra: &str| {
            definitions(&format!(
                "[users.alice.secrets.app]\nkind = \"github-app\"\nfile = \"/k.pem\"\n{extra}"
            ))
        };
        let error = app("").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::SecretFields { ref detail, .. } if detail.contains("app_id")),
            "{error}"
        );
        let error = app("app_id = 1\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::SecretKind { ref source, .. } if source.to_string().contains("at least one installation")),
            "{error}"
        );
        let error =
            app("app_id = 1\ninstallations = [{ id = 2, repositories = [\"a/x\", \"b/y\"] }]\n")
                .unwrap_err();
        assert!(error.to_string().contains("share one account"), "{error}");
        let error =
            definitions("[users.alice.secrets.k]\nfile = \"/x\"\napp_id = 1\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::SecretFields { ref detail, .. } if detail.contains("github-app")),
            "{error}"
        );

        // A set narrowing the secret beyond its definition is refused for the principal.
        let text = "[users.alice.secrets.app]\nkind = \"github-app\"\nfile = \"/k.pem\"\napp_id = 1\n\
                    installations = [{ id = 2, repositories = [\"a/*\"], permissions = { contents = \"read\" } }]\n\
                    [permission_sets.s]\nsecrets = [{ name = \"app\", scope = { repositories = \"b/x\" } }]\n\
                    [users.alice]\npermission_sets = [\"s\"]\n";
        let error = definitions(text).unwrap_err();
        assert!(
            matches!(error, DefinitionsError::Scope(ref problem) if problem.secret.as_str() == "app"),
            "{error}"
        );
        assert!(
            error.to_string().contains("outside the installations"),
            "{error}"
        );
        let ok = definitions(&text.replace("b/x", "a/x")).unwrap();
        assert_eq!(
            ok.permission_sets[0].secrets[0].scope["repositories"],
            "a/x"
        );
        // Plain kinds take no scope at all.
        let error = definitions(
            "[users.alice.secrets.t]\nfile = \"/t\"\n[permission_sets.s]\nsecrets = [{ name = \"t\", scope = { x = \"y\" } }]\n[users.alice]\npermission_sets = [\"s\"]\n",
        )
        .unwrap_err();
        assert!(error.to_string().contains("takes no scope"), "{error}");
    }

    #[test]
    fn secret_definitions_are_validated() {
        let error = definitions("[users.alice.secrets.\"Bad Name\"]\nfile = \"/x\"\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::SecretName { ref owner, ref name, .. } if owner == "user:alice" && name == "Bad Name"),
            "{error}"
        );
        let error =
            definitions("[users.alice.secrets.k]\nkind = \"aws\"\nfile = \"/x\"\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::SecretKind { .. }),
            "{error}"
        );
        assert!(error.to_string().contains("known kinds"), "{error}");
        let error = definitions("[permission_sets.k]\nenv = { 1BAD = \"x\" }\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::EnvName { ref name, .. } if name == "1BAD"),
            "{error}"
        );
        let error = definitions("[users.alice.secrets.k]\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::SecretFields { ref detail, .. } if detail.starts_with("file is missing")),
            "{error}"
        );
        let supplied =
            definitions("[users.alice.secrets.k]\nkind = \"github-token\"\nsupplied = true\n")
                .unwrap();
        let alice = Principal::User(UserId::new("alice").unwrap());
        assert_eq!(
            supplied
                .secret(&alice, &SecretName::new("k").unwrap())
                .unwrap()
                .source,
            SecretSource::Supplied
        );
        for (secret, problem) in [
            ("supplied = true\nfile = \"/x\"", "both given"),
            (
                "kind = \"google-oauth-client\"\nclient_id = \"1-a.apps.googleusercontent.com\"\nsupplied = true",
                "supplied is for",
            ),
        ] {
            let error = definitions(&format!("[users.alice.secrets.k]\n{secret}\n")).unwrap_err();
            assert!(
                matches!(error, DefinitionsError::SecretFields { ref detail, .. } if detail.contains(problem)),
                "{error}"
            );
        }
        let error = definitions("[permission_sets.a]\nsecrets = [\"Bad\"]\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::SecretParameter { ref set, ref name, .. } if set == "a" && name == "Bad"),
            "{error}"
        );
        // A set asking a principal for a secret it does not declare is fine: owners store
        // their own secrets, later.
        definitions(
            "[permission_sets.a]\nsecrets = [\"k\"]\n[users.alice]\npermission_sets = [\"a\"]\n",
        )
        .unwrap();
    }

    #[test]
    fn a_temporary_secret_s_name_is_neither_declared_nor_named_by_a_set() {
        for principal in ["users.alice", "groups.infra"] {
            let error = definitions(&format!(
                "[{principal}.secrets.temporary-pulumi]\nfile = \"/x\"\n"
            ))
            .unwrap_err();
            assert!(
                matches!(error, DefinitionsError::TemporarySecretName { ref name, .. } if name == "temporary-pulumi"),
                "{error}"
            );
            assert!(
                error.to_string().contains("a temporary secret's"),
                "{error}"
            );
        }
        let error = definitions(
            "[permission_sets.a]\nsecrets = [\"temporary-pulumi\"]\n[users.alice]\npermission_sets = [\"a\"]\n",
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                DefinitionsError::Policy(mondenkind_core::PolicyError::TemporarySecretInSet { .. })
            ),
            "{error}"
        );
        // Nor where nobody holds the set.
        assert!(definitions("[permission_sets.a]\nsecrets = [\"temporary-x\"]\n").is_err());
        // A name that only has the word in it is any other name.
        definitions("[users.alice.secrets.my-temporary-token]\nfile = \"/x\"\n").unwrap();
    }

    #[test]
    fn set_metadata_and_requestable_sets_are_kept() {
        let policy = policy(EXAMPLE).unwrap();
        let nodejs = policy
            .permission_set(&PermissionSetId::new("nodejs").unwrap())
            .unwrap();
        assert_eq!(nodejs.description, "npm registry");
        assert_eq!(nodejs.max_request_duration, None);
        let prod = policy
            .permission_set(&PermissionSetId::new("prod").unwrap())
            .unwrap();
        assert_eq!(
            prod.max_request_duration,
            Some(SignedDuration::from_mins(90))
        );

        // Requestable, not granted.
        assert!(allowed(&policy, "10.0.0.5", "api.prod.example.com").is_none());
        let dev = policy.identify(ip("10.0.0.5")).unwrap();
        let requestable: Vec<_> = policy
            .requestable_sets(dev)
            .map(|s| s.id.as_str())
            .collect();
        assert_eq!(requestable, vec!["prod", "github"]);
    }

    #[test]
    fn durations_accept_days_and_reject_calendar_units_and_non_positive_values() {
        let set = |d: &str| format!("[permission_sets.a]\nmax_request_duration = \"{d}\"\n");
        let max = |d: &str| {
            policy(&set(d))
                .unwrap()
                .permission_set(&PermissionSetId::new("a").unwrap())
                .unwrap()
                .max_request_duration
        };
        assert_eq!(max("7d"), Some(SignedDuration::from_hours(7 * 24)));
        assert_eq!(max("2w"), Some(SignedDuration::from_hours(14 * 24)));
        assert_eq!(max("30m"), Some(SignedDuration::from_mins(30)));
        for bad in ["1mo", "1y", "0s", "-1h", "8766001h"] {
            let error = policy(&set(bad)).unwrap_err();
            assert!(
                matches!(error, DefinitionsError::Duration { .. }),
                "{bad}: {error}"
            );
        }
        // Neither a span nor the word: said so, by name.
        assert!(matches!(
            policy(&set("soon")).unwrap_err(),
            DefinitionsError::Limit { .. }
        ));
    }

    #[test]
    fn an_empty_file_is_an_empty_policy() {
        let policy = policy("").unwrap();
        assert!(policy.identify(ip("10.0.0.5")).is_none());
    }

    #[test]
    fn unknown_keys_are_rejected() {
        for text in [
            "[permission_sets.a]\ndomain = []",
            "[users.alice]\npermission_set = []",
            "[permission_sets.a]\nmax_duration = \"1h\"",
            "[environments.dev]\nowner = \"user:alice\"\naddress = []",
            "[other]\n",
            "[dns]\nupstream = []",
        ] {
            assert!(
                matches!(policy(text), Err(DefinitionsError::Toml(_))),
                "{text}"
            );
        }
    }

    #[test]
    fn invalid_identifiers_name_their_location() {
        let error = policy("[permission_sets.\"Bad Name\"]\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::PermissionSetId(ref n, _) if n == "Bad Name"),
            "{error}"
        );

        let error = policy("[users.Alice]\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::UserId(ref n, _) if n == "Alice"),
            "{error}"
        );

        let error = policy("[groups.\"\"]\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::GroupId(ref n, _) if n.is_empty()),
            "{error}"
        );

        let error = policy("[environments.dev_1]\nowner = \"user:alice\"\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::EnvironmentId(ref n, _) if n == "dev_1"),
            "{error}"
        );

        let error =
            policy("[environments.dev]\nowner = \"user:alice\"\nadditional_groups = [\"X\"]\n")
                .unwrap_err();
        assert!(
            matches!(error, DefinitionsError::GroupId(ref n, _) if n == "X"),
            "{error}"
        );
    }

    #[test]
    fn invalid_domains_name_the_set_and_entry() {
        let error =
            policy("[permission_sets.a]\ndomains = [\"ok.com\", \"bad domain\"]\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::Domain { ref set, ref entry, .. } if set == "a" && entry == "bad domain"),
            "{error}"
        );

        let error = policy("[permission_sets.a]\ndomains = [\"*.\"]\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::Domain { ref entry, .. } if entry == "*."),
            "{error}"
        );

        let error = policy("[permission_sets.a]\ndomains = [\"regex:(\"]\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::Domain { ref entry, source: DomainMatcherError::Regex(_), .. } if entry == "regex:("),
            "{error}"
        );
    }

    #[test]
    fn owners_must_be_a_user_or_group() {
        for owner in ["alice", "user:", "user:Alice", "team:infra", "group"] {
            let error = policy(&format!("[environments.dev]\nowner = \"{owner}\"\n")).unwrap_err();
            assert!(
                matches!(error, DefinitionsError::Owner { owner: ref o, .. } if o == owner),
                "{owner}: {error}"
            );
        }
    }

    #[test]
    fn policy_validation_errors_are_passed_through() {
        let error = policy("[users.alice]\npermission_sets = [\"missing\"]\n").unwrap_err();
        assert!(matches!(error, DefinitionsError::Policy(_)), "{error}");

        let error = policy(
            "[users.alice]\n\
             [environments.a]\nowner = \"user:alice\"\naddresses = [\"10.0.0.0/24\"]\n\
             [environments.b]\nowner = \"user:alice\"\naddresses = [\"10.0.0.1/32\"]\n",
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                DefinitionsError::Policy(mondenkind_core::PolicyError::OverlappingAddresses { .. })
            ),
            "{error}"
        );

        let error = policy("[environments.dev]\nowner = \"user:nobody\"\n").unwrap_err();
        assert!(
            matches!(
                error,
                DefinitionsError::Policy(mondenkind_core::PolicyError::UnknownPrincipal { .. })
            ),
            "{error}"
        );
    }

    #[test]
    fn invalid_addresses_are_toml_errors() {
        let error =
            policy("[environments.dev]\nowner = \"user:alice\"\naddresses = [\"10.0.0.300/32\"]\n")
                .unwrap_err();
        assert!(matches!(error, DefinitionsError::Toml(_)), "{error}");
    }

    #[test]
    fn environments_get_tailnet_nodes_by_hostname() {
        let parsed = definitions(
            "[users.alice]\n\
             [environments.dev]\nowner = \"user:alice\"\ntailnet = { hostname = \"dev-1\" }\n\
             [environments.other]\nowner = \"user:alice\"\n",
        )
        .unwrap();
        assert_eq!(
            parsed.nodes,
            BTreeMap::from([(
                EnvironmentId::new("dev").unwrap(),
                NodeSpec {
                    hostname: "dev-1".into(),
                    forwards: vec![],
                    tags: BTreeSet::new(),
                }
            )])
        );

        // Tags of its own, in lower case as Tailscale reads them, once each and in no
        // particular order.
        let tagged = definitions(
            "[users.alice]\n[environments.dev]\nowner = \"user:alice\"\n\
             tailnet = { hostname = \"dev\", tags = [\"tag:team-a\", \"tag:DB-Reader\", \"tag:Team-A\"] }\n",
        )
        .unwrap();
        assert_eq!(
            tagged.nodes[&EnvironmentId::new("dev").unwrap()].tags,
            BTreeSet::from(["tag:db-reader".to_owned(), "tag:team-a".to_owned()])
        );
        for (bad, reason) in [
            ("team-a", "begins with tag:"),
            ("tag:", "empty"),
            ("tag:1st", "begin with a letter"),
            ("tag:team_a", "letters, digits and dashes"),
        ] {
            let error = definitions(&format!(
                "[users.alice]\n[environments.dev]\nowner = \"user:alice\"\n\
                 tailnet = {{ hostname = \"dev\", tags = [\"{bad}\"] }}\n"
            ))
            .unwrap_err();
            assert!(
                matches!(&error, DefinitionsError::Tag { environment, tag, .. } if environment == "dev" && tag == bad),
                "{bad:?}: {error}"
            );
            assert!(error.to_string().contains(reason), "{bad:?}: {error}");
        }

        let long = "x".repeat(64);
        for bad in [
            "",
            "Dev",
            "-dev",
            "dev-",
            "dev.example",
            "dev_1",
            long.as_str(),
        ] {
            let error = definitions(&format!(
                "[users.alice]\n[environments.dev]\nowner = \"user:alice\"\ntailnet = {{ hostname = \"{bad}\" }}\n"
            ))
            .unwrap_err();
            assert!(
                matches!(&error, DefinitionsError::Hostname { environment, hostname } if environment == "dev" && hostname == bad),
                "{bad:?}: {error}"
            );
        }

        let error = definitions(
            "[users.alice]\n\
             [environments.a]\nowner = \"user:alice\"\ntailnet = { hostname = \"same\" }\n\
             [environments.b]\nowner = \"user:alice\"\ntailnet = { hostname = \"same\" }\n",
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "environments a and b share the tailnet hostname \"same\""
        );

        let error = definitions(
            "[users.alice]\n[environments.dev]\nowner = \"user:alice\"\ntailnet = { host = \"dev\" }\n",
        )
        .unwrap_err();
        assert!(matches!(error, DefinitionsError::Toml(_)), "{error}");
    }

    #[test]
    fn forwards_lead_into_the_environment_only() {
        let with = |forward: &str| {
            definitions(&format!(
                "[users.alice]\n[environments.dev]\nowner = \"user:alice\"\n\
                 addresses = [\"10.0.0.0/24\"]\n\
                 tailnet = {{ hostname = \"dev\", forward = [{forward}] }}\n"
            ))
        };
        let parsed =
            with("{ port = 22, to = \"10.0.0.5:22\" }, { port = 3000, to = \"10.0.0.6:8080\" }")
                .unwrap();
        assert_eq!(
            parsed.nodes[&EnvironmentId::new("dev").unwrap()].forwards,
            vec![
                Forward {
                    port: 22,
                    to: "10.0.0.5:22".parse().unwrap()
                },
                Forward {
                    port: 3000,
                    to: "10.0.0.6:8080".parse().unwrap()
                },
            ]
        );

        let error = with("{ port = 22, to = \"127.0.0.1:19090\" }").unwrap_err();
        assert_eq!(
            error.to_string(),
            "environment dev: forward 22 -> 127.0.0.1:19090: the address is outside the \
             environment's addresses"
        );
        let error =
            with("{ port = 22, to = \"10.0.0.5:22\" }, { port = 22, to = \"10.0.0.5:2222\" }")
                .unwrap_err();
        assert!(
            matches!(error, DefinitionsError::DuplicateForward { port: 22, .. }),
            "{error}"
        );
        for bad in [
            "{ port = 0, to = \"10.0.0.5:22\" }",
            "{ port = 22, to = \"10.0.0.5:0\" }",
        ] {
            let error = with(bad).unwrap_err();
            assert!(
                matches!(error, DefinitionsError::ForwardPort { .. }),
                "{error}"
            );
        }
        let error = with("{ port = 22 }").unwrap_err();
        assert!(matches!(error, DefinitionsError::Toml(_)), "{error}");
    }

    #[test]
    fn environments_rules_say_whose_environments_and_maybe_which() {
        let with = |rules: &str| {
            definitions(&format!(
                "[groups.research]\n[users.alice]\n[permission_sets.ask]\nenvironments = [{rules}]\n"
            ))
        };
        let parsed = with(
            "{ owner = \"group:research\", ports = [9900] }, \
             { owner = \"user:alice\", environment = \"notes\", ports = [8080, \"9000-9010\"] }",
        )
        .unwrap();
        let shown: Vec<String> = parsed.permission_sets[0]
            .permissions
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            shown,
            [
                "environment group:research/*:9900",
                "environment user:alice/notes:8080,9000-9010"
            ]
        );

        // The owner is always said, and is someone the definitions declare.
        let error = with("{ environment = \"notes\", ports = [9900] }").unwrap_err();
        assert!(matches!(error, DefinitionsError::Toml(_)), "{error}");
        let error = with("{ owner = \"research\", ports = [9900] }").unwrap_err();
        assert_eq!(
            error.to_string(),
            "permission set ask: environments: owner \"research\": a principal is written \"user:<name>\" or \"group:<name>\""
        );
        let error = with("{ owner = \"group:reserach\", ports = [9900] }").unwrap_err();
        assert_eq!(
            error.to_string(),
            "permission set ask: group:reserach, whose environments it reaches, is not a declared user or group"
        );
        let error = with("{ owner = \"group:research\", environment = \"Notes\", ports = [9900] }")
            .unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("permission set ask: environments: environment \"Notes\": "),
            "{error}"
        );
        let error = with("{ owner = \"group:research\", ports = [] }").unwrap_err();
        assert_eq!(
            error.to_string(),
            "permission set ask: environments: ports: no ports"
        );
        let error = with("{ owner = \"group:research\", ports = [0] }").unwrap_err();
        assert_eq!(
            error.to_string(),
            "permission set ask: environments: ports: port 0 cannot be granted"
        );
        let error =
            with("{ owner = \"group:research\", ports = [9900], domain = \"x\" }").unwrap_err();
        assert!(matches!(error, DefinitionsError::Toml(_)), "{error}");

        // An included set's rules come along like any permission.
        let parsed = definitions(
            "[groups.research]\n\
             [permission_sets.ask]\nenvironments = [{ owner = \"group:research\", ports = [9900] }]\n\
             [permission_sets.agent]\nincludes = [\"ask\"]\ndomains = [\"example.com\"]\n",
        )
        .unwrap();
        let agent = set(&parsed, "agent");
        assert!(
            agent
                .permissions
                .iter()
                .any(|p| p.to_string() == "environment group:research/*:9900"),
            "{:?}",
            agent.permissions
        );
    }

    #[test]
    fn an_environment_opens_ports_that_lead_into_it() {
        let with = |serve: &str| {
            definitions(&format!(
                "[users.alice]\n[environments.dev]\nowner = \"user:alice\"\n\
                 addresses = [\"10.0.0.0/24\"]\nserve = [{serve}]\n"
            ))
        };
        let parsed =
            with("{ port = 9900, to = \"10.0.0.5:9900\" }, { port = 80, to = \"10.0.0.6:8080\" }")
                .unwrap();
        assert_eq!(
            parsed.environments[0]
                .serve
                .iter()
                .map(|(port, to)| format!("{port} -> {to}"))
                .collect::<Vec<_>>(),
            ["80 -> 10.0.0.6:8080", "9900 -> 10.0.0.5:9900"]
        );

        // Nowhere but into the environment: not ProxyBox's own loopback, where the admin
        // API listens, nor anything else ProxyBox could connect to.
        let error = with("{ port = 9900, to = \"127.0.0.1:9090\" }").unwrap_err();
        assert_eq!(
            error.to_string(),
            "environment dev: serve 9900 -> 127.0.0.1:9090: the address is outside the environment's addresses"
        );
        let error = with("{ port = 9900, to = \"10.0.1.5:9900\" }").unwrap_err();
        assert!(
            matches!(
                error,
                DefinitionsError::Policy(mondenkind_core::PolicyError::ServeTarget { .. })
            ),
            "{error}"
        );
        let error = with(
            "{ port = 9900, to = \"10.0.0.5:9900\" }, { port = 9900, to = \"10.0.0.5:9901\" }",
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "environment dev: port 9900 is served twice"
        );
        for bad in [
            "{ port = 0, to = \"10.0.0.5:9900\" }",
            "{ port = 9900, to = \"10.0.0.5:0\" }",
        ] {
            let error = with(bad).unwrap_err();
            assert!(
                matches!(
                    error,
                    DefinitionsError::Policy(mondenkind_core::PolicyError::ServePort { .. })
                ),
                "{error}"
            );
        }
        let error = with("{ port = 9900 }").unwrap_err();
        assert!(matches!(error, DefinitionsError::Toml(_)), "{error}");
    }

    #[test]
    fn environments_reach_one_another_as_the_definitions_say() {
        use mondenkind_core::{EnvironmentDecision, EnvironmentDenied};

        // Who reaches: every environment of group hermes (the set is the group's), and of
        // alice's only `writer` (the set is chosen for it). What is reached: every
        // environment of group research, or the one called `researcher`.
        let policy = policy(
            r#"
[permission_sets.ask-research]
environments = [{ owner = "group:research", ports = [9900] }]

[permission_sets.ask-researcher]
environments = [{ owner = "group:research", environment = "researcher", ports = [9900] }]

[groups.hermes]
permission_sets = ["ask-research"]

[groups.research]

[users.alice]
selectable_permission_sets = ["ask-researcher"]

[environments.hermes-1]
owner = "group:hermes"
addresses = ["10.0.0.1/32"]

[environments.hermes-2]
owner = "group:hermes"
addresses = ["10.0.0.2/32"]

[environments.writer]
owner = "user:alice"
addresses = ["10.0.0.3/32"]
permission_sets = ["ask-researcher"]

[environments.notes]
owner = "user:alice"
addresses = ["10.0.0.4/32"]

[environments.researcher]
owner = "group:research"
addresses = ["10.0.0.11/32"]
serve = [{ port = 9900, to = "10.0.0.11:9900" }]

[environments.librarian]
owner = "group:research"
addresses = ["10.0.0.12/32"]
serve = [{ port = 9900, to = "10.0.0.12:9900" }]
"#,
        )
        .unwrap();
        let now = jiff::Timestamp::now();
        let reach = |from: &str, to: &str| {
            policy.environment_decision(
                &EnvironmentId::new(from).unwrap(),
                &EnvironmentId::new(to).unwrap(),
                9900,
                now,
            )
        };
        for from in ["hermes-1", "hermes-2"] {
            for (to, address) in [
                ("researcher", "10.0.0.11:9900"),
                ("librarian", "10.0.0.12:9900"),
            ] {
                assert!(
                    matches!(
                        reach(from, to),
                        EnvironmentDecision::Allow { to, .. } if to == address.parse().unwrap()
                    ),
                    "{from} -> {to}"
                );
            }
        }
        assert!(reach("writer", "researcher").is_allowed());
        assert_eq!(
            reach("writer", "librarian"),
            EnvironmentDecision::Deny(EnvironmentDenied::NoMatchingGrant)
        );
        assert_eq!(
            reach("notes", "researcher"),
            EnvironmentDecision::Deny(EnvironmentDenied::NoMatchingGrant)
        );
        assert_eq!(
            reach("researcher", "hermes-1"),
            EnvironmentDecision::Deny(EnvironmentDenied::NoMatchingGrant)
        );
    }
}
