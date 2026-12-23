//! What became of an environment's attempts, for the agent inside it: what ProxyBox refused,
//! what was allowed but failed on the way, and what went through, by host. The decision
//! points report each attempt; the log keeps the same attempts as one entry with a count, a
//! bounded number of entries per environment, for a day. It lives in memory: a restart
//! forgets it, and ProxyBox's own log remains the record.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Mutex;

use jiff::{SignedDuration, Timestamp};
use mondenkind_core::{
    DomainName, EgressName, EnvironmentId, GcpRole, IsolatedEnvironment, JwtAudience, McpServerId,
    Permission, PermissionSetId, Policy, RequestId, RequestState, RequestedItem, SecretRef,
};
use mondenkind_warpgate::Username;

/// How an attempt ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Outcome {
    /// The policy said no.
    Refused,
    /// The policy said yes, but it did not work: the name does not exist, the host did not
    /// answer, a token could not be minted.
    Failed,
    /// It went through.
    Allowed,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Refused => "refused",
            Outcome::Failed => "failed",
            Outcome::Allowed => "allowed",
        }
    }
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What was attempted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum What {
    /// A name looked up at ProxyBox's DNS.
    Dns,
    /// A `CONNECT` tunnel, or a raw TCP connection by address, to a host and port.
    Connect,
    /// A request to an intercepted host, or plain HTTP through the proxy.
    Http,
    /// A relayed MCP server, or a tool on one.
    Mcp,
    /// A secret: reading it, or having it injected.
    Secret,
    /// A token for GCP's workload identity federation, in a role.
    Gcp,
    /// A token ProxyBox signs for a program inside, for an audience.
    Jwt,
    /// A login over SSH that ProxyBox was asked to sign with the key it holds for the
    /// environment's own user at the Warpgate bastion. A login with a secret's key is
    /// that secret's use, and a [`What::Secret`].
    Ssh,
    /// A connection to an intercepted host switched to another protocol (WebSocket,
    /// SPDY/3.1) after a request, and relayed from then on unseen.
    Upgrade,
}

impl What {
    pub fn as_str(self) -> &'static str {
        match self {
            What::Dns => "dns",
            What::Connect => "connect",
            What::Http => "http",
            What::Mcp => "mcp",
            What::Secret => "secret",
            What::Gcp => "gcp",
            What::Jwt => "jwt",
            What::Ssh => "ssh",
            What::Upgrade => "upgrade",
        }
    }
}

impl std::fmt::Display for What {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What an attempt was about, as the policy would judge it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Subject {
    /// A host, with the port when the attempt had one (a DNS lookup has none).
    Host { name: DomainName, port: Option<u16> },
    /// A literal address: covered by a `tcp` grant for that address, and by nothing that
    /// grants names.
    Address { address: IpAddr, port: Option<u16> },
    /// Another environment, under the name it was asked for by, with the port when the
    /// attempt had one. Not a host: nothing that grants a host reaches it, and it is not
    /// asked for by itself.
    Environment {
        environment: EnvironmentId,
        name: DomainName,
        port: Option<u16>,
    },
    /// A relayed MCP server, and a tool of it when the attempt named one.
    Mcp {
        server: McpServerId,
        tool: Option<String>,
    },
    /// A secret.
    Secret(SecretRef),
    /// A role towards GCP.
    Gcp(GcpRole),
    /// An audience ProxyBox signs tokens for.
    Jwt(JwtAudience),
    /// The environment's own user at the Warpgate bastion, whose logins there ProxyBox
    /// signs with the key it holds for it. Named as that key is where keys are listed:
    /// `warpgate:mk.user.alice.dev`.
    Warpgate(Username),
    /// An egress, a way out to the internet through a Tailscale exit node, which a
    /// connection was to go out through: the environment's own, or the one it asked for.
    /// The host it was for is the event's example.
    Egress(EgressName),
    /// A Cloud SQL instance, connected to through its connectors at an address the Admin
    /// API gave for it.
    CloudSql(mondenkind_core::CloudSqlInstance),
}

impl Subject {
    pub fn host(name: DomainName, port: Option<u16>) -> Self {
        Self::Host { name, port }
    }

    pub fn address(address: IpAddr, port: Option<u16>) -> Self {
        Self::Address { address, port }
    }

    pub fn environment(environment: EnvironmentId, name: DomainName, port: Option<u16>) -> Self {
        Self::Environment {
            environment,
            name,
            port,
        }
    }

    pub fn mcp(server: McpServerId, tool: Option<&str>) -> Self {
        Self::Mcp {
            server,
            tool: tool.map(str::to_owned),
        }
    }

    /// Ports that HTTP(S) grants speak for; any other port is raw TCP.
    fn is_http_port(port: Option<u16>) -> bool {
        port.is_none_or(|port| port == 80 || port == 443)
    }
}

impl std::fmt::Display for Subject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Subject::Host { name, port: None }
            | Subject::Environment {
                name, port: None, ..
            } => {
                write!(f, "{name}")
            }
            Subject::Host {
                name,
                port: Some(port),
            }
            | Subject::Environment {
                name,
                port: Some(port),
                ..
            } => write!(f, "{name}:{port}"),
            Subject::Address {
                address,
                port: None,
            } => write!(f, "{address}"),
            Subject::Address {
                address,
                port: Some(port),
            } => write!(f, "{}", std::net::SocketAddr::new(*address, *port)),
            Subject::Mcp { server, tool: None } => write!(f, "{server}"),
            Subject::Mcp {
                server,
                tool: Some(tool),
            } => write!(f, "{server}:{tool}"),
            Subject::Secret(secret) => write!(f, "{secret}"),
            Subject::Gcp(role) => write!(f, "{role}"),
            Subject::Jwt(audience) => write!(f, "{audience}"),
            Subject::Warpgate(user) => write!(f, "warpgate:{user}"),
            Subject::Egress(egress) => write!(f, "egress:{egress}"),
            Subject::CloudSql(instance) => write!(f, "cloudsql:{instance}"),
        }
    }
}

/// One attempt, as a decision point reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub outcome: Outcome,
    pub what: What,
    pub subject: Subject,
    /// Why, in a few plain words, for a refusal or a failure; empty when allowed. Never a
    /// raw error: those name ProxyBox's insides and belong in its own log.
    pub reason: String,
    /// A detail of this attempt, such as the method and path of a request, kept as the last
    /// example of the entry it joins. Not kept for allowed attempts: those are counted only.
    pub example: Option<String>,
    /// What to do about it, when asking for a permission is not the answer: connect by
    /// name, check the name, tell the owner. The decision point knows; the reader shows it.
    pub advice: Option<String>,
}

impl Event {
    pub fn refused(what: What, subject: Subject, reason: impl Into<String>) -> Self {
        Self::new(Outcome::Refused, what, subject, reason)
    }

    pub fn failed(what: What, subject: Subject, reason: impl Into<String>) -> Self {
        Self::new(Outcome::Failed, what, subject, reason)
    }

    pub fn allowed(what: What, subject: Subject) -> Self {
        Self::new(Outcome::Allowed, what, subject, "")
    }

    fn new(outcome: Outcome, what: What, subject: Subject, reason: impl Into<String>) -> Self {
        Self {
            outcome,
            what,
            subject,
            reason: reason.into(),
            example: None,
            advice: None,
        }
    }

    pub fn example(mut self, example: impl Into<String>) -> Self {
        self.example = Some(example.into());
        self
    }

    pub fn advice(mut self, advice: impl Into<String>) -> Self {
        self.advice = Some(advice.into());
        self
    }
}

/// An entry of the log: the same attempts, counted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub outcome: Outcome,
    pub what: What,
    pub subject: Subject,
    /// The subject as the agent would name it: `api.example.com:443`, `db.example.net:5432`,
    /// `context7:resolve-library`, `user:alice/token`.
    pub target: String,
    pub reason: String,
    pub count: u64,
    pub first: Timestamp,
    pub last: Timestamp,
    /// The latest example reported, if any.
    pub example: Option<String>,
    /// The latest advice reported, if any.
    pub advice: Option<String>,
}

/// How long an entry is kept after its last attempt.
pub const RETENTION: SignedDuration = SignedDuration::from_hours(24);
/// How many refused and failed entries an environment keeps, together.
pub const TROUBLE_CAP: usize = 200;
/// How many allowed entries (hosts, mostly) an environment keeps; a budget of their own, so
/// that a wildcard's many hosts never push a refusal out.
pub const ALLOWED_CAP: usize = 100;

/// The logs of all environments.
pub struct EnvLog {
    logs: Mutex<HashMap<EnvironmentId, Log>>,
    retention: SignedDuration,
    trouble_cap: usize,
    allowed_cap: usize,
    /// Where every attempt is counted too, per hour, to outlast this log (`docs/audit.md`).
    audit: std::sync::OnceLock<std::sync::Arc<crate::audit::Audit>>,
}

impl Default for EnvLog {
    fn default() -> Self {
        Self::with_limits(RETENTION, TROUBLE_CAP, ALLOWED_CAP)
    }
}

/// Attempts are the same entry when all of this is the same.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Key {
    outcome: Outcome,
    what: What,
    subject: Subject,
    reason: String,
}

struct Counted {
    count: u64,
    first: Timestamp,
    last: Timestamp,
    example: Option<String>,
    advice: Option<String>,
}

#[derive(Default)]
struct Log {
    entries: HashMap<Key, Counted>,
}

impl EnvLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// A log with limits of its own, for tests.
    pub fn with_limits(retention: SignedDuration, trouble_cap: usize, allowed_cap: usize) -> Self {
        Self {
            logs: Mutex::new(HashMap::new()),
            retention,
            trouble_cap,
            allowed_cap,
            audit: std::sync::OnceLock::new(),
        }
    }

    /// Records an attempt of `environment`, now.
    pub fn record(&self, environment: &EnvironmentId, event: Event) {
        self.record_at(environment, event, Timestamp::now());
    }

    /// Counts every attempt on the audit trail too, from now on: `access.allowed`,
    /// `access.refused`, `access.failed`, per environment, subject, kind and reason and hour.
    /// An allowed secret read or token is left to the trail's own kinds of them.
    pub fn count_on(&self, audit: std::sync::Arc<crate::audit::Audit>) {
        let _ = self.audit.set(audit);
    }

    pub fn record_at(&self, environment: &EnvironmentId, event: Event, now: Timestamp) {
        if let Some(audit) = self.audit.get() {
            // A login that was signed is the trail's `ssh.signed`, as a secret's is.
            let counted_elsewhere = event.outcome == Outcome::Allowed
                && matches!(event.what, What::Secret | What::Gcp | What::Jwt | What::Ssh);
            if !counted_elsewhere {
                audit.count(
                    &format!("access.{}", event.outcome.as_str()),
                    environment,
                    &event.subject.to_string(),
                    serde_json::json!({ "what": event.what.as_str(), "reason": event.reason }),
                    now,
                );
            }
        }
        let mut logs = self.lock();
        let log = logs.entry(environment.clone()).or_default();
        log.forget_older_than(now - self.retention);
        let key = Key {
            outcome: event.outcome,
            what: event.what,
            subject: event.subject,
            reason: event.reason,
        };
        let example = match event.outcome {
            Outcome::Allowed => None,
            _ => event.example,
        };
        if let Some(counted) = log.entries.get_mut(&key) {
            counted.count += 1;
            counted.last = now;
            if example.is_some() {
                counted.example = example;
            }
            if event.advice.is_some() {
                counted.advice = event.advice;
            }
            return;
        }
        let cap = match event.outcome {
            Outcome::Allowed => self.allowed_cap,
            _ => self.trouble_cap,
        };
        log.make_room(event.outcome, cap);
        log.entries.insert(
            key,
            Counted {
                count: 1,
                first: now,
                last: now,
                example,
                advice: event.advice,
            },
        );
    }

    /// The entries of `environment` whose last attempt is at or after `since` (all of them
    /// when `None`), the latest first.
    pub fn entries(&self, environment: &EnvironmentId, since: Option<Timestamp>) -> Vec<Entry> {
        self.entries_at(environment, since, Timestamp::now())
    }

    pub fn entries_at(
        &self,
        environment: &EnvironmentId,
        since: Option<Timestamp>,
        now: Timestamp,
    ) -> Vec<Entry> {
        let mut logs = self.lock();
        let Some(log) = logs.get_mut(environment) else {
            return Vec::new();
        };
        log.forget_older_than(now - self.retention);
        let mut entries: Vec<Entry> = log
            .entries
            .iter()
            .filter(|(_, counted)| since.is_none_or(|since| counted.last >= since))
            .map(|(key, counted)| Entry {
                outcome: key.outcome,
                what: key.what,
                subject: key.subject.clone(),
                target: key.subject.to_string(),
                reason: key.reason.clone(),
                count: counted.count,
                first: counted.first,
                last: counted.last,
                example: counted.example.clone(),
                advice: counted.advice.clone(),
            })
            .collect();
        // Latest first; ties in a fixed order, so that a listing is stable.
        entries.sort_by(|a, b| {
            b.last
                .cmp(&a.last)
                .then_with(|| a.outcome.cmp(&b.outcome))
                .then_with(|| a.what.cmp(&b.what))
                .then_with(|| a.target.cmp(&b.target))
                .then_with(|| a.reason.cmp(&b.reason))
        });
        entries
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<EnvironmentId, Log>> {
        self.logs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Log {
    fn forget_older_than(&mut self, cutoff: Timestamp) {
        self.entries.retain(|_, counted| counted.last >= cutoff);
    }

    /// Drops the entry of `outcome`'s budget that was last seen longest ago, until a new one
    /// fits under `cap`. Refused and failed share a budget; allowed has its own.
    fn make_room(&mut self, outcome: Outcome, cap: usize) {
        let same_budget =
            |key: &Key| (key.outcome == Outcome::Allowed) == (outcome == Outcome::Allowed);
        loop {
            let held = self.entries.keys().filter(|key| same_budget(key)).count();
            if held < cap {
                return;
            }
            let Some(oldest) = self
                .entries
                .iter()
                .filter(|(key, _)| same_budget(key))
                .min_by_key(|(_, counted)| counted.last)
                .map(|(key, _)| key.clone())
            else {
                return;
            };
            self.entries.remove(&oldest);
        }
    }
}

/// What an entry means now, judged against the policy as it stands when the log is read:
/// a refusal of ten minutes ago may be granted by now, or already asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Now {
    /// Allowed as things stand: worth trying again.
    Granted,
    /// A request that would cover it awaits a decision; do not ask again.
    Pending(RequestId),
    /// Requestable sets that would cover it, by name.
    Requestable(Vec<PermissionSetId>),
    /// No requestable set covers it; `mondenkind request` arguments that ask for it itself.
    Ask(String),
    /// Not a matter of permission; what to do instead.
    Advice(String),
    /// Nothing to say: it was allowed.
    Nothing,
}

/// What the agent should make of `entry` at `now`.
pub fn judge(
    policy: &Policy,
    environment: &IsolatedEnvironment,
    entry: &Entry,
    now: Timestamp,
) -> Now {
    match entry.outcome {
        Outcome::Allowed => return Now::Nothing,
        Outcome::Failed => {
            return Now::Advice(entry.advice.clone().unwrap_or_else(|| {
                "allowed, but it did not work; not a matter of permission: try again later, or tell the user".to_owned()
            }));
        }
        Outcome::Refused => {}
    }
    if let Some(advice) = &entry.advice {
        return Now::Advice(advice.clone());
    }
    if granted_now(policy, environment, entry, now) {
        return Now::Granted;
    }
    let request = refused_request(entry);
    // What was refused as HTTP is a request to a host. A role at the bastion lets none
    // through: it reaches the bastion to log in, over raw TCP, be the host the same.
    let over_http = entry.what == What::Http;
    let covers = |permission: &Permission| {
        !(over_http && permission.warpgate().is_some())
            && covers(policy, permission, &entry.subject, request)
    };
    let item_covers = |item: &RequestedItem| match item {
        RequestedItem::Set(id) => policy.permission_set(id).is_some_and(|set| {
            set.permissions.iter().any(covers) || ssh_covers(set, &entry.subject)
        }),
        RequestedItem::Permission(permission) => covers(permission),
        // What it would grant once its value is given.
        RequestedItem::TemporarySecret { secret, inject, .. } => covers(&Permission::Secret {
            secret: mondenkind_core::SecretRef::new(environment.owner.clone(), secret.clone()),
            scope: Default::default(),
            inject: inject.clone(),
            ssh: Vec::new(),
        }),
    };
    if let Some(request) = policy
        .requests_of(environment)
        .filter(|request| request.state == RequestState::Pending)
        .find(|request| request.items.iter().any(item_covers))
    {
        return Now::Pending(request.id.clone());
    }
    let sets: BTreeSet<PermissionSetId> = policy
        .requestable_sets(environment)
        .filter(|set| set.permissions.iter().any(covers) || ssh_covers(set, &entry.subject))
        .map(|set| set.id.clone())
        .collect();
    if !sets.is_empty() {
        return Now::Requestable(sets.into_iter().collect());
    }
    match &entry.subject {
        // The bastion is reached by holding a role there, and sets alone give roles: its
        // name or the port it takes logins on, asked for by itself, would lead to no login.
        // A request over HTTP to its host is one to a host like any other.
        Subject::Host { name, port } if !over_http && is_the_bastion(policy, name, *port) => Now::Advice(
            "this is the bastion: an environment that holds a role there reaches it, to log in; no permission set you may ask for gives a role, and a role is not asked for by itself; tell the user".to_owned(),
        ),
        // Reading is the easier thing to approve, so it is what a lookup or a read asks
        // for; the host whole only once a request that changes something was refused.
        Subject::Host { name, port } if Subject::is_http_port(*port) => match request {
            Some((method, _)) if !is_read(method) => Now::Ask(format!("--domain {name}")),
            _ => Now::Ask(format!("--read {name}")),
        },
        Subject::Host { name, port } => Now::Ask(format!(
            "--tcp {name}:{}",
            port.expect("a port that is not an HTTP port is some port")
        )),
        // Granted by the definitions alone, so that there is nothing to ask for when no set
        // that may be asked for grants it.
        Subject::Address {
            address: IpAddr::V4(address),
            port: Some(_),
        } if mondenkind_core::on_a_private_network(*address) => Now::Advice(
            "an address on a private network is granted by the definitions alone, through a permission set, and is not asked for by itself; no set you may ask for grants this one on this port: tell the user, whose administrator may grant it".to_owned(),
        ),
        Subject::Address {
            address: IpAddr::V4(address),
            port: Some(port),
        } => Now::Ask(format!("--tcp {address}:{port}")),
        Subject::Address { .. } => Now::Advice(
            "connect by name; only an IPv4 address is ever granted, with a port: a public one, or one on a private network that the definitions grant".to_owned(),
        ),
        // Reached through sets alone, so that there is nothing to ask for when no set that
        // may be asked for reaches it.
        Subject::Environment { port, .. } => Now::Advice(format!(
            "no permission set you may ask for reaches this environment{}, and other environments are not asked for by themselves; tell the user",
            if port.is_some() { " on this port" } else { "" }
        )),
        Subject::Mcp { server, tool: None } => Now::Ask(format!("--mcp {server}")),
        Subject::Mcp {
            server,
            tool: Some(tool),
        } => Now::Ask(format!("--mcp {server}:{tool}")),
        Subject::Gcp(role) => Now::Ask(format!("--gcp {role}")),
        Subject::Jwt(audience) => Now::Ask(format!("--jwt {audience}")),
        Subject::Secret(secret) if secret.owner == environment.owner => {
            Now::Ask(format!("--secret {}", secret.name))
        }
        Subject::Secret(secret) => Now::Ask(format!("--secret {secret}")),
        // A login that was not signed is no matter of permission, and whoever reports one
        // says what to do about it. This is for one that came without.
        Subject::Warpgate(_) => Now::Advice(
            "ProxyBox signs this environment's own logins at the bastion, and nothing else; `mondenkind ssh warpgate` says how to log in there, and whether it can be done now".to_owned(),
        ),
        // Sets alone give an egress.
        Subject::Egress(egress) => Now::Advice(format!(
            "no permission set you may ask for gives egress {egress}, and an egress is not asked for by itself; tell the user"
        )),
        Subject::CloudSql(instance) => Now::Ask(format!("--cloudsql {instance}")),
    }
}

/// Whether an attempt at `name` was one at the bastion, where the policy was told it is: a
/// lookup of its name, or a connection to the port it takes logins on. Another port of the
/// same host is a host's like any other.
fn is_the_bastion(policy: &Policy, name: &DomainName, port: Option<u16>) -> bool {
    policy.bastion().is_some_and(|bastion| match port {
        Some(port) => bastion.is_at(name, port),
        None => bastion.is_called(name),
    })
}

/// The method and path of the request `entry` last refused, when it is about one.
fn refused_request(entry: &Entry) -> Option<(&str, &str)> {
    if entry.what != What::Http {
        return None;
    }
    entry.example.as_deref()?.split_once(' ')
}

/// Whether `method` only reads: what `mondenkind request --read` asks for.
fn is_read(method: &str) -> bool {
    mondenkind_api::READ_METHODS
        .iter()
        .any(|read| read.eq_ignore_ascii_case(method))
}

/// Whether the policy allows what `entry` is about, as things stand.
fn granted_now(
    policy: &Policy,
    environment: &IsolatedEnvironment,
    entry: &Entry,
    now: Timestamp,
) -> bool {
    match &entry.subject {
        Subject::Host { name, port } => {
            let mut grants = policy.effective_grants(environment, now);
            match entry.what {
                // A request refused by a grant's limits goes once a grant's limits let it
                // through. One refused before any request was read had no grant for the
                // host at all, so any grant for the host is worth trying again: saying
                // otherwise would have a granted `--read` asked for over and over.
                What::Http => grants.any(|grant| {
                    grant
                        .permission
                        .http()
                        .is_some_and(|access| match refused_request(entry) {
                            Some((method, path)) => access.covers_request(name, method, path),
                            None => access.covers_host(name),
                        })
                }),
                // What a permission reaches is asked of the policy: a role at the bastion
                // reaches it where the policy was told it is.
                _ if Subject::is_http_port(*port) => grants.any(|grant| {
                    policy.covers_domain(&grant.permission, name)
                        && port.is_none_or(|port| {
                            grant.permission.http().is_some()
                                || policy.allows_tcp(&grant.permission, name, port)
                        })
                }),
                _ => grants.any(|grant| {
                    policy.allows_tcp(&grant.permission, name, port.expect("a raw TCP port"))
                }),
            }
        }
        Subject::Address {
            address: IpAddr::V4(address),
            port: Some(port),
        } => policy
            .tcp_address_decision(&environment.id, *address, *port, now)
            .is_allowed(),
        Subject::Address { .. } => false,
        Subject::Environment {
            environment: other,
            port,
            ..
        } => match port {
            Some(port) => policy
                .environment_decision(&environment.id, other, *port, now)
                .is_allowed(),
            None => policy
                .environment_covered(&environment.id, other, now)
                .is_ok(),
        },
        Subject::Mcp { server, tool } => match tool {
            Some(tool) => policy
                .check_tool(&environment.id, server, tool, now)
                .is_allowed(),
            None => policy.mcp_servers(environment, now).contains_key(server),
        },
        Subject::Gcp(role) => policy
            .check_gcp_role(&environment.id, role, now)
            .is_allowed(),
        Subject::Jwt(audience) => policy.jwt_audiences(environment, now).contains(audience),
        Subject::Secret(secret) => policy
            .secret_grants(environment, now)
            .any(|grant| grant.permission.secret().is_some_and(|(s, _)| s == secret)),
        // What kept a login from being signed is not what the policy gives: the login
        // was not the user's own, or not to the bastion, or the key was none to log in
        // with then, which the policy does not know.
        Subject::Warpgate(_) => false,
        Subject::Egress(egress) => policy
            .check_egress(&environment.id, egress, now)
            .is_allowed(),
        Subject::CloudSql(instance) => policy
            .cloudsql_decision(&environment.id, instance, now)
            .is_allowed(),
    }
}

/// Whether `target` is the server at `name`, on `port` when the attempt had one.
fn at(target: &mondenkind_core::SshTarget, name: &DomainName, port: Option<u16>) -> bool {
    match port {
        Some(port) => target.is_at(name, port),
        None => target.host() == name,
    }
}

/// Whether `set`, if held, would let an SSH key of its secrets log in where `subject` is.
fn ssh_covers(set: &mondenkind_core::PermissionSet, subject: &Subject) -> bool {
    let Subject::Host { name, port } = subject else {
        return false;
    };
    set.secrets
        .iter()
        .flat_map(|parameter| &parameter.ssh)
        .any(|target| at(target, name, *port))
}

/// Whether `permission`, if granted, would cover what `subject` is about: for a refused
/// `request` (its method and path), whether it would let that request through.
fn covers(
    policy: &Policy,
    permission: &Permission,
    subject: &Subject,
    request: Option<(&str, &str)>,
) -> bool {
    match subject {
        Subject::Host { name, port } => match permission {
            Permission::Http(access) => {
                Subject::is_http_port(*port)
                    && match request {
                        Some((method, path)) => access.covers_request(name, method, path),
                        None => access.covers_host(name),
                    }
            }
            Permission::Tcp(access) => match port {
                Some(port) => access.allows(name, *port),
                None => access.covers_host(name),
            },
            Permission::GcpHost(domain) => Subject::is_http_port(*port) && domain.matches(name),
            Permission::Secret { ssh, .. } => ssh.iter().any(|target| at(target, name, *port)),
            Permission::Mcp(_) | Permission::Gcp(_) | Permission::Jwt(_) => false,
            // An environment is not a host: its name is not decided as one, and an
            // instance is reached at its address.
            Permission::Environment(_) | Permission::CloudSql(_) => false,
            // A role names no host by itself: it reaches the bastion, where the policy was
            // told that is. Its name for a lookup, and the port it takes logins on.
            Permission::Warpgate(_) => match port {
                Some(port) => policy.allows_tcp(permission, name, *port),
                None => policy.covers_domain(permission, name),
            },
            // A way out reaches no host.
            Permission::Egress(_) => false,
        },
        Subject::Address {
            address: IpAddr::V4(address),
            port: Some(port),
        } => permission
            .tcp()
            .is_some_and(|access| access.allows_address(*address, *port)),
        Subject::Address { .. } => false,
        Subject::Environment {
            environment: other,
            port,
            ..
        } => permission.environment().is_some_and(|access| {
            let reaches = match policy.environment(other) {
                Some(other) => access.covers(other),
                // Not there now: an access that names it is the one to hold when it is back.
                None => access.names(other),
            };
            reaches && port.is_none_or(|port| access.ports.contains(port))
        }),
        Subject::Mcp { server, tool } => permission.mcp().is_some_and(|access| {
            access.server == *server && tool.as_deref().is_none_or(|tool| access.tools.allows(tool))
        }),
        Subject::Gcp(role) => permission.gcp() == Some(role),
        Subject::Jwt(audience) => permission
            .jwt()
            .is_some_and(|access| access.audience == *audience),
        Subject::Secret(secret) => permission
            .secret()
            .is_some_and(|(granted, _)| granted == secret),
        // No permission, held besides, would have had the login signed: where ProxyBox is
        // asked to sign with that key, the environment has its user at the bastion already.
        Subject::Warpgate(_) => false,
        Subject::Egress(egress) => permission.egress() == Some(egress),
        Subject::CloudSql(instance) => permission.cloudsql() == Some(instance),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(name: &str) -> EnvironmentId {
        EnvironmentId::new(name).unwrap()
    }

    fn at(seconds: i64) -> Timestamp {
        Timestamp::from_second(1_700_000_000 + seconds).unwrap()
    }

    fn targets(entries: &[Entry]) -> Vec<&str> {
        entries.iter().map(|e| e.target.as_str()).collect()
    }

    fn host(name: &str, port: Option<u16>) -> Subject {
        Subject::host(DomainName::parse(name).unwrap(), port)
    }

    #[test]
    fn attempts_are_counted_on_the_audit_trail_without_their_examples() {
        let store = std::sync::Arc::new(mondenkind_store::Store::open_in_memory().unwrap());
        let audit = std::sync::Arc::new(crate::audit::Audit::new(store.clone()));
        let log = EnvLog::new();
        let dev = env("dev");
        // Before it is connected, nothing reaches the trail.
        log.record_at(
            &dev,
            Event::allowed(What::Http, host("early.example", None)),
            at(0),
        );
        log.count_on(audit.clone());
        for _ in 0..3 {
            log.record_at(
                &dev,
                Event::allowed(What::Http, host("api.example.org", None))
                    .example("GET /private/path?token=x"),
                at(10),
            );
        }
        log.record_at(
            &dev,
            Event::refused(
                What::Connect,
                host("db.example.org", Some(5432)),
                "not granted",
            ),
            at(20),
        );
        // An allowed secret read is the trail's own `secret.read`; a refusal of one is here.
        let secret: mondenkind_core::SecretRef = "user:alice/token".parse().unwrap();
        log.record_at(
            &dev,
            Event::allowed(What::Secret, Subject::Secret(secret.clone())),
            at(30),
        );
        log.record_at(
            &dev,
            Event::refused(What::Secret, Subject::Secret(secret), "not granted"),
            at(31),
        );
        audit.flush().unwrap();
        let trail = store.audit_since(at(-60), None).unwrap();
        let seen: Vec<(String, String, u64, String)> = trail
            .iter()
            .map(|e| {
                (
                    e.kind.clone(),
                    e.subject.clone().unwrap(),
                    e.count,
                    e.detail["what"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                (
                    "access.allowed".into(),
                    "api.example.org".into(),
                    3,
                    "http".into()
                ),
                (
                    "access.refused".into(),
                    "db.example.org:5432".into(),
                    1,
                    "connect".into()
                ),
                (
                    "access.refused".into(),
                    "user:alice/token".into(),
                    1,
                    "secret".into()
                ),
            ]
        );
        assert_eq!(trail[1].detail["reason"], "not granted");
        assert!(
            !format!("{trail:?}").contains("/private/path"),
            "no example on the trail"
        );
    }

    #[test]
    fn the_same_attempt_is_one_entry_counted_with_the_latest_example() {
        let log = EnvLog::new();
        let dev = env("dev");
        log.record_at(
            &dev,
            Event::refused(
                What::Http,
                host("api.example.com", Some(443)),
                "not granted",
            )
            .example("GET /a"),
            at(0),
        );
        log.record_at(
            &dev,
            Event::refused(
                What::Http,
                host("api.example.com", Some(443)),
                "not granted",
            )
            .example("POST /b"),
            at(5),
        );
        log.record_at(
            &dev,
            Event::refused(
                What::Http,
                host("api.example.com", Some(443)),
                "not granted",
            ),
            at(9),
        );

        let entries = log.entries_at(&dev, None, at(10));
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert_eq!(entry.count, 3);
        assert_eq!((entry.first, entry.last), (at(0), at(9)));
        assert_eq!(entry.example.as_deref(), Some("POST /b"));
        assert_eq!(entry.reason, "not granted");
    }

    #[test]
    fn a_different_outcome_or_reason_is_another_entry() {
        let log = EnvLog::new();
        let dev = env("dev");
        log.record_at(
            &dev,
            Event::refused(
                What::Connect,
                host("db.example.net", Some(5432)),
                "not granted",
            ),
            at(0),
        );
        log.record_at(
            &dev,
            Event::refused(
                What::Connect,
                host("db.example.net", Some(5432)),
                "port is not granted",
            ),
            at(1),
        );
        log.record_at(
            &dev,
            Event::failed(
                What::Connect,
                host("db.example.net", Some(5432)),
                "could not connect",
            ),
            at(2),
        );
        log.record_at(
            &dev,
            Event::allowed(What::Connect, host("db.example.net", Some(5432))),
            at(3),
        );

        let entries = log.entries_at(&dev, None, at(10));
        assert_eq!(entries.len(), 4);
        assert_eq!(
            entries
                .iter()
                .map(|e| (e.outcome, e.reason.as_str()))
                .collect::<Vec<_>>(),
            vec![
                (Outcome::Allowed, ""),
                (Outcome::Failed, "could not connect"),
                (Outcome::Refused, "port is not granted"),
                (Outcome::Refused, "not granted"),
            ]
        );
    }

    #[test]
    fn entries_come_latest_first_and_since_narrows_them() {
        let log = EnvLog::new();
        let dev = env("dev");
        log.record_at(
            &dev,
            Event::refused(What::Dns, host("old.example.com", None), "not granted"),
            at(0),
        );
        log.record_at(
            &dev,
            Event::refused(What::Dns, host("mid.example.com", None), "not granted"),
            at(50),
        );
        log.record_at(
            &dev,
            Event::refused(What::Dns, host("new.example.com", None), "not granted"),
            at(100),
        );
        // An old entry seen again is recent again.
        log.record_at(
            &dev,
            Event::refused(What::Dns, host("old.example.com", None), "not granted"),
            at(120),
        );

        let all = log.entries_at(&dev, None, at(130));
        assert_eq!(
            targets(&all),
            ["old.example.com", "new.example.com", "mid.example.com"]
        );
        let recent = log.entries_at(&dev, Some(at(100)), at(130));
        assert_eq!(targets(&recent), ["old.example.com", "new.example.com"]);
    }

    #[test]
    fn refused_and_failed_share_a_budget_and_allowed_has_its_own() {
        let log = EnvLog::with_limits(RETENTION, 2, 1);
        let dev = env("dev");
        log.record_at(
            &dev,
            Event::refused(What::Dns, host("a.example.com", None), "not granted"),
            at(0),
        );
        log.record_at(
            &dev,
            Event::failed(
                What::Dns,
                host("b.example.com", None),
                "name does not exist",
            ),
            at(1),
        );
        log.record_at(
            &dev,
            Event::allowed(What::Connect, host("ok1.example.com", Some(443))),
            at(2),
        );
        // Over the trouble budget: the one seen longest ago goes.
        log.record_at(
            &dev,
            Event::refused(What::Dns, host("c.example.com", None), "not granted"),
            at(3),
        );
        // Over the allowed budget: its own oldest goes, the troubles stay.
        log.record_at(
            &dev,
            Event::allowed(What::Connect, host("ok2.example.com", Some(443))),
            at(4),
        );

        let entries = log.entries_at(&dev, None, at(10));
        assert_eq!(
            targets(&entries),
            ["ok2.example.com:443", "c.example.com", "b.example.com"]
        );
    }

    #[test]
    fn entries_are_forgotten_after_the_retention() {
        let retention = SignedDuration::from_secs(60);
        let log = EnvLog::with_limits(retention, TROUBLE_CAP, ALLOWED_CAP);
        let dev = env("dev");
        log.record_at(
            &dev,
            Event::refused(What::Dns, host("a.example.com", None), "not granted"),
            at(0),
        );
        log.record_at(
            &dev,
            Event::refused(What::Dns, host("b.example.com", None), "not granted"),
            at(30),
        );

        assert_eq!(
            targets(&log.entries_at(&dev, None, at(59))),
            ["b.example.com", "a.example.com"]
        );
        assert_eq!(
            targets(&log.entries_at(&dev, None, at(61))),
            ["b.example.com"]
        );
        assert!(log.entries_at(&dev, None, at(91)).is_empty());
    }

    mod judged {
        use std::collections::{BTreeMap, BTreeSet};

        use mondenkind_core::{
            Attachment, DomainMatcher, HttpAccess, McpAccess, PermissionRequest, PermissionSet,
            Principal, RequestId, SecretName, TcpAccess, UserId,
        };

        use super::*;

        fn set(name: &str, permissions: Vec<Permission>) -> PermissionSet {
            PermissionSet::new(PermissionSetId::new(name).unwrap(), permissions)
        }

        fn ids(names: &[&str]) -> Vec<PermissionSetId> {
            names
                .iter()
                .map(|n| PermissionSetId::new(*n).unwrap())
                .collect()
        }

        /// dev (alice's) holds `github` (api.github.com, GET only) and may ask for `nodejs`
        /// (*.npmjs.org), `db` (db.example.net:5432) and `tools` (context7); alice declares
        /// the secret `token`, which the set `ci` grants. A request for `nodejs` is pending.
        fn policy() -> (Policy, IsolatedEnvironment) {
            let alice = Principal::User(UserId::new("alice").unwrap());
            let dev = IsolatedEnvironment::new(env("dev"), alice.clone());
            let token = SecretRef::new(alice.clone(), SecretName::new("token").unwrap());
            let sets = vec![
                set(
                    "github",
                    vec![Permission::Http(
                        HttpAccess::from_parts("api.github.com", Some(&["GET".to_owned()]), None)
                            .unwrap(),
                    )],
                ),
                set(
                    "nodejs",
                    vec![Permission::domain(DomainMatcher::Suffix(
                        DomainName::parse("npmjs.org").unwrap(),
                    ))],
                ),
                set(
                    "db",
                    vec![Permission::Tcp(
                        TcpAccess::from_parts("db.example.net", &["5432".to_owned()]).unwrap(),
                    )],
                ),
                set(
                    "tools",
                    vec![Permission::Mcp(
                        McpAccess::from_parts("context7", None).unwrap(),
                    )],
                ),
                set(
                    "ci",
                    vec![Permission::Secret {
                        secret: token.clone(),
                        scope: Default::default(),
                        inject: vec![],
                        ssh: Vec::new(),
                    }],
                ),
            ];
            let attachments = BTreeMap::from([(
                alice.clone(),
                Attachment {
                    granted: ids(&["github"]),
                    requestable: ids(&["nodejs", "db", "tools", "ci"]),
                    selectable: Vec::new(),
                },
            )]);
            let secrets = BTreeMap::from([(alice, BTreeSet::from([token.name.clone()]))]);
            let mut policy =
                Policy::with_secrets(sets, attachments, vec![dev.clone()], secrets).unwrap();
            policy
                .restore_request(
                    PermissionRequest::new(
                        RequestId::new("req-1").unwrap(),
                        env("dev"),
                        vec![RequestedItem::Set(PermissionSetId::new("nodejs").unwrap())],
                        "npm install",
                        None,
                        at(0),
                    )
                    .unwrap(),
                )
                .unwrap();
            (policy, dev)
        }

        fn judged(event: Event) -> Now {
            let (policy, dev) = policy();
            let log = EnvLog::new();
            log.record_at(&dev.id, event, at(0));
            let entries = log.entries_at(&dev.id, None, at(1));
            judge(&policy, &dev, &entries[0], at(1))
        }

        #[test]
        fn an_address_is_asked_for_by_itself_or_through_the_set_that_grants_it() {
            let tcp = |host: &str| {
                Permission::Tcp(TcpAccess::from_parts(host, &["1337".to_owned()]).unwrap())
            };
            let alice = Principal::User(UserId::new("alice").unwrap());
            let dev = IsolatedEnvironment::new(env("dev"), alice.clone());
            let mut policy = Policy::new(
                vec![
                    set("held", vec![tcp("93.184.216.1")]),
                    set("ctf", vec![tcp("93.184.216.2")]),
                    // Grants names, whichever: nothing to ask for to reach an address.
                    set("names", vec![tcp("regex:.*")]),
                ],
                BTreeMap::from([(
                    alice,
                    Attachment {
                        granted: ids(&["held"]),
                        requestable: ids(&["ctf", "names"]),
                        selectable: Vec::new(),
                    },
                )]),
                vec![dev.clone()],
            )
            .unwrap();
            policy
                .restore_request(
                    PermissionRequest::new(
                        RequestId::new("req-1").unwrap(),
                        env("dev"),
                        vec![RequestedItem::Permission(tcp("93.184.216.3"))],
                        "pwn 100",
                        None,
                        at(0),
                    )
                    .unwrap(),
                )
                .unwrap();
            let judged = |address: &str, port| {
                let log = EnvLog::new();
                log.record_at(
                    &dev.id,
                    Event::refused(
                        What::Connect,
                        Subject::address(address.parse().unwrap(), port),
                        "connected by address, which is not granted",
                    ),
                    at(0),
                );
                judge(
                    &policy,
                    &dev,
                    &log.entries_at(&dev.id, None, at(1))[0],
                    at(1),
                )
            };
            assert_eq!(judged("93.184.216.1", Some(1337)), Now::Granted);
            assert_eq!(
                judged("93.184.216.1", Some(1338)),
                Now::Ask("--tcp 93.184.216.1:1338".to_owned())
            );
            assert_eq!(
                judged("93.184.216.2", Some(1337)),
                Now::Requestable(ids(&["ctf"]))
            );
            assert_eq!(
                judged("93.184.216.3", Some(1337)),
                Now::Pending(RequestId::new("req-1").unwrap())
            );
            assert_eq!(
                judged("93.184.216.4", Some(80)),
                Now::Ask("--tcp 93.184.216.4:80".to_owned())
            );
            assert!(matches!(
                judged("2606:4700::1111", Some(1337)),
                Now::Advice(_)
            ));
        }

        /// An address on a private network is granted by the definitions alone: through a
        /// set that grants it, held or asked for, and never by itself. Where no set the
        /// environment may ask for grants it, there is nothing to ask for, and the user is
        /// the one to tell, who may have the administrator grant it.
        #[test]
        fn an_address_on_a_private_network_is_asked_for_through_a_set_or_not_at_all() {
            let tcp = |host: &str| {
                Permission::Tcp(TcpAccess::from_parts(host, &["8888".to_owned()]).unwrap())
            };
            let alice = Principal::User(UserId::new("alice").unwrap());
            let dev = IsolatedEnvironment::new(env("dev"), alice.clone());
            let mut policy = Policy::new(
                vec![
                    set("tool", vec![tcp("192.168.10.5")]),
                    set("lab", vec![tcp("10.1.2.3")]),
                ],
                BTreeMap::from([(
                    alice,
                    Attachment {
                        granted: ids(&["tool"]),
                        requestable: ids(&["lab"]),
                        selectable: Vec::new(),
                    },
                )]),
                vec![dev.clone()],
            )
            .unwrap();
            // Asked for by itself, as an older ProxyBox took it, and approved: nothing.
            policy
                .restore_request(
                    PermissionRequest::new(
                        RequestId::new("req-1").unwrap(),
                        env("dev"),
                        vec![RequestedItem::Permission(tcp("172.16.0.9"))],
                        "the tool",
                        None,
                        at(0),
                    )
                    .unwrap(),
                )
                .unwrap();
            policy
                .approve_request(
                    &RequestId::new("req-1").unwrap(),
                    &UserId::new("alice").unwrap(),
                    at(0),
                    None,
                )
                .unwrap();
            let judged = |address: &str, port| {
                let log = EnvLog::new();
                log.record_at(
                    &dev.id,
                    Event::refused(
                        What::Connect,
                        Subject::address(address.parse().unwrap(), Some(port)),
                        "connected by address, which is not granted",
                    ),
                    at(0),
                );
                judge(
                    &policy,
                    &dev,
                    &log.entries_at(&dev.id, None, at(1))[0],
                    at(1),
                )
            };
            assert_eq!(judged("192.168.10.5", 8888), Now::Granted);
            assert_eq!(judged("10.1.2.3", 8888), Now::Requestable(ids(&["lab"])));
            for (address, port) in [("192.168.10.5", 8889), ("172.16.0.9", 8888)] {
                let Now::Advice(advice) = judged(address, port) else {
                    panic!("{address}:{port}: not advice");
                };
                assert!(
                    advice.contains("granted by the definitions alone"),
                    "{address}:{port}: {advice}"
                );
                assert!(!advice.contains("--tcp"), "{address}:{port}: {advice}");
            }
        }

        #[test]
        fn a_refusal_the_policy_now_allows_is_granted() {
            // GET on api.github.com is allowed; a tunnel to it too (limited, intercepted).
            assert_eq!(
                judged(Event::refused(
                    What::Connect,
                    host("api.github.com", Some(443)),
                    "not granted"
                )),
                Now::Granted
            );
            assert_eq!(
                judged(Event::refused(
                    What::Dns,
                    host("api.github.com", None),
                    "not granted"
                )),
                Now::Granted
            );
        }

        #[test]
        fn a_request_refused_by_limits_asks_for_the_host_whole() {
            // The grant is GET only; a POST stays refused until the host is granted whole.
            assert_eq!(
                judged(
                    Event::refused(
                        What::Http,
                        host("api.github.com", Some(443)),
                        "method not allowed"
                    )
                    .example("POST /repos/x/y/issues")
                ),
                Now::Ask("--domain api.github.com".to_owned())
            );
        }

        #[test]
        fn a_read_refused_by_limits_asks_to_read_the_host() {
            // HEAD is not in the grant, and reading is all it takes.
            assert_eq!(
                judged(
                    Event::refused(
                        What::Http,
                        host("api.github.com", Some(443)),
                        "method not allowed"
                    )
                    .example("HEAD /repos/x/y")
                ),
                Now::Ask("--read api.github.com".to_owned())
            );
            // What the grant lets through by now is worth trying again.
            assert_eq!(
                judged(
                    Event::refused(
                        What::Http,
                        host("api.github.com", Some(443)),
                        "method not allowed"
                    )
                    .example("GET /repos/x/y")
                ),
                Now::Granted
            );
        }

        #[test]
        fn a_host_refused_whole_is_granted_once_reading_it_is() {
            // The grant is GET only, which is what `--read` gives: nothing more to ask for.
            assert_eq!(
                judged(Event::refused(
                    What::Http,
                    host("api.github.com", None),
                    "not granted"
                )),
                Now::Granted
            );
        }

        #[test]
        fn a_pending_request_to_read_does_not_cover_a_write() {
            let (mut policy, dev) = policy();
            let read = |methods: &[&str]| {
                let methods: Vec<String> = methods.iter().map(|m| (*m).to_owned()).collect();
                RequestedItem::Permission(Permission::Http(
                    HttpAccess::from_parts("api.github.com", Some(&methods), None).unwrap(),
                ))
            };
            policy
                .restore_request(
                    PermissionRequest::new(
                        RequestId::new("req-2").unwrap(),
                        env("dev"),
                        vec![read(&["GET", "HEAD"])],
                        "read the API",
                        None,
                        at(0),
                    )
                    .unwrap(),
                )
                .unwrap();
            let log = EnvLog::new();
            let refused = |example: &str| {
                Event::refused(
                    What::Http,
                    host("api.github.com", Some(443)),
                    "method not allowed",
                )
                .example(example)
            };
            log.record_at(&dev.id, refused("POST /repos/x/y/issues"), at(1));
            let entry = log.entries_at(&dev.id, None, at(1)).remove(0);
            assert_eq!(
                judge(&policy, &dev, &entry, at(1)),
                Now::Ask("--domain api.github.com".to_owned())
            );
            log.record_at(&dev.id, refused("HEAD /repos/x/y"), at(2));
            let entry = log.entries_at(&dev.id, None, at(2)).remove(0);
            assert_eq!(
                judge(&policy, &dev, &entry, at(2)),
                Now::Pending(RequestId::new("req-2").unwrap())
            );
        }

        #[test]
        fn a_pending_request_that_covers_it_is_named() {
            assert_eq!(
                judged(Event::refused(
                    What::Connect,
                    host("registry.npmjs.org", Some(443)),
                    "not granted"
                )),
                Now::Pending(RequestId::new("req-1").unwrap())
            );
        }

        #[test]
        fn requestable_sets_that_cover_it_are_named() {
            assert_eq!(
                judged(Event::refused(
                    What::Connect,
                    host("db.example.net", Some(5432)),
                    "port is not granted"
                )),
                Now::Requestable(ids(&["db"]))
            );
            // The set covers the host, but not this port.
            assert_eq!(
                judged(Event::refused(
                    What::Connect,
                    host("db.example.net", Some(6000)),
                    "port is not granted"
                )),
                Now::Ask("--tcp db.example.net:6000".to_owned())
            );
            let context7 = McpServerId::new("context7").unwrap();
            assert_eq!(
                judged(Event::refused(
                    What::Mcp,
                    Subject::mcp(context7, Some("resolve")),
                    "no access"
                )),
                Now::Requestable(ids(&["tools"]))
            );
            let alice = Principal::User(UserId::new("alice").unwrap());
            let token = SecretRef::new(alice, SecretName::new("token").unwrap());
            assert_eq!(
                judged(Event::refused(
                    What::Secret,
                    Subject::Secret(token),
                    "not granted"
                )),
                Now::Requestable(ids(&["ci"]))
            );
        }

        #[test]
        fn nothing_requestable_means_asking_for_the_thing_itself() {
            assert_eq!(
                judged(Event::refused(
                    What::Dns,
                    host("example.org", None),
                    "not granted"
                )),
                Now::Ask("--read example.org".to_owned())
            );
            let other = McpServerId::new("other").unwrap();
            assert_eq!(
                judged(Event::refused(
                    What::Mcp,
                    Subject::mcp(other, None),
                    "no access"
                )),
                Now::Ask("--mcp other".to_owned())
            );
            let bob = Principal::User(UserId::new("bob").unwrap());
            let key = SecretRef::new(bob, SecretName::new("key").unwrap());
            assert_eq!(
                judged(Event::refused(
                    What::Secret,
                    Subject::Secret(key),
                    "not granted"
                )),
                Now::Ask("--secret user:bob/key".to_owned())
            );
        }

        #[test]
        fn advice_wins_and_failures_and_allowed_attempts_get_none_of_the_asking() {
            assert_eq!(
                judged(
                    Event::refused(
                        What::Connect,
                        host("example.org", Some(8080)),
                        "plain HTTP only on port 80"
                    )
                    .advice("use https, or port 80")
                ),
                Now::Advice("use https, or port 80".to_owned())
            );
            assert_eq!(
                judged(Event::refused(
                    What::Connect,
                    Subject::address("2606:4700::1111".parse().unwrap(), Some(443)),
                    "address"
                )),
                Now::Advice(
                    "connect by name; only an IPv4 address is ever granted, with a port: a public one, or one on a private network that the definitions grant"
                        .to_owned()
                )
            );
            assert_eq!(
                judged(
                    Event::failed(
                        What::Dns,
                        host("typo.example.org", None),
                        "name does not exist"
                    )
                    .advice("check the name")
                ),
                Now::Advice("check the name".to_owned())
            );
            assert!(matches!(
                judged(Event::failed(What::Connect, host("api.github.com", Some(443)), "could not connect")),
                Now::Advice(text) if text.contains("try again later")
            ));
            assert_eq!(
                judged(Event::allowed(
                    What::Connect,
                    host("api.github.com", Some(443))
                )),
                Now::Nothing
            );
        }

        /// alice's `writer` may ask for `ask-research` (every environment of group
        /// research, on 9900) and `ask-notes` (bob's `notes`, on 8080, which is not there).
        /// `researcher`, of group research, opens 9900.
        fn agents() -> (Policy, IsolatedEnvironment) {
            let alice = Principal::User(UserId::new("alice").unwrap());
            let research: Principal = "group:research".parse().unwrap();
            let reaching = |owner: &str, environment: Option<&str>, port: &str| {
                Permission::Environment(
                    mondenkind_core::EnvironmentAccess::from_parts(
                        owner,
                        environment,
                        &[port.to_owned()],
                    )
                    .unwrap(),
                )
            };
            let mut writer = IsolatedEnvironment::new(env("writer"), alice.clone());
            writer.addresses.insert("10.0.1.2/32".parse().unwrap());
            let mut researcher = IsolatedEnvironment::new(env("researcher"), research.clone());
            researcher.addresses.insert("10.0.1.11/32".parse().unwrap());
            researcher
                .serve
                .insert(9900, "10.0.1.11:9900".parse().unwrap());
            let policy = Policy::new(
                vec![
                    set(
                        "ask-research",
                        vec![reaching("group:research", None, "9900")],
                    ),
                    set(
                        "ask-notes",
                        vec![reaching("user:bob", Some("notes"), "8080")],
                    ),
                ],
                BTreeMap::from([
                    (
                        alice,
                        Attachment {
                            granted: Vec::new(),
                            requestable: ids(&["ask-research", "ask-notes"]),
                            selectable: Vec::new(),
                        },
                    ),
                    (research, Attachment::default()),
                    ("user:bob".parse().unwrap(), Attachment::default()),
                ]),
                vec![writer.clone(), researcher],
            )
            .unwrap();
            (policy, writer)
        }

        fn another(environment: &str, port: Option<u16>) -> Subject {
            Subject::environment(
                env(environment),
                DomainName::parse(&format!("{environment}.env.mondenkind.internal")).unwrap(),
                port,
            )
        }

        fn judged_with(policy: &Policy, writer: &IsolatedEnvironment, event: Event) -> Now {
            let log = EnvLog::new();
            log.record_at(&writer.id, event, at(0));
            let entries = log.entries_at(&writer.id, None, at(1));
            judge(policy, writer, &entries[0], at(1))
        }

        #[test]
        fn another_environment_is_asked_for_through_a_set_or_not_at_all() {
            let (mut policy, writer) = agents();
            let refused = |subject: Subject, reason: &str| {
                Event::refused(
                    if matches!(subject, Subject::Environment { port: None, .. }) {
                        What::Dns
                    } else {
                        What::Connect
                    },
                    subject,
                    reason,
                )
            };
            // As the agent would name it.
            assert_eq!(
                another("researcher", Some(9900)).to_string(),
                "researcher.env.mondenkind.internal:9900"
            );
            assert_eq!(
                another("researcher", None).to_string(),
                "researcher.env.mondenkind.internal"
            );

            // A set that may be asked for reaches it: a lookup, and a connection on a port
            // the set has.
            for port in [None, Some(9900)] {
                assert_eq!(
                    judged_with(
                        &policy,
                        &writer,
                        refused(another("researcher", port), "not granted")
                    ),
                    Now::Requestable(ids(&["ask-research"])),
                    "{port:?}"
                );
            }
            // An environment that is not there, by the set that names it.
            assert_eq!(
                judged_with(
                    &policy,
                    &writer,
                    refused(another("notes", Some(8080)), "not granted")
                ),
                Now::Requestable(ids(&["ask-notes"]))
            );
            // No set has the port, or reaches the environment: there is nothing to ask
            // for, least of all the thing itself.
            for subject in [
                another("researcher", Some(22)),
                another("stranger", Some(9900)),
            ] {
                assert!(
                    matches!(
                        judged_with(&policy, &writer, refused(subject.clone(), "port is not granted")),
                        Now::Advice(text) if text.contains("tell the user")
                    ),
                    "{subject}"
                );
            }

            // Asked for, then approved.
            policy
                .submit_request(
                    PermissionRequest::new(
                        RequestId::new("req-2").unwrap(),
                        env("writer"),
                        vec![RequestedItem::Set(
                            PermissionSetId::new("ask-research").unwrap(),
                        )],
                        "ask the researcher",
                        None,
                        at(0),
                    )
                    .unwrap(),
                )
                .unwrap();
            assert_eq!(
                judged_with(
                    &policy,
                    &writer,
                    refused(another("researcher", Some(9900)), "not granted")
                ),
                Now::Pending(RequestId::new("req-2").unwrap())
            );
            policy
                .approve_request(
                    &RequestId::new("req-2").unwrap(),
                    &UserId::new("alice").unwrap(),
                    at(0),
                    None,
                )
                .unwrap();
            for port in [None, Some(9900)] {
                assert_eq!(
                    judged_with(
                        &policy,
                        &writer,
                        refused(another("researcher", port), "not granted")
                    ),
                    Now::Granted,
                    "{port:?}"
                );
            }
            // Granted, and still not a port the environment opens: the advice stands.
            assert_eq!(
                judged_with(
                    &policy,
                    &writer,
                    refused(
                        another("researcher", Some(9900)),
                        "the environment does not open this port"
                    )
                    .advice("not a matter of your permission")
                ),
                Now::Advice("not a matter of your permission".to_owned())
            );
        }

        #[test]
        fn the_bastion_is_reached_by_holding_a_role_and_is_not_asked_for_by_itself() {
            use mondenkind_core::{BastionAddress, WarpgateRole};

            const BASTION: &str = "warpgate.example.com";
            // bob's `kept` holds a role at the bastion. alice's `dev` holds none, and may
            // ask for the set that gives one. carol's `lone` holds none and may ask for
            // none.
            let role = Permission::Warpgate(WarpgateRole::new("staging").unwrap());
            let holding = |granted: &[&str], requestable: &[&str]| Attachment {
                granted: ids(granted),
                requestable: ids(requestable),
                selectable: Vec::new(),
            };
            let user = |name: &str| Principal::User(UserId::new(name).unwrap());
            let environment =
                |name: &str, owner: &str| IsolatedEnvironment::new(env(name), user(owner));
            let (kept, dev, lone) = (
                environment("kept", "bob"),
                environment("dev", "alice"),
                environment("lone", "carol"),
            );
            let mut policy = Policy::new(
                vec![set("hosts", vec![role])],
                BTreeMap::from([
                    (user("bob"), holding(&["hosts"], &[])),
                    (user("alice"), holding(&[], &["hosts"])),
                    (user("carol"), holding(&[], &[])),
                ]),
                vec![kept.clone(), dev.clone(), lone.clone()],
            )
            .unwrap();
            // An attempt at the bastion that was refused: a lookup of its name, or a
            // connection to a port of it.
            let refused = |port: Option<u16>| match port {
                None => Event::refused(What::Dns, host(BASTION, None), "not granted"),
                Some(port) => Event::refused(
                    What::Connect,
                    host(BASTION, Some(port)),
                    "port is not granted",
                ),
            };
            let ask_for_the_port = |port: u16| Now::Ask(format!("--tcp {BASTION}:{port}"));

            // Where the policy has not been told of a bastion, the name is a host's like
            // any other, whoever holds a role.
            for environment in [&kept, &dev, &lone] {
                assert_eq!(
                    judged_with(&policy, environment, refused(Some(2222))),
                    ask_for_the_port(2222)
                );
            }

            let name = DomainName::parse(BASTION).unwrap();
            policy.set_bastion(Some(BastionAddress::new(name, 2222)));
            // Told where it is: whoever holds a role reaches it by now, its name and the
            // port it takes logins on, and no other port of it.
            assert_eq!(judged_with(&policy, &kept, refused(None)), Now::Granted);
            assert_eq!(
                judged_with(&policy, &kept, refused(Some(2222))),
                Now::Granted
            );
            assert_eq!(
                judged_with(&policy, &kept, refused(Some(22))),
                ask_for_the_port(22)
            );
            // Whoever may ask for a set that gives a role is told of the set, for the
            // name and for that port; and of a request for it that waits.
            let hosts = Now::Requestable(ids(&["hosts"]));
            assert_eq!(judged_with(&policy, &dev, refused(None)), hosts);
            assert_eq!(judged_with(&policy, &dev, refused(Some(2222))), hosts);
            assert_eq!(
                judged_with(&policy, &dev, refused(Some(22))),
                ask_for_the_port(22)
            );
            let request = RequestId::new("req-hosts").unwrap();
            let items = vec![RequestedItem::Set(PermissionSetId::new("hosts").unwrap())];
            policy
                .restore_request(
                    PermissionRequest::new(request.clone(), env("dev"), items, "ssh", None, at(0))
                        .unwrap(),
                )
                .unwrap();
            assert_eq!(
                judged_with(&policy, &dev, refused(Some(2222))),
                Now::Pending(request)
            );
            // Whoever may ask for no such set is not told to ask for the port by itself:
            // without a role there is nothing to log in as. Another port of the host is a
            // host's port like any other.
            let advice = Now::Advice(
                "this is the bastion: an environment that holds a role there reaches it, to log in; no permission set you may ask for gives a role, and a role is not asked for by itself; tell the user".to_owned(),
            );
            assert_eq!(judged_with(&policy, &lone, refused(None)), advice);
            assert_eq!(judged_with(&policy, &lone, refused(Some(2222))), advice);
            assert_eq!(
                judged_with(&policy, &lone, refused(Some(22))),
                ask_for_the_port(22)
            );
            assert_eq!(
                judged_with(&policy, &lone, refused(Some(443))),
                Now::Ask(format!("--read {BASTION}"))
            );
            // And another host is a host like any other: its name, and the same port of it.
            assert_eq!(
                judged_with(
                    &policy,
                    &lone,
                    Event::refused(What::Dns, host("db.example.net", None), "not granted")
                ),
                Now::Ask("--read db.example.net".to_owned())
            );
            assert_eq!(
                judged_with(
                    &policy,
                    &lone,
                    Event::refused(
                        What::Connect,
                        host("db.example.net", Some(2222)),
                        "port is not granted"
                    )
                ),
                Now::Ask("--tcp db.example.net:2222".to_owned())
            );
            // A request over HTTP to the bastion's host is one to a host like any other,
            // whoever holds a role, has asked for one, or may ask for none: a role lets no
            // request through, and a set that gives one is not what to ask for.
            for environment in [&kept, &dev, &lone] {
                let over_http = Event::refused(What::Http, host(BASTION, None), "not granted");
                assert_eq!(
                    judged_with(&policy, environment, over_http),
                    Now::Ask(format!("--read {BASTION}")),
                    "{}",
                    environment.id
                );
            }

            // A bastion that takes logins on the port HTTPS has elsewhere: that port of it
            // is the bastion's all the same, to whoever holds a role and to whoever does
            // not, and the port it took logins on before is a host's like any other.
            let name = DomainName::parse(BASTION).unwrap();
            policy.set_bastion(Some(BastionAddress::new(name, 443)));
            assert_eq!(
                judged_with(&policy, &kept, refused(Some(443))),
                Now::Granted
            );
            assert_eq!(judged_with(&policy, &lone, refused(Some(443))), advice);
            assert_eq!(
                judged_with(&policy, &kept, refused(Some(2222))),
                ask_for_the_port(2222)
            );
        }

        #[test]
        fn a_login_at_the_bastion_that_was_not_signed_is_no_matter_of_permission() {
            use mondenkind_core::{BastionAddress, WarpgateRole};

            // bob's `kept` holds a role at the bastion, and may ask for a set that gives
            // another: what the policy gives could not be more, and a login of its that
            // was not signed is not put right by asking for anything.
            let role = |name: &str| Permission::Warpgate(WarpgateRole::new(name).unwrap());
            let bob = Principal::User(UserId::new("bob").unwrap());
            let kept = IsolatedEnvironment::new(env("kept"), bob.clone());
            let mut policy = Policy::new(
                vec![
                    set("hosts", vec![role("staging")]),
                    set("more", vec![role("db")]),
                ],
                BTreeMap::from([(
                    bob,
                    Attachment {
                        granted: ids(&["hosts"]),
                        requestable: ids(&["more"]),
                        selectable: Vec::new(),
                    },
                )]),
                vec![kept.clone()],
            )
            .unwrap();
            let name = DomainName::parse("warpgate.example.com").unwrap();
            policy.set_bastion(Some(BastionAddress::new(name, 2222)));
            let its_user = || Subject::Warpgate("mk.user.bob.kept".parse().unwrap());
            assert_eq!(its_user().to_string(), "warpgate:mk.user.bob.kept");

            // Whoever reports it says what to do about it, and that is what is said.
            let refused = Event::refused(What::Ssh, its_user(), "SSH login not signed")
                .example("the key does not log in as \"root\"")
                .advice("log in as this environment's own user");
            assert_eq!(
                judged_with(&policy, &kept, refused),
                Now::Advice("log in as this environment's own user".to_owned())
            );
            // One that came without: neither granted by now, though the environment holds
            // a role, nor something a set would give, though one that gives a role may be
            // asked for. How to log in is what there is to say.
            let bare = Event::refused(What::Ssh, its_user(), "SSH login not signed");
            assert_eq!(
                judged_with(&policy, &kept, bare),
                Now::Advice(
                    "ProxyBox signs this environment's own logins at the bastion, and nothing else; `mondenkind ssh warpgate` says how to log in there, and whether it can be done now".to_owned()
                )
            );
            // A key that could not sign, and a login that was signed.
            let failed = Event::failed(What::Ssh, its_user(), "SSH key is unavailable")
                .advice("tell the user");
            assert_eq!(
                judged_with(&policy, &kept, failed),
                Now::Advice("tell the user".to_owned())
            );
            let signed = Event::allowed(What::Ssh, its_user());
            assert_eq!(judged_with(&policy, &kept, signed), Now::Nothing);
        }
    }

    #[test]
    fn logins_at_the_bastion_are_counted_on_the_audit_trail_when_they_were_not_signed() {
        let store = std::sync::Arc::new(mondenkind_store::Store::open_in_memory().unwrap());
        let audit = std::sync::Arc::new(crate::audit::Audit::new(store.clone()));
        let log = EnvLog::new();
        log.count_on(audit.clone());
        let dev = env("dev");
        let its_user = || Subject::Warpgate("mk.user.alice.dev".parse().unwrap());
        // Two that were not signed, one that could not be, and one that was: the last is
        // the trail's own `ssh.signed`, which whoever signs writes, and is not counted
        // here a second time.
        for _ in 0..2 {
            log.record_at(
                &dev,
                Event::refused(What::Ssh, its_user(), "SSH login not signed")
                    .example("the key does not log in as \"root\""),
                at(10),
            );
        }
        log.record_at(
            &dev,
            Event::failed(What::Ssh, its_user(), "SSH key is unavailable"),
            at(11),
        );
        log.record_at(&dev, Event::allowed(What::Ssh, its_user()), at(12));
        audit.flush().unwrap();
        let trail = store.audit_since(at(-60), None).unwrap();
        let seen: Vec<(String, String, u64, String, String)> = trail
            .iter()
            .map(|event| {
                (
                    event.kind.clone(),
                    event.subject.clone().unwrap(),
                    event.count,
                    event.detail["what"].as_str().unwrap().to_owned(),
                    event.detail["reason"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        let counted = |kind: &str, count: u64, reason: &str| {
            (
                kind.to_owned(),
                "warpgate:mk.user.alice.dev".to_owned(),
                count,
                "ssh".to_owned(),
                reason.to_owned(),
            )
        };
        assert_eq!(
            seen,
            [
                counted("access.refused", 2, "SSH login not signed"),
                counted("access.failed", 1, "SSH key is unavailable"),
            ]
        );
        // In the environment's own log all of them are there, the one that was signed
        // too, under the name of the key.
        let entries = log.entries_at(&dev, None, at(13));
        assert_eq!(entries.len(), 3);
        assert!(
            entries.iter().all(
                |entry| entry.what == What::Ssh && entry.target == "warpgate:mk.user.alice.dev"
            )
        );
    }

    #[test]
    fn allowed_attempts_are_counted_without_examples_and_environments_are_apart() {
        let log = EnvLog::new();
        let (dev, other) = (env("dev"), env("other"));
        log.record_at(
            &dev,
            Event::allowed(What::Http, host("api.example.com", Some(443))).example("GET /secret"),
            at(0),
        );
        log.record_at(
            &dev,
            Event::allowed(What::Http, host("api.example.com", Some(443))),
            at(1),
        );
        log.record_at(
            &other,
            Event::refused(
                What::Http,
                host("api.example.com", Some(443)),
                "not granted",
            ),
            at(2),
        );

        let entries = log.entries_at(&dev, None, at(10));
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].count, 2);
        assert_eq!(entries[0].example, None);
        assert_eq!(
            log.entries_at(&other, None, at(10))[0].outcome,
            Outcome::Refused
        );
        assert!(log.entries_at(&env("nobody"), None, at(10)).is_empty());
    }
}
