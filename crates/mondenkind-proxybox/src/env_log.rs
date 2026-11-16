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
    DomainName, EnvironmentId, GcpRole, IsolatedEnvironment, JwtAudience, McpServerId, Permission,
    PermissionSetId, Policy, RequestId, RequestState, RequestedItem, SecretRef,
};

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
    /// A literal address, which no grant covers.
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
            let counted_elsewhere = event.outcome == Outcome::Allowed
                && matches!(event.what, What::Secret | What::Gcp | What::Jwt);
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
    let covers = |permission: &Permission| covers(policy, permission, &entry.subject, request);
    let item_covers = |item: &RequestedItem| match item {
        RequestedItem::Set(id) => policy.permission_set(id).is_some_and(|set| {
            set.permissions.iter().any(covers) || ssh_covers(set, &entry.subject)
        }),
        RequestedItem::Permission(permission) => covers(permission),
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
        Subject::Address { .. } => {
            Now::Advice("connect by name; addresses are never granted".to_owned())
        }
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
    }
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
                _ if Subject::is_http_port(*port) => grants.any(|grant| {
                    grant.permission.covers_domain(name)
                        && port.is_none_or(|port| {
                            grant.permission.http().is_some()
                                || grant.permission.allows_tcp(name, port)
                        })
                }),
                _ => grants.any(|grant| {
                    grant
                        .permission
                        .allows_tcp(name, port.expect("a raw TCP port"))
                }),
            }
        }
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
            // An environment is not a host: its name is not decided as one.
            Permission::Environment(_) => false,
        },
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
                    Subject::address("203.0.113.5".parse().unwrap(), Some(443)),
                    "address"
                )),
                Now::Advice("connect by name; addresses are never granted".to_owned())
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
