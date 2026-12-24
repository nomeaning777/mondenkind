//! Mondenkind API
//!
//! The JSON types exchanged between ProxyBox and its clients: the environment client that
//! submits permission requests, and the approver side that decides them. Only data lives here;
//! the server and the clients each convert to and from the core model.
//!
//! Identifiers are plain strings. Durations are [`jiff::Span`]s, accepted in the friendly
//! (`"1h 30m"`, `"2d"`) and ISO 8601 (`"PT1H30M"`) forms; a day is 24 hours. Instants are
//! [`jiff::Timestamp`]s in RFC 3339.

use std::collections::BTreeMap;

use jiff::{Span, Timestamp};
use serde::{Deserialize, Serialize};

/// Current version prefix of every path, as in `/v1/requests`.
pub const VERSION_PREFIX: &str = "/v1";

/// The methods that only read: what `mondenkind request --read` asks for, and what the
/// environment log advises asking for first.
pub const READ_METHODS: [&str; 2] = ["GET", "HEAD"];

/// One permission, written as in the configuration file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    /// A domain to resolve and reach without limits: exact, `*.` for a suffix, or `regex:`
    /// for a pattern. The same as `http` with no methods and no paths.
    Domain(String),
    /// HTTP(S) access to a domain, limited to methods and path patterns; omitted means any.
    Http {
        domain: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        methods: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        paths: Option<Vec<String>>,
    },
    /// A secret, within a scope.
    Secret {
        /// `user:alice/github-token`; when submitting, a bare name means the environment
        /// owner's secret of that name.
        name: String,
        /// Kind-specific limits, such as `repositories`; empty for the whole secret.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        scope: BTreeMap<String, String>,
    },
    /// Tools of a relayed MCP server; `tools` omitted means every tool.
    Mcp {
        server: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tools: Option<Vec<String>>,
    },
    /// Raw TCP to a domain, or to a public IPv4 address written in its place, on the listed
    /// ports, each `"22"` or a range `"6000-6010"`; the bytes pass through unchecked. On 80 and 443 the HTTP(S) rules come first wherever a
    /// `domain` or `http` grant covers the host.
    Tcp { domain: String, ports: Vec<String> },
    /// A role towards GCP, carried in the tokens ProxyBox issues for the workload identity
    /// pool to map (`docs/gcp.md`).
    Gcp { role: String },
    /// Google's hosts, reached with the credentials pinned to the environment's own GCP
    /// tokens: exact, `*.` for a suffix, or `regex:`.
    GcpHost { domain: String },
    /// Tokens ProxyBox signs for a program inside that checks them, for its audience
    /// (`docs/jwt.md`). Asked for on its own, the tokens say who the environment is and no
    /// more; what a set adds to them is the set's to say.
    Jwt { audience: String },
    /// The ports other environments open: every environment of `owner` (`user:<name>` or
    /// `group:<name>`), or the one named. Permission sets carry this; a request that asks
    /// for it by itself is refused.
    Environment {
        owner: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        environment: Option<String>,
        /// Each `"9900"` or a range `"9900-9910"`.
        ports: Vec<String>,
    },
    /// A role at the Warpgate bastion, by its name there. Permission sets carry this; a
    /// request that asks for it by itself is refused.
    Warpgate { role: String },
    /// An egress to go out to the internet through, a Tailscale exit node, by the name
    /// ProxyBox's configuration gives it. Permission sets carry this; a request that asks for
    /// it by itself is refused.
    Egress { name: String },
    /// A Cloud SQL instance, by its connection name (`project:region:instance`), reached
    /// through its connectors on the addresses the Admin API gives for it
    /// (`docs/cloudsql.md`).
    Cloudsql { instance: String },
}

/// One thing a request asks for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestedItem {
    /// A permission set the environment may request, by name.
    Set(String),
    /// A single permission proposed by the requester.
    Permission(Permission),
    /// A temporary secret the environment declares, for its owner to give the value of
    /// (`POST /v1/requests/{id}/fill` on the user API), which is what approves the request.
    /// It is the owner's, and the environment's alone; ProxyBox puts it into requests as
    /// `inject` says, and hands it out when `readable`. A request declares one at most,
    /// beside domains and HTTP access and nothing else.
    TemporarySecret {
        /// Begins with `temporary-`; unique among the owner's requests pending or in force.
        name: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        readable: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        inject: Vec<Injection>,
    },
}

/// Where a temporary secret's value goes: a header on requests to one host, named in full.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Injection {
    pub domain: String,
    pub header: String,
    /// The header's value, with `{value}` (or `{basic:<user>}`) where the secret goes; the
    /// value itself when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
}

/// Body of `POST /v1/requests`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubmitRequest {
    pub items: Vec<RequestedItem>,
    /// Shown to the approver.
    pub reason: String,
    /// How long the grants should last. Omit to ask for grants that do not expire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_for: Option<Span>,
}

/// What became of a request.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RequestState {
    Pending,
    Approved {
        by: String,
        at: Timestamp,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<Timestamp>,
    },
    Denied {
        by: String,
        at: Timestamp,
        /// Named apart from the request's own `reason`, next to which it is flattened.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        denial_reason: Option<String>,
    },
    Expired,
    Revoked {
        by: String,
        at: Timestamp,
    },
    /// Given back by the environment that asked, while it was in force
    /// (`POST /v1/requests/{id}/release`, or `POST /v1/secrets/{name}/release` for the request
    /// that brought a temporary secret).
    Released {
        at: Timestamp,
    },
}

/// A request as the server reports it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PermissionRequest {
    pub id: String,
    pub environment: String,
    /// Whose the environment was when the request was made, `user:alice` or `group:infra`:
    /// the request is that owner's environment's, and nothing of it holds for an
    /// environment of the same name that is someone else's. Absent on requests recorded
    /// before owners were kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    pub items: Vec<RequestedItem>,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_for: Option<Span>,
    pub requested_at: Timestamp,
    /// Longest an approval may last, from the policy. `None` allows approvals without expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_duration: Option<Span>,
    #[serde(flatten)]
    pub state: RequestState,
}

/// A permission set as shown to requesters and approvers.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PermissionSet {
    pub id: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_request_duration: Option<Span>,
}

/// How an attempt of the environment's ended, in its log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogOutcome {
    /// The policy said no.
    Refused,
    /// Allowed, but it did not work.
    Failed,
    /// It went through.
    Allowed,
}

impl LogOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::Failed => "failed",
            Self::Allowed => "allowed",
        }
    }
}

/// What an attempt in the environment's log was.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogWhat {
    /// A name looked up at ProxyBox's DNS.
    Dns,
    /// A `CONNECT` tunnel, or a raw TCP connection, to a host and port.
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
    /// A login over SSH at the Warpgate bastion, which ProxyBox was asked to sign with the
    /// key it holds for the environment's own user there. The target of such an entry is
    /// that key, as `GET /v1/ssh` calls it: `warpgate:mk.user.alice.dev`.
    Ssh,
    /// A connection to an intercepted host that switched to another protocol (WebSocket,
    /// SPDY/3.1) after a request, and was relayed from then on unseen.
    Upgrade,
}

impl LogWhat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Connect => "connect",
            Self::Http => "http",
            Self::Mcp => "mcp",
            Self::Secret => "secret",
            Self::Gcp => "gcp",
            Self::Jwt => "jwt",
            Self::Ssh => "ssh",
            Self::Upgrade => "upgrade",
        }
    }
}

/// What an environment needs to set itself up to use ProxyBox, from `GET /v1/setup`: where
/// ProxyBox's listeners are, as the caller reached it, and what to rewrite. `mondenkind setup`
/// turns it into the machine's configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Setup {
    /// ProxyBox's version, which the CLI should match.
    pub version: String,
    /// The SHA-256 (hex) of each CLI build ProxyBox hands out, by `<os>/<arch>`: what
    /// `mondenkind setup` compares the installed CLI with, since the version alone stays the
    /// same across builds.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub cli_sha256: std::collections::BTreeMap<String, String>,
    /// ProxyBox's address as the caller reached it: the host of the request.
    pub host: String,
    /// The environment API's port, likewise.
    pub api_port: u16,
    /// ProxyBox's SNTP server, when listening.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ntp_port: Option<u16>,
    /// The forward proxy (`HTTP_PROXY`), when listening.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_proxy_port: Option<u16>,
    /// Where connections to port 443 are to be redirected, when listening.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transparent_tls_port: Option<u16>,
    /// Where connections to port 80 are to be redirected, when listening.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transparent_http_port: Option<u16>,
    /// The range names granted over raw TCP resolve into, such as `198.18.0.0/16`.
    pub tcp_addresses: String,
    /// Where connections into that range are to be redirected when ProxyBox is the
    /// gateway, when listening; otherwise `mondenkind relay` takes them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_transparent_port: Option<u16>,
    /// The port of Cloud SQL's server side proxy, when ProxyBox carries connections to Cloud
    /// SQL instances: connections to it, at any address, are to be led to ProxyBox as raw TCP
    /// is (`docs/cloudsql.md`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloudsql_port: Option<u16>,
    /// The addresses on private networks that the definitions grant the caller over raw TCP,
    /// or let it ask for through a set, with their ports: where ProxyBox is not the gateway,
    /// connections to them are to be led to `mondenkind relay`, as those to public addresses
    /// are. The rest of the private networks is left alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub private_tcp: Vec<PrivateTcp>,
}

/// An address on a private network that the definitions grant over raw TCP, and the ports of
/// it they name (`docs/tcp.md`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateTcp {
    pub address: std::net::Ipv4Addr,
    /// Each a port (`"8888"`) or a range (`"6000-6010"`).
    pub ports: Vec<String>,
}

/// GCP through workload identity federation, from `GET /v1/gcp`: what the pool is told, and
/// the roles the environment holds now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gcp {
    /// The `aud` of the tokens, which the ADC file names too.
    pub audience: String,
    /// The `iss` of the tokens.
    pub issuer: String,
    /// Roles the environment may ask a token for, in name order.
    pub roles: Vec<String>,
}

/// A token from `GET /v1/gcp/token`, for the exchange at STS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcpToken {
    pub token: String,
    pub expires_at: Timestamp,
    /// The role it carries.
    pub role: String,
}

/// The tokens ProxyBox signs for programs inside, from `GET /v1/jwt`: who signs them, and
/// the audiences the environment holds now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwt {
    /// The `iss` of the tokens; the keys are at `{issuer}/.well-known/jwks.json` wherever
    /// the issuer is served, and at ProxyBox's own APIs.
    pub issuer: String,
    /// In name order.
    pub audiences: Vec<JwtAudience>,
}

/// One audience the environment may have tokens for, and what they would say.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtAudience {
    pub audience: String,
    /// What the sets held add to the token: a text or a list of texts under each name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub claims: BTreeMap<String, ClaimValue>,
    /// The sets the audience comes from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sets: Vec<String>,
    /// Hosts a fresh token is put into requests to, by ProxyBox.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inject: Vec<InjectionTarget>,
    /// Why no token can be made now, when the sets held contradict one another.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// A claim a set adds to a token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ClaimValue {
    Text(String),
    List(Vec<String>),
}

/// A token from `GET /v1/jwt/token`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtToken {
    pub token: String,
    pub expires_at: Timestamp,
    /// Whom it is for.
    pub audience: String,
}

/// The application default credentials file (`external_account`) that has Google's
/// libraries and gcloud get their tokens from ProxyBox: the pool's audience, the token
/// endpoint the subject token is read from, and the service account to impersonate, if any.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdcFile {
    #[serde(rename = "type")]
    pub kind: String,
    pub audience: String,
    pub subject_token_type: String,
    pub token_url: String,
    pub credential_source: AdcSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account_impersonation_url: Option<String>,
}

/// Where the subject token comes from: a URL answering JSON with the token in a field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdcSource {
    pub url: String,
    pub format: AdcFormat,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdcFormat {
    #[serde(rename = "type")]
    pub kind: String,
    pub subject_token_field_name: String,
}

impl AdcFile {
    /// For `audience`, reading the token from `token_url` (`GET /v1/gcp/token`, with the
    /// role in the query), impersonating `impersonate` when given.
    pub fn new(audience: &str, token_url: &str, impersonate: Option<&str>) -> Self {
        Self {
            kind: "external_account".to_owned(),
            audience: audience.to_owned(),
            subject_token_type: "urn:ietf:params:oauth:token-type:jwt".to_owned(),
            token_url: "https://sts.googleapis.com/v1/token".to_owned(),
            credential_source: AdcSource {
                url: token_url.to_owned(),
                format: AdcFormat {
                    kind: "json".to_owned(),
                    subject_token_field_name: "token".to_owned(),
                },
            },
            service_account_impersonation_url: impersonate.map(|account| {
                format!(
                    "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{account}:generateAccessToken"
                )
            }),
        }
    }
}

/// What to make of a log entry now, judged against the policy when the log is read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "now", rename_all = "snake_case")]
pub enum LogNow {
    /// Allowed as things stand: worth trying again.
    Granted,
    /// A request that would cover it awaits a decision; do not ask again.
    Pending { request: String },
    /// Requestable sets that would cover it, to ask for by name.
    Requestable { sets: Vec<String> },
    /// No requestable set covers it; `mondenkind request` arguments that ask for it itself.
    Ask { arguments: String },
    /// Not a matter of permission; what to do instead.
    Advice { advice: String },
    /// Nothing to say: it was allowed.
    Nothing,
}

/// One entry of the environment's log, from `GET /v1/log`: the same attempts, counted,
/// newest first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub outcome: LogOutcome,
    pub what: LogWhat,
    /// The target as the environment would name it: `api.example.com:443`,
    /// `db.example.net:5432`, `context7:resolve-library`, `user:alice/token`.
    pub target: String,
    /// Why, in a few words; empty when allowed.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    /// How many times, between `first` and `last`.
    pub count: u64,
    pub first: Timestamp,
    pub last: Timestamp,
    /// The latest example, such as the method and path of a refused request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub example: Option<String>,
    #[serde(flatten)]
    pub now: LogNow,
}

/// What an environment learns about itself from `GET /v1/environment`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Environment {
    pub id: String,
    /// `user:<name>` or `group:<name>`.
    pub owner: String,
    /// The users who decide this environment's requests: the owner, or the owning group's
    /// members.
    #[serde(default)]
    pub approvers: Vec<String>,
    /// The groups whose sets and secrets the environment uses besides its owner's, by name:
    /// the additional groups it names, and the ones its owner and they draw on in turn.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Permission sets the environment holds without asking.
    pub granted_sets: Vec<PermissionSet>,
    /// Permission sets the environment may ask for.
    pub requestable_sets: Vec<PermissionSet>,
    /// The environment's node on the tailnet, when its definition gives it one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailnet: Option<TailnetNode>,
    /// What the environment opens to other environments, when it opens anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serve: Option<Serve>,
    /// The other environments this one reaches now, through its permission sets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reaches: Vec<Reached>,
    /// The egress every connection of the environment's to the internet goes out through
    /// unless it chooses another, when its definition names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<String>,
    /// The egresses the environment may go out through now, by its sets, and the one its
    /// definition names, with how each stands.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egresses: Vec<Egress>,
}

/// An egress, a way out to the internet through a Tailscale exit node, as an environment
/// sees it. A connection chooses it with a proxy user name, `egress-<name>`, and any password
/// (`HTTPS_PROXY=http://egress-jp:mondenkind@proxybox:3128`), or at `proxy_port`, where there is one;
/// `mondenkind egress exec` does it for a command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Egress {
    pub name: String,
    /// Whether the environment's sets give it now. One they do not give is refused.
    pub granted: bool,
    /// Whether connections go out through it now.
    pub up: bool,
    /// Why they do not, when it is not up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The exit node, by its MagicDNS name, once one is chosen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_node: Option<String>,
    /// A forward proxy port whose every connection goes out through it, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_port: Option<u16>,
}

/// What an environment opens to other environments: they connect to `name`, on these ports,
/// where their permission sets say so.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Serve {
    /// `<environment>.<the environments' domain>`, which only ProxyBox's DNS answers.
    pub name: String,
    pub ports: Vec<ServedPort>,
}

/// A port of an environment's name and the address inside the environment it leads to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServedPort {
    pub port: u16,
    /// `ip:port`.
    pub to: String,
}

/// Another environment that an environment reaches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reached {
    /// The other environment, by its id.
    pub environment: String,
    /// `user:<name>` or `group:<name>`.
    pub owner: String,
    /// The name to connect to.
    pub name: String,
    /// The ports open to this environment there: the ones the other opens, of those
    /// granted. Empty when it opens none of them.
    #[serde(default)]
    pub ports: Vec<u16>,
}

/// The CLI ProxyBox distributes: `GET /v1/cli` says which builds it has, and
/// `GET /v1/cli/{os}/{arch}` (`linux/x86_64`, as `uname -s -m` would say in lower case) is the
/// binary itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliDistribution {
    /// ProxyBox's version, which the binaries share.
    pub version: String,
    /// The builds at hand, as `<os>/<arch>`.
    pub targets: Vec<String>,
}

/// A skill ProxyBox hands out, in the Agent Skills format: a directory of files, `SKILL.md`
/// among them. `GET /v1/skills` lists them; `GET /v1/skills/{name}/{file}` serves a file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Skill {
    /// The directory's name.
    pub name: String,
    /// What `SKILL.md` says the skill is for.
    pub description: String,
    /// The files, as paths within the skill's directory, `SKILL.md` first.
    pub files: Vec<String>,
}

/// An environment's node on the tailnet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailnetNode {
    /// The device name; `<hostname>.<tailnet>` on MagicDNS.
    pub hostname: String,
    /// The node's tailnet addresses; empty until the node is up.
    #[serde(default)]
    pub addresses: Vec<std::net::IpAddr>,
    /// Ports on the node that lead into the environment, for the people who approve for it.
    #[serde(default)]
    pub forwards: Vec<Forward>,
    /// The Tailscale tags the node carries, such as `tag:mondenkind-env`: what the tailnet's
    /// ACL lets it reach, and who reaches it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// A port on an environment's node and the address inside the environment it leads to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forward {
    pub port: u16,
    /// `ip:port`.
    pub to: String,
}

/// Who a person is to ProxyBox, from `GET /v1/me` on the user API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Me {
    /// The user in the definitions.
    pub user: String,
    /// The tailnet login the device belongs to.
    pub login: String,
    /// The device the call came from.
    pub device: String,
}

/// One relayed MCP server an environment may use, from `GET /v1/mcp`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServer {
    pub name: String,
    /// Where the environment talks to it, relative to the API: `/v1/mcp/<name>`.
    pub path: String,
    pub description: String,
    /// The tools allowed; `None` means every tool the server has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<Vec<String>>,
}

/// One secret an environment may use, from `GET /v1/secrets`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecretGrant {
    /// `user:alice/github-token`; what `GET /v1/secrets/{name}` takes.
    pub name: String,
    /// `opaque`, `github-token`, …
    pub kind: String,
    pub description: String,
    /// Kind-specific limits the grant carries; empty for the whole secret.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scope: BTreeMap<String, String>,
    /// `set:<id>` for a statically granted set, `request:<id>` for an approved request.
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// Where ProxyBox puts the value into requests by itself.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inject: Vec<InjectionTarget>,
    /// Whether `GET /v1/secrets/{name}` hands the value out; otherwise it is only injected.
    #[serde(default)]
    pub readable: bool,
    /// Whether it is a temporary secret: one the environment declared, gone when the request
    /// that brought it ends (`expires_at`), or is given back (`POST /v1/secrets/{name}/release`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub temporary: bool,
}

/// One SSH key ProxyBox holds that an environment may log in with, from `GET /v1/ssh`.
///
/// The keys are those of secrets that permission sets name, and, where ProxyBox keeps a
/// user for the environment at Warpgate, the key it holds for that user. That one comes
/// first, and is listed only while it is one to log in with: while the user holds at
/// Warpgate what the sets give the environment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKey {
    /// `user:alice/bastion`: the secret the key is. The key for Warpgate is nobody's
    /// secret, and is called `warpgate:<user>` after the user it is for there
    /// (`warpgate:mk.user.alice.dev`).
    pub secret: String,
    /// `ssh-ed25519 AAAA... user:alice/bastion`: the public half. Absent while a set names
    /// the key and its owner has not had ProxyBox make it yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// The servers it logs in to, from every set the environment holds that names it. For
    /// the key for Warpgate: Warpgate, where ProxyBox's configuration says it is.
    pub targets: Vec<SshTarget>,
}

/// One server an SSH key logs in to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshTarget {
    pub host: String,
    pub port: u16,
    /// The server's public host keys, `ssh-ed25519 AAAA...`: what to trust it by.
    pub host_keys: Vec<String>,
    /// The login names allowed; `*` stands for any run of characters. At Warpgate:
    /// `<user>:*`, the environment's user there and the target the login asks for. A
    /// target with a `#` in its name is asked for as `<user>#<target>`.
    pub users: Vec<String>,
    /// Whether clients that do not prove which server they talk to are signed for too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub any_client: bool,
    /// `set:<id>` or `request:<id>`. `warpgate` for Warpgate, where the key logs in by
    /// the roles the environment holds, whichever sets give them.
    pub source: String,
    /// At Warpgate: when the last of the environment's roles runs out, where each of them
    /// has an end; to the second, as Warpgate keeps an end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
}

/// Body of `POST /v1/ssh/sign`: what an SSH agent is asked to sign, passed on. Binary
/// fields are base64.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshSign {
    /// The key to sign with, as SSH carries it.
    pub key: String,
    /// What to sign: a public key login, and nothing else is signed.
    pub data: String,
    /// What the client's SSH said about the session, if it did
    /// (`session-bind@openssh.com`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<SshBinding>,
    /// Whether the agent was asked over a connection it had been forwarded on: by an SSH
    /// client on another machine, then. The agent's own word, for ProxyBox to refuse on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forwarded: bool,
}

/// The server's proof that a session is with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshBinding {
    /// The server's host key, as SSH carries it.
    pub host_key: String,
    /// The server's signature over the session identifier.
    pub signature: String,
}

/// Answer of `POST /v1/ssh/sign`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshSignature {
    /// The signature as SSH carries it (`string algorithm`, `string signature`), in base64.
    pub signature: String,
}

/// What an environment has at the Warpgate bastion, from `GET /v1/warpgate`: where the
/// bastion is, the user ProxyBox keeps there for the environment, the roles the
/// environment holds now, and whether it can log in at this moment.
///
/// The key it logs in with is among the keys of `GET /v1/ssh` for as long as logins are
/// signed with it, and not otherwise. This says what there is when it is not there too.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Warpgate {
    /// Where the bastion takes logins over SSH.
    pub host: String,
    pub port: u16,
    /// Its public host keys, `ssh-ed25519 AAAA...`: what to trust it by.
    pub host_keys: Vec<String>,
    /// Whether clients that do not prove which server they talk to are signed for too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub any_client: bool,
    /// The user ProxyBox keeps there for the environment while it holds a role
    /// (`mk.user.alice.dev`). A login names it and the target: `<user>:<target>`, or
    /// `<user>#<target>` for a target with a `#` in its name.
    pub user: String,
    /// The roles the permission sets give the environment now, in name order, each with
    /// the targets it reaches as far as ProxyBox was told at Warpgate. Without a role
    /// there is nothing to log in for, and no way to the bastion.
    pub roles: Vec<WarpgateRole>,
    /// The key logins are signed with, `ssh-ed25519 AAAA... mk.user.alice.dev`: there
    /// while they are signed, which takes a role and the user holding at Warpgate what
    /// the sets give.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// Why no login is signed now, where a role is held and none is: what is in the way,
    /// as far as ProxyBox knows, and whether to wait or to tell the user. Something that
    /// takes whoever runs ProxyBox or Warpgate to put right is said by its kind; the
    /// particulars are in ProxyBox's log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// One role an environment holds at Warpgate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarpgateRole {
    /// Its name there, letter for letter.
    pub role: String,
    /// When it ends by itself, where it does: to the second, as Warpgate keeps an end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// Whether Warpgate has no role of this name. The permission sets give the role, and
    /// it lets the environment in to nothing until Warpgate has one called so, or the set
    /// names one it has: for the user to be told. Found so when ProxyBox last saw to the
    /// environment's user there, and said while logins are signed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub missing: bool,
    /// The targets the role reaches over SSH, in the order of their names, as ProxyBox
    /// was last told at Warpgate: where the environment logs in to. Absent where
    /// ProxyBox does not know: it has yet to ask, which it does within moments of the
    /// role being given, or Warpgate has no such role, or did not say. A role that
    /// reaches none has an empty list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub targets: Option<Vec<WarpgateTarget>>,
}

/// A target at Warpgate that a role reaches: a server to log in to through the bastion.
/// Where it is, and how Warpgate logs in there, is Warpgate's to know.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarpgateTarget {
    /// What it is called there.
    pub name: String,
    /// What Warpgate's administrators say of it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// The name to log in under at the bastion to reach it, as the environment's user:
    /// `mk.user.alice.dev:db-1`.
    pub login: String,
}

/// The value a permission set's `env` conventionally gives a variable that stands for a
/// secret ProxyBox injects: tools that insist on a token get this, and ProxyBox puts the real
/// one into the request. `mondenkind-injected:<name>` asks for the injection that answers to
/// that name, where a set has one; with a secret of GitHub's, a name that is nobody's is the
/// account to use when the request itself names none (GraphQL, for one).
pub const INJECTED_PLACEHOLDER: &str = "mondenkind-injected";

/// One environment variable the environment should have, from `GET /v1/env`: what the
/// permission sets it holds declare.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnvVariable {
    pub name: String,
    /// The value, when the set wrote one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// The secret whose value it is instead (`user:alice/aws-key`), to be read with
    /// `GET /v1/secrets/{name}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// `set:<id>`.
    pub from: String,
}

/// One git configuration entry the environment should have, from `GET /v1/gitconfig`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitConfigEntry {
    /// `section.key` or `section.subsection.key`, as `git config` takes it.
    pub key: String,
    pub value: String,
    /// `set:<id>`.
    pub from: String,
}

/// A header ProxyBox fills in on requests to the hosts `domain` matches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InjectionTarget {
    pub domain: String,
    pub header: String,
    /// The paths the injection is limited to, when it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paths: Option<Vec<String>>,
    /// The methods the injection is limited to, when it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
    /// Whether every request gets it; otherwise only requests carrying the placeholder do.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub always: bool,
    /// The placeholder to send for it, when it answers to a name
    /// (`mondenkind-injected:user`); the plain one otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
}

/// Body of `PUT /v1/secrets/{owner}/{name}` on the user API: a secret its owner stores.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreSecret {
    /// `opaque` (the default), `github-token`, `github-app`, `github-oauth-app`,
    /// `google-oauth-client`, `pagerduty-app` or `slack-oauth-app`.
    #[serde(default = "default_secret_kind")]
    pub kind: String,
    /// The value: a token, a GitHub App's private key in PEM, or an OAuth client's secret.
    /// Never given back.
    pub value: String,
    /// What it is, for approvers and environments.
    #[serde(default)]
    pub description: String,
    /// A GitHub App's `app_id`, `installations` and the rest, as a definitions file has them;
    /// an OAuth client's `client_id`; a PagerDuty App's `client_id`, `subdomain`, `region`,
    /// `scopes` and `redirect_uri`; a Slack app's `client_id`, `scopes`, `redirect_uri` and
    /// `team`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<serde_json::Value>,
    /// Whether environments that hold the secret may read its value. It can be said only
    /// here, with the value; afterwards it can only be taken away
    /// (`DELETE /v1/secrets/{owner}/{name}/readable`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub readable: bool,
}

impl std::fmt::Debug for StoreSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreSecret")
            .field("kind", &self.kind)
            .field("description", &self.description)
            .finish_non_exhaustive()
    }
}

fn default_secret_kind() -> String {
    "opaque".to_owned()
}

/// The secrets ProxyBox wants the values of now, from `GET /v1/supplies` on the admin API:
/// secrets the definitions say are supplied, which a request is waiting for. With
/// `Prefer: wait=<seconds>` the answer is held until there is one, or the time has passed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Supplies {
    /// Each `user:<name>/<secret>` or `group:<name>/<secret>`.
    pub wanted: Vec<String>,
}

/// Body of `PUT /v1/supplies/{owner}/{name}` on the admin API: the answer to one of the
/// [`Supplies`] wanted.
#[derive(Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Supply {
    /// The value, kept in memory alone.
    Value {
        value: String,
        /// How long ProxyBox uses it before it asks again.
        good_for: Span,
    },
    /// There is none, and why: told to whoever made the request.
    Failed { failed: String },
}

impl std::fmt::Debug for Supply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Value { good_for, .. } => f
                .debug_struct("Value")
                .field("good_for", good_for)
                .finish_non_exhaustive(),
            Self::Failed { failed } => f.debug_struct("Failed").field("failed", failed).finish(),
        }
    }
}

/// A secret its owner stored, as the user API lists it: never its value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnedSecret {
    /// `user:alice` or `group:infra`.
    pub owner: String,
    pub name: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    pub updated_at: Timestamp,
    pub updated_by: String,
    /// Whether environments that hold it may read its value.
    #[serde(default)]
    pub readable: bool,
    /// For an `ssh-key`: its public half, a line for an `authorized_keys` file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// In the answer of `PUT /v1/secrets/{owner}/{name}`, when it replaced a Slack sign-in
    /// with another token: how ending that one on Slack went.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced: Option<SignInEnd>,
}

/// Body of `POST /v1/ssh-keys/{owner}/{name}` on the user API: an SSH key ProxyBox makes
/// and alone holds. The answer is the secret, with the public half.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerateSshKey {
    /// What it is for, for approvers and environments.
    #[serde(default)]
    pub description: String,
}

/// Answer of `DELETE /v1/secrets/{owner}/{name}` on the user API: what was forgotten.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletedSecret {
    pub owner: String,
    pub name: String,
    /// For a sign-in (`github-user`, `google-user`, `pagerduty-user`, `slack-user`): how
    /// ending it went.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<SignInEnd>,
    /// For a sign-in: its kind, which says whose `sign_in` is. A ProxyBox from before
    /// PagerDuty's sign-ins leaves it out, and its sign-ins are GitHub's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

/// How ending a sign-in, forgotten or replaced, went on the service it was a sign-in to: on
/// GitHub, Google and Slack, which revoke; for PagerDuty, which cannot, ProxyBox forgetting
/// what it kept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignInEnd {
    pub state: SignInEndState,
    /// What did not go, for `lapsing` and `alive`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Where the sign-in was. A ProxyBox from before Google's sign-ins leaves it out: its
    /// sign-ins are GitHub's, or PagerDuty's where `DeletedSecret::kind` says so.
    #[serde(default)]
    pub service: SignInService,
}

/// The service a sign-in is to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignInService {
    #[default]
    Github,
    Google,
    Pagerduty,
    Slack,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignInEndState {
    /// No token of it works any more.
    Ended,
    /// Its refresh token works no more, but a user token of it could not be revoked: it
    /// lapses on its own, within eight hours. Of PagerDuty, which has no way to revoke a
    /// token: ProxyBox forgot what it kept, and the access tokens it was given lapse within a
    /// day; `reason` says how to end them sooner. Of Slack with token rotation: the refresh
    /// token, which never left ProxyBox, is forgotten, and a user token made from it before
    /// may still work, for twelve hours at most; `reason` says which. Never Google's.
    Lapsing,
    /// Its refresh token could not be used up (GitHub) or revoked (Google), or its user
    /// token could not be revoked (Slack), and may still work.
    Alive,
}

/// Signing in to GitHub, from `POST /v1/github/logins` on the user API: through which
/// `github-oauth-app`, and the name the resulting `github-user` secret is stored under.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartGithubLogin {
    /// `owner/name` of a `github-oauth-app` the person keeps or a group of theirs keeps.
    pub app: String,
    /// The secret's name; `github` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Where a sign-in is: waiting for the person to enter the code, done, or failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GithubLoginState {
    Waiting,
    Done,
    Failed,
}

/// A sign-in to GitHub, from `POST /v1/github/logins` and `GET /v1/github/logins/{id}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubLogin {
    pub id: String,
    pub state: GithubLoginState,
    /// What to enter at `verification_uri`.
    pub user_code: String,
    pub verification_uri: String,
    /// When the code stops being good.
    pub expires_at: Timestamp,
    /// `user:<you>/<name>`, where the sign-in is stored.
    pub secret: String,
    /// Who signed in, as GitHub knows them, once done.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<String>,
    /// Why it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Once done, when it replaced a sign-in stored under that name: how ending that one on
    /// GitHub went.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced: Option<SignInEnd>,
}

/// Signing in to Google, from `POST /v1/google/logins` on the user API: through which
/// `google-oauth-client`, for what, where Google is to send the person back, and the name
/// the resulting `google-user` secret is stored under.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartGoogleLogin {
    /// `owner/name` of a `google-oauth-client` the person keeps or a group of theirs keeps.
    pub client: String,
    /// The secret's name; `google` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The scopes to ask for, as `gmail.readonly` (short for
    /// `https://www.googleapis.com/auth/gmail.readonly`) or written out. `openid` and
    /// `email` are always asked for besides.
    pub scopes: Vec<String>,
    /// Where Google sends the person back: `http://127.0.0.1:<port>/<path>` or
    /// `http://[::1]:<port>/<path>`, where the CLI waits.
    pub redirect_uri: String,
}

/// Where a sign-in to Google is: waiting for the code Google gives the person, trading it
/// for tokens, done, or failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GoogleLoginState {
    Waiting,
    Exchanging,
    Done,
    Failed,
}

/// A sign-in to Google, from `POST /v1/google/logins`, `GET /v1/google/logins/{id}` and
/// `POST /v1/google/logins/{id}/code`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoogleLogin {
    pub id: String,
    pub state: GoogleLoginState,
    /// Where the person signs in, with everything Google needs to know.
    pub authorization_url: String,
    /// Where Google sends them back, as the sign-in was started with.
    pub redirect_uri: String,
    /// When the sign-in stops waiting for its code.
    pub expires_at: Timestamp,
    /// `user:<you>/<name>`, where the sign-in is stored.
    pub secret: String,
    /// Who signed in, once done: their address, or the ID Google has for them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// What Google allowed, once done, in short names where they have one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// What was asked for and not allowed, once done: left out on the consent screen.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<String>,
    /// Why it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The sign-in stored under the name before, and how ending it on Google went. One
    /// through a client of the same Cloud project is ended when this one starts, and
    /// forgotten however that went: Google keeps one grant for an account and a project, and
    /// ending it later would end this one too. One of another grant (another account, or
    /// another project) is ended once this one is stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced: Option<SignInEnd>,
    /// Whether `replaced` is the sign-in ended once this one was stored, rather than the one
    /// ended when this one started: one stored under the name meanwhile may be ended then,
    /// after another was ended at the start.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replaced_when_stored: bool,
}

/// Body of `POST /v1/google/logins/{id}/code`: what Google sent the person back with.
#[derive(Clone, Serialize, Deserialize)]
pub struct GoogleLoginCode {
    pub code: String,
    pub state: String,
}

impl std::fmt::Debug for GoogleLoginCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GoogleLoginCode").finish_non_exhaustive()
    }
}

/// Signing in to PagerDuty, from `POST /v1/pagerduty/logins` on the user API: through which
/// `pagerduty-app`, for what, and the name the resulting `pagerduty-user` secret is stored
/// under. PagerDuty sends the person back to the App's `redirect_uri`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartPagerdutyLogin {
    /// `owner/name` of a `pagerduty-app` the person keeps or a group of theirs keeps.
    pub app: String,
    /// The secret's name; `pagerduty` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The scopes to ask for, among the App's; all of the App's when empty. `openid` is
    /// always asked for besides.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// Ask only for scopes that read (`….read`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub readonly: bool,
}

/// Where a sign-in to PagerDuty is: waiting for the code PagerDuty gives the person, trading
/// it for tokens, done, or failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PagerdutyLoginState {
    Waiting,
    Exchanging,
    Done,
    Failed,
}

/// A sign-in to PagerDuty, from `POST /v1/pagerduty/logins`, `GET /v1/pagerduty/logins/{id}`
/// and `POST /v1/pagerduty/logins/{id}/code`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagerdutyLogin {
    pub id: String,
    pub state: PagerdutyLoginState,
    /// Where the person signs in, with everything PagerDuty needs to know.
    pub authorization_url: String,
    /// Where PagerDuty sends them back: the App's `redirect_uri`.
    pub redirect_uri: String,
    /// When the sign-in stops waiting for its code.
    pub expires_at: Timestamp,
    /// `user:<you>/<name>`, where the sign-in is stored.
    pub secret: String,
    /// Who signed in, once done: `alice@example.com on acme`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// What PagerDuty allowed, once done.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// What was asked for and not allowed, once done.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<String>,
    /// Why it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Body of `POST /v1/pagerduty/logins/{id}/code`: what PagerDuty sent the person back with.
#[derive(Clone, Serialize, Deserialize)]
pub struct PagerdutyLoginCode {
    pub code: String,
    pub state: String,
}

impl std::fmt::Debug for PagerdutyLoginCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PagerdutyLoginCode").finish_non_exhaustive()
    }
}

/// Signing in to Slack, from `POST /v1/slack/logins` on the user API: through which
/// `slack-oauth-app`, for what, and the name the resulting `slack-user` secret is stored
/// under. Slack sends the person back to the app's `redirect_uri`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartSlackLogin {
    /// `owner/name` of a `slack-oauth-app` the person keeps or a group of theirs keeps.
    pub app: String,
    /// The secret's name; `slack` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The user scopes to ask for, among the app's; all of the app's when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
}

/// Where a sign-in to Slack is: waiting for the code Slack gives the person, trading it for
/// a token, done, or failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SlackLoginState {
    Waiting,
    Exchanging,
    Done,
    Failed,
}

/// A sign-in to Slack, from `POST /v1/slack/logins`, `GET /v1/slack/logins/{id}` and
/// `POST /v1/slack/logins/{id}/code`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlackLogin {
    pub id: String,
    pub state: SlackLoginState,
    /// Where the person signs in, with everything Slack needs to know.
    pub authorization_url: String,
    /// Where Slack sends them back: the app's `redirect_uri`.
    pub redirect_uri: String,
    /// When the sign-in stops waiting for its code.
    pub expires_at: Timestamp,
    /// `user:<you>/<name>`, where the sign-in is stored.
    pub secret: String,
    /// Who signed in, once done: `U0123ABCDE on Acme`, their member ID and the workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// What the user token may do, once done: the scopes Slack gave it, all among the app's,
    /// which may hold more than was asked, those the person gave the app before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// What was asked for and not given, once done.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<String>,
    /// What was given and not asked for, once done: allowed before, which Slack keeps.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<String>,
    /// Whether, once done, the app has token rotation on: ProxyBox keeps a refresh token and
    /// makes user tokens from it, each lasting twelve hours.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rotating: bool,
    /// Why it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Once done, when it replaced a sign-in stored under that name with another token: how
    /// ending that one on Slack went.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced: Option<SignInEnd>,
}

/// Body of `POST /v1/slack/logins/{id}/code`: what Slack sent the person back with.
#[derive(Clone, Serialize, Deserialize)]
pub struct SlackLoginCode {
    pub code: String,
    pub state: String,
}

impl std::fmt::Debug for SlackLoginCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlackLoginCode").finish_non_exhaustive()
    }
}

/// A secret's value, from `GET /v1/secrets/{name}`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecretValue {
    pub name: String,
    pub kind: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
}

/// Answer of `PUT /v1/definitions`: what the store now holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefinitionsSummary {
    pub permission_sets: usize,
    pub users: usize,
    pub groups: usize,
    pub environments: usize,
}

/// Body of `POST /v1/requests/{id}/approve`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApproveRequest {
    /// The deciding user: needed with the operator's token, implied by a personal one (where
    /// another name is refused).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    /// How long the grants last from now. Omit for grants that do not expire, where allowed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<Span>,
}

/// Body of `POST /v1/requests/{id}/deny`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DenyRequest {
    /// As in [`ApproveRequest`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Body of `POST /v1/requests/{id}/revoke`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RevokeRequest {
    /// As in [`ApproveRequest`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

/// Body of `POST /v1/requests/{id}/approve` on the user API, where the deciding user is
/// whoever the tailnet says is calling: a `by` in the body is rejected, not ignored.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    /// How long the grants last from now. Omit for grants that do not expire, where allowed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<Span>,
}

/// Body of `POST /v1/requests/{id}/fill` on the user API: the value of the temporary secret
/// the request declares, which approves it. Given once; there is no giving another.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FillSecret {
    /// The value. Never given back but to the environment, and only where it was declared
    /// readable.
    pub value: String,
    /// How long it lasts from now, when shorter than the request asks; as long as it asks
    /// when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<Span>,
}

impl std::fmt::Debug for FillSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FillSecret")
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

/// Body of `POST /v1/requests/{id}/deny` on the user API; see [`Approval`] about `by`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Denial {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Machine-readable reason of a failed call. Clients must tolerate codes they do not know.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The body or a parameter could not be understood.
    InvalidRequest,
    /// The caller's address belongs to no environment.
    UnknownEnvironment,
    /// The admin API was called without its token, or with another.
    Unauthorized,
    /// The caller's device belongs to no user: nobody's, tagged, or a login the definitions
    /// do not name.
    UnknownPerson,
    UnknownRequest,
    /// The environment may not request one of the named permission sets.
    NotRequestable,
    /// The request is not in a state that allows the operation.
    NotPending,
    NotApproved,
    /// The request is not in force, so there is nothing to give back: not approved, or
    /// approved but past its expiry, among other things. The message says which.
    NotInForce,
    /// The deciding user is not the environment's approver.
    NotAnApprover,
    /// The environment has nobody who can decide its requests.
    NoApprover,
    /// The approval would last longer than the policy allows.
    ApprovalTooLong,
    /// No active grant covers the named secret.
    UnknownSecret,
    /// No skill of that name, or no such file in it.
    UnknownSkill,
    /// No CLI is distributed for that OS and architecture.
    UnknownTarget,
    /// A bare secret name matches secrets of several principals; the message lists them.
    AmbiguousSecret,
    /// The secret is granted but its value could not be produced.
    SecretUnavailable,
    /// The secret is granted, but only for ProxyBox to put into requests: its value is not
    /// handed out.
    SecretNotReadable,
    /// The owner already keeps a secret of that name, and making a key would replace it.
    SecretExists,
    /// ProxyBox does not sign this with the SSH key: not a login, or not one a set allows.
    SshRefused,
    /// The request declares a temporary secret, and is approved only by giving its value
    /// (`POST /v1/requests/{id}/fill` on the user API).
    ValueRequired,
    Internal,
    #[serde(other)]
    Unknown,
}

/// Body of every error response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Error {
    pub code: ErrorCode,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn roundtrip<T: Serialize + for<'de> Deserialize<'de>>(value: &T) -> Value {
        let json = serde_json::to_value(value).unwrap();
        let back: T = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(serde_json::to_value(&back).unwrap(), json);
        json
    }

    #[test]
    fn submit_request_wire_format() {
        let submit = SubmitRequest {
            items: vec![
                RequestedItem::Set("prod".into()),
                RequestedItem::Permission(Permission::Domain("*.npmjs.org".into())),
            ],
            reason: "deploy".into(),
            requested_for: Some("1h 30m".parse().unwrap()),
        };
        assert_eq!(
            roundtrip(&submit),
            json!({
                "items": [{"set": "prod"}, {"permission": {"domain": "*.npmjs.org"}}],
                "reason": "deploy",
                "requested_for": "PT1H30M",
            })
        );

        let minimal: SubmitRequest =
            serde_json::from_value(json!({"items": [{"set": "prod"}], "reason": ""})).unwrap();
        assert!(minimal.requested_for.is_none());
        let friendly: SubmitRequest =
            serde_json::from_value(json!({"items": [], "reason": "", "requested_for": "2d"}))
                .unwrap();
        assert_eq!(friendly.requested_for.unwrap().get_days(), 2);
    }

    #[test]
    fn http_permissions_omit_what_is_not_limited() {
        let limited = RequestedItem::Permission(Permission::Http {
            domain: "api.github.com".into(),
            methods: Some(vec!["GET".into()]),
            paths: None,
        });
        assert_eq!(
            roundtrip(&limited),
            json!({"permission": {"http": {"domain": "api.github.com", "methods": ["GET"]}}})
        );
    }

    #[test]
    fn secret_permissions_carry_a_scope_only_when_set() {
        let whole = RequestedItem::Permission(Permission::Secret {
            name: "github-token".into(),
            scope: BTreeMap::new(),
        });
        assert_eq!(
            roundtrip(&whole),
            json!({"permission": {"secret": {"name": "github-token"}}})
        );
        let scoped = RequestedItem::Permission(Permission::Secret {
            name: "user:alice/github-app".into(),
            scope: BTreeMap::from([("repositories".to_owned(), "nomeaning777/tot".to_owned())]),
        });
        assert_eq!(
            roundtrip(&scoped),
            json!({"permission": {"secret": {
                "name": "user:alice/github-app",
                "scope": {"repositories": "nomeaning777/tot"}
            }}})
        );
    }

    #[test]
    fn a_temporary_secret_is_declared_with_what_it_says_only() {
        let declared = RequestedItem::TemporarySecret {
            name: "temporary-pulumi".into(),
            readable: false,
            inject: vec![Injection {
                domain: "api.pulumi.com".into(),
                header: "Authorization".into(),
                format: Some("token {value}".into()),
            }],
        };
        assert_eq!(
            roundtrip(&declared),
            json!({"temporary_secret": {
                "name": "temporary-pulumi",
                "inject": [{"domain": "api.pulumi.com", "header": "Authorization", "format": "token {value}"}],
            }})
        );
        let read: RequestedItem = serde_json::from_value(
            json!({"temporary_secret": {"name": "temporary-db", "readable": true}}),
        )
        .unwrap();
        assert_eq!(
            read,
            RequestedItem::TemporarySecret {
                name: "temporary-db".into(),
                readable: true,
                inject: Vec::new(),
            }
        );
        assert_eq!(
            roundtrip(&RequestState::Released {
                at: "2026-11-05T10:30:00Z".parse().unwrap()
            }),
            json!({"state": "released", "at": "2026-11-05T10:30:00Z"})
        );
    }

    #[test]
    fn a_value_is_given_with_a_time_at_most_and_never_printed() {
        let fill: FillSecret =
            serde_json::from_value(json!({"value": "pul-abc", "expires_in": "1h"})).unwrap();
        assert_eq!(fill.value, "pul-abc");
        assert!(!format!("{fill:?}").contains("pul-abc"));
        assert!(
            serde_json::from_value::<FillSecret>(json!({"value": "x", "by": "alice"})).is_err()
        );
        assert_eq!(
            serde_json::to_value(ErrorCode::ValueRequired).unwrap(),
            json!("value_required")
        );
    }

    #[test]
    fn request_state_is_flattened_into_the_request() {
        let request = PermissionRequest {
            id: "r1".into(),
            environment: "dev".into(),
            owner: Some("user:alice".into()),
            items: vec![RequestedItem::Set("prod".into())],
            reason: "deploy".into(),
            requested_for: None,
            requested_at: "2026-11-05T10:00:00Z".parse().unwrap(),
            max_duration: Some("1h".parse().unwrap()),
            state: RequestState::Denied {
                by: "alice".into(),
                at: "2026-11-05T10:05:00Z".parse().unwrap(),
                denial_reason: Some("not now".into()),
            },
        };
        let json = roundtrip(&request);
        assert_eq!(
            json,
            json!({
                "id": "r1",
                "environment": "dev",
                "owner": "user:alice",
                "items": [{"set": "prod"}],
                "reason": "deploy",
                "requested_at": "2026-11-05T10:00:00Z",
                "max_duration": "PT1H",
                "state": "denied",
                "by": "alice",
                "at": "2026-11-05T10:05:00Z",
                "denial_reason": "not now",
            })
        );
        // Both reasons survive: the text has no duplicate keys.
        let text = serde_json::to_string(&request).unwrap();
        assert_eq!(text.matches("\"reason\"").count(), 1, "{text}");
        let back: PermissionRequest = serde_json::from_str(&text).unwrap();
        assert_eq!(back.reason, "deploy");
        assert!(
            matches!(back.state, RequestState::Denied { denial_reason: Some(r), .. } if r == "not now")
        );
    }

    #[test]
    fn unit_states_serialize_as_a_tag_only() {
        assert_eq!(
            serde_json::to_value(RequestState::Pending).unwrap(),
            json!({"state": "pending"})
        );
        assert_eq!(
            serde_json::to_value(RequestState::Expired).unwrap(),
            json!({"state": "expired"})
        );
    }

    #[test]
    fn unknown_error_codes_are_tolerated() {
        let error: Error =
            serde_json::from_value(json!({"code": "quota_exceeded", "message": "later"})).unwrap();
        assert_eq!(error.code, ErrorCode::Unknown);
        assert_eq!(
            serde_json::to_value(ErrorCode::NotAnApprover).unwrap(),
            json!("not_an_approver")
        );
        assert_eq!(
            serde_json::to_value(ErrorCode::NotInForce).unwrap(),
            json!("not_in_force")
        );
    }

    #[test]
    fn approve_body_defaults() {
        let approve: ApproveRequest = serde_json::from_value(json!({"by": "alice"})).unwrap();
        assert!(approve.expires_in.is_none());
        assert_eq!(
            serde_json::to_value(&approve).unwrap(),
            json!({"by": "alice"})
        );
    }

    #[test]
    fn the_adc_file_points_libraries_at_the_token_endpoint() {
        let file = AdcFile::new(
            "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x",
            "http://proxybox:8080/v1/gcp/token?role=deploy",
            Some("deployer@proj.iam.gserviceaccount.com"),
        );
        let json = serde_json::to_value(&file).unwrap();
        assert_eq!(json["type"], "external_account");
        assert_eq!(
            json["credential_source"]["url"],
            "http://proxybox:8080/v1/gcp/token?role=deploy"
        );
        assert_eq!(json["credential_source"]["format"]["type"], "json");
        assert_eq!(
            json["credential_source"]["format"]["subject_token_field_name"],
            "token"
        );
        assert_eq!(
            json["service_account_impersonation_url"],
            "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/deployer@proj.iam.gserviceaccount.com:generateAccessToken"
        );
        let plain = serde_json::to_value(AdcFile::new("aud", "url", None)).unwrap();
        assert!(plain.get("service_account_impersonation_url").is_none());
    }
}
