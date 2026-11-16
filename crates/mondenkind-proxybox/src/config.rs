//! The configuration file: how ProxyBox runs. What it enforces, the definitions, live in the
//! store and are written with a definitions file (see [`crate::definitions`]).
//!
//! ```toml
//! [dns]
//! listen = ["0.0.0.0:53"]
//! upstream = ["1.1.1.1:53", "1.0.0.1:53"]
//! # environment_domain = "env.mondenkind.internal"  # environments reach one another as <name>.<this>
//!
//! [http]
//! listen = ["0.0.0.0:3128"]               # forward proxy, for HTTP_PROXY-style clients
//! transparent_tls_listen = ["0.0.0.0:3443"]   # TLS redirected from port 443 (needs netfilter)
//! transparent_http_listen = ["0.0.0.0:3080"]  # HTTP redirected from port 80
//!
//! [requests]
//! pending_timeout = "1h"
//! default_max_duration = "1d"
//!
//! [api]
//! listen = ["0.0.0.0:8080"]          # for environments
//! admin_listen = ["127.0.0.1:9090"]  # for the operator; takes the token of admin_token_file
//! # admin_token_file = "/var/lib/mondenkind/admin.token"  # default: beside the state database
//!
//! # [api.admin_users]                 # people's own admin tokens: their decisions are theirs
//! # alice = "/etc/mondenkind/secrets/admin-alice"
//! dist_dir = "/usr/share/mondenkind/dist"  # CLI binaries served to environments, as <os>-<arch>/mondenkind
//!
//! [slack]                            # optional: approvals over Slack
//! bot_token_file = "/etc/mondenkind/slack-bot-token"   # xoxb-…
//! app_token_file = "/etc/mondenkind/slack-app-token"   # xapp-…, for Socket Mode
//!
//! [tailscale]                        # optional: ProxyBox on a tailnet
//! tailnet = "tail1234.ts.net"
//! oauth_client_id = "k0123456CNTRL"   # scope auth_keys, allowed `tag`
//! oauth_client_secret_file = "/etc/mondenkind/tailscale-oauth-secret"
//! tag = "tag:mondenkind"             # the nodes' tag; its ACL says who reaches them
//! environment_tag = "tag:mondenkind-env" # optional: the environments' nodes' tag, `tag` otherwise
//! hostname = "mondenkind"            # ProxyBox's node: the user API at http://mondenkind.tail1234.ts.net/
//! key_dir = "/var/lib/mondenkind/tailnet"  # the nodes' keys, one directory each
//! socket_dir = "/run/mondenkind/tailnet"  # where the tailnet daemon's sockets are (default)
//! udp_ports = "41700-41709"          # optional: one fixed UDP port per node, for direct connections
//! advertise_hosts = ["203.0.113.5"]  # optional: addresses that lead to those ports from outside
//!
//! [kubernetes]                       # optional: environments from a cluster's workloads
//! definitions = "/etc/mondenkind/definitions.toml"  # the file they are added to (`kubernetes` subcommand)
//! resync = "1m"                      # how often the cluster is listed afresh
//!
//! [issuer]                           # optional: ProxyBox signs tokens that say who an environment is
//! url = "https://proxybox.example.internal"    # the `iss` of the tokens
//! key_file = "/var/lib/mondenkind/issuer.p8"   # the signing key; made when missing
//!
//! [gcp]                              # optional, with [issuer]: tokens for GCP's workload identity federation
//! audience = "//iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/mondenkind/providers/proxybox"
//!
//! [audit]
//! retention = "180d"                 # how long the audit trail is kept (docs/audit.md)
//!
//! [ntp]
//! listen = ["0.0.0.0:123"]           # time for the environments, from ProxyBox's clock; none by default
//!
//! [secrets]
//! key_file = "/etc/mondenkind/secrets/secrets.key"  # seals owners' own secrets; none by default
//!
//! [jwt]                              # optional, with [issuer]: tokens for programs inside (`jwt` in a set)
//! token_lifetime = "10m"
//!
//! [state]
//! path = "/var/lib/mondenkind/proxybox.db"
//!
//! [tls]
//! ca_dir = "/var/lib/mondenkind"     # ca.key and ca.crt; created there when missing
//! ```
//!
//! Durations use units of hours and smaller, days and weeks (`"30m"`, `"1h 30m"`, `"7d"`,
//! `"2w"`); a day is always 24 hours. Months and years are not accepted.

use ipnet::Ipv4Net;
use std::net::SocketAddr;
use std::path::PathBuf;

use jiff::Span;
use mondenkind_core::RequestLimits;
use serde::Deserialize;

use crate::duration::{DurationError, span_to_duration};

/// Sections that belong in a definitions file, not here.
const DEFINITION_SECTIONS: [&str; 4] = ["permission_sets", "users", "groups", "environments"];

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("invalid TOML: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("[tailscale]: {0}")]
    Tailscale(String),
    #[error("[tcp]: {0}")]
    Tcp(String),
    #[error("[dns]: {0}")]
    Dns(String),
    #[error("[issuer]: {0}")]
    Issuer(String),
    #[error("[gcp]: {0}")]
    Gcp(String),
    #[error("[jwt]: {0}")]
    Jwt(String),
    #[error(
        "[{section}] is a definition; definitions live in the store, apply them with `mondenkind-proxybox apply <file>`"
    )]
    Definition { section: &'static str },
    #[error("{field}: {source}")]
    Duration {
        /// Where the duration was written, such as `requests: pending_timeout`.
        field: String,
        #[source]
        source: DurationError,
    },
}

/// The whole configuration file.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub http: HttpConfig,
    #[serde(default)]
    pub requests: RequestsConfig,
    /// Raw TCP to hosts granted with `tcp`.
    #[serde(default)]
    pub tcp: TcpConfig,
    #[serde(default)]
    pub api: ApiConfig,
    /// Approvals over Slack; omit to run without.
    #[serde(default)]
    pub slack: Option<SlackConfig>,
    /// ProxyBox on a tailnet; omit to run without.
    #[serde(default)]
    pub tailscale: Option<TailscaleConfig>,
    /// ProxyBox as an issuer of tokens that say who an environment is: the name it signs
    /// under and the key. `[gcp]` and the `jwt` grants of permission sets need it; omit to
    /// issue none.
    #[serde(default)]
    pub issuer: Option<IssuerConfig>,
    /// GCP through Workload Identity Federation: ProxyBox issues the environments OIDC
    /// tokens that a workload identity pool trusts; omit to run without.
    #[serde(default)]
    pub gcp: Option<GcpConfig>,
    /// Tokens for programs inside that check them, as permission sets grant them (`jwt`).
    #[serde(default)]
    pub jwt: Option<JwtConfig>,
    /// The audit trail (`docs/audit.md`).
    #[serde(default)]
    pub audit: AuditConfig,
    /// Time for the environments, from ProxyBox's clock.
    #[serde(default)]
    pub ntp: NtpConfig,
    /// Secrets their owners store through the user API (`docs/secrets.md`).
    #[serde(default)]
    pub secrets: SecretsConfig,
    /// Environments from the workloads of a Kubernetes cluster, kept in step by the
    /// `kubernetes` subcommand; omit to run without.
    #[serde(default)]
    pub kubernetes: Option<KubernetesConfig>,
    #[serde(default)]
    pub state: StateConfig,
    #[serde(default)]
    pub tls: TlsConfig,
}

/// The DNS server.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    /// Addresses to serve on, over both UDP and TCP.
    #[serde(default = "default_listen")]
    pub listen: Vec<SocketAddr>,
    /// Resolvers that allowed queries are forwarded to. At least one is required to run.
    #[serde(default)]
    pub upstream: Vec<SocketAddr>,
    /// The domain under which environments have names for one another:
    /// `<environment>.<domain>` is the environment, for those whose permission sets reach it
    /// (`environments`), on the ports it opens (`serve`). Names under it are ProxyBox's alone:
    /// none is asked of the resolvers, and no other grant covers one.
    #[serde(default = "default_environment_domain")]
    pub environment_domain: String,
}

fn default_listen() -> Vec<SocketAddr> {
    vec![SocketAddr::from(([0, 0, 0, 0], 53))]
}

fn default_environment_domain() -> String {
    crate::environment_names::DEFAULT_DOMAIN.to_owned()
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            upstream: Vec::new(),
            environment_domain: default_environment_domain(),
        }
    }
}

/// The HTTP(S) proxy.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HttpConfig {
    /// Addresses to accept proxy connections on. Empty disables the forward proxy.
    #[serde(default = "default_http_listen")]
    pub listen: Vec<SocketAddr>,
    /// Addresses receiving TLS connections the network redirected from port 443; the server
    /// name decides where they go. Empty, the default, disables it.
    #[serde(default)]
    pub transparent_tls_listen: Vec<SocketAddr>,
    /// Addresses receiving HTTP connections the network redirected from port 80; the Host
    /// header decides where they go. Empty, the default, disables it.
    #[serde(default)]
    pub transparent_http_listen: Vec<SocketAddr>,
}

fn default_http_listen() -> Vec<SocketAddr> {
    vec![SocketAddr::from(([0, 0, 0, 0], 3128))]
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            listen: default_http_listen(),
            transparent_tls_listen: Vec::new(),
            transparent_http_listen: Vec::new(),
        }
    }
}

/// Raw TCP to hosts granted with `tcp`, which carries no name: the DNS answers such names
/// with addresses from a range of ProxyBox's own, and the environment's network leads
/// connections to that range back to ProxyBox, which knows which name each address stands
/// for.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TcpConfig {
    /// The range the names are answered from. Nothing real may live there in the
    /// environments' networks; 198.18.0.0/16 (RFC 2544's benchmarking range) is reserved
    /// for that kind of use. Addresses once handed out are kept across restarts.
    #[serde(default = "default_tcp_addresses")]
    pub addresses: Ipv4Net,
    /// Addresses receiving connections the network redirected to ProxyBox from the range,
    /// when ProxyBox is the environments' gateway (the compose example): the original
    /// destination, read from the socket, names the host and port. Empty, the default,
    /// disables it; an environment that cannot route through ProxyBox runs
    /// `mondenkind relay` instead, which sends the same connections through the forward
    /// proxy.
    #[serde(default)]
    pub transparent_listen: Vec<SocketAddr>,
}

fn default_tcp_addresses() -> Ipv4Net {
    "198.18.0.0/16".parse().expect("a valid range")
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            addresses: default_tcp_addresses(),
            transparent_listen: Vec::new(),
        }
    }
}

/// The HTTP API.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    /// Addresses environments reach the API on. Empty disables it.
    #[serde(default = "default_api_listen")]
    pub listen: Vec<SocketAddr>,
    /// Addresses the operator reaches the admin API on, which takes the token of
    /// `admin_token_file`. It is plain HTTP: keep these private. Empty disables it.
    #[serde(default = "default_admin_listen")]
    pub admin_listen: Vec<SocketAddr>,
    /// The admin API's token, made there when missing (mode 0600). By default `admin.token`
    /// beside the state database; `apply` and `kubernetes` read it from there too.
    #[serde(default)]
    pub admin_token_file: Option<PathBuf>,
    /// People with admin tokens of their own, by user name, each read from its file: their
    /// decisions are theirs on the audit trail, where the operator's token says only what
    /// its caller claimed.
    #[serde(default)]
    pub admin_users: std::collections::BTreeMap<String, PathBuf>,
    /// Where the CLI binaries served to environments are, one per `<os>-<arch>/mondenkind`.
    /// A directory that is missing, or has no build for the asked target, answers 404.
    #[serde(default = "default_dist_dir")]
    pub dist_dir: PathBuf,
}

fn default_dist_dir() -> PathBuf {
    PathBuf::from("/usr/share/mondenkind/dist")
}

fn default_api_listen() -> Vec<SocketAddr> {
    vec![SocketAddr::from(([0, 0, 0, 0], 8080))]
}

fn default_admin_listen() -> Vec<SocketAddr> {
    vec![SocketAddr::from(([127, 0, 0, 1], 9090))]
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            listen: default_api_listen(),
            admin_listen: default_admin_listen(),
            admin_token_file: None,
            admin_users: std::collections::BTreeMap::new(),
            dist_dir: default_dist_dir(),
        }
    }
}

/// The Slack app.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SlackConfig {
    /// File holding the bot token (`xoxb-…`), which posts and updates messages.
    pub bot_token_file: PathBuf,
    /// File holding the app-level token (`xapp-…`), which opens Socket Mode connections.
    pub app_token_file: PathBuf,
    /// Asks Slack to drop connections every few minutes, to exercise reconnection.
    #[serde(default)]
    pub debug_reconnects: bool,
}

/// ProxyBox's presence on a Tailscale network.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TailscaleConfig {
    /// The tailnet's name, such as `tail1234.ts.net`, as the API knows it.
    pub tailnet: String,
    /// The OAuth client ProxyBox calls the API as. It needs the `auth_keys` scope and must
    /// be allowed to use `tag`.
    pub oauth_client_id: String,
    /// File holding the OAuth client's secret (`tskey-client-…`).
    pub oauth_client_secret_file: PathBuf,
    /// The tag ProxyBox's nodes are registered with; the tailnet's ACL on it says who
    /// reaches them.
    pub tag: String,
    /// The tag the environments' nodes are registered with instead, so that the ACL can
    /// tell them from ProxyBox's own node.
    #[serde(default)]
    pub environment_tag: Option<String>,
    /// ProxyBox's own node, where people reach the user API as `<hostname>.<tailnet>`.
    #[serde(default = "default_node_hostname")]
    pub hostname: String,
    /// Where the nodes keep their keys, one directory per node, so that they come back as
    /// themselves. The tailnet daemon's state directory.
    pub key_dir: PathBuf,
    /// The tailnet daemon ProxyBox runs: `mondenkind-tailnetd`, Tailscale's tsnet in a
    /// process of its own (`docs/tailscale.md`). A bare name is looked up on PATH.
    #[serde(default = "default_daemon")]
    pub daemon: PathBuf,
    /// Where ProxyBox and the daemon meet: three Unix sockets. Short, since a socket path is
    /// at most 108 bytes.
    #[serde(default = "default_socket_dir")]
    pub socket_dir: PathBuf,
    /// Whether what tsnet itself logs is forwarded to ProxyBox's log, at debug level.
    #[serde(default)]
    pub daemon_verbose: bool,
    /// The nodes' tunnel MTU; Tailscale's default, 1280, when unset. Lower it where the
    /// network to the peers drops packets of 1340 bytes (the MTU plus 60 bytes of headers):
    /// the sign is that small requests pass and large ones never arrive (`docs/tailscale.md`).
    pub mtu: Option<u16>,
    /// The port of the user API on ProxyBox's node.
    #[serde(default = "default_user_api_port")]
    pub user_api_port: u16,
    /// UDP ports for the nodes' own transports, one per node (ProxyBox's first), as
    /// `first-last`, so that a pod's host ports can lead to them; peers are then told to reach
    /// the nodes at `advertise_hosts` on their port. Omit for ephemeral ports, which from
    /// inside a pod means every connection goes through a relay.
    #[serde(default)]
    pub udp_ports: Option<PortRange>,
    /// Addresses that lead to the nodes' ports from outside: the pod's host, or a public
    /// address a port mapping forwards. `run --advertise-host` adds to these.
    #[serde(default)]
    pub advertise_hosts: Vec<std::net::IpAddr>,
}

fn default_daemon() -> PathBuf {
    PathBuf::from("mondenkind-tailnetd")
}

fn default_socket_dir() -> PathBuf {
    PathBuf::from("/run/mondenkind/tailnet")
}

/// A range of ports, written `first-last` or as one port.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

impl PortRange {
    pub fn contains(&self, port: u16) -> bool {
        (self.first..=self.last).contains(&port)
    }

    pub fn len(&self) -> usize {
        usize::from(self.last - self.first) + 1
    }

    pub fn is_empty(&self) -> bool {
        false
    }
}

impl std::fmt::Display for PortRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.first == self.last {
            write!(f, "{}", self.first)
        } else {
            write!(f, "{}-{}", self.first, self.last)
        }
    }
}

impl std::str::FromStr for PortRange {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let bad = || format!("{text:?} is not a port range such as \"41700-41709\"");
        let (first, last) = text
            .trim()
            .split_once('-')
            .unwrap_or((text.trim(), text.trim()));
        let first: u16 = first.trim().parse().map_err(|_| bad())?;
        let last: u16 = last.trim().parse().map_err(|_| bad())?;
        if first == 0 || last < first {
            return Err(bad());
        }
        Ok(PortRange { first, last })
    }
}

impl TryFrom<String> for PortRange {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

fn default_node_hostname() -> String {
    "mondenkind".to_owned()
}

fn default_user_api_port() -> u16 {
    80
}

/// The `kubernetes` subcommand: the definitions it builds on, and how often it looks again.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KubernetesConfig {
    /// The definitions file the cluster's environments are added to: everything but them.
    pub definitions: PathBuf,
    /// How often the cluster is listed afresh and the file re-read, besides following changes
    /// as they happen.
    #[serde(default = "default_resync")]
    pub resync: Span,
}

fn default_resync() -> Span {
    Span::new().minutes(1)
}

/// Limits on permission requests.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestsConfig {
    /// A pending request nobody decides within this time expires.
    #[serde(default = "default_pending_timeout")]
    pub pending_timeout: Span,
    /// Longest approval of a single permission proposed by the requester. Omit to allow
    /// approvals without expiry.
    #[serde(default)]
    pub default_max_duration: Option<Span>,
}

fn default_pending_timeout() -> Span {
    Span::new().hours(1)
}

impl Default for RequestsConfig {
    fn default() -> Self {
        Self {
            pending_timeout: default_pending_timeout(),
            default_max_duration: None,
        }
    }
}

/// ProxyBox as an issuer of tokens (`docs/jwt.md`, `docs/gcp.md`): one name and one key for
/// every token it signs; whom a token is for is its audience.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerConfig {
    /// The `iss` of the tokens, a URL as a name: what a workload identity pool's provider
    /// is configured with, and what programs inside pin. Nothing needs to be served there;
    /// the keys are printed by `issuer jwks` and served by ProxyBox's own APIs.
    pub url: String,
    /// The signing key, PKCS#8; made when missing. `/var/lib/mondenkind/issuer.p8` unless
    /// said.
    #[serde(default)]
    pub key_file: Option<PathBuf>,
}

/// Where the key is unless `[issuer]` says.
pub const DEFAULT_ISSUER_KEY_FILE: &str = "/var/lib/mondenkind/issuer.p8";
/// Where the key was while it was `[gcp]`'s: a key found there and not at the default is
/// the one a pool was given, and must be said rather than replaced.
pub const FORMER_ISSUER_KEY_FILE: &str = "/var/lib/mondenkind/gcp-issuer.p8";

/// GCP through Workload Identity Federation (`docs/gcp.md`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcpConfig {
    /// The `aud` of the tokens: the provider's resource name,
    /// `//iam.googleapis.com/projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`.
    pub audience: String,
    /// How long a token is good for, such as `10m`: long enough for the exchange at STS,
    /// which happens right away; a minute at least, an hour at most.
    #[serde(default = "default_token_lifetime")]
    pub token_lifetime: Span,
    /// Where the issuer's name was written before `[issuer]`; refused, saying where it
    /// went.
    #[serde(default)]
    pub issuer: Option<String>,
    /// Likewise the key.
    #[serde(default)]
    pub key_file: Option<PathBuf>,
}

/// Secrets their owners store through the user API, sealed with a key of ProxyBox's.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretsConfig {
    /// The key that seals them (32 bytes, base64), made there when missing. Keep it apart
    /// from the state database, whose backups would otherwise carry both. Omitted: owners
    /// store no secrets.
    #[serde(default)]
    pub key_file: Option<PathBuf>,
}

/// Time for the environments: an SNTP server answering with ProxyBox's clock, which the host
/// keeps. `mondenkind setup` points systemd-timesyncd at it when it listens on port 123.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NtpConfig {
    /// Addresses to answer on, over UDP, such as `0.0.0.0:123`. Empty (the default): none.
    #[serde(default)]
    pub listen: Vec<SocketAddr>,
}

/// The audit trail: how long it is kept.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// How long the trail's events and the secrets read are kept, such as `180d`; older ones
    /// are forgotten once a day. Requests keep their own history regardless.
    #[serde(default = "default_audit_retention")]
    pub retention: Span,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            retention: default_audit_retention(),
        }
    }
}

fn default_audit_retention() -> Span {
    Span::new().days(180)
}

/// Tokens for programs inside (`docs/jwt.md`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtConfig {
    /// How long a token is good for, such as `10m`; a minute at least, an hour at most. A
    /// token injected into a request is made for that request; one asked for is kept by
    /// whoever asked, and stays good this long after the grant behind it is gone.
    #[serde(default = "default_token_lifetime")]
    pub token_lifetime: Span,
}

fn default_token_lifetime() -> Span {
    Span::new().minutes(10)
}

/// The issuer as `check_issuer` found it: what to sign under, with which key, and for whom.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuerSettings {
    pub url: String,
    pub key_file: PathBuf,
    /// Whether `key_file` is the default rather than written.
    pub key_file_is_default: bool,
    /// How long tokens for programs inside are good for.
    pub jwt_lifetime: jiff::SignedDuration,
    pub gcp: Option<GcpSettings>,
}

/// The `[gcp]` section, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GcpSettings {
    pub audience: String,
    pub token_lifetime: jiff::SignedDuration,
}

/// Where the store lives.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StateConfig {
    /// The SQLite file holding definitions and requests. Created when missing.
    #[serde(default = "default_state_path")]
    pub path: PathBuf,
}

fn default_state_path() -> PathBuf {
    PathBuf::from("/var/lib/mondenkind/proxybox.db")
}

impl Default for StateConfig {
    fn default() -> Self {
        Self {
            path: default_state_path(),
        }
    }
}

/// The certificate authority for intercepted connections.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// Directory holding `ca.key` and `ca.crt`. A CA is created there when there is none.
    #[serde(default = "default_ca_dir")]
    pub ca_dir: PathBuf,
}

fn default_ca_dir() -> PathBuf {
    PathBuf::from("/var/lib/mondenkind")
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            ca_dir: default_ca_dir(),
        }
    }
}

impl Config {
    /// Where the admin API's token is: `[api] admin_token_file`, else `admin.token` beside
    /// the state database.
    pub fn admin_token_file(&self) -> PathBuf {
        self.api.admin_token_file.clone().unwrap_or_else(|| {
            self.state
                .path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("admin.token")
        })
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let table: toml::Table = toml::from_str(text)?;
        if let Some(section) = DEFINITION_SECTIONS
            .into_iter()
            .find(|section| table.contains_key(*section))
        {
            return Err(ConfigError::Definition { section });
        }
        Ok(table.try_into()?)
    }

    /// The limits on requests, as durations.
    /// The `[tailscale]` section's own consistency: advertised hosts need fixed ports, and
    /// split DNS routes need a name and a server.
    pub fn check_tailscale(&self) -> Result<(), ConfigError> {
        let Some(tailscale) = &self.tailscale else {
            return Ok(());
        };
        if tailscale.udp_ports.is_none() && !tailscale.advertise_hosts.is_empty() {
            return Err(ConfigError::Tailscale(
                "advertise_hosts needs udp_ports: peers are told an address and a port".to_owned(),
            ));
        }
        if tailscale.socket_dir.as_os_str().len() > 90 {
            return Err(ConfigError::Tailscale(format!(
                "socket_dir {} is too long for a Unix socket path",
                tailscale.socket_dir.display()
            )));
        }
        if let Some(mtu) = tailscale.mtu
            && !(576..=1280).contains(&mtu)
        {
            return Err(ConfigError::Tailscale(format!(
                "mtu {mtu} is out of range; 576 to 1280 (Tailscale's default and largest)"
            )));
        }
        Ok(())
    }

    /// The `[issuer]`, `[gcp]` and `[jwt]` sections' consistency, and what they come to:
    /// `None` when ProxyBox issues no tokens.
    pub fn check_issuer(&self) -> Result<Option<IssuerSettings>, ConfigError> {
        let lifetime = |field: &str, span: Span| {
            let lifetime = duration(field, span)?;
            let fits = lifetime >= jiff::SignedDuration::from_mins(1)
                && lifetime <= jiff::SignedDuration::from_hours(1);
            Ok::<_, ConfigError>(fits.then_some(lifetime))
        };
        if let Some(gcp) = &self.gcp
            && (gcp.issuer.is_some() || gcp.key_file.is_some())
        {
            return Err(ConfigError::Gcp(format!(
                "issuer and key_file have moved to [issuer], as url and key_file; \
                 to keep the key the pool was given, say where it is there \
                 ({FORMER_ISSUER_KEY_FILE} unless key_file said otherwise)"
            )));
        }
        let Some(issuer) = &self.issuer else {
            if self.gcp.is_some() {
                return Err(ConfigError::Gcp(
                    "needs [issuer]: the name and the key the tokens are signed with".to_owned(),
                ));
            }
            if self.jwt.is_some() {
                return Err(ConfigError::Jwt(
                    "needs [issuer]: the name and the key the tokens are signed with".to_owned(),
                ));
            }
            return Ok(None);
        };
        let url = &issuer.url;
        let is_url = (url.starts_with("https://") || url.starts_with("http://"))
            && !url.ends_with("//")
            && !url.contains(|c: char| c.is_whitespace() || c.is_control() || "?#".contains(c));
        if !is_url {
            return Err(ConfigError::Issuer(format!(
                "url {url:?} must be an http or https URL without a query"
            )));
        }
        let gcp = match &self.gcp {
            Some(gcp) => {
                if !url.starts_with("https://") {
                    return Err(ConfigError::Gcp(format!(
                        "the [issuer] url {url} must be an https URL; providers take no other"
                    )));
                }
                if !gcp.audience.starts_with("//iam.googleapis.com/projects/") {
                    return Err(ConfigError::Gcp(
                        "audience must be the provider's resource name, //iam.googleapis.com/projects/..."
                            .to_owned(),
                    ));
                }
                let token_lifetime = lifetime("gcp: token_lifetime", gcp.token_lifetime)?
                    .ok_or_else(|| {
                        ConfigError::Gcp(format!(
                            "token_lifetime {} is out of range; a minute to an hour",
                            gcp.token_lifetime
                        ))
                    })?;
                Some(GcpSettings {
                    audience: gcp.audience.clone(),
                    token_lifetime,
                })
            }
            None => None,
        };
        let jwt_span = self
            .jwt
            .as_ref()
            .map_or_else(default_token_lifetime, |jwt| jwt.token_lifetime);
        let jwt_lifetime = lifetime("jwt: token_lifetime", jwt_span)?.ok_or_else(|| {
            ConfigError::Jwt(format!(
                "token_lifetime {jwt_span} is out of range; a minute to an hour"
            ))
        })?;
        Ok(Some(IssuerSettings {
            url: url.clone(),
            key_file: issuer
                .key_file
                .clone()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_ISSUER_KEY_FILE)),
            key_file_is_default: issuer.key_file.is_none(),
            jwt_lifetime,
            gcp,
        }))
    }

    /// The names environments have for one another, under `[dns] environment_domain`: a
    /// domain name of two labels or more, so that it cannot take a whole top-level domain
    /// away from the names outside.
    pub fn environment_names(
        &self,
    ) -> Result<crate::environment_names::EnvironmentNames, ConfigError> {
        let domain = &self.dns.environment_domain;
        let names = crate::environment_names::EnvironmentNames::new(domain)
            .map_err(|error| ConfigError::Dns(format!("environment_domain {domain:?}: {error}")))?;
        if !names.domain().as_str().contains('.') {
            return Err(ConfigError::Dns(format!(
                "environment_domain {domain:?} is a single label; use a domain of your own, such as {}",
                crate::environment_names::DEFAULT_DOMAIN
            )));
        }
        Ok(names)
    }

    /// The `[tcp]` section's own consistency: the range must hold a few addresses, and must
    /// not be one the environments could really reach.
    pub fn check_tcp(&self) -> Result<(), ConfigError> {
        let range = self.tcp.addresses;
        if range.prefix_len() > 28 {
            return Err(ConfigError::Tcp(format!(
                "addresses {range} holds too few addresses; use a /28 or larger (198.18.0.0/16 by default)"
            )));
        }
        let network = range.network();
        if network.is_loopback()
            || network.is_multicast()
            || network.is_link_local()
            || network.is_broadcast()
            || range.prefix_len() < 8
        {
            return Err(ConfigError::Tcp(format!(
                "addresses {range} is not a range to hand out; use 198.18.0.0/16 or a private range nothing lives in"
            )));
        }
        Ok(())
    }

    /// How long the audit trail is kept.
    pub fn audit_retention(&self) -> Result<jiff::SignedDuration, ConfigError> {
        duration("audit: retention", self.audit.retention)
    }

    pub fn request_limits(&self) -> Result<RequestLimits, ConfigError> {
        Ok(RequestLimits {
            pending_timeout: duration("requests: pending_timeout", self.requests.pending_timeout)?,
            default_max_duration: self
                .requests
                .default_max_duration
                .map(|span| duration("requests: default_max_duration", span))
                .transpose()?,
        })
    }
}

/// Converts a configured span to a duration, naming `field` in the error.
fn duration(field: &str, span: Span) -> Result<jiff::SignedDuration, ConfigError> {
    span_to_duration(span).map_err(|source| ConfigError::Duration {
        field: field.to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;

    use super::*;

    const EXAMPLE: &str = r#"
[dns]
listen = ["127.0.0.1:5353", "[::1]:5353"]
upstream = ["1.1.1.1:53"]

[http]
listen = ["127.0.0.1:3128"]
transparent_tls_listen = ["127.0.0.1:3443"]
transparent_http_listen = ["127.0.0.1:3080"]

[requests]
pending_timeout = "30m"
default_max_duration = "1d"

[api]
listen = ["127.0.0.1:8080"]
admin_listen = []

[slack]
bot_token_file = "/run/secrets/slack-bot"
app_token_file = "/run/secrets/slack-app"

[state]
path = "/tmp/proxybox.db"

[tls]
ca_dir = "/tmp/ca"
"#;

    #[test]
    fn every_section_is_parsed() {
        let config = Config::parse(EXAMPLE).unwrap();
        assert_eq!(
            config.dns,
            DnsConfig {
                listen: vec![
                    "127.0.0.1:5353".parse().unwrap(),
                    "[::1]:5353".parse().unwrap()
                ],
                upstream: vec!["1.1.1.1:53".parse().unwrap()],
                environment_domain: "env.mondenkind.internal".to_owned(),
            }
        );
        assert_eq!(config.http.listen, vec!["127.0.0.1:3128".parse().unwrap()]);
        assert_eq!(
            config.http.transparent_tls_listen,
            vec!["127.0.0.1:3443".parse().unwrap()]
        );
        assert_eq!(
            config.http.transparent_http_listen,
            vec!["127.0.0.1:3080".parse().unwrap()]
        );
        assert_eq!(config.api.listen, vec!["127.0.0.1:8080".parse().unwrap()]);
        assert!(config.api.admin_listen.is_empty());
        assert_eq!(
            config.slack,
            Some(SlackConfig {
                bot_token_file: "/run/secrets/slack-bot".into(),
                app_token_file: "/run/secrets/slack-app".into(),
                debug_reconnects: false,
            })
        );
        assert_eq!(config.state.path, PathBuf::from("/tmp/proxybox.db"));
        assert_eq!(config.tls.ca_dir, PathBuf::from("/tmp/ca"));
        assert_eq!(
            config.request_limits().unwrap(),
            RequestLimits {
                pending_timeout: SignedDuration::from_mins(30),
                default_max_duration: Some(SignedDuration::from_hours(24)),
            }
        );
    }

    #[test]
    fn an_empty_file_has_defaults() {
        let config = Config::parse("").unwrap();
        assert_eq!(config.dns.listen, vec!["0.0.0.0:53".parse().unwrap()]);
        assert!(config.dns.upstream.is_empty());
        assert_eq!(config.http.listen, vec!["0.0.0.0:3128".parse().unwrap()]);
        assert!(config.http.transparent_tls_listen.is_empty());
        assert!(config.http.transparent_http_listen.is_empty());
        assert_eq!(config.api.listen, vec!["0.0.0.0:8080".parse().unwrap()]);
        assert_eq!(
            config.api.admin_listen,
            vec!["127.0.0.1:9090".parse().unwrap()]
        );
        assert!(config.slack.is_none());
        assert_eq!(
            config.state.path,
            PathBuf::from("/var/lib/mondenkind/proxybox.db")
        );
        assert_eq!(config.request_limits().unwrap(), RequestLimits::default());
        assert_eq!(config.tls.ca_dir, PathBuf::from("/var/lib/mondenkind"));
        let config = Config::parse("[http]\nlisten = []\n").unwrap();
        assert!(config.http.listen.is_empty());
    }

    #[test]
    fn request_limits_reject_bad_durations() {
        let error = Config::parse("[requests]\npending_timeout = \"1mo\"\n")
            .unwrap()
            .request_limits()
            .unwrap_err();
        assert!(
            matches!(error, ConfigError::Duration { ref field, .. } if field == "requests: pending_timeout"),
            "{error}"
        );
        let error = Config::parse("[requests]\ndefault_max_duration = \"0s\"\n")
            .unwrap()
            .request_limits()
            .unwrap_err();
        assert!(matches!(error, ConfigError::Duration { .. }), "{error}");
        assert!(matches!(
            Config::parse("[requests]\npending_timeout = \"soon\"\n").unwrap_err(),
            ConfigError::Toml(_)
        ));
    }

    #[test]
    fn unknown_keys_are_rejected() {
        for text in [
            "[other]\n",
            "[dns]\nupstreams = []",
            "[http]\nport = 3128",
            "[requests]\ntimeout = \"1h\"",
            "[api]\nadmin = []",
            "[state]\nfile = \"x\"",
            "[tls]\nca = \"x\"",
        ] {
            assert!(
                matches!(Config::parse(text), Err(ConfigError::Toml(_))),
                "{text}"
            );
        }
    }

    #[test]
    fn definitions_in_the_config_are_pointed_at_apply() {
        for section in DEFINITION_SECTIONS {
            let error = Config::parse(&format!("[{section}.x]\n")).unwrap_err();
            assert!(
                matches!(error, ConfigError::Definition { section: s } if s == section),
                "{error}"
            );
            assert!(error.to_string().contains("apply"), "{error}");
        }
    }

    #[test]
    fn environments_are_named_under_a_domain_of_two_labels_or_more() {
        let config = Config::parse("").unwrap();
        assert_eq!(config.dns.environment_domain, "env.mondenkind.internal");
        assert_eq!(
            config.environment_names().unwrap().domain().as_str(),
            "env.mondenkind.internal"
        );

        let config = Config::parse("[dns]\nenvironment_domain = \"Agents.Example.\"\n").unwrap();
        assert_eq!(
            config.environment_names().unwrap().domain().as_str(),
            "agents.example"
        );

        // Not a whole top-level domain, and nothing that is no domain name.
        for bad in ["internal", "com.", "", "agents example", ".example"] {
            let config =
                Config::parse(&format!("[dns]\nenvironment_domain = \"{bad}\"\n")).unwrap();
            let error = config.environment_names().unwrap_err();
            assert!(matches!(error, ConfigError::Dns(_)), "{bad}: {error}");
            assert!(error.to_string().starts_with("[dns]: "), "{error}");
        }
    }

    #[test]
    fn tcp_addresses_default_to_the_benchmarking_range_and_are_checked() {
        let config = Config::parse("").unwrap();
        assert_eq!(config.tcp.addresses.to_string(), "198.18.0.0/16");
        assert!(config.tcp.transparent_listen.is_empty());
        config.check_tcp().unwrap();

        let config = Config::parse(
            "[tcp]\naddresses = \"10.200.0.0/24\"\ntransparent_listen = [\"0.0.0.0:3940\"]\n",
        )
        .unwrap();
        config.check_tcp().unwrap();
        assert_eq!(config.tcp.transparent_listen.len(), 1);

        for range in ["198.18.0.0/30", "127.0.0.0/16", "224.0.0.0/16", "0.0.0.0/0"] {
            let config = Config::parse(&format!("[tcp]\naddresses = \"{range}\"\n")).unwrap();
            assert!(config.check_tcp().is_err(), "{range}");
        }
    }

    #[test]
    fn udp_ports_are_a_range_or_one_port() {
        let range = |text: &str| text.parse::<PortRange>();
        assert_eq!(
            range("41700-41709").unwrap(),
            PortRange {
                first: 41700,
                last: 41709
            }
        );
        assert_eq!(
            range(" 41700 ").unwrap(),
            PortRange {
                first: 41700,
                last: 41700
            }
        );
        assert_eq!(range("41700-41709").unwrap().len(), 10);
        assert_eq!(range("41700-41709").unwrap().to_string(), "41700-41709");
        for bad in ["0", "41709-41700", "a-b", "", "41700-"] {
            assert!(range(bad).is_err(), "{bad:?}");
        }
        let config = Config::parse(
            "[tailscale]\ntailnet = \"t.ts.net\"\noauth_client_id = \"k\"\noauth_client_secret_file = \"/s\"\n\
             tag = \"tag:m\"\nkey_dir = \"/k\"\nudp_ports = \"41700-41709\"\nadvertise_hosts = [\"203.0.113.5\"]\n",
        )
        .unwrap();
        let tailscale = config.tailscale.as_ref().unwrap();
        assert_eq!(
            tailscale.udp_ports,
            Some(PortRange {
                first: 41700,
                last: 41709
            })
        );
        assert_eq!(
            tailscale.advertise_hosts,
            ["203.0.113.5".parse::<std::net::IpAddr>().unwrap()]
        );
        config.check_tailscale().unwrap();
        // Hosts without ports are a mistake: peers are told an address and a port.
        let config = Config::parse(
            "[tailscale]\ntailnet = \"t.ts.net\"\noauth_client_id = \"k\"\noauth_client_secret_file = \"/s\"\n\
             tag = \"tag:m\"\nkey_dir = \"/k\"\nadvertise_hosts = [\"203.0.113.5\"]\n",
        )
        .unwrap();
        assert!(matches!(
            config.check_tailscale(),
            Err(ConfigError::Tailscale(_))
        ));
        assert!(Config::parse("[tailscale]\nudp_ports = \"x\"\n").is_err());
    }

    #[test]
    fn the_issuer_and_what_it_signs_for_are_checked() {
        let base = "[dns]\nupstream = [\"1.1.1.1:53\"]\n";
        let issuer = "[issuer]\nurl = \"https://proxybox.example\"\n";
        let audience = "audience = \"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x\"";
        let ten = jiff::SignedDuration::from_mins(10);

        // Nothing said: no tokens.
        assert_eq!(Config::parse(base).unwrap().check_issuer().unwrap(), None);
        // The issuer alone signs for programs inside, at the default lifetime and key.
        let settings = Config::parse(&format!("{base}{issuer}"))
            .unwrap()
            .check_issuer()
            .unwrap()
            .unwrap();
        assert_eq!(settings.url, "https://proxybox.example");
        assert_eq!(settings.key_file, PathBuf::from(DEFAULT_ISSUER_KEY_FILE));
        assert!(settings.key_file_is_default);
        assert_eq!(settings.jwt_lifetime, ten);
        assert_eq!(settings.gcp, None);
        // With GCP and a lifetime and key of its own.
        let settings = Config::parse(&format!(
            "{base}[issuer]\nurl = \"https://proxybox.example\"\nkey_file = \"/keys/issuer.pem\"\n[gcp]\n{audience}\n[jwt]\ntoken_lifetime = \"5m\"\n"
        ))
        .unwrap()
        .check_issuer()
        .unwrap()
        .unwrap();
        assert_eq!(settings.key_file, PathBuf::from("/keys/issuer.pem"));
        assert!(!settings.key_file_is_default);
        assert_eq!(settings.jwt_lifetime, jiff::SignedDuration::from_mins(5));
        let gcp = settings.gcp.unwrap();
        assert!(gcp.audience.starts_with("//iam.googleapis.com/projects/1/"));
        assert_eq!(gcp.token_lifetime, ten);
        // An http issuer is a name programs inside can pin, and can fetch the keys from.
        assert!(
            Config::parse(&format!(
                "{base}[issuer]\nurl = \"http://proxybox.internal:8080\"\n"
            ))
            .unwrap()
            .check_issuer()
            .unwrap()
            .is_some()
        );

        let wrong = |text: String| Config::parse(&text).unwrap().check_issuer().unwrap_err();
        for url in [
            "proxybox.example",
            "https://proxybox.example/?a=b",
            "ftp://x",
        ] {
            assert!(
                matches!(
                    wrong(format!("{base}[issuer]\nurl = \"{url}\"\n")),
                    ConfigError::Issuer(_)
                ),
                "{url}"
            );
        }
        // GCP: an https issuer, the provider's name, a lifetime in range, and an issuer at all.
        for (text, what) in [
            (
                format!("{base}[issuer]\nurl = \"http://proxybox.example\"\n[gcp]\n{audience}\n"),
                "http issuer",
            ),
            (
                format!("{base}{issuer}[gcp]\naudience = \"projects/1\"\n"),
                "audience",
            ),
            (
                format!("{base}{issuer}[gcp]\n{audience}\ntoken_lifetime = \"2h\"\n"),
                "lifetime",
            ),
            (format!("{base}[gcp]\n{audience}\n"), "no issuer"),
        ] {
            assert!(matches!(wrong(text), ConfigError::Gcp(_)), "{what}");
        }
        // Where the issuer used to be written: refused, saying where it went.
        for old in [
            "issuer = \"https://proxybox.example\"",
            "key_file = \"/var/lib/mondenkind/gcp-issuer.p8\"",
        ] {
            let error = wrong(format!("{base}{issuer}[gcp]\n{audience}\n{old}\n"));
            assert!(
                matches!(&error, ConfigError::Gcp(message) if message.contains("moved to [issuer]")),
                "{error}"
            );
        }
        for (text, what) in [
            (
                format!("{base}[jwt]\ntoken_lifetime = \"5m\"\n"),
                "no issuer",
            ),
            (
                format!("{base}{issuer}[jwt]\ntoken_lifetime = \"30s\"\n"),
                "lifetime",
            ),
        ] {
            assert!(matches!(wrong(text), ConfigError::Jwt(_)), "{what}");
        }
    }
}
