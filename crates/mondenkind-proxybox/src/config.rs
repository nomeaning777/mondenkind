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
//! [[forward]]                        # optional, repeatable: a port that leads into an environment
//! listen = "0.0.0.0:2200"            # only its operator is to reach it (docs/local.md)
//! to = "10.90.0.10:22"
//!
//! [upstreams.kubernetes]             # optional: a host on a private network, under a name of
//!                                    # ProxyBox's own (docs/upstreams.md)
//! name = "kubernetes.mondenkind.internal"  # what environments reach it as, over HTTPS
//! in_cluster = true                  # the cluster ProxyBox runs in: its API server, its CA
//! # address = "10.43.0.1:443"         # or where it is, never resolved,
//! # ca_file = "/etc/mondenkind/cluster-ca.crt"  # the certificates it is known by, and no others,
//! # server_name = "kubernetes.default.svc"      # and the name its certificate is for
//!
//! [requests]
//! pending_timeout = "1h"
//! default_max_duration = "1d"
//! temporary_secret_max_duration = "24h"  # longest a temporary secret is declared for (the default)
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
//! # [matrix]                         # optional, instead of [slack]: approvals over Matrix
//! # homeserver = "https://matrix.example.org"
//! # user = "@mondenkind:example.org"   # an account of the bot's own
//! # password_file = "/etc/mondenkind/matrix-password"
//! # state_dir = "/var/lib/mondenkind/matrix"  # its session and keys (0700); back it up
//! # recovery_key_file = "/etc/mondenkind/matrix-recovery-key"  # optional: the account's recovery
//! #                                  # key, which the bot signs its device with
//!
//! [tailscale]                        # optional: ProxyBox on a tailnet
//! tailnet = "tail1234.ts.net"
//! oauth_client_id = "k0123456CNTRL"   # scope auth_keys, allowed `tag`
//! oauth_client_secret_file = "/etc/mondenkind/tailscale-oauth-secret"
//! tag = "tag:mondenkind"             # the nodes' tag; its ACL says who reaches them
//! environment_tag = "tag:mondenkind-env" # optional: the environments' nodes' tag, `tag` otherwise
//! environment_extra_tags = ["tag:team-a"] # optional: more tags an environment's node may carry
//! hostname = "mondenkind"            # ProxyBox's node: the user API at http://mondenkind.tail1234.ts.net/
//! key_dir = "/var/lib/mondenkind/tailnet"  # the nodes' keys, one directory each
//! socket_dir = "/run/mondenkind/tailnet"  # where the tailnet daemon's sockets are (default)
//! udp_ports = "41700-41709"          # optional: one fixed UDP port per node, for direct connections
//! advertise_hosts = ["203.0.113.5"]  # optional: addresses that lead to those ports from outside
//! egress_tag = "tag:mondenkind-egress" # optional: the egress nodes' tag, `tag` otherwise
//!
//! [tailscale.egress.jp]              # optional: a way out to the internet through an exit node
//! exit_node = "jp-exit"              # the exit node's MagicDNS name
//! exit_node_tag = "tag:exit"         # optional: only a device with this tag is taken for it
//! proxy_listen = ["0.0.0.0:3129"]    # optional: a forward proxy whose connections all go out here
//!
//! [kubernetes]                       # optional: environments from a cluster's workloads
//! definitions = "/etc/mondenkind/definitions.toml"  # the file they are added to (`kubernetes` subcommand)
//! definitions_config_map = "proxybox-config"  # optional: the ConfigMap the file is mounted from,
//!                                    # read and followed through the API instead, at once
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
//! [warpgate]                         # optional: a Warpgate bastion (`warpgate` in a set)
//! url = "https://warpgate.example.com:8888"       # its web address, where its API is
//! token_file = "/etc/mondenkind/warpgate-token"   # an API token of a user of few admin rights
//! ca_file = "/etc/mondenkind/warpgate.pem"        # optional: its own certificate, or its authority's
//! user_prefix = "mk"                 # what ProxyBox's users there are named after: mk.user.alice.dev
//! via_tailnet = false                # optional, with [tailscale]: call it from ProxyBox's node instead
//!
//! [warpgate.ssh]                     # with [warpgate]: where environments log in to it over SSH
//! host = "warpgate.example.com"
//! port = 2222                        # the default, which is Warpgate's own
//! host_keys = ["ssh-ed25519 AAAA..."]  # as `ssh-keyscan -p 2222 warpgate.example.com` prints them after the name
//! any_client = false                 # optional: sign for SSH clients that do not prove which server they talk to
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
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use jiff::Span;
use mondenkind_core::RequestLimits;
use serde::Deserialize;

use crate::duration::{DurationError, span_to_duration};
use crate::warpgate_login::{Bastion, DEFAULT_PORT};
use crate::warpgate_names::{DEFAULT_USER_PREFIX, UserPrefix};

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
    #[error("[warpgate]: {0}")]
    Warpgate(String),
    #[error("[matrix]: {0}")]
    Matrix(String),
    #[error("[[forward]] {listen}: {detail}")]
    Forward { listen: SocketAddr, detail: String },
    #[error("[upstreams.{name}]: {detail}")]
    Upstream { name: String, detail: String },
    #[error(
        "[slack] and [matrix] are both configured; requests are decided over one of them, so keep one"
    )]
    TwoApprovalChannels,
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
    /// Ports of ProxyBox's own that lead into environments, for whoever runs it next to
    /// them ([`crate::forward`]).
    #[serde(default)]
    pub forward: Vec<ForwardConfig>,
    /// Hosts on private networks that environments reach under names of ProxyBox's own,
    /// by the section's name (`docs/upstreams.md`).
    #[serde(default)]
    pub upstreams: BTreeMap<String, UpstreamConfig>,
    #[serde(default)]
    pub api: ApiConfig,
    /// Approvals over Slack; omit to run without.
    #[serde(default)]
    pub slack: Option<SlackConfig>,
    /// Approvals over Matrix, instead of Slack; omit to run without.
    #[serde(default)]
    pub matrix: Option<MatrixConfig>,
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
    /// A Warpgate bastion, where the roles of permission sets (`warpgate`) are held; omit
    /// to run without.
    #[serde(default)]
    pub warpgate: Option<WarpgateConfig>,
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

/// A port that leads into an environment.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ForwardConfig {
    /// Where ProxyBox listens. Whoever reaches it is let through, environments apart: only
    /// the operator is to reach it, as through a port published on the host's loopback.
    pub listen: SocketAddr,
    /// Where connections are led, such as `10.90.0.10:22`. It need not be an environment's
    /// address when ProxyBox starts; connections made while it is none are refused.
    pub to: SocketAddr,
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

/// A host on a private network that environments reach under a name of ProxyBox's own,
/// over HTTPS that ProxyBox terminates and speaks again to the host: at an address that is
/// never resolved, verified with certificates of its own alone (`docs/upstreams.md`).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    /// The name environments reach it as, `kubernetes.mondenkind.internal`: answered from
    /// `[tcp] addresses` by the DNS, and granted as any host is.
    pub name: String,
    /// The API server of the Kubernetes cluster ProxyBox runs in, as its pod knows it: the
    /// address of `KUBERNETES_SERVICE_HOST` and `KUBERNETES_SERVICE_PORT`, the service
    /// account's `ca.crt`, and `kubernetes.default.svc` for the name, unless `ca_file` or
    /// `server_name` say otherwise. Instead of `address`.
    #[serde(default)]
    pub in_cluster: bool,
    /// Where the host is, `10.43.0.1:443`: an address and a port, never a name to resolve.
    #[serde(default)]
    pub address: Option<SocketAddr>,
    /// The certificates (PEM) the host's own is verified with, and the only ones: the
    /// system's are not, and these verify no other host. Needed with `address`.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// The name the host's certificate is for, and that is sent in SNI, when it is not
    /// `name`: `kubernetes.default.svc`, say. A name, or an address.
    #[serde(default)]
    pub server_name: Option<String>,
    /// Whether a request may switch the connection to WebSocket or SPDY/3.1, as kubectl's
    /// `exec`, `attach` and `port-forward` do: decided and written to as any request, then
    /// relayed both ways unseen. Off, the `Upgrade` header goes, as it does for any other host.
    #[serde(default)]
    pub upgrade: bool,
}

/// Where the service account's files are in a pod.
pub const IN_CLUSTER_CA_FILE: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";
/// The name the API server's certificate is for in every cluster.
pub const IN_CLUSTER_SERVER_NAME: &str = "kubernetes.default.svc";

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

/// The Matrix bot that approvals go over (`docs/matrix.md`).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MatrixConfig {
    /// The homeserver's address, where its client API is: `https://matrix.example.org`.
    pub homeserver: String,
    /// The bot's user id, `@mondenkind:example.org`: an account of its own.
    pub user: String,
    /// File holding the account's password.
    pub password_file: PathBuf,
    /// Where the bot keeps its session and its device's keys, among them the account's
    /// cross-signing keys when the bot set them up: kept nowhere else, and backed up as the
    /// password is. Made, readable by ProxyBox's user alone, when it is not there.
    pub state_dir: PathBuf,
    /// File holding the account's recovery key (or the passphrase set up in its place), with
    /// which the bot takes the account's cross-signing keys from the homeserver's secret
    /// storage and signs its own device: so it does whoever set the account up, and after
    /// `state_dir` is lost. Without it, the bot signs its device only with keys it made.
    #[serde(default)]
    pub recovery_key_file: Option<PathBuf>,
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
    /// tell them from ProxyBox's own node. What the ACL lets it reach is the most any
    /// environment reaches on the tailnet: their connections there go from their own nodes.
    #[serde(default)]
    pub environment_tag: Option<String>,
    /// The tags an environment's node may carry besides `environment_tag`, as its definition
    /// (`tailnet.tags`) or its workload's annotation (`mondenkind/tailnet-tags`) asks: so
    /// that the ACL can let some environments reach more than the others. None by default;
    /// never `tag`. Each must be owned by `tag` in the ACL's `tagOwners`, or its keys are
    /// not minted.
    #[serde(default)]
    pub environment_extra_tags: Vec<String>,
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
    /// The tag the egress nodes are registered with instead of `tag`, so that the ACL can let
    /// them, and nothing else of ProxyBox's, out to the internet (`autogroup:internet`).
    #[serde(default)]
    pub egress_tag: Option<String>,
    /// Egresses, by name: ways out to the internet through the tailnet's exit nodes, which
    /// the definitions give environments (`egress`). Each has a node of its own,
    /// `<hostname>-egress-<name>`, that uses the exit node.
    #[serde(default)]
    pub egress: BTreeMap<String, EgressConfig>,
}

/// A way out to the internet through one of the tailnet's exit nodes.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EgressConfig {
    /// The exit node, by its MagicDNS name as `tailscale set --exit-node` takes it: the
    /// device name (`jp-exit`) or the whole name. A device of that name that offers to be an
    /// exit node, and is approved as one, is taken; when the name passes to another such
    /// device, that one is.
    pub exit_node: String,
    /// A tag the exit node must carry; without it, any device of that name is taken.
    #[serde(default)]
    pub exit_node_tag: Option<String>,
    /// Addresses of a forward proxy whose every connection goes out through this egress,
    /// for clients that cannot name it otherwise (`docs/egress.md`).
    #[serde(default)]
    pub proxy_listen: Vec<SocketAddr>,
}

/// The node of egress `name`, for ProxyBox's node `hostname`: `mondenkind-egress-jp`.
pub fn egress_hostname(hostname: &str, name: &str) -> String {
    format!("{hostname}-egress-{name}")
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
    /// The ConfigMap `definitions` is mounted from. When it is named, the definitions are
    /// read from its key of the file's name through the cluster's API, and a change there is
    /// followed at once, rather than from the file, which the kubelet refreshes only up to a
    /// minute or so after the ConfigMap changed.
    #[serde(default)]
    pub definitions_config_map: Option<ConfigMapRef>,
    /// How often the cluster is listed afresh and the file re-read, besides following changes
    /// as they happen.
    #[serde(default = "default_resync")]
    pub resync: Span,
}

fn default_resync() -> Span {
    Span::new().minutes(1)
}

/// A ConfigMap, as `name` or `namespace/name`. Without a namespace it is the one the
/// sidecar runs in (the kubeconfig's, outside the cluster).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct ConfigMapRef {
    pub namespace: Option<String>,
    pub name: String,
}

impl std::fmt::Display for ConfigMapRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.namespace {
            Some(namespace) => write!(f, "{namespace}/{}", self.name),
            None => f.write_str(&self.name),
        }
    }
}

impl std::str::FromStr for ConfigMapRef {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let bad = || format!("{text:?} is not a ConfigMap's `name` or `namespace/name`");
        // Kubernetes' names of namespaces and of ConfigMaps: lowercase letters, digits, `-`
        // and `.`, beginning and ending with a letter or a digit.
        let is_name = |part: &str| {
            let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
            part.len() <= 253
                && part.bytes().next().is_some_and(plain)
                && part.bytes().last().is_some_and(plain)
                && part.bytes().all(|b| plain(b) || b == b'-' || b == b'.')
        };
        let (namespace, name) = match text.split_once('/') {
            Some((namespace, name)) => (Some(namespace), name),
            None => (None, text),
        };
        if !is_name(name) || namespace.is_some_and(|namespace| !is_name(namespace)) {
            return Err(bad());
        }
        Ok(ConfigMapRef {
            namespace: namespace.map(str::to_owned),
            name: name.to_owned(),
        })
    }
}

impl TryFrom<String> for ConfigMapRef {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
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
    /// Longest an environment may declare a temporary secret for, and so the longest one
    /// lasts (`docs/secrets.md`); 24 hours unless said.
    #[serde(default = "default_temporary_secret_max_duration")]
    pub temporary_secret_max_duration: Span,
}

fn default_pending_timeout() -> Span {
    Span::new().hours(1)
}

fn default_temporary_secret_max_duration() -> Span {
    Span::new().hours(24)
}

impl Default for RequestsConfig {
    fn default() -> Self {
        Self {
            pending_timeout: default_pending_timeout(),
            default_max_duration: None,
            temporary_secret_max_duration: default_temporary_secret_max_duration(),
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

/// A Warpgate bastion (`warpgate` in permission sets): ProxyBox is to keep a user there for
/// each environment that holds one of its roles.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WarpgateConfig {
    /// Where its web interface is, `https://warpgate.example.com:8888`: its API is called
    /// there, with the token. An https address and nothing after it.
    pub url: String,
    /// File holding an API token of a Warpgate user kept for ProxyBox, whose admin role
    /// holds `users_create`, `users_edit`, `users_delete` and `access_roles_assign` and
    /// nothing else. That user makes the token itself, signed in to Warpgate, and every
    /// such token has an end: a new one goes into the file before then, and is read when
    /// ProxyBox starts.
    pub token_file: PathBuf,
    /// File of certificates (PEM) to know Warpgate by, in place of the public authorities:
    /// the certificate it made for itself (`tls.certificate.pem` in its data directory), or
    /// that of the authority that signed its own. Omitted: the authorities the system
    /// knows. Either way the name in `url` has to be one the certificate is for, and the
    /// one Warpgate makes for itself is for `localhost` and `warpgate.local`.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// What the names of the users ProxyBox makes there begin with: alice's environment
    /// `dev` is `mk.user.alice.dev`, the group infra's `builder-1` is
    /// `mk.group.infra.builder-1`. Lowercase ASCII letters, digits and `-`, as an
    /// identifier. Two ProxyBoxes that share a Warpgate need a prefix each, or their
    /// users' names would be the same.
    #[serde(default = "default_user_prefix")]
    pub user_prefix: String,
    /// Call `url` from ProxyBox's own tailnet node (`[tailscale] hostname`), which resolves
    /// its name on the tailnet, instead of from the host's network: for a Warpgate the
    /// tailnet reaches, at a MagicDNS name, a name under the tailnet's split DNS, or a
    /// tailnet address. Needs `[tailscale]`. TLS is as without it, for the name in `url`.
    /// The environments' logins never come from that node: where `[warpgate.ssh] host` is a
    /// name on the tailnet, each environment's come from its own node.
    #[serde(default)]
    pub via_tailnet: bool,
    /// Where environments log in to it over SSH (`[warpgate.ssh]`). The section has to be
    /// there with `[warpgate]`: a user ProxyBox keeps at Warpgate is one for an
    /// environment to log in as, which takes knowing where, and by which host keys.
    #[serde(default)]
    pub ssh: Option<WarpgateSshConfig>,
}

fn default_user_prefix() -> String {
    DEFAULT_USER_PREFIX.to_owned()
}

/// Where environments log in to Warpgate over SSH, and what they know the server by. A
/// login is signed with the key ProxyBox holds for an environment's user only when it is
/// to this server.
///
/// It is also what an environment that holds a role at Warpgate may reach for that: the
/// name is looked up and the port connected to, over raw TCP, by whoever holds a role and
/// by nobody else on the strength of this section. The host is reached as any host is.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WarpgateSshConfig {
    /// The server's exact name, as the environments are to reach it. Not taken from `url`:
    /// that is where ProxyBox finds Warpgate's web interface, which may be elsewhere.
    pub host: String,
    /// Its port; 2222 where omitted, which is what Warpgate listens on for SSH unless it is
    /// set up otherwise. A role opens the way to this port of the host and to no other.
    #[serde(default = "default_warpgate_ssh_port")]
    pub port: u16,
    /// Its public host keys, `ssh-ed25519 AAAA...`, as `ssh-keyscan` prints them after the
    /// name: what the environments trust it by, and what a login is tied to. Warpgate's API
    /// does not tell them.
    pub host_keys: Vec<String>,
    /// Sign for clients that do not prove which server they talk to (anything but
    /// OpenSSH 8.9 and later): only the login name is checked then.
    #[serde(default)]
    pub any_client: bool,
}

fn default_warpgate_ssh_port() -> u16 {
    DEFAULT_PORT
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
        if let Some(tag) = &tailscale.egress_tag
            && !tag.starts_with("tag:")
        {
            return Err(ConfigError::Tailscale(format!(
                "egress_tag {tag:?} does not begin with tag:"
            )));
        }
        for tag in &tailscale.environment_extra_tags {
            // In lower case, as Tailscale reads it, and as ProxyBox compares it.
            let normalized = mondenkind_tailnet::normalize_tag(tag).map_err(|reason| {
                ConfigError::Tailscale(format!("environment_extra_tags: {tag:?}: {reason}"))
            })?;
            if normalized == tailscale.tag.to_ascii_lowercase() {
                return Err(ConfigError::Tailscale(format!(
                    "environment_extra_tags: {tag} is `tag`, ProxyBox's own: an environment's node carrying it would be ProxyBox's to the ACL"
                )));
            }
        }
        let mut proxy_listen: BTreeMap<SocketAddr, &str> = BTreeMap::new();
        for (name, egress) in &tailscale.egress {
            let says = |what: String| ConfigError::Tailscale(format!("egress {name}: {what}"));
            mondenkind_core::EgressName::new(name.as_str()).map_err(|e| says(e.to_string()))?;
            let hostname = egress_hostname(&tailscale.hostname, name);
            if hostname.len() > 63 {
                return Err(says(format!(
                    "its node, {hostname}, is longer than a DNS label's 63 bytes; take a shorter name"
                )));
            }
            let exit_node = egress.exit_node.trim_end_matches('.');
            if exit_node.is_empty()
                || exit_node.len() > 253
                || exit_node.contains(|c: char| c.is_whitespace() || "/\\:".contains(c))
            {
                return Err(says(format!(
                    "exit_node {:?} is not a MagicDNS name",
                    egress.exit_node
                )));
            }
            if let Some(tag) = &egress.exit_node_tag
                && !tag.starts_with("tag:")
            {
                return Err(says(format!(
                    "exit_node_tag {tag:?} does not begin with tag:"
                )));
            }
            for address in &egress.proxy_listen {
                if let Some(other) = proxy_listen.insert(*address, name) {
                    return Err(says(format!(
                        "proxy_listen {address} is egress {other}'s already"
                    )));
                }
                if self.http.listen.contains(address) {
                    return Err(says(format!(
                        "proxy_listen {address} is [http] listen's already"
                    )));
                }
            }
        }
        if let Some(ports) = &tailscale.udp_ports
            && !tailscale.egress.is_empty()
            && ports.len() < 1 + tailscale.egress.len()
        {
            return Err(ConfigError::Tailscale(format!(
                "udp_ports {ports} has no room for the {} egress nodes after ProxyBox's own",
                tailscale.egress.len()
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

    /// The `[[forward]]` entries' own consistency: no port is 0, and no address is listened
    /// on twice.
    pub fn check_forwards(&self) -> Result<(), ConfigError> {
        let mut seen = std::collections::BTreeSet::new();
        for ForwardConfig { listen, to } in &self.forward {
            let wrong = |detail: &str| ConfigError::Forward {
                listen: *listen,
                detail: detail.to_owned(),
            };
            if listen.port() == 0 || to.port() == 0 {
                return Err(wrong("ports must not be 0"));
            }
            if !seen.insert(listen) {
                return Err(wrong("listed twice"));
            }
        }
        Ok(())
    }

    /// The `[upstreams]` sections' own consistency: the section's name is a word of `a-z`,
    /// `0-9` and `-`; `name` is a domain name, outside the environments' domain, of no other
    /// upstream; where the host is, is said one way, `in_cluster` or `address` (with
    /// `ca_file`), and is a place a connection can be made to; `server_name` is a name a
    /// certificate can be for. The files and the pod's variables are read when ProxyBox
    /// starts ([`crate::upstreams::Upstreams::load`]).
    pub fn check_upstreams(&self) -> Result<(), ConfigError> {
        let environment_names = self.environment_names()?;
        let mut seen: BTreeMap<mondenkind_core::DomainName, &str> = BTreeMap::new();
        for (key, upstream) in &self.upstreams {
            let wrong = |detail: String| ConfigError::Upstream {
                name: key.clone(),
                detail,
            };
            let is_word = !key.is_empty()
                && key
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
            if !is_word {
                return Err(wrong(
                    "the section's name is lowercase ASCII letters, digits and -".to_owned(),
                ));
            }
            let written = &upstream.name;
            let name = mondenkind_core::DomainName::parse(written)
                .map_err(|error| wrong(format!("name {written:?}: {error}")))?;
            // As it is answered and compared: `10.0.0.1.` is the address too.
            if name.as_str().parse::<std::net::IpAddr>().is_ok() {
                return Err(wrong(format!(
                    "name {written:?} is an address; environments reach the host under a name"
                )));
            }
            if environment_names.classify(&name) != crate::environment_names::Named::Host {
                return Err(wrong(format!(
                    "name {name} is under the environments' domain, {}, whose names are theirs",
                    environment_names.domain()
                )));
            }
            if let Some(other) = seen.insert(name.clone(), key) {
                return Err(wrong(format!(
                    "name {name} is [upstreams.{other}]'s too; a name leads to one host"
                )));
            }
            match (upstream.in_cluster, upstream.address) {
                (true, Some(_)) => {
                    return Err(wrong(
                        "in_cluster and address both say where the host is; keep one".to_owned(),
                    ));
                }
                (false, None) => {
                    return Err(wrong(
                        "where the host is, is not said: give address (and ca_file), or in_cluster = true"
                            .to_owned(),
                    ));
                }
                (false, Some(_)) if upstream.ca_file.is_none() => {
                    return Err(wrong(
                        "address needs ca_file: the certificates the host is known by, as the system's are not used for it"
                            .to_owned(),
                    ));
                }
                _ => {}
            }
            if let Some(address) = upstream.address
                && (address.port() == 0 || address.ip().is_unspecified())
            {
                return Err(wrong(format!(
                    "address {address} is no place a connection can be made to"
                )));
            }
            if let Some(server_name) = &upstream.server_name {
                rustls::pki_types::ServerName::try_from(server_name.as_str()).map_err(|_| {
                    wrong(format!(
                        "server_name {server_name:?} is neither a domain name nor an address"
                    ))
                })?;
            }
        }
        Ok(())
    }

    /// The `[warpgate]` section's own consistency, and what it comes to: what the names of
    /// ProxyBox's users there begin with, and where environments log in to it over SSH;
    /// none without the section. `url` is an https address and nothing after it: the token
    /// goes there, so it is not sent in the clear, and not to an address somebody else's
    /// name and password are part of.
    pub fn check_warpgate(&self) -> Result<Option<(UserPrefix, Bastion)>, ConfigError> {
        let Some(warpgate) = &self.warpgate else {
            return Ok(None);
        };
        let prefix = UserPrefix::new(&warpgate.user_prefix).map_err(|error| {
            ConfigError::Warpgate(format!("user_prefix {:?}: {error}", warpgate.user_prefix))
        })?;
        let url = &warpgate.url;
        let wrong = |why: &str| ConfigError::Warpgate(format!("url {url:?} {why}"));
        let parsed: http::Uri = url.parse().map_err(|_| wrong("is no URL"))?;
        if parsed.scheme_str() != Some("https") {
            return Err(wrong("must be an https URL: the token goes there"));
        }
        let authority = parsed
            .authority()
            .map_or("", |authority| authority.as_str());
        if authority.contains('@') {
            return Err(wrong("must not carry a user or a password"));
        }
        let host = parsed.host().unwrap_or_default();
        if host.is_empty() {
            return Err(wrong("names no host"));
        }
        // What follows the host is a port, and one a connection can be made to: `:99999` is
        // read as it is written, and found to be no port only when a connection is made.
        if authority != host && parsed.port_u16().is_none_or(|port| port == 0) {
            return Err(wrong("names no port a connection can be made to"));
        }
        // Warpgate's API is at paths of its own under the address, which the client adds.
        if !matches!(parsed.path(), "" | "/") || url.contains(['?', '#']) {
            return Err(wrong(
                "must be Warpgate's address alone, such as https://warpgate.example.com:8888",
            ));
        }
        // Without a tailnet, a Warpgate that is to be called over one is never called.
        if warpgate.via_tailnet && self.tailscale.is_none() {
            return Err(ConfigError::Warpgate(
                "via_tailnet: ProxyBox is on no tailnet; add [tailscale], or leave via_tailnet out to call url from the host's network"
                    .to_owned(),
            ));
        }
        let ssh = warpgate.ssh.as_ref().ok_or_else(|| {
            ConfigError::Warpgate(
                "ssh: where environments log in to it over SSH is not said; add [warpgate.ssh] with `host` and `host_keys`"
                    .to_owned(),
            )
        })?;
        let bastion = Bastion::new(&ssh.host, ssh.port, &ssh.host_keys, ssh.any_client)
            .map_err(|error| ConfigError::Warpgate(format!("ssh: {error}")))?;
        Ok(Some((prefix, bastion)))
    }

    /// The approval channel's sections: one of `[slack]` and `[matrix]` at most, and the
    /// latter's own consistency. The homeserver's address is an https URL with nothing in it
    /// but where the client API is: the password goes there, so it is not sent in the clear.
    pub fn check_approvals(&self) -> Result<(), ConfigError> {
        if self.slack.is_some() && self.matrix.is_some() {
            return Err(ConfigError::TwoApprovalChannels);
        }
        let Some(matrix) = &self.matrix else {
            return Ok(());
        };
        let homeserver = &matrix.homeserver;
        let wrong = |why: &str| ConfigError::Matrix(format!("homeserver {homeserver:?} {why}"));
        let parsed: http::Uri = homeserver.parse().map_err(|_| wrong("is no URL"))?;
        if parsed.scheme_str() != Some("https") {
            return Err(wrong("must be an https URL: the password goes there"));
        }
        let authority = parsed
            .authority()
            .map_or("", |authority| authority.as_str());
        if authority.contains('@') {
            return Err(wrong("must not carry a user or a password"));
        }
        if parsed.host().unwrap_or_default().is_empty() {
            return Err(wrong("names no host"));
        }
        if homeserver.contains(['?', '#']) {
            return Err(wrong(
                "must be the homeserver's address alone, such as https://matrix.example.org",
            ));
        }
        if !mondenkind_matrix::is_user_id(&matrix.user) {
            return Err(ConfigError::Matrix(format!(
                "user {:?} is not a Matrix user id, as in \"@mondenkind:example.org\"",
                matrix.user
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
            temporary_secret_max_duration: duration(
                "requests: temporary_secret_max_duration",
                self.requests.temporary_secret_max_duration,
            )?,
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
temporary_secret_max_duration = "8h"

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

    const MATRIX: &str = r#"
[matrix]
homeserver = "https://matrix.example.org"
user = "@mondenkind:example.org"
password_file = "/run/secrets/matrix-password"
state_dir = "/var/lib/mondenkind/matrix"
"#;

    #[test]
    fn upstreams_are_checked() {
        let config = Config::parse(
            "[upstreams.kubernetes]\nname = \"kubernetes.mondenkind.internal\"\nin_cluster = true\n\n\
             [upstreams.grafana]\nname = \"grafana.internal.example\"\naddress = \"10.0.0.9:443\"\nca_file = \"/etc/grafana-ca.pem\"\nserver_name = \"10.0.0.9\"\n",
        )
        .unwrap();
        config.check_upstreams().unwrap();
        assert!(config.upstreams["kubernetes"].in_cluster);
        assert_eq!(
            config.upstreams["grafana"].address,
            Some("10.0.0.9:443".parse().unwrap())
        );

        let error = |section: &str| {
            let text = format!("[upstreams.{section}\n");
            Config::parse(&text)
                .unwrap()
                .check_upstreams()
                .unwrap_err()
                .to_string()
        };
        for (section, says) in [
            (
                "Kube]\nname = \"k.example\"\nin_cluster = true",
                "the section's name is lowercase",
            ),
            (
                "kube]\nname = \"bad name\"\nin_cluster = true",
                "name \"bad name\"",
            ),
            (
                "kube]\nname = \"10.0.0.1\"\nin_cluster = true",
                "is an address",
            ),
            (
                "kube]\nname = \"10.0.0.1.\"\nin_cluster = true",
                "is an address",
            ),
            (
                "kube]\nname = \"dev.env.mondenkind.internal\"\nin_cluster = true",
                "under the environments' domain",
            ),
            (
                "kube]\nname = \"k.example\"\nin_cluster = true\naddress = \"10.0.0.1:443\"",
                "keep one",
            ),
            (
                "kube]\nname = \"k.example\"",
                "where the host is, is not said",
            ),
            (
                "kube]\nname = \"k.example\"\naddress = \"10.0.0.1:443\"",
                "address needs ca_file",
            ),
            (
                "kube]\nname = \"k.example\"\naddress = \"10.0.0.1:0\"\nca_file = \"/ca\"",
                "no place a connection can be made to",
            ),
            (
                "kube]\nname = \"k.example\"\nin_cluster = true\nserver_name = \"not a name\"",
                "server_name \"not a name\"",
            ),
        ] {
            let error = error(section);
            assert!(error.contains(says), "{section}: {error}");
            assert!(error.starts_with("[upstreams."), "{error}");
        }
        // A name leads to one host.
        let error = Config::parse(
            "[upstreams.a]\nname = \"k.example\"\nin_cluster = true\n[upstreams.b]\nname = \"K.example.\"\nin_cluster = true\n",
        )
        .unwrap()
        .check_upstreams()
        .unwrap_err()
        .to_string();
        assert!(error.contains("[upstreams.a]'s too"), "{error}");
        // An address is never a name to resolve.
        assert!(
            Config::parse("[upstreams.a]\nname = \"k.example\"\naddress = \"kubernetes.default:443\"\nca_file = \"/ca\"\n")
                .is_err()
        );
    }

    #[test]
    fn the_matrix_section_is_parsed_and_checked() {
        let config = Config::parse(MATRIX).unwrap();
        assert_eq!(
            config.matrix,
            Some(MatrixConfig {
                homeserver: "https://matrix.example.org".into(),
                user: "@mondenkind:example.org".into(),
                password_file: "/run/secrets/matrix-password".into(),
                state_dir: "/var/lib/mondenkind/matrix".into(),
                recovery_key_file: None,
            })
        );
        config.check_approvals().unwrap();
        // The recovery key is optional.
        let with_key = Config::parse(&format!(
            "{MATRIX}recovery_key_file = \"/run/secrets/matrix-recovery-key\"\n"
        ))
        .unwrap();
        assert_eq!(
            with_key.matrix.unwrap().recovery_key_file,
            Some("/run/secrets/matrix-recovery-key".into())
        );
        // A path under the host is where some homeservers have their API.
        Config::parse(&MATRIX.replace("https://matrix.example.org", "https://example.org/matrix/"))
            .unwrap()
            .check_approvals()
            .unwrap();
        for (homeserver, why) in [
            ("http://matrix.example.org", "must be an https URL"),
            ("https://bot:pw@matrix.example.org", "must not carry a user"),
            ("https://matrix.example.org/?x=1", "address alone"),
            ("matrix.example.org", "must be an https URL"),
            ("not a url", "is no URL"),
        ] {
            let error = Config::parse(&MATRIX.replace("https://matrix.example.org", homeserver))
                .unwrap()
                .check_approvals()
                .unwrap_err();
            assert!(error.to_string().contains(why), "{homeserver}: {error}");
        }
        let error = Config::parse(&MATRIX.replace("@mondenkind:example.org", "mondenkind"))
            .unwrap()
            .check_approvals()
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "[matrix]: user \"mondenkind\" is not a Matrix user id, as in \"@mondenkind:example.org\""
        );
        let error = Config::parse(&MATRIX.replace("state_dir", "store_dir")).unwrap_err();
        assert!(error.to_string().contains("store_dir"), "{error}");
    }

    #[test]
    fn slack_and_matrix_are_not_configured_together() {
        let both = format!("{EXAMPLE}\n{MATRIX}");
        let error = Config::parse(&both).unwrap().check_approvals().unwrap_err();
        assert_eq!(
            error.to_string(),
            "[slack] and [matrix] are both configured; requests are decided over one of them, so keep one"
        );
        Config::parse(EXAMPLE).unwrap().check_approvals().unwrap();
        Config::parse("").unwrap().check_approvals().unwrap();
    }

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
                temporary_secret_max_duration: SignedDuration::from_hours(8),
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
        let error = Config::parse("[requests]\npending_timeout = \"8766001h\"\n")
            .unwrap()
            .request_limits()
            .unwrap_err();
        assert!(error.to_string().contains("at most 1000 years"), "{error}");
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
    fn forwards_are_listed_and_checked() {
        let config = Config::parse(
            "[[forward]]\nlisten = \"0.0.0.0:2200\"\nto = \"10.90.0.10:22\"\n\
             [[forward]]\nlisten = \"0.0.0.0:2201\"\nto = \"10.90.0.26:22\"\n",
        )
        .unwrap();
        config.check_forwards().unwrap();
        assert_eq!(config.forward.len(), 2);
        assert_eq!(config.forward[1].to, "10.90.0.26:22".parse().unwrap());

        for (second, problem) in [
            ("listen = \"0.0.0.0:2200\"\nto = \"10.90.0.26:22\"", "twice"),
            (
                "listen = \"0.0.0.0:0\"\nto = \"10.90.0.26:22\"",
                "must not be 0",
            ),
        ] {
            let config = Config::parse(&format!(
                "[[forward]]\nlisten = \"0.0.0.0:2200\"\nto = \"10.90.0.10:22\"\n[[forward]]\n{second}\n"
            ))
            .unwrap();
            let error = config.check_forwards().unwrap_err().to_string();
            assert!(error.contains(problem), "{error}");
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
    fn the_definitions_may_come_from_a_config_map() {
        let kubernetes = |extra: &str| {
            Config::parse(&format!(
                "[kubernetes]\ndefinitions = \"/etc/mondenkind/definitions.toml\"\n{extra}"
            ))
            .map(|config| config.kubernetes.unwrap())
        };
        // Without it, the file alone.
        assert_eq!(kubernetes("").unwrap().definitions_config_map, None);
        // The sidecar's own namespace, or one named.
        let own = kubernetes("definitions_config_map = \"proxybox-config\"\n").unwrap();
        assert_eq!(
            own.definitions_config_map,
            Some(ConfigMapRef {
                namespace: None,
                name: "proxybox-config".to_owned()
            })
        );
        let named = kubernetes("definitions_config_map = \"mondenkind/proxybox-config\"\n")
            .unwrap()
            .definitions_config_map
            .unwrap();
        assert_eq!(named.namespace.as_deref(), Some("mondenkind"));
        assert_eq!(named.name, "proxybox-config");
        assert_eq!(named.to_string(), "mondenkind/proxybox-config");
        for bad in [
            "",
            "/proxybox-config",
            "mondenkind/",
            "a/b/c",
            "Proxybox-Config",
            "-proxybox",
            "proxybox-",
            "proxy box",
        ] {
            assert!(
                kubernetes(&format!("definitions_config_map = {bad:?}\n")).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn the_tags_environments_may_add_are_tags_and_not_proxyboxs() {
        let tailscale = "[tailscale]\ntailnet = \"t.ts.net\"\noauth_client_id = \"k\"\n\
             oauth_client_secret_file = \"/s\"\ntag = \"tag:mondenkind\"\nkey_dir = \"/k\"\n\
             environment_tag = \"tag:mondenkind-env\"\n";
        let config = Config::parse(tailscale).unwrap();
        config.check_tailscale().unwrap();
        assert!(
            config
                .tailscale
                .as_ref()
                .unwrap()
                .environment_extra_tags
                .is_empty()
        );
        let config = Config::parse(&format!(
            "{tailscale}environment_extra_tags = [\"tag:team-a\", \"tag:mondenkind-env\"]\n"
        ))
        .unwrap();
        config.check_tailscale().unwrap();
        assert_eq!(
            config.tailscale.as_ref().unwrap().environment_extra_tags,
            ["tag:team-a", "tag:mondenkind-env"]
        );
        for (bad, says) in [
            ("[\"team-a\"]", "begins with tag:"),
            ("[\"tag:team_a\"]", "letters, digits and dashes"),
            ("[\"tag:team-a\", \"tag:mondenkind\"]", "ProxyBox's own"),
            ("[\"tag:MondenKind\"]", "ProxyBox's own"),
        ] {
            let config =
                Config::parse(&format!("{tailscale}environment_extra_tags = {bad}\n")).unwrap();
            let error = config.check_tailscale().unwrap_err().to_string();
            assert!(error.contains(says), "{bad}: {error}");
        }
    }

    #[test]
    fn egresses_are_named_and_their_exit_nodes_too() {
        let tailscale = "[tailscale]\ntailnet = \"t.ts.net\"\noauth_client_id = \"k\"\n\
             oauth_client_secret_file = \"/s\"\ntag = \"tag:m\"\nkey_dir = \"/k\"\n";
        let config = Config::parse(&format!(
            "{tailscale}egress_tag = \"tag:mondenkind-egress\"\n\
             [tailscale.egress.jp]\nexit_node = \"jp-exit\"\nexit_node_tag = \"tag:exit\"\n\
             proxy_listen = [\"0.0.0.0:3129\"]\n\
             [tailscale.egress.vultr-sgp]\nexit_node = \"vultr-sgp.t.ts.net\"\n"
        ))
        .unwrap();
        config.check_tailscale().unwrap();
        let section = config.tailscale.as_ref().unwrap();
        assert_eq!(section.egress_tag.as_deref(), Some("tag:mondenkind-egress"));
        let jp = &section.egress["jp"];
        assert_eq!(jp.exit_node, "jp-exit");
        assert_eq!(jp.exit_node_tag.as_deref(), Some("tag:exit"));
        assert_eq!(jp.proxy_listen, ["0.0.0.0:3129".parse().unwrap()]);
        assert!(section.egress["vultr-sgp"].proxy_listen.is_empty());
        assert_eq!(egress_hostname("mondenkind", "jp"), "mondenkind-egress-jp");

        for (bad, says) in [
            ("[tailscale.egress.JP]\nexit_node = \"jp\"\n", "egress JP:"),
            (
                "[tailscale.egress.jp]\nexit_node = \"\"\n",
                "is not a MagicDNS name",
            ),
            (
                "[tailscale.egress.jp]\nexit_node = \"jp exit\"\n",
                "is not a MagicDNS name",
            ),
            (
                "[tailscale.egress.jp]\nexit_node = \"jp\"\nexit_node_tag = \"exit\"\n",
                "does not begin with tag:",
            ),
            (
                "[tailscale.egress.jp]\nexit_node = \"jp\"\nproxy_listen = [\"0.0.0.0:3128\"]\n",
                "is [http] listen's already",
            ),
            (
                "[tailscale.egress.a]\nexit_node = \"a\"\nproxy_listen = [\"0.0.0.0:3129\"]\n\
                 [tailscale.egress.b]\nexit_node = \"b\"\nproxy_listen = [\"0.0.0.0:3129\"]\n",
                "is egress a's already",
            ),
            (
                &format!("[tailscale.egress.{}]\nexit_node = \"x\"\n", "a".repeat(50)),
                "longer than a DNS label's 63 bytes",
            ),
        ] {
            let config = Config::parse(&format!("{tailscale}{bad}")).unwrap();
            let error = config.check_tailscale().unwrap_err().to_string();
            assert!(error.contains(says), "{bad}: {error}");
        }
        let config = Config::parse(&format!("{tailscale}egress_tag = \"egress\"\n")).unwrap();
        assert!(config.check_tailscale().is_err());
        // Every egress node takes a fixed port too, after ProxyBox's own.
        let config = Config::parse(&format!(
            "{tailscale}udp_ports = \"41700-41701\"\n\
             [tailscale.egress.a]\nexit_node = \"a\"\n[tailscale.egress.b]\nexit_node = \"b\"\n"
        ))
        .unwrap();
        assert!(
            config
                .check_tailscale()
                .unwrap_err()
                .to_string()
                .contains("no room for the 2 egress nodes")
        );
        assert!(
            Config::parse(&format!(
                "{tailscale}[tailscale.egress.jp]\nexit = \"jp\"\n"
            ))
            .is_err()
        );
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

    /// A host key as the configuration lists one, of a server whose key is `fill` all
    /// over.
    fn host_key_line(fill: u8) -> String {
        use base64::Engine as _;
        let blob = crate::ssh::public_blob(&[fill; 32]);
        let blob = base64::engine::general_purpose::STANDARD.encode(blob);
        format!("ssh-ed25519 {blob}")
    }

    /// The lines of a `[warpgate.ssh]` that names the server and one host key of it.
    fn ssh_lines() -> String {
        format!(
            "host = \"warpgate.example.com\"\nhost_keys = [\"{}\"]\n",
            host_key_line(1)
        )
    }

    /// A `[warpgate]` section for the Warpgate at `url` with `more` lines in it, and after
    /// it `[warpgate.ssh]` with the lines `ssh`.
    fn warpgate_sections(url: &str, more: &str, ssh: &str) -> String {
        format!(
            "[warpgate]\nurl = \"{url}\"\ntoken_file = \"/etc/mondenkind/warpgate-token\"\n{more}\n[warpgate.ssh]\n{ssh}"
        )
    }

    #[test]
    fn a_warpgate_called_over_the_tailnet_needs_proxybox_on_one() {
        let tailscale = "[tailscale]\ntailnet = \"t.ts.net\"\noauth_client_id = \"k\"\n\
                         oauth_client_secret_file = \"/s\"\ntag = \"tag:m\"\nkey_dir = \"/k\"\n";
        let warpgate = warpgate_sections(
            "https://warpgate.t.ts.net",
            "via_tailnet = true\n",
            &ssh_lines(),
        );

        let config = Config::parse(&format!("{tailscale}\n{warpgate}")).unwrap();
        config.check_warpgate().unwrap();
        assert!(config.warpgate.unwrap().via_tailnet);

        let error = Config::parse(&warpgate)
            .unwrap()
            .check_warpgate()
            .unwrap_err();
        assert!(
            matches!(&error, ConfigError::Warpgate(message) if message.starts_with("via_tailnet: ProxyBox is on no tailnet")),
            "{error}"
        );
        // Called from the host's network, as without the word, it needs no tailnet.
        let warpgate = warpgate_sections(
            "https://warpgate.example.com",
            "via_tailnet = false\n",
            &ssh_lines(),
        );
        Config::parse(&warpgate).unwrap().check_warpgate().unwrap();
    }

    #[test]
    fn the_warpgate_section_names_an_https_address_and_a_token() {
        // Without the section there is no Warpgate, and nothing to check.
        let config = Config::parse("").unwrap();
        assert_eq!(config.warpgate, None);
        assert_eq!(config.check_warpgate().unwrap(), None);

        let section = |url: &str| warpgate_sections(url, "", &ssh_lines());
        let config = Config::parse(&section("https://warpgate.example.com:8888")).unwrap();
        // The users there are named under `mk` unless the section says otherwise.
        let (prefix, _) = config.check_warpgate().unwrap().unwrap();
        assert_eq!(prefix, UserPrefix::default());
        assert_eq!(
            config.warpgate,
            Some(WarpgateConfig {
                url: "https://warpgate.example.com:8888".to_owned(),
                token_file: PathBuf::from("/etc/mondenkind/warpgate-token"),
                ca_file: None,
                user_prefix: "mk".to_owned(),
                via_tailnet: false,
                ssh: Some(WarpgateSshConfig {
                    host: "warpgate.example.com".to_owned(),
                    port: 2222,
                    host_keys: vec![host_key_line(1)],
                    any_client: false,
                }),
            })
        );
        // The certificates to know it by, and addresses written other ways.
        let with_ca = warpgate_sections(
            "https://warpgate.local/",
            "ca_file = \"/etc/mondenkind/warpgate.pem\"\n",
            &ssh_lines(),
        );
        let config = Config::parse(&with_ca).unwrap();
        config.check_warpgate().unwrap();
        assert_eq!(
            config.warpgate.unwrap().ca_file,
            Some(PathBuf::from("/etc/mondenkind/warpgate.pem"))
        );
        for url in ["https://[::1]:8888", "https://10.0.0.9:8888/"] {
            let config = Config::parse(&section(url)).unwrap();
            assert!(config.check_warpgate().is_ok(), "{url}");
        }

        // Where the token goes: over TLS, to an address and nothing after it.
        for (url, why) in [
            ("http://warpgate.example.com:8888", "must be an https URL"),
            ("warpgate.example.com:8888", "must be an https URL"),
            (
                "https://admin:secret@warpgate.example.com",
                "must not carry a user",
            ),
            (
                "https://warpgate.example.com/@warpgate/admin/api",
                "address alone",
            ),
            ("https://warpgate.example.com/?a=b", "address alone"),
            ("https://warpgate.example.com/#top", "address alone"),
            ("https://warpgate.example.com:99999", "names no port"),
            ("https://warpgate.example.com:0", "names no port"),
            ("https://[::1]:99999", "names no port"),
            ("https://", "is no URL"),
            ("", "is no URL"),
            ("https://warp gate", "is no URL"),
        ] {
            let error = Config::parse(&section(url))
                .unwrap()
                .check_warpgate()
                .unwrap_err();
            assert!(
                matches!(&error, ConfigError::Warpgate(message) if message.contains(why)),
                "{url}: {error}"
            );
        }
        let error = Config::parse(&section("http://warpgate.example.com:8888"))
            .unwrap()
            .check_warpgate()
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "[warpgate]: url \"http://warpgate.example.com:8888\" must be an https URL: the token goes there"
        );

        // What the users' names begin with: as written, when it is what a name can begin
        // with.
        let with_prefix = |prefix: &str| {
            let more = format!("user_prefix = \"{prefix}\"\n");
            let text = warpgate_sections("https://warpgate.example.com", &more, &ssh_lines());
            Config::parse(&text).unwrap().check_warpgate()
        };
        let (prefix, _) = with_prefix("proxybox-2").unwrap().unwrap();
        assert_eq!(prefix.as_str(), "proxybox-2");
        for prefix in ["", "MK", "m.k", "mk-", "ticket-office"] {
            let error = with_prefix(prefix).unwrap_err();
            assert!(
                matches!(&error, ConfigError::Warpgate(message) if message.starts_with(&format!("user_prefix {prefix:?}: "))),
                "{prefix:?}: {error}"
            );
        }
        assert_eq!(
            with_prefix("m.k").unwrap_err().to_string(),
            "[warpgate]: user_prefix \"m.k\": it contains '.' at position 1; only lowercase ASCII letters, digits and '-' are allowed"
        );

        // The token's file has to be named, and a key the section does not have is a
        // mistake rather than something to pass over.
        let without_token = format!(
            "[warpgate]\nurl = \"https://warpgate.example.com\"\n\n[warpgate.ssh]\n{}",
            ssh_lines()
        );
        let with_more = warpgate_sections(
            "https://warpgate.example.com",
            "ssh_port = 2222\n",
            &ssh_lines(),
        );
        for text in [without_token, with_more] {
            assert!(
                matches!(Config::parse(&text), Err(ConfigError::Toml(_))),
                "{text}"
            );
        }
    }

    #[test]
    fn the_warpgate_section_says_where_environments_log_in_to_it_over_ssh() {
        let url = "https://warpgate.example.com:8888";
        let checked = |ssh: &str| {
            Config::parse(&warpgate_sections(url, "", ssh))
                .unwrap()
                .check_warpgate()
        };
        let kept = |bastion: &Bastion| -> Vec<String> {
            let line = |key: &mondenkind_core::HostKey| key.to_string();
            bastion.host_keys().iter().map(line).collect()
        };
        // The port is Warpgate's own unless the section names another, and a client is to
        // prove which server it talks to unless the section lets it off.
        let (_, bastion) = checked(&ssh_lines()).unwrap().unwrap();
        assert_eq!(bastion.host().as_str(), "warpgate.example.com");
        assert_eq!(bastion.port(), 2222);
        assert!(!bastion.any_client());
        assert_eq!(kept(&bastion), [host_key_line(1)]);

        // All of it said: another name than the web interface's, a port, a key for each
        // algorithm, as `ssh-keyscan` prints them, and any client.
        let full = format!(
            "host = \"bastion.example.net\"\nport = 22\nhost_keys = [\"{} warpgate\", \"{}\"]\nany_client = true\n",
            host_key_line(1),
            host_key_line(2)
        );
        let (_, bastion) = checked(&full).unwrap().unwrap();
        assert_eq!(bastion.host().as_str(), "bastion.example.net");
        assert_eq!(bastion.port(), 22);
        assert!(bastion.any_client());
        assert_eq!(kept(&bastion), [host_key_line(1), host_key_line(2)]);

        // Without it nothing could log in as the users kept there. That is said, and
        // Warpgate is not used half.
        let without = format!(
            "[warpgate]\nurl = \"{url}\"\ntoken_file = \"/etc/mondenkind/warpgate-token\"\n"
        );
        let error = Config::parse(&without)
            .unwrap()
            .check_warpgate()
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "[warpgate]: ssh: where environments log in to it over SSH is not said; add [warpgate.ssh] with `host` and `host_keys`"
        );

        // What is no name, no port, or no host key.
        let key = host_key_line(1);
        let named = "host = \"warpgate.example.com\"\n";
        for (ssh, why) in [
            (
                format!("host = \"*.example.com\"\nhost_keys = [\"{key}\"]\n"),
                "ssh: host: ",
            ),
            (
                format!("{named}port = 0\nhost_keys = [\"{key}\"]\n"),
                "ssh: port 0 is no port",
            ),
            (
                format!("{named}host_keys = []\n"),
                "ssh: host_keys: none given",
            ),
            (
                format!("{named}host_keys = [\"{key}\", \"ssh-ed25519\"]\n"),
                "ssh: host key \"ssh-ed25519\" is not",
            ),
            (
                format!("{named}host_keys = [\"ssh-dss AAAA\"]\n"),
                "ssh: host key algorithm \"ssh-dss\"",
            ),
        ] {
            let error = checked(&ssh).unwrap_err();
            assert!(
                matches!(&error, ConfigError::Warpgate(message) if message.starts_with(why)),
                "{ssh}: {error}"
            );
        }

        // What the section has to say, what a port can be, and what the section does not
        // know: where a key logs in under which names is not for it to say.
        for ssh in [
            format!("host_keys = [\"{key}\"]\n"),
            named.to_owned(),
            format!("{named}port = 99999\nhost_keys = [\"{key}\"]\n"),
            format!("{}users = [\"alice:*\"]\n", ssh_lines()),
        ] {
            let text = warpgate_sections(url, "", &ssh);
            assert!(
                matches!(Config::parse(&text), Err(ConfigError::Toml(_))),
                "{ssh}"
            );
        }
    }
}
