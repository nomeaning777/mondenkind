//! Command line entry point of ProxyBox.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use clap::{Parser, Subcommand};
use hickory_resolver::config::{ConnectionConfig, NameServerConfig};
use mondenkind_approval::{ApprovalChannel, MessageRef};
use mondenkind_dns::{HickoryResolver, HickoryServer, ServerOptions};
use mondenkind_http::{HttpProxy, TransparentProxy};
use mondenkind_proxybox::SharedPolicy;
use mondenkind_proxybox::addresses::{AddressBook, SharedAddressBook};
use mondenkind_proxybox::admin;
use mondenkind_proxybox::api;
use mondenkind_proxybox::approval::PolicyDecisionHandler;
use mondenkind_proxybox::config::{
    ApiConfig, Config, ConfigError, DnsConfig, FORMER_ISSUER_KEY_FILE, ForwardConfig, HttpConfig,
    IssuerSettings, TailscaleConfig, TcpConfig,
};
use mondenkind_proxybox::definitions::{DefinitionsError, DefinitionsFile};
use mondenkind_proxybox::dns::PolicyQueryHandler;
use mondenkind_proxybox::egress::{EgressSpec, Egresses};
use mondenkind_proxybox::env_log::EnvLog;
use mondenkind_proxybox::http::{Origins, PolicyConnectHandler};
use mondenkind_proxybox::identity::Identity;
use mondenkind_proxybox::kubernetes;
use mondenkind_proxybox::notify::{Notifications, Notifier};
use mondenkind_proxybox::private_names::PrivateNames;
use mondenkind_proxybox::state::{self, LoadError, PersistentPolicy};
use mondenkind_proxybox::tailnet::{
    EnvironmentTags, JoinError, NodeListener, Nodes, Reachability, TailnetPeer, join_or_mint,
};
use mondenkind_proxybox::user_api;
use mondenkind_slack::{SlackChannel, SocketMode, Token, WebApi};
use mondenkind_store::{Definitions, Store, StoreError};
use mondenkind_tailnet::{Daemon, ExitNode, Launch, Node, NodeConfig};
use tokio::net::{TcpListener, UdpSocket};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "mondenkind-proxybox",
    version,
    about = "Network gateway for agents"
)]
struct Cli {
    /// Path of the configuration file.
    #[arg(
        short,
        long,
        global = true,
        default_value = "/etc/mondenkind/proxybox.toml"
    )]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Serve according to the configuration and the store.
    Run {
        /// Apply this definitions file to the store before serving.
        #[arg(long, value_name = "FILE")]
        apply: Option<PathBuf>,
        /// An address that leads to the tailnet nodes' UDP ports from outside, besides
        /// `[tailscale] advertise_hosts`: a pod's host, `$(HOST_IP)` from the Downward API.
        /// Repeatable.
        #[arg(long = "advertise-host", value_name = "ADDRESS")]
        advertise_hosts: Vec<std::net::IpAddr>,
    },
    /// Validate the configuration and exit.
    Check,
    /// Replace the definitions with the contents of a definitions file.
    ///
    /// Sent to the running ProxyBox over the admin API, which takes effect at once. With
    /// --offline the store is written directly instead, for when ProxyBox is not running.
    Apply {
        /// The definitions file (permission sets, users, groups, environments).
        file: PathBuf,
        /// Write the store directly instead of talking to the running ProxyBox.
        #[arg(long)]
        offline: bool,
    },
    /// Keep the environments in step with the workloads of a Kubernetes cluster.
    ///
    /// Reads the definitions file named by [kubernetes], adds an environment for every
    /// VirtualMachineInstance labelled mondenkind/environment in the namespaces the users and
    /// groups claim, applies the result over the admin API, and then follows the cluster and
    /// the file. Meant to run next to ProxyBox, as a sidecar.
    Kubernetes {
        /// Apply once and exit.
        #[arg(long)]
        once: bool,
        /// Print the definitions that would be applied instead of applying them; implies
        /// --once.
        #[arg(long)]
        print: bool,
    },
    /// The issuer of the tokens ProxyBox signs ([issuer]).
    #[command(subcommand)]
    Issuer(IssuerCommand),
    /// Print the permission sets this ProxyBox brings itself, which definitions name as
    /// `builtin:<name>` (docs/builtin-sets.md).
    Builtin,
    /// Print the audit trail of the running ProxyBox, one JSON object per line, oldest first:
    /// decisions, definitions applied, secrets read and put into requests, tokens issued
    /// (docs/audit.md). Asks the admin API, with its token.
    Audit {
        /// Events last seen within this long, such as `24h` or `7d`.
        #[arg(long, default_value = "24h")]
        since: String,
        /// Only this environment's.
        #[arg(long)]
        environment: Option<String>,
    },
    /// GCP through Workload Identity Federation ([gcp]).
    #[command(subcommand)]
    Gcp(GcpCommand),
}

#[derive(Debug, Subcommand)]
enum IssuerCommand {
    /// Print the JSON Web Key Set the issuer's tokens are checked with: for a program that
    /// is given the keys as a file, and for GCP's provider. The key is made if there is
    /// none yet.
    Jwks,
}

#[derive(Debug, Subcommand)]
enum GcpCommand {
    /// Print the JSON Web Key Set the workload identity pool's provider is to be given
    /// (`gcloud iam workload-identity-pools providers update-oidc --jwk-json-path`). The key
    /// is made if there is none yet. The same as `issuer jwks`.
    Jwks,
}

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{path}: {source}")]
    Config {
        path: PathBuf,
        #[source]
        source: Box<ConfigError>,
    },
    #[error("[issuer] is not configured")]
    NoIssuer,
    #[error("[gcp] is not configured")]
    NoGcp,
    #[error(
        "the issuer's key is now kept at {wanted}, and there is none there, while {former} holds the key made before: \
         rename it, or say `key_file = \"{former}\"` in [issuer]. A new key would not be the one verifiers were given"
    )]
    FormerKey { wanted: PathBuf, former: PathBuf },
    #[error("the OIDC issuer: {0}")]
    Oidc(#[from] mondenkind_proxybox::oidc::OidcError),
    #[error("dns.upstream must list at least one resolver")]
    NoUpstream,
    #[error("cannot create the upstream resolver: {0}")]
    Resolver(#[source] hickory_resolver::net::NetError),
    #[error("cannot listen on {address}: {source}")]
    Bind {
        address: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    #[error("DNS server failed: {0}")]
    Server(#[source] hickory_server::net::NetError),
    #[error("HTTP proxy failed: {0}")]
    Proxy(#[source] std::io::Error),
    #[error("API server failed: {0}")]
    Api(#[source] std::io::Error),
    #[error("{path} holds no token")]
    EmptyToken { path: PathBuf },
    #[error("cannot set up the Slack client: {0}")]
    Slack(#[source] mondenkind_slack::WebApiError),
    #[error("cannot set up the Matrix client: {0}")]
    Matrix(#[from] mondenkind_matrix::sdk::OpenError),
    #[error("the tailnet daemon: {0}")]
    TailnetDaemon(#[source] mondenkind_tailnet::TailnetError),
    #[error("Tailscale API: {0}")]
    TailscaleApi(#[source] mondenkind_tailnet::ApiError),
    #[error("joining the tailnet: {0}")]
    Join(#[source] JoinError),
    #[error("tailnet node: {0}")]
    Node(#[source] mondenkind_tailnet::TailnetError),
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("{path}: {source}")]
    Definitions {
        path: PathBuf,
        #[source]
        source: Box<DefinitionsError>,
    },
    /// An environment's node names a tag `[tailscale]` does not give it.
    #[error("{path}: {source}")]
    NodeTag {
        path: PathBuf,
        #[source]
        source: mondenkind_proxybox::tailnet::NodeTagError,
    },
    #[error(transparent)]
    Load(#[from] LoadError),
    #[error("api.admin_listen is empty; there is no admin API to apply to (use --offline)")]
    NoAdminApi,
    #[error(transparent)]
    Admin(#[from] admin::AdminError),
    #[error(transparent)]
    AdminTokens(#[from] admin::AdminTokensError),
    #[error(transparent)]
    Vault(#[from] mondenkind_proxybox::secrets::VaultError),
    #[error(transparent)]
    Kubernetes(#[from] kubernetes::KubernetesError),
    #[error("there is no [kubernetes] section in the configuration")]
    NoKubernetes,
    #[error("installing the signal handlers: {0}")]
    Signals(#[source] std::io::Error),
    #[error("certificate authority: {0}")]
    Tls(#[from] mondenkind_tls::TlsError),
    #[error("TLS to origins: {0}")]
    UpstreamTls(#[from] rustls::Error),
    #[error("GitHub client: {0}")]
    Github(#[from] mondenkind_proxybox::github::GithubError),
    #[error("Google client: {0}")]
    Google(#[from] mondenkind_proxybox::google::GoogleError),
    #[error("PagerDuty client: {0}")]
    Pagerduty(#[from] mondenkind_proxybox::pagerduty::PagerdutyError),
    #[error("Slack sign-in client: {0}")]
    SlackSignIn(#[from] mondenkind_proxybox::slack::SlackError),
    #[error("MCP relay: {0}")]
    Mcp(#[from] mondenkind_proxybox::mcp::RelayError),
    #[error("cannot set up the Warpgate client: {0}")]
    Warpgate(#[source] mondenkind_warpgate::ApiError),
    #[error("{path}: {source}")]
    Upstream {
        path: PathBuf,
        #[source]
        source: Box<mondenkind_proxybox::upstreams::UpstreamError>,
    },
    /// What a file of the `[warpgate]` section holds is not what the client can be made of.
    #[error("{path}: {source}")]
    WarpgateFile {
        path: PathBuf,
        #[source]
        source: mondenkind_warpgate::ApiError,
    },
}

/// What `load` reads from the configuration file.
struct Servers {
    dns: DnsConfig,
    /// The names environments have for one another (`[dns] environment_domain`).
    environment_names: mondenkind_proxybox::environment_names::EnvironmentNames,
    http: HttpConfig,
    tcp: TcpConfig,
    /// The ports that lead into environments.
    forwards: Vec<ForwardConfig>,
    ntp: mondenkind_proxybox::config::NtpConfig,
    secrets_key: Option<PathBuf>,
    api: ApiConfig,
    slack: Option<Slack>,
    matrix: Option<mondenkind_matrix::Settings>,
    tailscale: Option<Tailscale>,
    issuer: Option<IssuerSettings>,
    warpgate: Option<Warpgate>,
    /// The hosts declared under names of ProxyBox's own (`[upstreams]`).
    upstreams: mondenkind_proxybox::upstreams::Upstreams,
    state: PathBuf,
    admin_token_file: PathBuf,
    ca_dir: PathBuf,
    limits: mondenkind_core::RequestLimits,
    audit_retention: jiff::SignedDuration,
}

/// The Warpgate section, with the token and the certificates already read. Not `Debug`: the
/// token must not end up in logs.
struct Warpgate {
    url: String,
    token_file: PathBuf,
    token: String,
    /// The certificates to know it by, and the file they are from.
    certificates: Option<(PathBuf, Vec<u8>)>,
    /// What the names of the users kept there begin with.
    prefix: mondenkind_proxybox::warpgate_names::UserPrefix,
    /// Where the environments log in to it over SSH.
    bastion: mondenkind_proxybox::warpgate_login::Bastion,
    /// Whether it is called from ProxyBox's tailnet node rather than the host's network.
    via_tailnet: bool,
}

impl Warpgate {
    /// The client. Made by the commands that speak to Warpgate or vouch for the whole
    /// configuration (`run`, `check`) and not by the others: `apply` on a machine without
    /// certificates of its own has no call to fail over them.
    fn api(&self) -> Result<mondenkind_warpgate::Api, Error> {
        use mondenkind_warpgate::{Api, ApiError};
        let made = match &self.certificates {
            Some((_, pem)) => Api::trusting(&self.url, &self.token, pem),
            None => Api::new(&self.url, &self.token),
        };
        made.map_err(|source| match (&source, &self.certificates) {
            (ApiError::Token, _) => Error::WarpgateFile {
                path: self.token_file.clone(),
                source,
            },
            (ApiError::Certificates(_), Some((file, _))) => Error::WarpgateFile {
                path: file.clone(),
                source,
            },
            _ => Error::Warpgate(source),
        })
    }
}

/// The Slack section, with the tokens already read.
struct Slack {
    bot: Token,
    app: Token,
    debug_reconnects: bool,
}

impl Servers {
    /// The tags of the environments' nodes, when ProxyBox is on a tailnet.
    fn environment_tags(&self) -> Option<EnvironmentTags> {
        self.tailscale
            .as_ref()
            .map(|tailscale| EnvironmentTags::from_config(&tailscale.config))
    }
}

/// The Tailscale section, with the OAuth client's secret already read. Not `Debug`: the
/// secret must not end up in logs.
struct Tailscale {
    config: TailscaleConfig,
    client_secret: String,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    // A command whose output is its result (`issuer jwks > jwks.json`) keeps the log out
    // of it.
    let prints = matches!(
        cli.command,
        Command::Issuer(_)
            | Command::Gcp(_)
            | Command::Builtin
            | Command::Audit { .. }
            | Command::Kubernetes { print: true, .. }
    );
    let writer = if prints {
        tracing_subscriber::fmt::writer::BoxMakeWriter::new(std::io::stderr)
    } else {
        tracing_subscriber::fmt::writer::BoxMakeWriter::new(std::io::stdout)
    };
    tracing_subscriber::fmt()
        .with_env_filter(log_filter())
        .with_writer(writer)
        .init();

    let result = match cli.command {
        Command::Check => check(&cli.config),
        Command::Apply { file, offline } => tokio::runtime::Runtime::new()
            .expect("tokio runtime")
            .block_on(apply(&cli.config, &file, offline)),
        Command::Run {
            apply,
            advertise_hosts,
        } => tokio::runtime::Runtime::new()
            .expect("tokio runtime")
            .block_on(run(&cli.config, apply.as_deref(), advertise_hosts)),
        Command::Kubernetes { once, print } => tokio::runtime::Runtime::new()
            .expect("tokio runtime")
            .block_on(kubernetes_command(&cli.config, once, print)),
        Command::Issuer(IssuerCommand::Jwks) => issuer_jwks(&cli.config, false),
        Command::Builtin => {
            print!("{}", mondenkind_proxybox::builtin::SOURCE);
            Ok(())
        }
        Command::Audit { since, environment } => tokio::runtime::Runtime::new()
            .expect("tokio runtime")
            .block_on(audit(&cli.config, &since, environment.as_deref())),
        Command::Gcp(GcpCommand::Jwks) => issuer_jwks(&cli.config, true),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            error!("{error}");
            ExitCode::FAILURE
        }
    }
}

/// What the log shows: `RUST_LOG`, or `info`, and what [`quiet_sdk`] holds back.
fn log_filter() -> EnvFilter {
    let spec = std::env::var(EnvFilter::DEFAULT_ENV).unwrap_or_default();
    let mut filter = match spec.trim() {
        "" => EnvFilter::new("info"),
        spec => EnvFilter::try_new(spec).unwrap_or_else(|_| EnvFilter::new("info")),
    };
    for directive in quiet_sdk(&spec) {
        filter = filter.add_directive(directive.parse().expect("a valid directive"));
    }
    filter
}

/// What the Matrix SDK's log is held to, under `RUST_LOG` as `spec` says. The SDK says much at
/// `info`, and logs as errors what is none: the homeserver's ordinary answers that something
/// is not there (no key backup, say), from its HTTP client, and a room it has just made, from
/// the part that follows rooms' latest events, which the bot does not use. What goes wrong for
/// the bot is logged by ProxyBox. So those two parts are left out, and the rest held to
/// warnings where more would be shown; nothing is shown that `spec` would not show. A `spec`
/// that names the SDK is taken as it is.
fn quiet_sdk(spec: &str) -> Vec<&'static str> {
    if spec.contains("matrix") {
        return Vec::new();
    }
    let mut directives = vec![
        "matrix_sdk::http_client=off",
        "matrix_sdk::latest_events=off",
    ];
    // The level for whatever no directive names: the last bare level, `info` without one; a
    // `spec` of directives for some targets alone shows nothing of the others.
    let default = match spec.trim() {
        "" => Some(tracing_subscriber::filter::LevelFilter::INFO),
        spec => spec
            .split(',')
            .filter_map(|directive| directive.trim().parse().ok())
            .next_back(),
    };
    if default.is_some_and(|level| level > tracing_subscriber::filter::LevelFilter::WARN) {
        directives.extend([
            "matrix_sdk=warn",
            "matrix_sdk_base=warn",
            "matrix_sdk_common=warn",
            "matrix_sdk_crypto=warn",
            "matrix_sdk_sqlite=warn",
        ]);
    }
    directives
}

fn load(path: &Path) -> Result<Servers, Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_owned(),
        source,
    })?;
    let config_error = |source| Error::Config {
        path: path.to_owned(),
        source: Box::new(source),
    };
    let config = Config::parse(&text).map_err(config_error)?;
    config.check_tailscale().map_err(config_error)?;
    config.check_tcp().map_err(config_error)?;
    config.check_upstreams().map_err(config_error)?;
    config.check_forwards().map_err(config_error)?;
    config.check_approvals().map_err(config_error)?;
    let warpgate_checked = config.check_warpgate().map_err(config_error)?;
    let environment_names = config.environment_names().map_err(config_error)?;
    let issuer = config.check_issuer().map_err(config_error)?;
    let limits = config.request_limits().map_err(config_error)?;
    let audit_retention = config.audit_retention().map_err(config_error)?;
    let slack = config
        .slack
        .as_ref()
        .map(|slack| {
            Ok::<_, Error>(Slack {
                bot: read_token(&slack.bot_token_file)?,
                app: read_token(&slack.app_token_file)?,
                debug_reconnects: slack.debug_reconnects,
            })
        })
        .transpose()?;
    let matrix = config
        .matrix
        .as_ref()
        .map(|matrix| {
            Ok::<_, Error>(mondenkind_matrix::Settings {
                homeserver: matrix.homeserver.clone(),
                user: matrix.user.clone(),
                password: read_password(&matrix.password_file)?,
                state_dir: matrix.state_dir.clone(),
                recovery_key: matrix
                    .recovery_key_file
                    .as_deref()
                    .map(read_password)
                    .transpose()?,
            })
        })
        .transpose()?;
    let tailscale = config
        .tailscale
        .as_ref()
        .map(|tailscale| {
            Ok::<_, Error>(Tailscale {
                client_secret: read_secret(&tailscale.oauth_client_secret_file)?,
                config: tailscale.clone(),
            })
        })
        .transpose()?;
    // The section and what its check gives are there together, or neither is.
    let warpgate = config
        .warpgate
        .as_ref()
        .zip(warpgate_checked)
        .map(|(warpgate, (prefix, bastion))| {
            let certificates = warpgate
                .ca_file
                .as_ref()
                .map(|file| {
                    let pem = std::fs::read(file).map_err(|source| Error::Read {
                        path: file.clone(),
                        source,
                    })?;
                    Ok::<_, Error>((file.clone(), pem))
                })
                .transpose()?;
            Ok::<_, Error>(Warpgate {
                url: warpgate.url.clone(),
                token_file: warpgate.token_file.clone(),
                token: read_secret(&warpgate.token_file)?,
                certificates,
                prefix,
                bastion,
                via_tailnet: warpgate.via_tailnet,
            })
        })
        .transpose()?;
    // Their certificates are read, and the pod's variables, now: what is wrong with them is
    // said before anything is served, and by `check`.
    let upstreams =
        mondenkind_proxybox::upstreams::Upstreams::load(&config.upstreams, |variable| {
            std::env::var(variable).ok()
        })
        .map_err(|source| Error::Upstream {
            path: path.to_owned(),
            source: Box::new(source),
        })?;
    let admin_token_file = config.admin_token_file();
    Ok(Servers {
        dns: config.dns,
        environment_names,
        http: config.http,
        tcp: config.tcp,
        forwards: config.forward,
        ntp: config.ntp,
        secrets_key: config.secrets.key_file,
        api: config.api,
        slack,
        matrix,
        tailscale,
        issuer,
        warpgate,
        upstreams,
        admin_token_file,
        state: config.state.path,
        ca_dir: config.tls.ca_dir,
        limits,
        audit_retention,
    })
}

/// Reads and validates a definitions file: the text as written, and what it defines.
fn read_definitions(file: &Path) -> Result<(String, Definitions), Error> {
    let text = std::fs::read_to_string(file).map_err(|source| Error::Read {
        path: file.to_owned(),
        source,
    })?;
    let definitions_error = |source| Error::Definitions {
        path: file.to_owned(),
        source: Box::new(source),
    };
    let definitions = DefinitionsFile::parse(&text)
        .map_err(definitions_error)?
        .into_definitions()
        .map_err(definitions_error)?;
    Ok((text, definitions))
}

/// Writes a definitions file straight into the store, once its environments' nodes name only
/// tags `tags` gives them (with `[tailscale]`; without it there are no nodes).
fn apply_offline(store: &Store, file: &Path, tags: Option<&EnvironmentTags>) -> Result<(), Error> {
    let (_, definitions) = read_definitions(file)?;
    if let Some(tags) = tags {
        tags.check(&definitions.nodes)
            .map_err(|source| Error::NodeTag {
                path: file.to_owned(),
                source,
            })?;
    }
    let before = store.definitions().unwrap_or_default();
    store.replace_definitions(&definitions)?;
    mondenkind_proxybox::definitions::log_set_changes(
        &before.permission_sets,
        &definitions.permission_sets,
    );
    mondenkind_proxybox::state::record_definitions(
        store,
        &before,
        &definitions,
        mondenkind_store::Via::Startup,
        None,
        jiff::Timestamp::now(),
    );
    info!(
        file = %file.display(),
        permission_sets = definitions.permission_sets.len(),
        principals = definitions.attachments.len(),
        environments = definitions.environments.len(),
        "definitions written to the store"
    );
    Ok(())
}

/// Sends a definitions file to the running ProxyBox's admin API.
async fn apply_online(admin: &admin::AdminApi, file: &Path) -> Result<(), Error> {
    let (text, _) = read_definitions(file)?;
    let summary = admin::put_definitions(admin, text).await?;
    info!(
        file = %file.display(),
        permission_sets = summary.permission_sets,
        users = summary.users,
        groups = summary.groups,
        environments = summary.environments,
        "definitions applied"
    );
    Ok(())
}

/// The `audit` subcommand: the trail from the admin API, as JSON lines.
async fn audit(config: &Path, since: &str, environment: Option<&str>) -> Result<(), Error> {
    let servers = load(config)?;
    let address = *servers.api.admin_listen.first().ok_or(Error::NoAdminApi)?;
    let admin = admin::AdminApi::with_token_file(address, &servers.admin_token_file)?;
    for event in admin::get_audit(&admin, since, environment).await? {
        println!("{event}");
    }
    Ok(())
}

/// The `kubernetes` subcommand: the sidecar that follows the cluster.
async fn kubernetes_command(path: &Path, once: bool, print: bool) -> Result<(), Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_owned(),
        source,
    })?;
    let config = Config::parse(&text).map_err(|source| Error::Config {
        path: path.to_owned(),
        source: Box::new(source),
    })?;
    // The tags ProxyBox gives the environments' nodes, which the workloads choose among.
    config.check_tailscale().map_err(|source| Error::Config {
        path: path.to_owned(),
        source: Box::new(source),
    })?;
    let tags = config.tailscale.as_ref().map(EnvironmentTags::from_config);
    let token_file = config.admin_token_file();
    let kubernetes = config.kubernetes.ok_or(Error::NoKubernetes)?;
    let address = *config.api.admin_listen.first().ok_or(Error::NoAdminApi)?;
    // Printing needs no ProxyBox, nor its token.
    let admin = if print {
        admin::AdminApi::new(address, String::new())
    } else {
        admin::AdminApi::with_token_file(address, &token_file)?
    };
    kubernetes::run(
        &kubernetes,
        &admin,
        tags.as_ref(),
        kubernetes::Options {
            once: once || print,
            print,
        },
    )
    .await?;
    Ok(())
}

async fn apply(config: &Path, file: &Path, offline: bool) -> Result<(), Error> {
    let servers = load(config)?;
    if offline {
        let store = Store::open(&servers.state)?;
        return apply_offline(&store, file, servers.environment_tags().as_ref());
    }
    let address = *servers.api.admin_listen.first().ok_or(Error::NoAdminApi)?;
    let admin = admin::AdminApi::with_token_file(address, &servers.admin_token_file)?;
    apply_online(&admin, file).await
}

/// Reads a token file, ignoring surrounding whitespace.
fn read_token(path: &Path) -> Result<Token, Error> {
    Ok(Token::new(read_secret(path)?))
}

/// Reads a file holding one secret, ignoring surrounding whitespace.
fn read_secret(path: &Path) -> Result<String, Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_owned(),
        source,
    })?;
    let secret = text.trim();
    if secret.is_empty() {
        return Err(Error::EmptyToken {
            path: path.to_owned(),
        });
    }
    Ok(secret.to_owned())
}

/// Reads a file holding a password, or a recovery key: all of it but the line break at its
/// end, as a password may begin or end with spaces.
fn read_password(path: &Path) -> Result<String, Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_owned(),
        source,
    })?;
    let password = text
        .strip_suffix('\n')
        .map(|text| text.strip_suffix('\r').unwrap_or(text))
        .unwrap_or(&text);
    if password.is_empty() {
        return Err(Error::EmptyToken {
            path: path.to_owned(),
        });
    }
    Ok(password.to_owned())
}

/// Opens the issuer's key, making it if there is none. A key that would be made at the
/// default place while the one made before the place changed is still there is refused:
/// the tokens would be signed with a key no verifier was given.
fn open_issuer(settings: &IssuerSettings) -> Result<mondenkind_proxybox::oidc::Issuer, Error> {
    let former = Path::new(FORMER_ISSUER_KEY_FILE);
    if settings.key_file_is_default && !settings.key_file.exists() && former.exists() {
        return Err(Error::FormerKey {
            wanted: settings.key_file.clone(),
            former: former.to_owned(),
        });
    }
    Ok(mondenkind_proxybox::oidc::Issuer::open(
        &settings.key_file,
        settings.url.clone(),
    )?)
}

/// Prints the issuer's JWKS, for verifiers that are given the keys; `for_gcp` when it is
/// the pool's provider that is asked about.
fn issuer_jwks(path: &Path, for_gcp: bool) -> Result<(), Error> {
    let servers = load(path)?;
    let settings = servers.issuer.as_ref().ok_or(if for_gcp {
        Error::NoGcp
    } else {
        Error::NoIssuer
    })?;
    if for_gcp && settings.gcp.is_none() {
        return Err(Error::NoGcp);
    }
    let issuer = open_issuer(settings)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&issuer.jwks()).expect("plain data")
    );
    Ok(())
}

fn check(path: &Path) -> Result<(), Error> {
    let servers = load(path)?;
    if servers.dns.upstream.is_empty() {
        return Err(Error::NoUpstream);
    }
    // The client for Warpgate is made as `run` makes it, so that certificates that are
    // none, or a token Warpgate could not read, are said here. Warpgate itself is not asked.
    if let Some(warpgate) = &servers.warpgate {
        warpgate.api()?;
    }
    info!(path = %path.display(), "configuration is valid");
    Ok(())
}

async fn run(
    path: &Path,
    apply: Option<&Path>,
    advertise_hosts: Vec<std::net::IpAddr>,
) -> Result<(), Error> {
    let servers = load(path)?;
    // The issuer, when configured: one key signs the tokens programs inside check and the
    // ones for GCP's workload identity federation. The environment API hands them out, and
    // the proxies put the former into requests.
    let (jwt, gcp) = match &servers.issuer {
        Some(settings) => {
            let issuer = Arc::new(open_issuer(settings)?);
            info!(
                issuer = %issuer.issuer(),
                kid = %issuer.kid(),
                lifetime = %settings.jwt_lifetime,
                "issuing tokens for programs that check them"
            );
            let gcp = settings.gcp.as_ref().map(|gcp| {
                info!(
                    audience = %gcp.audience,
                    lifetime = %gcp.token_lifetime,
                    "issuing OIDC tokens for GCP's workload identity federation"
                );
                Arc::new(mondenkind_proxybox::gcp::Gcp::new(
                    issuer.clone(),
                    gcp.audience.clone(),
                    gcp.token_lifetime,
                ))
            });
            let jwt = Arc::new(mondenkind_proxybox::jwt::Jwt::new(
                issuer,
                settings.jwt_lifetime,
                settings.gcp.as_ref().map(|gcp| gcp.audience.clone()),
            ));
            (Some(jwt), gcp)
        }
        None => (None, None),
    };
    if servers.dns.upstream.is_empty() {
        return Err(Error::NoUpstream);
    }
    // The client for Warpgate, when configured: what is wrong with the files it is made of
    // is said now, before anything is served. Warpgate itself is asked later, and where it
    // is called over the tailnet, the node is put under the client once it is up.
    let warpgate = servers
        .warpgate
        .as_ref()
        .map(|warpgate| {
            let (url, prefix) = (warpgate.url.clone(), warpgate.prefix.clone());
            Ok::<_, Error>((url, prefix, warpgate.bastion.clone(), warpgate.api()?))
        })
        .transpose()?;
    let warpgate_via_tailnet = servers
        .warpgate
        .as_ref()
        .is_some_and(|warpgate| warpgate.via_tailnet);
    let store = Arc::new(Store::open(&servers.state)?);
    info!(path = %servers.state.display(), "store opened");
    if let Some(file) = apply {
        apply_offline(&store, file, servers.environment_tags().as_ref())?;
    }
    let posts = store.channel_posts()?;
    let tcp_addresses: SharedAddressBook = Arc::new(Mutex::new(AddressBook::load(
        store.clone(),
        servers.tcp.addresses,
    )?));
    let mut loaded = PersistentPolicy::load(store, servers.limits)?;
    // Where the bastion is, the configuration says and no definition does: told to the
    // policy before anything asks it, an environment that holds a role at Warpgate may
    // look the bastion's name up and connect to it there, to log in.
    loaded.set_bastion(
        warpgate
            .as_ref()
            .map(|(_, _, bastion, _)| bastion.address()),
    );
    let policy: SharedPolicy = state::share(loaded);
    let authority = Arc::new(mondenkind_tls::Authority::load_or_create(&servers.ca_dir)?);
    // The tailnet first: names under its split DNS suffixes live there, and are reached from
    // ProxyBox's node for ProxyBox's own calls, from an environment's own node for the
    // environment's.
    // The egresses' own forward proxies, by egress, for later.
    let egress_proxies: Vec<(String, SocketAddr)> = servers
        .tailscale
        .iter()
        .flat_map(|tailscale| &tailscale.config.egress)
        .flat_map(|(name, egress)| {
            egress
                .proxy_listen
                .iter()
                .map(move |address| (name.clone(), *address))
        })
        .collect();
    let tailscale = match servers.tailscale {
        Some(tailscale) => Some(start_tailscale(tailscale, policy.clone(), advertise_hosts).await?),
        None => None,
    };
    // Warpgate called from the node, where the section says so: never from the host's
    // network in its stead, where the name may be somebody else's.
    let warpgate = warpgate.map(|(url, prefix, bastion, api)| {
        let api = if warpgate_via_tailnet {
            let up = tailscale
                .as_ref()
                .expect("the configuration's check refuses via_tailnet without [tailscale]");
            info!(%url, node = up.node.hostname(), "Warpgate is called from the tailnet node");
            api.through(Arc::new(mondenkind_proxybox::warpgate::FromNode::new(
                up.node.clone(),
            )))
        } else {
            api
        };
        (url, prefix, bastion, api)
    });
    let private_names = match &tailscale {
        Some(up) => {
            let names = Arc::new(PrivateNames::new(up.node.clone()));
            info!(suffixes = ?names.suffixes().await, "names under these suffixes live on the tailnet: environments reach them from nodes of their own, and those without one do not");
            Some(names)
        }
        None => None,
    };
    let resolver = HickoryResolver::from_name_servers(
        servers
            .dns
            .upstream
            .iter()
            .copied()
            .map(name_server)
            .collect(),
    )
    .map_err(Error::Resolver)?;

    // What becomes of each environment's attempts, for the agent inside it to read.
    let env_log = Arc::new(EnvLog::new());
    env_log.count_on(mondenkind_proxybox::state::read(&policy).audit().clone());
    let environment_names = servers.environment_names.clone();
    info!(
        domain = %environment_names.domain(),
        "environments reach one another as <environment>.<domain>, where their sets and what they open say so"
    );
    let upstreams = Arc::new(servers.upstreams);
    for upstream in upstreams.iter() {
        info!(
            name = %upstream.name,
            address = %upstream.address,
            server_name = ?upstream.tls.server_name,
            "upstream: environments granted the name reach this address, looked into, its certificate verified with its own CA alone"
        );
    }
    let mut query_handler = PolicyQueryHandler::new(policy.clone(), resolver.clone())
        .with_upstreams(upstreams.clone())
        .with_tcp_addresses(tcp_addresses.clone())
        .with_environment_names(environment_names.clone())
        .with_env_log(env_log.clone());
    if let Some(names) = &private_names {
        query_handler = query_handler.with_private_names(names.clone());
    }
    let mut dns = HickoryServer::new(query_handler, ServerOptions::default());
    for address in &servers.dns.listen {
        let bind = |source| Error::Bind {
            address: *address,
            source,
        };
        dns.register_udp_socket(UdpSocket::bind(address).await.map_err(bind)?);
        dns.register_tcp_listener(TcpListener::bind(address).await.map_err(bind)?);
        info!(%address, "listening for DNS over UDP and TCP");
    }
    info!(upstream = ?servers.dns.upstream, "forwarding allowed queries");

    let upstream_tls = mondenkind_http::upstream_tls_config()?;
    let tls = authority.server_config()?;
    // Every connection to a public name, the proxies' and the token minter's, takes the same
    // road, the host's network. A name on the tailnet is reached from ProxyBox's node by the
    // minter, and by an environment from its own node, or not at all.
    let mut origins = Origins::new(resolver).with_environment_names(environment_names.clone());
    if let Some(names) = &private_names {
        origins = origins.with_private(names.clone());
    }
    let origins = Arc::new(origins);
    let github = Arc::new(mondenkind_proxybox::github::Minter::new(origins.clone())?);
    let google = Arc::new(mondenkind_proxybox::google::Google::new(origins.clone())?);
    let pagerduty = Arc::new(mondenkind_proxybox::pagerduty::Pagerduty::new(
        origins.clone(),
    )?);
    let slack = Arc::new(mondenkind_proxybox::slack::Slack::new(origins.clone())?);
    // Asks the cluster ProxyBox runs in for the first token it wants, and not before.
    let service_accounts =
        Arc::new(mondenkind_proxybox::service_accounts::ServiceAccounts::in_cluster());
    let environment_nodes = tailscale.as_ref().map(|up| up.nodes.clone());
    let egresses = tailscale.as_ref().map(|up| up.egresses.clone());
    // What the forward proxy learns of Cloud SQL instances' addresses serves the transparent
    // listeners too, and the other way round.
    let cloudsql = Arc::new(mondenkind_proxybox::cloudsql::Addresses::new());
    // Both proxies take the same turns for the bodies request rules judge, and keep their
    // tunnels together, for those a rule comes to apply to to be cut.
    let body_slots = Arc::new(mondenkind_proxybox::inspect::BodySlots::default());
    let tunnels = Arc::new(mondenkind_proxybox::request_rules::Tunnels::default());
    tokio::spawn(
        mondenkind_proxybox::request_rules::cut_tunnels_as_rules_change(
            policy.clone(),
            tunnels.clone(),
        ),
    );
    let connect_handler = |tls| {
        let mut handler = PolicyConnectHandler::with_origins(policy.clone(), origins.clone())
            .with_environment_names(environment_names.clone())
            .with_upstreams(upstreams.clone())
            .with_env_log(env_log.clone())
            .with_body_slots(body_slots.clone())
            .with_tunnels(tunnels.clone());
        if let Some(nodes) = &environment_nodes {
            handler = handler.with_environment_nodes(nodes.clone());
        }
        if let Some(egresses) = &egresses {
            handler = handler.with_egresses(egresses.clone());
        }
        if let Some(gcp) = &gcp {
            handler = handler.with_gcp(gcp.clone());
        }
        if let Some(jwt) = &jwt {
            handler = handler.with_jwt(jwt.clone());
        }
        handler
            .with_google(google.clone())
            .with_pagerduty(pagerduty.clone())
            .with_slack(slack.clone())
            .with_service_accounts(service_accounts.clone())
            .with_cloudsql(cloudsql.clone())
            .with_tls(tls, github.clone())
            .with_tcp_addresses(tcp_addresses.clone())
    };
    let http = HttpProxy::new(connect_handler(tls.clone()), upstream_tls.clone());
    let transparent = TransparentProxy::new(connect_handler(tls), upstream_tls);
    let bind = |address: &SocketAddr, what: &'static str| {
        let address = *address;
        async move {
            let listener = TcpListener::bind(address)
                .await
                .map_err(|source| Error::Bind { address, source })?;
            info!(%address, "listening for {what}");
            Ok::<_, Error>(listener)
        }
    };
    let mut proxy_tasks = tokio::task::JoinSet::new();
    for address in &servers.http.listen {
        let listener = bind(address, "HTTP proxy connections").await?;
        let http = http.clone();
        proxy_tasks.spawn(async move { http.serve(listener).await });
    }
    // The forward proxies of the egresses: every connection to one goes out through its
    // egress. Without [tailscale] there are none; the configuration's check keeps them
    // apart from [http] listen.
    for (name, address) in &egress_proxies {
        let listener = bind(
            address,
            "HTTP proxy connections that go out through an egress",
        )
        .await?;
        info!(%address, egress = %name, "connections to this forward proxy go out through the egress");
        let http = http.clone();
        let name = name.clone();
        proxy_tasks.spawn(async move { http.serve_through(listener, name).await });
    }
    for address in &servers.http.transparent_tls_listen {
        let listener = bind(address, "redirected TLS connections").await?;
        let transparent = transparent.clone();
        proxy_tasks.spawn(async move { transparent.serve_tls(listener).await });
    }
    for address in &servers.tcp.transparent_listen {
        let listener = bind(address, "redirected TCP connections").await?;
        let transparent = transparent.clone();
        proxy_tasks.spawn(async move { transparent.serve_tcp(listener).await });
    }
    for address in &servers.http.transparent_http_listen {
        let listener = bind(address, "redirected HTTP connections").await?;
        let transparent = transparent.clone();
        proxy_tasks.spawn(async move { transparent.serve_http(listener).await });
    }
    for ForwardConfig { listen, to } in servers.forwards {
        let listener = bind(&listen, "connections to lead into an environment").await?;
        proxy_tasks.spawn(mondenkind_proxybox::forward::serve(
            listener,
            to,
            policy.clone(),
        ));
    }
    let serve_http = async {
        if proxy_tasks.is_empty() {
            std::future::pending::<()>().await;
        }
        proxy_tasks
            .join_next()
            .await
            .expect("at least one listener")
    };

    // One approval channel at most: the configuration's check refuses both.
    let (notifications, approval_channel, serve_approvals) = match (servers.slack, servers.matrix) {
        (Some(slack), _) => {
            let posted = posted_on(&posts, mondenkind_slack::CHANNEL_NAME);
            let (notifications, channel, notifier, socket) =
                start_slack(slack, posted, policy.clone())?;
            let serve = async move {
                tokio::select! {
                    _ = notifier => {},
                    _ = socket => {},
                }
            };
            (
                notifications,
                Some(channel),
                Box::pin(serve) as std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>,
            )
        }
        (None, Some(matrix)) => {
            let posted = posted_on(&posts, mondenkind_matrix::CHANNEL_NAME);
            let (notifications, channel, notifier, bot) =
                start_matrix(matrix, posted, policy.clone()).await?;
            let serve = async move {
                tokio::select! {
                    _ = notifier => {},
                    _ = bot => {},
                }
            };
            (notifications, Some(channel), Box::pin(serve) as _)
        }
        (None, None) => {
            info!("no approval channel configured; requests are decided over the admin API");
            (
                Notifications::none(),
                None,
                Box::pin(std::future::pending()) as _,
            )
        }
    };
    let nodes = tailscale.as_ref().map(|up| up.nodes.clone());
    match &nodes {
        Some(nodes) => {
            let wanted = Nodes::wanted(state::read(&policy).definitions());
            nodes.sync(wanted).await;
        }
        None => {
            let defined = state::read(&policy).definitions().nodes.len();
            if defined > 0 {
                warn!(
                    environments = defined,
                    "environments define tailnet nodes, but there is no [tailscale] section; they get none"
                );
            }
        }
    }
    // The egresses' nodes; one that cannot join now is tried again. What the definitions
    // name and the configuration does not declare is said, since connections that are to go
    // out there fail.
    if let Some(egresses) = &egresses {
        egresses.join_missing().await;
        egresses.look().await;
        egresses.keep();
    }
    warn_of_undeclared_egresses(&policy, egresses.as_deref());

    // Warpgate, when configured: what keeps the environments' users there, and what the
    // API asks about logging in as them, which holds the keeper's own keys. A login is
    // signed with the key a round gave the user, and only while the rounds say that the
    // user is what it is to be.
    let warpgate = warpgate.map(|(url, prefix, bastion, api)| {
        use mondenkind_proxybox::warpgate_login::Logins;
        use mondenkind_proxybox::warpgate_sync::Keeper;
        let keeper = Keeper::new(url, api, policy.clone(), prefix.clone());
        let logins = Arc::new(Logins::new(bastion, prefix, keeper.keys()));
        (keeper, logins)
    });
    // Connections to Cloud SQL instances, at the addresses the Admin API gives for them:
    // learnt by watching that API where Google's credentials are pinned, which takes the
    // environments' own GCP tokens.
    let cloudsql_port = gcp.as_ref().map(|_| mondenkind_core::CLOUDSQL_SERVER_PORT);
    let api_state = api::ApiState {
        policy: policy.clone(),
        notifications: notifications.clone(),
        approval_channel,
        authority: Some(authority.clone()),
        injector: Arc::new({
            let injector = mondenkind_proxybox::http::PolicyRequestHandler::new(
                policy.clone(),
                github.clone(),
            )
            .with_env_log(env_log.clone())
            .with_google(google.clone())
            .with_pagerduty(pagerduty.clone())
            .with_slack(slack.clone())
            .with_service_accounts(service_accounts.clone());
            match &jwt {
                Some(jwt) => injector.with_jwt(jwt.clone()),
                None => injector,
            }
        }),
        github: github.clone(),
        mcp: Arc::new(mondenkind_proxybox::mcp::Relay::new()?),
        nodes: nodes.clone(),
        dist_dir: servers.api.dist_dir.clone(),
        env_log: env_log.clone(),
        gcp,
        jwt: jwt.clone(),
        listeners: api::Listeners {
            forward_proxy: servers.http.listen.first().map(|a| a.port()),
            ntp: servers.ntp.listen.first().map(|a| a.port()),
            transparent_tls: servers
                .http
                .transparent_tls_listen
                .first()
                .map(|a| a.port()),
            transparent_http: servers
                .http
                .transparent_http_listen
                .first()
                .map(|a| a.port()),
            tcp_transparent: servers.tcp.transparent_listen.first().map(|a| a.port()),
            tcp_addresses: servers.tcp.addresses.to_string(),
            cloudsql: cloudsql_port,
        },
        environment_names: environment_names.clone(),
        warpgate: warpgate.as_ref().map(|(_, logins)| logins.clone()),
        egresses: egresses.clone(),
    };
    // The key that seals owners' secrets, when they may store them.
    if let Some(key_file) = &servers.secrets_key {
        let vault = mondenkind_proxybox::secrets::Vault::from_key_file(key_file)?;
        vault.install();
        if key_file.parent() == servers.state.parent() {
            warn!(
                key_file = %key_file.display(),
                "the key that seals owners' secrets is beside the state database: a backup of the one carries the other"
            );
        }
        info!(key_file = %key_file.display(), "owners may store secrets");
    }
    // Time for the environments, from ProxyBox's clock, to environments alone.
    for address in &servers.ntp.listen {
        let socket = UdpSocket::bind(address)
            .await
            .map_err(|source| Error::Bind {
                address: *address,
                source,
            })?;
        let policy = policy.clone();
        let known: Arc<dyn Fn(std::net::IpAddr) -> bool + Send + Sync> = Arc::new(move |ip| {
            mondenkind_proxybox::state::read(&policy)
                .identify(ip)
                .is_some()
        });
        info!(%address, "serving NTP");
        tokio::spawn(async move {
            if let Err(error) = mondenkind_proxybox::ntp::serve(socket, known).await {
                tracing::error!(%error, "the NTP server stopped");
            }
        });
    }
    // The audit trail's counts go to the store every minute; the old trail goes once a day.
    tokio::spawn(
        mondenkind_proxybox::state::read(&policy)
            .audit()
            .clone()
            .run(Some(servers.audit_retention)),
    );
    // Warpgate, when configured: the users of the environments are kept there, round after
    // round, each round asking first which release it is and what the token may do there.
    // Nothing waits for that, and nothing stops over it. Without the section, the roles
    // that permission sets name are given to nobody, which is worth a word.
    match warpgate {
        Some((keeper, _)) => {
            tokio::spawn(keeper.run());
        }
        None => {
            let sets = state::read(&policy)
                .definitions()
                .permission_sets
                .iter()
                .filter(|set| {
                    set.permissions
                        .iter()
                        .any(|permission| permission.warpgate().is_some())
                })
                .count();
            if sets > 0 {
                warn!(
                    permission_sets = sets,
                    "permission sets name roles at Warpgate, but there is no [warpgate] section; nobody is given them"
                );
            }
        }
    }
    // The admin API's tokens: the operator's, made on the first start (`apply` and
    // `kubernetes` read it), and people's own, which the operator gives them.
    let admin_tokens = if servers.api.admin_listen.is_empty() {
        admin::AdminTokens::operator(String::new())
    } else {
        admin::AdminTokens::new(
            admin::token_or_create(&servers.admin_token_file)?,
            admin::people_tokens(&servers.api.admin_users)?,
        )?
    };
    let mut api_servers = tokio::task::JoinSet::new();
    for (addresses, router, what) in [
        (
            &servers.api.listen,
            api::environment_router(api_state.clone()),
            "environment API",
        ),
        (
            &servers.api.admin_listen,
            admin::not_for_environments(
                admin::guarded(api::admin_router(api_state), admin_tokens.clone()),
                policy.clone(),
            ),
            "admin API",
        ),
    ] {
        for address in addresses {
            let listener = TcpListener::bind(address)
                .await
                .map_err(|source| Error::Bind {
                    address: *address,
                    source,
                })?;
            info!(%address, "listening for {what} connections");
            let service = router
                .clone()
                .into_make_service_with_connect_info::<SocketAddr>();
            api_servers.spawn(async move { axum::serve(listener, service).await });
        }
    }
    let serve_api = async {
        if api_servers.is_empty() {
            std::future::pending::<()>().await;
        }
        api_servers
            .join_next()
            .await
            .expect("at least one listener")
    };

    let (node, serve_user_api) = match tailscale {
        Some(TailscaleUp {
            node,
            listener,
            identity,
            nodes,
            egresses: _,
        }) => {
            let service = user_api::user_router(user_api::UserApiState {
                policy: policy.clone(),
                identity,
                notifications: notifications.clone(),
                nodes: Some(nodes),
                jwt: jwt.clone(),
                github_logins: Arc::new(mondenkind_proxybox::github_login::Logins::new(
                    policy.clone(),
                    github.clone(),
                )),
                google_logins: Arc::new(mondenkind_proxybox::google_login::Logins::new(
                    policy.clone(),
                    google.clone(),
                )),
                pagerduty_logins: Arc::new(mondenkind_proxybox::pagerduty_login::Logins::new(
                    policy.clone(),
                    pagerduty.clone(),
                )),
                slack_logins: Arc::new(mondenkind_proxybox::slack_login::Logins::new(
                    policy.clone(),
                    slack.clone(),
                )),
                environment_names: environment_names.clone(),
                egresses: egresses.clone(),
            })
            .into_make_service_with_connect_info::<TailnetPeer>();
            let serve = async move { axum::serve(listener, service).await };
            (
                Some(node),
                Box::pin(serve)
                    as std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>>>>,
            )
        }
        None => (None, Box::pin(std::future::pending()) as _),
    };

    let sweep = expire_overdue_requests(policy.clone(), notifications);
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(Error::Signals)?;

    tokio::select! {
        _ = sweep => unreachable!("the sweep never ends"),
        _ = serve_approvals => unreachable!("the approval channel's tasks never end"),
        result = dns.block_until_done() => result.map_err(Error::Server)?,
        result = serve_http => result.expect("serve task panicked").map_err(Error::Proxy)?,
        result = serve_api => result.expect("api task panicked").map_err(Error::Api)?,
        result = serve_user_api => result.map_err(Error::Api)?,
        _ = shutdown_signal(&mut terminate) => {
            info!("shutting down");
            if let Some(nodes) = &nodes {
                nodes.shutdown().await;
            }
            if let Some(egresses) = &egresses {
                egresses.shutdown().await;
            }
            if let Some(node) = &node {
                node.shutdown().await;
            }
            dns.shutdown_gracefully().await.map_err(Error::Server)?;
        }
    }
    Ok(())
}

/// Resolves on SIGINT (ctrl-c at a terminal) or SIGTERM (what a container runtime sends to
/// stop a pod; as PID 1 the process would otherwise ignore it and be killed at the deadline).
async fn shutdown_signal(terminate: &mut tokio::signal::unix::Signal) {
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate.recv() => {}
    }
}

/// ProxyBox on the tailnet: its own node with the user API's listener, who is behind a
/// tailnet address, the environments' nodes and the egresses.
struct TailscaleUp {
    node: Arc<dyn Node>,
    listener: NodeListener,
    identity: Arc<Identity>,
    nodes: Arc<Nodes>,
    egresses: Arc<Egresses>,
}

/// Says which egresses the definitions name, in sets or for environments, that the
/// configuration does not declare: connections that are to go out through one fail.
fn warn_of_undeclared_egresses(policy: &SharedPolicy, egresses: Option<&Egresses>) {
    let declared: std::collections::BTreeSet<&mondenkind_core::EgressName> =
        egresses.into_iter().flat_map(|e| e.names()).collect();
    let policy = state::read(policy);
    let definitions = policy.definitions();
    let named: std::collections::BTreeSet<&mondenkind_core::EgressName> = definitions
        .permission_sets
        .iter()
        .flat_map(|set| set.permissions.iter().filter_map(|p| p.egress()))
        .chain(definitions.egress.values())
        .collect();
    let undeclared: Vec<String> = named
        .difference(&declared)
        .map(ToString::to_string)
        .collect();
    if !undeclared.is_empty() {
        warn!(
            egresses = %undeclared.join(", "),
            "the definitions name egresses that [tailscale.egress] does not declare; connections that are to go out through them fail"
        );
    }
}

/// How ProxyBox's own node joins, on the first of the fixed UDP ports when there are some.
/// Its tag is `tag`, but it does not have to carry that and no other: a node that comes back
/// with its keys is the device it is, as one whose `tag` has since changed is, rather than
/// be logged out.
fn own_node_config(config: &TailscaleConfig, reachability: Option<&Reachability>) -> NodeConfig {
    let udp_port = reachability.and_then(|reach| reach.port(0));
    NodeConfig {
        hostname: config.hostname.clone(),
        tags: vec![config.tag.clone()],
        ephemeral: true,
        control_url: None,
        udp_port,
        static_endpoints: match (reachability, udp_port) {
            (Some(reach), Some(port)) => reach.endpoints(port),
            _ => Vec::new(),
        },
        exit_node: None,
        exact_tags: false,
    }
}

/// The egresses the configuration declares, their nodes on the fixed UDP ports after
/// ProxyBox's own, one each in name order. Like ProxyBox's own node, an egress node comes
/// back with its keys whatever tags it carries.
fn egress_specs(config: &TailscaleConfig, reachability: Option<&Reachability>) -> Vec<EgressSpec> {
    config
        .egress
        .iter()
        .enumerate()
        .map(|(index, (name, egress))| {
            let udp_port = reachability.and_then(|reach| reach.port(1 + index));
            EgressSpec {
                name: mondenkind_core::EgressName::new(name.as_str())
                    .expect("the configuration's check takes egress names that are names"),
                node: NodeConfig {
                    hostname: mondenkind_proxybox::config::egress_hostname(&config.hostname, name),
                    tags: vec![
                        config
                            .egress_tag
                            .clone()
                            .unwrap_or_else(|| config.tag.clone()),
                    ],
                    ephemeral: true,
                    control_url: None,
                    udp_port,
                    static_endpoints: match (reachability, udp_port) {
                        (Some(reach), Some(port)) => reach.endpoints(port),
                        _ => Vec::new(),
                    },
                    exit_node: Some(ExitNode {
                        name: egress.exit_node.clone(),
                        tag: egress.exit_node_tag.clone(),
                    }),
                    exact_tags: false,
                },
                proxy_ports: egress.proxy_listen.iter().map(|a| a.port()).collect(),
            }
        })
        .collect()
}

/// Starts the tailnet daemon, joins the tailnet as ProxyBox's own node and opens the user
/// API's port on it. The node is ephemeral, like every node ProxyBox makes, so nothing is
/// left behind when it is gone for good; its keys in `key_dir` bring it back as the same
/// device after a restart.
async fn start_tailscale(
    tailscale: Tailscale,
    policy: SharedPolicy,
    advertise_hosts: Vec<std::net::IpAddr>,
) -> Result<TailscaleUp, Error> {
    let config = tailscale.config;
    // Fixed UDP ports: ProxyBox's own node takes the first, the environments' nodes the rest,
    // and every node tells peers to reach it at the advertised hosts on its port.
    let mut hosts = config.advertise_hosts.clone();
    hosts.extend(advertise_hosts);
    hosts.dedup();
    let reachability = config.udp_ports.as_ref().map(|ports| Reachability {
        ports: ports.first..=ports.last,
        hosts,
    });
    // Then the egress nodes, one port each in name order, and the environments' nodes the
    // rest.
    let environments_reachability = reachability
        .as_ref()
        .map(|reach| reach.after(1 + config.egress.len()));
    let egress_specs = egress_specs(&config, reachability.as_ref());
    let daemon = Daemon::spawn(Launch {
        binary: config.daemon.clone(),
        socket_dir: config.socket_dir.clone(),
        state_dir: config.key_dir.clone(),
        verbose: config.daemon_verbose,
        mtu: config.mtu,
    })
    .await
    .map_err(Error::TailnetDaemon)?;
    info!(sockets = %daemon.socket_dir().display(), state = %config.key_dir.display(), "the tailnet daemon is up");
    let api = Arc::new(
        mondenkind_tailnet::Api::new(
            &config.tailnet,
            &config.oauth_client_id,
            tailscale.client_secret,
        )
        .map_err(Error::TailscaleApi)?,
    );
    let node_config = own_node_config(&config, reachability.as_ref());
    let own_port = node_config.udp_port;
    if let Some(port) = own_port {
        info!(hostname = %config.hostname, udp_port = port, endpoints = ?node_config.static_endpoints, "the node binds a fixed UDP port");
    }
    let mint = async || {
        api.create_auth_key(
            std::slice::from_ref(&config.tag),
            true,
            &format!("mondenkind node {}", config.hostname),
        )
        .await
    };
    let node = join_or_mint(&daemon, node_config, mint)
        .await
        .map_err(Error::Join)?;
    let (v4, v6) = node.addresses().await.map_err(Error::Node)?;
    let listener = node
        .listen(config.user_api_port)
        .await
        .map_err(Error::Node)?;
    info!(
        hostname = %config.hostname,
        %v4,
        %v6,
        url = %format!("http://{}.{}:{}/", config.hostname, config.tailnet, config.user_api_port),
        "on the tailnet; the user API is on the node"
    );
    let identity = Arc::new(Identity::new(policy.clone(), node.clone()));
    let daemon: Arc<dyn mondenkind_tailnet::Tailnet> = Arc::new(daemon);
    let egresses = Arc::new(Egresses::new(
        daemon.clone(),
        api.clone(),
        config
            .egress_tag
            .clone()
            .unwrap_or_else(|| config.tag.clone()),
        egress_specs,
    ));
    let nodes = Arc::new(
        Nodes::new(
            daemon,
            api,
            EnvironmentTags::from_config(&config),
            config.hostname.clone(),
            policy,
        )
        .reserving(egresses.hostnames().map(str::to_owned))
        .with_reachability(environments_reachability),
    );
    Ok(TailscaleUp {
        node,
        listener: NodeListener::new(config.hostname, listener),
        identity,
        nodes,
        egresses,
    })
}

/// Builds the Slack channel around the policy: the notifier that posts requests, and the
/// Socket Mode client that brings decisions back. The channel itself is handed out too, for
/// the API to ask what it shows whole before a request is taken.
fn start_slack(
    slack: Slack,
    posted: BTreeMap<mondenkind_core::RequestId, Vec<MessageRef>>,
    policy: SharedPolicy,
) -> Result<
    (
        Notifications,
        Arc<dyn ApprovalChannel>,
        impl std::future::Future<Output = ()>,
        impl std::future::Future<Output = ()>,
    ),
    Error,
> {
    let bot = WebApi::new(slack.bot).map_err(Error::Slack)?;
    let app = WebApi::new(slack.app).map_err(Error::Slack)?;
    let users = state::read(&policy)
        .definitions()
        .contacts
        .values()
        .filter(|contacts| contacts.contains_key(mondenkind_slack::CHANNEL_NAME))
        .count();
    let group_channels = state::read(&policy)
        .definitions()
        .group_contacts
        .values()
        .filter(|contacts| contacts.contains_key(mondenkind_slack::CHANNEL_NAME))
        .count();
    let (notifications, events) = mondenkind_proxybox::notify::channel();
    let channel = SlackChannel::new(
        bot,
        PolicyDecisionHandler::new(policy.clone(), mondenkind_slack::CHANNEL_NAME)
            .with_notifications(notifications.clone()),
    );
    let notifier = Notifier::new(policy, Box::new(channel.clone()), events).with_posted(posted);
    let socket = SocketMode::new(app).with_debug_reconnects(slack.debug_reconnects);
    info!(users, group_channels, "approvals over Slack");
    Ok((
        notifications,
        Arc::new(channel.clone()),
        notifier.run(),
        socket.run(Arc::new(channel)),
    ))
}

/// Where requests were posted over `channel`, as the store keeps it.
fn posted_on(
    posts: &BTreeMap<mondenkind_core::RequestId, Vec<mondenkind_store::ChannelPost>>,
    channel: &str,
) -> BTreeMap<mondenkind_core::RequestId, Vec<MessageRef>> {
    posts
        .iter()
        .map(|(id, posts)| {
            let messages = posts
                .iter()
                .filter(|post| post.channel == channel)
                .map(|post| MessageRef::new(&post.message))
                .collect::<Vec<_>>();
            (id.clone(), messages)
        })
        .filter(|(_, messages)| !messages.is_empty())
        .collect()
}

/// Builds the Matrix channel around the policy: the notifier that posts requests, and the bot
/// that logs in, keeps in sync and brings decisions back. The channel knows the posts made
/// before, so that reactions and replies to them are still taken. A store the bot cannot open
/// stops ProxyBox here; the homeserver is asked only once ProxyBox serves, and what fails
/// there is tried again while it does.
async fn start_matrix(
    settings: mondenkind_matrix::Settings,
    posted: BTreeMap<mondenkind_core::RequestId, Vec<MessageRef>>,
    policy: SharedPolicy,
) -> Result<
    (
        Notifications,
        Arc<dyn ApprovalChannel>,
        impl std::future::Future<Output = ()>,
        impl std::future::Future<Output = ()>,
    ),
    Error,
> {
    use mondenkind_matrix::{Bot, CHANNEL_NAME, MatrixChannel};
    let homeserver = settings.homeserver.clone();
    let user = settings.user.clone();
    let bot = Bot::open(settings).await?;
    let (users, group_rooms) = {
        let policy = state::read(&policy);
        let definitions = policy.definitions();
        let on_matrix =
            |contacts: &&mondenkind_store::Contacts| contacts.contains_key(CHANNEL_NAME);
        (
            definitions.contacts.values().filter(on_matrix).count(),
            definitions
                .group_contacts
                .values()
                .filter(on_matrix)
                .count(),
        )
    };
    let (notifications, events) = mondenkind_proxybox::notify::channel();
    let channel = MatrixChannel::new(
        bot.clone(),
        PolicyDecisionHandler::new(policy.clone(), CHANNEL_NAME)
            .with_notifications(notifications.clone()),
    )
    .with_posted(posted.iter().flat_map(|(id, messages)| {
        messages
            .iter()
            .map(move |message| (id.to_string(), message.clone()))
    }));
    let notifier =
        Notifier::new(policy.clone(), Box::new(channel.clone()), events).with_posted(posted);
    // The rooms the bot accepts invites to: those the definitions name as groups', as they
    // stand when the invite comes.
    let named = move |room: &str| {
        state::read(&policy)
            .definitions()
            .group_contacts
            .values()
            .any(|contacts| contacts.get(CHANNEL_NAME).map(String::as_str) == Some(room))
    };
    info!(%homeserver, %user, users, group_rooms, "approvals over Matrix");
    let run = bot.run(channel.clone(), named);
    Ok((notifications, Arc::new(channel), notifier.run(), run))
}

/// How often pending requests are checked against the pending timeout, and the values of
/// temporary secrets against the end of their requests.
const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// Expires overdue permission requests, and forgets the values of temporary secrets whose
/// requests ended, forever.
async fn expire_overdue_requests(policy: SharedPolicy, notifications: Notifications) {
    let mut ticks = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        ticks.tick().await;
        let now = jiff::Timestamp::now();
        let (expired, saved) = {
            let mut policy = state::write(&policy);
            let expired = policy.expire_overdue_requests(now);
            policy.forget_ended_temporary_secrets(now);
            expired
        };
        if let Err(error) = saved {
            error!(%error, "expiry not saved");
        }
        for request in expired {
            warn!(%request, "permission request expired without a decision");
            notifications.changed(&request);
        }
    }
}

/// Upstream reachable over UDP with TCP fallback at `address`.
fn name_server(address: SocketAddr) -> NameServerConfig {
    let mut udp = ConnectionConfig::udp();
    udp.port = address.port();
    let mut tcp = ConnectionConfig::tcp();
    tcp.port = address.port();
    NameServerConfig::new(address.ip(), true, vec![udp, tcp])
}

#[cfg(test)]
mod tests {
    use mondenkind_tailnet::Tailnet;
    use mondenkind_tailnet::fake::FakeTailnet;

    use super::*;

    #[tokio::test]
    async fn proxyboxs_own_node_and_the_egress_nodes_come_back_with_their_keys_whatever_they_carry()
    {
        let config = Config::parse(
            "[tailscale]\ntailnet = \"t.ts.net\"\noauth_client_id = \"k\"\n\
             oauth_client_secret_file = \"/s\"\ntag = \"tag:mondenkind\"\nkey_dir = \"/k\"\n\
             egress_tag = \"tag:mondenkind-egress\"\n\
             [tailscale.egress.jp]\nexit_node = \"jp-exit\"\n",
        )
        .unwrap()
        .tailscale
        .unwrap();
        let mut nodes = vec![own_node_config(&config, None)];
        nodes.extend(
            egress_specs(&config, None)
                .into_iter()
                .map(|spec| spec.node),
        );
        assert_eq!(nodes.len(), 2);
        let tailnet = FakeTailnet::new();
        for node in nodes {
            assert!(!node.exact_tags, "{}", node.hostname);
            // Registered carrying another tag, as before `tag` or `egress_tag` changed.
            let before = NodeConfig {
                tags: vec!["tag:before".to_owned()],
                ..node.clone()
            };
            tailnet
                .join(before, Some("tskey-before".to_owned()))
                .await
                .unwrap();
            let hostname = node.hostname.clone();
            join_or_mint(&tailnet, node, async || {
                panic!("a key is minted for {hostname}, which has one")
            })
            .await
            .unwrap();
        }
        assert!(tailnet.minted().is_empty());
        assert!(tailnet.left().is_empty());
    }

    #[test]
    fn the_sdk_is_held_back_and_never_shown_more_than_rust_log_asks() {
        let warn = |spec: &str| quiet_sdk(spec).contains(&"matrix_sdk=warn");
        let off = |spec: &str| quiet_sdk(spec).contains(&"matrix_sdk::http_client=off");
        // Unset, or at info and above: warnings only, two parts left out.
        for spec in [
            "",
            "info",
            "debug",
            "warn,info",
            "mondenkind_proxybox=trace,debug",
        ] {
            assert!(warn(spec), "{spec:?}");
            assert!(off(spec), "{spec:?}");
        }
        // At warn or below, or for some targets alone: nothing raised, the two parts left out.
        for spec in [
            "warn",
            "error",
            "off",
            "info,error",
            "mondenkind_proxybox=debug",
        ] {
            assert!(!warn(spec), "{spec:?}");
            assert!(off(spec), "{spec:?}");
        }
        // Naming the SDK, as it is.
        assert!(quiet_sdk("info,matrix_sdk=debug").is_empty());
        for spec in ["", "error", "info,matrix_sdk_crypto=trace"] {
            for directive in quiet_sdk(spec) {
                directive
                    .parse::<tracing_subscriber::filter::Directive>()
                    .unwrap();
            }
        }
    }
}
