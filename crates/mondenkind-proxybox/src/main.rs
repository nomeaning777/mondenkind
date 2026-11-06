//! Command line entry point of ProxyBox.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use hickory_resolver::config::{ConnectionConfig, NameServerConfig};
use mondenkind_approval::{Actor, MessageRef, Recipient};
use mondenkind_core::{Policy, UserId};
use mondenkind_dns::{HickoryResolver, HickoryServer, ServerOptions};
use mondenkind_http::HttpProxy;
use mondenkind_proxybox::SharedPolicy;
use mondenkind_proxybox::api;
use mondenkind_proxybox::approval::{ActorMap, PolicyDecisionHandler};
use mondenkind_proxybox::config::{ApiConfig, Config, ConfigError, DnsConfig, HttpConfig};
use mondenkind_proxybox::definitions::{DefinitionsError, DefinitionsFile, SLACK_CHANNEL};
use mondenkind_proxybox::dns::PolicyQueryHandler;
use mondenkind_proxybox::http::PolicyConnectHandler;
use mondenkind_proxybox::notify::{Notifications, Notifier, RecipientMap};
use mondenkind_slack::{SlackChannel, SocketMode, Token, WebApi};
use mondenkind_store::{Definitions, Store, StoreError};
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
    },
    /// Validate the configuration and exit.
    Check,
    /// Replace the store's definitions with the contents of a definitions file.
    ///
    /// A running ProxyBox does not pick the change up yet; restart it, or use `run --apply`.
    Apply {
        /// The definitions file (permission sets, users, groups, environments).
        file: PathBuf,
    },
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
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("{path}: {source}")]
    Definitions {
        path: PathBuf,
        #[source]
        source: Box<DefinitionsError>,
    },
    #[error("the store's definitions do not fit together: {0}")]
    Policy(#[from] mondenkind_core::PolicyError),
}

/// What `load` reads from the configuration file.
struct Servers {
    dns: DnsConfig,
    http: HttpConfig,
    api: ApiConfig,
    slack: Option<Slack>,
    state: PathBuf,
    limits: mondenkind_core::RequestLimits,
}

/// The Slack section, with the tokens already read.
struct Slack {
    bot: Token,
    app: Token,
    debug_reconnects: bool,
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let cli = Cli::parse();
    let result = match cli.command {
        Command::Check => check(&cli.config),
        Command::Apply { file } => apply(&cli.config, &file),
        Command::Run { apply } => tokio::runtime::Runtime::new()
            .expect("tokio runtime")
            .block_on(run(&cli.config, apply.as_deref())),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            error!("{error}");
            ExitCode::FAILURE
        }
    }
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
    let limits = config.request_limits().map_err(config_error)?;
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
    Ok(Servers {
        dns: config.dns,
        http: config.http,
        api: config.api,
        slack,
        state: config.state.path,
        limits,
    })
}

/// Reads, validates and stores a definitions file.
fn apply_definitions(store: &Store, file: &Path) -> Result<Definitions, Error> {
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
    store.replace_definitions(&definitions)?;
    info!(
        file = %file.display(),
        permission_sets = definitions.permission_sets.len(),
        principals = definitions.attachments.len(),
        environments = definitions.environments.len(),
        "definitions applied"
    );
    Ok(definitions)
}

fn apply(config: &Path, file: &Path) -> Result<(), Error> {
    let servers = load(config)?;
    let store = Store::open(&servers.state)?;
    apply_definitions(&store, file)?;
    Ok(())
}

/// The policy as the store describes it, with every recorded request put back.
fn load_policy(
    store: &Store,
    limits: mondenkind_core::RequestLimits,
) -> Result<(Policy, Definitions), Error> {
    let definitions = store.definitions()?;
    let mut policy = definitions.policy()?;
    policy.set_request_limits(limits);
    let mut restored = 0;
    for request in store.requests()? {
        if policy.environment(&request.environment).is_none() {
            warn!(request = %request.id, environment = %request.environment, "restored request refers to an environment that no longer exists");
        }
        match policy.restore_request(request) {
            Ok(()) => restored += 1,
            Err(error) => warn!(%error, "could not restore a request"),
        }
    }
    info!(
        permission_sets = definitions.permission_sets.len(),
        environments = definitions.environments.len(),
        requests = restored,
        "state loaded from the store"
    );
    Ok((policy, definitions))
}

/// Reads a token file, ignoring surrounding whitespace.
fn read_token(path: &Path) -> Result<Token, Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_owned(),
        source,
    })?;
    let token = text.trim();
    if token.is_empty() {
        return Err(Error::EmptyToken {
            path: path.to_owned(),
        });
    }
    Ok(Token::new(token))
}

fn check(path: &Path) -> Result<(), Error> {
    let servers = load(path)?;
    if servers.dns.upstream.is_empty() {
        return Err(Error::NoUpstream);
    }
    info!(path = %path.display(), "configuration is valid");
    Ok(())
}

async fn run(path: &Path, apply: Option<&Path>) -> Result<(), Error> {
    let servers = load(path)?;
    if servers.dns.upstream.is_empty() {
        return Err(Error::NoUpstream);
    }
    let store = Arc::new(Store::open(&servers.state)?);
    info!(path = %servers.state.display(), "store opened");
    if let Some(file) = apply {
        apply_definitions(&store, file)?;
    }
    let (policy, definitions) = load_policy(&store, servers.limits)?;
    let posted: BTreeMap<_, _> = store
        .channel_messages()?
        .into_iter()
        .filter(|(_, message)| message.channel == SLACK_CHANNEL)
        .map(|(id, message)| (id, MessageRef::new(message.message)))
        .collect();
    let policy: SharedPolicy = mondenkind_proxybox::state::shared(policy, store);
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

    let mut dns = HickoryServer::new(
        PolicyQueryHandler::new(policy.clone(), resolver.clone()),
        ServerOptions::default(),
    );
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

    let http = HttpProxy::new(PolicyConnectHandler::new(policy.clone(), resolver));
    let mut http_listeners = Vec::new();
    for address in &servers.http.listen {
        http_listeners.push(
            TcpListener::bind(address)
                .await
                .map_err(|source| Error::Bind {
                    address: *address,
                    source,
                })?,
        );
        info!(%address, "listening for HTTP proxy connections");
    }
    let serve_http = async {
        if http_listeners.is_empty() {
            std::future::pending::<()>().await;
        }
        let mut tasks = tokio::task::JoinSet::new();
        for listener in http_listeners {
            let http = http.clone();
            tasks.spawn(async move { http.serve(listener).await });
        }
        tasks.join_next().await.expect("at least one listener")
    };

    let (notifications, serve_slack) = match servers.slack {
        Some(slack) => {
            let users = slack_users(&definitions);
            let (notifications, notifier, socket) =
                start_slack(slack, users, posted, policy.clone())?;
            let serve = async move {
                tokio::select! {
                    _ = notifier => {},
                    _ = socket => {},
                }
            };
            (
                notifications,
                Box::pin(serve) as std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>,
            )
        }
        None => {
            info!("no approval channel configured; requests are decided over the admin API");
            (Notifications::none(), Box::pin(std::future::pending()) as _)
        }
    };
    let api_state = api::ApiState {
        policy: policy.clone(),
        notifications: notifications.clone(),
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
            api::admin_router(api_state),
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

    let sweep = expire_overdue_requests(policy.clone(), notifications);

    tokio::select! {
        _ = sweep => unreachable!("the sweep never ends"),
        _ = serve_slack => unreachable!("the Slack tasks never end"),
        result = dns.block_until_done() => result.map_err(Error::Server)?,
        result = serve_http => result.expect("serve task panicked").map_err(Error::Proxy)?,
        result = serve_api => result.expect("api task panicked").map_err(Error::Api)?,
        _ = tokio::signal::ctrl_c() => {
            info!("shutting down");
            dns.shutdown_gracefully().await.map_err(Error::Server)?;
        }
    }
    Ok(())
}

/// Builds the Slack channel around the policy: the notifier that posts requests, and the
/// Socket Mode client that brings decisions back.
/// Each user's Slack id, from the definitions' contacts.
fn slack_users(definitions: &Definitions) -> BTreeMap<UserId, String> {
    definitions
        .contacts
        .iter()
        .filter_map(|(user, contacts)| Some((user.clone(), contacts.get(SLACK_CHANNEL)?.clone())))
        .collect()
}

fn start_slack(
    slack: Slack,
    users: BTreeMap<UserId, String>,
    posted: BTreeMap<mondenkind_core::RequestId, MessageRef>,
    policy: SharedPolicy,
) -> Result<
    (
        Notifications,
        impl std::future::Future<Output = ()>,
        impl std::future::Future<Output = ()>,
    ),
    Error,
> {
    let bot = WebApi::new(slack.bot).map_err(Error::Slack)?;
    let app = WebApi::new(slack.app).map_err(Error::Slack)?;
    let actors: ActorMap = users
        .iter()
        .map(|(user, id)| (Actor::new(id), user.clone()))
        .collect();
    let recipients: RecipientMap = users
        .iter()
        .map(|(user, id)| (user.clone(), Recipient::new(id)))
        .collect();
    let channel = SlackChannel::new(bot, PolicyDecisionHandler::new(policy.clone(), actors));
    let (notifications, notifier) = Notifier::new(policy, Box::new(channel.clone()), recipients);
    let notifier = notifier.with_posted(posted);
    let socket = SocketMode::new(app).with_debug_reconnects(slack.debug_reconnects);
    info!(users = users.len(), "approvals over Slack");
    Ok((notifications, notifier.run(), socket.run(Arc::new(channel))))
}

/// How often pending requests are checked against the pending timeout.
const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// Expires overdue permission requests, forever.
async fn expire_overdue_requests(policy: SharedPolicy, notifications: Notifications) {
    let mut ticks = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        ticks.tick().await;
        let (expired, saved) = mondenkind_proxybox::state::write(&policy)
            .expire_overdue_requests(jiff::Timestamp::now());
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
