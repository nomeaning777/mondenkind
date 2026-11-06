//! Command line entry point of ProxyBox.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, RwLock};

use clap::{Parser, Subcommand};
use hickory_resolver::config::{ConnectionConfig, NameServerConfig};
use mondenkind_approval::{Actor, Recipient};
use mondenkind_core::Policy;
use mondenkind_core::UserId;
use mondenkind_dns::{HickoryResolver, HickoryServer, ServerOptions};
use mondenkind_http::HttpProxy;
use mondenkind_proxybox::SharedPolicy;
use mondenkind_proxybox::api;
use mondenkind_proxybox::approval::{ActorMap, PolicyDecisionHandler};
use mondenkind_proxybox::config::{
    ApiConfig, Config, ConfigError, DnsConfig, HttpConfig, SlackConfig,
};
use mondenkind_proxybox::dns::PolicyQueryHandler;
use mondenkind_proxybox::http::PolicyConnectHandler;
use mondenkind_proxybox::notify::{Notifications, Notifier, RecipientMap};
use mondenkind_slack::{SlackChannel, SocketMode, Token, WebApi};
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
    /// Serve DNS according to the configuration.
    Run,
    /// Validate the configuration and exit.
    Check,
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
}

/// What `load` reads from the file besides the policy.
struct Servers {
    dns: DnsConfig,
    http: HttpConfig,
    api: ApiConfig,
    slack: Option<Slack>,
}

/// The Slack section, with the tokens already read and the users mapped.
struct Slack {
    bot: Token,
    app: Token,
    debug_reconnects: bool,
    /// Each user's Slack id.
    users: BTreeMap<UserId, String>,
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let cli = Cli::parse();
    let result = match cli.command {
        Command::Check => check(&cli.config),
        Command::Run => tokio::runtime::Runtime::new()
            .expect("tokio runtime")
            .block_on(run(&cli.config)),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            error!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn load(path: &Path) -> Result<(Servers, Policy), Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_owned(),
        source,
    })?;
    let config = Config::parse(&text).map_err(|source| Error::Config {
        path: path.to_owned(),
        source: Box::new(source),
    })?;
    let slack = config
        .slack
        .as_ref()
        .map(|slack| {
            let users = config.slack_users().map_err(|source| Error::Config {
                path: path.to_owned(),
                source: Box::new(source),
            })?;
            load_slack(slack, users)
        })
        .transpose()?;
    let servers = Servers {
        dns: config.dns.clone(),
        http: config.http.clone(),
        api: config.api.clone(),
        slack,
    };
    let policy = config.into_policy().map_err(|source| Error::Config {
        path: path.to_owned(),
        source: Box::new(source),
    })?;
    Ok((servers, policy))
}

fn load_slack(config: &SlackConfig, users: BTreeMap<UserId, String>) -> Result<Slack, Error> {
    Ok(Slack {
        bot: read_token(&config.bot_token_file)?,
        app: read_token(&config.app_token_file)?,
        debug_reconnects: config.debug_reconnects,
        users,
    })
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
    let (servers, _) = load(path)?;
    if servers.dns.upstream.is_empty() {
        return Err(Error::NoUpstream);
    }
    info!(path = %path.display(), "configuration is valid");
    Ok(())
}

async fn run(path: &Path) -> Result<(), Error> {
    let (servers, policy) = load(path)?;
    if servers.dns.upstream.is_empty() {
        return Err(Error::NoUpstream);
    }
    let policy: SharedPolicy = Arc::new(RwLock::new(policy));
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
            let (notifications, notifier, socket) = start_slack(slack, policy.clone())?;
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
fn start_slack(
    slack: Slack,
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
    let actors: ActorMap = slack
        .users
        .iter()
        .map(|(user, id)| (Actor::new(id), user.clone()))
        .collect();
    let recipients: RecipientMap = slack
        .users
        .iter()
        .map(|(user, id)| (user.clone(), Recipient::new(id)))
        .collect();
    let channel = SlackChannel::new(bot, PolicyDecisionHandler::new(policy.clone(), actors));
    let (notifications, notifier) = Notifier::new(policy, Box::new(channel.clone()), recipients);
    let socket = SocketMode::new(app).with_debug_reconnects(slack.debug_reconnects);
    info!(users = slack.users.len(), "approvals over Slack");
    Ok((notifications, notifier.run(), socket.run(Arc::new(channel))))
}

/// How often pending requests are checked against the pending timeout.
const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// Expires overdue permission requests, forever.
async fn expire_overdue_requests(policy: SharedPolicy, notifications: Notifications) {
    let mut ticks = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        ticks.tick().await;
        let expired = policy
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .expire_overdue_requests(jiff::Timestamp::now());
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
