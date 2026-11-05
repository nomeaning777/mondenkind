//! Command line entry point of ProxyBox.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, RwLock};

use clap::{Parser, Subcommand};
use hickory_resolver::config::{ConnectionConfig, NameServerConfig};
use mondenkind_core::Policy;
use mondenkind_dns::{HickoryResolver, HickoryServer, ServerOptions};
use mondenkind_proxybox::config::{Config, ConfigError, DnsConfig};
use mondenkind_proxybox::dns::PolicyQueryHandler;
use tokio::net::{TcpListener, UdpSocket};
use tracing::{error, info};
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
        source: ConfigError,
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

fn load(path: &Path) -> Result<(DnsConfig, Policy), Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_owned(),
        source,
    })?;
    let config = Config::parse(&text).map_err(|source| Error::Config {
        path: path.to_owned(),
        source,
    })?;
    let dns = config.dns.clone();
    let policy = config.into_policy().map_err(|source| Error::Config {
        path: path.to_owned(),
        source,
    })?;
    Ok((dns, policy))
}

fn check(path: &Path) -> Result<(), Error> {
    let (dns, _) = load(path)?;
    if dns.upstream.is_empty() {
        return Err(Error::NoUpstream);
    }
    info!(path = %path.display(), "configuration is valid");
    Ok(())
}

async fn run(path: &Path) -> Result<(), Error> {
    let (dns, policy) = load(path)?;
    if dns.upstream.is_empty() {
        return Err(Error::NoUpstream);
    }

    let resolver =
        HickoryResolver::from_name_servers(dns.upstream.iter().copied().map(name_server).collect())
            .map_err(Error::Resolver)?;
    let handler = PolicyQueryHandler::new(Arc::new(RwLock::new(policy)), resolver);
    let mut server = HickoryServer::new(handler, ServerOptions::default());

    for address in &dns.listen {
        let bind = |source| Error::Bind {
            address: *address,
            source,
        };
        server.register_udp_socket(UdpSocket::bind(address).await.map_err(bind)?);
        server.register_tcp_listener(TcpListener::bind(address).await.map_err(bind)?);
        info!(%address, "listening for DNS over UDP and TCP");
    }
    info!(upstream = ?dns.upstream, "forwarding allowed queries");

    tokio::select! {
        result = server.block_until_done() => result.map_err(Error::Server)?,
        _ = tokio::signal::ctrl_c() => {
            info!("shutting down");
            server.shutdown_gracefully().await.map_err(Error::Server)?;
        }
    }
    Ok(())
}

/// Upstream reachable over UDP with TCP fallback at `address`.
fn name_server(address: SocketAddr) -> NameServerConfig {
    let mut udp = ConnectionConfig::udp();
    udp.port = address.port();
    let mut tcp = ConnectionConfig::tcp();
    tcp.port = address.port();
    NameServerConfig::new(address.ip(), true, vec![udp, tcp])
}
