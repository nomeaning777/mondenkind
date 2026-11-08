//! Mondenkind Tailnet
//!
//! ProxyBox's presence on a Tailscale network. Each isolated environment gets a node of its
//! own, registered as a tagged, ephemeral device, so that people on the tailnet can reach
//! the environment and the environment can reach the services its policy names, with the
//! node as the one identity for both. The environment itself never touches the tailnet.
//!
//! The network side is behind the [`Tailnet`] and [`Node`] traits, so that the backend can
//! be replaced and the rest of ProxyBox tested without a tailnet. The backend today is
//! [tailscale-rs](https://github.com/tailscale/tailscale-rs); see [`TailscaleRs`].
//!
//! Who is behind a connection is not something a node knows; the tailnet's coordination
//! server does. [`Api`] asks it, through Tailscale's REST API, and also mints the auth keys
//! nodes join with.
//!
//! A node's life: [`Tailnet::join`] brings it up, [`Node::shutdown`] stops it while the
//! device stays registered (so that it comes back as itself), and [`Tailnet::leave`] takes
//! the device off the tailnet for good.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};

mod api;
pub mod fake;
mod logout;
mod rs;

pub use api::{Api, ApiError, AuthKeys, Device, Directory};
pub use rs::{TailscaleRs, ensure_crypto_provider};

/// A tailnet connection, either way.
pub type Stream = Pin<Box<dyn AsyncStream>>;

/// What a tailnet connection can do; see [`Stream`].
pub trait AsyncStream: AsyncRead + AsyncWrite + Send {}
impl<T: AsyncRead + AsyncWrite + Send> AsyncStream for T {}

/// How a node joins: its name on the tailnet and what it is registered as.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeConfig {
    /// The device name people see, such as `env-dev`.
    pub hostname: String,
    /// Tags to register with, such as `tag:mondenkind-env`; the auth key must allow them.
    pub tags: Vec<String>,
    /// Whether the device disappears from the tailnet once it has been offline a while.
    pub ephemeral: bool,
    /// Where the node's keys are kept, so that it comes back as the same device.
    pub key_file: PathBuf,
    /// The coordination server; Tailscale's own when `None`.
    pub control_url: Option<url::Url>,
    /// The UDP port the node's own transport binds, instead of an ephemeral one, so that
    /// something outside (a host port, a port mapping) can lead to it; see `static_endpoints`.
    pub udp_port: Option<u16>,
    /// Addresses peers are told lead to this node's `udp_port`, for a node whose own addresses
    /// are not reachable from outside, such as one in a pod. Peers try them for a direct
    /// connection instead of going through a relay.
    pub static_endpoints: Vec<std::net::SocketAddr>,
}

/// Another device on the tailnet, as the node sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub hostname: String,
    /// The MagicDNS name, such as `laptop.tail1234.ts.net`, when the tailnet is known.
    pub fqdn: Option<String>,
    pub tags: Vec<String>,
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
}

/// Whom a connection is to: a device by name or by tailnet address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Name(String),
    Address(IpAddr),
}

#[derive(Debug, thiserror::Error)]
pub enum TailnetError {
    /// The coordination server does not know the node and no auth key was given, or the
    /// key was refused. Joining again with a fresh key fixes it.
    #[error("the node is not authorized; a browser could authorize it at {0}")]
    NotAuthorized(String),
    #[error("no device named {0} on the tailnet")]
    UnknownPeer(String),
    #[error("tailnet: {0}")]
    Backend(String),
    #[error("the listener is closed")]
    Closed,
}

/// Joins nodes to a tailnet.
#[async_trait::async_trait]
pub trait Tailnet: Send + Sync + 'static {
    /// Brings a node up. `auth_key` is needed the first time, and again when an ephemeral
    /// node has been away long enough to be forgotten; [`TailnetError::NotAuthorized`] says
    /// so.
    async fn join(
        &self,
        config: NodeConfig,
        auth_key: Option<String>,
    ) -> Result<Arc<dyn Node>, TailnetError>;

    /// Takes a node off the tailnet for good, after it has been shut down: its key is
    /// expired at the coordination server, which deletes an ephemeral device at once rather
    /// than when its grace period ends, and its key file is removed, since the keys are no
    /// longer good for anything. A node that never joined (no key file) is left trivially.
    /// Failing is not fatal: an ephemeral device goes away on its own once it has been
    /// offline a while.
    async fn leave(&self, config: &NodeConfig) -> Result<(), TailnetError>;
}

/// One device on the tailnet, run by ProxyBox.
#[async_trait::async_trait]
pub trait Node: Send + Sync {
    fn hostname(&self) -> &str;
    /// The node's own tailnet addresses.
    async fn addresses(&self) -> Result<(Ipv4Addr, Ipv6Addr), TailnetError>;
    /// Accepts connections to `port` on the node, from anyone the tailnet lets through.
    async fn listen(&self, port: u16) -> Result<Box<dyn Listener>, TailnetError>;
    /// Opens a connection from the node to `target`'s `port`.
    async fn connect(&self, target: &Target, port: u16) -> Result<Stream, TailnetError>;
    /// The device at a tailnet address, if the node can see it.
    async fn peer(&self, address: IpAddr) -> Result<Option<Peer>, TailnetError>;
    /// The device with a name (bare hostname or MagicDNS name), if the node can see it.
    async fn resolve(&self, name: &str) -> Result<Option<Peer>, TailnetError>;
    /// Stops the node. The device stays registered, so that joining again with the same
    /// key file brings it back as itself; [`Tailnet::leave`] is how it goes away.
    async fn shutdown(&self);
}

/// Connections arriving on one port of a node.
#[async_trait::async_trait]
pub trait Listener: Send + Sync {
    fn port(&self) -> u16;
    /// The next connection and the tailnet address it comes from.
    async fn accept(&self) -> Result<(Stream, SocketAddr), TailnetError>;
}
