//! Mondenkind Tailnet
//!
//! ProxyBox's presence on a Tailscale network. Each isolated environment gets a node of its
//! own, registered as a tagged, ephemeral device, so that people on the tailnet can reach
//! the environment and the environment can reach the services its policy names, with the
//! node as the one identity for both. The environment itself never touches the tailnet.
//!
//! The network side is behind the [`Tailnet`] and [`Node`] traits, so that the backend can
//! be replaced and the rest of ProxyBox tested without a tailnet. The backend is
//! [`Daemon`]: Tailscale's own tsnet, in a Go process ProxyBox runs and talks to over Unix
//! sockets (see [`daemon`]).
//!
//! Who is behind a connection is not something a node knows; the tailnet's coordination
//! server does. [`Api`] asks it, through Tailscale's REST API, and also mints the auth keys
//! nodes join with.
//!
//! A node's life: [`Tailnet::join`] brings it up, [`Node::shutdown`] stops it while the
//! device stays registered (so that it comes back as itself), and [`Tailnet::leave`] takes
//! the device off the tailnet for good.
//!
//! A node joined with an [`ExitNode`] is an egress node: what it connects to is on the
//! internet, and it reaches it through that exit node and in no other way. It resolves
//! names through the exit node ([`Node::resolve`]) and connects to the addresses, public
//! ones alone, while the exit node is up ([`Node::exit_node`]); while it is not, it fails
//! with [`TailnetError::ExitNodeNotUp`] rather than go another way.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};

mod api;
pub mod daemon;
pub mod fake;

pub use api::{Api, ApiError, AuthKeys};
pub use daemon::{Daemon, Launch};

/// rustls needs one crypto provider chosen for the process. hyper-rustls defaults to
/// `aws-lc-rs`, so a process that also enables `ring` (as this workspace does) must choose
/// one before the first connection or rustls panics. Choosing twice is harmless: the second
/// attempt fails and is ignored.
pub fn ensure_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}

/// `text` as the tag it is to Tailscale, in lower case, or why it is not one. Tailscale takes
/// a tag in a policy file in lower case, so `tag:Team-A` and `tag:team-a` are one tag: every
/// tag ProxyBox reads goes through here before it is compared, refused or kept once.
pub fn normalize_tag(text: &str) -> Result<String, &'static str> {
    let tag = text.to_ascii_lowercase();
    check_tag(&tag)?;
    Ok(tag)
}

/// Why `tag` is not a tag Tailscale takes, if it is not one: `tag:`, then a letter, then
/// letters, digits and dashes, all ASCII. The rules of Tailscale's own `tailcfg.CheckTag`.
fn check_tag(tag: &str) -> Result<(), &'static str> {
    let Some(name) = tag.strip_prefix("tag:") else {
        return Err("a tag begins with tag:");
    };
    match name.as_bytes().first() {
        None => Err("the name after tag: is empty"),
        Some(first) if !first.is_ascii_alphabetic() => {
            Err("the name after tag: must begin with a letter")
        }
        Some(_) if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') => {
            Err("the name after tag: may hold only letters, digits and dashes")
        }
        Some(_) => Ok(()),
    }
}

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
    /// The coordination server; Tailscale's own when `None`.
    pub control_url: Option<url::Url>,
    /// The UDP port the node's own transport binds, instead of an ephemeral one, so that
    /// something outside (a host port, a port mapping) can lead to it; see `static_endpoints`.
    pub udp_port: Option<u16>,
    /// Addresses peers are told lead to this node's `udp_port`, for a node whose own addresses
    /// are not reachable from outside, such as one in a pod. Peers try them for a direct
    /// connection instead of going through a relay.
    pub static_endpoints: Vec<std::net::SocketAddr>,
    /// The exit node of an egress node; none for any other node.
    pub exit_node: Option<ExitNode>,
    /// Whether the node is to carry `tags` and no others, as an environment's node, whose
    /// tags follow its definition: one that comes back as itself carrying others is logged
    /// out and has to join with a key for them ([`TailnetError::NotAuthorized`]), and one
    /// that is up carrying others is not joined. Any other node comes back with its keys as
    /// the device it is, whatever its tags.
    pub exact_tags: bool,
}

/// The exit node an egress node reaches the internet through: a device of the tailnet that
/// offers to be one and is approved as one, named by its MagicDNS name as `tailscale set
/// --exit-node` names it (`jp-exit`, or `jp-exit.tail1234.ts.net`), and carrying `tag` when
/// one is given. The node follows the name: when the name passes to another device that
/// fits, that device becomes the exit node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitNode {
    pub name: String,
    pub tag: Option<String>,
}

/// How an egress node's exit node stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitNodeState {
    /// Whether connections go out through it now.
    pub up: bool,
    /// Why they do not, when it is not up.
    pub reason: Option<String>,
    /// The device chosen as the exit node, by its MagicDNS name, once there is one.
    pub device: Option<String>,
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
    /// The login of the person whose device it is, as the tailnet reports it. A tagged
    /// device's is the tag owner's, or the pseudo user `tagged-devices`; `tags` says.
    pub login: Option<String>,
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
    /// An egress node's exit node cannot carry the connection or the lookup now; the
    /// message says why. Nothing went another way instead.
    #[error("the exit node is not up: {0}")]
    ExitNodeNotUp(String),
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

    /// Takes a node off the tailnet for good: its key is expired at the coordination
    /// server, which deletes an ephemeral device at once rather than when its grace period
    /// ends, and its keys are removed, since they are no longer good for anything. A node
    /// that never joined is left trivially. Failing is not fatal: an ephemeral device goes
    /// away on its own once it has been offline a while.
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
    /// Opens a connection from the node to `target`'s `port`. A name is resolved by the
    /// tailnet: a MagicDNS name, or one under a suffix of [`Node::dns_suffixes`]. An egress
    /// node connects to public addresses alone, given as addresses, through its exit node.
    async fn connect(&self, target: &Target, port: u16) -> Result<Stream, TailnetError>;
    /// The device at a tailnet address, if the node can see it.
    async fn peer(&self, address: IpAddr) -> Result<Option<Peer>, TailnetError>;
    /// The name suffixes the tailnet's split DNS resolves with servers of its own, so that
    /// names under them live on the tailnet and are not in the public DNS.
    async fn dns_suffixes(&self) -> Result<Vec<String>, TailnetError>;
    /// The addresses of `name`, as the node's resolver has them: for an egress node, the
    /// exit node's, which [`TailnetError::ExitNodeNotUp`] says is not to be asked now. A name
    /// that does not exist has none. What the addresses are, public or not, is the caller's
    /// to judge.
    async fn resolve(&self, name: &str) -> Result<Vec<IpAddr>, TailnetError>;
    /// How an egress node's exit node stands; none for any other node.
    async fn exit_node(&self) -> Result<Option<ExitNodeState>, TailnetError>;
    /// Stops the node, as far as the backend has it to stop. The device stays registered, so
    /// that joining again brings it back as itself; [`Tailnet::leave`] is how it goes away.
    async fn shutdown(&self);
}

/// Connections arriving on one port of a node.
#[async_trait::async_trait]
pub trait Listener: Send + Sync {
    fn port(&self) -> u16;
    /// The next connection and the tailnet address it comes from.
    async fn accept(&self) -> Result<(Stream, SocketAddr), TailnetError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_are_checked_as_tailscale_checks_them() {
        for good in ["tag:team-a", "tag:DB-reader", "tag:a", "tag:a1-"] {
            assert_eq!(check_tag(good), Ok(()), "{good}");
        }
        // In lower case, as Tailscale reads them.
        assert_eq!(normalize_tag("tag:Team-A").as_deref(), Ok("tag:team-a"));
        assert_eq!(
            normalize_tag("TAG:db-reader").as_deref(),
            Ok("tag:db-reader")
        );
        assert!(normalize_tag("tag:team_a").is_err());
        for bad in [
            "team-a",
            "Tag:team-a",
            "tag:",
            "tag:1team",
            "tag:-team",
            "tag:team_a",
            "tag:team a",
            "tag:tëam",
            "tag:team:a",
        ] {
            assert!(check_tag(bad).is_err(), "{bad}");
        }
    }
}
