//! Mondenkind HTTP
//!
//! An HTTP forward proxy, and a transparent proxy for traffic redirected to it, that delegate
//! every decision about where to connect to a [`ConnectHandler`]. The crate speaks HTTP (or
//! peeks at TLS) on the client side and moves bytes; it does not resolve names and applies no
//! access control.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

pub use http::StatusCode;
use tokio::net::TcpStream;

mod intercept;
mod server;
mod transparent;

pub use intercept::upstream_tls_config;
pub use server::HttpProxy;
pub use transparent::TransparentProxy;

/// What the client wants to do with the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetKind {
    /// A `CONNECT` tunnel: the proxy moves bytes without looking at them.
    Tunnel,
    /// A plain HTTP request that the proxy forwards.
    Http,
}

/// Where a client asked the proxy to connect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// Address of the client.
    pub peer: SocketAddr,
    /// Host as written in the request, not normalized.
    pub host: String,
    pub port: u16,
    pub kind: TargetKind,
}

/// Why the proxy will not connect to a [`Target`]. Sent to the client as the response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rejection {
    pub status: StatusCode,
    /// Short explanation, sent as the response body.
    pub reason: String,
}

impl Rejection {
    pub fn new(status: StatusCode, reason: impl Into<String>) -> Self {
        Self {
            status,
            reason: reason.into(),
        }
    }
}

/// Checks, and may change, each request of an intercepted connection before it is sent.
///
/// The handler sees the request head only. It may reject the request, which the client gets
/// as the response, or edit its headers, which is how credentials are added.
pub trait RequestHandler: Send + Sync + 'static {
    fn inspect(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &mut http::request::Parts,
    ) -> Result<(), Rejection>;
}

/// What it takes to look inside a connection: the certificates to present, and who checks
/// the requests.
#[derive(Clone)]
pub struct Interception {
    pub tls: Arc<rustls::ServerConfig>,
    pub requests: Arc<dyn RequestHandler>,
}

impl std::fmt::Debug for Interception {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Interception").finish_non_exhaustive()
    }
}

/// How a connection to a target is to be served.
#[derive(Debug)]
pub enum Connection {
    /// Move bytes between the client and `upstream` without looking at them.
    Tunnel(TcpStream),
    /// Terminate the client's TLS, check each request, and send it on over a connection like
    /// `upstream` (used for the first request; later ones connect again).
    Intercept {
        upstream: TcpStream,
        interception: Interception,
    },
}

impl Connection {
    /// The upstream stream, whichever way the connection is served.
    pub fn into_upstream(self) -> TcpStream {
        match self {
            Connection::Tunnel(stream) => stream,
            Connection::Intercept { upstream, .. } => upstream,
        }
    }
}

/// Decides whether to connect to a [`Target`], and does so.
///
/// Returning a connected stream lets the handler choose the addresses it connects to; the proxy
/// never resolves a name itself. Returning [`Connection::Intercept`] asks the proxy to look at
/// the requests before they go through.
pub trait ConnectHandler: Send + Sync + 'static {
    fn connect(&self, target: Target)
    -> impl Future<Output = Result<Connection, Rejection>> + Send;
}
