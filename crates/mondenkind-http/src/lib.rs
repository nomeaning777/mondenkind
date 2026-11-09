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
pub use transparent::{TransparentProxy, original_destination};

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
#[async_trait::async_trait]
pub trait RequestHandler: Send + Sync + 'static {
    async fn inspect(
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
    /// Terminate the client's TLS, check each request, and send the allowed ones on over the
    /// proxy's own pooled connections to the host, opened through
    /// [`ConnectHandler::dial`].
    Intercept { interception: Interception },
}

impl Connection {
    /// The stream of a tunnel; nothing for an interception.
    pub fn tunnel(self) -> Option<TcpStream> {
        match self {
            Connection::Tunnel(stream) => Some(stream),
            Connection::Intercept { .. } => None,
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

    /// Opens a connection to `host`:`port` for the proxy's own use on intercepted hosts,
    /// resolving the name the handler's way. No policy is applied here: it was when the
    /// client's connection was allowed, and it is to every request.
    fn dial(
        &self,
        host: &str,
        port: u16,
    ) -> impl Future<Output = Result<TcpStream, Rejection>> + Send;
}
