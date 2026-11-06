//! Mondenkind HTTP
//!
//! An HTTP forward proxy, and a transparent proxy for traffic redirected to it, that delegate
//! every decision about where to connect to a [`ConnectHandler`]. The crate speaks HTTP (or
//! peeks at TLS) on the client side and moves bytes; it does not resolve names and applies no
//! access control.

use std::future::Future;
use std::net::SocketAddr;

pub use http::StatusCode;
use tokio::net::TcpStream;

mod server;
mod transparent;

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

/// Decides whether to connect to a [`Target`], and does so.
///
/// Returning a connected stream lets the handler choose the addresses it connects to; the proxy
/// never resolves a name itself.
pub trait ConnectHandler: Send + Sync + 'static {
    fn connect(&self, target: Target) -> impl Future<Output = Result<TcpStream, Rejection>> + Send;
}
