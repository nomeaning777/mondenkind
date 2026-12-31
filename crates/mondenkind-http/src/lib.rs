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
use tokio::io::{AsyncRead, AsyncWrite};

mod intercept;
mod server;
mod transparent;

pub use intercept::{
    DialFuture, OriginClient, OriginConnection, OriginConnector, OriginDialer, TrustError,
    origin_client, tls_config_trusting, upstream_tls_config,
};
pub use server::{EGRESS_USER_PREFIX, HttpProxy};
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
    /// The egress the client chose, by name, for the handler to send the connection out
    /// through: the one whose listener it came to ([`HttpProxy::serve_through`]), or the one
    /// its proxy credentials name as their user, `egress-<name>`
    /// ([`EGRESS_USER_PREFIX`]). None from the transparent proxy, which nobody chooses
    /// anything at.
    pub egress: Option<String>,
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

/// Why a request that was let through got no answer from the origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpstreamFailure {
    /// The connection to the origin could not be opened; the handler's own rejection, from
    /// [`ConnectHandler::dial`], says why.
    Connect(Rejection),
    /// The connection was there, but the exchange on it failed: the origin closed it, or
    /// answered with something that is not HTTP.
    Exchange(Rejection),
}

impl UpstreamFailure {
    /// What the client is told, a bad gateway either way.
    pub fn into_rejection(self) -> Rejection {
        match self {
            Self::Connect(rejection) | Self::Exchange(rejection) => rejection,
        }
    }
}

/// In the extensions of a request that came over TLS, which the proxy ended, and goes on to
/// the origin over TLS whose certificate was checked: the answer to it is the origin's. A
/// request over plain HTTP does not have it, and its answer could be anybody's on the way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OverTls;

/// In the extensions of a request whose client asks to switch protocols, over HTTP/1.1
/// (`Connection: upgrade` and `Upgrade: websocket`), when [`RequestHandler::inspect`] looks
/// at it: the protocols asked for, of those a proxy relays (WebSocket, SPDY/3.1). The two
/// headers are gone by then, as hop-by-hop headers; the handler may refuse the switch by
/// this. Whether a switch it lets through is relayed is the interception's to say
/// ([`Interception::upgrade`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradeAsked(pub String);

/// Put into a request's extensions by [`RequestHandler::inspect`]: held with the body as it
/// goes on to the origin, and let go once the body has gone, or the request has failed. For
/// what a handler holds while a body it asked to see is in memory, a place among a limited
/// number, say.
#[derive(Clone)]
pub struct HeldWithBody(pub Arc<dyn std::any::Any + Send + Sync>);

impl std::fmt::Debug for HeldWithBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HeldWithBody")
    }
}

/// What the handler wants to see of a request beyond its head: the bodies, up to a size.
/// Bodies are read whole before they go on, and kept in memory until they have; a request
/// body over the size is refused, unless the handler says to send it on unseen
/// ([`RequestHandler::body_too_large`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Inspection {
    /// Show the request body to [`RequestHandler::inspect_body`] before sending it on.
    pub request_body: Option<usize>,
    /// Show the response body to [`RequestHandler::response`] before relaying it.
    pub response_body: Option<usize>,
}

impl Inspection {
    /// The head was enough.
    pub fn none() -> Self {
        Self::default()
    }
}

/// Checks, and may change, each request of an intercepted connection before it is sent.
///
/// The handler sees the request head, and the bodies it asks for. It may reject the request,
/// which the client gets as the response, or edit its headers, which is how credentials are
/// added. The head is as it goes on: the hop-by-hop headers, and those `Connection` names,
/// are gone already, so that what the handler writes or decides by is not taken out after
/// it.
#[async_trait::async_trait]
pub trait RequestHandler: Send + Sync + 'static {
    async fn inspect(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &mut http::request::Parts,
    ) -> Result<Inspection, Rejection>;

    /// The request body, when [`inspect`](Self::inspect) asked for it; a rejection stops the
    /// request. Nothing to say, unless the handler says otherwise.
    async fn inspect_body(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &http::request::Parts,
        body: &bytes::Bytes,
    ) -> Result<(), Rejection> {
        let _ = (peer, host, request, body);
        Ok(())
    }

    /// The request body is over the `limit` [`inspect`](Self::inspect) asked to see it up
    /// to. A rejection stops the request; `Ok` sends the body on as it is, unseen. Refused,
    /// unless the handler says otherwise.
    async fn body_too_large(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &http::request::Parts,
        limit: usize,
    ) -> Result<(), Rejection> {
        let _ = (peer, host, request);
        Err(Rejection::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("the request body is looked at and must be under {limit} bytes"),
        ))
    }

    /// The status of the answer to a request [`inspect`](Self::inspect) let through, as soon
    /// as the origin gives it and before the client gets it, whether or not the body was asked
    /// for. Nothing, unless the handler says otherwise.
    async fn answered(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &http::request::Parts,
        status: StatusCode,
    ) {
        let _ = (peer, host, request, status);
    }

    /// The response to a request, when [`inspect`](Self::inspect) asked for its body: the
    /// status and the body, before the client gets them. The request went out asking for no
    /// content coding (`Accept-Encoding: identity`), so the body is as the origin meant it.
    /// Nothing, unless the handler says otherwise.
    async fn response(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &http::request::Parts,
        status: StatusCode,
        body: &[u8],
    ) {
        let _ = (peer, host, request, status, body);
    }

    /// The response to a request whose body [`inspect`](Self::inspect) asked for, when the
    /// body could not be shown: the origin coded it (gzip, say) although asked not to. The
    /// client gets it as it came. Nothing, unless the handler says otherwise.
    async fn response_unread(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &http::request::Parts,
        status: StatusCode,
        reason: &str,
    ) {
        let _ = (peer, host, request, status, reason);
    }

    /// Told when a request that [`inspect`](Self::inspect) let through got no answer from
    /// the origin. The client gets a bad gateway either way; this is for the handler's own
    /// records. Nothing, unless the handler says otherwise.
    async fn failed(&self, peer: SocketAddr, host: &str, port: u16, failure: &UpstreamFailure) {
        let _ = (peer, host, port, failure);
    }

    /// Told when the origin agreed to switch a request [`inspect`](Self::inspect) let through
    /// to `protocol` (`websocket`, `SPDY/3.1`), on a connection whose interception relays
    /// upgrades: from now on the bytes go both ways as they are, unseen. Nothing, unless the
    /// handler says otherwise.
    async fn upgraded(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &http::request::Parts,
        protocol: &str,
    ) {
        let _ = (peer, host, request, protocol);
    }

    /// What ends a connection switched to `protocol` (see [`upgraded`](Self::upgraded))
    /// before either side does: once it resolves, the relay stops and both sides are closed.
    /// Asked as the switch is made, before the client hears of it. Nothing ends it, unless
    /// the handler says otherwise.
    fn switched_until(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &http::request::Parts,
        protocol: &str,
    ) -> Option<SwitchedUntil> {
        let _ = (peer, host, request, protocol);
        None
    }
}

/// What ends a switched connection: see [`RequestHandler::switched_until`].
pub type SwitchedUntil = std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// What it takes to look inside a connection: the certificates to present, who checks the
/// requests, and which way the proxy's own connections for them go.
#[derive(Clone)]
pub struct Interception {
    pub tls: Arc<rustls::ServerConfig>,
    pub requests: Arc<dyn RequestHandler>,
    /// The way the proxy's connections to the host go for this connection's requests, as
    /// the handler named it when it allowed the connection.
    pub route: Route,
    /// Whether a request to switch protocols (`Upgrade: websocket` or `SPDY/3.1`) is relayed:
    /// decided and written to as any request, sent on a connection of its own, and once the
    /// origin agrees, the two connections joined. Otherwise the `Upgrade` header goes as the
    /// hop-by-hop header it is, and the request goes on as an ordinary one.
    pub upgrade: bool,
}

/// A way to origins, named by the [`ConnectHandler`]; [`Route::default`] is its ordinary
/// one. The proxy keeps its pooled connections to origins apart by route as well as by
/// host, so that a connection opened one way never carries a request that was to go another,
/// and hands the route back to [`ConnectHandler::dial`] when it needs a new one.
///
/// The proxy keeps the pooled clients of every route it has been given while it runs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Route(Option<Arc<str>>);

impl Route {
    /// A way of the handler's own naming.
    pub fn named(name: impl Into<Arc<str>>) -> Self {
        Self(Some(name.into()))
    }

    /// The name the handler gave it; none for the ordinary way.
    pub fn name(&self) -> Option<&str> {
        self.0.as_deref()
    }
}

impl std::fmt::Debug for Interception {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Interception").finish_non_exhaustive()
    }
}

/// What a connection to an upstream can do, whatever carries it: the kernel's TCP, a
/// tailnet's, or a test's.
pub trait AsyncStream: AsyncRead + AsyncWrite + Send {}
impl<T: AsyncRead + AsyncWrite + Send + ?Sized> AsyncStream for T {}

/// A connection to an upstream, as the handler opened it.
pub type UpstreamStream = std::pin::Pin<Box<dyn AsyncStream>>;

/// Boxes a stream as an [`UpstreamStream`].
pub fn upstream_stream<S: AsyncStream + 'static>(stream: S) -> UpstreamStream {
    Box::pin(stream)
}

/// An error followed by its causes, outermost first: `client error (SendRequest):
/// connection closed before message completed`. For errors that say little themselves and
/// leave the reason to their source, hyper's clients' among them.
pub fn error_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(next) = cause {
        let message = next.to_string();
        // An error that already quotes its cause is not made to say it twice.
        if !text.contains(&message) {
            text.push_str(": ");
            text.push_str(&message);
        }
        cause = next.source();
    }
    text
}

/// How a connection to a target is to be served.
pub enum Connection {
    /// Move bytes between the client and `upstream` without looking at them.
    Tunnel(UpstreamStream),
    /// Terminate the client's TLS, check each request, and send the allowed ones on over the
    /// proxy's own pooled connections to the host, those of the interception's route, opened
    /// through [`ConnectHandler::dial`].
    Intercept { interception: Interception },
}

impl Connection {
    /// The stream of a tunnel; nothing for an interception.
    pub fn tunnel(self) -> Option<UpstreamStream> {
        match self {
            Connection::Tunnel(stream) => Some(stream),
            Connection::Intercept { .. } => None,
        }
    }
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Connection::Tunnel(_) => f.write_str("Tunnel"),
            Connection::Intercept { interception } => f
                .debug_struct("Intercept")
                .field("interception", interception)
                .finish(),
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
    /// the way `route` says: the one the handler put into the interception when it allowed
    /// the client's connection. The name is resolved the handler's way. No policy is applied
    /// here: it was when the client's connection was allowed, and it is to every request.
    fn dial(
        &self,
        route: &Route,
        host: &str,
        port: u16,
    ) -> impl Future<Output = Result<UpstreamStream, Rejection>> + Send;

    /// How the proxy's TLS to origins is verified on `route`, when the route has a way of
    /// its own; none, the default, for the proxy's usual one: the configuration it was made
    /// with, and the host's name. Asked once per route, when its clients are made.
    fn origin_tls(&self, route: &Route) -> Option<OriginTls> {
        let _ = route;
        None
    }
}

/// TLS to the origins of one route, verified otherwise than the proxy's usual way: with
/// certificates of the route's own, which verify no other route's origins, and for a name
/// that may not be the host's. Such an origin is a private authority's, whose certificates
/// name what the client is not to learn (addresses and names inside its network): why TLS
/// with it failed is in the proxy's log alone, and the client hears only that it did.
#[derive(Clone)]
pub struct OriginTls {
    /// What the origin's certificate is verified with: the root certificates, among the
    /// rest. HTTP/2 offered where it is meant to be spoken, as in the proxy's own
    /// ([`upstream_tls_config`]).
    pub config: Arc<rustls::ClientConfig>,
    /// The name sent in SNI and that the certificate must be for, in place of the host's.
    pub server_name: rustls_pki_types::ServerName<'static>,
}

impl std::fmt::Debug for OriginTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OriginTls")
            .field("server_name", &self.server_name)
            .finish_non_exhaustive()
    }
}
