//! Accepts client connections, serves `CONNECT` tunnels and forwards plain HTTP requests.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::uri::{PathAndQuery, Scheme};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, header,
};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1 as client;
use hyper::server::conn::http1 as server;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, copy};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, warn};

use crate::intercept::{UpstreamClients, intercept_tls};
use crate::{ConnectHandler, Connection, Rejection, Target, TargetKind};

pub(crate) type Body = BoxBody<Bytes, hyper::Error>;

/// Headers that describe one hop and must not be forwarded (RFC 9110 §7.6.1).
const HOP_BY_HOP: [HeaderName; 9] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    HeaderName::from_static("proxy-connection"),
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];

/// How long a tunnel stays half open after one side has closed, unless configured.
pub const DEFAULT_HALF_CLOSE_GRACE: Duration = Duration::from_secs(30);

/// What the user of a request's proxy credentials begins with when it names an egress:
/// `HTTPS_PROXY=http://egress-jp:mondenkind@proxybox:3128` chooses the egress `jp`. Clients
/// that send credentials before they are asked (curl, Go, Python's requests, Node's undici)
/// choose this way; requests and undici send none for a URL without a password, so the URL
/// carries one, which, like any other user, means nothing here.
pub const EGRESS_USER_PREFIX: &str = "egress-";

/// An HTTP forward proxy serving `CONNECT` tunnels and plain HTTP requests.
///
/// Cloning shares the handler, so one proxy can serve several listeners.
pub struct HttpProxy<H> {
    handler: Arc<H>,
    half_close_grace: Duration,
    /// The proxy's own pooled connections to intercepted hosts.
    upstream: UpstreamClients<H>,
}

impl<H> Clone for HttpProxy<H> {
    fn clone(&self) -> Self {
        Self {
            handler: self.handler.clone(),
            half_close_grace: self.half_close_grace,
            upstream: self.upstream.clone(),
        }
    }
}

impl<H: ConnectHandler> HttpProxy<H> {
    /// A proxy deciding through `handler`, speaking TLS to origins as `upstream_tls` says
    /// (see [`upstream_tls_config`](crate::upstream_tls_config)).
    pub fn new(handler: H, upstream_tls: Arc<rustls::ClientConfig>) -> Self {
        let handler = Arc::new(handler);
        Self {
            upstream: UpstreamClients::new(handler.clone(), upstream_tls),
            handler,
            half_close_grace: DEFAULT_HALF_CLOSE_GRACE,
        }
    }

    /// When one side of a tunnel closes, the other side gets this long to finish and close
    /// too; after that the tunnel is torn down. A peer that never answers a close would
    /// otherwise keep the tunnel, and its sockets, forever.
    pub fn with_half_close_grace(mut self, grace: Duration) -> Self {
        self.half_close_grace = grace;
        self
    }

    /// Serves connections accepted on `listener` until the future is dropped.
    ///
    /// Each connection is handled in its own task; dropping this future stops accepting but does
    /// not close tunnels that are already established.
    pub async fn serve(&self, listener: TcpListener) -> std::io::Result<()> {
        self.serve_choosing(listener, None).await
    }

    /// Serves connections accepted on `listener`, every one of which chooses `egress`
    /// ([`Target::egress`]), for clients that cannot name it any other way. A request whose
    /// proxy credentials name another is refused.
    pub async fn serve_through(
        &self,
        listener: TcpListener,
        egress: impl Into<Arc<str>>,
    ) -> std::io::Result<()> {
        self.serve_choosing(listener, Some(egress.into())).await
    }

    async fn serve_choosing(
        &self,
        listener: TcpListener,
        egress: Option<Arc<str>>,
    ) -> std::io::Result<()> {
        loop {
            let (stream, peer) = listener.accept().await?;
            let handler = self.handler.clone();
            let grace = self.half_close_grace;
            let upstream = self.upstream.clone();
            let egress = egress.clone();
            tokio::spawn(async move {
                if let Err(error) =
                    serve_connection(stream, peer, handler, grace, upstream, egress).await
                {
                    debug!(%peer, %error, "connection ended with an error");
                }
            });
        }
    }
}

async fn serve_connection<H: ConnectHandler>(
    stream: TcpStream,
    peer: SocketAddr,
    handler: Arc<H>,
    grace: Duration,
    upstream: UpstreamClients<H>,
    egress: Option<Arc<str>>,
) -> hyper::Result<()> {
    let service = service_fn(move |request| {
        let handler = handler.clone();
        let upstream = upstream.clone();
        let egress = egress.clone();
        async move {
            Ok::<_, Infallible>(
                handle(request, peer, handler, grace, upstream, egress.as_deref()).await,
            )
        }
    });
    server::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await
}

async fn handle<H: ConnectHandler>(
    request: Request<Incoming>,
    peer: SocketAddr,
    handler: Arc<H>,
    grace: Duration,
    upstream: UpstreamClients<H>,
    listener_egress: Option<&str>,
) -> Response<Body> {
    let result = match chosen_egress(&request, listener_egress) {
        Err(rejection) => Err(rejection),
        Ok(egress) if request.method() == Method::CONNECT => {
            tunnel(request, peer, handler, grace, upstream, egress).await
        }
        Ok(egress) => forward(request, peer, handler, egress).await,
    };
    result.unwrap_or_else(reply)
}

/// The egress a request chooses: the one of the listener it came to, or the one the user of
/// its proxy credentials names (`egress-<name>`); refused when the two name different ones,
/// or when the user begins as one that names an egress and names none.
/// Credentials that name none, or are not HTTP Basic, choose nothing.
fn chosen_egress(
    request: &Request<Incoming>,
    listener: Option<&str>,
) -> Result<Option<String>, Rejection> {
    let named = match request
        .headers()
        .get(header::PROXY_AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    {
        Some(value) => egress_of_credentials(value)?,
        None => None,
    };
    match (listener, named) {
        (Some(listener), Some(named)) if listener != named => Err(bad_request(&format!(
            "this port goes out through egress {listener}, and the proxy credentials name egress {named}"
        ))),
        (Some(listener), _) => Ok(Some(listener.to_owned())),
        (None, named) => Ok(named),
    }
}

/// The egress the user of `Basic` credentials names, `egress-<name>`; none for any other
/// credentials. The user alone is read, up to the first colon: the password is nothing to
/// ProxyBox, and a client may encode it in whatever it likes. A user that begins with
/// `egress-` and names no egress after it, nothing or what is not text, is a bad request.
fn egress_of_credentials(value: &str) -> Result<Option<String>, Rejection> {
    use base64::Engine;
    let Some((scheme, encoded)) = value.trim().split_once(' ') else {
        return Ok(None);
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return Ok(None);
    }
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded.trim()) else {
        return Ok(None);
    };
    let user = decoded
        .split(|byte| *byte == b':')
        .next()
        .unwrap_or_default();
    let Some(name) = user.strip_prefix(EGRESS_USER_PREFIX.as_bytes()) else {
        return Ok(None);
    };
    match std::str::from_utf8(name) {
        Ok(name) if !name.is_empty() => Ok(Some(name.to_owned())),
        _ => Err(bad_request(&format!(
            "the proxy user {:?} names no egress; write {EGRESS_USER_PREFIX}<name>",
            String::from_utf8_lossy(user)
        ))),
    }
}

async fn tunnel<H: ConnectHandler>(
    request: Request<Incoming>,
    peer: SocketAddr,
    handler: Arc<H>,
    grace: Duration,
    upstream: UpstreamClients<H>,
    egress: Option<String>,
) -> Result<Response<Body>, Rejection> {
    let target = Target {
        egress,
        ..connect_target(&request, peer)?
    };
    let connection = connect(&*handler, &target).await?;
    debug!(%peer, host = %target.host, port = target.port, "tunnel opened");

    // The tunnel starts once hyper has sent the response below and handed us the raw socket.
    tokio::spawn(async move {
        let upgraded = match hyper::upgrade::on(request).await {
            Ok(upgraded) => TokioIo::new(upgraded),
            Err(error) => {
                warn!(%peer, %error, "client did not upgrade the connection");
                return;
            }
        };
        match connection {
            Connection::Tunnel(upstream) => {
                let outcome = relay(upgraded, upstream, grace).await;
                debug!(
                    %peer,
                    host = %target.host,
                    port = target.port,
                    sent = outcome.sent,
                    received = outcome.received,
                    "tunnel closed: {}",
                    outcome.end
                );
            }
            Connection::Intercept { interception } => {
                intercept_tls(upgraded, target, interception, upstream, grace).await;
            }
        }
    });
    Ok(Response::new(empty()))
}

/// Which side of a tunnel closed first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Side {
    Client,
    Upstream,
}

impl std::fmt::Display for Side {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Side::Client => "client",
            Side::Upstream => "upstream",
        })
    }
}

/// How a tunnel ended.
#[derive(Debug)]
pub(crate) enum TunnelEnd {
    /// `first` closed, then the other side closed within the grace period.
    BothClosed { first: Side },
    /// `first` closed and the other side did not follow; the tunnel was torn down.
    GraceExpired { first: Side },
    /// Copying in one direction failed, for example because a peer reset the connection.
    Failed(std::io::Error),
}

impl std::fmt::Display for TunnelEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TunnelEnd::BothClosed { first } => write!(f, "{first} closed first, both closed"),
            TunnelEnd::GraceExpired { first } => {
                write!(f, "{first} closed, the other side did not follow in time")
            }
            TunnelEnd::Failed(error) => write!(f, "{error}"),
        }
    }
}

pub(crate) struct TunnelOutcome {
    /// Bytes from the client to the upstream.
    pub(crate) sent: u64,
    /// Bytes from the upstream to the client.
    pub(crate) received: u64,
    pub(crate) end: TunnelEnd,
}

/// Copies bytes both ways until both sides have closed.
///
/// When one side closes, its end of stream is passed on by shutting down the write half of the
/// other side, and that side gets `grace` to send what it still has and close. Dropping the
/// streams after that closes both connections, resetting whichever is still open.
pub(crate) async fn relay<C, U>(client: C, upstream: U, grace: Duration) -> TunnelOutcome
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);
    let mut to_upstream = pin!(async move {
        let n = copy(&mut client_read, &mut upstream_write).await?;
        upstream_write.shutdown().await?;
        Ok::<_, std::io::Error>(n)
    });
    let mut to_client = pin!(async move {
        let n = copy(&mut upstream_read, &mut client_write).await?;
        client_write.shutdown().await?;
        Ok::<_, std::io::Error>(n)
    });

    let (first, first_result) = tokio::select! {
        result = &mut to_upstream => (Side::Client, result),
        result = &mut to_client => (Side::Upstream, result),
    };
    let first_count = match first_result {
        Ok(n) => n,
        Err(error) => {
            return TunnelOutcome {
                sent: 0,
                received: 0,
                end: TunnelEnd::Failed(error),
            };
        }
    };
    let rest = match first {
        Side::Client => tokio::time::timeout(grace, to_client).await,
        Side::Upstream => tokio::time::timeout(grace, to_upstream).await,
    };
    let (other_count, end) = match rest {
        Ok(Ok(n)) => (n, TunnelEnd::BothClosed { first }),
        Ok(Err(error)) => (0, TunnelEnd::Failed(error)),
        Err(_elapsed) => (0, TunnelEnd::GraceExpired { first }),
    };
    let (sent, received) = match first {
        Side::Client => (first_count, other_count),
        Side::Upstream => (other_count, first_count),
    };
    TunnelOutcome {
        sent,
        received,
        end,
    }
}

async fn forward<H: ConnectHandler>(
    request: Request<Incoming>,
    peer: SocketAddr,
    handler: Arc<H>,
    egress: Option<String>,
) -> Result<Response<Body>, Rejection> {
    let target = Target {
        egress,
        ..forward_target(&request, peer)?
    };
    forward_to(request, target, peer, handler).await
}

/// Connects to `target` through the handler and sends `request` there; when the handler asks
/// for the requests to be checked, this one is checked first.
pub(crate) async fn forward_to<H: ConnectHandler>(
    mut request: Request<Incoming>,
    target: Target,
    peer: SocketAddr,
    handler: Arc<H>,
) -> Result<Response<Body>, Rejection> {
    // The host decided on is the one the request goes to, and the one the handler sees.
    host_from_target(&mut request);
    match connect(&*handler, &target).await? {
        Connection::Tunnel(upstream) => {
            forward_over(request.map(BodyExt::boxed), target, peer, upstream).await
        }
        Connection::Intercept { interception } => {
            let asked = crate::intercept::upgrade_asked(&request);
            let (mut parts, body) = request.into_parts();
            // A switch asked for is not relayed in plain HTTP, but the handler hears of it.
            if let Some(protocols) = asked {
                parts.extensions.insert(crate::UpgradeAsked(protocols));
            }
            // Before the handler looks, as over TLS (`intercept`): what it writes goes on.
            strip_hop_by_hop(&mut parts.headers);
            let inspection = interception
                .requests
                .inspect(peer, &target.host, &mut parts)
                .await?;
            let body = crate::intercept::request_body(
                &*interception.requests,
                peer,
                &target.host,
                &mut parts,
                body,
                inspection,
            )
            .await?;
            crate::intercept::ask_uncoded(&mut parts.headers, inspection);
            let sent = parts.clone();
            let host = target.host.clone();
            let upstream = handler
                .dial(&interception.route, &target.host, target.port)
                .await?;
            let response =
                forward_over(Request::from_parts(parts, body), target, peer, upstream).await?;
            crate::intercept::response_body(
                &*interception.requests,
                peer,
                &host,
                &sent,
                response,
                inspection,
            )
            .await
        }
    }
}

/// Sends `request` over `upstream` as an origin-form request and relays the response.
pub(crate) async fn forward_over<U>(
    mut request: Request<Body>,
    target: Target,
    peer: SocketAddr,
    upstream: U,
) -> Result<Response<Body>, Rejection>
where
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = client::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .handshake(TokioIo::new(upstream))
        .await
        .map_err(|error| bad_gateway("upstream handshake failed", &error))?;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            debug!(%peer, %error, "upstream connection ended with an error");
        }
    });

    // The origin sees an origin-form request with the host it was addressed by.
    host_from_target(&mut request);
    let path = request
        .uri()
        .path_and_query()
        .cloned()
        .unwrap_or_else(|| PathAndQuery::from_static("/"));
    *request.uri_mut() = Uri::from(path);
    strip_hop_by_hop(request.headers_mut());

    let response = sender
        .send_request(request)
        .await
        .map_err(|error| bad_gateway("upstream request failed", &error))?;
    debug!(%peer, host = %target.host, port = target.port, status = %response.status(), "forwarded");
    let (mut parts, body) = response.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    Ok(Response::from_parts(parts, body.boxed()))
}

/// For a request in absolute form, `Host` as its URI says: the host and the port, never the
/// user information, in place of whatever `Host` the client sent (RFC 9112 §3.2.2). The URI
/// is what the proxy decided on and connects to; another `Host` would have the origin serve
/// a host nobody decided on. A request in origin form keeps its `Host`, which it was decided
/// by.
fn host_from_target<B>(request: &mut Request<B>) {
    let Some(authority) = request.uri().authority() else {
        return;
    };
    let host = match authority.port() {
        Some(port) => format!("{}:{}", authority.host(), port.as_str()),
        None => authority.host().to_owned(),
    };
    let host =
        HeaderValue::from_str(&host).expect("an authority's host and port are a valid header");
    request.headers_mut().insert(header::HOST, host);
}

pub(crate) async fn connect<H: ConnectHandler>(
    handler: &H,
    target: &Target,
) -> Result<Connection, Rejection> {
    handler
        .connect(target.clone())
        .await
        .inspect_err(|rejection| {
            debug!(
                peer = %target.peer,
                host = %target.host,
                port = target.port,
                status = %rejection.status,
                reason = %rejection.reason,
                "connect rejected"
            );
        })
}

/// Reads `host:port` from a `CONNECT` request. The port is mandatory (RFC 9110 §9.3.6).
fn connect_target(request: &Request<Incoming>, peer: SocketAddr) -> Result<Target, Rejection> {
    let authority = request
        .uri()
        .authority()
        .ok_or_else(|| bad_request("CONNECT requires host:port"))?;
    let port = authority
        .port_u16()
        .ok_or_else(|| bad_request("CONNECT requires a port"))?;
    Ok(Target {
        peer,
        host: authority.host().to_owned(),
        port,
        kind: TargetKind::Tunnel,
        egress: None,
    })
}

/// Reads the origin from an absolute-form `http://` request.
/// Where a request redirected to the transparent proxy was going: the `Host` header, or the
/// authority of an absolute URI from a client that was configured for a proxy after all.
pub(crate) fn transparent_target(
    request: &Request<Incoming>,
    peer: SocketAddr,
) -> Result<Target, Rejection> {
    if let Some(authority) = request.uri().authority() {
        return Ok(Target {
            peer,
            host: authority.host().to_owned(),
            port: authority.port_u16().unwrap_or(80),
            kind: TargetKind::Http,
            egress: None,
        });
    }
    let host = request
        .headers()
        .get(header::HOST)
        .ok_or_else(|| bad_request("the request names no host"))?
        .to_str()
        .map_err(|_| bad_request("the Host header is not valid text"))?;
    let authority: http::uri::Authority = host
        .parse()
        .map_err(|_| bad_request("the Host header is not a valid host"))?;
    Ok(Target {
        peer,
        host: authority.host().to_owned(),
        port: authority.port_u16().unwrap_or(80),
        kind: TargetKind::Http,
        egress: None,
    })
}

fn forward_target(request: &Request<Incoming>, peer: SocketAddr) -> Result<Target, Rejection> {
    let uri = request.uri();
    let authority = uri
        .authority()
        .ok_or_else(|| bad_request("a proxy request needs an absolute URI"))?;
    match uri.scheme() {
        Some(scheme) if *scheme == Scheme::HTTP => {}
        Some(_) => {
            return Err(bad_request(
                "only http:// can be forwarded; use CONNECT for TLS",
            ));
        }
        None => return Err(bad_request("a proxy request needs an absolute URI")),
    }
    Ok(Target {
        peer,
        host: authority.host().to_owned(),
        port: authority.port_u16().unwrap_or(80),
        kind: TargetKind::Http,
        egress: None,
    })
}

pub(crate) fn strip_hop_by_hop(headers: &mut HeaderMap) {
    // Headers named by `Connection` are hop-by-hop too.
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .collect();
    for name in HOP_BY_HOP.iter().chain(&named) {
        headers.remove(name);
    }
}

pub(crate) fn bad_request(reason: &str) -> Rejection {
    Rejection::new(StatusCode::BAD_REQUEST, reason)
}

fn bad_gateway(reason: &str, error: &dyn std::error::Error) -> Rejection {
    Rejection::new(StatusCode::BAD_GATEWAY, format!("{reason}: {error}"))
}

fn empty() -> Body {
    Full::default().map_err(|never| match never {}).boxed()
}

pub(crate) fn reply(rejection: Rejection) -> Response<Body> {
    let mut body = rejection.reason;
    body.push('\n');
    Response::builder()
        .status(rejection.status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CONNECTION, "close")
        .body(Full::from(body).map_err(|never| match never {}).boxed())
        .expect("static response is valid")
}
