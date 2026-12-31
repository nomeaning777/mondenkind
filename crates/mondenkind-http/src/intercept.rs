//! Looking inside a connection: TLS is terminated with a certificate for the host the client
//! named, each request is shown to the [`RequestHandler`], and the ones it lets through are
//! sent to the host over TLS of the proxy's own.

use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use http::{Request, Response, Uri, header};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::{Connected, Connection as ClientConnection};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, info, warn};

use crate::server::{Body, bad_request, relay, reply, strip_hop_by_hop};
use crate::{
    ConnectHandler, Inspection, Interception, Rejection, RequestHandler, Route, Target,
    UpstreamFailure, UpstreamStream,
};

/// How long an idle pooled connection to an origin is kept.
const POOL_IDLE: Duration = Duration::from_secs(90);
/// How many idle connections to one origin are kept.
const POOL_MAX_IDLE_PER_HOST: usize = 8;

/// A pooled client: connections are opened through the handler, the way of one route, and
/// kept for later requests on that route, from any client of the proxy's.
type PooledClient<H> = Client<OriginConnector<HandlerDialer<H>>, Body>;

/// The proxy's pooled clients for intercepted hosts, a pair for each route, made when a route
/// first comes. A connection opened one way is never used for a request meant to go another.
pub(crate) struct UpstreamClients<H> {
    handler: Arc<H>,
    tls: Arc<rustls::ClientConfig>,
    by_route: Arc<Mutex<HashMap<Route, UpstreamClient<H>>>>,
}

impl<H> Clone for UpstreamClients<H> {
    fn clone(&self) -> Self {
        Self {
            handler: self.handler.clone(),
            tls: self.tls.clone(),
            by_route: self.by_route.clone(),
        }
    }
}

impl<H: ConnectHandler> UpstreamClients<H> {
    /// The clients for intercepted hosts. `tls` is how the proxy speaks TLS to origins,
    /// HTTP/2 offered where it is meant to be spoken at all.
    pub(crate) fn new(handler: Arc<H>, tls: Arc<rustls::ClientConfig>) -> Self {
        Self {
            handler,
            tls,
            by_route: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// The clients of `route`: their TLS verified the route's own way, where the handler
    /// gives it one, else the proxy's.
    fn for_route(&self, route: &Route) -> UpstreamClient<H> {
        let mut by_route = self.by_route.lock().unwrap_or_else(|e| e.into_inner());
        by_route
            .entry(route.clone())
            .or_insert_with(|| {
                let (tls, server_name) = match self.handler.origin_tls(route) {
                    Some(origin) => (origin.config, Some(origin.server_name)),
                    None => (self.tls.clone(), None),
                };
                upstream_client(self.handler.clone(), tls, server_name, route)
            })
            .clone()
    }
}

/// The pooled clients of one route.
///
/// Requests go to origins over HTTP/1.1. Only those that cannot do without HTTP/2, gRPC's
/// ([`needs_http2`]), go over it, where the origin agrees. A proxy has to read whatever an
/// origin sends, and the HTTP/2 library ends a connection whose peer it finds wasteful, by
/// rules made to guard an endpoint and not to be set from here. One of them is a hundred
/// DATA frames without data over a connection's life, which Google's frontends exceed in the
/// ordinary course: they pad a compressed answer with such frames, about fifty in one of two
/// megabytes, so that a kept connection was cut in its second or third large answer.
pub(crate) struct UpstreamClient<H> {
    http1: PooledClient<H>,
    http2: PooledClient<H>,
    /// Opens a connection of its own, over HTTP/1.1, for a request that is to switch
    /// protocols: it is never pooled, since it ends up carrying the new protocol.
    dedicated: OriginConnector<HandlerDialer<H>>,
}

impl<H> Clone for UpstreamClient<H> {
    fn clone(&self) -> Self {
        Self {
            http1: self.http1.clone(),
            http2: self.http2.clone(),
            dedicated: self.dedicated.clone(),
        }
    }
}

impl<H: ConnectHandler> UpstreamClient<H> {
    /// The client a request with `headers` goes on through.
    fn for_request(&self, headers: &http::HeaderMap) -> &PooledClient<H> {
        if needs_http2(headers) {
            &self.http2
        } else {
            &self.http1
        }
    }
}

/// Whether a request cannot do without HTTP/2 towards the origin. A gRPC call cannot: it
/// ends in trailers and may stream both ways, and its servers speak HTTP/2 alone. gRPC-Web
/// (`application/grpc-web`) is made for HTTP/1.1 and is not one of these.
fn needs_http2(headers: &http::HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            let media_type = value.split(';').next().unwrap_or(value).trim();
            media_type.eq_ignore_ascii_case("application/grpc")
                || media_type
                    .get(.."application/grpc+".len())
                    .is_some_and(|start| start.eq_ignore_ascii_case("application/grpc+"))
        })
}

/// The clients of `route` for intercepted hosts. `tls` is how the proxy speaks TLS to
/// origins, HTTP/2 offered where it is meant to be spoken at all; the client for HTTP/1.1
/// offers that alone, whatever an origin would also speak. `server_name`, when given, is
/// what the origins' certificates must be for, in place of the host's name.
fn upstream_client<H: ConnectHandler>(
    handler: Arc<H>,
    tls: Arc<rustls::ClientConfig>,
    server_name: Option<ServerName<'static>>,
    route: &Route,
) -> UpstreamClient<H> {
    let mut http1_tls = (*tls).clone();
    http1_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let http1_tls = Arc::new(http1_tls);
    let connector = |tls: Arc<rustls::ClientConfig>| {
        let connector = OriginConnector::new(HandlerDialer(handler.clone(), route.clone()), tls);
        match &server_name {
            Some(name) => connector.verifying_as(name.clone()).quiet_about_tls(),
            None => connector,
        }
    };
    let pooled = |tls: Arc<rustls::ClientConfig>| {
        Client::builder(TokioExecutor::new())
            .http1_preserve_header_case(true)
            .http1_title_case_headers(true)
            .pool_idle_timeout(POOL_IDLE)
            .pool_max_idle_per_host(POOL_MAX_IDLE_PER_HOST)
            .build(connector(tls))
    };
    UpstreamClient {
        http1: pooled(http1_tls.clone()),
        http2: pooled(tls),
        dedicated: connector(http1_tls),
    }
}

/// A connection to an origin, on its way.
pub type DialFuture<'a> =
    Pin<Box<dyn Future<Output = Result<UpstreamStream, Rejection>> + Send + 'a>>;

/// Opens connections to origins by name, the proxy's way: its resolver, its safeguards, its
/// routes to names that live elsewhere than the host's network. For whatever talks to an
/// origin on the proxy's behalf: the pooled client of intercepted hosts, and anything else
/// that needs an origin's API.
pub trait OriginDialer: Send + Sync + 'static {
    fn dial<'a>(&'a self, host: &'a str, port: u16) -> DialFuture<'a>;
}

impl<T: OriginDialer + ?Sized> OriginDialer for Arc<T> {
    fn dial<'a>(&'a self, host: &'a str, port: u16) -> DialFuture<'a> {
        (**self).dial(host, port)
    }
}

/// A connect handler as an origin dialer, the way of one route.
pub(crate) struct HandlerDialer<H>(Arc<H>, Route);

impl<H> Clone for HandlerDialer<H> {
    fn clone(&self) -> Self {
        Self(self.0.clone(), self.1.clone())
    }
}

impl<H: ConnectHandler> OriginDialer for HandlerDialer<H> {
    fn dial<'a>(&'a self, host: &'a str, port: u16) -> DialFuture<'a> {
        Box::pin(self.0.dial(&self.1, host, port))
    }
}

/// A client whose connections to origins are opened by an [`OriginDialer`]: over
/// TLS verified with `tls` for `https` URIs, in the clear for `http` ones.
pub type OriginClient<D, B> = Client<OriginConnector<D>, B>;

/// Builds an [`OriginClient`]. Its connections are not kept once the response is in: the
/// client is for the odd call to an origin's API, where a kept connection is more likely to
/// be found closed by the origin than to be used again.
pub fn origin_client<D, B>(dialer: D, tls: Arc<rustls::ClientConfig>) -> OriginClient<D, B>
where
    D: OriginDialer + Clone,
    B: hyper::body::Body + Send,
    B::Data: Send,
{
    Client::builder(TokioExecutor::new())
        .pool_max_idle_per_host(0)
        .build(OriginConnector::new(dialer, tls))
}

/// Opens connections to origins for a client: the dialer dials, the TLS configuration
/// verifies the origin, for the host's name unless told another.
pub struct OriginConnector<D> {
    dialer: D,
    tls: Arc<rustls::ClientConfig>,
    server_name: Option<ServerName<'static>>,
    /// Whether why TLS failed is kept from the error, for the log alone.
    quiet: bool,
}

impl<D> OriginConnector<D> {
    pub fn new(dialer: D, tls: Arc<rustls::ClientConfig>) -> Self {
        Self {
            dialer,
            tls,
            server_name: None,
            quiet: false,
        }
    }

    /// Says of TLS with the origin failing only that it did, and logs why: for an origin
    /// whose certificate names what is not to go further, as a private authority's does.
    pub fn quiet_about_tls(mut self) -> Self {
        self.quiet = true;
        self
    }

    /// Sends `name` in SNI and verifies the origin's certificate for it, whatever host the
    /// URI names: for an origin that knows itself by another name than the one it is asked
    /// for by.
    pub fn verifying_as(mut self, name: ServerName<'static>) -> Self {
        self.server_name = Some(name);
        self
    }
}

impl<D: Clone> Clone for OriginConnector<D> {
    fn clone(&self) -> Self {
        Self {
            dialer: self.dialer.clone(),
            tls: self.tls.clone(),
            server_name: self.server_name.clone(),
            quiet: self.quiet,
        }
    }
}

/// A rejection raised while connecting, carried through the client's error chain.
#[derive(Debug)]
struct ConnectError(Rejection);

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.0.reason, self.0.status)
    }
}

impl std::error::Error for ConnectError {}

impl<D: OriginDialer + Clone> tower_service::Service<Uri> for OriginConnector<D> {
    type Response = OriginConnection;
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Future = Pin<Box<dyn Future<Output = Result<OriginConnection, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let dialer = self.dialer.clone();
        let tls = self.tls.clone();
        let verifying_as = self.server_name.clone();
        let quiet = self.quiet;
        Box::pin(async move {
            let host = uri
                .host()
                .ok_or("the upstream URI names no host")?
                .to_owned();
            let plain = uri.scheme_str() == Some("http");
            let port = uri.port_u16().unwrap_or(if plain { 80 } else { 443 });
            let stream = dialer.dial(&host, port).await.map_err(ConnectError)?;
            if plain {
                debug!(%host, port, "connected to the origin, in the clear");
                return Ok(OriginConnection(TokioIo::new(OriginIo::Plain(stream))));
            }
            let server_name = match verifying_as {
                Some(name) => name,
                None => ServerName::try_from(host.clone())
                    .map_err(|_| format!("{host} is not a valid server name"))?,
            };
            let stream = TlsConnector::from(tls)
                .connect(server_name, stream)
                .await
                .map_err(|error| {
                    warn!(%host, %error, "TLS to the origin failed");
                    if quiet {
                        format!("TLS to {host} failed (the proxy's log says why)")
                    } else {
                        format!("TLS to {host} failed: {error}")
                    }
                })?;
            debug!(%host, port, "connected to the origin");
            Ok(OriginConnection(TokioIo::new(OriginIo::Tls(Box::new(
                stream,
            )))))
        })
    }
}

/// A connection to an origin, as a client uses it.
pub struct OriginConnection(TokioIo<OriginIo>);

/// The bytes of a connection to an origin: over TLS, or in the clear.
enum OriginIo {
    Tls(Box<tokio_rustls::client::TlsStream<UpstreamStream>>),
    Plain(UpstreamStream),
}

impl AsyncRead for OriginIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            OriginIo::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
            OriginIo::Plain(stream) => stream.as_mut().poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for OriginIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            OriginIo::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
            OriginIo::Plain(stream) => stream.as_mut().poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            OriginIo::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            OriginIo::Plain(stream) => stream.as_mut().poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            OriginIo::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            OriginIo::Plain(stream) => stream.as_mut().poll_shutdown(cx),
        }
    }
}

impl hyper::rt::Read for OriginConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for OriginConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl ClientConnection for OriginConnection {
    fn connected(&self) -> Connected {
        // A pool speaks HTTP/2 over the connections whose origin agreed to it in ALPN, where
        // it was offered, and HTTP/1.1 over the others.
        let h2 = match self.0.inner() {
            OriginIo::Tls(stream) => stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice()),
            OriginIo::Plain(_) => false,
        };
        if h2 {
            Connected::new().negotiated_h2()
        } else {
            Connected::new()
        }
    }
}

/// The failure behind a client error: the connect handler's own rejection when connecting
/// is what failed, else a bad gateway naming the failure of the exchange.
fn client_failure(error: &(dyn std::error::Error + 'static), host: &str) -> UpstreamFailure {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = source {
        if let Some(rejection) = current.downcast_ref::<ConnectError>() {
            return UpstreamFailure::Connect(rejection.0.clone());
        }
        source = current.source();
    }
    UpstreamFailure::Exchange(Rejection::new(
        http::StatusCode::BAD_GATEWAY,
        format!("request to {host} failed: {}", crate::error_chain(error)),
    ))
}

/// A client configuration for the proxy's own connections to origins: the system's root
/// certificates, and HTTP/2 offered before HTTP/1.1, for the requests the proxy sends over
/// HTTP/2 (the others go over connections that offer HTTP/1.1 alone).
pub fn upstream_tls_config() -> Result<Arc<rustls::ClientConfig>, rustls::Error> {
    let mut roots = rustls::RootCertStore::empty();
    let loaded = rustls_native_certs::load_native_certs();
    for error in &loaded.errors {
        warn!(%error, "a system root certificate could not be loaded");
    }
    for certificate in loaded.certs {
        let _ = roots.add(certificate);
    }
    if roots.is_empty() {
        warn!(
            "no system root certificates found; intercepted hosts cannot be reached (install ca-certificates or set SSL_CERT_FILE)"
        );
    } else {
        debug!(roots = roots.len(), "system root certificates loaded");
    }
    origin_config(roots)
}

/// Why certificates to trust could not be.
#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    #[error("{0}")]
    Pem(#[from] rustls_pki_types::pem::Error),
    #[error("{0}")]
    Certificate(#[from] rustls::Error),
    #[error("no certificate in it")]
    Empty,
}

/// A client configuration for the proxy's own connections to origins that trust the
/// certificates in `pem` (PEM, one or more) and nothing else: not the system's, which are not
/// read. For an origin of a private authority's, such as a Kubernetes cluster's API server,
/// whose authority must verify no other origin. HTTP/2 offered as in
/// [`upstream_tls_config`].
pub fn tls_config_trusting(pem: &[u8]) -> Result<Arc<rustls::ClientConfig>, TrustError> {
    use rustls_pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject;

    let mut roots = rustls::RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(pem) {
        roots.add(certificate?)?;
    }
    if roots.is_empty() {
        return Err(TrustError::Empty);
    }
    Ok(origin_config(roots)?)
}

/// The proxy's client configuration over `roots`, HTTP/2 offered before HTTP/1.1.
fn origin_config(roots: rustls::RootCertStore) -> Result<Arc<rustls::ClientConfig>, rustls::Error> {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Terminates TLS on `client`, a connection to `target` that was allowed, and serves its
/// requests over the pooled clients of the interception's route. A connection switched to
/// another protocol is relayed with `grace` for a side to finish once the other has.
pub(crate) async fn intercept_tls<S, H>(
    client: S,
    target: Target,
    interception: Interception,
    upstreams: UpstreamClients<H>,
    grace: Duration,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: ConnectHandler,
{
    let Target {
        peer, host, port, ..
    } = target;
    let upstream = upstreams.for_route(&interception.route);
    let acceptor = TlsAcceptor::from(interception.tls.clone());
    let stream = match acceptor.accept(client).await {
        Ok(stream) => stream,
        Err(error) => {
            debug!(%peer, %host, %error, "TLS with the client failed");
            return;
        }
    };
    // The client got a certificate for the name it gave in SNI; that must be the host whose
    // access was checked, or the requests would be sent to one host in the name of another.
    let named = stream.get_ref().1.server_name().map(str::to_owned);
    if named
        .as_deref()
        .is_none_or(|named| !named.eq_ignore_ascii_case(&host))
    {
        info!(%peer, %host, sni = named.as_deref().unwrap_or(""), "rejected: SNI names another host");
        return;
    }
    debug!(%peer, %host, "intercepting");
    let session = Arc::new(Session {
        peer,
        host,
        port,
        interception,
        upstream,
        grace,
    });
    let service = service_fn(move |request| {
        let session = session.clone();
        async move { Ok::<_, Infallible>(session.handle(request).await) }
    });
    // HTTP/2 or HTTP/1.1, whichever the client speaks; the TLS offered both. Over HTTP/1.1
    // a request may switch protocols, where the interception relays that.
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .preserve_header_case(true)
        .title_case_headers(true);
    if let Err(error) = builder
        .serve_connection_with_upgrades(TokioIo::new(stream), service)
        .await
    {
        debug!(%peer, %error, "intercepted connection ended with an error");
    }
}

/// One intercepted client connection.
struct Session<H> {
    peer: SocketAddr,
    host: String,
    port: u16,
    interception: Interception,
    upstream: UpstreamClient<H>,
    /// How long one side of a relayed upgrade gets once the other has finished.
    grace: Duration,
}

impl<H: ConnectHandler> Session<H> {
    async fn handle(&self, request: Request<Incoming>) -> Response<Body> {
        self.forward(request).await.unwrap_or_else(|rejection| {
            // The connection itself was allowed; a request it carries being refused is no
            // reason to close it, and the client's next request may well be allowed.
            let mut response = reply(rejection);
            response.headers_mut().remove(header::CONNECTION);
            response
        })
    }

    async fn forward(&self, mut request: Request<Incoming>) -> Result<Response<Body>, Rejection> {
        // A switch of protocols, where it is relayed: what it asks for is read before the
        // hop-by-hop headers go, and the client's side of it taken.
        let asked = upgrade_asked(&request);
        let upgrade = match &asked {
            Some(protocols) if self.interception.upgrade => {
                Some((protocols.clone(), hyper::upgrade::on(&mut request)))
            }
            _ => None,
        };
        let (mut parts, body) = request.into_parts();
        // The handler hears of the switch asked for, whether or not it is relayed.
        if let Some(protocols) = asked {
            parts.extensions.insert(crate::UpgradeAsked(protocols));
        }
        // The request must be for the host the client named in TLS and that was checked: the
        // Host header over HTTP/1.1, `:authority` over HTTP/2.
        let named = host_header(&parts.headers)
            .or_else(|| parts.uri.authority().map(|a| a.host().to_owned()));
        if let Some(named) = named
            && !named.eq_ignore_ascii_case(&self.host)
        {
            info!(peer = %self.peer, host = %self.host, %named, "rejected: Host header names another host");
            return Err(bad_request(
                "the Host header must name the host the connection was made to",
            ));
        }
        // Before the handler looks: a header `Connection` names would otherwise go after it
        // has written it or decided by it.
        strip_hop_by_hop(&mut parts.headers);
        // It goes on over TLS (below), and the handler may trust the answer to be the origin's.
        parts.extensions.insert(crate::OverTls);
        let inspection = self
            .interception
            .requests
            .inspect(self.peer, &self.host, &mut parts)
            .await?;
        let body = request_body(
            &*self.interception.requests,
            self.peer,
            &self.host,
            &mut parts,
            body,
            inspection,
        )
        .await?;
        ask_uncoded(&mut parts.headers, inspection);
        // What was sent, for the handler to place the response by.
        let sent = parts.clone();
        if let Some((protocols, client)) = upgrade {
            return self
                .switch(parts, body, &protocols, client, &sent, inspection)
                .await;
        }

        // The pooled client wants an absolute URI to pick a connection by, and names the host
        // from it: as the Host header over HTTP/1.1, as `:authority` over HTTP/2. The Host
        // header the client sent goes, since over HTTP/2 it would travel beside `:authority`,
        // which origins refuse (Azure's CDN answers 400).
        let path = parts
            .uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");
        let authority = if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };
        parts.uri = format!("https://{authority}{path}")
            .parse()
            .map_err(|_| bad_request("the request path cannot be sent on"))?;
        parts.headers.remove(header::HOST);
        // The client it goes through decides the version, by what its connection to the
        // origin agreed to; a request that came in over HTTP/2 must not insist on it.
        parts.version = http::Version::HTTP_11;
        let upstream = self.upstream.for_request(&parts.headers);
        let request = Request::from_parts(parts, body);
        let response = match upstream.request(request).await {
            Ok(response) => response,
            Err(error) => {
                let failure = client_failure(&error, &self.host);
                self.interception
                    .requests
                    .failed(self.peer, &self.host, self.port, &failure)
                    .await;
                return Err(failure.into_rejection());
            }
        };
        debug!(peer = %self.peer, host = %self.host, status = %response.status(), "forwarded");
        let (mut parts, body) = response.into_parts();
        strip_hop_by_hop(&mut parts.headers);
        response_body(
            &*self.interception.requests,
            self.peer,
            &self.host,
            &sent,
            Response::from_parts(parts, body.boxed()),
            inspection,
        )
        .await
    }
}

/// The protocols a request may switch to, of those relayed: what its `Upgrade` header asks
/// for, when `Connection` says so too, over HTTP/1.1. A switch to anything else, HTTP/2 in the
/// clear (`h2c`) say, would carry requests nobody looks at.
pub(crate) fn upgrade_asked<B>(request: &Request<B>) -> Option<String> {
    if request.version() != http::Version::HTTP_11 {
        return None;
    }
    let says_upgrade = request
        .headers()
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
    if !says_upgrade {
        return None;
    }
    let protocols: Vec<&str> = request
        .headers()
        .get_all(header::UPGRADE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|protocol| is_relayed(protocol))
        .collect();
    (!protocols.is_empty()).then(|| protocols.join(", "))
}

/// The protocols a connection is relayed in once switched to: WebSocket, and SPDY/3.1, which
/// Kubernetes's `exec`, `attach` and `port-forward` still speak besides WebSocket.
const RELAYED_UPGRADES: [&str; 2] = ["websocket", "SPDY/3.1"];

fn is_relayed(protocol: &str) -> bool {
    RELAYED_UPGRADES
        .iter()
        .any(|relayed| relayed.eq_ignore_ascii_case(protocol))
}

impl<H: ConnectHandler> Session<H> {
    /// Sends a request that asks to switch to `protocols` on a connection of its own, and
    /// when the origin agrees, joins that connection to the client's, `client` once hyper has
    /// handed it over. Otherwise the origin's answer is the client's, as for any request.
    async fn switch(
        &self,
        mut parts: http::request::Parts,
        body: Body,
        protocols: &str,
        client: hyper::upgrade::OnUpgrade,
        sent: &http::request::Parts,
        inspection: crate::Inspection,
    ) -> Result<Response<Body>, Rejection> {
        let authority = if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };
        let fail = async |failure: UpstreamFailure| {
            self.interception
                .requests
                .failed(self.peer, &self.host, self.port, &failure)
                .await;
            failure.into_rejection()
        };
        let uri: Uri = format!("https://{authority}/")
            .parse()
            .map_err(|_| bad_request("the host cannot be connected to"))?;
        let connection =
            match tower_service::Service::call(&mut self.upstream.dedicated.clone(), uri).await {
                Ok(connection) => connection,
                Err(error) => return Err(fail(client_failure(&*error, &self.host)).await),
            };
        let exchange_failed = |error: hyper::Error| {
            UpstreamFailure::Exchange(Rejection::new(
                http::StatusCode::BAD_GATEWAY,
                format!(
                    "request to {} failed: {}",
                    self.host,
                    crate::error_chain(&error)
                ),
            ))
        };
        let (mut sender, connection) = match hyper::client::conn::http1::Builder::new()
            .preserve_header_case(true)
            .title_case_headers(true)
            .handshake::<_, Body>(connection)
            .await
        {
            Ok(handshake) => handshake,
            Err(error) => return Err(fail(exchange_failed(error)).await),
        };
        let (peer, host) = (self.peer, self.host.clone());
        tokio::spawn(async move {
            if let Err(error) = connection.with_upgrades().await {
                debug!(%peer, %host, %error, "the connection for an upgrade ended with an error");
            }
        });
        // Over HTTP/1.1, by path, with the host it was checked for and what it asks to switch
        // to: the hop-by-hop headers that say so went with the others.
        parts.uri = parts
            .uri
            .path_and_query()
            .map_or("/", |p| p.as_str())
            .parse()
            .map_err(|_| bad_request("the request path cannot be sent on"))?;
        parts.version = http::Version::HTTP_11;
        let value = |text: &str| {
            http::HeaderValue::from_str(text).map_err(|_| bad_request("a header cannot be sent on"))
        };
        parts.headers.insert(header::HOST, value(&authority)?);
        parts.headers.insert(
            header::CONNECTION,
            http::HeaderValue::from_static("Upgrade"),
        );
        parts.headers.insert(header::UPGRADE, value(protocols)?);
        let mut response = match sender.send_request(Request::from_parts(parts, body)).await {
            Ok(response) => response,
            Err(error) => return Err(fail(exchange_failed(error)).await),
        };
        if response.status() != http::StatusCode::SWITCHING_PROTOCOLS {
            debug!(peer = %self.peer, host = %self.host, status = %response.status(), "forwarded; no switch");
            let (mut parts, body) = response.into_parts();
            strip_hop_by_hop(&mut parts.headers);
            return response_body(
                &*self.interception.requests,
                self.peer,
                &self.host,
                sent,
                Response::from_parts(parts, body.boxed()),
                inspection,
            )
            .await;
        }
        // What the origin switched to must be one of those asked for, or the bytes to come
        // are of a protocol nobody chose.
        let chosen = response
            .headers()
            .get(header::UPGRADE)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|chosen| {
                is_relayed(chosen)
                    && protocols
                        .split(',')
                        .any(|asked| asked.trim().eq_ignore_ascii_case(chosen))
            })
            .map(str::to_owned);
        let Some(chosen) = chosen else {
            let failure = UpstreamFailure::Exchange(Rejection::new(
                http::StatusCode::BAD_GATEWAY,
                format!("{} switched to a protocol not asked for", self.host),
            ));
            return Err(fail(failure).await);
        };
        let origin = hyper::upgrade::on(&mut response);
        let requests = &self.interception.requests;
        requests
            .answered(self.peer, &self.host, sent, response.status())
            .await;
        requests
            .upgraded(self.peer, &self.host, sent, &chosen)
            .await;
        let until = requests.switched_until(self.peer, &self.host, sent, &chosen);
        info!(peer = %self.peer, host = %self.host, protocol = %chosen, "switched protocols; relaying");
        let (peer, host, grace) = (self.peer, self.host.clone(), self.grace);
        tokio::spawn(async move {
            let (client, origin) = match tokio::try_join!(client, origin) {
                Ok(both) => both,
                Err(error) => {
                    debug!(%peer, %host, %error, "a side did not switch protocols");
                    return;
                }
            };
            let Some(outcome) =
                relay_until(TokioIo::new(client), TokioIo::new(origin), grace, until).await
            else {
                info!(%peer, %host, "switched connection ended by the handler");
                return;
            };
            debug!(
                %peer,
                %host,
                sent = outcome.sent,
                received = outcome.received,
                "switched connection closed: {}",
                outcome.end
            );
        });
        let (mut parts, _) = response.into_parts();
        strip_hop_by_hop(&mut parts.headers);
        parts.headers.insert(
            header::CONNECTION,
            http::HeaderValue::from_static("Upgrade"),
        );
        parts.headers.insert(header::UPGRADE, value(&chosen)?);
        Ok(Response::from_parts(parts, full(bytes::Bytes::new())))
    }
}

/// Relays between `client` and `origin` as [`relay`] does, until `until` comes, if it does:
/// then neither is written to again, and both are dropped, which closes them (None). The end
/// is looked at first, each time either side has something: once it has come, nothing more
/// goes either way.
async fn relay_until<C, O>(
    client: C,
    origin: O,
    grace: Duration,
    until: Option<crate::SwitchedUntil>,
) -> Option<crate::server::TunnelOutcome>
where
    C: AsyncRead + AsyncWrite + Unpin,
    O: AsyncRead + AsyncWrite + Unpin,
{
    let relayed = relay(client, origin, grace);
    let Some(until) = until else {
        return Some(relayed.await);
    };
    tokio::select! {
        biased;
        () = until => None,
        outcome = relayed => Some(outcome),
    }
}

/// The request body as it goes on: read whole and shown to the handler when it asked, else
/// as it comes. One over the size the handler asked to see goes on unseen where the handler
/// says so, the part read first. What the handler holds with the body
/// ([`HeldWithBody`](crate::HeldWithBody)) is taken out of the request and goes with it: until
/// what was read of it is let go by the handler, that looked at it, and by the connection to
/// the origin, that wrote it, and the rest has come.
pub(crate) async fn request_body(
    requests: &dyn RequestHandler,
    peer: SocketAddr,
    host: &str,
    parts: &mut http::request::Parts,
    body: Incoming,
    inspection: Inspection,
) -> Result<Body, Rejection> {
    let held = parts.extensions.remove::<crate::HeldWithBody>();
    let Some(limit) = inspection.request_body else {
        return Ok(holding(body.boxed(), held));
    };
    match collect_up_to(body.boxed(), limit).await {
        Ok(bytes) => {
            // Held by the bytes from now on: by what the handler keeps of them too, while it
            // looks at them, even once the request is gone.
            let bytes = owned(bytes, held);
            requests.inspect_body(peer, host, parts, &bytes).await?;
            Ok(in_frames(bytes))
        }
        Err(TooLarge::Over { read, rest }) => {
            requests.body_too_large(peer, host, parts, limit).await?;
            let read = owned(read, held.clone());
            Ok(holding(prefixed(read, rest), held))
        }
        Err(TooLarge::Failed(error)) => Err(Rejection::new(
            http::StatusCode::BAD_REQUEST,
            format!("the request body could not be read: {error}"),
        )),
    }
}

/// The most of a body read whole that goes in one frame. A connection takes a frame whole
/// into its buffer, copied or not, and then no more than its buffer holds: the bytes of a
/// body it holds beyond the frames are few.
const FRAME: usize = 64 * 1024;

/// `bytes` holding `held`: what any part of them still is anywhere, a frame in a
/// connection's queue say, holds it, and it is let go with the last of them.
fn owned(bytes: bytes::Bytes, held: Option<crate::HeldWithBody>) -> bytes::Bytes {
    match held {
        None => bytes,
        Some(held) => bytes::Bytes::from_owner(Owned { bytes, _held: held }),
    }
}

struct Owned {
    bytes: bytes::Bytes,
    _held: crate::HeldWithBody,
}

impl AsRef<[u8]> for Owned {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// `bytes` as a body, in frames of [`FRAME`] bytes at most, each a part of them.
fn in_frames(bytes: bytes::Bytes) -> Body {
    Frames { left: bytes }.boxed()
}

struct Frames {
    left: bytes::Bytes,
}

impl Frames {
    /// The next frame; the bytes left, once none are, are none of the ones split.
    fn next(&mut self) -> Option<bytes::Bytes> {
        (!self.left.is_empty()).then(|| {
            let length = self.left.len().min(FRAME);
            self.left.split_to(length)
        })
    }
}

impl hyper::body::Body for Frames {
    type Data = bytes::Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(self.next().map(|data| Ok(hyper::body::Frame::data(data))))
    }

    fn is_end_stream(&self) -> bool {
        self.left.is_empty()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact(self.left.len() as u64)
    }
}

/// `body`, holding `held` until it has ended, or failed, or is dropped unread.
fn holding(body: Body, held: Option<crate::HeldWithBody>) -> Body {
    match held {
        None => body,
        Some(held) => Holding {
            inner: body,
            held: Some(held),
        }
        .boxed(),
    }
}

/// A body that holds something of the handler's while it lasts.
struct Holding {
    inner: Body,
    held: Option<crate::HeldWithBody>,
}

impl hyper::body::Body for Holding {
    type Data = bytes::Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        if matches!(polled, Poll::Ready(None | Some(Err(_)))) {
            self.held = None;
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

/// `read`, in frames of [`FRAME`] bytes at most, then the rest of the body it was read from.
fn prefixed(read: bytes::Bytes, rest: Body) -> Body {
    Prefixed {
        read: Frames { left: read },
        rest,
    }
    .boxed()
}

struct Prefixed {
    read: Frames,
    rest: Body,
}

impl hyper::body::Body for Prefixed {
    type Data = bytes::Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        if let Some(read) = self.read.next() {
            return Poll::Ready(Some(Ok(hyper::body::Frame::data(read))));
        }
        Pin::new(&mut self.rest).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.read.left.is_empty() && self.rest.is_end_stream()
    }
}

/// When the handler is to read the response body: asks the origin for it without a content
/// coding. Every client takes that; a body ProxyBox cannot read is one it learns nothing from.
pub(crate) fn ask_uncoded(headers: &mut http::HeaderMap, inspection: Inspection) {
    if inspection.response_body.is_some() {
        headers.insert(
            header::ACCEPT_ENCODING,
            http::HeaderValue::from_static("identity"),
        );
    }
}

/// The content coding of a response, when it has one other than `identity`.
fn coding(headers: &http::HeaderMap) -> Option<String> {
    let codings: Vec<String> = headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .flat_map(|value| value.to_str().unwrap_or("?").split(','))
        .map(|coding| coding.trim().to_ascii_lowercase())
        .filter(|coding| !coding.is_empty() && coding != "identity")
        .collect();
    (!codings.is_empty()).then(|| codings.join(", "))
}

/// The response as the client gets it: its status told to the handler, then the body read
/// whole and shown to it when it asked, else as it comes. A body coded against the request is
/// not shown; the handler hears why.
pub(crate) async fn response_body(
    requests: &dyn RequestHandler,
    peer: SocketAddr,
    host: &str,
    sent: &http::request::Parts,
    response: Response<Body>,
    inspection: Inspection,
) -> Result<Response<Body>, Rejection> {
    requests.answered(peer, host, sent, response.status()).await;
    let Some(limit) = inspection.response_body else {
        return Ok(response);
    };
    let (parts, body) = response.into_parts();
    let bytes = collect_up_to(body, limit)
        .await
        .map_err(|too_large| match too_large {
            TooLarge::Failed(error) => Rejection::new(
                http::StatusCode::BAD_GATEWAY,
                format!("the answer could not be read: {error}"),
            ),
            TooLarge::Over { .. } => Rejection::new(
                http::StatusCode::BAD_GATEWAY,
                format!("the answer is looked at and must be under {limit} bytes"),
            ),
        })?;
    match coding(&parts.headers) {
        None => {
            requests
                .response(peer, host, sent, parts.status, &bytes)
                .await
        }
        Some(coding) => {
            let reason = format!("the answer came coded ({coding}) though asked for none");
            requests
                .response_unread(peer, host, sent, parts.status, &reason)
                .await
        }
    }
    Ok(Response::from_parts(parts, full(bytes)))
}

enum TooLarge {
    /// Over the limit: what was read, the frame that went over included, and the rest.
    Over {
        read: bytes::Bytes,
        rest: Body,
    },
    Failed(hyper::Error),
}

/// The whole body, unless it is over `limit` bytes.
async fn collect_up_to(mut body: Body, limit: usize) -> Result<bytes::Bytes, TooLarge> {
    let mut collected = bytes::BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(TooLarge::Failed)?;
        if let Ok(data) = frame.into_data() {
            collected.extend_from_slice(&data);
            if collected.len() > limit {
                return Err(TooLarge::Over {
                    read: collected.freeze(),
                    rest: body,
                });
            }
        }
    }
    Ok(collected.freeze())
}

/// A body of known bytes, as the boxed body type.
pub(crate) fn full(bytes: bytes::Bytes) -> Body {
    http_body_util::Full::new(bytes)
        .map_err(|never| match never {})
        .boxed()
}

/// The host named by the `Host` header, without a port.
fn host_header(headers: &header::HeaderMap) -> Option<String> {
    let value = headers.get(header::HOST)?.to_str().ok()?;
    let authority: http::uri::Authority = value.parse().ok()?;
    Some(authority.host().to_owned())
}

/// A stream whose first bytes were read already: they come back first, then the rest.
pub(crate) struct PrefixedStream<S> {
    prefix: Vec<u8>,
    consumed: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub(crate) fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            consumed: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.consumed < self.prefix.len() {
            let remaining = &self.prefix[self.consumed..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            self.consumed += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::*;

    #[tokio::test]
    async fn prefixed_streams_replay_the_prefix_first() {
        let (mut writer, reader) = tokio::io::duplex(64);
        tokio::io::AsyncWriteExt::write_all(&mut writer, b" world")
            .await
            .unwrap();
        drop(writer);
        let mut stream = PrefixedStream::new(b"hello".to_vec(), reader);
        let mut text = String::new();
        stream.read_to_string(&mut text).await.unwrap();
        assert_eq!(text, "hello world");
    }

    /// Counts itself let go.
    struct Release(Arc<std::sync::atomic::AtomicUsize>);

    impl Drop for Release {
        fn drop(&mut self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Sends `body` over HTTP/1.1 to a peer that reads nothing for a while, then all of it:
    /// how many times what was held with it had been let go before it read, and after.
    async fn held_while_sent(
        body: impl FnOnce(crate::HeldWithBody) -> Body,
        length: usize,
    ) -> (usize, usize, Vec<u8>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let released = Arc::new(AtomicUsize::new(0));
        let body = body(crate::HeldWithBody(Arc::new(Release(released.clone()))));
        let (near, mut far) = tokio::io::duplex(16 * 1024);
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(near))
            .await
            .unwrap();
        tokio::spawn(connection);
        let request = Request::post("/")
            .header(header::HOST, "origin.test")
            .header(header::CONTENT_LENGTH, length)
            .body(body)
            .unwrap();
        tokio::spawn(async move { sender.send_request(request).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let before = released.load(Ordering::SeqCst);
        let mut sent = Vec::new();
        while !sent.windows(4).any(|w| w == b"\r\n\r\n") {
            let mut byte = [0; 1];
            far.read_exact(&mut byte).await.unwrap();
            sent.push(byte[0]);
        }
        let mut body = vec![0; length];
        far.read_exact(&mut body).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while released.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("what was held with the body was not let go once it was sent");
        (before, released.load(Ordering::SeqCst), body)
    }

    #[tokio::test]
    async fn once_a_switched_connection_is_to_end_nothing_more_goes() {
        for _ in 0..100 {
            let (client, mut client_far) = tokio::io::duplex(64);
            let (origin, mut origin_far) = tokio::io::duplex(64);
            // Bytes wait on both sides as the end comes.
            tokio::io::AsyncWriteExt::write_all(&mut client_far, b"x")
                .await
                .unwrap();
            tokio::io::AsyncWriteExt::write_all(&mut origin_far, b"y")
                .await
                .unwrap();
            let ended: crate::SwitchedUntil = Box::pin(std::future::ready(()));
            let outcome = relay_until(client, origin, Duration::from_secs(1), Some(ended)).await;
            assert!(outcome.is_none());
            let mut buf = [0; 1];
            assert_eq!(origin_far.read(&mut buf).await.unwrap(), 0, "sent on");
            assert_eq!(client_far.read(&mut buf).await.unwrap(), 0, "sent back");
        }
        // Until it comes, both ways.
        let (client, mut client_far) = tokio::io::duplex(64);
        let (origin, mut origin_far) = tokio::io::duplex(64);
        let (end, ended) = tokio::sync::oneshot::channel::<()>();
        let until: crate::SwitchedUntil = Box::pin(async move {
            let _ = ended.await;
        });
        let relayed = tokio::spawn(relay_until(
            client,
            origin,
            Duration::from_secs(1),
            Some(until),
        ));
        tokio::io::AsyncWriteExt::write_all(&mut client_far, b"ping")
            .await
            .unwrap();
        let mut buf = [0; 4];
        origin_far.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        end.send(()).unwrap();
        assert!(relayed.await.unwrap().is_none());
    }

    #[tokio::test]
    async fn what_is_held_with_a_body_lasts_until_the_body_is_sent() {
        let large: bytes::Bytes = (0..4 * 1024 * 1024).map(|n| (n % 251) as u8).collect();
        // Read whole: in frames, none of them larger than a connection is to take at once.
        let read = large.clone();
        let (before, after, sent) =
            held_while_sent(|held| in_frames(owned(read, Some(held))), large.len()).await;
        assert_eq!((before, after), (0, 1));
        assert_eq!(sent, large);
        let mut frames = Frames {
            left: large.clone(),
        };
        let mut lengths = Vec::new();
        while let Some(frame) = frames.next() {
            lengths.push(frame.len());
        }
        assert_eq!(lengths.len(), large.len() / FRAME);
        assert!(lengths.iter().all(|length| *length == FRAME));

        // Over the size: what was read, then the rest as it comes.
        let (read, rest) = (
            large.slice(..3 * 1024 * 1024),
            large.slice(3 * 1024 * 1024..),
        );
        let (before, after, sent) = held_while_sent(
            |held| {
                holding(
                    prefixed(owned(read, Some(held.clone())), full(rest)),
                    Some(held),
                )
            },
            large.len(),
        )
        .await;
        assert_eq!((before, after), (0, 1));
        assert_eq!(sent, large);
    }

    #[test]
    fn only_grpc_calls_need_http2() {
        let needs = |content_type: Option<&str>| {
            let mut headers = header::HeaderMap::new();
            if let Some(value) = content_type {
                headers.insert(header::CONTENT_TYPE, value.parse().unwrap());
            }
            needs_http2(&headers)
        };
        for content_type in [
            "application/grpc",
            "application/grpc+proto",
            "application/grpc+json",
            "Application/GRPC",
            "application/grpc; charset=utf-8",
            " application/grpc+proto ;x=1",
        ] {
            assert!(needs(Some(content_type)), "{content_type}");
        }
        for content_type in [
            "application/grpc-web",
            "application/grpc-web+proto",
            "application/grpc-web-text",
            "application/grpcx",
            "application/json",
            "application/connect+proto",
            "text/plain; note=application/grpc",
            "",
        ] {
            assert!(!needs(Some(content_type)), "{content_type}");
        }
        assert!(!needs(None));
    }

    #[test]
    fn host_headers_lose_their_port() {
        let mut headers = header::HeaderMap::new();
        headers.insert(header::HOST, "api.github.com:443".parse().unwrap());
        assert_eq!(host_header(&headers).as_deref(), Some("api.github.com"));
        headers.insert(header::HOST, "not a host".parse().unwrap());
        assert_eq!(host_header(&headers), None);
    }
}
