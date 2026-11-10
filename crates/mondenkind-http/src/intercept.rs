//! Looking inside a connection: TLS is terminated with a certificate for the host the client
//! named, each request is shown to the [`RequestHandler`], and the ones it lets through are
//! sent to the host over TLS of the proxy's own.

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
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

use crate::server::{Body, bad_request, reply, strip_hop_by_hop};
use crate::{
    ConnectHandler, Inspection, Interception, Rejection, RequestHandler, Target, UpstreamFailure,
    UpstreamStream,
};

/// How long an idle pooled connection to an origin is kept.
const POOL_IDLE: Duration = Duration::from_secs(90);
/// How many idle connections to one origin are kept.
const POOL_MAX_IDLE_PER_HOST: usize = 8;

/// The proxy's pooled client for intercepted hosts (HTTP/2 where the origin agrees, HTTP/1.1
/// otherwise): connections are opened through
/// the handler and kept for later requests, from any client.
pub(crate) type UpstreamClient<H> = Client<OriginConnector<HandlerDialer<H>>, Body>;

pub(crate) fn upstream_client<H: ConnectHandler>(
    handler: Arc<H>,
    tls: Arc<rustls::ClientConfig>,
) -> UpstreamClient<H> {
    Client::builder(TokioExecutor::new())
        .http1_preserve_header_case(true)
        .http1_title_case_headers(true)
        .pool_idle_timeout(POOL_IDLE)
        .pool_max_idle_per_host(POOL_MAX_IDLE_PER_HOST)
        .build(OriginConnector::new(HandlerDialer(handler), tls))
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

/// A connect handler as an origin dialer.
pub(crate) struct HandlerDialer<H>(Arc<H>);

impl<H> Clone for HandlerDialer<H> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<H: ConnectHandler> OriginDialer for HandlerDialer<H> {
    fn dial<'a>(&'a self, host: &'a str, port: u16) -> DialFuture<'a> {
        Box::pin(self.0.dial(host, port))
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
/// verifies the origin.
pub struct OriginConnector<D> {
    dialer: D,
    tls: Arc<rustls::ClientConfig>,
}

impl<D> OriginConnector<D> {
    pub fn new(dialer: D, tls: Arc<rustls::ClientConfig>) -> Self {
        Self { dialer, tls }
    }
}

impl<D: Clone> Clone for OriginConnector<D> {
    fn clone(&self) -> Self {
        Self {
            dialer: self.dialer.clone(),
            tls: self.tls.clone(),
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
            let server_name = ServerName::try_from(host.clone())
                .map_err(|_| format!("{host} is not a valid server name"))?;
            let stream = TlsConnector::from(tls)
                .connect(server_name, stream)
                .await
                .map_err(|error| {
                    warn!(%host, %error, "TLS to the origin failed");
                    format!("TLS to {host} failed: {error}")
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
        // The pool speaks HTTP/2 to origins that agreed to it in ALPN, HTTP/1.1 otherwise.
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
fn client_failure(error: hyper_util::client::legacy::Error, host: &str) -> UpstreamFailure {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&error);
    while let Some(current) = source {
        if let Some(rejection) = current.downcast_ref::<ConnectError>() {
            return UpstreamFailure::Connect(rejection.0.clone());
        }
        source = current.source();
    }
    UpstreamFailure::Exchange(Rejection::new(
        http::StatusCode::BAD_GATEWAY,
        format!("request to {host} failed: {}", crate::error_chain(&error)),
    ))
}

/// A client configuration for the proxy's own connections to origins: the system's root
/// certificates, HTTP/2 where the origin agrees and HTTP/1.1 otherwise.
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
/// requests.
///
/// `first_upstream` is the connection the handler already made; it carries the first request.
pub(crate) async fn intercept_tls<S, H>(
    client: S,
    target: Target,
    interception: Interception,
    upstream: UpstreamClient<H>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: ConnectHandler,
{
    let Target {
        peer, host, port, ..
    } = target;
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
    });
    let service = service_fn(move |request| {
        let session = session.clone();
        async move { Ok::<_, Infallible>(session.handle(request).await) }
    });
    // HTTP/2 or HTTP/1.1, whichever the client speaks; the TLS offered both.
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .preserve_header_case(true)
        .title_case_headers(true);
    if let Err(error) = builder
        .serve_connection(TokioIo::new(stream), service)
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

    async fn forward(&self, request: Request<Incoming>) -> Result<Response<Body>, Rejection> {
        let (mut parts, body) = request.into_parts();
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
        let inspection = self
            .interception
            .requests
            .inspect(self.peer, &self.host, &mut parts)
            .await?;
        let body = request_body(
            &*self.interception.requests,
            self.peer,
            &self.host,
            &parts,
            body,
            inspection,
        )
        .await?;
        ask_uncoded(&mut parts.headers, inspection);
        // What was sent, for the handler to place the response by.
        let sent = parts.clone();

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
        strip_hop_by_hop(&mut parts.headers);
        parts.headers.remove(header::HOST);
        // The pool decides the version by what the origin agreed to; a request that came in
        // over HTTP/2 must not insist on it towards an origin that speaks HTTP/1.1.
        parts.version = http::Version::HTTP_11;
        let request = Request::from_parts(parts, body);
        let response = match self.upstream.request(request).await {
            Ok(response) => response,
            Err(error) => {
                let failure = client_failure(error, &self.host);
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

/// The request body as it goes on: read whole and shown to the handler when it asked, else
/// as it comes.
pub(crate) async fn request_body(
    requests: &dyn RequestHandler,
    peer: SocketAddr,
    host: &str,
    parts: &http::request::Parts,
    body: Incoming,
    inspection: Inspection,
) -> Result<Body, Rejection> {
    let Some(limit) = inspection.request_body else {
        return Ok(body.boxed());
    };
    let bytes = collect_up_to(body.boxed(), limit)
        .await
        .map_err(|too_large| match too_large {
            TooLarge::Failed(error) => Rejection::new(
                http::StatusCode::BAD_REQUEST,
                format!("the request body could not be read: {error}"),
            ),
            TooLarge::Over => Rejection::new(
                http::StatusCode::PAYLOAD_TOO_LARGE,
                format!("the request body is looked at and must be under {limit} bytes"),
            ),
        })?;
    requests.inspect_body(peer, host, parts, &bytes).await?;
    Ok(full(bytes))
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

/// The response as the client gets it: read whole and shown to the handler when it asked,
/// else as it comes. A body coded against the request is not shown; the handler hears why.
pub(crate) async fn response_body(
    requests: &dyn RequestHandler,
    peer: SocketAddr,
    host: &str,
    sent: &http::request::Parts,
    response: Response<Body>,
    inspection: Inspection,
) -> Result<Response<Body>, Rejection> {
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
            TooLarge::Over => Rejection::new(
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
    Over,
    Failed(hyper::Error),
}

/// The whole body, unless it is over `limit` bytes.
async fn collect_up_to(mut body: Body, limit: usize) -> Result<bytes::Bytes, TooLarge> {
    let mut collected = bytes::BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(TooLarge::Failed)?;
        if let Ok(data) = frame.into_data() {
            if collected.len() + data.len() > limit {
                return Err(TooLarge::Over);
            }
            collected.extend_from_slice(&data);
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

    #[test]
    fn host_headers_lose_their_port() {
        let mut headers = header::HeaderMap::new();
        headers.insert(header::HOST, "api.github.com:443".parse().unwrap());
        assert_eq!(host_header(&headers).as_deref(), Some("api.github.com"));
        headers.insert(header::HOST, "not a host".parse().unwrap());
        assert_eq!(host_header(&headers), None);
    }
}
