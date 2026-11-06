//! Looking inside a connection: TLS is terminated with a certificate for the host the client
//! named, each request is shown to the [`RequestHandler`], and the ones it lets through are
//! sent to the host over TLS of the proxy's own.

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http::{Request, Response, header};
use hyper::body::Incoming;
use hyper::server::conn::http1 as server;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, info, warn};

use crate::server::{Body, bad_request, connect, forward_over, reply};
use crate::{ConnectHandler, Interception, Rejection, Target, TargetKind};

/// A client configuration for the proxy's own connections to origins: the system's root
/// certificates, HTTP/1.1.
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
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Terminates TLS on `client`, a connection to `target` that was allowed, and serves its
/// requests.
///
/// `first_upstream` is the connection the handler already made; it carries the first request.
pub(crate) async fn intercept_tls<S, H>(
    client: S,
    target: Target,
    handler: Arc<H>,
    interception: Interception,
    upstream_tls: Arc<rustls::ClientConfig>,
    first_upstream: TcpStream,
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
        handler,
        interception,
        upstream_tls,
        first_upstream: Mutex::new(Some(first_upstream)),
    });
    let service = service_fn(move |request| {
        let session = session.clone();
        async move { Ok::<_, Infallible>(session.handle(request).await) }
    });
    if let Err(error) = server::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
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
    handler: Arc<H>,
    interception: Interception,
    upstream_tls: Arc<rustls::ClientConfig>,
    first_upstream: Mutex<Option<TcpStream>>,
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
        // The request must be for the host the client named in TLS and that was checked.
        if let Some(named) = host_header(&parts.headers)
            && !named.eq_ignore_ascii_case(&self.host)
        {
            info!(peer = %self.peer, host = %self.host, %named, "rejected: Host header names another host");
            return Err(bad_request(
                "the Host header must name the host the connection was made to",
            ));
        }
        self.interception
            .requests
            .inspect(self.peer, &self.host, &mut parts)?;
        let request = Request::from_parts(parts, body);

        let upstream = match self.first_upstream.lock().await.take() {
            Some(stream) => stream,
            None => {
                let target = Target {
                    peer: self.peer,
                    host: self.host.clone(),
                    port: self.port,
                    kind: TargetKind::Tunnel,
                };
                connect(&*self.handler, &target).await?.into_upstream()
            }
        };
        let server_name = ServerName::try_from(self.host.clone())
            .map_err(|_| bad_request("the host is not a valid server name"))?;
        let tls = TlsConnector::from(self.upstream_tls.clone())
            .connect(server_name, upstream)
            .await
            .map_err(|error| {
                warn!(peer = %self.peer, host = %self.host, %error, "TLS to the origin failed");
                Rejection::new(
                    http::StatusCode::BAD_GATEWAY,
                    format!("TLS to {} failed: {error}", self.host),
                )
            })?;
        let target = Target {
            peer: self.peer,
            host: self.host.clone(),
            port: self.port,
            kind: TargetKind::Http,
        };
        forward_over(request, target, self.peer, tls).await
    }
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
