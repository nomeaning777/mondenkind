//! End-to-end tests of interception: the proxy terminates TLS with its own CA, checks each
//! request, and reaches the origin over TLS.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use mondenkind_http::{
    ConnectHandler, Connection, HeldWithBody, HttpProxy, Inspection, Interception, OverTls,
    Rejection, RequestHandler, Route, StatusCode, Target, TransparentProxy, UpgradeAsked,
    UpstreamStream, upstream_stream,
};
use mondenkind_tls::Authority;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const IO_TIMEOUT: Duration = Duration::from_secs(5);
const ORIGIN_HOST: &str = "origin.test";
/// How many DATA frames without data the origin puts into its padded answer: more than the
/// HTTP/2 library lets a connection have before it ends it (100, over the connection's life).
const PADDING_FRAMES: usize = 150;

/// Refuses DELETE, adds a header to everything else, asks for the bodies of PUTs and of
/// PATCHes (whose bodies over the size go on unseen, holding something of the checker's), and
/// records what it saw.
struct Checker {
    seen: Mutex<Vec<(String, String, String)>>,
    /// The request bodies shown to it, and the responses, as (status, body).
    bodies: Mutex<Vec<String>>,
    responses: Mutex<Vec<(u16, String)>>,
    /// Why a response whose body it asked for was not shown.
    unread: Mutex<Vec<String>>,
    /// The status of every answer, by the path of its request.
    answered: Mutex<Vec<(String, u16)>>,
    /// Whether each response shown to it was to a request marked [`OverTls`].
    over_tls: Mutex<Vec<bool>>,
    /// The switches of protocols asked for, as it heard of them.
    upgrades: Mutex<Vec<String>>,
    /// The limits of the bodies over them that it let go on unseen.
    too_large: Mutex<Vec<usize>>,
    /// How many of the things it held with bodies were let go.
    released: Arc<AtomicUsize>,
    /// The bodies of PATCHes shown to it, kept as a handler still looking at them would.
    kept: Mutex<Vec<bytes::Bytes>>,
}

/// Counts itself let go.
struct Release(Arc<AtomicUsize>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl RequestHandler for Checker {
    async fn inspect(
        &self,
        _peer: SocketAddr,
        host: &str,
        request: &mut http::request::Parts,
    ) -> Result<Inspection, Rejection> {
        self.seen.lock().unwrap().push((
            host.to_owned(),
            request.method.to_string(),
            request.uri.path().to_owned(),
        ));
        if let Some(UpgradeAsked(protocols)) = request.extensions.get::<UpgradeAsked>() {
            self.upgrades.lock().unwrap().push(protocols.clone());
        }
        if request.method == http::Method::DELETE {
            return Err(Rejection::new(StatusCode::FORBIDDEN, "no deleting"));
        }
        if request.method == http::Method::PATCH {
            request
                .extensions
                .insert(HeldWithBody(Arc::new(Release(self.released.clone()))));
            return Ok(Inspection {
                request_body: Some(8),
                response_body: None,
            });
        }
        request
            .headers
            .insert("authorization", "Bearer injected".parse().unwrap());
        if request.method == http::Method::PUT {
            return Ok(Inspection {
                request_body: Some(16),
                response_body: Some(4096),
            });
        }
        Ok(Inspection::none())
    }

    async fn inspect_body(
        &self,
        _peer: SocketAddr,
        _host: &str,
        request: &http::request::Parts,
        body: &bytes::Bytes,
    ) -> Result<(), Rejection> {
        let text = String::from_utf8_lossy(body).into_owned();
        self.bodies.lock().unwrap().push(text.clone());
        if request.method == http::Method::PATCH {
            self.kept.lock().unwrap().push(body.clone());
        }
        if text.contains("forbidden") {
            return Err(Rejection::new(StatusCode::FORBIDDEN, "that word"));
        }
        Ok(())
    }

    async fn body_too_large(
        &self,
        _peer: SocketAddr,
        _host: &str,
        request: &http::request::Parts,
        limit: usize,
    ) -> Result<(), Rejection> {
        if request.method != http::Method::PATCH {
            return Err(Rejection::new(StatusCode::PAYLOAD_TOO_LARGE, "too large"));
        }
        self.too_large.lock().unwrap().push(limit);
        Ok(())
    }

    async fn answered(
        &self,
        _peer: SocketAddr,
        _host: &str,
        request: &http::request::Parts,
        status: StatusCode,
    ) {
        self.answered
            .lock()
            .unwrap()
            .push((request.uri.path().to_owned(), status.as_u16()));
    }

    async fn response(
        &self,
        _peer: SocketAddr,
        _host: &str,
        request: &http::request::Parts,
        status: StatusCode,
        body: &[u8],
    ) {
        self.over_tls
            .lock()
            .unwrap()
            .push(request.extensions.get::<OverTls>().is_some());
        self.responses
            .lock()
            .unwrap()
            .push((status.as_u16(), String::from_utf8_lossy(body).into_owned()));
    }

    async fn response_unread(
        &self,
        _peer: SocketAddr,
        _host: &str,
        _request: &http::request::Parts,
        _status: StatusCode,
        reason: &str,
    ) {
        self.unread.lock().unwrap().push(reason.to_owned());
    }
}

/// Intercepts everything with `interception`; dials go to the origin and are counted.
struct Intercepting {
    origin: SocketAddr,
    interception: Interception,
    dials: Arc<AtomicUsize>,
}

impl ConnectHandler for Intercepting {
    async fn connect(&self, _target: Target) -> Result<Connection, Rejection> {
        Ok(Connection::Intercept {
            interception: self.interception.clone(),
        })
    }

    async fn dial(
        &self,
        _route: &Route,
        _host: &str,
        _port: u16,
    ) -> Result<UpstreamStream, Rejection> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        TcpStream::connect(self.origin)
            .await
            .map(upstream_stream)
            .map_err(|e| Rejection::new(StatusCode::BAD_GATEWAY, e.to_string()))
    }
}

/// Intercepts the connections with the routes it is given, one per connection in turn, and
/// notes the route of every dial.
struct Routing {
    origin: SocketAddr,
    interception: Interception,
    routes: Mutex<std::collections::VecDeque<Route>>,
    dialed: Arc<Mutex<Vec<Route>>>,
}

impl ConnectHandler for Routing {
    async fn connect(&self, _target: Target) -> Result<Connection, Rejection> {
        let route = self.routes.lock().unwrap().pop_front().unwrap();
        Ok(Connection::Intercept {
            interception: Interception {
                route,
                ..self.interception.clone()
            },
        })
    }

    async fn dial(
        &self,
        route: &Route,
        _host: &str,
        _port: u16,
    ) -> Result<UpstreamStream, Rejection> {
        self.dialed.lock().unwrap().push(route.clone());
        TcpStream::connect(self.origin)
            .await
            .map(upstream_stream)
            .map_err(|e| Rejection::new(StatusCode::BAD_GATEWAY, e.to_string()))
    }
}

fn client_config(authority: &Authority) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(authority.certificate_pem().as_bytes()).unwrap())
        .unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// An HTTPS origin with a certificate from `authority`, describing each request it gets.
async fn start_origin(authority: &Arc<Authority>) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(authority.server_config().unwrap());
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(stream).await else {
                    return;
                };
                let service = service_fn(|request: hyper::Request<hyper::body::Incoming>| async {
                    let method = request.method().clone();
                    let version = request.version();
                    let uri = request
                        .uri()
                        .path_and_query()
                        .map(|p| p.as_str().to_owned())
                        .unwrap_or_default();
                    // Over HTTP/2 the host arrives as `:authority`; a Host header beside it is
                    // what the proxy must not send on (origins refuse the pair).
                    let host_header = request.headers().contains_key("host");
                    let host = request
                        .headers()
                        .get("host")
                        .map(|h| h.to_str().unwrap().to_owned())
                        .or_else(|| request.uri().authority().map(|a| a.host().to_owned()))
                        .unwrap_or_default();
                    let auth = request
                        .headers()
                        .get("authorization")
                        .map(|h| h.to_str().unwrap().to_owned())
                        .unwrap_or_default();
                    let accept_encoding = request
                        .headers()
                        .get("accept-encoding")
                        .map(|h| h.to_str().unwrap().to_owned())
                        .unwrap_or_default();
                    // An origin that codes its answer whatever it is asked.
                    let coded = uri.starts_with("/coded");
                    if uri == "/padded" {
                        // An answer as Google's frontends send a compressed one: DATA frames
                        // without data among those with it. Over HTTP/1.1 there is no frame
                        // to leave empty, and only the data goes out.
                        let mut frames: Vec<
                            Result<hyper::body::Frame<bytes::Bytes>, std::convert::Infallible>,
                        > = Vec::new();
                        for _ in 0..PADDING_FRAMES {
                            frames.push(Ok(hyper::body::Frame::data(bytes::Bytes::new())));
                            frames.push(Ok(hyper::body::Frame::data(bytes::Bytes::from_static(
                                b"data ",
                            ))));
                        }
                        return Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .header("x-version", format!("{version:?}"))
                                .body(
                                    http_body_util::StreamBody::new(futures_util::stream::iter(
                                        frames,
                                    ))
                                    .boxed(),
                                )
                                .unwrap(),
                        );
                    }
                    if uri == "/trailers" {
                        // A gRPC-like answer: data, then trailers, which only HTTP/2 carries.
                        let frames: Vec<
                            Result<hyper::body::Frame<bytes::Bytes>, std::convert::Infallible>,
                        > = vec![
                            Ok(hyper::body::Frame::data(bytes::Bytes::from_static(
                                b"payload",
                            ))),
                            Ok(hyper::body::Frame::trailers({
                                let mut trailers = hyper::HeaderMap::new();
                                trailers.insert("grpc-status", "0".parse().unwrap());
                                trailers
                            })),
                        ];
                        return Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .header("content-type", "application/grpc")
                                .header("x-version", format!("{version:?}"))
                                .body(
                                    http_body_util::StreamBody::new(futures_util::stream::iter(
                                        frames,
                                    ))
                                    .boxed(),
                                )
                                .unwrap(),
                        );
                    }
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    let text = format!(
                        "{method} {uri} host={host} auth={auth} body={} version={version:?} host_header={host_header} accept_encoding={accept_encoding}",
                        String::from_utf8_lossy(&body)
                    );
                    let mut response = hyper::Response::builder().header("x-origin", "yes");
                    if uri == "/unauthorized" {
                        response = response.status(StatusCode::UNAUTHORIZED);
                    }
                    if coded {
                        response = response.header("content-encoding", "gzip");
                    }
                    Ok::<_, std::convert::Infallible>(
                        response
                            .body(Full::new(bytes::Bytes::from(text)).boxed())
                            .unwrap(),
                    )
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    address
}

/// The proxy's CA, the origin's CA, the checker, and the interception they make.
struct Setup {
    proxy_ca: Arc<Authority>,
    origin_ca: Arc<Authority>,
    origin: SocketAddr,
    checker: Arc<Checker>,
    interception: Interception,
    upstream_tls: Arc<rustls::ClientConfig>,
    dials: Arc<AtomicUsize>,
}

impl Setup {
    fn handler(&self) -> Intercepting {
        Intercepting {
            origin: self.origin,
            interception: self.interception.clone(),
            dials: self.dials.clone(),
        }
    }
}

async fn setup() -> Setup {
    let proxy_ca = Arc::new(Authority::ephemeral().unwrap());
    let origin_ca = Arc::new(Authority::ephemeral().unwrap());
    let origin = start_origin(&origin_ca).await;
    let checker = Arc::new(Checker {
        seen: Mutex::new(Vec::new()),
        bodies: Mutex::new(Vec::new()),
        responses: Mutex::new(Vec::new()),
        unread: Mutex::new(Vec::new()),
        answered: Mutex::new(Vec::new()),
        over_tls: Mutex::new(Vec::new()),
        upgrades: Mutex::new(Vec::new()),
        too_large: Mutex::new(Vec::new()),
        released: Arc::new(AtomicUsize::new(0)),
        kept: Mutex::new(Vec::new()),
    });
    let interception = Interception {
        tls: proxy_ca.server_config().unwrap(),
        requests: checker.clone(),
        route: Route::default(),
        upgrade: false,
    };
    Setup {
        proxy_ca,
        origin_ca: origin_ca.clone(),
        origin,
        checker,
        interception,
        upstream_tls: h2_client_config(&origin_ca),
        dials: Arc::new(AtomicUsize::new(0)),
    }
}

/// Speaks TLS for `ORIGIN_HOST` over `stream`, trusting the proxy's CA, and sends raw HTTP.
async fn https_over(stream: TcpStream, proxy_ca: &Authority, requests: &[&str]) -> Vec<String> {
    let connector = TlsConnector::from(client_config(proxy_ca));
    let mut tls = connector
        .connect(ServerName::try_from(ORIGIN_HOST).unwrap(), stream)
        .await
        .unwrap();
    let mut responses = Vec::new();
    for request in requests {
        tls.write_all(request.as_bytes()).await.unwrap();
        // Responses carry Content-Length; read the head, then exactly the body.
        let mut head = Vec::new();
        let mut byte = [0; 1];
        while !head.ends_with(b"\r\n\r\n") {
            timeout(IO_TIMEOUT, tls.read_exact(&mut byte))
                .await
                .expect("no response")
                .unwrap();
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap();
        let length: usize = head
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("content-length: ")
                    .map(|v| v.trim().parse().unwrap())
            })
            .unwrap_or(0);
        let mut body = vec![0; length];
        tls.read_exact(&mut body).await.unwrap();
        responses.push(format!("{head}{}", String::from_utf8(body).unwrap()));
    }
    responses
}

/// Like `client_config`, offering HTTP/2 first; `client_config` itself offers HTTP/1.1 only,
/// for the tests that write raw HTTP/1.1.
fn h2_client_config(authority: &Authority) -> Arc<rustls::ClientConfig> {
    let config = client_config(authority);
    let mut config = (*config).clone();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(config)
}

/// A `CONNECT` tunnel to the origin through the proxy at `proxy`, with TLS inside it that
/// trusts `proxy_ca` and offers what `config` says.
async fn tunnel(
    proxy: SocketAddr,
    config: Arc<rustls::ClientConfig>,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream
        .write_all(b"CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\n\r\n")
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0; 1];
    while !head.ends_with(b"\r\n\r\n") {
        timeout(IO_TIMEOUT, stream.read_exact(&mut byte))
            .await
            .expect("no CONNECT response")
            .unwrap();
        head.push(byte[0]);
    }
    TlsConnector::from(config)
        .connect(ServerName::try_from(ORIGIN_HOST).unwrap(), stream)
        .await
        .unwrap()
}

/// The status, the origin's `x-version` and the body of a `GET` for `path`.
async fn fetched(
    response: Result<hyper::Response<hyper::body::Incoming>, hyper::Error>,
) -> (StatusCode, String, Result<bytes::Bytes, String>) {
    let response = response.unwrap();
    let status = response.status();
    let version = response
        .headers()
        .get("x-version")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    let body = timeout(IO_TIMEOUT, response.into_body().collect())
        .await
        .expect("the body did not end")
        .map(|collected| collected.to_bytes())
        .map_err(|error| format!("{error:?}"));
    (status, version, body)
}

#[tokio::test]
async fn an_origin_that_pads_its_answers_is_read_to_the_end() {
    let setup = setup().await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy_address = listener.local_addr().unwrap();
    let proxy = HttpProxy::new(setup.handler(), setup.upstream_tls.clone());
    tokio::spawn(async move { proxy.serve(listener).await.unwrap() });
    let whole = bytes::Bytes::from("data ".repeat(PADDING_FRAMES));
    let get = || {
        hyper::Request::builder()
            .uri("https://origin.test/padded")
            .body(Full::new(bytes::Bytes::new()))
            .unwrap()
    };

    // A client that speaks HTTP/2 to the proxy, asking several times over one connection.
    let tls = tunnel(proxy_address, h2_client_config(&setup.proxy_ca)).await;
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(connection);
    for round in 0..3 {
        let (status, version, body) = fetched(sender.send_request(get()).await).await;
        assert_eq!(status, 200, "round {round}");
        assert_eq!(body.as_ref(), Ok(&whole), "round {round}");
        // The origin offers HTTP/2, and would have padded the answer over it.
        assert_eq!(version, "HTTP/1.1", "round {round}");
    }

    // And one that speaks HTTP/1.1.
    let tls = tunnel(proxy_address, client_config(&setup.proxy_ca)).await;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(connection);
    for round in 0..3 {
        let mut request = get();
        *request.uri_mut() = "/padded".parse().unwrap();
        request
            .headers_mut()
            .insert("host", "origin.test".parse().unwrap());
        let (status, version, body) = fetched(sender.send_request(request).await).await;
        assert_eq!(status, 200, "round {round}");
        assert_eq!(body.as_ref(), Ok(&whole), "round {round}");
        assert_eq!(version, "HTTP/1.1", "round {round}");
    }
}

#[tokio::test]
async fn http2_clients_are_intercepted_and_their_requests_go_on_over_http1() {
    let setup = setup().await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy_address = listener.local_addr().unwrap();
    let proxy = HttpProxy::new(setup.handler(), setup.upstream_tls.clone());
    tokio::spawn(async move { proxy.serve(listener).await.unwrap() });

    let mut stream = TcpStream::connect(proxy_address).await.unwrap();
    stream
        .write_all(b"CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\n\r\n")
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0; 1];
    while !head.ends_with(b"\r\n\r\n") {
        timeout(IO_TIMEOUT, stream.read_exact(&mut byte))
            .await
            .expect("no CONNECT response")
            .unwrap();
        head.push(byte[0]);
    }
    let connector = TlsConnector::from(h2_client_config(&setup.proxy_ca));
    let tls = connector
        .connect(ServerName::try_from(ORIGIN_HOST).unwrap(), stream)
        .await
        .unwrap();
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"h2".as_slice()),
        "the proxy agreed to HTTP/2"
    );
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(connection);
    let request = hyper::Request::builder()
        .method("POST")
        .uri("https://origin.test/h2?x=1")
        .body(Full::new(bytes::Bytes::from_static(b"over h2")))
        .unwrap();
    let response = timeout(IO_TIMEOUT, sender.send_request(request))
        .await
        .expect("no response")
        .unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert_eq!(status, 200, "{text}");
    assert!(
        text.contains("POST /h2?x=1 host=origin.test auth=Bearer injected body=over h2"),
        "{text}"
    );
    // The origin offers HTTP/2 too; an ordinary request has no need of it.
    assert!(
        text.contains("version=HTTP/1.1 host_header=true"),
        "the origin was spoken to over HTTP/1.1: {text}"
    );
    let seen = setup.checker.seen.lock().unwrap();
    assert_eq!(
        seen[0],
        (
            "origin.test".to_owned(),
            "POST".to_owned(),
            "/h2".to_owned()
        )
    );
}

#[tokio::test]
async fn grpc_calls_reach_the_origin_over_http2_with_their_trailers() {
    let setup = setup().await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy_address = listener.local_addr().unwrap();
    let proxy = HttpProxy::new(setup.handler(), setup.upstream_tls.clone());
    tokio::spawn(async move { proxy.serve(listener).await.unwrap() });

    let mut stream = TcpStream::connect(proxy_address).await.unwrap();
    stream
        .write_all(b"CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\n\r\n")
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0; 1];
    while !head.ends_with(b"\r\n\r\n") {
        timeout(IO_TIMEOUT, stream.read_exact(&mut byte))
            .await
            .expect("no CONNECT response")
            .unwrap();
        head.push(byte[0]);
    }
    let connector = TlsConnector::from(h2_client_config(&setup.proxy_ca));
    let tls = connector
        .connect(ServerName::try_from(ORIGIN_HOST).unwrap(), stream)
        .await
        .unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(connection);
    let request = hyper::Request::builder()
        .method("POST")
        .uri("https://origin.test/trailers")
        .header("content-type", "application/grpc")
        .body(Full::new(bytes::Bytes::from_static(b"call")))
        .unwrap();
    let response = timeout(IO_TIMEOUT, sender.send_request(request))
        .await
        .expect("no response")
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers().get("x-version").unwrap(),
        "HTTP/2.0",
        "the origin was spoken to over HTTP/2"
    );
    let collected = response.into_body().collect().await.unwrap();
    let trailers = collected.trailers().cloned();
    assert_eq!(collected.to_bytes(), bytes::Bytes::from_static(b"payload"));
    assert_eq!(
        trailers.and_then(|t| t.get("grpc-status").cloned()),
        Some("0".parse().unwrap()),
        "the trailers came through"
    );

    // What is no gRPC call goes over HTTP/1.1, from the same client to the same origin, and
    // the next call finds the HTTP/2 connection again: two connections to the origin in all.
    let request = hyper::Request::builder()
        .uri("https://origin.test/plain")
        .body(Full::new(bytes::Bytes::new()))
        .unwrap();
    let response = timeout(IO_TIMEOUT, sender.send_request(request))
        .await
        .expect("no response")
        .unwrap();
    let text = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(text.to_vec()).unwrap();
    assert!(
        text.contains("GET /plain") && text.contains("version=HTTP/1.1"),
        "{text}"
    );
    let request = hyper::Request::builder()
        .method("POST")
        .uri("https://origin.test/trailers")
        .header("content-type", "application/grpc+proto")
        .body(Full::new(bytes::Bytes::from_static(b"call")))
        .unwrap();
    let response = timeout(IO_TIMEOUT, sender.send_request(request))
        .await
        .expect("no response")
        .unwrap();
    assert_eq!(response.headers().get("x-version").unwrap(), "HTTP/2.0");
    response.into_body().collect().await.unwrap();
    assert_eq!(setup.dials.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn bodies_are_shown_to_the_handler_when_it_asks() {
    let setup = setup().await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy_address = listener.local_addr().unwrap();
    let proxy = HttpProxy::new(setup.handler(), setup.upstream_tls.clone());
    tokio::spawn(async move { proxy.serve(listener).await.unwrap() });

    let mut stream = TcpStream::connect(proxy_address).await.unwrap();
    stream
        .write_all(b"CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\n\r\n")
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0; 1];
    while !head.ends_with(b"\r\n\r\n") {
        timeout(IO_TIMEOUT, stream.read_exact(&mut byte))
            .await
            .expect("no CONNECT response")
            .unwrap();
        head.push(byte[0]);
    }
    let responses = https_over(
        stream,
        &setup.proxy_ca,
        &[
            // Shown to the handler and sent on whole; the answer is shown too, asked for
            // without a content coding, whatever the client accepts.
            "PUT /a HTTP/1.1\r\nHost: origin.test\r\nAccept-Encoding: gzip, deflate\r\nContent-Length: 5\r\n\r\nhello",
            // An origin that codes it anyway: the client gets it, the handler hears why not.
            "PUT /coded HTTP/1.1\r\nHost: origin.test\r\nContent-Length: 2\r\n\r\nhi",
            // The handler refuses on what it reads.
            "PUT /b HTTP/1.1\r\nHost: origin.test\r\nContent-Length: 9\r\n\r\nforbidden",
            // Over the size the handler asked for.
            "PUT /c HTTP/1.1\r\nHost: origin.test\r\nContent-Length: 20\r\n\r\n12345678901234567890",
            // A POST is not looked into, and goes through as it comes, codings included.
            "POST /d HTTP/1.1\r\nHost: origin.test\r\nAccept-Encoding: gzip, deflate\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi",
        ],
    )
    .await;

    assert!(
        responses[0].starts_with("HTTP/1.1 200 OK"),
        "{}",
        responses[0]
    );
    assert!(
        responses[0].contains("PUT /a host=origin.test auth=Bearer injected body=hello"),
        "{}",
        responses[0]
    );
    assert!(
        responses[0].contains("accept_encoding=identity"),
        "{}",
        responses[0]
    );
    assert!(
        responses[1].starts_with("HTTP/1.1 200 OK")
            && responses[1]
                .to_ascii_lowercase()
                .contains("content-encoding: gzip"),
        "{}",
        responses[1]
    );
    assert!(responses[2].starts_with("HTTP/1.1 403"), "{}", responses[2]);
    assert!(responses[3].starts_with("HTTP/1.1 413"), "{}", responses[3]);
    assert!(
        responses[4].contains("POST /d")
            && responses[4].contains("body=hi")
            && responses[4].contains("accept_encoding=gzip, deflate"),
        "{}",
        responses[4]
    );
    assert_eq!(
        *setup.checker.bodies.lock().unwrap(),
        vec!["hello".to_owned(), "hi".to_owned(), "forbidden".to_owned()]
    );
    let seen = setup.checker.responses.lock().unwrap();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].0, 200);
    assert!(seen[0].1.contains("body=hello"), "{}", seen[0].1);
    // Over TLS both ways, and marked so: the answer is the origin's.
    assert_eq!(*setup.checker.over_tls.lock().unwrap(), [true]);
    let unread = setup.checker.unread.lock().unwrap();
    assert_eq!(unread.len(), 1, "{unread:?}");
    assert!(unread[0].contains("gzip"), "{}", unread[0]);
}

#[tokio::test]
async fn a_body_over_the_size_goes_on_unseen_where_the_handler_says_so() {
    let setup = setup().await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy_address = listener.local_addr().unwrap();
    let proxy = HttpProxy::new(setup.handler(), setup.upstream_tls.clone());
    tokio::spawn(async move { proxy.serve(listener).await.unwrap() });

    let mut stream = TcpStream::connect(proxy_address).await.unwrap();
    stream
        .write_all(b"CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\n\r\n")
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0; 1];
    while !head.ends_with(b"\r\n\r\n") {
        timeout(IO_TIMEOUT, stream.read_exact(&mut byte))
            .await
            .expect("no CONNECT response")
            .unwrap();
        head.push(byte[0]);
    }
    let responses = https_over(
        stream,
        &setup.proxy_ca,
        &[
            // Within the size: shown, and sent on.
            "PATCH /e HTTP/1.1\r\nHost: origin.test\r\nContent-Length: 3\r\n\r\nabc",
            // Over it: unseen, and sent on whole, what was read first included.
            "PATCH /f HTTP/1.1\r\nHost: origin.test\r\nContent-Length: 20\r\n\r\n12345678901234567890",
            // A switch of protocols the interception does not relay: the handler hears of
            // it, and the request goes on without it.
            "GET /ws HTTP/1.1\r\nHost: origin.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nConnection: close\r\n\r\n",
        ],
    )
    .await;

    assert!(
        responses[0].starts_with("HTTP/1.1 200 OK") && responses[0].contains("body=abc"),
        "{}",
        responses[0]
    );
    assert!(
        responses[1].starts_with("HTTP/1.1 200 OK")
            && responses[1].contains("body=12345678901234567890"),
        "{}",
        responses[1]
    );
    assert!(
        responses[2].starts_with("HTTP/1.1 200 OK") && responses[2].contains("GET /ws"),
        "{}",
        responses[2]
    );
    assert_eq!(
        *setup.checker.bodies.lock().unwrap(),
        vec!["abc".to_owned()]
    );
    assert_eq!(*setup.checker.too_large.lock().unwrap(), vec![8]);
    assert_eq!(
        *setup.checker.upgrades.lock().unwrap(),
        vec!["websocket".to_owned()]
    );
    // What the handler held with each body is let go once the body has gone, and nothing
    // of it is kept: the one over the size, that the handler did not look at.
    timeout(IO_TIMEOUT, async {
        while setup.checker.released.load(Ordering::SeqCst) < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("what was held with the body over the size was not let go");
    // The one it looked at is held while the handler keeps what it was shown of it, as one
    // still judging it would after the request is gone.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(setup.checker.released.load(Ordering::SeqCst), 1);
    setup.checker.kept.lock().unwrap().clear();
    assert_eq!(setup.checker.released.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn the_handler_hears_the_status_of_every_answer() {
    let setup = setup().await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy_address = listener.local_addr().unwrap();
    let proxy = HttpProxy::new(setup.handler(), setup.upstream_tls.clone());
    tokio::spawn(async move { proxy.serve(listener).await.unwrap() });
    let mut stream = TcpStream::connect(proxy_address).await.unwrap();
    stream
        .write_all(b"CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\n\r\n")
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0; 1];
    while !head.ends_with(b"\r\n\r\n") {
        timeout(IO_TIMEOUT, stream.read_exact(&mut byte))
            .await
            .expect("no CONNECT response")
            .unwrap();
        head.push(byte[0]);
    }
    let responses = https_over(
        stream,
        &setup.proxy_ca,
        &[
            // Neither body is asked for, and both statuses are heard.
            "GET /unauthorized HTTP/1.1\r\nHost: origin.test\r\n\r\n",
            "GET /plain HTTP/1.1\r\nHost: origin.test\r\n\r\n",
            // One whose body is, as well; and one refused, which reached no origin.
            "PUT /a HTTP/1.1\r\nHost: origin.test\r\nContent-Length: 2\r\n\r\nhi",
            "DELETE /x HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n",
        ],
    )
    .await;
    assert!(responses[0].starts_with("HTTP/1.1 401"), "{}", responses[0]);
    assert!(responses[3].starts_with("HTTP/1.1 403"), "{}", responses[3]);
    assert_eq!(
        *setup.checker.answered.lock().unwrap(),
        [
            ("/unauthorized".to_owned(), 401),
            ("/plain".to_owned(), 200),
            ("/a".to_owned(), 200),
        ]
    );
}

#[tokio::test]
async fn connect_tunnels_are_intercepted_checked_and_forwarded_over_tls() {
    let setup = setup().await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy_address = listener.local_addr().unwrap();
    let proxy = HttpProxy::new(setup.handler(), setup.upstream_tls.clone());
    tokio::spawn(async move { proxy.serve(listener).await.unwrap() });

    let mut stream = TcpStream::connect(proxy_address).await.unwrap();
    stream
        .write_all(b"CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\n\r\n")
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0; 1];
    while !head.ends_with(b"\r\n\r\n") {
        timeout(IO_TIMEOUT, stream.read_exact(&mut byte))
            .await
            .expect("no CONNECT response")
            .unwrap();
        head.push(byte[0]);
    }
    assert!(
        head.starts_with(b"HTTP/1.1 200 OK"),
        "{}",
        String::from_utf8_lossy(&head)
    );

    let responses = https_over(
        stream,
        &setup.proxy_ca,
        &[
            "POST /items?x=1 HTTP/1.1\r\nHost: origin.test\r\nContent-Length: 2\r\n\r\nhi",
            "DELETE /items/1 HTTP/1.1\r\nHost: origin.test\r\n\r\n",
            "GET /again HTTP/1.1\r\nHost: origin.test\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: other.test\r\nConnection: close\r\n\r\n",
        ],
    )
    .await;

    assert!(
        responses[0].starts_with("HTTP/1.1 200 OK"),
        "{}",
        responses[0]
    );
    assert!(
        responses[0].ends_with(
            "POST /items?x=1 host=origin.test auth=Bearer injected body=hi version=HTTP/1.1 host_header=true accept_encoding="
        ),
        "{}",
        responses[0]
    );
    assert!(
        responses[1].starts_with("HTTP/1.1 403 Forbidden"),
        "{}",
        responses[1]
    );
    assert!(responses[1].ends_with("no deleting\n"), "{}", responses[1]);
    // The connection survived the rejection: a later request still goes through.
    assert!(
        responses[2]
            .ends_with("GET /again host=origin.test auth=Bearer injected body= version=HTTP/1.1 host_header=true accept_encoding="),
        "{}",
        responses[2]
    );
    // A request for another host over this connection is refused.
    assert!(
        responses[3].starts_with("HTTP/1.1 400 Bad Request"),
        "{}",
        responses[3]
    );

    let seen = setup.checker.seen.lock().unwrap();
    assert_eq!(
        *seen,
        vec![
            (
                "origin.test".to_owned(),
                "POST".to_owned(),
                "/items".to_owned()
            ),
            (
                "origin.test".to_owned(),
                "DELETE".to_owned(),
                "/items/1".to_owned()
            ),
            (
                "origin.test".to_owned(),
                "GET".to_owned(),
                "/again".to_owned()
            ),
        ]
    );
}

#[tokio::test]
async fn what_the_handler_writes_goes_on_whatever_connection_names() {
    let setup = setup().await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy_address = listener.local_addr().unwrap();
    let proxy = HttpProxy::new(setup.handler(), setup.upstream_tls.clone());
    tokio::spawn(async move { proxy.serve(listener).await.unwrap() });
    let mut stream = TcpStream::connect(proxy_address).await.unwrap();
    stream
        .write_all(b"CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\n\r\n")
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0; 1];
    while !head.ends_with(b"\r\n\r\n") {
        timeout(IO_TIMEOUT, stream.read_exact(&mut byte))
            .await
            .expect("no CONNECT response")
            .unwrap();
        head.push(byte[0]);
    }
    // The client names the header the handler writes as hop-by-hop: it goes, and what the
    // handler wrote in its place goes on.
    let responses = https_over(
        stream,
        &setup.proxy_ca,
        &["GET /hop HTTP/1.1\r\nHost: origin.test\r\nAuthorization: Bearer mine\r\nConnection: close, authorization\r\n\r\n"],
    )
    .await;
    assert!(
        responses[0].contains("GET /hop host=origin.test auth=Bearer injected "),
        "{}",
        responses[0]
    );
}

#[tokio::test]
async fn redirected_tls_connections_are_intercepted_the_same_way() {
    let setup = setup().await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy_address = listener.local_addr().unwrap();
    let proxy = TransparentProxy::new(setup.handler(), client_config(&setup.origin_ca));
    tokio::spawn(async move { proxy.serve_tls(listener).await.unwrap() });

    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let responses = https_over(
        stream,
        &setup.proxy_ca,
        &[
            "GET /path HTTP/1.1\r\nHost: origin.test\r\nAccept-Encoding: gzip\r\n\r\n",
            // Its answer read by the handler: asked for without a content coding.
            "PUT /read HTTP/1.1\r\nHost: origin.test\r\nAccept-Encoding: gzip\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok",
        ],
    )
    .await;
    assert!(
        responses[0].starts_with("HTTP/1.1 200 OK"),
        "{}",
        responses[0]
    );
    assert!(
        responses[0]
            .ends_with("GET /path host=origin.test auth=Bearer injected body= version=HTTP/1.1 host_header=true accept_encoding=gzip"),
        "{}",
        responses[0]
    );
    assert!(
        responses[1].ends_with("accept_encoding=identity"),
        "{}",
        responses[1]
    );
    assert_eq!(setup.checker.seen.lock().unwrap().len(), 2);
    assert_eq!(setup.checker.responses.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn sni_must_name_the_host_the_tunnel_was_opened_to() {
    let setup = setup().await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy_address = listener.local_addr().unwrap();
    let proxy = HttpProxy::new(setup.handler(), setup.upstream_tls.clone());
    tokio::spawn(async move { proxy.serve(listener).await.unwrap() });

    let mut stream = TcpStream::connect(proxy_address).await.unwrap();
    stream
        .write_all(b"CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\n\r\n")
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    // The handshake itself succeeds, with a certificate for the name the client gave...
    let connector = TlsConnector::from(client_config(&setup.proxy_ca));
    let mut tls = connector
        .connect(ServerName::try_from("other.test").unwrap(), stream)
        .await
        .unwrap();
    // ...but no request gets through: the proxy drops the connection.
    tls.write_all(b"GET / HTTP/1.1\r\nHost: origin.test\r\n\r\n")
        .await
        .unwrap();
    let mut reply = Vec::new();
    let _ = timeout(IO_TIMEOUT, tls.read_to_end(&mut reply)).await;
    assert!(reply.is_empty(), "{}", String::from_utf8_lossy(&reply));
    assert!(setup.checker.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_client_that_does_not_trust_the_proxy_ca_fails_to_handshake() {
    let setup = setup().await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy_address = listener.local_addr().unwrap();
    let proxy = TransparentProxy::new(setup.handler(), setup.upstream_tls.clone());
    tokio::spawn(async move { proxy.serve_tls(listener).await.unwrap() });

    let stranger = Authority::ephemeral().unwrap();
    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let connector = TlsConnector::from(client_config(&stranger));
    let error = connector
        .connect(ServerName::try_from(ORIGIN_HOST).unwrap(), stream)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("certificate"), "{error}");
    assert!(setup.checker.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_connection_to_the_origin_is_reused_across_requests_and_clients() {
    let setup = setup().await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy_address = listener.local_addr().unwrap();
    let proxy = TransparentProxy::new(setup.handler(), setup.upstream_tls.clone());
    tokio::spawn(async move { proxy.serve_tls(listener).await.unwrap() });

    // Two requests on one client connection, then two more client connections.
    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let responses = https_over(
        stream,
        &setup.proxy_ca,
        &[
            "GET /one HTTP/1.1\r\nHost: origin.test\r\n\r\n",
            "GET /two HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n",
        ],
    )
    .await;
    assert!(
        responses[1].starts_with("HTTP/1.1 200 OK"),
        "{}",
        responses[1]
    );
    for i in 0..2 {
        let stream = TcpStream::connect(proxy_address).await.unwrap();
        let responses = https_over(
            stream,
            &setup.proxy_ca,
            &["GET /n HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n"],
        )
        .await;
        assert!(
            responses[0].starts_with("HTTP/1.1 200 OK"),
            "{i}: {}",
            responses[0]
        );
    }
    assert_eq!(setup.checker.seen.lock().unwrap().len(), 4);
    // All four went over one pooled connection to the origin.
    assert_eq!(setup.dials.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn connections_to_the_origin_are_kept_apart_by_route() {
    let setup = setup().await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy_address = listener.local_addr().unwrap();
    let (a, b) = (Route::named("a"), Route::named("b"));
    let dialed = Arc::new(Mutex::new(Vec::new()));
    let handler = Routing {
        origin: setup.origin,
        interception: setup.interception.clone(),
        routes: Mutex::new([a.clone(), b.clone(), a.clone(), Route::default()].into()),
        dialed: dialed.clone(),
    };
    let proxy = TransparentProxy::new(handler, setup.upstream_tls.clone());
    tokio::spawn(async move { proxy.serve_tls(listener).await.unwrap() });

    // Four client connections, one request each: routes a, b, a again, and the ordinary one.
    for i in 0..4 {
        let stream = TcpStream::connect(proxy_address).await.unwrap();
        let responses = https_over(
            stream,
            &setup.proxy_ca,
            &["GET /n HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n"],
        )
        .await;
        assert!(
            responses[0].starts_with("HTTP/1.1 200 OK"),
            "{i}: {}",
            responses[0]
        );
    }
    // A connection of its own for each route, each dialed the way of its route; the second
    // time a came, the connection opened for a carried the request again.
    assert_eq!(*dialed.lock().unwrap(), vec![a, b, Route::default()]);
}
