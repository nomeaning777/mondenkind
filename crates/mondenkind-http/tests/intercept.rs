//! End-to-end tests of interception: the proxy terminates TLS with its own CA, checks each
//! request, and reaches the origin over TLS.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use mondenkind_http::{
    ConnectHandler, Connection, HttpProxy, Interception, Rejection, RequestHandler, StatusCode,
    Target, TransparentProxy, UpstreamStream, upstream_stream,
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

/// Refuses DELETE, adds a header to everything else, and records what it saw.
struct Checker {
    seen: Mutex<Vec<(String, String, String)>>,
}

#[async_trait::async_trait]
impl RequestHandler for Checker {
    async fn inspect(
        &self,
        _peer: SocketAddr,
        host: &str,
        request: &mut http::request::Parts,
    ) -> Result<(), Rejection> {
        self.seen.lock().unwrap().push((
            host.to_owned(),
            request.method.to_string(),
            request.uri.path().to_owned(),
        ));
        if request.method == http::Method::DELETE {
            return Err(Rejection::new(StatusCode::FORBIDDEN, "no deleting"));
        }
        request
            .headers
            .insert("authorization", "Bearer injected".parse().unwrap());
        Ok(())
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

    async fn dial(&self, _host: &str, _port: u16) -> Result<UpstreamStream, Rejection> {
        self.dials.fetch_add(1, Ordering::SeqCst);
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
                    let uri = request.uri().clone();
                    let host = request
                        .headers()
                        .get("host")
                        .map(|h| h.to_str().unwrap().to_owned())
                        .unwrap_or_default();
                    let auth = request
                        .headers()
                        .get("authorization")
                        .map(|h| h.to_str().unwrap().to_owned())
                        .unwrap_or_default();
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    let text = format!(
                        "{method} {uri} host={host} auth={auth} body={}",
                        String::from_utf8_lossy(&body)
                    );
                    Ok::<_, std::convert::Infallible>(
                        hyper::Response::builder()
                            .header("x-origin", "yes")
                            .body(Full::new(bytes::Bytes::from(text)))
                            .unwrap(),
                    )
                });
                let _ = http1::Builder::new()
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
    });
    let interception = Interception {
        tls: proxy_ca.server_config().unwrap(),
        requests: checker.clone(),
    };
    Setup {
        proxy_ca,
        origin,
        checker,
        interception,
        upstream_tls: client_config(&origin_ca),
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
        responses[0].ends_with("POST /items?x=1 host=origin.test auth=Bearer injected body=hi"),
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
        responses[2].ends_with("GET /again host=origin.test auth=Bearer injected body="),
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
async fn redirected_tls_connections_are_intercepted_the_same_way() {
    let setup = setup().await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy_address = listener.local_addr().unwrap();
    let proxy = TransparentProxy::new(setup.handler(), setup.upstream_tls.clone());
    tokio::spawn(async move { proxy.serve_tls(listener).await.unwrap() });

    let stream = TcpStream::connect(proxy_address).await.unwrap();
    let responses = https_over(
        stream,
        &setup.proxy_ca,
        &["GET /path HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n"],
    )
    .await;
    assert!(
        responses[0].starts_with("HTTP/1.1 200 OK"),
        "{}",
        responses[0]
    );
    assert!(
        responses[0].ends_with("GET /path host=origin.test auth=Bearer injected body="),
        "{}",
        responses[0]
    );
    assert_eq!(setup.checker.seen.lock().unwrap().len(), 1);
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
