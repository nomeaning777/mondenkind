//! End-to-end tests of `TransparentProxy` over loopback sockets, with real ClientHellos.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mondenkind_http::{
    ConnectHandler, Connection, Inspection, Interception, Rejection, RequestHandler, Route,
    StatusCode, Target, TargetKind, TransparentProxy, UpstreamStream, upstream_stream,
};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Handler that connects every target to `upstream`, or rejects, and records what it was asked.
struct Recording {
    upstream: Result<SocketAddr, Rejection>,
    seen: Arc<Mutex<Vec<Target>>>,
}

impl ConnectHandler for Recording {
    async fn connect(&self, target: Target) -> Result<Connection, Rejection> {
        self.seen.lock().unwrap().push(target);
        let upstream = self.upstream.clone()?;
        TcpStream::connect(upstream)
            .await
            .map(|s| Connection::Tunnel(upstream_stream(s)))
            .map_err(|e| Rejection::new(StatusCode::BAD_GATEWAY, e.to_string()))
    }

    async fn dial(
        &self,
        _route: &Route,
        _host: &str,
        _port: u16,
    ) -> Result<UpstreamStream, Rejection> {
        let upstream = self.upstream.clone()?;
        TcpStream::connect(upstream)
            .await
            .map(upstream_stream)
            .map_err(|e| Rejection::new(StatusCode::BAD_GATEWAY, e.to_string()))
    }
}

/// A TLS client configuration trusting nothing; these tests never intercept.
fn no_upstream_tls() -> Arc<rustls::ClientConfig> {
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth(),
    )
}

/// TCP server that echoes everything it receives, uppercased.
async fn start_echo() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let upper = buf[..n].to_ascii_uppercase();
                    if stream.write_all(&upper).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    address
}

/// Starts the proxy's TLS listener.
async fn start_proxy(
    upstream: Result<SocketAddr, Rejection>,
) -> (SocketAddr, Arc<Mutex<Vec<Target>>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let proxy = TransparentProxy::new(
        Recording {
            upstream,
            seen: seen.clone(),
        },
        no_upstream_tls(),
    );
    tokio::spawn(async move { proxy.serve_tls(listener).await.unwrap() });
    (address, seen)
}

/// Starts the proxy's plain HTTP listener.
async fn start_http_proxy(
    upstream: Result<SocketAddr, Rejection>,
) -> (SocketAddr, Arc<Mutex<Vec<Target>>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let proxy = TransparentProxy::new(
        Recording {
            upstream,
            seen: seen.clone(),
        },
        no_upstream_tls(),
    );
    tokio::spawn(async move { proxy.serve_http(listener).await.unwrap() });
    (address, seen)
}

/// Starts the proxy's raw TCP listener, with every connection reported as headed for
/// `destination`.
async fn start_tcp_proxy(
    upstream: Result<SocketAddr, Rejection>,
    destination: SocketAddr,
) -> (SocketAddr, Arc<Mutex<Vec<Target>>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let proxy = TransparentProxy::new(
        Recording {
            upstream,
            seen: seen.clone(),
        },
        no_upstream_tls(),
    );
    tokio::spawn(async move {
        proxy
            .serve_tcp_with(listener, move |_| Ok(destination))
            .await
            .unwrap()
    });
    (address, seen)
}

/// HTTP origin that describes the request it received.
async fn start_origin() -> SocketAddr {
    use http_body_util::{BodyExt, Full};
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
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
                        .unwrap_or_else(|| "none".to_owned());
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    let text = format!(
                        "{method} {uri} host={host} body={}",
                        String::from_utf8_lossy(&body)
                    );
                    Ok::<_, std::convert::Infallible>(
                        hyper::Response::builder()
                            .header("x-origin", "yes")
                            .header("x-auth", auth)
                            .header("connection", "close")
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

/// Sends raw HTTP to `proxy` and returns the whole response.
async fn http(proxy: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut text = String::new();
    timeout(IO_TIMEOUT, stream.read_to_string(&mut text))
        .await
        .expect("response did not end")
        .unwrap();
    text
}

/// The bytes a real TLS client sends first when connecting to `server_name`.
fn client_hello(server_name: ServerName<'static>) -> Vec<u8> {
    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
    let mut connection = rustls::ClientConnection::new(Arc::new(config), server_name).unwrap();
    let mut bytes = Vec::new();
    connection.write_tls(&mut bytes).unwrap();
    bytes
}

async fn read_to_end(stream: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    timeout(IO_TIMEOUT, stream.read_to_end(&mut bytes))
        .await
        .expect("peer did not close")
        .unwrap();
    bytes
}

#[tokio::test]
async fn tls_connections_are_spliced_to_the_server_name_with_the_hello_replayed() {
    let echo = start_echo().await;
    let (proxy, seen) = start_proxy(Ok(echo)).await;
    let hello = client_hello(ServerName::try_from("api.example.com").unwrap());

    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&hello).await.unwrap();
    stream.write_all(b"after the hello").await.unwrap();
    stream.shutdown().await.unwrap();

    // The echo upstream saw the hello first, then the application bytes.
    let mut expected = hello.to_ascii_uppercase();
    expected.extend_from_slice(b"AFTER THE HELLO");
    assert_eq!(read_to_end(&mut stream).await, expected);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].host, "api.example.com");
    assert_eq!(seen[0].port, 443);
    assert_eq!(seen[0].kind, TargetKind::Tunnel);
    assert_eq!(seen[0].peer, stream.local_addr().unwrap());
}

#[tokio::test]
async fn a_hello_arriving_in_pieces_is_still_read() {
    let echo = start_echo().await;
    let (proxy, seen) = start_proxy(Ok(echo)).await;
    let hello = client_hello(ServerName::try_from("slow.example.com").unwrap());

    let mut stream = TcpStream::connect(proxy).await.unwrap();
    // The record header alone, then the rest a little later.
    stream.write_all(&hello[..5]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    stream.write_all(&hello[5..]).await.unwrap();
    stream.shutdown().await.unwrap();

    assert_eq!(read_to_end(&mut stream).await, hello.to_ascii_uppercase());
    assert_eq!(seen.lock().unwrap()[0].host, "slow.example.com");
}

#[tokio::test]
async fn rejected_names_get_an_access_denied_alert() {
    let (proxy, seen) = start_proxy(Err(Rejection::new(StatusCode::FORBIDDEN, "no"))).await;
    let hello = client_hello(ServerName::try_from("denied.example.com").unwrap());

    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&hello).await.unwrap();

    assert_eq!(
        read_to_end(&mut stream).await,
        [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 49]
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_hello_without_a_server_name_is_refused_before_the_handler() {
    let echo = start_echo().await;
    let (proxy, seen) = start_proxy(Ok(echo)).await;
    // Clients connecting to an address send no server name indication.
    let hello = client_hello(ServerName::IpAddress(rustls::pki_types::IpAddr::from(
        std::net::IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
    )));

    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&hello).await.unwrap();

    assert_eq!(
        read_to_end(&mut stream).await,
        [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 112]
    );
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn non_tls_bytes_are_dropped_without_an_answer() {
    let echo = start_echo().await;
    let (proxy, seen) = start_proxy(Ok(echo)).await;

    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();

    assert!(read_to_end(&mut stream).await.is_empty());
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_client_that_closes_before_the_hello_is_forgotten() {
    let echo = start_echo().await;
    let (proxy, seen) = start_proxy(Ok(echo)).await;

    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[0x16, 0x03, 0x01]).await.unwrap();
    stream.shutdown().await.unwrap();

    assert!(read_to_end(&mut stream).await.is_empty());
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn http_requests_are_forwarded_to_the_host_header() {
    let origin = start_origin().await;
    let (proxy, seen) = start_http_proxy(Ok(origin)).await;

    let response = http(
        proxy,
        "POST /api/items?x=1 HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi",
    )
    .await;

    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(
        response.to_ascii_lowercase().contains("x-origin: yes"),
        "{response}"
    );
    assert!(
        response.ends_with("POST /api/items?x=1 host=api.example.com body=hi"),
        "{response}"
    );
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].host, "api.example.com");
        assert_eq!(seen[0].port, 80);
        assert_eq!(seen[0].kind, TargetKind::Http);
    }

    // An explicit port in Host, and an absolute URI from a proxy-configured client, both work.
    http(
        proxy,
        "GET / HTTP/1.1\r\nHost: api.example.com:8080\r\nConnection: close\r\n\r\n",
    )
    .await;
    http(
        proxy,
        "GET http://other.example.com/x HTTP/1.1\r\nHost: other.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    let seen = seen.lock().unwrap();
    assert_eq!(
        (seen[1].host.as_str(), seen[1].port),
        ("api.example.com", 8080)
    );
    assert_eq!(
        (seen[2].host.as_str(), seen[2].port),
        ("other.example.com", 80)
    );
}

/// Writes `Authorization` into every request it is shown, saying whether the request was
/// marked [`OverTls`](mondenkind_http::OverTls).
struct Authorizing;

#[async_trait::async_trait]
impl RequestHandler for Authorizing {
    async fn inspect(
        &self,
        _peer: SocketAddr,
        _host: &str,
        request: &mut http::request::Parts,
    ) -> Result<Inspection, Rejection> {
        let value = if request
            .extensions
            .get::<mondenkind_http::OverTls>()
            .is_some()
        {
            "Bearer injected over tls"
        } else {
            "Bearer injected"
        };
        request
            .headers
            .insert("authorization", value.parse().unwrap());
        Ok(Inspection::none())
    }
}

/// Intercepts every plain HTTP request with [`Authorizing`], and dials `origin`.
struct InterceptingHttp {
    origin: SocketAddr,
    interception: Interception,
}

impl ConnectHandler for InterceptingHttp {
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
        TcpStream::connect(self.origin)
            .await
            .map(upstream_stream)
            .map_err(|e| Rejection::new(StatusCode::BAD_GATEWAY, e.to_string()))
    }
}

#[tokio::test]
async fn an_intercepted_http_request_keeps_what_the_handler_wrote() {
    let origin = start_origin().await;
    let authority = Arc::new(mondenkind_tls::Authority::ephemeral().unwrap());
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let proxy = TransparentProxy::new(
        InterceptingHttp {
            origin,
            interception: Interception {
                tls: authority.server_config().unwrap(),
                requests: Arc::new(Authorizing),
                route: Route::default(),
                upgrade: false,
            },
        },
        no_upstream_tls(),
    );
    tokio::spawn(async move { proxy.serve_http(listener).await.unwrap() });
    // The client names the header the handler writes as hop-by-hop: it goes, and what the
    // handler wrote in its place goes on.
    let response = http(
        address,
        "GET /x HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer mine\r\nConnection: close, authorization\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(
        response
            .to_ascii_lowercase()
            .contains("x-auth: bearer injected"),
        "{response}"
    );
    // Plain HTTP is not marked as over TLS: its answer could be anybody's on the way.
    assert!(
        !response.to_ascii_lowercase().contains("over tls"),
        "{response}"
    );
}

#[tokio::test]
async fn http_requests_without_a_host_or_with_connect_are_bad_requests() {
    let origin = start_origin().await;
    let (proxy, seen) = start_http_proxy(Ok(origin)).await;

    let response = http(proxy, "GET / HTTP/1.1\r\n\r\n").await;
    assert!(
        response.starts_with("HTTP/1.1 400 Bad Request"),
        "{response}"
    );
    assert!(
        response.ends_with("the request names no host\n"),
        "{response}"
    );

    let response = http(proxy, "GET / HTTP/1.1\r\nHost: not a host\r\n\r\n").await;
    assert!(
        response.starts_with("HTTP/1.1 400 Bad Request"),
        "{response}"
    );

    let response = http(
        proxy,
        "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
    )
    .await;
    assert!(
        response.starts_with("HTTP/1.1 400 Bad Request"),
        "{response}"
    );
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn rejected_http_requests_get_the_rejection() {
    let (proxy, seen) = start_http_proxy(Err(Rejection::new(
        StatusCode::FORBIDDEN,
        "no matching grant",
    )))
    .await;

    let response = http(proxy, "GET / HTTP/1.1\r\nHost: example.org\r\n\r\n").await;

    assert!(response.starts_with("HTTP/1.1 403 Forbidden"), "{response}");
    assert!(response.ends_with("no matching grant\n"), "{response}");
    assert_eq!(seen.lock().unwrap()[0].host, "example.org");
}

#[tokio::test]
async fn tcp_connections_are_spliced_to_their_original_destination() {
    let echo = start_echo().await;
    let destination: SocketAddr = "203.0.113.9:5432".parse().unwrap();
    let (proxy, seen) = start_tcp_proxy(Ok(echo), destination).await;

    let mut client = TcpStream::connect(proxy).await.unwrap();
    client.write_all(b"select 1").await.unwrap();
    let mut buf = [0; 8];
    timeout(IO_TIMEOUT, client.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"SELECT 1");

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].host, "203.0.113.9");
    assert_eq!(seen[0].port, 5432);
    assert_eq!(seen[0].kind, TargetKind::Tunnel);
}

#[tokio::test]
async fn refused_tcp_connections_are_closed_without_a_word() {
    let destination: SocketAddr = "203.0.113.9:22".parse().unwrap();
    let (proxy, seen) = start_tcp_proxy(
        Err(Rejection::new(StatusCode::FORBIDDEN, "not granted")),
        destination,
    )
    .await;

    let mut client = TcpStream::connect(proxy).await.unwrap();
    let _ = client.write_all(b"SSH-2.0-client\r\n").await;
    // Closed, or reset when the greeting was still unread: either way, not a byte back.
    let mut bytes = Vec::new();
    match timeout(IO_TIMEOUT, client.read_to_end(&mut bytes))
        .await
        .expect("peer did not close")
    {
        Ok(_) => assert!(bytes.is_empty(), "{bytes:?}"),
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
    }
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn the_original_destination_of_an_unredirected_connection_is_its_own() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let client = TcpStream::connect(address).await.unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    // Without connection tracking there is no answer; with it, the address connected to.
    match mondenkind_http::original_destination(&accepted) {
        Ok(destination) => assert_eq!(destination, address),
        Err(error) => eprintln!("no connection tracking here: {error}"),
    }
    drop(client);
}
