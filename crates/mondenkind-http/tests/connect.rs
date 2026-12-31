//! End-to-end tests of `HttpProxy` over loopback sockets.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mondenkind_http::{
    ConnectHandler, Connection, HttpProxy, Rejection, Route, StatusCode, Target, TargetKind,
    UpstreamStream, upstream_stream,
};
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

/// TCP server that echoes everything it receives, uppercased, so that direction is visible.
async fn start_echo() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0; 1024];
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

/// Short enough for tests that wait for it, long enough to tell a prompt close apart.
const GRACE: Duration = Duration::from_millis(300);

async fn start_proxy(
    upstream: Result<SocketAddr, Rejection>,
) -> (SocketAddr, Arc<Mutex<Vec<Target>>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let proxy = HttpProxy::new(
        Recording {
            upstream,
            seen: seen.clone(),
        },
        no_upstream_tls(),
    )
    .with_half_close_grace(GRACE);
    tokio::spawn(async move { proxy.serve(listener).await.unwrap() });
    (address, seen)
}

/// Sends `request` and reads the response head (up to the blank line).
async fn send(proxy: SocketAddr, request: &str) -> (TcpStream, String) {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let head = timeout(IO_TIMEOUT, read_head(&mut stream))
        .await
        .expect("no response");
    (stream, head)
}

async fn read_head(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut byte = [0; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut byte).await.unwrap();
        assert!(n > 0, "connection closed before the response head ended");
        head.push(byte[0]);
    }
    String::from_utf8(head).unwrap()
}

fn status_line(head: &str) -> &str {
    head.lines().next().unwrap()
}

#[tokio::test]
async fn connect_tunnels_bytes_both_ways() {
    let echo = start_echo().await;
    let (proxy, seen) = start_proxy(Ok(echo)).await;

    let (mut stream, head) = send(
        proxy,
        "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
    )
    .await;
    assert_eq!(status_line(&head), "HTTP/1.1 200 OK");

    stream.write_all(b"hello through the tunnel").await.unwrap();
    let mut reply = vec![0; 24];
    timeout(IO_TIMEOUT, stream.read_exact(&mut reply))
        .await
        .expect("no echo")
        .unwrap();
    assert_eq!(reply, b"HELLO THROUGH THE TUNNEL");

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].host, "example.com");
    assert_eq!(seen[0].port, 443);
    assert_eq!(seen[0].kind, TargetKind::Tunnel);
    assert_eq!(seen[0].peer, stream.local_addr().unwrap());
}

#[tokio::test]
async fn closing_the_client_closes_the_upstream() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let (proxy, _) = start_proxy(Ok(upstream)).await;

    let (stream, head) = send(proxy, "CONNECT example.com:443 HTTP/1.1\r\n\r\n").await;
    assert_eq!(status_line(&head), "HTTP/1.1 200 OK");
    let (mut accepted, _) = listener.accept().await.unwrap();

    drop(stream);
    let mut buf = [0; 1];
    let n = timeout(IO_TIMEOUT, accepted.read(&mut buf))
        .await
        .expect("upstream was not closed")
        .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn an_upstream_that_ignores_the_close_is_cut_off_after_the_grace() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let (proxy, _) = start_proxy(Ok(upstream)).await;

    let (mut stream, head) = send(proxy, "CONNECT example.com:443 HTTP/1.1\r\n\r\n").await;
    assert_eq!(status_line(&head), "HTTP/1.1 200 OK");
    let (mut accepted, _) = listener.accept().await.unwrap();

    // The client is done sending and waits for the upstream to finish; the upstream sees the
    // half close but neither answers nor closes.
    stream.shutdown().await.unwrap();
    let mut buf = [0; 1];
    assert_eq!(accepted.read(&mut buf).await.unwrap(), 0);
    let started = tokio::time::Instant::now();

    // Once the grace has passed the tunnel is torn down, which the waiting client notices.
    let outcome = timeout(IO_TIMEOUT, stream.read(&mut buf))
        .await
        .expect("client was never released");
    assert!(matches!(outcome, Ok(0) | Err(_)), "{outcome:?}");
    assert!(started.elapsed() >= GRACE, "released too early");
}

#[tokio::test]
async fn a_client_that_ignores_the_close_is_cut_off_after_the_grace() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream = listener.local_addr().unwrap();
    let (proxy, _) = start_proxy(Ok(upstream)).await;

    let (mut stream, head) = send(proxy, "CONNECT example.com:443 HTTP/1.1\r\n\r\n").await;
    assert_eq!(status_line(&head), "HTTP/1.1 200 OK");
    let (mut accepted, _) = listener.accept().await.unwrap();

    // The upstream is done sending; the client sees the half close but holds on.
    accepted.shutdown().await.unwrap();
    let mut buf = [0; 1];
    assert_eq!(
        timeout(IO_TIMEOUT, stream.read(&mut buf))
            .await
            .expect("client was not told")
            .unwrap(),
        0
    );
    let started = tokio::time::Instant::now();

    // The upstream, still reading, is released once the grace has passed.
    let outcome = timeout(IO_TIMEOUT, accepted.read(&mut buf))
        .await
        .expect("upstream was never released");
    assert!(matches!(outcome, Ok(0) | Err(_)), "{outcome:?}");
    assert!(started.elapsed() >= GRACE, "released too early");
}

#[tokio::test]
async fn a_prompt_close_from_both_sides_does_not_wait_for_the_grace() {
    let echo = start_echo().await;
    let (proxy, _) = start_proxy(Ok(echo)).await;

    let (mut stream, head) = send(proxy, "CONNECT example.com:443 HTTP/1.1\r\n\r\n").await;
    assert_eq!(status_line(&head), "HTTP/1.1 200 OK");
    stream.write_all(b"bye").await.unwrap();
    let mut reply = [0; 3];
    stream.read_exact(&mut reply).await.unwrap();

    // Half-closing makes the echo server close in turn; the client then reads EOF right away.
    let started = tokio::time::Instant::now();
    stream.shutdown().await.unwrap();
    let mut buf = [0; 1];
    assert_eq!(
        timeout(IO_TIMEOUT, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert!(started.elapsed() < GRACE);
}

#[tokio::test]
async fn rejection_is_sent_as_the_response() {
    let (proxy, seen) =
        start_proxy(Err(Rejection::new(StatusCode::FORBIDDEN, "not allowed"))).await;

    let (mut stream, head) = send(proxy, "CONNECT example.org:443 HTTP/1.1\r\n\r\n").await;

    assert_eq!(status_line(&head), "HTTP/1.1 403 Forbidden");
    assert!(head.contains("Connection: close"), "{head}");
    let mut body = String::new();
    timeout(IO_TIMEOUT, stream.read_to_string(&mut body))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(body, "not allowed\n");
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn connect_without_a_port_is_a_bad_request() {
    let echo = start_echo().await;
    let (proxy, seen) = start_proxy(Ok(echo)).await;

    let (_, head) = send(proxy, "CONNECT example.com HTTP/1.1\r\n\r\n").await;

    assert_eq!(status_line(&head), "HTTP/1.1 400 Bad Request");
    assert!(seen.lock().unwrap().is_empty());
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
                    let proxied = request.headers().contains_key("proxy-connection");
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    let text = format!(
                        "{method} {uri} host={host} proxy-connection={proxied} body={}",
                        String::from_utf8_lossy(&body)
                    );
                    Ok::<_, std::convert::Infallible>(
                        hyper::Response::builder()
                            .header("x-origin", "yes")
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

async fn read_all(mut stream: TcpStream) -> String {
    let mut text = String::new();
    timeout(IO_TIMEOUT, stream.read_to_string(&mut text))
        .await
        .expect("response did not end")
        .unwrap();
    text
}

#[tokio::test]
async fn absolute_form_requests_are_forwarded_in_origin_form() {
    let origin = start_origin().await;
    let (proxy, seen) = start_proxy(Ok(origin)).await;

    let (stream, head) = send(
        proxy,
        "GET http://example.com/path?q=1 HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\nConnection: close\r\n\r\n",
    )
    .await;

    assert_eq!(status_line(&head), "HTTP/1.1 200 OK");
    assert!(
        head.to_ascii_lowercase().contains("x-origin: yes"),
        "{head}"
    );
    let body = read_all(stream).await;
    assert_eq!(
        body,
        "GET /path?q=1 host=example.com proxy-connection=false body="
    );

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].host, "example.com");
    assert_eq!(seen[0].port, 80);
    assert_eq!(seen[0].kind, TargetKind::Http);
}

#[tokio::test]
async fn request_bodies_explicit_ports_and_missing_host_are_handled() {
    let origin = start_origin().await;
    let (proxy, seen) = start_proxy(Ok(origin)).await;

    let (stream, head) = send(
        proxy,
        "POST http://example.com:8080/submit HTTP/1.1\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    )
    .await;

    assert_eq!(status_line(&head), "HTTP/1.1 200 OK");
    assert_eq!(
        read_all(stream).await,
        "POST /submit host=example.com:8080 proxy-connection=false body=hello"
    );
    assert_eq!(seen.lock().unwrap()[0].port, 8080);
}

#[tokio::test]
async fn the_host_of_an_absolute_uri_is_the_one_sent_whatever_host_the_client_says() {
    let origin = start_origin().await;
    let (proxy, seen) = start_proxy(Ok(origin)).await;

    // Decided as example.com, and sent as example.com: neither the other Host, nor a second
    // one, nor the user information goes on.
    let (stream, head) = send(
        proxy,
        "GET http://user:secret@example.com:8080/path HTTP/1.1\r\nHost: other.example.org\r\nHost: third.example.net\r\nConnection: close\r\n\r\n",
    )
    .await;

    assert_eq!(status_line(&head), "HTTP/1.1 200 OK");
    assert_eq!(
        read_all(stream).await,
        "GET /path host=example.com:8080 proxy-connection=false body="
    );
    assert_eq!(seen.lock().unwrap()[0].host, "example.com");
}

#[tokio::test]
async fn forward_rejections_are_sent_as_the_response() {
    let (proxy, _) = start_proxy(Err(Rejection::new(StatusCode::FORBIDDEN, "not allowed"))).await;

    let (stream, head) = send(proxy, "GET http://example.org/ HTTP/1.1\r\n\r\n").await;

    assert_eq!(status_line(&head), "HTTP/1.1 403 Forbidden");
    assert_eq!(read_all(stream).await, "not allowed\n");
}

#[tokio::test]
async fn origin_form_and_https_absolute_form_are_bad_requests() {
    let origin = start_origin().await;
    let (proxy, seen) = start_proxy(Ok(origin)).await;

    for request in [
        "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "GET https://example.com/ HTTP/1.1\r\n\r\n",
    ] {
        let (_, head) = send(proxy, request).await;
        assert_eq!(status_line(&head), "HTTP/1.1 400 Bad Request", "{request}");
    }
    assert!(seen.lock().unwrap().is_empty());
}

/// A proxy whose listener chooses `egress`, as `serve_through` makes one.
async fn start_proxy_through(
    upstream: SocketAddr,
    egress: &str,
) -> (SocketAddr, Arc<Mutex<Vec<Target>>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let proxy = HttpProxy::new(
        Recording {
            upstream: Ok(upstream),
            seen: seen.clone(),
        },
        no_upstream_tls(),
    );
    let egress = egress.to_owned();
    tokio::spawn(async move { proxy.serve_through(listener, egress).await.unwrap() });
    (address, seen)
}

#[tokio::test]
async fn the_user_of_the_proxy_credentials_chooses_an_egress() {
    let echo = start_echo().await;
    let (proxy, seen) = start_proxy(Ok(echo)).await;
    // `egress-jp`, with a password or none, the password in any encoding (`\xe9t\xe9` is
    // Latin-1); anybody else, or no credentials, choose none.
    for (credentials, chosen) in [
        (Some("Basic ZWdyZXNzLWpwOg=="), Some("jp")),
        (Some("basic ZWdyZXNzLWpwOng="), Some("jp")),
        (Some("Basic ZWdyZXNzLWpwOul06Q=="), Some("jp")),
        (Some("Basic YWxpY2U6c2VjcmV0"), None),
        (Some("Basic YWxpY2U66Q=="), None),
        (Some("Bearer ZWdyZXNzLWpwOg=="), None),
        (Some("Basic not base64"), None),
        (None, None),
    ] {
        let header = credentials
            .map(|value| format!("Proxy-Authorization: {value}\r\n"))
            .unwrap_or_default();
        let (_stream, head) = send(
            proxy,
            &format!("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n{header}\r\n"),
        )
        .await;
        assert_eq!(status_line(&head), "HTTP/1.1 200 OK", "{credentials:?}");
        let target = seen.lock().unwrap().pop().unwrap();
        assert_eq!(target.egress.as_deref(), chosen, "{credentials:?}");
    }

    // A user that begins as one that names an egress and names none is a mistake, said so:
    // `egress-` alone, with a password or without, and one that is not text.
    for credentials in ["ZWdyZXNzLTo=", "ZWdyZXNzLQ==", "ZWdyZXNzLf86eA=="] {
        let (_stream, head) = send(
            proxy,
            &format!(
                "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {credentials}\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(
            status_line(&head),
            "HTTP/1.1 400 Bad Request",
            "{credentials}"
        );
    }
    assert!(seen.lock().unwrap().is_empty());

    // A plain request chooses the same way, and the credentials do not go on.
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let (proxy, seen) = start_proxy(Ok(origin.local_addr().unwrap())).await;
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client
        .write_all(
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\
              Proxy-Authorization: Basic ZWdyZXNzLWpwOg==\r\n\r\n",
        )
        .await
        .unwrap();
    let (mut upstream, _) = timeout(IO_TIMEOUT, origin.accept()).await.unwrap().unwrap();
    let request = timeout(IO_TIMEOUT, read_head(&mut upstream)).await.unwrap();
    assert!(request.starts_with("GET / HTTP/1.1\r\n"), "{request}");
    assert!(
        !request.to_ascii_lowercase().contains("proxy-authorization"),
        "{request}"
    );
    assert_eq!(seen.lock().unwrap()[0].egress.as_deref(), Some("jp"));
}

#[tokio::test]
async fn a_listener_of_an_egress_chooses_it_for_every_connection() {
    let echo = start_echo().await;
    let (proxy, seen) = start_proxy_through(echo, "vultr").await;
    for credentials in ["", "Proxy-Authorization: Basic ZWdyZXNzLXZ1bHRyOg==\r\n"] {
        let (_stream, head) = send(
            proxy,
            &format!("CONNECT example.com:443 HTTP/1.1\r\n{credentials}\r\n"),
        )
        .await;
        assert_eq!(status_line(&head), "HTTP/1.1 200 OK");
        assert_eq!(
            seen.lock().unwrap().pop().unwrap().egress.as_deref(),
            Some("vultr")
        );
    }
    // Credentials that name another egress contradict the port: refused before anything
    // is asked of the handler.
    let (_stream, head) = send(
        proxy,
        "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic ZWdyZXNzLWpwOg==\r\n\r\n",
    )
    .await;
    assert_eq!(status_line(&head), "HTTP/1.1 400 Bad Request");
    assert!(seen.lock().unwrap().is_empty());
}
