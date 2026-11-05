//! Accepts client connections, serves `CONNECT` tunnels and forwards plain HTTP requests.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::uri::{PathAndQuery, Scheme};
use http::{HeaderMap, HeaderName, Method, Request, Response, StatusCode, Uri, header};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1 as client;
use hyper::server::conn::http1 as server;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, warn};

use crate::{ConnectHandler, Rejection, Target, TargetKind};

type Body = BoxBody<Bytes, hyper::Error>;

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

/// An HTTP forward proxy serving `CONNECT` tunnels and plain HTTP requests.
///
/// Cloning shares the handler, so one proxy can serve several listeners.
pub struct HttpProxy<H> {
    handler: Arc<H>,
}

impl<H> Clone for HttpProxy<H> {
    fn clone(&self) -> Self {
        Self {
            handler: self.handler.clone(),
        }
    }
}

impl<H: ConnectHandler> HttpProxy<H> {
    pub fn new(handler: H) -> Self {
        Self {
            handler: Arc::new(handler),
        }
    }

    /// Serves connections accepted on `listener` until the future is dropped.
    ///
    /// Each connection is handled in its own task; dropping this future stops accepting but does
    /// not close tunnels that are already established.
    pub async fn serve(&self, listener: TcpListener) -> std::io::Result<()> {
        loop {
            let (stream, peer) = listener.accept().await?;
            let handler = self.handler.clone();
            tokio::spawn(async move {
                if let Err(error) = serve_connection(stream, peer, handler).await {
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
) -> hyper::Result<()> {
    let service = service_fn(move |request| {
        let handler = handler.clone();
        async move { Ok::<_, Infallible>(handle(request, peer, handler).await) }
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
) -> Response<Body> {
    let result = if request.method() == Method::CONNECT {
        tunnel(request, peer, handler).await
    } else {
        forward(request, peer, handler).await
    };
    result.unwrap_or_else(reply)
}

async fn tunnel<H: ConnectHandler>(
    request: Request<Incoming>,
    peer: SocketAddr,
    handler: Arc<H>,
) -> Result<Response<Body>, Rejection> {
    let target = connect_target(&request, peer)?;
    let mut upstream = connect(&*handler, &target).await?;
    debug!(%peer, host = %target.host, port = target.port, "tunnel opened");

    // The tunnel starts once hyper has sent the response below and handed us the raw socket.
    tokio::spawn(async move {
        match hyper::upgrade::on(request).await {
            Ok(upgraded) => {
                let mut client = TokioIo::new(upgraded);
                match copy_bidirectional(&mut client, &mut upstream).await {
                    Ok((sent, received)) => {
                        debug!(%peer, host = %target.host, port = target.port, sent, received, "tunnel closed")
                    }
                    Err(error) => {
                        debug!(%peer, host = %target.host, port = target.port, %error, "tunnel closed with an error")
                    }
                }
            }
            Err(error) => warn!(%peer, %error, "client did not upgrade the connection"),
        }
    });
    Ok(Response::new(empty()))
}

async fn forward<H: ConnectHandler>(
    mut request: Request<Incoming>,
    peer: SocketAddr,
    handler: Arc<H>,
) -> Result<Response<Body>, Rejection> {
    let target = forward_target(&request, peer)?;
    let upstream = connect(&*handler, &target).await?;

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
    let authority = request.uri().authority().cloned();
    let path = request
        .uri()
        .path_and_query()
        .cloned()
        .unwrap_or_else(|| PathAndQuery::from_static("/"));
    *request.uri_mut() = Uri::from(path);
    if let Some(authority) = authority {
        request
            .headers_mut()
            .entry(header::HOST)
            .or_insert_with(|| {
                authority
                    .as_str()
                    .parse()
                    .expect("authority is a valid header")
            });
    }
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

async fn connect<H: ConnectHandler>(handler: &H, target: &Target) -> Result<TcpStream, Rejection> {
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
    })
}

/// Reads the origin from an absolute-form `http://` request.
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
    })
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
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

fn bad_request(reason: &str) -> Rejection {
    Rejection::new(StatusCode::BAD_REQUEST, reason)
}

fn bad_gateway(reason: &str, error: &dyn std::error::Error) -> Rejection {
    Rejection::new(StatusCode::BAD_GATEWAY, format!("{reason}: {error}"))
}

fn empty() -> Body {
    Full::default().map_err(|never| match never {}).boxed()
}

fn reply(rejection: Rejection) -> Response<Body> {
    let mut body = rejection.reason;
    body.push('\n');
    Response::builder()
        .status(rejection.status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CONNECTION, "close")
        .body(Full::from(body).map_err(|never| match never {}).boxed())
        .expect("static response is valid")
}
