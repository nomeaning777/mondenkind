//! The transparent proxy: connections that were meant for the Internet and were redirected
//! here by the network, with no proxy configured on the client.
//!
//! The client believes it talks to the origin, so the destination has to be read from the
//! traffic itself. For TLS that is the server name in the ClientHello, which is read without
//! terminating TLS: the connection is spliced to the upstream the handler chooses, and the
//! bytes already read are replayed first. For plain HTTP it is the `Host` header, and the
//! request is forwarded like a proxy request. Nothing without a name can be checked, so it is
//! refused.

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use http::{Method, Request, Response};
use hyper::body::Incoming;
use hyper::server::conn::http1 as server;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::server::Acceptor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, warn};

use crate::intercept::{PrefixedStream, intercept_tls};
use crate::server::{
    Body, DEFAULT_HALF_CLOSE_GRACE, bad_request, connect, forward_to, relay, reply,
    transparent_target,
};
use crate::{ConnectHandler, Connection, Target, TargetKind};

/// Longest a client gets to finish its ClientHello.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest ClientHello accepted; real ones are a few kilobytes.
const MAX_HELLO: usize = 64 * 1024;
/// Port the redirected TLS connections were headed for.
const TLS_PORT: u16 = 443;

/// TLS alert descriptions (RFC 8446 §6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Alert {
    AccessDenied = 49,
    UnrecognizedName = 112,
}

/// Serves connections redirected to it by the network.
///
/// Cloning shares the handler, so one proxy can serve several listeners.
pub struct TransparentProxy<H> {
    handler: Arc<H>,
    half_close_grace: Duration,
    upstream_tls: Arc<rustls::ClientConfig>,
}

impl<H> Clone for TransparentProxy<H> {
    fn clone(&self) -> Self {
        Self {
            handler: self.handler.clone(),
            half_close_grace: self.half_close_grace,
            upstream_tls: self.upstream_tls.clone(),
        }
    }
}

impl<H: ConnectHandler> TransparentProxy<H> {
    /// See [`HttpProxy::new`](crate::HttpProxy::new).
    pub fn new(handler: H, upstream_tls: Arc<rustls::ClientConfig>) -> Self {
        Self {
            handler: Arc::new(handler),
            half_close_grace: DEFAULT_HALF_CLOSE_GRACE,
            upstream_tls,
        }
    }

    /// See [`HttpProxy::with_half_close_grace`](crate::HttpProxy::with_half_close_grace).
    pub fn with_half_close_grace(mut self, grace: Duration) -> Self {
        self.half_close_grace = grace;
        self
    }

    /// Serves TLS connections redirected from port 443 until the future is dropped: each is
    /// spliced to the upstream the handler connects for the ClientHello's server name.
    pub async fn serve_tls(&self, listener: TcpListener) -> io::Result<()> {
        loop {
            let (stream, peer) = listener.accept().await?;
            let handler = self.handler.clone();
            let grace = self.half_close_grace;
            let upstream_tls = self.upstream_tls.clone();
            tokio::spawn(splice_tls(stream, peer, handler, grace, upstream_tls));
        }
    }

    /// Serves plain HTTP connections redirected from port 80 until the future is dropped: each
    /// request is forwarded to the host it names.
    pub async fn serve_http(&self, listener: TcpListener) -> io::Result<()> {
        loop {
            let (stream, peer) = listener.accept().await?;
            let handler = self.handler.clone();
            tokio::spawn(async move {
                if let Err(error) = serve_http_connection(stream, peer, handler).await {
                    debug!(%peer, %error, "connection ended with an error");
                }
            });
        }
    }
}

async fn serve_http_connection<H: ConnectHandler>(
    stream: TcpStream,
    peer: SocketAddr,
    handler: Arc<H>,
) -> hyper::Result<()> {
    let service = service_fn(move |request| {
        let handler = handler.clone();
        async move { Ok::<_, Infallible>(handle_http(request, peer, handler).await) }
    });
    server::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .serve_connection(TokioIo::new(stream), service)
        .await
}

async fn handle_http<H: ConnectHandler>(
    request: Request<Incoming>,
    peer: SocketAddr,
    handler: Arc<H>,
) -> Response<Body> {
    if request.method() == Method::CONNECT {
        return reply(bad_request(
            "CONNECT is for a configured proxy; this listener forwards what the Host header names",
        ));
    }
    let result = match transparent_target(&request, peer) {
        Ok(target) => forward_to(request, target, peer, handler).await,
        Err(rejection) => Err(rejection),
    };
    result.unwrap_or_else(reply)
}

async fn splice_tls<H: ConnectHandler>(
    mut client: TcpStream,
    peer: SocketAddr,
    handler: Arc<H>,
    grace: Duration,
    upstream_tls: Arc<rustls::ClientConfig>,
) {
    let hello = match tokio::time::timeout(HELLO_TIMEOUT, read_client_hello(&mut client)).await {
        Ok(Ok(hello)) => hello,
        Ok(Err(error)) => {
            debug!(%peer, %error, "no usable ClientHello; closing");
            return;
        }
        Err(_elapsed) => {
            debug!(%peer, "ClientHello did not arrive in time; closing");
            return;
        }
    };
    let Some(host) = hello.server_name else {
        debug!(%peer, "TLS without a server name; refusing");
        refuse(client, Alert::UnrecognizedName).await;
        return;
    };
    let target = Target {
        peer,
        host,
        port: TLS_PORT,
        kind: TargetKind::Tunnel,
    };
    let mut upstream = match connect(&*handler, &target).await {
        Ok(Connection::Tunnel(upstream)) => upstream,
        Ok(Connection::Intercept {
            upstream,
            interception,
        }) => {
            // The ClientHello already read is replayed into the TLS acceptor.
            intercept_tls(
                PrefixedStream::new(hello.bytes, client),
                target,
                handler,
                interception,
                upstream_tls,
                upstream,
            )
            .await;
            return;
        }
        Err(_rejection) => {
            refuse(client, Alert::AccessDenied).await;
            return;
        }
    };
    if let Err(error) = upstream.write_all(&hello.bytes).await {
        warn!(%peer, host = %target.host, %error, "could not replay the ClientHello upstream");
        return;
    }
    debug!(%peer, host = %target.host, "transparent TLS connection spliced");
    let outcome = relay(client, upstream, grace).await;
    debug!(
        %peer,
        host = %target.host,
        sent = outcome.sent,
        received = outcome.received,
        "transparent TLS connection closed: {}",
        outcome.end
    );
}

/// What was read from the client before the upstream was chosen.
#[derive(Debug)]
struct ClientHello {
    /// Every byte read so far, to be replayed to the upstream.
    bytes: Vec<u8>,
    /// The server name indicated by the client, if any.
    server_name: Option<String>,
}

#[derive(Debug, thiserror::Error)]
enum HelloError {
    #[error("connection closed before the ClientHello was complete")]
    Closed,
    #[error("ClientHello longer than {MAX_HELLO} bytes")]
    TooLong,
    #[error("not a TLS ClientHello: {0}")]
    Tls(#[from] rustls::Error),
    #[error("{0}")]
    Io(#[from] io::Error),
}

/// Reads the ClientHello, without consuming anything: the bytes come back for replaying.
async fn read_client_hello(stream: &mut TcpStream) -> Result<ClientHello, HelloError> {
    let mut acceptor = Acceptor::default();
    let mut bytes = Vec::new();
    // How much of `bytes` the acceptor has been given.
    let mut fed = 0;
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(HelloError::Closed);
        }
        bytes.extend_from_slice(&chunk[..n]);
        if bytes.len() > MAX_HELLO {
            return Err(HelloError::TooLong);
        }
        while fed < bytes.len() {
            let mut unread = &bytes[fed..];
            acceptor.read_tls(&mut unread)?;
            fed = bytes.len() - unread.len();
            match acceptor.accept() {
                Ok(Some(accepted)) => {
                    let server_name = accepted.client_hello().server_name().map(str::to_owned);
                    return Ok(ClientHello { bytes, server_name });
                }
                Ok(None) => {}
                Err((error, _alert)) => return Err(HelloError::Tls(error)),
            }
        }
    }
}

/// Tells the client why in TLS terms, then closes.
async fn refuse(mut client: TcpStream, alert: Alert) {
    // One alert record: content type 21, TLS 1.2 on the wire, two bytes: fatal, description.
    let record = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, alert as u8];
    let _ = client.write_all(&record).await;
    let _ = client.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alerts_are_single_fatal_records() {
        assert_eq!(Alert::AccessDenied as u8, 49);
        assert_eq!(Alert::UnrecognizedName as u8, 112);
    }
}
