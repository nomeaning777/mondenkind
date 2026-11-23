//! How a connection to Warpgate is opened: from the host's network, as any program opens
//! one, or by something the caller hands in, such as a tailnet node that reaches a Warpgate
//! the host's network does not ([`Api::through`](crate::Api::through)).
//!
//! Either way only the connection is opened here. TLS is spoken over it by the client, with
//! the certificates it was made with and for the name in the address, so a Warpgate reached
//! by another road is still known by the same name and the same certificates.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http::Uri;
use hyper_util::client::legacy::connect::{Connected, Connection, HttpConnector};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};

/// What a connection opened by a [`Dial`] can do.
pub trait Stream: AsyncRead + AsyncWrite + Send {}
impl<T: AsyncRead + AsyncWrite + Send> Stream for T {}

/// A connection opened by a [`Dial`].
pub type Dialed = Pin<Box<dyn Stream>>;

/// A connection to Warpgate, on its way.
pub type Dialing<'a> = Pin<Box<dyn Future<Output = io::Result<Dialed>> + Send + 'a>>;

/// Opens connections to Warpgate by another road than the host's network. `host` is the
/// name or the address in the client's address, as written there, and `port` its port, or
/// the scheme's where it names none. The error's words are said in the client's error, on
/// one line.
pub trait Dial: Send + Sync + 'static {
    fn dial<'a>(&'a self, host: &'a str, port: u16) -> Dialing<'a>;
}

/// What the client connects with.
#[derive(Clone)]
pub(crate) enum Connector {
    /// From the host's network, resolving the name with the system's resolver.
    Direct(HttpConnector),
    /// By what the caller handed in.
    Through(Arc<dyn Dial>),
}

impl Connector {
    pub(crate) fn direct() -> Self {
        let mut http = HttpConnector::new();
        // The scheme is the TLS layer's to look at: it is what speaks TLS over `https`.
        http.enforce_http(false);
        Connector::Direct(http)
    }
}

impl tower_service::Service<Uri> for Connector {
    type Response = Wire;
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Future = Pin<Box<dyn Future<Output = Result<Wire, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        match self {
            Connector::Direct(http) => http.poll_ready(cx).map_err(Into::into),
            Connector::Through(_) => Poll::Ready(Ok(())),
        }
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        match self {
            Connector::Direct(http) => {
                let connecting = http.call(uri);
                Box::pin(async move {
                    let stream = connecting.await?.into_inner();
                    Ok(Wire(TokioIo::new(Box::pin(stream))))
                })
            }
            Connector::Through(dial) => {
                let dial = dial.clone();
                Box::pin(async move {
                    let host = uri.host().ok_or("the address names no host")?;
                    // An address in brackets is dialed as the address, without them.
                    let host = host.trim_start_matches('[').trim_end_matches(']');
                    let port = uri
                        .port_u16()
                        .unwrap_or(if uri.scheme_str() == Some("http") {
                            80
                        } else {
                            443
                        });
                    let stream = dial.dial(host, port).await?;
                    Ok(Wire(TokioIo::new(stream)))
                })
            }
        }
    }
}

/// A connection the client speaks over, before TLS.
pub(crate) struct Wire(TokioIo<Dialed>);

impl hyper::rt::Read for Wire {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for Wire {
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

impl Connection for Wire {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}
