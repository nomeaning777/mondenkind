//! `mondenkind relay`: raw TCP out of an environment that cannot route through ProxyBox.
//!
//! Names granted over raw TCP resolve to addresses of ProxyBox's own, which the environment's
//! netfilter rules redirect to this relay, as they do connections to any address on the
//! internet. Each connection's original destination is read from the socket and asked of
//! ProxyBox's forward proxy with `CONNECT address:port`; ProxyBox knows the name the address
//! stands for, or takes it as the address it is, and applies the policy. Allowed, the bytes flow both ways;
//! refused, the connection is closed, and the reason is logged here, since raw TCP has no way
//! to carry it to the client.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use clap::Args;
use http::Uri;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info};

use crate::DEFAULT_PROXY_PORT;

/// Port the relay listens on by default; the redirect rules name it.
pub const DEFAULT_LISTEN: &str = "0.0.0.0:3940";
/// Longest response head accepted from the proxy.
const MAX_HEAD: usize = 8 * 1024;

#[derive(Debug, Args)]
pub struct RelayArgs {
    /// Address to accept redirected connections on. Every address, so that containers
    /// inside the environment are served too.
    #[arg(long, value_name = "ADDRESS", default_value = DEFAULT_LISTEN)]
    listen: SocketAddr,
    /// ProxyBox's forward proxy, as host:port. The API's host on port 3128 otherwise.
    #[arg(long, value_name = "HOST:PORT")]
    proxy: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    #[error("cannot listen on {address}: {source}")]
    Bind {
        address: SocketAddr,
        #[source]
        source: io::Error,
    },
    #[error("cannot tell where the proxy is: the API's address {0} has no host; pass --proxy")]
    NoHost(Uri),
    #[error("{0}")]
    Accept(#[source] io::Error),
}

/// Why one connection could not be relayed.
#[derive(Debug, thiserror::Error)]
enum ConnectError {
    #[error("cannot reach the proxy: {0}")]
    Proxy(#[source] io::Error),
    #[error("the proxy's answer is not HTTP: {0}")]
    Malformed(String),
    #[error("refused by the proxy: {status} {reason}")]
    Refused { status: u16, reason: String },
    #[error("{0}")]
    Io(#[from] io::Error),
}

/// Runs the relay until the process ends.
pub async fn run(args: RelayArgs, api: &Uri) -> Result<(), RelayError> {
    let proxy: Arc<str> = match args.proxy {
        Some(proxy) => proxy.into(),
        None => {
            let host = api.host().ok_or_else(|| RelayError::NoHost(api.clone()))?;
            format!("{host}:{DEFAULT_PROXY_PORT}").into()
        }
    };
    let listener = TcpListener::bind(args.listen)
        .await
        .map_err(|source| RelayError::Bind {
            address: args.listen,
            source,
        })?;
    info!(listen = %args.listen, %proxy, "relaying redirected connections through ProxyBox");
    loop {
        let (client, peer) = listener.accept().await.map_err(RelayError::Accept)?;
        let proxy = proxy.clone();
        tokio::spawn(async move {
            if let Err(error) = serve(client, peer, &proxy).await {
                info!(%peer, "{error}");
            }
        });
    }
}

async fn serve(mut client: TcpStream, peer: SocketAddr, proxy: &str) -> Result<(), ConnectError> {
    let destination = original_destination(&client)?;
    if destination == client.local_addr()? {
        debug!(%peer, %destination, "not redirected; closing");
        return Ok(());
    }
    let (mut upstream, early) = connect_through(proxy, destination)
        .await
        .inspect_err(|_| debug!(%peer, %destination, "closing"))?;
    debug!(%peer, %destination, "relaying");
    if !early.is_empty() {
        client.write_all(&early).await?;
    }
    let (sent, received) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    debug!(%peer, %destination, sent, received, "closed");
    Ok(())
}

/// Opens a tunnel to `destination` through the proxy at `proxy`. Besides the tunnel, any
/// bytes the proxy sent after its response head, which belong to the tunnel.
async fn connect_through(
    proxy: &str,
    destination: SocketAddr,
) -> Result<(TcpStream, Vec<u8>), ConnectError> {
    let mut upstream = TcpStream::connect(proxy)
        .await
        .map_err(ConnectError::Proxy)?;
    upstream
        .write_all(
            format!("CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n\r\n").as_bytes(),
        )
        .await?;
    let mut head = Vec::new();
    let mut chunk = [0u8; 1024];
    let end = loop {
        if let Some(end) = find_head_end(&head) {
            break end;
        }
        if head.len() > MAX_HEAD {
            return Err(ConnectError::Malformed("response head too long".to_owned()));
        }
        let n = upstream.read(&mut chunk).await?;
        if n == 0 {
            return Err(ConnectError::Malformed(
                "connection closed before a response".to_owned(),
            ));
        }
        head.extend_from_slice(&chunk[..n]);
    };
    let rest = head.split_off(end);
    let text = String::from_utf8_lossy(&head);
    let (status, reason) = parse_status(&text)?;
    if status != 200 {
        // What the proxy said why, as far as it has arrived.
        let mut body = rest;
        if body.len() < MAX_HEAD
            && let Ok(Ok(n)) = tokio::time::timeout(
                std::time::Duration::from_millis(200),
                upstream.read(&mut chunk),
            )
            .await
        {
            body.extend_from_slice(&chunk[..n]);
        }
        let body = String::from_utf8_lossy(&body);
        let body = body.trim();
        return Err(ConnectError::Refused {
            status,
            reason: if body.is_empty() {
                reason
            } else {
                format!("{reason}: {body}")
            },
        });
    }
    Ok((upstream, rest))
}

/// Where the response head ends, just past the blank line.
fn find_head_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| at + 4)
}

/// The status code and reason phrase of a response head.
fn parse_status(head: &str) -> Result<(u16, String), ConnectError> {
    let line = head.lines().next().unwrap_or_default();
    let mut parts = line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(ConnectError::Malformed(line.to_owned()));
    }
    let status = parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| ConnectError::Malformed(line.to_owned()))?;
    Ok((status, parts.next().unwrap_or_default().trim().to_owned()))
}

/// The address and port the client connected to before netfilter redirected it here.
#[cfg(target_os = "linux")]
fn original_destination(stream: &TcpStream) -> io::Result<SocketAddr> {
    use std::os::fd::AsRawFd;

    let mut address: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SAFETY: the buffer is a sockaddr_in of the length passed, which the kernel fills in.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_IP,
            libc::SO_ORIGINAL_DST,
            (&raw mut address).cast(),
            &raw mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if address.sin_family != libc::AF_INET as libc::sa_family_t {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "original destination is not IPv4",
        ));
    }
    Ok(SocketAddr::from((
        std::net::Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)),
        u16::from_be(address.sin_port),
    )))
}

#[cfg(not(target_os = "linux"))]
fn original_destination(_stream: &TcpStream) -> io::Result<SocketAddr> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the relay serves redirected connections on Linux only",
    ))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    /// A proxy that records the request head it gets and answers `response`, then echoes
    /// everything uppercased.
    async fn fake_proxy(
        response: &'static str,
    ) -> (SocketAddr, tokio::sync::oneshot::Receiver<String>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut chunk = [0u8; 1024];
            while find_head_end(&head).is_none() {
                let n = stream.read(&mut chunk).await.unwrap();
                head.extend_from_slice(&chunk[..n]);
            }
            tx.send(String::from_utf8(head).unwrap()).unwrap();
            stream.write_all(response.as_bytes()).await.unwrap();
            while let Ok(n) = stream.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                let upper = chunk[..n].to_ascii_uppercase();
                if stream.write_all(&upper).await.is_err() {
                    break;
                }
            }
        });
        (address, rx)
    }

    #[tokio::test]
    async fn a_tunnel_is_asked_for_the_original_destination() {
        let (proxy, head) = fake_proxy("HTTP/1.1 200 Connection established\r\n\r\n").await;
        let destination: SocketAddr = "198.18.0.5:5432".parse().unwrap();
        let (mut upstream, early) = connect_through(&proxy.to_string(), destination)
            .await
            .unwrap();
        assert!(early.is_empty());
        let head = head.await.unwrap();
        assert!(
            head.starts_with("CONNECT 198.18.0.5:5432 HTTP/1.1\r\nHost: 198.18.0.5:5432\r\n"),
            "{head}"
        );
        upstream.write_all(b"select").await.unwrap();
        let mut buf = [0u8; 6];
        upstream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"SELECT");
    }

    #[tokio::test]
    async fn a_refusal_carries_the_proxys_reason() {
        let (proxy, _head) = fake_proxy(
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 22\r\n\r\nport 22 is not granted",
        )
        .await;
        let destination: SocketAddr = "198.18.0.5:22".parse().unwrap();
        let error = connect_through(&proxy.to_string(), destination)
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "refused by the proxy: 403 Forbidden: port 22 is not granted"
        );
    }

    #[test]
    fn status_lines_are_parsed() {
        assert_eq!(
            parse_status("HTTP/1.1 200 Connection established\r\n").unwrap(),
            (200, "Connection established".to_owned())
        );
        assert_eq!(
            parse_status("HTTP/1.0 403\r\n").unwrap(),
            (403, String::new())
        );
        assert!(parse_status("SSH-2.0-OpenSSH\r\n").is_err());
        assert!(parse_status("HTTP/1.1 abc\r\n").is_err());
        assert_eq!(find_head_end(b"HTTP/1.1 200 OK\r\n\r\nrest"), Some(19));
        assert_eq!(find_head_end(b"HTTP/1.1 200 OK\r\n"), None);
    }
}
