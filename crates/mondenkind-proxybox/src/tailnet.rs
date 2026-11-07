//! ProxyBox's nodes on the tailnet: bringing them up, and serving HTTP on them.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::connect_info::Connected;
use axum::serve::IncomingStream;
use mondenkind_tailnet::{ApiError, Listener, Node, NodeConfig, Stream, Tailnet, TailnetError};
use tracing::{info, warn};

/// Brings a node up. When the tailnet does not know it (first time, or forgotten), an auth
/// key is minted through `mint` and the node joins with it.
pub async fn join_or_mint(
    tailnet: &dyn Tailnet,
    config: NodeConfig,
    mint: impl AsyncFnOnce() -> Result<String, ApiError>,
) -> Result<Arc<dyn Node>, JoinError> {
    match tailnet.join(config.clone(), None).await {
        Ok(node) => Ok(node),
        Err(TailnetError::NotAuthorized(_)) => {
            info!(hostname = %config.hostname, "the tailnet does not know the node; minting an auth key");
            let key = mint().await.map_err(JoinError::Mint)?;
            tailnet
                .join(config, Some(key))
                .await
                .map_err(JoinError::Join)
        }
        Err(error) => Err(JoinError::Join(error)),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum JoinError {
    #[error("minting an auth key: {0}")]
    Mint(#[source] ApiError),
    #[error("{0}")]
    Join(#[source] TailnetError),
}

/// The tailnet address a connection to a node comes from, as `ConnectInfo<TailnetPeer>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TailnetPeer(pub SocketAddr);

impl<'a> Connected<IncomingStream<'a, NodeListener>> for TailnetPeer {
    fn connect_info(stream: IncomingStream<'a, NodeListener>) -> Self {
        *stream.remote_addr()
    }
}

/// A node's listener as axum serves it; every connection carries its peer's tailnet address.
pub struct NodeListener {
    hostname: String,
    inner: Box<dyn Listener>,
}

impl NodeListener {
    pub fn new(hostname: impl Into<String>, inner: Box<dyn Listener>) -> Self {
        Self {
            hostname: hostname.into(),
            inner,
        }
    }
}

impl axum::serve::Listener for NodeListener {
    type Io = Stream;
    type Addr = TailnetPeer;

    async fn accept(&mut self) -> (Stream, TailnetPeer) {
        loop {
            match self.inner.accept().await {
                Ok((stream, peer)) => return (stream, TailnetPeer(peer)),
                Err(TailnetError::Closed) => {
                    warn!(hostname = %self.hostname, port = self.inner.port(), "the node's listener closed");
                    std::future::pending::<()>().await;
                }
                Err(error) => {
                    warn!(hostname = %self.hostname, port = self.inner.port(), %error, "accepting on the node failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<TailnetPeer> {
        Ok(TailnetPeer(SocketAddr::from((
            [0, 0, 0, 0],
            self.inner.port(),
        ))))
    }
}

#[cfg(test)]
mod tests {
    use std::future::IntoFuture;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::extract::ConnectInfo;
    use axum::routing::get;
    use mondenkind_tailnet::fake::FakeTailnet;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn config(hostname: &str) -> NodeConfig {
        NodeConfig {
            hostname: hostname.to_owned(),
            tags: vec!["tag:mondenkind".to_owned()],
            ephemeral: false,
            key_file: "/nonexistent".into(),
            control_url: None,
        }
    }

    #[tokio::test]
    async fn a_key_is_minted_only_when_the_tailnet_asks_for_one() {
        let tailnet = FakeTailnet::new();
        let minted = AtomicUsize::new(0);
        let mint = async || {
            minted.fetch_add(1, Ordering::SeqCst);
            Ok("tskey-minted".to_owned())
        };
        join_or_mint(&tailnet, config("mondenkind"), mint)
            .await
            .unwrap();
        assert_eq!(minted.load(Ordering::SeqCst), 0);

        tailnet.require_keys(&["tskey-minted"]);
        join_or_mint(&tailnet, config("mondenkind"), mint)
            .await
            .unwrap();
        assert_eq!(minted.load(Ordering::SeqCst), 1);
        assert_eq!(tailnet.joined().len(), 2);

        tailnet.require_keys(&["tskey-other"]);
        let Err(error) = join_or_mint(&tailnet, config("mondenkind"), mint).await else {
            panic!("joined with a refused key");
        };
        assert!(
            matches!(error, JoinError::Join(TailnetError::NotAuthorized(_))),
            "{error}"
        );
    }

    #[tokio::test]
    async fn axum_serves_on_a_node_and_sees_the_peer_address() {
        let tailnet = FakeTailnet::new();
        let node = tailnet.join(config("mondenkind"), None).await.unwrap();
        let listener = NodeListener::new("mondenkind", node.listen(80).await.unwrap());
        let router =
            Router::new().route(
                "/",
                get(|ConnectInfo(peer): ConnectInfo<TailnetPeer>| async move {
                    peer.0.ip().to_string()
                }),
            );
        tokio::spawn(
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<TailnetPeer>(),
            )
            .into_future(),
        );

        let address = tailnet.local_address("mondenkind", 80).unwrap();
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: mondenkind\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.ends_with("127.0.0.1"), "{response}");
    }
}
