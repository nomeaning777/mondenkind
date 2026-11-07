//! ProxyBox's nodes on the tailnet: bringing them up, keeping the environments' nodes in
//! line with the definitions, and serving HTTP on them.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::connect_info::Connected;
use axum::serve::IncomingStream;
use mondenkind_core::EnvironmentId;
use mondenkind_store::Definitions;
use mondenkind_tailnet::{
    ApiError, AuthKeys, Listener, Node, NodeConfig, Stream, Tailnet, TailnetError,
};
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

/// The environments' nodes: one per environment whose definition asks for one, kept in line
/// with the definitions whenever they change. Every node is ephemeral and tagged alike.
pub struct Nodes {
    tailnet: Arc<dyn Tailnet>,
    keys: Arc<dyn AuthKeys>,
    key_dir: PathBuf,
    tag: String,
    /// ProxyBox's own hostname, which no environment may take.
    reserved: String,
    nodes: Mutex<BTreeMap<EnvironmentId, Managed>>,
    /// Syncs run one at a time, so that two quick changes of the definitions cannot race.
    syncing: tokio::sync::Mutex<()>,
}

struct Managed {
    config: NodeConfig,
    node: Arc<dyn Node>,
    addresses: Vec<IpAddr>,
}

/// What an environment's node is called and where it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeStatus {
    pub hostname: String,
    pub addresses: Vec<IpAddr>,
}

impl Nodes {
    pub fn new(
        tailnet: Arc<dyn Tailnet>,
        keys: Arc<dyn AuthKeys>,
        key_dir: PathBuf,
        tag: String,
        reserved: String,
    ) -> Self {
        Self {
            tailnet,
            keys,
            key_dir,
            tag,
            reserved,
            nodes: Mutex::new(BTreeMap::new()),
            syncing: tokio::sync::Mutex::new(()),
        }
    }

    /// The hostnames the definitions ask for, by environment.
    pub fn wanted(definitions: &Definitions) -> BTreeMap<EnvironmentId, String> {
        definitions
            .nodes
            .iter()
            .map(|(id, spec)| (id.clone(), spec.hostname.clone()))
            .collect()
    }

    /// Brings the nodes in line with `wanted`. An environment that lost its node, or whose
    /// hostname changed, leaves the tailnet for good; new ones join, concurrently. One
    /// environment's failure is logged and returned, the others go ahead.
    pub async fn sync(
        &self,
        wanted: BTreeMap<EnvironmentId, String>,
    ) -> Vec<(EnvironmentId, NodeError)> {
        let _one_at_a_time = self.syncing.lock().await;

        let stale: Vec<(EnvironmentId, Managed)> = {
            let mut nodes = self.nodes.lock().unwrap();
            let ids = nodes
                .iter()
                .filter(|(id, managed)| wanted.get(*id) != Some(&managed.config.hostname))
                .map(|(id, _)| id.clone())
                .collect::<Vec<_>>();
            ids.into_iter()
                .map(|id| {
                    let managed = nodes.remove(&id).expect("listed just now");
                    (id, managed)
                })
                .collect()
        };
        for (environment, managed) in stale {
            managed.node.shutdown().await;
            match self.tailnet.leave(&managed.config).await {
                Ok(()) => info!(
                    %environment, hostname = %managed.config.hostname,
                    "environment node left the tailnet"
                ),
                Err(error) => warn!(
                    %environment, hostname = %managed.config.hostname, %error,
                    "environment node could not leave the tailnet"
                ),
            }
        }

        let missing: Vec<(EnvironmentId, String)> = {
            let nodes = self.nodes.lock().unwrap();
            wanted
                .into_iter()
                .filter(|(id, _)| !nodes.contains_key(id))
                .collect()
        };
        let mut failed = Vec::new();
        let mut joins = tokio::task::JoinSet::new();
        for (environment, hostname) in missing {
            if hostname == self.reserved {
                warn!(%environment, %hostname, "environment node not started: the hostname is ProxyBox's own");
                failed.push((environment, NodeError::Reserved(hostname)));
                continue;
            }
            let config = NodeConfig {
                key_file: self.key_dir.join(format!("{hostname}.json")),
                hostname,
                tags: vec![self.tag.clone()],
                ephemeral: true,
                control_url: None,
            };
            let tailnet = self.tailnet.clone();
            let keys = self.keys.clone();
            let tag = self.tag.clone();
            joins.spawn(async move {
                let description = format!("mondenkind environment {environment}");
                let mint = async || {
                    keys.create_auth_key(std::slice::from_ref(&tag), true, &description)
                        .await
                };
                let result = join_or_mint(tailnet.as_ref(), config.clone(), mint).await;
                (environment, config, result)
            });
        }
        while let Some(joined) = joins.join_next().await {
            let (environment, config, result) = joined.expect("joining a node panicked");
            match result {
                Ok(node) => {
                    let addresses = match node.addresses().await {
                        Ok((v4, v6)) => vec![IpAddr::V4(v4), IpAddr::V6(v6)],
                        Err(error) => {
                            warn!(%environment, hostname = %config.hostname, %error, "the node's addresses are unknown");
                            Vec::new()
                        }
                    };
                    info!(
                        %environment, hostname = %config.hostname, ?addresses,
                        "environment node on the tailnet"
                    );
                    self.nodes.lock().unwrap().insert(
                        environment,
                        Managed {
                            config,
                            node,
                            addresses,
                        },
                    );
                }
                Err(error) => {
                    warn!(%environment, hostname = %config.hostname, %error, "environment node failed to join");
                    failed.push((environment, NodeError::Join(error)));
                }
            }
        }
        failed
    }

    /// The environment's node, while it is up.
    pub fn status(&self, environment: &EnvironmentId) -> Option<NodeStatus> {
        self.nodes
            .lock()
            .unwrap()
            .get(environment)
            .map(|managed| NodeStatus {
                hostname: managed.config.hostname.clone(),
                addresses: managed.addresses.clone(),
            })
    }

    pub fn node(&self, environment: &EnvironmentId) -> Option<Arc<dyn Node>> {
        self.nodes
            .lock()
            .unwrap()
            .get(environment)
            .map(|managed| managed.node.clone())
    }

    /// Stops every node. They stay registered and come back as themselves next time.
    pub async fn shutdown(&self) {
        let nodes = std::mem::take(&mut *self.nodes.lock().unwrap());
        for managed in nodes.into_values() {
            managed.node.shutdown().await;
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error("hostname {0:?} is ProxyBox's own node")]
    Reserved(String),
    #[error("{0}")]
    Join(#[source] JoinError),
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
    use std::collections::BTreeSet;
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
    async fn environment_nodes_follow_the_definitions() {
        let tailnet = Arc::new(FakeTailnet::new());
        tailnet.require_keys(&["tskey-env"]);
        let key_dir = std::env::temp_dir().join("mondenkind-nodes-test");
        let nodes = Nodes::new(
            tailnet.clone(),
            tailnet.clone(),
            key_dir.clone(),
            "tag:mondenkind-env".to_owned(),
            "mondenkind".to_owned(),
        );
        let env = |name: &str| EnvironmentId::new(name).unwrap();
        let hostnames = |configs: Vec<NodeConfig>| {
            configs
                .into_iter()
                .map(|config| config.hostname)
                .collect::<BTreeSet<_>>()
        };

        // Two join with minted keys; the one after ProxyBox's own name does not.
        let failed = nodes
            .sync(BTreeMap::from([
                (env("dev"), "dev".to_owned()),
                (env("shared"), "shared".to_owned()),
                (env("clash"), "mondenkind".to_owned()),
            ]))
            .await;
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert!(matches!(failed[0], (ref id, NodeError::Reserved(_)) if *id == env("clash")));
        let joined = tailnet.joined();
        assert_eq!(
            hostnames(joined.clone()),
            BTreeSet::from(["dev".to_owned(), "shared".to_owned()])
        );
        for config in &joined {
            assert!(config.ephemeral);
            assert_eq!(config.tags, ["tag:mondenkind-env"]);
            assert_eq!(
                config.key_file,
                key_dir.join(format!("{}.json", config.hostname))
            );
        }
        let mut minted = tailnet.minted();
        minted.sort();
        assert_eq!(
            minted,
            [
                "mondenkind environment dev",
                "mondenkind environment shared"
            ]
        );
        let status = nodes.status(&env("dev")).unwrap();
        assert_eq!(status.hostname, "dev");
        assert_eq!(status.addresses.len(), 2);
        assert!(nodes.status(&env("clash")).is_none());
        assert!(nodes.node(&env("shared")).is_some());

        // A renamed node and a dropped one leave for good; nothing else joins twice.
        let failed = nodes
            .sync(BTreeMap::from([(env("dev"), "dev-2".to_owned())]))
            .await;
        assert!(failed.is_empty(), "{failed:?}");
        assert_eq!(
            hostnames(tailnet.left()),
            BTreeSet::from(["dev".to_owned(), "shared".to_owned()])
        );
        assert_eq!(nodes.status(&env("dev")).unwrap().hostname, "dev-2");
        assert!(nodes.status(&env("shared")).is_none());
        assert_eq!(tailnet.joined().len(), 3);
        nodes
            .sync(BTreeMap::from([(env("dev"), "dev-2".to_owned())]))
            .await;
        assert_eq!(tailnet.joined().len(), 3);

        nodes.shutdown().await;
        assert!(nodes.status(&env("dev")).is_none());
        assert_eq!(tailnet.left().len(), 2, "shutting down is not leaving");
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
