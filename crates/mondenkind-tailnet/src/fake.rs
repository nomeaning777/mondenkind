//! A tailnet that lives on the loopback interface, for tests of everything above the
//! network: nodes listen on local ports, peers and services are what the test registers.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use tokio::net::{TcpListener, TcpStream};

use crate::{
    ApiError, AuthKeys, Listener, Node, NodeConfig, Peer, Stream, Tailnet, TailnetError, Target,
};

/// Joins nodes to a tailnet of its own making.
#[derive(Default)]
pub struct FakeTailnet {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Default)]
struct Inner {
    /// Devices by name, as [`Node::peer`] finds them and [`Node::connect`] reaches them.
    peers: Vec<Peer>,
    /// Where connecting to (device name, port) lands.
    services: HashMap<(String, u16), SocketAddr>,
    /// What the nodes report as the tailnet's split DNS suffixes.
    dns_suffixes: Vec<String>,
    /// Auth keys the tailnet accepts; empty accepts any key, or none at all.
    accepted_keys: Vec<String>,
    /// The descriptions of the keys minted so far.
    minted: Vec<String>,
    joined: Vec<NodeConfig>,
    left: Vec<NodeConfig>,
    /// The connections the nodes were asked to open: (node, name or address, port).
    dialed: Vec<(String, String, u16)>,
    /// Where each node's (hostname, port) listener is on the loopback interface.
    listeners: HashMap<(String, u16), SocketAddr>,
    next_host: u8,
}

impl FakeTailnet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a device the nodes can see and reach by name; nobody's in particular.
    pub fn add_peer(&self, hostname: &str, tags: &[&str]) -> Peer {
        self.add_device(hostname, tags, None)
    }

    /// Adds a person's device.
    pub fn add_person(&self, hostname: &str, login: &str) -> Peer {
        self.add_device(hostname, &[], Some(login))
    }

    fn add_device(&self, hostname: &str, tags: &[&str], login: Option<&str>) -> Peer {
        self.add_device_at(hostname, tags, login, None)
    }

    /// Adds a device at an address of the test's choosing (the address its connections
    /// come from, say), tagged or a person's; `None` picks one. Both families are answered
    /// to: an IPv4 address given here also decides the device's IPv6 address, and the other
    /// way round.
    pub fn add_device_at(
        &self,
        hostname: &str,
        tags: &[&str],
        login: Option<&str>,
        address: Option<IpAddr>,
    ) -> Peer {
        let mut inner = self.inner.lock().unwrap();
        inner.next_host += 1;
        let host = inner.next_host;
        let (ipv4, ipv6) = match address {
            Some(IpAddr::V4(ipv4)) => (ipv4, Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 0, host.into())),
            Some(IpAddr::V6(ipv6)) => (Ipv4Addr::new(100, 64, 1, host), ipv6),
            None => (
                Ipv4Addr::new(100, 64, 1, host),
                Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 0, host.into()),
            ),
        };
        let peer = Peer {
            hostname: hostname.to_owned(),
            fqdn: Some(format!("{hostname}.fake.ts.net")),
            tags: tags.iter().map(|t| t.to_string()).collect(),
            ipv4,
            ipv6,
            login: login.map(str::to_owned),
        };
        inner.peers.push(peer.clone());
        peer
    }

    /// Makes `(device, port)` reachable at a loopback address.
    pub fn add_service(&self, hostname: &str, port: u16, at: SocketAddr) {
        self.inner
            .lock()
            .unwrap()
            .services
            .insert((hostname.to_owned(), port), at);
    }

    /// What the nodes report as the tailnet's split DNS suffixes.
    pub fn set_dns_suffixes(&self, suffixes: &[&str]) {
        self.inner.lock().unwrap().dns_suffixes = suffixes.iter().map(|s| s.to_string()).collect();
    }

    /// Requires one of `keys` to join; without this, any key or none is accepted.
    pub fn require_keys(&self, keys: &[&str]) {
        self.inner.lock().unwrap().accepted_keys = keys.iter().map(|k| k.to_string()).collect();
    }

    /// The configurations of the nodes that joined, in order.
    pub fn joined(&self) -> Vec<NodeConfig> {
        self.inner.lock().unwrap().joined.clone()
    }

    /// The configurations of the nodes that left, in order.
    /// The descriptions of the auth keys minted so far, in order.
    pub fn minted(&self) -> Vec<String> {
        self.inner.lock().unwrap().minted.clone()
    }

    pub fn left(&self) -> Vec<NodeConfig> {
        self.inner.lock().unwrap().left.clone()
    }

    /// The connections the nodes were asked to open, in order, whether they were or not:
    /// (the node's hostname, the name or address asked for, the port).
    pub fn dialed(&self) -> Vec<(String, String, u16)> {
        self.inner.lock().unwrap().dialed.clone()
    }

    /// Where a test connects to reach `port` on the node named `hostname`.
    pub fn local_address(&self, hostname: &str, port: u16) -> Option<SocketAddr> {
        self.inner
            .lock()
            .unwrap()
            .listeners
            .get(&(hostname.to_owned(), port))
            .copied()
    }
}

#[async_trait::async_trait]
impl Tailnet for FakeTailnet {
    async fn join(
        &self,
        config: NodeConfig,
        auth_key: Option<String>,
    ) -> Result<Arc<dyn Node>, TailnetError> {
        let mut inner = self.inner.lock().unwrap();
        if !inner.accepted_keys.is_empty()
            && !auth_key
                .as_deref()
                .is_some_and(|key| inner.accepted_keys.iter().any(|k| k == key))
        {
            return Err(TailnetError::NotAuthorized(
                "https://login.fake.ts.net/a/0".to_owned(),
            ));
        }
        inner.next_host += 1;
        let host = inner.next_host;
        inner.joined.push(config.clone());
        Ok(Arc::new(FakeNode {
            hostname: config.hostname,
            ipv4: Ipv4Addr::new(100, 64, 0, host),
            ipv6: Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 1, host.into()),
            tailnet: self.inner.clone(),
            ports: Mutex::new(HashMap::new()),
        }))
    }

    /// Records the leave.
    async fn leave(&self, config: &NodeConfig) -> Result<(), TailnetError> {
        self.inner.lock().unwrap().left.push(config.clone());
        Ok(())
    }
}

/// The fake mints keys it accepts: the first required one, or any key when none is.
#[async_trait::async_trait]
impl AuthKeys for FakeTailnet {
    async fn create_auth_key(
        &self,
        _tags: &[String],
        _ephemeral: bool,
        description: &str,
    ) -> Result<String, ApiError> {
        let mut inner = self.inner.lock().unwrap();
        inner.minted.push(description.to_owned());
        Ok(inner
            .accepted_keys
            .first()
            .cloned()
            .unwrap_or_else(|| "tskey-fake".to_owned()))
    }
}

/// A node of the fake tailnet; its listeners are loopback listeners.
pub struct FakeNode {
    hostname: String,
    ipv4: Ipv4Addr,
    ipv6: Ipv6Addr,
    tailnet: Arc<Mutex<Inner>>,
    /// Tailnet port to the loopback address a listener took.
    ports: Mutex<HashMap<u16, SocketAddr>>,
}

impl FakeNode {
    /// Where a test connects to reach the node's `port`.
    pub fn local_address(&self, port: u16) -> Option<SocketAddr> {
        self.ports.lock().unwrap().get(&port).copied()
    }
}

#[async_trait::async_trait]
impl Node for FakeNode {
    fn hostname(&self) -> &str {
        &self.hostname
    }

    async fn addresses(&self) -> Result<(Ipv4Addr, Ipv6Addr), TailnetError> {
        Ok((self.ipv4, self.ipv6))
    }

    async fn listen(&self, port: u16) -> Result<Box<dyn Listener>, TailnetError> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| TailnetError::Backend(e.to_string()))?;
        let address = listener
            .local_addr()
            .map_err(|e| TailnetError::Backend(e.to_string()))?;
        self.ports.lock().unwrap().insert(port, address);
        self.tailnet
            .lock()
            .unwrap()
            .listeners
            .insert((self.hostname.clone(), port), address);
        Ok(Box::new(FakeListener { port, listener }))
    }

    async fn connect(&self, target: &Target, port: u16) -> Result<Stream, TailnetError> {
        let asked = match target {
            Target::Name(name) => name.clone(),
            Target::Address(address) => address.to_string(),
        };
        self.tailnet
            .lock()
            .unwrap()
            .dialed
            .push((self.hostname.clone(), asked, port));
        let name = match target {
            Target::Name(name) => name.clone(),
            Target::Address(address) => {
                let tailnet = self.tailnet.lock().unwrap();
                tailnet
                    .peers
                    .iter()
                    .find(|p| IpAddr::from(p.ipv4) == *address || IpAddr::from(p.ipv6) == *address)
                    .map(|p| p.hostname.clone())
                    .ok_or_else(|| TailnetError::UnknownPeer(address.to_string()))?
            }
        };
        let at = self
            .tailnet
            .lock()
            .unwrap()
            .services
            .get(&(name.clone(), port))
            .copied()
            .ok_or_else(|| TailnetError::Backend(format!("{name}:{port} refused")))?;
        let stream = TcpStream::connect(at)
            .await
            .map_err(|e| TailnetError::Backend(e.to_string()))?;
        Ok(Box::pin(stream))
    }

    async fn peer(&self, address: IpAddr) -> Result<Option<Peer>, TailnetError> {
        Ok(self
            .tailnet
            .lock()
            .unwrap()
            .peers
            .iter()
            .find(|p| IpAddr::from(p.ipv4) == address || IpAddr::from(p.ipv6) == address)
            .cloned())
    }

    async fn dns_suffixes(&self) -> Result<Vec<String>, TailnetError> {
        Ok(self.tailnet.lock().unwrap().dns_suffixes.clone())
    }

    async fn shutdown(&self) {}
}

struct FakeListener {
    port: u16,
    listener: TcpListener,
}

#[async_trait::async_trait]
impl Listener for FakeListener {
    fn port(&self) -> u16 {
        self.port
    }

    async fn accept(&self) -> Result<(Stream, SocketAddr), TailnetError> {
        let (stream, from) = self
            .listener
            .accept()
            .await
            .map_err(|e| TailnetError::Backend(e.to_string()))?;
        Ok((Box::pin(stream), from))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn config(hostname: &str) -> NodeConfig {
        NodeConfig {
            hostname: hostname.to_owned(),
            tags: vec!["tag:mondenkind-env".to_owned()],
            ephemeral: true,
            control_url: None,
            udp_port: None,
            static_endpoints: Vec::new(),
        }
    }

    #[tokio::test]
    async fn nodes_listen_connect_and_see_peers() {
        let tailnet = FakeTailnet::new();
        let laptop = tailnet.add_peer("laptop", &[]);
        let node = tailnet.join(config("env-dev"), None).await.unwrap();
        assert_eq!(node.hostname(), "env-dev");
        let (v4, _) = node.addresses().await.unwrap();
        assert_eq!(v4.octets()[..3], [100, 64, 0]);

        // Listening on a tailnet port gives a loopback address a test can reach.
        let listener = node.listen(22).await.unwrap();
        assert_eq!(listener.port(), 22);
        let fake: &FakeNode = unsafe_downcast(&*node);
        let at = fake.local_address(22).unwrap();
        let mut client = TcpStream::connect(at).await.unwrap();
        client.write_all(b"hi").await.unwrap();
        let (mut accepted, from) = listener.accept().await.unwrap();
        assert_eq!(from.ip(), IpAddr::from(Ipv4Addr::LOCALHOST));
        let mut buf = [0; 2];
        accepted.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi");

        // Connecting to a registered service lands where the test said.
        let service = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        tailnet.add_service("db", 5432, service.local_addr().unwrap());
        tailnet.add_peer("db", &["tag:db"]);
        let mut stream = node
            .connect(&Target::Name("db".to_owned()), 5432)
            .await
            .unwrap();
        stream.write_all(b"yo").await.unwrap();
        let (mut server_side, _) = service.accept().await.unwrap();
        let mut buf = [0; 2];
        server_side.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"yo");
        assert!(matches!(
            node.connect(&Target::Name("nope".to_owned()), 1).await,
            Err(TailnetError::Backend(_))
        ));
        // Both attempts are noted with the node that made them, the failed one too.
        assert_eq!(
            tailnet.dialed(),
            [
                ("env-dev".to_owned(), "db".to_owned(), 5432),
                ("env-dev".to_owned(), "nope".to_owned(), 1),
            ]
        );

        assert_eq!(
            node.peer(laptop.ipv4.into()).await.unwrap(),
            Some(laptop.clone())
        );
        assert_eq!(node.peer([100, 64, 9, 9].into()).await.unwrap(), None);
        let alice = tailnet.add_person("phone", "alice@example.com");
        assert_eq!(
            node.peer(alice.ipv4.into())
                .await
                .unwrap()
                .unwrap()
                .login
                .as_deref(),
            Some("alice@example.com")
        );
        assert_eq!(node.dns_suffixes().await.unwrap(), Vec::<String>::new());
        tailnet.set_dns_suffixes(&["internal"]);
        assert_eq!(node.dns_suffixes().await.unwrap(), ["internal"]);
        assert_eq!(tailnet.joined()[0].hostname, "env-dev");
    }

    #[tokio::test]
    async fn leaving_is_recorded() {
        let tailnet = FakeTailnet::new();
        let config = config("env-dev");
        let node = tailnet.join(config.clone(), None).await.unwrap();
        node.shutdown().await;
        tailnet.leave(&config).await.unwrap();
        assert_eq!(tailnet.left(), vec![config.clone()]);
        // Leaving again is nothing to do.
        tailnet.leave(&config).await.unwrap();
        assert_eq!(tailnet.left().len(), 2);
    }

    #[tokio::test]
    async fn joining_needs_an_accepted_key_when_keys_are_required() {
        let tailnet = FakeTailnet::new();
        tailnet.require_keys(&["tskey-ok"]);
        assert!(matches!(
            tailnet.join(config("env-a"), None).await,
            Err(TailnetError::NotAuthorized(_))
        ));
        assert!(matches!(
            tailnet
                .join(config("env-a"), Some("tskey-bad".into()))
                .await,
            Err(TailnetError::NotAuthorized(_))
        ));
        assert!(
            tailnet
                .join(config("env-a"), Some("tskey-ok".into()))
                .await
                .is_ok()
        );
    }

    /// The fake node behind a `dyn Node` handed out by the fake tailnet.
    fn unsafe_downcast(node: &dyn Node) -> &FakeNode {
        // SAFETY: FakeTailnet::join only ever returns FakeNode.
        unsafe { &*(node as *const dyn Node as *const FakeNode) }
    }
}
