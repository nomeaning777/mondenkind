//! A tailnet that lives on the loopback interface, for tests of everything above the
//! network: nodes listen on local ports, peers and services are what the test registers.
//!
//! Its exit nodes are names with a state the test sets ([`FakeTailnet::set_exit_node`]),
//! and the internet past them is what the test registers too: the names their resolvers
//! know ([`FakeTailnet::add_public_name`]) and the public addresses that lead to a loopback
//! listener ([`FakeTailnet::add_internet`]).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use tokio::net::{TcpListener, TcpStream};

use crate::{
    ApiError, AuthKeys, ExitNode, ExitNodeState, Listener, Node, NodeConfig, Peer, Stream, Tailnet,
    TailnetError, Target,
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
    /// The keys minted so far: their descriptions and the tags they were asked for.
    minted: Vec<(String, Vec<String>)>,
    joined: Vec<NodeConfig>,
    left: Vec<NodeConfig>,
    /// The connections the nodes were asked to open: (node, name or address, port).
    dialed: Vec<(String, String, u16)>,
    /// Where each node's (hostname, port) listener is on the loopback interface.
    listeners: HashMap<(String, u16), SocketAddr>,
    /// The exit nodes, by name: up, or not and why.
    exit_nodes: HashMap<String, Result<(), String>>,
    /// Names as the exit nodes' resolvers have them.
    public_names: HashMap<String, Vec<IpAddr>>,
    /// Where connecting to a public address through an exit node lands.
    internet: HashMap<SocketAddr, SocketAddr>,
    /// The names the nodes were asked to resolve: (node, name).
    looked_up: Vec<(String, String)>,
    /// Nodes the backend no longer runs, as a daemon that restarted and failed to join them
    /// again: asked about, they are unknown.
    lost: HashSet<String>,
    /// Nodes whose joins never end.
    hung: HashSet<String>,
    /// The nodes asked to join, in order, whether they did or not.
    join_attempts: Vec<String>,
    /// The tags each node registered with, by hostname, until it leaves. A node that comes
    /// back without a key asking for others is refused, as the daemon refuses it, until it
    /// joins with a key.
    registered: HashMap<String, Vec<String>>,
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

    /// Makes `name` an exit node that is up, or not and why. An exit node nobody set is not
    /// on the tailnet.
    pub fn set_exit_node(&self, name: &str, up: Result<(), &str>) {
        self.inner
            .lock()
            .unwrap()
            .exit_nodes
            .insert(name.to_owned(), up.map_err(str::to_owned));
    }

    /// What the exit nodes' resolvers answer for `name`.
    pub fn add_public_name(&self, name: &str, addresses: &[IpAddr]) {
        self.inner
            .lock()
            .unwrap()
            .public_names
            .insert(name.to_owned(), addresses.to_vec());
    }

    /// Makes the public `address` reachable through an exit node, at a loopback address.
    pub fn add_internet(&self, address: SocketAddr, at: SocketAddr) {
        self.inner.lock().unwrap().internet.insert(address, at);
    }

    /// Has every join of the node `hostname` hang, as one the coordination server never
    /// answers for.
    pub fn hang_joins_of(&self, hostname: &str) {
        self.inner.lock().unwrap().hung.insert(hostname.to_owned());
    }

    /// The nodes asked to join so far, in order, whether they did or not.
    pub fn join_attempts(&self) -> Vec<String> {
        self.inner.lock().unwrap().join_attempts.clone()
    }

    /// Has the backend lose the node `hostname`, as a daemon that restarted and could not
    /// join it again: until it joins again, it is unknown.
    pub fn lose(&self, hostname: &str) {
        self.inner.lock().unwrap().lost.insert(hostname.to_owned());
    }

    /// The names the nodes were asked to resolve, in order: (the node's hostname, the name).
    pub fn looked_up(&self) -> Vec<(String, String)> {
        self.inner.lock().unwrap().looked_up.clone()
    }

    /// Requires one of `keys` to join; without this, any key or none is accepted.
    pub fn require_keys(&self, keys: &[&str]) {
        self.inner.lock().unwrap().accepted_keys = keys.iter().map(|k| k.to_string()).collect();
    }

    /// The configurations of the nodes that joined, in order.
    pub fn joined(&self) -> Vec<NodeConfig> {
        self.inner.lock().unwrap().joined.clone()
    }

    /// The descriptions of the auth keys minted so far, in order.
    pub fn minted(&self) -> Vec<String> {
        let inner = self.inner.lock().unwrap();
        inner
            .minted
            .iter()
            .map(|(description, _)| description.clone())
            .collect()
    }

    /// The auth keys minted so far, in order: each one's description, and the tags it was
    /// asked for.
    pub fn minted_keys(&self) -> Vec<(String, Vec<String>)> {
        self.inner.lock().unwrap().minted.clone()
    }

    /// The configurations of the nodes that left, in order.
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
        let hangs = {
            let mut inner = self.inner.lock().unwrap();
            inner.join_attempts.push(config.hostname.clone());
            inner.hung.contains(&config.hostname)
        };
        if hangs {
            std::future::pending::<()>().await;
        }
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
        // As the daemon compares them: in any order, in any case.
        let same = |a: &[String], b: &[String]| {
            let set = |tags: &[String]| {
                tags.iter()
                    .map(|tag| tag.to_ascii_lowercase())
                    .collect::<std::collections::BTreeSet<_>>()
            };
            set(a) == set(b)
        };
        match inner.registered.get(&config.hostname) {
            Some(carried)
                if auth_key.is_none() && config.exact_tags && !same(carried, &config.tags) =>
            {
                inner.registered.remove(&config.hostname);
                return Err(TailnetError::NotAuthorized(String::new()));
            }
            Some(_) if auth_key.is_none() => {}
            _ => {
                inner
                    .registered
                    .insert(config.hostname.clone(), config.tags.clone());
            }
        }
        inner.next_host += 1;
        let host = inner.next_host;
        inner.lost.remove(&config.hostname);
        inner.joined.push(config.clone());
        Ok(Arc::new(FakeNode {
            hostname: config.hostname,
            ipv4: Ipv4Addr::new(100, 64, 0, host),
            ipv6: Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 1, host.into()),
            exit_node: config.exit_node,
            tailnet: self.inner.clone(),
            ports: Mutex::new(HashMap::new()),
        }))
    }

    /// Records the leave; the node is registered no more.
    async fn leave(&self, config: &NodeConfig) -> Result<(), TailnetError> {
        let mut inner = self.inner.lock().unwrap();
        inner.registered.remove(&config.hostname);
        inner.left.push(config.clone());
        Ok(())
    }
}

/// The fake mints keys it accepts: the first required one, or any key when none is.
#[async_trait::async_trait]
impl AuthKeys for FakeTailnet {
    async fn create_auth_key(
        &self,
        tags: &[String],
        _ephemeral: bool,
        description: &str,
    ) -> Result<String, ApiError> {
        let mut inner = self.inner.lock().unwrap();
        inner.minted.push((description.to_owned(), tags.to_vec()));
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
    /// An egress node's exit node.
    exit_node: Option<ExitNode>,
    tailnet: Arc<Mutex<Inner>>,
    /// Tailnet port to the loopback address a listener took.
    ports: Mutex<HashMap<u16, SocketAddr>>,
}

impl FakeNode {
    /// Where a test connects to reach the node's `port`.
    pub fn local_address(&self, port: u16) -> Option<SocketAddr> {
        self.ports.lock().unwrap().get(&port).copied()
    }

    /// For an egress node, whether its exit node is up, and why not.
    fn exit_state(&self) -> Option<Result<(), String>> {
        let exit = self.exit_node.as_ref()?;
        Some(
            self.tailnet
                .lock()
                .unwrap()
                .exit_nodes
                .get(&exit.name)
                .cloned()
                .unwrap_or_else(|| Err(format!("no device named {} on the tailnet", exit.name))),
        )
    }

    /// An egress node's connection: to a public address, through the exit node.
    async fn connect_out(&self, target: &Target, port: u16) -> Result<Stream, TailnetError> {
        let Target::Address(address) = target else {
            return Err(TailnetError::Backend(
                "an egress node dials addresses, not names".to_owned(),
            ));
        };
        if let Some(Err(reason)) = self.exit_state() {
            return Err(TailnetError::ExitNodeNotUp(reason));
        }
        let at = self
            .tailnet
            .lock()
            .unwrap()
            .internet
            .get(&SocketAddr::new(*address, port))
            .copied()
            .ok_or_else(|| TailnetError::Backend(format!("{address}:{port} refused")))?;
        let stream = TcpStream::connect(at)
            .await
            .map_err(|e| TailnetError::Backend(e.to_string()))?;
        Ok(Box::pin(stream))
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
        if self.exit_node.is_some() {
            return self.connect_out(target, port).await;
        }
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

    /// An egress node asks the exit node's resolver, while it is up; any other node knows the
    /// devices of the tailnet by name.
    async fn resolve(&self, name: &str) -> Result<Vec<IpAddr>, TailnetError> {
        let mut tailnet = self.tailnet.lock().unwrap();
        tailnet
            .looked_up
            .push((self.hostname.clone(), name.to_owned()));
        match self.exit_node.as_ref() {
            Some(exit) => {
                if let Err(reason) = tailnet
                    .exit_nodes
                    .get(&exit.name)
                    .cloned()
                    .unwrap_or_else(|| Err(format!("no device named {} on the tailnet", exit.name)))
                {
                    return Err(TailnetError::ExitNodeNotUp(reason));
                }
                Ok(tailnet.public_names.get(name).cloned().unwrap_or_default())
            }
            None => Ok(tailnet
                .peers
                .iter()
                .filter(|p| p.hostname == name || p.fqdn.as_deref() == Some(name))
                .flat_map(|p| [IpAddr::from(p.ipv4), IpAddr::from(p.ipv6)])
                .collect()),
        }
    }

    async fn exit_node(&self) -> Result<Option<ExitNodeState>, TailnetError> {
        if self.tailnet.lock().unwrap().lost.contains(&self.hostname) {
            return Err(TailnetError::UnknownPeer(format!(
                "no node named {}",
                self.hostname
            )));
        }
        let (Some(exit), Some(state)) = (self.exit_node.as_ref(), self.exit_state()) else {
            return Ok(None);
        };
        Ok(Some(match state {
            Ok(()) => ExitNodeState {
                up: true,
                reason: None,
                device: Some(format!("{}.fake.ts.net", exit.name)),
            },
            Err(reason) => ExitNodeState {
                up: false,
                reason: Some(reason),
                device: None,
            },
        }))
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
            exit_node: None,
            exact_tags: false,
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
    async fn a_node_that_comes_back_asking_for_other_tags_needs_a_key() {
        let tailnet = FakeTailnet::new();
        let tagged = |tags: &[&str]| NodeConfig {
            tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
            exact_tags: true,
            ..config("env-dev")
        };
        tailnet
            .join(tagged(&["tag:a", "tag:b"]), None)
            .await
            .unwrap();
        // The same tags in another order or case: it comes back as itself.
        tailnet
            .join(tagged(&["tag:b", "tag:A"]), None)
            .await
            .unwrap();
        assert!(matches!(
            tailnet.join(tagged(&["tag:a"]), None).await,
            Err(TailnetError::NotAuthorized(_))
        ));
        tailnet
            .join(tagged(&["tag:a"]), Some("tskey-fake".into()))
            .await
            .unwrap();
        tailnet.join(tagged(&["tag:a"]), None).await.unwrap();
        assert_eq!(tailnet.joined().len(), 4);

        // A node that need not carry exactly its tags comes back as itself whatever they are.
        let other = |tags: &[&str]| NodeConfig {
            tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
            ..config("mondenkind")
        };
        tailnet.join(other(&["tag:a"]), None).await.unwrap();
        tailnet.join(other(&["tag:b"]), None).await.unwrap();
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

    #[tokio::test]
    async fn egress_nodes_go_out_through_their_exit_node_while_it_is_up() {
        let tailnet = FakeTailnet::new();
        let ordinary = tailnet.join(config("env-dev"), None).await.unwrap();
        assert_eq!(ordinary.exit_node().await.unwrap(), None);
        let mut egress = config("egress-jp");
        egress.exit_node = Some(ExitNode {
            name: "jp-exit".to_owned(),
            tag: None,
        });
        let node = tailnet.join(egress, None).await.unwrap();

        // Nobody made jp-exit an exit node: nothing is asked or reached.
        let state = node.exit_node().await.unwrap().unwrap();
        assert!(!state.up);
        assert_eq!(
            state.reason.as_deref(),
            Some("no device named jp-exit on the tailnet")
        );
        assert!(matches!(
            node.resolve("example.com").await,
            Err(TailnetError::ExitNodeNotUp(_))
        ));

        let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let public: IpAddr = [93, 184, 216, 34].into();
        tailnet.add_internet(SocketAddr::new(public, 443), server.local_addr().unwrap());
        tailnet.add_public_name("example.com", &[public]);
        tailnet.set_exit_node("jp-exit", Ok(()));
        assert_eq!(
            node.exit_node().await.unwrap().unwrap().device.as_deref(),
            Some("jp-exit.fake.ts.net")
        );
        assert_eq!(node.resolve("example.com").await.unwrap(), [public]);
        let mut stream = node.connect(&Target::Address(public), 443).await.unwrap();
        stream.write_all(b"hi").await.unwrap();
        let (mut accepted, _) = server.accept().await.unwrap();
        let mut buf = [0; 2];
        accepted.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi");
        // A name is not dialed by an egress node: it is resolved first.
        assert!(
            node.connect(&Target::Name("example.com".to_owned()), 443)
                .await
                .is_err()
        );

        tailnet.set_exit_node("jp-exit", Err("jp-exit is offline"));
        assert!(matches!(
            node.connect(&Target::Address(public), 443).await,
            Err(TailnetError::ExitNodeNotUp(reason)) if reason == "jp-exit is offline"
        ));
        assert_eq!(
            tailnet.looked_up(),
            [
                ("egress-jp".to_owned(), "example.com".to_owned()),
                ("egress-jp".to_owned(), "example.com".to_owned())
            ]
        );
    }

    /// The fake node behind a `dyn Node` handed out by the fake tailnet.
    fn unsafe_downcast(node: &dyn Node) -> &FakeNode {
        // SAFETY: FakeTailnet::join only ever returns FakeNode.
        unsafe { &*(node as *const dyn Node as *const FakeNode) }
    }
}
