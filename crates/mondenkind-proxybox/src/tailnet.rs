//! ProxyBox's nodes on the tailnet: bringing them up, keeping the environments' nodes in
//! line with the definitions, leading approvers through them into their environments, and
//! serving HTTP on them. An environment's node is also the one way it reaches what lives on
//! the tailnet: the proxies connect from it, and an environment without one reaches nothing
//! there. ProxyBox's own node is ProxyBox's alone.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::connect_info::Connected;
use axum::serve::IncomingStream;
use mondenkind_core::{EnvironmentId, UserId};
use mondenkind_store::{Definitions, Forward, NodeSpec};
use mondenkind_tailnet::{
    ApiError, AuthKeys, Listener, Node, NodeConfig, Stream, Tailnet, TailnetError,
};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::env_log::{Event, Subject, What};
use crate::identity::{Identity, Person, Refusal};
use crate::state::{SharedPolicy, read};

/// What an environment's log says of a name that lives on the tailnet, asked for by an
/// environment whose definition gives it no node there: no permission would help.
pub fn off_the_tailnet(what: What, subject: Subject) -> Event {
    Event::refused(
        what,
        subject,
        "lives on the tailnet, and this environment has no node there",
    )
    .advice("not a matter of permission: only an environment with a tailnet node of its own reaches names on the tailnet; tell the user")
}

/// What an environment's log says of a name that lives on the tailnet when the
/// environment's node is not up: joining, failed to join, or without a UDP port.
pub fn node_not_up(what: What, subject: Subject) -> Event {
    Event::failed(what, subject, "this environment's tailnet node is not up")
        .advice("not a matter of permission: try again later, or tell the user")
}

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

/// How nodes are reached directly from outside: the UDP ports they may bind, one each, and
/// the addresses peers are told lead to those ports (`[tailscale] udp_ports` and
/// `advertise_hosts`, plus `run --advertise-host`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reachability {
    pub ports: std::ops::RangeInclusive<u16>,
    pub hosts: Vec<IpAddr>,
}

impl Reachability {
    /// What peers are told about a node at `port`.
    pub fn endpoints(&self, port: u16) -> Vec<SocketAddr> {
        self.hosts
            .iter()
            .map(|host| SocketAddr::new(*host, port))
            .collect()
    }

    /// The port `index` places into the range, if the range goes that far.
    pub fn port(&self, index: usize) -> Option<u16> {
        let port = usize::from(*self.ports.start()).checked_add(index)?;
        u16::try_from(port)
            .ok()
            .filter(|port| port <= self.ports.end())
    }

    /// The same hosts, with the ports after the first `taken`: none left (an empty range)
    /// when those use the range up, even at the top of the port numbers.
    pub fn after(&self, taken: usize) -> Self {
        let ports = match self.port(taken) {
            Some(first) => first..=*self.ports.end(),
            None => Self::no_ports(),
        };
        Self {
            ports,
            hosts: self.hosts.clone(),
        }
    }

    /// An empty range of ports.
    fn no_ports() -> std::ops::RangeInclusive<u16> {
        #[allow(clippy::reversed_empty_ranges)]
        let none = 1..=0;
        none
    }
}

/// The tags of the environments' nodes: the one every such node carries, and the ones a
/// definition may add to it. ProxyBox's own tag is never added: to the tailnet's ACL, an
/// environment's node carrying it would be ProxyBox's node. All are held in lower case, as
/// Tailscale reads them ([`mondenkind_tailnet::normalize_tag`]), and compared so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvironmentTags {
    /// `[tailscale] environment_tag`, or `tag` without one.
    common: String,
    /// `[tailscale] tag`: ProxyBox's own node's.
    proxybox: String,
    /// `[tailscale] environment_extra_tags`.
    allowed: BTreeSet<String>,
}

impl EnvironmentTags {
    pub fn new(
        common: impl Into<String>,
        proxybox: impl Into<String>,
        allowed: impl IntoIterator<Item = String>,
    ) -> Self {
        Self {
            common: common.into().to_ascii_lowercase(),
            proxybox: proxybox.into().to_ascii_lowercase(),
            allowed: allowed
                .into_iter()
                .map(|tag| tag.to_ascii_lowercase())
                .collect(),
        }
    }

    /// As `[tailscale]` says.
    pub fn from_config(config: &crate::config::TailscaleConfig) -> Self {
        Self::new(
            config
                .environment_tag
                .clone()
                .unwrap_or_else(|| config.tag.clone()),
            config.tag.clone(),
            config.environment_extra_tags.iter().cloned(),
        )
    }

    /// The tags a node of `spec` registers with: the common one, then the spec's own, once
    /// each, in lower case.
    pub fn of(&self, spec: &NodeSpec) -> Vec<String> {
        let own: BTreeSet<String> = spec
            .tags
            .iter()
            .map(|tag| tag.to_ascii_lowercase())
            .filter(|tag| *tag != self.common)
            .collect();
        std::iter::once(self.common.clone()).chain(own).collect()
    }

    /// Why `tag` is not to be added to an environment's node, if it is not, `tag` in lower
    /// case. The common tag may be named: every environment's node carries it anyway.
    pub fn refusal(&self, tag: &str) -> Option<TagRefused> {
        let tag = tag.to_ascii_lowercase();
        if tag == self.proxybox {
            Some(TagRefused::ProxyBox(tag))
        } else if tag == self.common || self.allowed.contains(&tag) {
            None
        } else {
            Some(TagRefused::NotAllowed(tag))
        }
    }

    /// The first tag of `nodes` that is not to be added, with its environment.
    pub fn check(&self, nodes: &BTreeMap<EnvironmentId, NodeSpec>) -> Result<(), NodeTagError> {
        for (environment, spec) in nodes {
            if let Some(refused) = spec.tags.iter().find_map(|tag| self.refusal(tag)) {
                return Err(NodeTagError {
                    environment: environment.clone(),
                    refused,
                });
            }
        }
        Ok(())
    }
}

/// Why a tag is not added to an environment's node.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TagRefused {
    #[error("tag {0} is ProxyBox's own ([tailscale] tag), not an environment's")]
    ProxyBox(String),
    #[error("tag {0} is not among [tailscale] environment_extra_tags")]
    NotAllowed(String),
}

/// An environment's node names a tag it is not given.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("environment {environment}: {refused}")]
pub struct NodeTagError {
    pub environment: EnvironmentId,
    pub refused: TagRefused,
}

/// The environments' nodes: one per environment whose definition asks for one, kept in line
/// with the definitions whenever they change. Every node is ephemeral and carries the common
/// tag, and the tags of its own its definition names ([`EnvironmentTags`]).
/// Each forward of a node is a listener that leads the environment's approvers, and nobody
/// else, to an address inside the environment; and the node is where the environment's
/// connections to names on the tailnet go from ([`node`](Self::node)).
pub struct Nodes {
    tailnet: Arc<dyn Tailnet>,
    keys: Arc<dyn AuthKeys>,
    tags: EnvironmentTags,
    /// The hostnames of ProxyBox's own nodes (its node, the egress nodes), which no
    /// environment may take.
    reserved: BTreeSet<String>,
    /// Says who may be let through a forward; who is behind a connection, the node asks.
    policy: SharedPolicy,
    /// Fixed UDP ports and the addresses that lead to them, when nodes are to be reached
    /// directly from outside; `None` leaves ports ephemeral.
    reachability: Option<Reachability>,
    nodes: Mutex<BTreeMap<EnvironmentId, Managed>>,
    /// Syncs run one at a time, so that two quick changes of the definitions cannot race.
    syncing: tokio::sync::Mutex<()>,
}

struct Managed {
    spec: NodeSpec,
    config: NodeConfig,
    node: Arc<dyn Node>,
    addresses: Vec<IpAddr>,
    /// The accept loops of the forwards; aborted when the forwards change or the node goes.
    forwarders: Vec<JoinHandle<()>>,
}

impl Managed {
    fn stop_forwarders(&mut self) {
        for forwarder in self.forwarders.drain(..) {
            forwarder.abort();
        }
    }
}

/// What an environment's node is called, where it is, and the tags it carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeStatus {
    pub hostname: String,
    pub addresses: Vec<IpAddr>,
    pub tags: Vec<String>,
}

impl Nodes {
    pub fn new(
        tailnet: Arc<dyn Tailnet>,
        keys: Arc<dyn AuthKeys>,
        tags: EnvironmentTags,
        reserved: String,
        policy: SharedPolicy,
    ) -> Self {
        Self {
            tailnet,
            keys,
            tags,
            reserved: BTreeSet::from([reserved]),
            policy,
            nodes: Mutex::new(BTreeMap::new()),
            syncing: tokio::sync::Mutex::new(()),
            reachability: None,
        }
    }

    /// Keeps `hostnames` from the environments too: those of ProxyBox's other nodes.
    pub fn reserving(mut self, hostnames: impl IntoIterator<Item = String>) -> Self {
        self.reserved.extend(hostnames);
        self
    }

    /// Gives the environments' nodes fixed UDP ports and static endpoints.
    pub fn with_reachability(mut self, reachability: Option<Reachability>) -> Self {
        self.reachability = reachability;
        self
    }

    /// The nodes the definitions ask for, by environment.
    pub fn wanted(definitions: &Definitions) -> BTreeMap<EnvironmentId, NodeSpec> {
        definitions.nodes.clone()
    }

    /// Which tags the nodes carry, and which they may be given.
    pub fn tags(&self) -> &EnvironmentTags {
        &self.tags
    }

    /// Brings the nodes in line with `wanted`. An environment that lost its node, or whose
    /// hostname or tags changed, leaves the tailnet for good (a node's tags are its key's,
    /// so new ones take a new device); one whose forwards changed keeps its node and gets
    /// them anew; new ones join, concurrently, and one with a tag it is not given does not.
    /// One environment's failure is logged and returned, the others go ahead.
    pub async fn sync(
        &self,
        wanted: BTreeMap<EnvironmentId, NodeSpec>,
    ) -> Vec<(EnvironmentId, NodeError)> {
        let _one_at_a_time = self.syncing.lock().await;

        type Taken = Vec<(EnvironmentId, Managed)>;
        let (stale, changed): (Taken, Taken) = {
            let mut nodes = self.nodes.lock().unwrap();
            let ids = nodes
                .iter()
                .filter(|(id, managed)| wanted.get(*id) != Some(&managed.spec))
                .map(|(id, _)| id.clone())
                .collect::<Vec<_>>();
            ids.into_iter()
                .map(|id| {
                    let managed = nodes.remove(&id).expect("listed just now");
                    (id, managed)
                })
                .partition(|(id, managed)| {
                    wanted.get(id).is_none_or(|spec| {
                        spec.hostname != managed.spec.hostname
                            || self.tags.of(spec) != managed.config.tags
                    })
                })
        };
        for (environment, mut managed) in changed {
            managed.stop_forwarders();
            let spec = wanted[&environment].clone();
            managed.forwarders = self
                .start_forwarders(&environment, &managed.node, &spec.forwards)
                .await;
            info!(%environment, hostname = %spec.hostname, forwards = spec.forwards.len(), "environment node's forwards changed");
            managed.spec = spec;
            self.nodes.lock().unwrap().insert(environment, managed);
        }
        for (environment, mut managed) in stale {
            managed.stop_forwarders();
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

        let missing: Vec<(EnvironmentId, NodeSpec)> = {
            let nodes = self.nodes.lock().unwrap();
            wanted
                .into_iter()
                .filter(|(id, _)| !nodes.contains_key(id))
                .collect()
        };
        let mut failed = Vec::new();
        let mut joins = tokio::task::JoinSet::new();
        // Ports bound by the nodes that stay, plus the ones handed out in this round.
        let mut ports_in_use: BTreeSet<u16> = self
            .nodes
            .lock()
            .unwrap()
            .values()
            .filter_map(|managed| managed.config.udp_port)
            .collect();
        for (environment, spec) in missing {
            if self.reserved.contains(&spec.hostname) {
                warn!(%environment, hostname = %spec.hostname, "environment node not started: the hostname is one of ProxyBox's own nodes'");
                failed.push((environment, NodeError::Reserved(spec.hostname)));
                continue;
            }
            if let Some(refused) = spec.tags.iter().find_map(|tag| self.tags.refusal(tag)) {
                warn!(%environment, hostname = %spec.hostname, "environment node not started: {refused}");
                failed.push((environment, NodeError::Tag(refused)));
                continue;
            }
            let (udp_port, static_endpoints) = match &self.reachability {
                None => (None, Vec::new()),
                Some(reach) => {
                    let Some(port) = reach
                        .ports
                        .clone()
                        .find(|port| !ports_in_use.contains(port))
                    else {
                        warn!(%environment, hostname = %spec.hostname, ports = %format!("{}-{}", reach.ports.start(), reach.ports.end()), "environment node not started: no free UDP port");
                        failed.push((environment, NodeError::NoPort(reach.ports.clone())));
                        continue;
                    };
                    ports_in_use.insert(port);
                    (Some(port), reach.endpoints(port))
                }
            };
            let config = NodeConfig {
                hostname: spec.hostname.clone(),
                tags: self.tags.of(&spec),
                ephemeral: true,
                control_url: None,
                udp_port,
                static_endpoints,
                exit_node: None,
                exact_tags: true,
            };
            let tailnet = self.tailnet.clone();
            let keys = self.keys.clone();
            joins.spawn(async move {
                let description = format!("mondenkind environment {environment}");
                let mint = async || keys.create_auth_key(&config.tags, true, &description).await;
                let result = join_or_mint(tailnet.as_ref(), config.clone(), mint).await;
                (environment, spec, config, result)
            });
        }
        while let Some(joined) = joins.join_next().await {
            let (environment, spec, config, result) = joined.expect("joining a node panicked");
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
                        %environment, hostname = %config.hostname, ?addresses, tags = ?config.tags,
                        udp_port = config.udp_port, static_endpoints = ?config.static_endpoints,
                        forwards = spec.forwards.len(), "environment node on the tailnet"
                    );
                    let forwarders = self
                        .start_forwarders(&environment, &node, &spec.forwards)
                        .await;
                    self.nodes.lock().unwrap().insert(
                        environment,
                        Managed {
                            spec,
                            config,
                            node,
                            addresses,
                            forwarders,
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
                tags: managed.config.tags.clone(),
            })
    }

    /// The environment's node while it is up: the way its connections to names on the
    /// tailnet go.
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
        for mut managed in nodes.into_values() {
            managed.stop_forwarders();
            managed.node.shutdown().await;
        }
    }

    /// Opens the node's forwards and starts their accept loops. A port that cannot be opened
    /// is logged and skipped.
    async fn start_forwarders(
        &self,
        environment: &EnvironmentId,
        node: &Arc<dyn Node>,
        forwards: &[Forward],
    ) -> Vec<JoinHandle<()>> {
        let mut forwarders = Vec::new();
        // The node that takes the connections says who makes them.
        let identity = Arc::new(Identity::new(self.policy.clone(), node.clone()));
        for forward in forwards {
            match node.listen(forward.port).await {
                Ok(listener) => {
                    info!(%environment, hostname = %node.hostname(), port = forward.port, to = %forward.to, "forwarding into the environment");
                    forwarders.push(tokio::spawn(forward_loop(
                        environment.clone(),
                        node.hostname().to_owned(),
                        listener,
                        forward.to,
                        identity.clone(),
                    )));
                }
                Err(error) => {
                    warn!(%environment, hostname = %node.hostname(), port = forward.port, %error, "could not open the forward's port");
                }
            }
        }
        forwarders
    }
}

/// Accepts connections on a forward until the listener closes, and leads each one that an
/// approver of the environment makes to `to`.
async fn forward_loop(
    environment: EnvironmentId,
    hostname: String,
    listener: Box<dyn Listener>,
    to: SocketAddr,
    identity: Arc<Identity>,
) {
    let port = listener.port();
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(TailnetError::Closed) => {
                debug!(%environment, %hostname, port, "the forward's listener closed");
                return;
            }
            Err(error) => {
                warn!(%environment, %hostname, port, %error, "accepting on the forward failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let environment = environment.clone();
        let identity = identity.clone();
        tokio::spawn(async move {
            let person = match admit(&identity, &environment, peer.ip()).await {
                Ok(person) => person,
                Err(refusal) => {
                    info!(%environment, port, %peer, "refused: {refusal}");
                    return;
                }
            };
            match forward(stream, to).await {
                Ok((inbound, outbound)) => info!(
                    %environment, port, %peer, user = %person.user, login = %person.login,
                    device = %person.device, %to, inbound, outbound, "forwarded"
                ),
                Err(error) => warn!(
                    %environment, port, %peer, user = %person.user, %to, %error,
                    "forwarding failed"
                ),
            }
        });
    }
}

/// Why a connection to a forward is not led into the environment.
#[derive(Debug, thiserror::Error)]
enum Entry {
    #[error("{0}")]
    Nobody(#[from] Refusal),
    #[error("{user} (device {device}) does not approve for the environment")]
    NotAnApprover { user: UserId, device: String },
}

/// The person at `address`, if they approve for `environment`.
async fn admit(
    identity: &Identity,
    environment: &EnvironmentId,
    address: IpAddr,
) -> Result<Person, Entry> {
    let person = identity.person_at(address).await?;
    let approves = {
        let policy = read(identity.policy());
        policy
            .environment(environment)
            .is_some_and(|environment| policy.approvers(environment).contains(&&person.user))
    };
    if approves {
        Ok(person)
    } else {
        Err(Entry::NotAnApprover {
            user: person.user,
            device: person.device,
        })
    }
}

/// Connects to `to` and copies both ways until either side is done; the bytes moved in
/// and out of the environment.
async fn forward(mut stream: Stream, to: SocketAddr) -> std::io::Result<(u64, u64)> {
    let mut inside = tokio::net::TcpStream::connect(to).await?;
    tokio::io::copy_bidirectional(&mut stream, &mut inside).await
}

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error("hostname {0:?} is one of ProxyBox's own nodes'")]
    Reserved(String),
    #[error("{0}")]
    Tag(TagRefused),
    #[error("{}", no_port(.0))]
    NoPort(std::ops::RangeInclusive<u16>),
    #[error("{0}")]
    Join(#[source] JoinError),
}

/// Why a node got no port of `ports`.
fn no_port(ports: &std::ops::RangeInclusive<u16>) -> String {
    if ports.is_empty() {
        "no UDP port of [tailscale] udp_ports is left for the environments' nodes after ProxyBox's own and the egress nodes; widen udp_ports".to_owned()
    } else {
        format!(
            "no free UDP port in {}-{}; widen [tailscale] udp_ports",
            ports.start(),
            ports.end()
        )
    }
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
            control_url: None,
            udp_port: None,
            static_endpoints: Vec::new(),
            exit_node: None,
            exact_tags: false,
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

    /// alice (`alice@example.com`) owns `dev` (127.0.0.1/32); bob owns `other`.
    fn policy() -> SharedPolicy {
        use std::collections::BTreeMap;

        use mondenkind_core::{Attachment, IsolatedEnvironment, Policy, Principal};
        use mondenkind_store::{Contacts, Definitions};

        let alice = UserId::new("alice").unwrap();
        let bob = UserId::new("bob").unwrap();
        let mut dev = IsolatedEnvironment::new(
            EnvironmentId::new("dev").unwrap(),
            Principal::User(alice.clone()),
        );
        dev.addresses.insert("127.0.0.1/32".parse().unwrap());
        let mut other = IsolatedEnvironment::new(
            EnvironmentId::new("other").unwrap(),
            Principal::User(bob.clone()),
        );
        other.addresses.insert("10.0.0.9/32".parse().unwrap());
        let policy = Policy::new(
            vec![],
            BTreeMap::from([
                (Principal::User(alice.clone()), Attachment::default()),
                (Principal::User(bob), Attachment::default()),
            ]),
            vec![dev, other],
        )
        .unwrap();
        let mut definitions = Definitions::default();
        definitions.contacts.insert(
            alice,
            Contacts::from([(
                crate::definitions::TAILSCALE_CHANNEL.to_owned(),
                "alice@example.com".to_owned(),
            )]),
        );
        crate::state::shared_in_memory_with(policy, definitions)
    }

    /// alice's laptop: where every connection on the fake tailnet comes from.
    fn alice_connects_from_loopback(tailnet: &FakeTailnet) {
        tailnet.add_device_at(
            "laptop",
            &[],
            Some("alice@example.com"),
            Some([127, 0, 0, 1].into()),
        );
    }

    fn spec(hostname: &str, forwards: Vec<Forward>) -> NodeSpec {
        tagged(hostname, forwards, &[])
    }

    fn tagged(hostname: &str, forwards: Vec<Forward>, tags: &[&str]) -> NodeSpec {
        NodeSpec {
            hostname: hostname.to_owned(),
            forwards,
            tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
        }
    }

    /// Environments' nodes tagged `tag:mondenkind-env`, ProxyBox's `tag:mondenkind`, and
    /// `allowed` the tags a definition may add.
    fn env_tags(allowed: &[&str]) -> EnvironmentTags {
        EnvironmentTags::new(
            "tag:mondenkind-env",
            "tag:mondenkind",
            allowed.iter().map(|tag| (*tag).to_owned()),
        )
    }

    #[tokio::test]
    async fn environment_nodes_take_fixed_ports_and_announce_them() {
        let tailnet = Arc::new(FakeTailnet::new());
        let hosts: Vec<IpAddr> = vec!["203.0.113.5".parse().unwrap(), "10.0.0.7".parse().unwrap()];
        let nodes = Nodes::new(
            tailnet.clone(),
            tailnet.clone(),
            env_tags(&[]),
            "mondenkind".to_owned(),
            policy(),
        )
        .with_reachability(Some(Reachability {
            ports: 41701..=41702,
            hosts: hosts.clone(),
        }));
        let env = |name: &str| EnvironmentId::new(name).unwrap();

        // Two ports for three environments: the third goes without; the others are told
        // apart by port, and each announces the hosts at its own port.
        let failed = nodes
            .sync(BTreeMap::from([
                (env("a"), spec("a", vec![])),
                (env("b"), spec("b", vec![])),
                (env("c"), spec("c", vec![])),
            ]))
            .await;
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert!(matches!(&failed[0].1, NodeError::NoPort(ports) if *ports == (41701..=41702)));
        assert_eq!(
            failed[0].1.to_string(),
            "no free UDP port in 41701-41702; widen [tailscale] udp_ports"
        );
        let joined = tailnet.joined();
        let mut ports: Vec<u16> = joined.iter().filter_map(|c| c.udp_port).collect();
        ports.sort_unstable();
        assert_eq!(ports, [41701, 41702]);
        for config in &joined {
            let port = config.udp_port.unwrap();
            assert_eq!(
                config.static_endpoints,
                hosts
                    .iter()
                    .map(|host| SocketAddr::new(*host, port))
                    .collect::<Vec<_>>()
            );
        }

        // When one leaves, its port is free for the one that waited.
        let gone = joined[0].clone();
        let stays = joined[1].hostname.clone();
        let failed = nodes
            .sync(BTreeMap::from([
                (env(&stays), spec(&stays, vec![])),
                (env("c"), spec("c", vec![])),
            ]))
            .await;
        assert!(failed.is_empty(), "{failed:?}");
        let last = tailnet.joined().last().cloned().unwrap();
        assert_eq!(last.hostname, "c");
        assert_eq!(last.udp_port, gone.udp_port);
        nodes.shutdown().await;
    }

    #[test]
    fn ports_are_taken_from_the_range_up_to_its_top() {
        let reach = |first, last| Reachability {
            ports: first..=last,
            hosts: vec!["203.0.113.5".parse().unwrap()],
        };
        let top = reach(65534, 65535);
        assert_eq!(top.port(0), Some(65534));
        assert_eq!(top.port(1), Some(65535));
        assert_eq!(top.port(2), None);
        assert_eq!(top.after(1).ports, 65535..=65535);
        assert_eq!(top.after(1).hosts, top.hosts);
        // Used up at the top of the port numbers: nothing left, and no overflow.
        assert!(top.after(2).ports.is_empty());
        assert!(reach(65535, 65535).after(1).ports.is_empty());
        assert!(top.after(usize::MAX).ports.is_empty());
        assert_eq!(reach(41700, 41709).after(3).ports, 41703..=41709);
        assert_eq!(
            NodeError::NoPort(top.after(2).ports).to_string(),
            "no UDP port of [tailscale] udp_ports is left for the environments' nodes after ProxyBox's own and the egress nodes; widen udp_ports"
        );
    }

    #[tokio::test]
    async fn environment_nodes_follow_the_definitions() {
        let tailnet = Arc::new(FakeTailnet::new());
        tailnet.require_keys(&["tskey-env"]);
        let nodes = Nodes::new(
            tailnet.clone(),
            tailnet.clone(),
            env_tags(&[]),
            "mondenkind".to_owned(),
            policy(),
        );
        let env = |name: &str| EnvironmentId::new(name).unwrap();
        let hostnames = |configs: Vec<NodeConfig>| {
            configs
                .into_iter()
                .map(|config| config.hostname)
                .collect::<BTreeSet<_>>()
        };

        // Two join with minted keys; the ones after ProxyBox's own name and an egress node's
        // do not.
        let nodes = nodes.reserving(["mondenkind-egress-jp".to_owned()]);
        let failed = nodes
            .sync(BTreeMap::from([
                (env("dev"), spec("dev", vec![])),
                (env("shared"), spec("shared", vec![])),
                (env("clash"), spec("mondenkind", vec![])),
                (env("clash-2"), spec("mondenkind-egress-jp", vec![])),
            ]))
            .await;
        assert_eq!(failed.len(), 2, "{failed:?}");
        assert!(matches!(failed[0], (ref id, NodeError::Reserved(_)) if *id == env("clash")));
        assert!(matches!(failed[1], (ref id, NodeError::Reserved(_)) if *id == env("clash-2")));
        let joined = tailnet.joined();
        assert_eq!(
            hostnames(joined.clone()),
            BTreeSet::from(["dev".to_owned(), "shared".to_owned()])
        );
        for config in &joined {
            assert!(config.ephemeral);
            assert_eq!(config.tags, ["tag:mondenkind-env"]);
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
            .sync(BTreeMap::from([(env("dev"), spec("dev-2", vec![]))]))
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
            .sync(BTreeMap::from([(env("dev"), spec("dev-2", vec![]))]))
            .await;
        assert_eq!(tailnet.joined().len(), 3);

        nodes.shutdown().await;
        assert!(nodes.status(&env("dev")).is_none());
        assert_eq!(tailnet.left().len(), 2, "shutting down is not leaving");
    }

    #[test]
    fn tags_an_environment_may_add_are_the_allowed_ones() {
        let tags = env_tags(&["tag:team-a"]);
        assert_eq!(tags.refusal("tag:team-a"), None);
        assert_eq!(
            tags.refusal("tag:mondenkind-env"),
            None,
            "every node has it anyway"
        );
        assert_eq!(
            tags.refusal("tag:team-b"),
            Some(TagRefused::NotAllowed("tag:team-b".into()))
        );
        assert_eq!(
            tags.refusal("tag:mondenkind").unwrap().to_string(),
            "tag tag:mondenkind is ProxyBox's own ([tailscale] tag), not an environment's"
        );
        // Without an environment_tag the common tag is ProxyBox's, and still not to be added.
        let shared = EnvironmentTags::new("tag:mondenkind", "tag:mondenkind", []);
        assert_eq!(
            shared.refusal("tag:mondenkind"),
            Some(TagRefused::ProxyBox("tag:mondenkind".into()))
        );
        // In any case: to Tailscale they are one tag.
        let cased = EnvironmentTags::new(
            "tag:Mondenkind-Env",
            "tag:MondenKind",
            ["tag:Team-A".to_owned()],
        );
        assert_eq!(
            cased.refusal("tag:MONDENKIND"),
            Some(TagRefused::ProxyBox("tag:mondenkind".into()))
        );
        assert_eq!(cased.refusal("tag:team-a"), None);
        assert_eq!(cased.refusal("tag:mondenkind-ENV"), None);
        assert_eq!(
            cased.of(&tagged(
                "dev",
                vec![],
                &["tag:TEAM-A", "tag:team-a", "tag:mondenkind-env"]
            )),
            ["tag:mondenkind-env", "tag:team-a"]
        );
        assert_eq!(
            tags.of(&tagged(
                "dev",
                vec![],
                &["tag:team-a", "tag:mondenkind-env"]
            )),
            ["tag:mondenkind-env", "tag:team-a"]
        );
        let env = |name: &str| EnvironmentId::new(name).unwrap();
        let nodes = BTreeMap::from([
            (env("a"), tagged("a", vec![], &["tag:team-a"])),
            (env("b"), tagged("b", vec![], &["tag:team-b"])),
        ]);
        assert_eq!(
            tags.check(&nodes).unwrap_err().to_string(),
            "environment b: tag tag:team-b is not among [tailscale] environment_extra_tags"
        );
        assert!(
            tags.check(&BTreeMap::from([(env("a"), nodes[&env("a")].clone())]))
                .is_ok()
        );
    }

    #[tokio::test]
    async fn environment_nodes_carry_the_tags_their_definitions_add() {
        let tailnet = Arc::new(FakeTailnet::new());
        tailnet.require_keys(&["tskey-env"]);
        let nodes = Nodes::new(
            tailnet.clone(),
            tailnet.clone(),
            env_tags(&["tag:team-a", "tag:db-reader"]),
            "mondenkind".to_owned(),
            policy(),
        );
        let env = |name: &str| EnvironmentId::new(name).unwrap();
        let mut failed = nodes
            .sync(BTreeMap::from([
                (
                    env("dev"),
                    tagged("dev", vec![], &["tag:team-a", "tag:db-reader"]),
                ),
                (env("plain"), spec("plain", vec![])),
                (env("stranger"), tagged("stranger", vec![], &["tag:team-b"])),
                (env("sneaky"), tagged("sneaky", vec![], &["tag:mondenkind"])),
            ]))
            .await;
        failed.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(failed.len(), 2, "{failed:?}");
        assert!(
            matches!(&failed[0], (id, NodeError::Tag(TagRefused::ProxyBox(tag))) if *id == env("sneaky") && tag == "tag:mondenkind")
        );
        assert!(
            matches!(&failed[1], (id, NodeError::Tag(TagRefused::NotAllowed(tag))) if *id == env("stranger") && tag == "tag:team-b")
        );

        // The key is minted for every tag, and the node registers with them.
        let mut minted = tailnet.minted_keys();
        minted.sort();
        assert_eq!(
            minted,
            [
                (
                    "mondenkind environment dev".to_owned(),
                    vec![
                        "tag:mondenkind-env".to_owned(),
                        "tag:db-reader".to_owned(),
                        "tag:team-a".to_owned()
                    ]
                ),
                (
                    "mondenkind environment plain".to_owned(),
                    vec!["tag:mondenkind-env".to_owned()]
                ),
            ]
        );
        let joined = |hostname: &str| {
            tailnet
                .joined()
                .into_iter()
                .rfind(|config| config.hostname == hostname)
                .unwrap()
        };
        assert_eq!(
            joined("dev").tags,
            ["tag:mondenkind-env", "tag:db-reader", "tag:team-a"]
        );
        assert_eq!(joined("plain").tags, ["tag:mondenkind-env"]);
        assert_eq!(
            nodes.status(&env("dev")).unwrap().tags,
            ["tag:mondenkind-env", "tag:db-reader", "tag:team-a"]
        );

        // Forwards alone change: the node stays. The same tags in another order are the same,
        // and so is naming the tag every node carries.
        let forward = vec![Forward {
            port: 22,
            to: "127.0.0.1:22".parse().unwrap(),
        }];
        let failed = nodes
            .sync(BTreeMap::from([
                (
                    env("dev"),
                    tagged(
                        "dev",
                        forward.clone(),
                        &["tag:team-a", "tag:mondenkind-env", "tag:db-reader"],
                    ),
                ),
                (env("plain"), spec("plain", vec![])),
            ]))
            .await;
        assert!(failed.is_empty(), "{failed:?}");
        assert!(tailnet.left().is_empty());
        assert_eq!(tailnet.minted_keys().len(), 2);

        // The tags change: the node leaves and joins again, with a key for the new ones.
        let failed = nodes
            .sync(BTreeMap::from([
                (env("dev"), tagged("dev", forward.clone(), &["tag:team-a"])),
                (env("plain"), spec("plain", vec![])),
            ]))
            .await;
        assert!(failed.is_empty(), "{failed:?}");
        assert_eq!(
            tailnet
                .left()
                .iter()
                .map(|config| config.hostname.as_str())
                .collect::<Vec<_>>(),
            ["dev"]
        );
        assert_eq!(
            tailnet.minted_keys().last().unwrap().1,
            ["tag:mondenkind-env", "tag:team-a"]
        );
        assert_eq!(joined("dev").tags, ["tag:mondenkind-env", "tag:team-a"]);
        assert_eq!(nodes.status(&env("dev")).unwrap().tags, joined("dev").tags);

        // A tag it is not given now takes the node off the tailnet, and none comes back.
        let failed = nodes
            .sync(BTreeMap::from([(
                env("dev"),
                tagged("dev", forward, &["tag:team-b"]),
            )]))
            .await;
        assert!(matches!(&failed[..], [(id, NodeError::Tag(_))] if *id == env("dev")));
        assert!(nodes.status(&env("dev")).is_none());
        assert_eq!(tailnet.left().len(), 3, "dev again, and plain");
        nodes.shutdown().await;
    }

    #[tokio::test]
    async fn a_node_back_after_a_restart_with_other_tags_gets_a_key_for_them() {
        let tailnet = Arc::new(FakeTailnet::new());
        let env = |name: &str| EnvironmentId::new(name).unwrap();
        let up = |tags: &[&str]| {
            let nodes = Nodes::new(
                tailnet.clone(),
                tailnet.clone(),
                env_tags(&["tag:team-a"]),
                "mondenkind".to_owned(),
                policy(),
            );
            let wanted = BTreeMap::from([(env("dev"), tagged("dev", vec![], tags))]);
            async move {
                assert!(nodes.sync(wanted).await.is_empty());
                nodes.shutdown().await;
            }
        };
        // Registered with tag:team-a, without a key (the fake asks for none the first time).
        up(&["tag:team-a"]).await;
        assert!(tailnet.minted_keys().is_empty());
        // Back with the same tags, as itself.
        up(&["tag:team-a"]).await;
        assert!(tailnet.minted_keys().is_empty());
        // Back without it: the device it was will not do, and a key for the common tag alone
        // is minted.
        up(&[]).await;
        assert_eq!(
            tailnet.minted_keys(),
            [(
                "mondenkind environment dev".to_owned(),
                vec!["tag:mondenkind-env".to_owned()]
            )]
        );
        assert_eq!(
            tailnet.joined().last().unwrap().tags,
            ["tag:mondenkind-env"]
        );
    }

    #[tokio::test]
    async fn forwards_lead_approvers_into_their_environment() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        // The "environment": an echo service.
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inside = echo.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = echo.accept().await.unwrap();
                tokio::spawn(async move {
                    let (mut reader, mut writer) = socket.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });

        let tailnet = Arc::new(FakeTailnet::new());
        alice_connects_from_loopback(&tailnet);
        let nodes = Nodes::new(
            tailnet.clone(),
            tailnet.clone(),
            env_tags(&[]),
            "mondenkind".to_owned(),
            policy(),
        );
        let env = |name: &str| EnvironmentId::new(name).unwrap();
        let forward = vec![Forward {
            port: 22,
            to: inside,
        }];
        let failed = nodes
            .sync(BTreeMap::from([
                (env("dev"), spec("dev", forward.clone())),
                (env("other"), spec("other", forward.clone())),
            ]))
            .await;
        assert!(failed.is_empty(), "{failed:?}");

        // alice (every connection comes from 127.0.0.1, her laptop) gets into dev...
        let mut client = TcpStream::connect(tailnet.local_address("dev", 22).unwrap())
            .await
            .unwrap();
        client.write_all(b"hello\n").await.unwrap();
        let mut reply = [0u8; 6];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"hello\n");
        drop(client);

        // ...but not into bob's environment: the connection is closed on her.
        let mut client = TcpStream::connect(tailnet.local_address("other", 22).unwrap())
            .await
            .unwrap();
        let _ = client.write_all(b"hello\n").await;
        let mut buffer = [0u8; 6];
        let read = client.read(&mut buffer).await;
        assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");

        // Dropping the forward closes the port without the node leaving.
        nodes
            .sync(BTreeMap::from([
                (env("dev"), spec("dev", vec![])),
                (env("other"), spec("other", forward)),
            ]))
            .await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(
            TcpStream::connect(tailnet.local_address("dev", 22).unwrap())
                .await
                .is_err()
        );
        assert!(tailnet.left().is_empty());
        assert_eq!(tailnet.joined().len(), 2);
        nodes.shutdown().await;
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
