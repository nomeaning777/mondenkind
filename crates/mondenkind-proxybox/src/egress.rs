//! Egresses: ways out to the internet through the tailnet's exit nodes.
//!
//! Each egress the configuration declares (`[tailscale.egress.<name>]`) has a node of its
//! own, an egress node, which uses the exit node: what it connects to, it reaches through
//! that exit node and in no other way, and the names are resolved there too (the tailnet
//! daemon's `exit_node`). A connection of an environment's goes out through an egress when
//! the environment's definition names it or the connection asks for it, and a set of the
//! environment's gives it; `http.rs` decides that. While an egress is not up (its node has
//! not joined, or the exit node is gone, offline or no longer approved), such connections
//! fail. Nothing goes out directly in its stead.
//!
//! The nodes are joined when ProxyBox starts. One that cannot join is tried again every
//! half minute; once joined, the tailnet daemon brings it back after the daemon restarts,
//! and one the daemon could not bring back is joined again from here, as one that never
//! joined.
//! How each egress stands is looked at every few seconds, logged when it changes, and kept
//! for the APIs to show ([`Egresses::current`]).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mondenkind_core::EgressName;
use mondenkind_tailnet::{AuthKeys, Node, NodeConfig, Tailnet, TailnetError};
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::tailnet::{JoinError, join_or_mint};

/// How long an egress node that could not join waits before it is tried again.
const REJOIN: Duration = Duration::from_secs(30);
/// How often how the egresses stand is looked at.
const LOOK: Duration = Duration::from_secs(5);
/// How long an egress's node has to say how it stands; one that does not is down for now.
const LOOK_TIMEOUT: Duration = Duration::from_secs(4);

/// One egress, as the configuration declares it: its node, and the forward proxy ports whose
/// connections all go out through it.
#[derive(Clone, Debug)]
pub struct EgressSpec {
    pub name: EgressName,
    /// The egress node; `exit_node` names the exit node.
    pub node: NodeConfig,
    pub proxy_ports: Vec<u16>,
}

struct Egress {
    spec: EgressSpec,
    node: Mutex<Option<Arc<dyn Node>>>,
    /// How it stood when last looked at.
    status: Mutex<Option<EgressStatus>>,
}

/// Which way a connection to go out through an egress has.
pub enum Way {
    /// The egress node, which reaches the internet through the exit node while it is up.
    Node(Arc<dyn Node>),
    /// The egress is declared, and its node is not on the tailnet.
    NotJoined,
    /// No egress of that name is declared.
    NotConfigured,
}

/// How an egress stands, for the APIs to show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressStatus {
    /// Whether connections go out through it now.
    pub up: bool,
    /// Why they do not, when it is not up.
    pub reason: Option<String>,
    /// The exit node, by its MagicDNS name, once one is chosen.
    pub exit_node: Option<String>,
    /// The forward proxy ports whose connections all go out through it.
    pub proxy_ports: Vec<u16>,
}

/// The egresses ProxyBox's configuration declares, and their nodes.
pub struct Egresses {
    tailnet: Arc<dyn Tailnet>,
    keys: Arc<dyn AuthKeys>,
    /// The tag the egress nodes are registered with.
    tag: String,
    egresses: BTreeMap<EgressName, Egress>,
}

impl Egresses {
    pub fn new(
        tailnet: Arc<dyn Tailnet>,
        keys: Arc<dyn AuthKeys>,
        tag: String,
        specs: Vec<EgressSpec>,
    ) -> Self {
        Self {
            tailnet,
            keys,
            tag,
            egresses: specs
                .into_iter()
                .map(|spec| {
                    (
                        spec.name.clone(),
                        Egress {
                            spec,
                            node: Mutex::new(None),
                            status: Mutex::new(None),
                        },
                    )
                })
                .collect(),
        }
    }

    /// The names of the egresses, in order.
    pub fn names(&self) -> impl Iterator<Item = &EgressName> + '_ {
        self.egresses.keys()
    }

    pub fn is_empty(&self) -> bool {
        self.egresses.is_empty()
    }

    /// The hostnames of the egress nodes, which no environment's node may take.
    pub fn hostnames(&self) -> impl Iterator<Item = &str> + '_ {
        self.egresses
            .values()
            .map(|egress| egress.spec.node.hostname.as_str())
    }

    /// The way out through `name`.
    pub fn way(&self, name: &EgressName) -> Way {
        match self.egresses.get(name) {
            None => Way::NotConfigured,
            Some(egress) => match egress.node.lock().unwrap().clone() {
                Some(node) => Way::Node(node),
                None => Way::NotJoined,
            },
        }
    }

    /// How `name` stood when last looked at ([`Egresses::look`]); none when no egress of
    /// that name is declared.
    pub fn current(&self, name: &EgressName) -> Option<EgressStatus> {
        let egress = self.egresses.get(name)?;
        Some(
            egress
                .status
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| EgressStatus {
                    up: false,
                    reason: Some("not looked at yet".to_owned()),
                    exit_node: None,
                    proxy_ports: egress.spec.proxy_ports.clone(),
                }),
        )
    }

    /// Looks at how every egress stands, keeps it for [`Egresses::current`], and logs what
    /// changed.
    ///
    /// Every egress is asked at once, and each has a few seconds to answer: a node the
    /// daemon is joining back answers only once it is back, and the others are not to wait
    /// for it.
    pub async fn look(&self) {
        futures_util::future::join_all(self.egresses.keys().map(|name| self.look_at(name))).await;
    }

    /// Looks at how `name` stands, keeps it for [`Egresses::current`], and logs a change. A
    /// node that does not answer within a few seconds is down for now.
    async fn look_at(&self, name: &EgressName) {
        let Some(egress) = self.egresses.get(name) else {
            return;
        };
        let now = match tokio::time::timeout(LOOK_TIMEOUT, self.status(name)).await {
            Ok(Some(now)) => now,
            Ok(None) => return,
            Err(_elapsed) => EgressStatus {
                up: false,
                reason: Some("its node did not say how it stands in time".to_owned()),
                exit_node: None,
                proxy_ports: egress.spec.proxy_ports.clone(),
            },
        };
        let before = egress.status.lock().unwrap().replace(now.clone());
        let changed = before
            .as_ref()
            .is_none_or(|before| before.up != now.up || before.reason != now.reason);
        if changed {
            match (now.up, &now.reason) {
                (true, _) => {
                    info!(egress = %name, exit_node = now.exit_node.as_deref(), "the egress is up")
                }
                (false, reason) => {
                    warn!(egress = %name, reason = reason.as_deref().unwrap_or(""), "the egress is not up; connections through it fail")
                }
            }
        }
    }

    /// How `name` stands now; none when no egress of that name is declared.
    pub async fn status(&self, name: &EgressName) -> Option<EgressStatus> {
        let egress = self.egresses.get(name)?;
        let proxy_ports = egress.spec.proxy_ports.clone();
        let node = egress.node.lock().unwrap().clone();
        let Some(node) = node else {
            return Some(EgressStatus {
                up: false,
                reason: Some("its node is not on the tailnet".to_owned()),
                exit_node: None,
                proxy_ports,
            });
        };
        Some(match node.exit_node().await {
            Ok(Some(state)) => EgressStatus {
                up: state.up,
                reason: state.reason,
                exit_node: state.device,
                proxy_ports,
            },
            Ok(None) => EgressStatus {
                up: false,
                reason: Some("its node has no exit node".to_owned()),
                exit_node: None,
                proxy_ports,
            },
            // The daemon does not run the node any more: it restarted and could not join it
            // again. Joined again from here, as one that never joined.
            Err(TailnetError::UnknownPeer(_)) => {
                let mut held = egress.node.lock().unwrap();
                if held.as_ref().is_some_and(|held| Arc::ptr_eq(held, &node)) {
                    warn!(egress = %name, hostname = %egress.spec.node.hostname, "the tailnet daemon does not run the egress node any more; it is joined again");
                    *held = None;
                }
                EgressStatus {
                    up: false,
                    reason: Some("its node is not on the tailnet".to_owned()),
                    exit_node: None,
                    proxy_ports,
                }
            }
            Err(error) => EgressStatus {
                up: false,
                reason: Some(format!("its node did not say: {error}")),
                exit_node: None,
                proxy_ports,
            },
        })
    }

    /// Joins the nodes that are not on the tailnet, concurrently; the failures, which are
    /// logged too.
    pub async fn join_missing(&self) -> Vec<(EgressName, JoinError)> {
        let mut joins = tokio::task::JoinSet::new();
        for (name, egress) in &self.egresses {
            if egress.node.lock().unwrap().is_some() {
                continue;
            }
            let (name, config) = (name.clone(), egress.spec.node.clone());
            let (tailnet, keys, tag) = (self.tailnet.clone(), self.keys.clone(), self.tag.clone());
            joins.spawn(async move {
                let description = format!("mondenkind egress {name}");
                let mint = async || {
                    keys.create_auth_key(std::slice::from_ref(&tag), true, &description)
                        .await
                };
                let joined = join_or_mint(tailnet.as_ref(), config, mint).await;
                (name, joined)
            });
        }
        let mut failed = Vec::new();
        while let Some(joined) = joins.join_next().await {
            let (name, joined) = joined.expect("joining an egress node panicked");
            let egress = &self.egresses[&name];
            match joined {
                Ok(node) => {
                    let exit_node = egress.spec.node.exit_node.as_ref();
                    info!(
                        egress = %name,
                        hostname = %egress.spec.node.hostname,
                        exit_node = exit_node.map(|exit| exit.name.as_str()),
                        exit_node_tag = exit_node.and_then(|exit| exit.tag.as_deref()),
                        udp_port = egress.spec.node.udp_port,
                        "egress node on the tailnet"
                    );
                    *egress.node.lock().unwrap() = Some(node);
                    // How it stands, as soon as it is there: the others may take long to join,
                    // and what is looked into goes by what was last looked at.
                    self.look_at(&name).await;
                }
                Err(error) => {
                    warn!(egress = %name, hostname = %egress.spec.node.hostname, %error, "egress node failed to join; connections through it fail until it does");
                    failed.push((name, error));
                }
            }
        }
        failed
    }

    /// Keeps the egresses: joins the nodes that could not join, every half minute, and looks
    /// at how every egress stands every few seconds.
    pub fn keep(self: &Arc<Self>) -> JoinHandle<()> {
        self.keep_every(LOOK, REJOIN)
    }

    /// [`Egresses::keep`], looking every `look` and joining every `rejoin`. The two go on
    /// side by side: a join can take a minute and more, and how the other egresses stand is
    /// not to wait for it.
    pub fn keep_every(self: &Arc<Self>, look: Duration, rejoin: Duration) -> JoinHandle<()> {
        let egresses = self.clone();
        tokio::spawn(async move {
            let looking = async {
                loop {
                    egresses.look().await;
                    tokio::time::sleep(look).await;
                }
            };
            let joining = async {
                loop {
                    tokio::time::sleep(rejoin).await;
                    let missing = egresses
                        .egresses
                        .values()
                        .any(|egress| egress.node.lock().unwrap().is_none());
                    if missing {
                        egresses.join_missing().await;
                    }
                }
            };
            tokio::join!(looking, joining);
        })
    }

    /// Stops the nodes. They stay registered and come back as themselves next time.
    pub async fn shutdown(&self) {
        for egress in self.egresses.values() {
            let node = egress.node.lock().unwrap().take();
            if let Some(node) = node {
                node.shutdown().await;
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use mondenkind_tailnet::ExitNode;
    use mondenkind_tailnet::fake::FakeTailnet;

    use super::*;

    /// An egress whose node is `mondenkind-egress-<name>` and whose exit node is `exit`.
    pub(crate) fn spec(name: &str, exit: &str) -> EgressSpec {
        EgressSpec {
            name: EgressName::new(name).unwrap(),
            node: NodeConfig {
                hostname: format!("mondenkind-egress-{name}"),
                tags: vec!["tag:mondenkind-egress".to_owned()],
                ephemeral: true,
                control_url: None,
                udp_port: None,
                static_endpoints: Vec::new(),
                exit_node: Some(ExitNode {
                    name: exit.to_owned(),
                    tag: None,
                }),
                exact_tags: false,
            },
            proxy_ports: Vec::new(),
        }
    }

    #[tokio::test]
    async fn egress_nodes_join_with_their_exit_node_and_say_how_it_stands() {
        let tailnet = Arc::new(FakeTailnet::new());
        tailnet.require_keys(&["tskey-egress"]);
        let egresses = Egresses::new(
            tailnet.clone(),
            tailnet.clone(),
            "tag:mondenkind-egress".to_owned(),
            vec![spec("jp", "jp-exit")],
        );
        let jp = EgressName::new("jp").unwrap();
        assert!(matches!(egresses.way(&jp), Way::NotJoined));
        assert_eq!(
            egresses.status(&jp).await.unwrap().reason.as_deref(),
            Some("its node is not on the tailnet")
        );
        assert!(matches!(
            egresses.way(&EgressName::new("other").unwrap()),
            Way::NotConfigured
        ));
        assert_eq!(
            egresses.hostnames().collect::<Vec<_>>(),
            ["mondenkind-egress-jp"]
        );

        assert!(egresses.join_missing().await.is_empty());
        assert_eq!(tailnet.minted(), ["mondenkind egress jp"]);
        let joined = tailnet.joined();
        assert_eq!(joined[0].hostname, "mondenkind-egress-jp");
        assert_eq!(joined[0].tags, ["tag:mondenkind-egress"]);
        assert_eq!(joined[0].exit_node.as_ref().unwrap().name, "jp-exit");
        assert!(matches!(egresses.way(&jp), Way::Node(_)));
        // Joined, but the exit node is not on the tailnet.
        let status = egresses.status(&jp).await.unwrap();
        assert!(!status.up);
        assert_eq!(
            status.reason.as_deref(),
            Some("no device named jp-exit on the tailnet")
        );
        tailnet.set_exit_node("jp-exit", Ok(()));
        let status = egresses.status(&jp).await.unwrap();
        assert!(status.up, "{status:?}");
        assert_eq!(status.exit_node.as_deref(), Some("jp-exit.fake.ts.net"));
        // What the APIs show is what was last looked at: when the node joined, then.
        assert_eq!(
            egresses.current(&jp).unwrap().reason.as_deref(),
            Some("no device named jp-exit on the tailnet")
        );
        egresses.look().await;
        assert_eq!(egresses.current(&jp).unwrap(), status);
        assert_eq!(egresses.current(&EgressName::new("other").unwrap()), None);

        // Nothing more to join.
        assert!(egresses.join_missing().await.is_empty());
        assert_eq!(tailnet.joined().len(), 1);
        egresses.shutdown().await;
        assert!(matches!(egresses.way(&jp), Way::NotJoined));
    }

    #[tokio::test]
    async fn an_egress_node_the_daemon_lost_is_joined_again() {
        let tailnet = Arc::new(FakeTailnet::new());
        tailnet.set_exit_node("jp-exit", Ok(()));
        let egresses = Egresses::new(
            tailnet.clone(),
            tailnet.clone(),
            "tag:mondenkind-egress".to_owned(),
            vec![spec("jp", "jp-exit")],
        );
        let jp = EgressName::new("jp").unwrap();
        egresses.join_missing().await;
        egresses.look().await;
        assert!(egresses.current(&jp).unwrap().up);

        // The daemon restarted and could not join it again: once that is seen, the egress is
        // down and its node is one to join.
        tailnet.lose("mondenkind-egress-jp");
        egresses.look().await;
        let status = egresses.current(&jp).unwrap();
        assert!(!status.up);
        assert_eq!(
            status.reason.as_deref(),
            Some("its node is not on the tailnet")
        );
        assert!(matches!(egresses.way(&jp), Way::NotJoined));
        assert!(egresses.join_missing().await.is_empty());
        assert_eq!(tailnet.joined().len(), 2);
        egresses.look().await;
        assert!(egresses.current(&jp).unwrap().up);
    }

    /// Waits until `holds`, for up to five seconds.
    async fn until(what: &str, holds: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !holds() {
            assert!(std::time::Instant::now() < deadline, "{what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn how_an_egress_stands_is_known_once_its_node_joined_whatever_the_others() {
        let tailnet = Arc::new(FakeTailnet::new());
        tailnet.set_exit_node("jp-exit", Ok(()));
        tailnet.hang_joins_of("mondenkind-egress-vultr-sgp");
        let egresses = Arc::new(Egresses::new(
            tailnet.clone(),
            tailnet.clone(),
            "tag:mondenkind-egress".to_owned(),
            vec![spec("jp", "jp-exit"), spec("vultr-sgp", "vultr-exit")],
        ));
        // The first joins, as at start; vultr-sgp's never ends, and nothing else looks.
        let joining = tokio::spawn({
            let egresses = egresses.clone();
            async move { egresses.join_missing().await }
        });
        let jp = EgressName::new("jp").unwrap();
        until("jp up", || egresses.current(&jp).is_some_and(|s| s.up)).await;
        assert_eq!(
            egresses
                .current(&EgressName::new("vultr-sgp").unwrap())
                .unwrap()
                .reason
                .as_deref(),
            Some("not looked at yet")
        );
        joining.abort();
    }

    #[tokio::test]
    async fn how_egresses_stand_is_kept_up_to_date_while_another_joins() {
        let tailnet = Arc::new(FakeTailnet::new());
        tailnet.set_exit_node("jp-exit", Ok(()));
        // vultr-sgp's node never finishes joining.
        tailnet.hang_joins_of("mondenkind-egress-vultr-sgp");
        let egresses = Arc::new(Egresses::new(
            tailnet.clone(),
            tailnet.clone(),
            "tag:mondenkind-egress".to_owned(),
            vec![spec("jp", "jp-exit"), spec("vultr-sgp", "vultr-exit")],
        ));
        let keeping = egresses.keep_every(Duration::from_millis(20), Duration::from_millis(20));
        let jp = EgressName::new("jp").unwrap();
        until("jp up", || egresses.current(&jp).is_some_and(|s| s.up)).await;
        assert!(
            tailnet
                .join_attempts()
                .contains(&"mondenkind-egress-vultr-sgp".to_owned())
        );
        // While vultr-sgp's join hangs, a change of jp's is seen all the same.
        tailnet.set_exit_node("jp-exit", Err("jp-exit is offline"));
        until("jp down", || egresses.current(&jp).is_some_and(|s| !s.up)).await;
        keeping.abort();
    }

    #[tokio::test]
    async fn an_egress_node_that_cannot_join_is_left_out_and_tried_again() {
        let tailnet = Arc::new(FakeTailnet::new());
        // Keys are required, and the one minted is refused.
        tailnet.require_keys(&["tskey-other"]);
        struct Refused;
        #[async_trait::async_trait]
        impl AuthKeys for Refused {
            async fn create_auth_key(
                &self,
                _: &[String],
                _: bool,
                _: &str,
            ) -> Result<String, mondenkind_tailnet::ApiError> {
                Ok("tskey-refused".to_owned())
            }
        }
        let egresses = Egresses::new(
            tailnet.clone(),
            Arc::new(Refused),
            "tag:e".to_owned(),
            vec![spec("jp", "jp-exit")],
        );
        let failed = egresses.join_missing().await;
        assert_eq!(failed.len(), 1);
        assert!(matches!(
            egresses.way(&EgressName::new("jp").unwrap()),
            Way::NotJoined
        ));
        tailnet.require_keys(&[]);
        assert!(egresses.join_missing().await.is_empty());
        assert!(matches!(
            egresses.way(&EgressName::new("jp").unwrap()),
            Way::Node(_)
        ));
    }
}
