//! Names that live on the tailnet: the ones under the suffixes the tailnet's split DNS
//! resolves with servers of its own, which the public DNS knows nothing about. For such a
//! name an environment with a node of its own on the tailnet is answered from the address
//! book (`docs/tcp.md`), and its connections go from that node, where the tailnet resolves
//! the name; the private address never reaches the environment. An environment without a
//! node is refused the name, and nothing resolves it for it elsewhere. ProxyBox's own calls
//! to such a name go from ProxyBox's node. The suffixes come from ProxyBox's node, which has
//! them from the tailnet's DNS settings, and are asked for again now and then.

use std::sync::Arc;
use std::time::{Duration, Instant};

use mondenkind_core::DomainName;
use mondenkind_tailnet::Node;
use tokio::sync::Mutex;
use tracing::debug;

/// How long the suffixes are trusted before the node is asked again.
const REFRESH: Duration = Duration::from_secs(30);

pub struct PrivateNames {
    node: Arc<dyn Node>,
    cache: Mutex<Option<(Instant, Vec<String>)>>,
}

impl PrivateNames {
    pub fn new(node: Arc<dyn Node>) -> Self {
        Self {
            node,
            cache: Mutex::new(None),
        }
    }

    /// ProxyBox's node, which knows the names, and from which ProxyBox's own calls to them
    /// go; never an environment's.
    pub fn node(&self) -> &Arc<dyn Node> {
        &self.node
    }

    /// The suffixes, lower case and without trailing dots. When the node cannot say, the
    /// last answer stands, or nothing is private.
    pub async fn suffixes(&self) -> Vec<String> {
        let mut cache = self.cache.lock().await;
        if let Some((at, suffixes)) = &*cache
            && at.elapsed() < REFRESH
        {
            return suffixes.clone();
        }
        match self.node.dns_suffixes().await {
            Ok(suffixes) => {
                let suffixes: Vec<String> = suffixes
                    .into_iter()
                    .map(|suffix| suffix.trim_end_matches('.').to_ascii_lowercase())
                    .filter(|suffix| !suffix.is_empty())
                    .collect();
                *cache = Some((Instant::now(), suffixes.clone()));
                suffixes
            }
            Err(error) => {
                debug!(%error, "the node could not say which names are its own");
                cache
                    .as_ref()
                    .map(|(_, suffixes)| suffixes.clone())
                    .unwrap_or_default()
            }
        }
    }

    /// Whether `name` is one of the suffixes or below one.
    pub async fn covers(&self, name: &DomainName) -> bool {
        let name = name.to_string().trim_end_matches('.').to_ascii_lowercase();
        self.suffixes()
            .await
            .iter()
            .any(|suffix| name == *suffix || name.ends_with(&format!(".{suffix}")))
    }
}

#[cfg(test)]
mod tests {
    use mondenkind_tailnet::fake::FakeTailnet;
    use mondenkind_tailnet::{NodeConfig, Tailnet};

    use super::*;

    #[tokio::test]
    async fn names_under_the_tailnets_suffixes_are_private() {
        let tailnet = FakeTailnet::new();
        tailnet.set_dns_suffixes(&["Internal.", "corp.example.com"]);
        let node = tailnet
            .join(
                NodeConfig {
                    hostname: "proxybox".into(),
                    tags: vec![],
                    ephemeral: true,
                    control_url: None,
                    udp_port: None,
                    static_endpoints: Vec::new(),
                    exit_node: None,
                    exact_tags: false,
                },
                None,
            )
            .await
            .unwrap();
        let names = PrivateNames::new(node);
        assert_eq!(names.suffixes().await, ["internal", "corp.example.com"]);
        let name = |s: &str| DomainName::parse(s).unwrap();
        assert!(names.covers(&name("ghes.internal")).await);
        assert!(names.covers(&name("internal")).await);
        assert!(names.covers(&name("db.corp.example.com")).await);
        assert!(!names.covers(&name("example.com")).await);
        assert!(!names.covers(&name("notinternal")).await);
        // The suffixes are cached for a while: a change shows after the refresh, not before.
        tailnet.set_dns_suffixes(&[]);
        assert!(names.covers(&name("ghes.internal")).await);
    }
}
