//! Who is behind a tailnet address.
//!
//! Nobody says who they are. The connection comes from a tailnet address, and the node that
//! took it asks its tailnet whose device that is (`whois`, answered from what the
//! coordination server told the node); the definitions map the login to a user through the
//! `tailscale` contact. Tagged devices (servers, agent hosts) are nobody to Tailscale and so
//! to ProxyBox: an agent on one cannot act as the person who set it up.

use std::net::IpAddr;
use std::sync::Arc;

use mondenkind_core::UserId;
use mondenkind_tailnet::{Node, TailnetError};
use tracing::{info, warn};

use crate::definitions::TAILSCALE_CHANNEL;
use crate::state::{SharedPolicy, read};

/// Resolves tailnet addresses to people, by asking one node: the one whose connections are
/// being decided, since what a node sees of the tailnet is what the ACL lets it see.
pub struct Identity {
    policy: SharedPolicy,
    node: Arc<dyn Node>,
}

/// A person on their own device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    pub user: UserId,
    /// Their tailnet login.
    pub login: String,
    /// The device they are calling from.
    pub device: String,
}

/// Why nobody is at an address.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    #[error("the node could not say who is at the address")]
    Tailnet(#[source] TailnetError),
    #[error("your address belongs to no device on the tailnet")]
    NoDevice,
    #[error("device {device} is tagged, so it is nobody; only people's own devices count")]
    Tagged { device: String },
    #[error("login {login} (device {device}) belongs to no user")]
    Unmapped { login: String, device: String },
}

impl Identity {
    pub fn new(policy: SharedPolicy, node: Arc<dyn Node>) -> Self {
        Self { policy, node }
    }

    pub fn policy(&self) -> &SharedPolicy {
        &self.policy
    }

    /// Who is at `address`, or why nobody is. Refusals are logged here, once.
    pub async fn person_at(&self, address: IpAddr) -> Result<Person, Refusal> {
        let peer = self.node.peer(address).await.map_err(|error| {
            warn!(%address, node = %self.node.hostname(), %error, "the node could not say who is at the address");
            Refusal::Tailnet(error)
        })?;
        let Some(peer) = peer else {
            info!(%address, "refused: no device at the address");
            return Err(Refusal::NoDevice);
        };
        // A tagged device's login is the tag owner's or a pseudo user's; neither is anybody.
        let login = match peer.login {
            Some(login) if peer.tags.is_empty() => login,
            _ => {
                info!(%address, device = %peer.hostname, tags = ?peer.tags, "refused: a tagged device is nobody");
                return Err(Refusal::Tagged {
                    device: peer.hostname,
                });
            }
        };
        let user = read(&self.policy)
            .user_by_contact(TAILSCALE_CHANNEL, &login)
            .cloned();
        let Some(user) = user else {
            info!(%address, device = %peer.hostname, %login, "refused: the login belongs to no user");
            return Err(Refusal::Unmapped {
                login,
                device: peer.hostname,
            });
        };
        Ok(Person {
            user,
            login,
            device: peer.hostname,
        })
    }
}
