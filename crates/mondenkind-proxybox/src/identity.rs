//! Who is behind a tailnet address.
//!
//! Nobody says who they are. The connection comes from a tailnet address; the tailnet's
//! directory says whose device that is; the definitions map the login to a user through the
//! `tailscale` contact. Tagged devices (servers, agent hosts) are nobody to Tailscale and so
//! to ProxyBox: an agent on one cannot act as the person who set it up.

use std::net::IpAddr;
use std::sync::Arc;

use mondenkind_core::UserId;
use mondenkind_tailnet::{ApiError, Directory};
use tracing::{info, warn};

use crate::definitions::TAILSCALE_CHANNEL;
use crate::state::{SharedPolicy, read};

/// Resolves tailnet addresses to people.
pub struct Identity {
    policy: SharedPolicy,
    directory: Arc<dyn Directory>,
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
    #[error("the tailnet's directory did not answer")]
    Directory(#[source] ApiError),
    #[error("your address belongs to no device on the tailnet")]
    NoDevice,
    #[error("device {device} is tagged, so it is nobody; only people's own devices count")]
    Tagged { device: String },
    #[error("login {login} (device {device}) belongs to no user")]
    Unmapped { login: String, device: String },
}

impl Identity {
    pub fn new(policy: SharedPolicy, directory: Arc<dyn Directory>) -> Self {
        Self { policy, directory }
    }

    pub fn policy(&self) -> &SharedPolicy {
        &self.policy
    }

    /// Who is at `address`, or why nobody is. Refusals are logged here, once.
    pub async fn person_at(&self, address: IpAddr) -> Result<Person, Refusal> {
        let device = self.directory.device_at(address).await.map_err(|error| {
            warn!(%address, %error, "the tailnet's directory did not answer");
            Refusal::Directory(error)
        })?;
        let Some(device) = device else {
            info!(%address, "refused: no device at the address");
            return Err(Refusal::NoDevice);
        };
        if device.user.is_empty() || !device.tags.is_empty() {
            info!(%address, device = %device.hostname, tags = ?device.tags, "refused: a tagged device is nobody");
            return Err(Refusal::Tagged {
                device: device.hostname,
            });
        }
        let user = read(&self.policy)
            .user_by_contact(TAILSCALE_CHANNEL, &device.user)
            .cloned();
        let Some(user) = user else {
            info!(%address, device = %device.hostname, login = %device.user, "refused: the login belongs to no user");
            return Err(Refusal::Unmapped {
                login: device.user,
                device: device.hostname,
            });
        };
        Ok(Person {
            user,
            login: device.user,
            device: device.hostname,
        })
    }
}
