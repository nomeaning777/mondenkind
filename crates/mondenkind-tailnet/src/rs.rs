//! The tailscale-rs backend: a node is a [`tailscale::Device`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use tailscale::config::{BadFormatBehavior, load_key_file};
use tailscale::{AuthState, Config, Device, NodeInfo};
use tokio::sync::{Mutex, mpsc};
use tracing::{debug, info, warn};

use crate::{Listener, Node, NodeConfig, Peer, Stream, Tailnet, TailnetError, Target, logout};

/// Joins nodes with tailscale-rs.
#[derive(Clone, Debug, Default)]
pub struct TailscaleRs;

#[async_trait::async_trait]
impl Tailnet for TailscaleRs {
    async fn join(
        &self,
        config: NodeConfig,
        auth_key: Option<String>,
    ) -> Result<Arc<dyn Node>, TailnetError> {
        ensure_crypto_provider();
        let key_state = load_key_file(&config.key_file, BadFormatBehavior::Error)
            .await
            .map_err(|e| {
                TailnetError::Backend(format!("key file {}: {e}", config.key_file.display()))
            })?;
        let mut rs_config = Config {
            key_state,
            client_name: Some("mondenkind".to_owned()),
            requested_hostname: Some(config.hostname.clone()),
            requested_tags: config.tags.clone(),
            ephemeral: config.ephemeral,
            listen_port: config.udp_port,
            static_endpoints: config.static_endpoints.clone(),
            // A node with static endpoints is one whose own addresses peers cannot reach (a
            // pod's); announcing them would only send peers down a path that does not work.
            announce_local_endpoints: config.static_endpoints.is_empty(),
            ..Config::default()
        };
        if let Some(url) = &config.control_url {
            rs_config.control_server_url = url.clone();
        }
        let device = Device::new(&rs_config, auth_key)
            .await
            .map_err(|e| TailnetError::Backend(e.to_string()))?;
        match device.is_authorized().await {
            Ok(AuthState::Authorized) => {}
            Ok(AuthState::NotAuthorized(url)) => {
                device.shutdown(None).await;
                return Err(TailnetError::NotAuthorized(url.to_string()));
            }
            Err(error) => {
                device.shutdown(None).await;
                return Err(TailnetError::Backend(error.to_string()));
            }
        }
        let node = RsNode {
            hostname: config.hostname,
            device: Mutex::new(Some(device)),
        };
        let (v4, v6) = node.addresses().await?;
        info!(hostname = %node.hostname, %v4, %v6, "joined the tailnet");
        Ok(Arc::new(node))
    }

    async fn leave(&self, config: &NodeConfig) -> Result<(), TailnetError> {
        ensure_crypto_provider();
        match tokio::fs::try_exists(&config.key_file).await {
            Ok(true) => {}
            Ok(false) => {
                debug!(hostname = %config.hostname, "no key file; nothing to leave");
                return Ok(());
            }
            Err(error) => {
                return Err(TailnetError::Backend(format!(
                    "key file {}: {error}",
                    config.key_file.display()
                )));
            }
        }
        let persisted = load_key_file(&config.key_file, BadFormatBehavior::Error)
            .await
            .map_err(|e| {
                TailnetError::Backend(format!("key file {}: {e}", config.key_file.display()))
            })?;
        let control_url = config
            .control_url
            .clone()
            .unwrap_or_else(|| ts_control::DEFAULT_CONTROL_SERVER.clone());
        let standing = logout::expire(&control_url, &config.hostname, &persisted).await?;
        match standing {
            logout::Standing::Unknown => {
                info!(hostname = %config.hostname, "left the tailnet; the device is gone");
            }
            logout::Standing::Expired => {
                info!(
                    hostname = %config.hostname,
                    "left the tailnet; the device stays listed with an expired key until forgotten"
                );
            }
            logout::Standing::Registered => {
                return Err(TailnetError::Backend(
                    "the coordination server kept the node registered".to_owned(),
                ));
            }
        }
        match tokio::fs::remove_file(&config.key_file).await {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(TailnetError::Backend(format!(
                "removing key file {}: {error}",
                config.key_file.display()
            ))),
        }
    }
}

struct RsNode {
    hostname: String,
    /// Taken on shutdown.
    device: Mutex<Option<Device>>,
}

impl RsNode {
    async fn with_device<T>(
        &self,
        f: impl AsyncFnOnce(&Device) -> Result<T, tailscale::Error>,
    ) -> Result<T, TailnetError> {
        let guard = self.device.lock().await;
        let device = guard.as_ref().ok_or(TailnetError::Closed)?;
        f(device)
            .await
            .map_err(|e| TailnetError::Backend(e.to_string()))
    }
}

fn peer_of(node: NodeInfo) -> Peer {
    Peer {
        fqdn: node.fqdn_opt(false),
        hostname: node.hostname,
        tags: node.tags,
        ipv4: node.tailnet_address.ipv4.addr(),
        ipv6: node.tailnet_address.ipv6.addr(),
    }
}

#[async_trait::async_trait]
impl Node for RsNode {
    fn hostname(&self) -> &str {
        &self.hostname
    }

    async fn addresses(&self) -> Result<(Ipv4Addr, Ipv6Addr), TailnetError> {
        self.with_device(async |device| Ok((device.ipv4_addr().await?, device.ipv6_addr().await?)))
            .await
    }

    async fn listen(&self, port: u16) -> Result<Box<dyn Listener>, TailnetError> {
        let (v4, v6) = self.addresses().await?;
        let (listener_v4, listener_v6) = self
            .with_device(async |device| {
                Ok((
                    device.tcp_listen(SocketAddr::new(v4.into(), port)).await?,
                    device.tcp_listen(SocketAddr::new(v6.into(), port)).await?,
                ))
            })
            .await?;
        // Each listener feeds one channel; accept reads from it, whichever family.
        let (sender, receiver) = mpsc::channel(16);
        for listener in [listener_v4, listener_v6] {
            let sender = sender.clone();
            let hostname = self.hostname.clone();
            tokio::spawn(async move {
                loop {
                    match listener.accept().await {
                        Ok(stream) => {
                            let from = stream.remote_addr();
                            debug!(%hostname, port, %from, "accepted");
                            if sender
                                .send((Box::pin(stream) as Stream, from))
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        Err(error) => {
                            warn!(%hostname, port, %error, "listener failed");
                            return;
                        }
                    }
                }
            });
        }
        Ok(Box::new(RsListener {
            port,
            incoming: Mutex::new(receiver),
        }))
    }

    async fn connect(&self, target: &Target, port: u16) -> Result<Stream, TailnetError> {
        let address = match target {
            Target::Address(address) => *address,
            Target::Name(name) => self
                .resolve(name)
                .await?
                .ok_or_else(|| TailnetError::UnknownPeer(name.clone()))?
                .ipv4
                .into(),
        };
        let stream = self
            .with_device(async |device| device.tcp_connect(SocketAddr::new(address, port)).await)
            .await?;
        debug!(hostname = %self.hostname, %address, port, "connected");
        Ok(Box::pin(stream))
    }

    async fn peer(&self, address: IpAddr) -> Result<Option<Peer>, TailnetError> {
        self.with_device(async |device| device.peer_by_tailnet_ip(address).await)
            .await
            .map(|node| node.map(peer_of))
    }

    async fn resolve(&self, name: &str) -> Result<Option<Peer>, TailnetError> {
        self.with_device(async |device| device.peer_by_name(name).await)
            .await
            .map(|node| node.map(peer_of))
    }

    async fn shutdown(&self) {
        if let Some(device) = self.device.lock().await.take() {
            device
                .shutdown(Some(std::time::Duration::from_secs(5)))
                .await;
            info!(hostname = %self.hostname, "stopped the node");
        }
    }
}

struct RsListener {
    port: u16,
    incoming: Mutex<mpsc::Receiver<(Stream, SocketAddr)>>,
}

#[async_trait::async_trait]
impl Listener for RsListener {
    fn port(&self) -> u16 {
        self.port
    }

    async fn accept(&self) -> Result<(Stream, SocketAddr), TailnetError> {
        self.incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or(TailnetError::Closed)
    }
}

/// Makes `ring` the process-level rustls provider when none is chosen yet.
///
/// tailscale-rs builds its TLS configurations without naming a provider, and it enables
/// `aws-lc-rs`, so a process that also enables `ring` (as this workspace does) must choose
/// one before the first connection or rustls panics. Choosing twice is harmless: the second
/// attempt fails and is ignored.
pub fn ensure_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}
