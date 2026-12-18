//! Ports of ProxyBox's own that lead into environments (`[[forward]]`): for whoever runs
//! ProxyBox next to them, on one machine, to log in to an environment over SSH, say.
//!
//! The bytes pass as they are. ProxyBox checks nobody who connects: whoever reaches the port
//! is let through to the address, where the environment's own sshd decides. So the port
//! belongs where only its operator reaches it, such as one Docker publishes on the host's
//! loopback. One thing is checked on every connection: that it is made by no environment, or
//! one could reach another here without a permission set that says so
//! (`docs/environments.md`).

use std::net::SocketAddr;

use tokio::net::{TcpListener, TcpStream};
use tracing::{info, warn};

use crate::state::{SharedPolicy, read};

/// Why a connection is not led on.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
enum Refusal {
    #[error("it is made by the environment {0}, and these ports are not for environments")]
    FromEnvironment(String),
    #[error("{0} is no environment's address now")]
    NoEnvironment(SocketAddr),
}

/// The environment at `to`, for a connection from `peer`.
fn admit(policy: &SharedPolicy, peer: SocketAddr, to: SocketAddr) -> Result<String, Refusal> {
    let policy = read(policy);
    if let Some(environment) = policy.identify(peer.ip()) {
        return Err(Refusal::FromEnvironment(environment.id.to_string()));
    }
    policy
        .identify(to.ip())
        .map(|environment| environment.id.to_string())
        .ok_or(Refusal::NoEnvironment(to))
}

/// Accepts connections on `listener` and leads each to `to`, while that is the address of an
/// environment the definitions have.
pub async fn serve(
    listener: TcpListener,
    to: SocketAddr,
    policy: SharedPolicy,
) -> std::io::Result<()> {
    let port = listener.local_addr()?.port();
    loop {
        let (mut stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                // Out of file descriptors, or a connection gone before it was taken: the
                // port stays open.
                warn!(port, %error, "accepting on the forward failed");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let policy = policy.clone();
        tokio::spawn(async move {
            let environment = match admit(&policy, peer, to) {
                Ok(environment) => environment,
                Err(refusal) => {
                    info!(port, %peer, "refused: {refusal}");
                    return;
                }
            };
            let outcome = match TcpStream::connect(to).await {
                Ok(mut inside) => {
                    info!(%environment, port, %peer, %to, "forwarding into the environment");
                    tokio::io::copy_bidirectional(&mut stream, &mut inside).await
                }
                Err(error) => Err(error),
            };
            match outcome {
                Ok((inbound, outbound)) => {
                    info!(%environment, port, %peer, %to, inbound, outbound, "forwarded");
                }
                Err(error) => {
                    warn!(%environment, port, %peer, %to, %error, "forwarding failed");
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::definitions::DefinitionsFile;

    /// Definitions with one environment, `dev`, at `address`.
    fn policy(address: &str) -> SharedPolicy {
        let definitions = DefinitionsFile::parse(&format!(
            "[users.local]\n[environments.dev]\nowner = \"user:local\"\naddresses = [\"{address}\"]\n"
        ))
        .unwrap()
        .into_definitions()
        .unwrap();
        crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions)
    }

    async fn forwarding(policy: SharedPolicy, to: SocketAddr) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, to, policy));
        address
    }

    /// Something inside an environment that says hello to whoever connects.
    async fn greeting(address: &str) -> SocketAddr {
        let listener = TcpListener::bind(address).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.write_all(b"SSH-2.0-inside\r\n").await.unwrap();
            }
        });
        address
    }

    async fn heard(address: SocketAddr) -> String {
        let mut stream = TcpStream::connect(address).await.unwrap();
        let mut text = String::new();
        // A connection cut off may end in a reset.
        let _ = stream.read_to_string(&mut text).await;
        text
    }

    #[tokio::test]
    async fn a_port_leads_into_the_environment_and_nowhere_else() {
        // The environment is 127.0.0.2; the test connects from 127.0.0.1.
        let inside = greeting("127.0.0.2:0").await;
        let port = forwarding(policy("127.0.0.2/32"), inside).await;
        assert_eq!(heard(port).await, "SSH-2.0-inside\r\n");

        // The same address, once no environment has it.
        let port = forwarding(policy("127.0.0.3/32"), inside).await;
        assert_eq!(heard(port).await, "");
    }

    #[tokio::test]
    async fn an_environment_does_not_get_through() {
        // The test's own address is the environment's here.
        let inside = greeting("127.0.0.1:0").await;
        let port = forwarding(policy("127.0.0.0/8"), inside).await;
        assert_eq!(heard(port).await, "");
    }
}
