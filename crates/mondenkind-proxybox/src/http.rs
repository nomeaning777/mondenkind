//! HTTP(S) proxy access control: connects only to the names the policy allows an environment to
//! reach, at addresses resolved through the same safeguards as the DNS server.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use mondenkind_dns::Resolver;
use mondenkind_http::{
    ConnectHandler, Connection, Interception, Rejection, RequestHandler, StatusCode, Target,
    TargetKind,
};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

use crate::access::{
    Access, AccessDenied, ConnectionMode, SharedPolicy, authorize_connection, authorize_request,
};
use crate::resolve::resolve_public;

/// The only port a `CONNECT` may target: the proxy carries HTTPS, not arbitrary TCP.
pub const HTTPS_PORT: u16 = 443;
/// The only port a plain HTTP request may target.
pub const HTTP_PORT: u16 = 80;

/// Opens TCP connections. Replaceable so that tests can redirect connections.
pub trait Dial: Send + Sync + 'static {
    fn dial(&self, address: SocketAddr) -> impl Future<Output = std::io::Result<TcpStream>> + Send;
}

/// How long [`TcpDial`] waits for one address to accept, unless configured.
pub const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Connects with [`TcpStream::connect`], giving up on an address after a timeout.
///
/// Without the timeout an address that drops packets would hold the client for the kernel's
/// SYN retries, minutes, before the next address is tried.
#[derive(Clone, Copy, Debug)]
pub struct TcpDial {
    timeout: Duration,
}

impl Default for TcpDial {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_DIAL_TIMEOUT,
        }
    }
}

impl TcpDial {
    pub fn with_timeout(timeout: Duration) -> Self {
        Self { timeout }
    }
}

impl Dial for TcpDial {
    async fn dial(&self, address: SocketAddr) -> std::io::Result<TcpStream> {
        match tokio::time::timeout(self.timeout, TcpStream::connect(address)).await {
            Ok(result) => result,
            Err(_elapsed) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("no answer from {address} within {:?}", self.timeout),
            )),
        }
    }
}

/// A [`ConnectHandler`] that consults the policy and resolves names before connecting.
pub struct PolicyConnectHandler<R, D = TcpDial> {
    policy: SharedPolicy,
    resolver: R,
    dial: D,
    /// How hosts with limited access are looked into. Without it they cannot be reached.
    interception: Option<Interception>,
}

impl<R: Resolver> PolicyConnectHandler<R> {
    pub fn new(policy: SharedPolicy, resolver: R) -> Self {
        Self::with_dial(policy, resolver, TcpDial::default())
    }
}

/// What the policy decided about a connection: the access, and whether to look inside.
struct Authorized {
    access: Access,
    interception: Option<Interception>,
}

impl<R: Resolver, D: Dial> PolicyConnectHandler<R, D> {
    pub fn with_dial(policy: SharedPolicy, resolver: R, dial: D) -> Self {
        Self {
            policy,
            resolver,
            dial,
            interception: None,
        }
    }

    /// Intercepts connections to hosts with limited access, presenting certificates from `tls`
    /// and checking each request against the policy.
    pub fn with_tls(mut self, tls: Arc<rustls::ServerConfig>) -> Self {
        self.interception = Some(Interception {
            tls,
            requests: Arc::new(PolicyRequestHandler {
                policy: self.policy.clone(),
            }),
        });
        self
    }

    fn authorize(&self, target: &Target) -> Result<Authorized, Rejection> {
        let peer = target.peer;
        let host = &target.host;
        let allowed_port = match target.kind {
            TargetKind::Tunnel => HTTPS_PORT,
            TargetKind::Http => HTTP_PORT,
        };
        if target.port != allowed_port {
            info!(%peer, %host, port = target.port, kind = ?target.kind, "rejected: port is not {allowed_port}");
            return Err(forbidden(format!("only port {allowed_port} is allowed")));
        }
        if host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok() {
            info!(%peer, %host, "rejected: IP literal");
            return Err(forbidden("connect by name, not by address"));
        }
        match authorize_connection(&self.policy, peer.ip(), host) {
            Ok(ConnectionMode::Tunnel(access)) => {
                debug!(
                    environment = %access.environment,
                    %peer,
                    name = %access.name,
                    provenance = ?access.grant.provenance,
                    "allowed"
                );
                Ok(Authorized {
                    access,
                    interception: None,
                })
            }
            // Limited grants need the requests to be checked, which takes interception.
            Ok(ConnectionMode::Intercept(access)) => match &self.interception {
                Some(interception) => {
                    debug!(environment = %access.environment, %peer, name = %access.name, "allowed with limits; intercepting");
                    Ok(Authorized {
                        access,
                        interception: Some(interception.clone()),
                    })
                }
                None => {
                    info!(environment = %access.environment, %peer, name = %access.name, "rejected: only limited access is granted and interception is not configured");
                    Err(forbidden(
                        "only limited access is granted to this host and interception is not configured",
                    ))
                }
            },
            Err(denied @ AccessDenied::UnknownEnvironment) => {
                warn!(%peer, %host, "rejected: {denied}");
                Err(forbidden(denied.to_string()))
            }
            Err(denied) => {
                info!(%peer, %host, "rejected: {denied}");
                Err(forbidden(denied.to_string()))
            }
        }
    }
}

impl<R: Resolver, D: Dial> ConnectHandler for PolicyConnectHandler<R, D> {
    async fn connect(&self, target: Target) -> Result<Connection, Rejection> {
        let Authorized {
            access,
            interception,
        } = self.authorize(&target)?;
        let environment = &access.environment;
        let name = &access.name;

        let addresses = resolve_public(&self.resolver, name)
            .await
            .map_err(|error| {
                warn!(%environment, %name, %error, "rejected: name resolution failed");
                bad_gateway("name resolution failed")
            })?;

        let mut last_error = None;
        for address in addresses {
            match self.dial.dial(SocketAddr::new(address, target.port)).await {
                Ok(stream) => {
                    debug!(%environment, %name, %address, "connected");
                    return Ok(match interception {
                        None => Connection::Tunnel(stream),
                        Some(interception) => Connection::Intercept {
                            upstream: stream,
                            interception,
                        },
                    });
                }
                Err(error) => {
                    debug!(%environment, %name, %address, %error, "connection attempt failed");
                    last_error = Some(error);
                }
            }
        }
        warn!(%environment, %name, error = ?last_error, "rejected: could not connect");
        Err(bad_gateway("could not connect"))
    }
}

/// Checks each request of an intercepted connection against the policy.
///
/// The connection was allowed because some limited grant covers the host; each request must
/// be covered by one too, in method and path. This is the access log of limited access.
pub struct PolicyRequestHandler {
    policy: SharedPolicy,
}

impl RequestHandler for PolicyRequestHandler {
    fn inspect(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &mut http::request::Parts,
    ) -> Result<(), Rejection> {
        let method = request.method.as_str();
        let path = request.uri.path();
        match authorize_request(&self.policy, peer.ip(), host, method, path) {
            Ok(access) => {
                info!(
                    environment = %access.environment,
                    %peer,
                    name = %access.name,
                    method,
                    path,
                    provenance = ?access.grant.provenance,
                    "allowed"
                );
                Ok(())
            }
            Err(denied @ AccessDenied::UnknownEnvironment) => {
                warn!(%peer, %host, method, path, "rejected: {denied}");
                Err(forbidden(denied.to_string()))
            }
            Err(denied) => {
                info!(%peer, %host, method, path, "rejected: {denied}");
                Err(forbidden(format!(
                    "{method} {path} on {host} is not allowed: {denied}"
                )))
            }
        }
    }
}

fn forbidden(reason: impl Into<String>) -> Rejection {
    Rejection::new(StatusCode::FORBIDDEN, reason)
}

fn bad_gateway(reason: impl Into<String>) -> Rejection {
    Rejection::new(StatusCode::BAD_GATEWAY, reason)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};

    use hickory_proto::rr::RecordType;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::access::tests::{DEV_IP, STRANGER_IP, policy};
    use crate::resolve::tests::{Failed, FakeResolver, a, answer};

    #[tokio::test]
    async fn dialing_gives_up_after_the_timeout() {
        // TEST-NET-1 is never routed; the SYN goes unanswered (or is refused outright).
        let dial = TcpDial::with_timeout(Duration::from_millis(200));
        let started = tokio::time::Instant::now();
        let error = dial
            .dial("192.0.2.1:443".parse().unwrap())
            .await
            .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(5), "{error}");
    }

    const PUBLIC: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
    const PUBLIC_2: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 35);

    /// Dial that connects every address to one loopback listener, recording what was asked.
    struct Redirect {
        to: SocketAddr,
        fail: Vec<IpAddr>,
        seen: Arc<Mutex<Vec<SocketAddr>>>,
    }

    impl Dial for Redirect {
        async fn dial(&self, address: SocketAddr) -> std::io::Result<TcpStream> {
            self.seen.lock().unwrap().push(address);
            if self.fail.contains(&address.ip()) {
                return Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
            }
            TcpStream::connect(self.to).await
        }
    }

    struct Fixture {
        handler: PolicyConnectHandler<FakeResolver, Redirect>,
        listener: TcpListener,
        dialed: Arc<Mutex<Vec<SocketAddr>>>,
    }

    async fn fixture(
        a_answer: Result<mondenkind_dns::QueryResponse, Failed>,
        fail: Vec<IpAddr>,
    ) -> Fixture {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dialed = Arc::new(Mutex::new(Vec::new()));
        let dial = Redirect {
            to: listener.local_addr().unwrap(),
            fail,
            seen: dialed.clone(),
        };
        let resolver = FakeResolver::new([(RecordType::A, a_answer)]);
        Fixture {
            handler: PolicyConnectHandler::with_dial(policy(), resolver, dial),
            listener,
            dialed,
        }
    }

    fn target(peer: Ipv4Addr, host: &str, port: u16) -> Target {
        Target {
            peer: SocketAddr::from((peer, 40000)),
            host: host.to_owned(),
            port,
            kind: if port == 80 {
                TargetKind::Http
            } else {
                TargetKind::Tunnel
            },
        }
    }

    #[tokio::test]
    async fn limited_hosts_are_intercepted_once_tls_is_configured() {
        let f = fixture(Ok(answer(vec![a("api.example.org.", PUBLIC)])), vec![]).await;
        let rejection = f
            .handler
            .connect(target(DEV_IP, "api.example.org", 443))
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::FORBIDDEN);
        assert!(
            rejection.reason.contains("not configured"),
            "{}",
            rejection.reason
        );
        assert!(f.dialed.lock().unwrap().is_empty());

        let tls = Arc::new(mondenkind_tls::Authority::ephemeral().unwrap())
            .server_config()
            .unwrap();
        let handler = f.handler.with_tls(tls);
        let connection = handler
            .connect(target(DEV_IP, "api.example.org", 443))
            .await
            .unwrap();
        assert!(
            matches!(connection, Connection::Intercept { .. }),
            "{connection:?}"
        );
        let (_accepted, _) = f.listener.accept().await.unwrap();
        // Hosts allowed as a whole are still tunnelled.
        let connection = handler
            .connect(target(DEV_IP, "www.example.com", 443))
            .await
            .unwrap();
        assert!(
            matches!(connection, Connection::Tunnel(_)),
            "{connection:?}"
        );
    }

    #[test]
    fn intercepted_requests_are_checked_one_by_one() {
        let handler = PolicyRequestHandler { policy: policy() };
        let peer = SocketAddr::from((DEV_IP, 40000));
        let parts = |method: &str, uri: &str| {
            http::Request::builder()
                .method(method)
                .uri(uri)
                .body(())
                .unwrap()
                .into_parts()
                .0
        };
        handler
            .inspect(
                peer,
                "api.example.org",
                &mut parts("GET", "/v1/items?page=2"),
            )
            .unwrap();
        handler
            .inspect(peer, "www.example.com", &mut parts("DELETE", "/anything"))
            .unwrap();
        for (method, uri) in [("POST", "/v1/items"), ("GET", "/v2/items"), ("GET", "/")] {
            let rejection = handler
                .inspect(peer, "api.example.org", &mut parts(method, uri))
                .unwrap_err();
            assert_eq!(rejection.status, StatusCode::FORBIDDEN, "{method} {uri}");
            assert_eq!(
                rejection.reason,
                format!("{method} {uri} on api.example.org is not allowed: no matching grant")
            );
        }
        let stranger = SocketAddr::from((STRANGER_IP, 40000));
        let rejection = handler
            .inspect(stranger, "api.example.org", &mut parts("GET", "/v1/items"))
            .unwrap_err();
        assert_eq!(rejection.reason, "unknown environment");
    }

    #[tokio::test]
    async fn allowed_names_are_resolved_and_connected() {
        let f = fixture(Ok(answer(vec![a("www.example.com.", PUBLIC)])), vec![]).await;

        let mut stream = f
            .handler
            .connect(target(DEV_IP, "WWW.example.com", 443))
            .await
            .unwrap()
            .into_upstream();
        let (mut accepted, _) = f.listener.accept().await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0; 4];
        accepted.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        assert_eq!(
            *f.dialed.lock().unwrap(),
            vec![SocketAddr::from((PUBLIC, 443))]
        );
        let seen = f.handler.resolver.seen.lock().unwrap();
        assert!(seen.iter().all(|q| q.name.to_ascii() == "www.example.com."));
    }

    #[tokio::test]
    async fn addresses_are_tried_in_order_until_one_connects() {
        let f = fixture(
            Ok(answer(vec![
                a("www.example.com.", PUBLIC),
                a("www.example.com.", PUBLIC_2),
            ])),
            vec![PUBLIC.into()],
        )
        .await;

        f.handler
            .connect(target(DEV_IP, "www.example.com", 443))
            .await
            .unwrap()
            .into_upstream();

        assert_eq!(
            *f.dialed.lock().unwrap(),
            vec![
                SocketAddr::from((PUBLIC, 443)),
                SocketAddr::from((PUBLIC_2, 443))
            ]
        );
    }

    #[tokio::test]
    async fn every_address_failing_is_a_bad_gateway() {
        let f = fixture(
            Ok(answer(vec![a("www.example.com.", PUBLIC)])),
            vec![PUBLIC.into()],
        )
        .await;

        let rejection = f
            .handler
            .connect(target(DEV_IP, "www.example.com", 443))
            .await
            .unwrap_err();

        assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn resolution_failures_are_a_bad_gateway() {
        for a_answer in [
            Err(Failed),
            Ok(answer(vec![])),
            Ok(answer(vec![a(
                "www.example.com.",
                Ipv4Addr::new(10, 0, 0, 1),
            )])),
        ] {
            let f = fixture(a_answer, vec![]).await;
            let rejection = f
                .handler
                .connect(target(DEV_IP, "www.example.com", 443))
                .await
                .unwrap_err();
            assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
            assert!(f.dialed.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn policy_denials_are_forbidden_before_resolving() {
        for (peer, host) in [
            (DEV_IP, "example.org"),
            (STRANGER_IP, "www.example.com"),
            (DEV_IP, "bad host"),
        ] {
            let f = fixture(Ok(answer(vec![a("www.example.com.", PUBLIC)])), vec![]).await;
            let rejection = f
                .handler
                .connect(target(peer, host, 443))
                .await
                .unwrap_err();
            assert_eq!(rejection.status, StatusCode::FORBIDDEN, "{host}");
            assert!(f.handler.resolver.seen.lock().unwrap().is_empty(), "{host}");
        }
    }

    #[tokio::test]
    async fn plain_http_connects_to_port_80() {
        let f = fixture(Ok(answer(vec![a("www.example.com.", PUBLIC)])), vec![]).await;

        f.handler
            .connect(target(DEV_IP, "www.example.com", 80))
            .await
            .unwrap()
            .into_upstream();

        assert_eq!(
            *f.dialed.lock().unwrap(),
            vec![SocketAddr::from((PUBLIC, 80))]
        );
    }

    #[tokio::test]
    async fn other_ports_and_ip_literals_are_forbidden() {
        let mut cases = vec![
            target(DEV_IP, "www.example.com", 22),
            target(DEV_IP, "93.184.216.34", 443),
            target(DEV_IP, "[2606:2800:220:1:248:1893:25c8:1946]", 443),
        ];
        // The port must match the kind: no tunnels to 80, no plain HTTP to 443 or 8080.
        cases.push(Target {
            kind: TargetKind::Tunnel,
            ..target(DEV_IP, "www.example.com", 80)
        });
        cases.push(Target {
            kind: TargetKind::Http,
            ..target(DEV_IP, "www.example.com", 443)
        });
        cases.push(Target {
            kind: TargetKind::Http,
            ..target(DEV_IP, "www.example.com", 8080)
        });
        for case in cases {
            let f = fixture(Ok(answer(vec![a("www.example.com.", PUBLIC)])), vec![]).await;
            let rejection = f.handler.connect(case.clone()).await.unwrap_err();
            assert_eq!(rejection.status, StatusCode::FORBIDDEN, "{case:?}");
            assert!(
                f.handler.resolver.seen.lock().unwrap().is_empty(),
                "{case:?}"
            );
        }
    }
}
