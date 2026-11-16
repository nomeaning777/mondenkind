//! HTTP(S) proxy access control: connects only to the names the policy allows an environment to
//! reach, at addresses resolved through the same safeguards as the DNS server.

use futures_util::{StreamExt, stream::FuturesUnordered};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use http::header::{HeaderName, HeaderValue};
use jiff::Timestamp;
use mondenkind_core::{
    DomainName, EnvironmentDecision, EnvironmentDenied, EnvironmentId, InjectWhen, Injected,
    Injection, JwtAudience, JwtDenied, JwtIdentity, JwtInjected, Principal, SecretRef,
};
use mondenkind_dns::Resolver;
use mondenkind_http::{
    ConnectHandler, Connection, DialFuture, Inspection, Interception, OriginDialer, Rejection,
    RequestHandler, StatusCode, Target, TargetKind, UpstreamFailure, UpstreamStream,
    upstream_stream,
};
use mondenkind_store::github::Installation;
use mondenkind_store::{SecretKind, SecretSpec};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

use crate::access::{
    Access, AccessDenied, ConnectionMode, SharedPolicy, authorize_connection, authorize_request,
    authorize_tcp,
};
use crate::addresses::{self, SharedAddressBook};
use crate::github::Minter;
use mondenkind_dns::ResponseCode;

use crate::env_log::{EnvLog, Event, Subject, What};
use crate::environment_names::{EnvironmentNames, Named};
use crate::gcp::{Gcp, Pinning};
use crate::jwt::Jwt;
use crate::private_names::PrivateNames;
use crate::resolve::{ResolveError, resolve_public};
use crate::secrets;
use crate::state::read;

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

/// How long a pending connection attempt gets to itself before the next address is tried
/// alongside it.
pub const ATTEMPT_STAGGER: Duration = Duration::from_millis(300);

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
    /// How origins are reached once the policy allows them.
    origins: Arc<Origins<R, D>>,
    /// How hosts with limited access are looked into. Without it they cannot be reached.
    interception: Option<Interception>,
    /// The addresses the DNS hands out for names granted over raw TCP: a connection to one
    /// is a connection to its name.
    tcp_addresses: Option<SharedAddressBook>,
    /// Where what became of the environments' attempts is noted, for them to read.
    env_log: Arc<EnvLog>,
    /// Google's credentials, pinned on the hosts the grants name.
    pinning: Arc<Pinning>,
    /// Signs the tokens `jwt` grants put into requests; none when ProxyBox issues none.
    jwt: Option<Arc<Jwt>>,
    /// The names environments have for one another: a connection to one is a connection
    /// into that environment, decided for it and led to where its definition says.
    environment_names: EnvironmentNames,
}

/// How ProxyBox reaches origins by name: the safeguarded resolver and the host's network for
/// public names, its tailnet node for the names that live there. Shared by the connect
/// handlers and by whatever else talks to an origin on ProxyBox's behalf (the GitHub token
/// minter), so that all of them take the same roads.
///
/// An environment is no origin. Its name is refused here, and a connection into it goes
/// to an address the policy gave, by [`dial_environment`](Self::dial_environment).
pub struct Origins<R, D = TcpDial> {
    resolver: R,
    dial: D,
    /// Names that live on the tailnet: connected to from ProxyBox's node, which resolves
    /// them there, rather than from the host's network.
    private: Option<Arc<PrivateNames>>,
    /// The names environments have for one another, none of which is a host to resolve.
    environment_names: EnvironmentNames,
}

impl<R: Resolver> Origins<R> {
    pub fn new(resolver: R) -> Self {
        Self::with_dial(resolver, TcpDial::default())
    }
}

impl<R: Resolver, D: Dial> Origins<R, D> {
    pub fn with_dial(resolver: R, dial: D) -> Self {
        Self {
            resolver,
            dial,
            private: None,
            environment_names: EnvironmentNames::default(),
        }
    }

    /// Reaches the names that live on the tailnet from its node.
    pub fn with_private(mut self, names: Arc<PrivateNames>) -> Self {
        self.private = Some(names);
        self
    }

    /// Names environments under `names` rather than under the default domain.
    pub fn with_environment_names(mut self, names: EnvironmentNames) -> Self {
        self.environment_names = names;
        self
    }
}

impl<R: Resolver, D: Dial> OriginDialer for Origins<R, D> {
    fn dial<'a>(&'a self, host: &'a str, port: u16) -> DialFuture<'a> {
        Box::pin(async move {
            let name = DomainName::parse(host).map_err(|error| {
                warn!(%host, %error, "rejected: malformed name");
                bad_gateway("malformed name")
            })?;
            self.dial_name(&name, port)
                .await
                .map_err(|error| error.rejection())
        })
    }
}

/// Why an origin could not be reached once the policy allowed it.
#[derive(Debug)]
pub enum DialError {
    /// The name could not be resolved to public addresses.
    Resolution(ResolveError),
    /// Every address failed to connect.
    Unreachable,
    /// The node could not connect over the tailnet, or not in time.
    Tailnet,
    /// The environment the connection was for did not accept it.
    Environment,
    /// The name is another environment's, which is not reached as a host.
    EnvironmentName,
}

impl DialError {
    /// What the client is told: a bad gateway, in a few words; for an environment's name
    /// asked for as a host, that it is not one.
    pub fn rejection(&self) -> Rejection {
        match self {
            DialError::Resolution(_) => bad_gateway("name resolution failed"),
            DialError::Unreachable | DialError::Tailnet => bad_gateway("could not connect"),
            DialError::Environment => bad_gateway("the environment did not accept the connection"),
            DialError::EnvironmentName => {
                forbidden("the name is another environment's, which is not reached as a host")
            }
        }
    }

    /// What the environment's log says about it: a failure, with what to do about it, except
    /// for a name that resolves to a private address, which ProxyBox refuses to reach.
    fn event(&self, what: What, subject: Subject) -> Event {
        const NOT_PERMISSION: &str = "the host did not answer; not a matter of permission: try again later, or tell the user";
        match self {
            DialError::Resolution(ResolveError::Negative {
                rcode: ResponseCode::NXDomain,
                ..
            }) => Event::failed(what, subject, "name does not exist").advice("check the name"),
            DialError::Resolution(
                ResolveError::Negative { .. } | ResolveError::NoAddress { .. },
            ) => Event::failed(what, subject, "name has no address").advice("check the name"),
            DialError::Resolution(ResolveError::NonPublic { .. }) => {
                Event::refused(what, subject, "resolves to a private address")
                    .advice("hosts on private networks are not reached this way")
            }
            DialError::Resolution(ResolveError::Upstream(_)) => {
                Event::failed(what, subject, "name resolution failed")
                    .advice("ProxyBox's resolver did not answer; try again later")
            }
            DialError::Unreachable => {
                Event::failed(what, subject, "could not connect").advice(NOT_PERMISSION)
            }
            DialError::Tailnet => {
                Event::failed(what, subject, "could not connect over the tailnet")
                    .advice(NOT_PERMISSION)
            }
            DialError::Environment => Event::failed(
                what,
                subject,
                "the environment did not accept the connection",
            )
            .advice(
                "not a matter of permission: the program inside it may not be listening on that port, or only on its loopback address; tell the user",
            ),
            DialError::EnvironmentName => Event::refused(
                what,
                subject,
                "another environment's name, which is not reached as a host",
            )
            .advice(
                "an environment is reached through a permission set that reaches it, on a port it opens; tell the user",
            ),
        }
    }
}

impl<R: Resolver> PolicyConnectHandler<R> {
    pub fn new(policy: SharedPolicy, resolver: R) -> Self {
        Self::with_origins(policy, Arc::new(Origins::new(resolver)))
    }
}

/// What the policy decided about a connection: the access, whether to look inside, and
/// which way it goes on.
struct Authorized {
    access: Access,
    interception: Option<Interception>,
    road: Road,
}

/// Which way an allowed connection goes on.
enum Road {
    /// To the host of the name: resolved, or reached from the tailnet's node.
    Host,
    /// Into another environment, to the address its definition says for the port.
    Environment {
        other: EnvironmentId,
        to: SocketAddr,
    },
}

impl<R: Resolver, D: Dial> PolicyConnectHandler<R, D> {
    pub fn with_dial(policy: SharedPolicy, resolver: R, dial: D) -> Self {
        Self::with_origins(policy, Arc::new(Origins::with_dial(resolver, dial)))
    }

    /// A handler that reaches origins through `origins`, shared with whoever else does.
    pub fn with_origins(policy: SharedPolicy, origins: Arc<Origins<R, D>>) -> Self {
        Self {
            policy,
            origins,
            interception: None,
            tcp_addresses: None,
            env_log: Arc::new(EnvLog::new()),
            pinning: Arc::new(Pinning::new(None)),
            jwt: None,
            environment_names: EnvironmentNames::default(),
        }
    }

    /// Names environments under `names` rather than under the default domain; the origins
    /// are told the same ([`Origins::with_environment_names`]).
    pub fn with_environment_names(mut self, names: EnvironmentNames) -> Self {
        self.environment_names = names;
        self
    }

    /// Reaches the names that live on the tailnet from its node; for tests, where the
    /// origins are the handler's alone.
    #[cfg(test)]
    fn with_private(mut self, names: Arc<PrivateNames>) -> Self {
        let origins = Arc::try_unwrap(self.origins)
            .ok()
            .expect("the origins are the handler's alone");
        self.origins = Arc::new(origins.with_private(names));
        self
    }

    /// Takes connections to addresses from `book` as connections to the names they stand for.
    pub fn with_tcp_addresses(mut self, book: SharedAddressBook) -> Self {
        self.tcp_addresses = Some(book);
        self
    }

    /// Notes what becomes of connections in `log`, the environments' own.
    pub fn with_env_log(mut self, log: Arc<EnvLog>) -> Self {
        self.env_log = log;
        self
    }

    /// Lets the tokens `gcp` issues be exchanged on the pinned hosts.
    pub fn with_gcp(mut self, gcp: Arc<Gcp>) -> Self {
        self.pinning = Arc::new(Pinning::new(Some(gcp)));
        self
    }

    /// Has `jwt` sign the tokens that `jwt` grants put into requests. Before
    /// [`with_tls`](Self::with_tls), which is where requests are looked into.
    pub fn with_jwt(mut self, jwt: Arc<Jwt>) -> Self {
        self.jwt = Some(jwt);
        self
    }

    /// Notes `event` for the environment at `peer`, if the address is one's.
    fn note(&self, peer: IpAddr, event: Event) {
        if let Some(environment) = read(&self.policy).identify(peer) {
            self.env_log.record(&environment.id, event);
        }
    }

    /// The name `host` stands for when it is an address from the book; `host` itself when
    /// it is a name; nothing for any other address, which no grant can cover.
    fn host_name(&self, target: &Target) -> Result<String, Rejection> {
        let (peer, host) = (target.peer, &target.host);
        let Ok(address) = host.trim_matches(['[', ']']).parse::<IpAddr>() else {
            return Ok(host.to_owned());
        };
        let subject = Subject::address(address, Some(target.port));
        if let IpAddr::V4(address) = address
            && let Some(book) = &self.tcp_addresses
        {
            let book = addresses::lock(book);
            if let Some(name) = book.name_of(address) {
                debug!(%peer, %address, %name, "address stands for a name");
                return Ok(name.to_string());
            }
            if book.is_in_range(address) {
                info!(%peer, %host, "rejected: address not handed out for any name");
                self.note(
                    peer.ip(),
                    Event::refused(What::Connect, subject, "address stands for no name")
                        .advice("connect by name, or resolve the name first"),
                );
                return Err(refused(
                    "this address stands for no name; connect by name, or resolve the name first",
                ));
            }
        }
        info!(%peer, %host, "rejected: IP literal");
        self.note(
            peer.ip(),
            Event::refused(What::Connect, subject, "connected by address")
                .advice("connect by name, not by address"),
        );
        Err(refused("connect by name, not by address"))
    }

    /// Intercepts connections to hosts with limited access, presenting certificates from `tls`
    /// and checking each request against the policy; `github` mints the tokens of GitHub
    /// Apps that are injected.
    pub fn with_tls(mut self, tls: Arc<rustls::ServerConfig>, github: Arc<Minter>) -> Self {
        self.interception = Some(Interception {
            tls,
            requests: Arc::new(PolicyRequestHandler {
                policy: self.policy.clone(),
                github,
                env_log: self.env_log.clone(),
                pinning: self.pinning.clone(),
                jwt: self.jwt.clone(),
            }),
        });
        self
    }

    fn authorize(&self, target: &Target) -> Result<Authorized, Rejection> {
        let peer = target.peer;
        let host = &self.host_name(target)?;
        // Whether the client came with an address rather than the name: it then cannot be
        // served certificates for the name, so nothing may be looked into.
        let by_address = *host != target.host;
        // Another environment's name is decided for that environment and by nothing that
        // grants hosts, whatever the port and however the connection came.
        if let Ok(name) = DomainName::parse(host) {
            match self.environment_names.classify(&name) {
                Named::Host => {}
                Named::Environment(other) => {
                    return self.authorize_environment(target, name, Some(other));
                }
                Named::Nothing => return self.authorize_environment(target, name, None),
            }
        }
        let subject = |port| {
            DomainName::parse(host)
                .ok()
                .map(|name| Subject::host(name, port))
        };
        match target.kind {
            // A plain request the proxy forwards: HTTP on its port, nothing else.
            TargetKind::Http if target.port != HTTP_PORT => {
                info!(%peer, %host, port = target.port, "rejected: plain HTTP only on port {HTTP_PORT}");
                if let Some(subject) = subject(Some(target.port)) {
                    self.note(
                        peer.ip(),
                        Event::refused(What::Http, subject, "plain HTTP only on port 80")
                            .advice("use https, or port 80"),
                    );
                }
                return Err(refused(format!("only port {HTTP_PORT} is allowed")));
            }
            TargetKind::Http => {}
            // A tunnel to 443 is HTTPS and gets the HTTP(S) rules; any other port, or 443
            // that no HTTP grant covers, is raw TCP and takes a `tcp` grant.
            TargetKind::Tunnel if target.port != HTTPS_PORT => {
                return self.authorize_tcp(target, host);
            }
            TargetKind::Tunnel => {}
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
                    road: Road::Host,
                })
            }
            // Limited grants need the requests to be checked, which takes interception.
            Ok(ConnectionMode::Intercept(access)) if by_address => {
                info!(environment = %access.environment, %peer, name = %access.name, address = %target.host, "rejected: limited access is looked into, which takes the name");
                self.env_log.record(
                    &access.environment,
                    Event::refused(
                        What::Connect,
                        Subject::host(access.name.clone(), Some(target.port)),
                        "limited access is looked into, which takes the name",
                    )
                    .advice(format!(
                        "connect to {} by name, not by address",
                        access.name
                    )),
                );
                Err(refused(format!(
                    "access to {} is limited and looked into; connect to it by name",
                    access.name
                )))
            }
            Ok(ConnectionMode::Intercept(access)) => match &self.interception {
                Some(interception) => {
                    debug!(environment = %access.environment, %peer, name = %access.name, "allowed with limits; intercepting");
                    Ok(Authorized {
                        access,
                        interception: Some(interception.clone()),
                        road: Road::Host,
                    })
                }
                None => {
                    info!(environment = %access.environment, %peer, name = %access.name, "rejected: only limited access is granted and interception is not configured");
                    self.env_log.record(
                        &access.environment,
                        Event::refused(
                            What::Connect,
                            Subject::host(access.name.clone(), Some(target.port)),
                            "only limited access is granted and interception is not configured",
                        )
                        .advice("ProxyBox is not set up to look into this host's requests; tell the user"),
                    );
                    Err(refused(
                        "only limited access is granted to this host and interception is not configured",
                    ))
                }
            },
            Err(denied @ AccessDenied::UnknownEnvironment) => {
                warn!(%peer, %host, "rejected: {denied}");
                Err(forbidden(denied.to_string()))
            }
            // No HTTP grant: a tunnel to 443 may still be granted as raw TCP.
            Err(AccessDenied::NoMatchingGrant) if target.kind == TargetKind::Tunnel => {
                self.authorize_tcp(target, host)
            }
            Err(denied) => {
                info!(%peer, %host, "rejected: {denied}");
                if let Some(subject) = subject(None) {
                    self.note(
                        peer.ip(),
                        Event::refused(What::Http, subject, "not granted"),
                    );
                }
                Err(refused(denied))
            }
        }
    }

    /// A raw TCP tunnel: allowed when a `tcp` grant covers the host and the port, and never
    /// intercepted, since there is nothing inside to look at.
    fn authorize_tcp(&self, target: &Target, host: &str) -> Result<Authorized, Rejection> {
        let peer = target.peer;
        match authorize_tcp(&self.policy, peer.ip(), host, target.port) {
            Ok(access) => {
                debug!(
                    environment = %access.environment,
                    %peer,
                    name = %access.name,
                    port = target.port,
                    provenance = ?access.grant.provenance,
                    "allowed: raw tcp"
                );
                Ok(Authorized {
                    access,
                    interception: None,
                    road: Road::Host,
                })
            }
            Err(denied @ AccessDenied::UnknownEnvironment) => {
                warn!(%peer, %host, port = target.port, "rejected: {denied}");
                Err(forbidden(denied.to_string()))
            }
            Err(AccessDenied::NoMatchingGrant) => {
                info!(%peer, %host, port = target.port, "rejected: port is not granted");
                if let Ok(name) = DomainName::parse(host) {
                    let reason = if target.port == HTTPS_PORT || target.port == HTTP_PORT {
                        "not granted"
                    } else {
                        "port is not granted"
                    };
                    self.note(
                        peer.ip(),
                        Event::refused(
                            What::Connect,
                            Subject::host(name, Some(target.port)),
                            reason,
                        ),
                    );
                }
                Err(refused(format!(
                    "port {} of {host} is not granted; raw TCP takes a tcp grant for the host and port",
                    target.port
                )))
            }
            Err(denied) => {
                info!(%peer, %host, port = target.port, "rejected: {denied}");
                Err(forbidden(denied.to_string()))
            }
        }
    }
}

impl<R: Resolver, D: Dial> PolicyConnectHandler<R, D> {
    /// Opens the connection the policy allowed, the way it goes on.
    async fn dial_on(
        &self,
        road: &Road,
        name: &DomainName,
        port: u16,
    ) -> Result<UpstreamStream, DialError> {
        match road {
            Road::Host => self.origins.dial_name(name, port).await,
            Road::Environment { to, .. } => self.origins.dial_environment(name, *to).await,
        }
    }

    /// A connection to `name`, which is under the environments' domain: the name of the
    /// environment `other`, or of nothing. Into that environment when a grant of the asking
    /// one covers it, as it is now, and the port, and it opens the port: to the address its
    /// definition says, the bytes passed as they are. Refused otherwise, each way with its
    /// own reason.
    fn authorize_environment(
        &self,
        target: &Target,
        name: DomainName,
        other: Option<EnvironmentId>,
    ) -> Result<Authorized, Rejection> {
        let (peer, port) = (target.peer, target.port);
        let (asking, decision) = {
            let policy = read(&self.policy);
            let Some(asking) = policy.identify(peer.ip()).map(|e| e.id.clone()) else {
                warn!(%peer, %name, port, "rejected: {}", AccessDenied::UnknownEnvironment);
                return Err(forbidden(AccessDenied::UnknownEnvironment.to_string()));
            };
            let decision = other
                .as_ref()
                .map(|other| policy.environment_decision(&asking, other, port, Timestamp::now()));
            (asking, decision)
        };
        let (Some(other), Some(decision)) = (other, decision) else {
            info!(environment = %asking, %peer, %name, port, "rejected: under the environments' domain, and no environment's name");
            let domain = self.environment_names.domain();
            self.env_log.record(
                &asking,
                Event::refused(
                    What::Connect,
                    Subject::host(name.clone(), Some(port)),
                    "no environment's name",
                )
                .advice(format!(
                    "an environment is <its name>.{domain}, and nothing else is under {domain}; check the name"
                )),
            );
            return Err(refused(format!("{name} is no environment's name")));
        };
        let subject = Subject::environment(other.clone(), name.clone(), Some(port));
        let denied = match decision {
            EnvironmentDecision::Allow { grant, to } => {
                // The access log of what goes from one environment into another.
                info!(
                    environment = %asking,
                    %peer,
                    %other,
                    port,
                    %to,
                    provenance = ?grant.provenance,
                    "allowed: into another environment"
                );
                return Ok(Authorized {
                    access: Access {
                        environment: asking,
                        name,
                        grant,
                    },
                    interception: None,
                    road: Road::Environment { other, to },
                });
            }
            EnvironmentDecision::Deny(denied) => denied,
        };
        info!(environment = %asking, %peer, %other, port, "rejected: {denied}");
        let (event, rejection) = match denied {
            EnvironmentDenied::UnknownEnvironment => {
                return Err(forbidden(AccessDenied::UnknownEnvironment.to_string()));
            }
            // Said the same of an environment that is not there: what exists is not told
            // to an environment that could not get to it.
            EnvironmentDenied::NoMatchingGrant => (
                Event::refused(What::Connect, subject, "not granted"),
                refused(format!(
                    "{name} is not granted; another environment is reached with a permission set that reaches it"
                )),
            ),
            EnvironmentDenied::PortNotGranted => (
                Event::refused(What::Connect, subject, "port is not granted"),
                refused(format!("port {port} of {name} is not granted")),
            ),
            EnvironmentDenied::NotThere => (
                Event::failed(What::Connect, subject, "the environment is not there now").advice(
                    "not a matter of permission: it is stopped, or its name has passed to another owner; try again later, or tell the user",
                ),
                bad_gateway(format!("{name}: the environment is not there now")),
            ),
            EnvironmentDenied::NotServed => (
                Event::refused(
                    What::Connect,
                    subject,
                    "the environment does not open this port",
                )
                .advice(
                    "not a matter of your permission: an environment opens to the others the ports its own definition says (`serve`), and this is not one; tell the user",
                ),
                refused(format!(
                    "{name} does not open port {port} to other environments"
                )),
            ),
        };
        self.env_log.record(&asking, event);
        Err(rejection)
    }
}

impl<R: Resolver, D: Dial> Origins<R, D> {
    /// Connects into the environment `name` stands for, to `to`: the address its definition
    /// says, which the policy gave. Over the host's network, where the environments are.
    pub async fn dial_environment(
        &self,
        name: &DomainName,
        to: SocketAddr,
    ) -> Result<UpstreamStream, DialError> {
        match self.dial.dial(to).await {
            Ok(stream) => {
                debug!(%name, %to, "connected into the environment");
                Ok(upstream_stream(stream))
            }
            Err(error) => {
                warn!(%name, %to, %error, "rejected: the environment did not accept the connection");
                Err(DialError::Environment)
            }
        }
    }

    /// Resolves `name` through the safeguarded resolver and connects to the first address
    /// that answers.
    pub async fn dial_name(
        &self,
        name: &DomainName,
        port: u16,
    ) -> Result<UpstreamStream, DialError> {
        // An environment is no host: whoever gets here with one's name got past the policy
        // by a grant for hosts, and no such grant reaches an environment.
        if self.environment_names.classify(name) != Named::Host {
            warn!(%name, port, "rejected: an environment's name asked for as a host");
            return Err(DialError::EnvironmentName);
        }
        if let Some(names) = &self.private
            && names.covers(name).await
        {
            return self.dial_private(names, name, port).await;
        }
        let addresses = resolve_public(&self.resolver, name)
            .await
            .map_err(|error| {
                warn!(%name, %error, "rejected: name resolution failed");
                DialError::Resolution(error)
            })?;
        // Attempts overlap (RFC 8305's idea): the next address is tried when the previous
        // attempt fails, or after a short wait while it is still pending, so that an address
        // that does not answer costs a moment, not its whole timeout. The first connection
        // wins; the others are dropped.
        let mut pending: FuturesUnordered<_> = FuturesUnordered::new();
        let mut remaining = addresses.into_iter();
        let mut errors: Vec<String> = Vec::new();
        let mut start_next = |pending: &mut FuturesUnordered<_>| match remaining.next() {
            Some(address) => {
                let target = SocketAddr::new(address, port);
                pending.push(async move { (target, self.dial.dial(target).await) });
                true
            }
            None => false,
        };
        start_next(&mut pending);
        while !pending.is_empty() {
            let stagger = tokio::time::sleep(ATTEMPT_STAGGER);
            tokio::select! {
                finished = pending.next() => match finished {
                    Some((target, Ok(stream))) => {
                        debug!(%name, address = %target.ip(), port, "connected");
                        return Ok(upstream_stream(stream));
                    }
                    Some((target, Err(error))) => {
                        debug!(%name, address = %target.ip(), %error, "connection attempt failed");
                        errors.push(format!("{}: {error}", target.ip()));
                        start_next(&mut pending);
                    }
                    None => break,
                },
                _ = stagger => {
                    start_next(&mut pending);
                }
            }
        }
        warn!(%name, port, errors = errors.join("; "), "rejected: could not connect");
        Err(DialError::Unreachable)
    }

    /// A name on the tailnet: connected to from ProxyBox's node, which resolves it there;
    /// the addresses are private and stay with the node.
    async fn dial_private(
        &self,
        names: &PrivateNames,
        name: &DomainName,
        port: u16,
    ) -> Result<UpstreamStream, DialError> {
        let target = mondenkind_tailnet::Target::Name(name.to_string());
        let attempt = names.node().connect(&target, port);
        match tokio::time::timeout(DEFAULT_DIAL_TIMEOUT, attempt).await {
            Ok(Ok(stream)) => {
                debug!(%name, port, "connected over the tailnet");
                Ok(upstream_stream(stream))
            }
            Ok(Err(error)) => {
                warn!(%name, port, %error, "rejected: could not connect over the tailnet");
                Err(DialError::Tailnet)
            }
            Err(_elapsed) => {
                warn!(%name, port, "rejected: connection over the tailnet timed out");
                Err(DialError::Tailnet)
            }
        }
    }
}

impl<R: Resolver, D: Dial> ConnectHandler for PolicyConnectHandler<R, D> {
    async fn connect(&self, target: Target) -> Result<Connection, Rejection> {
        let Authorized {
            access,
            interception,
            road,
        } = self.authorize(&target)?;
        let subject = match &road {
            Road::Host => Subject::host(access.name.clone(), Some(target.port)),
            Road::Environment { other, .. } => {
                Subject::environment(other.clone(), access.name.clone(), Some(target.port))
            }
        };
        match interception {
            // The proxy connects to intercepted hosts itself, as requests come, from its pool.
            Some(interception) => {
                self.env_log
                    .record(&access.environment, Event::allowed(What::Connect, subject));
                Ok(Connection::Intercept { interception })
            }
            None => match self.dial_on(&road, &access.name, target.port).await {
                Ok(stream) => {
                    debug!(environment = %access.environment, name = %access.name, "tunnel connected");
                    self.env_log
                        .record(&access.environment, Event::allowed(What::Connect, subject));
                    Ok(Connection::Tunnel(stream))
                }
                Err(error) => {
                    self.env_log
                        .record(&access.environment, error.event(What::Connect, subject));
                    Err(error.rejection())
                }
            },
        }
    }

    async fn dial(&self, host: &str, port: u16) -> Result<UpstreamStream, Rejection> {
        let name = DomainName::parse(host).map_err(|error| {
            warn!(%host, %error, "rejected: malformed name");
            bad_gateway("malformed name")
        })?;
        self.origins
            .dial_name(&name, port)
            .await
            .map_err(|error| error.rejection())
    }
}

/// Checks each request of an intercepted connection against the policy, and puts the secrets
/// the grants inject into it.
///
/// The connection was allowed because some grant covers the host; each request must be
/// covered by one too, in method and path. This is the access log of intercepted hosts.
pub struct PolicyRequestHandler {
    policy: SharedPolicy,
    github: Arc<Minter>,
    /// Where what became of the requests is noted, for the environments to read.
    env_log: Arc<EnvLog>,
    /// Google's credentials, pinned on the hosts the grants name.
    pinning: Arc<Pinning>,
    /// Signs the tokens `jwt` grants put into requests; none when ProxyBox issues none.
    jwt: Option<Arc<Jwt>>,
}

/// How one injected secret's value is to be obtained for a request: decided under the
/// policy lock, carried out after it.
#[derive(Clone, Debug)]
enum Plan {
    /// Read the file.
    File(SecretSpec),
    /// Mint an installation token for the installation the scope's repositories are in, else
    /// for the account the request is about.
    App {
        spec: SecretSpec,
        installation: Installation,
    },
    /// A token acting as the person signed in: the sign-in's own, or narrowed by the scope.
    User {
        user: mondenkind_store::github::GithubUser,
    },
}

impl PolicyRequestHandler {
    /// A successful exchange of Google's credentials whose credential ProxyBox did not learn:
    /// the environment has it, and its next request with it will be refused. Said in the log
    /// and the environment's, so that the refusal is not a riddle.
    fn credential_unlearned(&self, environment: &EnvironmentId, host: &str, reason: &str) {
        warn!(%environment, %host, %reason, "a credential exchanged through ProxyBox was not learned");
        if let Ok(name) = DomainName::parse(host) {
            self.env_log.record(
                environment,
                Event::failed(What::Http, Subject::host(name, None), reason.to_owned()).advice(
                    "requests with the credential it made will be refused; ProxyBox's log has the details, tell the owner",
                ),
            );
        }
    }

    pub fn new(policy: SharedPolicy, github: Arc<Minter>) -> Self {
        Self {
            policy,
            github,
            env_log: Arc::new(EnvLog::new()),
            pinning: Arc::new(Pinning::new(None)),
            jwt: None,
        }
    }

    /// Notes what becomes of requests in `log`, the environments' own.
    pub fn with_env_log(mut self, log: Arc<EnvLog>) -> Self {
        self.env_log = log;
        self
    }

    /// Lets the tokens `gcp` issues be exchanged on the pinned hosts.
    pub fn with_gcp(mut self, gcp: Arc<Gcp>) -> Self {
        self.pinning = Arc::new(Pinning::new(Some(gcp)));
        self
    }

    /// Has `jwt` sign the tokens that `jwt` grants put into requests.
    pub fn with_jwt(mut self, jwt: Arc<Jwt>) -> Self {
        self.jwt = Some(jwt);
        self
    }

    /// Refuses a request to a pinned host, noting why for the environment.
    fn pin_refused(
        &self,
        environment: &EnvironmentId,
        name: &DomainName,
        method: &str,
        path: &str,
        refusal: crate::gcp::PinRefusal,
    ) -> Rejection {
        info!(%environment, %name, method, path, reason = refusal.reason, "rejected: pinned credentials");
        self.env_log.record(
            environment,
            Event::refused(
                What::Http,
                Subject::host(name.clone(), None),
                refusal.reason,
            )
            .example(format!("{method} {path}"))
            .advice(refusal.advice),
        );
        refused(format!(
            "{method} {path} on {name} is not allowed: {}",
            refusal.reason
        ))
    }

    /// Notes that an injected secret could not be put onto a request.
    fn secret_failed(&self, environment: &EnvironmentId, secret: &SecretRef, reason: &str) {
        self.env_log.record(
            environment,
            Event::failed(What::Secret, Subject::Secret(secret.clone()), reason)
                .advice("tell the owner; ProxyBox's log has the details"),
        );
    }

    /// Notes that a token a grant puts into requests could not be made.
    fn token_failed(&self, environment: &EnvironmentId, audience: &JwtAudience, reason: &str) {
        self.env_log.record(
            environment,
            Event::failed(What::Jwt, Subject::Jwt(audience.clone()), reason)
                .advice("tell the owner; ProxyBox's log has the details"),
        );
    }

    /// Puts the credentials the policy injects for `name` into `request`, replacing headers
    /// the client set: the secrets, and fresh tokens for the audiences of `jwt` grants. An
    /// injection that applies on the placeholder only is skipped when the request does not
    /// carry it, unless `relay` says the request is ProxyBox's own (the MCP relay), which
    /// always asks. Names what was used: the secrets, and `jwt:` with the audience.
    pub(crate) async fn inject(
        &self,
        peer: SocketAddr,
        environment: &EnvironmentId,
        name: &DomainName,
        request: &mut http::request::Parts,
        relay: bool,
    ) -> Result<Vec<String>, Rejection> {
        // Decided under the lock, without IO; the lock is not held while GitHub is asked.
        let now = Timestamp::now();
        let mut unserved: Vec<String> = Vec::new();
        type Secrets = Vec<(Injected, Plan, Vec<String>)>;
        type Tokens = Vec<(JwtInjected, JwtIdentity)>;
        let (chosen, tokens): (Secrets, Tokens) = {
            let policy = self
                .policy
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let path = request.uri.path();
            let all = policy.injections(environment, name, now);
            let all_tokens = policy.jwt_injections(environment, name, now);
            if all.is_empty() && all_tokens.is_empty() {
                return Ok(Vec::new());
            }
            // Every header ProxyBox fills here, with a secret or with a token.
            let every: Vec<&Injection> = all
                .iter()
                .map(|injected| &injected.injection)
                .chain(all_tokens.iter().map(|token| &token.injection))
                .collect();
            // A host ProxyBox holds credentials for is used with those and no others: a
            // request bringing a credential of its own (in a header some injection fills, or
            // in the usual credential headers) is refused, unless an injection applying to
            // every request replaces it anyway. Otherwise the environment could speak to the
            // host under another account, which the grant was not given for.
            if !relay {
                let mut credential_headers: Vec<String> = CREDENTIAL_HEADERS
                    .iter()
                    .map(|header| (*header).to_owned())
                    .collect();
                for injection in &every {
                    let header = injection.header().to_ascii_lowercase();
                    if !credential_headers.contains(&header) {
                        credential_headers.push(header);
                    }
                }
                for header in credential_headers {
                    if request
                        .headers
                        .get_all(header.as_str())
                        .iter()
                        .next()
                        .is_none()
                    {
                        continue;
                    }
                    // A header some injection fills is replaced whole when it carries the
                    // placeholder (every value of it goes), or always; any other header
                    // that carries a credential has nothing to replace it, so it is refused
                    // whatever it says.
                    let filled_here = every.iter().any(|injection| {
                        injection.header().eq_ignore_ascii_case(&header)
                            && injection.covers_path(path)
                    });
                    let replaced_anyway = every.iter().any(|injection| {
                        injection.when() == InjectWhen::Always
                            && injection.header().eq_ignore_ascii_case(&header)
                            && injection.covers_path(path)
                    });
                    let asks = filled_here
                        && request
                            .headers
                            .get_all(header.as_str())
                            .iter()
                            .all(|value| carries_placeholder(Some(value)));
                    if replaced_anyway || asks {
                        continue;
                    }
                    warn!(%environment, %peer, %name, header, "rejected: the request brings a credential of its own to a host ProxyBox holds credentials for");
                    self.env_log.record(
                        environment,
                        Event::refused(
                            What::Http,
                            Subject::host(name.clone(), None),
                            "brings a credential of its own",
                        )
                        .example(format!("{} {} with {header}", request.method, path))
                        .advice(format!(
                            "ProxyBox adds the credential for this host; send `{}` in {header} instead of one of your own",
                            mondenkind_api::INJECTED_PLACEHOLDER
                        )),
                    );
                    return Err(refused(format!(
                        "the request brings a credential of its own in {header}; this host is used with the credential ProxyBox adds, send the placeholder {}",
                        mondenkind_api::INJECTED_PLACEHOLDER
                    )));
                }
            }
            // Injections limited to paths apply only there.
            let found: Vec<_> = all
                .into_iter()
                .filter(|injected| injected.injection.covers_path(path))
                .collect();
            let mut found_tokens: Vec<_> = all_tokens
                .into_iter()
                .filter(|token| token.injection.covers_path(path))
                .collect();
            if found.is_empty() && found_tokens.is_empty() {
                return Ok(Vec::new());
            }
            let owner = policy.environment(environment).map(|env| env.owner.clone());
            let mut applicable = Vec::new();
            for injected in found {
                let Some(spec) = policy
                    .definitions()
                    .secret(&injected.secret.owner, &injected.secret.name)
                else {
                    warn!(%environment, %name, secret = %injected.secret, "rejected: an injected secret is no longer declared");
                    self.secret_failed(
                        environment,
                        &injected.secret,
                        "secret is no longer declared",
                    );
                    return Err(bad_gateway(format!(
                        "secret {} is unavailable: it is no longer declared",
                        injected.secret
                    )));
                };
                let plan = match &spec.kind {
                    SecretKind::GithubOauthApp(_) => {
                        // Refused when the definitions are applied; here only if a race let
                        // one through.
                        warn!(%environment, %name, secret = %injected.secret, "rejected: an OAuth App's client secret is never injected");
                        self.secret_failed(
                            environment,
                            &injected.secret,
                            "secret is ProxyBox's own",
                        );
                        return Err(bad_gateway(format!(
                            "secret {} is unavailable: {}",
                            injected.secret,
                            mondenkind_store::github::ScopeError::NotLent
                        )));
                    }
                    SecretKind::SshKey(_) => {
                        // Refused when the definitions are applied, as above.
                        warn!(%environment, %name, secret = %injected.secret, "rejected: an SSH key is never injected");
                        self.secret_failed(environment, &injected.secret, "secret is an SSH key");
                        return Err(bad_gateway(format!(
                            "secret {} is unavailable: {}",
                            injected.secret,
                            mondenkind_store::github::ScopeError::SshOnly
                        )));
                    }
                    // One token for every request: the sign-in's own, or the one the scope
                    // narrows it to; GitHub refuses it what lies outside.
                    SecretKind::GithubUser(user) => Plan::User { user: user.clone() },
                    SecretKind::Opaque | SecretKind::GithubToken => Plan::File(spec.clone()),
                    SecretKind::GithubApp(app) => {
                        let hint = request
                            .headers
                            .get(injected.injection.header())
                            .and_then(|v| v.to_str().ok())
                            .and_then(crate::github::placeholder_account);
                        let Some(installation) =
                            app.installation_for_grant(&injected.scope, name.as_str(), path, hint)
                        else {
                            debug!(%environment, %name, path, secret = %injected.secret, "no installation for this request; nothing injected");
                            unserved.push(injected.injection.header().to_owned());
                            continue;
                        };
                        Plan::App {
                            spec: spec.clone(),
                            installation: installation.clone(),
                        }
                    }
                };
                applicable.push((injected, plan));
            }
            // What applies only on request is left out when the request did not ask.
            applicable.retain(|(injected, _)| {
                let asked = relay
                    || injected.injection.when() == InjectWhen::Always
                    || carries_placeholder(request.headers.get(injected.injection.header()));
                if !asked {
                    debug!(%environment, %name, header = injected.injection.header(), secret = %injected.secret, "not injected: the request carries no placeholder");
                }
                asked
            });
            let mut secrets: Secrets = choose_injections(&applicable, owner.as_ref())
                .into_iter()
                .map(|((injected, plan), others)| {
                    (
                        injected.clone(),
                        plan.clone(),
                        others.iter().map(|i| i.secret.to_string()).collect(),
                    )
                })
                .collect();
            // Tokens go by the same rule: only where the request asks, unless always.
            found_tokens.retain(|token| {
                let asked = relay
                    || token.injection.when() == InjectWhen::Always
                    || carries_placeholder(request.headers.get(token.injection.header()));
                if !asked {
                    debug!(%environment, %name, header = token.injection.header(), audience = %token.audience, "not injected: the request carries no placeholder");
                }
                asked
            });
            let mut tokens: Tokens = Vec::new();
            for (token, others) in choose_tokens(found_tokens) {
                if !others.is_empty() {
                    warn!(
                        %environment,
                        %name,
                        header = token.injection.header(),
                        audience = %token.audience,
                        instead_of = others.join(","),
                        "tokens for several audiences want the same header; using the one limited to paths, else the first by name"
                    );
                }
                // A header a secret wants too: what is limited to paths wins, and the
                // secret when both or neither are.
                let rival = secrets.iter().position(|(injected, _, _)| {
                    injected
                        .injection
                        .header()
                        .eq_ignore_ascii_case(token.injection.header())
                });
                if let Some(rival) = rival {
                    let secret = &secrets[rival].0;
                    let token_wins =
                        token.injection.is_path_scoped() && !secret.injection.is_path_scoped();
                    warn!(
                        %environment,
                        %name,
                        header = token.injection.header(),
                        audience = %token.audience,
                        secret = %secret.secret,
                        using = if token_wins { "the token" } else { "the secret" },
                        "a secret and a token want the same header"
                    );
                    if !token_wins {
                        continue;
                    }
                    secrets.remove(rival);
                }
                match policy.jwt_identity(environment, &token.audience, now) {
                    Ok(identity) => tokens.push((token, identity)),
                    Err(JwtDenied::Conflict { claim }) => {
                        warn!(%environment, %name, audience = %token.audience, claim, "rejected: the sets held say different things in a claim of the token");
                        self.token_failed(
                            environment,
                            &token.audience,
                            &format!("the sets held say different things in the claim {claim}"),
                        );
                        return Err(bad_gateway(format!(
                            "a token for {} cannot be made: the permission sets held say different things in the claim {claim}",
                            token.audience
                        )));
                    }
                    // The grant was there a moment ago, under this same lock.
                    Err(JwtDenied::NotHeld | JwtDenied::UnknownEnvironment) => {}
                }
            }
            (secrets, tokens)
        };
        let mut used = Vec::new();
        for (injected, plan, others) in chosen {
            if !others.is_empty() {
                warn!(
                    %environment,
                    %name,
                    header = injected.injection.header(),
                    secret = %injected.secret,
                    instead_of = others.join(","),
                    "several secrets want the same header; using the owner's, else the first by name"
                );
            }
            let unavailable = |error: String, reason: &str| {
                warn!(%environment, %peer, %name, secret = %injected.secret, %error, "rejected: an injected secret is unavailable");
                self.secret_failed(environment, &injected.secret, reason);
                bad_gateway(format!(
                    "secret {} is unavailable: {error}",
                    injected.secret
                ))
            };
            let value = match plan {
                Plan::File(spec) => secrets::read_value(&injected.secret, &spec)
                    .map_err(|e| unavailable(e.to_string(), "secret is unavailable"))?,
                Plan::App { spec, installation } => {
                    let SecretKind::GithubApp(app) = &spec.kind else {
                        unreachable!("planned as an App");
                    };
                    self.github
                        .token_for_installation(
                            &injected.secret,
                            app,
                            &spec.source,
                            &installation,
                            &injected.scope,
                        )
                        .await
                        .map_err(|e| unavailable(e.to_string(), "token could not be minted"))?
                        .token
                }
                Plan::User { user } => {
                    self.github
                        .user_token(&self.policy, &injected.secret, &user, &injected.scope)
                        .await
                        .map_err(|e| unavailable(e.to_string(), "token could not be minted"))?
                        .token
                }
            };
            let header = HeaderName::from_bytes(injected.injection.header().as_bytes())
                .map_err(|_| bad_gateway(format!("{}: invalid header name", injected.injection)))?;
            let mut value = HeaderValue::from_str(&injected.injection.render(value.expose()))
                .map_err(|_| {
                    warn!(%environment, %name, secret = %injected.secret, "rejected: the secret's value cannot be sent as a header");
                    self.secret_failed(environment, &injected.secret, "secret cannot be sent as a header");
                    bad_gateway(format!(
                        "secret {} cannot be sent as a header value",
                        injected.secret
                    ))
                })?;
            value.set_sensitive(true);
            if request.headers.insert(header, value).is_some() {
                debug!(%environment, %name, header = injected.injection.header(), "replaced the client's header");
            }
            used.push(injected.secret.to_string());
        }
        for (token, identity) in tokens {
            let audience = &token.audience;
            let Some(jwt) = &self.jwt else {
                warn!(%environment, %peer, %name, %audience, "rejected: a token is to be injected, but ProxyBox issues none; [issuer] is not configured");
                self.token_failed(environment, audience, "ProxyBox issues no tokens");
                return Err(bad_gateway(format!(
                    "a token for {audience} cannot be made: ProxyBox issues no tokens ([issuer] is not configured)"
                )));
            };
            let issued = jwt.token(&identity, now).map_err(|error| {
                warn!(%environment, %peer, %name, %audience, %error, "rejected: a token could not be made");
                self.token_failed(environment, audience, "token could not be made");
                bad_gateway(format!("a token for {audience} cannot be made: {error}"))
            })?;
            let header = HeaderName::from_bytes(token.injection.header().as_bytes())
                .map_err(|_| bad_gateway(format!("{}: invalid header name", token.injection)))?;
            let mut value =
                HeaderValue::from_str(&token.injection.render(&issued.token)).map_err(|_| {
                    bad_gateway(format!(
                        "a token for {audience} cannot be sent as a header value"
                    ))
                })?;
            value.set_sensitive(true);
            if request.headers.insert(header, value).is_some() {
                debug!(%environment, %name, header = token.injection.header(), "replaced the client's header");
            }
            used.push(format!("jwt:{audience}"));
        }
        // On the audit trail, counted: what went into this request, and to where; a secret
        // in two headers of one request is one use.
        if !used.is_empty() {
            let audit = read(&self.policy).audit().clone();
            let host = name.to_string();
            let once: std::collections::BTreeSet<&String> = used.iter().collect();
            for what in once {
                if what.starts_with("jwt:") {
                    audit.token_issued(environment, what, &host);
                } else {
                    audit.secret_injected(environment, what, &host);
                }
            }
        }
        // A placeholder left in a header no secret filled would reach the origin as a bad
        // credential; without it the request at least goes as an anonymous one.
        for header in unserved {
            let placeholder = request
                .headers
                .get(header.as_str())
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.contains(mondenkind_api::INJECTED_PLACEHOLDER));
            if placeholder && request.headers.remove(header.as_str()).is_some() {
                debug!(%environment, %name, header, "removed the placeholder; the request goes without credentials");
            }
        }
        Ok(used)
    }
}

/// Headers that carry a credential whatever the host, besides the ones injections name:
/// on a host ProxyBox holds credentials for, a request bringing one of these of its own is
/// refused. Credentials in query strings or bodies are not looked for.
const CREDENTIAL_HEADERS: [&str; 8] = [
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "x-goog-api-key",
    "x-amz-security-token",
];

/// Whether a header value asks for injection: it carries the placeholder, in the clear
/// (`Bearer mondenkind-injected`, `token mondenkind-injected:acme`) or as the password of an
/// HTTP Basic credential (`Basic base64(user:mondenkind-injected)`).
fn carries_placeholder(value: Option<&HeaderValue>) -> bool {
    let Some(text) = value.and_then(|v| v.to_str().ok()) else {
        return false;
    };
    if text.contains(mondenkind_api::INJECTED_PLACEHOLDER) {
        return true;
    }
    text.strip_prefix("Basic ")
        .or_else(|| text.strip_prefix("basic "))
        .and_then(|encoded| {
            base64::engine::general_purpose::STANDARD
                .decode(encoded.trim())
                .ok()
        })
        .is_some_and(|decoded| {
            String::from_utf8_lossy(&decoded).contains(mondenkind_api::INJECTED_PLACEHOLDER)
        })
}

/// One injection per header: one limited to paths over one for every path, then the
/// environment owner's secret over others', then the first by name; with the ones passed
/// over. The same secret offered twice counts once.
fn choose_injections<'a, T>(
    found: &'a [(Injected, T)],
    owner: Option<&Principal>,
) -> Vec<(&'a (Injected, T), Vec<&'a Injected>)> {
    let mut by_header: std::collections::BTreeMap<String, Vec<&'a (Injected, T)>> =
        std::collections::BTreeMap::new();
    for entry in found {
        by_header
            .entry(entry.0.injection.header().to_ascii_lowercase())
            .or_default()
            .push(entry);
    }
    by_header
        .into_values()
        .map(|mut candidates| {
            candidates.sort_by_key(|(i, _)| {
                (
                    !i.injection.is_path_scoped(),
                    Some(&i.secret.owner) != owner,
                    &i.secret,
                )
            });
            candidates.dedup_by(|a, b| a.0.secret == b.0.secret);
            let chosen = candidates[0];
            (chosen, candidates[1..].iter().map(|(i, _)| i).collect())
        })
        .collect()
}

/// One token per header: one limited to paths over one for every path, then the first by
/// audience; with the audiences passed over. The same audience offered twice counts once.
fn choose_tokens(found: Vec<JwtInjected>) -> Vec<(JwtInjected, Vec<String>)> {
    let mut by_header: std::collections::BTreeMap<String, Vec<JwtInjected>> =
        std::collections::BTreeMap::new();
    for token in found {
        by_header
            .entry(token.injection.header().to_ascii_lowercase())
            .or_default()
            .push(token);
    }
    by_header
        .into_values()
        .map(|mut candidates| {
            candidates.sort_by(|a, b| {
                (!a.injection.is_path_scoped(), &a.audience)
                    .cmp(&(!b.injection.is_path_scoped(), &b.audience))
            });
            candidates.dedup_by(|a, b| a.audience == b.audience);
            let mut candidates = candidates.into_iter();
            let chosen = candidates.next().expect("a header with a candidate");
            (chosen, candidates.map(|t| t.audience.to_string()).collect())
        })
        .collect()
}

#[async_trait::async_trait]
impl RequestHandler for PolicyRequestHandler {
    async fn inspect(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &mut http::request::Parts,
    ) -> Result<Inspection, Rejection> {
        let method = request.method.to_string();
        let path = request.uri.path().to_owned();
        // A path with `.` or `..` segments is not the path the origin serves once it has
        // resolved them, so nothing decided about it here (the paths a grant allows, the
        // secret a path selects) would hold there. Clients resolve them before sending.
        if mondenkind_core::has_dot_segment(&path) {
            info!(%peer, %host, method, path, "rejected: the path has a dot segment");
            if let Some(environment) = read(&self.policy).identify(peer.ip())
                && let Ok(name) = DomainName::parse(host)
            {
                self.env_log.record(
                    &environment.id,
                    Event::refused(
                        What::Http,
                        Subject::host(name, None),
                        "the path has a `.` or `..` segment",
                    )
                    .example(format!("{method} {path}"))
                    .advice(
                        "not a matter of permission: ProxyBox forwards no path with `.` or `..` segments, encoded ones included; send the path they resolve to",
                    ),
                );
            }
            return Err(Rejection::new(
                StatusCode::BAD_REQUEST,
                format!(
                    "{method} {path} on {host}: the path has a `.` or `..` segment, which ProxyBox does not forward (the origin would resolve it into another path than the one checked); send the resolved path"
                ),
            ));
        }
        match authorize_request(&self.policy, peer.ip(), host, &method, &path) {
            Ok(access) => {
                let now = Timestamp::now();
                let pinned =
                    read(&self.policy).pins_gcp_credentials(&access.environment, &access.name, now);
                let inspection = if pinned {
                    self.pinning
                        .check(&access.environment, access.name.as_str(), request, now)
                        .map_err(|refusal| {
                            self.pin_refused(
                                &access.environment,
                                &access.name,
                                &method,
                                &path,
                                refusal,
                            )
                        })?
                } else {
                    Inspection::none()
                };
                let injected = self
                    .inject(peer, &access.environment, &access.name, request, false)
                    .await?;
                self.env_log.record(
                    &access.environment,
                    Event::allowed(What::Http, Subject::host(access.name.clone(), None)),
                );
                info!(
                    environment = %access.environment,
                    %peer,
                    name = %access.name,
                    method,
                    path,
                    provenance = ?access.grant.provenance,
                    injected = injected.join(","),
                    "allowed"
                );
                Ok(inspection)
            }
            Err(denied @ AccessDenied::UnknownEnvironment) => {
                warn!(%peer, %host, method, path, "rejected: {denied}");
                Err(forbidden(denied.to_string()))
            }
            Err(denied) => {
                info!(%peer, %host, method, path, "rejected: {denied}");
                if let Some(environment) = read(&self.policy).identify(peer.ip())
                    && let Ok(name) = DomainName::parse(host)
                {
                    self.env_log.record(
                        &environment.id,
                        Event::refused(
                            What::Http,
                            Subject::host(name, None),
                            "not allowed by the grant's limits",
                        )
                        .example(format!("{method} {path}")),
                    );
                }
                Err(refused(format!(
                    "{method} {path} on {host} is not allowed: {denied}"
                )))
            }
        }
    }

    /// The body of an exchange at STS: only this environment's own tokens are exchanged.
    async fn inspect_body(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &http::request::Parts,
        body: &[u8],
    ) -> Result<(), Rejection> {
        let Some(environment) = read(&self.policy).identify(peer.ip()).map(|e| e.id.clone()) else {
            return Err(forbidden("unknown environment"));
        };
        let Ok(name) = DomainName::parse(host) else {
            return Ok(());
        };
        self.pinning
            .check_exchange(&environment, body, Timestamp::now())
            .map_err(|refusal| {
                self.pin_refused(
                    &environment,
                    &name,
                    request.method.as_str(),
                    request.uri.path(),
                    refusal,
                )
            })
    }

    /// The answer of an exchange: the credential it carries is remembered as the
    /// environment's.
    async fn response(
        &self,
        peer: SocketAddr,
        host: &str,
        _request: &http::request::Parts,
        status: StatusCode,
        body: &[u8],
    ) {
        let Some(environment) = read(&self.policy).identify(peer.ip()).map(|e| e.id.clone()) else {
            return;
        };
        let now = Timestamp::now();
        match self.pinning.learn(&environment, status, body, now) {
            crate::gcp::Learned::Unreadable => self.credential_unlearned(
                &environment,
                host,
                "the answer held no credential ProxyBox could read",
            ),
            _ => {
                debug!(%environment, %host, %status, "watched an exchange of Google's credentials")
            }
        }
    }

    async fn response_unread(
        &self,
        peer: SocketAddr,
        host: &str,
        _request: &http::request::Parts,
        status: StatusCode,
        reason: &str,
    ) {
        let Some(environment) = read(&self.policy).identify(peer.ip()).map(|e| e.id.clone()) else {
            return;
        };
        if status.is_success() {
            self.credential_unlearned(&environment, host, reason);
        }
    }

    async fn failed(&self, peer: SocketAddr, host: &str, _port: u16, failure: &UpstreamFailure) {
        let Some(environment) = read(&self.policy).identify(peer.ip()).map(|e| e.id.clone()) else {
            return;
        };
        let Ok(name) = DomainName::parse(host) else {
            return;
        };
        let subject = Subject::host(name, None);
        let reason = match failure {
            UpstreamFailure::Connect(rejection) => rejection.reason.clone(),
            UpstreamFailure::Exchange(_) => "the origin did not answer".to_owned(),
        };
        self.env_log.record(
            &environment,
            Event::failed(What::Http, subject, reason).advice(
                "the host did not answer; not a matter of permission: try again later, or tell the user",
            ),
        );
    }
}

fn forbidden(reason: impl Into<String>) -> Rejection {
    Rejection::new(StatusCode::FORBIDDEN, reason)
}

/// A refusal of the policy's, with where the environment can read what to ask for.
fn refused(reason: impl std::fmt::Display) -> Rejection {
    forbidden(format!(
        "{reason} (refused by ProxyBox; `mondenkind env-log` says what to ask for)"
    ))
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

    use std::collections::BTreeMap;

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
        /// Addresses that never answer: the attempt hangs for a long while.
        hang: Vec<IpAddr>,
        seen: Arc<Mutex<Vec<SocketAddr>>>,
    }

    impl Dial for Redirect {
        async fn dial(&self, address: SocketAddr) -> std::io::Result<TcpStream> {
            self.seen.lock().unwrap().push(address);
            if self.fail.contains(&address.ip()) {
                return Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
            }
            if self.hang.contains(&address.ip()) {
                tokio::time::sleep(Duration::from_secs(30)).await;
                return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
            }
            TcpStream::connect(self.to).await
        }
    }

    struct Fixture {
        handler: PolicyConnectHandler<FakeResolver, Redirect>,
        listener: TcpListener,
        dialed: Arc<Mutex<Vec<SocketAddr>>>,
        log: Arc<EnvLog>,
    }

    async fn fixture(
        a_answer: Result<mondenkind_dns::QueryResponse, Failed>,
        fail: Vec<IpAddr>,
    ) -> Fixture {
        fixture_with(a_answer, fail, Vec::new()).await
    }

    async fn fixture_with(
        a_answer: Result<mondenkind_dns::QueryResponse, Failed>,
        fail: Vec<IpAddr>,
        hang: Vec<IpAddr>,
    ) -> Fixture {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dialed = Arc::new(Mutex::new(Vec::new()));
        let dial = Redirect {
            to: listener.local_addr().unwrap(),
            fail,
            hang,
            seen: dialed.clone(),
        };
        let resolver = FakeResolver::new([(RecordType::A, a_answer)]);
        let log = Arc::new(EnvLog::new());
        Fixture {
            handler: PolicyConnectHandler::with_dial(policy(), resolver, dial)
                .with_env_log(log.clone()),
            listener,
            dialed,
            log,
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
        let handler = f.handler.with_tls(tls, minter());
        let connection = handler
            .connect(target(DEV_IP, "api.example.org", 443))
            .await
            .unwrap();
        assert!(
            matches!(connection, Connection::Intercept { .. }),
            "{connection:?}"
        );
        // Nothing is dialled until a request needs a connection; the proxy dials then.
        assert!(f.dialed.lock().unwrap().is_empty());
        let mut stream = handler.dial("api.example.org", 443).await.unwrap();
        let (mut accepted, _) = f.listener.accept().await.unwrap();
        stream.write_all(b"hi").await.unwrap();
        let mut buf = [0; 2];
        accepted.read_exact(&mut buf).await.unwrap();
        assert_eq!(f.dialed.lock().unwrap().len(), 1);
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

    fn parts(method: &str, uri: &str) -> http::request::Parts {
        http::Request::builder()
            .method(method)
            .uri(uri)
            .body(())
            .unwrap()
            .into_parts()
            .0
    }

    /// alice owns `dev` (also in group `infra`). alice's set `api` allows `GET /v1/**` on
    /// `api.example.org` and injects her `token` there as a Bearer; infra's `cloud` allows the
    /// same and injects its `shared` secret into the same header (losing to the owner's) and
    /// into `X-Shared`. alice's `broken` allows `broken.example.org` and injects `missing`,
    /// whose file does not exist.
    fn injecting_policy() -> (SharedPolicy, std::path::PathBuf) {
        use mondenkind_core::{
            Attachment, GroupId, HttpAccess, Injection, IsolatedEnvironment, Permission,
            PermissionSet, PermissionSetId, SecretName, SecretParameter, UserId,
        };
        use mondenkind_store::{Definitions, SecretKind, SecretSource, SecretSpec, Secrets};

        let dir = std::env::temp_dir().join(format!(
            "mondenkind-inject-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("token"), "ghp_alice\n").unwrap();
        std::fs::write(dir.join("shared"), "s3cret").unwrap();

        let alice = Principal::User(UserId::new("alice").unwrap());
        let infra = Principal::Group(GroupId::new("infra").unwrap());
        let limited = |domain: &str| {
            Permission::Http(
                HttpAccess::from_parts(
                    domain,
                    Some(&["GET".to_owned()]),
                    Some(&["/v1/**".to_owned()]),
                )
                .unwrap(),
            )
        };
        // The owner's Authorization is given on request (the default); the rest always.
        let inject = |domain: &str, header: &str, format: &str| {
            Injection::from_parts(domain, header, Some(format)).unwrap()
        };
        let always =
            |domain: &str, header: &str, format: &str| inject(domain, header, format).always();
        let set = |id: &str, permission: Permission, secret: &str, inject: Vec<Injection>| {
            let mut set = PermissionSet::new(PermissionSetId::new(id).unwrap(), vec![permission]);
            set.secrets.push(SecretParameter {
                name: SecretName::new(secret).unwrap(),
                scope: Default::default(),
                inject,
                ssh: Vec::new(),
            });
            set
        };
        let mut dev = IsolatedEnvironment::new(EnvironmentId::new("dev").unwrap(), alice.clone());
        dev.addresses
            .insert(format!("{DEV_IP}/32").parse().unwrap());
        dev.additional_groups.insert(GroupId::new("infra").unwrap());
        let spec = |file: &str| SecretSpec {
            kind: SecretKind::Opaque,
            source: SecretSource::File(dir.join(file)),
            description: String::new(),
            readable: false,
        };
        let definitions = Definitions {
            permission_sets: vec![
                set(
                    "api",
                    limited("api.example.org"),
                    "token",
                    vec![inject("api.example.org", "Authorization", "Bearer {value}")],
                ),
                set(
                    "cloud",
                    limited("api.example.org"),
                    "shared",
                    vec![
                        inject("api.example.org", "authorization", "Token {value}"),
                        always("api.example.org", "X-Shared", "{value}"),
                        // Limited to paths: wins the shared header there, and only there.
                        Injection::from_parts_on(
                            "api.example.org",
                            "Authorization",
                            Some("App {value}"),
                            Some(&["/v1/connections/*".to_owned()]),
                        )
                        .unwrap()
                        .always(),
                    ],
                ),
                set(
                    "broken",
                    Permission::domain("broken.example.org".parse().unwrap()),
                    "missing",
                    vec![always("broken.example.org", "X-Key", "{value}")],
                ),
            ],
            attachments: BTreeMap::from([
                (
                    alice.clone(),
                    Attachment {
                        granted: vec![
                            PermissionSetId::new("api").unwrap(),
                            PermissionSetId::new("broken").unwrap(),
                        ],
                        requestable: Vec::new(),
                        selectable: Vec::new(),
                    },
                ),
                (
                    infra.clone(),
                    Attachment {
                        granted: vec![PermissionSetId::new("cloud").unwrap()],
                        requestable: Vec::new(),
                        selectable: Vec::new(),
                    },
                ),
            ]),
            environments: vec![dev],
            contacts: BTreeMap::new(),
            mcp_servers: BTreeMap::new(),
            members: BTreeMap::new(),
            additional_groups: BTreeMap::new(),
            nodes: BTreeMap::new(),
            kubernetes_namespaces: BTreeMap::new(),
            secrets: BTreeMap::from([
                (
                    alice,
                    Secrets::from([
                        (SecretName::new("token").unwrap(), spec("token")),
                        (SecretName::new("missing").unwrap(), spec("missing")),
                    ]),
                ),
                (
                    infra,
                    Secrets::from([(SecretName::new("shared").unwrap(), spec("shared"))]),
                ),
            ]),
        };
        let policy = definitions.policy().unwrap();
        (
            crate::state::shared_in_memory_with(policy, definitions),
            dir,
        )
    }

    fn minter() -> Arc<Minter> {
        Arc::new(crate::github::tests::test_minter())
    }

    #[tokio::test]
    async fn a_path_with_dot_segments_is_not_forwarded() {
        let (policy, _dir) = injecting_policy();
        let env_log = Arc::new(EnvLog::new());
        let handler =
            PolicyRequestHandler::new(policy.clone(), minter()).with_env_log(env_log.clone());
        let peer = SocketAddr::from((DEV_IP, 40000));

        // Each is under `/v1/`, which the grant allows, as it is written; an origin that
        // resolves the segments would serve something outside it, with the secret put in.
        for path in [
            "/v1/../admin",
            "/v1/%2e%2e/admin",
            "/v1/..%2fadmin",
            "/v1/./items",
            "/v1/connections/../../admin",
        ] {
            let mut request = parts("GET", path);
            let rejection = handler
                .inspect(peer, "api.example.org", &mut request)
                .await
                .unwrap_err();
            assert_eq!(rejection.status, StatusCode::BAD_REQUEST, "{path}");
            assert!(rejection.reason.contains("segment"), "{}", rejection.reason);
            assert!(request.headers.get("authorization").is_none(), "{path}");
            assert!(request.headers.get("x-shared").is_none(), "{path}");
        }
        // Dots that are no segment of their own are a name like any other.
        let mut request = parts("GET", "/v1/..items/a.b");
        handler
            .inspect(peer, "api.example.org", &mut request)
            .await
            .unwrap();

        // The environment reads that no permission would help.
        let refused: Vec<_> = env_log
            .entries(&EnvironmentId::new("dev").unwrap(), None)
            .into_iter()
            .filter(|entry| entry.outcome == crate::env_log::Outcome::Refused)
            .collect();
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert_eq!(refused[0].count, 5);
        assert_eq!(refused[0].reason, "the path has a `.` or `..` segment");
        assert!(
            refused[0]
                .advice
                .as_deref()
                .is_some_and(|advice| advice.starts_with("not a matter of permission")),
            "{refused:?}"
        );
    }

    #[tokio::test]
    async fn an_injection_limited_to_paths_wins_the_header_there() {
        let (policy, _dir) = injecting_policy();
        let handler = PolicyRequestHandler {
            policy: policy.clone(),
            github: minter(),
            env_log: Arc::new(EnvLog::new()),
            pinning: Arc::new(Pinning::new(None)),
            jwt: None,
        };
        let peer = SocketAddr::from((DEV_IP, 40000));

        // On the limited path the group's secret, in its own format, beats the owner's.
        let mut request = parts("GET", "/v1/connections/open");
        handler
            .inspect(peer, "api.example.org", &mut request)
            .await
            .unwrap();
        assert_eq!(request.headers.get("authorization").unwrap(), "App s3cret");
        assert_eq!(request.headers.get("x-shared").unwrap(), "s3cret");

        // Elsewhere the owner's unlimited injection stands, for a request that asks.
        let mut request = parts("GET", "/v1/items");
        request.headers.insert(
            "authorization",
            "Bearer mondenkind-injected".parse().unwrap(),
        );
        handler
            .inspect(peer, "api.example.org", &mut request)
            .await
            .unwrap();
        assert_eq!(
            request.headers.get("authorization").unwrap(),
            "Bearer ghp_alice"
        );

        // The audit trail counts each secret put in, by environment, secret and host.
        let (audit, store) = {
            let policy = read(&policy);
            (policy.audit().clone(), policy.store().clone())
        };
        audit.flush().unwrap();
        let trail = store
            .audit_since(Timestamp::now() - jiff::SignedDuration::from_hours(1), None)
            .unwrap();
        let injected: Vec<(String, u64)> = trail
            .iter()
            .filter(|event| event.kind == "secret.injected")
            .map(|event| (event.subject.clone().unwrap(), event.count))
            .collect();
        assert!(!injected.is_empty(), "{trail:#?}");
        assert!(
            trail
                .iter()
                .all(|event| event.environment.as_deref() == Some("dev")
                    && event.detail["host"] == "api.example.org"),
            "{trail:#?}"
        );
        // Per request: the group's secret in both, the owner's in the second.
        assert_eq!(
            injected,
            [
                ("group:infra/shared".to_owned(), 2),
                ("user:alice/token".to_owned(), 1)
            ]
        );
        assert!(
            !format!("{trail:?}").contains("s3cret") && !format!("{trail:?}").contains("ghp_alice"),
            "no value on the trail"
        );
    }

    /// alice's `dev` holds sets that put tokens into requests: `notes` for the audience
    /// `notes-mcp` on `notes.example.org` (on request, and always under `/hook/**` in a
    /// header of its own), `mixed` where a secret wants the header a token wants too, and,
    /// when `contradicting`, a second set that says another `team` for `notes-mcp`.
    fn token_policy(contradicting: bool) -> (SharedPolicy, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "mondenkind-token-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("key");
        std::fs::write(&key, "s3cret\n").unwrap();
        let held = if contradicting {
            r#"["notes", "mixed", "other-team"]"#
        } else {
            r#"["notes", "mixed"]"#
        };
        let text = format!(
            r#"
[permission_sets.notes]
http = [{{ domain = "notes.example.org", methods = ["GET", "POST"] }}]
jwt = [{{ audience = "notes-mcp", claims = {{ team = "docs", roles = ["reader"] }}, inject = [
  {{ domain = "notes.example.org", header = "Authorization", format = "Bearer {{value}}" }},
  {{ domain = "notes.example.org", header = "X-Identity", when = "always", paths = ["/hook/**"] }},
] }}]

[permission_sets.other-team]
jwt = [{{ audience = "notes-mcp", claims = {{ team = "eng" }} }}]

[permission_sets.mixed]
http = [{{ domain = "mixed.example.org", methods = ["GET"] }}]
secrets = ["key"]
inject = [{{ secret = "key", domain = "mixed.example.org", header = "Authorization", format = "Key {{value}}" }}]
jwt = [{{ audience = "mixed", inject = [
  {{ domain = "mixed.example.org", header = "Authorization", format = "Bearer {{value}}" }},
  {{ domain = "mixed.example.org", header = "Authorization", format = "Scoped {{value}}", paths = ["/token/**"] }},
] }}]

[users.alice]
permission_sets = {held}

[users.alice.secrets.key]
file = "{key}"

[groups.docs]
members = ["alice"]

[environments.dev]
owner = "user:alice"
addresses = ["{DEV_IP}/32"]
additional_groups = ["docs"]
"#,
            key = key.display(),
        );
        let definitions = crate::definitions::DefinitionsFile::parse(&text)
            .unwrap()
            .into_definitions()
            .unwrap();
        let policy = definitions.policy().unwrap();
        (
            crate::state::shared_in_memory_with(policy, definitions),
            dir,
        )
    }

    fn token_issuer(dir: &std::path::Path) -> Arc<Jwt> {
        Arc::new(Jwt::new(
            Arc::new(
                crate::oidc::Issuer::open(&dir.join("issuer.p8"), "https://proxybox.example")
                    .unwrap(),
            ),
            jiff::SignedDuration::from_mins(10),
            None,
        ))
    }

    #[tokio::test]
    async fn intercepted_requests_get_tokens_that_say_who_asks() {
        let (policy, dir) = token_policy(false);
        let jwt = token_issuer(&dir);
        let env_log = Arc::new(EnvLog::new());
        let handler = PolicyRequestHandler::new(policy.clone(), minter())
            .with_env_log(env_log.clone())
            .with_jwt(jwt.clone());
        let peer = SocketAddr::from((DEV_IP, 40000));
        let claims_of = |request: &http::request::Parts, header: &str, prefix: &str| {
            let value = request.headers.get(header).unwrap();
            assert!(value.is_sensitive());
            let token = value.to_str().unwrap().strip_prefix(prefix).unwrap();
            jwt.issuer().verify(token, Timestamp::now()).unwrap()
        };

        // A request that asks gets a fresh token for the audience, saying who the
        // environment is and what the set adds.
        let mut request = parts("POST", "/mcp");
        request.headers.insert(
            "authorization",
            "Bearer mondenkind-injected".parse().unwrap(),
        );
        handler
            .inspect(peer, "notes.example.org", &mut request)
            .await
            .unwrap();
        let claims = claims_of(&request, "authorization", "Bearer ");
        assert_eq!(claims["aud"], "notes-mcp");
        assert_eq!(claims["sub"], "dev");
        assert_eq!(claims["owner"], "user:alice");
        assert_eq!(claims["groups"], serde_json::json!(["docs"]));
        assert_eq!(claims["sets"], serde_json::json!(["notes"]));
        assert_eq!(claims["team"], "docs");
        assert_eq!(claims["roles"], serde_json::json!(["reader"]));
        assert!(request.headers.get("x-identity").is_none());

        // One that does not ask goes as it is; under the paths of the `always` injection
        // the token is there without asking.
        let mut request = parts("GET", "/mcp");
        handler
            .inspect(peer, "notes.example.org", &mut request)
            .await
            .unwrap();
        assert!(request.headers.is_empty());
        let mut request = parts("POST", "/hook/push");
        handler
            .inspect(peer, "notes.example.org", &mut request)
            .await
            .unwrap();
        assert_eq!(claims_of(&request, "x-identity", "")["aud"], "notes-mcp");
        assert!(request.headers.get("authorization").is_none());

        // A token of the environment's own making is not let through to a host ProxyBox
        // speaks for it on.
        let mut request = parts("GET", "/mcp");
        request
            .headers
            .insert("authorization", "Bearer forged".parse().unwrap());
        let rejection = handler
            .inspect(peer, "notes.example.org", &mut request)
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::FORBIDDEN);
        assert!(
            rejection.reason.contains("credential of its own"),
            "{}",
            rejection.reason
        );
        let mut request = parts("GET", "/mcp");
        request
            .headers
            .insert("x-identity", "forged".parse().unwrap());
        let rejection = handler
            .inspect(peer, "notes.example.org", &mut request)
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::FORBIDDEN);

        // A header a secret wants too is the secret's, unless the token is limited to the
        // path and the secret is not.
        let ask = |path: &str| {
            let mut request = parts("GET", path);
            request.headers.insert(
                "authorization",
                "Bearer mondenkind-injected".parse().unwrap(),
            );
            request
        };
        let mut request = ask("/items");
        handler
            .inspect(peer, "mixed.example.org", &mut request)
            .await
            .unwrap();
        assert_eq!(request.headers.get("authorization").unwrap(), "Key s3cret");
        let mut request = ask("/token/new");
        handler
            .inspect(peer, "mixed.example.org", &mut request)
            .await
            .unwrap();
        assert_eq!(
            claims_of(&request, "authorization", "Scoped ")["aud"],
            "mixed"
        );

        // Each token put into a request is on the audit trail, counted with where it went.
        let (audit, store) = {
            let policy = read(&policy);
            (policy.audit().clone(), policy.store().clone())
        };
        audit.flush().unwrap();
        let issued: Vec<_> = store
            .audit_since(Timestamp::now() - jiff::SignedDuration::from_hours(1), None)
            .unwrap()
            .into_iter()
            .filter(|event| event.kind == "token.issued")
            .collect();
        assert!(!issued.is_empty());
        assert!(
            issued
                .iter()
                .any(|event| event.subject.as_deref() == Some("jwt:notes-mcp")
                    && event.detail["to"] == "notes.example.org"),
            "{issued:#?}"
        );
    }

    #[tokio::test]
    async fn a_token_that_cannot_be_made_stops_the_request() {
        let peer = SocketAddr::from((DEV_IP, 40000));
        let ask = || {
            let mut request = parts("POST", "/mcp");
            request.headers.insert(
                "authorization",
                "Bearer mondenkind-injected".parse().unwrap(),
            );
            request
        };
        let failures = |log: &EnvLog| -> Vec<(String, String)> {
            log.entries(&EnvironmentId::new("dev").unwrap(), None)
                .into_iter()
                .filter(|entry| entry.what == What::Jwt)
                .map(|entry| (entry.target, entry.reason))
                .collect()
        };

        // No issuer: the placeholder must not reach the origin as if it were a credential.
        let (policy, _dir) = token_policy(false);
        let env_log = Arc::new(EnvLog::new());
        let handler =
            PolicyRequestHandler::new(policy.clone(), minter()).with_env_log(env_log.clone());
        let rejection = handler
            .inspect(peer, "notes.example.org", &mut ask())
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
        assert!(
            rejection.reason.contains("[issuer]"),
            "{}",
            rejection.reason
        );
        assert_eq!(
            failures(&env_log),
            [(
                "notes-mcp".to_owned(),
                "ProxyBox issues no tokens".to_owned()
            )]
        );

        // Sets that contradict one another: no token says both.
        let (policy, dir) = token_policy(true);
        let env_log = Arc::new(EnvLog::new());
        let handler = PolicyRequestHandler::new(policy.clone(), minter())
            .with_env_log(env_log.clone())
            .with_jwt(token_issuer(&dir));
        let rejection = handler
            .inspect(peer, "notes.example.org", &mut ask())
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
        assert!(rejection.reason.contains("team"), "{}", rejection.reason);
        assert_eq!(failures(&env_log).len(), 1);
    }

    #[tokio::test]
    async fn intercepted_requests_get_their_secrets_injected() {
        let (policy, dir) = injecting_policy();
        let handler = PolicyRequestHandler {
            policy: policy.clone(),
            github: minter(),
            env_log: Arc::new(EnvLog::new()),
            pinning: Arc::new(Pinning::new(None)),
            jwt: None,
        };
        let peer = SocketAddr::from((DEV_IP, 40000));

        // The owner's secret wins the shared header and replaces the placeholder the client
        // sent; the other header, injected always, is filled in too.
        let mut request = parts("GET", "/v1/items");
        request.headers.insert(
            "authorization",
            "Bearer mondenkind-injected".parse().unwrap(),
        );
        handler
            .inspect(peer, "api.example.org", &mut request)
            .await
            .unwrap();
        assert_eq!(
            request.headers.get("authorization").unwrap(),
            "Bearer ghp_alice"
        );
        assert_eq!(request.headers.get("x-shared").unwrap(), "s3cret");
        assert_eq!(request.headers.len(), 2);

        // The placeholder inside HTTP Basic asks too.
        let mut request = parts("GET", "/v1/items");
        let basic =
            base64::engine::general_purpose::STANDARD.encode("x-access-token:mondenkind-injected");
        request
            .headers
            .insert("authorization", format!("Basic {basic}").parse().unwrap());
        handler
            .inspect(peer, "api.example.org", &mut request)
            .await
            .unwrap();
        assert_eq!(
            request.headers.get("authorization").unwrap(),
            "Bearer ghp_alice"
        );

        // No header at all: the placeholder-only injection does not apply, the always one
        // still does, and the request goes on without an Authorization.
        let mut request = parts("GET", "/v1/items");
        handler
            .inspect(peer, "api.example.org", &mut request)
            .await
            .unwrap();
        assert!(request.headers.get("authorization").is_none());
        assert_eq!(request.headers.get("x-shared").unwrap(), "s3cret");

        // A credential of the client's own is refused: the host is used with ProxyBox's
        // credentials only, in the injected header or in any usual credential header. A
        // header no injection fills is refused even when it mentions the placeholder, and a
        // second value of an injected header beside the placeholder is refused too.
        for (header, value) in [
            ("authorization", "Bearer mine"),
            ("x-api-key", "sk-mine"),
            ("x-api-key", "mondenkind-injected sk-mine"),
            ("x-auth-token", "mine"),
        ] {
            let mut request = parts("GET", "/v1/items");
            request.headers.insert(header, value.parse().unwrap());
            let rejection = handler
                .inspect(peer, "api.example.org", &mut request)
                .await
                .unwrap_err();
            assert_eq!(rejection.status, StatusCode::FORBIDDEN, "{header}: {value}");
            assert!(
                rejection.reason.contains("credential of its own"),
                "{}",
                rejection.reason
            );
        }
        let mut request = parts("GET", "/v1/items");
        request.headers.append(
            "authorization",
            "Bearer mondenkind-injected".parse().unwrap(),
        );
        request
            .headers
            .append("authorization", "Bearer mine".parse().unwrap());
        let rejection = handler
            .inspect(peer, "api.example.org", &mut request)
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::FORBIDDEN);

        // A refused request gets nothing.
        let mut request = parts("POST", "/v1/items");
        assert!(
            handler
                .inspect(peer, "api.example.org", &mut request)
                .await
                .is_err()
        );
        assert!(request.headers.is_empty());

        // A secret that cannot be read fails the request rather than sending it bare.
        let mut request = parts("GET", "/");
        let rejection = handler
            .inspect(peer, "broken.example.org", &mut request)
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
        assert!(
            rejection.reason.contains("user:alice/missing"),
            "{}",
            rejection.reason
        );
        assert!(request.headers.is_empty());

        // Injected hosts are intercepted even when allowed whole.
        assert!(matches!(
            authorize_connection(&policy, DEV_IP.into(), "broken.example.org"),
            Ok(ConnectionMode::Intercept(_))
        ));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// alice's App (installed for nomeaning777/* and acme/tot, `default` as given) injected
    /// into api.github.com, which `gh` allows whole.
    fn app_policy(key: &std::path::Path, default: Option<&str>) -> SharedPolicy {
        app_policy_scoped(key, default, mondenkind_core::Scope::new())
    }

    /// [`app_policy`], the set lending the App with `scope`.
    fn app_policy_scoped(
        key: &std::path::Path,
        default: Option<&str>,
        scope: mondenkind_core::Scope,
    ) -> SharedPolicy {
        use mondenkind_core::{
            Attachment, Injection, IsolatedEnvironment, Permission, PermissionSet, PermissionSetId,
            SecretName, SecretParameter, UserId,
        };
        use mondenkind_store::{Definitions, SecretKind, SecretSource, SecretSpec, Secrets};
        let alice = Principal::User(UserId::new("alice").unwrap());
        let mut set = PermissionSet::new(
            PermissionSetId::new("gh").unwrap(),
            vec![Permission::domain("api.github.com".parse().unwrap())],
        );
        set.secrets.push(SecretParameter {
            name: SecretName::new("app").unwrap(),
            scope,
            inject: vec![
                Injection::from_parts("api.github.com", "Authorization", Some("Bearer {value}"))
                    .map(Injection::always)
                    .unwrap(),
            ],
            ssh: Vec::new(),
        });
        let mut dev = IsolatedEnvironment::new(EnvironmentId::new("dev").unwrap(), alice.clone());
        dev.addresses
            .insert(format!("{DEV_IP}/32").parse().unwrap());
        let default = default.map_or(String::new(), |d| format!(r#","default":"{d}""#));
        let kind = SecretKind::from_parts(
            "github-app",
            &format!(
                r#"{{"app_id":42,"installations":[{{"id":1,"repositories":["nomeaning777/*"],"permissions":{{"contents":"write"}}}},{{"id":2,"repositories":["acme/tot"],"permissions":{{"contents":"read"}}}}]{default}}}"#
            ),
        )
        .unwrap();
        let definitions = Definitions {
            permission_sets: vec![set],
            attachments: BTreeMap::from([(
                alice.clone(),
                Attachment {
                    granted: vec![PermissionSetId::new("gh").unwrap()],
                    requestable: Vec::new(),
                    selectable: Vec::new(),
                },
            )]),
            environments: vec![dev],
            contacts: BTreeMap::new(),
            mcp_servers: BTreeMap::new(),
            members: BTreeMap::new(),
            additional_groups: BTreeMap::new(),
            nodes: BTreeMap::new(),
            kubernetes_namespaces: BTreeMap::new(),
            secrets: BTreeMap::from([(
                alice,
                Secrets::from([(
                    SecretName::new("app").unwrap(),
                    SecretSpec {
                        kind,
                        source: SecretSource::File(key.to_owned()),
                        description: String::new(),
                        readable: false,
                    },
                )]),
            )]),
        };
        let policy = definitions.policy().unwrap();
        crate::state::shared_in_memory_with(policy, definitions)
    }

    #[tokio::test]
    async fn github_app_tokens_are_injected_for_the_account_a_request_names() {
        let (seen, base) = crate::github::tests::fake_github().await;
        let key =
            std::env::temp_dir().join(format!("mondenkind-http-gh-{}.pem", std::process::id()));
        std::fs::write(&key, crate::github::tests::KEY).unwrap();
        let handler = PolicyRequestHandler {
            policy: app_policy(&key, None),
            github: Arc::new(crate::github::tests::test_minter().with_api_base(base)),
            env_log: Arc::new(EnvLog::new()),
            pinning: Arc::new(Pinning::new(None)),
            jwt: None,
        };
        let peer = SocketAddr::from((DEV_IP, 40000));
        let authorization = |request: &http::request::Parts| {
            request
                .headers
                .get("authorization")
                .map(|v| v.to_str().unwrap().to_owned())
        };

        // The path names acme: installation 2's token.
        let mut request = parts("GET", "/repos/acme/tot/pulls");
        handler
            .inspect(peer, "api.github.com", &mut request)
            .await
            .unwrap();
        assert_eq!(
            authorization(&request).as_deref(),
            Some("Bearer ghs_test_1")
        );
        // nomeaning777: installation 1.
        let mut request = parts("GET", "/repos/nomeaning777/x/issues");
        handler
            .inspect(peer, "api.github.com", &mut request)
            .await
            .unwrap();
        assert_eq!(
            authorization(&request).as_deref(),
            Some("Bearer ghs_test_2")
        );
        // GraphQL names no account; the placeholder does, and the cached token serves it.
        let mut request = parts("POST", "/graphql");
        request.headers.insert(
            "authorization",
            "Bearer mondenkind-injected:acme".parse().unwrap(),
        );
        handler
            .inspect(peer, "api.github.com", &mut request)
            .await
            .unwrap();
        assert_eq!(
            authorization(&request).as_deref(),
            Some("Bearer ghs_test_1")
        );
        // Without a hint or a default, nothing is injected; the request still goes.
        let mut request = parts("POST", "/graphql");
        handler
            .inspect(peer, "api.github.com", &mut request)
            .await
            .unwrap();
        assert_eq!(authorization(&request), None);
        // An account the App is not installed in gets nothing either, without a default.
        let mut request = parts("GET", "/repos/stranger/x");
        handler
            .inspect(peer, "api.github.com", &mut request)
            .await
            .unwrap();
        assert_eq!(authorization(&request), None);
        // A placeholder nothing fills is removed rather than sent on as a bad credential.
        let mut request = parts("GET", "/repos/stranger/x");
        request.headers.insert(
            "authorization",
            "token mondenkind-injected".parse().unwrap(),
        );
        handler
            .inspect(peer, "api.github.com", &mut request)
            .await
            .unwrap();
        assert_eq!(authorization(&request), None);

        let calls = seen.calls.lock().unwrap();
        let installations: Vec<u64> = calls.iter().map(|c| c.0).collect();
        assert_eq!(installations, [2, 1]);
        std::fs::remove_file(key).unwrap();
    }

    #[tokio::test]
    async fn a_sign_in_serves_every_request_with_one_token() {
        let peer = SocketAddr::from((DEV_IP, 40000));
        let authorization = |request: &http::request::Parts| {
            request
                .headers
                .get("authorization")
                .map(|v| v.to_str().unwrap().to_owned())
        };
        let paths = ["/repos/acme/tot/pulls", "/repos/stranger/x", "/graphql"];

        // Without a scope: the sign-in's own token, whatever the request is about.
        let (handler, fake) = sign_in_handler(mondenkind_core::Scope::new()).await;
        for path in paths {
            let mut request = parts("GET", path);
            handler
                .inspect(peer, "api.github.com", &mut request)
                .await
                .unwrap();
            assert_eq!(
                authorization(&request).as_deref(),
                Some("Bearer ghu_1"),
                "{path}"
            );
        }
        assert!(fake.narrowed.lock().unwrap().is_empty());
        assert_eq!(*fake.renewals.lock().unwrap(), 1);

        // Narrowed to acme/tot: that token, whatever the request is about; GitHub refuses
        // it the rest.
        let scope = mondenkind_core::Scope::from([("repositories".into(), "acme/tot".into())]);
        let (handler, fake) = sign_in_handler(scope).await;
        for path in paths {
            let mut request = parts("GET", path);
            handler
                .inspect(peer, "api.github.com", &mut request)
                .await
                .unwrap();
            assert_eq!(
                authorization(&request).as_deref(),
                Some("Bearer ghu_scoped_1"),
                "{path}"
            );
        }
        let narrowed = fake.narrowed.lock().unwrap();
        assert_eq!(narrowed.len(), 1);
        assert_eq!(narrowed[0]["target"], "acme");
    }

    /// alice signed in as `user:alice/github`, lent with `scope` and injected into
    /// api.github.com on every request; with the GitHub it talks to.
    async fn sign_in_handler(
        scope: mondenkind_core::Scope,
    ) -> (PolicyRequestHandler, Arc<crate::github_user::tests::Fake>) {
        use crate::github_user::tests::{app_on, fake_github, github, login, store, user};
        use mondenkind_core::{
            Attachment, Injection, IsolatedEnvironment, Permission, PermissionSet, PermissionSetId,
            SecretName, SecretParameter, UserId,
        };
        use mondenkind_store::{Definitions, SecretKind};

        crate::secrets::test_vault();
        let (fake, base) = fake_github().await;
        let alice = Principal::User(UserId::new("alice").unwrap());
        let mut set = PermissionSet::new(
            PermissionSetId::new("gh").unwrap(),
            vec![Permission::domain("api.github.com".parse().unwrap())],
        );
        set.secrets.push(SecretParameter {
            name: SecretName::new("github").unwrap(),
            scope,
            inject: vec![
                Injection::from_parts("api.github.com", "Authorization", Some("Bearer {value}"))
                    .map(Injection::always)
                    .unwrap(),
            ],
            ssh: Vec::new(),
        });
        let mut dev = IsolatedEnvironment::new(EnvironmentId::new("dev").unwrap(), alice.clone());
        dev.addresses
            .insert(format!("{DEV_IP}/32").parse().unwrap());
        let definitions = Definitions {
            permission_sets: vec![set],
            attachments: BTreeMap::from([(
                alice,
                Attachment {
                    granted: vec![PermissionSetId::new("gh").unwrap()],
                    requestable: Vec::new(),
                    selectable: Vec::new(),
                },
            )]),
            environments: vec![dev],
            ..Definitions::default()
        };
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        // Signed in after the definitions were applied, which name the secret already.
        store(&policy, &login(), app_on(None), "client-secret-value");
        store(&policy, &github(), SecretKind::GithubUser(user()), "ghr_0");
        let handler = PolicyRequestHandler {
            policy,
            github: Arc::new(crate::github::tests::test_minter().with_api_base(base)),
            env_log: Arc::new(EnvLog::new()),
            pinning: Arc::new(Pinning::new(None)),
            jwt: None,
        };
        (handler, fake)
    }

    #[tokio::test]
    async fn other_accounts_fall_back_to_the_default_installation() {
        let (seen, base) = crate::github::tests::fake_github().await;
        let key = std::env::temp_dir().join(format!(
            "mondenkind-http-gh-default-{}.pem",
            std::process::id()
        ));
        std::fs::write(&key, crate::github::tests::KEY).unwrap();
        let handler = PolicyRequestHandler {
            policy: app_policy(&key, Some("nomeaning777")),
            github: Arc::new(crate::github::tests::test_minter().with_api_base(base)),
            env_log: Arc::new(EnvLog::new()),
            pinning: Arc::new(Pinning::new(None)),
            jwt: None,
        };
        let peer = SocketAddr::from((DEV_IP, 40000));
        let authorization = |request: &http::request::Parts| {
            request
                .headers
                .get("authorization")
                .map(|v| v.to_str().unwrap().to_owned())
        };

        // stranger's repository is read with the default's token; GitHub decides what it
        // may see. The placeholder `gh` sent is replaced like any client header.
        let mut request = parts("GET", "/repos/stranger/x");
        request.headers.insert(
            "authorization",
            "token mondenkind-injected".parse().unwrap(),
        );
        handler
            .inspect(peer, "api.github.com", &mut request)
            .await
            .unwrap();
        assert_eq!(
            authorization(&request).as_deref(),
            Some("Bearer ghs_test_1")
        );
        // A hint for an account the App is in still beats the default...
        let mut request = parts("POST", "/graphql");
        request.headers.insert(
            "authorization",
            "Bearer mondenkind-injected:acme".parse().unwrap(),
        );
        handler
            .inspect(peer, "api.github.com", &mut request)
            .await
            .unwrap();
        assert_eq!(
            authorization(&request).as_deref(),
            Some("Bearer ghs_test_2")
        );
        // ...and one for an account it is not in falls back to the default too.
        let mut request = parts("POST", "/graphql");
        request.headers.insert(
            "authorization",
            "Bearer mondenkind-injected:stranger".parse().unwrap(),
        );
        handler
            .inspect(peer, "api.github.com", &mut request)
            .await
            .unwrap();
        assert_eq!(
            authorization(&request).as_deref(),
            Some("Bearer ghs_test_1")
        );

        let calls = seen.calls.lock().unwrap();
        let installations: Vec<u64> = calls.iter().map(|c| c.0).collect();
        assert_eq!(installations, [1, 2]);
        std::fs::remove_file(key).unwrap();
    }

    #[tokio::test]
    async fn a_scope_with_repositories_serves_every_request_with_its_token() {
        let (seen, base) = crate::github::tests::fake_github().await;
        let key = std::env::temp_dir().join(format!(
            "mondenkind-http-gh-scoped-{}.pem",
            std::process::id()
        ));
        std::fs::write(&key, crate::github::tests::KEY).unwrap();
        let scope = mondenkind_core::Scope::from([("repositories".into(), "acme/tot".into())]);
        let handler = PolicyRequestHandler {
            // The default is outside the scope.
            policy: app_policy_scoped(&key, Some("nomeaning777"), scope),
            github: Arc::new(crate::github::tests::test_minter().with_api_base(base)),
            env_log: Arc::new(EnvLog::new()),
            pinning: Arc::new(Pinning::new(None)),
            jwt: None,
        };
        let peer = SocketAddr::from((DEV_IP, 40000));

        // Another installation's account, one the App is not in, none at all, a hint for
        // another: acme's token narrowed to tot, and GitHub refuses it the rest.
        for (path, hint) in [
            ("/repos/acme/tot/pulls", None),
            ("/repos/nomeaning777/x/issues", None),
            ("/repos/stranger/x", None),
            ("/graphql", None),
            ("/graphql", Some("Bearer mondenkind-injected:nomeaning777")),
        ] {
            let mut request = parts("GET", path);
            if let Some(hint) = hint {
                request
                    .headers
                    .insert("authorization", hint.parse().unwrap());
            }
            handler
                .inspect(peer, "api.github.com", &mut request)
                .await
                .unwrap();
            assert_eq!(
                request
                    .headers
                    .get("authorization")
                    .map(|v| v.to_str().unwrap()),
                Some("Bearer ghs_test_1"),
                "{path} {hint:?}"
            );
        }

        let calls = seen.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, 2);
        assert_eq!(calls[0].1["repositories"], serde_json::json!(["tot"]));
        std::fs::remove_file(key).unwrap();
    }

    #[tokio::test]
    async fn intercepted_requests_are_checked_one_by_one() {
        let handler = PolicyRequestHandler {
            policy: policy(),
            github: minter(),
            env_log: Arc::new(EnvLog::new()),
            pinning: Arc::new(Pinning::new(None)),
            jwt: None,
        };
        let peer = SocketAddr::from((DEV_IP, 40000));
        handler
            .inspect(
                peer,
                "api.example.org",
                &mut parts("GET", "/v1/items?page=2"),
            )
            .await
            .unwrap();
        handler
            .inspect(peer, "www.example.com", &mut parts("DELETE", "/anything"))
            .await
            .unwrap();
        for (method, uri) in [("POST", "/v1/items"), ("GET", "/v2/items"), ("GET", "/")] {
            let rejection = handler
                .inspect(peer, "api.example.org", &mut parts(method, uri))
                .await
                .unwrap_err();
            assert_eq!(rejection.status, StatusCode::FORBIDDEN, "{method} {uri}");
            assert_eq!(
                rejection.reason,
                format!(
                    "{method} {uri} on api.example.org is not allowed: no matching grant (refused by ProxyBox; `mondenkind env-log` says what to ask for)"
                )
            );
        }
        let stranger = SocketAddr::from((STRANGER_IP, 40000));
        let rejection = handler
            .inspect(stranger, "api.example.org", &mut parts("GET", "/v1/items"))
            .await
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
            .tunnel()
            .unwrap();
        let (mut accepted, _) = f.listener.accept().await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0; 4];
        accepted.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        assert_eq!(
            *f.dialed.lock().unwrap(),
            vec![SocketAddr::from((PUBLIC, 443))]
        );
        let seen = f.handler.origins.resolver.seen.lock().unwrap();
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
            .tunnel()
            .unwrap();

        assert_eq!(
            *f.dialed.lock().unwrap(),
            vec![
                SocketAddr::from((PUBLIC, 443)),
                SocketAddr::from((PUBLIC_2, 443))
            ]
        );
    }

    #[tokio::test]
    async fn an_address_that_does_not_answer_is_overtaken_by_the_next() {
        let f = fixture_with(
            Ok(answer(vec![
                a("www.example.com.", PUBLIC),
                a("www.example.com.", PUBLIC_2),
            ])),
            vec![],
            vec![PUBLIC.into()],
        )
        .await;
        let started = std::time::Instant::now();
        let accepted = async {
            let (stream, _) = f.listener.accept().await.unwrap();
            drop(stream);
        };
        let (connected, ()) = tokio::join!(
            f.handler.connect(target(DEV_IP, "www.example.com", 443)),
            accepted
        );
        connected.unwrap();
        // The second address was tried while the first still hung, after the stagger only.
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        let dialed: Vec<IpAddr> = f.dialed.lock().unwrap().iter().map(|a| a.ip()).collect();
        assert_eq!(dialed, vec![IpAddr::from(PUBLIC), IpAddr::from(PUBLIC_2)]);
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
    async fn what_became_of_connections_is_noted_for_the_environment() {
        use crate::env_log::Outcome;

        let f = fixture(
            Ok(answer(vec![a("www.example.com.", PUBLIC)])),
            vec![PUBLIC.into()],
        )
        .await;
        // Refused by the policy; refused as an address; failed although granted; and a
        // stranger, who leaves no trace.
        for (peer, host, port) in [
            (DEV_IP, "example.org", 443),
            (DEV_IP, "db.example.net", 6000),
            (DEV_IP, "203.0.113.5", 443),
            (DEV_IP, "www.example.com", 443),
            (STRANGER_IP, "www.example.com", 443),
        ] {
            f.handler
                .connect(target(peer, host, port))
                .await
                .unwrap_err();
        }
        let dev = read(&f.handler.policy)
            .identify(DEV_IP.into())
            .unwrap()
            .id
            .clone();
        let mut seen: Vec<(Outcome, What, String, String, Option<String>)> = f
            .log
            .entries(&dev, None)
            .into_iter()
            .map(|e| (e.outcome, e.what, e.target, e.reason, e.advice))
            .collect();
        seen.sort_by(|a, b| a.2.cmp(&b.2));
        assert_eq!(
            seen,
            vec![
                (
                    Outcome::Refused,
                    What::Connect,
                    "203.0.113.5:443".to_owned(),
                    "connected by address".to_owned(),
                    Some("connect by name, not by address".to_owned()),
                ),
                (
                    Outcome::Refused,
                    What::Connect,
                    "db.example.net:6000".to_owned(),
                    "port is not granted".to_owned(),
                    None,
                ),
                (
                    Outcome::Refused,
                    What::Connect,
                    "example.org:443".to_owned(),
                    "not granted".to_owned(),
                    None,
                ),
                (
                    Outcome::Failed,
                    What::Connect,
                    "www.example.com:443".to_owned(),
                    "could not connect".to_owned(),
                    Some(
                        "the host did not answer; not a matter of permission: try again later, or tell the user"
                            .to_owned()
                    ),
                ),
            ]
        );

        // A connection that goes through is counted.
        let f = fixture(Ok(answer(vec![a("www.example.com.", PUBLIC)])), vec![]).await;
        f.handler
            .connect(target(DEV_IP, "www.example.com", 443))
            .await
            .unwrap();
        let entries = f.log.entries(&dev, None);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].outcome, Outcome::Allowed);
        assert_eq!(entries[0].target, "www.example.com:443");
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
            assert!(
                f.handler.origins.resolver.seen.lock().unwrap().is_empty(),
                "{host}"
            );
        }
    }

    #[tokio::test]
    async fn plain_http_connects_to_port_80() {
        let f = fixture(Ok(answer(vec![a("www.example.com.", PUBLIC)])), vec![]).await;

        f.handler
            .connect(target(DEV_IP, "www.example.com", 80))
            .await
            .unwrap()
            .tunnel()
            .unwrap();

        assert_eq!(
            *f.dialed.lock().unwrap(),
            vec![SocketAddr::from((PUBLIC, 80))]
        );
    }

    #[tokio::test]
    async fn raw_tcp_is_tunnelled_to_granted_ports_only() {
        // The grant: db.example.net on 5432 and 443; the resolver answers for it.
        let f = fixture(Ok(answer(vec![a("db.example.net.", PUBLIC)])), vec![]).await;
        let connection = f
            .handler
            .connect(target(DEV_IP, "db.example.net", 5432))
            .await
            .unwrap();
        assert!(
            matches!(connection, Connection::Tunnel(_)),
            "{connection:?}"
        );
        let dialed = f.dialed.lock().unwrap().clone();
        assert_eq!(dialed.len(), 1);
        assert_eq!(dialed[0].port(), 5432, "dialled with the tunnel's port");
        // 443 with no HTTP grant falls through to the TCP grant: a plain tunnel, not intercepted.
        let connection = f
            .handler
            .connect(target(DEV_IP, "db.example.net", 443))
            .await
            .unwrap();
        assert!(
            matches!(connection, Connection::Tunnel(_)),
            "{connection:?}"
        );
        // A port the grant does not name, and a host only HTTP grants cover.
        for (host, port) in [("db.example.net", 22), ("www.example.com", 5432)] {
            let rejection = f
                .handler
                .connect(target(DEV_IP, host, port))
                .await
                .unwrap_err();
            assert_eq!(rejection.status, StatusCode::FORBIDDEN, "{host}:{port}");
            assert!(
                rejection.reason.contains("not granted"),
                "{host}:{port}: {}",
                rejection.reason
            );
        }
        assert_eq!(f.dialed.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn addresses_from_the_book_stand_for_their_names() {
        let book = Arc::new(Mutex::new(crate::addresses::AddressBook::in_memory(
            "198.18.0.0/16".parse().unwrap(),
        )));
        let db = book
            .lock()
            .unwrap()
            .address_for(&DomainName::parse("db.example.net").unwrap())
            .unwrap();
        let api = book
            .lock()
            .unwrap()
            .address_for(&DomainName::parse("api.example.org").unwrap())
            .unwrap();
        let f = fixture(Ok(answer(vec![a("db.example.net.", PUBLIC)])), vec![]).await;
        let handler = f.handler.with_tcp_addresses(book);

        // The address is the name: the policy and the resolver see db.example.net.
        let connection = handler
            .connect(target(DEV_IP, &db.to_string(), 5432))
            .await
            .unwrap();
        assert!(
            matches!(connection, Connection::Tunnel(_)),
            "{connection:?}"
        );
        assert_eq!(f.dialed.lock().unwrap()[0].port(), 5432);
        let seen = handler.origins.resolver.seen.lock().unwrap().clone();
        assert!(!seen.is_empty());
        assert!(
            seen.iter()
                .all(|query| query.name.to_ascii() == "db.example.net."),
            "{seen:?}"
        );

        // Addresses nobody was given, and addresses from elsewhere, are refused.
        let rejection = handler
            .connect(target(DEV_IP, "198.18.0.200", 5432))
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::FORBIDDEN);
        assert!(
            rejection.reason.contains("stands for no name"),
            "{}",
            rejection.reason
        );
        let rejection = handler
            .connect(target(DEV_IP, "93.184.216.34", 443))
            .await
            .unwrap_err();
        assert!(
            rejection.reason.contains("connect by name"),
            "{}",
            rejection.reason
        );

        // Limited access is looked into, which the address cannot carry certificates for.
        let rejection = handler
            .connect(target(DEV_IP, &api.to_string(), 443))
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::FORBIDDEN);
        assert!(rejection.reason.contains("by name"), "{}", rejection.reason);
        assert_eq!(f.dialed.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn names_on_the_tailnet_are_connected_to_from_the_node() {
        use mondenkind_tailnet::fake::FakeTailnet;
        use mondenkind_tailnet::{NodeConfig, Tailnet};

        // The tailnet: split DNS covers example.net, and `db.example.net:5432` is reached
        // from the node (a loopback listener here).
        let tailnet = FakeTailnet::new();
        tailnet.set_dns_suffixes(&["example.net"]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        tailnet.add_service("db.example.net", 5432, listener.local_addr().unwrap());
        let node = tailnet
            .join(
                NodeConfig {
                    hostname: "proxybox".into(),
                    tags: vec!["tag:mondenkind".into()],
                    ephemeral: true,
                    control_url: None,
                    udp_port: None,
                    static_endpoints: Vec::new(),
                },
                Some("tskey-test".into()),
            )
            .await
            .unwrap();
        let names = Arc::new(crate::private_names::PrivateNames::new(node));
        // The host's resolver would answer, but it is never asked: the node resolves.
        let f = fixture(Ok(answer(vec![a("db.example.net.", PUBLIC)])), vec![]).await;
        let handler = f.handler.with_private(names);

        let connection = handler
            .connect(target(DEV_IP, "db.example.net", 5432))
            .await
            .unwrap();
        let mut stream = connection.tunnel().unwrap();
        let (mut accepted, _) = listener.accept().await.unwrap();
        stream.write_all(b"select 1").await.unwrap();
        let mut buf = [0; 8];
        accepted.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"select 1");
        // Nothing went through the host's network, and the host's resolver was not asked.
        assert!(f.dialed.lock().unwrap().is_empty());
        assert!(handler.origins.resolver.seen.lock().unwrap().is_empty());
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
                f.handler.origins.resolver.seen.lock().unwrap().is_empty(),
                "{case:?}"
            );
        }
    }

    // ---- from one environment into another ----

    use crate::access::tests::{
        HERMES_IP, LIBRARIAN_IP, RESEARCHER_IP, WIDE_IP, WRITER_IP, agents,
    };
    use crate::env_log::Outcome;

    const RESEARCHER: &str = "researcher.env.mondenkind.internal";
    const LIBRARIAN: &str = "librarian.env.mondenkind.internal";

    /// The handler over the environments of [`agents`], `researcher` being `owner`'s. Every
    /// connection it opens lands on the fixture's listener, and where each was meant to go
    /// is kept. Its resolver would answer any name, were it asked.
    async fn agents_fixture(owner: Option<&str>, fail: Vec<IpAddr>) -> Fixture {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dialed = Arc::new(Mutex::new(Vec::new()));
        let dial = Redirect {
            to: listener.local_addr().unwrap(),
            fail,
            hang: Vec::new(),
            seen: dialed.clone(),
        };
        let resolver = FakeResolver::new([(
            RecordType::A,
            Ok(answer(vec![a("anything.example.", PUBLIC)])),
        )]);
        let log = Arc::new(EnvLog::new());
        Fixture {
            handler: PolicyConnectHandler::with_dial(agents(owner), resolver, dial)
                .with_env_log(log.clone()),
            listener,
            dialed,
            log,
        }
    }

    fn inside(address: Ipv4Addr, port: u16) -> SocketAddr {
        SocketAddr::from((address, port))
    }

    /// What the log has for `environment`: outcome, target and reason, in a fixed order.
    fn logged(log: &EnvLog, environment: &str) -> Vec<(Outcome, String, String)> {
        let id = EnvironmentId::new(environment).unwrap();
        let mut entries: Vec<_> = log
            .entries(&id, None)
            .into_iter()
            .map(|entry| (entry.outcome, entry.target, entry.reason))
            .collect();
        entries.sort();
        entries
    }

    #[tokio::test]
    async fn a_connection_to_an_environments_name_goes_into_that_environment() {
        let f = agents_fixture(Some("group:research"), vec![]).await;

        // To the address the environment's definition says for the port, the bytes as they
        // are.
        let connection = f
            .handler
            .connect(target(HERMES_IP, RESEARCHER, 9900))
            .await
            .unwrap();
        let mut stream = connection.tunnel().unwrap();
        let (mut accepted, _) = f.listener.accept().await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        let mut buf = [0; 5];
        accepted.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        assert_eq!(*f.dialed.lock().unwrap(), [inside(RESEARCHER_IP, 9900)]);

        // The name as a client may write it; every environment of the owner's; a port that
        // leads to another one inside; 443, a tunnel like any other port; and plain HTTP,
        // forwarded on whatever port the environment opens.
        for (peer, host, port, kind, to) in [
            (
                HERMES_IP,
                "Researcher.ENV.mondenkind.internal.",
                9900,
                TargetKind::Tunnel,
                inside(RESEARCHER_IP, 9900),
            ),
            (
                HERMES_IP,
                LIBRARIAN,
                9900,
                TargetKind::Tunnel,
                inside(LIBRARIAN_IP, 9900),
            ),
            (
                WRITER_IP,
                RESEARCHER,
                9901,
                TargetKind::Tunnel,
                inside(RESEARCHER_IP, 8080),
            ),
            (
                WRITER_IP,
                RESEARCHER,
                443,
                TargetKind::Tunnel,
                inside(RESEARCHER_IP, 8443),
            ),
            (
                WRITER_IP,
                RESEARCHER,
                80,
                TargetKind::Http,
                inside(RESEARCHER_IP, 8000),
            ),
            (
                WRITER_IP,
                RESEARCHER,
                9900,
                TargetKind::Http,
                inside(RESEARCHER_IP, 9900),
            ),
        ] {
            f.dialed.lock().unwrap().clear();
            let connection = f
                .handler
                .connect(Target {
                    kind,
                    ..target(peer, host, port)
                })
                .await
                .unwrap();
            assert!(
                matches!(connection, Connection::Tunnel(_)),
                "{host}:{port}: {connection:?}"
            );
            assert_eq!(*f.dialed.lock().unwrap(), [to], "{host}:{port}");
        }
        // Where an environment is, its definition says: nothing was resolved.
        assert!(f.handler.origins.resolver.seen.lock().unwrap().is_empty());
        assert_eq!(
            logged(&f.log, "hermes"),
            [
                (
                    Outcome::Allowed,
                    "librarian.env.mondenkind.internal:9900".to_owned(),
                    String::new()
                ),
                (
                    Outcome::Allowed,
                    "researcher.env.mondenkind.internal:9900".to_owned(),
                    String::new()
                ),
            ]
        );

        // Nothing is looked into, with all it takes to look at hand: 443 stays a tunnel.
        let tls = Arc::new(mondenkind_tls::Authority::ephemeral().unwrap())
            .server_config()
            .unwrap();
        let handler = f.handler.with_tls(tls, minter());
        let connection = handler
            .connect(target(WRITER_IP, RESEARCHER, 443))
            .await
            .unwrap();
        assert!(
            matches!(connection, Connection::Tunnel(_)),
            "{connection:?}"
        );
    }

    #[tokio::test]
    async fn an_environments_address_from_the_book_stands_for_it() {
        let book = Arc::new(Mutex::new(crate::addresses::AddressBook::in_memory(
            "198.18.0.0/16".parse().unwrap(),
        )));
        let address = book
            .lock()
            .unwrap()
            .address_for(&DomainName::parse(RESEARCHER).unwrap())
            .unwrap()
            .to_string();
        let f = agents_fixture(Some("group:research"), vec![]).await;
        let handler = f.handler.with_tcp_addresses(book);

        // What the relay and the transparent listener ask for: the address, and the port.
        let connection = handler
            .connect(target(HERMES_IP, &address, 9900))
            .await
            .unwrap();
        assert!(
            matches!(connection, Connection::Tunnel(_)),
            "{connection:?}"
        );
        assert_eq!(*f.dialed.lock().unwrap(), [inside(RESEARCHER_IP, 9900)]);

        // The address says what, not who: it is decided for whoever connects to it.
        for (peer, port) in [(WIDE_IP, 9900), (HERMES_IP, 9901)] {
            let rejection = handler
                .connect(target(peer, &address, port))
                .await
                .unwrap_err();
            assert_eq!(rejection.status, StatusCode::FORBIDDEN, "{peer}:{port}");
            assert!(
                rejection.reason.contains("is not granted"),
                "{}",
                rejection.reason
            );
        }
        // And the environment's own address is no way in: by its name, or not at all.
        let rejection = handler
            .connect(target(HERMES_IP, &RESEARCHER_IP.to_string(), 9900))
            .await
            .unwrap_err();
        assert!(
            rejection.reason.contains("connect by name"),
            "{}",
            rejection.reason
        );
        assert_eq!(f.dialed.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn an_environment_is_refused_each_way_with_its_reason() {
        let f = agents_fixture(Some("group:research"), vec![]).await;
        for (peer, host, port, kind, says) in [
            // The grant says which ports, and the environment which of them it opens.
            (
                HERMES_IP,
                RESEARCHER,
                9901,
                TargetKind::Tunnel,
                "port 9901 of researcher.env.mondenkind.internal is not granted",
            ),
            (
                WRITER_IP,
                RESEARCHER,
                9902,
                TargetKind::Tunnel,
                "does not open port 9902 to other environments",
            ),
            // An access for one environment is for that one, and gives nothing back.
            (
                WRITER_IP,
                LIBRARIAN,
                9900,
                TargetKind::Tunnel,
                "is not granted",
            ),
            (
                RESEARCHER_IP,
                "hermes.env.mondenkind.internal",
                9900,
                TargetKind::Tunnel,
                "is not granted",
            ),
            // No grant for hosts reaches an environment: on no port, in no way.
            (
                WIDE_IP,
                RESEARCHER,
                9900,
                TargetKind::Tunnel,
                "is not granted",
            ),
            (
                WIDE_IP,
                RESEARCHER,
                443,
                TargetKind::Tunnel,
                "is not granted",
            ),
            (WIDE_IP, RESEARCHER, 80, TargetKind::Http, "is not granted"),
            (
                WIDE_IP,
                RESEARCHER,
                9900,
                TargetKind::Http,
                "is not granted",
            ),
            // What is not there is not told from what is not granted.
            (
                HERMES_IP,
                "nobody.env.mondenkind.internal",
                9900,
                TargetKind::Tunnel,
                "is not granted",
            ),
            // Nothing else is under the domain, whatever one holds.
            (
                WIDE_IP,
                "a.b.env.mondenkind.internal",
                443,
                TargetKind::Tunnel,
                "is no environment's name",
            ),
            (
                WIDE_IP,
                "env.mondenkind.internal",
                80,
                TargetKind::Http,
                "is no environment's name",
            ),
            (
                STRANGER_IP,
                RESEARCHER,
                9900,
                TargetKind::Tunnel,
                "unknown environment",
            ),
        ] {
            let rejection = f
                .handler
                .connect(Target {
                    kind,
                    ..target(peer, host, port)
                })
                .await
                .unwrap_err();
            assert_eq!(
                rejection.status,
                StatusCode::FORBIDDEN,
                "{peer} {host}:{port}"
            );
            assert!(
                rejection.reason.contains(says),
                "{peer} {host}:{port}: {}",
                rejection.reason
            );
        }
        assert!(f.dialed.lock().unwrap().is_empty());
        assert!(f.handler.origins.resolver.seen.lock().unwrap().is_empty());
        assert_eq!(
            logged(&f.log, "writer"),
            [
                (
                    Outcome::Refused,
                    "librarian.env.mondenkind.internal:9900".to_owned(),
                    "not granted".to_owned()
                ),
                (
                    Outcome::Refused,
                    "researcher.env.mondenkind.internal:9902".to_owned(),
                    "the environment does not open this port".to_owned()
                ),
            ]
        );
        assert_eq!(
            logged(&f.log, "hermes"),
            [
                (
                    Outcome::Refused,
                    "nobody.env.mondenkind.internal:9900".to_owned(),
                    "not granted".to_owned()
                ),
                (
                    Outcome::Refused,
                    "researcher.env.mondenkind.internal:9901".to_owned(),
                    "port is not granted".to_owned()
                ),
            ]
        );
    }

    #[tokio::test]
    async fn an_environment_that_is_gone_or_someone_elses_is_not_reached() {
        for owner in [None, Some("group:writers")] {
            let f = agents_fixture(owner, vec![]).await;
            // `writer`'s access names it: told that it is not there, which is no refusal.
            let rejection = f
                .handler
                .connect(target(WRITER_IP, RESEARCHER, 9900))
                .await
                .unwrap_err();
            assert_eq!(rejection.status, StatusCode::BAD_GATEWAY, "{owner:?}");
            assert!(
                rejection.reason.contains("is not there now"),
                "{}",
                rejection.reason
            );
            // `hermes`'s is for an owner, whose environment this is not.
            let rejection = f
                .handler
                .connect(target(HERMES_IP, RESEARCHER, 9900))
                .await
                .unwrap_err();
            assert_eq!(rejection.status, StatusCode::FORBIDDEN, "{owner:?}");
            assert!(
                rejection.reason.contains("is not granted"),
                "{}",
                rejection.reason
            );
            assert!(f.dialed.lock().unwrap().is_empty(), "{owner:?}");
            assert_eq!(
                logged(&f.log, "writer"),
                [(
                    Outcome::Failed,
                    "researcher.env.mondenkind.internal:9900".to_owned(),
                    "the environment is not there now".to_owned()
                )],
                "{owner:?}"
            );
            // The owner's other environment is reached as before.
            assert!(
                f.handler
                    .connect(target(HERMES_IP, LIBRARIAN, 9900))
                    .await
                    .is_ok(),
                "{owner:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_environment_that_does_not_accept_is_a_bad_gateway_and_said_so() {
        let f = agents_fixture(Some("group:research"), vec![RESEARCHER_IP.into()]).await;
        let rejection = f
            .handler
            .connect(target(HERMES_IP, RESEARCHER, 9900))
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
        assert_eq!(
            rejection.reason,
            "the environment did not accept the connection"
        );
        // One attempt, at the one address its definition says.
        assert_eq!(*f.dialed.lock().unwrap(), [inside(RESEARCHER_IP, 9900)]);
        let id = EnvironmentId::new("hermes").unwrap();
        let entries = f.log.entries(&id, None);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].outcome, Outcome::Failed);
        assert_eq!(entries[0].target, "researcher.env.mondenkind.internal:9900");
        assert!(
            entries[0]
                .advice
                .as_deref()
                .is_some_and(|advice| advice.contains("loopback")),
            "{:?}",
            entries[0].advice
        );
    }

    #[tokio::test]
    async fn the_origins_take_no_environments_name_for_a_host() {
        // Whatever let a caller come this far with such a name, it goes no further: not the
        // proxy's own connections for a host it looks into, nor anything else that asks the
        // origins by name.
        let f = agents_fixture(Some("group:research"), vec![]).await;
        for host in [
            RESEARCHER,
            "nobody.env.mondenkind.internal",
            "env.mondenkind.internal",
            "a.b.env.mondenkind.internal",
        ] {
            let error = f
                .handler
                .origins
                .dial_name(&DomainName::parse(host).unwrap(), 9900)
                .await
                .err()
                .unwrap();
            assert!(
                matches!(error, DialError::EnvironmentName),
                "{host}: {error:?}"
            );
            let rejection = f.handler.dial(host, 443).await.err().unwrap();
            assert_eq!(rejection.status, StatusCode::FORBIDDEN, "{host}");
        }
        assert!(f.dialed.lock().unwrap().is_empty());
        assert!(f.handler.origins.resolver.seen.lock().unwrap().is_empty());
    }
}
